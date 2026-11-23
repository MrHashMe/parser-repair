"""Live loopback HTTP LLM adapter for local llama-server (127.0.0.1:8080, ADR-022).

Enforces strict loopback-only URL validation, owner-only 0600 API key loading
via platform_io.check_secret_file_permissions, child-PID liveness verification
prior to inference, and bounded <= 64 KiB streamed HTTP body reads.
"""

from __future__ import annotations

import ctypes
import http.client
import json
import os
import ssl
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from parser_repair.adapters.base import AdapterMeta, LLMCompletionResult
from parser_repair.core.platform_io import check_secret_file_permissions
from parser_repair.errors import ReasonCode, WorkbenchError

_ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_WINDOWS_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_WINDOWS_STILL_ACTIVE = 259


def _validate_loopback_url(base_url: str) -> tuple[str, str, int, str]:
    """Parse and validate that base_url strictly targets loopback HTTP(S)."""
    parsed = urlparse(base_url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"LLM base_url scheme must be http or https, got: {parsed.scheme!r}")
    host = parsed.hostname
    if host not in _ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"LLM base_url must bind strictly to loopback (127.0.0.1/localhost/::1), got: {host!r}"
        )
    default_port = 443 if parsed.scheme == "https" else 80
    port = parsed.port if parsed.port is not None else default_port
    base_path = parsed.path.rstrip("/")
    return parsed.scheme, host, port, base_path


def _is_pid_alive(pid: int) -> bool:
    """Cross-platform process liveness probe without spawning subprocesses."""
    if pid <= 0:
        return False
    if os.name == "nt":
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(_WINDOWS_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong(0)
            ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            return bool(ok and exit_code.value == _WINDOWS_STILL_ACTIVE)
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # EPERM means process exists under another UID (e.g. `_llama`)
        return True
    except OSError:
        return False
    return True


class HttpLLMAdapter:
    """Loopback-only HTTP client for local llama-server (`/health`, `/tokenize`, `/v1/chat/completions`)."""

    def __init__(
        self,
        base_url: str,
        api_key_file: Path,
        *,
        pid_file: Path | None = None,
    ) -> None:
        scheme, host, port, base_path = _validate_loopback_url(base_url)
        self.meta: AdapterMeta = AdapterMeta(
            mode="live",
            is_mock=False,
            label="llama-server-http",
        )
        self._scheme = scheme
        self._host = host
        self._port = port
        self._base_path = base_path
        self._api_key_file = Path(api_key_file)
        self._pid_file = Path(pid_file) if pid_file is not None else None

    def _load_api_key(self) -> str:
        """Verify 0600 permissions (POSIX) / non-symlink regular file and read bearer key."""
        check_secret_file_permissions(self._api_key_file)
        key = self._api_key_file.read_text(encoding="utf-8").strip()
        if not key:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "LLM API key file is empty",
                http_status=503,
            )
        return key

    def _request_bounded(
        self,
        method: str,
        endpoint: str,
        body: bytes | None,
        *,
        timeout_s: float,
        max_read_bytes: int,
        require_auth: bool,
    ) -> tuple[int, bytes]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if require_auth:
            headers["Authorization"] = f"Bearer {self._load_api_key()}"

        conn: http.client.HTTPConnection
        if self._scheme == "https":
            conn = http.client.HTTPSConnection(
                self._host,
                self._port,
                timeout=timeout_s,
                context=ssl.create_default_context(),
            )
        else:
            conn = http.client.HTTPConnection(
                self._host,
                self._port,
                timeout=timeout_s,
            )

        path = f"{self._base_path}{endpoint}"
        try:
            try:
                conn.connect()
            except (TimeoutError, OSError) as exc:
                raise WorkbenchError(
                    ReasonCode.DEPENDENCY_ERROR,
                    f"LLM HTTP connection error: {exc}",
                    http_status=503,
                ) from exc
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            status = resp.status
            chunks: list[bytes] = []
            total_read = 0
            limit = max(1, int(max_read_bytes))
            while True:
                to_read = min(8192, limit + 1 - total_read)
                chunk = resp.read(to_read)
                if not chunk:
                    break
                total_read += len(chunk)
                if total_read > limit:
                    raise WorkbenchError(
                        ReasonCode.OVERSIZE,
                        f"LLM HTTP response exceeded {limit} byte cap",
                        http_status=422,
                        context={"max_read_bytes": limit, "bytes_read": total_read},
                    )
                chunks.append(chunk)
            return status, b"".join(chunks)
        except WorkbenchError:
            raise
        except TimeoutError as exc:
            raise WorkbenchError(
                ReasonCode.C4_TIMEOUT,
                f"LLM HTTP request timed out after {timeout_s:.1f}s",
                http_status=503,
                context={"timeout_s": timeout_s},
            ) from exc
        except (OSError, http.client.HTTPException) as exc:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"LLM HTTP connection error: {exc}",
                http_status=503,
            ) from exc
        finally:
            conn.close()

    def health(self) -> bool:
        """Query unauthenticated loopback GET /health with short timeout."""
        try:
            status, _ = self._request_bounded(
                "GET",
                "/health",
                None,
                timeout_s=3.0,
                max_read_bytes=4096,
                require_auth=False,
            )
        except WorkbenchError:
            return False
        return status == 200

    def verify_pid_liveness(self) -> bool:
        """Verify local llama-server child PID is alive (ADR-022)."""
        if self._pid_file is None:
            return self.health()
        if not self._pid_file.exists() or self._pid_file.is_symlink():
            return False
        try:
            pid = int(self._pid_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return False
        return _is_pid_alive(pid)

    def tokenize(self, text: str) -> int:
        """Invoke loopback POST /tokenize before charging a C4 attempt."""
        payload = json.dumps({"content": text}, ensure_ascii=False).encode("utf-8")
        status, raw = self._request_bounded(
            "POST",
            "/tokenize",
            payload,
            timeout_s=15.0,
            max_read_bytes=262144,
            require_auth=True,
        )
        if status != 200:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"LLM /tokenize returned HTTP {status}",
                http_status=503,
            )
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "LLM /tokenize returned malformed JSON",
                http_status=503,
            ) from exc
        if isinstance(data, dict):
            tokens = data.get("tokens")
            if isinstance(tokens, list):
                return len(tokens)
            count = data.get("count")
            if isinstance(count, int):
                return count
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "LLM /tokenize response missing tokens/count",
            http_status=503,
        )

    def chat_completions(
        self,
        request_payload: dict[str, Any],
        *,
        timeout_s: float,
        max_read_bytes: int = 65536,
    ) -> LLMCompletionResult:
        """Invoke POST /v1/chat/completions with bounded HTTP read and timing capture."""
        body = json.dumps(request_payload, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        t0 = time.perf_counter()
        status, raw = self._request_bounded(
            "POST",
            "/v1/chat/completions",
            body,
            timeout_s=timeout_s,
            max_read_bytes=max_read_bytes,
            require_auth=True,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if status in (401, 403):
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"LLM authentication failed (HTTP {status})",
                http_status=503,
            )
        if status >= 500 or status != 200:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"LLM /v1/chat/completions returned HTTP {status}",
                http_status=503,
            )

        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            # Pass raw non-JSON bytes directly downstream so C5 catches not_json cleanly
            return LLMCompletionResult(
                raw_bytes=raw,
                prefill_ms=elapsed_ms,
                decode_ms=0.0,
                prompt_tokens=0,
                completion_tokens=0,
                total_tokens=0,
                finish_reason="error",
                tokens_per_second=0.0,
            )

        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list) or not choices:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "LLM completion response missing choices",
                http_status=503,
            )
        choice0: dict[str, Any] = choices[0] if isinstance(choices[0], dict) else {}
        raw_message = choice0.get("message")
        message: dict[str, Any] = raw_message if isinstance(raw_message, dict) else {}
        content = message.get("content", "")
        raw_reply_bytes = str(content).encode("utf-8")
        finish_reason = str(choice0.get("finish_reason") or "stop")

        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        prompt_tokens = int(usage.get("prompt_tokens", 0))
        completion_tokens = int(usage.get("completion_tokens", 0))
        total_tokens = int(usage.get("total_tokens", prompt_tokens + completion_tokens))

        timings = data.get("timings") if isinstance(data.get("timings"), dict) else {}
        prefill_ms = float(timings.get("prompt_ms", elapsed_ms * 0.4))
        decode_ms = float(timings.get("predicted_ms", max(0.0, elapsed_ms - prefill_ms)))
        if "predicted_per_second" in timings and timings["predicted_per_second"]:
            tok_s = float(timings["predicted_per_second"])
        elif decode_ms > 0.0 and completion_tokens > 0:
            tok_s = completion_tokens / (decode_ms / 1000.0)
        else:
            tok_s = 0.0

        return LLMCompletionResult(
            raw_bytes=raw_reply_bytes,
            prefill_ms=prefill_ms,
            decode_ms=decode_ms,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            finish_reason=finish_reason,
            tokens_per_second=tok_s,
        )
