"""Live loopback HTTP LLM adapter for local llama-server (127.0.0.1:8080, ADR-022).

Enforces strict loopback-only URL validation, owner-only 0600 API key loading
via platform_io.check_secret_file_permissions, child-PID liveness verification
prior to inference, and bounded <= 64 KiB streamed HTTP body reads.
"""

from __future__ import annotations

import ctypes
import http.client
import json
import logging
import math
import os
import ssl
import time
from pathlib import Path
from typing import Any

from parser_repair.adapters.base import AdapterMeta, LLMCompletionResult
from parser_repair.config import validate_loopback_url
from parser_repair.core.platform_io import check_secret_file_permissions
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

_WINDOWS_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_WINDOWS_STILL_ACTIVE = 259
_TOKENIZE_MAX_READ_BYTES = 2 * 1024 * 1024  # 2 MiB: prevents large prompts hitting OVERSIZE
_CHAT_TRANSPORT_MAX_BYTES = 131072  # 128 KiB outer JSON envelope transport ceiling against OOM


def _safe_nonneg_int(val: Any, default: int = 0) -> int:
    """Safely coerce optional LLM usage counts without crashing on None/bool/bad strings."""
    if val is None or isinstance(val, bool):
        return default
    if isinstance(val, int):
        return max(0, val)
    if isinstance(val, float) and math.isfinite(val):
        return max(0, int(val))
    if isinstance(val, str):
        try:
            return max(0, int(val.strip()))
        except ValueError:
            return default
    return default


def _safe_nonneg_float(val: Any, default: float) -> float:
    """Safely coerce optional LLM timing values without crashing on None/bool/NaN/bad strings."""
    if val is None or isinstance(val, bool):
        return default
    if isinstance(val, (int, float)):
        fval = float(val)
        return max(0.0, fval) if math.isfinite(fval) else default
    if isinstance(val, str):
        try:
            fval = float(val.strip())
            return max(0.0, fval) if math.isfinite(fval) else default
        except ValueError:
            return default
    return default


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
        scheme, host, port, base_path = validate_loopback_url(base_url, "LLM base_url")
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
        try:
            key = self._api_key_file.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "LLM API key file is invalid or unreadable",
                http_status=503,
            ) from exc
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
        eff_timeout_s = float(timeout_s)
        if not math.isfinite(eff_timeout_s) or eff_timeout_s <= 0.0:
            raise ValueError(f"timeout_s must be finite and > 0: {timeout_s!r}")

        headers: dict[str, str] = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if require_auth:
            headers["Authorization"] = f"Bearer {self._load_api_key()}"

        deadline = time.monotonic() + eff_timeout_s

        def _remaining_or_timeout() -> float:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise WorkbenchError(
                    ReasonCode.C4_TIMEOUT,
                    f"LLM HTTP request timed out after {eff_timeout_s:.1f}s",
                    http_status=503,
                    context={"timeout_s": eff_timeout_s},
                )
            return remaining

        conn: http.client.HTTPConnection
        if self._scheme == "https":
            conn = http.client.HTTPSConnection(
                self._host,
                self._port,
                timeout=eff_timeout_s,
                context=ssl.create_default_context(),
            )
        else:
            conn = http.client.HTTPConnection(
                self._host,
                self._port,
                timeout=eff_timeout_s,
            )

        def _apply_sock_timeout(
            remaining: float,
            response: http.client.HTTPResponse | None = None,
        ) -> None:
            sock = conn.sock
            if sock is None and response is not None and response.fp is not None:
                raw_fp = getattr(response.fp, "raw", None)
                sock = getattr(raw_fp, "_sock", None)
            if sock is not None:
                sock.settimeout(max(0.01, remaining))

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
            _apply_sock_timeout(_remaining_or_timeout())
            conn.request(method, path, body=body, headers=headers)
            _apply_sock_timeout(_remaining_or_timeout())
            resp = conn.getresponse()
            status = resp.status
            chunks: list[bytes] = []
            total_read = 0
            limit = max(1, int(max_read_bytes))
            while True:
                rem = _remaining_or_timeout()
                _apply_sock_timeout(rem, resp)
                to_read = min(8192, limit + 1 - total_read)
                chunk = resp.read1(to_read)
                if not chunk:
                    break
                if time.monotonic() > deadline:
                    raise WorkbenchError(
                        ReasonCode.C4_TIMEOUT,
                        f"LLM HTTP request timed out after {eff_timeout_s:.1f}s",
                        http_status=503,
                        context={"timeout_s": eff_timeout_s},
                    )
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
            logger.warning("LLM HTTP request timed out on %s %s after %.1fs", method, endpoint, eff_timeout_s)
            raise WorkbenchError(
                ReasonCode.C4_TIMEOUT,
                f"LLM HTTP request timed out after {eff_timeout_s:.1f}s",
                http_status=503,
                context={"timeout_s": eff_timeout_s},
            ) from exc
        except (OSError, http.client.HTTPException) as exc:
            logger.warning("LLM HTTP connection error on %s %s: %s", method, endpoint, type(exc).__name__)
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
            max_read_bytes=_TOKENIZE_MAX_READ_BYTES,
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
            if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                return count
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "LLM /tokenize response missing valid tokens/count",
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
        reply_cap = max(1, int(max_read_bytes))
        transport_cap = max(_CHAT_TRANSPORT_MAX_BYTES, reply_cap + 65536)
        body = json.dumps(request_payload, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        t0 = time.perf_counter()
        status, raw = self._request_bounded(
            "POST",
            "/v1/chat/completions",
            body,
            timeout_s=timeout_s,
            max_read_bytes=transport_cap,
            require_auth=True,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if status in (401, 403):
            logger.warning("LLM /v1/chat/completions auth failure (HTTP %d)", status)
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"LLM authentication failed (HTTP {status})",
                http_status=503,
            )
        if status >= 500 or status != 200:
            logger.warning("LLM /v1/chat/completions returned unexpected HTTP %d", status)
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"LLM /v1/chat/completions returned HTTP {status}",
                http_status=503,
            )

        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            if len(raw) > reply_cap:
                logger.warning("LLM non-JSON reply exceeded %d byte cap", reply_cap)
                raise WorkbenchError(
                    ReasonCode.OVERSIZE,
                    f"LLM HTTP response exceeded {reply_cap} byte cap",
                    http_status=422,
                    context={"max_read_bytes": reply_cap, "bytes_read": len(raw)},
                ) from None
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
        raw_content = message.get("content")
        if raw_content is None:
            content_text = ""
        elif isinstance(raw_content, str):
            content_text = raw_content
        else:
            content_text = str(raw_content)
        raw_reply_bytes = content_text.encode("utf-8")
        if len(raw_reply_bytes) > reply_cap:
            logger.warning(
                "LLM completion content exceeded %d byte cap (%d bytes)",
                reply_cap,
                len(raw_reply_bytes),
            )
            raise WorkbenchError(
                ReasonCode.OVERSIZE,
                f"LLM completion content exceeded {reply_cap} byte cap",
                http_status=422,
                context={"max_read_bytes": reply_cap, "bytes_read": len(raw_reply_bytes)},
            )
        finish_reason = str(choice0.get("finish_reason") or "stop")

        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        prompt_tokens = _safe_nonneg_int(usage.get("prompt_tokens"), 0)
        completion_tokens = _safe_nonneg_int(usage.get("completion_tokens"), 0)
        total_tokens = _safe_nonneg_int(usage.get("total_tokens"), prompt_tokens + completion_tokens)

        timings = data.get("timings") if isinstance(data.get("timings"), dict) else {}
        prefill_ms = _safe_nonneg_float(timings.get("prompt_ms"), elapsed_ms * 0.4)
        decode_ms = _safe_nonneg_float(
            timings.get("predicted_ms"),
            max(0.0, elapsed_ms - prefill_ms),
        )
        parsed_tps = _safe_nonneg_float(timings.get("predicted_per_second"), -1.0)
        if parsed_tps > 0.0:
            tok_s = parsed_tps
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
