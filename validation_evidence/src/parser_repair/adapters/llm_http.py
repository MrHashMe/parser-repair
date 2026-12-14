"""Live loopback HTTP LLM adapter for local llama-server (127.0.0.1:8080, ADR-022).

Enforces strict loopback-only URL validation, owner-only 0600 API key loading
via platform_io.check_secret_file_permissions, child-PID liveness verification
prior to inference, and bounded <= 64 KiB HTTP reply reads (128 KiB transport
envelope) under a monotonic-deadline Slowloris guard. Uses ``http.client``
directly: no proxies, no redirects, no third-party HTTP stacks.

Additional live-GPU (T2) capabilities:

* ``model_name`` / ``disable_thinking`` request overrides (env-resolvable via
  :func:`resolve_llm_env_options` from ``LLM_MODEL_NAME`` / ``LLM_DISABLE_THINKING``).
  When thinking is disabled and the caller did not supply ``chat_template_kwargs``,
  ``{"enable_thinking": false}`` is injected; if the server rejects the injected
  extra body with HTTP 400 the request is retried ONCE without it and injection is
  disabled for the adapter's lifetime.
* ``tokenize`` falls back to a local HF ``tokenizers`` file (lazy optional import)
  or a conservative byte estimator when the server lacks ``/tokenize`` (404/405);
  the fallback performs zero network I/O and is cached.
* ``list_models`` queries ``GET /v1/models``.
* ``profile_streaming_call`` measures TTFT / inter-token latency / decode rate over
  an SSE ``stream=True`` completion with the same deadline and byte caps.
"""

from __future__ import annotations

import copy
import ctypes
import http.client
import json
import logging
import math
import os
import select
import ssl
import sys
import threading
import time
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from parser_repair.adapters.base import AdapterMeta, LLMCompletionResult
from parser_repair.config import validate_loopback_url
from parser_repair.core.platform_io import check_secret_file_permissions
from parser_repair.errors import ReasonCode, WorkbenchError

__all__ = ["HttpLLMAdapter", "StreamingProfile", "resolve_llm_env_options"]

logger = logging.getLogger(__name__)

_WINDOWS_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_WINDOWS_STILL_ACTIVE = 259
_TOKENIZE_MAX_READ_BYTES = 2 * 1024 * 1024  # 2 MiB: prevents large prompts hitting OVERSIZE
_CHAT_TRANSPORT_MAX_BYTES = 131072  # 128 KiB outer JSON envelope transport ceiling against OOM
_MODELS_MAX_READ_BYTES = 262144  # 256 KiB ceiling for GET /v1/models
_ERROR_BODY_MAX_BYTES = 8192  # bounded drain of non-200 streaming bodies (never surfaced)
# SSE framing repeats a JSON envelope per token, so the streaming transport ceiling scales
# with the content cap; a single SSE line may never exceed the 128 KiB envelope ceiling.
_STREAM_TRANSPORT_MULTIPLIER = 64
_STREAM_LINE_MAX_BYTES = _CHAT_TRANSPORT_MAX_BYTES
_FALSE_STRINGS = frozenset({"0", "false", "no", "off"})
_TRUE_STRINGS = frozenset({"1", "true", "yes", "on", ""})
_MOCK_INTERNAL_LLM_HOSTS: frozenset[str] = frozenset({"mock-llm"})
_CANCEL_POLL_SLICE_S = 0.2
_CANCEL_SOCK_TIMEOUT_S = 1.0


def resolve_llm_env_options() -> tuple[str | None, bool]:
    """Resolve ``(model_name, disable_thinking)`` from LLM environment variables.

    Reads ``LLM_MODEL_NAME`` and ``LLM_DISABLE_THINKING``.
    ``LLM_DISABLE_THINKING`` defaults to True; ``"0"``/``"false"`` (case-insensitive,
    also ``no``/``off``) disable it. Unrecognised values keep the safe default True.
    """
    raw_model = os.environ.get("LLM_MODEL_NAME")
    model_name = raw_model.strip() if raw_model is not None else ""
    disable_thinking = True
    raw_flag = os.environ.get("LLM_DISABLE_THINKING")
    if raw_flag is not None:
        norm = raw_flag.strip().lower()
        if norm in _FALSE_STRINGS:
            disable_thinking = False
        elif norm not in _TRUE_STRINGS:
            logger.warning("Unrecognised LLM_DISABLE_THINKING value; defaulting to True")
    return (model_name or None), disable_thinking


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


def _percentile(sorted_vals: list[float], pct: float) -> float:
    """Linear-interpolated percentile over an ascending list (0.0 when empty)."""
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (rank - lo)


def _validate_timeout(timeout_s: float) -> float:
    """Validate and return a strictly positive finite timeout in seconds."""
    eff_timeout_s = float(timeout_s)
    if not math.isfinite(eff_timeout_s) or eff_timeout_s <= 0.0:
        raise ValueError(f"timeout_s must be finite and > 0: {timeout_s!r}")
    return eff_timeout_s


def _server_decode_rate(timings: Any) -> float | None:
    """Read the server's decode rate or derive it from its token count and decode duration."""
    if not isinstance(timings, dict):
        return None
    rate = timings.get("predicted_per_second")
    count, millis = timings.get("predicted_n"), timings.get("predicted_ms")
    try:
        if (
            isinstance(rate, (float, int)) and not isinstance(rate, bool)
            and rate > 0 and math.isfinite(rate)
        ):
            return float(rate)
        if (
            type(count) is int and count >= 0
            and isinstance(millis, (float, int)) and not isinstance(millis, bool)
            and millis > 0 and math.isfinite(millis)
        ):
            derived = 1000.0 * count / millis
            return derived if math.isfinite(derived) else None
    except OverflowError:
        return None
    return None


def _timeout_error(eff_timeout_s: float, observed_tok_s: float | None = None) -> WorkbenchError:
    """Build a standardized `C4_TIMEOUT` error for exceeded HTTP deadlines."""
    context = {"timeout_s": eff_timeout_s}
    if observed_tok_s is not None:
        context["observed_tok_s"] = observed_tok_s
    return WorkbenchError(
        ReasonCode.C4_TIMEOUT,
        f"LLM HTTP request timed out (configured limit {eff_timeout_s:.1f}s)",
        http_status=503,
        context=context,
    )


def _server_timeout(timeout_s: float, raw: bytes) -> WorkbenchError:
    """Retain only measured decode throughput from a bounded provider timeout envelope."""
    try:
        envelope = json.loads(raw)
    except (UnicodeError, ValueError, RecursionError):
        envelope = None
    timings = envelope.get("timings") if isinstance(envelope, dict) else None
    return _timeout_error(timeout_s, _server_decode_rate(timings))


def _memory_ceiling_error() -> WorkbenchError:
    """Build a fail-closed `MEMORY_CEILING` error for mid-flight HTTP preemption."""
    return WorkbenchError(
        ReasonCode.MEMORY_CEILING,
        "Worker memory ceiling breached during active LLM HTTP call",
        http_status=503,
        context={"preempted": True},
    )


def _raise_if_cancelled(cancel_event: threading.Event | None) -> None:
    """Raise `MEMORY_CEILING` immediately when cooperative `cancel_event` is set."""
    if cancel_event is not None and cancel_event.is_set():
        raise _memory_ceiling_error()


def _sock_slice_timeout(
    remaining: float,
    cancel_event: threading.Event | None,
) -> float:
    """Cap socket blocking timeout to 1.0 s slices when cancellation is active."""
    if cancel_event is None:
        return remaining
    return min(remaining, _CANCEL_SOCK_TIMEOUT_S)


def _is_pid_alive(pid: int) -> bool:
    """Cross-platform process liveness probe without spawning subprocesses."""
    if pid <= 0:
        return False
    if sys.platform == "win32":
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


@dataclass(frozen=True)
class StreamingProfile:
    """Latency profile of one SSE ``stream=True`` chat completion (T2 live-GPU metrics)."""

    ttft_ms: float
    itl_ms_mean: float
    itl_ms_p50: float
    itl_ms_p95: float
    decode_tok_s: float
    total_ms: float
    completion_chunks: int
    prompt_tokens: int
    completion_tokens: int
    finish_reason: str
    raw_bytes: bytes
    completion_tokens_estimated: bool = False


@dataclass
class _StreamState:
    """Mutable accumulator for SSE streaming token timings and reply bytes."""

    reply_cap: int
    content_parts: list[bytes] = field(default_factory=list)
    content_bytes: int = 0
    token_times: list[float] = field(default_factory=list)
    finish_reason: str | None = None
    usage_prompt_tokens: int = -1
    usage_completion_tokens: int = -1
    done: bool = False
    observed_tok_s: float | None = None
    first_usage: tuple[float, int] | None = None

    def observe_usage(self, count: Any) -> None:
        """Measure throughput only between two explicit cumulative output-token counters."""
        if type(count) is not int or not 0 < count < 2**31:
            return
        now = time.perf_counter()
        if self.first_usage is None:
            self.first_usage = (now, count)
            return
        start, first_count = self.first_usage
        if now > start and count > first_count:
            self.observed_tok_s = (count - first_count) / (now - start)


_GBNF_STRIP_KEYS: frozenset[str] = frozenset(
    {
        "$schema",
        "$id",
        "$defs",
        "title",
        "description",
    }
)


def normalize_gbnf_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Inline `$defs` and drop annotations so llama.cpp compiles the reply schema to a grammar.

    Length and item bounds stay on the wire. An earlier version dropped them for LM Studio's
    grammar compiler; the model then wrote explanations longer than the 400 characters the
    linter accepts, and the linter refused the whole reply, valid patch included (seen on the
    development set). The pinned llama.cpp build enforces the bounds while it generates.
    The linter still checks every bound on the raw reply bytes.
    """
    raw_defs = schema.get("$defs")
    defs: dict[str, Any] = raw_defs if isinstance(raw_defs, dict) else {}

    def _walk(node: Any, seen: frozenset[str]) -> Any:
        """Recursively inline `$defs` references and strip GBNF-unsafe length bounds."""
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str) and ref.startswith("#/$defs/"):
                name = ref.split("/", 2)[-1]
                if name in defs and name not in seen:
                    return _walk(copy.deepcopy(defs[name]), seen | {name})
            out: dict[str, Any] = {}
            for k, v in node.items():
                if k in _GBNF_STRIP_KEYS:
                    continue
                out[k] = _walk(v, seen)
            return out
        if isinstance(node, list):
            return [_walk(item, seen) for item in node]
        return node

    result = _walk(schema, frozenset())
    return result if isinstance(result, dict) else dict(schema)


class HttpLLMAdapter:
    """Loopback HTTP client for local llama-server (`/health`, `/tokenize`, chat completions)."""

    def __init__(
        self,
        base_url: str,
        api_key_file: Path,
        *,
        pid_file: Path | None = None,
        model_name: str | None = None,
        disable_thinking: bool = True,
        tokenizer_json_path: Path | None = None,
        gbnf_normalize: bool = True,
        declare_mock: bool = False,
    ) -> None:
        """Initialize the loopback HTTP LLM adapter with optional mock-container labeling."""
        scheme, host, port, base_path = validate_loopback_url(
            base_url,
            "LLM base_url",
            extra_allowed_hosts=_MOCK_INTERNAL_LLM_HOSTS if declare_mock else frozenset(),
        )
        self.meta: AdapterMeta = (
            AdapterMeta(mode="mock", is_mock=True, label="mock-llm-http")
            if declare_mock
            else AdapterMeta(mode="live", is_mock=False, label="llama-server-http")
        )
        self._scheme = scheme
        self._host = host
        self._port = port
        self._base_path = base_path
        self._api_key_file = Path(api_key_file)
        self._pid_file = Path(pid_file) if pid_file is not None else None
        stripped_model = model_name.strip() if isinstance(model_name, str) else ""
        self.model_name: str | None = stripped_model or None
        self.disable_thinking: bool = bool(disable_thinking)
        self.gbnf_normalize: bool = bool(gbnf_normalize)
        self._tokenizer_json_path = (
            Path(tokenizer_json_path) if tokenizer_json_path is not None else None
        )
        self.last_tokenize_source: str = "server"
        self._tokenize_unsupported = False
        self._extra_body_rejected = False
        self._hf_tokenizer: Any = None
        self._hf_tokenizer_attempted = False

    # ------------------------------------------------------------------
    # Transport primitives
    # ------------------------------------------------------------------

    def _load_api_key(self) -> str:
        """Verify 0600 permissions (POSIX) / non-symlink regular file and read bearer key."""
        if (
            self.meta.is_mock
            and not self._api_key_file.exists()
            and not self._api_key_file.is_symlink()
        ):
            return "mock-llm-local"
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

    def _new_connection(self, eff_timeout_s: float) -> http.client.HTTPConnection:
        """Open a direct loopback connection without proxies or redirects."""
        if self._scheme == "https":
            return http.client.HTTPSConnection(
                self._host,
                self._port,
                timeout=eff_timeout_s,
                context=ssl.create_default_context(),
            )
        return http.client.HTTPConnection(
            self._host,
            self._port,
            timeout=eff_timeout_s,
        )

    @staticmethod
    def _resolve_sock(
        conn: http.client.HTTPConnection,
        response: http.client.HTTPResponse | None = None,
    ) -> Any:
        """Return the underlying active socket from connection or HTTPResponse."""
        sock = conn.sock
        if sock is None and response is not None and response.fp is not None:
            raw_fp = getattr(response.fp, "raw", None)
            sock = getattr(raw_fp, "_sock", None)
        return sock

    @classmethod
    def _apply_sock_timeout(
        cls,
        conn: http.client.HTTPConnection,
        remaining: float,
        response: http.client.HTTPResponse | None = None,
    ) -> None:
        """Apply remaining monotonic deadline timeout to the underlying HTTP socket."""
        sock = cls._resolve_sock(conn, response)
        if sock is not None:
            sock.settimeout(max(0.01, remaining))

    @staticmethod
    def _has_buffered_response_bytes(
        sock: Any,
        response: http.client.HTTPResponse | None,
    ) -> bool:
        """Return True when HTTPResponse or TLS layer already holds buffered bytes."""
        if response is not None and response.fp is not None:
            peek_fn = getattr(response.fp, "peek", None)
            if callable(peek_fn):
                prev_timeout = sock.gettimeout()
                try:
                    sock.setblocking(False)
                    peeked = peek_fn(1)
                except (BlockingIOError, ssl.SSLWantReadError):
                    peeked = b""
                finally:
                    with suppress(OSError):
                        sock.settimeout(prev_timeout)
                if peeked:
                    return True
        pending_fn = getattr(sock, "pending", None)
        return bool(callable(pending_fn) and pending_fn() > 0)

    @classmethod
    def _wait_readable_or_buffered(
        cls,
        conn: http.client.HTTPConnection,
        response: http.client.HTTPResponse | None,
        *,
        deadline: float,
        eff_timeout_s: float,
        cancel_event: threading.Event | None,
    ) -> None:
        """Wait in bounded slices for socket readiness while checking `cancel_event`."""
        _raise_if_cancelled(cancel_event)
        if cancel_event is None:
            return
        if response is not None and (
            response.fp is None or (not response.chunked and response.length == 0)
        ):
            return
        sock = cls._resolve_sock(conn, response)
        if sock is None or not callable(getattr(sock, "fileno", None)):
            return
        try:
            if sock.fileno() < 0:
                return
        except OSError:
            return
        while True:
            _raise_if_cancelled(cancel_event)
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise _timeout_error(eff_timeout_s)
            if cls._has_buffered_response_bytes(sock, response):
                return
            slice_s = min(remaining, _CANCEL_POLL_SLICE_S)
            readable, _, _ = select.select([sock], [], [], max(0.01, slice_s))
            if readable:
                _raise_if_cancelled(cancel_event)
                return

    def _request_bounded(
        self,
        method: str,
        endpoint: str,
        body: bytes | None,
        *,
        timeout_s: float,
        max_read_bytes: int,
        require_auth: bool,
        cancel_event: threading.Event | None = None,
    ) -> tuple[int, bytes]:
        """Execute a single loopback HTTP request with Slowloris deadline and byte caps."""
        _raise_if_cancelled(cancel_event)
        eff_timeout_s = _validate_timeout(timeout_s)

        headers: dict[str, str] = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if require_auth:
            headers["Authorization"] = f"Bearer {self._load_api_key()}"

        deadline = time.monotonic() + eff_timeout_s
        chunks: list[bytes] = []

        def _remaining_or_timeout() -> float:
            """Return remaining deadline seconds or raise `C4_TIMEOUT` when expired."""
            _raise_if_cancelled(cancel_event)
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise _timeout_error(eff_timeout_s)
            return remaining

        conn = self._new_connection(_sock_slice_timeout(eff_timeout_s, cancel_event))
        path = f"{self._base_path}{endpoint}"
        resp: http.client.HTTPResponse | None = None
        try:
            _raise_if_cancelled(cancel_event)
            try:
                conn.connect()
            except (TimeoutError, OSError) as exc:
                _raise_if_cancelled(cancel_event)
                raise WorkbenchError(
                    ReasonCode.DEPENDENCY_ERROR,
                    f"LLM HTTP connection error: {exc}",
                    http_status=503,
                ) from exc
            rem = _remaining_or_timeout()
            self._apply_sock_timeout(conn, _sock_slice_timeout(rem, cancel_event))
            conn.request(method, path, body=body, headers=headers)
            self._wait_readable_or_buffered(
                conn,
                None,
                deadline=deadline,
                eff_timeout_s=eff_timeout_s,
                cancel_event=cancel_event,
            )
            rem = _remaining_or_timeout()
            self._apply_sock_timeout(conn, _sock_slice_timeout(rem, cancel_event))
            resp = conn.getresponse()
            status = resp.status
            total_read = 0
            limit = max(1, int(max_read_bytes))
            while True:
                self._wait_readable_or_buffered(
                    conn,
                    resp,
                    deadline=deadline,
                    eff_timeout_s=eff_timeout_s,
                    cancel_event=cancel_event,
                )
                rem = _remaining_or_timeout()
                self._apply_sock_timeout(conn, _sock_slice_timeout(rem, cancel_event), resp)
                to_read = min(8192, limit + 1 - total_read)
                chunk = resp.read1(to_read)
                _raise_if_cancelled(cancel_event)
                if not chunk:
                    break
                if time.monotonic() > deadline:
                    raise _timeout_error(eff_timeout_s)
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
        except WorkbenchError as exc:
            if exc.reason_code == ReasonCode.C4_TIMEOUT and endpoint == "/v1/chat/completions":
                raise _server_timeout(eff_timeout_s, b"".join(chunks)) from exc
            raise
        except TimeoutError as exc:
            _raise_if_cancelled(cancel_event)
            logger.warning(
                "LLM HTTP request timed out on %s %s after %.1fs",
                method,
                endpoint,
                eff_timeout_s,
            )
            if endpoint == "/v1/chat/completions":
                raise _server_timeout(eff_timeout_s, b"".join(chunks)) from exc
            raise _timeout_error(eff_timeout_s) from exc
        except (OSError, http.client.HTTPException) as exc:
            _raise_if_cancelled(cancel_event)
            logger.warning(
                "LLM HTTP connection error on %s %s: %s",
                method,
                endpoint,
                type(exc).__name__,
            )
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"LLM HTTP connection error: {exc}",
                http_status=503,
            ) from exc
        finally:
            if resp is not None:
                resp.close()
            conn.close()

    # ------------------------------------------------------------------
    # Liveness
    # ------------------------------------------------------------------

    def health(self) -> bool:
        """Query unauthenticated loopback GET /health with short timeout.

        LM Studio / vLLM OpenAI-compatible servers expose no `/health` route (HTTP 404/405);
        in that case liveness falls back to an authenticated loopback `GET /v1/models`.
        """
        try:
            status, raw_health = self._request_bounded(
                "GET",
                "/health",
                None,
                timeout_s=3.0,
                max_read_bytes=4096,
                require_auth=False,
            )
        except WorkbenchError:
            return False
        unexpected_200 = status == 200 and b"unexpected endpoint" in raw_health.lower()
        if status in (404, 405) or unexpected_200:
            logger.debug(
                "LLM /health unavailable (HTTP %d); falling back to GET /v1/models",
                status,
            )
            try:
                self.list_models(timeout_s=3.0)
            except WorkbenchError:
                return False
            return True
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

    def list_models(self, *, timeout_s: float = 5.0) -> list[str]:
        """Query authenticated GET /v1/models and return the advertised model ids."""
        status, raw = self._request_bounded(
            "GET",
            "/v1/models",
            None,
            timeout_s=timeout_s,
            max_read_bytes=_MODELS_MAX_READ_BYTES,
            require_auth=True,
        )
        if status != 200:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"LLM /v1/models returned HTTP {status}",
                http_status=503,
            )
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "LLM /v1/models returned malformed JSON",
                http_status=503,
            ) from exc
        entries = data.get("data") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "LLM /v1/models response missing data list",
                http_status=503,
            )
        ids: list[str] = []
        for entry in entries:
            if isinstance(entry, dict):
                model_id = entry.get("id")
                if isinstance(model_id, str) and model_id:
                    ids.append(model_id)
        return ids

    def server_property(self, name: str, *, timeout_s: float = 5.0) -> str:
        """One text property the server reports on authenticated GET /props."""
        status, raw = self._request_bounded(
            "GET", "/props", None, timeout_s=timeout_s,
            max_read_bytes=_MODELS_MAX_READ_BYTES, require_auth=True,
        )
        try:
            value = json.loads(raw.decode("utf-8")).get(name) if status == 200 else None
        except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
            value = None
        if not isinstance(value, str) or not value:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"LLM /props (HTTP {status}) did not report {name}",
                http_status=503,
            )
        return value

    def server_build(self, *, timeout_s: float = 5.0) -> str:
        """The llama.cpp build the server reports."""
        return self.server_property("build_info", timeout_s=timeout_s)

    # ------------------------------------------------------------------
    # Tokenization
    # ------------------------------------------------------------------

    def _load_hf_tokenizer(self) -> Any:
        """Lazily load an optional HF ``tokenizers`` file once (no network; None if unavailable)."""
        if self._hf_tokenizer_attempted:
            return self._hf_tokenizer
        self._hf_tokenizer_attempted = True
        path = self._tokenizer_json_path
        if path is None or not path.is_file():
            return None
        try:
            import tokenizers  # type: ignore[import-not-found, import-untyped, unused-ignore]
        except ImportError:
            logger.debug("Optional `tokenizers` package unavailable; using byte estimator")
            return None
        try:
            self._hf_tokenizer = tokenizers.Tokenizer.from_file(str(path))
        except Exception as exc:  # tokenizers raises plain Exception subclasses from Rust
            logger.debug(
                "Failed to load tokenizer.json (%s); using byte estimator",
                type(exc).__name__,
            )
            self._hf_tokenizer = None
        return self._hf_tokenizer

    def _tokenize_fallback(self, text: str) -> int:
        """Estimate token count locally when server lacks /tokenize."""
        tokenizer = self._load_hf_tokenizer()
        if tokenizer is not None:
            try:
                ids = tokenizer.encode(text).ids
                self.last_tokenize_source = "hf_tokenizers"
                return len(ids)
            except Exception as exc:  # defensive: fall through to the byte estimator
                logger.debug(
                    "HF tokenizer encode failed (%s); using byte estimator",
                    type(exc).__name__,
                )
        self.last_tokenize_source = "byte_estimator"
        return max(1, (len(text.encode("utf-8")) + 2) // 3)

    def tokenize(self, text: str) -> int:
        """Invoke loopback POST /tokenize before C4 attempt (local fallback on 404/405)."""
        if self._tokenize_unsupported:
            return self._tokenize_fallback(text)
        payload = json.dumps({"content": text}, ensure_ascii=False).encode("utf-8")
        status, raw = self._request_bounded(
            "POST",
            "/tokenize",
            payload,
            timeout_s=15.0,
            max_read_bytes=_TOKENIZE_MAX_READ_BYTES,
            require_auth=True,
        )
        if status in (404, 405):
            self._tokenize_unsupported = True
            logger.debug("LLM server lacks /tokenize (HTTP %d); using local token estimate", status)
            return self._tokenize_fallback(text)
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
                self.last_tokenize_source = "server"
                return len(tokens)
            count = data.get("count")
            if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                self.last_tokenize_source = "server"
                return count
            err_field = data.get("error")
            err_msg = (
                err_field
                if isinstance(err_field, str)
                else (
                    str(err_field.get("message", ""))
                    if isinstance(err_field, dict)
                    else ""
                )
            ).lower()
            if "unexpected endpoint" in err_msg or "not found" in err_msg:
                self._tokenize_unsupported = True
                logger.debug(
                    "LLM server lacks /tokenize (HTTP 200 error); using local token estimate"
                )
                return self._tokenize_fallback(text)
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "LLM /tokenize response missing valid tokens/count",
            http_status=503,
        )

    # ------------------------------------------------------------------
    # Request overrides
    # ------------------------------------------------------------------

    def _prepare_payload(self, payload: dict[str, Any]) -> tuple[dict[str, Any], tuple[str, ...]]:
        """Deep-copy payload and apply model/thinking/GBNF overrides."""
        prepared: dict[str, Any] = copy.deepcopy(payload)
        if self.model_name:
            if prepared.get("model", self.model_name) != self.model_name:
                # The run record names the locked profile; another name would make it false.
                raise WorkbenchError(
                    ReasonCode.DEPENDENCY_ERROR,
                    "LLM_MODEL_NAME names a different model than the locked profile",
                    http_status=503,
                )
            prepared["model"] = self.model_name
        if self.gbnf_normalize:
            rf = prepared.get("response_format")
            if isinstance(rf, dict) and rf.get("type") == "json_schema":
                js = rf.get("json_schema")
                if isinstance(js, dict) and isinstance(js.get("schema"), dict):
                    js["schema"] = normalize_gbnf_schema(js["schema"])
        injected: list[str] = []
        if (
            self.disable_thinking
            and not self._extra_body_rejected
            and "chat_template_kwargs" not in prepared
        ):
            prepared["chat_template_kwargs"] = {"enable_thinking": False}
            injected.append("chat_template_kwargs")
        return prepared, tuple(injected)

    def _apply_model_overrides(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Return a deep copy of ``payload`` with ``model`` / ``chat_template_kwargs`` overrides."""
        return self._prepare_payload(payload)[0]

    def _note_extra_body_rejected(self, injected: tuple[str, ...]) -> None:
        """Disable future injected kwargs after a server rejects them with HTTP 400."""
        self._extra_body_rejected = True
        logger.info(
            "LLM server rejected injected request keys %s (HTTP 400); retrying once without them",
            ",".join(injected),
        )

    @staticmethod
    def _encode_body(payload: dict[str, Any]) -> bytes:
        """Encode JSON request payload as compact UTF-8 bytes."""
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    # ------------------------------------------------------------------
    # Non-streaming completion
    # ------------------------------------------------------------------

    def _post_chat(
        self,
        payload: dict[str, Any],
        *,
        timeout_s: float,
        transport_cap: int,
        cancel_event: threading.Event | None = None,
    ) -> tuple[int, bytes, float]:
        """POST a chat completion payload and return `(status, raw_body, elapsed_ms)`."""
        _raise_if_cancelled(cancel_event)
        body = self._encode_body(payload)
        t0 = time.perf_counter()
        status, raw = self._request_bounded(
            "POST",
            "/v1/chat/completions",
            body,
            timeout_s=timeout_s,
            max_read_bytes=transport_cap,
            require_auth=True,
            cancel_event=cancel_event,
        )
        return status, raw, (time.perf_counter() - t0) * 1000.0

    @staticmethod
    def _build_completion_result(
        data: dict[str, Any],
        raw_reply_bytes: bytes,
        finish_reason: str,
    ) -> LLMCompletionResult:
        """Assemble `LLMCompletionResult` with coerced usage counts and Inference-Lens timings."""
        raw_usage = data.get("usage")
        usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
        prompt_tokens = _safe_nonneg_int(usage.get("prompt_tokens"), 0)
        completion_tokens = _safe_nonneg_int(usage.get("completion_tokens"), 0)
        total_tokens = _safe_nonneg_int(
            usage.get("total_tokens"),
            prompt_tokens + completion_tokens,
        )

        raw_timings = data.get("timings")
        timings: dict[str, Any] = raw_timings if isinstance(raw_timings, dict) else {}
        # Zero is the protocol's unavailable timing sentinel. Wall time includes queuing.
        prefill_ms = _safe_nonneg_float(timings.get("prompt_ms"), 0.0)
        decode_ms = _safe_nonneg_float(timings.get("predicted_ms"), 0.0)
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

    def chat_completions(
        self,
        request_payload: dict[str, Any],
        *,
        timeout_s: float,
        max_read_bytes: int = 65536,
        cancel_event: threading.Event | None = None,
    ) -> LLMCompletionResult:
        """Invoke POST /v1/chat/completions with bounded HTTP read and timing capture."""
        _raise_if_cancelled(cancel_event)
        reply_cap = max(1, int(max_read_bytes))
        transport_cap = max(_CHAT_TRANSPORT_MAX_BYTES, reply_cap + 65536)
        prepared, injected = self._prepare_payload(request_payload)
        status, raw, elapsed_ms = self._post_chat(
            prepared,
            timeout_s=timeout_s,
            transport_cap=transport_cap,
            cancel_event=cancel_event,
        )
        if status == 400 and injected:
            _raise_if_cancelled(cancel_event)
            self._note_extra_body_rejected(injected)
            stripped = {k: v for k, v in prepared.items() if k not in injected}
            status, raw, elapsed_ms = self._post_chat(
                stripped,
                timeout_s=timeout_s,
                transport_cap=transport_cap,
                cancel_event=cancel_event,
            )

        if status in (408, 504):
            raise _server_timeout(timeout_s, raw)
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
        return self._build_completion_result(data, raw_reply_bytes, finish_reason)

    # ------------------------------------------------------------------
    # Streaming (SSE) latency profiling
    # ------------------------------------------------------------------

    @staticmethod
    def _handle_sse_line(line: bytes, state: _StreamState) -> None:
        """Parse one SSE line; updates ``state`` (sets ``state.done`` on ``data: [DONE]``)."""
        line = line.rstrip(b"\r")
        if not line or line.startswith(b":") or not line.startswith(b"data:"):
            return  # blank separators, comments, and event:/id:/retry: fields are ignored
        payload = line[5:].strip()
        if payload == b"[DONE]":
            state.done = True
            return
        try:
            obj = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "LLM stream returned a malformed SSE data payload",
                http_status=503,
            ) from exc
        if not isinstance(obj, dict):
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "LLM stream returned a non-object SSE data payload",
                http_status=503,
            )
        if "error" in obj:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "LLM stream reported an in-band error event",
                http_status=503,
            )
        usage = obj.get("usage")
        measured = _server_decode_rate(obj.get("timings"))
        if isinstance(usage, dict):
            state.usage_prompt_tokens = _safe_nonneg_int(
                usage.get("prompt_tokens"), state.usage_prompt_tokens
            )
            state.usage_completion_tokens = _safe_nonneg_int(
                usage.get("completion_tokens"), state.usage_completion_tokens
            )
            state.observe_usage(usage.get("completion_tokens"))
        if measured is not None:
            state.observed_tok_s = measured
        choices = obj.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            return
        choice0: dict[str, Any] = choices[0]
        raw_delta = choice0.get("delta")
        delta: dict[str, Any] = raw_delta if isinstance(raw_delta, dict) else {}
        now = time.perf_counter()
        has_token = False
        content = delta.get("content")
        if isinstance(content, str) and content:
            encoded = content.encode("utf-8")
            state.content_bytes += len(encoded)
            if state.content_bytes > state.reply_cap:
                raise WorkbenchError(
                    ReasonCode.OVERSIZE,
                    f"LLM streamed content exceeded {state.reply_cap} byte cap",
                    http_status=422,
                    context={"max_read_bytes": state.reply_cap, "bytes_read": state.content_bytes},
                )
            state.content_parts.append(encoded)
            has_token = True
        reasoning = delta.get("reasoning_content")
        if isinstance(reasoning, str) and reasoning:
            has_token = True
        if has_token:
            state.token_times.append(now)
        finish = choice0.get("finish_reason")
        if isinstance(finish, str) and finish:
            state.finish_reason = finish

    def _consume_sse_response(
        self,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
        state: _StreamState,
        *,
        deadline: float,
        eff_timeout_s: float,
        transport_cap: int,
        cancel_event: threading.Event | None,
    ) -> None:
        """Read bounded SSE chunks from `resp`, updating `state` under deadline and cancel caps."""
        buf = bytearray()
        total_read = 0
        while not state.done:
            self._wait_readable_or_buffered(
                conn,
                resp,
                deadline=deadline,
                eff_timeout_s=eff_timeout_s,
                cancel_event=cancel_event,
            )
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise _timeout_error(eff_timeout_s)
            self._apply_sock_timeout(conn, _sock_slice_timeout(remaining, cancel_event), resp)
            chunk = resp.read1(8192)
            _raise_if_cancelled(cancel_event)
            if not chunk:
                break
            if time.monotonic() > deadline:
                raise _timeout_error(eff_timeout_s)
            total_read += len(chunk)
            if total_read > transport_cap:
                raise WorkbenchError(
                    ReasonCode.OVERSIZE,
                    f"LLM HTTP stream exceeded {transport_cap} byte transport cap",
                    http_status=422,
                    context={"max_read_bytes": transport_cap, "bytes_read": total_read},
                )
            buf.extend(chunk)
            while not state.done:
                nl = buf.find(b"\n")
                if nl < 0:
                    break
                line = bytes(buf[:nl])
                del buf[: nl + 1]
                self._handle_sse_line(line, state)
            if len(buf) > _STREAM_LINE_MAX_BYTES:
                raise WorkbenchError(
                    ReasonCode.OVERSIZE,
                    f"LLM SSE line exceeded {_STREAM_LINE_MAX_BYTES} byte cap",
                    http_status=422,
                    context={"max_read_bytes": _STREAM_LINE_MAX_BYTES, "bytes_read": len(buf)},
                )
        if not state.done and buf.strip():
            self._handle_sse_line(bytes(buf), state)

    def _stream_chat_once(
        self,
        payload: dict[str, Any],
        *,
        timeout_s: float,
        reply_cap: int,
        transport_cap: int,
        cancel_event: threading.Event | None = None,
    ) -> tuple[int, StreamingProfile | None]:
        """POST one streaming completion and return ``(status, profile)``."""
        _raise_if_cancelled(cancel_event)
        eff_timeout_s = _validate_timeout(timeout_s)
        body = self._encode_body(payload)
        headers: dict[str, str] = {
            "Accept": "text/event-stream",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._load_api_key()}",
        }
        deadline = time.monotonic() + eff_timeout_s

        def _remaining_or_timeout() -> float:
            """Return remaining stream deadline seconds or raise `C4_TIMEOUT` when expired."""
            _raise_if_cancelled(cancel_event)
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise _timeout_error(eff_timeout_s)
            return remaining

        conn = self._new_connection(_sock_slice_timeout(eff_timeout_s, cancel_event))
        path = f"{self._base_path}/v1/chat/completions"
        state = _StreamState(reply_cap=reply_cap)
        resp: http.client.HTTPResponse | None = None
        try:
            _raise_if_cancelled(cancel_event)
            try:
                conn.connect()
            except (TimeoutError, OSError) as exc:
                _raise_if_cancelled(cancel_event)
                raise WorkbenchError(
                    ReasonCode.DEPENDENCY_ERROR,
                    f"LLM HTTP connection error: {exc}",
                    http_status=503,
                ) from exc
            self._apply_sock_timeout(
                conn,
                _sock_slice_timeout(_remaining_or_timeout(), cancel_event),
            )
            t_send = time.perf_counter()
            conn.request("POST", path, body=body, headers=headers)
            self._wait_readable_or_buffered(
                conn,
                None,
                deadline=deadline,
                eff_timeout_s=eff_timeout_s,
                cancel_event=cancel_event,
            )
            self._apply_sock_timeout(
                conn,
                _sock_slice_timeout(_remaining_or_timeout(), cancel_event),
            )
            resp = conn.getresponse()
            if resp.status != 200:
                self._apply_sock_timeout(
                    conn,
                    _sock_slice_timeout(_remaining_or_timeout(), cancel_event),
                    resp,
                )
                body_prefix = resp.read1(_ERROR_BODY_MAX_BYTES)
                if resp.status in (408, 504):
                    raise _server_timeout(eff_timeout_s, body_prefix)
                return resp.status, None

            self._consume_sse_response(
                conn,
                resp,
                state,
                deadline=deadline,
                eff_timeout_s=eff_timeout_s,
                transport_cap=transport_cap,
                cancel_event=cancel_event,
            )
            t_end = time.perf_counter()
        except WorkbenchError as exc:
            if exc.reason_code == ReasonCode.C4_TIMEOUT and state.observed_tok_s is not None:
                raise _timeout_error(eff_timeout_s, state.observed_tok_s) from exc
            raise
        except TimeoutError as exc:
            _raise_if_cancelled(cancel_event)
            logger.warning("LLM streaming request timed out after %.1fs", eff_timeout_s)
            raise _timeout_error(eff_timeout_s, state.observed_tok_s) from exc
        except (OSError, http.client.HTTPException) as exc:
            _raise_if_cancelled(cancel_event)
            logger.warning("LLM streaming connection error: %s", type(exc).__name__)
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"LLM HTTP connection error: {exc}",
                http_status=503,
            ) from exc
        finally:
            if resp is not None:
                resp.close()
            conn.close()

        return 200, self._build_profile(state, t_send=t_send, t_end=t_end)

    @staticmethod
    def _build_profile(state: _StreamState, *, t_send: float, t_end: float) -> StreamingProfile:
        """Compute TTFT, ITL percentiles, and decode tok/s from accumulated SSE state."""
        times = state.token_times
        total_ms = max(0.0, (t_end - t_send) * 1000.0)
        ttft_ms = max(0.0, (times[0] - t_send) * 1000.0) if times else total_ms
        itls = sorted((b - a) * 1000.0 for a, b in zip(times, times[1:], strict=False))
        itl_mean = sum(itls) / len(itls) if itls else 0.0
        completion_tokens = (
            state.usage_completion_tokens if state.usage_completion_tokens >= 0 else len(times)
        )
        span_s = (times[-1] - times[0]) if len(times) > 1 else 0.0
        decode_tok_s = state.observed_tok_s
        if decode_tok_s is None:
            decode_tok_s = (
                (state.usage_completion_tokens - 1) / span_s
                if state.usage_completion_tokens > 1 and span_s > 0 else 0.0
            )
        finish_reason = state.finish_reason or ("stop" if state.done else "incomplete")
        return StreamingProfile(
            ttft_ms=ttft_ms,
            itl_ms_mean=itl_mean,
            itl_ms_p50=_percentile(itls, 50.0),
            itl_ms_p95=_percentile(itls, 95.0),
            decode_tok_s=decode_tok_s,
            total_ms=total_ms,
            completion_chunks=len(times),
            prompt_tokens=max(0, state.usage_prompt_tokens),
            completion_tokens=completion_tokens,
            finish_reason=finish_reason,
            raw_bytes=b"".join(state.content_parts),
            completion_tokens_estimated=state.usage_completion_tokens < 0,
        )

    def profile_streaming_call(
        self,
        request_payload: dict[str, Any],
        *,
        timeout_s: float,
        max_read_bytes: int = 65536,
        cancel_event: threading.Event | None = None,
    ) -> StreamingProfile:
        """Stream one completion over SSE and measure TTFT / ITL / decode rate.

        Applies the same model/thinking overrides and single HTTP-400 retry without
        injected keys as :meth:`chat_completions`. Content bytes are capped by
        ``max_read_bytes`` (OVERSIZE); the SSE transport is capped at
        ``max(128 KiB, 64 * max_read_bytes)`` bytes and 128 KiB per SSE line.
        """
        _raise_if_cancelled(cancel_event)
        reply_cap = max(1, int(max_read_bytes))
        transport_cap = max(_CHAT_TRANSPORT_MAX_BYTES, reply_cap * _STREAM_TRANSPORT_MULTIPLIER)
        prepared, injected = self._prepare_payload(request_payload)
        prepared["stream"] = True
        prepared["stream_options"] = {"include_usage": True}
        status, profile = self._stream_chat_once(
            prepared,
            timeout_s=timeout_s,
            reply_cap=reply_cap,
            transport_cap=transport_cap,
            cancel_event=cancel_event,
        )
        if status == 400 and injected:
            _raise_if_cancelled(cancel_event)
            self._note_extra_body_rejected(injected)
            stripped = {k: v for k, v in prepared.items() if k not in injected}
            status, profile = self._stream_chat_once(
                stripped,
                timeout_s=timeout_s,
                reply_cap=reply_cap,
                transport_cap=transport_cap,
                cancel_event=cancel_event,
            )
        if status in (401, 403):
            logger.warning("LLM streaming auth failure (HTTP %d)", status)
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"LLM authentication failed (HTTP {status})",
                http_status=503,
            )
        if status != 200 or profile is None:
            logger.warning("LLM streaming /v1/chat/completions returned unexpected HTTP %d", status)
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"LLM /v1/chat/completions (stream) returned HTTP {status}",
                http_status=503,
            )
        return profile
