"""Loopback-only FastAPI Control Plane (`127.0.0.1:8000`) implementing all 21 routes (Layer 4).

Enforces:
- Strict loopback-only `bind_host` validation (`127.0.0.1`, `localhost`, `::1`).
- Start-up integrity verification (`startup_check.run_startup_check`) via FastAPI `lifespan`.
- Public `GET /health` with honest `[MOCKED]` / `[LIVE]` adapter, `rsigma`, and token flags.
- Constant-time (`hmac.compare_digest`) owner-only bearer token auth on all 20 `/v1/*` routes
  (`401` missing/malformed, `403` invalid token).
- Uniform `ErrorResponse` JSON envelope for every `WorkbenchError`.
- Deny-all `Content-Security-Policy` HTTP header on `GET /v1/jobs/{job_id}/report`.
"""

from __future__ import annotations

import hmac
import json
import logging
import math
import os
import threading
import urllib.parse
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, nullcontext
from dataclasses import dataclass, field
from typing import Any, Literal

from fastapi import Depends, FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from parser_repair import PACKAGE_VERSION
from parser_repair.adapters.base import ESAdapter, LLMAdapter
from parser_repair.api.models import (
    AckRequest,
    AckResponse,
    ActivateRequest,
    ActivationResponse,
    ApprovalResponse,
    ApproveRequest,
    BackupRequest,
    BackupResponse,
    BaselineApprovalRequest,
    BaselineApprovalResponse,
    CreateJobRequest,
    DeleteExpiredRequest,
    DeleteExpiredResponse,
    ExportEvidenceResponse,
    HealthResponse,
    JobDetailResponse,
    JobListResponse,
    JobSummaryResponse,
    MetricsResponse,
    OracleUpdateRequest,
    OracleUpdateResponse,
    ReAttemptRequest,
    ReconcileRequest,
    ReconcileResponse,
    RejectRequest,
    RestoreRequest,
    RevokeRequest,
    RevokeResponse,
    ScanRequest,
    ScanResponse,
    StatusResponse,
)
from parser_repair.config import WorkbenchConfig
from parser_repair.core import (
    backup,
    c1_monitor,
    c2_store,
    c8_report,
    c9_release,
    control_plane,
    evidence_export,
    reconcile,
    startup_check,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database, JobRow
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import SchemaRegistry, check_json_depth
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_LOOPBACK_HOST_HEADER_NAMES: frozenset[str] = frozenset({"127.0.0.1", "localhost", "[::1]"})
MAX_HTTP_BODY_BYTES: int = 1_048_576  # 1 MiB
MAX_API_JSON_DEPTH: int = 64
_REPORT_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": c8_report.CSP_HEADER,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

_ErrorTuple = tuple[int, str, str]


def _is_allowed_loopback_host_header(
    raw_host: bytes,
    *,
    allow_testserver: bool = False,
) -> bool:
    """Validate that HTTP `Host` strictly targets loopback (or `testserver` if allowed)."""
    try:
        host_text = raw_host.decode("ascii")
    except UnicodeDecodeError:
        return False
    if not host_text or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in host_text):
        return False
    low = host_text.lower()
    if low.startswith("["):
        end_bracket = low.find("]")
        if end_bracket == -1:
            return False
        host_part = low[: end_bracket + 1]
        rest = low[end_bracket + 1 :]
        if host_part != "[::1]":
            return False
        if not rest:
            return True
        return bool(rest.startswith(":") and rest[1:].isdigit())
    if ":" in low:
        host_part, port_part = low.split(":", 1)
        if not port_part.isdigit():
            return False
    else:
        host_part = low
    if allow_testserver and host_part == "testserver":
        return True
    return host_part in _LOOPBACK_HOST_HEADER_NAMES


def _exceeds_api_json_depth(text: str, max_depth: int = MAX_API_JSON_DEPTH) -> bool:
    """Delegate JSON nesting-depth validation to the shared Layer-0 `schemas.check_json_depth`."""
    try:
        check_json_depth(text, max_depth=max_depth)
    except WorkbenchError:
        return True
    return False


def _reject_non_finite_constant(token: str) -> Any:
    """Reject `NaN`, `Infinity`, and `-Infinity` JSON constants."""
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def _parse_finite_api_float(token: str) -> float:
    """Parse a JSON float token and reject non-finite overflow values."""
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("Non-finite JSON float rejected")
    return val


def _contains_nul_byte(obj: Any) -> bool:
    """Return True if any string key or value inside `obj` contains a NUL byte."""
    if isinstance(obj, str):
        return "\x00" in obj
    if isinstance(obj, list):
        return any(_contains_nul_byte(item) for item in obj)
    if isinstance(obj, dict):
        return any(
            (isinstance(k, str) and "\x00" in k) or _contains_nul_byte(v)
            for k, v in obj.items()
        )
    return False


def _validate_bearer_headers_raw(
    auth_values: list[bytes],
    token_loader: Callable[[], str],
) -> None:
    """Enforce strict single-header, single-space, byte-safe constant-time Bearer auth."""
    if len(auth_values) != 1:
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "Missing or duplicate Authorization header",
            http_status=401,
        )
    raw_auth = auth_values[0]
    if not raw_auth.startswith(b"Bearer "):
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "Missing bearer token",
            http_status=401,
        )
    raw_token = raw_auth[len(b"Bearer ") :]
    if not raw_token or not raw_token.strip():
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "Missing bearer token",
            http_status=401,
        )
    if (
        raw_token[0] in (0x20, 0x09)
        or raw_token[-1] in (0x20, 0x09)
        or any(b < 0x20 or b == 0x7F for b in raw_token)
    ):
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "Malformed bearer token",
            http_status=401,
        )
    expected = token_loader()
    if not hmac.compare_digest(raw_token, expected.encode("utf-8")):
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "Invalid bearer token",
            http_status=403,
        )


async def _send_json_error(
    send: Send,
    *,
    status_code: int,
    reason_code: str,
    detail: str,
) -> None:
    """Emit a uniform structured JSON error response directly over ASGI `send`."""
    payload = json.dumps(
        {
            "reason_code": reason_code,
            "detail": detail,
            "http_status": status_code,
        },
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(payload)).encode("ascii")),
                (b"cache-control", b"no-store"),
                (b"x-content-type-options", b"nosniff"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": payload, "more_body": False})


class _WorkbenchSecurityMiddleware:
    """Pure ASGI security boundary enforcing Host, Auth, 1 MiB cap, strict JSON & 500 mask."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        token_loader: Callable[[], str],
        approval_loader: Callable[[], str] | None = None,
        allow_testserver: bool = False,
    ) -> None:
        """Initialize the ASGI security middleware wrapper."""
        self.app = app
        self._token_loader = token_loader
        self._approval_loader = approval_loader or token_loader
        self._allow_testserver = allow_testserver

    def _validate_host(self, raw_headers: list[tuple[bytes, bytes]]) -> _ErrorTuple | None:
        """Verify exactly one allowed loopback `Host` header is present."""
        host_vals = [v for k, v in raw_headers if k.lower() == b"host"]
        if len(host_vals) != 1 or not _is_allowed_loopback_host_header(
            host_vals[0],
            allow_testserver=self._allow_testserver,
        ):
            return (400, ReasonCode.SCHEMA_VIOLATION.value, "Invalid or non-loopback Host header")
        return None

    def _validate_auth(
        self,
        path: str,
        raw_headers: list[tuple[bytes, bytes]],
    ) -> _ErrorTuple | None:
        """Enforce pre-body Bearer authentication on every `/v1/*` route."""
        if path != "/v1" and not path.startswith("/v1/"):
            return None
        auth_vals = [v for k, v in raw_headers if k.lower() == b"authorization"]
        try:
            loader = (
                self._approval_loader if control_plane.approval_route(path) else self._token_loader
            )
            _validate_bearer_headers_raw(auth_vals, loader)
        except WorkbenchError as exc:
            return (exc.http_status, exc.reason_code.value, exc.detail)
        return None

    @staticmethod
    def _validate_query_string(raw_qs: bytes) -> _ErrorTuple | None:
        """Reject raw or percent-encoded NUL bytes and invalid UTF-8 in query strings."""
        if b"\x00" in raw_qs:
            return (
                422,
                ReasonCode.SCHEMA_VIOLATION.value,
                "Query string contains disallowed NUL byte",
            )
        if not raw_qs:
            return None
        try:
            decoded_qs = urllib.parse.unquote(raw_qs.decode("utf-8"))
        except UnicodeDecodeError:
            return (422, ReasonCode.SCHEMA_VIOLATION.value, "Invalid UTF-8 in query string")
        if "\x00" in decoded_qs:
            return (
                422,
                ReasonCode.SCHEMA_VIOLATION.value,
                "Query string contains disallowed NUL byte",
            )
        return None

    @staticmethod
    def _validate_content_length(
        raw_headers: list[tuple[bytes, bytes]],
    ) -> tuple[bool, _ErrorTuple | None]:
        """Validate `Content-Length` headers and enforce the 1 MiB body size cap."""
        cl_vals = [v for k, v in raw_headers if k.lower() == b"content-length"]
        if len(cl_vals) > 1:
            return (
                False,
                (
                    400,
                    ReasonCode.SCHEMA_VIOLATION.value,
                    "Multiple Content-Length headers rejected",
                ),
            )
        if len(cl_vals) == 0:
            return (False, None)
        try:
            cl_int = int(cl_vals[0].decode("ascii").strip())
        except (UnicodeDecodeError, ValueError):
            return (
                False,
                (400, ReasonCode.SCHEMA_VIOLATION.value, "Invalid Content-Length header"),
            )
        if cl_int < 0:
            return (
                False,
                (400, ReasonCode.SCHEMA_VIOLATION.value, "Invalid Content-Length header"),
            )
        if cl_int > MAX_HTTP_BODY_BYTES:
            return (
                False,
                (
                    413,
                    ReasonCode.OVERSIZE.value,
                    f"Request body exceeds maximum allowed {MAX_HTTP_BODY_BYTES} bytes",
                ),
            )
        return (True, None)

    @staticmethod
    def _validate_json_body(body_bytes: bytes) -> _ErrorTuple | None:
        """Enforce UTF-8, bounded nesting depth, strict finite JSON, and zero NUL bytes."""
        if not body_bytes:
            return None
        try:
            body_text = body_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return (422, ReasonCode.SCHEMA_VIOLATION.value, "Request body is not valid UTF-8")
        if _exceeds_api_json_depth(body_text, MAX_API_JSON_DEPTH):
            return (
                422,
                ReasonCode.SCHEMA_VIOLATION.value,
                "Request JSON exceeds maximum allowed nesting depth",
            )
        try:
            parsed_body = json.loads(
                body_text,
                parse_constant=_reject_non_finite_constant,
                parse_float=_parse_finite_api_float,
            )
        except (ValueError, RecursionError):
            return (
                422,
                ReasonCode.SCHEMA_VIOLATION.value,
                "Request body must be valid strict JSON without NaN or Infinity",
            )
        if _contains_nul_byte(parsed_body):
            return (
                422,
                ReasonCode.SCHEMA_VIOLATION.value,
                "Request body contains disallowed NUL byte",
            )
        return None

    async def _buffer_and_validate_body(
        self,
        receive: Receive,
    ) -> tuple[bytes | None, bool, _ErrorTuple | None]:
        """Stream-read request body enforcing the 1 MiB cap and strict JSON validation."""
        chunks: list[bytes] = []
        total_bytes = 0
        while True:
            msg = await receive()
            if msg.get("type") == "http.disconnect":
                return (None, True, None)
            chunk = bytes(msg.get("body", b""))
            if chunk:
                total_bytes += len(chunk)
                if total_bytes > MAX_HTTP_BODY_BYTES:
                    return (
                        None,
                        False,
                        (
                            413,
                            ReasonCode.OVERSIZE.value,
                            f"Request body exceeds maximum allowed {MAX_HTTP_BODY_BYTES} bytes",
                        ),
                    )
                chunks.append(chunk)
            if not msg.get("more_body", False):
                break
        body_bytes = b"".join(chunks)
        err = self._validate_json_body(body_bytes)
        if err is not None:
            return (None, False, err)
        return (body_bytes, False, None)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Apply loopback Host, auth, query, body-cap, JSON, and 500-mask checks per request."""
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        raw_headers: list[tuple[bytes, bytes]] = list(scope.get("headers", []))
        for err in (
            self._validate_host(raw_headers),
            self._validate_auth(str(scope.get("path", "")), raw_headers),
            self._validate_query_string(bytes(scope.get("query_string", b""))),
        ):
            if err is not None:
                await _send_json_error(send, status_code=err[0], reason_code=err[1], detail=err[2])
                return

        has_cl, cl_err = self._validate_content_length(raw_headers)
        if cl_err is not None:
            await _send_json_error(
                send, status_code=cl_err[0], reason_code=cl_err[1], detail=cl_err[2]
            )
            return

        method = str(scope.get("method", "GET")).upper()
        downstream_receive = receive
        if method in ("POST", "PUT", "PATCH") or has_cl:
            body_bytes, disconnected, body_err = await self._buffer_and_validate_body(receive)
            if disconnected:
                return
            if body_err is not None:
                await _send_json_error(
                    send, status_code=body_err[0], reason_code=body_err[1], detail=body_err[2]
                )
                return

            buffered = body_bytes if body_bytes is not None else b""
            body_sent = False

            async def _replay_receive() -> Message:
                """Replay buffered HTTP body once, then delegate disconnect events upstream."""
                nonlocal body_sent
                if not body_sent:
                    body_sent = True
                    return {"type": "http.request", "body": buffered, "more_body": False}
                return await receive()

            downstream_receive = _replay_receive

        response_started = False

        async def _tracked_send(message: Message) -> None:
            """Track whether response headers were already transmitted before an error."""
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, downstream_receive, _tracked_send)
        except Exception as exc:
            logger.error("Unhandled ASGI exception (%s)", exc.__class__.__name__)
            if not response_started:
                await _send_json_error(
                    send,
                    status_code=500,
                    reason_code=ReasonCode.DEPENDENCY_ERROR.value,
                    detail="Internal server error",
                )
            else:
                raise


def _default_es_adapter(config: WorkbenchConfig) -> ESAdapter:
    """Build the default local ES adapter via `control_plane.build_local_adapters`."""
    return control_plane.build_local_adapters(config)[0]


def _default_llm_adapter(config: WorkbenchConfig) -> LLMAdapter:
    """Build the default local LLM adapter via `control_plane.build_local_adapters`."""
    return control_plane.build_local_adapters(config)[1]


@dataclass
class _ApiState:
    """Shared runtime dependencies and mutable startup alarm latch for API route groups."""

    cfg: WorkbenchConfig
    schemas: SchemaRegistry
    db: Database
    cas: CASStore
    outbox: OutboxWriter
    es_adapter: ESAdapter
    es_read: ESReadClient
    llm_adapter: LLMAdapter
    rsigma: RSigmaRunner
    worker: RepairWorker
    db_init_error: str | None
    startup_refuse_run: bool
    allow_test_faults: bool = False
    execution_lock: threading.Lock = field(default_factory=threading.Lock)

    def adapter_mode(self) -> Literal["live", "mock"]:
        """Return honest effective adapter mode (`mock` if any active adapter is simulated)."""
        return control_plane.adapter_mode_for(
            self.cfg,
            es_read=self.es_read,
            llm=self.llm_adapter,
        )

    def rsigma_mode(self) -> Literal["live", "mock"]:
        """Return honest effective `rsigma` execution mode."""
        return control_plane.rsigma_mode_for(self.cfg)

    def load_expected_token(self) -> str:
        """Validate permissions and read the loopback API bearer token."""
        return control_plane.load_api_bearer_token(self.cfg)

    def load_approval_token(self) -> str:
        """Read the approval credential for receipt and bootstrap sign-off."""
        return control_plane.load_api_bearer_token(self.cfg, approval=True)

    def require_bearer_auth(self, request: Request) -> None:
        """FastAPI dependency enforcing strict Bearer token validation on `/v1/*` routes."""
        raw_headers = request.scope.get("headers", [])
        auth_vals = [bytes(v) for k, v in raw_headers if bytes(k).lower() == b"authorization"]
        loader = (
            self.load_approval_token
            if control_plane.approval_route(request.url.path)
            else self.load_expected_token
        )
        _validate_bearer_headers_raw(auth_vals, loader)

    def poll_queue(self, stop: threading.Event) -> None:
        """Process persisted jobs using the same adapters as the API until shutdown."""
        while not stop.wait(0.5):
            try:
                with self.execution_lock:
                    if stop.is_set():
                        return
                    if self.db.list_jobs(state="queued", limit=1):
                        self.worker.run_once()
            except WorkbenchError as exc:
                if exc.reason_code not in {ReasonCode.SESSION_LOCKED, ReasonCode.REFUSE_RUN}:
                    logger.error("Queue poll failed (%s)", exc.reason_code.value)
            except Exception:
                logger.exception("Queue poll failed")

    def build_job_detail(self, job: JobRow) -> JobDetailResponse:
        """Project a `JobRow` into a `JobDetailResponse` via indexed SQLite lookups."""
        detail = control_plane.build_job_detail_dict(
            self.db,
            self.outbox,
            self.cas,
            job.job_id,
            config=self.cfg,
            job=job,
        )
        return JobDetailResponse(**detail)


def _install_exception_handlers(app: FastAPI) -> None:
    """Register uniform JSON exception handlers that never echo raw request inputs."""

    @app.exception_handler(WorkbenchError)
    async def _handle_workbench_error(_request: Request, exc: WorkbenchError) -> JSONResponse:
        """Serialize a domain `WorkbenchError` into its uniform JSON error envelope."""
        return JSONResponse(status_code=exc.http_status, content=exc.to_dict())

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        _request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        """Serialize 422 validation errors while stripping submitted `input` payloads."""
        sanitized_errors: list[dict[str, Any]] = []
        for err in exc.errors():
            clean: dict[str, Any] = {}
            for k, v in err.items():
                if k == "input":
                    continue
                if k == "ctx" and isinstance(v, dict):
                    clean[k] = {
                        str(ck): (
                            cv
                            if isinstance(cv, (str, int, float, bool, type(None)))
                            else str(cv)
                        )
                        for ck, cv in v.items()
                    }
                else:
                    clean[k] = v
            sanitized_errors.append(clean)
        return JSONResponse(
            status_code=422,
            content={
                "reason_code": ReasonCode.SCHEMA_VIOLATION.value,
                "detail": "Request validation failed",
                "http_status": 422,
                "errors": sanitized_errors,
            },
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        """Return a sanitized 500 JSON envelope without leaking stack traces."""
        logger.error("Unhandled route exception (%s)", exc.__class__.__name__)
        return JSONResponse(
            status_code=500,
            content={
                "reason_code": ReasonCode.DEPENDENCY_ERROR.value,
                "detail": "Internal server error",
                "http_status": 500,
            },
        )


def _register_health_routes(app: FastAPI, state: _ApiState) -> None:
    """Register routes 1-3: public `/health`, authenticated `/v1/status`, and `/v1/metrics`."""

    @app.get("/health", response_model=HealthResponse)
    def get_health(request: Request, response: Response) -> HealthResponse:
        """Report SQLite, bearer-token, ES, LLM, and alarm health with honest mode banner."""
        sqlite_ok = state.db_init_error is None
        head_seq = 0
        refuse_run = state.startup_refuse_run or (state.db_init_error is not None)
        if sqlite_ok:
            try:
                head_seq, _ = state.db.get_chain_head()
                refuse_run = refuse_run or state.outbox.get_system_alarm_state().refuse_run
            except Exception as exc:
                logger.error("Health check SQLite probe failed (%s)", exc.__class__.__name__)
                sqlite_ok = False
                refuse_run = True

        try:
            state.load_expected_token()
            api_token_ok = True
        except WorkbenchError:
            api_token_ok = False

        # Detailed probes may launch Docker or call a model endpoint. Only an
        # authenticated request may trigger those operations in a deployed stack.
        external = state.cfg.adapter_mode == "live" or state.cfg.use_http_mock_llm
        probe = not external or "authorization" in request.headers
        if external and probe:
            state.require_bearer_auth(request)
        eval_es_ok = bool(state.es_read.health("eval-es")) if probe else None
        sandbox_es_ok = bool(state.es_read.health("sandbox-es")) if probe else None
        llm_ok = bool(state.llm_adapter.health()) if probe else None
        healthy = (
            sqlite_ok and api_token_ok and not refuse_run
            and False not in (eval_es_ok, sandbox_es_ok, llm_ok)
        )
        amode = state.adapter_mode()
        rmode = state.rsigma_mode()
        banner = (
            "[MOCKED] Tier 1 simulated adapters active"
            if (amode == "mock" or rmode == "mock")
            else "[LIVE] Local hardware adapters active"
        )
        if not healthy:
            response.status_code = 503
        return HealthResponse(
            status="ok" if healthy else "degraded",
            adapter_mode=amode,
            rsigma_mode=rmode,
            sqlite_ok=sqlite_ok,
            api_token_ok=api_token_ok,
            chain_head_seq=head_seq,
            refuse_run=refuse_run,
            eval_es_ok=eval_es_ok,
            sandbox_es_ok=sandbox_es_ok,
            llm_ok=llm_ok,
            display_banner=banner,
        )

    @app.get(
        "/v1/status",
        response_model=StatusResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def get_status() -> StatusResponse:
        """Return active stream, queue depth, chain head, and open alarm status."""
        status_dict, _ = control_plane.compute_status_and_metrics(
            state.db,
            state.outbox,
            state.cfg,
            es_read=state.es_read,
            llm=state.llm_adapter,
            include_metrics=False,
            extra_refuse_run=state.startup_refuse_run,
        )
        return StatusResponse(**status_dict)

    @app.get(
        "/v1/metrics",
        response_model=MetricsResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def get_metrics() -> MetricsResponse:
        """Return Inference-Lens TTFT/ITL percentiles and gate pass-rate telemetry."""
        _, metrics_dict = control_plane.compute_status_and_metrics(
            state.db,
            state.outbox,
            state.cfg,
            es_read=state.es_read,
            llm=state.llm_adapter,
            include_metrics=True,
            extra_refuse_run=state.startup_refuse_run,
        )
        return MetricsResponse(**metrics_dict)


def _register_scan_and_submit_routes(app: FastAPI, state: _ApiState) -> None:
    """Register routes 4-5: drift scan and repair job submission."""

    @app.post(
        "/v1/scan",
        response_model=ScanResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_scan(req: ScanRequest, response: Response) -> ScanResponse:
        """Scan an event batch for parser drift and materialize C2 case bundles."""
        control_plane.resolve_sigma_rules_path(state.cfg, req.sigma_rules_path)
        res = c1_monitor.scan_batch(
            stream=req.stream,
            pipeline_id=req.pipeline_id,
            events=req.events,
            oracle=req.oracle,
            es_read=state.es_read,
            db=state.db,
            cas=state.cas,
            outbox=state.outbox,
            schemas=state.schemas,
            config=state.cfg,
            base_pipeline_override=req.base_pipeline_override,
        )
        control_plane.materialize_scan_case_bundles(
            scan_result=res,
            stream=req.stream,
            pipeline_id=req.pipeline_id,
            events=req.events,
            oracle=req.oracle,
            old_events=req.old_events,
            index_mapping=req.index_mapping,
            sigma_rules_path=req.sigma_rules_path,
            base_pipeline_override=req.base_pipeline_override,
            es_read=state.es_read,
            cas=state.cas,
            config=state.cfg,
        )
        if res.reason_code == ReasonCode.ES_ERROR:
            response.status_code = 503
        return ScanResponse(
            case_ids=res.case_ids,
            incident_digests=res.incident_digests,
            incidents_count=len(res.incidents),
            reason_code=res.reason_code.value if res.reason_code is not None else None,
        )

    @app.post(
        "/v1/jobs",
        response_model=JobDetailResponse,
        status_code=202,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_jobs(req: CreateJobRequest, response: Response) -> JobDetailResponse:
        """Enqueue a repair job (202) or execute synchronously when `run_immediately=True`."""
        manual_bytes = (
            control_plane.encode_manual_patch_bytes(req.manual_patch_json)
            if req.method == "manual"
            else None
        )
        with state.execution_lock if req.run_immediately else nullcontext():
            job = control_plane.submit_job(
                case_id=req.case_id,
                stream=req.stream,
                method=req.method,
                mode=req.mode,
                manual_bytes=manual_bytes,
                run_immediately=req.run_immediately,
                db=state.db,
                outbox=state.outbox,
                worker=state.worker,
                config=state.cfg,
                extra_refuse_run=state.startup_refuse_run,
            )
        response.status_code = 201 if req.run_immediately else 202
        return state.build_job_detail(job)


def _register_job_query_routes(app: FastAPI, state: _ApiState) -> None:
    """Register routes 6-8: job list, single-job detail, and job re-attempt."""

    @app.get(
        "/v1/jobs",
        response_model=JobListResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def list_jobs(
        state_filter: str | None = Query(default=None, alias="state"),
        case_id: str | None = Query(default=None),
        method: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
    ) -> JobListResponse:
        """List repair jobs with optional state, case_id, method, and pagination filters."""
        with state.db.read_conn() as rconn:
            rows = state.db.list_jobs(
                state=state_filter,
                case_id=case_id,
                method=method,
                limit=limit,
                offset=offset,
                conn=rconn,
            )
            total = state.db.count_jobs(
                state=state_filter,
                case_id=case_id,
                method=method,
                conn=rconn,
            )
        summaries = [
            JobSummaryResponse(
                job_id=r.job_id,
                stream=r.stream,
                case_id=r.case_id,
                method=r.method,
                mode=r.mode,
                state=r.state,
                reason_code=r.reason_code,
                queued_at=r.queued_at,
            )
            for r in rows
        ]
        return JobListResponse(jobs=summaries, total=total)

    @app.get(
        "/v1/jobs/{job_id}",
        response_model=JobDetailResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def get_job(job_id: str) -> JobDetailResponse:
        """Fetch full detail for a single job identifier."""
        detail = control_plane.build_job_detail_dict(
            state.db, state.outbox, state.cas, job_id, config=state.cfg
        )
        return JobDetailResponse(**detail)

    @app.post(
        "/v1/jobs/{job_id}/re-attempt",
        response_model=JobDetailResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_re_attempt(
        job_id: str,
        response: Response,
        req: ReAttemptRequest | None = None,
    ) -> JobDetailResponse:
        """Void latest receipt and queue (202) or execute (200) attempt `k + 1`."""
        effective = req if req is not None else ReAttemptRequest()
        manual_bytes = control_plane.encode_manual_patch_bytes(effective.manual_patch_json)
        updated = state.worker.re_attempt(
            job_id,
            run_immediately=effective.run_immediately,
            manual_patch_bytes=manual_bytes,
        )
        response.status_code = 200 if effective.run_immediately else 202
        return state.build_job_detail(updated)


def _register_job_routes(app: FastAPI, state: _ApiState) -> None:
    """Register routes 4-8: scan, job submit/list/detail, and job re-attempt."""
    _register_scan_and_submit_routes(app, state)
    _register_job_query_routes(app, state)


def _register_review_routes(app: FastAPI, state: _ApiState) -> None:
    """Register routes 9-12: approve, reject, activate, and baseline approval."""

    @app.post(
        "/v1/jobs/{job_id}/approve",
        response_model=ApprovalResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_approve(job_id: str, req: ApproveRequest) -> ApprovalResponse:
        """Approve a passing `EvidenceReceipt v1` after verifying live digests."""
        result = control_plane.approve_job_receipt(
            job_id=job_id,
            receipt_sha256=req.receipt_sha256,
            approver=req.approver,
            db=state.db,
            cas=state.cas,
            outbox=state.outbox,
            schemas=state.schemas,
            es_read=state.es_read,
            config=state.cfg,
        )
        return ApprovalResponse(**result)

    @app.post(
        "/v1/jobs/{job_id}/reject",
        response_model=JobDetailResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_reject(job_id: str, req: RejectRequest) -> JobDetailResponse:
        """Reject an `awaiting_review` job and record the operator decision."""
        c8_report.reject_job(
            job_id=job_id,
            operator=req.operator,
            reason=req.reason,
            db=state.db,
            outbox=state.outbox,
            config=state.cfg,
        )
        detail = control_plane.build_job_detail_dict(
            state.db, state.outbox, state.cas, job_id, config=state.cfg
        )
        return JobDetailResponse(**detail)

    @app.post(
        "/v1/jobs/{job_id}/activate",
        response_model=ActivationResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_activate(job_id: str, req: ActivateRequest) -> ActivationResponse:
        """Activate an approved job onto `sandbox-es` via the sole C9 chokepoint."""
        result = control_plane.activate_approved_job(
            job_id=job_id,
            pipeline_id=req.pipeline_id,
            es_adapter=state.es_adapter,
            es_read=state.es_read,
            db=state.db,
            cas=state.cas,
            outbox=state.outbox,
            schemas=state.schemas,
            config=state.cfg,
        )
        return ActivationResponse(**result)

    @app.post(
        "/v1/approvals/baseline",
        response_model=BaselineApprovalResponse,
        status_code=201,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_approve_baseline(req: BaselineApprovalRequest) -> BaselineApprovalResponse:
        """Record a Git-pinned baseline `ApprovalRecord v1` and seed activation seq=1."""
        approval_doc, approval_sha, parser_sha = c8_report.approve_baseline(
            stream=req.stream,
            parser_pipeline=req.parser_pipeline,
            package_version=req.package_version,
            git_commit=req.git_commit,
            approver=req.approver,
            db=state.db,
            cas=state.cas,
            outbox=state.outbox,
            schemas=state.schemas,
            config=state.cfg,
        )
        latest = state.db.get_latest_active_activation(req.stream, require_unrevoked=False)
        return BaselineApprovalResponse(
            approval_sha256=approval_sha,
            parser_sha256=parser_sha,
            report_sha256=str(approval_doc["report_sha256"]),
            seeded_activation_seq=latest.seq if latest is not None else None,
        )


def _register_release_recovery_routes(app: FastAPI, state: _ApiState) -> None:
    """Register routes 13-15: monotonic restore, approval revoke, and alarm ack."""

    @app.post(
        "/v1/restore",
        response_model=ActivationResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_restore(req: RestoreRequest) -> ActivationResponse:
        """Monotonically restore a stream to its previous valid approved parser."""
        outcome = c9_release.restore_stream(
            stream=req.stream,
            pipeline_id=req.pipeline_id,
            reason_code=ReasonCode(req.reason_code),
            operator=req.operator,
            es_adapter=state.es_adapter,
            es_read=state.es_read,
            db=state.db,
            cas=state.cas,
            outbox=state.outbox,
            schemas=state.schemas,
            config=state.cfg,
        )
        return ActivationResponse(
            ok=outcome.ok,
            stream=outcome.stream,
            seq=outcome.seq,
            parser_sha256=outcome.parser_sha256,
            manifest_sha256=outcome.manifest_sha256,
            state="restored",
            reason_code=outcome.reason_code.value if outcome.reason_code is not None else None,
            reinstalled_prior_sha256=outcome.reinstalled_prior_sha256,
        )

    @app.post(
        "/v1/revoke",
        response_model=RevokeResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_revoke(req: RevokeRequest) -> RevokeResponse:
        """Revoke an approval record and latch `refuse_run` if active on a stream."""
        _, rev_sha, triggered = c8_report.revoke_approval(
            approval_sha256=req.approval_sha256,
            revoked_by=req.revoked_by,
            reason=req.reason,
            db=state.db,
            cas=state.cas,
            outbox=state.outbox,
            schemas=state.schemas,
            config=state.cfg,
        )
        return RevokeResponse(
            revocation_sha256=rev_sha,
            approval_sha256=req.approval_sha256,
            triggered_refuse_run=triggered,
        )

    @app.post(
        "/v1/ack",
        response_model=AckResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_ack(req: AckRequest) -> AckResponse:
        """Acknowledge system alarms after fail-closed multi-stream integrity checks."""
        resolved_streams_map = control_plane.resolve_ack_stream_map(
            stream=req.stream,
            pipeline_id=req.pipeline_id,
            db=state.db,
            config=state.cfg,
            explicit_map=req.streams_to_pipelines,
        )
        ack_res = c9_release.ack_alarms(
            stream=req.stream,
            pipeline_id=req.pipeline_id,
            reason=req.reason,
            operator=req.operator,
            es_read=state.es_read,
            db=state.db,
            cas=state.cas,
            outbox=state.outbox,
            config=state.cfg,
            streams_to_pipelines=resolved_streams_map,
        )
        if bool(ack_res["acked"]) and not bool(ack_res["refuse_run"]):
            state.startup_refuse_run = False
        return AckResponse(
            acked=bool(ack_res["acked"]),
            refuse_run=bool(ack_res["refuse_run"]),
            seq=int(ack_res["seq"]),
        )


def _register_review_release_routes(app: FastAPI, state: _ApiState) -> None:
    """Register routes 9-15: approve, reject, activate, baseline, restore, revoke, and ack."""
    _register_review_routes(app, state)
    _register_release_recovery_routes(app, state)


def _register_ops_maintenance_routes(app: FastAPI, state: _ApiState) -> None:
    """Register routes 16-19: oracle update, reconcile, backup, and delete-expired."""

    @app.post(
        "/v1/oracle",
        response_model=OracleUpdateResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_oracle(req: OracleUpdateRequest) -> OracleUpdateResponse:
        """Update a CaseBundle oracle and return its updated canonical SHA-256."""
        updated_bundle, oracle_sha = c2_store.update_case_oracle(
            case_id=req.case_id,
            oracle=req.oracle,
            cases_dir=state.cfg.cases_dir,
            cas=state.cas,
        )
        return OracleUpdateResponse(case_id=updated_bundle.case_id, oracle_sha256=oracle_sha)

    @app.post(
        "/v1/reconcile",
        response_model=ReconcileResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_reconcile(req: ReconcileRequest) -> ReconcileResponse:
        """Compare live `sandbox-es` pipeline digest against SQLite activation state."""
        res = reconcile.check_stream(
            stream=req.stream,
            pipeline_id=req.pipeline_id,
            es_read=state.es_read,
            db=state.db,
            outbox=state.outbox,
            config=state.cfg,
            raise_alarm_on_mismatch=True,
        )
        return ReconcileResponse(
            ok=res.ok,
            stream=res.stream,
            expected_sha256=res.expected_sha256,
            live_sha256=res.live_sha256,
            reason_code=res.reason_code.value if res.reason_code is not None else None,
            detail=res.detail,
        )

    @app.post(
        "/v1/backup",
        response_model=BackupResponse,
        status_code=201,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_backup(req: BackupRequest, response: Response) -> BackupResponse:
        """Create an immutable snapshot under `var/backups` with `MANIFEST.sha256`."""
        if req.simulate_failure and not state.allow_test_faults:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION, "Fault injection is disabled", http_status=422
            )
        res = backup.create_snapshot(
            db=state.db,
            outbox=state.outbox,
            config=state.cfg,
            target_root=req.target_dir if req.target_dir is not None else None,
            allowed_root=state.cfg.backups_dir,
            simulate_failure=req.simulate_failure,
        )
        if not res.ok:
            response.status_code = 503
        return BackupResponse(
            ok=res.ok,
            snapshot_dir=res.snapshot_dir.as_posix(),
            manifest_sha256=res.manifest_sha256,
            file_count=res.file_count,
            reason_code=res.reason_code.value if res.reason_code is not None else None,
        )

    @app.post(
        "/v1/delete-expired",
        response_model=DeleteExpiredResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_delete_expired(req: DeleteExpiredRequest) -> DeleteExpiredResponse:
        """Write a `DeletionRecord v1` tombstone and remove expired artifacts."""
        doc, tomb_sha = evidence_export.delete_expired_artifacts(
            operator=req.operator,
            retention_policy=req.retention_policy,
            reason=req.reason,
            target_items=req.target_items,
            db=state.db,
            cas=state.cas,
            outbox=state.outbox,
            schemas=state.schemas,
            config=state.cfg,
        )
        return DeleteExpiredResponse(
            tombstone_sha256=tomb_sha,
            deleted_count=len(doc["deleted_items"]),
        )


def _register_ops_artifact_routes(app: FastAPI, state: _ApiState) -> None:
    """Register routes 20-21: C8 HTML report serving and evidence bundle export."""

    @app.get(
        "/v1/jobs/{job_id}/report",
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def get_job_report(job_id: str) -> Response:
        """Serve the sanitized static C8 HTML review report with deny-all CSP headers."""
        job = state.db.get_job(job_id)
        if job is None:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"Job not found: {job_id}",
                http_status=404,
            )
        report_path = state.cfg.reports_dir / f"{job_id}.html"
        if (
            report_path.is_symlink()
            or not report_path.resolve().is_relative_to(state.cfg.reports_dir.resolve())
            or not report_path.is_file()
        ):
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"C8 HTML report not available for job {job_id}",
                http_status=404,
            )
        return Response(
            content=report_path.read_bytes(),
            media_type="text/html; charset=utf-8",
            headers=dict(_REPORT_SECURITY_HEADERS),
        )

    @app.post(
        "/v1/jobs/{job_id}/export-evidence",
        response_model=ExportEvidenceResponse,
        dependencies=[Depends(state.require_bearer_auth)],
    )
    def post_export_evidence(
        job_id: str,
        out_dir: str | None = Query(default=None),
    ) -> ExportEvidenceResponse:
        """Export a self-verifying, redacted `evidence_<job_id>.zip` bundle."""
        exp = evidence_export.export_job_evidence(
            job_id=job_id,
            db=state.db,
            cas=state.cas,
            outbox=state.outbox,
            config=state.cfg,
            output_dir=out_dir if out_dir is not None else None,
            allowed_root=state.cfg.exports_dir,
        )
        return ExportEvidenceResponse(
            job_id=job_id,
            zip_path=exp.zip_path.as_posix(),
            manifest_sha256=exp.manifest_sha256,
            file_count=exp.file_count,
        )


def _register_ops_routes(app: FastAPI, state: _ApiState) -> None:
    """Register routes 16-21: oracle, reconcile, backup, delete-expired, report, export."""
    _register_ops_maintenance_routes(app, state)
    _register_ops_artifact_routes(app, state)


def _build_api_state(
    cfg: WorkbenchConfig,
    *,
    es_adapter: ESAdapter | None,
    llm_adapter: LLMAdapter | None,
    rsigma: RSigmaRunner | None,
) -> _ApiState:
    """Initialize SQLite, CAS, outbox, adapters, and `RepairWorker` for the FastAPI app."""
    schemas = SchemaRegistry(cfg.specs_dir)
    db = Database(cfg.db_path, cfg.schema_sql_path)
    db_init_error: str | None = None
    try:
        db.init_schema(records_path=cfg.records_path, cas_dir=cfg.cas_dir)
    except WorkbenchError as exc:
        if exc.reason_code == ReasonCode.REFUSE_RUN:
            db_init_error = exc.detail
            logger.error("API database init latched refuse_run: %s", exc.reason_code.value)
        else:
            raise
    cas = CASStore(cfg.cas_dir)
    outbox = OutboxWriter(
        db=db,
        records_path=cfg.records_path,
        lock_path=cfg.outbox_lock_path,
        schemas=schemas,
    )
    if es_adapter is None or llm_adapter is None:
        default_es, default_llm = control_plane.build_local_adapters(cfg)
        resolved_es = default_es if es_adapter is None else es_adapter
        resolved_llm = default_llm if llm_adapter is None else llm_adapter
    else:
        resolved_es = es_adapter
        resolved_llm = llm_adapter
    es_read = ESReadClient(resolved_es)
    resolved_rsigma = RSigmaRunner(rsigma_bin=cfg.rsigma_bin) if rsigma is None else rsigma
    worker = RepairWorker(
        config=cfg,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=resolved_es,
        es_read=es_read,
        llm=resolved_llm,
        rsigma=resolved_rsigma,
    )
    return _ApiState(
        cfg=cfg,
        schemas=schemas,
        db=db,
        cas=cas,
        outbox=outbox,
        es_adapter=resolved_es,
        es_read=es_read,
        llm_adapter=resolved_llm,
        rsigma=resolved_rsigma,
        worker=worker,
        db_init_error=db_init_error,
        startup_refuse_run=db_init_error is not None,
    )


def create_app(
    config: WorkbenchConfig | None = None,
    *,
    es_adapter: ESAdapter | None = None,
    llm_adapter: LLMAdapter | None = None,
    rsigma: RSigmaRunner | None = None,
    poll_jobs: bool | None = None,
    allow_test_faults: bool = False,
) -> FastAPI:
    """Create and wire the 21-route loopback-only FastAPI Workbench Control Plane."""
    cfg = WorkbenchConfig.from_env() if config is None else config
    if cfg.bind_host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to boot API on non-loopback bind_host={cfg.bind_host!r} (ADR-018)"
        )
    cfg.ensure_var_dirs()
    state = _build_api_state(
        cfg,
        es_adapter=es_adapter,
        llm_adapter=llm_adapter,
        rsigma=rsigma,
    )

    state.allow_test_faults = allow_test_faults and cfg.adapter_mode == "mock"
    # The normal ASGI factory owns its worker; embedded callers can manage a worker themselves.
    enable_worker = (config is None) if poll_jobs is None else poll_jobs

    @asynccontextmanager
    async def _lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
        """Run start-up integrity check and orphan recovery when the ASGI app boots."""
        if state.db_init_error is not None:
            state.startup_refuse_run = True
            fastapi_app.state.startup_result = None
            logger.error("API lifespan startup_check skipped due to database init error")
        else:
            res = startup_check.run_startup_check(
                db=state.db,
                cas=state.cas,
                outbox=state.outbox,
                es_read=state.es_read,
                config=state.cfg,
                recover_orphans=True,
            )
            fastapi_app.state.startup_result = res
            state.startup_refuse_run = bool(res.refuse_run)
            if res.refuse_run:
                logger.error(
                    "API lifespan startup_check latched refuse_run=True (errors=%d)",
                    len(res.errors),
                )
            else:
                logger.info(
                    "API lifespan startup_check passed "
                    "(recovered_jobs=%d, recovered_activations=%d)",
                    len(res.recovered_jobs),
                    res.recovered_activations,
                )
        stop = threading.Event()
        thread = None
        if not state.startup_refuse_run:
            control_plane.clean_uncommitted_manual_inputs(state.db, state.cfg.cases_dir)
            if enable_worker:
                thread = threading.Thread(target=state.poll_queue, args=(stop,), name="api-worker")
                thread.start()
        try:
            yield
        finally:
            stop.set()
            if thread is not None:
                thread.join()

    app = FastAPI(
        title="Parser Repair Workbench Control API",
        version=PACKAGE_VERSION,
        description="Loopback-only control plane for AI-assisted security-log parser repair.",
        lifespan=_lifespan,
    )
    app.state.config = state.cfg
    app.state.schemas = state.schemas
    app.state.db = state.db
    app.state.cas = state.cas
    app.state.outbox = state.outbox
    app.state.es_adapter = state.es_adapter
    app.state.es_read = state.es_read
    app.state.llm_adapter = state.llm_adapter
    app.state.rsigma = state.rsigma
    app.state.worker = state.worker
    app.state.db_init_error = state.db_init_error
    app.state.startup_result = None

    _install_exception_handlers(app)
    allow_testserver = (
        cfg.adapter_mode == "mock"
        or os.environ.get("WORKBENCH_ALLOW_TESTSERVER") == "1"
    )
    app.add_middleware(
        _WorkbenchSecurityMiddleware,
        token_loader=state.load_expected_token,
        approval_loader=state.load_approval_token,
        allow_testserver=allow_testserver,
    )

    _register_health_routes(app, state)
    _register_job_routes(app, state)
    _register_review_release_routes(app, state)
    _register_ops_routes(app, state)
    return app


__all__ = ["create_app"]
