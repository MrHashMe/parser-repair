"""Loopback-only FastAPI Control Plane (`127.0.0.1:8000`) implementing all 21 routes (Layer 4).

Enforces:
- Strict loopback-only `bind_host` validation (`127.0.0.1`, `localhost`, `::1`).
- Start-up integrity verification (`startup_check.run_startup_check`) via FastAPI `lifespan`.
- Public `GET /health` with honest `[MOCKED]` / `[LIVE]` adapter, `rsigma`, and `api_token_ok` flags.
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
import urllib.parse
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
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
from parser_repair.core.schemas import SchemaRegistry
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


def _is_allowed_loopback_host_header(
    raw_host: bytes,
    *,
    allow_testserver: bool = False,
) -> bool:
    """Validate that HTTP `Host` header strictly targets loopback (or `testserver` when explicitly permitted)."""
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
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                return True
        elif ch in ("}", "]"):
            depth = max(0, depth - 1)
    return False


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def _parse_finite_api_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("Non-finite JSON float rejected")
    return val


def _contains_nul_byte(obj: Any) -> bool:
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
    # Enforce exact single-space prefix and reject leading/trailing whitespace or control bytes.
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
    """Pure ASGI security boundary enforcing Host, pre-body Auth, 1 MiB cap, strict JSON & 500 mask."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        token_loader: Callable[[], str],
        allow_testserver: bool = False,
    ) -> None:
        self.app = app
        self._token_loader = token_loader
        self._allow_testserver = allow_testserver

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        raw_headers: list[tuple[bytes, bytes]] = list(scope.get("headers", []))

        # 1. Loopback Host header validation (DNS-rebinding mitigation on ALL routes incl. /health).
        host_vals = [v for k, v in raw_headers if k.lower() == b"host"]
        if len(host_vals) != 1 or not _is_allowed_loopback_host_header(
            host_vals[0],
            allow_testserver=self._allow_testserver,
        ):
            await _send_json_error(
                send,
                status_code=400,
                reason_code=ReasonCode.SCHEMA_VIOLATION.value,
                detail="Invalid or non-loopback Host header",
            )
            return

        # 2. Early strict Bearer auth on all /v1/* routes BEFORE reading or parsing any request body.
        path = str(scope.get("path", ""))
        if path == "/v1" or path.startswith("/v1/"):
            auth_vals = [v for k, v in raw_headers if k.lower() == b"authorization"]
            try:
                _validate_bearer_headers_raw(auth_vals, self._token_loader)
            except WorkbenchError as exc:
                await _send_json_error(
                    send,
                    status_code=exc.http_status,
                    reason_code=exc.reason_code.value,
                    detail=exc.detail,
                )
                return

        # 3. Reject NUL bytes in URL query string.
        raw_qs = bytes(scope.get("query_string", b""))
        if b"\x00" in raw_qs:
            await _send_json_error(
                send,
                status_code=422,
                reason_code=ReasonCode.SCHEMA_VIOLATION.value,
                detail="Query string contains disallowed NUL byte",
            )
            return
        if raw_qs:
            try:
                decoded_qs = urllib.parse.unquote(raw_qs.decode("utf-8"))
            except UnicodeDecodeError:
                await _send_json_error(
                    send,
                    status_code=422,
                    reason_code=ReasonCode.SCHEMA_VIOLATION.value,
                    detail="Invalid UTF-8 in query string",
                )
                return
            if "\x00" in decoded_qs:
                await _send_json_error(
                    send,
                    status_code=422,
                    reason_code=ReasonCode.SCHEMA_VIOLATION.value,
                    detail="Query string contains disallowed NUL byte",
                )
                return

        # 4. Content-Length pre-check (1 MiB cap) before reading body.
        cl_vals = [v for k, v in raw_headers if k.lower() == b"content-length"]
        if len(cl_vals) > 1:
            await _send_json_error(
                send,
                status_code=400,
                reason_code=ReasonCode.SCHEMA_VIOLATION.value,
                detail="Multiple Content-Length headers rejected",
            )
            return
        if len(cl_vals) == 1:
            try:
                cl_int = int(cl_vals[0].decode("ascii").strip())
            except (UnicodeDecodeError, ValueError):
                await _send_json_error(
                    send,
                    status_code=400,
                    reason_code=ReasonCode.SCHEMA_VIOLATION.value,
                    detail="Invalid Content-Length header",
                )
                return
            if cl_int < 0:
                await _send_json_error(
                    send,
                    status_code=400,
                    reason_code=ReasonCode.SCHEMA_VIOLATION.value,
                    detail="Invalid Content-Length header",
                )
                return
            if cl_int > MAX_HTTP_BODY_BYTES:
                await _send_json_error(
                    send,
                    status_code=413,
                    reason_code=ReasonCode.OVERSIZE.value,
                    detail=f"Request body exceeds maximum allowed {MAX_HTTP_BODY_BYTES} bytes",
                )
                return

        # 5. Stream-read body enforcing 1 MiB cap even for chunked transfers, plus strict JSON check.
        method = str(scope.get("method", "GET")).upper()
        downstream_receive = receive
        if method in ("POST", "PUT", "PATCH") or len(cl_vals) == 1:
            chunks: list[bytes] = []
            total_bytes = 0
            while True:
                msg = await receive()
                if msg.get("type") == "http.disconnect":
                    return
                chunk = bytes(msg.get("body", b""))
                if chunk:
                    total_bytes += len(chunk)
                    if total_bytes > MAX_HTTP_BODY_BYTES:
                        await _send_json_error(
                            send,
                            status_code=413,
                            reason_code=ReasonCode.OVERSIZE.value,
                            detail=f"Request body exceeds maximum allowed {MAX_HTTP_BODY_BYTES} bytes",
                        )
                        return
                    chunks.append(chunk)
                if not msg.get("more_body", False):
                    break

            body_bytes = b"".join(chunks)
            if body_bytes:
                try:
                    body_text = body_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    await _send_json_error(
                        send,
                        status_code=422,
                        reason_code=ReasonCode.SCHEMA_VIOLATION.value,
                        detail="Request body is not valid UTF-8",
                    )
                    return
                if _exceeds_api_json_depth(body_text, MAX_API_JSON_DEPTH):
                    await _send_json_error(
                        send,
                        status_code=422,
                        reason_code=ReasonCode.SCHEMA_VIOLATION.value,
                        detail="Request JSON exceeds maximum allowed nesting depth",
                    )
                    return
                try:
                    parsed_body = json.loads(
                        body_text,
                        parse_constant=_reject_non_finite_constant,
                        parse_float=_parse_finite_api_float,
                    )
                except (ValueError, RecursionError):
                    await _send_json_error(
                        send,
                        status_code=422,
                        reason_code=ReasonCode.SCHEMA_VIOLATION.value,
                        detail="Request body must be valid strict JSON without NaN or Infinity",
                    )
                    return
                if _contains_nul_byte(parsed_body):
                    await _send_json_error(
                        send,
                        status_code=422,
                        reason_code=ReasonCode.SCHEMA_VIOLATION.value,
                        detail="Request body contains disallowed NUL byte",
                    )
                    return

            body_sent = False

            async def _replay_receive() -> Message:
                nonlocal body_sent
                if not body_sent:
                    body_sent = True
                    return {"type": "http.request", "body": body_bytes, "more_body": False}
                return await receive()

            downstream_receive = _replay_receive

        # 6. Sanitized 500 fallback catching any unexpected downstream exception without leaking traces.
        response_started = False

        async def _tracked_send(message: Message) -> None:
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
    return control_plane.build_local_adapters(config)[0]


def _default_llm_adapter(config: WorkbenchConfig) -> LLMAdapter:
    return control_plane.build_local_adapters(config)[1]


def create_app(
    config: WorkbenchConfig | None = None,
    *,
    es_adapter: ESAdapter | None = None,
    llm_adapter: LLMAdapter | None = None,
    rsigma: RSigmaRunner | None = None,
) -> FastAPI:
    """Create and wire the 21-route loopback-only FastAPI Workbench Control Plane."""
    cfg = WorkbenchConfig.from_env() if config is None else config
    if cfg.bind_host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to boot API on non-loopback bind_host={cfg.bind_host!r} (ADR-018)"
        )
    cfg.ensure_var_dirs()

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

    startup_refuse_run = db_init_error is not None

    @asynccontextmanager
    async def _lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
        nonlocal startup_refuse_run
        if db_init_error is not None:
            startup_refuse_run = True
            fastapi_app.state.startup_result = None
            logger.error("API lifespan startup_check skipped due to database init error")
        else:
            res = startup_check.run_startup_check(
                db=db,
                cas=cas,
                outbox=outbox,
                es_read=es_read,
                config=cfg,
                recover_orphans=True,
            )
            fastapi_app.state.startup_result = res
            startup_refuse_run = bool(res.refuse_run)
            if res.refuse_run:
                logger.error(
                    "API lifespan startup_check latched refuse_run=True (errors=%d)",
                    len(res.errors),
                )
            else:
                logger.info(
                    "API lifespan startup_check passed (recovered_jobs=%d, recovered_activations=%d)",
                    len(res.recovered_jobs),
                    res.recovered_activations,
                )
        yield

    app = FastAPI(
        title="Parser Repair Workbench Control API",
        version=PACKAGE_VERSION,
        description="Loopback-only control plane for AI-assisted security-log parser repair.",
        lifespan=_lifespan,
    )
    app.state.config = cfg
    app.state.schemas = schemas
    app.state.db = db
    app.state.cas = cas
    app.state.outbox = outbox
    app.state.es_adapter = resolved_es
    app.state.es_read = es_read
    app.state.llm_adapter = resolved_llm
    app.state.rsigma = resolved_rsigma
    app.state.worker = worker
    app.state.db_init_error = db_init_error
    app.state.startup_result = None

    @app.exception_handler(WorkbenchError)
    async def _handle_workbench_error(_request: Request, exc: WorkbenchError) -> JSONResponse:
        return JSONResponse(status_code=exc.http_status, content=exc.to_dict())

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        _request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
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
        logger.error("Unhandled route exception (%s)", exc.__class__.__name__)
        return JSONResponse(
            status_code=500,
            content={
                "reason_code": ReasonCode.DEPENDENCY_ERROR.value,
                "detail": "Internal server error",
                "http_status": 500,
            },
        )

    def _adapter_mode() -> Literal["live", "mock"]:
        return control_plane.adapter_mode_for(cfg, es_read=es_read, llm=resolved_llm)

    def _rsigma_mode() -> Literal["live", "mock"]:
        return control_plane.rsigma_mode_for(cfg)

    def _load_expected_token() -> str:
        return control_plane.load_api_bearer_token(cfg)

    allow_testserver = (
        cfg.adapter_mode == "mock"
        or os.environ.get("WORKBENCH_ALLOW_TESTSERVER") == "1"
    )
    app.add_middleware(
        _WorkbenchSecurityMiddleware,
        token_loader=_load_expected_token,
        allow_testserver=allow_testserver,
    )

    def _require_bearer_auth(request: Request) -> None:
        raw_headers = request.scope.get("headers", [])
        auth_vals = [bytes(v) for k, v in raw_headers if bytes(k).lower() == b"authorization"]
        _validate_bearer_headers_raw(auth_vals, _load_expected_token)

    def _build_job_detail(job: JobRow) -> JobDetailResponse:
        detail = control_plane.build_job_detail_dict(
            db,
            outbox,
            cas,
            job.job_id,
            config=cfg,
            job=job,
        )
        return JobDetailResponse(**detail)

    # 1. GET /health (Public)
    @app.get("/health", response_model=HealthResponse)
    def get_health(response: Response) -> HealthResponse:
        sqlite_ok = db_init_error is None
        head_seq = 0
        refuse_run = startup_refuse_run or (db_init_error is not None)
        if sqlite_ok:
            try:
                head_seq, _ = db.get_chain_head()
                refuse_run = refuse_run or outbox.get_system_alarm_state().refuse_run
            except Exception as exc:
                logger.error("Health check SQLite probe failed (%s)", exc.__class__.__name__)
                sqlite_ok = False
                refuse_run = True

        try:
            _load_expected_token()
            api_token_ok = True
        except WorkbenchError:
            api_token_ok = False

        eval_es_ok = bool(es_read.health("eval-es"))
        sandbox_es_ok = bool(es_read.health("sandbox-es"))
        llm_ok = bool(resolved_llm.health())

        healthy = (
            sqlite_ok
            and api_token_ok
            and eval_es_ok
            and sandbox_es_ok
            and llm_ok
            and (not refuse_run)
        )
        amode = _adapter_mode()
        rmode = _rsigma_mode()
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

    # 2. GET /v1/status
    @app.get(
        "/v1/status",
        response_model=StatusResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def get_status() -> StatusResponse:
        status_dict, _ = control_plane.compute_status_and_metrics(
            db,
            outbox,
            cfg,
            es_read=es_read,
            llm=resolved_llm,
            include_metrics=False,
            extra_refuse_run=startup_refuse_run,
        )
        return StatusResponse(**status_dict)

    # 3. GET /v1/metrics
    @app.get(
        "/v1/metrics",
        response_model=MetricsResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def get_metrics() -> MetricsResponse:
        _, metrics_dict = control_plane.compute_status_and_metrics(
            db,
            outbox,
            cfg,
            es_read=es_read,
            llm=resolved_llm,
            include_metrics=True,
            extra_refuse_run=startup_refuse_run,
        )
        return MetricsResponse(**metrics_dict)

    # 4. POST /v1/scan
    @app.post(
        "/v1/scan",
        response_model=ScanResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_scan(req: ScanRequest, response: Response) -> ScanResponse:
        # Enforce strict configs_dir containment on sigma_rules_path BEFORE touching ES/DB.
        control_plane.resolve_sigma_rules_path(cfg, req.sigma_rules_path)
        res = c1_monitor.scan_batch(
            stream=req.stream,
            pipeline_id=req.pipeline_id,
            events=req.events,
            oracle=req.oracle,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=cfg,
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
            es_read=es_read,
            cas=cas,
            config=cfg,
        )
        if res.reason_code == ReasonCode.ES_ERROR:
            response.status_code = 503
        return ScanResponse(
            case_ids=res.case_ids,
            incident_digests=res.incident_digests,
            incidents_count=len(res.incidents),
            reason_code=res.reason_code.value if res.reason_code is not None else None,
        )

    # 5. POST /v1/jobs
    @app.post(
        "/v1/jobs",
        response_model=JobDetailResponse,
        status_code=202,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_jobs(req: CreateJobRequest, response: Response) -> JobDetailResponse:
        manual_bytes = (
            control_plane.encode_manual_patch_bytes(req.manual_patch_json)
            if req.method == "manual"
            else None
        )
        job = control_plane.submit_job(
            case_id=req.case_id,
            stream=req.stream,
            method=req.method,
            mode=req.mode,
            manual_bytes=manual_bytes,
            run_immediately=req.run_immediately,
            db=db,
            outbox=outbox,
            worker=worker,
            config=cfg,
            extra_refuse_run=startup_refuse_run,
        )
        response.status_code = 201 if req.run_immediately else 202
        return _build_job_detail(job)

    # 6. GET /v1/jobs
    @app.get(
        "/v1/jobs",
        response_model=JobListResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def list_jobs(
        state: str | None = Query(default=None),
        case_id: str | None = Query(default=None),
        method: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
    ) -> JobListResponse:
        with db.read_conn() as rconn:
            rows = db.list_jobs(
                state=state,
                case_id=case_id,
                method=method,
                limit=limit,
                offset=offset,
                conn=rconn,
            )
            total = db.count_jobs(
                state=state,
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

    # 7. GET /v1/jobs/{job_id}
    @app.get(
        "/v1/jobs/{job_id}",
        response_model=JobDetailResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def get_job(job_id: str) -> JobDetailResponse:
        detail = control_plane.build_job_detail_dict(db, outbox, cas, job_id, config=cfg)
        return JobDetailResponse(**detail)

    # 8. POST /v1/jobs/{job_id}/re-attempt
    @app.post(
        "/v1/jobs/{job_id}/re-attempt",
        response_model=JobDetailResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_re_attempt(
        job_id: str,
        response: Response,
        req: ReAttemptRequest | None = None,
    ) -> JobDetailResponse:
        effective = req if req is not None else ReAttemptRequest()
        manual_bytes = control_plane.encode_manual_patch_bytes(effective.manual_patch_json)
        updated = worker.re_attempt(
            job_id,
            run_immediately=effective.run_immediately,
            manual_patch_bytes=manual_bytes,
        )
        response.status_code = 200 if effective.run_immediately else 202
        return _build_job_detail(updated)

    # 9. POST /v1/jobs/{job_id}/approve
    @app.post(
        "/v1/jobs/{job_id}/approve",
        response_model=ApprovalResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_approve(job_id: str, req: ApproveRequest) -> ApprovalResponse:
        result = control_plane.approve_job_receipt(
            job_id=job_id,
            receipt_sha256=req.receipt_sha256,
            approver=req.approver,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            es_read=es_read,
            config=cfg,
        )
        return ApprovalResponse(**result)

    # 10. POST /v1/jobs/{job_id}/reject
    @app.post(
        "/v1/jobs/{job_id}/reject",
        response_model=JobDetailResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_reject(job_id: str, req: RejectRequest) -> JobDetailResponse:
        c8_report.reject_job(
            job_id=job_id,
            operator=req.operator,
            reason=req.reason,
            db=db,
            outbox=outbox,
            config=cfg,
        )
        detail = control_plane.build_job_detail_dict(db, outbox, cas, job_id, config=cfg)
        return JobDetailResponse(**detail)

    # 11. POST /v1/jobs/{job_id}/activate
    @app.post(
        "/v1/jobs/{job_id}/activate",
        response_model=ActivationResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_activate(job_id: str, req: ActivateRequest) -> ActivationResponse:
        result = control_plane.activate_approved_job(
            job_id=job_id,
            pipeline_id=req.pipeline_id,
            es_adapter=resolved_es,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=cfg,
        )
        return ActivationResponse(**result)

    # 12. POST /v1/approvals/baseline
    @app.post(
        "/v1/approvals/baseline",
        response_model=BaselineApprovalResponse,
        status_code=201,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_approve_baseline(req: BaselineApprovalRequest) -> BaselineApprovalResponse:
        approval_doc, approval_sha, parser_sha = c8_report.approve_baseline(
            stream=req.stream,
            parser_pipeline=req.parser_pipeline,
            package_version=req.package_version,
            git_commit=req.git_commit,
            approver=req.approver,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=cfg,
        )
        latest = db.get_latest_active_activation(req.stream, require_unrevoked=False)
        return BaselineApprovalResponse(
            approval_sha256=approval_sha,
            parser_sha256=parser_sha,
            report_sha256=str(approval_doc["report_sha256"]),
            seeded_activation_seq=latest.seq if latest is not None else None,
        )

    # 13. POST /v1/restore
    @app.post(
        "/v1/restore",
        response_model=ActivationResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_restore(req: RestoreRequest) -> ActivationResponse:
        outcome = c9_release.restore_stream(
            stream=req.stream,
            pipeline_id=req.pipeline_id,
            reason_code=ReasonCode(req.reason_code),
            operator=req.operator,
            es_adapter=resolved_es,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=cfg,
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

    # 14. POST /v1/revoke
    @app.post(
        "/v1/revoke",
        response_model=RevokeResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_revoke(req: RevokeRequest) -> RevokeResponse:
        _, rev_sha, triggered = c8_report.revoke_approval(
            approval_sha256=req.approval_sha256,
            revoked_by=req.revoked_by,
            reason=req.reason,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=cfg,
        )
        return RevokeResponse(
            revocation_sha256=rev_sha,
            approval_sha256=req.approval_sha256,
            triggered_refuse_run=triggered,
        )

    # 15. POST /v1/ack
    @app.post(
        "/v1/ack",
        response_model=AckResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_ack(req: AckRequest) -> AckResponse:
        nonlocal startup_refuse_run
        resolved_streams_map = control_plane.resolve_ack_stream_map(
            stream=req.stream,
            pipeline_id=req.pipeline_id,
            db=db,
            config=cfg,
            explicit_map=req.streams_to_pipelines,
        )
        ack_res = c9_release.ack_alarms(
            stream=req.stream,
            pipeline_id=req.pipeline_id,
            reason=req.reason,
            operator=req.operator,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=cfg,
            streams_to_pipelines=resolved_streams_map,
        )
        if bool(ack_res["acked"]) and not bool(ack_res["refuse_run"]):
            startup_refuse_run = False
        return AckResponse(
            acked=bool(ack_res["acked"]),
            refuse_run=bool(ack_res["refuse_run"]),
            seq=int(ack_res["seq"]),
        )

    # 16. POST /v1/oracle
    @app.post(
        "/v1/oracle",
        response_model=OracleUpdateResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_oracle(req: OracleUpdateRequest) -> OracleUpdateResponse:
        updated_bundle, oracle_sha = c2_store.update_case_oracle(
            case_id=req.case_id,
            oracle=req.oracle,
            cases_dir=cfg.cases_dir,
            cas=cas,
        )
        return OracleUpdateResponse(case_id=updated_bundle.case_id, oracle_sha256=oracle_sha)

    # 17. POST /v1/reconcile
    @app.post(
        "/v1/reconcile",
        response_model=ReconcileResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_reconcile(req: ReconcileRequest) -> ReconcileResponse:
        res = reconcile.check_stream(
            stream=req.stream,
            pipeline_id=req.pipeline_id,
            es_read=es_read,
            db=db,
            outbox=outbox,
            config=cfg,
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

    # 18. POST /v1/backup
    @app.post(
        "/v1/backup",
        response_model=BackupResponse,
        status_code=201,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_backup(req: BackupRequest, response: Response) -> BackupResponse:
        res = backup.create_snapshot(
            db=db,
            outbox=outbox,
            config=cfg,
            target_root=req.target_dir if req.target_dir is not None else None,
            allowed_root=cfg.backups_dir,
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

    # 19. POST /v1/delete-expired
    @app.post(
        "/v1/delete-expired",
        response_model=DeleteExpiredResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_delete_expired(req: DeleteExpiredRequest) -> DeleteExpiredResponse:
        doc, tomb_sha = evidence_export.delete_expired_artifacts(
            operator=req.operator,
            retention_policy=req.retention_policy,
            reason=req.reason,
            target_items=req.target_items,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=cfg,
        )
        return DeleteExpiredResponse(
            tombstone_sha256=tomb_sha,
            deleted_count=len(doc["deleted_items"]),
        )

    # 20. GET /v1/jobs/{job_id}/report
    @app.get(
        "/v1/jobs/{job_id}/report",
        dependencies=[Depends(_require_bearer_auth)],
    )
    def get_job_report(job_id: str) -> Response:
        job = db.get_job(job_id)
        if job is None:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"Job not found: {job_id}",
                http_status=404,
            )
        report_path = cfg.reports_dir / f"{job_id}.html"
        if (
            report_path.is_symlink()
            or not report_path.resolve().is_relative_to(cfg.reports_dir.resolve())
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

    # 21. POST /v1/jobs/{job_id}/export-evidence
    @app.post(
        "/v1/jobs/{job_id}/export-evidence",
        response_model=ExportEvidenceResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_export_evidence(
        job_id: str,
        out_dir: str | None = Query(default=None),
    ) -> ExportEvidenceResponse:
        exp = evidence_export.export_job_evidence(
            job_id=job_id,
            db=db,
            cas=cas,
            outbox=outbox,
            config=cfg,
            output_dir=out_dir if out_dir is not None else None,
            allowed_root=cfg.exports_dir,
        )
        return ExportEvidenceResponse(
            job_id=job_id,
            zip_path=exp.zip_path.as_posix(),
            manifest_sha256=exp.manifest_sha256,
            file_count=exp.file_count,
        )

    return app


__all__ = ["create_app"]
