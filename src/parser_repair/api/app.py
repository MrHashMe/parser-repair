"""Loopback-only FastAPI Control Plane (`127.0.0.1:8000`) implementing all 21 routes (Layer 4).

Enforces:
- Strict loopback-only `bind_host` validation (`127.0.0.1`, `localhost`, `::1`).
- Public `GET /health` with honest `[MOCKED]` / `[LIVE]` adapter and rsigma flags.
- Constant-time (`hmac.compare_digest`) owner-only bearer token auth on all 20 `/v1/*` routes
  (`401` missing/malformed, `403` invalid token).
- Uniform `ErrorResponse` JSON envelope for every `WorkbenchError`.
- Deny-all `Content-Security-Policy` HTTP header on `GET /v1/jobs/{job_id}/report`.
"""

from __future__ import annotations

import hmac
import json
import math
import re
import shutil
import urllib.parse
import uuid
from collections.abc import Callable
from typing import Any, Literal

from fastapi import Depends, FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from parser_repair import PACKAGE_VERSION
from parser_repair.adapters.base import ESAdapter, LLMAdapter
from parser_repair.adapters.es_docker import DockerESAdapter
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_http import HttpLLMAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.api.models import (
    MAX_MANUAL_PATCH_BYTES,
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
    c6_c7_gates,
    c8_report,
    c9_release,
    evidence_export,
    reconcile,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database, JobRow
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.platform_io import check_secret_file_permissions
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_hex,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import ReasonCode, WorkbenchError

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_HEX64_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}\Z")
_ALLOWED_HOST_HEADER_NAMES: frozenset[str] = frozenset(
    {"127.0.0.1", "localhost", "[::1]", "testserver"}
)
MAX_HTTP_BODY_BYTES: int = 1_048_576  # 1 MiB
MAX_API_JSON_DEPTH: int = 64
_REPORT_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": c8_report.CSP_HEADER,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _is_allowed_loopback_host_header(raw_host: bytes) -> bool:
    """Validate that HTTP `Host` header strictly targets loopback (or TestClient `testserver`)."""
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
    return host_part in _ALLOWED_HOST_HEADER_NAMES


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

    def __init__(self, app: ASGIApp, *, token_loader: Callable[[], str]) -> None:
        self.app = app
        self._token_loader = token_loader

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        raw_headers: list[tuple[bytes, bytes]] = list(scope.get("headers", []))

        # 1. Loopback Host header validation (DNS-rebinding mitigation on ALL routes incl. /health).
        host_vals = [v for k, v in raw_headers if k.lower() == b"host"]
        if len(host_vals) != 1 or not _is_allowed_loopback_host_header(host_vals[0]):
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
                return {"type": "http.request", "body": b"", "more_body": False}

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
        except Exception:  # noqa: BLE001
            if not response_started:
                await _send_json_error(
                    send,
                    status_code=500,
                    reason_code=ReasonCode.DEPENDENCY_ERROR.value,
                    detail="Internal server error",
                )
            else:
                raise


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def _default_es_adapter(config: WorkbenchConfig) -> ESAdapter:
    if config.adapter_mode == "live":
        return DockerESAdapter(
            eval_container=config.eval_es_container,
            sandbox_container=config.sandbox_es_container,
            ca_cert_path=config.es_ca_cert_path,
        )
    initial_pipelines: dict[str, dict[str, Any]] = {}
    index_mappings: dict[str, dict[str, Any]] = {}
    fixtures_dir = config.configs_dir / "fixtures"
    base_pipe_path = fixtures_dir / "asa_base_pipeline.json"
    if base_pipe_path.is_file():
        initial_pipelines["logs-cisco_asa.log-default"] = json.loads(
            base_pipe_path.read_text(encoding="utf-8")
        )
    mapping_path = fixtures_dir / "asa_index_mapping.json"
    if mapping_path.is_file():
        index_mappings["logs-cisco_asa.log-default"] = json.loads(
            mapping_path.read_text(encoding="utf-8")
        )
    return MockESAdapter(initial_pipelines=initial_pipelines, index_mappings=index_mappings)


def _default_llm_adapter(config: WorkbenchConfig) -> LLMAdapter:
    if config.adapter_mode == "live":
        return HttpLLMAdapter(
            base_url=config.llm_base_url,
            api_key_file=config.llm_api_key_file,
        )
    return MockLLMAdapter(scenario="valid_asa_patch")


def _materialize_scan_case_bundles(
    *,
    scan_result: c1_monitor.ScanResult,
    stream: str,
    pipeline_id: str,
    events: list[dict[str, Any]],
    oracle: dict[str, Any] | None,
    old_events: list[dict[str, Any]] | None,
    index_mapping: dict[str, Any] | None,
    sigma_rules_path: str | None,
    base_pipeline_override: dict[str, Any] | None,
    es_adapter: ESAdapter,
    es_read: ESReadClient,
    cas: CASStore,
    config: WorkbenchConfig,
) -> None:
    """Persist a `CaseBundle` on disk for every detected incident so `submit`/`oracle` work immediately."""
    if scan_result.reason_code is not None or not scan_result.incidents:
        return

    try:
        base_pipeline_body = (
            base_pipeline_override
            if base_pipeline_override is not None
            else es_read.get_pipeline("sandbox-es", pipeline_id)
        )
    except WorkbenchError:
        return

    indexed_events: list[tuple[str, dict[str, Any]]] = []
    for ev in events:
        raw_msg = str(ev.get("message", ""))
        raw_eid = str(ev.get("event_id", ""))
        eid = (
            raw_eid
            if _HEX64_RE.fullmatch(raw_eid) is not None
            else sha256_hex(raw_msg.encode("utf-8"))
        )
        indexed_events.append((eid, ev))

    all_failing_ids: set[str] = {
        str(eid)
        for inc in scan_result.incidents
        for eid in inc.get("failing_event_ids", [])
        if isinstance(eid, str)
    }
    batch_passing = [ev for eid, ev in indexed_events if eid not in all_failing_ids]

    resolved_oracle: dict[str, Any] = dict(oracle) if isinstance(oracle, dict) else {}
    raw_exp_map = resolved_oracle.get("expected_by_event_id")
    exp_by_id: dict[str, dict[str, Any]] = (
        {str(k): v for k, v in raw_exp_map.items() if isinstance(v, dict)}
        if isinstance(raw_exp_map, dict)
        else {}
    )

    resolved_old_events: list[dict[str, Any]]
    if old_events is not None:
        resolved_old_events = [dict(ev) for ev in old_events]
    elif batch_passing:
        resolved_old_events = []
        need_sim: list[tuple[int, dict[str, Any]]] = []
        for ev in batch_passing:
            cloned = dict(ev)
            raw_msg = str(cloned.get("message", ""))
            raw_eid = str(cloned.get("event_id", ""))
            eid = (
                raw_eid
                if _HEX64_RE.fullmatch(raw_eid) is not None
                else sha256_hex(raw_msg.encode("utf-8"))
            )
            if not isinstance(cloned.get("expected"), dict) and eid not in exp_by_id:
                need_sim.append((len(resolved_old_events), cloned))
            resolved_old_events.append(cloned)
        if need_sim:
            try:
                sim_resp = es_read.simulate(
                    "sandbox-es",
                    base_pipeline_body,
                    [{"_source": {"message": str(ev.get("message", ""))}} for _, ev in need_sim],
                    verbose=False,
                )
                sim_docs = sim_resp.get("docs", [])
                if isinstance(sim_docs, list):
                    for (pos, _), sim_entry in zip(need_sim, sim_docs, strict=False):
                        if isinstance(sim_entry, dict) and "error" not in sim_entry:
                            src = sim_entry.get("doc", {}).get("_source")
                            if isinstance(src, dict):
                                resolved_old_events[pos]["expected"] = src
            except WorkbenchError:
                pass
    else:
        resolved_old_events = []
        oracle_legacy_candidates: list[tuple[str, str, str, dict[str, Any]]] = []
        for eid, exp_doc in exp_by_id.items():
            if eid in all_failing_ids:
                continue
            msg = exp_doc.get("message")
            if not isinstance(msg, str) or not msg:
                continue
            obs = exp_doc.get("observer")
            device = (
                str(obs.get("hostname"))
                if isinstance(obs, dict) and obs.get("hostname")
                else "legacy-device"
            )
            oracle_legacy_candidates.append((eid, device, msg, exp_doc))

        if oracle_legacy_candidates:
            try:
                sim_resp = es_read.simulate(
                    "sandbox-es",
                    base_pipeline_body,
                    [{"_source": {"message": msg}} for _, _, msg, _ in oracle_legacy_candidates],
                    verbose=False,
                )
                sim_docs = sim_resp.get("docs", [])
                if isinstance(sim_docs, list):
                    for (eid, device, msg, exp_doc), sim_entry in zip(
                        oracle_legacy_candidates, sim_docs, strict=False
                    ):
                        if isinstance(sim_entry, dict) and "error" not in sim_entry:
                            src = sim_entry.get("doc", {}).get("_source")
                            if isinstance(src, dict) and canonical_json_bytes(
                                src
                            ) == canonical_json_bytes(exp_doc):
                                resolved_old_events.append(
                                    {
                                        "event_id": eid,
                                        "device": device,
                                        "message": msg,
                                        "expected": exp_doc,
                                    }
                                )
            except WorkbenchError:
                pass

        if not resolved_old_events and pipeline_id == "logs-cisco_asa.log-default":
            old_fixture = config.configs_dir / "fixtures" / "asa_events_old.jsonl"
            if old_fixture.is_file():
                try:
                    fixture_events = [
                        json.loads(line)
                        for line in old_fixture.read_text(encoding="utf-8").splitlines()
                        if line.strip()
                    ]
                    sim_resp = es_read.simulate(
                        "sandbox-es",
                        base_pipeline_body,
                        [
                            {"_source": {"message": str(ev.get("message", ""))}}
                            for ev in fixture_events
                            if isinstance(ev, dict)
                        ],
                        verbose=False,
                    )
                    sim_docs = sim_resp.get("docs", [])
                    if isinstance(sim_docs, list):
                        for ev, sim_entry in zip(fixture_events, sim_docs, strict=False):
                            if (
                                isinstance(ev, dict)
                                and isinstance(sim_entry, dict)
                                and "error" not in sim_entry
                            ):
                                src = sim_entry.get("doc", {}).get("_source")
                                if isinstance(src, dict):
                                    ev_copy = dict(ev)
                                    ev_copy.setdefault("expected", src)
                                    resolved_old_events.append(ev_copy)
                except (OSError, ValueError, WorkbenchError):
                    pass

    resolved_mapping: dict[str, Any]
    if index_mapping is not None:
        resolved_mapping = dict(index_mapping)
    else:
        resolved_mapping = {}
        getter = getattr(es_adapter, "get_index_mapping", None)
        if callable(getter):
            try:
                cand_map = getter(pipeline_id)
                if isinstance(cand_map, dict) and cand_map:
                    resolved_mapping = cand_map
            except Exception:  # noqa: BLE001
                resolved_mapping = {}
        if not resolved_mapping and pipeline_id == "logs-cisco_asa.log-default":
            map_path = config.configs_dir / "fixtures" / "asa_index_mapping.json"
            if map_path.is_file():
                try:
                    loaded_map = json.loads(map_path.read_text(encoding="utf-8"))
                    if isinstance(loaded_map, dict):
                        resolved_mapping = loaded_map
                except (OSError, ValueError):
                    pass

    resolved_sigma: str
    if sigma_rules_path is not None:
        resolved_sigma = sigma_rules_path
    elif (stream == "cisco-asa" or "cisco_asa" in pipeline_id) and (
        config.configs_dir / "fixtures" / "sigma_rules_asa.yml"
    ).is_file():
        resolved_sigma = "configs/fixtures/sigma_rules_asa.yml"
    else:
        resolved_sigma = ""

    for incident, inc_digest in zip(
        scan_result.incidents,
        scan_result.incident_digests,
        strict=True,
    ):
        inc_case_id = incident.get("case_id")
        if not isinstance(inc_case_id, str) or not inc_case_id:
            continue
        inc_fail_ids = {str(x) for x in incident.get("failing_event_ids", [])}
        inc_failing = [ev for eid, ev in indexed_events if eid in inc_fail_ids]
        if not inc_failing:
            continue
        c2_store.create_case_bundle(
            case_id=inc_case_id,
            stream=stream,
            base_pipeline=pipeline_id,
            base_pipeline_body=base_pipeline_body,
            incident_sha256=inc_digest,
            failing_events=inc_failing,
            passing_events=batch_passing,
            old_events=resolved_old_events,
            oracle=resolved_oracle,
            index_mapping=resolved_mapping,
            sigma_rules_path=resolved_sigma,
            config=config,
            cas=cas,
        )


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
        else:
            raise
    cas = CASStore(cfg.cas_dir)
    outbox = OutboxWriter(
        db=db,
        records_path=cfg.records_path,
        lock_path=cfg.outbox_lock_path,
        schemas=schemas,
    )

    resolved_es = _default_es_adapter(cfg) if es_adapter is None else es_adapter
    es_read = ESReadClient(resolved_es)
    resolved_llm = _default_llm_adapter(cfg) if llm_adapter is None else llm_adapter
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

    app = FastAPI(
        title="Parser Repair Workbench Control API",
        version=PACKAGE_VERSION,
        description="Loopback-only control plane for AI-assisted security-log parser repair.",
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
    async def _handle_unexpected_error(_request: Request, _exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={
                "reason_code": ReasonCode.DEPENDENCY_ERROR.value,
                "detail": "Internal server error",
                "http_status": 500,
            },
        )

    def _adapter_mode() -> Literal["live", "mock"]:
        return "mock" if (es_read.meta.is_mock or resolved_llm.meta.is_mock) else "live"

    def _rsigma_mode() -> Literal["live", "mock"]:
        return "live" if shutil.which(cfg.rsigma_bin) is not None else "mock"

    def _load_expected_token() -> str:
        check_secret_file_permissions(cfg.api_token_file)
        try:
            token = cfg.api_token_file.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "API bearer token file is invalid or unreadable",
                http_status=503,
            ) from exc
        if not token:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "API bearer token file is empty",
                http_status=503,
            )
        return token

    app.add_middleware(_WorkbenchSecurityMiddleware, token_loader=_load_expected_token)

    def _require_bearer_auth(request: Request) -> None:
        raw_headers = request.scope.get("headers", [])
        auth_vals = [bytes(v) for k, v in raw_headers if bytes(k).lower() == b"authorization"]
        _validate_bearer_headers_raw(auth_vals, _load_expected_token)

    def _build_job_detail(job: JobRow) -> JobDetailResponse:
        attempts_used = db.count_job_attempts(job.job_id)
        latest_receipt = db.get_latest_receipt_for_job(job.job_id)
        approval = db.get_approval_for_job(job.job_id)
        report_available = (cfg.reports_dir / f"{job.job_id}.html").is_file()
        timings: dict[str, float | None] | None = None
        for rec in reversed(outbox.iter_records()):
            if rec.get("job_id") == job.job_id and isinstance(rec.get("timings_ms"), dict):
                timings = dict(rec["timings_ms"])
                break
        return JobDetailResponse(
            job_id=job.job_id,
            stream=job.stream,
            case_id=job.case_id,
            method=job.method,
            mode=job.mode,
            state=job.state,
            reason_code=job.reason_code,
            queued_at=job.queued_at,
            attempts_used=attempts_used,
            latest_receipt_sha256=(
                str(latest_receipt["receipt_sha256"]) if latest_receipt is not None else None
            ),
            approval_sha256=(str(approval["approval_sha256"]) if approval is not None else None),
            report_available=report_available,
            timings_ms=timings,
        )

    # 1. GET /health (Public)
    @app.get("/health", response_model=HealthResponse)
    def get_health(response: Response) -> HealthResponse:
        sqlite_ok = db_init_error is None
        head_seq = 0
        refuse_run = db_init_error is not None
        if sqlite_ok:
            try:
                head_seq, _ = db.get_chain_head()
                refuse_run = outbox.get_system_alarm_state().refuse_run
            except Exception:  # noqa: BLE001
                sqlite_ok = False
                refuse_run = True

        eval_es_ok = bool(es_read.health("eval-es"))
        sandbox_es_ok = bool(es_read.health("sandbox-es"))
        llm_ok = bool(resolved_llm.health())

        healthy = sqlite_ok and eval_es_ok and sandbox_es_ok and llm_ok and (not refuse_run)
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
        alarm_state = outbox.get_system_alarm_state()
        queue_depth = db.count_jobs(status="queued")
        running = db.list_jobs(state="running", limit=10)
        head_seq, _ = db.get_chain_head()
        return StatusResponse(
            adapter_mode=_adapter_mode(),
            rsigma_mode=_rsigma_mode(),
            refuse_run=alarm_state.refuse_run,
            open_alarms=alarm_state.open_alarms,
            queue_depth=queue_depth,
            running_job_id=running[0].job_id if running else None,
            active_streams=db.list_active_streams(),
            chain_head_seq=head_seq,
        )

    # 3. GET /v1/metrics
    @app.get(
        "/v1/metrics",
        response_model=MetricsResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def get_metrics() -> MetricsResponse:
        records = outbox.iter_records()
        jobs = db.list_jobs(limit=10000)
        jobs_by_state: dict[str, int] = {}
        for j in jobs:
            jobs_by_state[j.state] = jobs_by_state.get(j.state, 0) + 1

        ttft_vals: list[float] = []
        itl_vals: list[float] = []
        gate_total = 0
        gate_passed = 0
        for rec in records:
            metrics = rec.get("metrics")
            if isinstance(metrics, dict):
                t_val = metrics.get("ttft_ms")
                if isinstance(t_val, (int, float)) and not isinstance(t_val, bool):
                    ttft_vals.append(float(t_val))
                i_val = metrics.get("itl_ms")
                if isinstance(i_val, (int, float)) and not isinstance(i_val, bool):
                    itl_vals.append(float(i_val))
                op_val = metrics.get("overall_pass")
                if isinstance(op_val, bool):
                    gate_total += 1
                    if op_val:
                        gate_passed += 1

        return MetricsResponse(
            total_records=len(records),
            jobs_by_state=jobs_by_state,
            ttft_ms_p50=_percentile(ttft_vals, 50.0),
            ttft_ms_p95=_percentile(ttft_vals, 95.0),
            itl_ms_p50=_percentile(itl_vals, 50.0),
            itl_ms_p95=_percentile(itl_vals, 95.0),
            gate_pass_rate=round(gate_passed / gate_total, 4) if gate_total > 0 else None,
        )

    # 4. POST /v1/scan
    @app.post(
        "/v1/scan",
        response_model=ScanResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_scan(req: ScanRequest, response: Response) -> ScanResponse:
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
        _materialize_scan_case_bundles(
            scan_result=res,
            stream=req.stream,
            pipeline_id=req.pipeline_id,
            events=req.events,
            oracle=req.oracle,
            old_events=req.old_events,
            index_mapping=req.index_mapping,
            sigma_rules_path=req.sigma_rules_path,
            base_pipeline_override=req.base_pipeline_override,
            es_adapter=resolved_es,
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
        alarm_state = outbox.get_system_alarm_state()
        if alarm_state.refuse_run:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                "Cannot submit jobs while system refuse_run alarm is active",
                http_status=503,
            )

        # Verify case exists (404 if absent).
        c2_store.load_case_bundle(req.case_id, cfg.cases_dir)

        manual_bytes: bytes | None = None
        if req.method == "manual":
            if req.manual_patch_json is None:
                raise WorkbenchError(
                    ReasonCode.SCHEMA_VIOLATION,
                    "Manual job submission requires manual_patch_json",
                    http_status=422,
                )
            if isinstance(req.manual_patch_json, str):
                manual_bytes = req.manual_patch_json.encode("utf-8")
            else:
                manual_bytes = json.dumps(
                    req.manual_patch_json,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                ).encode("utf-8")
            if len(manual_bytes) > MAX_MANUAL_PATCH_BYTES:
                raise WorkbenchError(
                    ReasonCode.OVERSIZE,
                    f"manual_patch_json exceeds maximum allowed {MAX_MANUAL_PATCH_BYTES} bytes",
                    http_status=422,
                )

        job_id = f"job-{uuid.uuid4().hex[:12]}"
        job = db.enqueue_job(
            job_id=job_id,
            stream=req.stream,
            case_id=req.case_id,
            method=req.method,
            mode=req.mode,
        )
        if manual_bytes is not None:
            manual_file = cfg.cases_dir / f"{job_id}.manual.json"
            manual_file.parent.mkdir(parents=True, exist_ok=True)
            manual_file.write_bytes(manual_bytes)

        if req.run_immediately:
            job = worker.run_job_by_id(job_id, manual_patch_bytes=manual_bytes)
            response.status_code = 201
        else:
            response.status_code = 202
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
        job = db.get_job(job_id)
        if job is None:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"Job not found: {job_id}",
                http_status=404,
            )
        return _build_job_detail(job)

    # 8. POST /v1/jobs/{job_id}/re-attempt
    @app.post(
        "/v1/jobs/{job_id}/re-attempt",
        response_model=JobDetailResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_re_attempt(job_id: str, _req: ReAttemptRequest | None = None) -> JobDetailResponse:
        updated = worker.re_attempt(job_id)
        return _build_job_detail(updated)

    # 9. POST /v1/jobs/{job_id}/approve
    @app.post(
        "/v1/jobs/{job_id}/approve",
        response_model=ApprovalResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_approve(job_id: str, req: ApproveRequest) -> ApprovalResponse:
        job = db.get_job(job_id)
        if job is None:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"Job not found: {job_id}",
                http_status=404,
            )
        bundle = c2_store.load_case_bundle(job.case_id, cfg.cases_dir)
        env_sha = c6_c7_gates.resolve_environment_sha256(cfg)
        bun_sha = c6_c7_gates.compute_bundle_sha256(cfg, schemas)

        live_pipe = es_read.get_pipeline("sandbox-es", bundle.base_pipeline)
        live_base_sha = sha256_prefixed(
            canonical_json_bytes(strip_es_pipeline_timestamps(live_pipe))
        )

        approval_doc, approval_sha = c8_report.approve_receipt(
            job_id=job_id,
            receipt_sha256=req.receipt_sha256,
            approver=req.approver,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=cfg,
            current_oracle_sha256=bundle.oracle_sha256,
            current_env_sha256=env_sha,
            current_bundle_sha256=bun_sha,
            live_base_sha256=live_base_sha,
        )
        updated = db.get_job(job_id)
        return ApprovalResponse(
            approval_sha256=approval_sha,
            job_id=job_id,
            approval_kind=str(approval_doc["approval_kind"]),
            report_sha256=str(approval_doc["report_sha256"]),
            state=updated.state if updated is not None else "approved",
        )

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
        updated = db.get_job(job_id)
        if updated is None:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"Job not found after rejection: {job_id}",
                http_status=404,
            )
        return _build_job_detail(updated)

    # 11. POST /v1/jobs/{job_id}/activate
    @app.post(
        "/v1/jobs/{job_id}/activate",
        response_model=ActivationResponse,
        dependencies=[Depends(_require_bearer_auth)],
    )
    def post_activate(job_id: str, req: ActivateRequest) -> ActivationResponse:
        job = db.get_job(job_id)
        if job is None:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"Job not found: {job_id}",
                http_status=404,
            )
        bundle = c2_store.load_case_bundle(job.case_id, cfg.cases_dir)
        env_sha = c6_c7_gates.resolve_environment_sha256(cfg)
        bun_sha = c6_c7_gates.compute_bundle_sha256(cfg, schemas)
        outcome = c9_release.activate_job(
            job_id=job_id,
            pipeline_id=req.pipeline_id,
            es_adapter=resolved_es,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=cfg,
            current_oracle_sha256=bundle.oracle_sha256,
            current_env_sha256=env_sha,
            current_bundle_sha256=bun_sha,
            expected_old_events=bundle.old_events,
        )
        updated = db.get_job(job_id)
        return ActivationResponse(
            ok=outcome.ok,
            stream=outcome.stream,
            seq=outcome.seq,
            parser_sha256=outcome.parser_sha256,
            manifest_sha256=outcome.manifest_sha256,
            state=updated.state if updated is not None else "activated",
            reason_code=outcome.reason_code.value if outcome.reason_code is not None else None,
            reinstalled_prior_sha256=outcome.reinstalled_prior_sha256,
        )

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
        )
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
