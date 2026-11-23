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
import shutil
import uuid
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from parser_repair import PACKAGE_VERSION
from parser_repair.adapters.base import ESAdapter, LLMAdapter
from parser_repair.adapters.es_docker import DockerESAdapter
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_http import HttpLLMAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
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
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import ReasonCode, WorkbenchError

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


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
    db.init_schema()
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

    def _adapter_mode() -> Literal["live", "mock"]:
        return "mock" if (es_read.meta.is_mock or resolved_llm.meta.is_mock) else "live"

    def _rsigma_mode() -> Literal["live", "mock"]:
        return "live" if shutil.which(cfg.rsigma_bin) is not None else "mock"

    def _load_expected_token() -> str:
        check_secret_file_permissions(cfg.api_token_file)
        token = cfg.api_token_file.read_text(encoding="utf-8").strip()
        if not token:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "API bearer token file is empty",
                http_status=503,
            )
        return token

    def _require_bearer_auth(request: Request) -> None:
        auth_header = request.headers.get("authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "Missing bearer token",
                http_status=401,
            )
        provided = auth_header[len("Bearer ") :].strip()
        if not provided:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "Missing bearer token",
                http_status=401,
            )
        expected = _load_expected_token()
        if not hmac.compare_digest(provided, expected):
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "Invalid bearer token",
                http_status=403,
            )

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
        sqlite_ok = True
        head_seq = 0
        refuse_run = False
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
        queued = db.list_jobs(state="queued", limit=100)
        running = db.list_jobs(state="running", limit=10)
        head_seq, _ = db.get_chain_head()
        return StatusResponse(
            adapter_mode=_adapter_mode(),
            rsigma_mode=_rsigma_mode(),
            refuse_run=alarm_state.refuse_run,
            open_alarms=alarm_state.open_alarms,
            queue_depth=len(queued),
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
                ).encode("utf-8")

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
    ) -> JobListResponse:
        rows = db.list_jobs(state=state, case_id=case_id, method=method, limit=limit)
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
        return JobListResponse(jobs=summaries, total=len(summaries))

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
            target_root=Path(req.target_dir) if req.target_dir else None,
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
        if not report_path.is_file():
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"C8 HTML report not available for job {job_id}",
                http_status=404,
            )
        return Response(
            content=report_path.read_bytes(),
            media_type="text/html; charset=utf-8",
            headers={"Content-Security-Policy": c8_report.CSP_HEADER},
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
            output_dir=Path(out_dir) if out_dir else None,
        )
        return ExportEvidenceResponse(
            job_id=job_id,
            zip_path=exp.zip_path.as_posix(),
            manifest_sha256=exp.manifest_sha256,
            file_count=exp.file_count,
        )

    return app


__all__ = ["create_app"]
