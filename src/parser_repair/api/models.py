"""Pydantic v2 request and response DTOs for the 21-route Workbench Control Plane API (Layer 4)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from parser_repair.config import MAX_MANUAL_PATCH_BYTES


class ErrorResponse(BaseModel):
    """Uniform structured error envelope returned for all WorkbenchError exceptions."""

    reason_code: str
    detail: str
    http_status: int


class HealthResponse(BaseModel):
    """Public unauthenticated health check payload (`GET /health`)."""

    status: Literal["ok", "degraded"]
    adapter_mode: Literal["live", "mock"]
    rsigma_mode: Literal["live", "mock"]
    sqlite_ok: bool
    api_token_ok: bool = True
    chain_head_seq: int
    refuse_run: bool
    eval_es_ok: bool | None
    sandbox_es_ok: bool | None
    llm_ok: bool | None
    display_banner: str = ""


class StatusResponse(BaseModel):
    """System status projection (`GET /v1/status`)."""

    adapter_mode: Literal["live", "mock"]
    rsigma_mode: Literal["live", "mock"]
    refuse_run: bool
    open_alarms: list[dict[str, Any]]
    queue_depth: int
    running_job_id: str | None
    active_streams: list[str]
    chain_head_seq: int


class MetricsResponse(BaseModel):
    """Inference-Lens & workflow operational telemetry (`GET /v1/metrics`)."""

    total_records: int
    jobs_by_state: dict[str, int]
    ttft_ms_p50: float | None
    ttft_ms_p95: float | None
    itl_ms_p50: float | None
    itl_ms_p95: float | None
    gate_pass_rate: float | None


class ScanRequest(BaseModel):
    """Request body for `POST /v1/scan`."""

    stream: str = Field(min_length=1, max_length=128)
    pipeline_id: str = Field(min_length=1, max_length=128)
    events: list[dict[str, Any]]
    oracle: dict[str, Any] | None = None
    base_pipeline_override: dict[str, Any] | None = None
    old_events: list[dict[str, Any]] | None = None
    index_mapping: dict[str, Any] | None = None
    sigma_rules_path: str | None = None


class ScanResponse(BaseModel):
    """Response body for `POST /v1/scan`."""

    case_ids: list[str]
    incident_digests: list[str]
    incidents_count: int
    reason_code: str | None = None


class CreateJobRequest(BaseModel):
    """Request body for `POST /v1/jobs`."""

    case_id: str = Field(pattern=r"^case-[0-9a-f]{16}$")
    stream: str = Field(min_length=1, max_length=128)
    method: Literal["c4", "b1_v1", "manual"] = "c4"
    mode: Literal["workflow", "benchmark"] = "workflow"
    manual_patch_json: dict[str, Any] | str | None = None
    run_immediately: bool = False

    @field_validator("manual_patch_json")
    @classmethod
    def _validate_manual_patch_size(
        cls,
        value: dict[str, Any] | str | None,
    ) -> dict[str, Any] | str | None:
        """Enforce the 64 KiB raw UTF-8 byte ceiling on inline manual patch strings."""
        if isinstance(value, str) and len(value.encode("utf-8")) > MAX_MANUAL_PATCH_BYTES:
            raise ValueError(
                f"manual_patch_json exceeds maximum allowed {MAX_MANUAL_PATCH_BYTES} bytes"
            )
        return value


class JobSummaryResponse(BaseModel):
    """Compact job listing entry returned by `GET /v1/jobs`."""

    job_id: str
    stream: str
    case_id: str
    method: str
    mode: str
    state: str
    reason_code: str | None
    queued_at: str


class JobListResponse(BaseModel):
    """Response body for `GET /v1/jobs`."""

    jobs: list[JobSummaryResponse]
    total: int


class JobDetailResponse(BaseModel):
    """Full job detail returned by `POST /v1/jobs`, `GET /v1/jobs/{job_id}`, re-attempt, reject."""

    job_id: str
    stream: str
    case_id: str
    method: str
    mode: str
    state: str
    reason_code: str | None
    queued_at: str
    attempts_used: int
    latest_receipt_sha256: str | None = None
    approval_sha256: str | None = None
    report_available: bool = False
    timings_ms: dict[str, float | None] | None = None


class ReAttemptRequest(BaseModel):
    """Request body for `POST /v1/jobs/{job_id}/re-attempt`."""

    reason: str | None = None
    run_immediately: bool = False
    manual_patch_json: dict[str, Any] | str | None = None

    @field_validator("manual_patch_json")
    @classmethod
    def _validate_manual_patch_size(
        cls,
        value: dict[str, Any] | str | None,
    ) -> dict[str, Any] | str | None:
        """Enforce the 64 KiB raw UTF-8 byte ceiling on re-attempt manual patch strings."""
        if isinstance(value, str) and len(value.encode("utf-8")) > MAX_MANUAL_PATCH_BYTES:
            raise ValueError(
                f"manual_patch_json exceeds maximum allowed {MAX_MANUAL_PATCH_BYTES} bytes"
            )
        return value


class ApproveRequest(BaseModel):
    """Request body for `POST /v1/jobs/{job_id}/approve`."""

    receipt_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    approver: str = Field(min_length=1, max_length=128)


class ApprovalResponse(BaseModel):
    """Response body for `POST /v1/jobs/{job_id}/approve`."""

    approval_sha256: str
    job_id: str
    approval_kind: str
    report_sha256: str
    state: str


class RejectRequest(BaseModel):
    """Request body for `POST /v1/jobs/{job_id}/reject`."""

    operator: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=500)


class ActivateRequest(BaseModel):
    """Request body for `POST /v1/jobs/{job_id}/activate`."""

    pipeline_id: str = Field(min_length=1, max_length=128)


class ActivationResponse(BaseModel):
    """Response body for `POST /v1/jobs/{job_id}/activate` and `POST /v1/restore`."""

    ok: bool
    stream: str
    seq: int
    parser_sha256: str
    manifest_sha256: str
    state: str
    reason_code: str | None = None
    reinstalled_prior_sha256: str | None = None


class BaselineApprovalRequest(BaseModel):
    """Request body for `POST /v1/approvals/baseline`."""

    stream: str = Field(min_length=1, max_length=128)
    parser_pipeline: dict[str, Any]
    package_version: str = Field(min_length=1, max_length=64)
    git_commit: str = Field(pattern=r"^[0-9a-f]{7,40}$")
    approver: str = Field(min_length=1, max_length=128)


class BaselineApprovalResponse(BaseModel):
    """Response body for `POST /v1/approvals/baseline`."""

    approval_sha256: str
    parser_sha256: str
    report_sha256: str
    seeded_activation_seq: int | None


class RestoreRequest(BaseModel):
    """Request body for `POST /v1/restore`."""

    stream: str = Field(min_length=1, max_length=128)
    pipeline_id: str = Field(min_length=1, max_length=128)
    reason_code: Literal["unapproved_write", "outcome_alarm", "approval_revoked"]
    operator: str = Field(min_length=1, max_length=128)


class RevokeRequest(BaseModel):
    """Request body for `POST /v1/revoke`."""

    approval_sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    revoked_by: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=500)


class RevokeResponse(BaseModel):
    """Response body for `POST /v1/revoke`."""

    revocation_sha256: str
    approval_sha256: str
    triggered_refuse_run: bool


class AckRequest(BaseModel):
    """Request body for `POST /v1/ack`."""

    stream: str = Field(min_length=1, max_length=128)
    pipeline_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=500)
    operator: str = Field(min_length=1, max_length=128)
    streams_to_pipelines: dict[str, str] | None = None


class AckResponse(BaseModel):
    """Response body for `POST /v1/ack`."""

    acked: bool
    refuse_run: bool
    seq: int


class OracleUpdateRequest(BaseModel):
    """Request body for `POST /v1/oracle`."""

    case_id: str = Field(pattern=r"^case-[0-9a-f]{16}$")
    oracle: dict[str, Any]


class OracleUpdateResponse(BaseModel):
    """Response body for `POST /v1/oracle`."""

    case_id: str
    oracle_sha256: str


class ReconcileRequest(BaseModel):
    """Request body for `POST /v1/reconcile`."""

    stream: str = Field(min_length=1, max_length=128)
    pipeline_id: str = Field(min_length=1, max_length=128)


class ReconcileResponse(BaseModel):
    """Response body for `POST /v1/reconcile`."""

    ok: bool
    stream: str
    expected_sha256: str | None
    live_sha256: str | None
    reason_code: str | None = None
    detail: str


class BackupRequest(BaseModel):
    """Request body for `POST /v1/backup`."""

    target_dir: str | None = None
    simulate_failure: bool = False


class BackupResponse(BaseModel):
    """Response body for `POST /v1/backup`."""

    ok: bool
    snapshot_dir: str
    manifest_sha256: str | None = None
    file_count: int
    reason_code: str | None = None


class DeleteExpiredRequest(BaseModel):
    """Request body for `POST /v1/delete-expired`."""

    operator: str = Field(min_length=1, max_length=128)
    retention_policy: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=500)
    target_items: list[dict[str, str]] = Field(min_length=1)


class DeleteExpiredResponse(BaseModel):
    """Response body for `POST /v1/delete-expired`."""

    tombstone_sha256: str
    deleted_count: int


class ExportEvidenceResponse(BaseModel):
    """Response body for `POST /v1/jobs/{job_id}/export-evidence`."""

    job_id: str
    zip_path: str
    manifest_sha256: str
    file_count: int


__all__ = [
    "AckRequest",
    "AckResponse",
    "ActivateRequest",
    "ActivationResponse",
    "ApprovalResponse",
    "ApproveRequest",
    "BackupRequest",
    "BackupResponse",
    "BaselineApprovalRequest",
    "BaselineApprovalResponse",
    "CreateJobRequest",
    "DeleteExpiredRequest",
    "DeleteExpiredResponse",
    "ErrorResponse",
    "ExportEvidenceResponse",
    "HealthResponse",
    "JobDetailResponse",
    "JobListResponse",
    "JobSummaryResponse",
    "MetricsResponse",
    "OracleUpdateRequest",
    "OracleUpdateResponse",
    "ReAttemptRequest",
    "ReconcileRequest",
    "ReconcileResponse",
    "RejectRequest",
    "RestoreRequest",
    "RevokeRequest",
    "RevokeResponse",
    "ScanRequest",
    "ScanResponse",
    "StatusResponse",
]
