"""C9 Release authority — SOLE `sandbox-es` pipeline writer (Layer 3, ADR-020).

AST-enforced invariants:
- ONLY module outside `es_access.py` and `adapters/` permitted to import
  `write_pipeline_c9_only` and `ROLE_C9`.
- Zero Layer-3 -> Layer-3 imports (never imports `startup_check` or `evidence_export`).
- Enforces exact `T12b` reinstall ordering (resolve failed `activate` row `ok=0` and
  transition job to `activation_failed` with `jobs.reason_code=None` FIRST, THEN claim
  a new `activations(action='reinstall', ok=NULL)` row, reinstall prior digest, and resolve).
- Enforces monotonic `outcome_alarm` restore (`P2 -> P1 -> P0 -> manual recovery`) by
  atomically revoking the bad active approval and selecting target via
  `db.select_monotonic_restore_target()`.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from typing import Any, Literal, NoReturn

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.adapters.base import ESAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core import backup, reconcile
from parser_repair.core.c8_report import (
    record_revocation_in_tx,
    registered_baseline,
    release_binding,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.db import ActivationRow, Database, JobRow
from parser_repair.core.es_access import ROLE_C9, ESReadClient, write_pipeline_c9_only
from parser_repair.core.grok_mapping import load_env_sha256
from parser_repair.core.outbox import OutboxWriter, empty_timings_ms
from parser_repair.core.platform_io import FileLock
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.errors import RESTORE_TRIGGER_CODES, ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

# Backward-compatible test alias pointing directly to canonical Layer-0 helper.
_load_env_sha256 = load_env_sha256


def _canonical_pipeline_sha256(pipeline: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of a timestamp-stripped ES pipeline dict."""
    return sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(pipeline)))


def _load_case_old_events(config: WorkbenchConfig, case_id: str) -> list[dict[str, Any]]:
    """Load `old_events` list from `var/cases/<case_id>.json`, or return empty list."""
    case_path = config.cases_dir / f"{case_id}.json"
    if not case_path.is_file():
        return []
    try:
        data = json.loads(case_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("old_events"), list):
            return [e for e in data["old_events"] if isinstance(e, dict)]
    except (OSError, ValueError) as exc:
        logger.warning(
            "Failed to load old_events for case=%s (%s)",
            case_id,
            exc.__class__.__name__,
        )
    return []


@dataclass(frozen=True)
class ActivationOutcome:
    """Structured outcome returned by `activate_job` and `restore_stream`."""

    ok: bool
    stream: str
    seq: int
    parser_sha256: str
    manifest: dict[str, Any]
    manifest_sha256: str
    reason_code: ReasonCode | None
    reinstalled_prior_sha256: str | None = None


def _build_release_manifest(
    *,
    job_id: str | None,
    stream: str,
    seq: int,
    action: str,
    approval_sha256: str,
    receipt_sha256: str | None,
    parser_sha256: str,
    restore_target_sha256: str | None,
    readback_matched: bool,
    reason_code: ReasonCode | None,
    schemas: SchemaRegistry,
    cas: CASStore,
    event_id_count: int = 0,
) -> tuple[dict[str, Any], str]:
    """Validate and persist a `ReleaseManifest v1` object into CAS."""
    manifest: dict[str, Any] = {
        "schema": "ReleaseManifest v1",
        "job_id": job_id,
        "producer": "C9 Activate/restore",
        "created_at": utc_now_iso(),
        "stream": stream,
        "seq": seq,
        "action": action,
        "approval_sha256": approval_sha256,
        "receipt_sha256": receipt_sha256,
        "parser_sha256": parser_sha256,
        "restore_target_sha256": restore_target_sha256,
        "parser_tag": f"{stream}:seq-{seq}",
        "event_id_count": event_id_count,
        "readback_matched": readback_matched,
        "reason_code": reason_code.value if reason_code is not None else None,
    }
    schemas.validate("ReleaseManifest v1", manifest)
    manifest_sha = cas.put_json(manifest)
    return (manifest, manifest_sha)


def _supersede_approved_job(
    *,
    job_id: str,
    method: str,
    mode: str,
    reason_code: ReasonCode,
    bundle_sha256: str,
    env_sha256: str,
    cas_digests: list[str],
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> None:
    """Transition an `approved` job to `superseded` and flush an outbox record."""
    logger.warning(
        "Superseding approved job=%s reason=%s",
        job_id,
        reason_code.value,
    )
    with db.write_tx() as conn:
        db.transition_job(job_id, "approved", "superseded", reason_code.value, conn=conn)
        outbox.append_in_tx(
            conn,
            {
                "job_id": job_id,
                "producer": "C9 Activate/restore",
                "step": "activation_superseded",
                "commit_sha": config.resolve_commit_sha(),
                "bundle_sha256": bundle_sha256,
                "environment_sha256": env_sha256,
                "method": method,
                "mode": mode,
                "seed": config.global_seed,
                "outcome": "superseded",
                "raised_by": "C9 Activate/restore",
                "reason_code": reason_code.value,
                "cas_digests": cas_digests,
                "timings_ms": empty_timings_ms(),
                "metrics": {},
            },
        )
    outbox.flush_pending()


@dataclass(frozen=True)
class _ActivationContext:
    """Validated pre-claim context for a C9 job activation."""

    job: JobRow
    approval_sha256: str
    receipt_sha256: str
    receipt_doc: dict[str, Any]
    candidate_sha256: str
    candidate_pipeline: dict[str, Any]
    commit_sha: str


def _supersede_approved_and_raise(
    *,
    job: JobRow,
    reason_code: ReasonCode,
    detail: str,
    bundle_sha256: str,
    env_sha256: str,
    cas_digests: list[str],
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> NoReturn:
    """Supersede an `approved` job and raise HTTP 409 `WorkbenchError`."""
    _supersede_approved_job(
        job_id=job.job_id,
        method=job.method,
        mode=job.mode,
        reason_code=reason_code,
        bundle_sha256=bundle_sha256,
        env_sha256=env_sha256,
        cas_digests=cas_digests,
        db=db,
        outbox=outbox,
        config=config,
    )
    raise WorkbenchError(reason_code, detail, http_status=409)


def _load_and_verify_approved_receipt(
    *,
    job: JobRow,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    current_oracle_sha256: str,
    current_env_sha256: str,
    current_bundle_sha256: str,
) -> tuple[str, str, dict[str, Any]]:
    """Verify approval, revocation, receipt validity, and staleness locks."""
    job_id = job.job_id
    approval = db.get_approval_for_job(job_id)
    if approval is None or approval.get("receipt_sha256") is None:
        _supersede_approved_and_raise(
            job=job,
            reason_code=ReasonCode.APPROVAL_REVOKED,
            detail=f"No receipt approval found for job {job_id}",
            bundle_sha256=current_bundle_sha256,
            env_sha256=current_env_sha256,
            cas_digests=[],
            db=db,
            outbox=outbox,
            config=config,
        )

    approval_sha256 = str(approval["approval_sha256"])
    receipt_sha256 = str(approval["receipt_sha256"])

    # Check revocation BEFORE hitting ES so revoked approvals supersede cleanly (0 writes).
    if db.is_approval_revoked(approval_sha256):
        _supersede_approved_and_raise(
            job=job,
            reason_code=ReasonCode.APPROVAL_REVOKED,
            detail=f"Approval {approval_sha256} for job {job_id} has been revoked",
            bundle_sha256=current_bundle_sha256,
            env_sha256=current_env_sha256,
            cas_digests=[approval_sha256],
            db=db,
            outbox=outbox,
            config=config,
        )

    latest_receipt = db.get_latest_receipt_for_job(job_id)
    if (
        latest_receipt is None
        or latest_receipt["voided_at"] is not None
        or latest_receipt["receipt_sha256"] != receipt_sha256
    ):
        _supersede_approved_and_raise(
            job=job,
            reason_code=ReasonCode.RECEIPT_CHANGED,
            detail=f"Receipt for job {job_id} was voided or superseded",
            bundle_sha256=current_bundle_sha256,
            env_sha256=current_env_sha256,
            cas_digests=[receipt_sha256],
            db=db,
            outbox=outbox,
            config=config,
        )

    receipt_doc = cas.get_json(receipt_sha256)
    schemas.validate("EvidenceReceipt v1", receipt_doc)

    if (
        receipt_doc["oracle_sha256"] != current_oracle_sha256
        or receipt_doc["environment_sha256"] != current_env_sha256
        or receipt_doc["bundle_sha256"] != current_bundle_sha256
    ):
        _supersede_approved_and_raise(
            job=job,
            reason_code=ReasonCode.RECEIPT_STALE,
            detail="Receipt locks (oracle/environment/bundle) are stale at activation claim time",
            bundle_sha256=receipt_doc["bundle_sha256"],
            env_sha256=current_env_sha256,
            cas_digests=[receipt_sha256, approval_sha256],
            db=db,
            outbox=outbox,
            config=config,
        )

    return (approval_sha256, receipt_sha256, receipt_doc)


def _check_release_binding(
    stream: str, pipeline_id: str, config: WorkbenchConfig, db: Database
) -> None:
    """Verify the enrolled destination and the first activation before any release side effect."""
    configured_id, expected_sha = registered_baseline(config, stream)
    if pipeline_id != configured_id:
        raise WorkbenchError(
            ReasonCode.REFUSE_RUN,
            "Destination conflicts with the stream registration",
            http_status=409,
        )
    with db.read_conn() as conn:
        first = conn.execute(
            "SELECT parser_sha256, approval_sha256 FROM activations WHERE stream=? AND seq=1",
            (stream,),
        ).fetchone()
        if first is None:
            return  # The regular lifecycle rejects a missing active baseline.
        if first["parser_sha256"] != expected_sha:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                "Historical baseline differs from stream registration",
                http_status=409,
            )
        row = conn.execute(
            "SELECT json_extract(record_json, '$.cas_digests[2]') FROM record_outbox "
            "WHERE json_extract(record_json, '$.step')='approve_baseline' AND "
            "json_extract(record_json, '$.cas_digests[1]')=? ORDER BY seq LIMIT 1",
            (first["approval_sha256"],),
        ).fetchone()
    if row is not None and row[0] is not None:
        binding = release_binding(stream, pipeline_id)
        expected_binding = sha256_prefixed(canonical_json_bytes(binding))
        if row[0] != expected_binding:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                "Destination differs from the original enrolment",
                http_status=409,
            )


def _record_release_alarm(
    conn: sqlite3.Connection,
    config: WorkbenchConfig,
    outbox: OutboxWriter,
    reason: ReasonCode,
    *,
    job_id: str | None = None,
) -> None:
    """Record a durable alarm without depending on the manifest store or an ES call."""
    outbox.append_in_tx(
        conn,
        {
            "job_id": job_id,
            "producer": "C9 Activate/restore",
            "step": "alarm_raised",
            "commit_sha": config.resolve_commit_sha(),
            "bundle_sha256": ZERO_SHA256_PREFIXED,
            "environment_sha256": load_env_sha256(config),
            "method": None,
            "mode": "system",
            "seed": config.global_seed,
            "outcome": "alarm",
            "raised_by": "C9 Activate/restore",
            "reason_code": reason.value,
            "cas_digests": [],
            "timings_ms": empty_timings_ms(),
            "metrics": {"adapter_is_mock": config.adapter_mode == "mock", "refuse_run": True},
        },
    )


def _enforce_release_binding(
    stream: str, pipeline_id: str, config: WorkbenchConfig, db: Database, outbox: OutboxWriter
) -> None:
    """Latch a refusal alarm for unknown, ambiguous or mismatched release destinations."""
    try:
        _check_release_binding(stream, pipeline_id, config, db)
    except WorkbenchError:
        with db.write_tx() as conn:
            _record_release_alarm(conn, config, outbox, ReasonCode.UNAPPROVED_WRITE)
        outbox.flush_pending()
        raise


def _close_interrupted_claims(
    rows: list[ActivationRow],
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> None:
    """Release unfinished slots under the C9 lock and quarantine their unknown ES outcome."""
    if not rows:
        return
    with db.write_tx() as conn:
        for row in rows:
            db.resolve_activation(
                stream=row.stream,
                seq=row.seq,
                ok=0,
                reason_code=ReasonCode.INTERRUPTED.value,
                conn=conn,
            )
            job = db.get_job(row.job_id, conn=conn) if row.job_id is not None else None
            if job is not None and job.state == "approved":
                db.transition_job(job.job_id, "approved", "activation_failed", None, conn=conn)
            _record_release_alarm(conn, config, outbox, ReasonCode.INTERRUPTED, job_id=row.job_id)
    outbox.flush_pending()


@contextmanager
def _guard_release_claims(
    stream: str,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> Iterator[None]:
    """Close newly acquired claims on unexpected failure, under the caller's C9 lock."""
    previous = {(r.stream, r.seq) for r in db.get_inflight_activations()}
    try:
        yield
    except Exception as exc:
        claims = [
            r
            for r in db.get_inflight_activations()
            if r.stream == stream and (r.stream, r.seq) not in previous
        ]
        if claims:
            logger.exception("C9 release interrupted after a claim on stream %s", stream)
            _close_interrupted_claims(claims, db, outbox, config)
        if isinstance(exc, (OSError, sqlite3.Error)) or (
            claims and not isinstance(exc, WorkbenchError)
        ):
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "Release evidence could not be persisted",
                http_status=503,
            ) from exc
        raise


def _validate_activation_preconditions(
    *,
    job_id: str,
    pipeline_id: str,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    current_oracle_sha256: str,
    current_env_sha256: str,
    current_bundle_sha256: str,
) -> _ActivationContext:
    """Validate system alarm state, approval, receipt locks, and pre-activation reconcile."""
    alarm_state = outbox.get_system_alarm_state()
    if alarm_state.refuse_run:
        logger.warning("Activation refused for job=%s: refuse_run is active", job_id)
        raise WorkbenchError(
            ReasonCode.REFUSE_RUN,
            "Activation refused: active system alarm, backup failure, or revoked approval",
            http_status=503,
        )

    job = db.get_job(job_id)
    if job is None:
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Job not found: {job_id}",
            http_status=404,
        )
    if job.state != "approved":
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Job {job_id} must be in 'approved' state to activate, got {job.state!r}",
            http_status=409,
        )

    approval_sha256, receipt_sha256, receipt_doc = _load_and_verify_approved_receipt(
        job=job,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=config,
        current_oracle_sha256=current_oracle_sha256,
        current_env_sha256=current_env_sha256,
        current_bundle_sha256=current_bundle_sha256,
    )

    _enforce_release_binding(job.stream, pipeline_id, config, db, outbox)
    rec_res = reconcile.check_stream(
        stream=job.stream,
        pipeline_id=pipeline_id,
        es_read=es_read,
        db=db,
        outbox=outbox,
        config=config,
        raise_alarm_on_mismatch=True,
        acquire_lock=False,
    )
    if not rec_res.ok:
        err_code = rec_res.reason_code or ReasonCode.UNAPPROVED_WRITE
        logger.warning(
            "Pre-activation reconcile failed for job=%s stream=%s reason=%s",
            job_id,
            job.stream,
            err_code.value,
        )
        raise WorkbenchError(
            err_code,
            f"Pre-activation reconcile failed: {rec_res.detail}",
            http_status=409,
        )

    if rec_res.live_sha256 != receipt_doc["base_sha256"]:
        _supersede_approved_and_raise(
            job=job,
            reason_code=ReasonCode.RECEIPT_CHANGED,
            detail="Active sandbox-es digest differs from receipt base_sha256",
            bundle_sha256=receipt_doc["bundle_sha256"],
            env_sha256=current_env_sha256,
            cas_digests=[receipt_sha256, approval_sha256],
            db=db,
            outbox=outbox,
            config=config,
        )

    candidate_sha256 = str(receipt_doc["candidate_sha256"])
    candidate_pipeline = cas.get_json(candidate_sha256)
    return _ActivationContext(
        job=job,
        approval_sha256=approval_sha256,
        receipt_sha256=receipt_sha256,
        receipt_doc=receipt_doc,
        candidate_sha256=candidate_sha256,
        candidate_pipeline=candidate_pipeline,
        commit_sha=config.resolve_commit_sha(),
    )


def _claim_activation_slot(
    *,
    ctx: _ActivationContext,
    current_env_sha256: str,
    es_read: ESReadClient,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> tuple[ActivationRow | None, ActivationRow]:
    """Claim an in-flight `activations(action='activate', ok=NULL)` row in `BEGIN IMMEDIATE`."""
    job = ctx.job
    revoked_in_tx = False
    prior_act: ActivationRow | None = None
    claimed: ActivationRow | None = None
    with db.write_tx() as conn:
        fresh_job = db.get_job(job.job_id, conn=conn)
        if fresh_job is None or fresh_job.state != "approved":
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"Job {job.job_id} is no longer in 'approved' state",
                http_status=409,
            )
        if db.is_approval_revoked(ctx.approval_sha256, conn=conn):
            db.transition_job(
                job.job_id,
                "approved",
                "superseded",
                ReasonCode.APPROVAL_REVOKED.value,
                conn=conn,
            )
            outbox.append_in_tx(
                conn,
                {
                    "job_id": job.job_id,
                    "producer": "C9 Activate/restore",
                    "step": "activation_superseded",
                    "commit_sha": ctx.commit_sha,
                    "bundle_sha256": ctx.receipt_doc["bundle_sha256"],
                    "environment_sha256": current_env_sha256,
                    "method": job.method,
                    "mode": job.mode,
                    "seed": config.global_seed,
                    "outcome": "superseded",
                    "raised_by": "C9 Activate/restore",
                    "reason_code": ReasonCode.APPROVAL_REVOKED.value,
                    "cas_digests": [ctx.approval_sha256],
                    "timings_ms": empty_timings_ms(),
                    "metrics": {},
                },
            )
            revoked_in_tx = True
        else:
            prior_act = db.get_latest_active_activation(
                job.stream,
                require_unrevoked=True,
                conn=conn,
            )
            claimed = db.claim_activation(
                stream=job.stream,
                job_id=job.job_id,
                approval_sha256=ctx.approval_sha256,
                parser_sha256=ctx.candidate_sha256,
                action="activate",
                reason_code=None,
                conn=conn,
            )
            outbox.append_in_tx(
                conn,
                {
                    "job_id": job.job_id,
                    "producer": "C9 Activate/restore",
                    "step": "activation_claimed",
                    "commit_sha": ctx.commit_sha,
                    "bundle_sha256": ctx.receipt_doc["bundle_sha256"],
                    "environment_sha256": current_env_sha256,
                    "model_sha256": ctx.receipt_doc.get("model_sha256"),
                    "method": job.method,
                    "mode": job.mode,
                    "seed": config.global_seed,
                    "outcome": "in_flight",
                    "reason_code": None,
                    "cas_digests": [ctx.approval_sha256, ctx.candidate_sha256],
                    "timings_ms": empty_timings_ms(),
                    "metrics": {"adapter_is_mock": es_read.meta.is_mock},
                },
            )
    outbox.flush_pending()

    if revoked_in_tx or claimed is None:
        raise WorkbenchError(
            ReasonCode.APPROVAL_REVOKED,
            "Approval revoked before activation claim",
            http_status=409,
        )
    return (prior_act, claimed)


def _push_and_verify_readback(
    *,
    es_adapter: ESAdapter,
    es_read: ESReadClient,
    pipeline_id: str,
    pipeline_body: dict[str, Any],
    expected_sha256: str,
    log_label: str,
) -> tuple[bool, ReasonCode | None, float]:
    """Push pipeline via sole C9 write chokepoint and verify canonical GET read-back."""
    t0 = time.perf_counter()
    matched = False
    fail_code: ReasonCode | None = None
    try:
        write_pipeline_c9_only(es_adapter, pipeline_id, pipeline_body, role=ROLE_C9)
        readback_body = es_read.get_pipeline("sandbox-es", pipeline_id)
        readback_sha = _canonical_pipeline_sha256(readback_body)
        if readback_sha == expected_sha256:
            matched = True
        else:
            logger.error(
                "%s readback mismatch expected=%s actual=%s",
                log_label,
                expected_sha256,
                readback_sha,
            )
            fail_code = ReasonCode.READBACK_MISMATCH
    except WorkbenchError as exc:
        logger.error("%s ES write/readback error reason=%s", log_label, exc.reason_code.value)
        fail_code = ReasonCode.DEPENDENCY_ERROR
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return (matched, fail_code, elapsed_ms)


def _run_post_release_c7_smoke(
    *,
    ctx: _ActivationContext,
    pipeline_id: str,
    manifest_sha: str,
    current_env_sha256: str,
    expected_old_events: list[dict[str, Any]] | None,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> None:
    """Run post-release C7 smoke replay on `sandbox-es`, raising alarms on error/mismatch."""
    job = ctx.job
    old_events = (
        expected_old_events
        if expected_old_events is not None
        else _load_case_old_events(config, job.case_id)
    )
    if not old_events:
        return

    try:
        from parser_repair.core import c6_c7_gates  # Layer 3 -> Layer 2

        replay_ok, _, replay_sha = c6_c7_gates.run_post_release_replay(
            stream=job.stream,
            pipeline_id=pipeline_id,
            expected_old_events=old_events,
            es_read=es_read,
            schemas=schemas,
            cas=cas,
            job_id=job.job_id,
        )
    except ImportError:
        logger.warning(
            "Post-release C7 replay unavailable (ImportError) for job=%s stream=%s",
            job.job_id,
            job.stream,
        )
        return
    except WorkbenchError as exc:
        logger.warning(
            "Post-release C7 replay error after commit job=%s stream=%s reason=%s",
            job.job_id,
            job.stream,
            exc.reason_code.value,
        )
        with db.write_tx() as conn:
            outbox.append_in_tx(
                conn,
                {
                    "job_id": job.job_id,
                    "producer": "C9 Activate/restore",
                    "step": "alarm_raised",
                    "commit_sha": ctx.commit_sha,
                    "bundle_sha256": ctx.receipt_doc["bundle_sha256"],
                    "environment_sha256": current_env_sha256,
                    "method": job.method,
                    "mode": job.mode,
                    "seed": config.global_seed,
                    "outcome": "alarm",
                    "raised_by": "C7 post-release replay",
                    "reason_code": ReasonCode.OUTCOME_ALARM.value,
                    "cas_digests": [manifest_sha],
                    "timings_ms": empty_timings_ms(),
                    "metrics": {
                        "adapter_is_mock": es_read.meta.is_mock,
                        "post_release_c7_error": True,
                        "refuse_run": True,
                    },
                },
            )
        outbox.flush_pending()
        return

    if not replay_ok:
        logger.warning(
            "Post-release C7 replay mismatch job=%s stream=%s; raising outcome_alarm",
            job.job_id,
            job.stream,
        )
        with db.write_tx() as conn:
            outbox.append_in_tx(
                conn,
                {
                    "job_id": job.job_id,
                    "producer": "C9 Activate/restore",
                    "step": "alarm_raised",
                    "commit_sha": ctx.commit_sha,
                    "bundle_sha256": ctx.receipt_doc["bundle_sha256"],
                    "environment_sha256": current_env_sha256,
                    "method": job.method,
                    "mode": job.mode,
                    "seed": config.global_seed,
                    "outcome": "alarm",
                    "raised_by": "C7 post-release replay",
                    "reason_code": ReasonCode.OUTCOME_ALARM.value,
                    "cas_digests": [replay_sha, manifest_sha],
                    "timings_ms": empty_timings_ms(),
                    "metrics": {
                        "adapter_is_mock": es_read.meta.is_mock,
                        "refuse_run": True,
                    },
                },
            )
        outbox.flush_pending()


def _finalize_activation_success(
    *,
    ctx: _ActivationContext,
    claimed: ActivationRow,
    manifest: dict[str, Any],
    manifest_sha: str,
    pipeline_id: str,
    current_env_sha256: str,
    expected_old_events: list[dict[str, Any]] | None,
    run_backup: bool,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> ActivationOutcome:
    """Flush outbox, run post-release C7 smoke + optional backup, and return success outcome."""
    outbox.flush_pending()
    _run_post_release_c7_smoke(
        ctx=ctx,
        pipeline_id=pipeline_id,
        manifest_sha=manifest_sha,
        current_env_sha256=current_env_sha256,
        expected_old_events=expected_old_events,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=config,
    )
    if run_backup:
        backup.create_snapshot(
            db=db,
            outbox=outbox,
            config=config,
            acquire_lock=False,
        )
    return ActivationOutcome(
        ok=True,
        stream=ctx.job.stream,
        seq=claimed.seq,
        parser_sha256=ctx.candidate_sha256,
        manifest=manifest,
        manifest_sha256=manifest_sha,
        reason_code=None,
        reinstalled_prior_sha256=None,
    )


def _resolve_failed_activation_step(
    *,
    ctx: _ActivationContext,
    claimed: ActivationRow,
    resolved_fail_code: ReasonCode,
    es_readback_matched: bool,
    c9_ms: float,
    current_env_sha256: str,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> str:
    """Resolve failed `activate` row `ok=0` and transition job to `activation_failed` (T12b #1)."""
    job = ctx.job
    # Immutable schema.sql CHECK restricts activations(ok=0).reason_code to
    # ('readback_mismatch', 'dependency_error', 'interrupted'); exact
    # ReasonCode.APPROVAL_REVOKED is recorded in ReleaseManifest v1, outbox, and error.
    db_fail_code = (
        ReasonCode.INTERRUPTED
        if resolved_fail_code == ReasonCode.APPROVAL_REVOKED
        else resolved_fail_code
    )
    _, fail_manifest_sha = _build_release_manifest(
        job_id=job.job_id,
        stream=job.stream,
        seq=claimed.seq,
        action="activate",
        approval_sha256=ctx.approval_sha256,
        receipt_sha256=ctx.receipt_sha256,
        parser_sha256=ctx.candidate_sha256,
        restore_target_sha256=None,
        readback_matched=es_readback_matched,
        reason_code=resolved_fail_code,
        schemas=schemas,
        cas=cas,
    )
    with db.write_tx() as conn:
        db.resolve_activation(
            stream=job.stream,
            seq=claimed.seq,
            ok=0,
            reason_code=db_fail_code.value,
            conn=conn,
        )
        db.transition_job(job.job_id, "approved", "activation_failed", None, conn=conn)
        outbox.append_in_tx(
            conn,
            {
                "job_id": job.job_id,
                "producer": "C9 Activate/restore",
                "step": "activate_failed",
                "commit_sha": ctx.commit_sha,
                "bundle_sha256": ctx.receipt_doc["bundle_sha256"],
                "environment_sha256": current_env_sha256,
                "model_sha256": ctx.receipt_doc.get("model_sha256"),
                "method": job.method,
                "mode": job.mode,
                "seed": config.global_seed,
                "outcome": "failed",
                "raised_by": "C9 Activate/restore",
                "reason_code": resolved_fail_code.value,
                "cas_digests": [fail_manifest_sha, ctx.candidate_sha256],
                "timings_ms": empty_timings_ms(total_ms=c9_ms, c9_ms=c9_ms),
                "metrics": {
                    "adapter_is_mock": es_read.meta.is_mock,
                    "readback_matched": es_readback_matched,
                },
            },
        )
    outbox.flush_pending()
    return fail_manifest_sha


def _record_reinstall_outcome(
    *,
    ctx: _ActivationContext,
    prior_act: ActivationRow,
    prior_receipt_sha: str | None,
    reinstall_claimed: ActivationRow,
    reinstall_ok: bool,
    reinstall_err: ReasonCode | None,
    current_env_sha256: str,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> str | None:
    """Persist T12b reinstall manifest, resolve activation row, and flush outbox record."""
    job = ctx.job
    if reinstall_ok:
        _, manifest_sha = _build_release_manifest(
            job_id=job.job_id,
            stream=job.stream,
            seq=reinstall_claimed.seq,
            action="reinstall",
            approval_sha256=prior_act.approval_sha256,
            receipt_sha256=prior_receipt_sha,
            parser_sha256=prior_act.parser_sha256,
            restore_target_sha256=prior_act.parser_sha256,
            readback_matched=True,
            reason_code=None,
            schemas=schemas,
            cas=cas,
        )
        with db.write_tx() as conn:
            db.resolve_activation(
                stream=job.stream,
                seq=reinstall_claimed.seq,
                ok=1,
                reason_code=None,
                conn=conn,
            )
            outbox.append_in_tx(
                conn,
                {
                    "job_id": job.job_id,
                    "producer": "C9 Activate/restore",
                    "step": "reinstall",
                    "commit_sha": ctx.commit_sha,
                    "bundle_sha256": ctx.receipt_doc["bundle_sha256"],
                    "environment_sha256": current_env_sha256,
                    "method": job.method,
                    "mode": job.mode,
                    "seed": config.global_seed,
                    "outcome": "ok",
                    "reason_code": None,
                    "cas_digests": [manifest_sha, prior_act.parser_sha256],
                    "timings_ms": empty_timings_ms(),
                    "metrics": {
                        "adapter_is_mock": es_read.meta.is_mock,
                        "readback_matched": True,
                    },
                },
            )
        outbox.flush_pending()
        return prior_act.parser_sha256

    err_final = reinstall_err or ReasonCode.READBACK_MISMATCH
    _, fail_sha = _build_release_manifest(
        job_id=job.job_id,
        stream=job.stream,
        seq=reinstall_claimed.seq,
        action="reinstall",
        approval_sha256=prior_act.approval_sha256,
        receipt_sha256=prior_receipt_sha,
        parser_sha256=prior_act.parser_sha256,
        restore_target_sha256=prior_act.parser_sha256,
        readback_matched=False,
        reason_code=err_final,
        schemas=schemas,
        cas=cas,
    )
    with db.write_tx() as conn:
        db.resolve_activation(
            stream=job.stream,
            seq=reinstall_claimed.seq,
            ok=0,
            reason_code=err_final.value,
            conn=conn,
        )
        outbox.append_in_tx(
            conn,
            {
                "job_id": job.job_id,
                "producer": "C9 Activate/restore",
                "step": "alarm_raised",
                "commit_sha": ctx.commit_sha,
                "bundle_sha256": ctx.receipt_doc["bundle_sha256"],
                "environment_sha256": current_env_sha256,
                "method": job.method,
                "mode": job.mode,
                "seed": config.global_seed,
                "outcome": "alarm",
                "raised_by": "C9 Activate/restore",
                "reason_code": err_final.value,
                "cas_digests": [fail_sha],
                "timings_ms": empty_timings_ms(),
                "metrics": {
                    "adapter_is_mock": es_read.meta.is_mock,
                    "refuse_run": True,
                },
            },
        )
    outbox.flush_pending()
    return None


def _execute_prior_reinstall(
    *,
    ctx: _ActivationContext,
    prior_act: ActivationRow,
    pipeline_id: str,
    current_env_sha256: str,
    es_adapter: ESAdapter,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> str | None:
    """Claim a new `reinstall` slot, push prior parser, and record outcome (T12b #2)."""
    job = ctx.job
    prior_pipeline = cas.get_json(prior_act.parser_sha256)
    prior_approval_row = db.get_approval_by_sha(prior_act.approval_sha256)
    prior_receipt_sha = (
        str(prior_approval_row["receipt_sha256"])
        if prior_approval_row and prior_approval_row.get("receipt_sha256")
        else None
    )
    with db.write_tx() as conn:
        reinstall_claimed = db.claim_activation(
            stream=job.stream,
            job_id=job.job_id,
            approval_sha256=prior_act.approval_sha256,
            parser_sha256=prior_act.parser_sha256,
            action="reinstall",
            reason_code=None,
            conn=conn,
        )

    reinstall_ok, reinstall_err, _ = _push_and_verify_readback(
        es_adapter=es_adapter,
        es_read=es_read,
        pipeline_id=pipeline_id,
        pipeline_body=prior_pipeline,
        expected_sha256=prior_act.parser_sha256,
        log_label=f"T12b reinstall job={job.job_id} stream={job.stream}",
    )
    return _record_reinstall_outcome(
        ctx=ctx,
        prior_act=prior_act,
        prior_receipt_sha=prior_receipt_sha,
        reinstall_claimed=reinstall_claimed,
        reinstall_ok=reinstall_ok,
        reinstall_err=reinstall_err,
        current_env_sha256=current_env_sha256,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=config,
    )


def _reinstall_after_readback_mismatch(
    *,
    ctx: _ActivationContext,
    claimed: ActivationRow,
    prior_act: ActivationRow | None,
    pipeline_id: str,
    resolved_fail_code: ReasonCode,
    es_readback_matched: bool,
    c9_ms: float,
    current_env_sha256: str,
    es_adapter: ESAdapter,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> NoReturn:
    """Execute exact T12b order: resolve failed activate FIRST, then claim & reinstall prior."""
    fail_manifest_sha = _resolve_failed_activation_step(
        ctx=ctx,
        claimed=claimed,
        resolved_fail_code=resolved_fail_code,
        es_readback_matched=es_readback_matched,
        c9_ms=c9_ms,
        current_env_sha256=current_env_sha256,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=config,
    )

    reinstalled_sha: str | None = None
    if prior_act is not None:
        reinstalled_sha = _execute_prior_reinstall(
            ctx=ctx,
            prior_act=prior_act,
            pipeline_id=pipeline_id,
            current_env_sha256=current_env_sha256,
            es_adapter=es_adapter,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
        )

    raise WorkbenchError(
        resolved_fail_code,
        (
            f"Activation failed with {resolved_fail_code.value}; "
            f"prior digest reinstalled={reinstalled_sha}"
        ),
        http_status=409 if resolved_fail_code == ReasonCode.APPROVAL_REVOKED else 503,
        context={
            "stream": ctx.job.stream,
            "seq": claimed.seq,
            "manifest_sha256": fail_manifest_sha,
            "reinstalled_prior_sha256": reinstalled_sha,
        },
    )


def _commit_activation_success_in_tx(
    conn: Any,
    *,
    ctx: _ActivationContext,
    claimed: ActivationRow,
    manifest_sha: str,
    c9_ms: float,
    current_env_sha256: str,
    es_read: ESReadClient,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> None:
    """Resolve `activate` row `ok=1`, transition job to `activated`, and record outbox entry."""
    db.resolve_activation(
        stream=ctx.job.stream,
        seq=claimed.seq,
        ok=1,
        reason_code=None,
        conn=conn,
    )
    db.transition_job(ctx.job.job_id, "approved", "activated", None, conn=conn)
    outbox.append_in_tx(
        conn,
        {
            "job_id": ctx.job.job_id,
            "producer": "C9 Activate/restore",
            "step": "activate",
            "commit_sha": ctx.commit_sha,
            "bundle_sha256": ctx.receipt_doc["bundle_sha256"],
            "environment_sha256": current_env_sha256,
            "model_sha256": ctx.receipt_doc.get("model_sha256"),
            "method": ctx.job.method,
            "mode": ctx.job.mode,
            "seed": config.global_seed,
            "outcome": "ok",
            "reason_code": None,
            "cas_digests": [manifest_sha, ctx.candidate_sha256, ctx.approval_sha256],
            "timings_ms": empty_timings_ms(total_ms=c9_ms, c9_ms=c9_ms),
            "metrics": {
                "adapter_is_mock": es_read.meta.is_mock,
                "readback_matched": True,
            },
        },
    )


def activate_job(
    *,
    job_id: str,
    pipeline_id: str,
    es_adapter: ESAdapter,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    current_oracle_sha256: str,
    current_env_sha256: str,
    current_bundle_sha256: str,
    expected_old_events: list[dict[str, Any]] | None = None,
    run_backup: bool = True,
) -> ActivationOutcome:
    """Atomically activate an approved job onto `sandbox-es` with read-back & T12b reinstall."""
    with FileLock(config.activation_lock_path, blocking=False), ExitStack() as guard:
        ctx = _validate_activation_preconditions(
            job_id=job_id,
            pipeline_id=pipeline_id,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
            current_oracle_sha256=current_oracle_sha256,
            current_env_sha256=current_env_sha256,
            current_bundle_sha256=current_bundle_sha256,
        )
        guard.enter_context(_guard_release_claims(ctx.job.stream, db, outbox, config))
        prior_act, claimed = _claim_activation_slot(
            ctx=ctx,
            current_env_sha256=current_env_sha256,
            es_read=es_read,
            db=db,
            outbox=outbox,
            config=config,
        )

        matched, fail_code, c9_ms = _push_and_verify_readback(
            es_adapter=es_adapter,
            es_read=es_read,
            pipeline_id=pipeline_id,
            pipeline_body=ctx.candidate_pipeline,
            expected_sha256=ctx.candidate_sha256,
            log_label=f"Activation job={job_id} stream={ctx.job.stream}",
        )
        es_readback_matched = matched
        approval_sha256 = ctx.approval_sha256

        if matched:
            revoked_after_es = False
            manifest, manifest_sha = _build_release_manifest(
                job_id=job_id,
                stream=ctx.job.stream,
                seq=claimed.seq,
                action="activate",
                approval_sha256=approval_sha256,
                receipt_sha256=ctx.receipt_sha256,
                parser_sha256=ctx.candidate_sha256,
                restore_target_sha256=None,
                readback_matched=True,
                reason_code=None,
                schemas=schemas,
                cas=cas,
            )
            with db.write_tx() as conn:
                if db.is_approval_revoked(approval_sha256, conn=conn):
                    revoked_after_es = True
                else:
                    _commit_activation_success_in_tx(
                        conn,
                        ctx=ctx,
                        claimed=claimed,
                        manifest_sha=manifest_sha,
                        c9_ms=c9_ms,
                        current_env_sha256=current_env_sha256,
                        es_read=es_read,
                        db=db,
                        outbox=outbox,
                        config=config,
                    )
            if revoked_after_es:
                logger.warning(
                    "Approval revoked after ES write job=%s stream=%s; reinstalling",
                    job_id,
                    ctx.job.stream,
                )
                fail_code = ReasonCode.APPROVAL_REVOKED
            else:
                return _finalize_activation_success(
                    ctx=ctx,
                    claimed=claimed,
                    manifest=manifest,
                    manifest_sha=manifest_sha,
                    pipeline_id=pipeline_id,
                    current_env_sha256=current_env_sha256,
                    expected_old_events=expected_old_events,
                    run_backup=run_backup,
                    es_read=es_read,
                    db=db,
                    cas=cas,
                    outbox=outbox,
                    schemas=schemas,
                    config=config,
                )

        _reinstall_after_readback_mismatch(
            ctx=ctx,
            claimed=claimed,
            prior_act=prior_act,
            pipeline_id=pipeline_id,
            resolved_fail_code=fail_code or ReasonCode.READBACK_MISMATCH,
            es_readback_matched=es_readback_matched,
            c9_ms=c9_ms,
            current_env_sha256=current_env_sha256,
            es_adapter=es_adapter,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
        )



def _select_restore_target(
    *,
    stream: str,
    reason_code: ReasonCode,
    operator: str,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> tuple[str, str, str | None]:
    """Select monotonic restore target `(parser_sha, approval_sha, receipt_sha)` atomically."""
    exhausted = False
    target_parser_sha = ""
    target_approval_sha = ""
    target_receipt_sha: str | None = None

    with db.write_tx() as conn:
        if reason_code == ReasonCode.UNAPPROVED_WRITE:
            latest_clean = db.get_latest_active_activation(
                stream,
                require_unrevoked=True,
                conn=conn,
            )
            if latest_clean is None:
                exhausted = True
            else:
                target_parser_sha = latest_clean.parser_sha256
                target_approval_sha = latest_clean.approval_sha256
        else:
            # outcome_alarm or approval_revoked: auto-revoke bad active approval + monotonic CTE
            bad_act = db.get_latest_active_activation(
                stream,
                require_unrevoked=False,
                conn=conn,
            )
            if bad_act is None:
                exhausted = True
            else:
                if not db.is_approval_revoked(bad_act.approval_sha256, conn=conn):
                    record_revocation_in_tx(
                        conn,
                        approval_sha256=bad_act.approval_sha256,
                        revoked_by=operator,
                        reason=(
                            f"Automatic revocation during {reason_code.value} "
                            f"restore on {stream}"
                        ),
                        db=db,
                        cas=cas,
                        outbox=outbox,
                        schemas=schemas,
                        config=config,
                        stream=stream,
                        force_refuse_run=True,
                    )
                target = db.select_monotonic_restore_target(
                    stream,
                    bad_act.parser_sha256,
                    conn=conn,
                )
                if target is None:
                    exhausted = True
                else:
                    target_parser_sha = target.parser_sha256
                    target_approval_sha = target.approval_sha256

        if not exhausted:
            target_approval_row = db.get_approval_by_sha(target_approval_sha, conn=conn)
            if target_approval_row and target_approval_row.get("receipt_sha256"):
                target_receipt_sha = str(target_approval_row["receipt_sha256"])

    outbox.flush_pending()

    if exhausted:
        logger.error("Restore exhausted for stream=%s reason=%s", stream, reason_code.value)
        raise WorkbenchError(
            ReasonCode.REFUSE_RUN,
            (
                f"No earlier clean unrevoked parser available for stream '{stream}'; "
                "manual recovery required"
            ),
            http_status=409,
        )
    return (target_parser_sha, target_approval_sha, target_receipt_sha)


def _claim_restore_slot(
    *,
    stream: str,
    target_approval_sha: str,
    target_parser_sha: str,
    reason_code: ReasonCode,
    operator: str,
    commit_sha: str,
    env_sha: str,
    es_read: ESReadClient,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> ActivationRow:
    """Claim an in-flight `activations(action='restore', ok=NULL)` row and flush outbox."""
    with db.write_tx() as conn:
        claimed = db.claim_activation(
            stream=stream,
            job_id=None,
            approval_sha256=target_approval_sha,
            parser_sha256=target_parser_sha,
            action="restore",
            reason_code=reason_code.value,
            conn=conn,
        )
        outbox.append_in_tx(
            conn,
            {
                "job_id": None,
                "producer": "C9 Activate/restore",
                "step": "restore_claimed",
                "commit_sha": commit_sha,
                "bundle_sha256": ZERO_SHA256_PREFIXED,
                "environment_sha256": env_sha,
                "method": None,
                "mode": "system",
                "seed": config.global_seed,
                "outcome": "in_flight",
                "raised_by": operator,
                "reason_code": reason_code.value,
                "cas_digests": [target_approval_sha, target_parser_sha],
                "timings_ms": empty_timings_ms(),
                "metrics": {"adapter_is_mock": es_read.meta.is_mock},
            },
        )
    outbox.flush_pending()
    return claimed


def _commit_restore_success(
    *,
    stream: str,
    claimed: ActivationRow,
    target_approval_sha: str,
    target_receipt_sha: str | None,
    target_parser_sha: str,
    reason_code: ReasonCode,
    operator: str,
    commit_sha: str,
    env_sha: str,
    c9_ms: float,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> ActivationOutcome:
    """Persist restore manifest, resolve `ok=1`, flush outbox, and return outcome."""
    manifest, manifest_sha = _build_release_manifest(
        job_id=None,
        stream=stream,
        seq=claimed.seq,
        action="restore",
        approval_sha256=target_approval_sha,
        receipt_sha256=target_receipt_sha,
        parser_sha256=target_parser_sha,
        restore_target_sha256=target_parser_sha,
        readback_matched=True,
        reason_code=reason_code,
        schemas=schemas,
        cas=cas,
    )
    with db.write_tx() as conn:
        db.resolve_activation(
            stream=stream,
            seq=claimed.seq,
            ok=1,
            reason_code=None,
            conn=conn,
        )
        outbox.append_in_tx(
            conn,
            {
                "job_id": None,
                "producer": "C9 Activate/restore",
                "step": "restore",
                "commit_sha": commit_sha,
                "bundle_sha256": ZERO_SHA256_PREFIXED,
                "environment_sha256": env_sha,
                "method": None,
                "mode": "system",
                "seed": config.global_seed,
                "outcome": "ok",
                "raised_by": operator,
                "reason_code": reason_code.value,
                "cas_digests": [manifest_sha, target_parser_sha, target_approval_sha],
                "timings_ms": empty_timings_ms(total_ms=c9_ms, c9_ms=c9_ms),
                "metrics": {
                    "adapter_is_mock": es_read.meta.is_mock,
                    "readback_matched": True,
                },
            },
        )
    try:
        outbox.flush_pending()
    except (OSError, sqlite3.Error):
        # The SQLite transaction contains both the completed restore and its outbox record.
        # A retry here could revoke another generation. Flush is replayable at startup.
        logger.exception("Restore committed; JSONL evidence flush pending for stream %s", stream)
    return ActivationOutcome(
        ok=True,
        stream=stream,
        seq=claimed.seq,
        parser_sha256=target_parser_sha,
        manifest=manifest,
        manifest_sha256=manifest_sha,
        reason_code=reason_code,
        reinstalled_prior_sha256=None,
    )


def _commit_restore_failure(
    *,
    stream: str,
    claimed: ActivationRow,
    target_approval_sha: str,
    target_receipt_sha: str | None,
    target_parser_sha: str,
    err_final: ReasonCode,
    commit_sha: str,
    env_sha: str,
    c9_ms: float,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> NoReturn:
    """Resolve failed restore `ok=0`, raise `refuse_run` alarm, and raise HTTP 503."""
    _, fail_manifest_sha = _build_release_manifest(
        job_id=None,
        stream=stream,
        seq=claimed.seq,
        action="restore",
        approval_sha256=target_approval_sha,
        receipt_sha256=target_receipt_sha,
        parser_sha256=target_parser_sha,
        restore_target_sha256=target_parser_sha,
        readback_matched=False,
        reason_code=err_final,
        schemas=schemas,
        cas=cas,
    )
    with db.write_tx() as conn:
        db.resolve_activation(
            stream=stream,
            seq=claimed.seq,
            ok=0,
            reason_code=err_final.value,
            conn=conn,
        )
        outbox.append_in_tx(
            conn,
            {
                "job_id": None,
                "producer": "C9 Activate/restore",
                "step": "alarm_raised",
                "commit_sha": commit_sha,
                "bundle_sha256": ZERO_SHA256_PREFIXED,
                "environment_sha256": env_sha,
                "method": None,
                "mode": "system",
                "seed": config.global_seed,
                "outcome": "alarm",
                "raised_by": "C9 Activate/restore",
                "reason_code": err_final.value,
                "cas_digests": [fail_manifest_sha, target_parser_sha],
                "timings_ms": empty_timings_ms(total_ms=c9_ms, c9_ms=c9_ms),
                "metrics": {"adapter_is_mock": es_read.meta.is_mock, "refuse_run": True},
            },
        )
    outbox.flush_pending()
    raise WorkbenchError(
        err_final,
        f"Restore failed on stream '{stream}' ({err_final.value})",
        http_status=503,
    )


def restore_stream(
    *,
    stream: str,
    pipeline_id: str,
    reason_code: ReasonCode,
    operator: str,
    es_adapter: ESAdapter,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> ActivationOutcome:
    """Restore `stream` monotonically (permitted under `refuse_run`, deletes zero rows)."""
    if reason_code not in RESTORE_TRIGGER_CODES:
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Invalid restore reason_code: {reason_code.value}",
            http_status=422,
        )
    if not operator.strip():
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Restore requires non-empty operator",
            http_status=422,
        )

    env_sha = load_env_sha256(config)
    commit_sha = config.resolve_commit_sha()

    with FileLock(config.activation_lock_path, blocking=False), ExitStack() as guard:
        _enforce_release_binding(stream, pipeline_id, config, db, outbox)
        # Possession of the global writer lock proves no live writer owns an older slot.
        # This also unblocks recovery if a previous storage outage outlasted its error handler.
        interrupted = [row for row in db.get_inflight_activations() if row.stream == stream]
        _close_interrupted_claims(interrupted, db, outbox, config)
        guard.enter_context(_guard_release_claims(stream, db, outbox, config))
        target_parser_sha, target_approval_sha, target_receipt_sha = _select_restore_target(
            stream=stream,
            reason_code=reason_code,
            operator=operator,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
        )

        # Load and cryptographically verify target CAS blob BEFORE claiming ok=NULL slot.
        try:
            target_pipeline = cas.get_json(target_parser_sha)
        except WorkbenchError as exc:
            logger.error(
                "Restore aborted before claim: CAS unavailable stream=%s parser=%s reason=%s",
                stream,
                target_parser_sha,
                exc.reason_code.value,
            )
            raise

        claimed = _claim_restore_slot(
            stream=stream,
            target_approval_sha=target_approval_sha,
            target_parser_sha=target_parser_sha,
            reason_code=reason_code,
            operator=operator,
            commit_sha=commit_sha,
            env_sha=env_sha,
            es_read=es_read,
            db=db,
            outbox=outbox,
            config=config,
        )

        matched, fail_code, c9_ms = _push_and_verify_readback(
            es_adapter=es_adapter,
            es_read=es_read,
            pipeline_id=pipeline_id,
            pipeline_body=target_pipeline,
            expected_sha256=target_parser_sha,
            log_label=f"Restore stream={stream} seq={claimed.seq}",
        )

        if matched:
            return _commit_restore_success(
                stream=stream,
                claimed=claimed,
                target_approval_sha=target_approval_sha,
                target_receipt_sha=target_receipt_sha,
                target_parser_sha=target_parser_sha,
                reason_code=reason_code,
                operator=operator,
                commit_sha=commit_sha,
                env_sha=env_sha,
                c9_ms=c9_ms,
                es_read=es_read,
                db=db,
                cas=cas,
                outbox=outbox,
                schemas=schemas,
                config=config,
            )

        _commit_restore_failure(
            stream=stream,
            claimed=claimed,
            target_approval_sha=target_approval_sha,
            target_receipt_sha=target_receipt_sha,
            target_parser_sha=target_parser_sha,
            err_final=fail_code or ReasonCode.READBACK_MISMATCH,
            commit_sha=commit_sha,
            env_sha=env_sha,
            c9_ms=c9_ms,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
        )



def _probe_live_pipeline_sha(
    row: ActivationRow,
    mapping: dict[str, str],
    es_read: ESReadClient,
) -> tuple[bool, str | None]:
    """Query `sandbox-es` for the live canonical pipeline digest of an in-flight activation."""
    pipeline_id = mapping.get(row.stream)
    if pipeline_id is None:
        return (False, None)
    try:
        live_body = es_read.get_pipeline("sandbox-es", pipeline_id)
        return (True, _canonical_pipeline_sha256(live_body))
    except WorkbenchError as exc:
        logger.warning(
            "Interrupted recovery failed querying ES stream=%s seq=%s reason=%s",
            row.stream,
            row.seq,
            exc.reason_code.value,
        )
        return (False, None)


def _resolve_inflight_row_in_tx(
    conn: Any,
    *,
    row: ActivationRow,
    prev: ActivationRow | None,
    es_reachable: bool,
    live_sha: str | None,
    commit_sha: str,
    env_sha: str,
    es_read: ESReadClient,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> ActivationRow:
    """Resolve one interrupted `activations(ok IS NULL)` row inside an active SQLite tx."""
    if es_reachable and live_sha == row.parser_sha256:
        ok_val: Literal[0, 1] = 1
        db_reason: str | None = None
        row_reason = row.reason_code
        target_job_state = "activated"
        record: dict[str, Any] = {
            "step": "activation_recovered",
            "outcome": "ok",
            "reason_code": None,
            "cas_digests": [row.parser_sha256],
            "metrics": {"adapter_is_mock": es_read.meta.is_mock},
        }
    elif es_reachable and prev is not None and live_sha == prev.parser_sha256:
        ok_val = 0
        db_reason = ReasonCode.INTERRUPTED.value
        row_reason = ReasonCode.INTERRUPTED.value
        target_job_state = "activation_failed"
        record = {
            "step": "activation_recovered",
            "outcome": "interrupted",
            "reason_code": ReasonCode.INTERRUPTED.value,
            "cas_digests": [prev.parser_sha256],
            "metrics": {"adapter_is_mock": es_read.meta.is_mock},
        }
    else:
        ok_val = 0
        db_reason = ReasonCode.INTERRUPTED.value
        row_reason = ReasonCode.INTERRUPTED.value
        target_job_state = "activation_failed"
        alarm_rc = ReasonCode.UNAPPROVED_WRITE if es_reachable else ReasonCode.INTERRUPTED
        logger.error(
            "Interrupted activation recovery raising alarm stream=%s seq=%s reason=%s",
            row.stream,
            row.seq,
            alarm_rc.value,
        )
        record = {
            "step": "alarm_raised",
            "outcome": "alarm",
            "raised_by": "C9 Activate/restore",
            "reason_code": alarm_rc.value,
            "cas_digests": [],
            "metrics": {"adapter_is_mock": es_read.meta.is_mock, "refuse_run": True},
        }

    db.resolve_activation(
        stream=row.stream,
        seq=row.seq,
        ok=ok_val,
        reason_code=db_reason,
        conn=conn,
    )
    if row.job_id is not None:
        j = db.get_job(row.job_id, conn=conn)
        if j is not None and j.state == "approved":
            db.transition_job(row.job_id, "approved", target_job_state, None, conn=conn)

    outbox.append_in_tx(
        conn,
        {
            "job_id": row.job_id,
            "producer": "C9 Activate/restore",
            "commit_sha": commit_sha,
            "bundle_sha256": ZERO_SHA256_PREFIXED,
            "environment_sha256": env_sha,
            "method": None,
            "mode": "system",
            "seed": config.global_seed,
            "timings_ms": empty_timings_ms(),
            **record,
        },
    )
    return ActivationRow(
        stream=row.stream,
        seq=row.seq,
        claimed_at=row.claimed_at,
        job_id=row.job_id,
        approval_sha256=row.approval_sha256,
        parser_sha256=row.parser_sha256,
        action=row.action,
        ok=ok_val,
        reason_code=row_reason,
    )


def recover_interrupted_activations(
    *,
    db: Database,
    es_read: ESReadClient,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
    streams_to_pipelines: dict[str, str] | None = None,
) -> list[ActivationRow]:
    """Resolve any in-flight `activations(ok IS NULL)` on startup by inspecting live `sandbox-es`.

    - Live digest == candidate -> resolve `ok=1` (and transition job `approved -> activated`).
    - Live digest == previous `ok=1` digest -> resolve `ok=0, reason_code='interrupted'`.
    - Otherwise -> resolve `ok=0, reason_code='interrupted'` and raise `unapproved_write` alarm.
    """
    mapping = streams_to_pipelines or {}
    env_sha = load_env_sha256(config)
    commit_sha = config.resolve_commit_sha()
    resolved: list[ActivationRow] = []

    with FileLock(config.activation_lock_path, blocking=True):
        inflight = db.get_inflight_activations()
        for row in inflight:
            es_reachable, live_sha = _probe_live_pipeline_sha(row, mapping, es_read)
            prev = db.get_latest_active_activation(row.stream, require_unrevoked=False)
            with db.write_tx() as conn:
                resolved.append(
                    _resolve_inflight_row_in_tx(
                        conn,
                        row=row,
                        prev=prev,
                        es_reachable=es_reachable,
                        live_sha=live_sha,
                        commit_sha=commit_sha,
                        env_sha=env_sha,
                        es_read=es_read,
                        db=db,
                        outbox=outbox,
                        config=config,
                    )
                )
        outbox.flush_pending()

    return resolved


def _validate_extra_stream_mappings(
    streams_to_pipelines: dict[str, str],
) -> dict[str, str]:
    """Validate and copy caller-supplied `streams_to_pipelines` mappings."""
    stream_map: dict[str, str] = {}
    for map_stream, map_pipeline in streams_to_pipelines.items():
        if not map_stream.strip() or not map_pipeline.strip():
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                "streams_to_pipelines must map non-empty streams to non-empty pipeline IDs",
                http_status=422,
            )
        stream_map[map_stream] = map_pipeline
    return stream_map


def _commit_alarm_ack_record(
    *,
    operator: str,
    es_read: ESReadClient,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> int:
    """Append and flush the `alarm_acked` outbox record and return its sequence number."""
    env_sha = load_env_sha256(config)
    with db.write_tx() as conn:
        seq, _ = outbox.append_in_tx(
            conn,
            {
                "job_id": None,
                "producer": "C9 Activate/restore",
                "step": "alarm_acked",
                "commit_sha": config.resolve_commit_sha(),
                "bundle_sha256": ZERO_SHA256_PREFIXED,
                "environment_sha256": env_sha,
                "method": None,
                "mode": "system",
                "seed": config.global_seed,
                "outcome": "ok",
                "raised_by": operator,
                "reason_code": None,
                "cas_digests": [],
                "timings_ms": empty_timings_ms(),
                "metrics": {"acked": True, "adapter_is_mock": es_read.meta.is_mock},
            },
        )
    outbox.flush_pending()
    return seq


def _verify_all_active_streams_clean(
    *,
    stream_map: dict[str, str],
    es_read: ESReadClient,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> list[str]:
    """Reconcile every active and mapped stream before permitting `ack_alarms`."""
    active_streams = db.list_active_streams()
    unmapped_streams = [s for s in active_streams if s not in stream_map]
    if unmapped_streams:
        logger.warning(
            "Alarm ack refused: missing pipeline mappings for active streams=%s",
            unmapped_streams,
        )
        raise WorkbenchError(
            ReasonCode.REFUSE_RUN,
            (
                "Cannot ack alarms: unmapped active streams require reconciliation "
                f"({unmapped_streams})"
            ),
            http_status=409,
        )

    streams_to_check = sorted(set(active_streams) | set(stream_map.keys()))
    for target_stream in streams_to_check:
        target_pipeline = stream_map[target_stream]
        _check_release_binding(target_stream, target_pipeline, config, db)
        try:
            rec_res = reconcile.check_stream(
                stream=target_stream,
                pipeline_id=target_pipeline,
                es_read=es_read,
                db=db,
                outbox=outbox,
                config=config,
                raise_alarm_on_mismatch=False,
                acquire_lock=False,
            )
        except WorkbenchError as exc:
            logger.warning(
                "Alarm ack refused: reconcile error stream=%s reason=%s",
                target_stream,
                exc.reason_code.value,
            )
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                (
                    f"Cannot ack alarms: reconciliation error on stream '{target_stream}' "
                    f"({exc.reason_code.value})"
                ),
                http_status=409,
            ) from exc
        if not rec_res.ok:
            logger.warning(
                "Alarm ack refused: reconciliation dirty stream=%s reason=%s",
                target_stream,
                rec_res.reason_code.value if rec_res.reason_code is not None else "unknown",
            )
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                f"Cannot ack alarms: reconciliation dirty ({rec_res.detail})",
                http_status=409,
            )
    return streams_to_check


def ack_alarms(
    *,
    stream: str,
    pipeline_id: str,
    reason: str,
    operator: str,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
    streams_to_pipelines: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Clear `refuse_run` only after verifying outbox, CAS, active streams, approvals, & backups."""
    if not operator.strip() or not reason.strip():
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Alarm acknowledgement requires non-empty operator and reason",
            http_status=422,
        )
    if not stream.strip() or not pipeline_id.strip():
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Alarm acknowledgement requires non-empty stream and pipeline_id",
            http_status=422,
        )
    stream_map: dict[str, str] = {}
    if streams_to_pipelines is not None:
        stream_map = _validate_extra_stream_mappings(streams_to_pipelines)
    if stream in stream_map and stream_map[stream] != pipeline_id:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Conflicting pipeline_id mapping supplied for stream '{stream}'",
            http_status=422,
        )
    stream_map[stream] = pipeline_id

    with FileLock(config.activation_lock_path, blocking=True):
        outbox_res = outbox.recover_and_verify()
        if not outbox_res.ok:
            logger.warning(
                "Alarm ack refused: outbox verification failed (%d errors)",
                len(outbox_res.errors),
            )
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                f"Cannot ack alarms: outbox verification failed ({outbox_res.errors})",
                http_status=409,
            )

        tomb_digests, _ = outbox.get_tombstone_digests(cas)
        required_digests = reconcile.collect_required_cas_digests(
            db,
            outbox,
            cases_dir=config.cases_dir,
        )
        cas_res = cas.verify_all(
            tombstoned_digests=tomb_digests,
            required_digests=required_digests,
        )
        if not cas_res.ok:
            logger.warning(
                "Alarm ack refused: CAS verification failed (%d errors)",
                len(cas_res.errors),
            )
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                f"Cannot ack alarms: CAS verification failed ({cas_res.errors})",
                http_status=409,
            )

        # Reconcile ALL active streams in SQLite so acking one clean stream can NEVER
        # clear an active unapproved_write alarm on another tampered stream.
        streams_to_check = _verify_all_active_streams_clean(
            stream_map=stream_map,
            es_read=es_read,
            db=db,
            outbox=outbox,
            config=config,
        )

        alarm_state = outbox.get_system_alarm_state()
        if alarm_state.active_approval_revoked_streams:
            logger.warning(
                "Alarm ack refused: active approval revoked on streams=%s",
                alarm_state.active_approval_revoked_streams,
            )
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                (
                    "Cannot ack alarms: active approval still revoked on "
                    f"{alarm_state.active_approval_revoked_streams}"
                ),
                http_status=409,
            )
        if alarm_state.backup_failed_open:
            logger.warning("Alarm ack refused: latest backup failed")
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                "Cannot ack alarms: latest backup failed; run a clean backup first",
                http_status=409,
            )

        seq = _commit_alarm_ack_record(
            operator=operator,
            es_read=es_read,
            db=db,
            outbox=outbox,
            config=config,
        )

    logger.info(
        "Alarms acknowledged by operator=%s streams=%s seq=%s",
        operator,
        streams_to_check,
        seq,
    )
    return {"acked": True, "refuse_run": False, "seq": seq}


__all__ = [
    "ActivationOutcome",
    "ack_alarms",
    "activate_job",
    "recover_interrupted_activations",
    "restore_stream",
]
