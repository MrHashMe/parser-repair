"""Start-up integrity, crash recovery, tombstone-aware CAS check, and reconcile gate (Layer 3).

Strict ADR-020 compliance:
- Imports Layers 0–2 ONLY (NEVER imports `c9_release` or `evidence_export`, zero `ROLE_C9`).
- Runs `outbox.recover_and_verify()` (distinguishing `T7` torn EOF from flushed tamper).
- Loads verified `DeletionRecord v1` tombstones and runs `cas.verify_all(tombstones, required)`.
- Checks `env.lock.json` & `model.lock.json` integrity, optional template-hash match across
  `eval-es` and `sandbox-es`, orphan job/activation recovery, and stream reconciliation.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
from dataclasses import dataclass
from typing import Any

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig
from parser_repair.core import reconcile
from parser_repair.core.cas import CASStore, CASVerifyResult
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.grok_mapping import load_env_sha256
from parser_repair.core.outbox import (
    AlarmState,
    OutboxVerifyResult,
    OutboxWriter,
    empty_timings_ms,
)
from parser_repair.core.platform_io import FileLock
from parser_repair.core.schemas import (
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)
_SHA256_PREF_RE: re.Pattern[str] = re.compile(r"^sha256:[0-9a-f]{64}\Z")

# Backward-compatible test alias pointing directly to canonical Layer-0 helper.
_load_env_sha256 = load_env_sha256


def _is_positive_int(value: Any) -> bool:
    """Return True if `value` is a strictly positive non-bool integer."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_valid_model_lock(model_data: Any) -> bool:
    """Return True if parsed `model.lock.json` satisfies required profile schema."""
    if not isinstance(model_data, dict):
        return False
    profiles = model_data.get("profiles")
    default_profile = model_data.get("default_profile")
    if (
        not isinstance(profiles, dict)
        or not profiles
        or not isinstance(default_profile, str)
        or default_profile not in profiles
    ):
        return False
    for profile_name, profile_cfg in profiles.items():
        if not isinstance(profile_name, str) or not profile_name.strip():
            return False
        if not isinstance(profile_cfg, dict):
            return False
        model_id = profile_cfg.get("model_id")
        model_sha = profile_cfg.get("model_sha256")
        if not isinstance(model_id, str) or not model_id.strip():
            return False
        if not isinstance(model_sha, str) or _SHA256_PREF_RE.fullmatch(model_sha) is None:
            return False
        if not (
            _is_positive_int(profile_cfg.get("context_length"))
            and _is_positive_int(profile_cfg.get("max_input_tokens"))
            and _is_positive_int(profile_cfg.get("max_tokens"))
        ):
            return False
        if "tier2_mac_pending" in profile_cfg and not isinstance(
            profile_cfg["tier2_mac_pending"], bool
        ):
            return False
    return True


def _verify_lock_files(config: WorkbenchConfig) -> list[str]:
    """Validate `env.lock.json` and `model.lock.json` presence and schema, returning errors."""
    errs: list[str] = []
    if not config.env_lock_path.is_file():
        logger.warning("Missing lock file: %s", config.env_lock_path.name)
        errs.append(f"missing_lock:{config.env_lock_path.name}")
    else:
        try:
            env_data = json.loads(config.env_lock_path.read_text(encoding="utf-8"))
            env_sha = env_data.get("environment_sha256") if isinstance(env_data, dict) else None
            pending_flag = env_data.get("tier2_mac_pending") if isinstance(env_data, dict) else None
            if (
                not isinstance(env_data, dict)
                or not isinstance(env_sha, str)
                or _SHA256_PREF_RE.fullmatch(env_sha) is None
                or (pending_flag is not None and not isinstance(pending_flag, bool))
            ):
                logger.warning("Invalid schema in %s", config.env_lock_path.name)
                errs.append("invalid_env_lock_schema")
        except (OSError, ValueError) as exc:
            logger.warning(
                "Corrupt JSON in %s (%s)",
                config.env_lock_path.name,
                exc.__class__.__name__,
            )
            errs.append("corrupt_env_lock_json")

    if not config.model_lock_path.is_file():
        logger.warning("Missing lock file: %s", config.model_lock_path.name)
        errs.append(f"missing_lock:{config.model_lock_path.name}")
    else:
        try:
            model_data = json.loads(config.model_lock_path.read_text(encoding="utf-8"))
            if not _is_valid_model_lock(model_data):
                logger.warning("Invalid schema in %s", config.model_lock_path.name)
                errs.append("invalid_model_lock_schema")
        except (OSError, ValueError) as exc:
            logger.warning(
                "Corrupt JSON in %s (%s)",
                config.model_lock_path.name,
                exc.__class__.__name__,
            )
            errs.append("corrupt_model_lock_json")
    return errs


def _append_startup_alarm(
    *,
    reason_code: ReasonCode,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
    adapter_is_mock: bool,
) -> None:
    """Append and flush a `refuse_run` startup integrity alarm to the outbox ledger."""
    logger.error("Startup check raising refuse_run alarm reason=%s", reason_code.value)
    env_sha = load_env_sha256(config)
    with db.write_tx() as conn:
        outbox.append_in_tx(
            conn,
            {
                "job_id": None,
                "producer": "Startup check",
                "step": "alarm_raised",
                "commit_sha": config.resolve_commit_sha(),
                "bundle_sha256": ZERO_SHA256_PREFIXED,
                "environment_sha256": env_sha,
                "method": None,
                "mode": "system",
                "seed": config.global_seed,
                "outcome": "alarm",
                "raised_by": "startup_check",
                "reason_code": reason_code.value,
                "cas_digests": [],
                "timings_ms": empty_timings_ms(),
                "metrics": {"adapter_is_mock": adapter_is_mock, "refuse_run": True},
            },
        )
    outbox.flush_pending()


@dataclass(frozen=True)
class StartupCheckResult:
    """Comprehensive start-up health, integrity, recovery, and reconciliation summary."""

    ok: bool
    refuse_run: bool
    recovered_jobs: list[str]
    recovered_activations: int
    outbox_result: OutboxVerifyResult
    cas_result: CASVerifyResult
    alarm_state: AlarmState
    reconcile_results: list[reconcile.ReconcileResult]
    errors: list[str]


def _verify_outbox_on_startup(
    outbox: OutboxWriter,
    errors: list[str],
) -> tuple[OutboxVerifyResult, bool]:
    """Run T7 outbox crash recovery and tamper verification, returning `(result, db_healthy)`."""
    db_healthy = True
    try:
        outbox_res = outbox.recover_and_verify()
    except (WorkbenchError, sqlite3.Error, OSError) as exc:
        db_healthy = False
        detail = exc.detail if isinstance(exc, WorkbenchError) else str(exc)
        logger.error("Startup outbox recovery failed (%s)", exc.__class__.__name__)
        err_tag = f"db_error:{detail}"
        errors.append(err_tag)
        outbox_res = OutboxVerifyResult(
            ok=False,
            head_seq=0,
            flushed_count=0,
            truncated_bytes=0,
            errors=[err_tag],
        )
    if db_healthy and not outbox_res.ok:
        logger.error("Startup outbox verification reported %d error(s)", len(outbox_res.errors))
        errors.extend(f"outbox:{e}" for e in outbox_res.errors)
    return (outbox_res, db_healthy)


def _collect_cas_verification_inputs(
    *,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
    db_healthy: bool,
    outbox_ok: bool,
    errors: list[str],
) -> tuple[set[str], set[str], bool]:
    """Load verified tombstones, collect required CAS digests, and validate `var/cases/*.json`."""
    tomb_digests: set[str] = set()
    if db_healthy:
        try:
            tomb_digests, _ = outbox.get_tombstone_digests(cas)
        except (WorkbenchError, sqlite3.Error, OSError) as exc:
            detail = exc.detail if isinstance(exc, WorkbenchError) else str(exc)
            logger.error("Startup tombstone verification failed (%s)", exc.__class__.__name__)
            errors.append(f"tombstone_verify_error:{detail}")

    required_digests: set[str] = set()
    case_errors: list[str] = []
    if db_healthy and outbox_ok:
        try:
            required_digests = reconcile.collect_required_cas_digests(
                db,
                outbox,
                cases_dir=config.cases_dir,
                case_errors=case_errors,
            )
        except (WorkbenchError, sqlite3.Error, OSError) as exc:
            db_healthy = False
            detail = exc.detail if isinstance(exc, WorkbenchError) else str(exc)
            logger.error(
                "Startup required CAS digest collection failed (%s)",
                exc.__class__.__name__,
            )
            errors.append(f"db_error:{detail}")
            _, fallback_case_errors = reconcile.collect_case_cas_digests(config.cases_dir)
            case_errors.extend(fallback_case_errors)
    else:
        _, fallback_case_errors = reconcile.collect_case_cas_digests(config.cases_dir)
        case_errors.extend(fallback_case_errors)

    if case_errors:
        logger.warning("Startup case integrity check reported %d error(s)", len(case_errors))
        errors.extend(f"cases:{e}" for e in case_errors)
    return (tomb_digests, required_digests, db_healthy)


def _verify_cas_on_startup(
    cas: CASStore,
    tomb_digests: set[str],
    required_digests: set[str],
) -> CASVerifyResult:
    """Run full CAS hash verification, capturing unexpected I/O errors fail-closed."""
    try:
        return cas.verify_all(
            tombstoned_digests=tomb_digests,
            required_digests=required_digests,
        )
    except (WorkbenchError, OSError) as exc:
        detail = exc.detail if isinstance(exc, WorkbenchError) else str(exc)
        logger.error("Startup CAS verification raised %s", exc.__class__.__name__)
        return CASVerifyResult(
            ok=False,
            verified_count=0,
            tombstoned_absent_count=0,
            errors=[f"cas_verify_error:{detail}"],
        )


def _check_index_templates_on_startup(
    es_read: ESReadClient,
    index_templates_to_check: list[str],
    errors: list[str],
) -> None:
    """Validate SHA-256 template hashes for any configured indices."""
    for idx_name in index_templates_to_check:
        try:
            eval_hash = es_read.get_index_template_hash(idx_name)
            if not isinstance(eval_hash, str) or _SHA256_PREF_RE.fullmatch(eval_hash) is None:
                logger.warning("Invalid index template SHA-256 for index=%s", idx_name)
                errors.append(f"template_hash_invalid:{idx_name}")
        except WorkbenchError as exc:
            logger.warning(
                "Template hash check error for index=%s reason=%s",
                idx_name,
                exc.reason_code.value,
            )
            errors.append(f"template_check_error:{idx_name}:{exc.reason_code.value}")


def _recover_orphan_jobs_on_startup(
    *,
    db: Database,
    outbox: OutboxWriter,
    es_read: ESReadClient,
    config: WorkbenchConfig,
    env_sha: str,
    commit_sha: str,
    errors: list[str],
) -> tuple[list[str], bool]:
    """Fail orphaned `running` jobs if `worker.lock` is free, returning `(job_ids, db_healthy)`."""
    recovered_jobs: list[str] = []
    try:
        with FileLock(config.worker_lock_path, blocking=False):
            running_jobs = db.list_jobs(state="running", limit=100)
            for job in running_jobs:
                with db.write_tx() as conn:
                    db.transition_job(
                        job.job_id,
                        "running",
                        "failed",
                        ReasonCode.INTERRUPTED.value,
                        conn=conn,
                    )
                    outbox.append_in_tx(
                        conn,
                        {
                            "job_id": job.job_id,
                            "producer": "Startup check",
                            "step": "orphan_job_recovered",
                            "commit_sha": commit_sha,
                            "bundle_sha256": ZERO_SHA256_PREFIXED,
                            "environment_sha256": env_sha,
                            "method": job.method,
                            "mode": job.mode,
                            "seed": config.global_seed,
                            "outcome": "failed",
                            "raised_by": "startup_check",
                            "reason_code": ReasonCode.INTERRUPTED.value,
                            "cas_digests": [],
                            "timings_ms": empty_timings_ms(),
                            "metrics": {"adapter_is_mock": es_read.meta.is_mock},
                        },
                    )
                recovered_jobs.append(job.job_id)
            if recovered_jobs:
                outbox.flush_pending()
    except WorkbenchError as exc:
        if exc.reason_code == ReasonCode.SESSION_LOCKED:
            logger.warning("Startup orphan job recovery skipped: worker.lock is held")
            errors.append("worker_lock_active")
        else:
            logger.error("Startup orphan job recovery failed reason=%s", exc.reason_code.value)
            errors.append(f"orphan_job_recovery_error:{exc.detail}")
            return (recovered_jobs, False)
    except (sqlite3.Error, OSError) as exc:
        logger.error("Startup orphan job recovery failed (%s)", exc.__class__.__name__)
        errors.append(f"orphan_job_recovery_error:{exc}")
        return (recovered_jobs, False)
    return (recovered_jobs, True)


def _resolve_single_orphan_activation(
    *,
    act: Any,
    stream_map: dict[str, str],
    db: Database,
    outbox: OutboxWriter,
    es_read: ESReadClient,
    config: WorkbenchConfig,
    env_sha: str,
    commit_sha: str,
) -> None:
    """Resolve one in-flight `activations(ok IS NULL)` row against live `sandbox-es`."""
    pipeline_id = stream_map.get(act.stream)
    live_sha: str | None = None
    es_up = False
    if pipeline_id is not None:
        try:
            live_body = es_read.get_pipeline("sandbox-es", pipeline_id)
            live_sha = sha256_prefixed(
                canonical_json_bytes(strip_es_pipeline_timestamps(live_body))
            )
            es_up = True
        except WorkbenchError:
            es_up = False

    prev = db.get_latest_active_activation(act.stream, require_unrevoked=False)
    with db.write_tx() as conn:
        if es_up and live_sha == act.parser_sha256:
            db.resolve_activation(
                stream=act.stream,
                seq=act.seq,
                ok=1,
                reason_code=None,
                conn=conn,
            )
            if act.job_id is not None:
                j = db.get_job(act.job_id, conn=conn)
                if j is not None and j.state == "approved":
                    db.transition_job(act.job_id, "approved", "activated", None, conn=conn)
            outbox.append_in_tx(
                conn,
                {
                    "job_id": act.job_id,
                    "producer": "Startup check",
                    "step": "orphan_activation_recovered",
                    "commit_sha": commit_sha,
                    "bundle_sha256": ZERO_SHA256_PREFIXED,
                    "environment_sha256": env_sha,
                    "method": None,
                    "mode": "system",
                    "seed": config.global_seed,
                    "outcome": "ok",
                    "reason_code": None,
                    "cas_digests": [act.parser_sha256],
                    "timings_ms": empty_timings_ms(),
                    "metrics": {"adapter_is_mock": es_read.meta.is_mock},
                },
            )
            return

        db.resolve_activation(
            stream=act.stream,
            seq=act.seq,
            ok=0,
            reason_code=ReasonCode.INTERRUPTED.value,
            conn=conn,
        )
        if act.job_id is not None:
            j = db.get_job(act.job_id, conn=conn)
            if j is not None and j.state == "approved":
                db.transition_job(act.job_id, "approved", "activation_failed", None, conn=conn)
        unknown_live = (not es_up) or (prev is None or live_sha != prev.parser_sha256)
        alarm_rc = (
            ReasonCode.UNAPPROVED_WRITE
            if (es_up and unknown_live)
            else ReasonCode.INTERRUPTED
        )
        outbox.append_in_tx(
            conn,
            {
                "job_id": act.job_id,
                "producer": "Startup check",
                "step": "alarm_raised" if unknown_live else "orphan_activation_recovered",
                "commit_sha": commit_sha,
                "bundle_sha256": ZERO_SHA256_PREFIXED,
                "environment_sha256": env_sha,
                "method": None,
                "mode": "system",
                "seed": config.global_seed,
                "outcome": "alarm" if unknown_live else "interrupted",
                "raised_by": "startup_check",
                "reason_code": alarm_rc.value,
                "cas_digests": [],
                "timings_ms": empty_timings_ms(),
                "metrics": {
                    "adapter_is_mock": es_read.meta.is_mock,
                    "refuse_run": unknown_live,
                },
            },
        )


def _recover_orphan_activations_on_startup(
    *,
    db: Database,
    outbox: OutboxWriter,
    es_read: ESReadClient,
    config: WorkbenchConfig,
    stream_map: dict[str, str],
    env_sha: str,
    commit_sha: str,
    errors: list[str],
) -> tuple[int, bool, bool]:
    """Recover in-flight activations if `activation.lock` is free."""
    recovered_activations = 0
    try:
        with FileLock(config.activation_lock_path, blocking=False):
            inflight_acts = db.get_inflight_activations()
            for act in inflight_acts:
                _resolve_single_orphan_activation(
                    act=act,
                    stream_map=stream_map,
                    db=db,
                    outbox=outbox,
                    es_read=es_read,
                    config=config,
                    env_sha=env_sha,
                    commit_sha=commit_sha,
                )
                recovered_activations += 1
            if recovered_activations:
                outbox.flush_pending()
    except WorkbenchError as exc:
        if exc.reason_code == ReasonCode.SESSION_LOCKED:
            logger.warning("Startup orphan activation recovery skipped: activation.lock is held")
            errors.append("activation_lock_active")
            return (recovered_activations, True, True)
        logger.error("Startup orphan activation recovery failed reason=%s", exc.reason_code.value)
        errors.append(f"orphan_activation_recovery_error:{exc.detail}")
        return (recovered_activations, False, False)
    except (sqlite3.Error, OSError) as exc:
        logger.error("Startup orphan activation recovery failed (%s)", exc.__class__.__name__)
        errors.append(f"orphan_activation_recovery_error:{exc}")
        return (recovered_activations, False, False)
    return (recovered_activations, True, False)


def _reconcile_streams_on_startup(
    *,
    stream_map: dict[str, str],
    es_read: ESReadClient,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
    errors: list[str],
) -> list[reconcile.ReconcileResult]:
    """Reconcile all configured active streams against live `sandbox-es`."""
    results: list[reconcile.ReconcileResult] = []
    for stream_name, pipeline_id in sorted(stream_map.items()):
        try:
            res = reconcile.check_stream(
                stream=stream_name,
                pipeline_id=pipeline_id,
                es_read=es_read,
                db=db,
                outbox=outbox,
                config=config,
                raise_alarm_on_mismatch=True,
            )
            results.append(res)
            if not res.ok:
                logger.warning(
                    "Startup reconcile mismatch stream=%s reason=%s",
                    stream_name,
                    res.reason_code.value if res.reason_code is not None else "unknown",
                )
                errors.append(f"reconcile:{stream_name}:{res.reason_code}")
        except (WorkbenchError, sqlite3.Error) as exc:
            tag = exc.reason_code.value if isinstance(exc, WorkbenchError) else str(exc)
            logger.error(
                "Startup reconcile error stream=%s err=%s",
                stream_name,
                exc.__class__.__name__,
            )
            errors.append(f"reconcile_error:{stream_name}:{tag}")
    return results


def _load_alarm_state_on_startup(
    outbox: OutboxWriter,
    *,
    db_healthy: bool,
    errors: list[str],
) -> tuple[AlarmState, bool]:
    """Load current `AlarmState`, falling back to `refuse_run=True` on DB/outbox errors."""
    fallback = AlarmState(
        refuse_run=True,
        open_alarms=[],
        last_ack_seq=0,
        backup_failed_open=False,
        active_approval_revoked_streams=[],
    )
    if not db_healthy:
        return (fallback, False)
    try:
        return (outbox.get_system_alarm_state(), True)
    except (WorkbenchError, sqlite3.Error, OSError) as exc:
        detail = exc.detail if isinstance(exc, WorkbenchError) else str(exc)
        logger.error("Startup alarm state check failed (%s)", exc.__class__.__name__)
        errors.append(f"alarm_state_error:{detail}")
        return (fallback, False)


def run_startup_check(
    *,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    es_read: ESReadClient,
    config: WorkbenchConfig,
    streams_to_pipelines: dict[str, str] | None = None,
    recover_orphans: bool = True,
    index_templates_to_check: list[str] | None = None,
) -> StartupCheckResult:
    """Run startup gates: locks, outbox T7 recovery, CAS verify, orphan recovery, reconcile."""
    errors: list[str] = []
    recovered_jobs: list[str] = []
    recovered_activations = 0
    reconcile_results: list[reconcile.ReconcileResult] = []
    stream_map = streams_to_pipelines or {}

    # 1. Verify pinned config lock files.
    errors.extend(_verify_lock_files(config))

    # 2. Outbox crash recovery & flushed tamper verification (T7).
    outbox_res, db_healthy = _verify_outbox_on_startup(outbox, errors)

    # 3. Load verified DeletionRecord v1 tombstones, validate var/cases/*.json & verify CAS blobs.
    tomb_digests, required_digests, db_healthy = _collect_cas_verification_inputs(
        db=db,
        cas=cas,
        outbox=outbox,
        config=config,
        db_healthy=db_healthy,
        outbox_ok=outbox_res.ok,
        errors=errors,
    )
    cas_res = _verify_cas_on_startup(cas, tomb_digests, required_digests)
    if not cas_res.ok:
        logger.error("Startup CAS verification failed with %d error(s)", len(cas_res.errors))
        errors.extend(f"cas:{e}" for e in cas_res.errors)
        if db_healthy and outbox_res.ok:
            try:
                _append_startup_alarm(
                    reason_code=ReasonCode.REFUSE_RUN,
                    db=db,
                    outbox=outbox,
                    config=config,
                    adapter_is_mock=es_read.meta.is_mock,
                )
            except (WorkbenchError, sqlite3.Error, OSError) as exc:
                db_healthy = False
                detail = exc.detail if isinstance(exc, WorkbenchError) else str(exc)
                logger.error("Failed to record startup CAS alarm (%s)", exc.__class__.__name__)
                errors.append(f"startup_alarm_error:{detail}")

    # 4. Template / mapping hash sanity check if requested.
    if index_templates_to_check:
        _check_index_templates_on_startup(es_read, index_templates_to_check, errors)

    # 5. Orphan recovery (non-blocking locks so live workers/activations are never clobbered).
    activation_lock_active = False
    if recover_orphans and db_healthy and outbox_res.ok:
        env_sha = load_env_sha256(config)
        commit_sha = config.resolve_commit_sha()
        recovered_jobs, db_healthy = _recover_orphan_jobs_on_startup(
            db=db,
            outbox=outbox,
            es_read=es_read,
            config=config,
            env_sha=env_sha,
            commit_sha=commit_sha,
            errors=errors,
        )
        if db_healthy:
            recovered_activations, db_healthy, activation_lock_active = (
                _recover_orphan_activations_on_startup(
                    db=db,
                    outbox=outbox,
                    es_read=es_read,
                    config=config,
                    stream_map=stream_map,
                    env_sha=env_sha,
                    commit_sha=commit_sha,
                    errors=errors,
                )
            )

    # 6. Reconcile active streams against sandbox-es (skip if activation.lock is held).
    if db_healthy and outbox_res.ok and stream_map and not activation_lock_active:
        reconcile_results = _reconcile_streams_on_startup(
            stream_map=stream_map,
            es_read=es_read,
            db=db,
            outbox=outbox,
            config=config,
            errors=errors,
        )

    alarm_state, db_healthy = _load_alarm_state_on_startup(
        outbox, db_healthy=db_healthy, errors=errors
    )

    refuse_run = (
        alarm_state.refuse_run
        or (not db_healthy)
        or (not outbox_res.ok)
        or (not cas_res.ok)
        or bool(errors)
        or any(not r.ok for r in reconcile_results)
    )
    return StartupCheckResult(
        ok=not refuse_run,
        refuse_run=refuse_run,
        recovered_jobs=recovered_jobs,
        recovered_activations=recovered_activations,
        outbox_result=outbox_res,
        cas_result=cas_res,
        alarm_state=alarm_state,
        reconcile_results=reconcile_results,
        errors=errors,
    )


__all__ = ["StartupCheckResult", "run_startup_check"]
