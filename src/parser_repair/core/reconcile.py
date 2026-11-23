"""Read-only reconciliation between live `sandbox-es` and SQLite activation ledger (Layer 2).

Never holds `ROLE_C9` write permissions and never modifies `sandbox-es`.
Detects out-of-band pipeline edits (`unapproved_write`) and active revoked approvals
(`approval_revoked`), raising immutable alarms in `record_outbox`.
"""

from __future__ import annotations

import json
import logging
import re
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter, empty_timings_ms
from parser_repair.core.platform_io import FileLock
from parser_repair.core.schemas import (
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)
_SHA256_PREF_RE: re.Pattern[str] = re.compile(r"^sha256:[0-9a-f]{64}\Z")


def _load_env_sha256(config: WorkbenchConfig) -> str:
    if config.env_lock_path.is_file():
        try:
            data = json.loads(config.env_lock_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                val = data.get("environment_sha256")
                if isinstance(val, str) and _SHA256_PREF_RE.fullmatch(val) is not None:
                    return val
        except (OSError, ValueError) as exc:
            logger.debug(
                "Could not read env.lock.json (%s); falling back to zero digest",
                exc.__class__.__name__,
            )
    return ZERO_SHA256_PREFIXED


@dataclass(frozen=True)
class ReconcileResult:
    """Comparison outcome between live `sandbox-es` pipeline and SQLite activation state."""

    ok: bool
    stream: str
    expected_sha256: str | None
    live_sha256: str | None
    reason_code: ReasonCode | None
    detail: str


def _raise_reconcile_alarm(
    *,
    reason_code: ReasonCode,
    cas_digests: list[str],
    adapter_is_mock: bool,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> None:
    logger.error("Reconcile raising refuse_run alarm reason=%s", reason_code.value)
    env_sha = _load_env_sha256(config)
    with db.write_tx() as conn:
        outbox.append_in_tx(
            conn,
            {
                "job_id": None,
                "producer": "Reconcile",
                "step": "alarm_raised",
                "commit_sha": config.resolve_commit_sha(),
                "bundle_sha256": ZERO_SHA256_PREFIXED,
                "environment_sha256": env_sha,
                "method": None,
                "mode": "system",
                "seed": config.global_seed,
                "outcome": "alarm",
                "raised_by": "reconcile",
                "reason_code": reason_code.value,
                "cas_digests": cas_digests,
                "timings_ms": empty_timings_ms(),
                "metrics": {"adapter_is_mock": adapter_is_mock, "refuse_run": True},
            },
        )
    outbox.flush_pending()


def check_stream(
    *,
    stream: str,
    pipeline_id: str,
    es_read: ESReadClient,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
    raise_alarm_on_mismatch: bool = True,
    acquire_lock: bool = True,
) -> ReconcileResult:
    """Compare timestamp-stripped `sandbox-es` pipeline digest against latest `ok=1` activation.

    Pass `acquire_lock=False` ONLY when the caller (e.g. `c9_release.activate_job` or
    `c9_release.ack_alarms`) already holds `config.activation_lock_path`.
    """
    lock_ctx = (
        FileLock(config.activation_lock_path, blocking=True)
        if acquire_lock
        else nullcontext()
    )
    with lock_ctx:
        with db.read_conn() as rconn:
            rconn.execute("BEGIN DEFERRED")
            try:
                latest_any = db.get_latest_active_activation(
                    stream,
                    require_unrevoked=False,
                    conn=rconn,
                )
                latest_unrevoked = db.get_latest_active_activation(
                    stream,
                    require_unrevoked=True,
                    conn=rconn,
                )
                latest_any_revoked = (
                    db.is_approval_revoked(latest_any.approval_sha256, conn=rconn)
                    if latest_any is not None
                    else False
                )
            finally:
                if rconn.in_transaction:
                    rconn.execute("ROLLBACK")

        if latest_any is not None and latest_any_revoked:
            logger.warning(
                "Reconcile detected revoked active approval stream=%s approval=%s",
                stream,
                latest_any.approval_sha256,
            )
            live_sha: str | None = None
            try:
                live_body = es_read.get_pipeline("sandbox-es", pipeline_id)
                live_sha = sha256_prefixed(
                    canonical_json_bytes(strip_es_pipeline_timestamps(live_body))
                )
            except WorkbenchError as exc:
                logger.warning(
                    "Reconcile could not fetch live pipeline for revoked stream=%s reason=%s",
                    stream,
                    exc.reason_code.value,
                )
                live_sha = None
            if raise_alarm_on_mismatch:
                _raise_reconcile_alarm(
                    reason_code=ReasonCode.APPROVAL_REVOKED,
                    cas_digests=[latest_any.approval_sha256],
                    adapter_is_mock=es_read.meta.is_mock,
                    db=db,
                    outbox=outbox,
                    config=config,
                )
            return ReconcileResult(
                ok=False,
                stream=stream,
                expected_sha256=latest_unrevoked.parser_sha256 if latest_unrevoked else None,
                live_sha256=live_sha,
                reason_code=ReasonCode.APPROVAL_REVOKED,
                detail=f"Active approval for stream '{stream}' has been revoked",
            )

        live_body = es_read.get_pipeline("sandbox-es", pipeline_id)
        live_sha = sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(live_body)))

        if latest_unrevoked is None:
            logger.warning(
                "Reconcile detected live pipeline without approved activation stream=%s",
                stream,
            )
            if raise_alarm_on_mismatch:
                _raise_reconcile_alarm(
                    reason_code=ReasonCode.UNAPPROVED_WRITE,
                    cas_digests=[],
                    adapter_is_mock=es_read.meta.is_mock,
                    db=db,
                    outbox=outbox,
                    config=config,
                )
            return ReconcileResult(
                ok=False,
                stream=stream,
                expected_sha256=None,
                live_sha256=live_sha,
                reason_code=ReasonCode.UNAPPROVED_WRITE,
                detail=f"Stream '{stream}' has live pipeline on sandbox-es without an approved activation",
            )

        if live_sha != latest_unrevoked.parser_sha256:
            logger.warning(
                "Reconcile detected out-of-band pipeline mutation stream=%s expected=%s live=%s",
                stream,
                latest_unrevoked.parser_sha256,
                live_sha,
            )
            if raise_alarm_on_mismatch:
                _raise_reconcile_alarm(
                    reason_code=ReasonCode.UNAPPROVED_WRITE,
                    cas_digests=[latest_unrevoked.parser_sha256],
                    adapter_is_mock=es_read.meta.is_mock,
                    db=db,
                    outbox=outbox,
                    config=config,
                )
            return ReconcileResult(
                ok=False,
                stream=stream,
                expected_sha256=latest_unrevoked.parser_sha256,
                live_sha256=live_sha,
                reason_code=ReasonCode.UNAPPROVED_WRITE,
                detail=(
                    f"Out-of-band sandbox-es mutation detected on '{stream}': "
                    f"expected {latest_unrevoked.parser_sha256}, found {live_sha}"
                ),
            )

        return ReconcileResult(
            ok=True,
            stream=stream,
            expected_sha256=latest_unrevoked.parser_sha256,
            live_sha256=live_sha,
            reason_code=None,
            detail=f"Stream '{stream}' live sandbox-es digest matches approved activation",
        )


def collect_case_cas_digests(cases_dir: Path | None) -> tuple[set[str], list[str]]:
    """Collect CAS SHA-256 digests from `var/cases/*.json` and report corrupt/unreadable case files."""
    digests: set[str] = set()
    errors: list[str] = []
    if cases_dir is None or not cases_dir.is_dir():
        return (digests, errors)

    for case_file in sorted(cases_dir.glob("*.json")):
        if (
            case_file.name.startswith(".tmp_")
            or case_file.name == "manifest.json"
            or case_file.name.endswith(".manual.json")
        ):
            continue
        if case_file.is_symlink():
            logger.warning("Skipping symlink case file: %s", case_file.name)
            errors.append(f"case_symlink:{case_file.name}")
            continue
        try:
            doc = json.loads(case_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            logger.warning(
                "Corrupt case JSON file %s (%s)",
                case_file.name,
                exc.__class__.__name__,
            )
            errors.append(f"corrupt_case_json:{case_file.name}")
            continue
        if not isinstance(doc, dict):
            logger.warning("Invalid case schema (non-object) in %s", case_file.name)
            errors.append(f"invalid_case_schema:{case_file.name}")
            continue
        for key in ("base_sha256", "oracle_sha256", "incident_sha256"):
            val = doc.get(key)
            if isinstance(val, str) and val.startswith("sha256:") and len(val) == 71:
                digests.add(val)

    return (digests, errors)


def collect_required_cas_digests(
    db: Database,
    outbox: OutboxWriter,
    cases_dir: Path | None = None,
    *,
    case_errors: list[str] | None = None,
) -> set[str]:
    """Collect all CAS SHA-256 digests referenced by SQLite tables, outbox records, and cases."""
    required: set[str] = set()
    with db.read_conn() as rconn:
        for query in (
            "SELECT proposal_sha256 AS d FROM proposals",
            "SELECT receipt_sha256 AS d FROM receipts",
            "SELECT approval_sha256 AS d FROM approvals",
            "SELECT parser_sha256 AS d FROM approvals WHERE parser_sha256 IS NOT NULL",
            "SELECT revocation_sha256 AS d FROM revocations",
            "SELECT parser_sha256 AS d FROM activations",
        ):
            for row in rconn.execute(query).fetchall():
                if row["d"] is not None:
                    required.add(str(row["d"]))

    for rec in outbox.iter_records():
        for digest in rec.get("cas_digests", []):
            if isinstance(digest, str) and digest.startswith("sha256:") and len(digest) == 71:
                required.add(digest)

    case_digests, found_case_errors = collect_case_cas_digests(cases_dir)
    required.update(case_digests)
    if case_errors is not None:
        case_errors.extend(found_case_errors)

    return required


__all__ = [
    "ReconcileResult",
    "check_stream",
    "collect_case_cas_digests",
    "collect_required_cas_digests",
]
