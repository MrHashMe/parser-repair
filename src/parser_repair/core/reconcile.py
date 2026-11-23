"""Read-only reconciliation between live `sandbox-es` and SQLite activation ledger (Layer 2).

Never holds `ROLE_C9` write permissions and never modifies `sandbox-es`.
Detects out-of-band pipeline edits (`unapproved_write`) and active revoked approvals
(`approval_revoked`), raising immutable alarms in `record_outbox`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter, empty_timings_ms
from parser_repair.core.schemas import (
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.errors import ReasonCode, WorkbenchError


def _load_env_sha256(config: WorkbenchConfig) -> str:
    if config.env_lock_path.is_file():
        try:
            data = json.loads(config.env_lock_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                val = data.get("environment_sha256")
                if isinstance(val, str) and val.startswith("sha256:") and len(val) == 71:
                    return val
        except (OSError, ValueError):
            pass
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
) -> ReconcileResult:
    """Compare timestamp-stripped `sandbox-es` pipeline digest against latest `ok=1` activation."""
    latest_any = db.get_latest_active_activation(stream, require_unrevoked=False)
    latest_unrevoked = db.get_latest_active_activation(stream, require_unrevoked=True)

    if latest_any is not None and db.is_approval_revoked(latest_any.approval_sha256):
        live_sha: str | None = None
        try:
            live_body = es_read.get_pipeline("sandbox-es", pipeline_id)
            live_sha = sha256_prefixed(
                canonical_json_bytes(strip_es_pipeline_timestamps(live_body))
            )
        except WorkbenchError:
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


def collect_required_cas_digests(db: Database, outbox: OutboxWriter) -> set[str]:
    """Collect all CAS SHA-256 digests referenced by SQLite tables and flushed outbox records."""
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
    return required


__all__ = ["ReconcileResult", "check_stream", "collect_required_cas_digests"]
