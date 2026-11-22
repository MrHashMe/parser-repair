"""Contract conformance tests for `docs/specs/schema.sql` (>= 89 live SQLite checks).

Verifies all 9 tables, all 23 triggers, all 9 custom indexes, all 4 PRAGMAs,
every CHECK/FK/UNIQUE constraint, the `T12b` resolve-before-reinstall sequence,
and the exact `WITH tainted_parsers AS (...)` monotonic restore CTE.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.core.db import Database
from parser_repair.core.schemas import sha256_prefixed
from parser_repair.errors import (
    FAILED_JOB_REASON_CODES,
    JOB_STATES,
    SUPERSEDED_JOB_REASON_CODES,
    ReasonCode,
    WorkbenchError,
)

CASE_A = "case-0123456789abcdef"
CASE_B = "case-fedcba9876543210"
TS = "2026-11-23T00:00:00Z"


def _sha(tag: str) -> str:
    return sha256_prefixed(tag.encode("utf-8"))


EXPECTED_TABLES: set[str] = {
    "jobs",
    "attempts",
    "proposals",
    "receipts",
    "approvals",
    "revocations",
    "activations",
    "chain_head",
    "record_outbox",
}

EXPECTED_TRIGGERS: set[str] = {
    "enforce_queue_cap_insert",
    "enforce_queue_cap_update",
    "jobs_identity_immutable",
    "jobs_no_delete",
    "enforce_workflow_case_attempt_cap",
    "attempts_no_update",
    "attempts_no_delete",
    "proposals_no_update",
    "proposals_no_delete",
    "receipts_immutable_except_void",
    "receipts_no_delete",
    "prevent_approve_voided_receipt",
    "approvals_no_update",
    "approvals_no_delete",
    "revocations_no_update",
    "revocations_no_delete",
    "prevent_revoked_approval_activation",
    "activations_immutable_update",
    "activations_no_delete",
    "chain_head_monotonic_update",
    "chain_head_no_delete",
    "outbox_immutable_update",
    "outbox_no_delete",
}

EXPECTED_CUSTOM_INDEXES: set[str] = {
    "one_running_job",
    "one_active_workflow_job",
    "jobs_by_state",
    "jobs_by_case_method",
    "one_baseline",
    "one_inflight_activation",
    "activations_by_parser",
    "activations_by_stream_ok",
    "outbox_unflushed",
}


def _seed_job_chain(
    db: Database,
    *,
    job_id: str = "job-1",
    case_id: str = CASE_A,
    method: str = "c4",
    mode: str = "workflow",
    attempt_no: int = 1,
) -> dict[str, str]:
    """Seed job -> attempt -> proposal -> receipt and return digests."""
    prop_sha = _sha(f"prop:{job_id}:{attempt_no}")
    rec_sha = _sha(f"rcpt:{job_id}:{attempt_no}")
    rep_sha = _sha(f"rep:{job_id}:{attempt_no}")
    appr_sha = _sha(f"appr:{job_id}:{attempt_no}")
    parser_sha = _sha(f"parser:{job_id}:{attempt_no}")
    db.enqueue_job(job_id=job_id, stream="cisco-asa", case_id=case_id, method=method, mode=mode)
    db.charge_attempt(job_id, attempt_no, charged_at=TS)
    db.record_proposal(prop_sha, job_id, attempt_no)
    db.record_receipt(rec_sha, prop_sha)
    return {
        "proposal_sha256": prop_sha,
        "receipt_sha256": rec_sha,
        "report_sha256": rep_sha,
        "approval_sha256": appr_sha,
        "parser_sha256": parser_sha,
    }


# ---------------------------------------------------------------------------
# 1. Schema Inventory, PRAGMAs & Idempotency (10 checks)
# ---------------------------------------------------------------------------


def test_schema_exact_9_tables(db: Database) -> None:
    with db.read_conn() as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    assert {r["name"] for r in rows} == EXPECTED_TABLES
    assert len(rows) == 9


def test_schema_exact_23_triggers(db: Database) -> None:
    with db.read_conn() as conn:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall()
    assert {r["name"] for r in rows} == EXPECTED_TRIGGERS
    assert len(rows) == 23


def test_schema_exact_9_custom_indexes(db: Database) -> None:
    with db.read_conn() as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    assert {r["name"] for r in rows} == EXPECTED_CUSTOM_INDEXES
    assert len(rows) == 9


def test_chain_head_seeded_singleton(db: Database) -> None:
    seq, sha = db.get_chain_head()
    assert seq == 0
    assert sha == ZERO_SHA256_PREFIXED


def test_pragma_foreign_keys_on(db: Database) -> None:
    with db.read_conn() as conn:
        assert int(conn.execute("PRAGMA foreign_keys").fetchone()[0]) == 1


def test_pragma_journal_mode_wal(db: Database) -> None:
    with db.read_conn() as conn:
        assert str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal"


def test_pragma_synchronous_full(db: Database) -> None:
    with db.read_conn() as conn:
        assert int(conn.execute("PRAGMA synchronous").fetchone()[0]) == 2


def test_pragma_busy_timeout_5000(db: Database) -> None:
    with db.read_conn() as conn:
        assert int(conn.execute("PRAGMA busy_timeout").fetchone()[0]) == 5000


def test_connection_isolation_level_is_none(db: Database) -> None:
    conn = db.connect()
    try:
        assert conn.isolation_level is None
    finally:
        conn.close()


def test_init_schema_is_idempotent(db: Database) -> None:
    db.enqueue_job(job_id="job-idem", stream="cisco-asa", case_id=CASE_A, method="c4", mode="workflow")
    db.init_schema()
    db.init_schema()
    assert db.get_job("job-idem") is not None


# ---------------------------------------------------------------------------
# 2. `jobs` States, Reason Codes, Caps, Indexes & Immutability (41 checks)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("state", list(JOB_STATES))
def test_jobs_accepts_all_11_valid_states(db: Database, state: str) -> None:
    rc: str | None = None
    if state == "failed":
        rc = "c4_timeout"
    elif state == "superseded":
        rc = "receipt_stale"
    with db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO jobs (job_id, stream, queued_at, case_id, method, mode, state, reason_code)
            VALUES (?, 'cisco-asa', ?, ?, 'c4', 'benchmark', ?, ?)
            """,
            (f"job-{state}", TS, CASE_A, state, rc),
        )
    row = db.get_job(f"job-{state}")
    assert row is not None
    assert row.state == state
    assert row.reason_code == rc


@pytest.mark.parametrize("code", sorted(c.value for c in FAILED_JOB_REASON_CODES))
def test_jobs_failed_accepts_all_7_allowed_codes(db: Database, code: str) -> None:
    with db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO jobs (job_id, stream, queued_at, case_id, method, mode, state, reason_code)
            VALUES (?, 'cisco-asa', ?, ?, 'c4', 'benchmark', 'failed', ?)
            """,
            (f"job-fail-{code}", TS, CASE_A, code),
        )
    row = db.get_job(f"job-fail-{code}")
    assert row is not None and row.reason_code == code


@pytest.mark.parametrize("code", sorted(c.value for c in SUPERSEDED_JOB_REASON_CODES))
def test_jobs_superseded_accepts_all_3_allowed_codes(db: Database, code: str) -> None:
    with db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO jobs (job_id, stream, queued_at, case_id, method, mode, state, reason_code)
            VALUES (?, 'cisco-asa', ?, ?, 'c4', 'benchmark', 'superseded', ?)
            """,
            (f"job-sup-{code}", TS, CASE_A, code),
        )
    row = db.get_job(f"job-sup-{code}")
    assert row is not None and row.reason_code == code


@pytest.mark.parametrize(
    "state",
    [
        "queued",
        "running",
        "awaiting_review",
        "gates_failed",
        "abstained",
        "rejected",
        "approved",
        "activated",
        "activation_failed",
    ],
)
def test_jobs_non_failed_superseded_forbids_reason_code(db: Database, state: str) -> None:
    with pytest.raises(WorkbenchError) as exc_info, db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO jobs (job_id, stream, queued_at, case_id, method, mode, state, reason_code)
            VALUES (?, 'cisco-asa', ?, ?, 'c4', 'benchmark', ?, 'dependency_error')
            """,
            (f"job-bad-{state}", TS, CASE_A, state),
        )
    assert exc_info.value.reason_code == ReasonCode.ILLEGAL_TRANSITION


def test_jobs_failed_rejects_null_reason_code(db: Database) -> None:
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO jobs (job_id, stream, queued_at, case_id, method, mode, state, reason_code)
            VALUES ('job-fn', 'cisco-asa', ?, ?, 'c4', 'benchmark', 'failed', NULL)
            """,
            (TS, CASE_A),
        )


def test_jobs_failed_rejects_superseded_code(db: Database) -> None:
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO jobs (job_id, stream, queued_at, case_id, method, mode, state, reason_code)
            VALUES ('job-fs', 'cisco-asa', ?, ?, 'c4', 'benchmark', 'failed', 'receipt_stale')
            """,
            (TS, CASE_A),
        )


def test_jobs_superseded_rejects_null_reason_code(db: Database) -> None:
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO jobs (job_id, stream, queued_at, case_id, method, mode, state, reason_code)
            VALUES ('job-sn', 'cisco-asa', ?, ?, 'c4', 'benchmark', 'superseded', NULL)
            """,
            (TS, CASE_A),
        )


def test_jobs_superseded_rejects_failed_code(db: Database) -> None:
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO jobs (job_id, stream, queued_at, case_id, method, mode, state, reason_code)
            VALUES ('job-sf', 'cisco-asa', ?, ?, 'c4', 'benchmark', 'superseded', 'c4_timeout')
            """,
            (TS, CASE_A),
        )


@pytest.mark.parametrize(
    "bad_case_id",
    ["bad-0123456789abcdef", "case-0123456789ABCDEF", "case-01234567", "case-0123456789abcdef0"],
)
def test_jobs_rejects_malformed_case_id(db: Database, bad_case_id: str) -> None:
    with pytest.raises(WorkbenchError):
        db.enqueue_job(
            job_id="job-bad-case",
            stream="cisco-asa",
            case_id=bad_case_id,
            method="c4",
            mode="workflow",
        )


def test_jobs_rejects_invalid_method_and_mode(db: Database) -> None:
    with pytest.raises(WorkbenchError):
        db.enqueue_job(
            job_id="job-bad-m",
            stream="cisco-asa",
            case_id=CASE_A,
            method="unknown_method",
            mode="workflow",
        )
    with pytest.raises(WorkbenchError):
        db.enqueue_job(
            job_id="job-bad-mode",
            stream="cisco-asa",
            case_id=CASE_A,
            method="c4",
            mode="system",
        )


def test_one_running_job_unique_partial_index(db: Database) -> None:
    db.enqueue_job(job_id="j1", stream="cisco-asa", case_id=CASE_A, method="c4", mode="workflow")
    db.enqueue_job(job_id="j2", stream="cisco-asa", case_id=CASE_B, method="c4", mode="workflow")
    db.transition_job("j1", "queued", "running")
    with pytest.raises(WorkbenchError) as exc_info:
        db.transition_job("j2", "queued", "running")
    assert exc_info.value.reason_code == ReasonCode.SESSION_LOCKED


def test_one_active_workflow_job_enforced_and_allows_other_method_or_terminal(db: Database) -> None:
    db.enqueue_job(job_id="j1", stream="cisco-asa", case_id=CASE_A, method="c4", mode="workflow")
    # Same (case_id, method) active workflow blocked:
    with pytest.raises(WorkbenchError):
        db.enqueue_job(job_id="j2", stream="cisco-asa", case_id=CASE_A, method="c4", mode="workflow")
    # Different method (`b1_v1`) allowed:
    db.enqueue_job(job_id="j3", stream="cisco-asa", case_id=CASE_A, method="b1_v1", mode="workflow")
    # Benchmark mode allowed:
    db.enqueue_job(job_id="j4", stream="cisco-asa", case_id=CASE_A, method="c4", mode="benchmark")
    # After terminal transition, new workflow job for same (case_id, method) is allowed:
    db.transition_job("j1", "queued", "failed", "c4_timeout")
    db.enqueue_job(job_id="j5", stream="cisco-asa", case_id=CASE_A, method="c4", mode="workflow")
    assert db.get_job("j5") is not None


def test_enforce_queue_cap_insert_10_max_workflow_and_benchmark_exempt(db: Database) -> None:
    for i in range(10):
        db.enqueue_job(
            job_id=f"wq-{i}",
            stream="cisco-asa",
            case_id=f"case-{i:016x}",
            method="c4",
            mode="workflow",
        )
    with pytest.raises(WorkbenchError) as exc_info:
        db.enqueue_job(
            job_id="wq-10",
            stream="cisco-asa",
            case_id=f"case-{10:016x}",
            method="c4",
            mode="workflow",
        )
    assert exc_info.value.reason_code == ReasonCode.QUEUE_FULL
    assert exc_info.value.http_status == 409

    # Benchmark job bypasses workflow queue cap:
    bm = db.enqueue_job(
        job_id="bm-1",
        stream="cisco-asa",
        case_id=f"case-{11:016x}",
        method="c4",
        mode="benchmark",
    )
    assert bm.state == "queued"


def test_enforce_queue_cap_update_blocks_11th_workflow_queued(db: Database) -> None:
    for i in range(10):
        db.enqueue_job(
            job_id=f"wqu-{i}",
            stream="cisco-asa",
            case_id=f"case-{i:016x}",
            method="c4",
            mode="workflow",
        )
    with db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO jobs (job_id, stream, queued_at, case_id, method, mode, state, reason_code)
            VALUES ('wqu-extra', 'cisco-asa', ?, ?, 'c4', 'workflow', 'failed', 'c4_timeout')
            """,
            (TS, f"case-{99:016x}"),
        )
    with pytest.raises(WorkbenchError) as exc_info:
        db.transition_job("wqu-extra", "failed", "queued")
    assert exc_info.value.reason_code == ReasonCode.QUEUE_FULL


_IDENTITY_UPDATE_SQL: dict[str, tuple[str, tuple[str, str]]] = {
    "job_id": ("UPDATE jobs SET job_id = ? WHERE job_id = ?", ("job-new", "job-immut")),
    "stream": ("UPDATE jobs SET stream = ? WHERE job_id = ?", ("other-stream", "job-immut")),
    "queued_at": ("UPDATE jobs SET queued_at = ? WHERE job_id = ?", ("2026-12-01T00:00:00Z", "job-immut")),
    "case_id": ("UPDATE jobs SET case_id = ? WHERE job_id = ?", (CASE_B, "job-immut")),
    "method": ("UPDATE jobs SET method = ? WHERE job_id = ?", ("manual", "job-immut")),
    "mode": ("UPDATE jobs SET mode = ? WHERE job_id = ?", ("benchmark", "job-immut")),
}


@pytest.mark.parametrize("column", list(_IDENTITY_UPDATE_SQL.keys()))
def test_jobs_identity_immutable_trigger_all_6_columns(db: Database, column: str) -> None:
    db.enqueue_job(
        job_id="job-immut",
        stream="cisco-asa",
        case_id=CASE_A,
        method="c4",
        mode="workflow",
        queued_at=TS,
    )
    sql, params = _IDENTITY_UPDATE_SQL[column]
    with pytest.raises(WorkbenchError) as exc_info, db.write_tx() as conn:
        conn.execute(sql, params)
    assert exc_info.value.reason_code == ReasonCode.ILLEGAL_TRANSITION


def test_jobs_no_delete_trigger(db: Database) -> None:
    db.enqueue_job(job_id="job-del", stream="cisco-asa", case_id=CASE_A, method="c4", mode="workflow")
    with pytest.raises(WorkbenchError) as exc_info, db.write_tx() as conn:
        conn.execute("DELETE FROM jobs WHERE job_id = 'job-del'")
    assert exc_info.value.reason_code == ReasonCode.ILLEGAL_TRANSITION


# ---------------------------------------------------------------------------
# 3. `attempts`, `proposals`, `receipts` Triggers & Constraints (15 checks)
# ---------------------------------------------------------------------------


def test_attempts_valid_1_to_3_and_invalid_bounds(db: Database) -> None:
    db.enqueue_job(job_id="ja", stream="cisco-asa", case_id=CASE_A, method="c4", mode="workflow")
    for n in (1, 2, 3):
        db.charge_attempt("ja", n, charged_at=TS)
    assert db.count_job_attempts("ja") == 3
    with pytest.raises(WorkbenchError):
        db.charge_attempt("ja", 0, charged_at=TS)
    with pytest.raises(WorkbenchError):
        db.charge_attempt("ja", 4, charged_at=TS)


def test_attempts_fk_rejects_unknown_job(db: Database) -> None:
    with pytest.raises(WorkbenchError):
        db.charge_attempt("nonexistent-job", 1, charged_at=TS)


def test_workflow_case_c4_attempt_cap_across_jobs_and_manual_exempt(db: Database) -> None:
    db.enqueue_job(job_id="jc1", stream="cisco-asa", case_id=CASE_A, method="c4", mode="workflow")
    db.charge_attempt("jc1", 1, charged_at=TS)
    db.charge_attempt("jc1", 2, charged_at=TS)
    db.transition_job("jc1", "queued", "failed", "c4_timeout")

    db.enqueue_job(job_id="jc2", stream="cisco-asa", case_id=CASE_A, method="c4", mode="workflow")
    db.charge_attempt("jc2", 1, charged_at=TS)
    assert db.count_case_c4_attempts(CASE_A) == 3

    # 4th workflow c4 attempt on same case MUST abort:
    with pytest.raises(WorkbenchError) as exc_info:
        db.charge_attempt("jc2", 2, charged_at=TS)
    assert "attempt cap" in exc_info.value.detail.lower()

    # Manual & b1_v1 & benchmark c4 attempts remain permitted:
    db.enqueue_job(job_id="jm1", stream="cisco-asa", case_id=CASE_A, method="manual", mode="workflow")
    db.charge_attempt("jm1", 1, charged_at=TS)
    db.enqueue_job(job_id="jb1", stream="cisco-asa", case_id=CASE_A, method="b1_v1", mode="workflow")
    db.charge_attempt("jb1", 1, charged_at=TS)
    db.enqueue_job(job_id="jbm", stream="cisco-asa", case_id=CASE_A, method="c4", mode="benchmark")
    db.charge_attempt("jbm", 1, charged_at=TS)
    assert db.count_job_attempts("jm1") == 1


def test_attempts_no_update_and_no_delete(db: Database) -> None:
    db.enqueue_job(job_id="jau", stream="cisco-asa", case_id=CASE_A, method="c4", mode="workflow")
    db.charge_attempt("jau", 1, charged_at=TS)
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute("UPDATE attempts SET charged_at = '2026-12-01T00:00:00Z' WHERE job_id = 'jau'")
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute("DELETE FROM attempts WHERE job_id = 'jau'")


def test_proposals_digest_check_fk_and_unique(db: Database) -> None:
    db.enqueue_job(job_id="jp", stream="cisco-asa", case_id=CASE_A, method="c4", mode="workflow")
    db.charge_attempt("jp", 1, charged_at=TS)
    # Missing prefix rejected:
    with pytest.raises(WorkbenchError):
        db.record_proposal("a" * 64, "jp", 1)
    # Uppercase rejected:
    with pytest.raises(WorkbenchError):
        db.record_proposal("sha256:" + "A" * 64, "jp", 1)
    # Missing attempt FK rejected:
    with pytest.raises(WorkbenchError):
        db.record_proposal(_sha("p2"), "jp", 2)
    # Valid insert + duplicate (job_id, attempt_no) rejected:
    db.record_proposal(_sha("p1"), "jp", 1)
    with pytest.raises(WorkbenchError):
        db.record_proposal(_sha("p1-dup"), "jp", 1)


def test_proposals_no_update_and_no_delete(db: Database) -> None:
    d = _seed_job_chain(db, job_id="jpu")
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            "UPDATE proposals SET attempt_no = 2 WHERE proposal_sha256 = ?",
            (d["proposal_sha256"],),
        )
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            "DELETE FROM proposals WHERE proposal_sha256 = ?",
            (d["proposal_sha256"],),
        )


def test_receipts_one_way_void_and_immutable_after_void(db: Database) -> None:
    d = _seed_job_chain(db, job_id="jrc")
    db.void_receipt(d["receipt_sha256"], voided_at=TS)
    # Second void update rejected:
    with pytest.raises(WorkbenchError):
        db.void_receipt(d["receipt_sha256"], voided_at="2026-11-23T01:00:00Z")
    # Resetting voided_at back to NULL rejected:
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            "UPDATE receipts SET voided_at = NULL WHERE receipt_sha256 = ?",
            (d["receipt_sha256"],),
        )


def test_receipts_cannot_void_already_approved_receipt(db: Database) -> None:
    d = _seed_job_chain(db, job_id="jra")
    db.record_approval(
        d["approval_sha256"],
        d["report_sha256"],
        receipt_sha256=d["receipt_sha256"],
    )
    with pytest.raises(WorkbenchError) as exc_info:
        db.void_receipt(d["receipt_sha256"], voided_at=TS)
    assert "approved" in exc_info.value.detail.lower()


def test_receipts_immutable_keys_and_no_delete(db: Database) -> None:
    d = _seed_job_chain(db, job_id="jrd")
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            "UPDATE receipts SET receipt_sha256 = ? WHERE receipt_sha256 = ?",
            (_sha("tampered-rcpt"), d["receipt_sha256"]),
        )
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute("DELETE FROM receipts WHERE receipt_sha256 = ?", (d["receipt_sha256"],))


# ---------------------------------------------------------------------------
# 4. `approvals` & `revocations` Triggers & Constraints (11 checks)
# ---------------------------------------------------------------------------


def test_approvals_xor_check_rejects_both_null_and_both_non_null(db: Database) -> None:
    d = _seed_job_chain(db, job_id="jax")
    with pytest.raises(WorkbenchError):
        db.record_approval(_sha("a-none"), d["report_sha256"], receipt_sha256=None, parser_sha256=None)
    with pytest.raises(WorkbenchError):
        db.record_approval(
            _sha("a-both"),
            d["report_sha256"],
            receipt_sha256=d["receipt_sha256"],
            parser_sha256=d["parser_sha256"],
        )


def test_approvals_one_baseline_partial_unique_index(db: Database) -> None:
    p0 = _sha("baseline-p0")
    db.record_approval(_sha("base-a1"), _sha("base-r1"), parser_sha256=p0)
    with pytest.raises(WorkbenchError):
        db.record_approval(_sha("base-a2"), _sha("base-r2"), parser_sha256=p0)


def test_prevent_approve_voided_receipt_trigger(db: Database) -> None:
    d = _seed_job_chain(db, job_id="jvr")
    db.void_receipt(d["receipt_sha256"], voided_at=TS)
    with pytest.raises(WorkbenchError) as exc_info:
        db.record_approval(
            d["approval_sha256"],
            d["report_sha256"],
            receipt_sha256=d["receipt_sha256"],
        )
    assert exc_info.value.reason_code == ReasonCode.RECEIPT_CHANGED


def test_approvals_no_update_and_no_delete(db: Database) -> None:
    appr = _sha("appr-im")
    db.record_approval(appr, _sha("rep-im"), parser_sha256=_sha("p0-im"))
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            "UPDATE approvals SET report_sha256 = ? WHERE approval_sha256 = ?",
            (_sha("rep-new"), appr),
        )
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute("DELETE FROM approvals WHERE approval_sha256 = ?", (appr,))


def test_revocations_unique_fk_and_immutable(db: Database) -> None:
    appr = _sha("appr-rev")
    db.record_approval(appr, _sha("rep-rev"), parser_sha256=_sha("p0-rev"))
    rev1 = _sha("rev-1")
    db.record_revocation(rev1, appr, revoked_at=TS)
    assert db.is_approval_revoked(appr) is True
    # Duplicate revocation on same approval rejected:
    with pytest.raises(WorkbenchError):
        db.record_revocation(_sha("rev-2"), appr, revoked_at=TS)
    # Missing approval FK rejected:
    with pytest.raises(WorkbenchError):
        db.record_revocation(_sha("rev-fk"), _sha("unknown-appr"), revoked_at=TS)
    # Update and delete blocked:
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            "UPDATE revocations SET revoked_at = '2026-12-01T00:00:00Z' WHERE revocation_sha256 = ?",
            (rev1,),
        )
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute("DELETE FROM revocations WHERE revocation_sha256 = ?", (rev1,))


# ---------------------------------------------------------------------------
# 5. `activations`, `T12b` Resolve-Before-Reinstall & Monotonic CTE (16 checks)
# ---------------------------------------------------------------------------


def test_activations_activate_inflight_and_resolve_ok(db: Database) -> None:
    a0, p0 = _sha("a0"), _sha("p0")
    db.record_approval(a0, _sha("r0"), parser_sha256=p0)
    act = db.claim_activation(
        stream="cisco-asa",
        job_id=None,
        approval_sha256=a0,
        parser_sha256=p0,
        action="activate",
    )
    assert act.seq == 1 and act.ok is None and act.reason_code is None
    db.resolve_activation(stream="cisco-asa", seq=1, ok=1)
    latest = db.get_latest_active_activation("cisco-asa")
    assert latest is not None and latest.ok == 1 and latest.parser_sha256 == p0


def test_activations_activate_rejects_non_null_reason_when_inflight_or_ok(db: Database) -> None:
    a0, p0 = _sha("a0-rc"), _sha("p0-rc")
    db.record_approval(a0, _sha("r0-rc"), parser_sha256=p0)
    with pytest.raises(WorkbenchError):
        db.claim_activation(
            stream="cisco-asa",
            job_id=None,
            approval_sha256=a0,
            parser_sha256=p0,
            action="activate",
            reason_code="outcome_alarm",
        )


@pytest.mark.parametrize("fail_code", ["readback_mismatch", "dependency_error", "interrupted"])
def test_activations_failed_accepts_all_3_failure_codes(db: Database, fail_code: str) -> None:
    a0, p0 = _sha(f"a-{fail_code}"), _sha(f"p-{fail_code}")
    db.record_approval(a0, _sha(f"r-{fail_code}"), parser_sha256=p0)
    act = db.claim_activation(
        stream="cisco-asa",
        job_id=None,
        approval_sha256=a0,
        parser_sha256=p0,
        action="activate",
    )
    db.resolve_activation(stream="cisco-asa", seq=act.seq, ok=0, reason_code=fail_code)
    assert db.get_inflight_activations() == []


def test_activations_failed_rejects_null_and_restore_codes(db: Database) -> None:
    a0, p0 = _sha("af-bad"), _sha("pf-bad")
    db.record_approval(a0, _sha("rf-bad"), parser_sha256=p0)
    act = db.claim_activation(
        stream="cisco-asa",
        job_id=None,
        approval_sha256=a0,
        parser_sha256=p0,
        action="activate",
    )
    with pytest.raises(WorkbenchError):
        db.resolve_activation(stream="cisco-asa", seq=act.seq, ok=0, reason_code=None)
    with pytest.raises(WorkbenchError):
        db.resolve_activation(stream="cisco-asa", seq=act.seq, ok=0, reason_code="outcome_alarm")


@pytest.mark.parametrize("trigger_code", ["unapproved_write", "outcome_alarm", "approval_revoked"])
def test_activations_restore_accepts_all_3_trigger_codes_and_preserves_on_ok(
    db: Database,
    trigger_code: str,
) -> None:
    a0, p0 = _sha(f"ar-{trigger_code}"), _sha(f"pr-{trigger_code}")
    db.record_approval(a0, _sha(f"rr-{trigger_code}"), parser_sha256=p0)
    act = db.claim_activation(
        stream="cisco-asa",
        job_id=None,
        approval_sha256=a0,
        parser_sha256=p0,
        action="restore",
        reason_code=trigger_code,
    )
    db.resolve_activation(stream="cisco-asa", seq=act.seq, ok=1)
    latest = db.get_latest_active_activation("cisco-asa")
    assert latest is not None and latest.reason_code == trigger_code


def test_activations_restore_rejects_null_or_failure_code(db: Database) -> None:
    a0, p0 = _sha("ar-bad"), _sha("pr-bad")
    db.record_approval(a0, _sha("rr-bad"), parser_sha256=p0)
    with pytest.raises(WorkbenchError):
        db.claim_activation(
            stream="cisco-asa",
            job_id=None,
            approval_sha256=a0,
            parser_sha256=p0,
            action="restore",
            reason_code=None,
        )
    with pytest.raises(WorkbenchError):
        db.claim_activation(
            stream="cisco-asa",
            job_id=None,
            approval_sha256=a0,
            parser_sha256=p0,
            action="restore",
            reason_code="readback_mismatch",
        )


def test_one_inflight_activation_blocks_same_stream_allows_other_stream(db: Database) -> None:
    a0, p0 = _sha("a-inf"), _sha("p-inf")
    db.record_approval(a0, _sha("r-inf"), parser_sha256=p0)
    db.claim_activation(
        stream="cisco-asa",
        job_id=None,
        approval_sha256=a0,
        parser_sha256=p0,
        action="activate",
    )
    with pytest.raises(WorkbenchError) as exc_info:
        db.claim_activation(
            stream="cisco-asa",
            job_id=None,
            approval_sha256=a0,
            parser_sha256=p0,
            action="reinstall",
        )
    assert exc_info.value.reason_code == ReasonCode.SESSION_LOCKED

    # Different stream is allowed concurrently:
    other = db.claim_activation(
        stream="fortinet",
        job_id=None,
        approval_sha256=a0,
        parser_sha256=p0,
        action="activate",
    )
    assert other.stream == "fortinet" and other.seq == 1


def test_t12b_resolve_failed_activate_before_claiming_reinstall(db: Database) -> None:
    a0, p0 = _sha("a-p0"), _sha("p0")
    a1, p1 = _sha("a-p1"), _sha("p1")
    db.seed_baseline_approval_and_activation(
        stream="cisco-asa",
        approval_sha256=a0,
        parser_sha256=p0,
        report_sha256=_sha("r-p0"),
    )
    d1 = _seed_job_chain(db, job_id="job-t12b")
    db.record_approval(a1, d1["report_sha256"], receipt_sha256=d1["receipt_sha256"])

    failed_act = db.claim_activation(
        stream="cisco-asa",
        job_id="job-t12b",
        approval_sha256=a1,
        parser_sha256=p1,
        action="activate",
    )
    # Claiming reinstall BEFORE resolving failed activate MUST fail (`one_inflight_activation`):
    with pytest.raises(WorkbenchError) as exc_info:
        db.claim_activation(
            stream="cisco-asa",
            job_id="job-t12b",
            approval_sha256=a0,
            parser_sha256=p0,
            action="reinstall",
        )
    assert exc_info.value.reason_code == ReasonCode.SESSION_LOCKED

    # Resolve failed activate FIRST, then claim & resolve reinstall cleanly:
    db.resolve_activation(
        stream="cisco-asa",
        seq=failed_act.seq,
        ok=0,
        reason_code="readback_mismatch",
    )
    reinstall = db.claim_activation(
        stream="cisco-asa",
        job_id="job-t12b",
        approval_sha256=a0,
        parser_sha256=p0,
        action="reinstall",
    )
    db.resolve_activation(stream="cisco-asa", seq=reinstall.seq, ok=1)
    latest = db.get_latest_active_activation("cisco-asa")
    assert latest is not None and latest.parser_sha256 == p0 and latest.action == "reinstall"


def test_prevent_revoked_approval_activation_trigger(db: Database) -> None:
    a0, p0 = _sha("a-rev-act"), _sha("p-rev-act")
    db.record_approval(a0, _sha("r-rev-act"), parser_sha256=p0)
    db.record_revocation(_sha("rev-act"), a0, revoked_at=TS)
    with pytest.raises(WorkbenchError) as exc_info:
        db.claim_activation(
            stream="cisco-asa",
            job_id=None,
            approval_sha256=a0,
            parser_sha256=p0,
            action="activate",
        )
    assert exc_info.value.reason_code == ReasonCode.APPROVAL_REVOKED


def test_activations_immutable_after_resolve_and_no_delete(db: Database) -> None:
    a0, p0 = _sha("a-imm"), _sha("p-imm")
    db.seed_baseline_approval_and_activation(
        stream="cisco-asa",
        approval_sha256=a0,
        parser_sha256=p0,
        report_sha256=_sha("r-imm"),
    )
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            "UPDATE activations SET ok = 0, reason_code = 'interrupted' WHERE stream = 'cisco-asa' AND seq = 1"
        )
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute("DELETE FROM activations WHERE stream = 'cisco-asa' AND seq = 1")


def test_activations_cannot_mutate_identity_while_inflight(db: Database) -> None:
    a0, p0 = _sha("a-inf-m"), _sha("p-inf-m")
    db.record_approval(a0, _sha("r-inf-m"), parser_sha256=p0)
    db.claim_activation(
        stream="cisco-asa",
        job_id=None,
        approval_sha256=a0,
        parser_sha256=p0,
        action="activate",
    )
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            "UPDATE activations SET ok = 1, parser_sha256 = ? WHERE stream = 'cisco-asa' AND seq = 1",
            (_sha("p-other"),),
        )


def test_monotonic_restore_cte_p2_to_p1_to_p0_to_none_no_ping_pong(db: Database) -> None:
    """Verify P0 -> P1 -> P2 chained outcome_alarm restores strictly descend P2 -> P1 -> P0 -> None."""
    a0, p0 = _sha("a-p0"), _sha("parser-p0")
    a1, p1 = _sha("a-p1"), _sha("parser-p1")
    a2, p2 = _sha("a-p2"), _sha("parser-p2")

    db.seed_baseline_approval_and_activation(
        stream="cisco-asa",
        approval_sha256=a0,
        parser_sha256=p0,
        report_sha256=_sha("rep-p0"),
    )
    d1 = _seed_job_chain(db, job_id="job-p1", case_id=CASE_A)
    db.record_approval(a1, d1["report_sha256"], receipt_sha256=d1["receipt_sha256"])
    act1 = db.claim_activation(
        stream="cisco-asa", job_id="job-p1", approval_sha256=a1, parser_sha256=p1, action="activate"
    )
    db.resolve_activation(stream="cisco-asa", seq=act1.seq, ok=1)

    d2 = _seed_job_chain(db, job_id="job-p2", case_id=CASE_B)
    db.record_approval(a2, d2["report_sha256"], receipt_sha256=d2["receipt_sha256"])
    act2 = db.claim_activation(
        stream="cisco-asa", job_id="job-p2", approval_sha256=a2, parser_sha256=p2, action="activate"
    )
    db.resolve_activation(stream="cisco-asa", seq=act2.seq, ok=1)

    # 1st outcome_alarm on P2 -> selects P1:
    db.record_revocation(_sha("rev-p2"), a2, revoked_at=TS)
    t1 = db.select_monotonic_restore_target("cisco-asa", p2)
    assert t1 is not None and t1.parser_sha256 == p1 and t1.approval_sha256 == a1
    r1 = db.claim_activation(
        stream="cisco-asa",
        job_id=None,
        approval_sha256=t1.approval_sha256,
        parser_sha256=t1.parser_sha256,
        action="restore",
        reason_code="outcome_alarm",
    )
    db.resolve_activation(stream="cisco-asa", seq=r1.seq, ok=1)

    # 2nd outcome_alarm on P1 -> selects P0 (never ping-pongs back to P2!):
    db.record_revocation(_sha("rev-p1"), a1, revoked_at=TS)
    t2 = db.select_monotonic_restore_target("cisco-asa", p1)
    assert t2 is not None and t2.parser_sha256 == p0 and t2.approval_sha256 == a0
    r2 = db.claim_activation(
        stream="cisco-asa",
        job_id=None,
        approval_sha256=t2.approval_sha256,
        parser_sha256=t2.parser_sha256,
        action="restore",
        reason_code="outcome_alarm",
    )
    db.resolve_activation(stream="cisco-asa", seq=r2.seq, ok=1)

    # 3rd outcome_alarm on P0 -> exhausted clean targets (None):
    db.record_revocation(_sha("rev-p0"), a0, revoked_at=TS)
    t3 = db.select_monotonic_restore_target("cisco-asa", p0)
    assert t3 is None


def test_monotonic_restore_cte_tainted_parsers_defense_in_depth_without_revocation(
    db: Database,
) -> None:
    """Even without revoking P2, `tainted_parsers` CTE MUST still exclude P2 after outcome_alarm."""
    a0, p0 = _sha("da0"), _sha("dp0")
    a1, p1 = _sha("da1"), _sha("dp1")
    a2, p2 = _sha("da2"), _sha("dp2")

    db.seed_baseline_approval_and_activation(
        stream="cisco-asa", approval_sha256=a0, parser_sha256=p0, report_sha256=_sha("dr0")
    )
    db.record_approval(a1, _sha("dr1"), parser_sha256=p1)
    s1 = db.claim_activation(
        stream="cisco-asa", job_id=None, approval_sha256=a1, parser_sha256=p1, action="activate"
    )
    db.resolve_activation(stream="cisco-asa", seq=s1.seq, ok=1)

    db.record_approval(a2, _sha("dr2"), parser_sha256=p2)
    s2 = db.claim_activation(
        stream="cisco-asa", job_id=None, approval_sha256=a2, parser_sha256=p2, action="activate"
    )
    db.resolve_activation(stream="cisco-asa", seq=s2.seq, ok=1)

    # Simulate outcome_alarm restore P2 -> P1 WITHOUT inserting into revocations:
    rst = db.claim_activation(
        stream="cisco-asa",
        job_id=None,
        approval_sha256=a1,
        parser_sha256=p1,
        action="restore",
        reason_code="outcome_alarm",
    )
    db.resolve_activation(stream="cisco-asa", seq=rst.seq, ok=1)

    # Now P1 fails too; CTE MUST skip tainted P2 and select P0!
    nxt = db.select_monotonic_restore_target("cisco-asa", p1)
    assert nxt is not None and nxt.parser_sha256 == p0


# ---------------------------------------------------------------------------
# 6. `chain_head` & `record_outbox` Triggers & Constraints (9 checks)
# ---------------------------------------------------------------------------


def test_chain_head_monotonic_advance_succeeds(db: Database) -> None:
    h1 = _sha("h1")
    with db.write_tx() as conn:
        conn.execute("UPDATE chain_head SET seq = 1, sha256 = ? WHERE id = 1", (h1,))
    assert db.get_chain_head() == (1, h1)


def test_chain_head_rejects_non_increasing_seq(db: Database) -> None:
    h1, h2 = _sha("ch1"), _sha("ch2")
    with db.write_tx() as conn:
        conn.execute("UPDATE chain_head SET seq = 2, sha256 = ? WHERE id = 1", (h1,))
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute("UPDATE chain_head SET seq = 2, sha256 = ? WHERE id = 1", (h2,))
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute("UPDATE chain_head SET seq = 1, sha256 = ? WHERE id = 1", (h2,))


def test_chain_head_rejects_same_sha256_and_delete(db: Database) -> None:
    h1 = _sha("ch-same")
    with db.write_tx() as conn:
        conn.execute("UPDATE chain_head SET seq = 1, sha256 = ? WHERE id = 1", (h1,))
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute("UPDATE chain_head SET seq = 2, sha256 = ? WHERE id = 1", (h1,))
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute("DELETE FROM chain_head WHERE id = 1")


def test_chain_head_singleton_id_constraint(db: Database) -> None:
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            "INSERT INTO chain_head (id, seq, sha256) VALUES (2, 0, ?)",
            (ZERO_SHA256_PREFIXED,),
        )


def test_record_outbox_one_way_flushed_at_only(db: Database) -> None:
    rec_sha = _sha("outbox-1")
    with db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO record_outbox (seq, job_id, record_json, record_sha256, prev_sha256, created_at, flushed_at)
            VALUES (1, NULL, '{}', ?, ?, ?, NULL)
            """,
            (rec_sha, ZERO_SHA256_PREFIXED, TS),
        )
        conn.execute("UPDATE record_outbox SET flushed_at = ? WHERE seq = 1", (TS,))

    # Second update of flushed_at rejected:
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            "UPDATE record_outbox SET flushed_at = '2026-11-23T01:00:00Z' WHERE seq = 1"
        )
    # Reverting flushed_at to NULL rejected:
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute("UPDATE record_outbox SET flushed_at = NULL WHERE seq = 1")


def test_record_outbox_forbids_payload_mutation_and_delete(db: Database) -> None:
    rec_sha = _sha("outbox-2")
    with db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO record_outbox (seq, job_id, record_json, record_sha256, prev_sha256, created_at, flushed_at)
            VALUES (1, NULL, '{"k":1}', ?, ?, ?, NULL)
            """,
            (rec_sha, ZERO_SHA256_PREFIXED, TS),
        )
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            "UPDATE record_outbox SET record_json = '{\"k\":2}', flushed_at = ? WHERE seq = 1",
            (TS,),
        )
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute("DELETE FROM record_outbox WHERE seq = 1")


def test_record_outbox_rejects_short_json_and_bad_hash(db: Database) -> None:
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO record_outbox (seq, job_id, record_json, record_sha256, prev_sha256, created_at, flushed_at)
            VALUES (1, NULL, 'x', ?, ?, ?, NULL)
            """,
            (_sha("o3"), ZERO_SHA256_PREFIXED, TS),
        )
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO record_outbox (seq, job_id, record_json, record_sha256, prev_sha256, created_at, flushed_at)
            VALUES (1, NULL, '{}', 'badhash', ?, ?, NULL)
            """,
            (ZERO_SHA256_PREFIXED, TS),
        )


def test_record_outbox_job_fk_rejects_unknown_job_id(db: Database) -> None:
    with pytest.raises(WorkbenchError), db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO record_outbox (seq, job_id, record_json, record_sha256, prev_sha256, created_at, flushed_at)
            VALUES (1, 'missing-job', '{}', ?, ?, ?, NULL)
            """,
            (_sha("o-fk"), ZERO_SHA256_PREFIXED, TS),
        )


def test_schema_missing_file_raises_dependency_error(tmp_path: Path) -> None:
    missing_db = Database(tmp_path / "m.sqlite", tmp_path / "does_not_exist.sql")
    with pytest.raises(WorkbenchError) as exc_info:
        missing_db.init_schema()
    assert exc_info.value.reason_code == ReasonCode.DEPENDENCY_ERROR
    assert exc_info.value.http_status == 503


def test_raw_sqlite_error_mapping_sanity(db: Database) -> None:
    """Confirm direct connection enforces FK even outside write_tx helper."""
    conn = db.connect()
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO attempts (job_id, charged_at, attempt_no) VALUES ('nope', ?, 1)",
                (TS,),
            )
    finally:
        conn.close()
