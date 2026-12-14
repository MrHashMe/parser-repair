"""Integration tests for T7 SQLite-first outbox crash recovery vs. flushed tamper detection."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core import c8_report, evidence_export, startup_check
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.platform_io import make_writable_for_cleanup
from parser_repair.core.schemas import SchemaRegistry
from parser_repair.errors import ReasonCode
from tests.release_fixtures import enroll_baseline


def _append_unflushed(
    db: Database,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
    step: str,
) -> tuple[int, str]:
    with db.write_tx() as conn:
        return outbox.append_in_tx(conn, make_run_record(step=step))


def test_t7_crash_before_jsonl_write_replays_cleanly(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    # Commit 2 records in SQLite WITHOUT calling flush_pending (crash before JSONL write).
    _append_unflushed(db, outbox, make_run_record, "step_1")
    _append_unflushed(db, outbox, make_run_record, "step_2")
    assert not workbench_config.records_path.exists()

    res = outbox.recover_and_verify()
    assert res.ok is True
    assert res.head_seq == 2
    assert res.flushed_count == 2
    assert res.truncated_bytes == 0

    lines = workbench_config.records_path.read_bytes().splitlines()
    assert len(lines) == 2

    # Idempotent second recovery produces zero duplicate lines.
    res2 = outbox.recover_and_verify()
    assert res2.ok is True
    assert len(workbench_config.records_path.read_bytes().splitlines()) == 2


def test_t7_torn_eof_write_truncated_and_replayed_cleanly(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    # Record #1 flushed cleanly.
    _append_unflushed(db, outbox, make_run_record, "step_1")
    outbox.flush_pending()

    # Record #2 committed in SQLite (flushed_at IS NULL), then simulate SIGKILL mid-write at EOF!
    _append_unflushed(db, outbox, make_run_record, "step_2")
    torn_tail = b'{"schema":"RunRecord v1","seq":2,"torn_partial'
    with workbench_config.records_path.open("ab") as fh:
        fh.write(torn_tail)

    res = outbox.recover_and_verify()
    assert res.ok is True
    assert res.head_seq == 2
    assert res.flushed_count == 2
    assert res.truncated_bytes == len(torn_tail)

    lines = workbench_config.records_path.read_bytes().splitlines()
    assert len(lines) == 2
    assert b"step_2" in lines[1]


def test_t7_crash_after_jsonl_append_before_flushed_at_update(
    workbench_config: WorkbenchConfig,
    db: Database,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    _append_unflushed(db, outbox, make_run_record, "step_1")
    outbox.flush_pending()

    # Record #2 committed unflushed, and full valid line already appended to JSONL before crash.
    _append_unflushed(db, outbox, make_run_record, "step_2")
    with db.read_conn() as rconn:
        row2 = rconn.execute("SELECT record_json FROM record_outbox WHERE seq = 2").fetchone()
    assert row2 is not None
    with workbench_config.records_path.open("ab") as fh:
        fh.write(str(row2["record_json"]).encode("utf-8") + b"\n")

    res = outbox.recover_and_verify()
    assert res.ok is True
    assert res.truncated_bytes == 0
    assert res.flushed_count == 2
    assert len(workbench_config.records_path.read_bytes().splitlines()) == 2


def test_t7_flushed_tamper_never_auto_healed_triggers_refuse_run(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    _append_unflushed(db, outbox, make_run_record, "step_1")
    _append_unflushed(db, outbox, make_run_record, "step_2")
    outbox.flush_pending()

    # Tamper with flushed line #1 in JSONL file!
    raw = workbench_config.records_path.read_bytes()
    tampered = raw.replace(b'"step_1"', b'"step_X"', 1)
    assert tampered != raw
    workbench_config.records_path.write_bytes(tampered)

    es_read = ESReadClient(MockESAdapter())
    st = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
    )
    assert st.ok is False
    assert st.refuse_run is True
    assert st.outbox_result.ok is False
    assert any("jsonl_flushed_tamper" in e for e in st.outbox_result.errors)
    # File MUST NOT have been auto-healed!
    assert workbench_config.records_path.read_bytes() == tampered


def test_t7_unexpected_trailing_garbage_when_all_flushed_fails_closed(
    workbench_config: WorkbenchConfig,
    db: Database,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    _append_unflushed(db, outbox, make_run_record, "step_1")
    outbox.flush_pending()

    with workbench_config.records_path.open("ab") as fh:
        fh.write(b"rogue-trailing-bytes")

    res = outbox.recover_and_verify()
    assert res.ok is False
    assert "jsonl_unexpected_trailing_data_without_unflushed_rows" in res.errors


def test_t7_startup_check_recovers_orphan_running_job_and_honors_tombstones(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    es_read = ESReadClient(MockESAdapter())

    # Simulate crashed worker leaving a job stuck in 'running'.
    db.enqueue_job(
        job_id="job-orphan-1",
        stream="cisco-asa",
        case_id="case-0123456789abcdef",
        method="c4",
        mode="workflow",
    )
    db.transition_job("job-orphan-1", "queued", "running", None)

    # Also test DeletionRecord tombstone vs untombstoned missing CAS blob.
    p0 = {"description": "base", "processors": [{"set": {"field": "a", "value": "b"}}]}
    enroll_baseline(workbench_config, 'cisco-asa', "logs-cisco_asa.log-default", p0)
    _, _, p0_sha = c8_report.approve_baseline(
        stream="cisco-asa",
        parser_pipeline=p0,
        package_version="1.0.0",
        git_commit="abcdef123456",
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    ephemeral_sha = cas.put_bytes(b"ephemeral-blob")
    evidence_export.delete_expired_artifacts(
        operator="alice",
        retention_policy="30d",
        reason="expired",
        target_items=[
            {
                "artifact_class": "processed_cas",
                "relative_path": f"cas/{ephemeral_sha[7:9]}/{ephemeral_sha[7:]}.bin",
            }
        ],
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )

    st = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        recover_orphans=True,
    )
    assert st.ok is True
    assert st.refuse_run is False
    assert "job-orphan-1" in st.recovered_jobs
    recovered = db.get_job("job-orphan-1")
    assert recovered is not None
    assert recovered.state == "failed"
    assert recovered.reason_code == ReasonCode.INTERRUPTED.value

    # Deleting a required untombstoned CAS blob triggers refuse_run!
    p0_path = cas.object_path(p0_sha)
    make_writable_for_cleanup(p0_path)
    p0_path.unlink()

    st_missing = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
    )
    assert st_missing.ok is False
    assert st_missing.refuse_run is True
    assert any(f"missing:{p0_sha}" in e for e in st_missing.cas_result.errors)
