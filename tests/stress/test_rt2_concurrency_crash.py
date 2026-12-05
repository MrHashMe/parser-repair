"""Permanent Round-2 concurrency, ACID crash-recovery, Windows locking & scale tests.

Verifies all 10 findings from `rt2-concurrency-crash`:
1. `activate_job()` vs `revoke_approval()` TOCTOU serialization + TX 2 revocation T12b abort.
2. `OutboxWriter._flush_pending_unlocked()` torn / non-LF tail recovery vs flushed tamper fail-closed.
3. Concurrent `backup.create_snapshot()` + outbox writers producing verifiable snapshots.
4. Concurrent `reconcile.check_stream()` vs `activate_job()` / `restore_stream()` with 0 false alarms.
5. Windows Win32 `LockFileEx` fast blocking (no 1s cliff), multi-thread stress & 2-proc kill recovery.
6. 16-thread Windows CAS `0o444` concurrent `put_bytes` / `put_json` / `get_bytes` storm.
7. `startup_check(recover_orphans=True)` respecting active `worker.lock` & `activation.lock`.
8. `reconcile.collect_required_cas_digests()` covering `var/cases/*.json` blobs.
9. Atomic backup staging rollback on mid-copy failure + in-lock timestamp collision handling.
10. 150-job `COUNT(*)` + `offset` pagination on DB & FastAPI + cached `resolve_commit_sha()`.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.api.app import create_app
from parser_repair.config import WorkbenchConfig, clear_commit_sha_cache
from parser_repair.core import (
    backup,
    c2_store,
    c8_report,
    c9_release,
    reconcile,
    startup_check,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.platform_io import FileLock, make_writable_for_cleanup
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.errors import ReasonCode, WorkbenchError
from tests.release_fixtures import enroll_baseline

_STREAM = "cisco-asa"
_PIPE_ID = "logs-cisco_asa.log-default"
_CASE_ID = "case-0123456789abcdef"
_ENV_SHA = "sha256:" + "1" * 64
_BUNDLE_SHA = "sha256:" + "2" * 64
_ORACLE_SHA = "sha256:" + "3" * 64
_MODEL_SHA = "sha256:" + "4" * 64
_PROMPT_SHA = "sha256:" + "5" * 64


def _pipe(tag: str) -> dict[str, Any]:
    return {
        "description": f"ASA {tag}",
        "processors": [{"set": {"field": "event.module", "value": tag}}],
    }


def _seed_approved_job(
    *,
    job_id: str,
    base_pipeline: dict[str, Any],
    candidate_pipeline: dict[str, Any],
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> tuple[str, str, str]:
    """Create an approved job ready for `c9_release.activate_job()` -> `(approval_sha, base_sha, cand_sha)`."""
    base_sha = cas.put_json(strip_es_pipeline_timestamps(base_pipeline))
    cand_sha = cas.put_json(strip_es_pipeline_timestamps(candidate_pipeline))

    db.enqueue_job(
        job_id=job_id,
        stream=_STREAM,
        case_id=_CASE_ID,
        method="c4",
        mode="workflow",
    )
    db.transition_job(job_id, "queued", "running", None)
    db.charge_attempt(job_id, 1)

    proposal_doc: dict[str, Any] = {
        "schema": "PatchProposal v1",
        "job_id": job_id,
        "producer": "C5 Linter",
        "created_at": utc_now_iso(),
        "case_id": _CASE_ID,
        "attempt_no": 1,
        "method": "c4",
        "base_sha256": base_sha,
        "candidate_sha256": cand_sha,
        "patch": {
            "target_index": 0,
            "operation": "replace",
            "processor": candidate_pipeline["processors"][0],
        },
        "lint_passed": True,
        "model_sha256": None,
    }
    prop_sha = cas.put_json(proposal_doc)
    db.record_proposal(prop_sha, job_id, 1)

    gate_sha = cas.put_json({"schema": "GateReport v2", "overall_pass": True})
    receipt_doc: dict[str, Any] = {
        "schema": "EvidenceReceipt v1",
        "job_id": job_id,
        "attempt_no": 1,
        "method": "c4",
        "producer": "C6 Gates",
        "created_at": utc_now_iso(),
        "base_sha256": base_sha,
        "candidate_sha256": cand_sha,
        "proposal_sha256": prop_sha,
        "gate_report_sha256": gate_sha,
        "oracle_sha256": _ORACLE_SHA,
        "environment_sha256": _ENV_SHA,
        "model_sha256": _MODEL_SHA,
        "prompt_sha256": _PROMPT_SHA,
        "bundle_sha256": _BUNDLE_SHA,
    }
    schemas.validate("EvidenceReceipt v1", receipt_doc)
    receipt_sha = cas.put_json(receipt_doc)
    db.record_receipt(receipt_sha, prop_sha)
    db.transition_job(job_id, "running", "awaiting_review", None)

    c8_report.render_c8_report(
        job_id=job_id,
        base_pipeline=base_pipeline,
        candidate_pipeline=candidate_pipeline,
        gate_report={"overall_pass": True, "gates": {}},
        receipt=receipt_doc,
        receipt_sha256=receipt_sha,
        adapter_is_mock=True,
        rsigma_is_mock=True,
        reports_dir=config.reports_dir,
    )
    _, approval_sha = c8_report.approve_receipt(
        job_id=job_id,
        receipt_sha256=receipt_sha,
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=config,
        current_oracle_sha256=_ORACLE_SHA,
        current_env_sha256=_ENV_SHA,
        current_bundle_sha256=_BUNDLE_SHA,
        live_base_sha256=base_sha,
    )
    return (approval_sha, base_sha, cand_sha)


class _DelayedPutESAdapter(MockESAdapter):
    """Mock ES adapter with configurable `put_pipeline` delay and optional callback hook."""

    def __init__(
        self,
        *,
        initial_pipelines: dict[str, dict[str, Any]],
        put_delay_s: float = 0.0,
        on_put: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        super().__init__(initial_pipelines=initial_pipelines)
        self._put_delay_s = put_delay_s
        self._on_put = on_put

    def put_pipeline(
        self,
        container: str,
        role: str,
        pipeline_id: str,
        body: dict[str, Any],
    ) -> dict[str, Any]:
        if self._on_put is not None:
            self._on_put(pipeline_id, body)
        if self._put_delay_s > 0:
            time.sleep(self._put_delay_s)
        return super().put_pipeline(container, role, pipeline_id, body)


# ---------------------------------------------------------------------------
# Finding #1: activate_job() vs revoke_approval() TOCTOU Race
# ---------------------------------------------------------------------------


def test_rt2_01a_activate_vs_revoke_serialized_by_activation_lock(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _pipe("p0_base")
    p1 = _pipe("p1_candidate")
    put_entered = threading.Event()

    def _on_put(_pid: str, _body: dict[str, Any]) -> None:
        put_entered.set()

    es_adapter = _DelayedPutESAdapter(
        initial_pipelines={_PIPE_ID: p0},
        put_delay_s=0.06,
        on_put=_on_put,
    )
    es_read = ESReadClient(es_adapter)

    enroll_baseline(workbench_config, _STREAM, _PIPE_ID, p0)
    c8_report.approve_baseline(
        stream=_STREAM,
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
    approval_sha, _, p1_sha = _seed_approved_job(
        job_id="job-race-act-rev",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )

    act_result: dict[str, Any] = {}
    rev_result: dict[str, Any] = {}

    def _do_activate() -> None:
        try:
            outcome = c9_release.activate_job(
                job_id="job-race-act-rev",
                pipeline_id=_PIPE_ID,
                es_adapter=es_adapter,
                es_read=es_read,
                db=db,
                cas=cas,
                outbox=outbox,
                schemas=schemas,
                config=workbench_config,
                current_oracle_sha256=_ORACLE_SHA,
                current_env_sha256=_ENV_SHA,
                current_bundle_sha256=_BUNDLE_SHA,
                run_backup=False,
            )
            act_result["ok"] = outcome.ok
        except BaseException as exc:
            act_result["exc"] = exc

    def _do_revoke() -> None:
        assert put_entered.wait(timeout=5.0)
        try:
            _, rev_sha, triggered = c8_report.revoke_approval(
                approval_sha256=approval_sha,
                revoked_by="sec-lead",
                reason="Emergency revocation during activation",
                db=db,
                cas=cas,
                outbox=outbox,
                schemas=schemas,
                config=workbench_config,
            )
            rev_result["rev_sha"] = rev_sha
            rev_result["triggered_refuse_run"] = triggered
        except BaseException as exc:
            rev_result["exc"] = exc

    t_act = threading.Thread(target=_do_activate)
    t_rev = threading.Thread(target=_do_revoke)
    t_act.start()
    t_rev.start()
    t_act.join(timeout=15.0)
    t_rev.join(timeout=15.0)

    assert "exc" not in rev_result
    assert "exc" not in act_result
    assert act_result.get("ok") is True

    # Because revoke_approval() waited on activation.lock until activate_job() finished,
    # it MUST have observed the active approval and tripped refuse_run!
    assert rev_result["triggered_refuse_run"] is True
    alarm_state = outbox.get_system_alarm_state()
    assert alarm_state.refuse_run is True
    assert _STREAM in alarm_state.active_approval_revoked_streams
    live_sha = sha256_prefixed(
        canonical_json_bytes(strip_es_pipeline_timestamps(es_read.get_pipeline("sandbox-es", _PIPE_ID)))
    )
    assert live_sha == p1_sha


def test_rt2_01b_activate_tx2_revocation_aborts_into_t12b_reinstall(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _pipe("p0_prior")
    p1 = _pipe("p1_revoked_midflight")
    injected = {"done": False}

    enroll_baseline(workbench_config, _STREAM, _PIPE_ID, p0)
    c8_report.approve_baseline(
        stream=_STREAM,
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
    approval_sha, p0_sha, p1_sha = _seed_approved_job(
        job_id="job-tx2-revoked",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )

    def _inject_direct_revocation(_pid: str, _body: dict[str, Any]) -> None:
        if not injected["done"]:
            injected["done"] = True
            rev_sha = cas.put_json(
                {
                    "schema": "RevocationRecord v1",
                    "job_id": None,
                    "producer": "C8 Report and approval",
                    "created_at": utc_now_iso(),
                    "approval_sha256": approval_sha,
                    "revoked_by": "direct-sql-fault",
                    "reason": "Simulated mid-PUT revocation",
                    "triggered_refuse_run": False,
                }
            )
            db.record_revocation(rev_sha, approval_sha)

    es_adapter = _DelayedPutESAdapter(
        initial_pipelines={_PIPE_ID: p0},
        on_put=_inject_direct_revocation,
    )
    es_read = ESReadClient(es_adapter)

    with pytest.raises(WorkbenchError) as exc_info:
        c9_release.activate_job(
            job_id="job-tx2-revoked",
            pipeline_id=_PIPE_ID,
            es_adapter=es_adapter,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
            current_oracle_sha256=_ORACLE_SHA,
            current_env_sha256=_ENV_SHA,
            current_bundle_sha256=_BUNDLE_SHA,
            run_backup=False,
        )

    assert exc_info.value.reason_code == ReasonCode.APPROVAL_REVOKED
    assert exc_info.value.http_status == 409
    assert exc_info.value.context["reinstalled_prior_sha256"] == p0_sha

    # Job MUST NOT be 'activated'; prior parser P0 MUST be reinstalled live on sandbox-es!
    job = db.get_job("job-tx2-revoked")
    assert job is not None
    assert job.state == "activation_failed"
    assert job.reason_code is None

    live_sha = sha256_prefixed(
        canonical_json_bytes(strip_es_pipeline_timestamps(es_read.get_pipeline("sandbox-es", _PIPE_ID)))
    )
    assert live_sha == p0_sha
    assert live_sha != p1_sha

    latest_active = db.get_latest_active_activation(_STREAM, require_unrevoked=False)
    assert latest_active is not None
    assert latest_active.action == "reinstall"
    assert latest_active.parser_sha256 == p0_sha


# ---------------------------------------------------------------------------
# Finding #2: OutboxWriter._flush_pending_unlocked() Torn / Non-LF Tail
# ---------------------------------------------------------------------------


def test_rt2_02_outbox_flush_recovers_torn_unflushed_tail_and_fails_closed_on_flushed_damage(
    workbench_config: WorkbenchConfig,
    db: Database,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    # Part A: Torn unflushed partial tail -> flush_pending() truncates cleanly before appending!
    with db.write_tx() as conn:
        outbox.append_in_tx(conn, make_run_record(step="seq_1_flushed"))
    assert outbox.flush_pending() == 1

    with db.write_tx() as conn:
        outbox.append_in_tx(conn, make_run_record(step="seq_2_unflushed"))

    with workbench_config.records_path.open("ab") as fh:
        fh.write(b'{"schema":"RunRecord v1","seq":2,"torn_tail_without_lf')

    flushed = outbox.flush_pending()
    assert flushed == 1

    raw = workbench_config.records_path.read_bytes()
    with db.read_conn() as conn:
        rows = conn.execute("SELECT record_json FROM record_outbox ORDER BY seq").fetchall()
    assert raw == b"".join(row["record_json"].encode("utf-8") + b"\n" for row in rows)
    assert raw.endswith(b"\n")
    assert b"}{" not in raw
    lines = raw.splitlines()
    assert len(lines) == 2
    assert json.loads(lines[1].decode("utf-8"))["step"] == "seq_2_unflushed"
    verify = outbox.recover_and_verify()
    assert verify.ok is True and verify.head_seq == 2 and verify.flushed_count == 2

    # Part B: Already-flushed line missing trailing '\n' -> flush_pending() MUST fail closed!
    with db.write_tx() as conn:
        outbox.append_in_tx(conn, make_run_record(step="seq_3_pending"))

    damaged_no_lf = raw[:-1]  # strip final LF from flushed seq=2!
    workbench_config.records_path.write_bytes(damaged_no_lf)

    with pytest.raises(WorkbenchError) as exc_dmg:
        outbox.flush_pending()
    assert exc_dmg.value.reason_code == ReasonCode.REFUSE_RUN
    assert workbench_config.records_path.read_bytes() == damaged_no_lf

    with db.read_conn() as rconn:
        row3 = rconn.execute("SELECT flushed_at FROM record_outbox WHERE seq = 3").fetchone()
    assert row3 is not None and row3["flushed_at"] is None

    # Part C: Tampered flushed line + non-LF trailing bytes -> MUST fail closed!
    tampered_non_lf = raw.replace(b"seq_1_flushed", b"seq_1_TAMPER!", 1) + b'{"partial'
    workbench_config.records_path.write_bytes(tampered_non_lf)

    with pytest.raises(WorkbenchError) as exc_tamp:
        outbox.flush_pending()
    assert exc_tamp.value.reason_code == ReasonCode.REFUSE_RUN
    assert workbench_config.records_path.read_bytes() == tampered_non_lf


# ---------------------------------------------------------------------------
# Finding #3: Concurrent backup.create_snapshot() + Outbox Writers
# ---------------------------------------------------------------------------


def test_rt2_03_concurrent_backups_and_outbox_writers_produce_verifiable_snapshots(
    workbench_config: WorkbenchConfig,
    db: Database,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    with db.write_tx() as conn:
        outbox.append_in_tx(conn, make_run_record(step="seed_0"))
    outbox.flush_pending()

    stop_writers = threading.Event()
    writer_errors: list[BaseException] = []
    backup_errors: list[BaseException] = []
    snapshot_dirs: list[Path] = []
    snap_lock = threading.Lock()
    barrier = threading.Barrier(10)

    def _writer(wid: int) -> None:
        try:
            barrier.wait(timeout=10.0)
            seq_idx = 0
            while not stop_writers.is_set() and seq_idx < 15:
                with db.write_tx() as conn:
                    outbox.append_in_tx(conn, make_run_record(step=f"w{wid}_r{seq_idx}"))
                outbox.flush_pending()
                seq_idx += 1
        except BaseException as exc:
            writer_errors.append(exc)

    def _backupper() -> None:
        try:
            barrier.wait(timeout=10.0)
            for _ in range(2):
                res = backup.create_snapshot(
                    db=db,
                    outbox=outbox,
                    config=workbench_config,
                )
                assert res.ok is True
                with snap_lock:
                    snapshot_dirs.append(res.snapshot_dir)
        except BaseException as exc:
            backup_errors.append(exc)

    writers = [threading.Thread(target=_writer, args=(i,)) for i in range(6)]
    backuppers = [threading.Thread(target=_backupper) for _ in range(4)]
    for t in [*writers, *backuppers]:
        t.start()
    for t in backuppers:
        t.join(timeout=30.0)
    stop_writers.set()
    for t in writers:
        t.join(timeout=30.0)

    assert writer_errors == []
    assert backup_errors == []
    assert len(snapshot_dirs) == 8
    assert len({d.name for d in snapshot_dirs}) == 8

    # Verify EVERY produced snapshot is internally ACID-consistent (SQLite <-> JSONL)!
    for snap_dir in snapshot_dirs:
        assert (snap_dir / "MANIFEST.sha256").is_file()
        snap_db = Database(snap_dir / "jobs.sqlite", workbench_config.schema_sql_path)
        snap_outbox = OutboxWriter(
            db=snap_db,
            records_path=snap_dir / "records" / workbench_config.records_path.name,
            lock_path=snap_dir / "verify_outbox.lock",
            schemas=schemas,
        )
        v = snap_outbox.recover_and_verify()
        assert v.ok is True, f"Torn snapshot {snap_dir.name}: {v.errors}"

    assert outbox.recover_and_verify().ok is True


# ---------------------------------------------------------------------------
# Finding #4: Concurrent reconcile.check_stream() vs activate_job() -> 0 False Alarms
# ---------------------------------------------------------------------------


def test_rt2_04_concurrent_reconcile_and_activate_zero_false_alarms(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _pipe("rec_p0")
    p1 = _pipe("rec_p1")
    put_entered = threading.Event()

    def _on_put(_pid: str, _body: dict[str, Any]) -> None:
        put_entered.set()

    es_adapter = _DelayedPutESAdapter(
        initial_pipelines={_PIPE_ID: p0},
        put_delay_s=0.06,
        on_put=_on_put,
    )
    es_read = ESReadClient(es_adapter)

    enroll_baseline(workbench_config, _STREAM, _PIPE_ID, p0)
    c8_report.approve_baseline(
        stream=_STREAM,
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
    _seed_approved_job(
        job_id="job-rec-race",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )

    reconcile_results: list[reconcile.ReconcileResult] = []
    rec_errors: list[BaseException] = []
    rec_mu = threading.Lock()

    def _reconciler() -> None:
        try:
            assert put_entered.wait(timeout=5.0)
            for _ in range(3):
                res = reconcile.check_stream(
                    stream=_STREAM,
                    pipeline_id=_PIPE_ID,
                    es_read=es_read,
                    db=db,
                    outbox=outbox,
                    config=workbench_config,
                    raise_alarm_on_mismatch=True,
                )
                with rec_mu:
                    reconcile_results.append(res)
        except BaseException as exc:
            with rec_mu:
                rec_errors.append(exc)

    rec_threads = [threading.Thread(target=_reconciler) for _ in range(4)]
    for t in rec_threads:
        t.start()

    outcome = c9_release.activate_job(
        job_id="job-rec-race",
        pipeline_id=_PIPE_ID,
        es_adapter=es_adapter,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        current_oracle_sha256=_ORACLE_SHA,
        current_env_sha256=_ENV_SHA,
        current_bundle_sha256=_BUNDLE_SHA,
        run_backup=False,
    )
    for t in rec_threads:
        t.join(timeout=15.0)

    assert outcome.ok is True
    assert rec_errors == []
    assert len(reconcile_results) == 12
    assert all(r.ok is True for r in reconcile_results)
    assert outbox.get_system_alarm_state().refuse_run is False

    # Also race reconcile against restore_stream (outcome_alarm) -> 0 false UNAPPROVED_WRITE!
    put_entered.clear()
    restore_rec_results: list[reconcile.ReconcileResult] = []

    def _restore_reconciler() -> None:
        try:
            assert put_entered.wait(timeout=5.0)
            res = reconcile.check_stream(
                stream=_STREAM,
                pipeline_id=_PIPE_ID,
                es_read=es_read,
                db=db,
                outbox=outbox,
                config=workbench_config,
                raise_alarm_on_mismatch=True,
            )
            with rec_mu:
                restore_rec_results.append(res)
        except BaseException as exc:
            with rec_mu:
                rec_errors.append(exc)

    rst_threads = [threading.Thread(target=_restore_reconciler) for _ in range(4)]
    for t in rst_threads:
        t.start()

    rst = c9_release.restore_stream(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        reason_code=ReasonCode.OUTCOME_ALARM,
        operator="alice",
        es_adapter=es_adapter,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    for t in rst_threads:
        t.join(timeout=15.0)

    assert rst.ok is True
    assert rec_errors == []
    assert len(restore_rec_results) == 4
    assert all(r.ok is True for r in restore_rec_results)
    unapproved_alarms = [
        r
        for r in outbox.iter_records()
        if r.get("step") == "alarm_raised" and r.get("reason_code") == ReasonCode.UNAPPROVED_WRITE.value
    ]
    assert unapproved_alarms == []


# ---------------------------------------------------------------------------
# Finding #5: Windows FileLock Fast Blocking, Contention & 2-Subprocess Kill Recovery
# ---------------------------------------------------------------------------


def test_rt2_05_filelock_fast_blocking_multithread_and_subprocess_kill_recovery(
    tmp_path: Path,
) -> None:
    lock_path = tmp_path / "locks" / "rt2_stress.lock"

    # Part A: Blocking wait latency (verifies NO 1,000 ms UCRT Sleep cliff on Windows!)
    holder_acquired = threading.Event()
    waiter_elapsed_s: list[float] = []
    active_holders = 0
    max_concurrent = 0
    counter_lock = threading.Lock()

    def _holder() -> None:
        nonlocal active_holders, max_concurrent
        with FileLock(lock_path, blocking=True):
            with counter_lock:
                active_holders += 1
                max_concurrent = max(max_concurrent, active_holders)
            holder_acquired.set()
            time.sleep(0.025)
            with counter_lock:
                active_holders -= 1

    def _waiter() -> None:
        nonlocal active_holders, max_concurrent
        assert holder_acquired.wait(timeout=5.0)
        t0 = time.monotonic()
        with FileLock(lock_path, blocking=True):
            waiter_elapsed_s.append(time.monotonic() - t0)
            with counter_lock:
                active_holders += 1
                max_concurrent = max(max_concurrent, active_holders)
            time.sleep(0.005)
            with counter_lock:
                active_holders -= 1

    t1 = threading.Thread(target=_holder)
    t2 = threading.Thread(target=_waiter)
    t1.start()
    t2.start()
    t1.join(timeout=10.0)
    t2.join(timeout=10.0)

    assert max_concurrent == 1
    assert len(waiter_elapsed_s) == 1
    # Must wake immediately on kernel unlock — strictly < 500 ms (old msvcrt cliff was >= 1,000 ms)
    assert waiter_elapsed_s[0] < 0.50

    # Part B: 12-thread blocking stress (0 spurious SESSION_LOCKED failures)
    stress_errors: list[BaseException] = []
    in_cs = 0
    cs_violations = 0
    cs_mu = threading.Lock()
    acquisitions = 0
    b12 = threading.Barrier(12)

    def _contender() -> None:
        nonlocal in_cs, cs_violations, acquisitions
        try:
            b12.wait(timeout=10.0)
            for _ in range(10):
                with FileLock(lock_path, blocking=True):
                    with cs_mu:
                        in_cs += 1
                        if in_cs > 1:
                            cs_violations += 1
                        acquisitions += 1
                    time.sleep(0.002)
                    with cs_mu:
                        in_cs -= 1
        except BaseException as exc:
            stress_errors.append(exc)

    threads = [threading.Thread(target=_contender) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30.0)

    assert stress_errors == []
    assert cs_violations == 0
    assert acquisitions == 120

    # Part C: 2-subprocess exclusive lock + immediate recovery after proc.kill()
    proc_lock = tmp_path / "locks" / "subproc.lock"
    child_code = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "from parser_repair.core.platform_io import FileLock\n"
        "lock = FileLock(Path(sys.argv[1]), blocking=False)\n"
        "lock.acquire()\n"
        "print('LOCKED', flush=True)\n"
        "time.sleep(30)\n"
    )
    env = os.environ.copy()
    src_path = str(Path(__file__).resolve().parents[2] / "src")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{env.get('PYTHONPATH', '')}"

    def _hard_kill_proc(p: subprocess.Popen[str]) -> None:
        if sys.platform == "win32":
            taskkill = shutil.which("taskkill")
            if taskkill is not None:
                try:
                    subprocess.run(  # noqa: S603
                        [taskkill, "/F", "/T", "/PID", str(p.pid)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        shell=False,
                        check=False,
                        timeout=10,
                    )
                except OSError:
                    p.kill()
                else:
                    if p.poll() is None:
                        p.kill()
                return
        p.kill()

    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", child_code, str(proc_lock)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        assert proc.stdout is not None
        ready = proc.stdout.readline().strip()
        assert ready == "LOCKED"

        # Non-blocking acquire in parent MUST fail immediately with 409 SESSION_LOCKED!
        t_nb = time.monotonic()
        with pytest.raises(WorkbenchError) as exc_nb:
            FileLock(proc_lock, blocking=False).acquire()
        nb_elapsed = time.monotonic() - t_nb
        assert exc_nb.value.reason_code == ReasonCode.SESSION_LOCKED
        assert exc_nb.value.http_status == 409
        assert nb_elapsed < 0.25

        # Hard-kill child process -> OS kernel MUST immediately release byte-range lock!
        _hard_kill_proc(proc)
        proc.wait(timeout=5.0)

        t_rec = time.monotonic()
        with FileLock(proc_lock, blocking=False):
            rec_elapsed = time.monotonic() - t_rec
        assert rec_elapsed < 0.25
    finally:
        if proc.poll() is None:
            _hard_kill_proc(proc)
            proc.wait(timeout=5.0)


# ---------------------------------------------------------------------------
# Finding #6: 16-Thread Windows CAS 0o444 Concurrent Put/Get Storm
# ---------------------------------------------------------------------------


def test_rt2_06_cas_16_thread_concurrent_put_and_get_zero_permission_errors(
    cas: CASStore,
) -> None:
    barrier = threading.Barrier(16)
    errors: list[BaseException] = []
    shared_payloads = [{"shared_id": i, "payload": "x" * 256} for i in range(30)]

    def _worker(tid: int) -> None:
        try:
            barrier.wait(timeout=10.0)
            for item in shared_payloads:
                digest = cas.put_json(item)
                loaded = cas.get_json(digest)
                assert loaded == item
            for j in range(15):
                unique_bytes = f"thread-{tid}-item-{j}".encode()
                d = cas.put_bytes(unique_bytes)
                assert cas.get_bytes(d) == unique_bytes
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30.0)

    assert errors == []
    # Zero leftover temp files, every blob strictly 0o444, verify_all passes!
    tmp_leftovers = list(cas.cas_dir.rglob(".tmp_*"))
    assert tmp_leftovers == []

    all_bins = list(cas.cas_dir.rglob("*.bin"))
    assert len(all_bins) == 30 + (16 * 15)
    for blob_path in all_bins:
        assert (os.stat(blob_path).st_mode & stat.S_IWUSR) == 0

    verify = cas.verify_all()
    assert verify.ok is True
    assert verify.verified_count == len(all_bins)


# ---------------------------------------------------------------------------
# Finding #7: startup_check(recover_orphans=True) Respecting Live Locks
# ---------------------------------------------------------------------------


def test_rt2_07_startup_check_respects_active_worker_and_activation_locks(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _pipe("live_p0")
    p1 = _pipe("live_p1")
    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
    es_read = ESReadClient(es_adapter)

    enroll_baseline(workbench_config, _STREAM, _PIPE_ID, p0)
    _, app0, _ = c8_report.approve_baseline(
        stream=_STREAM,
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

    # Active running job guarded by worker.lock
    db.enqueue_job(
        job_id="job-live-worker",
        stream=_STREAM,
        case_id=_CASE_ID,
        method="c4",
        mode="workflow",
    )
    db.transition_job("job-live-worker", "queued", "running", None)

    with FileLock(workbench_config.worker_lock_path, blocking=False):
        st_worker = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=workbench_config,
            recover_orphans=True,
        )
    assert st_worker.ok is False
    assert "worker_lock_active" in st_worker.errors
    assert st_worker.recovered_jobs == []
    live_job = db.get_job("job-live-worker")
    assert live_job is not None and live_job.state == "running"

    # Active in-flight activation guarded by activation.lock (must skip without deadlocking!)
    p1_sha = cas.put_json(p1)
    db.claim_activation(
        stream=_STREAM,
        job_id=None,
        approval_sha256=app0,
        parser_sha256=p1_sha,
        action="activate",
    )

    with FileLock(workbench_config.activation_lock_path, blocking=False):
        st_act = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=workbench_config,
            streams_to_pipelines={_STREAM: _PIPE_ID},
            recover_orphans=True,
        )
    assert st_act.ok is False
    assert "activation_lock_active" in st_act.errors
    assert st_act.recovered_activations == 0
    assert len(db.get_inflight_activations()) == 1


# ---------------------------------------------------------------------------
# Finding #8: collect_required_cas_digests() Covering var/cases/*.json Blobs
# ---------------------------------------------------------------------------


def test_rt2_08_collect_required_cas_digests_covers_case_bundles(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _pipe("case_p0")
    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
    es_read = ESReadClient(es_adapter)

    enroll_baseline(workbench_config, _STREAM, _PIPE_ID, p0)
    c8_report.approve_baseline(
        stream=_STREAM,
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

    incident_sha = cas.put_json({"schema": "DriftIncident v1", "case_id": _CASE_ID})
    bundle = c2_store.create_case_bundle(
        case_id=_CASE_ID,
        stream=_STREAM,
        base_pipeline=_PIPE_ID,
        base_pipeline_body=p0,
        incident_sha256=incident_sha,
        failing_events=[
            {"event_id": "a" * 64, "device": "fw-1", "message": "fail msg 1"},
            {"event_id": "b" * 64, "device": "fw-2", "message": "fail msg 2"},
            {"event_id": "c" * 64, "device": "fw-1", "message": "fail msg 3"},
            {"event_id": "d" * 64, "device": "fw-2", "message": "fail msg 4"},
        ],
        passing_events=[],
        old_events=[],
        oracle={"expected_by_event_id": {}},
        index_mapping={"properties": {}},
        sigma_rules_path="rules/sigma",
        config=workbench_config,
        cas=cas,
    )

    required = reconcile.collect_required_cas_digests(
        db, outbox, cases_dir=workbench_config.cases_dir
    )
    assert bundle.base_sha256 in required
    assert bundle.oracle_sha256 in required
    assert bundle.incident_sha256 in required

    # Delete oracle blob referenced ONLY by var/cases/<case_id>.json (never in SQLite/outbox!)
    oracle_blob = cas.object_path(bundle.oracle_sha256)
    make_writable_for_cleanup(oracle_blob)
    oracle_blob.unlink()

    st = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        streams_to_pipelines={_STREAM: _PIPE_ID},
    )
    assert st.ok is False
    assert st.refuse_run is True
    assert st.cas_result.ok is False
    assert any(f"missing:{bundle.oracle_sha256}" in e for e in st.cas_result.errors)

    with pytest.raises(WorkbenchError) as exc_ack:
        c9_release.ack_alarms(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            reason="Attempt ack while case oracle blob missing",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
        )
    assert exc_ack.value.reason_code == ReasonCode.REFUSE_RUN


# ---------------------------------------------------------------------------
# Finding #9: Atomic Backup Staging Rollback & In-Lock Timestamp Collision Safety
# ---------------------------------------------------------------------------


def test_rt2_09_atomic_backup_rollback_on_failure_and_timestamp_collision(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cas.put_bytes(b"cas-blob-for-backup-1")
    cas.put_bytes(b"cas-blob-for-backup-2")
    with db.write_tx() as conn:
        outbox.append_in_tx(conn, make_run_record(step="pre_backup"))
    outbox.flush_pending()

    # Simulate OSError mid-shutil.copyfile -> ZERO partial snapshot_* or .tmp_snapshot_* left!
    orig_copyfile = shutil.copyfile
    calls = {"n": 0}

    def _failing_copyfile(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        if calls["n"] >= 2:
            raise OSError("Simulated disk full mid-backup")
        return orig_copyfile(src, dst, *args, **kwargs)

    monkeypatch.setattr(backup.shutil, "copyfile", _failing_copyfile)
    failed_res = backup.create_snapshot(
        db=db,
        outbox=outbox,
        config=workbench_config,
    )
    assert failed_res.ok is False
    assert failed_res.reason_code == ReasonCode.BACKUP_FAILED
    assert list(workbench_config.backups_dir.glob("snapshot_*")) == []
    assert list(workbench_config.backups_dir.glob(".tmp_snapshot_*")) == []
    assert outbox.get_system_alarm_state().backup_failed_open is True

    # Restore shutil.copyfile and force identical timestamp -> collision suffix avoids FileExistsError!
    monkeypatch.setattr(backup.shutil, "copyfile", orig_copyfile)

    class _FrozenDateTime:
        @staticmethod
        def now(_tz: Any = None) -> Any:
            class _Stamp:
                def strftime(self, _fmt: str) -> str:
                    return "20261123T070000_000000Z"

            return _Stamp()

    monkeypatch.setattr(backup, "datetime", _FrozenDateTime)
    res1 = backup.create_snapshot(db=db, outbox=outbox, config=workbench_config)
    res2 = backup.create_snapshot(db=db, outbox=outbox, config=workbench_config)
    assert res1.ok is True and res2.ok is True
    assert res1.snapshot_dir != res2.snapshot_dir
    assert (res1.snapshot_dir / "MANIFEST.sha256").is_file()
    assert (res2.snapshot_dir / "MANIFEST.sha256").is_file()
    assert list(workbench_config.backups_dir.glob(".tmp_snapshot_*")) == []


# ---------------------------------------------------------------------------
# Finding #10: 150-Job COUNT(*) + Offset Pagination & Cached resolve_commit_sha()
# ---------------------------------------------------------------------------


def test_rt2_10_scale_count_jobs_offset_pagination_and_cached_commit_sha(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Insert 150 queued benchmark jobs (benchmark mode has no 10-job workflow cap).
    with db.write_tx() as conn:
        for i in range(150):
            db.enqueue_job(
                job_id=f"job-scale-{i:04d}",
                stream=_STREAM,
                case_id=_CASE_ID,
                method="c4" if i % 2 == 0 else "b1_v1",
                mode="benchmark",
                queued_at=f"2026-11-23T00:{i // 60:02d}:{i % 60:02d}Z",
                conn=conn,
            )

    assert db.count_jobs() == 150
    assert db.count_jobs(status="queued") == 150
    assert db.count_jobs(state="queued", method="c4") == 75
    assert db.count_jobs(status="running") == 0

    app = create_app(
        config=workbench_config,
        es_adapter=MockESAdapter(),
        llm_adapter=MockLLMAdapter(),
    )
    client = TestClient(app, base_url="http://127.0.0.1")
    token = workbench_config.api_token_file.read_text(encoding="utf-8").strip()
    headers = {"Authorization": f"Bearer {token}"}

    # GET /v1/status MUST report exact queue_depth=150 (not truncated to 100!)
    status_resp = client.get("/v1/status", headers=headers)
    assert status_resp.status_code == 200
    assert status_resp.json()["queue_depth"] == 150

    # GET /v1/jobs MUST return exact total=150 and clean offset pagination across all 3 pages!
    seen_ids: list[str] = []
    for offset in (0, 50, 100):
        resp = client.get(f"/v1/jobs?limit=50&offset={offset}", headers=headers)
        assert resp.status_code == 200
        body = resp.json()
        assert body["total"] == 150
        assert len(body["jobs"]) == 50
        seen_ids.extend(j["job_id"] for j in body["jobs"])

    assert len(seen_ids) == 150
    assert len(set(seen_ids)) == 150

    # Filtered pagination total must match filtered count (75 c4 jobs)
    c4_page = client.get("/v1/jobs?method=c4&limit=20&offset=60", headers=headers)
    assert c4_page.status_code == 200
    assert c4_page.json()["total"] == 75
    assert len(c4_page.json()["jobs"]) == 15

    # Verify resolve_commit_sha() caches per resolved project_root (~0.001 ms/call, 1 subprocess!)
    clear_commit_sha_cache()
    orig_run = subprocess.run
    git_calls = {"count": 0}

    def _spy_run(*args: Any, **kwargs: Any) -> Any:
        git_calls["count"] += 1
        return orig_run(*args, **kwargs)

    monkeypatch.setattr("parser_repair.config.subprocess.run", _spy_run)
    first_sha = workbench_config.resolve_commit_sha()
    assert git_calls["count"] == 1

    cfg_copy = copy.copy(workbench_config)
    t0 = time.perf_counter()
    for _ in range(500):
        assert cfg_copy.resolve_commit_sha() == first_sha
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    per_call_ms = elapsed_ms / 500.0

    assert git_calls["count"] == 1
    assert per_call_ms < 0.5, f"Cached resolve_commit_sha too slow: {per_call_ms:.4f} ms/call"
