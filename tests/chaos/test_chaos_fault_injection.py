"""Pytest wrapper exercising all 8 Lecture 9 'Break the System' Chaos drills (incl. 2 OS hard-kills)."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.chaos_break_test import (
    _drill_1_eval_es_down,
    _drill_2_llm_down_b1_fallback,
    _drill_3_cas_tamper_refuse_run,
    _drill_4_oob_write_reconcile_restore_ack,
    _drill_5_readback_mismatch_reinstall,
    _drill_6_monotonic_outcome_alarm_rollback,
    _drill_7_os_hard_kill_sqlite_write_and_lock_recovery,
    _drill_8_os_hard_kill_cas_publish_orphan_cleanup,
)
from scripts.chaos_break_test import main as chaos_main


def test_chaos_1_eval_es_down_dependency_error(project_root: Path) -> None:
    res = _drill_1_eval_es_down(project_root)
    assert res.passed, f"Chaos #1 failed: error={res.error} assertions={res.assertions}"
    assert res.assertions["health_status_code"] == 503
    assert res.assertions["eval_es_ok"] is False
    assert res.assertions["job_state"] == "failed"
    assert res.assertions["job_reason_code"] == "dependency_error"
    assert res.assertions["sandbox_es_unchanged"] is True


def test_chaos_2_llm_down_b1_v1_fallback(project_root: Path) -> None:
    res = _drill_2_llm_down_b1_fallback(project_root)
    assert res.passed, f"Chaos #2 failed: error={res.error} assertions={res.assertions}"
    assert res.assertions["health_status_code"] == 503
    assert res.assertions["c4_reason_code"] == "dependency_error"
    assert res.assertions["b1_state"] == "awaiting_review"
    assert res.assertions["b1_gate_overall_pass"] is True


def test_chaos_3_cas_tamper_refuse_run(project_root: Path) -> None:
    res = _drill_3_cas_tamper_refuse_run(project_root)
    assert res.passed, f"Chaos #3 failed: error={res.error} assertions={res.assertions}"
    assert res.assertions["startup_check_ok"] is False
    assert res.assertions["startup_refuse_run"] is True
    assert res.assertions["export_error_reason"] == "refuse_run"
    assert res.assertions["post_jobs_status"] == 503


def test_chaos_4_oob_write_reconcile_restore_ack(project_root: Path) -> None:
    res = _drill_4_oob_write_reconcile_restore_ack(project_root)
    assert res.passed, f"Chaos #4 failed: error={res.error} assertions={res.assertions}"
    assert res.assertions["reconcile_reason_code"] == "unapproved_write"
    assert res.assertions["activate_blocked_reason"] == "refuse_run"
    assert res.assertions["post_restore_matches_p0"] is True
    assert res.assertions["refuse_run_after_ack"] is False


def test_chaos_5_readback_mismatch_t12b_reinstall(project_root: Path) -> None:
    res = _drill_5_readback_mismatch_reinstall(project_root)
    assert res.passed, f"Chaos #5 failed: error={res.error} assertions={res.assertions}"
    assert res.assertions["job_state"] == "activation_failed"
    assert res.assertions["job_reason_code"] is None
    assert res.assertions["live_matches_prior_p0"] is True


def test_chaos_6_double_outcome_alarm_monotonic_rollback(project_root: Path) -> None:
    res = _drill_6_monotonic_outcome_alarm_rollback(project_root)
    assert res.passed, f"Chaos #6 failed: error={res.error} assertions={res.assertions}"
    assert res.assertions["first_restore_target_is_p1"] is True
    assert res.assertions["second_restore_target_is_p0"] is True
    assert res.assertions["third_restore_exhausted_refuse_run"] is True
    assert res.assertions["zero_rows_deleted"] is True


def test_chaos_7_os_hard_kill_sqlite_write_and_lock_recovery(project_root: Path) -> None:
    res = _drill_7_os_hard_kill_sqlite_write_and_lock_recovery(project_root)
    assert res.passed, f"Chaos #7 failed: error={res.error} assertions={res.assertions}"
    assert res.assertions["lock_blocked_while_alive"] is True
    assert res.assertions["child_killed_nonzero"] is True
    assert res.assertions["lock_auto_released_after_kill"] is True
    assert res.assertions["sqlite_integrity_check"] == "ok"
    assert res.assertions["uncommitted_write_rolled_back"] is True
    assert res.assertions["fresh_worker_job_state"] == "awaiting_review"


def test_chaos_8_os_hard_kill_cas_publish_orphan_cleanup(project_root: Path) -> None:
    res = _drill_8_os_hard_kill_cas_publish_orphan_cleanup(project_root)
    assert res.passed, f"Chaos #8 failed: error={res.error} assertions={res.assertions}"
    assert res.assertions["child_killed_nonzero"] is True
    assert res.assertions["orphan_staging_present_after_kill"] is True
    assert res.assertions["canonical_absent_before_publish"] is True
    assert res.assertions["partial_get_blocked_reason"] == "refuse_run"
    assert res.assertions["verify_all_ok_with_orphan_tmp"] is True
    assert res.assertions["remaining_orphan_temps"] == 0
    assert res.assertions["published_digest_matches"] is True
    assert res.assertions["readback_sha256_exact"] is True
    assert res.assertions["canonical_object_readonly_0444"] is True
    assert res.assertions["verify_all_ok_after_publish"] is True


def test_chaos_cli_writes_valid_report(tmp_path: Path) -> None:
    out_file = tmp_path / "chaos_report.json"
    rc = chaos_main(["--output", str(out_file)])
    assert rc == 0
    report = json.loads(out_file.read_text(encoding="utf-8"))
    assert report["ok"] is True
    assert report["passed"] == 8
    assert report["total"] == 8
    assert len(report["scenarios"]) == 8
