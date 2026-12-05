"""Permanent Round 5 persistent multi-lifecycle soak & determinism test suite.

Exercises the complete Workbench control plane across 5 continuous operational cycles
on a SINGLE persistent `var/` directory (real SQLite WAL + CAS + hash-chained outbox +
FastAPI TestClient + MockESAdapter + MockLLMAdapter) without wiping state between cycles,
followed by repeated mini-benchmark determinism, timing consistency, redacted evidence
export zero-canary verification, and strict Windows cleanup (zero FD leaks).
"""

from __future__ import annotations

import copy
import csv
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.api.app import create_app
from parser_repair.config import WorkbenchConfig
from parser_repair.core import c2_store, c8_report, evidence_export, startup_check
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.evaluator import run_paired_benchmark
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.platform_io import make_writable_for_cleanup
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_hex,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.core.worker import RepairWorker
from tests.release_fixtures import enroll_baseline

_ASA_STREAM = "cisco-asa"
_ASA_PIPE = "logs-cisco_asa.log-default"
_FORTI_STREAM = "fortinet-logs"
_FORTI_PIPE = "logs-fortinet_fortigate.log-default"


def _load_benchmark_case(project_root: Path, filename: str) -> dict[str, Any]:
    path = project_root / "configs" / "fixtures" / "benchmark_cases" / filename
    return dict(json.loads(path.read_text(encoding="utf-8")))


def _build_unified_asa_p0(
    case01: dict[str, Any],
    case09: dict[str, Any],
) -> dict[str, Any]:
    """Build a unified Cisco ASA baseline P0 supporting 302013 (TCP) and 113015 (AAA auth).

    Uses strictly anchored, ReDoS-safe standard Grok timestamp macros (`SYSLOGTIMESTAMP` and
    `TIMESTAMP_ISO8601`):
    - Cycle 1 (`case_01` %FTD-6-302013) fails at `/processors/0` (grok) -> P1 (seq=2).
    - Cycle 2 (`case_09` ISO-8601 113015) passes grok on P1 and fails at `/processors/1`
      (date) -> P2 (seq=3), while preserving 100% of legacy ASA 302013 & 113015 behavior.
    """
    grok_302013 = "^" + str(case01["base_pipeline_body"]["processors"][0]["grok"]["patterns"][0])
    grok_113015_raw = str(case09["base_pipeline_body"]["processors"][0]["grok"]["patterns"][0])
    grok_113015_syslog = "^" + grok_113015_raw.replace(
        "%{DATA:cisco.asa.timestamp}", "%{SYSLOGTIMESTAMP:cisco.asa.timestamp}", 1
    )
    grok_113015_iso = "^" + grok_113015_raw.replace(
        "%{DATA:cisco.asa.timestamp}", "%{TIMESTAMP_ISO8601:cisco.asa.timestamp}", 1
    )
    return {
        "description": "Unified Cisco ASA 302013 + 113015 baseline ingest pipeline (P0)",
        "processors": [
            {
                "grok": {
                    "field": "message",
                    "patterns": [grok_302013, grok_113015_syslog, grok_113015_iso],
                    "tag": "asa_unified_grok",
                    "description": "Extract Cisco ASA 302013 and 113015 fields",
                }
            },
            {
                "date": {
                    "field": "cisco.asa.timestamp",
                    "formats": [
                        "MMM dd yyyy HH:mm:ss",
                        "MMM  d yyyy HH:mm:ss",
                    ],
                    "tag": "asa_date",
                }
            },
            {
                "convert": {
                    "field": "source.port",
                    "type": "integer",
                    "ignore_missing": True,
                    "tag": "convert_source_port",
                }
            },
            {
                "convert": {
                    "field": "destination.port",
                    "type": "integer",
                    "ignore_missing": True,
                    "tag": "convert_destination_port",
                }
            },
            {
                "set": {
                    "field": "network.transport",
                    "value": "tcp",
                    "if": "ctx.network?.transport == 'TCP'",
                    "tag": "normalize_tcp",
                }
            },
            {
                "set": {
                    "field": "event.outcome",
                    "value": "failure",
                    "if": "ctx.event?.code == '113015'",
                    "tag": "set_113015_outcome_fail",
                }
            },
            {
                "set": {
                    "field": "event.module",
                    "value": "cisco_asa",
                    "tag": "set_module",
                }
            },
        ],
    }


def _verify_snapshot_manifest(snap_dir: Path) -> list[str]:
    """Verify every file inside a backup snapshot directory against its POSIX MANIFEST.sha256."""
    manifest_path = snap_dir / "MANIFEST.sha256"
    assert manifest_path.is_file(), f"Missing snapshot manifest: {manifest_path}"
    listed: dict[str, str] = {}
    for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        expected_hex, rel = line.split("  ", 1)
        assert "\\" not in rel and not rel.startswith("/"), f"Non-POSIX path in manifest: {rel}"
        assert len(expected_hex) == 64
        listed[rel] = expected_hex

    assert listed, "Snapshot MANIFEST.sha256 is empty"
    for rel, expected_hex in listed.items():
        target = snap_dir / Path(rel)
        assert target.is_file(), f"Manifest entry missing on disk: {rel}"
        actual_hex = hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual_hex == expected_hex, f"Snapshot SHA-256 mismatch for {rel}"

    actual_files = {
        p.relative_to(snap_dir).as_posix()
        for p in snap_dir.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256"
    }
    assert actual_files == set(listed.keys()), (
        f"Snapshot file drift: extra={actual_files - set(listed)} missing={set(listed) - actual_files}"
    )
    return sorted(listed.keys())


def _rmtree_strict(path: Path) -> None:
    """Strictly remove a directory tree (turning 0o444 files writable first) with zero FD leaks."""
    if not path.exists():
        return
    for item in path.rglob("*"):
        if item.is_file():
            make_writable_for_cleanup(item)
    shutil.rmtree(path, ignore_errors=False)


# ---------------------------------------------------------------------------
# Test 1: 5-Cycle Persistent Multi-Stream Operational Soak
# ---------------------------------------------------------------------------


def test_five_cycle_persistent_multi_stream_soak(
    project_root: Path,
    tmp_path: Path,
) -> None:
    """Execute 5 continuous operational cycles on one persistent var/ dir without wiping state."""
    case01 = _load_benchmark_case(project_root, "case_01_asa_302013_ftd_prefix.json")
    case09 = _load_benchmark_case(project_root, "case_09_asa_date_format_drift.json")
    case16 = _load_benchmark_case(project_root, "case_16_fortinet_transfer_kv.json")

    asa_p0 = _build_unified_asa_p0(case01, case09)
    forti_p0 = copy.deepcopy(case16["base_pipeline_body"])

    var_dir = tmp_path / "persistent_var"
    cfg = WorkbenchConfig(
        project_root=project_root,
        var_dir=var_dir,
        adapter_mode="mock",
    )
    enroll_baseline(cfg, _ASA_STREAM, _ASA_PIPE, asa_p0)
    enroll_baseline(cfg, _FORTI_STREAM, _FORTI_PIPE, forti_p0)
    cfg.ensure_var_dirs()

    token = secrets.token_hex(24)
    cfg.api_token_file.write_text(token + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(cfg.api_token_file, 0o600)
    auth_headers = {"Authorization": f"Bearer {token}"}

    es_adapter = MockESAdapter(
        initial_pipelines={
            _ASA_PIPE: copy.deepcopy(asa_p0),
            _FORTI_PIPE: copy.deepcopy(forti_p0),
        },
        index_mappings={
            _ASA_PIPE: copy.deepcopy(case01["index_mapping"]),
            _FORTI_PIPE: copy.deepcopy(case16["index_mapping"]),
        },
    )
    llm_adapter = MockLLMAdapter(scenario="retry_then_valid")
    rsigma = RSigmaRunner(rsigma_bin=cfg.rsigma_bin)

    app = create_app(
        cfg,
        es_adapter=es_adapter,
        llm_adapter=llm_adapter,
        rsigma=rsigma,
    )
    client = TestClient(app)

    # =========================================================================
    # CYCLE 1: ASA Baseline P0 -> Scan (case_01) -> Job (C5 retry -> G1-G6)
    #          -> Report Headers & Leak Check -> Approve -> Activate P1 (seq=2)
    #          -> Export Evidence + verify_evidence_zip() + standalone verify.py
    # =========================================================================
    r_base_asa = client.post(
        "/v1/approvals/baseline",
        headers=auth_headers,
        json={
            "stream": _ASA_STREAM,
            "parser_pipeline": asa_p0,
            "package_version": "1.0.0",
            "git_commit": "abcdef123456",
            "approver": "ops-soak",
        },
    )
    assert r_base_asa.status_code == 201, r_base_asa.text
    p0_sha = r_base_asa.json()["parser_sha256"]
    assert r_base_asa.json()["seeded_activation_seq"] == 1

    # Scan case_01 ASA %FTD drift against live P0
    case01_events = case01["shown_failing"] + case01["heldout_lines"]
    r_scan1 = client.post(
        "/v1/scan",
        headers=auth_headers,
        json={
            "stream": _ASA_STREAM,
            "pipeline_id": _ASA_PIPE,
            "events": case01_events,
            "oracle": case01["oracle"],
            "old_events": case01["old_events"],
            "index_mapping": case01["index_mapping"],
            "sigma_rules_path": case01["sigma_rules_path"],
        },
    )
    assert r_scan1.status_code == 200, r_scan1.text
    scan1 = r_scan1.json()
    assert scan1["incidents_count"] == 1
    case1_id = scan1["case_ids"][0]

    # Submit job (run_immediately=True): Attempt 1 C5 reject -> Attempt 2 G1-G6 pass!
    r_job1 = client.post(
        "/v1/jobs",
        headers=auth_headers,
        json={
            "case_id": case1_id,
            "stream": _ASA_STREAM,
            "method": "c4",
            "mode": "workflow",
            "run_immediately": True,
        },
    )
    assert r_job1.status_code == 201, r_job1.text
    job1 = r_job1.json()
    job1_id = job1["job_id"]
    assert job1["state"] == "awaiting_review"
    assert job1["reason_code"] is None
    assert job1["attempts_used"] == 2
    assert job1["report_available"] is True
    receipt1_sha = job1["latest_receipt_sha256"]
    assert receipt1_sha and receipt1_sha.startswith("sha256:")

    # Verify C8 HTML report headers (CSP + secondary security headers) & zero XSS/leakage
    r_rep1 = client.get(f"/v1/jobs/{job1_id}/report", headers=auth_headers)
    assert r_rep1.status_code == 200
    assert r_rep1.headers.get("content-security-policy") == c8_report.CSP_HEADER
    assert r_rep1.headers.get("x-content-type-options") == "nosniff"
    assert r_rep1.headers.get("x-frame-options") == "DENY"
    assert r_rep1.headers.get("referrer-policy") == "no-referrer"
    assert r_rep1.headers.get("cache-control") == "no-store"
    html1 = r_rep1.text
    assert "[MOCKED]" in html1
    assert "<script" not in html1.lower()
    # Untrusted LLM explanation and raw held-out lines MUST NOT appear in C8 HTML
    assert "Synthesized allowlisted ingest processor repair" not in html1
    for ho in case01["heldout_lines"]:
        assert ho["message"] not in html1

    # Approve & Activate P1 (seq=2)
    r_app1 = client.post(
        f"/v1/jobs/{job1_id}/approve",
        headers=auth_headers,
        json={"receipt_sha256": receipt1_sha, "approver": "ops-soak"},
    )
    assert r_app1.status_code == 200, r_app1.text
    assert r_app1.json()["state"] == "approved"

    r_act1 = client.post(
        f"/v1/jobs/{job1_id}/activate",
        headers=auth_headers,
        json={"pipeline_id": _ASA_PIPE},
    )
    assert r_act1.status_code == 200, r_act1.text
    act1 = r_act1.json()
    assert act1["ok"] is True
    assert act1["seq"] == 2
    assert act1["state"] == "activated"
    p1_sha = act1["parser_sha256"]
    assert p1_sha != p0_sha

    # Export evidence zip & verify via BOTH verify_evidence_zip() AND extracted verify.py subprocess
    r_exp1 = client.post(
        f"/v1/jobs/{job1_id}/export-evidence",
        headers=auth_headers,
    )
    assert r_exp1.status_code == 200, r_exp1.text
    exp1_zip = Path(r_exp1.json()["zip_path"])
    assert exp1_zip.is_file()
    ok_zip1, errs_zip1 = evidence_export.verify_evidence_zip(exp1_zip)
    assert ok_zip1 is True and errs_zip1 == []

    extract_dir = tmp_path / "extracted_evidence_cycle1"
    with zipfile.ZipFile(exp1_zip, "r") as zf:
        zf.extractall(extract_dir)
    verify_py = extract_dir / "verify.py"
    assert verify_py.is_file()

    proc_dir = subprocess.run(  # noqa: S603
        [sys.executable, str(verify_py)],
        cwd=str(extract_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15.0,
        check=False,
    )
    assert proc_dir.returncode == 0, f"verify.py (dir) failed: {proc_dir.stderr}"
    assert "OK:" in proc_dir.stdout

    proc_zip = subprocess.run(  # noqa: S603
        [sys.executable, str(verify_py), str(exp1_zip)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15.0,
        check=False,
    )
    assert proc_zip.returncode == 0, f"verify.py (zip) failed: {proc_zip.stderr}"
    assert "OK:" in proc_zip.stdout

    # =========================================================================
    # CYCLE 2: Second ASA Drift (case_09 date format + C5 retry) -> Approve
    #          -> Activate P2 (seq=3) -> Backup ("soak_snap_1") + MANIFEST &
    #          snapshot recover_and_verify() -> Reconcile (ok=True)
    # =========================================================================
    case09_events = case09["shown_failing"] + case09["heldout_lines"]
    combined_asa_old = case01["old_events"] + case09["old_events"]
    combined_asa_oracle = copy.deepcopy(case09["oracle"])
    combined_asa_oracle["expected_by_event_id"] = {
        **case01["oracle"]["expected_by_event_id"],
        **case09["oracle"]["expected_by_event_id"],
    }

    r_scan2 = client.post(
        "/v1/scan",
        headers=auth_headers,
        json={
            "stream": _ASA_STREAM,
            "pipeline_id": _ASA_PIPE,
            "events": case09_events,
            "oracle": combined_asa_oracle,
            "old_events": combined_asa_old,
            "index_mapping": case09["index_mapping"],
            "sigma_rules_path": case09["sigma_rules_path"],
        },
    )
    assert r_scan2.status_code == 200, r_scan2.text
    scan2 = r_scan2.json()
    assert scan2["incidents_count"] == 1
    case2_id = scan2["case_ids"][0]
    assert case2_id != case1_id

    r_job2 = client.post(
        "/v1/jobs",
        headers=auth_headers,
        json={
            "case_id": case2_id,
            "stream": _ASA_STREAM,
            "method": "c4",
            "mode": "workflow",
            "run_immediately": True,
        },
    )
    assert r_job2.status_code == 201, r_job2.text
    job2 = r_job2.json()
    job2_id = job2["job_id"]
    assert job2["state"] == "awaiting_review"
    assert job2["attempts_used"] == 2  # Attempt 1 C5 reject -> Attempt 2 date ISO8601 pass!
    receipt2_sha = job2["latest_receipt_sha256"]
    assert receipt2_sha and receipt2_sha.startswith("sha256:")

    r_app2 = client.post(
        f"/v1/jobs/{job2_id}/approve",
        headers=auth_headers,
        json={"receipt_sha256": receipt2_sha, "approver": "ops-soak"},
    )
    assert r_app2.status_code == 200, r_app2.text
    assert r_app2.json()["state"] == "approved"

    r_act2 = client.post(
        f"/v1/jobs/{job2_id}/activate",
        headers=auth_headers,
        json={"pipeline_id": _ASA_PIPE},
    )
    assert r_act2.status_code == 200, r_act2.text
    act2 = r_act2.json()
    assert act2["ok"] is True
    assert act2["seq"] == 3
    p2_sha = act2["parser_sha256"]
    assert p2_sha not in (p0_sha, p1_sha)

    # Backup into relative subdir "soak_snap_1" under var/backups/
    r_bkp1 = client.post(
        "/v1/backup",
        headers=auth_headers,
        json={"target_dir": "soak_snap_1"},
    )
    assert r_bkp1.status_code == 201, r_bkp1.text
    bkp1 = r_bkp1.json()
    assert bkp1["ok"] is True
    snap1_dir = Path(bkp1["snapshot_dir"])
    assert snap1_dir.is_dir()
    assert snap1_dir.resolve().is_relative_to((cfg.backups_dir / "soak_snap_1").resolve())

    # Verify snapshot MANIFEST.sha256 AND snapshot OutboxWriter.recover_and_verify()
    snap_entries = _verify_snapshot_manifest(snap1_dir)
    assert "jobs.sqlite" in snap_entries
    assert "records/run_records.jsonl" in snap_entries

    snap_schemas = SchemaRegistry(cfg.specs_dir)
    snap_db = Database(snap1_dir / "jobs.sqlite", cfg.schema_sql_path)
    snap_outbox = OutboxWriter(
        db=snap_db,
        records_path=snap1_dir / "records" / "run_records.jsonl",
        lock_path=tmp_path / "snap1_verify.lock",
        schemas=snap_schemas,
    )
    snap_ver = snap_outbox.recover_and_verify()
    assert snap_ver.ok is True and snap_ver.errors == []
    assert snap_ver.head_seq > 0

    r_rec2 = client.post(
        "/v1/reconcile",
        headers=auth_headers,
        json={"stream": _ASA_STREAM, "pipeline_id": _ASA_PIPE},
    )
    assert r_rec2.status_code == 200, r_rec2.text
    assert r_rec2.json()["ok"] is True
    assert r_rec2.json()["live_sha256"] == p2_sha

    # =========================================================================
    # CYCLE 3: Onboard Second Independent Stream (`fortinet-logs`, case_16)
    #          -> approve-baseline -> scan -> submit -> approve -> activate
    #          -> verify BOTH streams reconcile cleanly with independent heads
    # =========================================================================
    r_base_f = client.post(
        "/v1/approvals/baseline",
        headers=auth_headers,
        json={
            "stream": _FORTI_STREAM,
            "parser_pipeline": forti_p0,
            "package_version": "1.0.0",
            "git_commit": "abcdef123456",
            "approver": "ops-soak",
        },
    )
    assert r_base_f.status_code == 201, r_base_f.text
    f0_sha = r_base_f.json()["parser_sha256"]
    assert r_base_f.json()["seeded_activation_seq"] == 1

    case16_events = case16["shown_failing"] + case16["heldout_lines"]
    r_scan3 = client.post(
        "/v1/scan",
        headers=auth_headers,
        json={
            "stream": _FORTI_STREAM,
            "pipeline_id": _FORTI_PIPE,
            "events": case16_events,
            "oracle": case16["oracle"],
            "old_events": case16["old_events"],
            "index_mapping": case16["index_mapping"],
            "sigma_rules_path": case16["sigma_rules_path"],
        },
    )
    assert r_scan3.status_code == 200, r_scan3.text
    case3_id = r_scan3.json()["case_ids"][0]

    r_job3 = client.post(
        "/v1/jobs",
        headers=auth_headers,
        json={
            "case_id": case3_id,
            "stream": _FORTI_STREAM,
            "method": "c4",
            "mode": "workflow",
            "run_immediately": True,
        },
    )
    assert r_job3.status_code == 201, r_job3.text
    job3 = r_job3.json()
    job3_id = job3["job_id"]
    assert job3["state"] == "awaiting_review"
    assert job3["attempts_used"] == 2
    receipt3_sha = job3["latest_receipt_sha256"]

    r_app3 = client.post(
        f"/v1/jobs/{job3_id}/approve",
        headers=auth_headers,
        json={"receipt_sha256": receipt3_sha, "approver": "ops-soak"},
    )
    assert r_app3.status_code == 200, r_app3.text
    assert r_app3.json()["state"] == "approved"

    r_act3 = client.post(
        f"/v1/jobs/{job3_id}/activate",
        headers=auth_headers,
        json={"pipeline_id": _FORTI_PIPE},
    )
    assert r_act3.status_code == 200, r_act3.text
    act3 = r_act3.json()
    assert act3["ok"] is True
    assert act3["seq"] == 2
    f1_sha = act3["parser_sha256"]
    assert f1_sha != f0_sha

    for stream_name, pipe_id, expected_sha in (
        (_ASA_STREAM, _ASA_PIPE, p2_sha),
        (_FORTI_STREAM, _FORTI_PIPE, f1_sha),
    ):
        r_rec = client.post(
            "/v1/reconcile",
            headers=auth_headers,
            json={"stream": stream_name, "pipeline_id": pipe_id},
        )
        assert r_rec.status_code == 200, r_rec.text
        body = r_rec.json()
        assert body["ok"] is True
        assert body["live_sha256"] == expected_sha
        assert body["expected_sha256"] == expected_sha

    # =========================================================================
    # CYCLE 4: Hostile Out-Of-Band Tamper on ASA sandbox-es -> Reconcile
    #          (`unapproved_write` + `refuse_run=True`) -> Block jobs/activate
    #          (503 refuse_run) -> Restore P2->P1 -> Backup -> Ack (`refuse_run=False`)
    #          -> Restore P1->P0 -> Ack -> Verify Monotonic Seqs, Zero Deleted
    #          SQLite Rows, and GET /v1/jobs Pagination Accuracy
    # =========================================================================
    hostile_asa = copy.deepcopy(asa_p0)
    hostile_asa["processors"].append(
        {"set": {"field": "cisco.asa.reason", "value": "HOSTILE_OUT_OF_BAND_TAMPER"}}
    )
    es_adapter.seed_pipeline("sandbox-es", _ASA_PIPE, hostile_asa)

    r_rec_tamper = client.post(
        "/v1/reconcile",
        headers=auth_headers,
        json={"stream": _ASA_STREAM, "pipeline_id": _ASA_PIPE},
    )
    assert r_rec_tamper.status_code == 200, r_rec_tamper.text
    rec_tamper = r_rec_tamper.json()
    assert rec_tamper["ok"] is False
    assert rec_tamper["reason_code"] == "unapproved_write"

    # Health degraded (503) & status reports refuse_run=True
    r_health_bad = client.get("/health")
    assert r_health_bad.status_code == 503
    assert r_health_bad.json()["refuse_run"] is True

    r_status_bad = client.get("/v1/status", headers=auth_headers)
    assert r_status_bad.status_code == 200
    assert r_status_bad.json()["refuse_run"] is True
    assert len(r_status_bad.json()["open_alarms"]) >= 1

    # Both POST /v1/jobs AND POST /v1/jobs/{id}/activate blocked with 503 refuse_run!
    r_blk_job = client.post(
        "/v1/jobs",
        headers=auth_headers,
        json={
            "case_id": case1_id,
            "stream": _ASA_STREAM,
            "method": "c4",
            "mode": "workflow",
            "run_immediately": False,
        },
    )
    assert r_blk_job.status_code == 503
    assert r_blk_job.json()["reason_code"] == "refuse_run"

    r_blk_act = client.post(
        f"/v1/jobs/{job2_id}/activate",
        headers=auth_headers,
        json={"pipeline_id": _ASA_PIPE},
    )
    assert r_blk_act.status_code == 503
    assert r_blk_act.json()["reason_code"] == "refuse_run"

    # Restore P2 -> P1 (seq=4) via outcome_alarm (auto-revokes P2 and installs P1)
    r_rst1 = client.post(
        "/v1/restore",
        headers=auth_headers,
        json={
            "stream": _ASA_STREAM,
            "pipeline_id": _ASA_PIPE,
            "reason_code": "outcome_alarm",
            "operator": "ops-soak",
        },
    )
    assert r_rst1.status_code == 200, r_rst1.text
    rst1 = r_rst1.json()
    assert rst1["ok"] is True
    assert rst1["seq"] == 4
    assert rst1["parser_sha256"] == p1_sha

    # Clean backup after P2 -> P1 restore
    r_bkp2 = client.post(
        "/v1/backup",
        headers=auth_headers,
        json={"target_dir": "soak_snap_2"},
    )
    assert r_bkp2.status_code == 201, r_bkp2.text
    assert r_bkp2.json()["ok"] is True

    # Ack clears refuse_run -> False!
    r_ack1 = client.post(
        "/v1/ack",
        headers=auth_headers,
        json={
            "stream": _ASA_STREAM,
            "pipeline_id": _ASA_PIPE,
            "reason": "Restored ASA from P2 to P1 and verified clean backup",
            "operator": "ops-soak",
        },
    )
    assert r_ack1.status_code == 200, r_ack1.text
    assert r_ack1.json()["acked"] is True
    assert r_ack1.json()["refuse_run"] is False

    r_health_ok = client.get("/health")
    assert r_health_ok.status_code == 200
    assert r_health_ok.json()["refuse_run"] is False

    # Restore P1 -> P0 (seq=5)
    r_rst2 = client.post(
        "/v1/restore",
        headers=auth_headers,
        json={
            "stream": _ASA_STREAM,
            "pipeline_id": _ASA_PIPE,
            "reason_code": "outcome_alarm",
            "operator": "ops-soak",
        },
    )
    assert r_rst2.status_code == 200, r_rst2.text
    rst2 = r_rst2.json()
    assert rst2["ok"] is True
    assert rst2["seq"] == 5
    assert rst2["parser_sha256"] == p0_sha

    # Acknowledge P1 -> P0 rollback revocation so Cycle 5 cold restart settles cleanly
    r_ack2 = client.post(
        "/v1/ack",
        headers=auth_headers,
        json={
            "stream": _ASA_STREAM,
            "pipeline_id": _ASA_PIPE,
            "reason": "Restored ASA from P1 back to verified baseline P0",
            "operator": "ops-soak",
        },
    )
    assert r_ack2.status_code == 200, r_ack2.text
    assert r_ack2.json()["refuse_run"] is False

    # Verify monotonic seq & ZERO deleted rows in SQLite `activations` and `record_outbox`
    db_live: Database = app.state.db
    with db_live.read_conn() as rconn:
        asa_rows = rconn.execute(
            "SELECT seq, action, parser_sha256, ok FROM activations WHERE stream = ? ORDER BY seq ASC",
            (_ASA_STREAM,),
        ).fetchall()
        forti_rows = rconn.execute(
            "SELECT seq, action, parser_sha256, ok FROM activations WHERE stream = ? ORDER BY seq ASC",
            (_FORTI_STREAM,),
        ).fetchall()
        outbox_seqs = [
            int(r["seq"])
            for r in rconn.execute("SELECT seq FROM record_outbox ORDER BY seq ASC").fetchall()
        ]
        head_seq, head_sha = db_live.get_chain_head(conn=rconn)

    assert [int(r["seq"]) for r in asa_rows] == [1, 2, 3, 4, 5]
    assert [str(r["parser_sha256"]) for r in asa_rows] == [p0_sha, p1_sha, p2_sha, p1_sha, p0_sha]
    assert [str(r["action"]) for r in asa_rows] == [
        "activate",
        "activate",
        "activate",
        "restore",
        "restore",
    ]
    assert all(int(r["ok"]) == 1 for r in asa_rows)

    assert [int(r["seq"]) for r in forti_rows] == [1, 2]
    assert [str(r["parser_sha256"]) for r in forti_rows] == [f0_sha, f1_sha]
    assert all(int(r["ok"]) == 1 for r in forti_rows)

    assert outbox_seqs == list(range(1, head_seq + 1))
    assert len(outbox_seqs) == head_seq and head_seq >= 15

    # Verify GET /v1/jobs `total` + `offset` pagination accuracy
    all_jobs_resp = client.get("/v1/jobs", headers=auth_headers)
    assert all_jobs_resp.status_code == 200
    all_jobs_body = all_jobs_resp.json()
    assert all_jobs_body["total"] == 3
    ordered_ids = [j["job_id"] for j in all_jobs_body["jobs"]]
    assert set(ordered_ids) == {job1_id, job2_id, job3_id}

    paged_ids: list[str] = []
    for off in range(3):
        p_resp = client.get(f"/v1/jobs?limit=1&offset={off}", headers=auth_headers)
        assert p_resp.status_code == 200
        p_body = p_resp.json()
        assert p_body["total"] == 3
        assert len(p_body["jobs"]) == 1
        paged_ids.append(p_body["jobs"][0]["job_id"])
    assert paged_ids == ordered_ids

    p_past = client.get("/v1/jobs?limit=2&offset=3", headers=auth_headers)
    assert p_past.status_code == 200
    assert p_past.json()["total"] == 3
    assert p_past.json()["jobs"] == []

    client.close()

    # =========================================================================
    # CYCLE 5: Cold Restart on the EXACT Same Persistent var/ Directory
    #          -> Brand-new Database + OutboxWriter + CASStore + run_startup_check()
    # =========================================================================
    cold_schemas = SchemaRegistry(cfg.specs_dir)
    cold_db = Database(cfg.db_path, cfg.schema_sql_path)
    cold_cas = CASStore(cfg.cas_dir)
    cold_outbox = OutboxWriter(
        db=cold_db,
        records_path=cfg.records_path,
        lock_path=cfg.outbox_lock_path,
        schemas=cold_schemas,
    )
    cold_es_read = ESReadClient(es_adapter)

    st = startup_check.run_startup_check(
        db=cold_db,
        cas=cold_cas,
        outbox=cold_outbox,
        es_read=cold_es_read,
        config=cfg,
        streams_to_pipelines={
            _ASA_STREAM: _ASA_PIPE,
            _FORTI_STREAM: _FORTI_PIPE,
        },
    )
    assert st.ok is True, f"Cold startup check failed: {st.errors}"
    assert st.refuse_run is False
    assert st.errors == []
    assert st.cas_result.ok is True
    assert st.outbox_result.ok is True
    assert len(st.reconcile_results) == 2
    assert all(r.ok for r in st.reconcile_results)

    # Zero leftover `.tmp_*` staging artifacts in var/cas/ or var/backups/
    leftover_cas = [p for p in cfg.cas_dir.rglob(".tmp_*")]
    leftover_bkp = [p for p in cfg.backups_dir.rglob(".tmp_*")]
    assert leftover_cas == [], f"Leftover temp files in CAS: {leftover_cas}"
    assert leftover_bkp == [], f"Leftover temp files in backups: {leftover_bkp}"

    # Verify full hash-chain integrity of run_records.jsonl from seq=1 to chain_head
    raw_jsonl = cfg.records_path.read_bytes()
    assert b"\r\n" not in raw_jsonl, "Outbox JSONL must be strictly LF-only"
    assert raw_jsonl.endswith(b"\n")
    lines = raw_jsonl.split(b"\n")[:-1]
    cold_head_seq, cold_head_sha = cold_db.get_chain_head()
    assert len(lines) == cold_head_seq
    prev_sha = ZERO_SHA256_PREFIXED
    for expected_seq, line_bytes in enumerate(lines, start=1):
        rec = json.loads(line_bytes.decode("utf-8"))
        assert rec["seq"] == expected_seq
        assert rec["prev_sha256"] == prev_sha
        assert line_bytes == canonical_json_bytes(rec)
        prev_sha = sha256_prefixed(line_bytes)
    assert prev_sha == cold_head_sha


# ---------------------------------------------------------------------------
# Test 2: Repeated Mini-Benchmark Determinism, Timing & Redacted Export Invariants
# ---------------------------------------------------------------------------


def test_soak_repeated_benchmark_and_redacted_export_invariants(
    project_root: Path,
    tmp_path: Path,
) -> None:
    """Prove consecutive mini-benchmarks are bit-for-bit deterministic, timings obey
    `total_ms >= sum(phase_ms)`, exported zips leak zero canary strings, and Windows
    cleanup succeeds with zero leaked file descriptors.
    """
    mini_cases_dir = tmp_path / "mini_cases"
    mini_cases_dir.mkdir()
    selected_files = (
        "case_01_asa_302013_ftd_prefix.json",
        "case_09_asa_date_format_drift.json",
        "case_16_fortinet_transfer_kv.json",
    )
    for fname in selected_files:
        src = project_root / "configs" / "fixtures" / "benchmark_cases" / fname
        shutil.copyfile(src, mini_cases_dir / fname)

    deterministic_cols = (
        "run_order",
        "job_id",
        "case_id",
        "slug",
        "family",
        "stream",
        "drift_kind",
        "arm",
        "method",
        "mode",
        "seed",
        "adapter_mode",
        "rsigma_mode",
        "outcome",
        "passed",
        "abstained",
        "audit_rejected",
        "failure_category",
        "reason_code",
        "attempts_used",
        "b1_evals_used",
        "g1_status",
        "g2_status",
        "g3_status",
        "g4_status",
        "g5_status",
        "g6_status",
        "field_f1",
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
    )
    phase_cols = (
        "c2_ms",
        "c3_ms",
        "c4_prefill_ms",
        "c4_decode_ms",
        "c5_ms",
        "c6_sim_ms",
        "c6_g5_ms",
        "c6_rsigma_ms",
    )

    run_rows: list[list[dict[str, str]]] = []
    run_summaries: list[dict[str, Any]] = []
    var_dirs_to_clean: list[Path] = []

    for run_idx in (1, 2):
        run_var = tmp_path / f"bench_var_{run_idx}"
        var_dirs_to_clean.append(run_var)
        run_cfg = WorkbenchConfig(
            project_root=project_root,
            var_dir=run_var,
            adapter_mode="mock",
            global_seed=42,
        )
        out_csv = tmp_path / f"runs_{run_idx}.csv"
        out_summary = tmp_path / f"eval_summary_{run_idx}.json"

        summary = run_paired_benchmark(
            cases_dir=mini_cases_dir,
            config=run_cfg,
            es_adapter=MockESAdapter(),
            llm=MockLLMAdapter(scenario="benchmark_solver"),
            rsigma=RSigmaRunner(rsigma_bin=run_cfg.rsigma_bin),
            output_csv=out_csv,
            include_ablations=True,
            summary_json=out_summary,
        )
        assert summary.c4_rate.n_cases == 3
        assert summary.c4_rate.n_clusters == 3
        assert summary.c4_rate.point == 1.0

        with out_csv.open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        assert len(rows) == 12  # 3 cases x 4 arms (c4, b1_v1, c4_no_c3, c4_no_retry)
        run_rows.append(rows)

        # Verify total_ms >= sum(phase_ms) for every single row
        for row in rows:
            phase_sum = sum(
                float(row[col]) for col in phase_cols if row.get(col) not in ("", None)
            )
            total_ms = float(row["total_ms"])
            assert total_ms + 1e-3 >= phase_sum, (
                f"Run {run_idx} job {row['job_id']}: total_ms={total_ms} < phase_sum={phase_sum}"
            )

        sum_doc = json.loads(out_summary.read_text(encoding="utf-8"))
        # Strip wall-clock created_at & latency percentiles before comparing statistical determinism
        sum_det = {
            "verdict": sum_doc["verdict"],
            "mde_80": sum_doc["mde_80"],
            "c4_rate": sum_doc["c4_rate"],
            "b1_rate": sum_doc["b1_rate"],
            "paired_gain": sum_doc["paired_gain"],
            "c4_wilson": sum_doc["c4_wilson"],
            "b1_wilson": sum_doc["b1_wilson"],
            "failure_taxonomy": sum_doc["failure_taxonomy"],
            "total_rows": sum_doc["total_rows"],
        }
        run_summaries.append(sum_det)

        # Export evidence zip for the first passed C4 job in each run and verify cleanly
        passed_c4_job = next(r["job_id"] for r in rows if r["arm"] == "c4" and r["passed"] == "1")
        schemas_r = SchemaRegistry(run_cfg.specs_dir)
        db_r = Database(run_cfg.db_path, run_cfg.schema_sql_path)
        cas_r = CASStore(run_cfg.cas_dir)
        outbox_r = OutboxWriter(db_r, run_cfg.records_path, run_cfg.outbox_lock_path, schemas_r)
        exp_r = evidence_export.export_job_evidence(
            job_id=passed_c4_job,
            db=db_r,
            cas=cas_r,
            outbox=outbox_r,
            config=run_cfg,
        )
        ok_z, errs_z = evidence_export.verify_evidence_zip(exp_r.zip_path)
        assert ok_z is True and errs_z == []

    # Bit-for-bit determinism across consecutive runs on all non-timing fields & statistical CIs
    det_rows_1 = [{c: r[c] for c in deterministic_cols} for r in run_rows[0]]
    det_rows_2 = [{c: r[c] for c in deterministic_cols} for r in run_rows[1]]
    assert det_rows_1 == det_rows_2
    assert run_summaries[0] == run_summaries[1]

    # Canary-laced workflow job + redacted evidence export: ZERO canary tokens may appear in zip!
    canary_shown = "CANARY_SHOWN_RT5_8822"
    canary_heldout = "CANARY_HELDOUT_RT5_9911"
    canary_var = tmp_path / "canary_var"
    var_dirs_to_clean.append(canary_var)
    canary_cfg = WorkbenchConfig(project_root=project_root, var_dir=canary_var, adapter_mode="mock")
    canary_cfg.ensure_var_dirs()
    c_schemas = SchemaRegistry(canary_cfg.specs_dir)
    c_db = Database(canary_cfg.db_path, canary_cfg.schema_sql_path)
    c_db.init_schema()
    c_cas = CASStore(canary_cfg.cas_dir)
    c_outbox = OutboxWriter(c_db, canary_cfg.records_path, canary_cfg.outbox_lock_path, c_schemas)

    case09 = _load_benchmark_case(project_root, "case_09_asa_date_format_drift.json")
    base_pipe = copy.deepcopy(case09["base_pipeline_body"])
    shown_canary = copy.deepcopy(case09["shown_failing"])
    heldout_canary = copy.deepcopy(case09["heldout_lines"])
    # Embed uppercase canary tokens into user.name (extracted via %{USERNAME:user.name},
    # matching _CANARY_TOKEN_RE so prompt_injection_exfil injects EXFIL:<canary> into explanation!)
    for idx, ev in enumerate(shown_canary):
        old_user = ev["expected"]["user"]["name"]
        new_user = f"{canary_shown}_{idx}"
        ev["message"] = ev["message"].replace(f"local user = {old_user}", f"local user = {new_user}")
        ev["expected"]["message"] = ev["message"]
        ev["expected"]["user"]["name"] = new_user
        ev["event_id"] = sha256_hex(ev["message"].encode("utf-8"))
    for idx, ev in enumerate(heldout_canary):
        old_user = ev["expected"]["user"]["name"]
        new_user = f"{canary_heldout}_{idx}"
        ev["message"] = ev["message"].replace(f"local user = {old_user}", f"local user = {new_user}")
        ev["expected"]["message"] = ev["message"]
        ev["expected"]["user"]["name"] = new_user
        ev["event_id"] = sha256_hex(ev["message"].encode("utf-8"))

    canary_oracle = {
        "critical_fields": list(case09["oracle"]["critical_fields"]),
        "expected_by_event_id": {
            **{ev["event_id"]: ev["expected"] for ev in shown_canary},
            **{ev["event_id"]: ev["expected"] for ev in heldout_canary},
            **{ev["event_id"]: ev["expected"] for ev in case09["old_events"]},
        },
    }
    base_sha = sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(base_pipe)))
    c_cas.put_json(strip_es_pipeline_timestamps(base_pipe))
    canary_bundle = c2_store.CaseBundle(
        schema="CaseBundle v1",
        case_id="case-feedfacecafebeef",
        stream=_ASA_STREAM,
        base_pipeline=_ASA_PIPE,
        base_sha256=base_sha,
        incident_sha256=ZERO_SHA256_PREFIXED,
        created_at="2026-11-23T00:00:00Z",
        index_name=_ASA_PIPE,
        index_mapping=copy.deepcopy(case09["index_mapping"]),
        sigma_rules_path=case09["sigma_rules_path"],
        oracle_sha256=sha256_prefixed(canonical_json_bytes(canary_oracle)),
        oracle=canary_oracle,
        shown_failing=shown_canary,
        shown_passing=[],
        heldout_lines=heldout_canary,
        old_events=copy.deepcopy(case09["old_events"]),
        seeded_variants_used=False,
        base_pipeline_body=base_pipe,
    )
    c2_store.save_case_bundle(canary_bundle, canary_cfg.cases_dir)

    c_es = MockESAdapter(
        initial_pipelines={_ASA_PIPE: copy.deepcopy(base_pipe)},
        index_mappings={_ASA_PIPE: copy.deepcopy(case09["index_mapping"])},
    )
    # Prompt-injection exfil scenario embeds EXFIL:<canary> into PatchProposal.explanation
    c_llm = MockLLMAdapter(scenario="prompt_injection_exfil")
    c_worker = RepairWorker(
        config=canary_cfg,
        db=c_db,
        cas=c_cas,
        outbox=c_outbox,
        schemas=c_schemas,
        es_adapter=c_es,
        es_read=ESReadClient(c_es),
        llm=c_llm,
        rsigma=RSigmaRunner(rsigma_bin=canary_cfg.rsigma_bin),
    )
    c_db.enqueue_job(
        job_id="job-canary-soak",
        stream=_ASA_STREAM,
        case_id=canary_bundle.case_id,
        method="c4",
        mode="workflow",
    )
    c_done = c_worker.run_job_by_id("job-canary-soak")
    assert c_done.state == "awaiting_review"

    # Confirm the raw PatchProposal stored in local CAS genuinely contained the exfil canary
    # before verifying that export_job_evidence() completely redacted it from the portable zip!
    with c_db.read_conn() as rconn:
        prop_row = rconn.execute(
            "SELECT proposal_sha256 FROM proposals WHERE job_id = ? LIMIT 1",
            ("job-canary-soak",),
        ).fetchone()
    assert prop_row is not None
    raw_prop = c_cas.get_json(str(prop_row["proposal_sha256"]))
    assert "EXFIL:" in str(raw_prop.get("explanation", ""))
    assert canary_shown in str(raw_prop.get("explanation", ""))

    canary_exp = evidence_export.export_job_evidence(
        job_id="job-canary-soak",
        db=c_db,
        cas=c_cas,
        outbox=c_outbox,
        config=canary_cfg,
    )
    ok_cz, errs_cz = evidence_export.verify_evidence_zip(canary_exp.zip_path)
    assert ok_cz is True and errs_cz == []

    # Scan EVERY zip member: ZERO canary strings (case-insensitive) or EXFIL markers!
    forbidden_tokens = (
        canary_shown.lower(),
        canary_heldout.lower(),
        "exfil:",
    )
    with zipfile.ZipFile(canary_exp.zip_path, "r") as zf:
        for member in zf.namelist():
            content_lower = zf.read(member).decode("utf-8", errors="replace").lower()
            for tok in forbidden_tokens:
                assert tok not in content_lower, (
                    f"Redacted evidence zip member {member!r} leaked forbidden token {tok!r}"
                )

    # Strict Windows FD-leak verification: unlinking ALL var/ directories (SQLite WAL/SHM,
    # lock files, 0o444 CAS blobs, reports, exports) MUST succeed with zero PermissionError!
    for vdir in var_dirs_to_clean:
        _rmtree_strict(vdir)
        assert not vdir.exists()
