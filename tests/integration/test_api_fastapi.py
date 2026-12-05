"""Integration tests covering all 21 loopback FastAPI Control Plane routes & auth boundaries."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.api.app import create_app
from parser_repair.config import WorkbenchConfig
from parser_repair.core import c2_store, evidence_export

_STREAM = "cisco-asa"
_PIPE_ID = "logs-cisco_asa.log-default"


def _load_asa_fixtures(project_root: Path) -> dict[str, Any]:
    fx = project_root / "configs" / "fixtures"
    base_pipe = json.loads((fx / "asa_base_pipeline.json").read_text(encoding="utf-8"))
    mapping = json.loads((fx / "asa_index_mapping.json").read_text(encoding="utf-8"))
    oracle = json.loads((fx / "asa_oracle_expected.json").read_text(encoding="utf-8"))
    old_events = [
        json.loads(line)
        for line in (fx / "asa_events_old.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    drift_events = [
        json.loads(line)
        for line in (fx / "asa_events_ftd_drift.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    # Attach expected outputs onto events for C2/C6/C7.
    exp_map = oracle["expected_by_event_id"]
    for ev in old_events:
        if ev["event_id"] in exp_map:
            ev["expected"] = exp_map[ev["event_id"]]
    for ev in drift_events:
        if ev["event_id"] in exp_map:
            ev["expected"] = exp_map[ev["event_id"]]
    return {
        "base_pipeline": base_pipe,
        "index_mapping": mapping,
        "oracle": oracle,
        "old_events": old_events,
        "drift_events": drift_events,
        "sigma_rules_path": "configs/fixtures/sigma_rules_asa.yml",
    }


def _auth_headers(config: WorkbenchConfig) -> dict[str, str]:
    tok = config.api_token_file.read_text(encoding="utf-8").strip()
    return {"Authorization": f"Bearer {tok}"}


def test_api_rejects_non_loopback_bind_host(project_root: Path, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Non-loopback"):
        WorkbenchConfig(
            project_root=project_root,
            var_dir=tmp_path / "var",
            bind_host="0.0.0.0",  # noqa: S104
        )


def test_api_auth_boundaries_and_health_degradation(
    workbench_config: WorkbenchConfig,
    project_root: Path,
) -> None:
    fx = _load_asa_fixtures(project_root)
    es = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    llm = MockLLMAdapter(scenario="valid_asa_patch")
    app = create_app(workbench_config, es_adapter=es, llm_adapter=llm)
    client = TestClient(app)
    headers = _auth_headers(workbench_config)

    # 1. GET /health is public and returns 200 with explicit [MOCKED] banner.
    r_health = client.get("/health")
    assert r_health.status_code == 200
    hdata = r_health.json()
    assert hdata["status"] == "ok"
    assert hdata["adapter_mode"] == "mock"
    assert "[MOCKED]" in hdata["display_banner"]

    # 2. Protected routes enforce 401 (missing/malformed) and 403 (wrong token).
    r_unauth = client.get("/v1/status")
    assert r_unauth.status_code == 401
    assert r_unauth.json()["http_status"] == 401

    r_bad_scheme = client.get("/v1/status", headers={"Authorization": "Basic abc"})
    assert r_bad_scheme.status_code == 401

    r_wrong = client.get("/v1/status", headers={"Authorization": "Bearer wrong-token"})
    assert r_wrong.status_code == 403
    assert r_wrong.json()["http_status"] == 403

    r_ok = client.get("/v1/status", headers=headers)
    assert r_ok.status_code == 200
    assert r_ok.json()["refuse_run"] is False

    # 3. Stopping LLM causes GET /health to return 503 degraded (Chaos drill #2)!
    llm.set_stopped(True)
    r_deg = client.get("/health")
    assert r_deg.status_code == 503
    assert r_deg.json()["status"] == "degraded"
    assert r_deg.json()["llm_ok"] is False
    llm.set_stopped(False)


def test_api_all_21_routes_end_to_end(
    workbench_config: WorkbenchConfig,
    project_root: Path,
) -> None:
    fx = _load_asa_fixtures(project_root)
    es = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    llm = MockLLMAdapter(scenario="retry_then_valid")
    app = create_app(workbench_config, es_adapter=es, llm_adapter=llm, allow_test_faults=True)
    client = TestClient(app)
    headers = _auth_headers(workbench_config)

    # Route 1: GET /health
    assert client.get("/health").status_code == 200

    # Route 12: POST /v1/approvals/baseline
    r_base = client.post(
        "/v1/approvals/baseline",
        headers=headers,
        json={
            "stream": _STREAM,
            "parser_pipeline": fx["base_pipeline"],
            "package_version": "1.0.0",
            "git_commit": "abcdef123456",
            "approver": "alice",
        },
    )
    assert r_base.status_code == 201, r_base.text
    base_data = r_base.json()
    assert base_data["seeded_activation_seq"] == 1
    p0_sha = base_data["parser_sha256"]

    # Route 4: POST /v1/scan
    r_scan = client.post(
        "/v1/scan",
        headers=headers,
        json={
            "stream": _STREAM,
            "pipeline_id": _PIPE_ID,
            "events": fx["drift_events"],
            "oracle": fx["oracle"],
        },
    )
    assert r_scan.status_code == 200, r_scan.text
    scan_data = r_scan.json()
    assert scan_data["incidents_count"] >= 1
    case_id = scan_data["case_ids"][0]
    incident_sha = scan_data["incident_digests"][0]

    # Create CaseBundle for the scanned case_id.
    c2_store.create_case_bundle(
        case_id=case_id,
        stream=_STREAM,
        base_pipeline=_PIPE_ID,
        base_pipeline_body=fx["base_pipeline"],
        incident_sha256=incident_sha,
        failing_events=fx["drift_events"],
        passing_events=fx["old_events"],
        old_events=fx["old_events"],
        oracle=fx["oracle"],
        index_mapping=fx["index_mapping"],
        sigma_rules_path=fx["sigma_rules_path"],
        config=workbench_config,
        cas=app.state.cas,
    )

    # Route 5: POST /v1/jobs (run_immediately=True -> 201, retry_then_valid takes 2 attempts!)
    r_job = client.post(
        "/v1/jobs",
        headers=headers,
        json={
            "case_id": case_id,
            "stream": _STREAM,
            "method": "c4",
            "mode": "workflow",
            "run_immediately": True,
        },
    )
    assert r_job.status_code == 201, r_job.text
    jdata = r_job.json()
    job_id = jdata["job_id"]
    assert jdata["state"] == "awaiting_review"
    assert jdata["attempts_used"] == 2
    assert jdata["report_available"] is True
    r1_sha = jdata["latest_receipt_sha256"]
    assert r1_sha is not None

    # Route 6: GET /v1/jobs
    r_list = client.get("/v1/jobs", headers=headers, params={"state": "awaiting_review"})
    assert r_list.status_code == 200
    assert r_list.json()["total"] == 1

    # Route 7: GET /v1/jobs/{job_id}
    r_get = client.get(f"/v1/jobs/{job_id}", headers=headers)
    assert r_get.status_code == 200
    assert r_get.json()["job_id"] == job_id

    # Route 20: GET /v1/jobs/{job_id}/report (checks strict CSP header & [MOCKED] banner!)
    r_rep = client.get(f"/v1/jobs/{job_id}/report", headers=headers)
    assert r_rep.status_code == 200
    assert "default-src 'none'" in r_rep.headers["content-security-policy"]
    assert "script-src 'none'" in r_rep.headers["content-security-policy"]
    assert "[MOCKED]" in r_rep.text

    # Route 8: POST /v1/jobs/{job_id}/re-attempt (voids R1, runs attempt 3!)
    llm.set_scenario("valid_asa_patch")
    r_re = client.post(
        f"/v1/jobs/{job_id}/re-attempt",
        headers=headers,
        json={"reason": "Retry", "run_immediately": True},
    )
    assert r_re.status_code == 200, r_re.text
    jdata2 = r_re.json()
    assert jdata2["state"] == "awaiting_review"
    assert jdata2["attempts_used"] == 3
    r2_sha = jdata2["latest_receipt_sha256"]
    assert r2_sha is not None and r2_sha != r1_sha

    # Approving voided R1 MUST return 409 receipt_changed!
    r_app_voided = client.post(
        f"/v1/jobs/{job_id}/approve",
        headers=headers,
        json={"receipt_sha256": r1_sha, "approver": "alice"},
    )
    assert r_app_voided.status_code == 409
    assert r_app_voided.json()["reason_code"] == "receipt_changed"

    # Route 9: POST /v1/jobs/{job_id}/approve (on valid R2)
    r_app = client.post(
        f"/v1/jobs/{job_id}/approve",
        headers=headers,
        json={"receipt_sha256": r2_sha, "approver": "alice"},
    )
    assert r_app.status_code == 200, r_app.text
    app_sha = r_app.json()["approval_sha256"]
    assert r_app.json()["state"] == "approved"

    # Route 11: POST /v1/jobs/{job_id}/activate
    r_act = client.post(
        f"/v1/jobs/{job_id}/activate",
        headers=headers,
        json={"pipeline_id": _PIPE_ID},
    )
    assert r_act.status_code == 200, r_act.text
    assert r_act.json()["ok"] is True
    assert r_act.json()["state"] == "activated"

    # Route 21: POST /v1/jobs/{job_id}/export-evidence
    r_exp = client.post(f"/v1/jobs/{job_id}/export-evidence", headers=headers)
    assert r_exp.status_code == 200, r_exp.text
    zip_path = Path(r_exp.json()["zip_path"])
    ok_zip, errs_zip = evidence_export.verify_evidence_zip(zip_path)
    assert ok_zip is True and errs_zip == []

    # Route 10: POST /v1/jobs/{job_id}/reject (submit a b1_v1 job and reject it)
    r_b1 = client.post(
        "/v1/jobs",
        headers=headers,
        json={
            "case_id": case_id,
            "stream": _STREAM,
            "method": "b1_v1",
            "mode": "workflow",
            "run_immediately": True,
        },
    )
    assert r_b1.status_code == 201, r_b1.text
    b1_job_id = r_b1.json()["job_id"]
    assert r_b1.json()["state"] == "awaiting_review"
    r_rej = client.post(
        f"/v1/jobs/{b1_job_id}/reject",
        headers=headers,
        json={"operator": "alice", "reason": "Already fixed by c4"},
    )
    assert r_rej.status_code == 200
    assert r_rej.json()["state"] == "rejected"

    # Route 14: POST /v1/revoke (revoke active P1 approval -> triggers refuse_run!)
    r_rev = client.post(
        "/v1/revoke",
        headers=headers,
        json={
            "approval_sha256": app_sha,
            "revoked_by": "alice",
            "reason": "Testing revocation + restore",
        },
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["triggered_refuse_run"] is True

    # Route 17: POST /v1/reconcile (detects revoked active approval)
    r_rec_dirty = client.post(
        "/v1/reconcile",
        headers=headers,
        json={"stream": _STREAM, "pipeline_id": _PIPE_ID},
    )
    assert r_rec_dirty.status_code == 200
    assert r_rec_dirty.json()["ok"] is False

    # Route 13: POST /v1/restore (restores clean baseline P0 even under refuse_run!)
    r_rst = client.post(
        "/v1/restore",
        headers=headers,
        json={
            "stream": _STREAM,
            "pipeline_id": _PIPE_ID,
            "reason_code": "approval_revoked",
            "operator": "alice",
        },
    )
    assert r_rst.status_code == 200, r_rst.text
    assert r_rst.json()["parser_sha256"] == p0_sha

    # Route 15: POST /v1/ack (now clean -> clears refuse_run!)
    r_ack = client.post(
        "/v1/ack",
        headers=headers,
        json={
            "stream": _STREAM,
            "pipeline_id": _PIPE_ID,
            "reason": "Restored baseline P0 cleanly",
            "operator": "alice",
        },
    )
    assert r_ack.status_code == 200, r_ack.text
    assert r_ack.json()["acked"] is True
    assert r_ack.json()["refuse_run"] is False

    # Route 16: POST /v1/oracle
    updated_oracle = dict(fx["oracle"])
    updated_oracle["critical_fields"] = list(fx["oracle"]["critical_fields"]) + ["event.module"]
    r_ora = client.post(
        "/v1/oracle",
        headers=headers,
        json={"case_id": case_id, "oracle": updated_oracle},
    )
    assert r_ora.status_code == 200
    assert r_ora.json()["oracle_sha256"].startswith("sha256:")

    # Route 18: POST /v1/backup (clean 201 + simulated failure 503)
    r_bak = client.post("/v1/backup", headers=headers, json={})
    assert r_bak.status_code == 201
    assert r_bak.json()["ok"] is True

    r_bak_fail = client.post("/v1/backup", headers=headers, json={"simulate_failure": True})
    assert r_bak_fail.status_code == 503
    assert r_bak_fail.json()["reason_code"] == "backup_failed"

    # Clear backup_failed via a clean backup.
    assert client.post("/v1/backup", headers=headers, json={}).status_code == 201

    # Route 19: POST /v1/delete-expired
    temp_blob = app.state.cas.put_bytes(b"expired-api-blob")
    r_del = client.post(
        "/v1/delete-expired",
        headers=headers,
        json={
            "operator": "alice",
            "retention_policy": "30d",
            "reason": "API retention test",
            "target_items": [
                {
                    "artifact_class": "processed_cas",
                    "relative_path": f"cas/{temp_blob[7:9]}/{temp_blob[7:]}.bin",
                }
            ],
        },
    )
    assert r_del.status_code == 200, r_del.text
    assert r_del.json()["deleted_count"] == 1

    # Route 2 & Route 3: GET /v1/status & GET /v1/metrics
    r_st = client.get("/v1/status", headers=headers)
    assert r_st.status_code == 200
    assert r_st.json()["refuse_run"] is False
    assert _STREAM in r_st.json()["active_streams"]

    r_met = client.get("/v1/metrics", headers=headers)
    assert r_met.status_code == 200
    mdata = r_met.json()
    assert mdata["total_records"] > 0
    assert mdata["ttft_ms_p50"] is not None
    assert mdata["itl_ms_p50"] is not None
    assert mdata["gate_pass_rate"] is not None


def test_h1_delete_expired_rejects_protected_var_paths_and_leaves_intact(
    workbench_config: WorkbenchConfig,
    project_root: Path,
) -> None:
    fx = _load_asa_fixtures(project_root)
    es = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    llm = MockLLMAdapter(scenario="valid_asa_patch")
    app = create_app(workbench_config, es_adapter=es, llm_adapter=llm)
    client = TestClient(app)
    headers = _auth_headers(workbench_config)

    # Seed an outbox record so records/run_records.jsonl exists on disk
    assert (
        client.post(
            "/v1/approvals/baseline",
            headers=headers,
            json={
                "stream": _STREAM,
                "parser_pipeline": fx["base_pipeline"],
                "package_version": "1.0.0",
                "git_commit": "abcdef123456",
                "approver": "alice",
            },
        ).status_code
        == 201
    )
    lock_file = workbench_config.locks_dir / "worker.lock"
    lock_file.write_text("", encoding="utf-8")

    assert workbench_config.records_path.is_file()
    assert workbench_config.api_token_file.is_file()
    assert workbench_config.db_path.is_file()

    records_before = workbench_config.records_path.read_bytes()
    token_before = workbench_config.api_token_file.read_bytes()
    db_size_before = workbench_config.db_path.stat().st_size

    # Every protected var/ path and mismatched artifact_class MUST fail with 422!
    bad_targets = [
        {"artifact_class": "raw_event", "relative_path": "records/run_records.jsonl"},
        {"artifact_class": "raw_event", "relative_path": "secrets/api.token"},
        {"artifact_class": "raw_event", "relative_path": "jobs.sqlite"},
        {"artifact_class": "raw_event", "relative_path": "locks/worker.lock"},
        {"artifact_class": "c8_report", "relative_path": "cas/ab/cd.bin"},
        {"artifact_class": "unknown_class", "relative_path": "cases/foo.json"},
    ]
    for target in bad_targets:
        resp = client.post(
            "/v1/delete-expired",
            headers=headers,
            json={
                "operator": "alice",
                "retention_policy": "30d",
                "reason": "Negative H1 test",
                "target_items": [target],
            },
        )
        assert resp.status_code == 422, (
            f"Expected 422 for {target}, got {resp.status_code}: {resp.text}"
        )
        assert resp.json()["reason_code"] == "schema_violation"

    # All protected files MUST remain 100% intact on disk!
    assert workbench_config.records_path.read_bytes() == records_before
    assert workbench_config.api_token_file.read_bytes() == token_before
    assert (
        workbench_config.db_path.is_file()
        and workbench_config.db_path.stat().st_size >= db_size_before
    )
    assert lock_file.is_file()


def test_h7_approve_fails_closed_when_sandbox_es_unavailable_and_l3_validation_strips_input(
    workbench_config: WorkbenchConfig,
    project_root: Path,
) -> None:
    from parser_repair.cli.main import main as cli_main

    fx = _load_asa_fixtures(project_root)
    es = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    llm = MockLLMAdapter(scenario="valid_asa_patch")
    app = create_app(workbench_config, es_adapter=es, llm_adapter=llm)
    client = TestClient(app)
    headers = _auth_headers(workbench_config)

    # L3: Malformed 422 validation error MUST strip "input" and NEVER echo submitted payload!
    sentinel = "SECRET_RAW_LOG_SENTINEL_12345"
    r_422 = client.post(
        "/v1/scan",
        headers=headers,
        json={"stream": "", "pipeline_id": _PIPE_ID, "events": [{"message": sentinel}]},
    )
    assert r_422.status_code == 422
    body_422 = r_422.json()
    assert body_422["reason_code"] == "schema_violation"
    assert sentinel not in r_422.text
    assert all("input" not in err for err in body_422["errors"])

    # Prepare an awaiting_review job for H7 fail-closed approve check
    assert (
        client.post(
            "/v1/approvals/baseline",
            headers=headers,
            json={
                "stream": _STREAM,
                "parser_pipeline": fx["base_pipeline"],
                "package_version": "1.0.0",
                "git_commit": "abcdef123456",
                "approver": "alice",
            },
        ).status_code
        == 201
    )
    r_scan = client.post(
        "/v1/scan",
        headers=headers,
        json={
            "stream": _STREAM,
            "pipeline_id": _PIPE_ID,
            "events": fx["drift_events"],
            "oracle": fx["oracle"],
        },
    )
    case_id = r_scan.json()["case_ids"][0]
    c2_store.create_case_bundle(
        case_id=case_id,
        stream=_STREAM,
        base_pipeline=_PIPE_ID,
        base_pipeline_body=fx["base_pipeline"],
        incident_sha256=r_scan.json()["incident_digests"][0],
        failing_events=fx["drift_events"],
        passing_events=fx["old_events"],
        old_events=fx["old_events"],
        oracle=fx["oracle"],
        index_mapping=fx["index_mapping"],
        sigma_rules_path=fx["sigma_rules_path"],
        config=workbench_config,
        cas=app.state.cas,
    )
    r_job = client.post(
        "/v1/jobs",
        headers=headers,
        json={
            "case_id": case_id,
            "stream": _STREAM,
            "method": "c4",
            "mode": "workflow",
            "run_immediately": True,
        },
    )
    assert r_job.status_code == 201
    job_id = r_job.json()["job_id"]
    receipt_sha = r_job.json()["latest_receipt_sha256"]

    # H7: Stop sandbox-es -> BOTH API approve AND direct CLI approve MUST fail closed!
    es.set_stopped("sandbox-es", True)
    r_app_fail = client.post(
        f"/v1/jobs/{job_id}/approve",
        headers=headers,
        json={"receipt_sha256": receipt_sha, "approver": "alice"},
    )
    assert r_app_fail.status_code == 503
    assert r_app_fail.json()["reason_code"] == "dependency_error"

    rc_cli_fail = cli_main(
        [
            "--var-dir",
            str(workbench_config.var_dir),
            "--json",
            "approve",
            "--job",
            job_id,
            "--receipt",
            receipt_sha,
            "--approver",
            "alice",
        ],
        es_adapter=es,
        llm_adapter=llm,
    )
    assert rc_cli_fail != 0
    assert app.state.db.get_job(job_id).state == "awaiting_review"


def test_m5_cli_hygiene_live_http_api_request_serve_manual_raw_and_out_dir(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import http.server
    import os
    import subprocess
    import sys
    import threading

    import parser_repair.cli as cli_pkg
    import parser_repair.cli.main as cli_mod
    from parser_repair.errors import ReasonCode, WorkbenchError

    # 1. M5: `python -m parser_repair.cli.main --version` emits ZERO RuntimeWarning to stderr!
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "parser_repair.cli.main", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "RuntimeWarning" not in proc.stderr
    assert proc.stderr.strip() == ""

    # Lazy __getattr__ on parser_repair.cli
    assert callable(cli_pkg.build_parser) and callable(cli_mod.main)
    with pytest.raises(AttributeError):
        _ = cli_pkg.does_not_exist_attr  # type: ignore[attr-defined]

    # 2. M5: _load_jsonl_file catches json.JSONDecodeError cleanly with ZERO raw log echo!
    bad_jsonl = tmp_path / "bad_events.jsonl"
    bad_jsonl.write_text('{"ok": true}\nRAW_SECRET_LOG_LINE_NOT_JSON\n', encoding="utf-8")
    with pytest.raises(WorkbenchError) as e_jsonl:
        cli_mod._load_jsonl_file(bad_jsonl)
    assert e_jsonl.value.reason_code == ReasonCode.NOT_JSON
    assert "RAW_SECRET_LOG_LINE_NOT_JSON" not in e_jsonl.value.detail

    non_obj_jsonl = tmp_path / "non_obj.jsonl"
    non_obj_jsonl.write_text("[1, 2, 3]\n", encoding="utf-8")
    with pytest.raises(WorkbenchError) as e_non_obj:
        cli_mod._load_jsonl_file(non_obj_jsonl)
    assert e_non_obj.value.reason_code == ReasonCode.SCHEMA_VIOLATION

    # 3. M5: `serve` propagates --var-dir to WORKBENCH_VAR_DIR for uvicorn factory!
    uvicorn_calls: list[dict[str, Any]] = []
    fake_uvicorn = type(
        "FakeUvicorn",
        (),
        {
            "run": staticmethod(
                lambda app_ref, **kw: uvicorn_calls.append(
                    {
                        "app_ref": app_ref,
                        "var_dir": os.environ.get("WORKBENCH_VAR_DIR"),
                        **kw,
                    }
                )
            )
        },
    )
    monkeypatch.setitem(sys.modules, "uvicorn", fake_uvicorn)
    custom_serve_var = tmp_path / "serve_var"
    rc_srv = cli_mod.main(
        [
            "--var-dir",
            str(custom_serve_var),
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "8765",
        ]
    )
    assert rc_srv == 0
    assert len(uvicorn_calls) == 1
    assert uvicorn_calls[0]["var_dir"] == str(custom_serve_var)
    assert uvicorn_calls[0]["port"] == 8765

    # 4. Live loopback HTTP stub server covering cli/main.py:_api_request lines 161-237!
    token_val = workbench_config.api_token_file.read_text(encoding="utf-8").strip()

    class _StubAPIHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.headers.get("Authorization") != f"Bearer {token_val}":
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"reason_code":"dependency_error","detail":"unauth"}')
                return
            if self.path.startswith("/v1/jobs"):
                payload = json.dumps({"path": self.path, "jobs": [], "total": 0}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b'{"reason_code":"illegal_transition","detail":"not found"}')

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubAPIHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        api_cfg = WorkbenchConfig(
            project_root=project_root,
            var_dir=workbench_config.var_dir,
            api_token_file=workbench_config.api_token_file,
            api_url=f"http://127.0.0.1:{port}",
        )
        st_get, data_get = cli_mod._api_request(
            api_cfg, "GET", "/v1/jobs", query={"state": "queued"}
        )
        assert st_get == 200 and "state=queued" in data_get["path"]

        st_post, data_post = cli_mod._api_request(api_cfg, "POST", "/v1/echo", body={"k": "v"})
        assert st_post == 200 and data_post == {"k": "v"}

        with pytest.raises(WorkbenchError) as e_http404:
            cli_mod._api_request(api_cfg, "GET", "/v1/missing")
        assert e_http404.value.http_status == 404
        assert e_http404.value.reason_code == ReasonCode.ILLEGAL_TRANSITION

        # Missing api_url raises 503
        with pytest.raises(WorkbenchError) as e_no_url:
            cli_mod._api_request(workbench_config, "GET", "/v1/status")
        assert e_no_url.value.http_status == 503
    finally:
        server.shutdown()
        server.server_close()

    # Unreachable port raises 503
    with pytest.raises(WorkbenchError) as e_down:
        cli_mod._api_request(api_cfg, "GET", "/v1/jobs")
    assert e_down.value.http_status == 503

    # 5. M5: API-mode `submit --manual` sends raw malformed bytes straight to C5,
    # and `export-evidence --out-dir` honors out_dir!
    fx = _load_asa_fixtures(project_root)
    es = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    llm = MockLLMAdapter(scenario="valid_asa_patch")
    app = create_app(workbench_config, es_adapter=es, llm_adapter=llm)
    client = TestClient(app)
    headers = _auth_headers(workbench_config)

    r_scan = client.post(
        "/v1/scan",
        headers=headers,
        json={
            "stream": _STREAM,
            "pipeline_id": _PIPE_ID,
            "events": fx["drift_events"],
            "oracle": fx["oracle"],
        },
    )
    case_id = r_scan.json()["case_ids"][0]
    c2_store.create_case_bundle(
        case_id=case_id,
        stream=_STREAM,
        base_pipeline=_PIPE_ID,
        base_pipeline_body=fx["base_pipeline"],
        incident_sha256=r_scan.json()["incident_digests"][0],
        failing_events=fx["drift_events"],
        passing_events=fx["old_events"],
        old_events=fx["old_events"],
        oracle=fx["oracle"],
        index_mapping=fx["index_mapping"],
        sigma_rules_path=fx["sigma_rules_path"],
        config=workbench_config,
        cas=app.state.cas,
    )

    recorded_timeouts: list[tuple[str, float]] = []

    def _dispatch_to_testclient(
        _cfg: WorkbenchConfig,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        query: dict[str, Any] | None = None,
        *,
        timeout_s: float = 30.0,
    ) -> tuple[int, dict[str, Any]]:
        recorded_timeouts.append((path, timeout_s))
        resp = client.request(
            method,
            path,
            json=body,
            params={k: v for k, v in (query or {}).items() if v is not None},
            headers=headers,
        )
        data = resp.json()
        if resp.status_code >= 400:
            raise WorkbenchError(
                ReasonCode(data.get("reason_code", "dependency_error")),
                str(data.get("detail", "error")),
                http_status=resp.status_code,
            )
        return (resp.status_code, data)

    monkeypatch.setenv("WORKBENCH_API_URL", "http://127.0.0.1:8000")
    monkeypatch.setattr(cli_mod, "_api_request", _dispatch_to_testclient)

    # Malformed manual JSON file reaches C5 via API mode and transitions cleanly to gates_failed!
    bad_manual = tmp_path / "broken_manual.json"
    bad_manual.write_text("{{{ MALFORMED RAW BYTES", encoding="utf-8")
    rc_man = cli_mod.main(
        [
            "--var-dir",
            str(workbench_config.var_dir),
            "--json",
            "submit",
            "--case",
            case_id,
            "--stream",
            _STREAM,
            "--manual",
            str(bad_manual),
            "--run",
        ]
    )
    assert rc_man == 0
    assert any(p == "/v1/jobs" and t >= 930.0 for p, t in recorded_timeouts)
    man_out = json.loads(capsys.readouterr().out)
    assert man_out["method"] == "manual"
    assert man_out["state"] == "gates_failed"

    # export-evidence --out-dir in API mode writes zip inside var/exports/<relative_subdir>!
    rc_exp = cli_mod.main(
        [
            "--var-dir",
            str(workbench_config.var_dir),
            "--json",
            "export-evidence",
            man_out["job_id"],
            "--out-dir",
            "custom_exports",
        ]
    )
    assert rc_exp == 0
    exp_out = json.loads(capsys.readouterr().out)
    expected_export_dir = workbench_config.exports_dir / "custom_exports"
    assert Path(exp_out["zip_path"]).parent.resolve() == expected_export_dir.resolve()
    assert Path(exp_out["zip_path"]).is_file()

    # Direct CLI re-attempt coverage (unset WORKBENCH_API_URL)
    monkeypatch.delenv("WORKBENCH_API_URL", raising=False)
    rc_sub = cli_mod.main(
        [
            "--var-dir",
            str(workbench_config.var_dir),
            "--json",
            "submit",
            "--case",
            case_id,
            "--stream",
            _STREAM,
            "--method",
            "c4",
            "--run",
        ],
        es_adapter=es,
        llm_adapter=llm,
    )
    assert rc_sub == 0
    direct_job_id = json.loads(capsys.readouterr().out)["job_id"]
    rc_re = cli_mod.main(
        [
            "--var-dir",
            str(workbench_config.var_dir),
            "--json",
            "re-attempt",
            direct_job_id,
            "--run",
        ],
        es_adapter=es,
        llm_adapter=llm,
    )
    assert rc_re == 0
    re_out = json.loads(capsys.readouterr().out)
    assert re_out["state"] == "awaiting_review" and re_out["attempts_used"] == 2


def test_api_and_cli_default_adapters_and_error_guards(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import parser_repair.cli.main as cli_mod
    from parser_repair.adapters.es_docker import DockerESAdapter
    from parser_repair.adapters.llm_http import HttpLLMAdapter
    from parser_repair.api.app import _default_es_adapter, _default_llm_adapter

    # 1. Default adapter factories in both mock and live modes (api/app.py & cli/main.py)
    mock_es = _default_es_adapter(workbench_config)
    mock_llm = _default_llm_adapter(workbench_config)
    assert mock_es.meta.is_mock is True and mock_llm.meta.is_mock is True

    cli_mock_es, cli_mock_llm = cli_mod._build_local_adapters(workbench_config)
    assert cli_mock_es.meta.is_mock is True and cli_mock_llm.meta.is_mock is True

    live_cfg = WorkbenchConfig(
        project_root=project_root,
        var_dir=tmp_path / "var_live",
        adapter_mode="live",
        es_ca_cert_path="/etc/es/ca.crt",
    )
    assert isinstance(_default_es_adapter(live_cfg), DockerESAdapter)
    assert isinstance(_default_llm_adapter(live_cfg), HttpLLMAdapter)
    cli_live_es, cli_live_llm = cli_mod._build_local_adapters(live_cfg)
    assert isinstance(cli_live_es, DockerESAdapter) and isinstance(cli_live_llm, HttpLLMAdapter)

    # 2. API 404/422/503 error paths & empty token 503
    app = create_app(workbench_config)
    client = TestClient(app)
    headers = _auth_headers(workbench_config)

    assert client.get("/v1/jobs/job-nope", headers=headers).status_code == 404
    assert client.get("/v1/jobs/job-nope/report", headers=headers).status_code == 404
    assert (
        client.post(
            "/v1/jobs/job-nope/approve",
            headers=headers,
            json={"receipt_sha256": "sha256:" + "0" * 64, "approver": "alice"},
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/v1/jobs/job-nope/activate",
            headers=headers,
            json={"pipeline_id": _PIPE_ID},
        ).status_code
        == 404
    )
    # Manual job missing manual_patch_json -> 422 (after seeding a case bundle)
    fx = _load_asa_fixtures(project_root)
    r_scan = client.post(
        "/v1/scan",
        headers=headers,
        json={
            "stream": _STREAM,
            "pipeline_id": _PIPE_ID,
            "events": fx["drift_events"],
            "oracle": fx["oracle"],
        },
    )
    cid = r_scan.json()["case_ids"][0]
    c2_store.create_case_bundle(
        case_id=cid,
        stream=_STREAM,
        base_pipeline=_PIPE_ID,
        base_pipeline_body=fx["base_pipeline"],
        incident_sha256=r_scan.json()["incident_digests"][0],
        failing_events=fx["drift_events"],
        passing_events=fx["old_events"],
        old_events=fx["old_events"],
        oracle=fx["oracle"],
        index_mapping=fx["index_mapping"],
        sigma_rules_path=fx["sigma_rules_path"],
        config=workbench_config,
        cas=app.state.cas,
    )
    r_man_missing = client.post(
        "/v1/jobs",
        headers=headers,
        json={"case_id": cid, "stream": _STREAM, "method": "manual"},
    )
    assert r_man_missing.status_code == 422

    # Submit queued job (run_immediately=False -> 202), verify report 404 before run
    r_queued = client.post(
        "/v1/jobs",
        headers=headers,
        json={"case_id": cid, "stream": _STREAM, "method": "b1_v1", "run_immediately": False},
    )
    assert r_queued.status_code == 202
    qid = r_queued.json()["job_id"]
    assert client.get(f"/v1/jobs/{qid}/report", headers=headers).status_code == 404

    # Empty bearer token after "Bearer " -> 401
    assert client.get("/v1/status", headers={"Authorization": "Bearer   "}).status_code == 401

    # 3. Direct CLI errors: missing events file (exit 2), ValueError (exit 2), RuntimeError (1)
    rc_bad_ev = cli_mod.main(
        [
            "--var-dir",
            str(workbench_config.var_dir),
            "--json",
            "scan",
            "--stream",
            _STREAM,
            "--pipeline",
            _PIPE_ID,
            "--events",
            str(tmp_path / "does_not_exist.jsonl"),
        ]
    )
    assert rc_bad_ev == 2
    capsys.readouterr()

    # Empty events JSONL -> NO_INPUT refusal (exit 2)
    empty_ev = tmp_path / "empty.jsonl"
    empty_ev.write_text("\n", encoding="utf-8")
    rc_no_in = cli_mod.main(
        [
            "--var-dir",
            str(workbench_config.var_dir),
            "--json",
            "scan",
            "--stream",
            _STREAM,
            "--pipeline",
            _PIPE_ID,
            "--events",
            str(empty_ev),
        ]
    )
    assert rc_no_in == 2
    capsys.readouterr()

    # Invalid WORKBENCH_ADAPTER_MODE triggers ValueError -> exit 2
    monkeypatch.setenv("WORKBENCH_ADAPTER_MODE", "invalid_mode")
    assert cli_mod.main(["--var-dir", str(workbench_config.var_dir), "--json", "status"]) == 2
    monkeypatch.delenv("WORKBENCH_ADAPTER_MODE", raising=False)
    capsys.readouterr()

    # Unexpected Exception inside _dispatch_direct -> exit 1
    monkeypatch.setattr(
        cli_mod, "_dispatch_direct", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("boom"))
    )
    assert cli_mod.main(["--var-dir", str(workbench_config.var_dir), "--json", "status"]) == 1
    capsys.readouterr()


def test_scan_sigma_rules_path_containment_blocks_traversal_and_accepts_configs_paths(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from parser_repair.core import control_plane
    from parser_repair.errors import ReasonCode, WorkbenchError

    fx = _load_asa_fixtures(project_root)
    es = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    app = create_app(workbench_config, es_adapter=es, llm_adapter=MockLLMAdapter())
    client = TestClient(app)
    headers = _auth_headers(workbench_config)

    # 1. Hostile traversal / escape / non-YAML / missing sigma_rules_path values -> HTTP 422!
    bad_paths = [
        "pyproject.toml",
        "../pyproject.toml",
        "configs/../pyproject.toml",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "\\\\server\\share\\rules.yml",
        "//server/share/rules.yml",
        "configs/fixtures/sigma_rules_asa.yml:ads",
        "configs/model.lock.json",
        "configs/fixtures/does_not_exist.yml",
        "configs",
        "   ",
        "configs/fixtures/sigma_rules_asa.yml\n",
    ]
    for bad_path in bad_paths:
        resp = client.post(
            "/v1/scan",
            headers=headers,
            json={
                "stream": _STREAM,
                "pipeline_id": _PIPE_ID,
                "events": fx["drift_events"],
                "oracle": fx["oracle"],
                "sigma_rules_path": bad_path,
            },
        )
        assert resp.status_code == 422, (
            f"Expected 422 for {bad_path!r}, got {resp.status_code}: {resp.text}"
        )
        assert resp.json()["reason_code"] == "schema_violation"

    # 2. Symlink/junction rejection inside configs_dir
    monkeypatch.setattr(control_plane, "_is_junction_or_symlink", lambda _p: True)
    with pytest.raises(WorkbenchError) as e_sym:
        control_plane.resolve_sigma_rules_path(
            workbench_config, "configs/fixtures/sigma_rules_asa.yml"
        )
    assert e_sym.value.reason_code == ReasonCode.SCHEMA_VIOLATION
    assert e_sym.value.http_status == 422
    monkeypatch.undo()

    # 3. Valid repo-relative AND configs-relative paths both succeed and normalize cleanly!
    for good_path in ("configs/fixtures/sigma_rules_asa.yml", "fixtures/sigma_rules_asa.yml"):
        r_ok = client.post(
            "/v1/scan",
            headers=headers,
            json={
                "stream": _STREAM,
                "pipeline_id": _PIPE_ID,
                "events": fx["drift_events"],
                "oracle": fx["oracle"],
                "sigma_rules_path": good_path,
            },
        )
        assert r_ok.status_code == 200, f"Failed for {good_path!r}: {r_ok.text}"
        cid = r_ok.json()["case_ids"][0]
        bundle = c2_store.load_case_bundle(cid, workbench_config.cases_dir)
        assert bundle.sigma_rules_path == "configs/fixtures/sigma_rules_asa.yml"

    # 4. Empty string explicitly disables sigma rules without error.
    r_empty = client.post(
        "/v1/scan",
        headers=headers,
        json={
            "stream": _STREAM,
            "pipeline_id": _PIPE_ID,
            "events": fx["drift_events"],
            "oracle": fx["oracle"],
            "sigma_rules_path": "",
        },
    )
    assert r_empty.status_code == 200
    cid_empty = r_empty.json()["case_ids"][0]
    assert c2_store.load_case_bundle(cid_empty, workbench_config.cases_dir).sigma_rules_path == ""

    # 5. Direct resolve_sigma_rules_path handles isolated custom configs_dir outside project_root.
    ext_cfg = WorkbenchConfig(
        project_root=project_root,
        configs_dir=tmp_path / "ext_configs",
        var_dir=tmp_path / "ext_var",
    )
    ext_rule = ext_cfg.configs_dir / "custom.yaml"
    ext_rule.parent.mkdir(parents=True, exist_ok=True)
    ext_rule.write_text("title: test\n", encoding="utf-8")
    resolved_ext = control_plane.resolve_sigma_rules_path(ext_cfg, "custom.yaml")
    assert resolved_ext == ext_rule.resolve()
    assert (
        control_plane.format_sigma_rules_relpath(ext_cfg, resolved_ext)
        == ext_rule.resolve().as_posix()
    )


def test_api_lifespan_startup_check_latches_refuse_run_on_corrupt_cas_and_outbox(
    project_root: Path,
    tmp_path: Path,
) -> None:
    import os

    from parser_repair.core.platform_io import make_writable_for_cleanup

    fx = _load_asa_fixtures(project_root)

    def _make_cfg(name: str) -> WorkbenchConfig:
        cfg = WorkbenchConfig(
            project_root=project_root, var_dir=tmp_path / name, adapter_mode="mock"
        )
        cfg.ensure_var_dirs()
        cfg.api_token_file.write_text("lifespan-test-token\n", encoding="utf-8")
        if os.name == "posix":
            os.chmod(cfg.api_token_file, 0o600)
        return cfg

    # 1. Clean boot via lifespan context manager -> startup_result.ok=True, /health 200.
    cfg_clean = _make_cfg("var_clean")
    es_clean = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    app_clean = create_app(cfg_clean, es_adapter=es_clean, llm_adapter=MockLLMAdapter())
    with TestClient(app_clean) as client_clean:
        assert app_clean.state.startup_result is not None
        assert app_clean.state.startup_result.ok is True
        assert app_clean.state.startup_result.refuse_run is False
        r_ok = client_clean.get("/health")
        assert r_ok.status_code == 200
        assert r_ok.json()["api_token_ok"] is True
        assert r_ok.json()["refuse_run"] is False

        # Seed a baseline approval so CAS blobs + flushed outbox records exist on disk.
        headers = {"Authorization": "Bearer lifespan-test-token"}
        r_base = client_clean.post(
            "/v1/approvals/baseline",
            headers=headers,
            json={
                "stream": _STREAM,
                "parser_pipeline": fx["base_pipeline"],
                "package_version": "1.0.0",
                "git_commit": "abcdef123456",
                "approver": "alice",
            },
        )
        assert r_base.status_code == 201
        parser_sha = r_base.json()["parser_sha256"]

    # 2. Tamper CAS blob on disk -> rebooting API lifespan immediately latches refuse_run=True!
    blob_path = cfg_clean.cas_dir / parser_sha[7:9] / f"{parser_sha[7:]}.bin"
    assert blob_path.is_file()
    orig_blob = blob_path.read_bytes()
    make_writable_for_cleanup(blob_path)
    blob_path.write_bytes(orig_blob + b"TAMPERED")

    app_cas_bad = create_app(cfg_clean, es_adapter=es_clean, llm_adapter=MockLLMAdapter())
    with TestClient(app_cas_bad) as client_bad:
        assert app_cas_bad.state.startup_result is not None
        assert app_cas_bad.state.startup_result.ok is False
        assert app_cas_bad.state.startup_result.refuse_run is True
        r_h_bad = client_bad.get("/health")
        assert r_h_bad.status_code == 503
        assert r_h_bad.json()["refuse_run"] is True
        r_st_bad = client_bad.get(
            "/v1/status", headers={"Authorization": "Bearer lifespan-test-token"}
        )
        assert r_st_bad.status_code == 200
        assert r_st_bad.json()["refuse_run"] is True
        r_job_refused = client_bad.post(
            "/v1/jobs",
            headers={"Authorization": "Bearer lifespan-test-token"},
            json={"case_id": "case-0123456789abcdef", "stream": _STREAM, "method": "c4"},
        )
        assert r_job_refused.status_code == 503
        assert r_job_refused.json()["reason_code"] == "refuse_run"

    # 3. Tamper flushed run_records.jsonl -> rebooting API lifespan latches refuse_run=True!
    cfg_ob = _make_cfg("var_outbox_bad")
    es_ob = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    app_ob1 = create_app(cfg_ob, es_adapter=es_ob, llm_adapter=MockLLMAdapter())
    with TestClient(app_ob1) as c_ob1:
        assert (
            c_ob1.post(
                "/v1/approvals/baseline",
                headers={"Authorization": "Bearer lifespan-test-token"},
                json={
                    "stream": _STREAM,
                    "parser_pipeline": fx["base_pipeline"],
                    "package_version": "1.0.0",
                    "git_commit": "abcdef123456",
                    "approver": "alice",
                },
            ).status_code
            == 201
        )
    raw_jsonl = cfg_ob.records_path.read_bytes()
    assert b'"approve_baseline"' in raw_jsonl
    cfg_ob.records_path.write_bytes(raw_jsonl.replace(b'"approve_baseline"', b'"tampered_record!"'))

    app_ob2 = create_app(cfg_ob, es_adapter=es_ob, llm_adapter=MockLLMAdapter())
    with TestClient(app_ob2) as c_ob2:
        assert app_ob2.state.startup_result is not None
        assert app_ob2.state.startup_result.refuse_run is True
        r_h_ob = c_ob2.get("/health")
        assert r_h_ob.status_code == 503
        assert r_h_ob.json()["refuse_run"] is True
        r_j_ob = c_ob2.post(
            "/v1/jobs",
            headers={"Authorization": "Bearer lifespan-test-token"},
            json={"case_id": "case-0123456789abcdef", "stream": _STREAM, "method": "c4"},
        )
        assert r_j_ob.status_code == 503
        assert r_j_ob.json()["reason_code"] == "refuse_run"


def test_api_async_re_attempt_and_manual_re_attempt_409_preserves_receipt(
    workbench_config: WorkbenchConfig,
    project_root: Path,
) -> None:
    fx = _load_asa_fixtures(project_root)
    es = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    llm = MockLLMAdapter(scenario="valid_asa_patch")
    app = create_app(workbench_config, es_adapter=es, llm_adapter=llm)
    client = TestClient(app)
    headers = _auth_headers(workbench_config)

    r_scan = client.post(
        "/v1/scan",
        headers=headers,
        json={
            "stream": _STREAM,
            "pipeline_id": _PIPE_ID,
            "events": fx["drift_events"],
            "oracle": fx["oracle"],
        },
    )
    assert r_scan.status_code == 200
    case_id = r_scan.json()["case_ids"][0]

    # 1. Async re-attempt on c4 job (NO body defaults to run_immediately=False -> 202 queued!)
    r_c4 = client.post(
        "/v1/jobs",
        headers=headers,
        json={"case_id": case_id, "stream": _STREAM, "method": "c4", "run_immediately": True},
    )
    assert r_c4.status_code == 201
    c4_job_id = r_c4.json()["job_id"]
    r1_sha = r_c4.json()["latest_receipt_sha256"]
    assert r1_sha is not None

    r_async_no_body = client.post(f"/v1/jobs/{c4_job_id}/re-attempt", headers=headers)
    assert r_async_no_body.status_code == 202, r_async_no_body.text
    assert r_async_no_body.json()["state"] == "queued"

    # Prior receipt R1 is voided immediately, and approving while queued fails closed (409).
    voided_row = app.state.db.get_latest_receipt_for_job(c4_job_id)
    assert voided_row is not None and voided_row["voided_at"] is not None
    r_app_queued = client.post(
        f"/v1/jobs/{c4_job_id}/approve",
        headers=headers,
        json={"receipt_sha256": r1_sha, "approver": "alice"},
    )
    assert r_app_queued.status_code == 409

    # Worker claims queued re-attempt at attempt_no=2 and finishes cleanly!
    ran = app.state.worker.run_once()
    assert ran is not None and ran.job_id == c4_job_id and ran.state == "awaiting_review"
    r_after = client.get(f"/v1/jobs/{c4_job_id}", headers=headers)
    assert r_after.status_code == 200
    assert r_after.json()["attempts_used"] == 2
    assert r_after.json()["latest_receipt_sha256"] != r1_sha

    # Approving voided R1 once back in awaiting_review MUST return 409 receipt_changed!
    r_app_old = client.post(
        f"/v1/jobs/{c4_job_id}/approve",
        headers=headers,
        json={"receipt_sha256": r1_sha, "approver": "alice"},
    )
    assert r_app_old.status_code == 409
    assert r_app_old.json()["reason_code"] == "receipt_changed"

    # 2. Manual job re-attempt WITHOUT new patch bytes -> 409 preserving valid unvoided receipt!
    fixed_pattern = fx["base_pipeline"]["processors"][0]["grok"]["patterns"][0].replace(
        "%ASA-", "%(?:ASA|FTD)-"
    )
    manual_patch = {
        "schema_version": "1.0.0",
        "kind": "patch",
        "ops": [
            {
                "op": "replace",
                "pipeline": _PIPE_ID,
                "pointer": "/processors/0",
                "processor": {"grok": {"field": "message", "patterns": [fixed_pattern]}},
            }
        ],
        "explanation": "Manual alternation fix.",
    }
    r_man = client.post(
        "/v1/jobs",
        headers=headers,
        json={
            "case_id": case_id,
            "stream": _STREAM,
            "method": "manual",
            "mode": "benchmark",
            "manual_patch_json": manual_patch,
            "run_immediately": True,
        },
    )
    assert r_man.status_code == 201, r_man.text
    man_id = r_man.json()["job_id"]
    man_receipt = r_man.json()["latest_receipt_sha256"]
    assert r_man.json()["state"] == "awaiting_review" and man_receipt is not None

    r_man_re_fail = client.post(
        f"/v1/jobs/{man_id}/re-attempt",
        headers=headers,
        json={"run_immediately": True},
    )
    assert r_man_re_fail.status_code == 409
    assert r_man_re_fail.json()["reason_code"] == "illegal_transition"
    assert "new patch bytes" in r_man_re_fail.json()["detail"]

    # Receipt MUST remain unvoided and job MUST still be approvable!
    rec_row = app.state.db.get_latest_receipt_for_job(man_id)
    assert rec_row is not None and rec_row["voided_at"] is None
    r_man_app = client.post(
        f"/v1/jobs/{man_id}/approve",
        headers=headers,
        json={"receipt_sha256": man_receipt, "approver": "alice"},
    )
    assert r_man_app.status_code == 200, r_man_app.text
    assert r_man_app.json()["state"] == "approved"

    # 3. Manual job re-attempt WITH explicit new manual_patch_json succeeds cleanly!
    r_man2 = client.post(
        "/v1/jobs",
        headers=headers,
        json={
            "case_id": case_id,
            "stream": _STREAM,
            "method": "manual",
            "mode": "benchmark",
            "manual_patch_json": manual_patch,
            "run_immediately": True,
        },
    )
    assert r_man2.status_code == 201
    man2_id = r_man2.json()["job_id"]
    man2_r1 = r_man2.json()["latest_receipt_sha256"]
    updated_patch = {**manual_patch, "explanation": "Manual alternation fix v2."}
    r_man2_re = client.post(
        f"/v1/jobs/{man2_id}/re-attempt",
        headers=headers,
        json={"run_immediately": True, "manual_patch_json": updated_patch},
    )
    assert r_man2_re.status_code == 200, r_man2_re.text
    assert r_man2_re.json()["state"] == "awaiting_review"
    assert r_man2_re.json()["attempts_used"] == 2
    assert r_man2_re.json()["latest_receipt_sha256"] != man2_r1


def test_api_health_api_token_ok_live_host_testserver_and_replay_receive_disconnect(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio
    import os

    from parser_repair.api.app import _WorkbenchSecurityMiddleware

    # 1. GET /health reports api_token_ok truthfully and returns 503 when api.token missing/empty!
    app = create_app(
        workbench_config,
        es_adapter=MockESAdapter(),
        llm_adapter=MockLLMAdapter(),
    )
    client = TestClient(app)
    r_ok = client.get("/health")
    assert r_ok.status_code == 200
    assert r_ok.json()["api_token_ok"] is True

    orig_token = workbench_config.api_token_file.read_bytes()
    try:
        workbench_config.api_token_file.unlink()
        r_missing = client.get("/health")
        assert r_missing.status_code == 503
        assert r_missing.json()["status"] == "degraded"
        assert r_missing.json()["api_token_ok"] is False

        # Re-create the private file with its intended mode under any process umask.
        token_path = workbench_config.api_token_file
        with os.fdopen(os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as empty:
            empty.write(b"   \n")
        if os.name == "posix":
            token_path.chmod(0o600)
        r_empty = client.get("/health")
        assert r_empty.status_code == 503
        assert r_empty.json()["api_token_ok"] is False
    finally:
        workbench_config.api_token_file.write_bytes(orig_token)

    assert client.get("/health").status_code == 200

    # 2. Live-mode API rejects Host: testserver (400) unless WORKBENCH_ALLOW_TESTSERVER=1!
    live_var = tmp_path / "var_live_host"
    live_cfg = WorkbenchConfig(
        project_root=project_root,
        var_dir=live_var,
        adapter_mode="live",
        es_ca_cert_path="/etc/es/ca.crt",
    )
    live_cfg.ensure_var_dirs()
    live_cfg.api_token_file.write_text("live-host-token\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(live_cfg.api_token_file, 0o600)

    monkeypatch.delenv("WORKBENCH_ALLOW_TESTSERVER", raising=False)
    live_app = create_app(live_cfg, es_adapter=MockESAdapter(), llm_adapter=MockLLMAdapter())
    live_client = TestClient(live_app)

    r_ts_blocked = live_client.get("/health")  # Default TestClient Host is "testserver"
    assert r_ts_blocked.status_code == 400
    assert live_client.get("/health", headers={"Host": "127.0.0.1:8000"}).status_code == 200
    assert live_client.get("/health", headers={"Host": "localhost:8000"}).status_code == 200
    assert live_client.get("/health", headers={"Host": "[::1]:8000"}).status_code == 200

    monkeypatch.setenv("WORKBENCH_ALLOW_TESTSERVER", "1")
    live_app_opt = create_app(live_cfg, es_adapter=MockESAdapter(), llm_adapter=MockLLMAdapter())
    assert TestClient(live_app_opt).get("/health").status_code == 200
    monkeypatch.delenv("WORKBENCH_ALLOW_TESTSERVER", raising=False)

    # 3. _replay_receive() delegates 2nd receive() call to upstream ASGI receive() for disconnect!
    received_msgs: list[dict[str, Any]] = []

    async def _downstream_app(_scope: Any, receive: Any, send: Any) -> None:
        m1 = await receive()
        m2 = await receive()
        received_msgs.append(dict(m1))
        received_msgs.append(dict(m2))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}", "more_body": False})

    upstream_queue = [
        {"type": "http.request", "body": b'{"ok":true}', "more_body": False},
        {"type": "http.disconnect"},
    ]

    async def _upstream_receive() -> dict[str, Any]:
        return upstream_queue.pop(0)

    sent_events: list[dict[str, Any]] = []

    async def _send(msg: Any) -> None:
        sent_events.append(dict(msg))

    mw = _WorkbenchSecurityMiddleware(
        _downstream_app, token_loader=lambda: "tok", allow_testserver=True
    )
    scope: dict[str, Any] = {
        "type": "http",
        "method": "POST",
        "path": "/health",
        "query_string": b"",
        "headers": [(b"host", b"127.0.0.1:8000"), (b"content-length", b"11")],
    }
    asyncio.run(mw(scope, _upstream_receive, _send))
    assert received_msgs[0]["body"] == b'{"ok":true}'
    assert received_msgs[1]["type"] == "http.disconnect"
    assert sent_events[0]["status"] == 200


def test_cli_timeout_manual_utf8_streams_map_and_branch_coverage(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import http.client
    import http.server
    import threading

    import parser_repair.cli.main as cli_mod
    from parser_repair.errors import ReasonCode, WorkbenchError

    # 1. _resolve_http_timeout & _parse_streams_map & _extract_delete_manifest_items & _emit
    monkeypatch.delenv("WORKBENCH_HTTP_TIMEOUT_S", raising=False)
    assert cli_mod._resolve_http_timeout(None) == 30.0
    assert cli_mod._resolve_http_timeout(None, sync_run=True) == 930.0
    assert cli_mod._resolve_http_timeout(1000.0, sync_run=True) == 1000.0
    monkeypatch.setenv("WORKBENCH_HTTP_TIMEOUT_S", "45.5")
    assert cli_mod._resolve_http_timeout(None) == 45.5
    assert cli_mod._resolve_http_timeout(12.0) == 12.0
    monkeypatch.setenv("WORKBENCH_HTTP_TIMEOUT_S", "not-a-float")
    with pytest.raises(WorkbenchError) as e_env_to:
        cli_mod._resolve_http_timeout(None)
    assert e_env_to.value.reason_code == ReasonCode.SCHEMA_VIOLATION
    monkeypatch.delenv("WORKBENCH_HTTP_TIMEOUT_S", raising=False)
    for bad_to in (0.0, -3.0, float("nan"), float("inf")):
        with pytest.raises(WorkbenchError):
            cli_mod._resolve_http_timeout(bad_to)

    assert cli_mod._parse_streams_map(None) is None
    assert cli_mod._parse_streams_map('{"cisco-asa":"logs-cisco_asa.log-default"}') == {
        "cisco-asa": "logs-cisco_asa.log-default"
    }
    smap_file = tmp_path / "smap.json"
    smap_file.write_text('{"s1":"p1","s2":"p2"}', encoding="utf-8")
    assert cli_mod._parse_streams_map(str(smap_file)) == {"s1": "p1", "s2": "p2"}
    for bad_smap in ("   ", "{bad json", "{}", '{"a": 123}'):
        with pytest.raises(WorkbenchError):
            cli_mod._parse_streams_map(bad_smap)

    assert cli_mod._extract_delete_manifest_items({"target_items": [{"k": "v"}]}) == [{"k": "v"}]
    with pytest.raises(WorkbenchError):
        cli_mod._extract_delete_manifest_items({"target_items": "not-list"})
    with pytest.raises(WorkbenchError):
        cli_mod._extract_delete_manifest_items(["not-a-dict"])

    cli_mod._emit({"nested": {"a": 1}, "items": [1, 2], "flag": True}, as_json=False)
    emitted = capsys.readouterr().out
    assert "nested:" in emitted and "items:" in emitted and "flag: True" in emitted

    assert cli_mod._exit_code_for_error(WorkbenchError(ReasonCode.REFUSE_RUN, "x", 503)) == 2
    assert cli_mod._exit_code_for_error(WorkbenchError(ReasonCode.DEPENDENCY_ERROR, "x", 503)) == 1

    # 2. Manual patch 64 KiB cap & strict UTF-8 rejection (no replacement corruption!)
    oversized_manual = tmp_path / "oversized_manual.json"
    oversized_manual.write_bytes(b"a" * (cli_mod.MAX_MANUAL_PATCH_BYTES + 1))
    with pytest.raises(WorkbenchError) as e_big:
        cli_mod._read_manual_patch_bytes(oversized_manual)
    assert e_big.value.reason_code == ReasonCode.OVERSIZE

    with pytest.raises(WorkbenchError) as e_utf:
        cli_mod._decode_manual_patch_utf8(b"\xff\xfe\x80", "bad.json")
    assert e_utf.value.reason_code == ReasonCode.NOT_JSON

    # 3. _api_request edge paths: oversize >4 MiB, list JSON, plain text, unknown reason_code, HTTPS
    token_val = workbench_config.api_token_file.read_text(encoding="utf-8").strip()
    stub_mode = {"kind": "list"}

    class _EdgeAPIHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            k = stub_mode["kind"]
            if k == "list":
                body = b"[1,2,3]"
                self.send_response(200)
            elif k == "plain":
                body = b"not-json-body"
                self.send_response(200)
            elif k == "unknown_rc":
                body = b'{"reason_code":"brand_new_unknown","detail":"oops"}'
                self.send_response(500)
            else:
                body = b"X" * (cli_mod.MAX_API_RESP_BYTES + 10)
                self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EdgeAPIHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        api_cfg = WorkbenchConfig(
            project_root=project_root,
            var_dir=workbench_config.var_dir,
            api_token_file=workbench_config.api_token_file,
            api_url=f"http://127.0.0.1:{port}",
        )
        assert token_val
        _, d_list = cli_mod._api_request(api_cfg, "GET", "/v1/x")
        assert d_list == {"result": [1, 2, 3]}

        stub_mode["kind"] = "plain"
        _, d_plain = cli_mod._api_request(api_cfg, "GET", "/v1/x")
        assert d_plain == {"raw": "not-json-body"}

        stub_mode["kind"] = "unknown_rc"
        with pytest.raises(WorkbenchError) as e_urc:
            cli_mod._api_request(api_cfg, "GET", "/v1/x")
        assert e_urc.value.reason_code == ReasonCode.DEPENDENCY_ERROR

        stub_mode["kind"] = "oversize"
        with pytest.raises(WorkbenchError) as e_ov:
            cli_mod._api_request(api_cfg, "GET", "/v1/x")
        assert e_ov.value.reason_code == ReasonCode.OVERSIZE
    finally:
        srv.shutdown()
        srv.server_close()

    # HTTPS connection construction branch via monkeypatched HTTPSConnection
    class _FakeResp:
        status = 200

        def read(self, _n: int) -> bytes:
            return b'{"ok":true}'

    class _FakeHTTPSConn:
        def __init__(self, host: str, port: int, *, timeout: float, context: Any) -> None:
            self.host = host
            self.port = port
            self.timeout = timeout
            self.context = context

        def request(self, *_a: Any, **_kw: Any) -> None:
            return

        def getresponse(self) -> _FakeResp:
            return _FakeResp()

        def close(self) -> None:
            return

    monkeypatch.setattr(http.client, "HTTPSConnection", _FakeHTTPSConn)
    https_cfg = WorkbenchConfig(
        project_root=project_root,
        var_dir=workbench_config.var_dir,
        api_token_file=workbench_config.api_token_file,
        api_url="https://127.0.0.1:8443",
    )
    st_https, data_https = cli_mod._api_request(https_cfg, "GET", "/v1/status", timeout_s=15.0)
    assert st_https == 200 and data_https == {"ok": True}
    monkeypatch.undo()

    # 4. Direct CLI error/edge branches (scan, submit, jobs, ack --streams-map, backup, worker)
    fx = _load_asa_fixtures(project_root)
    es = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    llm = MockLLMAdapter(scenario="valid_asa_patch")
    var_arg = str(workbench_config.var_dir)
    drift_file = project_root / "configs" / "fixtures" / "asa_events_ftd_drift.jsonl"
    oracle_file = project_root / "configs" / "fixtures" / "asa_oracle_expected.json"
    base_file = project_root / "configs" / "fixtures" / "asa_base_pipeline.json"

    # Non-dict index mapping file -> exit 2
    bad_map = tmp_path / "bad_map.json"
    bad_map.write_text("[1, 2]", encoding="utf-8")
    assert (
        cli_mod.main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "scan",
                "--stream",
                _STREAM,
                "--pipeline",
                _PIPE_ID,
                "--events",
                str(drift_file),
                "--index-mapping",
                str(bad_map),
            ],
            es_adapter=es,
            llm_adapter=llm,
        )
        == 2
    )
    capsys.readouterr()

    # Traversal sigma-rules in direct CLI -> exit 2
    assert (
        cli_mod.main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "scan",
                "--stream",
                _STREAM,
                "--pipeline",
                _PIPE_ID,
                "--events",
                str(drift_file),
                "--sigma-rules",
                "pyproject.toml",
            ],
            es_adapter=es,
            llm_adapter=llm,
        )
        == 2
    )
    capsys.readouterr()

    # Stopped ES during scan -> ES_ERROR exit 1
    es.set_stopped("sandbox-es", True)
    assert (
        cli_mod.main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "scan",
                "--stream",
                _STREAM,
                "--pipeline",
                _PIPE_ID,
                "--events",
                str(drift_file),
            ],
            es_adapter=es,
            llm_adapter=llm,
        )
        == 1
    )
    es.set_stopped("sandbox-es", False)
    capsys.readouterr()

    # Invalid jobs --limit / --offset -> exit 2
    assert (
        cli_mod.main(
            ["--var-dir", var_arg, "--json", "jobs", "--limit", "0"], es_adapter=es, llm_adapter=llm
        )
        == 2
    )
    assert (
        cli_mod.main(
            ["--var-dir", var_arg, "--json", "jobs", "--offset", "-1"],
            es_adapter=es,
            llm_adapter=llm,
        )
        == 2
    )
    capsys.readouterr()

    # Manual submit missing --manual -> exit 2
    assert (
        cli_mod.main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "submit",
                "--case",
                "case-0123456789abcdef",
                "--stream",
                _STREAM,
                "--method",
                "manual",
            ],
            es_adapter=es,
            llm_adapter=llm,
        )
        == 2
    )
    capsys.readouterr()

    # Worker --once on empty queue -> exit 0, processed=0
    assert (
        cli_mod.main(
            ["--var-dir", var_arg, "--json", "worker", "--once"], es_adapter=es, llm_adapter=llm
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["processed"] == 0

    # Worker run_forever branch (monkeypatched to return immediately)
    monkeypatch.setattr(cli_mod.RepairWorker, "run_forever", lambda _self, **_kw: 0)
    assert (
        cli_mod.main(["--var-dir", var_arg, "--json", "worker"], es_adapter=es, llm_adapter=llm)
        == 0
    )
    assert json.loads(capsys.readouterr().out)["processed"] == 0
    monkeypatch.undo()

    # Direct ack with --streams-map & backup --simulate-failure -> exit 1
    assert (
        cli_mod.main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "approve-baseline",
                "--stream",
                _STREAM,
                "--pipeline-file",
                str(base_file),
                "--package-version",
                "1.0.0",
                "--git-commit",
                "abcdef123456",
                "--approver",
                "alice",
            ],
            es_adapter=es,
            llm_adapter=llm,
        )
        == 0
    )
    capsys.readouterr()

    assert (
        cli_mod.main(
            ["--var-dir", var_arg, "--json", "backup", "--simulate-failure"],
            es_adapter=es,
            llm_adapter=llm,
        )
        == 1
    )
    capsys.readouterr()

    assert (
        cli_mod.main(["--var-dir", var_arg, "--json", "backup"], es_adapter=es, llm_adapter=llm)
        == 0
    )
    capsys.readouterr()

    assert (
        cli_mod.main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "ack",
                "--stream",
                _STREAM,
                "--pipeline",
                _PIPE_ID,
                "--operator",
                "alice",
                "--reason",
                "Ack with streams map",
                "--streams-map",
                json.dumps({_STREAM: _PIPE_ID}),
            ],
            es_adapter=es,
            llm_adapter=llm,
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["acked"] is True

    # API-mode CLI: scan with --old-events/--index-mapping/--sigma-rules, re-attempt, ack map
    app_api = create_app(workbench_config, es_adapter=es, llm_adapter=llm)
    tclient = TestClient(app_api)
    headers = _auth_headers(workbench_config)
    seen_api_calls: list[tuple[str, str, float]] = []

    def _fake_api(
        _cfg: WorkbenchConfig,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        query: dict[str, Any] | None = None,
        *,
        timeout_s: float = 30.0,
    ) -> tuple[int, dict[str, Any]]:
        seen_api_calls.append((method, path, timeout_s))
        resp = tclient.request(
            method,
            path,
            json=body,
            params={k: v for k, v in (query or {}).items() if v is not None},
            headers=headers,
        )
        data = resp.json()
        if resp.status_code >= 400:
            raise WorkbenchError(
                ReasonCode(data.get("reason_code", "dependency_error")),
                str(data.get("detail", "error")),
                http_status=resp.status_code,
            )
        return (resp.status_code, data)

    monkeypatch.setenv("WORKBENCH_API_URL", "http://127.0.0.1:8000")
    monkeypatch.setattr(cli_mod, "_api_request", _fake_api)

    old_file = project_root / "configs" / "fixtures" / "asa_events_old.jsonl"
    map_file = project_root / "configs" / "fixtures" / "asa_index_mapping.json"
    rc_api_scan = cli_mod.main(
        [
            "--var-dir",
            var_arg,
            "--http-timeout",
            "25",
            "--json",
            "scan",
            "--stream",
            _STREAM,
            "--pipeline",
            _PIPE_ID,
            "--events",
            str(drift_file),
            "--oracle",
            str(oracle_file),
            "--old-events",
            str(old_file),
            "--index-mapping",
            str(map_file),
            "--sigma-rules",
            "configs/fixtures/sigma_rules_asa.yml",
        ]
    )
    assert rc_api_scan == 0
    api_cid = json.loads(capsys.readouterr().out)["case_ids"][0]

    # Submit+run via API mode, then async re-attempt (25s) & sync --run re-attempt (>=930s)
    assert (
        cli_mod.main(
            [
                "--var-dir",
                var_arg,
                "--http-timeout",
                "25",
                "--json",
                "submit",
                "--case",
                api_cid,
                "--stream",
                _STREAM,
                "--method",
                "c4",
                "--run",
            ]
        )
        == 0
    )
    api_jid = json.loads(capsys.readouterr().out)["job_id"]
    assert seen_api_calls[-1] == ("POST", "/v1/jobs", 930.0)

    assert (
        cli_mod.main(
            [
                "--var-dir",
                var_arg,
                "--http-timeout",
                "25",
                "--json",
                "re-attempt",
                api_jid,
                "--reason",
                "async queue check",
            ]
        )
        == 0
    )
    re_async_out = json.loads(capsys.readouterr().out)
    assert re_async_out["state"] == "queued"
    assert seen_api_calls[-1] == ("POST", f"/v1/jobs/{api_jid}/re-attempt", 25.0)

    # Run queued job then sync --run re-attempt verifying 930s timeout!
    assert app_api.state.worker.run_once() is not None
    assert (
        cli_mod.main(
            [
                "--var-dir",
                var_arg,
                "--http-timeout",
                "25",
                "--json",
                "re-attempt",
                api_jid,
                "--run",
            ]
        )
        == 0
    )
    re_sync_out = json.loads(capsys.readouterr().out)
    assert re_sync_out["state"] == "awaiting_review" and re_sync_out["attempts_used"] == 3
    assert seen_api_calls[-1] == ("POST", f"/v1/jobs/{api_jid}/re-attempt", 930.0)

    # API-mode ack --streams-map
    assert (
        cli_mod.main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "ack",
                "--stream",
                _STREAM,
                "--pipeline",
                _PIPE_ID,
                "--operator",
                "alice",
                "--reason",
                "API ack streams map",
                "--streams-map",
                json.dumps({_STREAM: _PIPE_ID}),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["acked"] is True

    # API-mode non-UTF8 manual patch file fails closed with exit 2!
    bad_utf8_man = tmp_path / "bad_utf8_manual.json"
    bad_utf8_man.write_bytes(b"\xff\xfe\x80\x81")
    assert (
        cli_mod.main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "submit",
                "--case",
                api_cid,
                "--stream",
                _STREAM,
                "--manual",
                str(bad_utf8_man),
            ]
        )
        == 2
    )
    capsys.readouterr()


def test_compose_http_mock_llm_wiring_real_loopback_http(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """WORKBENCH_USE_HTTP_MOCK_LLM=1 contacts mock-llm over HTTP while stamping mock mode."""
    import http.server
    import os
    import threading

    from parser_repair.core import control_plane

    hit_paths: list[str] = []

    class _LocalMockLLMHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, obj: dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            hit_paths.append(f"GET {self.path}")
            self._send_json(200, {"status": "ok", "mode": "mock"})

        def do_POST(self) -> None:
            hit_paths.append(f"POST {self.path}")
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else b"{}"
            req = json.loads(body.decode("utf-8"))
            if self.path.rstrip("/") == "/tokenize":
                txt = str(req.get("content", ""))
                self._send_json(200, {"count": max(1, len(txt.split()))})
                return
            if self.path.rstrip("/") == "/v1/chat/completions":
                msg = json.dumps(
                    {
                        "schema_version": "1.0.0",
                        "kind": "abstain",
                        "abstention_reason": {
                            "code": "out_of_scope_processor",
                            "text": "mock compose llm",
                        },
                    }
                )
                self._send_json(
                    200,
                    {
                        "choices": [
                            {
                                "message": {"role": "assistant", "content": msg},
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 16,
                            "completion_tokens": 12,
                            "total_tokens": 28,
                        },
                        "timings": {
                            "prompt_ms": 5.0,
                            "predicted_ms": 5.0,
                            "predicted_per_second": 2400.0,
                        },
                    },
                )
                return
            self._send_json(404, {"error": "not_found"})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LocalMockLLMHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("WORKBENCH_USE_HTTP_MOCK_LLM", "1")
        cfg = WorkbenchConfig(
            project_root=project_root,
            var_dir=tmp_path / "var_http_mock",
            adapter_mode="mock",
            llm_base_url=f"http://127.0.0.1:{port}",
        )
        cfg.ensure_var_dirs()
        cfg.api_token_file.write_text("http-mock-api-token\n", encoding="utf-8")
        if os.name == "posix":
            os.chmod(cfg.api_token_file, 0o600)

        es_adapter, llm_adapter = control_plane.build_local_adapters(cfg)
        assert es_adapter.meta.is_mock is True
        assert llm_adapter.meta.mode == "mock"
        assert llm_adapter.meta.is_mock is True
        assert llm_adapter.meta.label == "mock-llm-http"

        # Real loopback HTTP calls hit /health, /tokenize, and /v1/chat/completions
        assert llm_adapter.health() is True
        assert llm_adapter.verify_pid_liveness() is True
        assert llm_adapter.tokenize("hello mock compose llm") == 4
        comp = llm_adapter.chat_completions(
            {"model": "mock", "messages": [{"role": "user", "content": "hi"}]},
            timeout_s=5.0,
        )
        assert b'"abstain"' in comp.raw_bytes
        assert "GET /health" in hit_paths
        assert "POST /tokenize" in hit_paths
        assert "POST /v1/chat/completions" in hit_paths

        # FastAPI create_app wires HTTP mock-llm cleanly while still reporting adapter_mode="mock"
        hit_paths.clear()
        app = create_app(cfg)
        client = TestClient(app)
        resp = client.get("/health")
        assert resp.status_code == 200
        hdata = resp.json()
        assert hdata["adapter_mode"] == "mock"
        assert hdata["llm_ok"] is True
        assert "[MOCKED]" in hdata["display_banner"]
        assert "GET /health" in hit_paths

        # Compose bridge URL (`http://mock-llm:8080`) also constructs cleanly in mock mode
        compose_cfg = WorkbenchConfig(
            project_root=project_root,
            var_dir=tmp_path / "var_compose_host",
            adapter_mode="mock",
            llm_base_url="http://mock-llm:8080",
        )
        _, compose_llm = control_plane.build_local_adapters(compose_cfg)
        assert compose_llm.meta.mode == "mock"
        assert compose_llm.meta.is_mock is True
        assert compose_llm.meta.label == "mock-llm-http"
    finally:
        srv.shutdown()
        srv.server_close()


def test_deployed_api_worker_consumes_queue_and_refuses_fault_injection(
    workbench_config: WorkbenchConfig, project_root: Path
) -> None:
    """Real API lifespan consumes the shared in-process queue after returning HTTP 202."""
    import time

    fx = _load_asa_fixtures(project_root)
    es = MockESAdapter(initial_pipelines={_PIPE_ID: fx["base_pipeline"]})
    app = create_app(workbench_config, es_adapter=es, llm_adapter=MockLLMAdapter(), poll_jobs=True)
    headers = _auth_headers(workbench_config)
    with TestClient(app) as client:
        failure = client.post("/v1/backup", headers=headers, json={"simulate_failure": True})
        assert failure.status_code == 422
        scan = client.post("/v1/scan", headers=headers, json={
            "stream": _STREAM, "pipeline_id": _PIPE_ID, "events": fx["drift_events"],
            "oracle": fx["oracle"],
        })
        assert scan.status_code in (200, 201), scan.text
        created = client.post("/v1/jobs", headers=headers, json={
            "stream": _STREAM, "case_id": scan.json()["case_ids"][0], "method": "b1_v1",
        })
        assert created.status_code == 202, created.text
        url = "/v1/jobs/" + created.json()["job_id"]
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            state = client.get(url, headers=headers).json()["state"]
            if state not in {"queued", "running"}:
                break
            time.sleep(0.1)
        assert state == "awaiting_review"


def test_separate_review_credential_is_scoped_to_approval(
    workbench_config: WorkbenchConfig, project_root: Path
) -> None:
    from dataclasses import replace

    path = workbench_config.secrets_dir / "approval.token"
    path.write_text("separate-review-token", encoding="utf-8")
    path.chmod(0o600)
    cfg = replace(workbench_config, approval_token_file=path)
    client = TestClient(create_app(cfg))
    operator = _auth_headers(cfg)
    reviewer = {"Authorization": "Bearer separate-review-token"}
    request = {
        "stream": _STREAM, "parser_pipeline": _load_asa_fixtures(project_root)["base_pipeline"],
        "package_version": "1.0.0", "git_commit": "abcdef123456", "approver": "local-review",
    }
    assert client.post("/v1/approvals/baseline", headers=operator, json=request).status_code == 403
    assert client.post("/v1/approvals/baseline", headers=reviewer, json=request).status_code == 201
    assert client.get("/v1/status", headers=reviewer).status_code == 403
    path.write_bytes(cfg.api_token_file.read_bytes())
    assert client.post("/v1/approvals/baseline", headers=operator, json=request).status_code == 503
