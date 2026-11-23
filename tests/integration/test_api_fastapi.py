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
    app = create_app(workbench_config, es_adapter=es, llm_adapter=llm)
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
    r_re = client.post(f"/v1/jobs/{job_id}/re-attempt", headers=headers, json={"reason": "Retry"})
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
        assert resp.status_code == 422, f"Expected 422 for {target}, got {resp.status_code}: {resp.text}"
        assert resp.json()["reason_code"] == "schema_violation"

    # All protected files MUST remain 100% intact on disk!
    assert workbench_config.records_path.read_bytes() == records_before
    assert workbench_config.api_token_file.read_bytes() == token_before
    assert workbench_config.db_path.is_file() and workbench_config.db_path.stat().st_size >= db_size_before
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
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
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
        st_get, data_get = cli_mod._api_request(api_cfg, "GET", "/v1/jobs", query={"state": "queued"})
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

    # 5. M5: API-mode `submit --manual` sends raw malformed bytes straight to C5 AND `export-evidence --out-dir` honors out_dir!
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
        json={"stream": _STREAM, "pipeline_id": _PIPE_ID, "events": fx["drift_events"], "oracle": fx["oracle"]},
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

    def _dispatch_to_testclient(
        _cfg: WorkbenchConfig,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        query: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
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
    man_out = json.loads(capsys.readouterr().out)
    assert man_out["method"] == "manual"
    assert man_out["state"] == "gates_failed"

    # export-evidence --out-dir in API mode writes zip strictly inside var/exports/<relative_subdir>!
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
        ["--var-dir", str(workbench_config.var_dir), "--json", "re-attempt", direct_job_id],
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
        json={"stream": _STREAM, "pipeline_id": _PIPE_ID, "events": fx["drift_events"], "oracle": fx["oracle"]},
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

    # 3. CLI direct error handling: missing events file (exit 2), ValueError (exit 2), RuntimeError (exit 1)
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
    monkeypatch.setattr(cli_mod, "_dispatch_direct", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("boom")))
    assert cli_mod.main(["--var-dir", str(workbench_config.var_dir), "--json", "status"]) == 1
    capsys.readouterr()


