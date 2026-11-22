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
