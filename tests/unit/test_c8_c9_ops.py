"""Unit tests for C8 report/approval/revocation, C9 activation/T12b/monotonic restore, backup & export."""

from __future__ import annotations

import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core import backup, c8_report, c9_release, evidence_export, startup_check
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.platform_io import make_writable_for_cleanup
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.errors import ReasonCode, WorkbenchError

_PIPE_ID = "logs-cisco_asa.log-default"
_STREAM = "cisco-asa"
_CASE_ID = "case-0123456789abcdef"
_ENV_SHA = "sha256:" + "1" * 64
_ORACLE_SHA = "sha256:" + "2" * 64
_BUNDLE_SHA = "sha256:" + "3" * 64


def _make_pipeline(version_tag: str) -> dict[str, Any]:
    return {
        "description": f"Cisco ASA parser {version_tag}",
        "processors": [
            {
                "set": {
                    "field": "event.module",
                    "value": f"cisco_asa_{version_tag}",
                    "tag": f"tag_{version_tag}",
                }
            }
        ],
    }


def _make_gate_report(
    job_id: str,
    proposal_sha: str,
    candidate_sha: str,
    replay_sha: str,
) -> dict[str, Any]:
    return {
        "schema": "GateReport v2",
        "job_id": job_id,
        "producer": "C6 Gates",
        "created_at": utc_now_iso(),
        "case_id": _CASE_ID,
        "proposal_sha256": proposal_sha,
        "candidate_sha256": candidate_sha,
        "replay_report_sha256": replay_sha,
        "scope": "held_out",
        "overall_pass": True,
        "gates": {
            "g1": {"status": "True", "old_events_checked": 2, "changed_count": 0},
            "g2": {
                "status": "True",
                "distinct_heldout_count": 3,
                "field_f1": 1.0,
                "missing_or_wrong_ref_fields": 0,
                "added_critical_fields": 0,
            },
            "g3": {"status": "N/A", "deferred": True, "ocsf_version": "1.9.0", "class_uid": 4001},
            "g4": {
                "status": "True",
                "vacuous": False,
                "rsigma_version": "0.23.0",
                "rules_evaluated": 15,
                "lost_alerts": 0,
                "added_alerts": 0,
                "engine_errors": 0,
                "per_event_verdicts": [],
            },
            "g5": {
                "status": "True",
                "pipeline_errors": 0,
                "undeclared_fields": 0,
                "wrong_type_fields": 0,
                "simulated_ingest_ran": True,
                "destination_doc_count_post_check": 0,
            },
            "g6": {
                "status": "True",
                "copied_literals": [],
                "broadened_captures": [],
                "audit_required": False,
            },
        },
    }


def _seed_awaiting_review_job(
    *,
    job_id: str,
    base_pipeline: dict[str, Any],
    candidate_pipeline: dict[str, Any],
    db: Database,
    cas: CASStore,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    method: str = "b1_v1",
    attempt_no: int = 1,
    adapter_is_mock: bool = True,
    rsigma_is_mock: bool = True,
) -> tuple[str, str, str]:
    """Create a job in `awaiting_review` with valid CAS proposal, gate report, receipt, and C8 HTML."""
    base_sha = cas.put_json(strip_es_pipeline_timestamps(base_pipeline))
    cand_sha = cas.put_json(strip_es_pipeline_timestamps(candidate_pipeline))
    proposal_doc = {
        "schema": "PatchProposal v1",
        "schema_version": "1.0.0",
        "job_id": job_id,
        "producer": "B1 v1 baseline" if method == "b1_v1" else "CLI manual",
        "created_at": utc_now_iso(),
        "proposal_id": f"prop-{cand_sha[7:23]}",
        "case_id": _CASE_ID,
        "kind": "patch",
        "provenance": {
            "repairer": method,
            "attempt": attempt_no,
            "model_id": None,
            "request_digest": None,
        },
        "ops": [
            {
                "op": "replace",
                "pipeline": _PIPE_ID,
                "pointer": "/processors/0",
                "processor": {
                    "set": {
                        "field": candidate_pipeline["processors"][0]["set"]["field"],
                        "value": candidate_pipeline["processors"][0]["set"]["value"],
                    }
                },
            }
        ],
        "explanation": "SECRET_UNTRUSTED_PERSUASIVE_RATIONALE_DO_NOT_SHOW",
    }
    schemas.validate("PatchProposal v1", proposal_doc)
    prop_sha = cas.put_json(proposal_doc)

    replay_sha = cas.put_json({"stub": "replay"})
    gate_report = _make_gate_report(job_id, prop_sha, cand_sha, replay_sha)
    schemas.validate("GateReport v2", gate_report)
    gate_sha = cas.put_json(gate_report)

    receipt_doc = {
        "schema": "EvidenceReceipt v1",
        "job_id": job_id,
        "attempt_no": attempt_no,
        "method": method,
        "producer": "C6 Gates",
        "created_at": utc_now_iso(),
        "base_sha256": base_sha,
        "candidate_sha256": cand_sha,
        "proposal_sha256": prop_sha,
        "gate_report_sha256": gate_sha,
        "oracle_sha256": _ORACLE_SHA,
        "environment_sha256": _ENV_SHA,
        "model_sha256": None,
        "prompt_sha256": None,
        "bundle_sha256": _BUNDLE_SHA,
    }
    schemas.validate("EvidenceReceipt v1", receipt_doc)
    receipt_sha = cas.put_json(receipt_doc)

    db.enqueue_job(
        job_id=job_id,
        stream=_STREAM,
        case_id=_CASE_ID,
        method=method,
        mode="workflow",
    )
    db.transition_job(job_id, "queued", "running", None)
    db.charge_attempt(job_id, attempt_no)
    db.record_proposal(prop_sha, job_id, attempt_no)
    db.record_receipt(receipt_sha, prop_sha)
    db.transition_job(job_id, "running", "awaiting_review", None)

    c8_report.render_c8_report(
        job_id=job_id,
        base_pipeline=base_pipeline,
        candidate_pipeline=candidate_pipeline,
        gate_report=gate_report,
        receipt=receipt_doc,
        receipt_sha256=receipt_sha,
        adapter_is_mock=adapter_is_mock,
        rsigma_is_mock=rsigma_is_mock,
        reports_dir=config.reports_dir,
    )
    return (base_sha, cand_sha, receipt_sha)


def test_c8_escape_html_bidi_and_control_chars() -> None:
    raw = '<script>alert("x")</script>\u202eRTL\u2066ISO\u200f\x00\x07\u2028\t\nOK'
    escaped = c8_report.escape_html_and_bidi(raw)
    assert "<script>" not in escaped
    assert "&lt;script&gt;" in escaped
    assert "\\u202e" in escaped
    assert "\\u2066" in escaped
    assert "\\u200f" in escaped
    assert "\\u0000" in escaped
    assert "\\u0007" in escaped
    assert "\\u2028" in escaped
    assert "\t\nOK" in escaped


def test_c8_render_csp_mock_banner_and_strips_llm_rationale(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    schemas: SchemaRegistry,
) -> None:
    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    _, _, receipt_sha = _seed_awaiting_review_job(
        job_id="job-c8-render-1",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
        adapter_is_mock=True,
        rsigma_is_mock=True,
    )
    html_text = (workbench_config.reports_dir / "job-c8-render-1.html").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in html_text
    assert "default-src &#x27;none&#x27;" in html_text
    assert "script-src &#x27;none&#x27;" in html_text
    assert "base-uri &#x27;none&#x27;" in html_text
    assert "form-action &#x27;none&#x27;" in html_text
    assert "frame-ancestors &#x27;none&#x27;" in html_text
    assert "[MOCKED]" in html_text
    assert receipt_sha in html_text
    # Persuasive C4/proposer explanation MUST NEVER appear in C8 HTML!
    assert "SECRET_UNTRUSTED_PERSUASIVE_RATIONALE_DO_NOT_SHOW" not in html_text
    assert "cisco_asa_p1" in html_text


def test_c8_approve_reject_superseded_and_revoke(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    _, base_app_sha, p0_sha = c8_report.approve_baseline(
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
    assert (workbench_config.reports_dir / f"baseline_{p0_sha[7:15]}.html").is_file()
    seeded = db.get_latest_active_activation(_STREAM)
    assert seeded is not None and seeded.seq == 1 and seeded.parser_sha256 == p0_sha

    # 1. Stale oracle -> superseded(receipt_stale)
    base_sha, _, r_stale = _seed_awaiting_review_job(
        job_id="job-stale-1",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    with pytest.raises(WorkbenchError) as exc_stale:
        c8_report.approve_receipt(
            job_id="job-stale-1",
            receipt_sha256=r_stale,
            approver="alice",
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
            current_oracle_sha256="sha256:" + "9" * 64,
            current_env_sha256=_ENV_SHA,
            current_bundle_sha256=_BUNDLE_SHA,
            live_base_sha256=base_sha,
        )
    assert exc_stale.value.reason_code == ReasonCode.RECEIPT_STALE
    j_stale = db.get_job("job-stale-1")
    assert j_stale is not None and j_stale.state == "superseded"
    assert j_stale.reason_code == "receipt_stale"

    # 2. Base drift -> superseded(receipt_changed)
    _, _, r_drift = _seed_awaiting_review_job(
        job_id="job-drift-1",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    with pytest.raises(WorkbenchError) as exc_drift:
        c8_report.approve_receipt(
            job_id="job-drift-1",
            receipt_sha256=r_drift,
            approver="alice",
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
            current_oracle_sha256=_ORACLE_SHA,
            current_env_sha256=_ENV_SHA,
            current_bundle_sha256=_BUNDLE_SHA,
            live_base_sha256="sha256:" + "a" * 64,
        )
    assert exc_drift.value.reason_code == ReasonCode.RECEIPT_CHANGED
    j_drift = db.get_job("job-drift-1")
    assert j_drift is not None and j_drift.state == "superseded"
    assert j_drift.reason_code == "receipt_changed"

    # 3. Reject job -> rejected(reason_code=None)
    _, _, _ = _seed_awaiting_review_job(
        job_id="job-reject-1",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    c8_report.reject_job(
        job_id="job-reject-1",
        operator="alice",
        reason="Insufficient specificity",
        db=db,
        outbox=outbox,
        config=workbench_config,
    )
    j_rej = db.get_job("job-reject-1")
    assert j_rej is not None and j_rej.state == "rejected" and j_rej.reason_code is None

    # 4. Revoking the ACTIVE baseline approval raises refuse_run!
    _, _, triggered = c8_report.revoke_approval(
        approval_sha256=base_app_sha,
        revoked_by="alice",
        reason="Emergency active baseline revocation",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert triggered is True
    assert outbox.get_system_alarm_state().refuse_run is True


def test_c9_t12b_readback_mismatch_reinstall_order(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
    es_read = ESReadClient(es_adapter)

    _, _, p0_sha = c8_report.approve_baseline(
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
    base_sha, _, r1 = _seed_awaiting_review_job(
        job_id="job-t12b-1",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    c8_report.approve_receipt(
        job_id="job-t12b-1",
        receipt_sha256=r1,
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        current_oracle_sha256=_ORACLE_SHA,
        current_env_sha256=_ENV_SHA,
        current_bundle_sha256=_BUNDLE_SHA,
        live_base_sha256=base_sha,
    )

    # Inject ONE-SHOT readback mismatch: activate PUT fails readback, reinstall PUT succeeds!
    es_adapter.set_readback_mismatch(True, count=1)

    with pytest.raises(WorkbenchError) as exc_info:
        c9_release.activate_job(
            job_id="job-t12b-1",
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
        )
    assert exc_info.value.reason_code == ReasonCode.READBACK_MISMATCH
    assert exc_info.value.http_status == 503

    # CRITICAL INVARIANT: jobs.state == 'activation_failed' with jobs.reason_code IS NULL!
    job = db.get_job("job-t12b-1")
    assert job is not None
    assert job.state == "activation_failed"
    assert job.reason_code is None

    # Verify exact activation sequence:
    # seq=1: baseline P0 (ok=1)
    # seq=2: activate P1 (ok=0, reason_code='readback_mismatch')
    # seq=3: reinstall P0 (ok=1, reason_code=None)
    with db.read_conn() as rconn:
        acts = rconn.execute(
            "SELECT seq, action, ok, reason_code, parser_sha256 FROM activations WHERE stream = ? ORDER BY seq ASC",
            (_STREAM,),
        ).fetchall()
    assert len(acts) == 3
    assert (acts[0]["seq"], acts[0]["action"], acts[0]["ok"], acts[0]["parser_sha256"]) == (
        1,
        "activate",
        1,
        p0_sha,
    )
    assert (acts[1]["seq"], acts[1]["action"], acts[1]["ok"], acts[1]["reason_code"]) == (
        2,
        "activate",
        0,
        "readback_mismatch",
    )
    assert (
        acts[2]["seq"],
        acts[2]["action"],
        acts[2]["ok"],
        acts[2]["reason_code"],
        acts[2]["parser_sha256"],
    ) == (3, "reinstall", 1, None, p0_sha)

    # Live sandbox-es MUST match P0 cleanly!
    live_body = es_read.get_pipeline("sandbox-es", _PIPE_ID)
    live_sha = sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(live_body)))
    assert live_sha == p0_sha


def test_c9_monotonic_outcome_alarm_restore_p2_p1_p0_manual_recovery(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    p2 = _make_pipeline("p2")
    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
    es_read = ESReadClient(es_adapter)

    # Seed P0
    _, _, p0_sha = c8_report.approve_baseline(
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

    # Activate P1
    _, p1_sha, r1 = _seed_awaiting_review_job(
        job_id="job-p1",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    _, p1_app_sha = c8_report.approve_receipt(
        job_id="job-p1",
        receipt_sha256=r1,
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        current_oracle_sha256=_ORACLE_SHA,
        current_env_sha256=_ENV_SHA,
        current_bundle_sha256=_BUNDLE_SHA,
        live_base_sha256=p0_sha,
    )
    act1 = c9_release.activate_job(
        job_id="job-p1",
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
    assert act1.ok and act1.parser_sha256 == p1_sha

    # Activate P2
    _, p2_sha, r2 = _seed_awaiting_review_job(
        job_id="job-p2",
        base_pipeline=p1,
        candidate_pipeline=p2,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    _, p2_app_sha = c8_report.approve_receipt(
        job_id="job-p2",
        receipt_sha256=r2,
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        current_oracle_sha256=_ORACLE_SHA,
        current_env_sha256=_ENV_SHA,
        current_bundle_sha256=_BUNDLE_SHA,
        live_base_sha256=p1_sha,
    )
    act2 = c9_release.activate_job(
        job_id="job-p2",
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
    assert act2.ok and act2.parser_sha256 == p2_sha

    # 1st outcome_alarm restore: P2 -> P1 (auto-revokes P2!)
    rst1 = c9_release.restore_stream(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        reason_code=ReasonCode.OUTCOME_ALARM,
        operator="ops",
        es_adapter=es_adapter,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert rst1.ok and rst1.parser_sha256 == p1_sha
    assert db.is_approval_revoked(p2_app_sha) is True

    # 2nd outcome_alarm restore: P1 -> P0 (auto-revokes P1; NEVER ping-pongs back to P2!)
    rst2 = c9_release.restore_stream(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        reason_code=ReasonCode.OUTCOME_ALARM,
        operator="ops",
        es_adapter=es_adapter,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert rst2.ok and rst2.parser_sha256 == p0_sha
    assert db.is_approval_revoked(p1_app_sha) is True

    # 3rd outcome_alarm restore: past P0 -> manual recovery required (409 REFUSE_RUN), 0 rows deleted!
    with pytest.raises(WorkbenchError) as exc_exhausted:
        c9_release.restore_stream(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            reason_code=ReasonCode.OUTCOME_ALARM,
            operator="ops",
            es_adapter=es_adapter,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
        )
    assert exc_exhausted.value.reason_code == ReasonCode.REFUSE_RUN
    assert exc_exhausted.value.http_status == 409

    with db.read_conn() as rconn:
        total_acts = int(rconn.execute("SELECT COUNT(*) FROM activations").fetchone()[0])
    assert total_acts == 5  # P0, P1, P2, restore P1, restore P0 (zero deletions!)


def test_c9_recover_interrupted_activations_all_branches(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    p_rogue = _make_pipeline("rogue")
    p0_sha = cas.put_json(p0)
    p1_sha = cas.put_json(p1)

    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p1})
    es_read = ESReadClient(es_adapter)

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

    # Branch 1: live digest == candidate -> resolves ok=1
    db.claim_activation(
        stream=_STREAM,
        job_id=None,
        approval_sha256=app0,
        parser_sha256=p1_sha,
        action="activate",
    )
    resolved1 = c9_release.recover_interrupted_activations(
        db=db,
        es_read=es_read,
        outbox=outbox,
        config=workbench_config,
        streams_to_pipelines={_STREAM: _PIPE_ID},
    )
    assert len(resolved1) == 1 and resolved1[0].ok == 1

    # Branch 2: live digest == previous -> resolves ok=0 interrupted
    es_adapter.oob_mutate_pipeline(_PIPE_ID, p1)
    db.claim_activation(
        stream=_STREAM,
        job_id=None,
        approval_sha256=app0,
        parser_sha256=p0_sha,
        action="activate",
    )
    resolved2 = c9_release.recover_interrupted_activations(
        db=db,
        es_read=es_read,
        outbox=outbox,
        config=workbench_config,
        streams_to_pipelines={_STREAM: _PIPE_ID},
    )
    assert len(resolved2) == 1 and resolved2[0].ok == 0 and resolved2[0].reason_code == "interrupted"

    # Branch 3: unknown digest -> ok=0 interrupted AND raises refuse_run!
    es_adapter.oob_mutate_pipeline(_PIPE_ID, p_rogue)
    db.claim_activation(
        stream=_STREAM,
        job_id=None,
        approval_sha256=app0,
        parser_sha256=p0_sha,
        action="activate",
    )
    resolved3 = c9_release.recover_interrupted_activations(
        db=db,
        es_read=es_read,
        outbox=outbox,
        config=workbench_config,
        streams_to_pipelines={_STREAM: _PIPE_ID},
    )
    assert len(resolved3) == 1 and resolved3[0].ok == 0
    assert outbox.get_system_alarm_state().refuse_run is True


def test_backup_snapshot_failure_alarm_and_recovery(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    c8_report.approve_baseline(
        stream=_STREAM,
        parser_pipeline=_make_pipeline("p0"),
        package_version="1.0.0",
        git_commit="abcdef123456",
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )

    fail_res = backup.create_snapshot(
        db=db,
        outbox=outbox,
        config=workbench_config,
        simulate_failure=True,
    )
    assert fail_res.ok is False
    assert fail_res.reason_code == ReasonCode.BACKUP_FAILED
    assert outbox.get_system_alarm_state().backup_failed_open is True
    assert outbox.get_system_alarm_state().refuse_run is True

    ok_res = backup.create_snapshot(db=db, outbox=outbox, config=workbench_config)
    assert ok_res.ok is True
    assert ok_res.manifest_sha256 is not None
    assert ok_res.file_count >= 3
    manifest_text = (ok_res.snapshot_dir / "MANIFEST.sha256").read_text(encoding="utf-8")
    assert "\\" not in manifest_text
    assert "jobs.sqlite" in manifest_text
    assert outbox.get_system_alarm_state().backup_failed_open is False
    assert outbox.get_system_alarm_state().refuse_run is False


def test_evidence_export_verify_py_and_tombstone_deletion(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    tmp_path: Path,
) -> None:
    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
    es_read = ESReadClient(es_adapter)

    _, _, p0_sha = c8_report.approve_baseline(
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
    _, _, r1 = _seed_awaiting_review_job(
        job_id="job-exp-1",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    c8_report.approve_receipt(
        job_id="job-exp-1",
        receipt_sha256=r1,
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        current_oracle_sha256=_ORACLE_SHA,
        current_env_sha256=_ENV_SHA,
        current_bundle_sha256=_BUNDLE_SHA,
        live_base_sha256=p0_sha,
    )
    c9_release.activate_job(
        job_id="job-exp-1",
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

    exp = evidence_export.export_job_evidence(
        job_id="job-exp-1",
        db=db,
        cas=cas,
        outbox=outbox,
        config=workbench_config,
    )
    assert exp.zip_path.is_file()
    ok, errs = evidence_export.verify_evidence_zip(exp.zip_path)
    assert ok is True and errs == []

    # Extract and execute standalone zero-dependency verify.py!
    extract_dir = tmp_path / "extracted_evidence"
    with zipfile.ZipFile(exp.zip_path, "r") as zf:
        zf.extractall(extract_dir)
    assert (extract_dir / "verify.py").is_file()
    assert (extract_dir / "reports" / "job-exp-1.html").is_file()

    proc_ok = subprocess.run(  # noqa: S603
        [sys.executable, str(extract_dir / "verify.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stderr

    # Tamper with an extracted report file -> verify.py MUST exit non-zero!
    (extract_dir / "reports" / "job-exp-1.html").write_text("tampered", encoding="utf-8")
    proc_bad = subprocess.run(  # noqa: S603
        [sys.executable, str(extract_dir / "verify.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode != 0

    # Tombstoned deletion of an expired CAS blob honors startup_check cleanly!
    expired_digest = cas.put_bytes(b"expired-re-replay-artifact")
    expired_rel = f"cas/{expired_digest[7:9]}/{expired_digest[7:]}.bin"
    del_doc, tomb_sha = evidence_export.delete_expired_artifacts(
        operator="alice",
        retention_policy="30d-retention",
        reason="Scheduled retention cleanup",
        target_items=[
            {
                "artifact_class": "rereplay_output",
                "relative_path": expired_rel,
            }
        ],
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert del_doc["schema"] == "DeletionRecord v1"
    assert cas.exists(tomb_sha) is True
    assert cas.exists(expired_digest) is False

    # startup_check passes cleanly with tombstoned blob absent!
    st = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        streams_to_pipelines={_STREAM: _PIPE_ID},
    )
    assert st.ok is True and st.refuse_run is False

    # Corrupting a live CAS blob directly fails startup_check!
    target_blob = cas.object_path(p0_sha)
    make_writable_for_cleanup(target_blob)
    target_blob.write_bytes(b"corrupted-bytes")
    st_bad = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
    )
    assert st_bad.ok is False and st_bad.refuse_run is True
    assert any("cas:corrupt:" in e for e in st_bad.errors)


def test_c9_superseded_branches_es_down_and_ack_refusals(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
    es_read = ESReadClient(es_adapter)

    _, _, p0_sha = c8_report.approve_baseline(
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

    # 1. Revoking an approved job's approval BEFORE activate -> approved -> superseded(approval_revoked)
    _, _, r1 = _seed_awaiting_review_job(
        job_id="job-rev-before-act",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    _, app1 = c8_report.approve_receipt(
        job_id="job-rev-before-act",
        receipt_sha256=r1,
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        current_oracle_sha256=_ORACLE_SHA,
        current_env_sha256=_ENV_SHA,
        current_bundle_sha256=_BUNDLE_SHA,
        live_base_sha256=p0_sha,
    )
    _, _, triggered = c8_report.revoke_approval(
        approval_sha256=app1,
        revoked_by="alice",
        reason="Revoked prior to activation",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert triggered is False  # Not active yet -> does NOT raise refuse_run!

    with pytest.raises(WorkbenchError) as exc_rev:
        c9_release.activate_job(
            job_id="job-rev-before-act",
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
        )
    assert exc_rev.value.reason_code == ReasonCode.APPROVAL_REVOKED
    j_rev = db.get_job("job-rev-before-act")
    assert j_rev is not None and j_rev.state == "superseded" and j_rev.reason_code == "approval_revoked"

    # 2. Stale lock at activation time -> approved -> superseded(receipt_stale)
    _, _, r2 = _seed_awaiting_review_job(
        job_id="job-stale-at-act",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    c8_report.approve_receipt(
        job_id="job-stale-at-act",
        receipt_sha256=r2,
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        current_oracle_sha256=_ORACLE_SHA,
        current_env_sha256=_ENV_SHA,
        current_bundle_sha256=_BUNDLE_SHA,
        live_base_sha256=p0_sha,
    )
    with pytest.raises(WorkbenchError) as exc_st:
        c9_release.activate_job(
            job_id="job-stale-at-act",
            pipeline_id=_PIPE_ID,
            es_adapter=es_adapter,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
            current_oracle_sha256=_ORACLE_SHA,
            current_env_sha256="sha256:" + "f" * 64,
            current_bundle_sha256=_BUNDLE_SHA,
        )
    assert exc_st.value.reason_code == ReasonCode.RECEIPT_STALE
    j_st = db.get_job("job-stale-at-act")
    assert j_st is not None and j_st.state == "superseded" and j_st.reason_code == "receipt_stale"

    # 3. Restore failure (readback_mismatch on restore) raises alarm -> refuse_run!
    es_adapter.set_readback_mismatch(True, count=1)
    with pytest.raises(WorkbenchError) as exc_rst_fail:
        c9_release.restore_stream(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            reason_code=ReasonCode.UNAPPROVED_WRITE,
            operator="alice",
            es_adapter=es_adapter,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
        )
    assert exc_rst_fail.value.reason_code == ReasonCode.READBACK_MISMATCH
    assert outbox.get_system_alarm_state().refuse_run is True

    # Restore cleanly now, then fail backup -> ack MUST refuse until clean backup!
    c9_release.restore_stream(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        reason_code=ReasonCode.UNAPPROVED_WRITE,
        operator="alice",
        es_adapter=es_adapter,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    backup.create_snapshot(db=db, outbox=outbox, config=workbench_config, simulate_failure=True)
    with pytest.raises(WorkbenchError) as exc_bak_ack:
        c9_release.ack_alarms(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            reason="try ack with open backup failure",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
        )
    assert exc_bak_ack.value.reason_code == ReasonCode.REFUSE_RUN


def test_startup_check_recovers_inflight_activations_and_verify_zip_negatives(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    tmp_path: Path,
) -> None:
    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    p1_sha = cas.put_json(p1)
    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p1})
    es_read = ESReadClient(es_adapter)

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
    db.claim_activation(
        stream=_STREAM,
        job_id=None,
        approval_sha256=app0,
        parser_sha256=p1_sha,
        action="activate",
    )
    st = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        streams_to_pipelines={_STREAM: _PIPE_ID},
        recover_orphans=True,
        index_templates_to_check=[_PIPE_ID],
    )
    assert st.ok is True
    assert st.recovered_activations == 1

    # Negative checks on verify_evidence_zip
    ok_missing, errs_missing = evidence_export.verify_evidence_zip(tmp_path / "missing.zip")
    assert ok_missing is False and errs_missing

    bad_zip = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("MANIFEST.sha256", "0" * 64 + "  ../evil.txt\n")
        zf.writestr("extra.txt", "surprise")
    ok_bad, errs_bad = evidence_export.verify_evidence_zip(bad_zip)
    assert ok_bad is False and len(errs_bad) >= 2

