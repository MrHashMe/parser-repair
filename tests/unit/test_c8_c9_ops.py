"""Unit tests for C8 review/approval, C9 activation/T12b/restore, backup, export & worker ops."""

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
from tests.release_fixtures import enroll_baseline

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


@pytest.fixture(autouse=True)
def _register_release_fixture(workbench_config: WorkbenchConfig) -> None:
    """Install the test package as the approved Cisco bootstrap."""
    enroll_baseline(workbench_config, _STREAM, _PIPE_ID, _make_pipeline("p0"))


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
    """Create an `awaiting_review` job with valid CAS proposal, gate report, receipt, & C8 HTML."""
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
            "SELECT seq, action, ok, reason_code, parser_sha256 "
            "FROM activations WHERE stream = ? ORDER BY seq ASC",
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

    # 3rd outcome_alarm restore: past P0 -> manual recovery (409 REFUSE_RUN), 0 rows deleted!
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
    assert (
        len(resolved2) == 1 and resolved2[0].ok == 0 and resolved2[0].reason_code == "interrupted"
    )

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

    # 1. Revoking approved job's approval BEFORE activate -> superseded(approval_revoked)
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
    assert (
        j_rev is not None
        and j_rev.state == "superseded"
        and j_rev.reason_code == "approval_revoked"
    )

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


def test_h2_ack_alarms_refuses_when_required_cas_blob_missing_without_tombstone(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _make_pipeline("p0")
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

    # Delete required baseline parser CAS blob WITHOUT writing a DeletionRecord v1 tombstone!
    blob_path = cas.object_path(p0_sha)
    make_writable_for_cleanup(blob_path)
    blob_path.unlink()
    assert not cas.exists(p0_sha)

    st = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        streams_to_pipelines={_STREAM: _PIPE_ID},
    )
    assert st.ok is False and st.refuse_run is True
    assert any("cas:missing:" in e for e in st.errors)

    # Even after a clean backup snapshot, ack_alarms MUST refuse to clear refuse_run!
    backup.create_snapshot(db=db, outbox=outbox, config=workbench_config)
    with pytest.raises(WorkbenchError) as exc_ack:
        c9_release.ack_alarms(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            reason="Attempt ack while required CAS blob missing",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
        )
    assert exc_ack.value.reason_code == ReasonCode.REFUSE_RUN
    assert outbox.get_system_alarm_state().refuse_run is True


def test_h3_activate_job_commits_superseded_on_concurrent_revocation(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from parser_repair.core import reconcile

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
        job_id="job-h3-race",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    _, app_sha = c8_report.approve_receipt(
        job_id="job-h3-race",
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

    # Inject concurrent revocation right during pre-activation reconcile.check_stream()
    orig_check = reconcile.check_stream
    revoked_once = {"done": False}

    def _racing_check_stream(**kwargs: Any) -> reconcile.ReconcileResult:
        res = orig_check(**kwargs)
        if not revoked_once["done"]:
            revoked_once["done"] = True
            # In-thread fault injection while activate_job already holds activation.lock;
            # pass acquire_lock=False to exercise TX 1's defense-in-depth revocation guard.
            c8_report.revoke_approval(
                approval_sha256=app_sha,
                revoked_by="secops",
                reason="Concurrent revocation during reconcile",
                db=db,
                cas=cas,
                outbox=outbox,
                schemas=schemas,
                config=workbench_config,
                acquire_lock=False,
            )
        return res

    monkeypatch.setattr(reconcile, "check_stream", _racing_check_stream)

    with pytest.raises(WorkbenchError) as exc_rev:
        c9_release.activate_job(
            job_id="job-h3-race",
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

    # CRITICAL H3 INVARIANT: DB transaction MUST have committed superseded/approval_revoked!
    j = db.get_job("job-h3-race")
    assert j is not None
    assert j.state == "superseded"
    assert j.reason_code == ReasonCode.APPROVAL_REVOKED.value
    sup_recs = [
        r
        for r in outbox.iter_records()
        if r.get("job_id") == "job-h3-race" and r.get("step") == "activation_superseded"
    ]
    assert len(sup_recs) == 1
    assert sup_recs[0]["reason_code"] == "approval_revoked"


def test_m6_startup_check_es_unreachable_orphan_jobs_and_lock_errors(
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
    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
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

    # 1. Seed approved job + in-flight activation FIRST, then create orphan running job!
    _, _, r_act = _seed_awaiting_review_job(
        job_id="job-orphan-act",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    _, app_act = c8_report.approve_receipt(
        job_id="job-orphan-act",
        receipt_sha256=r_act,
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        current_oracle_sha256=_ORACLE_SHA,
        current_env_sha256=_ENV_SHA,
        current_bundle_sha256=_BUNDLE_SHA,
        live_base_sha256=cas.put_json(p0),
    )
    db.claim_activation(
        stream=_STREAM,
        job_id="job-orphan-act",
        approval_sha256=app_act,
        parser_sha256=p1_sha,
        action="activate",
    )
    db.enqueue_job(
        job_id="job-orphan-run",
        stream=_STREAM,
        case_id=_CASE_ID,
        method="c4",
        mode="workflow",
    )
    db.transition_job("job-orphan-run", "queued", "running", None)

    es_adapter.set_stopped("sandbox-es", True)
    st_down = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        streams_to_pipelines={_STREAM: _PIPE_ID},
        recover_orphans=True,
    )
    assert st_down.ok is False
    assert st_down.refuse_run is True
    assert "job-orphan-run" in st_down.recovered_jobs
    assert st_down.recovered_activations == 1
    j_run = db.get_job("job-orphan-run")
    assert j_run is not None and j_run.state == "failed" and j_run.reason_code == "interrupted"
    j_act = db.get_job("job-orphan-act")
    assert j_act is not None and j_act.state == "activation_failed" and j_act.reason_code is None
    # Verify alarm_raised emitted with refuse_run=True when ES was unreachable!
    alarm_recs = [
        r
        for r in outbox.iter_records()
        if r.get("job_id") == "job-orphan-act" and r.get("step") == "alarm_raised"
    ]
    assert len(alarm_recs) == 1
    assert alarm_recs[0]["metrics"]["refuse_run"] is True

    # 2. In-flight activation when ES is UP and live matches P0 -> interrupted without alarm
    es_adapter.set_stopped("sandbox-es", False)
    db.claim_activation(
        stream=_STREAM,
        job_id=None,
        approval_sha256=app0,
        parser_sha256=p1_sha,
        action="activate",
    )
    st_prev = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        streams_to_pipelines={_STREAM: _PIPE_ID},
        recover_orphans=True,
    )
    assert st_prev.recovered_activations == 1

    # 3. Lock-file error branches (missing & corrupt env.lock.json / model.lock.json)
    bad_cfg_dir = tmp_path / "bad_configs"
    bad_cfg_dir.mkdir()
    bad_cfg = WorkbenchConfig(
        project_root=workbench_config.project_root,
        specs_dir=workbench_config.specs_dir,
        configs_dir=bad_cfg_dir,
        var_dir=workbench_config.var_dir,
    )
    st_locks = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=bad_cfg,
        recover_orphans=False,
    )
    assert any("missing_lock:env.lock.json" in e for e in st_locks.errors)
    assert any("missing_lock:model.lock.json" in e for e in st_locks.errors)

    (bad_cfg_dir / "env.lock.json").write_text("{corrupt", encoding="utf-8")
    (bad_cfg_dir / "model.lock.json").write_text('{"profiles": "bad"}', encoding="utf-8")
    st_corrupt = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=bad_cfg,
        recover_orphans=False,
    )
    assert any("corrupt_env_lock_json" in e for e in st_corrupt.errors)
    assert any("invalid_model_lock_schema" in e for e in st_corrupt.errors)


def test_c9_error_branches_c7_alarm_and_double_readback_reinstall_failure(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    p2 = _make_pipeline("p2")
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

    # 1. Missing job (404) & non-approved state (409)
    with pytest.raises(WorkbenchError) as e404:
        c9_release.activate_job(
            job_id="job-does-not-exist",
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
    assert e404.value.http_status == 404

    _, _, r_wait = _seed_awaiting_review_job(
        job_id="job-still-waiting",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    with pytest.raises(WorkbenchError) as e409:
        c9_release.activate_job(
            job_id="job-still-waiting",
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
    assert e409.value.http_status == 409

    # 2. Approved job with missing approval row -> supersedes approval_revoked
    db.transition_job("job-still-waiting", "awaiting_review", "approved", None)
    with pytest.raises(WorkbenchError) as e_no_app:
        c9_release.activate_job(
            job_id="job-still-waiting",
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
    assert e_no_app.value.reason_code == ReasonCode.APPROVAL_REVOKED
    assert db.get_job("job-still-waiting").state == "superseded"  # type: ignore[union-attr]

    # 3. Approved job whose latest receipt mismatches/appears voided -> supersedes receipt_changed
    _, _, r_void = _seed_awaiting_review_job(
        job_id="job-voided-rec",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    c8_report.approve_receipt(
        job_id="job-voided-rec",
        receipt_sha256=r_void,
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
    orig_get_latest = db.get_latest_receipt_for_job
    monkeypatch.setattr(
        db,
        "get_latest_receipt_for_job",
        lambda jid, conn=None: (
            {"receipt_sha256": r_void, "voided_at": "2026-11-23T00:00:00Z"}
            if jid == "job-voided-rec"
            else orig_get_latest(jid, conn=conn)
        ),
    )
    with pytest.raises(WorkbenchError) as e_void:
        c9_release.activate_job(
            job_id="job-voided-rec",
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
    monkeypatch.setattr(db, "get_latest_receipt_for_job", orig_get_latest)
    assert e_void.value.reason_code == ReasonCode.RECEIPT_CHANGED

    # 4. Activate P1 with mismatching expected_old_events -> C7 replay raises outcome_alarm!
    _, p1_sha, r_p1 = _seed_awaiting_review_job(
        job_id="job-c7-alarm",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    c8_report.approve_receipt(
        job_id="job-c7-alarm",
        receipt_sha256=r_p1,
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
    bad_old = [
        {
            "event_id": "a" * 64,
            "message": "legacy line",
            "expected": {"event": {"module": "EXPECTED_MISMATCH"}},
        }
    ]
    act_c7 = c9_release.activate_job(
        job_id="job-c7-alarm",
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
        expected_old_events=bad_old,
        run_backup=False,
    )
    assert act_c7.ok is True
    assert any(
        r.get("step") == "alarm_raised" and r.get("reason_code") == "outcome_alarm"
        for r in outbox.iter_records()
    )
    # Ack the C7 outcome_alarm (live sandbox-es matches P1 cleanly) so we can test next branches
    c9_release.ack_alarms(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        reason="Cleared C7 smoke alarm",
        operator="alice",
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        config=workbench_config,
    )

    # 5. Live base drift (approved against P0 while P1 is active) -> superseded(receipt_changed)
    _, _, r_stale_base = _seed_awaiting_review_job(
        job_id="job-base-drift-c9",
        base_pipeline=p0,
        candidate_pipeline=p2,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    c8_report.approve_receipt(
        job_id="job-base-drift-c9",
        receipt_sha256=r_stale_base,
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
    with pytest.raises(WorkbenchError) as e_bd:
        c9_release.activate_job(
            job_id="job-base-drift-c9",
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
    assert e_bd.value.reason_code == ReasonCode.RECEIPT_CHANGED

    # 6. Double readback mismatch (activate AND reinstall fail readback) -> raises refuse_run!
    _, _, r_p2 = _seed_awaiting_review_job(
        job_id="job-double-rb-fail",
        base_pipeline=p1,
        candidate_pipeline=p2,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    c8_report.approve_receipt(
        job_id="job-double-rb-fail",
        receipt_sha256=r_p2,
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
    es_adapter.set_readback_mismatch(True, count=2)
    with pytest.raises(WorkbenchError) as e_rb2:
        c9_release.activate_job(
            job_id="job-double-rb-fail",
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
    assert e_rb2.value.reason_code == ReasonCode.READBACK_MISMATCH
    assert outbox.get_system_alarm_state().refuse_run is True

    # 7. Validation checks on restore_stream & ack_alarms
    with pytest.raises(WorkbenchError) as e_bad_rc:
        c9_release.restore_stream(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            reason_code=ReasonCode.ES_ERROR,
            operator="alice",
            es_adapter=es_adapter,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
        )
    assert e_bad_rc.value.http_status == 422

    with pytest.raises(WorkbenchError) as e_empty_op:
        c9_release.restore_stream(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            reason_code=ReasonCode.UNAPPROVED_WRITE,
            operator="   ",
            es_adapter=es_adapter,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
        )
    assert e_empty_op.value.http_status == 422

    with pytest.raises(WorkbenchError) as e_unseeded:
        c9_release.restore_stream(
            stream="unknown-stream",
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
    assert e_unseeded.value.reason_code == ReasonCode.REFUSE_RUN

    with pytest.raises(WorkbenchError) as e_ack_empty:
        c9_release.ack_alarms(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            reason="",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
        )
    assert e_ack_empty.value.http_status == 422


def test_worker_h4_search_vs_heldout_l2_metrics_and_error_branches(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    import json

    from parser_repair.adapters.llm_mock import MockLLMAdapter
    from parser_repair.core import c2_store
    from parser_repair.core.rsigma_runner import RSigmaRunner
    from parser_repair.core.worker import OfflineTokenizerAdapter, RepairWorker

    # 1. OfflineTokenizerAdapter methods
    off = OfflineTokenizerAdapter()
    assert off.health() is True and off.verify_pid_liveness() is True
    assert off.tokenize("hello world") >= 1
    with pytest.raises(WorkbenchError) as e_off:
        off.chat_completions({}, timeout_s=5.0)
    assert e_off.value.reason_code == ReasonCode.ILLEGAL_TRANSITION

    case01_path = (
        project_root
        / "configs"
        / "fixtures"
        / "benchmark_cases"
        / "case_01_asa_302013_ftd_prefix.json"
    )
    case01 = json.loads(case01_path.read_text(encoding="utf-8"))
    es = MockESAdapter(
        initial_pipelines={case01["base_pipeline"]: case01["base_pipeline_body"]},
        index_mappings={case01["index_name"]: case01["index_mapping"]},
    )
    es_read = ESReadClient(es)
    rsigma = RSigmaRunner()

    bundle = c2_store.create_case_bundle(
        case_id=case01["case_id"],
        stream=case01["stream"],
        base_pipeline=case01["base_pipeline"],
        base_pipeline_body=case01["base_pipeline_body"],
        incident_sha256=case01["incident_sha256"],
        failing_events=case01["shown_failing"] + case01["heldout_lines"],
        passing_events=case01["old_events"],
        old_events=case01["old_events"],
        oracle=case01["oracle"],
        index_mapping=case01["index_mapping"],
        sigma_rules_path=case01["sigma_rules_path"],
        config=workbench_config,
        cas=cas,
    )

    # 2. Empty queue & 404/409 guards on run_once, run_job_by_id, re_attempt
    base_worker = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es,
        es_read=es_read,
        llm=MockLLMAdapter(scenario="valid_asa_patch"),
        rsigma=rsigma,
    )
    assert base_worker.run_once() is None
    assert base_worker.run_forever(max_jobs=1) == 0
    with pytest.raises(WorkbenchError) as e_j404:
        base_worker.run_job_by_id("job-nonexistent")
    assert e_j404.value.http_status == 404
    with pytest.raises(WorkbenchError) as e_re404:
        base_worker.re_attempt("job-nonexistent")
    assert e_re404.value.http_status == 404

    # 3. H4: Attempt 1 fails search_pass -> feedback carries `gate_g2_failed` to Attempt 2 -> ok!
    bad_grok_patch = json.dumps(
        {
            "schema_version": "1.0.0",
            "kind": "patch",
            "ops": [
                {
                    "op": "replace",
                    "pipeline": case01["base_pipeline"],
                    "pointer": "/processors/0",
                    "processor": {
                        "grok": {
                            "field": "message",
                            "patterns": ["^NEVER_MATCHES_ANYTHING$"],
                        }
                    },
                }
            ],
            "explanation": "Wrong grok on attempt 1",
        }
    ).encode("utf-8")

    class _FailSearchThenSolveLLM(MockLLMAdapter):
        def __init__(self) -> None:
            super().__init__(scenario="valid_asa_patch")
            self.seen_requests: list[dict[str, Any]] = []

        def chat_completions(
            self,
            request_payload: dict[str, Any],
            *,
            timeout_s: float,
            max_read_bytes: int = 65536,
        ) -> Any:
            self.seen_requests.append(request_payload)
            if len(self.seen_requests) == 1:
                return self._wrap_result(
                    bad_grok_patch,
                    prompt_tokens=100,
                    prefill_ms=0.2,
                    decode_ms=0.3,
                )
            return super().chat_completions(
                request_payload,
                timeout_s=timeout_s,
                max_read_bytes=max_read_bytes,
            )

    llm_retry = _FailSearchThenSolveLLM()
    w_retry = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es,
        es_read=es_read,
        llm=llm_retry,
        rsigma=rsigma,
    )
    db.enqueue_job(
        job_id="job-h4-search-retry",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="c4",
        mode="benchmark",
    )
    done_retry = w_retry.run_job_by_id("job-h4-search-retry")
    assert done_retry.state == "awaiting_review"
    assert db.count_job_attempts("job-h4-search-retry") == 2
    assert len(llm_retry.seen_requests) == 2
    attempt2_user_msg = llm_retry.seen_requests[1]["messages"][1]["content"]
    assert "gate_g1_failed" in attempt2_user_msg or "gate_g2_failed" in attempt2_user_msg

    # 4. H4: search_pass passes attempt 1, held_out FAILS -> ZERO retries (1 attempt charged!)
    ho_fail_oracle = json.loads(json.dumps(bundle.oracle))
    ho_fail_lines = []
    for h in bundle.heldout_lines:
        bad_exp = json.loads(json.dumps(h["expected"]))
        bad_exp["event"]["code"] = "999999"
        ho_fail_lines.append({**h, "expected": bad_exp})
        if h["event_id"] in ho_fail_oracle.get("expected_by_event_id", {}):
            ho_fail_oracle["expected_by_event_id"][h["event_id"]] = bad_exp
    ho_fail_bundle = c2_store.CaseBundle.from_dict(
        {
            **bundle.to_dict(),
            "case_id": "case-aaaa111122223333",
            "oracle": ho_fail_oracle,
            "heldout_lines": ho_fail_lines,
        }
    )
    (workbench_config.cases_dir / f"{ho_fail_bundle.case_id}.json").write_text(
        json.dumps(ho_fail_bundle.to_dict(), indent=2),
        encoding="utf-8",
    )
    db.enqueue_job(
        job_id="job-h4-ho-no-retry",
        stream=bundle.stream,
        case_id=ho_fail_bundle.case_id,
        method="c4",
        mode="benchmark",
    )
    ho_fail_done = base_worker.run_job_by_id("job-h4-ho-no-retry")
    assert ho_fail_done.state == "gates_failed"
    assert ho_fail_done.reason_code is None
    assert (
        db.count_job_attempts("job-h4-ho-no-retry") == 1
    )  # Strictly NO retry on held_out failure!

    # 5. L2: 3 exhausted attempts preserve c4_prefill_ms, c4_decode_ms, tokens & cas_digests!
    w_redos = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es,
        es_read=es_read,
        llm=MockLLMAdapter(scenario="dynamic_redos"),
        rsigma=rsigma,
    )
    db.enqueue_job(
        job_id="job-l2-exhaust",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="c4",
        mode="benchmark",
    )
    l2_done = w_redos.run_job_by_id("job-l2-exhaust")
    assert l2_done.state == "gates_failed"
    assert db.count_job_attempts("job-l2-exhaust") == 3
    final_l2_rec = [
        r
        for r in outbox.iter_records()
        if r.get("job_id") == "job-l2-exhaust" and r.get("step") == "gates_failed"
    ][-1]
    assert final_l2_rec["timings_ms"]["c4_prefill_ms"] is not None
    assert final_l2_rec["timings_ms"]["c4_decode_ms"] is not None
    assert final_l2_rec["tokens"] is not None and final_l2_rec["tokens"]["total_tokens"] > 0
    assert len(final_l2_rec["cas_digests"]) >= 3

    # 6. Manual missing patch, C5-rejected manual patch, manual abstain, and inconclusive held-out!
    db.enqueue_job(
        job_id="job-man-missing",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="manual",
        mode="workflow",
    )
    assert base_worker.run_job_by_id("job-man-missing").reason_code == "dependency_error"

    db.enqueue_job(
        job_id="job-man-bad",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="manual",
        mode="workflow",
    )
    assert (
        base_worker.run_job_by_id("job-man-bad", manual_patch_bytes=b"NOT JSON").state
        == "gates_failed"
    )

    man_abs = json.dumps(
        {
            "schema_version": "1.0.0",
            "kind": "abstain",
            "abstention_reason": {"code": "other", "text": "manual abstain"},
        }
    ).encode("utf-8")
    db.enqueue_job(
        job_id="job-man-abstain",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="manual",
        mode="workflow",
    )
    assert (
        base_worker.run_job_by_id("job-man-abstain", manual_patch_bytes=man_abs).state
        == "abstained"
    )

    # Inconclusive held-out (< 3 distinct heldout lines) -> failed(inconclusive)
    inc_bundle = c2_store.CaseBundle.from_dict(
        {
            **bundle.to_dict(),
            "case_id": "case-bbbb111122223333",
            "heldout_lines": bundle.heldout_lines[:1],
        }
    )
    (workbench_config.cases_dir / f"{inc_bundle.case_id}.json").write_text(
        json.dumps(inc_bundle.to_dict(), indent=2),
        encoding="utf-8",
    )
    db.enqueue_job(
        job_id="job-inc-c4",
        stream=bundle.stream,
        case_id=inc_bundle.case_id,
        method="c4",
        mode="benchmark",
    )
    inc_done = base_worker.run_job_by_id("job-inc-c4")
    assert inc_done.state == "failed" and inc_done.reason_code == "inconclusive"

    # Missing case bundle on disk -> failed(dependency_error)
    db.enqueue_job(
        job_id="job-c2-miss",
        stream=bundle.stream,
        case_id="case-9999999999999999",
        method="c4",
        mode="benchmark",
    )
    assert base_worker.run_job_by_id("job-c2-miss").reason_code == "dependency_error"

    # B1 v1 abstain on case_15 (needs_script)
    case15 = json.loads(
        (
            project_root
            / "configs"
            / "fixtures"
            / "benchmark_cases"
            / "case_15_asa_needs_script_abstain.json"
        ).read_text(encoding="utf-8")
    )
    es.seed_pipeline("eval-es", case15["base_pipeline"], case15["base_pipeline_body"])
    es.set_index_mapping(case15["index_name"], case15["index_mapping"])
    c15_bundle = c2_store.create_case_bundle(
        case_id=case15["case_id"],
        stream=case15["stream"],
        base_pipeline=case15["base_pipeline"],
        base_pipeline_body=case15["base_pipeline_body"],
        incident_sha256=case15["incident_sha256"],
        failing_events=case15["shown_failing"] + case15["heldout_lines"],
        passing_events=case15["old_events"],
        old_events=case15["old_events"],
        oracle=case15["oracle"],
        index_mapping=case15["index_mapping"],
        sigma_rules_path=case15["sigma_rules_path"],
        config=workbench_config,
        cas=cas,
    )
    db.enqueue_job(
        job_id="job-b1-abs",
        stream=c15_bundle.stream,
        case_id=c15_bundle.case_id,
        method="b1_v1",
        mode="benchmark",
    )
    assert base_worker.run_job_by_id("job-b1-abs").state == "abstained"

    # 7. re_attempt wrong state (409), attempt cap 3/3 (409), C3/C6 ES-down, & refuse_run block
    with pytest.raises(WorkbenchError) as e_re_state:
        base_worker.re_attempt("job-b1-abs")
    assert e_re_state.value.http_status == 409

    # Exhaust re_attempt on job-h4-search-retry (at 2/3 -> 3/3 succeeds, then 4th fails 409!)
    re3 = base_worker.re_attempt("job-h4-search-retry")
    assert re3.state == "awaiting_review" and db.count_job_attempts("job-h4-search-retry") == 3
    with pytest.raises(WorkbenchError) as e_re_cap:
        base_worker.re_attempt("job-h4-search-retry")
    assert e_re_cap.value.http_status == 409

    # C3 failure when eval-es is stopped
    es.set_stopped("eval-es", True)
    db.enqueue_job(
        job_id="job-c3-down",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="c4",
        mode="benchmark",
    )
    c3_down = base_worker.run_job_by_id("job-c3-down")
    assert c3_down.state == "failed" and c3_down.reason_code == "dependency_error"
    es.set_stopped("eval-es", False)

    # C4 tokenize failure when LLM is stopped
    w_down_llm = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es,
        es_read=es_read,
        llm=MockLLMAdapter(scenario="down"),
        rsigma=rsigma,
    )
    db.enqueue_job(
        job_id="job-tok-down",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="c4",
        mode="benchmark",
    )
    tok_down = w_down_llm.run_job_by_id("job-tok-down")
    assert tok_down.state == "failed" and tok_down.reason_code == "dependency_error"

    # C8 approve_receipt negative branches (missing job 404, wrong state 409, empty approver 422)
    with pytest.raises(WorkbenchError) as e_c8_404:
        c8_report.approve_receipt(
            job_id="job-nope",
            receipt_sha256="sha256:" + "0" * 64,
            approver="alice",
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
            current_oracle_sha256=_ORACLE_SHA,
            current_env_sha256=_ENV_SHA,
            current_bundle_sha256=_BUNDLE_SHA,
            live_base_sha256="sha256:" + "0" * 64,
        )
    assert e_c8_404.value.http_status == 404

    with pytest.raises(WorkbenchError) as e_c8_mismatch:
        c8_report.approve_receipt(
            job_id="job-h4-search-retry",
            receipt_sha256="sha256:" + "0" * 64,
            approver="alice",
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
            current_oracle_sha256=_ORACLE_SHA,
            current_env_sha256=_ENV_SHA,
            current_bundle_sha256=_BUNDLE_SHA,
            live_base_sha256="sha256:" + "0" * 64,
        )
    assert e_c8_mismatch.value.http_status == 409
    assert e_c8_mismatch.value.reason_code == ReasonCode.RECEIPT_CHANGED

    with pytest.raises(WorkbenchError) as e_c8_state:
        c8_report.approve_receipt(
            job_id="job-b1-abs",
            receipt_sha256="sha256:" + "0" * 64,
            approver="alice",
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
            current_oracle_sha256=_ORACLE_SHA,
            current_env_sha256=_ENV_SHA,
            current_bundle_sha256=_BUNDLE_SHA,
            live_base_sha256="sha256:" + "0" * 64,
        )
    assert e_c8_state.value.http_status == 409


def test_l4_env_lock_docker_cacert_and_config_mock_llm_host(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    from parser_repair.adapters.es_docker import DockerESAdapter

    env_lock = json.loads((project_root / "configs" / "env.lock.json").read_text(encoding="utf-8"))
    assert env_lock["tier2_mac_pending"] is True

    # DockerESAdapter passes --cacert instead of -k when ca_cert_path is configured
    captured: list[list[str]] = []
    monkeypatch.setattr(
        "shutil.which", lambda name: "/usr/bin/docker" if name == "docker" else None
    )

    def _fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        captured.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, b'{"status":"green"}\n200\n', b"")

    monkeypatch.setattr("subprocess.run", _fake_run)
    es_tls = DockerESAdapter(
        "eval-es",
        "sandbox-es",
        ca_cert_path="/usr/share/elasticsearch/config/certs/http_ca.crt",
    )
    assert es_tls.health("eval-es") is True
    assert "--cacert" in captured[-1]
    assert "/usr/share/elasticsearch/config/certs/http_ca.crt" in captured[-1]
    assert "-k" not in captured[-1]

    # Config: mock-llm allowed ONLY in mock mode; rejected in live mode; external rejected
    cfg_mock = WorkbenchConfig(
        project_root=project_root,
        var_dir=tmp_path / "var_m",
        adapter_mode="mock",
        llm_base_url="http://mock-llm:8080",
    )
    assert cfg_mock.llm_base_url == "http://mock-llm:8080"

    with pytest.raises(ValueError, match="loopback"):
        WorkbenchConfig(
            project_root=project_root,
            var_dir=tmp_path / "var_l",
            adapter_mode="live",
            llm_base_url="http://mock-llm:8080",
        )

    with pytest.raises(ValueError, match="loopback"):
        WorkbenchConfig(
            project_root=project_root,
            var_dir=tmp_path / "var_e",
            adapter_mode="mock",
            llm_base_url="http://example.com:8080",
        )

    # WORKBENCH_VAR_DIR & ES_CA_CERT_PATH env propagation
    custom_var = tmp_path / "env_var"
    monkeypatch.setenv("WORKBENCH_VAR_DIR", str(custom_var))
    monkeypatch.setenv("ES_CA_CERT_PATH", "/certs/es-ca.crt")
    cfg_env = WorkbenchConfig.from_env(project_root=project_root)
    assert cfg_env.var_dir == custom_var
    assert cfg_env.es_ca_cert_path == "/certs/es-ca.crt"


def test_worker_and_evidence_export_error_branches_coverage(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    from parser_repair.adapters.llm_mock import MockLLMAdapter
    from parser_repair.core import c2_store, c6_c7_gates
    from parser_repair.core.rsigma_runner import RSigmaRunner
    from parser_repair.core.worker import RepairWorker, _load_model_profile, _load_system_prompt

    # 1. Worker fallback loaders when lock/prompt files are absent
    empty_cfg_dir = tmp_path / "empty_cfg"
    empty_cfg_dir.mkdir()
    fallback_cfg = WorkbenchConfig(
        project_root=project_root,
        specs_dir=workbench_config.specs_dir,
        configs_dir=empty_cfg_dir,
        var_dir=workbench_config.var_dir,
    )
    assert _load_model_profile(fallback_cfg)["model_id"] == "Qwen3.8-27B-Q4_K_M"
    prompt_txt, prompt_sha = _load_system_prompt(fallback_cfg)
    assert "ingest pipeline" in prompt_txt and prompt_sha.startswith("sha256:")

    case01_path = (
        project_root
        / "configs"
        / "fixtures"
        / "benchmark_cases"
        / "case_01_asa_302013_ftd_prefix.json"
    )
    case01 = json.loads(case01_path.read_text(encoding="utf-8"))
    es = MockESAdapter(
        initial_pipelines={case01["base_pipeline"]: case01["base_pipeline_body"]},
        index_mappings={case01["index_name"]: case01["index_mapping"]},
    )
    es_read = ESReadClient(es)
    rsigma = RSigmaRunner()

    bundle = c2_store.create_case_bundle(
        case_id=case01["case_id"],
        stream=case01["stream"],
        base_pipeline=case01["base_pipeline"],
        base_pipeline_body=case01["base_pipeline_body"],
        incident_sha256=case01["incident_sha256"],
        failing_events=case01["shown_failing"] + case01["heldout_lines"],
        passing_events=case01["old_events"],
        old_events=case01["old_events"],
        oracle=case01["oracle"],
        index_mapping=case01["index_mapping"],
        sigma_rules_path=case01["sigma_rules_path"],
        config=workbench_config,
        cas=cas,
    )
    worker = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es,
        es_read=es_read,
        llm=MockLLMAdapter(scenario="valid_asa_patch"),
        rsigma=rsigma,
    )

    # 2. Bundle with base_pipeline_body=None & missing from CAS -> fetches from eval-es
    no_body_dict = {
        **bundle.to_dict(),
        "case_id": "case-cccc111122223333",
        "base_sha256": "sha256:" + "d" * 64,
    }
    no_body_dict.pop("base_pipeline_body", None)
    (workbench_config.cases_dir / "case-cccc111122223333.json").write_text(
        json.dumps(no_body_dict),
        encoding="utf-8",
    )
    es.set_stopped("eval-es", True)
    db.enqueue_job(
        job_id="job-base-es-fail",
        stream=bundle.stream,
        case_id="case-cccc111122223333",
        method="c4",
        mode="benchmark",
    )
    assert worker.run_job_by_id("job-base-es-fail").reason_code == "dependency_error"
    es.set_stopped("eval-es", False)

    # 3. C6 dependency error during search_pass, held_out, manual single-eval, and B1 search!
    orig_eval = c6_c7_gates.evaluate_candidate

    def _boom_search(**kw: Any) -> Any:
        if kw.get("scope") == "search_pass":
            raise WorkbenchError(ReasonCode.DEPENDENCY_ERROR, "C6 search ES error", http_status=503)
        return orig_eval(**kw)

    monkeypatch.setattr(c6_c7_gates, "evaluate_candidate", _boom_search)
    db.enqueue_job(
        job_id="job-c6-srch-err",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="c4",
        mode="benchmark",
    )
    assert worker.run_job_by_id("job-c6-srch-err").reason_code == "dependency_error"

    def _boom_held(**kw: Any) -> Any:
        if kw.get("scope") == "held_out":
            raise WorkbenchError(ReasonCode.DEPENDENCY_ERROR, "C6 held ES error", http_status=503)
        return orig_eval(**kw)

    monkeypatch.setattr(c6_c7_gates, "evaluate_candidate", _boom_held)
    db.enqueue_job(
        job_id="job-c6-held-err",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="c4",
        mode="benchmark",
    )
    assert worker.run_job_by_id("job-c6-held-err").reason_code == "dependency_error"

    # Manual single-eval C6 error, manual gates_failed, and manual inconclusive
    valid_manual_patch = json.dumps(
        {
            "schema_version": "1.0.0",
            "kind": "patch",
            "ops": [
                {
                    "op": "replace",
                    "pipeline": bundle.base_pipeline,
                    "pointer": "/processors/0",
                    "processor": {"grok": {"field": "message", "patterns": ["^NO_MATCH$"]}},
                }
            ],
            "explanation": "Manual non-matching grok",
        }
    ).encode("utf-8")
    db.enqueue_job(
        job_id="job-man-c6-err",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="manual",
        mode="workflow",
    )
    assert (
        worker.run_job_by_id("job-man-c6-err", manual_patch_bytes=valid_manual_patch).reason_code
        == "dependency_error"
    )

    monkeypatch.setattr(c6_c7_gates, "evaluate_candidate", orig_eval)
    db.enqueue_job(
        job_id="job-man-gfail",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="manual",
        mode="workflow",
    )
    assert (
        worker.run_job_by_id("job-man-gfail", manual_patch_bytes=valid_manual_patch).state
        == "gates_failed"
    )

    # Manual inconclusive (< 3 distinct heldout lines)
    inc_dict = {
        **bundle.to_dict(),
        "case_id": "case-dddd111122223333",
        "heldout_lines": bundle.heldout_lines[:1],
    }
    (workbench_config.cases_dir / "case-dddd111122223333.json").write_text(
        json.dumps(inc_dict), encoding="utf-8"
    )
    db.enqueue_job(
        job_id="job-man-inc",
        stream=bundle.stream,
        case_id="case-dddd111122223333",
        method="manual",
        mode="workflow",
    )
    assert (
        worker.run_job_by_id("job-man-inc", manual_patch_bytes=valid_manual_patch).reason_code
        == "inconclusive"
    )

    # 4. evidence_export negative branches: bad zip, missing manifest, digest mismatch, delete
    corrupt_zip = tmp_path / "corrupt.zip"
    corrupt_zip.write_bytes(b"not-a-zip-file")
    ok_cor, errs_cor = evidence_export.verify_evidence_zip(corrupt_zip)
    assert ok_cor is False and errs_cor

    no_mf_zip = tmp_path / "no_mf.zip"
    with zipfile.ZipFile(no_mf_zip, "w") as zf:
        zf.writestr("hello.txt", "world")
    ok_nomf, errs_nomf = evidence_export.verify_evidence_zip(no_mf_zip)
    assert ok_nomf is False and any("MANIFEST" in e for e in errs_nomf)

    bad_hash_zip = tmp_path / "bad_hash.zip"
    with zipfile.ZipFile(bad_hash_zip, "w") as zf:
        zf.writestr("MANIFEST.sha256", f"{'0' * 64}  data.txt\n{'f' * 64}  missing.txt\n")
        zf.writestr("data.txt", "actual")
    ok_bh, errs_bh = evidence_export.verify_evidence_zip(bad_hash_zip)
    assert ok_bh is False and len(errs_bh) >= 2

    # delete_expired_artifacts validation (empty items, missing relpath, escape, sha, absent)
    for bad_items in (
        [],
        [{"artifact_class": "processed_cas", "relative_path": ""}],
        [{"artifact_class": "processed_cas", "relative_path": "../outside.txt"}],
        [{"artifact_class": "processed_cas", "relative_path": "cas/aa/missing.bin"}],
    ):
        with pytest.raises(WorkbenchError) as e_del:
            evidence_export.delete_expired_artifacts(
                operator="alice",
                retention_policy="30d",
                reason="validation test",
                target_items=bad_items,
                db=db,
                cas=cas,
                outbox=outbox,
                schemas=schemas,
                config=workbench_config,
            )
        assert e_del.value.http_status == 422

    # Absent file WITH valid sha256 succeeds as retroactive tombstone; mismatched sha256 fails 422!
    live_blob = cas.put_bytes(b"mismatch-check-bytes")
    live_rel = f"cas/{live_blob[7:9]}/{live_blob[7:]}.bin"
    with pytest.raises(WorkbenchError) as e_sha:
        evidence_export.delete_expired_artifacts(
            operator="alice",
            retention_policy="30d",
            reason="bad sha test",
            target_items=[
                {
                    "artifact_class": "processed_cas",
                    "relative_path": live_rel,
                    "sha256": "sha256:" + "0" * 64,
                }
            ],
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
        )
    assert e_sha.value.http_status == 422

    retro_doc, _ = evidence_export.delete_expired_artifacts(
        operator="alice",
        retention_policy="30d",
        reason="retroactive tombstone",
        target_items=[
            {
                "artifact_class": "processed_cas",
                "relative_path": "cas/aa/" + "a" * 64 + ".bin",
                "sha256": "sha256:" + "a" * 64,
            }
        ],
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert len(retro_doc["deleted_items"]) == 1


def test_c9_multi_stream_ack_alarms_blocks_refuse_run_bypass(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    """Multi-stream bypass regression: acking clean stream-a MUST NEVER clear tampered stream-b."""
    from parser_repair.core import reconcile

    stream_a, pipe_a = "stream-a", "logs-stream_a-default"
    stream_b, pipe_b = "stream-b", "logs-stream_b-default"
    pa0 = _make_pipeline("a0")
    pb0 = _make_pipeline("b0")
    pb_rogue = _make_pipeline("b_tampered_oob")

    es_adapter = MockESAdapter(initial_pipelines={pipe_a: pa0, pipe_b: pb0})
    es_read = ESReadClient(es_adapter)

    for s_name, p_id, p_doc in ((stream_a, pipe_a, pa0), (stream_b, pipe_b, pb0)):
        enroll_baseline(workbench_config, s_name, p_id, p_doc)
        c8_report.approve_baseline(
            stream=s_name,
            parser_pipeline=p_doc,
            package_version="1.0.0",
            git_commit="abcdef123456",
            approver="alice",
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
        )

    # Tamper stream-b out-of-band and detect it via reconcile -> refuse_run=True.
    es_adapter.oob_mutate_pipeline(pipe_b, pb_rogue)
    rec_b = reconcile.check_stream(
        stream=stream_b,
        pipeline_id=pipe_b,
        es_read=es_read,
        db=db,
        outbox=outbox,
        config=workbench_config,
    )
    assert rec_b.ok is False and rec_b.reason_code == ReasonCode.UNAPPROVED_WRITE
    assert outbox.get_system_alarm_state().refuse_run is True

    # 1. Bypass attempt: ack clean stream-a WITHOUT mapping stream-b -> MUST fail closed!
    with pytest.raises(WorkbenchError) as exc_unmapped:
        c9_release.ack_alarms(
            stream=stream_a,
            pipeline_id=pipe_a,
            reason="Attempt bypass by acking clean stream-a only",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
        )
    assert exc_unmapped.value.reason_code == ReasonCode.REFUSE_RUN
    assert exc_unmapped.value.http_status == 409
    assert outbox.get_system_alarm_state().refuse_run is True

    # 2. Supplying stream-b mapping while stream-b is STILL tampered -> MUST fail closed!
    with pytest.raises(WorkbenchError) as exc_dirty_b:
        c9_release.ack_alarms(
            stream=stream_a,
            pipeline_id=pipe_a,
            reason="Attempt ack while stream-b still dirty",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
            streams_to_pipelines={stream_b: pipe_b},
        )
    assert exc_dirty_b.value.reason_code == ReasonCode.REFUSE_RUN
    assert exc_dirty_b.value.http_status == 409
    assert outbox.get_system_alarm_state().refuse_run is True

    # 3. Validation guards: blank stream/pipeline, blank map entry, conflicting map entry, ES error
    with pytest.raises(WorkbenchError) as exc_blank_s:
        c9_release.ack_alarms(
            stream="   ",
            pipeline_id=pipe_a,
            reason="blank stream",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
        )
    assert exc_blank_s.value.http_status == 422

    with pytest.raises(WorkbenchError) as exc_blank_map:
        c9_release.ack_alarms(
            stream=stream_a,
            pipeline_id=pipe_a,
            reason="blank map",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
            streams_to_pipelines={stream_b: "  "},
        )
    assert exc_blank_map.value.http_status == 422

    with pytest.raises(WorkbenchError) as exc_conflict:
        c9_release.ack_alarms(
            stream=stream_a,
            pipeline_id=pipe_a,
            reason="conflicting map",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
            streams_to_pipelines={stream_a: "other-pipe", stream_b: pipe_b},
        )
    assert exc_conflict.value.http_status == 422

    with pytest.raises(WorkbenchError) as exc_es_err:
        c9_release.ack_alarms(
            stream=stream_a,
            pipeline_id=pipe_a,
            reason="missing pipeline on ES",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
            streams_to_pipelines={stream_b: "nonexistent-es-pipeline"},
        )
    assert exc_es_err.value.reason_code == ReasonCode.REFUSE_RUN
    assert exc_es_err.value.http_status == 409
    assert outbox.get_system_alarm_state().refuse_run is True

    # 4. Restore stream-b cleanly -> now acking with all active streams mapped clears refuse_run!
    rst_b = c9_release.restore_stream(
        stream=stream_b,
        pipeline_id=pipe_b,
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
    assert rst_b.ok is True

    ack_ok = c9_release.ack_alarms(
        stream=stream_a,
        pipeline_id=pipe_a,
        reason="All active streams verified clean after restoring stream-b",
        operator="alice",
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        config=workbench_config,
        streams_to_pipelines={stream_a: pipe_a, stream_b: pipe_b},
    )
    assert ack_ok["acked"] is True and ack_ok["refuse_run"] is False
    assert outbox.get_system_alarm_state().refuse_run is False


def test_c9_restore_stream_missing_or_corrupt_cas_leaves_zero_inflight_rows(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    """Missing/corrupt CAS on restore_stream MUST raise REFUSE_RUN with 0 orphaned ok=NULL rows."""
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
    _, p1_sha, r1 = _seed_awaiting_review_job(
        job_id="job-rst-cas-p1",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    _, p1_app_sha = c8_report.approve_receipt(
        job_id="job-rst-cas-p1",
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
        job_id="job-rst-cas-p1",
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
    assert act1.ok is True

    # 1. Missing CAS blob for P1 during UNAPPROVED_WRITE restore -> REFUSE_RUN, 0 in-flight rows!
    p1_blob = cas.object_path(p1_sha)
    p1_orig_bytes = p1_blob.read_bytes()
    make_writable_for_cleanup(p1_blob)
    p1_blob.unlink()

    with pytest.raises(WorkbenchError) as exc_miss:
        c9_release.restore_stream(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            reason_code=ReasonCode.UNAPPROVED_WRITE,
            operator="ops",
            es_adapter=es_adapter,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
        )
    assert exc_miss.value.reason_code == ReasonCode.REFUSE_RUN
    assert db.get_inflight_activations() == []

    # Restore P1 blob, then corrupt P0 blob for OUTCOME_ALARM -> REFUSE_RUN, 0 in-flight rows!
    cas.put_bytes(p1_orig_bytes)
    p0_blob = cas.object_path(p0_sha)
    p0_orig_bytes = p0_blob.read_bytes()
    make_writable_for_cleanup(p0_blob)
    p0_blob.write_bytes(b"corrupted-p0-bytes")

    with pytest.raises(WorkbenchError) as exc_corrupt:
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
    assert exc_corrupt.value.reason_code == ReasonCode.REFUSE_RUN
    assert db.get_inflight_activations() == []
    assert db.is_approval_revoked(p1_app_sha) is True

    # 2. Repair P0 blob on disk -> subsequent restore_stream succeeds cleanly (no deadlock!).
    make_writable_for_cleanup(p0_blob)
    p0_blob.unlink()
    cas.put_bytes(p0_orig_bytes)

    rst_ok = c9_release.restore_stream(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        reason_code=ReasonCode.APPROVAL_REVOKED,
        operator="ops",
        es_adapter=es_adapter,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert rst_ok.ok is True and rst_ok.parser_sha256 == p0_sha
    assert db.get_inflight_activations() == []


def test_c9_post_release_c7_error_still_runs_backup_and_returns_activated(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Post-release C7 WorkbenchError after commit MUST alarm, still run backup, return ok=True."""
    import json

    from parser_repair.core import c6_c7_gates

    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    p2 = _make_pipeline("p2")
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

    # 1. Clean activation loading old_events from case file where C7 passes AND backup runs!
    case_old_events = [
        {
            "event_id": "a" * 64,
            "message": "legacy line",
            "expected": {"event": {"module": "cisco_asa_p1"}, "message": "legacy line"},
        }
    ]
    (workbench_config.cases_dir / f"{_CASE_ID}.json").write_text(
        json.dumps({"case_id": _CASE_ID, "old_events": case_old_events}),
        encoding="utf-8",
    )
    _, p1_sha, r1 = _seed_awaiting_review_job(
        job_id="job-c7-pass-bak",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    c8_report.approve_receipt(
        job_id="job-c7-pass-bak",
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
    act_pass = c9_release.activate_job(
        job_id="job-c7-pass-bak",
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
        run_backup=True,
    )
    assert act_pass.ok is True and act_pass.parser_sha256 == p1_sha
    assert outbox.get_system_alarm_state().refuse_run is False
    backup_ok_before = sum(1 for r in outbox.iter_records() if r.get("step") == "backup_ok")
    assert backup_ok_before == 1

    # 2. Activation where post-release C7 raises WorkbenchError -> alarm logged + backup STILL runs!
    _, p2_sha, r2 = _seed_awaiting_review_job(
        job_id="job-c7-exc-bak",
        base_pipeline=p1,
        candidate_pipeline=p2,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    c8_report.approve_receipt(
        job_id="job-c7-exc-bak",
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

    def _c7_boom(**_kwargs: Any) -> Any:
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "sandbox-es transient failure during post-release C7 replay",
            http_status=503,
        )

    monkeypatch.setattr(c6_c7_gates, "run_post_release_replay", _c7_boom)

    act_exc = c9_release.activate_job(
        job_id="job-c7-exc-bak",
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
        expected_old_events=case_old_events,
        run_backup=True,
    )
    assert act_exc.ok is True and act_exc.parser_sha256 == p2_sha
    job_row = db.get_job("job-c7-exc-bak")
    assert job_row is not None and job_row.state == "activated"

    records = outbox.iter_records()
    c7_alarms = [
        r
        for r in records
        if r.get("job_id") == "job-c7-exc-bak"
        and r.get("step") == "alarm_raised"
        and r.get("reason_code") == ReasonCode.OUTCOME_ALARM.value
    ]
    assert len(c7_alarms) == 1
    assert c7_alarms[0]["metrics"].get("post_release_c7_error") is True
    assert outbox.get_system_alarm_state().refuse_run is True

    backup_ok_after = sum(1 for r in records if r.get("step") == "backup_ok")
    assert backup_ok_after == backup_ok_before + 1
    assert len(list(workbench_config.backups_dir.glob("snapshot_*"))) >= 2


def test_c8_kill_m014_stale_voided_receipt_rejected_without_superseding_job(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    """Kill mutant M014 (`c8_report.py:456`): stale voided receipt raises RECEIPT_CHANGED."""
    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    p2 = _make_pipeline("p2")

    # Seed Attempt 1 receipt r1 on job-m014, void r1, and record newer Attempt 2 receipt r2.
    base_sha, _, r1 = _seed_awaiting_review_job(
        job_id="job-m014",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
        attempt_no=1,
    )
    db.void_receipt(r1)

    p2_sha = cas.put_json(strip_es_pipeline_timestamps(p2))
    prop2 = {
        "schema": "PatchProposal v1",
        "schema_version": "1.0.0",
        "job_id": "job-m014",
        "producer": "B1 v1 baseline",
        "created_at": utc_now_iso(),
        "proposal_id": f"prop-{p2_sha[7:23]}",
        "case_id": _CASE_ID,
        "kind": "patch",
        "provenance": {
            "repairer": "b1_v1",
            "attempt": 2,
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
                        "field": p2["processors"][0]["set"]["field"],
                        "value": p2["processors"][0]["set"]["value"],
                    }
                },
            }
        ],
        "explanation": "Attempt 2 proposal",
    }
    schemas.validate("PatchProposal v1", prop2)
    prop2_sha = cas.put_json(prop2)
    replay2_sha = cas.put_json({"stub": "replay2"})
    gate2 = _make_gate_report("job-m014", prop2_sha, p2_sha, replay2_sha)
    schemas.validate("GateReport v2", gate2)
    gate2_sha = cas.put_json(gate2)
    receipt2 = {
        "schema": "EvidenceReceipt v1",
        "job_id": "job-m014",
        "attempt_no": 2,
        "method": "b1_v1",
        "producer": "C6 Gates",
        "created_at": utc_now_iso(),
        "base_sha256": base_sha,
        "candidate_sha256": p2_sha,
        "proposal_sha256": prop2_sha,
        "gate_report_sha256": gate2_sha,
        "oracle_sha256": _ORACLE_SHA,
        "environment_sha256": _ENV_SHA,
        "model_sha256": None,
        "prompt_sha256": None,
        "bundle_sha256": _BUNDLE_SHA,
    }
    schemas.validate("EvidenceReceipt v1", receipt2)
    r2 = cas.put_json(receipt2)

    db.charge_attempt("job-m014", 2)
    db.record_proposal(prop2_sha, "job-m014", 2)
    db.record_receipt(r2, prop2_sha)
    c8_report.render_c8_report(
        job_id="job-m014",
        base_pipeline=p0,
        candidate_pipeline=p2,
        gate_report=gate2,
        receipt=receipt2,
        receipt_sha256=r2,
        adapter_is_mock=True,
        rsigma_is_mock=True,
        reports_dir=workbench_config.reports_dir,
    )

    # 1. Submitting stale voided r1 while r2 exists -> RECEIPT_CHANGED; stays awaiting_review!
    with pytest.raises(WorkbenchError) as exc_stale_voided:
        c8_report.approve_receipt(
            job_id="job-m014",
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
    assert exc_stale_voided.value.reason_code == ReasonCode.RECEIPT_CHANGED
    assert exc_stale_voided.value.http_status == 409

    job_after = db.get_job("job-m014")
    assert job_after is not None
    assert job_after.state == "awaiting_review"
    assert job_after.reason_code is None

    # 2. Approving the newer valid r2 STILL succeeds cleanly on job-m014!
    approval_doc, _ = c8_report.approve_receipt(
        job_id="job-m014",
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
        live_base_sha256=base_sha,
    )
    assert approval_doc["receipt_sha256"] == r2
    job_approved = db.get_job("job-m014")
    assert job_approved is not None and job_approved.state == "approved"

    # 3. Conversely, when the ONLY/latest receipt IS voided, submitting it DOES supersede the job!
    base_sha2, _, r_only = _seed_awaiting_review_job(
        job_id="job-m014-only-voided",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
        method="manual",
        attempt_no=1,
    )
    db.void_receipt(r_only)
    with pytest.raises(WorkbenchError) as exc_only_voided:
        c8_report.approve_receipt(
            job_id="job-m014-only-voided",
            receipt_sha256=r_only,
            approver="alice",
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
            current_oracle_sha256=_ORACLE_SHA,
            current_env_sha256=_ENV_SHA,
            current_bundle_sha256=_BUNDLE_SHA,
            live_base_sha256=base_sha2,
        )
    assert exc_only_voided.value.reason_code == ReasonCode.RECEIPT_CHANGED
    job_sup = db.get_job("job-m014-only-voided")
    assert job_sup is not None
    assert job_sup.state == "superseded"
    assert job_sup.reason_code == ReasonCode.RECEIPT_CHANGED.value


def test_startup_check_hardened_locks_templates_active_locks_corrupt_cases_and_errors(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise lock-file schemas, template hashes, active locks, corrupt cases, & DB/CAS paths."""
    import json
    import sqlite3

    from parser_repair.core import reconcile
    from parser_repair.core.platform_io import FileLock

    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
    es_read = ESReadClient(es_adapter)

    _, app0, p0_sha = c8_report.approve_baseline(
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

    # 1. Hardened lock-file validation (env.lock.json regex & model.lock.json required fields)
    lock_cfg_dir = tmp_path / "lock_checks"
    lock_cfg_dir.mkdir()
    lock_cfg = WorkbenchConfig(
        project_root=workbench_config.project_root,
        specs_dir=workbench_config.specs_dir,
        configs_dir=lock_cfg_dir,
        var_dir=workbench_config.var_dir,
    )

    valid_model_lock: dict[str, Any] = {
        "schema_version": "1.0.0",
        "default_profile": "qwen38_27b",
        "profiles": {
            "qwen38_27b": {
                "model_id": "Qwen3.8-27B-Q4_K_M",
                "model_sha256": "sha256:" + "a" * 64,
                "tier2_mac_pending": True,
                "context_length": 16384,
                "max_input_tokens": 14336,
                "max_tokens": 2048,
            }
        },
    }

    # Bad environment_sha256 (non-hex / uppercase / short) + corrupt model.lock.json
    (lock_cfg_dir / "env.lock.json").write_text(
        json.dumps({"environment_sha256": "sha256:" + "Z" * 64, "tier2_mac_pending": True}),
        encoding="utf-8",
    )
    (lock_cfg_dir / "model.lock.json").write_text("{corrupt-model-json", encoding="utf-8")
    st_bad_locks = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=lock_cfg,
        recover_orphans=False,
    )
    assert "invalid_env_lock_schema" in st_bad_locks.errors
    assert "corrupt_model_lock_json" in st_bad_locks.errors
    assert startup_check._load_env_sha256(lock_cfg) == "sha256:" + "0" * 64

    # Corrupt env.lock.json fallback in _load_env_sha256
    (lock_cfg_dir / "env.lock.json").write_text("{bad-env", encoding="utf-8")
    assert startup_check._load_env_sha256(lock_cfg) == "sha256:" + "0" * 64

    # Valid env.lock.json with tier2_mac_pending=True, bad model.lock.json variants
    (lock_cfg_dir / "env.lock.json").write_text(
        json.dumps({"environment_sha256": "sha256:" + "1" * 64, "tier2_mac_pending": True}),
        encoding="utf-8",
    )
    invalid_models: list[Any] = [
        [],
        {"default_profile": "missing", "profiles": {}},
        {"default_profile": "p1", "profiles": {"": {"model_id": "x"}}},
        {"default_profile": "p1", "profiles": {"p1": "not-a-dict"}},
        {
            "default_profile": "p1",
            "profiles": {"p1": {"model_id": "", "model_sha256": "sha256:" + "a" * 64}},
        },
        {"default_profile": "p1", "profiles": {"p1": {"model_id": "m", "model_sha256": "bad-sha"}}},
        {
            "default_profile": "p1",
            "profiles": {
                "p1": {
                    "model_id": "m",
                    "model_sha256": "sha256:" + "a" * 64,
                    "context_length": True,
                    "max_input_tokens": 100,
                    "max_tokens": 100,
                }
            },
        },
        {
            "default_profile": "p1",
            "profiles": {
                "p1": {
                    "model_id": "m",
                    "model_sha256": "sha256:" + "a" * 64,
                    "context_length": 100,
                    "max_input_tokens": 50,
                    "max_tokens": 20,
                    "tier2_mac_pending": "not-a-bool",
                }
            },
        },
    ]
    for bad_model in invalid_models:
        (lock_cfg_dir / "model.lock.json").write_text(json.dumps(bad_model), encoding="utf-8")
        st_m = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=lock_cfg,
            recover_orphans=False,
        )
        assert "invalid_model_lock_schema" in st_m.errors

    # Valid env.lock.json + valid model.lock.json (with tier2_mac_pending: true) -> 0 lock errors!
    (lock_cfg_dir / "model.lock.json").write_text(json.dumps(valid_model_lock), encoding="utf-8")
    st_valid_locks = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=lock_cfg,
        recover_orphans=False,
    )
    assert st_valid_locks.ok is True and st_valid_locks.errors == []

    # 2. Invalid template hash & template check WorkbenchError
    orig_tpl = es_read.get_index_template_hash
    monkeypatch.setattr(es_read, "get_index_template_hash", lambda _idx: "sha256:not-64-hex")
    st_tpl_bad = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        recover_orphans=False,
        index_templates_to_check=["idx-bad-hash"],
    )
    assert "template_hash_invalid:idx-bad-hash" in st_tpl_bad.errors

    def _tpl_err(_idx: str) -> str:
        raise WorkbenchError(ReasonCode.ES_ERROR, "es template unreachable", http_status=503)

    monkeypatch.setattr(es_read, "get_index_template_hash", _tpl_err)
    st_tpl_err = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        recover_orphans=False,
        index_templates_to_check=["idx-down"],
    )
    assert "template_check_error:idx-down:es_error" in st_tpl_err.errors
    monkeypatch.setattr(es_read, "get_index_template_hash", orig_tpl)

    # 3. Active worker.lock AND active activation.lock -> fails closed without clobbering!
    with (
        FileLock(workbench_config.worker_lock_path, blocking=False),
        FileLock(workbench_config.activation_lock_path, blocking=False),
    ):
        st_locked = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=workbench_config,
            streams_to_pipelines={_STREAM: _PIPE_ID},
            recover_orphans=True,
        )
    assert "worker_lock_active" in st_locked.errors
    assert "activation_lock_active" in st_locked.errors
    assert st_locked.reconcile_results == []

    # 4. Non-empty corrupt case file under var/cases/ -> reported in errors!
    corrupt_case = workbench_config.cases_dir / "case-corrupt-bad.json"
    corrupt_case.write_text("{corrupt-case-json", encoding="utf-8")
    st_case = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        recover_orphans=False,
    )
    assert any("cases:corrupt_case_json:case-corrupt-bad.json" in e for e in st_case.errors)
    corrupt_case.unlink()

    # 5. Approved job with in-flight activation matching live ES -> recovered to 'activated'!
    _, p1_sha, r1 = _seed_awaiting_review_job(
        job_id="job-st-inflight-ok",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    _, app1 = c8_report.approve_receipt(
        job_id="job-st-inflight-ok",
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
    es_adapter.oob_mutate_pipeline(_PIPE_ID, p1)
    db.claim_activation(
        stream=_STREAM,
        job_id="job-st-inflight-ok",
        approval_sha256=app1,
        parser_sha256=p1_sha,
        action="activate",
    )
    st_rec_ok = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        streams_to_pipelines={_STREAM: _PIPE_ID},
        recover_orphans=True,
    )
    assert st_rec_ok.ok is True and st_rec_ok.recovered_activations == 1
    j_ok = db.get_job("job-st-inflight-ok")
    assert j_ok is not None and j_ok.state == "activated"

    # 6. Reconcile mismatch in startup_check + unmapped in-flight activation
    es_adapter.oob_mutate_pipeline(_PIPE_ID, _make_pipeline("rogue_st"))
    db.claim_activation(
        stream=_STREAM,
        job_id="job-st-inflight-ok",
        approval_sha256=app0,
        parser_sha256=p0_sha,
        action="activate",
    )
    st_unmapped_act = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        streams_to_pipelines={},
        recover_orphans=True,
    )
    assert st_unmapped_act.recovered_activations == 1
    assert st_unmapped_act.refuse_run is True

    st_rec_dirty = startup_check.run_startup_check(
        db=db,
        cas=cas,
        outbox=outbox,
        es_read=es_read,
        config=workbench_config,
        streams_to_pipelines={_STREAM: _PIPE_ID},
        recover_orphans=False,
    )
    assert any(e.startswith(f"reconcile:{_STREAM}:") for e in st_rec_dirty.errors)

    # 7. Exception-handling paths in startup_check (outbox/tombstone/cas/alarm/orphan/alarm_state)
    with monkeypatch.context() as mp:
        mp.setattr(
            outbox,
            "recover_and_verify",
            lambda: (_ for _ in ()).throw(
                WorkbenchError(ReasonCode.REFUSE_RUN, "db boom", http_status=503)
            ),
        )
        st_ob_err = startup_check.run_startup_check(
            db=db, cas=cas, outbox=outbox, es_read=es_read, config=workbench_config
        )
        assert st_ob_err.refuse_run is True and any(
            "db_error:db boom" in e for e in st_ob_err.errors
        )

    with monkeypatch.context() as mp:
        mp.setattr(
            outbox,
            "get_tombstone_digests",
            lambda _cas: (_ for _ in ()).throw(
                WorkbenchError(ReasonCode.REFUSE_RUN, "tomb boom", http_status=503)
            ),
        )
        st_tb = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=workbench_config,
            recover_orphans=False,
        )
        assert any("tombstone_verify_error:tomb boom" in e for e in st_tb.errors)

    with monkeypatch.context() as mp:
        mp.setattr(
            reconcile,
            "collect_required_cas_digests",
            lambda *_a, **_kw: (_ for _ in ()).throw(sqlite3.OperationalError("req locked")),
        )
        st_req = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=workbench_config,
            recover_orphans=False,
        )
        assert any("db_error:req locked" in e for e in st_req.errors)

    with monkeypatch.context() as mp:
        mp.setattr(
            cas,
            "verify_all",
            lambda **_kw: (_ for _ in ()).throw(OSError("cas io fail")),
        )
        mp.setattr(
            startup_check,
            "_append_startup_alarm",
            lambda **_kw: (_ for _ in ()).throw(sqlite3.OperationalError("alarm write fail")),
        )
        st_cas_err = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=workbench_config,
            recover_orphans=False,
        )
        assert any("cas:cas_verify_error:cas io fail" in e for e in st_cas_err.errors)
        assert any("startup_alarm_error:alarm write fail" in e for e in st_cas_err.errors)

    with monkeypatch.context() as mp:
        mp.setattr(
            db,
            "list_jobs",
            lambda **_kw: (_ for _ in ()).throw(
                WorkbenchError(ReasonCode.REFUSE_RUN, "job err", http_status=503)
            ),
        )
        st_oj_wb = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=workbench_config,
            recover_orphans=True,
        )
        assert any("orphan_job_recovery_error:job err" in e for e in st_oj_wb.errors)

    with monkeypatch.context() as mp:
        mp.setattr(
            db,
            "list_jobs",
            lambda **_kw: (_ for _ in ()).throw(sqlite3.OperationalError("job sql fail")),
        )
        st_oj_sql = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=workbench_config,
            recover_orphans=True,
        )
        assert any("orphan_job_recovery_error:job sql fail" in e for e in st_oj_sql.errors)

    with monkeypatch.context() as mp:
        mp.setattr(
            db,
            "get_inflight_activations",
            lambda **_kw: (_ for _ in ()).throw(
                WorkbenchError(ReasonCode.REFUSE_RUN, "act err", http_status=503)
            ),
        )
        st_oa_wb = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=workbench_config,
            recover_orphans=True,
        )
        assert any("orphan_activation_recovery_error:act err" in e for e in st_oa_wb.errors)

    with monkeypatch.context() as mp:
        mp.setattr(
            db,
            "get_inflight_activations",
            lambda **_kw: (_ for _ in ()).throw(sqlite3.OperationalError("act sql fail")),
        )
        st_oa_sql = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=workbench_config,
            recover_orphans=True,
        )
        assert any("orphan_activation_recovery_error:act sql fail" in e for e in st_oa_sql.errors)

    with monkeypatch.context() as mp:
        mp.setattr(
            outbox,
            "get_system_alarm_state",
            lambda **_kw: (_ for _ in ()).throw(sqlite3.DatabaseError("alarm state fail")),
        )
        st_as_err = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=workbench_config,
            recover_orphans=False,
        )
        assert any("alarm_state_error:alarm state fail" in e for e in st_as_err.errors)
        assert st_as_err.refuse_run is True


def test_c9_es_failures_post_write_revocation_orphan_recovery_and_ack_guards(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise c9_release ES PUT/reinstall failures, post-write revocation, & orphan recovery."""
    from parser_repair.core import reconcile
    from parser_repair.core.outbox import AlarmState

    p0 = _make_pipeline("p0")
    p1 = _make_pipeline("p1")
    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
    es_read = ESReadClient(es_adapter)

    # Helper fallback checks for corrupt env.lock.json and corrupt case JSON
    bad_cfg_dir = tmp_path / "c9_bad_cfg"
    bad_cfg_dir.mkdir()
    (bad_cfg_dir / "env.lock.json").write_text("{corrupt", encoding="utf-8")
    bad_cfg = WorkbenchConfig(
        project_root=workbench_config.project_root,
        specs_dir=workbench_config.specs_dir,
        configs_dir=bad_cfg_dir,
        var_dir=workbench_config.var_dir,
    )
    assert c9_release._load_env_sha256(bad_cfg) == "sha256:" + "0" * 64
    (workbench_config.cases_dir / "case-corrupt-old.json").write_text("{bad", encoding="utf-8")
    assert c9_release._load_case_old_events(workbench_config, "case-corrupt-old") == []
    (workbench_config.cases_dir / "case-corrupt-old.json").unlink()

    # 1. OUTCOME_ALARM restore on unseeded stream -> REFUSE_RUN (409)
    with pytest.raises(WorkbenchError) as exc_unseeded_oa:
        c9_release.restore_stream(
            stream="unseeded-stream",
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
    assert exc_unseeded_oa.value.reason_code == ReasonCode.REFUSE_RUN
    assert exc_unseeded_oa.value.http_status == 409

    # Seed baseline P0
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

    # First clear the durable refusal raised by the unknown restore destination.
    assert outbox.get_system_alarm_state().refuse_run
    c9_release.ack_alarms(stream=_STREAM, pipeline_id=_PIPE_ID, reason="Checked enrollment",
                          operator="alice", es_read=es_read, db=db, cas=cas, outbox=outbox,
                          config=workbench_config)

    # 2. Pre-activation reconcile failure on OOB mutation -> UNAPPROVED_WRITE (409) + refuse_run
    _, p1_sha, r1 = _seed_awaiting_review_job(
        job_id="job-es-fail-1",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    c8_report.approve_receipt(
        job_id="job-es-fail-1",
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
    es_adapter.oob_mutate_pipeline(_PIPE_ID, _make_pipeline("oob_rogue"))
    with pytest.raises(WorkbenchError) as exc_rec_pre:
        c9_release.activate_job(
            job_id="job-es-fail-1",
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
    assert exc_rec_pre.value.reason_code == ReasonCode.UNAPPROVED_WRITE

    # 3. Activate while refuse_run active -> REFUSE_RUN (503)
    with pytest.raises(WorkbenchError) as exc_rr:
        c9_release.activate_job(
            job_id="job-es-fail-1",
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
    assert exc_rr.value.reason_code == ReasonCode.REFUSE_RUN
    assert exc_rr.value.http_status == 503

    # 4. Restore ES failure (sandbox-es stopped) -> DEPENDENCY_ERROR (503) + alarm!
    es_adapter.set_stopped("sandbox-es", True)
    with pytest.raises(WorkbenchError) as exc_rst_es:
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
    assert exc_rst_es.value.reason_code == ReasonCode.DEPENDENCY_ERROR
    assert exc_rst_es.value.http_status == 503

    # Bring ES back, restore cleanly, ack alarms
    es_adapter.set_stopped("sandbox-es", False)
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
    c9_release.ack_alarms(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        reason="Restored cleanly",
        operator="alice",
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        config=workbench_config,
    )

    # 5. ES PUT failure on BOTH activate AND reinstall -> DEPENDENCY_ERROR + alarm_raised!
    orig_put = es_adapter.put_pipeline

    def _put_always_fail(
        node: str,
        role: str,
        pipeline_id: str,
        body: dict[str, Any],
    ) -> None:
        raise WorkbenchError(ReasonCode.ES_ERROR, "ES PUT down", http_status=503)

    monkeypatch.setattr(es_adapter, "put_pipeline", _put_always_fail)
    with pytest.raises(WorkbenchError) as exc_put_fail:
        c9_release.activate_job(
            job_id="job-es-fail-1",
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
    monkeypatch.setattr(es_adapter, "put_pipeline", orig_put)
    assert exc_put_fail.value.reason_code == ReasonCode.DEPENDENCY_ERROR
    assert outbox.get_system_alarm_state().refuse_run is True

    # Ack the alarm cleanly (ES still has P0)
    c9_release.ack_alarms(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        reason="ES recovered",
        operator="alice",
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        config=workbench_config,
    )

    # 6. Post-ES-write concurrent revocation -> T12b reinstalls P0 and raises APPROVAL_REVOKED (409)
    _, _, r_post_rev = _seed_awaiting_review_job(
        job_id="job-post-es-rev",
        base_pipeline=p0,
        candidate_pipeline=p1,
        db=db,
        cas=cas,
        schemas=schemas,
        config=workbench_config,
    )
    _, app_post_rev = c8_report.approve_receipt(
        job_id="job-post-es-rev",
        receipt_sha256=r_post_rev,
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
    revoked_flag = {"done": False}

    def _put_then_revoke(
        node: str,
        role: str,
        pipeline_id: str,
        body: dict[str, Any],
    ) -> None:
        orig_put(node, role, pipeline_id, body)
        if not revoked_flag["done"]:
            revoked_flag["done"] = True
            c8_report.revoke_approval(
                approval_sha256=app_post_rev,
                revoked_by="secops",
                reason="Revoked immediately after ES PUT before DB commit",
                db=db,
                cas=cas,
                outbox=outbox,
                schemas=schemas,
                config=workbench_config,
                acquire_lock=False,
            )

    monkeypatch.setattr(es_adapter, "put_pipeline", _put_then_revoke)
    with pytest.raises(WorkbenchError) as exc_post_rev:
        c9_release.activate_job(
            job_id="job-post-es-rev",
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
    monkeypatch.setattr(es_adapter, "put_pipeline", orig_put)
    assert exc_post_rev.value.reason_code == ReasonCode.APPROVAL_REVOKED
    assert exc_post_rev.value.http_status == 409
    j_pr = db.get_job("job-post-es-rev")
    assert j_pr is not None and j_pr.state == "activation_failed"
    assert exc_post_rev.value.context["reinstalled_prior_sha256"] == p0_sha

    # 7. recover_interrupted_activations with job_id on ALL 3 branches + ES down/unmapped!
    for jid, es_mode, map_streams, expected_state, expected_ok in (
        ("job-rec-ok", "match_cand", True, "activated", 1),
        ("job-rec-prev", "match_prev", True, "activation_failed", 0),
        ("job-rec-down", "es_down", True, "activation_failed", 0),
        ("job-rec-unmap", "match_prev", False, "activation_failed", 0),
    ):
        _, cand_sha, r_rec = _seed_awaiting_review_job(
            job_id=jid,
            base_pipeline=p0,
            candidate_pipeline=p1,
            db=db,
            cas=cas,
            schemas=schemas,
            config=workbench_config,
        )
        _, app_rec = c8_report.approve_receipt(
            job_id=jid,
            receipt_sha256=r_rec,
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
        if es_mode == "match_cand":
            es_adapter.set_stopped("sandbox-es", False)
            es_adapter.oob_mutate_pipeline(_PIPE_ID, p1)
        elif es_mode == "match_prev":
            es_adapter.set_stopped("sandbox-es", False)
            es_adapter.oob_mutate_pipeline(_PIPE_ID, p0)
        else:
            es_adapter.set_stopped("sandbox-es", True)

        db.claim_activation(
            stream=_STREAM,
            job_id=jid,
            approval_sha256=app_rec,
            parser_sha256=cand_sha,
            action="activate",
        )
        res_list = c9_release.recover_interrupted_activations(
            db=db,
            es_read=es_read,
            outbox=outbox,
            config=workbench_config,
            streams_to_pipelines={_STREAM: _PIPE_ID} if map_streams else {},
        )
        assert len(res_list) == 1 and res_list[0].ok == expected_ok
        j_row = db.get_job(jid)
        assert j_row is not None and j_row.state == expected_state

        # Reset active pipeline back to P0 for next iteration when cand became active
        if expected_ok == 1:
            es_adapter.set_stopped("sandbox-es", False)
            c9_release.restore_stream(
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

    es_adapter.set_stopped("sandbox-es", False)
    es_adapter.oob_mutate_pipeline(_PIPE_ID, p0)

    # 8. ack_alarms defense-in-depth guards: blank operator/reason, active_approval_revoked_streams & tampered outbox!
    for bad_op, bad_reason in (("", "valid reason"), ("alice", "   ")):
        with pytest.raises(WorkbenchError) as exc_blank_ack:
            c9_release.ack_alarms(
                stream=_STREAM,
                pipeline_id=_PIPE_ID,
                reason=bad_reason,
                operator=bad_op,
                es_read=es_read,
                db=db,
                cas=cas,
                outbox=outbox,
                config=workbench_config,
            )
        assert exc_blank_ack.value.reason_code == ReasonCode.SCHEMA_VIOLATION
        assert exc_blank_ack.value.http_status == 422

    with monkeypatch.context() as mp:
        mp.setattr(
            reconcile,
            "check_stream",
            lambda **_kw: reconcile.ReconcileResult(
                ok=True,
                stream=_STREAM,
                expected_sha256=p0_sha,
                live_sha256=p0_sha,
                reason_code=None,
                detail="ok",
            ),
        )
        mp.setattr(
            outbox,
            "get_system_alarm_state",
            lambda **_kw: AlarmState(
                refuse_run=True,
                open_alarms=[],
                last_ack_seq=0,
                backup_failed_open=False,
                active_approval_revoked_streams=[_STREAM],
            ),
        )
        with pytest.raises(WorkbenchError) as exc_rev_guard:
            c9_release.ack_alarms(
                stream=_STREAM,
                pipeline_id=_PIPE_ID,
                reason="try ack with revoked active approval",
                operator="alice",
                es_read=es_read,
                db=db,
                cas=cas,
                outbox=outbox,
                config=workbench_config,
            )
        assert exc_rev_guard.value.reason_code == ReasonCode.REFUSE_RUN

    # Tamper JSONL outbox -> ack_alarms refuses with REFUSE_RUN (409)!
    raw_jsonl = workbench_config.records_path.read_bytes()
    workbench_config.records_path.write_bytes(raw_jsonl + b"tampered-trailing-bytes")
    with pytest.raises(WorkbenchError) as exc_outbox_bad:
        c9_release.ack_alarms(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            reason="try ack with tampered outbox",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
        )
    assert exc_outbox_bad.value.reason_code == ReasonCode.REFUSE_RUN
    assert exc_outbox_bad.value.http_status == 409


def test_worker_async_memory_watchdog_breach_mid_call_and_zero_thread_leak(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    """NFR-3 async memory watchdog catches transient mid-call RAM spike with zero thread leaks."""
    import json
    import threading
    import time

    from parser_repair.adapters.llm_mock import MockLLMAdapter
    from parser_repair.core import c2_store
    from parser_repair.core.platform_io import MemorySample
    from parser_repair.core.rsigma_runner import RSigmaRunner
    from parser_repair.core.worker import RepairWorker, _MemoryWatchdog

    ceiling = workbench_config.memory_ceiling_bytes
    normal_mem = ceiling // 4
    spike_mem = ceiling + 64 * 1024 * 1024

    # 1. Direct _MemoryWatchdog unit check: transient spike latched by background daemon thread
    spike_active = threading.Event()
    spike_observed = threading.Event()

    def _direct_sampler() -> MemorySample:
        if spike_active.is_set():
            spike_observed.set()
            return MemorySample(used_bytes=spike_mem, total_bytes=spike_mem * 2, swap_used_bytes=0)
        return MemorySample(used_bytes=normal_mem, total_bytes=spike_mem * 2, swap_used_bytes=0)

    with _MemoryWatchdog(
        sampler=_direct_sampler,
        ceiling_bytes=ceiling,
        poll_interval_s=0.02,
        job_id="direct-wd",
    ) as wd:
        wd.check()  # Normal before spike
        spike_active.set()
        assert spike_observed.wait(timeout=1.5)
        # Wait briefly for watchdog loop to latch breach after observing spike
        deadline = time.monotonic() + 1.5
        while not wd.breached and time.monotonic() < deadline:
            time.sleep(0.01)
        spike_active.clear()  # Memory returns to normal BEFORE check()!
        assert wd.breached is True
        assert wd.peak_bytes == spike_mem
        with pytest.raises(WorkbenchError) as exc_wd:
            wd.check()
        assert exc_wd.value.reason_code == ReasonCode.MEMORY_CEILING

    assert all(t.name != "mem-watchdog-direct-wd" for t in threading.enumerate())

    # 2. Full RepairWorker run: slow LLM call triggers transient spike ONLY while blocking!
    case01_path = (
        project_root
        / "configs"
        / "fixtures"
        / "benchmark_cases"
        / "case_01_asa_302013_ftd_prefix.json"
    )
    case01 = json.loads(case01_path.read_text(encoding="utf-8"))
    es = MockESAdapter(
        initial_pipelines={case01["base_pipeline"]: case01["base_pipeline_body"]},
        index_mappings={case01["index_name"]: case01["index_mapping"]},
    )
    es_read = ESReadClient(es)
    bundle = c2_store.create_case_bundle(
        case_id=case01["case_id"],
        stream=case01["stream"],
        base_pipeline=case01["base_pipeline"],
        base_pipeline_body=case01["base_pipeline_body"],
        incident_sha256=case01["incident_sha256"],
        failing_events=case01["shown_failing"] + case01["heldout_lines"],
        passing_events=case01["old_events"],
        old_events=case01["old_events"],
        oracle=case01["oracle"],
        index_mapping=case01["index_mapping"],
        sigma_rules_path=case01["sigma_rules_path"],
        config=workbench_config,
        cas=cas,
    )

    llm_in_flight = threading.Event()
    async_spike_seen = threading.Event()

    class _SlowSpikingLLM(MockLLMAdapter):
        """Mock LLM that stays in-flight long enough for the 50ms async watchdog to fire."""

        def chat_completions(
            self,
            request_payload: dict[str, Any],
            *,
            timeout_s: float,
            max_read_bytes: int = 65536,
        ) -> Any:
            llm_in_flight.set()
            try:
                # Hold until the background daemon watchdog observes the transient spike.
                async_spike_seen.wait(timeout=1.5)
                time.sleep(0.06)
                return super().chat_completions(
                    request_payload,
                    timeout_s=timeout_s,
                    max_read_bytes=max_read_bytes,
                )
            finally:
                # Memory drops back to normal BEFORE chat_completions returns!
                llm_in_flight.clear()

    def _worker_sampler() -> MemorySample:
        if llm_in_flight.is_set():
            async_spike_seen.set()
            return MemorySample(used_bytes=spike_mem, total_bytes=spike_mem * 2, swap_used_bytes=0)
        return MemorySample(used_bytes=normal_mem, total_bytes=spike_mem * 2, swap_used_bytes=0)

    worker = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es,
        es_read=es_read,
        llm=_SlowSpikingLLM(scenario="valid_asa_patch"),
        rsigma=RSigmaRunner(),
        memory_sampler=_worker_sampler,
        memory_poll_interval_s=0.05,
    )
    db.enqueue_job(
        job_id="job-async-mem-spike",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="c4",
        mode="workflow",
    )
    done = worker.run_job_by_id("job-async-mem-spike")
    assert async_spike_seen.is_set() is True
    assert done.state == "failed"
    assert done.reason_code == ReasonCode.MEMORY_CEILING.value
    assert all(
        not t.name.startswith("mem-watchdog-job-async-mem-spike") for t in threading.enumerate()
    )


def test_baseline_and_restore_use_registered_destination(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _make_pipeline("p0")
    alternate = _make_pipeline("alternate")
    common = dict(db=db, cas=cas, outbox=outbox, schemas=schemas, config=workbench_config)
    approval = dict(package_version="1.0", git_commit="abcdef123456", approver="reviewer")
    for stream, body in ((_STREAM, alternate), ("new-stream", p0)):
        with pytest.raises(WorkbenchError) as exc:
            c8_report.approve_baseline(stream=stream, parser_pipeline=body, **approval, **common)
        assert exc.value.http_status == 409
    assert db.list_active_streams() == []
    c8_report.approve_baseline(stream=_STREAM, parser_pipeline=p0, **approval, **common)
    es = MockESAdapter(initial_pipelines={_PIPE_ID: p0, "other-pipeline": alternate})
    reader = ESReadClient(es)
    restore = dict(
        stream=_STREAM,
        operator="reviewer",
        reason_code=ReasonCode.OUTCOME_ALARM,
        es_adapter=es,
        es_read=reader,
    )
    with pytest.raises(WorkbenchError) as exc:
        c9_release.restore_stream(pipeline_id="other-pipeline", **restore, **common)
    assert exc.value.http_status == 409
    assert (
        strip_es_pipeline_timestamps(reader.get_pipeline("sandbox-es", "other-pipeline"))
        == alternate
    )
    latest = db.get_latest_active_activation(_STREAM)
    assert latest and latest.seq == 1 and not db.is_approval_revoked(latest.approval_sha256)
    assert outbox.get_system_alarm_state().refuse_run

    # A later configuration change must not retarget the original enrollment.
    workbench_config.default_stream_fixtures["other-pipeline"] = (
        workbench_config.default_stream_fixtures.pop(_PIPE_ID)
    )
    with pytest.raises(WorkbenchError, match="enrolment"):
        c9_release.restore_stream(pipeline_id="other-pipeline", **restore, **common)
    assert (
        strip_es_pipeline_timestamps(reader.get_pipeline("sandbox-es", "other-pipeline"))
        == alternate
    )


def test_restore_storage_interruption_closes_claim_and_allows_retry(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    p0 = _make_pipeline("p0")
    common = dict(db=db, cas=cas, outbox=outbox, schemas=schemas, config=workbench_config)
    c8_report.approve_baseline(
        stream=_STREAM,
        parser_pipeline=p0,
        package_version="1.0",
        git_commit="abcdef123456",
        approver="reviewer",
        **common,
    )
    es = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
    restore = dict(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        operator="reviewer",
        reason_code=ReasonCode.UNAPPROVED_WRITE,
        es_adapter=es,
        es_read=ESReadClient(es),
    )

    def unavailable(**_kwargs: object) -> None:
        raise OSError("evidence volume unavailable")

    with monkeypatch.context() as injected:
        injected.setattr(c9_release, "_build_release_manifest", unavailable)
        with pytest.raises(WorkbenchError) as exc:
            c9_release.restore_stream(**restore, **common)
        assert exc.value.http_status == 503
    assert db.get_inflight_activations() == []
    assert outbox.get_system_alarm_state().refuse_run
    with db.read_conn() as conn:
        assert tuple(
            conn.execute("SELECT ok, reason_code FROM activations WHERE seq=2").fetchone()
        ) == (0, "interrupted")
    assert c9_release.restore_stream(**restore, **common).seq == 3


@pytest.mark.parametrize("registered", [True, False])
def test_historical_baseline_requires_matching_pin(
    registered: bool,
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    """Pre-enrolment evidence can recover only the configured content to its registered pipeline."""
    expected = _make_pipeline("p0")
    archived = expected if registered else _make_pipeline("older")
    archived_sha = cas.put_json(archived)
    db.seed_baseline_approval_and_activation(
        stream=_STREAM,
        approval_sha256=cas.put_json({"legacy": True}),
        parser_sha256=archived_sha,
        report_sha256="sha256:" + "a" * 64,
    )
    es = MockESAdapter(initial_pipelines={_PIPE_ID: expected})
    reader = ESReadClient(es)
    kwargs = dict(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        operator="reviewer",
        reason_code=ReasonCode.UNAPPROVED_WRITE,
        es_adapter=es,
        es_read=reader,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    if registered:
        assert c9_release.restore_stream(**kwargs).parser_sha256 == archived_sha
    else:
        with pytest.raises(WorkbenchError, match="Historical baseline"):
            c9_release.restore_stream(**kwargs)
        assert outbox.get_system_alarm_state().refuse_run
        assert strip_es_pipeline_timestamps(reader.get_pipeline("sandbox-es", _PIPE_ID)) == expected


def test_restore_recovers_orphan_and_publishes_committed_evidence_on_retry(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Recover the open slot and replay an interrupted JSONL flush without another rollback."""
    p0 = _make_pipeline("p0")
    common = dict(db=db, cas=cas, outbox=outbox, schemas=schemas, config=workbench_config)
    _, approval_sha, pipeline_sha = c8_report.approve_baseline(
        stream=_STREAM,
        parser_pipeline=p0,
        package_version="1.0",
        git_commit="abcdef123456",
        approver="reviewer",
        **common,
    )
    db.claim_activation(
        stream=_STREAM,
        job_id=None,
        approval_sha256=approval_sha,
        parser_sha256=pipeline_sha,
        action="restore",
        reason_code="unapproved_write",
    )
    es = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
    flush = outbox.flush_pending

    def interrupted_flush() -> int:
        latest = db.get_latest_active_activation(_STREAM)
        if latest and latest.seq == 3:
            raise OSError("JSONL volume unavailable")
        return flush()

    with monkeypatch.context() as injected:
        injected.setattr(outbox, "flush_pending", interrupted_flush)
        result = c9_release.restore_stream(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            operator="reviewer",
            reason_code=ReasonCode.UNAPPROVED_WRITE,
            es_adapter=es,
            es_read=ESReadClient(es),
            **common,
        )
    assert result.ok and result.seq == 3
    assert db.get_inflight_activations() == []
    assert flush() == 1
    assert outbox.recover_and_verify().ok
