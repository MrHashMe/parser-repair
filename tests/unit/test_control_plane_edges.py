"""Focused edge-case tests for `parser_repair.core.control_plane` (Layer 4)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core import c1_monitor, control_plane
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.schemas import SchemaRegistry
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import ReasonCode, WorkbenchError


def _make_config(tmp_path: Path) -> WorkbenchConfig:
    repo = Path(__file__).resolve().parents[2]
    cfg = WorkbenchConfig(
        project_root=repo,
        specs_dir=repo / "docs" / "specs",
        configs_dir=repo / "configs",
        var_dir=tmp_path / "var",
    )
    cfg.ensure_var_dirs()
    return cfg


def test_control_plane_basic_helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _make_config(tmp_path)
    assert control_plane.percentile([], 50.0) is None
    assert control_plane.percentile([1.0, 2.0, 3.0], 50.0) == 2.0
    assert control_plane.adapter_mode_for(cfg) == "mock"

    # _is_junction_or_symlink fallback when isjunction raises OSError
    def _boom(_p: Path) -> bool:
        raise OSError("boom")

    monkeypatch.setattr(control_plane.os.path, "isjunction", _boom, raising=False)
    assert control_plane._is_junction_or_symlink(tmp_path) is False


def test_resolve_sigma_rules_path_edge_cases(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    with pytest.raises(WorkbenchError) as exc_non_str:
        control_plane.resolve_sigma_rules_path(cfg, 123)  # type: ignore[arg-type]
    assert exc_non_str.value.http_status == 422

    with pytest.raises(WorkbenchError) as exc_ctrl:
        control_plane.resolve_sigma_rules_path(cfg, "fixtures/a\x00.yml")
    assert exc_ctrl.value.http_status == 422

    with pytest.raises(WorkbenchError) as exc_empty_sub:
        control_plane.resolve_sigma_rules_path(cfg, "configs")
    assert exc_empty_sub.value.http_status == 422


def test_resolve_old_events_and_mapping_fallbacks(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    base_pipe = json.loads(
        (cfg.configs_dir / "fixtures" / "asa_base_pipeline.json").read_text(encoding="utf-8")
    )
    es = MockESAdapter(initial_pipelines={"logs-cisco_asa.log-default": base_pipe})
    es_read = ESReadClient(es)

    # 1. Passing batch events without `expected` get simulated via sandbox-es
    old_lines = [
        json.loads(line)
        for line in (cfg.configs_dir / "fixtures" / "asa_events_old.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    passing_msg = str(old_lines[0]["message"])
    resolved_pass = control_plane._resolve_old_events_for_scan(
        pipeline_id="logs-cisco_asa.log-default",
        base_pipeline_body=base_pipe,
        old_events=None,
        batch_passing=[{"event_id": "short-id", "message": passing_msg}],
        all_failing_ids=set(),
        exp_by_id={},
        es_read=es_read,
        config=cfg,
    )
    assert len(resolved_pass) == 1
    assert isinstance(resolved_pass[0].get("expected"), dict)

    # 2. Passing batch simulation failure degrades gracefully without raising
    broken_es = MagicMock(spec=ESReadClient)
    broken_es.simulate.side_effect = WorkbenchError(
        ReasonCode.DEPENDENCY_ERROR, "es down", http_status=503
    )
    broken_es.get_index_mapping.side_effect = WorkbenchError(
        ReasonCode.DEPENDENCY_ERROR, "es down", http_status=503
    )
    degraded_pass = control_plane._resolve_old_events_for_scan(
        pipeline_id="logs-cisco_asa.log-default",
        base_pipeline_body=base_pipe,
        old_events=None,
        batch_passing=[{"event_id": "short-id", "message": passing_msg}],
        all_failing_ids=set(),
        exp_by_id={},
        es_read=broken_es,
        config=cfg,
    )
    assert len(degraded_pass) == 1
    assert "expected" not in degraded_pass[0]

    # 3. Oracle legacy candidates with missing message + fixture fallback for ASA
    resolved_fixture = control_plane._resolve_old_events_for_scan(
        pipeline_id="logs-cisco_asa.log-default",
        base_pipeline_body=base_pipe,
        old_events=None,
        batch_passing=[],
        all_failing_ids=set(),
        exp_by_id={"bad-no-msg": {"event": {"kind": "event"}}},
        es_read=es_read,
        config=cfg,
    )
    assert len(resolved_fixture) >= 1
    assert all(isinstance(ev.get("expected"), dict) for ev in resolved_fixture)

    # 4. Oracle simulation failure + fixture simulation failure both degrade cleanly
    resolved_broken = control_plane._resolve_old_events_for_scan(
        pipeline_id="logs-cisco_asa.log-default",
        base_pipeline_body=base_pipe,
        old_events=None,
        batch_passing=[],
        all_failing_ids=set(),
        exp_by_id={"e1": {"message": passing_msg}},
        es_read=broken_es,
        config=cfg,
    )
    assert resolved_broken == []

    # 5. Index mapping fallback from ES failure -> asa_index_mapping.json fixture
    fallback_map = control_plane._resolve_index_mapping_for_scan(
        pipeline_id="logs-cisco_asa.log-default",
        index_mapping=None,
        es_read=broken_es,
        config=cfg,
    )
    assert isinstance(fallback_map, dict)
    assert fallback_map


def test_materialize_scan_case_bundles_edge_cases(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cas = CASStore(cfg.cas_dir)
    base_pipe = json.loads(
        (cfg.configs_dir / "fixtures" / "asa_base_pipeline.json").read_text(encoding="utf-8")
    )
    es = MockESAdapter(initial_pipelines={"logs-custom.log-default": base_pipe})
    es_read = ESReadClient(es)

    # 1. Missing base pipeline logs warning and returns cleanly
    scan_missing = c1_monitor.ScanResult(
        incidents=[{"case_id": "case-missing", "failing_event_ids": ["e1"]}],
        incident_digests=["sha256:" + "a" * 64],
        case_ids=["case-missing"],
        reason_code=None,
    )
    control_plane.materialize_scan_case_bundles(
        scan_result=scan_missing,
        stream="custom-stream",
        pipeline_id="does-not-exist",
        events=[{"event_id": "e1", "message": "hello"}],
        oracle=None,
        old_events=[],
        index_mapping={},
        sigma_rules_path=None,
        es_read=es_read,
        cas=cas,
        config=cfg,
    )
    assert not (cfg.cases_dir / "case-missing.json").exists()

    # 2. Non-ASA stream with empty case_id & non-matching failing IDs skips gracefully
    scan_edge = c1_monitor.ScanResult(
        incidents=[
            {"case_id": "", "failing_event_ids": ["e1"]},
            {"case_id": "case-unmatched", "failing_event_ids": ["not-present"]},
        ],
        incident_digests=["sha256:" + "b" * 64, "sha256:" + "c" * 64],
        case_ids=["", "case-unmatched"],
        reason_code=None,
    )
    control_plane.materialize_scan_case_bundles(
        scan_result=scan_edge,
        stream="custom-stream",
        pipeline_id="logs-custom.log-default",
        events=[{"event_id": "e1", "message": "hello"}],
        oracle=None,
        old_events=[],
        index_mapping={},
        sigma_rules_path=None,
        es_read=es_read,
        cas=cas,
        config=cfg,
    )
    assert not (cfg.cases_dir / "case-unmatched.json").exists()


def test_encode_manual_patch_and_submit_oversize_and_ack_map(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_config(tmp_path)
    schemas = SchemaRegistry(cfg.specs_dir)
    db = Database(cfg.db_path, cfg.specs_dir / "schema.sql")
    db.init_schema()
    outbox = OutboxWriter(db, cfg.records_path, cfg.outbox_lock_path, schemas)
    worker = MagicMock(spec=RepairWorker)

    huge_str = "x" * (control_plane.MAX_MANUAL_PATCH_BYTES + 10)
    with pytest.raises(WorkbenchError) as exc_enc:
        control_plane.encode_manual_patch_bytes(huge_str)
    assert exc_enc.value.reason_code is ReasonCode.OVERSIZE

    # Write a minimal valid case bundle so submit_job reaches the manual oversize check
    case_path = cfg.cases_dir / "case-oversize.json"
    case_payload: dict[str, Any] = {
        "schema": "CaseBundle v1",
        "case_id": "case-oversize",
        "stream": "cisco-asa",
        "base_pipeline": "logs-cisco_asa.log-default",
        "base_sha256": "sha256:" + "0" * 64,
        "created_at": "2026-11-23T00:00:00Z",
        "index_name": "logs-cisco_asa.log-default",
        "incident_sha256": "sha256:" + "0" * 64,
        "oracle_sha256": "sha256:" + "1" * 64,
        "shown_failing": [],
        "shown_passing": [],
        "heldout_lines": [],
        "old_events": [],
        "oracle": {},
        "index_mapping": {},
        "sigma_rules_path": "",
    }
    case_path.write_text(json.dumps(case_payload), encoding="utf-8")

    with pytest.raises(WorkbenchError) as exc_sub:
        control_plane.submit_job(
            case_id="case-oversize",
            stream="cisco-asa",
            method="manual",
            mode="review_only",
            manual_bytes=b"x" * (control_plane.MAX_MANUAL_PATCH_BYTES + 1),
            run_immediately=False,
            db=db,
            outbox=outbox,
            worker=worker,
            config=cfg,
        )
    assert exc_sub.value.reason_code is ReasonCode.OVERSIZE

    # resolve_ack_stream_map: conflict, .manual.json skip, malformed JSON, non-dict JSON, unique discovery
    with pytest.raises(WorkbenchError) as exc_conf:
        control_plane.resolve_ack_stream_map(
            stream="cisco-asa",
            pipeline_id="pipe-a",
            db=db,
            config=cfg,
            explicit_map={"cisco-asa": "pipe-b"},
        )
    assert exc_conf.value.http_status == 422

    # Simulate an active stream `fortinet` so resolve_ack_stream_map scans cases_dir
    monkeypatch.setattr(db, "list_active_streams", lambda: ["cisco-asa", "fortinet"])
    (cfg.cases_dir / "job-1.manual.json").write_text('{"stream": "fortinet"}', encoding="utf-8")
    (cfg.cases_dir / "corrupt.json").write_text("{not valid json", encoding="utf-8")
    (cfg.cases_dir / "list.json").write_text("[1, 2, 3]", encoding="utf-8")
    (cfg.cases_dir / "case-fortinet.json").write_text(
        json.dumps({"stream": "fortinet", "base_pipeline": "logs-fortinet.log-default"}),
        encoding="utf-8",
    )

    resolved_map = control_plane.resolve_ack_stream_map(
        stream="cisco-asa",
        pipeline_id="logs-cisco_asa.log-default",
        db=db,
        config=cfg,
    )
    assert resolved_map == {
        "cisco-asa": "logs-cisco_asa.log-default",
        "fortinet": "logs-fortinet.log-default",
    }


def test_api_models_manual_patch_size_ceiling() -> None:
    """CreateJobRequest and ReAttemptRequest enforce the 64 KiB UTF-8 manual_patch_json ceiling."""
    from pydantic import ValidationError

    from parser_repair.api.models import (
        MAX_MANUAL_PATCH_BYTES,
        CreateJobRequest,
        ReAttemptRequest,
    )

    ok_str = "a" * MAX_MANUAL_PATCH_BYTES
    req_ok = CreateJobRequest(
        case_id="case-0123456789abcdef",
        stream="cisco-asa",
        method="manual",
        manual_patch_json=ok_str,
    )
    assert req_ok.manual_patch_json == ok_str
    re_ok = ReAttemptRequest(manual_patch_json=ok_str)
    assert re_ok.manual_patch_json == ok_str

    over_str = "a" * (MAX_MANUAL_PATCH_BYTES + 1)
    with pytest.raises(ValidationError, match="manual_patch_json exceeds"):
        CreateJobRequest(
            case_id="case-0123456789abcdef",
            stream="cisco-asa",
            method="manual",
            manual_patch_json=over_str,
        )
    with pytest.raises(ValidationError, match="manual_patch_json exceeds"):
        ReAttemptRequest(manual_patch_json=over_str)
