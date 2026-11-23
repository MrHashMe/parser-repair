"""Unit tests for C1 Monitor, C2 Store/Sample, C3 Localizer, and RepairCase Builder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c1_monitor import compute_case_id, normalize_message_id, scan_batch
from parser_repair.core.c2_store import (
    CaseBundle,
    compute_event_id,
    create_case_bundle,
    generate_seeded_variants,
    load_case_bundle,
    update_case_oracle,
)
from parser_repair.core.c3_localizer import localize_suspects
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.repair_case import (
    PRESERVED_METADATA_KEYS,
    build_and_check_budget,
    strip_processor_metadata,
)
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_hex,
    sha256_prefixed,
)
from parser_repair.errors import ReasonCode, WorkbenchError


def _load_fixture_json(project_root: Path, rel: str) -> dict[str, Any]:
    return dict(json.loads((project_root / rel).read_text(encoding="utf-8")))


def _load_fixture_jsonl(project_root: Path, rel: str) -> list[dict[str, Any]]:
    lines = (project_root / rel).read_text(encoding="utf-8").splitlines()
    return [dict(json.loads(line)) for line in lines if line.strip()]


# ---------------------------------------------------------------------------
# C1 Monitor Tests
# ---------------------------------------------------------------------------


def test_c1_normalize_message_id_variants() -> None:
    assert normalize_message_id("Nov 20 2026 10:15:01 fw1 %ASA-6-302013: Built") == (
        "ASA-6-302013",
        "ASA",
    )
    assert normalize_message_id("Nov 20 2026 10:15:01 fw1 %FTD-6-302013: Built") == (
        "ASA-6-302013",
        "FTD",
    )
    assert normalize_message_id('devname=fgt-01 logid="0000000013" action="deny"') == (
        "FORTI-0000000013",
        "OTHER",
    )
    assert normalize_message_id("unrecognized generic syslog line") == ("OTHER-0-0", "OTHER")


def test_c1_compute_case_id_deterministic_and_formatted() -> None:
    base_sha = sha256_prefixed(b"pipeline-v0")
    cid1 = compute_case_id("cisco-asa", "ASA-6-302013", base_sha)
    cid2 = compute_case_id("cisco-asa", "ASA-6-302013", base_sha)
    assert cid1 == cid2
    assert cid1.startswith("case-")
    assert len(cid1) == 21
    expected = "case-" + sha256_hex(f"cisco-asa|ASA-6-302013|{base_sha}".encode())[:16]
    assert cid1 == expected


def test_c1_scan_batch_no_input_and_db_fallback_sha(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    es = MockESAdapter()
    es_read = ESReadClient(es)

    # Without prior activation -> ZERO_SHA256_PREFIXED fallback
    res = scan_batch(
        stream="cisco-asa",
        pipeline_id="logs-cisco_asa.log-default",
        events=[],
        oracle=None,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert res.reason_code == ReasonCode.NO_INPUT
    assert res.case_ids == []
    assert len(res.incidents) == 1
    inc = res.incidents[0]
    schemas.validate("DriftIncident v1", inc)
    assert inc["reason_code"] == "no_input"
    assert inc["case_id"] is None
    assert inc["normalized_message_id"] == "NONE"
    assert inc["base_sha256"] == ZERO_SHA256_PREFIXED
    assert cas.exists(res.incident_digests[0])

    # Verify RunRecord v1 emitted to outbox with mode="system" and job_id=None
    records = outbox.iter_records()
    assert len(records) == 1
    assert records[0]["mode"] == "system"
    assert records[0]["job_id"] is None
    assert records[0]["reason_code"] == "no_input"
    assert records[0]["metrics"]["adapter_is_mock"] is True

    # Seed baseline activation -> fallback base_sha256 pulls from DB!
    p0_sha = sha256_prefixed(b"seeded-p0")
    db.seed_baseline_approval_and_activation(
        stream="cisco-asa",
        approval_sha256=sha256_prefixed(b"app-p0"),
        parser_sha256=p0_sha,
        report_sha256=sha256_prefixed(b"rep-p0"),
    )
    res2 = scan_batch(
        stream="cisco-asa",
        pipeline_id="logs-cisco_asa.log-default",
        events=[],
        oracle=None,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert res2.incidents[0]["base_sha256"] == p0_sha


def test_c1_scan_batch_es_error_when_sandbox_stopped(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0_sha = sha256_prefixed(b"seeded-p0-es-err")
    db.seed_baseline_approval_and_activation(
        stream="cisco-asa",
        approval_sha256=sha256_prefixed(b"app-p0-es-err"),
        parser_sha256=p0_sha,
        report_sha256=sha256_prefixed(b"rep-p0-es-err"),
    )
    es = MockESAdapter()
    es.set_stopped("sandbox-es", True)
    es_read = ESReadClient(es)

    events = [
        {
            "event_id": sha256_hex(b"ev1"),
            "device": "asa-fw-01",
            "message": "Nov 20 2026 10:15:01 asa-fw-01 %FTD-6-302013: Built outbound TCP",
        }
    ]
    res = scan_batch(
        stream="cisco-asa",
        pipeline_id="logs-cisco_asa.log-default",
        events=events,
        oracle=None,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert res.reason_code == ReasonCode.ES_ERROR
    assert res.case_ids == []
    inc = res.incidents[0]
    schemas.validate("DriftIncident v1", inc)
    assert inc["reason_code"] == "es_error"
    assert inc["case_id"] is None
    assert inc["normalized_message_id"] == "NONE"
    assert inc["base_sha256"] == p0_sha
    assert inc["total_events_seen"] == 1
    assert outbox.iter_records()[-1]["reason_code"] == "es_error"


def test_c1_scan_batch_triggers_below_one_percent_share_and_clean_batch(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    pipe = _load_fixture_json(project_root, "configs/fixtures/asa_base_pipeline.json")
    old_events = _load_fixture_jsonl(project_root, "configs/fixtures/asa_events_old.jsonl")
    ftd_events = _load_fixture_jsonl(project_root, "configs/fixtures/asa_events_ftd_drift.jsonl")

    es = MockESAdapter(initial_pipelines={"logs-cisco_asa.log-default": pipe})
    es_read = ESReadClient(es)

    # 1. Clean batch -> 0 incidents
    clean_res = scan_batch(
        stream="cisco-asa",
        pipeline_id="logs-cisco_asa.log-default",
        events=old_events,
        oracle=None,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert clean_res.reason_code is None
    assert clean_res.incidents == []
    assert clean_res.case_ids == []

    # 2. 100 passing + 1 failing (< 1% share) MUST still trigger DriftIncident v1
    bulk_passing = [
        {
            "event_id": sha256_hex(f"pass-{i}".encode()),
            "device": "asa-fw-01",
            "message": old_events[0]["message"],
        }
        for i in range(100)
    ]
    mixed = [*bulk_passing, ftd_events[0]]
    drift_res = scan_batch(
        stream="cisco-asa",
        pipeline_id="logs-cisco_asa.log-default",
        events=mixed,
        oracle=None,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert drift_res.reason_code is None
    assert len(drift_res.incidents) == 1
    assert len(drift_res.case_ids) == 1
    inc = drift_res.incidents[0]
    schemas.validate("DriftIncident v1", inc)
    assert inc["normalized_message_id"] == "ASA-6-302013"
    assert inc["raw_prefixes"] == ["ASA", "FTD"]
    assert inc["parse_error_count"] == 1
    assert inc["total_events_seen"] == 101
    assert inc["failing_event_ids"] == [ftd_events[0]["event_id"]]
    expected_base_sha = sha256_prefixed(canonical_json_bytes(pipe))
    assert inc["case_id"] == compute_case_id("cisco-asa", "ASA-6-302013", expected_base_sha)


# ---------------------------------------------------------------------------
# C2 Store / Sample Tests
# ---------------------------------------------------------------------------


def test_c2_compute_event_id_raw_64_hex() -> None:
    src_sha = sha256_prefixed(b"fixture-file-bytes")
    eid1 = compute_event_id(src_sha, 1)
    eid2 = compute_event_id(src_sha, 2)
    assert len(eid1) == 64
    assert all(c in "0123456789abcdef" for c in eid1)
    assert eid1 != eid2
    assert eid1 == compute_event_id(src_sha, 1)
    with pytest.raises(ValueError):
        compute_event_id(src_sha, -1)


def test_c2_reserves_heldout_first_with_device_stratification(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    cas: CASStore,
) -> None:
    pipe = _load_fixture_json(project_root, "configs/fixtures/asa_base_pipeline.json")
    old_events = _load_fixture_jsonl(project_root, "configs/fixtures/asa_events_old.jsonl")
    ftd_events = _load_fixture_jsonl(project_root, "configs/fixtures/asa_events_ftd_drift.jsonl")
    oracle = _load_fixture_json(project_root, "configs/fixtures/asa_oracle_expected.json")
    mapping = _load_fixture_json(project_root, "configs/fixtures/asa_index_mapping.json")

    cid = compute_case_id("cisco-asa", "ASA-6-302013", sha256_prefixed(canonical_json_bytes(pipe)))
    bundle = create_case_bundle(
        case_id=cid,
        stream="cisco-asa",
        base_pipeline="logs-cisco_asa.log-default",
        base_pipeline_body=pipe,
        incident_sha256=sha256_prefixed(b"incident"),
        failing_events=ftd_events,
        passing_events=old_events,
        old_events=old_events,
        oracle=oracle,
        index_mapping=mapping,
        sigma_rules_path="configs/fixtures/sigma_rules_asa.yml",
        config=workbench_config,
        cas=cas,
    )
    assert len(bundle.heldout_lines) >= 3
    assert 1 <= len(bundle.shown_failing) <= 5
    assert bundle.seeded_variants_used is False

    # Disjointness & device diversity (>= 2 devices in both splits!)
    held_ids = {e["event_id"] for e in bundle.heldout_lines}
    shown_ids = {e["event_id"] for e in bundle.shown_failing}
    assert held_ids.isdisjoint(shown_ids)
    assert len({e["device"] for e in bundle.heldout_lines}) >= 2
    assert len({e["device"] for e in bundle.shown_failing}) >= 2

    # Persisted cleanly on disk & reloadable
    loaded = load_case_bundle(cid, workbench_config.cases_dir)
    assert loaded.case_id == cid
    assert loaded.heldout_lines == bundle.heldout_lines
    assert loaded.oracle_sha256 == bundle.oracle_sha256

    # Update oracle updates digest & persists
    new_oracle = dict(oracle)
    new_oracle["critical_fields"] = [*oracle["critical_fields"], "event.module"]
    updated, new_sha = update_case_oracle(cid, new_oracle, workbench_config.cases_dir, cas)
    assert new_sha != bundle.oracle_sha256
    assert updated.oracle_sha256 == new_sha
    assert load_case_bundle(cid, workbench_config.cases_dir).oracle_sha256 == new_sha


def test_c2_seeded_variant_fallback_for_small_cases(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    cas: CASStore,
) -> None:
    pipe = _load_fixture_json(project_root, "configs/fixtures/asa_base_pipeline.json")
    old_events = _load_fixture_jsonl(project_root, "configs/fixtures/asa_events_old.jsonl")
    ftd_events = _load_fixture_jsonl(project_root, "configs/fixtures/asa_events_ftd_drift.jsonl")
    oracle = _load_fixture_json(project_root, "configs/fixtures/asa_oracle_expected.json")
    mapping = _load_fixture_json(project_root, "configs/fixtures/asa_index_mapping.json")

    cid = "case-1122334455667788"
    # Only 1 real failing line -> must still produce >= 3 distinct heldout_lines!
    bundle = create_case_bundle(
        case_id=cid,
        stream="cisco-asa",
        base_pipeline="logs-cisco_asa.log-default",
        base_pipeline_body=pipe,
        incident_sha256=sha256_prefixed(b"inc-small"),
        failing_events=ftd_events[:1],
        passing_events=old_events,
        old_events=old_events,
        oracle=oracle,
        index_mapping=mapping,
        sigma_rules_path="configs/fixtures/sigma_rules_asa.yml",
        config=workbench_config,
        cas=cas,
    )
    assert bundle.seeded_variants_used is True
    assert len(bundle.shown_failing) == 1
    assert len(bundle.heldout_lines) == 3
    held_ids = {e["event_id"] for e in bundle.heldout_lines}
    assert len(held_ids) == 3
    assert bundle.shown_failing[0]["event_id"] not in held_ids
    # Every generated variant uses RFC 5737 documentation IPs & parses after %ASA->%(?:ASA|FTD) fix
    for var in bundle.heldout_lines:
        assert any(
            prefix in var["message"] for prefix in ("192.0.2.", "198.51.100.", "203.0.113.")
        )

    # Determinism check
    v1 = generate_seeded_variants(cid, ftd_events[:1], target_count=3, global_seed=42)
    v2 = generate_seeded_variants(cid, ftd_events[:1], target_count=3, global_seed=42)
    assert v1 == v2

    # Missing case raises 404; empty failing raises NO_INPUT
    with pytest.raises(WorkbenchError) as exc_404:
        load_case_bundle("case-0000000000000000", workbench_config.cases_dir)
    assert exc_404.value.http_status == 404

    with pytest.raises(WorkbenchError) as exc_empty:
        create_case_bundle(
            case_id=cid,
            stream="cisco-asa",
            base_pipeline="logs-cisco_asa.log-default",
            base_pipeline_body=pipe,
            incident_sha256=sha256_prefixed(b"inc-empty"),
            failing_events=[],
            passing_events=old_events,
            old_events=old_events,
            oracle=oracle,
            index_mapping=mapping,
            sigma_rules_path="configs/fixtures/sigma_rules_asa.yml",
            config=workbench_config,
            cas=cas,
        )
    assert exc_empty.value.reason_code == ReasonCode.NO_INPUT


# ---------------------------------------------------------------------------
# C3 Localizer Tests
# ---------------------------------------------------------------------------


def test_c3_localizer_detects_all_four_divergence_kinds(project_root: Path) -> None:
    # 1. pipeline_error (case_01)
    c1 = _load_fixture_json(
        project_root, "configs/fixtures/benchmark_cases/case_01_asa_302013_ftd_prefix.json"
    )
    es1 = ESReadClient(MockESAdapter())
    r1 = localize_suspects(
        pipeline=c1["base_pipeline_body"], shown_failing=c1["shown_failing"], es_read=es1
    )
    assert r1.suspects[0] == {
        "rank": 1,
        "pointer": "/processors/0",
        "divergence_kind": "pipeline_error",
    }

    # 2. value_divergence with ZERO ES errors (case_08 silent IP/port swap)
    c8 = _load_fixture_json(
        project_root, "configs/fixtures/benchmark_cases/case_08_asa_silent_value_div.json"
    )
    r8 = localize_suspects(
        pipeline=c8["base_pipeline_body"], shown_failing=c8["shown_failing"], es_read=es1
    )
    assert r8.suspects[0] == {
        "rank": 1,
        "pointer": "/processors/6",
        "divergence_kind": "value_divergence",
    }

    # 3. missing_field (case_04 rename target drift & case_12 json target drift)
    c4 = _load_fixture_json(
        project_root, "configs/fixtures/benchmark_cases/case_04_asa_106023_acl_rename.json"
    )
    r4 = localize_suspects(
        pipeline=c4["base_pipeline_body"], shown_failing=c4["shown_failing"], es_read=es1
    )
    assert r4.suspects[0]["pointer"] == "/processors/7"
    assert r4.suspects[0]["divergence_kind"] == "missing_field"

    # 4. pipeline_error + upstream_setter (case_09 date failure downstream of grok)
    c9 = _load_fixture_json(
        project_root, "configs/fixtures/benchmark_cases/case_09_asa_date_format_drift.json"
    )
    r9 = localize_suspects(
        pipeline=c9["base_pipeline_body"], shown_failing=c9["shown_failing"], es_read=es1
    )
    assert r9.suspects[0] == {
        "rank": 1,
        "pointer": "/processors/1",
        "divergence_kind": "pipeline_error",
    }
    assert r9.suspects[1] == {
        "rank": 2,
        "pointer": "/processors/0",
        "divergence_kind": "upstream_setter",
    }
    # Hints must NEVER leak raw log line content
    for h in r9.hints:
        assert "%ASA-" not in h and "%FTD-" not in h


# ---------------------------------------------------------------------------
# RepairCase Builder Tests
# ---------------------------------------------------------------------------


def test_repair_case_strips_metadata_isolates_heldout_and_checks_budget_precharge(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    schemas: SchemaRegistry,
) -> None:
    c8_data = _load_fixture_json(
        project_root, "configs/fixtures/benchmark_cases/case_08_asa_silent_value_div.json"
    )
    # Plant secret canaries strictly in heldout_lines, old_events, and oracle
    held_canary = "CANARY_HELDOUT_SECRET_9911"
    old_canary = "CANARY_OLD_EVENT_SECRET_8822"
    oracle_canary = "CANARY_ORACLE_SECRET_7733"
    c8_data["heldout_lines"][0]["message"] += f" {held_canary}"
    c8_data["old_events"][0]["message"] += f" {old_canary}"
    c8_data["oracle"]["secret_note"] = oracle_canary

    # Also add all 5 preserved metadata keys to processor 6 to verify stripping
    proc6 = c8_data["base_pipeline_body"]["processors"][6]["grok"]
    proc6["on_failure"] = [{"set": {"field": "error.message", "value": "fail"}}]
    proc6["ignore_failure"] = True
    proc6["description"] = "Swapped ACL grok"

    bundle = CaseBundle.from_dict(c8_data)
    es_read = ESReadClient(MockESAdapter())
    loc = localize_suspects(
        pipeline=c8_data["base_pipeline_body"],
        shown_failing=bundle.shown_failing,
        es_read=es_read,
    )
    llm = MockLLMAdapter()
    sys_prompt = workbench_config.prompt_path.read_text(encoding="utf-8")

    # Verify helper directly
    editable, keys, tag = strip_processor_metadata(c8_data["base_pipeline_body"]["processors"][6])
    assert set(keys) == set(PRESERVED_METADATA_KEYS)
    assert tag == "asa_106023_swapped_grok"
    for k in PRESERVED_METADATA_KEYS:
        assert k not in editable["grok"]

    built = build_and_check_budget(
        job_id="job-rc-test-01",
        bundle=bundle,
        base_pipeline_body=c8_data["base_pipeline_body"],
        suspects=loc.suspects,
        hints=loc.hints,
        system_prompt_text=sys_prompt,
        llm=llm,
        max_input_tokens=14336,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    schemas.validate("RepairCase v1", built.repair_case)
    assert built.within_budget is True
    assert built.repair_case["heldout_count"] == len(bundle.heldout_lines)
    assert cas.exists(built.repair_case_sha256)

    # Localized entry has stripped editable_body; non-localized has editable_body=None
    localized_ptrs = {s["pointer"] for s in loc.suspects}
    for entry in built.repair_case["pipeline_excerpt"]:
        if entry["pointer"] in localized_ptrs:
            assert entry["localized"] is True
            assert isinstance(entry["editable_body"], dict)
            inner = next(iter(entry["editable_body"].values()))
            for mk in PRESERVED_METADATA_KEYS:
                assert mk not in inner
        else:
            assert entry["localized"] is False
            assert entry["editable_body"] is None

    # Zero leakage of heldout/old/oracle canaries into RepairCase v1 or rendered prompt!
    serialized = json.dumps(built.repair_case) + built.rendered_user_prompt
    assert held_canary not in serialized
    assert old_canary not in serialized
    assert oracle_canary not in serialized

    # Pre-charge CASE_TOO_LONG check (> 14,336 tokens) with 0 DB attempts charged!
    db.enqueue_job(
        job_id="job-too-long",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="c4",
        mode="workflow",
    )
    huge_llm = MockLLMAdapter(tokens_per_char=5.0)  # pushes prompt far above 14,336 tokens
    with pytest.raises(WorkbenchError) as exc_long:
        build_and_check_budget(
            job_id="job-too-long",
            bundle=bundle,
            base_pipeline_body=c8_data["base_pipeline_body"],
            suspects=loc.suspects,
            hints=loc.hints,
            system_prompt_text=sys_prompt,
            llm=huge_llm,
            max_input_tokens=14336,
            schemas=schemas,
            cas=cas,
            config=workbench_config,
        )
    assert exc_long.value.reason_code == ReasonCode.CASE_TOO_LONG
    assert exc_long.value.http_status == 422
    assert db.count_job_attempts("job-too-long") == 0


def test_c1_scan_batch_detects_silent_value_divergence_and_oracle_free_violations(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    # 1. Silent value divergence with oracle (case_08: 0 ES errors, swapped IPs/ports)
    c8 = _load_fixture_json(
        project_root, "configs/fixtures/benchmark_cases/case_08_asa_silent_value_div.json"
    )
    es = MockESAdapter(initial_pipelines={c8["base_pipeline"]: c8["base_pipeline_body"]})
    es_read = ESReadClient(es)
    res_silent = scan_batch(
        stream=c8["stream"],
        pipeline_id=c8["base_pipeline"],
        events=c8["shown_failing"],
        oracle=c8["oracle"],
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert res_silent.reason_code is None
    assert len(res_silent.incidents) == 1
    assert res_silent.incidents[0]["parse_error_count"] == 0
    assert res_silent.incidents[0]["oracle_free_violation_count"] == len(c8["shown_failing"])

    # 2. Oracle-free violation (string port + bad IP + bad @timestamp, oracle=None)
    bad_pipe = {
        "processors": [
            {"set": {"field": "event.code", "value": "302013"}},
            {"set": {"field": "source.ip", "value": "999.999.999.999"}},
            {"set": {"field": "source.port", "value": "not_an_int"}},
            {"set": {"field": "@timestamp", "value": "bad-date"}},
        ]
    }
    res_of = scan_batch(
        stream="cisco-asa",
        pipeline_id="bad-pipe",
        events=[
            {
                "event_id": sha256_hex(b"of-ev1"),
                "device": "asa-fw-01",
                "message": "Nov 20 2026 10:15:01 asa-fw-01 %ASA-6-302013: test",
            }
        ],
        oracle=None,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        base_pipeline_override=bad_pipe,
    )
    assert len(res_of.incidents) == 1
    assert res_of.incidents[0]["oracle_free_violation_count"] == 1

    # 3. Missing critical field (oracle specifies critical_fields absent from output)
    empty_pipe = {"processors": [{"set": {"field": "event.module", "value": "cisco_asa"}}]}
    res_mc = scan_batch(
        stream="cisco-asa",
        pipeline_id="empty-pipe",
        events=[
            {
                "event_id": sha256_hex(b"mc-ev1"),
                "device": "asa-fw-01",
                "message": "Nov 20 2026 10:15:01 asa-fw-01 %ASA-6-302013: test",
            }
        ],
        oracle={"critical_fields": ["event.code", "source.ip"]},
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        base_pipeline_override=empty_pipe,
    )
    assert len(res_mc.incidents) == 1
    assert res_mc.incidents[0]["missing_critical_field_count"] == 1


def test_c2_seeded_variants_iso_and_short_syslog_timestamps() -> None:
    iso_seed = [
        {
            "event_id": sha256_hex(b"iso-seed"),
            "device": "asa-fw-01",
            "message": "2026-11-20T18:01:01Z asa-fw-01 %ASA-6-113015: src=192.168.1.10/51000",
            "expected": {
                "@timestamp": "2026-11-20T18:01:01Z",
                "source": {"ip": "192.168.1.10", "port": 51000},
            },
        }
    ]
    variants = generate_seeded_variants("case-aabbccddeeff0011", iso_seed, target_count=3, global_seed=7)
    assert len(variants) == 3
    for v in variants:
        assert v["expected"]["@timestamp"] != "2026-11-20T18:01:01Z"
        assert v["expected"]["source"]["ip"].startswith(("192.0.2.", "198.51.100.", "203.0.113."))
        assert isinstance(v["expected"]["source"]["port"], int)
        assert 1024 <= v["expected"]["source"]["port"] <= 65535


def test_c1_fill_rate_drop_rule_20_events_5pp_threshold(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    from parser_repair.core.c1_monitor import detect_fill_rate_drops

    # Pipeline extracts event.code always, and user.name only when `user=...` is present
    pipe = {
        "processors": [
            {"set": {"field": "event.code", "value": "302013"}},
            {
                "grok": {
                    "field": "message",
                    "patterns": [r"user=%{USERNAME:user.name}"],
                    "ignore_failure": True,
                }
            },
        ]
    }
    es = MockESAdapter(initial_pipelines={"fill-pipe": pipe})
    es_read = ESReadClient(es)

    def _make_events(n_total: int, n_missing_user: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for i in range(n_total):
            suffix = " no_user_token" if i < n_missing_user else f" user=alice{i}"
            out.append(
                {
                    "event_id": sha256_hex(f"fill-{n_total}-{n_missing_user}-{i}".encode()),
                    "device": "asa-fw-01",
                    "message": f"Nov 20 2026 10:15:{i % 60:02d} asa-fw-01 %ASA-6-302013:{suffix}",
                }
            )
        return out

    # 1. Pure helper checks: <20 events ignored; <5pp drop ignored; >=20 & >=5pp triggered
    assert detect_fill_rate_drops({"user.name": 17}, 19, {"user.name": 1.0}) == {}
    assert detect_fill_rate_drops({"user.name": 18}, 20, {"user.name": 0.94}) == {}
    assert detect_fill_rate_drops({"user.name": 19}, 20, {"user.name": 1.0}) == {"user.name": 0.05}

    # 2. 19 events (< 20) with 2 missing (10.5 pp drop) -> NO incident (below 20-event floor)
    res_under_20 = scan_batch(
        stream="cisco-asa",
        pipeline_id="fill-pipe",
        events=_make_events(19, 2),
        oracle=None,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        baseline_fill_rates={"user.name": 1.0},
    )
    assert res_under_20.incidents == []

    # 3. 20 events with 4 pp drop (baseline 0.94, observed 18/20 = 0.90) -> NO incident
    res_small_drop = scan_batch(
        stream="cisco-asa",
        pipeline_id="fill-pipe",
        events=_make_events(20, 2),
        oracle=None,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        baseline_fill_rates={"user.name": 0.94},
    )
    assert res_small_drop.incidents == []

    # 4. 20 events with exact 5 pp drop (baseline 0.95, observed 18/20 = 0.90 via oracle) -> TRIGGERS!
    ev_20_drop = _make_events(20, 2)
    res_drop = scan_batch(
        stream="cisco-asa",
        pipeline_id="fill-pipe",
        events=ev_20_drop,
        oracle={"baseline_fill_rates": {"user.name": 0.95}},
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert res_drop.reason_code is None
    assert len(res_drop.incidents) == 1
    inc = res_drop.incidents[0]
    schemas.validate("DriftIncident v1", inc)
    assert inc["total_events_seen"] == 20
    assert inc["oracle_free_violation_count"] == 2
    assert inc["failing_event_ids"] == [ev_20_drop[0]["event_id"], ev_20_drop[1]["event_id"]]
    assert outbox.iter_records()[-1]["metrics"]["fill_rate_drop_alerts"] == 1


