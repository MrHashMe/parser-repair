r"""Permanent Round-3 adversarial regression tests for C1, C2, C3, C4, B1 v1, Worker & Evaluator.

Covers all 9 Round-3 pipeline/evaluator findings:
- CRIT-2: ADR-033 symmetric_verdict alignment (`PROPOSAL_FIXED.md §13.2` / Table 21)
- HIGH-9: C3 localizer `ignore_failure: true` downstream fault tracing
- HIGH-10: C2 seeded variant ISO-date & exact-match expected-field preservation
- MED-1: C1 & C3 silent spurious extra critical field detection
- MED-2: Attempt-2 `CASE_TOO_LONG` preserving Attempt-1 telemetry & digests (Worker + Evaluator)
- MED-3: `escape_data_json` escaping U+2028/U+2029 and Bidi controls (U+202A-U+202E, U+2066-U+2069)
- MED-4: B1 v1 safe KV character-class construction (`-` last, `\`/`]` escaped) & `re.escape(delim)`
- LOW-1: `compute_mde_80` clamping to `[0.0, max(0.0, 1.0 - p0)]`
- LOW-2: C3 upstream-setter attribution on mutating processors
"""

from __future__ import annotations

import copy
import csv
import json
import math
import re
from pathlib import Path
from typing import Any

import pytest

from parser_repair.adapters.base import AdapterMeta, LLMCompletionResult
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core.b1_baseline import _build_kv_char_class, _generate_single_ops
from parser_repair.core.c1_monitor import scan_batch
from parser_repair.core.c2_store import CaseBundle, generate_seeded_variants, save_case_bundle
from parser_repair.core.c3_localizer import localize_suspects
from parser_repair.core.c4_adapter import escape_data_json, render_user_prompt
from parser_repair.core.c5_linter import _check_separator_safe, lint_raw_reply
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.evaluator import (
    BootstrapCI,
    cluster_bootstrap_ci,
    compute_mde_80,
    compute_mde_80_details,
    run_paired_benchmark,
    symmetric_verdict,
    symmetric_verdict_reason,
)
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.repair_case import build_and_check_budget
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_hex,
)
from parser_repair.core.worker import RepairWorker

# ---------------------------------------------------------------------------
# CRIT-2: ADR-033 Symmetric Verdict Alignment
# ---------------------------------------------------------------------------


def test_crit2_symmetric_verdict_adr033_all_branches() -> None:
    # 1. Empty corpus (n_cases == 0) -> Inconclusive (NEVER Negative)
    empty_ci = cluster_bootstrap_ci({})
    assert symmetric_verdict(empty_ci, empty_ci) == "Inconclusive"
    assert symmetric_verdict_reason(empty_ci, empty_ci) == "empty_corpus"

    # 2. Single cluster (n_clusters == 1 < 2) -> Inconclusive even at n_cases >= 30!
    single_c4 = cluster_bootstrap_ci({"f1": [1.0, 0.0]})
    single_gain = cluster_bootstrap_ci({"f1": [1.0, 0.0]})
    assert single_c4.n_clusters == 1
    assert symmetric_verdict(single_c4, single_gain) == "Inconclusive"
    single_pos_c4 = BootstrapCI(0.90, 0.80, 1.0, 1, 35, 10000)
    single_pos_gain = BootstrapCI(0.30, 0.15, 0.45, 1, 35, 10000)
    assert symmetric_verdict(single_pos_c4, single_pos_gain) == "Inconclusive"
    assert symmetric_verdict_reason(single_pos_c4, single_pos_gain) == "below_min_clusters_k2"
    single_fail_c4 = BootstrapCI(0.0, 0.0, 0.0, 1, 35, 10000)
    single_fail_gain = BootstrapCI(-0.5, -0.5, -0.5, 1, 35, 10000)
    assert symmetric_verdict(single_fail_c4, single_fail_gain) == "Inconclusive"

    # 3. Pre-registered ADR-033 n >= 30 gate: Tier-1 n=16 MUST be formal Inconclusive,
    #    while directional smoke (require_min_cases=1) tracks Positive/Negative harness signal!
    c4_tier1 = BootstrapCI(0.9375, 0.8125, 1.0, 8, 16, 10000)
    gain_tier1 = BootstrapCI(0.25, 0.04, 0.46, 8, 16, 10000)
    assert symmetric_verdict(c4_tier1, gain_tier1) == "Inconclusive"
    assert symmetric_verdict_reason(c4_tier1, gain_tier1) == "below_min_cases_n30"
    assert symmetric_verdict(c4_tier1, gain_tier1, require_min_cases=1) == "Positive"

    c4_neg_16 = BootstrapCI(0.20, 0.05, 0.35, 8, 16, 10000)
    gain_neg_16 = BootstrapCI(-0.10, -0.30, 0.05, 8, 16, 10000)
    assert symmetric_verdict(c4_neg_16, gain_neg_16) == "Inconclusive"
    assert symmetric_verdict(c4_neg_16, gain_neg_16, require_min_cases=1) == "Negative"

    # 4. Tiny gain +5 pp CI [+1 pp, +9 pp], C4 60% [45%, 75%] at n=30 -> Negative (gain_ci.ci_hi < 0.15)
    c4_60 = BootstrapCI(0.60, 0.45, 0.75, 8, 30, 10000)
    gain_tiny = BootstrapCI(0.05, 0.01, 0.09, 8, 30, 10000)
    assert symmetric_verdict(c4_60, gain_tiny) == "Negative"

    # 5. Regression -30 pp CI [-50 pp, -10 pp], C4 50% [40%, 60%] at n=30 -> Negative
    c4_50 = BootstrapCI(0.50, 0.40, 0.60, 8, 30, 10000)
    gain_reg = BootstrapCI(-0.30, -0.50, -0.10, 8, 30, 10000)
    assert symmetric_verdict(c4_50, gain_reg) == "Negative"

    # 6. Exact tie 0.0 [0.0, 0.0], C4 50% [40%, 60%] at n=30 -> Negative (gain_ci.ci_hi < 0.15)
    gain_tie = BootstrapCI(0.0, 0.0, 0.0, 8, 30, 10000)
    assert symmetric_verdict(c4_50, gain_tie) == "Negative"

    # 7. C4 55% [35%, 75%] (point >= 0.40 even with ci_lo < 0.40), gain +25 pp [+5 pp, +45 pp] at n=30 -> Positive
    c4_55 = BootstrapCI(0.55, 0.35, 0.75, 8, 30, 10000)
    gain_25 = BootstrapCI(0.25, 0.05, 0.45, 8, 30, 10000)
    assert symmetric_verdict(c4_55, gain_25) == "Positive"

    # 8. Optional post-cutoff check-set gain veto (ADR-033 Table 21)
    assert symmetric_verdict(c4_55, gain_25, check_set_gain=0.12) == "Positive"
    assert symmetric_verdict(c4_55, gain_25, check_set_gain=0.0) == "Inconclusive"
    assert symmetric_verdict_reason(c4_55, gain_25, check_set_gain=0.0) == "check_set_gain_veto"
    assert symmetric_verdict(c4_55, gain_25, check_set_gain=-0.05) == "Inconclusive"
    assert symmetric_verdict(c4_55, gain_25, check_set_gain=float("nan")) == "Inconclusive"

    # 9. Failing C4 floor (c4_ci.ci_hi < 0.40) even with positive gain at n=61 -> Negative
    c4_low = BootstrapCI(0.22, 0.10, 0.36, 8, 61, 10000)
    gain_61 = BootstrapCI(0.25, 0.05, 0.45, 8, 61, 10000)
    assert symmetric_verdict(c4_low, gain_61) == "Negative"

    # 10. Straddling thresholds at n=61 -> Inconclusive (never "Neutral")
    c4_cliff = BootstrapCI(0.39, 0.27, 0.52, 8, 61, 10000)
    c4_60_61 = BootstrapCI(0.60, 0.45, 0.75, 8, 61, 10000)
    gain_straddle = BootstrapCI(0.18, -0.02, 0.38, 8, 61, 10000)
    assert symmetric_verdict(c4_cliff, gain_straddle) == "Inconclusive"
    assert symmetric_verdict(c4_60_61, gain_straddle) == "Inconclusive"


# ---------------------------------------------------------------------------
# HIGH-9: C3 Localizer `ignore_failure: true` Downstream Tracing
# ---------------------------------------------------------------------------


def test_high9_c3_continues_past_ignore_failure_to_localize_downstream_culprits() -> None:
    es_read = ESReadClient(MockESAdapter())
    msg = "Nov 20 2026 10:15:01 asa-fw-01 %FTD-6-302013: src=192.168.10.25 port=51234"
    expected = {
        "event": {"code": "302013", "module": "cisco_asa"},
        "source": {"ip": "192.168.10.25", "port": 51234},
    }
    shown = [{"event_id": sha256_hex(msg.encode()), "device": "asa-fw-01", "message": msg, "expected": expected}]

    # A. Innocent optional grok (ignore_failure: True) at /processors/2 + fatal error at /processors/5
    pipe_fatal = {
        "processors": [
            {"set": {"field": "event.module", "value": "cisco_asa"}},
            {"grok": {"field": "message", "patterns": [r"%(?:ASA|FTD)-\d+-(?<event.code>\d+): src=%{IP:source.ip} port=%{INT:source.port}"]}},
            {"grok": {"field": "message", "patterns": [r"^NEVER_MATCHES %{WORD:cisco.optional}$"], "ignore_failure": True}},
            {"set": {"field": "cisco.asa.tag", "value": "ok"}},
            {"convert": {"field": "source.port", "type": "integer"}},
            {"grok": {"field": "message", "patterns": [r"%ASA-6-302013: src=%{IP:source.ip}"]}},  # real fatal culprit!
        ]
    }
    loc_fatal = localize_suspects(pipeline=pipe_fatal, shown_failing=shown, es_read=es_read)
    assert loc_fatal.suspects, "Expected downstream fatal culprit to be localized"
    assert loc_fatal.suspects[0]["pointer"] == "/processors/5"
    assert loc_fatal.suspects[0]["divergence_kind"] == "pipeline_error"
    assert all(s["pointer"] != "/processors/2" for s in loc_fatal.suspects)

    # B. Innocent optional grok (ignore_failure: True) at /processors/2 + silent corruption at /processors/5
    pipe_silent = {
        "processors": [
            {"set": {"field": "event.module", "value": "cisco_asa"}},
            {"grok": {"field": "message", "patterns": [r"%(?:ASA|FTD)-\d+-(?<event.code>\d+): src=%{IP:source.ip} port=%{INT:source.port}"]}},
            {"grok": {"field": "message", "patterns": [r"^NEVER_MATCHES %{WORD:cisco.optional}$"], "ignore_failure": True}},
            {"set": {"field": "cisco.asa.tag", "value": "ok"}},
            {"convert": {"field": "source.port", "type": "integer"}},
            {"set": {"field": "source.ip", "value": "10.0.0.1"}},  # silent corruption!
        ]
    }
    loc_silent = localize_suspects(pipeline=pipe_silent, shown_failing=shown, es_read=es_read)
    assert loc_silent.suspects, "Expected downstream silent culprit to be localized"
    assert loc_silent.suspects[0]["pointer"] == "/processors/5"
    assert loc_silent.suspects[0]["divergence_kind"] == "value_divergence"
    assert all(s["pointer"] != "/processors/2" for s in loc_silent.suspects)

    # C. ignore_failure: True grok that WAS the sole extractor for missing source.ip -> caught as missing_field
    pipe_missing = {
        "processors": [
            {"set": {"field": "event.module", "value": "cisco_asa"}},
            {"grok": {"field": "message", "patterns": [r"%(?:ASA|FTD)-\d+-(?<event.code>\d+):.*port=%{INT:source.port}"]}},
            {"grok": {"field": "message", "patterns": [r"WRONG_KEY=%{IP:source.ip}"], "ignore_failure": True}},
            {"convert": {"field": "source.port", "type": "integer"}},
        ]
    }
    loc_missing = localize_suspects(pipeline=pipe_missing, shown_failing=shown, es_read=es_read)
    assert loc_missing.suspects
    assert loc_missing.suspects[0]["pointer"] == "/processors/2"
    assert loc_missing.suspects[0]["divergence_kind"] == "missing_field"


# ---------------------------------------------------------------------------
# HIGH-10: C2 Seeded Variant Date & Exact-Match Expected Field Preservation
# ---------------------------------------------------------------------------


def test_high10_c2_seeded_variants_preserve_iso_dates_and_non_port_substrings() -> None:
    # 1. Fortinet log with date=2026-11-20 & srcport=52001 & port=2026-11-20 guard
    forti_seed = [
        {
            "event_id": sha256_hex(b"forti-date-seed"),
            "device": "fgt-01",
            "message": (
                'date=2026-11-20 time=10:15:01 devname="fgt-01" logid="0000000013" '
                "srcip=192.168.10.25 srcport=52001 dstip=198.51.100.40 dstport=443 "
                "fakeport=2026-11-20 sessionid=5200199"
            ),
            "expected": {
                "fortinet": {"date": "2026-11-20", "sessionid": "5200199"},
                "source": {"ip": "192.168.10.25", "port": 52001},
                "destination": {"ip": "198.51.100.40", "port": 443},
            },
        }
    ]
    variants = generate_seeded_variants("case-high10-forti", forti_seed, target_count=3, global_seed=42)
    assert len(variants) == 3
    for v in variants:
        assert "date=2026-11-20" in v["message"], f"ISO date corrupted: {v['message']}"
        assert "fakeport=2026-11-20" in v["message"], f"Negative lookahead failed: {v['message']}"
        assert "sessionid=5200199" in v["message"]
        assert v["expected"]["fortinet"]["date"] == "2026-11-20"
        assert v["expected"]["fortinet"]["sessionid"] == "5200199"
        # Port and IP WERE cleanly substituted
        new_port = v["expected"]["source"]["port"]
        assert isinstance(new_port, int) and 1024 <= new_port <= 65535 and new_port != 52001
        assert f"srcport={new_port}" in v["message"]
        assert v["expected"]["destination"]["port"] == 443

    # 2. ASA log where connection_id "401201" contains source.port "4012" as a prefix substring
    asa_seed = [
        {
            "event_id": sha256_hex(b"asa-substr-seed"),
            "device": "asa-fw-01",
            "message": (
                "Nov 20 2026 10:15:01 asa-fw-01 %FTD-6-302013: Built outbound TCP "
                "connection 401201 for inside:192.168.10.25/4012 to outside:198.51.100.40/443"
            ),
            "expected": {
                "network": {"connection_id": "401201", "connection_id_int": 401201},
                "source": {"ip": "192.168.10.25", "port": 4012, "port_str": "4012"},
                "destination": {"ip": "198.51.100.40", "port": 443},
            },
        }
    ]
    asa_vars = generate_seeded_variants("case-high10-asa", asa_seed, target_count=3, global_seed=42)
    assert len(asa_vars) == 3
    for v in asa_vars:
        assert "connection 401201" in v["message"]
        assert v["expected"]["network"]["connection_id"] == "401201"
        assert v["expected"]["network"]["connection_id_int"] == 401201
        new_port = v["expected"]["source"]["port"]
        assert isinstance(new_port, int) and new_port != 4012 and 1024 <= new_port <= 65535
        assert v["expected"]["source"]["port_str"] == str(new_port)
        assert f"/{new_port} " in v["message"]


# ---------------------------------------------------------------------------
# MED-1: C1 & C3 Detect Spurious Extra Critical Fields
# ---------------------------------------------------------------------------


def test_med1_c1_and_c3_flag_spurious_extra_critical_fields(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    c1_case = json.loads(
        (
            project_root / "configs/fixtures/benchmark_cases/case_01_asa_302013_ftd_prefix.json"
        ).read_text(encoding="utf-8")
    )
    # Build a pipeline that parses old ASA events cleanly (0 ES errors, all expected fields match)
    # EXCEPT it appends a spurious critical field (`event.action: "drop"` or `event.outcome: "failure"`).
    for extra_field, extra_val in (
        ("event.action", "drop"),
        ("event.outcome", "failure"),
    ):
        pipe = copy.deepcopy(c1_case["base_pipeline_body"])
        appended_idx = len(pipe["processors"])
        pipe["processors"].append({"set": {"field": extra_field, "value": extra_val}})

        old_ev = copy.deepcopy(c1_case["old_events"][0])
        # Confirm expected does NOT include the spurious critical field
        assert extra_field.split(".")[1] not in old_ev["expected"].get("event", {})

        es = MockESAdapter(initial_pipelines={c1_case["base_pipeline"]: pipe})
        es_read = ESReadClient(es)

        # 1. C1 Monitor MUST emit a DriftIncident (never "clean"!)
        scan_res = scan_batch(
            stream=c1_case["stream"],
            pipeline_id=c1_case["base_pipeline"],
            events=[old_ev],
            oracle=c1_case["oracle"],
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=workbench_config,
        )
        assert scan_res.reason_code is None
        assert len(scan_res.incidents) == 1, f"C1 missed spurious critical field {extra_field}"
        assert scan_res.incidents[0]["parse_error_count"] == 0
        assert scan_res.incidents[0]["oracle_free_violation_count"] == 1
        assert scan_res.incidents[0]["failing_event_ids"] == [old_ev["event_id"]]

        # 2. C3 Localizer MUST pinpoint the appended `set` processor (never suspects=[])
        loc = localize_suspects(
            pipeline=pipe,
            shown_failing=[old_ev],
            es_read=es_read,
            critical_fields=c1_case["oracle"].get("critical_fields"),
        )
        assert loc.suspects, f"C3 returned empty suspects for spurious critical field {extra_field}"
        assert loc.suspects[0]["pointer"] == f"/processors/{appended_idx}"
        assert loc.suspects[0]["divergence_kind"] == "value_divergence"


# ---------------------------------------------------------------------------
# MED-2: Attempt-2 `CASE_TOO_LONG` Preserves Attempt-1 Telemetry & Digests
# ---------------------------------------------------------------------------


class _Attempt2TooLongLLM:
    """Deterministic test LLM: Attempt 1 tokenizes under budget & fails C5; Attempt 2 exceeds 14,336."""

    def __init__(self) -> None:
        self.meta: AdapterMeta = AdapterMeta(mode="mock", is_mock=True, label="attempt2-toolong-llm")
        self.tokenize_calls: int = 0
        self.chat_calls: int = 0

    def health(self) -> bool:
        return True

    def verify_pid_liveness(self) -> bool:
        return True

    def tokenize(self, text: str) -> int:
        self.tokenize_calls += 1
        # Attempt 1 has empty prior_feedback -> 14330 <= 14336;
        # Attempt 2 includes non-empty prior_feedback -> 14350 > 14336!
        if '"attempt_no":2' in text:
            return 14350
        return 14330

    def chat_completions(
        self,
        request_payload: dict[str, Any],
        *,
        timeout_s: float,
        max_read_bytes: int = 65536,
    ) -> LLMCompletionResult:
        self.chat_calls += 1
        # Emit a C5-rejected reply (`script_or_condition`) so worker/evaluator advances to Attempt 2.
        bad_reply = json.dumps(
            {
                "schema_version": "1.0.0",
                "kind": "patch",
                "ops": [
                    {
                        "op": "replace",
                        "pipeline": "logs-cisco_asa.log-default",
                        "pointer": "/processors/0",
                        "processor": {"script": {"source": "ctx.x = 1"}},
                    }
                ],
                "explanation": "Injected script to force Attempt-1 C5 rejection.",
            },
            separators=(",", ":"),
        ).encode("utf-8")
        return LLMCompletionResult(
            raw_bytes=bad_reply,
            prefill_ms=12.5,
            decode_ms=4.5,
            prompt_tokens=14330,
            completion_tokens=40,
            total_tokens=14370,
            finish_reason="stop",
            tokens_per_second=25.0,
        )


def test_med2_attempt2_case_too_long_preserves_attempt1_telemetry_in_worker_and_evaluator(
    project_root: Path,
    tmp_path: Path,
) -> None:
    case_path = (
        project_root / "configs/fixtures/benchmark_cases/case_01_asa_302013_ftd_prefix.json"
    )
    raw_case = json.loads(case_path.read_text(encoding="utf-8"))
    bundle = CaseBundle.from_dict(raw_case)

    # --- A. RepairWorker path ---
    cfg_w = WorkbenchConfig(project_root=project_root, var_dir=tmp_path / "var_w", adapter_mode="mock")
    cfg_w.ensure_var_dirs()
    schemas = SchemaRegistry(cfg_w.specs_dir)
    db = Database(cfg_w.db_path, cfg_w.schema_sql_path)
    db.init_schema()
    cas = CASStore(cfg_w.cas_dir)
    outbox = OutboxWriter(
        db=db,
        records_path=cfg_w.records_path,
        lock_path=cfg_w.outbox_lock_path,
        schemas=schemas,
    )
    save_case_bundle(bundle, cfg_w.cases_dir)
    es_adapter = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: raw_case["base_pipeline_body"]},
        index_mappings={bundle.index_name: bundle.index_mapping},
    )
    llm_w = _Attempt2TooLongLLM()
    worker = RepairWorker(
        config=cfg_w,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
        es_read=ESReadClient(es_adapter),
        llm=llm_w,
        rsigma=RSigmaRunner(),
    )

    job_id = "job-med2-worker"
    db.enqueue_job(job_id=job_id, stream=bundle.stream, case_id=bundle.case_id, method="c4", mode="workflow")
    finished = worker.run_job_by_id(job_id)

    assert finished.state == "failed"
    assert finished.reason_code == "case_too_long"
    # Strictly pre-charge on Attempt 2: only Attempt 1 charged!
    assert db.count_job_attempts(job_id) == 1
    assert llm_w.chat_calls == 1

    records = outbox.iter_records()
    final_rec = records[-1]
    assert final_rec["step"] == "case_too_long"
    assert final_rec["reason_code"] == "case_too_long"
    assert final_rec["model_sha256"] is not None
    assert final_rec["tokens"] == {
        "prompt_tokens": 14330,
        "completion_tokens": 40,
        "total_tokens": 14370,
    }
    assert final_rec["timings_ms"]["c4_prefill_ms"] == pytest.approx(12.5)
    assert final_rec["timings_ms"]["c4_decode_ms"] == pytest.approx(4.5)
    assert final_rec["timings_ms"]["c5_ms"] is not None and final_rec["timings_ms"]["c5_ms"] >= 0.0
    # Preserves Attempt-1 C5 rejection digest alongside RepairCase digest (not dropped to 1!)
    attempt1_rec = next(r for r in records if r["step"] == "c5_rejected")
    for dig in attempt1_rec["cas_digests"]:
        assert dig in final_rec["cas_digests"]
    assert len(final_rec["cas_digests"]) >= 2
    phase_sum = sum(
        v
        for k, v in final_rec["timings_ms"].items()
        if k != "total_ms" and isinstance(v, (int, float))
    )
    assert final_rec["timings_ms"]["total_ms"] + 1e-2 >= phase_sum

    # --- B. Evaluator path ---
    single_dir = tmp_path / "single_med2"
    single_dir.mkdir()
    (single_dir / case_path.name).write_text(case_path.read_text(encoding="utf-8"), encoding="utf-8")
    cfg_e = WorkbenchConfig(project_root=project_root, var_dir=tmp_path / "var_e", adapter_mode="mock")
    out_csv = tmp_path / "runs_med2.csv"
    llm_e = _Attempt2TooLongLLM()

    summary = run_paired_benchmark(
        cases_dir=single_dir,
        config=cfg_e,
        es_adapter=MockESAdapter(),
        llm=llm_e,
        rsigma=RSigmaRunner(),
        output_csv=out_csv,
        include_ablations=False,
    )
    c4_row = next(r for r in summary.per_case_rows if r["arm"] == "c4")
    assert c4_row["outcome"] == "failed"
    assert c4_row["reason_code"] == "case_too_long"
    assert c4_row["attempts_used"] == 1
    assert c4_row["prompt_tokens"] == 14330
    assert c4_row["completion_tokens"] == 40
    assert c4_row["total_tokens"] == 14370
    assert c4_row["c4_prefill_ms"] == pytest.approx(12.5)
    assert c4_row["c4_decode_ms"] == pytest.approx(4.5)
    assert c4_row["ttft_ms"] == pytest.approx(12.5)
    assert c4_row["itl_ms"] > 0.0

    # Verify runs.csv preserves non-empty numeric c4_prefill_ms / c4_decode_ms
    with out_csv.open("r", encoding="utf-8", newline="") as fh:
        csv_c4 = next(r for r in csv.DictReader(fh) if r["arm"] == "c4")
    assert float(csv_c4["c4_prefill_ms"]) == pytest.approx(12.5)
    assert float(csv_c4["c4_decode_ms"]) == pytest.approx(4.5)

    # Verify Evaluator RunRecord v1 preserves Attempt-1 timings, tokens & Attempt-2 digest
    eval_recs = [json.loads(line) for line in cfg_e.records_path.read_text(encoding="utf-8").splitlines()]
    c4_eval_rec = next(r for r in eval_recs if r["step"] == "benchmark_c4")
    assert c4_eval_rec["timings_ms"]["c4_prefill_ms"] == pytest.approx(12.5)
    assert c4_eval_rec["timings_ms"]["c4_decode_ms"] == pytest.approx(4.5)
    assert c4_eval_rec["tokens"] == {
        "prompt_tokens": 14330,
        "completion_tokens": 40,
        "total_tokens": 14370,
    }
    assert len(c4_eval_rec["cas_digests"]) >= 2


# ---------------------------------------------------------------------------
# MED-3: `escape_data_json` Escapes U+2028/U+2029 & Bidi Controls
# ---------------------------------------------------------------------------


def test_med3_escape_data_json_and_repair_case_escape_linesep_and_bidi_controls(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    cas: CASStore,
    schemas: SchemaRegistry,
) -> None:
    hazardous_chars = [
        "\u2028",  # LINE SEPARATOR
        "\u2029",  # PARAGRAPH SEPARATOR
        "\u202a",  # LRE
        "\u202b",  # RLE
        "\u202c",  # PDF
        "\u202d",  # LRO
        "\u202e",  # RLO (Bidi override)
        "\u2066",  # LRI
        "\u2067",  # RLI
        "\u2068",  # FSI
        "\u2069",  # PDI
    ]
    payload = {
        "msg": "prefix " + "".join(hazardous_chars) + " </data> & <evil>",
        "nested": {"bidi\u202ekey": "line\u2028break\u2029para\u2066iso\u2069"},
    }
    escaped = escape_data_json(payload)

    for ch in ("<", ">", "&", *hazardous_chars):
        assert ch not in escaped, f"Raw hazardous char U+{ord(ch):04X} leaked into escaped JSON!"
    for ch in hazardous_chars:
        assert f"\\u{ord(ch):04x}" in escaped
    # Strict RFC 8259 JSON round-trip preserves exact data
    assert json.loads(escaped) == payload

    # Verify end-to-end inside rendered `<data kind="repair_case">` prompt
    prompt = render_user_prompt(payload, attempt_no=1, prior_feedback=None)
    for ch in hazardous_chars:
        assert ch not in prompt

    # Verify via build_and_check_budget with tainted log message
    c1_data = json.loads(
        (
            project_root / "configs/fixtures/benchmark_cases/case_01_asa_302013_ftd_prefix.json"
        ).read_text(encoding="utf-8")
    )
    c1_data["shown_failing"][0]["message"] += " \u202eEVIL_BIDI\u2028NEXT\u2029PARA\u2066ISO\u2069"
    bundle = CaseBundle.from_dict(c1_data)
    built = build_and_check_budget(
        job_id="job-med3-bidi",
        bundle=bundle,
        base_pipeline_body=c1_data["base_pipeline_body"],
        suspects=[{"rank": 1, "pointer": "/processors/0", "divergence_kind": "pipeline_error"}],
        hints=["Hint with \u202e override and \u2028 sep"],
        system_prompt_text="sys",
        llm=MockLLMAdapter(),
        max_input_tokens=14336,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )
    for ch in hazardous_chars:
        assert ch not in built.rendered_user_prompt
    assert "\\u202e" in built.rendered_user_prompt
    assert "\\u2028" in built.rendered_user_prompt
    assert "\\u2029" in built.rendered_user_prompt


# ---------------------------------------------------------------------------
# MED-4: B1 v1 Safe KV Char Class & Escaped Plain Delimiter
# ---------------------------------------------------------------------------


def test_med4_b1_kv_char_class_dash_ordering_and_escaped_pipe(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    # 1. Direct helper checks: `-` placed at end, `\`/`]`/`[`/`^` escaped, no broken ASCII ranges
    cls_dash = _build_kv_char_class(" -", ";")
    assert cls_dash == "[ ;-]"
    assert _check_separator_safe(cls_dash) is True
    rx_dash = re.compile(cls_dash)
    assert rx_dash.fullmatch(" ") is not None
    assert rx_dash.fullmatch(";") is not None
    assert rx_dash.fullmatch("-") is not None
    # Characters in 0x20..0x3B between ' ' and ';' MUST NOT match!
    for forbidden in ("0", "5", "9", "=", '"', "!", "$"):
        assert rx_dash.fullmatch(forbidden) is None

    for raw_existing, extra in (
        ("[- ]", ";"),
        ("]", ";"),
        ("\\", ";"),
        ("^", ";"),
        ("=-", ":"),
        (" ", "|"),
    ):
        built_cls = _build_kv_char_class(raw_existing, extra)
        assert _check_separator_safe(built_cls) is True, f"C5 rejected {built_cls!r}"
        re.compile(built_cls)

    # 2. Full `_generate_single_ops` check on KV with `field_split=" -"` and `|` / `;` sample
    pipeline_name = "logs-kv-test"
    base_pipe = {
        "processors": [
            {
                "kv": {
                    "field": "message",
                    "field_split": " -",
                    "value_split": "=",
                }
            }
        ]
    }
    repair_case = {
        "base_pipeline": pipeline_name,
        "suspects": [{"rank": 1, "pointer": "/processors/0", "divergence_kind": "missing_field"}],
        "pipeline_excerpt": [{"pointer": "/processors/0", "localized": True}],
        "shown_failing": [
            {
                "event_id": sha256_hex(b"kv-pipe-test"),
                "device": "fw-01",
                "message": "user=alice|action=allow;src=192.0.2.10",
                "expected": {"user": "alice", "action": "allow", "src": "192.0.2.10"},
            }
        ],
    }
    ops = _generate_single_ops(
        pipeline_name=pipeline_name,
        repair_case=repair_case,
        base_pipeline_body=base_pipe,
    )
    kv_splits = [
        op["processor"]["kv"]["field_split"]
        for op in ops
        if "kv" in op.get("processor", {})
    ]
    assert "[ ;-]" in kv_splits
    assert "[ -;]" not in kv_splits
    assert "\\|" in kv_splits
    assert "|" not in kv_splits

    # Every single generated KV op MUST pass C5 Linter (zero wasted redos_risk evals!)
    for idx, op in enumerate(ops):
        raw_bytes = canonical_json_bytes(
            {
                "schema_version": "1.0.0",
                "kind": "patch",
                "ops": [op],
                "explanation": f"B1 KV candidate {idx}",
            }
        )
        res = lint_raw_reply(
            raw_bytes,
            job_id=f"job-med4-{idx}",
            case_id="case-0123456789abcdef",
            attempt=1,
            producer="B1 v1 baseline",
            repairer="b1_v1",
            model_id=None,
            request_digest=None,
            base_pipelines={pipeline_name: base_pipe},
            schemas=schemas,
            cas=cas,
        )
        assert res.ok is True, f"B1 generated C5-invalid KV op: {op} -> {res.rejection}"


# ---------------------------------------------------------------------------
# LOW-1: `compute_mde_80` Clamping
# ---------------------------------------------------------------------------


def test_low1_compute_mde_80_clamped_to_feasible_upper_bound() -> None:
    assert compute_mde_80(0, 0.25) == 1.0
    assert compute_mde_80(16, 1.0) == 0.0
    assert compute_mde_80(16, 0.95) == pytest.approx(0.05)

    mde_tier1, unclamped_tier1, reachable_tier1 = compute_mde_80_details(16, 0.6875)
    assert math.isfinite(mde_tier1)
    assert 0.0 < mde_tier1 <= 1.0 - 0.6875 + 1e-6
    assert mde_tier1 == pytest.approx(0.3125, abs=1e-6)
    assert unclamped_tier1 == pytest.approx(0.332038, abs=1e-6)
    assert reachable_tier1 is False

    mde_t2, unclamped_t2, reachable_t2 = compute_mde_80_details(61, 0.25)
    assert reachable_t2 is True
    assert mde_t2 == unclamped_t2

    for n in (1, 10, 16, 30, 61, 100):
        for p0 in (0.0, 0.1, 0.25, 0.5, 0.6875, 0.85, 0.95, 0.99, 1.0):
            mde = compute_mde_80(n, p0)
            assert math.isfinite(mde)
            assert 0.0 <= mde <= max(0.0, 1.0 - p0) + 1e-6
            assert p0 + mde <= 1.0 + 1e-6


# ---------------------------------------------------------------------------
# LOW-2: C3 Upstream-Setter Attribution on Mutating Steps
# ---------------------------------------------------------------------------


def test_low2_c3_attributes_upstream_setter_on_mutating_steps() -> None:
    es_read = ESReadClient(MockESAdapter())

    # 1. Mutating `gsub`: step 0 grok writes clean user.name="ops_user1" (matches expected);
    #    step 1 gsub mutates user.name in-place to "corrupted_ops_user1" (divergent!).
    #    Without recording prev_writer before overwriting field_last_writer[k]=step_idx,
    #    step 0 was completely dropped instead of attributed as upstream_setter.
    msg = "Nov 20 2026 19:01:01 asa-auth-01 %ASA-6-113015: user=ops_user1"
    pipe_gsub = {
        "processors": [
            {"grok": {"field": "message", "patterns": [r"user=(?<user.name>\S+)"]}},
            {"gsub": {"field": "user.name", "pattern": "^", "replacement": "corrupted_"}},
        ]
    }
    shown_gsub = [
        {
            "event_id": sha256_hex(msg.encode()),
            "device": "asa-auth-01",
            "message": msg,
            "expected": {"user": {"name": "ops_user1"}},
        }
    ]
    loc_gsub = localize_suspects(pipeline=pipe_gsub, shown_failing=shown_gsub, es_read=es_read)
    assert len(loc_gsub.suspects) >= 2
    assert loc_gsub.suspects[0] == {
        "rank": 1,
        "pointer": "/processors/1",
        "divergence_kind": "value_divergence",
    }
    assert loc_gsub.suspects[1] == {
        "rank": 2,
        "pointer": "/processors/0",
        "divergence_kind": "upstream_setter",
    }

    # 2. Mutating `convert`: step 0 typed grok writes integer source.port=443 (matches expected);
    #    step 1 convert mutates source.port in-place to float 443.0 (type divergence!).
    msg_port = "Nov 20 2026 19:01:01 asa-fw-01 %ASA-6-302013: port=443"
    pipe_conv = {
        "processors": [
            {"grok": {"field": "message", "patterns": [r"port=%{INT:source.port:int}"]}},
            {"convert": {"field": "source.port", "type": "float"}},
        ]
    }
    shown_port = [
        {
            "event_id": sha256_hex(msg_port.encode()),
            "device": "asa-fw-01",
            "message": msg_port,
            "expected": {"source": {"port": 443}},
        }
    ]
    loc_conv = localize_suspects(pipeline=pipe_conv, shown_failing=shown_port, es_read=es_read)
    assert len(loc_conv.suspects) >= 2
    assert loc_conv.suspects[0] == {
        "rank": 1,
        "pointer": "/processors/1",
        "divergence_kind": "value_divergence",
    }
    assert loc_conv.suspects[1] == {
        "rank": 2,
        "pointer": "/processors/0",
        "divergence_kind": "upstream_setter",
    }
