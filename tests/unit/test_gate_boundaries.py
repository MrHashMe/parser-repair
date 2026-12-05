"""Independent edge cases for the safety gates and real-adapter timeout classification."""

from __future__ import annotations

import copy
import itertools
import json
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_http import HttpLLMAdapter, _StreamState
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c2_store import CaseBundle
from parser_repair.core.c4_adapter import invoke_c4, load_model_profile
from parser_repair.core.c6_c7_gates import _eval_g2_heldout, check_g6_static
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.schemas import SchemaRegistry
from parser_repair.errors import ReasonCode, WorkbenchError


def test_chunk_counts_and_wall_time_cannot_establish_server_decode_speed():
    state = _StreamState(reply_cap=100, token_times=[1.0, 2.0, 3.0])
    profile = HttpLLMAdapter._build_profile(state, t_send=0.0, t_end=4.0)
    assert profile.completion_chunks == 3
    assert profile.completion_tokens_estimated
    assert profile.decode_tok_s == 0
    completion = HttpLLMAdapter._build_completion_result(
        {"usage": {"completion_tokens": 25}}, b"ok", "stop"
    )
    assert completion.completion_tokens == 25
    assert completion.prefill_ms == completion.decode_ms == completion.tokens_per_second == 0


@pytest.mark.parametrize(
    ("n_expected", "n_extra", "score", "status"),
    [
        (949, 102, 0.949, "False"),
        (19, 2, 0.95, "True"),
        (20, 2, 40 / 42, "True"),
    ],
)
def test_g2_field_f1_with_extra_noncritical_fields(n_expected, n_extra, score, status):
    expected = {f"field_{i}": i for i in range(n_expected)}
    actual = {**expected, **{f"extra_{i}": i for i in range(n_extra)}}
    events = [{"event_id": str(i), "message": f"event {i}", "expected": expected} for i in range(3)]
    reader = Mock(spec=ESReadClient)
    reader.simulate.return_value = {"docs": [{"doc": {"_source": actual}} for _ in events]}
    result = _eval_g2_heldout(
        scope="held_out",
        bundle=Mock(heldout_lines=events),
        candidate_pipeline={},
        oracle={},
        critical_fields=set(),
        es_read=reader,
    )[0]
    assert result["missing_or_wrong_ref_fields"] == result["added_critical_fields"] == 0
    assert result["field_f1"] == pytest.approx(score, abs=1e-6)
    assert result["status"] == status


@pytest.mark.parametrize(("width", "should_flag"), [(19, False), (20, True), (500, True)])
@pytest.mark.parametrize("wrapped", [False, True])
def test_g6_bounded_width_on_critical_capture(width, should_flag, wrapped):
    bounded = f".{{1,{width}}}"
    pattern = f"^(?:{bounded})$" if wrapped else bounded
    pipe = {
        "processors": [
            {
                "grok": {
                    "field": "message",
                    "patterns": ["%{TOKEN:source.ip}"],
                    "pattern_definitions": {"TOKEN": pattern},
                }
            }
        ]
    }
    copied, broadened = check_g6_static(proposal=None, candidate_pipeline=pipe, shown_failing=[])
    assert copied == []
    assert bool(broadened) is should_flag


@pytest.mark.parametrize(
    ("raw", "status", "reason", "observed"),
    [
        (
            b'{"timings":{"predicted_n":12,"predicted_ms":2000}}',
            408,
            ReasonCode.DEPENDENCY_ERROR,
            6,
        ),
        (b'{"timings":{"predicted_per_second":16.5}}', 504, ReasonCode.C4_TIMEOUT, 16.5),
        (b'{"timings":{"predicted_per_second":-1}}', 504, ReasonCode.C4_TIMEOUT, None),
        (
            b'{"message":"private model text","usage":{"completion_tokens":80}}',
            408,
            ReasonCode.C4_TIMEOUT,
            None,
        ),
        (b"Gateway Timeout", 504, ReasonCode.C4_TIMEOUT, None),
    ],
)
def test_real_adapter_timeout_reclassification(
    raw,
    status,
    reason,
    observed,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
    monkeypatch,
):
    llm = HttpLLMAdapter("http://127.0.0.1:8080", workbench_config.llm_api_key_file)
    monkeypatch.setattr(llm, "verify_pid_liveness", lambda: True)
    monkeypatch.setattr(llm, "_post_chat", lambda *args, **kwargs: (status, raw, 1000.0))
    with pytest.raises(WorkbenchError) as failed:
        invoke_c4(
            repair_case={},
            attempt_no=1,
            prior_feedback=None,
            llm=llm,
            schemas=schemas,
            config=workbench_config,
            model_profile=load_model_profile(workbench_config),
        )
    assert failed.value.reason_code is reason
    assert failed.value.context.get("observed_tok_s") == observed
    assert "private model text" not in str(failed.value)


@pytest.mark.parametrize(
    ("first_read", "expected_rate"),
    [
        (b'{"timings":{"predicted_per_second":8.5}}', 8.5),
        (b'{"timings":{"predicted_per_second":8', None),
    ],
)
def test_local_read_deadline_uses_only_complete_timing_records(
    first_read, expected_rate, workbench_config, monkeypatch
):
    llm = HttpLLMAdapter("http://127.0.0.1:8080", workbench_config.llm_api_key_file)
    conn = Mock()
    response = conn.getresponse.return_value
    response.status = 200
    response.read1.side_effect = [first_read, TimeoutError()]
    monkeypatch.setattr(llm, "_new_connection", lambda timeout: conn)
    monkeypatch.setattr(llm, "_wait_readable_or_buffered", lambda *args, **kwargs: None)
    monkeypatch.setattr(llm, "_apply_sock_timeout", lambda *args, **kwargs: None)
    with pytest.raises(WorkbenchError) as failed:
        llm.chat_completions({"messages": []}, timeout_s=30)
    assert failed.value.reason_code is ReasonCode.C4_TIMEOUT
    assert failed.value.context.get("observed_tok_s") == expected_rate


@pytest.mark.parametrize(
    ("events", "expected_rate"),
    [
        ([{"usage": {"completion_tokens": 2}}, {"usage": {"completion_tokens": 7}}], 5),
        ([{"timings": {"predicted_n": 24, "predicted_ms": 2000}}], 12),
        ([{"choices": [{"delta": {"content": "one chunk can contain multiple tokens"}}]}], None),
    ],
)
def test_stream_read_timeout_preserves_only_observed_token_rates(
    events, expected_rate, workbench_config, monkeypatch
):
    llm = HttpLLMAdapter("http://127.0.0.1:8080", workbench_config.llm_api_key_file)
    conn = Mock()
    resp = conn.getresponse.return_value
    resp.status = 200
    resp.read1.side_effect = [
        b"".join(b"data: " + json.dumps(ev).encode() + b"\n" for ev in events),
        TimeoutError(),
    ]
    monkeypatch.setattr(llm, "_new_connection", lambda timeout: conn)
    monkeypatch.setattr(llm, "_wait_readable_or_buffered", lambda *args, **kwargs: None)
    monkeypatch.setattr(llm, "_apply_sock_timeout", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        "parser_repair.adapters.llm_http.time.perf_counter", itertools.count(1).__next__
    )
    with pytest.raises(WorkbenchError) as failed:
        llm.profile_streaming_call({"messages": []}, timeout_s=30)
    assert failed.value.reason_code is ReasonCode.C4_TIMEOUT
    assert failed.value.context.get("observed_tok_s") == expected_rate


@pytest.mark.parametrize("case_dir", ["case_06", "case_16"])
def test_heldout_kv_template_variants(case_dir: str, project_root: Path):
    """Exercise a repaired delimiter on independent key orders, optional fields and quoted values."""
    fixtures = project_root / "configs" / "fixtures"
    case_file = next((fixtures / "benchmark_cases").glob(f"{case_dir}_*.json"))
    original = CaseBundle.from_dict(json.loads(case_file.read_text(encoding="utf-8")))
    challenge = json.loads(
        (fixtures / "generalization" / f"{case_dir}.json").read_text(encoding="utf-8")
    )
    visible_messages = {ev["message"] for ev in original.shown_passing + original.shown_failing}
    assert all(ev["message"] not in visible_messages for ev in challenge)
    bundle = replace(original, heldout_lines=challenge)
    base = original.base_pipeline_body
    assert base is not None
    repaired = copy.deepcopy(base)
    for proc in repaired["processors"]:
        if "kv" in proc:
            proc["kv"]["field_split"] = "[ ;]+"
    es = ESReadClient(MockESAdapter())
    for pipe, expected_status in ((base, "False"), (repaired, "True")):
        result = _eval_g2_heldout(
            scope="held_out",
            bundle=bundle,
            candidate_pipeline=pipe,
            oracle={},
            critical_fields=set(),
            es_read=es,
        )[0]
        assert result["distinct_heldout_count"] == len(challenge)
        assert result["status"] == expected_status
