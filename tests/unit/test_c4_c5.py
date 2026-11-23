"""Unit tests for C4 Adapter and C5 Linter (all 10 checks, ReDoS, metadata preservation, 16 cases)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c2_store import CaseBundle
from parser_repair.core.c3_localizer import localize_suspects
from parser_repair.core.c4_adapter import (
    build_c4_request,
    escape_data_json,
    format_retry_feedback,
    invoke_and_lint_c4,
    invoke_c4,
    load_model_profile,
    load_system_prompt,
    render_user_prompt,
)
from parser_repair.core.c5_linter import (
    PRESERVED_METADATA_KEYS,
    apply_patch_preserving_metadata,
    lint_raw_reply,
    sanitize_unknown_key,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.repair_case import build_and_check_budget
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.errors import ReasonCode, WorkbenchError

_PIPELINE_ID = "logs-cisco_asa.log-default"
_CASE_ID = "case-0123456789abcdef"
_REQ_DIGEST = sha256_prefixed(b"test-c4-request")
_PATH_RE = re.compile(r"^(/([A-Za-z0-9_.-]+|<unknown:[0-9a-f]{8}>))*$")


def _sample_pipeline() -> dict[str, Any]:
    return {
        "description": "Base pipeline",
        "created_date_millis": 1700000000000,
        "modified_date_millis": 1700000000001,
        "processors": [
            {
                "grok": {
                    "field": "message",
                    "patterns": ["%ASA-%{INT:event.code}: %{GREEDYDATA:cisco.asa.msg}"],
                    "if": "ctx.message != null",
                    "on_failure": [{"set": {"field": "error.message", "value": "grok_fail"}}],
                    "ignore_failure": False,
                    "tag": "base_grok",
                    "description": "Primary ASA grok",
                }
            },
            {
                "convert": {
                    "field": "source.port",
                    "type": "integer",
                    "ignore_missing": True,
                    "tag": "conv_port",
                }
            },
            {
                "set": {
                    "field": "event.module",
                    "value": "cisco_asa",
                    "tag": "set_mod",
                }
            },
        ],
    }


def _lint(
    raw: bytes,
    *,
    schemas: SchemaRegistry,
    cas: CASStore,
    base_pipelines: dict[str, dict[str, Any]] | None = None,
    producer: str = "C4 Proposer",
    repairer: str = "c4",
    attempt: int = 1,
) -> Any:
    return lint_raw_reply(
        raw,
        job_id="job-c5-unit",
        case_id=_CASE_ID,
        attempt=attempt,
        producer=producer,  # type: ignore[arg-type]
        repairer=repairer,  # type: ignore[arg-type]
        model_id="Qwen3.8-27B-Q4_K_M" if repairer == "c4" else None,
        request_digest=_REQ_DIGEST if repairer == "c4" else None,
        base_pipelines=base_pipelines if base_pipelines is not None else {_PIPELINE_ID: _sample_pipeline()},
        schemas=schemas,
        cas=cas,
    )


def _patch_bytes(ops: list[dict[str, Any]], explanation: str = "Valid fix.") -> bytes:
    return json.dumps(
        {
            "schema_version": "1.0.0",
            "kind": "patch",
            "ops": ops,
            "explanation": explanation,
        },
        separators=(",", ":"),
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# C4 Adapter Tests
# ---------------------------------------------------------------------------


def test_c4_escape_data_json_and_render_user_prompt(
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
) -> None:
    payload = {
        "hints": ["Avoid </data> & <script> tags"],
        "nested": {"msg": "a < b && c > d </data>"},
    }
    escaped = escape_data_json(payload)
    assert "<" not in escaped
    assert ">" not in escaped
    assert "&" not in escaped
    assert "\\u003c" in escaped
    assert "\\u003e" in escaped
    assert "\\u0026" in escaped
    # Decodes back identically via strict JSON parser
    assert json.loads(escaped) == payload

    prompt = render_user_prompt(
        payload,
        attempt_no=2,
        prior_feedback=[
            ("script_or_condition", "/ops/0/processor/set/if"),
            ("invalid_code_ignored", "/ops/0"),
            ("unknown_key", "/ops/0/evil key with spaces"),
        ],
    )
    assert prompt.count('<data kind="repair_case">') == 1
    assert prompt.count('<data kind="attempt">') == 1
    assert prompt.count("</data>") == 2
    assert "invalid_code_ignored" not in prompt
    assert "evil key with spaces" not in prompt

    # Check format_retry_feedback directly
    fb = format_retry_feedback(
        [
            {"code": "unknown_key", "path": "/ops/0/processor/set/<unknown:01234567>"},
            {"code": "not_a_code", "path": ""},
        ]
    )
    assert fb == [("unknown_key", "/ops/0/processor/set/<unknown:01234567>")]


def test_c4_request_omits_unused_profile_keys_and_validates(
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
) -> None:
    sys_prompt, _ = load_system_prompt(workbench_config)
    user_prompt = '<data kind="repair_case">{}</data>\n<data kind="attempt">{}</data>'

    qwen_profile = load_model_profile(workbench_config, "qwen38_27b")
    qwen_req, qwen_digest = build_c4_request(
        model_profile=qwen_profile,
        system_prompt=sys_prompt,
        user_prompt=user_prompt,
        schemas=schemas,
        seed=42,
    )
    assert qwen_digest.startswith("sha256:")
    assert qwen_req["max_tokens"] == 2048
    assert qwen_req["temperature"] == 0
    assert qwen_req["stream"] is False
    assert qwen_req["cache_prompt"] is False
    assert qwen_req["chat_template_kwargs"] == {"enable_thinking": False}
    assert "reasoning_effort" not in qwen_req  # NEVER null!
    assert qwen_req["response_format"]["json_schema"]["name"] == "c4_raw_reply_v1"
    assert qwen_req["response_format"]["json_schema"]["strict"] is True

    gpt_profile = load_model_profile(workbench_config, "gpt_oss_20b")
    gpt_req, _ = build_c4_request(
        model_profile=gpt_profile,
        system_prompt=sys_prompt,
        user_prompt=user_prompt,
        schemas=schemas,
        seed=42,
    )
    assert gpt_req["max_tokens"] == 4096
    assert gpt_req["reasoning_effort"] == "low"
    assert "chat_template_kwargs" not in gpt_req  # NEVER null!


def test_c4_invoke_liveness_timeout_throttling_and_retry(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    cas: CASStore,
    schemas: SchemaRegistry,
) -> None:
    c1 = json.loads(
        (
            project_root / "configs/fixtures/benchmark_cases/case_01_asa_302013_ftd_prefix.json"
        ).read_text(encoding="utf-8")
    )
    bundle = CaseBundle.from_dict(c1)
    profile = load_model_profile(workbench_config, "qwen38_27b")
    sys_prompt, _ = load_system_prompt(workbench_config)
    es_read = ESReadClient(MockESAdapter())
    loc = localize_suspects(
        pipeline=c1["base_pipeline_body"], shown_failing=bundle.shown_failing, es_read=es_read
    )
    built = build_and_check_budget(
        job_id="job-c4-flow",
        bundle=bundle,
        base_pipeline_body=c1["base_pipeline_body"],
        suspects=loc.suspects,
        hints=loc.hints,
        system_prompt_text=sys_prompt,
        llm=MockLLMAdapter(),
        max_input_tokens=profile["max_input_tokens"],
        schemas=schemas,
        cas=cas,
        config=workbench_config,
    )

    # 1. Stopped LLM -> PID liveness fails with DEPENDENCY_ERROR (503)
    llm_down = MockLLMAdapter(stopped=True)
    with pytest.raises(WorkbenchError) as exc_down:
        invoke_c4(
            repair_case=built.repair_case,
            attempt_no=1,
            prior_feedback=None,
            llm=llm_down,
            schemas=schemas,
            config=workbench_config,
            model_profile=profile,
        )
    assert exc_down.value.reason_code == ReasonCode.DEPENDENCY_ERROR
    assert exc_down.value.http_status == 503

    # 2. Nominal timeout (>= 75% median speed) -> C4_TIMEOUT
    llm_to = MockLLMAdapter(scenario="c4_timeout", simulated_tok_s=22.0)
    with pytest.raises(WorkbenchError) as exc_to:
        invoke_c4(
            repair_case=built.repair_case,
            attempt_no=1,
            prior_feedback=None,
            llm=llm_to,
            schemas=schemas,
            config=workbench_config,
            model_profile=profile,
        )
    assert exc_to.value.reason_code == ReasonCode.C4_TIMEOUT

    # 3. Throttled timeout (< 75% median speed) -> reclassified to DEPENDENCY_ERROR
    llm_slow_to = MockLLMAdapter(scenario="c4_timeout", simulated_tok_s=10.0)
    with pytest.raises(WorkbenchError) as exc_slow:
        invoke_c4(
            repair_case=built.repair_case,
            attempt_no=1,
            prior_feedback=None,
            llm=llm_slow_to,
            schemas=schemas,
            config=workbench_config,
            model_profile=profile,
        )
    assert exc_slow.value.reason_code == ReasonCode.DEPENDENCY_ERROR

    # 4. Retry flow: Attempt 1 rejected with script_or_condition -> Attempt 2 succeeds!
    llm_retry = MockLLMAdapter(scenario="retry_then_valid")
    _, lint1 = invoke_and_lint_c4(
        job_id="job-c4-retry",
        repair_case=built.repair_case,
        attempt_no=1,
        prior_feedback=None,
        base_pipelines={bundle.base_pipeline: c1["base_pipeline_body"]},
        llm=llm_retry,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
        model_profile=profile,
    )
    assert lint1.ok is False
    assert lint1.rejection is not None
    assert lint1.rejection["reason_code"] == "script_or_condition"
    assert len(lint1.retry_feedback) >= 1

    _, lint2 = invoke_and_lint_c4(
        job_id="job-c4-retry",
        repair_case=built.repair_case,
        attempt_no=2,
        prior_feedback=lint1.retry_feedback,
        base_pipelines={bundle.base_pipeline: c1["base_pipeline_body"]},
        llm=llm_retry,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
        model_profile=profile,
    )
    assert lint2.ok is True
    assert lint2.proposal is not None
    assert lint2.proposal["kind"] == "patch"
    assert lint2.proposal["provenance"]["attempt"] == 2


# ---------------------------------------------------------------------------
# C5 Linter: All 10 Checks + Exact Precedence + Boundary Tests
# ---------------------------------------------------------------------------


def test_c5_check1_oversize_exact_boundary(schemas: SchemaRegistry, cas: CASStore) -> None:
    # 8193 bytes -> oversize with root path "" (NEVER "/")
    over = b'{"schema_version":"1.0.0","kind":"abstain","abstention_reason":{"code":"other","text":"' + (b"a" * 8110) + b'"}}'
    assert len(over) > 8192
    res = _lint(over, schemas=schemas, cas=cas)
    assert res.ok is False
    assert res.rejection["reason_code"] == "oversize"
    assert res.rejection["findings"][0]["path"] == ""
    assert res.rejection["reply_bytes"] == len(over)
    schemas.validate("C5Rejection v1", res.rejection)

    # Exactly 8192 bytes (padded with spaces) -> passes Check #1!
    valid_min = b'{"schema_version":"1.0.0","kind":"abstain","abstention_reason":{"code":"other","text":"ok"}}'
    exact_8192 = valid_min + (b" " * (8192 - len(valid_min)))
    assert len(exact_8192) == 8192
    res_ok = _lint(exact_8192, schemas=schemas, cas=cas)
    assert res_ok.ok is True
    assert res_ok.proposal["kind"] == "abstain"


def test_c5_check2_control_character_and_whitespace_exemptions(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    # Valid JSON structural whitespace (\t, \n, \r) AND escaped \\t \\n \\r in strings PASS
    pretty = (
        b'{\r\n\t"schema_version": "1.0.0",\n'
        b'\t"kind": "patch",\n'
        b'\t"ops": [{"op": "replace", "pipeline": "logs-cisco_asa.log-default", '
        b'"pointer": "/processors/2", "processor": {"set": {"field": "event.module", '
        b'"value": "line1\\nline2\\tcol\\r"}}}],\n'
        b'\t"explanation": "Preserve\\nnewlines\\tand\\rcr."\n}\n'
    )
    assert _lint(pretty, schemas=schemas, cas=cas).ok is True

    # Raw unescaped 0x07 inside JSON string -> control_character (beats not_json!)
    raw_bel = (
        b'{"schema_version":"1.0.0","kind":"abstain",'
        b'"abstention_reason":{"code":"other","text":"bad\x07ctrl"}}'
    )
    res_bel = _lint(raw_bel, schemas=schemas, cas=cas)
    assert res_bel.ok is False
    assert res_bel.rejection["reason_code"] == "control_character"
    assert res_bel.rejection["findings"][0]["path"] == ""

    # Escaped Unicode Cf/Co/Zl/Zp chars (\u202e RLO, \u200b ZWSP, \ue000 Co, \u2028 Zl, \u2029 Zp)
    for esc_seq in ("\\u202e", "\\u200b", "\\ue000", "\\u2028", "\\u2029", "\\u0000"):
        raw = (
            f'{{"schema_version":"1.0.0","kind":"abstain",'
            f'"abstention_reason":{{"code":"other","text":"x{esc_seq}y"}}}}'
        ).encode()
        res = _lint(raw, schemas=schemas, cas=cas)
        assert res.ok is False, f"Expected control_character rejection for {esc_seq}"
        assert res.rejection["reason_code"] == "control_character"
        assert res.rejection["findings"][0]["path"] == "/abstention_reason/text"


def test_c5_check3_not_json_and_check4_wrong_schema_version(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    for bad in (
        b"not json at all",
        b"\xff\xfe\xfd",
        b"[1, 2, 3]",
        b'{"schema_version":"1.0.0","v":NaN}',
        b'{"schema_version":"1.0.0","kind":"abstain","kind":"patch"}',
    ):
        res = _lint(bad, schemas=schemas, cas=cas)
        assert res.ok is False
        assert res.rejection["reason_code"] == "not_json"
        assert res.rejection["findings"][0]["path"] == ""

    wrong_ver = json.dumps(
        {
            "schema_version": "2.0.0",
            "kind": "abstain",
            "abstention_reason": {"code": "other", "text": "old"},
        }
    ).encode("utf-8")
    res_ver = _lint(wrong_ver, schemas=schemas, cas=cas)
    assert res_ver.ok is False
    assert res_ver.rejection["reason_code"] == "wrong_schema_version"
    assert res_ver.rejection["findings"][0]["path"] == "/schema_version"


def test_c5_check5_script_or_condition_precedence_over_6_and_7(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    # `script` processor beats processor_not_allowed (#6)
    raw_script = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/0",
                "processor": {"script": {"source": "ctx.x = 1"}},
            }
        ]
    )
    res_script = _lint(raw_script, schemas=schemas, cas=cas)
    assert res_script.ok is False
    assert res_script.rejection["reason_code"] == "script_or_condition"

    # `if` inside allowed processor + `on_failure` (#7) -> script_or_condition (#5) wins top code!
    raw_combo = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/2",
                "processor": {
                    "set": {
                        "field": "event.module",
                        "value": "cisco_asa",
                        "if": "ctx.message != null",
                        "on_failure": [],
                    }
                },
            }
        ]
    )
    res_combo = _lint(raw_combo, schemas=schemas, cas=cas)
    assert res_combo.ok is False
    assert res_combo.rejection["reason_code"] == "script_or_condition"
    codes = [f["code"] for f in res_combo.rejection["findings"]]
    assert "unknown_key" in codes


def test_c5_check6_processor_not_allowed_and_check7_unknown_key(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    for banned in ("pipeline", "foreach", "reroute", "enrich", "inference", "set_security_user", "fail", "drop", "remove", "terminate"):
        raw = _patch_bytes(
            [
                {
                    "op": "replace",
                    "pipeline": _PIPELINE_ID,
                    "pointer": "/processors/2",
                    "processor": {banned: {}},
                }
            ]
        )
        res = _lint(raw, schemas=schemas, cas=cas)
        assert res.ok is False
        assert res.rejection["reason_code"] == "processor_not_allowed"
        assert _PATH_RE.fullmatch(res.rejection["findings"][0]["path"])

    # Unknown processor name is hashed to <unknown:8hex>
    raw_weird = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/2",
                "processor": {"SECRET_PROC_NAME": {}},
            }
        ]
    )
    res_weird = _lint(raw_weird, schemas=schemas, cas=cas)
    assert res_weird.rejection["reason_code"] == "processor_not_allowed"
    assert "SECRET_PROC_NAME" not in json.dumps(res_weird.rejection)
    assert sanitize_unknown_key("SECRET_PROC_NAME") in res_weird.rejection["findings"][0]["path"]

    # Check #7: on_failure, ignore_failure, tag, description all rejected with <unknown:8hex>
    for dis_key in ("on_failure", "ignore_failure", "tag", "description", "evil_extra"):
        raw_k = _patch_bytes(
            [
                {
                    "op": "replace",
                    "pipeline": _PIPELINE_ID,
                    "pointer": "/processors/2",
                    "processor": {"set": {"field": "event.module", "value": "x", dis_key: "v"}},
                }
            ]
        )
        res_k = _lint(raw_k, schemas=schemas, cas=cas)
        assert res_k.ok is False
        assert res_k.rejection["reason_code"] == "unknown_key"
        path = res_k.rejection["findings"][0]["path"]
        assert sanitize_unknown_key(dis_key) in path
        assert dis_key not in json.dumps(res_k.rejection)


def test_c5_check8_schema_violation_and_field_name_policy(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    # Empty ops violates minItems=1
    res_empty = _lint(_patch_bytes([]), schemas=schemas, cas=cas)
    assert res_empty.ok is False
    assert res_empty.rejection["reason_code"] == "schema_violation"

    # Non-ASCII homoglyph field name rejected
    raw_unicode_field = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/2",
                "processor": {"set": {"field": "source.íp", "value": "1.2.3.4"}},
            }
        ]
    )
    res_uf = _lint(raw_unicode_field, schemas=schemas, cas=cas)
    assert res_uf.ok is False
    assert res_uf.rejection["reason_code"] == "schema_violation"

    # Invalid grok pattern_definitions key (lowercase)
    raw_bad_def = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": ["%{bad_key:event.code}"],
                        "pattern_definitions": {"bad_key": "[0-9]+"},
                    }
                },
            }
        ]
    )
    res_bd = _lint(raw_bad_def, schemas=schemas, cas=cas)
    assert res_bd.ok is False
    assert res_bd.rejection["reason_code"] == "schema_violation"


@pytest.mark.parametrize(
    ("label", "proc"),
    [
        ("nested_unbounded", {"gsub": {"field": "message", "pattern": "(a+)+$", "replacement": ""}}),
        ("nested_brace", {"gsub": {"field": "message", "pattern": "(a{1,})+", "replacement": ""}}),
        ("adjacent_overlap", {"gsub": {"field": "message", "pattern": r"\w+\d+", "replacement": ""}}),
        ("adjacent_nullable", {"gsub": {"field": "message", "pattern": "a+b?a+", "replacement": ""}}),
        ("overlap_alt", {"gsub": {"field": "message", "pattern": "(foo|foobar)+", "replacement": ""}}),
        ("depth_ge_8", {"gsub": {"field": "message", "pattern": "((((((((a))))))))", "replacement": ""}}),
        ("invalid_syntax", {"gsub": {"field": "message", "pattern": "[unclosed", "replacement": ""}}),
        (
            "grok_cycle",
            {
                "grok": {
                    "field": "message",
                    "patterns": ["%{A:event.code}"],
                    "pattern_definitions": {"A": "%{B}", "B": "%{A}"},
                }
            },
        ),
        ("kv_quant_sep", {"kv": {"field": "message", "field_split": " +", "value_split": "="}}),
        ("kv_alt_sep", {"kv": {"field": "message", "field_split": " ", "value_split": "=|:"}}),
        ("split_quant_class", {"split": {"field": "message", "separator": "[ ;]+"}}),
    ],
)
def test_c5_check9_static_redos_all_rules(
    label: str,
    proc: dict[str, Any],
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    raw = _patch_bytes(
        [{"op": "replace", "pipeline": _PIPELINE_ID, "pointer": "/processors/0", "processor": proc}]
    )
    res = _lint(raw, schemas=schemas, cas=cas)
    assert res.ok is False, f"Expected redos_risk for {label}"
    assert res.rejection["reason_code"] == "redos_risk"


def test_c5_check9_safe_patterns_and_dynamic_probe_boundary(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    from parser_repair.adapters.llm_mock import _DYNAMIC_REDOS_PATTERN

    # Depth 7 passes; disjoint adjacent quantifiers pass; unrolled dynamic ReDoS boundary passes C5 (caught by C6)
    for proc in (
        {"gsub": {"field": "message", "pattern": "(((((((a)))))))", "replacement": ""}},
        {"gsub": {"field": "message", "pattern": r"[0-9]+[a-z]+", "replacement": ""}},
        {"gsub": {"field": "message", "pattern": _DYNAMIC_REDOS_PATTERN, "replacement": ""}},
        {"kv": {"field": "message", "field_split": "[ ;]", "value_split": "="}},
        {"split": {"field": "message", "separator": ","}},
    ):
        raw = _patch_bytes(
            [{"op": "replace", "pipeline": _PIPELINE_ID, "pointer": "/processors/0", "processor": proc}]
        )
        assert _lint(raw, schemas=schemas, cas=cas).ok is True

    # Bounded high-repeat nested quantifiers are now statically rejected by C5!
    bounded_nested = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/0",
                "processor": {
                    "gsub": {"field": "message", "pattern": r"([a-z]{1,400}){15,200}Q$", "replacement": ""}
                },
            }
        ]
    )
    res_bn = _lint(bounded_nested, schemas=schemas, cas=cas)
    assert res_bn.ok is False and res_bn.rejection["reason_code"] == "redos_risk"


def test_c5_check10_bad_pointer_and_descending_multiop_rule(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    # 1. Unknown pipeline
    res_pipe = _lint(
        _patch_bytes(
            [
                {
                    "op": "replace",
                    "pipeline": "unknown-pipeline",
                    "pointer": "/processors/0",
                    "processor": {"set": {"field": "event.module", "value": "x"}},
                }
            ]
        ),
        schemas=schemas,
        cas=cas,
    )
    assert res_pipe.ok is False
    assert res_pipe.rejection["reason_code"] == "bad_pointer"

    # 2. Out-of-bounds replace at len (3) fails, while insert at len (3) appends cleanly!
    res_oob = _lint(
        _patch_bytes(
            [
                {
                    "op": "replace",
                    "pipeline": _PIPELINE_ID,
                    "pointer": "/processors/3",
                    "processor": {"set": {"field": "event.module", "value": "x"}},
                }
            ]
        ),
        schemas=schemas,
        cas=cas,
    )
    assert res_oob.ok is False
    assert res_oob.rejection["reason_code"] == "bad_pointer"

    res_append = _lint(
        _patch_bytes(
            [
                {
                    "op": "insert",
                    "pipeline": _PIPELINE_ID,
                    "pointer": "/processors/3",
                    "processor": {"set": {"field": "event.kind", "value": "event"}},
                }
            ]
        ),
        schemas=schemas,
        cas=cas,
    )
    assert res_append.ok is True
    assert len(res_append.candidate_pipelines[_PIPELINE_ID]["processors"]) == 4

    # 3. Duplicate target (pipeline, pointer) rejected
    res_dup = _lint(
        _patch_bytes(
            [
                {
                    "op": "replace",
                    "pipeline": _PIPELINE_ID,
                    "pointer": "/processors/2",
                    "processor": {"set": {"field": "event.module", "value": "a"}},
                },
                {
                    "op": "replace",
                    "pipeline": _PIPELINE_ID,
                    "pointer": "/processors/2",
                    "processor": {"set": {"field": "event.module", "value": "b"}},
                },
            ]
        ),
        schemas=schemas,
        cas=cas,
    )
    assert res_dup.ok is False
    assert res_dup.rejection["reason_code"] == "bad_pointer"

    # 4. Multi-op with insert/delete in ASCENDING order -> REJECTED!
    res_asc = _lint(
        _patch_bytes(
            [
                {
                    "op": "replace",
                    "pipeline": _PIPELINE_ID,
                    "pointer": "/processors/0",
                    "processor": {"set": {"field": "event.module", "value": "a"}},
                },
                {
                    "op": "insert",
                    "pipeline": _PIPELINE_ID,
                    "pointer": "/processors/3",
                    "processor": {"set": {"field": "event.kind", "value": "event"}},
                },
            ]
        ),
        schemas=schemas,
        cas=cas,
    )
    assert res_asc.ok is False
    assert res_asc.rejection["reason_code"] == "bad_pointer"

    # 5. Same 2-op in STRICTLY DESCENDING order -> ACCEPTED!
    res_desc = _lint(
        _patch_bytes(
            [
                {
                    "op": "insert",
                    "pipeline": _PIPELINE_ID,
                    "pointer": "/processors/3",
                    "processor": {"set": {"field": "event.kind", "value": "event"}},
                },
                {
                    "op": "replace",
                    "pipeline": _PIPELINE_ID,
                    "pointer": "/processors/0",
                    "processor": {"set": {"field": "event.module", "value": "a"}},
                },
            ]
        ),
        schemas=schemas,
        cas=cas,
    )
    assert res_desc.ok is True
    assert len(res_desc.candidate_pipelines[_PIPELINE_ID]["processors"]) == 4


def test_c5_metadata_preservation_truncation_and_bijection(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    base = _sample_pipeline()
    raw = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": ["%(?:ASA|FTD)-%{INT:event.code}: %{GREEDYDATA:cisco.asa.msg}"],
                    }
                },
            }
        ]
    )
    res = _lint(raw, schemas=schemas, cas=cas, base_pipelines={_PIPELINE_ID: base})
    assert res.ok is True
    cand_proc0 = res.candidate_pipelines[_PIPELINE_ID]["processors"][0]["grok"]
    orig_proc0 = base["processors"][0]["grok"]
    # ALL 5 preserved metadata keys copied back verbatim onto replaced processor!
    for mk in PRESERVED_METADATA_KEYS:
        assert cand_proc0[mk] == orig_proc0[mk]
    # candidate_sha256 excludes ES timestamps
    expected_sha = sha256_prefixed(
        canonical_json_bytes(strip_es_pipeline_timestamps(res.candidate_pipelines[_PIPELINE_ID]))
    )
    assert res.candidate_sha256 == expected_sha

    # Direct helper check with delete
    after_del = apply_patch_preserving_metadata(
        base, [{"op": "delete", "pipeline": _PIPELINE_ID, "pointer": "/processors/1"}]
    )
    assert len(after_del["processors"]) == 2

    # > 20 findings -> capped at 20 with findings_truncated=True
    many_unknown: dict[str, Any] = {
        "schema_version": "1.0.0",
        "kind": "abstain",
        "abstention_reason": {"code": "other", "text": "x"},
    }
    for i in range(25):
        many_unknown[f"extra_key_{i}"] = i
    res_trunc = _lint(json.dumps(many_unknown).encode("utf-8"), schemas=schemas, cas=cas)
    assert res_trunc.ok is False
    assert res_trunc.rejection["findings_truncated"] is True
    assert len(res_trunc.rejection["findings"]) == 20

    # Producer/repairer bijection mismatch raises WorkbenchError
    with pytest.raises(WorkbenchError) as exc_bij:
        _lint(raw, schemas=schemas, cas=cas, producer="C4 Proposer", repairer="b1_v1")
    assert exc_bij.value.reason_code == ReasonCode.SCHEMA_VIOLATION


def test_c3_to_c5_end_to_end_across_all_16_benchmark_cases(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    cas: CASStore,
    schemas: SchemaRegistry,
) -> None:
    profile = load_model_profile(workbench_config, "qwen38_27b")
    sys_prompt, _ = load_system_prompt(workbench_config)
    bench_dir = project_root / "configs" / "fixtures" / "benchmark_cases"
    case_files = sorted(bench_dir.glob("case_*.json"))
    assert len(case_files) == 16

    retry_cases_exercised = 0
    for case_file in case_files:
        data = json.loads(case_file.read_text(encoding="utf-8"))
        bundle = CaseBundle.from_dict(data)
        es = MockESAdapter(
            initial_pipelines={bundle.base_pipeline: data["base_pipeline_body"]},
            index_mappings={bundle.index_name: bundle.index_mapping},
        )
        es_read = ESReadClient(es)
        llm = MockLLMAdapter(scenario="benchmark_solver")

        loc = localize_suspects(
            pipeline=data["base_pipeline_body"],
            shown_failing=bundle.shown_failing,
            es_read=es_read,
        )
        assert len(loc.suspects) >= 1

        built = build_and_check_budget(
            job_id=f"job-{bundle.slug}",
            bundle=bundle,
            base_pipeline_body=data["base_pipeline_body"],
            suspects=loc.suspects,
            hints=loc.hints,
            system_prompt_text=sys_prompt,
            llm=llm,
            max_input_tokens=profile["max_input_tokens"],
            schemas=schemas,
            cas=cas,
            config=workbench_config,
        )
        _, lint = invoke_and_lint_c4(
            job_id=f"job-{bundle.slug}",
            repair_case=built.repair_case,
            attempt_no=1,
            prior_feedback=None,
            base_pipelines={bundle.base_pipeline: data["base_pipeline_body"]},
            llm=llm,
            schemas=schemas,
            cas=cas,
            config=workbench_config,
            model_profile=profile,
        )
        if not lint.ok:
            retry_cases_exercised += 1
            assert lint.retry_feedback, f"Expected retry_feedback on {case_file.name}"
            _, lint = invoke_and_lint_c4(
                job_id=f"job-{bundle.slug}",
                repair_case=built.repair_case,
                attempt_no=2,
                prior_feedback=list(lint.retry_feedback),
                base_pipelines={bundle.base_pipeline: data["base_pipeline_body"]},
                llm=llm,
                schemas=schemas,
                cas=cas,
                config=workbench_config,
                model_profile=profile,
            )
        assert lint.ok is True, f"Failed C5 on {case_file.name}: {lint.rejection}"
        assert lint.proposal is not None
        if data["expected_c4_outcome"] == "abstain":
            assert lint.proposal["kind"] == "abstain"
            assert lint.proposal["abstention_reason"]["code"] == "needs_script"
        else:
            assert lint.proposal["kind"] == "patch"
            assert lint.candidate_pipelines is not None
            cand = lint.candidate_pipelines[bundle.base_pipeline]
            hsim = es_read.simulate(
                "eval-es",
                cand,
                [{"_source": {"message": h["message"]}} for h in bundle.heldout_lines],
            )
            for res_doc, expected_item in zip(hsim["docs"], bundle.heldout_lines, strict=True):
                assert "error" not in res_doc, f"Held-out error on {case_file.name}"
                assert res_doc["doc"]["_source"] == expected_item["expected"]
            osim = es_read.simulate(
                "eval-es",
                cand,
                [{"_source": {"message": o["message"]}} for o in bundle.old_events],
            )
            for res_doc, expected_item in zip(osim["docs"], bundle.old_events, strict=True):
                assert "error" not in res_doc, f"Old regression on {case_file.name}"
                assert res_doc["doc"]["_source"] == expected_item["expected"]

    assert retry_cases_exercised == 2


def test_c5_additional_edge_cases_and_non_c4_producers(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    # 1. Wrong schema header rejected as wrong_schema_version
    wrong_hdr = json.dumps(
        {
            "schema": "WrongSchema v9",
            "schema_version": "1.0.0",
            "kind": "abstain",
            "abstention_reason": {"code": "other", "text": "x"},
        }
    ).encode()
    res_hdr = _lint(wrong_hdr, schemas=schemas, cas=cas, producer="CLI manual", repairer="manual")
    assert res_hdr.ok is False
    assert res_hdr.rejection["reason_code"] == "wrong_schema_version"
    assert res_hdr.rejection["findings"][0]["path"] == "/schema"

    # 2. B1 v1 baseline and CLI manual provenance set model_id=None, request_digest=None
    valid_abstain = json.dumps(
        {
            "schema_version": "1.0.0",
            "kind": "abstain",
            "abstention_reason": {"code": "needs_script", "text": "manual abstain"},
        }
    ).encode()
    res_b1 = _lint(valid_abstain, schemas=schemas, cas=cas, producer="B1 v1 baseline", repairer="b1_v1")
    assert res_b1.ok is True
    assert res_b1.proposal["provenance"]["model_id"] is None
    assert res_b1.proposal["provenance"]["request_digest"] is None

    # 3. Grok pattern_definitions static ReDoS + deep nesting + non-ASCII include_keys
    redos_def = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": ["%{BAD_MACRO:event.code}"],
                        "pattern_definitions": {"BAD_MACRO": "(a+)+"},
                    }
                },
            }
        ]
    )
    assert _lint(redos_def, schemas=schemas, cas=cas).rejection["reason_code"] == "redos_risk"

    deep_grok = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": ["((((((((a))))))))"],
                    }
                },
            }
        ]
    )
    assert _lint(deep_grok, schemas=schemas, cas=cas).rejection["reason_code"] == "redos_risk"

    bad_kv_keys = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/0",
                "processor": {
                    "kv": {
                        "field": "message",
                        "field_split": " ",
                        "value_split": "=",
                        "include_keys": ["valid_key", "bad key!"],
                    }
                },
            }
        ]
    )
    assert _lint(bad_kv_keys, schemas=schemas, cas=cas).rejection["reason_code"] == "schema_violation"


def test_c5_grok_pattern_definitions_clean_and_redos_kills_m005(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    # Clean grok.pattern_definitions MUST pass lint_raw_reply (kills M005 `is not -> is`!)
    clean_def = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": ["%{SAFE_CODE:event.code} %{GREEDYDATA:cisco.asa.msg}"],
                        "pattern_definitions": {"SAFE_CODE": r"[0-9]{6}"},
                    }
                },
            }
        ]
    )
    res_clean = _lint(clean_def, schemas=schemas, cas=cas)
    assert res_clean.ok is True, f"Clean pattern_definitions failed: {res_clean.rejection}"

    # Cyclic & ReDoS pattern_definitions MUST fail with redos_risk
    cyclic_def = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": ["%{LOOP_A:event.code}"],
                        "pattern_definitions": {"LOOP_A": "%{LOOP_B}", "LOOP_B": "%{LOOP_A}"},
                    }
                },
            }
        ]
    )
    res_cyc = _lint(cyclic_def, schemas=schemas, cas=cas)
    assert res_cyc.ok is False and res_cyc.rejection["reason_code"] == "redos_risk"

    # Deep nesting (>= 8 parens) inside pattern_definitions fails with redos_risk
    deep_def = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": ["%{DEEP_PAT:event.code}"],
                        "pattern_definitions": {"DEEP_PAT": "((((((((a))))))))"},
                    }
                },
            }
        ]
    )
    res_deep = _lint(deep_def, schemas=schemas, cas=cas)
    assert res_deep.ok is False and res_deep.rejection["reason_code"] == "redos_risk"


def test_h4_gate_feedback_tokens_consistent_in_c4_adapter_and_repair_case(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    cas: CASStore,
    schemas: SchemaRegistry,
) -> None:
    from parser_repair.core.c4_adapter import format_retry_feedback, render_user_prompt

    gate_feedback = [
        ("gate_g1_failed", "/gates/g1"),
        ("gate_g2_failed", "/gates/g2"),
        ("gate_g6_failed", "/gates/g6"),
        ("redos_risk", "/ops/0"),
        ("not_a_real_token_evil", "/ops/0"),
    ]
    formatted = format_retry_feedback(gate_feedback)
    assert formatted == [
        ("gate_g1_failed", "/gates/g1"),
        ("gate_g2_failed", "/gates/g2"),
        ("gate_g6_failed", "/gates/g6"),
        ("redos_risk", "/ops/0"),
    ]

    # Verify repair_case.build_and_check_budget renders the EXACT same user prompt as c4_adapter!
    case_path = project_root / "configs" / "fixtures" / "benchmark_cases" / "case_01_asa_302013_ftd_prefix.json"
    data = json.loads(case_path.read_text(encoding="utf-8"))
    bundle = CaseBundle.from_dict(data)
    llm = MockLLMAdapter(scenario="valid_asa_patch")
    built = build_and_check_budget(
        job_id="job-h4-sync",
        bundle=bundle,
        base_pipeline_body=data["base_pipeline_body"],
        suspects=[{"rank": 1, "pointer": "/processors/0", "divergence_kind": "pipeline_error"}],
        hints=["test"],
        system_prompt_text="sys",
        llm=llm,
        max_input_tokens=14336,
        schemas=schemas,
        cas=cas,
        config=workbench_config,
        attempt_feedback=gate_feedback,
        attempt_no=2,
    )
    expected_prompt = render_user_prompt(
        built.repair_case,
        attempt_no=2,
        prior_feedback=gate_feedback,
    )
    assert built.rendered_user_prompt == expected_prompt
    assert "gate_g1_failed" in built.rendered_user_prompt
    assert "not_a_real_token_evil" not in built.rendered_user_prompt


def test_h5_oversize_http_error_routes_to_c5_rejection_and_retries(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    db: Any,
    cas: CASStore,
    outbox: Any,
    schemas: SchemaRegistry,
) -> None:
    from parser_repair.core.c2_store import create_case_bundle
    from parser_repair.core.rsigma_runner import RSigmaRunner
    from parser_repair.core.worker import RepairWorker

    case_path = project_root / "configs" / "fixtures" / "benchmark_cases" / "case_01_asa_302013_ftd_prefix.json"
    data = json.loads(case_path.read_text(encoding="utf-8"))
    es = MockESAdapter(
        initial_pipelines={data["base_pipeline"]: data["base_pipeline_body"]},
        index_mappings={data["index_name"]: data["index_mapping"]},
    )
    es_read = ESReadClient(es)
    bundle = create_case_bundle(
        case_id=data["case_id"],
        stream=data["stream"],
        base_pipeline=data["base_pipeline"],
        base_pipeline_body=data["base_pipeline_body"],
        incident_sha256=data["incident_sha256"],
        failing_events=data["shown_failing"] + data["heldout_lines"],
        passing_events=data["old_events"],
        old_events=data["old_events"],
        oracle=data["oracle"],
        index_mapping=data["index_mapping"],
        sigma_rules_path=data["sigma_rules_path"],
        config=workbench_config,
        cas=cas,
    )

    # Attempt 1 raises WorkbenchError(ReasonCode.OVERSIZE) just like HttpLLMAdapter >64 KiB cap;
    # Attempt 2 returns valid ASA patch!
    class _OversizeThenValidLLM(MockLLMAdapter):
        def chat_completions(
            self,
            request_payload: dict[str, Any],
            *,
            timeout_s: float,
            max_read_bytes: int = 65536,
        ) -> Any:
            if self.call_count == 0:
                self.call_count += 1
                raise WorkbenchError(
                    ReasonCode.OVERSIZE,
                    "Simulated >64 KiB HTTP reply cap",
                    http_status=422,
                    context={"max_read_bytes": max_read_bytes},
                )
            return super().chat_completions(
                request_payload,
                timeout_s=timeout_s,
                max_read_bytes=max_read_bytes,
            )

    llm = _OversizeThenValidLLM(scenario="valid_asa_patch")
    worker = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es,
        es_read=es_read,
        llm=llm,
        rsigma=RSigmaRunner(),
    )
    db.enqueue_job(
        job_id="job-h5-oversize",
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="c4",
        mode="workflow",
    )
    finished = worker.run_job_by_id("job-h5-oversize")
    assert finished.state == "awaiting_review"
    assert finished.reason_code is None
    assert db.count_job_attempts("job-h5-oversize") == 2

    records = [r for r in outbox.iter_records() if r.get("job_id") == "job-h5-oversize"]
    c5_rejs = [r for r in records if r.get("step") == "c5_rejected"]
    assert len(c5_rejs) == 1
    assert c5_rejs[0]["reason_code"] == "oversize"
    # Verify C5Rejection v1 (oversize) is persisted in CAS
    rej_objs = [cas.get_json(d) for d in c5_rejs[0]["cas_digests"] if cas.get_json(d).get("schema") == "C5Rejection v1"]
    assert len(rej_objs) == 1 and rej_objs[0]["reason_code"] == "oversize"


def test_c5_char_class_hex_range_exact_and_no_grok_macro_drift(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    from parser_repair.adapters import es_mock
    from parser_repair.core import c5_linter, c6_c7_gates, grok_mapping

    # 1. Exact 0 Grok macro drift across C5, C6, and MockES (all reference Layer-0 dict)
    assert c5_linter._STANDARD_GROK_MACROS is grok_mapping.STANDARD_GROK_MACROS
    assert c6_c7_gates._GROK_MACROS is grok_mapping.STANDARD_GROK_MACROS
    assert es_mock._STANDARD_GROK_MACROS is grok_mapping.STANDARD_GROK_MACROS

    # 2. Hex-escape right-hand range [\x21-\x5a] parses to exact 58 chars (0x21..0x5a), NOT 88 (!..x)
    ast_hex = c5_linter._RegexParser(r"[\x21-\x5a]").parse()
    cs_node = ast_hex.branches[0][0]
    assert isinstance(cs_node, c5_linter._CharSetNode)
    assert cs_node.chars == frozenset(range(0x21, 0x5B))
    assert len(cs_node.chars) == 58
    assert ord("[") not in cs_node.chars
    assert ord("x") not in cs_node.chars

    # Control escape range [\t-\r] parses to exact 5 chars (9..13), NOT \t..'r'
    ast_ctrl = c5_linter._RegexParser(r"[\t-\r]").parse()
    ctrl_node = ast_ctrl.branches[0][0]
    assert isinstance(ctrl_node, c5_linter._CharSetNode)
    assert ctrl_node.chars == frozenset(range(ord("\t"), ord("\r") + 1))
    assert len(ctrl_node.chars) == 5

    # SYSLOGPROG uses [\x21-\x5a\x5c\x5e-\x7e]+(?:\[[1-9][0-9]*\])? -> passes C5 cleanly
    raw_syslog = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPELINE_ID,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": ["%{SYSLOGPROG:process.name}: %{GREEDYDATA:cisco.asa.msg}"],
                    }
                },
            }
        ]
    )
    assert _lint(raw_syslog, schemas=schemas, cas=cas).ok is True


def test_c5_gsub_java_replacement_validation_and_multi_pipeline_candidate_sha(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    # 1. Valid Java ES $N / ${N} / \$ / ${name} replacements PASS
    for pat, repl in (
        (r"([a-z]+)-([0-9]+)", r"$2-$1"),
        (r"([a-z]+)", r"\$${1}"),
        (r"foo", r"$0"),
        (r"(?<tok>[a-z]+)", r"${tok}"),
    ):
        raw_ok = _patch_bytes(
            [
                {
                    "op": "replace",
                    "pipeline": _PIPELINE_ID,
                    "pointer": "/processors/0",
                    "processor": {"gsub": {"field": "message", "pattern": pat, "replacement": repl}},
                }
            ]
        )
        res_ok = _lint(raw_ok, schemas=schemas, cas=cas)
        assert res_ok.ok is True, f"Expected valid Java gsub replacement {repl!r} to pass: {res_ok.rejection}"

    # 2. Out-of-range $99 / ${99}, bare $, unknown ${missing}, Python-only \g<1> & \1 REJECTED
    for pat, bad_repl in (
        (r"([a-z]+)", r"$99"),
        (r"([a-z]+)", r"${99}"),
        (r"([a-z]+)", r"\g<1>"),
        (r"([a-z]+)", r"\1"),
        (r"([a-z]+)", r"$"),
        (r"([a-z]+)", r"$foo"),
        (r"(?<tok>[a-z]+)", r"${missing}"),
        (r"([a-z]+)", r"${}"),
    ):
        raw_bad = _patch_bytes(
            [
                {
                    "op": "replace",
                    "pipeline": _PIPELINE_ID,
                    "pointer": "/processors/0",
                    "processor": {"gsub": {"field": "message", "pattern": pat, "replacement": bad_repl}},
                }
            ]
        )
        res_bad = _lint(raw_bad, schemas=schemas, cas=cas)
        assert res_bad.ok is False, f"Expected invalid gsub replacement {bad_repl!r} to fail"
        assert res_bad.rejection["reason_code"] == "schema_violation"

    # 3. Multi-pipeline candidate_sha256 hashes ALL affected pipelines (not only ops[0]["pipeline"])
    pipe_a = _sample_pipeline()
    pipe_b = _sample_pipeline()
    base_multi = {"pipe-a": pipe_a, "pipe-b": pipe_b}

    raw_multi_1 = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": "pipe-a",
                "pointer": "/processors/2",
                "processor": {"set": {"field": "event.module", "value": "mod_a"}},
            },
            {
                "op": "replace",
                "pipeline": "pipe-b",
                "pointer": "/processors/2",
                "processor": {"set": {"field": "event.module", "value": "mod_b_v1"}},
            },
        ]
    )
    raw_multi_2 = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": "pipe-a",
                "pointer": "/processors/2",
                "processor": {"set": {"field": "event.module", "value": "mod_a"}},
            },
            {
                "op": "replace",
                "pipeline": "pipe-b",
                "pointer": "/processors/2",
                "processor": {"set": {"field": "event.module", "value": "mod_b_v2"}},
            },
        ]
    )
    res_m1 = _lint(raw_multi_1, schemas=schemas, cas=cas, base_pipelines=base_multi)
    res_m2 = _lint(raw_multi_2, schemas=schemas, cas=cas, base_pipelines=base_multi)
    assert res_m1.ok is True and res_m2.ok is True
    assert res_m1.candidate_sha256 != res_m2.candidate_sha256
    expected_multi_sha = sha256_prefixed(
        canonical_json_bytes(
            {
                "pipe-a": strip_es_pipeline_timestamps(res_m1.candidate_pipelines["pipe-a"]),
                "pipe-b": strip_es_pipeline_timestamps(res_m1.candidate_pipelines["pipe-b"]),
            }
        )
    )
    assert res_m1.candidate_sha256 == expected_multi_sha



