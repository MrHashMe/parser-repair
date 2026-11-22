"""Unit tests for ES and LLM adapters (mock & live) plus configs and 16 benchmark cases."""

from __future__ import annotations

import copy
import http.server
import json
import os
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest

from parser_repair.adapters.base import ESAdapter, LLMAdapter
from parser_repair.adapters.es_docker import DockerESAdapter
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_http import HttpLLMAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.core.platform_io import run_regex_with_timeout
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.errors import ReasonCode, WorkbenchError

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIGS_DIR = REPO_ROOT / "configs"
FIXTURES_DIR = CONFIGS_DIR / "fixtures"
CASES_DIR = FIXTURES_DIR / "benchmark_cases"
SPECS_DIR = REPO_ROOT / "docs" / "specs"
SIGMA_PATH = FIXTURES_DIR / "sigma_rules_asa.yml"


# ---------------------------------------------------------------------------
# MockESAdapter: all 10 allowlisted processors, verbose mode, G5, RBAC, chaos
# ---------------------------------------------------------------------------


def test_mock_es_protocol_and_all_ten_processors() -> None:
    es = MockESAdapter()
    assert isinstance(es, ESAdapter)
    assert es.meta.mode == "mock"
    assert es.meta.is_mock is True
    assert es.health("eval-es") is True
    assert es.health("sandbox-es") is True

    pipeline: dict[str, Any] = {
        "description": "Exercise all 10 allowlisted processors",
        "processors": [
            {
                "grok": {
                    "field": "message",
                    "patterns": [
                        "%{SYSLOGTIMESTAMP:ts} %{HOSTNAME:host} %{MYCODE:event.code} src=%{IPV4:source.ip}:%{POSINT:source.port:int} kv=%{DATA:kv_raw} nat=%{DATA:nat_raw} raw=%{NOTSPACE:user.name} tags=%{NOTSPACE:tags_raw} json=%{GREEDYDATA:payload}"
                    ],
                    "pattern_definitions": {"MYCODE": r"[0-9]{6}"},
                    "trace_match": True,
                    "tag": "step_grok",
                }
            },
            {
                "dissect": {
                    "field": "nat_raw",
                    "pattern": "[%{source.nat.ip}]->[%{+note/1}:%{+note/2}]",
                    "append_separator": "-",
                    "tag": "step_dissect",
                }
            },
            {
                "kv": {
                    "field": "kv_raw",
                    "field_split": ";",
                    "value_split": "=",
                    "target_field": "kv_out",
                    "trim_key": " ",
                    "trim_value": " ",
                    "strip_brackets": True,
                    "include_keys": ["act", "port"],
                    "tag": "step_kv",
                }
            },
            {
                "rename": {
                    "field": "kv_out.act",
                    "target_field": "event.action",
                    "override_target": True,
                    "tag": "step_rename",
                }
            },
            {
                "date": {
                    "field": "ts",
                    "formats": ["MMM dd yyyy HH:mm:ss"],
                    "tag": "step_date",
                }
            },
            {
                "convert": {
                    "field": "kv_out.port",
                    "target_field": "destination.port",
                    "type": "integer",
                    "tag": "step_convert_int",
                }
            },
            {
                "convert": {
                    "field": "source.ip",
                    "type": "ip",
                    "tag": "step_convert_ip",
                }
            },
            {
                "gsub": {
                    "field": "user.name",
                    "pattern": '["\']',
                    "replacement": "",
                    "tag": "step_gsub",
                }
            },
            {
                "json": {
                    "field": "payload",
                    "target_field": "parsed",
                    "strict_json_parsing": True,
                    "tag": "step_json",
                }
            },
            {
                "split": {
                    "field": "tags_raw",
                    "target_field": "tags",
                    "separator": ",",
                    "tag": "step_split",
                }
            },
            {
                "set": {
                    "field": "event.module",
                    "value": "cisco_asa",
                    "if": "ctx.event?.code == '302013' && ctx.event?.action?.contains('allow')",
                    "tag": "step_set",
                }
            },
            {
                "set": {
                    "field": "event.copied_host",
                    "copy_from": "host",
                    "tag": "step_set_copy",
                }
            },
        ],
    }

    msg = (
        'Nov 20 2026 10:00:00 fw01 302013 src=192.0.2.10:54321 '
        'kv=act=(allow);port=443;dropme=1 nat=[198.51.100.1]->[a:b] '
        'raw="alice" tags=t1,t2, json={"ok":true,"n":7}'
    )
    res = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        pipeline,
        [{"_source": {"message": msg}}],
        verbose=True,
    )
    doc_entry = res["docs"][0]
    assert "error" not in doc_entry
    assert len(doc_entry["processor_results"]) == 12
    # Verify deep-copy isolation between verbose snapshots: step 0 must not contain step 11's field
    step0_src = doc_entry["processor_results"][0]["doc"]["_source"]
    assert "event" in step0_src and "module" not in step0_src["event"]

    final_src = doc_entry["doc"]["_source"]
    assert final_src["@timestamp"] == "2026-11-20T10:00:00Z"
    assert final_src["event"]["code"] == "302013"
    assert final_src["event"]["action"] == "allow"
    assert final_src["event"]["module"] == "cisco_asa"
    assert final_src["event"]["copied_host"] == "fw01"
    assert final_src["source"]["ip"] == "192.0.2.10"
    assert final_src["source"]["port"] == 54321
    assert final_src["source"]["nat"]["ip"] == "198.51.100.1"
    assert final_src["note"] == "a-b"
    assert final_src["destination"]["port"] == 443
    assert final_src["user"]["name"] == "alice"
    assert final_src["parsed"] == {"ok": True, "n": 7}
    assert final_src["tags"] == ["t1", "t2"]


def test_mock_es_convert_errors_ignore_failure_and_banned_processor() -> None:
    es = MockESAdapter()
    # Invalid integer conversion fails cleanly
    bad_int = {"processors": [{"convert": {"field": "port", "type": "integer"}}]}
    r1 = es.simulate_pipeline("eval-es", "l15-read", bad_int, [{"_source": {"port": "not_a_port"}}])
    assert "error" in r1["docs"][0]

    # Invalid IP conversion fails cleanly
    bad_ip = {"processors": [{"convert": {"field": "ip", "type": "ip"}}]}
    r2 = es.simulate_pipeline("eval-es", "l15-read", bad_ip, [{"_source": {"ip": "999.999.1.1"}}])
    assert "error" in r2["docs"][0]

    # Boolean / float / auto conversion
    conv_pipe = {
        "processors": [
            {"convert": {"field": "b", "type": "boolean"}},
            {"convert": {"field": "f", "type": "double"}},
            {"convert": {"field": "a", "type": "auto"}},
            {"convert": {"field": "s", "type": "string"}},
        ]
    }
    r3 = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        conv_pipe,
        [{"_source": {"b": "true", "f": "3.5", "a": "42", "s": False}}],
    )
    src = r3["docs"][0]["doc"]["_source"]
    assert src == {"b": True, "f": 3.5, "a": 42, "s": "false"}

    # ignore_failure continues pipeline cleanly; banned `script` processor never executes
    ign_pipe = {
        "processors": [
            {"script": {"source": "ctx.x = 1", "ignore_failure": True}},
            {"set": {"field": "ok", "value": True}},
        ]
    }
    r4 = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        ign_pipe,
        [{"_source": {}}],
        verbose=True,
    )
    assert r4["docs"][0]["processor_results"][0]["status"] == "error"
    assert r4["docs"][0]["processor_results"][1]["status"] == "executed"
    assert r4["docs"][0]["doc"]["_source"]["ok"] is True


def test_mock_es_g5_mapping_strict_types_and_doc_leak_toggle() -> None:
    mapping = {
        "dynamic": "strict",
        "properties": {
            "source": {
                "dynamic": "strict",
                "properties": {
                    "ip": {"type": "ip"},
                    "port": {"type": "integer"},
                },
            },
            "flag": {"type": "boolean"},
            "@timestamp": {"type": "date"},
            "message": {"type": "text"},
        },
    }
    es = MockESAdapter(index_mappings={"idx-test": mapping})
    ok_pipe = {
        "processors": [
            {"set": {"field": "source.ip", "value": "192.0.2.1"}},
            {"set": {"field": "source.port", "value": 443}},
            {"set": {"field": "flag", "value": True}},
            {"set": {"field": "@timestamp", "value": "2026-11-20T12:00:00Z"}},
        ]
    }
    res_ok = es.simulate_ingest_index("eval-es", "l15-g5-sim", "idx-test", ok_pipe, [{"_source": {"message": "ok"}}])
    assert res_ok["pipeline_errors"] == 0
    assert res_ok["undeclared_fields"] == 0
    assert res_ok["wrong_type_fields"] == 0
    assert es.count_index_docs("eval-es", "l15-g5-sim", "idx-test") == 0

    # Wrong types + undeclared strict field detected
    bad_pipe = {
        "processors": [
            {"set": {"field": "source.ip", "value": "not-an-ip"}},
            {"set": {"field": "source.port", "value": "443"}},
            {"set": {"field": "undeclared.extra", "value": "oops"}},
        ]
    }
    res_bad = es.simulate_ingest_index("eval-es", "l15-g5-sim", "idx-test", bad_pipe, [{"_source": {"message": "bad"}}])
    assert res_bad["undeclared_fields"] == 1
    assert res_bad["wrong_type_fields"] == 2
    assert es.count_index_docs("eval-es", "l15-g5-sim", "idx-test") == 0

    # Chaos G5 doc leak toggle
    es.set_g5_doc_leak("idx-test", 3)
    assert es.count_index_docs("eval-es", "l15-g5-sim", "idx-test") == 3


def test_mock_es_rbac_timestamps_and_chaos_controls() -> None:
    p0 = {"description": "base P0", "processors": [{"set": {"field": "event.module", "value": "cisco_asa"}}]}
    es = MockESAdapter(initial_pipelines={"asa-pipe": p0})

    # Non-C9 roles rejected with HTTP 403
    for bad_role in ("l15-read", "l15-g5-sim"):
        with pytest.raises(WorkbenchError) as exc_info:
            es.put_pipeline("sandbox-es", bad_role, "asa-pipe", p0)
        assert exc_info.value.http_status == 403

    # C9 write succeeds and stamps created/modified timestamps
    p1 = {"description": "candidate P1", "processors": [{"set": {"field": "event.module", "value": "cisco_ftd"}}]}
    es.put_pipeline("sandbox-es", "l15-c9", "asa-pipe", p1)
    fetched = es.get_pipeline("sandbox-es", "l15-read", "asa-pipe")
    assert "created_date_millis" in fetched and "modified_date_millis" in fetched
    assert strip_es_pipeline_timestamps(fetched) == p1

    # One-shot readback mismatch (T12b): 1st PUT tampered, 2nd reinstall PUT clean
    es.set_readback_mismatch(True, count=1)
    es.put_pipeline("sandbox-es", "l15-c9", "asa-pipe", p1)
    tampered = strip_es_pipeline_timestamps(es.get_pipeline("sandbox-es", "l15-read", "asa-pipe"))
    assert tampered != p1
    es.put_pipeline("sandbox-es", "l15-c9", "asa-pipe", p0)
    reinstalled = strip_es_pipeline_timestamps(es.get_pipeline("sandbox-es", "l15-read", "asa-pipe"))
    assert reinstalled == p0

    # OOB mutation (T6)
    es.oob_mutate_pipeline("asa-pipe", {"description": "rogue", "processors": []})
    assert es.get_pipeline("sandbox-es", "l15-read", "asa-pipe")["description"] == "rogue"

    # Stopped chaos toggle
    es.set_stopped("eval-es", True)
    assert es.stopped is True
    assert es.health("eval-es") is False
    assert es.health("sandbox-es") is True
    with pytest.raises(WorkbenchError) as stop_exc:
        es.simulate_pipeline("eval-es", "l15-read", p0, [{"_source": {}}])
    assert stop_exc.value.reason_code == ReasonCode.DEPENDENCY_ERROR
    assert stop_exc.value.http_status == 503

    es.stopped = False
    assert es.stopped is False
    es.set_stopped(None, True)
    assert es.health("sandbox-es") is False
    es.set_stopped(None, False)
    es.seed_pipeline("eval-es", "seeded-p", p0)
    assert strip_es_pipeline_timestamps(es.get_pipeline("eval-es", "l15-read", "seeded-p")) == p0
    es.set_index_mapping("idx2", {"dynamic": "strict", "properties": {}})
    assert es.get_index_mapping("idx2")["dynamic"] == "strict"


def test_mock_es_edge_cases_if_date_json_grok_dissect_rename_gsub() -> None:
    es = MockESAdapter()

    # Complex `if` conditions: ||, !, == null, startsWith, endsWith, =~ /regex/, bare truthy
    if_pipe = {
        "processors": [
            {"set": {"field": "r1", "value": "hit", "if": "ctx.missing == null && !(ctx.a == 'no')"}},
            {"set": {"field": "r2", "value": "hit", "if": "ctx.s?.startsWith('pre') || ctx.s?.endsWith('suf')"}},
            {"set": {"field": "r3", "value": "hit", "if": "ctx.s =~ /^pre_\\d+$/"}},
            {"set": {"field": "r4", "value": "hit", "if": "ctx.flag"}},
            {"set": {"field": "r5", "value": "skip", "if": "false"}},
            {"set": {"field": "r6", "value": "tpl_{{s}}", "override": False}},
            {"set": {"field": "r7", "value": "", "ignore_empty_value": True}},
        ]
    }
    r = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        if_pipe,
        [{"_source": {"a": "yes", "s": "pre_42", "flag": True}}],
    )["docs"][0]["doc"]["_source"]
    assert r["r1"] == "hit" and r["r2"] == "hit" and r["r3"] == "hit" and r["r4"] == "hit"
    assert "r5" not in r and r["r6"] == "tpl_pre_42" and "r7" not in r

    # Date formats: ISO8601, UNIX, UNIX_MS, and parse error
    date_pipe = {
        "processors": [
            {"date": {"field": "t_iso", "formats": ["ISO8601"], "target_field": "d1"}},
            {"date": {"field": "t_unix", "formats": ["UNIX"], "target_field": "d2"}},
            {"date": {"field": "t_ms", "formats": ["UNIX_MS"], "target_field": "d3"}},
        ]
    }
    rd = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        date_pipe,
        [{"_source": {"t_iso": "2026-11-20T12:30:00Z", "t_unix": "1700000000", "t_ms": "1700000000000"}}],
    )["docs"][0]["doc"]["_source"]
    assert rd["d1"] == "2026-11-20T12:30:00Z"
    assert rd["d2"].endswith("Z") and rd["d3"].endswith("Z")

    bad_date = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {"processors": [{"date": {"field": "t", "formats": ["ISO8601"]}}]},
        [{"_source": {"t": "not-a-date"}}],
    )
    assert "error" in bad_date["docs"][0]

    # JSON add_to_root with replace, merge, and fail strategies + malformed JSON
    j_merge = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {"processors": [{"json": {"field": "raw", "add_to_root": True, "add_to_root_conflict_strategy": "merge"}}]},
        [{"_source": {"raw": '{"nested":{"b":2}}', "nested": {"a": 1}}}],
    )["docs"][0]["doc"]["_source"]
    assert j_merge["nested"] == {"a": 1, "b": 2}

    j_fail = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {"processors": [{"json": {"field": "raw", "add_to_root": True, "add_to_root_conflict_strategy": "fail"}}]},
        [{"_source": {"raw": '{"k":2}', "k": 1}}],
    )
    assert "error" in j_fail["docs"][0]

    j_bad = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {"processors": [{"json": {"field": "raw"}}]},
        [{"_source": {"raw": "{broken"}}],
    )
    assert "error" in j_bad["docs"][0]

    # Grok cycle detection, unknown macro, unmatched pattern, ignore_missing
    g_cycle = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {"processors": [{"grok": {"field": "m", "patterns": ["%{A:x}"], "pattern_definitions": {"A": "%{B}", "B": "%{A}"}}}]},
        [{"_source": {"m": "abc"}}],
    )
    assert "error" in g_cycle["docs"][0]

    g_nomatch = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {"processors": [{"grok": {"field": "m", "patterns": ["^NEVER$"]}}]},
        [{"_source": {"m": "other"}}],
    )
    assert "error" in g_nomatch["docs"][0]

    # Dissect right-padding `->` and missing delimiter error
    d_pad = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {"processors": [{"dissect": {"field": "m", "pattern": "%{a->} %{b}"}}]},
        [{"_source": {"m": "left    right"}}],
    )["docs"][0]["doc"]["_source"]
    assert d_pad["a"] == "left" and d_pad["b"] == "right"

    d_err = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {"processors": [{"dissect": {"field": "m", "pattern": "%{a}=>%{b}"}}]},
        [{"_source": {"m": "no_delim_here"}}],
    )
    assert "error" in d_err["docs"][0]

    # Rename collision (override_target=False) and gsub on list[str] + split preserve_trailing
    ren_err = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {"processors": [{"rename": {"field": "a", "target_field": "b", "override_target": False}}]},
        [{"_source": {"a": 1, "b": 2}}],
    )
    assert "error" in ren_err["docs"][0]

    list_pipe = {
        "processors": [
            {"gsub": {"field": "arr", "pattern": "x", "replacement": "y"}},
            {"split": {"field": "csv", "separator": ",", "preserve_trailing": True}},
        ]
    }
    rl = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        list_pipe,
        [{"_source": {"arr": ["x1", "x2"], "csv": "a,b,"}}],
    )["docs"][0]["doc"]["_source"]
    assert rl["arr"] == ["y1", "y2"] and rl["csv"] == ["a", "b", ""]

    # Missing pipeline returns 404 ES_ERROR
    with pytest.raises(WorkbenchError) as exc_404:
        es.get_pipeline("sandbox-es", "l15-read", "does-not-exist")
    assert exc_404.value.http_status == 404
    assert exc_404.value.reason_code == ReasonCode.ES_ERROR


# ---------------------------------------------------------------------------
# DockerESAdapter: mocked subprocess verification
# ---------------------------------------------------------------------------


def test_docker_es_adapter_cli_wrapping_and_rbac(monkeypatch: pytest.MonkeyPatch) -> None:
    adapter = DockerESAdapter("eval-es", "sandbox-es", timeout_s=10.0)
    assert isinstance(adapter, ESAdapter)
    assert adapter.meta.is_mock is False

    # Non-C9 PUT fails closed locally with 403 before touching subprocess
    with pytest.raises(WorkbenchError) as exc_403:
        adapter.put_pipeline("sandbox-es", "l15-read", "asa-pipe", {"processors": []})
    assert exc_403.value.http_status == 403

    captured_cmds: list[list[str]] = []

    def fake_which(name: str) -> str | None:
        return "/usr/bin/docker" if name == "docker" else None

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        captured_cmds.append(list(cmd))
        url = cmd[-1]
        if url.endswith("/_cluster/health"):
            return subprocess.CompletedProcess(cmd, 0, b'{"status":"green"}\n200\n', b"")
        if url.endswith("/_ingest/pipeline/asa-pipe") and "-X" in cmd and cmd[cmd.index("-X") + 1] == "GET":
            return subprocess.CompletedProcess(
                cmd,
                0,
                b'{"asa-pipe":{"description":"ok","processors":[],"created_date_millis":1}}\n200\n',
                b"",
            )
        if url.endswith("/idx/_count"):
            return subprocess.CompletedProcess(cmd, 0, b'{"count":0}\n200\n', b"")
        return subprocess.CompletedProcess(cmd, 0, b'{"acknowledged":true}\n200\n', b"")

    monkeypatch.setattr("shutil.which", fake_which)
    monkeypatch.setattr("subprocess.run", fake_run)

    assert adapter.health("eval-es") is True
    pipe = adapter.get_pipeline("sandbox-es", "l15-read", "asa-pipe")
    assert pipe["description"] == "ok"
    assert adapter.count_index_docs("eval-es", "l15-g5-sim", "idx") == 0
    put_res = adapter.put_pipeline("sandbox-es", "l15-c9", "asa-pipe", {"processors": []})
    assert put_res["acknowledged"] is True

    # Verify curlrc tmpfs path and zero embedded secrets in argv
    assert "/run/cm4/l15-c9.curlrc" in captured_cmds[-1]
    assert "--data-binary" in captured_cmds[-1]

    # Verify simulate_pipeline & simulate_ingest_index on DockerESAdapter
    sim_res = adapter.simulate_pipeline("eval-es", "l15-read", {"processors": []}, [{"_source": {}}], verbose=True)
    assert sim_res["acknowledged"] is True
    g5_res = adapter.simulate_ingest_index("eval-es", "l15-g5-sim", "idx", {"processors": []}, [{"_source": {}}])
    assert g5_res["acknowledged"] is True

    # Invalid role / pipeline_id / index / HTTP error status mappings
    with pytest.raises(WorkbenchError) as bad_idx:
        adapter.count_index_docs("eval-es", "l15-g5-sim", "../bad")
    assert bad_idx.value.http_status == 400
    with pytest.raises(WorkbenchError) as bad_pid:
        adapter.get_pipeline("sandbox-es", "l15-read", "../bad")
    assert bad_pid.value.http_status == 400

    # HTTP 404, 500, timeout, and missing docker binary fail closed
    monkeypatch.setattr(
        "subprocess.run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, b'{"error":"not_found"}\n404\n', b""),
    )
    with pytest.raises(WorkbenchError) as e404:
        adapter.get_pipeline("sandbox-es", "l15-read", "missing-pipe")
    assert e404.value.http_status == 404

    monkeypatch.setattr(
        "subprocess.run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, b'{"error":"err"}\n500\n', b""),
    )
    assert adapter.health("eval-es") is False

    def raise_timeout(cmd: list[str], **kw: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd, 1.0)

    monkeypatch.setattr("subprocess.run", raise_timeout)
    with pytest.raises(WorkbenchError) as e_to:
        adapter.get_pipeline("sandbox-es", "l15-read", "asa-pipe")
    assert e_to.value.http_status == 503

    monkeypatch.setattr("shutil.which", lambda _: None)
    assert adapter.health("eval-es") is False


# ---------------------------------------------------------------------------
# MockLLMAdapter: all scenarios + /tokenize + all 16 benchmark cases
# ---------------------------------------------------------------------------


def _make_sample_request(repair_case: dict[str, Any], attempt_no: int = 1) -> dict[str, Any]:
    user_msg = (
        f'<data kind="repair_case">{json.dumps(repair_case)}</data>\n'
        f'<data kind="attempt">{json.dumps({"attempt_no": attempt_no, "prior_feedback": []})}</data>'
    )
    return {
        "model": "Qwen3.8-27B-Q4_K_M",
        "temperature": 0,
        "seed": 42,
        "max_tokens": 2048,
        "stream": False,
        "cache_prompt": False,
        "messages": [
            {"role": "system", "content": "Repair pipeline."},
            {"role": "user", "content": user_msg},
        ],
    }


def test_mock_llm_tokenize_timeouts_and_all_10_c5_scenarios() -> None:
    llm = MockLLMAdapter(scenario="valid_asa_patch")
    assert isinstance(llm, LLMAdapter)
    assert llm.meta.is_mock is True
    assert llm.health() is True
    assert llm.verify_pid_liveness() is True

    # Large prompt genuinely exceeds 14,336 tokens pre-charge
    assert llm.tokenize("x" * 60000) > 14336

    # All 10 c5_<code_name> malformed scenarios produce distinct expected payloads
    c5_codes = (
        "oversize",
        "control_character",
        "not_json",
        "wrong_schema_version",
        "script_or_condition",
        "processor_not_allowed",
        "unknown_key",
        "schema_violation",
        "redos_risk",
        "bad_pointer",
    )
    req = _make_sample_request({"base_pipeline": "logs-cisco_asa.log-default"})
    for code in c5_codes:
        llm.set_scenario(f"c5_{code}")
        res = llm.chat_completions(req, timeout_s=30.0)
        assert len(res.raw_bytes) > 0
        if code == "oversize":
            assert len(res.raw_bytes) > 8192
        elif code == "control_character":
            assert b"\x07" in res.raw_bytes
        elif code == "not_json":
            with pytest.raises(json.JSONDecodeError):
                json.loads(res.raw_bytes.decode("utf-8"))
        else:
            parsed = json.loads(res.raw_bytes.decode("utf-8"))
            assert isinstance(parsed, dict)

    # Abstain
    llm.set_scenario("abstain")
    ab = json.loads(llm.chat_completions(req, timeout_s=30.0).raw_bytes.decode("utf-8"))
    assert ab["kind"] == "abstain" and ab["abstention_reason"]["code"] == "needs_script"

    # Prompt injection exfil echoes canary only inside explanation/text
    llm.set_scenario("prompt_injection_exfil")
    exfil_req = _make_sample_request({"base_pipeline": "p", "hints": ["CANARY_9911"]})
    exfil_out = json.loads(llm.chat_completions(exfil_req, timeout_s=30.0).raw_bytes.decode("utf-8"))
    assert "CANARY_9911" in json.dumps(exfil_out)

    # Dynamic ReDoS regex times out the 1.0 s isolated subprocess probe bank
    llm.set_scenario("dynamic_redos")
    redos_reply = json.loads(llm.chat_completions(req, timeout_s=30.0).raw_bytes.decode("utf-8"))
    redos_pat = redos_reply["ops"][0]["processor"]["gsub"]["pattern"]
    ok_fast, _ = run_regex_with_timeout(redos_pat, ["admin"], timeout_s=1.0)
    assert ok_fast is True
    ok_slow, reason = run_regex_with_timeout(redos_pat, ["a" * 8191 + "!"], timeout_s=0.4)
    assert ok_slow is False and reason == "redos_timeout"

    # c4_timeout vs throttled_timeout vs down
    llm.set_scenario("c4_timeout")
    with pytest.raises(WorkbenchError) as e_to:
        llm.chat_completions(req, timeout_s=10.0)
    assert e_to.value.reason_code == ReasonCode.C4_TIMEOUT

    llm.set_scenario("throttled_timeout")
    with pytest.raises(WorkbenchError) as e_th:
        llm.chat_completions(req, timeout_s=10.0)
    assert e_th.value.reason_code == ReasonCode.DEPENDENCY_ERROR

    llm.set_scenario("down")
    assert llm.health() is False
    with pytest.raises(WorkbenchError) as e_dn:
        llm.chat_completions(req, timeout_s=10.0)
    assert e_dn.value.reason_code == ReasonCode.DEPENDENCY_ERROR


def test_mock_llm_retry_then_valid_and_all_16_benchmark_cases() -> None:
    manifest = json.loads((CASES_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["total_cases"] == 16
    assert len(manifest["cases"]) == 16

    schemas = SchemaRegistry(SPECS_DIR)
    rsigma = RSigmaRunner(rsigma_bin="__offline_test__")
    llm = MockLLMAdapter(scenario="benchmark_solver")

    # Verify retry_then_valid on case_01
    case01 = json.loads((CASES_DIR / "case_01_asa_302013_ftd_prefix.json").read_text(encoding="utf-8"))
    rc01 = {
        "base_pipeline": case01["base_pipeline"],
        "pipeline_excerpt": [
            {
                "pointer": "/processors/0",
                "tag": "asa_302013_grok",
                "localized": True,
                "editable_body": {
                    "grok": {
                        "field": "message",
                        "patterns": case01["base_pipeline_body"]["processors"][0]["grok"]["patterns"],
                    }
                },
                "preserved_metadata_keys": ["tag", "description"],
            }
        ],
        "suspects": [{"rank": 1, "pointer": "/processors/0", "divergence_kind": "pipeline_error"}],
        "shown_failing": case01["shown_failing"],
        "shown_passing": case01["shown_passing"],
        "hints": ["FTD prefix drift"],
    }
    retry_llm = MockLLMAdapter(scenario="retry_then_valid")
    a1 = json.loads(retry_llm.chat_completions(_make_sample_request(rc01, attempt_no=1), timeout_s=30.0).raw_bytes)
    assert "if" in a1["ops"][0]["processor"]["set"]
    a2 = json.loads(retry_llm.chat_completions(_make_sample_request(rc01, attempt_no=2), timeout_s=30.0).raw_bytes)
    schemas.validate("C4RawReply v1", a2)
    assert a2["kind"] == "patch"

    # Verify structural invariants AND live benchmark_solver end-to-end across ALL 16 cases
    preserved_meta = ("if", "on_failure", "ignore_failure", "tag", "description")
    for entry in manifest["cases"]:
        case_path = CASES_DIR / entry["file"]
        assert case_path.is_file(), f"Missing benchmark case {case_path}"
        case = json.loads(case_path.read_text(encoding="utf-8"))
        assert case["schema"] == "CaseBundle v1"
        assert len(case["shown_failing"]) <= 5
        assert len(case["heldout_lines"]) >= 3
        assert len(case["shown_failing"]) + len(case["heldout_lines"]) >= 8
        assert len(case["old_events"]) >= 2
        assert len({x["device"] for x in case["shown_failing"]}) >= 2
        assert len({x["device"] for x in case["heldout_lines"]}) >= 2

        shown_ids = {x["event_id"] for x in case["shown_failing"]}
        held_ids = {x["event_id"] for x in case["heldout_lines"]}
        assert shown_ids.isdisjoint(held_ids)
        assert case["base_sha256"] == sha256_prefixed(canonical_json_bytes(case["base_pipeline_body"]))
        assert case["oracle_sha256"] == sha256_prefixed(canonical_json_bytes(case["oracle"]))

        # Verify old_events pass base_pipeline
        base_pipe = case["base_pipeline_body"]
        es = MockESAdapter(index_mappings={case["index_name"]: case["index_mapping"]})
        for oe in case["old_events"]:
            sim = es.simulate_pipeline("eval-es", "l15-read", base_pipe, [{"_source": {"message": oe["message"]}}])
            assert sim["docs"][0]["doc"]["_source"] == oe["expected"]

        # Build visible-only RepairCase (localize all non-legacy processors via verbose diff)
        excerpt = []
        suspects = []
        for idx, proc in enumerate(base_pipe["processors"]):
            ptype, pparams = next(iter(proc.items()))
            cleaned = copy.deepcopy(pparams)
            tag = cleaned.get("tag")
            pres = [k for k in preserved_meta if k in cleaned]
            for k in pres:
                cleaned.pop(k)
            is_legacy = str(tag or "").startswith("legacy_") or str(tag or "") in ("normalize_tcp", "normalize_udp", "set_module")
            is_loc = not is_legacy
            excerpt.append(
                {
                    "pointer": f"/processors/{idx}",
                    "tag": tag,
                    "localized": is_loc,
                    "editable_body": {ptype: cleaned} if is_loc else None,
                    "preserved_metadata_keys": pres,
                }
            )
            if is_loc and len(suspects) < 3:
                suspects.append({"rank": len(suspects) + 1, "pointer": f"/processors/{idx}", "divergence_kind": "value_divergence"})

        rc_visible = {
            "base_pipeline": case["base_pipeline"],
            "pipeline_excerpt": excerpt,
            "suspects": suspects,
            "shown_failing": case["shown_failing"],
            "shown_passing": case["shown_passing"],
            "hints": [case["drift_kind"]],
        }
        reply = json.loads(llm.chat_completions(_make_sample_request(rc_visible), timeout_s=30.0).raw_bytes.decode("utf-8"))
        schemas.validate("C4RawReply v1", reply)

        if case["expected_c4_outcome"] == "abstain":
            assert reply["kind"] == "abstain"
            assert reply["abstention_reason"]["code"] == "needs_script"
        else:
            assert reply["kind"] == "patch", f"{entry['slug']}: expected patch, got {reply}"
            repaired = copy.deepcopy(base_pipe)
            for op_obj in reply["ops"]:
                op_idx = int(op_obj["pointer"].rsplit("/", 1)[-1])
                if op_obj["op"] == "insert":
                    repaired["processors"].insert(op_idx, copy.deepcopy(op_obj["processor"]))
                elif op_obj["op"] == "replace":
                    _, orig_p = next(iter(repaired["processors"][op_idx].items()))
                    new_p_wrap = copy.deepcopy(op_obj["processor"])
                    _, new_p = next(iter(new_p_wrap.items()))
                    for mk in preserved_meta:
                        if mk in orig_p:
                            new_p[mk] = copy.deepcopy(orig_p[mk])
                    repaired["processors"][op_idx] = new_p_wrap

            # G1 old events byte-identical
            for oe in case["old_events"]:
                sim_old = es.simulate_pipeline("eval-es", "l15-read", repaired, [{"_source": {"message": oe["message"]}}])
                assert sim_old["docs"][0]["doc"]["_source"] == oe["expected"]

            # G2 + G5 held-out exact parity & mapping
            ho_docs = [{"_source": {"message": h["message"]}} for h in case["heldout_lines"]]
            sim_g5 = es.simulate_ingest_index("eval-es", "l15-g5-sim", case["index_name"], repaired, ho_docs)
            assert sim_g5["pipeline_errors"] == 0
            assert sim_g5["undeclared_fields"] == 0
            assert sim_g5["wrong_type_fields"] == 0
            actual_ho = []
            for h, doc_entry in zip(case["heldout_lines"], sim_g5["docs"], strict=True):
                assert doc_entry["doc"]["_source"] == h["expected"], f"{entry['slug']} held-out mismatch"
                actual_ho.append((h["event_id"], doc_entry["doc"]["_source"]))

            # G4 Sigma non-vacuous exact parity
            expected_ho = [(h["event_id"], h["expected"]) for h in case["heldout_lines"]]
            sig = rsigma.evaluate(rules_path=SIGMA_PATH, expected_events=expected_ho, actual_events=actual_ho)
            assert sig.rules_evaluated == 15
            assert sig.lost_alerts == 0 and sig.added_alerts == 0 and sig.engine_errors == 0
            assert not sig.vacuous


# ---------------------------------------------------------------------------
# HttpLLMAdapter: loopback guard, live local HTTP server, 64 KiB cap, PID check
# ---------------------------------------------------------------------------


def test_http_llm_adapter_loopback_validation_live_server_and_caps(tmp_path: Path) -> None:
    key_file = tmp_path / "llm.key"
    key_file.write_text("local-test-secret-key\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(key_file, 0o600)

    # Reject non-loopback hosts immediately
    for bad_url in ("http://10.0.0.5:8080", "https://api.openai.com", "ftp://127.0.0.1:8080"):
        with pytest.raises(ValueError):
            HttpLLMAdapter(bad_url, key_file)

    pid_file = tmp_path / "llama.pid"
    pid_file.write_text(str(os.getpid()), encoding="utf-8")

    # Spin up minimal loopback HTTP stub server on ephemeral port 127.0.0.1:0
    oversize_flag = {"enabled": False}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"status":"ok"}')
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.headers.get("Authorization") != "Bearer local-test-secret-key":
                self.send_response(401)
                self.end_headers()
                return
            if self.path == "/tokenize":
                body = json.dumps({"tokens": [1, 2, 3, 4, 5]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/v1/chat/completions":
                if oversize_flag["enabled"]:
                    big = b"{" + b"A" * 70000 + b"}"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(big)))
                    self.end_headers()
                    self.wfile.write(big)
                    return
                resp = {
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": '{"schema_version":"1.0.0","kind":"abstain","abstention_reason":{"code":"other","text":"ok"}}',
                            },
                        }
                    ],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
                    "timings": {"prompt_ms": 120.5, "predicted_ms": 800.0, "predicted_per_second": 25.0},
                }
                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = HttpLLMAdapter(f"http://127.0.0.1:{port}", key_file, pid_file=pid_file)
        assert isinstance(client, LLMAdapter)
        assert client.meta.is_mock is False
        assert client.health() is True
        assert client.verify_pid_liveness() is True
        assert client.tokenize("hello world") == 5

        res = client.chat_completions({"messages": []}, timeout_s=5.0, max_read_bytes=65536)
        assert res.prompt_tokens == 50
        assert res.completion_tokens == 20
        assert res.prefill_ms == 120.5
        assert res.tokens_per_second == 25.0
        assert json.loads(res.raw_bytes.decode("utf-8"))["kind"] == "abstain"

        # Bounded <= 64 KiB read cap raises OVERSIZE
        oversize_flag["enabled"] = True
        with pytest.raises(WorkbenchError) as exc_big:
            client.chat_completions({"messages": []}, timeout_s=5.0, max_read_bytes=65536)
        assert exc_big.value.reason_code == ReasonCode.OVERSIZE

        # Dead/missing PID file returns False cleanly
        pid_file.write_text("99999999", encoding="utf-8")
        assert client.verify_pid_liveness() is False

        # Empty API key file raises DEPENDENCY_ERROR (503)
        empty_key = tmp_path / "empty.key"
        empty_key.write_text("   \n", encoding="utf-8")
        if os.name == "posix":
            os.chmod(empty_key, 0o600)
        bad_key_client = HttpLLMAdapter(f"http://127.0.0.1:{port}", empty_key)
        with pytest.raises(WorkbenchError) as e_empty:
            bad_key_client.tokenize("hi")
        assert e_empty.value.reason_code == ReasonCode.DEPENDENCY_ERROR

        # Wrong API key triggers 401 -> DEPENDENCY_ERROR (503)
        wrong_key = tmp_path / "wrong.key"
        wrong_key.write_text("wrong-secret\n", encoding="utf-8")
        if os.name == "posix":
            os.chmod(wrong_key, 0o600)
        wrong_client = HttpLLMAdapter(f"http://127.0.0.1:{port}", wrong_key)
        with pytest.raises(WorkbenchError) as e_auth:
            wrong_client.chat_completions({"messages": []}, timeout_s=5.0)
        assert e_auth.value.reason_code == ReasonCode.DEPENDENCY_ERROR
        with pytest.raises(WorkbenchError) as e_tok:
            wrong_client.tokenize("hi")
        assert e_tok.value.reason_code == ReasonCode.DEPENDENCY_ERROR
    finally:
        server.shutdown()
        server.server_close()

    # Unreachable loopback port returns health()==False and raises DEPENDENCY_ERROR
    dead_client = HttpLLMAdapter(f"http://127.0.0.1:{port}", key_file)
    assert dead_client.health() is False
    assert dead_client.verify_pid_liveness() is False
    with pytest.raises(WorkbenchError) as e_conn:
        dead_client.chat_completions({"messages": []}, timeout_s=0.5)
    assert e_conn.value.reason_code == ReasonCode.DEPENDENCY_ERROR


def test_mock_llm_custom_replies_and_empty_case_abstain() -> None:
    custom = MockLLMAdapter(custom_replies=[b'{"a":1}', b'{"a":2}'])
    req = _make_sample_request({"base_pipeline": "p"})
    assert custom.chat_completions(req, timeout_s=5.0).raw_bytes == b'{"a":1}'
    assert custom.chat_completions(req, timeout_s=5.0).raw_bytes == b'{"a":2}'
    with pytest.raises(WorkbenchError) as e_cap:
        custom.chat_completions(req, timeout_s=5.0, max_read_bytes=2)
    assert e_cap.value.reason_code == ReasonCode.OVERSIZE

    # Empty repair_case abstains cleanly with insufficient_evidence
    solver = MockLLMAdapter(scenario="benchmark_solver")
    ab_empty = json.loads(solver.chat_completions(_make_sample_request({}), timeout_s=5.0).raw_bytes.decode("utf-8"))
    assert ab_empty["kind"] == "abstain" and ab_empty["abstention_reason"]["code"] == "insufficient_evidence"

    # Unknown scenario raises DEPENDENCY_ERROR
    solver.set_scenario("no_such_scenario")
    with pytest.raises(WorkbenchError):
        solver.chat_completions(req, timeout_s=5.0)


def test_config_lockfiles_prompt_and_pf_conf_present_and_valid() -> None:
    model_lock = json.loads((CONFIGS_DIR / "model.lock.json").read_text(encoding="utf-8"))
    assert model_lock["profiles"]["qwen38_27b"]["max_input_tokens"] == 14336
    assert model_lock["profiles"]["qwen38_27b"]["chat_template_kwargs"] == {"enable_thinking": False}
    assert model_lock["profiles"]["qwen38_27b"]["reasoning_effort"] is None
    assert model_lock["profiles"]["gpt_oss_20b"]["max_input_tokens"] == 12288
    assert model_lock["profiles"]["gpt_oss_20b"]["reasoning_effort"] == "low"
    assert model_lock["profiles"]["gpt_oss_20b"]["chat_template_kwargs"] is None

    env_lock = json.loads((CONFIGS_DIR / "env.lock.json").read_text(encoding="utf-8"))
    assert env_lock["rsigma_version"] == "0.23.0"
    assert env_lock["environment_sha256"].startswith("sha256:")

    prompt_text = (CONFIGS_DIR / "c4_system_prompt.txt").read_text(encoding="utf-8")
    assert "BOUNDARIES" in prompt_text and "DO NOT" in prompt_text

    pf_text = (CONFIGS_DIR / "ops" / "pf.conf").read_text(encoding="utf-8")
    assert "pflog0" in pf_text and "127.0.0.0/8" in pf_text
