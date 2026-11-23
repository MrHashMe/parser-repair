"""Permanent adversarial regression suite verifying all 15 Round 1 (RT1) security & fuzz findings.

Covers every Critical, High, Medium, and Low PoC reported by `rt1-security-fuzz`:
  #1  [CRITICAL] Arbitrary write outside var/ (backup & export-evidence containment)
  #2  [CRITICAL] Double C5 + C6 ReDoS bypasses & Grok billion-laughs OOM bomb
  #3  [CRITICAL] Evidence zip duplicate entries & Windows drive-letter Zip Slip
  #4  [HIGH]     C5 linter crashes (RecursionError, 1e400, lone surrogate) & worker deadlock
  #5  [HIGH]     MockESAdapter unhandled exceptions on gsub/dissect/grok/date patches
  #6  [HIGH]     Unauthenticated HTTP 500 on non-ASCII Bearer header & non-UTF8 api.token
  #7  [HIGH]     Auth before body parsing + 1 MiB HTTP body limit + 64 KiB manual_patch_json cap
  #8  [HIGH]     Held-out/shown raw logs & LLM rationale redaction inside evidence_<job_id>.zip
  #9  [MEDIUM]   NaN/Infinity JSON bodies, NUL bytes & catch-all sanitized 500 handler
  #10 [MEDIUM]   C5 empty pipeline (`processors: []`) & protected metadata stripping via delete
  #11 [MEDIUM]   delete-expired Windows ADS `::$DATA` & directory tombstone rejection
  #12 [MEDIUM]   render_c8_report(job_id=...) path traversal containment
  #13 [MEDIUM]   Loopback Host header validation & secondary security headers on /report
  #14 [LOW]      Strict single-space Bearer parsing & multiple Authorization headers
  #15 [LOW]      Strict JSON Schema anchored `$` trailing-`\\n` rejection
"""

from __future__ import annotations

import asyncio
import copy
import dataclasses
import hashlib
import json
import os
import subprocess
import sys
import time
import warnings
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.api.app import create_app
from parser_repair.config import WorkbenchConfig
from parser_repair.core import backup, c2_store, c5_linter, c6_c7_gates, c8_report, evidence_export
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import SchemaRegistry, sha256_hex, utc_now_iso
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import ReasonCode, WorkbenchError

_STREAM = "cisco-asa"
_PIPE_ID = "logs-cisco_asa.log-default"
_CASE_ID = "case-0123456789abcdef"


def _auth_headers(config: WorkbenchConfig) -> dict[str, str]:
    tok = config.api_token_file.read_text(encoding="utf-8").strip()
    return {"Authorization": f"Bearer {tok}"}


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


def _sample_pipeline() -> dict[str, Any]:
    return {
        "description": "RT1 test pipeline",
        "processors": [
            {
                "grok": {
                    "field": "message",
                    "patterns": ["%ASA-%{INT:event.code}: %{GREEDYDATA:cisco.asa.msg}"],
                    "if": "ctx.message != null",
                    "on_failure": [{"set": {"field": "error.message", "value": "grok_fail"}}],
                    "ignore_failure": False,
                    "tag": "base_grok",
                }
            },
            {
                "convert": {
                    "field": "source.port",
                    "type": "integer",
                    "ignore_missing": True,
                }
            },
            {
                "set": {
                    "field": "event.module",
                    "value": "cisco_asa",
                }
            },
        ],
    }


def _patch_bytes(ops: list[dict[str, Any]], explanation: str = "RT1 test patch.") -> bytes:
    return json.dumps(
        {
            "schema_version": "1.0.0",
            "kind": "patch",
            "ops": ops,
            "explanation": explanation,
        },
        separators=(",", ":"),
    ).encode("utf-8")


def _lint(
    raw: bytes,
    *,
    schemas: SchemaRegistry,
    cas: CASStore,
    base_pipelines: dict[str, dict[str, Any]] | None = None,
) -> c5_linter.C5LintResult:
    return c5_linter.lint_raw_reply(
        raw,
        job_id="job-rt1-c5",
        case_id=_CASE_ID,
        attempt=1,
        producer="CLI manual",
        repairer="manual",
        model_id=None,
        request_digest=None,
        base_pipelines=base_pipelines if base_pipelines is not None else {_PIPE_ID: _sample_pipeline()},
        schemas=schemas,
        cas=cas,
    )


async def _raw_asgi_request(
    app: Any,
    *,
    method: str,
    path: str,
    headers: list[tuple[bytes, bytes]],
    body_chunks: list[bytes] | None = None,
    query_string: bytes = b"",
) -> tuple[int, dict[bytes, bytes], bytes]:
    """Invoke a FastAPI/ASGI app directly with arbitrary raw header bytes & streaming chunks."""
    chunks = list(body_chunks) if body_chunks is not None else [b""]
    idx = 0

    async def _receive() -> dict[str, Any]:
        nonlocal idx
        if idx < len(chunks):
            chunk = chunks[idx]
            idx += 1
            return {
                "type": "http.request",
                "body": chunk,
                "more_body": idx < len(chunks),
            }
        return {"type": "http.request", "body": b"", "more_body": False}

    status_code = 0
    resp_headers: dict[bytes, bytes] = {}
    resp_body: list[bytes] = []

    async def _send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", []):
                resp_headers[bytes(k).lower()] = bytes(v)
        elif message["type"] == "http.response.body":
            resp_body.append(bytes(message.get("body", b"")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query_string,
        "headers": headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8000),
    }
    await app(scope, _receive, _send)
    return (status_code, resp_headers, b"".join(resp_body))


def _seed_api_case_and_job(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    *,
    llm_scenario: str = "valid_asa_patch",
) -> tuple[Any, TestClient, dict[str, str], str, str]:
    fx = _load_asa_fixtures(project_root)
    es = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    llm = MockLLMAdapter(scenario=llm_scenario)
    app = create_app(workbench_config, es_adapter=es, llm_adapter=llm)
    client = TestClient(app)
    headers = _auth_headers(workbench_config)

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
    assert r_scan.status_code == 200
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
    return (app, client, headers, case_id, job_id)


# ---------------------------------------------------------------------------
# Finding #1 [CRITICAL]: Arbitrary Write Outside var/
# ---------------------------------------------------------------------------


def test_rt1_01_backup_and_export_containment_blocks_outside_writes(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    tmp_path: Path,
) -> None:
    app, client, headers, _case_id, job_id = _seed_api_case_and_job(workbench_config, project_root)
    outside_backup = tmp_path / "outside_backup"
    outside_export = tmp_path / "outside_export"

    bad_targets = [
        str(outside_backup),
        "\\\\evil-server\\share\\exfil",
        "//evil-server/share/exfil",
        "../escape_dir",
        "sub/../../escape_dir",
        "C:drive_rel",
        "sub::$DATA",
        "/abs/posix/path",
        "",
    ]

    for bad in bad_targets:
        r_bak = client.post("/v1/backup", headers=headers, json={"target_dir": bad})
        assert r_bak.status_code == 422, f"Expected 422 for backup target_dir={bad!r}, got {r_bak.status_code}"
        r_exp = client.post(
            f"/v1/jobs/{job_id}/export-evidence",
            headers=headers,
            params={"out_dir": bad},
        )
        assert r_exp.status_code == 422, f"Expected 422 for export out_dir={bad!r}, got {r_exp.status_code}"

    # Outside export absolute path specifically tested
    r_exp_abs = client.post(
        f"/v1/jobs/{job_id}/export-evidence",
        headers=headers,
        params={"out_dir": str(outside_export)},
    )
    assert r_exp_abs.status_code == 422
    assert not outside_backup.exists()
    assert not outside_export.exists()

    # Valid relative subdirectories inside backups_dir / exports_dir SUCCEED!
    r_bak_ok = client.post("/v1/backup", headers=headers, json={"target_dir": "daily/sub"})
    assert r_bak_ok.status_code == 201, r_bak_ok.text
    snap_path = Path(r_bak_ok.json()["snapshot_dir"]).resolve()
    assert snap_path.is_relative_to((workbench_config.backups_dir / "daily" / "sub").resolve())

    r_exp_ok = client.post(
        f"/v1/jobs/{job_id}/export-evidence",
        headers=headers,
        params={"out_dir": "audit/sub"},
    )
    assert r_exp_ok.status_code == 200, r_exp_ok.text
    zip_path = Path(r_exp_ok.json()["zip_path"]).resolve()
    assert zip_path.is_relative_to((workbench_config.exports_dir / "audit" / "sub").resolve())
    assert zip_path.is_file()

    # Direct calls still reject UNC, NUL, and ADS even without allowed_root, while permitting tmp_path!
    for direct_bad in ("\\\\host\\share", "//host/share", "sub\x00x", str(tmp_path / "x::$DATA")):
        with pytest.raises(WorkbenchError) as exc_b:
            backup.create_snapshot(
                db=app.state.db,
                outbox=app.state.outbox,
                config=workbench_config,
                target_root=direct_bad,
            )
        assert exc_b.value.http_status == 422
        with pytest.raises(WorkbenchError) as exc_e:
            evidence_export.export_job_evidence(
                job_id=job_id,
                db=app.state.db,
                cas=app.state.cas,
                outbox=app.state.outbox,
                config=workbench_config,
                output_dir=direct_bad,
            )
        assert exc_e.value.http_status == 422

    # Direct tmp_path call still works cleanly
    direct_out = tmp_path / "direct_local_export"
    exp_direct = evidence_export.export_job_evidence(
        job_id=job_id,
        db=app.state.db,
        cas=app.state.cas,
        outbox=app.state.outbox,
        config=workbench_config,
        output_dir=direct_out,
    )
    assert exp_direct.zip_path.parent.resolve() == direct_out.resolve()


# ---------------------------------------------------------------------------
# Finding #2 [CRITICAL]: Double C5 + C6 ReDoS Bypasses & Grok Billion-Laughs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "pattern"),
    [
        ("verbose_comment_bypass_a", "(?x)#)\n(a+)+$"),
        ("verbose_comment_bypass_z", "(?x)#)\n(z+)+$"),
        ("bounded_outer_50", "(a+){1,50}$"),
        ("bounded_inner_50", "(a{1,50})+$"),
        ("bounded_both_30", "(a{1,30}){1,30}$"),
        ("bounded_overlap_alt_30", "(a|aa){1,30}$"),
        ("optional_overlap_right", "(aa?)+$"),
        ("optional_overlap_left", "(a?a)+$"),
        ("grouped_adjacent_unbounded", "(a+)(a+)(a+)(a+)(a+)$"),
        ("inline_i_alt", "(?i)(a|A)+$"),
        ("inline_i_adj", "(?i)a+A+$"),
        ("inline_s_dot_nl", r"(?s).+\n+$"),
        ("numeric_backref", r"(\w+)\1+$"),
        ("named_backref", r"(?P<x>\w+)(?P=x)+$"),
        ("unmatched_close_paren", "a+)b"),
    ],
)
def test_rt1_02_c5_blocks_all_static_redos_bypasses(
    label: str,
    pattern: str,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    raw = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPE_ID,
                "pointer": "/processors/0",
                "processor": {"gsub": {"field": "message", "pattern": pattern, "replacement": ""}},
            }
        ]
    )
    res = _lint(raw, schemas=schemas, cas=cas)
    assert res.ok is False, f"C5 failed to reject {label}: {pattern!r}"
    assert res.rejection is not None and res.rejection["reason_code"] == "redos_risk"


def test_rt1_02_grok_unknown_macro_billion_laughs_depth_and_c6_witness_probes(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    # 1. Unknown macro + bounded ReDoS: BOTH C5 AND C6 MUST reject!
    unknown_evil_proc = {
        "grok": {
            "field": "message",
            "patterns": ["%{EVIL}"],
            "pattern_definitions": {"EVIL": "%{COMMONAPACHELOG}(a+){1,50}$"},
        }
    }
    res_c5_u = _lint(
        _patch_bytes(
            [{"op": "replace", "pipeline": _PIPE_ID, "pointer": "/processors/0", "processor": unknown_evil_proc}]
        ),
        schemas=schemas,
        cas=cas,
    )
    assert res_c5_u.ok is False and res_c5_u.rejection["reason_code"] == "redos_risk"

    ok_c6_u, failed_c6_u = c6_c7_gates.run_dynamic_redos_bank({"processors": [unknown_evil_proc]}, timeout_s=0.5)
    assert ok_c6_u is False and len(failed_c6_u) >= 1

    # 2. (?x)#)\n(z+)+$ ALSO caught by C6 dynamic witness probe bank (defense-in-depth)!
    z_evil = {"processors": [{"gsub": {"field": "message", "pattern": "(?x)#)\n(z+)+$", "replacement": ""}}]}
    ok_c6_z, failed_c6_z = c6_c7_gates.run_dynamic_redos_bank(z_evil, timeout_s=0.5)
    assert ok_c6_z is False and any("redos_timeout" in f for f in failed_c6_z)

    # 3. 5x %{GREEDYDATA}X polynomial chain rejected by C5!
    greedy5_proc = {
        "grok": {
            "field": "message",
            "patterns": ["%{GREEDYDATA}X" * 5],
        }
    }
    res_g5 = _lint(
        _patch_bytes(
            [{"op": "replace", "pipeline": _PIPE_ID, "pointer": "/processors/0", "processor": greedy5_proc}]
        ),
        schemas=schemas,
        cas=cas,
    )
    assert res_g5.ok is False and res_g5.rejection["reason_code"] == "redos_risk"

    # 4. Expanded Grok nesting depth >= 8 rejected post-expansion!
    deep_expand_proc = {
        "grok": {
            "field": "message",
            "patterns": ["%{L1}"],
            "pattern_definitions": {
                "L1": "((%{L2}))",
                "L2": "((%{L3}))",
                "L3": "((%{L4}))",
                "L4": "(a)",
            },
        }
    }
    res_depth = _lint(
        _patch_bytes(
            [{"op": "replace", "pipeline": _PIPE_ID, "pointer": "/processors/0", "processor": deep_expand_proc}]
        ),
        schemas=schemas,
        cas=cas,
    )
    assert res_depth.ok is False and res_depth.rejection["reason_code"] == "redos_risk"

    # 5. Grok billion-laughs bomb (depth 7, branching 20) stopped instantaneously in C5, C6 & MockES!
    bomb_defs = {
        "D0": "a",
        "D1": "%{D0}" * 20,
        "D2": "%{D1}" * 20,
        "D3": "%{D2}" * 20,
        "D4": "%{D3}" * 20,
        "D5": "%{D4}" * 20,
        "D6": "%{D5}" * 20,
    }
    bomb_proc = {"grok": {"field": "message", "patterns": ["%{D6}"], "pattern_definitions": bomb_defs}}

    t0 = time.perf_counter()
    res_bomb = _lint(
        _patch_bytes(
            [{"op": "replace", "pipeline": _PIPE_ID, "pointer": "/processors/0", "processor": bomb_proc}]
        ),
        schemas=schemas,
        cas=cas,
    )
    assert (time.perf_counter() - t0) < 1.0
    assert res_bomb.ok is False and res_bomb.rejection["reason_code"] == "redos_risk"

    ok_c6_b, failed_c6_b = c6_c7_gates.run_dynamic_redos_bank({"processors": [bomb_proc]}, timeout_s=0.5)
    assert ok_c6_b is False and len(failed_c6_b) >= 1

    es = MockESAdapter()
    sim_bomb = es.simulate_pipeline(
        "eval-es",
        "l15-read",
        {"processors": [bomb_proc]},
        [{"_source": {"message": "aaaa"}}],
    )
    assert "error" in sim_bomb["docs"][0]
    assert sim_bomb["docs"][0]["error"]["type"] == "illegal_argument_exception"


# ---------------------------------------------------------------------------
# Finding #3 [CRITICAL]: Evidence Zip Duplicate Entries & Windows Drive-Letter Zip Slip
# ---------------------------------------------------------------------------


def test_rt1_03_evidence_zip_blocks_duplicates_drive_letters_and_symlinks(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    tmp_path: Path,
) -> None:
    app, _client, _headers, _case_id, job_id = _seed_api_case_and_job(workbench_config, project_root)
    exp = evidence_export.export_job_evidence(
        job_id=job_id,
        db=app.state.db,
        cas=app.state.cas,
        outbox=app.state.outbox,
        config=workbench_config,
    )
    with zipfile.ZipFile(exp.zip_path, "r") as zf:
        verify_py_src = zf.read("verify.py").decode("utf-8")
    verify_py_file = tmp_path / "standalone_verify.py"
    verify_py_file.write_text(verify_py_src, encoding="utf-8")

    def _run_verify_py(target: Path) -> int:
        proc = subprocess.run(  # noqa: S603
            [sys.executable, str(verify_py_file), str(target)],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode

    # 1. Duplicate zip member (tampered first, authentic second) -> BOTH verifiers MUST reject!
    dup_zip = tmp_path / "dup_member.zip"
    good_bytes = b"authentic-report-bytes"
    manifest_good = f"{sha256_hex(good_bytes)}  reports/job-1.html\n".encode()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(dup_zip, "w") as zf:
            zf.writestr("reports/job-1.html", b"TAMPERED-BYTES")
            zf.writestr("reports/job-1.html", good_bytes)
            zf.writestr("MANIFEST.sha256", manifest_good)
    ok_dup, errs_dup = evidence_export.verify_evidence_zip(dup_zip)
    assert ok_dup is False and any("Duplicate" in e for e in errs_dup)
    assert _run_verify_py(dup_zip) != 0

    # 2. Duplicate MANIFEST.sha256 entry -> BOTH verifiers MUST reject!
    dup_man_zip = tmp_path / "dup_manifest.zip"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(dup_man_zip, "w") as zf:
            zf.writestr("reports/job-1.html", good_bytes)
            zf.writestr("MANIFEST.sha256", b"0" * 64 + b"  reports/job-1.html\n")
            zf.writestr("MANIFEST.sha256", manifest_good)
    ok_dm, _ = evidence_export.verify_evidence_zip(dup_man_zip)
    assert ok_dm is False
    assert _run_verify_py(dup_man_zip) != 0

    # 3. Duplicate lines inside MANIFEST.sha256 -> BOTH verifiers MUST reject!
    dup_line_zip = tmp_path / "dup_manifest_line.zip"
    with zipfile.ZipFile(dup_line_zip, "w") as zf:
        zf.writestr("reports/job-1.html", good_bytes)
        zf.writestr("MANIFEST.sha256", manifest_good + manifest_good)
    ok_dl, _ = evidence_export.verify_evidence_zip(dup_line_zip)
    assert ok_dl is False
    assert _run_verify_py(dup_line_zip) != 0

    # 4. Windows drive-letter Zip Slip ("C:/temp_slip_test.txt") -> BOTH verifiers MUST reject!
    drive_zip = tmp_path / "drive_slip.zip"
    slip_bytes = b"slip-payload"
    with zipfile.ZipFile(drive_zip, "w") as zf:
        zf.writestr("C:/temp_slip_test.txt", slip_bytes)
        zf.writestr("MANIFEST.sha256", f"{sha256_hex(slip_bytes)}  C:/temp_slip_test.txt\n".encode())
    ok_drv, _ = evidence_export.verify_evidence_zip(drive_zip)
    assert ok_drv is False
    assert _run_verify_py(drive_zip) != 0

    # 5. Directory verification with absolute Windows drive path escaping root -> verify.py MUST reject!
    outside_target = tmp_path / "outside_manifest_target.txt"
    outside_target.write_bytes(b"escaped-secret")
    dir_root = tmp_path / "dir_escape_check"
    dir_root.mkdir()
    outside_posix = outside_target.resolve().as_posix()
    outside_hash = hashlib.sha256(outside_target.read_bytes()).hexdigest()
    (dir_root / "MANIFEST.sha256").write_text(
        f"{outside_hash}  {outside_posix}\n",
        encoding="utf-8",
    )
    assert _run_verify_py(dir_root) != 0


# ---------------------------------------------------------------------------
# Finding #4 [HIGH]: C5 Crashes (RecursionError, 1e400, Lone Surrogate) & Worker Deadlock
# ---------------------------------------------------------------------------


def test_rt1_04_c5_crash_inputs_and_worker_failsafe_prevent_deadlock(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    # 1. Direct C5 checks: deep nesting (RecursionError), 1e400 float overflow, lone surrogate key
    deep_obj = (b'{"a":' * 1200) + b"1" + (b"}" * 1200)
    deep_ops = b'{"schema_version":"1.0.0","kind":"patch","ops":' + (b"[" * 700) + b"1" + (b"]" * 700) + b"}"
    inf_float = (
        b'{"schema_version":"1.0.0","kind":"patch","ops":[{"op":"replace",'
        b'"pipeline":"logs-cisco_asa.log-default","pointer":"/processors/2",'
        b'"processor":{"set":{"field":"event.module","value":1e400}}}],"explanation":"x"}'
    )
    neg_inf_float = inf_float.replace(b"1e400", b"-1e400")
    lone_surrogate = b'{"\\ud800":1}'

    for payload in (deep_obj, deep_ops, inf_float, neg_inf_float):
        res = _lint(payload, schemas=schemas, cas=cas)
        assert res.ok is False and res.rejection["reason_code"] == "not_json"

    res_sur = _lint(lone_surrogate, schemas=schemas, cas=cas)
    assert res_sur.ok is False and res_sur.rejection["reason_code"] == "control_character"

    # 2. Via API POST /v1/jobs (manual, run_immediately=True) -> clean 201 gates_failed, ZERO stuck running!
    app, client, headers, case_id, _job_id = _seed_api_case_and_job(workbench_config, project_root)
    for raw_str in (
        '{"a":' * 200 + "1" + "}" * 200,
        inf_float.decode("utf-8"),
        '{"\\ud800":1}',
    ):
        r = client.post(
            "/v1/jobs",
            headers=headers,
            json={
                "case_id": case_id,
                "stream": _STREAM,
                "method": "manual",
                "mode": "workflow",
                "manual_patch_json": raw_str,
                "run_immediately": True,
            },
        )
        assert r.status_code == 201, f"Expected 201 clean manual rejection, got {r.status_code}: {r.text}"
        assert r.json()["state"] == "gates_failed"
        assert app.state.db.list_jobs(state="running") == []

    # 3. Worker fail-safe: unexpected crash inside _execute_claimed_job transitions running -> failed!
    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("injected unexpected worker crash")

    orig_lint = c5_linter.lint_raw_reply
    c5_linter.lint_raw_reply = _boom  # type: ignore[assignment]
    try:
        r_crash = client.post(
            "/v1/jobs",
            headers=headers,
            json={
                "case_id": case_id,
                "stream": _STREAM,
                "method": "manual",
                "mode": "workflow",
                "manual_patch_json": "{}",
                "run_immediately": True,
            },
        )
    finally:
        c5_linter.lint_raw_reply = orig_lint  # type: ignore[assignment]

    assert r_crash.status_code == 201
    assert r_crash.json()["state"] == "failed"
    assert r_crash.json()["reason_code"] == "dependency_error"
    assert app.state.db.list_jobs(state="running") == []


# ---------------------------------------------------------------------------
# Finding #5 [HIGH]: MockESAdapter Unhandled Exceptions on C5-Approved Patches
# ---------------------------------------------------------------------------


def test_rt1_05_mock_es_handles_invalid_gsub_dissect_grok_cast_and_date_overflow(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    # 1. C5 statically rejects invalid gsub replacement backreference \99!
    bad_gsub_patch = _patch_bytes(
        [
            {
                "op": "replace",
                "pipeline": _PIPE_ID,
                "pointer": "/processors/0",
                "processor": {"gsub": {"field": "message", "pattern": "foo", "replacement": r"\99"}},
            }
        ]
    )
    res_gsub = _lint(bad_gsub_patch, schemas=schemas, cas=cas)
    assert res_gsub.ok is False and res_gsub.rejection["reason_code"] == "schema_violation"

    # 2. Direct MockESAdapter calls for all 4 crashing processors return structured error dicts (no crash!)
    es = MockESAdapter()
    cases = [
        ({"gsub": {"field": "message", "pattern": "foo", "replacement": r"\99"}}, {"message": "foo"}),
        ({"dissect": {"field": "message", "pattern": "%{+foo/notint} %{bar}"}}, {"message": "a b"}),
        ({"grok": {"field": "message", "patterns": ["%{WORD:x:int}"]}}, {"message": "abc"}),
        ({"date": {"field": "message", "formats": ["UNIX"]}}, {"message": "99999999999999999999"}),
        ({"date": {"field": "message", "formats": ["UNIX_MS"]}}, {"message": "99999999999999999999999"}),
    ]
    for proc, doc in cases:
        sim = es.simulate_pipeline("eval-es", "l15-read", {"processors": [proc]}, [{"_source": doc}])
        assert "error" in sim["docs"][0], f"Expected clean ES error for {proc}"
        assert sim["docs"][0]["error"]["type"] == "illegal_argument_exception"

    # 3. Full manual job via API with dissect bad append order never returns 500 or deadlocks!
    app, client, headers, case_id, _ = _seed_api_case_and_job(workbench_config, project_root)
    r = client.post(
        "/v1/jobs",
        headers=headers,
        json={
            "case_id": case_id,
            "stream": _STREAM,
            "method": "manual",
            "mode": "workflow",
            "manual_patch_json": {
                "schema_version": "1.0.0",
                "kind": "patch",
                "ops": [
                    {
                        "op": "replace",
                        "pipeline": _PIPE_ID,
                        "pointer": "/processors/0",
                        "processor": {"dissect": {"field": "message", "pattern": "%{+foo/notint} %{bar}"}},
                    }
                ],
                "explanation": "dissect test",
            },
            "run_immediately": True,
        },
    )
    assert r.status_code == 201
    assert r.json()["state"] == "gates_failed"
    assert app.state.db.list_jobs(state="running") == []


# ---------------------------------------------------------------------------
# Findings #6, #7, #9, #13, #14: API ASGI Security Middleware, Auth, Caps & Headers
# ---------------------------------------------------------------------------


def test_rt1_06_07_09_13_14_api_auth_host_size_strict_json_and_headers(
    workbench_config: WorkbenchConfig,
    project_root: Path,
) -> None:
    app, client, headers, case_id, job_id = _seed_api_case_and_job(workbench_config, project_root)
    valid_tok = workbench_config.api_token_file.read_text(encoding="utf-8").strip().encode("ascii")

    # #6: Non-ASCII Bearer header via raw ASGI -> 403 (NEVER 500!)
    for bad_auth in (b"Bearer caf\xe9", b"Bearer \xff"):
        st, _, _ = asyncio.run(
            _raw_asgi_request(
                app,
                method="GET",
                path="/v1/status",
                headers=[(b"host", b"127.0.0.1:8000"), (b"authorization", bad_auth)],
            )
        )
        assert st in (401, 403), f"Expected 401/403 for {bad_auth!r}, got {st}"

    # #14: Strict Bearer whitespace leniency & multiple Authorization headers -> 401!
    for bad_ws in (b"Bearer   " + valid_tok, b"Bearer \t" + valid_tok, b"Bearer " + valid_tok + b" "):
        st_ws, _, _ = asyncio.run(
            _raw_asgi_request(
                app,
                method="GET",
                path="/v1/status",
                headers=[(b"host", b"127.0.0.1:8000"), (b"authorization", bad_ws)],
            )
        )
        assert st_ws == 401

    st_multi, _, _ = asyncio.run(
        _raw_asgi_request(
            app,
            method="GET",
            path="/v1/status",
            headers=[
                (b"host", b"127.0.0.1:8000"),
                (b"authorization", b"Bearer " + valid_tok),
                (b"authorization", b"Bearer wrong"),
            ],
        )
    )
    assert st_multi == 401

    # #7: Unauthenticated POST /v1/scan with invalid UTF-8 or depth-1200 JSON -> 401 BEFORE body parsing!
    for bad_body in (b"\xff\xfe", (b'{"a":' * 1200) + b"1" + (b"}" * 1200)):
        st_unauth, _, _ = asyncio.run(
            _raw_asgi_request(
                app,
                method="POST",
                path="/v1/scan",
                headers=[
                    (b"host", b"127.0.0.1:8000"),
                    (b"content-type", b"application/json"),
                ],
                body_chunks=[bad_body],
            )
        )
        assert st_unauth == 401

    # #7: HTTP body size limit (> 1 MiB) -> 413 on BOTH Content-Length AND streaming chunks!
    big_chunk = b"a" * (512 * 1024)
    st_cl, _, _ = asyncio.run(
        _raw_asgi_request(
            app,
            method="POST",
            path="/v1/scan",
            headers=[
                (b"host", b"127.0.0.1:8000"),
                (b"authorization", b"Bearer " + valid_tok),
                (b"content-length", str(2 * 1024 * 1024).encode("ascii")),
            ],
            body_chunks=[b""],
        )
    )
    assert st_cl == 413

    st_stream, _, _ = asyncio.run(
        _raw_asgi_request(
            app,
            method="POST",
            path="/v1/scan",
            headers=[
                (b"host", b"127.0.0.1:8000"),
                (b"authorization", b"Bearer " + valid_tok),
            ],
            body_chunks=[big_chunk, big_chunk, b"x"],
        )
    )
    assert st_stream == 413

    # #7: manual_patch_json > 65536 B rejected with 422 before writing to disk; 9000 B reaches C5 oversize!
    before_manual_files = set(workbench_config.cases_dir.glob("*.manual.json"))
    r_man_huge = client.post(
        "/v1/jobs",
        headers=headers,
        json={
            "case_id": case_id,
            "stream": _STREAM,
            "method": "manual",
            "manual_patch_json": "x" * 70_000,
        },
    )
    assert r_man_huge.status_code == 422
    assert set(workbench_config.cases_dir.glob("*.manual.json")) == before_manual_files

    r_man_c5 = client.post(
        "/v1/jobs",
        headers=headers,
        json={
            "case_id": case_id,
            "stream": _STREAM,
            "method": "manual",
            "manual_patch_json": "x" * 9_000,
            "run_immediately": True,
        },
    )
    assert r_man_c5.status_code == 201
    assert r_man_c5.json()["state"] == "gates_failed"

    # #9: NaN / Infinity / -Infinity JSON bodies & NUL bytes -> clean 422 (NEVER 500!)
    for path_ep, raw_json in (
        ("/v1/scan", b'{"stream":"s","pipeline_id":"p","events":[],"base_pipeline_override":{"x":Infinity}}'),
        ("/v1/oracle", b'{"case_id":"case-0123456789abcdef","oracle":{"v":NaN}}'),
        (
            "/v1/approvals/baseline",
            b'{"stream":"s","parser_pipeline":{"x":-Infinity},"package_version":"1","git_commit":"abcdef1","approver":"a"}',
        ),
        (
            "/v1/delete-expired",
            b'{"operator":"a","retention_policy":"30d","reason":"r","target_items":[{"artifact_class":"raw_event","relative_path":"cases/x\\u0000.txt"}]}',
        ),
    ):
        r_bad = client.post(
            path_ep,
            headers={**headers, "Content-Type": "application/json"},
            content=raw_json,
        )
        assert r_bad.status_code == 422, f"Expected 422 for {path_ep}, got {r_bad.status_code}: {r_bad.text}"

    # #13: Loopback Host header enforcement (rejects evil.example:8000 with 400 on public /health!)
    r_evil_host = client.get("/health", headers={"Host": "evil.example:8000"})
    assert r_evil_host.status_code == 400
    assert client.get("/health", headers={"Host": "127.0.0.1:8000"}).status_code == 200
    assert client.get("/health", headers={"Host": "localhost:8000"}).status_code == 200
    assert client.get("/health", headers={"Host": "[::1]:8000"}).status_code == 200

    # #13: All 5 security headers present on GET /v1/jobs/{id}/report
    r_rep = client.get(f"/v1/jobs/{job_id}/report", headers=headers)
    assert r_rep.status_code == 200
    assert "script-src 'none'" in r_rep.headers["content-security-policy"]
    assert r_rep.headers["x-content-type-options"] == "nosniff"
    assert r_rep.headers["x-frame-options"] == "DENY"
    assert r_rep.headers["referrer-policy"] == "no-referrer"
    assert r_rep.headers["cache-control"] == "no-store"

    # #6: Non-UTF8 api.token file returns clean 503 (never 500)
    orig_token = workbench_config.api_token_file.read_bytes()
    try:
        workbench_config.api_token_file.write_bytes(b"\xff\xfe\xfd")
        r_503 = client.get("/v1/status", headers=headers)
        assert r_503.status_code == 503
    finally:
        workbench_config.api_token_file.write_bytes(orig_token)

    # #9: Sanitized catch-all 500 handler never leaks Python tracebacks or local secrets
    @app.get("/_rt1_boom")
    def _boom_route() -> dict[str, Any]:
        raise RuntimeError("SECRET_INTERNAL_TRACEBACK_CANARY_999")

    r_500 = client.get("/_rt1_boom")
    assert r_500.status_code == 500
    assert "SECRET_INTERNAL_TRACEBACK_CANARY_999" not in r_500.text
    assert "Traceback" not in r_500.text
    assert r_500.json()["detail"] == "Internal server error"


# ---------------------------------------------------------------------------
# Finding #8 [HIGH]: Held-Out / Shown Raw Logs & LLM Rationale Redaction in Evidence Zip
# ---------------------------------------------------------------------------


def test_rt1_08_evidence_zip_redacts_heldout_raw_logs_and_llm_rationale(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    tmp_path: Path,
) -> None:
    fx = _load_asa_fixtures(project_root)
    base_pipe = copy.deepcopy(fx["base_pipeline"])

    canary_raw = "CANARY_RAW_LOG_991"
    canary_held = "CANARY_HELDOUT_882"
    canary_llm = "CANARY_LLM_RATIONALE_664"
    canary_secret = "CANARY_SECRET_773"

    workbench_config.api_token_file.write_text(canary_secret + "\n", encoding="utf-8")

    # Inject canaries into shown failing and held-out raw messages (matching ASA grok prefix/fields)
    drift_events = copy.deepcopy(fx["drift_events"])
    oracle = copy.deepcopy(fx["oracle"])
    for idx, ev in enumerate(drift_events):
        tag = canary_raw if idx < 2 else canary_held
        ev["message"] = ev["message"] + f" {tag}"
        exp_obj = copy.deepcopy(ev["expected"])
        exp_obj["message"] = ev["message"]
        ev["expected"] = exp_obj
        oracle["expected_by_event_id"][ev["event_id"]] = exp_obj

    es = MockESAdapter(
        initial_pipelines={_PIPE_ID: base_pipe},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    es_read = ESReadClient(es)

    class _CanaryRationaleLLM(MockLLMAdapter):
        def chat_completions(
            self,
            request_payload: dict[str, Any],
            *,
            timeout_s: float,
            max_read_bytes: int = 65536,
        ) -> Any:
            comp = super().chat_completions(
                request_payload,
                timeout_s=timeout_s,
                max_read_bytes=max_read_bytes,
            )
            parsed = json.loads(comp.raw_bytes.decode("utf-8"))
            parsed["explanation"] = f"Fix prefix cleanly {canary_llm}"
            new_bytes = json.dumps(parsed, separators=(",", ":")).encode("utf-8")
            return dataclasses.replace(comp, raw_bytes=new_bytes)

    bundle = c2_store.create_case_bundle(
        case_id=_CASE_ID,
        stream=_STREAM,
        base_pipeline=_PIPE_ID,
        base_pipeline_body=base_pipe,
        incident_sha256=ZERO_SHA256_PREFIXED,
        failing_events=drift_events,
        passing_events=fx["old_events"],
        old_events=fx["old_events"],
        oracle=oracle,
        index_mapping=fx["index_mapping"],
        sigma_rules_path=fx["sigma_rules_path"],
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
        llm=_CanaryRationaleLLM(scenario="valid_asa_patch"),
        rsigma=RSigmaRunner(rsigma_bin=workbench_config.rsigma_bin),
    )
    db.enqueue_job(job_id="job-rt1-canary", stream=_STREAM, case_id=bundle.case_id, method="c4", mode="workflow")
    done = worker.run_job_by_id("job-rt1-canary")
    assert done.state == "awaiting_review"

    exp = evidence_export.export_job_evidence(
        job_id="job-rt1-canary",
        db=db,
        cas=cas,
        outbox=outbox,
        config=workbench_config,
    )
    ok_zip, errs_zip = evidence_export.verify_evidence_zip(exp.zip_path)
    assert ok_zip is True and errs_zip == []

    # Extract and run standalone verify.py -> rc == 0!
    extract_dir = tmp_path / "extracted_canary"
    with zipfile.ZipFile(exp.zip_path, "r") as zf:
        zf.extractall(extract_dir)
        for name in zf.namelist():
            content = zf.read(name).decode("utf-8", errors="ignore")
            for canary in (canary_raw, canary_held, canary_llm, canary_secret):
                assert canary not in content, f"Canary {canary} leaked inside evidence zip member {name}!"

    proc = subprocess.run(  # noqa: S603
        [sys.executable, str(extract_dir / "verify.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


# ---------------------------------------------------------------------------
# Finding #10 [MEDIUM]: C5 Empty Pipeline & Protected Metadata Stripping
# ---------------------------------------------------------------------------


def test_rt1_10_c5_blocks_metadata_stripping_delete_and_empty_pipeline(
    schemas: SchemaRegistry,
    cas: CASStore,
) -> None:
    # 1. insert@/processors/1 + delete@/processors/0 (proc 0 has if/on_failure/ignore_failure) -> REJECTED!
    strip_patch = _patch_bytes(
        [
            {
                "op": "insert",
                "pipeline": _PIPE_ID,
                "pointer": "/processors/1",
                "processor": {"set": {"field": "event.kind", "value": "event"}},
            },
            {
                "op": "delete",
                "pipeline": _PIPE_ID,
                "pointer": "/processors/0",
            },
        ]
    )
    res_strip = _lint(strip_patch, schemas=schemas, cas=cas)
    assert res_strip.ok is False
    assert res_strip.rejection["reason_code"] == "script_or_condition"

    # 2. Deleting processor carrying on_failure or ignore_failure (without if) -> REJECTED!
    on_fail_pipe = {
        "processors": [
            {"set": {"field": "a", "value": "1", "on_failure": [{"set": {"field": "err", "value": "1"}}]}},
            {"set": {"field": "b", "value": "2"}},
        ]
    }
    res_of = _lint(
        _patch_bytes([{"op": "delete", "pipeline": _PIPE_ID, "pointer": "/processors/0"}]),
        schemas=schemas,
        cas=cas,
        base_pipelines={_PIPE_ID: on_fail_pipe},
    )
    assert res_of.ok is False and res_of.rejection["reason_code"] == "bad_pointer"

    # 3. Deleting ALL unprotected processors leaving processors: [] -> REJECTED!
    unprotected_pipe = {
        "processors": [
            {"set": {"field": "a", "value": "1"}},
            {"set": {"field": "b", "value": "2"}},
        ]
    }
    empty_patch = _patch_bytes(
        [
            {"op": "delete", "pipeline": _PIPE_ID, "pointer": "/processors/1"},
            {"op": "delete", "pipeline": _PIPE_ID, "pointer": "/processors/0"},
        ]
    )
    res_empty = _lint(
        empty_patch,
        schemas=schemas,
        cas=cas,
        base_pipelines={_PIPE_ID: unprotected_pipe},
    )
    assert res_empty.ok is False and res_empty.rejection["reason_code"] == "bad_pointer"


# ---------------------------------------------------------------------------
# Finding #11 [MEDIUM]: delete-expired Windows ADS ::$DATA & Directory Rejection
# ---------------------------------------------------------------------------


def test_rt1_11_delete_expired_blocks_ads_and_directories(
    workbench_config: WorkbenchConfig,
    project_root: Path,
) -> None:
    _app, client, headers, _case_id, _job_id = _seed_api_case_and_job(workbench_config, project_root)
    ads_target = workbench_config.cases_dir / "ads_target.json"
    ads_target.write_text('{"keep": true}', encoding="utf-8")
    sub_dir = workbench_config.cases_dir / "sub_dir_target"
    sub_dir.mkdir(parents=True, exist_ok=True)

    # 1. Windows ADS ::$DATA -> 422 AND file stays intact on disk!
    r_ads = client.post(
        "/v1/delete-expired",
        headers=headers,
        json={
            "operator": "alice",
            "retention_policy": "30d",
            "reason": "RT1 ADS check",
            "target_items": [
                {"artifact_class": "raw_event", "relative_path": "cases/ads_target.json::$DATA"}
            ],
        },
    )
    assert r_ads.status_code == 422
    assert ads_target.is_file()

    # 2. Existing directory tombstone with dummy sha256 -> 422!
    r_dir = client.post(
        "/v1/delete-expired",
        headers=headers,
        json={
            "operator": "alice",
            "retention_policy": "30d",
            "reason": "RT1 directory check",
            "target_items": [
                {
                    "artifact_class": "raw_event",
                    "relative_path": "cases/sub_dir_target",
                    "sha256": ZERO_SHA256_PREFIXED,
                }
            ],
        },
    )
    assert r_dir.status_code == 422
    assert sub_dir.is_dir()


# ---------------------------------------------------------------------------
# Finding #12 [MEDIUM]: render_c8_report(job_id=...) Path Traversal
# ---------------------------------------------------------------------------


def test_rt1_12_render_c8_report_blocks_job_id_path_traversal(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    minimal_receipt = {"method": "c4", "attempt_no": 1, "created_at": utc_now_iso()}

    for bad_id in ("../escaped_report", "..\\escaped", "sub/job", "bad:id", "job\x00x", "..", ""):
        with pytest.raises(WorkbenchError) as exc_info:
            c8_report.render_c8_report(
                job_id=bad_id,
                base_pipeline={"processors": []},
                candidate_pipeline={"processors": []},
                gate_report={"overall_pass": True, "gates": {}},
                receipt=minimal_receipt,
                receipt_sha256=ZERO_SHA256_PREFIXED,
                adapter_is_mock=True,
                rsigma_is_mock=True,
                reports_dir=reports_dir,
            )
        assert exc_info.value.http_status == 422
    assert not (tmp_path / "escaped_report.html").exists()


# ---------------------------------------------------------------------------
# Finding #15 [LOW]: Strict JSON Schema Anchored `$` Trailing-\n Check
# ---------------------------------------------------------------------------


def test_rt1_15_schema_registry_rejects_trailing_newline_on_anchored_patterns(
    schemas: SchemaRegistry,
) -> None:
    bad_approval = {
        "schema": "Approval v1",
        "approval_kind": "receipt",
        "job_id": "job-rt1-nl",
        "producer": "C8 Report and approval",
        "created_at": utc_now_iso(),
        "approver": "alice",
        "receipt_sha256": ("sha256:" + "a" * 64) + "\n",
        "parser_sha256": None,
        "baseline_package_version": None,
        "baseline_git_commit": None,
        "report_sha256": "sha256:" + "b" * 64,
    }
    with pytest.raises(WorkbenchError) as exc_info:
        schemas.validate("Approval v1", bad_approval)
    assert exc_info.value.reason_code == ReasonCode.SCHEMA_VIOLATION

    # Sanity: clean digest without trailing newline passes!
    good_approval = {**bad_approval, "receipt_sha256": "sha256:" + "a" * 64}
    schemas.validate("Approval v1", good_approval)
    assert os.name in ("nt", "posix")
