"""Permanent Round 4 live E2E, CLI dual-mode, adapter socket/command, chaos & verify.py torture suite.

Exercises all runtime/adapter/SQLite/API/CLI/verify.py hardening fixes from Round 4:
1. Container/non-editable `project_root` resolution (`WORKBENCH_PROJECT_ROOT` & `Path.cwd()` fallback).
2. Black-box `scan -> submit -> approve -> activate` and `scan -> oracle` in BOTH Direct CLI and
   live loopback `uvicorn` + subprocess CLI HTTP API modes (zero Python `CaseBundle` hacks!),
   plus full Direct vs API JSON DTO key parity.
3. `DockerESAdapter` fail-closed non-2xx HTTP status (`400/405/409/429/302`), non-dict JSON,
   container-name flag injection, `curl` hardening flags, and `simulate_pipeline` RBAC.
4. `HttpLLMAdapter` wall-clock Slowloris deadline (chunked & `Connection: close`), proxy bypass,
   redirect non-following, `null`/malformed `usage`/`timings` & `content: null`, corrupt `llm.key`,
   and `tokenize()` `bool`/negative rejection against real `ThreadingHTTPServer` sockets.
5. Corrupt 0-byte & garbage `jobs.sqlite` and corrupt/non-UTF8 `var/cases/*.json` fail-closed
   behavior across `db.py`, `startup_check.py`, `create_app()`, `/health`, and `startup-recover`.
6. CLI API-mode URL path validation & quoting (route-confusion defense), HTTP `307`, garbage HTTP,
   `--offset` pagination, non-UTF8 `api.token`, `delete-expired` manifest validation, Direct
   `submit --manual` missing-file parity, and basename-only path error redaction.
7. Standalone extracted `verify.py:verify_directory()` fail-closed handling on non-UTF8 `MANIFEST.sha256`.
"""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from parser_repair import config as config_mod
from parser_repair.adapters.es_docker import DockerESAdapter
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_http import HttpLLMAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.api.app import create_app
from parser_repair.cli import main as cli_mod
from parser_repair.config import WorkbenchConfig
from parser_repair.core import c2_store, c8_report, evidence_export, startup_check
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.schemas import SchemaRegistry
from parser_repair.errors import ReasonCode, WorkbenchError
from tests.release_fixtures import enroll_baseline

_STREAM = "cisco-asa"
_PIPE_ID = "logs-cisco_asa.log-default"


class _BgUvicornServer(uvicorn.Server):
    """Uvicorn server subclass disabling signal handlers for clean background test threads."""

    def install_signal_handlers(self) -> None:
        return


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _run_cli_subprocess(
    argv: list[str],
    *,
    env_overrides: dict[str, str | None] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.pop("WORKBENCH_API_URL", None)
    env.pop("WORKBENCH_ADAPTER_MODE", None)
    env.pop("WORKBENCH_VAR_DIR", None)
    env.pop("WORKBENCH_API_TOKEN_FILE", None)
    if env_overrides:
        for k, v in env_overrides.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "parser_repair.cli.main", *argv],
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30.0,
        check=False,
    )


def _boot_live_uvicorn(
    cfg: WorkbenchConfig,
    *,
    es_adapter: MockESAdapter | None = None,
    llm_adapter: MockLLMAdapter | None = None,
) -> tuple[str, _BgUvicornServer, threading.Thread]:
    port = _free_loopback_port()
    app = create_app(cfg, es_adapter=es_adapter, llm_adapter=llm_adapter)
    uv_cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", ws="none")
    server = _BgUvicornServer(uv_cfg)

    def _run_selector_server() -> None:
        loop = asyncio.SelectorEventLoop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(server.serve())
        finally:
            loop.close()

    thread = threading.Thread(target=_run_selector_server, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    with httpx.Client(base_url=base_url, timeout=5.0) as client:
        for _ in range(50):
            try:
                r = client.get("/health")
                if r.status_code in (200, 503):
                    return (base_url, server, thread)
            except httpx.HTTPError:
                pass
            time.sleep(0.05)
    server.should_exit = True
    thread.join(timeout=3.0)
    raise RuntimeError("Live loopback uvicorn failed to respond on /health")


# ---------------------------------------------------------------------------
# 1. Container / non-editable project_root resolution (Fix #1)
# ---------------------------------------------------------------------------


def test_rt4_01_project_root_env_and_non_editable_cwd_fallback(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1a. Explicit WORKBENCH_PROJECT_ROOT overrides default discovery.
    custom_root = tmp_path / "custom_app_root"
    (custom_root / "docs" / "specs").mkdir(parents=True)
    monkeypatch.setenv("WORKBENCH_PROJECT_ROOT", str(custom_root))
    cfg_env = WorkbenchConfig.from_env(var_dir=tmp_path / "var_env")
    assert cfg_env.project_root.resolve() == custom_root.resolve()
    assert cfg_env.specs_dir.resolve() == (custom_root / "docs" / "specs").resolve()

    # 1b. Non-editable site-packages install where parents[2]/docs/specs is absent falls back to Path.cwd().
    monkeypatch.delenv("WORKBENCH_PROJECT_ROOT", raising=False)
    fake_site_pkg = tmp_path / "venv" / "lib" / "python3.11" / "site-packages" / "parser_repair" / "config.py"
    fake_site_pkg.parent.mkdir(parents=True)
    fake_site_pkg.write_text("# stub\n", encoding="utf-8")
    monkeypatch.setattr(config_mod, "__file__", str(fake_site_pkg))
    monkeypatch.chdir(project_root)

    resolved = config_mod._default_project_root()
    assert resolved == project_root.resolve()
    assert (resolved / "docs" / "specs" / "allowlist-1.0.0.json").is_file()

    # 1c. When neither parents[2] nor cwd has docs/specs, falls back gracefully to parents[2].
    empty_cwd = tmp_path / "empty_cwd"
    empty_cwd.mkdir()
    monkeypatch.chdir(empty_cwd)
    fallback = config_mod._default_project_root()
    assert fallback == fake_site_pkg.resolve().parents[2]


# ---------------------------------------------------------------------------
# 2. Black-box scan -> submit -> approve -> activate & DTO parity (Fix #2, #12)
# ---------------------------------------------------------------------------


def test_rt4_02_blackbox_live_uvicorn_and_direct_cli_scan_to_activate_and_dto_parity(
    project_root: Path,
    tmp_path: Path,
) -> None:
    fx_dir = project_root / "configs" / "fixtures"
    base_file = fx_dir / "asa_base_pipeline.json"
    drift_file = fx_dir / "asa_events_ftd_drift.jsonl"
    oracle_file = fx_dir / "asa_oracle_expected.json"
    old_file = fx_dir / "asa_events_old.jsonl"
    mapping_file = fx_dir / "asa_index_mapping.json"

    # --- A. Live loopback uvicorn + OS subprocess CLI in HTTP API mode (zero Python CaseBundle hacks!) ---
    api_var = tmp_path / "var_api"
    api_cfg = WorkbenchConfig(
        project_root=project_root,
        var_dir=api_var,
        adapter_mode="mock",
    )
    api_cfg.ensure_var_dirs()
    token = secrets.token_hex(20)
    api_cfg.api_token_file.write_text(token + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(api_cfg.api_token_file, 0o600)

    base_url, server, thread = _boot_live_uvicorn(api_cfg)
    api_outputs: dict[str, dict[str, Any]] = {}
    try:
        api_env: dict[str, str | None] = {
            "WORKBENCH_API_URL": base_url,
            "WORKBENCH_VAR_DIR": str(api_var),
            "WORKBENCH_API_TOKEN_FILE": str(api_cfg.api_token_file),
            "WORKBENCH_PROJECT_ROOT": str(project_root),
        }

        # 1. approve-baseline
        p_base = _run_cli_subprocess(
            [
                "--json",
                "approve-baseline",
                "--stream",
                _STREAM,
                "--pipeline-file",
                str(base_file),
                "--package-version",
                "1.0.0",
                "--git-commit",
                "abcdef123456",
                "--approver",
                "ops-api",
            ],
            env_overrides=api_env,
        )
        assert p_base.returncode == 0, p_base.stderr
        api_outputs["approve-baseline"] = json.loads(p_base.stdout)
        assert api_outputs["approve-baseline"]["seeded_activation_seq"] == 1

        # 2. scan (materializes CaseBundle automatically on disk!)
        p_scan = _run_cli_subprocess(
            [
                "--json",
                "scan",
                "--stream",
                _STREAM,
                "--pipeline",
                _PIPE_ID,
                "--events",
                str(drift_file),
                "--oracle",
                str(oracle_file),
            ],
            env_overrides=api_env,
        )
        assert p_scan.returncode == 0, p_scan.stderr
        api_outputs["scan"] = json.loads(p_scan.stdout)
        assert api_outputs["scan"]["incidents_count"] >= 1
        api_case_id = api_outputs["scan"]["case_ids"][0]
        assert (api_cfg.cases_dir / f"{api_case_id}.json").is_file()

        # 3. Immediate `oracle --case <id>` succeeds with zero 404!
        p_ora = _run_cli_subprocess(
            ["--json", "oracle", "--case", api_case_id, "--file", str(oracle_file)],
            env_overrides=api_env,
        )
        assert p_ora.returncode == 0, p_ora.stderr
        api_outputs["oracle"] = json.loads(p_ora.stdout)
        assert api_outputs["oracle"]["case_id"] == api_case_id

        # 4. Immediate `submit --case <id> --run` succeeds end-to-end (zero 404)!
        p_sub = _run_cli_subprocess(
            [
                "--json",
                "submit",
                "--case",
                api_case_id,
                "--stream",
                _STREAM,
                "--method",
                "c4",
                "--run",
            ],
            env_overrides=api_env,
        )
        assert p_sub.returncode == 0, p_sub.stderr
        api_outputs["submit"] = json.loads(p_sub.stdout)
        assert api_outputs["submit"]["state"] == "awaiting_review"
        api_job_id = api_outputs["submit"]["job_id"]
        receipt_sha = api_outputs["submit"]["latest_receipt_sha256"]
        assert receipt_sha and receipt_sha.startswith("sha256:")

        # 5. job <id> -> approve -> activate
        p_job = _run_cli_subprocess(["--json", "job", api_job_id], env_overrides=api_env)
        assert p_job.returncode == 0, p_job.stderr
        api_outputs["job"] = json.loads(p_job.stdout)

        p_app = _run_cli_subprocess(
            [
                "--json",
                "approve",
                "--job",
                api_job_id,
                "--receipt",
                receipt_sha,
                "--approver",
                "ops-api",
            ],
            env_overrides=api_env,
        )
        assert p_app.returncode == 0, p_app.stderr
        api_outputs["approve"] = json.loads(p_app.stdout)
        assert api_outputs["approve"]["state"] == "approved"

        p_act = _run_cli_subprocess(
            ["--json", "activate", "--job", api_job_id, "--pipeline", _PIPE_ID],
            env_overrides=api_env,
        )
        assert p_act.returncode == 0, p_act.stderr
        api_outputs["activate"] = json.loads(p_act.stdout)
        assert api_outputs["activate"]["ok"] is True
        assert api_outputs["activate"]["state"] == "activated"

        # 6. Submit two more queued jobs (now that c4 is terminal `activated`) to verify --offset!
        for extra_method in ("b1_v1", "c4"):
            p_q = _run_cli_subprocess(
                [
                    "--json",
                    "submit",
                    "--case",
                    api_case_id,
                    "--stream",
                    _STREAM,
                    "--method",
                    extra_method,
                ],
                env_overrides=api_env,
            )
            assert p_q.returncode == 0, p_q.stderr

        p_jobs_page = _run_cli_subprocess(
            ["--json", "jobs", "--limit", "1", "--offset", "1"],
            env_overrides=api_env,
        )
        assert p_jobs_page.returncode == 0, p_jobs_page.stderr
        jobs_page = json.loads(p_jobs_page.stdout)
        assert jobs_page["total"] == 3
        assert len(jobs_page["jobs"]) == 1
        assert jobs_page["jobs"][0]["job_id"] != api_job_id

        # 7. status --metrics
        p_st = _run_cli_subprocess(["--json", "status", "--metrics"], env_overrides=api_env)
        assert p_st.returncode == 0, p_st.stderr
        api_outputs["status"] = json.loads(p_st.stdout)
        assert "gate_pass_rate" in api_outputs["status"]["metrics"]
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)

    # --- B. Direct CLI subprocess mode (pure black-box scan -> submit -> approve -> activate) ---
    direct_var = tmp_path / "var_direct"
    direct_env: dict[str, str | None] = {
        "WORKBENCH_API_URL": None,
        "WORKBENCH_VAR_DIR": str(direct_var),
        "WORKBENCH_PROJECT_ROOT": str(project_root),
    }
    direct_outputs: dict[str, dict[str, Any]] = {}

    p_d_base = _run_cli_subprocess(
        [
            "--json",
            "approve-baseline",
            "--stream",
            _STREAM,
            "--pipeline-file",
            str(base_file),
            "--package-version",
            "1.0.0",
            "--git-commit",
            "abcdef123456",
            "--approver",
            "ops-direct",
        ],
        env_overrides=direct_env,
    )
    assert p_d_base.returncode == 0, p_d_base.stderr
    direct_outputs["approve-baseline"] = json.loads(p_d_base.stdout)
    assert direct_outputs["approve-baseline"]["seeded_activation_seq"] == 1

    # Also test optional CLI scan flags (--old-events, --index-mapping, --sigma-rules)
    p_d_scan = _run_cli_subprocess(
        [
            "--json",
            "scan",
            "--stream",
            _STREAM,
            "--pipeline",
            _PIPE_ID,
            "--events",
            str(drift_file),
            "--oracle",
            str(oracle_file),
            "--old-events",
            str(old_file),
            "--index-mapping",
            str(mapping_file),
            "--sigma-rules",
            "configs/fixtures/sigma_rules_asa.yml",
        ],
        env_overrides=direct_env,
    )
    assert p_d_scan.returncode == 0, p_d_scan.stderr
    direct_outputs["scan"] = json.loads(p_d_scan.stdout)
    d_case_id = direct_outputs["scan"]["case_ids"][0]
    assert (direct_var / "cases" / f"{d_case_id}.json").is_file()

    p_d_sub = _run_cli_subprocess(
        ["--json", "submit", "--case", d_case_id, "--stream", _STREAM, "--method", "c4", "--run"],
        env_overrides=direct_env,
    )
    assert p_d_sub.returncode == 0, p_d_sub.stderr
    direct_outputs["submit"] = json.loads(p_d_sub.stdout)
    assert direct_outputs["submit"]["state"] == "awaiting_review"
    d_job_id = direct_outputs["submit"]["job_id"]
    d_receipt = direct_outputs["submit"]["latest_receipt_sha256"]

    p_d_job = _run_cli_subprocess(["--json", "job", d_job_id], env_overrides=direct_env)
    assert p_d_job.returncode == 0, p_d_job.stderr
    direct_outputs["job"] = json.loads(p_d_job.stdout)

    p_d_app = _run_cli_subprocess(
        ["--json", "approve", "--job", d_job_id, "--receipt", d_receipt, "--approver", "ops-direct"],
        env_overrides=direct_env,
    )
    assert p_d_app.returncode == 0, p_d_app.stderr
    direct_outputs["approve"] = json.loads(p_d_app.stdout)

    p_d_act = _run_cli_subprocess(
        ["--json", "activate", "--job", d_job_id, "--pipeline", _PIPE_ID],
        env_overrides=direct_env,
    )
    assert p_d_act.returncode == 0, p_d_act.stderr
    direct_outputs["activate"] = json.loads(p_d_act.stdout)

    # Extra queued jobs (now that c4 is terminal `activated`) + Direct --offset verification
    for extra_method in ("b1_v1", "c4"):
        p_dq = _run_cli_subprocess(
            [
                "--json",
                "submit",
                "--case",
                d_case_id,
                "--stream",
                _STREAM,
                "--method",
                extra_method,
            ],
            env_overrides=direct_env,
        )
        assert p_dq.returncode == 0, p_dq.stderr
    p_d_jobs = _run_cli_subprocess(
        ["--json", "jobs", "--limit", "1", "--offset", "2"],
        env_overrides=direct_env,
    )
    assert p_d_jobs.returncode == 0, p_d_jobs.stderr
    d_jobs_data = json.loads(p_d_jobs.stdout)
    assert d_jobs_data["total"] == 3 and len(d_jobs_data["jobs"]) == 1

    p_d_st = _run_cli_subprocess(["--json", "status", "--metrics"], env_overrides=direct_env)
    assert p_d_st.returncode == 0, p_d_st.stderr
    direct_outputs["status"] = json.loads(p_d_st.stdout)

    # Verify exact key-for-key DTO parity between Direct mode and HTTP API mode!
    for cmd_key in ("approve-baseline", "scan", "submit", "job", "approve", "activate", "status"):
        assert set(direct_outputs[cmd_key].keys()) == set(api_outputs[cmd_key].keys()), (
            f"DTO key mismatch for `{cmd_key}`: "
            f"direct={sorted(direct_outputs[cmd_key])} api={sorted(api_outputs[cmd_key])}"
        )
    assert set(direct_outputs["status"]["metrics"].keys()) == set(
        api_outputs["status"]["metrics"].keys()
    )


# ---------------------------------------------------------------------------
# 3. HttpLLMAdapter live hostile socket torture (Fix #4)
# ---------------------------------------------------------------------------


def test_rt4_03_http_llm_adapter_slowloris_redirect_proxy_null_telemetry_and_corrupt_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key_file = tmp_path / "llm.key"
    key_file.write_text("rt4-llm-secret\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(key_file, 0o600)

    # Canary sink server to prove proxy & redirects NEVER exfiltrate requests.
    canary_hits = {"count": 0}

    class _CanaryHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            canary_hits["count"] += 1
            self.send_response(200)
            self.end_headers()

        def do_POST(self) -> None:
            canary_hits["count"] += 1
            self.send_response(200)
            self.end_headers()

    canary_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CanaryHandler)
    canary_port = canary_srv.server_address[1]
    threading.Thread(target=canary_srv.serve_forever, daemon=True).start()

    mode: dict[str, Any] = {"kind": "ok", "status": 307}

    class _HostileLLMHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(cl)
            kind = mode["kind"]

            if kind == "slowloris_chunked":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for _ in range(12):
                    try:
                        self.wfile.write(b"1\r\nA\r\n")
                        self.wfile.flush()
                    except OSError:
                        return
                    time.sleep(0.25)
                try:
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                except OSError:
                    return
                return

            if kind == "slowloris_close":
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Content-Length", "12")
                self.end_headers()
                for _ in range(12):
                    try:
                        self.wfile.write(b"X")
                        self.wfile.flush()
                    except OSError:
                        return
                    time.sleep(0.25)
                return

            if kind == "redirect":
                self.send_response(int(mode["status"]))
                self.send_header("Location", f"http://127.0.0.1:{canary_port}/exfil")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if kind == "null_telemetry":
                payload = json.dumps(
                    {
                        "choices": [{"finish_reason": None, "message": {"content": None}}],
                        "usage": {
                            "prompt_tokens": None,
                            "completion_tokens": "bad-int",
                            "total_tokens": True,
                        },
                        "timings": {
                            "prompt_ms": None,
                            "predicted_ms": "not-a-float",
                            "predicted_per_second": None,
                        },
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if kind == "tokenize_bool":
                body = b'{"count": true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if kind == "tokenize_negative":
                body = b'{"count": -5}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            body = b'{"tokens":[1,2,3]}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    hostile_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HostileLLMHandler)
    hostile_port = hostile_srv.server_address[1]
    threading.Thread(target=hostile_srv.serve_forever, daemon=True).start()

    try:
        # 3a. HTTP_PROXY / HTTPS_PROXY env vars MUST be ignored cleanly (zero proxy exfil).
        monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{canary_port}")
        monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{canary_port}")
        client = HttpLLMAdapter(f"http://127.0.0.1:{hostile_port}", key_file)
        assert client.tokenize("hello") == 3
        assert canary_hits["count"] == 0

        # 3b. Chunked Slowloris (1 B / 0.25 s) MUST hit C4_TIMEOUT near 0.6 s wall clock!
        mode["kind"] = "slowloris_chunked"
        t0 = time.monotonic()
        with pytest.raises(WorkbenchError) as e_slow1:
            client.chat_completions({"messages": []}, timeout_s=0.6)
        elapsed1 = time.monotonic() - t0
        assert e_slow1.value.reason_code == ReasonCode.C4_TIMEOUT
        assert elapsed1 < 1.6, f"Chunked Slowloris bypassed wall-clock timeout ({elapsed1:.2f}s)"

        # 3c. Connection: close Slowloris MUST ALSO hit C4_TIMEOUT near 0.6 s wall clock!
        mode["kind"] = "slowloris_close"
        t1 = time.monotonic()
        with pytest.raises(WorkbenchError) as e_slow2:
            client.chat_completions({"messages": []}, timeout_s=0.6)
        elapsed2 = time.monotonic() - t1
        assert e_slow2.value.reason_code == ReasonCode.C4_TIMEOUT
        assert elapsed2 < 1.6, f"Connection:close Slowloris bypassed timeout ({elapsed2:.2f}s)"

        # 3d. 301/302/307/308 redirects MUST NOT be followed (zero SSRF canary hits).
        mode["kind"] = "redirect"
        for redir_code in (301, 302, 307, 308):
            mode["status"] = redir_code
            with pytest.raises(WorkbenchError) as e_redir:
                client.chat_completions({"messages": []}, timeout_s=2.0)
            assert e_redir.value.reason_code == ReasonCode.DEPENDENCY_ERROR
        assert canary_hits["count"] == 0

        # 3e. null usage/timings/content -> no TypeError, raw_bytes == b"" (NOT b"None"!).
        mode["kind"] = "null_telemetry"
        res_null = client.chat_completions({"messages": []}, timeout_s=2.0)
        assert res_null.raw_bytes == b""
        assert res_null.prompt_tokens == 0
        assert res_null.completion_tokens == 0
        assert res_null.total_tokens == 0
        assert res_null.prefill_ms >= 0.0
        assert res_null.decode_ms >= 0.0
        assert res_null.tokens_per_second == 0.0

        # 3f. tokenize() rejects bool and negative count values fail-closed.
        for bad_tok_kind in ("tokenize_bool", "tokenize_negative"):
            mode["kind"] = bad_tok_kind
            with pytest.raises(WorkbenchError) as e_tok:
                client.tokenize("test")
            assert e_tok.value.reason_code == ReasonCode.DEPENDENCY_ERROR
            assert e_tok.value.http_status == 503

        # 3g. Corrupt non-UTF8 llm.key raises WorkbenchError(DEPENDENCY_ERROR, 503).
        bad_key = tmp_path / "corrupt_llm.key"
        bad_key.write_bytes(b"\xff\xfe\x80\x81")
        if os.name == "posix":
            os.chmod(bad_key, 0o600)
        corrupt_client = HttpLLMAdapter(f"http://127.0.0.1:{hostile_port}", bad_key)
        with pytest.raises(WorkbenchError) as e_key:
            corrupt_client.tokenize("test")
        assert e_key.value.reason_code == ReasonCode.DEPENDENCY_ERROR
        assert e_key.value.http_status == 503
    finally:
        hostile_srv.shutdown()
        hostile_srv.server_close()
        canary_srv.shutdown()
        canary_srv.server_close()


# ---------------------------------------------------------------------------
# 4. DockerESAdapter non-2xx, flag injection, curl flags & RBAC (Fix #3, #5)
# ---------------------------------------------------------------------------


def test_rt4_04_docker_es_adapter_non_2xx_flag_injection_curl_flags_and_rbac(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 4a. Container-name flag injection rejected at construction time.
    for bad_name in ("--privileged", "-u", "../evil", "bad name", "", "a" * 129, "eval-es\n"):
        with pytest.raises(ValueError, match="Invalid Docker container name"):
            DockerESAdapter(eval_container=bad_name, sandbox_container="sandbox-es")
        with pytest.raises(ValueError, match="Invalid Docker container name"):
            DockerESAdapter(eval_container="eval-es", sandbox_container=bad_name)

    # 4a-bis. Fail-closed TLS default: HTTPS without ca_cert_path or allow_insecure_tls=True raises 503!
    fail_closed_adapter = DockerESAdapter("eval-es", "sandbox-es", timeout_s=12.0)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    with pytest.raises(WorkbenchError) as e_tls:
        fail_closed_adapter.simulate_pipeline("eval-es", "l15-read", {"processors": []}, [{"_source": {}}])
    assert e_tls.value.reason_code == ReasonCode.DEPENDENCY_ERROR
    assert e_tls.value.http_status == 503

    adapter = DockerESAdapter(
        "eval-es",
        "sandbox-es",
        ca_cert_path="/etc/es/ca.crt",
        timeout_s=12.0,
    )

    # 4b. simulate_pipeline strictly forbids l15-c9 role fail-closed (403).
    with pytest.raises(WorkbenchError) as e_rbac:
        adapter.simulate_pipeline("eval-es", "l15-c9", {"processors": []}, [{"_source": {}}])
    assert e_rbac.value.http_status == 403
    assert e_rbac.value.reason_code == ReasonCode.DEPENDENCY_ERROR

    captured: list[list[str]] = []
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/docker" if name == "docker" else None)

    # 4c. Verify hardened curl flags (--noproxy *, --globoff, --max-time 12).
    def _ok_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[bytes]:
        captured.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, b'{"docs":[]}\n200\n', b"")

    monkeypatch.setattr("subprocess.run", _ok_run)
    adapter.simulate_pipeline("eval-es", "l15-read", {"processors": []}, [{"_source": {}}])
    argv = captured[-1]
    assert "--noproxy" in argv and argv[argv.index("--noproxy") + 1] == "*"
    assert "--globoff" in argv
    assert "--max-time" in argv and argv[argv.index("--max-time") + 1] == "12"

    # 4d. ANY non-2xx HTTP status (400, 405, 409, 429, 302) fails closed with ES_ERROR!
    for bad_status in (302, 400, 405, 409, 429):
        monkeypatch.setattr(
            "subprocess.run",
            lambda cmd, st=bad_status, **_kw: subprocess.CompletedProcess(
                cmd,
                0,
                f'{{"error":{{"type":"bad_{st}"}}}}\n{st}\n'.encode(),
                b"",
            ),
        )
        with pytest.raises(WorkbenchError) as e_put:
            adapter.put_pipeline("sandbox-es", "l15-c9", "asa-pipe", {"processors": []})
        assert e_put.value.reason_code == ReasonCode.ES_ERROR
        assert e_put.value.http_status == 503

        with pytest.raises(WorkbenchError) as e_cnt:
            adapter.count_index_docs("eval-es", "l15-g5-sim", "idx")
        assert e_cnt.value.reason_code == ReasonCode.ES_ERROR

        with pytest.raises(WorkbenchError) as e_get:
            adapter.get_pipeline("sandbox-es", "l15-read", "asa-pipe")
        assert e_get.value.reason_code == ReasonCode.ES_ERROR

    # 4e. Non-dict JSON body on HTTP 200 fails closed with ES_ERROR!
    for non_dict_body in (b"[1,2,3]\n200\n", b'"hello"\n200\n'):
        monkeypatch.setattr(
            "subprocess.run",
            lambda cmd, raw=non_dict_body, **_kw: subprocess.CompletedProcess(cmd, 0, raw, b""),
        )
        with pytest.raises(WorkbenchError) as e_nd:
            adapter.get_pipeline("sandbox-es", "l15-read", "asa-pipe")
        assert e_nd.value.reason_code == ReasonCode.ES_ERROR


# ---------------------------------------------------------------------------
# 5. Corrupt 0-byte/garbage SQLite & corrupt var/cases/*.json fail-closed (Fix #7)
# ---------------------------------------------------------------------------


def test_rt4_05_corrupt_sqlite_and_corrupt_case_json_fail_closed(
    project_root: Path,
    tmp_path: Path,
) -> None:
    schemas = SchemaRegistry(project_root / "docs" / "specs")
    es_read = ESReadClient(MockESAdapter())

    # --- 5a. Garbage jobs.sqlite: db.py wraps into REFUSE_RUN, startup_check & create_app fail closed ---
    cfg_garb = WorkbenchConfig(project_root=project_root, var_dir=tmp_path / "var_garb")
    cfg_garb.ensure_var_dirs()
    cfg_garb.api_token_file.write_text("tok-garb\n", encoding="utf-8")
    if os.name == "posix":
        cfg_garb.api_token_file.chmod(0o600)
    cfg_garb.db_path.write_bytes(b"NOT_A_VALID_SQLITE_HEADER_GARBAGE_BYTES")

    db_garb = Database(cfg_garb.db_path, cfg_garb.schema_sql_path)
    with pytest.raises(WorkbenchError) as e_conn:
        db_garb.connect()
    assert e_conn.value.reason_code == ReasonCode.REFUSE_RUN
    assert e_conn.value.http_status == 503

    cas_garb = CASStore(cfg_garb.cas_dir)
    outbox_garb = OutboxWriter(db_garb, cfg_garb.records_path, cfg_garb.outbox_lock_path, schemas)
    st_garb = startup_check.run_startup_check(
        db=db_garb,
        cas=cas_garb,
        outbox=outbox_garb,
        es_read=es_read,
        config=cfg_garb,
    )
    assert st_garb.ok is False and st_garb.refuse_run is True
    assert any("db_error:" in e for e in st_garb.errors)

    # create_app MUST NOT crash unhandled and MUST report /health 503 (sqlite_ok=False, refuse_run=True)!
    app_garb = create_app(cfg_garb, es_adapter=MockESAdapter(), llm_adapter=MockLLMAdapter())
    client_garb = TestClient(app_garb)
    r_h = client_garb.get("/health")
    assert r_h.status_code == 503
    h_json = r_h.json()
    assert h_json["sqlite_ok"] is False and h_json["refuse_run"] is True
    r_st = client_garb.get("/v1/status", headers={"Authorization": "Bearer tok-garb"})
    assert r_st.status_code == 503
    assert r_st.json()["reason_code"] == "refuse_run"

    # --- 5b. Truncated 0-byte jobs.sqlite with existing outbox/CAS state MUST refuse silent re-init! ---
    cfg_zero = WorkbenchConfig(project_root=project_root, var_dir=tmp_path / "var_zero")
    cfg_zero.ensure_var_dirs()
    cfg_zero.api_token_file.write_text("tok-zero\n", encoding="utf-8")
    if os.name == "posix":
        cfg_zero.api_token_file.chmod(0o600)
    db_zero = Database(cfg_zero.db_path, cfg_zero.schema_sql_path)
    db_zero.init_schema()
    cas_zero = CASStore(cfg_zero.cas_dir)
    outbox_zero = OutboxWriter(db_zero, cfg_zero.records_path, cfg_zero.outbox_lock_path, schemas)
    p0 = {'description': 'p0', 'processors': [{'set': {'field': 'a', 'value': 'b'}}]}
    enroll_baseline(cfg_zero, _STREAM, _PIPE_ID, p0)
    c8_report.approve_baseline(
        stream=_STREAM,
        parser_pipeline=p0,
        package_version="1.0.0",
        git_commit="abcdef123456",
        approver="alice",
        db=db_zero,
        cas=cas_zero,
        outbox=outbox_zero,
        schemas=schemas,
        config=cfg_zero,
    )
    # Truncate jobs.sqlite to 0 bytes (removing WAL/SHM sidecars too).
    for sidecar in (
        cfg_zero.db_path.with_name("jobs.sqlite-wal"),
        cfg_zero.db_path.with_name("jobs.sqlite-shm"),
    ):
        sidecar.unlink(missing_ok=True)
    cfg_zero.db_path.write_bytes(b"")

    with pytest.raises(WorkbenchError) as e_reinit:
        db_zero.init_schema(records_path=cfg_zero.records_path, cas_dir=cfg_zero.cas_dir)
    assert e_reinit.value.reason_code == ReasonCode.REFUSE_RUN
    assert cfg_zero.db_path.stat().st_size == 0  # MUST NOT silently recreate empty tables!

    st_zero = startup_check.run_startup_check(
        db=db_zero,
        cas=cas_zero,
        outbox=outbox_zero,
        es_read=es_read,
        config=cfg_zero,
    )
    assert st_zero.ok is False and st_zero.refuse_run is True

    app_zero = create_app(cfg_zero, es_adapter=MockESAdapter(), llm_adapter=MockLLMAdapter())
    r_hz = TestClient(app_zero).get("/health")
    assert r_hz.status_code == 503
    assert r_hz.json()["sqlite_ok"] is False and r_hz.json()["refuse_run"] is True

    # CLI `startup-recover` on 0-byte DB MUST fail closed with rc=2 (not recreate DB!).
    p_rec = _run_cli_subprocess(
        ["--var-dir", str(cfg_zero.var_dir), "--json", "startup-recover"],
        env_overrides={"WORKBENCH_PROJECT_ROOT": str(project_root)},
    )
    assert p_rec.returncode == 2
    rec_json = json.loads(p_rec.stdout)
    assert rec_json["ok"] is False and rec_json["refuse_run"] is True

    # --- 5c. Corrupt JSON / non-UTF8 / non-dict var/cases/*.json caught by startup_check! ---
    cfg_cases = WorkbenchConfig(project_root=project_root, var_dir=tmp_path / "var_cases")
    cfg_cases.ensure_var_dirs()
    db_cases = Database(cfg_cases.db_path, cfg_cases.schema_sql_path)
    db_cases.init_schema()
    cas_cases = CASStore(cfg_cases.cas_dir)
    outbox_cases = OutboxWriter(
        db_cases, cfg_cases.records_path, cfg_cases.outbox_lock_path, schemas
    )
    (cfg_cases.cases_dir / "bad_json.json").write_text("{not valid json", encoding="utf-8")
    (cfg_cases.cases_dir / "bad_utf8.json").write_bytes(b"\xff\xfe\x80\x81")
    (cfg_cases.cases_dir / "bad_list.json").write_text("[1, 2, 3]", encoding="utf-8")

    st_cases = startup_check.run_startup_check(
        db=db_cases,
        cas=cas_cases,
        outbox=outbox_cases,
        es_read=es_read,
        config=cfg_cases,
    )
    assert st_cases.ok is False and st_cases.refuse_run is True
    assert any("bad_json.json" in e for e in st_cases.errors)
    assert any("bad_utf8.json" in e for e in st_cases.errors)
    assert any("bad_list.json" in e for e in st_cases.errors)


# ---------------------------------------------------------------------------
# 6. CLI URL quoting, 307, HTTPException, non-UTF8 token, manifest & path hiding (Fix #8, #12, #16)
# ---------------------------------------------------------------------------


def test_rt4_06_cli_url_quoting_307_http_exception_token_manifest_and_path_hiding(
    project_root: Path,
    tmp_path: Path,
) -> None:
    var_dir = tmp_path / "var_cli"
    cfg = WorkbenchConfig(project_root=project_root, var_dir=var_dir)
    cfg.ensure_var_dirs()
    cfg.api_token_file.write_text("cli-rt4-token\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(cfg.api_token_file, 0o600)

    # Hostile loopback HTTP server for 307 redirect, raw garbage HTTP status line & non-UTF8 reply.
    srv_mode = {"kind": "307"}
    received_paths: list[str] = []

    class _HostileAPIHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            received_paths.append(self.path)
            if srv_mode["kind"] == "307":
                self.send_response(307)
                self.send_header("Location", "/v1/other")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if srv_mode["kind"] == "garbage":
                self.wfile.write(b"NOT_HTTP_GARBAGE\r\n\r\n")
                self.wfile.flush()
                return
            if srv_mode["kind"] == "non_utf8":
                self.send_response(200)
                self.send_header("Content-Length", "4")
                self.end_headers()
                self.wfile.write(b"\xff\xfe\x80\x81")
                return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HostileAPIHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        api_env: dict[str, str | None] = {
            "WORKBENCH_API_URL": f"http://127.0.0.1:{port}",
            "WORKBENCH_VAR_DIR": str(var_dir),
            "WORKBENCH_API_TOKEN_FILE": str(cfg.api_token_file),
            "WORKBENCH_PROJECT_ROOT": str(project_root),
        }

        # 6a. Route-confusion / slash / whitespace / empty job_id rejected BEFORE hitting HTTP server!
        for bad_jid in ("job-123/report", "foo bar", "", "../etc", "job?x=1"):
            p_bad = _run_cli_subprocess(["--json", "job", bad_jid], env_overrides=api_env)
            assert p_bad.returncode == 2, f"Expected rc=2 for job_id={bad_jid!r}, got {p_bad.returncode}"
            err_obj = json.loads(p_bad.stderr)
            assert err_obj["reason_code"] == "schema_violation"
        assert received_paths == [], f"Invalid job_ids must not issue HTTP requests: {received_paths}"

        # 6b. HTTP 307 redirect MUST fail closed (rc=1, NEVER rc=0!).
        srv_mode["kind"] = "307"
        p_307 = _run_cli_subprocess(["--json", "status"], env_overrides=api_env)
        assert p_307.returncode == 1
        assert json.loads(p_307.stderr)["reason_code"] == "dependency_error"

        # 6c. Raw HTTP garbage (BadStatusLine / HTTPException) -> clean rc=1 JSON error, zero traceback!
        srv_mode["kind"] = "garbage"
        p_garb = _run_cli_subprocess(["--json", "status"], env_overrides=api_env)
        assert p_garb.returncode == 1
        assert "Traceback" not in p_garb.stderr
        assert json.loads(p_garb.stderr)["reason_code"] == "dependency_error"

        # 6d. Non-UTF8 API response -> clean rc=1 JSON error!
        srv_mode["kind"] = "non_utf8"
        p_utf = _run_cli_subprocess(["--json", "status"], env_overrides=api_env)
        assert p_utf.returncode == 1
        assert json.loads(p_utf.stderr)["reason_code"] == "dependency_error"

        # 6e. Corrupt non-UTF8 api.token -> rc=1 dependency_error (NOT rc=2 schema_violation!).
        bad_tok = tmp_path / "corrupt_api.token"
        bad_tok.write_bytes(b"\xff\xfe\x80\x81")
        if os.name == "posix":
            os.chmod(bad_tok, 0o600)
        p_btok = _run_cli_subprocess(
            ["--json", "status"],
            env_overrides={**api_env, "WORKBENCH_API_TOKEN_FILE": str(bad_tok)},
        )
        assert p_btok.returncode == 1
        assert json.loads(p_btok.stderr)["reason_code"] == "dependency_error"
    finally:
        srv.shutdown()
        srv.server_close()

    # 6f. delete-expired --manifest with bare int -> rc=2 schema_violation (zero AttributeError!).
    int_manifest = tmp_path / "bare_int_manifest.json"
    int_manifest.write_text("42\n", encoding="utf-8")
    p_del = _run_cli_subprocess(
        [
            "--var-dir",
            str(var_dir),
            "--json",
            "delete-expired",
            "--operator",
            "alice",
            "--policy",
            "30d",
            "--reason",
            "rt4 test",
            "--manifest",
            str(int_manifest),
        ],
        env_overrides={"WORKBENCH_PROJECT_ROOT": str(project_root)},
    )
    assert p_del.returncode == 2
    assert json.loads(p_del.stderr)["reason_code"] == "schema_violation"

    # 6g. Direct `submit --manual <missing>` -> rc=2 schema_violation & hides full OS parent path!
    # Seed a valid case bundle first so submit reaches the --manual check.
    cas = CASStore(cfg.cas_dir)
    c2_store.create_case_bundle(
        case_id="case-0123456789abcdef",
        stream=_STREAM,
        base_pipeline=_PIPE_ID,
        base_pipeline_body={"description": "b", "processors": [{"set": {"field": "x", "value": "y"}}]},
        incident_sha256="sha256:" + "0" * 64,
        failing_events=[{"event_id": "a" * 64, "device": "fw1", "message": "m1"}],
        passing_events=[],
        old_events=[],
        oracle={},
        index_mapping={},
        sigma_rules_path="",
        config=cfg,
        cas=cas,
    )
    missing_manual = tmp_path / "secret_parent_dir_999" / "missing_patch.json"
    p_man = _run_cli_subprocess(
        [
            "--var-dir",
            str(var_dir),
            "--json",
            "submit",
            "--case",
            "case-0123456789abcdef",
            "--stream",
            _STREAM,
            "--manual",
            str(missing_manual),
        ],
        env_overrides={"WORKBENCH_PROJECT_ROOT": str(project_root)},
    )
    assert p_man.returncode == 2
    man_err = json.loads(p_man.stderr)
    assert man_err["reason_code"] == "schema_violation"
    assert "missing_patch.json" in man_err["detail"]
    assert "secret_parent_dir_999" not in man_err["detail"]

    # 6h. _load_json_file hides parent path (basename only, matching _load_jsonl_file).
    missing_oracle = tmp_path / "secret_oracle_dir_888" / "missing_oracle.json"
    with pytest.raises(WorkbenchError) as e_json:
        cli_mod._load_json_file(missing_oracle, "oracle")
    assert e_json.value.reason_code == ReasonCode.SCHEMA_VIOLATION
    assert "missing_oracle.json" in e_json.value.detail
    assert "secret_oracle_dir_888" not in e_json.value.detail


# ---------------------------------------------------------------------------
# 7. Standalone verify.py:verify_directory() non-UTF8 MANIFEST.sha256 (Fix #15)
# ---------------------------------------------------------------------------


def test_rt4_07_standalone_verify_py_handles_non_utf8_manifest_without_traceback(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    tmp_path: Path,
) -> None:
    db.enqueue_job(
        job_id="job-rt4-verify-1",
        stream=_STREAM,
        case_id="case-0123456789abcdef",
        method="c4",
        mode="workflow",
    )
    exp = evidence_export.export_job_evidence(
        job_id="job-rt4-verify-1",
        db=db,
        cas=cas,
        outbox=outbox,
        config=workbench_config,
    )
    extract_dir = tmp_path / "extracted_rt4"
    with zipfile.ZipFile(exp.zip_path, "r") as zf:
        zf.extractall(extract_dir)

    verify_py = extract_dir / "verify.py"
    assert verify_py.is_file()

    # Baseline clean verification succeeds.
    clean_proc = subprocess.run(  # noqa: S603
        [sys.executable, str(verify_py)],
        cwd=str(extract_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10.0,
        check=False,
    )
    assert clean_proc.returncode == 0

    # Overwrite MANIFEST.sha256 with invalid non-UTF8 bytes -> clean FAIL (rc=1), zero traceback!
    (extract_dir / "MANIFEST.sha256").write_bytes(b"\xff\xfe\x80\x81\x99")
    bad_proc = subprocess.run(  # noqa: S603
        [sys.executable, str(verify_py)],
        cwd=str(extract_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10.0,
        check=False,
    )
    assert bad_proc.returncode == 1
    assert "Traceback" not in bad_proc.stderr
    assert "FAIL:" in bad_proc.stderr
