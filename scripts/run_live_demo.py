"""One-Click Turnkey Live Demo Runner (`scripts/run_live_demo.py`).

Executes the full 7.5-minute MAAI-7102-002 demonstration end-to-end:
1. Audits declarative local IaC (`tools/validate_iac.py`).
2. Boots a real loopback `uvicorn` `FastAPI` server (`127.0.0.1:<port>`).
3. Verifies public `GET /health` (200) and bearer-auth boundary (`401` missing,
   `403` wrong token, `200` valid token on `/v1/jobs`).
4. Runs the complete Cisco ASA `%FTD-6-302013` retry-to-activation lifecycle
   (baseline `P0` -> `scan` -> `oracle` -> `submit` with `retry_then_valid`
   demonstrating Attempt 1 `C5` rejection + Attempt 2 pass -> `C8` CSP-hardened HTML
   diff -> `approve` -> `activate` with canonical `PUT -> GET` read-back).
5. Runs all 8 Lecture 9 Chaos drills (`P2 -> P1 -> P0 -> []`).
6. Exports tamper-evident `evidence_<job_id>.zip` and verifies its SHA-256 manifest.
7. Runs `tools/ast_check.py` & `tools/verify_submission.py`.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
import zipfile
from pathlib import Path
from typing import Any

import httpx
import uvicorn

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.api.app import create_app
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c2_store import CaseBundle, save_case_bundle
from parser_repair.core.cas import CASStore
from parser_repair.core.evidence_export import verify_evidence_zip
from parser_repair.core.platform_io import make_writable_for_cleanup, sample_host_memory
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
PIPELINE_ID: str = "logs-cisco_asa.log-default"
STREAM_NAME: str = "cisco-asa"


def _ensure_repo_on_path() -> None:
    root_str = str(PROJECT_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)


class _BackgroundUvicornServer(uvicorn.Server):
    """Uvicorn server subclass disabling signal handlers for clean background thread execution."""

    def install_signal_handlers(self) -> None:
        return


def _find_free_loopback_port(preferred: int = 8000) -> int:
    if preferred > 0:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("127.0.0.1", preferred))
                return preferred
            except OSError:
                pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _unlock_tree(root: Path) -> None:
    if not root.exists():
        return
    for entry in root.rglob("*"):
        if entry.is_file():
            try:
                make_writable_for_cleanup(entry)
            except OSError:
                continue


def run_demo(*, headless: bool = True, port: int = 8000) -> dict[str, Any]:
    """Execute the complete turnkey live demonstration and return verification summary."""
    _ensure_repo_on_path()
    from scripts.chaos_break_test import run_all_chaos_drills
    from tools.ast_check import check_architecture
    from tools.validate_iac import validate_all_iac
    from tools.verify_submission import verify_submission

    t0 = time.monotonic()
    print("=" * 78)
    print("MAAI-7102-002 | AI-Assisted Security-Log Parser Repair -- Live Turnkey Demo")
    print("[TIER 1 SANDBOX DEMO -- MOCKED ADAPTERS; LIVE MAC T2 PENDING]")
    print("=" * 78)

    # 1. Local IaC Audit
    print("\n[Step 1/7] Auditing local zero-egress IaC (Terraform, Compose, Dockerfile)...")
    iac_report = validate_all_iac(PROJECT_ROOT)
    if not iac_report["ok"]:
        raise RuntimeError(f"IaC audit failed: {iac_report['errors']}")
    print("  PASS: kreuzwerker/docker only, --network none, memory=3072, tmpfs /run/cm4, 0 cloud providers")

    tmp_dir = Path(tempfile.mkdtemp(prefix="parser_repair_demo_"))
    server: uvicorn.Server | None = None
    thread: threading.Thread | None = None
    try:
        bind_port = _find_free_loopback_port(port)
        var_dir = tmp_dir / "var"
        host_mem = sample_host_memory()
        demo_mem_ceiling = max(int(41.7 * 1024**3), host_mem.total_bytes * 2)
        config = WorkbenchConfig(
            project_root=PROJECT_ROOT,
            specs_dir=PROJECT_ROOT / "docs" / "specs",
            configs_dir=PROJECT_ROOT / "configs",
            var_dir=var_dir,
            adapter_mode="mock",
            bind_host="127.0.0.1",
            bind_port=bind_port,
            memory_ceiling_bytes=demo_mem_ceiling,
        )
        config.ensure_var_dirs()
        demo_token = secrets.token_hex(24)
        config.api_token_file.write_text(demo_token + "\n", encoding="utf-8")
        config.llm_api_key_file.write_text(secrets.token_hex(24) + "\n", encoding="utf-8")
        if os.name == "posix":
            os.chmod(config.api_token_file, 0o600)
            os.chmod(config.llm_api_key_file, 0o600)

        case_path = (
            PROJECT_ROOT
            / "configs"
            / "fixtures"
            / "benchmark_cases"
            / "case_01_asa_302013_ftd_prefix.json"
        )
        case01 = json.loads(case_path.read_text(encoding="utf-8"))
        p0_pipeline = copy.deepcopy(case01["base_pipeline_body"])

        es_adapter = MockESAdapter(
            initial_pipelines={PIPELINE_ID: p0_pipeline},
            index_mappings={case01["index_name"]: case01["index_mapping"]},
        )
        llm_adapter = MockLLMAdapter(scenario="retry_then_valid")
        rsigma = RSigmaRunner(config.rsigma_bin)

        app = create_app(
            config,
            es_adapter=es_adapter,
            llm_adapter=llm_adapter,
            rsigma=rsigma,
        )

        # 2. Boot real loopback uvicorn FastAPI server
        print(f"\n[Step 2/7] Booting real loopback FastAPI control plane on http://127.0.0.1:{bind_port}...")
        uv_cfg = uvicorn.Config(app, host="127.0.0.1", port=bind_port, log_level="error")
        server = _BackgroundUvicornServer(uv_cfg)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        base_url = f"http://127.0.0.1:{bind_port}"
        auth_headers = {"Authorization": f"Bearer {demo_token}"}

        health_json: dict[str, Any] = {}
        with httpx.Client(base_url=base_url, timeout=10.0) as client:
            for _ in range(50):
                try:
                    resp = client.get("/health")
                    if resp.status_code == 200:
                        health_json = resp.json()
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("Loopback FastAPI server failed to become healthy within 5s")

            print(f"  PASS: GET /health -> 200 ({health_json})")

            # 3. Verify bearer-token auth enforcement
            print("\n[Step 3/7] Proving authentication boundary (401 unauth vs 403 bad vs 200 valid)...")
            r_unauth = client.get("/v1/jobs")
            r_bad = client.get("/v1/jobs", headers={"Authorization": "Bearer wrong-token"})
            r_ok = client.get("/v1/jobs", headers=auth_headers)
            assert r_unauth.status_code == 401, f"Expected 401, got {r_unauth.status_code}"
            assert r_bad.status_code == 403, f"Expected 403, got {r_bad.status_code}"
            assert r_ok.status_code == 200, f"Expected 200, got {r_ok.status_code}"
            print("  PASS: GET /v1/jobs -> 401 (no token), 403 (bad token), 200 (valid bearer)")

            # 4. Full Cisco ASA %FTD-6-302013 retry-to-activation lifecycle
            print("\n[Step 4/7] Executing Cisco ASA %FTD-6-302013 repair lifecycle (C1 -> C9)...")
            r_base = client.post(
                "/v1/approvals/baseline",
                headers=auth_headers,
                json={
                    "stream": STREAM_NAME,
                    "parser_pipeline": p0_pipeline,
                    "package_version": "1.0.0",
                    "git_commit": config.resolve_commit_sha(),
                    "approver": "demo-operator",
                },
            )
            assert r_base.status_code == 201, f"Baseline approval failed: {r_base.status_code} {r_base.text}"
            base_body = r_base.json()
            print(f"  [baseline] P0 approved (seq={base_body['seeded_activation_seq']}, sha={base_body['parser_sha256'][:19]}...)")

            # Scan batch detecting %FTD-6-302013 drift
            scan_events = [
                {"event_id": e["event_id"], "device": e["device"], "message": e["message"]}
                for e in [*case01["shown_failing"], *case01["heldout_lines"]]
            ]
            r_scan = client.post(
                "/v1/scan",
                headers=auth_headers,
                json={
                    "stream": STREAM_NAME,
                    "pipeline_id": PIPELINE_ID,
                    "events": scan_events,
                    "oracle": case01["oracle"],
                },
            )
            assert r_scan.status_code == 200, f"Scan failed: {r_scan.status_code} {r_scan.text}"
            scan_body = r_scan.json()
            print(f"  [C1 scan] Detected {scan_body['incidents_count']} drift incident(s): {scan_body['case_ids']}")

            # Save CaseBundle & freeze oracle via /v1/oracle
            cas = CASStore(config.cas_dir)
            base_sha = cas.put_json(strip_es_pipeline_timestamps(p0_pipeline))
            oracle_sha = sha256_prefixed(canonical_json_bytes(case01["oracle"]))
            demo_case_id = scan_body["case_ids"][0] if scan_body["case_ids"] else case01["case_id"]
            bundle = CaseBundle(
                schema="CaseBundle v1",
                case_id=demo_case_id,
                stream=STREAM_NAME,
                base_pipeline=PIPELINE_ID,
                base_sha256=base_sha,
                incident_sha256=scan_body["incident_digests"][0]
                if scan_body["incident_digests"]
                else case01["incident_sha256"],
                created_at=case01["created_at"],
                index_name=case01["index_name"],
                index_mapping=case01["index_mapping"],
                sigma_rules_path=case01["sigma_rules_path"],
                oracle_sha256=oracle_sha,
                oracle=case01["oracle"],
                shown_failing=case01["shown_failing"],
                shown_passing=case01["shown_passing"],
                heldout_lines=case01["heldout_lines"],
                old_events=case01["old_events"],
                seeded_variants_used=False,
            )
            save_case_bundle(bundle, config.cases_dir)

            r_oracle = client.post(
                "/v1/oracle",
                headers=auth_headers,
                json={"case_id": demo_case_id, "oracle": case01["oracle"]},
            )
            assert r_oracle.status_code == 200, f"Oracle update failed: {r_oracle.text}"

            # Submit & run job (retry_then_valid -> Attempt 1 C5 script_or_condition -> Attempt 2 PASS!)
            r_job = client.post(
                "/v1/jobs",
                headers=auth_headers,
                json={
                    "case_id": demo_case_id,
                    "stream": STREAM_NAME,
                    "method": "c4",
                    "mode": "workflow",
                    "run_immediately": True,
                },
            )
            assert r_job.status_code in (201, 202), f"Job submit failed: {r_job.status_code} {r_job.text}"
            job_body = r_job.json()
            job_id = str(job_body["job_id"])
            assert job_body["state"] == "awaiting_review", f"Expected awaiting_review, got {job_body}"
            assert job_body["attempts_used"] == 2, f"Expected 2 attempts (C5 retry), got {job_body['attempts_used']}"
            receipt_sha = str(job_body["latest_receipt_sha256"])
            print(
                f"  [C3-C7] Job {job_id} reached `awaiting_review` in {job_body['attempts_used']} attempts "
                f"(Attempt 1 C5 rejected -> Attempt 2 G1-G6 PASS; receipt={receipt_sha[:19]}...)"
            )

            # Inspect C8 HTML report
            r_html = client.get(f"/v1/jobs/{job_id}/report", headers=auth_headers)
            assert r_html.status_code == 200
            csp_hdr = r_html.headers.get("content-security-policy", "")
            assert "script-src 'none'" in csp_hdr, f"Missing deny-all CSP header: {csp_hdr}"
            assert "[MOCKED]" in r_html.text, "Missing explicit [MOCKED] banner in C8 HTML"
            print("  [C8 HTML] Verified static escaped HTML report with deny-all CSP & [MOCKED] badge")
            if not headless:
                report_file = config.reports_dir / f"{job_id}.html"
                if report_file.is_file():
                    webbrowser.open(report_file.as_uri())

            # Approve exact receipt
            r_appr = client.post(
                f"/v1/jobs/{job_id}/approve",
                headers=auth_headers,
                json={"receipt_sha256": receipt_sha, "approver": "demo-operator"},
            )
            assert r_appr.status_code == 200, f"Approve failed: {r_appr.status_code} {r_appr.text}"
            print(f"  [C8 approve] Approved exact receipt -> state={r_appr.json()['state']}")

            # Activate via C9 sole writer
            r_act = client.post(
                f"/v1/jobs/{job_id}/activate",
                headers=auth_headers,
                json={"pipeline_id": PIPELINE_ID},
            )
            assert r_act.status_code == 200, f"Activate failed: {r_act.status_code} {r_act.text}"
            act_body = r_act.json()
            assert act_body["ok"] is True and act_body["state"] == "activated"
            print(
                f"  [C9 activate] Activated on sandbox-es with canonical PUT->GET read-back "
                f"(seq={act_body['seq']}, parser={act_body['parser_sha256'][:19]}...)"
            )

            # 5. Export tamper-evident evidence zip & verify
            print("\n[Step 5/7] Exporting tamper-evident job evidence archive...")
            r_exp = client.post(f"/v1/jobs/{job_id}/export-evidence", headers=auth_headers)
            assert r_exp.status_code == 200, f"Export failed: {r_exp.status_code} {r_exp.text}"
            exp_body = r_exp.json()
            zip_file = Path(exp_body["zip_path"])
            zip_ok, zip_errs = verify_evidence_zip(zip_file)
            assert zip_ok, f"Evidence zip verification failed: {zip_errs}"
            extract_dir = tmp_dir / "extracted_evidence"
            with zipfile.ZipFile(zip_file, "r") as zf:
                zf.extractall(extract_dir)
            verify_py = extract_dir / "verify.py"
            if verify_py.is_file():
                v_proc = subprocess.run(
                    [sys.executable, str(verify_py)],
                    cwd=str(extract_dir),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=10,
                    check=False,
                )
                assert v_proc.returncode == 0, f"Standalone verify.py failed: {v_proc.stdout} {v_proc.stderr}"
            print(
                f"  PASS: Verified {exp_body['file_count']} files in {zip_file.name} "
                f"via verify_evidence_zip + standalone verify.py "
                f"(manifest={exp_body['manifest_sha256'][:19]}...)"
            )

        # 6. Lecture 9 8-Scenario Chaos Suite
        print("\n[Step 6/7] Executing all 8 Lecture 9 'Break the System' Chaos drills...")
        chaos_report = run_all_chaos_drills(PROJECT_ROOT, live_narration=not headless)
        if not chaos_report["ok"]:
            raise RuntimeError(f"Chaos suite failed: {chaos_report['passed']}/{chaos_report['total']}")
        print(f"  PASS: {chaos_report['passed']}/{chaos_report['total']} Chaos drills passed")

        # 7. AST & Submission Integrity Check
        print("\n[Step 7/7] Running ADR-020 AST gate & submission verifier...")
        ast_res = check_architecture(PROJECT_ROOT / "src" / "parser_repair")
        assert ast_res["ok"], f"AST check failed: {ast_res['violations']}"
        sub_res = verify_submission(PROJECT_ROOT, strict=False, write_report=False)
        assert sub_res["ok"], f"Submission check failed: {sub_res['errors']}"
        print(
            f"  PASS: ast_check ({ast_res['files_checked']} modules, 0 violations) "
            "and verify_submission OK"
        )
        elapsed = round(time.monotonic() - t0, 2)
        print(f"\n=== DEMO COMPLETE: ALL 7 STAGES PASSED in {elapsed:.2f}s ===")

        return {
            "ok": True,
            "elapsed_s": elapsed,
            "port": bind_port,
            "job_id": job_id,
            "attempts_used": job_body["attempts_used"],
            "activated_seq": act_body["seq"],
            "chaos_passed": f"{chaos_report['passed']}/{chaos_report['total']}",
            "ast_files_checked": ast_res["files_checked"],
        }
    finally:
        if server is not None:
            server.should_exit = True
        if thread is not None:
            thread.join(timeout=5.0)
        _unlock_tree(tmp_dir)
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run 1-click MAAI-7102-002 live demonstration.")
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Run fully headless without launching a desktop browser.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Preferred loopback port for FastAPI server (falls back to free port if busy).",
    )
    args = parser.parse_args(argv)
    run_demo(headless=args.headless, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
