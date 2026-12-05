"""Lecture 9 'Break the System' 8-Scenario Automated Chaos Fault-Injection Suite.

Executes all 6 deterministic chaos drills from `docs/IMPLEMENTATION_PLAN.md` §4.2
plus 2 real OS subprocess hard-kill (`proc.kill()` = Win32 `TerminateProcess` /
POSIX `SIGKILL`) durability & lock-recovery drills:
1. Stop `eval-es` -> GET /health returns 503 (`eval_es_ok=false`), job fails closed
   (`dependency_error`), 0 receipts, 0 activations, live `sandbox-es` byte-identical.
2. Stop LLM service -> `C4` fails closed (`dependency_error` / HTTP 503), while
   `--method b1_v1` immediately succeeds on the same `%FTD-6-302013` case!
3. Corrupt 1 byte of a CAS `EvidenceReceipt v1` blob -> `startup_check` &
   `export-evidence` detect SHA-256 mismatch, raise `refuse_run`, blocking `POST /v1/jobs` (503).
4. Out-of-band `sandbox-es` write (`T6`) -> `reconcile` detects `unapproved_write` +
   `refuse_run`, blocking `activate`, while `restore --reason unapproved_write` succeeds
   under `refuse_run` and clean `reconcile` + `ack` lifts `refuse_run`.
5. Activation `readback_mismatch` (`T12b`) -> `C9` resolves failed `activate(ok=0)` FIRST,
   claims `reinstall(ok=NULL)` -> reinstalls prior digest + verifies read-back (`ok=1`),
   and sets `jobs.state='activation_failed'` with `jobs.reason_code=None`.
6. Chained `outcome_alarm` monotonic rollback (`P0 -> P1 -> P2`) -> 1st restores `P1`,
   2nd restores `P0` (zero ping-pong!), 3rd refuses safely (`[]` clean targets) with 0
   deleted DB or JSONL rows.
7. Real OS subprocess hard-kill (`proc.kill()`) mid-SQLite `BEGIN IMMEDIATE` write
   while holding `worker.lock` -> OS auto-releases lock, SQLite `PRAGMA integrity_check`
   stays `ok` with uncommitted write atomically rolled back, and fresh worker recovers cleanly.
8. Real OS subprocess hard-kill (`proc.kill()`) mid-CAS staging `.tmp_*.bin` write ->
   CAS never exposes partial corrupted bytes, handles & cleans orphan temps cleanly,
   and atomically publishes canonical `0o444` object with exact SHA-256 verification.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.api.app import create_app
from parser_repair.config import WorkbenchConfig
from parser_repair.core import c8_report, c9_release, evidence_export, reconcile, startup_check
from parser_repair.core.c2_store import CaseBundle, save_case_bundle
from parser_repair.core.c6_c7_gates import compute_bundle_sha256, resolve_environment_sha256
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.platform_io import (
    FileLock,
    MemorySample,
    make_writable_for_cleanup,
    sample_host_memory,
    set_readonly_0444,
)
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import ReasonCode, WorkbenchError

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
PIPELINE_ID: str = "logs-cisco_asa.log-default"
STREAM_NAME: str = "cisco-asa"


@dataclass(frozen=True)
class ChaosScenarioResult:
    """Structured result for a single Lecture 9 chaos drill."""

    scenario_id: int
    name: str
    passed: bool
    elapsed_s: float
    assertions: dict[str, Any]
    error: str | None = None


def _unlock_tree(root: Path) -> None:
    if not root.exists():
        return
    for entry in root.rglob("*"):
        if entry.is_file():
            try:
                make_writable_for_cleanup(entry)
            except OSError:
                continue


def _load_case_01(project_root: Path) -> dict[str, Any]:
    path = project_root / "configs" / "fixtures" / "benchmark_cases" / "case_01_asa_302013_ftd_prefix.json"
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def _canonical_live_sha(es_read: ESReadClient, pipeline_id: str) -> str:
    raw = es_read.get_pipeline("sandbox-es", pipeline_id)
    digest: str = sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(raw)))
    return digest


def _make_bundle_from_case01(
    case_data: dict[str, Any],
    base_pipeline_body: dict[str, Any],
    cas: CASStore,
    cases_dir: Path,
) -> CaseBundle:
    base_sha = cas.put_json(strip_es_pipeline_timestamps(base_pipeline_body))
    oracle = case_data["oracle"]
    oracle_sha = cas.put_json(oracle)
    incident_sha = cas.put_json(
        {
            "schema": "DriftIncident v1",
            "case_id": case_data["case_id"],
            "stream": case_data["stream"],
            "source_incident_sha256": case_data["incident_sha256"],
        }
    )
    bundle = CaseBundle(
        schema="CaseBundle v1",
        case_id=case_data["case_id"],
        stream=case_data["stream"],
        base_pipeline=case_data["base_pipeline"],
        base_sha256=base_sha,
        incident_sha256=incident_sha,
        created_at=case_data["created_at"],
        index_name=case_data["index_name"],
        index_mapping=case_data["index_mapping"],
        sigma_rules_path=case_data["sigma_rules_path"],
        oracle_sha256=oracle_sha,
        oracle=oracle,
        shown_failing=case_data["shown_failing"],
        shown_passing=case_data["shown_passing"],
        heldout_lines=case_data["heldout_lines"],
        old_events=case_data["old_events"],
        seeded_variants_used=False,
    )
    save_case_bundle(bundle, cases_dir)
    return bundle


class _ChaosEnv:
    """Self-contained isolated sandbox for a single chaos drill."""

    def __init__(self, project_root: Path, llm_scenario: str = "valid_asa_patch") -> None:
        self.project_root = project_root
        self._tmp_dir = Path(tempfile.mkdtemp(prefix="parser_repair_chaos_"))
        self.var_dir = self._tmp_dir / "var"
        host_mem = sample_host_memory()
        sandbox_mem_ceiling = max(int(41.7 * 1024**3), host_mem.total_bytes * 2)
        self.config = WorkbenchConfig(
            project_root=project_root,
            specs_dir=project_root / "docs" / "specs",
            configs_dir=project_root / "configs",
            var_dir=self.var_dir,
            adapter_mode="mock",
            memory_ceiling_bytes=sandbox_mem_ceiling,
        )
        self.config.ensure_var_dirs()
        self.token = secrets.token_hex(24)
        self.config.api_token_file.write_text(self.token + "\n", encoding="utf-8")
        self.config.llm_api_key_file.write_text(secrets.token_hex(24) + "\n", encoding="utf-8")
        if os.name == "posix":
            os.chmod(self.config.api_token_file, 0o600)
            os.chmod(self.config.llm_api_key_file, 0o600)

        self.schemas = SchemaRegistry(self.config.specs_dir)
        self.db = Database(self.config.db_path, self.config.schema_sql_path)
        self.db.init_schema()
        self.cas = CASStore(self.config.cas_dir)
        self.outbox = OutboxWriter(
            db=self.db,
            records_path=self.config.records_path,
            lock_path=self.config.outbox_lock_path,
            schemas=self.schemas,
        )

        self.case01 = _load_case_01(project_root)
        self.p0_pipeline = copy.deepcopy(self.case01["base_pipeline_body"])
        self.es_adapter = MockESAdapter(
            initial_pipelines={PIPELINE_ID: self.p0_pipeline},
            index_mappings={self.case01["index_name"]: self.case01["index_mapping"]},
        )
        self.es_read = ESReadClient(self.es_adapter)
        self.llm = MockLLMAdapter(scenario=llm_scenario)
        self.rsigma = RSigmaRunner(self.config.rsigma_bin)
        self.bundle = _make_bundle_from_case01(
            self.case01,
            self.p0_pipeline,
            self.cas,
            self.config.cases_dir,
        )
        self.worker = RepairWorker(
            config=self.config,
            db=self.db,
            cas=self.cas,
            outbox=self.outbox,
            schemas=self.schemas,
            es_adapter=self.es_adapter,
            es_read=self.es_read,
            llm=self.llm,
            rsigma=self.rsigma,
            memory_sampler=lambda: MemorySample(
                used_bytes=2 * 1024**3,
                total_bytes=64 * 1024**3,
                swap_used_bytes=0,
            ),
        )
        self.env_sha256: str = resolve_environment_sha256(self.config)
        self.bundle_sha256: str = compute_bundle_sha256(self.config, self.schemas)
        self.auth_headers = {"Authorization": f"Bearer {self.token}"}

    def approve_p0_baseline(self) -> tuple[str, str]:
        _doc, approval_sha, parser_sha = c8_report.approve_baseline(
            stream=STREAM_NAME,
            parser_pipeline=self.p0_pipeline,
            package_version="1.0.0",
            git_commit=self.config.resolve_commit_sha(),
            approver="chaos-operator",
            db=self.db,
            cas=self.cas,
            outbox=self.outbox,
            schemas=self.schemas,
            config=self.config,
        )
        return approval_sha, parser_sha

    def make_client(self) -> TestClient:
        app = create_app(
            self.config,
            es_adapter=self.es_adapter,
            llm_adapter=self.llm,
            rsigma=self.rsigma,
        )
        return TestClient(app)

    def cleanup(self) -> None:
        _unlock_tree(self._tmp_dir)
        shutil.rmtree(self._tmp_dir, ignore_errors=True)


def _drill_1_eval_es_down(project_root: Path) -> ChaosScenarioResult:
    """Chaos #1: Stop eval-es -> /health 503, job fails closed (dependency_error), sandbox-es untouched."""
    t0 = time.monotonic()
    env = _ChaosEnv(project_root)
    try:
        _, p0_sha = env.approve_p0_baseline()
        baseline_live_sha = _canonical_live_sha(env.es_read, PIPELINE_ID)

        # Inject fault: stop eval-es
        env.es_adapter.set_stopped("eval-es", True)

        with env.make_client() as client:
            health_resp = client.get("/health")
            health_body = health_resp.json()

        env.db.enqueue_job(
            job_id="chaos-job-1-eval-es-down",
            stream=STREAM_NAME,
            case_id=env.bundle.case_id,
            method="c4",
            mode="workflow",
        )
        final_job = env.worker.run_job_by_id("chaos-job-1-eval-es-down")
        receipt = env.db.get_latest_receipt_for_job("chaos-job-1-eval-es-down")
        post_live_sha = _canonical_live_sha(env.es_read, PIPELINE_ID)

        checks = {
            "health_status_code": health_resp.status_code,
            "eval_es_ok": health_body.get("eval_es_ok"),
            "job_state": final_job.state,
            "job_reason_code": final_job.reason_code,
            "receipt_created": receipt is not None,
            "sandbox_es_unchanged": post_live_sha == baseline_live_sha == p0_sha,
        }
        passed = (
            health_resp.status_code == 503
            and health_body.get("eval_es_ok") is False
            and final_job.state == "failed"
            and final_job.reason_code == ReasonCode.DEPENDENCY_ERROR.value
            and receipt is None
            and checks["sandbox_es_unchanged"]
        )
        return ChaosScenarioResult(
            scenario_id=1,
            name="eval_es_down_dependency_error",
            passed=passed,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions=checks,
        )
    except Exception as exc:
        return ChaosScenarioResult(
            scenario_id=1,
            name="eval_es_down_dependency_error",
            passed=False,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions={},
            error=repr(exc),
        )
    finally:
        env.cleanup()


def _drill_2_llm_down_b1_fallback(project_root: Path) -> ChaosScenarioResult:
    """Chaos #2: Stop LLM service -> C4 fails dependency_error (503) + B1 v1 fallback succeeds."""
    t0 = time.monotonic()
    env = _ChaosEnv(project_root)
    try:
        env.approve_p0_baseline()
        # Inject fault: stop LLM
        env.llm.set_stopped(True)

        with env.make_client() as client:
            health_resp = client.get("/health")
            health_body = health_resp.json()

        env.db.enqueue_job(
            job_id="chaos-job-2-c4-down",
            stream=STREAM_NAME,
            case_id=env.bundle.case_id,
            method="c4",
            mode="workflow",
        )
        c4_job = env.worker.run_job_by_id("chaos-job-2-c4-down")

        # Immediately submit deterministic B1 v1 fallback for the exact same case!
        env.db.enqueue_job(
            job_id="chaos-job-2-b1-fallback",
            stream=STREAM_NAME,
            case_id=env.bundle.case_id,
            method="b1_v1",
            mode="workflow",
        )
        b1_job = env.worker.run_job_by_id("chaos-job-2-b1-fallback")
        b1_receipt_row = env.db.get_latest_receipt_for_job("chaos-job-2-b1-fallback")
        b1_gate_pass = False
        if b1_receipt_row is not None:
            receipt_doc = env.cas.get_json(str(b1_receipt_row["receipt_sha256"]))
            gate_doc = env.cas.get_json(str(receipt_doc["gate_report_sha256"]))
            b1_gate_pass = bool(gate_doc.get("overall_pass"))

        checks = {
            "health_status_code": health_resp.status_code,
            "llm_ok": health_body.get("llm_ok"),
            "c4_state": c4_job.state,
            "c4_reason_code": c4_job.reason_code,
            "b1_state": b1_job.state,
            "b1_reason_code": b1_job.reason_code,
            "b1_gate_overall_pass": b1_gate_pass,
        }
        passed = (
            health_resp.status_code == 503
            and health_body.get("llm_ok") is False
            and c4_job.state == "failed"
            and c4_job.reason_code == ReasonCode.DEPENDENCY_ERROR.value
            and b1_job.state == "awaiting_review"
            and b1_job.reason_code is None
            and b1_gate_pass
        )
        return ChaosScenarioResult(
            scenario_id=2,
            name="llm_down_b1_v1_fallback",
            passed=passed,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions=checks,
        )
    except Exception as exc:
        return ChaosScenarioResult(
            scenario_id=2,
            name="llm_down_b1_v1_fallback",
            passed=False,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions={},
            error=repr(exc),
        )
    finally:
        env.cleanup()


def _drill_3_cas_tamper_refuse_run(project_root: Path) -> ChaosScenarioResult:
    """Chaos #3: Flip 1 byte in stored CAS receipt -> startup_check & export-evidence raise refuse_run & API returns 503."""
    t0 = time.monotonic()
    env = _ChaosEnv(project_root)
    try:
        env.approve_p0_baseline()
        env.db.enqueue_job(
            job_id="chaos-job-3-cas-tamper",
            stream=STREAM_NAME,
            case_id=env.bundle.case_id,
            method="c4",
            mode="workflow",
        )
        done_job = env.worker.run_job_by_id("chaos-job-3-cas-tamper")
        receipt_row = env.db.get_latest_receipt_for_job("chaos-job-3-cas-tamper")
        assert receipt_row is not None
        receipt_sha = str(receipt_row["receipt_sha256"])

        # Flip 1 byte of the read-only 0o444 CAS blob
        blob_path = env.cas.object_path(receipt_sha)
        make_writable_for_cleanup(blob_path)
        raw = bytearray(blob_path.read_bytes())
        raw[-1] ^= 0x01
        blob_path.write_bytes(bytes(raw))
        set_readonly_0444(blob_path)

        # 1. startup_check detects CAS corruption and persists refuse_run (hard assertion — no manual fallback!)
        startup_res = startup_check.run_startup_check(
            db=env.db,
            cas=env.cas,
            outbox=env.outbox,
            es_read=env.es_read,
            config=env.config,
            streams_to_pipelines={STREAM_NAME: PIPELINE_ID},
            recover_orphans=True,
        )
        alarm_state = env.outbox.get_system_alarm_state([STREAM_NAME])
        assert alarm_state.refuse_run is True, (
            "Chaos #3 regression: startup_check failed to persist refuse_run alarm after CAS tamper"
        )

        # 2. export-evidence fails closed with REFUSE_RUN
        export_reason: str | None = None
        try:
            evidence_export.export_job_evidence(
                job_id="chaos-job-3-cas-tamper",
                db=env.db,
                cas=env.cas,
                outbox=env.outbox,
                config=env.config,
            )
        except WorkbenchError as exc:
            export_reason = exc.reason_code.value

        # 3. API POST /v1/jobs rejects new workflow submissions with HTTP 503
        with env.make_client() as client:
            post_resp = client.post(
                "/v1/jobs",
                headers=env.auth_headers,
                json={
                    "case_id": env.bundle.case_id,
                    "stream": STREAM_NAME,
                    "method": "b1_v1",
                    "mode": "workflow",
                },
            )

        checks = {
            "initial_job_state": done_job.state,
            "startup_check_ok": startup_res.ok,
            "startup_refuse_run": startup_res.refuse_run,
            "cas_verify_ok": startup_res.cas_result.ok,
            "export_error_reason": export_reason,
            "post_jobs_status": post_resp.status_code,
        }
        passed = (
            done_job.state == "awaiting_review"
            and startup_res.ok is False
            and startup_res.refuse_run is True
            and startup_res.cas_result.ok is False
            and export_reason == ReasonCode.REFUSE_RUN.value
            and post_resp.status_code == 503
        )
        return ChaosScenarioResult(
            scenario_id=3,
            name="cas_tamper_refuse_run",
            passed=passed,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions=checks,
        )
    except Exception as exc:
        return ChaosScenarioResult(
            scenario_id=3,
            name="cas_tamper_refuse_run",
            passed=False,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions={},
            error=repr(exc),
        )
    finally:
        env.cleanup()


def _drill_4_oob_write_reconcile_restore_ack(project_root: Path) -> ChaosScenarioResult:
    """Chaos #4: Out-of-band sandbox-es write (T6) -> unapproved_write -> restore under refuse_run -> ack."""
    t0 = time.monotonic()
    env = _ChaosEnv(project_root)
    try:
        _, p0_sha = env.approve_p0_baseline()

        # Prepare an approved job so we prove activate is blocked while refuse_run is active
        env.db.enqueue_job(
            job_id="chaos-job-4-approved",
            stream=STREAM_NAME,
            case_id=env.bundle.case_id,
            method="c4",
            mode="workflow",
        )
        env.worker.run_job_by_id("chaos-job-4-approved")
        rec_row = env.db.get_latest_receipt_for_job("chaos-job-4-approved")
        assert rec_row is not None
        c8_report.approve_receipt(
            job_id="chaos-job-4-approved",
            receipt_sha256=str(rec_row["receipt_sha256"]),
            approver="chaos-operator",
            db=env.db,
            cas=env.cas,
            outbox=env.outbox,
            schemas=env.schemas,
            config=env.config,
            current_oracle_sha256=env.bundle.oracle_sha256,
            current_env_sha256=env.env_sha256,
            current_bundle_sha256=env.bundle_sha256,
            live_base_sha256=p0_sha,
        )

        # Inject OOB mutation on sandbox-es bypassing C9
        mutated = copy.deepcopy(env.p0_pipeline)
        mutated["description"] = "UNAUTHORIZED OUT-OF-BAND MUTATION"
        env.es_adapter.oob_mutate_pipeline(PIPELINE_ID, mutated)

        rec_res = reconcile.check_stream(
            stream=STREAM_NAME,
            pipeline_id=PIPELINE_ID,
            es_read=env.es_read,
            db=env.db,
            outbox=env.outbox,
            config=env.config,
            raise_alarm_on_mismatch=True,
        )
        alarm_after_oob = env.outbox.get_system_alarm_state([STREAM_NAME])

        # Verify activate_job is blocked under refuse_run
        activate_blocked_code: str | None = None
        try:
            c9_release.activate_job(
                job_id="chaos-job-4-approved",
                pipeline_id=PIPELINE_ID,
                es_adapter=env.es_adapter,
                es_read=env.es_read,
                db=env.db,
                cas=env.cas,
                outbox=env.outbox,
                schemas=env.schemas,
                config=env.config,
                current_oracle_sha256=env.bundle.oracle_sha256,
                current_env_sha256=env.env_sha256,
                current_bundle_sha256=env.bundle_sha256,
            )
        except WorkbenchError as exc:
            activate_blocked_code = exc.reason_code.value

        # Restore MUST succeed even while refuse_run is True
        restore_out = c9_release.restore_stream(
            stream=STREAM_NAME,
            pipeline_id=PIPELINE_ID,
            reason_code=ReasonCode.UNAPPROVED_WRITE,
            operator="chaos-operator",
            es_adapter=env.es_adapter,
            es_read=env.es_read,
            db=env.db,
            cas=env.cas,
            outbox=env.outbox,
            schemas=env.schemas,
            config=env.config,
        )
        post_restore_sha = _canonical_live_sha(env.es_read, PIPELINE_ID)

        # Clean reconcile + ack lifts refuse_run
        clean_rec = reconcile.check_stream(
            stream=STREAM_NAME,
            pipeline_id=PIPELINE_ID,
            es_read=env.es_read,
            db=env.db,
            outbox=env.outbox,
            config=env.config,
            raise_alarm_on_mismatch=False,
        )
        c9_release.ack_alarms(
            stream=STREAM_NAME,
            pipeline_id=PIPELINE_ID,
            reason="Verified out-of-band drift restored to approved P0 baseline",
            operator="chaos-operator",
            es_read=env.es_read,
            db=env.db,
            cas=env.cas,
            outbox=env.outbox,
            config=env.config,
        )
        alarm_after_ack = env.outbox.get_system_alarm_state([STREAM_NAME])

        checks = {
            "reconcile_ok_on_oob": rec_res.ok,
            "reconcile_reason_code": rec_res.reason_code.value if rec_res.reason_code else None,
            "refuse_run_after_oob": alarm_after_oob.refuse_run,
            "activate_blocked_reason": activate_blocked_code,
            "restore_ok": restore_out.ok,
            "post_restore_matches_p0": post_restore_sha == p0_sha,
            "post_restore_reconcile_ok": clean_rec.ok,
            "refuse_run_after_ack": alarm_after_ack.refuse_run,
        }
        passed = (
            rec_res.ok is False
            and rec_res.reason_code == ReasonCode.UNAPPROVED_WRITE
            and alarm_after_oob.refuse_run is True
            and activate_blocked_code == ReasonCode.REFUSE_RUN.value
            and restore_out.ok is True
            and post_restore_sha == p0_sha
            and clean_rec.ok is True
            and alarm_after_ack.refuse_run is False
        )
        return ChaosScenarioResult(
            scenario_id=4,
            name="oob_write_reconcile_restore_ack",
            passed=passed,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions=checks,
        )
    except Exception as exc:
        return ChaosScenarioResult(
            scenario_id=4,
            name="oob_write_reconcile_restore_ack",
            passed=False,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions={},
            error=repr(exc),
        )
    finally:
        env.cleanup()


def _drill_5_readback_mismatch_reinstall(project_root: Path) -> ChaosScenarioResult:
    """Chaos #5 (T12b): Tampered PUT read-back -> resolve ok=0 FIRST -> auto-reinstall ok=1 -> activation_failed (reason_code=None)."""
    t0 = time.monotonic()
    env = _ChaosEnv(project_root)
    try:
        _, p0_sha = env.approve_p0_baseline()
        env.db.enqueue_job(
            job_id="chaos-job-5-readback",
            stream=STREAM_NAME,
            case_id=env.bundle.case_id,
            method="c4",
            mode="workflow",
        )
        env.worker.run_job_by_id("chaos-job-5-readback")
        rec_row = env.db.get_latest_receipt_for_job("chaos-job-5-readback")
        assert rec_row is not None
        c8_report.approve_receipt(
            job_id="chaos-job-5-readback",
            receipt_sha256=str(rec_row["receipt_sha256"]),
            approver="chaos-operator",
            db=env.db,
            cas=env.cas,
            outbox=env.outbox,
            schemas=env.schemas,
            config=env.config,
            current_oracle_sha256=env.bundle.oracle_sha256,
            current_env_sha256=env.env_sha256,
            current_bundle_sha256=env.bundle_sha256,
            live_base_sha256=p0_sha,
        )

        # One-shot tampered read-back on the activation PUT; reinstall PUT succeeds cleanly!
        env.es_adapter.set_readback_mismatch(True, count=1)

        caught_code: str | None = None
        try:
            c9_release.activate_job(
                job_id="chaos-job-5-readback",
                pipeline_id=PIPELINE_ID,
                es_adapter=env.es_adapter,
                es_read=env.es_read,
                db=env.db,
                cas=env.cas,
                outbox=env.outbox,
                schemas=env.schemas,
                config=env.config,
                current_oracle_sha256=env.bundle.oracle_sha256,
                current_env_sha256=env.env_sha256,
                current_bundle_sha256=env.bundle_sha256,
            )
        except WorkbenchError as exc:
            caught_code = exc.reason_code.value

        job_after = env.db.get_job("chaos-job-5-readback")
        assert job_after is not None
        with env.db.read_conn() as conn:
            act_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT seq, action, ok, reason_code, parser_sha256 FROM activations WHERE stream = ? ORDER BY seq ASC",
                    (STREAM_NAME,),
                ).fetchall()
            ]
        post_live_sha = _canonical_live_sha(env.es_read, PIPELINE_ID)

        failed_act = next((r for r in act_rows if r["action"] == "activate" and r["ok"] == 0), None)
        reinstall_act = next((r for r in act_rows if r["action"] == "reinstall" and r["ok"] == 1), None)

        checks = {
            "caught_reason_code": caught_code,
            "job_state": job_after.state,
            "job_reason_code": job_after.reason_code,
            "failed_activate_row": failed_act,
            "reinstall_row": reinstall_act,
            "live_matches_prior_p0": post_live_sha == p0_sha,
        }
        passed = (
            caught_code == ReasonCode.READBACK_MISMATCH.value
            and job_after.state == "activation_failed"
            and job_after.reason_code is None
            and failed_act is not None
            and failed_act["reason_code"] == ReasonCode.READBACK_MISMATCH.value
            and reinstall_act is not None
            and reinstall_act["seq"] > failed_act["seq"]
            and reinstall_act["parser_sha256"] == p0_sha
            and post_live_sha == p0_sha
        )
        return ChaosScenarioResult(
            scenario_id=5,
            name="readback_mismatch_t12b_reinstall",
            passed=passed,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions=checks,
        )
    except Exception as exc:
        return ChaosScenarioResult(
            scenario_id=5,
            name="readback_mismatch_t12b_reinstall",
            passed=False,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions={},
            error=repr(exc),
        )
    finally:
        env.cleanup()


def _drill_6_monotonic_outcome_alarm_rollback(project_root: Path) -> ChaosScenarioResult:
    """Chaos #6: Chained outcome_alarm monotonic rollback P2 -> P1 -> P0 -> [] with 0 deleted rows."""
    t0 = time.monotonic()
    env = _ChaosEnv(project_root)
    try:
        # 1. Seed baseline P0 (seq=1)
        _, p0_sha = env.approve_p0_baseline()

        # 2. Activate P1 (via real C4 repair job on case_01)
        env.db.enqueue_job(
            job_id="chaos-job-6-p1",
            stream=STREAM_NAME,
            case_id=env.bundle.case_id,
            method="c4",
            mode="workflow",
        )
        env.worker.run_job_by_id("chaos-job-6-p1")
        rec1 = env.db.get_latest_receipt_for_job("chaos-job-6-p1")
        assert rec1 is not None
        c8_report.approve_receipt(
            job_id="chaos-job-6-p1",
            receipt_sha256=str(rec1["receipt_sha256"]),
            approver="chaos-operator",
            db=env.db,
            cas=env.cas,
            outbox=env.outbox,
            schemas=env.schemas,
            config=env.config,
            current_oracle_sha256=env.bundle.oracle_sha256,
            current_env_sha256=env.env_sha256,
            current_bundle_sha256=env.bundle_sha256,
            live_base_sha256=p0_sha,
        )
        act_p1 = c9_release.activate_job(
            job_id="chaos-job-6-p1",
            pipeline_id=PIPELINE_ID,
            es_adapter=env.es_adapter,
            es_read=env.es_read,
            db=env.db,
            cas=env.cas,
            outbox=env.outbox,
            schemas=env.schemas,
            config=env.config,
            current_oracle_sha256=env.bundle.oracle_sha256,
            current_env_sha256=env.env_sha256,
            current_bundle_sha256=env.bundle_sha256,
        )
        p1_sha = act_p1.parser_sha256

        # 3. Activate P2 (a second distinct approved parser revision using a manual patch on top of P1)
        p1_pipeline = strip_es_pipeline_timestamps(env.es_read.get_pipeline("sandbox-es", PIPELINE_ID))
        p2_bundle = CaseBundle(
            schema="CaseBundle v1",
            case_id="case-0000000000000002",
            stream=STREAM_NAME,
            base_pipeline=PIPELINE_ID,
            base_sha256=p1_sha,
            incident_sha256=env.bundle.incident_sha256,
            created_at=utc_now_iso(),
            index_name=env.bundle.index_name,
            index_mapping=env.bundle.index_mapping,
            sigma_rules_path=env.bundle.sigma_rules_path,
            oracle_sha256=env.bundle.oracle_sha256,
            oracle=env.bundle.oracle,
            shown_failing=env.bundle.shown_failing,
            shown_passing=env.bundle.shown_passing,
            heldout_lines=env.bundle.heldout_lines,
            old_events=env.bundle.old_events,
            seeded_variants_used=False,
        )
        save_case_bundle(p2_bundle, env.config.cases_dir)
        p2_bundle_sha = env.bundle_sha256

        manual_patch_bytes = json.dumps(
            {
                "schema_version": "1.0.0",
                "kind": "patch",
                "ops": [
                    {
                        "op": "replace",
                        "pipeline": PIPELINE_ID,
                        "pointer": "/processors/5",
                        "processor": {
                            "set": {
                                "field": "event.module",
                                "value": "cisco_asa",
                                "override": True,
                            }
                        },
                    }
                ],
                "explanation": "Explicit override=true on event.module setter (P2).",
            },
            separators=(",", ":"),
        ).encode("utf-8")

        env.db.enqueue_job(
            job_id="chaos-job-6-p2",
            stream=STREAM_NAME,
            case_id=p2_bundle.case_id,
            method="manual",
            mode="workflow",
        )
        p2_job = env.worker.run_job_by_id("chaos-job-6-p2", manual_patch_bytes=manual_patch_bytes)
        assert p2_job.state == "awaiting_review", f"Unexpected P2 state: {p2_job}"
        rec2 = env.db.get_latest_receipt_for_job("chaos-job-6-p2")
        assert rec2 is not None
        c8_report.approve_receipt(
            job_id="chaos-job-6-p2",
            receipt_sha256=str(rec2["receipt_sha256"]),
            approver="chaos-operator",
            db=env.db,
            cas=env.cas,
            outbox=env.outbox,
            schemas=env.schemas,
            config=env.config,
            current_oracle_sha256=p2_bundle.oracle_sha256,
            current_env_sha256=env.env_sha256,
            current_bundle_sha256=p2_bundle_sha,
            live_base_sha256=p1_sha,
        )
        act_p2 = c9_release.activate_job(
            job_id="chaos-job-6-p2",
            pipeline_id=PIPELINE_ID,
            es_adapter=env.es_adapter,
            es_read=env.es_read,
            db=env.db,
            cas=env.cas,
            outbox=env.outbox,
            schemas=env.schemas,
            config=env.config,
            current_oracle_sha256=p2_bundle.oracle_sha256,
            current_env_sha256=env.env_sha256,
            current_bundle_sha256=p2_bundle_sha,
        )
        p2_sha = act_p2.parser_sha256
        _ = p1_pipeline

        with env.db.read_conn() as conn:
            pre_act_count = int(conn.execute("SELECT COUNT(*) FROM activations").fetchone()[0])
            pre_outbox_count = int(conn.execute("SELECT COUNT(*) FROM record_outbox").fetchone()[0])

        # 4. Fire 1st outcome_alarm -> MUST restore P1 (revoking P2)
        rst1 = c9_release.restore_stream(
            stream=STREAM_NAME,
            pipeline_id=PIPELINE_ID,
            reason_code=ReasonCode.OUTCOME_ALARM,
            operator="chaos-operator",
            es_adapter=env.es_adapter,
            es_read=env.es_read,
            db=env.db,
            cas=env.cas,
            outbox=env.outbox,
            schemas=env.schemas,
            config=env.config,
        )
        live_after_rst1 = _canonical_live_sha(env.es_read, PIPELINE_ID)

        # 5. Fire 2nd outcome_alarm -> MUST restore P0 (revoking P1, ZERO ping-pong to P2!)
        rst2 = c9_release.restore_stream(
            stream=STREAM_NAME,
            pipeline_id=PIPELINE_ID,
            reason_code=ReasonCode.OUTCOME_ALARM,
            operator="chaos-operator",
            es_adapter=env.es_adapter,
            es_read=env.es_read,
            db=env.db,
            cas=env.cas,
            outbox=env.outbox,
            schemas=env.schemas,
            config=env.config,
        )
        live_after_rst2 = _canonical_live_sha(env.es_read, PIPELINE_ID)

        # 6. Fire 3rd outcome_alarm -> MUST exhaust clean targets ([]) and refuse safely!
        third_restore_code: str | None = None
        try:
            c9_release.restore_stream(
                stream=STREAM_NAME,
                pipeline_id=PIPELINE_ID,
                reason_code=ReasonCode.OUTCOME_ALARM,
                operator="chaos-operator",
                es_adapter=env.es_adapter,
                es_read=env.es_read,
                db=env.db,
                cas=env.cas,
                outbox=env.outbox,
                schemas=env.schemas,
                config=env.config,
            )
        except WorkbenchError as exc:
            third_restore_code = exc.reason_code.value

        with env.db.read_conn() as conn:
            post_act_count = int(conn.execute("SELECT COUNT(*) FROM activations").fetchone()[0])
            post_outbox_count = int(conn.execute("SELECT COUNT(*) FROM record_outbox").fetchone()[0])
            rev_count = int(conn.execute("SELECT COUNT(*) FROM revocations").fetchone()[0])

        checks = {
            "distinct_revisions": len({p0_sha, p1_sha, p2_sha}) == 3,
            "first_restore_target_is_p1": rst1.parser_sha256 == p1_sha and live_after_rst1 == p1_sha,
            "second_restore_target_is_p0": rst2.parser_sha256 == p0_sha and live_after_rst2 == p0_sha,
            "third_restore_exhausted_refuse_run": third_restore_code == ReasonCode.REFUSE_RUN.value,
            "revocations_count": rev_count,
            "zero_rows_deleted": post_act_count >= pre_act_count + 2 and post_outbox_count > pre_outbox_count,
        }
        passed = bool(
            checks["distinct_revisions"]
            and checks["first_restore_target_is_p1"]
            and checks["second_restore_target_is_p0"]
            and checks["third_restore_exhausted_refuse_run"]
            and rev_count >= 2
            and checks["zero_rows_deleted"]
        )
        return ChaosScenarioResult(
            scenario_id=6,
            name="double_outcome_alarm_monotonic_rollback",
            passed=passed,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions=checks,
        )
    except Exception as exc:
        return ChaosScenarioResult(
            scenario_id=6,
            name="double_outcome_alarm_monotonic_rollback",
            passed=False,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions={},
            error=repr(exc),
        )
    finally:
        env.cleanup()


_C7_HARD_KILL_CHILD_SCRIPT: str = (
    "import sys, time\n"
    "from pathlib import Path\n"
    "from parser_repair.core.db import Database\n"
    "from parser_repair.core.platform_io import FileLock\n"
    "lock_path, db_path, schema_path, case_id = sys.argv[1:5]\n"
    "lock = FileLock(Path(lock_path), blocking=False)\n"
    "lock.acquire()\n"
    "db = Database(Path(db_path), Path(schema_path))\n"
    "conn = db.connect()\n"
    "conn.execute('BEGIN IMMEDIATE')\n"
    "db.enqueue_job(\n"
    "    job_id='chaos-job-7-uncommitted',\n"
    "    stream='cisco-asa',\n"
    "    case_id=case_id,\n"
    "    method='b1_v1',\n"
    "    mode='workflow',\n"
    "    conn=conn,\n"
    ")\n"
    "print('READY_LOCKED_AND_WRITING', flush=True)\n"
    "time.sleep(60)\n"
)

_C8_HARD_KILL_CHILD_SCRIPT: str = (
    "import sys, time\n"
    "from pathlib import Path\n"
    "staging = Path(sys.argv[1])\n"
    "staging.parent.mkdir(parents=True, exist_ok=True)\n"
    "fh = staging.open('wb')\n"
    "fh.write(b'{\"schema\":\"ChaosC8Probe\",\"truncated\":')\n"
    "fh.flush()\n"
    "print('READY_CAS_STAGING_OPEN', flush=True)\n"
    "time.sleep(60)\n"
)


def _child_subprocess_env(project_root: Path) -> dict[str, str]:
    """Build subprocess environment with repo `src/` prepended to `PYTHONPATH`."""
    env = os.environ.copy()
    src_dir = str((project_root / "src").resolve())
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else src_dir
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _hard_kill_proc(proc: subprocess.Popen[str]) -> None:
    """Hard-kill child process tree (handles Windows venvlauncher.exe stub -> grandchild)."""
    if sys.platform == "win32":
        taskkill = shutil.which("taskkill")
        if taskkill is not None:
            try:
                subprocess.run(
                    [taskkill, "/F", "/T", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    shell=False,
                    check=False,
                    timeout=10,
                )
            except OSError:
                proc.kill()
            else:
                if proc.poll() is None:
                    proc.kill()
            return
    proc.kill()


def _read_ready_line(proc: subprocess.Popen[str], timeout_s: float = 15.0) -> str:
    """Read one readiness line from child stdout with cross-platform timeout."""
    assert proc.stdout is not None
    lines: list[str] = []

    def _reader() -> None:
        assert proc.stdout is not None
        lines.append(proc.stdout.readline())

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()
    reader_thread.join(timeout=timeout_s)
    if reader_thread.is_alive():
        _hard_kill_proc(proc)
        proc.wait(timeout=5)
        raise TimeoutError(f"Child process did not emit readiness signal within {timeout_s:.1f}s")
    line = lines[0].strip() if lines else ""
    if not line:
        stderr_out = proc.stderr.read() if proc.stderr is not None else ""
        raise RuntimeError(
            f"Child process exited before readiness signal (rc={proc.poll()}): {stderr_out.strip()}"
        )
    return line


def _drill_7_os_hard_kill_sqlite_write_and_lock_recovery(project_root: Path) -> ChaosScenarioResult:
    """Chaos #7: Real OS proc.kill() mid-SQLite BEGIN IMMEDIATE write + worker.lock recovery."""
    t0 = time.monotonic()
    env = _ChaosEnv(project_root)
    proc: subprocess.Popen[str] | None = None
    try:
        env.approve_p0_baseline()
        proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                _C7_HARD_KILL_CHILD_SCRIPT,
                str(env.config.worker_lock_path),
                str(env.config.db_path),
                str(env.config.schema_sql_path),
                env.bundle.case_id,
            ],
            env=_child_subprocess_env(project_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        ready = _read_ready_line(proc, timeout_s=15.0)

        # Confirm OS kernel lock is genuinely held by the live child process.
        lock_blocked_code: str | None = None
        try:
            FileLock(env.config.worker_lock_path, blocking=False).acquire()
        except WorkbenchError as exc:
            lock_blocked_code = exc.reason_code.value

        # Immediately hard-kill child (Win32 TerminateProcess / POSIX SIGKILL).
        child_pid = proc.pid
        _hard_kill_proc(proc)
        kill_rc = proc.wait(timeout=10)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()

        # Verify OS released worker.lock automatically after hard-kill.
        lock_reacquired = False
        with FileLock(env.config.worker_lock_path, blocking=False):
            lock_reacquired = True

        # Verify SQLite PRAGMA integrity_check == ok and uncommitted write rolled back atomically.
        with env.db.read_conn() as conn:
            row = conn.execute("PRAGMA integrity_check").fetchone()
            integrity_status = str(row[0]).lower() if row is not None else ""
        uncommitted_rolled_back = env.db.get_job("chaos-job-7-uncommitted") is None

        # Verify a fresh RepairWorker acquires worker.lock and completes a real workflow job.
        env.db.enqueue_job(
            job_id="chaos-job-7-fresh-worker",
            stream=STREAM_NAME,
            case_id=env.bundle.case_id,
            method="b1_v1",
            mode="workflow",
        )
        fresh_job = env.worker.run_job_by_id("chaos-job-7-fresh-worker")

        checks = {
            "child_pid": child_pid,
            "child_ready_signal": ready,
            "lock_blocked_while_alive": lock_blocked_code == ReasonCode.SESSION_LOCKED.value,
            "child_kill_returncode": kill_rc,
            "child_killed_nonzero": kill_rc != 0,
            "lock_auto_released_after_kill": lock_reacquired,
            "sqlite_integrity_check": integrity_status,
            "uncommitted_write_rolled_back": uncommitted_rolled_back,
            "fresh_worker_job_state": fresh_job.state,
            "fresh_worker_job_reason_code": fresh_job.reason_code,
        }
        passed = (
            ready == "READY_LOCKED_AND_WRITING"
            and checks["lock_blocked_while_alive"] is True
            and checks["child_killed_nonzero"] is True
            and lock_reacquired is True
            and integrity_status == "ok"
            and uncommitted_rolled_back is True
            and fresh_job.state == "awaiting_review"
            and fresh_job.reason_code is None
        )
        return ChaosScenarioResult(
            scenario_id=7,
            name="os_hard_kill_sqlite_write_lock_recovery",
            passed=passed,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions=checks,
        )
    except Exception as exc:
        return ChaosScenarioResult(
            scenario_id=7,
            name="os_hard_kill_sqlite_write_lock_recovery",
            passed=False,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions={},
            error=repr(exc),
        )
    finally:
        if proc is not None and proc.poll() is None:
            _hard_kill_proc(proc)
            proc.wait(timeout=5)
        env.cleanup()


def _drill_8_os_hard_kill_cas_publish_orphan_cleanup(project_root: Path) -> ChaosScenarioResult:
    """Chaos #8: Real OS proc.kill() mid-CAS staging write -> orphan cleanup & atomic 0o444 publish."""
    t0 = time.monotonic()
    env = _ChaosEnv(project_root)
    proc: subprocess.Popen[str] | None = None
    try:
        canonical_payload = canonical_json_bytes(
            {
                "schema": "ChaosC8Probe",
                "case_id": env.bundle.case_id,
                "stream": STREAM_NAME,
                "drill": 8,
            }
        )
        expected_digest = sha256_prefixed(canonical_payload)
        dst_path = env.cas.object_path(expected_digest)
        staging_path = dst_path.parent / ".tmp_chaos_c8_partial.bin"

        proc = subprocess.Popen(
            [sys.executable, "-c", _C8_HARD_KILL_CHILD_SCRIPT, str(staging_path)],
            env=_child_subprocess_env(project_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        ready = _read_ready_line(proc, timeout_s=15.0)
        child_pid = proc.pid

        # Immediately hard-kill child while partial .tmp_* staging file is open and unflushed.
        _hard_kill_proc(proc)
        kill_rc = proc.wait(timeout=10)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()

        orphan_staging_present = staging_path.is_file()
        canonical_absent_before_publish = not env.cas.exists(expected_digest)

        # CASStore must NOT expose partial content (fail closed with REFUSE_RUN).
        get_missing_code: str | None = None
        try:
            env.cas.get_bytes(expected_digest)
        except WorkbenchError as exc:
            get_missing_code = exc.reason_code.value

        # CASStore.verify_all() handles orphan .tmp_* staging temps cleanly without false errors.
        verify_with_orphan = env.cas.verify_all()

        # Orphan staging temp is unlinked cleanly once OS releases dead child's file handle.
        orphan_files = sorted(env.cas.cas_dir.rglob(".tmp_*"))
        for orphan in orphan_files:
            make_writable_for_cleanup(orphan)
            orphan.unlink()
        remaining_orphans = list(env.cas.cas_dir.rglob(".tmp_*"))

        # Atomic publish of canonical object to 0o444 with exact SHA-256 verification.
        published_digest = env.cas.put_bytes(canonical_payload)
        readback_bytes = env.cas.get_bytes(published_digest)
        dst_mode = dst_path.stat().st_mode
        dst_is_readonly = (dst_mode & stat.S_IWUSR) == 0
        verify_after_publish = env.cas.verify_all(required_digests={expected_digest})

        checks = {
            "child_pid": child_pid,
            "child_ready_signal": ready,
            "child_kill_returncode": kill_rc,
            "child_killed_nonzero": kill_rc != 0,
            "orphan_staging_present_after_kill": orphan_staging_present,
            "canonical_absent_before_publish": canonical_absent_before_publish,
            "partial_get_blocked_reason": get_missing_code,
            "verify_all_ok_with_orphan_tmp": verify_with_orphan.ok,
            "orphan_temps_cleaned": len(orphan_files),
            "remaining_orphan_temps": len(remaining_orphans),
            "published_digest_matches": published_digest == expected_digest,
            "readback_sha256_exact": (
                readback_bytes == canonical_payload
                and sha256_prefixed(readback_bytes) == expected_digest
            ),
            "canonical_object_readonly_0444": dst_is_readonly,
            "verify_all_ok_after_publish": verify_after_publish.ok,
        }
        passed = (
            ready == "READY_CAS_STAGING_OPEN"
            and checks["child_killed_nonzero"] is True
            and orphan_staging_present is True
            and canonical_absent_before_publish is True
            and get_missing_code == ReasonCode.REFUSE_RUN.value
            and verify_with_orphan.ok is True
            and len(orphan_files) >= 1
            and len(remaining_orphans) == 0
            and checks["published_digest_matches"] is True
            and checks["readback_sha256_exact"] is True
            and dst_is_readonly is True
            and verify_after_publish.ok is True
        )
        return ChaosScenarioResult(
            scenario_id=8,
            name="os_hard_kill_cas_publish_orphan_cleanup",
            passed=passed,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions=checks,
        )
    except Exception as exc:
        return ChaosScenarioResult(
            scenario_id=8,
            name="os_hard_kill_cas_publish_orphan_cleanup",
            passed=False,
            elapsed_s=round(time.monotonic() - t0, 3),
            assertions={},
            error=repr(exc),
        )
    finally:
        if proc is not None and proc.poll() is None:
            _hard_kill_proc(proc)
            proc.wait(timeout=5)
        env.cleanup()


def run_all_chaos_drills(
    project_root: Path = PROJECT_ROOT,
    *,
    live_narration: bool = False,
) -> dict[str, Any]:
    """Execute all 8 Lecture 9 Chaos drills (incl. 2 real OS hard-kills) and return report."""
    drills = (
        ("Chaos #1: Stop eval-es -> HTTP 503 + dependency_error", _drill_1_eval_es_down),
        ("Chaos #2: Stop LLM -> HTTP 503 + B1 v1 deterministic fallback", _drill_2_llm_down_b1_fallback),
        ("Chaos #3: CAS 1-byte tamper -> startup_check & export refuse_run", _drill_3_cas_tamper_refuse_run),
        ("Chaos #4: OOB sandbox-es write -> unapproved_write -> restore -> ack", _drill_4_oob_write_reconcile_restore_ack),
        ("Chaos #5: T12b readback_mismatch -> resolve ok=0 + reinstall ok=1", _drill_5_readback_mismatch_reinstall),
        ("Chaos #6: Double outcome_alarm -> monotonic P2 -> P1 -> P0 -> []", _drill_6_monotonic_outcome_alarm_rollback),
        (
            "Chaos #7: Real OS hard-kill mid-SQLite write & worker.lock recovery",
            _drill_7_os_hard_kill_sqlite_write_and_lock_recovery,
        ),
        (
            "Chaos #8: Real OS hard-kill mid-CAS publish & orphan temp cleanup",
            _drill_8_os_hard_kill_cas_publish_orphan_cleanup,
        ),
    )

    t_all = time.monotonic()
    results: list[ChaosScenarioResult] = []
    for title, fn in drills:
        if live_narration:
            print(f"\n>>> Running {title} ...")
        res = fn(project_root)
        results.append(res)
        if live_narration:
            tag = "PASS" if res.passed else "FAIL"
            print(f"    [{tag}] {res.name} ({res.elapsed_s:.2f}s) -> {res.assertions}")
            if res.error:
                print(f"    ! error: {res.error}")

    passed_count = sum(1 for r in results if r.passed)
    total_count = len(results)
    return {
        "ok": passed_count == total_count,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "adapter_mode": "mock",
        "banner": "[TIER 1 SANDBOX CHAOS SUITE — MOCKED ADAPTERS + REAL OS HARD-KILL DRILLS]",
        "passed": passed_count,
        "total": total_count,
        "elapsed_s": round(time.monotonic() - t_all, 3),
        "scenarios": [asdict(r) for r in results],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Lecture 9 8-scenario Chaos fault-injection suite (incl. 2 real OS hard-kills)."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("artifacts/chaos_report.json"),
        help="Path to write chaos_report.json.",
    )
    parser.add_argument(
        "--live-narration",
        action="store_true",
        help="Print step-by-step live demo narration to stdout.",
    )
    args = parser.parse_args(argv)

    report = run_all_chaos_drills(PROJECT_ROOT, live_narration=args.live_narration)
    out_path = args.output if args.output.is_absolute() else (PROJECT_ROOT / args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    status = "PASS" if report["ok"] else "FAIL"
    print(
        f"[chaos_break_test] {status}: {report['passed']}/{report['total']} drills passed "
        f"in {report['elapsed_s']:.2f}s -> {out_path.as_posix()}"
    )
    for sc in report["scenarios"]:
        mark = "OK" if sc["passed"] else "FAIL"
        print(f"  [{sc['scenario_id']}] {sc['name']}: {mark} ({sc['elapsed_s']:.2f}s)")
        if sc["error"]:
            print(f"      error: {sc['error']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
