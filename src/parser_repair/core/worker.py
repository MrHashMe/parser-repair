"""Single-worker repair job execution engine with memory & time watchdogs (Layer 4).

Coordinates C2 -> C3 -> RepairCase -> C4/B1/Manual -> C5 -> C6 -> C8 under
`var/locks/worker.lock` without ever importing `fastapi`, `pydantic`, or `ROLE_C9`.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.adapters.base import AdapterMeta, ESAdapter, LLMAdapter, LLMCompletionResult
from parser_repair.config import WorkbenchConfig
from parser_repair.core import (
    b1_baseline,
    c2_store,
    c3_localizer,
    c4_adapter,
    c5_linter,
    c6_c7_gates,
    c8_report,
    repair_case,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database, JobRow
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter, empty_timings_ms
from parser_repair.core.platform_io import FileLock, MemorySample, sample_host_memory
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import SchemaRegistry, sha256_prefixed
from parser_repair.errors import FAILED_JOB_REASON_CODES, ReasonCode, WorkbenchError

_WATCHDOG_INTERVAL_S: float = 5.0


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _sample_process_memory() -> MemorySample:
    """Sample current worker process RSS for Tier-1 mock mode without failing on unrelated host RAM."""
    host = sample_host_memory()
    rss = 0
    try:
        if sys.platform == "win32":
            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(_ProcessMemoryCounters)
            hproc = ctypes.windll.kernel32.GetCurrentProcess()
            if ctypes.windll.psapi.GetProcessMemoryInfo(
                hproc,
                ctypes.byref(counters),
                counters.cb,
            ):
                rss = int(counters.WorkingSetSize)
        elif os.name == "posix":
            import resource

            raw_rss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            rss = raw_rss if sys.platform == "darwin" else raw_rss * 1024
    except Exception:  # noqa: BLE001
        rss = 0
    return MemorySample(
        used_bytes=rss,
        total_bytes=host.total_bytes,
        swap_used_bytes=0,
    )


class OfflineTokenizerAdapter:
    """Offline tokenizer stand-in so `b1_v1` runs with zero dependency on llama-server."""

    def __init__(self) -> None:
        self.meta: AdapterMeta = AdapterMeta(mode="mock", is_mock=True, label="offline-b1-tokenizer")

    def health(self) -> bool:
        return True

    def verify_pid_liveness(self) -> bool:
        return True

    def tokenize(self, text: str) -> int:
        return max(1, len(text) // 4)

    def chat_completions(
        self,
        request_payload: dict[str, Any],
        *,
        timeout_s: float,
        max_read_bytes: int = 65536,
    ) -> LLMCompletionResult:
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            "Offline B1 tokenizer does not support chat_completions",
            http_status=500,
        )


_OfflineTokenizerAdapter = OfflineTokenizerAdapter


def _build_consistent_timings_ms(
    job_t0: float,
    *,
    c2_ms: float | None = None,
    c3_ms: float | None = None,
    c4_prefill_ms: float | None = None,
    c4_decode_ms: float | None = None,
    c5_ms: float | None = None,
    c6_sim_ms: float | None = None,
    c6_g5_ms: float | None = None,
    c6_rsigma_ms: float | None = None,
    c9_ms: float | None = None,
) -> dict[str, float | None]:
    """Build `timings_ms` dict guaranteeing `total_ms >= sum(non-null phase_ms)`."""
    r_c2 = round(c2_ms, 3) if c2_ms is not None else None
    r_c3 = round(c3_ms, 3) if c3_ms is not None else None
    r_prefill = round(c4_prefill_ms, 3) if c4_prefill_ms is not None else None
    r_decode = round(c4_decode_ms, 3) if c4_decode_ms is not None else None
    r_c5 = round(c5_ms, 3) if c5_ms is not None else None
    r_sim = round(c6_sim_ms, 3) if c6_sim_ms is not None else None
    r_g5 = round(c6_g5_ms, 3) if c6_g5_ms is not None else None
    r_rsigma = round(c6_rsigma_ms, 3) if c6_rsigma_ms is not None else None
    r_c9 = round(c9_ms, 3) if c9_ms is not None else None
    phase_sum = sum(
        v
        for v in (r_c2, r_c3, r_prefill, r_decode, r_c5, r_sim, r_g5, r_rsigma, r_c9)
        if v is not None
    )
    wall_ms = (time.perf_counter() - job_t0) * 1000.0
    total_ms = round(max(wall_ms, phase_sum), 3)
    return empty_timings_ms(
        total_ms=total_ms,
        c2_ms=r_c2,
        c3_ms=r_c3,
        c4_prefill_ms=r_prefill,
        c4_decode_ms=r_decode,
        c5_ms=r_c5,
        c6_sim_ms=r_sim,
        c6_g5_ms=r_g5,
        c6_rsigma_ms=r_rsigma,
        c9_ms=r_c9,
    )


def _add_opt_ms(acc: float | None, delta: float | None) -> float | None:
    if delta is None:
        return acc
    return round((acc or 0.0) + float(delta), 3)


def _load_model_profile(config: WorkbenchConfig) -> dict[str, Any]:
    if config.model_lock_path.is_file():
        data = json.loads(config.model_lock_path.read_text(encoding="utf-8"))
        profiles = data.get("profiles", {}) if isinstance(data, dict) else {}
        profile = profiles.get(config.llm_model_profile) or profiles.get(
            data.get("default_profile", "")
        )
        if isinstance(profile, dict):
            return dict(profile)
    return {
        "model_id": "Qwen3.8-27B-Q4_K_M",
        "model_sha256": ZERO_SHA256_PREFIXED,
        "max_input_tokens": 14336,
        "max_tokens": 2048,
        "temperature": 0,
        "seed": config.global_seed,
        "chat_template_kwargs": {"enable_thinking": False},
        "reasoning_effort": None,
    }


def _load_system_prompt(config: WorkbenchConfig) -> tuple[str, str]:
    if config.prompt_path.is_file():
        raw = config.prompt_path.read_bytes()
        return (raw.decode("utf-8"), sha256_prefixed(raw))
    fallback = "You are a constrained Elasticsearch ingest pipeline repair proposer."
    return (fallback, sha256_prefixed(fallback.encode("utf-8")))


def _manual_patch_path(config: WorkbenchConfig, job_id: str) -> Path:
    return config.cases_dir / f"{job_id}.manual.json"


class RepairWorker:
    """Single-worker execution engine enforcing worker.lock, memory ceiling, and 900s cap."""

    def __init__(
        self,
        *,
        config: WorkbenchConfig,
        db: Database,
        cas: CASStore,
        outbox: OutboxWriter,
        schemas: SchemaRegistry,
        es_adapter: ESAdapter,
        es_read: ESReadClient,
        llm: LLMAdapter,
        rsigma: RSigmaRunner,
        memory_sampler: Callable[[], MemorySample] | None = None,
        watchdog_interval_s: float = _WATCHDOG_INTERVAL_S,
    ) -> None:
        self.config: WorkbenchConfig = config
        self.db: Database = db
        self.cas: CASStore = cas
        self.outbox: OutboxWriter = outbox
        self.schemas: SchemaRegistry = schemas
        self.es_adapter: ESAdapter = es_adapter
        self.es_read: ESReadClient = es_read
        self.llm: LLMAdapter = llm
        self.rsigma: RSigmaRunner = rsigma
        self._memory_sampler: Callable[[], MemorySample] = (
            memory_sampler
            if memory_sampler is not None
            else (sample_host_memory if config.adapter_mode == "live" else _sample_process_memory)
        )
        self._watchdog_interval_s: float = max(0.05, float(watchdog_interval_s))

    def _require_not_refuse_run(self) -> None:
        alarm_state = self.outbox.get_system_alarm_state()
        if alarm_state.refuse_run:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                "Worker execution refused while system alarm / refuse_run is active",
                http_status=503,
            )

    def run_once(self) -> JobRow | None:
        """Claim and execute the oldest queued job under `worker.lock`, or return None."""
        with FileLock(self.config.worker_lock_path, blocking=False):
            self._require_not_refuse_run()
            job = self.db.claim_next_job()
            if job is None:
                return None
            manual_bytes: bytes | None = None
            if job.method == "manual":
                mp = _manual_patch_path(self.config, job.job_id)
                if mp.is_file():
                    manual_bytes = mp.read_bytes()
            return self._execute_claimed_job(
                job,
                manual_patch_bytes=manual_bytes,
                start_attempt_no=1,
            )

    def run_job_by_id(
        self,
        job_id: str,
        *,
        manual_patch_bytes: bytes | None = None,
    ) -> JobRow:
        """Execute a specific `queued` job synchronously under `worker.lock`."""
        with FileLock(self.config.worker_lock_path, blocking=False):
            self._require_not_refuse_run()
            with self.db.write_tx() as conn:
                job = self.db.get_job(job_id, conn=conn)
                if job is None:
                    raise WorkbenchError(
                        ReasonCode.ILLEGAL_TRANSITION,
                        f"Job not found: {job_id}",
                        http_status=404,
                    )
                self.db.transition_job(job_id, "queued", "running", None, conn=conn)
                running_job = self.db.get_job(job_id, conn=conn)
            if running_job is None:
                raise WorkbenchError(
                    ReasonCode.ILLEGAL_TRANSITION,
                    f"Job disappeared after claim: {job_id}",
                    http_status=404,
                )
            resolved_manual = manual_patch_bytes
            if resolved_manual is None and running_job.method == "manual":
                mp = _manual_patch_path(self.config, job_id)
                if mp.is_file():
                    resolved_manual = mp.read_bytes()
            return self._execute_claimed_job(
                running_job,
                manual_patch_bytes=resolved_manual,
                start_attempt_no=1,
            )

    def re_attempt(self, job_id: str) -> JobRow:
        """Void latest receipt on an `awaiting_review` job and execute attempt `k + 1` (< 3)."""
        with FileLock(self.config.worker_lock_path, blocking=False):
            self._require_not_refuse_run()
            env_sha = c6_c7_gates.resolve_environment_sha256(self.config)
            bun_sha = c6_c7_gates.compute_bundle_sha256(self.config, self.schemas)
            commit_sha = self.config.resolve_commit_sha()

            with self.db.write_tx() as conn:
                job = self.db.get_job(job_id, conn=conn)
                if job is None:
                    raise WorkbenchError(
                        ReasonCode.ILLEGAL_TRANSITION,
                        f"Job not found: {job_id}",
                        http_status=404,
                    )
                if job.state != "awaiting_review":
                    raise WorkbenchError(
                        ReasonCode.ILLEGAL_TRANSITION,
                        f"Job {job_id} must be in 'awaiting_review' for re-attempt, got {job.state!r}",
                        http_status=409,
                    )
                used = self.db.count_job_attempts(job_id, conn=conn)
                if used >= 3:
                    raise WorkbenchError(
                        ReasonCode.ILLEGAL_TRANSITION,
                        "Attempt cap reached (3/3)",
                        http_status=409,
                    )
                if (
                    job.method == "c4"
                    and job.mode == "workflow"
                    and self.db.count_case_c4_attempts(job.case_id, conn=conn) >= 3
                ):
                    raise WorkbenchError(
                        ReasonCode.ILLEGAL_TRANSITION,
                        "Workflow case C4 attempt cap reached (3/3)",
                        http_status=409,
                    )

                latest_receipt = self.db.get_latest_receipt_for_job(job_id, conn=conn)
                voided_digests: list[str] = []
                if latest_receipt is not None and latest_receipt["voided_at"] is None:
                    self.db.void_receipt(latest_receipt["receipt_sha256"], conn=conn)
                    voided_digests.append(str(latest_receipt["receipt_sha256"]))

                self.db.transition_job(job_id, "awaiting_review", "running", None, conn=conn)
                self.outbox.append_in_tx(
                    conn,
                    {
                        "job_id": job_id,
                        "producer": "Worker",
                        "step": "re_attempt",
                        "commit_sha": commit_sha,
                        "bundle_sha256": bun_sha,
                        "environment_sha256": env_sha,
                        "method": job.method,
                        "mode": job.mode,
                        "seed": self.config.global_seed,
                        "outcome": "ok",
                        "reason_code": None,
                        "cas_digests": voided_digests,
                        "timings_ms": empty_timings_ms(),
                        "metrics": {"previous_attempts": used},
                    },
                )
                running_job = self.db.get_job(job_id, conn=conn)
            self.outbox.flush_pending()
            if running_job is None:
                raise WorkbenchError(
                    ReasonCode.ILLEGAL_TRANSITION,
                    f"Job disappeared during re-attempt: {job_id}",
                    http_status=404,
                )
            return self._execute_claimed_job(
                running_job,
                manual_patch_bytes=None,
                start_attempt_no=used + 1,
            )

    def run_forever(
        self,
        *,
        poll_interval_s: float = 0.5,
        max_jobs: int | None = None,
    ) -> int:
        """Continuously poll for queued jobs until interrupted or `max_jobs` processed."""
        processed = 0
        try:
            while max_jobs is None or processed < max_jobs:
                res = self.run_once()
                if res is not None:
                    processed += 1
                    continue
                if max_jobs is not None:
                    break
                time.sleep(max(0.05, poll_interval_s))
        except KeyboardInterrupt:
            pass
        return processed

    def _finish_job(
        self,
        *,
        job: JobRow,
        to_state: str,
        reason_code: ReasonCode | None,
        step: str,
        outcome: str,
        env_sha: str,
        bun_sha: str,
        model_sha: str | None = None,
        cas_digests: list[str] | None = None,
        tokens: dict[str, int] | None = None,
        timings_ms: dict[str, float | None] | None = None,
        metrics: dict[str, Any] | None = None,
        receipt_to_record: tuple[str, str] | None = None,
    ) -> JobRow:
        commit_sha = self.config.resolve_commit_sha()
        job_rc = reason_code.value if (to_state in ("failed", "superseded") and reason_code) else None
        outbox_rc = reason_code.value if reason_code is not None else None
        with self.db.write_tx() as conn:
            if receipt_to_record is not None:
                rec_sha, prop_sha = receipt_to_record
                self.db.record_receipt(rec_sha, prop_sha, conn=conn)
            self.db.transition_job(job.job_id, "running", to_state, job_rc, conn=conn)
            self.outbox.append_in_tx(
                conn,
                {
                    "job_id": job.job_id,
                    "producer": "Worker",
                    "step": step,
                    "commit_sha": commit_sha,
                    "bundle_sha256": bun_sha,
                    "environment_sha256": env_sha,
                    "model_sha256": model_sha,
                    "method": job.method,
                    "mode": job.mode,
                    "seed": self.config.global_seed,
                    "outcome": outcome,
                    "raised_by": "Worker" if outbox_rc is not None else None,
                    "reason_code": outbox_rc,
                    "cas_digests": list(cas_digests or []),
                    "tokens": tokens,
                    "timings_ms": timings_ms if timings_ms is not None else empty_timings_ms(),
                    "metrics": dict(metrics or {}),
                },
            )
            final_job = self.db.get_job(job.job_id, conn=conn)
        self.outbox.flush_pending()
        if final_job is None:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"Job missing after state transition: {job.job_id}",
                http_status=503,
            )
        return final_job

    def _log_step(
        self,
        *,
        job: JobRow,
        step: str,
        outcome: str,
        env_sha: str,
        bun_sha: str,
        reason_code: ReasonCode | None = None,
        model_sha: str | None = None,
        cas_digests: list[str] | None = None,
        tokens: dict[str, int] | None = None,
        timings_ms: dict[str, float | None] | None = None,
        metrics: dict[str, Any] | None = None,
    ) -> None:
        with self.db.write_tx() as conn:
            self.outbox.append_in_tx(
                conn,
                {
                    "job_id": job.job_id,
                    "producer": "Worker",
                    "step": step,
                    "commit_sha": self.config.resolve_commit_sha(),
                    "bundle_sha256": bun_sha,
                    "environment_sha256": env_sha,
                    "model_sha256": model_sha,
                    "method": job.method,
                    "mode": job.mode,
                    "seed": self.config.global_seed,
                    "outcome": outcome,
                    "raised_by": "Worker" if reason_code is not None else None,
                    "reason_code": reason_code.value if reason_code is not None else None,
                    "cas_digests": list(cas_digests or []),
                    "tokens": tokens,
                    "timings_ms": timings_ms if timings_ms is not None else empty_timings_ms(),
                    "metrics": dict(metrics or {}),
                },
            )
        self.outbox.flush_pending()

    def _execute_claimed_job(
        self,
        job: JobRow,
        *,
        manual_patch_bytes: bytes | None,
        start_attempt_no: int,
    ) -> JobRow:
        job_t0 = time.perf_counter()
        deadline = job_t0 + float(self.config.job_budget_s)
        env_sha = ZERO_SHA256_PREFIXED
        bun_sha = ZERO_SHA256_PREFIXED
        adapter_is_mock = bool(self.es_read.meta.is_mock or self.llm.meta.is_mock)

        stop_watchdog = threading.Event()
        memory_exceeded = threading.Event()

        def _watchdog_loop() -> None:
            while not stop_watchdog.wait(self._watchdog_interval_s):
                sample = self._memory_sampler()
                if sample.used_bytes > self.config.memory_ceiling_bytes:
                    memory_exceeded.set()
                    return

        watchdog_thread = threading.Thread(
            target=_watchdog_loop,
            name=f"mem-watchdog-{job.job_id}",
            daemon=True,
        )
        watchdog_thread.start()

        def _check_limits() -> ReasonCode | None:
            if memory_exceeded.is_set():
                return ReasonCode.MEMORY_CEILING
            sample = self._memory_sampler()
            if sample.used_bytes > self.config.memory_ceiling_bytes:
                memory_exceeded.set()
                return ReasonCode.MEMORY_CEILING
            if time.perf_counter() > deadline:
                return ReasonCode.JOB_BUDGET
            return None

        try:
            env_sha = c6_c7_gates.resolve_environment_sha256(self.config)
            bun_sha = c6_c7_gates.compute_bundle_sha256(self.config, self.schemas)
            limit_rc = _check_limits()
            if limit_rc is not None:
                return self._finish_job(
                    job=job,
                    to_state="failed",
                    reason_code=limit_rc,
                    step="job_limit_exceeded",
                    outcome="failed",
                    env_sha=env_sha,
                    bun_sha=bun_sha,
                    timings_ms=_build_consistent_timings_ms(job_t0),
                    metrics={"adapter_is_mock": adapter_is_mock},
                )

            # 1. Load CaseBundle (C2) & base pipeline.
            t_c2 = time.perf_counter()
            try:
                bundle = c2_store.load_case_bundle(job.case_id, self.config.cases_dir)
            except WorkbenchError:
                return self._finish_job(
                    job=job,
                    to_state="failed",
                    reason_code=ReasonCode.DEPENDENCY_ERROR,
                    step="c2_load_failed",
                    outcome="failed",
                    env_sha=env_sha,
                    bun_sha=bun_sha,
                    timings_ms=_build_consistent_timings_ms(job_t0),
                    metrics={"adapter_is_mock": adapter_is_mock},
                )

            if self.cas.exists(bundle.base_sha256):
                base_pipeline_body = self.cas.get_json(bundle.base_sha256)
            elif bundle.base_pipeline_body is not None:
                base_pipeline_body = dict(bundle.base_pipeline_body)
                self.cas.put_json(base_pipeline_body)
            else:
                try:
                    base_pipeline_body = self.es_read.get_pipeline("eval-es", bundle.base_pipeline)
                except WorkbenchError:
                    return self._finish_job(
                        job=job,
                        to_state="failed",
                        reason_code=ReasonCode.DEPENDENCY_ERROR,
                        step="base_pipeline_load_failed",
                        outcome="failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        timings_ms=_build_consistent_timings_ms(job_t0),
                        metrics={"adapter_is_mock": adapter_is_mock},
                    )
            c2_ms = round((time.perf_counter() - t_c2) * 1000.0, 3)

            # 2. C3 Localization on eval-es.
            raw_crit = bundle.oracle.get("critical_fields") if isinstance(bundle.oracle, dict) else None
            crit_fields = [str(f) for f in raw_crit] if isinstance(raw_crit, list) else None
            try:
                c3_res = c3_localizer.localize_suspects(
                    pipeline=base_pipeline_body,
                    shown_failing=bundle.shown_failing,
                    es_read=self.es_read,
                    critical_fields=crit_fields,
                )
            except WorkbenchError as exc:
                fail_rc = (
                    exc.reason_code
                    if exc.reason_code in FAILED_JOB_REASON_CODES
                    else ReasonCode.DEPENDENCY_ERROR
                )
                return self._finish_job(
                    job=job,
                    to_state="failed",
                    reason_code=fail_rc,
                    step="c3_failed",
                    outcome="failed",
                    env_sha=env_sha,
                    bun_sha=bun_sha,
                    timings_ms=_build_consistent_timings_ms(job_t0, c2_ms=c2_ms),
                    metrics={"adapter_is_mock": adapter_is_mock},
                )
            c3_ms = round(float(c3_res.elapsed_ms), 3)

            limit_rc = _check_limits()
            if limit_rc is not None:
                return self._finish_job(
                    job=job,
                    to_state="failed",
                    reason_code=limit_rc,
                    step="job_limit_exceeded",
                    outcome="failed",
                    env_sha=env_sha,
                    bun_sha=bun_sha,
                    timings_ms=_build_consistent_timings_ms(job_t0, c2_ms=c2_ms, c3_ms=c3_ms),
                    metrics={"adapter_is_mock": adapter_is_mock},
                )

            system_prompt_text, default_prompt_sha = _load_system_prompt(self.config)
            model_profile = _load_model_profile(self.config)

            # -----------------------------------------------------------------
            # MANUAL METHOD FLOW
            # -----------------------------------------------------------------
            if job.method == "manual":
                if manual_patch_bytes is None:
                    return self._finish_job(
                        job=job,
                        to_state="failed",
                        reason_code=ReasonCode.DEPENDENCY_ERROR,
                        step="manual_patch_missing",
                        outcome="failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        timings_ms=_build_consistent_timings_ms(job_t0, c2_ms=c2_ms, c3_ms=c3_ms),
                        metrics={"adapter_is_mock": adapter_is_mock},
                    )

                attempt_no = start_attempt_no
                self.db.charge_attempt(job.job_id, attempt_no)

                t_c5 = time.perf_counter()
                lint_res = c5_linter.lint_raw_reply(
                    manual_patch_bytes,
                    job_id=job.job_id,
                    case_id=job.case_id,
                    attempt=attempt_no,
                    producer="CLI manual",
                    repairer="manual",
                    model_id=None,
                    request_digest=None,
                    base_pipelines={bundle.base_pipeline: base_pipeline_body},
                    schemas=self.schemas,
                    cas=self.cas,
                )
                c5_ms = round((time.perf_counter() - t_c5) * 1000.0, 3)

                if not lint_res.ok or lint_res.proposal is None or lint_res.proposal_sha256 is None:
                    rej_code = (
                        ReasonCode(lint_res.rejection["findings"][0]["code"])
                        if lint_res.rejection and lint_res.rejection.get("findings")
                        else ReasonCode.SCHEMA_VIOLATION
                    )
                    rej_digests = [lint_res.rejection_sha256] if lint_res.rejection_sha256 else []
                    return self._finish_job(
                        job=job,
                        to_state="gates_failed",
                        reason_code=rej_code,
                        step="c5_rejected",
                        outcome="gates_failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        cas_digests=rej_digests,
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c5_ms=c5_ms,
                        ),
                        metrics={"adapter_is_mock": adapter_is_mock, "overall_pass": False},
                    )

                self.db.record_proposal(lint_res.proposal_sha256, job.job_id, attempt_no)
                if lint_res.proposal.get("kind") == "abstain":
                    return self._finish_job(
                        job=job,
                        to_state="abstained",
                        reason_code=None,
                        step="abstained",
                        outcome="abstained",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        cas_digests=[lint_res.proposal_sha256],
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c5_ms=c5_ms,
                        ),
                        metrics={"adapter_is_mock": adapter_is_mock},
                    )

                if lint_res.candidate_pipelines is None or lint_res.candidate_sha256 is None:
                    raise WorkbenchError(
                        ReasonCode.SCHEMA_VIOLATION,
                        "C5 passed patch proposal without candidate pipeline",
                        http_status=500,
                    )
                cand_pipe = lint_res.candidate_pipelines[bundle.base_pipeline]
                return self._evaluate_and_finalize_single(
                    job=job,
                    attempt_no=attempt_no,
                    bundle=bundle,
                    base_pipeline_body=base_pipeline_body,
                    proposal=lint_res.proposal,
                    proposal_sha256=lint_res.proposal_sha256,
                    candidate_pipeline=cand_pipe,
                    candidate_sha256=lint_res.candidate_sha256,
                    env_sha=env_sha,
                    bun_sha=bun_sha,
                    model_sha=None,
                    prompt_sha=None,
                    job_t0=job_t0,
                    c2_ms=c2_ms,
                    c3_ms=c3_ms,
                    c5_ms=c5_ms,
                    adapter_is_mock=self.es_read.meta.is_mock,
                )

            # -----------------------------------------------------------------
            # B1 v1 DETERMINISTIC BASELINE FLOW (zero LLM dependency!)
            # -----------------------------------------------------------------
            if job.method == "b1_v1":
                offline_tok = OfflineTokenizerAdapter()
                built = repair_case.build_and_check_budget(
                    job_id=job.job_id,
                    bundle=cast(Any, bundle),
                    base_pipeline_body=base_pipeline_body,
                    suspects=c3_res.suspects,
                    hints=c3_res.hints,
                    system_prompt_text=system_prompt_text,
                    llm=offline_tok,
                    max_input_tokens=14336,
                    schemas=self.schemas,
                    cas=self.cas,
                    config=self.config,
                    attempt_no=start_attempt_no,
                    raise_on_exceeded=False,
                )
                attempt_no = start_attempt_no
                self.db.charge_attempt(job.job_id, attempt_no)

                remaining_s = max(0.0, deadline - time.perf_counter())
                try:
                    b1_res = b1_baseline.run_b1_search(
                        job_id=job.job_id,
                        attempt_no=attempt_no,
                        bundle=bundle,
                        repair_case=built.repair_case,
                        base_pipeline_body=base_pipeline_body,
                        es_read=self.es_read,
                        rsigma=self.rsigma,
                        schemas=self.schemas,
                        cas=self.cas,
                        config=self.config,
                        deadline_monotonic=time.monotonic() + remaining_s,
                    )
                except WorkbenchError as exc:
                    fail_rc = (
                        exc.reason_code
                        if exc.reason_code in FAILED_JOB_REASON_CODES
                        else ReasonCode.DEPENDENCY_ERROR
                    )
                    return self._finish_job(
                        job=job,
                        to_state="failed",
                        reason_code=fail_rc,
                        step="b1_failed",
                        outcome="failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        cas_digests=[built.repair_case_sha256],
                        timings_ms=_build_consistent_timings_ms(job_t0, c2_ms=c2_ms, c3_ms=c3_ms),
                        metrics={"adapter_is_mock": self.es_read.meta.is_mock},
                    )

                limit_rc = _check_limits()
                if limit_rc is not None:
                    return self._finish_job(
                        job=job,
                        to_state="failed",
                        reason_code=limit_rc,
                        step="job_limit_exceeded",
                        outcome="failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c5_ms=b1_res.elapsed_ms,
                        ),
                        metrics={"adapter_is_mock": self.es_read.meta.is_mock},
                    )

                lint_res = b1_res.lint_result
                if not lint_res.ok or lint_res.proposal is None or lint_res.proposal_sha256 is None:
                    return self._finish_job(
                        job=job,
                        to_state="gates_failed",
                        reason_code=None,
                        step="b1_no_valid_patch",
                        outcome="gates_failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        cas_digests=[built.repair_case_sha256],
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c5_ms=b1_res.elapsed_ms,
                        ),
                        metrics={
                            "adapter_is_mock": self.es_read.meta.is_mock,
                            "b1_evaluations": b1_res.evaluations_used,
                            "overall_pass": False,
                        },
                    )

                self.db.record_proposal(lint_res.proposal_sha256, job.job_id, attempt_no)
                if lint_res.proposal.get("kind") == "abstain":
                    return self._finish_job(
                        job=job,
                        to_state="abstained",
                        reason_code=None,
                        step="abstained",
                        outcome="abstained",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        cas_digests=[built.repair_case_sha256, lint_res.proposal_sha256],
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c5_ms=b1_res.elapsed_ms,
                        ),
                        metrics={
                            "adapter_is_mock": self.es_read.meta.is_mock,
                            "b1_evaluations": b1_res.evaluations_used,
                        },
                    )

                if lint_res.candidate_pipelines is None or lint_res.candidate_sha256 is None:
                    raise WorkbenchError(
                        ReasonCode.SCHEMA_VIOLATION,
                        "C5 passed patch proposal without candidate pipeline",
                        http_status=500,
                    )
                cand_pipe = lint_res.candidate_pipelines[bundle.base_pipeline]
                return self._evaluate_and_finalize_single(
                    job=job,
                    attempt_no=attempt_no,
                    bundle=bundle,
                    base_pipeline_body=base_pipeline_body,
                    proposal=lint_res.proposal,
                    proposal_sha256=lint_res.proposal_sha256,
                    candidate_pipeline=cand_pipe,
                    candidate_sha256=lint_res.candidate_sha256,
                    env_sha=env_sha,
                    bun_sha=bun_sha,
                    model_sha=None,
                    prompt_sha=None,
                    job_t0=job_t0,
                    c2_ms=c2_ms,
                    c3_ms=c3_ms,
                    c5_ms=round(b1_res.elapsed_ms, 3),
                    adapter_is_mock=self.es_read.meta.is_mock,
                    extra_cas_digests=[built.repair_case_sha256],
                )

            # -----------------------------------------------------------------
            # C4 LLM PROPOSER RETRY LOOP (up to 3 attempts; search_pass only!)
            # -----------------------------------------------------------------
            prior_feedback: list[tuple[str, str]] | None = None
            max_input_tokens = int(model_profile.get("max_input_tokens", 14336))

            tot_prefill_ms = 0.0
            tot_decode_ms = 0.0
            tot_c5_ms = 0.0
            tot_c6_sim_ms: float | None = None
            tot_c6_g5_ms: float | None = None
            tot_c6_rsigma_ms: float | None = None
            tot_prompt_tokens = 0
            tot_completion_tokens = 0
            tot_total_tokens = 0
            any_llm_attempt = False
            last_model_sha: str | None = None
            last_cas_digests: list[str] = []
            last_rsigma_is_mock = True
            last_redos_timed_out = False
            winning_candidate: (
                tuple[
                    int,
                    dict[str, Any],
                    str,
                    dict[str, Any],
                    str,
                    c4_adapter.C4CallOutcome,
                    str,
                ]
                | None
            ) = None

            for attempt_no in range(start_attempt_no, 4):
                limit_rc = _check_limits()
                if limit_rc is not None:
                    return self._finish_job(
                        job=job,
                        to_state="failed",
                        reason_code=limit_rc,
                        step="job_limit_exceeded",
                        outcome="failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        model_sha=last_model_sha,
                        cas_digests=list(dict.fromkeys(last_cas_digests)),
                        tokens=(
                            {
                                "prompt_tokens": tot_prompt_tokens,
                                "completion_tokens": tot_completion_tokens,
                                "total_tokens": tot_total_tokens,
                            }
                            if any_llm_attempt
                            else None
                        ),
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c4_prefill_ms=tot_prefill_ms if any_llm_attempt else None,
                            c4_decode_ms=tot_decode_ms if any_llm_attempt else None,
                            c5_ms=tot_c5_ms if any_llm_attempt else None,
                            c6_sim_ms=tot_c6_sim_ms,
                            c6_g5_ms=tot_c6_g5_ms,
                            c6_rsigma_ms=tot_c6_rsigma_ms,
                        ),
                        metrics={"adapter_is_mock": adapter_is_mock},
                    )

                # Pre-charge RepairCase build + /tokenize budget gate.
                try:
                    built = repair_case.build_and_check_budget(
                        job_id=job.job_id,
                        bundle=cast(Any, bundle),
                        base_pipeline_body=base_pipeline_body,
                        suspects=c3_res.suspects,
                        hints=c3_res.hints,
                        system_prompt_text=system_prompt_text,
                        llm=self.llm,
                        max_input_tokens=max_input_tokens,
                        schemas=self.schemas,
                        cas=self.cas,
                        config=self.config,
                        attempt_feedback=prior_feedback,
                        attempt_no=attempt_no,
                        raise_on_exceeded=False,
                    )
                except WorkbenchError as exc:
                    fail_rc = (
                        exc.reason_code
                        if exc.reason_code in FAILED_JOB_REASON_CODES
                        else ReasonCode.DEPENDENCY_ERROR
                    )
                    return self._finish_job(
                        job=job,
                        to_state="failed",
                        reason_code=fail_rc,
                        step="tokenize_failed",
                        outcome="failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        model_sha=last_model_sha,
                        cas_digests=list(dict.fromkeys(last_cas_digests)),
                        tokens=(
                            {
                                "prompt_tokens": tot_prompt_tokens,
                                "completion_tokens": tot_completion_tokens,
                                "total_tokens": tot_total_tokens,
                            }
                            if any_llm_attempt
                            else None
                        ),
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c4_prefill_ms=tot_prefill_ms if any_llm_attempt else None,
                            c4_decode_ms=tot_decode_ms if any_llm_attempt else None,
                            c5_ms=tot_c5_ms if any_llm_attempt else None,
                            c6_sim_ms=tot_c6_sim_ms,
                            c6_g5_ms=tot_c6_g5_ms,
                            c6_rsigma_ms=tot_c6_rsigma_ms,
                        ),
                        metrics={"adapter_is_mock": adapter_is_mock},
                    )

                last_cas_digests.append(built.repair_case_sha256)

                if not built.within_budget:
                    # Strictly pre-charge: ZERO attempt row inserted for this attempt,
                    # while preserving all accumulated telemetry/digests from prior attempts!
                    return self._finish_job(
                        job=job,
                        to_state="failed",
                        reason_code=ReasonCode.CASE_TOO_LONG,
                        step="case_too_long",
                        outcome="failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        model_sha=last_model_sha,
                        cas_digests=list(dict.fromkeys(last_cas_digests)),
                        tokens=(
                            {
                                "prompt_tokens": tot_prompt_tokens,
                                "completion_tokens": tot_completion_tokens,
                                "total_tokens": tot_total_tokens,
                            }
                            if any_llm_attempt
                            else None
                        ),
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c4_prefill_ms=tot_prefill_ms if any_llm_attempt else None,
                            c4_decode_ms=tot_decode_ms if any_llm_attempt else None,
                            c5_ms=tot_c5_ms if any_llm_attempt else None,
                            c6_sim_ms=tot_c6_sim_ms,
                            c6_g5_ms=tot_c6_g5_ms,
                            c6_rsigma_ms=tot_c6_rsigma_ms,
                        ),
                        metrics={
                            "adapter_is_mock": adapter_is_mock,
                            "input_tokens": built.input_tokens,
                            "max_input_tokens": built.max_input_tokens,
                        },
                    )

                # Charge attempt strictly AFTER budget pass and BEFORE I2 model call!
                try:
                    self.db.charge_attempt(job.job_id, attempt_no)
                except WorkbenchError:
                    return self._finish_job(
                        job=job,
                        to_state="gates_failed",
                        reason_code=None,
                        step="attempt_cap_reached",
                        outcome="gates_failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        model_sha=last_model_sha,
                        cas_digests=list(dict.fromkeys(last_cas_digests)),
                        tokens=(
                            {
                                "prompt_tokens": tot_prompt_tokens,
                                "completion_tokens": tot_completion_tokens,
                                "total_tokens": tot_total_tokens,
                            }
                            if any_llm_attempt
                            else None
                        ),
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c4_prefill_ms=tot_prefill_ms if any_llm_attempt else None,
                            c4_decode_ms=tot_decode_ms if any_llm_attempt else None,
                            c5_ms=tot_c5_ms if any_llm_attempt else None,
                            c6_sim_ms=tot_c6_sim_ms,
                            c6_g5_ms=tot_c6_g5_ms,
                            c6_rsigma_ms=tot_c6_rsigma_ms,
                        ),
                        metrics={"adapter_is_mock": adapter_is_mock, "overall_pass": False},
                    )

                # Invoke I2 C4 proposer; route HTTP >64 KiB OVERSIZE sentinel into C5 for retry!
                try:
                    c4_out = c4_adapter.invoke_c4(
                        repair_case=built.repair_case,
                        attempt_no=attempt_no,
                        prior_feedback=prior_feedback,
                        llm=self.llm,
                        schemas=self.schemas,
                        config=self.config,
                        model_profile=model_profile,
                    )
                except WorkbenchError as exc:
                    if exc.reason_code == ReasonCode.OVERSIZE:
                        sentinel_bytes = b"X" * 8193
                        req_digest = str(
                            exc.context.get("request_digest")
                            or sha256_prefixed(built.rendered_user_prompt.encode("utf-8"))
                        )
                        c4_out = c4_adapter.C4CallOutcome(
                            raw_bytes=sentinel_bytes,
                            request_digest=req_digest,
                            model_id=str(
                                exc.context.get("model_id")
                                or model_profile.get("model_id", "unknown")
                            ),
                            model_sha256=str(
                                exc.context.get("model_sha256")
                                or model_profile.get("model_sha256", ZERO_SHA256_PREFIXED)
                            ),
                            prompt_sha256=str(
                                exc.context.get("prompt_sha256") or default_prompt_sha
                            ),
                            completion=LLMCompletionResult(
                                raw_bytes=sentinel_bytes,
                                prefill_ms=0.0,
                                decode_ms=0.0,
                                prompt_tokens=built.input_tokens,
                                completion_tokens=0,
                                total_tokens=built.input_tokens,
                                finish_reason="length",
                                tokens_per_second=0.0,
                            ),
                        )
                    else:
                        fail_rc = (
                            exc.reason_code
                            if exc.reason_code in FAILED_JOB_REASON_CODES
                            else ReasonCode.DEPENDENCY_ERROR
                        )
                        return self._finish_job(
                            job=job,
                            to_state="failed",
                            reason_code=fail_rc,
                            step="c4_call_failed",
                            outcome="failed",
                            env_sha=env_sha,
                            bun_sha=bun_sha,
                            model_sha=last_model_sha,
                            cas_digests=list(dict.fromkeys(last_cas_digests)),
                            tokens=(
                                {
                                    "prompt_tokens": tot_prompt_tokens,
                                    "completion_tokens": tot_completion_tokens,
                                    "total_tokens": tot_total_tokens,
                                }
                                if any_llm_attempt
                                else None
                            ),
                            timings_ms=_build_consistent_timings_ms(
                                job_t0,
                                c2_ms=c2_ms,
                                c3_ms=c3_ms,
                                c4_prefill_ms=tot_prefill_ms if any_llm_attempt else None,
                                c4_decode_ms=tot_decode_ms if any_llm_attempt else None,
                                c5_ms=tot_c5_ms if any_llm_attempt else None,
                                c6_sim_ms=tot_c6_sim_ms,
                                c6_g5_ms=tot_c6_g5_ms,
                                c6_rsigma_ms=tot_c6_rsigma_ms,
                            ),
                            metrics={"adapter_is_mock": adapter_is_mock},
                        )

                any_llm_attempt = True
                last_model_sha = c4_out.model_sha256
                comp = c4_out.completion
                tot_prefill_ms = round(tot_prefill_ms + float(comp.prefill_ms), 3)
                tot_decode_ms = round(tot_decode_ms + float(comp.decode_ms), 3)
                tot_prompt_tokens += int(comp.prompt_tokens)
                tot_completion_tokens += int(comp.completion_tokens)
                tot_total_tokens += int(comp.total_tokens)
                tokens_obj = {
                    "prompt_tokens": int(comp.prompt_tokens),
                    "completion_tokens": int(comp.completion_tokens),
                    "total_tokens": int(comp.total_tokens),
                }
                ttft_ms = round(float(comp.prefill_ms), 3)
                itl_ms = round(
                    float(comp.decode_ms) / max(1, int(comp.completion_tokens)),
                    3,
                )

                # C5 strict raw-bytes linter.
                t_c5 = time.perf_counter()
                lint_res = c5_linter.lint_raw_reply(
                    c4_out.raw_bytes,
                    job_id=job.job_id,
                    case_id=job.case_id,
                    attempt=attempt_no,
                    producer="C4 Proposer",
                    repairer="c4",
                    model_id=c4_out.model_id,
                    request_digest=c4_out.request_digest,
                    base_pipelines={bundle.base_pipeline: base_pipeline_body},
                    schemas=self.schemas,
                    cas=self.cas,
                )
                c5_ms = round((time.perf_counter() - t_c5) * 1000.0, 3)
                tot_c5_ms = round(tot_c5_ms + c5_ms, 3)

                if not lint_res.ok or lint_res.proposal is None or lint_res.proposal_sha256 is None:
                    rej_code = (
                        ReasonCode(lint_res.rejection["findings"][0]["code"])
                        if lint_res.rejection and lint_res.rejection.get("findings")
                        else ReasonCode.SCHEMA_VIOLATION
                    )
                    rej_digests = [built.repair_case_sha256]
                    if lint_res.rejection_sha256:
                        rej_digests.append(lint_res.rejection_sha256)
                        last_cas_digests.append(lint_res.rejection_sha256)
                    self._log_step(
                        job=job,
                        step="c5_rejected",
                        outcome="rejected",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        reason_code=rej_code,
                        model_sha=c4_out.model_sha256,
                        cas_digests=rej_digests,
                        tokens=tokens_obj,
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c4_prefill_ms=comp.prefill_ms,
                            c4_decode_ms=comp.decode_ms,
                            c5_ms=c5_ms,
                        ),
                        metrics={
                            "adapter_is_mock": adapter_is_mock,
                            "attempt_no": attempt_no,
                            "ttft_ms": ttft_ms,
                            "itl_ms": itl_ms,
                            "overall_pass": False,
                        },
                    )
                    prior_feedback = list(lint_res.retry_feedback)
                    continue

                last_cas_digests.append(lint_res.proposal_sha256)
                self.db.record_proposal(lint_res.proposal_sha256, job.job_id, attempt_no)

                if lint_res.proposal.get("kind") == "abstain":
                    return self._finish_job(
                        job=job,
                        to_state="abstained",
                        reason_code=None,
                        step="abstained",
                        outcome="abstained",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        model_sha=c4_out.model_sha256,
                        cas_digests=list(dict.fromkeys(last_cas_digests)),
                        tokens={
                            "prompt_tokens": tot_prompt_tokens,
                            "completion_tokens": tot_completion_tokens,
                            "total_tokens": tot_total_tokens,
                        },
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c4_prefill_ms=tot_prefill_ms,
                            c4_decode_ms=tot_decode_ms,
                            c5_ms=tot_c5_ms,
                        ),
                        metrics={
                            "adapter_is_mock": adapter_is_mock,
                            "attempt_no": attempt_no,
                            "ttft_ms": ttft_ms,
                            "itl_ms": itl_ms,
                        },
                    )

                if lint_res.candidate_pipelines is None or lint_res.candidate_sha256 is None:
                    raise WorkbenchError(
                        ReasonCode.SCHEMA_VIOLATION,
                        "C5 passed patch proposal without candidate pipeline",
                        http_status=500,
                    )
                cand_pipe = lint_res.candidate_pipelines[bundle.base_pipeline]

                # C6 search_pass ONLY inside retry loop (strict zero held-out feedback leak!).
                try:
                    search_res = c6_c7_gates.evaluate_candidate(
                        job_id=job.job_id,
                        attempt_no=attempt_no,
                        method="c4",
                        scope="search_pass",
                        bundle=bundle,
                        proposal=lint_res.proposal,
                        proposal_sha256=lint_res.proposal_sha256,
                        candidate_pipeline=cand_pipe,
                        candidate_sha256=lint_res.candidate_sha256,
                        es_read=self.es_read,
                        rsigma=self.rsigma,
                        schemas=self.schemas,
                        cas=self.cas,
                        config=self.config,
                        model_sha256=c4_out.model_sha256,
                        prompt_sha256=c4_out.prompt_sha256 or default_prompt_sha,
                    )
                except WorkbenchError as exc:
                    fail_rc = (
                        exc.reason_code
                        if exc.reason_code in FAILED_JOB_REASON_CODES
                        else ReasonCode.DEPENDENCY_ERROR
                    )
                    return self._finish_job(
                        job=job,
                        to_state="failed",
                        reason_code=fail_rc,
                        step="c6_dependency_error",
                        outcome="failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        model_sha=c4_out.model_sha256,
                        cas_digests=list(dict.fromkeys(last_cas_digests)),
                        tokens={
                            "prompt_tokens": tot_prompt_tokens,
                            "completion_tokens": tot_completion_tokens,
                            "total_tokens": tot_total_tokens,
                        },
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c4_prefill_ms=tot_prefill_ms,
                            c4_decode_ms=tot_decode_ms,
                            c5_ms=tot_c5_ms,
                            c6_sim_ms=tot_c6_sim_ms,
                            c6_g5_ms=tot_c6_g5_ms,
                            c6_rsigma_ms=tot_c6_rsigma_ms,
                        ),
                        metrics={"adapter_is_mock": adapter_is_mock},
                    )

                last_rsigma_is_mock = search_res.rsigma_is_mock
                last_redos_timed_out = search_res.redos_timed_out
                tot_c6_sim_ms = _add_opt_ms(tot_c6_sim_ms, search_res.timings_ms.get("c6_sim_ms"))
                tot_c6_g5_ms = _add_opt_ms(tot_c6_g5_ms, search_res.timings_ms.get("c6_g5_ms"))
                tot_c6_rsigma_ms = _add_opt_ms(
                    tot_c6_rsigma_ms, search_res.timings_ms.get("c6_rsigma_ms")
                )
                last_cas_digests.extend(
                    [search_res.replay_report_sha256, search_res.gate_report_sha256]
                )

                if search_res.inconclusive:
                    return self._finish_job(
                        job=job,
                        to_state="failed",
                        reason_code=ReasonCode.INCONCLUSIVE,
                        step="gates_inconclusive",
                        outcome="failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        model_sha=c4_out.model_sha256,
                        cas_digests=list(dict.fromkeys(last_cas_digests)),
                        tokens={
                            "prompt_tokens": tot_prompt_tokens,
                            "completion_tokens": tot_completion_tokens,
                            "total_tokens": tot_total_tokens,
                        },
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c4_prefill_ms=tot_prefill_ms,
                            c4_decode_ms=tot_decode_ms,
                            c5_ms=tot_c5_ms,
                            c6_sim_ms=tot_c6_sim_ms,
                            c6_g5_ms=tot_c6_g5_ms,
                            c6_rsigma_ms=tot_c6_rsigma_ms,
                        ),
                        metrics={
                            "adapter_is_mock": adapter_is_mock,
                            "rsigma_is_mock": search_res.rsigma_is_mock,
                            "ttft_ms": ttft_ms,
                            "itl_ms": itl_ms,
                            "overall_pass": False,
                        },
                    )

                if search_res.overall_pass:
                    winning_candidate = (
                        attempt_no,
                        lint_res.proposal,
                        lint_res.proposal_sha256,
                        cand_pipe,
                        lint_res.candidate_sha256,
                        c4_out,
                        built.repair_case_sha256,
                    )
                    break

                # search_pass failed on this attempt -> log sanitized feedback and retry if budget remains.
                step_rc = ReasonCode.REDOS_RISK if search_res.redos_timed_out else None
                search_timings = _build_consistent_timings_ms(
                    job_t0,
                    c2_ms=c2_ms,
                    c3_ms=c3_ms,
                    c4_prefill_ms=comp.prefill_ms,
                    c4_decode_ms=comp.decode_ms,
                    c5_ms=c5_ms,
                    c6_sim_ms=search_res.timings_ms.get("c6_sim_ms"),
                    c6_g5_ms=search_res.timings_ms.get("c6_g5_ms"),
                    c6_rsigma_ms=search_res.timings_ms.get("c6_rsigma_ms"),
                )
                self._log_step(
                    job=job,
                    step="gates_failed_attempt",
                    outcome="gates_failed",
                    env_sha=env_sha,
                    bun_sha=bun_sha,
                    reason_code=step_rc,
                    model_sha=c4_out.model_sha256,
                    cas_digests=[
                        built.repair_case_sha256,
                        lint_res.proposal_sha256,
                        search_res.replay_report_sha256,
                        search_res.gate_report_sha256,
                    ],
                    tokens=tokens_obj,
                    timings_ms=search_timings,
                    metrics={
                        "adapter_is_mock": adapter_is_mock,
                        "rsigma_is_mock": search_res.rsigma_is_mock,
                        "attempt_no": attempt_no,
                        "ttft_ms": ttft_ms,
                        "itl_ms": itl_ms,
                        "overall_pass": False,
                    },
                )
                if search_res.redos_timed_out:
                    prior_feedback = [(ReasonCode.REDOS_RISK.value, "/ops/0")]
                else:
                    failed_gates = [
                        (f"gate_{gk}_failed", f"/gates/{gk}")
                        for gk, gval in search_res.gate_report.get("gates", {}).items()
                        if isinstance(gval, dict) and gval.get("status") == "False"
                    ]
                    prior_feedback = failed_gates or [("schema_violation", "/ops/0")]

            final_tokens_obj = (
                {
                    "prompt_tokens": tot_prompt_tokens,
                    "completion_tokens": tot_completion_tokens,
                    "total_tokens": tot_total_tokens,
                }
                if any_llm_attempt
                else None
            )
            final_ttft_ms = round(tot_prefill_ms, 3) if any_llm_attempt else 0.0
            final_itl_ms = (
                round(tot_decode_ms / max(1, tot_completion_tokens), 3)
                if any_llm_attempt and tot_completion_tokens > 0
                else 0.0
            )

            # Evaluate held_out ONCE on the search_pass winner (never retry on held-out failure!).
            if winning_candidate is not None:
                (
                    win_attempt,
                    win_proposal,
                    win_proposal_sha,
                    win_cand_pipe,
                    win_cand_sha,
                    win_c4_out,
                    _win_rc_sha,
                ) = winning_candidate
                try:
                    held_res = c6_c7_gates.evaluate_candidate(
                        job_id=job.job_id,
                        attempt_no=win_attempt,
                        method="c4",
                        scope="held_out",
                        bundle=bundle,
                        proposal=win_proposal,
                        proposal_sha256=win_proposal_sha,
                        candidate_pipeline=win_cand_pipe,
                        candidate_sha256=win_cand_sha,
                        es_read=self.es_read,
                        rsigma=self.rsigma,
                        schemas=self.schemas,
                        cas=self.cas,
                        config=self.config,
                        model_sha256=win_c4_out.model_sha256,
                        prompt_sha256=win_c4_out.prompt_sha256 or default_prompt_sha,
                    )
                except WorkbenchError as exc:
                    fail_rc = (
                        exc.reason_code
                        if exc.reason_code in FAILED_JOB_REASON_CODES
                        else ReasonCode.DEPENDENCY_ERROR
                    )
                    return self._finish_job(
                        job=job,
                        to_state="failed",
                        reason_code=fail_rc,
                        step="c6_dependency_error",
                        outcome="failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        model_sha=win_c4_out.model_sha256,
                        cas_digests=list(dict.fromkeys(last_cas_digests)),
                        tokens=final_tokens_obj,
                        timings_ms=_build_consistent_timings_ms(
                            job_t0,
                            c2_ms=c2_ms,
                            c3_ms=c3_ms,
                            c4_prefill_ms=tot_prefill_ms,
                            c4_decode_ms=tot_decode_ms,
                            c5_ms=tot_c5_ms,
                            c6_sim_ms=tot_c6_sim_ms,
                            c6_g5_ms=tot_c6_g5_ms,
                            c6_rsigma_ms=tot_c6_rsigma_ms,
                        ),
                        metrics={"adapter_is_mock": adapter_is_mock},
                    )

                tot_c6_sim_ms = _add_opt_ms(tot_c6_sim_ms, held_res.timings_ms.get("c6_sim_ms"))
                tot_c6_g5_ms = _add_opt_ms(tot_c6_g5_ms, held_res.timings_ms.get("c6_g5_ms"))
                tot_c6_rsigma_ms = _add_opt_ms(
                    tot_c6_rsigma_ms, held_res.timings_ms.get("c6_rsigma_ms")
                )
                last_cas_digests.extend(
                    [held_res.replay_report_sha256, held_res.gate_report_sha256]
                )
                held_timings = _build_consistent_timings_ms(
                    job_t0,
                    c2_ms=c2_ms,
                    c3_ms=c3_ms,
                    c4_prefill_ms=tot_prefill_ms,
                    c4_decode_ms=tot_decode_ms,
                    c5_ms=tot_c5_ms,
                    c6_sim_ms=tot_c6_sim_ms,
                    c6_g5_ms=tot_c6_g5_ms,
                    c6_rsigma_ms=tot_c6_rsigma_ms,
                )

                if held_res.inconclusive:
                    return self._finish_job(
                        job=job,
                        to_state="failed",
                        reason_code=ReasonCode.INCONCLUSIVE,
                        step="gates_inconclusive",
                        outcome="failed",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        model_sha=win_c4_out.model_sha256,
                        cas_digests=list(dict.fromkeys(last_cas_digests)),
                        tokens=final_tokens_obj,
                        timings_ms=held_timings,
                        metrics={
                            "adapter_is_mock": adapter_is_mock,
                            "rsigma_is_mock": held_res.rsigma_is_mock,
                            "ttft_ms": final_ttft_ms,
                            "itl_ms": final_itl_ms,
                            "overall_pass": False,
                        },
                    )

                if (
                    held_res.overall_pass
                    and held_res.receipt is not None
                    and held_res.receipt_sha256 is not None
                ):
                    c8_report.render_c8_report(
                        job_id=job.job_id,
                        base_pipeline=base_pipeline_body,
                        candidate_pipeline=win_cand_pipe,
                        gate_report=held_res.gate_report,
                        receipt=held_res.receipt,
                        receipt_sha256=held_res.receipt_sha256,
                        adapter_is_mock=adapter_is_mock,
                        rsigma_is_mock=held_res.rsigma_is_mock,
                        reports_dir=self.config.reports_dir,
                    )
                    last_cas_digests.append(held_res.receipt_sha256)
                    return self._finish_job(
                        job=job,
                        to_state="awaiting_review",
                        reason_code=None,
                        step="awaiting_review",
                        outcome="ok",
                        env_sha=env_sha,
                        bun_sha=bun_sha,
                        model_sha=win_c4_out.model_sha256,
                        cas_digests=list(dict.fromkeys(last_cas_digests)),
                        tokens=final_tokens_obj,
                        timings_ms=held_timings,
                        metrics={
                            "adapter_is_mock": adapter_is_mock,
                            "rsigma_is_mock": held_res.rsigma_is_mock,
                            "attempt_no": win_attempt,
                            "ttft_ms": final_ttft_ms,
                            "itl_ms": final_itl_ms,
                            "overall_pass": True,
                        },
                        receipt_to_record=(held_res.receipt_sha256, win_proposal_sha),
                    )

                return self._finish_job(
                    job=job,
                    to_state="gates_failed",
                    reason_code=ReasonCode.REDOS_RISK if held_res.redos_timed_out else None,
                    step="gates_failed",
                    outcome="gates_failed",
                    env_sha=env_sha,
                    bun_sha=bun_sha,
                    model_sha=win_c4_out.model_sha256,
                    cas_digests=list(dict.fromkeys(last_cas_digests)),
                    tokens=final_tokens_obj,
                    timings_ms=held_timings,
                    metrics={
                        "adapter_is_mock": adapter_is_mock,
                        "rsigma_is_mock": held_res.rsigma_is_mock,
                        "attempt_no": win_attempt,
                        "ttft_ms": final_ttft_ms,
                        "itl_ms": final_itl_ms,
                        "overall_pass": False,
                    },
                )

            # All 3 attempts exhausted without passing search_pass (preserve timings, tokens & digests!).
            return self._finish_job(
                job=job,
                to_state="gates_failed",
                reason_code=ReasonCode.REDOS_RISK if last_redos_timed_out else None,
                step="gates_failed",
                outcome="gates_failed",
                env_sha=env_sha,
                bun_sha=bun_sha,
                model_sha=last_model_sha,
                cas_digests=list(dict.fromkeys(last_cas_digests)),
                tokens=final_tokens_obj,
                timings_ms=_build_consistent_timings_ms(
                    job_t0,
                    c2_ms=c2_ms,
                    c3_ms=c3_ms,
                    c4_prefill_ms=tot_prefill_ms if any_llm_attempt else None,
                    c4_decode_ms=tot_decode_ms if any_llm_attempt else None,
                    c5_ms=tot_c5_ms if any_llm_attempt else None,
                    c6_sim_ms=tot_c6_sim_ms,
                    c6_g5_ms=tot_c6_g5_ms,
                    c6_rsigma_ms=tot_c6_rsigma_ms,
                ),
                metrics={
                    "adapter_is_mock": adapter_is_mock,
                    "rsigma_is_mock": last_rsigma_is_mock,
                    "ttft_ms": final_ttft_ms,
                    "itl_ms": final_itl_ms,
                    "overall_pass": False,
                },
            )
        except Exception:  # noqa: BLE001
            # Fail-safe safety net: never leave a claimed job stuck in `running`
            # (which would permanently deadlock the single-worker `one_running_job` index).
            cur_job = self.db.get_job(job.job_id)
            if cur_job is not None and cur_job.state == "running":
                return self._finish_job(
                    job=cur_job,
                    to_state="failed",
                    reason_code=ReasonCode.DEPENDENCY_ERROR,
                    step="worker_unexpected_error",
                    outcome="failed",
                    env_sha=env_sha,
                    bun_sha=bun_sha,
                    timings_ms=_build_consistent_timings_ms(job_t0),
                    metrics={"adapter_is_mock": adapter_is_mock},
                )
            raise
        finally:
            stop_watchdog.set()
            watchdog_thread.join(timeout=1.0)

    def _evaluate_and_finalize_single(
        self,
        *,
        job: JobRow,
        attempt_no: int,
        bundle: c2_store.CaseBundle,
        base_pipeline_body: dict[str, Any],
        proposal: dict[str, Any],
        proposal_sha256: str,
        candidate_pipeline: dict[str, Any],
        candidate_sha256: str,
        env_sha: str,
        bun_sha: str,
        model_sha: str | None,
        prompt_sha: str | None,
        job_t0: float,
        c2_ms: float,
        c3_ms: float,
        c5_ms: float,
        adapter_is_mock: bool,
        extra_cas_digests: list[str] | None = None,
    ) -> JobRow:
        base_digests = list(extra_cas_digests or []) + [proposal_sha256]
        try:
            gate_res = c6_c7_gates.evaluate_candidate(
                job_id=job.job_id,
                attempt_no=attempt_no,
                method=job.method,
                scope="held_out",
                bundle=bundle,
                proposal=proposal,
                proposal_sha256=proposal_sha256,
                candidate_pipeline=candidate_pipeline,
                candidate_sha256=candidate_sha256,
                es_read=self.es_read,
                rsigma=self.rsigma,
                schemas=self.schemas,
                cas=self.cas,
                config=self.config,
                model_sha256=model_sha,
                prompt_sha256=prompt_sha,
            )
        except WorkbenchError as exc:
            fail_rc = (
                exc.reason_code
                if exc.reason_code in FAILED_JOB_REASON_CODES
                else ReasonCode.DEPENDENCY_ERROR
            )
            return self._finish_job(
                job=job,
                to_state="failed",
                reason_code=fail_rc,
                step="c6_dependency_error",
                outcome="failed",
                env_sha=env_sha,
                bun_sha=bun_sha,
                cas_digests=base_digests,
                timings_ms=_build_consistent_timings_ms(
                    job_t0,
                    c2_ms=c2_ms,
                    c3_ms=c3_ms,
                    c5_ms=c5_ms,
                ),
                metrics={"adapter_is_mock": adapter_is_mock},
            )

        gate_timings = _build_consistent_timings_ms(
            job_t0,
            c2_ms=c2_ms,
            c3_ms=c3_ms,
            c5_ms=c5_ms,
            c6_sim_ms=gate_res.timings_ms.get("c6_sim_ms"),
            c6_g5_ms=gate_res.timings_ms.get("c6_g5_ms"),
            c6_rsigma_ms=gate_res.timings_ms.get("c6_rsigma_ms"),
        )
        all_digests = base_digests + [gate_res.replay_report_sha256, gate_res.gate_report_sha256]

        if gate_res.inconclusive:
            return self._finish_job(
                job=job,
                to_state="failed",
                reason_code=ReasonCode.INCONCLUSIVE,
                step="gates_inconclusive",
                outcome="failed",
                env_sha=env_sha,
                bun_sha=bun_sha,
                cas_digests=all_digests,
                timings_ms=gate_timings,
                metrics={
                    "adapter_is_mock": adapter_is_mock,
                    "rsigma_is_mock": gate_res.rsigma_is_mock,
                    "overall_pass": False,
                },
            )

        if (
            gate_res.overall_pass
            and gate_res.receipt is not None
            and gate_res.receipt_sha256 is not None
        ):
            c8_report.render_c8_report(
                job_id=job.job_id,
                base_pipeline=base_pipeline_body,
                candidate_pipeline=candidate_pipeline,
                gate_report=gate_res.gate_report,
                receipt=gate_res.receipt,
                receipt_sha256=gate_res.receipt_sha256,
                adapter_is_mock=adapter_is_mock,
                rsigma_is_mock=gate_res.rsigma_is_mock,
                reports_dir=self.config.reports_dir,
            )
            return self._finish_job(
                job=job,
                to_state="awaiting_review",
                reason_code=None,
                step="awaiting_review",
                outcome="ok",
                env_sha=env_sha,
                bun_sha=bun_sha,
                cas_digests=all_digests + [gate_res.receipt_sha256],
                timings_ms=gate_timings,
                metrics={
                    "adapter_is_mock": adapter_is_mock,
                    "rsigma_is_mock": gate_res.rsigma_is_mock,
                    "overall_pass": True,
                },
                receipt_to_record=(gate_res.receipt_sha256, proposal_sha256),
            )

        return self._finish_job(
            job=job,
            to_state="gates_failed",
            reason_code=ReasonCode.REDOS_RISK if gate_res.redos_timed_out else None,
            step="gates_failed",
            outcome="gates_failed",
            env_sha=env_sha,
            bun_sha=bun_sha,
            cas_digests=all_digests,
            timings_ms=gate_timings,
            metrics={
                "adapter_is_mock": adapter_is_mock,
                "rsigma_is_mock": gate_res.rsigma_is_mock,
                "overall_pass": False,
            },
        )


__all__ = ["OfflineTokenizerAdapter", "RepairWorker"]
