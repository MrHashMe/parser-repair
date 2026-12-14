"""Single-worker repair job execution engine with memory & time watchdogs (Layer 4).

Coordinates C2 -> C3 -> RepairCase -> C4/B1/Manual -> C5 -> C6 -> C8 under
`var/locks/worker.lock` without ever importing `fastapi`, `pydantic`, or `ROLE_C9`.
Also serves as the single unified execution engine for paired benchmark arms
(`c4`, `b1_v1`, `c4_no_c3`, `c4_no_retry`) via `run_benchmark_arm_job`.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from collections.abc import Callable
from contextlib import nullcontext, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.adapters.base import AdapterMeta, ESAdapter, LLMAdapter, LLMCompletionResult
from parser_repair.config import MAX_MANUAL_PATCH_BYTES, WorkbenchConfig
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
from parser_repair.core.platform_io import (
    FileLock,
    MemorySample,
    sample_host_memory,
    sample_process_memory,
)
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.errors import FAILED_JOB_REASON_CODES, ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

_WATCHDOG_INTERVAL_S: float = 5.0

_sample_process_memory = sample_process_memory


class _MemoryWatchdog:
    """Background daemon thread polling memory usage asynchronously (NFR-3).

    Polls `sampler()` every `poll_interval_s` seconds (default `5.0 s`) while
    blocking C4/B1/C6 calls execute, latches a breach `threading.Event` and
    observed `peak_bytes`, and raises `WorkbenchError(ReasonCode.MEMORY_CEILING)`
    when checked or upon step completion. Always stops and joins cleanly on exit.
    """

    def __init__(
        self,
        *,
        sampler: Callable[[], MemorySample],
        ceiling_bytes: int,
        poll_interval_s: float = _WATCHDOG_INTERVAL_S,
        job_id: str = "",
        require_host_sample: bool = False,
    ) -> None:
        """Initialize the asynchronous memory watchdog."""
        self._require_host_sample = require_host_sample
        self._telemetry_lost = threading.Event()
        self._sampler: Callable[[], MemorySample] = sampler
        self._ceiling_bytes: int = int(ceiling_bytes)
        self._poll_interval_s: float = max(0.01, float(poll_interval_s))
        self._job_id: str = job_id
        self._stop_event: threading.Event = threading.Event()
        self._breach_event: threading.Event = threading.Event()
        self.breached_event: threading.Event = self._breach_event
        self._lock: threading.Lock = threading.Lock()
        self._peak_bytes: int = 0
        self._poll_count: int = 0
        self._thread: threading.Thread | None = None

    def _poll_once(self) -> MemorySample:
        """Take one memory sample, update peak bytes, and latch breach on overflow."""
        try:
            sample = self._sampler()
            if self._require_host_sample and sample.total_bytes <= 0:
                raise ValueError("Host telemetry unavailable")
        except Exception as exc:
            if self._require_host_sample:
                self._telemetry_lost.set()
                self._breach_event.set()
                raise WorkbenchError(
                    ReasonCode.DEPENDENCY_ERROR,
                    "Host memory telemetry unavailable",
                    http_status=503,
                ) from exc
            raise
        used = int(sample.used_bytes)
        with self._lock:
            self._poll_count += 1
            if used > self._peak_bytes:
                self._peak_bytes = used
        if used > self._ceiling_bytes:
            self._breach_event.set()
        return sample

    def _run(self) -> None:
        """Poll memory asynchronously until stopped or a ceiling breach latches."""
        while not self._stop_event.wait(self._poll_interval_s):
            try:
                self._poll_once()
            except Exception as exc:
                logger.warning(
                    "Async memory watchdog poll error (%s)",
                    exc.__class__.__name__,
                )
                if self._telemetry_lost.is_set():
                    return
                continue
            if self._breach_event.is_set():
                return

    @property
    def breached(self) -> bool:
        """Return True once the memory ceiling breach event has latched."""
        return self._breach_event.is_set()

    @property
    def peak_bytes(self) -> int:
        """Return peak observed memory bytes during the guarded execution."""
        with self._lock:
            return self._peak_bytes

    @property
    def poll_count(self) -> int:
        """Return total memory samples taken (async plus synchronous checks)."""
        with self._lock:
            return self._poll_count

    def check_or_raise(self) -> None:
        """Raise `WorkbenchError(MEMORY_CEILING)` immediately when `breached_event` is set."""
        if self._telemetry_lost.is_set():
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR, "Host memory telemetry unavailable", http_status=503
            )
        if self.breached_event.is_set():
            peak = self.peak_bytes
            raise WorkbenchError(
                ReasonCode.MEMORY_CEILING,
                f"Memory ceiling exceeded ({peak} > {self._ceiling_bytes} bytes)",
                http_status=503,
                context={
                    "peak_bytes": peak,
                    "ceiling_bytes": self._ceiling_bytes,
                },
            )

    def check(self) -> None:
        """Raise `WorkbenchError(MEMORY_CEILING)` if breached now or asynchronously."""
        if not self._breach_event.is_set():
            self._poll_once()
        self.check_or_raise()

    def __enter__(self) -> _MemoryWatchdog:
        """Start the background daemon polling thread."""
        self._thread = threading.Thread(
            target=self._run,
            name=f"mem-watchdog-{self._job_id or 'worker'}",
            daemon=True,
        )
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        """Stop and join the daemon thread in `finally` with zero thread leaks."""
        self._stop_event.set()
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(1.0, self._poll_interval_s * 4.0))


class OfflineTokenizerAdapter:
    """Offline tokenizer stand-in so `b1_v1` runs with zero dependency on llama-server."""

    def __init__(self) -> None:
        """Initialize mock metadata for the offline B1 tokenizer adapter."""
        self.meta: AdapterMeta = AdapterMeta(
            mode="mock",
            is_mock=True,
            label="offline-b1-tokenizer",
        )

    def health(self) -> bool:
        """Return True because the offline tokenizer has no external daemon dependency."""
        return True

    def verify_pid_liveness(self) -> bool:
        """Return True because no external inference process is required for B1."""
        return True

    def tokenize(self, text: str) -> int:
        """Estimate token count deterministically from character length."""
        return max(1, len(text) // 4)

    def chat_completions(
        self,
        request_payload: dict[str, Any],
        *,
        timeout_s: float,
        max_read_bytes: int = 65536,
        cancel_event: threading.Event | None = None,
    ) -> LLMCompletionResult:
        """Reject inference calls because B1 v1 never calls an LLM."""
        _ = (request_payload, timeout_s, max_read_bytes, cancel_event)
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            "Offline B1 tokenizer does not support chat_completions",
            http_status=500,
        )


_OfflineTokenizerAdapter = OfflineTokenizerAdapter


@dataclass(frozen=True)
class BenchmarkArmResult:
    """Structured outcome returned by `RepairWorker.run_benchmark_arm_job`."""

    job: JobRow
    outcome: str
    reason_code: str | None
    attempts_used: int
    b1_evals_used: int
    c5_failed: bool
    gate_res: c6_c7_gates.GateEvalResult | None
    adapter_is_mock: bool
    rsigma_is_mock: bool
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    ttft_ms: float
    itl_ms: float
    c2_ms: float
    c3_ms: float
    c4_prefill_ms: float | None
    c4_decode_ms: float | None
    c5_ms: float
    c6_sim_ms: float | None
    c6_g5_ms: float | None
    c6_rsigma_ms: float | None
    total_ms: float


@dataclass(frozen=True)
class _C4Winner:
    """Winning C4 search-pass candidate ready for single held-out gate evaluation."""

    attempt_no: int
    proposal: dict[str, Any]
    proposal_sha256: str
    candidate_pipeline: dict[str, Any]
    candidate_sha256: str
    c4_out: c4_adapter.C4CallOutcome
    repair_case_sha256: str


@dataclass
class _RunContext:
    """Mutable per-job execution context and telemetry accumulator."""

    job: JobRow
    env_sha: str
    bun_sha: str
    job_t0: float
    deadline: float
    adapter_is_mock: bool
    benchmark_arm: str | None = None
    model_profile_override: dict[str, Any] | None = None
    system_prompt_override: str | None = None
    bundle_override: c2_store.CaseBundle | None = None
    base_pipeline_override: dict[str, Any] | None = None
    c2_ms: float = 0.0
    c3_ms: float = 0.0
    c4_prefill_ms: float | None = None
    c4_decode_ms: float | None = None
    c5_ms: float = 0.0
    c6_sim_ms: float | None = None
    c6_g5_ms: float | None = None
    c6_rsigma_ms: float | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    any_llm_attempt: bool = False
    attempts_used: int = 0
    b1_evals_used: int = 0
    c5_failed: bool = False
    last_gate_res: c6_c7_gates.GateEvalResult | None = None
    last_rsigma_is_mock: bool = True
    last_redos_timed_out: bool = False
    last_c5_reason_code: ReasonCode | None = None
    last_model_sha: str | None = None
    cas_digests: list[str] = field(default_factory=list)
    attempt_hints: list[str] = field(default_factory=list)
    final_outcome: str = "gates_failed"
    final_reason_code: str | None = None
    final_total_ms: float = 0.0

    @property
    def is_benchmark(self) -> bool:
        """Return True when running on behalf of the paired benchmark evaluator."""
        return self.benchmark_arm is not None

    def accumulated_tokens(self) -> dict[str, int] | None:
        """Return accumulated token counters if any LLM attempt ran, else None."""
        if not self.any_llm_attempt:
            return None
        return {
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
        }

    def accumulated_timings(self) -> dict[str, float | None]:
        """Build a consistent `timings_ms` dict from all accumulated phase timings."""
        return _build_consistent_timings_ms(
            self.job_t0,
            c2_ms=self.c2_ms,
            c3_ms=self.c3_ms,
            c4_prefill_ms=self.c4_prefill_ms if self.any_llm_attempt else None,
            c4_decode_ms=self.c4_decode_ms if self.any_llm_attempt else None,
            c5_ms=round(self.c5_ms, 3) if (self.any_llm_attempt or self.c5_ms > 0.0) else None,
            c6_sim_ms=self.c6_sim_ms,
            c6_g5_ms=self.c6_g5_ms,
            c6_rsigma_ms=self.c6_rsigma_ms,
        )

    def ttft_ms(self) -> float:
        """Return accumulated TTFT (prefill) latency in ms, or 0.0."""
        if self.c4_prefill_ms is None:
            return 0.0
        return round(self.c4_prefill_ms, 3)

    def itl_ms(self) -> float:
        """Return average inter-token decode latency in ms, or 0.0."""
        if self.c4_decode_ms is not None and self.completion_tokens > 0:
            return round(self.c4_decode_ms / self.completion_tokens, 3)
        return 0.0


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
    """Accumulate an optional millisecond timing delta rounded to 3 decimal places."""
    if delta is None:
        return acc
    return round((acc or 0.0) + float(delta), 3)


def _load_model_profile(config: WorkbenchConfig) -> dict[str, Any]:
    """Load the configured model profile from `configs/model.lock.json` or defaults."""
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
    """Load the immutable C4 system prompt text and its prefixed SHA-256 digest."""
    if config.prompt_path.is_file():
        raw = config.prompt_path.read_bytes()
        return (raw.decode("utf-8"), sha256_prefixed(raw))
    fallback = "You are a constrained Elasticsearch ingest pipeline repair proposer."
    return (fallback, sha256_prefixed(fallback.encode("utf-8")))


def _manual_patch_path(config: WorkbenchConfig, job_id: str) -> Path:
    """Return the local staging path for a manual job's raw patch bytes."""
    return config.cases_dir / f"{job_id}.manual.json"


def _seed_adapter_for_case(
    es_adapter: ESAdapter,
    bundle: c2_store.CaseBundle,
    base_pipeline_body: dict[str, Any],
) -> None:
    """Seed mock ES adapter with per-case pipeline and index mapping when supported."""
    seed_fn = getattr(es_adapter, "seed_pipeline", None)
    if callable(seed_fn):
        seed_fn("eval-es", bundle.base_pipeline, base_pipeline_body)
        seed_fn("sandbox-es", bundle.base_pipeline, base_pipeline_body)
    map_fn = getattr(es_adapter, "set_index_mapping", None)
    if callable(map_fn) and bundle.index_mapping:
        map_fn(bundle.index_name, bundle.index_mapping)


def _extract_c5_reason_code(lint_res: c5_linter.C5LintResult) -> ReasonCode:
    """Extract the closed C5 rejection reason code from a failed lint result."""
    rej = lint_res.rejection
    if isinstance(rej, dict):
        findings = rej.get("findings")
        if isinstance(findings, list) and findings and isinstance(findings[0], dict):
            code = findings[0].get("code")
            if isinstance(code, str) and code:
                return ReasonCode(code)
        raw_rc = rej.get("reason_code")
        if isinstance(raw_rc, str) and raw_rc:
            return ReasonCode(raw_rc)
    return ReasonCode.SCHEMA_VIOLATION


def _resolve_failed_reason_code(exc: WorkbenchError) -> ReasonCode:
    """Map any `WorkbenchError` to a schema-allowed `jobs.state='failed'` reason code."""
    # The job record keeps only the closed code, so the cause is logged here or it is lost.
    logger.warning("job failing: [%s] %s", exc.reason_code.value, exc.detail)
    if exc.reason_code in FAILED_JOB_REASON_CODES:
        return exc.reason_code
    return ReasonCode.DEPENDENCY_ERROR


def _make_oversize_c4_outcome(
    exc: WorkbenchError,
    built: repair_case.BuiltRepairCase,
    model_profile: dict[str, Any],
    default_prompt_sha: str,
) -> c4_adapter.C4CallOutcome:
    """Construct an oversize sentinel reply routed through C5 for retry accounting."""
    sentinel_bytes = b"X" * 8193
    req_digest = str(
        exc.context.get("request_digest")
        or sha256_prefixed(built.rendered_user_prompt.encode("utf-8"))
    )
    return c4_adapter.C4CallOutcome(
        raw_bytes=sentinel_bytes,
        request_digest=req_digest,
        model_id=str(
            exc.context.get("model_id") or model_profile.get("model_id", "unknown")
        ),
        model_sha256=str(
            exc.context.get("model_sha256")
            or model_profile.get("model_sha256", ZERO_SHA256_PREFIXED)
        ),
        prompt_sha256=str(exc.context.get("prompt_sha256") or default_prompt_sha),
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
        memory_poll_interval_s: float = _WATCHDOG_INTERVAL_S,
        watchdog_interval_s: float | None = None,
        ablation_disable_c3: bool = False,
        ablation_disable_retry: bool = False,
    ) -> None:
        """Configure worker dependencies, NFR-3 poll interval, and optional ablations."""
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
        eff_interval = (
            memory_poll_interval_s if watchdog_interval_s is None else watchdog_interval_s
        )
        self._watchdog_interval_s: float = max(0.01, float(eff_interval))
        self.ablation_disable_c3: bool = bool(ablation_disable_c3)
        self.ablation_disable_retry: bool = bool(ablation_disable_retry)

    def _require_not_refuse_run(self, conn: sqlite3.Connection) -> None:
        """BEGIN IMMEDIATE excludes other writers through the job transition."""
        self.db.require_settled_releases(conn=conn)
        alarm_state = self.outbox.get_system_alarm_state()
        if alarm_state.refuse_run:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                "Worker execution refused while system alarm / refuse_run is active",
                http_status=503,
            )

    def _check_limits(self, watchdog: _MemoryWatchdog, deadline: float) -> ReasonCode | None:
        """Check NFR-3 async memory watchdog and NFR-2 900s wall-clock budget."""
        try:
            watchdog.check()
        except WorkbenchError as exc:
            if exc.reason_code == ReasonCode.MEMORY_CEILING:
                return ReasonCode.MEMORY_CEILING
            raise
        if time.perf_counter() > deadline:
            return ReasonCode.JOB_BUDGET
        return None

    def run_once(self) -> JobRow | None:
        """Claim and execute the oldest queued job under `worker.lock`, or return None."""
        with FileLock(self.config.worker_lock_path, blocking=False):
            with self.db.write_tx() as conn:
                self._require_not_refuse_run(conn)
                job = self.db.claim_next_job(conn=conn)
            if job is None:
                return None
            start_attempt = self.db.count_job_attempts(job.job_id) + 1
            return self._execute_claimed_job(
                job,
                manual_patch_bytes=None,
                start_attempt_no=start_attempt,
            )

    def run_job_by_id(
        self,
        job_id: str,
        *,
        manual_patch_bytes: bytes | None = None,
    ) -> JobRow:
        """Execute a specific `queued` job synchronously under `worker.lock`."""
        with FileLock(self.config.worker_lock_path, blocking=False):
            with self.db.write_tx() as conn:
                self._require_not_refuse_run(conn)
                job = self.db.get_job(job_id, conn=conn)
                if job is None:
                    raise WorkbenchError(
                        ReasonCode.ILLEGAL_TRANSITION,
                        f"Job not found: {job_id}",
                        http_status=404,
                    )
                self.db.transition_job(job_id, "queued", "running", None, conn=conn)
                running_job = self.db.get_job(job_id, conn=conn)
                start_attempt = self.db.count_job_attempts(job_id, conn=conn) + 1
            if running_job is None:
                raise WorkbenchError(
                    ReasonCode.ILLEGAL_TRANSITION,
                    f"Job disappeared after claim: {job_id}",
                    http_status=404,
                )
            return self._execute_claimed_job(
                running_job,
                manual_patch_bytes=manual_patch_bytes,
                start_attempt_no=start_attempt,
            )

    def run_benchmark_arm_job(
        self,
        *,
        job_id: str,
        arm: str,
        method: Literal["c4", "b1_v1", "manual"],
        bundle: c2_store.CaseBundle,
        base_pipeline_body: dict[str, Any],
        model_profile: dict[str, Any] | None = None,
        system_prompt: str | None = None,
        env_sha256: str | None = None,
        bundle_sha256: str | None = None,
        manual_patch_bytes: bytes | None = None,
    ) -> BenchmarkArmResult:
        """Execute one paired benchmark arm job through `RepairWorker` under `worker.lock`.

        `method="manual"` judges the supplied patch (a reference repair or a deliberately
        unsafe one) with the same linter and gates as a generated patch.
        """
        with FileLock(self.config.worker_lock_path, blocking=False):
            job_t0 = time.perf_counter()
            deadline = job_t0 + float(self.config.job_budget_s)
            env_sha = (
                env_sha256
                if env_sha256 is not None
                else c6_c7_gates.resolve_environment_sha256(self.config)
            )
            bun_sha = (
                bundle_sha256
                if bundle_sha256 is not None
                else c6_c7_gates.compute_bundle_sha256(self.config, self.schemas)
            )
            c2_start = time.perf_counter()
            _seed_adapter_for_case(self.es_adapter, bundle, base_pipeline_body)
            cleaned_base = strip_es_pipeline_timestamps(base_pipeline_body)
            self.cas.put_json(cleaned_base)
            c2_ms = round((time.perf_counter() - c2_start) * 1000.0, 3)

            with self.db.write_tx() as conn:
                self._require_not_refuse_run(conn)
                self.db.enqueue_job(
                    job_id=job_id,
                    stream=bundle.stream,
                    case_id=bundle.case_id,
                    method=method,
                    mode="benchmark",
                    conn=conn,
                )
                self.db.transition_job(job_id, "queued", "running", None, conn=conn)
            running_job = self.db.get_job(job_id)
            if running_job is None:
                raise WorkbenchError(
                    ReasonCode.ILLEGAL_TRANSITION,
                    f"Benchmark job disappeared after claim: {job_id}",
                    http_status=404,
                )

            resolved_profile = (
                model_profile if model_profile is not None else _load_model_profile(self.config)
            )
            adapter_is_mock = bool(self.es_adapter.meta.is_mock or self.llm.meta.is_mock)
            ctx = _RunContext(
                job=running_job,
                env_sha=env_sha,
                bun_sha=bun_sha,
                job_t0=job_t0,
                deadline=deadline,
                adapter_is_mock=adapter_is_mock,
                benchmark_arm=arm,
                model_profile_override=resolved_profile,
                system_prompt_override=system_prompt,
                bundle_override=bundle,
                base_pipeline_override=cleaned_base,
                c2_ms=c2_ms,
                last_model_sha=(
                    str(resolved_profile.get("model_sha256")) if method == "c4" else None
                ),
            )
            final_job = self._execute_claimed_job(
                running_job,
                manual_patch_bytes=manual_patch_bytes,
                start_attempt_no=1,
                run_ctx=ctx,
            )
            return BenchmarkArmResult(
                job=final_job,
                outcome=ctx.final_outcome,
                reason_code=ctx.final_reason_code,
                attempts_used=ctx.attempts_used,
                b1_evals_used=ctx.b1_evals_used,
                c5_failed=ctx.c5_failed,
                gate_res=ctx.last_gate_res,
                adapter_is_mock=ctx.adapter_is_mock,
                rsigma_is_mock=ctx.last_rsigma_is_mock,
                prompt_tokens=ctx.prompt_tokens,
                completion_tokens=ctx.completion_tokens,
                total_tokens=ctx.total_tokens,
                ttft_ms=ctx.ttft_ms(),
                itl_ms=ctx.itl_ms(),
                c2_ms=ctx.c2_ms,
                c3_ms=ctx.c3_ms,
                c4_prefill_ms=ctx.c4_prefill_ms,
                c4_decode_ms=ctx.c4_decode_ms,
                c5_ms=round(ctx.c5_ms, 3),
                c6_sim_ms=ctx.c6_sim_ms,
                c6_g5_ms=ctx.c6_g5_ms,
                c6_rsigma_ms=ctx.c6_rsigma_ms,
                total_ms=ctx.final_total_ms,
            )

    def re_attempt(
        self,
        job_id: str,
        *,
        run_immediately: bool = True,
        manual_patch_bytes: bytes | None = None,
    ) -> JobRow:
        """Void latest receipt on an `awaiting_review` job and queue or run attempt `k + 1`."""
        lock_ctx = (
            FileLock(self.config.worker_lock_path, blocking=False)
            if run_immediately
            else nullcontext()
        )
        with lock_ctx:
            env_sha = c6_c7_gates.resolve_environment_sha256(self.config)
            bun_sha = c6_c7_gates.compute_bundle_sha256(self.config, self.schemas)
            commit_sha = self.config.resolve_commit_sha()

            if (
                manual_patch_bytes is not None
                and len(manual_patch_bytes) > MAX_MANUAL_PATCH_BYTES
            ):
                raise WorkbenchError(
                    ReasonCode.OVERSIZE,
                    f"manual_patch_json exceeds maximum allowed {MAX_MANUAL_PATCH_BYTES} bytes",
                    http_status=422,
                )

            target_state = "running" if run_immediately else "queued"
            with self.db.write_tx() as conn:
                self._require_not_refuse_run(conn)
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
                        f"Job {job_id} must be in 'awaiting_review' for re-attempt, "
                        f"got {job.state!r}",
                        http_status=409,
                    )
                # Guard manual jobs BEFORE voiding any valid receipt!
                if job.method == "manual" and manual_patch_bytes is None:
                    raise WorkbenchError(
                        ReasonCode.ILLEGAL_TRANSITION,
                        "manual jobs cannot be re-attempted without new patch bytes",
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

                if job.method == "manual" and manual_patch_bytes is not None:
                    mp = _manual_patch_path(self.config, job_id)
                    mp.parent.mkdir(parents=True, exist_ok=True)
                    mp.write_bytes(manual_patch_bytes)

                latest_receipt = self.db.get_latest_receipt_for_job(job_id, conn=conn)
                voided_digests: list[str] = []
                if latest_receipt is not None and latest_receipt["voided_at"] is None:
                    self.db.void_receipt(latest_receipt["receipt_sha256"], conn=conn)
                    voided_digests.append(str(latest_receipt["receipt_sha256"]))

                self.db.transition_job(job_id, "awaiting_review", target_state, None, conn=conn)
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
                        "metrics": {
                            "previous_attempts": used,
                            "run_immediately": run_immediately,
                        },
                    },
                )
                updated_job = self.db.get_job(job_id, conn=conn)
            self.outbox.flush_pending()
            if updated_job is None:
                raise WorkbenchError(
                    ReasonCode.ILLEGAL_TRANSITION,
                    f"Job disappeared during re-attempt: {job_id}",
                    http_status=404,
                )
            if not run_immediately:
                return updated_job
            return self._execute_claimed_job(
                updated_job,
                manual_patch_bytes=manual_patch_bytes,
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

    def _build_benchmark_metrics(self, ctx: _RunContext, outcome: str) -> dict[str, Any]:
        """Build schema-valid boolean/numeric-only `RunRecord v1.metrics` for benchmarks."""
        gates = ctx.last_gate_res.gate_report.get("gates", {}) if ctx.last_gate_res else {}
        field_f1 = gates.get("g2", {}).get("field_f1") if isinstance(gates, dict) else None
        return {
            "adapter_is_mock": ctx.adapter_is_mock,
            "rsigma_is_mock": bool(ctx.last_rsigma_is_mock),
            "overall_pass": outcome == "passed",
            "abstained": outcome == "abstained",
            "attempts_used": ctx.attempts_used,
            "b1_evals_used": ctx.b1_evals_used,
            "field_f1": float(field_f1) if isinstance(field_f1, (int, float)) else None,
            "ttft_ms": ctx.ttft_ms(),
            "itl_ms": ctx.itl_ms(),
        }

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
        run_ctx: _RunContext | None = None,
    ) -> JobRow:
        """Atomically transition a running job, persist optional receipt, and flush outbox."""
        commit_sha = self.config.resolve_commit_sha()
        is_bench = run_ctx is not None and run_ctx.is_benchmark
        effective_outcome = "passed" if (is_bench and outcome == "ok") else outcome
        effective_step = (
            f"benchmark_{run_ctx.benchmark_arm}"
            if (run_ctx is not None and run_ctx.benchmark_arm is not None)
            else step
        )
        producer = "Evaluator" if is_bench else "Worker"

        job_rc = (
            reason_code.value if (to_state in ("failed", "superseded") and reason_code) else None
        )
        outbox_rc = reason_code.value if reason_code is not None else None
        raised_by = None if is_bench else ("Worker" if outbox_rc is not None else None)
        resolved_timings = timings_ms if timings_ms is not None else empty_timings_ms()
        if is_bench and run_ctx is not None:
            resolved_metrics = self._build_benchmark_metrics(run_ctx, effective_outcome)
            resolved_tokens = (
                run_ctx.accumulated_tokens()
                if (job.method == "c4" and run_ctx.attempts_used > 0)
                else None
            )
            resolved_model_sha = model_sha if model_sha is not None else run_ctx.last_model_sha
        else:
            resolved_metrics = dict(metrics or {})
            resolved_tokens = tokens
            resolved_model_sha = model_sha

        with self.db.write_tx() as conn:
            if receipt_to_record is not None:
                rec_sha, prop_sha = receipt_to_record
                self.db.record_receipt(rec_sha, prop_sha, conn=conn)
            self.db.transition_job(job.job_id, "running", to_state, job_rc, conn=conn)
            self.outbox.append_in_tx(
                conn,
                {
                    "job_id": job.job_id,
                    "producer": producer,
                    "step": effective_step,
                    "commit_sha": commit_sha,
                    "bundle_sha256": bun_sha,
                    "environment_sha256": env_sha,
                    "model_sha256": resolved_model_sha,
                    "method": job.method,
                    "mode": job.mode,
                    "seed": self.config.global_seed,
                    "outcome": effective_outcome,
                    "raised_by": raised_by,
                    "reason_code": outbox_rc,
                    "cas_digests": list(dict.fromkeys(cas_digests or [])),
                    "tokens": resolved_tokens,
                    "timings_ms": resolved_timings,
                    "metrics": resolved_metrics,
                },
            )
            final_job = self.db.get_job(job.job_id, conn=conn)
        self.outbox.flush_pending()
        if run_ctx is not None:
            run_ctx.final_outcome = effective_outcome
            run_ctx.final_reason_code = outbox_rc
            total_val = resolved_timings.get("total_ms")
            run_ctx.final_total_ms = float(total_val) if total_val is not None else 0.0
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
        ctx: _RunContext,
        step: str,
        outcome: str,
        reason_code: ReasonCode | None = None,
        model_sha: str | None = None,
        cas_digests: list[str] | None = None,
        tokens: dict[str, int] | None = None,
        timings_ms: dict[str, float | None] | None = None,
        metrics: dict[str, Any] | None = None,
    ) -> None:
        """Append an intermediate step record in workflow mode (no-op in benchmark mode)."""
        if ctx.is_benchmark:
            return
        with self.db.write_tx() as conn:
            self.outbox.append_in_tx(
                conn,
                {
                    "job_id": ctx.job.job_id,
                    "producer": "Worker",
                    "step": step,
                    "commit_sha": self.config.resolve_commit_sha(),
                    "bundle_sha256": ctx.bun_sha,
                    "environment_sha256": ctx.env_sha,
                    "model_sha256": model_sha,
                    "method": ctx.job.method,
                    "mode": ctx.job.mode,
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

    def _finish_limit_exceeded(self, ctx: _RunContext, limit_rc: ReasonCode) -> JobRow:
        """Transition the job to `failed` on an NFR-2/NFR-3 time or memory ceiling breach."""
        return self._finish_job(
            job=ctx.job,
            to_state="failed",
            reason_code=limit_rc,
            step="job_limit_exceeded",
            outcome="failed",
            env_sha=ctx.env_sha,
            bun_sha=ctx.bun_sha,
            model_sha=ctx.last_model_sha,
            cas_digests=ctx.cas_digests,
            tokens=ctx.accumulated_tokens(),
            timings_ms=ctx.accumulated_timings(),
            metrics={"adapter_is_mock": ctx.adapter_is_mock},
            run_ctx=ctx,
        )

    def _persist_search_or_heldout_result(
        self,
        *,
        ctx: _RunContext,
        gate_res: c6_c7_gates.GateEvalResult,
        base_pipeline_body: dict[str, Any],
        candidate_pipeline: dict[str, Any],
        proposal_sha256: str,
        model_sha: str | None,
        cas_digests: list[str],
        tokens: dict[str, int] | None,
        timings_ms: dict[str, float | None],
        adapter_is_mock: bool,
        heldout_generated: bool,
        extra_metrics: dict[str, Any] | None = None,
    ) -> JobRow:
        """Persist held-out gate outcome (`inconclusive`, `awaiting_review`, or `gates_failed`)."""
        ctx.last_gate_res = gate_res
        ctx.last_rsigma_is_mock = gate_res.rsigma_is_mock
        base_metrics: dict[str, Any] = {
            "adapter_is_mock": adapter_is_mock,
            "rsigma_is_mock": gate_res.rsigma_is_mock,
        }
        if extra_metrics:
            base_metrics.update(extra_metrics)
        deduped_digests = list(dict.fromkeys(cas_digests))

        if gate_res.inconclusive:
            return self._finish_job(
                job=ctx.job,
                to_state="failed",
                reason_code=ReasonCode.INCONCLUSIVE,
                step="gates_inconclusive",
                outcome="failed",
                env_sha=ctx.env_sha,
                bun_sha=ctx.bun_sha,
                model_sha=model_sha,
                cas_digests=deduped_digests,
                tokens=tokens,
                timings_ms=timings_ms,
                metrics={**base_metrics, "overall_pass": False},
                run_ctx=ctx,
            )

        if (
            gate_res.overall_pass
            and gate_res.receipt is not None
            and gate_res.receipt_sha256 is not None
        ):
            if not ctx.is_benchmark:
                _, report_sha = c8_report.render_c8_report(
                    job_id=ctx.job.job_id,
                    base_pipeline=base_pipeline_body,
                    candidate_pipeline=candidate_pipeline,
                    gate_report=gate_res.gate_report,
                    receipt=gate_res.receipt,
                    receipt_sha256=gate_res.receipt_sha256,
                    adapter_is_mock=adapter_is_mock,
                    rsigma_is_mock=gate_res.rsigma_is_mock,
                    reports_dir=self.config.reports_dir,
                    heldout_generated=heldout_generated,
                )
                deduped_digests.append(
                    self.cas.put_json(c8_report.report_binding(gate_res.receipt_sha256, report_sha))
                )
            return self._finish_job(
                job=ctx.job,
                to_state="awaiting_review",
                reason_code=None,
                step="awaiting_review",
                outcome="ok",
                env_sha=ctx.env_sha,
                bun_sha=ctx.bun_sha,
                model_sha=model_sha,
                cas_digests=[
                    *deduped_digests,
                    *([gate_res.inputs_sha256] if gate_res.inputs_sha256 is not None else []),
                    gate_res.receipt_sha256,
                ],
                tokens=tokens,
                timings_ms=timings_ms,
                metrics={**base_metrics, "overall_pass": True},
                receipt_to_record=(gate_res.receipt_sha256, proposal_sha256),
                run_ctx=ctx,
            )

        return self._finish_job(
            job=ctx.job,
            to_state="gates_failed",
            reason_code=ReasonCode.REDOS_RISK if gate_res.redos_timed_out else None,
            step="gates_failed",
            outcome="gates_failed",
            env_sha=ctx.env_sha,
            bun_sha=ctx.bun_sha,
            model_sha=model_sha,
            cas_digests=deduped_digests,
            tokens=tokens,
            timings_ms=timings_ms,
            metrics={**base_metrics, "overall_pass": False},
            run_ctx=ctx,
        )

    def _run_manual_job(
        self,
        *,
        ctx: _RunContext,
        bundle: c2_store.CaseBundle,
        base_pipeline_body: dict[str, Any],
        manual_patch_bytes: bytes | None,
        start_attempt_no: int,
        watchdog: _MemoryWatchdog,
    ) -> JobRow:
        """Execute a manual patch submission through C5 linting and held-out gates."""
        # A queued input can disappear or lose read permission after a successful
        # claim. Read under the worker's cleanup handler so the slot is released.
        failure_step = "manual_patch_missing"
        if manual_patch_bytes is None and ctx.job.mode == "workflow":
            try:
                manual_patch_bytes = _manual_patch_path(self.config, ctx.job.job_id).read_bytes()
            except FileNotFoundError:
                pass
            except OSError:
                failure_step = "manual_patch_unreadable"
        if manual_patch_bytes is None:
            return self._finish_job(
                job=ctx.job,
                to_state="failed",
                reason_code=ReasonCode.DEPENDENCY_ERROR,
                step=failure_step,
                outcome="failed",
                env_sha=ctx.env_sha,
                bun_sha=ctx.bun_sha,
                timings_ms=_build_consistent_timings_ms(
                    ctx.job_t0, c2_ms=ctx.c2_ms, c3_ms=ctx.c3_ms
                ),
                metrics={"adapter_is_mock": ctx.adapter_is_mock},
                run_ctx=ctx,
            )

        attempt_no = start_attempt_no
        ctx.attempts_used = attempt_no
        self.db.charge_attempt(ctx.job.job_id, attempt_no)

        t_c5 = time.perf_counter()
        lint_res = c5_linter.lint_raw_reply(
            manual_patch_bytes,
            job_id=ctx.job.job_id,
            case_id=ctx.job.case_id,
            attempt=attempt_no,
            producer="CLI manual",
            repairer="manual",
            model_id=None,
            request_digest=None,
            base_pipelines={bundle.base_pipeline: base_pipeline_body},
            schemas=self.schemas,
            cas=self.cas,
        )
        ctx.c5_ms = round((time.perf_counter() - t_c5) * 1000.0, 3)

        limit_rc = self._check_limits(watchdog, ctx.deadline)
        if limit_rc is not None:
            return self._finish_limit_exceeded(ctx, limit_rc)

        if not lint_res.ok or lint_res.proposal is None or lint_res.proposal_sha256 is None:
            ctx.c5_failed = True
            rej_code = _extract_c5_reason_code(lint_res)
            rej_digests = [lint_res.rejection_sha256] if lint_res.rejection_sha256 else []
            return self._finish_job(
                job=ctx.job,
                to_state="gates_failed",
                reason_code=rej_code,
                step="c5_rejected",
                outcome="gates_failed",
                env_sha=ctx.env_sha,
                bun_sha=ctx.bun_sha,
                cas_digests=rej_digests,
                timings_ms=_build_consistent_timings_ms(
                    ctx.job_t0,
                    c2_ms=ctx.c2_ms,
                    c3_ms=ctx.c3_ms,
                    c5_ms=ctx.c5_ms,
                ),
                metrics={"adapter_is_mock": ctx.adapter_is_mock, "overall_pass": False},
                run_ctx=ctx,
            )

        self.db.record_proposal(lint_res.proposal_sha256, ctx.job.job_id, attempt_no)
        if lint_res.proposal.get("kind") == "abstain":
            return self._finish_job(
                job=ctx.job,
                to_state="abstained",
                reason_code=None,
                step="abstained",
                outcome="abstained",
                env_sha=ctx.env_sha,
                bun_sha=ctx.bun_sha,
                cas_digests=[lint_res.proposal_sha256],
                timings_ms=_build_consistent_timings_ms(
                    ctx.job_t0,
                    c2_ms=ctx.c2_ms,
                    c3_ms=ctx.c3_ms,
                    c5_ms=ctx.c5_ms,
                ),
                metrics={"adapter_is_mock": ctx.adapter_is_mock},
                run_ctx=ctx,
            )

        if lint_res.candidate_pipelines is None or lint_res.candidate_sha256 is None:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                "C5 passed patch proposal without candidate pipeline",
                http_status=500,
            )
        cand_pipe = lint_res.candidate_pipelines[bundle.base_pipeline]
        return self._evaluate_and_finalize_single(
            ctx=ctx,
            attempt_no=attempt_no,
            bundle=bundle,
            base_pipeline_body=base_pipeline_body,
            proposal=lint_res.proposal,
            proposal_sha256=lint_res.proposal_sha256,
            candidate_pipeline=cand_pipe,
            candidate_sha256=lint_res.candidate_sha256,
            model_sha=None,
            prompt_sha=None,
            adapter_is_mock=self.es_read.meta.is_mock,
            watchdog=watchdog,
        )

    def _finalize_b1_lint_result(
        self,
        *,
        ctx: _RunContext,
        attempt_no: int,
        bundle: c2_store.CaseBundle,
        base_pipeline_body: dict[str, Any],
        b1_res: b1_baseline.B1SearchResult,
        repair_case_sha256: str,
        b1_mock_flag: bool,
        watchdog: _MemoryWatchdog,
    ) -> JobRow:
        """Finalize B1 search lint outcome via reject, abstain, or held-out evaluation."""
        lint_res = b1_res.lint_result
        if not lint_res.ok or lint_res.proposal is None or lint_res.proposal_sha256 is None:
            ctx.c5_failed = True
            rej_rc = (
                _extract_c5_reason_code(lint_res)
                if ctx.is_benchmark and lint_res.rejection
                else None
            )
            return self._finish_job(
                job=ctx.job,
                to_state="gates_failed",
                reason_code=rej_rc,
                step="b1_no_valid_patch",
                outcome="gates_failed",
                env_sha=ctx.env_sha,
                bun_sha=ctx.bun_sha,
                cas_digests=ctx.cas_digests,
                timings_ms=_build_consistent_timings_ms(
                    ctx.job_t0,
                    c2_ms=ctx.c2_ms,
                    c3_ms=ctx.c3_ms,
                    c5_ms=ctx.c5_ms,
                ),
                metrics={
                    "adapter_is_mock": b1_mock_flag,
                    "b1_evaluations": b1_res.evaluations_used,
                    "overall_pass": False,
                },
                run_ctx=ctx,
            )

        ctx.cas_digests.append(lint_res.proposal_sha256)
        self.db.record_proposal(lint_res.proposal_sha256, ctx.job.job_id, attempt_no)
        if lint_res.proposal.get("kind") == "abstain":
            return self._finish_job(
                job=ctx.job,
                to_state="abstained",
                reason_code=None,
                step="abstained",
                outcome="abstained",
                env_sha=ctx.env_sha,
                bun_sha=ctx.bun_sha,
                cas_digests=ctx.cas_digests,
                timings_ms=_build_consistent_timings_ms(
                    ctx.job_t0,
                    c2_ms=ctx.c2_ms,
                    c3_ms=ctx.c3_ms,
                    c5_ms=ctx.c5_ms,
                ),
                metrics={
                    "adapter_is_mock": b1_mock_flag,
                    "b1_evaluations": b1_res.evaluations_used,
                },
                run_ctx=ctx,
            )

        if lint_res.candidate_pipelines is None or lint_res.candidate_sha256 is None:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                "C5 passed patch proposal without candidate pipeline",
                http_status=500,
            )
        cand_pipe = lint_res.candidate_pipelines[bundle.base_pipeline]
        return self._evaluate_and_finalize_single(
            ctx=ctx,
            attempt_no=attempt_no,
            bundle=bundle,
            base_pipeline_body=base_pipeline_body,
            proposal=lint_res.proposal,
            proposal_sha256=lint_res.proposal_sha256,
            candidate_pipeline=cand_pipe,
            candidate_sha256=lint_res.candidate_sha256,
            model_sha=None,
            prompt_sha=None,
            adapter_is_mock=b1_mock_flag,
            watchdog=watchdog,
            extra_cas_digests=[repair_case_sha256],
        )

    def _run_b1_job(
        self,
        *,
        ctx: _RunContext,
        bundle: c2_store.CaseBundle,
        base_pipeline_body: dict[str, Any],
        c3_res: c3_localizer.LocalizationResult,
        system_prompt_text: str,
        model_profile: dict[str, Any],
        start_attempt_no: int,
        watchdog: _MemoryWatchdog,
    ) -> JobRow:
        """Execute deterministic B1 v1 search and single held-out gate evaluation."""
        b1_mock_flag = ctx.adapter_is_mock if ctx.is_benchmark else self.es_read.meta.is_mock
        max_input_tokens = int(model_profile.get("max_input_tokens", 14336))
        offline_tok = OfflineTokenizerAdapter()
        built = repair_case.build_and_check_budget(
            job_id=ctx.job.job_id,
            bundle=cast(Any, bundle),
            base_pipeline_body=base_pipeline_body,
            suspects=c3_res.suspects,
            hints=c3_res.hints,
            system_prompt_text=system_prompt_text,
            llm=offline_tok,
            max_input_tokens=max_input_tokens,
            schemas=self.schemas,
            cas=self.cas,
            config=self.config,
            attempt_no=start_attempt_no,
            raise_on_exceeded=False,
        )
        ctx.cas_digests.append(built.repair_case_sha256)
        attempt_no = start_attempt_no
        ctx.attempts_used = attempt_no
        self.db.charge_attempt(ctx.job.job_id, attempt_no)

        remaining_s = max(0.0, ctx.deadline - time.perf_counter())
        try:
            b1_res = b1_baseline.run_b1_search(
                job_id=ctx.job.job_id,
                attempt_no=attempt_no,
                bundle=bundle,
                repair_case=built.repair_case,
                base_pipeline_body=base_pipeline_body,
                es_read=self.es_read,
                rsigma=self.rsigma,
                schemas=self.schemas,
                cas=self.cas,
                config=self.config,
                max_evals=200,
                deadline_monotonic=time.monotonic() + remaining_s,
                cancel_check=watchdog.check_or_raise,
            )
        except WorkbenchError as exc:
            if exc.reason_code == ReasonCode.MEMORY_CEILING:
                return self._finish_limit_exceeded(ctx, ReasonCode.MEMORY_CEILING)
            return self._finish_job(
                job=ctx.job,
                to_state="failed",
                reason_code=_resolve_failed_reason_code(exc),
                step="b1_failed",
                outcome="failed",
                env_sha=ctx.env_sha,
                bun_sha=ctx.bun_sha,
                cas_digests=ctx.cas_digests,
                timings_ms=_build_consistent_timings_ms(
                    ctx.job_t0, c2_ms=ctx.c2_ms, c3_ms=ctx.c3_ms
                ),
                metrics={"adapter_is_mock": b1_mock_flag},
                run_ctx=ctx,
            )

        ctx.b1_evals_used = b1_res.evaluations_used
        ctx.c5_ms = round(b1_res.elapsed_ms, 3)

        limit_rc = self._check_limits(watchdog, ctx.deadline)
        if limit_rc is not None:
            return self._finish_limit_exceeded(ctx, limit_rc)

        return self._finalize_b1_lint_result(
            ctx=ctx,
            attempt_no=attempt_no,
            bundle=bundle,
            base_pipeline_body=base_pipeline_body,
            b1_res=b1_res,
            repair_case_sha256=built.repair_case_sha256,
            b1_mock_flag=b1_mock_flag,
            watchdog=watchdog,
        )

    def _prepare_c4_attempt(
        self,
        *,
        ctx: _RunContext,
        bundle: c2_store.CaseBundle,
        base_pipeline_body: dict[str, Any],
        c3_res: c3_localizer.LocalizationResult,
        system_prompt_text: str,
        max_input_tokens: int,
        prior_feedback: list[tuple[str, str]] | None,
        attempt_no: int,
    ) -> tuple[repair_case.BuiltRepairCase | None, JobRow | None]:
        """Build RepairCase, enforce pre-charge token budget, and charge the attempt."""
        try:
            built = repair_case.build_and_check_budget(
                job_id=ctx.job.job_id,
                bundle=cast(Any, bundle),
                base_pipeline_body=base_pipeline_body,
                suspects=c3_res.suspects,
                hints=list(c3_res.hints),
                attempt_hints=ctx.attempt_hints,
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
            return (
                None,
                self._finish_job(
                    job=ctx.job,
                    to_state="failed",
                    reason_code=_resolve_failed_reason_code(exc),
                    step="tokenize_failed",
                    outcome="failed",
                    env_sha=ctx.env_sha,
                    bun_sha=ctx.bun_sha,
                    model_sha=ctx.last_model_sha,
                    cas_digests=ctx.cas_digests,
                    tokens=ctx.accumulated_tokens(),
                    timings_ms=ctx.accumulated_timings(),
                    metrics={"adapter_is_mock": ctx.adapter_is_mock},
                    run_ctx=ctx,
                ),
            )

        ctx.cas_digests.append(built.repair_case_sha256)
        if not built.within_budget:
            # Strictly pre-charge: ZERO attempt row inserted for this attempt,
            # while preserving all accumulated telemetry/digests from prior attempts.
            return (
                None,
                self._finish_job(
                    job=ctx.job,
                    to_state="failed",
                    reason_code=ReasonCode.CASE_TOO_LONG,
                    step="case_too_long",
                    outcome="failed",
                    env_sha=ctx.env_sha,
                    bun_sha=ctx.bun_sha,
                    model_sha=ctx.last_model_sha,
                    cas_digests=ctx.cas_digests,
                    tokens=ctx.accumulated_tokens(),
                    timings_ms=ctx.accumulated_timings(),
                    metrics={
                        "adapter_is_mock": ctx.adapter_is_mock,
                        "input_tokens": built.input_tokens,
                        "max_input_tokens": built.max_input_tokens,
                    },
                    run_ctx=ctx,
                ),
            )

        try:
            self.db.charge_attempt(ctx.job.job_id, attempt_no)
        except WorkbenchError as exc:
            if exc.reason_code in (ReasonCode.SESSION_LOCKED, ReasonCode.REFUSE_RUN):
                raise
            if exc.reason_code != ReasonCode.ILLEGAL_TRANSITION:
                raise
            return (
                None,
                self._finish_job(
                    job=ctx.job,
                    to_state="gates_failed",
                    reason_code=None,
                    step="attempt_cap_reached",
                    outcome="gates_failed",
                    env_sha=ctx.env_sha,
                    bun_sha=ctx.bun_sha,
                    model_sha=ctx.last_model_sha,
                    cas_digests=ctx.cas_digests,
                    tokens=ctx.accumulated_tokens(),
                    timings_ms=ctx.accumulated_timings(),
                    metrics={"adapter_is_mock": ctx.adapter_is_mock, "overall_pass": False},
                    run_ctx=ctx,
                ),
            )

        ctx.attempts_used = attempt_no
        return (built, None)

    def _invoke_c4_attempt(
        self,
        *,
        ctx: _RunContext,
        built: repair_case.BuiltRepairCase,
        attempt_no: int,
        prior_feedback: list[tuple[str, str]] | None,
        model_profile: dict[str, Any],
        default_prompt_sha: str,
        watchdog: _MemoryWatchdog,
    ) -> tuple[c4_adapter.C4CallOutcome | None, JobRow | None]:
        """Invoke C4 LLM proposer, route OVERSIZE into C5 sentinel, and enforce limits."""
        try:
            c4_out = c4_adapter.invoke_c4(
                repair_case=built.repair_case,
                attempt_no=attempt_no,
                prior_feedback=prior_feedback,
                llm=self.llm,
                schemas=self.schemas,
                config=self.config,
                model_profile=model_profile,
                cancel_event=watchdog.breached_event,
                job_time_left_s=ctx.deadline - time.perf_counter(),
            )
        except WorkbenchError as exc:
            if exc.reason_code == ReasonCode.OVERSIZE:
                c4_out = _make_oversize_c4_outcome(exc, built, model_profile, default_prompt_sha)
            elif exc.reason_code in (ReasonCode.MEMORY_CEILING, ReasonCode.JOB_BUDGET):
                return (None, self._finish_limit_exceeded(ctx, exc.reason_code))
            else:
                return (
                    None,
                    self._finish_job(
                        job=ctx.job,
                        to_state="failed",
                        reason_code=_resolve_failed_reason_code(exc),
                        step="c4_call_failed",
                        outcome="failed",
                        env_sha=ctx.env_sha,
                        bun_sha=ctx.bun_sha,
                        model_sha=ctx.last_model_sha,
                        cas_digests=ctx.cas_digests,
                        tokens=ctx.accumulated_tokens(),
                        timings_ms=ctx.accumulated_timings(),
                        metrics={"adapter_is_mock": ctx.adapter_is_mock},
                        run_ctx=ctx,
                    ),
                )

        ctx.any_llm_attempt = True
        ctx.last_model_sha = c4_out.model_sha256
        comp = c4_out.completion
        ctx.c4_prefill_ms = _add_opt_ms(ctx.c4_prefill_ms, float(comp.prefill_ms))
        ctx.c4_decode_ms = _add_opt_ms(ctx.c4_decode_ms, float(comp.decode_ms))
        ctx.prompt_tokens += int(comp.prompt_tokens)
        ctx.completion_tokens += int(comp.completion_tokens)
        ctx.total_tokens += int(comp.total_tokens)

        limit_rc = self._check_limits(watchdog, ctx.deadline)
        if limit_rc is not None:
            return (None, self._finish_limit_exceeded(ctx, limit_rc))
        return (c4_out, None)

    def _log_c4_search_failure_and_feedback(
        self,
        *,
        ctx: _RunContext,
        search_res: c6_c7_gates.GateEvalResult,
        proposal_sha256: str,
        c4_out: c4_adapter.C4CallOutcome,
        built: repair_case.BuiltRepairCase,
        attempt_no: int,
        attempt_c5_ms: float,
    ) -> list[tuple[str, str]]:
        """Log failed C4 search-pass telemetry and build sanitized retry feedback."""
        comp = c4_out.completion
        tokens_obj = {
            "prompt_tokens": int(comp.prompt_tokens),
            "completion_tokens": int(comp.completion_tokens),
            "total_tokens": int(comp.total_tokens),
        }
        ttft_ms = round(float(comp.prefill_ms), 3)
        itl_ms = round(float(comp.decode_ms) / max(1, int(comp.completion_tokens)), 3)
        step_rc = ReasonCode.REDOS_RISK if search_res.redos_timed_out else None
        search_timings = _build_consistent_timings_ms(
            ctx.job_t0,
            c2_ms=ctx.c2_ms,
            c3_ms=ctx.c3_ms,
            c4_prefill_ms=comp.prefill_ms,
            c4_decode_ms=comp.decode_ms,
            c5_ms=attempt_c5_ms,
            c6_sim_ms=search_res.timings_ms.get("c6_sim_ms"),
            c6_g5_ms=search_res.timings_ms.get("c6_g5_ms"),
            c6_rsigma_ms=search_res.timings_ms.get("c6_rsigma_ms"),
        )
        self._log_step(
            ctx=ctx,
            step="gates_failed_attempt",
            outcome="gates_failed",
            reason_code=step_rc,
            model_sha=c4_out.model_sha256,
            cas_digests=[
                built.repair_case_sha256,
                proposal_sha256,
                search_res.replay_report_sha256,
                search_res.gate_report_sha256,
            ],
            tokens=tokens_obj,
            timings_ms=search_timings,
            metrics={
                "adapter_is_mock": ctx.adapter_is_mock,
                "rsigma_is_mock": search_res.rsigma_is_mock,
                "attempt_no": attempt_no,
                "ttft_ms": ttft_ms,
                "itl_ms": itl_ms,
                "overall_pass": False,
            },
        )
        if search_res.redos_timed_out:
            return [(ReasonCode.REDOS_RISK.value, "/ops/0")]
        failed_gates = [
            (f"gate_{gk}_failed", f"/gates/{gk}")
            for gk, gval in search_res.gate_report.get("gates", {}).items()
            if isinstance(gval, dict) and gval.get("status") == "False"
        ]
        return failed_gates or [("schema_violation", "/ops/0")]

    def _run_c4_search_pass(
        self,
        *,
        ctx: _RunContext,
        bundle: c2_store.CaseBundle,
        proposal: dict[str, Any],
        proposal_sha256: str,
        cand_pipe: dict[str, Any],
        candidate_sha256: str,
        c4_out: c4_adapter.C4CallOutcome,
        built: repair_case.BuiltRepairCase,
        attempt_no: int,
        attempt_c5_ms: float,
        default_prompt_sha: str,
        watchdog: _MemoryWatchdog,
    ) -> tuple[_C4Winner | None, list[tuple[str, str]] | None, JobRow | None]:
        """Evaluate `search_pass` inside the C4 retry loop with zero held-out feedback leak."""
        try:
            search_res = c6_c7_gates.evaluate_candidate(
                job_id=ctx.job.job_id,
                attempt_no=attempt_no,
                method="c4",
                scope="search_pass",
                bundle=bundle,
                proposal=proposal,
                proposal_sha256=proposal_sha256,
                candidate_pipeline=cand_pipe,
                candidate_sha256=candidate_sha256,
                es_read=self.es_read,
                rsigma=self.rsigma,
                schemas=self.schemas,
                cas=self.cas,
                config=self.config,
                model_sha256=c4_out.model_sha256,
                prompt_sha256=c4_out.prompt_sha256 or default_prompt_sha,
                environment_sha256=ctx.env_sha,
                bundle_sha256=ctx.bun_sha,
            )
        except WorkbenchError as exc:
            return (
                None,
                None,
                self._finish_job(
                    job=ctx.job,
                    to_state="failed",
                    reason_code=_resolve_failed_reason_code(exc),
                    step="c6_dependency_error",
                    outcome="failed",
                    env_sha=ctx.env_sha,
                    bun_sha=ctx.bun_sha,
                    model_sha=c4_out.model_sha256,
                    cas_digests=ctx.cas_digests,
                    tokens=ctx.accumulated_tokens(),
                    timings_ms=ctx.accumulated_timings(),
                    metrics={"adapter_is_mock": ctx.adapter_is_mock},
                    run_ctx=ctx,
                ),
            )

        ctx.last_gate_res = search_res
        ctx.last_rsigma_is_mock = search_res.rsigma_is_mock
        ctx.last_redos_timed_out = search_res.redos_timed_out
        ctx.c6_sim_ms = _add_opt_ms(ctx.c6_sim_ms, search_res.timings_ms.get("c6_sim_ms"))
        ctx.c6_g5_ms = _add_opt_ms(ctx.c6_g5_ms, search_res.timings_ms.get("c6_g5_ms"))
        ctx.c6_rsigma_ms = _add_opt_ms(ctx.c6_rsigma_ms, search_res.timings_ms.get("c6_rsigma_ms"))
        ctx.cas_digests.extend([search_res.replay_report_sha256, search_res.gate_report_sha256])

        limit_rc = self._check_limits(watchdog, ctx.deadline)
        if limit_rc is not None:
            return (None, None, self._finish_limit_exceeded(ctx, limit_rc))

        if search_res.inconclusive:
            return (
                None,
                None,
                self._finish_job(
                    job=ctx.job,
                    to_state="failed",
                    reason_code=ReasonCode.INCONCLUSIVE,
                    step="gates_inconclusive",
                    outcome="failed",
                    env_sha=ctx.env_sha,
                    bun_sha=ctx.bun_sha,
                    model_sha=c4_out.model_sha256,
                    cas_digests=ctx.cas_digests,
                    tokens=ctx.accumulated_tokens(),
                    timings_ms=ctx.accumulated_timings(),
                    metrics={"adapter_is_mock": ctx.adapter_is_mock, "overall_pass": False},
                    run_ctx=ctx,
                ),
            )

        if search_res.overall_pass:
            winner = _C4Winner(
                attempt_no=attempt_no,
                proposal=proposal,
                proposal_sha256=proposal_sha256,
                candidate_pipeline=cand_pipe,
                candidate_sha256=candidate_sha256,
                c4_out=c4_out,
                repair_case_sha256=built.repair_case_sha256,
            )
            return (winner, None, None)

        if "attempt_results" in self.config.c4_context:
            # Shown lines only: this is the search pass, held-out lines are never replayed here.
            ctx.attempt_hints = repair_case.attempt_result_hints(
                attempt_no,
                search_res.replay_report,
                list(bundle.shown_failing),
                unchanged=candidate_sha256 == bundle.base_sha256,
                ops=list(proposal.get("ops") or []),
                old_expected={
                    str(ev["event_id"]): expected
                    for ev in bundle.old_events
                    if (expected := c6_c7_gates.resolve_event_expected(ev, bundle.oracle))
                },
            )
        next_feedback = self._log_c4_search_failure_and_feedback(
            ctx=ctx,
            search_res=search_res,
            proposal_sha256=proposal_sha256,
            c4_out=c4_out,
            built=built,
            attempt_no=attempt_no,
            attempt_c5_ms=attempt_c5_ms,
        )
        return (None, next_feedback, None)

    def _finalize_c4_winner(
        self,
        *,
        ctx: _RunContext,
        bundle: c2_store.CaseBundle,
        base_pipeline_body: dict[str, Any],
        winner: _C4Winner,
        default_prompt_sha: str,
        watchdog: _MemoryWatchdog,
    ) -> JobRow:
        """Evaluate held-out gates ONCE on the search-pass winner and persist result."""
        try:
            held_res = c6_c7_gates.evaluate_candidate(
                job_id=ctx.job.job_id,
                attempt_no=winner.attempt_no,
                method="c4",
                scope="held_out",
                bundle=bundle,
                proposal=winner.proposal,
                proposal_sha256=winner.proposal_sha256,
                candidate_pipeline=winner.candidate_pipeline,
                candidate_sha256=winner.candidate_sha256,
                es_read=self.es_read,
                rsigma=self.rsigma,
                schemas=self.schemas,
                cas=self.cas,
                config=self.config,
                model_sha256=winner.c4_out.model_sha256,
                prompt_sha256=winner.c4_out.prompt_sha256 or default_prompt_sha,
                environment_sha256=ctx.env_sha,
                bundle_sha256=ctx.bun_sha,
            )
        except WorkbenchError as exc:
            return self._finish_job(
                job=ctx.job,
                to_state="failed",
                reason_code=_resolve_failed_reason_code(exc),
                step="c6_dependency_error",
                outcome="failed",
                env_sha=ctx.env_sha,
                bun_sha=ctx.bun_sha,
                model_sha=winner.c4_out.model_sha256,
                cas_digests=ctx.cas_digests,
                tokens=ctx.accumulated_tokens(),
                timings_ms=ctx.accumulated_timings(),
                metrics={"adapter_is_mock": ctx.adapter_is_mock},
                run_ctx=ctx,
            )

        ctx.c6_sim_ms = _add_opt_ms(ctx.c6_sim_ms, held_res.timings_ms.get("c6_sim_ms"))
        ctx.c6_g5_ms = _add_opt_ms(ctx.c6_g5_ms, held_res.timings_ms.get("c6_g5_ms"))
        ctx.c6_rsigma_ms = _add_opt_ms(ctx.c6_rsigma_ms, held_res.timings_ms.get("c6_rsigma_ms"))
        ctx.cas_digests.extend([held_res.replay_report_sha256, held_res.gate_report_sha256])

        limit_rc = self._check_limits(watchdog, ctx.deadline)
        if limit_rc is not None:
            return self._finish_limit_exceeded(ctx, limit_rc)

        return self._persist_search_or_heldout_result(
            ctx=ctx,
            gate_res=held_res,
            base_pipeline_body=base_pipeline_body,
            candidate_pipeline=winner.candidate_pipeline,
            proposal_sha256=winner.proposal_sha256,
            model_sha=winner.c4_out.model_sha256,
            cas_digests=ctx.cas_digests,
            tokens=ctx.accumulated_tokens(),
            timings_ms=ctx.accumulated_timings(),
            adapter_is_mock=ctx.adapter_is_mock,
            heldout_generated=bundle.seeded_variants_used,
            extra_metrics={
                "attempt_no": winner.attempt_no,
                "ttft_ms": ctx.ttft_ms(),
                "itl_ms": ctx.itl_ms(),
            },
        )

    def _record_c4_c5_rejection(
        self,
        *,
        ctx: _RunContext,
        lint_res: c5_linter.C5LintResult,
        c4_out: c4_adapter.C4CallOutcome,
        built: repair_case.BuiltRepairCase,
        attempt_no: int,
        attempt_c5_ms: float,
    ) -> list[tuple[str, str]]:
        """Record a C5 rejection on a C4 attempt and return sanitized retry feedback."""
        ctx.c5_failed = True
        rej_code = _extract_c5_reason_code(lint_res)
        ctx.last_c5_reason_code = rej_code
        rej_digests = [built.repair_case_sha256]
        if lint_res.rejection_sha256:
            rej_digests.append(lint_res.rejection_sha256)
            ctx.cas_digests.append(lint_res.rejection_sha256)
        comp = c4_out.completion
        self._log_step(
            ctx=ctx,
            step="c5_rejected",
            outcome="rejected",
            reason_code=rej_code,
            model_sha=c4_out.model_sha256,
            cas_digests=rej_digests,
            tokens={
                "prompt_tokens": int(comp.prompt_tokens),
                "completion_tokens": int(comp.completion_tokens),
                "total_tokens": int(comp.total_tokens),
            },
            timings_ms=_build_consistent_timings_ms(
                ctx.job_t0,
                c2_ms=ctx.c2_ms,
                c3_ms=ctx.c3_ms,
                c4_prefill_ms=comp.prefill_ms,
                c4_decode_ms=comp.decode_ms,
                c5_ms=attempt_c5_ms,
            ),
            metrics={
                "adapter_is_mock": ctx.adapter_is_mock,
                "attempt_no": attempt_no,
                "ttft_ms": round(float(comp.prefill_ms), 3),
                "itl_ms": round(float(comp.decode_ms) / max(1, int(comp.completion_tokens)), 3),
                "overall_pass": False,
            },
        )
        return list(lint_res.retry_feedback)

    def _finish_c4_abstain(
        self,
        *,
        ctx: _RunContext,
        c4_out: c4_adapter.C4CallOutcome,
        attempt_no: int,
    ) -> JobRow:
        """Finalize a C4 job when the proposer submits a valid `abstain` proposal."""
        comp = c4_out.completion
        return self._finish_job(
            job=ctx.job,
            to_state="abstained",
            reason_code=None,
            step="abstained",
            outcome="abstained",
            env_sha=ctx.env_sha,
            bun_sha=ctx.bun_sha,
            model_sha=c4_out.model_sha256,
            cas_digests=ctx.cas_digests,
            tokens=ctx.accumulated_tokens(),
            timings_ms=ctx.accumulated_timings(),
            metrics={
                "adapter_is_mock": ctx.adapter_is_mock,
                "attempt_no": attempt_no,
                "ttft_ms": round(float(comp.prefill_ms), 3),
                "itl_ms": round(
                    float(comp.decode_ms) / max(1, int(comp.completion_tokens)), 3
                ),
            },
            run_ctx=ctx,
        )

    def _finish_c4_exhausted(self, ctx: _RunContext) -> JobRow:
        """Finalize a C4 job as `gates_failed` after all retry attempts are exhausted."""
        exhausted_rc: ReasonCode | None = None
        if ctx.last_redos_timed_out:
            exhausted_rc = ReasonCode.REDOS_RISK
        elif ctx.is_benchmark and ctx.c5_failed and ctx.last_gate_res is None:
            exhausted_rc = ctx.last_c5_reason_code

        return self._finish_job(
            job=ctx.job,
            to_state="gates_failed",
            reason_code=exhausted_rc,
            step="gates_failed",
            outcome="gates_failed",
            env_sha=ctx.env_sha,
            bun_sha=ctx.bun_sha,
            model_sha=ctx.last_model_sha,
            cas_digests=ctx.cas_digests,
            tokens=ctx.accumulated_tokens(),
            timings_ms=ctx.accumulated_timings(),
            metrics={
                "adapter_is_mock": ctx.adapter_is_mock,
                "rsigma_is_mock": ctx.last_rsigma_is_mock,
                "ttft_ms": ctx.ttft_ms(),
                "itl_ms": ctx.itl_ms(),
                "overall_pass": False,
            },
            run_ctx=ctx,
        )

    def _execute_single_c4_attempt(
        self,
        *,
        ctx: _RunContext,
        bundle: c2_store.CaseBundle,
        base_pipeline_body: dict[str, Any],
        c3_res: c3_localizer.LocalizationResult,
        system_prompt_text: str,
        default_prompt_sha: str,
        model_profile: dict[str, Any],
        max_input_tokens: int,
        attempt_no: int,
        prior_feedback: list[tuple[str, str]] | None,
        watchdog: _MemoryWatchdog,
    ) -> tuple[_C4Winner | None, list[tuple[str, str]] | None, JobRow | None]:
        """Run one C4 prepare -> propose -> lint -> search_pass attempt iteration."""
        limit_rc = self._check_limits(watchdog, ctx.deadline)
        if limit_rc is not None:
            return (None, None, self._finish_limit_exceeded(ctx, limit_rc))

        built, prep_done = self._prepare_c4_attempt(
            ctx=ctx,
            bundle=bundle,
            base_pipeline_body=base_pipeline_body,
            c3_res=c3_res,
            system_prompt_text=system_prompt_text,
            max_input_tokens=max_input_tokens,
            prior_feedback=prior_feedback,
            attempt_no=attempt_no,
        )
        if prep_done is not None:
            return (None, None, prep_done)
        if built is None:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "RepairCase preparation returned empty result",
                http_status=500,
            )

        c4_out, call_done = self._invoke_c4_attempt(
            ctx=ctx,
            built=built,
            attempt_no=attempt_no,
            prior_feedback=prior_feedback,
            model_profile=model_profile,
            default_prompt_sha=default_prompt_sha,
            watchdog=watchdog,
        )
        if call_done is not None:
            return (None, None, call_done)
        if c4_out is None:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "C4 attempt returned empty result",
                http_status=500,
            )

        t_c5 = time.perf_counter()
        lint_res = c5_linter.lint_raw_reply(
            c4_out.raw_bytes,
            job_id=ctx.job.job_id,
            case_id=ctx.job.case_id,
            attempt=attempt_no,
            producer="C4 Proposer",
            repairer="c4",
            model_id=c4_out.model_id,
            request_digest=c4_out.request_digest,
            base_pipelines={bundle.base_pipeline: base_pipeline_body},
            schemas=self.schemas,
            cas=self.cas,
        )
        attempt_c5_ms = round((time.perf_counter() - t_c5) * 1000.0, 3)
        ctx.c5_ms = round(ctx.c5_ms + attempt_c5_ms, 3)

        if not lint_res.ok or lint_res.proposal is None or lint_res.proposal_sha256 is None:
            if "attempt_results" in self.config.c4_context:
                ctx.attempt_hints = repair_case.linter_refusal_hints(
                    attempt_no,
                    list((lint_res.rejection or {}).get("findings") or []),
                    c4_out.raw_bytes,
                )
            next_fb = self._record_c4_c5_rejection(
                ctx=ctx,
                lint_res=lint_res,
                c4_out=c4_out,
                built=built,
                attempt_no=attempt_no,
                attempt_c5_ms=attempt_c5_ms,
            )
            return (None, next_fb, None)

        ctx.cas_digests.append(lint_res.proposal_sha256)
        self.db.record_proposal(lint_res.proposal_sha256, ctx.job.job_id, attempt_no)

        if lint_res.proposal.get("kind") == "abstain":
            abstain_job = self._finish_c4_abstain(
                ctx=ctx,
                c4_out=c4_out,
                attempt_no=attempt_no,
            )
            return (None, None, abstain_job)

        if lint_res.candidate_pipelines is None or lint_res.candidate_sha256 is None:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                "C5 passed patch proposal without candidate pipeline",
                http_status=500,
            )
        cand_pipe = lint_res.candidate_pipelines[bundle.base_pipeline]
        return self._run_c4_search_pass(
            ctx=ctx,
            bundle=bundle,
            proposal=lint_res.proposal,
            proposal_sha256=lint_res.proposal_sha256,
            cand_pipe=cand_pipe,
            candidate_sha256=lint_res.candidate_sha256,
            c4_out=c4_out,
            built=built,
            attempt_no=attempt_no,
            attempt_c5_ms=attempt_c5_ms,
            default_prompt_sha=default_prompt_sha,
            watchdog=watchdog,
        )

    def _run_c4_job(
        self,
        *,
        ctx: _RunContext,
        bundle: c2_store.CaseBundle,
        base_pipeline_body: dict[str, Any],
        c3_res: c3_localizer.LocalizationResult,
        system_prompt_text: str,
        default_prompt_sha: str,
        model_profile: dict[str, Any],
        start_attempt_no: int,
        watchdog: _MemoryWatchdog,
    ) -> JobRow:
        """Execute up to 3 C4 attempts (or 1 under `ablation_disable_retry`) and held-out gates."""
        prior_feedback: list[tuple[str, str]] | None = None
        max_input_tokens = int(model_profile.get("max_input_tokens", 14336))
        max_attempt_no = start_attempt_no if self.ablation_disable_retry else 3
        winning_candidate: _C4Winner | None = None

        for attempt_no in range(start_attempt_no, max_attempt_no + 1):
            winner, next_feedback, done_job = self._execute_single_c4_attempt(
                ctx=ctx,
                bundle=bundle,
                base_pipeline_body=base_pipeline_body,
                c3_res=c3_res,
                system_prompt_text=system_prompt_text,
                default_prompt_sha=default_prompt_sha,
                model_profile=model_profile,
                max_input_tokens=max_input_tokens,
                attempt_no=attempt_no,
                prior_feedback=prior_feedback,
                watchdog=watchdog,
            )
            if done_job is not None:
                return done_job
            if winner is not None:
                winning_candidate = winner
                break
            prior_feedback = next_feedback

        if winning_candidate is not None:
            return self._finalize_c4_winner(
                ctx=ctx,
                bundle=bundle,
                base_pipeline_body=base_pipeline_body,
                winner=winning_candidate,
                default_prompt_sha=default_prompt_sha,
                watchdog=watchdog,
            )

        return self._finish_c4_exhausted(ctx)

    def _resolve_case_and_base_pipeline(
        self,
        ctx: _RunContext,
    ) -> tuple[c2_store.CaseBundle | None, dict[str, Any] | None, JobRow | None]:
        """Load CaseBundle (C2) and base pipeline body from override, CAS, or eval-es."""
        if ctx.bundle_override is not None and ctx.base_pipeline_override is not None:
            return (ctx.bundle_override, ctx.base_pipeline_override, None)

        t_c2 = time.perf_counter()
        try:
            bundle = c2_store.load_case_bundle(ctx.job.case_id, self.config.cases_dir)
        except WorkbenchError:
            return (
                None,
                None,
                self._finish_job(
                    job=ctx.job,
                    to_state="failed",
                    reason_code=ReasonCode.DEPENDENCY_ERROR,
                    step="c2_load_failed",
                    outcome="failed",
                    env_sha=ctx.env_sha,
                    bun_sha=ctx.bun_sha,
                    timings_ms=_build_consistent_timings_ms(ctx.job_t0),
                    metrics={"adapter_is_mock": ctx.adapter_is_mock},
                    run_ctx=ctx,
                ),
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
                return (
                    None,
                    None,
                    self._finish_job(
                        job=ctx.job,
                        to_state="failed",
                        reason_code=ReasonCode.DEPENDENCY_ERROR,
                        step="base_pipeline_load_failed",
                        outcome="failed",
                        env_sha=ctx.env_sha,
                        bun_sha=ctx.bun_sha,
                        timings_ms=_build_consistent_timings_ms(ctx.job_t0),
                        metrics={"adapter_is_mock": ctx.adapter_is_mock},
                        run_ctx=ctx,
                    ),
                )
        ctx.c2_ms = round((time.perf_counter() - t_c2) * 1000.0, 3)
        return (bundle, base_pipeline_body, None)

    def _run_localization(
        self,
        ctx: _RunContext,
        bundle: c2_store.CaseBundle,
        base_pipeline_body: dict[str, Any],
    ) -> tuple[c3_localizer.LocalizationResult | None, JobRow | None]:
        """Run C3 suspect localization, or emit blind `/processors/0` under `c4_no_c3`."""
        if self.ablation_disable_c3:
            ctx.c3_ms = 0.0
            return (
                c3_localizer.LocalizationResult(
                    suspects=[
                        {
                            "rank": 1,
                            "pointer": "/processors/0",
                            "divergence_kind": "pipeline_error",
                        }
                    ],
                    hints=[],
                    elapsed_ms=0.0,
                ),
                None,
            )

        raw_crit = (
            bundle.oracle.get("critical_fields") if isinstance(bundle.oracle, dict) else None
        )
        crit_fields = [str(f) for f in raw_crit] if isinstance(raw_crit, list) else None
        try:
            c3_res = c3_localizer.localize_suspects(
                pipeline=base_pipeline_body,
                shown_failing=bundle.shown_failing,
                es_read=self.es_read,
                critical_fields=crit_fields,
            )
        except WorkbenchError as exc:
            return (
                None,
                self._finish_job(
                    job=ctx.job,
                    to_state="failed",
                    reason_code=_resolve_failed_reason_code(exc),
                    step="c3_failed",
                    outcome="failed",
                    env_sha=ctx.env_sha,
                    bun_sha=ctx.bun_sha,
                    timings_ms=_build_consistent_timings_ms(ctx.job_t0, c2_ms=ctx.c2_ms),
                    metrics={"adapter_is_mock": ctx.adapter_is_mock},
                    run_ctx=ctx,
                ),
            )
        ctx.c3_ms = round(float(c3_res.elapsed_ms), 3)
        return (c3_res, None)

    def _handle_worker_exception(self, ctx: _RunContext, exc: Exception) -> JobRow:
        """Fail-safe cleanup ensuring no claimed job ever remains stranded in `running`."""
        if isinstance(exc, WorkbenchError) and exc.reason_code in (
            ReasonCode.SESSION_LOCKED,
            ReasonCode.REFUSE_RUN,
        ):
            logger.error(
                "Worker aborting job=%s due to storage/lock error reason=%s",
                ctx.job.job_id,
                exc.reason_code.value,
            )
            with suppress(WorkbenchError, OSError):
                cur_job = self.db.get_job(ctx.job.job_id)
                if cur_job is not None and cur_job.state == "running":
                    self._finish_job(
                        job=cur_job,
                        to_state="failed",
                        reason_code=ReasonCode.INTERRUPTED,
                        step="worker_storage_error",
                        outcome="failed",
                        env_sha=ctx.env_sha,
                        bun_sha=ctx.bun_sha,
                        timings_ms=_build_consistent_timings_ms(ctx.job_t0),
                        metrics={"adapter_is_mock": ctx.adapter_is_mock},
                        run_ctx=ctx,
                    )
            raise exc

        fail_rc = (
            _resolve_failed_reason_code(exc)
            if isinstance(exc, WorkbenchError)
            else ReasonCode.DEPENDENCY_ERROR
        )
        logger.error(
            "Worker caught unexpected %s for job=%s reason=%s",
            exc.__class__.__name__,
            ctx.job.job_id,
            fail_rc.value,
        )
        cur_job = self.db.get_job(ctx.job.job_id)
        if cur_job is not None and cur_job.state == "running":
            return self._finish_job(
                job=cur_job,
                to_state="failed",
                reason_code=fail_rc,
                step="worker_unexpected_error",
                outcome="failed",
                env_sha=ctx.env_sha,
                bun_sha=ctx.bun_sha,
                model_sha=ctx.last_model_sha,
                cas_digests=ctx.cas_digests,
                tokens=ctx.accumulated_tokens(),
                timings_ms=ctx.accumulated_timings(),
                metrics={"adapter_is_mock": ctx.adapter_is_mock},
                run_ctx=ctx,
            )
        raise exc

    def _execute_claimed_job(
        self,
        job: JobRow,
        *,
        manual_patch_bytes: bytes | None,
        start_attempt_no: int,
        run_ctx: _RunContext | None = None,
    ) -> JobRow:
        """Execute an already-claimed `running` job under the async NFR-3 memory watchdog."""
        if run_ctx is None:
            job_t0 = time.perf_counter()
            ctx = _RunContext(
                job=job,
                env_sha=ZERO_SHA256_PREFIXED,
                bun_sha=ZERO_SHA256_PREFIXED,
                job_t0=job_t0,
                deadline=job_t0 + float(self.config.job_budget_s),
                adapter_is_mock=bool(self.es_read.meta.is_mock or self.llm.meta.is_mock),
            )
        else:
            ctx = run_ctx

        with _MemoryWatchdog(
            sampler=self._memory_sampler,
            require_host_sample=self.config.adapter_mode == "live",
            ceiling_bytes=self.config.memory_ceiling_bytes,
            poll_interval_s=self._watchdog_interval_s,
            job_id=job.job_id,
        ) as watchdog:
            try:
                if ctx.env_sha == ZERO_SHA256_PREFIXED and not ctx.is_benchmark:
                    ctx.env_sha = c6_c7_gates.resolve_environment_sha256(self.config)
                if ctx.bun_sha == ZERO_SHA256_PREFIXED and not ctx.is_benchmark:
                    ctx.bun_sha = c6_c7_gates.compute_bundle_sha256(self.config, self.schemas)

                limit_rc = self._check_limits(watchdog, ctx.deadline)
                if limit_rc is not None:
                    return self._finish_limit_exceeded(ctx, limit_rc)

                bundle, base_pipeline_body, c2_done = self._resolve_case_and_base_pipeline(ctx)
                if c2_done is not None:
                    return c2_done
                if bundle is None or base_pipeline_body is None:
                    raise WorkbenchError(
                        ReasonCode.DEPENDENCY_ERROR,
                        "Case bundle resolution returned empty result",
                        http_status=500,
                    )

                c3_res, c3_done = self._run_localization(ctx, bundle, base_pipeline_body)
                if c3_done is not None:
                    return c3_done
                if c3_res is None:
                    raise WorkbenchError(
                        ReasonCode.DEPENDENCY_ERROR,
                        "Localization returned empty result",
                        http_status=500,
                    )

                limit_rc = self._check_limits(watchdog, ctx.deadline)
                if limit_rc is not None:
                    return self._finish_limit_exceeded(ctx, limit_rc)

                if ctx.system_prompt_override is not None:
                    system_prompt_text = ctx.system_prompt_override
                    default_prompt_sha = sha256_prefixed(system_prompt_text.encode("utf-8"))
                else:
                    system_prompt_text, default_prompt_sha = _load_system_prompt(self.config)
                model_profile = (
                    ctx.model_profile_override
                    if ctx.model_profile_override is not None
                    else _load_model_profile(self.config)
                )

                if job.method == "manual":
                    return self._run_manual_job(
                        ctx=ctx,
                        bundle=bundle,
                        base_pipeline_body=base_pipeline_body,
                        manual_patch_bytes=manual_patch_bytes,
                        start_attempt_no=start_attempt_no,
                        watchdog=watchdog,
                    )

                if job.method == "b1_v1":
                    return self._run_b1_job(
                        ctx=ctx,
                        bundle=bundle,
                        base_pipeline_body=base_pipeline_body,
                        c3_res=c3_res,
                        system_prompt_text=system_prompt_text,
                        model_profile=model_profile,
                        start_attempt_no=start_attempt_no,
                        watchdog=watchdog,
                    )

                return self._run_c4_job(
                    ctx=ctx,
                    bundle=bundle,
                    base_pipeline_body=base_pipeline_body,
                    c3_res=c3_res,
                    system_prompt_text=system_prompt_text,
                    default_prompt_sha=default_prompt_sha,
                    model_profile=model_profile,
                    start_attempt_no=start_attempt_no,
                    watchdog=watchdog,
                )
            except Exception as exc:
                return self._handle_worker_exception(ctx, exc)

    def _evaluate_and_finalize_single(
        self,
        *,
        ctx: _RunContext,
        attempt_no: int,
        bundle: c2_store.CaseBundle,
        base_pipeline_body: dict[str, Any],
        proposal: dict[str, Any],
        proposal_sha256: str,
        candidate_pipeline: dict[str, Any],
        candidate_sha256: str,
        model_sha: str | None,
        prompt_sha: str | None,
        adapter_is_mock: bool,
        watchdog: _MemoryWatchdog,
        extra_cas_digests: list[str] | None = None,
    ) -> JobRow:
        """Evaluate held-out gates once for a manual or B1 candidate and persist outcome."""
        base_digests = list(extra_cas_digests or []) + [proposal_sha256]
        try:
            gate_res = c6_c7_gates.evaluate_candidate(
                job_id=ctx.job.job_id,
                attempt_no=attempt_no,
                method=ctx.job.method,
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
                environment_sha256=ctx.env_sha,
                bundle_sha256=ctx.bun_sha,
            )
        except WorkbenchError as exc:
            return self._finish_job(
                job=ctx.job,
                to_state="failed",
                reason_code=_resolve_failed_reason_code(exc),
                step="c6_dependency_error",
                outcome="failed",
                env_sha=ctx.env_sha,
                bun_sha=ctx.bun_sha,
                cas_digests=base_digests,
                timings_ms=_build_consistent_timings_ms(
                    ctx.job_t0,
                    c2_ms=ctx.c2_ms,
                    c3_ms=ctx.c3_ms,
                    c5_ms=ctx.c5_ms,
                ),
                metrics={"adapter_is_mock": adapter_is_mock},
                run_ctx=ctx,
            )

        ctx.c6_sim_ms = _add_opt_ms(ctx.c6_sim_ms, gate_res.timings_ms.get("c6_sim_ms"))
        ctx.c6_g5_ms = _add_opt_ms(ctx.c6_g5_ms, gate_res.timings_ms.get("c6_g5_ms"))
        ctx.c6_rsigma_ms = _add_opt_ms(ctx.c6_rsigma_ms, gate_res.timings_ms.get("c6_rsigma_ms"))
        ctx.cas_digests.extend([gate_res.replay_report_sha256, gate_res.gate_report_sha256])

        limit_rc = self._check_limits(watchdog, ctx.deadline)
        if limit_rc is not None:
            return self._finish_limit_exceeded(ctx, limit_rc)

        gate_timings = _build_consistent_timings_ms(
            ctx.job_t0,
            c2_ms=ctx.c2_ms,
            c3_ms=ctx.c3_ms,
            c5_ms=ctx.c5_ms,
            c6_sim_ms=gate_res.timings_ms.get("c6_sim_ms"),
            c6_g5_ms=gate_res.timings_ms.get("c6_g5_ms"),
            c6_rsigma_ms=gate_res.timings_ms.get("c6_rsigma_ms"),
        )
        all_digests = base_digests + [gate_res.replay_report_sha256, gate_res.gate_report_sha256]
        return self._persist_search_or_heldout_result(
            ctx=ctx,
            gate_res=gate_res,
            base_pipeline_body=base_pipeline_body,
            candidate_pipeline=candidate_pipeline,
            proposal_sha256=proposal_sha256,
            model_sha=model_sha,
            cas_digests=all_digests,
            tokens=None,
            timings_ms=gate_timings,
            adapter_is_mock=adapter_is_mock,
            heldout_generated=bundle.seeded_variants_used,
        )


__all__ = ["BenchmarkArmResult", "OfflineTokenizerAdapter", "RepairWorker"]
