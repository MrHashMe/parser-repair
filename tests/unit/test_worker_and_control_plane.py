"""Unit tests for cooperative mid-flight `_MemoryWatchdog` preemption & C4 cancel wiring."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from parser_repair.adapters.base import AdapterMeta, LLMCompletionResult
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_http import HttpLLMAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core import b1_baseline, c2_store, c4_adapter, control_plane
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.platform_io import MemorySample
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import SchemaRegistry
from parser_repair.core.worker import RepairWorker, _MemoryWatchdog
from parser_repair.errors import ReasonCode, WorkbenchError


def _create_multi_candidate_b1_case(
    *,
    workbench_config: WorkbenchConfig,
    cas: CASStore,
) -> tuple[c2_store.CaseBundle, dict[str, Any], dict[str, Any]]:
    """Build a CaseBundle whose B1 search space yields many candidates without early solve."""
    base_pipeline_id = "logs-preempt_b1.log-default"
    base_pipeline_body: dict[str, Any] = {
        "description": "Multi-processor pipeline yielding >= 20 B1 search candidates",
        "processors": [
            {
                "kv": {
                    "field": "message",
                    "field_split": " ",
                    "value_split": "=",
                    "target_field": "parsed",
                }
            },
            {
                "convert": {
                    "field": "parsed.port",
                    "type": "string",
                    "ignore_missing": True,
                }
            },
            {
                "rename": {
                    "field": "parsed.src",
                    "target_field": "wrong.src",
                    "ignore_missing": True,
                }
            },
        ],
    }
    index_mapping: dict[str, Any] = {
        "mappings": {
            "properties": {
                "message": {"type": "text"},
                "parsed": {
                    "properties": {
                        "port": {"type": "integer"},
                        "src": {"type": "keyword"},
                    }
                },
                "source": {
                    "properties": {
                        "ip": {"type": "keyword"},
                        "user": {"type": "keyword"},
                        "host": {"type": "keyword"},
                    }
                },
                "unfixable": {
                    "properties": {
                        "sentinel": {"type": "keyword"},
                    }
                },
            }
        }
    }
    failing_events: list[dict[str, Any]] = []
    for idx in range(8):
        failing_events.append(
            {
                "event_id": f"ev-preempt-{idx:02d}",
                "device_id": f"fw-{idx % 4}",
                "message": f"src:10.0.0.{idx + 1};user=alice|host=edge01,port=443\tmode=deny",
                "expected": {
                    "parsed": {"port": 443},
                    "source": {
                        "ip": f"10.0.0.{idx + 1}",
                        "user": "alice",
                        "host": "edge01",
                    },
                    "unfixable": {"sentinel": "never-emitted-by-single-ops"},
                },
            }
        )
    oracle: dict[str, Any] = {
        "critical_fields": ["parsed.port", "source.ip", "unfixable.sentinel"],
        "events": failing_events,
    }
    bundle = c2_store.create_case_bundle(
        case_id="case-b100112233445566",
        stream="preempt-b1",
        base_pipeline=base_pipeline_id,
        base_pipeline_body=base_pipeline_body,
        incident_sha256="sha256:" + "1" * 64,
        failing_events=failing_events,
        passing_events=[],
        old_events=[],
        oracle=oracle,
        index_mapping=index_mapping,
        sigma_rules_path="",
        config=workbench_config,
        cas=cas,
    )
    return (bundle, base_pipeline_body, index_mapping)


def test_memory_watchdog_preempts_active_b1_search_mid_flight(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`_MemoryWatchdog` preempts active B1 search mid-flight before all candidates finish."""
    ceiling = workbench_config.memory_ceiling_bytes
    normal_mem = ceiling // 4
    spike_mem = ceiling + 64 * 1024 * 1024

    # Direct check of breached_event + check_or_raise contract
    with _MemoryWatchdog(
        sampler=lambda: MemorySample(
            used_bytes=normal_mem, total_bytes=spike_mem * 2, swap_used_bytes=0
        ),
        ceiling_bytes=ceiling,
        poll_interval_s=0.05,
        job_id="direct-check-or-raise",
    ) as direct_wd:
        assert isinstance(direct_wd.breached_event, threading.Event)
        assert direct_wd.breached_event.is_set() is False
        direct_wd.check_or_raise()
        direct_wd.breached_event.set()
        with pytest.raises(WorkbenchError) as exc_direct:
            direct_wd.check_or_raise()
        assert exc_direct.value.reason_code == ReasonCode.MEMORY_CEILING

    bundle, base_pipeline_body, index_mapping = _create_multi_candidate_b1_case(
        workbench_config=workbench_config,
        cas=cas,
    )
    es = MockESAdapter(
        initial_pipelines={bundle.base_pipeline: base_pipeline_body},
        index_mappings={bundle.index_name: index_mapping},
    )
    es_read = ESReadClient(es)

    spike_active = threading.Event()
    spike_sampled = threading.Event()
    total_candidates = 0
    evaluated_candidates = 0

    orig_build_lists = b1_baseline._build_candidate_op_lists
    orig_eval_cand = b1_baseline._evaluate_b1_candidate

    def _spy_build_lists(
        single_ops: list[dict[str, Any]],
        max_candidates: int,
        *,
        cancel_check: Any = None,
    ) -> list[list[dict[str, Any]]]:
        nonlocal total_candidates
        out = orig_build_lists(
            single_ops,
            max_candidates,
            cancel_check=cancel_check,
        )
        total_candidates = len(out)
        return out

    def _spy_eval_cand(*args: Any, **kwargs: Any) -> Any:
        nonlocal evaluated_candidates
        evaluated_candidates += 1
        result = orig_eval_cand(*args, **kwargs)
        if evaluated_candidates == 2:
            spike_active.set()
            # Hold briefly until background daemon thread observes the memory spike.
            assert spike_sampled.wait(timeout=2.0)
            time.sleep(0.05)
        return result

    monkeypatch.setattr(b1_baseline, "_build_candidate_op_lists", _spy_build_lists)
    monkeypatch.setattr(b1_baseline, "_evaluate_b1_candidate", _spy_eval_cand)

    def _sampler() -> MemorySample:
        if spike_active.is_set():
            spike_sampled.set()
            return MemorySample(used_bytes=spike_mem, total_bytes=spike_mem * 2, swap_used_bytes=0)
        return MemorySample(used_bytes=normal_mem, total_bytes=spike_mem * 2, swap_used_bytes=0)

    from parser_repair.adapters.llm_mock import MockLLMAdapter

    worker = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es,
        es_read=es_read,
        llm=MockLLMAdapter(),
        rsigma=RSigmaRunner(),
        memory_sampler=_sampler,
        memory_poll_interval_s=0.01,
    )
    job_id = "job-b1-midflight-preempt"
    db.enqueue_job(
        job_id=job_id,
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="b1_v1",
        mode="workflow",
    )
    done = worker.run_job_by_id(job_id)

    assert spike_sampled.is_set() is True
    assert total_candidates >= 10
    assert 2 <= evaluated_candidates < total_candidates
    assert done.state == "failed"
    assert done.reason_code == ReasonCode.MEMORY_CEILING.value
    assert all(
        not t.name.startswith(f"mem-watchdog-{job_id}") for t in threading.enumerate()
    )


def test_memory_watchdog_preempts_active_http_llm_call_mid_flight(
    project_root: Path,
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    """`_MemoryWatchdog` preempts a stalling HTTP LLM completion mid-flight with 0 thread leaks."""
    case01_path = (
        project_root
        / "configs"
        / "fixtures"
        / "benchmark_cases"
        / "case_01_asa_302013_ftd_prefix.json"
    )
    case01 = json.loads(case01_path.read_text(encoding="utf-8"))
    es = MockESAdapter(
        initial_pipelines={case01["base_pipeline"]: case01["base_pipeline_body"]},
        index_mappings={case01["index_name"]: case01["index_mapping"]},
    )
    es_read = ESReadClient(es)
    bundle = c2_store.create_case_bundle(
        case_id=case01["case_id"],
        stream=case01["stream"],
        base_pipeline=case01["base_pipeline"],
        base_pipeline_body=case01["base_pipeline_body"],
        incident_sha256=case01["incident_sha256"],
        failing_events=case01["shown_failing"] + case01["heldout_lines"],
        passing_events=case01["old_events"],
        old_events=case01["old_events"],
        oracle=case01["oracle"],
        index_mapping=case01["index_mapping"],
        sigma_rules_path=case01["sigma_rules_path"],
        config=workbench_config,
        cas=cas,
    )

    chat_in_flight = threading.Event()
    spike_sampled = threading.Event()
    server_stop = threading.Event()
    server_stall_s = 15.0

    class _SlowDribblingHandler(BaseHTTPRequestHandler):
        """Local loopback HTTP handler stalling mid-response during chat completion."""

        def log_message(self, format: str, *args: Any) -> None:
            """Suppress test HTTP server stderr logging."""
            _ = (format, args)

        def do_GET(self) -> None:
            """Serve healthy liveness probe."""
            if self.path == "/health":
                body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            """Serve fast `/tokenize` and slow dribbling `/v1/chat/completions`."""
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            if self.path == "/tokenize":
                body = b'{"count":128}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/v1/chat/completions":
                chat_in_flight.set()
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", "4096")
                    self.end_headers()
                    self.wfile.write(b'{"choices":[{"message":{"content":"')
                    self.wfile.flush()
                    # Stall/dribble far longer than the expected preemption latency.
                    deadline = time.monotonic() + server_stall_s
                    while not server_stop.is_set() and time.monotonic() < deadline:
                        server_stop.wait(0.05)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                return
            self.send_response(404)
            self.end_headers()

    baseline_threads = {t.ident for t in threading.enumerate()}
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SlowDribblingHandler)
    server.daemon_threads = True
    port = int(server.server_address[1])
    srv_thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        name="test-slow-llm-server",
        daemon=True,
    )
    srv_thread.start()

    ceiling = workbench_config.memory_ceiling_bytes
    normal_mem = ceiling // 4
    spike_mem = ceiling + 64 * 1024 * 1024

    def _sampler() -> MemorySample:
        if chat_in_flight.is_set():
            spike_sampled.set()
            return MemorySample(used_bytes=spike_mem, total_bytes=spike_mem * 2, swap_used_bytes=0)
        return MemorySample(used_bytes=normal_mem, total_bytes=spike_mem * 2, swap_used_bytes=0)

    llm_http = HttpLLMAdapter(
        base_url=f"http://127.0.0.1:{port}",
        api_key_file=workbench_config.llm_api_key_file,
    )
    job_id = "job-http-llm-midflight-preempt"
    worker = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es,
        es_read=es_read,
        llm=llm_http,
        rsigma=RSigmaRunner(),
        memory_sampler=_sampler,
        memory_poll_interval_s=0.02,
    )
    db.enqueue_job(
        job_id=job_id,
        stream=bundle.stream,
        case_id=bundle.case_id,
        method="c4",
        mode="workflow",
    )

    try:
        t0 = time.monotonic()
        done = worker.run_job_by_id(job_id)
        elapsed_s = time.monotonic() - t0
    finally:
        server_stop.set()
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)

    # Allow any detached handler socket thread to finish closing cleanly.
    join_deadline = time.monotonic() + 2.0
    while time.monotonic() < join_deadline:
        extra = [
            t
            for t in threading.enumerate()
            if t.ident not in baseline_threads and t.is_alive()
        ]
        if not extra:
            break
        time.sleep(0.02)

    leaked_threads = [
        t.name
        for t in threading.enumerate()
        if t.ident not in baseline_threads and t.is_alive()
    ]

    assert chat_in_flight.is_set() is True
    assert spike_sampled.is_set() is True
    assert done.state == "failed"
    assert done.reason_code == ReasonCode.MEMORY_CEILING.value
    assert elapsed_s < 4.0
    assert leaked_threads == []


def test_c4_adapter_cancel_event_forwarding_and_legacy_fake_compat(
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
) -> None:
    """`invoke_c4` forwards `cancel_event`, short-circuits when set, and supports legacy fakes."""
    minimal_case: dict[str, Any] = {
        "schema_version": "1.0.0",
        "case_id": "case-c400112233445566",
        "stream": "cisco-asa",
        "base_pipeline": "logs-cisco_asa.log-default",
        "base_sha256": "sha256:" + "a" * 64,
        "pipeline_excerpt": [],
        "suspects": [],
        "shown_failing": [],
        "shown_passing": [],
        "hints": [],
    }
    profile: dict[str, Any] = {
        "model_id": "test-model",
        "model_sha256": "sha256:" + "b" * 64,
        "max_tokens": 512,
    }
    valid_reply = (
        b'{"schema_version":"1.0.0","kind":"abstain",'
        b'"abstention_reason":{"code":"insufficient_evidence","text":"ok"}}'
    )

    class _LegacyFakeLLM:
        """Fake LLM without `cancel_event` parameter to verify `inspect.signature` fallback."""

        meta = AdapterMeta(mode="mock", is_mock=True, label="legacy-fake")
        called = False

        def health(self) -> bool:
            return True

        def verify_pid_liveness(self) -> bool:
            return True

        def tokenize(self, text: str) -> int:
            return len(text) // 4

        def chat_completions(
            self,
            request_payload: dict[str, Any],
            *,
            timeout_s: float,
            max_read_bytes: int = 65536,
        ) -> LLMCompletionResult:
            _ = (request_payload, timeout_s, max_read_bytes)
            self.called = True
            return LLMCompletionResult(
                raw_bytes=valid_reply,
                prefill_ms=1.0,
                decode_ms=1.0,
                prompt_tokens=10,
                completion_tokens=10,
                total_tokens=20,
                finish_reason="stop",
                tokens_per_second=100.0,
            )

    class _CancelAwareFakeLLM(_LegacyFakeLLM):
        """Fake LLM accepting `cancel_event` to verify forwarding."""

        received_event: threading.Event | None = None

        def chat_completions(
            self,
            request_payload: dict[str, Any],
            *,
            timeout_s: float,
            max_read_bytes: int = 65536,
            cancel_event: threading.Event | None = None,
        ) -> LLMCompletionResult:
            self.received_event = cancel_event
            return super().chat_completions(
                request_payload,
                timeout_s=timeout_s,
                max_read_bytes=max_read_bytes,
            )

    # 1. Legacy fake LLM without cancel_event still succeeds cleanly
    legacy_llm = _LegacyFakeLLM()
    ev_unset = threading.Event()
    out_legacy = c4_adapter.invoke_c4(
        repair_case=minimal_case,
        attempt_no=1,
        prior_feedback=None,
        llm=legacy_llm,  # type: ignore[arg-type]
        schemas=schemas,
        config=workbench_config,
        model_profile=profile,
        cancel_event=ev_unset,
    )
    assert legacy_llm.called is True
    assert out_legacy.raw_bytes == valid_reply

    # 2. Cancel-aware LLM receives the exact cancel_event object
    aware_llm = _CancelAwareFakeLLM()
    c4_adapter.invoke_c4(
        repair_case=minimal_case,
        attempt_no=1,
        prior_feedback=None,
        llm=aware_llm,  # type: ignore[arg-type]
        schemas=schemas,
        config=workbench_config,
        model_profile=profile,
        cancel_event=ev_unset,
    )
    assert aware_llm.received_event is ev_unset

    # 3. Pre-set cancel_event aborts immediately with MEMORY_CEILING before calling LLM
    ev_set = threading.Event()
    ev_set.set()
    skipped_llm = _CancelAwareFakeLLM()
    with pytest.raises(WorkbenchError) as exc_pre:
        c4_adapter.invoke_c4(
            repair_case=minimal_case,
            attempt_no=1,
            prior_feedback=None,
            llm=skipped_llm,  # type: ignore[arg-type]
            schemas=schemas,
            config=workbench_config,
            model_profile=profile,
            cancel_event=ev_set,
        )
    assert exc_pre.value.reason_code == ReasonCode.MEMORY_CEILING
    assert skipped_llm.called is False


def test_failed_manual_submission_can_be_retried(
    workbench_config: WorkbenchConfig, db: Database, cas: CASStore, outbox: OutboxWriter,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A staging failure rolls back enqueue and never exposes an incomplete manual input."""
    from unittest.mock import Mock

    case, _, _ = _create_multi_candidate_b1_case(workbench_config=workbench_config, cas=cas)
    def submit() -> Any:
        return control_plane.submit_job(
            case_id=case.case_id, stream=case.stream, method="manual", mode="workflow",
            manual_bytes=b"{}", run_immediately=False, db=db, outbox=outbox,
            worker=Mock(spec=RepairWorker), config=workbench_config,
        )

    def broken_flush(_fd: int) -> None:
        raise OSError("simulated storage failure")

    with monkeypatch.context() as edit:
        edit.setattr(control_plane, "durable_fsync", broken_flush)
        with pytest.raises(WorkbenchError) as caught:
            submit()
    assert caught.value.http_status == 503
    assert db.list_jobs() == []
    assert list(workbench_config.cases_dir.glob("*.manual.json")) == []
    job = submit()
    orphan = workbench_config.cases_dir / "job-aaaaaaaaaaaa.manual.json"
    orphan.write_bytes(b"{}")
    control_plane.clean_uncommitted_manual_inputs(db, workbench_config.cases_dir)
    assert not orphan.exists()
    assert (workbench_config.cases_dir / f"{job.job_id}.manual.json").read_bytes() == b"{}"


def test_live_sampler_failure_is_not_reported_as_measured_memory_pressure() -> None:
    """Unknown host telemetry stops live work with an explicit dependency error."""
    def unavailable() -> MemorySample:
        raise OSError("vm_stat unavailable")

    watchdog = _MemoryWatchdog(sampler=unavailable, ceiling_bytes=10, require_host_sample=True)
    with pytest.raises(WorkbenchError) as error:
        watchdog.check()
    assert error.value.reason_code == ReasonCode.DEPENDENCY_ERROR
    assert watchdog.breached_event.is_set()
    with pytest.raises(WorkbenchError) as latched:
        watchdog.check_or_raise()
    assert latched.value.reason_code == ReasonCode.DEPENDENCY_ERROR
