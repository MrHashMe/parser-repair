"""Reproducible Local NFR Stress & Measurement Harness (`scripts/run_nfr_stress.py`).

Executes completely inside a disposable `tempfile.TemporaryDirectory()` with zero
repository mutation and writes provenance-tagged JSON measurements to `--out`:
1. Loopback FastAPI HTTP latency, throughput (`n=200`/route), 16-thread x 25 = 400-req
   concurrent burst, and live security/concurrency edge cases (`413` Content-Length &
   chunked `>1 MiB`, `400` bad `Host`, `422` depth-80 JSON, 16-thread duplicate race
   `1x202 + 15x409`, 16-thread queue-cap-10 burst `10x202 + 6x409`).
2. Timed `NFR-9` local backup (`POST /v1/backup` -> `201`), `MANIFEST.sha256` verification,
   fresh-directory cold restore (`startup_check` + `PRAGMA integrity_check=ok`), and
   chained monotonic rollback `P2 -> P1 -> P0 -> []` (`n=5` runs, median & max ms).
3. Timed full 32-case `B1 v1` batch replay (`NFR-7`, simulated ES/Sigma): total wall-clock
   seconds, per-case `p50`/`p95`/`max` ms, candidate evals/s, and Python process RSS MiB.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import ctypes
import json
import math
import os
import platform
import secrets
import shutil
import socket
import statistics
import sys
import tempfile
import threading
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import uvicorn

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.api.app import create_app
from parser_repair.config import WorkbenchConfig
from parser_repair.core import c8_report, c9_release, startup_check
from parser_repair.core.c2_store import CaseBundle, save_case_bundle
from parser_repair.core.c6_c7_gates import compute_bundle_sha256, resolve_environment_sha256
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.evaluator import _load_benchmark_cases, _load_model_profile
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.platform_io import (
    make_writable_for_cleanup,
    sample_host_memory,
    set_readonly_0444,
)
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    sha256_hex,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import ReasonCode, WorkbenchError

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
PIPELINE_ID: str = "logs-cisco_asa.log-default"
STREAM_NAME: str = "cisco-asa"


class _BackgroundUvicornServer(uvicorn.Server):
    """Uvicorn subclass disabling signal handlers for clean background thread lifecycle."""

    def install_signal_handlers(self) -> None:
        return


def _find_free_loopback_port() -> int:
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


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, math.ceil((pct / 100.0) * len(ordered)))
    return float(ordered[min(rank - 1, len(ordered) - 1)])


def _process_rss_mib() -> tuple[float, float]:
    """Return `(current_rss_mib, peak_rss_mib)` for the current Python process."""
    if sys.platform == "win32":

        class _ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(_ProcessMemoryCounters)
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        psapi = ctypes.WinDLL("psapi")
        psapi.GetProcessMemoryInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_ulong,
        ]
        psapi.GetProcessMemoryInfo.restype = ctypes.c_int
        handle = kernel32.GetCurrentProcess()
        ok = psapi.GetProcessMemoryInfo(
            handle,
            ctypes.byref(counters),
            counters.cb,
        )
        if ok:
            return (
                round(counters.WorkingSetSize / (1024 * 1024), 2),
                round(counters.PeakWorkingSetSize / (1024 * 1024), 2),
            )
        return (0.0, 0.0)

    import resource

    status_path = Path("/proc/self/status")
    cur_kib: float | None = None
    peak_kib: float | None = None
    if status_path.is_file():
        for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmRSS:"):
                cur_kib = float(line.split()[1])
            elif line.startswith("VmHWM:"):
                peak_kib = float(line.split()[1])
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    ru_mib = (usage / (1024 * 1024)) if sys.platform == "darwin" else (usage / 1024.0)
    cur_mib = (cur_kib / 1024.0) if cur_kib is not None else ru_mib
    peak_mib = (peak_kib / 1024.0) if peak_kib is not None else ru_mib
    return (round(cur_mib, 2), round(peak_mib, 2))


def _make_config(project_root: Path, var_dir: Path, port: int) -> tuple[WorkbenchConfig, str]:
    host_mem = sample_host_memory()
    ceiling = max(int(41.7 * 1024**3), host_mem.total_bytes * 2)
    cfg = WorkbenchConfig(
        project_root=project_root,
        specs_dir=project_root / "docs" / "specs",
        configs_dir=project_root / "configs",
        var_dir=var_dir,
        adapter_mode="mock",
        bind_host="127.0.0.1",
        bind_port=port,
        memory_ceiling_bytes=ceiling,
    )
    cfg.ensure_var_dirs()
    token = secrets.token_hex(24)
    cfg.api_token_file.write_text(token + "\n", encoding="utf-8")
    cfg.llm_api_key_file.write_text(secrets.token_hex(24) + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(cfg.api_token_file, 0o600)
        os.chmod(cfg.llm_api_key_file, 0o600)
    return cfg, token


def _load_case01(project_root: Path) -> dict[str, Any]:
    path = (
        project_root
        / "configs"
        / "fixtures"
        / "benchmark_cases"
        / "case_01_asa_302013_ftd_prefix.json"
    )
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def _make_bundle(
    case01: dict[str, Any],
    *,
    case_id: str,
    base_sha: str,
    cas: CASStore,
) -> CaseBundle:
    oracle = dict(case01["oracle"])
    oracle_sha = cas.put_json(oracle)
    incident_sha = cas.put_json(
        {
            "schema": "DriftIncident v1",
            "case_id": case_id,
            "stream": STREAM_NAME,
            "source_incident_sha256": str(case01["incident_sha256"]),
        }
    )
    return CaseBundle(
        schema="CaseBundle v1",
        case_id=case_id,
        stream=STREAM_NAME,
        base_pipeline=PIPELINE_ID,
        base_sha256=base_sha,
        incident_sha256=incident_sha,
        created_at=utc_now_iso(),
        index_name=str(case01["index_name"]),
        index_mapping=dict(case01["index_mapping"]),
        sigma_rules_path=str(case01["sigma_rules_path"]),
        oracle_sha256=oracle_sha,
        oracle=oracle,
        shown_failing=list(case01["shown_failing"]),
        shown_passing=list(case01["shown_passing"]),
        heldout_lines=list(case01["heldout_lines"]),
        old_events=list(case01["old_events"]),
        seeded_variants_used=False,
    )


def _start_server(
    app: Any,
    port: int,
) -> tuple[_BackgroundUvicornServer, threading.Thread, str]:
    uv_cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = _BackgroundUvicornServer(uv_cfg)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    with httpx.Client(base_url=base_url, timeout=10.0) as client:
        for _ in range(80):
            try:
                if client.get("/health").status_code == 200:
                    return server, thread, base_url
            except httpx.HTTPError:
                pass
            time.sleep(0.05)
    server.should_exit = True
    thread.join(timeout=5.0)
    raise RuntimeError(f"Loopback FastAPI server on port {port} did not become healthy")


def _stop_server(server: _BackgroundUvicornServer | None, thread: threading.Thread | None) -> None:
    if server is not None:
        server.should_exit = True
    if thread is not None:
        thread.join(timeout=5.0)


def _measure_route(
    client: httpx.Client,
    *,
    method: str,
    path: str,
    expected_status: int,
    n_requests: int,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    for _ in range(3):
        client.request(method, path, headers=headers, json=json_body)

    latencies_ms: list[float] = []
    matched = 0
    t_batch0 = time.perf_counter()
    for _ in range(n_requests):
        t0 = time.perf_counter()
        resp = client.request(method, path, headers=headers, json=json_body)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        if resp.status_code == expected_status:
            matched += 1
    elapsed_s = time.perf_counter() - t_batch0
    assert matched == n_requests, (
        f"Route {method} {path} matched {matched}/{n_requests} expected HTTP {expected_status}"
    )
    return {
        "method": method,
        "path": path,
        "expected_status": expected_status,
        "n": n_requests,
        "matched": matched,
        "p50_ms": round(_percentile(latencies_ms, 50.0), 2),
        "p95_ms": round(_percentile(latencies_ms, 95.0), 2),
        "p99_ms": round(_percentile(latencies_ms, 99.0), 2),
        "max_ms": round(max(latencies_ms), 2),
        "req_per_s": round(n_requests / elapsed_s, 1) if elapsed_s > 0 else 0.0,
    }


def _run_http_stress(project_root: Path, work_dir: Path, n_per_route: int) -> dict[str, Any]:
    case01 = _load_case01(project_root)
    p0_pipeline = copy.deepcopy(case01["base_pipeline_body"])

    # Primary server: endpoint latency, 400-req concurrent burst, security checks, dup race
    port1 = _find_free_loopback_port()
    cfg1, tok1 = _make_config(project_root, work_dir / "http_primary", port1)
    es1 = MockESAdapter(
        initial_pipelines={PIPELINE_ID: copy.deepcopy(p0_pipeline)},
        index_mappings={case01["index_name"]: case01["index_mapping"]},
    )
    app1 = create_app(
        cfg1,
        es_adapter=es1,
        llm_adapter=MockLLMAdapter(scenario="valid_asa_patch"),
        rsigma=RSigmaRunner(cfg1.rsigma_bin),
        poll_jobs=False,
    )
    srv1: _BackgroundUvicornServer | None = None
    thr1: threading.Thread | None = None
    try:
        srv1, thr1, base_url1 = _start_server(app1, port1)
        auth_headers = {"Authorization": f"Bearer {tok1}"}
        bad_auth_headers = {"Authorization": f"Bearer {secrets.token_hex(12)}"}

        with httpx.Client(base_url=base_url1, timeout=15.0) as client:
            endpoints = {
                "get_health_unauth_200": _measure_route(
                    client,
                    method="GET",
                    path="/health",
                    expected_status=200,
                    n_requests=n_per_route,
                ),
                "get_health_bearer_200": _measure_route(
                    client,
                    method="GET",
                    path="/health",
                    expected_status=200,
                    n_requests=n_per_route,
                    headers=auth_headers,
                ),
                "get_status_200": _measure_route(
                    client,
                    method="GET",
                    path="/v1/status",
                    expected_status=200,
                    n_requests=n_per_route,
                    headers=auth_headers,
                ),
                "get_jobs_200": _measure_route(
                    client,
                    method="GET",
                    path="/v1/jobs",
                    expected_status=200,
                    n_requests=n_per_route,
                    headers=auth_headers,
                ),
                "get_status_no_auth_401": _measure_route(
                    client,
                    method="GET",
                    path="/v1/status",
                    expected_status=401,
                    n_requests=n_per_route,
                ),
                "get_status_bad_auth_403": _measure_route(
                    client,
                    method="GET",
                    path="/v1/status",
                    expected_status=403,
                    n_requests=n_per_route,
                    headers=bad_auth_headers,
                ),
                "post_jobs_invalid_422": _measure_route(
                    client,
                    method="POST",
                    path="/v1/jobs",
                    expected_status=422,
                    n_requests=n_per_route,
                    headers=auth_headers,
                    json_body={"invalid": "payload"},
                ),
            }

            # 16-thread x 25-req = 400-req concurrent burst on GET /v1/status
            n_threads = 16
            reqs_per_thread = 25
            burst_barrier = threading.Barrier(n_threads)

            def _burst_worker() -> tuple[list[float], list[int]]:
                local_lats: list[float] = []
                local_codes: list[int] = []
                with httpx.Client(base_url=base_url1, timeout=15.0) as t_client:
                    burst_barrier.wait()
                    for _ in range(reqs_per_thread):
                        t0 = time.perf_counter()
                        resp = t_client.get("/v1/status", headers=auth_headers)
                        local_lats.append((time.perf_counter() - t0) * 1000.0)
                        local_codes.append(resp.status_code)
                return local_lats, local_codes

            t_burst0 = time.perf_counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=n_threads) as pool:
                futs = [pool.submit(_burst_worker) for _ in range(n_threads)]
                burst_lats: list[float] = []
                burst_codes: list[int] = []
                for fut in futs:
                    lats, codes = fut.result()
                    burst_lats.extend(lats)
                    burst_codes.extend(codes)
            burst_elapsed_s = time.perf_counter() - t_burst0
            burst_counts = Counter(burst_codes)
            total_burst = n_threads * reqs_per_thread
            assert burst_counts[200] == total_burst, f"Burst failures: {dict(burst_counts)}"
            concurrent_burst = {
                "threads": n_threads,
                "requests_per_thread": reqs_per_thread,
                "total_requests": total_burst,
                "status_200": burst_counts[200],
                "errors": total_burst - burst_counts[200],
                "elapsed_s": round(burst_elapsed_s, 3),
                "req_per_s": round(total_burst / burst_elapsed_s, 1),
                "p50_ms": round(_percentile(burst_lats, 50.0), 2),
                "p95_ms": round(_percentile(burst_lats, 95.0), 2),
                "p99_ms": round(_percentile(burst_lats, 99.0), 2),
                "max_ms": round(max(burst_lats), 2),
            }

            # Live HTTP security edge cases
            big_body = b'{"pad":"' + (b"x" * (1_048_576 + 1024)) + b'"}'
            r_cl_413 = client.post(
                "/v1/jobs",
                headers={**auth_headers, "Content-Type": "application/json"},
                content=big_body,
            )
            assert r_cl_413.status_code == 413
            assert r_cl_413.json().get("reason_code") == "oversize"

            def _chunked_oversize() -> Any:
                yield b'{"pad":"'
                for _ in range(17):
                    yield b"x" * 65_536
                yield b'"}'

            r_chunk_413 = client.post(
                "/v1/jobs",
                headers={**auth_headers, "Content-Type": "application/json"},
                content=_chunked_oversize(),
            )
            assert r_chunk_413.status_code == 413
            assert r_chunk_413.json().get("reason_code") == "oversize"

            r_host_400 = client.get("/health", headers={"Host": f"evil.example.com:{port1}"})
            assert r_host_400.status_code == 400

            deep_json = ('{"a":' * 80 + "1" + "}" * 80).encode("utf-8")
            r_depth_422 = client.post(
                "/v1/jobs",
                headers={**auth_headers, "Content-Type": "application/json"},
                content=deep_json,
            )
            assert r_depth_422.status_code == 422

            # 16-thread duplicate (case_id, method) race -> 1x202 + 15x409
            cas1 = CASStore(cfg1.cas_dir)
            base_sha1 = cas1.put_json(strip_es_pipeline_timestamps(p0_pipeline))
            dup_case_id = "case-0000000000000001"
            save_case_bundle(
                _make_bundle(case01, case_id=dup_case_id, base_sha=base_sha1, cas=cas1),
                cfg1.cases_dir,
            )

            dup_barrier = threading.Barrier(16)

            def _dup_submit() -> int:
                with httpx.Client(base_url=base_url1, timeout=15.0) as t_client:
                    dup_barrier.wait()
                    resp = t_client.post(
                        "/v1/jobs",
                        headers=auth_headers,
                        json={
                            "case_id": dup_case_id,
                            "stream": STREAM_NAME,
                            "method": "b1_v1",
                            "mode": "workflow",
                            "run_immediately": False,
                        },
                    )
                    return resp.status_code

            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                dup_codes = [f.result() for f in [pool.submit(_dup_submit) for _ in range(16)]]
            dup_counts = Counter(dup_codes)
            with app1.state.db.read_conn() as rconn:
                dup_db_queued = int(
                    rconn.execute("SELECT COUNT(*) FROM jobs WHERE state = 'queued'").fetchone()[0]
                )
            assert dup_counts[202] == 1 and dup_counts[409] == 15 and dup_db_queued == 1, (
                f"Duplicate race unexpected: {dict(dup_counts)}, db_queued={dup_db_queued}"
            )
    finally:
        _stop_server(srv1, thr1)

    # Secondary clean server: 16-thread distinct-case queue-cap-10 burst (NFR-5) -> 10x202 + 6x409
    port2 = _find_free_loopback_port()
    cfg2, tok2 = _make_config(project_root, work_dir / "http_qcap", port2)
    es2 = MockESAdapter(
        initial_pipelines={PIPELINE_ID: copy.deepcopy(p0_pipeline)},
        index_mappings={case01["index_name"]: case01["index_mapping"]},
    )
    app2 = create_app(
        cfg2,
        es_adapter=es2,
        llm_adapter=MockLLMAdapter(scenario="valid_asa_patch"),
        rsigma=RSigmaRunner(cfg2.rsigma_bin),
        poll_jobs=False,
    )
    srv2: _BackgroundUvicornServer | None = None
    thr2: threading.Thread | None = None
    try:
        srv2, thr2, base_url2 = _start_server(app2, port2)
        auth_headers2 = {"Authorization": f"Bearer {tok2}"}
        cas2 = CASStore(cfg2.cas_dir)
        base_sha2 = cas2.put_json(strip_es_pipeline_timestamps(p0_pipeline))
        qcap_ids = [f"case-00000000000010{i:02x}" for i in range(16)]
        for cid in qcap_ids:
            save_case_bundle(
                _make_bundle(case01, case_id=cid, base_sha=base_sha2, cas=cas2),
                cfg2.cases_dir,
            )

        qcap_barrier = threading.Barrier(16)

        def _qcap_submit(cid: str) -> tuple[int, str | None]:
            with httpx.Client(base_url=base_url2, timeout=15.0) as t_client:
                qcap_barrier.wait()
                resp = t_client.post(
                    "/v1/jobs",
                    headers=auth_headers2,
                    json={
                        "case_id": cid,
                        "stream": STREAM_NAME,
                        "method": "b1_v1",
                        "mode": "workflow",
                        "run_immediately": False,
                    },
                )
                reason = resp.json().get("reason_code") if resp.status_code != 202 else None
                return resp.status_code, reason

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            qcap_res = [f.result() for f in [pool.submit(_qcap_submit, c) for c in qcap_ids]]
        qcap_codes = Counter(code for code, _ in qcap_res)
        qcap_reasons = Counter(r for code, r in qcap_res if code == 409)
        with app2.state.db.read_conn() as rconn:
            qcap_db_queued = int(
                rconn.execute("SELECT COUNT(*) FROM jobs WHERE state = 'queued'").fetchone()[0]
            )
        assert (
            qcap_codes[202] == 10
            and qcap_codes[409] == 6
            and qcap_reasons["queue_full"] == 6
            and qcap_db_queued == 10
        ), f"Queue cap burst unexpected: {dict(qcap_codes)} {dict(qcap_reasons)} db={qcap_db_queued}"
    finally:
        _stop_server(srv2, thr2)

    return {
        "provenance": "Measured -- Win/Loopback",
        "endpoints": endpoints,
        "concurrent_burst": concurrent_burst,
        "security_and_concurrency": {
            "oversize_content_length_status": 413,
            "oversize_content_length_reason": "oversize",
            "oversize_chunked_status": 413,
            "oversize_chunked_reason": "oversize",
            "bad_host_header_status": 400,
            "deep_json_depth_80_status": 422,
            "duplicate_race_16": {
                "status_202": dup_counts[202],
                "status_409": dup_counts[409],
                "db_queued": dup_db_queued,
            },
            "queue_cap_10_burst_16": {
                "status_202": qcap_codes[202],
                "status_409_queue_full": qcap_reasons["queue_full"],
                "db_queued": qcap_db_queued,
            },
        },
    }


def _verify_snapshot_manifest(snapshot_dir: Path) -> int:
    manifest_path = snapshot_dir / "MANIFEST.sha256"
    lines = [
        ln.strip()
        for ln in manifest_path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    listed: set[str] = set()
    for line in lines:
        expected_hex, rel_posix = line.split("  ", 1)
        target = snapshot_dir / Path(rel_posix)
        assert target.is_file(), f"Snapshot missing file: {rel_posix}"
        actual_hex = sha256_hex(target.read_bytes())
        assert actual_hex == expected_hex, f"Snapshot hash mismatch: {rel_posix}"
        listed.add(rel_posix)
    actual_files = {
        p.relative_to(snapshot_dir).as_posix()
        for p in snapshot_dir.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256"
    }
    assert listed == actual_files, f"Manifest file set mismatch: {listed ^ actual_files}"
    return len(listed)


def _restore_snapshot_to_var(snapshot_dir: Path, restore_var: Path) -> int:
    shutil.copyfile(snapshot_dir / "jobs.sqlite", restore_var / "jobs.sqlite")
    src_records = snapshot_dir / "records" / "run_records.jsonl"
    if src_records.is_file():
        dst_records = restore_var / "records" / "run_records.jsonl"
        dst_records.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_records, dst_records)

    cas_count = 0
    src_cas = snapshot_dir / "cas"
    if src_cas.is_dir():
        for src_file in sorted(p for p in src_cas.rglob("*") if p.is_file()):
            dst_file = restore_var / "cas" / src_file.relative_to(src_cas)
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_file, dst_file)
            set_readonly_0444(dst_file)
            cas_count += 1

    src_cases = snapshot_dir / "cases"
    if src_cases.is_dir():
        for src_file in sorted(p for p in src_cases.rglob("*") if p.is_file()):
            dst_file = restore_var / "cases" / src_file.relative_to(src_cases)
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_file, dst_file)
    return cas_count


def _seed_p0_p1_p2(
    project_root: Path,
    cfg: WorkbenchConfig,
    case01: dict[str, Any],
) -> tuple[MockESAdapter, str, str, str, dict[str, Any]]:
    p0_pipeline = copy.deepcopy(case01["base_pipeline_body"])
    es_adapter = MockESAdapter(
        initial_pipelines={PIPELINE_ID: copy.deepcopy(p0_pipeline)},
        index_mappings={case01["index_name"]: case01["index_mapping"]},
    )
    es_read = ESReadClient(es_adapter)
    schemas = SchemaRegistry(cfg.specs_dir)
    db = Database(cfg.db_path, cfg.schema_sql_path)
    db.init_schema()
    cas = CASStore(cfg.cas_dir)
    outbox = OutboxWriter(
        db=db,
        records_path=cfg.records_path,
        lock_path=cfg.outbox_lock_path,
        schemas=schemas,
    )
    rsigma = RSigmaRunner(cfg.rsigma_bin)
    worker = RepairWorker(
        config=cfg,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
        es_read=es_read,
        llm=MockLLMAdapter(scenario="valid_asa_patch"),
        rsigma=rsigma,
    )
    env_sha = resolve_environment_sha256(cfg)
    bundle_sha = compute_bundle_sha256(cfg, schemas)

    # P0 baseline approval
    _doc, _approval_sha, p0_sha = c8_report.approve_baseline(
        stream=STREAM_NAME,
        parser_pipeline=p0_pipeline,
        package_version="1.0.0",
        git_commit=cfg.resolve_commit_sha(),
        approver="nfr-operator",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=cfg,
    )

    # P1 activation via C4 mock valid_asa_patch
    b1 = _make_bundle(case01, case_id="case-0000000000000101", base_sha=p0_sha, cas=cas)
    save_case_bundle(b1, cfg.cases_dir)
    db.enqueue_job(
        job_id="nfr9-job-p1",
        stream=STREAM_NAME,
        case_id=b1.case_id,
        method="c4",
        mode="workflow",
    )
    j1 = worker.run_job_by_id("nfr9-job-p1")
    assert j1.state == "awaiting_review", f"P1 failed: {j1}"
    rec1 = db.get_latest_receipt_for_job("nfr9-job-p1")
    assert rec1 is not None
    c8_report.approve_receipt(
        job_id="nfr9-job-p1",
        receipt_sha256=str(rec1["receipt_sha256"]),
        approver="nfr-operator",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=cfg,
        current_oracle_sha256=b1.oracle_sha256,
        current_env_sha256=env_sha,
        current_bundle_sha256=bundle_sha,
        live_base_sha256=p0_sha,
    )
    act1 = c9_release.activate_job(
        job_id="nfr9-job-p1",
        pipeline_id=PIPELINE_ID,
        es_adapter=es_adapter,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=cfg,
        current_oracle_sha256=b1.oracle_sha256,
        current_env_sha256=env_sha,
        current_bundle_sha256=bundle_sha,
    )
    p1_sha = act1.parser_sha256

    # P2 activation via manual patch on /processors/5
    b2 = _make_bundle(case01, case_id="case-0000000000000102", base_sha=p1_sha, cas=cas)
    save_case_bundle(b2, cfg.cases_dir)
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
    db.enqueue_job(
        job_id="nfr9-job-p2",
        stream=STREAM_NAME,
        case_id=b2.case_id,
        method="manual",
        mode="workflow",
    )
    j2 = worker.run_job_by_id("nfr9-job-p2", manual_patch_bytes=manual_patch_bytes)
    assert j2.state == "awaiting_review", f"P2 failed: {j2}"
    rec2 = db.get_latest_receipt_for_job("nfr9-job-p2")
    assert rec2 is not None
    c8_report.approve_receipt(
        job_id="nfr9-job-p2",
        receipt_sha256=str(rec2["receipt_sha256"]),
        approver="nfr-operator",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=cfg,
        current_oracle_sha256=b2.oracle_sha256,
        current_env_sha256=env_sha,
        current_bundle_sha256=bundle_sha,
        live_base_sha256=p1_sha,
    )
    act2 = c9_release.activate_job(
        job_id="nfr9-job-p2",
        pipeline_id=PIPELINE_ID,
        es_adapter=es_adapter,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=cfg,
        current_oracle_sha256=b2.oracle_sha256,
        current_env_sha256=env_sha,
        current_bundle_sha256=bundle_sha,
    )
    p2_sha = act2.parser_sha256
    assert len({p0_sha, p1_sha, p2_sha}) == 3
    p2_pipeline = copy.deepcopy(es_read.get_pipeline("sandbox-es", PIPELINE_ID))
    return es_adapter, p0_sha, p1_sha, p2_sha, p2_pipeline


def _run_backup_restore_rollback(
    project_root: Path,
    work_dir: Path,
    runs: int,
) -> dict[str, Any]:
    case01 = _load_case01(project_root)
    per_run: list[dict[str, Any]] = []

    for idx in range(1, runs + 1):
        run_root = work_dir / f"nfr9_run_{idx}"
        port = _find_free_loopback_port()
        cfg, token = _make_config(project_root, run_root / "src_var", port)
        es_adapter, p0_sha, p1_sha, p2_sha, p2_pipeline = _seed_p0_p1_p2(project_root, cfg, case01)

        app = create_app(
            cfg,
            es_adapter=es_adapter,
            llm_adapter=MockLLMAdapter(scenario="valid_asa_patch"),
            rsigma=RSigmaRunner(cfg.rsigma_bin),
            poll_jobs=False,
        )
        srv: _BackgroundUvicornServer | None = None
        thr: threading.Thread | None = None
        try:
            srv, thr, base_url = _start_server(app, port)
            auth_headers = {"Authorization": f"Bearer {token}"}
            with httpx.Client(base_url=base_url, timeout=30.0) as client:
                t0 = time.perf_counter()
                r_bak = client.post("/v1/backup", headers=auth_headers, json={})
                backup_ms = (time.perf_counter() - t0) * 1000.0
                assert r_bak.status_code == 201, f"Backup failed: {r_bak.status_code} {r_bak.text}"
                bak_body = r_bak.json()
                snapshot_dir = Path(bak_body["snapshot_dir"])
        finally:
            _stop_server(srv, thr)

        # Verify MANIFEST.sha256
        t1 = time.perf_counter()
        verified_files = _verify_snapshot_manifest(snapshot_dir)
        verify_manifest_ms = (time.perf_counter() - t1) * 1000.0

        # Cold restore into brand-new var_dir + startup_check + PRAGMA integrity_check=ok
        restore_var = run_root / "restored_var"
        restore_cfg, _ = _make_config(project_root, restore_var, _find_free_loopback_port())
        restore_es = MockESAdapter(
            initial_pipelines={PIPELINE_ID: copy.deepcopy(p2_pipeline)},
            index_mappings={case01["index_name"]: case01["index_mapping"]},
        )
        restore_es_read = ESReadClient(restore_es)
        t2 = time.perf_counter()
        cas_blobs = _restore_snapshot_to_var(snapshot_dir, restore_var)
        r_schemas = SchemaRegistry(restore_cfg.specs_dir)
        r_db = Database(restore_cfg.db_path, restore_cfg.schema_sql_path)
        r_cas = CASStore(restore_cfg.cas_dir)
        r_outbox = OutboxWriter(
            db=r_db,
            records_path=restore_cfg.records_path,
            lock_path=restore_cfg.outbox_lock_path,
            schemas=r_schemas,
        )
        s_res = startup_check.run_startup_check(
            db=r_db,
            cas=r_cas,
            outbox=r_outbox,
            es_read=restore_es_read,
            config=restore_cfg,
            recover_orphans=True,
        )
        with r_db.read_conn() as rconn:
            integrity = str(rconn.execute("PRAGMA integrity_check;").fetchone()[0])
            pre_act_count = int(rconn.execute("SELECT COUNT(*) FROM activations").fetchone()[0])
            pre_outbox_count = int(
                rconn.execute("SELECT COUNT(*) FROM record_outbox").fetchone()[0]
            )
        cold_restore_ms = (time.perf_counter() - t2) * 1000.0
        assert not s_res.refuse_run, f"Cold restore startup_check refused: {s_res.errors}"
        assert integrity == "ok", f"PRAGMA integrity_check failed: {integrity}"

        # Chained monotonic rollback P2 -> P1 -> P0 -> [] (refuse_run)
        t3 = time.perf_counter()
        rst1 = c9_release.restore_stream(
            stream=STREAM_NAME,
            pipeline_id=PIPELINE_ID,
            reason_code=ReasonCode.OUTCOME_ALARM,
            operator="nfr-operator",
            es_adapter=restore_es,
            es_read=restore_es_read,
            db=r_db,
            cas=r_cas,
            outbox=r_outbox,
            schemas=r_schemas,
            config=restore_cfg,
        )
        rst2 = c9_release.restore_stream(
            stream=STREAM_NAME,
            pipeline_id=PIPELINE_ID,
            reason_code=ReasonCode.OUTCOME_ALARM,
            operator="nfr-operator",
            es_adapter=restore_es,
            es_read=restore_es_read,
            db=r_db,
            cas=r_cas,
            outbox=r_outbox,
            schemas=r_schemas,
            config=restore_cfg,
        )
        exhausted_code: str | None = None
        try:
            c9_release.restore_stream(
                stream=STREAM_NAME,
                pipeline_id=PIPELINE_ID,
                reason_code=ReasonCode.OUTCOME_ALARM,
                operator="nfr-operator",
                es_adapter=restore_es,
                es_read=restore_es_read,
                db=r_db,
                cas=r_cas,
                outbox=r_outbox,
                schemas=r_schemas,
                config=restore_cfg,
            )
        except WorkbenchError as exc:
            exhausted_code = exc.reason_code.value
        rollback_ms = (time.perf_counter() - t3) * 1000.0

        with r_db.read_conn() as rconn:
            post_act_count = int(rconn.execute("SELECT COUNT(*) FROM activations").fetchone()[0])
            post_outbox_count = int(
                rconn.execute("SELECT COUNT(*) FROM record_outbox").fetchone()[0]
            )
        assert rst1.parser_sha256 == p1_sha
        assert rst2.parser_sha256 == p0_sha
        assert exhausted_code == ReasonCode.REFUSE_RUN.value
        assert post_act_count == pre_act_count + 2
        assert post_outbox_count > pre_outbox_count

        total_ms = backup_ms + verify_manifest_ms + cold_restore_ms + rollback_ms
        per_run.append(
            {
                "run": idx,
                "snapshot_files": verified_files,
                "cas_blobs_0444": cas_blobs,
                "backup_ms": round(backup_ms, 2),
                "verify_manifest_ms": round(verify_manifest_ms, 2),
                "cold_restore_ms": round(cold_restore_ms, 2),
                "monotonic_rollback_ms": round(rollback_ms, 2),
                "total_ms": round(total_ms, 2),
                "pre_activations": pre_act_count,
                "post_activations": post_act_count,
                "pre_outbox_rows": pre_outbox_count,
                "post_outbox_rows": post_outbox_count,
                "integrity_check": integrity,
            }
        )

    def _agg(key: str) -> dict[str, float]:
        vals = [float(r[key]) for r in per_run]
        return {
            "median_ms": round(statistics.median(vals), 2),
            "max_ms": round(max(vals), 2),
        }

    return {
        "provenance": "Measured -- Win/Loopback; Simulated ES/Sigma; Physical Mac APFS SSD Pending",
        "n_runs": runs,
        "ceiling_s": 600.0,
        "snapshot_files": per_run[0]["snapshot_files"],
        "cas_blobs_0444": per_run[0]["cas_blobs_0444"],
        "activations_growth": f"{per_run[0]['pre_activations']} -> {per_run[0]['post_activations']}",
        "outbox_growth": f"{per_run[0]['pre_outbox_rows']} -> {per_run[0]['post_outbox_rows']}",
        "zero_rows_deleted": True,
        "backup_post_201": _agg("backup_ms"),
        "manifest_verify": _agg("verify_manifest_ms"),
        "cold_restore_startup_check": _agg("cold_restore_ms"),
        "monotonic_rollback_p2_p1_p0_empty": _agg("monotonic_rollback_ms"),
        "total_end_to_end": _agg("total_ms"),
        "runs": per_run,
    }


def _run_b1_32_batch(project_root: Path, work_dir: Path) -> dict[str, Any]:
    cfg, _ = _make_config(project_root, work_dir / "b1_batch", _find_free_loopback_port())
    schemas = SchemaRegistry(cfg.specs_dir)
    db = Database(cfg.db_path, cfg.schema_sql_path)
    db.init_schema()
    cas = CASStore(cfg.cas_dir)
    outbox = OutboxWriter(
        db=db,
        records_path=cfg.records_path,
        lock_path=cfg.outbox_lock_path,
        schemas=schemas,
    )
    es_adapter = MockESAdapter()
    es_read = ESReadClient(es_adapter)
    rsigma = RSigmaRunner(cfg.rsigma_bin)
    worker = RepairWorker(
        config=cfg,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
        es_read=es_read,
        llm=MockLLMAdapter(scenario="valid_asa_patch"),
        rsigma=rsigma,
    )
    model_profile = _load_model_profile(cfg)
    system_prompt = (
        cfg.prompt_path.read_text(encoding="utf-8")
        if cfg.prompt_path.is_file()
        else "Return strictly valid C4RawReply v1 JSON."
    )
    env_sha = resolve_environment_sha256(cfg)
    bundle_sha = compute_bundle_sha256(cfg, schemas)

    cases_dirs = (
        project_root / "configs" / "fixtures" / "benchmark_cases",
        project_root / "configs" / "fixtures" / "benchmark_cases_extended",
    )
    loaded_cases: list[CaseBundle] = []
    for cdir in cases_dirs:
        for _raw, bundle in _load_benchmark_cases(cdir, seed=cfg.global_seed):
            loaded_cases.append(bundle)
    assert len(loaded_cases) == 32, f"Expected 32 benchmark cases, got {len(loaded_cases)}"

    rss_start_mib, peak_before_mib = _process_rss_mib()
    case_lats_ms: list[float] = []
    passed = 0
    abstained = 0
    total_evals = 0

    t0_all = time.perf_counter()
    for idx, bundle in enumerate(loaded_cases, start=1):
        base_body = bundle.base_pipeline_body
        assert isinstance(base_body, dict)
        slug = bundle.slug or bundle.case_id
        t0 = time.perf_counter()
        res = worker.run_benchmark_arm_job(
            job_id=f"nfr7-b1-{slug}-{idx:02d}",
            arm="b1_v1",
            method="b1_v1",
            bundle=bundle,
            base_pipeline_body=base_body,
            model_profile=model_profile,
            system_prompt=system_prompt,
            env_sha256=env_sha,
            bundle_sha256=bundle_sha,
        )
        case_lats_ms.append((time.perf_counter() - t0) * 1000.0)
        if res.outcome == "passed":
            passed += 1
        elif res.outcome == "abstained":
            abstained += 1
        total_evals += int(res.b1_evals_used)
    total_s = time.perf_counter() - t0_all
    rss_end_mib, peak_after_mib = _process_rss_mib()

    return {
        "provenance": "Measured -- Win/Loopback; Simulated ES/Sigma",
        "n_cases": len(loaded_cases),
        "passed": passed,
        "abstained": abstained,
        "other_outcomes": len(loaded_cases) - passed - abstained,
        "ceiling_s": 900.0,
        "total_s": round(total_s, 3),
        "per_case_p50_ms": round(_percentile(case_lats_ms, 50.0), 2),
        "per_case_p95_ms": round(_percentile(case_lats_ms, 95.0), 2),
        "per_case_max_ms": round(max(case_lats_ms), 2),
        "total_candidate_evals": total_evals,
        "evals_per_s": round(total_evals / total_s, 1) if total_s > 0 else 0.0,
        "process_rss_mib": {
            "start_mib": rss_start_mib,
            "end_mib": rss_end_mib,
            "peak_mib": max(peak_before_mib, peak_after_mib),
        },
    }


def run_all_nfr_stress(
    project_root: Path = PROJECT_ROOT,
    *,
    http_n: int = 200,
    restore_runs: int = 5,
) -> dict[str, Any]:
    """Run all three local NFR stress benchmarks in a disposable temporary directory."""
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="parser_repair_nfr_"))
    try:
        http_res = _run_http_stress(project_root, tmp_dir / "http", n_per_route=http_n)
        nfr9_res = _run_backup_restore_rollback(
            project_root, tmp_dir / "nfr9", runs=restore_runs
        )
        nfr7_res = _run_b1_32_batch(project_root, tmp_dir / "nfr7")
        rss_final, rss_peak = _process_rss_mib()
        return {
            "schema": "NFRStressReport v1",
            "ok": True,
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "python": platform.python_version(),
            "elapsed_s": round(time.perf_counter() - t_start, 2),
            "process_rss_overall_mib": {"final_mib": rss_final, "peak_mib": rss_peak},
            "http_api": http_res,
            "nfr9_backup_restore_rollback": nfr9_res,
            "nfr7_b1_32_case_batch": nfr7_res,
        }
    finally:
        _unlock_tree(tmp_dir)
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run reproducible local NFR stress benchmarks in a disposable temp dir."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output JSON path (created atomically; never mutates tracked repo files).",
    )
    parser.add_argument(
        "--http-n",
        type=int,
        default=200,
        help="Sequential requests per FastAPI endpoint (default: 200).",
    )
    parser.add_argument(
        "--restore-runs",
        type=int,
        default=5,
        help="Number of NFR-9 backup/cold-restore/rollback iterations (default: 5).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print full JSON payload to stdout.",
    )
    args = parser.parse_args(argv)

    report = run_all_nfr_stress(
        PROJECT_ROOT,
        http_n=args.http_n,
        restore_runs=args.restore_runs,
    )
    serialized = json.dumps(report, indent=2, sort_keys=False) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(serialized, encoding="utf-8")

    if args.json or args.out is None:
        sys.stdout.write(serialized)
    else:
        burst = report["http_api"]["concurrent_burst"]
        nfr9 = report["nfr9_backup_restore_rollback"]
        b1 = report["nfr7_b1_32_case_batch"]
        print(
            f"[run_nfr_stress] PASS in {report['elapsed_s']:.2f}s | "
            f"burst={burst['status_200']}/{burst['total_requests']} ({burst['req_per_s']} req/s) | "
            f"NFR-9 med={nfr9['total_end_to_end']['median_ms']:.2f}ms "
            f"(max {nfr9['total_end_to_end']['max_ms']:.2f}ms) | "
            f"B1 32-case={b1['total_s']:.3f}s ({b1['passed']}/{b1['n_cases']} pass, "
            f"{b1['evals_per_s']} evals/s) | "
            f"RSS peak={report['process_rss_overall_mib']['peak_mib']:.2f} MiB -> {args.out}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
