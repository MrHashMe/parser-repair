"""Tier-2 Live-GPU T2 Profiling, NFR-11 Bundle Gate & n=32 Paired Evaluation Runner.

Turnkey suite for a REAL local OpenAI-compatible inference server on loopback
(`llama-server` or LM Studio on `http://127.0.0.1:8080`) driving the existing
`HttpLLMAdapter` (C4 / I2) while Elasticsearch and Sigma stay simulated
(`MockESAdapter` + offline `rsigma_runner`), labelled transparently in every output.

Modes (`--mode`):
- `t2`    : 5-step prompt-length sweep (128..12288 tok) via SSE streaming -> REAL TTFT,
            ITL, decode tok/s and `nvidia-smi` VRAM (`t2_live_gpu_profile.json`).
- `nfr11` : schema-validity screen over real C4 requests (`json` + `C4RawReply v1` +
            C5 lint) with k-fold deterministic repeat agreement (`nfr11_bundle_gate.json`).
- `eval`  : paired C4 (live LLM, streamed TTFT/ITL) vs B1 v1 benchmark over
            `case_01..case_32` (`runs_live_gpu.csv`, `eval_summary_live_gpu.json`,
            `tables/eval_summary_live_gpu.{md,tex}`, `figures/fig5_live_gpu_eval.{pdf,png}`).
- `all`   : t2 + nfr11 + eval (+ `figures/fig6_live_gpu_perf.{pdf,png}`).

Zero raw log lines, oracles, or LLM explanations are written to any output (only
digests, closed reason codes, counts, and timings).
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import json
import math
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from parser_repair.adapters.base import AdapterMeta, LLMCompletionResult
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_http import HttpLLMAdapter, StreamingProfile
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c2_store import CaseBundle
from parser_repair.core.c3_localizer import localize_suspects
from parser_repair.core.c4_adapter import invoke_c4, load_model_profile
from parser_repair.core.c5_linter import lint_raw_reply
from parser_repair.core.cas import CASStore
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.evaluator import (
    _load_benchmark_cases,
    run_paired_benchmark,
    wilson_ci,
)
from parser_repair.core.repair_case import build_and_check_budget
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.errors import WorkbenchError

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
DEFAULT_CASES_DIRS: tuple[str, ...] = (
    "configs/fixtures/benchmark_cases",
    "configs/fixtures/benchmark_cases_extended",
)
DEFAULT_SWEEP_TOKENS: tuple[int, ...] = (128, 1024, 4096, 8192, 12288)
NFR1_CEILING_S: float = 200.0
NFR11_SCHEMA_VALID_THRESHOLD: float = 0.99
NFR11_MIN_PROMPTS: int = 100
MODES: tuple[str, ...] = ("t2", "nfr11", "eval", "all")

OKABE_ITO: dict[str, str] = {
    "blue": "#0072B2",
    "orange": "#E69F00",
    "green": "#009E73",
    "vermilion": "#D55E00",
    "purple": "#CC79A7",
    "sky": "#56B4E9",
    "gray": "#595959",
    "ink": "#1A1A1A",
    "grid": "#E2E6EA",
    "panel": "#FAFBFC",
}
ARM_STYLE: dict[str, tuple[str, str]] = {
    "c4": ("C4 proposer", OKABE_ITO["blue"]),
    "b1_v1": ("B1 v1 (deterministic)", OKABE_ITO["orange"]),
    "c4_no_c3": ("C4 (no C3)", OKABE_ITO["green"]),
    "c4_no_retry": ("C4 (no retry)", OKABE_ITO["purple"]),
}

# Synthetic-but-realistic multi-vendor padding lines for the T2 prompt-length sweep
_PAD_TEMPLATES: tuple[str, ...] = (
    "Nov 21 2026 10:{m:02d}:{s:02d} asa-fw-0{d} %ASA-6-302013: Built outbound TCP connection {c} for "
    "inside:192.168.{a}.{b}/{p} to outside:198.51.100.{b}/443",
    'devname="fgt-edge-0{d}" logid="0000000013" type="traffic" action="deny" srcip=192.0.2.{b} '
    "srcport={p} dstip=203.0.113.{a} dstport=3389 proto=6",
    "1,2026/11/21 10:{m:02d}:{s:02d},01280100000{d},TRAFFIC,end,2561,2026/11/21 10:{m:02d}:{s:02d},"
    "192.168.{a}.{b},8.8.8.8,allow-dns,trust,untrust,{p},53,udp,allow,512",
    "2026-11-21T10:{m:02d}:{s:02d}Z bastion-0{d} sshd[{c}]: Failed password for invalid user admin "
    "from 192.168.{a}.{b} port {p} ssh2",
)


# ---------------------------------------------------------------------------
# Hardware / provenance helpers
# ---------------------------------------------------------------------------


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run_quiet(argv: Sequence[str], *, cwd: Path | None = None, timeout_s: float = 5.0) -> str | None:
    """Run a fixed argv (never a shell) and return stripped stdout, or None on failure."""
    exe = shutil.which(argv[0])
    if exe is None:
        return None
    try:
        proc = subprocess.run(
            [exe, *argv[1:]],
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def query_gpu_inventory() -> list[dict[str, Any]]:
    """Return `[{name, memory_total_mib}]` from `nvidia-smi` (empty list when unavailable)."""
    out = _run_quiet(["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"])
    gpus: list[dict[str, Any]] = []
    if not out:
        return gpus
    for line in out.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 2 and parts[1].replace(".", "", 1).isdigit():
            gpus.append({"name": parts[0], "memory_total_mib": int(float(parts[1]))})
    return gpus


def query_vram_used_mib() -> int | None:
    """Return current used VRAM (MiB) on GPU 0 via `nvidia-smi`, or None."""
    out = _run_quiet(["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"], timeout_s=3.0)
    if not out:
        return None
    first = out.splitlines()[0].strip()
    try:
        return int(float(first))
    except ValueError:
        return None


def detect_hardware_label() -> str:
    """Build e.g. `NVIDIA GeForce RTX 5090 (32 GB VRAM) - Windows-11-... Local GPU`."""
    plat = platform.platform()
    gpus = query_gpu_inventory()
    if not gpus:
        return f"Unknown GPU (nvidia-smi unavailable) — {plat}"
    g0 = gpus[0]
    vram_gb = int(round(int(g0["memory_total_mib"]) / 1024.0))
    return f"{g0['name']} ({vram_gb} GB VRAM) — {plat} Local GPU"


def short_gpu_tag(hardware_label: str) -> str:
    """Extract a compact accelerator tag (e.g. `RTX 5090`) for banners."""
    m = re.search(r"(RTX\s*\d{3,4}\w*|[AH]\d{2,3}\w*|L4\w*|M\d\s*(?:Pro|Max|Ultra)?)", hardware_label)
    if m:
        return m.group(1).strip()
    return hardware_label.split("(")[0].strip()[:40] or "LOCAL GPU"


def git_provenance(root: Path) -> dict[str, Any]:
    sha = _run_quiet(["git", "rev-parse", "--short", "HEAD"], cwd=root)
    status = _run_quiet(["git", "status", "--porcelain"], cwd=root)
    dirty_tracked = [ln for ln in (status or "").splitlines() if len(ln) >= 2 and ln[:2] not in ("??", "!!")]
    return {"git_commit": sha or "unknown", "git_dirty_tracked": bool(dirty_tracked)}


class VramSampler:
    """Background `nvidia-smi` poller capturing start / peak used VRAM during a call."""

    def __init__(self, enabled: bool, *, interval_s: float = 0.2) -> None:
        self.enabled = bool(enabled) and shutil.which("nvidia-smi") is not None
        self.interval_s = interval_s
        self.start_mib: int | None = None
        self.peak_mib: int | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _poll(self) -> None:
        while not self._stop.is_set():
            used = query_vram_used_mib()
            if used is not None:
                self.peak_mib = used if self.peak_mib is None else max(self.peak_mib, used)
            self._stop.wait(self.interval_s)

    def __enter__(self) -> VramSampler:
        if self.enabled:
            self.start_mib = query_vram_used_mib()
            self.peak_mib = self.start_mib
            self._thread = threading.Thread(target=self._poll, name="vram-sampler", daemon=True)
            self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._thread is not None:
            self._stop.set()
            self._thread.join(timeout=5.0)
            final = query_vram_used_mib()
            if final is not None:
                self.peak_mib = final if self.peak_mib is None else max(self.peak_mib, final)


# ---------------------------------------------------------------------------
# Streaming LLM wrapper (real TTFT / ITL inside the paired evaluator)
# ---------------------------------------------------------------------------


class StreamingLiveLLM:
    """`LLMAdapter` wrapper that issues every C4 call over SSE to capture true TTFT / ITL."""

    def __init__(self, inner: HttpLLMAdapter, *, declare_mock: bool = False) -> None:
        self._inner = inner
        self.meta: AdapterMeta = (
            AdapterMeta(mode="mock", is_mock=True, label="mock-http-llm-test-harness")
            if declare_mock
            else inner.meta
        )
        self.profiles: list[StreamingProfile] = []
        self.errors: int = 0

    def health(self) -> bool:
        return self._inner.health()

    def verify_pid_liveness(self) -> bool:
        return self._inner.verify_pid_liveness()

    def tokenize(self, text: str) -> int:
        return self._inner.tokenize(text)

    def chat_completions(
        self,
        request_payload: dict[str, Any],
        *,
        timeout_s: float,
        max_read_bytes: int = 65536,
    ) -> LLMCompletionResult:
        try:
            prof = self._inner.profile_streaming_call(
                request_payload, timeout_s=timeout_s, max_read_bytes=max_read_bytes
            )
        except WorkbenchError:
            self.errors += 1
            raise
        self.profiles.append(prof)
        return LLMCompletionResult(
            raw_bytes=prof.raw_bytes,
            prefill_ms=round(prof.ttft_ms, 3),
            decode_ms=round(max(0.0, prof.total_ms - prof.ttft_ms), 3),
            prompt_tokens=prof.prompt_tokens,
            completion_tokens=prof.completion_tokens,
            total_tokens=prof.prompt_tokens + prof.completion_tokens,
            finish_reason=prof.finish_reason,
            tokens_per_second=prof.decode_tok_s,
        )


# ---------------------------------------------------------------------------
# Stats helpers
# ---------------------------------------------------------------------------


def _pct(vals: Sequence[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(float(v) for v in vals)
    if len(s) == 1:
        return s[0]
    idx = q * (len(s) - 1)
    lo, hi = int(math.floor(idx)), int(math.ceil(idx))
    return s[lo] if lo == hi else s[lo] * (hi - idx) + s[hi] * (idx - lo)


def latency_distribution(profiles: Sequence[StreamingProfile]) -> dict[str, Any]:
    ttft = [p.ttft_ms for p in profiles]
    itl = [p.itl_ms_mean for p in profiles if p.completion_chunks > 1]
    tps = [p.decode_tok_s for p in profiles if p.decode_tok_s > 0]
    return {
        "n_calls": len(profiles),
        "calls_with_provider_completion_usage": sum(not p.completion_tokens_estimated for p in profiles),
        "calls_with_measured_decode_rate": len(tps),
        "timing_basis": "First content chunk and inter-chunk arrival times on the client.",
        "ttft_ms": {
            "mean": round(statistics.fmean(ttft), 3) if ttft else 0.0,
            "p50": round(_pct(ttft, 0.50), 3),
            "p95": round(_pct(ttft, 0.95), 3),
            "max": round(max(ttft), 3) if ttft else 0.0,
        },
        "itl_ms": {
            "mean": round(statistics.fmean(itl), 3) if itl else 0.0,
            "p50": round(_pct(itl, 0.50), 3),
            "p95": round(_pct(itl, 0.95), 3),
        },
        "decode_tok_s": {
            "median": round(statistics.median(tps), 3) if tps else 0.0,
            "p05": round(_pct(tps, 0.05), 3),
        },
    }


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=False, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Case staging / RepairCase construction (shared by nfr11 + eval)
# ---------------------------------------------------------------------------


def stage_cases(cases_dirs: Sequence[Path], dest: Path) -> list[Path]:
    """Copy `case_*.json` from every cases dir into one flat dir (dedup by file name)."""
    dest.mkdir(parents=True, exist_ok=True)
    staged: list[Path] = []
    seen: set[str] = set()
    for cdir in cases_dirs:
        for fp in sorted(cdir.glob("case_*.json")):
            if fp.name in seen:
                continue
            seen.add(fp.name)
            target = dest / fp.name
            shutil.copyfile(fp, target)
            staged.append(target)
    return staged


def _seed_es_for_case(es: MockESAdapter, bundle: CaseBundle) -> dict[str, Any]:
    base = strip_es_pipeline_timestamps(bundle.base_pipeline_body or {})
    es.seed_pipeline("eval-es", bundle.base_pipeline, base)
    es.seed_pipeline("sandbox-es", bundle.base_pipeline, base)
    if bundle.index_mapping:
        es.set_index_mapping(bundle.index_name, bundle.index_mapping)
    return base


def build_repair_case_for(
    bundle: CaseBundle,
    *,
    job_id: str,
    llm: Any,
    schemas: SchemaRegistry,
    cas: CASStore,
    config: WorkbenchConfig,
    model_profile: dict[str, Any],
    system_prompt: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return `(repair_case, cleaned_base_pipeline)` exactly as the C4 benchmark arm builds it."""
    es = MockESAdapter()
    base = _seed_es_for_case(es, bundle)
    raw_crit = bundle.oracle.get("critical_fields") if isinstance(bundle.oracle, dict) else None
    crit = [str(f) for f in raw_crit] if isinstance(raw_crit, list) else None
    loc = localize_suspects(
        pipeline=base,
        shown_failing=bundle.shown_failing,
        es_read=ESReadClient(es),
        critical_fields=crit,
    )
    built = build_and_check_budget(
        job_id=job_id,
        bundle=bundle,
        base_pipeline_body=base,
        suspects=loc.suspects,
        hints=loc.hints,
        system_prompt_text=system_prompt,
        llm=llm,
        max_input_tokens=int(model_profile.get("max_input_tokens", 14336)),
        schemas=schemas,
        cas=cas,
        config=config,
        raise_on_exceeded=False,
    )
    return built.repair_case, base


# ---------------------------------------------------------------------------
# T2: 5-step prompt-length sweep (TTFT / ITL / decode tok/s / VRAM)
# ---------------------------------------------------------------------------


def _pad_line(i: int) -> str:
    tpl = _PAD_TEMPLATES[i % len(_PAD_TEMPLATES)]
    return tpl.format(m=(i // 60) % 60, s=i % 60, d=1 + i % 3, c=100000 + i, a=10 + i % 200, b=1 + i % 250, p=40000 + i % 20000)


def build_sweep_messages(llm: HttpLLMAdapter, target_tokens: int) -> tuple[list[dict[str, str]], int]:
    """Build chat messages whose prompt is approximately `target_tokens` long."""
    system = "You are a SIEM log-parsing assistant. Produce a thorough structured technical summary."
    instruction = (
        "\n\nWrite a detailed multi-line JSON summary (at least 100 tokens) covering every vendor "
        "format, timestamp syntax, source/destination IP and port fields, protocol tokens, and "
        "potential parser drift hazards observed in the log excerpt above."
    )
    overhead = llm.tokenize(system + instruction) + 16
    sample = "\n".join(_pad_line(i) for i in range(48))
    per_line = max(1.0, llm.tokenize(sample) / 48.0)
    n_lines = max(1, int((max(0, target_tokens - overhead)) / per_line))
    body = "\n".join(_pad_line(i) for i in range(n_lines))
    measured = llm.tokenize(system + body + instruction) + 16
    # One deterministic correction step toward the target
    if measured > 0 and abs(measured - target_tokens) > 0.05 * target_tokens:
        n_lines = max(1, int(n_lines * (target_tokens / measured)))
        body = "\n".join(_pad_line(i) for i in range(n_lines))
        measured = llm.tokenize(system + body + instruction) + 16
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": "Log excerpt:\n" + body + instruction},
    ]
    return messages, measured


def run_t2_sweep(
    llm: HttpLLMAdapter,
    *,
    model_id: str,
    sweep_tokens: Sequence[int],
    max_tokens: int,
    repeats: int,
    timeout_s: float,
    vram_enabled: bool,
    seed: int,
) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for target in sweep_tokens:
        messages, est_tokens = build_sweep_messages(llm, int(target))
        req: dict[str, Any] = {
            "model": model_id,
            "messages": messages,
            "temperature": 0,
            "seed": seed,
            "max_tokens": int(max_tokens),
            "cache_prompt": False,
        }
        runs: list[dict[str, Any]] = []
        vram_start: int | None = None
        vram_peak: int | None = None
        err: str | None = None
        for _ in range(max(1, repeats)):
            try:
                with VramSampler(vram_enabled) as vs:
                    prof = llm.profile_streaming_call(req, timeout_s=timeout_s, max_read_bytes=65536)
            except WorkbenchError as exc:
                err = f"{exc.reason_code.value}: {exc.detail}"[:240]
                break
            if vs.start_mib is not None:
                vram_start = vs.start_mib if vram_start is None else min(vram_start, vs.start_mib)
            if vs.peak_mib is not None:
                vram_peak = vs.peak_mib if vram_peak is None else max(vram_peak, vs.peak_mib)
            runs.append(
                {
                    "ttft_ms": prof.ttft_ms,
                    "itl_ms_mean": prof.itl_ms_mean,
                    "itl_ms_p50": prof.itl_ms_p50,
                    "itl_ms_p95": prof.itl_ms_p95,
                    "decode_tok_s": prof.decode_tok_s,
                    "total_ms": prof.total_ms,
                    "prompt_tokens": prof.prompt_tokens,
                    "completion_tokens": prof.completion_tokens,
                    "completion_tokens_estimated": prof.completion_tokens_estimated,
                    "finish_reason": prof.finish_reason,
                }
            )

        def _med(key: str, rows: list[dict[str, Any]] = runs) -> float:
            vals = [float(r[key]) for r in rows]
            return round(statistics.median(vals), 3) if vals else 0.0

        server_prompt_tokens = max((int(r["prompt_tokens"]) for r in runs), default=0)
        steps.append(
            {
                "target_prompt_tokens": int(target),
                "estimated_prompt_tokens": int(est_tokens),
                "server_prompt_tokens": server_prompt_tokens,
                "prompt_tokens": server_prompt_tokens or int(est_tokens),
                "tokenizer_source": llm.last_tokenize_source,
                "repeats_ok": len(runs),
                "repeats_with_provider_completion_usage": sum(not r["completion_tokens_estimated"] for r in runs),
                "repeats_with_measured_decode_rate": sum(r["decode_tok_s"] > 0 for r in runs),
                "ttft_ms": _med("ttft_ms"),
                "itl_ms": _med("itl_ms_mean"),
                "itl_ms_p50": _med("itl_ms_p50"),
                "itl_ms_p95": _med("itl_ms_p95"),
                "decode_tok_s": _med("decode_tok_s"),
                "total_ms": _med("total_ms"),
                "completion_tokens": int(_med("completion_tokens")),
                "finish_reason": runs[-1]["finish_reason"] if runs else None,
                "vram_used_mib": vram_start,
                "vram_peak_mib": vram_peak,
                "nfr1_ceiling_s": NFR1_CEILING_S,
                "median_below_target": bool(runs) and _med("total_ms") / 1000.0 < NFR1_CEILING_S,
                "error": err,
            }
        )
        print(
            f"[t2] target={target:>6} tok -> prompt={steps[-1]['prompt_tokens']:>6} "
            f"TTFT={steps[-1]['ttft_ms']:.1f} ms ITL={steps[-1]['itl_ms']:.2f} ms/tok "
            f"decode={steps[-1]['decode_tok_s']:.1f} tok/s peakVRAM={vram_peak} MiB err={err}"
        )
    return steps


# ---------------------------------------------------------------------------
# NFR-11: schema-validity screen + k-fold deterministic repeat agreement
# ---------------------------------------------------------------------------


def distinct_prompt_screen(records: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Count the first scheduled result per distinct substantive prompt, including errors."""
    first: dict[str, dict[str, Any]] = {}
    missing = 0
    for rec in records:
        if rec.get("phase") == "repeat":
            continue
        digest = rec.get("prompt_content_sha256")
        if digest is None:
            missing += 1
        else:
            first.setdefault(str(digest), rec)
    total = len(first)
    valid = sum(bool(r["schema_valid"]) for r in first.values())
    schema_pass = (missing == 0 and total >= NFR11_MIN_PROMPTS and total - valid <= 1
                   and valid / total >= NFR11_SCHEMA_VALID_THRESHOLD)
    return {
        "min_distinct_prompts": NFR11_MIN_PROMPTS,
        "distinct_prompts": total,
        "distinct_schema_valid": valid,
        "distinct_schema_valid_rate": valid / total if total else None,
        "calls_without_prompt_identity": missing,
        "schema_screen_pass": schema_pass,
        # This runner does not establish the prospective dev set, reject controls or regressions.
        "gate_pass": None if schema_pass else False,
        "qualification_status": "controls_and_corpus_pending" if schema_pass else "schema_screen_failed",
    }


def schedule_nfr11(
    loaded: Sequence[tuple[dict[str, Any], CaseBundle]],
    calls: int | None,
    corpus_path: Path | None,
) -> tuple[list[CaseBundle], str | None]:
    """Load predeclared dev/non-test slugs or run a clearly labelled replay diagnostic."""
    ordered = sorted((bundle for _, bundle in loaded), key=lambda b: str(b.slug or b.case_id))
    if not ordered or (calls is not None and calls <= 0):
        raise ValueError("The NFR-11 screen requires at least one case and one requested call")
    if corpus_path is None:
        n = 3 * len(ordered) if calls is None else calls
        return [ordered[i % len(ordered)] for i in range(n)], None
    data = corpus_path.read_bytes()
    manifest = json.loads(data)
    if not isinstance(manifest, dict):
        raise ValueError("Expected an NFR-11 corpus manifest object")
    dev, synthetic = manifest.get("dev"), manifest.get("non_test_synthetic")
    if not isinstance(dev, list) or len(dev) != 26 or not isinstance(synthetic, list) or len(synthetic) < 74:
        raise ValueError("NFR-11 requires 26 dev and at least 74 non-test synthetic slugs")
    enrollment = [*dev, *synthetic]
    if not all(isinstance(slug, str) for slug in enrollment) or len(set(enrollment)) != len(enrollment):
        raise ValueError("NFR-11 corpus lists must name unique disjoint case slugs")
    by_slug = {str(b.slug or b.case_id): b for b in ordered}
    if len(by_slug) != len(ordered) or any(slug not in by_slug for slug in enrollment):
        raise ValueError("NFR-11 manifest has missing or ambiguous case slugs")
    schedule = [by_slug[slug] for slug in [*enrollment, *dev, *dev]]
    if calls is not None and calls != len(schedule):
        raise ValueError("With a frozen NFR-11 corpus, use its full scheduled call count")
    return schedule, sha256_prefixed(data)


def run_nfr11_screen(
    llm: HttpLLMAdapter,
    loaded: Sequence[tuple[dict[str, Any], CaseBundle]],
    *,
    calls: int | None,
    corpus_path: Path | None = None,
    config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
    model_profile: dict[str, Any],
) -> dict[str, Any]:
    system_prompt = config.prompt_path.read_text(encoding="utf-8") if config.prompt_path.is_file() else ""
    scheduled, corpus_digest = schedule_nfr11(loaded, calls, corpus_path)
    cache: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    records: list[dict[str, Any]] = []
    seen_slugs: set[str] = set()
    for i, bundle in enumerate(scheduled):
        slug = str(bundle.slug or bundle.case_id)
        rec: dict[str, Any] = {
            "call": i + 1, "slug": slug, "family": bundle.family,
            "phase": "repeat" if slug in seen_slugs else "screen",
        }
        seen_slugs.add(slug)
        t0 = time.perf_counter()
        try:
            if slug not in cache:
                cache[slug] = build_repair_case_for(
                    bundle,
                    job_id=f"nfr11-{slug}",
                    llm=llm,
                    schemas=schemas,
                    cas=cas,
                    config=config,
                    model_profile=model_profile,
                    system_prompt=system_prompt,
                )
            repair_case, base = cache[slug]
            # Ignore per-submission IDs/timestamps so relabelling a prompt cannot inflate n.
            prompt_content = {k: v for k, v in repair_case.items() if k not in {"job_id", "case_id", "created_at"}}
            rec["prompt_content_sha256"] = sha256_prefixed(canonical_json_bytes(prompt_content))
            out = invoke_c4(
                repair_case=repair_case,
                attempt_no=1,
                prior_feedback=None,
                llm=llm,
                schemas=schemas,
                config=config,
                model_profile=model_profile,
            )
        except WorkbenchError as exc:
            rec.update(
                {
                    "infra_error": exc.reason_code.value,
                    "json_valid": False,
                    "schema_valid": False,
                    "c5_valid": False,
                    "kind": None,
                    "reply_sha256": None,
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }
            )
            records.append(rec)
            continue
        raw = out.raw_bytes
        json_ok = False
        schema_ok = False
        kind: str | None = None
        schema_error: str | None = None
        try:
            obj = json.loads(raw.decode("utf-8"))
            json_ok = True
            schemas.validate("C4RawReply v1", obj)
            schema_ok = True
            kind = str(obj.get("kind")) if isinstance(obj, dict) else None
        except Exception as exc:  # json / unicode / jsonschema errors all count as invalid
            schema_error = type(exc).__name__
        lint = lint_raw_reply(
            raw,
            job_id=f"nfr11-{i + 1:03d}",
            case_id=bundle.case_id,
            attempt=1,
            producer="C4 Proposer",
            repairer="c4",
            model_id=out.model_id,
            request_digest=out.request_digest,
            base_pipelines={bundle.base_pipeline: base},
            schemas=schemas,
            cas=cas,
            persist_to_cas=False,
        )
        rejection_code = (
            str(lint.rejection.get("reason_code")) if (not lint.ok and isinstance(lint.rejection, dict)) else None
        )
        rec.update(
            {
                "infra_error": None,
                "json_valid": json_ok,
                "schema_valid": schema_ok,
                "c5_valid": bool(lint.ok),
                "c5_reason_code": rejection_code,
                "schema_error": schema_error,
                "kind": kind,
                "reply_sha256": sha256_prefixed(raw),
                "request_sha256": out.request_digest,
                "reply_bytes": len(raw),
                "prompt_tokens": out.completion.prompt_tokens,
                "completion_tokens": out.completion.completion_tokens,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }
        )
        records.append(rec)
        print(
            f"[nfr11] {i + 1:>3}/{len(scheduled)} {slug:<44} json={json_ok} schema={schema_ok} "
            f"c5={lint.ok} kind={kind}"
        )

    n = len(records)
    k_json = sum(1 for r in records if r["json_valid"])
    k_schema = sum(1 for r in records if r["schema_valid"])
    k_c5 = sum(1 for r in records if r["c5_valid"])
    k_infra = sum(1 for r in records if r.get("infra_error"))
    groups: dict[str, list[str | None]] = {}
    for r in records:
        groups.setdefault(str(r["slug"]), []).append(r.get("reply_sha256"))
    rep_groups = {s: v for s, v in groups.items() if len(v) >= 2}
    agree = sum(1 for v in rep_groups.values() if None not in v and len(set(v)) == 1)
    pair_total = 0
    pair_agree = 0
    for v in rep_groups.values():
        for a in range(len(v)):
            for b in range(a + 1, len(v)):
                pair_total += 1
                pair_agree += int(v[a] is not None and v[a] == v[b])
    schema_wil = wilson_ci(k_schema, n)
    lat = [float(r["latency_ms"]) for r in records]
    kinds: dict[str, int] = {}
    for r in records:
        kinds[str(r.get("kind"))] = kinds.get(str(r.get("kind")), 0) + 1
    c5_codes: dict[str, int] = {}
    for r in records:
        code = r.get("c5_reason_code")
        if code:
            c5_codes[str(code)] = c5_codes.get(str(code), 0) + 1
    schema_rate = round(k_schema / n, 6) if n else 0.0
    return {
        "total_calls": n,
        "distinct_cases": len(groups),
        "corpus_manifest_sha256": corpus_digest,
        "screen_mode": "predeclared_dev_and_synthetic" if corpus_digest else "diagnostic_replay",
        "json_valid": k_json,
        "schema_valid": k_schema,
        "c5_valid": k_c5,
        "infra_errors": k_infra,
        "json_valid_rate": round(k_json / n, 6) if n else 0.0,
        "schema_valid_rate": schema_rate,
        "c5_valid_rate": round(k_c5 / n, 6) if n else 0.0,
        "schema_valid_wilson95": {"lo": schema_wil.ci_lo, "hi": schema_wil.ci_hi},
        "kind_counts": dict(sorted(kinds.items())),
        "c5_rejection_codes": dict(sorted(c5_codes.items())),
        "repeat_groups": len(rep_groups),
        "repeat_group_agreement": agree,
        "deterministic_agreement_rate": round(agree / len(rep_groups), 6) if rep_groups else None,
        "pairwise_agreement_rate": round(pair_agree / pair_total, 6) if pair_total else None,
        "latency_ms": {"p50": round(_pct(lat, 0.5), 3), "p95": round(_pct(lat, 0.95), 3)},
        "gate_threshold_schema_valid_rate": NFR11_SCHEMA_VALID_THRESHOLD,
        **distinct_prompt_screen(records),
        "per_call": records,
    }


# ---------------------------------------------------------------------------
# Eval: paired C4 (live) vs B1 v1 over n >= 30 cases
# ---------------------------------------------------------------------------


def annotate_runs_csv(path: Path, extra: dict[str, Any]) -> int:
    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)
        fields = list(reader.fieldnames or [])
    new_fields = fields + [k for k in extra if k not in fields]
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=new_fields)
        writer.writeheader()
        for row in rows:
            row.update({k: v for k, v in extra.items()})
            writer.writerow(row)
    return len(rows)


def write_eval_tables(summary: dict[str, Any], md_path: Path, tex_path: Path, *, banner: str) -> None:
    rows = summary.get("pareto_summary", []) or []
    mc = summary.get("mcnemar_exact", {}) or {}
    st = summary.get("cluster_sign_test", {}) or {}
    header = ["Arm", "n", "Passed", "Pass rate", "95% cluster-bootstrap CI", "95% Wilson CI", "p50 latency (s)", "p95 latency (s)", "Abstain rate"]
    body: list[list[str]] = []
    for r in rows:
        label = ARM_STYLE.get(str(r["arm"]), (str(r["arm"]), ""))[0]
        body.append(
            [
                label,
                str(r["n_cases"]),
                str(r["passed_count"]),
                f"{float(r['automated_gate_pass_rate']):.3f}",
                f"[{float(r['bootstrap_ci_lo']):.3f}, {float(r['bootstrap_ci_hi']):.3f}]",
                f"[{float(r['wilson_ci_lo']):.3f}, {float(r['wilson_ci_hi']):.3f}]",
                f"{float(r['p50_latency_ms']) / 1000.0:.3f}",
                f"{float(r['p95_latency_ms']) / 1000.0:.3f}",
                f"{float(r['abstain_rate']):.3f}",
            ]
        )
    foot = (
        f"Verdict (ADR-033): {summary.get('verdict')} ({summary.get('verdict_reason')}); "
        f"exact McNemar p={mc.get('p_value')} (b={mc.get('b_c4_only')}, c={mc.get('c_b1_only')}); "
        f"cluster sign-test p={st.get('p_value')} (+{st.get('pos_clusters')}/-{st.get('neg_clusters')}/={st.get('tied_clusters')}); "
        f"paired conditional MDE(80%)={summary.get('paired_mde_80')}"
    )
    md = [f"<!-- {banner} -->", f"**{banner}**", "", "| " + " | ".join(header) + " |", "|" + "|".join(["---"] * len(header)) + "|"]
    md += ["| " + " | ".join(r) + " |" for r in body]
    md += ["", foot, ""]
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text("\n".join(md), encoding="utf-8")

    def _tex(s: str) -> str:
        for a, b in (("\\", "\\textbackslash{}"), ("&", "\\&"), ("%", "\\%"), ("_", "\\_"), ("#", "\\#"), ("$", "\\$")):
            s = s.replace(a, b)
        return s

    tex = [
        f"% {banner}",
        "\\begin{table}[t]",
        "\\centering\\small",
        "\\begin{tabular}{l" + "r" * (len(header) - 1) + "}",
        "\\hline",
        " & ".join(_tex(h) for h in header) + " \\\\",
        "\\hline",
    ]
    tex += [" & ".join(_tex(c) for c in r) + " \\\\" for r in body]
    tex += [
        "\\hline",
        "\\end{tabular}",
        f"\\caption{{{_tex(banner)} {_tex(foot)}}}",
        "\\label{tab:eval-live-gpu}",
        "\\end{table}",
        "",
    ]
    tex_path.write_text("\n".join(tex), encoding="utf-8")


# ---------------------------------------------------------------------------
# Figures (ReportLab vector PDF + PyMuPDF 300-DPI PNG)
# ---------------------------------------------------------------------------


def _rasterize(pdf_path: Path, png_path: Path) -> None:
    import fitz

    doc = fitz.open(str(pdf_path))
    try:
        doc[0].get_pixmap(dpi=300, alpha=False).save(str(png_path))
    finally:
        doc.close()


def _chrome(c: Any, w: float, h: float, title: str, subtitle: str, banner: str) -> None:
    from reportlab.lib.colors import HexColor

    c.setFillColor(HexColor("#FFFFFF"))
    c.rect(0, 0, w, h, stroke=0, fill=1)
    c.setFillColor(HexColor(OKABE_ITO["blue"]))
    c.rect(0, h - 5, w, 5, stroke=0, fill=1)
    size = 12.0
    while size > 8.5 and c.stringWidth(title, "Helvetica-Bold", size) > w - 72:
        size -= 0.4
    c.setFillColor(HexColor(OKABE_ITO["ink"]))
    c.setFont("Helvetica-Bold", size)
    c.drawString(36, h - 28, title)
    sub = 8.4
    while sub > 6.4 and c.stringWidth(subtitle, "Helvetica", sub) > w - 72:
        sub -= 0.3
    c.setFillColor(HexColor(OKABE_ITO["gray"]))
    c.setFont("Helvetica", sub)
    c.drawString(36, h - 42, subtitle)
    c.setFillColor(HexColor("#E8F4FB"))
    c.setStrokeColor(HexColor(OKABE_ITO["blue"]))
    c.setLineWidth(0.75)
    c.roundRect(36, h - 62, w - 72, 14, 3, stroke=1, fill=1)
    c.setFillColor(HexColor("#003A5C"))
    bsize = 7.6
    while bsize > 5.5 and c.stringWidth(banner, "Helvetica-Bold", bsize) > w - 84:
        bsize -= 0.3
    c.setFont("Helvetica-Bold", bsize)
    c.drawCentredString(w / 2.0, h - 57.5, banner)
    c.setFillColor(HexColor("#777777"))
    c.setFont("Helvetica", 7.0)
    c.drawRightString(w - 36, 12, "MAAI-7102-002 | Okabe-Ito palette | generated by scripts/run_t2_live_gpu.py")


def render_fig5(summary: dict[str, Any], pdf_path: Path, png_path: Path, *, banner: str, model_id: str, hardware_label: str) -> None:
    from reportlab.lib.colors import HexColor
    from reportlab.pdfgen import canvas as rl_canvas

    w, h = 640.0, 410.0
    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    c = rl_canvas.Canvas(str(pdf_path), pagesize=(w, h))
    arm_cis = summary.get("arm_bootstrap_cis", {}) or {}
    arms = [a for a in ("c4", "b1_v1", "c4_no_c3", "c4_no_retry") if a in arm_cis]
    n_cases = int((arm_cis.get("c4") or {}).get("n_cases", 0))
    n_clusters = int((arm_cis.get("c4") or {}).get("n_clusters", 0))
    c4p = float((arm_cis.get("c4") or {}).get("point", 0.0))
    b1p = float((arm_cis.get("b1_v1") or {}).get("point", 0.0))
    mc = summary.get("mcnemar_exact", {}) or {}
    title = f"Live-GPU C4 {c4p:.1%} vs B1 v1 {b1p:.1%} Gate-Pass Rate (n={n_cases} cases, {n_clusters} clusters)"
    subtitle = (
        f"95% cluster-bootstrap CIs (10k reps) | exact McNemar p={mc.get('p_value')} "
        f"(b={mc.get('b_c4_only')}, c={mc.get('c_b1_only')}) | ADR-033 verdict: {summary.get('verdict')} | "
        f"model={model_id}"
    )
    _chrome(c, w, h, title, subtitle, banner)
    px, py, pw, ph = 70.0, 78.0, 452.0, 240.0
    c.setFillColor(HexColor(OKABE_ITO["panel"]))
    c.rect(px, py, pw, ph, stroke=0, fill=1)
    c.setFont("Helvetica", 8.2)
    for pct in (0, 20, 40, 60, 80, 100):
        yy = py + pct / 100.0 * ph
        c.setStrokeColor(HexColor(OKABE_ITO["grid"]))
        c.setLineWidth(0.6)
        c.line(px, yy, px + pw, yy)
        c.setFillColor(HexColor(OKABE_ITO["gray"]))
        c.drawRightString(px - 8, yy - 3, f"{pct}%")
    y40 = py + 0.40 * ph
    c.setStrokeColor(HexColor(OKABE_ITO["vermilion"]))
    c.setDash(4, 3)
    c.line(px, y40, px + pw + 4, y40)
    c.setDash()
    c.setFillColor(HexColor(OKABE_ITO["vermilion"]))
    c.setFont("Helvetica-BoldOblique", 7.4)
    c.drawString(px + pw + 8, y40 + 2, "40% viability floor")
    c.setFont("Helvetica-Oblique", 7.2)
    c.drawString(px + pw + 8, y40 - 8, "(ADR-033)")
    slot = pw / max(1, len(arms))
    bar_w = min(56.0, slot * 0.46)
    for i, arm in enumerate(arms):
        ci = arm_cis[arm]
        pt, lo, hi = float(ci["point"]), float(ci["ci_lo"]), float(ci["ci_hi"])
        label, color = ARM_STYLE.get(arm, (arm, OKABE_ITO["gray"]))
        cx = px + (i + 0.5) * slot
        c.setFillColor(HexColor(color))
        c.setFillAlpha(0.30)
        c.rect(cx - bar_w / 2, py, bar_w, max(0.0, min(1.0, pt)) * ph, stroke=0, fill=1)
        c.setFillAlpha(1.0)
        c.setStrokeColor(HexColor(color))
        c.setLineWidth(1.4)
        c.rect(cx - bar_w / 2, py, bar_w, max(0.0, min(1.0, pt)) * ph, stroke=1, fill=0)
        ylo, yhi, ypt = (py + max(0.0, min(1.0, v)) * ph for v in (lo, hi, pt))
        c.setStrokeColor(HexColor(OKABE_ITO["ink"]))
        c.setLineWidth(1.5)
        c.line(cx, ylo, cx, yhi)
        c.line(cx - 6, ylo, cx + 6, ylo)
        c.line(cx - 6, yhi, cx + 6, yhi)
        c.setFillColor(HexColor(color))
        c.circle(cx, ypt, 4.2, stroke=0, fill=1)
        c.setFillColor(HexColor(OKABE_ITO["ink"]))
        c.setFont("Helvetica-Bold", 8.6)
        c.drawCentredString(cx, min(py + ph + 5, yhi + 7), f"{pt:.1%}")
        c.setFont("Helvetica", 7.8)
        c.drawCentredString(cx, py - 15, label)
        c.setFillColor(HexColor(OKABE_ITO["gray"]))
        c.setFont("Helvetica", 7.0)
        c.drawCentredString(cx, py - 26, f"95% CI [{lo:.1%}, {hi:.1%}]")
    c.setStrokeColor(HexColor(OKABE_ITO["ink"]))
    c.setLineWidth(1.0)
    c.line(px, py, px, py + ph)
    c.line(px, py, px + pw, py)
    c.saveState()
    c.translate(24, py + ph / 2)
    c.rotate(90)
    c.setFont("Helvetica-Bold", 8.2)
    c.setFillColor(HexColor(OKABE_ITO["ink"]))
    c.drawCentredString(0, 0, "Automated gate-pass rate (G1-G6, held-out)")
    c.restoreState()
    c.setFillColor(HexColor(OKABE_ITO["gray"]))
    c.setFont("Helvetica", 7.2)
    c.drawString(px, 30, f"Hardware: {hardware_label}"[:150])
    c.showPage()
    c.save()
    _rasterize(pdf_path, png_path)


def render_fig6(steps: Sequence[dict[str, Any]], pdf_path: Path, png_path: Path, *, banner: str, model_id: str, hardware_label: str) -> None:
    from reportlab.lib.colors import HexColor
    from reportlab.pdfgen import canvas as rl_canvas

    ok = [s for s in steps if not s.get("error") and s.get("repeats_ok", 0) > 0]
    w, h = 680.0, 420.0
    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    c = rl_canvas.Canvas(str(pdf_path), pagesize=(w, h))
    max_ttft_s = max((float(s["ttft_ms"]) / 1000.0 for s in ok), default=0.0)
    peak = max((int(s["vram_peak_mib"]) for s in ok if s.get("vram_peak_mib") is not None), default=None)
    title = (
        f"T2 Inference Scaling: TTFT <= {max_ttft_s:.2f} s at {max((int(s['prompt_tokens']) for s in ok), default=0)} "
        f"prompt tokens ({NFR1_CEILING_S:.0f} s NFR-1 ceiling)"
    )
    subtitle = f"Streamed SSE TTFT, inter-token latency and peak VRAM per sweep step | model={model_id} | peak VRAM={peak} MiB"
    _chrome(c, w, h, title, subtitle, banner)

    xs = [max(1.0, float(s["prompt_tokens"])) for s in ok] or [128.0, 12288.0]
    xmin_l = math.log10(min(xs) / 1.5)
    xmax_l = math.log10(max(xs) * 1.5)

    def xmap(px: float, pw: float, v: float) -> float:
        return px + (math.log10(max(1.0, v)) - xmin_l) / max(1e-9, xmax_l - xmin_l) * pw

    # Left panel: TTFT (s) on log10 y-axis vs NFR-1 200 s ceiling
    px, py, pw, ph = 62.0, 80.0, 262.0, 236.0
    c.setFillColor(HexColor(OKABE_ITO["panel"]))
    c.rect(px, py, pw, ph, stroke=0, fill=1)
    ttfts = [max(1e-3, float(s["ttft_ms"]) / 1000.0) for s in ok] or [0.01]
    ymin_l = math.floor(math.log10(min(ttfts))) - 0.2
    ymax_l = math.log10(NFR1_CEILING_S) + 0.4

    def ymap(v: float) -> float:
        return py + (math.log10(max(1e-6, v)) - ymin_l) / (ymax_l - ymin_l) * ph

    c.setFont("Helvetica", 7.4)
    for e in range(int(math.ceil(ymin_l)), int(math.floor(ymax_l)) + 1):
        yy = ymap(10.0**e)
        c.setStrokeColor(HexColor(OKABE_ITO["grid"]))
        c.line(px, yy, px + pw, yy)
        c.setFillColor(HexColor(OKABE_ITO["gray"]))
        c.drawRightString(px - 5, yy - 3, f"{10.0**e:g} s")
    yn = ymap(NFR1_CEILING_S)
    c.setStrokeColor(HexColor(OKABE_ITO["vermilion"]))
    c.setDash(4, 3)
    c.line(px, yn, px + pw, yn)
    c.setDash()
    c.setFillColor(HexColor(OKABE_ITO["vermilion"]))
    c.setFont("Helvetica-Bold", 7.2)
    c.drawRightString(px + pw - 4, yn + 3, "NFR-1 ceiling (200 s)")
    pts = [(xmap(px, pw, float(s["prompt_tokens"])), ymap(max(1e-3, float(s["ttft_ms"]) / 1000.0))) for s in ok]
    c.setStrokeColor(HexColor(OKABE_ITO["blue"]))
    c.setLineWidth(1.8)
    for (x0, y0), (x1, y1) in zip(pts, pts[1:], strict=False):
        c.line(x0, y0, x1, y1)
    for (x0, y0), s in zip(pts, ok, strict=True):
        c.setFillColor(HexColor(OKABE_ITO["blue"]))
        c.circle(x0, y0, 3.6, stroke=0, fill=1)
        c.setFillColor(HexColor(OKABE_ITO["ink"]))
        c.setFont("Helvetica", 6.6)
        c.drawCentredString(x0, y0 + 6, f"{float(s['ttft_ms']) / 1000.0:.2f}s")
    c.setStrokeColor(HexColor(OKABE_ITO["ink"]))
    c.setLineWidth(1.0)
    c.line(px, py, px, py + ph)
    c.line(px, py, px + pw, py)
    c.setFont("Helvetica-Bold", 8.0)
    c.setFillColor(HexColor(OKABE_ITO["ink"]))
    c.drawCentredString(px + pw / 2, py - 30, "Prompt tokens (log10)  |  TTFT (s, log10)")
    c.setFont("Helvetica", 7.0)
    for s in ok:
        c.drawCentredString(xmap(px, pw, float(s["prompt_tokens"])), py - 12, str(int(s["prompt_tokens"])))

    # Right panel: ITL (ms/tok, linear) + peak VRAM labels
    qx, qy, qw, qh = 380.0, 80.0, 262.0, 236.0
    c.setFillColor(HexColor(OKABE_ITO["panel"]))
    c.rect(qx, qy, qw, qh, stroke=0, fill=1)
    itls = [float(s["itl_ms"]) for s in ok] or [1.0]
    ytop = max(1.0, max(itls) * 1.35)
    c.setFont("Helvetica", 7.4)
    for k in range(6):
        val = ytop * k / 5.0
        yy = qy + k / 5.0 * qh
        c.setStrokeColor(HexColor(OKABE_ITO["grid"]))
        c.line(qx, yy, qx + qw, yy)
        c.setFillColor(HexColor(OKABE_ITO["gray"]))
        c.drawRightString(qx - 5, yy - 3, f"{val:.1f}")
    qpts = [(xmap(qx, qw, float(s["prompt_tokens"])), qy + float(s["itl_ms"]) / ytop * qh) for s in ok]
    c.setStrokeColor(HexColor(OKABE_ITO["orange"]))
    c.setLineWidth(1.8)
    for (x0, y0), (x1, y1) in zip(qpts, qpts[1:], strict=False):
        c.line(x0, y0, x1, y1)
    for idx, ((x0, y0), s) in enumerate(zip(qpts, ok, strict=True)):
        c.setFillColor(HexColor(OKABE_ITO["orange"]))
        c.rect(x0 - 3.2, y0 - 3.2, 6.4, 6.4, stroke=0, fill=1)
        c.setFillColor(HexColor(OKABE_ITO["ink"]))
        c.setFont("Helvetica", 6.3)
        vram = s.get("vram_peak_mib")
        lbl = f"{float(s['itl_ms']):.1f} ms" + (f" ({vram / 1024.0:.2f} GiB)" if vram is not None else "")
        dy = -14.0 if idx % 2 == 1 else 8.5
        if idx == 0:
            c.drawString(max(qx + 4.0, x0 - 4.0), y0 + dy, lbl)
        elif idx == len(ok) - 1:
            c.drawRightString(min(qx + qw - 2.0, x0 + 6.0), y0 + dy + 2.0, lbl)
        elif idx == len(ok) - 2:
            c.drawCentredString(x0 + 2.0, y0 - 16.0, lbl)
        elif idx == len(ok) - 3:
            c.drawRightString(x0 + 8.0, y0 + 9.0, lbl)
        else:
            c.drawCentredString(x0, y0 + dy, lbl)
    c.setStrokeColor(HexColor(OKABE_ITO["ink"]))
    c.setLineWidth(1.0)
    c.line(qx, qy, qx, qy + qh)
    c.line(qx, qy, qx + qw, qy)
    c.setFont("Helvetica-Bold", 8.0)
    c.setFillColor(HexColor(OKABE_ITO["ink"]))
    c.drawCentredString(qx + qw / 2, qy - 30, "Prompt tokens (log10)  |  ITL (ms/token) + peak VRAM")
    c.setFont("Helvetica", 7.0)
    for s in ok:
        c.drawCentredString(xmap(qx, qw, float(s["prompt_tokens"])), qy - 12, str(int(s["prompt_tokens"])))
    c.setFillColor(HexColor(OKABE_ITO["gray"]))
    c.setFont("Helvetica", 7.0)
    c.drawString(62, 26, f"Hardware: {hardware_label}"[:160])
    c.showPage()
    c.save()
    _rasterize(pdf_path, png_path)


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def _api_key_file(path: Path | None) -> Iterator[Path]:
    """Yield an existing key file, or a temporary placeholder key (LM Studio ignores bearer keys)."""
    if path is not None and path.is_file():
        yield path
        return
    with tempfile.TemporaryDirectory(prefix="t2_live_key_") as tmp:
        key = Path(tmp) / "llm.key"
        key.write_text("lm-studio-local\n", encoding="utf-8")
        if os.name == "posix":
            key.chmod(0o600)
        yield key


def select_served_profile(
    config: WorkbenchConfig, model_id: str, profile_name: str | None, *, allow_unpinned: bool,
) -> tuple[str | None, dict[str, Any]]:
    """Resolve a reported server model without attributing another profile's weight digest."""
    # Select by the actual server model. A benchmark must never inherit another model's digest.
    profiles = json.loads(config.model_lock_path.read_text(encoding="utf-8"))["profiles"]
    matches = [name for name, profile in profiles.items()
               if str(profile.get("model_id", "")).casefold() == model_id.casefold()]
    selected_profile = profile_name or (matches[0] if len(matches) == 1 else None)
    if selected_profile is not None:
        model_profile = load_model_profile(config, selected_profile)
        if str(model_profile["model_id"]).casefold() != model_id.casefold():
            raise ValueError("Selected lock profile does not match the loaded model ID")
        model_profile["model_id"] = model_id
    elif allow_unpinned:
        model_profile = {
            "model_id": model_id, "model_sha256": "sha256:" + "0" * 64,
            "max_input_tokens": 14336, "max_tokens": 2048,
        }
    else:
        raise ValueError("No matching model ID in configs/model.lock.json for scored live inference")
    return selected_profile, model_profile


def run_live_suite(
    *,
    base_url: str,
    model: str | None,
    cases_dirs: Sequence[Path],
    mode: str,
    nfr11_calls: int | None,
    nfr11_corpus: Path | None = None,
    include_ablations: bool,
    hardware_label: str | None,
    out_dir: Path,
    api_key_file: Path | None = None,
    tokenizer_json: Path | None = None,
    timeout_s: float = 240.0,
    sweep_tokens: Sequence[int] = DEFAULT_SWEEP_TOKENS,
    sweep_max_tokens: int = 128,
    sweep_repeats: int = 2,
    vram_sampler: bool = True,
    declare_mock_llm: bool = False,
    disable_thinking: bool = True,
    profile_name: str | None = None,
    project_root: Path = PROJECT_ROOT,
) -> dict[str, Any]:
    """Run the requested live-GPU phases and return a compact result manifest."""
    if mode not in MODES:
        raise ValueError(f"Unsupported --mode {mode!r}; expected one of {MODES}")
    t_start = time.monotonic()
    root = project_root.resolve()
    out = out_dir if out_dir.is_absolute() else root / out_dir
    out.mkdir(parents=True, exist_ok=True)
    resolved_dirs = [d if d.is_absolute() else root / d for d in cases_dirs]
    hw = hardware_label or detect_hardware_label()
    gpu_tag = short_gpu_tag(hw)
    banner = (
        "[TEST HARNESS — MOCK HTTP LLM; ES/SIGMA SIMULATED]"
        if declare_mock_llm
        else f"[TIER 2 LIVE-GPU — REAL LOCAL LLM ON {gpu_tag.upper()}; ES/SIGMA SIMULATED]"
    )
    prov = git_provenance(root)
    results: dict[str, Any] = {"mode": mode, "out_dir": out.as_posix(), "banner": banner, "outputs": {}}

    with _api_key_file(api_key_file) as key_path, tempfile.TemporaryDirectory(prefix="t2_live_") as tmp_s:
        tmp = Path(tmp_s)
        http = HttpLLMAdapter(
            base_url,
            key_path,
            model_name=model,
            disable_thinking=disable_thinking,
            tokenizer_json_path=tokenizer_json,
        )
        model_id = model
        if not model_id:
            ids = http.list_models(timeout_s=10.0)
            if not ids:
                raise RuntimeError("GET /v1/models returned no loaded model; pass --model explicitly")
            model_id = ids[0]
            http.model_name = model_id
        results["model_id"] = model_id

        rsigma = RSigmaRunner(os.getenv("RSIGMA_BIN", "rsigma"))
        rsigma_is_mock = shutil.which(os.getenv("RSIGMA_BIN", "rsigma")) is None
        common = {
            "schema": "LiveGpuEvidence v1",
            "generated_at": _utc_now(),
            "banner": banner,
            "tier": "tier2_live_gpu" if not declare_mock_llm else "test_harness",
            "hardware_label": hw,
            "model_id": model_id,
            "base_url": base_url,
            "llm_is_mock": bool(declare_mock_llm),
            "es_is_mock": True,
            "rsigma_is_mock": rsigma_is_mock,
            "disable_thinking": http.disable_thinking,
            **prov,
        }

        config = WorkbenchConfig(
            project_root=root,
            specs_dir=root / "docs" / "specs",
            configs_dir=root / "configs",
            var_dir=tmp / "var",
            llm_base_url=base_url,
            llm_api_key_file=key_path,
            c4_timeout_s=float(timeout_s),
        )
        config.ensure_var_dirs()
        schemas = SchemaRegistry(config.specs_dir)
        cas = CASStore(config.cas_dir)
        selected_profile, model_profile = select_served_profile(
            config, model_id, profile_name, allow_unpinned=declare_mock_llm or mode == "t2",
        )
        common["model_profile"] = selected_profile
        common["locked_model_sha256"] = model_profile["model_sha256"] if selected_profile is not None else None
        common["served_weight_digest_verified"] = False
        if not disable_thinking:
            model_profile.pop("chat_template_kwargs", None)

        staged_dir = tmp / "cases"
        staged = stage_cases(resolved_dirs, staged_dir)
        loaded = _load_benchmark_cases(staged_dir, seed=config.global_seed)
        families = sorted({str(b.family or b.stream) for _, b in loaded})
        results["n_cases"] = len(loaded)
        results["n_clusters"] = len(families)

        profile_path = out / "t2_live_gpu_profile.json"
        if mode in ("t2", "all"):
            steps = run_t2_sweep(
                http,
                model_id=model_id,
                sweep_tokens=sweep_tokens,
                max_tokens=sweep_max_tokens,
                repeats=sweep_repeats,
                timeout_s=timeout_s,
                vram_enabled=vram_sampler,
                seed=config.global_seed,
            )
            peaks = [int(s["vram_peak_mib"]) for s in steps if s.get("vram_peak_mib") is not None]
            _write_json(
                profile_path,
                {
                    **common,
                    "phase": "T2",
                    "sweep_max_tokens": int(sweep_max_tokens),
                    "sweep_repeats": int(sweep_repeats),
                    "gpu_inventory": query_gpu_inventory() if vram_sampler else [],
                    "vram_peak_mib_overall": max(peaks) if peaks else None,
                    "nfr1_ceiling_s": NFR1_CEILING_S,
                    "all_step_medians_below_target": bool(steps) and all(s["median_below_target"] for s in steps),
                    "nfr1_qualified": None,
                    "measurement_scope": "Synthetic prompt sweep with capped outputs. NFR-1 requires target-workload p95.",
                    "steps": steps,
                },
            )
            results["outputs"]["t2_profile"] = profile_path.as_posix()

        if mode in ("nfr11", "all"):
            nfr = run_nfr11_screen(
                http,
                loaded,
                calls=nfr11_calls,
                corpus_path=nfr11_corpus,
                config=config,
                schemas=schemas,
                cas=cas,
                model_profile=model_profile,
            )
            nfr_path = _write_json(out / "nfr11_bundle_gate.json", {**common, "phase": "NFR-11", **nfr})
            results["outputs"]["nfr11"] = nfr_path.as_posix()
            results["nfr11_gate_pass"] = nfr["gate_pass"]
            results["nfr11_schema_valid_rate"] = nfr["schema_valid_rate"]

        if mode in ("eval", "all"):
            streaming = StreamingLiveLLM(http, declare_mock=declare_mock_llm)
            runs_csv = out / "runs_live_gpu.csv"
            summary = run_paired_benchmark(
                cases_dir=staged_dir,
                config=config,
                es_adapter=MockESAdapter(),
                llm=streaming,
                rsigma=rsigma,
                output_csv=runs_csv,
                include_ablations=include_ablations,
                require_min_cases=30,
                model_profile=model_profile,
            )
            annotate_runs_csv(
                runs_csv,
                {
                    "llm_mode": "mock" if declare_mock_llm else "live",
                    "llm_is_mock": int(declare_mock_llm),
                    "es_is_mock": 1,
                    "rsigma_is_mock": int(rsigma_is_mock),
                    "model_id": model_id,
                    "hardware_label": hw,
                },
            )
            sdict = summary.to_summary_dict()
            eval_payload = {
                **common,
                "phase": "EVAL",
                **sdict,
                "adapter_mode_note": "adapter_mode reflects the simulated ES; the C4 LLM is "
                + ("a mock HTTP test server" if declare_mock_llm else "the REAL local inference server"),
                "n_cases": len({r["case_id"] for r in summary.per_case_rows}),
                "n_clusters": len(families),
                "families": families,
                "cases_dirs": [
                    d.relative_to(root).as_posix() if d.is_relative_to(root) else d.as_posix() for d in resolved_dirs
                ],
                "staged_case_files": len(staged),
                "include_ablations": include_ablations,
                "live_latency": latency_distribution(streaming.profiles),
                "llm_stream_errors": streaming.errors,
                "runs_csv": runs_csv.name,
            }
            eval_path = _write_json(out / "eval_summary_live_gpu.json", eval_payload)
            write_eval_tables(
                eval_payload,
                out / "tables" / "eval_summary_live_gpu.md",
                out / "tables" / "eval_summary_live_gpu.tex",
                banner=banner,
            )
            results["outputs"].update(
                {
                    "runs_csv": runs_csv.as_posix(),
                    "eval_summary": eval_path.as_posix(),
                    "tables_md": (out / "tables" / "eval_summary_live_gpu.md").as_posix(),
                }
            )
            results["verdict"] = sdict["verdict"]
            results["c4_rate"] = sdict["c4_rate"]["point"]
            results["b1_rate"] = sdict["b1_rate"]["point"]
            results["mcnemar_p"] = sdict["mcnemar_exact"].get("p_value")
            try:
                render_fig5(
                    eval_payload,
                    out / "figures" / "fig5_live_gpu_eval.pdf",
                    out / "figures" / "fig5_live_gpu_eval.png",
                    banner=banner,
                    model_id=model_id,
                    hardware_label=hw,
                )
                results["outputs"]["fig5"] = (out / "figures" / "fig5_live_gpu_eval.pdf").as_posix()
            except ImportError as exc:
                results["figures_skipped"] = f"reportlab/fitz unavailable: {exc}"

        if profile_path.is_file() and mode in ("t2", "all"):
            prof_payload = json.loads(profile_path.read_text(encoding="utf-8"))
            try:
                render_fig6(
                    prof_payload.get("steps", []),
                    out / "figures" / "fig6_live_gpu_perf.pdf",
                    out / "figures" / "fig6_live_gpu_perf.png",
                    banner=banner,
                    model_id=model_id,
                    hardware_label=hw,
                )
                results["outputs"]["fig6"] = (out / "figures" / "fig6_live_gpu_perf.pdf").as_posix()
            except ImportError as exc:
                results["figures_skipped"] = f"reportlab/fitz unavailable: {exc}"

    results["hardware_label"] = hw
    results["elapsed_s"] = round(time.monotonic() - t_start, 3)
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Tier-2 live-GPU T2 profiling, NFR-11 bundle gate and n>=30 paired evaluation runner."
    )
    parser.add_argument("--base-url", default=os.getenv("LLM_BASE_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--model", default=os.getenv("LLM_MODEL_NAME") or None, help="Loaded model id (auto-detected via GET /v1/models).")
    parser.add_argument("--model-profile", default=None, help="Exact matching profile key in configs/model.lock.json.")
    parser.add_argument("--cases-dirs", nargs="+", type=Path, default=[Path(p) for p in DEFAULT_CASES_DIRS])
    parser.add_argument("--mode", choices=MODES, default="all")
    parser.add_argument("--nfr11-calls", type=int, default=None, help="Diagnostic replay count (default: three passes).")
    parser.add_argument("--nfr11-corpus", type=Path, help="Frozen UTF-8 JSON manifest with dev (26 slugs) and non_test_synthetic (>=74 slugs). Tests each once, then repeats dev twice.")
    parser.add_argument("--include-ablations", dest="include_ablations", action="store_true", default=False)
    parser.add_argument("--no-ablations", dest="include_ablations", action="store_false")
    parser.add_argument("--hardware-label", default=None, help="Override auto-detected nvidia-smi + platform label.")
    parser.add_argument("--out-dir", type=Path, default=Path("artifacts"))
    parser.add_argument("--api-key-file", type=Path, default=None, help="Bearer key file (placeholder used if absent).")
    parser.add_argument("--tokenizer-json", type=Path, default=None, help="Optional local HF tokenizer.json for /tokenize fallback.")
    parser.add_argument("--timeout-s", type=float, default=240.0)
    parser.add_argument("--sweep-tokens", nargs="+", type=int, default=list(DEFAULT_SWEEP_TOKENS))
    parser.add_argument("--sweep-max-tokens", type=int, default=128)
    parser.add_argument("--sweep-repeats", type=int, default=2)
    parser.add_argument("--vram-sampler", choices=("auto", "off"), default="auto")
    parser.add_argument("--enable-thinking", action="store_true", help="Do not inject chat_template_kwargs.enable_thinking=false.")
    parser.add_argument("--declare-mock-llm", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    try:
        res = run_live_suite(
            base_url=args.base_url,
            model=args.model,
            profile_name=args.model_profile,
            cases_dirs=args.cases_dirs,
            mode=args.mode,
            nfr11_calls=args.nfr11_calls,
            nfr11_corpus=args.nfr11_corpus,
            include_ablations=args.include_ablations,
            hardware_label=args.hardware_label,
            out_dir=args.out_dir,
            api_key_file=args.api_key_file,
            tokenizer_json=args.tokenizer_json,
            timeout_s=args.timeout_s,
            sweep_tokens=args.sweep_tokens,
            sweep_max_tokens=args.sweep_max_tokens,
            sweep_repeats=args.sweep_repeats,
            vram_sampler=args.vram_sampler == "auto",
            declare_mock_llm=args.declare_mock_llm,
            disable_thinking=not args.enable_thinking,
        )
    except (RuntimeError, ValueError, WorkbenchError) as exc:
        print(f"[run_t2_live_gpu] ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({k: v for k, v in res.items() if k != "outputs"}, indent=2, ensure_ascii=True))
    for name, path in sorted(res["outputs"].items()):
        print(f"  - {name}: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
