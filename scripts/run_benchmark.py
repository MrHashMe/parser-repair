"""Reproducible 16-Case Paired Benchmark Driver (`artifacts/runs.csv` + `artifacts/eval_summary.json`).

Executes `parser_repair.core.evaluator.run_paired_benchmark(...)` across all 16
cases in `configs/fixtures/benchmark_cases/` (15 Cisco ASA/FTD drift families +
1 Fortinet FortiGate transfer case) under C4, B1 v1, and dev ablations.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from parser_repair.adapters.base import ESAdapter, LLMAdapter
from parser_repair.adapters.es_docker import DockerESAdapter
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_http import HttpLLMAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core.evaluator import run_paired_benchmark
from parser_repair.core.rsigma_runner import RSigmaRunner

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]


def run_benchmark_cli(
    *,
    mode: Literal["mock", "live"] = "mock",
    cases_dir: Path | None = None,
    output_csv: Path = Path("artifacts/runs.csv"),
    summary_json: Path = Path("artifacts/eval_summary.json"),
    include_ablations: bool = True,
    project_root: Path = PROJECT_ROOT,
) -> dict[str, Any]:
    """Run paired benchmark and persist `runs.csv` and `eval_summary.json`."""
    t0 = time.monotonic()
    root = project_root.resolve()
    resolved_cases_dir = (
        cases_dir
        if cases_dir is not None and cases_dir.is_absolute()
        else (root / (cases_dir or Path("configs/fixtures/benchmark_cases")))
    )
    csv_path = output_csv if output_csv.is_absolute() else (root / output_csv)
    summary_path = summary_json if summary_json.is_absolute() else (root / summary_json)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="parser_repair_bench_") as tmp_dir:
        config = WorkbenchConfig(
            project_root=root,
            specs_dir=root / "docs" / "specs",
            configs_dir=root / "configs",
            var_dir=Path(tmp_dir) / "var",
            adapter_mode=mode,
        )
        config.ensure_var_dirs()

        es_adapter: ESAdapter
        llm_adapter: LLMAdapter
        if mode == "live":
            es_adapter = DockerESAdapter(config.eval_es_container, config.sandbox_es_container)
            llm_adapter = HttpLLMAdapter(config.llm_base_url, config.llm_api_key_file)
        else:
            es_adapter = MockESAdapter()
            llm_adapter = MockLLMAdapter(scenario="benchmark_solver")

        rsigma = RSigmaRunner(config.rsigma_bin)
        summary = run_paired_benchmark(
            cases_dir=resolved_cases_dir,
            config=config,
            es_adapter=es_adapter,
            llm=llm_adapter,
            rsigma=rsigma,
            output_csv=csv_path,
            include_ablations=include_ablations,
        )

    is_mock = mode == "mock"
    base_summary = summary.to_summary_dict() if hasattr(summary, "to_summary_dict") else {}
    payload: dict[str, Any] = {
        **base_summary,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "adapter_mode": mode,
        "adapter_is_mock": is_mock,
        "banner": (
            "[TIER 1 SANDBOX BENCHMARK — MOCKED ADAPTERS; LIVE MAC T2 PENDING]"
            if is_mock
            else "[TIER 2 LIVE HARDWARE BENCHMARK]"
        ),
        "cases_dir": resolved_cases_dir.relative_to(root).as_posix()
        if resolved_cases_dir.is_relative_to(root)
        else resolved_cases_dir.as_posix(),
        "runs_csv": csv_path.relative_to(root).as_posix()
        if csv_path.is_relative_to(root)
        else csv_path.as_posix(),
        "include_ablations": include_ablations,
        "elapsed_s": round(time.monotonic() - t0, 3),
        "c4_rate": asdict(summary.c4_rate),
        "b1_rate": asdict(summary.b1_rate),
        "paired_gain": asdict(summary.paired_gain),
        "mde_80": round(float(summary.mde_80), 4),
        "verdict": summary.verdict,
        "total_rows": len(summary.per_case_rows),
        "unique_cases": len({str(r.get("case_id", "")) for r in summary.per_case_rows}),
    }
    summary_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run 16-case paired C4 vs B1 v1 benchmark.")
    parser.add_argument(
        "--mode",
        choices=("mock", "live"),
        default="mock",
        help="Adapter mode (default: mock for offline Tier-1 sandbox).",
    )
    parser.add_argument(
        "--cases-dir",
        type=Path,
        default=Path("configs/fixtures/benchmark_cases"),
        help="Directory containing benchmark case JSON files.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("artifacts/runs.csv"),
        help="Output CSV path.",
    )
    parser.add_argument(
        "--summary",
        type=Path,
        default=Path("artifacts/eval_summary.json"),
        help="Output summary JSON path.",
    )
    parser.add_argument(
        "--no-ablations",
        action="store_true",
        help="Skip c4_no_c3 and c4_no_retry dev ablations.",
    )
    args = parser.parse_args(argv)

    payload = run_benchmark_cli(
        mode=args.mode,
        cases_dir=args.cases_dir,
        output_csv=args.out,
        summary_json=args.summary,
        include_ablations=not args.no_ablations,
    )
    print(
        f"[run_benchmark] PASS ({payload['adapter_mode']}): {payload['unique_cases']} cases, "
        f"{payload['total_rows']} rows in {payload['elapsed_s']:.2f}s"
    )
    print(
        f"  C4 pass rate: {payload['c4_rate']['point']:.1%} "
        f"(95% CI [{payload['c4_rate']['ci_lo']:.1%}, {payload['c4_rate']['ci_hi']:.1%}])"
    )
    print(
        f"  B1 v1 pass rate: {payload['b1_rate']['point']:.1%} "
        f"(95% CI [{payload['b1_rate']['ci_lo']:.1%}, {payload['b1_rate']['ci_hi']:.1%}])"
    )
    print(
        f"  Paired gain: {payload['paired_gain']['point']:+.1%} "
        f"(95% CI [{payload['paired_gain']['ci_lo']:+.1%}, {payload['paired_gain']['ci_hi']:+.1%}]) "
        f"| MDE(80%)={payload['mde_80']:.1%} | Verdict={payload['verdict']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
