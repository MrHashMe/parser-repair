"""Zero-Dependency Cross-Platform Task Runner (`python tools/tasks.py <target>`).

Canonical build/test/verification entrypoint invoked identically on Windows 11,
macOS, and Linux (and delegated to by `Makefile`).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

if __package__:
    from . import suite_receipt
else:
    import suite_receipt

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
_JUNIT_HOSTNAME_RE: re.Pattern[str] = re.compile(r'\bhostname=(["\'])[^"\']*\1')
_COVERAGE_SOURCE_RE: re.Pattern[str] = re.compile(r"<source>[^<]*</source>")


def sanitize_test_xml_artifacts(artifacts_dir: Path) -> None:
    """Strip hostnames and absolute repo paths from JUnit/Cobertura XML artifacts in place."""
    pytest_xml = artifacts_dir / "pytest.xml"
    if pytest_xml.is_file():
        raw = pytest_xml.read_text(encoding="utf-8")
        sanitized = _JUNIT_HOSTNAME_RE.sub('hostname="redacted-host"', raw)
        if any(tag in sanitized for tag in ("<failure", "<error", "<system-out", "<system-err")):
            # Failed assertions and captured logs can contain local paths, tokens or fixture data.
            # Preserve test IDs, statuses, timings and counts in the distributed XML.
            root = ET.fromstring(sanitized)  # noqa: S314 - generated locally by pytest
            for element in root.iter():
                if element.tag in {"failure", "error"}:
                    diagnostic = (element.get("message") or "") + (element.text or "")
                    code = re.search(r"\bWinError (\d{1,5})\b", diagnostic)
                    detail = f"WinError {code[1]}" if code else "See local pytest console output"
                    element.clear()
                    element.set("message", detail)
                elif element.tag in {"system-out", "system-err"}:
                    element.clear()
            sanitized = ET.tostring(root, encoding="unicode")
        if sanitized != raw:
            pytest_xml.write_text(sanitized, encoding="utf-8")

    coverage_xml = artifacts_dir / "coverage.xml"
    if coverage_xml.is_file():
        raw = coverage_xml.read_text(encoding="utf-8")
        sanitized = _COVERAGE_SOURCE_RE.sub("<source>.</source>", raw)
        if sanitized != raw:
            coverage_xml.write_text(sanitized, encoding="utf-8")


def _run_step(label: str, cmd: list[str]) -> int:
    print(f"\n=== [{label}] ===")
    print("$ " + " ".join(cmd))
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT), check=False)
    elapsed = time.monotonic() - t0
    status = "PASS" if proc.returncode == 0 else f"FAIL (exit={proc.returncode})"
    print(f"--- [{label}] {status} ({elapsed:.2f}s) ---")
    return proc.returncode


def _run_sequence(steps: list[tuple[str, list[str]]]) -> int:
    (PROJECT_ROOT / "artifacts").mkdir(parents=True, exist_ok=True)
    for label, cmd in steps:
        rc = _run_step(label, cmd)
        if rc != 0:
            return rc
    return 0


def target_test() -> int:
    artifacts = PROJECT_ROOT / "artifacts"
    artifacts.mkdir(exist_ok=True)
    (artifacts / suite_receipt.RECEIPT).unlink(missing_ok=True)
    before = suite_receipt.input_digest(PROJECT_ROOT)
    expected = suite_receipt.collect_inventory(PROJECT_ROOT)
    with tempfile.TemporaryDirectory(dir=artifacts) as directory:
        work = Path(directory)
        cmd = [sys.executable, "-m", "pytest", "tests", "--cov=parser_repair", "--cov-branch",
               "--cov-report=term-missing", f"--cov-report=xml:{work / 'coverage.xml'}",
               f"--junitxml={work / 'pytest.xml'}", "--cov-fail-under=85"]
        rc = _run_step("pytest-cov", cmd)
        if not all((work / name).is_file() for name in suite_receipt.REPORTS):
            return rc or 1
        sanitize_test_xml_artifacts(work)
        suite_receipt.write_run_receipt(PROJECT_ROOT, work, before, expected, rc, "native-pytest")
        for name in (*suite_receipt.REPORTS, suite_receipt.RECEIPT):
            (work / name).replace(artifacts / name)
    return rc


def target_check_arch() -> int:
    py = sys.executable
    return _run_sequence(
        [
            ("ruff", [py, "-m", "ruff", "check", "src/parser_repair", "tests", "tools", "scripts"]),
            ("mypy", [py, "-m", "mypy", "src/parser_repair"]),
            ("ast-check", [py, "tools/ast_check.py"]),
            ("spec-lints", [py, "tools/lints.py"]),
            ("mutate-check", [py, "tools/mutate_check.py", "--min-kill", "0.85"]),
        ]
    )


def target_sbom() -> int:
    py = sys.executable
    return _run_sequence(
        [
            (
                "sbom-and-audit",
                [
                    py,
                    "tools/sbom_and_audit.py",
                    "--sbom",
                    "artifacts/sbom.cdx.json",
                    "--audit",
                    "artifacts/dep_audit.json",
                ],
            ),
        ]
    )


def target_infra_plan() -> int:
    py = sys.executable
    return _run_sequence(
        [
            ("validate-iac", [py, "tools/validate_iac.py", "--out", "artifacts/iac_audit.json"]),
        ]
    )


def target_chaos() -> int:
    py = sys.executable
    return _run_sequence(
        [
            (
                "chaos-suite",
                [py, "scripts/chaos_break_test.py", "--output", "artifacts/chaos_report.json"],
            ),
        ]
    )


def target_figures() -> int:
    py = sys.executable
    return _run_sequence(
        [
            (
                "benchmark-16",
                [
                    py,
                    "scripts/run_benchmark.py",
                    "--mode",
                    "mock",
                    "--out",
                    "artifacts/runs.csv",
                    "--summary",
                    "artifacts/eval_summary.json",
                ],
            ),
            (
                "make-figures",
                [
                    py,
                    "scripts/make_figures.py",
                    "--input",
                    "artifacts/runs.csv",
                    "--summary",
                    "artifacts/eval_summary.json",
                    "--out-dir",
                    "artifacts/figures",
                    "--tables-dir",
                    "artifacts/tables",
                ],
            ),
        ]
    )


def target_demo() -> int:
    py = sys.executable
    return _run_sequence(
        [
            ("live-demo-headless", [py, "scripts/run_live_demo.py", "--headless"]),
        ]
    )


def target_verify() -> int:
    py = sys.executable
    return _run_sequence(
        [
            (
                "verify-submission",
                [
                    py,
                    "tools/verify_submission.py",
                    "--strict",
                    "--build-zip",
                    "artifacts/validation-artifacts.zip",
                ],
            ),
        ]
    )


def target_all() -> int:
    for fn in (
        target_check_arch,
        target_test,
        target_infra_plan,
        target_chaos,
        target_figures,
        target_sbom,
        target_demo,
        target_verify,
    ):
        rc = fn()
        if rc != 0:
            return rc
    return 0


TARGETS = {
    "test": target_test,
    "check-arch": target_check_arch,
    "sbom": target_sbom,
    "infra-plan": target_infra_plan,
    "chaos": target_chaos,
    "figures": target_figures,
    "demo": target_demo,
    "verify": target_verify,
    "all": target_all,
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cross-platform task runner for parser-repair (MAAI-7102-002)."
    )
    parser.add_argument(
        "target",
        choices=sorted(TARGETS.keys()),
        help="Task target to execute.",
    )
    args = parser.parse_args(argv)
    return TARGETS[args.target]()


if __name__ == "__main__":
    sys.exit(main())
