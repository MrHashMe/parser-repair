"""Bind a pytest run to its independently collected suite, input files and reported outputs."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

INPUT_PATTERNS = (
    "src/**/*.py", "tests/**/*.py", "tools/**/*.py", "scripts/**/*.py", "scripts/*.sh",
    "configs/**/*.json", "configs/**/*.jsonl", "configs/**/*.yml", "configs/**/*.conf",
    "docs/specs/**/*", "infra/terraform/*.tf", "infra/terraform/*.py",
    "infra/terraform/*.example", "compose.yaml", "Dockerfile", "pyproject.toml",
    "requirements*.lock", ".github/workflows/ci.yml",
)
REPORTS = ("pytest.xml", "coverage.xml")
RECEIPT = "test_run_receipt.json"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def input_digest(root: Path) -> str:
    """Use portable names and LF-normalized text so a verified checkout can move between hosts."""
    paths = {p for pattern in INPUT_PATTERNS for p in root.glob(pattern) if p.is_file()}
    manifest = [(p.relative_to(root).as_posix(), _digest(p.read_bytes().replace(b"\r\n", b"\n")))
                for p in sorted(paths, key=lambda p: p.relative_to(root).as_posix())]
    if not manifest:
        raise ValueError("No project inputs found")
    return _digest(json.dumps(manifest, ensure_ascii=True, separators=(",", ":")).encode())


def inventory(ids: list[tuple[str, str]]) -> dict[str, int | str]:
    """Hash sorted JUnit identities, retaining parameter IDs and class names."""
    if not ids or len(set(ids)) != len(ids) or any(not c or not n for c, n in ids):
        raise ValueError("Empty or duplicate pytest case identity")
    data = json.dumps(sorted(ids), ensure_ascii=True, separators=(",", ":")).encode()
    return {"count": len(ids), "sha256": _digest(data)}


def collect_inventory(root: Path) -> dict[str, int | str]:
    """Collect the complete tests directory independently of the execution command."""
    with tempfile.TemporaryDirectory() as tmp:
        result = Path(tmp) / "inventory.json"
        env = os.environ.copy()
        env.pop("PYTEST_ADDOPTS", None)
        proc = subprocess.run([sys.executable, "-m", "tools.suite_receipt", str(result)],
                              cwd=root, env=env, capture_output=True, timeout=120, check=False)
        if proc.returncode or not result.is_file():
            raise ValueError(f"Full pytest collection failed (exit {proc.returncode})")
        return json.loads(result.read_bytes())


def _junit_inventory(path: Path) -> dict[str, int | str]:
    data = path.read_bytes()
    if b"<!DOCTYPE" in data.upper():
        raise ValueError("Unexpected document type in local JUnit")
    document = ET.fromstring(data)  # noqa: S314 - locally generated JUnit, DTD prohibited
    return inventory([(case.get("classname", ""), case.get("name", ""))
                      for case in document.iter("testcase")])


def write_run_receipt(root: Path, artifacts: Path, before: str, expected: dict[str, int | str],
                      exit_code: int, runner: str) -> None:
    """Publish a receipt only after verifying identical inputs and complete executed identities."""
    if input_digest(root) != before:
        raise ValueError("Suite inputs changed while pytest was running")
    if _junit_inventory(artifacts / "pytest.xml") != expected:
        raise ValueError("JUnit identities differ from independent full-suite collection")
    receipt = {
        "schema": "full-test-run.v1", "inputs_sha256": before, "inventory": expected,
        "outputs_sha256": {name: _digest((artifacts / name).read_bytes()) for name in REPORTS},
        "exit_code": exit_code, "platform": platform.system(), "python": platform.python_version(),
        "runner": runner,
    }
    with tempfile.NamedTemporaryFile(dir=artifacts, delete=False) as temp:
        temp.write((json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode())
    Path(temp.name).replace(artifacts / RECEIPT)


def check_run_receipt(root: Path, artifacts: Path) -> tuple[bool, str]:
    """Detect stale, partial or mixed results. A receipt can honestly describe a failed run."""
    try:
        r = json.loads((artifacts / RECEIPT).read_bytes())
        if not isinstance(r, dict) or r.get("schema") != "full-test-run.v1":
            raise ValueError("unknown receipt schema")
        if r.get("inputs_sha256") != input_digest(root):
            raise ValueError("project inputs differ from the tested checkout")
        if r.get("inventory") != _junit_inventory(artifacts / "pytest.xml"):
            raise ValueError("JUnit differs from the full-suite inventory")
        if r.get("outputs_sha256") != {n: _digest((artifacts / n).read_bytes()) for n in REPORTS}:
            raise ValueError("JUnit or coverage bytes differ from the recorded run")
        if type(r.get("exit_code")) is not int or not 0 <= r["exit_code"] <= 5:
            raise ValueError("invalid pytest exit code")
    except (OSError, ValueError, ET.ParseError) as exc:
        return False, type(exc).__name__ if isinstance(exc, OSError) else str(exc)
    return True, "current inputs, complete inventory and matching output files"


class _InventoryPlugin:
    def __init__(self, output: Path) -> None:
        self.output = output

    def pytest_collection_finish(self, session: Any) -> None:
        # Use the installed pytest's own JUnit naming convention.
        from _pytest.junitxml import mangle_test_address

        ids = []
        for item in session.items:
            *parents, name = mangle_test_address(item.nodeid)
            ids.append((".".join(parents), name))
        self.output.write_text(json.dumps(inventory(ids)), encoding="utf-8")


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main(["--collect-only", "-q", "tests"],
                                 plugins=[_InventoryPlugin(Path(sys.argv[1]))]))
