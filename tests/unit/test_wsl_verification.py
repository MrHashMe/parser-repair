"""Exercise Linux acceptance staging and process accounting without pretending to run WSL."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from scripts.verify_wsl import git, run_checks, stage


def test_stage_tracks_working_bytes_modes_and_removals_without_old_results(tmp_path: Path) -> None:
    source = tmp_path / "source with spaces"
    source.mkdir()
    git(source, "init", "--quiet")
    original = source / "scripts"
    original.mkdir()
    (original / "release.sh").write_bytes(b"#!/bin/sh\nexit 0\n")
    (source / "removed.txt").write_bytes(b"removed\n")
    (source / ".gitignore").write_bytes(b"var/\n")
    artifacts = source / "artifacts"
    artifacts.mkdir()
    (artifacts / "pytest.xml").write_bytes(b"old result")
    (artifacts / "test_run_receipt.json").write_bytes(b"stale")
    (artifacts / "runs_live_gpu.csv").write_bytes(b"archived observations")
    git(source, "add", ".")
    git(source, "update-index", "--chmod=+x", "scripts/release.sh")
    git(source, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-qm", "Fixture")
    baseline = git(source, "rev-parse", "HEAD")
    (source / "removed.txt").unlink()
    (original / "release.sh").write_bytes(b"#!/bin/sh\nexit 1\n")
    (original / "new.py").write_bytes(b"working_tree = True\n")
    (original / "operator.token").write_bytes(b"fixture")
    destination = tmp_path / "fresh stage"
    snapshot = stage(source, destination)
    assert snapshot["base_commit"] == baseline.decode().strip()
    assert git(destination, "rev-parse", "HEAD") == baseline
    assert (destination / "scripts/release.sh").read_bytes() == (original / "release.sh").read_bytes()
    assert snapshot["files"]["scripts/release.sh"]["executable"]
    if os.name == "posix":
        assert os.access(destination / "scripts/release.sh", os.X_OK)
    assert (destination / "scripts/new.py").is_file()
    assert (destination / "artifacts/runs_live_gpu.csv").is_file()
    for excluded in ("removed.txt", "scripts/operator.token", "artifacts/pytest.xml",
                     "artifacts/test_run_receipt.json"):
        assert not (destination / excluded).exists()
    assert (artifacts / "pytest.xml").read_bytes() == b"old result"


@pytest.mark.parametrize("failed", [False, True])
def test_real_subprocesses_record_each_exit_including_strict_readback(tmp_path: Path, failed: bool) -> None:
    stage_repo = tmp_path / "repo with spaces"
    tool_dir = stage_repo / "tools"
    tool_dir.mkdir(parents=True)
    (tool_dir / "tasks.py").write_text(
        f"import sys\nprint(sys.argv[1])\nraise SystemExit(7 if {failed} and sys.argv[1]=='test' else 0)\n",
        encoding="utf-8")
    (tool_dir / "verify_submission.py").write_text(
        "import sys\nassert sys.argv[1:]==['--strict']\nprint('checked archive')\n", encoding="utf-8")
    assert run_checks(stage_repo, tmp_path, sys.executable, {}) is (not failed)
    checks = json.loads((tmp_path / "run.json").read_bytes())["checks"]
    assert [s["name"] for s in checks] == ["test", "check-arch", "infra-plan", "chaos", "figures",
                                           "sbom", "demo", "verify", "verify-seal"]
    assert checks[0]["exit_code"] == (7 if failed else 0)
    assert (tmp_path / checks[-1]["log"]).read_text().strip() == "checked archive"
