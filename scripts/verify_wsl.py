"""Stage this working checkout on a native Linux filesystem and run the acceptance commands."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

TASKS = ("test", "check-arch", "infra-plan", "chaos", "figures", "sbom", "demo", "verify")
ARCHIVED_INPUTS = {
    "demo_walkthrough.mp4", "eval_summary_live_gpu.json", "nfr11_bundle_gate.json",
    "operator_study_rehearsal.json", "paired_sensitivity.json", "runs_live_gpu.csv", "t2_live_gpu_profile.json",
    "figures/fig5_live_gpu_eval.pdf", "figures/fig5_live_gpu_eval.png",
    "figures/fig6_live_gpu_perf.pdf", "figures/fig6_live_gpu_perf.png",
    "tables/eval_summary_live_gpu.md", "tables/eval_summary_live_gpu.tex",
}


def _git_command(root: Path, *args: str) -> list[str]:
    return ["git", "-c", f"safe.directory={root.as_posix()}", "-C", str(root), *args]


def git(root: Path, *args: str) -> bytes:
    """Read the specific source repository even if it is on a Windows-mounted volume."""
    return subprocess.check_output(_git_command(root, *args))


def _copy_git_baseline(source: Path, destination: Path, head: str) -> None:
    """Transfer one commit and its tree locally, without source remotes, hooks or history."""
    object_format = git(source, "rev-parse", "--show-object-format").decode().strip()
    git(destination, "init", "--quiet", f"--object-format={object_format}")
    tree_objects = git(source, "rev-list", "--objects", "--no-object-names", head + "^{tree}")
    with tempfile.TemporaryFile() as pack:
        subprocess.run(_git_command(source, "pack-objects", "--stdout"),
                       input=head.encode("ascii") + b"\n" + tree_objects, stdout=pack, check=True)
        pack.seek(0)
        subprocess.run(_git_command(destination, "index-pack", "--stdin"),
                       stdin=pack, stdout=subprocess.DEVNULL, check=True)
    (destination / ".git" / "shallow").write_bytes(head.encode("ascii") + b"\n")
    git(destination, "reset", "--quiet", "--mixed", head)


def private_path(path: Path) -> bool:
    names = {part.lower() for part in path.parts}
    name = path.name.lower()
    return bool(names & {".git", ".aws", ".ssh", ".gnupg", "secrets", "var", ".terraform",
                         "backups", "__pycache__"}) or (
        (name.startswith(".env") and name != ".env.template")
        or name.endswith((".key", ".pem", ".token", ".tfvars", ".pfx", ".p12", ".gguf"))
        or ".sqlite" in name or ".tfstate" in name
    )


def untracked_input(path: Path) -> bool:
    """Include project sources, fixtures and public evidence; leave incidental files behind."""
    name = path.as_posix()
    top = path.parts[0]
    if name in {".gitattributes", "requirements-tokenizer.lock"}:
        return True
    if top in {"src", "scripts", "tools", "tests"}:
        return path.suffix in {".py", ".sh"}
    if top == "infra":
        return path.suffix in {".tf", ".py", ".example"}
    return (
        (name.startswith("configs/fixtures/") and path.suffix in {".json", ".jsonl", ".yml"})
        or (name.startswith("docs/historical_evidence/") and path.suffix in {".txt", ".csv", ".json"})
        or (top == "docs" and len(path.parts) == 2 and path.suffix == ".md")
        or (top == "artifacts" and path.relative_to("artifacts").as_posix() in ARCHIVED_INPUTS)
    )


def stage(source: Path, destination: Path) -> dict:
    """Overlay actual tracked and eligible untracked bytes onto an isolated copy of the Git index."""
    head = git(source, "rev-parse", "HEAD").decode().strip()
    modes = {}
    for entry in git(source, "ls-files", "--stage", "-z").split(b"\0"):
        if entry:
            meta, name = entry.split(b"\t", 1)
            mode, _, index = meta.split()
            if index != b"0" or mode not in {b"100644", b"100755"}:
                raise ValueError("Resolve conflicted, linked or submodule entries before staging")
            modes[Path(os.fsdecode(name))] = mode
    tracked_at_head = git(source, "ls-tree", "-r", "--name-only", "-z", head)
    if any(private_path(Path(os.fsdecode(p))) for p in tracked_at_head.split(b"\0") if p):
        raise ValueError("Refusing to copy a Git baseline that tracks a private runtime path")
    additions = git(source, "ls-files", "--others", "--exclude-standard", "-z")
    untracked = {Path(os.fsdecode(name)) for name in additions.split(b"\0") if name}

    destination.mkdir()
    _copy_git_baseline(source, destination, head)
    manifest = {}
    for rel in sorted(modes.keys() | untracked):
        if private_path(rel) or (rel in untracked and not untracked_input(rel)):
            continue
        if rel.parts[0] == "artifacts" and rel.relative_to("artifacts").as_posix() not in ARCHIVED_INPUTS:
            continue
        src = source / rel
        if src.is_symlink() or src.resolve() != src:
            raise ValueError(f"Refusing linked input {rel}")
        if not src.exists():
            continue  # A working-tree deletion is also part of the snapshot.
        if not src.is_file():
            raise ValueError(f"Unsupported input {rel}")
        dst = destination / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        executable = modes.get(rel) == b"100755"
        if rel in untracked:
            executable = bool(src.stat().st_mode & stat.S_IXUSR) and rel.suffix == ".sh"
        dst.chmod(0o755 if executable else 0o644)
        manifest[rel.as_posix()] = {
            "sha256": hashlib.sha256(dst.read_bytes()).hexdigest(), "executable": executable,
        }
    digest = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode("ascii")).hexdigest()
    return {"base_commit": head, "snapshot_sha256": digest, "files": manifest}


def run_checks(repo: Path, run_dir: Path, python: str, receipt: dict) -> bool:
    """Keep individual exit codes and private console logs, including any failures."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("WORKBENCH_", "LLM_", "COVERAGE_", "PYTEST_"))}
    temporary = run_dir / "tmp"
    temporary.mkdir()
    env.update(PYTHONPATH=os.pathsep.join([str(repo / "src"), str(repo)]),
               PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1", TMPDIR=str(temporary),
               COVERAGE_FILE=str(repo / ".coverage"), WORKBENCH_ADAPTER_MODE="mock",
               PATH=os.pathsep.join([str(Path(python).parent), env.get("PATH", "")]))
    commands = [(task, [python, "tools/tasks.py", task]) for task in TASKS]
    commands.append(("verify-seal", [python, "tools/verify_submission.py", "--strict"]))
    receipt["checks"] = []
    for name, command in commands:
        log = run_dir / f"{name}.log"
        start = time.monotonic()
        print(f"Running {name} ({log})", flush=True)
        with log.open("xb") as stream:
            result = subprocess.run(command, cwd=repo, env=env, stdout=stream,
                                    stderr=subprocess.STDOUT, check=False)
        receipt["checks"].append({"name": name, "exit_code": result.returncode, "log": log.name,
                                  "elapsed_s": round(time.monotonic() - start, 3)})
        persist(run_dir, receipt)
    return all(item["exit_code"] == 0 for item in receipt["checks"])


def persist(run_dir: Path, receipt: dict) -> None:
    temp = run_dir / "run.json.tmp"
    temp.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    temp.replace(run_dir / "run.json")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", help="Provisioned Linux interpreter, defaults to this interpreter")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Launch with the Linux interpreter inside Ubuntu")
    source = Path(__file__).resolve().parents[1]
    python = shutil.which(os.path.expanduser(args.python)) if args.python else sys.executable
    if not python:
        parser.error("Selected Linux interpreter is unavailable")
    python = os.path.abspath(python)  # Keep the venv symlink; resolving it selects system packages.
    run_dir = Path(tempfile.mkdtemp(prefix="parser-repair-verify-", dir="/tmp"))
    print(f"Evidence directory: {run_dir}", flush=True)
    release = platform.release()
    receipt = {"status": "incomplete", "started_utc": datetime.now(UTC).isoformat(),
               "environment": "WSL Linux" if "microsoft" in release.lower() else "Linux",
               "kernel": release, "distribution": platform.freedesktop_os_release().get("PRETTY_NAME"),
               "python": python}
    persist(run_dir, receipt)
    try:
        version = subprocess.check_output([python, "-c", "import sys; print(sys.version.split()[0])"],
                                          text=True).strip()
        receipt["python_version"] = version
        if not re.match(r"^3\.(11|12|13)\.", version):
            raise ValueError(f"Unsupported project Python version: {version}")
        inventory = stage(source, run_dir / "repo")
        (run_dir / "staged-inputs.json").write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
        receipt.update(base_commit=inventory["base_commit"], snapshot_sha256=inventory["snapshot_sha256"])
        ok = run_checks(run_dir / "repo", run_dir, python, receipt)
        receipt["status"] = "passed" if ok else "failed"
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        receipt.update(status="failed", error=str(exc))
    receipt["finished_utc"] = datetime.now(UTC).isoformat()
    persist(run_dir, receipt)
    print(f"{receipt['status'].upper()}: {run_dir / 'run.json'}")
    return 0 if receipt["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
