"""Release Tagging Gate (Architecture Component #21): verified, annotated `git tag`.

Refuses to tag unless ALL of the following hold:

1. the tag name matches ``^v\\d+\\.\\d+\\.\\d+(-[0-9A-Za-z.]+)?$``;
2. the working tree is clean (``git status --porcelain`` reports no tracked or
   untracked entries; ignored files are excluded by git itself);
3. ``tools.verify_submission.verify_submission(root, strict=True, write_report=False)``
   reports ``ok`` (dry runs may skip verification);
4. ``refs/tags/<tag>`` does not already exist;
5. HEAD verifies under a trusted SSH signature and Git has a local tag signing key.

Default mode is ``--dry-run`` (report only). ``--apply`` runs
``git -c gpg.format=ssh tag -s <tag> -m <message>`` then verifies the signed tag locally. Never pushes.

Usage::

    python scripts/tag_release.py --tag v1.0.0               # dry run
    python scripts/tag_release.py --tag v1.0.0 --apply --message "MAAI-7102-002 v1.0.0"
    python scripts/tag_release.py --tag v1.0.0 --json
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
TAG_PATTERN: re.Pattern[str] = re.compile(r"^v\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$")
_GIT_TIMEOUT_S = 30.0


def _run_git(project_root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(project_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=_GIT_TIMEOUT_S,
        check=False,
    )


def _git_dirty_entries(project_root: Path) -> tuple[list[str] | None, str | None]:
    """Return ``(entries, error)``; entries include tracked changes and untracked files."""
    try:
        proc = _run_git(project_root, ["status", "--porcelain", "--untracked-files=all"])
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"git status failed: {type(exc).__name__}: {exc}"
    if proc.returncode != 0:
        return None, f"git status failed (exit {proc.returncode}): {proc.stderr.strip()}"
    return [line for line in proc.stdout.splitlines() if line.strip()], None


def _tag_exists(project_root: Path, tag: str) -> tuple[bool, str | None]:
    try:
        proc = _run_git(project_root, ["rev-parse", "-q", "--verify", f"refs/tags/{tag}"])
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"git rev-parse failed: {type(exc).__name__}: {exc}"
    return proc.returncode == 0, None


def _run_verify_submission(project_root: Path) -> tuple[bool, list[str]]:
    root_str = str(PROJECT_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
    try:
        from tools.verify_submission import verify_submission
    except ImportError as exc:
        return False, [f"cannot import tools.verify_submission: {exc}"]
    try:
        report = verify_submission(project_root, strict=True, write_report=False)
    except Exception as exc:  # verification must never crash the gate; report as refusal
        return False, [f"verify_submission raised {type(exc).__name__}: {exc}"]
    ok = bool(report.get("ok", False))
    raw_errors = report.get("errors", [])
    errors = [str(e) for e in raw_errors] if isinstance(raw_errors, list) else [str(raw_errors)]
    if not ok and not errors:
        errors = ["verify_submission reported ok=false"]
    return ok, errors


def run_tag_release(
    *,
    project_root: Path,
    tag: str,
    apply: bool,
    message: str | None,
    skip_verify: bool = False,
) -> dict[str, Any]:
    """Evaluate all release gates and (with ``apply=True``) create the annotated tag."""
    root = Path(project_root).resolve()
    errors: list[str] = []
    result: dict[str, Any] = {
        "ok": False,
        "dry_run": not apply,
        "tag": tag,
        "git_clean": False,
        "dirty_entries": [],
        "verify_ok": None,
        "verify_errors": [],
        "tag_exists": False,
        "created": False,
        "signature_verified": False,
        "errors": errors,
    }

    if not TAG_PATTERN.fullmatch(tag):
        errors.append(f"invalid tag name {tag!r}: must match {TAG_PATTERN.pattern}")

    entries, git_err = _git_dirty_entries(root)
    if git_err is not None:
        errors.append(git_err)
    else:
        assert entries is not None
        result["dirty_entries"] = entries
        result["git_clean"] = not entries
        if entries:
            errors.append(f"working tree is not clean ({len(entries)} entries)")

    if skip_verify:
        if apply:
            errors.append("--skip-verify is permitted only for a dry run")
        result["verify_ok"] = None
    else:
        verify_ok, verify_errors = _run_verify_submission(root)
        result["verify_ok"] = verify_ok
        result["verify_errors"] = verify_errors
        if not verify_ok:
            errors.append(f"verify_submission(strict=True) failed ({len(verify_errors)} errors)")

    if TAG_PATTERN.fullmatch(tag):
        exists, tag_err = _tag_exists(root, tag)
        result["tag_exists"] = exists
        if tag_err is not None:
            errors.append(tag_err)
        elif exists:
            errors.append(f"tag {tag} already exists")

    if not errors and apply:
        msg = message if message else f"Release {tag}"
        try:
            for setting in ("user.signingkey", "gpg.ssh.allowedSignersFile"):
                value = _run_git(root, ["config", "--get", setting])
                if value.returncode or not value.stdout.strip():
                    errors.append(f"Configure {setting} before applying a signed release tag")
            if errors:
                return result
            head = _run_git(root, ["rev-parse", "--verify", "HEAD^{commit}"])
            commit = head.stdout.strip()
            if head.returncode or not re.fullmatch(r"[a-f0-9]{40,64}", commit):
                errors.append("Cannot identify release commit")
                return result
            commit_object = _run_git(root, ["cat-file", "commit", commit])
            headers = commit_object.stdout.partition("\n\n")[0].splitlines()
            if (
                "gpgsig -----BEGIN SSH SIGNATURE-----" not in headers
                or _run_git(root, ["verify-commit", commit]).returncode != 0
            ):
                errors.append("Release commit requires a valid SSH signature from a trusted signer")
                return result
            proc = _run_git(root, ["-c", "gpg.format=ssh", "tag", "-s", tag, commit, "-m", msg])
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f"git tag failed: {type(exc).__name__}: {exc}")
        else:
            if proc.returncode == 0:
                result["created"] = True
                try:
                    checked = _run_git(root, ["verify-tag", tag])
                    result["signature_verified"] = checked.returncode == 0
                except (OSError, subprocess.TimeoutExpired):
                    pass
                if not result["signature_verified"]:
                    errors.append("Local tag created but its SSH signature could not be verified")
            else:
                errors.append(f"git tag failed (exit {proc.returncode}): {proc.stderr.strip()}")

    result["ok"] = not errors
    return result


def _print_human(result: dict[str, Any]) -> None:
    mode = "DRY-RUN" if result["dry_run"] else "APPLY"
    print(f"[tag_release] mode={mode} tag={result['tag']}")
    print(f"  git_clean   : {result['git_clean']} ({len(result['dirty_entries'])} dirty entries)")
    for entry in result["dirty_entries"][:20]:
        print(f"    {entry}")
    print(f"  verify_ok   : {result['verify_ok']}")
    for err in result["verify_errors"][:20]:
        print(f"    {err}")
    print(f"  tag_exists  : {result['tag_exists']}")
    print(f"  created     : {result['created']}")
    if result["errors"]:
        print("  REFUSED:")
        for err in result["errors"]:
            print(f"    - {err}")
    else:
        print("  OK" + (" (dry run: no tag created)" if result["dry_run"] else ""))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create a verified annotated release tag (dry run by default; never pushes)."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", dest="apply", action="store_false", help="Report only (default).")
    mode.add_argument("--apply", dest="apply", action="store_true", help="Create the annotated tag.")
    parser.set_defaults(apply=False)
    parser.add_argument("--tag", default="v1.0.0", help="Tag name (default: v1.0.0).")
    parser.add_argument("--message", default=None, help="Annotation message (default: 'Release <tag>').")
    parser.add_argument("--root", type=Path, default=PROJECT_ROOT, help="Repository root.")
    parser.add_argument(
        "--skip-verify",
        action="store_true",
        help="Skip tools/verify_submission.py during a dry run.",
    )
    parser.add_argument("--json", action="store_true", help="Print the result dict as JSON.")
    args = parser.parse_args(argv)

    result = run_tag_release(
        project_root=args.root,
        tag=args.tag,
        apply=bool(args.apply),
        message=args.message,
        skip_verify=bool(args.skip_verify),
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_human(result)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
