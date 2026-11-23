"""Self-verifying job evidence zip exporter and tombstoned artifact deletion (Layer 3).

Strict ADR-020 compliance:
- Imports Layers 0–2 ONLY (zero Layer-3 -> Layer-3 imports, zero `ROLE_C9`).
- Builds `evidence_<job_id>.zip` with CAS artifacts, C8 HTML report, filtered JSONL
  excerpt, `chain_head.json`, POSIX-path `MANIFEST.sha256`, and a standalone
  zero-dependency `verify.py` verifier script.
- Implements `delete_expired_artifacts()` writing a schema-validated `DeletionRecord v1`
  tombstone to CAS and `record_outbox` BEFORE unlinking any expired file.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.grok_mapping import load_env_sha256
from parser_repair.core.outbox import OutboxWriter, empty_timings_ms
from parser_repair.core.platform_io import (
    make_writable_for_cleanup,
    resolve_contained_dir,
    to_posix_relpath,
)
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_hex,
    sha256_prefixed,
    utc_now_iso,
)
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

_DIGEST_RE: re.Pattern[str] = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_SHA256_HEX_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}\Z")
_SAFE_SLUG_RE: re.Pattern[str] = re.compile(r"[^a-z0-9]+")
_SAFE_JOB_ID_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9._-]{1,128}\Z")

_STANDALONE_VERIFY_PY: str = '''#!/usr/bin/env python3
"""Standalone zero-dependency verifier for parser-repair evidence archives."""

from __future__ import annotations

import hashlib
import os
import sys
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath


def _is_safe_relpath(rel: str) -> bool:
    if not rel or "\\x00" in rel or "\\\\" in rel or ":" in rel:
        return False
    if (
        rel.startswith("/")
        or PurePosixPath(rel).is_absolute()
        or PureWindowsPath(rel).is_absolute()
    ):
        return False
    parts = rel.split("/")
    return not any(part in ("", ".", "..") for part in parts)


def _is_valid_sha256_hex(digest: str) -> bool:
    return len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest)


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            return bool(isjunction(path))
        except OSError:
            return False
    return False


def _parse_manifest(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    entries: list[tuple[str, str]] = []
    errors: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"Malformed MANIFEST.sha256 line: {line!r}")
            continue
        expected_hex, rel = parts
        if not _is_valid_sha256_hex(expected_hex):
            errors.append(f"Malformed SHA-256 hex digest for: {rel}")
            continue
        if rel == "MANIFEST.sha256":
            errors.append("MANIFEST.sha256 must not list itself")
            continue
        if rel in seen:
            errors.append(f"Duplicate manifest entry: {rel}")
            continue
        seen.add(rel)
        entries.append((rel, expected_hex))
    return (entries, errors)


def verify_directory(root: Path) -> tuple[bool, list[str]]:
    if not root.is_dir():
        return (False, [f"Directory not found: {root}"])
    try:
        root_resolved = root.resolve()
    except OSError as exc:
        return (False, [f"Directory resolve error: {exc}"])
    manifest_path = root / "MANIFEST.sha256"
    if _is_link_or_junction(manifest_path):
        return (False, ["MANIFEST.sha256 must not be a symlink"])
    if not manifest_path.is_file():
        return (False, ["Missing MANIFEST.sha256"])
    try:
        manifest_text = manifest_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return (False, [f"Manifest read error: {exc}"])
    entries, errors = _parse_manifest(manifest_text)
    listed: set[str] = set()
    for rel, expected in entries:
        if not _is_safe_relpath(rel):
            errors.append(f"Unsafe path in manifest: {rel}")
            continue
        listed.add(rel)
        cur = root
        symlink_hit = False
        for seg in rel.split("/"):
            cur = cur / seg
            if _is_link_or_junction(cur):
                errors.append(f"Symlink or junction rejected: {rel}")
                symlink_hit = True
                break
        if symlink_hit:
            continue
        target = root / Path(rel)
        try:
            target_resolved = target.resolve()
        except OSError:
            errors.append(f"Unresolvable path: {rel}")
            continue
        if not target_resolved.is_relative_to(root_resolved):
            errors.append(f"Path escapes root directory: {rel}")
            continue
        if not target.is_file():
            errors.append(f"Missing file: {rel}")
            continue
        try:
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
        except OSError as exc:
            errors.append(f"Read error for {rel}: {exc}")
            continue
        if actual != expected:
            errors.append(f"SHA-256 mismatch: {rel}")
    for entry_path in sorted(root.rglob("*")):
        if _is_link_or_junction(entry_path):
            errors.append(f"Symlink or junction found in directory: {entry_path.name}")
            continue
        if not entry_path.is_file():
            continue
        try:
            resolved_entry = entry_path.resolve()
        except OSError:
            errors.append(f"Unresolvable file: {entry_path.name}")
            continue
        if not resolved_entry.is_relative_to(root_resolved):
            errors.append(f"File escapes root directory: {entry_path.name}")
            continue
        rel = resolved_entry.relative_to(root_resolved).as_posix()
        if rel != "MANIFEST.sha256" and rel not in listed:
            errors.append(f"Unlisted extra file: {rel}")
    return (len(errors) == 0, errors)


def verify_zip(zip_path: Path) -> tuple[bool, list[str]]:
    errors: list[str] = []
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            raw_names = [info.filename for info in infos]
            if len(raw_names) != len(set(raw_names)):
                return (False, ["Duplicate zip member names detected in archive"])
            for info in infos:
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    errors.append(f"Symlink zip member rejected: {info.filename}")
                if info.filename != "MANIFEST.sha256" and not _is_safe_relpath(info.filename):
                    errors.append(f"Unsafe zip member path: {info.filename}")
            names = set(raw_names)
            if "MANIFEST.sha256" not in names:
                return (False, ["Missing MANIFEST.sha256 in archive"])
            entries, parse_errors = _parse_manifest(zf.read("MANIFEST.sha256").decode("utf-8"))
            errors.extend(parse_errors)
            listed: set[str] = set()
            for rel, expected in entries:
                if not _is_safe_relpath(rel):
                    errors.append(f"Unsafe path in manifest: {rel}")
                    continue
                listed.add(rel)
                if rel not in names:
                    errors.append(f"Missing zip member: {rel}")
                    continue
                actual = hashlib.sha256(zf.read(rel)).hexdigest()
                if actual != expected:
                    errors.append(f"SHA-256 mismatch: {rel}")
            for name in sorted(names):
                if name != "MANIFEST.sha256" and name not in listed:
                    errors.append(f"Unlisted extra zip member: {name}")
    except (OSError, zipfile.BadZipFile, UnicodeDecodeError) as exc:
        return (False, [f"Archive read error: {exc}"])
    return (len(errors) == 0, errors)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args:
        target = Path(args[0])
        ok, errs = verify_zip(target) if target.is_file() else verify_directory(target)
    else:
        ok, errs = verify_directory(Path(__file__).resolve().parent)
    if ok:
        print("OK: evidence bundle verified cleanly.")
        return 0
    for err in errs:
        print(f"FAIL: {err}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _slugify_schema(schema_name: str) -> str:
    """Convert a schema name into a safe lowercase filename slug."""
    slug = _SAFE_SLUG_RE.sub("_", schema_name.lower()).strip("_")
    return slug or "cas_object"


def _extract_nested_digests(doc: dict[str, Any]) -> list[str]:
    """Extract referenced `sha256:` digests from known binding keys in `doc`."""
    found: list[str] = []
    for key in (
        "base_sha256",
        "candidate_sha256",
        "proposal_sha256",
        "gate_report_sha256",
        "replay_report_sha256",
        "receipt_sha256",
        "approval_sha256",
        "parser_sha256",
        "restore_target_sha256",
        "incident_sha256",
    ):
        val = doc.get(key)
        if isinstance(val, str) and _DIGEST_RE.fullmatch(val):
            found.append(val)
    return found


def _is_safe_archive_relpath(rel: str) -> bool:
    """Return True if `rel` is a safe relative POSIX archive member path."""
    if not rel or "\x00" in rel or "\\" in rel or ":" in rel:
        return False
    if (
        rel.startswith("/")
        or PurePosixPath(rel).is_absolute()
        or PureWindowsPath(rel).is_absolute()
    ):
        return False
    parts = rel.split("/")
    return not any(part in ("", ".", "..") for part in parts)


def _validate_safe_job_id(job_id: str) -> None:
    """Validate `job_id` contains only safe ASCII filename characters without traversal."""
    if (
        not isinstance(job_id, str)
        or _SAFE_JOB_ID_RE.fullmatch(job_id) is None
        or ".." in job_id
        or job_id in (".", "..")
    ):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Invalid job_id format",
            http_status=422,
        )


def _redact_exported_cas_doc(doc: dict[str, Any]) -> dict[str, Any] | None:
    """Return a privacy-redacted copy for portable evidence zips, or None if unchanged.

    Prevents held-out raw log lines, shown raw samples, oracle payloads, and untrusted
    LLM rationales from leaking into portable `evidence_<job_id>.zip` archives while
    leaving the on-disk CAS blobs untouched and cryptographically verified.
    """
    schema_name = doc.get("schema")
    if schema_name == "ReplayReport v1":
        redacted = copy.deepcopy(doc)
        raw_events = redacted.get("events")
        if isinstance(raw_events, list):
            clean_events: list[dict[str, Any]] = []
            for ev in raw_events:
                if not isinstance(ev, dict):
                    continue
                clean_ev = dict(ev)
                clean_ev["output_fields"] = None
                if clean_ev.get("error_reason") is not None:
                    clean_ev["error_reason"] = "[REDACTED]"
                clean_events.append(clean_ev)
            redacted["events"] = clean_events
        return redacted

    if schema_name == "RepairCase v1":
        redacted = copy.deepcopy(doc)
        for key in ("shown_failing", "shown_passing"):
            items = redacted.get(key)
            if isinstance(items, list):
                redacted_items: list[dict[str, Any]] = []
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    redacted_items.append(
                        {
                            "event_id": item.get("event_id", ""),
                            "device": "[REDACTED]",
                            "message": "[REDACTED]",
                            "expected": {},
                        }
                    )
                redacted[key] = redacted_items
        if isinstance(redacted.get("hints"), list):
            redacted["hints"] = []
        return redacted

    if schema_name == "PatchProposal v1":
        redacted = copy.deepcopy(doc)
        if "explanation" in redacted and isinstance(redacted["explanation"], str):
            redacted["explanation"] = "[REDACTED]"
        abst = redacted.get("abstention_reason")
        if isinstance(abst, dict) and isinstance(abst.get("text"), str):
            abst["text"] = "[REDACTED]"
        return redacted

    return None


@dataclass(frozen=True)
class ExportResult:
    """Summary of an exported tamper-evident job evidence archive."""

    zip_path: Path
    manifest_sha256: str
    file_count: int


def _collect_job_root_digests(
    *,
    job_id: str,
    case_id: str,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> tuple[list[str], set[str], list[dict[str, Any]]]:
    """Gather root CAS digests and outbox records bound to `job_id` across SQLite, outbox, cases."""
    queue: list[str] = []
    seen_digests: set[str] = set()

    def _enqueue(digest: str | None) -> None:
        """Append valid unseen SHA-256 digest to `queue`."""
        if digest is not None and _DIGEST_RE.fullmatch(digest) and digest not in seen_digests:
            seen_digests.add(digest)
            queue.append(digest)

    with db.read_conn() as rconn:
        for row in rconn.execute(
            "SELECT proposal_sha256 FROM proposals WHERE job_id = ?",
            (job_id,),
        ).fetchall():
            _enqueue(str(row["proposal_sha256"]))
        for row in rconn.execute(
            """
            SELECT r.receipt_sha256
            FROM receipts r
            JOIN proposals p ON p.proposal_sha256 = r.proposal_sha256
            WHERE p.job_id = ?
            """,
            (job_id,),
        ).fetchall():
            _enqueue(str(row["receipt_sha256"]))
        for row in rconn.execute(
            """
            SELECT a.approval_sha256
            FROM approvals a
            JOIN receipts r ON r.receipt_sha256 = a.receipt_sha256
            JOIN proposals p ON p.proposal_sha256 = r.proposal_sha256
            WHERE p.job_id = ?
            """,
            (job_id,),
        ).fetchall():
            _enqueue(str(row["approval_sha256"]))
        for row in rconn.execute(
            "SELECT approval_sha256, parser_sha256 FROM activations WHERE job_id = ?",
            (job_id,),
        ).fetchall():
            _enqueue(str(row["approval_sha256"]))
            _enqueue(str(row["parser_sha256"]))

    job_records: list[dict[str, Any]] = []
    for rec in outbox.iter_records():
        if rec.get("job_id") == job_id:
            job_records.append(rec)
            for d in rec.get("cas_digests", []):
                if isinstance(d, str):
                    _enqueue(d)

    case_path = config.cases_dir / f"{case_id}.json"
    if case_path.is_file():
        try:
            case_data = json.loads(case_path.read_text(encoding="utf-8"))
            if isinstance(case_data, dict):
                _enqueue(case_data.get("incident_sha256"))
                _enqueue(case_data.get("base_sha256"))
        except (OSError, ValueError) as exc:
            logger.warning(
                "Could not parse case bundle during evidence export job=%s case=%s (%s)",
                job_id,
                case_id,
                exc.__class__.__name__,
            )
    return (queue, seen_digests, job_records)


def _collect_transitive_cas_artifacts(
    queue: list[str],
    seen_digests: set[str],
    cas: CASStore,
) -> dict[str, bytes]:
    """Transitively verify, redact, and collect referenced CAS blobs into `{arc_path: bytes}`."""
    zip_files: dict[str, bytes] = {}
    idx = 0
    while idx < len(queue):
        digest = queue[idx]
        idx += 1
        if not cas.exists(digest):
            continue
        raw = cas.get_bytes(digest)
        short_hex = digest[7:15]
        schema_slug = "cas_blob"
        export_bytes = raw
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if isinstance(parsed, dict):
                if isinstance(parsed.get("schema"), str):
                    schema_slug = _slugify_schema(parsed["schema"])
                elif "processors" in parsed:
                    schema_slug = "pipeline"
                for nested in _extract_nested_digests(parsed):
                    if nested not in seen_digests:
                        seen_digests.add(nested)
                        queue.append(nested)
                redacted = _redact_exported_cas_doc(parsed)
                if redacted is not None:
                    export_bytes = canonical_json_bytes(redacted)
        except (UnicodeDecodeError, ValueError):
            pass
        zip_files[f"artifacts/{schema_slug}_{short_hex}.json"] = export_bytes
    return zip_files


def export_job_evidence(
    *,
    job_id: str,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
    output_dir: Path | str | None = None,
    allowed_root: Path | None = None,
) -> ExportResult:
    """Export all verified artifacts for `job_id` into `evidence_<job_id>.zip` with `verify.py`."""
    _validate_safe_job_id(job_id)
    dest_dir = resolve_contained_dir(
        output_dir,
        default_dir=config.exports_dir,
        allowed_root=allowed_root,
        label="out_dir",
    )

    job = db.get_job(job_id)
    if job is None:
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Job not found: {job_id}",
            http_status=404,
        )

    queue, seen_digests, job_records = _collect_job_root_digests(
        job_id=job_id,
        case_id=job.case_id,
        db=db,
        outbox=outbox,
        config=config,
    )
    zip_files = _collect_transitive_cas_artifacts(queue, seen_digests, cas)

    # Double-check all directly bound outbox CAS digests (fail closed if missing/corrupt).
    for rec in job_records:
        for d in rec.get("cas_digests", []):
            if isinstance(d, str) and _DIGEST_RE.fullmatch(d):
                cas.get_bytes(d)

    # Include C8 HTML report if present.
    report_path = config.reports_dir / f"{job_id}.html"
    if report_path.is_file():
        zip_files[f"reports/{job_id}.html"] = report_path.read_bytes()

    # Include filtered JSONL run records excerpt and chain_head snapshot.
    excerpt_lines = [canonical_json_bytes(rec) for rec in job_records]
    zip_files["records/run_records_excerpt.jsonl"] = (
        (b"\n".join(excerpt_lines) + b"\n") if excerpt_lines else b""
    )
    head_seq, head_sha = db.get_chain_head()
    zip_files["records/chain_head.json"] = canonical_json_bytes(
        {
            "job_id": job_id,
            "seq": head_seq,
            "sha256": head_sha,
            "exported_at": utc_now_iso(),
        }
    )

    # Include standalone zero-dependency verify.py verifier script.
    zip_files["verify.py"] = _STANDALONE_VERIFY_PY.replace("\r\n", "\n").encode("utf-8")

    # Build sorted POSIX MANIFEST.sha256 covering every entry except MANIFEST.sha256 itself.
    manifest_lines = [
        f"{sha256_hex(zip_files[rel_posix])}  {rel_posix}\n"
        for rel_posix in sorted(zip_files.keys())
    ]
    manifest_bytes = "".join(manifest_lines).encode("utf-8")
    manifest_sha256 = sha256_prefixed(manifest_bytes)

    dest_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dest_dir / f"evidence_{job_id}.zip"

    with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_posix in sorted(zip_files.keys()):
            zf.writestr(rel_posix, zip_files[rel_posix])
        zf.writestr("MANIFEST.sha256", manifest_bytes)

    return ExportResult(
        zip_path=zip_path,
        manifest_sha256=manifest_sha256,
        file_count=len(zip_files),
    )


def verify_evidence_zip(zip_path: Path) -> tuple[bool, list[str]]:
    """Verify every member inside `zip_path` against its POSIX `MANIFEST.sha256`."""
    path = Path(zip_path)
    if not path.is_file():
        return (False, [f"Evidence zip not found: {path}"])

    errors: list[str] = []
    try:
        with zipfile.ZipFile(path, mode="r") as zf:
            infos = zf.infolist()
            raw_names = [info.filename for info in infos]
            if len(raw_names) != len(set(raw_names)):
                return (False, ["Duplicate zip member names detected in archive"])
            for info in infos:
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    errors.append(f"Symlink zip member rejected: {info.filename}")
                if info.filename != "MANIFEST.sha256" and not _is_safe_archive_relpath(
                    info.filename
                ):
                    errors.append(f"Unsafe zip member path: {info.filename}")
            names = set(raw_names)
            if "MANIFEST.sha256" not in names:
                return (False, ["Missing MANIFEST.sha256 in archive"])
            manifest_text = zf.read("MANIFEST.sha256").decode("utf-8")
            listed: set[str] = set()
            for raw_line in manifest_text.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                parts = line.split("  ", 1)
                if len(parts) != 2:
                    errors.append(f"Malformed MANIFEST.sha256 line: {line!r}")
                    continue
                expected_hex, rel = parts
                if _SHA256_HEX_RE.fullmatch(expected_hex) is None:
                    errors.append(f"Malformed SHA-256 hex digest for: {rel}")
                    continue
                if rel == "MANIFEST.sha256":
                    errors.append("MANIFEST.sha256 must not list itself")
                    continue
                if rel in listed:
                    errors.append(f"Duplicate manifest entry: {rel}")
                    continue
                if not _is_safe_archive_relpath(rel):
                    errors.append(f"Non-POSIX or unsafe path in manifest: {rel}")
                    continue
                listed.add(rel)
                if rel not in names:
                    errors.append(f"Missing archive member: {rel}")
                    continue
                actual_hex = sha256_hex(zf.read(rel))
                if actual_hex != expected_hex:
                    errors.append(f"Digest mismatch for {rel}")
            for name in sorted(names):
                if name != "MANIFEST.sha256" and name not in listed:
                    errors.append(f"Unlisted archive member: {name}")
    except (OSError, zipfile.BadZipFile, UnicodeDecodeError) as exc:
        logger.warning(
            "Evidence zip read error file=%s (%s)",
            path.name,
            exc.__class__.__name__,
        )
        return (False, [f"Archive read error: {exc}"])

    if errors:
        logger.warning(
            "Evidence zip verification failed file=%s error_count=%d",
            path.name,
            len(errors),
        )
    return (len(errors) == 0, errors)


_PROTECTED_VAR_PREFIXES: tuple[str, ...] = (
    "records/",
    "locks/",
    "secrets/",
)

_DELETABLE_PREFIXES_BY_CLASS: dict[str, tuple[str, ...]] = {
    "raw_event": ("cases/", "cas/", "backups/"),
    "processed_cas": ("cas/", "backups/"),
    "heldout_cas": ("cases/", "cas/", "backups/"),
    "c8_report": ("reports/", "exports/", "backups/"),
    "rereplay_output": ("cas/", "exports/", "reports/", "backups/"),
}


def _validate_deletable_target(artifact_class: str, posix_rel: str) -> None:
    """Enforce strict allowlist of deletable `var/` prefixes matching `artifact_class`."""
    if (
        posix_rel == "jobs.sqlite"
        or posix_rel.startswith("jobs.sqlite")
        or posix_rel in ("records", "locks", "secrets")
        or any(posix_rel.startswith(p) for p in _PROTECTED_VAR_PREFIXES)
    ):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Refusing to delete protected runtime state path: {posix_rel}",
            http_status=422,
        )
    allowed_prefixes = _DELETABLE_PREFIXES_BY_CLASS.get(artifact_class)
    if allowed_prefixes is None:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Unsupported artifact_class for deletion: {artifact_class}",
            http_status=422,
        )
    if not any(
        posix_rel.startswith(prefix) and len(posix_rel) > len(prefix)
        for prefix in allowed_prefixes
    ):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            (
                f"Target path '{posix_rel}' is not in the deletable allowlist "
                f"for artifact_class '{artifact_class}'"
            ),
            http_status=422,
        )


def _resolve_validated_deletion_path(var_root: Path, raw_rel: str) -> tuple[Path, str]:
    """Validate relative path under `var_root`, rejecting traversal, symlinks, & junctions."""
    if not raw_rel:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Target item missing relative_path",
            http_status=422,
        )
    if "\x00" in raw_rel or ":" in raw_rel:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Target relative_path contains disallowed characters",
            http_status=422,
        )
    if (
        raw_rel.startswith(("/", "\\"))
        or PurePosixPath(raw_rel).is_absolute()
        or PureWindowsPath(raw_rel).is_absolute()
    ):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Target relative_path must be relative to var_dir",
            http_status=422,
        )

    raw_candidate = var_root / Path(raw_rel)
    isjunction = getattr(os.path, "isjunction", None)
    cur_check = var_root
    for seg in raw_rel.replace("\\", "/").split("/"):
        if not seg or seg == ".":
            continue
        cur_check = cur_check / seg
        try:
            is_link = cur_check.is_symlink() or (
                callable(isjunction) and bool(isjunction(cur_check))
            )
        except OSError as exc:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                "Invalid target path",
                http_status=422,
            ) from exc
        if is_link:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                "Refusing to delete symlink or junction target",
                http_status=422,
            )
    try:
        candidate_path = raw_candidate.resolve()
    except (OSError, ValueError) as exc:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Invalid target path",
            http_status=422,
        ) from exc
    try:
        posix_rel = to_posix_relpath(candidate_path, var_root)
    except ValueError as exc:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Target path escapes var_dir: {raw_rel}",
            http_status=422,
        ) from exc
    return (candidate_path, posix_rel)


def _prepare_deletion_entry(
    item: dict[str, str],
    *,
    var_root: Path,
    now_iso: str,
) -> tuple[dict[str, str], Path | None]:
    """Validate one deletion target item and return its tombstone entry and optional unlink path."""
    artifact_class = str(item.get("artifact_class", ""))
    raw_rel = str(item.get("relative_path", ""))
    provided_sha = item.get("sha256")

    candidate_path, posix_rel = _resolve_validated_deletion_path(var_root, raw_rel)
    _validate_deletable_target(artifact_class, posix_rel)

    if candidate_path.is_dir():
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Refusing to delete directory target: {posix_rel}",
            http_status=422,
        )

    unlink_path: Path | None = None
    if candidate_path.is_file():
        actual_sha = sha256_prefixed(candidate_path.read_bytes())
        if provided_sha is not None and provided_sha != actual_sha:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                f"Provided sha256 does not match file bytes for {posix_rel}",
                http_status=422,
            )
        resolved_sha = actual_sha
        unlink_path = candidate_path
    elif isinstance(provided_sha, str) and _DIGEST_RE.fullmatch(provided_sha):
        resolved_sha = provided_sha
    else:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Target file absent and no valid sha256 supplied: {posix_rel}",
            http_status=422,
        )

    entry = {
        "artifact_class": artifact_class,
        "sha256": resolved_sha,
        "relative_path": posix_rel,
        "deleted_at": now_iso,
    }
    return (entry, unlink_path)


def delete_expired_artifacts(
    *,
    operator: str,
    retention_policy: str,
    reason: str,
    target_items: list[dict[str, str]],
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> tuple[dict[str, Any], str]:
    """Commit a `DeletionRecord v1` tombstone in CAS + outbox BEFORE unlinking expired files."""
    if not target_items:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "delete_expired_artifacts requires at least one target item",
            http_status=422,
        )

    var_root = config.var_dir.resolve()
    now_iso = utc_now_iso()
    deleted_items: list[dict[str, str]] = []
    paths_to_unlink: list[Path] = []

    for item in target_items:
        entry, unlink_path = _prepare_deletion_entry(item, var_root=var_root, now_iso=now_iso)
        deleted_items.append(entry)
        if unlink_path is not None:
            paths_to_unlink.append(unlink_path)

    deletion_doc: dict[str, Any] = {
        "schema": "DeletionRecord v1",
        "job_id": None,
        "producer": "CLI",
        "created_at": now_iso,
        "operator": operator,
        "retention_policy": retention_policy,
        "reason": reason,
        "deleted_items": deleted_items,
    }
    schemas.validate("DeletionRecord v1", deletion_doc)
    tombstone_sha256 = cas.put_json(deletion_doc)
    env_sha = load_env_sha256(config)

    with db.write_tx() as conn:
        outbox.append_in_tx(
            conn,
            {
                "job_id": None,
                "producer": "CLI",
                "step": "deletion_tombstone",
                "commit_sha": config.resolve_commit_sha(),
                "bundle_sha256": ZERO_SHA256_PREFIXED,
                "environment_sha256": env_sha,
                "method": None,
                "mode": "system",
                "seed": config.global_seed,
                "outcome": "ok",
                "raised_by": operator,
                "reason_code": None,
                "cas_digests": [tombstone_sha256],
                "timings_ms": empty_timings_ms(),
                "metrics": {"deleted_count": len(deleted_items)},
            },
        )
    outbox.flush_pending()

    # Unlink strictly AFTER tombstone is durably committed and flushed!
    for file_path in paths_to_unlink:
        make_writable_for_cleanup(file_path)
        file_path.unlink(missing_ok=True)

    logger.info(
        "Deleted %d expired artifact(s) under tombstone=%s operator=%s",
        len(deleted_items),
        tombstone_sha256,
        operator,
    )
    return (deletion_doc, tombstone_sha256)


__all__ = [
    "ExportResult",
    "delete_expired_artifacts",
    "export_job_evidence",
    "verify_evidence_zip",
]
