"""Immutable dated snapshots of SQLite WAL, JSONL ledger, CAS, and locks (Layer 2).

Uses SQLite online `.backup()` via `Database.connect()` (never calling `sqlite3.connect`
directly outside `core/db.py`, honoring ADR-020 AST Rule 7), writes POSIX-path
`MANIFEST.sha256`, re-hashes every copied artifact, and logs `backup_ok` or `backup_failed`
(triggering `refuse_run` on failure) into `record_outbox`.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
from contextlib import nullcontext, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig
from parser_repair.core.db import Database
from parser_repair.core.outbox import OutboxWriter, empty_timings_ms
from parser_repair.core.platform_io import (
    FileLock,
    durable_fsync,
    make_writable_for_cleanup,
    resolve_contained_dir,
    set_readonly_0444,
    to_posix_relpath,
)
from parser_repair.core.schemas import sha256_hex, sha256_prefixed
from parser_repair.errors import ReasonCode

logger = logging.getLogger(__name__)
_SHA256_PREF_RE: re.Pattern[str] = re.compile(r"^sha256:[0-9a-f]{64}\Z")


def _load_env_sha256(config: WorkbenchConfig) -> str:
    if config.env_lock_path.is_file():
        try:
            data = json.loads(config.env_lock_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                val = data.get("environment_sha256")
                if isinstance(val, str) and _SHA256_PREF_RE.fullmatch(val) is not None:
                    return val
        except (OSError, ValueError) as exc:
            logger.debug(
                "Could not read env.lock.json (%s); falling back to zero digest",
                exc.__class__.__name__,
            )
    return ZERO_SHA256_PREFIXED


@dataclass(frozen=True)
class BackupResult:
    """Result of an atomic versioned snapshot operation."""

    ok: bool
    snapshot_dir: Path
    manifest_sha256: str | None
    file_count: int
    reason_code: ReasonCode | None


def _record_backup_event(
    *,
    step: str,
    outcome: str,
    reason_code: ReasonCode | None,
    file_count: int,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> None:
    if reason_code is not None:
        logger.error("Recording backup failure step=%s reason=%s", step, reason_code.value)
    env_sha = _load_env_sha256(config)
    with db.write_tx() as conn:
        outbox.append_in_tx(
            conn,
            {
                "job_id": None,
                "producer": "Backup",
                "step": step,
                "commit_sha": config.resolve_commit_sha(),
                "bundle_sha256": ZERO_SHA256_PREFIXED,
                "environment_sha256": env_sha,
                "method": None,
                "mode": "system",
                "seed": config.global_seed,
                "outcome": outcome,
                "raised_by": "backup" if reason_code is not None else None,
                "reason_code": reason_code.value if reason_code is not None else None,
                "cas_digests": [],
                "timings_ms": empty_timings_ms(),
                "metrics": {
                    "file_count": file_count,
                    "backup_ok": reason_code is None,
                },
            },
        )
    outbox.flush_pending()


def _copy_tree_files(src_dir: Path, dst_dir: Path) -> None:
    if not src_dir.is_dir():
        return
    for src_file in sorted(p for p in src_dir.rglob("*") if p.is_file()):
        if src_file.name.startswith(".tmp_"):
            continue
        rel = src_file.relative_to(src_dir)
        dst_file = dst_dir / rel
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_file, dst_file)


def _cleanup_staging_dir(staging_dir: Path) -> None:
    """Remove an aborted `.tmp_snapshot_*` staging tree including any `0o444` files."""
    if not staging_dir.exists():
        return
    for path in staging_dir.rglob("*"):
        if path.is_file():
            with suppress(OSError):
                make_writable_for_cleanup(path)
    shutil.rmtree(staging_dir, ignore_errors=True)


def create_snapshot(
    *,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
    target_root: Path | str | None = None,
    allowed_root: Path | None = None,
    simulate_failure: bool = False,
    acquire_lock: bool = True,
) -> BackupResult:
    """Create a verified immutable snapshot under `var/backups/snapshot_<UTC>/`.

    Pass `acquire_lock=False` ONLY when the caller (e.g. `c9_release.activate_job`)
    already holds `config.activation_lock_path`.
    Lock ordering is strictly `activation.lock` (outer) -> `outbox.lock` (inner).
    """
    base_dir = resolve_contained_dir(
        target_root,
        default_dir=config.backups_dir,
        allowed_root=allowed_root,
        label="target_dir",
    )

    lock_ctx = (
        FileLock(config.activation_lock_path, blocking=True)
        if acquire_lock
        else nullcontext()
    )

    with lock_ctx:
        # Compute unique UTC timestamp INSIDE activation.lock to prevent collisions.
        utc_stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S_%fZ")
        snap_dir = base_dir / f"snapshot_{utc_stamp}"
        staging_dir = base_dir / f".tmp_snapshot_{utc_stamp}"
        suffix = 1
        while snap_dir.exists() or staging_dir.exists():
            utc_stamp = f"{datetime.now(UTC).strftime('%Y%m%dT%H%M%S_%fZ')}_{suffix}"
            snap_dir = base_dir / f"snapshot_{utc_stamp}"
            staging_dir = base_dir / f".tmp_snapshot_{utc_stamp}"
            suffix += 1

        if simulate_failure:
            logger.warning("Simulated backup failure triggered for snapshot=%s", snap_dir.name)
            _record_backup_event(
                step="backup_failed",
                outcome="failed",
                reason_code=ReasonCode.BACKUP_FAILED,
                file_count=0,
                db=db,
                outbox=outbox,
                config=config,
            )
            return BackupResult(
                ok=False,
                snapshot_dir=snap_dir,
                manifest_sha256=None,
                file_count=0,
                reason_code=ReasonCode.BACKUP_FAILED,
            )

        try:
            outbox.flush_pending()
            verify_res = outbox.recover_and_verify()
            if not verify_res.ok:
                raise RuntimeError(f"Outbox verification failed before backup: {verify_res.errors}")

            staging_dir.mkdir(parents=True, exist_ok=False)

            # 1 & 2. Hold outbox.lock (strictly inner to activation.lock) across BOTH
            #        SQLite online backup and JSONL copy, reading snap_seq from dst_conn
            #        strictly AFTER src_conn.backup(dst_conn) completes!
            with FileLock(config.outbox_lock_path, blocking=True):
                dst_sqlite = staging_dir / "jobs.sqlite"
                dst_db = Database(dst_sqlite, config.schema_sql_path)
                with db.read_conn() as src_conn:
                    dst_conn = dst_db.connect()
                    try:
                        src_conn.backup(dst_conn)
                        dst_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                        snap_seq, _ = dst_db.get_chain_head(conn=dst_conn)
                    finally:
                        dst_conn.close()

                # Remove empty transient WAL/SHM sidecars after TRUNCATE checkpoint.
                for sidecar_suffix in ("-wal", "-shm"):
                    sidecar = Path(f"{dst_sqlite}{sidecar_suffix}")
                    if sidecar.exists() and sidecar.stat().st_size == 0:
                        sidecar.unlink(missing_ok=True)

                # Copy ledger file consistently up to snapshot `snap_seq` in binary LF mode.
                if config.records_path.is_file():
                    raw_lines = config.records_path.read_bytes().splitlines()
                    clipped = raw_lines[:snap_seq]
                    dst_records = staging_dir / "records" / config.records_path.name
                    dst_records.parent.mkdir(parents=True, exist_ok=True)
                    payload = (b"\n".join(clipped) + b"\n") if clipped else b""
                    dst_records.write_bytes(payload)

            # 3. Copy CAS objects, CaseBundles, and pinned configs/*.lock.json.
            _copy_tree_files(config.cas_dir, staging_dir / "cas")
            _copy_tree_files(config.cases_dir, staging_dir / "cases")
            if config.configs_dir.is_dir():
                for lock_file in sorted(config.configs_dir.glob("*.lock.json")):
                    dst_lock = staging_dir / "configs" / lock_file.name
                    dst_lock.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(lock_file, dst_lock)

            # 4. Build POSIX-path MANIFEST.sha256 sorted alphabetically inside staging dir.
            snapshot_files = sorted(
                (p for p in staging_dir.rglob("*") if p.is_file() and p.name != "MANIFEST.sha256"),
                key=lambda p: to_posix_relpath(p, staging_dir),
            )
            entries: list[tuple[str, str]] = []
            for file_path in snapshot_files:
                rel_posix = to_posix_relpath(file_path, staging_dir)
                digest_hex = sha256_hex(file_path.read_bytes())
                entries.append((rel_posix, digest_hex))

            manifest_path = staging_dir / "MANIFEST.sha256"
            manifest_bytes = "".join(f"{h}  {rel}\n" for rel, h in entries).encode("utf-8")
            with manifest_path.open("wb") as fh:
                fh.write(manifest_bytes)
                fh.flush()
                durable_fsync(fh.fileno())

            # 5. Re-hash every copied file inside staging dir to verify end-to-end integrity.
            for rel_posix, expected_hex in entries:
                check_path = staging_dir / Path(rel_posix)
                if not check_path.is_file():
                    raise RuntimeError(f"Snapshot verification missing file: {rel_posix}")
                actual_hex = sha256_hex(check_path.read_bytes())
                if actual_hex != expected_hex:
                    raise RuntimeError(f"Snapshot verification hash mismatch: {rel_posix}")

            manifest_sha256 = sha256_prefixed(manifest_bytes)
            set_readonly_0444(manifest_path)

            # 6. Atomically publish verified snapshot directory only after all checks pass.
            os.replace(staging_dir, snap_dir)

            _record_backup_event(
                step="backup_ok",
                outcome="ok",
                reason_code=None,
                file_count=len(entries),
                db=db,
                outbox=outbox,
                config=config,
            )
            return BackupResult(
                ok=True,
                snapshot_dir=snap_dir,
                manifest_sha256=manifest_sha256,
                file_count=len(entries),
                reason_code=None,
            )
        except Exception as exc:
            logger.error(
                "Backup snapshot failed for %s (%s); cleaning staging directory",
                snap_dir.name,
                exc.__class__.__name__,
            )
            _cleanup_staging_dir(staging_dir)
            _record_backup_event(
                step="backup_failed",
                outcome="failed",
                reason_code=ReasonCode.BACKUP_FAILED,
                file_count=0,
                db=db,
                outbox=outbox,
                config=config,
            )
            return BackupResult(
                ok=False,
                snapshot_dir=snap_dir,
                manifest_sha256=None,
                file_count=0,
                reason_code=ReasonCode.BACKUP_FAILED,
            )


__all__ = ["BackupResult", "create_snapshot"]
