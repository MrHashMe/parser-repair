"""SQLite-first crash-safe transactional outbox for hash-chained JSONL (Layer 1).

Enforces:
- Atomic `record_outbox` + `chain_head` updates inside caller's `BEGIN IMMEDIATE` tx.
- Serialized flushing under `var/locks/outbox.lock` in binary LF-only mode (`b"\n"`),
  checking the last on-disk `seq` so concurrent flushers never duplicate lines.
- Strict distinction in `recover_and_verify()` between crash recovery (truncating
  trailing partial EOF bytes ONLY after flushed rows when `flushed_at IS NULL` rows exist)
  and tamper detection (NEVER auto-healing any `flushed_at IS NOT NULL` corruption).
- Zero-table `refuse_run` derivation from immutable `record_outbox` and `revocations`.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.core.db import Database
from parser_repair.core.platform_io import FileLock, durable_fsync
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    utc_now_iso,
)
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

_TIMING_KEYS: tuple[str, ...] = (
    "c2_ms",
    "c3_ms",
    "c4_prefill_ms",
    "c4_decode_ms",
    "c5_ms",
    "c6_sim_ms",
    "c6_g5_ms",
    "c6_rsigma_ms",
    "c9_ms",
    "total_ms",
)


class _CASJsonReader(Protocol):
    """Structural protocol avoiding same-layer `core.outbox -> core.cas` import (ADR-020)."""

    def get_json(self, digest: str) -> dict[str, Any]: ...


@dataclass(frozen=True)
class AlarmState:
    """Deterministic `refuse_run` state projected from immutable `record_outbox` & `revocations`."""

    refuse_run: bool
    open_alarms: list[dict[str, Any]]
    last_ack_seq: int
    backup_failed_open: bool
    active_approval_revoked_streams: list[str]


@dataclass(frozen=True)
class OutboxVerifyResult:
    """Verification & crash-recovery summary for `record_outbox` + `run_records.jsonl`."""

    ok: bool
    head_seq: int
    flushed_count: int
    truncated_bytes: int
    errors: list[str]


def empty_timings_ms(
    total_ms: float | None = None,
    **overrides: float | None,
) -> dict[str, float | None]:
    """Return a schema-complete `RunRecord v1.timings_ms` dict with all 10 required keys."""
    result: dict[str, float | None] = dict.fromkeys(_TIMING_KEYS, None)
    if total_ms is not None:
        result["total_ms"] = total_ms
    for key, val in overrides.items():
        if key not in result:
            raise ValueError(f"Unknown RunRecord timing key: {key!r}")
        result[key] = val
    return result


def _split_complete_lf_lines(raw: bytes) -> tuple[list[tuple[bytes, int]], bytes]:
    """Split raw JSONL bytes into `[(line_bytes, end_offset_after_lf), ...]` plus trailing bytes."""
    lines: list[tuple[bytes, int]] = []
    pos = 0
    total = len(raw)
    while pos < total:
        nl = raw.find(b"\n", pos)
        if nl == -1:
            return (lines, raw[pos:])
        lines.append((raw[pos:nl], nl + 1))
        pos = nl + 1
    return (lines, b"")


def _read_last_jsonl_seq(records_path: Path) -> int:
    """Read the last complete JSONL record's `seq` via O(1) EOF tail seek (0 if absent/empty)."""
    if not records_path.is_file():
        return 0
    file_size = records_path.stat().st_size
    if file_size == 0:
        return 0

    chunk_size = 8192
    with records_path.open("rb") as fh:
        fh.seek(-1, os.SEEK_END)
        ends_with_lf = fh.read(1) == b"\n"
        if ends_with_lf:
            end_pos = file_size - 1
            if end_pos == 0:
                return 0
            pos = end_pos
            buf = bytearray()
            while pos > 0:
                step = min(chunk_size, pos)
                pos -= step
                fh.seek(pos, os.SEEK_SET)
                chunk = fh.read(step)
                nl = chunk.rfind(b"\n")
                if nl != -1:
                    last_line_bytes = bytes(chunk[nl + 1 :]) + bytes(buf)
                    break
                buf[0:0] = chunk
            else:
                last_line_bytes = bytes(buf)
        else:
            fh.seek(0, os.SEEK_SET)
            complete_lines, _ = _split_complete_lf_lines(fh.read())
            if not complete_lines:
                return 0
            last_line_bytes = complete_lines[-1][0]

    try:
        parsed = json.loads(last_line_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return 0
    if isinstance(parsed, dict) and isinstance(parsed.get("seq"), int):
        return int(parsed["seq"])
    return 0


class OutboxWriter:
    """Transactional SQLite-first outbox writer and verifier for `run_records.jsonl`."""

    def __init__(
        self,
        db: Database,
        records_path: Path,
        lock_path: Path,
        schemas: SchemaRegistry,
    ) -> None:
        self.db: Database = db
        self.records_path: Path = Path(records_path)
        self.lock_path: Path = Path(lock_path)
        self.schemas: SchemaRegistry = schemas

    def append_in_tx(
        self,
        conn: sqlite3.Connection,
        record_fields: dict[str, Any],
    ) -> tuple[int, str]:
        """Validate and append a hash-chained `RunRecord v1` inside caller's active write tx."""
        head_seq, head_sha = self.db.get_chain_head(conn=conn)
        next_seq = head_seq + 1
        created_at = str(record_fields.get("created_at") or utc_now_iso())

        full_record: dict[str, Any] = dict(record_fields)
        full_record["schema"] = "RunRecord v1"
        full_record["seq"] = next_seq
        full_record["prev_sha256"] = head_sha
        full_record["created_at"] = created_at
        full_record.setdefault("job_id", None)
        full_record.setdefault("model_sha256", None)
        full_record.setdefault("method", None)
        full_record.setdefault("seed", None)
        full_record.setdefault("raised_by", None)
        full_record.setdefault("reason_code", None)
        full_record.setdefault("cas_digests", [])
        full_record.setdefault("tokens", None)
        full_record.setdefault("timings_ms", empty_timings_ms())
        full_record.setdefault("metrics", {})

        self.schemas.validate("RunRecord v1", full_record)

        raw_bytes = canonical_json_bytes(full_record)
        rec_sha = sha256_prefixed(raw_bytes)
        raw_text = raw_bytes.decode("utf-8")

        conn.execute(
            """
            INSERT INTO record_outbox (
                seq, job_id, record_json, record_sha256, prev_sha256, created_at, flushed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, NULL)
            """,
            (
                next_seq,
                full_record["job_id"],
                raw_text,
                rec_sha,
                head_sha,
                created_at,
            ),
        )
        conn.execute(
            "UPDATE chain_head SET seq = ?, sha256 = ? WHERE id = 1",
            (next_seq, rec_sha),
        )
        return (next_seq, rec_sha)

    def enqueue_record(
        self,
        conn: sqlite3.Connection,
        record_fields: dict[str, Any],
    ) -> tuple[int, str]:
        """Alias for `append_in_tx` matching specification terminology."""
        return self.append_in_tx(conn, record_fields)

    def _validate_and_clean_non_lf_tail_unlocked(
        self,
        pending: list[sqlite3.Row],
    ) -> None:
        """Ensure non-empty `run_records.jsonl` ends on an LF boundary before appending.

        - If the last byte is already `b"\\n"`, returns immediately in O(1).
        - Otherwise verifies all already-flushed rows (`flushed_at IS NOT NULL`):
          * Any damaged/truncated/non-LF-terminated flushed row fails closed with
            `WorkbenchError(ReasonCode.REFUSE_RUN)` (never concatenating `}{`).
          * If all flushed rows are intact, truncates ONLY trailing incomplete bytes
            strictly past the last intact line + fsync before pending rows are appended.
        """
        if not self.records_path.is_file():
            return
        file_size = self.records_path.stat().st_size
        if file_size == 0:
            return

        with self.records_path.open("rb") as fh:
            fh.seek(-1, os.SEEK_END)
            last_byte = fh.read(1)
        if last_byte == b"\n":
            return

        with self.db.read_conn() as rconn:
            flushed_rows = rconn.execute(
                """
                SELECT seq, record_json, record_sha256
                FROM record_outbox
                WHERE flushed_at IS NOT NULL
                ORDER BY seq ASC
                """
            ).fetchall()

        raw_file = self.records_path.read_bytes()
        complete_lines, _ = _split_complete_lf_lines(raw_file)

        if len(complete_lines) < len(flushed_rows):
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                (
                    f"Outbox ledger has non-LF tail truncating flushed rows: "
                    f"expected={len(flushed_rows)} found={len(complete_lines)}"
                ),
                http_status=503,
            )

        for idx, row in enumerate(flushed_rows):
            line_bytes, _ = complete_lines[idx]
            expected_bytes = str(row["record_json"]).encode("utf-8")
            expected_sha = str(row["record_sha256"])
            if line_bytes != expected_bytes or sha256_prefixed(line_bytes) != expected_sha:
                raise WorkbenchError(
                    ReasonCode.REFUSE_RUN,
                    f"Outbox ledger flushed row tampered at seq={int(row['seq'])}",
                    http_status=503,
                )

        flushed_end_offset = complete_lines[len(flushed_rows) - 1][1] if flushed_rows else 0
        valid_offset = flushed_end_offset
        extra_lines = complete_lines[len(flushed_rows) :]
        for idx, (line_bytes, line_end_offset) in enumerate(extra_lines):
            if idx >= len(pending):
                break
            expected_bytes = str(pending[idx]["record_json"]).encode("utf-8")
            if line_bytes == expected_bytes:
                valid_offset = line_end_offset
            else:
                break

        logger.warning(
            "Truncating %d trailing non-LF bytes from outbox ledger during flush recovery",
            file_size - valid_offset,
        )
        with self.records_path.open("r+b") as fh:
            fh.truncate(valid_offset)
            fh.flush()
            durable_fsync(fh.fileno())

    def _flush_pending_unlocked(self) -> int:
        self.records_path.parent.mkdir(parents=True, exist_ok=True)
        with self.db.read_conn() as rconn:
            pending = rconn.execute(
                """
                SELECT seq, record_json, record_sha256
                FROM record_outbox
                WHERE flushed_at IS NULL
                ORDER BY seq ASC
                """
            ).fetchall()

        if not pending:
            return 0

        self._validate_and_clean_non_lf_tail_unlocked(pending)

        last_file_seq = _read_last_jsonl_seq(self.records_path)
        to_append = [row for row in pending if int(row["seq"]) > last_file_seq]

        if to_append:
            with self.records_path.open("ab") as fh:
                for row in to_append:
                    fh.write(str(row["record_json"]).encode("utf-8") + b"\n")
                fh.flush()
                durable_fsync(fh.fileno())

        flushed_ts = utc_now_iso()
        with self.db.write_tx() as wconn:
            for row in pending:
                wconn.execute(
                    """
                    UPDATE record_outbox
                    SET flushed_at = ?
                    WHERE seq = ? AND flushed_at IS NULL
                    """,
                    (flushed_ts, int(row["seq"])),
                )
        return len(pending)

    def flush_pending(self) -> int:
        """Flush all `flushed_at IS NULL` outbox rows to binary LF JSONL under `outbox.lock`."""
        with FileLock(self.lock_path, blocking=True):
            return self._flush_pending_unlocked()

    def recover_and_verify(self) -> OutboxVerifyResult:
        """Verify chain integrity across SQLite and JSONL; recover torn EOF only when unflushed."""
        with FileLock(self.lock_path, blocking=True):
            errors: list[str] = []
            with self.db.read_conn() as rconn:
                head_seq, head_sha = self.db.get_chain_head(conn=rconn)
                rows = rconn.execute(
                    """
                    SELECT seq, record_json, record_sha256, prev_sha256, flushed_at
                    FROM record_outbox
                    ORDER BY seq ASC
                    """
                ).fetchall()

            # 1. Verify SQLite internal chain continuity and hash integrity.
            expected_prev = ZERO_SHA256_PREFIXED
            expected_seq = 1
            seen_unflushed = False
            flushed_rows: list[sqlite3.Row] = []
            unflushed_rows: list[sqlite3.Row] = []

            for row in rows:
                seq = int(row["seq"])
                raw_json = str(row["record_json"])
                rec_sha = str(row["record_sha256"])
                prev_sha = str(row["prev_sha256"])
                flushed_at = row["flushed_at"]

                if seq != expected_seq:
                    errors.append(f"sqlite_seq_gap:expected={expected_seq}:actual={seq}")
                if prev_sha != expected_prev:
                    errors.append(f"sqlite_prev_mismatch:seq={seq}")
                computed = sha256_prefixed(raw_json.encode("utf-8"))
                if computed != rec_sha:
                    errors.append(f"sqlite_hash_mismatch:seq={seq}")
                try:
                    parsed = json.loads(raw_json)
                except ValueError:
                    errors.append(f"sqlite_invalid_json:seq={seq}")
                else:
                    if not isinstance(parsed, dict) or parsed.get("seq") != seq:
                        errors.append(f"sqlite_payload_seq_mismatch:seq={seq}")
                    if isinstance(parsed, dict) and parsed.get("prev_sha256") != prev_sha:
                        errors.append(f"sqlite_payload_prev_mismatch:seq={seq}")

                if flushed_at is None:
                    seen_unflushed = True
                    unflushed_rows.append(row)
                else:
                    if seen_unflushed:
                        errors.append(f"sqlite_flushed_after_unflushed:seq={seq}")
                    flushed_rows.append(row)

                expected_prev = rec_sha
                expected_seq += 1

            if len(rows) != head_seq:
                errors.append(f"chain_head_seq_mismatch:head={head_seq}:rows={len(rows)}")
            if expected_prev != head_sha:
                errors.append("chain_head_sha256_mismatch")

            if errors:
                logger.error("Outbox SQLite chain verification failed (%d error(s))", len(errors))
                return OutboxVerifyResult(
                    ok=False,
                    head_seq=head_seq,
                    flushed_count=len(flushed_rows),
                    truncated_bytes=0,
                    errors=errors,
                )

            # 2. Verify JSONL ledger file against flushed rows and recover torn unflushed EOF.
            if not self.records_path.is_file():
                if flushed_rows:
                    return OutboxVerifyResult(
                        ok=False,
                        head_seq=head_seq,
                        flushed_count=0,
                        truncated_bytes=0,
                        errors=["jsonl_missing_with_flushed_rows"],
                    )
                if unflushed_rows:
                    self._flush_pending_unlocked()
                return OutboxVerifyResult(
                    ok=True,
                    head_seq=head_seq,
                    flushed_count=len(rows),
                    truncated_bytes=0,
                    errors=[],
                )

            raw_file = self.records_path.read_bytes()
            complete_lines, trailing_partial = _split_complete_lf_lines(raw_file)

            if len(complete_lines) < len(flushed_rows):
                return OutboxVerifyResult(
                    ok=False,
                    head_seq=head_seq,
                    flushed_count=len(complete_lines),
                    truncated_bytes=0,
                    errors=[
                        f"jsonl_truncated_flushed:expected={len(flushed_rows)}:found={len(complete_lines)}"
                    ],
                )

            for idx, row in enumerate(flushed_rows):
                line_bytes, _ = complete_lines[idx]
                expected_bytes = str(row["record_json"]).encode("utf-8")
                expected_sha = str(row["record_sha256"])
                if line_bytes != expected_bytes or sha256_prefixed(line_bytes) != expected_sha:
                    return OutboxVerifyResult(
                        ok=False,
                        head_seq=head_seq,
                        flushed_count=idx,
                        truncated_bytes=0,
                        errors=[f"jsonl_flushed_tamper:seq={int(row['seq'])}"],
                    )

            flushed_end_offset = complete_lines[len(flushed_rows) - 1][1] if flushed_rows else 0

            # If NO unflushed rows exist, ANY extra lines or trailing bytes are tamper.
            if not unflushed_rows:
                if len(complete_lines) > len(flushed_rows) or trailing_partial:
                    return OutboxVerifyResult(
                        ok=False,
                        head_seq=head_seq,
                        flushed_count=len(flushed_rows),
                        truncated_bytes=0,
                        errors=["jsonl_unexpected_trailing_data_without_unflushed_rows"],
                    )
                return OutboxVerifyResult(
                    ok=True,
                    head_seq=head_seq,
                    flushed_count=len(flushed_rows),
                    truncated_bytes=0,
                    errors=[],
                )

            # Unflushed rows exist: keep any already-intact prefix of unflushed lines,
            # truncate ONLY trailing partial/corrupt bytes strictly past flushed_end_offset.
            valid_offset = flushed_end_offset
            extra_lines = complete_lines[len(flushed_rows) :]
            for idx, (line_bytes, line_end_offset) in enumerate(extra_lines):
                if idx >= len(unflushed_rows):
                    break
                expected_bytes = str(unflushed_rows[idx]["record_json"]).encode("utf-8")
                if line_bytes == expected_bytes:
                    valid_offset = line_end_offset
                else:
                    break

            truncated_bytes = len(raw_file) - valid_offset
            if truncated_bytes > 0:
                logger.warning(
                    "Outbox recovery truncating %d torn trailing bytes at offset %d",
                    truncated_bytes,
                    valid_offset,
                )
                with self.records_path.open("r+b") as fh:
                    fh.truncate(valid_offset)
                    fh.flush()
                    durable_fsync(fh.fileno())

            self._flush_pending_unlocked()
            return OutboxVerifyResult(
                ok=True,
                head_seq=head_seq,
                flushed_count=len(rows),
                truncated_bytes=truncated_bytes,
                errors=[],
            )

    def iter_records(self) -> list[dict[str, Any]]:
        """Read all committed RunRecord v1 entries from `record_outbox` ordered by `seq ASC`."""
        with self.db.read_conn() as rconn:
            rows = rconn.execute(
                "SELECT record_json FROM record_outbox ORDER BY seq ASC"
            ).fetchall()
            return [json.loads(str(row["record_json"])) for row in rows]

    def get_system_alarm_state(self, streams: list[str] | None = None) -> AlarmState:
        """Compute deterministic `AlarmState` from immutable `record_outbox` and `revocations`."""
        with self.db.read_conn() as rconn:
            records = self.db.query_alarm_outbox_rows(conn=rconn)
            last_ack_seq = 0
            last_backup_failed_seq = 0
            last_backup_ok_seq = 0
            alarm_records: list[dict[str, Any]] = []

            for rec in records:
                seq = int(rec["seq"])
                step = rec.get("step")
                if step == "alarm_acked":
                    last_ack_seq = seq
                elif step == "alarm_raised":
                    alarm_records.append(rec)
                elif step == "backup_failed":
                    last_backup_failed_seq = seq
                elif step == "backup_ok":
                    last_backup_ok_seq = seq

            open_alarms = [rec for rec in alarm_records if int(rec["seq"]) > last_ack_seq]
            backup_failed_open = last_backup_failed_seq > last_backup_ok_seq

            target_streams = (
                sorted(set(streams))
                if streams is not None
                else self.db.list_active_streams(conn=rconn)
            )
            revoked_active_streams: list[str] = []
            for stream_name in target_streams:
                latest = self.db.get_latest_active_activation(
                    stream_name,
                    require_unrevoked=False,
                    conn=rconn,
                )
                if latest is not None and self.db.is_approval_revoked(
                    latest.approval_sha256,
                    conn=rconn,
                ):
                    revoked_active_streams.append(stream_name)

        refuse_run = bool(open_alarms) or backup_failed_open or bool(revoked_active_streams)
        return AlarmState(
            refuse_run=refuse_run,
            open_alarms=open_alarms,
            last_ack_seq=last_ack_seq,
            backup_failed_open=backup_failed_open,
            active_approval_revoked_streams=revoked_active_streams,
        )

    def get_tombstone_digests(self, cas: _CASJsonReader) -> tuple[set[str], set[str]]:
        """Load verified `DeletionRecord v1` tombstones referenced by `record_outbox`."""
        cas_digests: set[str] = set()
        posix_paths: set[str] = set()
        for rec in self.db.query_tombstone_outbox_rows():
            for digest in rec.get("cas_digests", []):
                if not isinstance(digest, str):
                    raise WorkbenchError(
                        ReasonCode.REFUSE_RUN,
                        "Non-string digest in deletion_tombstone record",
                        http_status=503,
                    )
                doc = cas.get_json(digest)
                self.schemas.validate("DeletionRecord v1", doc)
                for item in doc["deleted_items"]:
                    cas_digests.add(str(item["sha256"]))
                    posix_paths.add(str(item["relative_path"]))
        return (cas_digests, posix_paths)


__all__ = [
    "AlarmState",
    "OutboxVerifyResult",
    "OutboxWriter",
    "empty_timings_ms",
]
