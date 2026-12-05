"""Authoritative SQLite WAL persistence engine loading `docs/specs/schema.sql` verbatim (Layer 1).

This module is the SOLE permitted caller of `sqlite3.connect` across `src/parser_repair/`
(enforced by `tools/ast_check.py`), guaranteeing `isolation_level=None`, all 4 PRAGMAs,
and explicit `BEGIN IMMEDIATE` write transactions on every operation.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from parser_repair.core.schemas import utc_now_iso
from parser_repair.errors import (
    FAILED_JOB_REASON_CODES,
    SUPERSEDED_JOB_REASON_CODES,
    JobState,
    ReasonCode,
    WorkbenchError,
)

logger = logging.getLogger(__name__)

_MONOTONIC_RESTORE_CTE_SQL: str = """
WITH tainted_parsers AS (
    SELECT prev.parser_sha256
    FROM activations rst
    JOIN activations prev
      ON prev.stream = rst.stream
     AND prev.seq = (
         SELECT MAX(p2.seq)
         FROM activations p2
         WHERE p2.stream = rst.stream
           AND p2.ok = 1
           AND p2.seq < rst.seq
     )
    WHERE rst.stream = :stream
      AND rst.action = 'restore'
      AND rst.reason_code = 'outcome_alarm'
)
SELECT a.parser_sha256, a.approval_sha256
FROM activations a
WHERE a.stream = :stream
  AND a.ok = 1
  AND a.parser_sha256 != :bad_parser_sha256
  AND a.parser_sha256 NOT IN (SELECT parser_sha256 FROM tainted_parsers)
  AND NOT EXISTS (
      SELECT 1 FROM revocations r
      WHERE r.approval_sha256 = a.approval_sha256
  )
ORDER BY a.seq DESC
LIMIT 1;
"""

_FAILED_REASON_VALUES: frozenset[str] = frozenset(c.value for c in FAILED_JOB_REASON_CODES)
_SUPERSEDED_REASON_VALUES: frozenset[str] = frozenset(c.value for c in SUPERSEDED_JOB_REASON_CODES)
_VALID_JOB_STATES: frozenset[str] = frozenset(s.value for s in JobState)


def _as_str(value: str | Enum) -> str:
    """Return string value of a string or `Enum` member."""
    if isinstance(value, Enum):
        return str(value.value)
    return value


def _as_opt_str(value: str | Enum | None) -> str | None:
    """Return optional string value of a string, `Enum`, or `None`."""
    if value is None:
        return None
    return _as_str(value)


def _map_integrity_error(exc: sqlite3.IntegrityError) -> WorkbenchError:
    """Map SQLite trigger and uniqueness `IntegrityError` messages into `WorkbenchError`."""
    msg = str(exc).strip()
    if msg == "queue_full":
        return WorkbenchError(
            ReasonCode.QUEUE_FULL,
            "Workflow queue cap (10 queued jobs) reached",
            http_status=409,
        )
    if msg == "workflow_case_attempt_cap_exceeded":
        return WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            "Workflow case C4 attempt cap (3) exceeded",
            http_status=409,
        )
    if msg == "receipt_changed":
        return WorkbenchError(
            ReasonCode.RECEIPT_CHANGED,
            "Cannot approve a voided receipt",
            http_status=409,
        )
    if msg == "approval_revoked":
        return WorkbenchError(
            ReasonCode.APPROVAL_REVOKED,
            "Cannot activate or restore a revoked approval",
            http_status=409,
        )
    if msg == "receipt_already_approved":
        return WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            "Cannot retroactively void an already-approved receipt",
            http_status=409,
        )
    if msg == "job_identity_immutable" or msg.endswith("_immutable"):
        return WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Immutability constraint violated: {msg}",
            http_status=409,
        )
    if msg.startswith("UNIQUE constraint failed"):
        if "jobs.state" in msg or "one_running_job" in msg:
            return WorkbenchError(
                ReasonCode.SESSION_LOCKED,
                "Another job is already running",
                http_status=409,
            )
        if "activations.stream" in msg or "one_inflight_activation" in msg:
            return WorkbenchError(
                ReasonCode.SESSION_LOCKED,
                "An activation is already in-flight for this stream",
                http_status=409,
            )
        return WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Unique constraint violation: {msg}",
            http_status=409,
        )
    return WorkbenchError(
        ReasonCode.ILLEGAL_TRANSITION,
        f"Database integrity constraint failed: {msg}",
        http_status=409,
    )


def _map_sqlite_error(exc: sqlite3.Error) -> WorkbenchError:
    """Map raw SQLite errors into fail-closed WorkbenchError instances."""
    if isinstance(exc, sqlite3.IntegrityError):
        return _map_integrity_error(exc)
    if isinstance(exc, sqlite3.OperationalError):
        lowered = str(exc).lower()
        if "locked" in lowered or "busy" in lowered:
            logger.warning("SQLite busy/locked contention encountered")
            return WorkbenchError(
                ReasonCode.SESSION_LOCKED,
                f"SQLite busy or locked: {exc}",
                http_status=409,
            )
        logger.error(
            "SQLite operational error mapped fail-closed to REFUSE_RUN: %s",
            type(exc).__name__,
        )
        return WorkbenchError(
            ReasonCode.REFUSE_RUN,
            f"SQLite database operational error: {exc}",
            http_status=503,
        )
    logger.error("SQLite database error mapped fail-closed to REFUSE_RUN: %s", type(exc).__name__)
    return WorkbenchError(
        ReasonCode.REFUSE_RUN,
        f"SQLite database corrupt or unreadable: {exc}",
        http_status=503,
    )


@dataclass(frozen=True)
class JobRow:
    """Typed projection of a row in `jobs`."""

    job_id: str
    stream: str
    queued_at: str
    case_id: str
    method: str
    mode: str
    state: str
    reason_code: str | None


@dataclass(frozen=True)
class ActivationRow:
    """Typed projection of a row in `activations`."""

    stream: str
    seq: int
    claimed_at: str
    job_id: str | None
    approval_sha256: str
    parser_sha256: str
    action: str
    ok: int | None
    reason_code: str | None


@dataclass(frozen=True)
class RestoreTarget:
    """Clean, unrevoked, non-tainted rollback target selected by the monotonic CTE."""

    parser_sha256: str
    approval_sha256: str


@dataclass(frozen=True)
class AlarmProjection:
    """Pure projection of open alarms, backup failures, and revoked active streams."""

    refuse_run: bool
    open_alarms: list[dict[str, Any]]
    last_ack_seq: int
    last_backup_failed_seq: int
    backup_failed_open: bool
    active_approval_revoked_streams: list[str]
    reasons: list[str]


def project_alarm_state_from_rows(
    alarm_records: Sequence[dict[str, Any]],
    revoked_active_streams: Sequence[str] = (),
) -> AlarmProjection:
    """Project deterministic `refuse_run` alarm state from immutable outbox rows & revocations."""
    last_ack_seq = 0
    last_backup_failed_seq = 0
    last_backup_ok_seq = 0
    raised_records: list[dict[str, Any]] = []

    for rec in alarm_records:
        seq = int(rec["seq"])
        step = rec.get("step")
        if step == "alarm_acked":
            last_ack_seq = seq
        elif step == "alarm_raised":
            raised_records.append(rec)
        elif step == "backup_failed":
            last_backup_failed_seq = seq
        elif step == "backup_ok":
            last_backup_ok_seq = seq

    open_alarms = [rec for rec in raised_records if int(rec["seq"]) > last_ack_seq]
    backup_failed_open = last_backup_failed_seq > last_backup_ok_seq
    revoked_list = list(revoked_active_streams)

    reasons: list[str] = [
        f"alarm_raised:{rec.get('reason_code') or 'refuse_run'}:seq={int(rec['seq'])}"
        for rec in open_alarms
    ]
    if backup_failed_open:
        reasons.append(f"backup_failed:seq={last_backup_failed_seq}")
    for stream_name in revoked_list:
        reasons.append(f"active_approval_revoked:{stream_name}")

    refuse_run = bool(open_alarms) or backup_failed_open or bool(revoked_list)
    return AlarmProjection(
        refuse_run=refuse_run,
        open_alarms=open_alarms,
        last_ack_seq=last_ack_seq,
        last_backup_failed_seq=last_backup_failed_seq,
        backup_failed_open=backup_failed_open,
        active_approval_revoked_streams=revoked_list,
        reasons=reasons,
    )


def _row_to_job(row: sqlite3.Row) -> JobRow:
    """Convert a SQLite `jobs` row into a typed `JobRow`."""
    return JobRow(
        job_id=str(row["job_id"]),
        stream=str(row["stream"]),
        queued_at=str(row["queued_at"]),
        case_id=str(row["case_id"]),
        method=str(row["method"]),
        mode=str(row["mode"]),
        state=str(row["state"]),
        reason_code=None if row["reason_code"] is None else str(row["reason_code"]),
    )


def _row_to_activation(row: sqlite3.Row) -> ActivationRow:
    """Convert a SQLite `activations` row into a typed `ActivationRow`."""
    return ActivationRow(
        stream=str(row["stream"]),
        seq=int(row["seq"]),
        claimed_at=str(row["claimed_at"]),
        job_id=None if row["job_id"] is None else str(row["job_id"]),
        approval_sha256=str(row["approval_sha256"]),
        parser_sha256=str(row["parser_sha256"]),
        action=str(row["action"]),
        ok=None if row["ok"] is None else int(row["ok"]),
        reason_code=None if row["reason_code"] is None else str(row["reason_code"]),
    )


class Database:
    """Per-operation SQLite WAL database wrapper enforcing canonical DDL & triggers."""

    def __init__(self, db_path: Path, schema_sql_path: Path) -> None:
        """Bind `Database` to `db_path` and immutable DDL contract `schema_sql_path`."""
        self.db_path: Path = Path(db_path)
        self.schema_sql_path: Path = Path(schema_sql_path)

    def connect(self) -> sqlite3.Connection:
        """Open a fresh `isolation_level=None` SQLite connection with all 4 PRAGMAs."""
        conn: sqlite3.Connection | None = None
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), isolation_level=None, timeout=5.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = FULL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            return conn
        except sqlite3.Error as exc:
            if conn is not None:
                conn.close()
            raise _map_sqlite_error(exc) from exc

    def _has_existing_runtime_state(
        self,
        *,
        records_path: Path | None = None,
        cas_dir: Path | None = None,
    ) -> bool:
        """Return True if non-empty outbox records or CAS blobs already exist on disk."""
        eff_records = (
            Path(records_path)
            if records_path is not None
            else (self.db_path.parent / "records" / "run_records.jsonl")
        )
        eff_cas = Path(cas_dir) if cas_dir is not None else (self.db_path.parent / "cas")
        records_nonempty = False
        cas_has_blobs = False
        try:
            records_nonempty = eff_records.is_file() and eff_records.stat().st_size > 0
        except OSError:
            records_nonempty = True
        try:
            cas_has_blobs = eff_cas.is_dir() and any(
                p.is_file() and not p.name.startswith(".tmp_") for p in eff_cas.rglob("*.bin")
            )
        except OSError:
            cas_has_blobs = True
        return records_nonempty or cas_has_blobs

    def init_schema(
        self,
        *,
        records_path: Path | None = None,
        cas_dir: Path | None = None,
    ) -> None:
        """Idempotently load `docs/specs/schema.sql` verbatim if `jobs` table is absent.

        Refuses silent re-initialization of a truncated 0-byte or schema-less existing
        `jobs.sqlite` whenever existing outbox records or CAS blobs are present (`REFUSE_RUN`).
        """
        db_existed = False
        existed_zero_bytes = False
        try:
            db_existed = self.db_path.is_file()
            existed_zero_bytes = db_existed and self.db_path.stat().st_size == 0
        except OSError as exc:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                f"SQLite database path unreadable: {exc}",
                http_status=503,
            ) from exc

        has_prior_state = (
            self._has_existing_runtime_state(records_path=records_path, cas_dir=cas_dir)
            if db_existed
            else False
        )
        if existed_zero_bytes and has_prior_state:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                "Refusing silent re-init on 0-byte SQLite database while outbox/CAS state exists",
                http_status=503,
            )

        with self.write_tx() as conn:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'jobs'"
            ).fetchone()
            if row is not None:
                return
            if has_prior_state:
                raise WorkbenchError(
                    ReasonCode.REFUSE_RUN,
                    "Refusing silent re-init on empty SQLite database with existing outbox/CAS",
                    http_status=503,
                )
            if not self.schema_sql_path.is_file():
                raise WorkbenchError(
                    ReasonCode.DEPENDENCY_ERROR, "Missing SQLite schema contract", http_status=503
                )
            # executescript commits before running DDL. Execute complete statements
            # individually so trigger bodies and all tables share the same transaction.
            sql = ""
            for line in self.schema_sql_path.read_text(encoding="utf-8").splitlines(True):
                if not sql and (not line.strip() or line.lstrip().startswith("--")):
                    continue
                sql += line
                if sqlite3.complete_statement(sql):
                    if not sql.lstrip().upper().startswith("PRAGMA "):
                        conn.execute(sql)
                    sql = ""
            if sql.strip():
                raise WorkbenchError(
                    ReasonCode.DEPENDENCY_ERROR,
                    "Incomplete SQLite schema contract",
                    http_status=503,
                )

    @contextmanager
    def write_tx(self) -> Iterator[sqlite3.Connection]:
        """Execute an atomic `BEGIN IMMEDIATE` write transaction on a fresh connection."""
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            if conn.in_transaction:
                conn.execute("COMMIT")
        except sqlite3.Error as exc:
            if conn.in_transaction:
                with suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
            raise _map_sqlite_error(exc) from exc
        except BaseException:
            if conn.in_transaction:
                with suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    @contextmanager
    def read_conn(self) -> Iterator[sqlite3.Connection]:
        """Provide a fresh read connection closed automatically on exit."""
        try:
            if self.db_path.is_file() and self.db_path.stat().st_size == 0:
                raise WorkbenchError(
                    ReasonCode.REFUSE_RUN,
                    "SQLite database file is empty (0 bytes)",
                    http_status=503,
                )
        except OSError as exc:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                f"SQLite database path unreadable: {exc}",
                http_status=503,
            ) from exc
        conn = self.connect()
        try:
            yield conn
        except sqlite3.Error as exc:
            raise _map_sqlite_error(exc) from exc
        finally:
            conn.close()

    @contextmanager
    def _write_scope(self, conn: sqlite3.Connection | None) -> Iterator[sqlite3.Connection]:
        """Yield caller's write connection or open a fresh `write_tx()` scope."""
        if conn is not None:
            try:
                yield conn
            except sqlite3.Error as exc:
                raise _map_sqlite_error(exc) from exc
            return
        with self.write_tx() as tx_conn:
            yield tx_conn

    @contextmanager
    def _read_scope(self, conn: sqlite3.Connection | None) -> Iterator[sqlite3.Connection]:
        """Yield caller's read connection or open a fresh `read_conn()` scope."""
        if conn is not None:
            try:
                yield conn
            except sqlite3.Error as exc:
                raise _map_sqlite_error(exc) from exc
            return
        with self.read_conn() as r_conn:
            yield r_conn

    def enqueue_job(
        self,
        *,
        job_id: str,
        stream: str,
        case_id: str,
        method: str,
        mode: str,
        queued_at: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> JobRow:
        """Insert a new `queued` job with `reason_code = NULL`."""
        ts = utc_now_iso() if queued_at is None else queued_at
        method_s = _as_str(method)
        mode_s = _as_str(mode)
        with self._write_scope(conn) as c:
            c.execute(
                """
                INSERT INTO jobs (
                    job_id, stream, queued_at, case_id, method, mode, state, reason_code
                )
                VALUES (?, ?, ?, ?, ?, ?, 'queued', NULL)
                """,
                (job_id, stream, ts, case_id, method_s, mode_s),
            )
        return JobRow(
            job_id=job_id,
            stream=stream,
            queued_at=ts,
            case_id=case_id,
            method=method_s,
            mode=mode_s,
            state="queued",
            reason_code=None,
        )

    def get_job(
        self,
        job_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> JobRow | None:
        """Fetch one job row by primary key, or `None` if absent."""
        with self._read_scope(conn) as c:
            row = c.execute(
                """
                SELECT job_id, stream, queued_at, case_id, method, mode, state, reason_code
                FROM jobs
                WHERE job_id = ?
                """,
                (job_id,),
            ).fetchone()
            return None if row is None else _row_to_job(row)

    def list_jobs(
        self,
        *,
        state: str | None = None,
        case_id: str | None = None,
        method: str | None = None,
        limit: int = 100,
        offset: int = 0,
        conn: sqlite3.Connection | None = None,
    ) -> list[JobRow]:
        """List jobs matching optional filters ordered by `queued_at ASC`."""
        state_val = _as_opt_str(state)
        method_val = _as_opt_str(method)
        safe_limit = max(1, limit)
        safe_offset = max(0, offset)
        with self._read_scope(conn) as c:
            rows = c.execute(
                """
                SELECT job_id, stream, queued_at, case_id, method, mode, state, reason_code
                FROM jobs
                WHERE (? IS NULL OR state = ?)
                  AND (? IS NULL OR case_id = ?)
                  AND (? IS NULL OR method = ?)
                ORDER BY queued_at ASC, rowid ASC
                LIMIT ? OFFSET ?
                """,
                (
                    state_val,
                    state_val,
                    case_id,
                    case_id,
                    method_val,
                    method_val,
                    safe_limit,
                    safe_offset,
                ),
            ).fetchall()
            return [_row_to_job(r) for r in rows]

    def count_jobs(
        self,
        status: str | None = None,
        *,
        state: str | None = None,
        case_id: str | None = None,
        method: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> int:
        """Return exact job count matching optional filters via `SELECT COUNT(*)`."""
        state_val = _as_opt_str(state if state is not None else status)
        method_val = _as_opt_str(method)
        with self._read_scope(conn) as c:
            row = c.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM jobs
                WHERE (? IS NULL OR state = ?)
                  AND (? IS NULL OR case_id = ?)
                  AND (? IS NULL OR method = ?)
                """,
                (state_val, state_val, case_id, case_id, method_val, method_val),
            ).fetchone()
            return 0 if row is None else int(row["cnt"])

    def count_jobs_by_state(
        self,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, int]:
        """Return `{state: count}` across all jobs via a single `GROUP BY state` query."""
        with self._read_scope(conn) as c:
            rows = c.execute(
                "SELECT state, COUNT(*) AS cnt FROM jobs GROUP BY state"
            ).fetchall()
            return {str(r["state"]): int(r["cnt"]) for r in rows}

    def claim_next_job(self, *, conn: sqlite3.Connection | None = None) -> JobRow | None:
        """Atomically claim the oldest `queued` job and transition it to `running`."""
        with self._write_scope(conn) as c:
            row = c.execute(
                """
                SELECT job_id, stream, queued_at, case_id, method, mode, state, reason_code
                FROM jobs
                WHERE state = 'queued'
                ORDER BY queued_at ASC, rowid ASC
                LIMIT 1
                """
            ).fetchone()
            if row is None:
                return None
            job = _row_to_job(row)
            cur = c.execute(
                """
                UPDATE jobs
                SET state = 'running', reason_code = NULL
                WHERE job_id = ? AND state = 'queued'
                """,
                (job.job_id,),
            )
            if cur.rowcount == 0:
                return None
            return JobRow(
                job_id=job.job_id,
                stream=job.stream,
                queued_at=job.queued_at,
                case_id=job.case_id,
                method=job.method,
                mode=job.mode,
                state="running",
                reason_code=None,
            )

    def transition_job(
        self,
        job_id: str,
        from_state: str,
        to_state: str,
        reason_code: str | None = None,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Atomically transition a job touching ONLY `state` and `reason_code`.

        Enforces `jobs.reason_code IS NULL` for every state except `failed` and `superseded`.
        """
        from_s = _as_str(from_state)
        to_s = _as_str(to_state)
        rc_s = _as_opt_str(reason_code)

        if to_s not in _VALID_JOB_STATES:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"Invalid target job state: {to_s}",
                http_status=409,
            )
        if to_s == "failed":
            if rc_s not in _FAILED_REASON_VALUES:
                raise WorkbenchError(
                    ReasonCode.ILLEGAL_TRANSITION,
                    f"State 'failed' requires a valid failed reason_code, got {rc_s!r}",
                    http_status=409,
                )
        elif to_s == "superseded":
            if rc_s not in _SUPERSEDED_REASON_VALUES:
                raise WorkbenchError(
                    ReasonCode.ILLEGAL_TRANSITION,
                    f"State 'superseded' requires a valid superseded reason_code, got {rc_s!r}",
                    http_status=409,
                )
        elif rc_s is not None:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"State {to_s!r} MUST have reason_code=None, got {rc_s!r}",
                http_status=409,
            )

        with self._write_scope(conn) as c:
            cur = c.execute(
                """
                UPDATE jobs
                SET state = ?, reason_code = ?
                WHERE job_id = ? AND state = ?
                """,
                (to_s, rc_s, job_id, from_s),
            )
            if cur.rowcount == 0:
                raise WorkbenchError(
                    ReasonCode.ILLEGAL_TRANSITION,
                    f"Illegal job transition for {job_id}: expected {from_s!r} -> {to_s!r}",
                    http_status=409,
                )

    def count_job_attempts(
        self,
        job_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> int:
        """Return number of charged attempts for `job_id`."""
        with self._read_scope(conn) as c:
            row = c.execute(
                "SELECT COUNT(*) AS cnt FROM attempts WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            return 0 if row is None else int(row["cnt"])

    def count_case_c4_attempts(
        self,
        case_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> int:
        """Return total workflow `c4` attempts charged across all jobs for `case_id`."""
        with self._read_scope(conn) as c:
            row = c.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM attempts a
                JOIN jobs j ON j.job_id = a.job_id
                WHERE j.mode = 'workflow'
                  AND j.method = 'c4'
                  AND j.case_id = ?
                """,
                (case_id,),
            ).fetchone()
            return 0 if row is None else int(row["cnt"])

    def charge_attempt(
        self,
        job_id: str,
        attempt_no: int,
        charged_at: str | None = None,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Insert an immutable attempt row strictly after pre-charge budget pass."""
        ts = utc_now_iso() if charged_at is None else charged_at
        with self._write_scope(conn) as c:
            c.execute(
                """
                INSERT INTO attempts (job_id, charged_at, attempt_no)
                VALUES (?, ?, ?)
                """,
                (job_id, ts, attempt_no),
            )

    def record_proposal(
        self,
        proposal_sha256: str,
        job_id: str,
        attempt_no: int,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Record an immutable CAS PatchProposal v1 digest bound to `(job_id, attempt_no)`."""
        with self._write_scope(conn) as c:
            c.execute(
                """
                INSERT INTO proposals (proposal_sha256, job_id, attempt_no)
                VALUES (?, ?, ?)
                """,
                (proposal_sha256, job_id, attempt_no),
            )

    def record_receipt(
        self,
        receipt_sha256: str,
        proposal_sha256: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Record a non-voided CAS EvidenceReceipt v1 digest bound to a proposal."""
        with self._write_scope(conn) as c:
            c.execute(
                """
                INSERT INTO receipts (receipt_sha256, proposal_sha256, voided_at)
                VALUES (?, ?, NULL)
                """,
                (receipt_sha256, proposal_sha256),
            )

    def void_receipt(
        self,
        receipt_sha256: str,
        voided_at: str | None = None,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Perform the one-way `voided_at NULL -> timestamp` transition on a receipt."""
        ts = utc_now_iso() if voided_at is None else voided_at
        with self._write_scope(conn) as c:
            cur = c.execute(
                """
                UPDATE receipts
                SET voided_at = ?
                WHERE receipt_sha256 = ?
                """,
                (ts, receipt_sha256),
            )
            if cur.rowcount == 0:
                raise WorkbenchError(
                    ReasonCode.ILLEGAL_TRANSITION,
                    f"Receipt not found for voiding: {receipt_sha256}",
                    http_status=404,
                )

    def get_latest_receipt_for_job(
        self,
        job_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any] | None:
        """Return the latest receipt row (highest `attempt_no`) for `job_id`, or `None`."""
        with self._read_scope(conn) as c:
            row = c.execute(
                """
                SELECT r.receipt_sha256, r.proposal_sha256, r.voided_at, p.job_id, p.attempt_no
                FROM receipts r
                JOIN proposals p ON p.proposal_sha256 = r.proposal_sha256
                WHERE p.job_id = ?
                ORDER BY p.attempt_no DESC
                LIMIT 1
                """,
                (job_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "receipt_sha256": str(row["receipt_sha256"]),
                "proposal_sha256": str(row["proposal_sha256"]),
                "voided_at": None if row["voided_at"] is None else str(row["voided_at"]),
                "job_id": str(row["job_id"]),
                "attempt_no": int(row["attempt_no"]),
            }

    def record_approval(
        self,
        approval_sha256: str,
        report_sha256: str,
        *,
        receipt_sha256: str | None = None,
        parser_sha256: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Insert an immutable receipt-bound or baseline-bound approval row."""
        with self._write_scope(conn) as c:
            c.execute(
                """
                INSERT INTO approvals (
                    approval_sha256, receipt_sha256, parser_sha256, report_sha256
                )
                VALUES (?, ?, ?, ?)
                """,
                (approval_sha256, receipt_sha256, parser_sha256, report_sha256),
            )

    def get_approval_by_sha(
        self,
        approval_sha256: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any] | None:
        """Fetch an approval row by its CAS SHA-256 digest."""
        with self._read_scope(conn) as c:
            row = c.execute(
                """
                SELECT approval_sha256, receipt_sha256, parser_sha256, report_sha256
                FROM approvals
                WHERE approval_sha256 = ?
                """,
                (approval_sha256,),
            ).fetchone()
            if row is None:
                return None
            return {
                "approval_sha256": str(row["approval_sha256"]),
                "receipt_sha256": (
                    None if row["receipt_sha256"] is None else str(row["receipt_sha256"])
                ),
                "parser_sha256": (
                    None if row["parser_sha256"] is None else str(row["parser_sha256"])
                ),
                "report_sha256": str(row["report_sha256"]),
            }

    def get_approval_for_job(
        self,
        job_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any] | None:
        """Fetch the approval bound to a job's receipt, if approved."""
        with self._read_scope(conn) as c:
            row = c.execute(
                """
                SELECT a.approval_sha256, a.receipt_sha256, a.parser_sha256, a.report_sha256
                FROM approvals a
                JOIN receipts r ON r.receipt_sha256 = a.receipt_sha256
                JOIN proposals p ON p.proposal_sha256 = r.proposal_sha256
                WHERE p.job_id = ?
                ORDER BY p.attempt_no DESC
                LIMIT 1
                """,
                (job_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "approval_sha256": str(row["approval_sha256"]),
                "receipt_sha256": (
                    None if row["receipt_sha256"] is None else str(row["receipt_sha256"])
                ),
                "parser_sha256": (
                    None if row["parser_sha256"] is None else str(row["parser_sha256"])
                ),
                "report_sha256": str(row["report_sha256"]),
            }

    def is_approval_revoked(
        self,
        approval_sha256: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> bool:
        """Return True iff `approval_sha256` has an entry in `revocations`."""
        with self._read_scope(conn) as c:
            row = c.execute(
                "SELECT 1 FROM revocations WHERE approval_sha256 = ? LIMIT 1",
                (approval_sha256,),
            ).fetchone()
            return row is not None

    def record_revocation(
        self,
        revocation_sha256: str,
        approval_sha256: str,
        revoked_at: str | None = None,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Insert an append-only revocation row for `approval_sha256`."""
        ts = utc_now_iso() if revoked_at is None else revoked_at
        with self._write_scope(conn) as c:
            c.execute(
                """
                INSERT INTO revocations (revocation_sha256, approval_sha256, revoked_at)
                VALUES (?, ?, ?)
                """,
                (revocation_sha256, approval_sha256, ts),
            )

    def seed_baseline_approval_and_activation(
        self,
        *,
        stream: str,
        approval_sha256: str,
        parser_sha256: str,
        report_sha256: str,
        claimed_at: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> ActivationRow | None:
        """Record a baseline approval and seed `activations(seq=1, ok=1)` if stream is empty.

        Ensures `reconcile.check_stream` and monotonic restore (`P1 -> P0`) work immediately
        from stream bootstrap.
        """
        ts = utc_now_iso() if claimed_at is None else claimed_at
        with self._write_scope(conn) as c:
            self.record_approval(
                approval_sha256=approval_sha256,
                report_sha256=report_sha256,
                receipt_sha256=None,
                parser_sha256=parser_sha256,
                conn=c,
            )
            existing = c.execute(
                "SELECT COUNT(*) AS cnt FROM activations WHERE stream = ?",
                (stream,),
            ).fetchone()
            if existing is not None and int(existing["cnt"]) > 0:
                return None
            c.execute(
                """
                INSERT INTO activations (
                    stream, seq, claimed_at, job_id, approval_sha256,
                    parser_sha256, action, ok, reason_code
                )
                VALUES (?, 1, ?, NULL, ?, ?, 'activate', 1, NULL)
                """,
                (stream, ts, approval_sha256, parser_sha256),
            )
            return ActivationRow(
                stream=stream,
                seq=1,
                claimed_at=ts,
                job_id=None,
                approval_sha256=approval_sha256,
                parser_sha256=parser_sha256,
                action="activate",
                ok=1,
                reason_code=None,
            )

    def next_activation_seq(
        self,
        stream: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> int:
        """Return next monotonic activation sequence number (`MAX(seq) + 1`, starting at 1)."""
        with self._read_scope(conn) as c:
            row = c.execute(
                "SELECT COALESCE(MAX(seq), 0) + 1 AS next_seq FROM activations WHERE stream = ?",
                (stream,),
            ).fetchone()
            return 1 if row is None else int(row["next_seq"])

    def claim_activation(
        self,
        *,
        stream: str,
        job_id: str | None,
        approval_sha256: str,
        parser_sha256: str,
        action: Literal["activate", "reinstall", "restore"],
        reason_code: str | None = None,
        claimed_at: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> ActivationRow:
        """Claim an in-flight (`ok = NULL`) activation, reinstall, or restore slot."""
        ts = utc_now_iso() if claimed_at is None else claimed_at
        rc_s = _as_opt_str(reason_code)
        with self._write_scope(conn) as c:
            seq = self.next_activation_seq(stream, conn=c)
            c.execute(
                """
                INSERT INTO activations (
                    stream, seq, claimed_at, job_id, approval_sha256,
                    parser_sha256, action, ok, reason_code
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (stream, seq, ts, job_id, approval_sha256, parser_sha256, action, rc_s),
            )
            return ActivationRow(
                stream=stream,
                seq=seq,
                claimed_at=ts,
                job_id=job_id,
                approval_sha256=approval_sha256,
                parser_sha256=parser_sha256,
                action=action,
                ok=None,
                reason_code=rc_s,
            )

    def resolve_activation(
        self,
        *,
        stream: str,
        seq: int,
        ok: Literal[0, 1],
        reason_code: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Resolve an in-flight (`ok IS NULL`) activation to `ok = 0` or `ok = 1`.

        When `ok == 1` and `reason_code is None`, preserves any existing trigger `reason_code`
        (e.g. `outcome_alarm` on a successful `restore`) so CHECK constraints stay satisfied.
        """
        rc_s = _as_opt_str(reason_code)
        with self._write_scope(conn) as c:
            if ok == 1 and rc_s is None:
                cur = c.execute(
                    """
                    UPDATE activations
                    SET ok = 1
                    WHERE stream = ? AND seq = ? AND ok IS NULL
                    """,
                    (stream, seq),
                )
            else:
                cur = c.execute(
                    """
                    UPDATE activations
                    SET ok = ?, reason_code = ?
                    WHERE stream = ? AND seq = ? AND ok IS NULL
                    """,
                    (ok, rc_s, stream, seq),
                )
            if cur.rowcount == 0:
                raise WorkbenchError(
                    ReasonCode.ILLEGAL_TRANSITION,
                    f"No in-flight activation to resolve for {stream}#{seq}",
                    http_status=409,
                )

    def get_latest_active_activation(
        self,
        stream: str,
        *,
        require_unrevoked: bool = True,
        conn: sqlite3.Connection | None = None,
    ) -> ActivationRow | None:
        """Return latest successful (`ok = 1`) activation for `stream`."""
        with self._read_scope(conn) as c:
            if require_unrevoked:
                row = c.execute(
                    """
                    SELECT stream, seq, claimed_at, job_id, approval_sha256,
                           parser_sha256, action, ok, reason_code
                    FROM activations a
                    WHERE a.stream = ?
                      AND a.ok = 1
                      AND NOT EXISTS (
                          SELECT 1 FROM revocations r
                          WHERE r.approval_sha256 = a.approval_sha256
                      )
                    ORDER BY a.seq DESC
                    LIMIT 1
                    """,
                    (stream,),
                ).fetchone()
            else:
                row = c.execute(
                    """
                    SELECT stream, seq, claimed_at, job_id, approval_sha256,
                           parser_sha256, action, ok, reason_code
                    FROM activations
                    WHERE stream = ?
                      AND ok = 1
                    ORDER BY seq DESC
                    LIMIT 1
                    """,
                    (stream,),
                ).fetchone()
            return None if row is None else _row_to_activation(row)

    def get_inflight_activations(
        self,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> list[ActivationRow]:
        """Return all unresolved (`ok IS NULL`) activations ordered by `(stream, seq)`."""
        with self._read_scope(conn) as c:
            rows = c.execute(
                """
                SELECT stream, seq, claimed_at, job_id, approval_sha256,
                       parser_sha256, action, ok, reason_code
                FROM activations
                WHERE ok IS NULL
                ORDER BY stream ASC, seq ASC
                """
            ).fetchall()
            return [_row_to_activation(r) for r in rows]

    def list_active_streams(
        self,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> list[str]:
        """Return sorted distinct stream names present in `activations`."""
        with self._read_scope(conn) as c:
            rows = c.execute(
                "SELECT DISTINCT stream FROM activations ORDER BY stream ASC"
            ).fetchall()
            return [str(r["stream"]) for r in rows]

    def get_chain_head(
        self,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> tuple[int, str]:
        """Return `(seq, sha256)` from the singleton `chain_head` table."""
        with self._read_scope(conn) as c:
            row = c.execute("SELECT seq, sha256 FROM chain_head WHERE id = 1").fetchone()
            if row is None:
                raise WorkbenchError(
                    ReasonCode.REFUSE_RUN,
                    "Singleton chain_head row missing from SQLite database",
                    http_status=503,
                )
            return (int(row["seq"]), str(row["sha256"]))

    def get_latest_outbox_record_for_job(
        self,
        job_id: str,
        *,
        steps: tuple[str, ...] | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any] | None:
        """Return latest committed `RunRecord v1` for `job_id` (optionally filtered by `steps`)."""
        with self._read_scope(conn) as c:
            if steps:
                row = c.execute(
                    """
                    SELECT record_json
                    FROM record_outbox
                    WHERE job_id = ?
                      AND json_extract(record_json, '$.step') IN (
                          SELECT value FROM json_each(?)
                      )
                    ORDER BY seq DESC
                    LIMIT 1
                    """,
                    (job_id, json.dumps(list(steps))),
                ).fetchone()
            else:
                row = c.execute(
                    """
                    SELECT record_json
                    FROM record_outbox
                    WHERE job_id = ?
                    ORDER BY seq DESC
                    LIMIT 1
                    """,
                    (job_id,),
                ).fetchone()
            if row is None:
                return None
            parsed = json.loads(str(row["record_json"]))
            return parsed if isinstance(parsed, dict) else None

    def query_alarm_outbox_rows(
        self,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch alarm, ack, and backup outbox records ordered by `seq ASC` via `json_extract`."""
        with self._read_scope(conn) as c:
            rows = c.execute(
                """
                SELECT record_json
                FROM record_outbox
                WHERE json_extract(record_json, '$.step') IN (
                    'alarm_raised',
                    'alarm_acked',
                    'backup_failed',
                    'backup_ok'
                )
                ORDER BY seq ASC
                """
            ).fetchall()
            return [json.loads(str(row["record_json"])) for row in rows]

    def query_tombstone_outbox_rows(
        self,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch `deletion_tombstone` outbox records ordered by `seq ASC` via `json_extract`."""
        with self._read_scope(conn) as c:
            rows = c.execute(
                """
                SELECT record_json
                FROM record_outbox
                WHERE json_extract(record_json, '$.step') = 'deletion_tombstone'
                ORDER BY seq ASC
                """
            ).fetchall()
            return [json.loads(str(row["record_json"])) for row in rows]

    def select_monotonic_restore_target(
        self,
        stream: str,
        bad_parser_sha256: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> RestoreTarget | None:
        """Select the latest unrevoked, non-tainted prior parser using the verbatim CTE."""
        with self._read_scope(conn) as c:
            row = c.execute(
                _MONOTONIC_RESTORE_CTE_SQL,
                {"stream": stream, "bad_parser_sha256": bad_parser_sha256},
            ).fetchone()
            if row is None:
                return None
            return RestoreTarget(
                parser_sha256=str(row["parser_sha256"]),
                approval_sha256=str(row["approval_sha256"]),
            )

    def list_revoked_active_streams(
        self,
        *,
        streams: list[str] | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> list[str]:
        """Return streams whose latest successful (`ok = 1`) activation uses a revoked approval."""
        revoked_streams: list[str] = []
        with self._read_scope(conn) as c:
            target_streams = (
                sorted(set(streams))
                if streams is not None
                else self.list_active_streams(conn=c)
            )
            for stream_name in target_streams:
                latest = self.get_latest_active_activation(
                    stream_name,
                    require_unrevoked=False,
                    conn=c,
                )
                if latest is not None and self.is_approval_revoked(
                    latest.approval_sha256,
                    conn=c,
                ):
                    revoked_streams.append(stream_name)
        return revoked_streams

    def derive_refuse_run_reasons(
        self,
        *,
        streams: list[str] | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> list[str]:
        """Derive active `refuse_run` trigger reasons strictly from immutable tables.

        Zero extra mutable alarm-flag tables are needed: `refuse_run` is derived
        deterministically from:
        1. `record_outbox` rows with `step == 'alarm_raised'` and `seq > last alarm_acked seq`.
        2. `record_outbox` rows with `max(backup_failed seq) > max(backup_ok seq)`.
        3. Any stream whose latest `ok = 1` activation references a revoked approval.
        """
        with self._read_scope(conn) as c:
            records = self.query_alarm_outbox_rows(conn=c)
            revoked = self.list_revoked_active_streams(streams=streams, conn=c)
        return project_alarm_state_from_rows(records, revoked).reasons


__all__ = [
    "ActivationRow",
    "AlarmProjection",
    "Database",
    "JobRow",
    "RestoreTarget",
    "project_alarm_state_from_rows",
]
