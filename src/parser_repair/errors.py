"""Closed error taxonomy, job states, and structured WorkbenchError (Layer 0).

All 30 ReasonCode members match `docs/specs/schemas/run_record.v1.schema.json`
in exact Table B.1 order; all 11 JobState members match `docs/specs/schema.sql`.
"""

from __future__ import annotations

from enum import Enum
from typing import Any


class ReasonCode(str, Enum):
    """Exact 30 closed reason codes in Table B.1 / RunRecord v1 order."""

    QUEUE_FULL = "queue_full"
    SESSION_LOCKED = "session_locked"
    REFUSE_RUN = "refuse_run"
    ILLEGAL_TRANSITION = "illegal_transition"
    DEPENDENCY_ERROR = "dependency_error"
    INTERRUPTED = "interrupted"
    C4_TIMEOUT = "c4_timeout"
    JOB_BUDGET = "job_budget"
    INCONCLUSIVE = "inconclusive"
    MEMORY_CEILING = "memory_ceiling"
    CASE_TOO_LONG = "case_too_long"
    RECEIPT_CHANGED = "receipt_changed"
    RECEIPT_STALE = "receipt_stale"
    APPROVAL_REVOKED = "approval_revoked"
    READBACK_MISMATCH = "readback_mismatch"
    UNAPPROVED_WRITE = "unapproved_write"
    OUTCOME_ALARM = "outcome_alarm"
    BACKUP_FAILED = "backup_failed"
    NO_INPUT = "no_input"
    ES_ERROR = "es_error"
    OVERSIZE = "oversize"
    CONTROL_CHARACTER = "control_character"
    NOT_JSON = "not_json"
    WRONG_SCHEMA_VERSION = "wrong_schema_version"
    SCRIPT_OR_CONDITION = "script_or_condition"
    PROCESSOR_NOT_ALLOWED = "processor_not_allowed"
    UNKNOWN_KEY = "unknown_key"
    SCHEMA_VIOLATION = "schema_violation"
    REDOS_RISK = "redos_risk"
    BAD_POINTER = "bad_pointer"


REASON_CODES: tuple[str, ...] = tuple(code.value for code in ReasonCode)

FAILED_JOB_REASON_CODES: frozenset[ReasonCode] = frozenset(
    {
        ReasonCode.DEPENDENCY_ERROR,
        ReasonCode.INTERRUPTED,
        ReasonCode.C4_TIMEOUT,
        ReasonCode.JOB_BUDGET,
        ReasonCode.INCONCLUSIVE,
        ReasonCode.MEMORY_CEILING,
        ReasonCode.CASE_TOO_LONG,
    }
)

SUPERSEDED_JOB_REASON_CODES: frozenset[ReasonCode] = frozenset(
    {
        ReasonCode.RECEIPT_CHANGED,
        ReasonCode.RECEIPT_STALE,
        ReasonCode.APPROVAL_REVOKED,
    }
)

C5_REASON_CODES: tuple[ReasonCode, ...] = (
    ReasonCode.OVERSIZE,
    ReasonCode.CONTROL_CHARACTER,
    ReasonCode.NOT_JSON,
    ReasonCode.WRONG_SCHEMA_VERSION,
    ReasonCode.SCRIPT_OR_CONDITION,
    ReasonCode.PROCESSOR_NOT_ALLOWED,
    ReasonCode.UNKNOWN_KEY,
    ReasonCode.SCHEMA_VIOLATION,
    ReasonCode.REDOS_RISK,
    ReasonCode.BAD_POINTER,
)

RESTORE_TRIGGER_CODES: frozenset[ReasonCode] = frozenset(
    {
        ReasonCode.UNAPPROVED_WRITE,
        ReasonCode.OUTCOME_ALARM,
        ReasonCode.APPROVAL_REVOKED,
    }
)

ACTIVATION_FAILURE_CODES: frozenset[ReasonCode] = frozenset(
    {
        ReasonCode.READBACK_MISMATCH,
        ReasonCode.DEPENDENCY_ERROR,
        ReasonCode.INTERRUPTED,
    }
)


class JobState(str, Enum):
    """Exact 11 persistent job states enforced by `docs/specs/schema.sql`."""

    QUEUED = "queued"
    RUNNING = "running"
    AWAITING_REVIEW = "awaiting_review"
    GATES_FAILED = "gates_failed"
    ABSTAINED = "abstained"
    REJECTED = "rejected"
    FAILED = "failed"
    APPROVED = "approved"
    ACTIVATED = "activated"
    ACTIVATION_FAILED = "activation_failed"
    SUPERSEDED = "superseded"


JOB_STATES: tuple[str, ...] = tuple(state.value for state in JobState)


class Method(str, Enum):
    """Supported parser-repair execution methods."""

    C4 = "c4"
    B1_V1 = "b1_v1"
    MANUAL = "manual"


class RunMode(str, Enum):
    """Execution mode stamped onto SQLite jobs and RunRecord v1 entries."""

    WORKFLOW = "workflow"
    BENCHMARK = "benchmark"
    SYSTEM = "system"


_CONFLICT_409_CODES: frozenset[ReasonCode] = frozenset(
    {
        ReasonCode.QUEUE_FULL,
        ReasonCode.SESSION_LOCKED,
        ReasonCode.ILLEGAL_TRANSITION,
        ReasonCode.RECEIPT_CHANGED,
        ReasonCode.RECEIPT_STALE,
        ReasonCode.APPROVAL_REVOKED,
        ReasonCode.OUTCOME_ALARM,
        ReasonCode.UNAPPROVED_WRITE,
    }
)

_UNAVAILABLE_503_CODES: frozenset[ReasonCode] = frozenset(
    {
        ReasonCode.REFUSE_RUN,
        ReasonCode.DEPENDENCY_ERROR,
        ReasonCode.ES_ERROR,
        ReasonCode.READBACK_MISMATCH,
        ReasonCode.BACKUP_FAILED,
        ReasonCode.C4_TIMEOUT,
        ReasonCode.INTERRUPTED,
        ReasonCode.MEMORY_CEILING,
    }
)

_UNPROCESSABLE_422_CODES: frozenset[ReasonCode] = frozenset(
    {
        *C5_REASON_CODES,
        ReasonCode.NO_INPUT,
        ReasonCode.CASE_TOO_LONG,
        ReasonCode.INCONCLUSIVE,
        ReasonCode.JOB_BUDGET,
    }
)


def default_http_status(code: ReasonCode) -> int:
    """Return the canonical HTTP status code for a closed ReasonCode."""
    if code in _CONFLICT_409_CODES:
        return 409
    if code in _UNAVAILABLE_503_CODES:
        return 503
    if code in _UNPROCESSABLE_422_CODES:
        return 422
    return 400


HTTP_STATUS_BY_REASON: dict[ReasonCode, int] = {
    code: default_http_status(code) for code in ReasonCode
}


class WorkbenchError(Exception):
    """Structured fail-closed exception carrying a closed ReasonCode and HTTP status.

    `detail` MUST never carry raw log lines, untrusted LLM output, or secrets.
    """

    def __init__(
        self,
        reason_code: ReasonCode | str,
        detail: str,
        http_status: int | None = None,
        *,
        context: dict[str, Any] | None = None,
    ) -> None:
        """Initialize structured fail-closed error with closed ReasonCode and HTTP status."""
        resolved_code = (
            reason_code if isinstance(reason_code, ReasonCode) else ReasonCode(reason_code)
        )
        self.reason_code: ReasonCode = resolved_code
        self.detail: str = detail
        self.http_status: int = (
            default_http_status(resolved_code) if http_status is None else http_status
        )
        self.context: dict[str, Any] = dict(context) if context is not None else {}
        super().__init__(f"[{self.reason_code.value}] {self.detail}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize into the uniform REST API ErrorResponse envelope."""
        return {
            "reason_code": self.reason_code.value,
            "detail": self.detail,
            "http_status": self.http_status,
        }


__all__ = [
    "ACTIVATION_FAILURE_CODES",
    "C5_REASON_CODES",
    "FAILED_JOB_REASON_CODES",
    "HTTP_STATUS_BY_REASON",
    "JOB_STATES",
    "JobState",
    "Method",
    "REASON_CODES",
    "RESTORE_TRIGGER_CODES",
    "ReasonCode",
    "RunMode",
    "SUPERSEDED_JOB_REASON_CODES",
    "WorkbenchError",
    "default_http_status",
]
