"""Thin stateless CLI for the Parser Repair Workbench (Layer 4, ADR-030).

Supports all 21 operational subcommands (`status`, `scan`, `submit`, `jobs`, `job`,
`re-attempt`, `approve`, `approve-baseline`, `reject`, `activate`, `restore`,
`revoke`, `ack`, `oracle`, `reconcile`, `backup`, `delete-expired`,
`export-evidence`, `worker`, `startup-recover`, `serve`).

Dual execution mode:
- If `WORKBENCH_API_URL` is set, dispatches authenticated loopback HTTP calls with
  owner-only bearer token (configurable `--http-timeout` / `WORKBENCH_HTTP_TIMEOUT_S`,
  default `30.0s`, automatically raised to `>= 930.0s` for `--run` synchronous calls).
- If `WORKBENCH_API_URL` is unset, executes directly against `core/` + SQLite WAL
  with zero listening ports.
"""

from __future__ import annotations

import argparse
import dataclasses
import http.client
import json
import logging
import math
import os
import ssl
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlparse

from parser_repair import PACKAGE_VERSION
from parser_repair.adapters.base import ESAdapter, LLMAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core import (
    backup,
    c1_monitor,
    c2_store,
    c8_report,
    c9_release,
    control_plane,
    evidence_export,
    reconcile,
    startup_check,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import SchemaRegistry
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

_EXIT_OK = 0
_EXIT_RUNTIME = 1
_EXIT_REFUSAL = 2
MAX_API_RESP_BYTES: int = 4 * 1024 * 1024  # 4 MiB cap on loopback API responses
MAX_MANUAL_PATCH_BYTES: int = control_plane.MAX_MANUAL_PATCH_BYTES
DEFAULT_HTTP_TIMEOUT_S: float = 30.0
SYNC_RUN_MIN_HTTP_TIMEOUT_S: float = 930.0

_build_local_adapters = control_plane.build_local_adapters

_CONFLICT_OR_REFUSAL_CODES: frozenset[ReasonCode] = frozenset(
    {
        ReasonCode.QUEUE_FULL,
        ReasonCode.SESSION_LOCKED,
        ReasonCode.REFUSE_RUN,
        ReasonCode.ILLEGAL_TRANSITION,
        ReasonCode.RECEIPT_CHANGED,
        ReasonCode.RECEIPT_STALE,
        ReasonCode.APPROVAL_REVOKED,
        ReasonCode.UNAPPROVED_WRITE,
        ReasonCode.OUTCOME_ALARM,
        ReasonCode.NO_INPUT,
        ReasonCode.CASE_TOO_LONG,
        ReasonCode.INCONCLUSIVE,
        ReasonCode.SCHEMA_VIOLATION,
    }
)


def _exit_code_for_error(exc: WorkbenchError) -> int:
    """Map a `WorkbenchError` to CLI exit code `2` (refusal/policy) or `1` (runtime)."""
    if exc.http_status in (400, 401, 403, 404, 409, 422):
        return _EXIT_REFUSAL
    if exc.reason_code in _CONFLICT_OR_REFUSAL_CODES:
        return _EXIT_REFUSAL
    return _EXIT_RUNTIME


def _emit(payload: dict[str, Any], *, as_json: bool, stream: Any = None) -> None:
    """Write a structured payload as compact JSON or key-value lines to `stream`."""
    out = sys.stdout if stream is None else stream
    if as_json:
        out.write(json.dumps(payload, sort_keys=True, ensure_ascii=False) + "\n")
    else:
        for key, value in payload.items():
            if isinstance(value, (dict, list)):
                rendered = json.dumps(value, sort_keys=True, ensure_ascii=False)
            else:
                rendered = str(value)
            out.write(f"{key}: {rendered}\n")


def _validate_path_id(value: str, label: str) -> str:
    """Reject empty, whitespace, path-separator, or control-character identifiers."""
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or value in (".", "..")
        or any(ch in value for ch in ("/", "\\", "\x00", "?", "#"))
        or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Invalid {label}: must be a non-empty identifier without whitespace or slashes",
            http_status=422,
        )
    return value


def _resolve_http_timeout(cli_timeout: float | None, *, sync_run: bool = False) -> float:
    """Resolve effective loopback HTTP timeout from CLI flag or `WORKBENCH_HTTP_TIMEOUT_S`."""
    if cli_timeout is not None:
        base = float(cli_timeout)
    else:
        raw_env = os.getenv("WORKBENCH_HTTP_TIMEOUT_S", "").strip()
        if raw_env:
            try:
                base = float(raw_env)
            except ValueError as exc:
                raise WorkbenchError(
                    ReasonCode.SCHEMA_VIOLATION,
                    "WORKBENCH_HTTP_TIMEOUT_S must be a finite positive number",
                    http_status=422,
                ) from exc
        else:
            base = DEFAULT_HTTP_TIMEOUT_S
    if not math.isfinite(base) or base <= 0.0:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "http_timeout must be a finite positive number",
            http_status=422,
        )
    return max(base, SYNC_RUN_MIN_HTTP_TIMEOUT_S) if sync_run else base


def _read_manual_patch_bytes(path: Path) -> bytes:
    """Read raw manual patch bytes with pre-read 64 KiB cap and basename-only errors."""
    if not path.is_file():
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Manual patch file not found: {path.name}",
            http_status=422,
        )
    try:
        if path.stat().st_size > MAX_MANUAL_PATCH_BYTES:
            raise WorkbenchError(
                ReasonCode.OVERSIZE,
                f"manual_patch_json exceeds maximum allowed {MAX_MANUAL_PATCH_BYTES} bytes",
                http_status=422,
            )
        raw = path.read_bytes()
    except OSError as exc:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Manual patch file unreadable: {path.name}",
            http_status=422,
        ) from exc
    if len(raw) > MAX_MANUAL_PATCH_BYTES:
        raise WorkbenchError(
            ReasonCode.OVERSIZE,
            f"manual_patch_json exceeds maximum allowed {MAX_MANUAL_PATCH_BYTES} bytes",
            http_status=422,
        )
    return raw


def _decode_manual_patch_utf8(raw_bytes: bytes, filename: str) -> str:
    """Strictly decode manual patch bytes as UTF-8 without replacement corruption."""
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WorkbenchError(
            ReasonCode.NOT_JSON,
            f"Manual patch file is not valid UTF-8: {filename}",
            http_status=422,
        ) from exc


def _extract_delete_manifest_items(manifest: Any) -> list[dict[str, str]]:
    """Validate and normalize delete-expired manifest JSON (`list` or `target_items` dict)."""
    raw_items: Any
    if isinstance(manifest, list):
        raw_items = manifest
    elif isinstance(manifest, dict):
        raw_items = manifest.get("target_items")
        if not isinstance(raw_items, list):
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                "Delete manifest object must contain a 'target_items' list",
                http_status=422,
            )
    else:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Delete manifest must be a JSON list or object with 'target_items'",
            http_status=422,
        )

    items: list[dict[str, str]] = []
    for entry in raw_items:
        if not isinstance(entry, dict):
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                "Each delete manifest item must be a JSON object",
                http_status=422,
            )
        items.append({str(k): str(v) for k, v in entry.items() if v is not None})
    return items


def _load_jsonl_file(path: Path) -> list[dict[str, Any]]:
    """Read a UTF-8 JSONL event file into a list of dicts without echoing raw lines on error."""
    if not path.is_file():
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Events file not found: {path.name}",
            http_status=422,
        )
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise WorkbenchError(
            ReasonCode.NOT_JSON,
            f"Invalid UTF-8 or unreadable events file: {path.name}",
            http_status=422,
        ) from exc
    events: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise WorkbenchError(
                ReasonCode.NOT_JSON,
                f"Invalid JSON in events file {path.name} at line {line_no}",
                http_status=422,
            ) from exc
        if not isinstance(parsed, dict):
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                f"Events file {path.name} line {line_no} must be a JSON object",
                http_status=422,
            )
        events.append(parsed)
    return events


def _load_json_file(path: Path, label: str) -> Any:
    """Read and parse a UTF-8 JSON file with basename-only error messages."""
    if not path.is_file():
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"{label} file not found: {path.name}",
            http_status=422,
        )
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise WorkbenchError(
            ReasonCode.NOT_JSON,
            f"Invalid JSON in {label}: {path.name}",
            http_status=422,
        ) from exc


def _parse_streams_map(raw: str | None) -> dict[str, str] | None:
    """Parse optional `--streams-map` inline JSON object or JSON file path."""
    if raw is None:
        return None
    stripped = raw.strip()
    if not stripped:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "streams_map must be a non-empty JSON object or file path",
            http_status=422,
        )
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except ValueError as exc:
            raise WorkbenchError(
                ReasonCode.NOT_JSON,
                "Invalid JSON in --streams-map",
                http_status=422,
            ) from exc
    else:
        parsed = _load_json_file(Path(stripped), "streams map")
    if not isinstance(parsed, dict) or not parsed:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "streams_map must be a non-empty JSON object mapping stream -> pipeline_id",
            http_status=422,
        )
    out: dict[str, str] = {}
    for k, v in parsed.items():
        if not isinstance(k, str) or not isinstance(v, str) or not k.strip() or not v.strip():
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                "streams_map keys and values must be non-empty strings",
                http_status=422,
            )
        out[k] = v
    return out


def _load_scan_inputs(
    args: argparse.Namespace,
) -> tuple[
    list[dict[str, Any]],
    dict[str, Any] | None,
    list[dict[str, Any]] | None,
    dict[str, Any] | None,
]:
    """Load events, optional oracle, optional old events, and optional index mapping files."""
    events = _load_jsonl_file(Path(args.events))
    oracle = _load_json_file(Path(args.oracle), "oracle") if args.oracle else None
    old_events = _load_jsonl_file(Path(args.old_events)) if args.old_events else None
    index_mapping: dict[str, Any] | None = None
    if args.index_mapping:
        loaded_map = _load_json_file(Path(args.index_mapping), "index mapping")
        if not isinstance(loaded_map, dict):
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                "index mapping file must contain a JSON object",
                http_status=422,
            )
        index_mapping = loaded_map
    return (events, oracle, old_events, index_mapping)


def _api_request(
    config: WorkbenchConfig,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    query: dict[str, Any] | None = None,
    *,
    timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
) -> tuple[int, dict[str, Any]]:
    """Send one authenticated loopback HTTP(S) request with bounded 4 MiB response cap."""
    if config.api_url is None:
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "WORKBENCH_API_URL is not configured",
            http_status=503,
        )
    token = control_plane.load_api_bearer_token(
        config, approval=control_plane.approval_route(path), check_distinct=False
    )

    parsed = urlparse(config.api_url)
    host = parsed.hostname or "127.0.0.1"
    default_port = 443 if parsed.scheme == "https" else 80
    port = parsed.port if parsed.port is not None else default_port
    base_path = parsed.path.rstrip("/")
    full_path = f"{base_path}{path}"
    if query:
        filtered = {k: v for k, v in query.items() if v is not None}
        if filtered:
            full_path = f"{full_path}?{urlencode(filtered)}"

    headers: dict[str, str] = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    raw_body: bytes | None = None
    if body is not None:
        raw_body = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"

    conn: http.client.HTTPConnection
    if parsed.scheme == "https":
        conn = http.client.HTTPSConnection(
            host,
            port,
            timeout=timeout_s,
            context=ssl.create_default_context(),
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout_s)

    try:
        conn.request(method, full_path, body=raw_body, headers=headers)
        resp = conn.getresponse()
        status = resp.status
        raw_resp = resp.read(MAX_API_RESP_BYTES + 1)
    except (TimeoutError, OSError, http.client.HTTPException) as exc:
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            f"Loopback Workbench API unreachable: {exc}",
            http_status=503,
        ) from exc
    finally:
        conn.close()

    if len(raw_resp) > MAX_API_RESP_BYTES:
        raise WorkbenchError(
            ReasonCode.OVERSIZE,
            f"Loopback Workbench API response exceeded {MAX_API_RESP_BYTES} byte cap",
            http_status=503,
        )

    try:
        decoded_text = raw_resp.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "Loopback Workbench API returned non-UTF-8 response",
            http_status=503,
        ) from exc

    try:
        data = json.loads(decoded_text)
        if not isinstance(data, dict):
            data = {"result": data}
    except ValueError:
        data = {"raw": decoded_text}

    if not (200 <= status < 300):
        raw_rc = data.get("reason_code")
        try:
            rc = ReasonCode(str(raw_rc)) if raw_rc else ReasonCode.DEPENDENCY_ERROR
        except ValueError:
            rc = ReasonCode.DEPENDENCY_ERROR
        detail = str(data.get("detail") or f"HTTP {status}")
        raise WorkbenchError(rc, detail, http_status=status)

    return (status, data)


def _add_workflow_subparsers(
    sub: Any,
    common: argparse.ArgumentParser,
) -> None:
    """Register workflow CLI subcommands: status, scan, submit, jobs, job, re-attempt."""
    p_status = sub.add_parser("status", parents=[common], help="Show system status and alarms.")
    p_status.add_argument("--metrics", action="store_true", help="Include operational metrics.")

    p_scan = sub.add_parser("scan", parents=[common], help="Scan an event JSONL batch for drift.")
    p_scan.add_argument("--stream", required=True)
    p_scan.add_argument("--pipeline", required=True)
    p_scan.add_argument("--events", required=True, help="Path to events JSONL file.")
    p_scan.add_argument("--oracle", default=None, help="Optional path to oracle JSON file.")
    p_scan.add_argument(
        "--old-events",
        default=None,
        dest="old_events",
        help="Optional path to legacy old-events JSONL file.",
    )
    p_scan.add_argument(
        "--index-mapping",
        default=None,
        dest="index_mapping",
        help="Optional path to ES index mapping JSON file.",
    )
    p_scan.add_argument(
        "--sigma-rules",
        default=None,
        dest="sigma_rules_path",
        help="Optional path to Sigma rules YAML file inside configs/.",
    )

    p_submit = sub.add_parser("submit", parents=[common], help="Submit a repair job.")
    p_submit.add_argument("--case", required=True, dest="case_id")
    p_submit.add_argument("--stream", required=True)
    p_submit.add_argument("--method", choices=("c4", "b1_v1", "manual"), default="c4")
    p_submit.add_argument("--mode", choices=("workflow", "benchmark"), default="workflow")
    p_submit.add_argument("--manual", dest="manual_file", default=None, help="Manual patch JSON.")
    p_submit.add_argument("--run", action="store_true", help="Execute immediately after queueing.")

    p_jobs = sub.add_parser("jobs", parents=[common], help="List repair jobs.")
    p_jobs.add_argument("--state", default=None)
    p_jobs.add_argument("--case", dest="case_id", default=None)
    p_jobs.add_argument("--method", default=None)
    p_jobs.add_argument("--limit", type=int, default=100)
    p_jobs.add_argument("--offset", type=int, default=0)

    p_job = sub.add_parser("job", parents=[common], help="Inspect a single job.")
    p_job.add_argument("job_id")

    p_re = sub.add_parser(
        "re-attempt",
        parents=[common],
        help="Void latest receipt and queue or execute attempt k+1.",
    )
    p_re.add_argument("job_id")
    p_re.add_argument("--reason", default=None, help="Optional reason for re-attempt.")
    p_re.add_argument(
        "--run",
        action="store_true",
        help="Execute attempt k+1 immediately instead of queueing.",
    )


def _add_review_release_subparsers(
    sub: Any,
    common: argparse.ArgumentParser,
) -> None:
    """Register review and C9 release CLI subcommands."""
    p_app = sub.add_parser("approve", parents=[common], help="Approve a passing receipt.")
    p_app.add_argument("--job", required=True, dest="job_id")
    p_app.add_argument("--receipt", required=True, dest="receipt_sha256")
    p_app.add_argument("--approver", required=True)

    p_base = sub.add_parser(
        "approve-baseline",
        parents=[common],
        help="Approve a Git-pinned baseline parser P0.",
    )
    p_base.add_argument("--stream", required=True)
    p_base.add_argument("--pipeline-file", required=True)
    p_base.add_argument("--package-version", required=True)
    p_base.add_argument("--git-commit", required=True)
    p_base.add_argument("--approver", required=True)

    p_rej = sub.add_parser("reject", parents=[common], help="Reject an awaiting_review job.")
    p_rej.add_argument("--job", required=True, dest="job_id")
    p_rej.add_argument("--operator", required=True)
    p_rej.add_argument("--reason", required=True)

    p_act = sub.add_parser(
        "activate",
        parents=[common],
        help="Activate an approved job onto sandbox-es.",
    )
    p_act.add_argument("--job", required=True, dest="job_id")
    p_act.add_argument("--pipeline", required=True, dest="pipeline_id")

    p_res = sub.add_parser(
        "restore",
        parents=[common],
        help="Monotonically restore a stream to an approved parser.",
    )
    p_res.add_argument("--stream", required=True)
    p_res.add_argument("--pipeline", required=True, dest="pipeline_id")
    p_res.add_argument(
        "--reason",
        required=True,
        choices=("unapproved_write", "outcome_alarm", "approval_revoked"),
    )
    p_res.add_argument("--operator", required=True)

    p_rev = sub.add_parser("revoke", parents=[common], help="Revoke an approval.")
    p_rev.add_argument("--approval", required=True, dest="approval_sha256")
    p_rev.add_argument("--by", required=True, dest="revoked_by")
    p_rev.add_argument("--reason", required=True)

    p_ack = sub.add_parser(
        "ack",
        parents=[common],
        help="Acknowledge system alarms after verifying clean state.",
    )
    p_ack.add_argument("--stream", required=True)
    p_ack.add_argument("--pipeline", required=True, dest="pipeline_id")
    p_ack.add_argument("--operator", required=True)
    p_ack.add_argument("--reason", required=True)
    p_ack.add_argument(
        "--streams-map",
        default=None,
        dest="streams_map",
        help="Optional JSON object or JSON file mapping active streams to pipeline IDs.",
    )


def _add_ops_runtime_subparsers(
    sub: Any,
    common: argparse.ArgumentParser,
) -> None:
    """Register maintenance, evidence, worker, recovery, and server CLI subcommands."""
    p_ora = sub.add_parser("oracle", parents=[common], help="Update a case oracle.")
    p_ora.add_argument("--case", required=True, dest="case_id")
    p_ora.add_argument("--file", required=True, dest="oracle_file")

    p_rec = sub.add_parser(
        "reconcile",
        parents=[common],
        help="Check sandbox-es pipeline digest against SQLite activations.",
    )
    p_rec.add_argument("--stream", required=True)
    p_rec.add_argument("--pipeline", required=True, dest="pipeline_id")

    p_bak = sub.add_parser(
        "backup",
        parents=[common],
        help="Create an immutable snapshot with MANIFEST.sha256.",
    )
    p_bak.add_argument("--target-dir", default=None)
    p_bak.add_argument("--simulate-failure", action="store_true")

    p_del = sub.add_parser(
        "delete-expired",
        parents=[common],
        help="Write DeletionRecord v1 tombstone and delete expired artifacts.",
    )
    p_del.add_argument("--operator", required=True)
    p_del.add_argument("--policy", required=True, dest="retention_policy")
    p_del.add_argument("--reason", required=True)
    p_del.add_argument("--manifest", required=True, dest="manifest_file")

    p_exp = sub.add_parser(
        "export-evidence",
        parents=[common],
        help="Export self-verifying evidence_<job_id>.zip.",
    )
    p_exp.add_argument("job_id")
    p_exp.add_argument("--out-dir", default=None)

    p_wrk = sub.add_parser("worker", parents=[common], help="Run single repair worker.")
    p_wrk.add_argument("--once", action="store_true")
    p_wrk.add_argument("--poll-s", type=float, default=0.5)

    p_recov = sub.add_parser(
        "startup-recover",
        parents=[common],
        help="Run start-up crash recovery, outbox/CAS verification, and reconcile.",
    )
    p_recov.add_argument("--stream", default=None)
    p_recov.add_argument("--pipeline", default=None, dest="pipeline_id")

    p_srv = sub.add_parser(
        "serve",
        parents=[common],
        help="Run loopback-only FastAPI Control Plane via uvicorn.",
    )
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)


def build_parser() -> argparse.ArgumentParser:
    """Build the complete CLI argument parser covering all 21 subcommands."""
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON output on stdout.",
    )
    common.add_argument(
        "--var-dir",
        dest="var_dir",
        type=str,
        default=argparse.SUPPRESS,
        help="Override runtime var/ directory path.",
    )
    common.add_argument(
        "--http-timeout",
        dest="http_timeout",
        type=float,
        default=argparse.SUPPRESS,
        help="Loopback API HTTP timeout in seconds (default 30.0 or WORKBENCH_HTTP_TIMEOUT_S).",
    )

    parser = argparse.ArgumentParser(
        prog="parser-repair",
        description="AI-Assisted Security-Log Parser Repair Workbench CLI",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"parser-repair {PACKAGE_VERSION}",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON output on stdout.",
    )
    parser.add_argument(
        "--var-dir",
        dest="var_dir",
        type=str,
        default=None,
        help="Override runtime var/ directory path.",
    )
    parser.add_argument(
        "--http-timeout",
        dest="http_timeout",
        type=float,
        default=None,
        help="Loopback API HTTP timeout in seconds (default 30.0 or WORKBENCH_HTTP_TIMEOUT_S).",
    )

    sub = parser.add_subparsers(dest="command", required=True)
    _add_workflow_subparsers(sub, common)
    _add_review_release_subparsers(sub, common)
    _add_ops_runtime_subparsers(sub, common)
    return parser


# ---------------------------------------------------------------------------
# API-mode handler dispatch table (WORKBENCH_API_URL set)
# ---------------------------------------------------------------------------

_ApiHandler = Callable[[argparse.Namespace, WorkbenchConfig, bool, float | None, float], int]


def _api_status(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `status` over loopback API."""
    _, data = _api_request(config, "GET", "/v1/status", timeout_s=base_timeout)
    if args.metrics:
        _, mdata = _api_request(config, "GET", "/v1/metrics", timeout_s=base_timeout)
        data["metrics"] = mdata
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_scan(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `scan` over loopback API."""
    events, oracle, old_events, index_mapping = _load_scan_inputs(args)
    scan_body: dict[str, Any] = {
        "stream": args.stream,
        "pipeline_id": args.pipeline,
        "events": events,
        "oracle": oracle,
    }
    if old_events is not None:
        scan_body["old_events"] = old_events
    if index_mapping is not None:
        scan_body["index_mapping"] = index_mapping
    if args.sigma_rules_path is not None:
        scan_body["sigma_rules_path"] = args.sigma_rules_path
    _, data = _api_request(config, "POST", "/v1/scan", body=scan_body, timeout_s=base_timeout)
    _emit(data, as_json=as_json)
    return _EXIT_REFUSAL if data.get("reason_code") == ReasonCode.NO_INPUT.value else _EXIT_OK


def _api_submit(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    cli_timeout: float | None,
    _base_timeout: float,
) -> int:
    """Dispatch `submit` over loopback API (raising timeout to >=930s for `--run`)."""
    case_id = _validate_path_id(args.case_id, "case_id")
    method = "manual" if args.manual_file else args.method
    manual_payload: str | None = None
    if args.manual_file:
        manual_path = Path(args.manual_file)
        raw_bytes = _read_manual_patch_bytes(manual_path)
        manual_payload = _decode_manual_patch_utf8(raw_bytes, manual_path.name)
    req_timeout = _resolve_http_timeout(cli_timeout, sync_run=bool(args.run))
    _, data = _api_request(
        config,
        "POST",
        "/v1/jobs",
        body={
            "case_id": case_id,
            "stream": args.stream,
            "method": method,
            "mode": args.mode,
            "manual_patch_json": manual_payload,
            "run_immediately": bool(args.run),
        },
        timeout_s=req_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_jobs(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `jobs` listing over loopback API."""
    _, data = _api_request(
        config,
        "GET",
        "/v1/jobs",
        query={
            "state": args.state,
            "case_id": args.case_id,
            "method": args.method,
            "limit": args.limit,
            "offset": args.offset,
        },
        timeout_s=base_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_job(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch single-job inspection over loopback API."""
    jid = _validate_path_id(args.job_id, "job_id")
    _, data = _api_request(
        config, "GET", f"/v1/jobs/{quote(jid, safe='')}", timeout_s=base_timeout
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_re_attempt(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    cli_timeout: float | None,
    _base_timeout: float,
) -> int:
    """Dispatch `re-attempt` over loopback API (raising timeout to >=930s for `--run`)."""
    jid = _validate_path_id(args.job_id, "job_id")
    run_now = bool(args.run)
    req_timeout = _resolve_http_timeout(cli_timeout, sync_run=run_now)
    re_body: dict[str, Any] = {"run_immediately": run_now}
    if args.reason is not None:
        re_body["reason"] = args.reason
    _, data = _api_request(
        config,
        "POST",
        f"/v1/jobs/{quote(jid, safe='')}/re-attempt",
        body=re_body,
        timeout_s=req_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_approve(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `approve` over loopback API."""
    jid = _validate_path_id(args.job_id, "job_id")
    _, data = _api_request(
        config,
        "POST",
        f"/v1/jobs/{quote(jid, safe='')}/approve",
        body={"receipt_sha256": args.receipt_sha256, "approver": args.approver},
        timeout_s=base_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_approve_baseline(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `approve-baseline` over loopback API."""
    pipe = _load_json_file(Path(args.pipeline_file), "baseline pipeline")
    _, data = _api_request(
        config,
        "POST",
        "/v1/approvals/baseline",
        body={
            "stream": args.stream,
            "parser_pipeline": pipe,
            "package_version": args.package_version,
            "git_commit": args.git_commit,
            "approver": args.approver,
        },
        timeout_s=base_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_reject(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `reject` over loopback API."""
    jid = _validate_path_id(args.job_id, "job_id")
    _, data = _api_request(
        config,
        "POST",
        f"/v1/jobs/{quote(jid, safe='')}/reject",
        body={"operator": args.operator, "reason": args.reason},
        timeout_s=base_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_activate(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `activate` over loopback API."""
    jid = _validate_path_id(args.job_id, "job_id")
    _, data = _api_request(
        config,
        "POST",
        f"/v1/jobs/{quote(jid, safe='')}/activate",
        body={"pipeline_id": args.pipeline_id},
        timeout_s=base_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_restore(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `restore` over loopback API."""
    _, data = _api_request(
        config,
        "POST",
        "/v1/restore",
        body={
            "stream": args.stream,
            "pipeline_id": args.pipeline_id,
            "reason_code": args.reason,
            "operator": args.operator,
        },
        timeout_s=base_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_revoke(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `revoke` over loopback API."""
    _, data = _api_request(
        config,
        "POST",
        "/v1/revoke",
        body={
            "approval_sha256": args.approval_sha256,
            "revoked_by": args.revoked_by,
            "reason": args.reason,
        },
        timeout_s=base_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_ack(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `ack` over loopback API."""
    streams_map = _parse_streams_map(args.streams_map)
    ack_body: dict[str, Any] = {
        "stream": args.stream,
        "pipeline_id": args.pipeline_id,
        "reason": args.reason,
        "operator": args.operator,
    }
    if streams_map is not None:
        ack_body["streams_to_pipelines"] = streams_map
    _, data = _api_request(config, "POST", "/v1/ack", body=ack_body, timeout_s=base_timeout)
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_oracle(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `oracle` update over loopback API."""
    case_id = _validate_path_id(args.case_id, "case_id")
    oracle_data = _load_json_file(Path(args.oracle_file), "oracle")
    _, data = _api_request(
        config,
        "POST",
        "/v1/oracle",
        body={"case_id": case_id, "oracle": oracle_data},
        timeout_s=base_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_reconcile(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `reconcile` over loopback API."""
    _, data = _api_request(
        config,
        "POST",
        "/v1/reconcile",
        body={"stream": args.stream, "pipeline_id": args.pipeline_id},
        timeout_s=base_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK if data.get("ok") else _EXIT_REFUSAL


def _api_backup(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `backup` over loopback API."""
    _, data = _api_request(
        config,
        "POST",
        "/v1/backup",
        body={
            "target_dir": args.target_dir,
            "simulate_failure": bool(args.simulate_failure),
        },
        timeout_s=base_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK if data.get("ok") else _EXIT_RUNTIME


def _api_delete_expired(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `delete-expired` over loopback API."""
    manifest = _load_json_file(Path(args.manifest_file), "delete manifest")
    items = _extract_delete_manifest_items(manifest)
    _, data = _api_request(
        config,
        "POST",
        "/v1/delete-expired",
        body={
            "operator": args.operator,
            "retention_policy": args.retention_policy,
            "reason": args.reason,
            "target_items": items,
        },
        timeout_s=base_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


def _api_export_evidence(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    _cli_timeout: float | None,
    base_timeout: float,
) -> int:
    """Dispatch `export-evidence` over loopback API."""
    jid = _validate_path_id(args.job_id, "job_id")
    query = {"out_dir": str(args.out_dir)} if args.out_dir else None
    _, data = _api_request(
        config,
        "POST",
        f"/v1/jobs/{quote(jid, safe='')}/export-evidence",
        body={},
        query=query,
        timeout_s=base_timeout,
    )
    _emit(data, as_json=as_json)
    return _EXIT_OK


_API_HANDLERS: dict[str, _ApiHandler] = {
    "status": _api_status,
    "scan": _api_scan,
    "submit": _api_submit,
    "jobs": _api_jobs,
    "job": _api_job,
    "re-attempt": _api_re_attempt,
    "approve": _api_approve,
    "approve-baseline": _api_approve_baseline,
    "reject": _api_reject,
    "activate": _api_activate,
    "restore": _api_restore,
    "revoke": _api_revoke,
    "ack": _api_ack,
    "oracle": _api_oracle,
    "reconcile": _api_reconcile,
    "backup": _api_backup,
    "delete-expired": _api_delete_expired,
    "export-evidence": _api_export_evidence,
}


def _dispatch_via_api(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
) -> int:
    """Dispatch a CLI subcommand to the loopback Control Plane HTTP API."""
    cmd = str(args.command)
    handler = _API_HANDLERS.get(cmd)
    if handler is None:
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Unsupported API subcommand: {cmd}",
            http_status=400,
        )
    cli_timeout = getattr(args, "http_timeout", None)
    base_timeout = _resolve_http_timeout(cli_timeout, sync_run=False)
    return handler(args, config, as_json, cli_timeout, base_timeout)


# ---------------------------------------------------------------------------
# Direct local-mode handler dispatch table (WORKBENCH_API_URL unset)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _DirectContext:
    """Wired local dependencies shared by all direct CLI subcommand handlers."""

    config: WorkbenchConfig
    schemas: SchemaRegistry
    db: Database
    cas: CASStore
    outbox: OutboxWriter
    es_adapter: ESAdapter
    es_read: ESReadClient
    llm: LLMAdapter
    rsigma: RSigmaRunner
    worker: RepairWorker


_DirectHandler = Callable[[argparse.Namespace, _DirectContext, bool], int]


def _handle_serve(args: argparse.Namespace, config: WorkbenchConfig) -> int:
    """Launch the loopback-only FastAPI Control Plane via uvicorn."""
    import uvicorn  # Lazy import so non-serve CLI stays lean

    serve_cfg = dataclasses.replace(
        config,
        bind_host=str(args.host),
        bind_port=int(args.port),
    )
    os.environ["WORKBENCH_PROJECT_ROOT"] = str(serve_cfg.project_root)
    os.environ["WORKBENCH_VAR_DIR"] = str(serve_cfg.var_dir)
    os.environ["WORKBENCH_BIND_HOST"] = serve_cfg.bind_host
    os.environ["WORKBENCH_BIND_PORT"] = str(serve_cfg.bind_port)
    uvicorn.run(
        "parser_repair.api.app:create_app",
        factory=True,
        host=serve_cfg.bind_host,
        port=serve_cfg.bind_port,
    )
    return _EXIT_OK


def _build_direct_context(
    cmd: str,
    config: WorkbenchConfig,
    *,
    es_adapter: ESAdapter | None,
    llm_adapter: LLMAdapter | None,
    rsigma: RSigmaRunner | None,
) -> _DirectContext:
    """Initialize local SQLite, CAS, outbox, adapters, and `RepairWorker`."""
    config.ensure_var_dirs()
    schemas = SchemaRegistry(config.specs_dir)
    db = Database(config.db_path, config.schema_sql_path)
    if not (cmd == "startup-recover" and config.db_path.exists()):
        db.init_schema(records_path=config.records_path, cas_dir=config.cas_dir)
    cas = CASStore(config.cas_dir)
    outbox = OutboxWriter(
        db=db,
        records_path=config.records_path,
        lock_path=config.outbox_lock_path,
        schemas=schemas,
    )
    if es_adapter is None or llm_adapter is None:
        default_es, default_llm = _build_local_adapters(config)
        resolved_es = default_es if es_adapter is None else es_adapter
        resolved_llm = default_llm if llm_adapter is None else llm_adapter
    else:
        resolved_es = es_adapter
        resolved_llm = llm_adapter
    es_read = ESReadClient(resolved_es)
    resolved_rsigma = RSigmaRunner(rsigma_bin=config.rsigma_bin) if rsigma is None else rsigma
    worker = RepairWorker(
        config=config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=resolved_es,
        es_read=es_read,
        llm=resolved_llm,
        rsigma=resolved_rsigma,
    )
    return _DirectContext(
        config=config,
        schemas=schemas,
        db=db,
        cas=cas,
        outbox=outbox,
        es_adapter=resolved_es,
        es_read=es_read,
        llm=resolved_llm,
        rsigma=resolved_rsigma,
        worker=worker,
    )


def _direct_status(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `status` query against SQLite and outbox."""
    status_dict, metrics_dict = control_plane.compute_status_and_metrics(
        ctx.db,
        ctx.outbox,
        ctx.config,
        es_read=ctx.es_read,
        llm=ctx.llm,
        include_metrics=bool(args.metrics),
    )
    if args.metrics:
        status_dict["metrics"] = metrics_dict
    _emit(status_dict, as_json=as_json)
    return _EXIT_OK


def _direct_scan(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct C1 `scan` and materialize C2 case bundles."""
    control_plane.resolve_sigma_rules_path(ctx.config, args.sigma_rules_path)
    events, oracle, old_events, index_mapping = _load_scan_inputs(args)
    res = c1_monitor.scan_batch(
        stream=args.stream,
        pipeline_id=args.pipeline,
        events=events,
        oracle=oracle,
        es_read=ctx.es_read,
        db=ctx.db,
        cas=ctx.cas,
        outbox=ctx.outbox,
        schemas=ctx.schemas,
        config=ctx.config,
    )
    control_plane.materialize_scan_case_bundles(
        scan_result=res,
        stream=args.stream,
        pipeline_id=args.pipeline,
        events=events,
        oracle=oracle,
        old_events=old_events,
        index_mapping=index_mapping,
        sigma_rules_path=args.sigma_rules_path,
        es_read=ctx.es_read,
        cas=ctx.cas,
        config=ctx.config,
    )
    _emit(
        {
            "case_ids": res.case_ids,
            "incident_digests": res.incident_digests,
            "incidents_count": len(res.incidents),
            "reason_code": res.reason_code.value if res.reason_code else None,
        },
        as_json=as_json,
    )
    if res.reason_code == ReasonCode.ES_ERROR:
        return _EXIT_RUNTIME
    if res.reason_code == ReasonCode.NO_INPUT:
        return _EXIT_REFUSAL
    return _EXIT_OK


def _direct_submit(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `submit` to enqueue (and optionally run) a repair job."""
    case_id = _validate_path_id(args.case_id, "case_id")
    method = "manual" if args.manual_file else str(args.method)
    manual_bytes: bytes | None = None
    if method == "manual":
        if not args.manual_file:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                "Manual submission requires --manual <patch.json>",
                http_status=422,
            )
        manual_bytes = _read_manual_patch_bytes(Path(args.manual_file))

    job = control_plane.submit_job(
        case_id=case_id,
        stream=args.stream,
        method=method,
        mode=args.mode,
        manual_bytes=manual_bytes,
        run_immediately=bool(args.run),
        db=ctx.db,
        outbox=ctx.outbox,
        worker=ctx.worker,
        config=ctx.config,
    )
    detail = control_plane.build_job_detail_dict(
        ctx.db, ctx.outbox, ctx.cas, job.job_id, config=ctx.config, job=job
    )
    _emit(detail, as_json=as_json)
    return _EXIT_OK


def _direct_jobs(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `jobs` listing with pagination bounds."""
    if args.limit < 1 or args.limit > 1000:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "limit must be between 1 and 1000",
            http_status=422,
        )
    if args.offset < 0:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "offset must be >= 0",
            http_status=422,
        )
    with ctx.db.read_conn() as rconn:
        rows = ctx.db.list_jobs(
            state=args.state,
            case_id=args.case_id,
            method=args.method,
            limit=args.limit,
            offset=args.offset,
            conn=rconn,
        )
        total = ctx.db.count_jobs(
            state=args.state,
            case_id=args.case_id,
            method=args.method,
            conn=rconn,
        )
    _emit(
        {
            "total": total,
            "jobs": [
                {
                    "job_id": r.job_id,
                    "stream": r.stream,
                    "case_id": r.case_id,
                    "method": r.method,
                    "mode": r.mode,
                    "state": r.state,
                    "reason_code": r.reason_code,
                    "queued_at": r.queued_at,
                }
                for r in rows
            ],
        },
        as_json=as_json,
    )
    return _EXIT_OK


def _direct_job(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct single-job detail inspection."""
    jid = _validate_path_id(args.job_id, "job_id")
    detail = control_plane.build_job_detail_dict(
        ctx.db, ctx.outbox, ctx.cas, jid, config=ctx.config
    )
    _emit(detail, as_json=as_json)
    return _EXIT_OK


def _direct_re_attempt(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `re-attempt` via `RepairWorker.re_attempt`."""
    jid = _validate_path_id(args.job_id, "job_id")
    updated = ctx.worker.re_attempt(jid, run_immediately=bool(args.run))
    detail = control_plane.build_job_detail_dict(
        ctx.db, ctx.outbox, ctx.cas, updated.job_id, config=ctx.config, job=updated
    )
    _emit(detail, as_json=as_json)
    return _EXIT_OK


def _direct_approve(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `approve` via shared control-plane helper."""
    jid = _validate_path_id(args.job_id, "job_id")
    payload = control_plane.approve_job_receipt(
        job_id=jid,
        receipt_sha256=args.receipt_sha256,
        approver=args.approver,
        db=ctx.db,
        cas=ctx.cas,
        outbox=ctx.outbox,
        schemas=ctx.schemas,
        es_read=ctx.es_read,
        config=ctx.config,
    )
    _emit(payload, as_json=as_json)
    return _EXIT_OK


def _direct_approve_baseline(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `approve-baseline` to pin P0 for a stream."""
    pipe = _load_json_file(Path(args.pipeline_file), "baseline pipeline")
    doc, app_sha, parser_sha = c8_report.approve_baseline(
        stream=args.stream,
        parser_pipeline=pipe,
        package_version=args.package_version,
        git_commit=args.git_commit,
        approver=args.approver,
        db=ctx.db,
        cas=ctx.cas,
        outbox=ctx.outbox,
        schemas=ctx.schemas,
        config=ctx.config,
    )
    latest_act = ctx.db.get_latest_active_activation(args.stream, require_unrevoked=False)
    _emit(
        {
            "approval_sha256": app_sha,
            "parser_sha256": parser_sha,
            "report_sha256": str(doc["report_sha256"]),
            "seeded_activation_seq": latest_act.seq if latest_act is not None else None,
        },
        as_json=as_json,
    )
    return _EXIT_OK


def _direct_reject(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `reject` on an `awaiting_review` job."""
    jid = _validate_path_id(args.job_id, "job_id")
    c8_report.reject_job(
        job_id=jid,
        operator=args.operator,
        reason=args.reason,
        db=ctx.db,
        outbox=ctx.outbox,
        config=ctx.config,
    )
    detail = control_plane.build_job_detail_dict(
        ctx.db, ctx.outbox, ctx.cas, jid, config=ctx.config
    )
    _emit(detail, as_json=as_json)
    return _EXIT_OK


def _direct_activate(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct C9 `activate` via shared control-plane helper."""
    jid = _validate_path_id(args.job_id, "job_id")
    payload = control_plane.activate_approved_job(
        job_id=jid,
        pipeline_id=args.pipeline_id,
        es_adapter=ctx.es_adapter,
        es_read=ctx.es_read,
        db=ctx.db,
        cas=ctx.cas,
        outbox=ctx.outbox,
        schemas=ctx.schemas,
        config=ctx.config,
    )
    _emit(payload, as_json=as_json)
    return _EXIT_OK


def _direct_restore(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct monotonic `restore` via C9 release authority."""
    outcome = c9_release.restore_stream(
        stream=args.stream,
        pipeline_id=args.pipeline_id,
        reason_code=ReasonCode(args.reason),
        operator=args.operator,
        es_adapter=ctx.es_adapter,
        es_read=ctx.es_read,
        db=ctx.db,
        cas=ctx.cas,
        outbox=ctx.outbox,
        schemas=ctx.schemas,
        config=ctx.config,
    )
    _emit(
        {
            "ok": outcome.ok,
            "stream": outcome.stream,
            "seq": outcome.seq,
            "parser_sha256": outcome.parser_sha256,
            "manifest_sha256": outcome.manifest_sha256,
            "state": "restored",
            "reason_code": outcome.reason_code.value if outcome.reason_code else None,
            "reinstalled_prior_sha256": outcome.reinstalled_prior_sha256,
        },
        as_json=as_json,
    )
    return _EXIT_OK


def _direct_revoke(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `revoke` of an approval record."""
    _, rev_sha, triggered = c8_report.revoke_approval(
        approval_sha256=args.approval_sha256,
        revoked_by=args.revoked_by,
        reason=args.reason,
        db=ctx.db,
        cas=ctx.cas,
        outbox=ctx.outbox,
        schemas=ctx.schemas,
        config=ctx.config,
    )
    _emit(
        {
            "revocation_sha256": rev_sha,
            "approval_sha256": args.approval_sha256,
            "triggered_refuse_run": triggered,
        },
        as_json=as_json,
    )
    return _EXIT_OK


def _direct_ack(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct multi-stream `ack` of system alarms."""
    explicit_map = _parse_streams_map(args.streams_map)
    resolved_streams_map = control_plane.resolve_ack_stream_map(
        stream=args.stream,
        pipeline_id=args.pipeline_id,
        db=ctx.db,
        config=ctx.config,
        explicit_map=explicit_map,
    )
    ack_res = c9_release.ack_alarms(
        stream=args.stream,
        pipeline_id=args.pipeline_id,
        reason=args.reason,
        operator=args.operator,
        es_read=ctx.es_read,
        db=ctx.db,
        cas=ctx.cas,
        outbox=ctx.outbox,
        config=ctx.config,
        streams_to_pipelines=resolved_streams_map,
    )
    _emit(ack_res, as_json=as_json)
    return _EXIT_OK


def _direct_oracle(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `oracle` update on a C2 case bundle."""
    case_id = _validate_path_id(args.case_id, "case_id")
    oracle_data = _load_json_file(Path(args.oracle_file), "oracle")
    bundle, oracle_sha = c2_store.update_case_oracle(
        case_id=case_id,
        oracle=oracle_data,
        cases_dir=ctx.config.cases_dir,
        cas=ctx.cas,
    )
    _emit({"case_id": bundle.case_id, "oracle_sha256": oracle_sha}, as_json=as_json)
    return _EXIT_OK


def _direct_reconcile(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `reconcile` stream digest check."""
    rec = reconcile.check_stream(
        stream=args.stream,
        pipeline_id=args.pipeline_id,
        es_read=ctx.es_read,
        db=ctx.db,
        outbox=ctx.outbox,
        config=ctx.config,
        raise_alarm_on_mismatch=True,
    )
    _emit(
        {
            "ok": rec.ok,
            "stream": rec.stream,
            "expected_sha256": rec.expected_sha256,
            "live_sha256": rec.live_sha256,
            "reason_code": rec.reason_code.value if rec.reason_code else None,
            "detail": rec.detail,
        },
        as_json=as_json,
    )
    return _EXIT_OK if rec.ok else _EXIT_REFUSAL


def _direct_backup(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `backup` snapshot creation."""
    bak = backup.create_snapshot(
        db=ctx.db,
        outbox=ctx.outbox,
        config=ctx.config,
        target_root=Path(args.target_dir) if args.target_dir else None,
        simulate_failure=bool(args.simulate_failure),
    )
    _emit(
        {
            "ok": bak.ok,
            "snapshot_dir": bak.snapshot_dir.as_posix(),
            "manifest_sha256": bak.manifest_sha256,
            "file_count": bak.file_count,
            "reason_code": bak.reason_code.value if bak.reason_code else None,
        },
        as_json=as_json,
    )
    return _EXIT_OK if bak.ok else _EXIT_RUNTIME


def _direct_delete_expired(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `delete-expired` retention tombstone and removal."""
    manifest = _load_json_file(Path(args.manifest_file), "delete manifest")
    items = _extract_delete_manifest_items(manifest)
    doc, tomb_sha = evidence_export.delete_expired_artifacts(
        operator=args.operator,
        retention_policy=args.retention_policy,
        reason=args.reason,
        target_items=items,
        db=ctx.db,
        cas=ctx.cas,
        outbox=ctx.outbox,
        schemas=ctx.schemas,
        config=ctx.config,
    )
    _emit(
        {"tombstone_sha256": tomb_sha, "deleted_count": len(doc["deleted_items"])},
        as_json=as_json,
    )
    return _EXIT_OK


def _direct_export_evidence(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `export-evidence` zip archive generation."""
    jid = _validate_path_id(args.job_id, "job_id")
    exp = evidence_export.export_job_evidence(
        job_id=jid,
        db=ctx.db,
        cas=ctx.cas,
        outbox=ctx.outbox,
        config=ctx.config,
        output_dir=Path(args.out_dir) if args.out_dir else None,
    )
    _emit(
        {
            "job_id": jid,
            "zip_path": exp.zip_path.as_posix(),
            "manifest_sha256": exp.manifest_sha256,
            "file_count": exp.file_count,
        },
        as_json=as_json,
    )
    return _EXIT_OK


def _direct_worker(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `worker` (`--once` or continuous polling loop)."""
    if args.once:
        ran_job = ctx.worker.run_once()
        _emit(
            {
                "processed": 1 if ran_job is not None else 0,
                "job_id": ran_job.job_id if ran_job is not None else None,
                "state": ran_job.state if ran_job is not None else None,
            },
            as_json=as_json,
        )
        return _EXIT_OK
    count = ctx.worker.run_forever(poll_interval_s=float(args.poll_s))
    _emit({"processed": count}, as_json=as_json)
    return _EXIT_OK


def _direct_startup_recover(args: argparse.Namespace, ctx: _DirectContext, as_json: bool) -> int:
    """Execute direct `startup-recover` integrity verification and orphan recovery."""
    smap = {args.stream: args.pipeline_id} if (args.stream and args.pipeline_id) else None
    startup_res = startup_check.run_startup_check(
        db=ctx.db,
        cas=ctx.cas,
        outbox=ctx.outbox,
        es_read=ctx.es_read,
        config=ctx.config,
        streams_to_pipelines=smap,
        recover_orphans=True,
    )
    _emit(
        {
            "ok": startup_res.ok,
            "refuse_run": startup_res.refuse_run,
            "recovered_jobs": startup_res.recovered_jobs,
            "recovered_activations": startup_res.recovered_activations,
            "errors": startup_res.errors,
        },
        as_json=as_json,
    )
    return _EXIT_OK if startup_res.ok else _EXIT_REFUSAL


_DIRECT_HANDLERS: dict[str, _DirectHandler] = {
    "status": _direct_status,
    "scan": _direct_scan,
    "submit": _direct_submit,
    "jobs": _direct_jobs,
    "job": _direct_job,
    "re-attempt": _direct_re_attempt,
    "approve": _direct_approve,
    "approve-baseline": _direct_approve_baseline,
    "reject": _direct_reject,
    "activate": _direct_activate,
    "restore": _direct_restore,
    "revoke": _direct_revoke,
    "ack": _direct_ack,
    "oracle": _direct_oracle,
    "reconcile": _direct_reconcile,
    "backup": _direct_backup,
    "delete-expired": _direct_delete_expired,
    "export-evidence": _direct_export_evidence,
    "worker": _direct_worker,
    "startup-recover": _direct_startup_recover,
}


def _dispatch_direct(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    *,
    es_adapter: ESAdapter | None = None,
    llm_adapter: LLMAdapter | None = None,
    rsigma: RSigmaRunner | None = None,
) -> int:
    """Dispatch a CLI subcommand directly against local `core/` and SQLite WAL."""
    cmd = str(args.command)
    if cmd == "serve":
        return _handle_serve(args, config)
    handler = _DIRECT_HANDLERS.get(cmd)
    if handler is None:
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Unknown command: {cmd}",
            http_status=400,
        )
    ctx = _build_direct_context(
        cmd,
        config,
        es_adapter=es_adapter,
        llm_adapter=llm_adapter,
        rsigma=rsigma,
    )
    return handler(args, ctx, as_json)


def main(
    argv: list[str] | None = None,
    *,
    es_adapter: ESAdapter | None = None,
    llm_adapter: LLMAdapter | None = None,
    rsigma: RSigmaRunner | None = None,
) -> int:
    """CLI entrypoint returning exit code `0` (ok), `1` (runtime), or `2` (refusal/policy)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "as_json", False))
    raw_var_dir = getattr(args, "var_dir", None)
    var_dir = Path(raw_var_dir) if raw_var_dir else None

    try:
        config = WorkbenchConfig.from_env(var_dir=var_dir)
        local_only_cmds = {"worker", "startup-recover", "serve"}
        if config.api_url and str(args.command) not in local_only_cmds:
            return _dispatch_via_api(args, config, as_json)
        return _dispatch_direct(
            args,
            config,
            as_json,
            es_adapter=es_adapter,
            llm_adapter=llm_adapter,
            rsigma=rsigma,
        )
    except WorkbenchError as exc:
        _emit(exc.to_dict(), as_json=as_json, stream=sys.stderr)
        return _exit_code_for_error(exc)
    except ValueError as exc:
        _emit(
            {"reason_code": ReasonCode.SCHEMA_VIOLATION.value, "detail": str(exc)},
            as_json=as_json,
            stream=sys.stderr,
        )
        return _EXIT_REFUSAL
    except Exception as exc:
        logger.error("CLI unexpected error (%s)", exc.__class__.__name__)
        _emit(
            {"reason_code": ReasonCode.DEPENDENCY_ERROR.value, "detail": str(exc)},
            as_json=as_json,
            stream=sys.stderr,
        )
        return _EXIT_RUNTIME


if __name__ == "__main__":
    raise SystemExit(main())
