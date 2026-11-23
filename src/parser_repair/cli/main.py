"""Thin stateless CLI for the Parser Repair Workbench (Layer 4, ADR-030).

Supports all 21 operational subcommands (`status`, `scan`, `submit`, `jobs`, `job`,
`re-attempt`, `approve`, `approve-baseline`, `reject`, `activate`, `restore`,
`revoke`, `ack`, `oracle`, `reconcile`, `backup`, `delete-expired`,
`export-evidence`, `worker`, `startup-recover`, `serve`).

Dual execution mode:
- If `WORKBENCH_API_URL` is set, dispatches authenticated loopback HTTP calls with
  owner-only bearer token (`timeout=10.0`).
- If `WORKBENCH_API_URL` is unset, executes directly against `core/` + SQLite WAL
  with zero listening ports.
"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import shutil
import ssl
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse

from parser_repair import PACKAGE_VERSION
from parser_repair.adapters.base import ESAdapter, LLMAdapter
from parser_repair.adapters.es_docker import DockerESAdapter
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_http import HttpLLMAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core import (
    backup,
    c1_monitor,
    c2_store,
    c6_c7_gates,
    c8_report,
    c9_release,
    evidence_export,
    reconcile,
    startup_check,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.platform_io import check_secret_file_permissions
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import ReasonCode, WorkbenchError

_EXIT_OK = 0
_EXIT_RUNTIME = 1
_EXIT_REFUSAL = 2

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
    if exc.http_status in (400, 401, 403, 404, 409, 422):
        return _EXIT_REFUSAL
    if exc.reason_code in _CONFLICT_OR_REFUSAL_CODES:
        return _EXIT_REFUSAL
    return _EXIT_RUNTIME


def _emit(payload: dict[str, Any], *, as_json: bool, stream: Any = None) -> None:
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


def _load_jsonl_file(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Events file not found: {path.name}",
            http_status=422,
        )
    events: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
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
    if not path.is_file():
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"{label} file not found: {path}",
            http_status=422,
        )
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise WorkbenchError(
            ReasonCode.NOT_JSON,
            f"Invalid JSON in {label}: {path.name}",
            http_status=422,
        ) from exc


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def _api_request(
    config: WorkbenchConfig,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    query: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    if config.api_url is None:
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "WORKBENCH_API_URL is not configured",
            http_status=503,
        )
    check_secret_file_permissions(config.api_token_file)
    token = config.api_token_file.read_text(encoding="utf-8").strip()
    if not token:
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "API bearer token file is empty",
            http_status=503,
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
            timeout=10.0,
            context=ssl.create_default_context(),
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=10.0)

    try:
        conn.request(method, full_path, body=raw_body, headers=headers)
        resp = conn.getresponse()
        raw_resp = resp.read()
        status = resp.status
    except (TimeoutError, OSError) as exc:
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            f"Loopback Workbench API unreachable: {exc}",
            http_status=503,
        ) from exc
    finally:
        conn.close()

    try:
        data = json.loads(raw_resp.decode("utf-8"))
        if not isinstance(data, dict):
            data = {"result": data}
    except ValueError:
        data = {"raw": raw_resp.decode("utf-8", errors="replace")}

    if status >= 400:
        raw_rc = data.get("reason_code")
        try:
            rc = ReasonCode(str(raw_rc)) if raw_rc else ReasonCode.DEPENDENCY_ERROR
        except ValueError:
            rc = ReasonCode.DEPENDENCY_ERROR
        detail = str(data.get("detail") or f"HTTP {status}")
        raise WorkbenchError(rc, detail, http_status=status)

    return (status, data)


def _build_local_adapters(config: WorkbenchConfig) -> tuple[ESAdapter, LLMAdapter]:
    if config.adapter_mode == "live":
        es: ESAdapter = DockerESAdapter(
            eval_container=config.eval_es_container,
            sandbox_container=config.sandbox_es_container,
            ca_cert_path=config.es_ca_cert_path,
        )
        llm: LLMAdapter = HttpLLMAdapter(
            base_url=config.llm_base_url,
            api_key_file=config.llm_api_key_file,
        )
        return (es, llm)

    initial_pipelines: dict[str, dict[str, Any]] = {}
    index_mappings: dict[str, dict[str, Any]] = {}
    fixtures_dir = config.configs_dir / "fixtures"
    base_pipe_path = fixtures_dir / "asa_base_pipeline.json"
    if base_pipe_path.is_file():
        initial_pipelines["logs-cisco_asa.log-default"] = json.loads(
            base_pipe_path.read_text(encoding="utf-8")
        )
    mapping_path = fixtures_dir / "asa_index_mapping.json"
    if mapping_path.is_file():
        index_mappings["logs-cisco_asa.log-default"] = json.loads(
            mapping_path.read_text(encoding="utf-8")
        )
    return (
        MockESAdapter(initial_pipelines=initial_pipelines, index_mappings=index_mappings),
        MockLLMAdapter(scenario="valid_asa_patch"),
    )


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

    sub = parser.add_subparsers(dest="command", required=True)

    # 1. status
    p_status = sub.add_parser("status", parents=[common], help="Show system status and alarms.")
    p_status.add_argument("--metrics", action="store_true", help="Include operational metrics.")

    # 2. scan
    p_scan = sub.add_parser("scan", parents=[common], help="Scan an event JSONL batch for drift.")
    p_scan.add_argument("--stream", required=True)
    p_scan.add_argument("--pipeline", required=True)
    p_scan.add_argument("--events", required=True, help="Path to events JSONL file.")
    p_scan.add_argument("--oracle", default=None, help="Optional path to oracle JSON file.")

    # 3. submit
    p_submit = sub.add_parser("submit", parents=[common], help="Submit a repair job.")
    p_submit.add_argument("--case", required=True, dest="case_id")
    p_submit.add_argument("--stream", required=True)
    p_submit.add_argument(
        "--method",
        choices=("c4", "b1_v1", "manual"),
        default="c4",
    )
    p_submit.add_argument(
        "--mode",
        choices=("workflow", "benchmark"),
        default="workflow",
    )
    p_submit.add_argument("--manual", dest="manual_file", default=None, help="Manual patch JSON.")
    p_submit.add_argument("--run", action="store_true", help="Execute immediately after queueing.")

    # 4. jobs
    p_jobs = sub.add_parser("jobs", parents=[common], help="List repair jobs.")
    p_jobs.add_argument("--state", default=None)
    p_jobs.add_argument("--case", dest="case_id", default=None)
    p_jobs.add_argument("--method", default=None)
    p_jobs.add_argument("--limit", type=int, default=100)

    # 5. job
    p_job = sub.add_parser("job", parents=[common], help="Inspect a single job.")
    p_job.add_argument("job_id")

    # 6. re-attempt
    p_re = sub.add_parser(
        "re-attempt",
        parents=[common],
        help="Void latest receipt and execute attempt k+1.",
    )
    p_re.add_argument("job_id")

    # 7. approve
    p_app = sub.add_parser("approve", parents=[common], help="Approve a passing receipt.")
    p_app.add_argument("--job", required=True, dest="job_id")
    p_app.add_argument("--receipt", required=True, dest="receipt_sha256")
    p_app.add_argument("--approver", required=True)

    # 8. approve-baseline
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

    # 9. reject
    p_rej = sub.add_parser("reject", parents=[common], help="Reject an awaiting_review job.")
    p_rej.add_argument("--job", required=True, dest="job_id")
    p_rej.add_argument("--operator", required=True)
    p_rej.add_argument("--reason", required=True)

    # 10. activate
    p_act = sub.add_parser(
        "activate",
        parents=[common],
        help="Activate an approved job onto sandbox-es.",
    )
    p_act.add_argument("--job", required=True, dest="job_id")
    p_act.add_argument("--pipeline", required=True, dest="pipeline_id")

    # 11. restore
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

    # 12. revoke
    p_rev = sub.add_parser("revoke", parents=[common], help="Revoke an approval.")
    p_rev.add_argument("--approval", required=True, dest="approval_sha256")
    p_rev.add_argument("--by", required=True, dest="revoked_by")
    p_rev.add_argument("--reason", required=True)

    # 13. ack
    p_ack = sub.add_parser(
        "ack",
        parents=[common],
        help="Acknowledge system alarms after verifying clean state.",
    )
    p_ack.add_argument("--stream", required=True)
    p_ack.add_argument("--pipeline", required=True, dest="pipeline_id")
    p_ack.add_argument("--operator", required=True)
    p_ack.add_argument("--reason", required=True)

    # 14. oracle
    p_ora = sub.add_parser("oracle", parents=[common], help="Update a case oracle.")
    p_ora.add_argument("--case", required=True, dest="case_id")
    p_ora.add_argument("--file", required=True, dest="oracle_file")

    # 15. reconcile
    p_rec = sub.add_parser(
        "reconcile",
        parents=[common],
        help="Check sandbox-es pipeline digest against SQLite activations.",
    )
    p_rec.add_argument("--stream", required=True)
    p_rec.add_argument("--pipeline", required=True, dest="pipeline_id")

    # 16. backup
    p_bak = sub.add_parser(
        "backup",
        parents=[common],
        help="Create an immutable snapshot with MANIFEST.sha256.",
    )
    p_bak.add_argument("--target-dir", default=None)
    p_bak.add_argument("--simulate-failure", action="store_true")

    # 17. delete-expired
    p_del = sub.add_parser(
        "delete-expired",
        parents=[common],
        help="Write DeletionRecord v1 tombstone and delete expired artifacts.",
    )
    p_del.add_argument("--operator", required=True)
    p_del.add_argument("--policy", required=True, dest="retention_policy")
    p_del.add_argument("--reason", required=True)
    p_del.add_argument("--manifest", required=True, dest="manifest_file")

    # 18. export-evidence
    p_exp = sub.add_parser(
        "export-evidence",
        parents=[common],
        help="Export self-verifying evidence_<job_id>.zip.",
    )
    p_exp.add_argument("job_id")
    p_exp.add_argument("--out-dir", default=None)

    # 19. worker
    p_wrk = sub.add_parser("worker", parents=[common], help="Run single repair worker.")
    p_wrk.add_argument("--once", action="store_true")
    p_wrk.add_argument("--poll-s", type=float, default=0.5)

    # 20. startup-recover
    p_recov = sub.add_parser(
        "startup-recover",
        parents=[common],
        help="Run start-up crash recovery, outbox/CAS verification, and reconcile.",
    )
    p_recov.add_argument("--stream", default=None)
    p_recov.add_argument("--pipeline", default=None, dest="pipeline_id")

    # 21. serve
    p_srv = sub.add_parser(
        "serve",
        parents=[common],
        help="Run loopback-only FastAPI Control Plane via uvicorn.",
    )
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)

    return parser


def _dispatch_via_api(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
) -> int:
    cmd = str(args.command)
    if cmd == "status":
        _, data = _api_request(config, "GET", "/v1/status")
        if args.metrics:
            _, mdata = _api_request(config, "GET", "/v1/metrics")
            data["metrics"] = mdata
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "scan":
        events = _load_jsonl_file(Path(args.events))
        oracle = _load_json_file(Path(args.oracle), "oracle") if args.oracle else None
        _, data = _api_request(
            config,
            "POST",
            "/v1/scan",
            body={
                "stream": args.stream,
                "pipeline_id": args.pipeline,
                "events": events,
                "oracle": oracle,
            },
        )
        _emit(data, as_json=as_json)
        if data.get("reason_code") == ReasonCode.NO_INPUT.value:
            return _EXIT_REFUSAL
        return _EXIT_OK

    if cmd == "submit":
        method = "manual" if args.manual_file else args.method
        manual_payload: str | None = None
        if args.manual_file:
            manual_path = Path(args.manual_file)
            if not manual_path.is_file():
                raise WorkbenchError(
                    ReasonCode.SCHEMA_VIOLATION,
                    f"Manual patch file not found: {manual_path.name}",
                    http_status=422,
                )
            manual_payload = manual_path.read_bytes().decode("utf-8", errors="replace")
        _, data = _api_request(
            config,
            "POST",
            "/v1/jobs",
            body={
                "case_id": args.case_id,
                "stream": args.stream,
                "method": method,
                "mode": args.mode,
                "manual_patch_json": manual_payload,
                "run_immediately": bool(args.run),
            },
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "jobs":
        _, data = _api_request(
            config,
            "GET",
            "/v1/jobs",
            query={
                "state": args.state,
                "case_id": args.case_id,
                "method": args.method,
                "limit": args.limit,
            },
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "job":
        _, data = _api_request(config, "GET", f"/v1/jobs/{args.job_id}")
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "re-attempt":
        _, data = _api_request(config, "POST", f"/v1/jobs/{args.job_id}/re-attempt", body={})
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "approve":
        _, data = _api_request(
            config,
            "POST",
            f"/v1/jobs/{args.job_id}/approve",
            body={"receipt_sha256": args.receipt_sha256, "approver": args.approver},
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "approve-baseline":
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
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "reject":
        _, data = _api_request(
            config,
            "POST",
            f"/v1/jobs/{args.job_id}/reject",
            body={"operator": args.operator, "reason": args.reason},
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "activate":
        _, data = _api_request(
            config,
            "POST",
            f"/v1/jobs/{args.job_id}/activate",
            body={"pipeline_id": args.pipeline_id},
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "restore":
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
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "revoke":
        _, data = _api_request(
            config,
            "POST",
            "/v1/revoke",
            body={
                "approval_sha256": args.approval_sha256,
                "revoked_by": args.revoked_by,
                "reason": args.reason,
            },
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "ack":
        _, data = _api_request(
            config,
            "POST",
            "/v1/ack",
            body={
                "stream": args.stream,
                "pipeline_id": args.pipeline_id,
                "reason": args.reason,
                "operator": args.operator,
            },
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "oracle":
        oracle_data = _load_json_file(Path(args.oracle_file), "oracle")
        _, data = _api_request(
            config,
            "POST",
            "/v1/oracle",
            body={"case_id": args.case_id, "oracle": oracle_data},
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "reconcile":
        _, data = _api_request(
            config,
            "POST",
            "/v1/reconcile",
            body={"stream": args.stream, "pipeline_id": args.pipeline_id},
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK if data.get("ok") else _EXIT_REFUSAL

    if cmd == "backup":
        _, data = _api_request(
            config,
            "POST",
            "/v1/backup",
            body={
                "target_dir": args.target_dir,
                "simulate_failure": bool(args.simulate_failure),
            },
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK if data.get("ok") else _EXIT_RUNTIME

    if cmd == "delete-expired":
        manifest = _load_json_file(Path(args.manifest_file), "delete manifest")
        items = manifest if isinstance(manifest, list) else manifest.get("target_items", [])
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
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK

    if cmd == "export-evidence":
        query = {"out_dir": str(args.out_dir)} if args.out_dir else None
        _, data = _api_request(
            config,
            "POST",
            f"/v1/jobs/{args.job_id}/export-evidence",
            body={},
            query=query,
        )
        _emit(data, as_json=as_json)
        return _EXIT_OK

    raise WorkbenchError(
        ReasonCode.ILLEGAL_TRANSITION,
        f"Unsupported API subcommand: {cmd}",
        http_status=400,
    )


def _dispatch_direct(
    args: argparse.Namespace,
    config: WorkbenchConfig,
    as_json: bool,
    *,
    es_adapter: ESAdapter | None = None,
    llm_adapter: LLMAdapter | None = None,
    rsigma: RSigmaRunner | None = None,
) -> int:
    cmd = str(args.command)
    if cmd == "serve":
        import os

        import uvicorn  # Lazy import so non-serve CLI stays lean

        serve_cfg = WorkbenchConfig(
            project_root=config.project_root,
            specs_dir=config.specs_dir,
            configs_dir=config.configs_dir,
            var_dir=config.var_dir,
            adapter_mode=config.adapter_mode,
            bind_host=str(args.host),
            bind_port=int(args.port),
            api_token_file=config.api_token_file,
            llm_base_url=config.llm_base_url,
            llm_api_key_file=config.llm_api_key_file,
            llm_model_profile=config.llm_model_profile,
            eval_es_container=config.eval_es_container,
            sandbox_es_container=config.sandbox_es_container,
            global_seed=config.global_seed,
            rsigma_bin=config.rsigma_bin,
        )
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

    config.ensure_var_dirs()
    schemas = SchemaRegistry(config.specs_dir)
    db = Database(config.db_path, config.schema_sql_path)
    db.init_schema()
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

    if cmd == "status":
        alarm_state = outbox.get_system_alarm_state()
        head_seq, _ = db.get_chain_head()
        queue_depth = db.count_jobs(status="queued")
        running = db.list_jobs(state="running", limit=10)
        payload: dict[str, Any] = {
            "adapter_mode": "mock" if (es_read.meta.is_mock or resolved_llm.meta.is_mock) else "live",
            "rsigma_mode": "live" if shutil.which(config.rsigma_bin) is not None else "mock",
            "refuse_run": alarm_state.refuse_run,
            "open_alarms": alarm_state.open_alarms,
            "queue_depth": queue_depth,
            "running_job_id": running[0].job_id if running else None,
            "active_streams": db.list_active_streams(),
            "chain_head_seq": head_seq,
        }
        if args.metrics:
            records = outbox.iter_records()
            jobs = db.list_jobs(limit=10000)
            by_state: dict[str, int] = {}
            for j in jobs:
                by_state[j.state] = by_state.get(j.state, 0) + 1
            ttfts = [
                float(r["metrics"]["ttft_ms"])
                for r in records
                if isinstance(r.get("metrics"), dict)
                and isinstance(r["metrics"].get("ttft_ms"), (int, float))
                and not isinstance(r["metrics"].get("ttft_ms"), bool)
            ]
            itls = [
                float(r["metrics"]["itl_ms"])
                for r in records
                if isinstance(r.get("metrics"), dict)
                and isinstance(r["metrics"].get("itl_ms"), (int, float))
                and not isinstance(r["metrics"].get("itl_ms"), bool)
            ]
            payload["metrics"] = {
                "total_records": len(records),
                "jobs_by_state": by_state,
                "ttft_ms_p50": _percentile(ttfts, 50.0),
                "ttft_ms_p95": _percentile(ttfts, 95.0),
                "itl_ms_p50": _percentile(itls, 50.0),
                "itl_ms_p95": _percentile(itls, 95.0),
            }
        _emit(payload, as_json=as_json)
        return _EXIT_OK

    if cmd == "scan":
        events = _load_jsonl_file(Path(args.events))
        oracle = _load_json_file(Path(args.oracle), "oracle") if args.oracle else None
        res = c1_monitor.scan_batch(
            stream=args.stream,
            pipeline_id=args.pipeline,
            events=events,
            oracle=oracle,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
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

    if cmd == "submit":
        if outbox.get_system_alarm_state().refuse_run:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                "Submit refused while refuse_run alarm is active",
                http_status=503,
            )
        c2_store.load_case_bundle(args.case_id, config.cases_dir)
        method = "manual" if args.manual_file else str(args.method)
        manual_bytes: bytes | None = None
        if method == "manual":
            if not args.manual_file:
                raise WorkbenchError(
                    ReasonCode.SCHEMA_VIOLATION,
                    "Manual submission requires --manual <patch.json>",
                    http_status=422,
                )
            manual_bytes = Path(args.manual_file).read_bytes()

        job_id = f"job-{uuid.uuid4().hex[:12]}"
        job = db.enqueue_job(
            job_id=job_id,
            stream=args.stream,
            case_id=args.case_id,
            method=method,
            mode=args.mode,
        )
        if manual_bytes is not None:
            (config.cases_dir / f"{job_id}.manual.json").write_bytes(manual_bytes)
        if args.run:
            job = worker.run_job_by_id(job_id, manual_patch_bytes=manual_bytes)
        _emit(
            {
                "job_id": job.job_id,
                "stream": job.stream,
                "case_id": job.case_id,
                "method": job.method,
                "mode": job.mode,
                "state": job.state,
                "reason_code": job.reason_code,
            },
            as_json=as_json,
        )
        return _EXIT_OK

    if cmd == "jobs":
        with db.read_conn() as rconn:
            rows = db.list_jobs(
                state=args.state,
                case_id=args.case_id,
                method=args.method,
                limit=args.limit,
                conn=rconn,
            )
            total = db.count_jobs(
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

    if cmd == "job":
        job_row = db.get_job(args.job_id)
        if job_row is None:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"Job not found: {args.job_id}",
                http_status=404,
            )
        latest = db.get_latest_receipt_for_job(job_row.job_id)
        approval = db.get_approval_for_job(job_row.job_id)
        _emit(
            {
                "job_id": job_row.job_id,
                "stream": job_row.stream,
                "case_id": job_row.case_id,
                "method": job_row.method,
                "mode": job_row.mode,
                "state": job_row.state,
                "reason_code": job_row.reason_code,
                "attempts_used": db.count_job_attempts(job_row.job_id),
                "latest_receipt_sha256": latest["receipt_sha256"] if latest else None,
                "approval_sha256": approval["approval_sha256"] if approval else None,
                "report_available": (config.reports_dir / f"{job_row.job_id}.html").is_file(),
            },
            as_json=as_json,
        )
        return _EXIT_OK

    if cmd == "re-attempt":
        updated = worker.re_attempt(args.job_id)
        _emit(
            {
                "job_id": updated.job_id,
                "state": updated.state,
                "reason_code": updated.reason_code,
                "attempts_used": db.count_job_attempts(updated.job_id),
            },
            as_json=as_json,
        )
        return _EXIT_OK

    if cmd == "approve":
        app_job = db.get_job(args.job_id)
        if app_job is None:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"Job not found: {args.job_id}",
                http_status=404,
            )
        bundle = c2_store.load_case_bundle(app_job.case_id, config.cases_dir)
        env_sha = c6_c7_gates.resolve_environment_sha256(config)
        bun_sha = c6_c7_gates.compute_bundle_sha256(config, schemas)
        live_pipe = es_read.get_pipeline("sandbox-es", bundle.base_pipeline)
        live_base = sha256_prefixed(
            canonical_json_bytes(strip_es_pipeline_timestamps(live_pipe))
        )
        doc, app_sha = c8_report.approve_receipt(
            job_id=args.job_id,
            receipt_sha256=args.receipt_sha256,
            approver=args.approver,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
            current_oracle_sha256=bundle.oracle_sha256,
            current_env_sha256=env_sha,
            current_bundle_sha256=bun_sha,
            live_base_sha256=live_base,
        )
        _emit(
            {
                "approval_sha256": app_sha,
                "job_id": args.job_id,
                "report_sha256": doc["report_sha256"],
                "state": "approved",
            },
            as_json=as_json,
        )
        return _EXIT_OK

    if cmd == "approve-baseline":
        pipe = _load_json_file(Path(args.pipeline_file), "baseline pipeline")
        doc, app_sha, parser_sha = c8_report.approve_baseline(
            stream=args.stream,
            parser_pipeline=pipe,
            package_version=args.package_version,
            git_commit=args.git_commit,
            approver=args.approver,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
        )
        _emit(
            {
                "approval_sha256": app_sha,
                "parser_sha256": parser_sha,
                "report_sha256": doc["report_sha256"],
            },
            as_json=as_json,
        )
        return _EXIT_OK

    if cmd == "reject":
        c8_report.reject_job(
            job_id=args.job_id,
            operator=args.operator,
            reason=args.reason,
            db=db,
            outbox=outbox,
            config=config,
        )
        _emit({"job_id": args.job_id, "state": "rejected"}, as_json=as_json)
        return _EXIT_OK

    if cmd == "activate":
        act_job = db.get_job(args.job_id)
        if act_job is None:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"Job not found: {args.job_id}",
                http_status=404,
            )
        bundle = c2_store.load_case_bundle(act_job.case_id, config.cases_dir)
        env_sha = c6_c7_gates.resolve_environment_sha256(config)
        bun_sha = c6_c7_gates.compute_bundle_sha256(config, schemas)
        outcome = c9_release.activate_job(
            job_id=args.job_id,
            pipeline_id=args.pipeline_id,
            es_adapter=resolved_es,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
            current_oracle_sha256=bundle.oracle_sha256,
            current_env_sha256=env_sha,
            current_bundle_sha256=bun_sha,
            expected_old_events=bundle.old_events,
        )
        _emit(
            {
                "ok": outcome.ok,
                "stream": outcome.stream,
                "seq": outcome.seq,
                "parser_sha256": outcome.parser_sha256,
                "manifest_sha256": outcome.manifest_sha256,
                "state": "activated",
            },
            as_json=as_json,
        )
        return _EXIT_OK

    if cmd == "restore":
        outcome = c9_release.restore_stream(
            stream=args.stream,
            pipeline_id=args.pipeline_id,
            reason_code=ReasonCode(args.reason),
            operator=args.operator,
            es_adapter=resolved_es,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
        )
        _emit(
            {
                "ok": outcome.ok,
                "stream": outcome.stream,
                "seq": outcome.seq,
                "parser_sha256": outcome.parser_sha256,
                "manifest_sha256": outcome.manifest_sha256,
                "reason_code": outcome.reason_code.value if outcome.reason_code else None,
            },
            as_json=as_json,
        )
        return _EXIT_OK

    if cmd == "revoke":
        _, rev_sha, triggered = c8_report.revoke_approval(
            approval_sha256=args.approval_sha256,
            revoked_by=args.revoked_by,
            reason=args.reason,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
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

    if cmd == "ack":
        ack_res = c9_release.ack_alarms(
            stream=args.stream,
            pipeline_id=args.pipeline_id,
            reason=args.reason,
            operator=args.operator,
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=config,
        )
        _emit(ack_res, as_json=as_json)
        return _EXIT_OK

    if cmd == "oracle":
        oracle_data = _load_json_file(Path(args.oracle_file), "oracle")
        bundle, oracle_sha = c2_store.update_case_oracle(
            case_id=args.case_id,
            oracle=oracle_data,
            cases_dir=config.cases_dir,
            cas=cas,
        )
        _emit({"case_id": bundle.case_id, "oracle_sha256": oracle_sha}, as_json=as_json)
        return _EXIT_OK

    if cmd == "reconcile":
        rec = reconcile.check_stream(
            stream=args.stream,
            pipeline_id=args.pipeline_id,
            es_read=es_read,
            db=db,
            outbox=outbox,
            config=config,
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

    if cmd == "backup":
        bak = backup.create_snapshot(
            db=db,
            outbox=outbox,
            config=config,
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

    if cmd == "delete-expired":
        manifest = _load_json_file(Path(args.manifest_file), "delete manifest")
        items = manifest if isinstance(manifest, list) else manifest.get("target_items", [])
        doc, tomb_sha = evidence_export.delete_expired_artifacts(
            operator=args.operator,
            retention_policy=args.retention_policy,
            reason=args.reason,
            target_items=items,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
        )
        _emit(
            {
                "tombstone_sha256": tomb_sha,
                "deleted_count": len(doc["deleted_items"]),
            },
            as_json=as_json,
        )
        return _EXIT_OK

    if cmd == "export-evidence":
        exp = evidence_export.export_job_evidence(
            job_id=args.job_id,
            db=db,
            cas=cas,
            outbox=outbox,
            config=config,
            output_dir=Path(args.out_dir) if args.out_dir else None,
        )
        _emit(
            {
                "job_id": args.job_id,
                "zip_path": exp.zip_path.as_posix(),
                "manifest_sha256": exp.manifest_sha256,
                "file_count": exp.file_count,
            },
            as_json=as_json,
        )
        return _EXIT_OK

    if cmd == "worker":
        if args.once:
            ran_job = worker.run_once()
            _emit(
                {
                    "processed": 1 if ran_job is not None else 0,
                    "job_id": ran_job.job_id if ran_job is not None else None,
                    "state": ran_job.state if ran_job is not None else None,
                },
                as_json=as_json,
            )
            return _EXIT_OK
        count = worker.run_forever(poll_interval_s=float(args.poll_s))
        _emit({"processed": count}, as_json=as_json)
        return _EXIT_OK

    if cmd == "startup-recover":
        smap = {args.stream: args.pipeline_id} if (args.stream and args.pipeline_id) else None
        startup_res = startup_check.run_startup_check(
            db=db,
            cas=cas,
            outbox=outbox,
            es_read=es_read,
            config=config,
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

    raise WorkbenchError(
        ReasonCode.ILLEGAL_TRANSITION,
        f"Unknown command: {cmd}",
        http_status=400,
    )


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
    except Exception as exc:  # noqa: BLE001
        _emit(
            {"reason_code": ReasonCode.DEPENDENCY_ERROR.value, "detail": str(exc)},
            as_json=as_json,
            stream=sys.stderr,
        )
        return _EXIT_RUNTIME


if __name__ == "__main__":
    raise SystemExit(main())
