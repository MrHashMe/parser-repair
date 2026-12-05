"""C8 Static HTML review report, human approval, rejection, and revocation (Layer 2).

Enforces strict ADR-020 / L2 ("Gorillas in Our Midst") invariants:
- Static HTML with deny-all CSP and HTML + Unicode control/bidi escaping.
- Strips untrusted C4 `explanation` and `abstention_reason.text` completely.
- Explicit `[MOCKED]` transparency banner whenever mock ES/LLM/rsigma adapters run.
- Zero `sandbox-es` writes and zero imports of `core.c9_release` or `ROLE_C9`.
"""

from __future__ import annotations

import difflib
import html
import json
import logging
import os
import re
import sqlite3
import tempfile
import unicodedata
from contextlib import nullcontext
from pathlib import Path
from typing import Any, NoReturn

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database, JobRow
from parser_repair.core.grok_mapping import load_env_sha256
from parser_repair.core.outbox import OutboxWriter, empty_timings_ms
from parser_repair.core.platform_io import FileLock, durable_fsync
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

CSP_HEADER: str = (
    "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; "
    "img-src 'none'; connect-src 'none'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none';"
)

_BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    }
)
_DISALLOWED_UNICODE_CATS: frozenset[str] = frozenset({"Cc", "Cf", "Co", "Cs", "Zl", "Zp"})
_ALLOWED_CONTROL_CHARS: frozenset[str] = frozenset({"\n", "\t"})
_SAFE_JOB_ID_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9._-]{1,128}\Z")


def _validate_safe_report_id(identifier: str, label: str = "job_id") -> None:
    """Validate report filename stem contains only safe ASCII characters without traversal."""
    if (
        not isinstance(identifier, str)
        or _SAFE_JOB_ID_RE.fullmatch(identifier) is None
        or ".." in identifier
        or identifier in (".", "..")
    ):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Invalid {label} format for report path",
            http_status=422,
        )


def _contained_report_path(reports_dir: Path, filename: str) -> Path:
    """Resolve `reports_dir / filename` and verify it is not a symlink or directory escape."""
    root_resolved = Path(reports_dir).resolve()
    out_path = Path(reports_dir) / filename
    if out_path.is_symlink():
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Report output path must not be a symlink",
            http_status=422,
        )
    resolved = out_path.resolve()
    if not resolved.is_relative_to(root_resolved):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Report output path escapes reports directory",
            http_status=422,
        )
    return out_path


def _atomic_write_utf8(path: Path, text: str) -> bytes:
    """Write UTF-8 LF-only text atomically via temp file + durable fsync + os.replace."""
    data = text.replace("\r\n", "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=".tmp_report_",
            suffix=".html",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(data)
            tmp.flush()
            durable_fsync(tmp.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    return data


def escape_html_and_bidi(text: str) -> str:
    """HTML-escape `text` and render Unicode bidi/control/format chars as `\\uXXXX`."""
    escaped = html.escape(text, quote=True)
    out: list[str] = []
    for ch in escaped:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if cp in _BIDI_CODEPOINTS or (
            cat in _DISALLOWED_UNICODE_CATS and ch not in _ALLOWED_CONTROL_CHARS
        ):
            if cp <= 0xFFFF:
                out.append(f"\\u{cp:04x}")
            else:
                out.append(f"\\U{cp:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _format_pretty_pipeline(pipeline: dict[str, Any]) -> list[str]:
    """Return sorted pretty-printed JSON lines of a timestamp-stripped pipeline."""
    cleaned = strip_es_pipeline_timestamps(pipeline)
    return json.dumps(cleaned, indent=2, sort_keys=True, ensure_ascii=False).splitlines()


def _render_mock_banner_html(
    adapter_is_mock: bool,
    rsigma_is_mock: bool,
) -> tuple[str, str, str]:
    """Render `[MOCKED]` or `[LIVE]` banner HTML along with adapter and RSigma badges."""
    any_mock = bool(adapter_is_mock or rsigma_is_mock)
    adapter_badge = "[MOCKED]" if adapter_is_mock else "[LIVE]"
    rsigma_badge = "[MOCKED]" if rsigma_is_mock else "[LIVE]"
    if any_mock:
        banner_html = (
            '<div class="banner-mock">'
            "<strong>[MOCKED] TIER 1 SIMULATED ADAPTER ENVIRONMENT</strong> — "
            f"Adapters: {escape_html_and_bidi(adapter_badge)} | "
            f"RSigma: {escape_html_and_bidi(rsigma_badge)}. "
            "Results are NOT from live production Elasticsearch or llama-server."
            "</div>"
        )
    else:
        banner_html = (
            '<div class="banner-live">'
            "<strong>[LIVE] LOCAL HARDWARE EXECUTION</strong> — "
            "Adapters: [LIVE] | RSigma: [LIVE]."
            "</div>"
        )
    return (banner_html, adapter_badge, rsigma_badge)


def _render_gate_rows_html(gate_report: dict[str, Any]) -> str:
    """Render deterministic G1–G6 table rows with HTML and bidi escaping."""
    gates = gate_report.get("gates", {})
    gate_rows_html: list[str] = []
    for gate_key in ("g1", "g2", "g3", "g4", "g5", "g6"):
        gobj = gates.get(gate_key, {}) if isinstance(gates, dict) else {}
        status_str = str(gobj.get("status", "UNKNOWN"))
        detail_parts: list[str] = []
        for k, v in sorted(gobj.items()):
            if k in ("status", "per_event_verdicts"):
                continue
            detail_parts.append(f"{k}={json.dumps(v, ensure_ascii=False)}")
        if gate_key == "g4" and isinstance(gobj.get("per_event_verdicts"), list):
            detail_parts.append(f"verdicts={len(gobj['per_event_verdicts'])}")
        detail_str = ", ".join(detail_parts)
        gate_rows_html.append(
            "<tr>"
            f"<td><code>{escape_html_and_bidi(gate_key.upper())}</code></td>"
            f"<td><strong>{escape_html_and_bidi(status_str)}</strong></td>"
            f"<td><code>{escape_html_and_bidi(detail_str)}</code></td>"
            "</tr>"
        )
    return "".join(gate_rows_html)


def _render_digest_rows_html(receipt: dict[str, Any], receipt_sha256: str) -> str:
    """Render cryptographic `EvidenceReceipt v1` binding rows for the C8 table."""
    digest_fields: list[tuple[str, Any]] = [
        ("receipt_sha256", receipt_sha256),
        ("base_sha256", receipt.get("base_sha256")),
        ("candidate_sha256", receipt.get("candidate_sha256")),
        ("proposal_sha256", receipt.get("proposal_sha256")),
        ("gate_report_sha256", receipt.get("gate_report_sha256")),
        ("oracle_sha256", receipt.get("oracle_sha256")),
        ("environment_sha256", receipt.get("environment_sha256")),
        ("model_sha256", receipt.get("model_sha256")),
        ("prompt_sha256", receipt.get("prompt_sha256")),
        ("bundle_sha256", receipt.get("bundle_sha256")),
    ]
    return "\n".join(
        "<tr>"
        f"<td><code>{escape_html_and_bidi(label)}</code></td>"
        f"<td><code>{escape_html_and_bidi('null' if val is None else str(val))}</code></td>"
        "</tr>"
        for label, val in digest_fields
    )


def render_c8_report(
    *,
    job_id: str,
    base_pipeline: dict[str, Any],
    candidate_pipeline: dict[str, Any],
    gate_report: dict[str, Any],
    receipt: dict[str, Any],
    receipt_sha256: str,
    adapter_is_mock: bool,
    rsigma_is_mock: bool,
    reports_dir: Path,
) -> tuple[Path, str]:
    """Render static deny-all CSP C8 HTML review report (stripping all LLM rationales).

    Deliberately NEVER accepts or renders `PatchProposal.explanation` or
    `abstention_reason.text` to prevent persuasive-rationale inattentional blindness.
    """
    _validate_safe_report_id(job_id, "job_id")
    out_path = _contained_report_path(reports_dir, f"{job_id}.html")

    base_lines = _format_pretty_pipeline(base_pipeline)
    cand_lines = _format_pretty_pipeline(candidate_pipeline)
    diff_lines = list(
        difflib.unified_diff(
            base_lines,
            cand_lines,
            fromfile="base_pipeline.json",
            tofile="candidate_pipeline.json",
            lineterm="",
        )
    )
    diff_text = "\n".join(diff_lines) if diff_lines else "(no structural pipeline diff)"

    banner_html, adapter_badge, rsigma_badge = _render_mock_banner_html(
        adapter_is_mock, rsigma_is_mock
    )
    gate_rows_str = _render_gate_rows_html(gate_report)
    digest_rows_html = _render_digest_rows_html(receipt, receipt_sha256)

    overall_str = "PASS" if gate_report.get("overall_pass") else "FAIL"
    method_str = str(receipt.get("method", ""))
    attempt_str = str(receipt.get("attempt_no", ""))
    created_str = str(receipt.get("created_at", ""))
    csp_escaped = escape_html_and_bidi(CSP_HEADER)

    doc_html = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{csp_escaped}">\n'
        f"<title>C8 Review Report — {escape_html_and_bidi(job_id)}</title>\n"
        "<style>\n"
        "body { font-family: system-ui, -apple-system, sans-serif; margin: 24px; "
        "color: #111; background: #fff; }\n"
        ".banner-mock { background: #fff3cd; border: 2px solid #d97706; "
        "padding: 12px; margin-bottom: 16px; }\n"
        ".banner-live { background: #dcfce7; border: 2px solid #15803d; "
        "padding: 12px; margin-bottom: 16px; }\n"
        "table { border-collapse: collapse; width: 100%; margin: 12px 0; }\n"
        "th, td { border: 1px solid #cbd5e1; padding: 6px 10px; "
        "text-align: left; font-size: 13px; }\n"
        "th { background: #f1f5f9; }\n"
        "pre { background: #0f172a; color: #e2e8f0; padding: 14px; "
        "overflow-x: auto; font-size: 12px; }\n"
        ".note { font-size: 12px; color: #475569; }\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        f"{banner_html}\n"
        f"<h1>C8 Evidence Review Report: {escape_html_and_bidi(job_id)}</h1>\n"
        '<p class="note">Untrusted proposer rationales and abstention explanations are '
        "intentionally omitted from this report (L2 Gorillas in Our Midst mitigation). "
        "Review ONLY the deterministic gate verdicts, unified pipeline diff, "
        "and cryptographic digests.</p>\n"
        "<p>"
        f"<strong>Overall Gate Verdict:</strong> {escape_html_and_bidi(overall_str)} | "
        f"<strong>Method:</strong> <code>{escape_html_and_bidi(method_str)}</code> | "
        f"<strong>Attempt:</strong> <code>{escape_html_and_bidi(attempt_str)}</code> | "
        f"<strong>Created:</strong> <code>{escape_html_and_bidi(created_str)}</code> | "
        f"<strong>Adapters:</strong> {escape_html_and_bidi(adapter_badge)} | "
        f"<strong>RSigma:</strong> {escape_html_and_bidi(rsigma_badge)}"
        "</p>\n"
        "<h2>Deterministic Gate Report (G1–G6)</h2>\n"
        "<table>\n"
        "<thead><tr><th>Gate</th><th>Status</th><th>Structured Summary</th></tr></thead>\n"
        f"<tbody>\n{gate_rows_str}\n</tbody>\n"
        "</table>\n"
        "<h2>Unified Canonical Pipeline Diff</h2>\n"
        f"<pre>{escape_html_and_bidi(diff_text)}</pre>\n"
        "<h2>Cryptographic EvidenceReceipt v1 Digests</h2>\n"
        "<table>\n"
        "<thead><tr><th>Binding Field</th><th>SHA-256 Digest</th></tr></thead>\n"
        f"<tbody>\n{digest_rows_html}\n</tbody>\n"
        "</table>\n"
        "</body>\n"
        "</html>\n"
    )

    written_bytes = _atomic_write_utf8(out_path, doc_html)
    return (out_path, sha256_prefixed(written_bytes))


def render_baseline_report(
    *,
    stream: str,
    parser_sha256: str,
    package_version: str,
    git_commit: str,
    reports_dir: Path,
    adapter_is_mock: bool = False,
) -> tuple[Path, str]:
    """Render minimal CSP-hardened baseline HTML report hashed into baseline Approval v1."""
    short_hex = parser_sha256[7:15] if parser_sha256.startswith("sha256:") else parser_sha256[:8]
    _validate_safe_report_id(short_hex, "parser_sha256")
    out_path = _contained_report_path(reports_dir, f"baseline_{short_hex}.html")
    banner = (
        '<div class="banner-mock"><strong>[MOCKED]</strong> Tier 1 baseline registration.</div>'
        if adapter_is_mock
        else (
            '<div class="banner-live"><strong>[LIVE]</strong> '
            "Git-pinned baseline registration.</div>"
        )
    )
    csp_escaped = escape_html_and_bidi(CSP_HEADER)
    sha_esc = escape_html_and_bidi(parser_sha256)
    ver_esc = escape_html_and_bidi(package_version)
    doc_html = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{csp_escaped}">\n'
        f"<title>Baseline Approval Report — {escape_html_and_bidi(stream)}</title>\n"
        "<style>\n"
        "body { font-family: system-ui, sans-serif; margin: 24px; "
        "color: #111; background: #fff; }\n"
        ".banner-mock { background: #fff3cd; border: 2px solid #d97706; "
        "padding: 10px; margin-bottom: 14px; }\n"
        ".banner-live { background: #dcfce7; border: 2px solid #15803d; "
        "padding: 10px; margin-bottom: 14px; }\n"
        "table { border-collapse: collapse; width: 100%; }\n"
        "th, td { border: 1px solid #cbd5e1; padding: 6px 10px; text-align: left; }\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        f"{banner}\n"
        f"<h1>Baseline Parser Approval: {escape_html_and_bidi(stream)}</h1>\n"
        "<table>\n"
        f"<tr><th>Stream</th><td><code>{escape_html_and_bidi(stream)}</code></td></tr>\n"
        f"<tr><th>Parser SHA-256</th><td><code>{sha_esc}</code></td></tr>\n"
        f"<tr><th>Package Version</th><td><code>{ver_esc}</code></td></tr>\n"
        f"<tr><th>Git Commit</th><td><code>{escape_html_and_bidi(git_commit)}</code></td></tr>\n"
        "</table>\n"
        "</body>\n"
        "</html>\n"
    )
    written_bytes = _atomic_write_utf8(out_path, doc_html)
    return (out_path, sha256_prefixed(written_bytes))


def _supersede_awaiting_job(
    *,
    job_id: str,
    method: str,
    mode: str,
    reason_code: ReasonCode,
    bundle_sha256: str,
    env_sha256: str,
    cas_digests: list[str],
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> None:
    """Transition an `awaiting_review` job to `superseded` and flush an outbox record."""
    logger.warning(
        "Superseding awaiting_review job=%s reason=%s",
        job_id,
        reason_code.value,
    )
    with db.write_tx() as conn:
        db.transition_job(job_id, "awaiting_review", "superseded", reason_code.value, conn=conn)
        outbox.append_in_tx(
            conn,
            {
                "job_id": job_id,
                "producer": "C8 Report and approval",
                "step": "approve_superseded",
                "commit_sha": config.resolve_commit_sha(),
                "bundle_sha256": bundle_sha256,
                "environment_sha256": env_sha256,
                "method": method,
                "mode": mode,
                "seed": config.global_seed,
                "outcome": "superseded",
                "raised_by": "C8 Report and approval",
                "reason_code": reason_code.value,
                "cas_digests": cas_digests,
                "timings_ms": empty_timings_ms(),
                "metrics": {},
            },
        )
    outbox.flush_pending()


def _supersede_and_raise(
    *,
    job: JobRow,
    reason_code: ReasonCode,
    detail: str,
    bundle_sha256: str,
    env_sha256: str,
    cas_digests: list[str],
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
    cause: Exception | None = None,
) -> NoReturn:
    """Supersede an `awaiting_review` job and raise HTTP 409 `WorkbenchError`."""
    _supersede_awaiting_job(
        job_id=job.job_id,
        method=job.method,
        mode=job.mode,
        reason_code=reason_code,
        bundle_sha256=bundle_sha256,
        env_sha256=env_sha256,
        cas_digests=cas_digests,
        db=db,
        outbox=outbox,
        config=config,
    )
    err = WorkbenchError(reason_code, detail, http_status=409)
    if cause is not None:
        raise err from cause
    raise err


def _verify_and_load_receipt_and_report(
    *,
    job: JobRow,
    receipt_sha256: str,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    current_env_sha256: str,
    current_bundle_sha256: str,
) -> tuple[dict[str, Any], str]:
    """Validate receipt ledger binding, CAS digest, schema, and C8 HTML report presence."""
    job_id = job.job_id
    latest = db.get_latest_receipt_for_job(job_id)
    if latest is None:
        _supersede_and_raise(
            job=job,
            reason_code=ReasonCode.RECEIPT_CHANGED,
            detail=f"No receipt found for job {job_id}",
            bundle_sha256=current_bundle_sha256,
            env_sha256=current_env_sha256,
            cas_digests=[],
            db=db,
            outbox=outbox,
            config=config,
        )

    # Check whether caller submitted a voided earlier receipt while a newer valid one exists.
    with db.read_conn() as rconn:
        submitted_row = rconn.execute(
            "SELECT receipt_sha256, voided_at FROM receipts WHERE receipt_sha256 = ?",
            (receipt_sha256,),
        ).fetchone()

    if submitted_row is not None and submitted_row["voided_at"] is not None:
        if latest["voided_at"] is not None or latest["receipt_sha256"] == receipt_sha256:
            _supersede_awaiting_job(
                job_id=job_id,
                method=job.method,
                mode=job.mode,
                reason_code=ReasonCode.RECEIPT_CHANGED,
                bundle_sha256=current_bundle_sha256,
                env_sha256=current_env_sha256,
                cas_digests=[receipt_sha256],
                db=db,
                outbox=outbox,
                config=config,
            )
        else:
            logger.warning(
                "Rejected stale voided receipt for job=%s; newer receipt remains awaiting_review",
                job_id,
            )
        raise WorkbenchError(
            ReasonCode.RECEIPT_CHANGED,
            "Submitted receipt has been voided by re-attempt",
            http_status=409,
        )

    if latest["voided_at"] is not None or latest["receipt_sha256"] != receipt_sha256:
        _supersede_and_raise(
            job=job,
            reason_code=ReasonCode.RECEIPT_CHANGED,
            detail="Receipt digest mismatch against latest job receipt",
            bundle_sha256=current_bundle_sha256,
            env_sha256=current_env_sha256,
            cas_digests=[latest["receipt_sha256"]],
            db=db,
            outbox=outbox,
            config=config,
        )

    try:
        receipt_bytes = cas.get_bytes(receipt_sha256)
    except WorkbenchError as exc:
        _supersede_and_raise(
            job=job,
            reason_code=ReasonCode.RECEIPT_CHANGED,
            detail="Receipt CAS artifact missing or hash mismatch",
            bundle_sha256=current_bundle_sha256,
            env_sha256=current_env_sha256,
            cas_digests=[],
            db=db,
            outbox=outbox,
            config=config,
            cause=exc,
        )

    if sha256_prefixed(receipt_bytes) != receipt_sha256:
        _supersede_and_raise(
            job=job,
            reason_code=ReasonCode.RECEIPT_CHANGED,
            detail="Receipt bytes digest mismatch",
            bundle_sha256=current_bundle_sha256,
            env_sha256=current_env_sha256,
            cas_digests=[],
            db=db,
            outbox=outbox,
            config=config,
        )

    receipt_doc: dict[str, Any] = json.loads(receipt_bytes.decode("utf-8"))
    schemas.validate("EvidenceReceipt v1", receipt_doc)

    report_path = config.reports_dir / f"{job_id}.html"
    if not report_path.is_file():
        _supersede_and_raise(
            job=job,
            reason_code=ReasonCode.RECEIPT_CHANGED,
            detail=f"Missing C8 HTML report for job {job_id}",
            bundle_sha256=receipt_doc["bundle_sha256"],
            env_sha256=current_env_sha256,
            cas_digests=[receipt_sha256],
            db=db,
            outbox=outbox,
            config=config,
        )
    report_sha256 = sha256_prefixed(report_path.read_bytes())
    return (receipt_doc, report_sha256)


def _persist_receipt_approval(
    *,
    job: JobRow,
    receipt_doc: dict[str, Any],
    receipt_sha256: str,
    report_sha256: str,
    approver: str,
    current_env_sha256: str,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> tuple[dict[str, Any], str]:
    """Store `Approval v1` in CAS, transition job to `approved`, and flush outbox."""
    job_id = job.job_id
    approval_doc: dict[str, Any] = {
        "schema": "Approval v1",
        "approval_kind": "receipt",
        "job_id": job_id,
        "producer": "C8 Report and approval",
        "created_at": utc_now_iso(),
        "approver": approver,
        "receipt_sha256": receipt_sha256,
        "parser_sha256": None,
        "baseline_package_version": None,
        "baseline_git_commit": None,
        "report_sha256": report_sha256,
    }
    schemas.validate("Approval v1", approval_doc)
    approval_sha256 = cas.put_json(approval_doc)

    with db.write_tx() as conn:
        db.record_approval(
            approval_sha256=approval_sha256,
            report_sha256=report_sha256,
            receipt_sha256=receipt_sha256,
            parser_sha256=None,
            conn=conn,
        )
        db.transition_job(job_id, "awaiting_review", "approved", None, conn=conn)
        outbox.append_in_tx(
            conn,
            {
                "job_id": job_id,
                "producer": "C8 Report and approval",
                "step": "approve_receipt",
                "commit_sha": config.resolve_commit_sha(),
                "bundle_sha256": receipt_doc["bundle_sha256"],
                "environment_sha256": current_env_sha256,
                "model_sha256": receipt_doc.get("model_sha256"),
                "method": job.method,
                "mode": job.mode,
                "seed": config.global_seed,
                "outcome": "ok",
                "reason_code": None,
                "cas_digests": [receipt_sha256, approval_sha256],
                "timings_ms": empty_timings_ms(),
                "metrics": {},
            },
        )
    outbox.flush_pending()
    return (approval_doc, approval_sha256)


def approve_receipt(
    *,
    job_id: str,
    receipt_sha256: str,
    approver: str,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    current_oracle_sha256: str,
    current_env_sha256: str,
    current_bundle_sha256: str,
    live_base_sha256: str,
) -> tuple[dict[str, Any], str]:
    """Verify receipt & HTML report integrity and record an immutable Approval v1."""
    job = db.get_job(job_id)
    if job is None:
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Job not found: {job_id}",
            http_status=404,
        )
    if job.state != "awaiting_review":
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Job {job_id} cannot be approved from state {job.state!r}",
            http_status=409,
        )

    receipt_doc, report_sha256 = _verify_and_load_receipt_and_report(
        job=job,
        receipt_sha256=receipt_sha256,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=config,
        current_env_sha256=current_env_sha256,
        current_bundle_sha256=current_bundle_sha256,
    )

    if receipt_doc["base_sha256"] != live_base_sha256:
        _supersede_and_raise(
            job=job,
            reason_code=ReasonCode.RECEIPT_CHANGED,
            detail="Live base parser digest differs from receipt base_sha256",
            bundle_sha256=receipt_doc["bundle_sha256"],
            env_sha256=current_env_sha256,
            cas_digests=[receipt_sha256],
            db=db,
            outbox=outbox,
            config=config,
        )

    if (
        receipt_doc["oracle_sha256"] != current_oracle_sha256
        or receipt_doc["environment_sha256"] != current_env_sha256
        or receipt_doc["bundle_sha256"] != current_bundle_sha256
    ):
        _supersede_and_raise(
            job=job,
            reason_code=ReasonCode.RECEIPT_STALE,
            detail="Receipt oracle, environment, or bundle digest is stale",
            bundle_sha256=receipt_doc["bundle_sha256"],
            env_sha256=current_env_sha256,
            cas_digests=[receipt_sha256],
            db=db,
            outbox=outbox,
            config=config,
        )

    return _persist_receipt_approval(
        job=job,
        receipt_doc=receipt_doc,
        receipt_sha256=receipt_sha256,
        report_sha256=report_sha256,
        approver=approver,
        current_env_sha256=current_env_sha256,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=config,
    )


def registered_baseline(config: WorkbenchConfig, stream: str) -> tuple[str, str]:
    """Resolve the operator-enrolled destination and approved bootstrap content for a stream."""
    matches = [
        (key, spec)
        for key, spec in config.default_stream_fixtures.items()
        if spec.get("stream") == stream
    ]
    if len(matches) != 1:
        raise WorkbenchError(
            ReasonCode.REFUSE_RUN, "Stream needs one configured release pipeline", http_status=409
        )
    pipeline_id, spec = matches[0]
    digest = spec.get("baseline_sha256")
    if digest is None:
        try:
            source = config.configs_dir / "fixtures" / spec["base_pipeline"]
            body = json.loads(source.read_text(encoding="utf-8"))
            if not isinstance(body, dict) or not isinstance(body.get("processors"), list):
                raise ValueError("Expected a pipeline body")
            digest = sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(body)))
        except (KeyError, OSError, UnicodeError, ValueError) as exc:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                "Configured bootstrap pipeline is unavailable",
                http_status=503,
            ) from exc
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise WorkbenchError(
            ReasonCode.REFUSE_RUN, "Configured bootstrap digest is invalid", http_status=503
        )
    return pipeline_id, digest


def release_binding(stream: str, pipeline_id: str) -> dict[str, str]:
    """Content-address the destination as part of the persisted bootstrap approval evidence."""
    return {"stream": stream, "pipeline_id": pipeline_id}


def approve_baseline(
    *,
    stream: str,
    parser_pipeline: dict[str, Any],
    package_version: str,
    git_commit: str,
    approver: str,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> tuple[dict[str, Any], str, str]:
    """Approve a Git-pinned baseline parser P0 and seed `activations(seq=1, ok=1)` if empty."""
    cleaned = strip_es_pipeline_timestamps(parser_pipeline)
    pipeline_id, expected_sha = registered_baseline(config, stream)
    if sha256_prefixed(canonical_json_bytes(cleaned)) != expected_sha:
        raise WorkbenchError(
            ReasonCode.REFUSE_RUN, "Pipeline differs from the configured bootstrap baseline",
            http_status=409,
        )
    parser_sha256 = cas.put_json(cleaned)
    binding_sha = cas.put_json(release_binding(stream, pipeline_id))
    _, report_sha256 = render_baseline_report(
        stream=stream,
        parser_sha256=parser_sha256,
        package_version=package_version,
        git_commit=git_commit,
        reports_dir=config.reports_dir,
        adapter_is_mock=(config.adapter_mode == "mock"),
    )

    approval_doc: dict[str, Any] = {
        "schema": "Approval v1",
        "approval_kind": "baseline",
        "job_id": None,
        "producer": "C8 Report and approval",
        "created_at": utc_now_iso(),
        "approver": approver,
        "receipt_sha256": None,
        "parser_sha256": parser_sha256,
        "baseline_package_version": package_version,
        "baseline_git_commit": git_commit,
        "report_sha256": report_sha256,
    }
    schemas.validate("Approval v1", approval_doc)
    approval_sha256 = cas.put_json(approval_doc)
    env_sha = load_env_sha256(config)

    with db.write_tx() as conn:
        seeded = db.seed_baseline_approval_and_activation(
            stream=stream,
            approval_sha256=approval_sha256,
            parser_sha256=parser_sha256,
            report_sha256=report_sha256,
            conn=conn,
        )
        outbox.append_in_tx(
            conn,
            {
                "job_id": None,
                "producer": "C8 Report and approval",
                "step": "approve_baseline",
                "commit_sha": config.resolve_commit_sha(),
                "bundle_sha256": ZERO_SHA256_PREFIXED,
                "environment_sha256": env_sha,
                "method": None,
                "mode": "system",
                "seed": config.global_seed,
                "outcome": "ok",
                "reason_code": None,
                "cas_digests": [parser_sha256, approval_sha256, binding_sha],
                "timings_ms": empty_timings_ms(),
                "metrics": {"seeded_activation": seeded is not None},
            },
        )
    outbox.flush_pending()
    return (approval_doc, approval_sha256, parser_sha256)


def reject_job(
    *,
    job_id: str,
    operator: str,
    reason: str,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
) -> None:
    """Reject a job in `awaiting_review`, transitioning to `rejected (reason_code=None)`."""
    if not operator.strip() or not reason.strip():
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Rejection requires non-empty operator and reason",
            http_status=422,
        )
    job = db.get_job(job_id)
    if job is None:
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Job not found: {job_id}",
            http_status=404,
        )
    env_sha = load_env_sha256(config)
    with db.write_tx() as conn:
        db.transition_job(job_id, "awaiting_review", "rejected", None, conn=conn)
        outbox.append_in_tx(
            conn,
            {
                "job_id": job_id,
                "producer": "C8 Report and approval",
                "step": "reject_job",
                "commit_sha": config.resolve_commit_sha(),
                "bundle_sha256": ZERO_SHA256_PREFIXED,
                "environment_sha256": env_sha,
                "method": job.method,
                "mode": job.mode,
                "seed": config.global_seed,
                "outcome": "rejected",
                "reason_code": None,
                "cas_digests": [],
                "timings_ms": empty_timings_ms(),
                "metrics": {},
            },
        )
    outbox.flush_pending()


reject_receipt = reject_job


def record_revocation_in_tx(
    conn: sqlite3.Connection,
    *,
    approval_sha256: str,
    revoked_by: str,
    reason: str,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    stream: str | None = None,
    force_refuse_run: bool = False,
) -> tuple[dict[str, Any], str, bool]:
    """Record an immutable `RevocationRecord v1` inside caller's active `BEGIN IMMEDIATE` tx.

    Shared by both `revoke_approval()` and `c9_release.restore_stream(..., 'outcome_alarm')`
    without circular imports (ADR-020).
    """
    existing_approval = db.get_approval_by_sha(approval_sha256, conn=conn)
    if existing_approval is None:
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Approval not found: {approval_sha256}",
            http_status=404,
        )
    if db.is_approval_revoked(approval_sha256, conn=conn):
        raise WorkbenchError(
            ReasonCode.APPROVAL_REVOKED,
            f"Approval already revoked: {approval_sha256}",
            http_status=409,
        )

    target_streams = [stream] if stream is not None else db.list_active_streams(conn=conn)
    is_active = False
    for s_name in target_streams:
        latest = db.get_latest_active_activation(s_name, require_unrevoked=False, conn=conn)
        if latest is not None and latest.approval_sha256 == approval_sha256:
            is_active = True
            break

    triggered_refuse_run = bool(is_active or force_refuse_run)
    created_at = utc_now_iso()
    rev_doc: dict[str, Any] = {
        "schema": "RevocationRecord v1",
        "job_id": None,
        "producer": "C8 Report and approval",
        "created_at": created_at,
        "approval_sha256": approval_sha256,
        "revoked_by": revoked_by,
        "reason": reason,
        "triggered_refuse_run": triggered_refuse_run,
    }
    schemas.validate("RevocationRecord v1", rev_doc)
    revocation_sha256 = cas.put_json(rev_doc)

    db.record_revocation(
        revocation_sha256=revocation_sha256,
        approval_sha256=approval_sha256,
        revoked_at=created_at,
        conn=conn,
    )

    env_sha = load_env_sha256(config)
    commit_sha = config.resolve_commit_sha()
    outbox.append_in_tx(
        conn,
        {
            "job_id": None,
            "producer": "C8 Report and approval",
            "step": "revoke_approval",
            "commit_sha": commit_sha,
            "bundle_sha256": ZERO_SHA256_PREFIXED,
            "environment_sha256": env_sha,
            "method": None,
            "mode": "system",
            "seed": config.global_seed,
            "outcome": "revoked",
            "raised_by": "C8 Report and approval",
            "reason_code": ReasonCode.APPROVAL_REVOKED.value,
            "cas_digests": [revocation_sha256, approval_sha256],
            "timings_ms": empty_timings_ms(),
            "metrics": {"triggered_refuse_run": triggered_refuse_run},
        },
    )

    if triggered_refuse_run:
        logger.error(
            "Active approval revoked (%s); raising refuse_run alarm",
            approval_sha256,
        )
        outbox.append_in_tx(
            conn,
            {
                "job_id": None,
                "producer": "C8 Report and approval",
                "step": "alarm_raised",
                "commit_sha": commit_sha,
                "bundle_sha256": ZERO_SHA256_PREFIXED,
                "environment_sha256": env_sha,
                "method": None,
                "mode": "system",
                "seed": config.global_seed,
                "outcome": "alarm",
                "raised_by": "C8 Report and approval",
                "reason_code": ReasonCode.APPROVAL_REVOKED.value,
                "cas_digests": [revocation_sha256, approval_sha256],
                "timings_ms": empty_timings_ms(),
                "metrics": {"refuse_run": True},
            },
        )

    return (rev_doc, revocation_sha256, triggered_refuse_run)


def revoke_approval(
    *,
    approval_sha256: str,
    revoked_by: str,
    reason: str,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    acquire_lock: bool = True,
) -> tuple[dict[str, Any], str, bool]:
    """Revoke an existing Approval v1; raises `refuse_run` alarm if revoking active approval.

    Pass `acquire_lock=False` ONLY when the caller already holds `config.activation_lock_path`.
    """
    lock_ctx = (
        FileLock(config.activation_lock_path, blocking=True)
        if acquire_lock
        else nullcontext()
    )
    with lock_ctx:
        with db.write_tx() as conn:
            result = record_revocation_in_tx(
                conn,
                approval_sha256=approval_sha256,
                revoked_by=revoked_by,
                reason=reason,
                db=db,
                cas=cas,
                outbox=outbox,
                schemas=schemas,
                config=config,
            )
        outbox.flush_pending()
    return result


__all__ = [
    "CSP_HEADER",
    "approve_baseline",
    "approve_receipt",
    "escape_html_and_bidi",
    "record_revocation_in_tx",
    "reject_job",
    "reject_receipt",
    "render_baseline_report",
    "render_c8_report",
    "revoke_approval",
]
