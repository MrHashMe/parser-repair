"""Read back an already approved release or its subsequent restoration using the read role."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Any

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c8_report import registered_baseline
from parser_repair.core.cas import CASStore
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.errors import WorkbenchError
from scripts.qualify_live_engines import Unavailable, emit, live_es


def _check(condition: bool, reason: str) -> None:
    if not condition:
        raise Unavailable(reason)


def _read_ledger(path: Path, schemas: SchemaRegistry) -> tuple[list[dict[str, Any]], str]:
    rows = []
    head = ZERO_SHA256_PREFIXED
    with path.open("rb") as handle:
        for seq, line in enumerate(handle, 1):
            _check(line.endswith(b"\n") and not line.endswith(b"\r\n"), "incomplete_ledger")
            payload = line[:-1]
            row = json.loads(payload)
            schemas.validate("RunRecord v1", row)
            _check(row["seq"] == seq and row["prev_sha256"] == head, "broken_ledger_chain")
            head = sha256_prefixed(payload)
            rows.append(row)
    return rows, head


def _release_seq(records: list[dict[str, Any]], manifest: dict[str, Any], digest: str) -> int:
    matches = [
        r["seq"] for r in records if r["step"] == manifest["action"] and r["outcome"] == "ok"
        and r["producer"] == "C9 Activate/restore" and r["job_id"] == manifest["job_id"]
        and r["metrics"].get("adapter_is_mock") is False and r["metrics"].get("readback_matched") is True
        and {digest, manifest["parser_sha256"], manifest["approval_sha256"]} <= set(r["cas_digests"])
    ]
    _check(len(matches) == 1, "unique_live_release_record_required")
    return matches[0]


def witness(cfg: WorkbenchConfig, activation_sha: str, restore_sha: str | None) -> dict[str, Any]:
    client, identity = live_es(cfg, "sandbox-es")
    schemas = SchemaRegistry(cfg.specs_dir)
    cas = CASStore(cfg.cas_dir)
    records, head = _read_ledger(cfg.records_path, schemas)

    def load(digest: str, title: str) -> dict[str, Any]:
        obj = cas.get_json(digest)
        schemas.validate(title, obj)
        return obj

    activation = load(activation_sha, "ReleaseManifest v1")
    approval = load(activation["approval_sha256"], "Approval v1")
    _check(activation["action"] == "activate" and activation["readback_matched"]
           and activation["reason_code"] is None and approval["approval_kind"] == "receipt"
           and activation["receipt_sha256"] == approval["receipt_sha256"]
           and activation["job_id"] == approval["job_id"], "unapproved_activation")
    receipt = load(activation["receipt_sha256"], "EvidenceReceipt v1")
    gate = load(receipt["gate_report_sha256"], "GateReport v2")
    pipeline, bootstrap = registered_baseline(cfg, activation["stream"])
    candidate = activation["parser_sha256"]
    _check(receipt["job_id"] == gate["job_id"] == activation["job_id"]
           and receipt["candidate_sha256"] == gate["candidate_sha256"] == candidate
           and receipt["proposal_sha256"] == gate["proposal_sha256"]
           and gate["scope"] == "held_out" and gate["overall_pass"]
           and gate["gates"]["g4"]["status"] == "True" and not gate["gates"]["g4"]["vacuous"],
           "incomplete_held_out_gate_evidence")
    activate_record = _release_seq(records, activation, activation_sha)
    _check(any(
        r["seq"] < activate_record and r["job_id"] == receipt["job_id"]
        and r["step"] == "awaiting_review" and r["outcome"] == "ok"
        and {activation["receipt_sha256"], receipt["gate_report_sha256"]} <= set(r["cas_digests"])
        and r["metrics"].get("overall_pass") is True
        and r["metrics"].get("adapter_is_mock") is False and r["metrics"].get("rsigma_is_mock") is False
        for r in records
    ), "live_gate_record_missing")
    current = activation
    if restore_sha:
        current = load(restore_sha, "ReleaseManifest v1")
        restored_approval = load(current["approval_sha256"], "Approval v1")
        _check(current["stream"] == activation["stream"] and current["action"] == "restore"
               and current["readback_matched"] and current["seq"] == activation["seq"] + 1
               and restored_approval["approval_kind"] == "baseline"
               and restored_approval["parser_sha256"] == current["restore_target_sha256"]
               == current["parser_sha256"] == receipt["base_sha256"] == bootstrap
               and candidate != bootstrap, "first_release_rollback_not_bound_to_bootstrap")
        _check(_release_seq(records, current, restore_sha) > activate_record, "restore_precedes_activation")
    live_digest = sha256_prefixed(canonical_json_bytes(
        strip_es_pipeline_timestamps(client.get_pipeline("sandbox-es", pipeline))
    ))
    return {
        "status": "passed" if live_digest == current["parser_sha256"] else "failed",
        "stage": current["action"], "stream": activation["stream"], "pipeline_id": pipeline,
        "activation_manifest": activation_sha, "restore_manifest": restore_sha,
        "receipt": activation["receipt_sha256"], "seq": current["seq"],
        "recorded_digest": current["parser_sha256"], "observed_digest": live_digest,
        "ledger_head_observed": head, "es": identity,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--activation", required=True, help="CAS digest of the candidate release manifest")
    parser.add_argument("--restore", help="CAS digest after an immediate restore to the enrolled baseline")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    try:
        report = witness(WorkbenchConfig.from_env(), args.activation, args.restore)
    except Unavailable as exc:
        report = {"status": "unavailable", "reason": str(exc)}
    except (OSError, ValueError, KeyError, WorkbenchError, subprocess.SubprocessError) as exc:
        report = {"status": "unavailable", "reason": type(exc).__name__}
    return emit({"check": "live_release_readback_v1", **report}, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
