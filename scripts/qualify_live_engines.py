"""Read-only ES and Sigma differential qualification on the 32 shipped cases."""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core.control_plane import build_local_adapters
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.rsigma_runner import RSigmaRunner, SigmaEvalResult, evaluate_sigma_rule
from parser_repair.core.schemas import canonical_json_bytes, sha256_prefixed, utc_now_iso
from parser_repair.errors import WorkbenchError
from scripts.compare_es_replay import _outcomes
from tools.validate_iac import check_local_es_image

RULE_FILE = "configs/fixtures/sigma_rules_asa.yml"
CONTROL_RULE = "asa-001-tcp-conn-built"
CONTROL_IDS = ("acceptance-positive", "acceptance-negative")


class Unavailable(ValueError):
    """A prerequisite or result has insufficient evidence to qualify an engine."""


def _command(args: list[str]) -> str:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode:
        raise Unavailable("engine_inspection_failed")
    return proc.stdout.strip()


def live_es(cfg: WorkbenchConfig, node: str) -> tuple[ESReadClient, dict[str, str]]:
    """Bind the configured ES adapter to a running isolated, digest-verified image."""
    if cfg.adapter_mode != "live":
        raise Unavailable("live_mode_required")
    if cfg.es_allow_insecure_tls or not cfg.es_ca_cert_path:
        raise Unavailable("verified_es_tls_required")
    image = os.environ.get("ES_IMAGE_REF", "")
    if check_local_es_image(image):
        raise Unavailable("locally_verified_es_image_required")
    docker = shutil.which("docker")
    if docker is None or cfg.eval_es_container == cfg.sandbox_es_container:
        raise Unavailable("distinct_es_nodes_required")
    container = {"eval-es": cfg.eval_es_container, "sandbox-es": cfg.sandbox_es_container}[node]
    fmt = "{{.Id}} {{.Image}} {{.State.Running}} {{.HostConfig.NetworkMode}}"
    fields = _command([docker, "container", "inspect", "--format", fmt, container]).split()
    image_id = _command([docker, "image", "inspect", "--format", "{{.Id}}", image])
    if (len(fields) != 4 or not re.fullmatch(r"[0-9a-f]{64}", fields[0])
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id)
            or fields[1:] != [image_id, "true", "none"]):
        raise Unavailable("running_isolated_pinned_container_required")
    es, _ = build_local_adapters(cfg)
    client = ESReadClient(es)
    if client.meta.is_mock or not client.health(node):
        raise Unavailable("healthy_live_es_required")
    return client, {"container_id": fields[0], "image_id": image_id, "image_ref": image}


def corpus(cfg: WorkbenchConfig) -> tuple[list[dict[str, Any]], str]:
    """Check fixture membership and uniqueness before consuming or reporting results."""
    paths = sorted((cfg.configs_dir / "fixtures").glob("benchmark_cases*/case_*.json"))
    cases = [json.loads(p.read_bytes()) for p in paths]
    if (len(cases) != 32 or len({c["case_id"] for c in cases}) != 32
            or any(c["sigma_rules_path"] != RULE_FILE for c in cases)):
        raise Unavailable("incomplete_32_case_corpus")
    if any(len(c[k]) != 3 for c in cases for k in ("old_events", "heldout_lines")):
        raise Unavailable("incomplete_192_event_corpus")
    ids = [e["event_id"] for c in cases for k in ("old_events", "heldout_lines") for e in c[k]]
    if len(set(ids)) != 192 or not all(re.fullmatch(r"[a-f0-9]{64}", i) for i in ids):
        raise Unavailable("invalid_or_duplicate_event_ids")
    return cases, sha256_prefixed(canonical_json_bytes(cases))


def compare_parsers(cases: list[dict[str, Any]], live: ESReadClient, offline: ESReadClient):
    """Retain parsed documents only in process; reporting is limited to counts and event IDs."""
    expected, observed, differences = {}, {}, []
    for case in cases:
        for split in ("old_events", "heldout_lines"):
            events = case[split]
            docs = [{"_source": {"message": e["message"]}} for e in events]
            real, simulated = [
                _outcomes(c.simulate("eval-es", case["base_pipeline_body"], docs), len(events))
                for c in (live, offline)
            ]
            for event, ref, sim in zip(events, real, simulated, strict=True):
                eid = event["event_id"]
                expected[eid] = event["expected"]
                if ref[0] == "parsed":
                    observed[eid] = json.loads(ref[1])
                if ref != sim:
                    differences.append({"event_id": eid, "split": split,
                                        "real": ref[0], "simulated": sim[0]})
    return expected, observed, differences


def evaluate_verdicts(
    result: SigmaEvalResult, rules: list[dict[str, Any]],
    expected: dict[str, dict[str, Any]], observed: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Compare both event/rule matrices. Controls measure whether the CLI detects and clears a hit."""
    rule_ids = [r["id"] for r in rules]
    if result.is_mock or result.engine_errors or result.rules_evaluated != len(rules):
        raise Unavailable("live_sigma_evidence_required")
    if len(set(rule_ids)) != len(rules) or CONTROL_RULE not in rule_ids:
        raise Unavailable("unexpected_sigma_rule_set")
    rows = {(r["event_id"], r["rule_id"]): r for r in result.per_event_verdicts}
    if len(rows) != len(result.per_event_verdicts) or set(rows) != {
        (eid, rid) for eid in expected for rid in rule_ids
    }:
        raise Unavailable("incomplete_sigma_verdicts")
    controls_pass = True
    mismatches = []
    hits = 0
    for eid, oracle in expected.items():
        for rule in rules:
            rid = rule["id"]
            row = rows[eid, rid]
            verdict = (row["expected_alert"], row["actual_alert"])
            if any(type(v) is not bool for v in verdict):
                raise Unavailable("malformed_sigma_verdict")
            if eid in CONTROL_IDS:
                intended = (eid == CONTROL_IDS[0], eid == CONTROL_IDS[1])
                if rid == CONTROL_RULE and verdict != intended:
                    controls_pass = False
                continue
            reference = (evaluate_sigma_rule(rule, oracle),
                         eid in observed and evaluate_sigma_rule(rule, observed[eid]))
            hits += int(verdict[0])
            if reference != verdict:
                mismatches.append({"event_id": eid, "rule_id": rid})
    return {"controls_passed": controls_pass, "oracle_hits": hits,
            "event_rule_pairs": (len(expected) - len(CONTROL_IDS)) * len(rules),
            "mismatches": mismatches}


def qualify(cfg: WorkbenchConfig) -> dict[str, Any]:
    live, es_identity = live_es(cfg, "eval-es")
    binary = shutil.which(cfg.rsigma_bin)
    if not binary:
        raise Unavailable("rsigma_unavailable")
    version = _command([binary, "--version"])
    if re.fullmatch(r"rsigma(?:-cli)?\s+v?0\.23\.0", version, re.IGNORECASE) is None:
        raise Unavailable("rsigma_0_23_0_required")
    runner = RSigmaRunner(binary)
    rules_path = cfg.configs_dir / "fixtures/sigma_rules_asa.yml"
    rules = runner.load_rules(rules_path)
    if len(rules) != 15:
        raise Unavailable("incomplete_15_rule_corpus")
    # engine eval can skip individual unparseable rules with a successful exit status.
    _command([binary, "rule", "validate", str(rules_path)])
    cases, corpus_sha = corpus(cfg)
    oracle, actual, es_differences = compare_parsers(cases, live, ESReadClient(MockESAdapter()))
    positive = {"event": {"code": "302013"}, "network": {"transport": "tcp"}}
    negative = {"event": {"code": "000000"}, "network": {"transport": "udp"}}
    oracle.update(zip(CONTROL_IDS, (positive, negative), strict=True))
    actual.update(zip(CONTROL_IDS, (negative, positive), strict=True))
    result = runner.evaluate(rules_path=rules_path, expected_events=list(oracle.items()),
                             actual_events=list(actual.items()))
    sigma = evaluate_verdicts(result, rules, oracle, actual)
    passed = not es_differences and sigma["controls_passed"] and sigma["oracle_hits"] > 0 and not sigma["mismatches"]
    return {"status": "passed" if passed else "failed", "es": es_identity,
            "rsigma_version_observed": version, "rsigma_binary_sha256": sha256_prefixed(Path(binary).read_bytes()),
            "validated_rules": len(rules), "rules_sha256": sha256_prefixed(canonical_json_bytes(rules)), "corpus_sha256": corpus_sha,
            "cases": len(cases), "events": len(oracle) - 2, "es_mismatches": es_differences,
            "sigma": sigma}


def emit(report: dict[str, Any], path: Path | None) -> int:
    """Create a fresh witness. Existing reports cannot be overwritten by a failed retry."""
    report.update({"recorded_at": utc_now_iso(), "os": platform.system(), "machine": platform.machine()})
    raw = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if path is None:
        print(raw, end="")
    else:
        with path.open("x", encoding="utf-8") as stream:
            stream.write(raw)
    return {"passed": 0, "failed": 1, "unavailable": 2}[report["status"]]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    try:
        report = qualify(WorkbenchConfig.from_env())
    except Unavailable as exc:
        report = {"status": "unavailable", "reason": str(exc)}
    except (OSError, ValueError, KeyError, WorkbenchError, subprocess.SubprocessError) as exc:
        report = {"status": "unavailable", "reason": type(exc).__name__}
    return emit({"check": "parser_and_sigma_differential_v1", **report}, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
