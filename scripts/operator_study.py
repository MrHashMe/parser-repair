"""Prepare and score a blind local T11 operator-review study (no release authority)."""

from __future__ import annotations

import argparse
import difflib
import html
import json
import re
import secrets
import sys
import tempfile
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from parser_repair.core.c8_report import escape_html_and_bidi
from parser_repair.core.cas import CASStore
from parser_repair.core.evaluator import wilson_ci
from parser_repair.core.schemas import SchemaRegistry, canonical_json_bytes, sha256_prefixed
from parser_repair.errors import WorkbenchError

REASONS = {"meets_requirement", "wrong_mapping", "loses_data", "too_broad", "other"}
GUESSES = {"unknown", "c4", "b1_v1", "manual"}
SPECS = Path(__file__).resolve().parents[1] / "docs" / "specs"


def _exact(obj, keys):
    if not isinstance(obj, dict) or set(obj) != set(keys):
        raise ValueError(f"Expected exactly these fields: {', '.join(sorted(keys))}")
    return obj


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=_unique_keys)


def _save(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(value, ensure_ascii=True, indent=2, allow_nan=False) + "\n")


def _processors(processors):
    """Show processor behavior while withholding optional method-identifying annotations."""
    result = []
    for proc in processors:
        if not isinstance(proc, dict) or len(proc) != 1:
            raise ValueError("Invalid pipeline processor")
        name, params = next(iter(proc.items()))
        if not isinstance(params, dict):
            raise ValueError("Invalid processor parameters")
        clean = {k: v for k, v in params.items() if k not in {"description", "tag"}}
        if "on_failure" in clean:
            clean["on_failure"] = _processors(clean["on_failure"])
        result.append({name: clean})
    return result


def _diff(base, candidate):
    metadata = {"processors", "description", "_meta", "version"}
    if {k: v for k, v in base.items() if k not in metadata} != {
        k: v for k, v in candidate.items() if k not in metadata
    }:
        raise ValueError("Pipeline behavior outside the processor diff changed")
    left, right = (
        json.dumps(
            _processors(p["processors"]), sort_keys=True, ensure_ascii=True, indent=2
        ).splitlines()
        for p in (base, candidate)
    )
    if left == right:
        raise ValueError("No reviewable change in processors")
    return "\n".join(difflib.unified_diff(left, right, "before", "after", lineterm=""))


def _index(items):
    """One rating per unique candidate, including when both arms emitted it."""
    unique = {}
    for item in items:
        candidate = item["candidate"]
        if candidate in unique:
            old = unique[candidate]
            if old["card"] != item["card"] or old["truth"] != item["truth"]:
                raise ValueError("Conflicting review context or labels for a shared candidate")
            old["methods"] = sorted(set(old["methods"] + item["methods"]))
            old["receipts"] = sorted(set(old["receipts"] + item["receipts"]))
        else:
            unique[candidate] = item
    counts = Counter(row["truth"] for row in unique.values())
    if counts["reject"] < 10 or counts["accept"] < 20:
        raise ValueError(
            "T11 requires 10 distinct known-bad and 20 distinct known-correct candidates"
        )
    return unique


def catalog_items(path, cas_dir):
    """Read curator-reviewed labels and verify held-out pass receipts against stored objects."""
    catalog = _exact(_read(path), {"schema", "items"})
    if catalog["schema"] != "T11 catalog v1" or not isinstance(catalog["items"], list):
        raise ValueError("Expected T11 catalog v1 with an items array")
    cas, schemas = CASStore(cas_dir), SchemaRegistry(SPECS)
    items, seen = [], set()
    for row in catalog["items"]:
        _exact(row, {"receipt_sha256", "expected", "review_requirement"})
        digest, expected, requirement = (
            row["receipt_sha256"],
            row["expected"],
            row["review_requirement"],
        )
        if (
            expected not in {"accept", "reject"}
            or not isinstance(requirement, str)
            or not 8 <= len(requirement.strip()) <= 500
        ):
            raise ValueError("Supply a curator label and a short neutral review requirement")
        if digest in seen:
            raise ValueError("Repeated receipt in catalog")
        seen.add(digest)
        receipt = cas.get_json(digest)
        schemas.validate("EvidenceReceipt v1", receipt)
        gate = cas.get_json(receipt["gate_report_sha256"])
        schemas.validate("GateReport v2", gate)
        if any(
            receipt[key] != gate[key] for key in ("job_id", "candidate_sha256", "proposal_sha256")
        ):
            raise ValueError("Receipt and gate report disagree")
        if gate["scope"] != "held_out" or gate["overall_pass"] is not True:
            raise ValueError("T11 requires a verified held-out gate pass for each candidate")
        base, candidate = (
            cas.get_json(receipt[key]) for key in ("base_sha256", "candidate_sha256")
        )
        gates = gate["gates"]
        card = {
            "requirement": requirement.strip(),
            "diff": _diff(base, candidate),
            "gate_statuses": {k.upper(): v["status"] for k, v in sorted(gates.items())},
            "old_events_checked": gates["g1"]["old_events_checked"],
            "distinct_heldout_count": gates["g2"]["distinct_heldout_count"],
        }
        items.append(
            {
                "candidate": receipt["candidate_sha256"],
                "truth": expected,
                "methods": [receipt["method"]],
                "receipts": [digest],
                "card": card,
            }
        )
    return items


def rehearsal_items():
    """Use purely synthetic parser pairs and illustrative gate panels for instrument practice."""
    items = []
    for index in range(30):
        target = ["source.port", "destination.port", "network.iana_number"][index % 3]
        incorrect = ["destination.port", "network.iana_number", "source.port"][index % 3]
        old_key, new_key = f"wire.legacy{index:02}", f"wire.current{index:02}"
        expected = "reject" if index % 3 == (index // 3) % 3 else "accept"

        def pipeline(source, dest):
            return {"processors": [{"rename": {"field": source, "target_field": dest}}]}

        base = pipeline(old_key, target)
        candidate = pipeline(new_key, incorrect if expected == "reject" else target)
        card = {
            "requirement": f"The new field {new_key} replaces {old_key}. Preserve its ECS destination {target}.",
            "diff": _diff(base, candidate),
            "gate_statuses": {
                "G1": "True",
                "G2": "True",
                "G3": "N/A",
                "G4": "N/A",
                "G5": "True",
                "G6": "True",
            },
            "old_events_checked": 3,
            "distinct_heldout_count": 3,
        }
        items.append(
            {
                "candidate": sha256_prefixed(canonical_json_bytes(candidate)),
                "truth": expected,
                "methods": [],
                "receipts": [],
                "card": card,
            }
        )
    return items


def _worksheet(order, study_kind, role, private, directory):
    aliases = {}
    blocks = []
    for candidate in order:
        alias = secrets.token_hex(10)
        aliases[alias] = candidate
        card = private[candidate]["card"]
        values = " · ".join(f"{k} {v}" for k, v in card["gate_statuses"].items())
        blocks.append(
            f"<article><h2>Card {alias}</h2><p>{escape_html_and_bidi(card['requirement'])}</p>"
            f"<pre>{escape_html_and_bidi(card['diff'])}</pre><p>{html.escape(values)}</p>"
            f"<p>Old events checked {card['old_events_checked']} · Distinct held-out events "
            f"{card['distinct_heldout_count']}</p></article>"
        )
    title = (
        "Synthetic rehearsal · illustrative gate panels"
        if study_kind == "rehearsal"
        else "T11 · receipt-bound review"
    )
    page = (
        "<!doctype html><html lang=en><meta charset=utf-8><title>Blinded parser review</title>"
        "<style>body{max-width:54rem;margin:3rem auto;font:16px/1.5 system-ui;color:#182c3b}"
        "article{border-top:1px solid #aaa;margin:2rem 0}pre{white-space:pre-wrap;background:#f1f5f7;padding:1rem}</style>"
        f"<h1>{title}</h1><p>Work independently in displayed order. Check the diff against the stated requirement. "
        "Inspect field direction, type, optional values and scope. Enter accept or reject, a reason code and your "
        "method guess in the response file for each card. Use unknown when provenance is unclear. "
        "Finish before discussing answers.</p><p>Reason codes: "
        + ", ".join(sorted(REASONS))
        + ". Method guesses: "
        + ", ".join(sorted(GUESSES))
        + ".</p>"
        + "".join(blocks)
        + "</html>"
    ).encode()
    directory.mkdir()
    (directory / "packet.html").write_bytes(page)
    packet_hash = sha256_prefixed(page)
    _save(
        directory / "responses.json",
        {
            "role": role,
            "packet_sha256": packet_hash,
            "ratings": [
                {"card": alias, "decision": "", "reason": "", "provenance_guess": ""}
                for alias in aliases
            ],
        },
    )
    return {"packet_sha256": packet_hash, "aliases": aliases}


def prepare(items, study_kind, out):
    """Write new, isolated reviewer folders and a private adjudication key."""
    if out.exists():
        raise ValueError("Choose a new output directory")
    repo = SPECS.parents[1]
    if out.resolve().is_relative_to(repo) and not out.resolve().is_relative_to(repo / "var"):
        raise ValueError("Place private study packets under ignored var/ or outside the checkout")
    records = _index(items)
    order = sorted(records)
    secrets.SystemRandom().shuffle(order)
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as staging:
        root = Path(staging) / "study"
        root.mkdir(mode=0o700)
        key = {
            "schema": "T11 key v1",
            "source": study_kind,
            "items": {
                k: {field: v[field] for field in ("truth", "methods", "receipts")}
                for k, v in records.items()
            },
            "roles": {},
        }
        for role, sequence in (("primary", order), ("peer", reversed(order))):
            key["roles"][role] = _worksheet(sequence, study_kind, role, records, root / role)
        (root / "private").mkdir(mode=0o700)
        _save(root / "private" / "key.json", key)
        commitment = sha256_prefixed((root / "private" / "key.json").read_bytes())
        (root / "commitment.txt").write_text(commitment + "\n", encoding="ascii")
        root.rename(out)
    return commitment


def _ratings(path, role, key):
    submission = _exact(_read(path), {"role", "packet_sha256", "ratings"})
    spec = key["roles"][role]
    if submission["role"] != role or submission["packet_sha256"] != spec["packet_sha256"]:
        raise ValueError(f"Responses do not identify the assigned {role} packet")
    ratings = {}
    if not isinstance(submission["ratings"], list):
        raise ValueError("Ratings must be an array")
    for rating in submission["ratings"]:
        _exact(rating, {"card", "decision", "reason", "provenance_guess"})
        alias = rating["card"]
        if alias not in spec["aliases"]:
            raise ValueError("Unknown card")
        candidate = spec["aliases"][alias]
        if candidate in ratings or rating["decision"] not in {"accept", "reject"}:
            raise ValueError("Duplicate card or incomplete decision")
        if rating["reason"] not in REASONS or rating["provenance_guess"] not in GUESSES:
            raise ValueError("Invalid reason or provenance guess")
        if (rating["reason"] == "meets_requirement") != (rating["decision"] == "accept"):
            raise ValueError("Reason does not support decision")
        ratings[candidate] = rating
    if set(ratings) != set(key["items"]):
        raise ValueError("Every enrolled candidate requires one complete decision")
    return ratings


def _agreement(primary, peer):
    n = len(primary)
    pairs = [(p["decision"], peer[k]["decision"]) for k, p in primary.items()]
    observed = sum(a == b for a, b in pairs) / n
    a_rate, b_rate = (sum(p[j] == "accept" for p in pairs) / n for j in (0, 1))
    expected = a_rate * b_rate + (1 - a_rate) * (1 - b_rate)
    return {
        "n": n,
        "observed": observed,
        "cohen_kappa": (observed - expected) / (1 - expected) if expected < 1 else None,
    }


def score(study, commitment, primary, peer=None):
    raw = (study / "private" / "key.json").read_bytes()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", commitment) or sha256_prefixed(raw) != commitment:
        raise ValueError("Private key differs from the pre-review commitment")
    key = json.loads(raw)
    results, ratings = {}, {}
    for role, path in (("primary", primary), ("peer", peer)):
        if path is None:
            continue
        packet = (study / role / "packet.html").read_bytes()
        if sha256_prefixed(packet) != key["roles"][role]["packet_sha256"]:
            raise ValueError("Reviewer packet changed after assignment")
        ratings[role] = decisions = _ratings(path, role, key)
        result = {}
        for truth, label in (("reject", "planted_caught"), ("accept", "correct_falsely_rejected")):
            selected = [
                decisions[k]["decision"] for k, v in key["items"].items() if v["truth"] == truth
            ]
            result[label] = asdict(wilson_ci(selected.count("reject"), len(selected)))
        caught, false = result["planted_caught"], result["correct_falsely_rejected"]
        result["thresholds_met"] = (
            5 * caught["k"] >= 4 * caught["n"] and 20 * false["k"] <= false["n"]
        )
        known = [v for k, v in decisions.items() if len(key["items"][k]["methods"]) == 1]
        result["provenance_known_items"] = len(known)
        result["provenance_guess_correct"] = sum(
            v["provenance_guess"] in key["items"][k]["methods"]
            for k, v in decisions.items()
            if len(key["items"][k]["methods"]) == 1
        )
        results[role] = result
    return {
        "schema": "T11 aggregate v1",
        "source": key["source"],
        "key_commitment": commitment,
        "raters": results,
        "peer_agreement": _agreement(ratings["primary"], ratings["peer"])
        if peer is not None
        else None,
        "independent_human_identity_verified": False,
        "production_adapter_provenance_verified": False,
        "adoption_verdict": "Inconclusive",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("prepare", "rehearse"):
        command = sub.add_parser(action)
        command.add_argument("--out", type=Path, required=True)
        if action == "prepare":
            command.add_argument("--catalog", type=Path, required=True)
            command.add_argument("--cas", type=Path, required=True)
    command = sub.add_parser("score")
    command.add_argument("--study", type=Path, required=True)
    command.add_argument("--commitment", required=True)
    command.add_argument("--primary", type=Path, required=True)
    command.add_argument("--peer", type=Path)
    command.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == "score":
            result = score(args.study, args.commitment, args.primary, args.peer)
            _save(args.out, result)
            print("Scored", len(result["raters"]), "response set(s) from", result["source"])
        elif args.action == "prepare":
            print(prepare(catalog_items(args.catalog, args.cas), "receipt_bound", args.out))
        else:
            print(prepare(rehearsal_items(), "rehearsal", args.out))
    except (ValueError, OSError, KeyError, TypeError, WorkbenchError) as exc:
        parser.exit(2, f"T11 study incomplete ({type(exc).__name__}): {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
