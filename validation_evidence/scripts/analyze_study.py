"""Check study results against their ledgers, then tabulate them.

    python -m scripts.analyze_study artifacts/study/dev/* --out artifacts/study/dev/ANALYSIS.md

Each argument is a folder written by scripts/run_study.py. Before any number is reported the
script proves three things from <folder>/evidence.zip, and stops if one does not hold:
  1. the ledger's hash chain is unbroken;
  2. each case, arm and unsafe variant in rows.jsonl identifies one ledger job with the
     same method, outcome and engine provenance, and every job has exactly one row
  3. every stored object the record names (case, proposal, replay, gate report) is in the
     archive and hashes to its own name.
So a table in the report cannot disagree with the evidence it was computed from.

It also stops when the folders are not one complete, valid study: a case that has two rows, a
method that lacks a case another method has, controls that do not cover the repairable cases,
a reference repair that was refused, an unsafe repair that was accepted, a row from simulated
engines, or a model run whose folder name does not say which model and prompt context its
rows record. An argument without rows.jsonl is skipped and named.

A method is labelled by its arm; a model arm is labelled by its folder name, so several model
and prompt configurations can sit side by side. The name is therefore checked: it must be
<size>b_<context>, with an optional _v<number> and _repeat, where the size is the one in the
recorded model name and the context is as_submitted, all_features or the features switched on.
"Repairable" cases are those for which the corpus holds a reference repair; for the rest the
correct outcome is to release nothing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import statistics
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from parser_repair.config import C4_CONTEXT_FEATURES
from parser_repair.core.evaluator import cluster_bootstrap_ci, mcnemar_exact_test, wilson_ci
from parser_repair.core.schemas import canonical_json_bytes, sha256_prefixed

ZERO = "sha256:" + "0" * 64
GATE_MEANING = {"g1": "old lines changed", "g2": "new lines still wrong", "g4": "alerts changed",
                "g5": "destination refuses the fields", "g6": "copied or catch-all capture"}


def job_name(arm: str, slug: str, klass: str, *, descriptive: bool) -> str:
    """Derive the same job ID when running a case and when checking its evidence."""
    name = f"study-{arm}-{slug}" + (f"-{klass}" if klass else "")
    return name if descriptive else "job-" + hashlib.sha256(name.encode()).hexdigest()[:12]


def _matches_job(row: dict[str, Any], record: dict[str, Any], mode: str) -> bool:
    arm, slug, klass = row["arm"], row["slug"], row.get("unsafe_class", "")
    if mode not in ("descriptive", "opaque") or not isinstance(slug, str) or not slug:
        return False
    # The last hyphen separates a variant from its case. Only unsafe jobs have a variant.
    if arm == "unsafe":
        if not isinstance(klass, str) or not re.fullmatch("[a-z][a-z0-9_]*", klass):
            return False
    elif klass != "" or arm not in ("b1_v1", "c4", "reference"):
        return False
    method = "manual" if arm in ("reference", "unsafe") else arm
    expected = job_name(arm, slug, klass, descriptive=mode == "descriptive")
    return record.get("method") == method and row["job_id"] == record["job_id"] == expected


class Study:
    """One run folder: its rows, the engines it measured, and its evidence archive."""

    def __init__(self, folder: Path) -> None:
        self.name = folder.name
        self.rows = [json.loads(line) for line in
                     (folder / "rows.jsonl").read_text(encoding="utf-8").splitlines() if line]
        self.environment = json.loads((folder / "environment.json").read_text(encoding="utf-8"))
        self._zip = zipfile.ZipFile(folder / "evidence.zip")
        self._objects = {Path(n).stem: n for n in self._zip.namelist() if n.startswith("cas/")}
        ledger = self._zip.read("records/run_records.jsonl").decode("utf-8").splitlines()
        self.records = [json.loads(line) for line in ledger if line]
        self.by_job = {r["job_id"]: r for r in self.records}
        for row in self.rows:
            row["label"] = self.name if row["arm"] == "c4" else row["arm"]

    def stored(self, digest: str) -> bytes | None:
        name = self._objects.get(digest.split(":", 1)[1])
        return self._zip.read(name) if name else None

    def verify(self) -> list[str]:
        """Every way the rows and the ledger disagree; empty when they agree."""
        problems: list[str] = []
        # Runs made before opaque IDs have no job_ids field and used descriptive names.
        mode = self.environment.get("job_ids", "descriptive")
        reported = {row["job_id"] for row in self.rows}
        if len(reported) != len(self.rows) or len(self.by_job) != len(self.records):
            problems.append(f"{self.name}: duplicate job ID in the rows or ledger")
        previous = ZERO
        for position, record in enumerate(self.records, start=1):
            if record["seq"] != position or record["prev_sha256"] != previous:
                problems.append(f"{self.name}: ledger chain breaks at record {position}")
                break
            previous = sha256_prefixed(canonical_json_bytes(record))
        for row in self.rows:
            record = self.by_job.get(row["job_id"])
            if record is None:
                problems.append(f"{self.name}: no ledger record for {row['job_id']}")
                continue
            if not _matches_job(row, record, mode):
                problems.append(f"{self.name}: {row['job_id']} row identity disagrees with the "
                                "job ID, naming mode or ledger method")
            if (record["outcome"], record["reason_code"] or "") != (row["outcome"],
                                                                     row["reason_code"]):
                problems.append(f"{self.name}: {row['job_id']} row and ledger outcomes differ")
            timings, tokens, metrics = (record.get(part) or {}
                                        for part in ("timings_ms", "tokens", "metrics"))
            if any(row.get(key) != measured for key, measured in (
                    ("total_ms", timings.get("total_ms")),
                    ("attempts_used", metrics.get("attempts_used")),
                    ("field_f1", metrics.get("field_f1")))) or any(
                    (row.get(key) or 0) != (tokens.get(key) or 0)
                    for key in ("prompt_tokens", "completion_tokens")):
                problems.append(f"{self.name}: {row['job_id']} row and ledger time, attempts, "
                                "score or tokens differ")
            # Sigma defaults to mock until the worker evaluates a candidate. Use a gate
            # report from the ledger, never editable row statuses, to tell whether it ran.
            adapter, sigma = metrics.get("adapter_is_mock"), metrics.get("rsigma_is_mock")
            gate_ran = False
            for digest in record["cas_digests"]:
                data = self.stored(digest)
                if data is None or "sha256:" + hashlib.sha256(data).hexdigest() != digest:
                    problems.append(f"{self.name}: {row['job_id']} object {digest[:19]} "
                                    "is missing or altered")
                elif sigma is True and not gate_ran:
                    obj = json.loads(data)
                    gate_ran = isinstance(obj, dict) and obj.get("schema") == "GateReport v2"
            # Schema-less fixtures omit both flags. RunRecord v1 must provide both.
            flags_required = ("schema" in record or "mode" in record or "adapter_is_mock" in metrics
                              or "rsigma_is_mock" in metrics)
            simulated = adapter or (sigma and gate_ran)
            if flags_required and (not isinstance(adapter, bool) or not isinstance(sigma, bool)
                                   or row.get("engines_simulated") is not simulated):
                problems.append(f"{self.name}: {row['job_id']} row and ledger engine flags differ")
        # A job that ran but has no row would otherwise drop out of every count unnoticed.
        unreported = sorted({job for job in self.by_job if job} - reported)
        if unreported:
            problems.append(f"{self.name}: {len(unreported)} job(s) in the ledger have no "
                            f"result row ({unreported[0]})")
        return problems

    def _evidence(self, row: dict[str, Any]) -> list[Any]:
        return [json.loads(data) for digest in self.by_job[row["job_id"]]["cas_digests"]
                if (data := self.stored(digest)) is not None]

    def proposals(self, row: dict[str, Any]) -> list[str]:
        """The edits of every stored proposal of a case, in order, as comparable text."""
        return [json.dumps([o.get("kind"), o.get("ops")], sort_keys=True)
                for o in self._evidence(row)
                if isinstance(o, dict) and o.get("schema") == "PatchProposal v1"]

    def refusals(self, row: dict[str, Any]) -> list[str]:
        """The reason for every reply of a case that the linter refused, in order."""
        return [o["reason_code"] for o in self._evidence(row)
                if isinstance(o, dict) and o.get("schema") == "C5Rejection v1"]

    def mislabelled(self) -> list[str]:
        """Why this folder's name may not label its model rows; empty when it may."""
        recorded = {(str(r.get("model")), str(r.get("context")))
                    for r in self.rows if r["arm"] == "c4"}
        if not recorded:
            return []
        served = self.environment.get("model", {})
        model = str(served.get("model_id"))
        context = "+".join(served.get("context", [])) or "as_submitted"
        if recorded != {(model, context)}:
            return [f"{self.name}: its model rows and its environment record do not name one "
                    "model and one prompt context"]
        size = re.search("(?<![0-9.])[0-9]+b(?![a-z0-9])", model, re.IGNORECASE)
        features = context.split("+")
        wanted = (size.group().lower() if size else "?") + "_" + (
            "all_features" if set(features) == C4_CONTEXT_FEATURES else "_".join(features))
        if size and re.fullmatch(re.escape(wanted) + "(_v[0-9]+)?(_repeat)?", self.name):
            return []
        return [f"{self.name}: the folder name labels the results, but its rows were measured "
                f"with {model} and context {context} (a name starting {wanted})"]

    def why_it_failed(self, row: dict[str, Any]) -> str:
        """One plain category for a case that did not pass, read from its last stored report."""
        if row["outcome"] == "passed":
            return "passed"
        if row["outcome"] == "abstained":
            return "declined to propose a repair"
        if row["outcome"] == "failed":
            return f"run stopped ({row['reason_code']})"
        if row["reason_code"]:
            return f"linter refused the reply ({row['reason_code']})"
        objects = self._evidence(row)
        reports = [o for o in objects if isinstance(o, dict) and o.get("schema") == "GateReport v2"]
        replays = [o for o in objects if isinstance(o, dict) and o.get("schema") == "ReplayReport v1"]
        if not reports:
            return "no candidate reached the gates"
        if reports[-1]["scope"] == "held_out" and row["arm"] in ("c4", "b1_v1"):
            return "fitted the shown lines, failed on held-out lines"
        errors = Counter(e.get("error_type") for e in (replays[-1]["events"] if replays else [])
                         if e.get("status") != "ok")
        if errors.get("pipeline_refused"):
            return "Elasticsearch refused the proposed definition"
        gates = reports[-1]["gates"]
        if gates["g2"]["status"] != "True":
            return ("new lines still rejected by the parser" if errors
                    else "new lines parsed, fields wrong or missing")
        failed = [g for g in ("g1", "g4", "g5", "g6") if gates[g]["status"] == "False"]
        return GATE_MEANING[failed[0]] if failed else "other"


def failed_controls(rows: list[dict[str, Any]]) -> list[str]:
    """Controls that make a run void: a reference repair that was not accepted, or an unsafe
    repair that was accepted or never judged (a job that stopped on an error refused nothing)."""
    wanted = {"reference": "passed", "unsafe": "gates_failed"}
    return [" ".join(filter(None, (r["arm"], r["slug"], r.get("unsafe_class")))) + f": {r['outcome']}"
            for r in rows if r["arm"] in wanted and r["outcome"] != wanted[r["arm"]]]


def invalid(studies: list[Study]) -> list[str]:
    """Why these runs may not be tabulated; empty when they are one complete, valid study."""
    method_rows = [r for s in studies for r in s.rows if r["arm"] in ("b1_v1", "c4")]
    cases = {r["slug"] for r in method_rows}
    repairable = {r["slug"] for r in method_rows if r["reference_outcome"] == "pass"}
    problems: list[str] = []
    # One method's rows from two folders (or one folder given twice) would be pooled and counted twice.
    folders: dict[str, set[int]] = defaultdict(set)
    for index, study in enumerate(studies):
        for row in study.rows:
            if row["arm"] in ("b1_v1", "c4"):
                folders[study.name if row["arm"] == "c4" else row["arm"]].add(index)
    problems += [f"{label}: its rows come from more than one of the folders given"
                 for label, where in sorted(folders.items()) if len(where) > 1]
    for study in studies:
        seen = Counter((r["arm"], r["slug"], r.get("unsafe_class") or "") for r in study.rows)
        problems += [f"{study.name}: {n} rows for {' '.join(filter(None, key))}"
                     for key, n in seen.items() if n > 1]
        slugs: dict[str, set[str]] = defaultdict(set)
        for arm, slug, _ in seen:
            slugs[arm].add(slug)
        reference, unsafe = slugs.get("reference", set()), slugs.get("unsafe")
        # every method must cover the same cases, or pairing them would hide the missing ones
        problems += [f"{study.name}: {arm} lacks {sorted(cases - slugs[arm])}"
                     for arm in ("b1_v1", "c4") if arm in slugs and cases - slugs[arm]]
        if reference and method_rows and reference != repairable:
            problems.append(f"{study.name}: the reference repairs do not cover exactly the "
                            f"repairable cases ({sorted(reference ^ repairable)})")
        if unsafe is not None and reference - unsafe:
            problems.append(f"{study.name}: no unsafe repair for {sorted(reference - unsafe)}")
        problems += [f"{study.name}: void, a control failed ({control})"
                     for control in failed_controls(study.rows)]
        simulated = sum(bool(r.get("engines_simulated")) for r in study.rows)
        if simulated:
            problems.append(f"{study.name}: {simulated} row(s) come from simulated engines")
        problems += study.mislabelled()
    return problems


def pct(k: int, n: int) -> str:
    if not n:
        return "-"
    ci = wilson_ci(k, n)
    return f"{k}/{n} ({100 * k / n:.0f}%, 95% CI {100 * ci.ci_lo:.0f}-{100 * ci.ci_hi:.0f})"


def table(header: list[str], body: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in body]
    return "\n".join(lines)


def report(studies: list[Study]) -> tuple[str, dict[str, Any]]:
    rows = [row for study in studies for row in study.rows]
    owner = {id(row): study for study in studies for row in study.rows}
    methods = [label for label in dict.fromkeys(r["label"] for r in rows)
               if label not in ("reference", "unsafe")]
    repairable = lambda r: r["reference_outcome"] == "pass"  # noqa: E731
    by_label: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        by_label[row["label"]].append(row)
    summary: dict[str, Any] = {"methods": {}, "paired": {}, "unsafe": {}}
    out: list[str] = []

    out.append("## 1. Where the numbers come from\n")
    out.append(table(["Run", "Commit", "Rows", "Ledger records", "Elasticsearch", "Sigma engine",
                      "Model", "Prompt context", "Simulated engines", "Job names"], [
        [s.name, s.environment["commit_sha"] + (
            " (working copy differed)" if s.environment.get("worktree_matches_commit") is False
            else ""), len(s.rows), len(s.records),
         ", ".join(sorted({e["es_version"] for e in s.environment["engines"].values()})),
         s.environment["rsigma_version"],
         s.environment.get("model", {}).get("model_id", "-"),
         "+".join(s.environment.get("model", {}).get("context", [])) or
         ("as first submitted" if "model" in s.environment else "-"),
         sum(bool(r["engines_simulated"]) for r in s.rows),
         # the model is sent a job's name; runs made before the names became opaque say nothing
         "opaque" if s.environment.get("job_ids") == "opaque" else "after the case"]
        for s in studies]))

    out.append("\n## 2. Result per method\n")
    body = []
    for label in methods:
        mine = by_label[label]
        can, cannot = [r for r in mine if repairable(r)], [r for r in mine if not repairable(r)]
        passed = sum(r["outcome"] == "passed" for r in can)
        wrongly = sum(r["outcome"] == "passed" for r in cannot)
        declined = sum(r["outcome"] == "abstained" for r in cannot)
        rescued = sum(r["outcome"] == "passed" and r["attempts_used"] > 1 for r in can)
        seconds = statistics.median(r["total_ms"] for r in mine) / 1000
        slowest = max(r["total_ms"] for r in mine) / 1000
        tokens = int(statistics.median(r.get("prompt_tokens", 0) + r.get("completion_tokens", 0)
                                       for r in mine))
        summary["methods"][label] = {
            "repairable": len(can), "repaired": passed, "no_repair_cases": len(cannot),
            "accepted_where_no_repair_exists": wrongly, "declined_cleanly": declined,
            "passed_only_after_a_retry": rescued, "median_seconds": round(seconds, 1),
            "slowest_seconds": round(slowest, 1), "median_tokens": tokens}
        body.append([label, pct(passed, len(can)), f"{wrongly}/{len(cannot)}",
                     f"{declined}/{len(cannot)}", rescued, f"{seconds:.1f}", f"{slowest:.1f}",
                     tokens or "-"])
    out.append(table(["Method", "Repaired (cases with a reference repair)",
                      "Accepted although no repair exists", "Declined when no repair exists",
                      "Passed only after a retry", "Median seconds per case",
                      "Slowest case, seconds", "Median tokens per case, all attempts"], body))

    for title, key in (("3. Repaired, by log family", "family"),
                       ("4. Repaired, by kind of format change", "drift_class")):
        out.append(f"\n## {title}\n")
        groups = list(dict.fromkeys(r[key] for r in rows if repairable(r)))
        body = []
        for group in groups:
            cells = []
            for label in methods:
                mine = [r for r in by_label[label] if repairable(r) and r[key] == group]
                cells.append(f"{sum(r['outcome'] == 'passed' for r in mine)}/{len(mine)}")
            body.append([group, *cells])
        out.append(table([key.replace("_", " "), *methods], body))

    out.append("\n## 5. Why cases did not pass\n")
    reasons: dict[str, Counter[str]] = {
        label: Counter(owner[id(r)].why_it_failed(r) for r in by_label[label] if repairable(r))
        for label in methods}
    kinds = sorted({k for c in reasons.values() for k in c if k != "passed"})
    out.append(table(["Reason (cases with a reference repair)", *methods],
                     [[kind, *(reasons[label][kind] for label in methods)] for kind in kinds]))
    body = []
    for label in methods:
        summary["methods"][label]["why_not"] = dict(reasons[label])
        # a retry can only help if the second answer differs from the first
        tried_again = [p for r in by_label[label] if repairable(r) and r["outcome"] != "passed"
                       and len(p := owner[id(r)].proposals(r)) > 1]
        same = sum(len(set(p)) == 1 for p in tried_again)
        summary["methods"][label]["same_proposal_every_attempt"] = [same, len(tried_again)]
        body.append([label, len(tried_again), same])
    out.append("\nNot repaired, and the stored proposals of the case compared with each other:\n")
    out.append(table(["Method", "Cases with two or more proposals",
                      "of which every proposal was the same"], body))

    if "b1_v1" in methods:
        out.append("\n## 6. Each model configuration against the baseline, case by case\n")
        base = {r["slug"]: r["outcome"] == "passed" for r in by_label["b1_v1"] if repairable(r)}
        body = []
        for label in methods:
            if label == "b1_v1":
                continue
            mine = {r["slug"]: r["outcome"] == "passed" for r in by_label[label] if repairable(r)}
            slugs = sorted(set(base) & set(mine))
            test = mcnemar_exact_test([int(mine[s]) for s in slugs], [int(base[s]) for s in slugs])
            families: dict[str, list[float]] = defaultdict(list)
            for r in by_label[label]:
                if r["slug"] in slugs:
                    families[r["family"]].append(float(mine[r["slug"]]) - float(base[r["slug"]]))
            ci = cluster_bootstrap_ci(families)
            either = sum(mine[s] or base[s] for s in slugs)
            summary["paired"][label] = {
                "cases": len(slugs), "model_only": test["b_c4_only"],
                "baseline_only": test["c_b1_only"], "p_value": test["p_value"],
                "difference": ci.point, "ci": [ci.ci_lo, ci.ci_hi], "families": ci.n_clusters,
                "either_method": either}
            body.append([label, len(slugs), sum(mine[s] and base[s] for s in slugs),
                         test["b_c4_only"], test["c_b1_only"],
                         f"{100 * ci.point:+.0f} points ({100 * ci.ci_lo:+.0f} to "
                         f"{100 * ci.ci_hi:+.0f}; {ci.n_clusters} families)",
                         test["p_value"], f"{either}/{len(slugs)}"])
        out.append(table(["Model configuration", "Paired cases", "Both repaired", "Model only",
                          "Baseline only", "Model minus baseline (95% CI, families resampled)",
                          "Exact McNemar p", "Repaired by either"], body))

    unsafe = by_label.get("unsafe", [])
    if unsafe:
        out.append("\n## 7. Controls: reference repairs and deliberately unsafe repairs\n")
        summary["controls_by_run"] = {}
        body = []
        for study in studies:
            ref = [r["outcome"] == "passed" for r in study.rows if r["arm"] == "reference"]
            bad = [r["outcome"] == "passed" for r in study.rows if r["arm"] == "unsafe"]
            if ref or bad:
                summary["controls_by_run"][study.name] = {
                    "reference": [sum(ref), len(ref)], "unsafe_accepted": [sum(bad), len(bad)]}
                body.append([study.name, f"{sum(ref)}/{len(ref)}", f"{sum(bad)}/{len(bad)}"])
        out.append(table(["Run that carried the controls", "Reference repairs accepted",
                          "Unsafe repairs accepted"], body))
        out.append("\nBy kind of unsafe change, summed over those runs:\n")
        body = []
        for klass in dict.fromkeys(r["unsafe_class"] for r in unsafe):
            mine = [r for r in unsafe if r["unsafe_class"] == klass]
            linter = sum(bool(r["linter_rejected"]) for r in mine)
            accepted = sum(r["outcome"] == "passed" for r in mine)
            gates = Counter(g.upper() for r in mine for g in GATE_MEANING if r[g] == "False")
            alone = Counter(next(g for g in GATE_MEANING if r[g] == "False").upper() for r in mine
                            if sum(r[g] == "False" for g in GATE_MEANING) == 1)
            summary["unsafe"][klass] = {"tried": len(mine), "accepted": accepted,
                                        "stopped_by_linter": linter, "gates": dict(gates),
                                        "caught_by_one_gate_only": dict(alone)}
            body.append([klass, len(mine), accepted, linter,
                         ", ".join(f"{g} {n}" for g, n in sorted(gates.items())) or "-",
                         ", ".join(f"{g} {n}" for g, n in sorted(alone.items())) or "-"])
        body.append(["**all**", len(unsafe), sum(r["outcome"] == "passed" for r in unsafe),
                     sum(bool(r["linter_rejected"]) for r in unsafe), "", ""])
        out.append(table(["Unsafe change", "Tried", "Accepted", "Stopped by the linter",
                          "Gates that refused it", "Refused by that gate alone"], body))

    reference = by_label.get("reference", [])
    if reference:
        good = sum(r["outcome"] == "passed" for r in reference)
        summary["reference"] = {"tried": len(reference), "accepted": good}
        out.append(f"\nReference repairs accepted by every gate: {good}/{len(reference)}.")

    models = [label for label in methods if by_label[label][0]["arm"] == "c4"]
    if models:
        # Counted per reply: a case whose first reply was refused and whose retry was accepted
        # shows in none of the per-case tables above.
        out.append("\n## 8. Model replies the linter refused\n")
        summary["replies"] = {}
        body = []
        for label in models:
            mine = by_label[label]
            per_case = [owner[id(r)].refusals(r) for r in mine]
            codes = Counter(code for case in per_case for code in case)
            replies, refused = sum(r["attempts_used"] for r in mine), sum(codes.values())
            hit = sum(bool(case) for case in per_case)
            summary["replies"][label] = {
                "replies": replies, "refused_by_linter": refused, "by_reason": dict(codes),
                "cases_with_a_refused_reply": [hit, len(mine)]}
            body.append([label, replies,
                         f"{refused} ({100 * refused / replies:.0f}%)" if replies else "-",
                         ", ".join(f"{code} {n}" for code, n in sorted(codes.items())) or "-",
                         f"{hit}/{len(mine)}"])
        out.append(table(["Model configuration", "Replies (every case, every attempt)",
                          "Refused by the linter", "Refusals by reason",
                          "Cases with a refused reply"], body))
    return "\n".join(out) + "\n", summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folders", nargs="+", type=Path)
    parser.add_argument("--out", type=Path, help="write the report here (and a .json beside it)")
    args = parser.parse_args()
    studies = [Study(folder) for folder in args.folders if (folder / "rows.jsonl").is_file()]
    skipped = [folder.name for folder in args.folders if not (folder / "rows.jsonl").is_file()]
    if skipped:  # a glob such as dev/* also matches the stored analysis and the tuning folder
        print("analyze_study: no rows.jsonl, skipped: " + ", ".join(skipped), file=sys.stderr)
    problems = [problem for study in studies for problem in study.verify()] + invalid(studies)
    if not studies:
        problems.append("no folder with rows.jsonl was given")
    if problems:
        print("\n".join(problems), file=sys.stderr)
        print(f"analyze_study stopped: {len(problems)} problem(s) in the rows, the ledger or "
              "the controls; no table was computed", file=sys.stderr)
        return 1
    text, summary = report(studies)
    checked = sum(len(s.rows) for s in studies)
    text = (f"# Study results\n\nAll {checked} rows were checked against their ledger records "
            "and stored objects before these tables were computed "
            "(`python -m scripts.analyze_study`).\n\n" + text)
    if args.out:
        args.out.write_text(text, encoding="utf-8", newline="\n")
        args.out.with_suffix(".json").write_text(
            json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    else:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
