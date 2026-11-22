"""Layer 1 Sigma detection evaluator (live `rsigma 0.23.0` CLI + real offline YAML engine).

Evaluates multi-document YAML Sigma rules against ECS JSON documents for Gate G4.
When the `rsigma` binary is installed on PATH, delegates to it (`is_mock=False`);
otherwise runs a full deterministic Python Sigma matcher (`is_mock=True`,
emitting `rsigma_version="0.23.0"` for `GateReport v2` conformance and flagging
transparency cleanly via `SigmaEvalResult.is_mock`).
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from parser_repair import RSIGMA_SCHEMA_VERSION

_COND_TOKEN_RE = re.compile(
    r"\s*(\(|\)|\b(?:and|or|not|of|them|all)\b|\b\d+\b|[A-Za-z_][A-Za-z0-9_*?-]*)"
)


@dataclass(frozen=True)
class SigmaEvalResult:
    """Exact G4 Sigma evaluation output conforming to GateReport v2.gates.g4."""

    rsigma_version: str
    is_mock: bool
    rules_evaluated: int
    lost_alerts: int
    added_alerts: int
    engine_errors: int
    vacuous: bool
    per_event_verdicts: list[dict[str, Any]]


def _lookup_field(doc: dict[str, Any], field_path: str) -> tuple[bool, Any]:
    """Resolve dotted ECS field path (or literal dotted root key) in doc."""
    if field_path in doc:
        return True, doc[field_path]
    parts = field_path.split(".")
    cur: Any = doc
    for part in parts:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _wildcard_to_regex(pattern: str) -> str:
    """Convert Sigma wildcard pattern (`*` and `?`) to anchored regex."""
    out: list[str] = ["^"]
    idx = 0
    while idx < len(pattern):
        ch = pattern[idx]
        if ch == "\\" and idx + 1 < len(pattern):
            out.append(re.escape(pattern[idx + 1]))
            idx += 2
            continue
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
        idx += 1
    out.append("$")
    return "".join(out)


def _match_single_value(
    actual: Any,
    expected: Any,
    modifiers: list[str],
) -> bool:
    """Match a single concrete event value against a single Sigma expected pattern."""
    if isinstance(actual, list):
        return any(_match_single_value(item, expected, modifiers) for item in actual)

    if expected is None:
        return actual is None
    if actual is None:
        return False

    cased = "cased" in modifiers

    if "cidr" in modifiers:
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        try:
            addr = ipaddress.ip_address(actual.strip())
            net = ipaddress.ip_network(expected.strip(), strict=False)
        except ValueError:
            return False
        return addr in net

    if "re" in modifiers:
        if not isinstance(expected, str):
            return False
        flags = 0 if cased else re.IGNORECASE
        return re.search(expected, str(actual), flags=flags) is not None

    if "contains" in modifiers or "startswith" in modifiers or "endswith" in modifiers:
        s_act = str(actual)
        s_exp = str(expected)
        if not cased:
            s_act = s_act.lower()
            s_exp = s_exp.lower()
        if "contains" in modifiers:
            return s_exp in s_act
        if "startswith" in modifiers:
            return s_act.startswith(s_exp)
        return s_act.endswith(s_exp)

    # Strict boolean vs integer separation (True != 1 in JSON/ECS!)
    if isinstance(expected, bool) or isinstance(actual, bool):
        return type(actual) is type(expected) and actual == expected

    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        return actual == expected

    if isinstance(expected, str) and isinstance(actual, str):
        if "*" in expected or "?" in expected:
            flags = 0 if cased else re.IGNORECASE
            return re.search(_wildcard_to_regex(expected), actual, flags=flags) is not None
        return actual == expected if cased else actual.lower() == expected.lower()

    return False


def _match_field_predicate(
    doc: dict[str, Any],
    field_spec: str,
    expected: Any,
) -> bool:
    """Evaluate one `field[|mod1|mod2]: value_or_list` entry in a Sigma selection."""
    parts = field_spec.split("|")
    field_path = parts[0]
    modifiers = [m.lower() for m in parts[1:]]

    found, actual = _lookup_field(doc, field_path)

    if "exists" in modifiers:
        want_exists = bool(expected)
        return (found and actual is not None) if want_exists else (not found or actual is None)

    if expected is None:
        return (not found) or (actual is None)

    if not found:
        return False

    require_all = "all" in modifiers
    if isinstance(expected, list):
        if not expected:
            return False
        if require_all:
            return all(_match_single_value(actual, item, modifiers) for item in expected)
        return any(_match_single_value(actual, item, modifiers) for item in expected)

    return _match_single_value(actual, expected, modifiers)


def _eval_selection_block(doc: dict[str, Any], block: Any) -> bool:
    """Evaluate a named Sigma detection block (dict = AND, list = OR)."""
    if isinstance(block, dict):
        return all(_match_field_predicate(doc, str(k), v) for k, v in block.items())
    if isinstance(block, list):
        # Keyword list or list of sub-selection maps -> OR across entries
        for item in block:
            if isinstance(item, dict):
                if _eval_selection_block(doc, item):
                    return True
            else:
                # Bare keyword list matches anywhere across doc string values
                needle = str(item).lower()
                if needle in json.dumps(doc, ensure_ascii=False).lower():
                    return True
        return False
    return False


class _ConditionParser:
    """Recursive-descent boolean parser for Sigma `condition:` expressions (zero eval)."""

    def __init__(self, tokens: list[str], results: dict[str, bool]) -> None:
        self._tokens = tokens
        self._results = results
        self._pos = 0

    def _peek(self) -> str | None:
        if self._pos < len(self._tokens):
            return self._tokens[self._pos]
        return None

    def _consume(self) -> str:
        tok = self._tokens[self._pos]
        self._pos += 1
        return tok

    def parse(self) -> bool:
        val = self._parse_or()
        if self._pos != len(self._tokens):
            raise ValueError(f"Unexpected trailing Sigma condition token: {self._tokens[self._pos]!r}")
        return val

    def _parse_or(self) -> bool:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok.lower() == "or":
            self._consume()
            right = self._parse_and()
            left = left or right
        return left

    def _parse_and(self) -> bool:
        left = self._parse_not()
        while (tok := self._peek()) is not None and tok.lower() == "and":
            self._consume()
            right = self._parse_not()
            left = left and right
        return left

    def _parse_not(self) -> bool:
        tok = self._peek()
        if tok is not None and tok.lower() == "not":
            self._consume()
            return not self._parse_not()
        return self._parse_primary()

    def _parse_primary(self) -> bool:
        tok = self._peek()
        if tok is None:
            raise ValueError("Unexpected end of Sigma condition expression")
        if tok == "(":
            self._consume()
            val = self._parse_or()
            if self._peek() != ")":
                raise ValueError("Missing closing ')' in Sigma condition")
            self._consume()
            return val

        # Quantifiers: `1 of them`, `all of them`, `1 of selection*`, `all of filter_*`
        low = tok.lower()
        if (
            (low == "all" or low.isdigit())
            and self._pos + 2 < len(self._tokens)
            and self._tokens[self._pos + 1].lower() == "of"
        ):
            quant = self._consume().lower()
            self._consume()  # "of"
            target_pat = self._consume()
            matched_keys = (
                list(self._results.keys())
                if target_pat.lower() == "them"
                else [k for k in self._results if fnmatch.fnmatchcase(k, target_pat)]
            )
            matched_vals = [self._results[k] for k in matched_keys]
            if quant == "all":
                return bool(matched_vals) and all(matched_vals)
            threshold = int(quant)
            return sum(1 for v in matched_vals if v) >= threshold

        ident = self._consume()
        if ident not in self._results:
            raise ValueError(f"Unknown Sigma detection identifier: {ident!r}")
        return self._results[ident]


def evaluate_sigma_rule(rule: dict[str, Any], doc: dict[str, Any]) -> bool:
    """Evaluate a single parsed Sigma rule dict against a single ECS document."""
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise ValueError("Sigma rule missing detection mapping")
    condition = detection.get("condition")
    if not isinstance(condition, str) or not condition.strip():
        raise ValueError("Sigma rule missing condition string")

    sel_results: dict[str, bool] = {}
    for key, block in detection.items():
        if key == "condition":
            continue
        sel_results[str(key)] = _eval_selection_block(doc, block)

    tokens = _COND_TOKEN_RE.findall(condition)
    if not tokens:
        raise ValueError(f"Empty/unparseable Sigma condition: {condition!r}")
    return _ConditionParser(tokens, sel_results).parse()


class RSigmaRunner:
    """Sigma G4 rule evaluator with transparent live `rsigma` CLI / offline engine dispatch."""

    def __init__(self, rsigma_bin: str = "rsigma") -> None:
        self._rsigma_bin = rsigma_bin

    def load_rules(self, rules_path: Path) -> list[dict[str, Any]]:
        """Parse multi-document YAML Sigma rules using strictly yaml.safe_load_all."""
        raw_text = Path(rules_path).read_text(encoding="utf-8")
        rules: list[dict[str, Any]] = []
        for doc in yaml.safe_load_all(raw_text):
            if isinstance(doc, dict) and "detection" in doc:
                rules.append(doc)
        return rules

    def _run_live_rsigma(
        self,
        resolved_bin: str,
        rules_path: Path,
        events: list[tuple[str, dict[str, Any]]],
    ) -> dict[str, set[str]]:
        """Execute live rsigma CLI binary and return {event_id: set(matched_rule_ids)}."""
        hits_by_event: dict[str, set[str]] = {eid: set() for eid, _ in events}
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".jsonl",
            encoding="utf-8",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            for eid, doc in events:
                payload = dict(doc)
                payload["_workbench_event_id"] = eid
                tmp.write(json.dumps(payload, ensure_ascii=False) + "\n")
        try:
            proc = subprocess.run(  # noqa: S603
                [
                    resolved_bin,
                    "eval",
                    "-r",
                    str(rules_path),
                    "-f",
                    "json",
                    str(tmp_path),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30.0,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"rsigma exited with rc={proc.returncode}")
            for line in proc.stdout.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                rec = json.loads(stripped)
                if not isinstance(rec, dict):
                    continue
                eid = str(rec.get("_workbench_event_id") or rec.get("event_id") or "")
                rule_id = str(rec.get("rule_id") or rec.get("id") or "")
                if eid in hits_by_event and rule_id:
                    hits_by_event[eid].add(rule_id)
            return hits_by_event
        finally:
            tmp_path.unlink(missing_ok=True)

    def evaluate(
        self,
        *,
        rules_path: Path,
        expected_events: list[tuple[str, dict[str, Any]]],
        actual_events: list[tuple[str, dict[str, Any]]],
    ) -> SigmaEvalResult:
        """Compare Sigma alerts event-by-event and rule-by-rule across expected vs. actual."""
        rules = self.load_rules(rules_path)
        rules_evaluated = len(rules)
        resolved_bin = shutil.which(self._rsigma_bin)

        exp_map = {eid: doc for eid, doc in expected_events}
        act_map = {eid: doc for eid, doc in actual_events}
        ordered_ids: list[str] = [eid for eid, _ in expected_events]
        for eid, _ in actual_events:
            if eid not in exp_map:
                ordered_ids.append(eid)

        lost_alerts = 0
        added_alerts = 0
        engine_errors = 0
        per_event_verdicts: list[dict[str, Any]] = []

        if resolved_bin is not None:
            is_mock = False
            try:
                exp_hits = self._run_live_rsigma(resolved_bin, rules_path, expected_events)
                act_hits = self._run_live_rsigma(resolved_bin, rules_path, actual_events)
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                return SigmaEvalResult(
                    rsigma_version=RSIGMA_SCHEMA_VERSION,
                    is_mock=False,
                    rules_evaluated=rules_evaluated,
                    lost_alerts=0,
                    added_alerts=0,
                    engine_errors=1,
                    vacuous=False,
                    per_event_verdicts=[],
                )
            for eid in ordered_ids:
                for idx, rule in enumerate(rules):
                    rid = str(rule.get("id") or rule.get("title") or f"rule-{idx + 1}")
                    exp_alert = rid in exp_hits.get(eid, set())
                    act_alert = rid in act_hits.get(eid, set())
                    matched = exp_alert == act_alert
                    if exp_alert and not act_alert:
                        lost_alerts += 1
                    elif not exp_alert and act_alert:
                        added_alerts += 1
                    per_event_verdicts.append(
                        {
                            "event_id": eid,
                            "rule_id": rid,
                            "expected_alert": exp_alert,
                            "actual_alert": act_alert,
                            "match": matched,
                        }
                    )
        else:
            is_mock = True
            for eid in ordered_ids:
                exp_doc = exp_map.get(eid, {})
                act_doc = act_map.get(eid, {})
                for idx, rule in enumerate(rules):
                    rid = str(rule.get("id") or rule.get("title") or f"rule-{idx + 1}")
                    try:
                        exp_alert = evaluate_sigma_rule(rule, exp_doc)
                        act_alert = evaluate_sigma_rule(rule, act_doc)
                    except (ValueError, re.error):
                        engine_errors += 1
                        continue
                    matched = exp_alert == act_alert
                    if exp_alert and not act_alert:
                        lost_alerts += 1
                    elif not exp_alert and act_alert:
                        added_alerts += 1
                    per_event_verdicts.append(
                        {
                            "event_id": eid,
                            "rule_id": rid,
                            "expected_alert": exp_alert,
                            "actual_alert": act_alert,
                            "match": matched,
                        }
                    )

        vacuous = (rules_evaluated >= 1) and not any(
            v["expected_alert"] or v["actual_alert"] for v in per_event_verdicts
        )

        return SigmaEvalResult(
            rsigma_version=RSIGMA_SCHEMA_VERSION,
            is_mock=is_mock,
            rules_evaluated=rules_evaluated,
            lost_alerts=lost_alerts,
            added_alerts=added_alerts,
            engine_errors=engine_errors,
            vacuous=vacuous,
            per_event_verdicts=per_event_verdicts,
        )
