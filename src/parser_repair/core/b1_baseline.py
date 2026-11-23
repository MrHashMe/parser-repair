"""Layer 2 fast-fail 3-tier deterministic bounded-search baseline (`B1 v1`).

Operates strictly on visible `RepairCase v1` inputs (`pipeline_excerpt`,
`suspects`, `shown_failing`, `shown_passing`, `hints`) and NEVER inspects
`bundle.heldout_lines` during candidate generation or Tier A/B/C search.
"""

from __future__ import annotations

import copy
import re
import time
from dataclasses import dataclass
from typing import Any

from parser_repair.config import WorkbenchConfig
from parser_repair.core.c5_linter import C5LintResult, lint_raw_reply
from parser_repair.core.c6_c7_gates import (
    CaseBundleLike,
    _flatten_leaf_fields,
    _json_value_equal,
    check_g6_static,
    evaluate_candidate,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import SchemaRegistry, canonical_json_bytes

_PRESERVED_METADATA_KEYS: frozenset[str] = frozenset(
    {"if", "on_failure", "ignore_failure", "tag", "description"}
)
_CISCO_PREFIX_RE = re.compile(r"%([A-Z0-9_]{2,12})-")
_GROK_FIELD_RE = re.compile(
    r"%\{(?P<macro>[A-Z0-9_]+):(?P<field>[a-zA-Z0-9_.-]+)(?::(?P<ctype>[a-z]+))?\}"
)
_IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
)
_DISSECT_TOKEN_RE = re.compile(r"%\{([^}]*)\}")


@dataclass(frozen=True)
class B1SearchResult:
    """Outcome of bounded fast-fail deterministic B1 v1 search."""

    lint_result: C5LintResult
    evaluations_used: int
    elapsed_ms: float


def _pointer_index(pointer: str) -> int:
    try:
        return int(pointer.rsplit("/", 1)[-1])
    except ValueError:
        return 0


def _build_kv_char_class(existing_pattern: str, extra_delim: str) -> str:
    """Build a safe single regex character class `[...]` combining `existing_pattern` and `extra_delim`.

    Escapes `\\`, `]`, `[`, `^`, and `&` inside the character class and places any literal
    `-` strictly at the end so accidental ranges (e.g. `[ -;]` spanning `0x20..0x3B`) can
    never be formed.
    """
    inner = existing_pattern
    if len(inner) >= 2 and inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1]

    raw_tokens: list[str] = []
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch == "\\" and i + 1 < len(inner):
            nxt = inner[i + 1]
            if nxt in ("\\", "]", "[", "-", "^", "|", ".", "*", "+", "?", "(", ")", "{", "}", " ", "\t", "&"):
                raw_tokens.append(nxt)
            else:
                raw_tokens.append(inner[i : i + 2])
            i += 2
        else:
            raw_tokens.append(ch)
            i += 1
    raw_tokens.append(extra_delim)

    has_dash = False
    ordered_tokens: list[str] = []
    seen: set[str] = set()
    for tok in raw_tokens:
        if tok == "-":
            has_dash = True
            continue
        if tok not in seen:
            seen.add(tok)
            ordered_tokens.append(tok)

    rendered: list[str] = []
    for tok in ordered_tokens:
        if len(tok) == 2 and tok.startswith("\\"):
            rendered.append(tok)
        elif tok in ("\\", "]", "[", "^", "&"):
            rendered.append("\\" + tok)
        else:
            rendered.append(tok)
    if has_dash:
        rendered.append("-")
    return "[" + "".join(rendered) + "]"


def _strip_metadata(proc: dict[str, Any]) -> dict[str, Any]:
    """Return a deep copy of a single-key processor with preserved metadata keys stripped."""
    cleaned = copy.deepcopy(proc)
    if len(cleaned) != 1:
        return cleaned
    proc_type, params = next(iter(cleaned.items()))
    if isinstance(params, dict):
        for key in _PRESERVED_METADATA_KEYS:
            params.pop(key, None)
        cleaned[proc_type] = params
    return cleaned


def _infer_dissect_pattern(
    old_pattern: str,
    sample_text: str,
    expected_flat: dict[str, Any],
) -> str | None:
    """Synthesize a delimiter-updated dissect pattern from visible expected values."""
    tokens = _DISSECT_TOKEN_RE.findall(old_pattern)
    keys = [
        tok.lstrip("+").rstrip("->").split("/")[0]
        for tok in tokens
        if tok and not tok.startswith("?")
    ]
    if not keys:
        return None

    located: list[tuple[int, int, str]] = []
    search_start = 0
    for key in keys:
        exp_val = expected_flat.get(key)
        if exp_val is None:
            return None
        sval = str(exp_val)
        pos = sample_text.find(sval, search_start)
        if pos == -1:
            return None
        located.append((pos, pos + len(sval), key))
        search_start = pos + len(sval)

    if not located:
        return None

    parts: list[str] = []
    first_start = located[0][0]
    if old_pattern.startswith("%{}"):
        prefix_slice = sample_text[:first_start]
        m_delim = re.search(r"(\s*[\[\(\{<:=,->]+\s*|\s+\S+=\s*|\s+)$", prefix_slice)
        delim = m_delim.group(1) if m_delim else sample_text[max(0, first_start - 1) : first_start]
        parts.append("%{}")
        parts.append(delim)
    else:
        parts.append(sample_text[:first_start])

    for i, (_start, end, key) in enumerate(located):
        parts.append(f"%{{{key}}}")
        if i + 1 < len(located):
            next_start = located[i + 1][0]
            parts.append(sample_text[end:next_start])
        else:
            tail = sample_text[end:]
            if tail:
                m_tail = re.match(r"^([\]\)\}>]+)", tail)
                if m_tail:
                    parts.append(m_tail.group(1))
                    if len(tail) > len(m_tail.group(1)):
                        parts.append("%{}")
                elif old_pattern.endswith("%{}"):
                    parts.append("%{}")
    rebuilt = "".join(parts)
    return rebuilt if rebuilt != old_pattern else None


def _generate_single_ops(
    *,
    pipeline_name: str,
    repair_case: dict[str, Any],
    base_pipeline_body: dict[str, Any],
) -> list[dict[str, Any]]:
    """Generate deterministic single-op candidate edits strictly from visible RepairCase v1."""
    shown_failing = list(repair_case.get("shown_failing") or [])
    if not shown_failing:
        return []

    base_procs = list(base_pipeline_body.get("processors") or [])
    excerpt = list(repair_case.get("pipeline_excerpt") or [])
    suspects = list(repair_case.get("suspects") or [])

    # Prioritize C3-ranked suspects, then other localized excerpt processors, then sibling kv/grok
    ordered_indices: list[int] = []
    seen_indices: set[int] = set()

    def _add_idx(idx: int) -> None:
        if 0 <= idx < len(base_procs) and idx not in seen_indices:
            seen_indices.add(idx)
            ordered_indices.append(idx)

    for susp in sorted(suspects, key=lambda s: int(s.get("rank", 99))):
        ptr = str(susp.get("pointer", ""))
        if ptr.startswith("/processors/"):
            _add_idx(_pointer_index(ptr))

    for entry in excerpt:
        if entry.get("localized"):
            ptr = str(entry.get("pointer", ""))
            if ptr.startswith("/processors/"):
                _add_idx(_pointer_index(ptr))

    # Also include any sibling processors in excerpt or sharing a field with a suspect
    suspect_fields: set[str] = set()
    for idx in list(ordered_indices):
        proc = base_procs[idx]
        if isinstance(proc, dict) and len(proc) == 1:
            _, params = next(iter(proc.items()))
            if isinstance(params, dict) and isinstance(params.get("field"), str):
                suspect_fields.add(params["field"])

    for idx, proc in enumerate(base_procs):
        if isinstance(proc, dict) and len(proc) == 1:
            _, params = next(iter(proc.items()))
            if isinstance(params, dict) and params.get("field") in suspect_fields:
                _add_idx(idx)

    for entry in excerpt:
        ptr = str(entry.get("pointer", ""))
        if ptr.startswith("/processors/"):
            _add_idx(_pointer_index(ptr))

    # Fallback if excerpt had no matching indices
    if not ordered_indices:
        for idx in range(len(base_procs)):
            _add_idx(idx)

    sample0 = shown_failing[0]
    msg0 = str(sample0.get("message", ""))
    exp0 = _flatten_leaf_fields(sample0.get("expected", {}) if isinstance(sample0.get("expected"), dict) else {})
    all_exp = [
        _flatten_leaf_fields(item.get("expected", {}) if isinstance(item.get("expected"), dict) else {})
        for item in shown_failing
    ]
    append_pointer = f"/processors/{len(base_procs)}"

    ops: list[dict[str, Any]] = []
    seen_op_keys: set[bytes] = set()

    def _emit(op: dict[str, Any]) -> None:
        key = canonical_json_bytes(op)
        if key not in seen_op_keys:
            seen_op_keys.add(key)
            ops.append(op)

    msg_prefixes = _CISCO_PREFIX_RE.findall(msg0)

    for idx in ordered_indices:
        raw_proc = base_procs[idx]
        if not isinstance(raw_proc, dict) or len(raw_proc) != 1:
            continue
        clean_proc = _strip_metadata(raw_proc)
        proc_type, params = next(iter(clean_proc.items()))
        if not isinstance(params, dict):
            continue
        pointer = f"/processors/{idx}"

        # 1. Literal alternation for grok (e.g. %ASA- -> %(?:ASA|FTD)-)
        if proc_type == "grok":
            patterns = [str(p) for p in (params.get("patterns") or [])]
            if msg_prefixes and patterns:
                for new_tok in msg_prefixes:
                    updated_pats: list[str] = []
                    changed = False
                    for pat in patterns:
                        pat_prefixes = _CISCO_PREFIX_RE.findall(pat)
                        new_pat = pat
                        for old_tok in pat_prefixes:
                            if old_tok != new_tok and f"%{old_tok}-" in new_pat:
                                new_pat = new_pat.replace(
                                    f"%{old_tok}-",
                                    f"%(?:{old_tok}|{new_tok})-",
                                )
                                changed = True
                        updated_pats.append(new_pat)
                    if changed:
                        cand_params = copy.deepcopy(params)
                        cand_params["patterns"] = updated_pats
                        _emit(
                            {
                                "op": "replace",
                                "pipeline": pipeline_name,
                                "pointer": pointer,
                                "processor": {"grok": cand_params},
                            }
                        )

            # Check untyped integer/port fields captured by grok that may need convert insert
            for pat in patterns:
                for m in _GROK_FIELD_RE.finditer(pat):
                    if m.group("ctype") is not None:
                        continue
                    cap_field = m.group("field")
                    if cap_field in exp0:
                        exp_val = exp0[cap_field]
                        if isinstance(exp_val, int) and not isinstance(exp_val, bool):
                            _emit(
                                {
                                    "op": "insert",
                                    "pipeline": pipeline_name,
                                    "pointer": append_pointer,
                                    "processor": {
                                        "convert": {
                                            "field": cap_field,
                                            "type": "integer",
                                            "ignore_missing": True,
                                        }
                                    },
                                }
                            )

        # 2. Field rename repair
        elif proc_type == "rename":
            src_f = str(params.get("field", ""))
            dst_f = str(params.get("target_field", ""))
            if dst_f not in exp0:
                suffix = src_f.rsplit(".", 1)[-1]
                # Exact suffix match first
                for ek in sorted(exp0.keys()):
                    if ek != dst_f and ek.rsplit(".", 1)[-1] == suffix:
                        cand_params = copy.deepcopy(params)
                        cand_params["target_field"] = ek
                        _emit(
                            {
                                "op": "replace",
                                "pipeline": pipeline_name,
                                "pointer": pointer,
                                "processor": {"rename": cand_params},
                            }
                        )
                # Secondary: string-valued expected fields appearing in raw message
                for ek in sorted(exp0.keys()):
                    ev = exp0[ek]
                    if (
                        ek != dst_f
                        and ek != "message"
                        and isinstance(ev, str)
                        and ev
                        and ev in msg0
                    ):
                        cand_params = copy.deepcopy(params)
                        cand_params["target_field"] = ek
                        _emit(
                            {
                                "op": "replace",
                                "pipeline": pipeline_name,
                                "pointer": pointer,
                                "processor": {"rename": cand_params},
                            }
                        )

        # 3. Type convert repair
        elif proc_type == "convert":
            target_f = str(params.get("target_field") or params.get("field", ""))
            cur_type = str(params.get("type", ""))
            if target_f in exp0:
                exp_val = exp0[target_f]
                candidate_types: list[str] = []
                if isinstance(exp_val, bool):
                    candidate_types = ["boolean"]
                elif isinstance(exp_val, int):
                    candidate_types = ["integer", "long"]
                elif isinstance(exp_val, float):
                    candidate_types = ["double", "float"]
                elif isinstance(exp_val, str) and _IPV4_RE.fullmatch(exp_val):
                    candidate_types = ["ip", "string"]
                elif isinstance(exp_val, str):
                    candidate_types = ["string"]
                for desired_t in candidate_types:
                    if desired_t != cur_type:
                        cand_params = copy.deepcopy(params)
                        cand_params["type"] = desired_t
                        _emit(
                            {
                                "op": "replace",
                                "pipeline": pipeline_name,
                                "pointer": pointer,
                                "processor": {"convert": cand_params},
                            }
                        )

        # 4. KV field_split / value_split repair
        elif proc_type == "kv":
            cur_split = str(params.get("field_split", " "))
            kv_field = str(params.get("field", "message"))
            kv_sample = str(exp0.get(kv_field, msg0))
            for delim in (";", "|", ",", "\t", " "):
                if delim in kv_sample and delim not in cur_split:
                    # Single character class preserves legacy delimiter for G1!
                    cand_class = copy.deepcopy(params)
                    cand_class["field_split"] = _build_kv_char_class(cur_split, delim)
                    _emit(
                        {
                            "op": "replace",
                            "pipeline": pipeline_name,
                            "pointer": pointer,
                            "processor": {"kv": cand_class},
                        }
                    )
                    cand_plain = copy.deepcopy(params)
                    cand_plain["field_split"] = re.escape(delim)
                    _emit(
                        {
                            "op": "replace",
                            "pipeline": pipeline_name,
                            "pointer": pointer,
                            "processor": {"kv": cand_plain},
                        }
                    )

            cur_vsplit = str(params.get("value_split", "="))
            for vdelim in ("=", ":"):
                if vdelim in kv_sample and vdelim not in cur_vsplit:
                    cand_v = copy.deepcopy(params)
                    cand_v["value_split"] = _build_kv_char_class(cur_vsplit, vdelim)
                    _emit(
                        {
                            "op": "replace",
                            "pipeline": pipeline_name,
                            "pointer": pointer,
                            "processor": {"kv": cand_v},
                        }
                    )

        # 5. Dissect delimiter repair
        elif proc_type == "dissect":
            old_pat = str(params.get("pattern", ""))
            d_field = str(params.get("field", "message"))
            sample_text = str(exp0.get(d_field, msg0))
            inferred = _infer_dissect_pattern(old_pat, sample_text, exp0)
            if inferred is not None:
                cand_params = copy.deepcopy(params)
                cand_params["pattern"] = inferred
                _emit(
                    {
                        "op": "replace",
                        "pipeline": pipeline_name,
                        "pointer": pointer,
                        "processor": {"dissect": cand_params},
                    }
                )

        # 6. Gsub quote/wrapper normalization
        elif proc_type == "gsub":
            gfield = str(params.get("field", ""))
            gpat = str(params.get("pattern", ""))
            if gfield in exp0 and isinstance(exp0[gfield], str):
                clean_val = exp0[gfield]
                if f'"{clean_val}"' in msg0 or f"'{clean_val}'" in msg0:
                    for new_pat in ('["\']', '"', "'"):
                        if new_pat != gpat:
                            cand_params = copy.deepcopy(params)
                            cand_params["pattern"] = new_pat
                            cand_params["replacement"] = ""
                            _emit(
                                {
                                    "op": "replace",
                                    "pipeline": pipeline_name,
                                    "pointer": pointer,
                                    "processor": {"gsub": cand_params},
                                }
                            )

        # 7. Set constant value repair
        elif proc_type == "set":
            sfield = str(params.get("field", ""))
            if sfield in exp0:
                vals = [m.get(sfield) for m in all_exp]
                if (
                    vals
                    and all(v == vals[0] and type(v) is type(vals[0]) for v in vals)
                    and isinstance(vals[0], (str, int, float, bool))
                    and params.get("value") != vals[0]
                ):
                    cand_params = copy.deepcopy(params)
                    cand_params["value"] = vals[0]
                    cand_params.pop("copy_from", None)
                    _emit(
                        {
                            "op": "replace",
                            "pipeline": pipeline_name,
                            "pointer": pointer,
                            "processor": {"set": cand_params},
                        }
                    )

    return ops


def _build_candidate_op_lists(single_ops: list[dict[str, Any]], max_candidates: int) -> list[list[dict[str, Any]]]:
    """Assemble deterministic 1-op and strictly-ordered 2-op candidate op lists."""
    candidates: list[list[dict[str, Any]]] = []
    seen: set[bytes] = set()

    def _add(op_list: list[dict[str, Any]]) -> None:
        if len(candidates) >= max_candidates:
            return
        key = canonical_json_bytes(op_list)
        if key not in seen:
            seen.add(key)
            candidates.append(op_list)

    # All 1-op candidates first
    for op in single_ops:
        _add([op])

    # 2-op combinations on distinct pointers (enforcing strictly descending order on insert/delete!)
    pool = single_ops[:16]
    for i in range(len(pool)):
        for j in range(i + 1, len(pool)):
            op_a = pool[i]
            op_b = pool[j]
            ptr_a = str(op_a["pointer"])
            ptr_b = str(op_b["pointer"])
            if ptr_a == ptr_b:
                continue
            pair = [copy.deepcopy(op_a), copy.deepcopy(op_b)]
            if any(o["op"] in ("insert", "delete") for o in pair):
                pair.sort(key=lambda o: _pointer_index(str(o["pointer"])), reverse=True)
            _add(pair)
            if len(candidates) >= max_candidates:
                return candidates

    return candidates


def _passes_tier_b_shown(
    candidate_pipeline: dict[str, Any],
    shown_failing: list[dict[str, Any]],
    es_read: ESReadClient,
) -> bool:
    """Tier B fast filter: non-verbose `_simulate` on `<= 5` visible `shown_failing` lines ONLY."""
    if not shown_failing:
        return False
    bounded_shown = shown_failing[:5]
    docs = [{"_source": {"message": str(ev.get("message", ""))}} for ev in bounded_shown]
    sim_resp = es_read.simulate("eval-es", candidate_pipeline, docs, verbose=False)
    sim_docs = list(sim_resp.get("docs", []))
    if len(sim_docs) != len(bounded_shown):
        return False

    for ev, entry in zip(bounded_shown, sim_docs, strict=True):
        if "error" in entry:
            return False
        actual_source = entry.get("doc", {}).get("_source", {})
        expected_doc = ev.get("expected")
        if not isinstance(actual_source, dict) or not isinstance(expected_doc, dict):
            return False
        exp_flat = _flatten_leaf_fields(expected_doc)
        act_flat = _flatten_leaf_fields(actual_source)
        for fk, exp_val in exp_flat.items():
            if fk not in act_flat or not _json_value_equal(act_flat[fk], exp_val):
                return False
    return True


def _cache_baseline_old_outputs(
    bundle: CaseBundleLike,
    base_pipeline_body: dict[str, Any],
    es_read: ESReadClient,
) -> dict[str, dict[str, Any]]:
    """Pre-compute and cache approved legacy outputs ONCE per B1 search job."""
    old_events = list(bundle.old_events or [])
    if not old_events:
        return {}
    cached: dict[str, dict[str, Any]] = {}
    docs = [{"_source": {"message": str(ev.get("message", ""))}} for ev in old_events]
    sim_resp = es_read.simulate("eval-es", base_pipeline_body, docs, verbose=False)
    sim_docs = list(sim_resp.get("docs", []))
    for idx, ev in enumerate(old_events):
        eid = str(ev["event_id"])
        sim_entry = sim_docs[idx] if idx < len(sim_docs) else {}
        if "error" not in sim_entry and isinstance(sim_entry.get("doc", {}).get("_source"), dict):
            cached[eid] = sim_entry["doc"]["_source"]
        elif isinstance(ev.get("expected"), dict):
            cached[eid] = ev["expected"]
    return cached


def run_b1_search(
    *,
    job_id: str,
    attempt_no: int,
    bundle: CaseBundleLike,
    repair_case: dict[str, Any],
    base_pipeline_body: dict[str, Any],
    es_read: ESReadClient,
    rsigma: RSigmaRunner,
    schemas: SchemaRegistry,
    cas: CASStore,
    config: WorkbenchConfig,
    max_evals: int = 200,
    deadline_monotonic: float | None = None,
) -> B1SearchResult:
    """Execute bounded fast-fail 3-tier B1 v1 search strictly on visible `RepairCase v1`."""
    t_start = time.perf_counter()
    pipeline_name = str(repair_case.get("base_pipeline") or bundle.base_pipeline)
    shown_failing = list(repair_case.get("shown_failing") or [])
    oracle = bundle.oracle if isinstance(bundle.oracle, dict) else {}
    critical_fields = {str(f) for f in (oracle.get("critical_fields") or [])}

    # Pre-cache approved old-event baseline outputs once (0 per-candidate baseline re-sims)
    cached_old_outputs = _cache_baseline_old_outputs(bundle, base_pipeline_body, es_read)

    single_ops = _generate_single_ops(
        pipeline_name=pipeline_name,
        repair_case=repair_case,
        base_pipeline_body=base_pipeline_body,
    )
    candidate_op_lists = _build_candidate_op_lists(single_ops, max_candidates=max(0, max_evals))

    evaluations_used = 0

    for ops in candidate_op_lists:
        if evaluations_used >= max_evals:
            break
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            break

        evaluations_used += 1

        raw_payload = {
            "schema_version": "1.0.0",
            "kind": "patch",
            "ops": ops,
            "explanation": "B1 v1 deterministic bounded search candidate.",
        }
        raw_bytes = canonical_json_bytes(raw_payload)

        # Tier A: In-process C5 lint + G6 static overfit check (microseconds, 0 ES calls)
        lint_res = lint_raw_reply(
            raw_bytes,
            job_id=job_id,
            case_id=bundle.case_id,
            attempt=attempt_no,
            producer="B1 v1 baseline",
            repairer="b1_v1",
            model_id=None,
            request_digest=None,
            base_pipelines={pipeline_name: base_pipeline_body},
            schemas=schemas,
            cas=cas,
        )
        if (
            not lint_res.ok
            or lint_res.proposal is None
            or lint_res.proposal_sha256 is None
            or lint_res.candidate_pipelines is None
            or lint_res.candidate_sha256 is None
        ):
            continue

        cand_pipeline = lint_res.candidate_pipelines[pipeline_name]
        copied_lits, broadened_caps = check_g6_static(
            proposal=lint_res.proposal,
            candidate_pipeline=cand_pipeline,
            shown_failing=shown_failing,
            critical_fields=critical_fields,
        )
        if copied_lits or broadened_caps:
            continue

        # Tier B: Non-verbose _simulate on <= 5 visible shown_failing lines ONLY
        if not _passes_tier_b_shown(cand_pipeline, shown_failing, es_read):
            continue

        # Tier C: Cached G1 + full search_pass gates (G1/G2/G4/G5/G6; distinct_heldout_count == 0!)
        gate_res = evaluate_candidate(
            job_id=job_id,
            attempt_no=attempt_no,
            method="b1_v1",
            scope="search_pass",
            bundle=bundle,
            proposal=lint_res.proposal,
            proposal_sha256=lint_res.proposal_sha256,
            candidate_pipeline=cand_pipeline,
            candidate_sha256=lint_res.candidate_sha256,
            es_read=es_read,
            rsigma=rsigma,
            schemas=schemas,
            cas=cas,
            config=config,
            model_sha256=None,
            prompt_sha256=None,
            cached_old_outputs=cached_old_outputs,
        )
        if gate_res.overall_pass:
            elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
            return B1SearchResult(
                lint_result=lint_res,
                evaluations_used=evaluations_used,
                elapsed_ms=elapsed_ms,
            )

    # Budget or candidate space exhausted -> emit clean schema-valid B1 v1 abstention
    abstain_payload = {
        "schema_version": "1.0.0",
        "kind": "abstain",
        "abstention_reason": {
            "code": "insufficient_evidence",
            "text": (
                f"B1 v1 bounded search exhausted {evaluations_used} evaluation(s) "
                "without finding a candidate passing search_pass gates."
            ),
        },
    }
    abstain_lint = lint_raw_reply(
        canonical_json_bytes(abstain_payload),
        job_id=job_id,
        case_id=bundle.case_id,
        attempt=attempt_no,
        producer="B1 v1 baseline",
        repairer="b1_v1",
        model_id=None,
        request_digest=None,
        base_pipelines={pipeline_name: base_pipeline_body},
        schemas=schemas,
        cas=cas,
    )
    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    return B1SearchResult(
        lint_result=abstain_lint,
        evaluations_used=evaluations_used,
        elapsed_ms=elapsed_ms,
    )


__all__ = ["B1SearchResult", "run_b1_search"]
