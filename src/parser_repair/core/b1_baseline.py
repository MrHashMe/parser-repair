"""Layer 2 fast-fail 3-tier deterministic bounded-search baseline (`B1 v1`).

Operates strictly on visible `RepairCase v1` inputs (`pipeline_excerpt`,
`suspects`, `shown_failing`, `shown_passing`, `hints`) and NEVER inspects
`bundle.heldout_lines` during candidate generation or Tier A/B/C search.
"""

from __future__ import annotations

import copy
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from parser_repair.config import WorkbenchConfig
from parser_repair.core.c5_linter import C5LintResult, lint_raw_reply
from parser_repair.core.c6_c7_gates import (
    CaseBundleLike,
    _json_value_equal,
    check_g6_static,
    evaluate_candidate,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.grok_mapping import flatten_leaf_fields, infer_dissect_pattern
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    strip_es_pipeline_timestamps,
)

logger = logging.getLogger(__name__)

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


@dataclass(frozen=True)
class B1SearchResult:
    """Outcome of bounded fast-fail deterministic B1 v1 search."""

    lint_result: C5LintResult
    evaluations_used: int
    elapsed_ms: float


def _pointer_index(pointer: str) -> int:
    """Parse trailing integer processor index from a JSON pointer (default 0)."""
    try:
        return int(pointer.rsplit("/", 1)[-1])
    except ValueError:
        return 0


def _build_kv_char_class(existing_pattern: str, extra_delim: str) -> str:
    """Build a safe single regex char class combining `existing_pattern` and `extra_delim`.

    Escapes `\\`, `]`, `[`, `^`, and `&` inside the character class and places any literal
    `-` strictly at the end so accidental ranges (e.g. `[ -;]` spanning `0x20..0x3B`) can
    never be formed.
    """
    inner = existing_pattern
    if len(inner) >= 2 and inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1]

    escapable = (
        "\\", "]", "[", "-", "^", "|", ".", "*", "+", "?", "(", ")", "{", "}", " ", "\t", "&"
    )
    raw_tokens: list[str] = []
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch == "\\" and i + 1 < len(inner):
            nxt = inner[i + 1]
            if nxt in escapable:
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
    """Synthesize a delimiter-updated dissect pattern via canonical Layer-0 helper."""
    return infer_dissect_pattern(sample_text, old_pattern, expected_flat, require_change=True)


def _prioritize_processor_indices(
    base_procs: list[Any],
    excerpt: list[dict[str, Any]],
    suspects: list[dict[str, Any]],
) -> list[int]:
    """Order processor indices by C3 suspect rank, localized excerpt, and shared fields."""
    ordered: list[int] = []
    seen: set[int] = set()

    def _add_idx(idx: int) -> None:
        """Append valid unseen processor index to `ordered`."""
        if 0 <= idx < len(base_procs) and idx not in seen:
            seen.add(idx)
            ordered.append(idx)

    for susp in sorted(suspects, key=lambda s: int(s.get("rank", 99))):
        ptr = str(susp.get("pointer", ""))
        if ptr.startswith("/processors/"):
            _add_idx(_pointer_index(ptr))

    for entry in excerpt:
        if entry.get("localized"):
            ptr = str(entry.get("pointer", ""))
            if ptr.startswith("/processors/"):
                _add_idx(_pointer_index(ptr))

    suspect_fields: set[str] = set()
    for idx in list(ordered):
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

    if not ordered:
        for idx in range(len(base_procs)):
            _add_idx(idx)
    return ordered


def _gen_grok_candidates(
    pipeline_name: str,
    pointer: str,
    append_pointer: str,
    params: dict[str, Any],
    msg_prefixes: list[str],
    exp0: dict[str, Any],
) -> list[dict[str, Any]]:
    """Generate prefix-alternation and missing-integer-convert edits for a `grok` step."""
    cands: list[dict[str, Any]] = []
    patterns = [str(p) for p in (params.get("patterns") or [])]
    if msg_prefixes and patterns:
        for new_tok in msg_prefixes:
            updated_pats: list[str] = []
            changed = False
            for pat in patterns:
                new_pat = pat
                for old_tok in _CISCO_PREFIX_RE.findall(pat):
                    if old_tok != new_tok and f"%{old_tok}-" in new_pat:
                        new_pat = new_pat.replace(f"%{old_tok}-", f"%(?:{old_tok}|{new_tok})-")
                        changed = True
                updated_pats.append(new_pat)
            if changed:
                cand_params = copy.deepcopy(params)
                cand_params["patterns"] = updated_pats
                cands.append(
                    {
                        "op": "replace",
                        "pipeline": pipeline_name,
                        "pointer": pointer,
                        "processor": {"grok": cand_params},
                    }
                )

    for pat in patterns:
        for m in _GROK_FIELD_RE.finditer(pat):
            if m.group("ctype") is not None:
                continue
            cap_field = m.group("field")
            exp_val = exp0.get(cap_field)
            if isinstance(exp_val, int) and not isinstance(exp_val, bool):
                cands.append(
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
    return cands


def _gen_rename_candidates(
    pipeline_name: str,
    pointer: str,
    params: dict[str, Any],
    msg0: str,
    exp0: dict[str, Any],
) -> list[dict[str, Any]]:
    """Generate target-field repair candidates for a `rename` processor."""
    cands: list[dict[str, Any]] = []
    src_f = str(params.get("field", ""))
    dst_f = str(params.get("target_field", ""))
    if dst_f in exp0:
        return cands

    suffix = src_f.rsplit(".", 1)[-1]
    for ek in sorted(exp0.keys()):
        if ek != dst_f and ek.rsplit(".", 1)[-1] == suffix:
            cand_params = copy.deepcopy(params)
            cand_params["target_field"] = ek
            cands.append(
                {
                    "op": "replace",
                    "pipeline": pipeline_name,
                    "pointer": pointer,
                    "processor": {"rename": cand_params},
                }
            )
    for ek in sorted(exp0.keys()):
        ev = exp0[ek]
        if ek != dst_f and ek != "message" and isinstance(ev, str) and ev and ev in msg0:
            cand_params = copy.deepcopy(params)
            cand_params["target_field"] = ek
            cands.append(
                {
                    "op": "replace",
                    "pipeline": pipeline_name,
                    "pointer": pointer,
                    "processor": {"rename": cand_params},
                }
            )
    return cands


def _gen_convert_candidates(
    pipeline_name: str,
    pointer: str,
    params: dict[str, Any],
    exp0: dict[str, Any],
) -> list[dict[str, Any]]:
    """Generate target type-coercion candidates for a `convert` processor."""
    cands: list[dict[str, Any]] = []
    target_f = str(params.get("target_field") or params.get("field", ""))
    cur_type = str(params.get("type", ""))
    if target_f not in exp0:
        return cands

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
            cands.append(
                {
                    "op": "replace",
                    "pipeline": pipeline_name,
                    "pointer": pointer,
                    "processor": {"convert": cand_params},
                }
            )
    return cands


def _gen_kv_candidates(
    pipeline_name: str,
    pointer: str,
    params: dict[str, Any],
    msg0: str,
    exp0: dict[str, Any],
) -> list[dict[str, Any]]:
    """Generate `field_split` and `value_split` delimiter repair edits for a `kv` step."""
    cands: list[dict[str, Any]] = []
    cur_split = str(params.get("field_split", " "))
    kv_field = str(params.get("field", "message"))
    kv_sample = str(exp0.get(kv_field, msg0))
    for delim in (";", "|", ",", "\t", " "):
        if delim in kv_sample and delim not in cur_split:
            cand_class = copy.deepcopy(params)
            cand_class["field_split"] = _build_kv_char_class(cur_split, delim)
            cands.append(
                {
                    "op": "replace",
                    "pipeline": pipeline_name,
                    "pointer": pointer,
                    "processor": {"kv": cand_class},
                }
            )
            cand_plain = copy.deepcopy(params)
            cand_plain["field_split"] = re.escape(delim)
            cands.append(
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
            cands.append(
                {
                    "op": "replace",
                    "pipeline": pipeline_name,
                    "pointer": pointer,
                    "processor": {"kv": cand_v},
                }
            )
    return cands


def _gen_dissect_candidates(
    pipeline_name: str,
    pointer: str,
    params: dict[str, Any],
    msg0: str,
    exp0: dict[str, Any],
) -> list[dict[str, Any]]:
    """Generate delimiter-updated pattern edits for a `dissect` processor."""
    old_pat = str(params.get("pattern", ""))
    d_field = str(params.get("field", "message"))
    sample_text = str(exp0.get(d_field, msg0))
    inferred = _infer_dissect_pattern(old_pat, sample_text, exp0)
    if inferred is None:
        return []
    cand_params = copy.deepcopy(params)
    cand_params["pattern"] = inferred
    return [
        {
            "op": "replace",
            "pipeline": pipeline_name,
            "pointer": pointer,
            "processor": {"dissect": cand_params},
        }
    ]


def _gen_gsub_candidates(
    pipeline_name: str,
    pointer: str,
    params: dict[str, Any],
    msg0: str,
    exp0: dict[str, Any],
) -> list[dict[str, Any]]:
    """Generate quote/wrapper stripping candidates for a `gsub` processor."""
    cands: list[dict[str, Any]] = []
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
                    cands.append(
                        {
                            "op": "replace",
                            "pipeline": pipeline_name,
                            "pointer": pointer,
                            "processor": {"gsub": cand_params},
                        }
                    )
    return cands


def _gen_set_candidates(
    pipeline_name: str,
    pointer: str,
    params: dict[str, Any],
    exp0: dict[str, Any],
    all_exp: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Generate constant-value repair candidates for a `set` processor."""
    sfield = str(params.get("field", ""))
    if sfield not in exp0:
        return []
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
        return [
            {
                "op": "replace",
                "pipeline": pipeline_name,
                "pointer": pointer,
                "processor": {"set": cand_params},
            }
        ]
    return []


def _generate_single_ops(
    *,
    pipeline_name: str,
    repair_case: dict[str, Any],
    base_pipeline_body: dict[str, Any],
    cancel_check: Callable[[], None] | None = None,
) -> list[dict[str, Any]]:
    """Generate deterministic single-op candidate edits strictly from visible RepairCase v1."""
    shown_failing = list(repair_case.get("shown_failing") or [])
    if not shown_failing:
        return []

    base_procs = list(base_pipeline_body.get("processors") or [])
    excerpt = list(repair_case.get("pipeline_excerpt") or [])
    suspects = list(repair_case.get("suspects") or [])
    ordered_indices = _prioritize_processor_indices(base_procs, excerpt, suspects)

    sample0 = shown_failing[0]
    msg0 = str(sample0.get("message", ""))
    raw_exp0 = sample0.get("expected")
    exp0 = flatten_leaf_fields(raw_exp0 if isinstance(raw_exp0, dict) else {})
    all_exp = [
        flatten_leaf_fields(
            item.get("expected", {}) if isinstance(item.get("expected"), dict) else {}
        )
        for item in shown_failing
    ]
    append_pointer = f"/processors/{len(base_procs)}"
    msg_prefixes = _CISCO_PREFIX_RE.findall(msg0)

    ops: list[dict[str, Any]] = []
    seen_op_keys: set[bytes] = set()

    for idx in ordered_indices:
        if cancel_check is not None:
            cancel_check()
        raw_proc = base_procs[idx]
        if not isinstance(raw_proc, dict) or len(raw_proc) != 1:
            continue
        clean_proc = _strip_metadata(raw_proc)
        proc_type, params = next(iter(clean_proc.items()))
        if not isinstance(params, dict):
            continue
        pointer = f"/processors/{idx}"

        generated: list[dict[str, Any]] = []
        if proc_type == "grok":
            generated = _gen_grok_candidates(
                pipeline_name, pointer, append_pointer, params, msg_prefixes, exp0
            )
        elif proc_type == "rename":
            generated = _gen_rename_candidates(pipeline_name, pointer, params, msg0, exp0)
        elif proc_type == "convert":
            generated = _gen_convert_candidates(pipeline_name, pointer, params, exp0)
        elif proc_type == "kv":
            generated = _gen_kv_candidates(pipeline_name, pointer, params, msg0, exp0)
        elif proc_type == "dissect":
            generated = _gen_dissect_candidates(pipeline_name, pointer, params, msg0, exp0)
        elif proc_type == "gsub":
            generated = _gen_gsub_candidates(pipeline_name, pointer, params, msg0, exp0)
        elif proc_type == "set":
            generated = _gen_set_candidates(pipeline_name, pointer, params, exp0, all_exp)

        for cand in generated:
            key = canonical_json_bytes(cand)
            if key not in seen_op_keys:
                seen_op_keys.add(key)
                ops.append(cand)

    return ops


def _build_candidate_op_lists(
    single_ops: list[dict[str, Any]],
    max_candidates: int,
    *,
    cancel_check: Callable[[], None] | None = None,
) -> list[list[dict[str, Any]]]:
    """Assemble deterministic 1-op and strictly-ordered 2-op candidate op lists."""
    candidates: list[list[dict[str, Any]]] = []
    seen: set[bytes] = set()

    def _add(op_list: list[dict[str, Any]]) -> None:
        """Append unique candidate op list while below `max_candidates`."""
        if len(candidates) >= max_candidates:
            return
        key = canonical_json_bytes(op_list)
        if key not in seen:
            seen.add(key)
            candidates.append(op_list)

    # All 1-op candidates first
    for op in single_ops:
        if cancel_check is not None:
            cancel_check()
        _add([op])

    # 2-op combinations on distinct pointers (enforcing strictly descending order on insert/delete!)
    pool = single_ops[:16]
    for i in range(len(pool)):
        if cancel_check is not None:
            cancel_check()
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
        if entry.get("error") is not None:
            return False
        actual_source = entry.get("doc", {}).get("_source", {})
        expected_doc = ev.get("expected")
        if not isinstance(actual_source, dict) or not isinstance(expected_doc, dict):
            return False
        exp_flat = flatten_leaf_fields(expected_doc)
        act_flat = flatten_leaf_fields(actual_source)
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
        sim_src = sim_entry.get("doc", {}).get("_source")
        if sim_entry.get("error") is None and isinstance(sim_src, dict):
            cached[eid] = sim_src
        elif isinstance(ev.get("expected"), dict):
            cached[eid] = ev["expected"]
    return cached


def _evaluate_b1_candidate(
    ops: list[dict[str, Any]],
    *,
    job_id: str,
    attempt_no: int,
    pipeline_name: str,
    bundle: CaseBundleLike,
    base_pipeline_body: dict[str, Any],
    shown_failing: list[dict[str, Any]],
    critical_fields: set[str],
    cached_old_outputs: dict[str, dict[str, Any]],
    es_read: ESReadClient,
    rsigma: RSigmaRunner,
    schemas: SchemaRegistry,
    cas: CASStore,
    config: WorkbenchConfig,
    cancel_check: Callable[[], None] | None = None,
) -> C5LintResult | None:
    """Run fast-fail Tiers A, B, and C for a single B1 v1 candidate op list."""
    raw_payload = {
        "schema_version": "1.0.0",
        "kind": "patch",
        "ops": ops,
        "explanation": "B1 v1 deterministic bounded search candidate.",
    }
    raw_bytes = canonical_json_bytes(raw_payload)

    # Tier A: In-process C5 lint + G6 static overfit check (in-memory: 0 CAS blobs on rejects!)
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
        persist_to_cas=False,
    )
    if (
        not lint_res.ok
        or lint_res.proposal is None
        or lint_res.proposal_sha256 is None
        or lint_res.candidate_pipelines is None
        or lint_res.candidate_sha256 is None
    ):
        return None

    cand_pipeline = lint_res.candidate_pipelines[pipeline_name]
    copied_lits, broadened_caps = check_g6_static(
        proposal=lint_res.proposal,
        candidate_pipeline=cand_pipeline,
        shown_failing=shown_failing,
        critical_fields=critical_fields,
    )
    if copied_lits or broadened_caps:
        return None

    # Tier B: Non-verbose _simulate on <= 5 visible shown_failing lines (0 CAS writes!)
    if not _passes_tier_b_shown(cand_pipeline, shown_failing, es_read):
        return None

    if cancel_check is not None:
        cancel_check()

    # Persist candidate & proposal blobs to CAS ONLY once Tier A + Tier B pass into Tier C!
    persisted_prop_sha = cas.put_json(lint_res.proposal)
    persisted_cand_sha = cas.put_json(strip_es_pipeline_timestamps(cand_pipeline))

    # Tier C: Cached G1 + full search_pass gates (G1/G2/G4/G5/G6; distinct_heldout_count == 0!)
    gate_res = evaluate_candidate(
        job_id=job_id,
        attempt_no=attempt_no,
        method="b1_v1",
        scope="search_pass",
        bundle=bundle,
        proposal=lint_res.proposal,
        proposal_sha256=persisted_prop_sha,
        candidate_pipeline=cand_pipeline,
        candidate_sha256=persisted_cand_sha,
        es_read=es_read,
        rsigma=rsigma,
        schemas=schemas,
        cas=cas,
        config=config,
        model_sha256=None,
        prompt_sha256=None,
        cached_old_outputs=cached_old_outputs,
    )
    return lint_res if gate_res.overall_pass else None


def _build_b1_abstention(
    *,
    job_id: str,
    attempt_no: int,
    pipeline_name: str,
    bundle: CaseBundleLike,
    base_pipeline_body: dict[str, Any],
    evaluations_used: int,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> C5LintResult:
    """Emit a schema-valid B1 v1 abstention proposal after search space exhaustion."""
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
    return lint_raw_reply(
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
    cancel_check: Callable[[], None] | None = None,
) -> B1SearchResult:
    """Execute bounded fast-fail 3-tier B1 v1 search strictly on visible `RepairCase v1`."""
    t_start = time.perf_counter()
    if cancel_check is not None:
        cancel_check()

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
        cancel_check=cancel_check,
    )
    candidate_op_lists = _build_candidate_op_lists(
        single_ops,
        max_candidates=max(0, max_evals),
        cancel_check=cancel_check,
    )

    evaluations_used = 0
    for ops in candidate_op_lists:
        if cancel_check is not None:
            cancel_check()
        if evaluations_used >= max_evals:
            break
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            break

        evaluations_used += 1
        matched_lint = _evaluate_b1_candidate(
            ops,
            job_id=job_id,
            attempt_no=attempt_no,
            pipeline_name=pipeline_name,
            bundle=bundle,
            base_pipeline_body=base_pipeline_body,
            shown_failing=shown_failing,
            critical_fields=critical_fields,
            cached_old_outputs=cached_old_outputs,
            es_read=es_read,
            rsigma=rsigma,
            schemas=schemas,
            cas=cas,
            config=config,
            cancel_check=cancel_check,
        )
        if matched_lint is not None:
            elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
            logger.debug(
                "B1 search succeeded for job=%s after %d eval(s) in %.2f ms",
                job_id,
                evaluations_used,
                elapsed_ms,
            )
            return B1SearchResult(
                lint_result=matched_lint,
                evaluations_used=evaluations_used,
                elapsed_ms=elapsed_ms,
            )

    abstain_lint = _build_b1_abstention(
        job_id=job_id,
        attempt_no=attempt_no,
        pipeline_name=pipeline_name,
        bundle=bundle,
        base_pipeline_body=base_pipeline_body,
        evaluations_used=evaluations_used,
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
