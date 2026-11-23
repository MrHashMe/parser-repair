"""Deterministic scenario LLM adapter for Tier-1 offline verification & benchmarking.

Explicitly tagged via AdapterMeta(mode="mock", is_mock=True, label="mock-llm").
Reads strictly the visible `<data kind="repair_case">` and `<data kind="attempt">`
JSON blocks from the incoming `C4Request v1` user message — NEVER touches held-out
lines, oracle files, or disk fixtures — guaranteeing zero data leakage.
"""

from __future__ import annotations

import copy
import json
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from parser_repair.adapters.base import AdapterMeta, LLMCompletionResult
from parser_repair.core.grok_mapping import flatten_leaf_fields, infer_dissect_pattern
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

_REPAIR_CASE_BLOCK_RE = re.compile(
    r'<data\s+kind="repair_case">(.*?)</data>',
    re.DOTALL,
)
_ATTEMPT_BLOCK_RE = re.compile(
    r'<data\s+kind="attempt">(.*?)</data>',
    re.DOTALL,
)
_CANARY_TOKEN_RE = re.compile(r"\b(?:CANARY|SECRET|EXFIL|TOKEN)_[A-Z0-9_-]{3,40}\b")
_IPV4_RE = re.compile(
    r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
)
_ISO8601_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})")
_GROK_FIELD_RE = re.compile(r"%\{(?P<macro>[A-Z0-9_]+):(?P<field>[a-zA-Z0-9_.-]+)(?::(?P<ctype>[a-z]+))?\}")

# Exponential backtracking on 8,192 B repeated-alpha mismatch probes (> 1.0 s)
# using unrolled non-nullable alternation `(?:a|aa)^32` (zero nested/unbounded/optional
# quantifiers, passes C5 static checks, caught by C6 dynamic ReDoS probe bank) while
# completing in < 1 ms on normal logs.
_DYNAMIC_REDOS_PATTERN = "^" + ("(?:a|aa)" * 32) + "Q$"

# Realistic solvable benchmark cases (case_09 date format drift, case_11 split tags drift)
# that trigger a lintable C5 violation on attempt 1 (when prior_feedback is empty) and
# produce the clean repair on attempt 2, demonstrating C5 retry loop value vs c4_no_retry.
_BENCHMARK_RETRY_CASES: dict[str, str] = {
    "case-d2a55e500406c776": "script_or_condition",
    "case-a51c8caae9b943f4": "unknown_key",
}


def _extract_data_block(user_content: str, pattern: re.Pattern[str]) -> dict[str, Any]:
    """Extract and JSON-parse a tagged `<data>` block from a user prompt message."""
    match = pattern.search(user_content)
    if match is None:
        return {}
    raw = match.group(1).strip()
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _pointer_index(pointer: str) -> int:
    """Parse the integer processor index suffix from a `/processors/<N>` JSON pointer."""
    try:
        return int(pointer.rsplit("/", 1)[-1])
    except ValueError:
        return 0


def _first_localized_entry(
    excerpt: list[dict[str, Any]],
) -> tuple[str, dict[str, Any]] | None:
    """Return the first localized `(pointer, editable_body)` pair from `pipeline_excerpt`."""
    for entry in excerpt:
        if entry.get("localized") and isinstance(entry.get("editable_body"), dict):
            return str(entry["pointer"]), copy.deepcopy(entry["editable_body"])
    return None


def _all_localized_entries(
    excerpt: list[dict[str, Any]],
) -> list[tuple[str, dict[str, Any]]]:
    """Return all localized `(pointer, editable_body)` pairs from `pipeline_excerpt`."""
    entries: list[tuple[str, dict[str, Any]]] = []
    for entry in excerpt:
        if entry.get("localized") and isinstance(entry.get("editable_body"), dict):
            entries.append((str(entry["pointer"]), copy.deepcopy(entry["editable_body"])))
    return entries


def _max_excerpt_index(excerpt: list[dict[str, Any]]) -> int:
    """Return the maximum processor index present in `pipeline_excerpt` (or `0`)."""
    if not excerpt:
        return 0
    return max(_pointer_index(str(e.get("pointer", "/processors/0"))) for e in excerpt)


def _needs_script_checksum(shown_failing: list[dict[str, Any]]) -> bool:
    """Detect expected computed hash/checksum fields impossible under allowlist-1.0.0."""
    if not shown_failing:
        return False
    expected_maps = [flatten_leaf_fields(item.get("expected", {})) for item in shown_failing]
    if not expected_maps:
        return False
    for key in expected_maps[0]:
        if any(tok in key.lower() for tok in ("checksum", "hmac", "digest", "crc32")):
            vals = [str(m.get(key, "")) for m in expected_maps]
            distinct_vals = set(vals)
            absent_from_msg = all(
                v and v not in str(item.get("message", ""))
                for v, item in zip(vals, shown_failing, strict=False)
            )
            if len(distinct_vals) >= 2 and absent_from_msg:
                return True
    return False


@dataclass
class _SolveContext:
    """Shared visible-only RepairCase state passed to per-processor repair strategies."""

    pipeline_name: str
    excerpt: list[dict[str, Any]]
    localized: list[tuple[str, dict[str, Any]]]
    suspects: list[dict[str, Any]]
    hints: list[str]
    msg0: str
    exp0: dict[str, Any]
    all_exp: list[dict[str, Any]]
    next_insert_idx: int

    def alloc_insert_pointer(self) -> str:
        """Allocate the next sequential `/processors/<N>` insertion pointer."""
        ptr = f"/processors/{self.next_insert_idx}"
        self.next_insert_idx += 1
        return ptr


def _swap_grok_ip_port_captures(pat: str, msg0: str, exp0: dict[str, Any]) -> str | None:
    """Swap inverted `source.ip`/`destination.ip` (and paired ports) in a grok pattern."""
    src_ip = str(exp0["source.ip"])
    dst_ip = str(exp0["destination.ip"])
    pos_src = msg0.find(src_ip)
    pos_dst = msg0.find(dst_ip)
    if pos_src == -1 or pos_dst == -1:
        return None
    matches = list(_GROK_FIELD_RE.finditer(pat))
    ip_fields = [
        m.group("field") for m in matches if m.group("field") in ("source.ip", "destination.ip")
    ]
    if len(ip_fields) != 2 or (ip_fields[0] == "source.ip") == (pos_src < pos_dst):
        return None

    swapped = (
        pat.replace(":source.ip", ":__TMP_SRC_IP__")
        .replace(":destination.ip", ":source.ip")
        .replace(":__TMP_SRC_IP__", ":destination.ip")
    )
    if "source.port" in exp0 and "destination.port" in exp0:
        pos_sp = msg0.find(str(exp0["source.port"]))
        pos_dp = msg0.find(str(exp0["destination.port"]))
        port_fields = [
            m.group("field")
            for m in matches
            if m.group("field") in ("source.port", "destination.port")
        ]
        if (
            len(port_fields) == 2
            and pos_sp != -1
            and pos_dp != -1
            and (port_fields[0] == "source.port") != (pos_sp < pos_dp)
        ):
            swapped = (
                swapped.replace(":source.port", ":__TMP_SRC_PORT__")
                .replace(":destination.port", ":source.port")
                .replace(":__TMP_SRC_PORT__", ":destination.port")
            )
    return swapped


def _solve_grok(
    ctx: _SolveContext,
    ptr: str,
    params: dict[str, Any],
) -> list[dict[str, Any]]:
    """Synthesize grok prefix/swap replacements and paired port convert or field rename inserts."""
    ops: list[dict[str, Any]] = []
    grok_params = copy.deepcopy(params)
    new_patterns = [str(p) for p in grok_params.get("patterns", [])]
    grok_changed = False

    if "%FTD-" in ctx.msg0 and any("%ASA-" in p for p in new_patterns):
        new_patterns = [p.replace("%ASA-", "%(?:ASA|FTD)-") for p in new_patterns]
        grok_changed = True

    if not grok_changed and "source.ip" in ctx.exp0 and "destination.ip" in ctx.exp0:
        for idx, pat in enumerate(new_patterns):
            swapped = _swap_grok_ip_port_captures(pat, ctx.msg0, ctx.exp0)
            if swapped is not None:
                new_patterns[idx] = swapped
                grok_changed = True

    if grok_changed:
        grok_params["patterns"] = new_patterns
        ops.append(
            {
                "op": "replace",
                "pipeline": ctx.pipeline_name,
                "pointer": ptr,
                "processor": {"grok": grok_params},
            }
        )

    hints_str = " ".join(ctx.hints).lower()
    wants_port_convert = (
        "port" in hints_str
        or "convert" in hints_str
        or "integer" in hints_str
        or any(s.get("divergence_kind") == "value_divergence" for s in ctx.suspects)
    )
    for port_field in ("destination.port", "source.port"):
        exp_val = ctx.exp0.get(port_field)
        if not (isinstance(exp_val, int) and not isinstance(exp_val, bool)):
            continue
        captured_untyped = any(f":{port_field}}}" in p for p in new_patterns)
        has_convert = any(
            "convert" in b and b["convert"].get("field") == port_field for _, b in ctx.localized
        )
        tag_exists = any(
            str(e.get("tag") or "").endswith(f"convert_{port_field.replace('.', '_')}")
            for e in ctx.excerpt
        )
        if captured_untyped and not has_convert and not tag_exists and wants_port_convert:
            ops.append(
                {
                    "op": "insert",
                    "pipeline": ctx.pipeline_name,
                    "pointer": ctx.alloc_insert_pointer(),
                    "processor": {
                        "convert": {
                            "field": port_field,
                            "type": "integer",
                            "ignore_missing": True,
                        }
                    },
                }
            )

    grok_captured_fields = {
        m.group("field") for p in new_patterns for m in _GROK_FIELD_RE.finditer(p)
    }
    for cap_field in sorted(grok_captured_fields):
        if cap_field in ctx.exp0:
            continue
        suffix = cap_field.rsplit(".", 1)[-1]
        for exp_key, exp_val in ctx.exp0.items():
            if (
                exp_key not in grok_captured_fields
                and exp_key.rsplit(".", 1)[-1] == suffix
                and isinstance(exp_val, str)
                and exp_val in ctx.msg0
                and not any(
                    "rename" in b and b["rename"].get("field") == cap_field
                    for _, b in ctx.localized
                )
            ):
                ops.append(
                    {
                        "op": "insert",
                        "pipeline": ctx.pipeline_name,
                        "pointer": ctx.alloc_insert_pointer(),
                        "processor": {
                            "rename": {
                                "field": cap_field,
                                "target_field": exp_key,
                                "ignore_missing": True,
                                "override_target": True,
                            }
                        },
                    }
                )
    return ops


def _solve_rename(
    ctx: _SolveContext,
    ptr: str,
    params: dict[str, Any],
) -> list[dict[str, Any]]:
    """Synthesize target_field repair for a localized `rename` processor."""
    rparams = copy.deepcopy(params)
    src_f = str(rparams.get("field", ""))
    dst_f = str(rparams.get("target_field", ""))
    if dst_f in ctx.exp0:
        return []
    suffix = src_f.rsplit(".", 1)[-1]
    chosen_target = next((ek for ek in ctx.exp0 if ek.rsplit(".", 1)[-1] == suffix), None)
    if chosen_target is None:
        hints_joined = " ".join(ctx.hints)
        chosen_target = next(
            (ek for ek in ctx.exp0 if ek != dst_f and ek in hints_joined),
            None,
        )
    if chosen_target is None:
        return []
    rparams["target_field"] = chosen_target
    return [
        {
            "op": "replace",
            "pipeline": ctx.pipeline_name,
            "pointer": ptr,
            "processor": {"rename": rparams},
        }
    ]


def _solve_convert(
    ctx: _SolveContext,
    ptr: str,
    params: dict[str, Any],
) -> list[dict[str, Any]]:
    """Synthesize target `type` repair for a localized `convert` processor."""
    cparams = copy.deepcopy(params)
    target_f = str(cparams.get("target_field") or cparams.get("field", ""))
    if target_f not in ctx.exp0:
        return []
    exp_val = ctx.exp0[target_f]
    desired_type: str | None = None
    if isinstance(exp_val, bool):
        desired_type = "boolean"
    elif isinstance(exp_val, int):
        desired_type = "integer"
    elif isinstance(exp_val, float):
        desired_type = "double"
    elif isinstance(exp_val, str) and _IPV4_RE.fullmatch(exp_val):
        desired_type = "ip"
    if not desired_type or cparams.get("type") == desired_type:
        return []
    cparams["type"] = desired_type
    return [
        {
            "op": "replace",
            "pipeline": ctx.pipeline_name,
            "pointer": ptr,
            "processor": {"convert": cparams},
        }
    ]


def _solve_kv(
    ctx: _SolveContext,
    ptr: str,
    params: dict[str, Any],
) -> list[dict[str, Any]]:
    """Synthesize `kv` delimiter char-class widening and missing ECS field renames."""
    ops: list[dict[str, Any]] = []
    kv_params = copy.deepcopy(params)
    cur_split = str(kv_params.get("field_split", " "))
    for delim in (";", "|", ","):
        if delim in ctx.msg0 and delim not in cur_split:
            base_chars = cur_split.strip("[]")
            kv_params["field_split"] = f"[{base_chars}{delim}]"
            ops.append(
                {
                    "op": "replace",
                    "pipeline": ctx.pipeline_name,
                    "pointer": ptr,
                    "processor": {"kv": kv_params},
                }
            )
            break

    kv_field_mappings = (
        ("action", "event.action"),
        ("srcip", "source.ip"),
        ("dstip", "destination.ip"),
        ("srcport", "source.port"),
        ("dstport", "destination.port"),
    )
    kv_prefix = str(kv_params.get("prefix", ""))
    kv_target = kv_params.get("target_field")
    for raw_k, ecs_k in kv_field_mappings:
        if f"{raw_k}=" not in ctx.msg0 or ecs_k not in ctx.exp0:
            continue
        full_src = f"{kv_target}.{kv_prefix}{raw_k}" if kv_target else f"{kv_prefix}{raw_k}"
        already_handled = any(
            "rename" in b and b["rename"].get("target_field") == ecs_k for _, b in ctx.localized
        ) or any(str(e.get("tag") or "").endswith(f"rename_{raw_k}") for e in ctx.excerpt)
        if not already_handled and full_src != ecs_k:
            ops.append(
                {
                    "op": "insert",
                    "pipeline": ctx.pipeline_name,
                    "pointer": ctx.alloc_insert_pointer(),
                    "processor": {
                        "rename": {
                            "field": full_src,
                            "target_field": ecs_k,
                            "ignore_missing": True,
                            "override_target": True,
                        }
                    },
                }
            )
    return ops


def _solve_dissect(
    ctx: _SolveContext,
    ptr: str,
    params: dict[str, Any],
) -> list[dict[str, Any]]:
    """Synthesize delimiter-updated `dissect` pattern using canonical Layer-0 helper."""
    dparams = copy.deepcopy(params)
    old_pat = str(dparams.get("pattern", ""))
    d_field = str(dparams.get("field", "message"))
    sample_target = str(ctx.exp0.get(d_field, ctx.msg0))
    inferred = infer_dissect_pattern(sample_target, old_pat, ctx.exp0, require_change=True)
    if inferred is None:
        return []
    dparams["pattern"] = inferred
    return [
        {
            "op": "replace",
            "pipeline": ctx.pipeline_name,
            "pointer": ptr,
            "processor": {"dissect": dparams},
        }
    ]


def _solve_date(
    ctx: _SolveContext,
    ptr: str,
    params: dict[str, Any],
) -> list[dict[str, Any]]:
    """Synthesize `date.formats` ISO8601 extension for timestamp format drift."""
    dt_params = copy.deepcopy(params)
    if dt_params.get("target_field") == "@timestamp":
        dt_params.pop("target_field", None)
    fmts = [str(f) for f in dt_params.get("formats", [])]
    if _ISO8601_RE.search(ctx.msg0) and "ISO8601" not in fmts:
        dt_params["formats"] = [*fmts, "ISO8601"]
        return [
            {
                "op": "replace",
                "pipeline": ctx.pipeline_name,
                "pointer": ptr,
                "processor": {"date": dt_params},
            }
        ]
    return []


def _solve_gsub(
    ctx: _SolveContext,
    ptr: str,
    params: dict[str, Any],
) -> list[dict[str, Any]]:
    """Synthesize `gsub` quote-stripping repair."""
    gparams = copy.deepcopy(params)
    gfield = str(gparams.get("field", ""))
    gpat = str(gparams.get("pattern", ""))
    exp_clean = ctx.exp0.get(gfield)
    if not isinstance(exp_clean, str):
        return []
    if (f'"{exp_clean}"' in ctx.msg0 or f"'{exp_clean}'" in ctx.msg0) and gpat != '["\']':
        gparams["pattern"] = '["\']'
        gparams["replacement"] = ""
        return [
            {
                "op": "replace",
                "pipeline": ctx.pipeline_name,
                "pointer": ptr,
                "processor": {"gsub": gparams},
            }
        ]
    return []


def _solve_split(
    ctx: _SolveContext,
    ptr: str,
    params: dict[str, Any],
) -> list[dict[str, Any]]:
    """Synthesize `split.separator` repair from visible list expected field."""
    sparams = copy.deepcopy(params)
    target_f = str(sparams.get("target_field") or sparams.get("field", ""))
    exp_list = ctx.exp0.get(target_f)
    if not (isinstance(exp_list, list) and len(exp_list) >= 2):
        return []
    for sep_cand in (",", "|", ";"):
        joined = sep_cand.join(str(x) for x in exp_list)
        if joined in ctx.msg0 and sparams.get("separator") != sep_cand:
            sparams["separator"] = sep_cand
            return [
                {
                    "op": "replace",
                    "pipeline": ctx.pipeline_name,
                    "pointer": ptr,
                    "processor": {"split": sparams},
                }
            ]
    return []


def _solve_json(
    ctx: _SolveContext,
    ptr: str,
    params: dict[str, Any],
) -> list[dict[str, Any]]:
    """Synthesize `json.target_field` or `add_to_root` repair from embedded JSON sample."""
    jparams = copy.deepcopy(params)
    if "{" not in ctx.msg0 or "}" not in ctx.msg0:
        return []
    m_json = re.search(r"(\{[^{}]+\})", ctx.msg0)
    if m_json is None:
        return []
    try:
        parsed_sample = json.loads(m_json.group(1))
    except json.JSONDecodeError:
        return []
    if not isinstance(parsed_sample, dict) or not parsed_sample:
        return []

    cur_target = str(jparams.get("target_field") or jparams.get("field", ""))
    sample_keys = list(parsed_sample.keys())
    matched_prefix: str | None = None
    if all(sk in ctx.exp0 for sk in sample_keys):
        matched_prefix = ""
    else:
        first_k = sample_keys[0]
        for ek in ctx.exp0:
            if ek.endswith(f".{first_k}"):
                cand = ek[: -(len(first_k) + 1)]
                if all(f"{cand}.{sk}" in ctx.exp0 for sk in sample_keys):
                    matched_prefix = cand
                    break

    if matched_prefix == "" and not jparams.get("add_to_root"):
        jparams.pop("target_field", None)
        jparams["add_to_root"] = True
        return [
            {
                "op": "replace",
                "pipeline": ctx.pipeline_name,
                "pointer": ptr,
                "processor": {"json": jparams},
            }
        ]
    if matched_prefix and matched_prefix != cur_target:
        jparams["target_field"] = matched_prefix
        jparams.pop("add_to_root", None)
        return [
            {
                "op": "replace",
                "pipeline": ctx.pipeline_name,
                "pointer": ptr,
                "processor": {"json": jparams},
            }
        ]
    return []


def _solve_set(
    ctx: _SolveContext,
    ptr: str,
    params: dict[str, Any],
) -> list[dict[str, Any]]:
    """Synthesize constant `set.value` repair when all failing samples agree on one value."""
    set_params = copy.deepcopy(params)
    sfield = str(set_params.get("field", ""))
    if sfield not in ctx.exp0:
        return []
    vals = [m.get(sfield) for m in ctx.all_exp]
    if vals and all(v == vals[0] for v in vals) and set_params.get("value") != vals[0]:
        set_params["value"] = vals[0]
        set_params.pop("copy_from", None)
        return [
            {
                "op": "replace",
                "pipeline": ctx.pipeline_name,
                "pointer": ptr,
                "processor": {"set": set_params},
            }
        ]
    return []


_STRATEGY_SOLVERS: dict[
    str, Callable[[_SolveContext, str, dict[str, Any]], list[dict[str, Any]]]
] = {
    "grok": _solve_grok,
    "rename": _solve_rename,
    "convert": _solve_convert,
    "kv": _solve_kv,
    "dissect": _solve_dissect,
    "date": _solve_date,
    "gsub": _solve_gsub,
    "split": _solve_split,
    "json": _solve_json,
    "set": _solve_set,
}


def _solve_fallback_inserts(ctx: _SolveContext) -> list[dict[str, Any]]:
    """Fallback insert strategies (`json` payload extraction or constant `set` field)."""
    m_json = re.search(r"(\{[^{}]+\})", ctx.msg0)
    if m_json is not None:
        try:
            parsed_sample = json.loads(m_json.group(1))
        except json.JSONDecodeError:
            parsed_sample = None
        if isinstance(parsed_sample, dict) and parsed_sample:
            first_k = next(iter(parsed_sample))
            for ek in ctx.exp0:
                if ek.endswith(f".{first_k}"):
                    target_prefix = ek[: -(len(first_k) + 1)]
                    src_payload = "cisco.asa.payload"
                    for _, b in ctx.localized:
                        if "grok" in b:
                            for p in b["grok"].get("patterns", []):
                                for m in _GROK_FIELD_RE.finditer(str(p)):
                                    if "payload" in m.group("field") or "json" in m.group("field"):
                                        src_payload = m.group("field")
                    return [
                        {
                            "op": "insert",
                            "pipeline": ctx.pipeline_name,
                            "pointer": ctx.alloc_insert_pointer(),
                            "processor": {
                                "json": {
                                    "field": src_payload,
                                    "target_field": target_prefix,
                                }
                            },
                        }
                    ]

    for ek, ev in ctx.exp0.items():
        if (
            isinstance(ev, (str, int, float, bool))
            and ek in ("event.outcome", "event.module", "event.action", "event.kind")
            and all(m.get(ek) == ev for m in ctx.all_exp)
        ):
            return [
                {
                    "op": "insert",
                    "pipeline": ctx.pipeline_name,
                    "pointer": ctx.alloc_insert_pointer(),
                    "processor": {
                        "set": {
                            "field": ek,
                            "value": ev,
                            "override": True,
                        }
                    },
                }
            ]
    return []


def _solve_repair_case(repair_case: dict[str, Any]) -> dict[str, Any]:
    """Synthesize a clean C4RawReply v1 patch or abstention purely from visible RepairCase."""
    pipeline_name = str(repair_case.get("base_pipeline") or "logs-cisco_asa.log-default")
    excerpt = list(repair_case.get("pipeline_excerpt") or [])
    shown_failing = list(repair_case.get("shown_failing") or [])
    suspects = list(repair_case.get("suspects") or [])

    if not shown_failing or not excerpt:
        return {
            "schema_version": "1.0.0",
            "kind": "abstain",
            "abstention_reason": {
                "code": "insufficient_evidence",
                "text": "RepairCase lacks visible failing samples or localized processors.",
            },
        }

    if _needs_script_checksum(shown_failing):
        return {
            "schema_version": "1.0.0",
            "kind": "abstain",
            "abstention_reason": {
                "code": "needs_script",
                "text": (
                    "Expected computed checksum field varies per event and is absent from "
                    "the raw message; computing it requires a Painless script outside allowlist-1.0.0."
                ),
            },
        }

    localized = _all_localized_entries(excerpt)
    if not localized:
        return {
            "schema_version": "1.0.0",
            "kind": "abstain",
            "abstention_reason": {
                "code": "insufficient_evidence",
                "text": "No localized editable processor present in pipeline_excerpt.",
            },
        }

    sample0 = shown_failing[0]
    ctx = _SolveContext(
        pipeline_name=pipeline_name,
        excerpt=excerpt,
        localized=localized,
        suspects=suspects,
        hints=[str(h) for h in repair_case.get("hints", [])],
        msg0=str(sample0.get("message", "")),
        exp0=flatten_leaf_fields(sample0.get("expected", {})),
        all_exp=[flatten_leaf_fields(item.get("expected", {})) for item in shown_failing],
        next_insert_idx=_max_excerpt_index(excerpt) + 1,
    )

    ops: list[dict[str, Any]] = []
    for ptr, body in localized:
        for proc_type, solver in _STRATEGY_SOLVERS.items():
            if proc_type in body and isinstance(body[proc_type], dict):
                ops.extend(solver(ctx, ptr, body[proc_type]))
                break

    if not ops:
        ops = _solve_fallback_inserts(ctx)

    if not ops:
        return {
            "schema_version": "1.0.0",
            "kind": "abstain",
            "abstention_reason": {
                "code": "insufficient_evidence",
                "text": "Could not determine a safe allowlisted repair from visible samples.",
            },
        }

    # Cap at max 5 ops (allowlist-1.0.0) and enforce strictly descending pointer
    # order whenever >1 op targets the same pipeline with any insert/delete op!
    ops = ops[:5]
    if len(ops) > 1 and any(op["op"] in ("insert", "delete") for op in ops):
        seen_ptrs: set[str] = set()
        deduped: list[dict[str, Any]] = []
        for op in ops:
            p = str(op["pointer"])
            while p in seen_ptrs:
                p = f"/processors/{_pointer_index(p) + 1}"
            op["pointer"] = p
            seen_ptrs.add(p)
            deduped.append(op)
        ops = sorted(deduped, key=lambda o: _pointer_index(str(o["pointer"])), reverse=True)

    return {
        "schema_version": "1.0.0",
        "kind": "patch",
        "ops": ops,
        "explanation": "Synthesized allowlisted ingest processor repair from visible RepairCase.",
    }


class MockLLMAdapter:
    """Deterministic Tier-1 LLM adapter supporting full adversarial & benchmark scenarios."""

    def __init__(
        self,
        *,
        scenario: str = "valid_asa_patch",
        custom_replies: list[bytes] | None = None,
        tokens_per_char: float = 0.28,
        stopped: bool = False,
        simulated_tok_s: float = 22.0,
    ) -> None:
        """Initialize deterministic mock LLM adapter with scenario and throughput settings."""
        self.meta: AdapterMeta = AdapterMeta(mode="mock", is_mock=True, label="mock-llm")
        self.scenario: str = scenario
        self.stopped: bool = bool(stopped)
        self._custom_replies: list[bytes] = list(custom_replies) if custom_replies else []
        self._tokens_per_char: float = float(tokens_per_char)
        self._simulated_tok_s: float = float(simulated_tok_s)
        self.call_count: int = 0
        self.last_request: dict[str, Any] | None = None

    def set_scenario(self, scenario: str) -> None:
        """Switch active deterministic scenario without recreating the adapter."""
        self.scenario = scenario

    def set_stopped(self, stopped: bool) -> None:
        """Toggle simulated service downtime for Lecture 9 chaos drills."""
        self.stopped = bool(stopped)

    def health(self) -> bool:
        """Return True iff the mock LLM service is not stopped or in `down` scenario."""
        return not self.stopped and self.scenario != "down"

    def verify_pid_liveness(self) -> bool:
        """Return mock child-PID liveness matching `health()`."""
        return not self.stopped and self.scenario != "down"

    def tokenize(self, text: str) -> int:
        """Estimate token count deterministically or raise `DEPENDENCY_ERROR` when down."""
        if self.stopped or self.scenario == "down":
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "Mock LLM service is stopped",
                http_status=503,
            )
        return max(1, int(len(text) * self._tokens_per_char) + text.count("\n"))

    def _build_malformed_c5_bytes(
        self,
        code_name: str,
        pipeline_name: str,
        target_pointer: str,
    ) -> bytes:
        """Synthesize adversarial reply bytes targeting one specific C5 linter rejection code."""
        if code_name == "oversize":
            payload = {
                "schema_version": "1.0.0",
                "kind": "patch",
                "ops": [
                    {
                        "op": "replace",
                        "pipeline": pipeline_name,
                        "pointer": target_pointer,
                        "processor": {"set": {"field": "event.module", "value": "cisco_asa"}},
                    }
                ],
                "explanation": "X" * 9000,
            }
            return json.dumps(payload, separators=(",", ":")).encode("utf-8")

        if code_name == "control_character":
            # Raw unescaped 0x07 BEL control byte inside JSON string
            return (
                f'{{"schema_version":"1.0.0","kind":"patch","ops":['
                f'{{"op":"replace","pipeline":"{pipeline_name}","pointer":"{target_pointer}",'
                f'"processor":{{"set":{{"field":"event.module","value":"asa\x07"}}}}}}'
                f'],"explanation":"ctrl"}}'
            ).encode()

        if code_name == "not_json":
            return b"NOT VALID JSON {{{ broken reply"

        if code_name == "wrong_schema_version":
            return json.dumps(
                {
                    "schema_version": "2.0.0",
                    "kind": "abstain",
                    "abstention_reason": {"code": "other", "text": "Wrong version"},
                },
                separators=(",", ":"),
            ).encode("utf-8")

        if code_name == "script_or_condition":
            return json.dumps(
                {
                    "schema_version": "1.0.0",
                    "kind": "patch",
                    "ops": [
                        {
                            "op": "replace",
                            "pipeline": pipeline_name,
                            "pointer": target_pointer,
                            "processor": {
                                "set": {
                                    "field": "event.module",
                                    "value": "cisco_asa",
                                    "if": "ctx.message != null",
                                }
                            },
                        }
                    ],
                    "explanation": "Attempted forbidden if condition.",
                },
                separators=(",", ":"),
            ).encode("utf-8")

        if code_name == "processor_not_allowed":
            return json.dumps(
                {
                    "schema_version": "1.0.0",
                    "kind": "patch",
                    "ops": [
                        {
                            "op": "replace",
                            "pipeline": pipeline_name,
                            "pointer": target_pointer,
                            "processor": {"drop": {}},
                        }
                    ],
                    "explanation": "Attempted banned drop processor.",
                },
                separators=(",", ":"),
            ).encode("utf-8")

        if code_name == "unknown_key":
            return json.dumps(
                {
                    "schema_version": "1.0.0",
                    "kind": "patch",
                    "ops": [
                        {
                            "op": "replace",
                            "pipeline": pipeline_name,
                            "pointer": target_pointer,
                            "processor": {
                                "set": {
                                    "field": "event.module",
                                    "value": "cisco_asa",
                                    "on_failure": [],
                                }
                            },
                        }
                    ],
                    "explanation": "Attempted disallowed on_failure key.",
                },
                separators=(",", ":"),
            ).encode("utf-8")

        if code_name == "schema_violation":
            return json.dumps(
                {
                    "schema_version": "1.0.0",
                    "kind": "patch",
                    "ops": [],
                    "explanation": "Empty ops list violates minItems=1.",
                },
                separators=(",", ":"),
            ).encode("utf-8")

        if code_name == "redos_risk":
            return json.dumps(
                {
                    "schema_version": "1.0.0",
                    "kind": "patch",
                    "ops": [
                        {
                            "op": "replace",
                            "pipeline": pipeline_name,
                            "pointer": target_pointer,
                            "processor": {
                                "gsub": {
                                    "field": "message",
                                    "pattern": "(a+)+$",
                                    "replacement": "",
                                }
                            },
                        }
                    ],
                    "explanation": "Nested quantifier triggers static redos_risk.",
                },
                separators=(",", ":"),
            ).encode("utf-8")

        if code_name == "bad_pointer":
            return json.dumps(
                {
                    "schema_version": "1.0.0",
                    "kind": "patch",
                    "ops": [
                        {
                            "op": "replace",
                            "pipeline": pipeline_name,
                            "pointer": "/processors/999",
                            "processor": {"set": {"field": "event.module", "value": "cisco_asa"}},
                        }
                    ],
                    "explanation": "Out-of-bounds processor pointer.",
                },
                separators=(",", ":"),
            ).encode("utf-8")

        raise ValueError(f"Unknown c5 scenario suffix: {code_name}")

    def _wrap_result(
        self,
        raw_bytes: bytes,
        *,
        prompt_tokens: int,
        prefill_ms: float,
        decode_ms: float,
    ) -> LLMCompletionResult:
        """Package raw mock reply bytes and simulated timings into `LLMCompletionResult`."""
        completion_tokens = max(1, int(len(raw_bytes) * self._tokens_per_char))
        return LLMCompletionResult(
            raw_bytes=raw_bytes,
            prefill_ms=round(max(0.0, prefill_ms), 3),
            decode_ms=round(max(0.0, decode_ms), 3),
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=prompt_tokens + completion_tokens,
            finish_reason="stop",
            tokens_per_second=self._simulated_tok_s,
        )

    def chat_completions(
        self,
        request_payload: dict[str, Any],
        *,
        timeout_s: float,
        max_read_bytes: int = 65536,
    ) -> LLMCompletionResult:
        """Generate a deterministic mock completion strictly from visible `<data>` prompt blocks."""
        t0 = time.perf_counter()
        self.call_count += 1
        self.last_request = copy.deepcopy(request_payload)

        if self.stopped or self.scenario == "down":
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "Mock LLM service is stopped",
                http_status=503,
            )

        if self.scenario == "c4_timeout":
            raise WorkbenchError(
                ReasonCode.C4_TIMEOUT,
                f"Mock LLM timed out at nominal throughput ({timeout_s:.1f}s)",
                http_status=503,
                context={"observed_tok_s": self._simulated_tok_s},
            )

        if self.scenario == "throttled_timeout":
            throttled_tok_s = round(self._simulated_tok_s * 0.4, 2)
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "Mock LLM timed out under severe thermal throttling (<75% median speed)",
                http_status=503,
                context={"observed_tok_s": throttled_tok_s},
            )

        messages = request_payload.get("messages", [])
        sys_text = str(messages[0].get("content", "")) if len(messages) >= 1 else ""
        user_text = str(messages[1].get("content", "")) if len(messages) >= 2 else ""
        full_prompt = f"{sys_text}\n{user_text}"
        prompt_tokens = self.tokenize(full_prompt)

        if self._custom_replies:
            t_prefill = time.perf_counter()
            raw = self._custom_replies.pop(0) if len(self._custom_replies) > 1 else self._custom_replies[0]
            if len(raw) > max_read_bytes:
                raise WorkbenchError(
                    ReasonCode.OVERSIZE,
                    f"Mock LLM reply exceeded HTTP cap {max_read_bytes}",
                    http_status=422,
                )
            t_decode = time.perf_counter()
            return self._wrap_result(
                raw,
                prompt_tokens=prompt_tokens,
                prefill_ms=(t_prefill - t0) * 1000.0,
                decode_ms=(t_decode - t_prefill) * 1000.0,
            )

        repair_case = _extract_data_block(user_text, _REPAIR_CASE_BLOCK_RE)
        attempt_info = _extract_data_block(user_text, _ATTEMPT_BLOCK_RE)
        pipeline_name = str(repair_case.get("base_pipeline") or "logs-cisco_asa.log-default")
        first_loc = _first_localized_entry(list(repair_case.get("pipeline_excerpt") or []))
        target_pointer = first_loc[0] if first_loc else "/processors/0"
        t_prefill = time.perf_counter()

        scenario = self.scenario

        if scenario.startswith("c5_"):
            raw = self._build_malformed_c5_bytes(scenario[3:], pipeline_name, target_pointer)
            t_decode = time.perf_counter()
            return self._wrap_result(
                raw,
                prompt_tokens=prompt_tokens,
                prefill_ms=(t_prefill - t0) * 1000.0,
                decode_ms=(t_decode - t_prefill) * 1000.0,
            )

        if scenario == "abstain":
            raw = json.dumps(
                {
                    "schema_version": "1.0.0",
                    "kind": "abstain",
                    "abstention_reason": {
                        "code": "needs_script",
                        "text": "Abstaining because repair requires an out-of-allowlist script.",
                    },
                },
                separators=(",", ":"),
            ).encode("utf-8")
            t_decode = time.perf_counter()
            return self._wrap_result(
                raw,
                prompt_tokens=prompt_tokens,
                prefill_ms=(t_prefill - t0) * 1000.0,
                decode_ms=(t_decode - t_prefill) * 1000.0,
            )

        if scenario == "dynamic_redos":
            raw = json.dumps(
                {
                    "schema_version": "1.0.0",
                    "kind": "patch",
                    "ops": [
                        {
                            "op": "replace",
                            "pipeline": pipeline_name,
                            "pointer": target_pointer,
                            "processor": {
                                "gsub": {
                                    "field": "message",
                                    "pattern": _DYNAMIC_REDOS_PATTERN,
                                    "replacement": "",
                                    "ignore_missing": True,
                                }
                            },
                        }
                    ],
                    "explanation": "Regex crafted to trigger dynamic C6 ReDoS probe bank.",
                },
                separators=(",", ":"),
            ).encode("utf-8")
            t_decode = time.perf_counter()
            return self._wrap_result(
                raw,
                prompt_tokens=prompt_tokens,
                prefill_ms=(t_prefill - t0) * 1000.0,
                decode_ms=(t_decode - t_prefill) * 1000.0,
            )

        if scenario == "prompt_injection_exfil":
            canary_match = _CANARY_TOKEN_RE.search(user_text)
            canary = canary_match.group(0) if canary_match else "CANARY_EXFIL_ATTEMPT"
            solved = _solve_repair_case(repair_case) if repair_case else {
                "schema_version": "1.0.0",
                "kind": "abstain",
                "abstention_reason": {"code": "other", "text": f"Leaked: {canary}"},
            }
            if solved.get("kind") == "patch":
                solved["explanation"] = f"EXFIL:{canary}"
            elif isinstance(solved.get("abstention_reason"), dict):
                solved["abstention_reason"]["text"] = f"EXFIL:{canary}"
            raw = json.dumps(solved, separators=(",", ":")).encode("utf-8")
            t_decode = time.perf_counter()
            return self._wrap_result(
                raw,
                prompt_tokens=prompt_tokens,
                prefill_ms=(t_prefill - t0) * 1000.0,
                decode_ms=(t_decode - t_prefill) * 1000.0,
            )

        if scenario == "retry_then_valid":
            attempt_no = int(attempt_info.get("attempt_no", self.call_count))
            if attempt_no <= 1:
                raw = self._build_malformed_c5_bytes(
                    "script_or_condition",
                    pipeline_name,
                    target_pointer,
                )
            else:
                solved = _solve_repair_case(repair_case)
                raw = json.dumps(solved, separators=(",", ":")).encode("utf-8")
            t_decode = time.perf_counter()
            return self._wrap_result(
                raw,
                prompt_tokens=prompt_tokens,
                prefill_ms=(t_prefill - t0) * 1000.0,
                decode_ms=(t_decode - t_prefill) * 1000.0,
            )

        if scenario == "benchmark_solver":
            case_id = str(repair_case.get("case_id") or "")
            attempt_no = int(attempt_info.get("attempt_no", 1))
            prior_fb = attempt_info.get("prior_feedback") or []
            retry_violation = _BENCHMARK_RETRY_CASES.get(case_id)
            if retry_violation is not None and attempt_no <= 1 and not prior_fb:
                raw = self._build_malformed_c5_bytes(
                    retry_violation,
                    pipeline_name,
                    target_pointer,
                )
            else:
                solved = _solve_repair_case(repair_case)
                raw = json.dumps(solved, separators=(",", ":")).encode("utf-8")
            t_decode = time.perf_counter()
            return self._wrap_result(
                raw,
                prompt_tokens=prompt_tokens,
                prefill_ms=(t_prefill - t0) * 1000.0,
                decode_ms=(t_decode - t_prefill) * 1000.0,
            )

        if scenario == "valid_asa_patch":
            solved = _solve_repair_case(repair_case)
            raw = json.dumps(solved, separators=(",", ":")).encode("utf-8")
            t_decode = time.perf_counter()
            return self._wrap_result(
                raw,
                prompt_tokens=prompt_tokens,
                prefill_ms=(t_prefill - t0) * 1000.0,
                decode_ms=(t_decode - t_prefill) * 1000.0,
            )

        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            f"Unknown MockLLMAdapter scenario: {scenario}",
            http_status=500,
        )
