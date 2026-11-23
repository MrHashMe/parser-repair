"""C3 Localizer: verbose step-by-step processor fault localization on eval-es (Layer 2).

Runs `_ingest/pipeline/_simulate?verbose=true` on `eval-es` via read-only
`ESReadClient` over `shown_failing` events and traces:
1. `pipeline_error` — explicit Elasticsearch processor errors;
2. `value_divergence` — silent wrong value/JSON type emitted or left unfixed;
3. `missing_field` — expected ECS fields absent after pipeline execution;
4. `upstream_setter` — upstream processors setting fields consumed by failing steps.

Never leaks raw log line payloads into hints or suspect entries.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Literal

from parser_repair.core.es_access import ESReadClient

DivergenceKind = Literal[
    "pipeline_error",
    "missing_field",
    "value_divergence",
    "upstream_setter",
]

_KIND_PRIORITY: dict[DivergenceKind, int] = {
    "pipeline_error": 4,
    "value_divergence": 3,
    "missing_field": 2,
    "upstream_setter": 1,
}

_GROK_CAPTURE_RE: re.Pattern[str] = re.compile(
    r"%\{[A-Z0-9_]+:(?P<field>[a-zA-Z0-9_.-]+)(?::(?P<ctype>[a-z]+))?\}"
)
_ONIG_CAPTURE_RE: re.Pattern[str] = re.compile(r"\(\?<([a-zA-Z0-9_.-]+)>")
_DISSECT_CAPTURE_RE: re.Pattern[str] = re.compile(r"%\{([^}]*)\}")
_IF_CONTAINS_RE: re.Pattern[str] = re.compile(
    r"ctx\.message(?:\?\.|\.)contains\(\s*['\"]([^'\"]+)['\"]\s*\)"
)
_DEFAULT_CRITICAL_FIELDS: frozenset[str] = frozenset(
    {
        "event.code",
        "event.action",
        "event.outcome",
        "source.ip",
        "source.port",
        "destination.ip",
        "destination.port",
        "network.transport",
        "user.name",
    }
)


@dataclass(frozen=True)
class LocalizationResult:
    """Top 0-3 ranked suspect processor pointers and structural hints for RepairCase v1."""

    suspects: list[dict[str, Any]]
    hints: list[str]
    elapsed_ms: float


def _flatten_leaf_fields(doc: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in doc.items():
        full = f"{prefix}.{key}" if prefix else key
        if isinstance(val, dict) and val:
            out.update(_flatten_leaf_fields(val, full))
        else:
            out[full] = val
    return out


def _strict_eq(actual: Any, expected: Any) -> bool:
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _strict_eq(a, b) for a, b in zip(actual, expected, strict=True)
        )
    if isinstance(expected, dict):
        if set(actual.keys()) != set(expected.keys()):
            return False
        return all(_strict_eq(actual[k], expected[k]) for k in expected)
    return bool(actual == expected)


def _unpack_processor(proc: Any) -> tuple[str, dict[str, Any]]:
    if isinstance(proc, dict) and len(proc) == 1:
        ptype, raw_params = next(iter(proc.items()))
        if isinstance(raw_params, dict):
            return (str(ptype), raw_params)
        return (str(ptype), {})
    return ("unknown", {})


def _processor_reads(ptype: str, params: dict[str, Any]) -> set[str]:
    reads: set[str] = set()
    field = params.get("field")
    if isinstance(field, str) and field:
        reads.add(field)
    copy_from = params.get("copy_from")
    if ptype == "set" and isinstance(copy_from, str) and copy_from:
        reads.add(copy_from)
    return reads


def _processor_targets(ptype: str, params: dict[str, Any]) -> tuple[set[str], set[str]]:
    """Return `(exact_target_fields, target_prefixes)` declared by a processor."""
    exact: set[str] = set()
    prefixes: set[str] = set()

    if ptype == "grok":
        for pat in params.get("patterns", []):
            s = str(pat)
            for m in _GROK_CAPTURE_RE.finditer(s):
                exact.add(m.group("field"))
            for m in _ONIG_CAPTURE_RE.finditer(s):
                exact.add(m.group(1))
    elif ptype == "dissect":
        pat = str(params.get("pattern", ""))
        for m in _DISSECT_CAPTURE_RE.finditer(pat):
            tok = m.group(1).strip()
            if not tok or tok.startswith("?"):
                continue
            key = tok.lstrip("+").rstrip("->").split("/", 1)[0]
            if key:
                exact.add(key)
    elif ptype == "kv":
        target = params.get("target_field")
        prefix = str(params.get("prefix", ""))
        include_keys = params.get("include_keys")
        if isinstance(include_keys, list) and include_keys:
            for k in include_keys:
                ks = str(k)
                full = f"{target}.{prefix}{ks}" if target else f"{prefix}{ks}"
                exact.add(full)
        elif isinstance(target, str) and target:
            prefixes.add(f"{target}.{prefix}" if prefix else f"{target}.")
    elif ptype == "rename":
        tf = params.get("target_field")
        if isinstance(tf, str) and tf:
            exact.add(tf)
    elif ptype == "date":
        tf = params.get("target_field")
        exact.add(str(tf) if isinstance(tf, str) and tf else "@timestamp")
    elif ptype in ("convert", "split"):
        tf = params.get("target_field") or params.get("field")
        if isinstance(tf, str) and tf:
            exact.add(tf)
    elif ptype in ("gsub", "set"):
        f = params.get("field")
        if isinstance(f, str) and f:
            exact.add(f)
    elif ptype == "json":
        tf = params.get("target_field") or params.get("field")
        if isinstance(tf, str) and tf and not params.get("add_to_root"):
            exact.add(tf)
            prefixes.add(f"{tf}.")

    return (exact, prefixes)


def _targets_field(ptype: str, params: dict[str, Any], field_name: str) -> bool:
    exact, prefixes = _processor_targets(ptype, params)
    if field_name in exact:
        return True
    return any(field_name.startswith(pref) for pref in prefixes)


def _has_active_int_convert(
    processors: list[dict[str, Any]],
    port_field: str,
    sample_message: str,
) -> bool:
    """Return True if an unconditional or matching `convert` to int/long exists for `port_field`."""
    for proc in processors:
        ptype, params = _unpack_processor(proc)
        if ptype != "convert":
            continue
        target = str(params.get("target_field") or params.get("field") or "")
        if target != port_field:
            continue
        if params.get("type") not in ("integer", "long"):
            continue
        if_expr = params.get("if")
        if if_expr is None:
            return True
        m_contains = _IF_CONTAINS_RE.fullmatch(str(if_expr).strip())
        if m_contains is not None and m_contains.group(1) in sample_message:
            return True
    return False


def localize_suspects(
    *,
    pipeline: dict[str, Any],
    shown_failing: list[dict[str, Any]],
    es_read: ESReadClient,
    critical_fields: set[str] | frozenset[str] | list[str] | tuple[str, ...] | None = None,
) -> LocalizationResult:
    """Localize top 0-3 suspect processor pointers using verbose `eval-es` simulation."""
    t0 = time.perf_counter()
    processors = pipeline.get("processors", [])
    if not shown_failing or not isinstance(processors, list) or not processors:
        return LocalizationResult(
            suspects=[],
            hints=[],
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    crit_guard: frozenset[str] = _DEFAULT_CRITICAL_FIELDS | frozenset(
        str(f) for f in (critical_fields or ())
    )

    sim_docs = [{"_source": {"message": str(item.get("message", ""))}} for item in shown_failing]
    sim_resp = es_read.simulate("eval-es", pipeline, sim_docs, verbose=True)
    doc_results = sim_resp.get("docs", [])

    scores: dict[int, float] = {}
    best_kind: dict[int, DivergenceKind] = {}
    hints: list[str] = []
    seen_hints: set[str] = set()

    def _add_hint(text: str) -> None:
        cleaned = text.strip()[:500]
        if cleaned and cleaned not in seen_hints and len(hints) < 20:
            seen_hints.add(cleaned)
            hints.append(cleaned)

    def _record_suspect(idx: int, kind: DivergenceKind, weight: float) -> None:
        if not (0 <= idx < len(processors)):
            return
        scores[idx] = scores.get(idx, 0.0) + weight
        prev = best_kind.get(idx)
        if prev is None or _KIND_PRIORITY[kind] > _KIND_PRIORITY[prev]:
            best_kind[idx] = kind

    n_procs = len(processors)
    unpacked = [_unpack_processor(p) for p in processors]

    for item, doc_res in zip(shown_failing, doc_results, strict=False):
        if not isinstance(doc_res, dict):
            continue
        raw_msg = str(item.get("message", ""))
        expected_raw = item.get("expected")
        expected_flat = (
            _flatten_leaf_fields(expected_raw) if isinstance(expected_raw, dict) else {}
        )
        proc_results = doc_res.get("processor_results", [])
        if not isinstance(proc_results, list):
            proc_results = []

        prev_flat: dict[str, Any] = {"message": raw_msg}
        field_last_writer: dict[str, int] = {}
        step_upstream_writers: dict[int, set[int]] = {}
        executed_indices: list[int] = []
        errored = False
        final_source_doc = doc_res.get("doc", {}).get("_source", {})
        final_flat_all = (
            _flatten_leaf_fields(final_source_doc) if isinstance(final_source_doc, dict) else {}
        )
        final_divergent_keys: set[str] = {
            k
            for k, exp_v in expected_flat.items()
            if k != "message"
            and (k not in final_flat_all or not _strict_eq(final_flat_all[k], exp_v))
        }
        final_spurious_critical_keys: set[str] = (
            {
                k
                for k in final_flat_all
                if k != "message"
                and k not in expected_flat
                and (k in crit_guard or any(k.startswith(f"{cf}.") for cf in crit_guard))
            }
            if expected_flat
            else set()
        )

        for step_idx, pr in enumerate(proc_results):
            if step_idx >= n_procs or not isinstance(pr, dict):
                continue
            ptype, params = unpacked[step_idx]
            status = str(pr.get("status", ""))

            if status == "skipped":
                continue

            if status == "error" or "error" in pr:
                if bool(params.get("ignore_failure", False)):
                    # Non-fatal ignored failure: continue tracing downstream steps so real
                    # fatal errors or silent-corruption culprits downstream are localized.
                    executed_indices.append(step_idx)
                    cur_err_source = pr.get("doc", {}).get("_source", {})
                    if isinstance(cur_err_source, dict):
                        prev_flat = _flatten_leaf_fields(cur_err_source)
                    continue
                errored = True
                raw_err = pr.get("error")
                err_info: dict[str, Any] = raw_err if isinstance(raw_err, dict) else {}
                err_type = str(err_info.get("type", "processor_error"))
                src_field = str(params.get("field", "message"))
                _record_suspect(step_idx, "pipeline_error", 100.0)
                _add_hint(
                    f"Processor /processors/{step_idx} ({ptype}) raised {err_type} "
                    f"on field '{src_field}'."
                )

                for rf in _processor_reads(ptype, params):
                    if rf != "message" and rf in field_last_writer:
                        u_idx = field_last_writer[rf]
                        if u_idx != step_idx:
                            _record_suspect(u_idx, "upstream_setter", 35.0)
                            _add_hint(
                                f"Upstream processor /processors/{u_idx} set field '{rf}' "
                                f"consumed by failing /processors/{step_idx}."
                            )

                # Static check: if grok failed and captures integer port untyped without active convert
                if ptype == "grok":
                    patterns = [str(p) for p in params.get("patterns", [])]
                    for port_field in ("destination.port", "source.port"):
                        exp_p = expected_flat.get(port_field)
                        if isinstance(exp_p, int) and not isinstance(exp_p, bool):
                            captured_untyped = any(f":{port_field}}}" in p for p in patterns)
                            if captured_untyped and not _has_active_int_convert(
                                processors, port_field, raw_msg
                            ):
                                _add_hint(
                                    f"Expected integer field '{port_field}' lacks an active "
                                    "integer convert processor."
                                )
                break

            executed_indices.append(step_idx)
            cur_source = pr.get("doc", {}).get("_source", {})
            cur_flat = (
                _flatten_leaf_fields(cur_source) if isinstance(cur_source, dict) else dict(prev_flat)
            )

            changed_keys = {
                k
                for k, v in cur_flat.items()
                if k not in prev_flat or not _strict_eq(prev_flat[k], v)
            }
            # Record prior writers BEFORE overwriting field_last_writer[k] = step_idx
            # so mutating steps still accurately attribute their upstream writers.
            prev_writers: dict[str, int] = {
                k: field_last_writer[k]
                for k in changed_keys
                if k in field_last_writer
            }
            step_read_upstreams: set[int] = set()
            for rf in _processor_reads(ptype, params):
                if rf != "message":
                    prev_w = prev_writers.get(rf, field_last_writer.get(rf))
                    if prev_w is not None and prev_w != step_idx:
                        step_read_upstreams.add(prev_w)
            if step_read_upstreams:
                step_upstream_writers[step_idx] = step_read_upstreams

            for k in changed_keys:
                field_last_writer[k] = step_idx

            # Check fields created or mutated by this step against finally-divergent expected fields
            for k in sorted(changed_keys):
                if k == "message":
                    continue
                if k in expected_flat:
                    if k in final_divergent_keys and not _strict_eq(cur_flat[k], expected_flat[k]):
                        bonus = 20.0 if ptype != "grok" else 0.0
                        _record_suspect(step_idx, "value_divergence", 60.0 + bonus)
                        _add_hint(
                            f"Processor /processors/{step_idx} ({ptype}) produced divergent "
                            f"value/type for '{k}' (expected {type(expected_flat[k]).__name__})."
                        )
                elif k in final_spurious_critical_keys:
                    _record_suspect(step_idx, "value_divergence", 80.0)
                    _add_hint(
                        f"Processor /processors/{step_idx} ({ptype}) emitted unexpected "
                        f"critical field '{k}'."
                    )
                elif k in final_flat_all:
                    # Unexpected key persists to final doc; check if it stole a missing expected field's value
                    val = cur_flat[k]
                    for exp_k, exp_v in expected_flat.items():
                        if exp_k in final_divergent_keys and exp_k not in final_flat_all and _strict_eq(val, exp_v):
                            _record_suspect(step_idx, "missing_field", 80.0)
                            _add_hint(
                                f"Processor /processors/{step_idx} ({ptype}) wrote '{k}' "
                                f"instead of expected field '{exp_k}'."
                            )
                            break

            # Detect ineffective/no-op transforming processors (e.g. convert type=string, wrong gsub)
            if ptype in ("convert", "gsub", "split", "date", "set"):
                target_field = str(params.get("target_field") or params.get("field") or "")
                if (
                    target_field
                    and target_field in final_divergent_keys
                    and target_field in cur_flat
                    and not _strict_eq(cur_flat[target_field], expected_flat[target_field])
                ):
                    _record_suspect(step_idx, "value_divergence", 90.0)
                    _add_hint(
                        f"Processor /processors/{step_idx} ({ptype}) left '{target_field}' "
                        f"divergent from expected {type(expected_flat[target_field]).__name__}."
                    )
                    src_field = str(params.get("field") or target_field)
                    upstream_idx = prev_writers.get(target_field)
                    if upstream_idx is None:
                        upstream_idx = field_last_writer.get(target_field)
                    if upstream_idx is None or upstream_idx == step_idx:
                        upstream_idx = prev_writers.get(src_field)
                        if upstream_idx is None:
                            upstream_idx = field_last_writer.get(src_field)
                    if upstream_idx is not None and upstream_idx != step_idx:
                        _record_suspect(upstream_idx, "upstream_setter", 25.0)

            prev_flat = cur_flat

        # Post-execution missing-field attribution (for silent omissions without fatal errors)
        if not errored and expected_flat:
            final_source = doc_res.get("doc", {}).get("_source", {})
            final_flat = (
                _flatten_leaf_fields(final_source) if isinstance(final_source, dict) else prev_flat
            )
            missing_fields = sorted(
                k for k in expected_flat if k != "message" and k not in final_flat
            )
            for mk in missing_fields:
                matched_exec = [
                    idx
                    for idx in executed_indices
                    if _targets_field(unpacked[idx][0], unpacked[idx][1], mk)
                ]
                if matched_exec:
                    for idx in matched_exec:
                        _record_suspect(idx, "missing_field", 75.0)
                        _add_hint(
                            f"Processor /processors/{idx} ({unpacked[idx][0]}) failed to "
                            f"produce expected field '{mk}'."
                        )
                        for rf in _processor_reads(unpacked[idx][0], unpacked[idx][1]):
                            if rf != "message" and rf in field_last_writer:
                                u_idx = field_last_writer[rf]
                                if u_idx != idx:
                                    _record_suspect(u_idx, "upstream_setter", 20.0)
                else:
                    # Attribute to executed extraction processor (kv/grok/dissect/json)
                    extractors = [
                        idx
                        for idx in executed_indices
                        if unpacked[idx][0] in ("kv", "grok", "dissect", "json")
                    ]
                    if extractors:
                        primary_idx = extractors[-1]
                        _record_suspect(primary_idx, "missing_field", 30.0)
                        _add_hint(
                            f"Expected field '{mk}' was missing after /processors/{primary_idx} "
                            f"({unpacked[primary_idx][0]})."
                        )

            # Ensure upstream setters of top non-grok suspects are surfaced when relevant
            for idx in list(scores.keys()):
                if best_kind.get(idx) in ("value_divergence", "missing_field"):
                    for u_idx in sorted(step_upstream_writers.get(idx, set())):
                        if u_idx != idx and u_idx not in scores:
                            _record_suspect(u_idx, "upstream_setter", 15.0)
                    ptype, params = unpacked[idx]
                    for rf in _processor_reads(ptype, params):
                        if rf != "message" and rf in field_last_writer:
                            u_idx = field_last_writer[rf]
                            if u_idx != idx and u_idx not in scores:
                                _record_suspect(u_idx, "upstream_setter", 15.0)

    ranked_indices = sorted(
        scores.keys(),
        key=lambda idx: (-scores[idx], -_KIND_PRIORITY[best_kind[idx]], idx),
    )[:3]

    suspects: list[dict[str, Any]] = [
        {
            "rank": rank,
            "pointer": f"/processors/{idx}",
            "divergence_kind": best_kind[idx],
        }
        for rank, idx in enumerate(ranked_indices, start=1)
    ]

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return LocalizationResult(suspects=suspects, hints=hints, elapsed_ms=elapsed_ms)


__all__ = [
    "DivergenceKind",
    "LocalizationResult",
    "localize_suspects",
]
