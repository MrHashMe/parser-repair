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

import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Literal

from parser_repair.core.es_access import ESReadClient
from parser_repair.core.grok_mapping import (
    DISSECT_TOKEN_RE,
    GROK_TOKEN_RE,
    ONIG_NAMED_GROUP_RE,
    flatten_leaf_fields,
)

logger = logging.getLogger(__name__)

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


def _strict_eq(actual: Any, expected: Any) -> bool:
    """Compare two JSON-compatible values using strict runtime type and value equality."""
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
    """Return `(processor_type, params_dict)` for a single-key ES processor entry."""
    if isinstance(proc, dict) and len(proc) == 1:
        ptype, raw_params = next(iter(proc.items()))
        if isinstance(raw_params, dict):
            return (str(ptype), raw_params)
        return (str(ptype), {})
    return ("unknown", {})


def _processor_reads(ptype: str, params: dict[str, Any]) -> set[str]:
    """Return input field names read by a processor."""
    reads: set[str] = set()
    field = params.get("field")
    if isinstance(field, str) and field:
        reads.add(field)
    copy_from = params.get("copy_from")
    if ptype == "set" and isinstance(copy_from, str) and copy_from:
        reads.add(copy_from)
    return reads


def _grok_targets(params: dict[str, Any]) -> set[str]:
    """Extract named capture fields declared by a `grok` processor."""
    exact: set[str] = set()
    for pat in params.get("patterns", []):
        s = str(pat)
        for m in GROK_TOKEN_RE.finditer(s):
            field_name = m.group("field")
            if field_name:
                exact.add(field_name)
        for m in ONIG_NAMED_GROUP_RE.finditer(s):
            exact.add(m.group(1))
    return exact


def _dissect_targets(params: dict[str, Any]) -> set[str]:
    """Extract target fields declared by a `dissect` processor pattern."""
    exact: set[str] = set()
    pat = str(params.get("pattern", ""))
    for m in DISSECT_TOKEN_RE.finditer(pat):
        tok = m.group(1).strip()
        if not tok or tok.startswith("?"):
            continue
        key = tok.lstrip("+").rstrip("->").split("/", 1)[0]
        if key:
            exact.add(key)
    return exact


def _kv_targets(params: dict[str, Any]) -> tuple[set[str], set[str]]:
    """Extract exact target fields and target prefixes declared by a `kv` processor."""
    exact: set[str] = set()
    prefixes: set[str] = set()
    target = params.get("target_field")
    prefix = str(params.get("prefix", ""))
    include_keys = params.get("include_keys")
    if isinstance(include_keys, list) and include_keys:
        for k in include_keys:
            ks = str(k)
            exact.add(f"{target}.{prefix}{ks}" if target else f"{prefix}{ks}")
    elif isinstance(target, str) and target:
        prefixes.add(f"{target}.{prefix}" if prefix else f"{target}.")
    return (exact, prefixes)


def _processor_targets(ptype: str, params: dict[str, Any]) -> tuple[set[str], set[str]]:
    """Return `(exact_target_fields, target_prefixes)` declared by a processor."""
    if ptype == "grok":
        return (_grok_targets(params), set())
    if ptype == "dissect":
        return (_dissect_targets(params), set())
    if ptype == "kv":
        return _kv_targets(params)

    exact: set[str] = set()
    prefixes: set[str] = set()
    if ptype == "rename":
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
    """Return True if processor `(ptype, params)` declares `field_name` as a target."""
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


@dataclass
class _LocalizationTracker:
    """Mutable accumulator for ranked suspect scores, kinds, and bounded structural hints."""

    n_procs: int
    scores: dict[int, float] = field(default_factory=dict)
    best_kind: dict[int, DivergenceKind] = field(default_factory=dict)
    hints: list[str] = field(default_factory=list)
    seen_hints: set[str] = field(default_factory=set)

    def add_hint(self, text: str) -> None:
        """Append a deduplicated structural hint capped at 20 entries and 500 chars."""
        cleaned = text.strip()[:500]
        if cleaned and cleaned not in self.seen_hints and len(self.hints) < 20:
            self.seen_hints.add(cleaned)
            self.hints.append(cleaned)

    def record_suspect(self, idx: int, kind: DivergenceKind, weight: float) -> None:
        """Accumulate weighted score and highest-priority divergence kind for processor `idx`."""
        if not (0 <= idx < self.n_procs):
            return
        self.scores[idx] = self.scores.get(idx, 0.0) + weight
        prev = self.best_kind.get(idx)
        if prev is None or _KIND_PRIORITY[kind] > _KIND_PRIORITY[prev]:
            self.best_kind[idx] = kind


def _compute_final_divergences(
    doc_res: dict[str, Any],
    expected_flat: dict[str, Any],
    crit_guard: frozenset[str],
) -> tuple[dict[str, Any], set[str], set[str]]:
    """Compute final flattened doc, divergent expected keys, and spurious critical keys."""
    final_source_doc = doc_res.get("doc", {}).get("_source", {})
    final_flat_all = (
        flatten_leaf_fields(final_source_doc) if isinstance(final_source_doc, dict) else {}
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
    return (final_flat_all, final_divergent_keys, final_spurious_critical_keys)


def _trace_fatal_processor_error(
    tracker: _LocalizationTracker,
    *,
    step_idx: int,
    ptype: str,
    params: dict[str, Any],
    pr: dict[str, Any],
    field_last_writer: dict[str, int],
    processors: list[dict[str, Any]],
    expected_flat: dict[str, Any],
    raw_msg: str,
) -> None:
    """Attribute a fatal processor error, its upstream setters, and missing port converts."""
    raw_err = pr.get("error")
    err_info: dict[str, Any] = raw_err if isinstance(raw_err, dict) else {}
    err_type = str(err_info.get("type", "processor_error"))
    src_field = str(params.get("field", "message"))
    tracker.record_suspect(step_idx, "pipeline_error", 100.0)
    tracker.add_hint(
        f"Processor /processors/{step_idx} ({ptype}) raised {err_type} on field '{src_field}'."
    )

    for rf in _processor_reads(ptype, params):
        if rf != "message" and rf in field_last_writer:
            u_idx = field_last_writer[rf]
            if u_idx != step_idx:
                tracker.record_suspect(u_idx, "upstream_setter", 35.0)
                tracker.add_hint(
                    f"Upstream processor /processors/{u_idx} set field '{rf}' "
                    f"consumed by failing /processors/{step_idx}."
                )

    # Static check: grok captures integer port untyped without an active convert
    if ptype == "grok":
        patterns = [str(p) for p in params.get("patterns", [])]
        for port_field in ("destination.port", "source.port"):
            exp_p = expected_flat.get(port_field)
            if isinstance(exp_p, int) and not isinstance(exp_p, bool):
                captured_untyped = any(f":{port_field}}}" in p for p in patterns)
                if captured_untyped and not _has_active_int_convert(
                    processors, port_field, raw_msg
                ):
                    tracker.add_hint(
                        f"Expected integer field '{port_field}' lacks an active "
                        "integer convert processor."
                    )


def _trace_step_mutations(
    tracker: _LocalizationTracker,
    *,
    step_idx: int,
    ptype: str,
    params: dict[str, Any],
    pr: dict[str, Any],
    prev_flat: dict[str, Any],
    field_last_writer: dict[str, int],
    step_upstream_writers: dict[int, set[int]],
    expected_flat: dict[str, Any],
    final_flat_all: dict[str, Any],
    final_divergent_keys: set[str],
    final_spurious_critical_keys: set[str],
) -> dict[str, Any]:
    """Trace field mutations, value divergences, stolen fields, and no-op transforms."""
    cur_source = pr.get("doc", {}).get("_source", {})
    cur_flat = (
        flatten_leaf_fields(cur_source) if isinstance(cur_source, dict) else dict(prev_flat)
    )
    changed_keys = {
        k
        for k, v in cur_flat.items()
        if k not in prev_flat or not _strict_eq(prev_flat[k], v)
    }
    # Record prior writers BEFORE overwriting field_last_writer[k] = step_idx
    prev_writers: dict[str, int] = {
        k: field_last_writer[k] for k in changed_keys if k in field_last_writer
    }
    step_read_upstreams = {
        prev_w
        for rf in _processor_reads(ptype, params)
        if rf != "message"
        and (prev_w := prev_writers.get(rf, field_last_writer.get(rf))) is not None
        and prev_w != step_idx
    }
    if step_read_upstreams:
        step_upstream_writers[step_idx] = step_read_upstreams
    for k in changed_keys:
        field_last_writer[k] = step_idx

    _trace_changed_keys(
        tracker,
        step_idx=step_idx,
        ptype=ptype,
        cur_flat=cur_flat,
        changed_keys=changed_keys,
        expected_flat=expected_flat,
        final_flat_all=final_flat_all,
        final_divergent_keys=final_divergent_keys,
        final_spurious_critical_keys=final_spurious_critical_keys,
    )
    _trace_ineffective_transform(
        tracker,
        step_idx=step_idx,
        ptype=ptype,
        params=params,
        cur_flat=cur_flat,
        prev_writers=prev_writers,
        field_last_writer=field_last_writer,
        expected_flat=expected_flat,
        final_divergent_keys=final_divergent_keys,
    )
    return cur_flat


def _trace_changed_keys(
    tracker: _LocalizationTracker,
    *,
    step_idx: int,
    ptype: str,
    cur_flat: dict[str, Any],
    changed_keys: set[str],
    expected_flat: dict[str, Any],
    final_flat_all: dict[str, Any],
    final_divergent_keys: set[str],
    final_spurious_critical_keys: set[str],
) -> None:
    """Attribute changed keys that diverge, emit spurious criticals, or steal missing values."""
    for k in sorted(changed_keys):
        if k == "message":
            continue
        if k in expected_flat:
            if k in final_divergent_keys and not _strict_eq(cur_flat[k], expected_flat[k]):
                bonus = 20.0 if ptype != "grok" else 0.0
                tracker.record_suspect(step_idx, "value_divergence", 60.0 + bonus)
                tracker.add_hint(
                    f"Processor /processors/{step_idx} ({ptype}) produced divergent "
                    f"value/type for '{k}' (expected {type(expected_flat[k]).__name__})."
                )
        elif k in final_spurious_critical_keys:
            tracker.record_suspect(step_idx, "value_divergence", 80.0)
            tracker.add_hint(
                f"Processor /processors/{step_idx} ({ptype}) emitted unexpected "
                f"critical field '{k}'."
            )
        elif k in final_flat_all:
            # Unexpected key persists; check if it stole a missing expected field's value
            val = cur_flat[k]
            for exp_k, exp_v in expected_flat.items():
                if (
                    exp_k in final_divergent_keys
                    and exp_k not in final_flat_all
                    and _strict_eq(val, exp_v)
                ):
                    tracker.record_suspect(step_idx, "missing_field", 80.0)
                    tracker.add_hint(
                        f"Processor /processors/{step_idx} ({ptype}) wrote '{k}' "
                        f"instead of expected field '{exp_k}'."
                    )
                    break


def _trace_ineffective_transform(
    tracker: _LocalizationTracker,
    *,
    step_idx: int,
    ptype: str,
    params: dict[str, Any],
    cur_flat: dict[str, Any],
    prev_writers: dict[str, int],
    field_last_writer: dict[str, int],
    expected_flat: dict[str, Any],
    final_divergent_keys: set[str],
) -> None:
    """Detect transforming processors that leave their target field divergent."""
    if ptype not in ("convert", "gsub", "split", "date", "set"):
        return
    target_field = str(params.get("target_field") or params.get("field") or "")
    if not (
        target_field
        and target_field in final_divergent_keys
        and target_field in cur_flat
        and not _strict_eq(cur_flat[target_field], expected_flat[target_field])
    ):
        return
    tracker.record_suspect(step_idx, "value_divergence", 90.0)
    tracker.add_hint(
        f"Processor /processors/{step_idx} ({ptype}) left '{target_field}' "
        f"divergent from expected {type(expected_flat[target_field]).__name__}."
    )
    src_field = str(params.get("field") or target_field)
    upstream_idx = prev_writers.get(target_field, field_last_writer.get(target_field))
    if upstream_idx is None or upstream_idx == step_idx:
        upstream_idx = prev_writers.get(src_field, field_last_writer.get(src_field))
    if upstream_idx is not None and upstream_idx != step_idx:
        tracker.record_suspect(upstream_idx, "upstream_setter", 25.0)


def _trace_post_exec_missing_fields(
    tracker: _LocalizationTracker,
    *,
    doc_res: dict[str, Any],
    prev_flat: dict[str, Any],
    expected_flat: dict[str, Any],
    executed_indices: list[int],
    unpacked: list[tuple[str, dict[str, Any]]],
    field_last_writer: dict[str, int],
    step_upstream_writers: dict[int, set[int]],
) -> None:
    """Attribute silently omitted expected fields and surface upstream setters."""
    final_source = doc_res.get("doc", {}).get("_source", {})
    final_flat = (
        flatten_leaf_fields(final_source) if isinstance(final_source, dict) else prev_flat
    )
    missing_fields = sorted(
        k for k in expected_flat if k != "message" and k not in final_flat
    )
    extractors = [
        idx
        for idx in executed_indices
        if unpacked[idx][0] in ("kv", "grok", "dissect", "json")
    ]
    for mk in missing_fields:
        matched_exec = [
            idx
            for idx in executed_indices
            if _targets_field(unpacked[idx][0], unpacked[idx][1], mk)
        ]
        if matched_exec:
            for idx in matched_exec:
                tracker.record_suspect(idx, "missing_field", 75.0)
                tracker.add_hint(
                    f"Processor /processors/{idx} ({unpacked[idx][0]}) failed to "
                    f"produce expected field '{mk}'."
                )
                for rf in _processor_reads(unpacked[idx][0], unpacked[idx][1]):
                    u_idx = field_last_writer.get(rf)
                    if rf != "message" and u_idx is not None and u_idx != idx:
                        tracker.record_suspect(u_idx, "upstream_setter", 20.0)
        elif extractors:
            primary_idx = extractors[-1]
            tracker.record_suspect(primary_idx, "missing_field", 30.0)
            tracker.add_hint(
                f"Expected field '{mk}' was missing after /processors/{primary_idx} "
                f"({unpacked[primary_idx][0]})."
            )

    for idx in list(tracker.scores.keys()):
        if tracker.best_kind.get(idx) not in ("value_divergence", "missing_field"):
            continue
        for u_idx in sorted(step_upstream_writers.get(idx, set())):
            if u_idx != idx and u_idx not in tracker.scores:
                tracker.record_suspect(u_idx, "upstream_setter", 15.0)
        ptype, params = unpacked[idx]
        for rf in _processor_reads(ptype, params):
            u_idx = field_last_writer.get(rf)
            if (
                rf != "message"
                and u_idx is not None
                and u_idx != idx
                and u_idx not in tracker.scores
            ):
                tracker.record_suspect(u_idx, "upstream_setter", 15.0)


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

    n_procs = len(processors)
    unpacked = [_unpack_processor(p) for p in processors]
    tracker = _LocalizationTracker(n_procs=n_procs)

    for item, doc_res in zip(shown_failing, doc_results, strict=False):
        if not isinstance(doc_res, dict):
            continue
        raw_msg = str(item.get("message", ""))
        expected_raw = item.get("expected")
        expected_flat = (
            flatten_leaf_fields(expected_raw) if isinstance(expected_raw, dict) else {}
        )
        raw_pr = doc_res.get("processor_results", [])
        proc_results = raw_pr if isinstance(raw_pr, list) else []

        prev_flat: dict[str, Any] = {"message": raw_msg}
        field_last_writer: dict[str, int] = {}
        step_upstream_writers: dict[int, set[int]] = {}
        executed_indices: list[int] = []
        errored = False
        final_flat_all, final_divergent_keys, final_spurious_critical_keys = (
            _compute_final_divergences(doc_res, expected_flat, crit_guard)
        )

        for step_idx, pr in enumerate(proc_results):
            if step_idx >= n_procs or not isinstance(pr, dict):
                continue
            ptype, params = unpacked[step_idx]
            status = str(pr.get("status", ""))
            if status == "skipped":
                continue

            if status == "error" or pr.get("error") is not None:
                if bool(params.get("ignore_failure", False)):
                    # Non-fatal ignored failure: continue tracing downstream steps so real
                    # fatal errors or silent-corruption culprits downstream are localized.
                    executed_indices.append(step_idx)
                    cur_err_source = pr.get("doc", {}).get("_source", {})
                    if isinstance(cur_err_source, dict):
                        prev_flat = flatten_leaf_fields(cur_err_source)
                    continue
                errored = True
                _trace_fatal_processor_error(
                    tracker,
                    step_idx=step_idx,
                    ptype=ptype,
                    params=params,
                    pr=pr,
                    field_last_writer=field_last_writer,
                    processors=processors,
                    expected_flat=expected_flat,
                    raw_msg=raw_msg,
                )
                break

            executed_indices.append(step_idx)
            prev_flat = _trace_step_mutations(
                tracker,
                step_idx=step_idx,
                ptype=ptype,
                params=params,
                pr=pr,
                prev_flat=prev_flat,
                field_last_writer=field_last_writer,
                step_upstream_writers=step_upstream_writers,
                expected_flat=expected_flat,
                final_flat_all=final_flat_all,
                final_divergent_keys=final_divergent_keys,
                final_spurious_critical_keys=final_spurious_critical_keys,
            )

        if not errored and expected_flat:
            _trace_post_exec_missing_fields(
                tracker,
                doc_res=doc_res,
                prev_flat=prev_flat,
                expected_flat=expected_flat,
                executed_indices=executed_indices,
                unpacked=unpacked,
                field_last_writer=field_last_writer,
                step_upstream_writers=step_upstream_writers,
            )

    ranked_indices = sorted(
        tracker.scores.keys(),
        key=lambda idx: (-tracker.scores[idx], -_KIND_PRIORITY[tracker.best_kind[idx]], idx),
    )[:3]

    suspects: list[dict[str, Any]] = [
        {
            "rank": rank,
            "pointer": f"/processors/{idx}",
            "divergence_kind": tracker.best_kind[idx],
        }
        for rank, idx in enumerate(ranked_indices, start=1)
    ]

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return LocalizationResult(suspects=suspects, hints=tracker.hints, elapsed_ms=elapsed_ms)


__all__ = [
    "DivergenceKind",
    "LocalizationResult",
    "localize_suspects",
]
