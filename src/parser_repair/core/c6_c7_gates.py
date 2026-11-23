"""Layer 2 deterministic replay sandbox & candidate acceptance gates G1–G6 (C6/C7).

Executes strictly read-only and G5-simulated operations through `ESReadClient`
(`eval-es` for C6 candidate evaluation; `sandbox-es` read-only for C7 post-release
verification). Never writes to `sandbox-es` and never accesses `ROLE_C9` or
`write_pipeline_c9_only` (enforced by ADR-020 AST gate).
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from parser_repair import RSIGMA_SCHEMA_VERSION, ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig
from parser_repair.core.cas import CASStore
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.grok_mapping import (
    GROK_TOKEN_RE as _GROK_TOKEN_RE,
)
from parser_repair.core.grok_mapping import (
    MAX_EXPANDED_GROK_CHARS,
    MAX_GROK_EXPANSIONS,
    STANDARD_GROK_MACROS,
    GrokExpansionError,
    check_docs_against_mapping,
    expand_grok_macros,
    flatten_leaf_fields,
    lookup_mapping_field,
    validate_es_mapping_type,
)
from parser_repair.core.platform_io import run_regex_with_timeout
from parser_repair.core.rsigma_runner import RSigmaRunner, SigmaEvalResult
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

DYNAMIC_PROBE_CLASSES: tuple[str, ...] = (
    "repeated_alpha_mismatch_tail",
    "repeated_digits_mismatch_tail",
    "repeated_spaces_and_tabs_tail",
    "repeated_ip_colon_port_tokens",
    "repeated_kv_equals_quotes_brackets",
    "nested_parentheses_and_slashes",
    "mutated_case_failing_line_prefix_repeat",
    "mutated_case_failing_line_suffix_repeat",
)

PROBE_SIZE_BYTES: int = 8192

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

_SAFE_ENUM_VALUES: frozenset[str] = frozenset(
    {
        "tcp",
        "udp",
        "icmp",
        "inbound",
        "outbound",
        "allow",
        "deny",
        "drop",
        "permit",
        "success",
        "failure",
        "unknown",
        "cisco_asa",
        "fortinet",
        "event",
        "alert",
        "inside",
        "outside",
        "dmz",
    }
)

_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
)
_ISO8601_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?"
)
_SYSLOG_TS_RE = re.compile(
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"\s+\d{1,2}(?:\s+\d{4})?\s+\d{2}:\d{2}:\d{2}\b"
)
_GROK_MACROS: dict[str, str] = STANDARD_GROK_MACROS
_flatten_leaf_fields = flatten_leaf_fields
_lookup_mapping_field = lookup_mapping_field
_validate_es_mapping_type = validate_es_mapping_type


class CaseBundleLike(Protocol):
    """Structural protocol matching frozen `c2_store.CaseBundle` without same-layer imports."""

    @property
    def case_id(self) -> str:
        """Return unique case identifier."""
        ...

    @property
    def stream(self) -> str:
        """Return target log stream name."""
        ...

    @property
    def base_pipeline(self) -> str:
        """Return base ingest pipeline name."""
        ...

    @property
    def base_sha256(self) -> str:
        """Return base pipeline canonical SHA-256 digest."""
        ...

    @property
    def incident_sha256(self) -> str:
        """Return triggering DriftIncident SHA-256 digest."""
        ...

    @property
    def created_at(self) -> str:
        """Return RFC 3339 bundle creation timestamp."""
        ...

    @property
    def index_name(self) -> str:
        """Return destination index name for G5 mapping checks."""
        ...

    @property
    def index_mapping(self) -> dict[str, Any]:
        """Return destination ES index mapping definition."""
        ...

    @property
    def sigma_rules_path(self) -> str:
        """Return path to Sigma rules file for G4 checks."""
        ...

    @property
    def oracle_sha256(self) -> str:
        """Return frozen oracle CAS SHA-256 digest."""
        ...

    @property
    def oracle(self) -> dict[str, Any]:
        """Return frozen oracle dict."""
        ...

    @property
    def shown_failing(self) -> list[dict[str, Any]]:
        """Return visible failing events."""
        ...

    @property
    def shown_passing(self) -> list[dict[str, Any]]:
        """Return visible passing events."""
        ...

    @property
    def heldout_lines(self) -> list[dict[str, Any]]:
        """Return quarantined held-out failing events."""
        ...

    @property
    def old_events(self) -> list[dict[str, Any]]:
        """Return approved legacy baseline events."""
        ...

    @property
    def seeded_variants_used(self) -> bool:
        """Return whether seeded held-out variants were generated."""
        ...


@dataclass(frozen=True)
class GateEvalResult:
    """Complete schema-validated C6 gate evaluation outcome."""

    replay_report: dict[str, Any]
    replay_report_sha256: str
    gate_report: dict[str, Any]
    gate_report_sha256: str
    receipt: dict[str, Any] | None
    receipt_sha256: str | None
    overall_pass: bool
    inconclusive: bool
    redos_timed_out: bool
    rsigma_is_mock: bool
    timings_ms: dict[str, float]


def resolve_environment_sha256(config: WorkbenchConfig) -> str:
    """Resolve pinned `environment_sha256` from `configs/env.lock.json`."""
    if config.env_lock_path.is_file():
        raw = config.env_lock_path.read_bytes()
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return sha256_prefixed(raw)
        if isinstance(parsed, dict):
            pinned = parsed.get("environment_sha256")
            if isinstance(pinned, str) and pinned.startswith("sha256:") and len(pinned) == 71:
                return pinned
        return sha256_prefixed(raw)
    return ZERO_SHA256_PREFIXED


def compute_bundle_sha256(config: WorkbenchConfig, schemas: SchemaRegistry) -> str:
    """Compute canonical SHA-256 digest binding allowlist, schemas, locks, and prompt."""
    model_lock_obj: dict[str, Any] = {}
    if config.model_lock_path.is_file():
        try:
            loaded = json.loads(config.model_lock_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                model_lock_obj = loaded
        except (OSError, ValueError):
            model_lock_obj = {}

    prompt_digest = (
        sha256_prefixed(config.prompt_path.read_bytes())
        if config.prompt_path.is_file()
        else ZERO_SHA256_PREFIXED
    )
    bundle_payload = {
        "allowlist": schemas.allowlist,
        "c4_raw_reply_schema": schemas.get_schema("c4_raw_reply.v1"),
        "patch_proposal_schema": schemas.get_schema("patch_proposal.v1"),
        "model_lock": model_lock_obj,
        "prompt_sha256": prompt_digest,
        "environment_sha256": resolve_environment_sha256(config),
    }
    return sha256_prefixed(canonical_json_bytes(bundle_payload))


def _resolve_default_model_and_prompt_sha(config: WorkbenchConfig) -> tuple[str, str]:
    """Resolve default `model_sha256` and `prompt_sha256` for C4 receipts when omitted by caller."""
    model_sha = ZERO_SHA256_PREFIXED
    if config.model_lock_path.is_file():
        try:
            data = json.loads(config.model_lock_path.read_text(encoding="utf-8"))
            profiles = data.get("profiles", {}) if isinstance(data, dict) else {}
            prof = profiles.get(config.llm_model_profile) or profiles.get(
                data.get("default_profile", "")
            )
            if isinstance(prof, dict):
                cand = prof.get("model_sha256")
                if isinstance(cand, str) and cand.startswith("sha256:") and len(cand) == 71:
                    model_sha = cand
        except (OSError, ValueError):
            pass

    prompt_sha = (
        sha256_prefixed(config.prompt_path.read_bytes())
        if config.prompt_path.is_file()
        else ZERO_SHA256_PREFIXED
    )
    return model_sha, prompt_sha


def _pad_ascii_probe(seed_chunk: str, tail: str = "!") -> str:
    """Build an exact 8,192-byte deterministic ASCII probe ending in mismatch `tail`."""
    clean = seed_chunk.encode("ascii", errors="ignore").decode("ascii")
    if not clean:
        clean = "x"
    body_len = PROBE_SIZE_BYTES - len(tail)
    repeats = (body_len // len(clean)) + 1
    return (clean * repeats)[:body_len] + tail


def generate_redos_probes(case_failing_line: str = "") -> list[tuple[str, str]]:
    """Generate 8 deterministic 8,192-byte ReDoS probe strings per allowlist-1.0.0."""
    ascii_line = case_failing_line.encode("ascii", errors="ignore").decode("ascii").strip()
    if len(ascii_line) < 8:
        ascii_line = (
            "Nov 20 2026 10:15:01 asa-fw-01 %FTD-6-302013: "
            "Built outbound TCP connection 401201 for inside:192.0.2.1/51234 "
            "to outside:198.51.100.1/443"
        )
    mid = max(1, len(ascii_line) // 2)
    prefix_chunk = ascii_line[:mid]
    suffix_chunk = ascii_line[mid:] or ascii_line

    probes: list[tuple[str, str]] = [
        ("repeated_alpha_mismatch_tail", "a" * (PROBE_SIZE_BYTES - 1) + "!"),
        ("repeated_digits_mismatch_tail", "0" * (PROBE_SIZE_BYTES - 1) + "!"),
        ("repeated_spaces_and_tabs_tail", (" \t" * ((PROBE_SIZE_BYTES - 2) // 2)) + " !"),
        ("repeated_ip_colon_port_tokens", _pad_ascii_probe("192.0.2.1:80 ", "!")),
        ("repeated_kv_equals_quotes_brackets", _pad_ascii_probe('k="v"[a]=1;', "!")),
        (
            "nested_parentheses_and_slashes",
            ("(" * 2048) + ("/" * (PROBE_SIZE_BYTES - 4097)) + (")" * 2048) + "!",
        ),
        ("mutated_case_failing_line_prefix_repeat", _pad_ascii_probe(prefix_chunk, "!")),
        ("mutated_case_failing_line_suffix_repeat", _pad_ascii_probe(suffix_chunk, "!")),
    ]
    return probes


_WITNESS_BASE_CHARS: frozenset[str] = frozenset({"a", "0", " ", "\t", "/", "(", ")"})


def _extract_leading_literal_prefix(pattern: str, max_len: int = 128) -> str:
    """Extract fixed leading literal prefix after optional start anchors (for witness probes)."""
    idx = 0
    length = len(pattern)
    # Skip leading start anchors (^, \A, \b)
    while idx < length:
        if pattern[idx] == "^":
            idx += 1
        elif pattern[idx : idx + 2] in (r"\A", r"\b"):
            idx += 2
        else:
            break

    prefix_chars: list[str] = []
    meta_stop = set("*+?(){}|[]^$.")
    while idx < length and len(prefix_chars) < max_len:
        ch = pattern[idx]
        if ch == "\\":
            if idx + 1 >= length:
                break
            nxt = pattern[idx + 1]
            # Stop on shorthand char classes / anchors / hex / backrefs
            stop_escapes = (
                "d", "D", "w", "W", "s", "S", "b", "B", "A", "Z", "x", "u", "k", "g"
            )
            if nxt in stop_escapes or nxt.isdigit():
                break
            after = idx + 2
            if after < length and pattern[after] in ("*", "+", "?", "{"):
                break
            esc_map = {"t": "\t", "n": "\n", "r": "\r"}
            lit_ch = esc_map.get(nxt, nxt)
            if 0x20 <= ord(lit_ch) <= 0x7E:
                prefix_chars.append(lit_ch)
            else:
                break
            idx = after
            continue
        if ch in meta_stop:
            break
        after = idx + 1
        if after < length and pattern[after] in ("*", "+", "?", "{"):
            break
        if 0x20 <= ord(ch) <= 0x7E:
            prefix_chars.append(ch)
            idx = after
        else:
            break
    return "".join(prefix_chars)


def _extract_witness_probes(pattern: str, max_probes: int = 6) -> list[str]:
    """Synthesize targeted 8,192-byte witness probes from repeated chars in `pattern`."""
    prefix = _extract_leading_literal_prefix(pattern)
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(ch: str) -> None:
        """Record printable ASCII witness candidate character if not already covered."""
        if len(ch) != 1 or not (0x20 <= ord(ch) <= 0x7E) or ch in seen:
            return
        # When no fixed prefix exists, standard probes already cover _WITNESS_BASE_CHARS
        if not prefix and ch in _WITNESS_BASE_CHARS:
            return
        seen.add(ch)
        candidates.append(ch)

    # 1. Literal character immediately followed by quantifier (+, *, {, ?)
    for m in re.finditer(r"(?<!\\)([A-Za-z0-9_@#%\-])(?:\+|\*|\{|\?)", pattern):
        _add(m.group(1))
    # 2. Simple literal/alternation group (quantified OR repeated inline like (?:a|aa)(?:a|aa))
    for m in re.finditer(r"\((?:\?:)?([A-Za-z0-9_@#%\-|?]+)\)(?:\+|\*|\{|\?)?", pattern):
        grp_body = m.group(1)
        if "|" in grp_body or m.group(0).endswith(("+", "*", "{", "?")):
            for ch in grp_body:
                if ch not in ("|", "?"):
                    _add(ch)
                    break
    # 3. Character class [...] followed by quantifier (+, *, {, ?) — extract first literal member
    for m in re.finditer(r"\[(\^?)([^\]]+)\](?:\+|\*|\{|\?)", pattern):
        negated = m.group(1) == "^"
        body = m.group(2)
        if negated:
            for probe_ch in ("z", "Z", "9", "_"):
                if probe_ch not in body:
                    _add(probe_ch)
                    break
        else:
            for ch in body:
                if ch not in ("\\", "-"):
                    _add(ch)
                    break

    probes: list[str] = []
    for ch in candidates[:max_probes]:
        tail = "!" if ch != "!" else "@"
        if prefix:
            fill_len = max(1, PROBE_SIZE_BYTES - len(prefix) - len(tail))
            probes.append((prefix + (ch * fill_len) + tail)[:PROBE_SIZE_BYTES])
            if ch not in _WITNESS_BASE_CHARS and len(probes) < max_probes:
                probes.append(ch * (PROBE_SIZE_BYTES - 1) + tail)
        else:
            probes.append(ch * (PROBE_SIZE_BYTES - 1) + tail)
    return probes[:max_probes]


def _expand_grok_to_regex(
    pattern: str,
    pattern_definitions: dict[str, str] | None = None,
) -> str | None:
    """Expand Grok macro references to a Python-compilable regex string via Layer 0."""
    try:
        return expand_grok_macros(
            pattern,
            pattern_definitions,
            max_chars=MAX_EXPANDED_GROK_CHARS,
            max_expansions=MAX_GROK_EXPANSIONS,
            allow_unknown=True,
            capture_groups=True,
            convert_oniguruma=True,
        )
    except GrokExpansionError:
        return None


def _extract_regex_targets(
    processors: list[dict[str, Any]],
    *,
    include_grok: bool = True,
) -> list[tuple[str, str | None]]:
    """Extract `(label, python_regex_or_None)` pairs from processor definitions."""
    targets: list[tuple[str, str | None]] = []
    for idx, proc in enumerate(processors):
        if not isinstance(proc, dict) or len(proc) != 1:
            continue
        proc_type, raw_params = next(iter(proc.items()))
        if not isinstance(raw_params, dict):
            continue

        if proc_type == "gsub":
            pat = raw_params.get("pattern")
            if isinstance(pat, str) and pat:
                targets.append((f"proc[{idx}].gsub.pattern", pat))
        elif proc_type == "kv":
            for key in ("field_split", "value_split"):
                val = raw_params.get(key)
                if isinstance(val, str) and val:
                    targets.append((f"proc[{idx}].kv.{key}", val))
        elif proc_type == "split":
            sep = raw_params.get("separator")
            if isinstance(sep, str) and sep:
                targets.append((f"proc[{idx}].split.separator", sep))
        elif proc_type == "grok" and include_grok:
            pdefs = raw_params.get("pattern_definitions")
            pdefs_dict = pdefs if isinstance(pdefs, dict) else None
            patterns = raw_params.get("patterns")
            if isinstance(patterns, list):
                for p_idx, gpat in enumerate(patterns):
                    if not isinstance(gpat, str) or not gpat:
                        continue
                    expanded = _expand_grok_to_regex(gpat, pdefs_dict)
                    targets.append((f"proc[{idx}].grok.patterns[{p_idx}]", expanded))
    return targets


def run_dynamic_redos_bank(
    pipeline: dict[str, Any],
    case_failing_line: str = "",
    *,
    timeout_s: float = 1.0,
    include_grok: bool = True,
) -> tuple[bool, list[str]]:
    """Run all 8 deterministic 8,192 B ReDoS probes (+ pattern witness probes) with hard timeout."""
    processors = pipeline.get("processors", [])
    if not isinstance(processors, list):
        return (True, [])

    targets = _extract_regex_targets(processors, include_grok=include_grok)
    if not targets:
        return (True, [])

    probe_strings = [probe for _, probe in generate_redos_probes(case_failing_line)]
    failed: list[str] = []
    seen_patterns: dict[str, tuple[bool, str | None]] = {}

    for label, pattern in targets:
        if pattern is None:
            failed.append(f"{label}:redos_grok_expansion_failed")
            continue
        if pattern in seen_patterns:
            ok, reason = seen_patterns[pattern]
        else:
            witnesses = _extract_witness_probes(pattern)
            probes_for_pattern = probe_strings + witnesses if witnesses else probe_strings
            ok, reason = run_regex_with_timeout(pattern, probes_for_pattern, timeout_s=timeout_s)
            seen_patterns[pattern] = (ok, reason)
        if not ok:
            failed.append(f"{label}:{reason or 'redos_failed'}")

    return (len(failed) == 0, failed)


def _json_value_equal(actual: Any, expected: Any) -> bool:
    """Strict JSON value AND type equality (`True != 1`, `1 != 1.0`, `'443' != 443`)."""
    if type(actual) is not type(expected):
        return False
    if isinstance(actual, list):
        if len(actual) != len(expected):
            return False
        return all(_json_value_equal(a, b) for a, b in zip(actual, expected, strict=True))
    if isinstance(actual, dict):
        if set(actual.keys()) != set(expected.keys()):
            return False
        return all(_json_value_equal(actual[k], expected[k]) for k in actual)
    return bool(actual == expected)


def _check_docs_against_mapping(
    sim_docs: list[dict[str, Any]],
    index_mapping: dict[str, Any],
) -> tuple[int, int]:
    """Validate simulated output docs against `index_mapping` via canonical Layer-0 helpers."""
    undeclared = 0
    sanitized_docs: list[dict[str, Any]] = []
    for entry in sim_docs:
        if not isinstance(entry, dict) or entry.get("error") is not None:
            continue
        source = entry.get("doc", {}).get("_source", {})
        if not isinstance(source, dict):
            continue
        leaves = _flatten_leaf_fields(source)
        non_meta_leaves: dict[str, Any] = {}
        for field_path, val in leaves.items():
            if field_path == "_ingest" or field_path.startswith("_ingest."):
                continue
            if field_path.startswith("_"):
                undeclared += 1
                continue
            if field_path[:1] != "_":
                non_meta_leaves[field_path] = val
        sanitized_docs.append({"doc": {"_source": non_meta_leaves}})
    delegated_undeclared, wrong_type = check_docs_against_mapping(sanitized_docs, index_mapping)
    return (undeclared + delegated_undeclared, wrong_type)


def _collect_instance_literals(shown_failing: list[dict[str, Any]]) -> set[str]:
    """Collect instance-specific literals from visible `shown_failing` lines (never held-out!)."""
    literals: set[str] = set()
    values_by_field: dict[str, set[str]] = {}

    for item in shown_failing:
        msg = str(item.get("message", ""))
        device = str(item.get("device", "")).strip()
        if len(device) >= 4 and device.lower() not in _SAFE_ENUM_VALUES:
            literals.add(device)
        for ip_match in _IPV4_RE.findall(msg):
            literals.add(ip_match)
        for ts_match in _ISO8601_RE.findall(msg):
            literals.add(ts_match)
        for sys_ts in _SYSLOG_TS_RE.findall(msg):
            literals.add(sys_ts)

        expected = item.get("expected")
        if isinstance(expected, dict):
            flat = _flatten_leaf_fields(expected)
            for fk, fv in flat.items():
                if fk == "message":
                    continue
                if isinstance(fv, (str, int)) and not isinstance(fv, bool):
                    sval = str(fv).strip()
                    if not sval:
                        continue
                    values_by_field.setdefault(fk, set()).add(sval)
                    if fk in (
                        "source.ip",
                        "destination.ip",
                        "source.nat.ip",
                        "destination.nat.ip",
                        "observer.hostname",
                        "user.name",
                        "network.connection_id",
                        "cisco.asa.timestamp",
                        "@timestamp",
                    ):
                        if len(sval) >= 4 and sval.lower() not in _SAFE_ENUM_VALUES:
                            literals.add(sval)
                    elif (
                        fk in ("source.port", "destination.port")
                        and isinstance(fv, int)
                        and fv >= 1024
                    ):
                        literals.add(str(fv))

    # Any field value varying across shown_failing lines is an instance literal
    const_schema_fields = (
        "event.code",
        "event.action",
        "event.outcome",
        "event.module",
        "network.transport",
    )
    for fk, val_set in values_by_field.items():
        if fk in const_schema_fields:
            continue
        if len(val_set) >= 2:
            for sval in val_set:
                if len(sval) >= 4 and sval.lower() not in _SAFE_ENUM_VALUES:
                    literals.add(sval)

    return literals


def _contains_literal_token(text: str, literal: str) -> bool:
    """Check whether `text` contains `literal` (verbatim or regex-escaped) at token boundaries."""
    escaped_lit = re.escape(literal)
    if literal in text or (escaped_lit != literal and escaped_lit in text):
        # For pure digits (e.g. ephemeral port / conn id), require non-digit boundary
        if literal.isdigit():
            return re.search(rf"(?<!\d){re.escape(literal)}(?!\d)", text) is not None
        return True
    return False


def _unwrap_outer_groups(expr: str) -> str:
    """Iteratively strip outer whitespace, anchors, and redundant (...) / (?:...) groups."""
    cur = expr.strip()
    while True:
        prev = cur
        if cur.startswith("^") and cur.endswith("$") and len(cur) >= 2:
            cur = cur[1:-1].strip()
        if len(cur) >= 2 and cur[0] == "(" and cur[-1] == ")":
            depth = 0
            in_class = False
            escaped = False
            wraps_whole = True
            for i, ch in enumerate(cur):
                if escaped:
                    escaped = False
                    continue
                if ch == "\\":
                    escaped = True
                    continue
                if in_class:
                    if ch == "]":
                        in_class = False
                    continue
                if ch == "[":
                    in_class = True
                    continue
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0 and i < len(cur) - 1:
                        wraps_whole = False
                        break
            if wraps_whole and depth == 0:
                inner = cur[1:-1]
                if inner.startswith("?:"):
                    inner = inner[2:]
                cur = inner.strip()
        if cur == prev:
            break
    return cur


def _expand_broad_macro_expr(
    expr: str,
    pdefs: dict[str, str],
    stack: tuple[str, ...] = (),
) -> str:
    """Expand custom `pattern_definitions` and `DATA`/`GREEDYDATA` macros for broadness analysis."""
    if len(stack) > 8:
        return expr

    def _sub(match: re.Match[str]) -> str:
        """Expand a single Grok macro reference for broad-capture analysis."""
        mname = match.group("macro")
        if mname in stack:
            return match.group(0)
        if mname == "GREEDYDATA":
            return ".*"
        if mname == "DATA":
            return ".*?"
        if mname in pdefs:
            return f"(?:{_expand_broad_macro_expr(pdefs[mname], pdefs, (*stack, mname))})"
        return match.group(0)

    return _GROK_TOKEN_RE.sub(_sub, expr)


def _is_broad_capture_body(body: str, pdefs: dict[str, str] | None = None) -> bool:
    """Return True if a capture regex body resolves to an overly broad catch-all wildcard."""
    expanded = _expand_broad_macro_expr(body, pdefs or {})
    core = _unwrap_outer_groups(expanded)
    if not core:
        return False
    # 1. Unbounded dot catch-alls: .*, .*?, .+, .+?, .{0,}, .{1,}, .{1,}?
    if re.fullmatch(r"\.(?:\*[?+]?|\+[?+]?|\{\s*\d+\s*,\s*\}[?+]?)", core):
        return True
    # 2. Wide bounded dot catch-all: .{1,100}
    m_dot_bounded = re.fullmatch(r"\.\{\s*\d+\s*,\s*(\d+)\s*\}[?+]?", core)
    if m_dot_bounded is not None and int(m_dot_bounded.group(1)) >= 20:
        return True
    # 3. All-character class catch-alls: [\s\S]+, [\d\D]*, [\w\W]+
    if re.fullmatch(
        r"\[(?:\\s\\S|\\S\\s|\\d\\D|\\D\\d|\\w\\W|\\W\\w)\]"
        r"(?:\*[?+]?|\+[?+]?|\{\s*\d+\s*,\s*\d*\s*\}[?+]?)",
        core,
    ):
        return True
    # 4. Negated character class catch-alls: [^\s/]+, [^ ]+, [^,]+
    if re.fullmatch(
        r"\[\^(?:\\.|[^\]\\])+\](?:\*[?+]?|\+[?+]?|\{\s*\d+\s*,\s*\}[?+]?)",
        core,
    ):
        return True
    # 5. Raw non-whitespace catch-all: \S+, \S*, \S{1,}
    return re.fullmatch(r"\\S(?:\*[?+]?|\+[?+]?|\{\s*\d+\s*,\s*\}[?+]?)", core) is not None


def _iter_raw_named_captures(pattern: str) -> list[tuple[str, str]]:
    """Extract balanced `(field_name, body)` pairs for `(?<field>body)` and `(?P<field>body)`."""
    results: list[tuple[str, str]] = []
    hdr_re = re.compile(r"\(\?(?:P)?<([a-zA-Z0-9_.-]+)>")
    for m in hdr_re.finditer(pattern):
        field_name = m.group(1)
        start = m.end()
        depth = 1
        in_class = False
        escaped = False
        idx = start
        length = len(pattern)
        while idx < length and depth > 0:
            ch = pattern[idx]
            if escaped:
                escaped = False
                idx += 1
                continue
            if ch == "\\":
                escaped = True
                idx += 1
                continue
            if in_class:
                if ch == "]":
                    in_class = False
                idx += 1
                continue
            if ch == "[":
                in_class = True
                idx += 1
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    results.append((field_name, pattern[start:idx]))
                    break
            idx += 1
    return results


def _collect_critical_field_aliases(
    processors: list[dict[str, Any]],
    crit: set[str],
) -> dict[str, str]:
    """Compute backward closure of `rename` / `set.copy_from` chains flowing into `crit`.

    Returns `{source_field: target_critical_field}` for non-critical fields flowing into `crit`.
    """
    edges: list[tuple[str, str]] = []
    for proc in processors:
        if not isinstance(proc, dict) or len(proc) != 1:
            continue
        ptype, params = next(iter(proc.items()))
        if not isinstance(params, dict):
            continue
        if ptype == "rename":
            src = params.get("field")
            dst = params.get("target_field")
            if isinstance(src, str) and isinstance(dst, str) and src and dst:
                edges.append((src, dst))
        elif ptype == "set":
            src = params.get("copy_from")
            dst = params.get("field")
            if isinstance(src, str) and isinstance(dst, str) and src and dst:
                edges.append((src, dst))

    def _is_crit_name(fname: str) -> bool:
        """Return True if `fname` matches or is nested under a critical field."""
        return fname in crit or any(fname.startswith(f"{cf}.") for cf in crit)

    alias_to_crit: dict[str, str] = {}
    changed = True
    while changed:
        changed = False
        for src, dst in edges:
            target_crit: str | None = None
            if _is_crit_name(dst):
                target_crit = dst
            elif dst in alias_to_crit:
                target_crit = alias_to_crit[dst]
            if target_crit is not None and not _is_crit_name(src) and src not in alias_to_crit:
                alias_to_crit[src] = target_crit
                changed = True
    return alias_to_crit


def _resolve_crit_target(
    field_name: str,
    crit: set[str],
    crit_aliases: dict[str, str],
    *,
    aliased_only: bool,
) -> str | None:
    """Resolve `field_name` to its direct or aliased critical target field, or None."""
    if aliased_only:
        return crit_aliases.get(field_name)
    if field_name in crit or any(field_name.startswith(f"{cf}.") for cf in crit):
        return field_name
    return crit_aliases.get(field_name)


def _extract_proc_literal_fields(
    proc_type: str,
    raw_params: dict[str, Any],
) -> list[tuple[str, str]]:
    """Collect `(param_name, string_value)` pairs inspected for copied instance literals."""
    fields: list[tuple[str, str]] = []
    if proc_type == "grok":
        for pat in raw_params.get("patterns", []) or []:
            if isinstance(pat, str):
                fields.append(("patterns", pat))
        pdefs = raw_params.get("pattern_definitions")
        if isinstance(pdefs, dict):
            for dk, dv in pdefs.items():
                if isinstance(dv, str):
                    fields.append((f"pattern_definitions.{dk}", dv))
    elif proc_type == "dissect":
        pat = raw_params.get("pattern")
        if isinstance(pat, str):
            fields.append(("pattern", pat))
    elif proc_type == "gsub":
        for key in ("pattern", "replacement"):
            val = raw_params.get(key)
            if isinstance(val, str):
                fields.append((key, val))
    elif proc_type == "set":
        val = raw_params.get("value")
        if isinstance(val, (str, int)) and not isinstance(val, bool):
            fields.append(("value", str(val)))
    return fields


def _inspect_grok_broad_captures(
    ptr: str,
    raw_params: dict[str, Any],
    *,
    crit: set[str],
    crit_aliases: dict[str, str],
    aliased_only: bool,
) -> list[str]:
    """Detect broadened Grok macro or wildcard captures flowing into critical fields."""
    hits: list[str] = []
    raw_pdefs = raw_params.get("pattern_definitions")
    pdefs: dict[str, str] = (
        {str(dk): str(dv) for dk, dv in raw_pdefs.items() if isinstance(dv, str)}
        if isinstance(raw_pdefs, dict)
        else {}
    )
    broad_custom = {dk for dk, dv in pdefs.items() if _is_broad_capture_body(dv, pdefs)}

    for pat in raw_params.get("patterns", []) or []:
        if not isinstance(pat, str):
            continue
        for m in _GROK_TOKEN_RE.finditer(pat):
            macro = m.group("macro")
            field_name = m.group("field")
            if not field_name:
                continue
            target = _resolve_crit_target(field_name, crit, crit_aliases, aliased_only=aliased_only)
            if target is not None and (macro in ("GREEDYDATA", "DATA") or macro in broad_custom):
                suffix = f"{field_name}->{target}" if target != field_name else field_name
                hits.append(f"{ptr}:grok:{macro}:{suffix}")

        for field_name, cap_body in _iter_raw_named_captures(pat):
            target = _resolve_crit_target(field_name, crit, crit_aliases, aliased_only=aliased_only)
            if target is not None and _is_broad_capture_body(cap_body, pdefs):
                suffix = f"{field_name}->{target}" if target != field_name else field_name
                hits.append(f"{ptr}:grok:wildcard:{suffix}")
    return hits


def _inspect_broad_processor(
    ptr: str,
    proc: dict[str, Any],
    *,
    crit: set[str],
    crit_aliases: dict[str, str],
    aliased_only: bool,
) -> list[str]:
    """Detect broadened `grok` or `gsub` wildcards targeting critical fields."""
    proc_type, raw_params = next(iter(proc.items()))
    if not isinstance(raw_params, dict):
        return []
    if proc_type == "grok":
        return _inspect_grok_broad_captures(
            ptr,
            raw_params,
            crit=crit,
            crit_aliases=crit_aliases,
            aliased_only=aliased_only,
        )
    if proc_type == "gsub":
        gfield = str(raw_params.get("field", ""))
        gpat = str(raw_params.get("pattern", "")).strip()
        target = _resolve_crit_target(gfield, crit, crit_aliases, aliased_only=aliased_only)
        if target is not None and _is_broad_capture_body(gpat):
            suffix = f"{gfield}->{target}" if target != gfield else gfield
            return [f"{ptr}:gsub:wildcard_replace:{suffix}"]
    return []


def _resolve_g6_target_procs(
    proposal: dict[str, Any] | None,
    candidate_pipeline: dict[str, Any],
) -> list[tuple[str, dict[str, Any]]]:
    """Collect `(pointer, processor)` pairs from proposal ops or fallback candidate processors."""
    ops = proposal.get("ops", []) if isinstance(proposal, dict) else []
    target_procs: list[tuple[str, dict[str, Any]]] = []
    if isinstance(ops, list) and ops:
        for op_idx, op in enumerate(ops):
            if not isinstance(op, dict):
                continue
            proc = op.get("processor")
            if isinstance(proc, dict) and len(proc) == 1:
                ptr = str(op.get("pointer", f"/ops/{op_idx}"))
                target_procs.append((ptr, proc))
        return target_procs

    for idx, proc in enumerate(candidate_pipeline.get("processors", [])):
        if isinstance(proc, dict) and len(proc) == 1:
            target_procs.append((f"/processors/{idx}", proc))
    return target_procs


def _find_copied_literals(
    ptr: str,
    proc_type: str,
    raw_params: dict[str, Any],
    sorted_literals: list[str],
) -> list[str]:
    """Return copied-literal tags found across a processor's string parameters."""
    hits: list[str] = []
    for param_name, text in _extract_proc_literal_fields(proc_type, raw_params):
        for lit in sorted_literals:
            if _contains_literal_token(text, lit):
                hits.append(f"{ptr}:{proc_type}.{param_name}:{lit}")
    return hits


def check_g6_static(
    *,
    proposal: dict[str, Any] | None,
    candidate_pipeline: dict[str, Any],
    shown_failing: list[dict[str, Any]],
    critical_fields: set[str] | frozenset[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Run static G6 overfitting checks strictly on visible `shown_failing` and proposed ops.

    NEVER reads gold pipelines or held-out lines. Detects:
    1. `copied_literals`: instance-specific values from `shown_failing` copied into proposed ops.
    2. `broadened_captures`: `GREEDYDATA`/`DATA`/custom catch-alls/raw wildcards targeting
       critical fields directly OR via `rename`/`set.copy_from` chains.
    """
    crit = set(_DEFAULT_CRITICAL_FIELDS)
    if critical_fields:
        crit.update(str(f) for f in critical_fields)

    sorted_literals = sorted(_collect_instance_literals(shown_failing))
    target_procs = _resolve_g6_target_procs(proposal, candidate_pipeline)

    all_flow_procs: list[dict[str, Any]] = [
        p for p in candidate_pipeline.get("processors", []) if isinstance(p, dict)
    ] + [proc for _, proc in target_procs]
    crit_aliases = _collect_critical_field_aliases(all_flow_procs, crit)

    copied_literals: list[str] = []
    broadened_captures: list[str] = []
    seen_copied: set[str] = set()
    seen_broad: set[str] = set()

    for ptr, proc in target_procs:
        proc_type, raw_params = next(iter(proc.items()))
        if not isinstance(raw_params, dict):
            continue
        for tag in _find_copied_literals(ptr, proc_type, raw_params, sorted_literals):
            if tag not in seen_copied:
                seen_copied.add(tag)
                copied_literals.append(tag)
        for tag in _inspect_broad_processor(
            ptr, proc, crit=crit, crit_aliases=crit_aliases, aliased_only=False
        ):
            if tag not in seen_broad:
                seen_broad.add(tag)
                broadened_captures.append(tag)

    # Also catch proposals inserting `rename tmp -> crit` onto existing broad captures
    if crit_aliases:
        for idx, proc in enumerate(candidate_pipeline.get("processors", [])):
            if isinstance(proc, dict) and len(proc) == 1:
                for tag in _inspect_broad_processor(
                    f"/processors/{idx}",
                    proc,
                    crit=crit,
                    crit_aliases=crit_aliases,
                    aliased_only=True,
                ):
                    if tag not in seen_broad:
                        seen_broad.add(tag)
                        broadened_captures.append(tag)

    return (copied_literals, broadened_captures)


def _resolve_event_expected(
    ev: dict[str, Any],
    oracle: dict[str, Any],
) -> dict[str, Any] | None:
    """Resolve frozen expected output for an event from oracle map or event entry."""
    eid = str(ev.get("event_id", ""))
    expected_map = oracle.get("expected_by_event_id")
    if (
        isinstance(expected_map, dict)
        and eid in expected_map
        and isinstance(expected_map[eid], dict)
    ):
        res: dict[str, Any] = expected_map[eid]
        return res
    ev_exp = ev.get("expected")
    if isinstance(ev_exp, dict):
        return ev_exp
    return None


def _build_replay_events(
    events: list[dict[str, Any]],
    sim_docs: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    """Convert ES `_simulate` docs into schema-valid `ReplayReport v1.events` entries."""
    if len(sim_docs) != len(events):
        raise WorkbenchError(
            ReasonCode.ES_ERROR,
            f"ES simulate returned {len(sim_docs)} doc(s) for {len(events)} input event(s)",
            http_status=503,
            context={"expected_docs": len(events), "actual_docs": len(sim_docs)},
        )
    out_events: list[dict[str, Any]] = []
    err_count = 0
    for ev, sim_entry in zip(events, sim_docs, strict=True):
        eid = str(ev["event_id"])
        err_obj = sim_entry.get("error") if isinstance(sim_entry, dict) else {"type": "invalid_doc"}
        if err_obj is not None:
            err_count += 1
            err_type = (
                str(err_obj.get("type", "pipeline_error"))[:128]
                if isinstance(err_obj, dict)
                else "pipeline_error"
            )
            err_reason = (
                str(err_obj.get("reason", "Processor execution failed"))[:1024]
                if isinstance(err_obj, dict)
                else str(err_obj)[:1024]
            )
            out_events.append(
                {
                    "event_id": eid,
                    "status": "error",
                    "output_fields": None,
                    "error_type": err_type,
                    "error_reason": err_reason,
                }
            )
        else:
            source = (
                sim_entry.get("doc", {}).get("_source", {})
                if isinstance(sim_entry, dict)
                else {}
            )
            out_events.append(
                {
                    "event_id": eid,
                    "status": "ok",
                    "output_fields": source if isinstance(source, dict) else {},
                    "error_type": None,
                    "error_reason": None,
                }
            )
    return (out_events, err_count)


def _eval_g1_legacy(
    *,
    old_events: list[dict[str, Any]],
    candidate_pipeline: dict[str, Any],
    oracle: dict[str, Any],
    cached_old_outputs: dict[str, dict[str, Any]] | None,
    es_read: ESReadClient,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Evaluate Gate G1 (approved legacy outputs unchanged; 0 old inputs fails closed)."""
    old_events_checked = len(old_events)
    changed_count = 0
    old_sim_docs: list[dict[str, Any]] = []

    if old_events_checked > 0:
        old_docs = [{"_source": {"message": str(ev.get("message", ""))}} for ev in old_events]
        old_sim_resp = es_read.simulate("eval-es", candidate_pipeline, old_docs, verbose=False)
        old_sim_docs = list(old_sim_resp.get("docs", []))

        for idx, ev in enumerate(old_events):
            eid = str(ev["event_id"])
            sim_entry = (
                old_sim_docs[idx]
                if idx < len(old_sim_docs)
                else {"error": {"type": "missing_doc"}}
            )
            if sim_entry.get("error") is not None:
                changed_count += 1
                continue

            expected_old = (
                cached_old_outputs[eid]
                if (cached_old_outputs is not None and eid in cached_old_outputs)
                else _resolve_event_expected(ev, oracle)
            )
            if expected_old is None:
                changed_count += 1
                continue

            actual_old = sim_entry.get("doc", {}).get("_source", {})
            if canonical_json_bytes(actual_old) != canonical_json_bytes(expected_old):
                changed_count += 1

    g1_status: Literal["True", "False"] = (
        "True" if (old_events_checked >= 1 and changed_count == 0) else "False"
    )
    return (
        {
            "status": g1_status,
            "old_events_checked": old_events_checked,
            "changed_count": changed_count,
        },
        old_sim_docs,
    )


def _eval_g2_heldout(
    *,
    scope: Literal["search_pass", "held_out"],
    bundle: CaseBundleLike,
    candidate_pipeline: dict[str, Any],
    oracle: dict[str, Any],
    critical_fields: set[str],
    es_read: ESReadClient,
) -> tuple[
    dict[str, Any],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[tuple[str, dict[str, Any]]],
    list[tuple[str, dict[str, Any]]],
    bool,
]:
    """Evaluate Gate G2 (`shown_failing` in `search_pass`; `heldout_lines` in `held_out`)."""
    if scope == "search_pass":
        # Strictly evaluate shown_failing ONLY; never touch bundle.heldout_lines!
        target_events = list(bundle.shown_failing or [])
        distinct_heldout_count = 0
    else:
        target_events = list(bundle.heldout_lines or [])
        distinct_ids = {str(ev.get("event_id", "")) for ev in target_events if ev.get("event_id")}
        distinct_msgs = {str(ev.get("message", "")) for ev in target_events if ev.get("message")}
        distinct_heldout_count = min(len(distinct_ids), len(distinct_msgs))

    target_sim_docs: list[dict[str, Any]] = []
    if target_events:
        target_docs = [{"_source": {"message": str(ev.get("message", ""))}} for ev in target_events]
        target_sim_resp = es_read.simulate(
            "eval-es", candidate_pipeline, target_docs, verbose=False
        )
        target_sim_docs = list(target_sim_resp.get("docs", []))

    missing_or_wrong = 0
    added_critical = 0
    tp_fields = 0
    total_expected = 0
    total_actual = 0
    g4_expected: list[tuple[str, dict[str, Any]]] = []
    g4_actual: list[tuple[str, dict[str, Any]]] = []

    for idx, ev in enumerate(target_events):
        eid = str(ev["event_id"])
        sim_entry = (
            target_sim_docs[idx]
            if idx < len(target_sim_docs)
            else {"error": {"type": "missing_doc"}}
        )
        expected_doc = _resolve_event_expected(ev, oracle)
        g4_expected.append((eid, expected_doc if expected_doc is not None else {}))

        if sim_entry.get("error") is not None:
            g4_actual.append((eid, {}))
            if expected_doc is None:
                missing_or_wrong += 1
            else:
                exp_flat = _flatten_leaf_fields(expected_doc)
                total_expected += len(exp_flat)
                missing_or_wrong += max(1, len(exp_flat))
            continue

        raw_actual = sim_entry.get("doc", {}).get("_source", {})
        actual_doc = raw_actual if isinstance(raw_actual, dict) else {}
        g4_actual.append((eid, actual_doc))

        exp_flat = _flatten_leaf_fields(expected_doc) if expected_doc else {}
        if not exp_flat:
            missing_or_wrong += 1
            continue
        act_flat = _flatten_leaf_fields(actual_doc)
        total_expected += len(exp_flat)
        total_actual += len(act_flat)

        for fk, exp_val in exp_flat.items():
            if fk in act_flat and _json_value_equal(act_flat[fk], exp_val):
                tp_fields += 1
            else:
                missing_or_wrong += 1

        for ak in act_flat:
            if ak not in exp_flat and (
                ak in critical_fields or any(ak.startswith(f"{cf}.") for cf in critical_fields)
            ):
                added_critical += 1

    if scope == "held_out" and distinct_heldout_count < 3:
        return (
            {
                "status": "Inconclusive",
                "distinct_heldout_count": distinct_heldout_count,
                "field_f1": None,
                "missing_or_wrong_ref_fields": missing_or_wrong,
                "added_critical_fields": added_critical,
            },
            target_events,
            target_sim_docs,
            g4_expected,
            g4_actual,
            True,
        )

    denom = total_expected + total_actual
    field_f1 = round((2.0 * tp_fields) / denom, 6) if denom > 0 else 0.0
    g2_pass = (
        len(target_events) >= 1
        and missing_or_wrong == 0
        and added_critical == 0
        and field_f1 >= 0.95
    )
    return (
        {
            "status": "True" if g2_pass else "False",
            "distinct_heldout_count": distinct_heldout_count,
            "field_f1": field_f1,
            "missing_or_wrong_ref_fields": missing_or_wrong,
            "added_critical_fields": added_critical,
        },
        target_events,
        target_sim_docs,
        g4_expected,
        g4_actual,
        False,
    )


def _eval_g4_sigma(
    *,
    bundle: CaseBundleLike,
    g4_expected_events: list[tuple[str, dict[str, Any]]],
    g4_actual_events: list[tuple[str, dict[str, Any]]],
    rsigma: RSigmaRunner,
    config: WorkbenchConfig,
) -> tuple[dict[str, Any], bool, float]:
    """Evaluate Gate G4 (Sigma event x rule parity via `RSigmaRunner`)."""
    t_start = time.perf_counter()
    raw_rules_path = str(bundle.sigma_rules_path or "").strip()
    resolved_rules_path: Path | None = None
    missing_rules_file = False
    if raw_rules_path:
        cand_path = Path(raw_rules_path)
        if not cand_path.is_absolute():
            cand_path = config.project_root / cand_path
        if cand_path.is_file():
            resolved_rules_path = cand_path
        else:
            missing_rules_file = True

    if missing_rules_file:
        rsigma_is_mock = shutil.which(config.rsigma_bin) is None
        g4_obj: dict[str, Any] = {
            "status": "False",
            "vacuous": False,
            "rsigma_version": RSIGMA_SCHEMA_VERSION,
            "rules_evaluated": 0,
            "lost_alerts": 0,
            "added_alerts": 0,
            "engine_errors": 1,
            "per_event_verdicts": [],
        }
    elif resolved_rules_path is None:
        rsigma_is_mock = shutil.which(config.rsigma_bin) is None
        g4_obj = {
            "status": "N/A",
            "vacuous": False,
            "rsigma_version": RSIGMA_SCHEMA_VERSION,
            "rules_evaluated": 0,
            "lost_alerts": 0,
            "added_alerts": 0,
            "engine_errors": 0,
            "per_event_verdicts": [],
        }
    else:
        sigma_res: SigmaEvalResult = rsigma.evaluate(
            rules_path=resolved_rules_path,
            expected_events=g4_expected_events,
            actual_events=g4_actual_events,
        )
        rsigma_is_mock = sigma_res.is_mock
        if sigma_res.rules_evaluated == 0:
            g4_status: Literal["True", "False", "N/A"] = "N/A"
        elif (
            sigma_res.engine_errors > 0
            or sigma_res.lost_alerts > 0
            or sigma_res.added_alerts > 0
        ):
            g4_status = "False"
        else:
            g4_status = "True"
        g4_obj = {
            "status": g4_status,
            "vacuous": sigma_res.vacuous,
            "rsigma_version": RSIGMA_SCHEMA_VERSION,
            "rules_evaluated": sigma_res.rules_evaluated,
            "lost_alerts": sigma_res.lost_alerts,
            "added_alerts": sigma_res.added_alerts,
            "engine_errors": sigma_res.engine_errors,
            "per_event_verdicts": sigma_res.per_event_verdicts,
        }
    return (g4_obj, rsigma_is_mock, round((time.perf_counter() - t_start) * 1000.0, 3))


def _eval_g5_mapping(
    *,
    bundle: CaseBundleLike,
    candidate_pipeline: dict[str, Any],
    target_events: list[dict[str, Any]],
    old_events: list[dict[str, Any]],
    es_read: ESReadClient,
) -> tuple[dict[str, Any], float]:
    """Evaluate Gate G5 (simulated index mapping compliance & post-call `_count == 0`)."""
    t_start = time.perf_counter()
    g5_events = target_events + old_events
    g5_docs = [{"_source": {"message": str(ev.get("message", ""))}} for ev in g5_events]
    index_name = str(bundle.index_name or bundle.base_pipeline)

    sim_ingest = es_read.simulate_index_mapping(index_name, candidate_pipeline, g5_docs)
    dest_doc_count = int(es_read.count_index_docs(index_name))

    sim_ingest_docs = list(sim_ingest.get("docs", []))
    counted_pipe_errors = sum(
        1 for d in sim_ingest_docs if isinstance(d, dict) and d.get("error") is not None
    )
    local_undeclared, local_wrong_type = _check_docs_against_mapping(
        sim_ingest_docs,
        bundle.index_mapping if isinstance(bundle.index_mapping, dict) else {},
    )

    pipeline_errors = max(counted_pipe_errors, int(sim_ingest.get("pipeline_errors", 0)))
    undeclared_fields = max(int(sim_ingest.get("undeclared_fields", 0)), local_undeclared)
    wrong_type_fields = max(int(sim_ingest.get("wrong_type_fields", 0)), local_wrong_type)
    g5_pass = (
        pipeline_errors == 0
        and undeclared_fields == 0
        and wrong_type_fields == 0
        and dest_doc_count == 0
    )
    g5_obj: dict[str, Any] = {
        "status": "True" if g5_pass else "False",
        "pipeline_errors": pipeline_errors,
        "undeclared_fields": undeclared_fields,
        "wrong_type_fields": wrong_type_fields,
        "simulated_ingest_ran": True,
        "destination_doc_count_post_check": dest_doc_count,
    }
    return (g5_obj, round((time.perf_counter() - t_start) * 1000.0, 3))


def _eval_g6_redos(
    *,
    bundle: CaseBundleLike,
    proposal: dict[str, Any],
    candidate_pipeline: dict[str, Any],
    critical_fields: set[str],
) -> tuple[dict[str, Any], bool, float]:
    """Evaluate Gate G6 (static overfit check + dynamic 8-string ReDoS probe bank)."""
    t_start = time.perf_counter()
    copied_literals, broadened_captures = check_g6_static(
        proposal=proposal,
        candidate_pipeline=candidate_pipeline,
        shown_failing=list(bundle.shown_failing or []),
        critical_fields=critical_fields,
    )
    sample_failing_line = (
        str(bundle.shown_failing[0].get("message", "")) if bundle.shown_failing else ""
    )
    proposed_ops = proposal.get("ops", []) if isinstance(proposal, dict) else []
    proposed_procs = [
        op["processor"]
        for op in proposed_ops
        if isinstance(op, dict) and isinstance(op.get("processor"), dict)
    ]

    if proposed_procs:
        # Check all proposed processors (incl. grok) + all gsub/kv/split across pipeline
        ok_prop, _ = run_dynamic_redos_bank(
            {"processors": proposed_procs},
            case_failing_line=sample_failing_line,
            timeout_s=1.0,
            include_grok=True,
        )
        ok_full_non_grok, _ = run_dynamic_redos_bank(
            candidate_pipeline,
            case_failing_line=sample_failing_line,
            timeout_s=1.0,
            include_grok=False,
        )
        redos_ok = ok_prop and ok_full_non_grok
    else:
        redos_ok, _ = run_dynamic_redos_bank(
            candidate_pipeline,
            case_failing_line=sample_failing_line,
            timeout_s=1.0,
            include_grok=True,
        )

    redos_timed_out = not redos_ok
    g6_failed = redos_timed_out or bool(copied_literals) or bool(broadened_captures)
    g6_obj: dict[str, Any] = {
        "status": "False" if g6_failed else "True",
        "copied_literals": copied_literals,
        "broadened_captures": broadened_captures,
        "audit_required": g6_failed,
    }
    return (g6_obj, redos_timed_out, round((time.perf_counter() - t_start) * 1000.0, 3))


def _emit_evidence_receipt(
    *,
    job_id: str,
    attempt_no: int,
    method: str,
    now_iso: str,
    bundle: CaseBundleLike,
    candidate_sha256: str,
    proposal_sha256: str,
    gate_report_sha256: str,
    model_sha256: str | None,
    prompt_sha256: str | None,
    environment_sha256: str | None,
    bundle_sha256: str | None,
    config: WorkbenchConfig,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> tuple[dict[str, Any], str]:
    """Build, validate, and persist an `EvidenceReceipt v1` into CAS."""
    env_sha = (
        environment_sha256
        if environment_sha256 is not None
        else resolve_environment_sha256(config)
    )
    bun_sha = (
        bundle_sha256 if bundle_sha256 is not None else compute_bundle_sha256(config, schemas)
    )
    if method == "c4":
        def_model_sha, def_prompt_sha = _resolve_default_model_and_prompt_sha(config)
        rec_model_sha: str | None = model_sha256 if model_sha256 is not None else def_model_sha
        rec_prompt_sha: str | None = (
            prompt_sha256 if prompt_sha256 is not None else def_prompt_sha
        )
    else:
        rec_model_sha = None
        rec_prompt_sha = None

    receipt: dict[str, Any] = {
        "schema": "EvidenceReceipt v1",
        "job_id": job_id,
        "attempt_no": attempt_no,
        "method": method,
        "producer": "C6 Gates",
        "created_at": now_iso,
        "base_sha256": bundle.base_sha256,
        "candidate_sha256": candidate_sha256,
        "proposal_sha256": proposal_sha256,
        "gate_report_sha256": gate_report_sha256,
        "oracle_sha256": bundle.oracle_sha256,
        "environment_sha256": env_sha,
        "model_sha256": rec_model_sha,
        "prompt_sha256": rec_prompt_sha,
        "bundle_sha256": bun_sha,
    }
    schemas.validate("EvidenceReceipt v1", receipt)
    return (receipt, cas.put_json(receipt))


@dataclass(frozen=True)
class _GateSuiteOutcome:
    """Intermediate per-gate outputs and timings produced inside `evaluate_candidate`."""

    g1: dict[str, Any]
    g2: dict[str, Any]
    g3: dict[str, Any]
    g4: dict[str, Any]
    g5: dict[str, Any]
    g6: dict[str, Any]
    old_events: list[dict[str, Any]]
    old_sim_docs: list[dict[str, Any]]
    target_events: list[dict[str, Any]]
    target_sim_docs: list[dict[str, Any]]
    inconclusive: bool
    redos_timed_out: bool
    rsigma_is_mock: bool
    c6_sim_ms: float
    c6_g5_ms: float
    c6_rsigma_ms: float
    c6_g6_ms: float


def _run_gate_suite(
    *,
    scope: Literal["search_pass", "held_out"],
    bundle: CaseBundleLike,
    proposal: dict[str, Any],
    candidate_pipeline: dict[str, Any],
    es_read: ESReadClient,
    rsigma: RSigmaRunner,
    config: WorkbenchConfig,
    cached_old_outputs: dict[str, dict[str, Any]] | None,
) -> _GateSuiteOutcome:
    """Execute deterministic G1–G6 checks on `eval-es` and collect per-gate timings."""
    oracle = bundle.oracle if isinstance(bundle.oracle, dict) else {}
    raw_crit = oracle.get("critical_fields")
    critical_fields = (
        {str(f) for f in raw_crit if f}
        if isinstance(raw_crit, list) and len(raw_crit) > 0
        else set(_DEFAULT_CRITICAL_FIELDS)
    )

    t_sim_start = time.perf_counter()
    old_events = list(bundle.old_events or [])
    g1_obj, old_sim_docs = _eval_g1_legacy(
        old_events=old_events,
        candidate_pipeline=candidate_pipeline,
        oracle=oracle,
        cached_old_outputs=cached_old_outputs,
        es_read=es_read,
    )
    (
        g2_obj,
        target_events,
        target_sim_docs,
        g4_expected_events,
        g4_actual_events,
        inconclusive,
    ) = _eval_g2_heldout(
        scope=scope,
        bundle=bundle,
        candidate_pipeline=candidate_pipeline,
        oracle=oracle,
        critical_fields=critical_fields,
        es_read=es_read,
    )
    c6_sim_ms = round((time.perf_counter() - t_sim_start) * 1000.0, 3)

    g3_obj: dict[str, Any] = {
        "status": "N/A",
        "deferred": True,
        "ocsf_version": "1.9.0",
        "class_uid": 4001,
    }
    g4_obj, rsigma_is_mock, c6_rsigma_ms = _eval_g4_sigma(
        bundle=bundle,
        g4_expected_events=g4_expected_events,
        g4_actual_events=g4_actual_events,
        rsigma=rsigma,
        config=config,
    )
    g5_obj, c6_g5_ms = _eval_g5_mapping(
        bundle=bundle,
        candidate_pipeline=candidate_pipeline,
        target_events=target_events,
        old_events=old_events,
        es_read=es_read,
    )
    g6_obj, redos_timed_out, c6_g6_ms = _eval_g6_redos(
        bundle=bundle,
        proposal=proposal,
        candidate_pipeline=candidate_pipeline,
        critical_fields=critical_fields,
    )
    return _GateSuiteOutcome(
        g1=g1_obj,
        g2=g2_obj,
        g3=g3_obj,
        g4=g4_obj,
        g5=g5_obj,
        g6=g6_obj,
        old_events=old_events,
        old_sim_docs=old_sim_docs,
        target_events=target_events,
        target_sim_docs=target_sim_docs,
        inconclusive=inconclusive,
        redos_timed_out=redos_timed_out,
        rsigma_is_mock=rsigma_is_mock,
        c6_sim_ms=c6_sim_ms,
        c6_g5_ms=c6_g5_ms,
        c6_rsigma_ms=c6_rsigma_ms,
        c6_g6_ms=c6_g6_ms,
    )


def _persist_replay_and_gate_reports(
    *,
    job_id: str,
    scope: Literal["search_pass", "held_out"],
    now_iso: str,
    bundle: CaseBundleLike,
    proposal_sha256: str,
    candidate_sha256: str,
    overall_pass: bool,
    suite: _GateSuiteOutcome,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> tuple[dict[str, Any], str, dict[str, Any], str]:
    """Validate and persist `ReplayReport v1` and `GateReport v2` blobs in CAS."""
    old_replay_entries, old_errs = _build_replay_events(suite.old_events, suite.old_sim_docs)
    target_replay_entries, target_errs = _build_replay_events(
        suite.target_events, suite.target_sim_docs
    )
    all_replay_entries = old_replay_entries + target_replay_entries

    replay_report: dict[str, Any] = {
        "schema": "ReplayReport v1",
        "job_id": job_id,
        "producer": "C6/C7 Replay sandbox",
        "created_at": now_iso,
        "case_id": bundle.case_id,
        "stream": bundle.stream,
        "pipeline_sha256": candidate_sha256,
        "es_node": "eval-es",
        "simulate_mode": "non_verbose",
        "event_count": len(all_replay_entries),
        "error_count": old_errs + target_errs,
        "events": all_replay_entries,
    }
    schemas.validate("ReplayReport v1", replay_report)
    replay_report_sha256 = cas.put_json(replay_report)

    gate_report: dict[str, Any] = {
        "schema": "GateReport v2",
        "job_id": job_id,
        "producer": "C6 Gates",
        "created_at": now_iso,
        "case_id": bundle.case_id,
        "proposal_sha256": proposal_sha256,
        "candidate_sha256": candidate_sha256,
        "replay_report_sha256": replay_report_sha256,
        "scope": scope,
        "overall_pass": overall_pass,
        "gates": {
            "g1": suite.g1,
            "g2": suite.g2,
            "g3": suite.g3,
            "g4": suite.g4,
            "g5": suite.g5,
            "g6": suite.g6,
        },
    }
    schemas.validate("GateReport v2", gate_report)
    gate_report_sha256 = cas.put_json(gate_report)
    return (replay_report, replay_report_sha256, gate_report, gate_report_sha256)


def evaluate_candidate(
    *,
    job_id: str,
    attempt_no: int,
    method: str,
    scope: Literal["search_pass", "held_out"],
    bundle: CaseBundleLike,
    proposal: dict[str, Any],
    proposal_sha256: str,
    candidate_pipeline: dict[str, Any],
    candidate_sha256: str,
    es_read: ESReadClient,
    rsigma: RSigmaRunner,
    schemas: SchemaRegistry,
    cas: CASStore,
    config: WorkbenchConfig,
    model_sha256: str | None = None,
    prompt_sha256: str | None = None,
    cached_old_outputs: dict[str, dict[str, Any]] | None = None,
    environment_sha256: str | None = None,
    bundle_sha256: str | None = None,
) -> GateEvalResult:
    """Execute deterministic C6 gates G1–G6 on `eval-es` and emit CAS-pinned artifacts.

    - `scope == "search_pass"`: evaluates `shown_failing` ONLY (`distinct_heldout_count == 0`).
    - `scope == "held_out"`: evaluates `heldout_lines` (requiring `>= 3` distinct lines,
      else `g2.status = "Inconclusive"`, `overall_pass = False`, `inconclusive = True`).
    """
    if scope not in ("search_pass", "held_out"):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Unsupported gate evaluation scope: {scope!r}",
            http_status=422,
        )

    t_total_start = time.perf_counter()
    suite = _run_gate_suite(
        scope=scope,
        bundle=bundle,
        proposal=proposal,
        candidate_pipeline=candidate_pipeline,
        es_read=es_read,
        rsigma=rsigma,
        config=config,
        cached_old_outputs=cached_old_outputs,
    )

    overall_pass = (
        suite.g1["status"] == "True"
        and suite.g2["status"] == "True"
        and suite.g3["status"] in ("True", "N/A")
        and suite.g4["status"] in ("True", "N/A")
        and suite.g5["status"] == "True"
        and suite.g6["status"] in ("True", "Flagged")
    )

    now_iso = utc_now_iso()
    replay_report, replay_report_sha256, gate_report, gate_report_sha256 = (
        _persist_replay_and_gate_reports(
            job_id=job_id,
            scope=scope,
            now_iso=now_iso,
            bundle=bundle,
            proposal_sha256=proposal_sha256,
            candidate_sha256=candidate_sha256,
            overall_pass=overall_pass,
            suite=suite,
            schemas=schemas,
            cas=cas,
        )
    )

    receipt: dict[str, Any] | None = None
    receipt_sha256: str | None = None
    if scope == "held_out" and overall_pass:
        receipt, receipt_sha256 = _emit_evidence_receipt(
            job_id=job_id,
            attempt_no=attempt_no,
            method=method,
            now_iso=now_iso,
            bundle=bundle,
            candidate_sha256=candidate_sha256,
            proposal_sha256=proposal_sha256,
            gate_report_sha256=gate_report_sha256,
            model_sha256=model_sha256,
            prompt_sha256=prompt_sha256,
            environment_sha256=environment_sha256,
            bundle_sha256=bundle_sha256,
            config=config,
            schemas=schemas,
            cas=cas,
        )

    c6_total_ms = round((time.perf_counter() - t_total_start) * 1000.0, 3)
    return GateEvalResult(
        replay_report=replay_report,
        replay_report_sha256=replay_report_sha256,
        gate_report=gate_report,
        gate_report_sha256=gate_report_sha256,
        receipt=receipt,
        receipt_sha256=receipt_sha256,
        overall_pass=overall_pass,
        inconclusive=suite.inconclusive,
        redos_timed_out=suite.redos_timed_out,
        rsigma_is_mock=suite.rsigma_is_mock,
        timings_ms={
            "c6_sim_ms": suite.c6_sim_ms,
            "c6_g5_ms": suite.c6_g5_ms,
            "c6_rsigma_ms": suite.c6_rsigma_ms,
            "c6_g6_ms": suite.c6_g6_ms,
            "c6_total_ms": c6_total_ms,
        },
    )


def run_post_release_replay(
    *,
    stream: str,
    pipeline_id: str,
    expected_old_events: list[dict[str, Any]],
    es_read: ESReadClient,
    schemas: SchemaRegistry,
    cas: CASStore,
    job_id: str | None = None,
) -> tuple[bool, dict[str, Any], str]:
    """Replay approved legacy events on `sandbox-es` after C9 activation (C7 verification)."""
    live_pipeline = es_read.get_pipeline("sandbox-es", pipeline_id)
    cleaned_pipeline = strip_es_pipeline_timestamps(live_pipeline)
    pipeline_sha256 = sha256_prefixed(canonical_json_bytes(cleaned_pipeline))

    docs = [{"_source": {"message": str(ev.get("message", ""))}} for ev in expected_old_events]
    sim_docs: list[dict[str, Any]] = []
    if docs:
        sim_resp = es_read.simulate("sandbox-es", cleaned_pipeline, docs, verbose=False)
        sim_docs = list(sim_resp.get("docs", []))

    replay_entries, err_count = _build_replay_events(expected_old_events, sim_docs)

    all_matched = len(expected_old_events) >= 1 and err_count == 0
    if all_matched:
        for ev, entry in zip(expected_old_events, replay_entries, strict=True):
            expected_doc = ev.get("expected")
            if not isinstance(expected_doc, dict) or entry["output_fields"] is None:
                all_matched = False
                break
            if canonical_json_bytes(entry["output_fields"]) != canonical_json_bytes(expected_doc):
                all_matched = False
                break

    replay_report: dict[str, Any] = {
        "schema": "ReplayReport v1",
        "job_id": job_id,
        "producer": "C6/C7 Replay sandbox",
        "created_at": utc_now_iso(),
        "case_id": None,
        "stream": stream,
        "pipeline_sha256": pipeline_sha256,
        "es_node": "sandbox-es",
        "simulate_mode": "non_verbose",
        "event_count": len(replay_entries),
        "error_count": err_count,
        "events": replay_entries,
    }
    schemas.validate("ReplayReport v1", replay_report)
    replay_report_sha256 = cas.put_json(replay_report)
    return (all_matched, replay_report, replay_report_sha256)


__all__ = [
    "DYNAMIC_PROBE_CLASSES",
    "PROBE_SIZE_BYTES",
    "CaseBundleLike",
    "GateEvalResult",
    "check_g6_static",
    "compute_bundle_sha256",
    "evaluate_candidate",
    "generate_redos_probes",
    "resolve_environment_sha256",
    "run_dynamic_redos_bank",
    "run_post_release_replay",
]
