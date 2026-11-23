"""Canonical Layer 0 Grok macro table, ES mapping validators, and shared pure helpers.

Consolidates the single authoritative ReDoS-safe, Elastic-compatible 43-macro
`STANDARD_GROK_MACROS` table, bounded macro expander, ECS leaf flattener, ES
mapping validator, `env.lock.json` SHA-256 loader, and dissect pattern helper so
`c5_linter`, `c6_c7_gates`, `es_mock`, `b1_baseline`, `llm_mock`, and ops modules
never drift.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import math
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig

MAX_EXPANDED_GROK_CHARS: int = 8192
MAX_GROK_EXPANSIONS: int = 512
MAX_GROK_DEPTH: int = 8

GROK_TOKEN_RE: re.Pattern[str] = re.compile(
    r"%\{(?P<macro>[A-Z0-9_]+)(?::(?P<field>[a-zA-Z0-9_.-]+)(?::(?P<ctype>[a-z]+))?)?\}"
)
ONIG_NAMED_GROUP_RE: re.Pattern[str] = re.compile(r"\(\?<([a-zA-Z0-9_.-]+)>")
DISSECT_TOKEN_RE: re.Pattern[str] = re.compile(r"%\{([^}]*)\}")

_ISO8601_RE: re.Pattern[str] = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?"
)
_ISO_DATE_ONLY_RE: re.Pattern[str] = re.compile(r"\d{4}-\d{2}-\d{2}")
_SHA256_PREFIXED_RE: re.Pattern[str] = re.compile(r"^sha256:[0-9a-f]{64}\Z")

ES_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "byte": (-128, 127),
    "short": (-32768, 32767),
    "integer": (-2147483648, 2147483647),
    "long": (-9223372036854775808, 9223372036854775807),
}

# Reusable ReDoS-safe, low-nesting Elastic-compatible regex building blocks.
# Flattening nested macro wrappers keeps expanded paren depth <= 4 (well under
# C5's static limit of 8) while preserving exact Elastic matching semantics,
# including compressed IPv6 (e.g. `2001:db8::1`, `::ffff:192.0.2.1`).
_IPV4_BODY: str = (
    r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
)
_IPV6_BODY: str = (
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r"|::(?:[Ff]{4}:)?" + _IPV4_BODY + r"|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)"
)
_HOSTNAME_BODY: str = r"\b[0-9A-Za-z][0-9A-Za-z-]{0,62}(?:\.[0-9A-Za-z][0-9A-Za-z-]{0,62})*\.?\b"
_MONTH_BODY: str = (
    r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\b"
)
_MONTHNUM_BODY: str = r"(?:0?[1-9]|1[0-2])"
_MONTHDAY_BODY: str = r"(?:0[1-9]|[12][0-9]|3[01]|[1-9])"
_YEAR_BODY: str = r"(?:\d\d){1,2}"
_HOUR_BODY: str = r"(?:2[0123]|[01]?[0-9])"
_MINUTE_BODY: str = r"[0-5][0-9]"
_SECOND_BODY: str = r"(?:[0-5]?[0-9]|60)(?:[:.,][0-9]+)?"
_TIME_BODY: str = rf"(?<![0-9]){_HOUR_BODY}:{_MINUTE_BODY}:{_SECOND_BODY}(?![0-9])"
_ISO8601_TZ_BODY: str = rf"(?:Z|[+-]{_HOUR_BODY}:?{_MINUTE_BODY})"

# Canonical 43-macro Elastic-compatible, statically ReDoS-safe Grok table.
STANDARD_GROK_MACROS: dict[str, str] = {
    "USERNAME": r"[a-zA-Z0-9._-]+",
    "USER": r"[a-zA-Z0-9._-]+",
    "INT": r"[+-]?[0-9]+",
    "POSINT": r"\b[1-9][0-9]*\b",
    "NONNEGINT": r"\b[0-9]+\b",
    "BASE10NUM": r"[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)",
    "NUMBER": r"[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)",
    "WORD": r"\b\w+\b",
    "NOTSPACE": r"\S+",
    "SPACE": r"\s*",
    "DATA": r".*?",
    "GREEDYDATA": r".*",
    "QUOTEDSTRING": r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""",
    "UUID": r"[A-Fa-f0-9]{8}-(?:[A-Fa-f0-9]{4}-){3}[A-Fa-f0-9]{12}",
    "IPV4": _IPV4_BODY,
    "IPV6": f"(?:{_IPV6_BODY})",
    "IP": f"(?:{_IPV6_BODY}|{_IPV4_BODY})",
    "HOSTNAME": _HOSTNAME_BODY,
    "IPORHOST": f"(?:{_IPV6_BODY}|{_IPV4_BODY}|{_HOSTNAME_BODY})",
    "HOSTPORT": rf"(?:{_IPV6_BODY}|{_IPV4_BODY}|{_HOSTNAME_BODY}):\b[1-9][0-9]*\b",
    "MAC": r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}",
    "MONTH": _MONTH_BODY,
    "MONTHNUM": _MONTHNUM_BODY,
    "MONTHNUM2": r"(?:0[1-9]|1[0-2])",
    "MONTHDAY": _MONTHDAY_BODY,
    "DAY": (
        r"(?:Mon(?:day)?|Tue(?:sday)?|Wed(?:nesday)?|Thu(?:rsday)?|"
        r"Fri(?:day)?|Sat(?:urday)?|Sun(?:day)?)"
    ),
    "YEAR": _YEAR_BODY,
    "HOUR": _HOUR_BODY,
    "MINUTE": _MINUTE_BODY,
    "SECOND": _SECOND_BODY,
    "TIME": _TIME_BODY,
    "SYSLOGTIMESTAMP": rf"{_MONTH_BODY} +{_MONTHDAY_BODY}(?: {_YEAR_BODY})? {_TIME_BODY}",
    "ISO8601_TIMEZONE": _ISO8601_TZ_BODY,
    "TIMESTAMP_ISO8601": (
        rf"{_YEAR_BODY}-{_MONTHNUM_BODY}-{_MONTHDAY_BODY}[T ]"
        rf"{_HOUR_BODY}:?{_MINUTE_BODY}(?::?{_SECOND_BODY})?{_ISO8601_TZ_BODY}?"
    ),
    "PROG": r"[\x21-\x5a\x5c\x5e-\x7e]+",
    "SYSLOGPROG": r"[\x21-\x5a\x5c\x5e-\x7e]+(?:\[[1-9][0-9]*\])?",
    "URIPATH": r"/[A-Za-z0-9$.+!*'(){},~:;=@#%_\-/]*",
    "CISCO_TAG": r"%(?:ASA|FTD|PIX|FWSM)-\d+-\d+",
    "CISCO_ACTION": r"Built|Teardown|Denied|Permitted|Deny|Permit|Dropped|Drop",
    "CISCO_DIRECTION": r"inbound|outbound",
    "CISCO_PROTOCOL": r"TCP|UDP|ICMP|GRE|ESP|tcp|udp|icmp",
    "CISCO_REASON": r"[^,()]+",
    "LOGLEVEL": (
        r"(?:[Aa]lert|ALERT|[Tt]race|TRACE|[Dd]ebug|DEBUG|[Nn]otice|NOTICE|"
        r"[Ii]nfo|INFO|[Ww]arn(?:ing)?|WARN(?:ING)?|[Ee]rr(?:or)?|ERR(?:OR)?|"
        r"[Cc]rit(?:ical)?|CRIT(?:ICAL)?|[Ff]atal|FATAL)"
    ),
}


class GrokExpansionError(ValueError):
    """Raised when Grok macro expansion breaches cycle, depth, size, or macro limits."""

    def __init__(self, code: str, detail: str) -> None:
        """Store machine-readable Grok error `code` alongside human `detail`."""
        super().__init__(detail)
        self.code: str = code
        self.detail: str = detail


def validate_grok_definitions(
    pattern_definitions: Mapping[str, str],
    *,
    max_depth: int = MAX_GROK_DEPTH,
) -> str | None:
    """Return `'grok_definition_cycle'` if custom Grok definitions cycle or exceed depth."""
    visiting: set[str] = set()
    visited: set[str] = set()

    def _dfs(name: str, depth: int) -> str | None:
        """Depth-first cycle and nesting depth check for a single custom Grok definition."""
        if name in visiting or depth >= max_depth:
            return "grok_definition_cycle"
        if name in visited:
            return None
        visiting.add(name)
        body = str(pattern_definitions.get(name, ""))
        for match in GROK_TOKEN_RE.finditer(body):
            ref = match.group("macro")
            if ref in pattern_definitions:
                err = _dfs(ref, depth + 1)
                if err is not None:
                    return err
        visiting.remove(name)
        visited.add(name)
        return None

    for def_name in pattern_definitions:
        err = _dfs(str(def_name), 0)
        if err is not None:
            return err
    return None


class _GrokExpander:
    """Stateful bounded Grok macro expander with cycle, depth, count, and length caps."""

    def __init__(
        self,
        macros: dict[str, str],
        *,
        initial_chars: int,
        max_chars: int,
        max_expansions: int,
        max_depth: int,
        allow_unknown: bool,
        emit_captures: bool,
        rewrite_onig: bool,
        group_map_out: dict[str, tuple[str, str | None]] | None,
    ) -> None:
        """Initialize expander bounds and capture-group tracking counters."""
        self.macros = macros
        self.max_chars = max_chars
        self.max_expansions = max_expansions
        self.max_depth = max_depth
        self.allow_unknown = allow_unknown
        self.emit_captures = emit_captures
        self.rewrite_onig = rewrite_onig
        self.group_map_out = group_map_out
        self.group_counter = 0
        self.expansion_calls = 0
        self.total_work_chars = initial_chars

    def _alloc_group(self, field_name: str, cast_type: str | None) -> str:
        """Allocate a synthetic Python capture group name and register its target field."""
        gname = f"__g{self.group_counter}"
        self.group_counter += 1
        if self.group_map_out is not None:
            self.group_map_out[gname] = (field_name, cast_type)
        return gname

    def _replace_token(self, match: re.Match[str], stack: tuple[str, ...]) -> str:
        """Expand one `%{MACRO[:field[:type]]}` token while enforcing expansion budgets."""
        self.expansion_calls += 1
        if self.expansion_calls > self.max_expansions:
            raise GrokExpansionError(
                "grok_expansion_oversize",
                f"Grok pattern macro expansion count exceeded limit ({self.max_expansions})",
            )
        macro_name = match.group("macro")
        field_name = match.group("field")
        cast_type = match.group("ctype")
        if macro_name in stack:
            raise GrokExpansionError(
                "grok_definition_cycle",
                f"Grok pattern definition cycle detected for {macro_name}",
            )
        if macro_name in self.macros:
            inner = self.expand(self.macros[macro_name], (*stack, macro_name))
        elif self.allow_unknown:
            inner = r"\S+"
        else:
            raise GrokExpansionError("unknown_grok_macro", f"Unknown Grok macro: {macro_name}")

        if self.emit_captures and field_name:
            gname = self._alloc_group(field_name, cast_type)
            wrapped = f"(?P<{gname}>{inner})"
        else:
            wrapped = f"(?:{inner})"

        self.total_work_chars += len(wrapped)
        if self.total_work_chars > self.max_chars * 2:
            raise GrokExpansionError(
                "grok_expansion_oversize",
                f"Expanded Grok pattern work exceeded cap ({self.max_chars})",
            )
        return wrapped

    def _replace_onig(self, match: re.Match[str]) -> str:
        """Convert an Oniguruma `(?<field>...)` named group into a Python capture group."""
        gname = self._alloc_group(match.group(1), None)
        return f"(?P<{gname}>"

    def expand(self, expr: str, stack: tuple[str, ...]) -> str:
        """Recursively expand `expr` under nesting depth and expanded-length limits."""
        if len(stack) >= self.max_depth:
            raise GrokExpansionError(
                "grok_definition_cycle",
                f"Grok pattern definition nesting exceeded depth {self.max_depth}",
            )
        if len(expr) > self.max_chars:
            raise GrokExpansionError(
                "grok_expansion_oversize",
                f"Expanded Grok pattern exceeds maximum allowed length ({self.max_chars})",
            )
        expanded = GROK_TOKEN_RE.sub(lambda m: self._replace_token(m, stack), expr)
        if len(expanded) > self.max_chars:
            raise GrokExpansionError(
                "grok_expansion_oversize",
                f"Expanded Grok pattern exceeds maximum allowed length ({self.max_chars})",
            )
        if not self.rewrite_onig:
            return expanded
        final_expr = ONIG_NAMED_GROUP_RE.sub(self._replace_onig, expanded)
        if len(final_expr) > self.max_chars:
            raise GrokExpansionError(
                "grok_expansion_oversize",
                f"Expanded Grok pattern exceeds maximum allowed length ({self.max_chars})",
            )
        return final_expr


def expand_grok_macros(
    pattern: str,
    pattern_definitions: Mapping[str, str] | None = None,
    *,
    max_chars: int = MAX_EXPANDED_GROK_CHARS,
    max_expansions: int = MAX_GROK_EXPANSIONS,
    max_depth: int = MAX_GROK_DEPTH,
    allow_unknown: bool = False,
    capture_groups: bool = False,
    convert_oniguruma: bool = False,
    group_map_out: dict[str, tuple[str, str | None]] | None = None,
    validate_all_definitions: bool = False,
) -> str:
    """Expand Grok macro references with strict cycle, depth, expansion-count, and size caps.

    Raises `GrokExpansionError` (a `ValueError` subclass) with `.code` in
    `{"grok_definition_cycle", "grok_expansion_oversize", "unknown_grok_macro"}`.
    """
    macros = dict(STANDARD_GROK_MACROS)
    custom_defs: dict[str, str] = {}
    if pattern_definitions:
        for k, v in pattern_definitions.items():
            ks, vs = str(k), str(v)
            custom_defs[ks] = vs
            macros[ks] = vs

    if validate_all_definitions and custom_defs:
        def_err = validate_grok_definitions(custom_defs, max_depth=max_depth)
        if def_err is not None:
            raise GrokExpansionError(def_err, f"Grok pattern_definitions failed {def_err}")

    emit_captures = capture_groups or (group_map_out is not None)
    expander = _GrokExpander(
        macros,
        initial_chars=len(pattern),
        max_chars=max_chars,
        max_expansions=max_expansions,
        max_depth=max_depth,
        allow_unknown=allow_unknown,
        emit_captures=emit_captures,
        rewrite_onig=convert_oniguruma or emit_captures,
        group_map_out=group_map_out,
    )
    return expander.expand(pattern, ())


def expand_grok_with_captures(
    pattern: str,
    pattern_definitions: Mapping[str, str] | None = None,
    *,
    max_chars: int = MAX_EXPANDED_GROK_CHARS,
    max_expansions: int = MAX_GROK_EXPANSIONS,
    max_depth: int = MAX_GROK_DEPTH,
    allow_unknown: bool = False,
) -> tuple[str, dict[str, tuple[str, str | None]]]:
    """Expand Grok pattern into Python regex + `{group_name: (target_field, cast_type)}` map."""
    group_map: dict[str, tuple[str, str | None]] = {}
    expanded = expand_grok_macros(
        pattern,
        pattern_definitions,
        max_chars=max_chars,
        max_expansions=max_expansions,
        max_depth=max_depth,
        allow_unknown=allow_unknown,
        capture_groups=True,
        convert_oniguruma=True,
        group_map_out=group_map,
    )
    return expanded, group_map


def flatten_leaf_fields(doc: Mapping[str, Any], prefix: str = "") -> dict[str, Any]:
    """Flatten nested ECS JSON document into dotted leaf paths (skipping `_ingest` only).

    Preserves other `_`-prefixed top-level metadata keys (e.g. `_id`, `_routing`) so
    downstream G5 mapping checks detect metadata smuggling fail-closed.
    """
    out: dict[str, Any] = {}
    for key, val in doc.items():
        ks = str(key)
        if not prefix and (ks == "_ingest" or ks.startswith("_ingest.")):
            continue
        full = f"{prefix}.{ks}" if prefix else ks
        if isinstance(val, dict) and len(val) > 0:
            out.update(flatten_leaf_fields(val, full))
        else:
            out[full] = val
    return out


def lookup_mapping_field(
    mapping: Mapping[str, Any],
    field_path: str,
) -> tuple[dict[str, Any] | None, bool, str | None]:
    """Resolve a dotted field path against an ES index mapping `properties` tree.

    Returns `(field_def_or_None, is_strict_dynamic, intermediate_scalar_type_or_None)`.
    """
    is_strict = mapping.get("dynamic") == "strict"
    props = mapping.get("properties")
    if not isinstance(props, dict):
        return None, is_strict, None

    if field_path in props and isinstance(props[field_path], dict):
        return props[field_path], is_strict, None

    parts = field_path.split(".")
    for prefix_len in range(1, len(parts)):
        prefix_key = ".".join(parts[:prefix_len])
        flat_entry = props.get(prefix_key)
        if isinstance(flat_entry, dict) and not isinstance(flat_entry.get("properties"), dict):
            flat_type = flat_entry.get("type")
            if isinstance(flat_type, str) and flat_type not in ("object", "nested", "flattened"):
                return None, is_strict, flat_type
            if flat_type == "flattened":
                return None, False, None

    cur_props: dict[str, Any] = props
    for idx, part in enumerate(parts):
        entry = cur_props.get(part)
        if not isinstance(entry, dict):
            return None, is_strict, None
        if entry.get("dynamic") == "strict":
            is_strict = True
        if idx == len(parts) - 1:
            return entry, is_strict, None
        sub_props = entry.get("properties")
        if not isinstance(sub_props, dict):
            entry_type = entry.get("type")
            if entry_type == "flattened":
                return None, False, None
            if isinstance(entry_type, str) and entry_type not in ("object", "nested"):
                return None, is_strict, entry_type
            return None, is_strict, None
        cur_props = sub_props
    return None, is_strict, None


def is_valid_iso_date_str(raw: str) -> bool:
    """Strictly validate ISO-8601 date or datetime string using calendar-aware fromisoformat."""
    text = raw.strip()
    if _ISO_DATE_ONLY_RE.fullmatch(text):
        try:
            dt.date.fromisoformat(text)
        except ValueError:
            return False
        return True
    if _ISO8601_RE.fullmatch(text) is None:
        return False
    iso_norm = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt.datetime.fromisoformat(iso_norm)
    except ValueError:
        return False
    return True


def _validate_es_ip_reason(value: Any) -> str | None:
    """Validate an ES `ip` mapping field value."""
    if not isinstance(value, str):
        return f"expected ip string, got {type(value).__name__}"
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return f"[{value}] is not an IP string literal"
    return None


def _validate_es_int_reason(value: Any, es_type: str, field_path: str) -> str | None:
    """Validate an ES signed integer mapping value including port range guards."""
    if isinstance(value, bool) or not isinstance(value, int):
        return f"expected {es_type}, got {type(value).__name__}"
    lo, hi = ES_INT_BOUNDS[es_type]
    if not (lo <= value <= hi):
        return f"value [{value}] out of signed {es_type} range [{lo}, {hi}]"
    if (field_path == "port" or field_path.endswith(".port")) and not (0 <= value <= 65535):
        return f"port value [{value}] out of valid TCP/UDP port range [0, 65535]"
    return None


def _validate_es_float_reason(value: Any, es_type: str) -> str | None:
    """Validate an ES floating-point mapping value, rejecting bools and NaN/Inf."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return f"expected {es_type}, got {type(value).__name__}"
    if not math.isfinite(value):
        return f"non-finite {es_type} value [{value!r}] rejected"
    return None


def _validate_es_date_reason(value: Any) -> str | None:
    """Validate an ES `date` mapping value (epoch millis int or ISO-8601 string)."""
    if isinstance(value, int) and not isinstance(value, bool):
        lo, hi = ES_INT_BOUNDS["long"]
        if not (lo <= value <= hi):
            return f"epoch date [{value}] out of signed long range"
        return None
    if not isinstance(value, str) or not is_valid_iso_date_str(value):
        return f"failed to parse date field [{value!r}]"
    return None


def validate_es_mapping_type_reason(
    value: Any,
    es_type: str,
    field_path: str = "",
) -> str | None:
    """Validate a leaf value against an ES mapping field type; return error reason or None."""
    if value is None:
        return None
    if isinstance(value, list):
        for item in value:
            err = validate_es_mapping_type_reason(item, es_type, field_path=field_path)
            if err is not None:
                return err
        return None
    if es_type == "ip":
        return _validate_es_ip_reason(value)
    if es_type in ES_INT_BOUNDS:
        return _validate_es_int_reason(value, es_type, field_path)
    if es_type in ("float", "double", "half_float", "scaled_float"):
        return _validate_es_float_reason(value, es_type)
    if es_type == "boolean":
        return None if isinstance(value, bool) else f"expected boolean, got {type(value).__name__}"
    if es_type in ("keyword", "text", "wildcard"):
        if isinstance(value, str):
            return None
        return f"expected {es_type} string, got {type(value).__name__}"
    if es_type == "date":
        return _validate_es_date_reason(value)
    if es_type in ("object", "nested", "flattened"):
        if isinstance(value, dict):
            return None
        return f"expected {es_type} object, got {type(value).__name__}"
    return None


def validate_es_mapping_type(value: Any, es_type: str, field_path: str = "") -> bool:
    """Return True iff `value` conforms to the declared Elasticsearch mapping type."""
    return validate_es_mapping_type_reason(value, es_type, field_path=field_path) is None


def check_docs_against_mapping_detailed(
    docs: Sequence[Mapping[str, Any]],
    mapping: Mapping[str, Any] | None,
) -> tuple[int, int, list[dict[str, Any]]]:
    """Validate simulated docs against `mapping`, returning `(undeclared, wrong_type, errors)`.

    Handles ES simulate entries (`{"doc": {"_source": ...}}`), `_source` wrappers,
    and plain ECS documents; enforces `_`-prefixed smuggling checks, strict dynamic
    rejection, object-on-scalar conflicts, and scalar-on-object conflicts.
    """
    has_props = bool(mapping and isinstance(mapping.get("properties"), dict))
    undeclared = 0
    wrong_type = 0
    mapping_errors: list[dict[str, Any]] = []

    for doc_idx, entry in enumerate(docs):
        if not isinstance(entry, Mapping) or entry.get("error") is not None:
            continue
        doc_obj = entry.get("doc")
        if isinstance(doc_obj, Mapping) and "_source" in doc_obj:
            source = doc_obj.get("_source")
        elif "_source" in entry and isinstance(entry.get("_source"), Mapping):
            source = entry.get("_source")
        else:
            source = entry
        if not isinstance(source, Mapping):
            continue

        leaves = flatten_leaf_fields(source)
        for field_path, val in leaves.items():
            if field_path == "_ingest" or field_path.startswith("_ingest."):
                continue
            if field_path.startswith("_"):
                undeclared += 1
                mapping_errors.append(
                    {
                        "doc_index": doc_idx,
                        "kind": "undeclared_field",
                        "field": field_path,
                        "reason": (
                            f"Field [{field_path}] is a metadata field and cannot be "
                            "added inside a document"
                        ),
                    }
                )
                continue
            if not has_props or mapping is None:
                continue
            field_def, is_strict, scalar_conflict = lookup_mapping_field(mapping, field_path)
            if scalar_conflict is not None:
                wrong_type += 1
                mapping_errors.append(
                    {
                        "doc_index": doc_idx,
                        "kind": "wrong_type",
                        "field": field_path,
                        "expected_type": scalar_conflict,
                        "reason": (
                            f"object mapping tried to parse field [{field_path}] as object, "
                            f"but parent is mapped as scalar [{scalar_conflict}]"
                        ),
                    }
                )
                continue
            if field_def is None:
                if is_strict:
                    undeclared += 1
                    mapping_errors.append(
                        {
                            "doc_index": doc_idx,
                            "kind": "undeclared_field",
                            "field": field_path,
                            "reason": (
                                f"mapping set to strict, dynamic introduction of "
                                f"[{field_path}] is not allowed"
                            ),
                        }
                    )
                continue
            es_type = field_def.get("type")
            if isinstance(field_def.get("properties"), dict) and not isinstance(es_type, str):
                is_valid_obj = (
                    val is None
                    or isinstance(val, dict)
                    or (
                        isinstance(val, list)
                        and all(item is None or isinstance(item, dict) for item in val)
                    )
                )
                if not is_valid_obj:
                    wrong_type += 1
                    mapping_errors.append(
                        {
                            "doc_index": doc_idx,
                            "kind": "wrong_type",
                            "field": field_path,
                            "expected_type": "object",
                            "reason": (
                                f"object mapping for [{field_path}] tried to parse field "
                                f"as object, but found scalar [{type(val).__name__}]"
                            ),
                        }
                    )
                continue
            if isinstance(es_type, str):
                type_err = validate_es_mapping_type_reason(val, es_type, field_path=field_path)
                if type_err is not None:
                    wrong_type += 1
                    mapping_errors.append(
                        {
                            "doc_index": doc_idx,
                            "kind": "wrong_type",
                            "field": field_path,
                            "expected_type": es_type,
                            "reason": type_err,
                        }
                    )
    return (undeclared, wrong_type, mapping_errors)


def check_docs_against_mapping(
    docs: Sequence[Mapping[str, Any]],
    mapping: Mapping[str, Any] | None,
) -> tuple[int, int]:
    """Validate simulated output docs against `mapping`, returning `(undeclared, wrong_type)`."""
    undeclared, wrong_type, _ = check_docs_against_mapping_detailed(docs, mapping)
    return (undeclared, wrong_type)


def load_env_sha256(project_root: Path | WorkbenchConfig) -> str:
    """Load pinned `environment_sha256` from `configs/env.lock.json` (or `ZERO_SHA256_PREFIXED`)."""
    if isinstance(project_root, WorkbenchConfig):
        lock_path = project_root.env_lock_path
    else:
        candidate = Path(project_root)
        lock_path = (
            candidate if candidate.is_file() else (candidate / "configs" / "env.lock.json")
        )
    if lock_path.is_file():
        try:
            data = json.loads(lock_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                val = data.get("environment_sha256")
                if isinstance(val, str) and _SHA256_PREFIXED_RE.fullmatch(val) is not None:
                    return val
        except (OSError, ValueError):
            pass
    return ZERO_SHA256_PREFIXED


def _infer_dissect_from_single_line(
    old_pattern: str,
    sample_text: str,
    expected_flat: Mapping[str, Any],
) -> str | None:
    """Reconstruct a delimiter-updated dissect pattern from one visible sample & expected fields."""
    tokens = DISSECT_TOKEN_RE.findall(old_pattern)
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
        delim = (
            m_delim.group(1)
            if m_delim
            else sample_text[max(0, first_start - 1) : first_start]
        )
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
    return "".join(parts)


def infer_dissect_pattern(
    sample_lines: str | Sequence[str],
    old_pattern: str,
    expected_flat: Mapping[str, Any],
    *,
    require_change: bool = True,
) -> str | None:
    """Synthesize a delimiter-updated dissect pattern from visible sample lines & expected map."""
    lines: Sequence[str] = [sample_lines] if isinstance(sample_lines, str) else sample_lines
    for line in lines:
        rebuilt = _infer_dissect_from_single_line(old_pattern, str(line), expected_flat)
        if rebuilt is None:
            continue
        if require_change and rebuilt == old_pattern:
            continue
        return rebuilt
    return None


__all__ = [
    "DISSECT_TOKEN_RE",
    "ES_INT_BOUNDS",
    "GROK_TOKEN_RE",
    "GrokExpansionError",
    "MAX_EXPANDED_GROK_CHARS",
    "MAX_GROK_DEPTH",
    "MAX_GROK_EXPANSIONS",
    "ONIG_NAMED_GROUP_RE",
    "STANDARD_GROK_MACROS",
    "check_docs_against_mapping",
    "check_docs_against_mapping_detailed",
    "expand_grok_macros",
    "expand_grok_with_captures",
    "flatten_leaf_fields",
    "infer_dissect_pattern",
    "is_valid_iso_date_str",
    "load_env_sha256",
    "lookup_mapping_field",
    "validate_es_mapping_type",
    "validate_es_mapping_type_reason",
    "validate_grok_definitions",
]
