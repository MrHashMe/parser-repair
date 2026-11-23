"""Real-logic Tier-1 Elasticsearch 9.5.x ingest pipeline & mapping simulator.

Explicitly tagged via AdapterMeta(mode="mock", is_mock=True, label="mock-es").
Executes all 10 allowlisted Elasticsearch ingest processors authentically
(grok, dissect, kv, rename, date, convert, gsub, json, split, set), honors
inner metadata (if, ignore_failure, tag, description), emits genuine
?verbose=true per-step processor snapshots for C3 localization, enforces G5
destination index mapping & _count==0 verification, stamps ES pipeline
timestamps, enforces role RBAC (403 on non-C9 writes), and exposes chaos
toggles for Lecture 9 fault-injection drills.
"""

from __future__ import annotations

import copy
import datetime as dt
import ipaddress
import json
import logging
import math
import re
import time
import zoneinfo
from collections.abc import Callable
from typing import Any, Literal

from parser_repair.adapters.base import AdapterMeta
from parser_repair.core.grok_mapping import (
    DISSECT_TOKEN_RE as _DISSECT_TOKEN_RE,
)
from parser_repair.core.grok_mapping import (
    MAX_EXPANDED_GROK_CHARS,
    MAX_GROK_EXPANSIONS,
    STANDARD_GROK_MACROS,
    GrokExpansionError,
    check_docs_against_mapping_detailed,
    expand_grok_with_captures,
    flatten_leaf_fields,
    lookup_mapping_field,
    validate_es_mapping_type_reason,
)
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

_ROLE_READ = "l15-read"
_ROLE_G5_SIM = "l15-g5-sim"
_ROLE_C9 = "l15-c9"

_STANDARD_GROK_MACROS: dict[str, str] = STANDARD_GROK_MACROS
_flatten_leaf_fields = flatten_leaf_fields
_lookup_mapping_field = lookup_mapping_field
_validate_value_against_es_type = validate_es_mapping_type_reason

_MUSTACHE_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}")
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?$"
)
_ISO_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_FALLBACK_TZ_OFFSETS: dict[str, dt.timedelta] = {
    "UTC": dt.timedelta(0),
    "GMT": dt.timedelta(0),
    "Z": dt.timedelta(0),
    "Asia/Dubai": dt.timedelta(hours=4),
    "Asia/Tokyo": dt.timedelta(hours=9),
    "Asia/Kolkata": dt.timedelta(hours=5, minutes=30),
    "Europe/London": dt.timedelta(0),
    "Europe/Berlin": dt.timedelta(hours=1),
    "America/New_York": dt.timedelta(hours=-5),
    "America/Los_Angeles": dt.timedelta(hours=-8),
}


class _ProcessorError(Exception):
    """Internal Elasticsearch ingest processor failure representation."""

    def __init__(self, err_type: str, reason: str) -> None:
        """Store ES processor exception `err_type` and human-readable `reason`."""
        super().__init__(reason)
        self.err_type = err_type
        self.reason = reason


def _get_dotted(doc: dict[str, Any], path: str) -> tuple[bool, Any]:
    """Read a nested ECS dotted path (or literal dotted root key) from doc."""
    if path in doc:
        return True, doc[path]
    parts = path.split(".")
    cur: Any = doc
    for part in parts:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _set_dotted(doc: dict[str, Any], path: str, value: Any) -> None:
    """Write a value at a nested ECS dotted path, removing any shadowed flat dotted keys."""
    parts = path.split(".")
    if len(parts) > 1:
        doc.pop(path, None)
    cur: dict[str, Any] = doc
    for idx, part in enumerate(parts[:-1]):
        rem = ".".join(parts[idx:])
        if len(parts) - idx > 1:
            cur.pop(rem, None)
        existing = cur.get(part)
        if not isinstance(existing, dict):
            existing = {}
            cur[part] = existing
        cur = existing
    cur[parts[-1]] = value


def _del_dotted(doc: dict[str, Any], path: str) -> bool:
    """Delete both flat dotted root key and nested ECS path, pruning empty parent dicts."""
    removed = False
    if path in doc:
        del doc[path]
        removed = True
    parts = path.split(".")
    if len(parts) > 1:
        parents: list[tuple[dict[str, Any], str]] = []
        cur: Any = doc
        found_nested = True
        for part in parts[:-1]:
            if isinstance(cur, dict) and part in cur:
                parents.append((cur, part))
                cur = cur[part]
            else:
                found_nested = False
                break
        if found_nested and isinstance(cur, dict) and parts[-1] in cur:
            del cur[parts[-1]]
            removed = True
            for parent, key in reversed(parents):
                child = parent.get(key)
                if isinstance(child, dict) and len(child) == 0:
                    del parent[key]
                else:
                    break
    return removed


def _normalize_ctx_path(expr: str) -> str:
    """Convert ctx.a?.b or ctx['a']?.['b'] notation into dotted ECS path."""
    cleaned = expr.strip()
    if cleaned.startswith("ctx"):
        cleaned = cleaned[3:]
    cleaned = cleaned.replace("?.", ".")
    cleaned = re.sub(r"\?\s*\[\s*['\"]([^'\"]+)['\"]\s*\]", r".\1", cleaned)
    cleaned = re.sub(r"\[\s*['\"]([^'\"]+)['\"]\s*\]", r".\1", cleaned)
    return cleaned.lstrip(".")


def _split_top_level(expr: str, sep: str) -> list[str]:
    """Split boolean expression on sep outside single/double quotes and parens."""
    parts: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    depth = 0
    idx = 0
    sep_len = len(sep)
    while idx < len(expr):
        ch = expr[idx]
        if in_quote is not None:
            buf.append(ch)
            if ch == "\\" and idx + 1 < len(expr):
                idx += 1
                buf.append(expr[idx])
            elif ch == in_quote:
                in_quote = None
            idx += 1
            continue
        if ch in ("'", '"'):
            in_quote = ch
            buf.append(ch)
            idx += 1
            continue
        if ch == "(":
            depth += 1
            buf.append(ch)
            idx += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
            idx += 1
            continue
        if depth == 0 and expr[idx : idx + sep_len] == sep:
            parts.append("".join(buf).strip())
            buf = []
            idx += sep_len
            continue
        buf.append(ch)
        idx += 1
    parts.append("".join(buf).strip())
    return parts


def _eval_if_method_call(match: re.Match[str], doc: dict[str, Any]) -> bool:
    """Evaluate a `ctx.<path>.(contains|startsWith|endsWith)(...)` predicate."""
    path = _normalize_ctx_path(match.group(1))
    method = match.group(2)
    needle = match.group(4)
    found, val = _get_dotted(doc, path)
    if not found or val is None:
        return False
    sval = str(val)
    if method == "contains":
        return needle in sval
    if method == "startsWith":
        return sval.startswith(needle)
    return sval.endswith(needle)


def _parse_if_rhs_literal(rhs_raw: str) -> Any:
    """Parse a literal right-hand operand (`null`, bool, quoted string, int, float, or bare)."""
    if rhs_raw == "null":
        return None
    if rhs_raw == "true":
        return True
    if rhs_raw == "false":
        return False
    if (rhs_raw.startswith("'") and rhs_raw.endswith("'")) or (
        rhs_raw.startswith('"') and rhs_raw.endswith('"')
    ):
        return rhs_raw[1:-1]
    try:
        return int(rhs_raw)
    except ValueError:
        try:
            return float(rhs_raw)
        except ValueError:
            return rhs_raw


def _eval_if_comparison(match: re.Match[str], doc: dict[str, Any]) -> bool:
    """Evaluate a `ctx.<path> ==/!= <literal>` predicate with strict type comparison."""
    path = _normalize_ctx_path(match.group(1))
    op = match.group(2)
    rhs = _parse_if_rhs_literal(match.group(3).strip())
    found, val = _get_dotted(doc, path)
    lhs = val if found else None
    is_eq = (
        (type(lhs) is type(rhs) and lhs == rhs)
        if (lhs is not None and rhs is not None)
        else (lhs is rhs)
    )
    return is_eq if op == "==" else (not is_eq)


def _eval_if_atom(expr: str, doc: dict[str, Any]) -> bool:
    """Evaluate a single safe AST-free Painless-subset predicate against doc."""
    text = expr.strip()
    if not text:
        return True
    if text.startswith("(") and text.endswith(")"):
        return _eval_if_expr(text[1:-1], doc)
    if text.startswith("!") and not text.startswith("!="):
        return not _eval_if_atom(text[1:], doc)
    if text == "true":
        return True
    if text == "false":
        return False

    # Method calls: ctx.foo?.contains('bar'), startsWith, endsWith
    method_match = re.fullmatch(
        r"(ctx[a-zA-Z0-9_.\[\]'\"?@-]+?)(?:\?\.|\.)(contains|startsWith|endsWith)\(\s*(['\"])(.*?)\3\s*\)",
        text,
    )
    if method_match:
        return _eval_if_method_call(method_match, doc)

    # Regex match: ctx.foo =~ /pattern/
    regex_match = re.fullmatch(r"(ctx[a-zA-Z0-9_.\[\]'\"?@-]+)\s*=~\s*/(.+)/", text)
    if regex_match:
        path = _normalize_ctx_path(regex_match.group(1))
        pattern = regex_match.group(2)
        found, val = _get_dotted(doc, path)
        if not found or val is None:
            return False
        try:
            return re.search(pattern, str(val)) is not None
        except re.error as exc:
            raise _ProcessorError(
                "script_exception",
                f"Invalid regex in if condition: {exc}",
            ) from exc

    # Equality / inequality: ctx.foo == 'x' | != null | == 123 | == true
    cmp_match = re.fullmatch(r"(ctx[a-zA-Z0-9_.\[\]'\"?@-]+)\s*(==|!=)\s*(.+)", text)
    if cmp_match:
        return _eval_if_comparison(cmp_match, doc)

    # Bare truthiness check strictly on valid ctx.<path> expressions (reject unsupported ops!)
    if re.fullmatch(r"ctx[a-zA-Z0-9_.\[\]'\"?@-]+", text):
        path = _normalize_ctx_path(text)
        found, val = _get_dotted(doc, path)
        return bool(found and val)

    raise _ProcessorError("script_exception", f"Unsupported if condition syntax: {text}")


def _eval_if_expr(expr: str, doc: dict[str, Any]) -> bool:
    """Evaluate safe compound || / && subset of ES processor `if` conditions."""
    or_terms = _split_top_level(expr, "||")
    for or_term in or_terms:
        and_terms = _split_top_level(or_term, "&&")
        if all(_eval_if_atom(atom, doc) for atom in and_terms):
            return True
    return False


def _compile_grok_pattern(
    pattern: str,
    pattern_definitions: dict[str, str] | None,
) -> tuple[re.Pattern[str], dict[str, tuple[str, str | None]]]:
    """Expand Grok macros recursively via Layer 0 into a compiled Python regex + group map."""
    try:
        regex_str, group_map = expand_grok_with_captures(
            pattern,
            pattern_definitions,
            max_chars=MAX_EXPANDED_GROK_CHARS,
            max_expansions=MAX_GROK_EXPANSIONS,
            allow_unknown=False,
        )
    except GrokExpansionError as exc:
        raise _ProcessorError("illegal_argument_exception", exc.detail) from exc
    try:
        compiled = re.compile(regex_str)
    except re.error as exc:
        raise _ProcessorError("illegal_argument_exception", f"Invalid grok regex: {exc}") from exc
    return compiled, group_map


def _run_grok(doc: dict[str, Any], params: dict[str, Any]) -> None:
    """Execute an ES `grok` processor with macro expansion and typed capture casting."""
    field = str(params["field"])
    patterns = params["patterns"]
    pattern_defs = params.get("pattern_definitions")
    ignore_missing = bool(params.get("ignore_missing", False))
    trace_match = bool(params.get("trace_match", False))

    found, raw_val = _get_dotted(doc, field)
    if not found or raw_val is None:
        if ignore_missing:
            return
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] not present as part of path [{field}]",
        )
    text = str(raw_val)

    for idx, pat in enumerate(patterns):
        compiled, group_map = _compile_grok_pattern(str(pat), pattern_defs)
        match = compiled.search(text)
        if match is not None:
            for gname, (target_field, cast_type) in group_map.items():
                captured = match.group(gname)
                if captured is None:
                    continue
                val: Any = captured
                if cast_type in ("int", "integer", "long"):
                    try:
                        val = int(captured)
                    except (ValueError, OverflowError) as exc:
                        raise _ProcessorError(
                            "illegal_argument_exception",
                            f"Unable to convert grok capture for [{target_field}] to {cast_type}",
                        ) from exc
                elif cast_type in ("float", "double"):
                    try:
                        fval = float(captured)
                    except (ValueError, OverflowError) as exc:
                        raise _ProcessorError(
                            "illegal_argument_exception",
                            f"Unable to convert grok capture for [{target_field}] to {cast_type}",
                        ) from exc
                    if not math.isfinite(fval):
                        raise _ProcessorError(
                            "illegal_argument_exception",
                            f"Non-finite grok capture for [{target_field}]",
                        )
                    val = fval
                elif cast_type == "boolean":
                    val = captured.lower() == "true"
                _set_dotted(doc, target_field, val)
            if trace_match:
                _set_dotted(doc, "_ingest._grok_match_index", str(idx))
            return

    raise _ProcessorError(
        "illegal_argument_exception",
        f"Provided Grok expressions do not match field value: [{field}]",
    )


def _tokenize_dissect_pattern(pattern: str) -> list[tuple[str, str]]:
    """Tokenize a dissect pattern into ordered `('lit'|'key', content)` pairs."""
    tokens: list[tuple[str, str]] = []
    pos = 0
    for match in _DISSECT_TOKEN_RE.finditer(pattern):
        if match.start() > pos:
            tokens.append(("lit", pattern[pos : match.start()]))
        tokens.append(("key", match.group(1)))
        pos = match.end()
    if pos < len(pattern):
        tokens.append(("lit", pattern[pos:]))
    return tokens


def _record_dissect_capture(
    key_spec: str,
    captured: str,
    *,
    named_refs: dict[str, str],
    assignments: list[tuple[str, str]],
    appends: dict[str, list[tuple[int, int, str]]],
    append_seq: int,
) -> int:
    """Record a single dissect key capture into `named_refs`, `assignments`, or `appends`."""
    if not key_spec:
        return append_seq
    if key_spec.startswith("?"):
        ref_name = key_spec[1:]
        if ref_name:
            named_refs[ref_name] = captured
        return append_seq
    if key_spec.startswith("&"):
        ref_name = key_spec[1:]
        resolved_key = named_refs.get(ref_name)
        if not resolved_key:
            raise _ProcessorError(
                "illegal_argument_exception",
                f"Dissect named reference [{ref_name}] not found",
            )
        assignments.append((resolved_key, captured))
        return append_seq
    if key_spec.startswith("+"):
        body = key_spec[1:]
        order = 0
        if "/" in body:
            kname, order_str = body.rsplit("/", 1)
            try:
                order = int(order_str)
            except ValueError as exc:
                raise _ProcessorError(
                    "illegal_argument_exception",
                    f"Invalid dissect append order [{order_str}] for key [{kname}]",
                ) from exc
        else:
            kname = body
        if kname.startswith("&"):
            ref_name = kname[1:]
            resolved_key = named_refs.get(ref_name)
            if not resolved_key:
                raise _ProcessorError(
                    "illegal_argument_exception",
                    f"Dissect named reference [{ref_name}] not found",
                )
            kname = resolved_key
        appends.setdefault(kname, []).append((order, append_seq, captured))
        return append_seq + 1
    assignments.append((key_spec, captured))
    return append_seq


def _run_dissect(doc: dict[str, Any], params: dict[str, Any]) -> None:
    """Execute an ES `dissect` processor with padding, named refs, and ordered appends."""
    field = str(params["field"])
    pattern = str(params["pattern"])
    append_sep = str(params.get("append_separator", ""))
    ignore_missing = bool(params.get("ignore_missing", False))

    found, raw_val = _get_dotted(doc, field)
    if not found or raw_val is None:
        if ignore_missing:
            return
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] not present as part of path [{field}]",
        )
    text = str(raw_val)
    tokens = _tokenize_dissect_pattern(pattern)

    cursor = 0
    appends: dict[str, list[tuple[int, int, str]]] = {}
    append_seq = 0
    assignments: list[tuple[str, str]] = []
    named_refs: dict[str, str] = {}

    idx = 0
    while idx < len(tokens):
        kind, content = tokens[idx]
        if kind == "lit":
            if not text.startswith(content, cursor):
                raise _ProcessorError(
                    "illegal_argument_exception",
                    f"Dissect pattern literal [{content}] did not match at offset {cursor}",
                )
            cursor += len(content)
            idx += 1
            continue

        right_pad = content.endswith("->")
        key_spec = content[:-2] if right_pad else content
        next_lit = (
            tokens[idx + 1][1]
            if (idx + 1 < len(tokens) and tokens[idx + 1][0] == "lit")
            else None
        )

        if next_lit is not None:
            found_at = text.find(next_lit, cursor)
            if found_at == -1:
                raise _ProcessorError(
                    "illegal_argument_exception",
                    f"Dissect delimiter [{next_lit}] not found in field [{field}]",
                )
            captured = text[cursor:found_at]
            cursor = found_at + len(next_lit)
            if right_pad and next_lit:
                while text.startswith(next_lit, cursor):
                    cursor += len(next_lit)
            idx += 2
        else:
            captured = text[cursor:]
            cursor = len(text)
            idx += 1

        append_seq = _record_dissect_capture(
            key_spec,
            captured,
            named_refs=named_refs,
            assignments=assignments,
            appends=appends,
            append_seq=append_seq,
        )

    for kname, val in assignments:
        _set_dotted(doc, kname, val)
    for kname, parts in appends.items():
        prefix_parts = [val for ak, val in assignments if ak == kname]
        parts_sorted = [p[2] for p in sorted(parts, key=lambda x: (x[0], x[1]))]
        _set_dotted(doc, kname, append_sep.join(prefix_parts + parts_sorted))


def _at_kv_quote_start(buf: list[str], val_re: re.Pattern[str] | None) -> bool:
    """Return True iff current position in KV token buffer is at key start or value start."""
    if not buf:
        return True
    if val_re is None:
        return False
    cur = "".join(buf)
    match = val_re.search(cur)
    return match is not None and cur[match.end() :].strip() == ""


def _split_kv_tokens(
    text: str,
    field_split: str,
    *,
    respect_quotes: bool = True,
    value_split_re: re.Pattern[str] | None = None,
) -> list[str]:
    """Split a KV string on field_split regex while opening quotes only at key/value start."""
    try:
        sep_re = re.compile(field_split)
    except re.error as exc:
        raise _ProcessorError(
            "illegal_argument_exception",
            f"Invalid kv field_split regex: {exc}",
        ) from exc
    tokens: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    idx = 0
    while idx < len(text):
        ch = text[idx]
        if respect_quotes and in_quote is not None:
            buf.append(ch)
            if ch == "\\" and idx + 1 < len(text):
                idx += 1
                buf.append(text[idx])
            elif ch == in_quote:
                in_quote = None
            idx += 1
            continue
        if respect_quotes and ch in ('"', "'") and _at_kv_quote_start(buf, value_split_re):
            in_quote = ch
            buf.append(ch)
            idx += 1
            continue
        match = sep_re.match(text, idx)
        if match is not None and match.end() > idx:
            tok = "".join(buf)
            if tok:
                tokens.append(tok)
            buf = []
            idx = match.end()
            continue
        buf.append(ch)
        idx += 1
    tail = "".join(buf)
    if tail:
        tokens.append(tail)
    return tokens


def _strip_matching_brackets(val: str) -> str:
    """Strip matching outer quotes or bracket pairs matching ES kv strip_brackets."""
    pairs = {("(", ")"), ("[", "]"), ("<", ">"), ('"', '"'), ("'", "'")}
    while len(val) >= 2 and (val[0], val[-1]) in pairs:
        val = val[1:-1]
    return val


def _run_kv(doc: dict[str, Any], params: dict[str, Any]) -> None:
    """Execute an ES `kv` processor splitting key/value pairs with trimming and key filters."""
    field = str(params["field"])
    field_split = str(params["field_split"])
    value_split = str(params["value_split"])
    target_field = params.get("target_field")
    include_keys = set(params.get("include_keys") or [])
    exclude_keys = set(params.get("exclude_keys") or [])
    prefix = str(params.get("prefix", ""))
    trim_key = params.get("trim_key")
    trim_value = params.get("trim_value")
    has_strip_brackets = "strip_brackets" in params
    strip_brackets = bool(params.get("strip_brackets", False))
    ignore_missing = bool(params.get("ignore_missing", False))

    found, raw_val = _get_dotted(doc, field)
    if not found or raw_val is None:
        if ignore_missing:
            return
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] not present as part of path [{field}]",
        )
    text = str(raw_val)
    try:
        val_re = re.compile(value_split)
    except re.error as exc:
        raise _ProcessorError(
            "illegal_argument_exception",
            f"Invalid kv value_split regex: {exc}",
        ) from exc
    tokens = _split_kv_tokens(text, field_split, respect_quotes=True, value_split_re=val_re)
    seen_values: dict[str, list[str]] = {}
    for token in tokens:
        match = val_re.search(token)
        if match is None:
            continue
        k = token[: match.start()]
        v = token[match.end() :]
        k = k.strip(str(trim_key)) if trim_key is not None else k.strip()
        v = v.strip(str(trim_value)) if trim_value is not None else v.strip()
        if strip_brackets:
            v = _strip_matching_brackets(v)
        elif (
            not has_strip_brackets
            and len(v) >= 2
            and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'"))
        ):
            v = v[1:-1]
        if not k:
            continue
        if include_keys and k not in include_keys:
            continue
        if k in exclude_keys:
            continue
        dest = f"{target_field}.{prefix}{k}" if target_field else f"{prefix}{k}"
        if dest in seen_values:
            seen_values[dest].append(v)
            _set_dotted(doc, dest, list(seen_values[dest]))
        else:
            seen_values[dest] = [v]
            _set_dotted(doc, dest, v)


def _run_rename(doc: dict[str, Any], params: dict[str, Any]) -> None:
    """Execute an ES `rename` processor moving a dotted field path to `target_field`."""
    field = str(params["field"])
    target_field = str(params["target_field"])
    ignore_missing = bool(params.get("ignore_missing", False))
    override_target = bool(params.get("override_target", False))

    found, val = _get_dotted(doc, field)
    if not found:
        if ignore_missing:
            return
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] doesn't exist",
        )
    target_exists, _ = _get_dotted(doc, target_field)
    if target_exists and not override_target:
        raise _ProcessorError(
            "illegal_argument_exception",
            f"target field [{target_field}] already exists",
        )
    _del_dotted(doc, field)
    _set_dotted(doc, target_field, val)


def _resolve_timezone(tz_name: str | None) -> dt.tzinfo:
    """Resolve an ES date processor `timezone` string (IANA zone or fixed offset)."""
    if tz_name is None or not tz_name.strip():
        return dt.UTC
    name = tz_name.strip()
    if name.upper() in ("UTC", "GMT", "Z"):
        return dt.UTC
    off_match = re.fullmatch(
        r"(?:(?:UTC|GMT))?([+-])(\d{1,2})(?::?(\d{2}))?",
        name,
        flags=re.IGNORECASE,
    )
    if off_match:
        sign = 1 if off_match.group(1) == "+" else -1
        hours = int(off_match.group(2))
        minutes = int(off_match.group(3) or "0")
        if hours > 18 or minutes >= 60:
            raise _ProcessorError("illegal_argument_exception", f"Invalid timezone [{tz_name}]")
        return dt.timezone(sign * dt.timedelta(hours=hours, minutes=minutes))
    try:
        return zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, KeyError):
        if name in _FALLBACK_TZ_OFFSETS:
            return dt.timezone(_FALLBACK_TZ_OFFSETS[name])
        raise _ProcessorError(
            "illegal_argument_exception",
            f"Invalid timezone [{tz_name}]",
        ) from None


_JAVA_TO_STRPTIME_TOKENS: dict[str, str] = {
    "yyyy": "%Y",
    "uuuu": "%Y",
    "yy": "%y",
    "uu": "%y",
    "MMMM": "%B",
    "MMM": "%b",
    "MM": "%m",
    "M": "%m",
    "dd": "%d",
    "d": "%d",
    "EEEE": "%A",
    "EEE": "%a",
    "EE": "%a",
    "E": "%a",
    "HH": "%H",
    "H": "%H",
    "hh": "%I",
    "h": "%I",
    "a": "%p",
    "mm": "%M",
    "m": "%M",
    "ss": "%S",
    "s": "%S",
    "XXX": "%z",
    "XX": "%z",
    "X": "%z",
    "ZZZ": "%z",
    "ZZ": "%z",
    "Z": "%z",
    "zzzz": "%Z",
    "zzz": "%Z",
    "zz": "%Z",
    "z": "%Z",
}

_JAVA_FORMAT_TOKEN_HANDLERS: dict[str, Callable[[dt.datetime], str]] = {
    "yyyy": lambda d: f"{d.year:04d}",
    "uuuu": lambda d: f"{d.year:04d}",
    "yy": lambda d: f"{d.year % 100:02d}",
    "uu": lambda d: f"{d.year % 100:02d}",
    "MMMM": lambda d: d.strftime("%B"),
    "MMM": lambda d: d.strftime("%b"),
    "MM": lambda d: f"{d.month:02d}",
    "M": lambda d: str(d.month),
    "dd": lambda d: f"{d.day:02d}",
    "d": lambda d: str(d.day),
    "EEEE": lambda d: d.strftime("%A"),
    "EEE": lambda d: d.strftime("%a"),
    "EE": lambda d: d.strftime("%a"),
    "E": lambda d: d.strftime("%a"),
    "HH": lambda d: f"{d.hour:02d}",
    "H": lambda d: str(d.hour),
    "hh": lambda d: d.strftime("%I"),
    "h": lambda d: str(int(d.strftime("%I"))),
    "a": lambda d: d.strftime("%p"),
    "mm": lambda d: f"{d.minute:02d}",
    "m": lambda d: str(d.minute),
    "ss": lambda d: f"{d.second:02d}",
    "s": lambda d: str(d.second),
    "XXX": lambda _d: "Z",
    "XX": lambda _d: "Z",
    "X": lambda _d: "Z",
    "Z": lambda _d: "Z",
}


def _scan_java_quoted_literal(fmt: str, start_idx: int) -> tuple[str, int]:
    """Consume a Java DateTimeFormatter single-quoted literal starting at `start_idx`."""
    length = len(fmt)
    if start_idx + 1 < length and fmt[start_idx + 1] == "'":
        return ("'", start_idx + 2)
    idx = start_idx + 1
    buf: list[str] = []
    while idx < length:
        c2 = fmt[idx]
        if c2 == "'":
            if idx + 1 < length and fmt[idx + 1] == "'":
                buf.append("'")
                idx += 2
                continue
            return ("".join(buf), idx + 1)
        buf.append(c2)
        idx += 1
    return ("".join(buf), idx)


def _iter_java_date_tokens(fmt: str) -> list[tuple[Literal["lit", "tok"], str]]:
    """Tokenize a Java DateTimeFormatter pattern into `('lit', text)` and `('tok', run)` items."""
    tokens: list[tuple[Literal["lit", "tok"], str]] = []
    idx = 0
    length = len(fmt)
    while idx < length:
        ch = fmt[idx]
        if ch == "'":
            lit_text, idx = _scan_java_quoted_literal(fmt, idx)
            tokens.append(("lit", lit_text))
        elif ch.isascii() and ch.isalpha():
            end = idx + 1
            while end < length and fmt[end] == ch:
                end += 1
            tokens.append(("tok", fmt[idx:end]))
            idx = end
        else:
            tokens.append(("lit", ch))
            idx += 1
    return tokens


def _translate_java_strptime_token(run: str) -> str:
    """Map one Java DateTimeFormatter pattern token run to a Python strptime directive."""
    if run[0] == "S":
        return "%f"
    return _JAVA_TO_STRPTIME_TOKENS.get(run, run)


def _render_java_date_token(parsed_utc: dt.datetime, run: str, frac6: str) -> str:
    """Render one Java DateTimeFormatter pattern token run for a UTC datetime."""
    if run[0] == "S":
        width = len(run)
        return (frac6 + ("0" * max(0, width - 6)))[:width]
    handler = _JAVA_FORMAT_TOKEN_HANDLERS.get(run)
    return handler(parsed_utc) if handler is not None else run


def _java_fmt_to_strptime(fmt: str) -> list[str]:
    """Translate Elastic Java DateTimeFormatter patterns to Python strptime safely."""
    if fmt in ("ISO8601", "strict_date_optional_time", "UNIX", "UNIX_MS"):
        return []
    parts: list[str] = []
    for kind, text in _iter_java_date_tokens(fmt):
        if kind == "lit":
            parts.append(text.replace("%", "%%"))
        else:
            parts.append(_translate_java_strptime_token(text))

    out = "".join(parts)
    candidates = [out]
    if "  %d" in out:
        candidates.append(out.replace("  %d", " %d"))
    return candidates


def _format_date_output(parsed_utc: dt.datetime, output_format: str | None) -> str:
    """Format a UTC datetime using default ISO-8601 or Elastic Java `output_format`."""
    if (
        output_format is None
        or not output_format.strip()
        or output_format in ("ISO8601", "strict_date_optional_time")
    ):
        if parsed_utc.microsecond:
            ms = parsed_utc.microsecond // 1000
            return parsed_utc.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"
        return parsed_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    if output_format == "UNIX":
        return str(int(parsed_utc.timestamp()))
    if output_format == "UNIX_MS":
        return str(int(parsed_utc.timestamp() * 1000))

    frac6 = f"{parsed_utc.microsecond:06d}"
    parts = [
        text if kind == "lit" else _render_java_date_token(parsed_utc, text, frac6)
        for kind, text in _iter_java_date_tokens(output_format)
    ]
    return "".join(parts)


def _strptime_yearless(prep: str, py_fmt: str) -> dt.datetime:
    """Parse a yearless timestamp using the current UTC year (leap-year fallback for Feb 29)."""
    cur_year = dt.datetime.now(dt.UTC).year
    try:
        return dt.datetime.strptime(f"{cur_year} {prep}", f"%Y {py_fmt}")
    except ValueError:
        leap_year = cur_year - (cur_year % 4)
        while not (leap_year % 4 == 0 and (leap_year % 100 != 0 or leap_year % 400 == 0)):
            leap_year -= 4
        parsed = dt.datetime.strptime(f"{leap_year} {prep}", f"%Y {py_fmt}")
        if parsed.month == 2 and parsed.day == 29:
            return parsed
        raise


def _parse_date_with_format(
    raw_str: str,
    fmt: str,
    *,
    default_tz: dt.tzinfo = dt.UTC,
) -> dt.datetime | None:
    """Attempt to parse raw_str using an Elastic date format specification."""
    text = raw_str.strip()
    if fmt in ("ISO8601", "strict_date_optional_time"):
        if fmt == "strict_date_optional_time" and _ISO_DATE_ONLY_RE.match(text):
            try:
                d_only = dt.date.fromisoformat(text)
            except ValueError:
                return None
            naive = dt.datetime(d_only.year, d_only.month, d_only.day, tzinfo=default_tz)
            return naive.astimezone(dt.UTC)
        if not _RFC3339_RE.match(text):
            return None
        iso_norm = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            parsed = dt.datetime.fromisoformat(iso_norm)
        except ValueError:
            return None
        if parsed.tzinfo:
            return parsed.astimezone(dt.UTC)
        return parsed.replace(tzinfo=default_tz).astimezone(dt.UTC)
    if fmt == "UNIX":
        try:
            ts = float(text)
            if not math.isfinite(ts):
                return None
            return dt.datetime.fromtimestamp(ts, tz=dt.UTC)
        except (ValueError, OverflowError, OSError):
            return None
    if fmt == "UNIX_MS":
        try:
            ts_ms = float(text)
            if not math.isfinite(ts_ms):
                return None
            return dt.datetime.fromtimestamp(ts_ms / 1000.0, tz=dt.UTC)
        except (ValueError, OverflowError, OSError):
            return None

    normalized = re.sub(r"\s+", " ", text)
    for py_fmt in _java_fmt_to_strptime(fmt):
        needs_year = "%Y" not in py_fmt and "%y" not in py_fmt
        has_frac = "%f" in py_fmt
        has_tz = "%z" in py_fmt
        for candidate_text in (text, normalized):
            prep = candidate_text
            if has_frac:
                prep = re.sub(r"\.(\d{6})\d+", r".\1", prep)
            if has_tz:
                prep = re.sub(r"([+-]\d{2})$", r"\g<1>00", prep)
            try:
                if needs_year:
                    parsed = _strptime_yearless(prep, py_fmt)
                else:
                    parsed = dt.datetime.strptime(prep, py_fmt)
            except (ValueError, re.error):
                continue
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=default_tz).astimezone(dt.UTC)
            else:
                parsed = parsed.astimezone(dt.UTC)
            return parsed
    return None


def _run_date(doc: dict[str, Any], params: dict[str, Any]) -> None:
    """Execute an ES `date` processor parsing timestamp formats into `@timestamp` or target."""
    field = str(params["field"])
    formats = [str(f) for f in params["formats"]]
    target_field = str(params.get("target_field", "@timestamp"))
    tz_param = params.get("timezone")
    default_tz = _resolve_timezone(str(tz_param) if tz_param is not None else None)
    output_format = params.get("output_format")
    output_fmt_str = str(output_format) if output_format is not None else None

    found, raw_val = _get_dotted(doc, field)
    if not found or raw_val is None:
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] not present as part of path [{field}]",
        )
    raw_str = str(raw_val)
    for fmt in formats:
        parsed = _parse_date_with_format(raw_str, fmt, default_tz=default_tz)
        if parsed is not None:
            formatted = _format_date_output(parsed, output_fmt_str)
            _set_dotted(doc, target_field, formatted)
            return

    raise _ProcessorError(
        "illegal_argument_exception",
        f"unable to parse date [{raw_str}] with formats {formats}",
    )


def _convert_int(val: Any, target_type: str) -> int:
    """Convert a scalar value to integer/long, rejecting booleans and non-digits."""
    if isinstance(val, bool):
        raise _ProcessorError(
            "illegal_argument_exception",
            f"Cannot convert boolean to {target_type}",
        )
    if isinstance(val, int):
        return int(val)
    if isinstance(val, str):
        stripped = val.strip()
        if re.fullmatch(r"[+-]?[0-9]+", stripped):
            return int(stripped)
    raise _ProcessorError(
        "illegal_argument_exception",
        f"Unable to convert [{val!r}] to {target_type}",
    )


def _convert_float(val: Any, target_type: str) -> float:
    """Convert a scalar value to finite float/double, rejecting booleans and NaN/Inf."""
    if isinstance(val, bool):
        raise _ProcessorError(
            "illegal_argument_exception",
            f"Cannot convert boolean to {target_type}",
        )
    try:
        fval = float(val)
    except (TypeError, ValueError) as exc:
        raise _ProcessorError(
            "illegal_argument_exception",
            f"Unable to convert [{val!r}] to {target_type}",
        ) from exc
    if math.isnan(fval) or math.isinf(fval):
        raise _ProcessorError("illegal_argument_exception", "Non-finite float value rejected")
    return fval


def _convert_string(val: Any) -> str:
    """Convert a scalar or JSON container value to its ES string representation."""
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (dict, list)):
        return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
    return str(val)


def _convert_bool(val: Any) -> bool:
    """Convert a scalar value to boolean following ES `convert` processor rules."""
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        if isinstance(val, float) and not math.isfinite(val):
            raise _ProcessorError(
                "illegal_argument_exception",
                f"Unable to convert non-finite [{val!r}] to boolean",
            )
        return val != 0
    if isinstance(val, str):
        low = val.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    raise _ProcessorError("illegal_argument_exception", f"Unable to convert [{val!r}] to boolean")


def _convert_ip(val: Any) -> str:
    """Validate and canonicalize an IPv4/IPv6 string literal."""
    if not isinstance(val, str):
        raise _ProcessorError(
            "illegal_argument_exception",
            f"Unable to convert non-string [{val!r}] to ip",
        )
    try:
        return str(ipaddress.ip_address(val.strip()))
    except ValueError as exc:
        raise _ProcessorError("illegal_argument_exception", f"Invalid IP address [{val}]") from exc


def _convert_auto(val: Any) -> Any:
    """Auto-infer boolean, integer, finite float, or string from a scalar value."""
    if isinstance(val, (bool, int, float)):
        return val
    s = str(val).strip()
    if s.lower() == "true":
        return True
    if s.lower() == "false":
        return False
    if re.fullmatch(r"[+-]?[0-9]+", s):
        return int(s)
    try:
        fval = float(s)
        if not (math.isnan(fval) or math.isinf(fval)):
            return fval
    except ValueError:
        pass
    return str(val)


def _convert_scalar(val: Any, target_type: str) -> Any:
    """Convert a single value according to ES convert processor type rules."""
    if target_type in ("integer", "long"):
        return _convert_int(val, target_type)
    if target_type in ("float", "double"):
        return _convert_float(val, target_type)
    if target_type == "string":
        return _convert_string(val)
    if target_type == "boolean":
        return _convert_bool(val)
    if target_type == "ip":
        return _convert_ip(val)
    if target_type == "auto":
        return _convert_auto(val)
    raise _ProcessorError("illegal_argument_exception", f"Unsupported convert type: {target_type}")


def _run_convert(doc: dict[str, Any], params: dict[str, Any]) -> None:
    """Execute an ES `convert` processor across scalar or list field values."""
    field = str(params["field"])
    target_type = str(params["type"])
    target_field = str(params.get("target_field", field))
    ignore_missing = bool(params.get("ignore_missing", False))

    found, val = _get_dotted(doc, field)
    if not found or val is None:
        if ignore_missing:
            return
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] not present as part of path [{field}]",
        )
    if isinstance(val, list):
        converted: Any = [_convert_scalar(item, target_type) for item in val]
    else:
        converted = _convert_scalar(val, target_type)
    _set_dotted(doc, target_field, converted)


def _translate_java_gsub_replacement(replacement: str, n_groups: int) -> str:
    """Translate Java `$0`..`$9`/`${N}`/`\\$` replacement references to Python `re.sub` syntax."""
    out: list[str] = []
    idx = 0
    length = len(replacement)
    while idx < length:
        ch = replacement[idx]
        if ch == "\\" and idx + 1 < length:
            nxt = replacement[idx + 1]
            if nxt == "$":
                out.append("$")
            else:
                out.append(replacement[idx : idx + 2])
            idx += 2
            continue
        if ch == "$" and idx + 1 < length:
            nxt = replacement[idx + 1]
            if nxt == "{":
                close = replacement.find("}", idx + 2)
                if close != -1:
                    inner = replacement[idx + 2 : close]
                    if inner.isdigit():
                        out.append(f"\\g<{inner}>")
                        idx = close + 1
                        continue
            elif nxt.isdigit():
                # Follow Java Matcher semantics: consume 2 digits only if <= groupCount
                if idx + 2 < length and replacement[idx + 2].isdigit():
                    two = int(replacement[idx + 1 : idx + 3])
                    if two <= n_groups:
                        out.append(f"\\g<{two}>")
                        idx += 3
                        continue
                out.append(f"\\g<{nxt}>")
                idx += 2
                continue
        out.append(ch)
        idx += 1
    return "".join(out)


def _run_gsub(doc: dict[str, Any], params: dict[str, Any]) -> None:
    """Execute an ES `gsub` regex substitution processor on strings or string lists."""
    field = str(params["field"])
    target_field = str(params.get("target_field", field))
    pattern = str(params["pattern"])
    replacement = str(params["replacement"])
    ignore_missing = bool(params.get("ignore_missing", False))

    found, val = _get_dotted(doc, field)
    if not found or val is None:
        if ignore_missing:
            return
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] not present as part of path [{field}]",
        )
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise _ProcessorError("illegal_argument_exception", f"Invalid gsub regex: {exc}") from exc

    py_replacement = _translate_java_gsub_replacement(replacement, compiled.groups)

    if isinstance(val, str):
        try:
            replaced = compiled.sub(py_replacement, val)
        except re.error as exc:
            raise _ProcessorError(
                "illegal_argument_exception",
                f"Invalid gsub replacement: {exc}",
            ) from exc
        _set_dotted(doc, target_field, replaced)
    elif isinstance(val, list) and all(isinstance(item, str) for item in val):
        try:
            replaced_list = [compiled.sub(py_replacement, item) for item in val]
        except re.error as exc:
            raise _ProcessorError(
                "illegal_argument_exception",
                f"Invalid gsub replacement: {exc}",
            ) from exc
        _set_dotted(doc, target_field, replaced_list)
    else:
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] of type [{type(val).__name__}] cannot be gsubbed",
        )


def _deep_merge_dict(target: dict[str, Any], incoming: dict[str, Any]) -> None:
    """Recursively deep-merge `incoming` into `target` without clobbering nested siblings."""
    for key, val in incoming.items():
        if key in target and isinstance(target[key], dict) and isinstance(val, dict):
            _deep_merge_dict(target[key], val)
        else:
            target[key] = copy.deepcopy(val)


def _run_json(doc: dict[str, Any], params: dict[str, Any]) -> None:
    """Execute an ES `json` processor parsing JSON text into a target field or document root."""
    field = str(params["field"])
    target_field = params.get("target_field")
    add_to_root = bool(params.get("add_to_root", False))
    conflict_strategy = str(params.get("add_to_root_conflict_strategy", "replace"))
    allow_duplicate_keys = bool(params.get("allow_duplicate_keys", True))

    found, val = _get_dotted(doc, field)
    if not found or val is None:
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] not present as part of path [{field}]",
        )
    if not isinstance(val, str):
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] must be a JSON string",
        )

    def _reject_const(token: str) -> Any:
        """Reject non-standard JSON `NaN`/`Infinity` constants."""
        raise ValueError(f"Non-standard JSON constant: {token}")

    def _parse_finite_float(token: str) -> float:
        """Parse a JSON float token and reject non-finite overflow values."""
        fval = float(token)
        if not math.isfinite(fval):
            raise ValueError(f"Non-finite JSON float rejected: {token}")
        return fval

    def _no_dup_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        """Reject duplicate object keys when `allow_duplicate_keys` is False."""
        out: dict[str, Any] = {}
        for k_item, v_item in pairs:
            if k_item in out:
                raise ValueError(f"Duplicate JSON key rejected: {k_item}")
            out[k_item] = v_item
        return out

    try:
        # Reject non-finite floats (NaN/Infinity/1e400) so canonical JSON never crashes.
        parsed = json.loads(
            val,
            parse_constant=_reject_const,
            parse_float=_parse_finite_float,
            object_pairs_hook=_no_dup_hook if not allow_duplicate_keys else None,
        )
    except (ValueError, json.JSONDecodeError, RecursionError) as exc:
        raise _ProcessorError(
            "json_parse_exception",
            f"Unable to parse JSON in field [{field}]: {exc}",
        ) from exc

    if add_to_root:
        if not isinstance(parsed, dict):
            raise _ProcessorError(
                "illegal_argument_exception",
                "add_to_root requires parsed JSON to be an object",
            )
        for k, v in parsed.items():
            if k in doc:
                if conflict_strategy == "fail":
                    raise _ProcessorError(
                        "illegal_argument_exception",
                        f"Conflict adding JSON field [{k}] to root",
                    )
                if (
                    conflict_strategy == "merge"
                    and isinstance(doc[k], dict)
                    and isinstance(v, dict)
                ):
                    _deep_merge_dict(doc[k], v)
                    continue
            doc[k] = copy.deepcopy(v)
    else:
        dest = str(target_field) if target_field else field
        _set_dotted(doc, dest, parsed)


def _run_split(doc: dict[str, Any], params: dict[str, Any]) -> None:
    """Execute an ES `split` processor dividing a string field into a list via regex."""
    field = str(params["field"])
    separator = str(params["separator"])
    target_field = str(params.get("target_field", field))
    preserve_trailing = bool(params.get("preserve_trailing", False))
    ignore_missing = bool(params.get("ignore_missing", False))

    found, val = _get_dotted(doc, field)
    if not found or val is None:
        if ignore_missing:
            return
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] not present as part of path [{field}]",
        )
    if not isinstance(val, str):
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] must be a string for split",
        )
    try:
        parts = re.split(separator, val)
    except re.error as exc:
        raise _ProcessorError(
            "illegal_argument_exception",
            f"Invalid split separator regex: {exc}",
        ) from exc
    if not preserve_trailing:
        while parts and parts[-1] == "":
            parts.pop()
    _set_dotted(doc, target_field, parts)


def _run_set(doc: dict[str, Any], params: dict[str, Any]) -> None:
    """Execute an ES `set` processor writing a constant, mustache template, or copied field."""
    field = str(params["field"])
    override = bool(params.get("override", True))
    ignore_empty = bool(params.get("ignore_empty_value", False))

    if not override:
        exists, cur_val = _get_dotted(doc, field)
        if exists and cur_val is not None:
            return

    if "copy_from" in params:
        src_field = str(params["copy_from"])
        found, val = _get_dotted(doc, src_field)
        if not found:
            if ignore_empty:
                return
            raise _ProcessorError(
                "illegal_argument_exception",
                f"copy_from field [{src_field}] does not exist",
            )
        value: Any = copy.deepcopy(val)
    else:
        value = params.get("value")
        if isinstance(value, str) and "{{" in value:
            def _sub_mustache(match: re.Match[str]) -> str:
                """Resolve a `{{field}}` mustache placeholder against `doc`."""
                found_m, mval = _get_dotted(doc, match.group(1))
                return "" if (not found_m or mval is None) else str(mval)

            value = _MUSTACHE_RE.sub(_sub_mustache, value)

    if ignore_empty and (value is None or value == "" or value == []):
        return
    _set_dotted(doc, field, value)


_PROCESSOR_HANDLERS = {
    "grok": _run_grok,
    "dissect": _run_dissect,
    "kv": _run_kv,
    "rename": _run_rename,
    "date": _run_date,
    "convert": _run_convert,
    "gsub": _run_gsub,
    "json": _run_json,
    "split": _run_split,
    "set": _run_set,
}


class MockESAdapter:
    """Real-logic deterministic Elasticsearch 9.5.x adapter for Tier-1 execution."""

    def __init__(
        self,
        *,
        initial_pipelines: dict[str, dict[str, Any]] | None = None,
        index_mappings: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        """Initialize mock `eval-es`/`sandbox-es` state with optional pipelines and mappings."""
        self.meta: AdapterMeta = AdapterMeta(mode="mock", is_mock=True, label="mock-es")
        self._pipelines: dict[str, dict[str, dict[str, Any]]] = {
            "eval-es": {},
            "sandbox-es": {},
        }
        now_ms = int(time.time() * 1000)
        if initial_pipelines:
            for pid, body in initial_pipelines.items():
                stamped = copy.deepcopy(body)
                stamped.setdefault("created_date_millis", now_ms)
                stamped.setdefault("modified_date_millis", now_ms)
                self._pipelines["eval-es"][pid] = copy.deepcopy(stamped)
                self._pipelines["sandbox-es"][pid] = copy.deepcopy(stamped)

        self._index_mappings: dict[str, dict[str, Any]] = (
            copy.deepcopy(index_mappings) if index_mappings else {}
        )
        self._doc_counts: dict[str, int] = {}
        self._stopped_nodes: dict[str, bool] = {"eval-es": False, "sandbox-es": False}
        self._readback_mismatch_remaining: int = 0

    @property
    def stopped(self) -> bool:
        """Return True if either ES node is currently stopped."""
        return self._stopped_nodes["eval-es"] or self._stopped_nodes["sandbox-es"]

    @stopped.setter
    def stopped(self, value: bool) -> None:
        """Convenience chaos property toggling both eval-es and sandbox-es."""
        self._stopped_nodes["eval-es"] = bool(value)
        self._stopped_nodes["sandbox-es"] = bool(value)

    def set_stopped(
        self,
        node: Literal["eval-es", "sandbox-es"] | None = None,
        stopped: bool = True,
    ) -> None:
        """Stop or start a specific ES node (or both if node is None)."""
        if node is None:
            self._stopped_nodes["eval-es"] = bool(stopped)
            self._stopped_nodes["sandbox-es"] = bool(stopped)
        else:
            self._stopped_nodes[node] = bool(stopped)

    def set_readback_mismatch(self, enabled: bool = True, *, count: int = 1) -> None:
        """Enable/disable tampered read-back on PUT (default one-shot for T12b)."""
        self._readback_mismatch_remaining = count if enabled else 0

    def inject_readback_mismatch(self, enabled: bool = True, *, count: int = 1) -> None:
        """Alias for set_readback_mismatch()."""
        self.set_readback_mismatch(enabled, count=count)

    def set_g5_doc_leak(self, index: str, count: int) -> None:
        """Inject a non-zero destination _count leak on eval-es for G5 negative tests."""
        self._doc_counts[index] = int(count)

    def inject_g5_doc_leak(self, index: str, count: int) -> None:
        """Alias for set_g5_doc_leak()."""
        self.set_g5_doc_leak(index, count)

    def set_index_mapping(self, index: str, mapping: dict[str, Any]) -> None:
        """Register or replace an index mapping on eval-es for G5 validation."""
        self._index_mappings[index] = copy.deepcopy(mapping)

    def get_index_mapping(
        self,
        node_or_index: str,
        role: str | None = None,
        index: str | None = None,
    ) -> dict[str, Any]:
        """Return registered index mapping for `(node, role, index)` or legacy `(index)`."""
        if role is None and index is None:
            return copy.deepcopy(self._index_mappings.get(node_or_index, {}))
        if role is None or index is None:
            raise TypeError("get_index_mapping expects either (index) or (node, role, index)")
        if role not in (_ROLE_READ, _ROLE_G5_SIM):
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES 403 Forbidden: role {role} cannot read index mapping on {node_or_index}",
                http_status=403,
                context={"node": node_or_index, "role": role},
            )
        self._require_node_up(node_or_index)
        return copy.deepcopy(self._index_mappings.get(index, {}))

    def seed_pipeline(
        self,
        node: Literal["eval-es", "sandbox-es"],
        pipeline_id: str,
        body: dict[str, Any],
    ) -> None:
        """Seed an initial pipeline definition on a node during test/fixture setup."""
        now_ms = int(time.time() * 1000)
        stamped = copy.deepcopy(body)
        stamped.setdefault("created_date_millis", now_ms)
        stamped["modified_date_millis"] = now_ms
        self._pipelines[node][pipeline_id] = stamped

    def oob_mutate_pipeline(self, pipeline_id: str, mutated_body: dict[str, Any]) -> None:
        """Simulate an out-of-band sandbox-es pipeline mutation bypassing C9 (T6)."""
        now_ms = int(time.time() * 1000)
        existing = self._pipelines["sandbox-es"].get(pipeline_id, {})
        stamped = copy.deepcopy(mutated_body)
        stamped["created_date_millis"] = existing.get("created_date_millis", now_ms)
        stamped["modified_date_millis"] = now_ms
        self._pipelines["sandbox-es"][pipeline_id] = stamped

    def _require_node_up(self, node: str) -> None:
        """Raise `DEPENDENCY_ERROR` (503) if `node` is unknown or marked stopped."""
        if node not in self._stopped_nodes:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"Unknown ES node: {node}",
                http_status=503,
            )
        if self._stopped_nodes[node]:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES node unreachable: {node}",
                http_status=503,
                context={"node": node},
            )

    def health(self, node: Literal["eval-es", "sandbox-es"]) -> bool:
        """Return True iff the specified mock ES node is running."""
        return not self._stopped_nodes.get(node, True)

    def _handle_processor_failure(
        self,
        *,
        cur: dict[str, Any],
        proc_results: list[dict[str, Any]],
        err_obj: dict[str, Any],
        proc_type: str,
        tag: Any,
        ignore_failure: bool,
        on_failure: Any,
        verbose: bool,
        depth: int,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Handle processor failure via `ignore_failure` or nested `on_failure` chain."""
        entry_rec: dict[str, Any] | None = None
        if verbose:
            entry_rec = {
                "processor_type": proc_type,
                "tag": tag,
                "status": "error",
                "doc": {"_source": copy.deepcopy(cur)},
                "error": err_obj,
            }
            proc_results.append(entry_rec)
        if ignore_failure:
            return True, None
        if isinstance(on_failure, list) and depth < 4:
            _set_dotted(cur, "_ingest.on_failure_message", str(err_obj.get("reason", "")))
            _set_dotted(cur, "_ingest.on_failure_processor_type", proc_type)
            if tag is not None:
                _set_dotted(cur, "_ingest.on_failure_processor_tag", str(tag))
            of_results, of_fatal = self._run_processor_sequence(
                on_failure,
                cur,
                verbose=verbose,
                depth=depth + 1,
            )
            if entry_rec is not None:
                entry_rec["on_failure_results"] = of_results
                entry_rec["doc"] = {"_source": copy.deepcopy(cur)}
            if of_fatal is not None:
                return False, of_fatal
            return True, None
        return False, err_obj

    @staticmethod
    def _build_proc_error(
        err_type: str,
        reason: str,
        proc_type: str,
        tag: Any,
    ) -> dict[str, Any]:
        """Build a standardized ES processor failure payload dict."""
        err_obj: dict[str, Any] = {
            "type": err_type,
            "reason": reason,
            "processor_type": proc_type,
        }
        if tag is not None:
            err_obj["tag"] = tag
        return err_obj

    def _run_single_processor(
        self,
        proc: Any,
        cur: dict[str, Any],
        proc_results: list[dict[str, Any]],
        *,
        verbose: bool,
        depth: int,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Execute one processor entry and return `(should_continue, fatal_error)`."""
        if not isinstance(proc, dict) or len(proc) != 1:
            return False, {
                "type": "parse_exception",
                "reason": "Each processor must be a single-key object",
            }
        proc_type, raw_params = next(iter(proc.items()))
        params = raw_params if isinstance(raw_params, dict) else {}
        tag = params.get("tag")
        ignore_failure = bool(params.get("ignore_failure", False))
        on_failure = params.get("on_failure")
        if_cond = params.get("if")

        if if_cond is not None:
            try:
                should_run = _eval_if_expr(str(if_cond), cur)
            except _ProcessorError as exc:
                err_obj = self._build_proc_error(exc.err_type, exc.reason, proc_type, tag)
                return self._handle_processor_failure(
                    cur=cur,
                    proc_results=proc_results,
                    err_obj=err_obj,
                    proc_type=proc_type,
                    tag=tag,
                    ignore_failure=ignore_failure,
                    on_failure=on_failure,
                    verbose=verbose,
                    depth=depth,
                )
            if not should_run:
                if verbose:
                    proc_results.append(
                        {
                            "processor_type": proc_type,
                            "tag": tag,
                            "status": "skipped",
                            "doc": {"_source": copy.deepcopy(cur)},
                        }
                    )
                return True, None

        handler = _PROCESSOR_HANDLERS.get(proc_type)
        if handler is None:
            err_obj = self._build_proc_error(
                "illegal_argument_exception",
                f"Processor type [{proc_type}] is not supported in sandbox",
                proc_type,
                tag,
            )
            return self._handle_processor_failure(
                cur=cur,
                proc_results=proc_results,
                err_obj=err_obj,
                proc_type=proc_type,
                tag=tag,
                ignore_failure=ignore_failure,
                on_failure=on_failure,
                verbose=verbose,
                depth=depth,
            )

        try:
            handler(cur, params)
            if verbose:
                proc_results.append(
                    {
                        "processor_type": proc_type,
                        "tag": tag,
                        "status": "executed",
                        "doc": {"_source": copy.deepcopy(cur)},
                    }
                )
            return True, None
        except _ProcessorError as exc:
            err_obj = self._build_proc_error(exc.err_type, exc.reason, proc_type, tag)
            return self._handle_processor_failure(
                cur=cur,
                proc_results=proc_results,
                err_obj=err_obj,
                proc_type=proc_type,
                tag=tag,
                ignore_failure=ignore_failure,
                on_failure=on_failure,
                verbose=verbose,
                depth=depth,
            )

    def _run_processor_sequence(
        self,
        processors: list[Any],
        cur: dict[str, Any],
        *,
        verbose: bool,
        depth: int = 0,
    ) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        """Run an ordered list of ES ingest processors against `cur` with verbose trace support."""
        proc_results: list[dict[str, Any]] = []
        fatal_error: dict[str, Any] | None = None
        for proc in processors:
            cont, err = self._run_single_processor(
                proc,
                cur,
                proc_results,
                verbose=verbose,
                depth=depth,
            )
            if not cont:
                fatal_error = err
                break
        return proc_results, fatal_error

    def _execute_pipeline_on_doc(
        self,
        pipeline: dict[str, Any],
        source_doc: dict[str, Any],
        *,
        verbose: bool,
    ) -> dict[str, Any]:
        """Execute an ingest pipeline and optional pipeline-level `on_failure` on one doc."""
        cur = copy.deepcopy(source_doc)
        processors = pipeline.get("processors", [])
        if not isinstance(processors, list):
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                "Pipeline processors must be a list",
                http_status=400,
            )

        proc_results, fatal_error = self._run_processor_sequence(
            processors,
            cur,
            verbose=verbose,
            depth=0,
        )

        # Execute pipeline-level `on_failure` chain if main pipeline raised an unhandled error
        pipe_on_failure = pipeline.get("on_failure")
        if fatal_error is not None and isinstance(pipe_on_failure, list):
            _set_dotted(cur, "_ingest.on_failure_message", str(fatal_error.get("reason", "")))
            if "processor_type" in fatal_error:
                _set_dotted(
                    cur,
                    "_ingest.on_failure_processor_type",
                    str(fatal_error["processor_type"]),
                )
            if "tag" in fatal_error and fatal_error["tag"] is not None:
                _set_dotted(cur, "_ingest.on_failure_processor_tag", str(fatal_error["tag"]))
            _, pipe_of_fatal = self._run_processor_sequence(
                pipe_on_failure,
                cur,
                verbose=verbose,
                depth=1,
            )
            fatal_error = pipe_of_fatal

        if verbose:
            entry: dict[str, Any] = {
                "processor_results": proc_results,
                "doc": {"_source": cur},
            }
            if fatal_error is not None:
                entry["error"] = fatal_error
            return entry

        if fatal_error is not None:
            return {"error": fatal_error}
        return {
            "doc": {
                "_index": "_index",
                "_id": "_id",
                "_source": cur,
            }
        }

    def simulate_pipeline(
        self,
        node: Literal["eval-es", "sandbox-es"],
        role: str,
        pipeline: dict[str, Any],
        docs: list[dict[str, Any]],
        *,
        verbose: bool = False,
    ) -> dict[str, Any]:
        """Simulate an ingest pipeline in memory across `docs` with RBAC checks."""
        self._require_node_up(node)
        if role not in (_ROLE_READ, _ROLE_G5_SIM, _ROLE_C9):
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES 403 Forbidden: unknown role {role}",
                http_status=403,
            )
        results: list[dict[str, Any]] = []
        for raw_doc in docs:
            src = raw_doc.get("_source", raw_doc) if isinstance(raw_doc, dict) else {}
            results.append(self._execute_pipeline_on_doc(pipeline, src, verbose=verbose))
        return {"docs": results}

    def simulate_ingest_index(
        self,
        node: Literal["eval-es"],
        role: str,
        index: str,
        pipeline: dict[str, Any],
        docs: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Simulate G5 destination index ingest and strict mapping validation on `eval-es`."""
        if node != "eval-es" or role != _ROLE_G5_SIM:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES 403 Forbidden: role {role} cannot run G5 simulated ingest on {node}",
                http_status=403,
            )
        self._require_node_up(node)
        sim_res = self.simulate_pipeline(node, role, pipeline, docs, verbose=False)
        mapping = self._index_mappings.get(index)

        docs_out: list[dict[str, Any]] = sim_res["docs"]
        pipeline_errors = sum(
            1 for entry in docs_out if isinstance(entry, dict) and entry.get("error") is not None
        )
        normalized_docs: list[dict[str, Any]] = [
            (
                {k: v for k, v in entry.items() if not (k == "error" and v is None)}
                if isinstance(entry, dict) and entry.get("error") is None
                else entry
            )
            for entry in docs_out
        ]
        undeclared_fields, wrong_type_fields, mapping_errors = check_docs_against_mapping_detailed(
            normalized_docs,
            mapping,
        )

        return {
            "docs": docs_out,
            "mapping_errors": mapping_errors,
            "pipeline_errors": pipeline_errors,
            "undeclared_fields": undeclared_fields,
            "wrong_type_fields": wrong_type_fields,
        }

    def count_index_docs(
        self,
        node: Literal["eval-es"],
        role: str,
        index: str,
    ) -> int:
        """Return simulated document count for `index` on `eval-es` under `l15-g5-sim`."""
        if node != "eval-es" or role != _ROLE_G5_SIM:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES 403 Forbidden: role {role} cannot count index docs on {node}",
                http_status=403,
            )
        self._require_node_up(node)
        return int(self._doc_counts.get(index, 0))

    def get_pipeline(
        self,
        node: Literal["eval-es", "sandbox-es"],
        role: str,
        pipeline_id: str,
    ) -> dict[str, Any]:
        """Return a deep copy of stored ingest pipeline `pipeline_id` from `node`."""
        self._require_node_up(node)
        if role not in (_ROLE_READ, _ROLE_G5_SIM, _ROLE_C9):
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES 403 Forbidden: unknown role {role}",
                http_status=403,
            )
        node_pipes = self._pipelines[node]
        if pipeline_id not in node_pipes:
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                f"Pipeline [{pipeline_id}] not found on {node}",
                http_status=404,
                context={"node": node, "pipeline_id": pipeline_id},
            )
        return copy.deepcopy(node_pipes[pipeline_id])

    def put_pipeline(
        self,
        node: Literal["sandbox-es"],
        role: str,
        pipeline_id: str,
        body: dict[str, Any],
    ) -> dict[str, Any]:
        """Write an ingest pipeline on `sandbox-es` under `l15-c9` with timestamps."""
        if node != "sandbox-es" or role != _ROLE_C9:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES 403 Forbidden: role {role} is not authorized to PUT pipeline on {node}",
                http_status=403,
                context={"node": node, "role": role, "pipeline_id": pipeline_id},
            )
        self._require_node_up(node)
        now_ms = int(time.time() * 1000)
        existing = self._pipelines["sandbox-es"].get(pipeline_id)
        stored = copy.deepcopy(body)
        stored["created_date_millis"] = (
            existing.get("created_date_millis", now_ms) if existing else now_ms
        )
        stored["modified_date_millis"] = now_ms

        if self._readback_mismatch_remaining != 0:
            if self._readback_mismatch_remaining > 0:
                self._readback_mismatch_remaining -= 1
            desc = str(stored.get("description", ""))
            stored["description"] = f"{desc} [readback-tampered]"

        self._pipelines["sandbox-es"][pipeline_id] = stored
        return {"acknowledged": True}
