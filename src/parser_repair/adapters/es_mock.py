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
import math
import re
import time
import zoneinfo
from typing import Any, Literal

from parser_repair.adapters.base import AdapterMeta
from parser_repair.errors import ReasonCode, WorkbenchError

_ROLE_READ = "l15-read"
_ROLE_G5_SIM = "l15-g5-sim"
_ROLE_C9 = "l15-c9"

_STANDARD_GROK_MACROS: dict[str, str] = {
    "USERNAME": r"[a-zA-Z0-9._-]+",
    "USER": r"%{USERNAME}",
    "INT": r"(?:[+-]?(?:[0-9]+))",
    "POSINT": r"\b(?:[1-9][0-9]*)\b",
    "NONNEGINT": r"\b(?:[0-9]+)\b",
    "BASE10NUM": r"(?:[+-]?(?:(?:[0-9]+(?:\.[0-9]+)?)|(?:\.[0-9]+)))",
    "NUMBER": r"(?:%{BASE10NUM})",
    "WORD": r"\b\w+\b",
    "NOTSPACE": r"\S+",
    "SPACE": r"\s*",
    "DATA": r".*?",
    "GREEDYDATA": r".*",
    "QUOTEDSTRING": r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""",
    "UUID": r"[A-Fa-f0-9]{8}-(?:[A-Fa-f0-9]{4}-){3}[A-Fa-f0-9]{12}",
    "IPV4": (
        r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    ),
    "IPV6": (
        r"(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
        r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
        r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
        r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
        r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
        r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
        r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
        r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
        r"|::(?:[Ff]{4}:)?(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
        r"|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:))"
    ),
    "IP": r"(?:%{IPV6}|%{IPV4})",
    "HOSTNAME": (
        r"\b(?:[0-9A-Za-z][0-9A-Za-z-]{0,62})"
        r"(?:\.(?:[0-9A-Za-z][0-9A-Za-z-]{0,62}))*\.?\b"
    ),
    "IPORHOST": r"(?:%{IP}|%{HOSTNAME})",
    "HOSTPORT": r"%{IPORHOST}:%{POSINT}",
    "MAC": r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}",
    "MONTH": (
        r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
        r"Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\b"
    ),
    "MONTHNUM": r"(?:0?[1-9]|1[0-2])",
    "MONTHNUM2": r"(?:0[1-9]|1[0-2])",
    "MONTHDAY": r"(?:(?:0[1-9])|(?:[12][0-9])|(?:3[01])|[1-9])",
    "DAY": r"(?:Mon(?:day)?|Tue(?:sday)?|Wed(?:nesday)?|Thu(?:rsday)?|Fri(?:day)?|Sat(?:urday)?|Sun(?:day)?)",
    "YEAR": r"(?:\d\d){1,2}",
    "HOUR": r"(?:2[0123]|[01]?[0-9])",
    "MINUTE": r"(?:[0-5][0-9])",
    "SECOND": r"(?:(?:[0-5]?[0-9]|60)(?:[:.,][0-9]+)?)",
    "TIME": r"(?!<[0-9])%{HOUR}:%{MINUTE}(?::%{SECOND})(?![0-9])",
    "SYSLOGTIMESTAMP": r"%{MONTH} +%{MONTHDAY}(?: %{YEAR})? %{TIME}",
    "ISO8601_TIMEZONE": r"(?:Z|[+-]%{HOUR}(?::?%{MINUTE}))",
    "TIMESTAMP_ISO8601": (
        r"%{YEAR}-%{MONTHNUM}-%{MONTHDAY}[T ]%{HOUR}:?%{MINUTE}(?::?%{SECOND})?%{ISO8601_TIMEZONE}?"
    ),
    "PROG": r"[\x21-\x5a\x5c\x5e-\x7e]+",
    "SYSLOGPROG": r"%{PROG}(?:\[%{POSINT}\])?",
    "URIPATH": r"(?:/[A-Za-z0-9$.+!*'(){},~:;=@#%_\-]*)+",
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

_GROK_TOKEN_RE = re.compile(
    r"%\{(?P<macro>[A-Z0-9_]+)(?::(?P<field>[a-zA-Z0-9_.-]+)(?::(?P<ctype>[a-z]+))?)?\}"
)
_ONIG_NAMED_GROUP_RE = re.compile(r"\(\?<([a-zA-Z0-9_.-]+)>")
_MUSTACHE_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}")
_DISSECT_TOKEN_RE = re.compile(r"%\{([^}]*)\}")
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?$"
)
_ISO_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_ES_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "byte": (-128, 127),
    "short": (-32768, 32767),
    "integer": (-2147483648, 2147483647),
    "long": (-9223372036854775808, 9223372036854775807),
}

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


def _flatten_leaf_fields(doc: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """Flatten nested dict fields into dotted ECS leaf paths for mapping checks."""
    out: dict[str, Any] = {}
    for key, val in doc.items():
        full = f"{prefix}.{key}" if prefix else key
        if isinstance(val, dict) and len(val) > 0:
            out.update(_flatten_leaf_fields(val, full))
        else:
            out[full] = val
    return out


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
        path = _normalize_ctx_path(method_match.group(1))
        method = method_match.group(2)
        needle = method_match.group(4)
        found, val = _get_dotted(doc, path)
        if not found or val is None:
            return False
        sval = str(val)
        if method == "contains":
            return needle in sval
        if method == "startsWith":
            return sval.startswith(needle)
        return sval.endswith(needle)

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
            raise _ProcessorError("script_exception", f"Invalid regex in if condition: {exc}") from exc

    # Equality / inequality: ctx.foo == 'x' | != null | == 123 | == true
    cmp_match = re.fullmatch(
        r"(ctx[a-zA-Z0-9_.\[\]'\"?@-]+)\s*(==|!=)\s*(.+)",
        text,
    )
    if cmp_match:
        path = _normalize_ctx_path(cmp_match.group(1))
        op = cmp_match.group(2)
        rhs_raw = cmp_match.group(3).strip()
        found, val = _get_dotted(doc, path)
        lhs = val if found else None
        rhs: Any
        if rhs_raw == "null":
            rhs = None
        elif rhs_raw == "true":
            rhs = True
        elif rhs_raw == "false":
            rhs = False
        elif (rhs_raw.startswith("'") and rhs_raw.endswith("'")) or (
            rhs_raw.startswith('"') and rhs_raw.endswith('"')
        ):
            rhs = rhs_raw[1:-1]
        else:
            try:
                rhs = int(rhs_raw)
            except ValueError:
                try:
                    rhs = float(rhs_raw)
                except ValueError:
                    rhs = rhs_raw
        is_eq = (type(lhs) is type(rhs) and lhs == rhs) if (lhs is not None and rhs is not None) else (lhs is rhs)
        return is_eq if op == "==" else (not is_eq)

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


MAX_EXPANDED_GROK_CHARS: int = 8192
MAX_GROK_EXPANSIONS: int = 512


def _compile_grok_pattern(
    pattern: str,
    pattern_definitions: dict[str, str] | None,
) -> tuple[re.Pattern[str], dict[str, tuple[str, str | None]]]:
    """Expand Grok macros recursively into a compiled Python regex + group map."""
    macros = dict(_STANDARD_GROK_MACROS)
    if pattern_definitions:
        macros.update(pattern_definitions)

    group_map: dict[str, tuple[str, str | None]] = {}
    counter = 0
    expansion_calls = 0
    total_work_chars = len(pattern)

    def _expand(expr: str, stack: tuple[str, ...]) -> str:
        nonlocal counter, expansion_calls, total_work_chars
        if len(stack) > 8:
            raise _ProcessorError(
                "illegal_argument_exception",
                "Grok pattern definition nesting exceeded depth 8",
            )
        if len(expr) > MAX_EXPANDED_GROK_CHARS:
            raise _ProcessorError(
                "illegal_argument_exception",
                "Expanded Grok pattern exceeds maximum allowed length",
            )

        def _replace_token(match: re.Match[str]) -> str:
            nonlocal counter, expansion_calls, total_work_chars
            expansion_calls += 1
            if expansion_calls > MAX_GROK_EXPANSIONS:
                raise _ProcessorError(
                    "illegal_argument_exception",
                    "Grok pattern macro expansion count exceeded limit",
                )
            macro_name = match.group("macro")
            field_name = match.group("field")
            cast_type = match.group("ctype")
            if macro_name in stack:
                raise _ProcessorError(
                    "illegal_argument_exception",
                    f"Grok pattern definition cycle detected for {macro_name}",
                )
            if macro_name not in macros:
                raise _ProcessorError(
                    "illegal_argument_exception",
                    f"Unknown Grok macro: {macro_name}",
                )
            inner = _expand(macros[macro_name], (*stack, macro_name))
            if field_name:
                gname = f"__g{counter}"
                counter += 1
                group_map[gname] = (field_name, cast_type)
                wrapped = f"(?P<{gname}>{inner})"
            else:
                wrapped = f"(?:{inner})"
            total_work_chars += len(wrapped)
            if total_work_chars > MAX_EXPANDED_GROK_CHARS * 2:
                raise _ProcessorError(
                    "illegal_argument_exception",
                    "Expanded Grok pattern exceeds maximum allowed length",
                )
            return wrapped

        expanded = _GROK_TOKEN_RE.sub(_replace_token, expr)
        if len(expanded) > MAX_EXPANDED_GROK_CHARS:
            raise _ProcessorError(
                "illegal_argument_exception",
                "Expanded Grok pattern exceeds maximum allowed length",
            )

        def _replace_onig(match: re.Match[str]) -> str:
            nonlocal counter
            field_name = match.group(1)
            gname = f"__g{counter}"
            counter += 1
            group_map[gname] = (field_name, None)
            return f"(?P<{gname}>"

        final_expr = _ONIG_NAMED_GROUP_RE.sub(_replace_onig, expanded)
        if len(final_expr) > MAX_EXPANDED_GROK_CHARS:
            raise _ProcessorError(
                "illegal_argument_exception",
                "Expanded Grok pattern exceeds maximum allowed length",
            )
        return final_expr

    regex_str = _expand(pattern, ())
    try:
        compiled = re.compile(regex_str)
    except re.error as exc:
        raise _ProcessorError("illegal_argument_exception", f"Invalid grok regex: {exc}") from exc
    return compiled, group_map


def _run_grok(doc: dict[str, Any], params: dict[str, Any]) -> None:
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


def _run_dissect(doc: dict[str, Any], params: dict[str, Any]) -> None:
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

    tokens: list[tuple[str, str]] = []  # (kind: 'lit'|'key', content)
    pos = 0
    for match in _DISSECT_TOKEN_RE.finditer(pattern):
        if match.start() > pos:
            tokens.append(("lit", pattern[pos : match.start()]))
        tokens.append(("key", match.group(1)))
        pos = match.end()
    if pos < len(pattern):
        tokens.append(("lit", pattern[pos:]))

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

        # Key token
        right_pad = content.endswith("->")
        key_spec = content[:-2] if right_pad else content
        next_lit: str | None = None
        if idx + 1 < len(tokens) and tokens[idx + 1][0] == "lit":
            next_lit = tokens[idx + 1][1]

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

        if not key_spec:
            continue
        if key_spec.startswith("?"):
            ref_name = key_spec[1:]
            if ref_name:
                named_refs[ref_name] = captured
            continue
        if key_spec.startswith("&"):
            ref_name = key_spec[1:]
            resolved_key = named_refs.get(ref_name)
            if not resolved_key:
                raise _ProcessorError(
                    "illegal_argument_exception",
                    f"Dissect named reference [{ref_name}] not found",
                )
            assignments.append((resolved_key, captured))
            continue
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
            append_seq += 1
        else:
            assignments.append((key_spec, captured))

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
        raise _ProcessorError("illegal_argument_exception", f"Invalid kv field_split regex: {exc}") from exc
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
        raise _ProcessorError("illegal_argument_exception", f"Invalid kv value_split regex: {exc}") from exc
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
        raise _ProcessorError("illegal_argument_exception", f"Invalid timezone [{tz_name}]") from None


def _java_fmt_to_strptime(fmt: str) -> list[str]:
    """Translate Elastic Java DateTimeFormatter patterns to Python strptime safely."""
    if fmt in ("ISO8601", "strict_date_optional_time", "UNIX", "UNIX_MS"):
        return []
    parts: list[str] = []
    idx = 0
    length = len(fmt)
    while idx < length:
        ch = fmt[idx]
        if ch == "'":
            if idx + 1 < length and fmt[idx + 1] == "'":
                parts.append("'")
                idx += 2
                continue
            idx += 1
            while idx < length:
                c2 = fmt[idx]
                if c2 == "'":
                    if idx + 1 < length and fmt[idx + 1] == "'":
                        parts.append("'")
                        idx += 2
                        continue
                    idx += 1
                    break
                parts.append("%%" if c2 == "%" else c2)
                idx += 1
            continue
        if ch.isascii() and ch.isalpha():
            end = idx + 1
            while end < length and fmt[end] == ch:
                end += 1
            run = fmt[idx:end]
            idx = end
            if run in ("yyyy", "uuuu"):
                parts.append("%Y")
            elif run in ("yy", "uu"):
                parts.append("%y")
            elif run == "MMMM":
                parts.append("%B")
            elif run == "MMM":
                parts.append("%b")
            elif run in ("MM", "M"):
                parts.append("%m")
            elif run in ("dd", "d"):
                parts.append("%d")
            elif run == "EEEE":
                parts.append("%A")
            elif run in ("EEE", "EE", "E"):
                parts.append("%a")
            elif run in ("HH", "H"):
                parts.append("%H")
            elif run in ("hh", "h"):
                parts.append("%I")
            elif run == "a":
                parts.append("%p")
            elif run in ("mm", "m"):
                parts.append("%M")
            elif run in ("ss", "s"):
                parts.append("%S")
            elif ch == "S":
                parts.append("%f")
            elif run in ("XXX", "XX", "X", "ZZZ", "ZZ", "Z"):
                parts.append("%z")
            elif run in ("zzzz", "zzz", "zz", "z"):
                parts.append("%Z")
            else:
                parts.append(run)
            continue
        if ch == "%":
            parts.append("%%")
        else:
            parts.append(ch)
        idx += 1

    out = "".join(parts)
    # Collapse double space before %d so Python strptime matches both single & double space
    candidates = [out]
    if "  %d" in out:
        candidates.append(out.replace("  %d", " %d"))
    return candidates


def _format_date_output(parsed_utc: dt.datetime, output_format: str | None) -> str:
    """Format a UTC datetime using default ISO-8601 or Elastic Java `output_format`."""
    if output_format is None or not output_format.strip() or output_format in ("ISO8601", "strict_date_optional_time"):
        if parsed_utc.microsecond:
            ms = parsed_utc.microsecond // 1000
            return parsed_utc.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"
        return parsed_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    if output_format == "UNIX":
        return str(int(parsed_utc.timestamp()))
    if output_format == "UNIX_MS":
        return str(int(parsed_utc.timestamp() * 1000))

    parts: list[str] = []
    idx = 0
    length = len(output_format)
    frac6 = f"{parsed_utc.microsecond:06d}"
    while idx < length:
        ch = output_format[idx]
        if ch == "'":
            if idx + 1 < length and output_format[idx + 1] == "'":
                parts.append("'")
                idx += 2
                continue
            idx += 1
            while idx < length:
                c2 = output_format[idx]
                if c2 == "'":
                    if idx + 1 < length and output_format[idx + 1] == "'":
                        parts.append("'")
                        idx += 2
                        continue
                    idx += 1
                    break
                parts.append(c2)
                idx += 1
            continue
        if ch.isascii() and ch.isalpha():
            end = idx + 1
            while end < length and output_format[end] == ch:
                end += 1
            run = output_format[idx:end]
            idx = end
            if run in ("yyyy", "uuuu"):
                parts.append(f"{parsed_utc.year:04d}")
            elif run in ("yy", "uu"):
                parts.append(f"{parsed_utc.year % 100:02d}")
            elif run == "MMMM":
                parts.append(parsed_utc.strftime("%B"))
            elif run == "MMM":
                parts.append(parsed_utc.strftime("%b"))
            elif run == "MM":
                parts.append(f"{parsed_utc.month:02d}")
            elif run == "M":
                parts.append(str(parsed_utc.month))
            elif run == "dd":
                parts.append(f"{parsed_utc.day:02d}")
            elif run == "d":
                parts.append(str(parsed_utc.day))
            elif run == "EEEE":
                parts.append(parsed_utc.strftime("%A"))
            elif run in ("EEE", "EE", "E"):
                parts.append(parsed_utc.strftime("%a"))
            elif run == "HH":
                parts.append(f"{parsed_utc.hour:02d}")
            elif run == "H":
                parts.append(str(parsed_utc.hour))
            elif run == "hh":
                parts.append(parsed_utc.strftime("%I"))
            elif run == "h":
                parts.append(str(int(parsed_utc.strftime("%I"))))
            elif run == "a":
                parts.append(parsed_utc.strftime("%p"))
            elif run == "mm":
                parts.append(f"{parsed_utc.minute:02d}")
            elif run == "m":
                parts.append(str(parsed_utc.minute))
            elif run == "ss":
                parts.append(f"{parsed_utc.second:02d}")
            elif run == "s":
                parts.append(str(parsed_utc.second))
            elif ch == "S":
                width = len(run)
                parts.append((frac6 + ("0" * max(0, width - 6)))[:width])
            elif run in ("XXX", "XX", "X", "Z"):
                parts.append("Z")
            else:
                parts.append(run)
            continue
        parts.append(ch)
        idx += 1
    return "".join(parts)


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
        return parsed.astimezone(dt.UTC) if parsed.tzinfo else parsed.replace(tzinfo=default_tz).astimezone(dt.UTC)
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
                    # Use leap year 2024 so yearless "Feb 29 ..." parses cleanly without 1900 failure
                    parsed = dt.datetime.strptime(f"2024 {prep}", f"%Y {py_fmt}")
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


def _convert_scalar(val: Any, target_type: str) -> Any:
    """Convert a single value according to ES convert processor type rules."""
    if target_type in ("integer", "long"):
        if isinstance(val, bool):
            raise _ProcessorError("illegal_argument_exception", f"Cannot convert boolean to {target_type}")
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
    if target_type in ("float", "double"):
        if isinstance(val, bool):
            raise _ProcessorError("illegal_argument_exception", f"Cannot convert boolean to {target_type}")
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
    if target_type == "string":
        if isinstance(val, bool):
            return "true" if val else "false"
        if isinstance(val, (dict, list)):
            return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
        return str(val)
    if target_type == "boolean":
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
        raise _ProcessorError(
            "illegal_argument_exception",
            f"Unable to convert [{val!r}] to boolean",
        )
    if target_type == "ip":
        if not isinstance(val, str):
            raise _ProcessorError(
                "illegal_argument_exception",
                f"Unable to convert non-string [{val!r}] to ip",
            )
        try:
            return str(ipaddress.ip_address(val.strip()))
        except ValueError as exc:
            raise _ProcessorError(
                "illegal_argument_exception",
                f"Invalid IP address [{val}]",
            ) from exc
    if target_type == "auto":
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
    raise _ProcessorError("illegal_argument_exception", f"Unsupported convert type: {target_type}")


def _run_convert(doc: dict[str, Any], params: dict[str, Any]) -> None:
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
    """Recursively deep-merge `incoming` dict into `target` dict without clobbering nested siblings."""
    for key, val in incoming.items():
        if key in target and isinstance(target[key], dict) and isinstance(val, dict):
            _deep_merge_dict(target[key], val)
        else:
            target[key] = copy.deepcopy(val)


def _run_json(doc: dict[str, Any], params: dict[str, Any]) -> None:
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
        raise ValueError(f"Non-standard JSON constant: {token}")

    def _parse_finite_float(token: str) -> float:
        fval = float(token)
        if not math.isfinite(fval):
            raise ValueError(f"Non-finite JSON float rejected: {token}")
        return fval

    def _no_dup_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k_item, v_item in pairs:
            if k_item in out:
                raise ValueError(f"Duplicate JSON key rejected: {k_item}")
            out[k_item] = v_item
        return out

    try:
        # Always reject non-finite floats (NaN/Infinity/1e400) so downstream canonical JSON never crashes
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
                if conflict_strategy == "merge" and isinstance(doc[k], dict) and isinstance(v, dict):
                    _deep_merge_dict(doc[k], v)
                    continue
            doc[k] = copy.deepcopy(v)
    else:
        dest = str(target_field) if target_field else field
        _set_dotted(doc, dest, parsed)


def _run_split(doc: dict[str, Any], params: dict[str, Any]) -> None:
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


def _lookup_mapping_field(
    mapping: dict[str, Any],
    field_path: str,
) -> tuple[dict[str, Any] | None, bool, str | None]:
    """Resolve a dotted field path against an ES mapping properties tree.

    Returns `(field_def_or_None, is_strict_dynamic, intermediate_scalar_type_or_None)`.
    When an object is supplied for a field mapped as a scalar type (no `"properties"`),
    `intermediate_scalar_type` is non-None so callers record `wrong_type` even if non-strict.
    """
    is_strict = mapping.get("dynamic") == "strict"
    props = mapping.get("properties")
    if not isinstance(props, dict):
        return None, is_strict, None

    # Support flat dotted property keys as well as nested `properties` objects
    if field_path in props and isinstance(props[field_path], dict):
        return props[field_path], is_strict, None

    parts = field_path.split(".")
    # Check flat dotted prefix keys mapped to scalar types (e.g. props["source.ip"] = {"type": "ip"})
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


def _validate_value_against_es_type(
    val: Any,
    es_type: str,
    field_path: str = "",
) -> str | None:
    """Validate a leaf value against an ES mapping field type; return error reason or None."""
    if val is None:
        return None
    if isinstance(val, list):
        for item in val:
            err = _validate_value_against_es_type(item, es_type, field_path)
            if err is not None:
                return err
        return None
    if es_type == "ip":
        if not isinstance(val, str):
            return f"expected ip string, got {type(val).__name__}"
        try:
            ipaddress.ip_address(val)
        except ValueError:
            return f"[{val}] is not an IP string literal"
        return None
    if es_type in _ES_INT_BOUNDS:
        if isinstance(val, bool) or not isinstance(val, int):
            return f"expected {es_type}, got {type(val).__name__}"
        lo, hi = _ES_INT_BOUNDS[es_type]
        if not (lo <= val <= hi):
            return f"value [{val}] out of signed {es_type} range [{lo}, {hi}]"
        if (field_path == "port" or field_path.endswith(".port")) and not (0 <= val <= 65535):
            return f"port value [{val}] out of valid TCP/UDP port range [0, 65535]"
        return None
    if es_type in ("float", "double", "half_float", "scaled_float"):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return f"expected {es_type}, got {type(val).__name__}"
        if not math.isfinite(val):
            return f"non-finite {es_type} value [{val!r}] rejected"
        return None
    if es_type == "boolean":
        if not isinstance(val, bool):
            return f"expected boolean, got {type(val).__name__}"
        return None
    if es_type in ("keyword", "text", "wildcard"):
        if not isinstance(val, str):
            return f"expected {es_type} string, got {type(val).__name__}"
        return None
    if es_type == "date":
        if isinstance(val, int) and not isinstance(val, bool):
            lo, hi = _ES_INT_BOUNDS["long"]
            if not (lo <= val <= hi):
                return f"epoch date [{val}] out of signed long range"
            return None
        if not isinstance(val, str) or _parse_date_with_format(val, "strict_date_optional_time") is None:
            return f"failed to parse date field [{val!r}]"
        return None
    if es_type in ("object", "nested", "flattened"):
        if not isinstance(val, dict):
            return f"expected {es_type} object, got {type(val).__name__}"
        return None
    return None


class MockESAdapter:
    """Real-logic deterministic Elasticsearch 9.5.x adapter for Tier-1 execution."""

    def __init__(
        self,
        *,
        initial_pipelines: dict[str, dict[str, Any]] | None = None,
        index_mappings: dict[str, dict[str, Any]] | None = None,
    ) -> None:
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

    def get_index_mapping(self, index: str) -> dict[str, Any]:
        """Return registered index mapping for index (or empty dict)."""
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
        return not self._stopped_nodes.get(node, True)

    def _run_processor_sequence(
        self,
        processors: list[Any],
        cur: dict[str, Any],
        *,
        verbose: bool,
        depth: int = 0,
    ) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        proc_results: list[dict[str, Any]] = []
        fatal_error: dict[str, Any] | None = None

        def _handle_failure(
            err_obj: dict[str, Any],
            proc_type: str,
            tag: Any,
            ignore_failure: bool,
            on_failure: Any,
        ) -> tuple[bool, dict[str, Any] | None]:
            """Handle processor failure via ignore_failure or processor on_failure chain.

            Returns `(should_continue, updated_fatal_error)`.
            """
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

        for proc in processors:
            if not isinstance(proc, dict) or len(proc) != 1:
                fatal_error = {
                    "type": "parse_exception",
                    "reason": "Each processor must be a single-key object",
                }
                break
            proc_type, raw_params = next(iter(proc.items()))
            params = raw_params if isinstance(raw_params, dict) else {}
            tag = params.get("tag")
            ignore_failure = bool(params.get("ignore_failure", False))
            on_failure = params.get("on_failure")
            if_cond = params.get("if")

            # Evaluate inner `if` guard
            if if_cond is not None:
                try:
                    should_run = _eval_if_expr(str(if_cond), cur)
                except _ProcessorError as exc:
                    err_obj = {
                        "type": exc.err_type,
                        "reason": exc.reason,
                        "processor_type": proc_type,
                    }
                    if tag is not None:
                        err_obj["tag"] = tag
                    cont, sub_err = _handle_failure(err_obj, proc_type, tag, ignore_failure, on_failure)
                    if cont:
                        continue
                    fatal_error = sub_err
                    break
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
                    continue

            handler = _PROCESSOR_HANDLERS.get(proc_type)
            if handler is None:
                err_obj = {
                    "type": "illegal_argument_exception",
                    "reason": f"Processor type [{proc_type}] is not supported in sandbox",
                    "processor_type": proc_type,
                }
                if tag is not None:
                    err_obj["tag"] = tag
                cont, sub_err = _handle_failure(err_obj, proc_type, tag, ignore_failure, on_failure)
                if cont:
                    continue
                fatal_error = sub_err
                break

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
            except _ProcessorError as exc:
                err_obj = {
                    "type": exc.err_type,
                    "reason": exc.reason,
                    "processor_type": proc_type,
                }
                if tag is not None:
                    err_obj["tag"] = tag
                cont, sub_err = _handle_failure(err_obj, proc_type, tag, ignore_failure, on_failure)
                if cont:
                    continue
                fatal_error = sub_err
                break

        return proc_results, fatal_error

    def _execute_pipeline_on_doc(
        self,
        pipeline: dict[str, Any],
        source_doc: dict[str, Any],
        *,
        verbose: bool,
    ) -> dict[str, Any]:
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
                _set_dotted(cur, "_ingest.on_failure_processor_type", str(fatal_error["processor_type"]))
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
        if node != "eval-es" or role != _ROLE_G5_SIM:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES 403 Forbidden: role {role} cannot run G5 simulated ingest on {node}",
                http_status=403,
            )
        self._require_node_up(node)
        sim_res = self.simulate_pipeline(node, role, pipeline, docs, verbose=False)
        mapping = self._index_mappings.get(index)

        mapping_errors: list[dict[str, Any]] = []
        pipeline_errors = 0
        undeclared_fields = 0
        wrong_type_fields = 0

        for doc_idx, entry in enumerate(sim_res["docs"]):
            if "error" in entry:
                pipeline_errors += 1
                continue
            source = entry.get("doc", {}).get("_source", {})
            leaves = _flatten_leaf_fields(source)
            for field_path, val in leaves.items():
                if field_path == "_ingest" or field_path.startswith("_ingest."):
                    continue
                if field_path.startswith("_"):
                    undeclared_fields += 1
                    mapping_errors.append(
                        {
                            "doc_index": doc_idx,
                            "kind": "undeclared_field",
                            "field": field_path,
                            "reason": (
                                f"Field [{field_path}] is a metadata field and cannot be "
                                f"added inside a document"
                            ),
                        }
                    )
                    continue
                if not mapping:
                    continue
                field_def, is_strict, scalar_conflict = _lookup_mapping_field(mapping, field_path)
                if scalar_conflict is not None:
                    wrong_type_fields += 1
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
                        undeclared_fields += 1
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
                        or (isinstance(val, list) and all(item is None or isinstance(item, dict) for item in val))
                    )
                    if not is_valid_obj:
                        wrong_type_fields += 1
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
                    type_err = _validate_value_against_es_type(val, es_type, field_path)
                    if type_err is not None:
                        wrong_type_fields += 1
                        mapping_errors.append(
                            {
                                "doc_index": doc_idx,
                                "kind": "wrong_type",
                                "field": field_path,
                                "expected_type": es_type,
                                "reason": type_err,
                            }
                        )

        return {
            "docs": sim_res["docs"],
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
