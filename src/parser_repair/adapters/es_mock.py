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
    "IPV6": r"(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}|::1|::",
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
    """Write a value at a nested ECS dotted path, creating parent dicts as needed."""
    parts = path.split(".")
    cur: dict[str, Any] = doc
    for part in parts[:-1]:
        existing = cur.get(part)
        if not isinstance(existing, dict):
            existing = {}
            cur[part] = existing
        cur = existing
    cur[parts[-1]] = value


def _del_dotted(doc: dict[str, Any], path: str) -> bool:
    """Delete a nested ECS dotted path and prune empty intermediate parent dicts."""
    if path in doc:
        del doc[path]
        return True
    parts = path.split(".")
    parents: list[tuple[dict[str, Any], str]] = []
    cur: Any = doc
    for part in parts[:-1]:
        if isinstance(cur, dict) and part in cur:
            parents.append((cur, part))
            cur = cur[part]
        else:
            return False
    if not isinstance(cur, dict) or parts[-1] not in cur:
        return False
    del cur[parts[-1]]
    for parent, key in reversed(parents):
        child = parent.get(key)
        if isinstance(child, dict) and len(child) == 0:
            del parent[key]
        else:
            break
    return True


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
        r"(ctx[a-zA-Z0-9_.\[\]'\"?]+?)(?:\?\.|\.)(contains|startsWith|endsWith)\(\s*(['\"])(.*?)\3\s*\)",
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
    regex_match = re.fullmatch(r"(ctx[a-zA-Z0-9_.\[\]'\"?]+)\s*=~\s*/(.+)/", text)
    if regex_match:
        path = _normalize_ctx_path(regex_match.group(1))
        pattern = regex_match.group(2)
        found, val = _get_dotted(doc, path)
        if not found or val is None:
            return False
        return re.search(pattern, str(val)) is not None

    # Equality / inequality: ctx.foo == 'x' | != null | == 123 | == true
    cmp_match = re.fullmatch(
        r"(ctx[a-zA-Z0-9_.\[\]'\"?]+)\s*(==|!=)\s*(.+)",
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

    # Bare truthiness check on ctx.<path>
    if text.startswith("ctx"):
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

        if not key_spec or key_spec.startswith("?"):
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
            appends.setdefault(kname, []).append((order, append_seq, captured))
            append_seq += 1
        else:
            assignments.append((key_spec, captured))

    for kname, val in assignments:
        _set_dotted(doc, kname, val)
    for kname, parts in appends.items():
        parts_sorted = [p[2] for p in sorted(parts, key=lambda x: (x[0], x[1]))]
        _set_dotted(doc, kname, append_sep.join(parts_sorted))


def _split_kv_tokens(text: str, field_split: str, *, respect_quotes: bool = True) -> list[str]:
    """Split a KV string on field_split regex while preserving quoted values."""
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
        if respect_quotes and ch in ('"', "'"):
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
    tokens = _split_kv_tokens(text, field_split, respect_quotes=True)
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
        elif len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
            v = v[1:-1]
        if not k:
            continue
        if include_keys and k not in include_keys:
            continue
        if k in exclude_keys:
            continue
        dest = f"{target_field}.{prefix}{k}" if target_field else f"{prefix}{k}"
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


def _java_fmt_to_strptime(fmt: str) -> list[str]:
    """Translate common Elastic Java DateTimeFormatter patterns to Python strptime."""
    # Unquote literal blocks such as 'T'
    cleaned = fmt.replace("'T'", "T").replace("'", "")
    if cleaned in ("ISO8601", "strict_date_optional_time"):
        return []
    # Order longest tokens first
    replacements = [
        ("yyyy", "%Y"),
        ("yy", "%y"),
        ("MMMM", "%B"),
        ("MMM", "%b"),
        ("MM", "%m"),
        ("dd", "%d"),
        ("HH", "%H"),
        ("mm", "%M"),
        ("ss", "%S"),
        ("SSS", "%f"),
        ("XXX", "%z"),
        ("XX", "%z"),
        ("Z", "%z"),
    ]
    out = cleaned
    for src, dst in replacements:
        out = out.replace(src, dst)
    # Handle single-digit day token `d` (e.g. "MMM  d HH:mm:ss" -> "%b %d %H:%M:%S")
    out = re.sub(r"(?<!%)d(?![a-zA-Z])", "%d", out)
    # Collapse double space before %d so Python strptime matches both single & double space
    candidates = [out]
    if "  %d" in out:
        candidates.append(out.replace("  %d", " %d"))
    return candidates


def _parse_date_with_format(raw_str: str, fmt: str) -> dt.datetime | None:
    """Attempt to parse raw_str using an Elastic date format specification."""
    text = raw_str.strip()
    if fmt in ("ISO8601", "strict_date_optional_time"):
        if not _RFC3339_RE.match(text):
            return None
        iso_norm = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            parsed = dt.datetime.fromisoformat(iso_norm)
        except ValueError:
            return None
        return parsed.astimezone(dt.UTC) if parsed.tzinfo else parsed.replace(tzinfo=dt.UTC)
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
        for candidate_text in (text, normalized):
            try:
                parsed = dt.datetime.strptime(candidate_text, py_fmt)
            except ValueError:
                continue
            if "%Y" not in py_fmt and "%y" not in py_fmt:
                parsed = parsed.replace(year=dt.datetime.now(dt.UTC).year)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.UTC)
            else:
                parsed = parsed.astimezone(dt.UTC)
            return parsed
    return None


def _run_date(doc: dict[str, Any], params: dict[str, Any]) -> None:
    field = str(params["field"])
    formats = [str(f) for f in params["formats"]]
    target_field = str(params.get("target_field", "@timestamp"))

    found, raw_val = _get_dotted(doc, field)
    if not found or raw_val is None:
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] not present as part of path [{field}]",
        )
    raw_str = str(raw_val)
    for fmt in formats:
        parsed = _parse_date_with_format(raw_str, fmt)
        if parsed is not None:
            if parsed.microsecond:
                ms = parsed.microsecond // 1000
                formatted = parsed.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"
            else:
                formatted = parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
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
        return str(val)
    if target_type == "boolean":
        if isinstance(val, bool):
            return val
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


def _run_gsub(doc: dict[str, Any], params: dict[str, Any]) -> None:
    field = str(params["field"])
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

    if isinstance(val, str):
        try:
            replaced = compiled.sub(replacement, val)
        except re.error as exc:
            raise _ProcessorError(
                "illegal_argument_exception",
                f"Invalid gsub replacement: {exc}",
            ) from exc
        _set_dotted(doc, field, replaced)
    elif isinstance(val, list) and all(isinstance(item, str) for item in val):
        try:
            replaced_list = [compiled.sub(replacement, item) for item in val]
        except re.error as exc:
            raise _ProcessorError(
                "illegal_argument_exception",
                f"Invalid gsub replacement: {exc}",
            ) from exc
        _set_dotted(doc, field, replaced_list)
    else:
        raise _ProcessorError(
            "illegal_argument_exception",
            f"field [{field}] of type [{type(val).__name__}] cannot be gsubbed",
        )


def _run_json(doc: dict[str, Any], params: dict[str, Any]) -> None:
    field = str(params["field"])
    target_field = params.get("target_field")
    add_to_root = bool(params.get("add_to_root", False))
    conflict_strategy = str(params.get("add_to_root_conflict_strategy", "replace"))
    strict_json = bool(params.get("strict_json_parsing", False))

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

    try:
        parsed = json.loads(val, parse_constant=_reject_const if strict_json else None)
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
                    doc[k].update(v)
                    continue
            doc[k] = v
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
) -> tuple[dict[str, Any] | None, bool]:
    """Resolve a dotted field path against an ES mapping properties tree.

    Returns (field_def_or_None, is_strict_dynamic).
    """
    is_strict = mapping.get("dynamic") == "strict"
    props = mapping.get("properties")
    if not isinstance(props, dict):
        return None, is_strict

    # Support flat dotted property keys as well as nested `properties` objects
    if field_path in props and isinstance(props[field_path], dict):
        return props[field_path], is_strict

    parts = field_path.split(".")
    cur_props: dict[str, Any] = props
    for idx, part in enumerate(parts):
        entry = cur_props.get(part)
        if not isinstance(entry, dict):
            return None, is_strict
        if entry.get("dynamic") == "strict":
            is_strict = True
        if idx == len(parts) - 1:
            return entry, is_strict
        sub_props = entry.get("properties")
        if not isinstance(sub_props, dict):
            return None, is_strict
        cur_props = sub_props
    return None, is_strict


def _validate_value_against_es_type(val: Any, es_type: str) -> str | None:
    """Validate a leaf value against an ES mapping field type; return error reason or None."""
    if val is None:
        return None
    if isinstance(val, list):
        for item in val:
            err = _validate_value_against_es_type(item, es_type)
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
    if es_type in ("integer", "long", "short", "byte"):
        if isinstance(val, bool) or not isinstance(val, int):
            return f"expected {es_type}, got {type(val).__name__}"
        return None
    if es_type in ("float", "double", "half_float", "scaled_float"):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return f"expected {es_type}, got {type(val).__name__}"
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
            return None
        if not isinstance(val, str) or _parse_date_with_format(val, "ISO8601") is None:
            return f"failed to parse date field [{val!r}]"
        return None
    if es_type in ("object", "flattened"):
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

        proc_results: list[dict[str, Any]] = []
        fatal_error: dict[str, Any] | None = None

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
                    if verbose:
                        proc_results.append(
                            {
                                "processor_type": proc_type,
                                "tag": tag,
                                "status": "error",
                                "doc": {"_source": copy.deepcopy(cur)},
                                "error": err_obj,
                            }
                        )
                    if ignore_failure:
                        continue
                    fatal_error = err_obj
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
                if verbose:
                    proc_results.append(
                        {
                            "processor_type": proc_type,
                            "tag": tag,
                            "status": "error",
                            "doc": {"_source": copy.deepcopy(cur)},
                            "error": err_obj,
                        }
                    )
                if ignore_failure:
                    continue
                fatal_error = err_obj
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
                if verbose:
                    proc_results.append(
                        {
                            "processor_type": proc_type,
                            "tag": tag,
                            "status": "error",
                            "doc": {"_source": copy.deepcopy(cur)},
                            "error": err_obj,
                        }
                    )
                if ignore_failure:
                    continue
                fatal_error = err_obj
                break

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
            if not mapping:
                continue
            source = entry.get("doc", {}).get("_source", {})
            leaves = _flatten_leaf_fields(source)
            for field_path, val in leaves.items():
                if field_path.startswith("_"):
                    continue
                field_def, is_strict = _lookup_mapping_field(mapping, field_path)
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
                if isinstance(es_type, str):
                    type_err = _validate_value_against_es_type(val, es_type)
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
