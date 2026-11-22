"""C5 Linter: fail-closed allowlist-1.0.0 validator, static ReDoS analyzer & patch applier (Layer 2).

Owns Checks #1-#4 on exact raw reply bytes (`oversize`, `control_character`, `not_json`,
`wrong_schema_version`), enriches into `PatchProposal v1` enforcing the `producer` <->
`repairer` bijection, then enforces Checks #5-#10 (`script_or_condition`,
`processor_not_allowed`, `unknown_key`, `schema_violation`, static `redos_risk`,
`bad_pointer` including strictly descending multi-op index ordering when `insert`/`delete`
are present).

Never echoes untrusted LLM text, unknown keys, or raw patterns into `C5Rejection v1`:
root findings always use `path=""` (never `"/"`), unknown keys are hashed to
`<unknown:8hex>`, and all `detail` strings are fixed templates.
"""

from __future__ import annotations

import copy
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Literal

from jsonschema import Draft202012Validator

from parser_repair.core.cas import CASStore
from parser_repair.core.schemas import (
    SchemaRegistry,
    build_rfc3339_format_checker,
    canonical_json_bytes,
    sha256_hex,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.errors import C5_REASON_CODES, ReasonCode, WorkbenchError

PRESERVED_METADATA_KEYS: tuple[str, ...] = (
    "if",
    "on_failure",
    "ignore_failure",
    "tag",
    "description",
)

PRODUCER_TO_REPAIRER: dict[str, str] = {
    "C4 Proposer": "c4",
    "B1 v1 baseline": "b1_v1",
    "CLI manual": "manual",
}

_PRECEDENCE_RANK: dict[str, int] = {
    code.value: idx for idx, code in enumerate(C5_REASON_CODES)
}

_DISALLOWED_UNICODE_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Co", "Cs", "Zl", "Zp"})
_EXEMPT_CONTROL_CHARS: frozenset[str] = frozenset({"\t", "\n", "\r"})

_POINTER_RE: re.Pattern[str] = re.compile(r"^/processors/(0|[1-9][0-9]{0,3})$")
_FIELD_NAME_RE: re.Pattern[str] = re.compile(r"^[a-zA-Z0-9_.-]{1,128}$")
_GROK_DEF_KEY_RE: re.Pattern[str] = re.compile(r"^[A-Z0-9_]{1,64}$")
_SAFE_SEG_RE: re.Pattern[str] = re.compile(r"^(?:[A-Za-z0-9_.-]+|<unknown:[0-9a-f]{8}>)$")
_GROK_TOKEN_RE: re.Pattern[str] = re.compile(
    r"%\{(?P<macro>[A-Z0-9_]+)(?::(?P<field>[a-zA-Z0-9_.-]+)(?::(?P<ctype>[a-z]+))?)?\}"
)
_ONIG_NAMED_RE: re.Pattern[str] = re.compile(r"\(\?<([a-zA-Z0-9_.-]+)>")
_PLAIN_LITERAL_META: frozenset[str] = frozenset("*+?(){}|[]^$.")

_SCHEMA_KNOWN_SEGMENTS: frozenset[str] = frozenset(
    {
        "schema",
        "schema_version",
        "job_id",
        "producer",
        "created_at",
        "proposal_id",
        "case_id",
        "provenance",
        "repairer",
        "attempt",
        "model_id",
        "request_digest",
        "kind",
        "ops",
        "explanation",
        "abstention_reason",
        "code",
        "text",
        "op",
        "pipeline",
        "pointer",
        "processor",
        "grok",
        "dissect",
        "kv",
        "rename",
        "date",
        "convert",
        "gsub",
        "json",
        "split",
        "set",
        "script",
        "if",
        "field",
        "patterns",
        "pattern_definitions",
        "trace_match",
        "ecs_compatibility",
        "ignore_missing",
        "pattern",
        "append_separator",
        "field_split",
        "value_split",
        "target_field",
        "include_keys",
        "exclude_keys",
        "prefix",
        "trim_key",
        "trim_value",
        "strip_brackets",
        "override_target",
        "formats",
        "timezone",
        "locale",
        "output_format",
        "type",
        "replacement",
        "add_to_root",
        "add_to_root_conflict_strategy",
        "allow_duplicate_keys",
        "strict_json_parsing",
        "separator",
        "preserve_trailing",
        "value",
        "copy_from",
        "override",
        "ignore_empty_value",
    }
)

# Standard Grok macros mirrored for safe static ReDoS validation & compilation.
_STANDARD_GROK_MACROS: dict[str, str] = {
    "USERNAME": r"[a-zA-Z0-9._-]+",
    "USER": r"[a-zA-Z0-9._-]+",
    "INT": r"(?:[+-]?(?:[0-9]+))",
    "POSINT": r"\b(?:[1-9][0-9]*)\b",
    "NONNEGINT": r"\b(?:[0-9]+)\b",
    "BASE10NUM": r"(?:[+-]?(?:(?:[0-9]+(?:\.[0-9]+)?)|(?:\.[0-9]+)))",
    "NUMBER": r"(?:[+-]?(?:(?:[0-9]+(?:\.[0-9]+)?)|(?:\.[0-9]+)))",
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
    "IP": r"(?:(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}|::1|::|(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))",
    "HOSTNAME": (
        r"\b(?:[0-9A-Za-z][0-9A-Za-z-]{0,62})"
        r"(?:\.(?:[0-9A-Za-z][0-9A-Za-z-]{0,62}))*\.?\b"
    ),
    "IPORHOST": r"(?:[0-9A-Za-z.:-]+)",
    "HOSTPORT": r"(?:[0-9A-Za-z.:-]+):(?:[1-9][0-9]*)",
    "MAC": r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}",
    "MONTH": r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\b",
    "MONTHNUM": r"(?:0?[1-9]|1[0-2])",
    "MONTHNUM2": r"(?:0[1-9]|1[0-2])",
    "MONTHDAY": r"(?:(?:0[1-9])|(?:[12][0-9])|(?:3[01])|[1-9])",
    "DAY": r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*",
    "YEAR": r"(?:\d\d){1,2}",
    "HOUR": r"(?:2[0123]|[01]?[0-9])",
    "MINUTE": r"(?:[0-5][0-9])",
    "SECOND": r"(?:(?:[0-5]?[0-9]|60)(?:[:.,][0-9]+)?)",
    "TIME": r"(?:[0-9]{1,2}:[0-9]{2}:[0-9]{2})",
    "SYSLOGTIMESTAMP": r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +[0-9]{1,2}(?: [0-9]{2,4})? [0-9]{2}:[0-9]{2}:[0-9]{2}",
    "ISO8601_TIMEZONE": r"(?:Z|[+-][0-9]{2}:?[0-9]{2})",
    "TIMESTAMP_ISO8601": r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|[+-][0-9]{2}:?[0-9]{2})?",
    "PROG": r"[\x21-\x5a\x5c\x5e-\x7e]+",
    "SYSLOGPROG": r"[\x21-\x5a\x5c\x5e-\x7e]+(?:\[[1-9][0-9]*\])?",
    "URIPATH": r"(?:/[A-Za-z0-9$.+!*'(){},~:;=@#%_\-]*)+",
    "CISCO_TAG": r"%(?:ASA|FTD|PIX|FWSM)-\d+-\d+",
    "CISCO_ACTION": r"Built|Teardown|Denied|Permitted|Deny|Permit|Dropped|Drop",
    "CISCO_DIRECTION": r"inbound|outbound",
    "CISCO_PROTOCOL": r"TCP|UDP|ICMP|GRE|ESP|tcp|udp|icmp",
    "CISCO_REASON": r"[^,()]+",
    "LOGLEVEL": r"(?:Alert|ALERT|Trace|TRACE|Debug|DEBUG|Notice|NOTICE|Info|INFO|Warn|WARN|Err|ERR|Crit|CRIT|Fatal|FATAL)",
}

# Universe of representative codepoints for exact character-set overlap checks:
# ASCII 0..127 plus sentinel 128 for non-ASCII characters.
_ALL_CHARS: frozenset[int] = frozenset(range(129))
_DOT_CHARS: frozenset[int] = _ALL_CHARS - frozenset({ord("\n")})
_DIGIT_CHARS: frozenset[int] = frozenset(range(ord("0"), ord("9") + 1))
_WORD_CHARS: frozenset[int] = (
    _DIGIT_CHARS
    | frozenset(range(ord("A"), ord("Z") + 1))
    | frozenset(range(ord("a"), ord("z") + 1))
    | frozenset({ord("_"), 128})
)
_SPACE_CHARS: frozenset[int] = frozenset(ord(c) for c in " \t\n\r\f\v")


@dataclass(frozen=True)
class C5LintResult:
    """Outcome of C5 Linter over raw reply bytes."""

    ok: bool
    proposal: dict[str, Any] | None
    proposal_sha256: str | None
    candidate_pipelines: dict[str, dict[str, Any]] | None
    candidate_sha256: str | None
    rejection: dict[str, Any] | None
    rejection_sha256: str | None
    retry_feedback: list[tuple[str, str]]


def sanitize_unknown_key(key: str) -> str:
    """Hash an untrusted/unknown key into `<unknown:8hex>` so zero raw text leaks."""
    return f"<unknown:{sha256_hex(key.encode('utf-8'))[:8]}>"


def _sanitize_segment(seg: str, *, allow_banned_proc: set[str] | None = None) -> str:
    if seg.isdigit():
        return seg
    if seg in _SCHEMA_KNOWN_SEGMENTS:
        return seg
    if allow_banned_proc is not None and seg in allow_banned_proc and _SAFE_SEG_RE.fullmatch(seg):
        return seg
    if seg.startswith("<unknown:") and _SAFE_SEG_RE.fullmatch(seg):
        return seg
    return sanitize_unknown_key(seg)


def _format_path(
    segments: list[str],
    *,
    allow_banned_proc: set[str] | None = None,
) -> str:
    """Format a sanitized JSON Pointer path (`""` for root; never `"/"`; max 128 chars)."""
    if not segments:
        return ""
    safe_parts = [_sanitize_segment(s, allow_banned_proc=allow_banned_proc) for s in segments]
    built: list[str] = []
    cur_len = 0
    for part in safe_parts:
        addition = 1 + len(part)
        if cur_len + addition > 128:
            break
        built.append(part)
        cur_len += addition
    if not built:
        return ""
    return "/" + "/".join(built)


def _has_disallowed_control_char(text: str) -> bool:
    for ch in text:
        if ch in _EXEMPT_CONTROL_CHARS:
            continue
        if unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES:
            return True
    return False


def _scan_raw_text_controls(text: str) -> bool:
    """Return True if raw JSON text contains unescaped 0x00..0x1F inside strings or disallowed chars."""
    in_string = False
    escaped = False
    for ch in text:
        code = ord(ch)
        if in_string:
            if escaped:
                escaped = False
                if code < 0x20:
                    return True
                if ch not in _EXEMPT_CONTROL_CHARS and (
                    unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES
                ):
                    return True
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == '"':
                in_string = False
                continue
            # Raw unescaped 0x00..0x1F inside a JSON string is always rejected!
            if code < 0x20:
                return True
            if unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES:
                return True
        else:
            if ch == '"':
                in_string = True
                continue
            if ch in _EXEMPT_CONTROL_CHARS:
                continue
            if code < 0x20 or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES:
                return True
    return False


def _scan_decoded_controls(
    obj: Any,
    segments: list[str],
    findings: list[dict[str, str]],
    *,
    banned_procs: set[str],
) -> None:
    """Recursively detect decoded disallowed Unicode control/format chars in keys and values."""
    if isinstance(obj, str):
        if _has_disallowed_control_char(obj):
            findings.append(
                {
                    "code": ReasonCode.CONTROL_CHARACTER.value,
                    "path": _format_path(segments, allow_banned_proc=banned_procs),
                    "detail": "Disallowed Unicode control or format character in string value.",
                }
            )
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_decoded_controls(item, [*segments, str(idx)], findings, banned_procs=banned_procs)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            if _has_disallowed_control_char(ks):
                findings.append(
                    {
                        "code": ReasonCode.CONTROL_CHARACTER.value,
                        "path": _format_path(
                            [*segments, sanitize_unknown_key(ks)],
                            allow_banned_proc=banned_procs,
                        ),
                        "detail": "Disallowed Unicode control or format character in object key.",
                    }
                )
            _scan_decoded_controls(v, [*segments, ks], findings, banned_procs=banned_procs)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {token}")


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("Duplicate JSON object key rejected")
        out[k] = v
    return out


# ---------------------------------------------------------------------------
# Static ReDoS Regex AST & Analyzer (Check #9)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _RegexNode:
    pass


@dataclass(frozen=True)
class _CharSetNode(_RegexNode):
    chars: frozenset[int]


@dataclass(frozen=True)
class _AnchorNode(_RegexNode):
    pass


@dataclass(frozen=True)
class _GroupNode(_RegexNode):
    branches: tuple[tuple[_RegexNode, ...], ...]
    depth: int


@dataclass(frozen=True)
class _QuantNode(_RegexNode):
    inner: _RegexNode
    min_rep: int
    max_rep: int | None  # None == unbounded (*, +, {m,})


def _escape_char_set(ch: str) -> frozenset[int]:
    if ch == "d":
        return _DIGIT_CHARS
    if ch == "D":
        return _ALL_CHARS - _DIGIT_CHARS
    if ch == "w":
        return _WORD_CHARS
    if ch == "W":
        return _ALL_CHARS - _WORD_CHARS
    if ch == "s":
        return _SPACE_CHARS
    if ch == "S":
        return _ALL_CHARS - _SPACE_CHARS
    if ch == "t":
        return frozenset({ord("\t")})
    if ch == "n":
        return frozenset({ord("\n")})
    if ch == "r":
        return frozenset({ord("\r")})
    if ch == "f":
        return frozenset({ord("\f")})
    if ch == "v":
        return frozenset({ord("\v")})
    code = ord(ch)
    return frozenset({code if code < 128 else 128})


class _RegexParser:
    """Lightweight recursive-descent regex AST parser for static ReDoS analysis."""

    def __init__(self, pattern: str) -> None:
        self.pattern = pattern
        self.pos = 0
        self.length = len(pattern)
        self.max_group_depth = 0

    def parse(self) -> _GroupNode:
        branches = self._parse_alternation(depth=0)
        return _GroupNode(branches=branches, depth=0)

    def _peek(self) -> str | None:
        if self.pos < self.length:
            return self.pattern[self.pos]
        return None

    def _parse_alternation(self, *, depth: int) -> tuple[tuple[_RegexNode, ...], ...]:
        branches: list[tuple[_RegexNode, ...]] = [self._parse_sequence(depth=depth)]
        while self._peek() == "|":
            self.pos += 1
            branches.append(self._parse_sequence(depth=depth))
        return tuple(branches)

    def _parse_sequence(self, *, depth: int) -> tuple[_RegexNode, ...]:
        nodes: list[_RegexNode] = []
        while self.pos < self.length:
            ch = self.pattern[self.pos]
            if ch in (")", "|"):
                break
            atom = self._parse_atom(depth=depth)
            if atom is None:
                continue
            quant = self._try_parse_quantifier()
            if quant is not None:
                min_r, max_r = quant
                nodes.append(_QuantNode(inner=atom, min_rep=min_r, max_rep=max_r))
            else:
                nodes.append(atom)
        return tuple(nodes)

    def _parse_atom(self, *, depth: int) -> _RegexNode | None:
        ch = self.pattern[self.pos]
        if ch == "\\":
            self.pos += 1
            if self.pos >= self.length:
                return _AnchorNode()
            esc = self.pattern[self.pos]
            self.pos += 1
            if esc in ("b", "B", "A", "Z"):
                return _AnchorNode()
            if esc == "x" and self.pos + 2 <= self.length:
                hex_part = self.pattern[self.pos : self.pos + 2]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    self.pos += 2
                    val = int(hex_part, 16)
                    return _CharSetNode(frozenset({val if val < 128 else 128}))
            if esc.isdigit():
                # Backreference matches arbitrary subset of chars
                return _CharSetNode(_ALL_CHARS)
            return _CharSetNode(_escape_char_set(esc))

        if ch == "[":
            return self._parse_char_class()

        if ch == "(":
            self.pos += 1
            new_depth = depth + 1
            if new_depth > self.max_group_depth:
                self.max_group_depth = new_depth
            # Skip group prefix: (?:, (?P<name>, (?<name>, (?=, (?!, (?<=, (?<!, (?#...), (?imsx:
            if self._peek() == "?":
                self.pos += 1
                nxt = self._peek()
                if nxt == "#":
                    while self.pos < self.length and self.pattern[self.pos] != ")":
                        self.pos += 1
                    if self._peek() == ")":
                        self.pos += 1
                    return _AnchorNode()
                if nxt in (":", "=", "!"):
                    self.pos += 1
                elif nxt == "<":
                    self.pos += 1
                    if self._peek() in ("=", "!"):
                        self.pos += 1
                    else:
                        while self.pos < self.length and self.pattern[self.pos] != ">":
                            self.pos += 1
                        if self._peek() == ">":
                            self.pos += 1
                elif nxt == "P":
                    self.pos += 1
                    if self._peek() == "<":
                        while self.pos < self.length and self.pattern[self.pos] != ">":
                            self.pos += 1
                        if self._peek() == ">":
                            self.pos += 1
                else:
                    # Inline flags like (?i) or (?i:...)
                    while self.pos < self.length and self.pattern[self.pos] not in (":", ")"):
                        self.pos += 1
                    if self._peek() == ":":
                        self.pos += 1
            branches = self._parse_alternation(depth=new_depth)
            if self._peek() == ")":
                self.pos += 1
            return _GroupNode(branches=branches, depth=new_depth)

        if ch == ".":
            self.pos += 1
            return _CharSetNode(_DOT_CHARS)

        if ch in ("^", "$"):
            self.pos += 1
            return _AnchorNode()

        self.pos += 1
        code = ord(ch)
        return _CharSetNode(frozenset({code if code < 128 else 128}))

    def _parse_char_class(self) -> _CharSetNode:
        self.pos += 1  # consume '['
        negated = False
        if self._peek() == "^":
            negated = True
            self.pos += 1
        chars: set[int] = set()
        first = True
        prev_single: int | None = None
        while self.pos < self.length:
            ch = self.pattern[self.pos]
            if ch == "]" and not first:
                self.pos += 1
                break
            first = False
            if ch == "\\" and self.pos + 1 < self.length:
                self.pos += 1
                esc = self.pattern[self.pos]
                self.pos += 1
                if esc == "x" and self.pos + 2 <= self.length:
                    hx = self.pattern[self.pos : self.pos + 2]
                    if all(c in "0123456789abcdefABCDEF" for c in hx):
                        self.pos += 2
                        val = int(hx, 16)
                        cset = frozenset({val if val < 128 else 128})
                    else:
                        cset = _escape_char_set(esc)
                else:
                    cset = _escape_char_set(esc)
                chars.update(cset)
                prev_single = next(iter(cset)) if len(cset) == 1 else None
                continue
            if (
                ch == "-"
                and prev_single is not None
                and self.pos + 1 < self.length
                and self.pattern[self.pos + 1] != "]"
            ):
                self.pos += 1
                end_ch = self.pattern[self.pos]
                if end_ch == "\\" and self.pos + 1 < self.length:
                    self.pos += 1
                    end_ch = self.pattern[self.pos]
                self.pos += 1
                end_code = min(ord(end_ch), 127)
                if prev_single <= end_code:
                    chars.update(range(prev_single, end_code + 1))
                prev_single = None
                continue
            self.pos += 1
            code = ord(ch) if ord(ch) < 128 else 128
            chars.add(code)
            prev_single = code if code < 128 else None

        result = (_ALL_CHARS - frozenset(chars)) if negated else frozenset(chars)
        return _CharSetNode(result)

    def _try_parse_quantifier(self) -> tuple[int, int | None] | None:
        ch = self._peek()
        if ch is None:
            return None
        result: tuple[int, int | None] | None = None
        if ch == "*":
            self.pos += 1
            result = (0, None)
        elif ch == "+":
            self.pos += 1
            result = (1, None)
        elif ch == "?":
            self.pos += 1
            result = (0, 1)
        elif ch == "{":
            m = re.match(r"\{(\d+)(?:,(\d*))?\}", self.pattern[self.pos :])
            if m is not None:
                self.pos += m.end()
                low = int(m.group(1))
                if m.group(2) is None:
                    result = (low, low)
                elif m.group(2) == "":
                    result = (low, None)
                else:
                    result = (low, int(m.group(2)))
        if result is not None and self._peek() in ("?", "+"):
            self.pos += 1
        return result


def _is_nullable(node: _RegexNode) -> bool:
    if isinstance(node, _AnchorNode):
        return True
    if isinstance(node, _CharSetNode):
        return False
    if isinstance(node, _QuantNode):
        return node.min_rep == 0 or _is_nullable(node.inner)
    if isinstance(node, _GroupNode):
        return any(all(_is_nullable(n) for n in branch) for branch in node.branches)
    return False


def _first_chars(node: _RegexNode) -> frozenset[int]:
    if isinstance(node, _AnchorNode):
        return frozenset()
    if isinstance(node, _CharSetNode):
        return node.chars
    if isinstance(node, _QuantNode):
        return _first_chars(node.inner)
    if isinstance(node, _GroupNode):
        acc: set[int] = set()
        for branch in node.branches:
            for item in branch:
                acc.update(_first_chars(item))
                if not _is_nullable(item):
                    break
        return frozenset(acc)
    return frozenset()


def _last_chars(node: _RegexNode) -> frozenset[int]:
    if isinstance(node, _AnchorNode):
        return frozenset()
    if isinstance(node, _CharSetNode):
        return node.chars
    if isinstance(node, _QuantNode):
        return _last_chars(node.inner)
    if isinstance(node, _GroupNode):
        acc: set[int] = set()
        for branch in node.branches:
            for item in reversed(branch):
                acc.update(_last_chars(item))
                if not _is_nullable(item):
                    break
        return frozenset(acc)
    return frozenset()


def _contains_unbounded_quant(node: _RegexNode) -> bool:
    if isinstance(node, _QuantNode):
        if node.max_rep is None:
            return True
        return _contains_unbounded_quant(node.inner)
    if isinstance(node, _GroupNode):
        return any(
            _contains_unbounded_quant(item) for branch in node.branches for item in branch
        )
    return False


def _has_overlapping_alternation(node: _RegexNode) -> bool:
    if isinstance(node, _QuantNode):
        return _has_overlapping_alternation(node.inner)
    if isinstance(node, _GroupNode):
        if len(node.branches) >= 2:
            branch_firsts: list[frozenset[int]] = []
            for branch in node.branches:
                if all(_is_nullable(item) for item in branch):
                    return True
                b_first: set[int] = set()
                for item in branch:
                    b_first.update(_first_chars(item))
                    if not _is_nullable(item):
                        break
                branch_firsts.append(frozenset(b_first))
            for i in range(len(branch_firsts)):
                for j in range(i + 1, len(branch_firsts)):
                    if branch_firsts[i] & branch_firsts[j]:
                        return True
        return any(
            _has_overlapping_alternation(item) for branch in node.branches for item in branch
        )
    return False


def _analyze_ast_redos(node: _RegexNode) -> str | None:
    """Return static ReDoS violation kind or None if clean."""
    if isinstance(node, _QuantNode):
        if node.max_rep is None:
            if _contains_unbounded_quant(node.inner):
                return "nested_unbounded_quantifiers"
            if _has_overlapping_alternation(node.inner):
                return "overlapping_alternation_under_unbounded_quantifier"
        return _analyze_ast_redos(node.inner)

    if isinstance(node, _GroupNode):
        for branch in node.branches:
            # Check adjacent overlapping unbounded quantifiers (even across nullable nodes)
            for i, left in enumerate(branch):
                if not (isinstance(left, _QuantNode) and left.max_rep is None):
                    continue
                left_tail = _last_chars(left)
                for j in range(i + 1, len(branch)):
                    right = branch[j]
                    if isinstance(right, _QuantNode) and right.max_rep is None:
                        right_head = _first_chars(right)
                        if left_tail & right_head:
                            return "adjacent_overlapping_unbounded_quantifiers"
                    if not _is_nullable(right):
                        break
            for item in branch:
                sub = _analyze_ast_redos(item)
                if sub is not None:
                    return sub
    return None


def _count_paren_depth(pattern: str) -> int:
    """Count maximum parenthesized group nesting depth outside escapes and char classes."""
    depth = 0
    max_depth = 0
    in_class = False
    escaped = False
    for ch in pattern:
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
            if depth > max_depth:
                max_depth = depth
        elif ch == ")":
            depth = max(0, depth - 1)
    return max_depth


def _normalize_oniguruma_for_python(pattern: str) -> str:
    counter = 0

    def _sub(match: re.Match[str]) -> str:
        nonlocal counter
        counter += 1
        return f"(?P<__c5g{counter}>"

    return _ONIG_NAMED_RE.sub(_sub, pattern)


def _check_static_regex(pattern: str, *, check_depth: bool = True) -> str | None:
    """Run all static ReDoS checks on a single regex string. Returns error tag or None."""
    if check_depth and _count_paren_depth(pattern) >= 8:
        return "group_nesting_depth_ge_8"

    py_pattern = _normalize_oniguruma_for_python(pattern)
    try:
        re.compile(py_pattern)
    except re.error:
        return "invalid_regex_syntax"

    parser = _RegexParser(py_pattern)
    ast_root = parser.parse()
    if check_depth and parser.max_group_depth >= 8:
        return "group_nesting_depth_ge_8"

    return _analyze_ast_redos(ast_root)


def _check_grok_definitions_and_expand(
    pattern: str,
    pattern_definitions: dict[str, str],
) -> tuple[str | None, str | None]:
    """Check `grok.pattern_definitions` cycles/depth and expand `pattern` for regex checks.

    Returns `(expanded_pattern_or_None, redos_error_or_None)`.
    """
    macros = dict(_STANDARD_GROK_MACROS)
    macros.update(pattern_definitions)

    # 1. Explicit cycle & depth check across all user pattern_definitions
    visiting: set[str] = set()
    visited: set[str] = set()

    def _dfs_def(name: str, depth: int) -> str | None:
        if name in visiting:
            return "grok_definition_cycle"
        if depth >= 8:
            return "grok_definition_cycle"
        if name in visited:
            return None
        visiting.add(name)
        body = pattern_definitions.get(name, "")
        for m in _GROK_TOKEN_RE.finditer(body):
            ref = m.group("macro")
            if ref in pattern_definitions:
                err = _dfs_def(ref, depth + 1)
                if err is not None:
                    return err
        visiting.remove(name)
        visited.add(name)
        return None

    for def_name in pattern_definitions:
        err = _dfs_def(def_name, 0)
        if err is not None:
            return (None, err)

    # 2. Expand pattern safely
    def _expand(expr: str, stack: tuple[str, ...]) -> str:
        if len(stack) >= 8:
            raise ValueError("grok_definition_cycle")

        def _rep(match: re.Match[str]) -> str:
            macro_name = match.group("macro")
            if macro_name in stack:
                raise ValueError("grok_definition_cycle")
            if macro_name in macros:
                inner = _expand(macros[macro_name], (*stack, macro_name))
                return f"(?:{inner})"
            # Unknown vendor macro: treat as safe single non-empty token
            return r"(?:\S+)"

        return _GROK_TOKEN_RE.sub(_rep, expr)

    try:
        expanded = _expand(pattern, ())
    except ValueError as exc:
        return (None, str(exc))
    return (expanded, None)


def _check_separator_safe(sep: str) -> bool:
    """Validate `kv.field_split`, `kv.value_split`, and `split.separator` policy.

    Must be a plain literal string (no unescaped regex metacharacters) OR a single
    character class `[...]` (no quantifiers, groups, or alternations).
    """
    if not sep:
        return False

    # Case A: Single character class spanning the entire string `[...]`
    if sep.startswith("[") and sep.endswith("]"):
        if len(sep) < 3:
            return False
        inner = sep[1:-1]
        if inner == "^":
            return False
        # Reject unescaped ']' or nested POSIX/Java class constructs inside [...]
        escaped = False
        for i, ch in enumerate(inner):
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == "]" and i > 0:
                return False
            if ch == "[" and i + 1 < len(inner) and inner[i + 1] in (":", ".", "="):
                return False
            if ch == "&" and i + 1 < len(inner) and inner[i + 1] == "&":
                return False
        if escaped:
            return False
        try:
            re.compile(sep)
        except re.error:
            return False
        return True

    # Case B: Plain literal string (escaped chars allowed; unescaped regex metas rejected)
    i = 0
    while i < len(sep):
        ch = sep[i]
        if ch == "\\":
            if i + 1 >= len(sep):
                return False
            i += 2
            continue
        if ch in _PLAIN_LITERAL_META:
            return False
        i += 1
    try:
        re.compile(sep)
    except re.error:
        return False
    return True


# ---------------------------------------------------------------------------
# Patch application with metadata preservation
# ---------------------------------------------------------------------------


def apply_patch_preserving_metadata(
    base_pipeline: dict[str, Any],
    ops: list[dict[str, Any]],
) -> dict[str, Any]:
    """Deep-copy `base_pipeline` and apply `ops`, preserving read-only metadata on `replace`."""
    patched = copy.deepcopy(base_pipeline)
    processors = patched.setdefault("processors", [])
    if not isinstance(processors, list):
        raise WorkbenchError(
            ReasonCode.BAD_POINTER,
            "Target pipeline processors field is not a list",
            http_status=422,
        )

    for op in ops:
        op_kind = str(op["op"])
        pointer = str(op["pointer"])
        idx = int(pointer.rsplit("/", 1)[-1])

        if op_kind == "insert":
            processors.insert(idx, copy.deepcopy(op["processor"]))
        elif op_kind == "delete":
            processors.pop(idx)
        elif op_kind == "replace":
            orig_proc = processors[idx]
            orig_type = next(iter(orig_proc.keys()))
            orig_params = orig_proc[orig_type] if isinstance(orig_proc[orig_type], dict) else {}

            new_proc = copy.deepcopy(op["processor"])
            new_type = next(iter(new_proc.keys()))
            new_params = new_proc[new_type]
            if isinstance(new_params, dict):
                for meta_key in PRESERVED_METADATA_KEYS:
                    if meta_key in orig_params:
                        new_params[meta_key] = copy.deepcopy(orig_params[meta_key])
            processors[idx] = new_proc
        else:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                f"Unsupported patch op: {op_kind}",
                http_status=422,
            )

    return patched


# ---------------------------------------------------------------------------
# Main C5 Linter Entrypoint
# ---------------------------------------------------------------------------


def _scan_nested_script_or_if(
    obj: Any,
    segments: list[str],
    findings: list[dict[str, str]],
    *,
    banned_procs: set[str],
) -> None:
    """Catch nested `script` or `if` keys smuggled inside nested objects/lists."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            if ks == "if":
                findings.append(
                    {
                        "code": ReasonCode.SCRIPT_OR_CONDITION.value,
                        "path": _format_path([*segments, "if"], allow_banned_proc=banned_procs),
                        "detail": "Condition parameter 'if' is forbidden; preserved automatically on replace.",
                    }
                )
            elif ks == "script":
                findings.append(
                    {
                        "code": ReasonCode.SCRIPT_OR_CONDITION.value,
                        "path": _format_path([*segments, "script"], allow_banned_proc=banned_procs),
                        "detail": "Script processor or parameter is forbidden by allowlist-1.0.0.",
                    }
                )
            else:
                _scan_nested_script_or_if(v, [*segments, ks], findings, banned_procs=banned_procs)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_nested_script_or_if(item, [*segments, str(idx)], findings, banned_procs=banned_procs)


def _build_rejection_result(
    *,
    findings: list[dict[str, str]],
    job_id: str,
    case_id: str,
    attempt: int,
    reply_digest: str,
    reply_bytes: int,
    created_at: str,
    schemas: SchemaRegistry,
    cas: CASStore,
) -> C5LintResult:
    deduped: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for f in findings:
        key = (f["code"], f["path"], f["detail"])
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    deduped.sort(key=lambda f: (_PRECEDENCE_RANK.get(f["code"], 99), f["path"], f["detail"]))

    truncated = len(deduped) > 20
    capped = deduped[:20]
    top_code = capped[0]["code"]

    rejection: dict[str, Any] = {
        "schema": "C5Rejection v1",
        "schema_version": "1.0.0",
        "job_id": job_id,
        "producer": "C5 Linter",
        "created_at": created_at,
        "case_id": case_id,
        "attempt": attempt,
        "reply_digest": reply_digest,
        "reply_bytes": reply_bytes,
        "reason_code": top_code,
        "findings": capped,
        "findings_truncated": truncated,
    }
    schemas.validate("C5Rejection v1", rejection)
    rejection_sha256 = cas.put_json(rejection)
    retry_feedback = [(f["code"], f["path"]) for f in capped]
    return C5LintResult(
        ok=False,
        proposal=None,
        proposal_sha256=None,
        candidate_pipelines=None,
        candidate_sha256=None,
        rejection=rejection,
        rejection_sha256=rejection_sha256,
        retry_feedback=retry_feedback,
    )


def lint_raw_reply(
    raw_bytes: bytes,
    *,
    job_id: str,
    case_id: str,
    attempt: int,
    producer: Literal["C4 Proposer", "B1 v1 baseline", "CLI manual"],
    repairer: Literal["c4", "b1_v1", "manual"],
    model_id: str | None,
    request_digest: str | None,
    base_pipelines: dict[str, dict[str, Any]],
    schemas: SchemaRegistry,
    cas: CASStore,
    created_at: str | None = None,
) -> C5LintResult:
    """Validate raw reply bytes through C5 Checks #1-#10, enrich, and apply metadata-safe patch."""
    if PRODUCER_TO_REPAIRER.get(producer) != repairer:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Producer/repairer bijection violated: {producer!r} vs {repairer!r}",
            http_status=422,
        )

    ts = created_at if created_at is not None else utc_now_iso()
    allowlist = schemas.allowlist
    max_reply_bytes = int(allowlist["reply_limits"]["max_reply_bytes"])
    allowed_processors: dict[str, Any] = dict(allowlist["allowed_processors"])
    banned_procs: set[str] = set(str(p) for p in allowlist.get("banned_processors", []))

    reply_digest = sha256_prefixed(raw_bytes)
    reply_bytes = len(raw_bytes)

    def _reject(items: list[dict[str, str]]) -> C5LintResult:
        return _build_rejection_result(
            findings=items,
            job_id=job_id,
            case_id=case_id,
            attempt=attempt,
            reply_digest=reply_digest,
            reply_bytes=reply_bytes,
            created_at=ts,
            schemas=schemas,
            cas=cas,
        )

    # Check #1: oversize (> 8192 bytes)
    if reply_bytes > max_reply_bytes:
        return _reject(
            [
                {
                    "code": ReasonCode.OVERSIZE.value,
                    "path": "",
                    "detail": f"Raw reply exceeds maximum allowed size of {max_reply_bytes} bytes.",
                }
            ]
        )

    # UTF-8 decode (invalid UTF-8 -> Check #3 not_json)
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return _reject(
            [
                {
                    "code": ReasonCode.NOT_JSON.value,
                    "path": "",
                    "detail": "Raw reply is not valid UTF-8 encoded JSON.",
                }
            ]
        )

    # Check #2 (Phase A): raw unescaped 0x00..0x1F in strings or disallowed Unicode controls
    if _scan_raw_text_controls(raw_text):
        return _reject(
            [
                {
                    "code": ReasonCode.CONTROL_CHARACTER.value,
                    "path": "",
                    "detail": "Disallowed raw control or format character detected in reply.",
                }
            ]
        )

    # Check #3: strict JSON object parsing (reject NaN/Infinity and duplicate keys)
    try:
        parsed = json.loads(
            raw_text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_no_duplicate_keys_hook,
        )
    except ValueError:
        return _reject(
            [
                {
                    "code": ReasonCode.NOT_JSON.value,
                    "path": "",
                    "detail": "Raw reply is not a valid strict JSON object.",
                }
            ]
        )

    if not isinstance(parsed, dict):
        return _reject(
            [
                {
                    "code": ReasonCode.NOT_JSON.value,
                    "path": "",
                    "detail": "Top-level JSON reply must be a JSON object.",
                }
            ]
        )

    # Check #2 (Phase B): decoded escaped Unicode control/format chars (e.g. \u202e, \u0007)
    ctrl_findings: list[dict[str, str]] = []
    _scan_decoded_controls(parsed, [], ctrl_findings, banned_procs=banned_procs)
    if ctrl_findings:
        return _reject(ctrl_findings)

    # Check #4: wrong_schema_version
    if parsed.get("schema_version") != "1.0.0":
        return _reject(
            [
                {
                    "code": ReasonCode.WRONG_SCHEMA_VERSION.value,
                    "path": "/schema_version",
                    "detail": "Unsupported or missing schema_version; expected 1.0.0.",
                }
            ]
        )
    if "schema" in parsed and parsed.get("schema") != "PatchProposal v1":
        return _reject(
            [
                {
                    "code": ReasonCode.WRONG_SCHEMA_VERSION.value,
                    "path": "/schema",
                    "detail": "Unsupported schema identifier; expected PatchProposal v1.",
                }
            ]
        )

    # Enrich raw reply into PatchProposal v1 (strict producer <-> repairer provenance)
    proposal_id = "prop-" + sha256_hex(f"{job_id}:{attempt}:{reply_digest}".encode())[:16]
    enriched: dict[str, Any] = {
        "schema": "PatchProposal v1",
        "schema_version": "1.0.0",
        "job_id": job_id,
        "producer": producer,
        "created_at": ts,
        "proposal_id": proposal_id,
        "case_id": case_id,
        "provenance": {
            "repairer": repairer,
            "attempt": attempt,
            "model_id": model_id if repairer == "c4" else None,
            "request_digest": request_digest if repairer == "c4" else None,
        },
    }

    findings: list[dict[str, str]] = []

    # Top-level unknown key inspection (#7) before stripping/enrichment
    kind = parsed.get("kind")
    if kind == "patch":
        allowed_top: set[str] = {"schema_version", "kind", "ops", "explanation"}
    elif kind == "abstain":
        allowed_top = {"schema_version", "kind", "abstention_reason"}
    else:
        allowed_top = {"schema_version", "kind", "ops", "explanation", "abstention_reason"}
    if repairer != "c4":
        allowed_top.add("schema")

    for k, v in parsed.items():
        if k not in allowed_top:
            findings.append(
                {
                    "code": ReasonCode.UNKNOWN_KEY.value,
                    "path": _format_path([sanitize_unknown_key(str(k))], allow_banned_proc=banned_procs),
                    "detail": "Unknown or disallowed top-level key in proposal.",
                }
            )
        elif k not in ("schema", "schema_version"):
            enriched[k] = copy.deepcopy(v)

    # Inspect abstention_reason keys if present
    abst = parsed.get("abstention_reason")
    if isinstance(abst, dict):
        for k in abst:
            if k not in ("code", "text"):
                findings.append(
                    {
                        "code": ReasonCode.UNKNOWN_KEY.value,
                        "path": _format_path(
                            ["abstention_reason", sanitize_unknown_key(str(k))],
                            allow_banned_proc=banned_procs,
                        ),
                        "detail": "Unknown key in abstention_reason object.",
                    }
                )

    # Checks #5, #6, #7 over ops[]
    ops = parsed.get("ops")
    if isinstance(ops, list):
        for op_idx, op in enumerate(ops):
            if not isinstance(op, dict):
                continue
            op_prefix = ["ops", str(op_idx)]

            # Check #5 on op root
            for forbidden in ("script", "if"):
                if forbidden in op:
                    findings.append(
                        {
                            "code": ReasonCode.SCRIPT_OR_CONDITION.value,
                            "path": _format_path([*op_prefix, forbidden], allow_banned_proc=banned_procs),
                            "detail": "Script or condition key is forbidden by allowlist-1.0.0.",
                        }
                    )

            op_kind = op.get("op")
            allowed_op_keys = (
                {"op", "pipeline", "pointer"}
                if op_kind == "delete"
                else {"op", "pipeline", "pointer", "processor"}
            )
            for k in op:
                if k in ("script", "if"):
                    continue
                if k not in allowed_op_keys:
                    findings.append(
                        {
                            "code": ReasonCode.UNKNOWN_KEY.value,
                            "path": _format_path(
                                [*op_prefix, sanitize_unknown_key(str(k))],
                                allow_banned_proc=banned_procs,
                            ),
                            "detail": "Unknown or disallowed key in patch op object.",
                        }
                    )

            proc = op.get("processor")
            if not isinstance(proc, dict):
                continue

            for ptype, pparams in proc.items():
                ptype_s = str(ptype)
                # Check #5: script processor key
                if ptype_s == "script":
                    findings.append(
                        {
                            "code": ReasonCode.SCRIPT_OR_CONDITION.value,
                            "path": _format_path(
                                [*op_prefix, "processor", "script"],
                                allow_banned_proc=banned_procs,
                            ),
                            "detail": "Script processor is forbidden by allowlist-1.0.0.",
                        }
                    )
                    continue

                # Check #5: `if` or `script` parameter inside any processor (even banned ones!)
                safe_ptype = (
                    ptype_s
                    if (ptype_s in allowed_processors or ptype_s in banned_procs)
                    else sanitize_unknown_key(ptype_s)
                )
                if isinstance(pparams, dict):
                    if "if" in pparams:
                        findings.append(
                            {
                                "code": ReasonCode.SCRIPT_OR_CONDITION.value,
                                "path": _format_path(
                                    [*op_prefix, "processor", safe_ptype, "if"],
                                    allow_banned_proc=banned_procs,
                                ),
                                "detail": "Condition parameter 'if' is forbidden; preserved automatically on replace.",
                            }
                        )
                    if "script" in pparams:
                        findings.append(
                            {
                                "code": ReasonCode.SCRIPT_OR_CONDITION.value,
                                "path": _format_path(
                                    [*op_prefix, "processor", safe_ptype, "script"],
                                    allow_banned_proc=banned_procs,
                                ),
                                "detail": "Parameter 'script' is forbidden by allowlist-1.0.0.",
                            }
                        )
                    for pk, pv in pparams.items():
                        if pk not in ("if", "script") and isinstance(pv, (dict, list)):
                            _scan_nested_script_or_if(
                                pv,
                                [
                                    *op_prefix,
                                    "processor",
                                    safe_ptype,
                                    (
                                        str(pk)
                                        if (
                                            ptype_s in allowed_processors
                                            and str(pk) in allowed_processors[ptype_s]["parameters"]
                                        )
                                        else sanitize_unknown_key(str(pk))
                                    ),
                                ],
                                findings,
                                banned_procs=banned_procs,
                            )

                # Check #6: processor_not_allowed
                if ptype_s not in allowed_processors:
                    findings.append(
                        {
                            "code": ReasonCode.PROCESSOR_NOT_ALLOWED.value,
                            "path": _format_path(
                                [*op_prefix, "processor", safe_ptype],
                                allow_banned_proc=banned_procs,
                            ),
                            "detail": "Processor type is not in allowlist-1.0.0.",
                        }
                    )
                    continue

                # Check #7: unknown_key inside allowed processor parameters
                if isinstance(pparams, dict):
                    allowed_param_defs: dict[str, Any] = allowed_processors[ptype_s]["parameters"]
                    for pk in pparams:
                        pk_s = str(pk)
                        if pk_s in ("if", "script"):
                            continue
                        if pk_s not in allowed_param_defs:
                            findings.append(
                                {
                                    "code": ReasonCode.UNKNOWN_KEY.value,
                                    "path": _format_path(
                                        [
                                            *op_prefix,
                                            "processor",
                                            ptype_s,
                                            sanitize_unknown_key(pk_s),
                                        ],
                                        allow_banned_proc=banned_procs,
                                    ),
                                    "detail": "Disallowed or unknown processor parameter key.",
                                }
                            )

    # Check #8: schema_violation (full Draft 2020-12 PatchProposal v1 + ASCII field_name policy)
    has_5_to_7 = any(
        f["code"]
        in (
            ReasonCode.SCRIPT_OR_CONDITION.value,
            ReasonCode.PROCESSOR_NOT_ALLOWED.value,
            ReasonCode.UNKNOWN_KEY.value,
        )
        for f in findings
    )
    if not has_5_to_7:
        validator = Draft202012Validator(
            schemas.get_schema("PatchProposal v1"),
            format_checker=build_rfc3339_format_checker(),
        )
        schema_errors = sorted(
            validator.iter_errors(enriched),
            key=lambda e: ([str(p) for p in e.absolute_path], e.validator),
        )
        for err in schema_errors:
            segs = [str(p) for p in err.absolute_path]
            findings.append(
                {
                    "code": ReasonCode.SCHEMA_VIOLATION.value,
                    "path": _format_path(segs, allow_banned_proc=banned_procs),
                    "detail": f"PatchProposal v1 schema constraint violated ({err.validator}).",
                }
            )

    # Explicit ASCII field_name & grok.pattern_definitions key checks (#8)
    if isinstance(ops, list):
        for op_idx, op in enumerate(ops):
            if not isinstance(op, dict):
                continue
            proc = op.get("processor")
            if not isinstance(proc, dict):
                continue
            for ptype, pparams in proc.items():
                ptype_s = str(ptype)
                if ptype_s not in allowed_processors or not isinstance(pparams, dict):
                    continue
                param_defs = allowed_processors[ptype_s]["parameters"]
                for pk, pv in pparams.items():
                    if pk not in param_defs:
                        continue
                    ptype_spec = param_defs[pk].get("type")
                    if ptype_spec == "field_name":
                        if not isinstance(pv, str) or _FIELD_NAME_RE.fullmatch(pv) is None:
                            findings.append(
                                {
                                    "code": ReasonCode.SCHEMA_VIOLATION.value,
                                    "path": _format_path(
                                        ["ops", str(op_idx), "processor", ptype_s, str(pk)],
                                        allow_banned_proc=banned_procs,
                                    ),
                                    "detail": "Field name must match ASCII policy ^[a-zA-Z0-9_.-]{1,128}$.",
                                }
                            )
                    elif ptype_spec == "array<field_name>" and isinstance(pv, list):
                        for f_idx, fname in enumerate(pv):
                            if not isinstance(fname, str) or _FIELD_NAME_RE.fullmatch(fname) is None:
                                findings.append(
                                    {
                                        "code": ReasonCode.SCHEMA_VIOLATION.value,
                                        "path": _format_path(
                                            [
                                                "ops",
                                                str(op_idx),
                                                "processor",
                                                ptype_s,
                                                str(pk),
                                                str(f_idx),
                                            ],
                                            allow_banned_proc=banned_procs,
                                        ),
                                        "detail": "Field name entry must match ASCII policy ^[a-zA-Z0-9_.-]{1,128}$.",
                                    }
                                )
                    if ptype_s == "grok" and pk == "pattern_definitions" and isinstance(pv, dict):
                        for def_k in pv:
                            if not isinstance(def_k, str) or _GROK_DEF_KEY_RE.fullmatch(def_k) is None:
                                findings.append(
                                    {
                                        "code": ReasonCode.SCHEMA_VIOLATION.value,
                                        "path": _format_path(
                                            [
                                                "ops",
                                                str(op_idx),
                                                "processor",
                                                "grok",
                                                "pattern_definitions",
                                                sanitize_unknown_key(str(def_k)),
                                            ],
                                            allow_banned_proc=banned_procs,
                                        ),
                                        "detail": "Grok pattern_definitions key must match ^[A-Z0-9_]{1,64}$.",
                                    }
                                )

    # Check #9: static redos_risk (regex patterns, grok definitions & separators)
    if isinstance(ops, list):
        for op_idx, op in enumerate(ops):
            if not isinstance(op, dict):
                continue
            proc = op.get("processor")
            if not isinstance(proc, dict):
                continue
            for ptype, pparams in proc.items():
                ptype_s = str(ptype)
                if not isinstance(pparams, dict):
                    continue

                if ptype_s == "grok":
                    raw_defs = pparams.get("pattern_definitions")
                    pdefs: dict[str, str] = (
                        {str(k): str(v) for k, v in raw_defs.items() if isinstance(v, str)}
                        if isinstance(raw_defs, dict)
                        else {}
                    )
                    for def_k, def_v in pdefs.items():
                        expanded_def, def_err = _check_grok_definitions_and_expand(def_v, pdefs)
                        if def_err is not None:
                            findings.append(
                                {
                                    "code": ReasonCode.REDOS_RISK.value,
                                    "path": _format_path(
                                        [
                                            "ops",
                                            str(op_idx),
                                            "processor",
                                            "grok",
                                            "pattern_definitions",
                                            sanitize_unknown_key(def_k),
                                        ],
                                        allow_banned_proc=banned_procs,
                                    ),
                                    "detail": "Grok pattern_definitions failed static cycle or depth check.",
                                }
                            )
                            continue
                        if _count_paren_depth(def_v) >= 8:
                            findings.append(
                                {
                                    "code": ReasonCode.REDOS_RISK.value,
                                    "path": _format_path(
                                        [
                                            "ops",
                                            str(op_idx),
                                            "processor",
                                            "grok",
                                            "pattern_definitions",
                                            sanitize_unknown_key(def_k),
                                        ],
                                        allow_banned_proc=banned_procs,
                                    ),
                                    "detail": "Grok pattern definition exceeds regex group nesting limit.",
                                }
                            )
                            continue
                        if expanded_def is not None:
                            r_err = _check_static_regex(expanded_def, check_depth=False)
                            if r_err is not None:
                                findings.append(
                                    {
                                        "code": ReasonCode.REDOS_RISK.value,
                                        "path": _format_path(
                                            [
                                                "ops",
                                                str(op_idx),
                                                "processor",
                                                "grok",
                                                "pattern_definitions",
                                                sanitize_unknown_key(def_k),
                                            ],
                                            allow_banned_proc=banned_procs,
                                        ),
                                        "detail": f"Static regex ReDoS check failed ({r_err}).",
                                    }
                                )

                    patterns = pparams.get("patterns")
                    if isinstance(patterns, list):
                        for pat_idx, pat in enumerate(patterns):
                            if not isinstance(pat, str):
                                continue
                            if _count_paren_depth(pat) >= 8:
                                findings.append(
                                    {
                                        "code": ReasonCode.REDOS_RISK.value,
                                        "path": _format_path(
                                            [
                                                "ops",
                                                str(op_idx),
                                                "processor",
                                                "grok",
                                                "patterns",
                                                str(pat_idx),
                                            ],
                                            allow_banned_proc=banned_procs,
                                        ),
                                        "detail": "Static regex ReDoS check failed (group_nesting_depth_ge_8).",
                                    }
                                )
                                continue
                            expanded_pat, exp_err = _check_grok_definitions_and_expand(pat, pdefs)
                            if exp_err is not None:
                                findings.append(
                                    {
                                        "code": ReasonCode.REDOS_RISK.value,
                                        "path": _format_path(
                                            [
                                                "ops",
                                                str(op_idx),
                                                "processor",
                                                "grok",
                                                "patterns",
                                                str(pat_idx),
                                            ],
                                            allow_banned_proc=banned_procs,
                                        ),
                                        "detail": f"Static regex ReDoS check failed ({exp_err}).",
                                    }
                                )
                                continue
                            if expanded_pat is not None:
                                r_err = _check_static_regex(expanded_pat, check_depth=False)
                                if r_err is not None:
                                    findings.append(
                                        {
                                            "code": ReasonCode.REDOS_RISK.value,
                                            "path": _format_path(
                                                [
                                                    "ops",
                                                    str(op_idx),
                                                    "processor",
                                                    "grok",
                                                    "patterns",
                                                    str(pat_idx),
                                                ],
                                                allow_banned_proc=banned_procs,
                                            ),
                                            "detail": f"Static regex ReDoS check failed ({r_err}).",
                                        }
                                    )

                elif ptype_s == "gsub":
                    gpat = pparams.get("pattern")
                    if isinstance(gpat, str):
                        r_err = _check_static_regex(gpat, check_depth=True)
                        if r_err is not None:
                            findings.append(
                                {
                                    "code": ReasonCode.REDOS_RISK.value,
                                    "path": _format_path(
                                        ["ops", str(op_idx), "processor", "gsub", "pattern"],
                                        allow_banned_proc=banned_procs,
                                    ),
                                    "detail": f"Static regex ReDoS check failed ({r_err}).",
                                }
                            )

                elif ptype_s == "kv":
                    for sep_key in ("field_split", "value_split"):
                        sep_val = pparams.get(sep_key)
                        if isinstance(sep_val, str) and not _check_separator_safe(sep_val):
                            findings.append(
                                {
                                    "code": ReasonCode.REDOS_RISK.value,
                                    "path": _format_path(
                                        ["ops", str(op_idx), "processor", "kv", sep_key],
                                        allow_banned_proc=banned_procs,
                                    ),
                                    "detail": "Separator must be a plain literal or single character class.",
                                }
                            )

                elif ptype_s == "split":
                    sep_val = pparams.get("separator")
                    if isinstance(sep_val, str) and not _check_separator_safe(sep_val):
                        findings.append(
                            {
                                "code": ReasonCode.REDOS_RISK.value,
                                "path": _format_path(
                                    ["ops", str(op_idx), "processor", "split", "separator"],
                                    allow_banned_proc=banned_procs,
                                ),
                                "detail": "Separator must be a plain literal or single character class.",
                            }
                        )

    # Check #10: bad_pointer (pipeline membership, syntax, bounds, uniqueness, descending order)
    if isinstance(ops, list) and kind == "patch":
        seen_targets: set[tuple[str, str]] = set()
        per_pipeline_ops: dict[str, list[tuple[int, str, int]]] = {}

        for op_idx, op in enumerate(ops):
            if not isinstance(op, dict):
                continue
            pname = op.get("pipeline")
            ptr = op.get("pointer")
            op_kind = str(op.get("op", ""))

            if not isinstance(pname, str) or pname not in base_pipelines:
                findings.append(
                    {
                        "code": ReasonCode.BAD_POINTER.value,
                        "path": _format_path(["ops", str(op_idx), "pipeline"], allow_banned_proc=banned_procs),
                        "detail": "Target pipeline is not present in base_pipelines.",
                    }
                )
                continue

            if not isinstance(ptr, str) or _POINTER_RE.fullmatch(ptr) is None:
                findings.append(
                    {
                        "code": ReasonCode.BAD_POINTER.value,
                        "path": _format_path(["ops", str(op_idx), "pointer"], allow_banned_proc=banned_procs),
                        "detail": "Pointer must match ^/processors/(0|[1-9][0-9]{0,3})$.",
                    }
                )
                continue

            idx = int(ptr.rsplit("/", 1)[-1])
            base_procs = base_pipelines[pname].get("processors", [])
            n_procs = len(base_procs) if isinstance(base_procs, list) else 0

            if op_kind == "insert":
                in_bounds = 0 <= idx <= n_procs
            elif op_kind in ("replace", "delete"):
                in_bounds = 0 <= idx < n_procs
            else:
                in_bounds = True

            if not in_bounds:
                findings.append(
                    {
                        "code": ReasonCode.BAD_POINTER.value,
                        "path": _format_path(["ops", str(op_idx), "pointer"], allow_banned_proc=banned_procs),
                        "detail": "Processor pointer index is out of bounds for target pipeline.",
                    }
                )
                continue

            target_key = (pname, ptr)
            if target_key in seen_targets:
                findings.append(
                    {
                        "code": ReasonCode.BAD_POINTER.value,
                        "path": _format_path(["ops", str(op_idx), "pointer"], allow_banned_proc=banned_procs),
                        "detail": "Duplicate patch op targeting the same (pipeline, pointer).",
                    }
                )
                continue
            seen_targets.add(target_key)
            per_pipeline_ops.setdefault(pname, []).append((op_idx, op_kind, idx))

        # Strictly descending multi-op index ordering when insert or delete is present
        for _pname, pipe_entries in per_pipeline_ops.items():
            if len(pipe_entries) > 1 and any(
                entry_op in ("insert", "delete") for _, entry_op, _ in pipe_entries
            ):
                for pos in range(1, len(pipe_entries)):
                    prev_idx = pipe_entries[pos - 1][2]
                    cur_op_idx, _, cur_idx = pipe_entries[pos]
                    if cur_idx >= prev_idx:
                        findings.append(
                            {
                                "code": ReasonCode.BAD_POINTER.value,
                                "path": _format_path(
                                    ["ops", str(cur_op_idx), "pointer"],
                                    allow_banned_proc=banned_procs,
                                ),
                                "detail": (
                                    "Multi-op patch with insert/delete on same pipeline must "
                                    "order pointers strictly descending."
                                ),
                            }
                        )

    if findings:
        return _reject(findings)

    # All 10 checks passed — persist validated PatchProposal v1 to CAS
    schemas.validate("PatchProposal v1", enriched)
    proposal_sha256 = cas.put_json(enriched)

    if enriched["kind"] == "abstain":
        return C5LintResult(
            ok=True,
            proposal=enriched,
            proposal_sha256=proposal_sha256,
            candidate_pipelines=None,
            candidate_sha256=None,
            rejection=None,
            rejection_sha256=None,
            retry_feedback=[],
        )

    # Apply ops to deep-copied pipelines preserving read-only metadata on `replace`
    candidate_pipelines: dict[str, dict[str, Any]] = copy.deepcopy(base_pipelines)
    ops_by_pipeline: dict[str, list[dict[str, Any]]] = {}
    for op in enriched["ops"]:
        ops_by_pipeline.setdefault(str(op["pipeline"]), []).append(op)

    for pname, pipe_ops in ops_by_pipeline.items():
        candidate_pipelines[pname] = apply_patch_preserving_metadata(
            candidate_pipelines[pname],
            pipe_ops,
        )

    primary_pipeline_name = str(enriched["ops"][0]["pipeline"])
    cleaned_primary = strip_es_pipeline_timestamps(candidate_pipelines[primary_pipeline_name])
    candidate_sha256 = cas.put_json(cleaned_primary)
    # Sanity assert: digest matches canonical timestamp-stripped candidate JSON
    expected_sha = sha256_prefixed(canonical_json_bytes(cleaned_primary))
    if candidate_sha256 != expected_sha:  # pragma: no cover
        raise WorkbenchError(
            ReasonCode.REFUSE_RUN,
            "Candidate pipeline CAS digest mismatch",
            http_status=503,
        )

    return C5LintResult(
        ok=True,
        proposal=enriched,
        proposal_sha256=proposal_sha256,
        candidate_pipelines=candidate_pipelines,
        candidate_sha256=candidate_sha256,
        rejection=None,
        rejection_sha256=None,
        retry_feedback=[],
    )


__all__ = [
    "PRESERVED_METADATA_KEYS",
    "PRODUCER_TO_REPAIRER",
    "C5LintResult",
    "apply_patch_preserving_metadata",
    "lint_raw_reply",
    "sanitize_unknown_key",
]
