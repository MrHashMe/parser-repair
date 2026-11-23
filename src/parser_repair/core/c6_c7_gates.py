"""Layer 2 deterministic replay sandbox & candidate acceptance gates G1–G6 (C6/C7).

Executes strictly read-only and G5-simulated operations through `ESReadClient`
(`eval-es` for C6 candidate evaluation; `sandbox-es` read-only for C7 post-release
verification). Never writes to `sandbox-es` and never accesses `ROLE_C9` or
`write_pipeline_c9_only` (enforced by ADR-020 AST gate).
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import math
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
_ISO_DATE_ONLY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_ES_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "byte": (-128, 127),
    "short": (-32768, 32767),
    "integer": (-2147483648, 2147483647),
    "long": (-9223372036854775808, 9223372036854775807),
}
_SYSLOG_TS_RE = re.compile(
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}(?:\s+\d{4})?\s+\d{2}:\d{2}:\d{2}\b"
)
_GROK_TOKEN_RE = re.compile(
    r"%\{(?P<macro>[A-Z0-9_]+)(?::(?P<field>[a-zA-Z0-9_.-]+)(?::(?P<ctype>[a-z]+))?)?\}"
)
_ONIG_NAMED_GROUP_RE = re.compile(r"\(\?<([a-zA-Z0-9_.-]+)>")

_GROK_MACROS: dict[str, str] = {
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


class CaseBundleLike(Protocol):
    """Structural protocol matching frozen `c2_store.CaseBundle` without same-layer imports."""

    @property
    def case_id(self) -> str: ...
    @property
    def stream(self) -> str: ...
    @property
    def base_pipeline(self) -> str: ...
    @property
    def base_sha256(self) -> str: ...
    @property
    def incident_sha256(self) -> str: ...
    @property
    def created_at(self) -> str: ...
    @property
    def index_name(self) -> str: ...
    @property
    def index_mapping(self) -> dict[str, Any]: ...
    @property
    def sigma_rules_path(self) -> str: ...
    @property
    def oracle_sha256(self) -> str: ...
    @property
    def oracle(self) -> dict[str, Any]: ...
    @property
    def shown_failing(self) -> list[dict[str, Any]]: ...
    @property
    def shown_passing(self) -> list[dict[str, Any]]: ...
    @property
    def heldout_lines(self) -> list[dict[str, Any]]: ...
    @property
    def old_events(self) -> list[dict[str, Any]]: ...
    @property
    def seeded_variants_used(self) -> bool: ...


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
    """Compute canonical SHA-256 digest binding allowlist, reply/proposal schemas, locks, and prompt."""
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
    """Generate all 8 deterministic 8,192-byte ReDoS probe strings matching `allowlist-1.0.0.json`."""
    ascii_line = case_failing_line.encode("ascii", errors="ignore").decode("ascii").strip()
    if len(ascii_line) < 8:
        ascii_line = (
            "Nov 20 2026 10:15:01 asa-fw-01 %FTD-6-302013: "
            "Built outbound TCP connection 401201 for inside:192.0.2.1/51234 to outside:198.51.100.1/443"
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


MAX_EXPANDED_GROK_CHARS: int = 8192
MAX_GROK_EXPANSIONS: int = 512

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
            if nxt in ("d", "D", "w", "W", "s", "S", "b", "B", "A", "Z", "x", "u", "k", "g") or nxt.isdigit():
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
    """Synthesize targeted 8,192-byte witness probes from literal/class chars repeated in `pattern`."""
    prefix = _extract_leading_literal_prefix(pattern)
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(ch: str) -> None:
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
    """Expand Grok macro references to a Python-compilable regex string (or None on cycle/oversize)."""
    macros = dict(_GROK_MACROS)
    if pattern_definitions:
        for k, v in pattern_definitions.items():
            macros[str(k)] = str(v)

    group_idx = 0
    expansion_calls = 0
    total_work_chars = len(pattern)

    def _expand(expr: str, stack: tuple[str, ...]) -> str:
        nonlocal group_idx, expansion_calls, total_work_chars
        if len(stack) > 8:
            raise ValueError("grok_depth_exceeded")
        if len(expr) > MAX_EXPANDED_GROK_CHARS:
            raise ValueError("grok_expansion_oversize")

        def _sub_token(match: re.Match[str]) -> str:
            nonlocal group_idx, expansion_calls, total_work_chars
            expansion_calls += 1
            if expansion_calls > MAX_GROK_EXPANSIONS:
                raise ValueError("grok_expansion_oversize")
            mname = match.group("macro")
            fname = match.group("field")
            if mname in stack:
                raise ValueError("grok_cycle")
            # Match C5 behavior: expand unknown vendor macros to (?:\S+) so trailing
            # regex payloads (e.g. %{COMMONAPACHELOG}(a+){1,50}$) are still probed!
            inner = r"\S+" if mname not in macros else _expand(macros[mname], (*stack, mname))
            if fname:
                gname = f"__g{group_idx}"
                group_idx += 1
                wrapped = f"(?P<{gname}>{inner})"
            else:
                wrapped = f"(?:{inner})"
            total_work_chars += len(wrapped)
            if total_work_chars > MAX_EXPANDED_GROK_CHARS * 2:
                raise ValueError("grok_expansion_oversize")
            return wrapped

        expanded = _GROK_TOKEN_RE.sub(_sub_token, expr)
        if len(expanded) > MAX_EXPANDED_GROK_CHARS:
            raise ValueError("grok_expansion_oversize")

        def _sub_onig(_match: re.Match[str]) -> str:
            nonlocal group_idx
            gname = f"__g{group_idx}"
            group_idx += 1
            return f"(?P<{gname}>"

        final_expr = _ONIG_NAMED_GROUP_RE.sub(_sub_onig, expanded)
        if len(final_expr) > MAX_EXPANDED_GROK_CHARS:
            raise ValueError("grok_expansion_oversize")
        return final_expr

    try:
        return _expand(pattern, ())
    except ValueError:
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


def _flatten_leaf_fields(doc: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """Flatten nested ECS JSON document into dotted leaf field paths (ignoring `_ingest` only)."""
    out: dict[str, Any] = {}
    for key, val in doc.items():
        ks = str(key)
        if not prefix and (ks == "_ingest" or ks.startswith("_ingest.")):
            continue
        full = f"{prefix}.{ks}" if prefix else ks
        if isinstance(val, dict) and len(val) > 0:
            out.update(_flatten_leaf_fields(val, full))
        else:
            out[full] = val
    return out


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


def _lookup_mapping_field(
    mapping: dict[str, Any],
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


def _is_valid_iso_date_str(raw: str) -> bool:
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


def _validate_es_mapping_type(val: Any, es_type: str, field_path: str = "") -> bool:
    """Check whether a leaf value conforms to a declared Elasticsearch mapping type."""
    if val is None:
        return True
    if isinstance(val, list):
        return all(_validate_es_mapping_type(item, es_type, field_path) for item in val)
    if es_type == "ip":
        if not isinstance(val, str):
            return False
        try:
            ipaddress.ip_address(val)
        except ValueError:
            return False
        return True
    if es_type in _ES_INT_BOUNDS:
        if isinstance(val, bool) or not isinstance(val, int):
            return False
        lo, hi = _ES_INT_BOUNDS[es_type]
        if not (lo <= val <= hi):
            return False
        return not (field_path == "port" or field_path.endswith(".port")) or (0 <= val <= 65535)
    if es_type in ("float", "double", "half_float", "scaled_float"):
        return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)
    if es_type == "boolean":
        return isinstance(val, bool)
    if es_type in ("keyword", "text", "wildcard"):
        return isinstance(val, str)
    if es_type == "date":
        if isinstance(val, int) and not isinstance(val, bool):
            lo, hi = _ES_INT_BOUNDS["long"]
            return lo <= val <= hi
        return isinstance(val, str) and _is_valid_iso_date_str(val)
    if es_type in ("object", "nested", "flattened"):
        return isinstance(val, dict)
    return True


def _check_docs_against_mapping(
    sim_docs: list[dict[str, Any]],
    index_mapping: dict[str, Any],
) -> tuple[int, int]:
    """Validate simulated output docs against declared field definitions in `index_mapping`."""
    has_props = bool(index_mapping and isinstance(index_mapping.get("properties"), dict))
    undeclared = 0
    wrong_type = 0
    for entry in sim_docs:
        if "error" in entry:
            continue
        source = entry.get("doc", {}).get("_source", {})
        if not isinstance(source, dict):
            continue
        leaves = _flatten_leaf_fields(source)
        for field_path, val in leaves.items():
            if field_path == "_ingest" or field_path.startswith("_ingest."):
                continue
            if field_path.startswith("_"):
                undeclared += 1
                continue
            if not has_props:
                continue
            field_def, is_strict, scalar_conflict = _lookup_mapping_field(index_mapping, field_path)
            if scalar_conflict is not None:
                wrong_type += 1
                continue
            if field_def is None:
                if is_strict:
                    undeclared += 1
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
                continue
            if isinstance(es_type, str) and not _validate_es_mapping_type(val, es_type, field_path):
                wrong_type += 1
    return (undeclared, wrong_type)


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
                    elif fk in ("source.port", "destination.port") and isinstance(fv, int) and fv >= 1024:
                        literals.add(str(fv))

    # Any field value that varies across shown_failing lines is an instance literal, not a constant schema token
    for fk, val_set in values_by_field.items():
        if fk in ("event.code", "event.action", "event.outcome", "event.module", "network.transport"):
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
    """Iteratively strip outer whitespace, anchors, and redundant matching (...) / (?:...) groups."""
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
    expanded = _expand_broad_macro_expr(body, pdefs) if pdefs else _expand_broad_macro_expr(body, {})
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
        r"\[(?:\\s\\S|\\S\\s|\\d\\D|\\D\\d|\\w\\W|\\W\\w)\](?:\*[?+]?|\+[?+]?|\{\s*\d+\s*,\s*\d*\s*\}[?+]?)",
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

    Returns `{source_field: target_critical_field}` for every non-critical field that flows into `crit`.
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

    instance_literals = _collect_instance_literals(shown_failing)

    # Inspect proposed processors if proposal carries ops; fallback to full candidate processors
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
    else:
        for idx, proc in enumerate(candidate_pipeline.get("processors", [])):
            if isinstance(proc, dict) and len(proc) == 1:
                target_procs.append((f"/processors/{idx}", proc))

    # Build backward closure of rename / set.copy_from chains across full pipeline + proposed ops
    all_flow_procs: list[dict[str, Any]] = [
        p for p in candidate_pipeline.get("processors", []) if isinstance(p, dict)
    ] + [proc for _, proc in target_procs]
    crit_aliases = _collect_critical_field_aliases(all_flow_procs, crit)

    def _resolve_crit_target(field_name: str) -> str | None:
        if field_name in crit or any(field_name.startswith(f"{cf}.") for cf in crit):
            return field_name
        if field_name in crit_aliases:
            return crit_aliases[field_name]
        return None

    copied_literals: list[str] = []
    broadened_captures: list[str] = []
    seen_copied: set[str] = set()
    seen_broad: set[str] = set()

    def _record_copied(ptr: str, proc_type: str, param_name: str, lit: str) -> None:
        tag = f"{ptr}:{proc_type}.{param_name}:{lit}"
        if tag not in seen_copied:
            seen_copied.add(tag)
            copied_literals.append(tag)

    def _record_broad(ptr: str, proc_type: str, detail: str) -> None:
        tag = f"{ptr}:{proc_type}:{detail}"
        if tag not in seen_broad:
            seen_broad.add(tag)
            broadened_captures.append(tag)

    def _inspect_broad_proc(ptr: str, proc: dict[str, Any], *, aliased_only: bool = False) -> None:
        proc_type, raw_params = next(iter(proc.items()))
        if not isinstance(raw_params, dict):
            return
        if proc_type == "grok":
            raw_pdefs = raw_params.get("pattern_definitions")
            pdefs: dict[str, str] = (
                {str(dk): str(dv) for dk, dv in raw_pdefs.items() if isinstance(dv, str)}
                if isinstance(raw_pdefs, dict)
                else {}
            )
            broad_custom_macros: set[str] = {
                dk for dk, dv in pdefs.items() if _is_broad_capture_body(dv, pdefs)
            }

            for pat in raw_params.get("patterns", []) or []:
                if not isinstance(pat, str):
                    continue
                for m in _GROK_TOKEN_RE.finditer(pat):
                    macro = m.group("macro")
                    field_name = m.group("field")
                    if not field_name:
                        continue
                    crit_target = (
                        crit_aliases.get(field_name) if aliased_only else _resolve_crit_target(field_name)
                    )
                    if crit_target is not None and (
                        macro in ("GREEDYDATA", "DATA") or macro in broad_custom_macros
                    ):
                        suffix = (
                            f"{field_name}->{crit_target}"
                            if crit_target != field_name
                            else field_name
                        )
                        _record_broad(ptr, proc_type, f"{macro}:{suffix}")

                for field_name, cap_body in _iter_raw_named_captures(pat):
                    crit_target = (
                        crit_aliases.get(field_name) if aliased_only else _resolve_crit_target(field_name)
                    )
                    if crit_target is not None and _is_broad_capture_body(cap_body, pdefs):
                        suffix = (
                            f"{field_name}->{crit_target}"
                            if crit_target != field_name
                            else field_name
                        )
                        _record_broad(ptr, proc_type, f"wildcard:{suffix}")

        elif proc_type == "gsub":
            gfield = str(raw_params.get("field", ""))
            gpat = str(raw_params.get("pattern", "")).strip()
            crit_target = crit_aliases.get(gfield) if aliased_only else _resolve_crit_target(gfield)
            if crit_target is not None and _is_broad_capture_body(gpat):
                suffix = f"{gfield}->{crit_target}" if crit_target != gfield else gfield
                _record_broad(ptr, proc_type, f"wildcard_replace:{suffix}")

    for ptr, proc in target_procs:
        proc_type, raw_params = next(iter(proc.items()))
        if not isinstance(raw_params, dict):
            continue

        # 1. Check copied instance literals across proposed string parameters
        string_fields_to_check: list[tuple[str, str]] = []
        if proc_type == "grok":
            for p in raw_params.get("patterns", []) or []:
                if isinstance(p, str):
                    string_fields_to_check.append(("patterns", p))
            pdefs = raw_params.get("pattern_definitions")
            if isinstance(pdefs, dict):
                for dk, dv in pdefs.items():
                    if isinstance(dv, str):
                        string_fields_to_check.append((f"pattern_definitions.{dk}", dv))
        elif proc_type == "dissect":
            pat = raw_params.get("pattern")
            if isinstance(pat, str):
                string_fields_to_check.append(("pattern", pat))
        elif proc_type == "gsub":
            for k in ("pattern", "replacement"):
                v = raw_params.get(k)
                if isinstance(v, str):
                    string_fields_to_check.append((k, v))
        elif proc_type == "set":
            v = raw_params.get("value")
            if isinstance(v, (str, int)) and not isinstance(v, bool):
                string_fields_to_check.append(("value", str(v)))

        for param_name, text in string_fields_to_check:
            for lit in sorted(instance_literals):
                if _contains_literal_token(text, lit):
                    _record_copied(ptr, proc_type, param_name, lit)

        # 2. Check broadened wildcard captures on critical fields (direct or via rename chain)
        _inspect_broad_proc(ptr, proc, aliased_only=False)

    # Also catch proposals that insert `rename tmp -> crit` onto an existing pipeline's broad capture
    if crit_aliases:
        for idx, proc in enumerate(candidate_pipeline.get("processors", [])):
            if isinstance(proc, dict) and len(proc) == 1:
                _inspect_broad_proc(f"/processors/{idx}", proc, aliased_only=True)

    return (copied_literals, broadened_captures)


def _resolve_event_expected(
    ev: dict[str, Any],
    oracle: dict[str, Any],
) -> dict[str, Any] | None:
    """Resolve frozen expected output for an event from oracle map or event entry."""
    eid = str(ev.get("event_id", ""))
    expected_map = oracle.get("expected_by_event_id")
    if isinstance(expected_map, dict) and eid in expected_map and isinstance(expected_map[eid], dict):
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
    out_events: list[dict[str, Any]] = []
    err_count = 0
    for ev, sim_entry in zip(events, sim_docs, strict=False):
        eid = str(ev["event_id"])
        if "error" in sim_entry:
            err_count += 1
            err_obj = sim_entry["error"]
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
            source = sim_entry.get("doc", {}).get("_source", {})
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
    oracle = bundle.oracle if isinstance(bundle.oracle, dict) else {}
    raw_crit = oracle.get("critical_fields")
    critical_fields = (
        {str(f) for f in raw_crit if f}
        if isinstance(raw_crit, list) and len(raw_crit) > 0
        else set(_DEFAULT_CRITICAL_FIELDS)
    )

    # --- G1: Old Behaviour (approved legacy outputs unchanged; 0 old inputs fails closed) ---
    t_sim_start = time.perf_counter()
    old_events = list(bundle.old_events or [])
    old_events_checked = len(old_events)
    changed_count = 0
    old_sim_docs: list[dict[str, Any]] = []

    if old_events_checked > 0:
        old_docs = [{"_source": {"message": str(ev.get("message", ""))}} for ev in old_events]
        old_sim_resp = es_read.simulate("eval-es", candidate_pipeline, old_docs, verbose=False)
        old_sim_docs = list(old_sim_resp.get("docs", []))

        for idx, ev in enumerate(old_events):
            eid = str(ev["event_id"])
            sim_entry = old_sim_docs[idx] if idx < len(old_sim_docs) else {"error": {"type": "missing_doc"}}
            if "error" in sim_entry:
                changed_count += 1
                continue

            expected_old: dict[str, Any] | None = None
            if cached_old_outputs is not None and eid in cached_old_outputs:
                expected_old = cached_old_outputs[eid]
            else:
                expected_old = _resolve_event_expected(ev, oracle)

            if expected_old is None:
                changed_count += 1
                continue

            actual_old = sim_entry.get("doc", {}).get("_source", {})
            if canonical_json_bytes(actual_old) != canonical_json_bytes(expected_old):
                changed_count += 1

    g1_status: Literal["True", "False"] = (
        "True" if (old_events_checked >= 1 and changed_count == 0) else "False"
    )
    g1_obj: dict[str, Any] = {
        "status": g1_status,
        "old_events_checked": old_events_checked,
        "changed_count": changed_count,
    }

    # --- G2: Held-Out Meaning (anti-data-leakage scope split) ---
    inconclusive = False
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
        target_sim_resp = es_read.simulate("eval-es", candidate_pipeline, target_docs, verbose=False)
        target_sim_docs = list(target_sim_resp.get("docs", []))

    c6_sim_ms = round((time.perf_counter() - t_sim_start) * 1000.0, 3)

    missing_or_wrong_ref_fields = 0
    added_critical_fields = 0
    tp_fields = 0
    total_expected_fields = 0
    total_actual_fields = 0

    g4_expected_events: list[tuple[str, dict[str, Any]]] = []
    g4_actual_events: list[tuple[str, dict[str, Any]]] = []

    for idx, ev in enumerate(target_events):
        eid = str(ev["event_id"])
        sim_entry = target_sim_docs[idx] if idx < len(target_sim_docs) else {"error": {"type": "missing_doc"}}
        expected_doc = _resolve_event_expected(ev, oracle)

        if expected_doc is not None:
            g4_expected_events.append((eid, expected_doc))
        else:
            g4_expected_events.append((eid, {}))

        if "error" in sim_entry:
            g4_actual_events.append((eid, {}))
            if expected_doc is None:
                missing_or_wrong_ref_fields += 1
            else:
                exp_flat = _flatten_leaf_fields(expected_doc)
                total_expected_fields += len(exp_flat)
                missing_or_wrong_ref_fields += max(1, len(exp_flat))
            continue

        actual_doc = sim_entry.get("doc", {}).get("_source", {})
        if not isinstance(actual_doc, dict):
            actual_doc = {}
        g4_actual_events.append((eid, actual_doc))

        if not expected_doc:
            missing_or_wrong_ref_fields += 1
            continue

        exp_flat = _flatten_leaf_fields(expected_doc)
        if not exp_flat:
            missing_or_wrong_ref_fields += 1
            continue
        act_flat = _flatten_leaf_fields(actual_doc)
        total_expected_fields += len(exp_flat)
        total_actual_fields += len(act_flat)

        for fk, exp_val in exp_flat.items():
            if fk in act_flat and _json_value_equal(act_flat[fk], exp_val):
                tp_fields += 1
            else:
                missing_or_wrong_ref_fields += 1

        for ak in act_flat:
            if ak not in exp_flat:
                is_crit = ak in critical_fields or any(
                    ak.startswith(f"{cf}.") for cf in critical_fields
                )
                if is_crit:
                    added_critical_fields += 1

    if scope == "held_out" and distinct_heldout_count < 3:
        inconclusive = True
        g2_obj: dict[str, Any] = {
            "status": "Inconclusive",
            "distinct_heldout_count": distinct_heldout_count,
            "field_f1": None,
            "missing_or_wrong_ref_fields": missing_or_wrong_ref_fields,
            "added_critical_fields": added_critical_fields,
        }
    else:
        denom = total_expected_fields + total_actual_fields
        field_f1 = round((2.0 * tp_fields) / denom, 6) if denom > 0 else 0.0
        g2_pass = (
            len(target_events) >= 1
            and missing_or_wrong_ref_fields == 0
            and added_critical_fields == 0
            and field_f1 >= 0.95
        )
        g2_obj = {
            "status": "True" if g2_pass else "False",
            "distinct_heldout_count": distinct_heldout_count,
            "field_f1": field_f1,
            "missing_or_wrong_ref_fields": missing_or_wrong_ref_fields,
            "added_critical_fields": added_critical_fields,
        }

    # --- G3: Schema Consistency (Tier 3 deferred -> N/A) ---
    g3_obj: dict[str, Any] = {
        "status": "N/A",
        "deferred": True,
        "ocsf_version": "1.9.0",
        "class_uid": 4001,
    }

    # --- G4: Detection Decisions (event x rule parity via rsigma_runner) ---
    t_rsigma_start = time.perf_counter()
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
    c6_rsigma_ms = round((time.perf_counter() - t_rsigma_start) * 1000.0, 3)

    # --- G5: Pipeline & Fields + simulated ingest + post-call _count == 0 ---
    t_g5_start = time.perf_counter()
    g5_events = target_events + old_events
    g5_docs = [{"_source": {"message": str(ev.get("message", ""))}} for ev in g5_events]
    index_name = str(bundle.index_name or bundle.base_pipeline)

    sim_ingest = es_read.simulate_index_mapping(index_name, candidate_pipeline, g5_docs)
    dest_doc_count = int(es_read.count_index_docs(index_name))

    sim_ingest_docs = list(sim_ingest.get("docs", []))
    counted_pipe_errors = sum(1 for d in sim_ingest_docs if isinstance(d, dict) and "error" in d)
    es_pipe_errors = int(sim_ingest.get("pipeline_errors", 0))
    es_undeclared = int(sim_ingest.get("undeclared_fields", 0))
    es_wrong_type = int(sim_ingest.get("wrong_type_fields", 0))

    local_undeclared, local_wrong_type = _check_docs_against_mapping(
        sim_ingest_docs,
        bundle.index_mapping if isinstance(bundle.index_mapping, dict) else {},
    )

    pipeline_errors = max(counted_pipe_errors, es_pipe_errors)
    undeclared_fields = max(es_undeclared, local_undeclared)
    wrong_type_fields = max(es_wrong_type, local_wrong_type)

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
    c6_g5_ms = round((time.perf_counter() - t_g5_start) * 1000.0, 3)

    # --- G6: Static Overfit + Dynamic 8-String ReDoS Probe Bank (1.0 s subprocess kill) ---
    t_g6_start = time.perf_counter()
    copied_literals, broadened_captures = check_g6_static(
        proposal=proposal,
        candidate_pipeline=candidate_pipeline,
        shown_failing=list(bundle.shown_failing or []),
        critical_fields=critical_fields,
    )

    sample_failing_line = (
        str(bundle.shown_failing[0].get("message", ""))
        if bundle.shown_failing
        else ""
    )

    proposed_ops = proposal.get("ops", []) if isinstance(proposal, dict) else []
    proposed_procs = [
        op["processor"]
        for op in proposed_ops
        if isinstance(op, dict) and isinstance(op.get("processor"), dict)
    ]

    redos_ok = True
    if proposed_procs:
        # Check all proposed processors (including any proposed grok) AND all gsub/kv/split across pipeline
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
    c6_g6_ms = round((time.perf_counter() - t_g6_start) * 1000.0, 3)

    # --- Overall Acceptance Decision ---
    overall_pass = (
        g1_obj["status"] == "True"
        and g2_obj["status"] == "True"
        and g3_obj["status"] in ("True", "N/A")
        and g4_obj["status"] in ("True", "N/A")
        and g5_obj["status"] == "True"
        and g6_obj["status"] in ("True", "Flagged")
    )

    # --- Emit & Validate ReplayReport v1 ---
    old_replay_entries, old_errs = _build_replay_events(old_events, old_sim_docs)
    target_replay_entries, target_errs = _build_replay_events(target_events, target_sim_docs)
    all_replay_entries = old_replay_entries + target_replay_entries
    now_iso = utc_now_iso()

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

    # --- Emit & Validate GateReport v2 ---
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
            "g1": g1_obj,
            "g2": g2_obj,
            "g3": g3_obj,
            "g4": g4_obj,
            "g5": g5_obj,
            "g6": g6_obj,
        },
    }
    schemas.validate("GateReport v2", gate_report)
    gate_report_sha256 = cas.put_json(gate_report)

    # --- Emit & Validate EvidenceReceipt v1 (strictly on held_out + overall_pass) ---
    receipt: dict[str, Any] | None = None
    receipt_sha256: str | None = None
    if scope == "held_out" and overall_pass:
        env_sha = (
            environment_sha256
            if environment_sha256 is not None
            else resolve_environment_sha256(config)
        )
        bun_sha = (
            bundle_sha256
            if bundle_sha256 is not None
            else compute_bundle_sha256(config, schemas)
        )
        if method == "c4":
            def_model_sha, def_prompt_sha = _resolve_default_model_and_prompt_sha(config)
            rec_model_sha: str | None = model_sha256 if model_sha256 is not None else def_model_sha
            rec_prompt_sha: str | None = prompt_sha256 if prompt_sha256 is not None else def_prompt_sha
        else:
            rec_model_sha = None
            rec_prompt_sha = None

        receipt = {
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
        receipt_sha256 = cas.put_json(receipt)

    c6_total_ms = round((time.perf_counter() - t_total_start) * 1000.0, 3)

    return GateEvalResult(
        replay_report=replay_report,
        replay_report_sha256=replay_report_sha256,
        gate_report=gate_report,
        gate_report_sha256=gate_report_sha256,
        receipt=receipt,
        receipt_sha256=receipt_sha256,
        overall_pass=overall_pass,
        inconclusive=inconclusive,
        redos_timed_out=redos_timed_out,
        rsigma_is_mock=rsigma_is_mock,
        timings_ms={
            "c6_sim_ms": c6_sim_ms,
            "c6_g5_ms": c6_g5_ms,
            "c6_rsigma_ms": c6_rsigma_ms,
            "c6_g6_ms": c6_g6_ms,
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
