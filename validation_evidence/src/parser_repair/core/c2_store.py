"""C2 Store/Sample: quarantine, held-out isolation, and CaseBundle persistence (Layer 2).

Assigns raw 64-hex deterministic `event_id`s, strictly reserves `>= 3` distinct
failing lines into `heldout_lines` FIRST before filling `<= 5` `shown_failing`
across `>= 2` devices (with deterministic seeded variant generation when `< 4`
distinct real failing lines exist), and persists `CaseBundle v1` atomically to
`var/cases/<case_id>.json` so `heldout_lines`, `old_events`, and `oracle` stay
strictly isolated from `RepairCase v1` and `C4Request v1`.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import logging
import os
import random
import re
import tempfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from itertools import chain
from pathlib import Path
from typing import Any

from parser_repair.config import WorkbenchConfig
from parser_repair.core.cas import CASStore
from parser_repair.core.platform_io import durable_fsync
from parser_repair.core.schemas import (
    canonical_json_bytes,
    sha256_hex,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

_HEX64_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")
_IPV4_RE: re.Pattern[str] = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
)
_SYSLOG_YEAR_TS_RE: re.Pattern[str] = re.compile(
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\b"
)
_SYSLOG_SHORT_TS_RE: re.Pattern[str] = re.compile(
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"
)
_ISO8601_TS_RE: re.Pattern[str] = re.compile(
    r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\b"
)
_PORT_TOKEN_RE: re.Pattern[str] = re.compile(
    r"(?P<prefix>"
    r"(?:\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)[/:])"
    r"|(?:\][/:])"
    r"|(?:\b[A-Za-z0-9_.-]*port\"?\s*[=:]\s*[\"']?)"
    r")(?P<port>\d{4,5})\b(?!-\d{2}-\d{2}|/\d{2}/\d{2})",
    re.IGNORECASE,
)
_RFC5737_PREFIXES: tuple[str, ...] = ("192.0.2", "198.51.100", "203.0.113")

_MIN_HELDOUT_LINES: int = 3
_MAX_SHOWN_FAILING: int = 5
_MAX_SHOWN_PASSING: int = 5


@dataclass(frozen=True)
class CaseBundle:
    """Local `var/cases/<case_id>.json` storage isolating held-out lines and oracle."""

    schema: str
    case_id: str
    stream: str
    base_pipeline: str
    base_sha256: str
    incident_sha256: str
    created_at: str
    index_name: str
    index_mapping: dict[str, Any]
    sigma_rules_path: str
    oracle_sha256: str
    oracle: dict[str, Any]
    shown_failing: list[dict[str, Any]]
    shown_passing: list[dict[str, Any]]
    heldout_lines: list[dict[str, Any]]
    old_events: list[dict[str, Any]]
    seeded_variants_used: bool = False
    base_pipeline_body: dict[str, Any] | None = None
    slug: str | None = None
    family: str | None = None
    drift_kind: str | None = None
    expected_c4_outcome: str | None = None
    expected_b1_outcome: str | None = None
    expected_sigma_hits: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize into the canonical §3.1 `CaseBundle v1` JSON structure."""
        payload: dict[str, Any] = {
            "schema": self.schema,
            "case_id": self.case_id,
            "stream": self.stream,
            "base_pipeline": self.base_pipeline,
            "base_sha256": self.base_sha256,
            "incident_sha256": self.incident_sha256,
            "created_at": self.created_at,
            "index_name": self.index_name,
            "index_mapping": copy.deepcopy(self.index_mapping),
            "sigma_rules_path": self.sigma_rules_path,
            "oracle_sha256": self.oracle_sha256,
            "oracle": copy.deepcopy(self.oracle),
            "shown_failing": copy.deepcopy(self.shown_failing),
            "shown_passing": copy.deepcopy(self.shown_passing),
            "heldout_lines": copy.deepcopy(self.heldout_lines),
            "old_events": copy.deepcopy(self.old_events),
            "seeded_variants_used": bool(self.seeded_variants_used),
        }
        if self.base_pipeline_body is not None:
            payload["base_pipeline_body"] = copy.deepcopy(self.base_pipeline_body)
        if self.slug is not None:
            payload["slug"] = self.slug
        if self.family is not None:
            payload["family"] = self.family
        if self.drift_kind is not None:
            payload["drift_kind"] = self.drift_kind
        if self.expected_c4_outcome is not None:
            payload["expected_c4_outcome"] = self.expected_c4_outcome
        if self.expected_b1_outcome is not None:
            payload["expected_b1_outcome"] = self.expected_b1_outcome
        if self.expected_sigma_hits is not None:
            payload["expected_sigma_hits"] = list(self.expected_sigma_hits)
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CaseBundle:
        """Deserialize a `CaseBundle` JSON dict from disk."""
        required_keys = (
            "schema",
            "case_id",
            "stream",
            "base_pipeline",
            "base_sha256",
            "incident_sha256",
            "created_at",
            "index_name",
            "index_mapping",
            "sigma_rules_path",
            "oracle_sha256",
            "oracle",
            "shown_failing",
            "shown_passing",
            "heldout_lines",
            "old_events",
        )
        missing = [k for k in required_keys if k not in data]
        if missing:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                f"CaseBundle missing required keys: {', '.join(missing)}",
                http_status=422,
            )
        raw_hits = data.get("expected_sigma_hits")
        return cls(
            schema=str(data["schema"]),
            case_id=str(data["case_id"]),
            stream=str(data["stream"]),
            base_pipeline=str(data["base_pipeline"]),
            base_sha256=str(data["base_sha256"]),
            incident_sha256=str(data["incident_sha256"]),
            created_at=str(data["created_at"]),
            index_name=str(data["index_name"]),
            index_mapping=copy.deepcopy(dict(data["index_mapping"])),
            sigma_rules_path=str(data["sigma_rules_path"]),
            oracle_sha256=str(data["oracle_sha256"]),
            oracle=copy.deepcopy(dict(data["oracle"])),
            shown_failing=copy.deepcopy(list(data["shown_failing"])),
            shown_passing=copy.deepcopy(list(data["shown_passing"])),
            heldout_lines=copy.deepcopy(list(data["heldout_lines"])),
            old_events=copy.deepcopy(list(data["old_events"])),
            seeded_variants_used=bool(data.get("seeded_variants_used", False)),
            base_pipeline_body=(
                copy.deepcopy(data["base_pipeline_body"])
                if isinstance(data.get("base_pipeline_body"), dict)
                else None
            ),
            slug=None if data.get("slug") is None else str(data["slug"]),
            family=None if data.get("family") is None else str(data["family"]),
            drift_kind=None if data.get("drift_kind") is None else str(data["drift_kind"]),
            expected_c4_outcome=(
                None
                if data.get("expected_c4_outcome") is None
                else str(data["expected_c4_outcome"])
            ),
            expected_b1_outcome=(
                None
                if data.get("expected_b1_outcome") is None
                else str(data["expected_b1_outcome"])
            ),
            expected_sigma_hits=(
                [str(h) for h in raw_hits] if isinstance(raw_hits, list) else None
            ),
        )


def compute_event_id(source_file_sha256: str, line_number: int) -> str:
    """Compute canonical 64-hex `event_id` from source SHA-256 and line number."""
    if line_number < 0:
        raise ValueError(f"line_number must be non-negative: {line_number}")
    return sha256_hex(f"{source_file_sha256}:{line_number}".encode())


def _normalize_event_record(
    event: dict[str, Any],
    expected_by_id: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Normalize an incoming event dict with deterministic 64-hex `event_id` and expected map."""
    raw_msg = str(event.get("message", ""))
    raw_eid = str(event.get("event_id", ""))
    event_id = (
        raw_eid
        if _HEX64_RE.fullmatch(raw_eid) is not None
        else sha256_hex(raw_msg.encode("utf-8"))
    )
    device = str(event.get("device") or "unknown-device")
    # C1 and the gates use the frozen oracle first, even for an empty expected document.
    expected_raw = expected_by_id.get(event_id, event.get("expected"))
    expected = copy.deepcopy(expected_raw) if isinstance(expected_raw, dict) else {}
    return {
        "event_id": event_id,
        "device": device,
        "message": raw_msg,
        "expected": expected,
    }


def _event_keys(events: Sequence[dict[str, Any]]) -> tuple[set[str], set[str]]:
    """The same raw line can occur at different source positions with different IDs."""
    return (
        {str(event.get("event_id", "")) for event in events},
        {str(event.get("message", "")) for event in events},
    )


def _verify_message_answers(
    events: Iterable[dict[str, Any]], expected_by_id: dict[str, Any],
) -> None:
    """A parser cannot give one raw message two distinct expected documents."""
    answers: dict[str, bytes] = {}
    for event in events:
        eid = str(event.get("event_id", ""))
        expected = expected_by_id.get(eid, event.get("expected"))
        # Normalization represents a missing expectation by {}. An explicit oracle
        # entry is authoritative even when its expected document is empty.
        if not isinstance(expected, dict) or (not expected and eid not in expected_by_id):
            continue
        message = str(event.get("message", ""))
        answer = canonical_json_bytes(expected)
        if answers.setdefault(message, answer) != answer:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                "Conflicting expected outputs for the same message",
                http_status=422,
            )


def _dedupe_events(
    events: list[dict[str, Any]],
    *,
    reserved: Sequence[dict[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Skip reserved IDs and messages before deduplicating the remaining events."""
    seen_ids, seen_msgs = _event_keys(reserved)
    unique: list[dict[str, Any]] = []
    for ev in events:
        eid = str(ev["event_id"])
        msg = str(ev["message"])
        if eid in seen_ids or msg in seen_msgs:
            continue
        seen_ids.add(eid)
        seen_msgs.add(msg)
        unique.append(ev)
    return unique


def _select_device_stratified(
    events: list[dict[str, Any]],
    count: int,
    *,
    from_tail: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Select up to `count` events round-robin across devices, returning `(picked, remaining)`."""
    if count <= 0 or not events:
        return ([], list(events))

    buckets: dict[str, list[dict[str, Any]]] = {}
    device_order: list[str] = []
    for ev in events:
        dev = str(ev["device"])
        if dev not in buckets:
            buckets[dev] = []
            device_order.append(dev)
        buckets[dev].append(ev)

    picked: list[dict[str, Any]] = []
    picked_ids: set[str] = set()

    while len(picked) < count:
        progressed = False
        for dev in device_order:
            if len(picked) >= count:
                break
            bucket = buckets[dev]
            if not bucket:
                continue
            item = bucket.pop() if from_tail else bucket.pop(0)
            picked.append(item)
            picked_ids.add(str(item["event_id"]))
            progressed = True
        if not progressed:
            break

    remaining = [ev for ev in events if str(ev["event_id"]) not in picked_ids]
    return (picked, remaining)


def _rewrite_expected_values(
    obj: Any,
    str_map: dict[str, str],
    int_map: dict[int, int],
    *,
    exact_str_map: dict[str, str] | None = None,
) -> Any:
    """Apply consistent non-structural token substitutions inside an `expected` dict.

    Port replacements (`exact_str_map`, digit-only keys, and `int_map`) are strictly
    limited to exact equality (`obj == old_s` or exact `int` match) so unrelated
    identifiers such as `network.connection_id: "401201"` are never substring-corrupted.
    """
    if isinstance(obj, dict):
        return {
            k: _rewrite_expected_values(v, str_map, int_map, exact_str_map=exact_str_map)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [
            _rewrite_expected_values(item, str_map, int_map, exact_str_map=exact_str_map)
            for item in obj
        ]
    if isinstance(obj, str):
        if exact_str_map and obj in exact_str_map:
            return exact_str_map[obj]
        if obj in str_map:
            return str_map[obj]
        updated = obj
        for old_s, new_s in sorted(str_map.items(), key=lambda kv: len(kv[0]), reverse=True):
            if not old_s or old_s.isdigit():
                continue
            if old_s in updated:
                if _IPV4_RE.fullmatch(old_s):
                    updated = re.sub(
                        rf"(?<![0-9.]){re.escape(old_s)}(?![0-9.])",
                        new_s,
                        updated,
                    )
                else:
                    updated = updated.replace(old_s, new_s)
        return updated
    if isinstance(obj, int) and not isinstance(obj, bool):
        return int_map.get(obj, obj)
    return obj


def _shift_timestamp_tokens(
    message: str,
    offset_seconds: int,
) -> tuple[str, dict[str, str]]:
    """Shift syslog or ISO-8601 timestamps in `message` by `offset_seconds` deterministically."""
    replacements: dict[str, str] = {}
    updated = message

    for match in _ISO8601_TS_RE.finditer(message):
        old_ts = match.group(0)
        if old_ts in replacements:
            continue
        try:
            parsed = dt.datetime.fromisoformat(old_ts[:-1] + "+00:00")
            shifted = parsed + dt.timedelta(seconds=offset_seconds)
            new_ts = shifted.strftime("%Y-%m-%dT%H:%M:%SZ")
            replacements[old_ts] = new_ts
        except ValueError:
            continue

    for match in _SYSLOG_YEAR_TS_RE.finditer(message):
        old_ts = match.group(0)
        if old_ts in replacements:
            continue
        normalized = re.sub(r"\s+", " ", old_ts)
        try:
            parsed = dt.datetime.strptime(normalized, "%b %d %Y %H:%M:%S").replace(tzinfo=dt.UTC)
            shifted = parsed + dt.timedelta(seconds=offset_seconds)
            new_ts = shifted.strftime("%b %d %Y %H:%M:%S")
            replacements[old_ts] = new_ts
            old_iso = parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
            new_iso = shifted.strftime("%Y-%m-%dT%H:%M:%SZ")
            replacements[old_iso] = new_iso
        except ValueError:
            continue

    if not replacements:
        cur_year = dt.datetime.now(dt.UTC).year
        leap_year = cur_year - (cur_year % 4)
        while not (leap_year % 4 == 0 and (leap_year % 100 != 0 or leap_year % 400 == 0)):
            leap_year -= 4
        for match in _SYSLOG_SHORT_TS_RE.finditer(message):
            old_ts = match.group(0)
            if old_ts in replacements:
                continue
            normalized = re.sub(r"\s+", " ", old_ts)
            try:
                parsed = dt.datetime.strptime(
                    f"{cur_year} {normalized}", "%Y %b %d %H:%M:%S"
                ).replace(tzinfo=dt.UTC)
            except ValueError:
                try:
                    parsed = dt.datetime.strptime(
                        f"{leap_year} {normalized}", "%Y %b %d %H:%M:%S"
                    ).replace(tzinfo=dt.UTC)
                    if not (parsed.month == 2 and parsed.day == 29):
                        continue
                except ValueError:
                    continue
            shifted = parsed + dt.timedelta(seconds=offset_seconds)
            new_ts = shifted.strftime("%b %d %H:%M:%S")
            replacements[old_ts] = new_ts

    for old_ts, new_ts in replacements.items():
        if old_ts in updated:
            updated = updated.replace(old_ts, new_ts)
    return (updated, replacements)


def generate_seeded_variants(
    case_id: str,
    seed_lines: list[dict[str, Any]],
    *,
    target_count: int = 3,
    global_seed: int = 42,
) -> list[dict[str, Any]]:
    """Generate deterministic held-out variants substituting timestamps, ports, and RFC 5737 IPs."""
    if target_count <= 0 or not seed_lines:
        return []

    seed_int = int(sha256_hex(f"{case_id}:{global_seed}".encode())[:16], 16)
    rng = random.Random(seed_int)  # noqa: S311

    used_ids, used_msgs = _event_keys(seed_lines)
    variants: list[dict[str, Any]] = []

    attempt_idx = 0
    while len(variants) < target_count and attempt_idx < target_count * 10:
        base = seed_lines[attempt_idx % len(seed_lines)]
        attempt_idx += 1

        orig_msg = str(base.get("message", ""))
        raw_base_exp = base.get("expected")
        orig_exp = copy.deepcopy(raw_base_exp) if isinstance(raw_base_exp, dict) else {}
        orig_dev = str(base.get("device") or "variant-device")

        str_map: dict[str, str] = {}
        port_str_map: dict[str, str] = {}
        int_map: dict[int, int] = {}

        # 1. Substitute timestamps deterministically
        offset_s = rng.randint(61, 7200)
        new_msg, ts_map = _shift_timestamp_tokens(orig_msg, offset_s)
        str_map.update(ts_map)

        # 2. Substitute IPv4 addresses with RFC 5737 documentation IPs
        for ip_match in _IPV4_RE.finditer(orig_msg):
            old_ip = ip_match.group(0)
            if old_ip in str_map:
                continue
            prefix = _RFC5737_PREFIXES[rng.randrange(len(_RFC5737_PREFIXES))]
            octet = rng.randint(10, 250)
            candidate_ip = f"{prefix}.{octet}"
            while candidate_ip == old_ip or candidate_ip in str_map.values():
                octet = rng.randint(10, 250)
                candidate_ip = f"{prefix}.{octet}"
            str_map[old_ip] = candidate_ip

        # 3. Substitute ephemeral ports (1024..65535) in port-context positions only
        for port_match in _PORT_TOKEN_RE.finditer(orig_msg):
            raw_port = port_match.group("port")
            port_num = int(raw_port)
            if 1024 <= port_num <= 65535 and port_num not in int_map:
                new_port = rng.randint(1024, 65535)
                while new_port == port_num or new_port in int_map.values():
                    new_port = rng.randint(1024, 65535)
                int_map[port_num] = new_port
                port_str_map[raw_port] = str(new_port)

        # Apply IP and port substitutions deterministically to message
        def _replace_ip(m: re.Match[str], mapping: dict[str, str] = str_map) -> str:
            """Substitute a matched IPv4 literal using `mapping`."""
            return mapping.get(m.group(0), m.group(0))

        new_msg = _IPV4_RE.sub(_replace_ip, new_msg)

        def _replace_port(m: re.Match[str], mapping: dict[str, str] = port_str_map) -> str:
            """Substitute a matched ephemeral port while preserving its prefix."""
            raw_p = m.group("port")
            return f"{m.group('prefix')}{mapping.get(raw_p, raw_p)}"

        new_msg = _PORT_TOKEN_RE.sub(_replace_port, new_msg)

        if new_msg in used_msgs:
            # Ensure distinct variant even for minimal messages with no IP/port/timestamp
            suffix_port = rng.randint(1024, 65535)
            new_msg = f"{new_msg} variant_ephemeral={suffix_port}"

        new_exp = _rewrite_expected_values(
            orig_exp,
            str_map,
            int_map,
            exact_str_map=port_str_map,
        )
        if "message" in new_exp:
            new_exp["message"] = new_msg

        new_eid = sha256_hex(
            f"seeded_variant:{case_id}:{global_seed}:{attempt_idx}:{new_msg}".encode()
        )
        # Even the fallback suffix can reproduce an existing raw line.
        if new_eid in used_ids or new_msg in used_msgs:
            continue

        used_ids.add(new_eid)
        used_msgs.add(new_msg)
        variants.append(
            {
                "event_id": new_eid,
                "device": orig_dev,
                "message": new_msg,
                "expected": new_exp,
            }
        )

    return variants


def _verify_heldout_isolation(bundle: CaseBundle) -> None:
    """Reject overlapping splits without including any event data in the error."""
    held_ids, held_msgs = _event_keys(bundle.heldout_lines)
    shown_ids, shown_msgs = _event_keys(bundle.shown_failing + bundle.shown_passing)
    if not held_ids.isdisjoint(shown_ids) or not held_msgs.isdisjoint(shown_msgs):
        raise WorkbenchError(
            ReasonCode.REFUSE_RUN,
            "CaseBundle held-out and shown events overlap",
        )


def save_case_bundle(bundle: CaseBundle, cases_dir: Path) -> Path:
    """Atomically persist a `CaseBundle` JSON file to `<cases_dir>/<case_id>.json`."""
    verify_oracle_binding(bundle)
    target_dir = Path(cases_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    dst = target_dir / f"{bundle.case_id}.json"
    data = json.dumps(bundle.to_dict(), indent=2, ensure_ascii=False).encode("utf-8")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target_dir,
            prefix=f".tmp_{bundle.case_id}_",
            suffix=".json",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(data)
            tmp.flush()
            durable_fsync(tmp.fileno())
        os.replace(tmp_path, dst)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)

    return dst


def verify_oracle_binding(bundle: CaseBundle) -> CaseBundle:
    """Verify the oracle and held-out isolation for stored and benchmark bundles.

    The gates judge a patch against `bundle.oracle` and the receipt records
    `bundle.oracle_sha256`, so the two must be the same thing when a bundle is read.
    """
    if sha256_prefixed(canonical_json_bytes(bundle.oracle)) != bundle.oracle_sha256:
        raise WorkbenchError(
            ReasonCode.REFUSE_RUN,
            f"CaseBundle {bundle.case_id}: the oracle does not match its recorded oracle_sha256",
            http_status=503,
        )
    # C3 and C7 read inline expectations. Never repair a stored mismatch silently:
    # doing so could conceal edits when C9 checks a receipt's original inputs.
    expected_by_id = bundle.oracle.get("expected_by_event_id")
    if isinstance(expected_by_id, dict):
        for line in chain(
            bundle.shown_failing, bundle.shown_passing, bundle.heldout_lines, bundle.old_events
        ):
            frozen = expected_by_id.get(str(line.get("event_id", "")))
            if not isinstance(frozen, dict):
                continue
            if canonical_json_bytes(frozen) != canonical_json_bytes(line.get("expected")):
                raise WorkbenchError(
                    ReasonCode.REFUSE_RUN,
                    "CaseBundle inline expectation disagrees with the frozen oracle",
                )
    _verify_message_answers(
        chain(bundle.shown_failing, bundle.shown_passing, bundle.heldout_lines, bundle.old_events),
        expected_by_id if isinstance(expected_by_id, dict) else {},
    )
    _verify_heldout_isolation(bundle)
    return bundle


def load_case_bundle(case_id: str, cases_dir: Path) -> CaseBundle:
    """Load `CaseBundle` by `case_id` from `cases_dir` (exact file or benchmark slug match)."""
    root = Path(cases_dir)
    direct = root / f"{case_id}.json"
    if direct.is_file():
        return verify_oracle_binding(
            CaseBundle.from_dict(json.loads(direct.read_text(encoding="utf-8")))
        )

    if root.is_dir():
        for candidate in sorted(root.glob("*.json")):
            if candidate.name == "manifest.json":
                continue
            try:
                parsed = json.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(parsed, dict) and parsed.get("case_id") == case_id:
                return verify_oracle_binding(CaseBundle.from_dict(parsed))

    raise WorkbenchError(
        ReasonCode.DEPENDENCY_ERROR,
        f"CaseBundle not found for case_id: {case_id}",
        http_status=404,
    )


def create_case_bundle(
    *,
    case_id: str,
    stream: str,
    base_pipeline: str,
    base_pipeline_body: dict[str, Any],
    incident_sha256: str,
    failing_events: list[dict[str, Any]],
    passing_events: list[dict[str, Any]],
    old_events: list[dict[str, Any]],
    oracle: dict[str, Any],
    index_mapping: dict[str, Any],
    sigma_rules_path: str,
    config: WorkbenchConfig,
    cas: CASStore,
    index_name: str | None = None,
) -> CaseBundle:
    """Create and persist a `CaseBundle` reserving `>= 3` held-out lines FIRST."""
    if not failing_events:
        raise WorkbenchError(
            ReasonCode.NO_INPUT,
            "Cannot create CaseBundle without failing events",
            http_status=422,
        )

    oracle_copy = copy.deepcopy(oracle)
    expected_by_id: dict[str, dict[str, Any]] = {}
    raw_exp_map = oracle_copy.get("expected_by_event_id")
    if isinstance(raw_exp_map, dict):
        expected_by_id = {str(k): v for k, v in raw_exp_map.items() if isinstance(v, dict)}
    else:
        oracle_copy["expected_by_event_id"] = {}

    failing = [_normalize_event_record(ev, expected_by_id) for ev in failing_events]
    passing = [_normalize_event_record(ev, expected_by_id) for ev in passing_events]
    old = [_normalize_event_record(ev, expected_by_id) for ev in old_events]
    _verify_message_answers(chain(failing, passing, old), expected_by_id)
    norm_failing = _dedupe_events(failing)
    norm_old = _dedupe_events(old)

    seeded_variants_used = False
    if len(norm_failing) >= _MIN_HELDOUT_LINES + 1:
        # Reserve >= 3 distinct held-out lines FIRST (device-stratified from tail),
        # leaving the remaining lines for shown_failing (device-stratified, <= 5).
        heldout_lines, remaining_failing = _select_device_stratified(
            norm_failing,
            _MIN_HELDOUT_LINES,
            from_tail=True,
        )
        shown_failing, _ = _select_device_stratified(
            remaining_failing,
            _MAX_SHOWN_FAILING,
            from_tail=False,
        )
    else:
        # 1..3 distinct failing events: keep >= 1 real event for shown_failing and
        # reserve remaining real events + deterministic seeded variants to reach 3 held-out.
        shown_failing = [norm_failing[0]]
        real_heldout = norm_failing[1:]
        needed = _MIN_HELDOUT_LINES - len(real_heldout)
        generated = generate_seeded_variants(
            case_id,
            norm_failing,
            target_count=needed,
            global_seed=config.global_seed,
        )
        heldout_lines = [*real_heldout, *generated]
        seeded_variants_used = True
        for var_item in generated:
            variant_id = str(var_item["event_id"])
            if variant_id in expected_by_id:
                var_item["expected"] = copy.deepcopy(expected_by_id[variant_id])
            elif var_item.get("expected"):
                oracle_copy["expected_by_event_id"][variant_id] = copy.deepcopy(
                    var_item["expected"]
                )

    disjoint_passing = _dedupe_events(
        passing,
        reserved=heldout_lines + shown_failing,
    )
    shown_passing, _ = _select_device_stratified(
        disjoint_passing,
        _MAX_SHOWN_PASSING,
        from_tail=False,
    )

    cleaned_pipeline = strip_es_pipeline_timestamps(base_pipeline_body)
    base_sha256 = cas.put_json(cleaned_pipeline)
    oracle_sha256 = cas.put_json(oracle_copy)

    bundle = CaseBundle(
        schema="CaseBundle v1",
        case_id=case_id,
        stream=stream,
        base_pipeline=base_pipeline,
        base_sha256=base_sha256,
        incident_sha256=incident_sha256,
        created_at=utc_now_iso(),
        index_name=index_name or base_pipeline,
        index_mapping=copy.deepcopy(index_mapping),
        sigma_rules_path=sigma_rules_path,
        oracle_sha256=oracle_sha256,
        oracle=oracle_copy,
        shown_failing=shown_failing,
        shown_passing=shown_passing,
        heldout_lines=heldout_lines,
        old_events=norm_old,
        seeded_variants_used=seeded_variants_used,
        base_pipeline_body=cleaned_pipeline,
    )
    save_case_bundle(bundle, config.cases_dir)
    return bundle


def update_case_oracle(
    case_id: str,
    oracle: dict[str, Any],
    cases_dir: Path,
    cas: CASStore,
) -> tuple[CaseBundle, str]:
    """Update a CaseBundle's frozen oracle, re-hash into CAS, and persist atomically."""
    if not isinstance(oracle, dict):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Oracle payload must be a JSON object",
            http_status=422,
        )
    bundle = load_case_bundle(case_id, cases_dir)
    oracle_copy = copy.deepcopy(oracle)
    oracle_sha256 = cas.put_json(oracle_copy)

    exp_map = oracle_copy.get("expected_by_event_id")
    exp_lookup: dict[str, dict[str, Any]] = (
        {str(k): v for k, v in exp_map.items() if isinstance(v, dict)}
        if isinstance(exp_map, dict)
        else {}
    )

    def _refresh_list(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Clone event records and overlay updated expected dicts from the oracle."""
        refreshed: list[dict[str, Any]] = []
        for item in items:
            cloned = copy.deepcopy(item)
            eid = str(cloned.get("event_id", ""))
            if eid in exp_lookup:
                cloned["expected"] = copy.deepcopy(exp_lookup[eid])
            refreshed.append(cloned)
        return refreshed

    updated = CaseBundle(
        schema=bundle.schema,
        case_id=bundle.case_id,
        stream=bundle.stream,
        base_pipeline=bundle.base_pipeline,
        base_sha256=bundle.base_sha256,
        incident_sha256=bundle.incident_sha256,
        created_at=bundle.created_at,
        index_name=bundle.index_name,
        index_mapping=copy.deepcopy(bundle.index_mapping),
        sigma_rules_path=bundle.sigma_rules_path,
        oracle_sha256=oracle_sha256,
        oracle=oracle_copy,
        shown_failing=_refresh_list(bundle.shown_failing),
        shown_passing=_refresh_list(bundle.shown_passing),
        heldout_lines=_refresh_list(bundle.heldout_lines),
        old_events=_refresh_list(bundle.old_events),
        seeded_variants_used=bundle.seeded_variants_used,
        base_pipeline_body=copy.deepcopy(bundle.base_pipeline_body),
        slug=bundle.slug,
        family=bundle.family,
        drift_kind=bundle.drift_kind,
        expected_c4_outcome=bundle.expected_c4_outcome,
        expected_b1_outcome=bundle.expected_b1_outcome,
        expected_sigma_hits=(
            list(bundle.expected_sigma_hits) if bundle.expected_sigma_hits is not None else None
        ),
    )
    save_case_bundle(updated, cases_dir)
    return (updated, oracle_sha256)


__all__ = [
    "CaseBundle",
    "compute_event_id",
    "create_case_bundle",
    "generate_seeded_variants",
    "load_case_bundle",
    "save_case_bundle",
    "update_case_oracle",
    "verify_oracle_binding",
]
