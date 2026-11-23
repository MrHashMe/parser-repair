"""C1 Monitor: deterministic per-message-type drift detection on sandbox-es (Layer 2).

Normalizes Cisco `%ASA-`/`%FTD-` (and Fortinet) message IDs, simulates event batches
against `sandbox-es` via read-only `ESReadClient`, triggers `DriftIncident v1` even
for low-volume message types (`<= 1%` batch share), and handles `no_input` and
`es_error` fail-closed without mutating Elasticsearch.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter, empty_timings_ms
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_hex,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.errors import ReasonCode, WorkbenchError

_ASA_FTD_RE: re.Pattern[str] = re.compile(r"%(ASA|FTD)-(\d+)-(\d+)")
_FORTI_LOGID_RE: re.Pattern[str] = re.compile(r'\blogid="?(\d+)"?')
_RFC3339_RE: re.Pattern[str] = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)
_HEX64_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")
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
class ScanResult:
    """Result of a single C1 Monitor scan over a batch of raw events."""

    incidents: list[dict[str, Any]]
    incident_digests: list[str]
    case_ids: list[str]
    reason_code: ReasonCode | None


def normalize_message_id(raw_message: str) -> tuple[str, str]:
    """Normalize a raw log line into `(normalized_message_id, raw_prefix)`.

    Maps both `%ASA-<sev>-<code>` and `%FTD-<sev>-<code>` to `("ASA-<sev>-<code>", prefix)`
    so firmware prefix drift shares a single message-type identity. Recognizes Fortinet
    `devname=...` / `logid=...` records as `("FORTI-<logid>", "OTHER")`, falling back
    to `("OTHER-0-0", "OTHER")`.
    """
    asa_match = _ASA_FTD_RE.search(raw_message)
    if asa_match is not None:
        prefix = asa_match.group(1)
        severity = asa_match.group(2)
        code = asa_match.group(3)
        return (f"ASA-{severity}-{code}", prefix)

    if "devname=" in raw_message:
        forti_match = _FORTI_LOGID_RE.search(raw_message)
        if forti_match is not None:
            return (f"FORTI-{forti_match.group(1)}", "OTHER")

    return ("OTHER-0-0", "OTHER")


def compute_case_id(stream: str, normalized_message_id: str, base_sha256: str) -> str:
    """Compute canonical deterministic `case_id = 'case-' + sha256(...)[:16]`."""
    payload = f"{stream}|{normalized_message_id}|{base_sha256}".encode()
    return "case-" + sha256_hex(payload)[:16]


def _get_dotted(doc: dict[str, Any], path: str) -> tuple[bool, Any]:
    if path in doc:
        return True, doc[path]
    cur: Any = doc
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _flatten_leaf_fields(doc: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in doc.items():
        full = f"{prefix}.{key}" if prefix else key
        if isinstance(val, dict) and val:
            out.update(_flatten_leaf_fields(val, full))
        else:
            out[full] = val
    return out


def _strict_json_equal(actual: Any, expected: Any) -> bool:
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _strict_json_equal(a, b) for a, b in zip(actual, expected, strict=True)
        )
    if isinstance(expected, dict):
        if set(actual.keys()) != set(expected.keys()):
            return False
        return all(_strict_json_equal(actual[k], expected[k]) for k in expected)
    return bool(actual == expected)


def _load_env_sha256(config: WorkbenchConfig) -> str:
    if config.env_lock_path.is_file():
        try:
            data = json.loads(config.env_lock_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                val = data.get("environment_sha256")
                if isinstance(val, str) and val.startswith("sha256:") and len(val) == 71:
                    return val
        except (OSError, ValueError):
            pass
    return ZERO_SHA256_PREFIXED


def _resolve_fallback_base_sha256(
    *,
    stream: str,
    db: Database,
    base_pipeline_override: dict[str, Any] | None,
) -> str:
    if base_pipeline_override is not None:
        cleaned = strip_es_pipeline_timestamps(base_pipeline_override)
        return sha256_prefixed(canonical_json_bytes(cleaned))
    try:
        latest = db.get_latest_active_activation(stream, require_unrevoked=False)
        if latest is not None:
            return latest.parser_sha256
    except WorkbenchError:
        pass
    return ZERO_SHA256_PREFIXED


def _check_oracle_free_invariants(output: dict[str, Any]) -> bool:
    """Return True if an oracle-free structural violation is detected on parsed ECS output."""
    for ip_field in ("source.ip", "destination.ip", "source.nat.ip", "destination.nat.ip"):
        found, val = _get_dotted(output, ip_field)
        if found and val is not None:
            if not isinstance(val, str):
                return True
            try:
                ipaddress.ip_address(val)
            except ValueError:
                return True

    for port_field in ("source.port", "destination.port", "source.nat.port", "destination.nat.port"):
        found, val = _get_dotted(output, port_field)
        if found and val is not None and (
            isinstance(val, bool) or not isinstance(val, int) or not (0 <= val <= 65535)
        ):
            return True

    found_ts, ts_val = _get_dotted(output, "@timestamp")
    if found_ts and ts_val is not None:
        if not isinstance(ts_val, str) or _RFC3339_RE.fullmatch(ts_val) is None:
            return True
        try:
            datetime.fromisoformat(ts_val.replace("Z", "+00:00").replace("z", "+00:00"))
        except ValueError:
            return True

    return False


def _record_c1_run(
    *,
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
    es_read: ESReadClient,
    outcome: str,
    reason_code: ReasonCode | None,
    cas_digests: list[str],
    total_events_seen: int,
    incidents_count: int,
    failing_events_count: int,
    elapsed_ms: float,
    raised_by: str | None,
) -> None:
    record_fields: dict[str, Any] = {
        "job_id": None,
        "producer": "C1 Monitor",
        "created_at": utc_now_iso(),
        "step": "c1_scan",
        "commit_sha": config.resolve_commit_sha(),
        "bundle_sha256": ZERO_SHA256_PREFIXED,
        "environment_sha256": _load_env_sha256(config),
        "model_sha256": None,
        "method": None,
        "mode": "system",
        "seed": config.global_seed,
        "outcome": outcome,
        "raised_by": raised_by,
        "reason_code": None if reason_code is None else reason_code.value,
        "cas_digests": list(cas_digests),
        "tokens": None,
        "timings_ms": empty_timings_ms(total_ms=round(max(0.0, elapsed_ms), 3)),
        "metrics": {
            "adapter_is_mock": es_read.meta.is_mock,
            "total_events_seen": total_events_seen,
            "incidents_count": incidents_count,
            "failing_events_count": failing_events_count,
        },
    }
    with db.write_tx() as conn:
        outbox.append_in_tx(conn, record_fields)
    outbox.flush_pending()


def _emit_infra_incident(
    *,
    stream: str,
    reason_code: ReasonCode,
    base_sha256: str,
    total_events_seen: int,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    es_read: ESReadClient,
    elapsed_ms: float,
) -> ScanResult:
    incident: dict[str, Any] = {
        "schema": "DriftIncident v1",
        "job_id": None,
        "producer": "C1 Monitor",
        "created_at": utc_now_iso(),
        "case_id": None,
        "stream": stream,
        "base_sha256": base_sha256,
        "normalized_message_id": "NONE",
        "raw_prefixes": [],
        "parse_error_count": 0,
        "missing_critical_field_count": 0,
        "oracle_free_violation_count": 0,
        "total_events_seen": total_events_seen,
        "failing_event_ids": [],
        "reason_code": reason_code.value,
    }
    schemas.validate("DriftIncident v1", incident)
    digest = cas.put_json(incident)
    _record_c1_run(
        db=db,
        outbox=outbox,
        config=config,
        es_read=es_read,
        outcome="skipped" if reason_code == ReasonCode.NO_INPUT else "error",
        reason_code=reason_code,
        cas_digests=[digest],
        total_events_seen=total_events_seen,
        incidents_count=1,
        failing_events_count=0,
        elapsed_ms=elapsed_ms,
        raised_by="C1 Monitor",
    )
    return ScanResult(
        incidents=[incident],
        incident_digests=[digest],
        case_ids=[],
        reason_code=reason_code,
    )


def scan_batch(
    *,
    stream: str,
    pipeline_id: str,
    events: list[dict[str, Any]],
    oracle: dict[str, Any] | None,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    base_pipeline_override: dict[str, Any] | None = None,
) -> ScanResult:
    """Scan a batch of raw events on `sandbox-es` and emit per-message-type DriftIncidents."""
    t0 = time.perf_counter()

    if len(events) == 0:
        fallback_sha = _resolve_fallback_base_sha256(
            stream=stream,
            db=db,
            base_pipeline_override=base_pipeline_override,
        )
        return _emit_infra_incident(
            stream=stream,
            reason_code=ReasonCode.NO_INPUT,
            base_sha256=fallback_sha,
            total_events_seen=0,
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
            es_read=es_read,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    sim_docs: list[dict[str, Any]] = [
        {"_source": {"message": str(ev.get("message", ""))}} for ev in events
    ]

    try:
        pipeline_body = (
            base_pipeline_override
            if base_pipeline_override is not None
            else es_read.get_pipeline("sandbox-es", pipeline_id)
        )
        sim_response = es_read.simulate("sandbox-es", pipeline_body, sim_docs, verbose=False)
    except (WorkbenchError, OSError, RuntimeError, ValueError):
        fallback_sha = _resolve_fallback_base_sha256(
            stream=stream,
            db=db,
            base_pipeline_override=base_pipeline_override,
        )
        return _emit_infra_incident(
            stream=stream,
            reason_code=ReasonCode.ES_ERROR,
            base_sha256=fallback_sha,
            total_events_seen=len(events),
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
            es_read=es_read,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    sim_results = sim_response.get("docs")
    if not isinstance(sim_results, list) or len(sim_results) != len(events):
        fallback_sha = _resolve_fallback_base_sha256(
            stream=stream,
            db=db,
            base_pipeline_override=base_pipeline_override,
        )
        return _emit_infra_incident(
            stream=stream,
            reason_code=ReasonCode.ES_ERROR,
            base_sha256=fallback_sha,
            total_events_seen=len(events),
            db=db,
            cas=cas,
            outbox=outbox,
            schemas=schemas,
            config=config,
            es_read=es_read,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    cleaned_pipeline = strip_es_pipeline_timestamps(pipeline_body)
    base_sha256 = sha256_prefixed(canonical_json_bytes(cleaned_pipeline))

    critical_fields: list[str] = []
    expected_by_id: dict[str, dict[str, Any]] = {}
    if isinstance(oracle, dict):
        raw_crit = oracle.get("critical_fields")
        if isinstance(raw_crit, list):
            critical_fields = [str(f) for f in raw_crit]
        raw_exp_map = oracle.get("expected_by_event_id")
        if isinstance(raw_exp_map, dict):
            expected_by_id = {
                str(k): v for k, v in raw_exp_map.items() if isinstance(v, dict)
            }

    groups: dict[str, dict[str, Any]] = {}
    for ev, sim_entry in zip(events, sim_results, strict=True):
        raw_msg = str(ev.get("message", ""))
        raw_eid = str(ev.get("event_id", ""))
        event_id = (
            raw_eid
            if _HEX64_RE.fullmatch(raw_eid) is not None
            else sha256_hex(raw_msg.encode("utf-8"))
        )
        norm_id, raw_prefix = normalize_message_id(raw_msg)
        grp = groups.setdefault(
            norm_id,
            {
                "raw_prefixes": set(),
                "parse_error_count": 0,
                "missing_critical_field_count": 0,
                "oracle_free_violation_count": 0,
                "total_events_seen": 0,
                "failing_event_ids": [],
                "_seen_failing": set(),
            },
        )
        grp["raw_prefixes"].add(raw_prefix)
        grp["total_events_seen"] += 1

        event_failed = False
        if isinstance(sim_entry, dict) and "error" in sim_entry:
            grp["parse_error_count"] += 1
            event_failed = True
        else:
            output = (
                sim_entry.get("doc", {}).get("_source", {})
                if isinstance(sim_entry, dict)
                else {}
            )
            if not isinstance(output, dict):
                output = {}

            missing_crit = False
            if critical_fields:
                for crit_field in critical_fields:
                    found, val = _get_dotted(output, crit_field)
                    if not found or val is None:
                        missing_crit = True
                        break
            elif raw_prefix in ("ASA", "FTD"):
                found_code, val_code = _get_dotted(output, "event.code")
                if not found_code or val_code is None:
                    missing_crit = True

            if missing_crit:
                grp["missing_critical_field_count"] += 1
                event_failed = True

            oracle_free_bad = _check_oracle_free_invariants(output)
            oracle_value_mismatch = False

            exp_doc = expected_by_id.get(event_id)
            if exp_doc is None and isinstance(ev.get("expected"), dict):
                exp_doc = ev["expected"]
            if exp_doc is not None:
                exp_flat = _flatten_leaf_fields(exp_doc)
                act_flat = _flatten_leaf_fields(output)
                for field_key, exp_val in exp_flat.items():
                    if field_key not in act_flat:
                        if not missing_crit:
                            grp["missing_critical_field_count"] += 1
                            missing_crit = True
                        event_failed = True
                        break
                    if not _strict_json_equal(act_flat[field_key], exp_val):
                        oracle_value_mismatch = True
                        event_failed = True
                        break
                if exp_flat and not oracle_value_mismatch:
                    crit_guard = set(critical_fields) | _DEFAULT_CRITICAL_FIELDS
                    for act_key in act_flat:
                        if (
                            act_key != "message"
                            and act_key not in exp_flat
                            and (
                                act_key in crit_guard
                                or any(act_key.startswith(f"{cf}.") for cf in crit_guard)
                            )
                        ):
                            oracle_value_mismatch = True
                            event_failed = True
                            break

            if oracle_free_bad or oracle_value_mismatch:
                grp["oracle_free_violation_count"] += 1
                event_failed = True

        if event_failed and event_id not in grp["_seen_failing"]:
            grp["_seen_failing"].add(event_id)
            grp["failing_event_ids"].append(event_id)

    incidents: list[dict[str, Any]] = []
    incident_digests: list[str] = []
    case_ids: list[str] = []

    for norm_id in sorted(groups.keys()):
        grp = groups[norm_id]
        if not grp["failing_event_ids"]:
            continue
        case_id = compute_case_id(stream, norm_id, base_sha256)
        incident: dict[str, Any] = {
            "schema": "DriftIncident v1",
            "job_id": None,
            "producer": "C1 Monitor",
            "created_at": utc_now_iso(),
            "case_id": case_id,
            "stream": stream,
            "base_sha256": base_sha256,
            "normalized_message_id": norm_id,
            "raw_prefixes": sorted(grp["raw_prefixes"]),
            "parse_error_count": int(grp["parse_error_count"]),
            "missing_critical_field_count": int(grp["missing_critical_field_count"]),
            "oracle_free_violation_count": int(grp["oracle_free_violation_count"]),
            "total_events_seen": int(grp["total_events_seen"]),
            "failing_event_ids": list(grp["failing_event_ids"]),
            "reason_code": None,
        }
        schemas.validate("DriftIncident v1", incident)
        digest = cas.put_json(incident)
        incidents.append(incident)
        incident_digests.append(digest)
        case_ids.append(case_id)

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    _record_c1_run(
        db=db,
        outbox=outbox,
        config=config,
        es_read=es_read,
        outcome="drift_detected" if incidents else "clean",
        reason_code=None,
        cas_digests=incident_digests,
        total_events_seen=len(events),
        incidents_count=len(incidents),
        failing_events_count=sum(len(inc["failing_event_ids"]) for inc in incidents),
        elapsed_ms=elapsed_ms,
        raised_by="C1 Monitor" if incidents else None,
    )

    return ScanResult(
        incidents=incidents,
        incident_digests=incident_digests,
        case_ids=case_ids,
        reason_code=None,
    )


__all__ = [
    "ScanResult",
    "compute_case_id",
    "normalize_message_id",
    "scan_batch",
]
