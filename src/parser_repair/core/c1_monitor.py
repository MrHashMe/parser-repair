"""C1 Monitor: deterministic per-message-type drift detection on sandbox-es (Layer 2).

Normalizes Cisco `%ASA-`/`%FTD-` (and Fortinet) message IDs, simulates event batches
against `sandbox-es` via read-only `ESReadClient`, triggers `DriftIncident v1` even
for low-volume message types (`<= 1%` batch share), and handles `no_input` and
`es_error` fail-closed without mutating Elasticsearch.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.grok_mapping import flatten_leaf_fields, load_env_sha256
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

logger = logging.getLogger(__name__)

FILL_RATE_MIN_EVENTS: int = 20
FILL_RATE_DROP_THRESHOLD: float = 0.05
_FILL_RATE_EPSILON: float = 1e-12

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
    """Lookup a flat or dotted field path in `doc`, returning `(found, value)`."""
    if path in doc:
        return True, doc[path]
    cur: Any = doc
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _strict_json_equal(actual: Any, expected: Any) -> bool:
    """Compare two JSON-compatible values using strict runtime type and value equality."""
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


def _resolve_baseline_fill_rates(
    oracle: dict[str, Any] | None,
    baseline_fill_rates: Mapping[str, float] | None,
) -> dict[str, float]:
    """Merge validated `[0.0, 1.0]` baseline field fill rates from oracle & explicit override."""
    merged: dict[str, float] = {}
    sources: list[Mapping[Any, Any]] = []
    if isinstance(oracle, dict):
        for key in ("expected_fill_rates", "baseline_fill_rates"):
            raw = oracle.get(key)
            if isinstance(raw, Mapping):
                sources.append(raw)
    if baseline_fill_rates is not None:
        sources.append(baseline_fill_rates)

    for src in sources:
        for field_key, raw_rate in src.items():
            if isinstance(raw_rate, bool) or not isinstance(raw_rate, (int, float)):
                continue
            rate = float(raw_rate)
            if math.isfinite(rate) and 0.0 <= rate <= 1.0:
                merged[str(field_key)] = rate
    return merged


def detect_fill_rate_drops(
    field_present_counts: Mapping[str, int],
    total_events: int,
    baseline_fill_rates: Mapping[str, float],
    *,
    min_events: int = FILL_RATE_MIN_EVENTS,
    min_drop: float = FILL_RATE_DROP_THRESHOLD,
) -> dict[str, float]:
    """Return `{field: drop_pp}` for fields dropping `>= min_drop` over `>= min_events` events."""
    if total_events < min_events or not baseline_fill_rates:
        return {}
    drops: dict[str, float] = {}
    for field_name, base_rate in baseline_fill_rates.items():
        observed_rate = field_present_counts.get(field_name, 0) / total_events
        drop = base_rate - observed_rate
        if drop >= min_drop - _FILL_RATE_EPSILON:
            drops[field_name] = round(drop, 6)
    return drops


def _resolve_fallback_base_sha256(
    *,
    stream: str,
    db: Database,
    base_pipeline_override: dict[str, Any] | None,
) -> str:
    """Resolve fallback base pipeline SHA-256 when live ES pipeline lookup is unavailable."""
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

    port_fields = (
        "source.port",
        "destination.port",
        "source.nat.port",
        "destination.nat.port",
    )
    for port_field in port_fields:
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
    fill_rate_drop_alerts: int = 0,
) -> None:
    """Append and flush a `c1_scan` RunRecord into the outbox ledger."""
    record_fields: dict[str, Any] = {
        "job_id": None,
        "producer": "C1 Monitor",
        "created_at": utc_now_iso(),
        "step": "c1_scan",
        "commit_sha": config.resolve_commit_sha(),
        "bundle_sha256": ZERO_SHA256_PREFIXED,
        "environment_sha256": load_env_sha256(config),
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
            "fill_rate_drop_alerts": fill_rate_drop_alerts,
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
    """Persist and record a fail-closed infrastructure `DriftIncident v1`."""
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


def _extract_oracle_expectations(
    oracle: dict[str, Any] | None,
) -> tuple[list[str], dict[str, dict[str, Any]]]:
    """Extract critical field list and expected output map from an optional oracle dict."""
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
    return (critical_fields, expected_by_id)


def _new_message_group() -> dict[str, Any]:
    """Create a fresh per-message-type accumulator dict for C1 batch scanning."""
    return {
        "raw_prefixes": set(),
        "parse_error_count": 0,
        "missing_critical_field_count": 0,
        "oracle_free_violation_count": 0,
        "total_events_seen": 0,
        "failing_event_ids": [],
        "_seen_failing": set(),
        "_seen_oracle_free": set(),
        "field_present_counts": {},
        "field_missing_eids": {},
    }


def _check_expected_output_divergence(
    *,
    output: dict[str, Any],
    exp_doc: dict[str, Any],
    critical_fields: list[str],
    missing_crit: bool,
    grp: dict[str, Any],
) -> tuple[bool, bool]:
    """Compare simulated output against `exp_doc`, returning `(event_failed, value_mismatch)`."""
    exp_flat = flatten_leaf_fields(exp_doc)
    act_flat = flatten_leaf_fields(output)
    event_failed = False
    oracle_value_mismatch = False

    for field_key, exp_val in exp_flat.items():
        if field_key not in act_flat:
            if not missing_crit:
                grp["missing_critical_field_count"] += 1
            return (True, False)
        if not _strict_json_equal(act_flat[field_key], exp_val):
            return (True, True)

    if exp_flat:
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
    return (event_failed, oracle_value_mismatch)


def _evaluate_simulated_event(
    *,
    ev: dict[str, Any],
    sim_entry: Any,
    event_id: str,
    raw_prefix: str,
    grp: dict[str, Any],
    critical_fields: list[str],
    expected_by_id: dict[str, dict[str, Any]],
    resolved_fill_rates: Mapping[str, float],
) -> bool:
    """Inspect a single simulated event result, updating `grp` and returning `event_failed`."""
    if isinstance(sim_entry, dict) and sim_entry.get("error") is not None:
        grp["parse_error_count"] += 1
        for tracked_field in resolved_fill_rates:
            grp["field_missing_eids"].setdefault(tracked_field, []).append(event_id)
        return True

    raw_output = (
        sim_entry.get("doc", {}).get("_source", {})
        if isinstance(sim_entry, dict)
        else {}
    )
    output: dict[str, Any] = raw_output if isinstance(raw_output, dict) else {}

    for tracked_field in resolved_fill_rates:
        found_tf, val_tf = _get_dotted(output, tracked_field)
        if found_tf and val_tf is not None:
            grp["field_present_counts"][tracked_field] = (
                grp["field_present_counts"].get(tracked_field, 0) + 1
            )
        else:
            grp["field_missing_eids"].setdefault(tracked_field, []).append(event_id)

    missing_crit = False
    if critical_fields:
        missing_crit = any(
            not _get_dotted(output, cf)[0] or _get_dotted(output, cf)[1] is None
            for cf in critical_fields
        )
    elif raw_prefix in ("ASA", "FTD"):
        found_code, val_code = _get_dotted(output, "event.code")
        missing_crit = not found_code or val_code is None

    event_failed = False
    if missing_crit:
        grp["missing_critical_field_count"] += 1
        event_failed = True

    oracle_free_bad = _check_oracle_free_invariants(output)
    oracle_value_mismatch = False

    exp_doc = expected_by_id.get(event_id)
    if exp_doc is None and isinstance(ev.get("expected"), dict):
        exp_doc = ev["expected"]
    if exp_doc is not None:
        exp_failed, oracle_value_mismatch = _check_expected_output_divergence(
            output=output,
            exp_doc=exp_doc,
            critical_fields=critical_fields,
            missing_crit=missing_crit,
            grp=grp,
        )
        if exp_failed:
            event_failed = True

    if oracle_free_bad or oracle_value_mismatch:
        grp["oracle_free_violation_count"] += 1
        grp["_seen_oracle_free"].add(event_id)
        event_failed = True

    return event_failed


def _apply_fill_rate_drop_alerts(
    *,
    stream: str,
    groups: dict[str, dict[str, Any]],
    resolved_fill_rates: Mapping[str, float],
) -> int:
    """Apply the `>= 20` events / `>= 5 pp` fill-rate drop rule across message groups."""
    fill_rate_drop_alerts = 0
    for norm_id, grp in groups.items():
        drops = detect_fill_rate_drops(
            grp["field_present_counts"],
            int(grp["total_events_seen"]),
            resolved_fill_rates,
        )
        if not drops:
            continue
        fill_rate_drop_alerts += len(drops)
        logger.warning(
            "C1 fill-rate drop detected on stream=%s msg_id=%s events=%d fields=%s",
            stream,
            norm_id,
            grp["total_events_seen"],
            sorted(drops.keys()),
        )
        for field_name in sorted(drops.keys()):
            for eid in grp["field_missing_eids"].get(field_name, []):
                if eid not in grp["_seen_failing"]:
                    grp["_seen_failing"].add(eid)
                    grp["failing_event_ids"].append(eid)
                if eid not in grp["_seen_oracle_free"]:
                    grp["_seen_oracle_free"].add(eid)
                    grp["oracle_free_violation_count"] += 1
    return fill_rate_drop_alerts


def _build_drift_incidents(
    *,
    stream: str,
    base_sha256: str,
    groups: dict[str, dict[str, Any]],
    schemas: SchemaRegistry,
    cas: CASStore,
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Validate and persist one `DriftIncident v1` per message group with failing events."""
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
    return (incidents, incident_digests, case_ids)


def _simulate_batch_on_sandbox(
    *,
    stream: str,
    pipeline_id: str,
    events: list[dict[str, Any]],
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    base_pipeline_override: dict[str, Any] | None,
    t0: float,
) -> tuple[dict[str, Any], list[Any]] | ScanResult:
    """Fetch pipeline and simulate batch on `sandbox-es`, emitting infra incident on error."""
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
    except (WorkbenchError, OSError, RuntimeError, ValueError) as exc:
        logger.warning("C1 scan_batch ES simulate failed for stream=%s: %s", stream, exc)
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
    return (pipeline_body, sim_results)


def _group_simulated_events(
    *,
    events: list[dict[str, Any]],
    sim_results: list[Any],
    critical_fields: list[str],
    expected_by_id: dict[str, dict[str, Any]],
    resolved_fill_rates: dict[str, float],
) -> dict[str, dict[str, Any]]:
    """Group simulated events by normalized message ID and score failures."""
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
        grp = groups.setdefault(norm_id, _new_message_group())
        grp["raw_prefixes"].add(raw_prefix)
        grp["total_events_seen"] += 1

        event_failed = _evaluate_simulated_event(
            ev=ev,
            sim_entry=sim_entry,
            event_id=event_id,
            raw_prefix=raw_prefix,
            grp=grp,
            critical_fields=critical_fields,
            expected_by_id=expected_by_id,
            resolved_fill_rates=resolved_fill_rates,
        )
        if event_failed and event_id not in grp["_seen_failing"]:
            grp["_seen_failing"].add(event_id)
            grp["failing_event_ids"].append(event_id)
    return groups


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
    baseline_fill_rates: Mapping[str, float] | None = None,
) -> ScanResult:
    """Scan a batch of raw events on `sandbox-es` and emit per-message-type DriftIncidents."""
    t0 = time.perf_counter()
    sim_outcome = _simulate_batch_on_sandbox(
        stream=stream,
        pipeline_id=pipeline_id,
        events=events,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=config,
        base_pipeline_override=base_pipeline_override,
        t0=t0,
    )
    if isinstance(sim_outcome, ScanResult):
        return sim_outcome
    pipeline_body, sim_results = sim_outcome

    cleaned_pipeline = strip_es_pipeline_timestamps(pipeline_body)
    base_sha256 = sha256_prefixed(canonical_json_bytes(cleaned_pipeline))
    critical_fields, expected_by_id = _extract_oracle_expectations(oracle)
    resolved_fill_rates = _resolve_baseline_fill_rates(oracle, baseline_fill_rates)

    groups = _group_simulated_events(
        events=events,
        sim_results=sim_results,
        critical_fields=critical_fields,
        expected_by_id=expected_by_id,
        resolved_fill_rates=resolved_fill_rates,
    )

    # Batch fill-rate drop rule (PROPOSAL_FIXED.md:358): >= 20 events and >= 5 pp fill drop
    fill_rate_drop_alerts = _apply_fill_rate_drop_alerts(
        stream=stream,
        groups=groups,
        resolved_fill_rates=resolved_fill_rates,
    )
    incidents, incident_digests, case_ids = _build_drift_incidents(
        stream=stream,
        base_sha256=base_sha256,
        groups=groups,
        schemas=schemas,
        cas=cas,
    )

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
        fill_rate_drop_alerts=fill_rate_drop_alerts,
    )

    return ScanResult(
        incidents=incidents,
        incident_digests=incident_digests,
        case_ids=case_ids,
        reason_code=None,
    )


__all__ = [
    "FILL_RATE_DROP_THRESHOLD",
    "FILL_RATE_MIN_EVENTS",
    "ScanResult",
    "compute_case_id",
    "detect_fill_rate_drops",
    "normalize_message_id",
    "scan_batch",
]
