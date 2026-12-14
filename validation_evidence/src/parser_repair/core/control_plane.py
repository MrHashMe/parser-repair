"""Shared pure-Python control-plane orchestration and projection helpers (Layer 4).

Eliminates duplicated orchestration, projection, adapter construction, and path
containment logic between `api/app.py` and `cli/main.py` while preserving strict
ADR-005 core purity (ZERO `fastapi`, `starlette`, `uvicorn`, or `pydantic` imports)
and ADR-020 C9 write-chokepoint boundaries.
"""

from __future__ import annotations

import hmac
import json
import logging
import math
import os
import re
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Literal

from parser_repair.adapters.base import ESAdapter, LLMAdapter
from parser_repair.adapters.es_docker import DockerESAdapter
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_http import HttpLLMAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.config import MAX_MANUAL_PATCH_BYTES, WorkbenchConfig
from parser_repair.core import (
    c1_monitor,
    c2_store,
    c6_c7_gates,
    c8_report,
    c9_release,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database, JobRow
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.platform_io import check_secret_file_permissions, durable_fsync
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_hex,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

_HEX64_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}\Z")
_SIGMA_ALLOWED_SUFFIXES: frozenset[str] = frozenset({".yml", ".yaml"})
_TRUTHY_ENV_VALUES: frozenset[str] = frozenset({"1", "true", "yes"})


@dataclass(frozen=True)
class _StreamFixtureDefaults:
    """Registered Tier-1 local fixture filenames for a known ingest pipeline."""

    stream: str
    base_pipeline_file: str
    index_mapping_file: str
    old_events_file: str
    sigma_rules_file: str


def _stream_fixture_registry(config: WorkbenchConfig) -> dict[str, _StreamFixtureDefaults]:
    """Build per-pipeline fixture defaults from `config.default_stream_fixtures`."""
    registry: dict[str, _StreamFixtureDefaults] = {}
    for pipe_id, spec in config.default_stream_fixtures.items():
        if not isinstance(spec, dict):
            continue
        registry[pipe_id] = _StreamFixtureDefaults(
            stream=str(spec.get("stream", "")),
            base_pipeline_file=str(spec.get("base_pipeline", "")),
            index_mapping_file=str(spec.get("index_mapping", "")),
            old_events_file=str(spec.get("old_events", "")),
            sigma_rules_file=str(spec.get("sigma_rules", "")),
        )
    return registry


def _lookup_stream_fixture_defaults(
    config: WorkbenchConfig,
    pipeline_id: str,
    *,
    stream: str | None = None,
) -> _StreamFixtureDefaults | None:
    """Return configured mock fixture defaults for `pipeline_id` or `stream`, if any."""
    registry = _stream_fixture_registry(config)
    direct = registry.get(pipeline_id)
    if direct is not None:
        return direct
    if stream is not None:
        for entry in registry.values():
            if entry.stream == stream:
                return entry
    return None


def _is_junction_or_symlink(path: Path) -> bool:
    """Return True if `path` is a symlink or Windows directory junction."""
    if path.is_symlink():
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            return bool(isjunction(path))
        except OSError:
            return False
    return False


def percentile(values: list[float], pct: float) -> float | None:
    """Compute nearest-rank percentile rounded to 3 decimal places, or `None` if empty."""
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def adapter_mode_for(
    config: WorkbenchConfig,
    es_read: ESReadClient | None = None,
    llm: LLMAdapter | None = None,
) -> Literal["live", "mock"]:
    """Report effective adapter mode honestly (`mock` if any active adapter is mocked)."""
    if es_read is not None or llm is not None:
        es_mock = es_read.meta.is_mock if es_read is not None else (config.adapter_mode == "mock")
        llm_mock = llm.meta.is_mock if llm is not None else (config.adapter_mode == "mock")
        return "mock" if (es_mock or llm_mock) else "live"
    return config.adapter_mode


def rsigma_mode_for(config: WorkbenchConfig) -> Literal["live", "mock"]:
    """Report effective rsigma execution mode honestly."""
    return "live" if shutil.which(config.rsigma_bin) is not None else "mock"


def _read_token(path: Path) -> str:
    """Read one owner-only credential without including its value in diagnostics."""
    check_secret_file_permissions(path)
    try:
        token = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "API bearer token file is invalid or unreadable",
            http_status=503,
        ) from exc
    if not token:
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "API bearer token file is empty",
            http_status=503,
        )
    return token


def approval_route(path: str) -> bool:
    """Identify the two operations which can create a release approval."""
    return path == "/v1/approvals/baseline" or bool(
        re.fullmatch(r"/v1/jobs/[^/]+/approve", path)
    )


def load_api_bearer_token(
    config: WorkbenchConfig, *, approval: bool = False, check_distinct: bool = True
) -> str:
    """Select the configured role credential and refuse ambiguous dual-role setup."""
    if not approval or config.approval_token_file is None:
        return _read_token(config.api_token_file)
    reviewer = _read_token(config.approval_token_file)
    if check_distinct and hmac.compare_digest(
        _read_token(config.api_token_file).encode(), reviewer.encode()
    ):
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR, "Role credentials must differ", http_status=503
        )
    return reviewer


def _sigma_violation(detail: str) -> WorkbenchError:
    """Construct a 422 `SCHEMA_VIOLATION` error for rejected Sigma rule paths."""
    return WorkbenchError(ReasonCode.SCHEMA_VIOLATION, detail, http_status=422)


def _validate_sigma_raw_path(raw_path: str | None) -> list[str] | None:
    """Validate lexical safety of `raw_path` and split into clean path segments."""
    if raw_path is None:
        return None
    if not isinstance(raw_path, str):
        raise _sigma_violation("sigma_rules_path must be a string")
    if raw_path == "":
        return None
    if raw_path != raw_path.strip() or not raw_path.strip():
        raise _sigma_violation(
            "sigma_rules_path must not be whitespace or have leading/trailing spaces"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_path):
        raise _sigma_violation("sigma_rules_path must not contain NUL or control characters")
    if raw_path.startswith(("\\\\", "//")):
        raise _sigma_violation("sigma_rules_path must not be a UNC path")
    if ":" in raw_path:
        raise _sigma_violation("sigma_rules_path must not contain drive letters or ':'")
    if (
        raw_path.startswith(("/", "\\"))
        or PurePosixPath(raw_path).is_absolute()
        or PureWindowsPath(raw_path).is_absolute()
        or Path(raw_path).is_absolute()
    ):
        raise _sigma_violation("sigma_rules_path must be a relative path inside configs_dir")

    parts = raw_path.replace("\\", "/").split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        raise _sigma_violation("sigma_rules_path contains unsafe path segments")
    return parts


def _resolve_sigma_subparts(
    parts: list[str],
    configs_root: Path,
    project_root: Path,
) -> list[str]:
    """Strip repo-relative `configs/` prefix when present and block project-root escapes."""
    try:
        configs_rel_parts = configs_root.relative_to(project_root).parts
    except ValueError:
        configs_rel_parts = ()

    if configs_rel_parts and tuple(parts[: len(configs_rel_parts)]) == configs_rel_parts:
        sub_parts = parts[len(configs_rel_parts) :]
        if not sub_parts:
            raise _sigma_violation("sigma_rules_path must point to a rule file inside configs_dir")
        return sub_parts

    proj_cand = project_root / Path(*parts)
    try:
        proj_resolved = proj_cand.resolve()
    except OSError as exc:
        raise _sigma_violation("Invalid sigma_rules_path") from exc
    if proj_cand.exists() and not proj_resolved.is_relative_to(configs_root):
        raise _sigma_violation("sigma_rules_path must reside inside configs_dir")
    return parts


def _walk_and_verify_sigma_path(configs_root: Path, sub_parts: list[str]) -> Path:
    """Walk each segment rejecting symlinks/junctions and verify YAML regular file."""
    cur = configs_root
    for seg in sub_parts:
        cur = cur / seg
        if _is_junction_or_symlink(cur):
            raise _sigma_violation("sigma_rules_path must not traverse a symlink or junction")
        if cur.exists():
            try:
                if not cur.resolve().is_relative_to(configs_root):
                    raise _sigma_violation("sigma_rules_path escapes configs_dir")
            except OSError as exc:
                raise _sigma_violation("Invalid sigma_rules_path") from exc

    try:
        resolved = cur.resolve()
    except OSError as exc:
        raise _sigma_violation("Invalid sigma_rules_path") from exc

    if not resolved.is_relative_to(configs_root) or resolved == configs_root:
        raise _sigma_violation("sigma_rules_path escapes configs_dir")
    if resolved.suffix.lower() not in _SIGMA_ALLOWED_SUFFIXES:
        raise _sigma_violation(
            "sigma_rules_path must reference a .yml or .yaml file inside configs_dir"
        )
    if not resolved.is_file():
        raise _sigma_violation("sigma_rules_path does not exist inside configs_dir")
    return resolved


def resolve_sigma_rules_path(
    config: WorkbenchConfig,
    raw_path: str | None,
) -> Path | None:
    """Strictly contain `sigma_rules_path` inside `config.configs_dir`.

    Rejects absolute paths, `..`, `.`, UNC (`\\\\`/`//`), `:` (drive letters & ADS),
    NUL/control characters, symlinks/junctions, non-YAML files, and escapes outside
    `config.configs_dir` with `WorkbenchError(ReasonCode.SCHEMA_VIOLATION, ..., 422)`.
    """
    parts = _validate_sigma_raw_path(raw_path)
    if parts is None:
        return None
    configs_root = config.configs_dir.resolve()
    project_root = config.project_root.resolve()
    sub_parts = _resolve_sigma_subparts(parts, configs_root, project_root)
    return _walk_and_verify_sigma_path(configs_root, sub_parts)


def format_sigma_rules_relpath(config: WorkbenchConfig, resolved: Path) -> str:
    """Format a validated Sigma rules path for `CaseBundle.sigma_rules_path`."""
    project_root = config.project_root.resolve()
    try:
        return resolved.relative_to(project_root).as_posix()
    except ValueError:
        return resolved.as_posix()


def _should_use_http_mock_llm(config: WorkbenchConfig) -> bool:
    """Return True when mock mode should contact `mock-llm` over real HTTP."""
    if config.use_http_mock_llm:
        return True
    raw = os.getenv("WORKBENCH_USE_HTTP_MOCK_LLM", "").strip().lower()
    return raw in _TRUTHY_ENV_VALUES


def _load_mock_es_fixtures(
    config: WorkbenchConfig,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Load configured Tier-1 mock pipelines and index mappings from `configs/fixtures`."""
    initial_pipelines: dict[str, dict[str, Any]] = {}
    index_mappings: dict[str, dict[str, Any]] = {}
    fixtures_dir = config.configs_dir / "fixtures"
    for pipe_id, defaults in _stream_fixture_registry(config).items():
        if defaults.base_pipeline_file:
            base_pipe_path = fixtures_dir / defaults.base_pipeline_file
            if base_pipe_path.is_file():
                initial_pipelines[pipe_id] = json.loads(
                    base_pipe_path.read_text(encoding="utf-8")
                )
        if defaults.index_mapping_file:
            mapping_path = fixtures_dir / defaults.index_mapping_file
            if mapping_path.is_file():
                index_mappings[pipe_id] = json.loads(mapping_path.read_text(encoding="utf-8"))
    return (initial_pipelines, index_mappings)


def build_local_adapters(config: WorkbenchConfig) -> tuple[ESAdapter, LLMAdapter]:
    """Instantiate live or mock ES + LLM adapters for the API or direct CLI."""
    if config.adapter_mode == "live":
        es: ESAdapter = DockerESAdapter(
            eval_container=config.eval_es_container,
            sandbox_container=config.sandbox_es_container,
            ca_cert_path=config.es_ca_cert_path,
            allow_insecure_tls=config.es_allow_insecure_tls,
        )
        llm: LLMAdapter = HttpLLMAdapter(
            base_url=config.llm_base_url,
            api_key_file=config.llm_api_key_file,
        )
        return (es, llm)

    initial_pipelines, index_mappings = _load_mock_es_fixtures(config)
    es_mock: ESAdapter = MockESAdapter(
        initial_pipelines=initial_pipelines,
        index_mappings=index_mappings,
    )
    if _should_use_http_mock_llm(config):
        llm_http_mock: LLMAdapter = HttpLLMAdapter(
            base_url=config.llm_base_url,
            api_key_file=config.llm_api_key_file,
            declare_mock=True,
        )
        return (es_mock, llm_http_mock)
    return (es_mock, MockLLMAdapter(scenario="valid_asa_patch"))


def _simulate_batch_passing_events(
    *,
    batch_passing: list[dict[str, Any]],
    exp_by_id: dict[str, dict[str, Any]],
    base_pipeline_body: dict[str, Any],
    es_read: ESReadClient,
) -> list[dict[str, Any]]:
    """Populate missing `expected` baseline docs for passing batch events via sandbox-es."""
    resolved_old: list[dict[str, Any]] = []
    need_sim: list[tuple[int, dict[str, Any]]] = []
    for ev in batch_passing:
        cloned = dict(ev)
        raw_msg = str(cloned.get("message", ""))
        raw_eid = str(cloned.get("event_id", ""))
        eid = (
            raw_eid
            if _HEX64_RE.fullmatch(raw_eid) is not None
            else sha256_hex(raw_msg.encode("utf-8"))
        )
        if not isinstance(cloned.get("expected"), dict) and eid not in exp_by_id:
            need_sim.append((len(resolved_old), cloned))
        resolved_old.append(cloned)
    if not need_sim:
        return resolved_old
    try:
        sim_resp = es_read.simulate(
            "sandbox-es",
            base_pipeline_body,
            [{"_source": {"message": str(ev.get("message", ""))}} for _, ev in need_sim],
            verbose=False,
        )
        sim_docs = sim_resp.get("docs", [])
        if isinstance(sim_docs, list):
            for (pos, _), sim_entry in zip(need_sim, sim_docs, strict=False):
                if isinstance(sim_entry, dict) and sim_entry.get("error") is None:
                    src = sim_entry.get("doc", {}).get("_source")
                    if isinstance(src, dict):
                        resolved_old[pos]["expected"] = src
    except WorkbenchError as exc:
        logger.debug(
            "Passing-event baseline simulation skipped (%s)",
            exc.reason_code.value,
        )
    return resolved_old


def _collect_oracle_legacy_events(
    *,
    all_failing_ids: set[str],
    exp_by_id: dict[str, dict[str, Any]],
    base_pipeline_body: dict[str, Any],
    es_read: ESReadClient,
) -> list[dict[str, Any]]:
    """Derive legacy G1 regression events from non-failing oracle docs matching base output."""
    candidates: list[tuple[str, str, str, dict[str, Any]]] = []
    for eid, exp_doc in exp_by_id.items():
        if eid in all_failing_ids:
            continue
        msg = exp_doc.get("message")
        if not isinstance(msg, str) or not msg:
            continue
        obs = exp_doc.get("observer")
        device = (
            str(obs.get("hostname"))
            if isinstance(obs, dict) and obs.get("hostname")
            else "legacy-device"
        )
        candidates.append((eid, device, msg, exp_doc))

    if not candidates:
        return []
    resolved_old: list[dict[str, Any]] = []
    try:
        sim_resp = es_read.simulate(
            "sandbox-es",
            base_pipeline_body,
            [{"_source": {"message": msg}} for _, _, msg, _ in candidates],
            verbose=False,
        )
        sim_docs = sim_resp.get("docs", [])
        if isinstance(sim_docs, list):
            for (eid, device, msg, exp_doc), sim_entry in zip(
                candidates, sim_docs, strict=False
            ):
                if isinstance(sim_entry, dict) and sim_entry.get("error") is None:
                    src = sim_entry.get("doc", {}).get("_source")
                    if isinstance(src, dict) and canonical_json_bytes(
                        src
                    ) == canonical_json_bytes(exp_doc):
                        resolved_old.append(
                            {
                                "event_id": eid,
                                "device": device,
                                "message": msg,
                                "expected": exp_doc,
                            }
                        )
    except WorkbenchError as exc:
        logger.debug("Oracle legacy candidate simulation skipped (%s)", exc.reason_code.value)
    return resolved_old


def _load_fixture_old_events(
    *,
    pipeline_id: str,
    base_pipeline_body: dict[str, Any],
    es_read: ESReadClient,
    config: WorkbenchConfig,
) -> list[dict[str, Any]]:
    """Load registered Tier-1 fixture old events for `pipeline_id` and simulate baselines."""
    defaults = _lookup_stream_fixture_defaults(config, pipeline_id)
    if defaults is None or not defaults.old_events_file:
        return []
    old_fixture = config.configs_dir / "fixtures" / defaults.old_events_file
    if not old_fixture.is_file():
        return []
    resolved_old: list[dict[str, Any]] = []
    try:
        fixture_events = [
            json.loads(line)
            for line in old_fixture.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        sim_resp = es_read.simulate(
            "sandbox-es",
            base_pipeline_body,
            [
                {"_source": {"message": str(ev.get("message", ""))}}
                for ev in fixture_events
                if isinstance(ev, dict)
            ],
            verbose=False,
        )
        sim_docs = sim_resp.get("docs", [])
        if isinstance(sim_docs, list):
            for ev, sim_entry in zip(fixture_events, sim_docs, strict=False):
                if (
                    isinstance(ev, dict)
                    and isinstance(sim_entry, dict)
                    and sim_entry.get("error") is None
                ):
                    src = sim_entry.get("doc", {}).get("_source")
                    if isinstance(src, dict):
                        ev_copy = dict(ev)
                        ev_copy.setdefault("expected", src)
                        resolved_old.append(ev_copy)
    except (OSError, ValueError, WorkbenchError) as exc:
        logger.debug("Fixture old-event fallback skipped (%s)", exc.__class__.__name__)
    return resolved_old


def _legacy_layout_variant(pipeline_id: str, message: str) -> str | None:
    """One compatibility example for each supported family of alternate layouts."""
    if pipeline_id == "logs-pfsense.log-default":
        header, marker, payload = message.partition(" - - ")
        columns = payload.split(",")
        if marker and len(columns) >= 12 and columns[8] == "4":
            # The sub-rule, anchor and ECN columns can be empty on the older layout.
            columns[1] = columns[2] = columns[10] = ""
            return header + marker + ",".join(columns)
    elif pipeline_id == "logs-zeek.connection-default":
        fields = message.split("\t")
        if len(fields) >= 7:
            fields[2], fields[4] = "2001:db8:1::10", "2001:db8:2::20"
            return "\t".join(fields)
    return None


def _resolve_old_events_for_scan(
    *,
    pipeline_id: str,
    base_pipeline_body: dict[str, Any],
    old_events: list[dict[str, Any]] | None,
    batch_passing: list[dict[str, Any]],
    all_failing_ids: set[str],
    exp_by_id: dict[str, dict[str, Any]],
    es_read: ESReadClient,
    config: WorkbenchConfig,
) -> list[dict[str, Any]]:
    """Resolve legacy G1 regression events from explicit input, batch, oracle, or fixtures."""
    old = _collect_old_events_for_scan(
        pipeline_id=pipeline_id, base_pipeline_body=base_pipeline_body, old_events=old_events,
        batch_passing=batch_passing, all_failing_ids=all_failing_ids, exp_by_id=exp_by_id,
        es_read=es_read, config=config,
    )
    # Freeze a bounded, baseline-derived example at scan time. G1, the receipt's
    # input digest and post-release replay then use the very same legacy set.
    seen = {str(ev.get("message", "")) for ev in old}
    for event in old:
        variant = _legacy_layout_variant(pipeline_id, str(event.get("message", "")))
        if variant is None or variant in seen:
            continue
        docs = es_read.simulate(
            "eval-es", base_pipeline_body, [{"_source": {"message": variant}}]
        ).get("docs", [])
        if len(docs) != 1:
            raise WorkbenchError(
                ReasonCode.ES_ERROR, "Missing legacy layout result", http_status=503
            )
        # Only demand compatibility with inputs the deployed parser already accepts.
        if docs[0].get("error") is not None:
            return old
        expected = docs[0].get("doc", {}).get("_source")
        if not isinstance(expected, dict):
            raise WorkbenchError(
                ReasonCode.ES_ERROR, "Malformed legacy layout result", http_status=503
            )
        return [*old, {
            "event_id": sha256_hex(variant.encode()), "message": variant,
            "device": event.get("device"), "expected": expected,
        }]
    return old


def _collect_old_events_for_scan(
    *,
    pipeline_id: str,
    base_pipeline_body: dict[str, Any],
    old_events: list[dict[str, Any]] | None,
    batch_passing: list[dict[str, Any]],
    all_failing_ids: set[str],
    exp_by_id: dict[str, dict[str, Any]],
    es_read: ESReadClient,
    config: WorkbenchConfig,
) -> list[dict[str, Any]]:
    """Resolve legacy G1 regression events from explicit input, batch, oracle, or fixtures."""
    if old_events is not None:
        return [dict(ev) for ev in old_events]
    if batch_passing:
        return _simulate_batch_passing_events(
            batch_passing=batch_passing,
            exp_by_id=exp_by_id,
            base_pipeline_body=base_pipeline_body,
            es_read=es_read,
        )
    resolved_old = _collect_oracle_legacy_events(
        all_failing_ids=all_failing_ids,
        exp_by_id=exp_by_id,
        base_pipeline_body=base_pipeline_body,
        es_read=es_read,
    )
    if resolved_old:
        return resolved_old
    return _load_fixture_old_events(
        pipeline_id=pipeline_id,
        base_pipeline_body=base_pipeline_body,
        es_read=es_read,
        config=config,
    )


def _resolve_index_mapping_for_scan(
    *,
    pipeline_id: str,
    index_mapping: dict[str, Any] | None,
    es_read: ESReadClient,
    config: WorkbenchConfig,
) -> dict[str, Any]:
    """Resolve destination index mapping from explicit input, ES, or registered fixtures."""
    if index_mapping is not None:
        return dict(index_mapping)
    resolved_mapping: dict[str, Any] = {}
    try:
        cand_map = es_read.get_index_mapping(pipeline_id)
        if isinstance(cand_map, dict) and cand_map:
            resolved_mapping = cand_map
    except WorkbenchError as exc:
        logger.debug("ES index mapping lookup skipped (%s)", exc.reason_code.value)
        resolved_mapping = {}

    if not resolved_mapping:
        defaults = _lookup_stream_fixture_defaults(config, pipeline_id)
        if defaults is not None and defaults.index_mapping_file:
            map_path = config.configs_dir / "fixtures" / defaults.index_mapping_file
            if map_path.is_file():
                try:
                    loaded_map = json.loads(map_path.read_text(encoding="utf-8"))
                    if isinstance(loaded_map, dict):
                        resolved_mapping = loaded_map
                except (OSError, ValueError) as exc:
                    logger.debug(
                        "Fixture index mapping fallback skipped (%s)",
                        exc.__class__.__name__,
                    )
    return resolved_mapping


def _resolve_default_sigma_rules(
    *,
    config: WorkbenchConfig,
    stream: str,
    pipeline_id: str,
    sigma_rules_path: str | None,
    validated_sigma: Path | None,
) -> str:
    """Resolve effective `CaseBundle.sigma_rules_path` from explicit path or stream defaults."""
    if validated_sigma is not None:
        return format_sigma_rules_relpath(config, validated_sigma)
    if sigma_rules_path == "":
        return ""
    defaults = _lookup_stream_fixture_defaults(config, pipeline_id, stream=stream)
    if defaults is not None and defaults.sigma_rules_file:
        default_path = config.configs_dir / "fixtures" / defaults.sigma_rules_file
        if default_path.is_file():
            return format_sigma_rules_relpath(config, default_path.resolve())
    return ""


def materialize_scan_case_bundles(
    *,
    db: Database,
    scan_result: c1_monitor.ScanResult,
    stream: str,
    pipeline_id: str,
    events: list[dict[str, Any]],
    oracle: dict[str, Any] | None,
    old_events: list[dict[str, Any]] | None,
    index_mapping: dict[str, Any] | None,
    sigma_rules_path: str | None,
    es_read: ESReadClient,
    cas: CASStore,
    config: WorkbenchConfig,
    base_pipeline_override: dict[str, Any] | None = None,
) -> None:
    """Persist a `CaseBundle` for every detected incident so `submit`/`oracle` work immediately."""
    validated_sigma = resolve_sigma_rules_path(config, sigma_rules_path)

    if scan_result.reason_code is not None or not scan_result.incidents:
        return

    # A failed read is raised, not skipped: the scan must not hand back case IDs that were
    # never stored. Scanning the same lines again finds the same incident and stores its case.
    base_pipeline_body = (
        base_pipeline_override
        if base_pipeline_override is not None
        else es_read.get_pipeline("sandbox-es", pipeline_id)
    )

    indexed_events: list[tuple[str, dict[str, Any]]] = []
    for ev in events:
        raw_msg = str(ev.get("message", ""))
        raw_eid = str(ev.get("event_id", ""))
        eid = (
            raw_eid
            if _HEX64_RE.fullmatch(raw_eid) is not None
            else sha256_hex(raw_msg.encode("utf-8"))
        )
        indexed_events.append((eid, ev))

    all_failing_ids: set[str] = {
        str(eid)
        for inc in scan_result.incidents
        for eid in inc.get("failing_event_ids", [])
        if isinstance(eid, str)
    }
    batch_passing = [ev for eid, ev in indexed_events if eid not in all_failing_ids]

    resolved_oracle: dict[str, Any] = dict(oracle) if isinstance(oracle, dict) else {}
    raw_exp_map = resolved_oracle.get("expected_by_event_id")
    exp_by_id: dict[str, dict[str, Any]] = (
        {str(k): v for k, v in raw_exp_map.items() if isinstance(v, dict)}
        if isinstance(raw_exp_map, dict)
        else {}
    )

    resolved_old_events = _resolve_old_events_for_scan(
        pipeline_id=pipeline_id,
        base_pipeline_body=base_pipeline_body,
        old_events=old_events,
        batch_passing=batch_passing,
        all_failing_ids=all_failing_ids,
        exp_by_id=exp_by_id,
        es_read=es_read,
        config=config,
    )
    resolved_mapping = _resolve_index_mapping_for_scan(
        pipeline_id=pipeline_id,
        index_mapping=index_mapping,
        es_read=es_read,
        config=config,
    )
    resolved_sigma = _resolve_default_sigma_rules(
        config=config,
        stream=stream,
        pipeline_id=pipeline_id,
        sigma_rules_path=sigma_rules_path,
        validated_sigma=validated_sigma,
    )

    # Rescans can derive the same case ID for different batches. Serialize case
    # replacement with enqueue and preflight the whole batch before writing any file.
    with db.write_tx() as conn:
        for item in scan_result.incidents:
            cid = item.get("case_id")
            if isinstance(cid, str) and cid and any(
                db.count_jobs(case_id=cid, state=state, conn=conn)
                for state in ("queued", "running")
            ):
                raise WorkbenchError(
                    ReasonCode.ILLEGAL_TRANSITION,
                    "A queued or running job still uses this case. Retry the scan after it ends.",
                    http_status=409,
                )
        for incident, inc_digest in zip(
            scan_result.incidents,
            scan_result.incident_digests,
            strict=True,
        ):
            inc_case_id = incident.get("case_id")
            if not isinstance(inc_case_id, str) or not inc_case_id:
                continue
            inc_fail_ids = {str(x) for x in incident.get("failing_event_ids", [])}
            inc_failing = [ev for eid, ev in indexed_events if eid in inc_fail_ids]
            if not inc_failing:
                continue
            c2_store.create_case_bundle(
                case_id=inc_case_id,
                stream=stream,
                base_pipeline=pipeline_id,
                base_pipeline_body=base_pipeline_body,
                incident_sha256=inc_digest,
                failing_events=inc_failing,
                passing_events=batch_passing,
                old_events=resolved_old_events,
                oracle=resolved_oracle,
                index_mapping=resolved_mapping,
                sigma_rules_path=resolved_sigma,
                config=config,
                cas=cas,
            )


def build_job_detail_dict(
    db: Database,
    outbox: OutboxWriter,
    cas: CASStore,
    job_id: str,
    *,
    config: WorkbenchConfig | None = None,
    job: JobRow | None = None,
) -> dict[str, Any]:
    """Build a canonical job-detail dict using indexed SQLite lookups (no full outbox scan)."""
    _ = outbox  # Retained in canonical control-plane signature
    with db.read_conn() as rconn:
        resolved_job = job if job is not None else db.get_job(job_id, conn=rconn)
        if resolved_job is None:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                f"Job not found: {job_id}",
                http_status=404,
            )
        attempts_used = db.count_job_attempts(resolved_job.job_id, conn=rconn)
        latest_receipt = db.get_latest_receipt_for_job(resolved_job.job_id, conn=rconn)
        approval = db.get_approval_for_job(resolved_job.job_id, conn=rconn)
        latest_rec = db.get_latest_outbox_record_for_job(resolved_job.job_id, conn=rconn)

    reports_dir = config.reports_dir if config is not None else (cas.cas_dir.parent / "reports")
    report_available = (reports_dir / f"{resolved_job.job_id}.html").is_file()
    timings: dict[str, float | None] | None = None
    if latest_rec is not None and isinstance(latest_rec.get("timings_ms"), dict):
        timings = dict(latest_rec["timings_ms"])

    return {
        "job_id": resolved_job.job_id,
        "stream": resolved_job.stream,
        "case_id": resolved_job.case_id,
        "method": resolved_job.method,
        "mode": resolved_job.mode,
        "state": resolved_job.state,
        "reason_code": resolved_job.reason_code,
        "queued_at": resolved_job.queued_at,
        "attempts_used": attempts_used,
        "latest_receipt_sha256": (
            str(latest_receipt["receipt_sha256"]) if latest_receipt is not None else None
        ),
        "approval_sha256": (str(approval["approval_sha256"]) if approval is not None else None),
        "report_available": report_available,
        "timings_ms": timings,
    }


def compute_status_and_metrics(
    db: Database,
    outbox: OutboxWriter,
    config: WorkbenchConfig,
    *,
    es_read: ESReadClient | None = None,
    llm: LLMAdapter | None = None,
    include_metrics: bool = True,
    extra_refuse_run: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Compute status & operational telemetry via `GROUP BY state` and SQLite `json_extract`."""
    alarm_state = outbox.get_system_alarm_state()
    with db.read_conn() as rconn:
        release_pending = db.has_unsettled_releases(conn=rconn)
        jobs_by_state = db.count_jobs_by_state(conn=rconn)
        running = db.list_jobs(state="running", limit=1, conn=rconn)
        active_streams = db.list_active_streams(conn=rconn)
        head_seq, _ = db.get_chain_head(conn=rconn)

        metrics_dict: dict[str, Any] = {}
        if include_metrics:
            cnt_row = rconn.execute("SELECT COUNT(*) AS cnt FROM record_outbox").fetchone()
            total_records = 0 if cnt_row is None else int(cnt_row["cnt"])
            metric_rows = rconn.execute(
                """
                SELECT
                    json_extract(record_json, '$.metrics.ttft_ms') AS ttft_ms,
                    json_type(record_json, '$.metrics.ttft_ms') AS ttft_type,
                    json_extract(record_json, '$.metrics.itl_ms') AS itl_ms,
                    json_type(record_json, '$.metrics.itl_ms') AS itl_type,
                    json_extract(record_json, '$.metrics.overall_pass') AS overall_pass,
                    json_type(record_json, '$.metrics.overall_pass') AS op_type
                FROM record_outbox
                WHERE json_type(record_json, '$.metrics.ttft_ms') IN ('integer', 'real')
                   OR json_type(record_json, '$.metrics.itl_ms') IN ('integer', 'real')
                   OR json_type(record_json, '$.metrics.overall_pass') IN ('true', 'false')
                """
            ).fetchall()

            ttft_vals: list[float] = []
            itl_vals: list[float] = []
            gate_total = 0
            gate_passed = 0
            for row in metric_rows:
                if row["ttft_type"] in ("integer", "real"):
                    ttft_vals.append(float(row["ttft_ms"]))
                if row["itl_type"] in ("integer", "real"):
                    itl_vals.append(float(row["itl_ms"]))
                if row["op_type"] in ("true", "false"):
                    gate_total += 1
                    if row["op_type"] == "true":
                        gate_passed += 1

            metrics_dict = {
                "total_records": total_records,
                "jobs_by_state": jobs_by_state,
                "ttft_ms_p50": percentile(ttft_vals, 50.0),
                "ttft_ms_p95": percentile(ttft_vals, 95.0),
                "itl_ms_p50": percentile(itl_vals, 50.0),
                "itl_ms_p95": percentile(itl_vals, 95.0),
                "gate_pass_rate": round(gate_passed / gate_total, 4) if gate_total > 0 else None,
            }

    status_dict: dict[str, Any] = {
        "adapter_mode": adapter_mode_for(config, es_read=es_read, llm=llm),
        "rsigma_mode": rsigma_mode_for(config),
        "refuse_run": bool(alarm_state.refuse_run or extra_refuse_run or release_pending),
        "open_alarms": alarm_state.open_alarms,
        "queue_depth": int(jobs_by_state.get("queued", 0)),
        "running_job_id": running[0].job_id if running else None,
        "active_streams": active_streams,
        "chain_head_seq": head_seq,
    }
    return (status_dict, metrics_dict)


def encode_manual_patch_bytes(payload: dict[str, Any] | str | None) -> bytes | None:
    """Encode a manual patch DTO (`str` or `dict`) to UTF-8 bytes and enforce the 64 KiB cap."""
    if payload is None:
        return None
    if isinstance(payload, str):
        raw = payload.encode("utf-8")
    else:
        raw = json.dumps(
            payload,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    if len(raw) > MAX_MANUAL_PATCH_BYTES:
        raise WorkbenchError(
            ReasonCode.OVERSIZE,
            f"manual_patch_json exceeds maximum allowed {MAX_MANUAL_PATCH_BYTES} bytes",
            http_status=422,
        )
    return raw


def _persist_new_manual_patch(directory: Path, job_id: str, data: bytes) -> None:
    """Durably stage input while the new queue row is still invisible to other workers."""
    path = directory / f"{job_id}.manual.json"
    created = False
    try:
        with path.open("xb") as output:
            created = True
            output.write(data)
            output.flush()
            durable_fsync(output.fileno())
        if os.name == "posix":
            parent_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
    except OSError as exc:
        if created:
            path.unlink(missing_ok=True)
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR, "Could not persist manual input", http_status=503
        ) from exc


def clean_uncommitted_manual_inputs(db: Database, directory: Path) -> None:
    """Remove only generated manual inputs whose queue insert never committed."""
    with db.write_tx() as conn:
        for path in directory.glob("job-*.manual.json"):
            if re.fullmatch(r"job-[a-f0-9]{12}\.manual\.json", path.name):
                job_id = path.name.removesuffix(".manual.json")
                if db.get_job(job_id, conn=conn) is None:
                    path.unlink(missing_ok=True)


def submit_job(
    *,
    case_id: str,
    stream: str,
    method: str,
    mode: str,
    manual_bytes: bytes | None,
    run_immediately: bool,
    db: Database,
    outbox: OutboxWriter,
    worker: RepairWorker,
    config: WorkbenchConfig,
    extra_refuse_run: bool = False,
) -> JobRow:
    """Validate refuse_run, case existence, and manual patch cap; enqueue and optionally execute."""
    if mode != "workflow":
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION, "Benchmark runs require the evaluator", http_status=422
        )
    if extra_refuse_run or outbox.get_system_alarm_state().refuse_run:
        raise WorkbenchError(
            ReasonCode.REFUSE_RUN,
            "Cannot submit jobs while system refuse_run alarm is active",
            http_status=503,
        )

    bundle = c2_store.load_case_bundle(case_id, config.cases_dir)
    if bundle.stream != stream:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION, "Case belongs to a different stream", http_status=409
        )

    if method == "manual":
        if manual_bytes is None:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                "Manual job submission requires manual_patch_json",
                http_status=422,
            )
        if len(manual_bytes) > MAX_MANUAL_PATCH_BYTES:
            raise WorkbenchError(
                ReasonCode.OVERSIZE,
                f"manual_patch_json exceeds maximum allowed {MAX_MANUAL_PATCH_BYTES} bytes",
                http_status=422,
            )

    job_id = f"job-{uuid.uuid4().hex[:12]}"
    with db.write_tx() as conn:
        db.require_settled_releases(conn=conn)
        if outbox.get_system_alarm_state().refuse_run:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN, "Alarm active at job admission", http_status=503
            )
        if c2_store.load_case_bundle(case_id, config.cases_dir) != bundle:
            raise WorkbenchError(
                ReasonCode.ILLEGAL_TRANSITION,
                "Case changed during submission. Retry.",
                http_status=409,
            )
        job = db.enqueue_job(
            job_id=job_id, stream=stream, case_id=case_id, method=method, mode=mode, conn=conn
        )
        if method == "manual" and manual_bytes is not None:
            _persist_new_manual_patch(config.cases_dir, job_id, manual_bytes)
    if run_immediately:
        job = worker.run_job_by_id(job_id, manual_patch_bytes=manual_bytes)
    return job


def approve_job_receipt(
    *,
    job_id: str,
    receipt_sha256: str,
    approver: str,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    es_read: ESReadClient,
    config: WorkbenchConfig,
) -> dict[str, Any]:
    """Load current oracle/env/bundle/live-base digests and approve `receipt_sha256`."""
    job = db.get_job(job_id)
    if job is None:
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Job not found: {job_id}",
            http_status=404,
        )
    bundle = c2_store.load_case_bundle(job.case_id, config.cases_dir)
    env_sha = c6_c7_gates.resolve_environment_sha256(config)
    bun_sha = c6_c7_gates.compute_bundle_sha256(config, schemas)
    live_pipe = es_read.get_pipeline("sandbox-es", bundle.base_pipeline)
    live_base_sha = sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(live_pipe)))

    approval_doc, approval_sha = c8_report.approve_receipt(
        job_id=job_id,
        receipt_sha256=receipt_sha256,
        approver=approver,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=config,
        current_oracle_sha256=bundle.oracle_sha256,
        current_env_sha256=env_sha,
        current_bundle_sha256=bun_sha,
        live_base_sha256=live_base_sha,
    )
    updated = db.get_job(job_id)
    return {
        "approval_sha256": approval_sha,
        "job_id": job_id,
        "approval_kind": str(approval_doc["approval_kind"]),
        "report_sha256": str(approval_doc["report_sha256"]),
        "state": updated.state if updated is not None else "approved",
    }


def activate_approved_job(
    *,
    job_id: str,
    pipeline_id: str,
    es_adapter: ESAdapter,
    es_read: ESReadClient,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
) -> dict[str, Any]:
    """Load current case bundle & digests and execute C9 activation for `job_id`."""
    job = db.get_job(job_id)
    if job is None:
        raise WorkbenchError(
            ReasonCode.ILLEGAL_TRANSITION,
            f"Job not found: {job_id}",
            http_status=404,
        )
    bundle = c2_store.load_case_bundle(job.case_id, config.cases_dir)
    env_sha = c6_c7_gates.resolve_environment_sha256(config)
    bun_sha = c6_c7_gates.compute_bundle_sha256(config, schemas)
    outcome = c9_release.activate_job(
        job_id=job_id,
        pipeline_id=pipeline_id,
        es_adapter=es_adapter,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=config,
        current_oracle_sha256=bundle.oracle_sha256,
        current_env_sha256=env_sha,
        current_bundle_sha256=bun_sha,
        expected_old_events=bundle.old_events,
    )
    updated = db.get_job(job_id)
    return {
        "ok": outcome.ok,
        "stream": outcome.stream,
        "seq": outcome.seq,
        "parser_sha256": outcome.parser_sha256,
        "manifest_sha256": outcome.manifest_sha256,
        "state": updated.state if updated is not None else "activated",
        "reason_code": outcome.reason_code.value if outcome.reason_code is not None else None,
        "reinstalled_prior_sha256": outcome.reinstalled_prior_sha256,
        "post_release_check": outcome.post_release_check,
    }


def resolve_ack_stream_map(
    *,
    stream: str,
    pipeline_id: str,
    db: Database,
    config: WorkbenchConfig,
    explicit_map: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build active-stream -> pipeline_id map for `ack_alarms` using CaseBundle metadata.

    Preserves fail-closed behavior: active streams with zero or ambiguous `base_pipeline`
    mappings are intentionally omitted so `c9_release.ack_alarms` refuses with `REFUSE_RUN`.
    """
    stream_map: dict[str, str] = {}
    if explicit_map is not None:
        for k, v in explicit_map.items():
            stream_map[k] = v
    if stream in stream_map and stream_map[stream] != pipeline_id:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Conflicting pipeline_id mapping supplied for stream '{stream}'",
            http_status=422,
        )
    stream_map[stream] = pipeline_id
    return resolve_active_stream_map(db=db, config=config, known=stream_map)


def resolve_active_stream_map(
    *,
    db: Database,
    config: WorkbenchConfig,
    known: dict[str, str] | None = None,
) -> dict[str, str]:
    """Active-stream -> pipeline_id map: `known`, then the operator's registry, then stored cases.

    The registry names the one pipeline a stream is released to, and activation enforces it,
    so a stored case can only speak for a stream the registry does not list. An active stream
    left with no pipeline or several is left out: `ack_alarms` then refuses, and the start-up
    check reports that stream as not compared.
    """
    stream_map = dict(known or {})
    missing = set(db.list_active_streams()) - set(stream_map.keys())
    candidates: dict[str, set[str]] = {s: set() for s in missing}
    for pipeline_id, spec in config.default_stream_fixtures.items():
        if spec.get("stream") in candidates:
            candidates[spec["stream"]].add(pipeline_id)
    unregistered = {s for s, pipes in candidates.items() if not pipes}

    for case_file in sorted(config.cases_dir.glob("*.json")) if unregistered else ():
        if case_file.name.endswith(".manual.json"):
            continue
        try:
            data = json.loads(case_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        st = data.get("stream")
        bp = data.get("base_pipeline")
        if isinstance(st, str) and st in unregistered and isinstance(bp, str) and bp.strip():
            candidates[st].add(bp.strip())

    for st, pipes in candidates.items():
        if len(pipes) == 1:
            stream_map[st] = next(iter(pipes))
    return stream_map


__all__ = [
    "MAX_MANUAL_PATCH_BYTES",
    "activate_approved_job",
    "adapter_mode_for",
    "approve_job_receipt",
    "build_job_detail_dict",
    "build_local_adapters",
    "compute_status_and_metrics",
    "encode_manual_patch_bytes",
    "format_sigma_rules_relpath",
    "load_api_bearer_token",
    "materialize_scan_case_bundles",
    "percentile",
    "resolve_ack_stream_map",
    "resolve_active_stream_map",
    "resolve_sigma_rules_path",
    "rsigma_mode_for",
    "submit_job",
]
