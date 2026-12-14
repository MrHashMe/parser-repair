"""Integration tests for ADR-020 ES single-writer gateway (core/es_access.py)."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import pytest

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.core.es_access import (
    ROLE_C9,
    ROLE_G5_SIM,
    ROLE_READ,
    ESReadClient,
    write_pipeline_c9_only,
)
from parser_repair.core.schemas import (
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.errors import ReasonCode, WorkbenchError

REPO_ROOT = Path(__file__).resolve().parents[2]


class _SpyESAdapter(MockESAdapter):
    """Records every role & method invoked to prove ESReadClient never uses ROLE_C9."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.recorded_calls: list[tuple[str, str, str]] = []

    def simulate_pipeline(self, node: Any, role: str, pipeline: dict[str, Any], docs: list[dict[str, Any]], *, verbose: bool = False) -> dict[str, Any]:
        self.recorded_calls.append(("simulate_pipeline", node, role))
        return super().simulate_pipeline(node, role, pipeline, docs, verbose=verbose)

    def simulate_ingest_index(self, node: Any, role: str, index: str, pipeline: dict[str, Any], docs: list[dict[str, Any]]) -> dict[str, Any]:
        self.recorded_calls.append(("simulate_ingest_index", node, role))
        return super().simulate_ingest_index(node, role, index, pipeline, docs)

    def count_index_docs(self, node: Any, role: str, index: str) -> int:
        self.recorded_calls.append(("count_index_docs", node, role))
        return super().count_index_docs(node, role, index)

    def get_pipeline(self, node: Any, role: str, pipeline_id: str) -> dict[str, Any]:
        self.recorded_calls.append(("get_pipeline", node, role))
        return super().get_pipeline(node, role, pipeline_id)

    def put_pipeline(self, node: Any, role: str, pipeline_id: str, body: dict[str, Any]) -> dict[str, Any]:
        self.recorded_calls.append(("put_pipeline", node, role))
        return super().put_pipeline(node, role, pipeline_id, body)


def test_es_read_client_never_uses_c9_role_or_writes() -> None:
    p0 = {"description": "base", "processors": [{"set": {"field": "event.module", "value": "cisco_asa"}}]}
    mapping = {"dynamic": "strict", "properties": {"event": {"properties": {"module": {"type": "keyword"}}}}}
    spy = _SpyESAdapter(initial_pipelines={"asa-pipe": p0}, index_mappings={"logs-asa": mapping})
    reader = ESReadClient(spy)

    assert ROLE_READ == "l15-read"
    assert ROLE_G5_SIM == "l15-g5-sim"
    assert ROLE_C9 == "l15-c9"

    assert reader.health("eval-es") is True
    assert reader.health("sandbox-es") is True
    assert reader.simulate("eval-es", p0, [{"_source": {}}])["docs"][0]["doc"]["_source"]["event"]["module"] == "cisco_asa"
    assert reader.simulate_pipeline("sandbox-es", p0, [{"_source": {}}])["docs"][0]["doc"]["_source"]["event"]["module"] == "cisco_asa"
    assert reader.simulate_index_mapping("logs-asa", p0, [{"_source": {}}])["mapping_errors"] == []
    assert reader.simulate_ingest("logs-asa", p0, [{"_source": {}}])["mapping_errors"] == []
    assert reader.count_index_docs("logs-asa") == 0
    assert reader.get_index_count("logs-asa") == 0
    assert strip_es_pipeline_timestamps(reader.get_pipeline("sandbox-es", "asa-pipe")) == p0
    assert reader.get_index_template_hash("logs-asa").startswith("sha256:")

    assert len(spy.recorded_calls) >= 7
    assert all(role != ROLE_C9 for _, _, role in spy.recorded_calls)
    assert all(method != "put_pipeline" for method, _, _ in spy.recorded_calls)


def test_write_pipeline_c9_only_enforces_role_and_canonical_roundtrip() -> None:
    p0 = {"description": "base P0", "processors": [{"set": {"field": "event.module", "value": "cisco_asa"}}]}
    p1 = {"description": "updated P1", "processors": [{"set": {"field": "event.module", "value": "cisco_ftd"}}]}
    spy = _SpyESAdapter(initial_pipelines={"asa-pipe": p0})
    reader = ESReadClient(spy)

    # Reject non-C9 roles with HTTP 403 and ZERO writes
    for bad_role in (ROLE_READ, ROLE_G5_SIM, "admin"):
        with pytest.raises(WorkbenchError) as exc_info:
            write_pipeline_c9_only(spy, "asa-pipe", p1, role=bad_role)
        assert exc_info.value.http_status == 403
        assert exc_info.value.reason_code == ReasonCode.DEPENDENCY_ERROR
    assert all(method != "put_pipeline" for method, _, _ in spy.recorded_calls)

    # Authorized ROLE_C9 write succeeds with canonical timestamp-stripped SHA-256 parity
    resp = write_pipeline_c9_only(spy, "asa-pipe", p1)
    assert resp["acknowledged"] is True
    assert ("put_pipeline", "sandbox-es", ROLE_C9) in spy.recorded_calls

    live_body = reader.get_pipeline("sandbox-es", "asa-pipe")
    assert "created_date_millis" in live_body
    assert "modified_date_millis" in live_body
    expected_sha = sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(p1)))
    live_sha = sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(live_body)))
    assert live_sha == expected_sha


def test_adr020_static_safety_across_owned_layer1_modules() -> None:
    owned_src = [
        REPO_ROOT / "src/parser_repair/adapters/__init__.py",
        REPO_ROOT / "src/parser_repair/adapters/base.py",
        REPO_ROOT / "src/parser_repair/adapters/es_mock.py",
        REPO_ROOT / "src/parser_repair/adapters/es_docker.py",
        REPO_ROOT / "src/parser_repair/adapters/llm_mock.py",
        REPO_ROOT / "src/parser_repair/adapters/llm_http.py",
        REPO_ROOT / "src/parser_repair/core/es_access.py",
        REPO_ROOT / "src/parser_repair/core/rsigma_runner.py",
    ]
    banned_imports = {"pickle", "_pickle", "cPickle", "joblib", "marshal", "shelve", "dill"}
    banned_calls = {"eval", "exec", "__import__"}

    for path in owned_src:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in banned_imports
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in banned_imports
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in banned_calls
                elif isinstance(node.func, ast.Attribute):
                    # Ban yaml.load (must use safe_load / safe_load_all)
                    if isinstance(node.func.value, ast.Name) and node.func.value.id == "yaml":
                        assert node.func.attr != "load"
                    # Ban shell=True anywhere
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                            assert kw.value.value is not True
