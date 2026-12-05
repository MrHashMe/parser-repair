"""Offline contract checks for the opt-in ES differential tool."""
import json
from pathlib import Path

import pytest

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.core.es_access import ESReadClient
from scripts.compare_es_replay import _outcomes, compare_case


def test_replay_compares_all_fixture_pairs(project_root: Path) -> None:
    client = ESReadClient(MockESAdapter())
    paths = sorted((project_root / "configs/fixtures").glob("benchmark_cases*/case_*.json"))
    assert len(paths) == 32
    results = [compare_case(json.loads(p.read_bytes()), client, client) for p in paths]
    assert sum(r["events"] for r in results) == 192
    assert not any(r["mismatches"] for r in results)


def test_missing_output_and_field_type_changes_cannot_pass() -> None:
    with pytest.raises(ValueError, match="Incomplete"):
        _outcomes({"docs": []}, 1)
    with pytest.raises(ValueError, match="Invalid"):
        _outcomes({"docs": [{}]}, 1)
    left = _outcomes({"docs": [{"doc": {"_source": {"port": 80}}}]}, 1)
    right = _outcomes({"docs": [{"doc": {"_source": {"port": "80"}}}]}, 1)
    assert left != right
    assert _outcomes({"docs": [None]}, 1) != _outcomes({"docs": [{"error": "parse"}]}, 1)
