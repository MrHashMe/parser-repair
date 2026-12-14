"""Regression coverage for reproducible suite receipts and historical evidence attribution."""

import json
from pathlib import Path

import pytest

from tools import suite_receipt as receipt
from tools.verify_submission import check_historical_records


def test_receipt_binds_reports_inventory_and_tree(tmp_path: Path) -> None:
    src = tmp_path / "src" / "module.py"
    src.parent.mkdir()
    src.write_bytes(b"value = 1\r\n")
    before = receipt.input_digest(tmp_path)
    src.write_bytes(b"value = 1\n")
    assert before == receipt.input_digest(tmp_path)
    art = tmp_path / "artifacts"
    art.mkdir()
    junit = art / "pytest.xml"
    junit.write_bytes(b'<testsuite><testcase classname="tests.test_a" name="test_one"/></testsuite>')
    (art / "coverage.xml").write_bytes(b"<coverage/>")
    expected = receipt.inventory([("tests.test_a", "test_one")])
    receipt.write_run_receipt(tmp_path, art, before, expected, 1, "unit fixture")
    assert receipt.check_run_receipt(tmp_path, art)[0]
    assert json.loads((art / receipt.RECEIPT).read_bytes())["exit_code"] == 1
    (art / "coverage.xml").write_bytes(b"<coverage />")
    assert not receipt.check_run_receipt(tmp_path, art)[0]
    with pytest.raises(ValueError, match="independent"):
        receipt.write_run_receipt(tmp_path, art, before, receipt.inventory([("tests", "other")]),
                                  0, "unit fixture")
    src.write_bytes(b"value = 2\n")
    with pytest.raises(ValueError, match="changed"):
        receipt.write_run_receipt(tmp_path, art, before, expected, 0, "unit fixture")
    assert "inputs" in receipt.check_run_receipt(tmp_path, art)[1]


def test_duplicate_case_ids_are_rejected() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        receipt.inventory([("tests", "a"), ("tests", "a")])


def test_archived_claim_requires_matching_bytes(tmp_path: Path) -> None:
    import hashlib

    base = tmp_path / "docs" / "historical_evidence"
    base.mkdir(parents=True)
    data = b"historical fixture"
    (base / "result.txt").write_bytes(data)
    row = {"path": "result.txt", "kind": "original", "sha256": hashlib.sha256(data).hexdigest()}
    (base / "manifest.json").write_text(json.dumps({"schema": "historical-evidence.v1",
                                                   "files": [row]}), encoding="utf-8")
    result = check_historical_records(tmp_path)
    assert result["ok"] and result["current_deployment_verified"] is False
    (base / "result.txt").write_bytes(b"changed")
    assert check_historical_records(tmp_path)["ok"] is False
