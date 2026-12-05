"""Regression cases for evidence verification, independent of the project's saved reports."""

import json
from pathlib import Path

import pytest

from tools import mutate_check as mut
from tools import verify_submission as verify


def test_request_header_policy_without_transport() -> None:
    from parser_repair.api.app import _is_allowed_loopback_host_header, _validate_bearer_headers_raw
    from parser_repair.errors import WorkbenchError

    for host in (b"localhost:8000", b"127.0.0.1", b"[::1]"):
        assert _is_allowed_loopback_host_header(host)
    assert not _is_allowed_loopback_host_header(b"example.test")
    assert not _is_allowed_loopback_host_header(b"testserver")
    assert _is_allowed_loopback_host_header(b"testserver", allow_testserver=True)
    _validate_bearer_headers_raw([b"Bearer example"], lambda: "example")
    for fields, status in (([], 401), ([b"Bearer different"], 403),
                           ([b"Bearer example", b"Bearer example"], 401)):
        with pytest.raises(WorkbenchError) as error:
            _validate_bearer_headers_raw(fields, lambda: "example")
        assert error.value.http_status == status


def test_cli_refusal_and_timeout_contract_without_transport() -> None:
    from parser_repair.cli.main import _exit_code_for_error, _resolve_http_timeout
    from parser_repair.errors import ReasonCode, WorkbenchError

    assert (
        _exit_code_for_error(WorkbenchError(ReasonCode.REFUSE_RUN, "blocked", http_status=503)) == 2
    )
    assert (
        _exit_code_for_error(
            WorkbenchError(ReasonCode.DEPENDENCY_ERROR, "unavailable", http_status=503)
        )
        == 1
    )
    assert _resolve_http_timeout(1.25) == 1.25
    for value in (0, -1, float("nan"), float("inf")):
        with pytest.raises(WorkbenchError) as error:
            _resolve_http_timeout(value)
        assert error.value.reason_code == ReasonCode.SCHEMA_VIOLATION


@pytest.mark.parametrize("envelope", [False, True])
def test_llm_byte_limit_at_boundary_without_transport(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    envelope: bool,
) -> None:
    from parser_repair.adapters.llm_http import HttpLLMAdapter
    from parser_repair.errors import ReasonCode, WorkbenchError

    adapter = HttpLLMAdapter("http://localhost:8080", tmp_path / "unused")
    for content in ("é" * 4, "é" * 4 + "x"):
        body = (
            json.dumps({"choices": [{"message": {"content": content}}]}).encode()
            if envelope
            else content.encode()
        )
        monkeypatch.setattr(adapter, "_post_chat", lambda *a, data=body, **kwargs: (200, data, 1.0))
        if len(content.encode()) == 8:
            assert (
                adapter.chat_completions({}, timeout_s=1, max_read_bytes=8).raw_bytes
                == content.encode()
            )
        else:
            with pytest.raises(WorkbenchError) as error:
                adapter.chat_completions({}, timeout_s=1, max_read_bytes=8)
            assert error.value.reason_code == ReasonCode.OVERSIZE


def _reports(tmp_path: Path) -> None:
    (tmp_path / "pytest.xml").write_text(
        '<testsuites><testsuite tests="1" errors="0" skipped="0" failures="0">'
        '<testcase classname="sample" name="test_one"/></testsuite></testsuites>',
        encoding="utf-8",
    )
    (tmp_path / "coverage.xml").write_text(
        '<coverage lines-valid="1" lines-covered="1" branches-valid="2" branches-covered="2" '
        'line-rate="1" branch-rate="1"><packages><package><classes>'
        '<class filename="module.py"><lines><line number="1" hits="1" branch="true" '
        'condition-coverage="100% (2/2)"/></lines></class></classes></package></packages></coverage>',
        encoding="utf-8",
    )


@pytest.mark.parametrize("problem", ["missing", "malformed", "failed", "counts", "zero", "skipped"])
def test_junit_requires_successful_executed_cases(tmp_path: Path, problem: str) -> None:
    _reports(tmp_path)
    assert verify.check_test_evidence(tmp_path)[0]
    path = tmp_path / "pytest.xml"
    if problem == "missing":
        path.unlink()
    else:
        sample = path.read_text("utf-8")
        changed = {
            "malformed": "<broken",
            "failed": sample.replace('name="test_one"/>', 'name="test_one"><failure/></testcase>'),
            "counts": sample.replace('tests="1"', 'tests="9"'),
            "zero": '<testsuite tests="0" errors="0" failures="0" skipped="0"/>',
            "skipped": sample.replace(
                'name="test_one"/>', 'name="test_one"><skipped/></testcase>'
            ).replace('skipped="0"', 'skipped="1"'),
        }
        path.write_text(changed[problem], encoding="utf-8")
    assert not verify.check_test_evidence(tmp_path)[0]


@pytest.mark.parametrize("bad", ["summary", "threshold", "no_branches", "missing"])
def test_coverage_reconciles_counts_and_checks_threshold(tmp_path: Path, bad: str) -> None:
    _reports(tmp_path)
    path = tmp_path / "coverage.xml"
    sample = path.read_text("utf-8")
    if bad == "missing":
        path.unlink()
    else:
        changed = {
            "summary": sample.replace('lines-valid="1"', 'lines-valid="2"'),
            "threshold": sample.replace('branches-covered="2"', 'branches-covered="0"')
            .replace('branch-rate="1"', 'branch-rate="0"')
            .replace("100% (2/2)", "0% (0/2)"),
            "no_branches": sample.replace('branches-valid="2"', 'branches-valid="0"'),
        }
        path.write_text(changed[bad], encoding="utf-8")
    assert not verify.check_test_evidence(tmp_path)[0]


def test_sealed_archive_detects_stale_changed_and_missing_members(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence.txt"
    evidence.write_text("original", encoding="utf-8")
    archive = tmp_path / "validation-artifacts.zip"
    assert verify.build_and_verify_zip(tmp_path, archive)[0]
    sealed = archive.read_bytes()
    assert verify.verify_sealed_archive(tmp_path, archive)[0]
    evidence.write_text("changed", encoding="utf-8")
    assert not verify.verify_sealed_archive(tmp_path, archive)[0]
    evidence.unlink()
    assert not verify.verify_sealed_archive(tmp_path, archive)[0]
    assert archive.read_bytes() == sealed
    archive.unlink()
    assert not verify.verify_sealed_archive(tmp_path, archive)[0]


def test_strict_inspection_preserves_existing_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    art = tmp_path / "artifacts"
    art.mkdir()
    _reports(art)
    (art / "verification_report.json").write_text("archived evidence\n", encoding="utf-8")
    archive = art / "validation-artifacts.zip"
    assert verify.build_and_verify_zip(art, archive)[0]

    def fake_tool(root: Path, script: str, args: list[str] | None = None):
        assert args is None
        return True, {"ok": True}

    monkeypatch.setattr(verify, "_run_tool_json", fake_tool)
    before = {p.name: p.read_bytes() for p in art.iterdir()}
    for _ in range(2):
        result = verify.verify_submission(tmp_path, strict=True)
        assert result["checks"]["sealed_archive_matches_disk"]["ok"]
    assert before == {p.name: p.read_bytes() for p in art.iterdir()}
    (art / "verification_report.json").write_text("modified\n", encoding="utf-8")
    assert not verify.verify_submission(tmp_path, strict=True)["checks"][
        "sealed_archive_matches_disk"
    ]["ok"]
    archive.write_bytes(b"invalid archive")
    corrupt = {p.name: p.read_bytes() for p in art.iterdir()}
    assert not verify.verify_submission(tmp_path, strict=True)["checks"]["sealed_archive_matches_disk"]["ok"]
    assert corrupt == {p.name: p.read_bytes() for p in art.iterdir()}


def test_mutation_report_requires_matching_per_mutant_evidence() -> None:
    record = {
        "mutant_id": "M01",
        "status": "killed",
        "reason": "assertion_failed",
        "failing_test": "sample::test_one",
    }
    report = {
        "evidence_protocol": "passing_baseline_matched_assertion_v1",
        "mutants": [record],
        "total_mutants": 1,
        "killed": 1,
        "survived": 0,
        "invalid": 0,
        "timed_out": 0,
        "kill_rate": 1.0,
    }
    assert verify._mutation_evidence_valid(report)
    for changes in [
        {"killed": 2},
        {"invalid": 1},
        {"mutants": []},
        {"evidence_protocol": "unknown"},
        {"mutants": [{**record, "failing_test": None}]},
    ]:
        assert not verify._mutation_evidence_valid({**report, **changes})


def test_paired_evidence_requires_same_cases_and_recomputed_primary_rates() -> None:
    rows = [
        {"arm": "c4", "case_id": "case1", "passed": "1"},
        {"arm": "b1_v1", "case_id": "case1", "passed": "0"},
    ]
    summary = {
        "c4_rate": {"n_cases": 1, "point": 1},
        "b1_rate": {"n_cases": 1, "point": 0},
        "human_audit_pending": True,
        "verdict": "Inconclusive",
    }
    assert verify._check_paired_summary(summary, rows)
    assert not verify._check_paired_summary(summary, [*rows, rows[0]])
    assert not verify._check_paired_summary(summary, [rows[0], {**rows[1], "case_id": "case2"}])
    assert not verify._check_paired_summary(summary, [rows[0], {**rows[1], "passed": "1"}])
    assert not verify._check_paired_summary({**summary, "verdict": "Positive"}, rows)


def test_mutation_requires_passing_baseline_and_matching_assertion(tmp_path: Path) -> None:
    """Exercise actual pytest exit codes, reports and selector resolution end to end."""
    base = tmp_path / "src"
    pkg = base / "parser_repair"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").touch()
    (pkg / "demo.py").write_text("def ready():\n    return True\n", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    (tmp_path / "test_demo.py").write_text(
        "import pytest\nfrom parser_repair.demo import ready\n"
        "def test_pass(): assert ready()\n"
        "def test_always_fails(): assert False\n"
        "def test_unused(): assert 2 + 2 == 4\n"
        "def test_io():\n    if not ready(): raise OSError('unavailable')\n"
        "def test_wrong_type():\n    with pytest.raises(ValueError):\n"
        "        if ready(): raise ValueError()\n        raise IndexError()\n"
        "def test_io_in_expectation():\n    with pytest.raises(ValueError):\n"
        "        if ready(): raise ValueError()\n        raise OSError()\n"
        "@pytest.fixture\ndef prepared():\n    assert ready()\n"
        "def test_setup(prepared): pass\n",
        encoding="utf-8",
    )
    for sel, expected in [
        ("test_pass", "killed"),
        ("test_unused", "survived"),
        ("test_nonexistent", "invalid"),
        ("test_always_fails", "invalid"),
        ("test_setup", "invalid"),
        ("test_io", "invalid"),
        ("test_wrong_type", "killed"),
        ("test_io_in_expectation", "invalid"),
    ]:
        spec = mut.MutantSpec(
            "M001", "demo.py", "ready", 2, "retbool:0", "flip", 0, (f"test_demo.py::{sel}",)
        )
        outcome = mut._execute_single_mutant(spec, tmp_path, base, work, 30)
        assert outcome.status == expected, sel
        if sel == "test_wrong_type":
            assert outcome.reason == "wrong_exception_type"
