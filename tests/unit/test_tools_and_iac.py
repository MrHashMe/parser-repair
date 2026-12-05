"""Unit & negative tests for ADR-020 AST gate, spec lints, IaC audit, SBOM, mutation, verifier & figures."""

from __future__ import annotations

import hashlib
import http.client
import http.server
import importlib.util
import json
import re
import shutil
import stat
import subprocess
import sys
import threading
import zipfile
from pathlib import Path
from typing import Any

import fitz
import pandas as pd
import pytest
import yaml

from parser_repair.core.schemas import SchemaRegistry
from scripts.make_figures import MOCK_WATERMARK, generate_all_figures_and_tables
from tools.ast_check import check_architecture
from tools.lints import check_mermaid_html_tokens, run_all_lints
from tools.mutate_check import apply_single_mutation, run_mutation_check, select_curated_mutants
from tools.sbom_and_audit import (
    format_transitive_lockfile,
    generate_cyclonedx_sbom,
    resolve_transitive_closure,
    run_dependency_audit,
)
from tools.tasks import sanitize_test_xml_artifacts
from tools.validate_iac import (
    audit_compose,
    audit_dockerfile,
    audit_terraform,
    validate_all_iac,
)
from tools.verify_submission import (
    build_and_verify_zip,
    check_implementation_report_pdf,
    check_xml_host_metadata,
    verify_archive_manifest,
    verify_submission,
)


def _write_pkg_tree(tmp_path: Path, files: dict[str, str]) -> Path:
    pkg = tmp_path / "parser_repair"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text('PACKAGE_VERSION = "1.0.0"\n', encoding="utf-8")
    (pkg / "core").mkdir(exist_ok=True)
    (pkg / "core" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "adapters").mkdir(exist_ok=True)
    (pkg / "adapters" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "api").mkdir(exist_ok=True)
    (pkg / "api" / "__init__.py").write_text("", encoding="utf-8")
    for rel, content in files.items():
        dst = pkg / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content, encoding="utf-8")
    return pkg


# ---------------------------------------------------------------------------
# 1. ADR-020 AST Gate Positive + All 8 Negative Rule Proofs
# ---------------------------------------------------------------------------


def test_ast_check_passes_live_repository(project_root: Path) -> None:
    res = check_architecture(project_root / "src" / "parser_repair")
    assert res["ok"] is True, f"Live AST violations: {res['violations']}"
    assert res["files_checked"] >= 15


def test_ast_rule1_catches_import_cycle(tmp_path: Path) -> None:
    pkg = _write_pkg_tree(
        tmp_path,
        {
            "core/c1_monitor.py": "from parser_repair.core import c2_store\n",
            "core/c2_store.py": "from parser_repair.core import c1_monitor\n",
        },
    )
    res = check_architecture(pkg)
    rules = {v["rule"] for v in res["violations"]}
    assert res["ok"] is False
    assert "rule1_import_cycle" in rules


def test_ast_rule1_catches_layer_inversion_and_l3_to_l3(tmp_path: Path) -> None:
    pkg = _write_pkg_tree(
        tmp_path,
        {
            "core/db.py": "from parser_repair.core import c9_release\n",
            "core/c8_report.py": "import parser_repair.core.c9_release\n",
            "core/startup_check.py": "from parser_repair.core import c9_release\n",
            "core/c9_release.py": "X = 1\n",
        },
    )
    res = check_architecture(pkg)
    rules = {v["rule"] for v in res["violations"]}
    assert res["ok"] is False
    assert "rule1_layer_inversion" in rules
    assert "rule1_same_layer_forbidden" in rules


def test_ast_rule2_catches_c9_chokepoint_violations_and_allows_c9_release(tmp_path: Path) -> None:
    pkg = _write_pkg_tree(
        tmp_path,
        {
            "core/c9_release.py": (
                "from parser_repair.core.es_access import ROLE_C9, write_pipeline_c9_only\n"
                'TAG = "l15-c9"\n'
            ),
            "core/c8_report.py": (
                "from parser_repair.core.es_access import write_pipeline_c9_only\n"
                "R = ROLE_C9\n"
                'RAW = "l15-c9"\n'
            ),
            "core/es_access.py": 'ROLE_C9 = "l15-c9"\ndef write_pipeline_c9_only(): pass\n',
        },
    )
    res = check_architecture(pkg)
    c9_viols = [v for v in res["violations"] if v["rule"] == "rule2_c9_chokepoint"]
    assert len(c9_viols) >= 3
    assert all(v["file"] == "core/c8_report.py" for v in c9_viols)


def test_ast_rule3_catches_direct_put_pipeline_bypass(tmp_path: Path) -> None:
    pkg = _write_pkg_tree(
        tmp_path,
        {
            "core/c8_report.py": "def bad(es):\n    return es.put_pipeline('sandbox-es', 'r', 'p', {})\n",
            "core/es_access.py": "def ok(es):\n    return es.put_pipeline('sandbox-es', 'r', 'p', {})\n",
            "adapters/es_mock.py": "def ok(self):\n    return self.put_pipeline('sandbox-es', 'r', 'p', {})\n",
        },
    )
    res = check_architecture(pkg)
    viols = [v for v in res["violations"] if v["rule"] == "rule3_put_pipeline_bypass"]
    assert len(viols) == 1
    assert viols[0]["file"] == "core/c8_report.py"


def test_ast_rule4_catches_banned_deserialization_and_exec_while_allowing_re_compile(
    tmp_path: Path,
) -> None:
    pkg = _write_pkg_tree(
        tmp_path,
        {
            "core/c5_linter.py": (
                "import re\n"
                "import yaml\n"
                "PAT = re.compile(r'^[a-z]+$')\n"
                "def good(s): return yaml.safe_load(s)\n"
            ),
            "core/c2_store.py": (
                "import pickle\n"
                "import joblib\n"
                "import yaml\n"
                "def bad(s):\n"
                "    eval(s)\n"
                "    exec(s)\n"
                "    compile(s, '<x>', 'exec')\n"
                "    __import__('os')\n"
                "    yaml.load(s)\n"
            ),
        },
    )
    res = check_architecture(pkg)
    rules_by_file = {(v["file"], v["rule"]) for v in res["violations"]}
    assert ("core/c5_linter.py", "rule4_banned_exec") not in rules_by_file
    assert ("core/c2_store.py", "rule4_banned_deserialization") in rules_by_file
    assert ("core/c2_store.py", "rule4_banned_exec") in rules_by_file
    assert ("core/c2_store.py", "rule4_unsafe_yaml_load") in rules_by_file


def test_ast_rule5_catches_shell_true(tmp_path: Path) -> None:
    pkg = _write_pkg_tree(
        tmp_path,
        {
            "core/platform_io.py": (
                "import subprocess\n"
                "subprocess.run(['echo', 'ok'], shell=False)\n"
                "subprocess.Popen('echo bad', shell=True)\n"
            ),
        },
    )
    res = check_architecture(pkg)
    viols = [v for v in res["violations"] if v["rule"] == "rule5_shell_true"]
    assert len(viols) == 1


def test_ast_rule6_catches_forbidden_imports_in_core_only(tmp_path: Path) -> None:
    pkg = _write_pkg_tree(
        tmp_path,
        {
            "core/c8_report.py": "import fastapi\nimport pandas\nimport reportlab\n",
            "api/app.py": "import fastapi\nimport pydantic\n",
        },
    )
    res = check_architecture(pkg)
    viols = [v for v in res["violations"] if v["rule"] == "rule6_core_purity"]
    assert len(viols) == 3
    assert all(v["file"] == "core/c8_report.py" for v in viols)


def test_ast_rule7_catches_sqlite_connect_outside_db(tmp_path: Path) -> None:
    pkg = _write_pkg_tree(
        tmp_path,
        {
            "core/db.py": "import sqlite3\ndef ok(p): return sqlite3.connect(p)\n",
            "core/reconcile.py": "import sqlite3\ndef bad(p): return sqlite3.connect(p)\n",
            "core/backup.py": "from sqlite3 import connect\ndef bad(p): return connect(p)\n",
        },
    )
    res = check_architecture(pkg)
    viols = [v for v in res["violations"] if v["rule"] == "rule7_sqlite_connect"]
    assert {v["file"] for v in viols} == {"core/reconcile.py", "core/backup.py"}


def test_ast_rule8_catches_run_records_writes_outside_outbox_and_text_mode_in_outbox(
    tmp_path: Path,
) -> None:
    pkg = _write_pkg_tree(
        tmp_path,
        {
            "core/c8_report.py": 'def bad():\n    open("var/records/run_records.jsonl", "a")\n',
            "core/outbox.py": (
                "def ok(records_path):\n"
                '    records_path.open("ab")\n'
                "def bad(records_path):\n"
                '    records_path.open("a")\n'
            ),
        },
    )
    res = check_architecture(pkg)
    rules = {(v["file"], v["rule"]) for v in res["violations"]}
    assert ("core/c8_report.py", "rule8_run_records_write") in rules
    assert ("core/outbox.py", "rule8_run_records_binary_only") in rules


# ---------------------------------------------------------------------------
# 2. Specification & Mermaid Linter Tests
# ---------------------------------------------------------------------------


def test_lints_pass_on_live_repo(project_root: Path) -> None:
    report = run_all_lints(project_root)
    assert report["ok"] is True, f"Lint errors: {report['errors']}"
    assert report["checks"]["specs_integrity"]["meta"]["spec_files"] == 16
    assert report["checks"]["specs_integrity"]["meta"]["sqlite_triggers"] == 23
    assert len(report["checks"]["allowlist_parity"]["meta"]["allowed_processors"]) == 10
    assert report["checks"]["reason_codes_and_states"]["meta"]["reason_codes_count"] == 30
    assert report["checks"]["reason_codes_and_states"]["meta"]["job_states_count"] == 11


def test_mermaid_lint_catches_raw_html_tag(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "bad.md").write_text(
        "# Diagram\n```mermaid\nflowchart LR\n  A[\"Line 1<br/>Line 2\"] --> B\n```\n",
        encoding="utf-8",
    )
    ok, errs, _ = check_mermaid_html_tokens(docs)
    assert ok is False
    assert any("<br/>" in e for e in errs)


# ---------------------------------------------------------------------------
# 3. Declarative Local IaC Auditor Tests (Positive + Negative)
# ---------------------------------------------------------------------------


def test_validate_iac_passes_live_repo(project_root: Path) -> None:
    report = validate_all_iac(project_root)
    assert report["ok"] is True, f"IaC audit errors: {report['errors']}"
    assert report["terraform"]["ok"] is True
    assert report["compose"]["ok"] is True
    assert report["dockerfile"]["ok"] is True


def test_validate_iac_catches_cloud_provider_and_insecure_containers(tmp_path: Path) -> None:
    tf_dir = tmp_path / "tf"
    tf_dir.mkdir()
    (tf_dir / "versions.tf").write_text(
        'terraform { required_providers { aws = { source = "hashicorp/aws" } } }\n',
        encoding="utf-8",
    )
    (tf_dir / "variables.tf").write_text('variable "es_memory_mb" { default = 1024 }\n', encoding="utf-8")
    (tf_dir / "main.tf").write_text(
        'resource "docker_container" "eval_es" { network_mode = "bridge" ports { external = 9200 } }\n',
        encoding="utf-8",
    )
    (tf_dir / "outputs.tf").write_text("", encoding="utf-8")

    ok, errs, _ = audit_terraform(tf_dir)
    assert ok is False
    assert any("hashicorp/aws" in e for e in errs)
    assert any("network_mode" in e for e in errs)
    assert any("host ports" in e for e in errs)


def test_validate_iac_catches_insecure_compose_and_dockerfile(tmp_path: Path) -> None:
    bad_compose = tmp_path / "compose.yaml"
    bad_compose.write_text(
        "services:\n"
        "  eval-es:\n"
        "    network_mode: bridge\n"
        "    ports: ['9200:9200']\n"
        "  workbench-api:\n"
        "    ports: ['0.0.0.0:8000:8000']\n"
        "    environment:\n"
        "      WORKBENCH_BIND_HOST: '127.0.0.1'\n"
        "      WORKBENCH_ADAPTER_MODE: 'mock'\n"
        "      LLM_BASE_URL: 'http://127.0.0.1:8080'\n"
        "      EVAL_ES_CONTAINER: 'eval-es'\n"
        "      SANDBOX_ES_CONTAINER: 'sandbox-es'\n",
        encoding="utf-8",
    )
    cmp_ok, cmp_errs, _ = audit_compose(bad_compose)
    assert cmp_ok is False
    assert any("network_mode" in e for e in cmp_errs)
    assert any("127.0.0.1" in e for e in cmp_errs)
    assert any("http://mock-llm:8080" in e for e in cmp_errs)
    assert any("/app/var/secrets" in e for e in cmp_errs)

    bad_docker = tmp_path / "Dockerfile"
    bad_docker.write_text("FROM python:3.12\nRUN pip install fastapi\nUSER root\n", encoding="utf-8")
    dkr_ok, dkr_errs, _ = audit_dockerfile(bad_docker)
    assert dkr_ok is False
    assert any("python:3.11-slim" in e for e in dkr_errs)
    assert any("--no-cache-dir" in e for e in dkr_errs)
    assert any("-r requirements.lock" in e for e in dkr_errs)
    assert any("/app/var" in e for e in dkr_errs)
    assert any("non-root" in e for e in dkr_errs)
    assert any("HEALTHCHECK" in e for e in dkr_errs)


def test_gitignore_ignores_runtime_state_and_allows_artifacts(project_root: Path) -> None:
    gi_lines = [
        ln.strip()
        for ln in (project_root / ".gitignore").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    for required_ignore in ("var/", ".env", "*.sqlite*", ".coverage"):
        assert required_ignore in gi_lines
    assert "!artifacts/" in gi_lines
    assert "!artifacts/coverage.xml" in gi_lines
    assert "artifacts/" not in gi_lines


# ---------------------------------------------------------------------------
# 4. CycloneDX 1.5 SBOM & Offline Audit Tests
# ---------------------------------------------------------------------------


def test_sbom_and_audit_offline(project_root: Path) -> None:
    sbom = generate_cyclonedx_sbom(project_root)
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["metadata"]["component"]["name"] == "parser-repair"
    # Strictly filtered to parser-repair transitive closure (not 399 unrelated host packages!)
    assert 15 <= len(sbom["components"]) <= 120
    comp_names = {re.sub(r"[-_.]+", "-", str(c["name"])).lower() for c in sbom["components"]}
    for expected in ("pyyaml", "jsonschema", "fastapi", "pandas", "tabulate", "jinja2", "pytest"):
        assert expected in comp_names

    sample = sbom["components"][0]
    assert sample["purl"].startswith("pkg:pypi/")
    assert isinstance(sample["licenses"], list) and len(sample["licenses"]) >= 1
    assert isinstance(sample.get("hashes"), list) and sample["hashes"][0]["alg"] == "SHA-256"

    audit = run_dependency_audit(project_root, sbom)
    assert audit["ok"] is True, f"Audit errors: {audit['errors']}"
    assert audit["warnings"] == [], f"Unexpected audit warnings: {audit['warnings']}"
    assert audit["audit_mode"] == "offline_policy_audit_only"
    assert audit["network_calls_made"] is False
    assert audit["sbom_scope"] == "transitive_closure"
    assert audit["banned_packages_found"] == []
    assert audit["transitive_lockfile_present"] is True
    assert audit["transitive_lockfile_pins_checked"] == len(sbom["components"])
    assert audit["transitive_lockfile_mismatches"] == []


def test_sbom_transitive_closure_excludes_unrelated_host_packages(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools>=65"]\n'
        '[project]\nname = "demo-app"\nversion = "1.0.0"\n'
        'dependencies = ["alpha>=1.0"]\n'
        '[project.optional-dependencies]\napi = ["beta>=1.0"]\n',
        encoding="utf-8",
    )

    class _FakeDist:
        def __init__(self, name: str, requires: list[str]) -> None:
            self.name = name
            self.metadata = {"Name": name}
            self.requires = requires

    fake_dists: dict[str, Any] = {
        "setuptools": _FakeDist("setuptools", []),
        "alpha": _FakeDist("alpha", ["gamma>=1.0", 'opt-only>=1.0; extra == "docs"']),
        "beta": _FakeDist("beta", []),
        "gamma": _FakeDist("gamma", []),
        "opt-only": _FakeDist("opt-only", []),
        "unrelated-host-pkg": _FakeDist("unrelated-host-pkg", []),
    }
    closure = resolve_transitive_closure(tmp_path, extras=("api",), dists_by_norm=fake_dists)
    assert closure == {"setuptools", "alpha", "beta", "gamma"}
    assert "unrelated-host-pkg" not in closure
    assert "opt-only" not in closure


# ---------------------------------------------------------------------------
# 5. Non-Destructive AST Mutation Checker Tests
# ---------------------------------------------------------------------------


def test_mutate_check_does_not_edit_src_in_place_and_kills_db_mutants(project_root: Path) -> None:
    db_path = project_root / "src" / "parser_repair" / "core" / "db.py"
    before_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()

    # Verify single mutation helper transforms comparison operator cleanly
    mutated = apply_single_mutation("def f(x):\n    if x == 1:\n        return True\n    return False\n", "cmp:0")
    assert "x != 1" in mutated

    # Verify default curated mutant suite covers all 34 functional modules with 100 mutants (>= 2/module)
    curated = select_curated_mutants(project_root)
    assert len(curated) == 100
    per_mod_counts: dict[str, int] = {}
    for m in curated:
        per_mod_counts[m.rel_module] = per_mod_counts.get(m.rel_module, 0) + 1
    assert len(per_mod_counts) == 34
    assert min(per_mod_counts.values()) >= 2, f"Single-mutant module(s): {per_mod_counts}"

    # Run a tiny fast slice (3 mutants on db.py) to prove subprocess isolation & killing work
    report = run_mutation_check(
        project_root,
        min_kill=0.5,
        max_mutants=3,
        workers=2,
        module_filter=["core/db.py"],
    )
    after_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
    assert before_sha == after_sha, "mutate_check MUST NEVER edit src/ in place!"
    assert report["src_modified_in_place"] is False
    assert report["total_mutants"] == 3
    assert report["killed"] >= 1
    assert report["killed"] + report["timeout"] + report["survived"] + report["invalid"] == 3
    for mutant in report["mutants"]:
        if mutant["status"] == "killed":
            assert mutant["reason"] in {"assertion_failed", "wrong_exception_type"} and mutant["failing_test"]


# ---------------------------------------------------------------------------
# 6. Submission Verifier & Zip Manifest Tests
# ---------------------------------------------------------------------------


def test_verify_submission_handles_absent_validation_dir_and_verifies_zip(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A missing historical folder is a separate condition from any real failed run.
    # Use known inputs, so packaging a legitimate failing audit does not break this unit test.
    fixture = tmp_path / "submission"
    shutil.copytree(project_root / "docs" / "specs", fixture / "docs" / "specs")
    monkeypatch.setattr("tools.verify_submission._run_tool_json", lambda *_: (True, {}))
    report_file = fixture / "artifacts" / "verification_report.json"
    report_file.parent.mkdir()
    report_file.write_bytes(b"previous verification")
    before_bytes = report_file.read_bytes()
    report = verify_submission(fixture, strict=False, write_report=False)
    after_bytes = report_file.read_bytes()
    assert before_bytes == after_bytes
    assert report["ok"] is True, f"Non-strict verify failed: {report['errors']}"
    assert report["historical_windows_spikes_ref"] == "ARCHITECTURE_FIXED.md Appendix C.2"
    assert report["checks"]["historical_windows_spikes"]["status"] == "not_supplied"
    assert report["checks"]["docs_specs_immutable"]["ok"] is True

    # Test zip build + repo-relative POSIX archive_path + archive_summary exclusion + tamper detection
    art_dir = tmp_path / "artifacts"
    art_dir.mkdir()
    (art_dir / "sample.json").write_text('{"ok": true}\n', encoding="utf-8")
    (art_dir / "archive_summary.json").write_text('{"stale": true}\n', encoding="utf-8")
    (art_dir / "sub").mkdir()
    (art_dir / "sub" / "nested.txt").write_text("hello\n", encoding="utf-8")

    zip_path = art_dir / "validation-artifacts.zip"
    ok, errs, meta = build_and_verify_zip(art_dir, zip_path, project_root=tmp_path)
    assert ok is True, f"Zip build failed: {errs}"
    assert meta["member_count"] == 2
    assert meta["archive_path"] == "artifacts/validation-artifacts.zip"
    assert ":" not in meta["archive_path"] and "\\" not in meta["archive_path"]
    assert meta["size_bytes"] > 0
    assert str(meta["sha256"]).startswith("sha256:")
    with zipfile.ZipFile(zip_path, "r") as zf:
        assert "archive_summary.json" not in zf.namelist()

    # Corrupt 1 byte inside zip and confirm verify_archive_manifest catches it
    tampered_zip = tmp_path / "tampered.zip"
    with zipfile.ZipFile(zip_path, "r") as zin, zipfile.ZipFile(tampered_zip, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "sample.json":
                data = b'{"ok": false}\n'
            zout.writestr(item, data)

    t_ok, t_errs = verify_archive_manifest(tampered_zip)
    assert t_ok is False
    assert any("SHA-256 mismatch" in e for e in t_errs)


def test_verify_submission_non_mutating_report_matches_zip_copy(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove verification_report.json is written once, uses relative POSIX paths, and matches zip SHA-256."""
    import shutil

    import tools.verify_submission as vs_mod

    fake_root = tmp_path / "repo"
    shutil.copytree(project_root / "docs" / "specs", fake_root / "docs" / "specs")
    monkeypatch.setattr(vs_mod, "_run_tool_json", lambda root, script, extra=None: (True, {"ok": True}))

    res = vs_mod.verify_submission(
        fake_root,
        strict=False,
        build_zip=Path("artifacts/validation-artifacts.zip"),
        write_report=True,
    )
    assert res["ok"] is True
    assert res["archive_path"] == "artifacts/validation-artifacts.zip"

    report_disk = fake_root / "artifacts" / "verification_report.json"
    summary_disk = fake_root / "artifacts" / "archive_summary.json"
    zip_disk = fake_root / "artifacts" / "validation-artifacts.zip"
    assert report_disk.is_file() and summary_disk.is_file() and zip_disk.is_file()

    # Disk verification_report.json MUST match its zipped copy byte-for-byte (no post-zip mutation)
    disk_bytes = report_disk.read_bytes()
    with zipfile.ZipFile(zip_disk, "r") as zf:
        zip_bytes = zf.read("verification_report.json")
        assert "archive_summary.json" not in zf.namelist()
    assert hashlib.sha256(disk_bytes).hexdigest() == hashlib.sha256(zip_bytes).hexdigest()

    disk_json = json.loads(disk_bytes.decode("utf-8"))
    assert disk_json["archive_path"] == "artifacts/validation-artifacts.zip"
    assert str(tmp_path) not in report_disk.read_text(encoding="utf-8")

    summary_json = json.loads(summary_disk.read_text(encoding="utf-8"))
    assert summary_json["archive_path"] == "artifacts/validation-artifacts.zip"
    assert summary_json["verification_report_sha256_matches_zip"] is True
    assert summary_json["size_bytes"] == zip_disk.stat().st_size
    assert summary_json["sha256"] == "sha256:" + hashlib.sha256(zip_disk.read_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# 7. Dual-Backend Vector Figure & Pandas Table Generator Tests
# ---------------------------------------------------------------------------


def test_make_figures_generates_all_4_vector_pdfs_pngs_and_tables(tmp_path: Path) -> None:
    rows = []
    for i in range(1, 17):
        fam = "fortinet_transfer" if i == 16 else f"cisco_asa_fam_{(i % 4) + 1}"
        cid = f"case-{i:016x}"
        c4_pass = i != 15
        b1_pass = i <= 10 or i == 16
        for meth, passed in (
            ("c4", c4_pass),
            ("b1_v1", b1_pass),
            ("c4_no_c3", i <= 12),
            ("c4_no_retry", i <= 13),
        ):
            outcome = "passed" if passed else ("abstained" if i == 15 else "gates_failed")
            rows.append(
                {
                    "case_id": cid,
                    "family": fam,
                    "method": meth,
                    "passed": passed,
                    "outcome": outcome,
                    "reason_code": "" if passed or outcome == "abstained" else "schema_violation",
                    "adapter_mode": "mock",
                    "rsigma_mode": "mock",
                    "total_ms": 120.0 + i * 15.0 + (200.0 if meth == "b1_v1" else 0.0),
                    "c3_ms": 12.0,
                    "c4_prefill_ms": 40.0,
                    "c4_decode_ms": 30.0,
                    "c6_sim_ms": 15.0,
                    "c6_rsigma_ms": 8.0,
                }
            )
    csv_path = tmp_path / "runs.csv"
    pd.DataFrame(rows).to_csv(csv_path, index=False)

    figs_dir = tmp_path / "figures"
    tbls_dir = tmp_path / "tables"
    res = generate_all_figures_and_tables(
        csv_path,
        out_dir=figs_dir,
        tables_dir=tbls_dir,
        backend="reportlab",
    )
    assert res["ok"] is True
    assert res["backend"] == "reportlab_vector"
    assert res["is_mock"] is True
    assert len(res["figures"]) == 8

    for stem in (
        "fig1_paired_pass_rate",
        "fig2_failure_taxonomy",
        "fig3_latency_ecdf",
        "fig4_pareto_frontier",
    ):
        pdf = figs_dir / f"{stem}.pdf"
        png = figs_dir / f"{stem}.png"
        assert pdf.is_file() and pdf.read_bytes().startswith(b"%PDF-")
        assert png.is_file() and png.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
        # Confirm [MOCKED] watermark is genuinely rendered inside every PDF
        doc = fitz.open(str(pdf))
        try:
            pdf_text = doc[0].get_text()
        finally:
            doc.close()
        assert "MOCKED ADAPTERS" in pdf_text
        if stem == "fig2_failure_taxonomy":
            assert "Viridis Sequential Palette" in pdf_text
            assert "Okabe-Ito Palette" not in pdf_text
        if stem == "fig4_pareto_frontier":
            assert "Pareto frontier" in pdf_text
            assert "Bubble radius" in pdf_text

    md_tbl = tbls_dir / "eval_summary.md"
    tex_tbl = tbls_dir / "eval_summary.tex"
    md_text = md_tbl.read_text(encoding="utf-8")
    tex_text = tex_tbl.read_text(encoding="utf-8")
    assert md_tbl.is_file() and MOCK_WATERMARK in md_text
    assert tex_tbl.is_file() and "\\begin{tabular}" in tex_text
    # Ensure floats are formatted cleanly to 3 decimals (no 6-decimal 0.123000 leaks)
    assert not re.search(r"\d+\.\d{6}", tex_text)
    assert not re.search(r"\d+\.\d{6}", md_text)


def test_make_figures_stdlib_table_fallback_without_tabulate_or_jinja2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove make_figures generates valid 3-decimal Markdown & LaTeX tables even if tabulate/jinja2 are missing."""
    csv_path = tmp_path / "runs.csv"
    pd.DataFrame(
        [
            {
                "case_id": "case-0000000000000001",
                "family": "cisco_asa_conn",
                "method": "c4",
                "passed": True,
                "outcome": "passed",
                "reason_code": "",
                "adapter_mode": "mock",
                "total_ms": 247.3,
            },
            {
                "case_id": "case-0000000000000001",
                "family": "cisco_asa_conn",
                "method": "b1_v1",
                "passed": False,
                "outcome": "abstained",
                "reason_code": "",
                "adapter_mode": "mock",
                "total_ms": 335.9,
            },
        ]
    ).to_csv(csv_path, index=False)

    def _raise_tabulate(*_args: Any, **_kwargs: Any) -> str:
        raise ImportError("Missing optional dependency 'tabulate'")

    def _raise_jinja2(*_args: Any, **_kwargs: Any) -> str:
        raise ImportError("Missing optional dependency 'Jinja2'")

    monkeypatch.setattr(pd.DataFrame, "to_markdown", _raise_tabulate)
    monkeypatch.setattr(pd.DataFrame, "to_latex", _raise_jinja2)

    tbls_dir = tmp_path / "tables_fallback"
    res = generate_all_figures_and_tables(
        csv_path,
        out_dir=tmp_path / "figs_fallback",
        tables_dir=tbls_dir,
        backend="auto",
    )
    assert res["ok"] is True
    assert res["backend"] == "reportlab_vector"

    md_text = (tbls_dir / "eval_summary.md").read_text(encoding="utf-8")
    tex_text = (tbls_dir / "eval_summary.tex").read_text(encoding="utf-8")
    assert "| Method" in md_text and "0.247" in md_text and "0.336" in md_text
    assert "\\begin{tabular}" in tex_text and "\\toprule" in tex_text and "0.247" in tex_text
    assert not re.search(r"\d+\.\d{6}", tex_text)


@pytest.mark.parametrize("bad_mode", ["live"])
def test_make_figures_omits_mock_watermark_for_live_mode(tmp_path: Path, bad_mode: str) -> None:
    csv_path = tmp_path / "live_runs.csv"
    pd.DataFrame(
        [
            {
                "case_id": "case-0000000000000001",
                "family": "cisco_asa_conn",
                "method": "c4",
                "passed": True,
                "outcome": "passed",
                "reason_code": "",
                "adapter_mode": bad_mode,
                "total_ms": 1500.0,
            },
            {
                "case_id": "case-0000000000000001",
                "family": "cisco_asa_conn",
                "method": "b1_v1",
                "passed": True,
                "outcome": "passed",
                "reason_code": "",
                "adapter_mode": bad_mode,
                "total_ms": 900.0,
            },
        ]
    ).to_csv(csv_path, index=False)
    res = generate_all_figures_and_tables(
        csv_path,
        out_dir=tmp_path / "figs",
        tables_dir=tmp_path / "tbls",
        backend="reportlab",
    )
    assert res["is_mock"] is False
    doc = fitz.open(str(tmp_path / "figs" / "fig1_paired_pass_rate.pdf"))
    try:
        assert "MOCKED ADAPTERS" not in doc[0].get_text()
    finally:
        doc.close()


# ---------------------------------------------------------------------------
# 8. Round-4 Red-Team Regression Proofs (17 AST Evasions, 11 IaC Evasions,
#    4+ Zip Tamper Attacks, Offline SBOM, Dockerfile/Compose/CI/Tasks)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_id", "files", "expected_rule"),
    [
        (
            "01_unregistered_rogue_module",
            {
                "core/rogue_module.py": (
                    "from parser_repair.core import worker, c9_release\n"
                    "import parser_repair.api.app\n"
                ),
            },
            "rule1_unregistered_module",
        ),
        (
            "02_importlib_pickle",
            {"core/c2_store.py": 'import importlib\nM = importlib.import_module("pickle")\n'},
            "rule4_dynamic_import",
        ),
        (
            "03_importlib_fastapi_in_core",
            {
                "core/c8_report.py": (
                    'from importlib import import_module as im\nM = im("fastapi")\n'
                ),
            },
            "rule4_dynamic_import",
        ),
        (
            "04_importlib_c9_release",
            {
                "core/db.py": (
                    'import importlib as il\nM = il.import_module("parser_repair.core.c9_release")\n'
                ),
            },
            "rule4_dynamic_import",
        ),
        (
            "05_from_builtins_eval_alias",
            {"core/c2_store.py": 'from builtins import eval as e\ndef bad(x): return e(x)\n'},
            "rule4_banned_exec",
        ),
        (
            "06_import_builtins_alias_eval",
            {"core/c2_store.py": 'import builtins as b\ndef bad(x): return b.eval(x)\n'},
            "rule4_banned_exec",
        ),
        (
            "07_yaml_full_load",
            {"core/rsigma_runner.py": 'import yaml\ndef bad(s): return yaml.full_load(s)\n'},
            "rule4_unsafe_yaml_load",
        ),
        (
            "08_yaml_load_all",
            {"core/rsigma_runner.py": 'import yaml\ndef bad(s): return list(yaml.load_all(s))\n'},
            "rule4_unsafe_yaml_load",
        ),
        (
            "09_subprocess_shell_int_1",
            {
                "core/platform_io.py": (
                    'import subprocess\nsubprocess.run(["echo", "x"], shell=1)\n'
                ),
            },
            "rule5_shell_true",
        ),
        (
            "10_subprocess_shell_var_flag",
            {
                "core/platform_io.py": (
                    'import subprocess\ndef bad(flag): subprocess.run(["echo"], shell=flag)\n'
                ),
            },
            "rule5_shell_true",
        ),
        (
            "11_subprocess_kwargs_splat",
            {
                "core/platform_io.py": (
                    'import subprocess\ndef bad(kw): subprocess.run(["echo"], **kw)\n'
                ),
            },
            "rule5_shell_true",
        ),
        (
            "12_os_system",
            {"core/platform_io.py": 'import os\ndef bad(): os.system("echo bad")\n'},
            "rule5_shell_true",
        ),
        (
            "13_os_popen",
            {"core/platform_io.py": 'import os as o\ndef bad(): return o.popen("echo bad")\n'},
            "rule5_shell_true",
        ),
        (
            "14_l15_c9_binop_concat",
            {"core/c8_report.py": 'ROLE = "l15-" + "c9"\n'},
            "rule2_c9_chokepoint",
        ),
        (
            "15a_l15_c9_fstring_const",
            {"core/c8_report.py": """ROLE = f"l15-{'c9'}"\n"""},
            "rule2_c9_chokepoint",
        ),
        (
            "15b_l15_c9_fstring_var",
            {"core/c8_report.py": 'def bad(s):\n    return f"l15-{s}"\n'},
            "rule2_c9_chokepoint",
        ),
        (
            "16a_getattr_put_pipeline",
            {"core/c8_report.py": 'def bad(es): return getattr(es, "put_pipeline")\n'},
            "rule3_put_pipeline_bypass",
        ),
        (
            "16b_getattr_write_pipeline_c9_only",
            {"core/c8_report.py": 'def bad(mod): return getattr(mod, "write_pipeline_c9_only")\n'},
            "rule2_c9_chokepoint",
        ),
        (
            "17a_from_sqlite3_star",
            {"core/reconcile.py": "from sqlite3 import *\n"},
            "rule7_sqlite_connect",
        ),
        (
            "17b_sqlite3_connection_ctor",
            {"core/reconcile.py": 'import sqlite3\ndef bad(p): return sqlite3.Connection(p)\n'},
            "rule7_sqlite_connect",
        ),
        (
            "18_run_records_path_alias_write_text",
            {
                "core/c8_report.py": (
                    "from pathlib import Path\n"
                    "def bad():\n"
                    '    p = Path("var/records/run_records.jsonl")\n'
                    '    p.write_text("tamper\\n", encoding="utf-8")\n'
                ),
            },
            "rule8_run_records_write",
        ),
        (
            "19_records_path_alias_open_append",
            {
                "core/c8_report.py": (
                    "class X:\n"
                    "    def bad(self):\n"
                    "        p = self.records_path\n"
                    '        open(p, "a")\n'
                ),
            },
            "rule8_run_records_write",
        ),
    ],
)
def test_ast_check_blocks_all_round4_evasions(
    tmp_path: Path,
    case_id: str,
    files: dict[str, str],
    expected_rule: str,
) -> None:
    """Every single Round-4 AST evasion MUST be caught deterministically."""
    pkg = _write_pkg_tree(tmp_path / case_id, files)
    res = check_architecture(pkg)
    rules = {v["rule"] for v in res["violations"]}
    assert res["ok"] is False, f"AST evasion {case_id} bypassed gate!"
    assert expected_rule in rules, f"{case_id}: expected {expected_rule}, got {rules}"


def test_ast_check_cli_init_allowlist_is_tight_and_backup_records_name_allowed(
    tmp_path: Path,
) -> None:
    """Allowlisted lazy CLI __getattr__ and backup staging copies pass, while cli/__init__ abuse fails."""
    pkg_ok = _write_pkg_tree(
        tmp_path / "ok_tree",
        {
            "cli/__init__.py": (
                "import importlib\n"
                "def __getattr__(name):\n"
                '    mod = importlib.import_module("parser_repair.cli.main")\n'
                "    return getattr(mod, name)\n"
            ),
            "cli/main.py": "def main(): return 0\n",
            "core/c8_report.py": "import sqlite3\ndef ok(conn: sqlite3.Connection) -> None:\n    pass\n",
            "core/backup.py": (
                "def ok(config, staging_dir):\n"
                '    dst = staging_dir / "records" / config.records_path.name\n'
                '    dst.write_bytes(b"ok\\n")\n'
            ),
        },
    )
    res_ok = check_architecture(pkg_ok)
    assert res_ok["ok"] is True, f"Unexpected false positives: {res_ok['violations']}"

    pkg_bad = _write_pkg_tree(
        tmp_path / "bad_cli",
        {
            "cli/__init__.py": 'import importlib\nP = importlib.import_module("pickle")\n',
        },
    )
    res_bad = check_architecture(pkg_bad)
    assert res_bad["ok"] is False
    assert any(v["rule"] == "rule4_dynamic_import" for v in res_bad["violations"])


def test_validate_iac_blocks_all_terraform_evasions(
    project_root: Path,
    tmp_path: Path,
) -> None:
    """Catch extra *.tf files, commented security settings, and non-Docker cloud providers."""
    src_tf = project_root / "infra" / "terraform"

    # 1. Extra *.tf file with provider "aws"
    tf_extra = tmp_path / "tf_extra"
    shutil.copytree(src_tf, tf_extra)
    (tf_extra / "extra_cloud.tf").write_text('provider "aws" {\n  region = "us-east-1"\n}\n', encoding="utf-8")
    ok, errs, meta = audit_terraform(tf_extra)
    assert ok is False
    assert "extra_cloud.tf" in meta["files_checked"]
    assert any("aws" in e.lower() for e in errs)

    # 2. Commented security attributes (# network_mode, // memory, # @sha256)
    tf_comments = tmp_path / "tf_comments"
    shutil.copytree(src_tf, tf_comments)
    (tf_comments / "variables.tf").write_text(
        'variable "es_image_ref" {\n'
        '  # fake @sha256:' + ("a" * 64) + "\n"
        '  default = "docker.elastic.co/elasticsearch/elasticsearch:9.5.5"\n'
        "}\n"
        'variable "es_memory_mb" {\n'
        "  // default = 3072\n"
        "  default = 1024\n"
        "}\n"
        'variable "tmpfs_size_bytes" { default = 16777216 }\n'
        'variable "es_java_opts" { default = "-Xms1536m -Xmx1536m" }\n'
        'variable "eval_es_name" { default = "eval-es" }\n'
        'variable "sandbox_es_name" { default = "sandbox-es" }\n'
        'variable "enable_mock_llm" { default = false }\n'
        'variable "mock_llm_image_ref" { default = "python:3.11-slim" }\n'
        'variable "mock_llm_port" { default = 8080 }\n'
        'variable "docker_host" { default = null }\n',
        encoding="utf-8",
    )
    main_txt = (tf_comments / "main.tf").read_text(encoding="utf-8")
    assert '\n  network_mode = "none"' in main_txt
    main_txt = main_txt.replace(
        '\n  network_mode = "none"',
        '\n  # network_mode = "none"\n  network_mode = "bridge"',
        1,
    )
    (tf_comments / "main.tf").write_text(main_txt, encoding="utf-8")
    ok_c, errs_c, _ = audit_terraform(tf_comments)
    assert ok_c is False
    assert any("@sha256" in e for e in errs_c)
    assert any("network_mode" in e for e in errs_c)
    assert any("memory = 3072" in e for e in errs_c)

    # 3. Non-AWS/GCP/Azure cloud provider (digitalocean)
    tf_do = tmp_path / "tf_do"
    shutil.copytree(src_tf, tf_do)
    (tf_do / "do.tf").write_text('provider "digitalocean" {}\n', encoding="utf-8")
    ok_do, errs_do, _ = audit_terraform(tf_do)
    assert ok_do is False
    assert any("digitalocean" in e for e in errs_do)


def test_validate_iac_blocks_all_compose_evasions(
    project_root: Path,
    tmp_path: Path,
) -> None:
    """Catch YAML list-form environment, external LLM_BASE_URL, 5th rogue service ports, and int ports."""
    base_data = yaml.safe_load((project_root / "compose.yaml").read_text(encoding="utf-8"))

    # 4a. List-form environment with WORKBENCH_BIND_HOST=0.0.0.0 and external LLM_BASE_URL
    data_list_env = json.loads(json.dumps(base_data))
    data_list_env["services"]["workbench-api"]["environment"] = [
        "WORKBENCH_BIND_HOST=0.0.0.0",
        "WORKBENCH_ADAPTER_MODE=mock",
        "LLM_BASE_URL=http://evil.example:8080",
        "EVAL_ES_CONTAINER=eval-es",
        "SANDBOX_ES_CONTAINER=sandbox-es",
    ]
    p1 = tmp_path / "compose_list_env.yaml"
    p1.write_text(yaml.safe_dump(data_list_env), encoding="utf-8")
    ok1, errs1, _ = audit_compose(p1)
    assert ok1 is False
    assert any("WORKBENCH_BIND_HOST=127.0.0.1" in e for e in errs1)
    assert any("evil.example" in e for e in errs1)

    # 5. 5th rogue service with 0.0.0.0:9999:9999
    data_rogue = json.loads(json.dumps(base_data))
    data_rogue["services"]["rogue-proxy"] = {
        "image": "python:3.11-slim",
        "ports": ["0.0.0.0:9999:9999"],
    }
    p2 = tmp_path / "compose_rogue.yaml"
    p2.write_text(yaml.safe_dump(data_rogue), encoding="utf-8")
    ok2, errs2, _ = audit_compose(p2)
    assert ok2 is False
    assert any("rogue-proxy" in e and "127.0.0.1" in e for e in errs2)

    # 6. Integer port 8000
    data_int_port = json.loads(json.dumps(base_data))
    data_int_port["services"]["workbench-api"]["ports"] = [8000]
    p3 = tmp_path / "compose_int_port.yaml"
    p3.write_text(yaml.safe_dump(data_int_port), encoding="utf-8")
    ok3, errs3, _ = audit_compose(p3)
    assert ok3 is False
    assert any("8000" in e and "127.0.0.1" in e for e in errs3)


@pytest.mark.parametrize(
    ("case_name", "mutator", "expected_substr"),
    [
        ("user_root_colon_root", lambda s: s.replace("USER 1000:1000", "USER root:root"), "non-root"),
        ("user_0_colon_1000", lambda s: s.replace("USER 1000:1000", "USER 0:1000"), "non-root"),
        ("user_ROOT_upper", lambda s: s.replace("USER 1000:1000", "USER ROOT"), "non-root"),
        (
            "unpinned_extra_pip",
            lambda s: s + "\nRUN /opt/venv/bin/pip install --no-cache-dir requests\n",
            "strictly pinned",
        ),
        (
            "trailing_healthcheck_none",
            lambda s: s + "\nHEALTHCHECK NONE\n",
            "HEALTHCHECK",
        ),
        (
            "evil_registry_from",
            lambda s: s.replace(
                "FROM python:3.11-slim AS runtime",
                "FROM evil.registry/attacker/python:3.11-slim-backdoor AS runtime",
            ),
            "python:3.11-slim",
        ),
    ],
)
def test_validate_iac_blocks_all_dockerfile_evasions(
    project_root: Path,
    tmp_path: Path,
    case_name: str,
    mutator: Any,
    expected_substr: str,
) -> None:
    """Catch root/UID-0 USER variants, unpinned extra pip installs, trailing HEALTHCHECK NONE, and evil FROM."""
    base_dockerfile = (project_root / "Dockerfile").read_text(encoding="utf-8")
    mutated = tmp_path / f"Dockerfile.{case_name}"
    mutated.write_text(mutator(base_dockerfile), encoding="utf-8")
    ok, errs, _ = audit_dockerfile(mutated)
    assert ok is False, f"Dockerfile evasion {case_name} bypassed audit!"
    assert any(expected_substr in e for e in errs), f"{case_name}: {errs}"


def test_verify_archive_manifest_blocks_zip_slip_duplicates_symlinks_and_corrupt_files(
    tmp_path: Path,
) -> None:
    """verify_archive_manifest MUST reject Zip Slip, duplicate entries, symlinks, bad manifests & BadZipFile."""

    def _manifest_for(items: list[tuple[str, bytes]]) -> bytes:
        lines = [f"{hashlib.sha256(data).hexdigest()}  {name}" for name, data in items]
        return ("\n".join(lines) + "\n").encode("utf-8")

    # 1. Zip Slip ../evil.txt and C:/evil.txt
    for evil_name in ("../evil.txt", "C:/evil.txt", "/etc/passwd", "sub\\win.txt"):
        zp = tmp_path / f"slip_{abs(hash(evil_name))}.zip"
        payload = b"pwn\n"
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr(evil_name, payload)
            zf.writestr("MANIFEST.sha256", _manifest_for([(evil_name, payload)]))
        ok, errs = verify_archive_manifest(zp)
        assert ok is False, f"Zip Slip {evil_name!r} passed!"
        assert any("Unsafe" in e for e in errs)

    # 2. Duplicate zip member (first tampered, second valid — smuggling attack!)
    dup_zip = tmp_path / "dup.zip"
    valid_bytes = b'{"ok": true}\n'
    with zipfile.ZipFile(dup_zip, "w") as zf:
        zf.writestr("sample.json", b'{"ok": false}\n')
        with pytest.warns(UserWarning, match="Duplicate name"):
            zf.writestr("sample.json", valid_bytes)
        zf.writestr("MANIFEST.sha256", _manifest_for([("sample.json", valid_bytes)]))
    ok_dup, errs_dup = verify_archive_manifest(dup_zip)
    assert ok_dup is False
    assert any("Duplicate zip member" in e for e in errs_dup)
    from parser_repair.core.evidence_export import verify_evidence_zip

    evidence_ok, evidence_errors = verify_evidence_zip(dup_zip)
    assert not evidence_ok and any("Duplicate" in error for error in evidence_errors)

    # 3. Symlink member via external_attr
    sym_zip = tmp_path / "sym.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        info = zipfile.ZipInfo("link.txt")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"/etc/passwd")
        zf.writestr("MANIFEST.sha256", _manifest_for([("link.txt", b"/etc/passwd")]))
    ok_sym, errs_sym = verify_archive_manifest(sym_zip)
    assert ok_sym is False
    assert any("Symlink" in e for e in errs_sym)

    # 4. Corrupt / non-zip file -> clean (False, [...]), never unhandled BadZipFile
    corrupt_zip = tmp_path / "corrupt.zip"
    corrupt_zip.write_bytes(b"NOT A VALID ZIP ARCHIVE")
    ok_bad, errs_bad = verify_archive_manifest(corrupt_zip)
    assert ok_bad is False
    assert any("Archive read error" in e for e in errs_bad)

    # 5. Non-UTF8 MANIFEST.sha256 -> clean (False, [...])
    bad_utf8_zip = tmp_path / "bad_utf8.zip"
    with zipfile.ZipFile(bad_utf8_zip, "w") as zf:
        zf.writestr("MANIFEST.sha256", b"\xff\xfe\xfd")
    ok_u8, errs_u8 = verify_archive_manifest(bad_utf8_zip)
    assert ok_u8 is False
    assert any("Archive read error" in e for e in errs_u8)

    # 6. Duplicate, self-referential, and invalid-hex manifest entries
    bad_man_zip = tmp_path / "bad_manifest.zip"
    with zipfile.ZipFile(bad_man_zip, "w") as zf:
        zf.writestr("a.txt", b"a")
        good_h = hashlib.sha256(b"a").hexdigest()
        zf.writestr(
            "MANIFEST.sha256",
            (
                f"{good_h}  a.txt\n"
                f"{good_h}  a.txt\n"
                f"{good_h}  MANIFEST.sha256\n"
                "not-a-64-hex-digest  a.txt\n"
            ).encode(),
        )
    ok_bm, errs_bm = verify_archive_manifest(bad_man_zip)
    assert ok_bm is False
    assert any("Duplicate MANIFEST.sha256" in e for e in errs_bm)
    assert any("must not list itself" in e for e in errs_bm)
    assert any("Invalid SHA-256 hex digest" in e for e in errs_bm)


def test_sbom_audit_honest_zero_egress_and_allow_network_flag(
    project_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default audit NEVER invokes pip-audit (zero-egress); --allow-network reports network_calls_made truthfully."""
    import tools.sbom_and_audit as sbom_mod

    sbom = generate_cyclonedx_sbom(project_root)
    calls: list[list[str]] = []

    def _fake_which(name: str) -> str | None:
        return "/usr/bin/pip-audit" if name == "pip-audit" else None

    def _fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        report = {"dependencies": [
            {"name": c["name"], "version": c["version"], "vulns": []} for c in sbom["components"]
        ]}
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(report), stderr="")

    monkeypatch.setattr(sbom_mod.shutil, "which", _fake_which)
    monkeypatch.setattr(sbom_mod.subprocess, "run", _fake_run)

    # Default offline mode: MUST NOT call pip-audit even when installed!
    offline = run_dependency_audit(project_root, sbom)
    assert offline["ok"] is True
    assert offline["audit_mode"] == "offline_policy_audit_only"
    assert offline["network_calls_made"] is False
    assert calls == []

    # Opt-in --allow-network mode: runs pip-audit and sets network_calls_made=True truthfully
    online = run_dependency_audit(project_root, sbom, allow_network=True)
    assert online["ok"] is True
    assert online["audit_mode"] == "passed"
    assert online["network_calls_made"] is True
    assert len(calls) == 1 and calls[0][0] == "/usr/bin/pip-audit"

    # Opt-in --allow-network when pip-audit is absent: network_calls_made=False truthfully
    monkeypatch.setattr(sbom_mod.shutil, "which", lambda _name: None)
    no_bin = run_dependency_audit(project_root, sbom, allow_network=True)
    assert no_bin["ok"] is False
    assert no_bin["audit_mode"] == "pip_audit_not_installed"
    assert no_bin["network_calls_made"] is False


def test_dockerfile_compose_ci_and_tasks_runtime_contracts(
    project_root: Path,
    tmp_path: Path,
) -> None:
    """Verify slim Dockerfile build, compose profiles/mock-llm C4RawReply v1, CI lockfile, and tasks.all demo."""
    # 1. Dockerfile runtime env, README copy, slim requirements-api.lock, and build-only setuptools stripped
    dkr = (project_root / "Dockerfile").read_text(encoding="utf-8")
    dkr_code = "\n".join(ln for ln in dkr.splitlines() if not ln.lstrip().startswith("#"))
    assert "WORKBENCH_PROJECT_ROOT=/app" in dkr_code
    assert "WORKBENCH_VAR_DIR=/app/var" in dkr_code
    assert "README.md" in dkr_code
    assert re.search(r"wheel==[0-9]+\.[0-9]+\.[0-9]+", dkr_code)
    assert re.search(r"setuptools==[0-9]+\.[0-9]+\.[0-9]+", dkr_code)
    assert "requirements-transitive.lock" in dkr_code
    assert "-r requirements-api.lock -c requirements-transitive.lock" in dkr_code
    assert "pip uninstall -y setuptools wheel pip" in dkr_code
    assert (
        dkr_code.index("wheel==")
        < dkr_code.index("-r requirements-api.lock")
        < dkr_code.index("--no-build-isolation --no-deps .")
        < dkr_code.index("pip uninstall -y setuptools wheel pip")
        < dkr_code.index("FROM python:3.11-slim AS runtime")
    )

    # 2. Compose ES services use profiles: ["es"] + network_mode: none; workbench-api doesn't block on ES;
    #    mock-llm runs non-root and emits schema-valid C4RawReply v1 JSON.
    cmp = yaml.safe_load((project_root / "compose.yaml").read_text(encoding="utf-8"))
    for es_svc in ("eval-es", "sandbox-es"):
        svc_cfg = cmp["services"][es_svc]
        assert svc_cfg.get("profiles") == ["es"]
        assert svc_cfg.get("network_mode") == "none"
        hc_cmd = " ".join(str(x) for x in svc_cfg["healthcheck"]["test"])
        assert "401" in hc_cmd and "200" in hc_cmd

    api_deps = cmp["services"]["workbench-api"].get("depends_on", {})
    assert "eval-es" not in api_deps and "sandbox-es" not in api_deps
    assert cmp["services"]["mock-llm"].get("user") == "1000:1000"

    mock_script: str = cmp["services"]["mock-llm"]["command"][2]
    assert "def do_POST" in mock_script
    # Load the inline handler class cleanly via importlib and exercise live GET/POST on ephemeral loopback port
    handler_file = tmp_path / "compose_mock_llm_handler.py"
    handler_file.write_text(
        mock_script.split("http.server.ThreadingHTTPServer")[0],
        encoding="utf-8",
    )
    spec = importlib.util.spec_from_file_location("compose_mock_llm_handler", handler_file)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    schemas = SchemaRegistry(project_root / "docs" / "specs")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), mod.H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/health")
        r_h = conn.getresponse()
        assert r_h.status == 200 and json.loads(r_h.read().decode("utf-8"))["status"] == "ok"

        tok_body = json.dumps({"content": "hello world parser repair"}).encode()
        conn.request(
            "POST", "/tokenize", body=tok_body, headers={"Content-Type": "application/json"}
        )
        r_t = conn.getresponse()
        assert r_t.status == 200 and json.loads(r_t.read().decode("utf-8"))["count"] == 4

        chat_body = json.dumps({"messages": [{"role": "user", "content": "hi"}]}).encode()
        conn.request(
            "POST",
            "/v1/chat/completions",
            body=chat_body,
            headers={"Content-Type": "application/json"},
        )
        r_c = conn.getresponse()
        chat_json = json.loads(r_c.read().decode("utf-8"))
        assert r_c.status == 200
        assert isinstance(chat_json["choices"], list) and len(chat_json["choices"]) == 1
        assert "usage" in chat_json and "timings" in chat_json
        reply_obj = json.loads(chat_json["choices"][0]["message"]["content"])
        schemas.validate("c4_raw_reply.v1", reply_obj)
        assert reply_obj["kind"] == "abstain"

        conn.request("POST", "/unknown", body=b"{}", headers={"Content-Type": "application/json"})
        r_u = conn.getresponse()
        assert r_u.status == 404
        r_u.read()
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()

    # 3. CI installs pinned setuptools + -r requirements.lock before --no-deps -e .
    ci_txt = (project_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    linux_lock = (project_root / "requirements-linux-cp311-x86_64.lock").read_text(encoding="utf-8")
    assert re.search(r"(?m)^setuptools==[0-9.]+ --hash=sha256:[0-9a-f]{64}$", linux_lock)
    assert "--require-hashes" in ci_txt and "wheelhouse_lock.py verify" in ci_txt
    assert "-r requirements.lock" in ci_txt
    assert "--no-deps -e ." in ci_txt
    assert ci_txt.index("-r requirements.lock") < ci_txt.index("--no-deps -e .")

    # 4. tools/tasks.py target_all includes target_demo before target_verify (8 stages)
    import inspect

    import tools.tasks as tasks_mod

    all_src = inspect.getsource(tasks_mod.target_all)
    assert "target_demo" in all_src
    assert all_src.index("target_demo") < all_src.index("target_verify")


def test_slim_runtime_lockfile_and_dockerfile_lockfile_policy(
    project_root: Path,
    tmp_path: Path,
) -> None:
    """Verify requirements-api.lock excludes dev/viz/build bloat and Dockerfile audit accepts both lockfiles."""
    api_lock = (project_root / "requirements-api.lock").read_text(encoding="utf-8")
    for req_pkg in ("PyYAML==", "jsonschema==", "fastapi==", "uvicorn==", "pydantic==", "httpx=="):
        assert req_pkg in api_lock
    for banned_pkg in (
        "pytest",
        "mypy",
        "ruff",
        "scipy",
        "pandas",
        "PyMuPDF",
        "reportlab",
        "setuptools",
    ):
        assert not re.search(rf"(?im)^\s*{re.escape(banned_pkg)}\s*==", api_lock)

    ok_live, errs_live, meta_live = audit_dockerfile(project_root / "Dockerfile")
    assert ok_live is True, f"Live Dockerfile failed: {errs_live}"
    assert meta_live["lockfiles_used"] == ["requirements-api.lock"]

    # Also accepts legacy -r requirements.lock while rejecting arbitrary lockfiles
    base_dkr = (project_root / "Dockerfile").read_text(encoding="utf-8")
    alt_dkr = tmp_path / "Dockerfile.full"
    alt_dkr.write_text(base_dkr.replace("requirements-api.lock", "requirements.lock"), encoding="utf-8")
    ok_alt, errs_alt, meta_alt = audit_dockerfile(alt_dkr)
    assert ok_alt is True, f"requirements.lock Dockerfile failed: {errs_alt}"
    assert meta_alt["lockfiles_used"] == ["requirements.lock"]

    bad_dkr = tmp_path / "Dockerfile.badlock"
    bad_dkr.write_text(base_dkr.replace("requirements-api.lock", "requirements-evil.txt"), encoding="utf-8")
    ok_bad, errs_bad, _ = audit_dockerfile(bad_dkr)
    assert ok_bad is False
    assert any("requirements-api.lock" in e for e in errs_bad)

    # sbom_and_audit rejects dev/build packages leaked into requirements-api.lock
    sbom = generate_cyclonedx_sbom(project_root)
    fake_repo = tmp_path / "repo_bloat"
    fake_repo.mkdir()
    shutil.copy2(project_root / "pyproject.toml", fake_repo / "pyproject.toml")
    shutil.copy2(project_root / "requirements.lock", fake_repo / "requirements.lock")
    (fake_repo / "requirements-api.lock").write_text(
        api_lock + "\npytest==9.0.2\nsetuptools==84.0.0\n",
        encoding="utf-8",
    )
    bloat_audit = run_dependency_audit(fake_repo, sbom)
    assert bloat_audit["ok"] is False
    assert set(bloat_audit["api_lockfile_forbidden_found"]) == {"pytest", "setuptools"}


def test_compose_mock_llm_non_root_and_terraform_tmpfs_mode_var_checks(
    project_root: Path,
    tmp_path: Path,
) -> None:
    """Catch root/schema-invalid mock-llm in compose.yaml and dead var.tmpfs_mode in main.tf."""
    base_cmp = yaml.safe_load((project_root / "compose.yaml").read_text(encoding="utf-8"))

    # 1. Missing user on mock-llm fails audit_compose
    no_user = json.loads(json.dumps(base_cmp))
    no_user["services"]["mock-llm"].pop("user", None)
    p_no_user = tmp_path / "compose_no_user.yaml"
    p_no_user.write_text(yaml.safe_dump(no_user), encoding="utf-8")
    ok_nu, errs_nu, _ = audit_compose(p_no_user)
    assert ok_nu is False
    assert any("mock-llm" in e and "non-root" in e for e in errs_nu)

    # 2. Root user + legacy proposal_type payload on mock-llm fails audit_compose
    bad_mock = json.loads(json.dumps(base_cmp))
    bad_mock["services"]["mock-llm"]["user"] = "0:0"
    bad_mock["services"]["mock-llm"]["command"][2] = bad_mock["services"]["mock-llm"]["command"][
        2
    ].replace(
        '"schema_version": "1.0.0", "kind": "abstain", "abstention_reason": {"code": "out_of_scope_processor", "text": "mock compose llm"}',
        '"proposal_type": "abstain", "reason": "legacy"',
    )
    p_bad_mock = tmp_path / "compose_bad_mock.yaml"
    p_bad_mock.write_text(yaml.safe_dump(bad_mock), encoding="utf-8")
    ok_bm, errs_bm, _ = audit_compose(p_bad_mock)
    assert ok_bm is False
    assert any("mock-llm" in e and "non-root" in e for e in errs_bm)
    assert any("C4RawReply v1" in e for e in errs_bm)

    # 3. Live Terraform binds var.tmpfs_mode and emits schema-valid C4RawReply v1
    ok_tf, errs_tf, meta_tf = audit_terraform(project_root / "infra" / "terraform")
    assert ok_tf is True, f"Live Terraform failed: {errs_tf}"
    assert meta_tf["tmpfs_mode_bound_to_var"] is True

    main_tf_txt = (project_root / "infra" / "terraform" / "main.tf").read_text(encoding="utf-8")
    payload_match = re.search(r"msg = json\.dumps\((\{[^\n]+\})\)", main_tf_txt)
    assert payload_match is not None
    tf_reply_obj = json.loads(payload_match.group(1))
    SchemaRegistry(project_root / "docs" / "specs").validate("c4_raw_reply.v1", tf_reply_obj)

    # 4. Hardcoding mode = 448 while variable "tmpfs_mode" exists fails audit_terraform
    tf_dead = tmp_path / "tf_dead_var"
    shutil.copytree(project_root / "infra" / "terraform", tf_dead)
    (tf_dead / "main.tf").write_text(
        main_tf_txt.replace("mode       = var.tmpfs_mode", "mode       = 448"),
        encoding="utf-8",
    )
    ok_dead, errs_dead, _ = audit_terraform(tf_dead)
    assert ok_dead is False
    assert any("var.tmpfs_mode" in e for e in errs_dead)


def test_sanitize_test_xml_artifacts_and_verify_xml_leak_detection(tmp_path: Path) -> None:
    """sanitize_test_xml_artifacts strips hostnames & Windows paths so check_xml_host_metadata passes."""
    art_dir = tmp_path / "artifacts"
    art_dir.mkdir()
    (art_dir / "pytest.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        '<testsuites><testsuite name="pytest" tests="1" hostname="UFRED2">'
        '<testcase classname="t" name="test_ok" time="0.01" />'
        "</testsuite></testsuites>\n",
        encoding="utf-8",
    )
    (art_dir / "coverage.xml").write_text(
        '<?xml version="1.0" ?>\n'
        "<coverage>\n"
        "  <sources>\n"
        "    <source>C:\\Users\\USER\\Projects\\Last_Phase_Manzoor</source>\n"
        "  </sources>\n"
        "</coverage>\n",
        encoding="utf-8",
    )

    ok_before, leaks_before, _ = check_xml_host_metadata(art_dir)
    assert ok_before is False
    assert any("UFRED2" in lk for lk in leaks_before)
    assert any("coverage.xml" in lk for lk in leaks_before)

    sanitize_test_xml_artifacts(art_dir)

    pytest_clean = (art_dir / "pytest.xml").read_text(encoding="utf-8")
    cov_clean = (art_dir / "coverage.xml").read_text(encoding="utf-8")
    assert 'hostname="redacted-host"' in pytest_clean
    assert "UFRED2" not in pytest_clean
    assert "<source>.</source>" in cov_clean
    assert "C:\\Users\\" not in cov_clean

    ok_after, leaks_after, _ = check_xml_host_metadata(art_dir)
    assert ok_after is True, f"Unexpected XML leaks after sanitize: {leaks_after}"


def test_verify_submission_report_pdf_checks_live_and_negative_cases(
    project_root: Path,
    tmp_path: Path,
) -> None:
    """check_implementation_report_pdf passes live 10-pp PDF and rejects short or missing-section PDFs."""
    ok_live, missing_live, issues_live, meta_live = check_implementation_report_pdf(project_root)
    assert ok_live is True, f"Live report PDF failed verification: {issues_live}"
    assert missing_live is False
    assert 8 <= meta_live["page_count"] <= 15
    assert meta_live["matched_sections"] == [1, 2, 3, 4, 5, 6, 7, 8, 9]
    assert meta_live["missing_sections"] == []

    # 1. Too-short PDF (2 pages) fails page-count range check
    short_root = tmp_path / "short_repo"
    (short_root / "docs").mkdir(parents=True)
    short_doc = fitz.open()
    for i in range(2):
        page = short_doc.new_page()
        page.insert_text((72, 72), f"{i + 1}. Executive Summary & System Overview")
    short_doc.save(str(short_root / "docs" / "IMPLEMENTATION_REPORT.pdf"))
    short_doc.close()
    ok_short, missing_short, issues_short, _ = check_implementation_report_pdf(short_root)
    assert ok_short is False and missing_short is False
    assert any("page count 2" in iss for iss in issues_short)

    # 2. 9-page PDF missing section 9 fails section-heading check
    missing_sec_root = tmp_path / "missing_sec_repo"
    (missing_sec_root / "docs").mkdir(parents=True)
    headings = [
        "1. Executive Summary & System Overview",
        "2. Implemented System Architecture",
        "3. Proposal-to-Implementation Traceability",
        "4. Core Engineering Decisions",
        "5. Testing, Mutation & Chaos Validation",
        "6. Empirical Evaluation & Statistical Power",
        "7. Reproducibility & Local IaC",
        "8. Limitations & Tier-2 Hardware Roadmap",
        "Appendix Only (No Section Nine Heading)",
    ]
    ms_doc = fitz.open()
    for heading in headings:
        page = ms_doc.new_page()
        page.insert_text((72, 72), heading)
    ms_doc.save(str(missing_sec_root / "docs" / "IMPLEMENTATION_REPORT.pdf"))
    ms_doc.close()
    ok_ms, missing_ms, issues_ms, meta_ms = check_implementation_report_pdf(missing_sec_root)
    assert ok_ms is False and missing_ms is False
    assert any("9." in s for s in meta_ms["missing_sections"])
    assert any("missing required section" in iss for iss in issues_ms)


def test_env_template_documents_all_live_config_env_vars(project_root: Path) -> None:
    """Every live config.py / container env var must be documented in .env.template."""
    env_txt = (project_root / ".env.template").read_text(encoding="utf-8")
    for var_name in (
        "WORKBENCH_ADAPTER_MODE",
        "WORKBENCH_PROJECT_ROOT",
        "WORKBENCH_VAR_DIR",
        "WORKBENCH_BIND_HOST",
        "WORKBENCH_BIND_PORT",
        "API_HOST",
        "WORKBENCH_API_TOKEN_FILE",
        "LLM_BASE_URL",
        "LLM_API_KEY_FILE",
        "LLM_MODEL_PROFILE",
        "EVAL_ES_CONTAINER",
        "SANDBOX_ES_CONTAINER",
        "ES_CA_CERT_PATH",
        "ES_ALLOW_INSECURE_TLS",
        "WORKBENCH_SEED",
        "RSIGMA_BIN",
        "WORKBENCH_JOB_BUDGET_S",
        "WORKBENCH_MEMORY_CEILING_BYTES",
        "WORKBENCH_C4_TIMEOUT_S",
        "WORKBENCH_T2_MEDIAN_TOK_S",
    ):
        assert var_name in env_txt, f"Missing {var_name} in .env.template"


def test_transitive_lockfile_parity_and_drift_detection(
    project_root: Path,
    tmp_path: Path,
) -> None:
    """Verify requirements-transitive.lock matches exact CycloneDX 1.5 SBOM closure and detects drift."""
    sbom = generate_cyclonedx_sbom(project_root)
    trans_lock_path = project_root / "requirements-transitive.lock"
    assert trans_lock_path.is_file()

    # Exact deterministic formatting + alphabetical PEP 503 order matching CycloneDX SBOM
    live_text = trans_lock_path.read_text(encoding="utf-8")
    assert live_text == format_transitive_lockfile(sbom)
    pin_lines = [
        ln.strip()
        for ln in live_text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert len(pin_lines) == len(sbom["components"]) + int(sys.platform != "win32")
    norm_names = [re.sub(r"[-_.]+", "-", ln.split("==", 1)[0]).lower() for ln in pin_lines]
    assert norm_names == sorted(norm_names)

    # Positive live audit
    audit = run_dependency_audit(project_root, sbom)
    assert audit["ok"] is True, f"Live transitive audit failed: {audit['errors']}"
    assert audit["audit_mode"] == "offline_policy_audit_only"
    assert audit["network_calls_made"] is False
    assert audit["transitive_lockfile_present"] is True
    assert audit["transitive_lockfile_pins_checked"] == len(sbom["components"])
    assert audit["transitive_lockfile_mismatches"] == []

    # Negative drift checks: missing transitive dep, version mismatch, and extra non-SBOM pin
    fake_repo = tmp_path / "repo_trans_drift"
    fake_repo.mkdir()
    for fname in ("pyproject.toml", "requirements.lock", "requirements-api.lock"):
        shutil.copy2(project_root / fname, fake_repo / fname)

    mutated_lines = [ln for ln in pin_lines if not ln.lower().startswith("anyio==")]
    mutated_lines = [
        "attrs==0.0.1" if ln.lower().startswith("attrs==") else ln for ln in mutated_lines
    ]
    mutated_lines.append("ghost-unlisted-pkg==9.9.9")
    (fake_repo / "requirements-transitive.lock").write_text(
        "\n".join(mutated_lines) + "\n",
        encoding="utf-8",
    )

    drift_audit = run_dependency_audit(fake_repo, sbom)
    assert drift_audit["ok"] is False
    reasons_by_pkg = {
        m["package"]: m["reason"] for m in drift_audit["transitive_lockfile_mismatches"]
    }
    assert reasons_by_pkg["anyio"] == "missing_from_transitive_lockfile"
    assert reasons_by_pkg["attrs"] == "version_mismatch"
    assert reasons_by_pkg["ghost-unlisted-pkg"] == "not_in_sbom_closure"


def test_validate_iac_handles_use_http_mock_llm_in_compose(
    project_root: Path,
    tmp_path: Path,
) -> None:
    """audit_compose accepts valid WORKBENCH_USE_HTTP_MOCK_LLM flags and rejects malformed values."""
    base_data = yaml.safe_load((project_root / "compose.yaml").read_text(encoding="utf-8"))

    for valid_val in ("1", "${WORKBENCH_USE_HTTP_MOCK_LLM:-1}", "0", "true"):
        cfg = json.loads(json.dumps(base_data))
        cfg["services"]["workbench-api"]["environment"]["WORKBENCH_USE_HTTP_MOCK_LLM"] = valid_val
        p = tmp_path / f"compose_valid_{abs(hash(valid_val))}.yaml"
        p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
        ok, errs, meta = audit_compose(p)
        assert ok is True, f"Valid WORKBENCH_USE_HTTP_MOCK_LLM={valid_val!r} failed: {errs}"
        assert meta["use_http_mock_llm_configured"] is True

    bad_cfg = json.loads(json.dumps(base_data))
    bad_cfg["services"]["workbench-api"]["environment"]["WORKBENCH_USE_HTTP_MOCK_LLM"] = "maybe"
    p_bad = tmp_path / "compose_bad_http_mock.yaml"
    p_bad.write_text(yaml.safe_dump(bad_cfg), encoding="utf-8")
    ok_bad, errs_bad, _ = audit_compose(p_bad)
    assert ok_bad is False
    assert any("WORKBENCH_USE_HTTP_MOCK_LLM" in e for e in errs_bad)


def test_dockerfile_transitive_constraints_and_8_drill_chaos_suite(project_root: Path) -> None:
    """Confirm Dockerfile pins -c requirements-transitive.lock and chaos suite passes all 8 drills."""
    from scripts.chaos_break_test import run_all_chaos_drills

    dkr = (project_root / "Dockerfile").read_text(encoding="utf-8")
    dkr_code = "\n".join(ln for ln in dkr.splitlines() if not ln.lstrip().startswith("#"))
    assert "COPY pyproject.toml requirements-api.lock requirements-transitive.lock README.md ./" in dkr_code
    assert "-r requirements-api.lock -c requirements-transitive.lock" in dkr_code
    ok_dkr, errs_dkr, _ = audit_dockerfile(project_root / "Dockerfile")
    assert ok_dkr is True, f"Dockerfile audit failed: {errs_dkr}"

    report = run_all_chaos_drills(project_root)
    assert report["ok"] is True, f"Chaos suite failed: {report}"
    assert report["passed"] == 8
    assert report["total"] == 8
    names = [str(sc["name"]) for sc in report["scenarios"]]
    assert len(names) == 8
    assert "os_hard_kill_sqlite_write_lock_recovery" in names
    assert "os_hard_kill_cas_publish_orphan_cleanup" in names
