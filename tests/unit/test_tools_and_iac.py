"""Unit & negative tests for ADR-020 AST gate, spec lints, IaC audit, SBOM, mutation, verifier & figures."""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path
from typing import Any

import fitz
import pandas as pd
import pytest

from scripts.make_figures import MOCK_WATERMARK, generate_all_figures_and_tables
from tools.ast_check import check_architecture
from tools.lints import check_mermaid_html_tokens, run_all_lints
from tools.mutate_check import apply_single_mutation, run_mutation_check
from tools.sbom_and_audit import (
    generate_cyclonedx_sbom,
    resolve_transitive_closure,
    run_dependency_audit,
)
from tools.validate_iac import (
    audit_compose,
    audit_dockerfile,
    audit_terraform,
    validate_all_iac,
)
from tools.verify_submission import (
    build_and_verify_zip,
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
    assert audit["network_calls_made"] is False
    assert audit["sbom_scope"] == "transitive_closure"
    assert audit["banned_packages_found"] == []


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

    # Run a tiny fast slice (3 mutants on db.py) to prove subprocess isolation & killing work
    report = run_mutation_check(
        project_root,
        min_kill=0.5,
        max_mutants=3,
        timeout_s=15.0,
        workers=2,
        module_filter=["core/db.py"],
    )
    after_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
    assert before_sha == after_sha, "mutate_check MUST NEVER edit src/ in place!"
    assert report["src_modified_in_place"] is False
    assert report["total_mutants"] == 3
    assert report["killed"] + report["timeout"] >= 2


# ---------------------------------------------------------------------------
# 6. Submission Verifier & Zip Manifest Tests
# ---------------------------------------------------------------------------


def test_verify_submission_handles_absent_validation_dir_and_verifies_zip(
    project_root: Path,
    tmp_path: Path,
) -> None:
    # write_report=False MUST NOT mutate or clobber artifacts/verification_report.json
    report_file = project_root / "artifacts" / "verification_report.json"
    before_bytes = report_file.read_bytes() if report_file.is_file() else None
    report = verify_submission(project_root, strict=False, write_report=False)
    after_bytes = report_file.read_bytes() if report_file.is_file() else None
    assert before_bytes == after_bytes
    assert report["ok"] is True, f"Non-strict verify failed: {report['errors']}"
    assert report["historical_windows_spikes_ref"] == "ARCHITECTURE_FIXED.md Appendix C.2"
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
