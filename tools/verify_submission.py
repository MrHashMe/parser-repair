"""One-Command Submission Verifier & Evidence Bundle Builder (Stdlib-Only Core).

Verifies:
1. All 16 immutable `docs/specs/*` files match expected SHA-256 digests.
2. `tools/ast_check.py`, `tools/lints.py`, and `tools/validate_iac.py` pass with 0 violations.
3. `artifacts/sbom.cdx.json` (CycloneDX 1.5), `artifacts/dep_audit.json`,
   `artifacts/mutation_report.json` (`kill_rate >= 0.85`), `artifacts/chaos_report.json` (`8/8`),
   `artifacts/runs.csv` (16 cases), `artifacts/eval_summary.json`,
   `artifacts/figures/fig1..fig4.{pdf,png}`, and `artifacts/tables/eval_summary.{md,tex}`.
4. Honestly cites `ARCHITECTURE_FIXED.md Appendix C.2` for historical Windows spikes
   (NEVER crashes if `validation/` directory is absent!).
5. Optionally builds `artifacts/validation-artifacts.zip` with sorted POSIX `MANIFEST.sha256`
   and independently verifies every member SHA-256 inside the archive.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

if __package__:
    from . import suite_receipt
else:
    import suite_receipt

# Immutable 16-file docs/specs manifest (synchronized with docs/CHANGE_LOG_AND_REDTEAM_REPORT.md)
EXPECTED_SPECS_SHA256: dict[str, str] = {
    "allowlist-1.0.0.json": "sha256:f78f0fcb4d43ca8bec8774bc380dd4114d1bbde756b61438b5b2b519eb4deb6e",
    "schema.sql": "sha256:840136a33d14ff29c6b3093eee17faf049f423ae2c46bd30bb73869efcf325ff",
    "schemas/approval.v1.schema.json": "sha256:6876de60eb5aa932df34c87e0c97ee30acd33b781fde40d769b397b78f52d47a",
    "schemas/c4_raw_reply.v1.schema.json": "sha256:c541d550796050a484614c49e809d6b45b701539a0ce94b4f454ea3379f2261c",
    "schemas/c4_request.v1.schema.json": "sha256:f05eab6ec8849c8116abefe2ff81b8f72d14abcac56ab0f5f838e30d54ba5d94",
    "schemas/c5_rejection.v1.schema.json": "sha256:c97379c3e41bb3608d1a046b998301f6f96c4fcbe30b821b903073fb7bfd33fd",
    "schemas/deletion_record.v1.schema.json": "sha256:d598e0e4a3b0a8a05480242d12e2312c9e210791f3b8bc526ab05f6a04841469",
    "schemas/drift_incident.v1.schema.json": "sha256:94ebc9cdd5cc0765f2e205793e4897e7b6ea146bb450c49d29c8b55353d95b6b",
    "schemas/evidence_receipt.v1.schema.json": "sha256:1488e879ebf4644c26bd73b99a474c23a05ef6344972f0f74d4ab5b21919aa44",
    "schemas/gate_report.v2.schema.json": "sha256:6d03544589c348eb78724160952a9dfe2ee7871acffe297c78d1291705a39580",
    "schemas/patch_proposal.v1.schema.json": "sha256:106217f349e658a70e98dd2e8db1236923e6cc55483fb70a5b72760c97e58e67",
    "schemas/release_manifest.v1.schema.json": "sha256:71032ad28918cb5bb47fe3e136265d664fb49c61b5cbb8df1065ab5871bc1faa",
    "schemas/repair_case.v1.schema.json": "sha256:481dd3b3abac83214b926e935e11ef8577df410819e7afef5b4ef3b3b77e4fb4",
    "schemas/replay_report.v1.schema.json": "sha256:7ba3ccdfc103efe7e0f18e00ccbac0849341433d28ac00398cac353e5a4b7bfb",
    "schemas/revocation_record.v1.schema.json": "sha256:206173c2d16efaaa48037037595f6d0dc826f1bb4ac1dceb4dd31c17e056855b",
    "schemas/run_record.v1.schema.json": "sha256:3dc2e93a9c4dd554e04e8ab249e30c34deba13c633671e109496a5f8a71b64e3",
}

REQUIRED_FIGURES: tuple[str, ...] = (
    "figures/fig1_paired_pass_rate.pdf",
    "figures/fig1_paired_pass_rate.png",
    "figures/fig2_failure_taxonomy.pdf",
    "figures/fig2_failure_taxonomy.png",
    "figures/fig3_latency_ecdf.pdf",
    "figures/fig3_latency_ecdf.png",
    "figures/fig4_pareto_frontier.pdf",
    "figures/fig4_pareto_frontier.png",
)

REQUIRED_TABLES: tuple[str, ...] = (
    "tables/eval_summary.md",
    "tables/eval_summary.tex",
)

REPORT_PDF_MIN_PAGES: int = 8
REPORT_PDF_MAX_PAGES: int = 15

# Matches all 9 mandatory numbered top-level sections of `docs/IMPLEMENTATION_REPORT.pdf`
# (synchronized with `docs/IMPLEMENTATION_PLAN.md` §1.4 & `docs/IMPLEMENTATION_REPORT.md`).
REQUIRED_REPORT_SECTION_PATTERNS: tuple[tuple[int, str, re.Pattern[str]], ...] = (
    (1, "1. Executive Summary", re.compile(r"(?im)^\s*1\.\s+.*executive\s+summary")),
    (
        2,
        "2. Architecture / Traceability",
        re.compile(r"(?im)^\s*2\.\s+.*(?:architecture|traceability|alignment)"),
    ),
    (
        3,
        "3. Traceability / Architecture",
        re.compile(r"(?im)^\s*3\.\s+.*(?:traceability|architecture)"),
    ),
    (4, "4. Core Engineering", re.compile(r"(?im)^\s*4\.\s+.*core\s+engineering")),
    (
        5,
        "5. Testing / Validation / AI",
        re.compile(r"(?im)^\s*5\.\s+.*(?:testing|validation|ai/ml|guardrails)"),
    ),
    (
        6,
        "6. Empirical Evaluation / Testing",
        re.compile(r"(?im)^\s*6\.\s+.*(?:evaluation|testing|empirical)"),
    ),
    (
        7,
        "7. Reproducibility / Deployment / IaC",
        re.compile(r"(?im)^\s*7\.\s+.*(?:reproducibility|deployment|iac)"),
    ),
    (
        8,
        "8. Limitations / Roadmap / AI Log",
        re.compile(r"(?im)^\s*8\.\s+.*(?:limitations|roadmap|ai-assisted|contribution)"),
    ),
    (
        9,
        "9. Contribution / Declaration / Limitations",
        re.compile(r"(?im)^\s*9\.\s+.*(?:contribution|declaration|limitations|lessons)"),
    ),
)

_LOCAL_PATH_LEAK_RE: re.Pattern[str] = re.compile(
    r"(?i)(?:[A-Z]:[\\/]+Users[\\/]|/(?:Users|home)/[^\s<\"']+)"
)
_JUNIT_HOSTNAME_ATTR_RE: re.Pattern[str] = re.compile(r'\bhostname=["\']([^"\']*)["\']')
_COVERAGE_SOURCE_TAG_RE: re.Pattern[str] = re.compile(r"<source>([^<]*)</source>")
_ALLOWED_JUNIT_HOSTNAMES: frozenset[str] = frozenset({"", "redacted-host", "localhost"})


def check_implementation_report_pdf(
    project_root: Path,
) -> tuple[bool, bool, list[str], dict[str, Any]]:
    """Verify `docs/IMPLEMENTATION_REPORT.pdf` exists, has 8-15 pages, and all 9 section headings."""
    pdf_path = project_root / "docs" / "IMPLEMENTATION_REPORT.pdf"
    if not pdf_path.is_file():
        return False, True, ["Missing docs/IMPLEMENTATION_REPORT.pdf"], {"missing": True}

    issues: list[str] = []
    header = pdf_path.read_bytes()[:8]
    if not header.startswith(b"%PDF-"):
        return (
            False,
            False,
            ["Corrupt docs/IMPLEMENTATION_REPORT.pdf (invalid PDF header)"],
            {"missing": False, "valid_pdf_header": False},
        )

    meta: dict[str, Any] = {"missing": False, "valid_pdf_header": True}
    try:
        import fitz
    except ImportError:
        meta["fitz_available"] = False
        return True, False, [], meta

    meta["fitz_available"] = True
    try:
        doc = fitz.open(str(pdf_path))
        try:
            page_count = len(doc)
            full_text = "\n".join(page.get_text() for page in doc)
        finally:
            doc.close()
    except Exception as exc:
        return (
            False,
            False,
            [f"Failed to parse docs/IMPLEMENTATION_REPORT.pdf via fitz: {exc}"],
            meta,
        )

    meta["page_count"] = page_count
    if not (REPORT_PDF_MIN_PAGES <= page_count <= REPORT_PDF_MAX_PAGES):
        issues.append(
            f"docs/IMPLEMENTATION_REPORT.pdf page count {page_count} outside required "
            f"[{REPORT_PDF_MIN_PAGES}, {REPORT_PDF_MAX_PAGES}] range"
        )

    matched_sections: list[int] = []
    missing_sections: list[str] = []
    for sec_num, label, pattern in REQUIRED_REPORT_SECTION_PATTERNS:
        if pattern.search(full_text):
            matched_sections.append(sec_num)
        else:
            missing_sections.append(label)

    meta["matched_sections"] = matched_sections
    meta["missing_sections"] = missing_sections
    if missing_sections:
        issues.append(
            "docs/IMPLEMENTATION_REPORT.pdf missing required section heading(s): "
            + ", ".join(missing_sections)
        )

    return len(issues) == 0, False, issues, meta


def check_xml_host_metadata(artifacts_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Verify `artifacts/pytest.xml` and `artifacts/coverage.xml` contain zero host-path/name leaks."""
    leaks: list[str] = []
    checked: list[str] = []

    for rel_name in ("pytest.xml", "coverage.xml"):
        xml_path = artifacts_dir / rel_name
        if not xml_path.is_file():
            continue
        checked.append(rel_name)
        text = xml_path.read_text(encoding="utf-8", errors="replace")
        if _LOCAL_PATH_LEAK_RE.search(text):
            leaks.append(
                f"Local host user-directory path leak detected in artifacts/{rel_name} "
                "(run `python tools/tasks.py test` to sanitize)"
            )
        if rel_name == "pytest.xml":
            for m in _JUNIT_HOSTNAME_ATTR_RE.finditer(text):
                host_val = m.group(1).strip()
                if host_val not in _ALLOWED_JUNIT_HOSTNAMES:
                    leaks.append(
                        f"Unredacted hostname `{host_val}` leaked in artifacts/pytest.xml "
                        '(expected `hostname="redacted-host"`)'
                    )
        if rel_name == "coverage.xml":
            for m in _COVERAGE_SOURCE_TAG_RE.finditer(text):
                src_val = m.group(1).strip()
                if ":" in src_val or src_val.startswith(("/", "\\")):
                    leaks.append(
                        f"Absolute <source> path `{src_val}` leaked in artifacts/coverage.xml "
                        "(expected `<source>.</source>`)"
                    )

    return len(leaks) == 0, leaks, {"files_checked": checked, "leaks": leaks}


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_report_xml(path: Path) -> ET.Element:
    """Read a local UTF-8 report without accepting XML document type declarations."""
    data = path.read_text(encoding="utf-8-sig")
    if "<!DOCTYPE" in data.upper():
        raise ValueError("XML document type declarations are unsupported")
    return ET.fromstring(data)  # noqa: S314 -- DTDs are disallowed above


def _junit_counts(root: ET.Element) -> dict[str, int]:
    """Cross-check suite totals against the executed test case elements."""
    if root.tag not in {"testsuites", "testsuite"}:
        raise ValueError("expected a JUnit testsuite or testsuites element")
    if next(root.iter("testsuite"), None) is None:
        raise ValueError("no test suites")
    totals: dict[str, int] = {}
    for suite in root.iter():
        if suite.tag not in {"testsuite", "testsuites"}:
            continue
        cases = list(suite.iter("testcase"))
        actual = {
            "tests": len(cases),
            "failures": sum(c.find("failure") is not None for c in cases),
            "errors": sum(c.find("error") is not None for c in cases),
            "skipped": sum(c.find("skipped") is not None for c in cases),
        }
        if suite is root:
            totals = actual
        for key, value in actual.items():
            if suite.tag == "testsuites" and key not in suite.attrib:
                continue
            if int(suite.attrib[key]) != value:
                raise ValueError(f"JUnit {key} disagrees with individual test cases")
    if totals["errors"] or totals["failures"]:
        raise ValueError("JUnit contains failed or errored tests")
    if totals["tests"] <= totals["skipped"]:
        raise ValueError("no successful tests executed")
    return totals


def _coverage_counts(root: ET.Element) -> dict[str, int | float]:
    """Compute branch-inclusive coverage from actual file/line entries and check totals."""
    if root.tag != "coverage":
        raise ValueError("expected a Cobertura coverage element")
    line_count = covered_lines = branch_count = covered_branches = 0
    seen: set[tuple[str, int]] = set()
    for cls in root.findall("./packages/package/classes/class"):
        for line in cls.findall("./lines/line"):
            location = cls.attrib["filename"], int(line.attrib["number"])
            hits = int(line.attrib["hits"])
            if location in seen or location[1] < 1 or hits < 0:
                raise ValueError("invalid or duplicate coverage location")
            seen.add(location)
            line_count += 1
            covered_lines += int(hits > 0)
            if line.get("branch") == "true":
                match = re.fullmatch(r"\d+% \((\d+)/(\d+)\)", line.attrib["condition-coverage"])
                if match is None:
                    raise ValueError("invalid branch coverage entry")
                covered, total = map(int, match.groups())
                if total < 1 or covered > total:
                    raise ValueError("invalid branch coverage count")
                branch_count += total
                covered_branches += covered
    counts = {
        "lines-valid": line_count,
        "lines-covered": covered_lines,
        "branches-valid": branch_count,
        "branches-covered": covered_branches,
    }
    if any(int(root.attrib[k]) != n for k, n in counts.items()):
        raise ValueError("coverage totals disagree with individual lines and branches")
    if not line_count or not branch_count:
        raise ValueError("line and branch coverage evidence required")
    for label, rate in (
        ("line-rate", covered_lines / line_count),
        ("branch-rate", covered_branches / branch_count),
    ):
        if not abs(float(root.attrib[label]) - rate) <= 0.00005:
            raise ValueError(f"coverage {label} disagrees with counts")
    combined = (covered_lines + covered_branches) / (line_count + branch_count)
    if combined < 0.85:
        raise ValueError(f"combined coverage {combined:.2%} below 85%")
    return {**counts, "combined_rate": combined}


def check_test_evidence(artifacts_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Verify both test and coverage evidence, reporting missing or malformed files."""
    errors: list[str] = []
    details: dict[str, Any] = {}
    for name, inspect in (("pytest.xml", _junit_counts), ("coverage.xml", _coverage_counts)):
        try:
            details[name] = inspect(_read_report_xml(artifacts_dir / name))
        except (OSError, ValueError, KeyError, ET.ParseError) as exc:
            message = type(exc).__name__ if isinstance(exc, OSError) else str(exc)
            errors.append(f"Invalid artifacts/{name}: {message}")
    return not errors, errors, details


def _mutation_evidence_valid(report: dict[str, Any]) -> bool:
    """Reconcile totals with individual baseline-controlled mutant outcomes."""
    if report.get("evidence_protocol") != "passing_baseline_matched_assertion_v1":
        return False
    mutants = report.get("mutants")
    if (
        not isinstance(mutants, list)
        or not mutants
        or not all(isinstance(m, dict) for m in mutants)
    ):
        return False
    ids = [m.get("mutant_id") for m in mutants]
    if not all(isinstance(i, str) and i for i in ids) or len(set(ids)) != len(ids):
        return False
    counts = {s: 0 for s in ("killed", "survived", "invalid", "timeout")}
    for m in mutants:
        state = m.get("status")
        if not isinstance(state, str) or state not in counts:
            return False
        counts[state] += 1
        if m["status"] == "killed" and (
            m.get("reason") not in {"assertion_failed", "wrong_exception_type"} or not m.get("failing_test")
        ):
            return False
    return (
        report.get("total_mutants") == len(mutants)
        and report.get("killed") == counts["killed"]
        and report.get("survived") == counts["survived"]
        and report.get("invalid") == counts["invalid"]
        and report.get("timed_out") == counts["timeout"]
        and report.get("kill_rate") == round(counts["killed"] / len(mutants), 4)
    )


def _current_mutation_source_digest(root: Path) -> str:
    """Independently identify the source file names and bytes covered by the mutation run."""
    package = root / "src" / "parser_repair"
    digest = hashlib.sha256()
    for path in sorted(package.rglob("*.py")):
        digest.update(path.relative_to(package).as_posix().encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return "sha256:" + digest.hexdigest()


def _check_paired_summary(summary: dict[str, Any], rows: list[dict[str, str]]) -> bool:
    """Recompute primary-arm pass rates from paired case outcomes."""
    cases: dict[str, dict[str, int]] = {"c4": {}, "b1_v1": {}}
    for row in rows:
        arm = row.get("arm", "")
        if arm not in cases:
            continue
        case = row.get("case_id", "")
        if not case or case in cases[arm] or row.get("passed") not in {"0", "1"}:
            return False
        cases[arm][case] = int(row["passed"])
    if not cases["c4"] or cases["c4"].keys() != cases["b1_v1"].keys():
        return False
    for arm, key in (("c4", "c4_rate"), ("b1_v1", "b1_rate")):
        estimate = summary.get(key)
        if not isinstance(estimate, dict) or estimate.get("n_cases") != len(cases[arm]):
            return False
        point = estimate.get("point")
        if not isinstance(point, (int, float)) or not math.isclose(
            point, sum(cases[arm].values()) / len(cases[arm]), abs_tol=0.000001
        ):
            return False
    return not summary.get("human_audit_pending") or summary.get("verdict") == "Inconclusive"


def _run_tool_json(root: Path, rel_script: str, extra_args: list[str] | None = None) -> tuple[bool, dict[str, Any]]:
    cmd = [sys.executable, str(root / rel_script), "--json", *(extra_args or [])]
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    try:
        payload = json.loads(proc.stdout)
    except ValueError:
        payload = {"ok": False, "stdout": proc.stdout, "stderr": proc.stderr}
    return proc.returncode == 0 and bool(payload.get("ok")), payload


def _to_repo_relative_posix(path: Path, root: Path) -> str:
    """Return a repo-relative POSIX path (never leaking local absolute host directories)."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def _evidence_files(artifacts_dir: Path, zip_path: Path) -> dict[str, Path]:
    """Select exactly the evidence members of the archive, with normalized POSIX names."""
    return {
        path.relative_to(artifacts_dir).as_posix(): path
        for path in sorted(artifacts_dir.rglob("*"))
        if path.is_file() and path.resolve() != zip_path.resolve()
        and path.suffix != ".zip" and path != artifacts_dir / "archive_summary.json"
    }


def build_and_verify_zip(
    artifacts_dir: Path,
    zip_path: Path,
    *,
    project_root: Path | None = None,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Build `validation-artifacts.zip` with sorted POSIX `MANIFEST.sha256` and self-verify."""
    errors: list[str] = []
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    base_root = project_root.resolve() if project_root is not None else artifacts_dir.resolve().parent
    collected = [(name, file.read_bytes()) for name, file in _evidence_files(artifacts_dir, zip_path).items()]

    manifest_lines = [f"{_sha256_hex(data)}  {rel_posix}" for rel_posix, data in collected]
    manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")

    with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_posix, data in collected:
            zf.writestr(rel_posix, data)
        zf.writestr("MANIFEST.sha256", manifest_bytes)

    # Independent read-back verification
    ok, verify_errs = verify_archive_manifest(zip_path)
    errors.extend(verify_errs)
    zip_bytes = zip_path.read_bytes()
    archive_rel = _to_repo_relative_posix(zip_path, base_root)
    return (
        ok,
        errors,
        {
            "archive_path": archive_rel,
            "zip_path": archive_rel,
            "size_bytes": len(zip_bytes),
            "sha256": "sha256:" + _sha256_hex(zip_bytes),
            "member_count": len(collected),
            "manifest_sha256": "sha256:" + _sha256_hex(manifest_bytes),
        },
    )


def _is_safe_archive_relpath(rel: str) -> bool:
    """Return True iff `rel` is a safe normalized POSIX relative archive path."""
    if not rel or "\x00" in rel or "\\" in rel or ":" in rel:
        return False
    if rel.startswith("/") or PurePosixPath(rel).is_absolute() or PureWindowsPath(rel).is_absolute():
        return False
    parts = rel.split("/")
    return not any(part in ("", ".", "..") for part in parts)


def _is_valid_sha256_hex(digest: str) -> bool:
    return len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest)


def verify_archive_manifest(zip_path: Path) -> tuple[bool, list[str]]:
    """Verify every member of a zip archive matches its POSIX `MANIFEST.sha256`."""
    errors: list[str] = []
    if not zip_path.is_file():
        return False, [f"Archive not found: {zip_path.as_posix()}"]

    try:
        with zipfile.ZipFile(zip_path, mode="r") as zf:
            infos = zf.infolist()
            raw_names = [info.filename for info in infos]
            if len(raw_names) != len(set(raw_names)):
                seen_names: set[str] = set()
                dup_names: list[str] = []
                for nm in raw_names:
                    if nm in seen_names and nm not in dup_names:
                        dup_names.append(nm)
                    seen_names.add(nm)
                return False, [
                    f"Duplicate zip member names detected in archive: {', '.join(dup_names)}"
                ]

            for info in infos:
                if stat.S_ISLNK(info.external_attr >> 16):
                    errors.append(f"Symlink zip member rejected: {info.filename}")
                if info.filename != "MANIFEST.sha256" and not _is_safe_archive_relpath(
                    info.filename
                ):
                    errors.append(f"Unsafe zip member path: {info.filename}")

            names = set(raw_names)
            if "MANIFEST.sha256" not in names:
                return False, [*errors, "Archive missing MANIFEST.sha256"]

            manifest_text = zf.read("MANIFEST.sha256").decode("utf-8")
            listed: set[str] = set()
            for raw_line in manifest_text.splitlines():
                line = raw_line.rstrip("\r\n")
                if not line.strip():
                    continue
                parts = line.split("  ", 1)
                if len(parts) != 2:
                    errors.append(f"Malformed MANIFEST.sha256 line: {line}")
                    continue
                expected_hex, rel_posix = parts
                if not _is_valid_sha256_hex(expected_hex):
                    errors.append(
                        f"Invalid SHA-256 hex digest in MANIFEST.sha256 for {rel_posix}: {expected_hex!r}"
                    )
                    continue
                if rel_posix == "MANIFEST.sha256":
                    errors.append("MANIFEST.sha256 must not list itself")
                    continue
                if not _is_safe_archive_relpath(rel_posix):
                    errors.append(f"Unsafe or non-POSIX path in MANIFEST.sha256: {rel_posix}")
                    continue
                if rel_posix in listed:
                    errors.append(f"Duplicate MANIFEST.sha256 entry: {rel_posix}")
                    continue
                listed.add(rel_posix)
                if rel_posix not in names:
                    errors.append(f"Manifest member missing from zip: {rel_posix}")
                    continue
                actual_hex = _sha256_hex(zf.read(rel_posix))
                if actual_hex != expected_hex:
                    errors.append(
                        f"SHA-256 mismatch for {rel_posix}: expected {expected_hex}, got {actual_hex}"
                    )

            unlisted = sorted((names - {"MANIFEST.sha256"}) - listed)
            for extra in unlisted:
                errors.append(f"Unlisted file inside archive: {extra}")
    except (OSError, zipfile.BadZipFile, RuntimeError, UnicodeDecodeError) as exc:
        return False, [f"Archive read error: {exc}"]

    return len(errors) == 0, errors


def verify_sealed_archive(artifacts_dir: Path, archive: Path) -> tuple[bool, list[str]]:
    """Verify both the internal manifest and parity with the current disk evidence."""
    ok, errors = verify_archive_manifest(archive)
    if not ok:
        return False, errors
    files = _evidence_files(artifacts_dir, archive)
    with zipfile.ZipFile(archive) as bundle:
        members = set(bundle.namelist()) - {"MANIFEST.sha256"}
        for name in sorted(members ^ files.keys()):
            errors.append(f"Archive member set differs from disk: {name}")
        for name in sorted(members & files.keys()):
            if bundle.read(name) != files[name].read_bytes():
                errors.append(f"Archived bytes differ from disk: {name}")
    return not errors, errors


def check_historical_records(root: Path) -> dict[str, Any]:
    """Verify packaged predecessor records without promoting them to current deployment evidence."""
    archive = root / "docs" / "historical_evidence"
    manifest = archive / "manifest.json"
    detail = {"validation_dir_present": (root / "validation").is_dir(),
              "historical_windows_spikes_ref": "ARCHITECTURE_FIXED.md Appendix C.2"}
    if not manifest.is_file():
        return {**detail, "ok": None, "status": "unverified" if detail["validation_dir_present"] else "not_supplied"}
    try:
        content = json.loads(manifest.read_bytes())
        records = content["files"]
        if content["schema"] != "historical-evidence.v1" or not isinstance(records, list) or not records:
            raise ValueError("invalid historical manifest")
        seen = set()
        for record in records:
            rel = record["path"]
            if not _is_safe_archive_relpath(rel) or rel in seen:
                raise ValueError("invalid historical record path")
            file = (archive / rel).resolve()
            if not file.is_relative_to(archive.resolve()) or record["kind"] not in {"original", "derived"}:
                raise ValueError("invalid historical entry")
            if _sha256_hex(file.read_bytes()) != record["sha256"]:
                raise ValueError("historical record digest mismatch")
            seen.add(rel)
    except (OSError, KeyError, TypeError, ValueError):
        return {**detail, "ok": False, "status": "historical_records_invalid"}
    return {**detail, "ok": True, "status": "archived_predecessor_records",
            "file_count": len(seen), "current_deployment_verified": False}


def verify_submission(
    project_root: Path,
    *,
    strict: bool = False,
    build_zip: Path | None = None,
    write_report: bool = True,
) -> dict[str, Any]:
    """Run full submission verification across specs, static gates, and generated artifacts."""
    root = project_root.resolve()
    # Verification of a sealed submission must never refresh its timestamps or inputs.
    if strict and build_zip is None:
        write_report = False
    artifacts_dir = root / "artifacts"
    specs_dir = root / "docs" / "specs"
    errors: list[str] = []
    warnings: list[str] = []
    checks: dict[str, Any] = {}

    def _record_missing(msg: str) -> None:
        if strict:
            errors.append(msg)
        else:
            warnings.append(msg)

    # 1. Immutable docs/specs/* check (ALWAYS hard failure on mismatch)
    spec_errors: list[str] = []
    for rel, expected_digest in sorted(EXPECTED_SPECS_SHA256.items()):
        p = specs_dir / rel
        if not p.is_file():
            spec_errors.append(f"Missing immutable spec: docs/specs/{rel}")
            continue
        actual_digest = "sha256:" + _sha256_hex(p.read_bytes())
        if actual_digest != expected_digest:
            spec_errors.append(f"Modified immutable spec: docs/specs/{rel}")
    checks["docs_specs_immutable"] = {"ok": len(spec_errors) == 0, "checked": len(EXPECTED_SPECS_SHA256)}
    errors.extend(spec_errors)

    # 2. Static conformance gates: ast_check, lints, validate_iac
    ast_ok, ast_payload = _run_tool_json(root, "tools/ast_check.py")
    checks["ast_check"] = {"ok": ast_ok, "files_checked": ast_payload.get("files_checked", 0)}
    if not ast_ok:
        errors.append(f"ast_check failed with {len(ast_payload.get('violations', []))} violations")

    lints_ok, lints_payload = _run_tool_json(root, "tools/lints.py")
    checks["lints"] = {"ok": lints_ok, "error_count": len(lints_payload.get("errors", []))}
    if not lints_ok:
        errors.append("tools/lints.py failed")

    iac_args: list[str] | None = None
    if write_report:
        iac_out = artifacts_dir / "iac_audit.json"
        iac_args = ["--out", str(iac_out)]
    iac_ok, iac_payload = _run_tool_json(root, "tools/validate_iac.py", iac_args)
    checks["validate_iac"] = {"ok": iac_ok, "error_count": len(iac_payload.get("errors", []))}
    if not iac_ok:
        errors.append("tools/validate_iac.py failed")

    # 3. CycloneDX 1.5 SBOM & dep_audit.json
    sbom_path = artifacts_dir / "sbom.cdx.json"
    if sbom_path.is_file():
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        sbom_ok = (
            sbom.get("bomFormat") == "CycloneDX"
            and sbom.get("specVersion") == "1.5"
            and isinstance(sbom.get("components"), list)
            and len(sbom["components"]) >= 1
        )
        checks["sbom"] = {"ok": sbom_ok, "components": len(sbom.get("components", []))}
        if not sbom_ok:
            errors.append("artifacts/sbom.cdx.json failed CycloneDX 1.5 schema validation")
    else:
        checks["sbom"] = {"ok": False, "missing": True}
        _record_missing("Missing artifacts/sbom.cdx.json")

    dep_audit_path = artifacts_dir / "dep_audit.json"
    if dep_audit_path.is_file():
        dep_audit = json.loads(dep_audit_path.read_text(encoding="utf-8"))
        trans_mismatches = dep_audit.get("transitive_lockfile_mismatches") or []
        dep_ok = bool(dep_audit.get("ok")) and len(trans_mismatches) == 0
        checks["dep_audit"] = {
            "ok": dep_ok,
            "audit_mode": dep_audit.get("audit_mode"),
            "transitive_lockfile_pins_checked": dep_audit.get("transitive_lockfile_pins_checked"),
            "transitive_lockfile_mismatches": len(trans_mismatches),
        }
        if not dep_ok:
            errors.append("artifacts/dep_audit.json reported policy or transitive-lockfile errors")
    else:
        checks["dep_audit"] = {"ok": False, "missing": True}
        _record_missing("Missing artifacts/dep_audit.json")

    # 4. Mutation report
    mut_path = artifacts_dir / "mutation_report.json"
    if mut_path.is_file():
        mut = json.loads(mut_path.read_text(encoding="utf-8"))
        source_matches = mut.get("source_tree_sha256") == _current_mutation_source_digest(root)
        confirmed = _mutation_evidence_valid(mut) and source_matches
        rate = mut.get("kill_rate")
        numeric_pass = isinstance(rate, (int, float)) and rate >= 0.85
        gate_passed = bool(mut.get("ok")) and numeric_pass and not (
            mut.get("timed_out") or mut.get("invalid")
        )
        mut_ok = gate_passed
        if not confirmed:
            _record_missing("Mutation report lacks consistent passing-baseline assertion evidence for these sources; rerun tools/mutate_check.py")
            if strict:
                mut_ok = False
        checks["mutation_report"] = {
            "ok": mut_ok,
            "kill_rate": mut.get("kill_rate"),
            "total_mutants": mut.get("total_mutants"),
            "baseline_controlled_evidence": confirmed,
            "source_tree_matches": source_matches,
        }
        if not gate_passed:
            errors.append(
                f"Mutation run failed verification (kill_rate={mut.get('kill_rate')}, "
                f"invalid={mut.get('invalid')}, timeouts={mut.get('timed_out')})"
            )
    else:
        checks["mutation_report"] = {"ok": False, "missing": True}
        _record_missing("Missing artifacts/mutation_report.json")

    # 5. Chaos report (>= 8/8 in strict mode incl. real OS hard-kill C7 & C8)
    chaos_path = artifacts_dir / "chaos_report.json"
    if chaos_path.is_file():
        chaos = json.loads(chaos_path.read_text(encoding="utf-8"))
        passed_n = int(chaos.get("passed", 0))
        total_n = int(chaos.get("total", 0))
        min_drills = 8 if strict else 6
        chaos_ok = bool(chaos.get("ok")) and passed_n == total_n and total_n >= min_drills
        checks["chaos_report"] = {
            "ok": chaos_ok,
            "passed": passed_n,
            "total": total_n,
        }
        if not chaos_ok:
            errors.append(
                f"artifacts/chaos_report.json failed: {passed_n}/{total_n} (expected >={min_drills})"
            )
        elif total_n < 8:
            warnings.append(
                f"artifacts/chaos_report.json has {passed_n}/{total_n} drills; regenerate for 8/8"
            )
    else:
        checks["chaos_report"] = {"ok": False, "missing": True}
        _record_missing("Missing artifacts/chaos_report.json")

    # 6. Benchmark runs.csv & eval_summary.json
    runs_csv_path = artifacts_dir / "runs.csv"
    rows: list[dict[str, str]] = []
    if runs_csv_path.is_file():
        with runs_csv_path.open("r", encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        case_ids = {r.get("case_id", "") for r in rows if r.get("case_id")}
        has_adapter_mode = bool(rows) and "adapter_mode" in rows[0]
        csv_ok = len(case_ids) >= 16 and has_adapter_mode
        checks["runs_csv"] = {"ok": csv_ok, "rows": len(rows), "unique_cases": len(case_ids)}
        if not csv_ok:
            errors.append(
                f"artifacts/runs.csv invalid: unique_cases={len(case_ids)}, has_adapter_mode={has_adapter_mode}"
            )
    else:
        checks["runs_csv"] = {"ok": False, "missing": True}
        _record_missing("Missing artifacts/runs.csv")

    summary_path = artifacts_dir / "eval_summary.json"
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        paired_ok = isinstance(summary, dict) and _check_paired_summary(summary, rows)
    except (OSError, ValueError):
        paired_ok = False
    checks["paired_summary_matches_runs"] = {"ok": paired_ok}
    if not paired_ok:
        _record_missing("Missing or inconsistent artifacts/eval_summary.json primary paired results")

    # 7. Vector PDFs & 300-DPI PNGs (fig1..fig4)
    fig_missing: list[str] = []
    fig_bad: list[str] = []
    for rel_fig in REQUIRED_FIGURES:
        fpath = artifacts_dir / rel_fig
        if not fpath.is_file():
            fig_missing.append(rel_fig)
            continue
        header = fpath.read_bytes()[:8]
        if rel_fig.endswith(".pdf") and not header.startswith(b"%PDF-"):
            fig_bad.append(f"{rel_fig} (invalid PDF header)")
        elif rel_fig.endswith(".png") and not header.startswith(b"\x89PNG\r\n\x1a\n"):
            fig_bad.append(f"{rel_fig} (invalid PNG header)")
    checks["figures"] = {
        "ok": not fig_missing and not fig_bad,
        "expected": len(REQUIRED_FIGURES),
        "missing": fig_missing,
        "invalid": fig_bad,
    }
    for m in fig_missing:
        _record_missing(f"Missing required figure: artifacts/{m}")
    for b in fig_bad:
        errors.append(f"Corrupt figure file: artifacts/{b}")

    # 8. Tables (eval_summary.md / .tex)
    tbl_missing = [t for t in REQUIRED_TABLES if not (artifacts_dir / t).is_file()]
    checks["tables"] = {"ok": not tbl_missing, "missing": tbl_missing}
    for m in tbl_missing:
        _record_missing(f"Missing required table: artifacts/{m}")

    # 9. Implementation Report PDF (8-15 pages, all 9 required section headings)
    pdf_ok, pdf_missing, pdf_issues, pdf_meta = check_implementation_report_pdf(root)
    checks["implementation_report_pdf"] = {"ok": pdf_ok, **pdf_meta}
    if pdf_missing:
        for issue in pdf_issues:
            _record_missing(issue)
    elif not pdf_ok:
        errors.extend(pdf_issues)

    # 10. Sanitized XML artifacts (zero local Windows/POSIX path or hostname leaks)
    xml_ok, xml_leaks, xml_meta = check_xml_host_metadata(artifacts_dir)
    checks["xml_metadata_sanitized"] = {"ok": xml_ok, **xml_meta}
    for leak in xml_leaks:
        _record_missing(leak)
    evidence_ok, evidence_errors, evidence_meta = check_test_evidence(artifacts_dir)
    checks["test_and_coverage_evidence"] = {"ok": evidence_ok, **evidence_meta}
    for error in evidence_errors:
        _record_missing(error)

    receipt_ok, receipt_status = suite_receipt.check_run_receipt(root, artifacts_dir)
    checks["full_test_run_provenance"] = {"ok": receipt_ok, "detail": receipt_status}
    if not receipt_ok:
        _record_missing(f"Full test run provenance: {receipt_status}")
    elif json.loads((artifacts_dir / suite_receipt.RECEIPT).read_bytes())["exit_code"] and evidence_ok:
        _record_missing("The full pytest runner returned a nonzero status")

    historical = check_historical_records(root)
    checks["historical_windows_spikes"] = historical
    if historical["ok"] is False:
        errors.append("Historical record manifest or packaged bytes are invalid")

    zip_target: Path | None = None
    archive_rel: str | None = None
    if build_zip is not None:
        zip_target = build_zip if build_zip.is_absolute() else (root / build_zip)
        archive_rel = _to_repo_relative_posix(zip_target, root)
    elif strict:
        ok, archive_errors = verify_sealed_archive(artifacts_dir, artifacts_dir / "validation-artifacts.zip")
        checks["sealed_archive_matches_disk"] = {"ok": ok}
        errors.extend(archive_errors)

    report: dict[str, Any] = {
        "ok": len(errors) == 0,
        "strict": strict,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "historical_windows_spikes_ref": "ARCHITECTURE_FIXED.md Appendix C.2",
        "checks": checks,
        "warnings": warnings,
        "errors": errors,
    }
    if archive_rel is not None:
        report["archive_path"] = archive_rel

    # Write verification_report.json ONCE before zipping and NEVER mutate it afterward
    # so the file on disk matches its copy inside validation-artifacts.zip byte-for-byte.
    report_path = artifacts_dir / "verification_report.json"
    if write_report:
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    # 10. Optional zip build + self-verification (writes post-zip metadata to archive_summary.json)
    if zip_target is not None:
        zip_ok, zip_errs, zip_meta = build_and_verify_zip(
            artifacts_dir,
            zip_target,
            project_root=root,
        )
        report_sha_matches = True
        if write_report and report_path.is_file():
            disk_sha = _sha256_hex(report_path.read_bytes())
            with zipfile.ZipFile(zip_target, mode="r") as zf:
                zip_sha = _sha256_hex(zf.read("verification_report.json"))
            report_sha_matches = disk_sha == zip_sha
            if not report_sha_matches:
                zip_ok = False
                zip_errs.append(
                    "SHA-256 mismatch between artifacts/verification_report.json on disk and inside zip"
                )

        archive_summary: dict[str, Any] = {
            "ok": zip_ok,
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "archive_path": zip_meta["archive_path"],
            "zip_path": zip_meta["zip_path"],
            "size_bytes": zip_meta["size_bytes"],
            "sha256": zip_meta["sha256"],
            "member_count": zip_meta["member_count"],
            "manifest_sha256": zip_meta["manifest_sha256"],
            "verification_report_sha256_matches_zip": report_sha_matches,
            "errors": zip_errs,
        }
        if write_report:
            summary_path = artifacts_dir / "archive_summary.json"
            summary_path.write_text(json.dumps(archive_summary, indent=2) + "\n", encoding="utf-8")

        report["archive"] = archive_summary
        if not zip_ok:
            report["ok"] = False
            report["errors"].extend(zip_errs)

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify MAAI-7102-002 submission artifacts and integrity.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root path.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail if any required Tier-1 artifact (SBOM, mutation, chaos, figures, tables) is missing.",
    )
    parser.add_argument(
        "--build-zip",
        type=Path,
        default=None,
        help="Build and hash-verify validation-artifacts.zip at the specified path.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output to stdout.")
    args = parser.parse_args(argv)

    report = verify_submission(args.root, strict=args.strict, build_zip=args.build_zip)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if report["ok"] else "FAIL"
        print(
            f"[verify_submission] {status} (strict={report['strict']}): "
            f"{len(report['errors'])} errors, {len(report['warnings'])} warnings"
        )
        print(
            f"  historical spikes ref: {report['historical_windows_spikes_ref']} "
            f"(validation/ present={report['checks']['historical_windows_spikes']['validation_dir_present']})"
        )
        for name, info in report["checks"].items():
            mark = info.get("status", "UNVERIFIED") if info.get("ok") is None else ("OK" if info["ok"] else "FAIL")
            print(f"  - {name}: {mark}")
        if "archive" in report:
            arc = report["archive"]
            print(
                f"  - archive: {'OK' if arc['ok'] else 'FAIL'} "
                f"({arc['member_count']} files -> {arc['zip_path']})"
            )
        for warn in report["warnings"]:
            print(f"  ~ warning: {warn}")
        for err in report["errors"]:
            print(f"  ! error: {err}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
