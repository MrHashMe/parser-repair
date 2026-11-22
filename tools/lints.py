"""Architecture & Specification Cross-Consistency Linter (Component #22).

Verifies:
1. 16/16 immutable `docs/specs/` SHA-256 integrity + valid Draft 2020-12 schemas
   + live SQLite execution of `schema.sql` (9 tables, 23 triggers, 9 custom indexes).
2. 10-processor allowlist parity across `allowlist-1.0.0.json`,
   `c4_raw_reply.v1.schema.json`, and `patch_proposal.v1.schema.json`.
3. Exact 30-code parity (and Table B.1 ordering) between `parser_repair.errors.ReasonCode`
   and `docs/specs/schemas/run_record.v1.schema.json`.
4. Exact 11-state parity (plus 7 failed + 3 superseded codes) between
   `parser_repair.errors.JobState` and `docs/specs/schema.sql`.
5. Zero raw `<tag>` HTML tokens inside Mermaid diagram blocks under `docs/`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from parser_repair.errors import (
    FAILED_JOB_REASON_CODES,
    SUPERSEDED_JOB_REASON_CODES,
    JobState,
    ReasonCode,
)

# Authoritative immutable SHA-256 digests synchronized with docs/CHANGE_LOG_AND_REDTEAM_REPORT.md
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

_MERMAID_BLOCK_RE = re.compile(r"```mermaid[ \t]*\r?\n(.*?)```", re.DOTALL)
_RAW_HTML_TAG_RE = re.compile(r"</?[a-zA-Z][a-zA-Z0-9]*(?:\s+[^>\n]*)?/?>")


def _sha256_prefixed(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _extract_schema_processors(schema_doc: dict[str, Any]) -> dict[str, set[str]]:
    """Extract `{processor_name: set(param_keys)}` from a schema's `$defs.processor.oneOf`."""
    defs = schema_doc.get("$defs", {})
    proc_one_of = defs.get("processor", {}).get("oneOf", [])
    result: dict[str, set[str]] = {}
    for variant in proc_one_of:
        props = variant.get("properties", {})
        if len(props) != 1:
            continue
        proc_name, proc_ref_obj = next(iter(props.items()))
        ref = proc_ref_obj.get("$ref", "")
        ref_key = ref.split("/")[-1] if isinstance(ref, str) else ""
        param_def = defs.get(ref_key, {})
        if "properties" in param_def:
            result[proc_name] = set(param_def["properties"].keys())
        elif "oneOf" in param_def:
            keys: set[str] = set()
            for sub in param_def["oneOf"]:
                keys.update(sub.get("properties", {}).keys())
            result[proc_name] = keys
        else:
            result[proc_name] = set()
    return result


def check_specs_integrity(specs_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Verify all 16 immutable files under `docs/specs/`, Draft 2020-12 schemas & DDL."""
    errors: list[str] = []
    actual_files = {
        p.relative_to(specs_dir).as_posix(): p
        for p in sorted(specs_dir.rglob("*"))
        if p.is_file()
    }
    if len(actual_files) != 16:
        errors.append(f"Expected exactly 16 files under docs/specs/, found {len(actual_files)}")

    for rel, expected_digest in sorted(EXPECTED_SPECS_SHA256.items()):
        path = actual_files.get(rel)
        if path is None:
            errors.append(f"Missing immutable spec file: docs/specs/{rel}")
            continue
        actual_digest = _sha256_prefixed(path)
        if actual_digest != expected_digest:
            errors.append(
                f"Spec drift detected in docs/specs/{rel}: "
                f"expected {expected_digest}, got {actual_digest}"
            )

    extra_files = sorted(set(actual_files) - set(EXPECTED_SPECS_SHA256))
    for rel in extra_files:
        errors.append(f"Unexpected extra file in docs/specs/: {rel}")

    # Validate all 14 JSON Schemas
    schema_count = 0
    for rel, path in sorted(actual_files.items()):
        if rel.endswith(".schema.json"):
            schema_count += 1
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
                Draft202012Validator.check_schema(doc)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Invalid Draft 2020-12 schema {rel}: {exc}")

    # Validate schema.sql live in-memory SQLite execution
    tables_count = 0
    triggers_count = 0
    indexes_count = 0
    schema_sql_path = specs_dir / "schema.sql"
    if schema_sql_path.is_file():
        conn = sqlite3.connect(":memory:")
        try:
            conn.executescript(schema_sql_path.read_text(encoding="utf-8"))
            tables_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchone()[0]
            )
            triggers_count = int(
                conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'").fetchone()[0]
            )
            indexes_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND sql IS NOT NULL"
                ).fetchone()[0]
            )
            if tables_count != 9:
                errors.append(f"Expected 9 SQLite tables in schema.sql, found {tables_count}")
            if triggers_count != 23:
                errors.append(f"Expected 23 SQLite triggers in schema.sql, found {triggers_count}")
            if indexes_count != 9:
                errors.append(f"Expected 9 custom SQLite indexes in schema.sql, found {indexes_count}")
        except sqlite3.Error as exc:
            errors.append(f"schema.sql failed live SQLite execution: {exc}")
        finally:
            conn.close()

    return (
        len(errors) == 0,
        errors,
        {
            "spec_files": len(actual_files),
            "schemas_valid": schema_count,
            "sqlite_tables": tables_count,
            "sqlite_triggers": triggers_count,
            "sqlite_indexes": indexes_count,
        },
    )


def check_allowlist_parity(specs_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Verify exact 10-processor + parameter parity across allowlist and both patch schemas."""
    errors: list[str] = []
    allowlist = json.loads((specs_dir / "allowlist-1.0.0.json").read_text(encoding="utf-8"))
    c4_raw = json.loads((specs_dir / "schemas" / "c4_raw_reply.v1.schema.json").read_text(encoding="utf-8"))
    patch_prop = json.loads(
        (specs_dir / "schemas" / "patch_proposal.v1.schema.json").read_text(encoding="utf-8")
    )

    allow_procs: dict[str, set[str]] = {
        name: set(cfg.get("parameters", {}).keys())
        for name, cfg in allowlist.get("allowed_processors", {}).items()
    }
    c4_procs = _extract_schema_processors(c4_raw)
    pp_procs = _extract_schema_processors(patch_prop)

    if len(allow_procs) != 10:
        errors.append(f"Expected 10 allowed processors in allowlist, found {len(allow_procs)}")
    if set(allow_procs) != set(c4_procs):
        errors.append(
            f"Processor mismatch allowlist vs c4_raw_reply.v1: "
            f"{sorted(set(allow_procs) ^ set(c4_procs))}"
        )
    if set(allow_procs) != set(pp_procs):
        errors.append(
            f"Processor mismatch allowlist vs patch_proposal.v1: "
            f"{sorted(set(allow_procs) ^ set(pp_procs))}"
        )

    for proc_name, allow_params in sorted(allow_procs.items()):
        if proc_name in c4_procs and c4_procs[proc_name] != allow_params:
            errors.append(
                f"Parameter mismatch for `{proc_name}` in c4_raw_reply.v1: "
                f"{sorted(c4_procs[proc_name] ^ allow_params)}"
            )
        if proc_name in pp_procs and pp_procs[proc_name] != allow_params:
            errors.append(
                f"Parameter mismatch for `{proc_name}` in patch_proposal.v1: "
                f"{sorted(pp_procs[proc_name] ^ allow_params)}"
            )

    return len(errors) == 0, errors, {"allowed_processors": sorted(allow_procs)}


def check_reason_codes_and_states(specs_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Verify 30 ReasonCodes (errors.py <-> run_record.v1) and 11 JobStates (errors.py <-> schema.sql)."""
    errors: list[str] = []

    run_record = json.loads(
        (specs_dir / "schemas" / "run_record.v1.schema.json").read_text(encoding="utf-8")
    )
    schema_codes = [
        val for val in run_record["properties"]["reason_code"]["enum"] if val is not None
    ]
    py_codes = [code.value for code in ReasonCode]

    if len(py_codes) != 30:
        errors.append(f"Expected 30 ReasonCode entries in errors.py, found {len(py_codes)}")
    if py_codes != schema_codes:
        errors.append(
            "ReasonCode mismatch (or order drift) between errors.py and run_record.v1.schema.json"
        )

    sql_text = (specs_dir / "schema.sql").read_text(encoding="utf-8")
    state_match = re.search(r"CHECK\s*\(\s*state\s+IN\s*\((.*?)\)\s*\)", sql_text, re.DOTALL)
    if state_match is None:
        errors.append("Could not locate `CHECK (state IN (...))` in schema.sql")
        sql_states: list[str] = []
    else:
        sql_states = re.findall(r"'([a-z_]+)'", state_match.group(1))

    py_states = [s.value for s in JobState]
    if len(py_states) != 11:
        errors.append(f"Expected 11 JobState entries in errors.py, found {len(py_states)}")
    if py_states != sql_states:
        errors.append(f"JobState mismatch between errors.py ({py_states}) and schema.sql ({sql_states})")

    if len(FAILED_JOB_REASON_CODES) != 7:
        errors.append(f"Expected 7 FAILED_JOB_REASON_CODES, found {len(FAILED_JOB_REASON_CODES)}")
    if len(SUPERSEDED_JOB_REASON_CODES) != 3:
        errors.append(
            f"Expected 3 SUPERSEDED_JOB_REASON_CODES, found {len(SUPERSEDED_JOB_REASON_CODES)}"
        )

    return (
        len(errors) == 0,
        errors,
        {"reason_codes_count": len(py_codes), "job_states_count": len(py_states)},
    )


def check_mermaid_html_tokens(docs_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Verify zero raw `<tag>` HTML tokens appear inside Mermaid blocks under `docs/`."""
    errors: list[str] = []
    blocks_checked = 0

    for md_file in sorted(docs_dir.rglob("*.md")):
        rel = md_file.relative_to(docs_dir.parent).as_posix()
        text = md_file.read_text(encoding="utf-8")
        for block_idx, match in enumerate(_MERMAID_BLOCK_RE.finditer(text), start=1):
            blocks_checked += 1
            block = match.group(1)
            for tag_match in _RAW_HTML_TAG_RE.finditer(block):
                errors.append(
                    f"Raw HTML token `{tag_match.group(0)}` in Mermaid block #{block_idx} of {rel}"
                )

    for mmd_file in sorted(docs_dir.rglob("*.mmd")):
        rel = mmd_file.relative_to(docs_dir.parent).as_posix()
        blocks_checked += 1
        text = mmd_file.read_text(encoding="utf-8")
        for tag_match in _RAW_HTML_TAG_RE.finditer(text):
            errors.append(f"Raw HTML token `{tag_match.group(0)}` in {rel}")

    return len(errors) == 0, errors, {"mermaid_blocks_checked": blocks_checked}


def run_all_lints(project_root: Path) -> dict[str, Any]:
    """Execute all architecture & specification parity checks."""
    project_root = project_root.resolve()
    specs_dir = project_root / "docs" / "specs"
    docs_dir = project_root / "docs"

    checks: dict[str, dict[str, Any]] = {}
    all_errors: list[str] = []

    for name, fn, target in (
        ("specs_integrity", check_specs_integrity, specs_dir),
        ("allowlist_parity", check_allowlist_parity, specs_dir),
        ("reason_codes_and_states", check_reason_codes_and_states, specs_dir),
        ("mermaid_html_clean", check_mermaid_html_tokens, docs_dir),
    ):
        ok, errs, meta = fn(target)
        checks[name] = {"ok": ok, "errors": errs, "meta": meta}
        all_errors.extend(errs)

    return {
        "ok": len(all_errors) == 0,
        "checks": checks,
        "errors": all_errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run specification & architecture parity lints.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root path.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output to stdout.")
    args = parser.parse_args(argv)

    result = run_all_lints(args.root)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        status = "PASS" if result["ok"] else "FAIL"
        print(f"[lints] {status}: {len(result['errors'])} errors")
        for check_name, info in result["checks"].items():
            mark = "OK" if info["ok"] else "FAIL"
            print(f"  - {check_name}: {mark} {info['meta']}")
        for err in result["errors"]:
            print(f"  ! {err}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
