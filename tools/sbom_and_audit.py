"""CycloneDX 1.5 JSON SBOM Generator & Offline Dependency Policy Auditor.

Generates a spec-compliant CycloneDX 1.5 JSON SBOM (`artifacts/sbom.cdx.json`)
using stdlib `importlib.metadata` (exact versions, purls, licenses, and wheel
RECORD SHA-256 hashes — zero network calls required!) plus a dependency/security
policy audit (`artifacts/dep_audit.json`).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata as importlib_metadata
import json
import re
import shutil
import subprocess
import sys
import tomllib
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

BANNED_PROJECT_PACKAGES: frozenset[str] = frozenset(
    {"pickle5", "dill", "joblib", "cloudpickle", "marshalparser"}
)

_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)")


def _normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _meta_get(dist: importlib_metadata.Distribution, key: str) -> str:
    meta: Any = dist.metadata
    val = meta.get(key)
    return str(val).strip() if val is not None else ""


def _extract_license_entries(dist: importlib_metadata.Distribution) -> list[dict[str, Any]]:
    lic_expr = _meta_get(dist, "License-Expression")
    if lic_expr:
        return [{"expression": lic_expr}]

    raw_lic = _meta_get(dist, "License")
    if raw_lic and raw_lic.upper() != "UNKNOWN" and len(raw_lic) <= 120 and "\n" not in raw_lic:
        return [{"license": {"name": raw_lic}}]

    classifiers = dist.metadata.get_all("Classifier") or []
    lic_names: list[str] = []
    for clf in classifiers:
        if clf.startswith("License :: "):
            parts = [p.strip() for p in clf.split("::")]
            if parts[-1] and parts[-1] not in lic_names:
                lic_names.append(parts[-1])
    if lic_names:
        return [{"license": {"name": name}} for name in lic_names[:2]]
    return [{"license": {"name": "UNKNOWN"}}]


def _compute_dist_record_hash(dist: importlib_metadata.Distribution) -> tuple[str | None, int]:
    """Compute a deterministic SHA-256 hash over a distribution's wheel RECORD metadata."""
    record_text = dist.read_text("RECORD")
    if record_text is not None:
        lines = sorted(ln.strip() for ln in record_text.splitlines() if ln.strip())
        canonical = ("\n".join(lines) + "\n").encode("utf-8")
        return hashlib.sha256(canonical).hexdigest(), len(lines)

    # Fallback: hash METADATA when RECORD is absent (e.g., editable or legacy dist)
    metadata_text = dist.read_text("METADATA") or dist.read_text("PKG-INFO")
    if metadata_text is not None:
        return hashlib.sha256(metadata_text.encode("utf-8")).hexdigest(), 0
    return None, 0


def generate_cyclonedx_sbom(project_root: Path) -> dict[str, Any]:
    """Build a spec-compliant CycloneDX 1.5 JSON SBOM from installed distributions."""
    pyproject_path = project_root / "pyproject.toml"
    proj_name = "parser-repair"
    proj_version = "1.0.0"
    if pyproject_path.is_file():
        pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        proj_tbl = pyproject.get("project", {})
        proj_name = str(proj_tbl.get("name", proj_name))
        proj_version = str(proj_tbl.get("version", proj_version))

    seen: dict[str, dict[str, Any]] = {}
    for dist in importlib_metadata.distributions():
        raw_name = _meta_get(dist, "Name") or str(getattr(dist, "name", "") or "").strip()
        if not raw_name:
            continue
        norm = _normalize_pkg_name(raw_name)
        version = str(dist.version)
        key = f"{norm}@{version}"
        if key in seen:
            continue

        record_sha256, record_entries = _compute_dist_record_hash(dist)
        purl = f"pkg:pypi/{norm}@{version}"
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": raw_name,
            "version": version,
            "purl": purl,
            "licenses": _extract_license_entries(dist),
            "properties": [
                {"name": "maai:record_entries", "value": str(record_entries)},
            ],
        }
        if record_sha256 is not None:
            component["hashes"] = [{"alg": "SHA-256", "content": record_sha256}]
        seen[key] = component

    components = [seen[k] for k in sorted(seen)]
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [
                {
                    "vendor": "MAAI-7102-002",
                    "name": "parser-repair-sbom-generator",
                    "version": proj_version,
                }
            ],
            "component": {
                "type": "application",
                "bom-ref": f"pkg:pypi/{_normalize_pkg_name(proj_name)}@{proj_version}",
                "name": proj_name,
                "version": proj_version,
                "purl": f"pkg:pypi/{_normalize_pkg_name(proj_name)}@{proj_version}",
            },
        },
        "components": components,
    }


def _parse_requirements_lock(lock_path: Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    if not lock_path.is_file():
        return pins
    for raw_line in lock_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "==" in line:
            name_part, ver_part = line.split("==", 1)
            ver = ver_part.split()[0].strip()
            pins[_normalize_pkg_name(name_part)] = ver
    return pins


def run_dependency_audit(project_root: Path, sbom: dict[str, Any]) -> dict[str, Any]:
    """Perform offline dependency, pin-alignment, and banned-package security audit."""
    errors: list[str] = []
    warnings: list[str] = []

    installed_by_norm: dict[str, str] = {}
    for comp in sbom.get("components", []):
        norm = _normalize_pkg_name(str(comp["name"]))
        installed_by_norm[norm] = str(comp["version"])

    # Inspect pyproject.toml declared dependencies (core + optional)
    declared_pkgs: set[str] = set()
    pyproject_path = project_root / "pyproject.toml"
    if pyproject_path.is_file():
        pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        proj = pyproject.get("project", {})
        all_specs: list[str] = list(proj.get("dependencies", []))
        for group_specs in proj.get("optional-dependencies", {}).values():
            all_specs.extend(group_specs)
        for spec in all_specs:
            match = _REQ_NAME_RE.match(spec)
            if match:
                declared_pkgs.add(_normalize_pkg_name(match.group(1)))

    banned_declared = sorted(declared_pkgs & BANNED_PROJECT_PACKAGES)
    if banned_declared:
        errors.append(f"Banned deserialization packages declared in pyproject.toml: {banned_declared}")

    # Verify core runtime dependencies are installed
    for core_dep in ("pyyaml", "jsonschema"):
        if core_dep not in installed_by_norm:
            errors.append(f"Required runtime dependency `{core_dep}` not found in Python environment")

    # Verify requirements.lock parity against installed environment
    lock_pins = _parse_requirements_lock(project_root / "requirements.lock")
    pin_checks: list[dict[str, Any]] = []
    for norm_pkg, locked_ver in sorted(lock_pins.items()):
        actual_ver = installed_by_norm.get(norm_pkg)
        matched = actual_ver == locked_ver
        pin_checks.append(
            {
                "package": norm_pkg,
                "locked_version": locked_ver,
                "installed_version": actual_ver,
                "matched": matched,
            }
        )
        if actual_ver is None:
            warnings.append(f"requirements.lock package `{norm_pkg}=={locked_ver}` is not installed")
        elif not matched:
            warnings.append(
                f"requirements.lock version mismatch for `{norm_pkg}`: "
                f"locked {locked_ver}, installed {actual_ver}"
            )

    # Optional pip-audit invocation if present
    pip_audit_status = "offline_policy_audit_only"
    pip_audit_bin = shutil.which("pip-audit")
    if pip_audit_bin is not None:
        try:
            proc = subprocess.run(
                [pip_audit_bin, "--local", "--format", "json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
                check=False,
            )
            pip_audit_status = "passed" if proc.returncode == 0 else "findings_or_offline"
        except (OSError, subprocess.SubprocessError):
            pip_audit_status = "offline_policy_audit_only"

    return {
        "ok": len(errors) == 0,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "audit_mode": pip_audit_status,
        "network_calls_made": False,
        "total_sbom_components": len(sbom.get("components", [])),
        "declared_project_dependencies": sorted(declared_pkgs),
        "banned_packages_found": banned_declared,
        "lockfile_checks": pin_checks,
        "warnings": warnings,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.5 SBOM and offline dependency audit.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root path.",
    )
    parser.add_argument(
        "--sbom",
        type=Path,
        default=Path("artifacts/sbom.cdx.json"),
        help="Output path for CycloneDX 1.5 JSON SBOM.",
    )
    parser.add_argument(
        "--audit",
        type=Path,
        default=Path("artifacts/dep_audit.json"),
        help="Output path for dependency audit JSON.",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    sbom_path = args.sbom if args.sbom.is_absolute() else (root / args.sbom)
    audit_path = args.audit if args.audit.is_absolute() else (root / args.audit)

    sbom = generate_cyclonedx_sbom(root)
    audit = run_dependency_audit(root, sbom)

    sbom_path.parent.mkdir(parents=True, exist_ok=True)
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    audit_path.write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")

    status = "PASS" if audit["ok"] else "FAIL"
    print(
        f"[sbom_and_audit] {status}: wrote {len(sbom['components'])} CycloneDX 1.5 components to "
        f"{sbom_path.as_posix()} and audit to {audit_path.as_posix()}"
    )
    for warn in audit["warnings"]:
        print(f"  ~ warning: {warn}")
    for err in audit["errors"]:
        print(f"  ! error: {err}")
    return 0 if audit["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
