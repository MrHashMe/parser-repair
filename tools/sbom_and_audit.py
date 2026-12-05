"""CycloneDX 1.5 JSON SBOM Generator & Offline Dependency Policy Auditor.

Generates a spec-compliant CycloneDX 1.5 JSON SBOM (`artifacts/sbom.cdx.json`)
scoped strictly to the transitive dependency closure rooted at `parser-repair`
(build-system + core + `api`, `viz`, `dev` extras) using `importlib.metadata`
(exact versions, purls, licenses, and wheel RECORD SHA-256 hashes — zero
network calls required!) plus a dependency/security policy audit
(`artifacts/dep_audit.json`).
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
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

BANNED_PROJECT_PACKAGES: frozenset[str] = frozenset(
    {"pickle5", "dill", "joblib", "cloudpickle", "marshalparser"}
)

FORBIDDEN_RUNTIME_LOCK_PACKAGES: frozenset[str] = frozenset(
    {
        "pytest",
        "pytest-cov",
        "mypy",
        "ruff",
        "scipy",
        "pandas",
        "numpy",
        "pymupdf",
        "reportlab",
        "tabulate",
        "jinja2",
        "setuptools",
        "wheel",
        "pip",
        "playwright",
    }
)

DEFAULT_SBOM_EXTRAS: tuple[str, ...] = ("api", "viz", "dev")

_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)")
_PEP508_HEAD_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\s*\[\s*([^\]]+)\s*\])?")
_EXTRA_MARKER_RE = re.compile(r"""\bextra\s*==\s*["']([^"']+)["']""")


def _normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _meta_get(dist: importlib_metadata.Distribution, key: str) -> str:
    meta: Any = dist.metadata
    val = meta.get(key)
    return str(val).strip() if val is not None else ""


def _parse_pep508_requirement(req_str: str) -> tuple[str | None, tuple[str, ...], str]:
    """Parse `(normalized_name, normalized_extras, marker_expr)` from a PEP 508 string."""
    spec_part, _, marker_part = req_str.partition(";")
    match = _PEP508_HEAD_RE.match(spec_part)
    if match is None:
        return None, (), marker_part.strip()
    norm_name = _normalize_pkg_name(match.group(1))
    raw_extras = match.group(2) or ""
    extras = tuple(
        _normalize_pkg_name(tok.strip())
        for tok in raw_extras.split(",")
        if tok.strip()
    )
    return norm_name, extras, marker_part.strip()


def _marker_matches(marker_expr: str, active_extra: str) -> bool:
    """Evaluate a PEP 508 environment marker for either base (`""`) or a specific extra."""
    has_extra_clause = _EXTRA_MARKER_RE.search(marker_expr) is not None
    if not active_extra and has_extra_clause:
        return False
    if active_extra and not has_extra_clause:
        return False
    if not marker_expr:
        return True

    try:
        from packaging.markers import Marker

        return bool(Marker(marker_expr).evaluate({"extra": active_extra}))
    except Exception:
        # Pure-stdlib fallback when `packaging` is unavailable or marker syntax is exotic.
        if active_extra:
            declared = {_normalize_pkg_name(m) for m in _EXTRA_MARKER_RE.findall(marker_expr)}
            return active_extra in declared
        lower = marker_expr.lower()
        if "sys_platform" in lower:
            if '== "win32"' in lower or "== 'win32'" in lower:
                return sys.platform == "win32"
            if '!= "win32"' in lower or "!= 'win32'" in lower:
                return sys.platform != "win32"
            if '== "darwin"' in lower or "== 'darwin'" in lower:
                return sys.platform == "darwin"
            if '== "linux"' in lower or "== 'linux'" in lower:
                return sys.platform.startswith("linux")
        return True


def _index_installed_distributions() -> dict[str, importlib_metadata.Distribution]:
    """Index all installed Python distributions by PEP 503 normalized name."""
    indexed: dict[str, importlib_metadata.Distribution] = {}
    for dist in importlib_metadata.distributions():
        raw_name = _meta_get(dist, "Name") or str(getattr(dist, "name", "") or "").strip()
        if not raw_name:
            continue
        norm = _normalize_pkg_name(raw_name)
        if norm not in indexed:
            indexed[norm] = dist
    return indexed


def resolve_transitive_closure(
    project_root: Path,
    *,
    extras: tuple[str, ...] = DEFAULT_SBOM_EXTRAS,
    dists_by_norm: dict[str, importlib_metadata.Distribution] | None = None,
) -> set[str]:
    """Compute the installed transitive dependency closure rooted at `parser-repair`.

    Seeds directly from `pyproject.toml` (`build-system.requires`, `project.dependencies`,
    and the requested `project.optional-dependencies` groups) and traverses installed
    distribution `Requires-Dist` edges without pulling in unrelated host site-packages.
    """
    dists = _index_installed_distributions() if dists_by_norm is None else dists_by_norm
    pyproject_path = project_root / "pyproject.toml"
    proj_norm = "parser-repair"
    seed_specs: list[str] = []

    if pyproject_path.is_file():
        pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        build_sys = pyproject.get("build-system", {})
        if isinstance(build_sys, dict):
            seed_specs.extend(str(s) for s in build_sys.get("requires", []))
        proj_tbl = pyproject.get("project", {})
        if isinstance(proj_tbl, dict):
            proj_norm = _normalize_pkg_name(str(proj_tbl.get("name", proj_norm)))
            seed_specs.extend(str(s) for s in proj_tbl.get("dependencies", []))
            opt_deps = proj_tbl.get("optional-dependencies", {})
            if isinstance(opt_deps, dict):
                for group in extras:
                    seed_specs.extend(str(s) for s in opt_deps.get(group, []))

    queue: deque[tuple[str, str]] = deque()
    for spec in seed_specs:
        dep_norm, dep_extras, marker = _parse_pep508_requirement(spec)
        if dep_norm is None or dep_norm == proj_norm:
            continue
        if marker and not _marker_matches(marker, ""):
            continue
        queue.append((dep_norm, ""))
        for ex in dep_extras:
            queue.append((dep_norm, ex))

    # Also traverse installed root distribution metadata if pyproject.toml had no specs
    if not queue and proj_norm in dists:
        queue.append((proj_norm, ""))
        for ex in extras:
            queue.append((proj_norm, _normalize_pkg_name(ex)))

    visited_states: set[tuple[str, str]] = set()
    closure: set[str] = set()

    while queue:
        pkg_norm, active_extra = queue.popleft()
        state = (pkg_norm, active_extra)
        if state in visited_states:
            continue
        visited_states.add(state)

        dist = dists.get(pkg_norm)
        if dist is None:
            continue

        if pkg_norm != proj_norm:
            closure.add(pkg_norm)

        for req_str in dist.requires or []:
            dep_norm, dep_extras, marker = _parse_pep508_requirement(req_str)
            if dep_norm is None or dep_norm == proj_norm:
                continue
            if not _marker_matches(marker, active_extra):
                continue
            if (dep_norm, "") not in visited_states:
                queue.append((dep_norm, ""))
            for ex in dep_extras:
                if (dep_norm, ex) not in visited_states:
                    queue.append((dep_norm, ex))

    return closure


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


def generate_cyclonedx_sbom(
    project_root: Path,
    *,
    extras: tuple[str, ...] = DEFAULT_SBOM_EXTRAS,
) -> dict[str, Any]:
    """Build a CycloneDX 1.5 JSON SBOM for `parser-repair`'s transitive dependency closure."""
    pyproject_path = project_root / "pyproject.toml"
    proj_name = "parser-repair"
    proj_version = "1.0.0"
    if pyproject_path.is_file():
        pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        proj_tbl = pyproject.get("project", {})
        proj_name = str(proj_tbl.get("name", proj_name))
        proj_version = str(proj_tbl.get("version", proj_version))

    dists_by_norm = _index_installed_distributions()
    closure = resolve_transitive_closure(
        project_root,
        extras=extras,
        dists_by_norm=dists_by_norm,
    )

    seen: dict[str, dict[str, Any]] = {}
    for norm in sorted(closure):
        dist = dists_by_norm.get(norm)
        if dist is None:
            continue
        raw_name = _meta_get(dist, "Name") or str(getattr(dist, "name", "") or "").strip() or norm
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
            "properties": [
                {"name": "maai:sbom_scope", "value": "transitive_closure"},
                {"name": "maai:included_extras", "value": ",".join(extras)},
            ],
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
        pin, _, marker = line.partition(";")
        if marker and not _marker_matches(marker.strip(), ""):
            continue
        if "==" in pin:
            name_part, ver_part = pin.split("==", 1)
            ver = ver_part.split()[0].strip()
            pins[_normalize_pkg_name(name_part)] = ver
    return pins


def format_transitive_lockfile(sbom: dict[str, Any]) -> str:
    """Render deterministic alphabetically sorted `requirements-transitive.lock` from an SBOM."""
    components = list(sbom.get("components", []))
    sorted_comps = sorted(
        components,
        key=lambda c: (_normalize_pkg_name(str(c["name"])), str(c["version"])),
    )
    # Preserve the cross-platform lock when it is regenerated from Linux or macOS.
    pins_by_name = {c["name"]: c["version"] for c in sorted_comps}
    if "pytest" in {_normalize_pkg_name(name) for name in pins_by_name}:
        pins_by_name.setdefault("colorama", "0.4.6")
    count = len(pins_by_name)
    header = [
        f"# Complete {count}-package transitive dependency closure lockfile rooted at `parser-repair`",
        "# (build-system + core + `api`, `viz`, `dev` extras; sorted alphabetically by PEP 503 name).",
        "#",
        "# Lockfile roles for deterministic offline reproducibility:",
        "# - `requirements.lock`            : 18 direct dev/full pins (core + API + viz + dev + build backend)",
        "# - `requirements-api.lock`        : 6 slim API runtime pins for `Dockerfile` (zero dev/viz/build bloat)",
        f"# - `requirements-transitive.lock` : complete {count}-package transitive closure matching `artifacts/sbom.cdx.json`",
        "#",
        "# Zero fabricated `--require-hashes` digests; wheel RECORD SHA-256 hashes are",
        "# captured authentically in `artifacts/sbom.cdx.json` via `tools/sbom_and_audit.py`.",
        "",
    ]
    pins = [
        f"{name}=={pins_by_name[name]}" + (' ; sys_platform == "win32"' if _normalize_pkg_name(name) == "colorama" else "")
        for name in sorted(pins_by_name, key=_normalize_pkg_name)
    ]
    return "\n".join([*header, *pins]) + "\n"


def run_dependency_audit(
    project_root: Path,
    sbom: dict[str, Any],
    *,
    allow_network: bool = False,
) -> dict[str, Any]:
    """Perform offline dependency, pin-alignment, and banned-package security audit.

    Zero-egress by default: the locked dependencies are scanned only when `allow_network=True`,
    and `network_calls_made` truthfully reflects whether online `pip-audit` actually executed.
    """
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

    # Verify requirements.lock parity against the transitive SBOM closure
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
            warnings.append(f"requirements.lock package `{norm_pkg}=={locked_ver}` is not in SBOM closure")
        elif not matched:
            warnings.append(
                f"requirements.lock version mismatch for `{norm_pkg}`: "
                f"locked {locked_ver}, installed {actual_ver}"
            )

    # Verify slim runtime `requirements-api.lock` parity & zero dev/viz/build bloat when present
    api_lock_path = project_root / "requirements-api.lock"
    api_lock_pins = _parse_requirements_lock(api_lock_path)
    api_pin_checks: list[dict[str, Any]] = []
    forbidden_api_pkgs: list[str] = sorted(
        set(api_lock_pins.keys()) & FORBIDDEN_RUNTIME_LOCK_PACKAGES
    )
    if forbidden_api_pkgs:
        errors.append(
            "Dev/viz/build packages forbidden in slim runtime requirements-api.lock: "
            f"{forbidden_api_pkgs}"
        )
    for norm_pkg, locked_ver in sorted(api_lock_pins.items()):
        actual_ver = installed_by_norm.get(norm_pkg)
        matched = actual_ver == locked_ver
        api_pin_checks.append(
            {
                "package": norm_pkg,
                "locked_version": locked_ver,
                "installed_version": actual_ver,
                "matched": matched,
            }
        )
        if actual_ver is None:
            warnings.append(
                f"requirements-api.lock package `{norm_pkg}=={locked_ver}` is not in SBOM closure"
            )
        elif not matched:
            warnings.append(
                f"requirements-api.lock version mismatch for `{norm_pkg}`: "
                f"locked {locked_ver}, installed {actual_ver}"
            )

    # Verify complete transitive closure `requirements-transitive.lock` parity against SBOM closure
    trans_lock_path = project_root / "requirements-transitive.lock"
    trans_lock_present = trans_lock_path.is_file()
    trans_lock_pins = _parse_requirements_lock(trans_lock_path)
    trans_mismatches: list[dict[str, Any]] = []
    if not trans_lock_present:
        warnings.append(
            "Missing requirements-transitive.lock (complete transitive dependency closure lockfile)"
        )
    else:
        banned_in_trans = sorted(set(trans_lock_pins.keys()) & BANNED_PROJECT_PACKAGES)
        if banned_in_trans:
            errors.append(
                f"Banned deserialization packages found in requirements-transitive.lock: {banned_in_trans}"
            )
        for norm_pkg, locked_ver in sorted(trans_lock_pins.items()):
            actual_ver = installed_by_norm.get(norm_pkg)
            if actual_ver is None:
                trans_mismatches.append(
                    {
                        "package": norm_pkg,
                        "locked_version": locked_ver,
                        "installed_version": None,
                        "reason": "not_in_sbom_closure",
                    }
                )
                errors.append(
                    f"requirements-transitive.lock package `{norm_pkg}=={locked_ver}` is not in SBOM closure"
                )
            elif actual_ver != locked_ver:
                trans_mismatches.append(
                    {
                        "package": norm_pkg,
                        "locked_version": locked_ver,
                        "installed_version": actual_ver,
                        "reason": "version_mismatch",
                    }
                )
                errors.append(
                    f"requirements-transitive.lock version mismatch for `{norm_pkg}`: "
                    f"locked {locked_ver}, installed {actual_ver}"
                )
        for norm_pkg, actual_ver in sorted(installed_by_norm.items()):
            if norm_pkg not in trans_lock_pins:
                trans_mismatches.append(
                    {
                        "package": norm_pkg,
                        "locked_version": None,
                        "installed_version": actual_ver,
                        "reason": "missing_from_transitive_lockfile",
                    }
                )
                errors.append(
                    f"SBOM transitive dependency `{norm_pkg}=={actual_ver}` is missing from "
                    "requirements-transitive.lock"
                )

    # Optional online pip-audit invocation gated strictly behind explicit --allow-network opt-in
    pip_audit_status = "offline_policy_audit_only"
    network_calls_made = False
    scanned_pins: set[str] = set()
    vulnerability_ids: dict[str, list[str]] = {}
    if allow_network:
        pip_audit_bin = shutil.which("pip-audit")
        if pip_audit_bin is not None:
            try:
                proc = subprocess.run(
                    [pip_audit_bin, "-r", str(trans_lock_path), "--no-deps", "--format", "json"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                    check=False,
                )
                network_calls_made = True
                pip_audit_status = "findings_or_offline"
                try:
                    response = json.loads(proc.stdout)
                except (ValueError, TypeError):
                    response = {}
                dependencies = response.get("dependencies") if isinstance(response, dict) else None
                if isinstance(dependencies, list):
                    for item in dependencies:
                        if not isinstance(item, dict) or item.get("skip_reason"):
                            continue
                        name = _normalize_pkg_name(str(item.get("name", "")))
                        findings = item.get("vulns")
                        if trans_lock_pins.get(name) != item.get("version") or not isinstance(findings, list):
                            continue
                        scanned_pins.add(name)
                        if findings:
                            vulnerability_ids[name] = [
                                str(f.get("id", "unspecified")) for f in findings if isinstance(f, dict)
                            ]
                    if proc.returncode == 0 and scanned_pins and scanned_pins == set(trans_lock_pins) and not vulnerability_ids:
                        pip_audit_status = "passed"
            except subprocess.TimeoutExpired:
                network_calls_made = True
                pip_audit_status = "findings_or_offline"
            except (OSError, subprocess.SubprocessError):
                network_calls_made = False
                pip_audit_status = "offline_policy_audit_only"
        else:
            pip_audit_status = "pip_audit_not_installed"
        if pip_audit_status != "passed":
            errors.append(f"Requested vulnerability scan did not pass: {pip_audit_status}")

    return {
        "ok": len(errors) == 0,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "audit_mode": pip_audit_status,
        "network_calls_made": network_calls_made,
        "scanned_package_count": len(scanned_pins),
        "vulnerability_ids": vulnerability_ids if network_calls_made else None,
        "sbom_scope": "transitive_closure",
        "total_sbom_components": len(sbom.get("components", [])),
        "declared_project_dependencies": sorted(declared_pkgs),
        "banned_packages_found": banned_declared,
        "lockfile_checks": pin_checks,
        "api_lockfile_checks": api_pin_checks,
        "api_lockfile_forbidden_found": forbidden_api_pkgs,
        "transitive_lockfile_present": trans_lock_present,
        "transitive_lockfile_pins_checked": len(trans_lock_pins),
        "transitive_lockfile_mismatches": trans_mismatches,
        "warnings": warnings,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate CycloneDX 1.5 SBOM and offline dependency audit."
    )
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
    parser.add_argument(
        "--allow-network",
        action="store_true",
        default=False,
        help="Opt in to online `pip-audit` lookup of the locked dependencies (default: zero-egress offline).",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    sbom_path = args.sbom if args.sbom.is_absolute() else (root / args.sbom)
    audit_path = args.audit if args.audit.is_absolute() else (root / args.audit)

    sbom = generate_cyclonedx_sbom(root)
    audit = run_dependency_audit(root, sbom, allow_network=args.allow_network)

    sbom_path.parent.mkdir(parents=True, exist_ok=True)
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    audit_path.write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")

    status = "PASS" if audit["ok"] else "FAIL"
    print(
        f"[sbom_and_audit] {status}: wrote {len(sbom['components'])} CycloneDX 1.5 components to "
        f"{sbom_path.as_posix()} and audit to {audit_path.as_posix()} "
        f"(transitive_pins={audit['transitive_lockfile_pins_checked']}, "
        f"mismatches={len(audit['transitive_lockfile_mismatches'])})"
    )
    for warn in audit["warnings"]:
        print(f"  ~ warning: {warn}")
    for err in audit["errors"]:
        print(f"  ! error: {err}")
    return 0 if audit["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
