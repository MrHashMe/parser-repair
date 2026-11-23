"""Offline Static & Optional Live IaC Security Auditor (`infra/terraform/`, `compose.yaml`, `Dockerfile`).

Validates local-only zero-egress infrastructure invariants (ADR-018, ADR-032, Lecture 09):
- Terraform uses `kreuzwerker/docker` ONLY (zero AWS/GCP/Azure cloud providers).
- Both `eval-es` and `sandbox-es` enforce `network_mode = "none"`, `memory = 3072`,
  `tmpfs /run/cm4` (`mode = 448` / `0700`), pinned ES `@sha256:...` digest, zero published ports.
- `compose.yaml` declares the 4-service topology with loopback-only host bindings
  (`127.0.0.1:...`), `--network none` on ES nodes, and healthchecks.
- `Dockerfile` uses `python:3.11-slim`, `--no-cache-dir`, non-root `USER`, and `HEALTHCHECK`.
- Optionally invokes `terraform validate` / `docker compose config` when installed.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

CLOUD_PROVIDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("hashicorp/aws", re.compile(r"hashicorp/aws|provider\s+\"aws\"|resource\s+\"aws_")),
    ("hashicorp/google", re.compile(r"hashicorp/google|provider\s+\"google\"|resource\s+\"google_")),
    (
        "hashicorp/azurerm",
        re.compile(r"hashicorp/azurerm|provider\s+\"azurerm\"|resource\s+\"azurerm_"),
    ),
)

_PINNED_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}")


def _extract_hcl_block(text: str, header_regex: str) -> str | None:
    """Extract a balanced-brace HCL block matching `header_regex`."""
    match = re.search(header_regex, text)
    if match is None:
        return None
    brace_start = text.find("{", match.end() - 1)
    if brace_start == -1:
        return None
    depth = 0
    for idx in range(brace_start, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[match.start() : idx + 1]
    return None


def _parse_tf_variable_defaults(variables_tf: str) -> dict[str, str]:
    """Extract simple scalar defaults from `variables.tf` for static cross-referencing."""
    defaults: dict[str, str] = {}
    for match in re.finditer(r'variable\s+"([a-zA-Z0-9_-]+)"\s*\{', variables_tf):
        name = match.group(1)
        block = _extract_hcl_block(variables_tf[match.start() :], r'variable\s+"[a-zA-Z0-9_-]+"\s*\{')
        if block is None:
            continue
        def_match = re.search(r"default\s*=\s*([^\n#]+)", block)
        if def_match:
            defaults[name] = def_match.group(1).strip().strip('"')
    return defaults


def audit_terraform(tf_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Statically audit all Terraform files under `infra/terraform/`."""
    errors: list[str] = []
    required_files = ("versions.tf", "variables.tf", "main.tf", "outputs.tf")
    present: dict[str, str] = {}
    for fname in required_files:
        fpath = tf_dir / fname
        if not fpath.is_file():
            errors.append(f"Missing required Terraform file: {fpath.as_posix()}")
        else:
            present[fname] = fpath.read_text(encoding="utf-8")

    combined = "\n".join(present.values())

    # Zero cloud providers
    for label, pattern in CLOUD_PROVIDER_PATTERNS:
        if pattern.search(combined):
            errors.append(f"Forbidden cloud provider reference detected in Terraform: {label}")

    # kreuzwerker/docker required in versions.tf
    versions_txt = present.get("versions.tf", "")
    if 'source  = "kreuzwerker/docker"' not in versions_txt and 'source = "kreuzwerker/docker"' not in versions_txt:
        errors.append("Terraform versions.tf must pin provider source `kreuzwerker/docker`")

    # Parse variable defaults
    var_defaults = _parse_tf_variable_defaults(present.get("variables.tf", ""))

    # Pinned ES digest check
    es_img = var_defaults.get("es_image_ref", "")
    if not _PINNED_DIGEST_RE.search(es_img) and not _PINNED_DIGEST_RE.search(combined):
        errors.append("Terraform must pin Elasticsearch image via @sha256:<64hex> digest")

    # Audit eval_es and sandbox_es container resources
    main_txt = present.get("main.tf", "")
    for res_name in ("eval_es", "sandbox_es"):
        block = _extract_hcl_block(
            main_txt,
            rf'resource\s+"docker_container"\s+"{res_name}"\s*\{{',
        )
        if block is None:
            errors.append(f'Missing `resource "docker_container" "{res_name}"` in main.tf')
            continue
        if not re.search(r'network_mode\s*=\s*"none"', block):
            errors.append(f'{res_name} must set `network_mode = "none"`')

        # Memory check: literal 3072 OR var.es_memory_mb whose default == 3072
        mem_match = re.search(r"\bmemory\s*=\s*([^\s#\n]+)", block)
        mem_ok = False
        if mem_match:
            raw_mem = mem_match.group(1).strip()
            mem_ok = raw_mem == "3072" or (
                raw_mem == "var.es_memory_mb" and var_defaults.get("es_memory_mb") == "3072"
            )
        if not mem_ok:
            errors.append(f"{res_name} must enforce memory = 3072 MiB")

        # tmpfs /run/cm4 with mode = 448 (0700)
        if 'type   = "tmpfs"' not in block and 'type = "tmpfs"' not in block:
            errors.append(f"{res_name} must mount tmpfs at /run/cm4")
        if 'target = "/run/cm4"' not in block:
            errors.append(f'{res_name} must declare tmpfs mount target "/run/cm4"')
        mode_match = re.search(r"\bmode\s*=\s*([^\s#\n]+)", block)
        mode_ok = False
        if mode_match:
            raw_mode = mode_match.group(1).strip()
            if raw_mode == "448" or (
                raw_mode == "var.tmpfs_mode" and var_defaults.get("tmpfs_mode") == "448"
            ):
                mode_ok = True
        if not mode_ok:
            errors.append(f"{res_name} tmpfs /run/cm4 must set mode = 448 (0700)")

        # Zero published ports and zero host volumes on ES containers
        if re.search(r"\bports\s*\{", block):
            errors.append(f"{res_name} must NOT publish any host ports")
        if re.search(r"\bvolumes\s*\{", block):
            errors.append(f"{res_name} must NOT mount persistent host volumes")

    # Optional mock_llm container port check
    mock_block = _extract_hcl_block(main_txt, r'resource\s+"docker_container"\s+"mock_llm"\s*\{')
    if (
        mock_block is not None
        and re.search(r"\bports\s*\{", mock_block)
        and not re.search(r'ip\s*=\s*"127\.0\.0\.1"', mock_block)
    ):
        errors.append('mock_llm published port must bind strictly to ip = "127.0.0.1"')

    # Optional live `terraform validate` if binary is installed and initialized
    tf_bin = shutil.which("terraform")
    cli_status = "not_installed"
    if tf_bin is not None:
        if (tf_dir / ".terraform").is_dir():
            proc = subprocess.run(
                [tf_bin, f"-chdir={tf_dir}", "validate", "-no-color"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
                check=False,
            )
            if proc.returncode == 0:
                cli_status = "validated"
            else:
                cli_status = "failed"
                errors.append(f"terraform validate failed: {proc.stderr.strip() or proc.stdout.strip()}")
        else:
            cli_status = "installed_uninitialized_static_only"

    return (
        len(errors) == 0,
        errors,
        {
            "files_checked": sorted(present.keys()),
            "tfvars_example_present": (tf_dir / "terraform.tfvars.example").is_file(),
            "terraform_cli": cli_status,
        },
    )


def audit_compose(compose_path: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Statically audit `compose.yaml` 4-service topology, loopback ports, and ES isolation."""
    errors: list[str] = []
    if not compose_path.is_file():
        return False, [f"Missing compose file: {compose_path.as_posix()}"], {}

    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
        return False, ["compose.yaml must contain a top-level `services` mapping"], {}

    services: dict[str, Any] = data["services"]
    expected_services = ("eval-es", "sandbox-es", "mock-llm", "workbench-api")
    for svc in expected_services:
        if svc not in services:
            errors.append(f"compose.yaml missing required service `{svc}`")

    for es_svc in ("eval-es", "sandbox-es"):
        cfg = services.get(es_svc)
        if not isinstance(cfg, dict):
            continue
        if cfg.get("network_mode") != "none":
            errors.append(f"compose service `{es_svc}` must set `network_mode: none`")
        if cfg.get("ports"):
            errors.append(f"compose service `{es_svc}` must NOT publish any host ports")
        tmpfs_list = cfg.get("tmpfs") or []
        if not any(isinstance(t, str) and t.startswith("/run/cm4") and "mode=0700" in t for t in tmpfs_list):
            errors.append(f"compose service `{es_svc}` must mount `/run/cm4` tmpfs with `mode=0700`")
        if "healthcheck" not in cfg:
            errors.append(f"compose service `{es_svc}` must define a healthcheck")

    for net_svc in ("mock-llm", "workbench-api"):
        cfg = services.get(net_svc)
        if not isinstance(cfg, dict):
            continue
        ports = cfg.get("ports") or []
        if not ports:
            errors.append(f"compose service `{net_svc}` must declare loopback port mapping")
        for port_entry in ports:
            if isinstance(port_entry, str) and not port_entry.startswith("127.0.0.1:"):
                errors.append(
                    f"compose service `{net_svc}` port `{port_entry}` must bind strictly to 127.0.0.1"
                )
            elif isinstance(port_entry, dict) and port_entry.get("host_ip") != "127.0.0.1":
                errors.append(
                    f"compose service `{net_svc}` long-form port must set host_ip=127.0.0.1"
                )
        if "healthcheck" not in cfg:
            errors.append(f"compose service `{net_svc}` must define a healthcheck")

    api_cfg = services.get("workbench-api", {})
    api_env = api_cfg.get("environment", {}) if isinstance(api_cfg, dict) else {}
    if isinstance(api_env, dict):
        if api_env.get("WORKBENCH_BIND_HOST") != "127.0.0.1":
            errors.append("compose service `workbench-api` must set WORKBENCH_BIND_HOST=127.0.0.1")
        for req_var in ("WORKBENCH_ADAPTER_MODE", "LLM_BASE_URL", "EVAL_ES_CONTAINER", "SANDBOX_ES_CONTAINER"):
            if req_var not in api_env:
                errors.append(f"compose service `workbench-api` missing 12-factor env `{req_var}`")
        llm_url = str(api_env.get("LLM_BASE_URL", ""))
        if api_cfg.get("network_mode") != "host" and (
            "127.0.0.1" in llm_url or "localhost" in llm_url
        ):
            errors.append(
                "compose service `workbench-api` LLM_BASE_URL must target the shared bridge service "
                "`http://mock-llm:8080`, not container-local loopback"
            )
    if isinstance(api_cfg, dict):
        volumes = api_cfg.get("volumes") or []
        has_secrets_mount = any(
            (isinstance(v, str) and "/app/var/secrets" in v)
            or (isinstance(v, dict) and v.get("target") == "/app/var/secrets")
            for v in volumes
        )
        if not has_secrets_mount:
            errors.append(
                "compose service `workbench-api` must mount `/app/var/secrets` so api.token is reachable"
            )

    # Optional live `docker compose config -q`
    docker_bin = shutil.which("docker")
    compose_cli_status = "not_installed"
    if docker_bin is not None:
        try:
            proc = subprocess.run(
                [docker_bin, "compose", "-f", str(compose_path), "config", "-q"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=10,
                check=False,
            )
            if proc.returncode == 0:
                compose_cli_status = "validated"
            else:
                stderr = proc.stderr.strip()
                # If Docker daemon/compose plugin is unavailable locally, record advisory without failing static audit
                if any(
                    phrase in stderr.lower()
                    for phrase in ("is not a docker command", "cannot connect", "error during connect", "pipe")
                ):
                    compose_cli_status = "unavailable_offline"
                else:
                    compose_cli_status = "failed"
                    errors.append(f"docker compose config failed: {stderr or proc.stdout.strip()}")
        except (OSError, subprocess.SubprocessError):
            compose_cli_status = "unavailable_offline"

    return (
        len(errors) == 0,
        errors,
        {"services": sorted(services.keys()), "docker_compose_cli": compose_cli_status},
    )


def audit_dockerfile(dockerfile_path: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Statically audit `Dockerfile` for Python 3.11-slim, --no-cache-dir, non-root USER, HEALTHCHECK."""
    errors: list[str] = []
    if not dockerfile_path.is_file():
        return False, [f"Missing Dockerfile: {dockerfile_path.as_posix()}"], {}

    text = dockerfile_path.read_text(encoding="utf-8")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    from_lines = [ln for ln in lines if ln.upper().startswith("FROM ")]
    if not from_lines or not all("python:3.11-slim" in ln for ln in from_lines):
        errors.append("Dockerfile must use `python:3.11-slim` base image")

    # Strip comments and join line continuations to inspect effective Dockerfile instructions
    non_comment_text = "\n".join(
        ln for ln in text.splitlines() if not ln.lstrip().startswith("#")
    )
    joined = re.sub(r"\\\r?\n\s*", " ", non_comment_text)
    pip_calls = re.findall(r"pip\s+install[^\n&|;]*", joined)
    if not pip_calls:
        errors.append("Dockerfile must contain pip install command(s)")
    for call in pip_calls:
        if "--no-cache-dir" not in call:
            errors.append(f"Dockerfile pip install missing `--no-cache-dir`: {call[:60]}")
    if not any("-r requirements.lock" in call for call in pip_calls):
        errors.append("Dockerfile must install pinned dependencies via `-r requirements.lock`")

    user_lines = [ln for ln in lines if ln.upper().startswith("USER ")]
    if not user_lines:
        errors.append("Dockerfile must specify a non-root `USER`")
    else:
        last_user = user_lines[-1].split(None, 1)[1].strip()
        if last_user in ("root", "0", "0:0"):
            errors.append(f"Dockerfile final USER must be non-root, got `{last_user}`")

    if "/app/var" not in joined or "1000:1000" not in joined:
        errors.append("Dockerfile must create `/app/var` owned by `1000:1000`")

    health_lines = [ln for ln in joined.splitlines() if ln.strip().upper().startswith("HEALTHCHECK ")]
    if not health_lines or "http://127.0.0.1:8000/health" not in " ".join(health_lines):
        errors.append("Dockerfile must define HEALTHCHECK polling http://127.0.0.1:8000/health")

    if re.search(r"\b0\.0\.0\.0\b", joined):
        errors.append("Dockerfile must not bind to wildcard interface (loopback 127.0.0.1 only)")

    return (
        len(errors) == 0,
        errors,
        {"stages": len(from_lines), "pip_installs": len(pip_calls), "has_healthcheck": bool(health_lines)},
    )


def validate_all_iac(project_root: Path) -> dict[str, Any]:
    """Run all IaC audits (Terraform, compose.yaml, Dockerfile) and return structured report."""
    project_root = project_root.resolve()
    tf_ok, tf_errs, tf_meta = audit_terraform(project_root / "infra" / "terraform")
    cmp_ok, cmp_errs, cmp_meta = audit_compose(project_root / "compose.yaml")
    dkr_ok, dkr_errs, dkr_meta = audit_dockerfile(project_root / "Dockerfile")

    all_errors = [*tf_errs, *cmp_errs, *dkr_errs]
    return {
        "ok": len(all_errors) == 0,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "terraform": {"ok": tf_ok, "errors": tf_errs, "meta": tf_meta},
        "compose": {"ok": cmp_ok, "errors": cmp_errs, "meta": cmp_meta},
        "dockerfile": {"ok": dkr_ok, "errors": dkr_errs, "meta": dkr_meta},
        "errors": all_errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Terraform, Compose, and Dockerfile security invariants.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root path.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output path for iac_audit.json.",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout.")
    args = parser.parse_args(argv)

    report = validate_all_iac(args.root)
    if args.out is not None:
        out_path = args.out if args.out.is_absolute() else (args.root / args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if report["ok"] else "FAIL"
        print(f"[validate_iac] {status}: {len(report['errors'])} errors")
        for section in ("terraform", "compose", "dockerfile"):
            sec = report[section]
            print(f"  - {section}: {'OK' if sec['ok'] else 'FAIL'} {sec['meta']}")
        for err in report["errors"]:
            print(f"  ! {err}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
