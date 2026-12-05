"""Offline Static & Optional Live IaC Security Auditor (`infra/terraform/`, `compose.yaml`, `Dockerfile`).

Validates local-only zero-egress infrastructure invariants (ADR-018, ADR-032, Lecture 09):
- Terraform scans ALL `*.tf` files (comment-stripped) and strictly allowlists `kreuzwerker/docker`
  / `provider "docker"` / `docker_*` resources (zero AWS/GCP/Azure/DigitalOcean/cloud providers).
- Both `eval-es` and `sandbox-es` enforce `network_mode = "none"`, `memory = 3072`,
  `tmpfs /run/cm4` (`mode = 448` / `0700`), pinned ES `@sha256:...` digest, zero published ports.
- `compose.yaml` declares the 4-service topology, normalizes both dict- and list-form `environment`,
  checks loopback-only host bindings (`127.0.0.1:...`) across ALL services (rejecting integer or
  wildcard ports), enforces `--network none` on ES nodes, and checks healthchecks.
- `Dockerfile` strictly anchors `FROM python:3.11-slim`, enforces `--no-cache-dir` and exact
  version pinning on EVERY `pip install`, rejects case-insensitive root/UID-0 final `USER`,
  and validates ONLY the final `HEALTHCHECK` (rejecting trailing `HEALTHCHECK NONE`).
- Optionally invokes `terraform validate` / `docker compose config` when installed.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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
_HEREDOC_START_RE = re.compile(r"<<-?([A-Za-z_][A-Za-z0-9_]*)\s*$")
_ALLOWED_FROM_RE = re.compile(
    r"^FROM\s+(?:--platform=\S+\s+)?(?:docker\.io/library/)?python:3\.11-slim"
    r"(?:@sha256:[0-9a-f]{64})?(?:\s+AS\s+[A-Za-z][A-Za-z0-9._-]*)?\s*$",
    re.IGNORECASE,
)
_COMPOSE_ENV_DEFAULT_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:-(.+)\}\Z")
_EXACT_PIP_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?==[A-Za-z0-9_.*+!-]+\Z")
_ALLOWED_DOCKERFILE_LOCKFILES: frozenset[str] = frozenset(
    {"requirements-api.lock", "requirements.lock"}
)
_PIP_OPTS_WITH_VALUE: frozenset[str] = frozenset(
    {
        "-c",
        "--constraint",
        "-e",
        "--editable",
        "-t",
        "--target",
        "--prefix",
        "--root",
        "--src",
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "--platform",
        "--python-version",
        "--implementation",
        "--abi",
        "--only-binary",
        "--no-binary",
        "--config-settings",
        "--global-option",
        "--install-option",
        "--build-option",
        "--cache-dir",
        "--progress-bar",
        "--retries",
        "--timeout",
        "--exists-action",
        "--trusted-host",
        "--cert",
        "--client-cert",
        "--keyring-provider",
        "--log",
        "--proxy",
        "--report",
    }
)


def _strip_hcl_comments(text: str) -> str:
    """Strip `#`, `//`, and `/* ... */` HCL comments outside double-quoted strings and heredocs."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    heredoc_tag: str | None = None

    while i < n:
        if heredoc_tag is not None:
            nl = text.find("\n", i)
            if nl == -1:
                line = text[i:]
                out.append(line)
                break
            line = text[i : nl + 1]
            out.append(line)
            if line.strip() == heredoc_tag:
                heredoc_tag = None
            i = nl + 1
            continue

        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue

        if ch == "<" and i + 1 < n and text[i + 1] == "<":
            nl = text.find("\n", i)
            line_rest = text[i:] if nl == -1 else text[i:nl]
            m = _HEREDOC_START_RE.match(line_rest)
            if m is not None:
                heredoc_tag = m.group(1)
                if nl == -1:
                    out.append(line_rest)
                    break
                out.append(text[i : nl + 1])
                i = nl + 1
                continue

        if ch == "#":
            nl = text.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                out.append("\n" * text[i:].count("\n"))
                break
            out.append("\n" * text[i : end + 2].count("\n"))
            i = end + 2
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _extract_hcl_block(text: str, header_regex: str) -> str | None:
    """Extract the first balanced-brace HCL block matching `header_regex` (string-aware)."""
    blocks = _extract_all_hcl_blocks(text, header_regex)
    return blocks[0] if blocks else None


def _extract_all_hcl_blocks(text: str, header_regex: str) -> list[str]:
    """Extract all balanced-brace HCL blocks matching `header_regex` (string-aware)."""
    results: list[str] = []
    pos = 0
    pattern = re.compile(header_regex)
    while pos < len(text):
        match = pattern.search(text, pos)
        if match is None:
            break
        brace_start = text.find("{", match.end() - 1)
        if brace_start == -1:
            break
        depth = 0
        in_string = False
        idx = brace_start
        end_idx = -1
        while idx < len(text):
            ch = text[idx]
            if in_string:
                if ch == "\\" and idx + 1 < len(text):
                    idx += 2
                    continue
                if ch == '"':
                    in_string = False
                idx += 1
                continue
            if ch == '"':
                in_string = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end_idx = idx
                    break
            idx += 1
        if end_idx == -1:
            break
        results.append(text[match.start() : end_idx + 1])
        pos = end_idx + 1
    return results


def _parse_tf_variable_defaults(variables_tf: str) -> dict[str, str]:
    """Extract simple scalar defaults from comment-stripped Terraform variable blocks."""
    defaults: dict[str, str] = {}
    for match in re.finditer(r'\bvariable\s+"([a-zA-Z0-9_-]+)"\s*\{', variables_tf):
        name = match.group(1)
        block = _extract_hcl_block(variables_tf[match.start() :], r'\bvariable\s+"[a-zA-Z0-9_-]+"\s*\{')
        if block is None:
            continue
        def_match = re.search(r"\bdefault\s*=\s*([^\n]+)", block)
        if def_match:
            defaults[name] = def_match.group(1).strip().strip('"')
    return defaults


def audit_terraform(tf_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Statically audit ALL `*.tf` files under `infra/terraform/` (comment-stripped)."""
    errors: list[str] = []
    required_files = ("versions.tf", "variables.tf", "main.tf", "outputs.tf")
    for fname in required_files:
        fpath = tf_dir / fname
        if not fpath.is_file():
            errors.append(f"Missing required Terraform file: {fpath.as_posix()}")

    # Scan ALL *.tf files under tf_dir (excluding .terraform/ provider cache)
    stripped_by_rel: dict[str, str] = {}
    if tf_dir.is_dir():
        for tf_file in sorted(tf_dir.rglob("*.tf")):
            if ".terraform" in tf_file.relative_to(tf_dir).parts:
                continue
            rel = tf_file.relative_to(tf_dir).as_posix()
            raw_text = tf_file.read_text(encoding="utf-8")
            stripped_by_rel[rel] = _strip_hcl_comments(raw_text)

    combined = "\n".join(stripped_by_rel.values())

    # Zero cloud providers (explicit legacy labels + strict docker-only allowlist!)
    for label, pattern in CLOUD_PROVIDER_PATTERNS:
        if pattern.search(combined):
            errors.append(f"Forbidden cloud provider reference detected in Terraform: {label}")

    for prov_match in re.finditer(r'\bprovider\s+"([^"]+)"\s*\{', combined):
        prov_name = prov_match.group(1)
        if prov_name != "docker":
            errors.append(
                f'Forbidden non-Docker Terraform provider "{prov_name}" (only "docker" is allowed)'
            )

    for req_block in _extract_all_hcl_blocks(combined, r"\brequired_providers\s*\{"):
        for src_match in re.finditer(r'\bsource\s*=\s*"([^"]+)"', req_block):
            src = src_match.group(1)
            if src != "kreuzwerker/docker":
                errors.append(
                    f'Forbidden Terraform provider source "{src}" (only "kreuzwerker/docker" is allowed)'
                )

    for res_match in re.finditer(r'\b(resource|data)\s+"([^"]+)"\s+"[^"]+"\s*\{', combined):
        kind, rtype = res_match.group(1), res_match.group(2)
        if not rtype.startswith("docker_"):
            errors.append(
                f'Forbidden non-Docker Terraform {kind} "{rtype}" (local docker_* resources only)'
            )

    # kreuzwerker/docker required in versions.tf (comment-stripped)
    versions_txt = stripped_by_rel.get("versions.tf", "")
    if not re.search(r'\bsource\s*=\s*"kreuzwerker/docker"', versions_txt):
        errors.append("Terraform versions.tf must pin provider source `kreuzwerker/docker`")

    # Parse variable defaults across all comment-stripped *.tf files
    var_defaults = _parse_tf_variable_defaults(combined)

    # Pinned ES digest check (must be a real active value, never a comment!)
    es_img = var_defaults.get("es_image_ref", "")
    es_img_block = _extract_hcl_block(combined, r'\bresource\s+"docker_image"\s+"es_pinned"\s*\{')
    input_block = _extract_hcl_block(combined, r'\bvariable\s+"es_image_ref"\s*\{') or ""
    input_guard = next((line for line in input_block.splitlines() if line.strip().startswith("condition")), "")
    digest_required = (
        not es_img and not re.search(r"^\s*default\s*=", input_block, re.MULTILINE)
        and "@sha256:[0-9a-f]{64}$" in input_guard
        and '!can(regex("000000000000", var.es_image_ref))' in input_guard
        and re.search(r"\bname\s*=\s*var\.es_image_ref\b", es_img_block or "") is not None
    )
    literal_digest = _PINNED_DIGEST_RE.search(es_img)
    if not digest_required and (not literal_digest or "000000000000" in es_img):
        errors.append("Terraform must require an immutable Elasticsearch @sha256:<64hex> digest and reject placeholders")

    # Audit eval_es and sandbox_es container resources (comment-stripped)
    tmpfs_mode_bound_all = True
    for res_name in ("eval_es", "sandbox_es"):
        block = _extract_hcl_block(
            combined,
            rf'\bresource\s+"docker_container"\s+"{res_name}"\s*\{{',
        )
        if block is None:
            errors.append(f'Missing `resource "docker_container" "{res_name}"` in main.tf')
            tmpfs_mode_bound_all = False
            continue
        if not re.search(r'\bnetwork_mode\s*=\s*"none"', block):
            errors.append(f'{res_name} must set `network_mode = "none"`')

        # Memory check: literal 3072 OR var.es_memory_mb whose default == 3072
        mem_match = re.search(r"\bmemory\s*=\s*([^\s\n]+)", block)
        mem_ok = False
        if mem_match:
            raw_mem = mem_match.group(1).strip()
            mem_ok = raw_mem == "3072" or (
                raw_mem == "var.es_memory_mb" and var_defaults.get("es_memory_mb") == "3072"
            )
        if not mem_ok:
            errors.append(f"{res_name} must enforce memory = 3072 MiB")

        # tmpfs /run/cm4 with mode = 448 (0700), bound to var.tmpfs_mode when declared
        if not re.search(r'\btype\s*=\s*"tmpfs"', block):
            errors.append(f"{res_name} must mount tmpfs at /run/cm4")
        if not re.search(r'\btarget\s*=\s*"/run/cm4"', block):
            errors.append(f'{res_name} must declare tmpfs mount target "/run/cm4"')
        mode_match = re.search(r"\bmode\s*=\s*([^\s\n]+)", block)
        mode_ok = False
        if mode_match:
            raw_mode = mode_match.group(1).strip()
            if "tmpfs_mode" in var_defaults:
                if raw_mode == "var.tmpfs_mode" and var_defaults.get("tmpfs_mode") == "448":
                    mode_ok = True
                elif raw_mode == "448":
                    tmpfs_mode_bound_all = False
                    errors.append(
                        f"{res_name} tmpfs /run/cm4 must bind `mode = var.tmpfs_mode` "
                        "(avoid dead `var.tmpfs_mode`)"
                    )
                    mode_ok = True
                else:
                    tmpfs_mode_bound_all = False
            elif raw_mode == "448":
                tmpfs_mode_bound_all = False
                mode_ok = True
            else:
                tmpfs_mode_bound_all = False
        else:
            tmpfs_mode_bound_all = False
        if not mode_ok:
            errors.append(f"{res_name} tmpfs /run/cm4 must set mode = 448 (0700)")

        # Zero published ports and zero host volumes on ES containers
        if re.search(r"\bports\s*\{", block):
            errors.append(f"{res_name} must NOT publish any host ports")
        if re.search(r"\bvolumes\s*\{", block):
            errors.append(f"{res_name} must NOT mount persistent host volumes")

    # Audit optional mock_llm container in Terraform for non-root user & valid C4RawReply v1 payload
    mock_llm_tf = _extract_hcl_block(combined, r'\bresource\s+"docker_container"\s+"mock_llm"\s*\{')
    if mock_llm_tf is not None:
        user_m = re.search(r'\buser\s*=\s*"([^"]+)"', mock_llm_tf)
        if user_m is None:
            errors.append('Terraform `mock_llm` container must set a non-root `user` (e.g. "1000:1000")')
        else:
            u_part, _, g_part = user_m.group(1).strip().partition(":")
            if (
                not u_part
                or u_part.startswith("$")
                or _is_root_user_token(u_part)
                or _is_root_user_token(g_part)
            ):
                errors.append(
                    f'Terraform `mock_llm` user must be non-root, got "{user_m.group(1)}"'
                )
        if '"proposal_type"' in mock_llm_tf or (
            "/v1/chat/completions" in mock_llm_tf
            and ("schema_version" not in mock_llm_tf or "abstention_reason" not in mock_llm_tf)
        ):
            errors.append(
                "Terraform `mock_llm` must emit schema-valid C4RawReply v1 JSON "
                "(`schema_version`, `kind`, `abstention_reason`)"
            )

    # Audit published ports on ALL non-ES docker_container resources (including mock_llm & any extra)
    for container_block in _extract_all_hcl_blocks(
        combined, r'\bresource\s+"docker_container"\s+"[a-zA-Z0-9_-]+"\s*\{'
    ):
        hdr = re.match(r'\bresource\s+"docker_container"\s+"([a-zA-Z0-9_-]+)"', container_block)
        cname = hdr.group(1) if hdr else "unknown"
        if cname in ("eval_es", "sandbox_es"):
            continue
        for port_block in _extract_all_hcl_blocks(container_block, r"\bports\s*\{"):
            if not re.search(r'\bip\s*=\s*"127\.0\.0\.1"', port_block):
                errors.append(f'{cname} published port must bind strictly to ip = "127.0.0.1"')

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
                errors.append(
                    f"terraform validate failed: {proc.stderr.strip() or proc.stdout.strip()}"
                )
        else:
            cli_status = "installed_uninitialized_static_only"

    return (
        len(errors) == 0,
        errors,
        {
            "files_checked": sorted(stripped_by_rel.keys()),
            "tfvars_example_present": (tf_dir / "terraform.tfvars.example").is_file(),
            "tmpfs_mode_bound_to_var": tmpfs_mode_bound_all and "tmpfs_mode" in var_defaults,
            "es_digest_required_input": digest_required,
            "es_digest_is_placeholder": "000000000000" in es_img,
            "terraform_cli": cli_status,
        },
    )


def _normalize_compose_env(raw_env: Any) -> dict[str, str] | None:
    """Normalize Compose service `environment` (mapping or `['K=V', ...]` list) into a dict."""
    if raw_env is None:
        return {}
    if isinstance(raw_env, dict):
        return {str(k): ("" if v is None else str(v)) for k, v in raw_env.items()}
    if isinstance(raw_env, list):
        out: dict[str, str] = {}
        for item in raw_env:
            if not isinstance(item, str):
                return None
            if "=" in item:
                key, val = item.split("=", 1)
                out[key.strip()] = val
            else:
                out[item.strip()] = ""
        return out
    return None


def _validate_compose_port_entry(svc_name: str, port_entry: Any) -> str | None:
    """Validate that a single Compose port entry binds strictly to loopback 127.0.0.1."""
    if isinstance(port_entry, str):
        stripped = port_entry.strip()
        if not stripped.startswith("127.0.0.1:") or stripped.count(":") < 2:
            return (
                f"compose service `{svc_name}` port `{port_entry}` must bind strictly to 127.0.0.1"
            )
        return None
    if isinstance(port_entry, dict):
        if port_entry.get("host_ip") != "127.0.0.1":
            return f"compose service `{svc_name}` long-form port must set host_ip=127.0.0.1"
        return None
    return (
        f"compose service `{svc_name}` port `{port_entry!r}` must bind strictly to 127.0.0.1 "
        "(integer and non-loopback ports are forbidden)"
    )


def _extract_compose_default_url(raw_val: str) -> str:
    stripped = raw_val.strip()
    m = _COMPOSE_ENV_DEFAULT_RE.match(stripped)
    return m.group(1).strip() if m is not None else stripped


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
        if not any(
            isinstance(t, str) and t.startswith("/run/cm4") and "mode=0700" in t
            for t in tmpfs_list
        ):
            errors.append(f"compose service `{es_svc}` must mount `/run/cm4` tmpfs with `mode=0700`")
        if "healthcheck" not in cfg:
            errors.append(f"compose service `{es_svc}` must define a healthcheck")

    # Enforce loopback-only ports across ALL services (not just workbench-api / mock-llm!)
    for svc_name, cfg in services.items():
        if svc_name in ("eval-es", "sandbox-es") or not isinstance(cfg, dict):
            continue
        ports = cfg.get("ports")
        if ports is not None:
            if not isinstance(ports, list):
                errors.append(f"compose service `{svc_name}` ports must be a list")
            else:
                for port_entry in ports:
                    port_err = _validate_compose_port_entry(svc_name, port_entry)
                    if port_err is not None:
                        errors.append(port_err)

    for net_svc in ("mock-llm", "workbench-api"):
        cfg = services.get(net_svc)
        if not isinstance(cfg, dict):
            continue
        ports = cfg.get("ports") or []
        if not ports:
            errors.append(f"compose service `{net_svc}` must declare loopback port mapping")
        if "healthcheck" not in cfg:
            errors.append(f"compose service `{net_svc}` must define a healthcheck")

    mock_cfg = services.get("mock-llm")
    if isinstance(mock_cfg, dict):
        raw_user = mock_cfg.get("user")
        if not isinstance(raw_user, str) or not raw_user.strip():
            errors.append(
                "compose service `mock-llm` must set a non-root `user` (e.g. `1000:1000`)"
            )
        else:
            u_part, _, g_part = raw_user.strip().partition(":")
            if (
                not u_part.strip()
                or u_part.strip().startswith("$")
                or _is_root_user_token(u_part)
                or _is_root_user_token(g_part)
            ):
                errors.append(
                    f"compose service `mock-llm` user must be non-root, got `{raw_user}`"
                )
        cmd_val = mock_cfg.get("command")
        cmd_text = (
            " ".join(str(x) for x in cmd_val)
            if isinstance(cmd_val, list)
            else str(cmd_val or "")
        )
        if '"proposal_type"' in cmd_text or (
            "/v1/chat/completions" in cmd_text
            and ("schema_version" not in cmd_text or "abstention_reason" not in cmd_text)
        ):
            errors.append(
                "compose service `mock-llm` must emit schema-valid C4RawReply v1 JSON "
                "(`schema_version`, `kind`, `abstention_reason`)"
            )

    api_cfg = services.get("workbench-api", {})
    use_http_mock_llm_configured = False
    if isinstance(api_cfg, dict):
        api_env = _normalize_compose_env(api_cfg.get("environment"))
        if api_env is None:
            errors.append(
                "compose service `workbench-api` environment must be a mapping or list of KEY=VALUE strings"
            )
        else:
            if api_env.get("WORKBENCH_BIND_HOST") != "127.0.0.1":
                errors.append("compose service `workbench-api` must set WORKBENCH_BIND_HOST=127.0.0.1")
            for req_var in (
                "WORKBENCH_ADAPTER_MODE",
                "LLM_BASE_URL",
                "EVAL_ES_CONTAINER",
                "SANDBOX_ES_CONTAINER",
            ):
                if req_var not in api_env:
                    errors.append(f"compose service `workbench-api` missing 12-factor env `{req_var}`")

            if "WORKBENCH_USE_HTTP_MOCK_LLM" in api_env:
                use_http_mock_llm_configured = True
                raw_http_mock = _extract_compose_default_url(
                    api_env.get("WORKBENCH_USE_HTTP_MOCK_LLM", "")
                ).lower()
                if raw_http_mock not in ("", "0", "1", "true", "false", "yes", "no"):
                    errors.append(
                        "compose service `workbench-api` WORKBENCH_USE_HTTP_MOCK_LLM must be a "
                        f"boolean flag (0/1/true/false), got `{api_env['WORKBENCH_USE_HTTP_MOCK_LLM']}`"
                    )

            raw_llm_url = api_env.get("LLM_BASE_URL", "")
            effective_llm_url = _extract_compose_default_url(raw_llm_url)
            parsed_llm = urlparse(effective_llm_url)
            llm_host = (parsed_llm.hostname or "").lower()
            if api_cfg.get("network_mode") != "host":
                if (
                    llm_host in ("127.0.0.1", "localhost", "::1")
                    or "127.0.0.1" in effective_llm_url
                    or "localhost" in effective_llm_url
                ):
                    errors.append(
                        "compose service `workbench-api` LLM_BASE_URL must target the shared bridge service "
                        "`http://mock-llm:8080`, not container-local loopback"
                    )
                elif parsed_llm.scheme not in ("http", "https") or llm_host != "mock-llm":
                    errors.append(
                        f"compose service `workbench-api` LLM_BASE_URL `{raw_llm_url}` must target "
                        "internal bridge service `http://mock-llm:8080` (external egress forbidden)"
                    )
            elif parsed_llm.scheme not in ("http", "https") or llm_host not in (
                "127.0.0.1",
                "localhost",
                "::1",
            ):
                errors.append(
                    f"compose service `workbench-api` LLM_BASE_URL `{raw_llm_url}` must target "
                    "loopback in host network mode"
                )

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
                    for phrase in (
                        "is not a docker command",
                        "cannot connect",
                        "error during connect",
                        "pipe",
                    )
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
        {
            "services": sorted(services.keys()),
            "docker_compose_cli": compose_cli_status,
            "use_http_mock_llm_configured": use_http_mock_llm_configured,
        },
    )


def _check_pip_install_call(call: str) -> tuple[list[str], bool, list[str]]:
    """Audit a single `pip install ...` command for `--no-cache-dir` and exact pinning.

    Returns `(lockfiles_used, has_no_cache_dir, errors)`.
    """
    errs: list[str] = []
    try:
        tokens = shlex.split(call)
    except ValueError as exc:
        return [], False, [f"Malformed pip install command `{call[:60]}`: {exc}"]

    try:
        install_idx = tokens.index("install")
    except ValueError:
        return [], False, [f"Malformed pip install command `{call[:60]}`"]

    args = tokens[install_idx + 1 :]
    has_no_cache = "--no-cache-dir" in args
    if not has_no_cache:
        errs.append(f"Dockerfile pip install missing `--no-cache-dir`: {call[:60]}")

    has_no_deps = "--no-deps" in args or "--no-dependencies" in args
    used_lockfiles: list[str] = []
    targets: list[str] = []

    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("-r", "--requirement"):
            if i + 1 >= len(args):
                errs.append(f"Dockerfile pip install missing requirement filename: {call[:60]}")
                break
            req_file = args[i + 1]
            if req_file not in _ALLOWED_DOCKERFILE_LOCKFILES:
                errs.append(
                    "Dockerfile pip install must use `-r requirements-api.lock` "
                    f"(or `-r requirements.lock`), got `-r {req_file}`"
                )
            else:
                used_lockfiles.append(req_file)
            i += 2
            continue
        if tok.startswith("--requirement="):
            req_file = tok.split("=", 1)[1]
            if req_file not in _ALLOWED_DOCKERFILE_LOCKFILES:
                errs.append(
                    "Dockerfile pip install must use `--requirement=requirements-api.lock` "
                    f"(or `--requirement=requirements.lock`), got `{tok}`"
                )
            else:
                used_lockfiles.append(req_file)
            i += 1
            continue
        if tok.startswith("-r") and len(tok) > 2:
            req_file = tok[2:]
            if req_file not in _ALLOWED_DOCKERFILE_LOCKFILES:
                errs.append(
                    "Dockerfile pip install must use `-r requirements-api.lock` "
                    f"(or `-r requirements.lock`), got `{tok}`"
                )
            else:
                used_lockfiles.append(req_file)
            i += 1
            continue
        if tok in _PIP_OPTS_WITH_VALUE:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        targets.append(tok)
        i += 1

    if not used_lockfiles and not targets:
        errs.append(f"Dockerfile pip install has no pinned target: {call[:60]}")

    for target in targets:
        if target in (".", "./"):
            if not has_no_deps:
                errs.append(
                    f"Dockerfile local self-install `{target}` must pass `--no-deps`: {call[:60]}"
                )
        elif not _EXACT_PIP_PIN_RE.match(target):
            errs.append(
                f"Dockerfile pip install target `{target}` must be strictly pinned with `==` "
                "(or installed via `-r requirements-api.lock` / `-r requirements.lock` / `--no-deps .`)"
            )

    return used_lockfiles, has_no_cache, errs


def _is_root_user_token(token: str) -> bool:
    norm = token.strip().lower()
    if not norm:
        return False
    if norm == "root":
        return True
    return norm.isdigit() and int(norm) == 0


def audit_dockerfile(dockerfile_path: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Statically audit `Dockerfile` for pinned Python 3.11-slim, pinned pip, non-root USER, HEALTHCHECK."""
    errors: list[str] = []
    if not dockerfile_path.is_file():
        return False, [f"Missing Dockerfile: {dockerfile_path.as_posix()}"], {}

    text = dockerfile_path.read_text(encoding="utf-8")

    # Strip comments and join line continuations to inspect effective Dockerfile instructions
    non_comment_text = "\n".join(
        ln for ln in text.splitlines() if not ln.lstrip().startswith("#")
    )
    joined = re.sub(r"\\\r?\n\s*", " ", non_comment_text)
    instructions = [ln.strip() for ln in joined.splitlines() if ln.strip()]

    from_indices = [
        idx for idx, ln in enumerate(instructions) if re.match(r"^FROM\s+", ln, re.IGNORECASE)
    ]
    from_lines = [instructions[idx] for idx in from_indices]
    if not from_lines or not all(_ALLOWED_FROM_RE.match(ln) for ln in from_lines):
        errors.append("Dockerfile must use official `python:3.11-slim` base image in every stage")

    final_stage_instructions = instructions[from_indices[-1] + 1 :] if from_indices else instructions

    pip_calls = re.findall(r"pip(?:3(?:\.\d+)?)?\s+install[^\n&|;]*", joined)
    if not pip_calls:
        errors.append("Dockerfile must contain pip install command(s)")
    used_lockfiles: set[str] = set()
    for call in pip_calls:
        call_locks, _no_cache, call_errs = _check_pip_install_call(call)
        used_lockfiles.update(call_locks)
        errors.extend(call_errs)
    if not used_lockfiles:
        errors.append(
            "Dockerfile must install pinned dependencies via `-r requirements-api.lock` "
            "(or `-r requirements.lock`)"
        )

    user_lines = [
        ln for ln in final_stage_instructions if re.match(r"^USER\s+", ln, re.IGNORECASE)
    ]
    if not user_lines:
        errors.append("Dockerfile must specify a non-root `USER`")
    else:
        last_user = user_lines[-1].split(None, 1)[1].strip()
        user_part, _, group_part = last_user.partition(":")
        uid_clean = user_part.strip()
        gid_clean = group_part.strip()
        if (
            not uid_clean
            or uid_clean.startswith("$")
            or _is_root_user_token(uid_clean)
            or _is_root_user_token(gid_clean)
        ):
            errors.append(f"Dockerfile final USER must be non-root, got `{last_user}`")

    if "/app/var" not in joined or "1000:1000" not in joined:
        errors.append("Dockerfile must create `/app/var` owned by `1000:1000`")

    health_lines = [
        ln for ln in final_stage_instructions if re.match(r"^HEALTHCHECK\s+", ln, re.IGNORECASE)
    ]
    if not health_lines:
        errors.append("Dockerfile must define HEALTHCHECK polling http://127.0.0.1:8000/health")
    else:
        last_health = health_lines[-1]
        if (
            re.match(r"^HEALTHCHECK\s+NONE\b", last_health, re.IGNORECASE)
            or "http://127.0.0.1:8000/health" not in last_health
        ):
            errors.append(
                f"Dockerfile final HEALTHCHECK must poll http://127.0.0.1:8000/health, got `{last_health[:80]}`"
            )

    if re.search(r"\b0\.0\.0\.0\b", joined):
        errors.append("Dockerfile must not bind to wildcard interface (loopback 127.0.0.1 only)")

    return (
        len(errors) == 0,
        errors,
        {
            "stages": len(from_lines),
            "pip_installs": len(pip_calls),
            "lockfiles_used": sorted(used_lockfiles),
            "has_healthcheck": bool(health_lines)
            and not re.match(r"^HEALTHCHECK\s+NONE\b", health_lines[-1], re.IGNORECASE),
        },
    )


def check_local_es_image(image_ref: str) -> list[str]:
    """Check the requested repository digest against local Docker data, without pulling."""
    pattern = r"docker\.elastic\.co/elasticsearch/elasticsearch(?::9\.5\.5)?@sha256:[a-f0-9]{64}"
    if not re.fullmatch(pattern, image_ref) or "000000000000" in image_ref:
        return ["Provide a verified Elasticsearch repository digest for 9.5.5"]
    docker = shutil.which("docker")
    if docker is None:
        return ["Docker CLI unavailable"]
    try:
        proc = subprocess.run(
            [docker, "image", "inspect", "--format", "{{json .RepoDigests}}", image_ref],
            capture_output=True, text=True, encoding="utf-8", timeout=15, check=False,
        )
        digests = json.loads(proc.stdout) if proc.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, ValueError):
        return ["Could not inspect the local image digest"]
    canonical = image_ref.replace("elasticsearch:9.5.5@", "elasticsearch@")
    if not isinstance(digests, list) or canonical not in digests:
        return ["Elasticsearch image digest absent from the local Docker daemon"]
    return []


def validate_all_iac(project_root: Path, *, preflight_image: str | None = None) -> dict[str, Any]:
    """Run all IaC audits (Terraform, compose.yaml, Dockerfile) and return structured report."""
    project_root = project_root.resolve()
    tf_ok, tf_errs, tf_meta = audit_terraform(project_root / "infra" / "terraform")
    cmp_ok, cmp_errs, cmp_meta = audit_compose(project_root / "compose.yaml")
    dkr_ok, dkr_errs, dkr_meta = audit_dockerfile(project_root / "Dockerfile")

    all_errors = [*tf_errs, *cmp_errs, *dkr_errs]
    static_ok = not all_errors
    if preflight_image is not None:
        all_errors.extend(check_local_es_image(preflight_image))
        if tf_meta.get("terraform_cli") != "validated":
            all_errors.append("Initialize Terraform and run terraform validate on the deployment host")
        if cmp_meta.get("docker_compose_cli") != "validated":
            all_errors.append("A successful docker compose config check is required")
    return {
        "ok": len(all_errors) == 0,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "static_validation_ok": static_ok,
        "mode": "local_preflight" if preflight_image is not None else "configuration_audit",
        "preflight_passed": not all_errors if preflight_image is not None else None,
        "deployment_verified": False,
        "terraform": {"ok": tf_ok, "errors": tf_errs, "meta": tf_meta},
        "compose": {"ok": cmp_ok, "errors": cmp_errs, "meta": cmp_meta},
        "dockerfile": {"ok": dkr_ok, "errors": dkr_errs, "meta": dkr_meta},
        "errors": all_errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Terraform, Compose, and Dockerfile security invariants."
    )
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
    parser.add_argument("--preflight-image", metavar="ES_REPODIGEST",
                        help="Also require local image digest, Terraform and Compose validation; never starts services.")
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout.")
    args = parser.parse_args(argv)

    report = validate_all_iac(args.root, preflight_image=args.preflight_image)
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
