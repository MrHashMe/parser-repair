"""Provision workbench roles, users, and tmpfs curl credentials on isolated local ES nodes.

Run while the workbench is stopped. The default prints the plan. During --apply the
operator supplies each node's existing elastic password interactively. Role and user
names are dedicated to the workbench. Existing unmarked identities are never adopted.
The release user's name must match the write-role curlrc basename in adapters/es_docker.py.
The target ES indices and reference pipelines are separate deployment inputs.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import PurePosixPath
from typing import Any

OWNER = {"managed_by": "parser-repair-bootstrap-v1"}


def build_plan(index: str, release_user: str) -> dict[str, dict[str, dict[str, Any]]]:
    """Grant simulated ingest privileges to one index on eval, and release only to sandbox."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,127}", index):
        raise ValueError("A concrete lowercase index name is required")
    if not re.fullmatch(r"l15-[a-z0-9-]{1,32}", release_user) or release_user in (
        "l15-read",
        "l15-g5-sim",
    ):
        raise ValueError("Use a dedicated release principal from the adapter's role registry")
    reader = {
        "cluster": ["monitor", "read_pipeline"],
        "indices": [{"names": [index], "privileges": ["view_index_metadata"]}],
        "metadata": OWNER,
    }
    sim = {
        "cluster": ["read_pipeline"],
        "indices": [{"names": [index], "privileges": ["create", "read", "view_index_metadata"]}],
        "metadata": OWNER,
    }
    writer = {"cluster": ["manage_pipeline"], "indices": [], "metadata": OWNER}
    return {
        "eval-es": {"l15-read": reader, "l15-g5-sim": sim},
        "sandbox-es": {"l15-read": reader, release_user: writer},
    }


def docker_call(docker: str, args: list[str], data: bytes | None = None) -> bytes:
    """Run a bounded local Docker command without logging credentials or response bodies."""
    proc = subprocess.run(  # noqa: S603
        [docker, *args],
        input=data,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if proc.returncode:
        raise RuntimeError("Local Docker operation failed; check the daemon, node, tmpfs and CA")
    return proc.stdout


def request(
    docker: str,
    node: str,
    auth: str,
    ca: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Send credentials and JSON only on stdin. Expose status and decoded object to the caller."""
    directives = ["header = " + json.dumps("Authorization: Basic " + auth)]
    if payload is not None:
        directives += [
            'header = "Content-Type: application/json"',
            "data-binary = " + json.dumps(json.dumps(payload, separators=(",", ":"))),
        ]
    output = docker_call(
        docker,
        [
            "exec",
            "-i",
            node,
            "curl",
            "--disable",
            "--silent",
            "--show-error",
            "--noproxy",
            "*",
            "--max-time",
            "20",
            "--cacert",
            ca,
            "--config",
            "-",
            "--request",
            method,
            "--write-out",
            "\n%{http_code}",
            "https://127.0.0.1:9200" + path,
        ],
        ("\n".join(directives) + "\n").encode(),
    )
    content, _, status = output.rpartition(b"\n")
    value = json.loads(content)
    if not status.isdigit() or not isinstance(value, dict):
        raise RuntimeError("Unexpected response from Elasticsearch")
    return int(status), value


def ensure_owned(docker: str, node: str, auth: str, ca: str, kind: str, name: str) -> None:
    """Refuse to replace an existing role or user that was configured outside this tool."""
    code, value = request(docker, node, auth, ca, "GET", f"/_security/{kind}/{name}")
    if code == 404:
        return
    if code != 200 or value.get(name, {}).get("metadata") != OWNER:
        raise RuntimeError(f"Refused {kind} {name} on {node}: ownership check failed (HTTP {code})")


def check_node(docker: str, node: str) -> None:
    """Require a local, network-isolated container and a confidential credential mount."""
    raw = docker_call(docker, ["inspect", "--format", "{{json .HostConfig}}", node])
    config = json.loads(raw)
    if config.get("NetworkMode") != "none":
        raise RuntimeError(f"{node} requires network_mode=none")
    script = (
        'set -eu; test "$(stat -f -c %T /run/cm4)" = tmpfs; '
        'test "$(stat -c %a /run/cm4)" = 700; test -w /run/cm4'
    )
    docker_call(docker, ["exec", node, "sh", "-c", script])


def apply_node(docker: str, node: str, roles: dict[str, dict[str, Any]], ca: str) -> None:
    """Install managed principals and atomically publish their private curl configurations."""
    password = getpass.getpass(f"Existing elastic password for {node}: ")
    auth = base64.b64encode(f"elastic:{password}".encode()).decode("ascii")
    for role in roles:
        for kind in ("user", "role"):
            ensure_owned(docker, node, auth, ca, kind, role)
    for role, definition in roles.items():
        secret = secrets.token_hex(32)
        for kind, body in (
            ("role", definition),
            ("user", {"password": secret, "roles": [role], "metadata": OWNER}),
        ):
            code, _ = request(docker, node, auth, ca, "PUT", f"/_security/{kind}/{role}", body)
            if code not in (200, 201):
                raise RuntimeError(f"Provisioning {kind} {role} on {node} failed (HTTP {code})")
        # Pass the destination as an argument and credential bytes over stdin.
        install = """set -eu
umask 077
tmp=$(mktemp /run/cm4/.credential.XXXXXXXX)
trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
chmod 600 "$tmp"
mv -f "$tmp" "$1"
"""
        path = f"/run/cm4/{role}.curlrc"
        docker_call(
            docker,
            ["exec", "-i", node, "sh", "-c", install, "bootstrap", path],
            f'user = "{role}:{secret}"\n'.encode(),
        )


def main() -> int:
    """Print a plan or provision the isolated nodes when explicitly requested."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", required=True, help="Exact existing Workbench destination index")
    parser.add_argument("--release-user", required=True, help="Release adapter's curlrc basename")
    parser.add_argument(
        "--ca",
        default="/usr/share/elasticsearch/config/certs/http_ca.crt",
        help="CA certificate path inside each node",
    )
    parser.add_argument(
        "--apply", action="store_true", help="Rotate the dedicated managed credentials"
    )
    args = parser.parse_args()
    try:
        plan = build_plan(args.index, args.release_user)
        if not args.apply:
            print(json.dumps(plan, indent=2))
            return 0
        if not sys.stdin.isatty():
            raise RuntimeError(
                "An interactive terminal is required to enter administrator passwords"
            )
        ca = PurePosixPath(args.ca)
        if not ca.is_absolute() or ".." in ca.parts:
            raise ValueError("Use an absolute in-container CA certificate path")
        docker = shutil.which("docker")
        if docker is None:
            raise RuntimeError("Docker CLI unavailable")
        # Refuse remote contexts before transmitting either node's admin credentials.
        endpoint = (
            docker_call(docker, ["context", "inspect", "--format", "{{.Endpoints.docker.Host}}"])
            .decode()
            .strip()
        )
        selected_host = os.environ.get("DOCKER_HOST", endpoint)
        if not all(
            host.startswith(("unix:///", "npipe:////./pipe/")) for host in (selected_host, endpoint)
        ):
            raise RuntimeError("A local Docker socket or named pipe is required")
        for node in plan:
            check_node(docker, node)
        for node, roles in plan.items():
            apply_node(docker, node, roles, str(ca))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Bootstrap stopped: {exc}", file=sys.stderr)
        return 1
    print("Workbench credentials installed on both nodes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
