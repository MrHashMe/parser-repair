"""Start, seed, inspect and remove the two isolated Elasticsearch nodes used for live runs.

    python -m scripts.live_stack up       start eval-es and sandbox-es (keep them if running,
                                          start them again if stopped) and install the
                                          least-privilege users
    python -m scripts.live_stack seed --case <case.json>   install one case's index and base parser
    python -m scripts.live_stack status   print the facts an evidence file needs
    python -m scripts.live_stack down     remove the nodes this script created

Both nodes run the locally cached, digest-pinned image named by ES_IMAGE_REF with no network.
The administrator password is generated inside the container, held in memory for one command,
and never written to disk, a command line or the environment.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from infra.terraform.bootstrap_es import apply_node, build_plan, check_node, docker_call, request
from parser_repair.adapters.es_docker import to_es_native
from parser_repair.core.es_access import ROLE_C9, ROLE_READ
from scripts import corpus_specs
from tools.validate_iac import check_local_es_image

CA = "/usr/share/elasticsearch/config/certs/http_ca.crt"
NODES = ("eval-es", "sandbox-es")
LABEL = "parser-repair.live-stack=1"
FIXTURES = Path(__file__).resolve().parents[1] / "configs" / "fixtures"


def _docker() -> str:
    docker = shutil.which("docker")
    if docker is None:
        raise RuntimeError("Docker CLI unavailable")
    return docker


def _fixture_indices() -> list[str]:
    """Every destination index named by a shipped case; the roles are limited to these names."""
    cases = FIXTURES.glob("benchmark_cases*/case_*.json")
    return sorted({json.loads(p.read_bytes())["index_name"] for p in cases}
                  | set(corpus_specs.INDICES))


def _admin_password(docker: str, node: str) -> str:
    """Rotate the built-in administrator password and return the new one (memory only)."""
    reset = ["exec", node, "bin/elasticsearch-reset-password", "-u", "elastic", "-b", "-s"]
    for _ in range(30):  # the security index may still be starting
        try:
            return docker_call(docker, reset).decode().strip()
        except RuntimeError:
            time.sleep(4)
    raise RuntimeError(f"Could not obtain an administrator credential on {node}")


def admin_auth(docker: str, node: str) -> str:
    """Return a fresh administrator Basic credential for operator-only seeding calls."""
    return base64.b64encode(f"elastic:{_admin_password(docker, node)}".encode()).decode("ascii")


def _wait_listening(docker: str, node: str) -> None:
    probe = ["exec", node, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--cacert", CA,
             "https://127.0.0.1:9200/"]
    for _ in range(90):
        try:
            if docker_call(docker, probe) == b"401":
                return
        except RuntimeError:
            pass
        time.sleep(2)
    raise RuntimeError(f"{node} did not start listening with TLS and authentication enabled")


def up(image: str) -> None:
    """Start both nodes from the verified image and install the three least-privilege users."""
    problems = check_local_es_image(image)
    if problems:
        raise RuntimeError("; ".join(problems))
    docker = _docker()
    indices = _fixture_indices()
    plan = build_plan(indices[0], ROLE_C9)
    for index in indices:
        build_plan(index, ROLE_C9)  # validates each name
    for roles in plan.values():
        for role in roles.values():
            for grant in role["indices"]:
                grant["names"] = indices
    for node in NODES:
        mine = ["--filter", f"name=^{node}$", "--filter", f"label={LABEL}"]
        if docker_call(docker, ["ps", "-q", *mine]).strip():
            continue  # already running: only its roles are refreshed below
        if docker_call(docker, ["ps", "-aq", *mine]).strip():
            # stopped, as after a restart of the computer: start the same container again; its
            # credential files went with its tmpfs and are written again below
            docker_call(docker, ["start", node])
            continue
        docker_call(docker, [
            "run", "-d", "--name", node, "--label", LABEL, "--network", "none", "--memory", "2g",
            "--tmpfs", "/run/cm4:rw,noexec,nosuid,size=1m,mode=0700,uid=1000,gid=0",
            "-e", "discovery.type=single-node", "-e", "ES_JAVA_OPTS=-Xms1g -Xmx1g", image,
        ])
    for node in NODES:
        _wait_listening(docker, node)
        check_node(docker, node)
        apply_node(docker, node, plan[node], CA, _admin_password(docker, node))


def seed_index(docker: str, admin: str, index: str, mapping: dict[str, Any]) -> None:
    """As the operator, (re)create the destination data stream on eval-es with `mapping`."""
    build_plan(index, ROLE_C9)  # refuse wildcard or unsafe names
    # logs-*-* names are data streams in Elasticsearch; a plain index of that name is refused.
    request(docker, "eval-es", admin, CA, "DELETE", f"/_data_stream/{index}")
    template = {"index_patterns": [index], "data_stream": {}, "priority": 500,
                "template": {"settings": {"number_of_replicas": 0}, "mappings": mapping}}
    for method, path, body in (("PUT", f"/_index_template/workbench-{index}", template),
                               ("PUT", f"/_data_stream/{index}", None)):
        code, reply = request(docker, "eval-es", admin, CA, method, path, body)
        if code != 200:
            reason = reply.get("error", {}).get("reason", "")
            raise RuntimeError(f"{method} {path} on eval-es failed (HTTP {code}): {reason}")


def seed_pipeline(docker: str, node: str, admin: str, name: str, body: dict[str, Any]) -> None:
    """As the operator, install the currently deployed parser `name` on `node`."""
    code, _ = request(docker, node, admin, CA, "PUT", f"/_ingest/pipeline/{name}",
                      to_es_native(body))
    if code != 200:
        raise RuntimeError(f"Installing {name} on {node} failed (HTTP {code})")


def seed_case(docker: str, auth: dict[str, str], case: dict[str, Any]) -> None:
    """Install one case's deployment inputs: its destination on eval-es and its deployed
    parser on every node in `auth`."""
    if "eval-es" in auth:
        seed_index(docker, auth["eval-es"], case["index_name"], case["index_mapping"])
    for node, admin in auth.items():
        seed_pipeline(docker, node, admin, case["base_pipeline"], case["base_pipeline_body"])


class SeededLiveES:
    """The live adapter plus operator-level seeding, for benchmark and demo harnesses only.

    The workbench's own adapter has no way to create an index or install a base parser. A
    harness that replays many cases needs both, so it wraps the adapter with the operator's
    in-memory credential. Nothing in src/ constructs this class.
    """

    def __init__(self, inner: Any, docker: str, auth: dict[str, str]) -> None:
        self._inner, self._docker, self._auth = inner, docker, auth
        self.meta = inner.meta

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def seed_pipeline(self, node: str, name: str, body: dict[str, Any]) -> None:
        seed_pipeline(self._docker, node, self._auth[node], name, body)

    def set_index_mapping(self, index: str, mapping: dict[str, Any]) -> None:
        seed_index(self._docker, self._auth["eval-es"], index, mapping)


def status() -> dict[str, Any]:
    """Report container isolation, image identity, engine version and health per node."""
    docker = _docker()
    fmt = "{{.Id}} {{.Image}} {{.State.Running}} {{.HostConfig.NetworkMode}} {{.Config.Image}}"
    report: dict[str, Any] = {}
    for node in NODES:
        cid, image_id, running, network, image = docker_call(
            docker, ["container", "inspect", "--format", fmt, node]
        ).decode().split()
        curl = ["exec", node, "curl", "-sS", "--cacert", CA, "-K", f"/run/cm4/{ROLE_READ}.curlrc"]
        root = json.loads(docker_call(docker, [*curl, "https://127.0.0.1:9200/"]))
        health = json.loads(docker_call(docker, [*curl, "https://127.0.0.1:9200/_cluster/health"]))
        report[node] = {
            "container_id": cid, "image_id": image_id, "image_ref": image,
            "running": running == "true", "network_mode": network,
            "es_version": root["version"]["number"], "cluster_health": health["status"],
        }
    return report


def measured_environment(lock_path: Path, rsigma_bin: str) -> dict[str, Any]:
    """What a result actually ran on, refused unless it is what `configs/env.lock.json` names."""
    lock = json.loads(lock_path.read_bytes())
    engines = status()
    rsigma = subprocess.run([rsigma_bin, "--version"], capture_output=True, text=True,
                            check=True, timeout=30).stdout.split()[1]
    for node, facts in engines.items():
        for key in ("es_version", "image_ref"):
            wanted = lock["es_image_ref" if key == "image_ref" else key]
            if facts[key] != wanted:
                raise RuntimeError(f"{node} runs {facts[key]}; the environment lock names {wanted}")
    if rsigma != lock["rsigma_version"]:
        raise RuntimeError(f"rsigma is {rsigma}; the environment lock names {lock['rsigma_version']}")
    return {"engines": engines, "rsigma_version": rsigma}


def down() -> None:
    """Remove only containers that carry this script's label."""
    docker = _docker()
    for node in NODES:
        owned = docker_call(docker, ["ps", "-aq", "--filter", f"name=^{node}$", "--filter",
                                     f"label={LABEL}"]).strip()
        if owned:
            docker_call(docker, ["rm", "-f", node])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("up", "seed", "status", "down"))
    parser.add_argument("--case", type=Path, help="Case file whose index and base parser to install")
    args = parser.parse_args()
    try:
        if args.command == "up":
            up(os.environ.get("ES_IMAGE_REF", ""))
        elif args.command == "seed":
            if args.case is None:
                parser.error("seed requires --case")
            docker = _docker()
            seed_case(docker, {n: admin_auth(docker, n) for n in NODES},
                      json.loads(args.case.read_bytes()))
        elif args.command == "down":
            down()
        if args.command in ("up", "status"):
            print(json.dumps(status(), indent=2))
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"live_stack stopped: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
