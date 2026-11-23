"""Live Docker Elasticsearch 9.5.x adapter via `docker exec -i` + stdin curl (ADR-011).

Executes HTTPS requests inside `--network none` ES containers (`eval-es` and
`sandbox-es`) reading role credentials strictly from `0600` per-role curl config
files on `0700` tmpfs `/run/cm4` — zero secrets ever appear in process argv.
"""

from __future__ import annotations

import json
import logging
import math
import re
import shutil
import subprocess
import uuid
from typing import Any, Literal

from parser_repair.adapters.base import AdapterMeta
from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

_ROLE_READ = "l15-read"
_ROLE_G5_SIM = "l15-g5-sim"
_ROLE_C9 = "l15-c9"
_VALID_ROLES = frozenset({_ROLE_READ, _ROLE_G5_SIM, _ROLE_C9})
_CONTAINER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_PIPELINE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}\Z")
_INDEX_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}\Z")


class DockerESAdapter:
    """Live ESAdapter invoking container-local curl over `docker exec -i`."""

    def __init__(
        self,
        eval_container: str = "eval-es",
        sandbox_container: str = "sandbox-es",
        *,
        timeout_s: float = 30.0,
        curl_config_dir: str = "/run/cm4",
        ca_cert_path: str | None = None,
        allow_insecure_tls: bool = False,
    ) -> None:
        """Configure Docker ES container names, curl timeout, and TLS verification policy."""
        for label, cname in (
            ("eval_container", eval_container),
            ("sandbox_container", sandbox_container),
        ):
            if not isinstance(cname, str) or _CONTAINER_NAME_RE.fullmatch(cname) is None:
                raise ValueError(f"Invalid Docker container name for {label}: {cname!r}")
        parsed_timeout = float(timeout_s)
        if not math.isfinite(parsed_timeout) or parsed_timeout <= 0.0:
            raise ValueError(f"DockerESAdapter timeout_s must be finite and > 0: {timeout_s!r}")

        self.meta: AdapterMeta = AdapterMeta(mode="live", is_mock=False, label="docker-es")
        self._containers: dict[str, str] = {
            "eval-es": eval_container,
            "sandbox-es": sandbox_container,
        }
        self._timeout_s = parsed_timeout
        self._curl_config_dir = curl_config_dir.rstrip("/")
        self._ca_cert_path: str | None = (
            ca_cert_path.strip() if isinstance(ca_cert_path, str) and ca_cert_path.strip() else None
        )
        self._allow_insecure_tls: bool = bool(allow_insecure_tls)

    def _validate_role(self, role: str) -> None:
        """Ensure `role` belongs to the closed least-privilege ES role set."""
        if role not in _VALID_ROLES:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"Invalid ES role: {role}",
                http_status=403,
            )

    def _build_curl_command(
        self,
        node: Literal["eval-es", "sandbox-es"],
        role: str,
        method: str,
        api_path: str,
        tls_args: list[str],
        payload: dict[str, Any] | None,
    ) -> tuple[list[str], bytes | None]:
        """Build container-local `docker exec -i curl` command and optional JSON stdin bytes."""
        docker_bin = shutil.which("docker")
        if docker_bin is None:
            logger.error("docker CLI binary not found on PATH for ES node %s", node)
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "docker CLI binary not found on PATH",
                http_status=503,
                context={"node": node},
            )
        container = self._containers[node]
        curlrc = f"{self._curl_config_dir}/{role}.curlrc"
        max_time_s = str(max(1, int(self._timeout_s)))
        cmd = [
            docker_bin,
            "exec",
            "-i",
            container,
            "curl",
            "-sS",
            "--noproxy",
            "*",
            "--globoff",
            "--max-time",
            max_time_s,
            *tls_args,
            "-K",
            curlrc,
            "-X",
            method,
            "-H",
            "Content-Type: application/json",
            "-w",
            "\n%{http_code}",
        ]
        stdin_bytes: bytes | None = None
        if payload is not None:
            cmd.extend(["--data-binary", "@-"])
            stdin_bytes = json.dumps(
                payload, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
        cmd.append(f"https://127.0.0.1:9200{api_path}")
        return cmd, stdin_bytes

    def _run_docker_curl(
        self,
        node: Literal["eval-es", "sandbox-es"],
        method: str,
        api_path: str,
        cmd: list[str],
        stdin_bytes: bytes | None,
    ) -> bytes:
        """Execute `docker exec -i curl` subprocess and return raw stdout bytes."""
        try:
            proc = subprocess.run(  # noqa: S603
                cmd,
                input=stdin_bytes,
                capture_output=True,
                timeout=self._timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            logger.warning("ES docker exec timed out on %s (%s %s)", node, method, api_path)
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES docker exec timed out on {node}",
                http_status=503,
                context={"node": node, "timeout_s": self._timeout_s},
            ) from exc
        except OSError as exc:
            logger.error("ES docker exec OS failure on %s: %s", node, exc)
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES docker exec OS failure on {node}: {exc}",
                http_status=503,
                context={"node": node},
            ) from exc

        if proc.returncode != 0:
            logger.warning(
                "ES docker exec returned rc=%d on %s (%s %s)",
                proc.returncode,
                node,
                method,
                api_path,
            )
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES docker exec failed on {node} (rc={proc.returncode})",
                http_status=503,
                context={"node": node, "returncode": proc.returncode},
            )
        return proc.stdout

    @staticmethod
    def _parse_curl_stdout(node: str, raw_stdout: bytes) -> tuple[str, int]:
        """Split raw curl stdout into response body text and integer HTTP status code."""
        raw = raw_stdout.decode("utf-8", errors="replace").rstrip("\r\n")
        body_text, _, code_text = raw.rpartition("\n")
        try:
            http_status = int(code_text.strip())
        except ValueError as exc:
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                f"Malformed HTTP status from ES curl on {node}",
                http_status=503,
            ) from exc
        return body_text, http_status

    @staticmethod
    def _decode_json_body(node: str, body_text: str) -> dict[str, Any]:
        """Decode optional JSON object response body from ES curl output."""
        if not body_text.strip():
            return {}
        try:
            loaded = json.loads(body_text)
        except json.JSONDecodeError as exc:
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                f"ES returned non-JSON body on {node}",
                http_status=503,
            ) from exc
        if not isinstance(loaded, dict):
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                f"ES returned non-object JSON body on {node}",
                http_status=503,
            )
        return loaded

    def _exec_curl(
        self,
        node: Literal["eval-es", "sandbox-es"],
        role: str,
        method: str,
        api_path: str,
        payload: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Execute an authenticated container-local HTTPS request via `docker exec -i curl`."""
        self._validate_role(role)
        if self._ca_cert_path is not None:
            tls_args = ["--cacert", self._ca_cert_path]
        elif self._allow_insecure_tls:
            logger.warning(
                "DockerESAdapter using insecure TLS (-k) for %s %s on %s (allow_insecure_tls=True)",
                method,
                api_path,
                node,
            )
            tls_args = ["-k"]
        else:
            logger.error(
                "DockerESAdapter refusing HTTPS request to %s without CA cert "
                "or allow_insecure_tls=True",
                node,
            )
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                (
                    "TLS CA certificate required "
                    "(set ES_CA_CERT_PATH or explicit allow_insecure_tls=True)"
                ),
                http_status=503,
                context={"node": node},
            )

        cmd, stdin_bytes = self._build_curl_command(
            node, role, method, api_path, tls_args, payload
        )
        raw_stdout = self._run_docker_curl(node, method, api_path, cmd, stdin_bytes)
        body_text, http_status = self._parse_curl_stdout(node, raw_stdout)

        if http_status in (401, 403):
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES returned HTTP {http_status} for role {role} on {node}",
                http_status=http_status,
                context={"node": node, "role": role},
            )
        if http_status == 404:
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                f"ES resource not found on {node}: {api_path}",
                http_status=404,
            )
        if http_status >= 500:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES returned HTTP {http_status} on {node}",
                http_status=503,
            )
        if not (200 <= http_status < 300):
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                f"ES returned HTTP {http_status} on {node}",
                http_status=503,
                context={"node": node, "http_status": http_status},
            )

        return http_status, self._decode_json_body(node, body_text)

    def health(self, node: Literal["eval-es", "sandbox-es"]) -> bool:
        """Return True iff target ES node reports cluster health `green` or `yellow`."""
        try:
            status, body = self._exec_curl(node, _ROLE_READ, "GET", "/_cluster/health")
        except WorkbenchError:
            return False
        return status == 200 and body.get("status") in ("green", "yellow")

    def simulate_pipeline(
        self,
        node: Literal["eval-es", "sandbox-es"],
        role: str,
        pipeline: dict[str, Any],
        docs: list[dict[str, Any]],
        *,
        verbose: bool = False,
    ) -> dict[str, Any]:
        """Run `POST /_ingest/pipeline/_simulate` on `node` using `l15-read` or `l15-g5-sim`."""
        if role not in (_ROLE_READ, _ROLE_G5_SIM):
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES 403 Forbidden: role {role} cannot simulate pipeline on {node}",
                http_status=403,
                context={"node": node, "role": role},
            )
        query = "?verbose=true" if verbose else ""
        _, body = self._exec_curl(
            node,
            role,
            "POST",
            f"/_ingest/pipeline/_simulate{query}",
            {"pipeline": pipeline, "docs": docs},
        )
        return body

    def simulate_ingest_index(
        self,
        node: Literal["eval-es"],
        role: str,
        index: str,
        pipeline: dict[str, Any],
        docs: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Run ES 9.x G5 `POST /_ingest/{index}/_simulate` with `pipeline_substitutions`."""
        if node != "eval-es" or role != _ROLE_G5_SIM:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES 403 Forbidden: role {role} cannot run G5 simulated ingest on {node}",
                http_status=403,
            )
        if not _INDEX_NAME_RE.fullmatch(index):
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                f"Invalid ES index name: {index}",
                http_status=400,
            )
        tmp_pipeline_id = f"workbench-g5-sim-{uuid.uuid4().hex[:8]}"
        _, body = self._exec_curl(
            node,
            role,
            "POST",
            f"/_ingest/{index}/_simulate?pipeline={tmp_pipeline_id}",
            {
                "pipeline_substitutions": {tmp_pipeline_id: pipeline},
                "docs": docs,
            },
        )
        return body

    def get_index_mapping(
        self,
        node: Literal["eval-es", "sandbox-es"],
        role: str,
        index: str,
    ) -> dict[str, Any]:
        """Fetch destination index mapping JSON from target ES node (`GET /{index}/_mapping`)."""
        if role not in (_ROLE_READ, _ROLE_G5_SIM):
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES 403 Forbidden: role {role} cannot read index mapping on {node}",
                http_status=403,
                context={"node": node, "role": role},
            )
        if not _INDEX_NAME_RE.fullmatch(index):
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                f"Invalid ES index name: {index}",
                http_status=400,
            )
        _, body = self._exec_curl(node, role, "GET", f"/{index}/_mapping")
        if index in body and isinstance(body[index], dict):
            nested = body[index].get("mappings")
            if isinstance(nested, dict):
                return dict(nested)
        if len(body) == 1:
            only_val = next(iter(body.values()))
            if isinstance(only_val, dict) and isinstance(only_val.get("mappings"), dict):
                return dict(only_val["mappings"])
        if isinstance(body.get("mappings"), dict):
            return dict(body["mappings"])
        return body

    def count_index_docs(
        self,
        node: Literal["eval-es"],
        role: str,
        index: str,
    ) -> int:
        """Query `GET /{index}/_count` on `eval-es` to verify zero documents leaked during G5."""
        if node != "eval-es" or role != _ROLE_G5_SIM:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES 403 Forbidden: role {role} cannot count index docs on {node}",
                http_status=403,
            )
        if not _INDEX_NAME_RE.fullmatch(index):
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                f"Invalid ES index name: {index}",
                http_status=400,
            )
        _, body = self._exec_curl(node, role, "GET", f"/{index}/_count")
        raw_count = body.get("count")
        if isinstance(raw_count, bool) or not isinstance(raw_count, int) or raw_count < 0:
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                f"ES _count response missing valid non-negative integer count on {node}",
                http_status=503,
            )
        return raw_count

    def get_pipeline(
        self,
        node: Literal["eval-es", "sandbox-es"],
        role: str,
        pipeline_id: str,
    ) -> dict[str, Any]:
        """Fetch an ingest pipeline definition from `node` and unwrap its top-level envelope."""
        if not _PIPELINE_ID_RE.fullmatch(pipeline_id):
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                f"Invalid pipeline_id: {pipeline_id}",
                http_status=400,
            )
        _, body = self._exec_curl(node, role, "GET", f"/_ingest/pipeline/{pipeline_id}")
        # Unwrap ES's {pipeline_id: {description, processors, *_date_millis}} envelope
        if pipeline_id in body and isinstance(body[pipeline_id], dict):
            return dict(body[pipeline_id])
        return body

    def put_pipeline(
        self,
        node: Literal["sandbox-es"],
        role: str,
        pipeline_id: str,
        body: dict[str, Any],
    ) -> dict[str, Any]:
        """Write an ingest pipeline strictly on `sandbox-es` under the `l15-c9` role."""
        if node != "sandbox-es" or role != _ROLE_C9:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"ES 403 Forbidden: role {role} cannot PUT pipeline on {node}",
                http_status=403,
            )
        if not _PIPELINE_ID_RE.fullmatch(pipeline_id):
            raise WorkbenchError(
                ReasonCode.ES_ERROR,
                f"Invalid pipeline_id: {pipeline_id}",
                http_status=400,
            )
        _, resp = self._exec_curl(
            node,
            role,
            "PUT",
            f"/_ingest/pipeline/{pipeline_id}",
            body,
        )
        return resp
