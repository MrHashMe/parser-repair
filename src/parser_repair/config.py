"""12-factor configuration loader and loopback-only guards (Layer 0).

Validates strictly local execution invariants (`127.0.0.1` / `localhost` / `::1`)
so neither the Workbench API nor the LLM client can accidentally bind or call
non-loopback hosts (ADR-018, ADR-030).
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, cast
from urllib.parse import urlparse

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_MOCK_INTERNAL_LLM_HOSTS: frozenset[str] = frozenset({"mock-llm"})
_COMMIT_SHA_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{7,40}$")
_UNSET_PATH: Path = Path("__UNSET_WORKBENCH_PATH__")
_COMMIT_SHA_CACHE: dict[Path, str | None] = {}
_RESOLVED_ROOT_CACHE: dict[Path, Path] = {}
_COMMIT_SHA_CACHE_LOCK: threading.Lock = threading.Lock()


def clear_commit_sha_cache() -> None:
    """Clear cached `git rev-parse` commit SHA lookups (primarily for unit tests)."""
    with _COMMIT_SHA_CACHE_LOCK:
        _COMMIT_SHA_CACHE.clear()
        _RESOLVED_ROOT_CACHE.clear()


def _default_project_root() -> Path:
    """Discover repository root containing `docs/specs` from package path or CWD."""
    candidate = Path(__file__).resolve().parents[2]
    if (candidate / "docs" / "specs").is_dir():
        return candidate
    cwd_candidate = Path.cwd().resolve()
    if (cwd_candidate / "docs" / "specs").is_dir():
        return cwd_candidate
    return candidate


MAX_MANUAL_PATCH_BYTES: int = 65_536


def _default_stream_fixtures() -> dict[str, dict[str, str]]:
    """Return default per-pipeline fixture filenames under `configs/fixtures/`."""
    return {
        "logs-cisco_asa.log-default": {
            "stream": "cisco-asa",
            "base_pipeline": "asa_base_pipeline.json",
            "index_mapping": "asa_index_mapping.json",
            "old_events": "asa_events_old.jsonl",
            "sigma_rules": "sigma_rules_asa.yml",
        }
    }


def _load_stream_registry(root: Path) -> dict[str, dict[str, str]]:
    """Load operator-owned release destinations from the checkout, when configured."""
    path = root / "configs" / "stream_registry.json"
    if not path.is_file():
        return _default_stream_fixtures()
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data:
        raise ValueError("stream_registry.json must map pipeline IDs to reviewed baselines")
    return cast(dict[str, dict[str, str]], data)


def validate_loopback_url(
    url: str,
    label: str = "url",
    *,
    extra_allowed_hosts: frozenset[str] = frozenset(),
) -> tuple[str, str, int, str]:
    """Parse and validate that `url` strictly targets loopback HTTP(S) (ADR-018).

    Returns `(scheme, hostname, port, base_path)`.
    """
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"{label} must use http or https scheme: {url!r}")
    host = parsed.hostname
    allowed_hosts = _LOOPBACK_HOSTS | extra_allowed_hosts
    if host is None or host not in allowed_hosts:
        raise ValueError(f"{label} must target a loopback host (ADR-018): {url!r}")
    default_port = 443 if parsed.scheme == "https" else 80
    port = parsed.port if parsed.port is not None else default_port
    base_path = parsed.path.rstrip("/")
    return parsed.scheme, host, port, base_path


def _is_finite_number(value: object) -> bool:
    """Return True iff `value` is a non-bool finite int or float."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, float):
        return math.isfinite(value)
    return True


def _parse_bool_env(name: str, *, default: bool = False) -> bool:
    """Parse a boolean environment variable with strict fail-closed validation."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    norm = raw.strip().lower()
    if norm in {"1", "true", "yes", "on"}:
        return True
    if norm in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean value for {name}: {raw!r}")


@dataclass(frozen=True)
class WorkbenchConfig:
    """Immutable runtime configuration for all parser-repair subsystems."""

    project_root: Path = field(default_factory=_default_project_root)
    specs_dir: Path = _UNSET_PATH
    configs_dir: Path = _UNSET_PATH
    var_dir: Path = _UNSET_PATH
    adapter_mode: Literal["live", "mock"] = "mock"
    use_http_mock_llm: bool = False
    bind_host: str = "127.0.0.1"
    bind_port: int = 8000
    api_token_file: Path = _UNSET_PATH
    api_url: str | None = None
    approval_token_file: Path | None = None
    llm_base_url: str = "http://127.0.0.1:8080"
    llm_api_key_file: Path = _UNSET_PATH
    llm_model_profile: str = "qwen38_27b"
    eval_es_container: str = "eval-es"
    sandbox_es_container: str = "sandbox-es"
    es_ca_cert_path: str | None = None
    es_allow_insecure_tls: bool = False
    global_seed: int = 42
    job_budget_s: int = 900
    memory_ceiling_bytes: int = int(41.7 * 1024**3)
    c4_timeout_s: float = 240.0
    t2_median_tok_s: float = 22.0
    rsigma_bin: str = "rsigma"
    default_stream_fixtures: dict[str, dict[str, str]] = field(
        default_factory=_default_stream_fixtures
    )

    def __post_init__(self) -> None:
        """Normalize paths and enforce loopback, TLS, boolean, and finite numeric invariants."""
        root = Path(self.project_root)
        object.__setattr__(self, "project_root", root)

        specs = root / "docs" / "specs" if self.specs_dir == _UNSET_PATH else Path(self.specs_dir)
        configs = root / "configs" if self.configs_dir == _UNSET_PATH else Path(self.configs_dir)
        var = root / "var" if self.var_dir == _UNSET_PATH else Path(self.var_dir)

        object.__setattr__(self, "specs_dir", specs)
        object.__setattr__(self, "configs_dir", configs)
        object.__setattr__(self, "var_dir", var)

        token_file = (
            var / "secrets" / "api.token"
            if self.api_token_file == _UNSET_PATH
            else Path(self.api_token_file)
        )
        llm_key_file = (
            var / "secrets" / "llm.key"
            if self.llm_api_key_file == _UNSET_PATH
            else Path(self.llm_api_key_file)
        )
        object.__setattr__(self, "api_token_file", token_file)
        object.__setattr__(self, "llm_api_key_file", llm_key_file)

        if self.adapter_mode not in ("live", "mock"):
            raise ValueError(f"Unsupported adapter_mode: {self.adapter_mode!r}")
        if not isinstance(self.use_http_mock_llm, bool):
            raise ValueError(f"use_http_mock_llm must be bool: {self.use_http_mock_llm!r}")
        if self.bind_host not in _LOOPBACK_HOSTS:
            raise ValueError(
                f"Non-loopback bind_host is forbidden (ADR-018/ADR-030): {self.bind_host!r}"
            )
        if isinstance(self.bind_port, bool) or not isinstance(self.bind_port, int) or not (
            1 <= self.bind_port <= 65535
        ):
            raise ValueError(f"bind_port out of range 1..65535: {self.bind_port}")
        if not isinstance(self.es_allow_insecure_tls, bool):
            raise ValueError(
                f"es_allow_insecure_tls must be bool: {self.es_allow_insecure_tls!r}"
            )
        validate_loopback_url(
            self.llm_base_url,
            "llm_base_url",
            extra_allowed_hosts=(
                _MOCK_INTERNAL_LLM_HOSTS if self.adapter_mode == "mock" else frozenset()
            ),
        )
        if self.api_url is not None:
            validate_loopback_url(self.api_url, "api_url")
        if not _is_finite_number(self.job_budget_s) or self.job_budget_s < 1:
            raise ValueError(f"job_budget_s must be finite and >= 1: {self.job_budget_s}")
        if not _is_finite_number(self.memory_ceiling_bytes) or self.memory_ceiling_bytes < 1:
            raise ValueError(
                f"memory_ceiling_bytes must be finite and >= 1: {self.memory_ceiling_bytes}"
            )
        if not _is_finite_number(self.c4_timeout_s) or self.c4_timeout_s <= 0:
            raise ValueError(f"c4_timeout_s must be finite and > 0: {self.c4_timeout_s}")
        if not _is_finite_number(self.t2_median_tok_s) or self.t2_median_tok_s <= 0:
            raise ValueError(f"t2_median_tok_s must be finite and > 0: {self.t2_median_tok_s}")
        if not isinstance(self.default_stream_fixtures, dict) or not all(
            isinstance(k, str)
            and isinstance(v, dict)
            and all(isinstance(fk, str) and isinstance(fv, str) for fk, fv in v.items())
            for k, v in self.default_stream_fixtures.items()
        ):
            raise ValueError("default_stream_fixtures must map str -> dict[str, str]")
        normalized_fixtures = {
            k: dict(v) for k, v in self.default_stream_fixtures.items()
        }
        object.__setattr__(self, "default_stream_fixtures", normalized_fixtures)

    @property
    def db_path(self) -> Path:
        """Return path to the authoritative SQLite database (`var/jobs.sqlite`)."""
        return self.var_dir / "jobs.sqlite"

    @property
    def cas_dir(self) -> Path:
        """Return path to the read-only CAS object store directory (`var/cas`)."""
        return self.var_dir / "cas"

    @property
    def cases_dir(self) -> Path:
        """Return path to materialized CaseBundle storage (`var/cases`)."""
        return self.var_dir / "cases"

    @property
    def records_path(self) -> Path:
        """Return path to the hash-chained outbox ledger (`var/records/run_records.jsonl`)."""
        return self.var_dir / "records" / "run_records.jsonl"

    @property
    def reports_dir(self) -> Path:
        """Return path to rendered C8 HTML review reports (`var/reports`)."""
        return self.var_dir / "reports"

    @property
    def locks_dir(self) -> Path:
        """Return path to cross-platform lockfiles (`var/locks`)."""
        return self.var_dir / "locks"

    @property
    def secrets_dir(self) -> Path:
        """Return path to runtime secret files (`var/secrets`)."""
        return self.var_dir / "secrets"

    @property
    def backups_dir(self) -> Path:
        """Return path to state backup archives (`var/backups`)."""
        return self.var_dir / "backups"

    @property
    def exports_dir(self) -> Path:
        """Return path to exported evidence archives (`var/exports`)."""
        return self.var_dir / "exports"

    @property
    def worker_lock_path(self) -> Path:
        """Return path to the exclusive worker lockfile."""
        return self.locks_dir / "worker.lock"

    @property
    def activation_lock_path(self) -> Path:
        """Return path to the exclusive C9 activation/restore lockfile."""
        return self.locks_dir / "activation.lock"

    @property
    def outbox_lock_path(self) -> Path:
        """Return path to the exclusive outbox flush lockfile."""
        return self.locks_dir / "outbox.lock"

    @property
    def schema_sql_path(self) -> Path:
        """Return path to the immutable SQLite DDL contract (`docs/specs/schema.sql`)."""
        return self.specs_dir / "schema.sql"

    @property
    def allowlist_path(self) -> Path:
        """Return path to the immutable processor allowlist (`docs/specs/allowlist-1.0.0.json`)."""
        return self.specs_dir / "allowlist-1.0.0.json"

    @property
    def schemas_dir(self) -> Path:
        """Return path to the 14 immutable Draft 2020-12 JSON schemas directory."""
        return self.specs_dir / "schemas"

    @property
    def model_lock_path(self) -> Path:
        """Return path to the model profile lockfile (`configs/model.lock.json`)."""
        return self.configs_dir / "model.lock.json"

    @property
    def env_lock_path(self) -> Path:
        """Return path to the environment pin lockfile (`configs/env.lock.json`)."""
        return self.configs_dir / "env.lock.json"

    @property
    def prompt_path(self) -> Path:
        """Return path to the C4 system prompt file (`configs/c4_system_prompt.txt`)."""
        return self.configs_dir / "c4_system_prompt.txt"

    @classmethod
    def from_env(
        cls,
        project_root: Path | None = None,
        var_dir: Path | None = None,
    ) -> WorkbenchConfig:
        """Build a validated WorkbenchConfig from process environment variables."""
        if project_root is not None:
            root = Path(project_root)
        else:
            raw_project_root = os.getenv("WORKBENCH_PROJECT_ROOT", "").strip()
            root = Path(raw_project_root).resolve() if raw_project_root else _default_project_root()
        if var_dir is not None:
            resolved_var = Path(var_dir)
        else:
            raw_var_dir = os.getenv("WORKBENCH_VAR_DIR", "").strip()
            if raw_var_dir:
                var_candidate = Path(raw_var_dir)
                resolved_var = (
                    var_candidate if var_candidate.is_absolute() else (root / var_candidate)
                )
            else:
                resolved_var = root / "var"

        raw_mode = os.getenv("WORKBENCH_ADAPTER_MODE", "mock").strip().lower()
        if raw_mode not in ("live", "mock"):
            raise ValueError(f"Unsupported WORKBENCH_ADAPTER_MODE: {raw_mode!r}")
        adapter_mode = cast(Literal["live", "mock"], raw_mode)
        use_http_mock_llm = _parse_bool_env("WORKBENCH_USE_HTTP_MOCK_LLM", default=False)

        bind_host = os.getenv("WORKBENCH_BIND_HOST", "127.0.0.1").strip()
        bind_port = int(os.getenv("WORKBENCH_BIND_PORT", "8000"))

        raw_token_file = os.getenv("WORKBENCH_API_TOKEN_FILE", "").strip()
        if raw_token_file:
            token_candidate = Path(raw_token_file)
            api_token_file = (
                token_candidate if token_candidate.is_absolute() else (root / token_candidate)
            )
        else:
            api_token_file = resolved_var / "secrets" / "api.token"

        raw_api_url = os.getenv("WORKBENCH_API_URL", "").strip()
        api_url: str | None = raw_api_url if raw_api_url else None

        llm_base_url = os.getenv("LLM_BASE_URL", "http://127.0.0.1:8080").strip()
        raw_llm_key = os.getenv("LLM_API_KEY_FILE", "").strip()
        if raw_llm_key:
            key_candidate = Path(raw_llm_key)
            llm_api_key_file = (
                key_candidate if key_candidate.is_absolute() else (root / key_candidate)
            )
        else:
            llm_api_key_file = resolved_var / "secrets" / "llm.key"

        raw_es_ca = os.getenv("ES_CA_CERT_PATH", "").strip()
        es_ca_cert_path: str | None = raw_es_ca if raw_es_ca else None
        es_allow_insecure_tls = _parse_bool_env("ES_ALLOW_INSECURE_TLS", default=False)

        raw_job_budget = os.getenv("WORKBENCH_JOB_BUDGET_S", "").strip()
        job_budget_s = int(raw_job_budget) if raw_job_budget else 900

        raw_mem_ceiling = os.getenv("WORKBENCH_MEMORY_CEILING_BYTES", "").strip()
        memory_ceiling_bytes = (
            int(raw_mem_ceiling) if raw_mem_ceiling else int(41.7 * 1024**3)
        )

        raw_c4_timeout = os.getenv("WORKBENCH_C4_TIMEOUT_S", "").strip()
        c4_timeout_s = float(raw_c4_timeout) if raw_c4_timeout else 240.0

        raw_t2_tok_s = os.getenv("WORKBENCH_T2_MEDIAN_TOK_S", "").strip()
        t2_median_tok_s = float(raw_t2_tok_s) if raw_t2_tok_s else 22.0

        return cls(
            project_root=root,
            default_stream_fixtures=_load_stream_registry(root),
            specs_dir=root / "docs" / "specs",
            configs_dir=root / "configs",
            var_dir=resolved_var,
            adapter_mode=adapter_mode,
            use_http_mock_llm=use_http_mock_llm,
            bind_host=bind_host,
            bind_port=bind_port,
            api_token_file=api_token_file,
            api_url=api_url,
            approval_token_file=(
                root / os.environ["WORKBENCH_APPROVAL_TOKEN_FILE"]
                if os.getenv("WORKBENCH_APPROVAL_TOKEN_FILE") else None
            ),
            llm_base_url=llm_base_url,
            llm_api_key_file=llm_api_key_file,
            llm_model_profile=os.getenv("LLM_MODEL_PROFILE", "qwen38_27b").strip(),
            eval_es_container=os.getenv("EVAL_ES_CONTAINER", "eval-es").strip(),
            sandbox_es_container=os.getenv("SANDBOX_ES_CONTAINER", "sandbox-es").strip(),
            es_ca_cert_path=es_ca_cert_path,
            es_allow_insecure_tls=es_allow_insecure_tls,
            global_seed=int(os.getenv("WORKBENCH_SEED", "42")),
            job_budget_s=job_budget_s,
            memory_ceiling_bytes=memory_ceiling_bytes,
            c4_timeout_s=c4_timeout_s,
            t2_median_tok_s=t2_median_tok_s,
            rsigma_bin=os.getenv("RSIGMA_BIN", "rsigma").strip() or "rsigma",
        )

    def ensure_var_dirs(self) -> None:
        """Create the canonical runtime `var/` directory tree if missing."""
        for directory in (
            self.var_dir,
            self.cas_dir,
            self.cases_dir,
            self.records_path.parent,
            self.reports_dir,
            self.locks_dir,
            self.secrets_dir,
            self.backups_dir,
            self.exports_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    def resolve_commit_sha(self) -> str:
        """Return a valid 7-40 char lowercase hex commit SHA from git (cached) or env.lock."""
        raw_root = self.project_root
        with _COMMIT_SHA_CACHE_LOCK:
            resolved_root = _RESOLVED_ROOT_CACHE.get(raw_root)
        if resolved_root is None:
            resolved_root = raw_root.resolve()
            with _COMMIT_SHA_CACHE_LOCK:
                _RESOLVED_ROOT_CACHE[raw_root] = resolved_root

        with _COMMIT_SHA_CACHE_LOCK:
            cached_present = resolved_root in _COMMIT_SHA_CACHE
            git_sha = _COMMIT_SHA_CACHE.get(resolved_root)

        if not cached_present:
            computed: str | None = None
            git_bin = shutil.which("git")
            if git_bin is not None:
                try:
                    proc = subprocess.run(  # noqa: S603
                        [git_bin, "rev-parse", "--short=12", "HEAD"],
                        cwd=str(resolved_root),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        timeout=2.0,
                        check=False,
                    )
                    candidate = proc.stdout.strip().lower()
                    if proc.returncode == 0 and _COMMIT_SHA_RE.fullmatch(candidate):
                        computed = candidate
                except (OSError, subprocess.SubprocessError):
                    pass
            with _COMMIT_SHA_CACHE_LOCK:
                _COMMIT_SHA_CACHE[resolved_root] = computed
            git_sha = computed

        if git_sha is not None:
            return git_sha

        if self.env_lock_path.is_file():
            try:
                data = json.loads(self.env_lock_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    raw_sha = data.get("commit_sha")
                    if isinstance(raw_sha, str) and _COMMIT_SHA_RE.fullmatch(raw_sha.lower()):
                        return raw_sha.lower()
            except (OSError, ValueError):
                pass

        return "0000000"


__all__ = ["WorkbenchConfig", "clear_commit_sha_cache", "validate_loopback_url"]
