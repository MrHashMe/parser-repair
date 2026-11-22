"""Shared pytest fixtures with Windows `0o444` teardown cleanup and isolated storage."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from parser_repair import ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.outbox import OutboxWriter, empty_timings_ms
from parser_repair.core.platform_io import make_writable_for_cleanup
from parser_repair.core.schemas import SchemaRegistry, utc_now_iso


def _unlock_tree(root: Path) -> None:
    if not root.exists():
        return
    for entry in root.rglob("*"):
        if entry.is_file():
            try:
                make_writable_for_cleanup(entry)
            except OSError:
                continue


@pytest.fixture(autouse=True)
def _windows_readonly_teardown(request: pytest.FixtureRequest) -> Iterator[None]:
    """Ensure read-only `0o444` CAS blobs under `tmp_path` can always be unlinked on Windows."""
    tmp_dir: Path | None = None
    if "tmp_path" in request.fixturenames:
        candidate = request.getfixturevalue("tmp_path")
        if isinstance(candidate, Path):
            tmp_dir = candidate
    yield
    if tmp_dir is not None:
        _unlock_tree(tmp_dir)


@pytest.fixture(scope="session")
def project_root() -> Path:
    """Absolute path to repository root."""
    return Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def specs_dir(project_root: Path) -> Path:
    """Absolute path to immutable `docs/specs/` directory."""
    return project_root / "docs" / "specs"


@pytest.fixture(scope="session")
def schemas(specs_dir: Path) -> SchemaRegistry:
    """Session-scoped Draft 2020-12 SchemaRegistry loaded from `docs/specs/`."""
    return SchemaRegistry(specs_dir)


@pytest.fixture()
def workbench_config(project_root: Path, tmp_path: Path) -> Iterator[WorkbenchConfig]:
    """Isolated `WorkbenchConfig` rooted in a temporary `var/` directory."""
    var_dir = tmp_path / "var"
    cfg = WorkbenchConfig(
        project_root=project_root,
        specs_dir=project_root / "docs" / "specs",
        configs_dir=project_root / "configs",
        var_dir=var_dir,
        adapter_mode="mock",
    )
    cfg.ensure_var_dirs()
    cfg.api_token_file.write_text("test-loopback-bearer-token-12345\n", encoding="utf-8")
    cfg.llm_api_key_file.write_text("test-local-llm-key-12345\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(cfg.api_token_file, 0o600)
        os.chmod(cfg.llm_api_key_file, 0o600)
    yield cfg
    _unlock_tree(var_dir)


@pytest.fixture()
def db(workbench_config: WorkbenchConfig) -> Database:
    """Fresh SQLite WAL database initialized verbatim from `docs/specs/schema.sql`."""
    database = Database(workbench_config.db_path, workbench_config.schema_sql_path)
    database.init_schema()
    return database


@pytest.fixture()
def cas(workbench_config: WorkbenchConfig) -> CASStore:
    """Isolated read-only CAS store under temporary `var/cas/`."""
    return CASStore(workbench_config.cas_dir)


@pytest.fixture()
def outbox(
    db: Database,
    workbench_config: WorkbenchConfig,
    schemas: SchemaRegistry,
) -> OutboxWriter:
    """Isolated transactional OutboxWriter bound to temp SQLite DB and JSONL file."""
    return OutboxWriter(
        db=db,
        records_path=workbench_config.records_path,
        lock_path=workbench_config.outbox_lock_path,
        schemas=schemas,
    )


@pytest.fixture()
def make_run_record() -> Callable[..., dict[str, Any]]:
    """Factory producing valid `RunRecord v1` field payloads for `outbox.append_in_tx`."""

    def _factory(**overrides: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "job_id": None,
            "producer": "C9 Activate/restore",
            "created_at": utc_now_iso(),
            "step": "system_event",
            "commit_sha": "abcdef123456",
            "bundle_sha256": ZERO_SHA256_PREFIXED,
            "environment_sha256": ZERO_SHA256_PREFIXED,
            "model_sha256": None,
            "method": None,
            "mode": "system",
            "seed": 42,
            "outcome": "ok",
            "raised_by": None,
            "reason_code": None,
            "cas_digests": [],
            "tokens": None,
            "timings_ms": empty_timings_ms(total_ms=1.5),
            "metrics": {"adapter_is_mock": True},
        }
        base.update(overrides)
        return base

    return _factory
