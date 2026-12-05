"""Register test-owned bootstrap content separately from operator requests."""

from typing import Any

from parser_repair.config import WorkbenchConfig
from parser_repair.core.schemas import (
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)


def enroll_baseline(
    cfg: WorkbenchConfig, stream: str, pipeline_id: str, body: dict[str, Any]
) -> None:
    """Pin the synthetic package used by this scenario in its isolated deployment."""
    spec = cfg.default_stream_fixtures.setdefault(pipeline_id, {})
    spec["stream"] = stream
    spec["baseline_sha256"] = sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(body)))
