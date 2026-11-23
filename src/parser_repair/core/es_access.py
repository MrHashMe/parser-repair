"""Layer 1 sole Elasticsearch access chokepoint (ADR-020).

Read operations are exposed via ESReadClient using strictly least-privilege roles
(l15-read and l15-g5-sim). The sole pipeline write entrypoint write_pipeline_c9_only
and ROLE_C9 are AST-restricted to core/c9_release.py by tools/ast_check.py.
"""

from __future__ import annotations

import inspect
from typing import Any, Literal

from parser_repair.adapters.base import AdapterMeta, ESAdapter
from parser_repair.core.schemas import canonical_json_bytes, sha256_prefixed
from parser_repair.errors import ReasonCode, WorkbenchError

ROLE_READ: str = "l15-read"
ROLE_G5_SIM: str = "l15-g5-sim"
ROLE_C9: str = "l15-c9"


class ESReadClient:
    """Read-only and G5 simulation Elasticsearch gateway; never holds write privileges."""

    def __init__(self, adapter: ESAdapter) -> None:
        """Bind read-only gateway to `adapter` and cache its honesty metadata."""
        self._adapter = adapter
        self.meta: AdapterMeta = adapter.meta

    def health(self, node: Literal["eval-es", "sandbox-es"]) -> bool:
        """Check target ES node health without modifying state."""
        return self._adapter.health(node)

    def simulate(
        self,
        node: Literal["eval-es", "sandbox-es"],
        pipeline: dict[str, Any],
        docs: list[dict[str, Any]],
        *,
        verbose: bool = False,
    ) -> dict[str, Any]:
        """Run pipeline simulation using least-privilege ROLE_READ."""
        return self._adapter.simulate_pipeline(
            node,
            ROLE_READ,
            pipeline,
            docs,
            verbose=verbose,
        )

    def simulate_pipeline(
        self,
        node: Literal["eval-es", "sandbox-es"],
        pipeline: dict[str, Any],
        docs: list[dict[str, Any]],
        *,
        verbose: bool = False,
    ) -> dict[str, Any]:
        """Alias for simulate() preserving explicit read-only semantics."""
        return self.simulate(node, pipeline, docs, verbose=verbose)

    def simulate_index_mapping(
        self,
        index: str,
        pipeline: dict[str, Any],
        docs: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Run G5 simulated ingest + destination mapping validation on eval-es."""
        return self._adapter.simulate_ingest_index(
            "eval-es",
            ROLE_G5_SIM,
            index,
            pipeline,
            docs,
        )

    def simulate_ingest(
        self,
        index: str,
        pipeline: dict[str, Any],
        docs: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Alias for simulate_index_mapping() on eval-es using ROLE_G5_SIM."""
        return self.simulate_index_mapping(index, pipeline, docs)

    def count_index_docs(self, index: str) -> int:
        """Verify destination index document count on eval-es using ROLE_G5_SIM."""
        return self._adapter.count_index_docs("eval-es", ROLE_G5_SIM, index)

    def get_index_count(self, index: str) -> int:
        """Alias for count_index_docs() on eval-es using ROLE_G5_SIM."""
        return self.count_index_docs(index)

    def get_pipeline(
        self,
        node: Literal["eval-es", "sandbox-es"],
        pipeline_id: str,
    ) -> dict[str, Any]:
        """Fetch pipeline definition from target node using ROLE_READ."""
        return self._adapter.get_pipeline(node, ROLE_READ, pipeline_id)

    def get_index_mapping(
        self,
        index: str,
        *,
        node: Literal["eval-es", "sandbox-es"] = "eval-es",
    ) -> dict[str, Any]:
        """Fetch destination index mapping from target ES node using least-privilege ROLE_READ."""
        getter = getattr(self._adapter, "get_index_mapping", None)
        if not callable(getter):
            return {}
        try:
            pos_params = [
                p
                for p in inspect.signature(getter).parameters.values()
                if p.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
        except (TypeError, ValueError):
            pos_params = []
        result = getter(node, ROLE_READ, index) if len(pos_params) >= 3 else getter(index)
        return dict(result) if isinstance(result, dict) else {}

    def get_index_template_hash(self, index: str) -> str:
        """Compute canonical SHA-256 hash of destination index mapping/template on eval-es."""
        getter = getattr(self._adapter, "get_index_mapping", None)
        if callable(getter):
            mapping = self.get_index_mapping(index, node="eval-es")
            return sha256_prefixed(canonical_json_bytes(mapping))
        return sha256_prefixed(canonical_json_bytes({"index": index}))


def write_pipeline_c9_only(
    adapter: ESAdapter,
    pipeline_id: str,
    body: dict[str, Any],
    *,
    role: str = ROLE_C9,
) -> dict[str, Any]:
    """Sole AST-guarded entrypoint permitted to PUT pipelines on sandbox-es.

    Importable exclusively by core/c9_release.py under ADR-020. Rejects any
    non-C9 role fail-closed with HTTP 403 before invoking the underlying adapter.
    """
    if role != ROLE_C9:
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "Forbidden ES write role",
            http_status=403,
            context={"role": role, "pipeline_id": pipeline_id},
        )
    return adapter.put_pipeline("sandbox-es", role, pipeline_id, body)
