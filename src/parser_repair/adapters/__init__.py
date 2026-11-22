"""Layer 0 adapter protocol contracts for external Elasticsearch and LLM boundaries."""

from __future__ import annotations

from parser_repair.adapters.base import (
    AdapterMeta,
    AdapterMode,
    ESAdapter,
    LLMAdapter,
    LLMCompletionResult,
)

__all__ = [
    "AdapterMeta",
    "AdapterMode",
    "ESAdapter",
    "LLMAdapter",
    "LLMCompletionResult",
]
