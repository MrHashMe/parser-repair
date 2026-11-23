"""Layer 0 typing.Protocol contracts for pluggable ES and LLM adapters.

Both live adapters (Docker ES, loopback llama-server HTTP) and real-logic
Tier-1 deterministic simulators implement these protocols identically, exposing
explicit AdapterMeta transparency flags for Grading Principle 6 labeling.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Literal, Protocol, runtime_checkable

AdapterMode = Literal["live", "mock"]


@dataclass(frozen=True)
class AdapterMeta:
    """Explicit runtime metadata identifying live vs. Tier-1 simulated adapters."""

    mode: AdapterMode
    is_mock: bool
    label: str


@dataclass(frozen=True)
class LLMCompletionResult:
    """Bounded completion payload and Inference-Lens timings returned by I2."""

    raw_bytes: bytes
    prefill_ms: float
    decode_ms: float
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    finish_reason: str
    tokens_per_second: float


@runtime_checkable
class ESAdapter(Protocol):
    """Protocol for Elasticsearch 9.5.x eval-es and sandbox-es operations."""

    meta: AdapterMeta

    def health(self, node: Literal["eval-es", "sandbox-es"]) -> bool:
        """Return True iff the target ES node responds healthy."""
        ...

    def simulate_pipeline(
        self,
        node: Literal["eval-es", "sandbox-es"],
        role: str,
        pipeline: dict[str, Any],
        docs: list[dict[str, Any]],
        *,
        verbose: bool = False,
    ) -> dict[str, Any]:
        """Run _ingest/pipeline/_simulate on the target node."""
        ...

    def simulate_ingest_index(
        self,
        node: Literal["eval-es"],
        role: str,
        index: str,
        pipeline: dict[str, Any],
        docs: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Run G5 simulated ingest + destination mapping check on eval-es."""
        ...

    def count_index_docs(
        self,
        node: Literal["eval-es"],
        role: str,
        index: str,
    ) -> int:
        """Return live document count for destination index on eval-es (G5 must be 0)."""
        ...

    def get_pipeline(
        self,
        node: Literal["eval-es", "sandbox-es"],
        role: str,
        pipeline_id: str,
    ) -> dict[str, Any]:
        """Fetch an installed ingest pipeline body (including ES timestamps if present)."""
        ...

    def get_index_mapping(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Fetch destination index mapping from ES (`(node, role, index)` or legacy `(index)`)."""
        ...

    def put_pipeline(
        self,
        node: Literal["sandbox-es"],
        role: str,
        pipeline_id: str,
        body: dict[str, Any],
    ) -> dict[str, Any]:
        """Install an ingest pipeline on sandbox-es; requires role == l15-c9."""
        ...


@runtime_checkable
class LLMAdapter(Protocol):
    """Protocol for local llama-server (127.0.0.1:8080) or deterministic mock proposer."""

    meta: AdapterMeta

    def health(self) -> bool:
        """Return True iff the inference server responds healthy."""
        ...

    def verify_pid_liveness(self) -> bool:
        """Verify inference server process liveness before invoking I2 (ADR-022)."""
        ...

    def tokenize(self, text: str) -> int:
        """Count exact/approximated prompt tokens prior to charging an attempt."""
        ...

    def chat_completions(
        self,
        request_payload: dict[str, Any],
        *,
        timeout_s: float,
        max_read_bytes: int = 65536,
        cancel_event: threading.Event | None = None,
    ) -> LLMCompletionResult:
        """Send a C4Request v1 completion request and return bounded raw_bytes."""
        ...
