"""RepairCase v1 builder, read-only metadata stripper, and pre-charge token budget gate (Layer 2).

Enforces strict isolation invariants:
- Strips read-only metadata keys (`if`, `on_failure`, `ignore_failure`, `tag`, `description`)
  from `editable_body` for localized processors and records them in `preserved_metadata_keys`.
- Sets `editable_body=None` whenever `localized=False`.
- Never includes `heldout_lines`, `old_events`, or `oracle` contents (only integer `heldout_count`).
- Validates `RepairCase v1` against `SchemaRegistry`, writes to CAS, renders the escaped
  `<data>` user prompt, and checks `llm.tokenize()` BEFORE any attempt charge — raising
  `WorkbenchError(ReasonCode.CASE_TOO_LONG)` pre-charge if tokens exceed budget (`<= 14,336`).
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Protocol

from parser_repair import ALLOWLIST_VERSION
from parser_repair.adapters.base import LLMAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c4_adapter import escape_data_json, render_user_prompt
from parser_repair.core.cas import CASStore
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
    utc_now_iso,
)
from parser_repair.errors import ReasonCode, WorkbenchError

PRESERVED_METADATA_KEYS: tuple[str, ...] = (
    "if",
    "on_failure",
    "ignore_failure",
    "tag",
    "description",
)

_MAX_INPUT_TOKENS_HARD_CAP: int = 14336
_MIN_INPUT_TOKENS_SCHEMA: int = 1024


class _CaseBundleLike(Protocol):
    """Structural read-only protocol for CaseBundle avoiding L2 -> L2 imports (ADR-020)."""

    @property
    def case_id(self) -> str:
        """Return unique case identifier."""
        ...

    @property
    def stream(self) -> str:
        """Return target log stream name."""
        ...

    @property
    def base_pipeline(self) -> str:
        """Return base ingest pipeline identifier."""
        ...

    @property
    def base_sha256(self) -> str:
        """Return base pipeline canonical SHA-256 digest."""
        ...

    @property
    def shown_failing(self) -> list[dict[str, Any]]:
        """Return visible failing events."""
        ...

    @property
    def shown_passing(self) -> list[dict[str, Any]]:
        """Return visible passing events."""
        ...

    @property
    def heldout_lines(self) -> list[dict[str, Any]]:
        """Return quarantined held-out events."""
        ...


@dataclass(frozen=True)
class BuiltRepairCase:
    """Validated RepairCase v1 packet, CAS digest, rendered `<data>` prompt, and token count."""

    repair_case: dict[str, Any]
    repair_case_sha256: str
    rendered_user_prompt: str
    input_tokens: int
    max_input_tokens: int
    within_budget: bool


def strip_processor_metadata(
    processor: dict[str, Any],
) -> tuple[dict[str, Any], list[str], str | None]:
    """Strip read-only metadata keys from a processor dict and return `(editable, keys, tag)`."""
    if not isinstance(processor, dict) or len(processor) != 1:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Each pipeline processor must be a single-key object",
            http_status=422,
        )
    proc_type, raw_params = next(iter(processor.items()))
    params_copy = copy.deepcopy(raw_params) if isinstance(raw_params, dict) else {}

    raw_tag = params_copy.get("tag")
    tag: str | None = None
    if isinstance(raw_tag, str):
        tag = raw_tag[:128]

    preserved: list[str] = []
    for meta_key in PRESERVED_METADATA_KEYS:
        if meta_key in params_copy:
            preserved.append(meta_key)
            params_copy.pop(meta_key, None)

    return ({str(proc_type): params_copy}, preserved, tag)


def _escape_data_json(obj: Any) -> str:
    """Serialize canonical JSON escaping XML, line-separator, and Bidi control chars."""
    return escape_data_json(obj)


def _render_user_prompt(
    repair_case: dict[str, Any],
    *,
    attempt_no: int,
    prior_feedback: list[tuple[str, str]] | None = None,
) -> str:
    """Render escaped `<data>` user prompt for a repair attempt."""
    return render_user_prompt(
        repair_case,
        attempt_no=attempt_no,
        prior_feedback=prior_feedback,
    )


def _project_visible_line(item: dict[str, Any]) -> dict[str, Any]:
    """Project strictly the 4 RepairCase v1 line keys (no extra bundle metadata)."""
    expected = item.get("expected")
    return {
        "event_id": str(item["event_id"]),
        "device": str(item["device"])[:128],
        "message": str(item["message"])[:8192],
        "expected": copy.deepcopy(expected) if isinstance(expected, dict) else {},
    }


def _parse_pointer_index(pointer: str) -> int | None:
    """Parse integer processor index from a `/processors/<N>` JSON pointer."""
    if not isinstance(pointer, str) or not pointer.startswith("/processors/"):
        return None
    suffix = pointer[len("/processors/") :]
    if suffix.isdigit():
        return int(suffix)
    return None


def build_and_check_budget(
    *,
    job_id: str,
    bundle: _CaseBundleLike,
    base_pipeline_body: dict[str, Any],
    suspects: list[dict[str, Any]],
    hints: list[str],
    system_prompt_text: str,
    llm: LLMAdapter,
    max_input_tokens: int,
    schemas: SchemaRegistry,
    cas: CASStore,
    config: WorkbenchConfig,
    attempt_feedback: list[tuple[str, str]] | None = None,
    attempt_no: int = 1,
    raise_on_exceeded: bool = True,
) -> BuiltRepairCase:
    """Build & validate `RepairCase v1`, write to CAS, and enforce pre-charge token cap."""
    cleaned_base = strip_es_pipeline_timestamps(base_pipeline_body)
    base_sha256 = sha256_prefixed(canonical_json_bytes(cleaned_base))

    processors = cleaned_base.get("processors")
    if not isinstance(processors, list) or len(processors) == 0:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            "Base pipeline must contain at least one processor",
            http_status=422,
        )

    clean_suspects: list[dict[str, Any]] = []
    localized_indices: set[int] = set()
    for raw_s in suspects[:3]:
        ptr = str(raw_s["pointer"])
        idx = _parse_pointer_index(ptr)
        if idx is not None and 0 <= idx < len(processors):
            localized_indices.add(idx)
            clean_suspects.append(
                {
                    "rank": int(raw_s["rank"]),
                    "pointer": ptr,
                    "divergence_kind": str(raw_s["divergence_kind"]),
                }
            )

    pipeline_excerpt: list[dict[str, Any]] = []
    for i, proc in enumerate(processors):
        editable, preserved_keys, tag = strip_processor_metadata(proc)
        is_localized = i in localized_indices
        pipeline_excerpt.append(
            {
                "pointer": f"/processors/{i}",
                "tag": tag,
                "localized": is_localized,
                "editable_body": editable if is_localized else None,
                "preserved_metadata_keys": preserved_keys,
            }
        )

    shown_failing = [_project_visible_line(item) for item in bundle.shown_failing[:5]]
    shown_passing = [_project_visible_line(item) for item in bundle.shown_passing[:5]]
    clean_hints = [str(h).strip()[:500] for h in hints if str(h).strip()][:20]

    effective_cap = min(int(max_input_tokens), _MAX_INPUT_TOKENS_HARD_CAP)
    schema_budget = max(_MIN_INPUT_TOKENS_SCHEMA, effective_cap)
    job_budget_s = max(1, min(900, int(config.job_budget_s)))

    repair_case: dict[str, Any] = {
        "schema": "RepairCase v1",
        "job_id": job_id,
        "producer": "RepairCase builder",
        "created_at": utc_now_iso(),
        "case_id": bundle.case_id,
        "stream": bundle.stream,
        "base_pipeline": bundle.base_pipeline,
        "base_sha256": base_sha256,
        "allowlist_version": ALLOWLIST_VERSION,
        "pipeline_excerpt": pipeline_excerpt,
        "suspects": clean_suspects,
        "shown_failing": shown_failing,
        "shown_passing": shown_passing,
        "heldout_count": len(bundle.heldout_lines),
        "hints": clean_hints,
        "budgets": {
            "attempts_max": 3,
            "job_budget_s": job_budget_s,
            "input_token_budget": schema_budget,
        },
    }

    schemas.validate("RepairCase v1", repair_case)
    repair_case_sha256 = cas.put_json(repair_case)

    rendered_user_prompt = _render_user_prompt(
        repair_case,
        attempt_no=attempt_no,
        prior_feedback=attempt_feedback,
    )
    # Token budget note (ADR-033 / MED-3): `effective_cap <= 14,336` caps raw system + user
    # prompt tokens, intentionally reserving >= 2,048 tokens of headroom inside a 16,384+
    # context window for chat-template role framing and completion (`max_tokens = 2,048`).
    # `llama-server` compiles `C4Request v1.response_format` JSON Schema server-side into
    # a GBNF grammar outside the prompt token stream.
    input_tokens = llm.tokenize(f"{system_prompt_text}\n{rendered_user_prompt}")
    within_budget = input_tokens <= effective_cap

    if not within_budget and raise_on_exceeded:
        raise WorkbenchError(
            ReasonCode.CASE_TOO_LONG,
            f"RepairCase prompt exceeds input token budget ({input_tokens} > {effective_cap})",
            http_status=422,
            context={
                "input_tokens": input_tokens,
                "max_input_tokens": effective_cap,
                "repair_case_sha256": repair_case_sha256,
            },
        )

    return BuiltRepairCase(
        repair_case=repair_case,
        repair_case_sha256=repair_case_sha256,
        rendered_user_prompt=rendered_user_prompt,
        input_tokens=input_tokens,
        max_input_tokens=effective_cap,
        within_budget=within_budget,
    )


__all__ = [
    "PRESERVED_METADATA_KEYS",
    "BuiltRepairCase",
    "build_and_check_budget",
    "strip_processor_metadata",
]
