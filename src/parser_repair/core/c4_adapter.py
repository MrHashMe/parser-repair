"""C4 Adapter: C4Request v1 wire builder, `<data>` XML escaping & I2 invocation (Layer 2).

Enforces:
- Uniform `<`, `>`, `&` escaping as `\\u003c`, `\\u003e`, `\\u0026` across 100% of serialized
  `<data kind="repair_case">` and `<data kind="attempt">` JSON (including `hints`).
- Single `<data kind="repair_case">` + `<data kind="attempt">` user prompt (no duplicate
  `base_pipeline`).
- OpenAI-compatible `C4Request v1` omitting unused `chat_template_kwargs` / `reasoning_effort`
  (never setting `null`), embedding `c4_raw_reply.v1.schema.json` verbatim, and validating
  against `SchemaRegistry`.
- PID liveness pre-check, `c4_timeout` vs. `< 75%` T2 median throttled `dependency_error`
  classification, exact `raw_bytes` passthrough straight to `c5_linter.lint_raw_reply()`,
  and sanitized `(reason_code, sanitized_path)` feedback tuples for attempts 2-3.
"""

from __future__ import annotations

import inspect
import json
import re
import threading
from dataclasses import dataclass
from typing import Any

from parser_repair.adapters.base import LLMAdapter, LLMCompletionResult
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c5_linter import C5LintResult, lint_raw_reply
from parser_repair.core.cas import CASStore
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
)
from parser_repair.errors import ReasonCode, WorkbenchError

_VALID_REASON_VALUES: frozenset[str] = frozenset(rc.value for rc in ReasonCode)
_GATE_FAILURE_FEEDBACK_TOKENS: frozenset[str] = frozenset(
    {f"gate_g{i}_failed" for i in range(1, 7)}
)
_VALID_FEEDBACK_TOKENS: frozenset[str] = _VALID_REASON_VALUES | _GATE_FAILURE_FEEDBACK_TOKENS
_SAFE_PATH_RE: re.Pattern[str] = re.compile(r"^(/([A-Za-z0-9_.-]+|<unknown:[0-9a-f]{8}>))*$")
_THROTTLE_SPEED_RATIO: float = 0.75
_MAX_HTTP_READ_BYTES: int = 65536
_DATA_JSON_ESCAPE_MAP: dict[int, str] = {
    ord("<"): "\\u003c",
    ord(">"): "\\u003e",
    ord("&"): "\\u0026",
    0x2028: "\\u2028",  # LINE SEPARATOR (Zl)
    0x2029: "\\u2029",  # PARAGRAPH SEPARATOR (Zp)
    0x202A: "\\u202a",  # LEFT-TO-RIGHT EMBEDDING (Bidi)
    0x202B: "\\u202b",  # RIGHT-TO-LEFT EMBEDDING (Bidi)
    0x202C: "\\u202c",  # POP DIRECTIONAL FORMATTING (Bidi)
    0x202D: "\\u202d",  # LEFT-TO-RIGHT OVERRIDE (Bidi)
    0x202E: "\\u202e",  # RIGHT-TO-LEFT OVERRIDE (Bidi)
    0x2066: "\\u2066",  # LEFT-TO-RIGHT ISOLATE (Bidi)
    0x2067: "\\u2067",  # RIGHT-TO-LEFT ISOLATE (Bidi)
    0x2068: "\\u2068",  # FIRST STRONG ISOLATE (Bidi)
    0x2069: "\\u2069",  # POP DIRECTIONAL ISOLATE (Bidi)
}


@dataclass(frozen=True)
class C4CallOutcome:
    """Immutable I2 completion output carrying untouched `raw_bytes` for C5 Linter."""

    raw_bytes: bytes
    request_digest: str
    model_id: str
    model_sha256: str
    prompt_sha256: str
    completion: LLMCompletionResult


def escape_data_json(obj: Any) -> str:
    """Serialize compact canonical UTF-8 JSON escaping XML/line-sep/Bidi hazards uniformly.

    Escapes `<`, `>`, `&`, Unicode line/paragraph separators (`U+2028`, `U+2029`), and
    Bidi embedding/override/isolate controls (`U+202A`–`U+202E`, `U+2066`–`U+2069`) as
    valid JSON `\\uXXXX` escapes across all keys and values.
    """
    raw = json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return raw.translate(_DATA_JSON_ESCAPE_MAP)


def format_retry_feedback(
    feedback: list[tuple[str, str]] | list[dict[str, Any]] | None,
) -> list[tuple[str, str]]:
    """Sanitize retry feedback into strictly closed `(reason_code, sanitized_path)` tuples."""
    if not feedback:
        return []
    sanitized: list[tuple[str, str]] = []
    for item in feedback[:20]:
        if isinstance(item, dict):
            raw_code = str(item.get("code") or item.get("reason_code") or "")
            raw_path = str(item.get("path") or "")
        else:
            raw_code = str(item[0])
            raw_path = str(item[1])
        if raw_code not in _VALID_FEEDBACK_TOKENS:
            continue
        safe_path = (
            raw_path
            if (len(raw_path) <= 128 and _SAFE_PATH_RE.fullmatch(raw_path) is not None)
            else ""
        )
        sanitized.append((raw_code, safe_path))
    return sanitized


def render_user_prompt(
    repair_case: dict[str, Any],
    *,
    attempt_no: int,
    prior_feedback: list[tuple[str, str]] | None = None,
) -> str:
    """Render strictly `<data kind="repair_case">` + `<data kind="attempt">` with escaped JSON."""
    safe_feedback = format_retry_feedback(prior_feedback)
    attempt_payload: dict[str, Any] = {
        "attempt_no": int(attempt_no),
        "prior_feedback": [
            {"reason_code": code, "path": path} for code, path in safe_feedback
        ],
    }
    return (
        f'<data kind="repair_case">{escape_data_json(repair_case)}</data>\n'
        f'<data kind="attempt">{escape_data_json(attempt_payload)}</data>'
    )


def load_model_profile(
    config: WorkbenchConfig,
    profile_name: str | None = None,
) -> dict[str, Any]:
    """Load the pinned model profile from `configs/model.lock.json`."""
    if not config.model_lock_path.is_file():
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            f"Missing model lock file: {config.model_lock_path.name}",
            http_status=503,
        )
    data = json.loads(config.model_lock_path.read_text(encoding="utf-8"))
    profiles = data.get("profiles", {})
    selected = profile_name or config.llm_model_profile or data.get("default_profile")
    if not isinstance(profiles, dict) or selected not in profiles:
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            f"Unknown model profile: {selected}",
            http_status=503,
        )
    profile = profiles[selected]
    if not isinstance(profile, dict):
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            f"Malformed model profile: {selected}",
            http_status=503,
        )
    return dict(profile)


def load_system_prompt(config: WorkbenchConfig) -> tuple[str, str]:
    """Load `configs/c4_system_prompt.txt` and return `(text, prompt_sha256)`."""
    if not config.prompt_path.is_file():
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            f"Missing C4 system prompt file: {config.prompt_path.name}",
            http_status=503,
        )
    raw = config.prompt_path.read_bytes()
    return (raw.decode("utf-8"), sha256_prefixed(raw))


def build_c4_request(
    *,
    model_profile: dict[str, Any],
    system_prompt: str,
    user_prompt: str,
    schemas: SchemaRegistry,
    seed: int = 42,
) -> tuple[dict[str, Any], str]:
    """Build and schema-validate a `C4Request v1` payload, omitting unused optional keys."""
    c4_raw_schema = schemas.get_schema("c4_raw_reply.v1")

    req: dict[str, Any] = {
        "model": str(model_profile["model_id"]),
        "temperature": 0,
        "seed": int(seed),
        "max_tokens": int(model_profile.get("max_tokens", 2048)),
        "stream": False,
        "cache_prompt": False,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "c4_raw_reply_v1",
                "strict": True,
                "schema": c4_raw_schema,
            },
        },
    }

    # Omit unused model-specific keys — NEVER emit null for chat_template_kwargs / reasoning_effort
    chat_kwargs = model_profile.get("chat_template_kwargs")
    if isinstance(chat_kwargs, dict):
        req["chat_template_kwargs"] = dict(chat_kwargs)

    reasoning_effort = model_profile.get("reasoning_effort")
    if isinstance(reasoning_effort, str) and reasoning_effort:
        req["reasoning_effort"] = reasoning_effort

    schemas.validate("C4Request v1", req)
    request_digest = sha256_prefixed(canonical_json_bytes(req))
    return (req, request_digest)


def _llm_accepts_cancel_event(llm: LLMAdapter) -> bool:
    """Return True when `llm.chat_completions` accepts a `cancel_event` keyword arg."""
    try:
        sig = inspect.signature(llm.chat_completions)
    except (TypeError, ValueError):
        return False
    params = sig.parameters
    if "cancel_event" in params:
        return True
    return any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def _raise_if_cancelled(cancel_event: threading.Event | None) -> None:
    """Abort with `MEMORY_CEILING` when cooperative cancellation is already latched."""
    if cancel_event is not None and cancel_event.is_set():
        raise WorkbenchError(
            ReasonCode.MEMORY_CEILING,
            "Worker memory ceiling breached before C4 LLM call",
            http_status=503,
        )


def invoke_c4(
    *,
    repair_case: dict[str, Any],
    attempt_no: int,
    prior_feedback: list[tuple[str, str]] | None,
    llm: LLMAdapter,
    schemas: SchemaRegistry,
    config: WorkbenchConfig,
    model_profile: dict[str, Any],
    cancel_event: threading.Event | None = None,
) -> C4CallOutcome:
    """Invoke local LLM (I2) with schema-validated `C4Request v1` and return raw reply bytes."""
    _raise_if_cancelled(cancel_event)
    if not llm.verify_pid_liveness():
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            "Inference server process liveness check failed before C4 call",
            http_status=503,
        )

    system_prompt, prompt_sha256 = load_system_prompt(config)
    user_prompt = render_user_prompt(
        repair_case,
        attempt_no=attempt_no,
        prior_feedback=prior_feedback,
    )
    req, request_digest = build_c4_request(
        model_profile=model_profile,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        schemas=schemas,
        seed=config.global_seed,
    )
    _raise_if_cancelled(cancel_event)

    try:
        if cancel_event is not None and _llm_accepts_cancel_event(llm):
            completion = llm.chat_completions(
                req,
                timeout_s=config.c4_timeout_s,
                max_read_bytes=_MAX_HTTP_READ_BYTES,
                cancel_event=cancel_event,
            )
        else:
            completion = llm.chat_completions(
                req,
                timeout_s=config.c4_timeout_s,
                max_read_bytes=_MAX_HTTP_READ_BYTES,
            )
    except WorkbenchError as exc:
        if exc.reason_code == ReasonCode.OVERSIZE:
            raise WorkbenchError(
                ReasonCode.OVERSIZE,
                exc.detail,
                http_status=exc.http_status,
                context={
                    **exc.context,
                    "request_digest": request_digest,
                    "model_id": str(model_profile["model_id"]),
                    "model_sha256": str(model_profile["model_sha256"]),
                    "prompt_sha256": prompt_sha256,
                },
            ) from exc
        if exc.reason_code == ReasonCode.C4_TIMEOUT:
            observed = exc.context.get("observed_tok_s")
            if isinstance(observed, (int, float)) and not isinstance(observed, bool):
                threshold = _THROTTLE_SPEED_RATIO * config.t2_median_tok_s
                if float(observed) < threshold:
                    raise WorkbenchError(
                        ReasonCode.DEPENDENCY_ERROR,
                        "LLM timed out under severe throttling (<75% T2 median speed)",
                        http_status=503,
                        context={
                            "observed_tok_s": float(observed),
                            "threshold_tok_s": round(threshold, 3),
                        },
                    ) from exc
        raise
    except TimeoutError as exc:
        raise WorkbenchError(
            ReasonCode.C4_TIMEOUT,
            f"C4 completion exceeded timeout ({config.c4_timeout_s:.1f}s)",
            http_status=503,
        ) from exc

    return C4CallOutcome(
        raw_bytes=completion.raw_bytes,
        request_digest=request_digest,
        model_id=str(model_profile["model_id"]),
        model_sha256=str(model_profile["model_sha256"]),
        prompt_sha256=prompt_sha256,
        completion=completion,
    )


def invoke_and_lint_c4(
    *,
    job_id: str,
    repair_case: dict[str, Any],
    attempt_no: int,
    prior_feedback: list[tuple[str, str]] | None,
    base_pipelines: dict[str, dict[str, Any]],
    llm: LLMAdapter,
    schemas: SchemaRegistry,
    cas: CASStore,
    config: WorkbenchConfig,
    model_profile: dict[str, Any],
    cancel_event: threading.Event | None = None,
) -> tuple[C4CallOutcome, C5LintResult]:
    """Invoke C4 and hand exact untouched `raw_bytes` straight to `c5_linter.lint_raw_reply()`."""
    outcome = invoke_c4(
        repair_case=repair_case,
        attempt_no=attempt_no,
        prior_feedback=prior_feedback,
        llm=llm,
        schemas=schemas,
        config=config,
        model_profile=model_profile,
        cancel_event=cancel_event,
    )
    lint_result = lint_raw_reply(
        outcome.raw_bytes,
        job_id=job_id,
        case_id=str(repair_case["case_id"]),
        attempt=attempt_no,
        producer="C4 Proposer",
        repairer="c4",
        model_id=outcome.model_id,
        request_digest=outcome.request_digest,
        base_pipelines=base_pipelines,
        schemas=schemas,
        cas=cas,
    )
    return (outcome, lint_result)


__all__ = [
    "C4CallOutcome",
    "build_c4_request",
    "escape_data_json",
    "format_retry_feedback",
    "invoke_and_lint_c4",
    "invoke_c4",
    "load_model_profile",
    "load_system_prompt",
    "render_user_prompt",
]
