"""Canonical JSON, hashing, pure-stdlib RFC 3339 format checks & Draft 2020-12 loader (Layer 0).

Loads all 14 Draft 2020-12 JSON Schemas and `allowlist-1.0.0.json` directly from
`docs/specs/` without duplicating any schema definitions in Python code.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker, ValidationError, validators

from parser_repair.core.platform_io import to_posix_relpath
from parser_repair.errors import ReasonCode, WorkbenchError

_RFC3339_DATETIME_RE: re.Pattern[str] = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:([Zz])|([+-])(\d{2}):(\d{2}))\Z"
)
_ES_PIPELINE_TIMESTAMP_KEYS: tuple[str, ...] = ("created_date_millis", "modified_date_millis")


def _ecma_dollar_to_py_end(pattern: str) -> str:
    """Translate unescaped `$` anchors outside `[...]` to `\\Z` (ECMA-262 strict end-of-string)."""
    out: list[str] = []
    in_class = False
    escaped = False
    for idx, ch in enumerate(pattern):
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if ch == "\\":
            out.append(ch)
            escaped = True
            continue
        if in_class:
            out.append(ch)
            if ch == "]" and idx > 0:
                in_class = False
            continue
        if ch == "[":
            in_class = True
            out.append(ch)
            continue
        if ch == "$":
            out.append(r"\Z")
            continue
        out.append(ch)
    return "".join(out)


def _strict_pattern_validator(
    validator: Any,
    patrn: Any,
    instance: Any,
    _schema: Any,
) -> Iterator[ValidationError]:
    """Enforce ECMA-262 strict `$` end-of-string semantics for JSON Schema `pattern`."""
    if not validator.is_type(instance, "string") or not isinstance(patrn, str):
        return
    strict_pat = _ecma_dollar_to_py_end(patrn)
    if re.search(strict_pat, instance) is None:
        yield ValidationError(f"{instance!r} does not match {patrn!r}")


StrictDraft202012Validator: Any = validators.extend(
    Draft202012Validator,
    {"pattern": _strict_pattern_validator},
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in canonical RFC 3339 `YYYY-MM-DDTHH:MM:SSZ` format."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize `obj` as canonical sorted-key compact UTF-8 JSON bytes (NaN/Inf rejected)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return raw 64-char lowercase hex SHA-256 (`^[0-9a-f]{64}$`).

    Used exclusively for `event_id`, `failing_event_ids[]`, `case_id`/`proposal_id`
    suffixes, and `<unknown:8hex>` path tokens.
    """
    return hashlib.sha256(data).hexdigest()


def sha256_prefixed(data: bytes) -> str:
    """Return prefixed SHA-256 (`^sha256:[0-9a-f]{64}$`) for all CAS and chain digests."""
    return "sha256:" + sha256_hex(data)


def strip_es_pipeline_timestamps(pipeline: dict[str, Any]) -> dict[str, Any]:
    """Return a deep copy of an ES ingest pipeline with top-level millis timestamps removed."""
    cleaned = copy.deepcopy(pipeline)
    for key in _ES_PIPELINE_TIMESTAMP_KEYS:
        cleaned.pop(key, None)
    return cleaned


def check_json_depth(raw_bytes: bytes | str, *, max_depth: int = 32) -> None:
    """Verify JSON nesting depth does not exceed `max_depth` in iterative O(N) time.

    Ignores braces and brackets inside quoted JSON string literals and raises
    `WorkbenchError(ReasonCode.SCHEMA_VIOLATION, http_status=422)` if nesting
    depth exceeds `max_depth`.
    """
    raw = (
        raw_bytes.encode("utf-8", errors="replace")
        if isinstance(raw_bytes, str)
        else bytes(raw_bytes)
    )
    if max_depth < 0:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"JSON nesting depth exceeds maximum allowed depth ({max_depth})",
            http_status=422,
        )
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            if depth > max_depth:
                raise WorkbenchError(
                    ReasonCode.SCHEMA_VIOLATION,
                    f"JSON nesting depth exceeds maximum allowed depth ({max_depth})",
                    http_status=422,
                )
        elif byte in (0x7D, 0x5D):
            depth = max(0, depth - 1)


def _is_valid_rfc3339_datetime(value: object) -> bool:
    """Return True iff `value` is a non-string or a valid RFC 3339 `date-time` string."""
    if not isinstance(value, str):
        return True
    match = _RFC3339_DATETIME_RE.fullmatch(value)
    if match is None:
        return False
    tz_sign = match.group(9)
    if tz_sign is not None:
        tz_hours = int(match.group(10))
        tz_mins = int(match.group(11))
        if tz_hours > 23 or tz_mins > 59:
            return False
    normalized = value.replace("t", "T").replace("z", "+00:00").replace("Z", "+00:00")
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return True


def build_rfc3339_format_checker() -> FormatChecker:
    """Construct a pure-stdlib jsonschema FormatChecker enforcing RFC 3339 `date-time`."""
    checker = FormatChecker()
    checker.checks("date-time")(_is_valid_rfc3339_datetime)
    return checker


class SchemaRegistry:
    """Loads and validates against all 14 Draft 2020-12 schemas and `allowlist-1.0.0.json`."""

    def __init__(self, specs_dir: Path) -> None:
        """Load `allowlist-1.0.0.json` and all 14 Draft 2020-12 schemas from `specs_dir`."""
        self.specs_dir: Path = Path(specs_dir)
        self._format_checker: FormatChecker = build_rfc3339_format_checker()

        allowlist_path = self.specs_dir / "allowlist-1.0.0.json"
        if not allowlist_path.is_file():
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"Missing allowlist contract: {allowlist_path.name}",
                http_status=503,
            )
        self.allowlist: dict[str, Any] = json.loads(allowlist_path.read_text(encoding="utf-8"))

        schemas_dir = self.specs_dir / "schemas"
        if not schemas_dir.is_dir():
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                f"Missing schemas directory: {schemas_dir}",
                http_status=503,
            )

        self._schemas: dict[str, dict[str, Any]] = {}
        self._validators: dict[str, Any] = {}
        self._titles: list[str] = []

        for schema_path in sorted(schemas_dir.glob("*.schema.json")):
            schema_doc: dict[str, Any] = json.loads(schema_path.read_text(encoding="utf-8"))
            Draft202012Validator.check_schema(schema_doc)
            validator = StrictDraft202012Validator(schema_doc, format_checker=self._format_checker)

            short_stem = schema_path.name.removesuffix(".schema.json")
            title = schema_doc.get("title")
            self._schemas[short_stem] = schema_doc
            self._validators[short_stem] = validator
            if isinstance(title, str) and title:
                self._schemas[title] = schema_doc
                self._validators[title] = validator
                self._titles.append(title)

        self._titles.sort()

    def get_schema(self, name_or_title: str) -> dict[str, Any]:
        """Return a deep copy of a loaded schema by stem (e.g. `run_record.v1`) or title."""
        schema = self._schemas.get(name_or_title)
        if schema is None:
            raise WorkbenchError(
                ReasonCode.WRONG_SCHEMA_VERSION,
                f"Unknown schema identifier: {name_or_title}",
                http_status=422,
            )
        return copy.deepcopy(schema)

    def validate(self, name_or_title: str, payload: dict[str, Any]) -> None:
        """Validate `payload` under Draft 2020-12 + RFC 3339 format checking."""
        validator = self._validators.get(name_or_title)
        if validator is None:
            raise WorkbenchError(
                ReasonCode.WRONG_SCHEMA_VERSION,
                f"Unknown schema identifier: {name_or_title}",
                http_status=422,
            )
        errors = sorted(
            validator.iter_errors(payload),
            key=lambda err: (list(str(part) for part in err.absolute_path), err.validator),
        )
        if errors:
            first = errors[0]
            pointer = (
                "/" + "/".join(str(part) for part in first.absolute_path)
                if first.absolute_path
                else ""
            )
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                f"Schema validation failed for {name_or_title} at '{pointer}' ({first.validator})",
                http_status=422,
                context={"schema": name_or_title, "path": pointer, "validator": first.validator},
            )

    def list_schema_titles(self) -> list[str]:
        """Return the sorted list of all loaded schema titles (exact 14)."""
        return list(self._titles)

    def compute_specs_manifest(self) -> dict[str, str]:
        """Return `{posix_relpath: sha256_prefixed}` for every file under `docs/specs/`."""
        files = sorted(
            (p for p in self.specs_dir.rglob("*") if p.is_file()),
            key=lambda p: to_posix_relpath(p, self.specs_dir),
        )
        return {
            to_posix_relpath(file_path, self.specs_dir): sha256_prefixed(file_path.read_bytes())
            for file_path in files
        }


__all__ = [
    "SchemaRegistry",
    "StrictDraft202012Validator",
    "build_rfc3339_format_checker",
    "canonical_json_bytes",
    "check_json_depth",
    "sha256_hex",
    "sha256_prefixed",
    "strip_es_pipeline_timestamps",
    "utc_now_iso",
]
