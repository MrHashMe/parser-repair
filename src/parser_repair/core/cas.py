"""Read-only SHA-256 content-addressed store (`var/cas/`) (Layer 1).

Cross-platform Windows 11 + POSIX hardening:
- Checks `dst.exists()` BEFORE temp-write and prefers atomic `os.link(tmp_path, dst)`
  (falling back to `os.replace` only when hard links are unsupported) so existing
  `0o444` CAS blobs are never placed into Windows `STATUS_DELETE_PENDING`.
- Unlinks `tmp_path` before `set_readonly_0444(dst)` so NTFS hard-link attributes
  remain strictly read-only on `dst`.
- Wraps CAS reads in bounded `PermissionError` backoff retries on Windows.
- Honors verified `DeletionRecord v1` tombstones during `verify_all()`.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from parser_repair.core.platform_io import (
    durable_fsync,
    make_writable_for_cleanup,
    set_readonly_0444,
)
from parser_repair.core.schemas import canonical_json_bytes, sha256_prefixed
from parser_repair.errors import ReasonCode, WorkbenchError

_DIGEST_RE: re.Pattern[str] = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX64_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")
_CAS_READ_MAX_ATTEMPTS: int = 6


def _read_bytes_with_retry(path: Path, *, max_attempts: int = _CAS_READ_MAX_ATTEMPTS) -> bytes:
    """Read file bytes with short bounded backoff on transient Windows `PermissionError`."""
    delay_s = 0.005
    for attempt in range(max_attempts):
        try:
            return path.read_bytes()
        except PermissionError:
            if attempt + 1 >= max_attempts:
                raise
            time.sleep(delay_s)
            delay_s = min(delay_s * 1.5, 0.025)
    return path.read_bytes()  # pragma: no cover


@dataclass(frozen=True)
class CASVerifyResult:
    """Integrity verification summary across all CAS blobs and tombstones."""

    ok: bool
    verified_count: int
    tombstoned_absent_count: int
    errors: list[str]


class CASStore:
    """Immutable content-addressed object store rooted at `var/cas/<2hex>/<64hex>.bin`."""

    def __init__(self, cas_dir: Path) -> None:
        """Initialize the content-addressed store rooted at `cas_dir`."""
        self.cas_dir: Path = Path(cas_dir)

    def _validate_digest(self, digest: str) -> str:
        """Validate `sha256:<64hex>` format and return the 64-char hex suffix."""
        if not isinstance(digest, str) or _DIGEST_RE.fullmatch(digest) is None:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                f"Invalid prefixed SHA-256 digest: {digest!r}",
                http_status=422,
            )
        return digest[7:]

    def object_path(self, digest: str) -> Path:
        """Resolve canonical `<cas_dir>/<hex[:2]>/<hex>.bin` path for a prefixed digest."""
        hex_part = self._validate_digest(digest)
        return self.cas_dir / hex_part[:2] / f"{hex_part}.bin"

    def exists(self, digest: str) -> bool:
        """Return True iff the CAS object file exists on disk."""
        return self.object_path(digest).is_file()

    def _verify_existing_blob(self, dst: Path, digest: str) -> str:
        """Verify an existing CAS blob's SHA-256 matches `digest`, failing closed on corruption."""
        try:
            existing = _read_bytes_with_retry(dst)
        except PermissionError as exc:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                f"CAS read permission error for existing digest {digest}",
                http_status=503,
            ) from exc
        if sha256_prefixed(existing) == digest:
            return digest
        raise WorkbenchError(
            ReasonCode.REFUSE_RUN,
            f"CAS object corruption detected for existing digest {digest}",
            http_status=503,
        )

    def put_bytes(self, data: bytes) -> str:
        """Store `data` idempotently under its prefixed SHA-256 digest and lock `0o444`."""
        digest = sha256_prefixed(data)
        dst = self.object_path(digest)

        # Check existence BEFORE temp-write/publish to avoid unnecessary I/O on 0444 files.
        if dst.exists():
            return self._verify_existing_blob(dst, digest)

        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=dst.parent,
                prefix=".tmp_",
                suffix=".bin",
                delete=False,
            ) as tmp:
                tmp_path = Path(tmp.name)
                tmp.write(data)
                tmp.flush()
                durable_fsync(tmp.fileno())

            # Prefer atomic hard-link publication so existing 0444 blobs are never
            # displaced into Windows STATUS_DELETE_PENDING under concurrent access.
            published = False
            try:
                os.link(tmp_path, dst)
                published = True
            except FileExistsError:
                return self._verify_existing_blob(dst, digest)
            except OSError:
                # Fallback ONLY when hard links are unsupported (e.g., cross-device/FS).
                try:
                    os.replace(tmp_path, dst)
                    tmp_path = None
                    published = True
                except PermissionError as exc:
                    if dst.exists():
                        return self._verify_existing_blob(dst, digest)
                    raise WorkbenchError(
                        ReasonCode.REFUSE_RUN,
                        f"CAS write permission error for {digest}",
                        http_status=503,
                    ) from exc

            if published:
                if tmp_path is not None:
                    # Unlink temp hard-link BEFORE marking dst 0444 so shared NTFS
                    # file attributes stay strictly read-only on dst.
                    tmp_path.unlink(missing_ok=True)
                    tmp_path = None
                set_readonly_0444(dst)
        finally:
            if tmp_path is not None and tmp_path.exists():
                make_writable_for_cleanup(tmp_path)
                tmp_path.unlink(missing_ok=True)

        return digest

    def put_json(self, obj: dict[str, Any]) -> str:
        """Canonicalize `obj` to sorted compact UTF-8 JSON bytes and store in CAS."""
        return self.put_bytes(canonical_json_bytes(obj))

    def get_bytes(self, digest: str) -> bytes:
        """Read and verify SHA-256 integrity of a stored CAS object."""
        path = self.object_path(digest)
        if not path.is_file():
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                f"Missing CAS object: {digest}",
                http_status=503,
            )
        try:
            data = _read_bytes_with_retry(path)
        except PermissionError as exc:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                f"CAS read permission error for {digest}",
                http_status=503,
            ) from exc
        if sha256_prefixed(data) != digest:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                f"CAS object corruption detected for {digest}",
                http_status=503,
            )
        return data

    def get_json(self, digest: str) -> dict[str, Any]:
        """Read, verify, and parse a JSON object from CAS."""
        raw = self.get_bytes(digest)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                f"Corrupt JSON payload in CAS object {digest}",
                http_status=503,
            ) from exc
        if not isinstance(parsed, dict):
            raise WorkbenchError(
                ReasonCode.REFUSE_RUN,
                f"CAS JSON object {digest} is not a mapping",
                http_status=503,
            )
        return parsed

    def verify_all(
        self,
        tombstoned_digests: set[str] | None = None,
        required_digests: set[str] | None = None,
    ) -> CASVerifyResult:
        """Verify SHA-256 of every stored blob and check required digests honoring tombstones."""
        tombstones = set(tombstoned_digests) if tombstoned_digests is not None else set()
        required = set(required_digests) if required_digests is not None else set()

        verified_count = 0
        tombstoned_absent_count = 0
        errors: list[str] = []
        present_digests: set[str] = set()

        if self.cas_dir.exists():
            for file_path in sorted(self.cas_dir.rglob("*.bin")):
                if file_path.name.startswith(".tmp_"):
                    continue
                stem = file_path.stem
                parent_name = file_path.parent.name
                if (
                    _HEX64_RE.fullmatch(stem) is None
                    or len(parent_name) != 2
                    or stem[:2] != parent_name
                ):
                    errors.append(f"invalid_cas_layout:{file_path.name}")
                    continue
                expected = f"sha256:{stem}"
                actual = sha256_prefixed(_read_bytes_with_retry(file_path))
                if actual != expected:
                    errors.append(f"corrupt:{expected}")
                else:
                    verified_count += 1
                    present_digests.add(expected)

        accounted_tombstones: set[str] = set()
        for digest in sorted(required):
            if digest in present_digests:
                continue
            if digest in tombstones:
                tombstoned_absent_count += 1
                accounted_tombstones.add(digest)
            else:
                errors.append(f"missing:{digest}")

        for digest in sorted(tombstones - accounted_tombstones):
            if digest not in present_digests:
                tombstoned_absent_count += 1

        return CASVerifyResult(
            ok=len(errors) == 0,
            verified_count=verified_count,
            tombstoned_absent_count=tombstoned_absent_count,
            errors=errors,
        )


__all__ = ["CASStore", "CASVerifyResult"]
