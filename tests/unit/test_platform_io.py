"""Unit regression tests for host platform I/O and process memory sampling."""

from __future__ import annotations

import sys

import pytest

from parser_repair.core import platform_io
from parser_repair.core.platform_io import (
    MemorySample,
    sample_process_memory,
    sample_process_rss_bytes,
)


def test_sample_process_rss_bytes_live_positive_on_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify live host RSS sampling returns a real positive working set on Win64 and POSIX."""
    assert sys.platform == "win32" or platform_io._is_posix_host()

    rss = sample_process_rss_bytes()
    assert rss > 0
    assert rss >= 1_000_000, f"Expected live process RSS >= 1 MB, got {rss} bytes"

    sample = sample_process_memory()
    assert isinstance(sample, MemorySample)
    assert sample.used_bytes > 0
    assert sample.used_bytes >= 1_000_000
    assert sample.used_bytes < sample.total_bytes
    assert sample.swap_used_bytes == 0

    # Non-win32 guard on Windows helper returns 0 cleanly without touching ctypes.windll:
    monkeypatch.setattr(platform_io.sys, "platform", "linux")
    assert platform_io._sample_windows_process_rss_bytes() == 0
