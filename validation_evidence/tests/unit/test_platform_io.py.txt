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
    def forbidden_windows_counters() -> None:
        pytest.fail("The POSIX RSS guard must return before allocating Windows counters")

    monkeypatch.setattr(platform_io, "_ProcessMemoryCounters", forbidden_windows_counters, raising=False)
    monkeypatch.setattr(platform_io.sys, "platform", "linux")
    assert platform_io._sample_windows_process_rss_bytes() == 0


def test_darwin_unknown_swap_preserves_valid_host_usage(monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing swap probe leaves usable physical RAM readings independent."""
    probes = {
        ("sysctl", "-n", "hw.memsize"): str(16384 * 100),
        ("vm_stat",): "page size of 16384 bytes\nPages free: 20.\nPages inactive: 30.\n",
    }
    monkeypatch.setattr(platform_io, "_darwin_probe", lambda *args: probes.get(args, ""))
    assert platform_io._sample_darwin_memory() == MemorySample(50 * 16384, 100 * 16384, None)
    probes[("sysctl", "-n", "vm.swapusage")] = "total = 1024.00M used = 0.00M free = 1024.00M"
    assert platform_io._sample_darwin_memory().swap_used_bytes == 0
