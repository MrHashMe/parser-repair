"""Cross-platform Windows 11 + POSIX I/O, locking, fsync, permissions & watchdogs (Layer 0).

Encapsulates all 5 platform-specific guarantees so upper layers remain portable:
1. Exclusive file locks (`fcntl.flock` on POSIX; Win32 `kernel32.LockFileEx` /
   `UnlockFileEx` via `ctypes` on Windows so blocking locks wait in the kernel
   with zero 1-second UCRT polling cliff and zero pre-lock write races; never
   unlinking open lock files).
2. Durable fsync (`fcntl.F_FULLFSYNC` on macOS; `os.fsync` elsewhere).
3. Secret file permission checks (`0o600` bitmask on POSIX; regular non-symlink
   check + advisory note on Windows).
4. Read-only `0o444` CAS bit setting and clean writable-restore for teardown.
5. Subprocess-isolated `1.0 s` regex timeout & host memory sampling.
"""

from __future__ import annotations

import ctypes
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import TracebackType

from parser_repair.errors import ReasonCode, WorkbenchError

logger = logging.getLogger(__name__)

if sys.platform == "win32":
    import msvcrt
    from ctypes import wintypes

    _LOCKFILE_FAIL_IMMEDIATELY: int = 0x00000001
    _LOCKFILE_EXCLUSIVE_LOCK: int = 0x00000002

    class _OverlappedOffset(ctypes.Structure):
        """Win32 OVERLAPPED 64-bit byte offset structure."""

        _fields_ = [
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
        ]

    class _OverlappedUnion(ctypes.Union):
        """Win32 OVERLAPPED union of offset pair and pointer."""

        _fields_ = [
            ("DUMMYSTRUCTNAME", _OverlappedOffset),
            ("Pointer", ctypes.c_void_p),
        ]

    class _Overlapped(ctypes.Structure):
        """Win32 OVERLAPPED structure for kernel32 LockFileEx."""

        _anonymous_ = ("DUMMYUNIONNAME",)
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("DUMMYUNIONNAME", _OverlappedUnion),
            ("hEvent", wintypes.HANDLE),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _LockFileEx = _kernel32.LockFileEx
    _LockFileEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_Overlapped),
    ]
    _LockFileEx.restype = wintypes.BOOL

    _UnlockFileEx = _kernel32.UnlockFileEx
    _UnlockFileEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_Overlapped),
    ]
    _UnlockFileEx.restype = wintypes.BOOL
else:
    import fcntl

# The helper writes this byte once its interpreter has started. The time limit of a pattern
# starts then, so that a slow start on a busy computer is not taken for a slow pattern.
_REGEX_WORKER_READY: bytes = b"R"
_REGEX_WORKER_START_LIMIT_S: float = 30.0

_REGEX_WORKER_SCRIPT: str = (
    "import json, re, sys\n"
    "sys.stdout.buffer.write(b'R')\n"
    "sys.stdout.buffer.flush()\n"
    "payload = json.loads(sys.stdin.buffer.read().decode('utf-8'))\n"
    "try:\n"
    "    compiled = re.compile(payload['pattern'])\n"
    "except re.error:\n"
    "    sys.exit(2)\n"
    "for probe in payload['probes']:\n"
    "    compiled.search(probe)\n"
    "sys.exit(0)\n"
)


class FileLock:
    """Cross-platform advisory/mandatory exclusive file lock.

    Lock files are NEVER unlinked while open (or on release) so Windows does
    not raise `PermissionError` and POSIX inodes never split across waiters.
    """

    def __init__(self, lock_path: Path, *, blocking: bool = False) -> None:
        """Initialize a file lock bound to `lock_path`."""
        self.lock_path: Path = Path(lock_path)
        self.blocking: bool = blocking
        self._fd: int | None = None

    def acquire(self) -> None:
        """Acquire exclusive lock or raise WorkbenchError(SESSION_LOCKED, 409)."""
        if self._fd is not None:
            return
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT
        fd = os.open(str(self.lock_path), flags, 0o600)
        try:
            if sys.platform == "win32":
                handle = msvcrt.get_osfhandle(fd)
                lock_flags = _LOCKFILE_EXCLUSIVE_LOCK | (
                    0 if self.blocking else _LOCKFILE_FAIL_IMMEDIATELY
                )
                overlapped = _Overlapped()
                ok = _LockFileEx(handle, lock_flags, 0, 1, 0, ctypes.byref(overlapped))
                if not ok:
                    err_code = ctypes.get_last_error()
                    raise ctypes.WinError(err_code)
            else:
                lock_flags = fcntl.LOCK_EX | (0 if self.blocking else fcntl.LOCK_NB)
                fcntl.flock(fd, lock_flags)
        except OSError as exc:
            os.close(fd)
            raise WorkbenchError(
                ReasonCode.SESSION_LOCKED,
                f"Lock held: {self.lock_path.name}",
                http_status=409,
            ) from exc
        self._fd = fd

    def release(self) -> None:
        """Release held file lock and close descriptor without unlinking the file."""
        fd = self._fd
        if fd is None:
            return
        self._fd = None
        try:
            if sys.platform == "win32":
                handle = msvcrt.get_osfhandle(fd)
                overlapped = _Overlapped()
                _UnlockFileEx(handle, 0, 1, 0, ctypes.byref(overlapped))
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __enter__(self) -> FileLock:
        """Acquire the lock upon entering a `with` context."""
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        """Release the lock upon exiting a `with` context."""
        self.release()


def acquire_lock_within(lock_path: Path, timeout_s: float, poll_s: float = 0.05) -> FileLock:
    """Acquire `lock_path` without blocking forever, retrying until `timeout_s` elapses.

    Windows releases a killed owner's byte-range lock asynchronously ("the time it takes
    depends upon available system resources", LockFileEx remarks), so the first attempt
    after a hard kill can still be refused on a busy host.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        lock = FileLock(lock_path, blocking=False)
        try:
            lock.acquire()
            return lock
        except WorkbenchError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(poll_s)


def durable_fsync(fd: int) -> None:
    """Flush file descriptor durably (`F_FULLFSYNC` on macOS, `os.fsync` elsewhere)."""
    if sys.platform == "darwin":
        fullfsync = getattr(fcntl, "F_FULLFSYNC", None)
        if isinstance(fullfsync, int):
            fcntl.fcntl(fd, fullfsync)
            return
    os.fsync(fd)


def _is_posix_host() -> bool:
    """Return True iff the current interpreter runs on a POSIX OS."""
    return os.name == "posix"


def _get_file_mode(path: Path) -> int:
    """Return raw `st_mode` bitmask for `path`."""
    return os.stat(path).st_mode


def check_secret_file_permissions(path: Path) -> list[str]:
    """Validate that a secret file is a regular non-symlink file with owner-only mode on POSIX.

    Returns a list of advisory notes (empty on POSIX; `["windows_ntfs_acl_advisory"]` on Windows).
    """
    target = Path(path)
    if target.is_symlink():
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            f"Secret file must not be a symlink: {target.name}",
            http_status=503,
        )
    if not target.exists() or not target.is_file():
        raise WorkbenchError(
            ReasonCode.DEPENDENCY_ERROR,
            f"Secret file missing or not a regular file: {target.name}",
            http_status=503,
        )
    if _is_posix_host():
        mode = _get_file_mode(target)
        if (mode & 0o077) != 0:
            raise WorkbenchError(
                ReasonCode.DEPENDENCY_ERROR,
                "Secret file permissions must be 0600",
                http_status=503,
            )
        return []
    return ["windows_ntfs_acl_advisory"]


def set_readonly_0444(path: Path) -> None:
    """Mark a file read-only (`0o444` on POSIX; clears write bit on Windows)."""
    os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


def make_writable_for_cleanup(path: Path) -> None:
    """Restore write permission so `delete-expired` and teardown can unlink `0o444` files."""
    target = Path(path)
    if target.exists():
        os.chmod(target, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)


def to_posix_relpath(path: Path, root: Path) -> str:
    """Return a deterministic forward-slash relative path for manifests and tombstones."""
    return Path(path).resolve().relative_to(Path(root).resolve()).as_posix()


def _is_junction_or_symlink(path: Path) -> bool:
    """Return True if `path` is a symlink or a Windows NTFS junction point."""
    if path.is_symlink():
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            return bool(isjunction(path))
        except OSError:
            return False
    return False


def resolve_contained_dir(
    target: Path | str | None,
    *,
    default_dir: Path,
    allowed_root: Path | None = None,
    label: str = "target_dir",
) -> Path:
    """Resolve `target` with strict UNC/NUL/ADS blocking and optional `allowed_root` containment.

    When `allowed_root` is provided (ALWAYS on HTTP API routes), `target` is treated strictly as
    a relative subdirectory inside `allowed_root`, rejecting absolute paths, drive letters (`:`),
    UNC (`\\\\`/`//`), `..`, symlinks/junctions, and NUL bytes with HTTP 422 (`SCHEMA_VIOLATION`).
    """
    if target is None:
        return default_dir

    raw = str(target)
    if not raw or not raw.strip():
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"{label} must not be empty",
            http_status=422,
        )
    if "\x00" in raw:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"{label} must not contain NUL bytes",
            http_status=422,
        )
    if raw.startswith(("\\\\", "//")):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"{label} must not be a UNC path",
            http_status=422,
        )

    if allowed_root is None:
        # Direct local call (CLI/tests): allow absolute paths, block ADS `:` outside drive.
        has_drive = len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":"
        tail_after_drive = raw[2:] if has_drive else raw
        if ":" in tail_after_drive:
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                f"{label} must not contain alternate data stream syntax",
                http_status=422,
            )
        return Path(raw)

    # Strict containment mode: client path MUST be a relative subdirectory inside allowed_root.
    if ":" in raw or raw.startswith(("/", "\\")):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"{label} must be a relative subdirectory inside allowed root",
            http_status=422,
        )
    if (
        PurePosixPath(raw).is_absolute()
        or PureWindowsPath(raw).is_absolute()
        or Path(raw).is_absolute()
    ):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"{label} must not be an absolute path",
            http_status=422,
        )

    parts = raw.replace("\\", "/").split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"{label} contains unsafe path segments",
            http_status=422,
        )

    root_resolved = Path(allowed_root).resolve()
    cur = root_resolved
    for seg in parts:
        cur = cur / seg
        if _is_junction_or_symlink(cur):
            raise WorkbenchError(
                ReasonCode.SCHEMA_VIOLATION,
                f"{label} must not traverse a symlink or junction",
                http_status=422,
            )
        if cur.exists():
            try:
                if not cur.resolve().is_relative_to(root_resolved):
                    raise WorkbenchError(
                        ReasonCode.SCHEMA_VIOLATION,
                        f"{label} escapes allowed root directory",
                        http_status=422,
                    )
            except OSError as exc:
                raise WorkbenchError(
                    ReasonCode.SCHEMA_VIOLATION,
                    f"Invalid {label} path",
                    http_status=422,
                ) from exc

    try:
        resolved = cur.resolve()
    except OSError as exc:
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"Invalid {label} path",
            http_status=422,
        ) from exc

    if not resolved.is_relative_to(root_resolved):
        raise WorkbenchError(
            ReasonCode.SCHEMA_VIOLATION,
            f"{label} escapes allowed root directory",
            http_status=422,
        )
    return resolved


def _regex_worker_started(proc: subprocess.Popen[bytes]) -> bool:
    """Wait for the helper process to report that it has started; False if it does not."""
    if proc.stdout is None:
        return False
    start_guard = threading.Timer(_REGEX_WORKER_START_LIMIT_S, proc.kill)
    start_guard.daemon = True
    start_guard.start()
    try:
        return proc.stdout.read(1) == _REGEX_WORKER_READY
    finally:
        start_guard.cancel()


def run_regex_with_timeout(
    pattern: str,
    probes: list[str],
    timeout_s: float = 1.0,
) -> tuple[bool, str | None]:
    """Run a regex against adversarial probes in an isolated subprocess with hard kill timeout.

    `timeout_s` limits the work on the pattern. It starts when the helper process reports that
    it is ready; the start of the helper has its own, longer limit.
    """
    payload = json.dumps({"pattern": pattern, "probes": probes}, ensure_ascii=False).encode("utf-8")
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-I", "-c", _REGEX_WORKER_SCRIPT],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if not _regex_worker_started(proc):
        proc.kill()
        proc.communicate()
        return (False, "regex_worker_error")
    try:
        proc.communicate(input=payload, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return (False, "redos_timeout")
    if proc.returncode == 0:
        return (True, None)
    if proc.returncode == 2:
        return (False, "invalid_regex")
    return (False, "regex_worker_error")


@dataclass(frozen=True)
class MemorySample:
    """Host physical memory and swap snapshot for worker memory watchdog."""

    used_bytes: int
    total_bytes: int
    swap_used_bytes: int | None


class _MemoryStatusEx(ctypes.Structure):
    """Win32 MEMORYSTATUSEX structure for GlobalMemoryStatusEx."""

    _fields_ = [
        ("dwLength", ctypes.c_uint32),
        ("dwMemoryLoad", ctypes.c_uint32),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class _ProcessMemoryCounters(ctypes.Structure):
    """Win32 PROCESS_MEMORY_COUNTERS structure for GetProcessMemoryInfo."""

    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


_UNIT_MULTIPLIERS: dict[str, int] = {
    "b": 1,
    "kb": 1024,
    "mb": 1024**2,
    "gb": 1024**3,
}


def _parse_linux_vmrss_bytes(status_text: str) -> int | None:
    """Parse current `VmRSS:` resident memory in bytes from Linux `/proc/self/status` text."""
    for line in status_text.splitlines():
        if not line.startswith("VmRSS:"):
            continue
        parts = line.split()
        if len(parts) < 2:
            return None
        try:
            amount = int(parts[1])
        except ValueError:
            return None
        if amount < 0:
            return None
        unit = parts[2].lower() if len(parts) >= 3 else "kb"
        mult = _UNIT_MULTIPLIERS.get(unit, 1024)
        return amount * mult
    return None


def _sample_linux_proc_rss_bytes(status_path: Path | None = None) -> int | None:
    """Read current process RSS in bytes from `/proc/self/status` `VmRSS:` on Linux."""
    target = Path("/proc/self/status") if status_path is None else Path(status_path)
    try:
        text = target.read_text(encoding="utf-8")
    except OSError:
        return None
    return _parse_linux_vmrss_bytes(text)


def _sample_darwin_ps_rss_bytes(pid: int | None = None) -> int | None:
    """Read current process RSS in bytes via `ps -o rss= -p <pid>` on macOS (zero `shell=True`)."""
    ps_bin = shutil.which("ps")
    if ps_bin is None:
        return None
    target_pid = os.getpid() if pid is None else int(pid)
    try:
        out = subprocess.run(  # noqa: S603
            [ps_bin, "-o", "rss=", "-p", str(target_pid)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    raw = out.stdout.strip()
    if not raw.isdigit():
        return None
    return int(raw) * 1024


def _fallback_posix_ru_maxrss_bytes() -> int:
    """Return POSIX `resource.getrusage(RUSAGE_SELF).ru_maxrss` peak RSS in bytes as fallback."""
    if sys.platform == "win32":
        return 0
    import resource

    raw_rss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    if raw_rss <= 0:
        return 0
    return raw_rss if sys.platform == "darwin" else raw_rss * 1024


def _sample_windows_process_rss_bytes() -> int:
    """Read current process working-set RSS in bytes via Win32 `GetProcessMemoryInfo`."""
    if sys.platform != "win32":
        return 0
    from ctypes import wintypes

    counters = _ProcessMemoryCounters()
    counters.cb = ctypes.sizeof(_ProcessMemoryCounters)
    kernel32 = ctypes.windll.kernel32
    get_current_process = kernel32.GetCurrentProcess
    get_current_process.argtypes = []
    get_current_process.restype = wintypes.HANDLE
    psapi = ctypes.windll.psapi
    get_proc_mem_info = psapi.GetProcessMemoryInfo
    get_proc_mem_info.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_ProcessMemoryCounters),
        wintypes.DWORD,
    ]
    get_proc_mem_info.restype = wintypes.BOOL
    hproc = get_current_process()
    if get_proc_mem_info(hproc, ctypes.byref(counters), counters.cb):
        return max(0, int(counters.WorkingSetSize))
    return 0


def sample_process_rss_bytes() -> int:
    """Sample actual current process RSS in bytes across Windows, Linux, and macOS.

    Avoids irreversible peak `ru_maxrss` latches:
    - Windows: Win32 `GetProcessMemoryInfo` (`WorkingSetSize`).
    - Linux: `/proc/self/status` `VmRSS:` (fallback `ru_maxrss`).
    - macOS: `ps -o rss= -p <pid>` (no `shell=True`, short timeout, fallback `ru_maxrss`).
    """
    try:
        if sys.platform == "win32":
            return _sample_windows_process_rss_bytes()
        if sys.platform.startswith("linux"):
            rss = _sample_linux_proc_rss_bytes()
            return rss if rss is not None else _fallback_posix_ru_maxrss_bytes()
        if sys.platform == "darwin":
            rss = _sample_darwin_ps_rss_bytes()
            return rss if rss is not None else _fallback_posix_ru_maxrss_bytes()
        if _is_posix_host():
            return _fallback_posix_ru_maxrss_bytes()
    except Exception as exc:
        logger.warning("Process RSS sampling unavailable (%s); defaulting to 0", type(exc).__name__)
        return 0
    return 0


def sample_process_memory() -> MemorySample:
    """Sample current worker process RSS paired with host physical total RAM."""
    host = sample_host_memory()
    return MemorySample(
        used_bytes=sample_process_rss_bytes(),
        total_bytes=host.total_bytes,
        swap_used_bytes=0,
    )


def _sample_linux_meminfo() -> MemorySample:
    """Parse host RAM and swap totals from Linux `/proc/meminfo`."""
    values: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            key = parts[0][:-1]
            try:
                values[key] = int(parts[1]) * 1024
            except ValueError:
                continue
    total = values.get("MemTotal", 0)
    avail = values.get("MemAvailable", values.get("MemFree", 0))
    swap_total = values.get("SwapTotal", 0)
    swap_free = values.get("SwapFree", 0)
    return MemorySample(
        used_bytes=max(0, total - avail),
        total_bytes=total,
        swap_used_bytes=max(0, swap_total - swap_free),
    )


def _darwin_probe(program: str, *args: str) -> str:
    """Read a short, local telemetry command without confusing failure with zero usage."""
    binary = shutil.which(program)
    if binary is None:
        return ""
    try:
        proc = subprocess.run(  # noqa: S603
            [binary, *args], capture_output=True, text=True, encoding="utf-8",
            timeout=2.0, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _sample_darwin_memory() -> MemorySample:
    """Estimate host use as physical RAM minus free/inactive pages, and read kernel swap use."""
    total_text = _darwin_probe("sysctl", "-n", "hw.memsize")
    stats = _darwin_probe("vm_stat")
    page_size = re.search(r"page size of (\d+) bytes", stats)
    free = re.search(r"^Pages free:\s*(\d+)\.", stats, re.MULTILINE)
    inactive = re.search(r"^Pages inactive:\s*(\d+)\.", stats, re.MULTILINE)
    swap_text = _darwin_probe("sysctl", "-n", "vm.swapusage")
    used_swap = re.search(r"\bused\s*=\s*(\d+(?:\.\d+)?)\s*([BKMG])\b", swap_text)
    swap = None
    if used_swap:
        unit = {"B": 1, "K": 1024, "M": 1024**2, "G": 1024**3}[used_swap[2]]
        swap = int(float(used_swap[1]) * unit)
    if not (total_text.isdigit() and page_size and free and inactive):
        logger.warning("Darwin host RAM counters unavailable")
        return MemorySample(0, 0, swap)
    total = int(total_text)
    available = (int(free[1]) + int(inactive[1])) * int(page_size[1])
    if total <= 0 or available > total:
        logger.warning("Inconsistent Darwin host RAM counters")
        return MemorySample(0, 0, swap)
    return MemorySample(total - available, total, swap)


def sample_host_memory() -> MemorySample:
    """Sample host RAM and swap usage across Windows, Linux, and macOS without crashing."""
    try:
        if sys.platform == "win32":
            status = _MemoryStatusEx()
            status.dwLength = ctypes.sizeof(_MemoryStatusEx)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                total_phys = int(status.ullTotalPhys)
                avail_phys = int(status.ullAvailPhys)
                used_phys = max(0, total_phys - avail_phys)
                page_used = max(0, int(status.ullTotalPageFile) - int(status.ullAvailPageFile))
                swap_used = max(0, page_used - used_phys)
                return MemorySample(
                    used_bytes=used_phys,
                    total_bytes=total_phys,
                    swap_used_bytes=swap_used,
                )
            return MemorySample(used_bytes=0, total_bytes=0, swap_used_bytes=None)
        if sys.platform.startswith("linux"):
            try:
                return _sample_linux_meminfo()
            except OSError:
                logger.warning("Linux host RAM counters unavailable")
                return MemorySample(0, 0, None)
        if sys.platform == "darwin":
            return _sample_darwin_memory()
    except Exception as exc:
        logger.warning("Host memory sampling failed (%s)", type(exc).__name__)
        return MemorySample(used_bytes=0, total_bytes=0, swap_used_bytes=None)
    return MemorySample(used_bytes=0, total_bytes=0, swap_used_bytes=None)


__all__ = [
    "FileLock",
    "MemorySample",
    "acquire_lock_within",
    "check_secret_file_permissions",
    "durable_fsync",
    "make_writable_for_cleanup",
    "resolve_contained_dir",
    "run_regex_with_timeout",
    "sample_host_memory",
    "sample_process_memory",
    "sample_process_rss_bytes",
    "set_readonly_0444",
    "to_posix_relpath",
]
