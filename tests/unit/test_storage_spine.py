"""Unit & branch tests for Layer 0–1 foundation and storage spine modules.

Exercises `errors.py`, `config.py`, `core/platform_io.py`, `core/schemas.py`,
`core/db.py`, `core/cas.py`, and `core/outbox.py` including Windows `0o444`
idempotency, concurrent `outbox.lock` flushes, `T7` torn-EOF recovery vs.
flushed tamper detection, `DeletionRecord v1` tombstones, and `refuse_run`
derivation from immutable outbox + revocations tables.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from parser_repair import PACKAGE_VERSION, ZERO_SHA256_PREFIXED
from parser_repair.config import WorkbenchConfig
from parser_repair.core import platform_io
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database, project_alarm_state_from_rows
from parser_repair.core.outbox import OutboxWriter, empty_timings_ms
from parser_repair.core.platform_io import (
    FileLock,
    MemorySample,
    check_secret_file_permissions,
    durable_fsync,
    make_writable_for_cleanup,
    run_regex_with_timeout,
    sample_host_memory,
    sample_process_memory,
    sample_process_rss_bytes,
    set_readonly_0444,
    to_posix_relpath,
)
from parser_repair.core.schemas import (
    canonical_json_bytes,
    check_json_depth,
    sha256_prefixed,
    utc_now_iso,
)
from parser_repair.errors import (
    HTTP_STATUS_BY_REASON,
    JOB_STATES,
    REASON_CODES,
    JobState,
    Method,
    ReasonCode,
    RunMode,
    WorkbenchError,
    default_http_status,
)

CASE_A = "case-0123456789abcdef"


# ---------------------------------------------------------------------------
# 1. `errors.py` & `config.py`
# ---------------------------------------------------------------------------


def test_errors_taxonomy_and_http_mappings() -> None:
    assert PACKAGE_VERSION == "1.0.0"
    assert len(REASON_CODES) == 30
    assert len(JOB_STATES) == 11
    assert {m.value for m in Method} == {"c4", "b1_v1", "manual"}
    assert {m.value for m in RunMode} == {"workflow", "benchmark", "system"}

    for code in ReasonCode:
        status = default_http_status(code)
        assert status in {409, 422, 503}
        assert HTTP_STATUS_BY_REASON[code] == status

    err = WorkbenchError(ReasonCode.QUEUE_FULL, "Queue capped")
    assert err.http_status == 409
    assert err.to_dict() == {
        "reason_code": "queue_full",
        "detail": "Queue capped",
        "http_status": 409,
    }

    err_str = WorkbenchError("refuse_run", "Alarm open", http_status=503, context={"seq": 4})
    assert err_str.reason_code == ReasonCode.REFUSE_RUN
    assert err_str.context == {"seq": 4}

    with pytest.raises(ValueError):
        WorkbenchError("not_a_real_code", "boom")


def test_config_from_env_and_loopback_guards(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("WORKBENCH_ADAPTER_MODE", "mock")
    monkeypatch.setenv("WORKBENCH_BIND_HOST", "localhost")
    monkeypatch.setenv("WORKBENCH_BIND_PORT", "8123")
    monkeypatch.setenv("WORKBENCH_API_URL", "http://127.0.0.1:8123")
    monkeypatch.setenv("LLM_BASE_URL", "http://[::1]:8080")
    monkeypatch.setenv("WORKBENCH_SEED", "7")

    cfg = WorkbenchConfig.from_env(project_root=project_root, var_dir=tmp_path / "var")
    cfg.ensure_var_dirs()
    assert cfg.bind_host == "localhost"
    assert cfg.bind_port == 8123
    assert cfg.global_seed == 7
    assert cfg.db_path == tmp_path / "var" / "jobs.sqlite"
    assert cfg.worker_lock_path == tmp_path / "var" / "locks" / "worker.lock"
    assert cfg.activation_lock_path == tmp_path / "var" / "locks" / "activation.lock"
    assert cfg.outbox_lock_path == tmp_path / "var" / "locks" / "outbox.lock"
    assert cfg.schema_sql_path.is_file()
    assert cfg.allowlist_path.is_file()
    assert cfg.schemas_dir.is_dir()

    # Non-loopback host/URLs MUST be rejected:
    with pytest.raises(ValueError):
        WorkbenchConfig(project_root=project_root, bind_host="0.0.0.0")  # noqa: S104
    with pytest.raises(ValueError):
        WorkbenchConfig(project_root=project_root, llm_base_url="https://api.openai.com")
    with pytest.raises(ValueError):
        WorkbenchConfig(project_root=project_root, api_url="http://192.168.1.5:8000")
    with pytest.raises(ValueError):
        WorkbenchConfig(project_root=project_root, bind_port=70000)


def test_config_resolve_commit_sha_fallbacks(tmp_path: Path) -> None:
    fake_root = tmp_path / "nogit"
    (fake_root / "configs").mkdir(parents=True)
    cfg = WorkbenchConfig(project_root=fake_root, var_dir=fake_root / "var")
    assert cfg.resolve_commit_sha() == "0000000"

    (fake_root / "configs" / "env.lock.json").write_text(
        json.dumps({"commit_sha": "deadbeef1234"}),
        encoding="utf-8",
    )
    assert cfg.resolve_commit_sha() == "deadbeef1234"


# ---------------------------------------------------------------------------
# 2. `core/platform_io.py`
# ---------------------------------------------------------------------------


def test_file_lock_exclusive_contention_and_no_unlink(tmp_path: Path) -> None:
    lock_file = tmp_path / "locks" / "worker.lock"
    lock1 = FileLock(lock_file, blocking=False)
    lock2 = FileLock(lock_file, blocking=False)

    with lock1:
        assert lock_file.exists()
        with pytest.raises(WorkbenchError) as exc_info:
            lock2.acquire()
        assert exc_info.value.reason_code == ReasonCode.SESSION_LOCKED
        assert exc_info.value.http_status == 409

    # Lock file MUST remain on disk (never unlinked!) and be re-acquirable:
    assert lock_file.exists()
    with lock2:
        assert lock_file.exists()
    # Second release is safe & idempotent:
    lock2.release()


def test_durable_fsync_and_posix_relpath(tmp_path: Path) -> None:
    nested = tmp_path / "a" / "b" / "file.bin"
    nested.parent.mkdir(parents=True)
    with nested.open("wb") as fh:
        fh.write(b"payload")
        fh.flush()
        durable_fsync(fh.fileno())
    assert to_posix_relpath(nested, tmp_path) == "a/b/file.bin"

    from parser_repair.core.platform_io import resolve_contained_dir

    assert resolve_contained_dir("sub/dir", default_dir=tmp_path, allowed_root=tmp_path) == (
        tmp_path.resolve() / "sub" / "dir"
    )
    for unc_bad in ("\\\\host\\share", "//host/share"):
        with pytest.raises(WorkbenchError) as exc_unc:
            resolve_contained_dir(unc_bad, default_dir=tmp_path)
        assert exc_unc.value.reason_code == ReasonCode.SCHEMA_VIOLATION
        assert exc_unc.value.http_status == 422


def test_check_secret_file_permissions_windows_and_posix_monkeypatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = tmp_path / "api.token"
    secret.write_text("top-secret-token", encoding="utf-8")

    # Missing file rejected:
    with pytest.raises(WorkbenchError) as exc_miss:
        check_secret_file_permissions(tmp_path / "missing.token")
    assert exc_miss.value.reason_code == ReasonCode.DEPENDENCY_ERROR
    assert exc_miss.value.http_status == 503

    # Directory rejected:
    with pytest.raises(WorkbenchError):
        check_secret_file_permissions(tmp_path)

    # Current platform check:
    if os.name == "posix":
        secret.chmod(0o600)
        assert check_secret_file_permissions(secret) == []
        secret.chmod(0o644)
        with pytest.raises(WorkbenchError) as exc_real:
            check_secret_file_permissions(secret)
        assert exc_real.value.http_status == 503
    else:
        assert check_secret_file_permissions(secret) == ["windows_ntfs_acl_advisory"]

    # Simulated POSIX 0o600 passes, 0o644 fails closed:
    monkeypatch.setattr(platform_io, "_is_posix_host", lambda: True)
    monkeypatch.setattr(platform_io, "_get_file_mode", lambda _p: stat.S_IFREG | 0o600)
    assert check_secret_file_permissions(secret) == []

    monkeypatch.setattr(platform_io, "_get_file_mode", lambda _p: stat.S_IFREG | 0o644)
    with pytest.raises(WorkbenchError) as exc_perm:
        check_secret_file_permissions(secret)
    assert exc_perm.value.reason_code == ReasonCode.DEPENDENCY_ERROR
    assert "0600" in exc_perm.value.detail


def test_readonly_0444_and_cleanup_helper(tmp_path: Path) -> None:
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"immutable")
    set_readonly_0444(blob)
    assert (os.stat(blob).st_mode & stat.S_IWUSR) == 0
    make_writable_for_cleanup(blob)
    blob.unlink()
    assert not blob.exists()


def test_run_regex_with_timeout_pass_invalid_and_redos_kill() -> None:
    ok, err = run_regex_with_timeout(r"^%(?:ASA|FTD)-6-302013:", ["%FTD-6-302013: test"], timeout_s=2.0)
    assert ok is True and err is None

    ok_inv, err_inv = run_regex_with_timeout(r"([unclosed", ["abc"], timeout_s=2.0)
    assert ok_inv is False and err_inv == "invalid_regex"

    t0 = time.monotonic()
    ok_redos, err_redos = run_regex_with_timeout(
        r"^(a+)+$",
        ["a" * 30 + "!"],
        timeout_s=0.4,
    )
    elapsed = time.monotonic() - t0
    assert ok_redos is False and err_redos == "redos_timeout"
    assert elapsed < 3.0


def test_sample_host_memory_returns_positive_total_and_handles_linux_parser(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = sample_host_memory()
    assert isinstance(sample, MemorySample)
    assert sample.total_bytes > 0
    assert 0 <= sample.used_bytes <= sample.total_bytes

    # Exercise Linux /proc/meminfo parser via monkeypatch:
    fake_meminfo = (
        "MemTotal:       16384000 kB\n"
        "MemAvailable:    8192000 kB\n"
        "SwapTotal:       2048000 kB\n"
        "SwapFree:        1024000 kB\n"
    )
    meminfo_path = tmp_path / "meminfo"
    meminfo_path.write_text(fake_meminfo, encoding="utf-8")
    monkeypatch.setattr(platform_io, "Path", lambda _p: meminfo_path)
    linux_sample = platform_io._sample_linux_meminfo()
    assert linux_sample.total_bytes == 16384000 * 1024
    assert linux_sample.used_bytes == 8192000 * 1024
    assert linux_sample.swap_used_bytes == 1024000 * 1024
    monkeypatch.undo()

    # Exercise macOS sysctl + vm_stat parser via monkeypatch:
    class _Proc:
        def __init__(self, stdout: str) -> None:
            self.returncode = 0
            self.stdout = stdout

    monkeypatch.setattr(platform_io.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        platform_io.subprocess,
        "run",
        lambda cmd, **_kw: (
            _Proc("68719476736\n")
            if "hw.memsize" in cmd
            else _Proc("total = 1024.00M  used = 128.50M  free = 895.50M")
            if "vm.swapusage" in cmd
            else _Proc(
                "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
                "Pages free:                             1000.\n"
                "Pages inactive:                          500.\n"
            )
        ),
    )
    darwin_sample = platform_io._sample_darwin_memory()
    assert darwin_sample.total_bytes == 68719476736
    assert darwin_sample.used_bytes == darwin_sample.total_bytes - 1500 * 16384
    assert darwin_sample.swap_used_bytes == int(128.5 * 1024**2)
    monkeypatch.undo()

    # Exercise fallback safety on unknown platform:
    monkeypatch.setattr(platform_io.sys, "platform", "unknownos")
    fallback = sample_host_memory()
    assert fallback == MemorySample(0, 0, None)


def test_sample_process_rss_linux_proc_vmrss_and_darwin_ps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Current host process sample always returns non-negative RSS + positive host total RAM:
    proc_sample = sample_process_memory()
    assert isinstance(proc_sample, MemorySample)
    assert proc_sample.used_bytes >= 0
    assert proc_sample.total_bytes > 0
    assert proc_sample.swap_used_bytes == 0

    # 1. Linux `/proc/self/status` VmRSS parsing (reflects CURRENT RSS, not peak VmHWM!):
    status_file = tmp_path / "status"
    status_file.write_text(
        "Name:\tpython\nVmPeak:\t900000 kB\nVmHWM:\t524288 kB\nVmRSS:\t131072 kB\nThreads:\t4\n",
        encoding="utf-8",
    )
    assert platform_io._sample_linux_proc_rss_bytes(status_file) == 131072 * 1024

    # RSS shrinks when memory is freed (unlike irreversible ru_maxrss):
    status_file.write_text("VmHWM:\t524288 kB\nVmRSS:\t65536 kB\n", encoding="utf-8")
    assert platform_io._sample_linux_proc_rss_bytes(status_file) == 65536 * 1024
    assert platform_io._parse_linux_vmrss_bytes("VmRSS: 12 mB\n") == 12 * 1024 * 1024
    assert platform_io._parse_linux_vmrss_bytes("VmRSS: notanint kB\n") is None
    assert platform_io._parse_linux_vmrss_bytes("Name: python\n") is None

    monkeypatch.setattr(platform_io.sys, "platform", "linux")
    monkeypatch.setattr(platform_io, "Path", lambda _p: status_file)
    assert sample_process_rss_bytes() == 65536 * 1024

    # Linux fallback to ru_maxrss when /proc/self/status is unreadable:
    missing_status = tmp_path / "missing_status"
    monkeypatch.setattr(platform_io, "Path", lambda _p: missing_status)
    monkeypatch.setattr(platform_io, "_fallback_posix_ru_maxrss_bytes", lambda: 99999)
    assert sample_process_rss_bytes() == 99999

    # Linux sample_host_memory falls back cleanly to current RSS if /proc/meminfo raises OSError:
    fallback_host = sample_host_memory()
    assert fallback_host == MemorySample(used_bytes=0, total_bytes=0, swap_used_bytes=None)
    monkeypatch.undo()

    # 2. macOS (`darwin`) `ps -o rss= -p <pid>` current RSS parsing (zero shell=True):
    captured_ps_cmds: list[list[str]] = []
    captured_ps_kwargs: list[dict[str, Any]] = []

    class _PsProc:
        def __init__(self, returncode: int, stdout: str) -> None:
            self.returncode = returncode
            self.stdout = stdout

    def _fake_ps_run(cmd: list[str], **kwargs: Any) -> _PsProc:
        captured_ps_cmds.append(list(cmd))
        captured_ps_kwargs.append(dict(kwargs))
        return _PsProc(0, "  49152 \n")

    monkeypatch.setattr(platform_io.sys, "platform", "darwin")
    monkeypatch.setattr(platform_io.shutil, "which", lambda name: "/bin/ps" if name == "ps" else None)
    monkeypatch.setattr(platform_io.subprocess, "run", _fake_ps_run)

    darwin_rss = sample_process_rss_bytes()
    assert darwin_rss == 49152 * 1024
    assert captured_ps_cmds[-1][:4] == ["/bin/ps", "-o", "rss=", "-p"]
    assert captured_ps_kwargs[-1].get("shell", False) is False

    # macOS fallback to ru_maxrss when ps fails or returns non-digit output:
    monkeypatch.setattr(platform_io.subprocess, "run", lambda _cmd, **_kw: _PsProc(1, ""))
    monkeypatch.setattr(platform_io, "_fallback_posix_ru_maxrss_bytes", lambda: 77777)
    assert sample_process_rss_bytes() == 77777

    monkeypatch.setattr(platform_io.shutil, "which", lambda _name: None)
    assert platform_io._sample_darwin_ps_rss_bytes() is None


def test_platform_io_containment_locks_and_fallback_branches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise remaining platform_io safety guards and cross-platform fallback branches."""
    # 1. FileLock.acquire() re-entrant no-op while held & make_writable_for_cleanup missing file
    lock_file = tmp_path / "reentrant.lock"
    lk = FileLock(lock_file, blocking=False)
    lk.acquire()
    try:
        lk.acquire()  # already held -> early return without leaking fd
    finally:
        lk.release()
    make_writable_for_cleanup(tmp_path / "does_not_exist.bin")

    # 2. _get_file_mode & check_secret_file_permissions symlink rejection
    reg_file = tmp_path / "sec.key"
    reg_file.write_text("tok", encoding="utf-8")
    assert platform_io._get_file_mode(reg_file) > 0
    monkeypatch.setattr(Path, "is_symlink", lambda _self: True)
    with pytest.raises(WorkbenchError) as exc_sym:
        check_secret_file_permissions(reg_file)
    assert exc_sym.value.reason_code == ReasonCode.DEPENDENCY_ERROR
    assert platform_io._is_junction_or_symlink(reg_file) is True
    monkeypatch.undo()

    # 3. _is_junction_or_symlink junction True / OSError fallback
    monkeypatch.setattr(platform_io.os.path, "isjunction", lambda _p: True, raising=False)
    assert platform_io._is_junction_or_symlink(tmp_path) is True
    monkeypatch.setattr(
        platform_io.os.path,
        "isjunction",
        lambda _p: (_ for _ in ()).throw(OSError("no junction")),
        raising=False,
    )
    assert platform_io._is_junction_or_symlink(tmp_path) is False
    monkeypatch.undo()

    # 4. resolve_contained_dir: existing subdir, symlink traversal, and escape checks
    existing_sub = tmp_path / "ok_sub"
    existing_sub.mkdir()
    assert (
        platform_io.resolve_contained_dir("ok_sub", default_dir=tmp_path, allowed_root=tmp_path)
        == existing_sub.resolve()
    )
    monkeypatch.setattr(platform_io, "_is_junction_or_symlink", lambda _p: True)
    with pytest.raises(WorkbenchError) as exc_junc:
        platform_io.resolve_contained_dir("ok_sub", default_dir=tmp_path, allowed_root=tmp_path)
    assert exc_junc.value.reason_code == ReasonCode.SCHEMA_VIOLATION
    monkeypatch.undo()

    # 5. _parse_linux_vmrss_bytes & _sample_darwin_ps_rss_bytes error branches
    assert platform_io._parse_linux_vmrss_bytes("VmRSS:\n") is None
    assert platform_io._parse_linux_vmrss_bytes("VmRSS: -10 kB\n") is None

    class _PsProc:
        def __init__(self, rc: int, out: str) -> None:
            self.returncode = rc
            self.stdout = out

    monkeypatch.setattr(platform_io.shutil, "which", lambda _n: "/bin/ps")
    monkeypatch.setattr(
        platform_io.subprocess,
        "run",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("ps fail")),
    )
    assert platform_io._sample_darwin_ps_rss_bytes() is None
    monkeypatch.setattr(platform_io.subprocess, "run", lambda *_a, **_kw: _PsProc(0, "NaN\n"))
    assert platform_io._sample_darwin_ps_rss_bytes() is None
    monkeypatch.undo()

    # 6. _fallback_posix_ru_maxrss_bytes on win32 + sample_process_rss_bytes / sample_host_memory edge paths
    if platform_io.sys.platform == "win32":
        assert platform_io._fallback_posix_ru_maxrss_bytes() == 0

    monkeypatch.setattr(platform_io.sys, "platform", "freebsd")
    monkeypatch.setattr(platform_io, "_is_posix_host", lambda: True)
    monkeypatch.setattr(platform_io, "_fallback_posix_ru_maxrss_bytes", lambda: 12345)
    assert sample_process_rss_bytes() == 12345
    monkeypatch.setattr(platform_io, "_is_posix_host", lambda: False)
    assert sample_process_rss_bytes() == 0
    monkeypatch.setattr(
        platform_io,
        "_is_posix_host",
        lambda: (_ for _ in ()).throw(RuntimeError("probe fail")),
    )
    assert sample_process_rss_bytes() == 0
    monkeypatch.undo()

    # 7. sample_host_memory darwin & exception fallback + _sample_darwin_memory used==0 fallback
    monkeypatch.setattr(platform_io.sys, "platform", "darwin")
    monkeypatch.setattr(platform_io.shutil, "which", lambda _n: None)
    monkeypatch.setattr(platform_io, "_sample_darwin_ps_rss_bytes", lambda: 4096)
    darwin_mem = sample_host_memory()
    assert darwin_mem == MemorySample(used_bytes=0, total_bytes=0, swap_used_bytes=None)

    monkeypatch.setattr(
        platform_io,
        "_sample_darwin_memory",
        lambda: (_ for _ in ()).throw(RuntimeError("darwin fail")),
    )
    assert sample_host_memory() == MemorySample(used_bytes=0, total_bytes=0, swap_used_bytes=None)
    monkeypatch.undo()

    # 8. run_regex_with_timeout unexpected worker error exit code
    class _FakeProc:
        returncode = 99

        def communicate(self, input: bytes | None = None, timeout: float | None = None) -> tuple[bytes, bytes]:
            return (b"", b"")

    monkeypatch.setattr(platform_io.subprocess, "Popen", lambda *_a, **_kw: _FakeProc())
    assert run_regex_with_timeout("abc", ["abc"]) == (False, "regex_worker_error")
    monkeypatch.undo()


def test_check_json_depth_guard_and_config_compose_fields(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Depth exactly equal to limit passes:
    check_json_depth(b"{" * 32 + b"}" * 32, max_depth=32)
    check_json_depth(b"[" * 32 + b"]" * 32, max_depth=32)
    check_json_depth('{"a": [1, 2, {"b": 3}]}', max_depth=3)

    # Braces/brackets inside quoted strings and escaped quotes/backslashes are ignored:
    check_json_depth(
        b'{"braces":"' + b"{" * 100 + b'","esc":"\\"[[[[[[","bs":"\\\\"}',
        max_depth=1,
    )

    # Exceeding max_depth fails closed with SCHEMA_VIOLATION (422), stack-safe on huge depth:
    with pytest.raises(WorkbenchError) as exc_33:
        check_json_depth(b"[" * 33 + b"]" * 33, max_depth=32)
    assert exc_33.value.reason_code == ReasonCode.SCHEMA_VIOLATION
    assert exc_33.value.http_status == 422

    with pytest.raises(WorkbenchError) as exc_deep:
        check_json_depth(b"[" * 5000 + b"]" * 5000, max_depth=32)
    assert exc_deep.value.reason_code == ReasonCode.SCHEMA_VIOLATION

    with pytest.raises(WorkbenchError):
        check_json_depth(b"{}", max_depth=-1)

    # Config Compose HTTP mock-LLM toggle + default_stream_fixtures validation:
    cfg_default = WorkbenchConfig(project_root=project_root, var_dir=tmp_path / "v0")
    assert cfg_default.use_http_mock_llm is False
    assert "logs-cisco_asa.log-default" in cfg_default.default_stream_fixtures

    monkeypatch.setenv("WORKBENCH_USE_HTTP_MOCK_LLM", "1")
    cfg_env = WorkbenchConfig.from_env(project_root=project_root, var_dir=tmp_path / "v1")
    assert cfg_env.use_http_mock_llm is True

    monkeypatch.setenv("WORKBENCH_USE_HTTP_MOCK_LLM", "maybe")
    with pytest.raises(ValueError):
        WorkbenchConfig.from_env(project_root=project_root, var_dir=tmp_path / "v2")

    with pytest.raises(ValueError):
        WorkbenchConfig(
            project_root=project_root,
            var_dir=tmp_path / "v3",
            default_stream_fixtures={"bad": "not-a-dict"},  # type: ignore[dict-item]
        )


def test_project_alarm_state_from_rows_pure_projection() -> None:
    proj_empty = project_alarm_state_from_rows([], [])
    assert proj_empty.refuse_run is False
    assert proj_empty.open_alarms == []
    assert proj_empty.reasons == []

    rows = [
        {"seq": 1, "step": "alarm_raised", "reason_code": "unapproved_write"},
        {"seq": 2, "step": "alarm_acked"},
        {"seq": 3, "step": "alarm_raised", "reason_code": "outcome_alarm"},
        {"seq": 4, "step": "backup_ok"},
        {"seq": 5, "step": "backup_failed"},
    ]
    proj = project_alarm_state_from_rows(rows, ["cisco-asa"])
    assert proj.refuse_run is True
    assert proj.last_ack_seq == 2
    assert len(proj.open_alarms) == 1 and proj.open_alarms[0]["seq"] == 3
    assert proj.backup_failed_open is True
    assert proj.active_approval_revoked_streams == ["cisco-asa"]
    assert proj.reasons == [
        "alarm_raised:outcome_alarm:seq=3",
        "backup_failed:seq=5",
        "active_approval_revoked:cisco-asa",
    ]


# ---------------------------------------------------------------------------
# 3. `core/cas.py`
# ---------------------------------------------------------------------------


def test_cas_idempotent_put_bytes_on_0444_never_hits_winerror_5(cas: CASStore) -> None:
    payload = b'{"hello":"world"}'
    d1 = cas.put_bytes(payload)
    # Repeat put over existing read-only 0444 file MUST succeed idempotently:
    d2 = cas.put_bytes(payload)
    assert d1 == d2
    assert cas.exists(d1)
    assert cas.get_bytes(d1) == payload
    assert cas.get_json(d1) == {"hello": "world"}

    obj_path = cas.object_path(d1)
    assert obj_path.parent.name == d1[7:9]
    assert (os.stat(obj_path).st_mode & stat.S_IWUSR) == 0


def test_cas_detects_corruption_on_get_put_and_verify_all(cas: CASStore) -> None:
    digest = cas.put_json({"k": "v"})
    obj_path = cas.object_path(digest)
    make_writable_for_cleanup(obj_path)
    obj_path.write_bytes(b'{"k":"TAMPERED"}')
    set_readonly_0444(obj_path)

    with pytest.raises(WorkbenchError) as exc_get:
        cas.get_bytes(digest)
    assert exc_get.value.reason_code == ReasonCode.REFUSE_RUN
    assert exc_get.value.http_status == 503

    with pytest.raises(WorkbenchError) as exc_put:
        cas.put_json({"k": "v"})
    assert exc_put.value.reason_code == ReasonCode.REFUSE_RUN

    res = cas.verify_all()
    assert res.ok is False
    assert any("corrupt:" in e for e in res.errors)


def test_cas_verify_all_honors_tombstones_and_rejects_missing_untombstoned(cas: CASStore) -> None:
    d_keep = cas.put_bytes(b"keep-me")
    d_del = cas.put_bytes(b"expire-me")
    d_missing = sha256_prefixed(b"never-stored")

    # Delete d_del as expired:
    path_del = cas.object_path(d_del)
    make_writable_for_cleanup(path_del)
    path_del.unlink()

    ok_res = cas.verify_all(tombstoned_digests={d_del}, required_digests={d_keep, d_del})
    assert ok_res.ok is True
    assert ok_res.verified_count == 1
    assert ok_res.tombstoned_absent_count == 1

    bad_res = cas.verify_all(tombstoned_digests={d_del}, required_digests={d_keep, d_missing})
    assert bad_res.ok is False
    assert any(d_missing in e for e in bad_res.errors)

    with pytest.raises(WorkbenchError) as exc_fmt:
        cas.object_path("not-a-digest")
    assert exc_fmt.value.reason_code == ReasonCode.SCHEMA_VIOLATION

    with pytest.raises(WorkbenchError) as exc_miss:
        cas.get_bytes(d_missing)
    assert exc_miss.value.reason_code == ReasonCode.REFUSE_RUN

    # Non-dict JSON in CAS rejected by get_json:
    arr_digest = cas.put_bytes(b"[1,2,3]")
    with pytest.raises(WorkbenchError) as exc_arr:
        cas.get_json(arr_digest)
    assert exc_arr.value.reason_code == ReasonCode.REFUSE_RUN


# ---------------------------------------------------------------------------
# 4. `core/db.py` CRUD & `derive_refuse_run_reasons`
# ---------------------------------------------------------------------------


def test_db_job_lifecycle_list_claim_and_transition(db: Database) -> None:
    db.enqueue_job(
        job_id="j1",
        stream="cisco-asa",
        case_id=CASE_A,
        method=Method.C4,
        mode="workflow",
        queued_at="2026-11-23T00:00:01Z",
    )
    db.enqueue_job(
        job_id="j2",
        stream="cisco-asa",
        case_id=CASE_A,
        method=Method.B1_V1,
        mode="workflow",
        queued_at="2026-11-23T00:00:02Z",
    )
    assert [j.job_id for j in db.list_jobs(state="queued")] == ["j1", "j2"]
    assert [j.job_id for j in db.list_jobs(method="b1_v1")] == ["j2"]

    claimed = db.claim_next_job()
    assert claimed is not None and claimed.job_id == "j1" and claimed.state == "running"

    db.transition_job("j1", JobState.RUNNING, JobState.AWAITING_REVIEW)
    row = db.get_job("j1")
    assert row is not None and row.state == "awaiting_review" and row.reason_code is None

    # Wrong from_state fails closed:
    with pytest.raises(WorkbenchError) as exc_bad:
        db.transition_job("j1", "queued", "approved")
    assert exc_bad.value.reason_code == ReasonCode.ILLEGAL_TRANSITION

    # Non-null reason_code on non-failed/superseded fails closed:
    with pytest.raises(WorkbenchError):
        db.transition_job("j1", "awaiting_review", "approved", "c4_timeout")


def test_db_receipt_and_approval_queries_and_baseline_seed(db: Database) -> None:
    a0, p0, r0 = sha256_prefixed(b"a0"), sha256_prefixed(b"p0"), sha256_prefixed(b"r0")
    seeded = db.seed_baseline_approval_and_activation(
        stream="cisco-asa",
        approval_sha256=a0,
        parser_sha256=p0,
        report_sha256=r0,
    )
    assert seeded is not None and seeded.seq == 1 and seeded.ok == 1

    # Second baseline on different parser does NOT re-seed seq=1 if stream already has activations:
    seeded2 = db.seed_baseline_approval_and_activation(
        stream="cisco-asa",
        approval_sha256=sha256_prefixed(b"a0b"),
        parser_sha256=sha256_prefixed(b"p0b"),
        report_sha256=sha256_prefixed(b"r0b"),
    )
    assert seeded2 is None

    db.enqueue_job(job_id="j-q", stream="cisco-asa", case_id=CASE_A, method="c4", mode="workflow")
    db.charge_attempt("j-q", 1)
    prop1 = sha256_prefixed(b"prop-1")
    rcpt1 = sha256_prefixed(b"rcpt-1")
    db.record_proposal(prop1, "j-q", 1)
    db.record_receipt(rcpt1, prop1)
    latest_r = db.get_latest_receipt_for_job("j-q")
    assert latest_r is not None and latest_r["receipt_sha256"] == rcpt1

    appr1 = sha256_prefixed(b"appr-1")
    db.record_approval(appr1, sha256_prefixed(b"rep-1"), receipt_sha256=rcpt1)
    by_sha = db.get_approval_by_sha(appr1)
    by_job = db.get_approval_for_job("j-q")
    assert by_sha == by_job and by_sha is not None and by_sha["receipt_sha256"] == rcpt1


# ---------------------------------------------------------------------------
# 5. `core/outbox.py` Transactional Flush, Concurrency, T7 Crash vs Tamper & Alarms
# ---------------------------------------------------------------------------


def test_empty_timings_ms_validation() -> None:
    t = empty_timings_ms(total_ms=12.0, c5_ms=0.5)
    assert len(t) == 10
    assert t["total_ms"] == 12.0 and t["c5_ms"] == 0.5 and t["c9_ms"] is None
    with pytest.raises(ValueError):
        empty_timings_ms(nonexistent_phase_ms=1.0)


def test_outbox_append_flush_lf_only_and_idempotent(
    db: Database,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    with db.write_tx() as conn:
        seq1, sha1 = outbox.enqueue_record(conn, make_run_record(step="step_1"))
        seq2, sha2 = outbox.append_in_tx(conn, make_run_record(step="step_2"))

    assert (seq1, seq2) == (1, 2)
    assert db.get_chain_head() == (2, sha2)

    flushed = outbox.flush_pending()
    assert flushed == 2
    assert outbox.flush_pending() == 0

    raw = outbox.records_path.read_bytes()
    assert b"\r\n" not in raw
    lines = raw.splitlines()
    assert len(lines) == 2
    rec1 = json.loads(lines[0].decode("utf-8"))
    rec2 = json.loads(lines[1].decode("utf-8"))
    assert rec1["prev_sha256"] == ZERO_SHA256_PREFIXED
    assert rec2["prev_sha256"] == sha1
    assert sha256_prefixed(lines[1]) == sha2

    verify = outbox.recover_and_verify()
    assert verify.ok is True and verify.head_seq == 2 and verify.flushed_count == 2
    assert verify.truncated_bytes == 0


def test_outbox_concurrent_flush_produces_zero_duplicate_lines(
    db: Database,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    with db.write_tx() as conn:
        for i in range(6):
            outbox.append_in_tx(conn, make_run_record(step=f"batch_{i}"))

    barrier = threading.Barrier(4)
    errors: list[BaseException] = []

    def _worker() -> None:
        try:
            barrier.wait(timeout=5.0)
            outbox.flush_pending()
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)

    assert errors == []
    lines = outbox.records_path.read_bytes().splitlines()
    seqs = [json.loads(line.decode("utf-8"))["seq"] for line in lines]
    assert seqs == [1, 2, 3, 4, 5, 6]
    assert outbox.recover_and_verify().ok is True


def test_outbox_t7_truncates_partial_eof_only_when_unflushed_exists(
    db: Database,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    # Flush seq=1 cleanly:
    with db.write_tx() as conn:
        outbox.append_in_tx(conn, make_run_record(step="committed_1"))
    assert outbox.flush_pending() == 1

    # Enqueue seq=2 (flushed_at IS NULL) and simulate SIGKILL torn partial EOF bytes:
    with db.write_tx() as conn:
        outbox.append_in_tx(conn, make_run_record(step="unflushed_2"))
    torn = b'{"bundle_sha256":"sha256:truncated_mid_write'
    with outbox.records_path.open("ab") as fh:
        fh.write(torn)

    res = outbox.recover_and_verify()
    assert res.ok is True
    assert res.truncated_bytes == len(torn)
    assert res.head_seq == 2
    assert res.flushed_count == 2

    lines = outbox.records_path.read_bytes().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[1].decode("utf-8"))["step"] == "unflushed_2"


def test_outbox_t7_crash_after_fsync_before_flushed_at_update_no_dup(
    db: Database,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    with db.write_tx() as conn:
        outbox.append_in_tx(conn, make_run_record(step="already_on_disk"))
    # Manually write exact canonical line to disk WITHOUT updating flushed_at:
    rec = outbox.iter_records()[0]
    outbox.records_path.parent.mkdir(parents=True, exist_ok=True)
    with outbox.records_path.open("ab") as fh:
        fh.write(canonical_json_bytes(rec) + b"\n")

    res = outbox.recover_and_verify()
    assert res.ok is True and res.truncated_bytes == 0 and res.flushed_count == 1
    assert len(outbox.records_path.read_bytes().splitlines()) == 1


def test_outbox_t7_tamper_on_flushed_row_never_auto_heals(
    db: Database,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    with db.write_tx() as conn:
        outbox.append_in_tx(conn, make_run_record(step="flushed_1"))
        outbox.append_in_tx(conn, make_run_record(step="flushed_2"))
    assert outbox.flush_pending() == 2

    # Tamper 1 byte in flushed line 1:
    original = outbox.records_path.read_bytes()
    tampered = original.replace(b"flushed_1", b"flushed_X", 1)
    outbox.records_path.write_bytes(tampered)

    res = outbox.recover_and_verify()
    assert res.ok is False
    assert any("jsonl_flushed_tamper" in e for e in res.errors)
    # File MUST NOT have been auto-healed/rewritten:
    assert outbox.records_path.read_bytes() == tampered

    # Restore exact flushed content and test unexpected trailing bytes with 0 unflushed rows:
    outbox.records_path.write_bytes(original + b"rogue-trailing")
    res_extra = outbox.recover_and_verify()
    assert res_extra.ok is False
    assert any("unexpected_trailing_data" in e for e in res_extra.errors)

    # Missing JSONL ledger while flushed rows exist MUST fail closed:
    outbox.records_path.unlink()
    res_missing = outbox.recover_and_verify()
    assert res_missing.ok is False
    assert "jsonl_missing_with_flushed_rows" in res_missing.errors

    # Truncated flushed ledger (only 1 of 2 flushed lines) MUST fail closed:
    outbox.records_path.write_bytes(original.splitlines(keepends=True)[0])
    res_trunc = outbox.recover_and_verify()
    assert res_trunc.ok is False
    assert any("jsonl_truncated_flushed" in e for e in res_trunc.errors)


def test_outbox_and_db_derive_refuse_run_reasons_from_immutable_rows(
    db: Database,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    # 1. Clean initially:
    assert db.derive_refuse_run_reasons() == []
    assert outbox.get_system_alarm_state().refuse_run is False

    # 2. alarm_raised > alarm_acked triggers refuse_run:
    with db.write_tx() as conn:
        outbox.append_in_tx(
            conn,
            make_run_record(step="alarm_raised", outcome="alarm", reason_code="unapproved_write"),
        )
    assert outbox.get_system_alarm_state().refuse_run is True
    assert any("alarm_raised:unapproved_write" in r for r in db.derive_refuse_run_reasons())

    # 3. alarm_acked lifts alarm:
    with db.write_tx() as conn:
        outbox.append_in_tx(conn, make_run_record(step="alarm_acked", outcome="ok"))
    assert outbox.get_system_alarm_state().refuse_run is False
    assert db.derive_refuse_run_reasons() == []

    # 4. backup_failed > backup_ok triggers refuse_run, then backup_ok lifts it:
    with db.write_tx() as conn:
        outbox.append_in_tx(
            conn,
            make_run_record(step="backup_failed", outcome="failed", reason_code="backup_failed"),
        )
    st_bf = outbox.get_system_alarm_state()
    assert st_bf.refuse_run is True and st_bf.backup_failed_open is True
    assert any("backup_failed" in r for r in db.derive_refuse_run_reasons())

    with db.write_tx() as conn:
        outbox.append_in_tx(conn, make_run_record(step="backup_ok", outcome="ok"))
    assert outbox.get_system_alarm_state().refuse_run is False

    # 5. Revoking active stream approval triggers refuse_run:
    a0, p0 = sha256_prefixed(b"active-a0"), sha256_prefixed(b"active-p0")
    db.seed_baseline_approval_and_activation(
        stream="cisco-asa",
        approval_sha256=a0,
        parser_sha256=p0,
        report_sha256=sha256_prefixed(b"active-r0"),
    )
    db.record_revocation(sha256_prefixed(b"rev-active"), a0)
    st_rev = outbox.get_system_alarm_state()
    assert st_rev.refuse_run is True
    assert st_rev.active_approval_revoked_streams == ["cisco-asa"]
    assert "active_approval_revoked:cisco-asa" in db.derive_refuse_run_reasons()


def test_outbox_tombstone_digests_integrates_with_cas_verify_all(
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    make_run_record: Callable[..., dict[str, Any]],
) -> None:
    expired_digest = cas.put_bytes(b"expired-artifact-payload")
    rel_path = f"var/cas/{expired_digest[7:9]}/{expired_digest[7:]}.bin"
    tombstone_doc = {
        "schema": "DeletionRecord v1",
        "job_id": None,
        "producer": "CLI",
        "created_at": utc_now_iso(),
        "operator": "alice",
        "retention_policy": "30-day-retention",
        "reason": "Expired raw CAS artifact",
        "deleted_items": [
            {
                "artifact_class": "processed_cas",
                "sha256": expired_digest,
                "relative_path": rel_path,
                "deleted_at": utc_now_iso(),
            }
        ],
    }
    tombstone_sha = cas.put_json(tombstone_doc)
    with db.write_tx() as conn:
        outbox.append_in_tx(
            conn,
            make_run_record(
                step="deletion_tombstone",
                producer="CLI",
                outcome="ok",
                cas_digests=[tombstone_sha],
            ),
        )
    outbox.flush_pending()

    # Unlink expired CAS blob after tombstone committed:
    expired_path = cas.object_path(expired_digest)
    make_writable_for_cleanup(expired_path)
    expired_path.unlink()

    tomb_digests, tomb_paths = outbox.get_tombstone_digests(cas)
    assert tomb_digests == {expired_digest}
    assert tomb_paths == {rel_path}

    verify = cas.verify_all(
        tombstoned_digests=tomb_digests,
        required_digests={tombstone_sha, expired_digest},
    )
    assert verify.ok is True
    assert verify.verified_count == 1
    assert verify.tombstoned_absent_count == 1
    assert sys.version_info >= (3, 11)
