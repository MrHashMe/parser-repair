# M6 Oral Viva Code Walkthrough & Defense Cheat-Sheet (`parser-repair`)

> **Pinned Commit:** `HEAD` = `b4b6a3b` (`MAAI-7102-002` — AI-Assisted Security-Log Parser Repair Workbench, `40` modules, `564` tests, `90.10%` cov, `50/50` true mutation kills)  
> **Scope & Honesty Framing:** Every file path, symbol name, and line anchor below was verified directly against `HEAD` (`b4b6a3b`). Tier-1 local Windows 11 sandbox runs are explicitly labeled **`[MOCKED]`** (`adapter_is_mock=True`, `rsigma_is_mock=True`); Tier-2A local live-GPU runs on **`NVIDIA GeForce RTX 5090 (32 GB VRAM)`** (`qwen2.5-coder-7b-instruct Q4_K_M`, `llm_is_mock=False`, `es_is_mock=True`, `rsigma_is_mock=True`, clean tree `a7ca2ba`) are **VERIFIED ON DISK** (Subsystem 8); target-host Apple Silicon (`MacBook Pro M5 Max, 64 GB, arm64`) benchmarks (`Qwen3.8-27B`/`gpt-oss-20b` `T2`, `T1-Mac`, `T4`, `T9`) remain strictly **`[PENDING MAC EXECUTION]`** with zero fabricated metrics.

---

## Quick Master Navigation & Viva Opening Card

| # | Subsystem | Primary Source Files | Core Architectural Invariant |
|---|---|---|---|
| **1** | Cross-Platform I/O, Locking & ReDoS Watchdog | `src/parser_repair/core/platform_io.py` | Kernel-blocking `LockFileEx`/`flock` with zero 1 s sleep cliff, `python -I` ReDoS killer, symlink/junction/ADS path jail |
| **2** | Immutable Content-Addressed Store (CAS) | `src/parser_repair/core/cas.py` | Lock-free `os.link` `0o444` publication avoiding NTFS `STATUS_DELETE_PENDING`, bounded read retry, tombstone-aware verification |
| **3** | SQLite WAL, 23 Triggers & Crash-Safe Outbox | `src/parser_repair/core/db.py`, `src/parser_repair/core/outbox.py`, `docs/specs/schema.sql` | `BEGIN IMMEDIATE` + 23 immutable DDL triggers, monotonic restore CTE, `activation.lock -> outbox.lock` DAG, `O(1)` tail-seek + `T7` torn-tail vs tamper split |
| **4** | C5 Fail-Closed Linter & Canonical Grok Table | `src/parser_repair/core/c5_linter.py`, `src/parser_repair/core/grok_mapping.py` | `8,192 B` raw-byte cap, 10 closed codes, iterative depth-32/finite JSON, 43-macro zero-drift table, billion-laughs & AST/Thompson ReDoS blocks, Java `$N` `gsub`, descending RFC 6902 pointers |
| **5** | C9 Release Authority & C8 Review Barrier | `src/parser_repair/core/es_access.py`, `src/parser_repair/core/c9_release.py`, `src/parser_repair/core/c8_report.py` | Sole `l15-c9` chokepoint, canonical `PUT -> GET` parity, `T12b` resolve-before-reinstall, TX-2 revocation abort, multi-stream `ack_alarms`, CAS pre-load, `T11` rationale stripping & `M014` stale-voided receipt guard |
| **6** | Pure ASGI API Security & Control Plane | `src/parser_repair/api/app.py`, `src/parser_repair/core/control_plane.py`, `src/parser_repair/core/worker.py` | Pre-body constant-time byte Bearer auth, streaming `1 MiB` `413` cap, loopback `Host` jail, disconnect-safe `_replay_receive`, `lifespan` `startup_check()`, `configs_dir` Sigma jail, async `202` `re-attempt`, `api_token_ok` |
| **7** | Statistical Evaluator, Live Docker ES & `rsigma` | `src/parser_repair/core/evaluator.py`, `src/parser_repair/adapters/es_docker.py`, `src/parser_repair/core/rsigma_runner.py` | Strict `ADR-033` `n >= 30` + check-set veto, exact McNemar & cluster sign-test, 10k bootstrap across all 4 arms, `mde_80_reachable`, ES 9.x `pipeline_substitutions` & fail-closed TLS, `rsigma 0.23.0` nested NDJSON, 3-tier honesty defense |
| **8** | **Live-GPU Hardware Defense Card (`RTX 5090`)** | `src/parser_repair/adapters/llm_http.py`, `scripts/run_t2_live_gpu.py`, `artifacts/*_live_gpu*`, `artifacts/nfr11_bundle_gate.json` | 2 real-wire LM Studio/GBNF fixes (`normalize_gbnf_schema()`, HTTP-200 error fallback), `T2` 5-step sweep (`TTFT <= 1.24 s`), `NFR-11` 96-call gate veto (`81.25%` -> `gate_pass: false`), `n=32` `ADR-033 Negative` (`21.9%` vs `B1 v1 50.0%`, `0` escapes) |

### Architectural Layer & Lock Ordering Mental Model (30-Second Blackboard Sketch)

```text
ADR-020 Strict Downward Import DAG (enforced by tools/ast_check.py):
  Layer 0: __init__ -> errors -> config -> core.platform_io -> core.schemas -> core.grok_mapping -> adapters.base
  Layer 1: core.db | core.cas | core.outbox (db only) | core.es_access | core.rsigma_runner | adapters.*
  Layer 2: core.{c1_monitor, c2_store, c3_localizer, repair_case, c4_adapter, c5_linter,
                 c6_c7_gates, b1_baseline, c8_report, reconcile, backup}  [ZERO sandbox-es writes; c8 never imports c9]
  Layer 3: core.{c9_release [SOLE l15-c9 caller], startup_check, evidence_export}  [ZERO Layer-3 -> Layer-3 imports]
  Layer 4: core.{worker, evaluator, control_plane} | api.{models, app} | cli.main

Global File-Lock Acquisition DAG (deadlock-free by construction):
  activation.lock (Layer 2/3: c9_release, c8_report.revoke_approval, reconcile, backup)
        |
        v
  outbox.lock     (Layer 1: outbox.flush_pending, outbox.recover_and_verify — NEVER acquires activation.lock)
```

---

## Subsystem 1: Cross-Platform I/O, Kernel File Locking & ReDoS Subprocess Watchdog

**Primary file:** `src/parser_repair/core/platform_io.py` (Layer 0)

### Exact File & Line Anchors

| Symbol / Mechanism | Exact Location | What It Enforces |
|---|---|---|
| `_LOCKFILE_FAIL_IMMEDIATELY` (`0x1`) & `_LOCKFILE_EXCLUSIVE_LOCK` (`0x2`) | `src/parser_repair/core/platform_io.py:37-38` | Win32 `LockFileEx` exclusive & non-blocking flag constants |
| `_OverlappedOffset`, `_OverlappedUnion`, `_Overlapped` | `src/parser_repair/core/platform_io.py:40-59` | Exact 64-bit-safe Win32 `OVERLAPPED` ABI layout (`ctypes.c_size_t` for `Internal`/`InternalHigh`, anonymous union with `Offset`/`OffsetHigh`/`Pointer`, `hEvent`) |
| `_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)` | `src/parser_repair/core/platform_io.py:61-81` | Typed `argtypes`/`restype` bindings for `LockFileEx` and `UnlockFileEx` with thread-safe `ctypes.get_last_error()` |
| `_REGEX_WORKER_SCRIPT` | `src/parser_repair/core/platform_io.py:85-95` | Minimal isolated stdin-to-`re.compile`+`search` worker returning exit `0` (clean) or `2` (invalid syntax) |
| `FileLock.acquire()` / `FileLock.release()` | `src/parser_repair/core/platform_io.py:110-154` | Opens lock file `O_RDWR \| O_CREAT` (`0o600`), locks byte `0` (length `1`) via `LockFileEx` (Win32) or `fcntl.flock` (POSIX); raises `WorkbenchError(SESSION_LOCKED, 409)` on contention; **never unlinks** the lock file on release |
| `durable_fsync()` | `src/parser_repair/core/platform_io.py:169-176` | Calls `fcntl.fcntl(fd, fcntl.F_FULLFSYNC)` on `darwin` (Apple SSD platter/NVMe cache barrier) and `os.fsync(fd)` on Linux/Windows |
| `check_secret_file_permissions()` | `src/parser_repair/core/platform_io.py:187-214` | Rejects symlinks and non-regular files (`503 DEPENDENCY_ERROR`); enforces `(mode & 0o077) == 0` on POSIX, returns `["windows_ntfs_acl_advisory"]` on Windows |
| `_is_junction_or_symlink()` & `resolve_contained_dir()` | `src/parser_repair/core/platform_io.py:234-355` | Strict containment jail rejecting NUL bytes, UNC (`\\`/`//`), Windows ADS `:`, absolute POSIX/Windows paths, empty/`.`/`..` segments, per-segment symlinks/NTFS junctions, and `.resolve().is_relative_to(root_resolved)` escapes (`422 SCHEMA_VIOLATION`) |
| `run_regex_with_timeout()` | `src/parser_repair/core/platform_io.py:358-381` | Spawns `[sys.executable, "-I", "-c", _REGEX_WORKER_SCRIPT]` with `timeout_s=1.0`, hard-kills on `TimeoutExpired` (`proc.kill(); proc.communicate()`) returning `(False, "redos_timeout")` |

### 30-Second Executive Explanation

`platform_io.py` is the Layer-0 portability shield that lets the rest of the workbench run identically on Windows 11 (`amd64`), Linux, and macOS (`arm64`) without leaking OS quirks into core logic. It solves three notoriously fatal cross-platform traps: (1) replacing Python's `msvcrt.locking(LK_LOCK)` UCRT polling loop with direct Win32 `kernel32.LockFileEx` kernel blocking (matching `fcntl.flock` parity), (2) executing adversarial ReDoS probes inside an isolated `python -I` child process that can be hard-killed at `1.0 s` even when C-level regex backtracking holds the GIL, and (3) enforcing segment-by-segment symlink/NTFS-junction/ADS containment via `resolve_contained_dir()` on every user-influenced directory parameter.

### Hardest Professor Follow-Up Question + Model Answer

> **Professor:** *"Python's stdlib already ships `msvcrt.locking(fd, msvcrt.LK_LOCK, 1)` on Windows. Why did you write raw `ctypes` Win32 `OVERLAPPED` structs and call `kernel32.LockFileEx` directly — and why didn't you use a Python thread or `signal.alarm` for the `1.0 s` regex timeout?"*

**Model Answer (trace exact code):**
1. **Why `msvcrt.LK_LOCK` fails in production concurrency:** Under Microsoft's UCRT, `_locking(LK_LOCK)` does **not** block in the kernel — it loops up to 10 times calling `Sleep(1000)` on contention and then aborts with `EDEADLK` (`PermissionError`). That creates a **1-second latency cliff** even when the lock holder finishes in 2 ms, and causes spurious failures under 8+ concurrent threads (`RT-2` stress). Worse, `msvcrt.locking` locks relative to the current file seek offset and requires writing a byte into a 0-byte file, creating a pre-lock write race. By contrast, `FileLock.acquire()` (`platform_io.py:118-127`) converts the CRT `fd` via `msvcrt.get_osfhandle(fd)` and calls `_LockFileEx(handle, lock_flags, 0, 1, 0, ctypes.byref(overlapped))` on byte 0 with zero file writes. When `self.blocking=True`, the thread sleeps directly in the NT kernel wait queue and wakes in microseconds the instant `_UnlockFileEx` (`platform_io.py:150`) runs — matching POSIX `fcntl.flock` (`platform_io.py:129-130`). And we **never unlink** lock files on `release()` (`platform_io.py:140-154`) so Windows never throws `PermissionError` and POSIX waiters never split across old vs. new inodes.
2. **Why `python -I` subprocess instead of threads or `signal.alarm`:** `signal.SIGALRM` does not exist on Windows and only works on the main thread on POSIX. Python threads cannot kill a runaway `re.search()` because CPython's `_sre` C loop does not check Python-level cancellation flags mid-backtrack and holds the GIL. Spawning `[sys.executable, "-I", "-c", _REGEX_WORKER_SCRIPT]` (`platform_io.py:365-376`) isolates the child (`-I` strips `PYTHONPATH`, user site-packages, and cwd import hijacking), passes the pattern+probes over `stdin` (no shell, no `shell=True`), and lets `proc.kill()` terminate the OS process deterministically at `1.0 s`.

### Live Terminal Demo Command

```powershell
pytest tests/stress/test_rt2_concurrency_crash.py::test_rt2_05_filelock_fast_blocking_multithread_and_subprocess_kill_recovery tests/unit/test_storage_spine.py::test_run_regex_with_timeout_pass_invalid_and_redos_kill -v
```

---

## Subsystem 2: Immutable Content-Addressed Store (`var/cas/`)

**Primary file:** `src/parser_repair/core/cas.py` (Layer 1)

### Exact File & Line Anchors

| Symbol / Mechanism | Exact Location | What It Enforces |
|---|---|---|
| `_DIGEST_RE`, `_HEX64_RE`, `_CAS_READ_MAX_ATTEMPTS = 6` | `src/parser_repair/core/cas.py:32-34` | Strict `sha256:<64-lowercase-hex>` format validation and bounded retry count |
| `_read_bytes_with_retry()` | `src/parser_repair/core/cas.py:37-48` | Up to 6 read attempts with exponential `1.5x` backoff (`5 ms -> 25 ms` cap) on transient Windows `PermissionError` |
| `CASStore.object_path()` | `src/parser_repair/core/cas.py:76-79` | Canonical 2-hex-shard layout `var/cas/<hex[:2]>/<64hex>.bin` after `_validate_digest` |
| `CASStore._verify_existing_blob()` | `src/parser_repair/core/cas.py:85-100` | Re-reads existing blob with retry and re-hashes SHA-256; raises `503 REFUSE_RUN` on bit-rot/tamper |
| `CASStore.put_bytes()` — pre-check + fsync | `src/parser_repair/core/cas.py:102-125` | Fast-path `if dst.exists()` BEFORE creating temp file; writes `.tmp_*.bin` in `dst.parent`, flushes, and calls `durable_fsync()` |
| `CASStore.put_bytes()` — lock-free `os.link` publication | `src/parser_repair/core/cas.py:126-155` | Atomic `os.link(tmp_path, dst)` catching `FileExistsError` -> verify existing; `os.replace` fallback ONLY on unsupported-hardlink `OSError`; unlinks `tmp_path` **before** `set_readonly_0444(dst)` |
| `CASStore.get_bytes()` & `get_json()` | `src/parser_repair/core/cas.py:167-209` | Every CAS read re-computes `sha256_prefixed(data) == digest` fail-closed (`503 REFUSE_RUN`) |
| `CASStore.verify_all()` | `src/parser_repair/core/cas.py:211-265` | Full walk of `*.bin` (skipping `.tmp_*`), layout check, SHA-256 verification of all live blobs, and tombstone-aware check of `required_digests` |

### 30-Second Executive Explanation

`CASStore` stores every immutable evidence artifact (`PatchProposal v1`, `EvidenceReceipt v1`, `Approval v1`, `ReleaseManifest v1`, canonical pipelines, `DeletionRecord v1`) under its SHA-256 content address with `0o444` read-only permissions. To stay both **lock-free** and **Windows-NTFS-safe** under 16-thread concurrent writes of identical blobs, `put_bytes()` checks `dst.exists()` upfront and publishes via atomic `os.link(tmp_path, dst)` instead of `os.replace`, completely eliminating Windows `WinError 5` and NTFS `STATUS_DELETE_PENDING` reader races, while `verify_all()` treats missing required blobs as fatal tampering *unless* explicitly accounted for by a cryptographically verified `DeletionRecord v1` tombstone.

### Hardest Professor Follow-Up Question + Model Answer

> **Professor:** *"Standard atomic file publication uses `os.replace(tmp, dst)`. Why did you switch `CASStore.put_bytes()` to `os.link(tmp, dst)`, and why is the order `tmp_path.unlink()` BEFORE `set_readonly_0444(dst)` critical on NTFS?"*

**Model Answer (trace exact code):**
1. **Why `os.replace` breaks concurrent `0o444` CAS on Windows:** Two concurrent writers storing the same content compute the same `dst`. On Windows, `os.replace()` calls `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)`. If `dst` already exists and is marked read-only (`0o444`), Windows immediately fails with `PermissionError` (`WinError 5`). Worse, even if writable, replacing a file while another thread holds a read handle marks the target MFT entry **`STATUS_DELETE_PENDING`**, causing subsequent `open()` calls from readers to fail with `PermissionError` until every handle closes.
2. **How `os.link` solves it (`cas.py:108-147`):** First, line `108` (`if dst.exists(): return self._verify_existing_blob(dst, digest)`) short-circuits duplicate writes with zero I/O. If two threads still race past line `108`, `os.link(tmp_path, dst)` (line `130`) is an atomic directory-entry creation that **never replaces or marks `dst` for deletion** — the loser deterministically gets `FileExistsError` (line `132`) and simply verifies the winner's immutable blob, while the `finally` block (lines `157-159`) cleans up its own private temp file.
3. **Why `tmp_path.unlink()` MUST precede `set_readonly_0444(dst)` (`cas.py:150-155`):** On NTFS, the `FILE_ATTRIBUTE_READONLY` flag lives on the shared MFT record (inode), not the directory entry. If we called `set_readonly_0444(dst)` first, `tmp_path` would instantly inherit the read-only attribute and `tmp_path.unlink()` would fail on Windows! Unlinking `tmp_path` at line `153` and then calling `set_readonly_0444(dst)` at line `155` guarantees both clean temp removal and a strictly read-only `dst`. Transient reader races during that brief attribute transition are absorbed by `_read_bytes_with_retry()` (`cas.py:37-48`).
4. **Tombstone verification (`cas.py:246-259`):** During `verify_all()`, every blob on disk must match its filename hash (`corrupt:<digest>`), and every `required_digest` (collected from SQLite tables, `record_outbox`, and case bundles) must either exist on disk OR appear in `tombstoned_digests` extracted from schema-valid `DeletionRecord v1` CAS artifacts (`outbox.py:586-603`). Deleting a CAS file manually without going through `delete-expired` fails closed with `missing:<digest>`.

### Live Terminal Demo Command

```powershell
pytest tests/stress/test_rt2_concurrency_crash.py::test_rt2_06_cas_16_thread_concurrent_put_and_get_zero_permission_errors tests/unit/test_storage_spine.py::test_cas_verify_all_honors_tombstones_and_rejects_missing_untombstoned -v
```

---

## Subsystem 3: SQLite WAL Engine, 23 Triggers & Crash-Safe Transactional Outbox

**Primary files:** `src/parser_repair/core/db.py` (Layer 1), `src/parser_repair/core/outbox.py` (Layer 1), `docs/specs/schema.sql` (Immutable Contract)

### Exact File & Line Anchors

| Symbol / Mechanism | Exact Location | What It Enforces |
|---|---|---|
| `Database.connect()` (4 PRAGMAs + `isolation_level=None`) | `src/parser_repair/core/db.py:240-255` | Sole `sqlite3.connect` in codebase (`tools/ast_check.py`); executes `foreign_keys=ON`, `journal_mode=WAL`, `synchronous=FULL`, `busy_timeout=5000` on every connection |
| `Database.init_schema()` 0-byte / prior-state guard | `src/parser_repair/core/db.py:257-342` | Loads immutable `docs/specs/schema.sql` verbatim; refuses silent re-init with `503 REFUSE_RUN` if `jobs.sqlite` was truncated to 0 bytes or emptied while outbox/CAS state exists |
| `Database.write_tx()` (`BEGIN IMMEDIATE`) | `src/parser_repair/core/db.py:344-364` | Acquires the SQLite write lock up front (`BEGIN IMMEDIATE`), eliminating WAL deferred-read-to-write upgrade `SQLITE_BUSY` deadlocks |
| 23 Immutable DDL Triggers + 4 Partial Unique Indexes | `docs/specs/schema.sql:82-558` | 4 triggers on `jobs` (`L99,109,121,127`), 3 on `attempts` (`L145,167,173`), 2 on `proposals` (`L195,201`), 2 on `receipts` (`L224,241`), 3 on `approvals` (`L284,299,305`), 2 on `revocations` (`L325,331`), 3 on `activations` (`L434,447,464`), 2 on `chain_head` (`L489,500`), 2 on `record_outbox` (`L538,554`); indexes `one_running_job` (`L82`), `one_active_workflow_job` (`L87`), `one_baseline` (`L279`), `one_inflight_activation` (`L423`) |
| `_MONOTONIC_RESTORE_CTE_SQL` & `select_monotonic_restore_target()` | `src/parser_repair/core/db.py:31-60`, `1198-1216` (verbatim from `docs/specs/schema.sql:355-382`) | `WITH tainted_parsers AS (...)` CTE excluding both revoked approvals and every parser immediately preceding any prior `outcome_alarm` restore |
| SQL `json_extract` hot-path queries | `src/parser_repair/core/db.py:1120-1196`; `src/parser_repair/core/control_plane.py:663-677` | `get_latest_outbox_record_for_job` (`json_extract` + `json_each`), `query_alarm_outbox_rows`, `query_tombstone_outbox_rows`, and `compute_status_and_metrics` push filtering into SQLite instead of loading/parsing every outbox row in Python |
| `_read_last_jsonl_seq()` (`O(1)` tail-seek) | `src/parser_repair/core/outbox.py:107-150` | Seeks `-1` from `os.SEEK_END` and walks backward in `8192`-byte chunks to read the last committed JSONL `seq` in `O(1)` I/O |
| `OutboxWriter.append_in_tx()` | `src/parser_repair/core/outbox.py:168-220` | Validates `RunRecord v1`, hashes canonical bytes, inserts into `record_outbox` + advances singleton `chain_head` inside caller's `BEGIN IMMEDIATE` tx |
| `_validate_and_clean_non_lf_tail_unlocked()` & `flush_pending()` | `src/parser_repair/core/outbox.py:230-353` | Serializes binary LF-only (`b"\n"`) appends under `outbox.lock`, deduplicates `seq <= last_file_seq`, heals only torn unflushed tails, and stamps `flushed_at` |
| `OutboxWriter.recover_and_verify()` (`T7`) | `src/parser_repair/core/outbox.py:355-525` | Verifies full SQLite chain, then enforces the strict split: truncates torn EOF bytes **only** strictly past `flushed_end_offset` when `unflushed_rows` exist (`L495-518`), and **never auto-heals** any damage to `flushed_at IS NOT NULL` rows (`L449-484`) |

### 30-Second Executive Explanation

SQLite WAL is the **single authoritative transactional state machine**; `run_records.jsonl` is a crash-recoverable, hash-chained projection fed via a SQLite-first outbox. Every state invariant — single running job, max 10 queued workflow jobs, max 3 workflow C4 attempts per case, append-only audit tables, no approving voided receipts, no activating revoked approvals, and monotonic `chain_head` — is enforced **inside the database engine itself** via 23 immutable triggers and CHECK constraints in `docs/specs/schema.sql`, so even a buggy caller cannot corrupt state. On recovery (`T7`), `recover_and_verify()` cleanly distinguishes an in-flight crash tear (truncatable past `flushed_end_offset` only while `flushed_at IS NULL` rows exist) from post-flush ledger tampering (fail-closed `REFUSE_RUN`).

### Hardest Professor Follow-Up Question + Model Answer

> **Professor:** *"Walk me through two edge cases: (a) Suppose your process crashes AFTER appending and `fsync`-ing `seq=5` to `run_records.jsonl` but BEFORE SQLite updates `flushed_at`, OR crashes mid-line writing half of `seq=5`, vs. an attacker modifying byte 10 of `seq=3` (which is already flushed). How does `outbox.py` guarantee zero duplicates, safe crash recovery, and zero silent tamper healing? (b) How does `WITH tainted_parsers` stop `P2 -> P1 -> P2` restore ping-pong?"*

**Model Answer (trace exact code):**
1. **Crash after `fsync` before `flushed_at` update (no duplicates):** In `flush_pending()` (`outbox.py:310-353`), under `outbox.lock`, `_read_last_jsonl_seq()` (`outbox.py:107-150`) seeks to EOF and scans backward in 8 KiB chunks in `O(1)` to read `last_file_seq = 5`. Line `328` filters `to_append = [row for row in pending if int(row["seq"]) > last_file_seq]`, which is empty — so `seq=5` is **not** written a second time, and lines `338-347` cleanly mark `flushed_at` in SQLite.
2. **Torn unflushed tail vs. flushed tamper (`T7`, `outbox.py:446-518`):** `recover_and_verify()` first verifies every row in SQLite (`seq` continuity, `prev_sha256` link, SHA-256 of `record_json`, singleton `chain_head`, and zero `flushed_at NOT NULL` after `NULL`, `L370-424`). Next it checks **every** `flushed_rows` entry byte-for-byte and SHA-256 against `complete_lines[idx]` (`L449-471`).
   - If an attacker modified byte 10 of flushed `seq=3`, line `464` fails immediately with `jsonl_flushed_tamper:seq=3` (`ok=False` -> latches `REFUSE_RUN`; **never** auto-healed).
   - If `unflushed_rows` is empty (`L476-484`), **any** trailing bytes or extra lines are rejected as `jsonl_unexpected_trailing_data_without_unflushed_rows`.
   - Only when `unflushed_rows` is non-empty (`L495-518`) — proving a crash happened mid-flush — does it advance `valid_offset` past `flushed_end_offset` across any intact prefix of unflushed lines, truncate strictly from `valid_offset` + `durable_fsync()` (`L513-516`), and replay the remaining unflushed rows. The same guard runs inside `_validate_and_clean_non_lf_tail_unlocked()` (`L230-308`) before every normal flush so a non-LF tail can never cause `}{` concatenation.
3. **Monotonic restore CTE (`db.py:31-60`) & lock DAG:** When `P2` triggers an `outcome_alarm` restore, `c9_release.restore_stream()` both atomically inserts a `RevocationRecord v1` for `P2`'s approval AND queries `_MONOTONIC_RESTORE_CTE_SQL`. Even as defense-in-depth if an earlier parser hash were ever re-approved, `tainted_parsers` collects the `prev.parser_sha256` whose `seq` was `MAX(p2.seq) WHERE ok = 1 AND p2.seq < rst.seq` immediately before any prior `action='restore', reason_code='outcome_alarm'`, and excludes `a.parser_sha256 NOT IN (SELECT parser_sha256 FROM tainted_parsers)` plus `NOT EXISTS (SELECT 1 FROM revocations ...)`. Thus restore strictly descends `P2 -> P1 -> P0 -> manual recovery`. And because every caller holding `activation.lock` (Layer 2/3) acquires `outbox.lock` (Layer 1) strictly inside, while `outbox.py` never knows `activation.lock` exists, the global lock graph is a strict 2-node DAG (`activation.lock -> outbox.lock`).

### Live Terminal Demo Command

```powershell
pytest tests/integration/test_outbox_crash_t7.py tests/unit/test_adapters.py::test_db_and_outbox_hot_path_queries_and_o1_tail_seek -v
```

---

## Subsystem 4: C5 Fail-Closed Linter & Canonical 43-Macro Grok Table

**Primary files:** `src/parser_repair/core/c5_linter.py` (Layer 2), `src/parser_repair/core/grok_mapping.py` (Layer 0)

### Exact File & Line Anchors

| Symbol / Mechanism | Exact Location | What It Enforces |
|---|---|---|
| `MAX_JSON_NESTING_DEPTH = 32`, `_HIGH_REPEAT_BOUND = 8`, `PROTECTED_DELETE_METADATA_KEYS`, `PRESERVED_METADATA_KEYS`, `_PRECEDENCE_RANK` | `src/parser_repair/core/c5_linter.py:57-82` | Hard static thresholds, guarded metadata (`if`, `on_failure`, `ignore_failure`, `tag`, `description`), and exact 10-code precedence table |
| `sanitize_unknown_key()` & `_format_path()` | `src/parser_repair/core/c5_linter.py:199-235` | Hashes untrusted keys to `<unknown:8hex>`, enforces root path `""` (never `"/"`) and 128-char cap — zero raw LLM text leaks into `C5Rejection v1` |
| `_reject_json_constant()`, `_parse_finite_float()`, `_exceeds_json_nesting_depth()`, `_no_duplicate_keys_hook()` | `src/parser_repair/core/c5_linter.py:322-364` | Rejects `NaN`/`Infinity`, overflow floats like `1e400`, nesting `> 32` (iterative `O(N)` before `json.loads`), and duplicate object keys |
| `_RegexParser` (Check #9 AST parser) | `src/parser_repair/core/c5_linter.py:435-677` | Recursive-descent regex AST rejecting backreferences (`\1`, `\k<`, `(?P=`), inline flags (`(?i)`), recursive/conditional groups (`(?R)`), and depth `>= 8` |
| `_check_inner_under_high_repeat()` & `_analyze_ast_redos()` | `src/parser_repair/core/c5_linter.py:825-932` | Blocks nested unbounded/variable quantifiers under repeat `>= 8`, overlapping alternation under repeat, adjacent overlapping unbounded quantifiers, `>= 3` chained polynomial quantifiers across subsumed separators, and **`>= 8` consecutive overlapping nullable/optional atoms** (Thompson bomb `z?z?...z?zz...z`, `L904-926`) |
| `_check_gsub_replacement()` | `src/parser_repair/core/c5_linter.py:997-1055` | Validates Java Elasticsearch `$N`, `${N}`, `${name}`, `\$` group refs against actual capture count; rejects `$99`, bare `$`, and Python-only `\g<1>` / `\1`..`\99` |
| `apply_patch_preserving_metadata()` | `src/parser_repair/core/c5_linter.py:1152-1209` | Refuses deleting processors carrying `if`/`on_failure`/`ignore_failure`, automatically deep-copies all 5 `PRESERVED_METADATA_KEYS` on `replace`, and forbids empty processor lists |
| `_parse_and_validate_envelope()` (Checks #1–#4) | `src/parser_repair/core/c5_linter.py:1360-1549` | Exact `8,192 B` raw-byte cap (`L1377`), UTF-8 decode, Phase-A raw + Phase-B decoded Unicode control/bidi checks (`Cc,Cf,Co,Cs,Zl,Zp`), strict JSON parse, `schema_version == "1.0.0"`, `producer <-> repairer` enrichment |
| `_validate_patch_ops_phase()`, `_validate_pointers_phase()`, `_validate_redos_and_patterns_phase()` (Checks #5–#10) | `src/parser_repair/core/c5_linter.py:1704-2218` | `script`/`if` deep scan, allowlist-1.0.0 processor/param checks, Draft 2020-12 schema + ASCII/no-leading-`_` field policy, Grok/gsub/separator ReDoS checks, RFC 6902 pointer bounds & **strictly descending index ordering** for multi-op `insert`/`delete` (`L1999-2019`) |
| `STANDARD_GROK_MACROS` (43 macros) & `expand_grok_macros()` | `src/parser_repair/core/grok_mapping.py:24-26`, `81-135`, `147-300` | Single Layer-0 canonical table (zero drift across C5, C6, `es_mock`, `b1_baseline`, `llm_mock`); flattened regex bodies (`paren depth <= 4`, full IPv6); bounded billion-laughs caps (`MAX_EXPANDED_GROK_CHARS=8192`, `MAX_GROK_EXPANSIONS=512`, `MAX_GROK_DEPTH=8`, `total_work_chars <= 2 * max_chars`) |

### 30-Second Executive Explanation

`C5 Linter` is the **zero-trust firewall** between untrusted LLM bytes and Elasticsearch. Before touching a single character of JSON, it enforces the exact `8,192 B` UTF-8 raw-byte cap (`oversize`), scans raw and decoded Unicode control/bidi characters (`control_character`), verifies nesting depth `<= 32` iteratively and parses finite/unique-key JSON (`not_json`), checks `schema_version` (`wrong_schema_version`), then runs Checks #5–#10 (`script_or_condition`, `processor_not_allowed`, `unknown_key`, `schema_violation`, `redos_risk`, `bad_pointer`). Every Grok pattern is expanded through the shared Layer-0 43-macro table under strict billion-laughs caps before entering our custom AST ReDoS analyzer, and accepted patches are applied in strictly descending RFC 6902 pointer order while automatically preserving guardrail metadata (`if`, `on_failure`, `ignore_failure`, `tag`, `description`).

### Hardest Professor Follow-Up Question + Model Answer

> **Professor:** *"Static regex analyzers are notoriously easy to bypass with either (1) a Grok 'billion-laughs' macro bomb, (2) a classic Thompson unrolled bomb like `a?a?a?a?a?a?a?a?aaaaaaaa` that uses zero `*` or `+` quantifiers, or (3) a multi-op patch that shifts array indices to delete an `if`-guarded processor. How does C5 stop all three?"*

**Model Answer (trace exact code):**
1. **Grok billion-laughs bomb (`grok_mapping.py:147-300`, `c5_linter.py:1058-1076`):** `expand_grok_macros()` first runs `validate_grok_definitions()` (DFS cycle + `depth >= 8` detector, `L147-177`). During expansion it enforces **four simultaneous bounds**: `len(stack) >= 8`, `expansion_calls > 512` (`L232-237`), `len(expanded) > 8192` (`L274-278`), and cumulative work `total_work_chars > 16384` (`L265-270`) — aborting immediately with `GrokExpansionError("grok_expansion_oversize")`, which C5 maps to `ReasonCode.REDOS_RISK` (`c5_linter.py:2135-2142`).
2. **Thompson unrolled optional-atom bomb (`c5_linter.py:904-926`):** Even without `*` or `+`, `N` consecutive overlapping nullable atoms (`_is_nullable(item) and item_chars`) create `2^N` backtracking paths in backtracking regex engines (Java `Pattern` / Oniguruma / Python `re`). Block #3 of `_analyze_ast_redos()` tracks consecutive nullable runs whose character sets intersect (`opt_run_chars & item_chars`) and rejects the moment `opt_run_len >= _HIGH_REPEAT_BOUND` (`8`). Combined with Block #1 (adjacent overlapping unbounded quantifiers), Block #2 (`>= 3` chained polynomial quantifiers like `5x %{GREEDYDATA}X`), and `_check_inner_under_high_repeat()` (`L825-848`), plus the `1.0 s` subprocess watchdog in C6 (`platform_io.py:358`), static and dynamic ReDoS defenses reinforce each other.
3. **Index-shifting multi-op patches & guardrail stripping (`c5_linter.py:1962-2036`, `1152-1209`):** `_validate_pointers_phase()` rejects duplicate `(pipeline, pointer)` targets (`L1984-1996`), checks every `delete` against `PROTECTED_DELETE_METADATA_KEYS = ("if", "on_failure", "ignore_failure")` (`L1962-1982` — raising `SCRIPT_OR_CONDITION` if `if` is present!), requires multi-op patches containing any `insert` or `delete` on the same pipeline to be ordered **strictly descending** (`cur_idx >= prev_idx -> BAD_POINTER`, `L1999-2019`) so earlier operations can never shift the index of later pointers, and forbids reducing a pipeline to zero processors (`L2020-2036`). Finally, `apply_patch_preserving_metadata()` (`L1182-1194`) re-attaches all 5 `PRESERVED_METADATA_KEYS` onto any `replace` processor so the LLM can neither author nor silently strip guardrails.

### Live Terminal Demo Command

```powershell
pytest tests/adversarial/test_rt1_security_fuzz.py::test_rt1_02_c5_blocks_all_static_redos_bypasses tests/adversarial/test_rt1_security_fuzz.py::test_rt1_02_grok_unknown_macro_billion_laughs_depth_and_c6_witness_probes tests/adversarial/test_rt1_security_fuzz.py::test_rt1_10_c5_blocks_metadata_stripping_delete_and_empty_pipeline -v
```

---

## Subsystem 5: C9 Release Authority, Atomic Reinstall (`T12b`) & C8 Review Barrier

**Primary files:** `src/parser_repair/core/es_access.py` (Layer 1), `src/parser_repair/core/c9_release.py` (Layer 3), `src/parser_repair/core/c8_report.py` (Layer 2)

### Exact File & Line Anchors

| Symbol / Mechanism | Exact Location | What It Enforces |
|---|---|---|
| `ROLE_C9 = "l15-c9"` & `write_pipeline_c9_only()` | `src/parser_repair/core/es_access.py:19`, `135-154` | Sole AST-enforced ES write chokepoint (`tools/ast_check.py`); rejects any `role != "l15-c9"` with HTTP `403` |
| `_canonical_pipeline_sha256()` | `src/parser_repair/core/c9_release.py:63-64` | Strips ES `_date_millis` timestamps before hashing canonical JSON for exact `PUT -> GET` read-back parity |
| `activate_job()` — pre-claim gates & TX-1 claim | `src/parser_repair/core/c9_release.py:179-449` | Acquires `activation.lock`, checks `refuse_run`, revocation, non-voided receipt, lock staleness (`oracle`/`env`/`bundle`), live `reconcile.check_stream`, `live_sha == base_sha256`, and re-checks revocation inside TX-1 (`L377-405`) before claiming `activations(action='activate', ok=NULL)` |
| `activate_job()` — `PUT -> GET` read-back & TX-2 revocation guard | `src/parser_repair/core/c9_release.py:450-535` | Writes via `write_pipeline_c9_only`, reads back via `es_read.get_pipeline("sandbox-es", ...)`, then inside TX-2 **re-checks `db.is_approval_revoked(approval_sha256, conn=conn)` (`L497`)**; concurrent revocation aborts commit into `T12b` reinstall |
| `activate_job()` — `T12b` exact resolve-before-reinstall | `src/parser_repair/core/c9_release.py:650-858` | **Step 1 (`L650-709`):** resolves failed `activate` row (`ok=0`) and transitions job `approved -> activation_failed` (`jobs.reason_code=None`) FIRST. **Step 2 (`L711-847`):** claims a new `activations(action='reinstall', ok=NULL)` row, writes+verifies prior clean digest, raises `alarm_raised` if reinstall fails |
| `restore_stream()` — CAS pre-load before claim | `src/parser_repair/core/c9_release.py:861-1007` | Atomically revokes bad active approval + runs monotonic CTE (`L911-943`), then **loads & cryptographically verifies `cas.get_json(target_parser_sha)` (`L966-975`) BEFORE claiming `activations(action='restore', ok=NULL)` (`L977-986`)** |
| `ack_alarms()` — multi-stream fail-closed check | `src/parser_repair/core/c9_release.py:1342-1523` | Verifies outbox (`L1388`), CAS + tombstones (`L1400-1419`), requires **every** active stream in `db.list_active_streams()` (`L1424-1472`) to be mapped and cleanly reconciled, verifies no active revoked approval (`L1475-1484`) and no open `backup_failed` (`L1485-1491`) before emitting `alarm_acked` |
| `CSP_HEADER`, `escape_html_and_bidi()`, `render_c8_report()` (`T11`) | `src/parser_repair/core/c8_report.py:42-46`, `142-315` | Deny-all CSP (`default-src 'none'; script-src 'none'; frame-ancestors 'none'`), HTML + 11 bidi/control escapes (`\uXXXX`), explicit `[MOCKED]` banner, and **signature physically excludes `PatchProposal.explanation` and `abstention_reason.text`** |
| `approve_receipt()` — `M014` stale-voided-receipt guard | `src/parser_repair/core/c8_report.py:460-490` | Rejects a submitted voided earlier receipt with `409 RECEIPT_CHANGED` **without superseding** the job when a newer valid receipt exists (`L468-485`) |

### 30-Second Executive Explanation

Release safety relies on **separation of privilege (`ADR-020`)** and **compare-and-set state transitions**. Layer-2 `c8_report.py` renders an inert, deny-all-CSP HTML report that strips all persuasive LLM prose (`T11` *Gorillas in Our Midst* defense) and records human approvals without ever holding ES write access. Layer-3 `c9_release.py` is the **sole** module permitted by `tools/ast_check.py` to import `write_pipeline_c9_only` / `ROLE_C9 = "l15-c9"`. Every live write uses a two-transaction CAS protocol (claim `ok=NULL` -> `PUT` -> canonical `GET` read-back -> commit `ok=1`), backed by `T12b` resolve-before-reinstall, TX-2 concurrent revocation checks, pre-claim CAS verification on restore, and all-stream reconciliation inside `ack_alarms()`.

### Hardest Professor Follow-Up Question + Model Answer

> **Professor:** *"Three subtle race/mutation traps: (1) Why does `T12b` reinstall resolve the failed `activate` row `ok=0` BEFORE claiming the `reinstall` row instead of doing both in one transaction? (2) What happens if an approval is revoked in the 50 ms while `PUT /_ingest/pipeline/...` is in flight? (3) What was mutant `M014` in `approve_receipt()`?"*

**Model Answer (trace exact code):**
1. **`T12b` resolve-before-reinstall (`c9_release.py:650-730`):** `docs/specs/schema.sql:423` enforces `CREATE UNIQUE INDEX one_inflight_activation ON activations (stream) WHERE ok IS NULL`. You **cannot** claim a `reinstall` slot while the failed `activate` row is still `ok IS NULL`! More importantly, resolving Step 1 first (`L676-709`: `ok=0`, `approved -> activation_failed` with `jobs.reason_code=None`, outbox `activate_failed` flushed) records the exact activation failure durably *before* attempting a second ES network call (`reinstall`, `L721-735`). If the host crashes mid-reinstall, `recover_interrupted_activations()` (`L1136-1339`) knows unambiguously which operation was in flight.
2. **Concurrent revocation during ES `PUT` (`c9_release.py:496-535`, `657-661`):** Normally `revoke_approval()` (`c8_report.py:926`) serializes on `activation.lock`, preventing overlap. Even if an approval is revoked directly in SQLite (or via an unserialized path) between TX-1 and TX-2, TX-2 re-checks `db.is_approval_revoked(approval_sha256, conn=conn)` at line `497` *inside `BEGIN IMMEDIATE`*. If revoked, TX-2 sets `revoked_after_es = True`, skips `ok=1`, sets `fail_code = ReasonCode.APPROVAL_REVOKED`, and enters `T12b` to immediately reinstall the prior clean parser! Notice line `657-661`: because immutable `schema.sql:413` limits `activations(ok=0).reason_code` to `('readback_mismatch', 'dependency_error', 'interrupted')`, we record `db_fail_code = INTERRUPTED` in SQLite while preserving exact `APPROVAL_REVOKED` in `ReleaseManifest v1`, `record_outbox`, and the returned HTTP `409`.
3. **Mutant `M014` (`c8_report.py:461-490`) & `restore_stream` CAS pre-load (`c9_release.py:966-975`):** If Attempt 1's receipt `r1` was voided by a re-attempt and Attempt 2 produced a clean valid receipt `r2`, submitting a stale `POST /v1/jobs/{id}/approve` with `r1` must reject with `409 RECEIPT_CHANGED` **without** transitioning the job to `superseded` — otherwise a stale browser tab would permanently destroy the valid `r2` review! Lines `468-485` only supersede when `latest` itself is voided or matches `r1`; otherwise `job` stays `awaiting_review` and `r2` remains approvable. Likewise, in `restore_stream()`, calling `cas.get_json(target_parser_sha)` at line `967` *before* `db.claim_activation()` at line `978` guarantees a missing/corrupt CAS blob fails fast without stranding an orphaned `ok IS NULL` lock row. And `ack_alarms()` (`L1424-1472`) reconciles **all** `db.list_active_streams()`, refusing with `REFUSE_RUN` if any active stream is unmapped so acking stream A can never silence an `unapproved_write` alarm on stream B.

### Live Terminal Demo Command

```powershell
pytest tests/unit/test_c8_c9_ops.py::test_c9_t12b_readback_mismatch_reinstall_order tests/unit/test_c8_c9_ops.py::test_c8_kill_m014_stale_voided_receipt_rejected_without_superseding_job tests/unit/test_c8_c9_ops.py::test_c9_multi_stream_ack_alarms_blocks_refuse_run_bypass tests/stress/test_rt2_concurrency_crash.py::test_rt2_01b_activate_tx2_revocation_aborts_into_t12b_reinstall -v
```

---

## Subsystem 6: Pure ASGI Security Middleware & Shared Control Plane

**Primary files:** `src/parser_repair/api/app.py` (Layer 4), `src/parser_repair/core/control_plane.py` (Layer 4), `src/parser_repair/core/worker.py` (Layer 4)

### Exact File & Line Anchors

| Symbol / Mechanism | Exact Location | What It Enforces |
|---|---|---|
| `_LOOPBACK_HOSTS`, `MAX_HTTP_BODY_BYTES = 1_048_576`, `MAX_API_JSON_DEPTH = 64`, `_REPORT_SECURITY_HEADERS` | `src/parser_repair/api/app.py:88-98` | Hard loopback bind list, `1 MiB` HTTP cap, depth-64 JSON cap, deny-all CSP + `nosniff`/`DENY`/`no-store` report headers |
| `_is_allowed_loopback_host_header()` | `src/parser_repair/api/app.py:101-133` | DNS-rebinding defense allowing strictly `127.0.0.1`, `localhost`, `[::1]` (+ optional numeric port); `testserver` ONLY when `adapter_mode == "mock"` or `WORKBENCH_ALLOW_TESTSERVER=1` (`L655-658`) |
| `_validate_bearer_headers_raw()` | `src/parser_repair/api/app.py:184-226` | Single `Authorization` header, exact single-space `b"Bearer "` prefix, rejects control/whitespace bytes (`401`), constant-time byte `hmac.compare_digest` (`403`) |
| `_WorkbenchSecurityMiddleware.__call__()` | `src/parser_repair/api/app.py:260-478` | Pure ASGI boundary executing in strict order: (1) Host check (`L282-293`), (2) pre-body `/v1/*` Bearer auth (`L296-308`), (3) query-string NUL/UTF-8 check (`L311-338`), (4) `Content-Length` pre-check (`L341-376`), (5) streaming chunked `1 MiB` `413` cap + strict finite/depth-64/no-NUL JSON parse (`L379-444`), (6) disconnect-safe `_replay_receive` (`L446-455`), (7) sanitized `500` traceback mask (`L458-478`) |
| `create_app()` — `_lifespan` `startup_check()` | `src/parser_repair/api/app.py:498-576` | Refuses non-loopback `bind_host` (`L498-501`), latches `db_init_error` as `refuse_run`, runs `startup_check.run_startup_check(..., recover_orphans=True)` on boot (`L555-564`) |
| `GET /health` (`api_token_ok`) | `src/parser_repair/api/app.py:682-735` | Probes SQLite + `refuse_run` + `_load_expected_token()` (`api_token_ok`, `L696-700`) + `eval-es` + `sandbox-es` + `llm`; degrades to HTTP `503` if any fails |
| `POST /v1/jobs/{job_id}/re-attempt` (`202` async vs `200` sync) | `src/parser_repair/api/app.py:900-919`; `src/parser_repair/core/worker.py:308-343` | Returns `202 Accepted` when `run_immediately=False` (skips `worker_lock_path` so queuing never deadlocks on a busy worker) vs `200 OK` when executed inline |
| `resolve_sigma_rules_path()` | `src/parser_repair/core/control_plane.py:115-267` (invoked at `app.py:781`) | Strictly jails `sigma_rules_path` inside `config.configs_dir` before touching ES/DB; blocks whitespace padding, control/NUL chars, UNC, `:`, absolute paths, `.`/`..`, repo-root escapes, symlinks/NTFS junctions, non-`.yml`/`.yaml` suffixes, and missing files (`422`) |

### 30-Second Executive Explanation

All 21 FastAPI routes sit behind a **pure ASGI** `_WorkbenchSecurityMiddleware` rather than Starlette's `BaseHTTPMiddleware`. That lets us reject DNS-rebinding `Host` headers and unauthenticated `/v1/*` callers **before reading a single byte of the request body**, enforce a streaming `1 MiB` `413` ceiling even on chunked transfer encoding, block `NaN`/`Infinity`/`1e400`/NUL/depth-65 JSON bombs before Pydantic sees them, and replay the validated body to FastAPI without breaking client disconnect events. At startup, FastAPI's `lifespan` hook runs `startup_check()` so corrupt CAS/outbox/SQLite state immediately latches `refuse_run=True` and flips `GET /health` to `503`, while `control_plane.py` deduplicates orchestration between the HTTP API and CLI with zero FastAPI imports inside `core/`.

### Hardest Professor Follow-Up Question + Model Answer

> **Professor:** *"Why did you hand-roll a pure ASGI middleware with `_replay_receive()` instead of using Starlette's `@app.middleware("http")` (`BaseHTTPMiddleware`) — and what subtle bug happens if `_replay_receive()` only returns `body_bytes` and never forwards back to `receive()`?"*

**Model Answer (trace exact code):**
1. **Why pure ASGI (`app.py:260-478`) beats `BaseHTTPMiddleware`:** Starlette's `BaseHTTPMiddleware` spins up an internal anyio memory stream / task group per request, can hang or buffer entire streaming bodies before rejecting, and interferes with exception propagation and raw header byte inspection. Our pure ASGI `__call__` inspects raw `(bytes, bytes)` headers directly from `scope["headers"]`:
   - Step 1 (`L282-293`) rejects non-loopback `Host` headers (`400`) on *every* route including `/health` (mitigating browser DNS rebinding to `127.0.0.1:8000`).
   - Step 2 (`L296-308`) validates Bearer auth via raw-byte `hmac.compare_digest` (`L221`) **before** awaiting `receive()`, so an unauthenticated attacker sending a 500 MB body gets `401`/`403` with **zero bytes read**.
   - Step 5 (`L381-401`) enforces `MAX_HTTP_BODY_BYTES = 1_048_576` chunk-by-chunk as frames arrive, neutralizing `Transfer-Encoding: chunked` DoS where `Content-Length` is omitted.
2. **The `_replay_receive()` disconnect trap (`app.py:446-455`):** Once the middleware drains `receive()` to check the 1 MiB cap and strict JSON rules, FastAPI still needs to read the body. If `_replay_receive()` naively returned `{"type": "http.request", "body": b"", "more_body": False}` on every subsequent call, Starlette's disconnect listener (`listen_for_disconnect`) would spin forever and never observe `{"type": "http.disconnect"}` when a client drops mid-request! Instead, lines `448-453` use a one-shot `body_sent` flag: call #1 delivers `body_bytes` with `more_body: False`, and every subsequent call returns `await receive()`, cleanly delivering real ASGI disconnect frames.
3. **Why `api_token_ok` is checked in `GET /health` (`app.py:696-700`) and `resolve_sigma_rules_path` runs pre-ES (`app.py:781`):** If an operator forgets to provision the `0600` bearer token file (or chmods it `0644` on POSIX), `/health` must not falsely report `200 ok` while every `/v1/*` endpoint fails `503` — probing `_load_expected_token()` surfaces `api_token_ok=False` and degrades `/health` to `503`. And running `resolve_sigma_rules_path(cfg, req.sigma_rules_path)` at the very first line of `POST /v1/scan` prevents an attacker from triggering ES simulations or probing arbitrary files outside `configs_dir` (including `pyproject.toml`, `docs/specs/schema.sql`, or NTFS junctions).

### Live Terminal Demo Command

```powershell
pytest tests/adversarial/test_rt1_security_fuzz.py::test_rt1_06_07_09_13_14_api_auth_host_size_strict_json_and_headers tests/integration/test_api_fastapi.py::test_api_lifespan_startup_check_latches_refuse_run_on_corrupt_cas_and_outbox tests/integration/test_api_fastapi.py::test_api_health_api_token_ok_live_host_testserver_and_replay_receive_disconnect tests/integration/test_api_fastapi.py::test_scan_sigma_rules_path_containment_blocks_traversal_and_accepts_configs_paths -v
```

---

## Subsystem 7: `ADR-033` Statistical Evaluator, Live Docker ES 9.x & `rsigma 0.23.0`

**Primary files:** `src/parser_repair/core/evaluator.py` (Layer 4), `src/parser_repair/adapters/es_docker.py` (Layer 1), `src/parser_repair/core/rsigma_runner.py` (Layer 1)

### Exact File & Line Anchors

| Symbol / Mechanism | Exact Location | What It Enforces |
|---|---|---|
| `wilson_ci()` & `cluster_bootstrap_ci()` (`n_reps=10000`) | `src/parser_repair/core/evaluator.py:220-317` | Exact Wilson score CIs + deterministic seeded 10,000-replicate package-cluster bootstrap 95% CIs across all 4 arms (`c4`, `b1_v1`, `c4_no_c3`, `c4_no_retry` at `L1338-1391`) |
| `exact_two_sided_binomial_p()`, `mcnemar_exact_test()`, `cluster_sign_test()` | `src/parser_repair/core/evaluator.py:320-383` | Exact integer `math.comb(n, k) / (1 << n)` two-sided McNemar test (`b_c4_only` vs `c_b1_only`) and cluster-level paired sign test (`1e-12` tie tolerance) |
| `compute_mde_80_details()` (`mde_80_reachable`) | `src/parser_repair/core/evaluator.py:386-429` | Iterative 80%-power MDE (`alpha=0.05`); clamps `mde_80` to `[0, 1 - p0]`, exposes `mde_80_unclamped`, and flags `mde_80_reachable = False` whenever `delta > 1 - p0` |
| `symmetric_verdict()` & `symmetric_verdict_reason()` (`ADR-033`) | `src/parser_repair/core/evaluator.py:432-496` | Enforces `n >= 30` (`require_min_cases=30`) & `n_clusters >= 2` -> `"Inconclusive"` (`below_min_cases_n30`); symmetric Negative (`c4_ci.ci_hi < 0.40 or gain_ci.ci_hi < 0.15`); Positive requires `c4_ci.point >= 0.40 and gain_ci.point >= 0.15 and gain_ci.ci_lo > 0.0` AND positive `check_set_gain > 0.0` (otherwise vetoed with `check_set_gain_veto`) |
| Zero held-out leakage retry loop (`search_pass` vs `held_out`) | `src/parser_repair/core/evaluator.py:923-1042` | Evaluates `scope="search_pass"` inside the 3-attempt C4 retry loop; evaluates `scope="held_out"` **once** on the search winner (never retries on held-out failure) |
| `DockerESAdapter._exec_curl()` — fail-closed TLS & stdin curl | `src/parser_repair/adapters/es_docker.py:76-188` | Runs `docker exec -i <container> curl --noproxy * --globoff -K /run/cm4/<role>.curlrc --data-binary @- https://127.0.0.1:9200...` (zero secrets in argv); **refuses fail-closed (`503`)** if neither `ca_cert_path` nor explicit `allow_insecure_tls=True` is set (`L85-105`) |
| `DockerESAdapter.simulate_ingest_index()` (ES 9.x `pipeline_substitutions`) | `src/parser_repair/adapters/es_docker.py:279-310` | Enforces `node=="eval-es"` & `role=="l15-g5-sim"`, sends `POST /_ingest/{index}/_simulate?pipeline={tmp}` with `{"pipeline_substitutions": {tmp: pipeline}, "docs": docs}` — zero indexed docs, zero persistent ES state |
| `RSigmaRunner._run_live_rsigma()` (`rsigma 0.23.0` nested NDJSON) | `src/parser_repair/core/rsigma_runner.py:410-478` | Invokes `rsigma engine eval -r <rules> --output-format ndjson -e @<tmp_jsonl>`, parses `rsigma 0.23.0` nested `{"header": {"rule_id": ...}, "event": {"_workbench_event_id": ...}}` envelopes (with flat fallback) |
| `RSigmaRunner.evaluate()` + `_ConditionParser` + modifier fail-closed | `src/parser_repair/core/rsigma_runner.py:108-119`, `287-372`, `480-581` | Live binary -> `is_mock=False`; absent binary -> deterministic Python YAML engine (`is_mock=True`, zero `eval`, fails closed on unsupported modifiers even under short-circuit, strict `bool != int`, `vacuous` detection) |

### 30-Second Executive Explanation

`evaluator.py` implements an **estimation-first, anti-p-hacking paired benchmark harness** (`ADR-033`): it runs `c4`, `b1_v1`, and ablations (`c4_no_c3`, `c4_no_retry`) in deterministic seeded order with zero held-out feedback leakage, computes 10,000-replicate package-cluster bootstrap 95% CIs across all 4 arms alongside exact McNemar and cluster sign-test `p`-values, checks whether 80%-power MDE is mathematically reachable (`mde_80_reachable`), and refuses to emit `"Positive"` or `"Negative"` whenever `n < 30`, `k < 2`, or the held-out check-set gain is non-positive (`check_set_gain_veto`). Underneath, `DockerESAdapter` and `RSigmaRunner` are already wired to live Elasticsearch 9.x (`pipeline_substitutions`, `--network none`, fail-closed TLS) and live `rsigma 0.23.0` nested NDJSON — ready for zero-code-change switchover from Tier-1 mocks to live hardware.

### Defending the 3-Tier Execution Scope Transparently (Tier-1 Mock vs. Tier-2 Live-GPU `RTX 5090` vs. Mac M5 Max)

| Tier | Execution Stack & Labeling | What It Proves Rigorously | What It Does **NOT** Claim (Explicit Boundary) |
|---|---|---|---|
| **Tier-1: Local Windows 11 Sandbox (Verified Now)** | `adapter_mode="mock"`, `rsigma_mode="mock"` (`es_mock.py`, `llm_mock.py`, 15-rule Python Sigma engine); stamped `adapter_is_mock=True` / `rsigma_is_mock=True` in `RunRecord v1`, `runs.csv`, `C8` `[MOCKED]` banner, `/health`, and charts | End-to-end control-plane correctness, SQLite WAL + 23 triggers, CAS immutability, `T7`/`T12b` crash & recovery, C5/C6 ReDoS & security fuzzing, zero held-out leakage, and `ADR-033` statistical pipeline mechanics (`verdict="Inconclusive"`, `below_min_cases_n30` on the 16-case Tier-1 smoke corpus) | Does **not** measure real LLM semantic repair capability, real `Qwen3.8-27B` / `gpt-oss-20b` token throughput (`TTFT`/`ITL`), or real ES 9.x / `rsigma` runtime latency |
| **Tier-2A: Local Live-GPU Host (`RTX 5090 32 GB` — VERIFIED NOW at `a7ca2ba` -> `b4b6a3b`)** | Real local `qwen2.5-coder-7b-instruct Q4_K_M` via LM Studio (`http://127.0.0.1:8080`, `llm_is_mock=False`) driving `HttpLLMAdapter` while ES/Sigma stay simulated (`es_is_mock=True`, `rsigma_is_mock=True`); stamped `[TIER 2 LIVE-GPU — REAL LOCAL LLM ON RTX 5090; ES/SIGMA SIMULATED]` | Caught 2 real LM Studio/GBNF wire bugs live; real CUDA `T2` sweep (`TTFT <= 1.24 s` at `12,349` tok, peak VRAM `10,670 MiB`); real `NFR-11` 96-call veto (`81.25%` -> `gate_pass: false`); real `n=32` 4-arm paired study (`B1 v1 50.0%` vs `C4 7B 21.9%`, `p=0.049`, `ADR-033 Negative`, `0` unsafe escapes) | CUDA/x86_64 7B latencies & simulated ES/Sigma are **explicitly bounded**; they do **not** substitute for Apple Silicon Metal `Qwen3.8-27B` memory/latency (`T2`), live ES 9.5.5 `arm64`, or macOS `pf` egress isolation (`T4`) |
| **Tier-2B: Proposal Target Host (`MacBook Pro M5 Max, 64 GB, arm64`)** | Exact same `WORKBENCH_ADAPTER_MODE=live` codebase + `configs/model.lock.json` (`tier2_mac_pending: true`), `configs/ops/pf.conf`, APFS `F_FULLFSYNC` (`platform_io.py:171-175`) | Final `T2` local Metal latency/RAM fit (`Qwen3.8-27B-Q4_K_M`, `gpt-oss-20b-Q4_K_M`), `T1-Mac`, `T3-Mac`, `T4` macOS `pf` egress firewall proof, `T9` APFS power-loss durability, and formal `ADR-033` `n >= 30` verdict | Explicitly tagged **`[PENDING MAC EXECUTION]`** across all deliverables — zero fabricated Mac numbers |

### Hardest Professor Follow-Up Question + Model Answer

> **Professor:** *"Your Tier-1 16-case benchmark shows C4 outperforming B1, yet `eval_summary.json` reports `verdict = "Inconclusive"`. Why didn't your code declare it Positive — and if you switch to a live RTX 5090 GPU or a Mac M5 Max tomorrow, what guarantees your ES 9.x adapter and `rsigma` parser won't silently break or leak credentials?"*

**Model Answer (trace exact code):**
1. **Why `evaluator.py` refuses to declare `"Positive"` on 16 cases (`evaluator.py:432-496`, `1347-1364`):** `ADR-033` forbids declaring a formal `"Positive"` or `"Negative"` verdict below `require_min_cases = 30` or `n_clusters < 2`. At line `456`, `c4_ci.n_cases < 30` immediately returns `"Inconclusive"` with `verdict_reason = "below_min_cases_n30"` — even while exposing `directional_smoke_verdict` (`require_min_cases=1`, `L1359`) separately so reviewers can see directional smoke behavior without confusing a 16-case mocked run for a powered scientific claim. Furthermore, `symmetric_verdict()` fixes two statistical traps:
   - **No false-Negative cliff:** `"Negative"` triggers only when the **95% CI upper bound** falls below the threshold (`c4_ci.ci_hi < 0.40 or gain_ci.ci_hi < 0.15`, `L458`), not when a noisy point estimate dips slightly.
   - **Check-set generalization veto (`L461-464`):** Even at `n >= 30` with `gain_ci.ci_lo > 0.0`, if the independent held-out `check_set_gain <= 0.0` (or non-finite), the verdict is vetoed to `"Inconclusive"` (`check_set_gain_veto`). And `compute_mde_80_details()` (`L386-419`) flags `mde_80_reachable = False` whenever `baseline_rate + unclamped_mde > 1.0`, exposing statistical ceiling effects honestly.
2. **Zero-credential, contract-tested live switchover (`es_docker.py`, `rsigma_runner.py`):**
   - `DockerESAdapter._exec_curl()` (`es_docker.py:85-147`) never puts passwords or API keys in process `argv` (reads `0600` `/run/cm4/<role>.curlrc` on `0700` tmpfs inside `--network none` containers), **fails closed (`503`)** unless `ES_CA_CERT_PATH` or explicit `allow_insecure_tls=True` is configured (`L95-105`), and uses ES 9.x `POST /_ingest/{index}/_simulate?pipeline=...` with `pipeline_substitutions` (`L299-309`) so Gate G5 validates destination mappings without indexing a single document.
   - `RSigmaRunner._run_live_rsigma()` (`rsigma_runner.py:430-476`) is contract-tested directly against `rsigma 0.23.0`'s nested NDJSON output (`{"header": {"rule_id": ...}, "event": {"_workbench_event_id": ...}}`) and fails closed (`engine_errors=1`) on non-zero exit or timeout rather than silently falling back to the mock matcher when a live binary is present.
   - Switching from Tier-1 mocks to either an RTX 5090 live-GPU host or the target MacBook Pro M5 Max flips `adapter_is_mock` and `rsigma_is_mock` automatically from `True` to `False` via adapter metadata — zero code changes and zero risk of mislabeling mocked outputs as live hardware results.

### Live Terminal Demo Command

```powershell
pytest tests/unit/test_b1_evaluator.py::test_statistical_helpers_bootstrap_wilson_mde_and_symmetric_verdict tests/unit/test_adapters.py::test_docker_es_adapter_cli_wrapping_and_rbac tests/unit/test_adapters.py::test_docker_es_adapter_tls_fails_closed_without_ca_cert tests/unit/test_rsigma_runner.py::test_rsigma_023_live_cli_contract_nested_ndjson -v
```

---

## Subsystem 8: Live-GPU Hardware Defense Card (RTX 5090 Empirical Results & Real-Wire Bugs)

**Primary files:** `src/parser_repair/adapters/llm_http.py` (Layer 1), `scripts/run_t2_live_gpu.py`, `artifacts/t2_live_gpu_profile.json`, `artifacts/nfr11_bundle_gate.json`, `artifacts/eval_summary_live_gpu.json`

### Exact File & Line Anchors

| Symbol / Mechanism | Exact Location | What It Proves / Fixes |
|---|---|---|
| `_GBNF_STRIP_KEYS` & `normalize_gbnf_schema()` | `src/parser_repair/adapters/llm_http.py:198-245` (applied in `_prepare_payload()` at `L605-610`) | Real-wire bug fix #1 (`a7ca2ba`): inlines `$defs` and drops `minLength`/`maxLength`/`minItems`/`maxItems` on the wire so LM Studio's `llama.cpp` GBNF compiler stops silently falling back to unconstrained prose — lifting live raw `json_valid` from **`0% -> 100%` (`96/96`)** while keeping immutable `docs/specs/schemas/c4_raw_reply.v1.schema.json` untouched and letting `C5 Linter` deterministically enforce all exact bounds on raw bytes |
| `HttpLLMAdapter.health()` & `tokenize()` HTTP-200 error fallback | `src/parser_repair/adapters/llm_http.py:438-445`, `576-589` | Real-wire bug fix #2 (`a7ca2ba`): detects LM Studio's non-standard HTTP `200 OK` JSON error (`{"error": "Unexpected endpoint or method..."}`) on `/health` (falls back to authenticated `GET /v1/models`) and `/tokenize` (falls back to zero-network local `hf_tokenizers` `tokenizer.json` or byte estimator) |
| `HttpLLMAdapter.profile_streaming_call()` (`StreamingProfile`) | `src/parser_repair/adapters/llm_http.py:169-184`, `848-1015` | Direct `http.client` SSE streaming profiler measuring exact `TTFT`, `ITL` (`mean`/`p50`/`p95`), and `decode_tok_s` under the same monotonic Slowloris deadline and bounded read caps |
| `T2` 5-Step Streaming Sweep (`all_within_nfr1=True`) | `artifacts/t2_live_gpu_profile.json` (`a7ca2ba`, `git_dirty_tracked=false`) | Real RTX 5090 `qwen2.5-coder-7b-instruct Q4_K_M`: `168 -> 12,349` exact `hf_tokenizers` tok, `TTFT 197.2 -> 1,239.8 ms` (`<= 1.24 s` vs `200 s` `NFR-1`), `ITL 5.43–7.02 ms/tok`, `143.6–185.7 tok/s`, peak VRAM `10,340 -> 10,670 MiB / 32,607 MiB` |
| `NFR-11` 96-Call (`32 x 3`) Bundle Gate (`gate_pass=False`) | `artifacts/nfr11_bundle_gate.json` (`a7ca2ba`) | **`96/96 (100.0%)`** `json_valid`, **`78/96 (81.25%)`** `schema_valid` (Wilson `[72.3%, 87.8%]`), **`69/96 (71.9%)`** `c5_valid` (`27` `schema_violation`), `24/32 (75.0%)` 3x agreement, p50 `3.12 s` / p95 `6.48 s` -> **`gate_pass: false`** honestly vetoing 7B |
| `n = 32 >= 30` 4-Arm Paired Study (`ADR-033 Verdict: Negative`) | `artifacts/eval_summary_live_gpu.json`, `artifacts/runs_live_gpu.csv`, `artifacts/tables/eval_summary_live_gpu.md` | `14` clusters across 5 vendors (`153` live LLM SSE calls): `B1 v1 16/32 (50.0% [25.0%, 72.5%])` vs `C4 7B 7/32 (21.9% [7.4%, 39.4%])`, `No-C3 0/32 (0.0%)`, `No-Retry 6/32 (18.8%)`; exact McNemar `p = 0.049042` (`b_c4_only=4`, `c_b1_only=13`); `0/128` unsafe escapes (`g6_rejected=0`) |

### Real RTX 5090 `T2` 5-Step Sweep Cheat-Table (`qwen2.5-coder-7b-instruct Q4_K_M`, `a7ca2ba`)

| Prompt Tok (`hf_tokenizers`) | `TTFT` (ms) | `ITL` (ms/tok) | Decode (tok/s) | Peak VRAM (MiB) | `NFR-1 <= 200s` |
|---:|---:|---:|---:|---:|---|
| `168` | `197.2` (`0.20 s`) | `5.80` | `174.66` | `10,340` | **PASS** |
| `933` | `384.9` (`0.38 s`) | `5.43` | `185.71` | `10,402` | **PASS** |
| `4,065` | `597.5` (`0.60 s`) | `6.06` | `166.54` | `10,491` | **PASS** |
| `8,165` | `1,239.8` (`1.24 s`) | `6.71` | `150.43` | `10,558` | **PASS** |
| `12,349` | `909.1` (`0.91 s`) | `7.02` | `143.64` | **`10,670`** | **PASS** |

### 30-Second Executive Explanation

Running our unmodified loopback `HttpLLMAdapter` against a real local **RTX 5090 (`32 GB VRAM`)** serving `qwen2.5-coder-7b-instruct Q4_K_M` immediately paid off in two ways: (1) it exposed **two genuine wire-protocol bugs** that no mock could ever catch (LM Studio returning HTTP `200` error bodies on `/health`/`/tokenize`, and `llama.cpp`'s GBNF compiler silently dropping constraints when Draft 2020-12 `maxLength` bounds are present — fixed cleanly via `normalize_gbnf_schema()` lifting `json_valid` from `0% -> 100%`), and (2) it delivered a textbook **honest `Negative` scientific result** on `n = 32 >= 30` (`14` clusters across 5 vendors): while latency passed `NFR-1` by `>160x` (`TTFT <= 1.24 s`), the 7B model failed the `NFR-11` Bundle Gate (`81.25% < 95%` -> `gate_pass: false`) and trailed deterministic `B1 v1` (`21.9%` vs `50.0%`, exact McNemar `p = 0.049`, `b=4`, `c=13`) with **`0` unsafe escapes** — empirically validating both our safety architecture and `ADR-003`'s requirement for a 20B–27B model on the target 64 GB Mac M5 Max.

### Hardest Professor Follow-Up Question + Model Answer

> **Professor:** *"Your live RTX 5090 benchmark returned an `ADR-033` Verdict of `Negative` (`C4 7B = 21.9%` vs. `B1 v1 = 50.0%`, `p = 0.049`), and `NFR-11` failed (`81.25%`). Doesn't a `Negative` result mean your AI system failed — and why didn't you relax `C5` or weaken `B1 v1` to make `C4` win?"*

**Model Answer (Lecture 01/04 & `ADR-033` Scientific Rigor Defense):**
1. **A `Negative` 7B verdict is a *success* of our evaluation harness and safety contract, not a failure of the engineering:** Lecture 01 & 04 warn explicitly against strawman baselines and p-hacked demos. Our `ADR-033` symmetric rule was frozen *before* running live inference precisely so an under-capacity model would be honestly rejected instead of hand-waved. Reporting `gate_pass: false` (`81.25%` `schema_valid`) and `verdict: "Negative"` (`21.9%` vs `50.0%`) on a clean Git commit (`git_dirty_tracked: false`, `a7ca2ba`) proves zero cherry-picking and zero metric manipulation.
2. **Proves `B1 v1` is a real operational comparator and `C5 + G1–G6` are airtight:** On mechanical syntax/prefix/delimiter/kv drifts across 5 vendors, deterministic `B1 v1` solves **`16/32 (50.0%)`** in `0.184 s` median latency. Conversely, whenever the 7B LLM produced broken JSON bounds, bad field mappings (`8 g5_mapping`), held-out failures (`4 g2_heldout`), `C5` violations (`4 c5_rejected`), legacy regressions (`1 g1_regression`), or Sigma alert drops (`1 g4_sigma`), **100% of flawed candidates were caught before human review (`0/128` unsafe escapes, `g6_rejected = 0`)**.
3. **Proves genuine complementary AI value AND structural `C3` necessity:** Even at 7B scale, `C4` uniquely solved **`b = 4` semantic/structural cases** where `B1 v1` cleanly abstained (`case_08` silent IP/port value swap, `case_09` syslog -> ISO-8601 date format, `case_12` JSON payload wrap, `case_24` nested JSON NAT target — lifting combined union coverage to `20/32 = 62.5%`). Meanwhile, ablating `C3` collapsed real 7B accuracy from `21.9% -> 0.0%` (`28/32` abstained), proving our deterministic localizer is genuinely load-bearing on real models.
4. **Empirically justifies `ADR-003` model sizing (`Qwen3.8-27B` / `gpt-oss-20b` on 64 GB Mac M5 Max):** Instead of guessing that 7B is too small for multi-processor Elasticsearch ingest JSON patches, we now have hard `n = 32` + 96-call `NFR-11` empirical proof showing *why* 7B falls below the `40%` viability floor and `>= 95%` schema gate, motivating the target-host 20B–27B evaluation (`[PENDING MAC EXECUTION]`).

### Live Terminal Demo Command

```powershell
pytest tests/unit/test_tier2_live_tools.py::test_http_llm_adapter_lmstudio_200_error_fallback_and_gbnf_normalize -v
```

---

## One-Command Whole-Repo Architectural Proof (Live Finale)

If the panel asks for a single live proof that the AST security boundaries, layer DAG, type safety, and lint hygiene all hold simultaneously on `HEAD` (`b4b6a3b`):

```powershell
python tools/ast_check.py; ruff check src/parser_repair tests/; mypy src/parser_repair
```
