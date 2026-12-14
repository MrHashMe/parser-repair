# Detailed Engineering Implementation Specification (`v1.0`)

> Planning and implementation history. For current acceptance, deployment requirements and measured results, use the [implementation report](IMPLEMENTATION_REPORT.md) and [evidence register](TESTING_AND_EVALUATION_EVIDENCE.md).

**Project:** AI-Assisted Security-Log Parser Repair — *Frozen Tests, Human Approval, and Reversible Releases*  
**Course:** `MAAI-7102-002` (MBZUAI MSc Applied AI) · **Companion Blueprint:** [`docs/IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md) (`v1.1`)  
**Authoritative Immutable Upstream Contracts:** [`docs/specs/schema.sql`](specs/schema.sql) (9 tables, 23 triggers, 9 custom indexes), [`docs/specs/allowlist-1.0.0.json`](specs/allowlist-1.0.0.json), and all 14 Draft 2020-12 JSON Schemas in [`docs/specs/schemas/`](specs/schemas/).

> **Binding Multi-Worker Contract:** This specification is the **single source of truth** for Stage B parallel implementation across all 6 coding workers (`w1`–`w6`). Every class name, method signature, dataclass field, JSON key, HTTP status code, SQLite invariant, and file ownership boundary defined below is **mandatory**. Workers MUST NOT invent alternate field names, deviate from the 5-layer DAG, or modify `docs/specs/*`, `docs/PROPOSAL_FIXED.md`, or `docs/ARCHITECTURE_FIXED.md`.

---

## §1. Architectural DAG & `ADR-020` Import Boundary Contract

### 1.1 Strict 5-Layer Acyclic Dependency Table (`src/parser_repair/`)

Every internal import MUST point strictly downward (`Layer N` → `Layer 0..N-1`) or follow the explicit acyclic same-layer sub-order noted below. Zero circular imports are permitted (`tools/ast_check.py` fails CI on any cycle or layer inversion).

| Layer | Modules (Exact Import Paths) | Permitted Internal Imports | Permitted Third-Party Packages |
|---:|---|---|---|
| **Layer 0** *(Pure Types, Config, Platform I/O, Schemas, Protocols)* | `parser_repair.__init__` → `parser_repair.errors` → `parser_repair.config` → `parser_repair.core.platform_io` → `parser_repair.core.schemas` → `parser_repair.adapters.base` | Strictly left-to-right within Layer 0 (`errors` imports nothing; `config` imports `errors`; `platform_io` imports `errors`; `schemas` imports `errors`, `platform_io`; `adapters.base` imports `errors`) | Python 3.11 stdlib, `PyYAML`, `jsonschema` (`schemas.py` only) |
| **Layer 1** *(Storage Engines, External Adapters, ES Chokepoint, Sigma Engine)* | `core.db`, `core.cas`, `core.outbox`, `core.es_access`, `core.rsigma_runner`, `adapters.es_mock`, `adapters.es_docker`, `adapters.llm_mock`, `adapters.llm_http` | Layer 0; plus `core.outbox` → `core.db` ONLY | Python 3.11 stdlib, `PyYAML` (`rsigma_runner`, `es_mock`), `httpx` (`llm_http` optional — stdlib `urllib` also allowed) |
| **Layer 2** *(Domain Pipeline, Review, Reconciliation & Backup — Zero `sandbox-es` Writes!)* | `core.c1_monitor`, `core.c2_store`, `core.c3_localizer`, `core.repair_case`, `core.c4_adapter`, `core.c5_linter`, `core.c6_c7_gates`, `core.b1_baseline`, `core.c8_report`, `core.reconcile`, `core.backup` | Layers 0–1; plus acyclic Layer-2 edges ONLY: `c4_adapter` → `c5_linter`; `c6_c7_gates` → `c5_linter` (none required, `rsigma_runner` is Layer 1); `b1_baseline` → `c5_linter`, `c6_c7_gates`; `c8_report` NEVER imports `c9_release` | Python 3.11 stdlib, `PyYAML` |
| **Layer 3** *(Release Authority, Start-Up Gate, Evidence Export)* | `core.c9_release`, `core.startup_check`, `core.evidence_export` | Layers 0–2 (`c9_release` imports `c8_report.record_revocation_in_tx`, `c6_c7_gates`, `reconcile`, `backup`; `startup_check` imports `reconcile`, `backup`; NO Layer-3 → Layer-3 imports!) | Python 3.11 stdlib |
| **Layer 4** *(Orchestration, Evaluation, Loopback API & CLI)* | `core.worker`, `core.evaluator`, `api.models`, `api.app`, `cli.main` | Layers 0–3; plus `core.evaluator` → `core.worker`; `api.app` → `api.models`, `core.worker`; `cli.main` → `core.worker`, `core.evaluator` | `core/{worker,evaluator}`: stdlib + `scipy`/`numpy` (optional in `evaluator` with stdlib fallback); `api/*`: `fastapi`, `pydantic`, `uvicorn`; `cli/main.py`: stdlib + optional `httpx` |

```mermaid
flowchart TB
    L4["Layer 4: core.worker · core.evaluator · api.models · api.app · cli.main"]
    L3["Layer 3: core.c9_release (SOLE l15-c9 WRITER) · core.startup_check · core.evidence_export"]
    L2["Layer 2: c1_monitor · c2_store · c3_localizer · repair_case · c4_adapter · c5_linter · c6_c7_gates · b1_baseline · c8_report · reconcile · backup"]
    L1["Layer 1: core.db · core.cas · core.outbox · core.es_access · core.rsigma_runner · adapters.es_mock · adapters.es_docker · adapters.llm_mock · adapters.llm_http"]
    L0["Layer 0: errors · config · core.platform_io · core.schemas · adapters.base"]

    L4 --> L3
    L4 --> L2
    L4 --> L1
    L4 --> L0
    L3 --> L2
    L3 --> L1
    L3 --> L0
    L2 --> L1
    L2 --> L0
    L1 --> L0
```

### 1.2 Exact AST Boundary Rules Enforced by `tools/ast_check.py`

`tools/ast_check.py` parses EVERY `.py` file under `src/parser_repair/` using stdlib `ast` and exits non-zero if ANY of the following 8 rules is violated:
1. **Zero Import Cycles & Layer Inversion:** Build directed graph of internal `parser_repair.*` imports; assert zero cycles (DFS) and every edge respects §1.1 layer ordering.
2. **Sole `C9` Write Chokepoint (`ADR-020`):** Any AST `ImportFrom`/`Attribute`/`Name` referencing `write_pipeline_c9_only` or `ROLE_C9`, OR any string literal equal to `"l15-c9"`, is permitted **ONLY** in `src/parser_repair/core/es_access.py`, `src/parser_repair/core/c9_release.py`, and `src/parser_repair/adapters/es_mock.py` (RBAC table) / `src/parser_repair/adapters/es_docker.py` (role allowlist validation). All other modules MUST have 0 references.
3. **No Direct `.put_pipeline(` Bypass:** Calling `.put_pipeline(` is permitted **ONLY** in `src/parser_repair/core/es_access.py` and `src/parser_repair/adapters/` (method definition/internal helper). Every other module calling `.put_pipeline(` fails CI.
4. **No Banned Deserialization or Code Execution Anywhere in `src/`:** Importing `pickle`, `_pickle`, `cPickle`, `joblib`, `marshal`, `shelve`, `dill`, or calling `eval(`, `exec(`, `compile(` (except `re.compile`), `__import__(`, or `yaml.load(` (must use `yaml.safe_load`) fails CI across ALL of `src/parser_repair/`.
5. **No `shell=True` Anywhere in `src/`:** Any `subprocess.*` call passing keyword `shell=True` fails CI.
6. **Trusted Core Purity (`src/parser_repair/core/`):** Importing `fastapi`, `starlette`, `uvicorn`, `pydantic`, `pandas`, `plotnine`, `matplotlib`, `reportlab`, `fitz`, or `playwright` inside `src/parser_repair/core/` fails CI (`core/` stays lean per `ADR-005`).
7. **Zero Direct `sqlite3.connect` Outside `core/db.py`:** Only `src/parser_repair/core/db.py` may call `sqlite3.connect` (ensuring `isolation_level=None` + all 4 PRAGMAs cannot be bypassed).
8. **Zero Unescaped `open(..., "w")` on `run_records.jsonl`:** Only `src/parser_repair/core/outbox.py` may write to `run_records.jsonl` (strictly binary mode `"ab"`/`"rb"`).

---

## §2. Exact Module-by-Module Python Interfaces & Signatures

### 2.1 Layer 0 Modules

#### `src/parser_repair/__init__.py`
- `PACKAGE_VERSION: str = "1.0.0"`
- `ALLOWLIST_VERSION: str = "allowlist-1.0.0"`
- `RSIGMA_SCHEMA_VERSION: str = "0.23.0"`
- `ZERO_SHA256_PREFIXED: str = "sha256:" + "0" * 64`

#### `src/parser_repair/errors.py`
- `class ReasonCode(str, Enum)`: **exact 30 values in Table B.1 order:**
  `QUEUE_FULL = "queue_full"`, `SESSION_LOCKED = "session_locked"`, `REFUSE_RUN = "refuse_run"`, `ILLEGAL_TRANSITION = "illegal_transition"`, `DEPENDENCY_ERROR = "dependency_error"`, `INTERRUPTED = "interrupted"`, `C4_TIMEOUT = "c4_timeout"`, `JOB_BUDGET = "job_budget"`, `INCONCLUSIVE = "inconclusive"`, `MEMORY_CEILING = "memory_ceiling"`, `CASE_TOO_LONG = "case_too_long"`, `RECEIPT_CHANGED = "receipt_changed"`, `RECEIPT_STALE = "receipt_stale"`, `APPROVAL_REVOKED = "approval_revoked"`, `READBACK_MISMATCH = "readback_mismatch"`, `UNAPPROVED_WRITE = "unapproved_write"`, `OUTCOME_ALARM = "outcome_alarm"`, `BACKUP_FAILED = "backup_failed"`, `NO_INPUT = "no_input"`, `ES_ERROR = "es_error"`, `OVERSIZE = "oversize"`, `CONTROL_CHARACTER = "control_character"`, `NOT_JSON = "not_json"`, `WRONG_SCHEMA_VERSION = "wrong_schema_version"`, `SCRIPT_OR_CONDITION = "script_or_condition"`, `PROCESSOR_NOT_ALLOWED = "processor_not_allowed"`, `UNKNOWN_KEY = "unknown_key"`, `SCHEMA_VIOLATION = "schema_violation"`, `REDOS_RISK = "redos_risk"`, `BAD_POINTER = "bad_pointer"`.
- `FAILED_JOB_REASON_CODES: frozenset[ReasonCode]` (exact 7 allowed when `jobs.state == "failed"`): `{DEPENDENCY_ERROR, INTERRUPTED, C4_TIMEOUT, JOB_BUDGET, INCONCLUSIVE, MEMORY_CEILING, CASE_TOO_LONG}`.
- `SUPERSEDED_JOB_REASON_CODES: frozenset[ReasonCode]` (exact 3 allowed when `jobs.state == "superseded"`): `{RECEIPT_CHANGED, RECEIPT_STALE, APPROVAL_REVOKED}`.
- `C5_REASON_CODES: tuple[ReasonCode, ...]` (exact 10 in Table B.1 precedence order `#1..#10`).
- `RESTORE_TRIGGER_CODES: frozenset[ReasonCode] = frozenset({UNAPPROVED_WRITE, OUTCOME_ALARM, APPROVAL_REVOKED})`.
- `ACTIVATION_FAILURE_CODES: frozenset[ReasonCode] = frozenset({READBACK_MISMATCH, DEPENDENCY_ERROR, INTERRUPTED})`.
- `class JobState(str, Enum)`: exact 11 values: `QUEUED`, `RUNNING`, `AWAITING_REVIEW`, `GATES_FAILED`, `ABSTAINED`, `REJECTED`, `FAILED`, `APPROVED`, `ACTIVATED`, `ACTIVATION_FAILED`, `SUPERSEDED`.
- `class Method(str, Enum)`: `C4 = "c4"`, `B1_V1 = "b1_v1"`, `MANUAL = "manual"`.
- `class RunMode(str, Enum)`: `WORKFLOW = "workflow"`, `BENCHMARK = "benchmark"`, `SYSTEM = "system"`.
- `class WorkbenchError(Exception)`:
  - `__init__(self, reason_code: ReasonCode, detail: str, http_status: int = 400, *, context: dict[str, Any] | None = None)`
  - Attributes: `.reason_code: ReasonCode`, `.detail: str` (never raw logs/LLM text/secrets), `.http_status: int`, `.context: dict[str, Any]`.
  - Default HTTP status mapping helper `default_http_status(code: ReasonCode) -> int`:
    - `409`: `QUEUE_FULL`, `SESSION_LOCKED`, `ILLEGAL_TRANSITION`, `RECEIPT_CHANGED`, `RECEIPT_STALE`, `APPROVAL_REVOKED`, `OUTCOME_ALARM`, `UNAPPROVED_WRITE`
    - `503`: `REFUSE_RUN`, `DEPENDENCY_ERROR`, `ES_ERROR`, `READBACK_MISMATCH`, `BACKUP_FAILED`, `C4_TIMEOUT`, `INTERRUPTED`, `MEMORY_CEILING`
    - `422`: all 10 `C5` codes + `NO_INPUT`, `CASE_TOO_LONG`, `INCONCLUSIVE`, `JOB_BUDGET`

#### `src/parser_repair/config.py`
- `@dataclass(frozen=True) class WorkbenchConfig`:
  - `project_root: Path`
  - `specs_dir: Path` *(default `<project_root>/docs/specs`)*
  - `configs_dir: Path` *(default `<project_root>/configs`)*
  - `var_dir: Path` *(default `<project_root>/var`)*
  - `adapter_mode: Literal["live", "mock"]` *(env `WORKBENCH_ADAPTER_MODE`, default `"mock"`)*
  - `bind_host: str` *(env `WORKBENCH_BIND_HOST`, default `"127.0.0.1"`; validated `in {"127.0.0.1", "localhost", "::1"}`, else raises `ValueError`!)*
  - `bind_port: int` *(env `WORKBENCH_BIND_PORT`, default `8000`)*
  - `api_token_file: Path` *(env `WORKBENCH_API_TOKEN_FILE`, default `<var_dir>/secrets/api.token`)*
  - `api_url: str | None` *(env `WORKBENCH_API_URL`, default `None`)*
  - `llm_base_url: str` *(env `LLM_BASE_URL`, default `"http://127.0.0.1:8080"`; validated loopback-only!)*
  - `llm_api_key_file: Path` *(env `LLM_API_KEY_FILE`, default `<var_dir>/secrets/llm.key`)*
  - `llm_model_profile: str` *(env `LLM_MODEL_PROFILE`, default `"qwen38_27b"`)*
  - `eval_es_container: str` *(env `EVAL_ES_CONTAINER`, default `"eval-es"`)*
  - `sandbox_es_container: str` *(env `SANDBOX_ES_CONTAINER`, default `"sandbox-es"`)*
  - `global_seed: int` *(env `WORKBENCH_SEED`, default `42`)*
  - `job_budget_s: int` *(default `900`)*
  - `memory_ceiling_bytes: int` *(default `int(41.7 * 1024**3)`)*
  - `c4_timeout_s: float` *(default `240.0`)*
  - `t2_median_tok_s: float` *(default `22.0`)*
  - `rsigma_bin: str` *(env `RSIGMA_BIN`, default `"rsigma"`)*
  - Derived read-only path properties: `db_path` (`var/jobs.sqlite`), `cas_dir` (`var/cas`), `cases_dir` (`var/cases`), `records_path` (`var/records/run_records.jsonl`), `reports_dir` (`var/reports`), `locks_dir` (`var/locks`), `backups_dir` (`var/backups`), `exports_dir` (`var/exports`), `worker_lock_path` (`var/locks/worker.lock`), `activation_lock_path` (`var/locks/activation.lock`), `outbox_lock_path` (`var/locks/outbox.lock`), `schema_sql_path`, `allowlist_path`, `schemas_dir`, `model_lock_path`, `env_lock_path`, `prompt_path`.
  - `@classmethod def from_env(cls, project_root: Path | None = None, var_dir: Path | None = None) -> WorkbenchConfig`
  - `def ensure_var_dirs(self) -> None`
  - `def resolve_commit_sha(self) -> str`: runs `git rev-parse --short=12 HEAD` (timeout `2 s`); if `.git` missing or non-hex, falls back to `configs/env.lock.json["commit_sha"]` or `"0000000"` (always matches `^[0-9a-f]{7,40}$`).

#### `src/parser_repair/core/platform_io.py`
Encapsulates ALL 5 Windows 11 + POSIX cross-platform guarantees:
- `class FileLock`:
  - `__init__(self, lock_path: Path, *, blocking: bool = False)`
  - `acquire(self) -> None`: opens/creates `lock_path` (`"a+b"`). On POSIX (`fcntl` available): `fcntl.flock(fd, LOCK_EX | (0 if blocking else LOCK_NB))`. On Windows (`msvcrt`): if file size == 0 writes `b"0"` and flushes; calls `os.lseek(fd, 0, os.SEEK_SET)` then `msvcrt.locking(fd, msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK, 1)`. On contention raises `WorkbenchError(ReasonCode.SESSION_LOCKED, f"Lock held: {lock_path.name}", http_status=409)`.
  - `release(self) -> None`: on Windows calls `os.lseek(fd, 0, os.SEEK_SET)` then `msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)` BEFORE `os.close(fd)`; on POSIX calls `fcntl.flock(fd, LOCK_UN)` then `os.close(fd)`. **NEVER unlinks open lock files.**
  - Context manager `__enter__` / `__exit__`.
- `def durable_fsync(fd: int) -> None`: calls `fcntl.fcntl(fd, fcntl.F_FULLFSYNC)` when `sys.platform == "darwin"` and `hasattr(fcntl, "F_FULLFSYNC")`, else `os.fsync(fd)`.
- `def check_secret_file_permissions(path: Path) -> list[str]`: verifies `path.exists()`, `not path.is_symlink()`, `path.is_file()` (else raises `WorkbenchError(ReasonCode.DEPENDENCY_ERROR, ..., http_status=503)`). If `os.name == "posix"`, checks `(os.stat(path).st_mode & 0o077) == 0` (else raises `WorkbenchError(ReasonCode.DEPENDENCY_ERROR, "Secret file permissions must be 0600", http_status=503)`). On Windows (`os.name == "nt"`), returns warning note `["windows_ntfs_acl_advisory"]` without crashing.
- `def set_readonly_0444(path: Path) -> None`: sets `0o444` (Windows: clears write bit via `os.chmod(path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)`).
- `def make_writable_for_cleanup(path: Path) -> None`: restores write bit (`0o644` / `stat.S_IWRITE | stat.S_IREAD`) so `delete-expired` and test teardown can unlink `0o444` files on Windows without `[WinError 5]`.
- `def to_posix_relpath(path: Path, root: Path) -> str`: returns `path.resolve().relative_to(root.resolve()).as_posix()`.
- `def run_regex_with_timeout(pattern: str, probes: list[str], timeout_s: float = 1.0) -> tuple[bool, str | None]`: executes regex search across `probes` inside an **isolated `subprocess.Popen([sys.executable, "-I", "-c", ...])`** with `timeout=timeout_s` and `encoding="utf-8"`. On `subprocess.TimeoutExpired`, calls `proc.kill()` + `proc.communicate()` and returns `(False, "redos_timeout")`. On invalid regex returns `(False, "invalid_regex")`. On clean completion within timeout returns `(True, None)`.
- `@dataclass(frozen=True) class MemorySample: used_bytes: int; total_bytes: int; swap_used_bytes: int`
- `def sample_host_memory() -> MemorySample`: on Windows uses `ctypes.windll.kernel32.GlobalMemoryStatusEx`; on Linux parses `/proc/meminfo`; on macOS falls back to `vm_stat`/sysctl; never crashes.

#### `src/parser_repair/core/schemas.py`
- `def utc_now_iso() -> str`: returns RFC 3339 UTC timestamp (`datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")`).
- `def canonical_json_bytes(obj: Any) -> bytes`: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")`.
- `def sha256_hex(data: bytes) -> str`: **raw 64-char lowercase hex** (`^[0-9a-f]{64}$`) — used EXCLUSIVELY for `event_id`, `failing_event_ids[]`, `case_id` suffix (`"case-" + sha256_hex(...)[:16]`), `proposal_id` suffix (`"prop-" + sha256_hex(...)[:16]`), and `<unknown:8hex>`.
- `def sha256_prefixed(data: bytes) -> str`: **`"sha256:" + sha256_hex(data)`** (`^sha256:[0-9a-f]{64}$`) — used EXCLUSIVELY for all `*_sha256`, `*_digest`, `prev_sha256`, and `cas_digests[]`.
- `def strip_es_pipeline_timestamps(pipeline: dict[str, Any]) -> dict[str, Any]`: returns deep copy with top-level `"created_date_millis"` and `"modified_date_millis"` removed.
- `def build_rfc3339_format_checker() -> jsonschema.FormatChecker`: pure-stdlib RFC 3339 `date-time` checker (`re.fullmatch(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})", val)` + `datetime.fromisoformat(...)` calendar validity check).
- `class SchemaRegistry`:
  - `__init__(self, specs_dir: Path)`
  - Loads all **14 `.schema.json`** files keyed by both filename stem (e.g. `"run_record.v1"`) and schema `"title"` (e.g. `"RunRecord v1"`), plus `allowlist-1.0.0.json`.
  - `allowlist: dict[str, Any]`
  - `def get_schema(self, name_or_title: str) -> dict[str, Any]`
  - `def validate(self, name_or_title: str, payload: dict[str, Any]) -> None`: validates with `Draft202012Validator(schema, format_checker=self._format_checker)`; raises `WorkbenchError(ReasonCode.SCHEMA_VIOLATION, ...)` (or `WRONG_SCHEMA_VERSION` if `name_or_title` unknown).
  - `def list_schema_titles(self) -> list[str]` (returns all 14 titles).
  - `def compute_specs_manifest(self) -> dict[str, str]`: returns `{relative_posix_path: sha256_prefixed(bytes)}` for all 16 files in `docs/specs/`.

#### `src/parser_repair/adapters/base.py`
- `AdapterMode = Literal["live", "mock"]`
- `@dataclass(frozen=True) class AdapterMeta: mode: AdapterMode; is_mock: bool; label: str`
- `@dataclass(frozen=True) class LLMCompletionResult: raw_bytes: bytes; prefill_ms: float; decode_ms: float; prompt_tokens: int; completion_tokens: int; total_tokens: int; finish_reason: str; tokens_per_second: float`
- `class ESAdapter(Protocol)`:
  - `meta: AdapterMeta`
  - `def health(self, node: Literal["eval-es", "sandbox-es"]) -> bool`
  - `def simulate_pipeline(self, node: Literal["eval-es", "sandbox-es"], role: str, pipeline: dict[str, Any], docs: list[dict[str, Any]], *, verbose: bool = False) -> dict[str, Any]`
  - `def simulate_ingest_index(self, node: Literal["eval-es"], role: str, index: str, pipeline: dict[str, Any], docs: list[dict[str, Any]]) -> dict[str, Any]`
  - `def count_index_docs(self, node: Literal["eval-es"], role: str, index: str) -> int`
  - `def get_pipeline(self, node: Literal["eval-es", "sandbox-es"], role: str, pipeline_id: str) -> dict[str, Any]`
  - `def put_pipeline(self, node: Literal["sandbox-es"], role: str, pipeline_id: str, body: dict[str, Any]) -> dict[str, Any]`
- `class LLMAdapter(Protocol)`:
  - `meta: AdapterMeta`
  - `def health(self) -> bool`
  - `def verify_pid_liveness(self) -> bool`
  - `def tokenize(self, text: str) -> int`
  - `def chat_completions(self, request_payload: dict[str, Any], *, timeout_s: float, max_read_bytes: int = 65536) -> LLMCompletionResult`

---

### 2.2 Layer 1 Modules

#### `src/parser_repair/core/db.py`
- `@dataclass(frozen=True) class JobRow`: `job_id: str; stream: str; queued_at: str; case_id: str; method: str; mode: str; state: str; reason_code: str | None`
- `@dataclass(frozen=True) class ActivationRow`: `stream: str; seq: int; claimed_at: str; job_id: str | None; approval_sha256: str; parser_sha256: str; action: str; ok: int | None; reason_code: str | None`
- `@dataclass(frozen=True) class RestoreTarget`: `parser_sha256: str; approval_sha256: str`
- `class Database`:
  - `__init__(self, db_path: Path, schema_sql_path: Path)`
  - `def connect(self) -> sqlite3.Connection`: opens **fresh connection with `isolation_level=None`** and runs all 4 PRAGMAs (`foreign_keys=ON`, `journal_mode=WAL`, `synchronous=FULL`, `busy_timeout=5000`).
  - `def init_schema(self) -> None`: checks `SELECT name FROM sqlite_master WHERE type='table' AND name='jobs'`; executes `schema.sql` verbatim ONLY if absent (idempotent!).
  - `@contextmanager def write_tx(self) -> Iterator[sqlite3.Connection]`: opens fresh connection, issues `BEGIN IMMEDIATE`, yields `conn`, commits on normal exit, rolls back on exception, closes connection in `finally`, and maps `sqlite3.IntegrityError` trigger messages (`queue_full`, `workflow_case_attempt_cap_exceeded`, `receipt_changed`, `approval_revoked`, `job_identity_immutable`, `*_immutable`, `UNIQUE constraint failed`) to `WorkbenchError`!
  - `@contextmanager def read_conn(self) -> Iterator[sqlite3.Connection]`
  - Exact CRUD/FSM helpers (every write accepts optional `conn: sqlite3.Connection | None = None` so callers can compose atomic multi-step `BEGIN IMMEDIATE` transactions with `outbox.append_in_tx`!):
    - `enqueue_job(self, *, job_id: str, stream: str, case_id: str, method: str, mode: str, queued_at: str | None = None, conn: sqlite3.Connection | None = None) -> JobRow`
    - `get_job(self, job_id: str, *, conn: sqlite3.Connection | None = None) -> JobRow | None`
    - `list_jobs(self, *, state: str | None = None, case_id: str | None = None, method: str | None = None, limit: int = 100) -> list[JobRow]`
    - `claim_next_job(self, *, conn: sqlite3.Connection | None = None) -> JobRow | None` (atomically claims oldest `queued` job → `running` with `reason_code=None`)
    - `transition_job(self, job_id: str, from_state: str, to_state: str, reason_code: str | None = None, *, conn: sqlite3.Connection | None = None) -> None`: executes **strictly `UPDATE jobs SET state = ?, reason_code = ? WHERE job_id = ? AND state = ?`**; validates `reason_code` is `None` unless `to_state in ("failed", "superseded")`; raises `WorkbenchError(ReasonCode.ILLEGAL_TRANSITION, ..., http_status=409)` if `rowcount == 0`!
    - `count_job_attempts(self, job_id: str, *, conn: sqlite3.Connection | None = None) -> int`
    - `count_case_c4_attempts(self, case_id: str, *, conn: sqlite3.Connection | None = None) -> int`
    - `charge_attempt(self, job_id: str, attempt_no: int, charged_at: str | None = None, *, conn: sqlite3.Connection | None = None) -> None`
    - `record_proposal(self, proposal_sha256: str, job_id: str, attempt_no: int, *, conn: sqlite3.Connection | None = None) -> None`
    - `record_receipt(self, receipt_sha256: str, proposal_sha256: str, *, conn: sqlite3.Connection | None = None) -> None`
    - `void_receipt(self, receipt_sha256: str, voided_at: str | None = None, *, conn: sqlite3.Connection | None = None) -> None`
    - `get_latest_receipt_for_job(self, job_id: str, *, conn: sqlite3.Connection | None = None) -> dict[str, Any] | None`
    - `record_approval(self, approval_sha256: str, report_sha256: str, *, receipt_sha256: str | None = None, parser_sha256: str | None = None, conn: sqlite3.Connection | None = None) -> None`
    - `get_approval_by_sha(self, approval_sha256: str, *, conn: sqlite3.Connection | None = None) -> dict[str, Any] | None`
    - `get_approval_for_job(self, job_id: str, *, conn: sqlite3.Connection | None = None) -> dict[str, Any] | None`
    - `is_approval_revoked(self, approval_sha256: str, *, conn: sqlite3.Connection | None = None) -> bool`
    - `record_revocation(self, revocation_sha256: str, approval_sha256: str, revoked_at: str | None = None, *, conn: sqlite3.Connection | None = None) -> None`
    - `next_activation_seq(self, stream: str, *, conn: sqlite3.Connection | None = None) -> int`
    - `claim_activation(self, *, stream: str, job_id: str | None, approval_sha256: str, parser_sha256: str, action: Literal["activate", "reinstall", "restore"], reason_code: str | None = None, claimed_at: str | None = None, conn: sqlite3.Connection | None = None) -> ActivationRow`
    - `resolve_activation(self, *, stream: str, seq: int, ok: Literal[0, 1], reason_code: str | None = None, conn: sqlite3.Connection | None = None) -> None`
    - `get_latest_active_activation(self, stream: str, *, require_unrevoked: bool = True, conn: sqlite3.Connection | None = None) -> ActivationRow | None`
    - `get_inflight_activations(self, *, conn: sqlite3.Connection | None = None) -> list[ActivationRow]`
    - `select_monotonic_restore_target(self, stream: str, bad_parser_sha256: str, *, conn: sqlite3.Connection | None = None) -> RestoreTarget | None`: executes **`schema.sql` lines 355–382 `WITH tainted_parsers AS (...)` CTE verbatim!**

#### `src/parser_repair/core/cas.py`
- `@dataclass(frozen=True) class CASVerifyResult: ok: bool; verified_count: int; tombstoned_absent_count: int; errors: list[str]`
- `class CASStore`:
  - `__init__(self, cas_dir: Path)`
  - Path layout: `<cas_dir>/<hex[:2]>/<hex>.bin` (digest argument always `"sha256:<64hex>"`).
  - `def object_path(self, digest: str) -> Path`
  - `def exists(self, digest: str) -> bool`
  - `def put_bytes(self, data: bytes) -> str`: computes `digest = sha256_prefixed(data)`. Checks `dst.exists()` **FIRST**: if present, reads and re-hashes `dst`; if digest matches, returns `digest` idempotently (NO `os.replace` over Windows `0o444`!); if corrupted, raises `WorkbenchError(ReasonCode.REFUSE_RUN, "CAS object corruption detected", http_status=503)`. Otherwise writes to temp file in same parent dir, calls `durable_fsync`, `os.replace(tmp, dst)`, then **`set_readonly_0444(dst)` AFTER `os.replace`**. Returns `digest`.
  - `def put_json(self, obj: dict[str, Any]) -> str`: `put_bytes(canonical_json_bytes(obj))`.
  - `def get_bytes(self, digest: str) -> bytes`: reads file, re-hashes; missing or mismatch raises `WorkbenchError(ReasonCode.REFUSE_RUN, ..., http_status=503)`.
  - `def get_json(self, digest: str) -> dict[str, Any]`
  - `def verify_all(self, tombstoned_digests: set[str] | None = None, required_digests: set[str] | None = None) -> CASVerifyResult`

#### `src/parser_repair/core/outbox.py`
- `@dataclass(frozen=True) class AlarmState: refuse_run: bool; open_alarms: list[dict[str, Any]]; last_ack_seq: int; backup_failed_open: bool; active_approval_revoked_streams: list[str]`
- `@dataclass(frozen=True) class OutboxVerifyResult: ok: bool; head_seq: int; flushed_count: int; truncated_bytes: int; errors: list[str]`
- `def empty_timings_ms(total_ms: float | None = None, **overrides: float | None) -> dict[str, float | None]`: returns dict with all 10 required `RunRecord v1.timings_ms` keys (`c2_ms`, `c3_ms`, `c4_prefill_ms`, `c4_decode_ms`, `c5_ms`, `c6_sim_ms`, `c6_g5_ms`, `c6_rsigma_ms`, `c9_ms`, `total_ms`).
- `class OutboxWriter`:
  - `__init__(self, db: Database, records_path: Path, lock_path: Path, schemas: SchemaRegistry)`
  - `def append_in_tx(self, conn: sqlite3.Connection, record_fields: dict[str, Any]) -> tuple[int, str]`: reads `chain_head`, sets `schema="RunRecord v1"`, `seq=head.seq+1`, `prev_sha256=head.sha256`, validates via `schemas.validate("RunRecord v1", full_rec)`, computes `raw = canonical_json_bytes(full_rec)` and `rec_sha = sha256_prefixed(raw)`, inserts into `record_outbox (flushed_at=NULL)`, updates `chain_head`, returns `(seq, rec_sha)`.
  - `def flush_pending(self) -> int`: acquires `FileLock(self.lock_path, blocking=True)`. Reads last valid JSONL line's `seq` in **binary mode (`"rb"`)**; queries `SELECT seq, record_json, record_sha256 FROM record_outbox WHERE flushed_at IS NULL ORDER BY seq ASC`; appends ONLY rows with `seq > last_file_seq` in **binary mode (`"ab"`, `raw_bytes + b"\n"`)**, calls `durable_fsync(f.fileno())`, then updates `flushed_at = utc_now_iso()` for all newly flushed rows. Returns count flushed.
  - `def recover_and_verify(self) -> OutboxVerifyResult`: acquires `outbox.lock`. Inspects `records_path` in binary mode (`"rb"`):
    - Counts `flushed_rows` (`flushed_at IS NOT NULL`) vs `unflushed_rows` (`flushed_at IS NULL`) from `record_outbox`.
    - If `unflushed_rows` exist AND trailing incomplete/corrupt EOF bytes appear *strictly after* the exact byte offset of the last flushed row, truncates file to the last valid flushed offset (recording `truncated_bytes`) and calls `flush_pending()` to replay unflushed rows idempotently (`T7` crash recovery!).
    - If ANY line corresponding to a **`flushed_at IS NOT NULL`** row is missing, modified, reordered, or fails `prev_sha256` / `record_sha256` verification, **NEVER auto-heals** — returns `OutboxVerifyResult(ok=False, ...)` (causing caller to raise `refuse_run`!).
  - `def iter_records(self) -> list[dict[str, Any]]`: reads verified records from `record_outbox` ordered by `seq ASC`.
  - `def get_system_alarm_state(self, streams: list[str] | None = None) -> AlarmState`: derives `refuse_run` deterministically from immutable `record_outbox` rows (`step == "alarm_raised"` with `seq > last step == "alarm_acked"`, `step == "backup_failed"` with `seq > last step == "backup_ok"`, plus any stream whose latest `ok=1` activation's `approval_sha256` is in `revocations`).
  - `def get_tombstone_digests(self, cas: CASStore) -> tuple[set[str], set[str]]`: reads `step == "deletion_tombstone"` records, loads each `DeletionRecord v1` from CAS, returns `(tombstoned_cas_digests, tombstoned_posix_paths)`.

#### `src/parser_repair/core/es_access.py`
- `ROLE_READ: str = "l15-read"`
- `ROLE_G5_SIM: str = "l15-g5-sim"`
- `ROLE_C9: str = "l15-c9"` *(AST-guarded!)*
- `class ESReadClient`:
  - `__init__(self, adapter: ESAdapter)`
  - `meta: AdapterMeta`
  - `def health(self, node: Literal["eval-es", "sandbox-es"]) -> bool`
  - `def simulate(self, node: Literal["eval-es", "sandbox-es"], pipeline: dict[str, Any], docs: list[dict[str, Any]], *, verbose: bool = False) -> dict[str, Any]` *(uses `ROLE_READ`)*
  - `def simulate_index_mapping(self, index: str, pipeline: dict[str, Any], docs: list[dict[str, Any]]) -> dict[str, Any]` *(uses `eval-es` + `ROLE_G5_SIM`)*
  - `def count_index_docs(self, index: str) -> int` *(uses `eval-es` + `ROLE_G5_SIM`)*
  - `def get_pipeline(self, node: Literal["eval-es", "sandbox-es"], pipeline_id: str) -> dict[str, Any]` *(uses `ROLE_READ`)*
- `def write_pipeline_c9_only(adapter: ESAdapter, pipeline_id: str, body: dict[str, Any], *, role: str = ROLE_C9) -> dict[str, Any]`: **SOLE** function permitted to call `adapter.put_pipeline("sandbox-es", role, pipeline_id, body)`; validates `role == ROLE_C9` else raises `WorkbenchError(ReasonCode.DEPENDENCY_ERROR, "Forbidden ES write role", http_status=403)`.

#### `src/parser_repair/core/rsigma_runner.py`
- `@dataclass(frozen=True) class SigmaEvalResult: rsigma_version: str; is_mock: bool; rules_evaluated: int; lost_alerts: int; added_alerts: int; engine_errors: int; vacuous: bool; per_event_verdicts: list[dict[str, Any]]`
- `class RSigmaRunner`:
  - `__init__(self, rsigma_bin: str = "rsigma")`
  - `def load_rules(self, rules_path: Path) -> list[dict[str, Any]]`: parses multi-document YAML (`yaml.safe_load_all`).
  - `def evaluate(self, *, rules_path: Path, expected_events: list[tuple[str, dict[str, Any]]], actual_events: list[tuple[str, dict[str, Any]]]) -> SigmaEvalResult`:
    - Each tuple is `(event_id_64hex, ecs_doc_dict)`.
    - If `shutil.which(self.rsigma_bin)` exists, executes live `rsigma` subprocess (`is_mock=False`); otherwise executes the **real offline Sigma YAML matcher** (`is_mock=True`, emitting `rsigma_version="0.23.0"` for `GateReport v2` conformance).
    - Produces exact `per_event_verdicts`: `[{"event_id": eid, "rule_id": rid, "expected_alert": bool, "actual_alert": bool, "match": bool}, ...]`.
    - `vacuous = (rules_evaluated >= 1) and not any(v["expected_alert"] or v["actual_alert"] for v in per_event_verdicts)`.

#### `src/parser_repair/adapters/{es_mock,es_docker,llm_mock,llm_http}.py`
- `MockESAdapter(ESAdapter)` in `adapters/es_mock.py`: `__init__(self, *, initial_pipelines: dict[str, dict[str, Any]] | None = None, index_mappings: dict[str, dict[str, Any]] | None = None)`; exposes chaos switches `set_stopped(node, stopped: bool)`, `set_readback_mismatch(enabled: bool)`, `set_g5_doc_leak(index: str, count: int)`, `oob_mutate_pipeline(pipeline_id: str, mutated_body: dict[str, Any])`, `seed_pipeline(node, pipeline_id, body)`. Detailed processor engine spec in §5.1.
- `DockerESAdapter(ESAdapter)` in `adapters/es_docker.py`: `__init__(self, eval_container: str, sandbox_container: str, *, timeout_s: float = 30.0)`.
- `MockLLMAdapter(LLMAdapter)` in `adapters/llm_mock.py`: `__init__(self, *, scenario: str = "valid_asa_patch", custom_replies: list[bytes] | None = None, tokens_per_char: float = 0.28, stopped: bool = False, simulated_tok_s: float = 22.0)`; exposes `set_scenario(scenario: str)`, `set_stopped(stopped: bool)`. Detailed scenarios in §5.3.
- `HttpLLMAdapter(LLMAdapter)` in `adapters/llm_http.py`: `__init__(self, base_url: str, api_key_file: Path, *, pid_file: Path | None = None)`.

---

### 2.3 Layer 2 Modules

#### `src/parser_repair/core/c1_monitor.py`
- `@dataclass(frozen=True) class ScanResult: incidents: list[dict[str, Any]]; incident_digests: list[str]; case_ids: list[str]; reason_code: ReasonCode | None`
- `def normalize_message_id(raw_message: str) -> tuple[str, str]`: returns `(normalized_id, raw_prefix)` where `%(?:ASA|FTD)-(\d+)-(\d+)` → `(f"ASA-{sev}-{code}", "ASA"|"FTD")`, else vendor/generic fallback `("OTHER-0-0", "OTHER")` (or Fortinet `devname=...|logid="(\d+)"` → `(f"FORTI-{logid}", "OTHER")`).
- `def scan_batch(*, stream: str, pipeline_id: str, events: list[dict[str, Any]], oracle: dict[str, Any] | None, es_read: ESReadClient, db: Database, cas: CASStore, outbox: OutboxWriter, schemas: SchemaRegistry, config: WorkbenchConfig, base_pipeline_override: dict[str, Any] | None = None) -> ScanResult`:
  - `events`: list of `{"event_id": <64hex>, "device": str, "message": str}`.
  - Handles `len(events) == 0` → `DriftIncident v1 (reason_code="no_input", case_id=None, normalized_message_id="NONE", base_sha256=active_or_zero)` + `RunRecord v1 (job_id=None, mode="system", reason_code="no_input")`.
  - Handles ES unreachable/`401`/`403`/`5xx` → `DriftIncident v1 (reason_code="es_error", case_id=None, normalized_message_id="NONE", base_sha256=active_or_zero)` + `RunRecord v1 (job_id=None, mode="system", reason_code="es_error")`.
  - Otherwise simulates on `sandbox-es`, groups by `normalized_message_id`, triggers even if type share `<= 1%`, mints `case_id = "case-" + sha256_hex(f"{stream}|{norm_id}|{base_sha256}".encode("utf-8"))[:16]`, validates & writes `DriftIncident v1` to CAS, logs `RunRecord v1`, returns `ScanResult`.

#### `src/parser_repair/core/c2_store.py`
- `@dataclass(frozen=True) class CaseBundle`: matches exact JSON schema in §3.1!
- `def compute_event_id(source_file_sha256: str, line_number: int) -> str`: `sha256_hex(f"{source_file_sha256}:{line_number}".encode("utf-8"))` (raw 64-hex!).
- `def generate_seeded_variants(case_id: str, seed_lines: list[dict[str, Any]], *, target_count: int = 3, global_seed: int = 42) -> list[dict[str, Any]]`: substitutes ONLY timestamps, ephemeral ports (`1024..65535`), and RFC 5737 IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) using deterministic RNG seeded by `sha256_hex(f"{case_id}:{global_seed}".encode())`.
- `def create_case_bundle(*, case_id: str, stream: str, base_pipeline: str, base_pipeline_body: dict[str, Any], incident_sha256: str, failing_events: list[dict[str, Any]], passing_events: list[dict[str, Any]], old_events: list[dict[str, Any]], oracle: dict[str, Any], index_mapping: dict[str, Any], sigma_rules_path: str, config: WorkbenchConfig, cas: CASStore) -> CaseBundle`:
  - Reserves **`>= 3` distinct failing lines as `heldout_lines` FIRST** (device-stratified where `>= 2` distinct devices exist), then assigns `<= 5` `shown_failing` and `<= 5` `shown_passing` (disjoint `event_id` sets!).
  - Persists atomic JSON to `<config.cases_dir>/<case_id>.json` (UTF-8) and stores `base_pipeline_body` in CAS.
- `def load_case_bundle(case_id: str, cases_dir: Path) -> CaseBundle` (raises `WorkbenchError(ReasonCode.DEPENDENCY_ERROR, ..., http_status=404)` if missing).
- `def save_case_bundle(bundle: CaseBundle, cases_dir: Path) -> Path`
- `def update_case_oracle(case_id: str, oracle: dict[str, Any], cases_dir: Path, cas: CASStore) -> tuple[CaseBundle, str]`: updates `oracle` & `oracle_sha256` (prefixed), persists `CaseBundle`.

#### `src/parser_repair/core/c3_localizer.py`
- `DivergenceKind = Literal["pipeline_error", "missing_field", "value_divergence", "upstream_setter"]`
- `@dataclass(frozen=True) class LocalizationResult: suspects: list[dict[str, Any]]; hints: list[str]; elapsed_ms: float`
- `def localize_suspects(*, pipeline: dict[str, Any], shown_failing: list[dict[str, Any]], es_read: ESReadClient) -> LocalizationResult`:
  - Calls `es_read.simulate("eval-es", pipeline, docs, verbose=True)`.
  - Ranks top 0–3 processor pointers strictly as `{"rank": 1..3, "pointer": "/processors/i", "divergence_kind": DivergenceKind}` (exact `RepairCase v1` schema!).
  - Detects: (1) `"pipeline_error"` on ES processor error; (2) `"value_divergence"` when a processor writes an expected field with the wrong value/type; (3) `"missing_field"` on the processor targeting the expected field's source without producing it; (4) `"upstream_setter"` when an upstream processor mutates a field read by a failing downstream processor.

#### `src/parser_repair/core/repair_case.py`
- `PRESERVED_METADATA_KEYS: tuple[str, ...] = ("if", "on_failure", "ignore_failure", "tag", "description")`
- `@dataclass(frozen=True) class BuiltRepairCase: repair_case: dict[str, Any]; repair_case_sha256: str; rendered_user_prompt: str; input_tokens: int; max_input_tokens: int; within_budget: bool`
- `def build_and_check_budget(*, job_id: str, bundle: CaseBundle, base_pipeline_body: dict[str, Any], suspects: list[dict[str, Any]], hints: list[str], system_prompt_text: str, llm: LLMAdapter, max_input_tokens: int, schemas: SchemaRegistry, cas: CASStore, config: WorkbenchConfig, attempt_feedback: list[tuple[str, str]] | None = None, attempt_no: int = 1) -> BuiltRepairCase`:
  - Builds `pipeline_excerpt` with `localized=True` + metadata-stripped `editable_body` + `preserved_metadata_keys` for localized pointers, and `localized=False` + `editable_body=None` for neighbor pointers.
  - Strictly excludes `bundle.heldout_lines`, `bundle.old_events`, and `bundle.oracle` (only `bundle.shown_failing`, `bundle.shown_passing`, and integer `heldout_count = len(bundle.heldout_lines)` enter `RepairCase v1`!).
  - Validates against `RepairCase v1`, writes to CAS, renders escaped `<data>` prompt, and calls `llm.tokenize(system_prompt_text + "\n" + rendered_user_prompt)` **BEFORE** any attempt is charged!

#### `src/parser_repair/core/c4_adapter.py`
- `def escape_data_json(obj: Any) -> str`: serializes compact UTF-8 JSON and replaces `"<"` → `"\\u003c"`, `">"` → `"\\u003e"`, `"&"` → `"\\u0026"` across **100% of serialized JSON including `hints`**!
- `def render_user_prompt(repair_case: dict[str, Any], *, attempt_no: int, prior_feedback: list[tuple[str, str]] | None = None) -> str`: emits `<data kind="repair_case">{escaped}</data>\n<data kind="attempt">{escaped}</data>`.
- `def build_c4_request(*, model_profile: dict[str, Any], system_prompt: str, user_prompt: str, schemas: SchemaRegistry, seed: int = 42) -> tuple[dict[str, Any], str]`:
  - Embeds `c4_raw_reply.v1.schema.json` verbatim under `response_format.json_schema.schema` (`name="c4_raw_reply_v1"`, `strict=True`).
  - **Omits** `chat_template_kwargs` and `reasoning_effort` whenever unused (never sets `None`!).
  - Validates against `C4Request v1`; returns `(request_dict, sha256_prefixed(canonical_json_bytes(request_dict)))`.
- `@dataclass(frozen=True) class C4CallOutcome: raw_bytes: bytes; request_digest: str; model_id: str; model_sha256: str; prompt_sha256: str; completion: LLMCompletionResult`
- `def invoke_c4(*, repair_case: dict[str, Any], attempt_no: int, prior_feedback: list[tuple[str, str]] | None, llm: LLMAdapter, schemas: SchemaRegistry, config: WorkbenchConfig, model_profile: dict[str, Any]) -> C4CallOutcome`:
  - Checks `llm.verify_pid_liveness()` (else `WorkbenchError(ReasonCode.DEPENDENCY_ERROR, ..., http_status=503)`).
  - Invokes `llm.chat_completions(req, timeout_s=config.c4_timeout_s, max_read_bytes=65536)`.
  - On timeout: if observed speed `< 0.75 * config.t2_median_tok_s` raises `DEPENDENCY_ERROR`, else `C4_TIMEOUT`.
  - Returns exact **`raw_bytes`** directly for `c5_linter.lint_raw_reply(...)` (never mutates/re-serializes before C5!).

#### `src/parser_repair/core/c5_linter.py`
- `@dataclass(frozen=True) class C5LintResult: ok: bool; proposal: dict[str, Any] | None; proposal_sha256: str | None; candidate_pipelines: dict[str, dict[str, Any]] | None; candidate_sha256: str | None; rejection: dict[str, Any] | None; rejection_sha256: str | None; retry_feedback: list[tuple[str, str]]`
- `def sanitize_unknown_key(key: str) -> str`: returns `f"<unknown:{sha256_hex(key.encode('utf-8'))[:8]}>"`.
- `def lint_raw_reply(raw_bytes: bytes, *, job_id: str, case_id: str, attempt: int, producer: Literal["C4 Proposer", "B1 v1 baseline", "CLI manual"], repairer: Literal["c4", "b1_v1", "manual"], model_id: str | None, request_digest: str | None, base_pipelines: dict[str, dict[str, Any]], schemas: SchemaRegistry, cas: CASStore, created_at: str | None = None) -> C5LintResult`:
  - **Owns Checks #1–#4 on exact `raw_bytes`** (`reply_digest = sha256_prefixed(raw_bytes)`, `reply_bytes = len(raw_bytes)`):
    1. `oversize` (`len(raw_bytes) > 8192`) → finding `path=""`.
    2. `control_character` (raw unescaped `0x00..0x1F` bytes inside JSON strings OR decoded Unicode in `{"Cc", "Cf", "Co", "Cs", "Zl", "Zp"}` except `\t`, `\n`, `\r`) → `path=""` or sanitized path.
    3. `not_json` (UTF-8 decode + strict `json.loads(..., parse_constant=_reject_nan_inf)` + top-level `dict`) → `path=""`.
    4. `wrong_schema_version` (`obj.get("schema_version") != "1.0.0"`, or if `"schema"` present and `!= "PatchProposal v1"`) → `path="/schema_version"`.
  - **Enrichment into `PatchProposal v1`:** Attaches `schema="PatchProposal v1"`, `job_id`, `producer`, `created_at`, `proposal_id="prop-"+sha256_hex(f"{job_id}:{attempt}:{reply_digest}".encode())[:16]`, `case_id`, `provenance={"repairer": repairer, "attempt": attempt, "model_id": model_id if repairer=="c4" else None, "request_digest": request_digest if repairer=="c4" else None}`.
  - **Checks #5–#10 in exact Table B.1 precedence order:**
    5. `script_or_condition`: any `"script"` processor key OR any `"if"` parameter key inside any `op.processor` (checked BEFORE #6/#7!).
    6. `processor_not_allowed`: any processor key not in `allowlist["allowed_processors"]`.
    7. `unknown_key`: any top-level/op/processor parameter outside the closed allowlist (explicitly including `"on_failure"` and `"ignore_failure"`!), emitting sanitized `/<unknown:8hex>` path segments.
    8. `schema_violation`: full `schemas.validate("PatchProposal v1", enriched)` + ASCII field-name regex `^[a-zA-Z0-9_.-]{1,128}$`.
    9. `redos_risk`: all 6 static regex checks (`nested_unbounded_quantifiers`, `adjacent_overlapping_unbounded_quantifiers`, `overlapping_alternation_under_unbounded_quantifier`, `grok_definition_cycle`, `group_nesting_depth_ge_8`, `invalid_regex_syntax`) + plain-literal/single-char-class rule on `kv.field_split`, `kv.value_split`, `split.separator`.
    10. `bad_pointer`: unknown pipeline, pointer failing `^/processors/(0|[1-9][0-9]{0,3})$`, out-of-bounds index (`insert`: `0 <= idx <= len`, `replace`/`delete`: `0 <= idx < len`), duplicate `(pipeline, pointer)`, or multi-op batch on same pipeline containing `insert`/`delete` whose numeric indices are NOT strictly descending.
  - On failure: builds & validates `C5Rejection v1` (max 20 findings, `findings_truncated`), writes to CAS, returns `C5LintResult(ok=False, ..., retry_feedback=[(f["code"], f["path"]) for f in findings])`.
  - On pass (`kind == "abstain"`): writes `PatchProposal v1` to CAS, returns `C5LintResult(ok=True, proposal=..., proposal_sha256=..., candidate_pipelines=None, candidate_sha256=None, ...)`.
  - On pass (`kind == "patch"`): deep-copies `base_pipelines`, applies ops in order, and on **`replace`** re-attaches original inner metadata `orig_proc[orig_type][k]` for every `k in ("if", "on_failure", "ignore_failure", "tag", "description")` onto `new_proc[new_type][k]`. Computes `candidate_sha256 = sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(primary_pipeline)))`, stores `PatchProposal v1` & candidate pipeline in CAS, returns `C5LintResult(ok=True, ...)`.

#### `src/parser_repair/core/c6_c7_gates.py`
- `DYNAMIC_PROBE_CLASSES: tuple[str, ...]` (exact 8 probe classes from `allowlist-1.0.0.json`, each `8,192 B` deterministic string).
- `@dataclass(frozen=True) class GateEvalResult: replay_report: dict[str, Any]; replay_report_sha256: str; gate_report: dict[str, Any]; gate_report_sha256: str; receipt: dict[str, Any] | None; receipt_sha256: str | None; overall_pass: bool; inconclusive: bool; redos_timed_out: bool; rsigma_is_mock: bool; timings_ms: dict[str, float]`
- `def generate_redos_probes(case_failing_line: str = "") -> list[tuple[str, str]]`: returns all 8 `(probe_class, 8192_byte_string)` probes.
- `def run_dynamic_redos_bank(pipeline: dict[str, Any], case_failing_line: str = "", *, timeout_s: float = 1.0) -> tuple[bool, list[str]]`: tests every `gsub.pattern`, `kv.field_split`, `kv.value_split`, `split.separator`, and `grok` pattern via `platform_io.run_regex_with_timeout(..., timeout_s=timeout_s)`.
- `def evaluate_candidate(*, job_id: str, attempt_no: int, method: str, scope: Literal["search_pass", "held_out"], bundle: CaseBundle, proposal: dict[str, Any], proposal_sha256: str, candidate_pipeline: dict[str, Any], candidate_sha256: str, es_read: ESReadClient, rsigma: RSigmaRunner, schemas: SchemaRegistry, cas: CASStore, config: WorkbenchConfig, model_sha256: str | None = None, prompt_sha256: str | None = None, cached_old_outputs: dict[str, dict[str, Any]] | None = None) -> GateEvalResult`:
  - Strictly executes on `eval-es`.
  - If `scope == "search_pass"`: evaluates `shown_failing` ONLY and sets `g2.distinct_heldout_count = 0` (schema-enforced!).
  - If `scope == "held_out"`: evaluates `bundle.heldout_lines`; if `< 3` distinct lines → `g2.status = "Inconclusive"`, `overall_pass = False`, `inconclusive = True`.
  - `G1`: byte-identical comparison against approved baseline outputs on `bundle.old_events` (`old_events_checked >= 1`, `changed_count == 0`).
  - `G2`: exact value + Python JSON-type (`type(a) is type(b)` so `True != 1`!) parity on reference fields (`missing_or_wrong_ref_fields == 0`), `added_critical_fields == 0`, `field_f1 >= 0.95`.
  - `G3`: `{"status": "N/A", "deferred": True, "ocsf_version": "1.9.0", "class_uid": 4001}`.
  - `G4`: `rsigma.evaluate(...)` on held-out/shown outputs (`rsigma_version="0.23.0"`).
  - `G5`: `es_read.simulate_index_mapping(...)` + immediate `es_read.count_index_docs(...)` (`destination_doc_count_post_check == 0` required!).
  - `G6`: static copied-literals / broadened-captures detector + `run_dynamic_redos_bank(...)`. On dynamic timeout: sets **`g6 = {"status": "False", "copied_literals": ..., "broadened_captures": ..., "audit_required": True}`** (ZERO extra keys!), `overall_pass = False`, `redos_timed_out = True`.
  - Validates & writes `ReplayReport v1`, `GateReport v2`, and (if `scope == "held_out"` and `overall_pass`) `EvidenceReceipt v1` (`model_sha256`/`prompt_sha256` non-null iff `method == "c4"` else `None`) to CAS.
- `def run_post_release_replay(*, stream: str, pipeline_id: str, expected_old_events: list[dict[str, Any]], es_read: ESReadClient, schemas: SchemaRegistry, cas: CASStore, job_id: str | None = None) -> tuple[bool, dict[str, Any], str]`: replays `expected_old_events` on `sandbox-es` (`C7`); returns `(all_matched, replay_report, replay_report_sha256)`.

#### `src/parser_repair/core/b1_baseline.py`
- `@dataclass(frozen=True) class B1SearchResult: lint_result: C5LintResult; evaluations_used: int; elapsed_ms: float`
- `def run_b1_search(*, job_id: str, attempt_no: int, bundle: CaseBundle, repair_case: dict[str, Any], base_pipeline_body: dict[str, Any], es_read: ESReadClient, rsigma: RSigmaRunner, schemas: SchemaRegistry, cas: CASStore, config: WorkbenchConfig, max_evals: int = 200, deadline_monotonic: float | None = None) -> B1SearchResult`:
  - Uses ONLY visible `repair_case` inputs (ZERO access to `bundle.heldout_lines` during candidate generation/Tier A/B/C search!).
  - Generates candidate 1–2 edit patches at `C3` suspects: (a) literal prefix/token alternation synthesis (`%ASA-` → `%(?:ASA|FTD)-`); (b) field `rename`; (c) `convert` type repair; (d) `kv` `field_split`/`value_split` repair; (e) `dissect` / `gsub` / `date` / `split` / `set` targeted repairs.
  - **Fast-Fail 3-Tier Search (`search_pass`):**
    - Tier A: `c5_linter.lint_raw_reply(...)` in-process (0 ES calls).
    - Tier B: non-verbose `_simulate` on `<= 5` `shown_failing` lines only.
    - Tier C: pre-cached `G1` + `G4` + `G5` (`scope="search_pass"`, `distinct_heldout_count=0`).
  - Returns first passing candidate (or valid `abstain` proposal with `producer="B1 v1 baseline"`, `repairer="b1_v1"` if exhausted).

#### `src/parser_repair/core/c8_report.py`
- `CSP_HEADER: str = "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src 'none'; connect-src 'none';"`
- `def escape_html_and_bidi(text: str) -> str`: applies `html.escape(text, quote=True)` then replaces all Unicode bidi/format/control chars (`U+202A..U+202E`, `U+2066..U+2069`, `U+200E..U+200F`, categories `Cc`/`Cf` except `\n`/`\t`) with `\uXXXX`.
- `def render_c8_report(*, job_id: str, base_pipeline: dict[str, Any], candidate_pipeline: dict[str, Any], gate_report: dict[str, Any], receipt: dict[str, Any], receipt_sha256: str, adapter_is_mock: bool, rsigma_is_mock: bool, reports_dir: Path) -> tuple[Path, str]`:
  - Explicitly **NEVER accepts or renders** `PatchProposal.explanation` or `abstention_reason.text`!
  - Embeds `<meta http-equiv="Content-Security-Policy" content="...">`, explicit `[LIVE]` / `[MOCKED]` badges, unified canonical JSON diff, `G1–G6` table, and all 9 `EvidenceReceipt v1` SHA-256 digests.
  - Writes UTF-8 HTML to `<reports_dir>/<job_id>.html`; returns `(path, sha256_prefixed(html_bytes))`.
- `def render_baseline_report(*, stream: str, parser_sha256: str, package_version: str, git_commit: str, reports_dir: Path) -> tuple[Path, str]`: writes minimal CSP-hardened baseline HTML at `<reports_dir>/baseline_<parser_sha256[7:15]>.html`, returns `(path, sha256_prefixed(html_bytes))`.
- `def approve_receipt(*, job_id: str, receipt_sha256: str, approver: str, db: Database, cas: CASStore, outbox: OutboxWriter, schemas: SchemaRegistry, config: WorkbenchConfig, current_oracle_sha256: str, current_env_sha256: str, current_bundle_sha256: str, live_base_sha256: str) -> tuple[dict[str, Any], str]`:
  - Re-hashes CAS receipt & HTML report, verifies non-voided, checks locks & `live_base_sha256`. On mismatch/stale: transitions `awaiting_review → superseded` (`receipt_changed` or `receipt_stale`), logs outbox record, raises `WorkbenchError(..., http_status=409)`.
  - On pass: writes `Approval v1 (approval_kind="receipt")` to CAS + `approvals`, transitions `awaiting_review → approved (reason_code=None)`, logs outbox, returns `(approval_doc, approval_sha256)`.
- `def approve_baseline(*, stream: str, parser_pipeline: dict[str, Any], package_version: str, git_commit: str, approver: str, db: Database, cas: CASStore, outbox: OutboxWriter, schemas: SchemaRegistry, config: WorkbenchConfig) -> tuple[dict[str, Any], str, str]`:
  - Strips ES timestamps, stores canonical baseline pipeline `P0` in CAS (`parser_sha256`), generates baseline HTML (`report_sha256`), validates & writes `Approval v1 (approval_kind="baseline")` to CAS + `approvals`, **AND seeds `activations(stream, seq=1, job_id=NULL, action="activate", ok=1, reason_code=NULL, approval_sha256=..., parser_sha256=P0)`** (if stream has 0 activations yet!). Returns `(approval_doc, approval_sha256, parser_sha256)`.
- `def reject_job(*, job_id: str, operator: str, reason: str, db: Database, outbox: OutboxWriter, config: WorkbenchConfig) -> None`: transitions `awaiting_review → rejected (reason_code=None)`, logs outbox.
- `def record_revocation_in_tx(conn: sqlite3.Connection, *, approval_sha256: str, revoked_by: str, reason: str, db: Database, cas: CASStore, outbox: OutboxWriter, schemas: SchemaRegistry, config: WorkbenchConfig, stream: str | None = None, force_refuse_run: bool = False) -> tuple[dict[str, Any], str, bool]`:
  - Shared helper called by BOTH `revoke_approval()` and `c9_release.restore(..., "outcome_alarm")` (zero circular imports!).
  - Checks if `approval_sha256` is the stream's currently active `ok=1` approval (sets `triggered_refuse_run = is_active or force_refuse_run`).
  - Validates & writes `RevocationRecord v1` to CAS + `revocations`; if `triggered_refuse_run`, also appends `step="alarm_raised"` (`reason_code="approval_revoked"`) to `record_outbox`.
- `def revoke_approval(*, approval_sha256: str, revoked_by: str, reason: str, db: Database, cas: CASStore, outbox: OutboxWriter, schemas: SchemaRegistry, config: WorkbenchConfig) -> tuple[dict[str, Any], str, bool]`

#### `src/parser_repair/core/reconcile.py`
- `@dataclass(frozen=True) class ReconcileResult: ok: bool; stream: str; expected_sha256: str | None; live_sha256: str | None; reason_code: ReasonCode | None; detail: str`
- `def check_stream(*, stream: str, pipeline_id: str, es_read: ESReadClient, db: Database, outbox: OutboxWriter, config: WorkbenchConfig, raise_alarm_on_mismatch: bool = True) -> ReconcileResult`:
  - Compares canonical timestamp-stripped `GET` digest from `sandbox-es` against `db.get_latest_active_activation(stream, require_unrevoked=True)`.
  - If latest `ok=1` activation is revoked → returns `ReconcileResult(ok=False, reason_code=ReasonCode.APPROVAL_REVOKED, ...)`.
  - If digest differs → appends `step="alarm_raised"`, `reason_code="unapproved_write"` to `record_outbox` (raising `refuse_run`), returns `ReconcileResult(ok=False, reason_code=ReasonCode.UNAPPROVED_WRITE, ...)`.

#### `src/parser_repair/core/backup.py`
- `@dataclass(frozen=True) class BackupResult: ok: bool; snapshot_dir: Path; manifest_sha256: str | None; file_count: int; reason_code: ReasonCode | None`
- `def create_snapshot(*, db: Database, outbox: OutboxWriter, config: WorkbenchConfig, target_root: Path | None = None, simulate_failure: bool = False) -> BackupResult`:
  - Copies `jobs.sqlite` (via SQLite online `.backup()` API!), `var/cas/`, `var/records/run_records.jsonl`, `var/cases/`, and `configs/*.lock.json` into timestamped immutable snapshot dir, writes `.as_posix()` `MANIFEST.sha256`, re-hashes every copied file to verify integrity.
  - On pass: appends `step="backup_ok"`, `outcome="ok"`, `reason_code=None` to `record_outbox`.
  - On copy/hash failure (or `simulate_failure=True`): appends `step="backup_failed"`, `outcome="failed"`, `reason_code="backup_failed"` to `record_outbox` (causing `get_system_alarm_state()` to raise `refuse_run`!), returns `BackupResult(ok=False, ..., reason_code=ReasonCode.BACKUP_FAILED)`.

---

### 2.4 Layer 3 Modules

#### `src/parser_repair/core/c9_release.py` *(SOLE `sandbox-es` Writer — AST-Enforced)*
- `@dataclass(frozen=True) class ActivationOutcome: ok: bool; stream: str; seq: int; parser_sha256: str; manifest: dict[str, Any]; manifest_sha256: str; reason_code: ReasonCode | None; reinstalled_prior_sha256: str | None = None`
- `def activate_job(*, job_id: str, pipeline_id: str, es_adapter: ESAdapter, es_read: ESReadClient, db: Database, cas: CASStore, outbox: OutboxWriter, schemas: SchemaRegistry, config: WorkbenchConfig, current_oracle_sha256: str, current_env_sha256: str, current_bundle_sha256: str) -> ActivationOutcome`:
  - Acquires `FileLock(config.activation_lock_path)`.
  - Checks `outbox.get_system_alarm_state()` → if `refuse_run`, raises `WorkbenchError(ReasonCode.REFUSE_RUN, ..., http_status=503)`.
  - Inside `BEGIN IMMEDIATE`: validates job `state == "approved"`, approval non-revoked, receipt non-voided, locks current, and live `sandbox-es` digest == `receipt["base_sha256"]` (any breach transitions `approved → superseded` with exact code, 0 ES writes, raises `409`). Claims `activations(action="activate", ok=NULL, reason_code=NULL)`.
  - Executes `es_access.write_pipeline_c9_only(es_adapter, pipeline_id, candidate_pipeline)` → `GET` read-back → strips ES timestamps → compares canonical SHA-256:
    - **Match:** Resolves `activations(ok=1)`, writes `ReleaseManifest v1` to CAS + outbox, transitions `approved → activated (reason_code=None)`. Runs `c6_c7_gates.run_post_release_replay(...)` (if regression detected, raises `outcome_alarm` in outbox!) and `backup.create_snapshot(...)`.
    - **Mismatch / ES Error (`T12b` exact sequence):**
      1. **FIRST** resolves failed `activate` row: `db.resolve_activation(stream, seq, ok=0, reason_code=fail_code)` (releasing `one_inflight_activation`!).
      2. Claims separate `reinstall` row: `db.claim_activation(stream=stream, job_id=job_id, approval_sha256=prior_approval_sha256, parser_sha256=prior_sha256, action="reinstall", reason_code=None)`.
      3. Reinstalls prior approved pipeline via `write_pipeline_c9_only` + `GET` read-back; resolves `reinstall` (`ok=1` on match, else `ok=0` + appends `step="alarm_raised"`, `reason_code="readback_mismatch"`).
      4. Transitions `approved → activation_failed` with **`jobs.reason_code = None`** (recording `fail_code` in `activations.reason_code`, `ReleaseManifest v1.reason_code`, and `RunRecord v1.reason_code`!). Raises `WorkbenchError(fail_code, ..., http_status=503)`.
- `def restore_stream(*, stream: str, pipeline_id: str, reason_code: ReasonCode, operator: str, es_adapter: ESAdapter, es_read: ESReadClient, db: Database, cas: CASStore, outbox: OutboxWriter, schemas: SchemaRegistry, config: WorkbenchConfig) -> ActivationOutcome`:
  - **Permitted even under `refuse_run`**, never rejected as stale, deletes ZERO rows!
  - Acquires `FileLock(config.activation_lock_path)`.
  - Validates `reason_code in RESTORE_TRIGGER_CODES`.
  - If `reason_code == ReasonCode.UNAPPROVED_WRITE`: target = `db.get_latest_active_activation(stream, require_unrevoked=True)`.
  - If `reason_code in (ReasonCode.OUTCOME_ALARM, ReasonCode.APPROVAL_REVOKED)`: inside one `BEGIN IMMEDIATE`, fetches latest `ok=1` activation (`bad_act`), calls `c8_report.record_revocation_in_tx(...)` if not already revoked, then calls **`db.select_monotonic_restore_target(stream, bad_act.parser_sha256)`**. If `None` (exhausted clean targets, e.g., past `P0`), raises `WorkbenchError(ReasonCode.REFUSE_RUN, "No earlier clean unrevoked parser available", http_status=409)`.
  - Claims `activations(action="restore", ok=NULL, reason_code=reason_code.value)`, installs target pipeline via `write_pipeline_c9_only`, verifies `GET` read-back, resolves `ok=1`, writes `ReleaseManifest v1` to CAS + outbox.
- `def ack_alarms(*, stream: str, pipeline_id: str, reason: str, operator: str, es_read: ESReadClient, db: Database, cas: CASStore, outbox: OutboxWriter, config: WorkbenchConfig) -> dict[str, Any]`:
  - Verifies: (1) `outbox.recover_and_verify().ok`; (2) `cas.verify_all(tombstones).ok`; (3) `reconcile.check_stream(..., raise_alarm_on_mismatch=False).ok`; (4) no active revoked approval; (5) latest backup is not `backup_failed`. If ANY check fails, refuses with `WorkbenchError(ReasonCode.REFUSE_RUN, ..., http_status=409)`.
  - Otherwise appends `step="alarm_acked"`, `outcome="ok"`, `reason_code=None` to `record_outbox` and flushes.

#### `src/parser_repair/core/startup_check.py`
- `@dataclass(frozen=True) class StartupCheckResult: ok: bool; refuse_run: bool; recovered_jobs: list[str]; recovered_activations: int; outbox_result: OutboxVerifyResult; cas_result: CASVerifyResult; alarm_state: AlarmState; reconcile_results: list[ReconcileResult]; errors: list[str]`
- `def run_startup_check(*, db: Database, cas: CASStore, outbox: OutboxWriter, es_read: ESReadClient, config: WorkbenchConfig, streams_to_pipelines: dict[str, str] | None = None, recover_orphans: bool = True) -> StartupCheckResult`:
  - Verifies `configs/env.lock.json` & `configs/model.lock.json` readability/hashes; runs `outbox.recover_and_verify()` (on `ok=False`, appends alarm if writable & returns `refuse_run=True`); loads verified `DeletionRecord v1` tombstones; runs `cas.verify_all(tombstoned_digests)`; if `recover_orphans`, transitions any orphaned `jobs.state == "running"` → `failed (interrupted)` and resolves any orphaned `activations(ok=NULL)` → `ok=0 (interrupted)`; runs `reconcile.check_stream` for active streams; computes `outbox.get_system_alarm_state()`.

#### `src/parser_repair/core/evidence_export.py`
- `@dataclass(frozen=True) class ExportResult: zip_path: Path; manifest_sha256: str; file_count: int`
- `def export_job_evidence(*, job_id: str, db: Database, cas: CASStore, outbox: OutboxWriter, config: WorkbenchConfig, output_dir: Path | None = None) -> ExportResult`:
  - Collects all CAS JSON artifacts bound to `job_id` (incident, repair_case, proposal, c5_rejection if any, replay_report, gate_report, receipt, approval, release_manifest), `var/reports/<job_id>.html` (if present), filtered JSONL `run_records` slice + `chain_head.json`.
  - Verifies every CAS object hash before writing; writes `MANIFEST.sha256` with strictly `.as_posix()` paths sorted alphabetically; builds `<exports_dir>/evidence_<job_id>.zip`.
- `def verify_evidence_zip(zip_path: Path) -> tuple[bool, list[str]]`: offline standalone verifier checking every entry against `MANIFEST.sha256`.
- `def delete_expired_artifacts(*, operator: str, retention_policy: str, reason: str, target_items: list[dict[str, str]], db: Database, cas: CASStore, outbox: OutboxWriter, schemas: SchemaRegistry, config: WorkbenchConfig) -> tuple[dict[str, Any], str]`:
  - Validates & writes `DeletionRecord v1` (`job_id=None`, `producer="CLI"`, `.as_posix()` `relative_path`) to CAS, commits `step="deletion_tombstone"` to `record_outbox` + flushes, THEN calls `make_writable_for_cleanup` + `unlink` on each target file!

---

### 2.5 Layer 4 Modules

#### `src/parser_repair/core/worker.py`
- `class RepairWorker`:
  - `__init__(self, *, config: WorkbenchConfig, db: Database, cas: CASStore, outbox: OutboxWriter, schemas: SchemaRegistry, es_adapter: ESAdapter, es_read: ESReadClient, llm: LLMAdapter, rsigma: RSigmaRunner, memory_sampler: Callable[[], MemorySample] | None = None)`
  - `def run_once(self) -> JobRow | None`: acquires `FileLock(config.worker_lock_path)`, checks `refuse_run` (raises `503`), claims next `queued` job via `db.claim_next_job()`, executes full pipeline (`c4`, `b1_v1`, or `manual`), returns final `JobRow`.
  - `def run_job_by_id(self, job_id: str, *, manual_patch_bytes: bytes | None = None) -> JobRow`: runs a specific `queued` job (used by synchronous CLI/API tests & `--manual`).
  - `def re_attempt(self, job_id: str) -> JobRow`: acquires `worker.lock`, checks `job.state == "awaiting_review"` and `count_job_attempts(job_id) < 3` (else raises `WorkbenchError(ReasonCode.ILLEGAL_TRANSITION, "Attempt cap reached", http_status=409)`), atomically voids latest receipt (`void_receipt`) + transitions `awaiting_review → running (reason_code=None)`, and executes attempt `k + 1`.
  - `def run_forever(self, *, poll_interval_s: float = 0.5, max_jobs: int | None = None) -> int`
  - **Enforced Worker Invariants:**
    - `time.monotonic()` `900 s` hard cap (`JOB_BUDGET` → `failed (job_budget)`).
    - 5-second memory watchdog checking `memory_sampler().used_bytes > config.memory_ceiling_bytes` (`MEMORY_CEILING` → `failed (memory_ceiling)`).
    - `c4` loop: pre-charge `/tokenize` check → `failed (case_too_long)` with **0** attempts charged; otherwise charges `attempt_no` BEFORE `I2` call; up to 3 attempts with sanitized `(code, path)` retry feedback from `C5` or `G6` ReDoS; `abstain` → `abstained (reason_code=None)`; `inconclusive` → `failed (inconclusive)`; exhausting 3 attempts without pass → `gates_failed (reason_code=None)`.
    - `manual` flow: charges `attempt_no = 1` (does not consume `c4`'s case cap!), lints raw patch bytes via `c5_linter.lint_raw_reply(..., producer="CLI manual", repairer="manual")`, inserts `proposals`, runs `C6` gates (`held_out`), inserts `receipts`, renders `C8` HTML, transitions `running → awaiting_review (reason_code=None)` (or `gates_failed (reason_code=None)`).

#### `src/parser_repair/core/evaluator.py`
- `@dataclass(frozen=True) class BootstrapCI: point: float; ci_lo: float; ci_hi: float; n_clusters: int; n_cases: int; n_reps: int`
- `@dataclass(frozen=True) class PairedEvalSummary: c4_rate: BootstrapCI; b1_rate: BootstrapCI; paired_gain: BootstrapCI; mde_80: float; verdict: Literal["Positive", "Neutral", "Negative"]; per_case_rows: list[dict[str, Any]]`
- `def cluster_bootstrap_ci(values_by_cluster: dict[str, list[float]], *, n_reps: int = 10000, seed: int = 42) -> BootstrapCI`
- `def compute_mde_80(n_cases: int, baseline_rate: float) -> float`
- `def symmetric_verdict(c4_ci: BootstrapCI, gain_ci: BootstrapCI) -> Literal["Positive", "Neutral", "Negative"]`: `"Positive"` if `c4_ci.ci_lo >= 0.40 and gain_ci.ci_lo > 0`; `"Negative"` if `c4_ci.ci_hi < 0.40`; else `"Neutral"`.
- `def run_paired_benchmark(*, cases_dir: Path, config: WorkbenchConfig, es_adapter: ESAdapter, llm: LLMAdapter, rsigma: RSigmaRunner, output_csv: Path, include_ablations: bool = True) -> PairedEvalSummary`: runs all 16 benchmark cases under `c4`, `b1_v1`, and dev ablations (`c4_no_c3`, `c4_no_retry`), writes `runs.csv` (with projected string column `adapter_mode = "mock"|"live"` and `rsigma_mode = "mock"|"live"` alongside `TTFT`/`ITL`/phase timings/outcomes), and returns `PairedEvalSummary`.

#### `src/parser_repair/api/models.py` & `src/parser_repair/api/app.py`
Full Pydantic v2 DTOs & all 21 routes defined in §4.1–§4.2 below.
- `def create_app(config: WorkbenchConfig | None = None, *, es_adapter: ESAdapter | None = None, llm_adapter: LLMAdapter | None = None, rsigma: RSigmaRunner | None = None) -> FastAPI`

#### `src/parser_repair/cli/main.py`
- `def build_parser() -> argparse.ArgumentParser`
- `def main(argv: list[str] | None = None) -> int`: returns exit code `0` (ok), `1` (runtime/server/dependency error), or `2` (refusal/validation/policy conflict).

---

## §3. Exact `CaseBundle` Local Storage Schema & Directory Layout (`var/` & `configs/`)

### 3.1 `CaseBundle` JSON Schema (`var/cases/<case_id>.json`)

`schema.sql` intentionally stores zero raw log lines or oracles. `c2_store.py` persists each case cleanly in `var/cases/<case_id>.json` (UTF-8), isolating `heldout_lines`, `old_events`, and `oracle` so they NEVER enter `RepairCase v1` or `C4Request v1`:

```json
{
  "schema": "CaseBundle v1",
  "case_id": "case-0123456789abcdef",
  "stream": "cisco-asa",
  "base_pipeline": "logs-cisco_asa.log-default",
  "base_sha256": "sha256:<64hex>",
  "incident_sha256": "sha256:<64hex>",
  "created_at": "2026-11-23T00:00:00Z",
  "index_name": "logs-cisco_asa.log-default",
  "index_mapping": { "properties": { "source": { "properties": { "ip": { "type": "ip" }, "port": { "type": "integer" } } } } },
  "sigma_rules_path": "configs/fixtures/sigma_rules_asa.yml",
  "oracle_sha256": "sha256:<64hex>",
  "oracle": {
    "critical_fields": ["event.code", "source.ip", "source.port", "destination.ip", "destination.port", "network.transport"],
    "expected_by_event_id": { "<64hex_event_id>": { "event": { "code": "302013" }, "source": { "ip": "192.0.2.10", "port": 51234 } } }
  },
  "shown_failing": [
    { "event_id": "<64hex>", "device": "asa-fw-01", "message": "%FTD-6-302013: ...", "expected": { "...": "..." } }
  ],
  "shown_passing": [
    { "event_id": "<64hex>", "device": "asa-fw-01", "message": "%ASA-6-302013: ...", "expected": { "...": "..." } }
  ],
  "heldout_lines": [
    { "event_id": "<64hex>", "device": "asa-fw-02", "message": "%FTD-6-302013: ...", "expected": { "...": "..." } }
  ],
  "old_events": [
    { "event_id": "<64hex>", "device": "asa-fw-01", "message": "%ASA-6-302013: ...", "expected": { "...": "..." } }
  ],
  "seeded_variants_used": false
}
```

### 3.2 Canonical Runtime `var/` Directory Layout

```text
var/
├── jobs.sqlite                 # SQLite WAL database (loaded verbatim from docs/specs/schema.sql)
├── cas/
│   └── <2hex>/<64hex>.bin      # Read-only 0444 content-addressed objects (never overwritten in place!)
├── cases/
│   └── case-<16hex>.json       # Local CaseBundle JSON files (shown/heldout/old/oracle isolated from RepairCase)
├── records/
│   └── run_records.jsonl       # Binary LF-only (\n) hash-chained RunRecord v1 ledger (flushed under outbox.lock)
├── reports/
│   ├── <job_id>.html           # Static deny-all CSP C8 HTML review reports (rationale stripped)
│   └── baseline_<8hex>.html    # Minimal CSP-hardened baseline HTML report hashed into baseline Approval v1
├── locks/
│   ├── worker.lock             # Single active worker exclusive lock (NFR-6)
│   ├── activation.lock         # Serializes C9 activate/restore/reconcile/ack
│   └── outbox.lock             # Serializes record_outbox -> run_records.jsonl flushes across API/worker/CLI
├── secrets/
│   ├── api.token               # Loopback FastAPI bearer token (0600 on POSIX; regular non-symlink file on Windows)
│   └── llm.key                 # Local llama-server bearer key (0600 on POSIX)
├── backups/
│   └── snapshot_<UTC>/         # Versioned backup snapshots with POSIX-path MANIFEST.sha256
└── exports/
    └── evidence_<job_id>.zip   # Self-verifying tamper-evident job evidence archives
```

### 3.3 `configs/` Fixture & Lock File Contracts

- `configs/model.lock.json`: profiles `"qwen38_27b"` (`model_id: "Qwen3.8-27B-Q4_K_M"`, `model_sha256`, `max_input_tokens: 14336`, `max_tokens: 2048`, `chat_template_kwargs: {"enable_thinking": false}`, `reasoning_effort: null` → omitted on wire!) and `"gpt_oss_20b"` (`max_input_tokens: 12288`, `max_tokens: 4096`, `chat_template_kwargs: null` → omitted!, `reasoning_effort: "low"`).
- `configs/env.lock.json`: pinned versions (`python: "3.11.x"`, `pyyaml: "6.0.2"`, `jsonschema: "4.23.0"`, `es_image_ref`, `rsigma_version: "0.23.0"`, `commit_sha` fallback) + `environment_sha256`.
- `configs/c4_system_prompt.txt`: hardened L3 `Boundaries + Proof + DO NOT` system prompt (SHA-256 hashed into `prompt_sha256`).
- `configs/fixtures/`: `asa_base_pipeline.json`, `asa_events_old.jsonl`, `asa_events_ftd_drift.jsonl` (`≥ 8` distinct lines across `≥ 2` devices), `asa_oracle_expected.json`, `asa_index_mapping.json`, `sigma_rules_asa.yml` (**15 real ASA/FTD rules**), and `benchmark_cases/` (**16 JSON cases + `manifest.json`**).

---

## §4. Exact REST API Contract (`127.0.0.1:8000`) & CLI Subcommand Contract

### 4.1 Auth, Loopback Guard & Error Envelope

- **Loopback Guard:** `create_app()` raises `ValueError` at startup if `config.bind_host not in {"127.0.0.1", "localhost", "::1"}`.
- **Authentication:** `GET /health` (and OpenAPI `/docs`, `/openapi.json` on loopback) are unauthenticated. **ALL 20 `/v1/*` routes** require header `Authorization: Bearer <token>`:
  - Missing or malformed `Authorization` header → **`401 Unauthorized`** (`{"reason_code": "dependency_error", "detail": "Missing bearer token", "http_status": 401}`).
  - Token mismatch (checked via `hmac.compare_digest`) → **`403 Forbidden`** (`{"reason_code": "dependency_error", "detail": "Invalid bearer token", "http_status": 403}`).
- **Uniform Error Response (`ErrorResponse`):** Every `WorkbenchError` returns JSON `{"reason_code": err.reason_code.value, "detail": err.detail, "http_status": err.http_status}` with status `err.http_status`. Pydantic validation errors return standard FastAPI **`422 Unprocessable Entity`**.

### 4.2 Exact 21-Route REST Contract (`api/app.py` & `api/models.py`)

| # | Method & Path | Request Pydantic Model | Response Pydantic Model | Exact HTTP Codes |
|---:|---|---|---|---|
| 1 | `GET /health` | — *(Public)* | `HealthResponse(status, adapter_mode, rsigma_mode, sqlite_ok, chain_head_seq, refuse_run, eval_es_ok, sandbox_es_ok, llm_ok)` | `200` (healthy) / `503` (degraded or `refuse_run`) |
| 2 | `GET /v1/status` | — | `StatusResponse(adapter_mode, rsigma_mode, refuse_run, open_alarms, queue_depth, running_job_id, active_streams, chain_head_seq)` | `200`, `401`, `403` |
| 3 | `GET /v1/metrics` | — | `MetricsResponse(total_records, jobs_by_state, ttft_ms_p50, ttft_ms_p95, itl_ms_p50, itl_ms_p95, gate_pass_rate)` | `200`, `401`, `403` |
| 4 | `POST /v1/scan` | `ScanRequest(stream, pipeline_id, events, oracle?, base_pipeline_override?)` | `ScanResponse(case_ids, incident_digests, incidents_count, reason_code?)` | `200`, `401`, `403`, `422`, `503` (`es_error`) |
| 5 | `POST /v1/jobs` | `CreateJobRequest(case_id, stream, method, mode="workflow", manual_patch_json?, run_immediately=False)` | `JobDetailResponse` | `202` (queued) / `201` (if `run_immediately`), `401`, `403`, `404`, `409` (`queue_full`/`session_locked`), `422`, `503` (`refuse_run`) |
| 6 | `GET /v1/jobs` | Query: `state?, case_id?, method?, limit=100` | `JobListResponse(jobs: list[JobSummaryResponse], total: int)` | `200`, `401`, `403` |
| 7 | `GET /v1/jobs/{job_id}` | Path: `job_id` | `JobDetailResponse(job_id, stream, case_id, method, mode, state, reason_code, queued_at, attempts_used, latest_receipt_sha256?, approval_sha256?, report_available, timings_ms?)` | `200`, `401`, `403`, `404` |
| 8 | `POST /v1/jobs/{job_id}/re-attempt` | `ReAttemptRequest(reason?)` | `JobDetailResponse` | `200`, `401`, `403`, `404`, `409` (attempts `>= 3` or wrong state), `503` |
| 9 | `POST /v1/jobs/{job_id}/approve` | `ApproveRequest(receipt_sha256, approver)` | `ApprovalResponse(approval_sha256, job_id, approval_kind, report_sha256, state)` | `200`, `401`, `403`, `404`, `409` (`receipt_changed`/`receipt_stale`), `422` |
| 10 | `POST /v1/jobs/{job_id}/reject` | `RejectRequest(operator, reason)` | `JobDetailResponse` | `200`, `401`, `403`, `404`, `409`, `422` |
| 11 | `POST /v1/jobs/{job_id}/activate` | `ActivateRequest(pipeline_id)` | `ActivationResponse(ok, stream, seq, parser_sha256, manifest_sha256, state, reason_code?, reinstalled_prior_sha256?)` | `200`, `401`, `403`, `404`, `409` (superseded/revoked), `503` (`refuse_run`/`readback_mismatch`/`dependency_error`) |
| 12 | `POST /v1/approvals/baseline` | `BaselineApprovalRequest(stream, parser_pipeline, package_version, git_commit, approver)` | `BaselineApprovalResponse(approval_sha256, parser_sha256, report_sha256, seeded_activation_seq)` | `201`, `401`, `403`, `409` (duplicate baseline), `422` |
| 13 | `POST /v1/restore` | `RestoreRequest(stream, pipeline_id, reason_code, operator)` | `ActivationResponse` | `200`, `401`, `403`, `409` (no clean target), `422`, `503` |
| 14 | `POST /v1/revoke` | `RevokeRequest(approval_sha256, revoked_by, reason)` | `RevokeResponse(revocation_sha256, approval_sha256, triggered_refuse_run)` | `200`, `401`, `403`, `404`, `409`, `422` |
| 15 | `POST /v1/ack` | `AckRequest(stream, pipeline_id, reason, operator)` | `AckResponse(acked, refuse_run, seq)` | `200`, `401`, `403`, `409` (dirty reconcile/backup/chain), `422` |
| 16 | `POST /v1/oracle` | `OracleUpdateRequest(case_id, oracle)` | `OracleUpdateResponse(case_id, oracle_sha256)` | `200`, `401`, `403`, `404`, `422` |
| 17 | `POST /v1/reconcile` | `ReconcileRequest(stream, pipeline_id)` | `ReconcileResponse(ok, stream, expected_sha256, live_sha256, reason_code?, detail)` | `200`, `401`, `403`, `503` |
| 18 | `POST /v1/backup` | `BackupRequest(target_dir?, simulate_failure=False)` | `BackupResponse(ok, snapshot_dir, manifest_sha256?, file_count, reason_code?)` | `201`, `401`, `403`, `503` (`backup_failed`) |
| 19 | `POST /v1/delete-expired` | `DeleteExpiredRequest(operator, retention_policy, reason, target_items)` | `DeleteExpiredResponse(tombstone_sha256, deleted_count)` | `200`, `401`, `403`, `422` |
| 20 | `GET /v1/jobs/{job_id}/report` | Path: `job_id` | Raw HTML (`text/html; charset=utf-8`) + HTTP header `Content-Security-Policy: default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src 'none'; connect-src 'none';` | `200`, `401`, `403`, `404` |
| 21 | `POST /v1/jobs/{job_id}/export-evidence` | Path: `job_id` | `ExportEvidenceResponse(job_id, zip_path, manifest_sha256, file_count)` | `200`, `401`, `403`, `404`, `503` (CAS corruption) |

### 4.3 Exact 1-to-1 CLI Subcommand Contract (`src/parser_repair/cli/main.py`)

Global flags: `--json` (machine-readable JSON stdout), `--version` (prints `parser-repair 1.0.0`), `--var-dir <path>`. If `WORKBENCH_API_URL` is set, dispatches authenticated HTTP requests to loopback `:8000` (with `timeout=10.0`); if unset, executes directly against `core/` + SQLite WAL with zero listening ports (`ADR-030`).

| CLI Subcommand | Arguments | Backing API / Core Operation | Exit Codes |
|---|---|---|---|
| `status` | `[--metrics]` | `GET /v1/status` (+ `/v1/metrics`) | `0` ok · `1` error |
| `scan` | `--stream --pipeline --events <jsonl> [--oracle <json>]` | `POST /v1/scan` / `c1_monitor.scan_batch` | `0` · `1` (`es_error`) · `2` (`no_input`) |
| `submit` | `--case <id> --stream <s> [--method c4\|b1_v1\|manual] [--manual <patch.json>] [--run]` | `POST /v1/jobs` / `db.enqueue_job` (+ `worker.run_job_by_id`) | `0` · `1` · `2` (`queue_full`/`refuse_run`) |
| `jobs` | `[--state] [--case] [--method] [--limit]` | `GET /v1/jobs` | `0` · `1` |
| `job` | `<job_id>` | `GET /v1/jobs/{job_id}` | `0` · `2` (not found) |
| `re-attempt` | `<job_id>` | `POST /v1/jobs/{job_id}/re-attempt` | `0` · `1` · `2` (cap/state conflict) |
| `approve` | `--job <id> --receipt <sha256> --approver <name>` | `POST /v1/jobs/{job_id}/approve` | `0` · `2` (`receipt_changed`/`stale`) |
| `approve-baseline` | `--stream <s> --pipeline-file <json> --package-version <v> --git-commit <sha> --approver <name>` | `POST /v1/approvals/baseline` | `0` · `2` |
| `reject` | `--job <id> --operator <name> --reason <text>` | `POST /v1/jobs/{job_id}/reject` | `0` · `2` |
| `activate` | `--job <id> --pipeline <id>` | `POST /v1/jobs/{job_id}/activate` | `0` · `1` (`readback_mismatch`/`503`) · `2` (`superseded`) |
| `restore` | `--stream <s> --pipeline <id> --reason <unapproved_write\|outcome_alarm\|approval_revoked> --operator <name>` | `POST /v1/restore` | `0` · `1` · `2` (exhausted targets) |
| `revoke` | `--approval <sha256> --by <name> --reason <text>` | `POST /v1/revoke` | `0` · `2` |
| `ack` | `--stream <s> --pipeline <id> --operator <name> --reason <text>` | `POST /v1/ack` | `0` · `2` (dirty state) |
| `oracle` | `--case <id> --file <json>` | `POST /v1/oracle` | `0` · `2` |
| `reconcile` | `--stream <s> --pipeline <id>` | `POST /v1/reconcile` | `0` (clean) · `2` (`unapproved_write`) · `1` (ES err) |
| `backup` | `[--target-dir <dir>]` | `POST /v1/backup` | `0` · `1` (`backup_failed`) |
| `delete-expired` | `--operator <name> --policy <p> --reason <r> --manifest <json>` | `POST /v1/delete-expired` | `0` · `2` |
| `export-evidence` | `<job_id> [--out-dir <dir>]` | `POST /v1/jobs/{job_id}/export-evidence` | `0` · `1` (CAS err) · `2` (missing) |
| `worker` | `[--once] [--poll-s 0.5]` | `RepairWorker.run_once()` / `run_forever()` | `0` · `1` |
| `startup-recover` | `[--stream <s> --pipeline <id>]` | `startup_check.run_startup_check(..., recover_orphans=True)` | `0` (clean) · `2` (`refuse_run`) |

---

## §5. Exact Real-Logic Tier-1 Simulator, 15-Rule Sigma Engine & 16-Case Benchmark Spec

### 5.1 Real-Logic `adapters/es_mock.py` (Zero Fake `return True` Stubs!)

1. **All 10 Allowlisted Processors Executed Authentically:**
   - Dotted field helpers (`_get_dotted(doc, "source.ip")`, `_set_dotted(doc, "source.ip", val)`, `_del_dotted(...)`) operate on nested ECS dicts cleanly.
   - `grok`: expands standard Elastic macros (`SYSLOGTIMESTAMP`, `TIMESTAMP_ISO8601`, `IP`, `IPV4`, `IPV6`, `INT`, `POSINT`, `NUMBER`, `WORD`, `NOTSPACE`, `DATA`, `GREEDYDATA`, `HOSTNAME`, `URIPATH`, `CISCO_TAG`, `BASE10NUM`) plus processor-local `pattern_definitions` (recursive expansion up to depth 8, cycle-checked), converts `%{MACRO:target.field}` (and typed `%{MACRO:target.field:int}`) to Python regex named capture groups, matches first matching pattern in `patterns`, writes captured fields (raising `illegal_argument_exception` if none match unless `ignore_missing`).
   - `dissect`: parses Elastic `%{key}`, `%{+key}`, `%{}`, `%{?skip}` delimiter templates accurately.
   - `kv`: splits `field` by `field_split` and `value_split` (respecting `trim_key`, `trim_value`, `strip_brackets`, `include_keys`, `exclude_keys`, `prefix`, `target_field`).
   - `rename`: moves `field` → `target_field` (honoring `ignore_missing`, `override_target`).
   - `date`: parses ISO-8601, syslog (`MMM dd HH:mm:ss`, `MMM  d HH:mm:ss`, `MMM dd yyyy HH:mm:ss`), and `yyyy-MM-dd HH:mm:ss` into RFC 3339 UTC at `target_field` (default `"@timestamp"`).
   - `convert`: converts `integer`/`long` (`int`), `float`/`double` (`float`), `string` (`str`), `boolean` (`bool`), `ip` (validated via stdlib `ipaddress.ip_address`), `auto` — raising typed ES conversion error on invalid values (e.g., `"not_a_port"` → `integer` fails!).
   - `gsub`: applies `re.sub(pattern, replacement, value)` to string field.
   - `json`: parses JSON string into `target_field` or root (`add_to_root`, `add_to_root_conflict_strategy`).
   - `split`: splits string field by `separator` into list at `target_field` or in-place.
   - `set`: sets `field` to `value` or copies from `copy_from` (honoring `override`, `ignore_empty_value`).
   - Honors inner metadata `if` (safe AST-free subset evaluator for `ctx.<path> != null`, `ctx.<path> == '...'`, `ctx.<path>?.contains('...')`), `ignore_failure`, `tag`, `description`.
2. **Verbose Mode (`?verbose=true`):** Returns `{"docs": [{"processor_results": [{"processor_type": ..., "tag": ..., "status": "executed"|"skipped"|"error", "doc": {"_source": <deep_copy_snapshot>}, "error": ...}, ...], "doc": {"_source": <final>}} ...]}` so `c3_localizer.py` performs genuine step-by-step `value_divergence` / `missing_field` / `pipeline_error` localization!
3. **Destination Mapping & `_count` (`G5`):** `simulate_ingest_index` executes the pipeline AND validates every emitted leaf field against `index_mappings[index]["properties"]` (rejecting invalid `ip`, non-int `integer`/`long`, non-bool `boolean`, non-ISO `date`, or undeclared fields when `dynamic == "strict"`), returning `{"docs": [...], "mapping_errors": [...]}` while keeping `_count` at `0` (unless `set_g5_doc_leak` chaos toggle is enabled for `T12a` testing!).
4. **ES Read-Back Timestamps, RBAC & Chaos Switches:** `put_pipeline` enforces `role == "l15-c9"` (returning HTTP `403` error for `l15-read` / `l15-g5-sim`!), stamps `created_date_millis` & `modified_date_millis` on stored pipelines (so `strip_es_pipeline_timestamps` is exercised on every read-back!), and supports `stopped`, `inject_readback_mismatch`, `set_g5_doc_leak`, and `oob_mutate_pipeline`.

### 5.2 Real 15-Rule ASA/FTD Sigma Corpus (`configs/fixtures/sigma_rules_asa.yml`) & `rsigma_runner.py`

`configs/fixtures/sigma_rules_asa.yml` defines **15 authentic multi-document YAML Sigma rules** evaluated on ECS fields by `core/rsigma_runner.py`:
1. `asa-001-tcp-conn-built` (`event.code: "302013"`, `network.transport: "tcp"`)
2. `asa-002-tcp-conn-teardown` (`event.code: "302014"`)
3. `asa-003-udp-conn-built` (`event.code: "302015"`, `network.transport: "udp"`)
4. `asa-004-acl-deny` (`event.code: "106023"`, `event.action: "deny"`)
5. `asa-005-ssh-auth-failure` (`event.code: "113015"`, `event.outcome: "failure"`)
6. `asa-006-vpn-session-login` (`event.code: "113039"`)
7. `asa-007-nat-translation` (`event.code: "305011"`)
8. `asa-008-ips-threat-drop` (`event.code: "430001"`, `event.action: "drop"`)
9. `asa-009-high-risk-rdp-port` (`destination.port: 3389`, `event.code: "302013"`)
10. `asa-010-high-risk-smb-port` (`destination.port: 445`, `event.code: "302013"`)
11. `asa-011-admin-config-change` (`event.code: "111008"`)
12. `asa-012-port-scan-detected` (`event.code: "733100"`)
13. `asa-013-dns-udp-53-external` (`destination.port: 53`, `network.transport: "udp"`, `not destination.ip|cidr: 10.0.0.0/8`)
14. `asa-014-rfc1918-to-external-ssh` (`destination.port: 22`, `source.ip|cidr: 192.168.0.0/16`)
15. `asa-015-fortinet-transfer-deny` (`event.module: "fortinet"`, `event.action: "deny"`)

Offline matcher supports `detection:` named maps, lists (OR), dict items (AND), modifiers `|contains`, `|startswith`, `|endswith`, `|re`, `|cidr` (`ipaddress.ip_network`), `|all`, and recursive-descent `condition:` parser (`and`, `or`, `not`, `( )`, `1 of <prefix>*`, `all of <prefix>*`, `1 of them`, `all of them`).

### 5.3 Deterministic Scenario `adapters/llm_mock.py`

- `/tokenize`: deterministic subword approximation (`max(1, int(len(text) * tokens_per_char) + text.count("\n"))`) so large `RepairCase` inputs genuinely trigger `case_too_long` (`> 14,336` tokens) pre-charge!
- Scenarios:
  - `"valid_asa_patch"` / `"benchmark_solver"`: inspects the escaped `<data kind="repair_case">` JSON inside the user message and emits a clean, schema-valid `C4RawReply v1` JSON patch fixing the case's exact drift (or clean `abstain` for script-only cases like `case_15_needs_script_abstain`), without ever seeing held-out lines!
  - `"retry_then_valid"`: Attempt 1 emits a forbidden `{"script": ...}` / `{"if": ...}` patch (triggering `C5` `script_or_condition`); Attempt 2 reads sanitized feedback and emits the clean allowlisted patch!
  - `"abstain"`: emits `kind="abstain"`, `code="needs_script"`.
  - `"c5_<code_name>"` (all 10 codes: `oversize`, `control_character`, `not_json`, `wrong_schema_version`, `script_or_condition`, `processor_not_allowed`, `unknown_key`, `schema_violation`, `redos_risk`, `bad_pointer`): emits the exact malformed raw bytes triggering that `C5` code!
  - `"dynamic_redos"`: emits a statically tricky `gsub` pattern that times out the 8-probe `1.0 s` subprocess ReDoS check in `C6`.
  - `"prompt_injection_exfil"`: attempts to echo a canary token in `explanation` / `abstention_reason.text` (proving `C8` stripping and `RunRecord` sanitization block exfiltration!).
  - `"c4_timeout"`: raises timeout at normal speed (`>= 75%` median → `c4_timeout`).
  - `"throttled_timeout"`: raises timeout at `< 75%` median (`dependency_error`).
  - `"down"` / `stopped=True`: raises connection error (`dependency_error` / HTTP `503`).

### 5.4 Exact 16-Case Tier-1 Benchmark Corpus (`configs/fixtures/benchmark_cases/`)

All 16 cases include `≥ 8` distinct failing events (`≥ 3` held-out + `≤ 5` shown across `≥ 2` devices), `≥ 2` approved old events (`G1`), frozen oracle (`G2`), index mapping (`G5`), and Sigma rules (`G4`):

| # | File / Case Slug | Family / Cluster | Drift Kind | Expected `C4` (Mock) | Expected `B1 v1` |
|---:|---|---|---|---|---|
| 1 | `case_01_asa_302013_ftd_prefix.json` | `cisco_asa_conn` | `%ASA-6-302013` → `%FTD-6-302013` prefix drift | Pass (`grok` alternation) | Pass (`Tier B/C` alternation) |
| 2 | `case_02_asa_302014_teardown_prefix.json` | `cisco_asa_conn` | `%ASA-6-302014` → `%FTD-6-302014` teardown prefix | Pass | Pass |
| 3 | `case_03_asa_302015_udp_prefix.json` | `cisco_asa_conn` | `%ASA-6-302015` → `%FTD-6-302015` UDP prefix | Pass | Pass |
| 4 | `case_04_asa_106023_acl_rename.json` | `cisco_asa_acl` | Field rename `asa.action` → `event.action` | Pass (`rename`) | Pass (`rename`) |
| 5 | `case_05_asa_port_convert_int.json` | `cisco_asa_conn` | `destination.port` string → `integer` (`G5` mapping) | Pass (`convert`) | Pass (`convert`) |
| 6 | `case_06_asa_kv_semicolon_drift.json` | `cisco_asa_vpn` | `kv` `field_split` changed `" "` → `";"` | Pass (`kv`) | Pass (`kv`) |
| 7 | `case_07_asa_dissect_delim_shift.json` | `cisco_asa_nat` | `dissect` bracket/space separator drift | Pass (`dissect`) | Pass (`dissect`) |
| 8 | `case_08_asa_silent_value_div.json` | `cisco_asa_acl` | Silent value divergence (`src`/`dst` IP swapped, 0 ES errors!) | Pass (`C3` value divergence) | Fail/Abstain (needs semantic swap) |
| 9 | `case_09_asa_date_format_drift.json` | `cisco_asa_auth` | Timestamp switched syslog → ISO-8601 (`date`) | Pass (`date`) | Fail/Abstain |
| 10 | `case_10_asa_gsub_quote_strip.json` | `cisco_asa_auth` | Extra quotes around `user.name` (`gsub`) | Pass (`gsub`) | Pass (`gsub`) |
| 11 | `case_11_asa_split_tags_drift.json` | `cisco_asa_ips` | Comma-separated threat tags (`split`) | Pass (`split`) | Fail/Abstain |
| 12 | `case_12_asa_json_payload_wrap.json` | `cisco_asa_ips` | JSON metadata field parsing (`json`) | Pass (`json`) | Fail/Abstain |
| 13 | `case_13_asa_set_event_module.json` | `cisco_asa_admin` | Missing `event.outcome` / `set` tag normalization | Pass (`set`) | Pass (`set`) |
| 14 | `case_14_asa_multiop_prefix_and_port.json` | `cisco_asa_conn` | Combined 2-op `%FTD` prefix + `convert` port (descending pointers) | Pass (2-op) | Pass (2-op) |
| 15 | `case_15_asa_needs_script_abstain.json` | `cisco_asa_nat` | Hex checksum computation requiring Painless `script` | Honest `abstain` (`needs_script`) | `abstain` |
| 16 | `case_16_fortinet_transfer_kv.json` | `fortinet_transfer` | **Non-ASA transfer case:** Fortinet FortiGate `kv` + `rename` (`action` → `event.action`, `srcip` → `source.ip`) | Pass (transfer!) | Pass |

---

## §6. Exact Tooling, IaC, Verification & Submission Contract

1. **`tools/tasks.py`** *(pure stdlib)*: CLI subcommands `test`, `check-arch`, `sbom`, `infra-plan`, `chaos`, `figures`, `demo`, `all`. Prints step headers, propagates non-zero exit codes immediately, works identically on Windows 11 PowerShell and macOS/Linux. `Makefile` delegates every target cleanly to `python tools/tasks.py <target>`.
2. **`tools/ast_check.py`**: Implements all 8 rules in §1.2; `--json` outputs `{"ok": bool, "files_checked": int, "violations": [...]}`; exits `0` iff `violations == []`.
3. **`tools/mutate_check.py`** *(Non-Destructive Fast Parallel Mutator)*:
   - **NEVER edits `src/` in-place!** Copies `src/parser_repair/` to an isolated `tempfile.TemporaryDirectory()`, applies single AST mutations (`==`/`!=`, `<`/`<=`, `>`/`>=`, `and`/`or`, `not`, `True`/`False` returns) in the temp copy, prepends `PYTHONPATH=<temp_src>` for each subprocess `pytest -x -q --no-cov <targeted_test_files>` (`timeout=15 s`), parallelized across `min(4, os.cpu_count() or 2)` workers.
   - Targets trusted decision modules (`c5_linter.py`, `c6_c7_gates.py`, `c8_report.py`, `c9_release.py`, `db.py`, `reconcile.py`, `outbox.py`) with curated high-value decision mutations (`30–60` mutants completing in **`< 30 s`**).
   - Writes `artifacts/mutation_report.json` (`{"total_mutants", "killed", "survived", "timeout", "kill_rate", "elapsed_s", "mutants": [...]}`) and exits `0` iff `kill_rate >= --min-kill` (default `0.85`).
4. **`tools/lints.py`** (`#22 Architecture Linter`): verifies `docs/specs/` 16-file integrity, `allowlist-1.0.0.json` 10-processor parity with `c4_raw_reply.v1` and `patch_proposal.v1`, 30-code parity between `errors.py` and `run_record.v1.schema.json`, 11-state parity between `errors.py` and `schema.sql`, and zero raw `<tag>` HTML tokens in any Mermaid block under `docs/`.
5. **`tools/sbom_and_audit.py`**: Generates a spec-compliant **CycloneDX 1.5 JSON SBOM** (`bomFormat: "CycloneDX"`, `specVersion: "1.5"`, `metadata.component`, `components[]` with `name`, `version`, `purl`, `licenses`, and wheel `RECORD` SHA-256 hashes via stdlib `importlib.metadata`, delegating to `cyclonedx-py` if installed) at `artifacts/sbom.cdx.json`, plus dependency/security policy audit at `artifacts/dep_audit.json` (delegating to `pip-audit` if installed, else explicit offline pin/license/banned-package audit).
6. **`tools/validate_iac.py`**: Statically audits `infra/terraform/{versions,variables,main,outputs}.tf`, `compose.yaml`, and `Dockerfile` (running `terraform validate` too if `terraform` binary exists), asserting: `kreuzwerker/docker` only (0 AWS/GCP/Azure providers), `network_mode = "none"` on `eval-es` and `sandbox-es`, `memory = 3072`, `tmpfs /run/cm4` (`mode = 448`), loopback-only host port bindings (`127.0.0.1`), `python:3.11-slim`, `--no-cache-dir`, non-root `USER`, and `HEALTHCHECK`. Writes `artifacts/iac_audit.json`.
7. **`tools/verify_submission.py`**: 1-command stdlib verifier (`--strict`, `--build-zip artifacts/validation-artifacts.zip`):
   - Verifies all 16 immutable `docs/specs/*` files match expected SHA-256 checksums (`0` edits!).
   - Runs `ast_check.py`, `lints.py`, `validate_iac.py`, validates `artifacts/sbom.cdx.json`, `artifacts/mutation_report.json` (`kill_rate >= 0.85`), `artifacts/chaos_report.json` (`6/6` passed), `artifacts/runs.csv`, `artifacts/figures/fig1..fig4.{pdf,png}`, and `artifacts/tables/eval_summary.{md,tex}`.
   - **Never crashes on absent historical `validation/T1..T3` directory** (records `historical_windows_spikes_ref: "ARCHITECTURE_FIXED.md Appendix C.2"` honestly).
   - Builds `artifacts/validation-artifacts.zip` with POSIX-path `MANIFEST.sha256` and verifies all zip hashes.
8. **`scripts/chaos_break_test.py`**: Executes all 6 Lecture 9 Chaos scenarios from `IMPLEMENTATION_PLAN.md` §4.2, supports `--output artifacts/chaos_report.json` and `--live-narration`, exits `0` iff `6/6` pass.
9. **`scripts/run_benchmark.py`**: Runs `core/evaluator.py` across all 16 cases in `configs/fixtures/benchmark_cases/` (`--mode mock|live --out artifacts/runs.csv --summary artifacts/eval_summary.json`).
10. **`scripts/make_figures.py`**: Dual-backend vector figure generator (`plotnine`+`mizani` if installed, else **native vector PDF via `reportlab` + 300-DPI PNG via `fitz`**), Okabe-Ito palette, 10k cluster-bootstrap CIs, automatic `[TIER 1 SANDBOX BENCHMARK — MOCKED ADAPTERS]` watermark whenever `adapter_mode == "mock"`, plus `pandas.to_markdown()` and `to_latex()` tables in `artifacts/tables/`.
11. **`scripts/run_live_demo.py`**: 1-click turnkey demo runner (`--headless` for CI or interactive with Chrome opening `C8` HTML) that boots real loopback `uvicorn` `FastAPI :8000` in a background thread/subprocess, demonstrates `GET /health` + `401` vs `200`, runs Cisco ASA `%FTD-6-302013` `scan → submit (retry_then_valid) → C8 HTML → approve → activate`, runs all 6 Chaos drills (`P2 → P1 → P0 → []`), exports `evidence_<job_id>.zip`, and verifies it cleanly.
12. **`infra/terraform/*.tf`, `compose.yaml`, `Dockerfile`, `.github/workflows/ci.yml`**: Exact hardened local IaC & CI configs matching `IMPLEMENTATION_PLAN.md` §2.3B–C and passing `tools/validate_iac.py` with 0 violations.

---

## §7. Parallel Swarm File-Ownership Matrix for Stage B (6 Disjoint Coding Workers)

No two coding workers may EVER edit or create the same file. Every worker builds directly against §1–§6 above and runs its own test slice before reporting `@coordinator [done]`.

| Worker | Branch | EXCLUSIVE Owned Files (Create / Edit ONLY These) | MUST NOT Touch | Local Verification Gate |
|---|---|---|---|---|
| **`w1-foundation-storage`** | `feature/foundation-storage` | `pyproject.toml`, `requirements.lock`, `.gitignore`, `.env.template`, `AGENTS.md`, `.pre-commit-config.yaml`, `src/parser_repair/__init__.py`, `src/parser_repair/errors.py`, `src/parser_repair/config.py`, `src/parser_repair/core/__init__.py`, `src/parser_repair/core/platform_io.py`, `src/parser_repair/core/schemas.py`, `src/parser_repair/core/db.py`, `src/parser_repair/core/cas.py`, `src/parser_repair/core/outbox.py`, `tests/__init__.py`, `tests/conftest.py`, `tests/contract/test_schema_sql_89.py`, `tests/contract/test_json_schemas_36.py`, `tests/unit/test_storage_spine.py` | `docs/*`, `configs/*`, `infra/*`, `tools/*`, `scripts/*`, `adapters/*`, `api/*`, `cli/*`, `core/c*.py`, `core/b1*.py`, `core/es_access.py`, `core/rsigma*.py`, `core/repair_case.py`, `core/reconcile.py`, `core/startup_check.py`, `core/backup.py`, `core/evidence_export.py`, `core/worker.py`, `core/evaluator.py` | `pip install --no-build-isolation --no-deps -e . && pytest tests/contract/ tests/unit/test_storage_spine.py -q` |
| **`w2-adapters-fixtures`** | `feature/adapters-fixtures` | `src/parser_repair/adapters/__init__.py`, `src/parser_repair/adapters/base.py`, `src/parser_repair/adapters/es_mock.py`, `src/parser_repair/adapters/es_docker.py`, `src/parser_repair/adapters/llm_mock.py`, `src/parser_repair/adapters/llm_http.py`, `src/parser_repair/core/es_access.py`, `src/parser_repair/core/rsigma_runner.py`, `configs/model.lock.json`, `configs/env.lock.json`, `configs/c4_system_prompt.txt`, `configs/ops/pf.conf`, `configs/fixtures/*` (including `sigma_rules_asa.yml` & `benchmark_cases/*`), `tests/unit/test_adapters.py`, `tests/unit/test_rsigma_runner.py`, `tests/integration/test_es_access.py` | Everything owned by `w1`, `w3`, `w4`, `w5`, `w6`, and `docs/*` | `pytest tests/unit/test_adapters.py tests/unit/test_rsigma_runner.py tests/integration/test_es_access.py -q` |
| **`w3-pipeline-c1-c5`** | `feature/pipeline-c1-c5` | `src/parser_repair/core/c1_monitor.py`, `src/parser_repair/core/c2_store.py`, `src/parser_repair/core/c3_localizer.py`, `src/parser_repair/core/repair_case.py`, `src/parser_repair/core/c4_adapter.py`, `src/parser_repair/core/c5_linter.py`, `tests/unit/test_c1_c3_repair_case.py`, `tests/unit/test_c4_c5.py`, `tests/adversarial/test_prompt_injections.py` | Everything owned by `w1`, `w2`, `w4`, `w5`, `w6`, and `docs/*` | `pytest tests/unit/test_c1_c3_repair_case.py tests/unit/test_c4_c5.py tests/adversarial/test_prompt_injections.py -q` |
| **`w4-gates-b1-eval`** | `feature/gates-b1-evaluator` | `src/parser_repair/core/c6_c7_gates.py`, `src/parser_repair/core/b1_baseline.py`, `src/parser_repair/core/evaluator.py`, `tests/unit/test_gates_c6_c7.py`, `tests/unit/test_b1_evaluator.py`, `tests/adversarial/test_redos_bank.py`, `tests/adversarial/test_unsafe_controls.py`, `tests/adversarial/test_t11_canary_harness.py` | Everything owned by `w1`, `w2`, `w3`, `w5`, `w6`, and `docs/*` | `pytest tests/unit/test_gates_c6_c7.py tests/unit/test_b1_evaluator.py tests/adversarial/test_redos_bank.py tests/adversarial/test_unsafe_controls.py tests/adversarial/test_t11_canary_harness.py -q` |
| **`w5-release-api-cli`** | `feature/release-api-cli` | `src/parser_repair/core/c8_report.py`, `src/parser_repair/core/c9_release.py`, `src/parser_repair/core/reconcile.py`, `src/parser_repair/core/startup_check.py`, `src/parser_repair/core/backup.py`, `src/parser_repair/core/evidence_export.py`, `src/parser_repair/core/worker.py`, `src/parser_repair/api/__init__.py`, `src/parser_repair/api/models.py`, `src/parser_repair/api/app.py`, `src/parser_repair/cli/__init__.py`, `src/parser_repair/cli/main.py`, `tests/unit/test_c8_c9_ops.py`, `tests/integration/test_outbox_crash_t7.py`, `tests/integration/test_reconcile_t6.py`, `tests/integration/test_api_fastapi.py`, `tests/e2e/test_e2e_asa_lifecycle.py` | Everything owned by `w1`, `w2`, `w3`, `w4`, `w6`, and `docs/*` | `pytest tests/unit/test_c8_c9_ops.py tests/integration/test_outbox_crash_t7.py tests/integration/test_reconcile_t6.py tests/integration/test_api_fastapi.py tests/e2e/test_e2e_asa_lifecycle.py -q` |
| **`w6-iac-tools-scripts`** | `feature/iac-tools-scripts` | `infra/terraform/versions.tf`, `infra/terraform/variables.tf`, `infra/terraform/main.tf`, `infra/terraform/outputs.tf`, `Dockerfile`, `compose.yaml`, `Makefile`, `.github/workflows/ci.yml`, `tools/tasks.py`, `tools/ast_check.py`, `tools/mutate_check.py`, `tools/lints.py`, `tools/sbom_and_audit.py`, `tools/validate_iac.py`, `tools/verify_submission.py`, `scripts/chaos_break_test.py`, `scripts/run_benchmark.py`, `scripts/make_figures.py`, `scripts/run_live_demo.py`, `tests/chaos/test_chaos_fault_injection.py`, `tests/unit/test_tools_and_iac.py` | Everything owned by `w1`, `w2`, `w3`, `w4`, `w5`, and `docs/*` | `pytest tests/chaos/ tests/unit/test_tools_and_iac.py -q && python tools/tasks.py check-arch && python tools/tasks.py infra-plan` |

### Stage B → Stage C Integration Handoff Order
1. **Wave B1 (Immediate Parallel Launch):** `w1-foundation-storage` initializes Git (`git init -b main`) and lands Layer 0–1 + `pyproject.toml`; simultaneously `w2-adapters-fixtures`, `w3-pipeline-c1-c5`, `w4-gates-b1-eval`, `w5-release-api-cli`, and `w6-iac-tools-scripts` author their disjoint files strictly against §2–§6 contracts (running full cross-module tests once `w1` + `w2` land!).
2. **Wave B2 (Full Verification Gate):** Run `python tools/tasks.py all` (verifying `ruff`, `mypy`, `ast_check`, `lints`, `mutate_check >= 85%`, `pytest --cov >= 85%`, `validate_iac`, `chaos 6/6`, 16-case `runs.csv` + vector `fig1`–`fig4`, CycloneDX 1.5 SBOM, and `verify_submission.py`).
3. **Stage C (`w-docs-report`):** Exclusively writes `README.md`, `README_FOR_GRADER.md`, `docs/figures/implemented_architecture.mmd`, `docs/TRACEABILITY_MATRIX.md`, `docs/AI_CONTRIBUTION_DECLARATION.md`, `docs/DEMO_SCRIPT.md`, `docs/IMPLEMENTATION_REPORT.md`, and renders polished 10–14 pp. **`docs/IMPLEMENTATION_REPORT.pdf`** via Playwright + Chrome 158 embedding real `fig1`–`fig4` and code-generated `pandas` tables.


---

## §8. v1.1 Addendum — Tier A/B/C Hardening & Live-GPU Extensions (Post-Audit)

1. **40-Module `ADR-020` DAG Additions (Verified by `tools/ast_check.py`):**
   - **Layer 0, rank 4 — `src/parser_repair/core/grok_mapping.py`:** Single canonical ReDoS-safe 43-macro `STANDARD_GROK_MACROS` table, bounded recursive Grok expander, shared ES mapping validator (`validate_mapping_types`), `flatten_leaf_fields`, `infer_dissect_pattern`, and `load_env_sha256` (eliminating all 3 duplicate macro tables and 13 drifted macro definitions across `c5_linter`, `c6_c7_gates`, `es_mock`, and `b1_baseline`).
   - **Layer 4, rank 0 — `src/parser_repair/core/control_plane.py`:** Pure-Python control-plane projection, scan-to-`CaseBundle` materialization, `sigma_rules_path` containment guard (`422` on traversal/UNC/symlinks/outside-`configs_dir`), and multi-stream `resolve_ack_stream_map` shared by `api/app.py` and `cli/main.py` with zero `fastapi`/`pydantic` imports (`ADR-005`).
2. **Live External Wire-Contract Parity (`es_docker.py`, `rsigma_runner.py`, `llm_http.py`):**
   - `DockerESAdapter.simulate_ingest_index` uses ES 9.x `pipeline_substitutions` payload, implements `get_index_mapping()`, and fails closed on TLS unless `ca_cert_path` is provided or `allow_insecure_tls=True` is explicitly opted in.
   - `RSigmaRunner` invokes `rsigma engine eval --output-format ndjson -e @<file>` and parses nested `header`/`event` NDJSON payloads alongside the offline 15-rule YAML engine.
   - `HttpLLMAdapter` supports LM Studio `/tokenize` 404/405 fallback (local HF tokenizer or byte estimator), `/health` fallback to `/v1/models`, `list_models()`, `model_name`/`disable_thinking` 400-retry, and real SSE `profile_streaming_call()` returning `StreamingProfile` (`ttft_ms`, `itl_ms_mean/p50/p95`, `decode_tok_s`).
3. **Security, State-Machine & Control-Plane Hardening:**
   - Multi-stream fail-closed `ack_alarms` verifies every active stream from `db.list_active_streams()`; `restore_stream` pre-loads CAS before `claim_activation(ok=NULL)`; `activate_job` post-release C7 guard preserves `backup_failed` alarm state; `worker.re_attempt()` rejects `method == "manual"` with `409 ILLEGAL_TRANSITION` before voiding receipts; FastAPI `lifespan` executes `run_startup_check()`; `GET /health` exposes `api_token_ok` (`503` if missing); `POST /v1/jobs/{job_id}/re-attempt` supports async `202` (`run_immediately=False`); `Host: testserver` restricted to mock/explicit env; CLI adds `--http-timeout`.
4. **Statistical Rigor (`ADR-033`), 50-Mutant Gate & Tier-2 Live-GPU / Operational Scripts:**
   - `core/evaluator.py` enforces `require_min_cases=30` (`verdict="Inconclusive"` with separate `directional_smoke_verdict` when `n < 30`), adds exact two-sided McNemar `p`-value and cluster sign-test `p`-value, persists 10,000-rep bootstrap CIs for all 4 arms, reports `mde_80_reachable`, and separates `g6_rejected` from `human_audit_rejected: None`.
   - `tools/mutate_check.py` enforces `45 s` timeout, zero timeout-as-kill masking, and **50 curated mutants across 19 modules** (`50/50 = 100.0%` true assertion kills).
   - `configs/fixtures/benchmark_cases_extended/case_17..case_32.json` expands the multi-vendor corpus to **`n = 32 >= 30`** across `14` clusters (Cisco ASA/FTD, Fortinet, Palo Alto PAN-OS, OpenSSH, Check Point).
   - Added `scripts/run_t2_live_gpu.py` (real streaming `T2`, `NFR-11` Bundle Gate, `n = 32` live-GPU evaluation + `fig5`/`fig6`), `scripts/startup_mac.sh` (Component #17), `scripts/tag_release.py` (Component #21), and `docs/VIVA_CODE_WALKTHROUGH.md`.

---

## §9. `v1.2` Implementation Parity Addendum

All 16 immutable upstream contracts in `docs/specs/*` remain byte-identical; the following verified `v1.2` engineering improvements supersede earlier `v1.0`/`v1.1` implementation notes where applicable:

1. **`EVAL -> WRK` Layer-4 Unification (`core/evaluator.py`, `core/worker.py`):** `run_paired_benchmark()` delegates every benchmark arm (`c4`, `b1_v1`, `c4_no_c3`, `c4_no_retry`) directly through `RepairWorker.run_benchmark_arm_job()`, eliminating duplicated evaluator execution logic while preserving per-arm ablation switches and transactional SQLite outbox persistence.
2. **Win32 Kernel Locking & Typed Win64 RSS (`core/platform_io.py`):** `FileLock` uses Win32 `kernel32.LockFileEx` / `UnlockFileEx` via `ctypes` (kernel-blocked waiting with zero UCRT 1-second polling cliff and zero pre-lock write races, alongside POSIX `fcntl.flock`). `sample_process_rss_bytes()` uses explicitly typed Win64 `GetCurrentProcess` + `psapi.GetProcessMemoryInfo` (`WorkingSetSize`) on Windows, `/proc/self/status` `VmRSS:` on Linux, and `ps -o rss=` on macOS.
3. **Async `_MemoryWatchdog` with Cooperative Mid-Flight Preemption (`core/worker.py`, `core/b1_baseline.py`, `core/c4_adapter.py`, `adapters/llm_http.py`):** Background 5-second `_MemoryWatchdog` latches an abort `threading.Event` immediately on memory-ceiling breach and wires cooperative mid-flight preemption into `run_b1_search(..., cancel_check=...)` and `HttpLLMAdapter.chat_completions(..., cancel_event=...)` (forwarded through `c4_adapter`), aborting cleanly with `ReasonCode.MEMORY_CEILING` (`503`) and zero leaked threads.
4. **Compose HTTP Mock-LLM Wiring & Transitive Constraints Pinning (`compose.yaml`, `Dockerfile`, `requirements-transitive.lock`):** `compose.yaml` wires `WORKBENCH_USE_HTTP_MOCK_LLM` so `workbench-api` routes live HTTP requests to the non-root `mock-llm` container over the internal Compose bridge; `Dockerfile` copies `requirements-transitive.lock` into the builder stage and installs via `/opt/venv/bin/pip install --no-cache-dir -r requirements-api.lock -c requirements-transitive.lock` (verified conflict-free via `pip install --dry-run`) before stripping build-only tools.
5. **Code-Quality, `100`-Mutant All-Module Gate & `8`-Drill OS Hard-Kill Chaos (`pyproject.toml`, `tools/mutate_check.py`, `scripts/chaos_break_test.py`):**
   - Static hygiene enforces `E501` (`<= 100` chars), `C901 <= 20`, `100%` function docstring coverage, and modular functions (`<= 145` LOC) across `src/parser_repair/` while maintaining `0` `tools/ast_check.py` violations.
   - `tools/mutate_check.py` enforces a **`100 / 100`** non-destructive parallel AST mutation gate with **`>= 2` distinct semantic mutants on every one of all `34 / 34`** functional non-init modules (`0` survived, `0` timed_out, `src_modified_in_place=False`).
   - `scripts/chaos_break_test.py` expands from `6` to **`8 / 8` automated chaos drills** by adding real OS subprocess hard-kill (`proc.kill()` = Win32 `TerminateProcess` / POSIX `SIGKILL`) drills **C7** (mid-SQLite `BEGIN IMMEDIATE` write + OS auto-release of `worker.lock` & fresh-worker recovery) and **C8** (mid-CAS `.tmp_*.bin` staging write + fail-closed read isolation, orphan cleanup, and atomic `0o444` SHA-256 publish).
