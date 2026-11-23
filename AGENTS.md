# AGENTS.md — Repository Engineering & Safety Harness (`parser-repair`)

This file codifies binding architectural, security, and verification invariants for all human and AI contributors working in this repository (`MAAI-7102-002`).

## 1. Immutable Upstream Contracts (`docs/specs/`)

NEVER edit, reformat, or overwrite any of the 16 files under `docs/specs/` (`schema.sql`, `allowlist-1.0.0.json`, and all 14 Draft 2020-12 `.schema.json` files) or the upstream design baselines (`docs/PROPOSAL_FIXED.md`, `docs/ARCHITECTURE_FIXED.md`, `docs/CHANGE_LOG_AND_REDTEAM_REPORT.md`). Runtime code loads `docs/specs/*` directly from disk.

## 2. Strict 5-Layer `ADR-020` Import DAG & Boundary Rules

All internal imports under `src/parser_repair/` MUST point strictly downward (`Layer N -> Layer 0..N-1`) with zero circular imports (enforced by `tools/ast_check.py`):

- **Layer 0:** `__init__` -> `errors` -> `config` -> `core.platform_io` -> `core.grok_mapping` -> `core.schemas` -> `adapters.base`
- **Layer 1:** `core.db`, `core.cas`, `core.outbox` (may import `core.db` only), `core.es_access`, `core.rsigma_runner`, `adapters.{es_mock,es_docker,llm_mock,llm_http}`
- **Layer 2:** `core.{c1_monitor,c2_store,c3_localizer,repair_case,c4_adapter,c5_linter,c6_c7_gates,b1_baseline,c8_report,reconcile,backup}` (zero `sandbox-es` writes; `c8_report` never imports `c9_release`)
- **Layer 3:** `core.{c9_release,startup_check,evidence_export}` (no Layer-3 -> Layer-3 imports)
- **Layer 4:** `core.{control_plane,worker,evaluator}`, `api.{models,app}`, `cli.main`

### Hard AST Security & Purity Invariants

1. **Sole `C9` Write Chokepoint (`ADR-020`):** `write_pipeline_c9_only`, `ROLE_C9`, and the literal `"l15-c9"` may appear ONLY in `core/es_access.py`, `core/c9_release.py`, `adapters/es_mock.py`, and `adapters/es_docker.py`. Calling `.put_pipeline(` is permitted ONLY in `core/es_access.py` and `adapters/`.
2. **Zero Unsafe Deserialization or Code Execution:** Never import `pickle`, `_pickle`, `cPickle`, `joblib`, `marshal`, `shelve`, or `dill`; never call `eval(`, `exec(`, `compile(` (except `re.compile`), `__import__(`, or `yaml.load(` (always use `yaml.safe_load`).
3. **Zero `shell=True`:** Never pass `shell=True` to any `subprocess.*` call.
4. **Lean Trusted Core (`ADR-005`):** Never import `fastapi`, `starlette`, `uvicorn`, `pydantic`, `pandas`, `plotnine`, `matplotlib`, `reportlab`, `fitz`, or `playwright` inside `src/parser_repair/core/`.
5. **Centralized SQLite & Outbox:** Only `core/db.py` may call `sqlite3.connect` (always `isolation_level=None` + all 4 PRAGMAs + `BEGIN IMMEDIATE`); only `core/outbox.py` may write `run_records.jsonl` (strictly binary LF-only mode).

## 3. Closed Registries & Privacy/Isolation Rules (`ADR-025`)

- **11 Job States** (`JobState`) and **30 Closed Reason Codes** (`ReasonCode`) must remain in exact 1-to-1 parity with `docs/specs/schema.sql` and `docs/specs/schemas/run_record.v1.schema.json`.
- `jobs.reason_code` MUST be `NULL` for every state except `failed` (7 allowed codes) and `superseded` (3 allowed codes).
- **Zero Leakage:** Never include raw log lines, held-out lines, oracles, untrusted LLM explanations, or secrets in `RunRecord v1`, `C5Rejection v1`, `WorkbenchError.detail`, or `C8` HTML reports.
- **Honest Labeling:** Mock/simulated adapters MUST stamp `adapter_is_mock=True` / `rsigma_is_mock=True` in `RunRecord v1.metrics` and display explicit `[MOCKED]` banners in `C8` HTML, `/health`, `runs.csv`, and charts.
- **Cross-Platform I/O:** Use `core/platform_io.py` for file locking (`fcntl` on POSIX vs Win32 `kernel32.LockFileEx` on Windows), `durable_fsync`, lock-free `os.link` `0o444` CAS handling (check `dst.exists()`, `chmod` after publish), POSIX-only `0o600` secret checks, and `.as_posix()` manifest paths.

## 4. Verification & Git Hygiene

- Use Conventional Commits (`feat(...):`, `fix(...):`, `test(...):`, `chore:`) and non-destructive `git revert`. Never commit secrets, `var/`, or `.env`.
- Before finishing any change, verify:
  - `ruff check src/parser_repair tests/`
  - `mypy src/parser_repair`
  - `python tools/ast_check.py`
  - `pytest`
