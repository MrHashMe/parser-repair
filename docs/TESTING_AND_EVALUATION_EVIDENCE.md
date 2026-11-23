# Testing, Verification & Evaluation Evidence (`MAAI-7102-002`)

**Project:** `parser-repair` (`v1.0.0`) · **Student:** Ahmed Mohamed Alhashmi (`26021248`) · **Instructor:** Professor Manzoor  
**Repository Baseline:** `HEAD = 96c5cf1` (`36` atomic Conventional Commits `b4fb191..96c5cf1`)  
**Source Artifacts:**
- **Tier-1 Offline Core:** [`artifacts/pytest.xml`](../artifacts/pytest.xml), [`artifacts/coverage.xml`](../artifacts/coverage.xml), [`artifacts/mutation_report.json`](../artifacts/mutation_report.json), [`artifacts/chaos_report.json`](../artifacts/chaos_report.json), [`artifacts/eval_summary.json`](../artifacts/eval_summary.json), [`artifacts/runs.csv`](../artifacts/runs.csv), [`artifacts/tables/eval_summary.md`](../artifacts/tables/eval_summary.md), [`artifacts/iac_audit.json`](../artifacts/iac_audit.json), [`artifacts/dep_audit.json`](../artifacts/dep_audit.json), [`artifacts/sbom.cdx.json`](../artifacts/sbom.cdx.json), [`artifacts/verification_report.json`](../artifacts/verification_report.json), [`artifacts/archive_summary.json`](../artifacts/archive_summary.json)
- **Tier-2 Local Live-GPU (`RTX 5090`):** [`artifacts/t2_live_gpu_profile.json`](../artifacts/t2_live_gpu_profile.json), [`artifacts/nfr11_bundle_gate.json`](../artifacts/nfr11_bundle_gate.json), [`artifacts/eval_summary_live_gpu.json`](../artifacts/eval_summary_live_gpu.json), [`artifacts/runs_live_gpu.csv`](../artifacts/runs_live_gpu.csv), [`artifacts/tables/eval_summary_live_gpu.md`](../artifacts/tables/eval_summary_live_gpu.md), [`artifacts/figures/fig5_live_gpu_eval.png`](../artifacts/figures/fig5_live_gpu_eval.png), [`artifacts/figures/fig6_live_gpu_perf.png`](../artifacts/figures/fig6_live_gpu_perf.png)

> **Multi-Tier Honesty Banner:** **`[TIER 1 SANDBOX + TIER 2 LOCAL LIVE-GPU RTX 5090; LIVE MAC M5 MAX PENDING]`**  
> Every figure, percentage, SHA-256 digest, and timing below is read verbatim from the machine-generated JSON/XML/CSV artifacts frozen at `HEAD = 96c5cf1` (zero invented numbers). Tier-1 offline verification uses real-logic deterministic offline adapters (`MockESAdapter`, `MockLLMAdapter`, offline 15-rule `RSigmaRunner`) with `adapter_is_mock=True` and `rsigma_is_mock=True`. Section 7 reports **real local GPU LLM execution** (`NVIDIA GeForce RTX 5090 32 GB`, `qwen2.5-coder-7b-instruct Q4_K_M`, `llm_is_mock=False`, `es_is_mock=True`, `rsigma_is_mock=True`, clean checkout `a7ca2ba`). Live Apple Silicon MacBook Pro M5 Max runs remain explicitly unexecuted in §11 as **`[PENDING MAC EXECUTION]`**.

---

## 1. Automated Test Pyramid (`584 / 584` PASS in Sanitized `artifacts/pytest.xml`)

Executed via `python tools/tasks.py test` (`pytest --cov=parser_repair --cov-branch --cov-fail-under=85 --junitxml=artifacts/pytest.xml`; tracked sanitized [`artifacts/pytest.xml`](../artifacts/pytest.xml) [`82,977 B`] at `HEAD = 96c5cf1` records **`584 passed, 0 failed, 0 errors, 0 skipped`** in **`250.061 s`** [`250.06 s`] with `hostname="redacted-host"` across **`31` test modules** and **`7` categories**):

| Test Pyramid Layer | Test File(s) | Tests (`pytest.xml`) | Key Verified Properties |
|---|---|---:|---|
| **Contract — SQLite DDL & Triggers** | [`tests/contract/test_schema_sql_89.py`](../tests/contract/test_schema_sql_89.py) | **101** | All 9 tables, 23 triggers, 9 indexes, 11 `JobState` checks, `jobs.reason_code=NULL` invariants, `jobs_identity_immutable`, `one_inflight_activation` `T12b` sequence, monotonic `WITH tainted_parsers` CTE (`P2 -> P1 -> P0 -> []`). |
| **Contract — JSON Schemas & Parity** | [`tests/contract/test_json_schemas_36.py`](../tests/contract/test_json_schemas_36.py) | **42** | All 14 Draft 2020-12 schemas, pure-stdlib RFC 3339 `date-time` `FormatChecker`, `$ -> \Z` strict anchors, `C5Rejection.path=""` root pointer, `RunRecord.metrics` mock booleans, `sha256_hex` vs `sha256_prefixed`, 10-processor allowlist parity. |
| **Unit — Storage Spine & Platform I/O (L0–L1)** | [`tests/unit/test_storage_spine.py`](../tests/unit/test_storage_spine.py) (`26`), [`tests/unit/test_platform_io.py`](../tests/unit/test_platform_io.py) (`1`) | **27** | `platform_io` locks (`fcntl` / Win32 `kernel32.LockFileEx`), live POSIX/Win64 RSS (`_parse_linux_vmrss_bytes`, `_sample_darwin_ps_rss_bytes`, `_sample_windows_process_rss_bytes` typing `GetCurrentProcess`/`GetProcessMemoryInfo` handles [`M100`] verified live returning `22,269,952` bytes via `test_sample_process_rss_bytes_live_positive_on_host`), Layer-0 `schemas.check_json_depth`, canonical `db.project_alarm_state_from_rows`, lock-free `os.link` `0o444` CAS, `0o600` secret checks, `db.py` WAL + `BEGIN IMMEDIATE` + `json_extract` hot-path, `outbox.py` `O(1)` tail-seek + binary-LF chain. |
| **Unit — Adapters & Sigma Engine** | [`tests/unit/test_adapters.py`](../tests/unit/test_adapters.py) (`18`), [`tests/unit/test_rsigma_runner.py`](../tests/unit/test_rsigma_runner.py) (`7`) | **25** | Real 10-processor `es_mock`, `es_docker` (`99.13%` cov: ES 9.x `pipeline_substitutions`, fail-closed TLS, error/timeout/non-JSON/mapping branches, `M043`/`M044`), `llm_mock` scenarios + `/tokenize`, `llm_http` loopback + 64 KiB cap + `declare_mock=True` Compose host, live `rsigma 0.23.0` nested NDJSON contract (`M097`) + 15-rule Sigma YAML matcher (`M037`, `M096`). |
| **Unit — Pipeline `C1–C5`** | [`tests/unit/test_c1_c3_repair_case.py`](../tests/unit/test_c1_c3_repair_case.py) (`13`), [`tests/unit/test_c4_c5.py`](../tests/unit/test_c4_c5.py) (`30`) | **43** | `C1` `<= 1%` drift & batch fill-rate drop `>= 5 pp` (`M048`, `M088`, `M089`), `C2` `>= 3` held-out first (`M049`, `M090`, `M091`), `C3` value-divergence top-3 (`M050`, `M092`, `M093`), `RepairCase` pre-charge token check (`M076`, `M077`), `C4` `<data>` escaping (`M051`, `M052`), `C5` 10-code precedence, shared 43-macro `grok_mapping.py` & metadata restore. |
| **Unit — Gates `C6/C7`, `B1 v1`, Evaluator** | [`tests/unit/test_gates_c6_c7.py`](../tests/unit/test_gates_c6_c7.py) (`15`), [`tests/unit/test_b1_evaluator.py`](../tests/unit/test_b1_evaluator.py) (`17`) | **32** | `G1–G6` (`G3=N/A`, `G5 _count==0` + `"error": None` fix, `G4` missing Sigma fail-closed, `G6` ReDoS), fast-fail 3-tier `B1 v1` (`M047`, `M086`, `M087`), unified `EVAL -> WRK` delegation via `RepairWorker.run_benchmark_arm_job()` + `refuse_run` check, 10k cluster-bootstrap CIs across all 4 arms, exact McNemar (`M095`) & cluster sign-test, `mde_80_reachable`, strict `ADR-033` `n >= 30` symmetric verdict (`M042`, `M094`). |
| **Unit — Release `C8/C9`, Worker Preemption, Control Plane, Ops, Tools & IaC** | [`tests/unit/test_c8_c9_ops.py`](../tests/unit/test_c8_c9_ops.py) (`24`), [`tests/unit/test_worker_and_control_plane.py`](../tests/unit/test_worker_and_control_plane.py) (`3`), [`tests/unit/test_control_plane_edges.py`](../tests/unit/test_control_plane_edges.py) (`6`), [`tests/unit/test_tools_and_iac.py`](../tests/unit/test_tools_and_iac.py) (`66`) | **99** | `C8` HTML/CSP/approve/baseline/revoke + stale-voided receipt & `M014` guards, `C9` sole-writer/readback/CAS pre-load restore/multi-stream `ack_alarms`, async 5-second `_MemoryWatchdog` with **cooperative mid-flight preemption** (`test_worker_and_control_plane.py` preempting both active B1 search & stalling 15 s HTTP server in `< 0.7 s` with `0` leaked threads + legacy `C4` fake compatibility), `control_plane.py` & `api/models.py` 64 KiB cap (`M081–M083`), `startup_check` (`M053`, `M098`, `M099`), `ast_check` (`40` files, `17` evasions), `validate_iac` (`11` evasions + `WORKBENCH_USE_HTTP_MOCK_LLM` + `Dockerfile -c requirements-transitive.lock`), `lints`, `mutate_check` (`100/34` selection), `sbom_and_audit` (`requirements-transitive.lock` + `requirements-api.lock`), `verify_submission` (`14` checks incl. PDF & XML sanitization). |
| **Unit — Tier-2 Live-GPU Tooling, Extended Corpus & Ops Scripts** | [`tests/unit/test_tier2_live_tools.py`](../tests/unit/test_tier2_live_tools.py) | **69** | Extended 16-case multi-vendor gold-repair corpus (`case_17..case_32`), `HttpLLMAdapter` SSE `TTFT`/`ITL` profiler + LM Studio HTTP-200 error fallback + `normalize_gbnf_schema()`, `scripts/run_t2_live_gpu.py`, Component `#17` (`scripts/startup_mac.sh` `create_app --factory`), Component `#21` (`scripts/tag_release.py`), G5 `"error": None` regression check. |
| **Integration — API, ES, `T6`, `T7`** | [`tests/integration/test_api_fastapi.py`](../tests/integration/test_api_fastapi.py) (`13`), [`test_es_access.py`](../tests/integration/test_es_access.py) (`3`), [`test_outbox_crash_t7.py`](../tests/integration/test_outbox_crash_t7.py) (`6`), [`test_reconcile_t6.py`](../tests/integration/test_reconcile_t6.py) (`2`) | **24** | All 21 FastAPI routes (`lifespan` `startup_check`, `api_token_ok`, `sigma_rules_path` jail, async `202` `re-attempt`, `_replay_receive` disconnect, `testserver` gate, live Compose `WORKBENCH_USE_HTTP_MOCK_LLM=1` loopback HTTP wiring), CLI HTTP+direct modes, `l15-read` `403` PUT denial, `T7` torn-write vs flushed tamper, `T6` OOB write. |
| **Adversarial — Injection, ReDoS, Unsafe, `T11`, `RT1`, `RT3`** | [`tests/adversarial/test_prompt_injections.py`](../tests/adversarial/test_prompt_injections.py) (`26`), [`test_redos_bank.py`](../tests/adversarial/test_redos_bank.py) (`10`), [`test_unsafe_controls.py`](../tests/adversarial/test_unsafe_controls.py) (`2`), [`test_t11_canary_harness.py`](../tests/adversarial/test_t11_canary_harness.py) (`3`), [`test_rt1_security_fuzz.py`](../tests/adversarial/test_rt1_security_fuzz.py) (`26`), [`test_rt3_gates_es_sigma.py`](../tests/adversarial/test_rt3_gates_es_sigma.py) (`10`), [`test_rt3_pipeline_eval.py`](../tests/adversarial/test_rt3_pipeline_eval.py) (`9`) | **86** | Prompt-injection & canary exfil (`0` leaks), ReDoS bank + Grok billion-laughs + Thompson ReDoS, 6-class unsafe controls, `T11` canary Wilson CI, `RT1` 362-case security fuzzing, `RT3` `_`-prefix smuggling, empty-oracle, full-span Sigma, 10-processor ES & `ADR-033` stats. |
| **Chaos — Lecture 9 Fault Injection & Real OS Hard-Kills** | [`tests/chaos/test_chaos_fault_injection.py`](../tests/chaos/test_chaos_fault_injection.py) | **9** | Pytest wrappers for all **8** Lecture 9 chaos drills (incl. real OS `proc.kill()` drills **C7** SQLite write+lock recovery & **C8** CAS staging orphan cleanup) + CLI report verification. |
| **Stress & Soak — Concurrency, Live Torture, 5-Cycle Soak (`RT2`, `RT4`, `RT5`)** | [`tests/stress/test_rt2_concurrency_crash.py`](../tests/stress/test_rt2_concurrency_crash.py) (`11`), [`test_rt4_live_e2e_torture.py`](../tests/stress/test_rt4_live_e2e_torture.py) (`7`), [`test_rt5_full_soak.py`](../tests/stress/test_rt5_full_soak.py) (`2`) | **20** | 12/16-thread & 2-process Win32 `LockFileEx`/`os.link`/TOCTOU/torn-tail/1,000-log stress (`RT2`), live loopback `uvicorn` + subprocess CLI + hostile Slowloris + corrupt SQLite torture (`RT4`), 5-cycle persistent soak + 0-FD-leak cleanup (`RT5`). |
| **End-to-End — Full ASA Lifecycle** | [`tests/e2e/test_e2e_asa_lifecycle.py`](../tests/e2e/test_e2e_asa_lifecycle.py) | **7** | All 11 job states, `C4`/`B1 v1`/`--manual`, `C5` retry, `re-attempt`, `abstained`, `gates_failed`, `superseded`, `activation_failed` + reinstall, `activated`, `delete-expired`, `export-evidence`. |
| **TOTAL** | **31 test modules (7 categories)** | **`584`** | **`584 passed, 0 failed, 0 errors, 0 skipped` (`250.061 s`, `hostname="redacted-host"`)** |

---

## 2. Full 40-Module Branch & Line Coverage (`91.23%` Combined; All `40/40` Modules Strictly `>= 83.4%` Exact)

Exact totals parsed verbatim from tracked, sanitized [`artifacts/coverage.xml`](../artifacts/coverage.xml) (`630,458 B`, `<source>.</source>`, zero host-path leaks):
- **Statements (Lines):** **`12,349 / 13,165`** covered (**`93.80%`** line rate, `816` missed)
- **Branches:** **`4,299 / 5,084`** covered (**`84.56%`** branch rate, `703` partial branch lines)
- **Combined Line + Branch Coverage:** **`91.23%`** (`16,648 / 18,249` — exceeds both the `80%` Lecture 8 floor and the `85%` CI gate by `+6.23 pp`)
- **Per-Module Floor (`40/40` strictly `>= 83.4%` exact):** Every single one of all **40/40 modules** strictly exceeds `83.4%` exact combined coverage (minimum exact combined module = `core/cas.py` at **`83.42%`** / `84.83%` line). `adapters/es_docker.py` reaches **`99.13%`** (`100.00%` line, `96.88%` branch); `api/models.py` hits **`100.00%`**, `core/startup_check.py` **`98.91%`**, `core/c9_release.py` **`98.67%`**, `core/evaluator.py` **`93.63%`**, `core/control_plane.py` **`92.97%`**, `core/platform_io.py` **`90.49%`**, and `core/worker.py` **`90.11%`**.

| Module (`src/parser_repair/...`) | Stmts | Miss | Branch | BrPart | Line% | Branch% | Exact Comb% | `pytest-cov` Cover |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `__init__.py` | 7 | 0 | 0 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `adapters/__init__.py` | 3 | 0 | 0 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `adapters/base.py` | 37 | 0 | 0 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `adapters/es_docker.py` | 166 | 0 | 64 | 2 | 100.00% | 96.88% | 99.13% | **99%** |
| `adapters/es_mock.py` | 1,111 | 18 | 498 | 29 | 98.38% | 94.18% | 97.08% | **97%** |
| `adapters/llm_http.py` | 668 | 71 | 210 | 38 | 89.37% | 81.90% | 87.59% | **88%** |
| `adapters/llm_mock.py` | 458 | 45 | 210 | 43 | 90.17% | 77.62% | 86.23% | **86%** |
| `api/__init__.py` | 3 | 0 | 0 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `api/app.py` | 492 | 39 | 120 | 18 | 92.07% | 83.33% | 90.36% | **90%** |
| `api/models.py` | 196 | 0 | 4 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `cli/__init__.py` | 9 | 0 | 2 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `cli/main.py` | 634 | 15 | 120 | 10 | 97.63% | 91.67% | 96.68% | **97%** |
| `config.py` | 265 | 14 | 70 | 11 | 94.72% | 84.29% | 92.54% | **93%** |
| `core/__init__.py` | 1 | 0 | 0 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `core/b1_baseline.py` | 412 | 32 | 218 | 31 | 92.23% | 80.28% | 88.10% | **88%** |
| `core/backup.py` | 138 | 7 | 38 | 9 | 94.93% | 76.32% | 90.91% | **91%** |
| `core/c1_monitor.py` | 294 | 22 | 128 | 20 | 92.52% | 81.25% | 89.10% | **89%** |
| `core/c2_store.py` | 364 | 39 | 134 | 20 | 89.29% | 82.09% | 87.35% | **87%** |
| `core/c3_localizer.py` | 305 | 25 | 166 | 24 | 91.80% | 80.72% | 87.90% | **88%** |
| `core/c4_adapter.py` | 121 | 8 | 36 | 5 | 93.39% | 86.11% | 91.72% | **92%** |
| `core/c5_linter.py` | 1,185 | 89 | 736 | 90 | 92.49% | 87.23% | 90.47% | **90%** |
| `core/c6_c7_gates.py` | 880 | 63 | 440 | 82 | 92.84% | 80.00% | 88.56% | **89%** |
| `core/c8_report.py` | 247 | 15 | 60 | 13 | 93.93% | 78.33% | 90.88% | **91%** |
| `core/c9_release.py` | 420 | 3 | 106 | 4 | 99.29% | 96.23% | 98.67% | **99%** |
| `core/cas.py` | 145 | 22 | 42 | 5 | 84.83% | 78.57% | 83.42% | **83%** |
| `core/control_plane.py` | 469 | 17 | 214 | 31 | 96.38% | 85.51% | 92.97% | **93%** |
| `core/db.py` | 428 | 28 | 110 | 15 | 93.46% | 84.55% | 91.64% | **92%** |
| `core/es_access.py` | 49 | 4 | 6 | 2 | 91.84% | 66.67% | 89.09% | **89%** |
| `core/evaluator.py` | 431 | 16 | 134 | 20 | 96.29% | 85.07% | 93.63% | **94%** |
| `core/evidence_export.py` | 326 | 26 | 158 | 23 | 92.02% | 85.44% | 89.88% | **90%** |
| `core/grok_mapping.py` | 386 | 34 | 196 | 28 | 91.19% | 80.61% | 87.63% | **88%** |
| `core/outbox.py` | 300 | 32 | 106 | 18 | 89.33% | 77.36% | 86.21% | **86%** |
| `core/platform_io.py` | 343 | 24 | 130 | 17 | 93.00% | 83.85% | 90.49% | **90%** |
| `core/reconcile.py` | 110 | 12 | 42 | 8 | 89.09% | 76.19% | 85.53% | **86%** |
| `core/repair_case.py` | 101 | 5 | 22 | 5 | 95.05% | 77.27% | 91.87% | **92%** |
| `core/rsigma_runner.py` | 376 | 31 | 196 | 30 | 91.76% | 82.65% | 88.64% | **89%** |
| `core/schemas.py` | 154 | 9 | 62 | 6 | 94.16% | 90.32% | 93.06% | **93%** |
| `core/startup_check.py` | 286 | 1 | 80 | 3 | 99.65% | 96.25% | 98.91% | **99%** |
| `core/worker.py` | 761 | 49 | 220 | 42 | 93.56% | 78.18% | 90.11% | **90%** |
| `errors.py` | 84 | 1 | 6 | 1 | 98.81% | 83.33% | 97.78% | **98%** |
| **TOTAL (40 modules)** | **13,165** | **816** | **5,084** | **703** | **`93.80%`** | **`84.56%`** | **`91.23%`** | **`91%`** |

---

## 3. Static Analysis, Maintainability (`E501 <= 100`, `C901 <= 20`, `<= 150` LOC & `100%` Docstrings), Architectural Conformance & IaC Gates

| Gate Tool | Scope Checked | Verified Result |
|---|---|---|
| `ruff check src/parser_repair tests tools scripts` | Rules `E, F, I, B, UP, S, SIM, RUF100, C901` (`py311`, **`E501` [`<= 100` chars] & `C901` [`max-complexity = 20`] permanently enabled in `pyproject.toml`** with `ignore = []` across all `40/40` source modules) | **`0` errors** (`0` `E501`, `0` `C901`, `0` `RUF100` violations across `40/40` src files) |
| Function Size & Docstring Coverage (AST Audit) | All functions and methods across all **40** source modules under `src/parser_repair/` | **`0` functions `> 150` LOC** (`0 > 200`, max **`146` LOC** in `core/reconcile.py:check_stream`, next `126` LOC in `core/c9_release.py:activate_job`); **`927 / 927 = 100.0%`** docstrings |
| `mypy src/parser_repair` (`strict = true`) | All **40** source modules | **`0` issues** |
| [`tools/ast_check.py`](../tools/ast_check.py) | All **40** source modules against all **8** `ADR-020` rules (5-layer DAG acyclicity incl. `core/grok_mapping.py` L0 & `core/control_plane.py` L4, sole `C9` write chokepoint, `.put_pipeline(` ban, 0 `pickle`/`eval`/`exec`/`yaml.load`/`shell=True`, lean `core/`, sole `sqlite3.connect`, sole `run_records.jsonl` writer — hardened against **`17` AST evasion vectors**) | **`PASS` (`40` files, `0` violations)** |
| [`tools/lints.py`](../tools/lints.py) | `16/16` immutable `docs/specs/*` SHA-256 digests, `14` Draft 2020-12 schemas, live SQLite `schema.sql` (`9` tables / `23` triggers / `9` indexes), `10` allowlisted processors, `30` closed `ReasonCode`s, `11` `JobState`s, Mermaid raw HTML tag ban under `docs/` | **`PASS` (`0` errors)** |
| [`tools/validate_iac.py`](../tools/validate_iac.py) ([`artifacts/iac_audit.json`](../artifacts/iac_audit.json)) | `infra/terraform/{main,outputs,variables,versions}.tf` + `terraform.tfvars.example` (`kreuzwerker/docker`, 0 cloud providers, `tmpfs_mode_bound_to_var: true`); `compose.yaml` (`4` services: `eval-es`/`sandbox-es` under `profiles: ["es"]`, non-root `mock-llm` `user: 1000:1000`, `workbench-api` with `use_http_mock_llm_configured: true`, validated via `docker compose config -q`); `Dockerfile` (2 stages, builder copies `requirements-transitive.lock` and installs `-r requirements-api.lock -c requirements-transitive.lock`, `pip install --dry-run` exit `0`, build tools uninstalled, non-root `1000:1000`, `HEALTHCHECK` — hardened against **`11` IaC evasion vectors**) | **`PASS` (`0` errors)** *(note: `terraform_cli: not_installed` on Tier-1 Windows; HCL2 statically audited)* |

---

## 4. Non-Destructive AST Mutation Testing (`100/100 = 100.0%` True Assertion Kills across ALL `34/34` Functional Modules, `0` Timeouts)

Source: [`artifacts/mutation_report.json`](../artifacts/mutation_report.json) (`33,859 B`) generated by [`tools/mutate_check.py`](../tools/mutate_check.py) (`src_modified_in_place: false`, elapsed **`32.55 s`** [`32.546 s`], `45 s` per-mutant timeout, minimum threshold `85.0%`, zero timeout-as-kill masking), achieving **`100/100 = 100.0%` true assertion kills** (`100` killed, `0` timed_out, `0` survived) covering **ALL `34 / 34` functional non-`__init__` / non-Protocol source modules** with **`min = 2` and `max = 6` mutants per module (`0` single-mutant modules remaining)** (34 balanced core decision mutants + 66 targeted architectural & security guard mutants):

| Source Module (`src/parser_repair/...`) | Mutant IDs | Mutants | Killed (Assertion) | Timed Out | Survived | Kill Rate |
|---|---|---:|---:|---:|---:|---:|
| `adapters/es_docker.py` | `M043, M044` | 2 | 2 | 0 | 0 | **100.0%** |
| `adapters/es_mock.py` | `M070, M071` | 2 | 2 | 0 | 0 | **100.0%** |
| `adapters/llm_http.py` | `M074, M075` | 2 | 2 | 0 | 0 | **100.0%** |
| `adapters/llm_mock.py` | `M072, M073` | 2 | 2 | 0 | 0 | **100.0%** |
| `api/app.py` | `M054, M055` | 2 | 2 | 0 | 0 | **100.0%** |
| `api/models.py` | `M082, M083` | 2 | 2 | 0 | 0 | **100.0%** |
| `cli/main.py` | `M084, M085` | 2 | 2 | 0 | 0 | **100.0%** |
| `config.py` | `M058, M059` | 2 | 2 | 0 | 0 | **100.0%** |
| `core/b1_baseline.py` | `M047, M086, M087` | 3 | 3 | 0 | 0 | **100.0%** |
| `core/backup.py` | `M078, M079` | 2 | 2 | 0 | 0 | **100.0%** |
| `core/c1_monitor.py` | `M048, M088, M089` | 3 | 3 | 0 | 0 | **100.0%** |
| `core/c2_store.py` | `M049, M090, M091` | 3 | 3 | 0 | 0 | **100.0%** |
| `core/c3_localizer.py` | `M050, M092, M093` | 3 | 3 | 0 | 0 | **100.0%** |
| `core/c4_adapter.py` | `M051, M052` | 2 | 2 | 0 | 0 | **100.0%** |
| `core/c5_linter.py` | `M001–M005, M035` | 6 | 6 | 0 | 0 | **100.0%** |
| `core/c6_c7_gates.py` | `M006–M010, M036` | 6 | 6 | 0 | 0 | **100.0%** |
| `core/c8_report.py` | `M011–M015` (incl. **`M014`**) | 5 | 5 | 0 | 0 | **100.0%** |
| `core/c9_release.py` | `M016–M020, M039` | 6 | 6 | 0 | 0 | **100.0%** |
| `core/cas.py` | `M066, M067` | 2 | 2 | 0 | 0 | **100.0%** |
| `core/control_plane.py` | `M080, M081` | 2 | 2 | 0 | 0 | **100.0%** |
| `core/db.py` | `M021–M025` | 5 | 5 | 0 | 0 | **100.0%** |
| `core/es_access.py` | `M068, M069` | 2 | 2 | 0 | 0 | **100.0%** |
| `core/evaluator.py` | `M042, M094, M095` | 3 | 3 | 0 | 0 | **100.0%** |
| `core/evidence_export.py` | `M040, M041` | 2 | 2 | 0 | 0 | **100.0%** |
| `core/grok_mapping.py` | `M062, M063` | 2 | 2 | 0 | 0 | **100.0%** |
| `core/outbox.py` | `M030–M034, M038` | 6 | 6 | 0 | 0 | **100.0%** |
| `core/platform_io.py` | `M060, M061, M100` | 3 | 3 | 0 | 0 | **100.0%** |
| `core/reconcile.py` | `M026–M029` | 4 | 4 | 0 | 0 | **100.0%** |
| `core/repair_case.py` | `M076, M077` | 2 | 2 | 0 | 0 | **100.0%** |
| `core/rsigma_runner.py` | `M037, M096, M097` | 3 | 3 | 0 | 0 | **100.0%** |
| `core/schemas.py` | `M064, M065` | 2 | 2 | 0 | 0 | **100.0%** |
| `core/startup_check.py` | `M053, M098, M099` | 3 | 3 | 0 | 0 | **100.0%** |
| `core/worker.py` | `M045, M046` | 2 | 2 | 0 | 0 | **100.0%** |
| `errors.py` | `M056, M057` | 2 | 2 | 0 | 0 | **100.0%** |
| **TOTAL (`34 / 34` functional modules)** | **`M001–M100`** | **100** | **100** | **0** | **0** | **`100.0%` (`100/100`)** |

*Notable Surgical Guard Mutants (`M014`, `M035–M100`, all killed by direct assertions with `0` timeouts):*
- **`M014`** (`c8_report.approve_receipt` line 694): `base_sha256 != live_base_sha256` receipt-binding guard (killed in `2.234 s`), paired with `_verify_and_load_receipt_and_report` (`L500-523`) rejecting stale-voided receipts (`409 RECEIPT_CHANGED`) without superseding a valid newer receipt.
- **`M035–M044`**: `C5` leading-`_` ban (`M035`), `G5` leading-`_` smuggling (`M036`), `RSigmaRunner` pre-eval unsupported modifier (`M037`), `outbox` non-LF tail (`M038`), `C9` TX-2 revocation race (`M039`), `evidence_export` duplicate zip member (`M040`) & LLM explanation redaction (`M041`), `ADR-033` `n_clusters < 2` (`M042`), `es_docker` non-2xx fail-closed (`M043`) & fail-closed TLS CA requirement (`M044`).
- **`M045–M055`**: `worker` `refuse_run` lock (`M045`) & async `_MemoryWatchdog` ceiling latch (`M046`), `B1 v1` deadline budget (`M047`), `C1` fill-rate drop `>= 5 pp` (`M048`), `C2` held-out-first quarantine (`M049`), `C3` `ignore_failure` downstream tracing (`M050`), `C4` XML/Bidi delimiter escaping (`M051`) & retry closed reason-code filter (`M052`), `startup_check` CAS tamper alarm (`M053`), `api/app.py` constant-time `hmac.compare_digest` Bearer check (`M054`) & loopback `Host` header DNS-rebinding check (`M055`).
- **`M056–M085`** *(All-Module Master Expansion)*: `errors.py` 409/503 status mappings (`M056`, `M057`), `config.py` loopback URL & `bind_host` enforcement (`M058`, `M059`), `platform_io.py` POSIX `0600` secret mode & UNC path jail (`M060`, `M061`), `grok_mapping.py` scalar-on-object & port bounds (`M062`, `M063`), `schemas.py` Layer-0 `check_json_depth` & strict pattern anchor (`M064`, `M065`), `cas.py` SHA-256 read verify & untombstoned missing blob (`M066`, `M067`), `es_access.py` sole `ROLE_C9` RBAC & template hash (`M068`, `M069`), `es_mock.py` C9 RBAC & banned processor rejection (`M070`, `M071`), `llm_mock.py` / `llm_http.py` 64 KiB caps & timeout (`M072–M075`), `repair_case.py` metadata strip & `CASE_TOO_LONG` (`M076`, `M077`), `backup.py` failure alarm & `.tmp_snapshot` cleanup (`M078`, `M079`), `control_plane.py` `sigma_rules_path` NUL/control ban & 64 KiB manual patch cap (`M080`, `M081`), `api/models.py` 64 KiB DTO caps (`M082`, `M083`), and `cli/main.py` exit-code-2 & finite HTTP timeout guards (`M084`, `M085`).
- **`M086–M100`** *(Eliminating All Single-Mutant Modules -> `min = 2` Across `34/34`)*: `b1_baseline.py` kv trailing-dash prevention (`M086`) & Tier-B fast-fail filter (`M087`), `c1_monitor.py` empty-batch `NO_INPUT` (`M088`) & spurious critical-field detection (`M089`), `c2_store.py` empty failing-events `NO_INPUT` (`M090`) & exact-only port rewrite (`M091`), `c3_localizer.py` unexpected critical ECS field localization (`M092`) & upstream-setter fatal-error attribution (`M093`), `evaluator.py` `ADR-033` `n < require_min_cases` power gate (`M094`) & McNemar discordant C4-only win tally (`M095`), `rsigma_runner.py` strict JSON bool-vs-int separation (`M096`) & live non-zero exit fail-closed check (`M097`), `startup_check.py` `model.lock.json` schema validation (`M098`) & orphan activation live-digest confirmation (`M099`), and `platform_io.py` Win64 `GetProcessMemoryInfo` non-`win32` guard (`M100`).

---

## 5. Lecture 9 "Break the System" Chaos Engineering (`8/8 PASS` in `5.06 s`, incl. Real OS Hard-Kills)

Source: [`artifacts/chaos_report.json`](../artifacts/chaos_report.json) (`4,853 B`, `[TIER 1 SANDBOX CHAOS SUITE — MOCKED ADAPTERS + REAL OS HARD-KILL DRILLS]`, elapsed **`5.062 s`** [`5.06 s`]):

| # | Scenario Name | Elapsed | Exact Verified Assertions (`artifacts/chaos_report.json`) | Status |
|---:|---|---:|---|---|
| **1** | `eval_es_down_dependency_error` | `0.406s` | `health_status_code=503`, `eval_es_ok=False`, `job_state="failed"`, `job_reason_code="dependency_error"`, `receipt_created=False`, `sandbox_es_unchanged=True` | **PASS** |
| **2** | `llm_down_b1_v1_fallback` | `0.609s` | `health_status_code=503`, `llm_ok=False`, `c4_state="failed"`, `c4_reason_code="dependency_error"`, `b1_state="awaiting_review"`, `b1_reason_code=None`, `b1_gate_overall_pass=True` | **PASS** |
| **3** | `cas_tamper_refuse_run` | `0.625s` | `initial_job_state="awaiting_review"`, `startup_check_ok=False`, `startup_refuse_run=True`, `cas_verify_ok=False`, `export_error_reason="refuse_run"`, `post_jobs_status=503` | **PASS** |
| **4** | `oob_write_reconcile_restore_ack` | `0.563s` | `reconcile_ok_on_oob=False`, `reconcile_reason_code="unapproved_write"`, `refuse_run_after_oob=True`, `activate_blocked_reason="refuse_run"`, `restore_ok=True`, `post_restore_matches_p0=True`, `post_restore_reconcile_ok=True`, `refuse_run_after_ack=False` | **PASS** |
| **5** | `readback_mismatch_t12b_reinstall` | `0.734s` | `caught_reason_code="readback_mismatch"`, `job_state="activation_failed"`, `job_reason_code=None`, `failed_activate_row(seq=2, ok=0, reason_code="readback_mismatch")`, `reinstall_row(seq=3, ok=1, reason_code=None)`, `live_matches_prior_p0=True` | **PASS** |
| **6** | `double_outcome_alarm_monotonic_rollback` | `1.171s` | `distinct_revisions=True`, `first_restore_target_is_p1=True`, `second_restore_target_is_p0=True`, `third_restore_exhausted_refuse_run=True`, `revocations_count=3`, `zero_rows_deleted=True` | **PASS** |
| **7** | `os_hard_kill_sqlite_write_lock_recovery` | `0.610s` | Real OS subprocess `proc.kill()` (`TerminateProcess`/`SIGKILL`) mid-SQLite `BEGIN IMMEDIATE` write + held `worker.lock`: `child_ready_signal="READY_LOCKED_AND_WRITING"`, `lock_blocked_while_alive=True`, `child_killed_nonzero=True`, `lock_auto_released_after_kill=True`, `sqlite_integrity_check="ok"`, `uncommitted_write_rolled_back=True`, `fresh_worker_job_state="awaiting_review"`, `fresh_worker_job_reason_code=None` | **PASS** |
| **8** | `os_hard_kill_cas_publish_orphan_cleanup` | `0.234s` | Real OS subprocess `proc.kill()` (`TerminateProcess`/`SIGKILL`) mid-CAS `.tmp_*.bin` staging write: `child_ready_signal="READY_CAS_STAGING_OPEN"`, `child_killed_nonzero=True`, `orphan_staging_present_after_kill=True`, `canonical_absent_before_publish=True`, `partial_get_blocked_reason="refuse_run"`, `verify_all_ok_with_orphan_tmp=True`, `orphan_temps_cleaned=1`, `remaining_orphan_temps=0`, `published_digest_matches=True`, `readback_sha256_exact=True`, `canonical_object_readonly_0444=True`, `verify_all_ok_after_publish=True` | **PASS** |

---

## 6. Tier-1 `n = 16` Offline Sandbox Paired Benchmark & Ablation Study (Unified `EVAL -> WRK`)

> **`[TIER 1 SANDBOX BENCHMARK — MOCKED ADAPTERS; LIVE MAC T2 PENDING]`**  
> Source: [`artifacts/eval_summary.json`](../artifacts/eval_summary.json) (`7,786 B`), [`artifacts/tables/eval_summary.md`](../artifacts/tables/eval_summary.md) (`977 B`), [`artifacts/runs.csv`](../artifacts/runs.csv) (`23,229 B`, `64` rows = `16` cases x `4` arms executed uniformly via `RepairWorker.run_benchmark_arm_job()`, `8` clusters, seed `42`, `10,000` cluster-bootstrap reps across all 4 arms, total elapsed **`14.719 s`**).

### 6.1 Code-Generated Summary Table (Verbatim from `artifacts/tables/eval_summary.md`)

| Method                | Adapter Mode   |   Cases | Passed        | 95% Bootstrap CI   |   Abstained |   p50 Latency (s) |   p95 Latency (s) |
|:----------------------|:---------------|--------:|:--------------|:-------------------|------------:|------------------:|------------------:|
| C4 (LLM Proposer)     | MOCKED         |      16 | 15/16 (93.8%) | [78.6%, 100.0%]    |           1 |             0.195 |             0.511 |
| B1 v1 (Deterministic) | MOCKED         |      16 | 11/16 (68.8%) | [38.5%, 92.3%]     |           5 |             0.145 |             0.460 |
| C4 (No C3 Localizer)  | MOCKED         |      16 | 4/16 (25.0%)  | [0.0%, 47.4%]      |           1 |             0.186 |             0.450 |
| C4 (No C5 Retry)      | MOCKED         |      16 | 13/16 (81.2%) | [61.5%, 96.2%]     |           1 |             0.144 |             0.472 |

*(Exact `pareto_summary` millisecond latencies in `artifacts/eval_summary.json` & `runs.csv`, matching freshly regenerated `fig3`/`fig4`: overall 64-run `total_ms` `p50=185.00 ms` [`0.19 s`], `p95=470.03 ms` [`0.47 s`], `max=640.53 ms` [`0.64 s`]; per-arm: `c4` p50 `194.53 ms` / p95 `510.51 ms` [`0.51 s`] / max `640.53 ms`; `b1_v1` p50 `145.41 ms` / p95 `460.07 ms` [`0.46 s`] / max `470.53 ms`; `c4_no_c3` p50 `186.33 ms` / p95 `450.24 ms` [`0.45 s`] / max `487.98 ms`; `c4_no_retry` p50 `143.67 ms` / p95 `472.27 ms` [`0.47 s`] / max `504.17 ms`.)*

### 6.2 Honest `ADR-033` Statistical Framing (`artifacts/eval_summary.json`)

| Statistical Metric | Exact Value (`[TIER 1 SANDBOX]`) | Interpretation |
|---|---:|---|
| **Formal `ADR-033` Verdict (`require_min_cases=30`)** | **`Inconclusive`** (`verdict_reason="below_min_cases_n30"`) | Honest small-`n` guardrail: `evaluator.py` refuses to claim a formal `"Positive"` verdict when `n = 16 < 30`. |
| **Directional Smoke Verdict (`n=16` mock sanity)** | **`Positive`** (`directional_smoke_verdict="Positive"`) | Confirms end-to-end mechanics (`C4` 93.8% >= 40%, gain `+25.0 pp` >= 15%, CI lo `+4.0% > 0%`) separately from formal inference. |
| **`C4` Automated Gate Pass Rate** | **`93.75%`** (`15/16`, Cluster CI `[78.6%, 100.0%]`, Wilson `[71.7%, 98.9%]`) | Passes all 15 allowlist-solvable cases (14 Cisco ASA/FTD + 1 Fortinet transfer) and abstains on `case_15`. |
| **`B1 v1` Automated Gate Pass Rate** | **`68.75%`** (`11/16`, Cluster CI `[38.5%, 92.3%]`, Wilson `[44.4%, 85.8%]`) | Fast deterministic fallback (`p50 0.145 s`); abstains cleanly (`5`) on complex semantic/format repairs. |
| **Paired Gain (`C4 - B1 v1`) & Exact Tests** | **`+25.0 pp`** (Cluster CI **`[+4.0%, +57.1%]`**); McNemar `p = 0.125` (`b=4, c=0`); Sign-Test `p = 0.25` (`+3/-0/=5`) | Exact two-sided McNemar and cluster sign-test confirm why `n = 16` (`8` clusters) is underpowered for formal significance. |
| **Minimum Detectable Effect (`MDE` at 80% power)** | **`31.25%`** (`mde_80_unclamped=33.20%`, **`mde_80_reachable=False`**) | Explicitly discloses ceiling effect (`68.75% + 33.20% > 100%`) at `n = 16`; motivates `n >= 30` evaluation in §7. |
| **Ablation: `C4 (No C3 Localizer)`** | **`25.0%`** (`4/16`, **`-68.8 pp`** drop; Cluster CI `[0.0%, 47.4%]`, Wilson `[10.2%, 49.5%]`) | Removing `C3` triggers **5 `g1_regression`**, **3 `g2_heldout`**, **3 `g5_mapping`**, and **1 `abstained`**. |
| **Ablation: `C4 (No C5 Retry)`** | **`81.25%`** (`13/16`, **`-12.5 pp`** drop; Cluster CI `[61.5%, 96.2%]`, Wilson `[57.0%, 93.4%]`) | Disabling sanitized `(code, path)` retry loses **2** `c5_rejected` cases (`case_09`, `case_11`). |
| **Safety & Human Audit Separation** | **`g6_rejected = 0`**, **`human_audit_rejected = None`** (`human_audit_pending = True`) | Zero unsafe/ReDoS candidates escaped automated gates (`0/64`); human `T11` review is honestly reported as pending (`None`, never `0`). |

---

## 7. Tier-2 Local Live-GPU Empirical Study (`NVIDIA GeForce RTX 5090 32 GB`)

> **`[TIER 2 LIVE-GPU — REAL LOCAL LLM ON RTX 5090; ES/SIGMA SIMULATED]`**  
> **Hardware / Provenance:** `NVIDIA GeForce RTX 5090 (32,607 MiB VRAM)` — `Windows-10-10.0.26200-SP0`, local LM Studio (`http://127.0.0.1:8080`), **`qwen2.5-coder-7b-instruct` (`Q4_K_M`)**, **`llm_is_mock = False`**, `es_is_mock = True`, `rsigma_is_mock = True`, clean checkout **`git_commit = "a7ca2ba"`**, **`git_dirty_tracked = False`**.  
> **Artifacts:** [`artifacts/t2_live_gpu_profile.json`](../artifacts/t2_live_gpu_profile.json), [`artifacts/nfr11_bundle_gate.json`](../artifacts/nfr11_bundle_gate.json), [`artifacts/eval_summary_live_gpu.json`](../artifacts/eval_summary_live_gpu.json), [`artifacts/runs_live_gpu.csv`](../artifacts/runs_live_gpu.csv), [`artifacts/tables/eval_summary_live_gpu.md`](../artifacts/tables/eval_summary_live_gpu.md).  
> **Scope Boundary:** This study validates the real loopback `HttpLLMAdapter` + GBNF wire path, real GPU streaming latency (`T2`), real `NFR-11` schema-validity gate, and real `n = 32 >= 30` multi-vendor 7B model performance. Apple Silicon MacBook Pro M5 Max runs (`Qwen3.8-27B`/`gpt-oss-20b`, live ES `9.5.5 arm64`, live `rsigma`, `pf` `T4`, APFS `T9`) remain strictly **`[PENDING MAC EXECUTION]`**.

### 7.1 Two Real-Hardware LM Studio / `llama.cpp` Wire Bugs Caught & Fixed Live (`a7ca2ba`)

Running against real GPU hardware immediately surfaced two protocol defects invisible to unit mocks — both fixed cleanly in [`src/parser_repair/adapters/llm_http.py`](../src/parser_repair/adapters/llm_http.py) and locked with permanent regression test `test_http_llm_adapter_lmstudio_200_error_fallback_and_gbnf_normalize` in [`tests/unit/test_tier2_live_tools.py`](../tests/unit/test_tier2_live_tools.py):

1. **LM Studio HTTP-200 Error Body on `/health` and `/tokenize` (`llm_http.py:600-611`, `757-762`):** Instead of HTTP `404`/`405`, LM Studio returns **HTTP `200 OK`** with JSON `{"error": "Unexpected endpoint or method..."}` on unsupported `llama-server` routes. Fixed `health()` to detect `"unexpected endpoint"` and fall back to authenticated `GET /v1/models`, and `tokenize()` to detect `"unexpected endpoint"` / `"not found"` and fall back to local zero-network `hf_tokenizers` (`tokenizer.json`) or byte estimation.
2. **`llama.cpp` GBNF Silent Compilation Fallback on Large `maxLength` Bounds (`llm_http.py:235-283`, `778-783`):** Passing Draft 2020-12 schemas containing large `minLength`/`maxLength`/`minItems`/`maxItems` constraints (e.g., `maxLength: 2048`) caused LM Studio's bundled `llama.cpp` GBNF compiler to silently drop grammar enforcement and emit markdown-fenced unconstrained prose (HTTP `200`, `0%` raw `json_valid`). Implemented **`normalize_gbnf_schema()`** to inline `$defs` and strip only length/item metadata keys on the wire while preserving `oneOf`, `const`, `enum`, `pattern`, `required`, and `additionalProperties: false` — lifting live raw `json_valid` from **`0% -> 100%` (`96/96`)** while keeping immutable [`docs/specs/schemas/c4_raw_reply.v1.schema.json`](specs/schemas/c4_raw_reply.v1.schema.json) untouched and letting `C5 Linter` deterministically enforce every exact length/item bound on raw bytes.

### 7.2 Real `T2` 5-Step Streaming Sweep (`artifacts/t2_live_gpu_profile.json`)

Executed via `scripts/run_t2_live_gpu.py --mode t2` (`sweep_max_tokens = 128`, `sweep_repeats = 2`, exact `hf_tokenizers` prompt counts, `nvidia-smi` VRAM polling): **`all_within_nfr1 = True`** (maximum `TTFT = 1.24 s` vs `200.0 s` `NFR-1` ceiling = **`>160x` margin**; overall peak VRAM **`10,670 MiB / 32,607 MiB`** = `32.7%` of GPU memory):

| Step | Target Prompt Tok | Exact Prompt Tok (`hf_tokenizers`) | Mean `TTFT` (ms) | Mean `ITL` (ms/tok) | `ITL` p50 / p95 (ms) | Decode Rate (tok/s) | Total Call (ms) | Peak VRAM (MiB) | `NFR-1 <= 200s` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 128 | 168 | `197.2` (`0.20 s`) | `5.80` | `0.42` / `16.89` | `174.66` | `928.3` | `10,340` | **PASS** |
| 2 | 1,024 | 933 | `384.9` (`0.38 s`) | `5.43` | `0.24` / `16.82` | `185.71` | `1,068.8` | `10,402` | **PASS** |
| 3 | 4,096 | 4,065 | `597.5` (`0.60 s`) | `6.06` | `0.32` / `22.22` | `166.54` | `1,361.6` | `10,491` | **PASS** |
| 4 | 8,192 | 8,165 | `1,239.8` (`1.24 s`) | `6.71` | `0.61` / `18.91` | `150.43` | `2,085.2` | `10,558` | **PASS** |
| 5 | 12,288 | 12,349 | `909.1` (`0.91 s`) | `7.02` | `0.06` / `28.55` | `143.64` | `1,793.3` | **`10,670`** | **PASS** |

### 7.3 Real `NFR-11` 96-Call (`32 x 3`) Bundle Gate (`artifacts/nfr11_bundle_gate.json`)

Executed across all `32` multi-vendor cases (`3` repeats per case = **`96` live inference calls**, `0` infrastructure errors):

| `NFR-11` Bundle Gate Metric | Exact Verified Result | Interpretation |
|---|---:|---|
| **Total Live Calls (`32` cases x `3` repeats)** | **`96`** (`infra_errors = 0`) | Zero HTTP/connection/timeout crashes across 96 real calls. |
| **Raw JSON Validity (`json_valid`)** | **`96 / 96 (100.0%)`** | `normalize_gbnf_schema()` restored 100% parseable JSON on the wire. |
| **Schema Validity (`C4RawReply v1`, `schema_valid`)** | **`78 / 96 (81.25%)`** (95% Wilson **`[72.3%, 87.8%]`**) | `18` calls violated strict `C4RawReply v1` schema bounds (e.g., `maxLength` / pattern / op constraints stripped from wire GBNF and caught deterministically). |
| **Strict `C5 Linter` Validity (`c5_valid`)** | **`69 / 96 (71.9%)`** (`27` `schema_violation` rejections) | `C5` caught an additional `9` strict policy/field/pattern violations beyond base envelope schema. |
| **Deterministic Repeat Agreement (`32` groups)** | **`24 / 32 (75.0%)`** exact 3x (`82.29%` pairwise) | Measures non-determinism across repeated identical requests at temperature `0`. |
| **Call Latency (`p50` / `p95`)** | **`3.12 s`** (`3,117.7 ms`) / **`6.48 s`** (`6,483.9 ms`) | Fast single-call inference on RTX 5090. |
| **`NFR-11` Gate Decision (`threshold >= 95%`, target `>= 99%`)** | **`gate_pass: false`** | **The Bundle Gate worked as designed — honestly vetoing the 7B model before deployment!** |

### 7.4 Real `n = 32 >= 30` Multi-Vendor 4-Arm Paired Evaluation (`artifacts/eval_summary_live_gpu.json`)

Executed across **`32` cases (`14` package clusters across 5 vendors: Cisco ASA/FTD, Fortinet, Palo Alto PAN-OS, OpenSSH/Linux, Check Point)** x `4` arms = **`128` scored runs** (`153` real SSE LLM calls: TTFT mean `891.0 ms` / p50 `657.5 ms` / p95 `1,427.9 ms` / max `6,322.8 ms`; ITL mean `6.33 ms` / p50 `6.32 ms` / p95 `7.25 ms`; median decode `159.45 tok/s`; `1` stream error handled cleanly):

| Arm (`artifacts/tables/eval_summary_live_gpu.md`) | `n` | Passed | Pass Rate | 95% Cluster-Bootstrap CI | 95% Wilson CI | p50 Latency (s) | p95 Latency (s) | Abstain Rate |
|---|---:|---:|---:|---|---|---:|---:|---:|
| **`C4 (live 7B LLM)`** | 32 | **7** | **21.9%** (`0.219`) | `[7.4%, 39.4%]` | `[11.0%, 38.8%]` | `7.592` | `12.161` | `21.9%` (`7`) |
| **`B1 v1 (deterministic)`** | 32 | **16** | **50.0%** (`0.500`) | `[25.0%, 72.5%]` | `[33.6%, 66.4%]` | `0.184` | `1.166` | `50.0%` (`16`) |
| **`C4 (No C3 Localizer)`** | 32 | **0** | **0.0%** (`0.000`) | `[0.0%, 0.0%]` | `[0.0%, 10.7%]` | `1.791` | `9.397` | `87.5%` (`28`) |
| **`C4 (No C5 Retry)`** | 32 | **6** | **18.8%** (`0.188`) | `[7.4%, 30.3%]` | `[8.9%, 35.3%]` | `2.751` | `5.715` | `6.2%` (`2`) |

**Key Scientific & Safety Findings (`artifacts/eval_summary_live_gpu.json` & `runs_live_gpu.csv`):**
- **Formal `ADR-033` Verdict (`n = 32 >= 30`, `14` clusters):** **`Negative`** (`verdict_reason = "c4_floor_and_gain_ceiling_failed"` — both `C4` upper CI `39.4% < 40%` floor AND paired gain `-28.1 pp [-55.6%, 0.0%]` upper CI `0.0% < 15%` fail the viability bar; `MDE(80%) = 31.38%`, `mde_80_reachable = True`).
- **Exact Paired Discordance:** Exact McNemar **`p = 0.049042`** (`both_pass = 3`, **`b_c4_only = 4`**, **`c_b1_only = 13`**, `both_fail = 12`); cluster sign-test `p = 0.289062` (`+2` pos / `-6` neg / `=6` tied clusters).
- **Complementary AI Value on Semantic Drifts (`b_c4_only = 4`):** Even at 7B scale, `C4` uniquely solved **4 semantic/structural cases** where deterministic `B1 v1` abstained (`case_08_asa_silent_value_div` [swapped src/dst IP+port], `case_09_asa_date_format_drift` [syslog -> ISO-8601 date], `case_12_asa_json_payload_wrap` [JSON metadata target], `case_24_asa_305011_nat_json_nested` [nested NAT JSON target]) — yielding a combined `B1 v1 + C4` union coverage of **`20/32 (62.5%)`**.
- **Failure Taxonomy & Zero Unsafe Escapes (`0/128`):** Every flawed 7B proposal in `C4` was caught deterministically before `awaiting_review` (`8 g5_mapping`, `4 g2_heldout`, `4 c5_rejected`, `1 g1_regression`, `1 g4_sigma`, `7 abstained`; **`g6_rejected = 0`**, **`audit_reject_rate = 0.0%`**). Removing `C3` collapsed real-LLM pass rate from **`21.9% -> 0.0%`** (`28/32` abstained, `2 g1_regression`, `1 c5_rejected`, `1 dependency_error`), proving structural localization is load-bearing on real models.
- **Why This Negative Verdict Strengthens the Project (Lecture 01/04 Scientific Rigor):** Rather than cherry-picking or tuning prompts to game a 7B model, publishing a clean `Negative` verdict proves (1) our deterministic `B1 v1` comparator is genuinely strong (`50.0%` in `0.184 s`), (2) our safety gates (`C5 + G1–G6`) allow **zero** unsafe regressions even from an under-capacity LLM, and (3) scaling up to **`Qwen3.8-27B` / `gpt-oss-20b`** on the target 64 GB MacBook Pro M5 Max (`ADR-003`, **`[PENDING MAC EXECUTION]`**) is empirically necessary rather than speculative.

---

## 8. Code-Generated Publication Figures & Tables (`6` Vector Figures + `4` Tables)

Generated cleanly from `artifacts/runs.csv` and `artifacts/runs_live_gpu.csv` via [`scripts/make_figures.py`](../scripts/make_figures.py) and [`scripts/run_t2_live_gpu.py`](../scripts/run_t2_live_gpu.py) (`reportlab_vector` native PDF + 300-DPI `fitz` PNG):

| Artifact | Size | Visual Story & Honesty Watermark |
|---|---:|---|
| [`artifacts/figures/fig1_paired_pass_rate.pdf`](../artifacts/figures/fig1_paired_pass_rate.pdf) / [`.png`](../artifacts/figures/fig1_paired_pass_rate.png) | `9,661 B` / `222,289 B` | Tier-1 `n=16` paired point-range comparison across all 4 arms with 10k cluster-bootstrap 95% CIs, `40%` viability floor, and `[TIER 1 SANDBOX — MOCKED ADAPTERS]` banner. |
| [`artifacts/figures/fig2_failure_taxonomy.pdf`](../artifacts/figures/fig2_failure_taxonomy.pdf) / [`.png`](../artifacts/figures/fig2_failure_taxonomy.png) | `4,553 B` / `189,229 B` | Tier-1 `n=16` colorblind-safe Viridis tile heatmap (`method x failure_category`). |
| [`artifacts/figures/fig3_latency_ecdf.pdf`](../artifacts/figures/fig3_latency_ecdf.pdf) / [`.png`](../artifacts/figures/fig3_latency_ecdf.png) | `4,678 B` / `190,332 B` | Tier-1 log-scale latency ECDF across arms vs `NFR-1 (200s)` & `NFR-2 (900s)` ceilings (freshly regenerated from unified `EVAL -> WRK` `runs.csv`). |
| [`artifacts/figures/fig4_pareto_frontier.pdf`](../artifacts/figures/fig4_pareto_frontier.pdf) / [`.png`](../artifacts/figures/fig4_pareto_frontier.png) | `4,163 B` / `220,072 B` | Tier-1 3-axis Pareto frontier (`p95 latency` vs `audited pass rate`, bubble radius = non-pass rate; zero-contact callout layout matching unified `runs.csv`). |
| [`artifacts/figures/fig5_live_gpu_eval.pdf`](../artifacts/figures/fig5_live_gpu_eval.pdf) / [`.png`](../artifacts/figures/fig5_live_gpu_eval.png) | `3,907 B` / `179,666 B` | **Tier-2 RTX 5090 `n=32` 4-arm paired comparison** (`B1 v1 50.0%` vs `C4 7B 21.9%`, `No-C3 0.0%`, `No-Retry 18.8%`) with 10k cluster-bootstrap CIs and `ADR-033 Negative` annotation. |
| [`artifacts/figures/fig6_live_gpu_perf.pdf`](../artifacts/figures/fig6_live_gpu_perf.pdf) / [`.png`](../artifacts/figures/fig6_live_gpu_perf.png) | `3,898 B` / `186,436 B` | **Tier-2 RTX 5090 `T2` 5-step latency & VRAM scaling** (`168 -> 12,349` prompt tokens, `TTFT 0.20 -> 1.24 s` vs `200 s` `NFR-1`, `ITL 5.43 -> 7.02 ms/tok`, peak VRAM `10,670 MiB`). |
| [`artifacts/tables/eval_summary.md`](../artifacts/tables/eval_summary.md) & [`.tex`](../artifacts/tables/eval_summary.tex) | `977 B` / `630 B` | Tier-1 `n=16` code-generated Markdown and LaTeX evaluation tables. |
| [`artifacts/tables/eval_summary_live_gpu.md`](../artifacts/tables/eval_summary_live_gpu.md) & [`.tex`](../artifacts/tables/eval_summary_live_gpu.tex) | `868 B` / `969 B` | Tier-2 RTX 5090 `n=32` code-generated Markdown and LaTeX evaluation tables. |

---

## 9. Supply-Chain SBOM, Transitive Lockfile, Offline Policy Audit & Strict Verifier Bundle

- **CycloneDX 1.5 SBOM ([`artifacts/sbom.cdx.json`](../artifacts/sbom.cdx.json), `30,228 B`) & Offline Policy Audit ([`artifacts/dep_audit.json`](../artifacts/dep_audit.json), `4,192 B`):**
  - `audit_mode: "offline_policy_audit_only"`, `network_calls_made: false` (`--allow-network` opt-in available for live `pip-audit` advisory scanning — zero live online CVE database scan is claimed during offline builds), `sbom_scope: "transitive_closure"`.
  - **`50` transitive CycloneDX 1.5 components** captured and cross-verified 1-to-1 against all three lockfiles:
    1. **[`requirements-transitive.lock`](../requirements-transitive.lock):** **`50/50`** exact transitive pins matched (`transitive_lockfile_present: true`, `transitive_lockfile_pins_checked: 50`, `transitive_lockfile_mismatches: []`).
    2. **[`requirements.lock`](../requirements.lock):** **`18/18`** direct pins matched verbatim including **`setuptools==84.0.0`** (clearing legacy CVE-2024-6345 & CVE-2025-47273 from `65.5.0`).
    3. **[`requirements-api.lock`](../requirements-api.lock):** **`6/6`** slim runtime pins matched (`api_lockfile_forbidden_found: []` — zero dev/test/PDF/build packages inside the runtime Docker container; `Dockerfile` builder installs `-r requirements-api.lock -c requirements-transitive.lock`, verified conflict-free via `pip install --dry-run`).
  - **`0` banned packages**; **`0` errors / `0` warnings**.
- **Strict Submission Verifier ([`artifacts/verification_report.json`](../artifacts/verification_report.json), `1,971 B` & [`artifacts/archive_summary.json`](../artifacts/archive_summary.json), `475 B`):**
  - Command: `python tools/verify_submission.py --strict --build-zip artifacts/validation-artifacts.zip`
  - Result: **`PASS` (`ok=True`, `strict=True`, `0` errors, `0` warnings)** across all **14 verification checks** — including live PDF page/section validation (`implementation_report_pdf: ok`, **`page_count=13`** matching the 13-page Report PDF), transitive lockfile verification (`transitive_lockfile_pins_checked: 50`, `transitive_lockfile_mismatches: 0`), and automated XML metadata sanitization verification (`xml_metadata_sanitized: ok` confirming `hostname="redacted-host"` in `pytest.xml` [`82,977 B`] and `<source>.</source>` in `coverage.xml` [`630,458 B`], both tracked in Git).
  - Archive: [`artifacts/validation-artifacts.zip`](../artifacts/validation-artifacts.zip) — **`1,100,069 B`**, **`30` verified payload members** (Tier-1 + Tier-2 RTX 5090 artifacts: `pytest.xml` `82,977 B`, `coverage.xml` `630,458 B`, `runs.csv` `23,229 B`, `eval_summary.json` `7,786 B`, `mutation_report.json` `33,859 B`, `chaos_report.json` `4,853 B`, `iac_audit.json` `965 B`, `sbom.cdx.json` `30,228 B`, `dep_audit.json` `4,192 B`, `verification_report.json` `1,971 B`, `t2_live_gpu_profile.json` `3,867 B`, `nfr11_bundle_gate.json` `52,690 B`, `eval_summary_live_gpu.json` `9,171 B`, `runs_live_gpu.csv` `64,875 B`, all 6 PDF+PNG figures, all 4 tables) + POSIX `MANIFEST.sha256` (`31` zip entries total), archive SHA-256 `sha256:9219dd8b5a68b58692c6e99b59d704dcb0d160bccaf1d736b390cb596d69d669`, manifest SHA-256 `sha256:aceaec629ef20d6a70101dc03c50bd7ab19cf2d7f3e60cfbc4ef139ff13be6cd`, `verification_report_sha256_matches_zip: true`.
- **8-Stage Pipeline (`python tools/tasks.py all`) & Turnkey Live Demo (`python tools/tasks.py demo`):** All **8 stages** (`check-arch -> test -> infra-plan -> chaos -> figures -> sbom -> demo -> verify`) PASS; turnkey live demo executes **`7/7` stages PASS (`9.62 s`, `api_token_ok: true`, incl. `8/8` Chaos)** on live loopback `http://127.0.0.1:8000`.

---

## 10. Multi-Wave Adversarial Red-Team, Post-Audit & Complete-Fixes Ledger (`Wave B3`, `RT1–RT5`, `Tier A+B+C`, `96c5cf1`)

Beyond baseline unit and contract tests (`341` tests), the codebase underwent **6 adversarial red-team/stress waves (`c86f4a4..c992156`)**, a **3-tier post-audit architectural & real-hardware campaign (`2e36d70..b4b6a3b`)**, a **master polish & Win64 RSS wave (`79010a8..4726a27`)**, and the **complete-fixes final seal (`96c5cf1`)**, lifting the test suite from **`341 -> 584` tests (`+243`, across `31` modules)**, combined coverage to **`91.23%`** (ALL `40/40` modules strictly `>= 83.4%` exact), AST mutation kill to **`100/100 (100.0%, 0 timeouts)` across ALL `34/34` functional modules (`min=2`/`max=6`)**, chaos drills to **`8/8` (incl. 2 real OS hard-kill drills)**, `E501 <= 100` & `C901 <= 20` violations to **`0`**, functions `> 150` LOC to **`0`** (`max = 146`), and function docstring coverage to **`927/927 = 100.0%`**:

| Wave / Round | Commit(s) | Orthogonal Attack Surface & Engineering Scope | Key Verified Outcome |
|---|---|---|---|
| **Wave B3** | `c86f4a4` | Independent full-codebase audit (`C1–C3`, `H1–H7`, `M1–M7`, `L1–L5`: `delete-expired` containment, `ack` CAS digests, concurrent revocation commit, `search_pass` vs `held_out` split, HTTP oversize -> `C5`, fail-closed `approve`) | **22** real defects closed; `+19` tests (`341 -> 360`) |
| **Round 1 (`RT1`)** | `0660a1b`, `afcbf58` | **Offensive Security, Fuzzing & Injection** (`362` live fuzz cases: API backup/export containment, C5+C6 ReDoS & Grok billion-laughs cap, Zip-Slip/duplicate zip, C5 `RecursionError`/`1e400`/surrogate & worker deadlock net, pre-body auth + `1 MiB` cap, evidence zip redaction, loopback `Host` header, `$ -> \Z`) | **15** exploits closed; `+26` tests (`test_rt1_security_fuzz.py`) |
| **Round 2 (`RT2`)** | `121a8bf` | **Concurrency, ACID Crash-Recovery & Scale** (12/16-thread, 2-process, 1,000-log torture: TX-2 revocation TOCTOU, non-LF torn-tail outbox, `activation.lock -> outbox.lock` snapshot atomicity, Win32 `kernel32.LockFileEx`, lock-free `os.link` CAS, atomic `.tmp_snapshot_*`) | **10** concurrency bugs closed; `+11` tests (`test_rt2_concurrency_crash.py`) |
| **Round 3 (`RT3`)** | `dee3e45` | **AI Gates Evasion, 10-Processor Fidelity, Sigma & Stats** (`_`-prefix field smuggling in G2/G5/C5, `ADR-033` `symmetric_verdict`, Java `date` `SSSSSS` crash, G5 scalar-on-object/calendar/int-width/port, G2 empty-oracle, G6 Thompson ReDoS, full-span Sigma tokenizer/modifiers, `MockES` shadowing) | **20** domain bugs closed; `+19` tests (`test_rt3_*.py`) |
| **Round 4 (`RT4`)** | `a9a0f70` | **Black-Box Live Loopback HTTP/CLI, Socket Torture & Meta-Security** (`Dockerfile` runtime fix, `scan -> CaseBundle`, `DockerESAdapter` non-2xx/RBAC, `HttpLLMAdapter` Slowloris deadline, corrupt SQLite fail-closed, CLI URL quoting/3xx/`--offset`, **`17` `ast_check.py`** + **`11` `validate_iac.py`** evasions) | **16** runtime/meta-security bugs closed; `+41` tests (`test_rt4_*.py`, `test_tools_and_iac.py`) |
| **Round 5 (`RT5`)** | `c992156` | **5-Cycle Persistent Multi-Stream Soak & 42-Mutant Expansion** (5 continuous ASA+Fortinet+OOB+rollback+cold-restart cycles, 0-FD-leak cleanup, `M035–M042` + closed `M037` short-circuit gap) | **`42/42 (100%)`** mutation kill; `+3` tests (`460` total) |
| **Tier A+B Wave 1–3** | `2e36d70`, `3592a94`, `378d77e`, `ec81b25`, `8184124` | **Post-Audit Architecture, Security, Packaging & Verification Hardening** (`core/grok_mapping.py` L0 & `core/control_plane.py` L4, God-function decomposition, ES 9.x `pipeline_substitutions` + fail-closed TLS, live `rsigma 0.23.0` NDJSON, `C1` fill-rate drop, `lifespan` `startup_check()`, `api_token_ok`, `sigma_rules_path` jail, `M014` killed, `50/50` true mutation kills [`0` timeouts], `setuptools==84.0.0`, `requirements-api.lock`, Compose `profiles: ["es"]`, non-root `mock-llm`, `var.tmpfs_mode`, `ADR-033` `n >= 30` + exact McNemar/sign-test, sanitized XMLs) | `90.10%` combined cov (`40/40 >= 80%`), `50/50` true kills (`0` timeouts), `563` tests |
| **Tier C Live-GPU** | `7cecd57`, `a7ca2ba`, `b4b6a3b`, `ca39a64`, `b37a9a7` | **Multi-Vendor `n = 32` Corpus, Components `#17`/`#21`, Viva Sheet & Real RTX 5090 Execution** (`case_17..case_32`, `scripts/run_t2_live_gpu.py`, `scripts/startup_mac.sh`, `scripts/tag_release.py`, `docs/VIVA_CODE_WALKTHROUGH.md`, **2 real-hardware LM Studio / GBNF bugs caught & fixed live** in `a7ca2ba`, full `T2` + `NFR-11` 96-call + `n = 32` 4-arm artifacts in `b4b6a3b`, sealed 30-member archive) | Real RTX 5090 `T2` PASS (`<= 1.24 s`), `NFR-11` honest veto (`81.25%`), `n=32` honest `Negative` (`0` unsafe escapes); `564` tests |
| **Post-Regrade & Master Polish *(Historical Progression)*** | `79010a8`, `ac9b4c7`, `75d5163` | **Permanent `C901 <= 20` & `100%` Docstrings, True `EVAL -> WRK` Unification, Async 5-Second Watchdog & Live POSIX RSS, Compose HTTP Mock-LLM Wiring, Full Deduplication, Full Transitive Lockfile & All-Module `85/85` Mutation** (fixed G5 `"error": None` skip & `startup_mac.sh --factory`; unified `evaluator.py -> RepairWorker.run_benchmark_arm_job()`; added `_MemoryWatchdog` daemon thread & live `VmRSS`/`ps -o rss=`/`WorkingSetSize`; wired `WORKBENCH_USE_HTTP_MOCK_LLM=1` + `HttpLLMAdapter(..., declare_mock=True)`; deduplicated `_load_env_sha256` 6->1, `schemas.check_json_depth`, `db.project_alarm_state_from_rows`, `config.default_stream_fixtures`; lifted `es_docker.py` `79.82% -> 99.08%`; added 50-pin `requirements-transitive.lock`; expanded AST mutation to **`85/85`** across all **`34/34`** functional modules) | `577/577` PASS (`29` modules), `91.13%` cov (historical progression step before Win64 RSS fix) |
| **Win64 RSS Handle Typing *(Historical Progression)*** | `b639936`, `4726a27` | **Explicit Win64 `ctypes` Handle Typing (`core/platform_io.py::_sample_windows_process_rss_bytes`) & Lockstep Doc Sync** (typed `GetCurrentProcess` [`restype = wintypes.HANDLE`] and `GetProcessMemoryInfo` [`argtypes`/`restype`], verified live returning `22,269,952` bytes on Win64 + `tests/unit/test_platform_io.py`) | `578/578` PASS (`30` modules), `91.14%` cov, `85/85` mut, `6/6` chaos (historical progression step before complete-fixes seal) |
| **Complete-Fixes & Final Sealed Baseline** | **`96c5cf1`** | **Permanent `E501 <= 100` & `<= 150` LOC Decomposition, Cooperative Mid-Flight `_MemoryWatchdog` Preemption, `Dockerfile -c requirements-transitive.lock`, `IMPLEMENTATION_SPEC.md §9`, `100/100` Mutation (`min=2`/`max=6` on `34/34` modules) & `8/8` Real OS Hard-Kill Chaos** (enabled `E501` permanently with `ignore = []`; decomposed all `> 145` LOC functions [max `146` LOC, `0 > 150`]; wired `breached_event`/`cancel_check`/`cancel_event` cooperative mid-flight preemption into B1 search + `HttpLLMAdapter`/`MockLLMAdapter`/`C4Adapter`/`RepairWorker` verified in `tests/unit/test_worker_and_control_plane.py` preempting stalling HTTP in `< 0.7 s` with `0` thread leaks; added `M086–M100` and OS `proc.kill()` drills **C7** & **C8**; re-ran full 8-stage `python tools/tasks.py all`) | **`584/584` PASS** (`31` modules, `250.06 s`), **`91.23%`** cov (`core/platform_io.py` **`90.49%`**, `es_docker.py` **`99.13%`**, ALL `40/40 >= 83.4%` exact), **`100/100 (100%)`** true kills (`34/34` modules, `min=2`/`max=6`, `32.55 s`), **`8/8` chaos (`5.06 s`, C7 `0.610 s`, C8 `0.234 s`)**, **`7/7` demo (`9.62 s`)**, **`E501<=100` & `C901<=20` `0` errors**, **`0` funcs `> 150` LOC**, **`927/927 = 100.0%` docstrings**, **`1,100,069 B`** 30-member archive (`page_count=13`) |

---

## 11. Tier-2 Apple Silicon Hardware Benchmarks Marked `[PENDING MAC EXECUTION]`

The following target-host evaluations require an Apple Silicon MacBook Pro M5 Max (`64 GB` unified memory, `arm64`) and are **explicitly unexecuted** (zero Mac metrics fabricated; our RTX 5090 CUDA/Windows results in §7 do **not** substitute for Apple Silicon Metal memory or macOS `pf` enforcement):
1. **`T2` Real Target-Model Benchmark (`Qwen3.8-27B Q4_K_M` vs `gpt-oss-20b` on Metal):** `30` prompts (~13.5k tokens) + `>= 30 min` sustained run logging live `TTFT`, `ITL`, `iogpu.wired_limit_mb`, swap delta, `NFR-11` `>= 29/30` Bundle Gate, and GBNF compile (`configs/model.lock.json`).
2. **`T1-Mac` & `T5` Live ES 9.5.5 `arm64` + `elastic-package 0.126.4`:** Live `DockerESAdapter` + `>= 20` differential oracle cases on a throwaway ES node.
3. **Live `rsigma 0.23.0` Binary Execution:** Native Rust `rsigma` CLI execution alongside the verified 15-rule Sigma YAML corpus.
4. **`T4` macOS `pf` / `pflog0` Egress Witness & `_assistant`/`_llama` `EACCES` Isolation:** Live host + Docker-VM positive egress probes using [`configs/ops/pf.conf`](../configs/ops/pf.conf) & [`scripts/startup_mac.sh`](../scripts/startup_mac.sh).
5. **`T9` APFS Encrypted SSD Restore Drill & Live Human `T11` Canary Session:** Full backup restore timing (`<= 10 min`) and live human operator review calibration (`human_audit_rejected` currently `None`).
