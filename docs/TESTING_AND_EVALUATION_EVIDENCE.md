# Testing, Verification & Evaluation Evidence (`MAAI-7102-002`)

**Project:** `parser-repair` (`v1.0.0`) · **Student:** Ahmed Mohamed Alhashmi (`26021248`) · **Instructor:** Professor Manzoor  
**Repository Baseline:** `HEAD = b4b6a3b` (`28` atomic Conventional Commits `b4fb191..b4b6a3b`)  
**Source Artifacts:**
- **Tier-1 Offline Core:** [`artifacts/pytest.xml`](../artifacts/pytest.xml), [`artifacts/coverage.xml`](../artifacts/coverage.xml), [`artifacts/mutation_report.json`](../artifacts/mutation_report.json), [`artifacts/chaos_report.json`](../artifacts/chaos_report.json), [`artifacts/eval_summary.json`](../artifacts/eval_summary.json), [`artifacts/runs.csv`](../artifacts/runs.csv), [`artifacts/tables/eval_summary.md`](../artifacts/tables/eval_summary.md), [`artifacts/iac_audit.json`](../artifacts/iac_audit.json), [`artifacts/dep_audit.json`](../artifacts/dep_audit.json), [`artifacts/sbom.cdx.json`](../artifacts/sbom.cdx.json), [`artifacts/verification_report.json`](../artifacts/verification_report.json), [`artifacts/archive_summary.json`](../artifacts/archive_summary.json)
- **Tier-2 Local Live-GPU (`RTX 5090`):** [`artifacts/t2_live_gpu_profile.json`](../artifacts/t2_live_gpu_profile.json), [`artifacts/nfr11_bundle_gate.json`](../artifacts/nfr11_bundle_gate.json), [`artifacts/eval_summary_live_gpu.json`](../artifacts/eval_summary_live_gpu.json), [`artifacts/runs_live_gpu.csv`](../artifacts/runs_live_gpu.csv), [`artifacts/tables/eval_summary_live_gpu.md`](../artifacts/tables/eval_summary_live_gpu.md), [`artifacts/figures/fig5_live_gpu_eval.png`](../artifacts/figures/fig5_live_gpu_eval.png), [`artifacts/figures/fig6_live_gpu_perf.png`](../artifacts/figures/fig6_live_gpu_perf.png)

> **Multi-Tier Honesty Banner:** **`[TIER 1 SANDBOX + TIER 2 LOCAL LIVE-GPU RTX 5090; LIVE MAC M5 MAX PENDING]`**  
> Every figure, percentage, SHA-256 digest, and timing below is read verbatim from the machine-generated JSON/XML/CSV artifacts committed through `HEAD = b4b6a3b` (zero invented numbers). Tier-1 offline verification uses real-logic deterministic offline adapters (`MockESAdapter`, `MockLLMAdapter`, offline 15-rule `RSigmaRunner`) with `adapter_is_mock=True` and `rsigma_is_mock=True`. Section 7 reports **real local GPU LLM execution** (`NVIDIA GeForce RTX 5090 32 GB`, `qwen2.5-coder-7b-instruct Q4_K_M`, `llm_is_mock=False`, `es_is_mock=True`, `rsigma_is_mock=True`, clean checkout `a7ca2ba`). Live Apple Silicon MacBook Pro M5 Max runs remain explicitly unexecuted in §11 as **`[PENDING MAC EXECUTION]`**.

---

## 1. Automated Test Pyramid (`564` Live Tests; `563/563` in Sanitized `pytest.xml` + `1` Live-GPU GBNF Test)

Executed via `python tools/tasks.py test` (`pytest --cov=parser_repair --cov-branch --cov-fail-under=85 --junitxml=artifacts/pytest.xml`; tracked sanitized [`artifacts/pytest.xml`](../artifacts/pytest.xml) from `8184124` records **`563 passed, 0 failed, 0 skipped`** in **`216.322 s`** with `hostname="redacted-host"`, and commit `a7ca2ba` added **`+1`** live-GPU regression test `test_http_llm_adapter_lmstudio_200_error_fallback_and_gbnf_normalize` in `tests/unit/test_tier2_live_tools.py`, bringing the live suite at `HEAD = b4b6a3b` to **`564` tests** across **`29` test modules** and **`7` categories**):

| Test Pyramid Layer | Test File(s) | `pytest.xml` (`8184124`) | Live Suite (`HEAD`) | Key Verified Properties |
|---|---|---:|---:|---|
| **Contract — SQLite DDL & Triggers** | [`tests/contract/test_schema_sql_89.py`](../tests/contract/test_schema_sql_89.py) | **101** | **101** | All 9 tables, 23 triggers, 9 indexes, 11 `JobState` checks, `jobs.reason_code=NULL` invariants, `jobs_identity_immutable`, `one_inflight_activation` `T12b` sequence, monotonic `WITH tainted_parsers` CTE (`P2 -> P1 -> P0 -> []`). |
| **Contract — JSON Schemas & Parity** | [`tests/contract/test_json_schemas_36.py`](../tests/contract/test_json_schemas_36.py) | **42** | **42** | All 14 Draft 2020-12 schemas, pure-stdlib RFC 3339 `date-time` `FormatChecker`, `$ -> \Z` strict anchors, `C5Rejection.path=""` root pointer, `RunRecord.metrics` mock booleans, `sha256_hex` vs `sha256_prefixed`, 10-processor allowlist parity. |
| **Unit — Storage Spine (L0–L1)** | [`tests/unit/test_storage_spine.py`](../tests/unit/test_storage_spine.py) | **22** | **22** | `platform_io` locks (`fcntl` / Win32 `kernel32.LockFileEx`), lock-free `os.link` `0o444` CAS, `0o600` secret checks, `db.py` WAL + `BEGIN IMMEDIATE` + `json_extract` hot-path, `outbox.py` `O(1)` tail-seek + binary-LF chain. |
| **Unit — Adapters & Sigma Engine** | [`tests/unit/test_adapters.py`](../tests/unit/test_adapters.py) (`16`), [`tests/unit/test_rsigma_runner.py`](../tests/unit/test_rsigma_runner.py) (`7`) | **23** | **23** | Real 10-processor `es_mock`, `es_docker` ES 9.x `pipeline_substitutions` + fail-closed TLS + non-2xx `M042`, `llm_mock` scenarios + `/tokenize`, `llm_http` loopback + 64 KiB cap, live `rsigma 0.23.0` nested NDJSON contract + 15-rule Sigma YAML matcher (`M037`). |
| **Unit — Pipeline `C1–C5`** | [`tests/unit/test_c1_c3_repair_case.py`](../tests/unit/test_c1_c3_repair_case.py) (`13`), [`tests/unit/test_c4_c5.py`](../tests/unit/test_c4_c5.py) (`30`) | **43** | **43** | `C1` `<= 1%` drift & batch fill-rate drop `>= 5 pp` (`M045`), `C2` `>= 3` held-out first (`M046`), `C3` value-divergence top-3 (`M047`), `RepairCase` pre-charge token check, `C4` `<data>` escaping (`M048`), `C5` 10-code precedence, shared 43-macro `grok_mapping.py` & metadata restore. |
| **Unit — Gates `C6/C7`, `B1 v1`, Evaluator** | [`tests/unit/test_gates_c6_c7.py`](../tests/unit/test_gates_c6_c7.py) (`15`), [`tests/unit/test_b1_evaluator.py`](../tests/unit/test_b1_evaluator.py) (`16`) | **31** | **31** | `G1–G6` (`G3=N/A`, `G5 _count==0`, `G4` missing Sigma fail-closed, `G6` ReDoS), fast-fail 3-tier `B1 v1` (`M044`), 10k cluster-bootstrap CIs across all 4 arms, exact McNemar & cluster sign-test, `mde_80_reachable`, strict `ADR-033` `n >= 30` symmetric verdict (`M041`). |
| **Unit — Release `C8/C9`, Control Plane, Ops, Tools & IaC** | [`tests/unit/test_c8_c9_ops.py`](../tests/unit/test_c8_c9_ops.py) (`23`), [`tests/unit/test_control_plane_edges.py`](../tests/unit/test_control_plane_edges.py) (`5`), [`tests/unit/test_tools_and_iac.py`](../tests/unit/test_tools_and_iac.py) (`63`) | **91** | **91** | `C8` HTML/CSP/approve/baseline/revoke + `M014` stale-voided receipt fix, `C9` sole-writer/readback/CAS pre-load restore/multi-stream `ack_alarms`, `control_plane.py` edge cases (`94.29%` cov), `startup_check` (`M049`), `ast_check` (`40` files, `17` evasions), `validate_iac` (`11` evasions), `lints`, `sbom_and_audit` (`requirements-api.lock`), `verify_submission` (`14` checks incl. PDF & XML sanitization). |
| **Unit — Tier-2 Live-GPU Tooling, Extended Corpus & Ops Scripts** | [`tests/unit/test_tier2_live_tools.py`](../tests/unit/test_tier2_live_tools.py) (`67` -> `68` in `a7ca2ba`) | **67** | **68** | Extended 16-case multi-vendor gold-repair corpus (`case_17..case_32`), `HttpLLMAdapter` SSE `TTFT`/`ITL` profiler + LM Studio HTTP-200 error fallback + `normalize_gbnf_schema()`, `scripts/run_t2_live_gpu.py`, Component `#17` (`scripts/startup_mac.sh`), Component `#21` (`scripts/tag_release.py`). |
| **Integration — API, ES, `T6`, `T7`** | [`tests/integration/test_api_fastapi.py`](../tests/integration/test_api_fastapi.py) (`12`), [`test_es_access.py`](../tests/integration/test_es_access.py) (`3`), [`test_outbox_crash_t7.py`](../tests/integration/test_outbox_crash_t7.py) (`6`), [`test_reconcile_t6.py`](../tests/integration/test_reconcile_t6.py) (`2`) | **23** | **23** | All 21 FastAPI routes (`lifespan` `startup_check`, `api_token_ok`, `sigma_rules_path` jail, async `202` `re-attempt`, `_replay_receive` disconnect, `testserver` gate), CLI HTTP+direct modes, `l15-read` `403` PUT denial, `T7` torn-write vs flushed tamper, `T6` OOB write. |
| **Adversarial — Injection, ReDoS, Unsafe, `T11`, `RT1`, `RT3`** | [`tests/adversarial/test_prompt_injections.py`](../tests/adversarial/test_prompt_injections.py) (`26`), [`test_redos_bank.py`](../tests/adversarial/test_redos_bank.py) (`10`), [`test_unsafe_controls.py`](../tests/adversarial/test_unsafe_controls.py) (`2`), [`test_t11_canary_harness.py`](../tests/adversarial/test_t11_canary_harness.py) (`3`), [`test_rt1_security_fuzz.py`](../tests/adversarial/test_rt1_security_fuzz.py) (`26`), [`test_rt3_gates_es_sigma.py`](../tests/adversarial/test_rt3_gates_es_sigma.py) (`10`), [`test_rt3_pipeline_eval.py`](../tests/adversarial/test_rt3_pipeline_eval.py) (`9`) | **86** | **86** | Prompt-injection & canary exfil (`0` leaks), ReDoS bank + Grok billion-laughs + Thompson ReDoS, 6-class unsafe controls, `T11` canary Wilson CI, `RT1` 362-case security fuzzing, `RT3` `_`-prefix smuggling, empty-oracle, full-span Sigma, 10-processor ES & `ADR-033` stats. |
| **Chaos — Lecture 9 Fault Injection** | [`tests/chaos/test_chaos_fault_injection.py`](../tests/chaos/test_chaos_fault_injection.py) | **7** | **7** | Pytest wrappers for all 6 Lecture 9 chaos drills + aggregate suite verification. |
| **Stress & Soak — Concurrency, Live Torture, 5-Cycle Soak (`RT2`, `RT4`, `RT5`)** | [`tests/stress/test_rt2_concurrency_crash.py`](../tests/stress/test_rt2_concurrency_crash.py) (`11`), [`test_rt4_live_e2e_torture.py`](../tests/stress/test_rt4_live_e2e_torture.py) (`7`), [`test_rt5_full_soak.py`](../tests/stress/test_rt5_full_soak.py) (`2`) | **20** | **20** | 12/16-thread & 2-process Win32 `LockFileEx`/`os.link`/TOCTOU/torn-tail/1,000-log stress (`RT2`), live loopback `uvicorn` + subprocess CLI + hostile Slowloris + corrupt SQLite torture (`RT4`), 5-cycle persistent soak + 0-FD-leak cleanup (`RT5`). |
| **End-to-End — Full ASA Lifecycle** | [`tests/e2e/test_e2e_asa_lifecycle.py`](../tests/e2e/test_e2e_asa_lifecycle.py) | **7** | **7** | All 11 job states, `C4`/`B1 v1`/`--manual`, `C5` retry, `re-attempt`, `abstained`, `gates_failed`, `superseded`, `activation_failed` + reinstall, `activated`, `delete-expired`, `export-evidence`. |
| **TOTAL** | **29 test modules (7 categories)** | **`563`** | **`564`** | **`563 passed, 0 failed, 0 skipped` (`216.322 s`) in `pytest.xml` + `1` live-GPU GBNF test (`a7ca2ba`)** |

---

## 2. Full 40-Module Branch & Line Coverage (`90.10%` Combined; All 40/40 Modules `>= 80%`)

Exact totals parsed verbatim from tracked, sanitized [`artifacts/coverage.xml`](../artifacts/coverage.xml) (`<source>.</source>`, zero host-path leaks):
- **Statements (Lines):** **`11,482 / 12,377`** covered (**`92.77%`** line rate, `895` missed)
- **Branches:** **`4,277 / 5,114`** covered (**`83.63%`** branch rate, `735` partial branch lines)
- **Combined Line + Branch Coverage:** **`90.10%`** (`15,759 / 17,491` — exceeds both the `80%` Lecture 8 floor and the `85%` CI gate by `+5.10 pp`)
- **Per-Module Floor (`40/40 >= 80%`):** Every single one of all **40/40 modules** achieves **`>= 80%`** statement coverage (minimum `83.77%` on `adapters/es_docker.py`) AND **`>= 80%`** `pytest-cov` rounded combined `Cover` (minimum exact combined `79.82%` / `80%` rounded on `adapters/es_docker.py`; `39/40` modules exceed `81.27%` exact combined, including `core/control_plane.py` at **`94.29%`**, `core/c9_release.py` at **`97.86%`**, and `core/startup_check.py` at **`98.31%`**).

| Module (`src/parser_repair/...`) | Stmts | Miss | Branch | BrPart | Line% | Branch% | Exact Comb% | `pytest-cov` Cover |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `__init__.py` | 7 | 0 | 0 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `adapters/__init__.py` | 3 | 0 | 0 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `adapters/base.py` | 36 | 0 | 0 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `adapters/es_docker.py` | 154 | 25 | 64 | 13 | 83.77% | 70.31% | 79.82% | **80%** |
| `adapters/es_mock.py` | 1,095 | 17 | 506 | 28 | 98.45% | 94.47% | 97.19% | **97%** |
| `adapters/llm_http.py` | 526 | 61 | 158 | 29 | 88.40% | 81.65% | 86.84% | **87%** |
| `adapters/llm_mock.py` | 467 | 44 | 218 | 42 | 90.58% | 78.90% | 86.86% | **87%** |
| `api/__init__.py` | 3 | 0 | 0 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `api/app.py` | 447 | 45 | 126 | 18 | 89.93% | 84.13% | 88.66% | **89%** |
| `api/models.py` | 196 | 1 | 4 | 1 | 99.49% | 75.00% | 99.00% | **99%** |
| `cli/__init__.py` | 9 | 0 | 2 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `cli/main.py` | 597 | 16 | 194 | 11 | 97.32% | 94.33% | 96.59% | **97%** |
| `config.py` | 254 | 13 | 66 | 10 | 94.88% | 84.85% | 92.81% | **93%** |
| `core/__init__.py` | 1 | 0 | 0 | 0 | 100.00% | 100.00% | 100.00% | **100%** |
| `core/b1_baseline.py` | 360 | 35 | 206 | 34 | 90.28% | 77.67% | 85.69% | **86%** |
| `core/backup.py` | 143 | 10 | 44 | 12 | 93.01% | 72.73% | 88.24% | **88%** |
| `core/c1_monitor.py` | 273 | 26 | 132 | 20 | 90.48% | 81.82% | 87.65% | **88%** |
| `core/c2_store.py` | 363 | 39 | 134 | 20 | 89.26% | 82.09% | 87.32% | **87%** |
| `core/c3_localizer.py` | 285 | 23 | 182 | 27 | 91.93% | 80.77% | 87.58% | **88%** |
| `core/c4_adapter.py` | 103 | 6 | 30 | 6 | 94.17% | 80.00% | 90.98% | **91%** |
| `core/c5_linter.py` | 1,177 | 92 | 768 | 90 | 92.18% | 87.24% | 90.23% | **90%** |
| `core/c6_c7_gates.py` | 812 | 67 | 442 | 84 | 91.75% | 79.64% | 87.48% | **87%** |
| `core/c8_report.py` | 241 | 21 | 64 | 15 | 91.29% | 76.56% | 88.20% | **88%** |
| `core/c9_release.py` | 391 | 2 | 124 | 9 | 99.49% | 92.74% | 97.86% | **98%** |
| `core/cas.py` | 145 | 23 | 42 | 6 | 84.14% | 76.19% | 82.35% | **82%** |
| `core/control_plane.py` | 394 | 11 | 184 | 22 | 97.21% | 88.04% | 94.29% | **94%** |
| `core/db.py` | 410 | 28 | 112 | 16 | 93.17% | 83.93% | 91.19% | **91%** |
| `core/es_access.py` | 49 | 4 | 6 | 2 | 91.84% | 66.67% | 89.09% | **89%** |
| `core/evaluator.py` | 626 | 49 | 186 | 33 | 92.17% | 77.96% | 88.92% | **89%** |
| `core/evidence_export.py` | 322 | 29 | 162 | 26 | 90.99% | 83.95% | 88.64% | **89%** |
| `core/grok_mapping.py` | 371 | 36 | 200 | 29 | 90.30% | 80.50% | 86.87% | **87%** |
| `core/outbox.py` | 316 | 32 | 120 | 19 | 89.87% | 79.17% | 86.93% | **87%** |
| `core/platform_io.py` | 249 | 35 | 98 | 26 | 85.94% | 69.39% | 81.27% | **81%** |
| `core/reconcile.py` | 122 | 15 | 48 | 11 | 87.70% | 72.92% | 83.53% | **84%** |
| `core/repair_case.py` | 87 | 5 | 22 | 6 | 94.25% | 72.73% | 89.91% | **90%** |
| `core/rsigma_runner.py` | 373 | 30 | 196 | 30 | 91.96% | 82.65% | 88.75% | **89%** |
| `core/schemas.py` | 130 | 9 | 42 | 6 | 93.08% | 85.71% | 91.28% | **91%** |
| `core/startup_check.py` | 268 | 1 | 86 | 5 | 99.63% | 94.19% | 98.31% | **98%** |
| `core/worker.py` | 488 | 44 | 140 | 28 | 90.98% | 74.29% | 87.26% | **87%** |
| `errors.py` | 84 | 1 | 6 | 1 | 98.81% | 83.33% | 97.78% | **98%** |
| **TOTAL (40 modules)** | **12,377** | **895** | **5,114** | **735** | **`92.77%`** | **`83.63%`** | **`90.10%`** | **`90%`** |

---

## 3. Static Analysis, Architectural Conformance & IaC Gates

| Gate Tool | Scope Checked | Verified Result |
|---|---|---|
| `ruff check src/parser_repair tests tools scripts` | Rules `E, F, I, B, UP, S, SIM` (`py311`) | **`0` errors** |
| `mypy src/parser_repair` (`strict = true`) | All **40** source modules | **`0` issues** |
| [`tools/ast_check.py`](../tools/ast_check.py) | All **40** source modules against all **8** `ADR-020` rules (5-layer DAG acyclicity incl. `core/grok_mapping.py` L0 & `core/control_plane.py` L4, sole `C9` write chokepoint, `.put_pipeline(` ban, 0 `pickle`/`eval`/`exec`/`yaml.load`/`shell=True`, lean `core/`, sole `sqlite3.connect`, sole `run_records.jsonl` writer — hardened against **`17` AST evasion vectors**) | **`PASS` (`40` files, `0` violations)** |
| [`tools/lints.py`](../tools/lints.py) | `16/16` immutable `docs/specs/*` SHA-256 digests, `14` Draft 2020-12 schemas, live SQLite `schema.sql` (`9` tables / `23` triggers / `9` indexes), `10` allowlisted processors, `30` closed `ReasonCode`s, `11` `JobState`s, Mermaid raw HTML tag ban under `docs/` | **`PASS` (`0` errors)** |
| [`tools/validate_iac.py`](../tools/validate_iac.py) ([`artifacts/iac_audit.json`](../artifacts/iac_audit.json)) | `infra/terraform/{main,outputs,variables,versions}.tf` + `terraform.tfvars.example` (`kreuzwerker/docker`, 0 cloud providers, `tmpfs_mode_bound_to_var: true`); `compose.yaml` (`4` services: `eval-es`/`sandbox-es` under `profiles: ["es"]`, non-root `mock-llm` `user: 1000:1000`, `workbench-api`, validated via `docker compose config -q`); `Dockerfile` (2 stages, slim `requirements-api.lock`, build tools uninstalled, non-root `1000:1000`, `HEALTHCHECK` — hardened against **`11` IaC evasion vectors**) | **`PASS` (`0` errors)** *(note: `terraform_cli: not_installed` on Tier-1 Windows; HCL2 statically audited)* |

---

## 4. Non-Destructive AST Mutation Testing (`50/50 = 100.0%` True Assertion Kills, `0` Timeouts)

Source: [`artifacts/mutation_report.json`](../artifacts/mutation_report.json) generated by [`tools/mutate_check.py`](../tools/mutate_check.py) (`src_modified_in_place: false`, elapsed **`22.95 s`** [`22.953 s`], minimum threshold `85.0%`), achieving **`50/50 = 100.0%` true assertion kills** with **`0` timeouts** and **`0` survivors** across **`19` modules** (including fixing and killing **`M014`** in `core/c8_report.py::approve_receipt` line 468, eliminating all 4 prior timeouts, and adding 8 new architectural guard mutants `M043–M050`):

| Trusted Module (`src/parser_repair/...`) | Mutants | Killed (Assertion) | Timed Out | Survived | Kill Rate |
|---|---:|---:|---:|---:|---:|
| `core/c5_linter.py` (`M001–M005`, `M035`) | 6 | 6 | 0 | 0 | **100.0%** |
| `core/c6_c7_gates.py` (`M006–M010`, `M036`) | 6 | 6 | 0 | 0 | **100.0%** |
| `core/c8_report.py` (`M011–M015` incl. **`M014`**) | 5 | 5 | 0 | 0 | **100.0%** |
| `core/c9_release.py` (`M016–M020`, `M039`) | 6 | 6 | 0 | 0 | **100.0%** |
| `core/db.py` (`M021–M025`) | 5 | 5 | 0 | 0 | **100.0%** |
| `core/reconcile.py` (`M026–M029`) | 4 | 4 | 0 | 0 | **100.0%** |
| `core/outbox.py` (`M030–M034`, `M038`) | 6 | 6 | 0 | 0 | **100.0%** |
| `core/rsigma_runner.py` (`M037`) | 1 | 1 | 0 | 0 | **100.0%** |
| `core/evidence_export.py` (`M040`) | 1 | 1 | 0 | 0 | **100.0%** |
| `core/evaluator.py` (`M041`) | 1 | 1 | 0 | 0 | **100.0%** |
| `adapters/es_docker.py` (`M042`) | 1 | 1 | 0 | 0 | **100.0%** |
| `core/worker.py` (`M043`) | 1 | 1 | 0 | 0 | **100.0%** |
| `core/b1_baseline.py` (`M044`) | 1 | 1 | 0 | 0 | **100.0%** |
| `core/c1_monitor.py` (`M045`) | 1 | 1 | 0 | 0 | **100.0%** |
| `core/c2_store.py` (`M046`) | 1 | 1 | 0 | 0 | **100.0%** |
| `core/c3_localizer.py` (`M047`) | 1 | 1 | 0 | 0 | **100.0%** |
| `core/c4_adapter.py` (`M048`) | 1 | 1 | 0 | 0 | **100.0%** |
| `core/startup_check.py` (`M049`) | 1 | 1 | 0 | 0 | **100.0%** |
| `api/app.py` (`M050`) | 1 | 1 | 0 | 0 | **100.0%** |
| **TOTAL (19 modules)** | **50** | **50** | **0** | **0** | **`100.0%` (`50/50`)** |

*Notable Surgical Guard Mutants (`M014`, `M035–M050`, all killed by direct assertions with `0` timeouts):*
- **`M014`** (`c8_report.approve_receipt` line 468): stale-voided receipt rejected (`409 RECEIPT_CHANGED`) without superseding a valid newer receipt (killed in `3.813 s`).
- **`M035–M042`**: `C5` leading-`_` ban (`M035`), `G5` leading-`_` smuggling (`M036`), `RSigmaRunner` pre-eval unsupported modifier (`M037`), `outbox` non-LF tail (`M038`), `C9` TX-2 revocation race (`M039`), `evidence_export` duplicate zip member (`M040`), `ADR-033` `n_clusters < 2` (`M041`), `es_docker` non-2xx fail-closed (`M042`).
- **`M043–M050`** *(Wave 2/3 expansion)*: `worker` `refuse_run` lock (`M043`), `B1 v1` deadline budget (`M044`), `C1` fill-rate drop `>= 5 pp` (`M045`), `C2` held-out-first quarantine (`M046`), `C3` `ignore_failure` downstream tracing (`M047`), `C4` XML/Bidi delimiter escaping (`M048`), `startup_check` CAS tamper alarm (`M049`), and `api/app.py` constant-time `hmac.compare_digest` Bearer check (`M050`).

---

## 5. Lecture 9 "Break the System" Chaos Engineering (`6/6 PASS` in `4.58 s`)

Source: [`artifacts/chaos_report.json`](../artifacts/chaos_report.json) (`[TIER 1 SANDBOX CHAOS SUITE — MOCKED ADAPTERS]`, elapsed **`4.579 s`**):

| # | Scenario Name | Elapsed | Exact Verified Assertions (`artifacts/chaos_report.json`) | Status |
|---:|---|---:|---|---|
| **1** | `eval_es_down_dependency_error` | `0.438s` | `health_status_code=503`, `eval_es_ok=False`, `job_state="failed"`, `job_reason_code="dependency_error"`, `receipt_created=False`, `sandbox_es_unchanged=True` | **PASS** |
| **2** | `llm_down_b1_v1_fallback` | `0.656s` | `health_status_code=503`, `llm_ok=False`, `c4_state="failed"`, `c4_reason_code="dependency_error"`, `b1_state="awaiting_review"`, `b1_reason_code=None`, `b1_gate_overall_pass=True` | **PASS** |
| **3** | `cas_tamper_refuse_run` | `0.687s` | `initial_job_state="awaiting_review"`, `startup_check_ok=False`, `startup_refuse_run=True`, `cas_verify_ok=False`, `export_error_reason="refuse_run"`, `post_jobs_status=503` | **PASS** |
| **4** | `oob_write_reconcile_restore_ack` | `0.609s` | `reconcile_ok_on_oob=False`, `reconcile_reason_code="unapproved_write"`, `refuse_run_after_oob=True`, `activate_blocked_reason="refuse_run"`, `restore_ok=True`, `post_restore_matches_p0=True`, `post_restore_reconcile_ok=True`, `refuse_run_after_ack=False` | **PASS** |
| **5** | `readback_mismatch_t12b_reinstall` | `0.625s` | `caught_reason_code="readback_mismatch"`, `job_state="activation_failed"`, `job_reason_code=None`, `failed_activate_row(seq=2, ok=0, reason_code="readback_mismatch")`, `reinstall_row(seq=3, ok=1, reason_code=None)`, `live_matches_prior_p0=True` | **PASS** |
| **6** | `double_outcome_alarm_monotonic_rollback` | `1.421s` | `distinct_revisions=True`, `first_restore_target_is_p1=True`, `second_restore_target_is_p0=True`, `third_restore_exhausted_refuse_run=True`, `revocations_count=3`, `zero_rows_deleted=True` | **PASS** |

---

## 6. Tier-1 `n = 16` Offline Sandbox Paired Benchmark & Ablation Study

> **`[TIER 1 SANDBOX BENCHMARK — MOCKED ADAPTERS; LIVE MAC T2 PENDING]`**  
> Source: [`artifacts/eval_summary.json`](../artifacts/eval_summary.json), [`artifacts/tables/eval_summary.md`](../artifacts/tables/eval_summary.md), [`artifacts/runs.csv`](../artifacts/runs.csv) (`64` rows = `16` cases x `4` arms, `8` clusters, seed `42`, `10,000` cluster-bootstrap reps across all 4 arms, total elapsed `16.062 s`).

### 6.1 Code-Generated Summary Table (Verbatim from `artifacts/tables/eval_summary.md`)

| Method                | Adapter Mode   |   Cases | Passed        | 95% Bootstrap CI   |   Abstained |   p50 Latency (s) |   p95 Latency (s) |
|:----------------------|:---------------|--------:|:--------------|:-------------------|------------:|------------------:|------------------:|
| C4 (LLM Proposer)     | MOCKED         |      16 | 15/16 (93.8%) | [78.6%, 100.0%]    |           1 |             0.209 |             0.548 |
| B1 v1 (Deterministic) | MOCKED         |      16 | 11/16 (68.8%) | [38.5%, 92.3%]     |           5 |             0.107 |             0.581 |
| C4 (No C3 Localizer)  | MOCKED         |      16 | 4/16 (25.0%)  | [0.0%, 47.4%]      |           1 |             0.193 |             0.496 |
| C4 (No C5 Retry)      | MOCKED         |      16 | 13/16 (81.2%) | [61.5%, 96.2%]     |           1 |             0.151 |             0.522 |

### 6.2 Honest `ADR-033` Statistical Framing (`artifacts/eval_summary.json`)

| Statistical Metric | Exact Value (`[TIER 1 SANDBOX]`) | Interpretation |
|---|---:|---|
| **Formal `ADR-033` Verdict (`require_min_cases=30`)** | **`Inconclusive`** (`verdict_reason="below_min_cases_n30"`) | Honest small-`n` guardrail: `evaluator.py` refuses to claim a formal `"Positive"` verdict when `n = 16 < 30`. |
| **Directional Smoke Verdict (`n=16` mock sanity)** | **`Positive`** (`directional_smoke_verdict="Positive"`) | Confirms end-to-end mechanics (`C4` 93.8% >= 40%, gain `+25.0 pp` >= 15%, CI lo `+4.0% > 0%`) separately from formal inference. |
| **`C4` Automated Gate Pass Rate** | **`93.75%`** (`15/16`, Cluster CI `[78.6%, 100.0%]`, Wilson `[71.7%, 98.9%]`) | Passes all 15 allowlist-solvable cases (14 Cisco ASA/FTD + 1 Fortinet transfer) and abstains on `case_15`. |
| **`B1 v1` Automated Gate Pass Rate** | **`68.75%`** (`11/16`, Cluster CI `[38.5%, 92.3%]`, Wilson `[44.4%, 85.8%]`) | Fast deterministic fallback (`p50 0.107 s`); abstains cleanly (`5`) on complex semantic/format repairs. |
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

1. **LM Studio HTTP-200 Error Body on `/health` and `/tokenize` (`llm_http.py:438-445`, `576-589`):** Instead of HTTP `404`/`405`, LM Studio returns **HTTP `200 OK`** with JSON `{"error": "Unexpected endpoint or method..."}` on unsupported `llama-server` routes. Fixed `health()` to detect `"unexpected endpoint"` and fall back to authenticated `GET /v1/models`, and `tokenize()` to detect `"unexpected endpoint"` / `"not found"` and fall back to local zero-network `hf_tokenizers` (`tokenizer.json`) or byte estimation.
2. **`llama.cpp` GBNF Silent Compilation Fallback on Large `maxLength` Bounds (`llm_http.py:198-245`, `605-610`):** Passing Draft 2020-12 schemas containing large `minLength`/`maxLength`/`minItems`/`maxItems` constraints (e.g., `maxLength: 2048`) caused LM Studio's bundled `llama.cpp` GBNF compiler to silently drop grammar enforcement and emit markdown-fenced unconstrained prose (HTTP `200`, `0%` raw `json_valid`). Implemented **`normalize_gbnf_schema()`** to inline `$defs` and strip only length/item metadata keys on the wire while preserving `oneOf`, `const`, `enum`, `pattern`, `required`, and `additionalProperties: false` — lifting live raw `json_valid` from **`0% -> 100%` (`96/96`)** while keeping immutable [`docs/specs/schemas/c4_raw_reply.v1.schema.json`](specs/schemas/c4_raw_reply.v1.schema.json) untouched and letting `C5 Linter` deterministically enforce every exact length/item bound on raw bytes.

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
| [`artifacts/figures/fig3_latency_ecdf.pdf`](../artifacts/figures/fig3_latency_ecdf.pdf) / [`.png`](../artifacts/figures/fig3_latency_ecdf.png) | `4,705 B` / `189,807 B` | Tier-1 log-scale latency ECDF across arms vs `NFR-1 (200s)` & `NFR-2 (900s)` ceilings. |
| [`artifacts/figures/fig4_pareto_frontier.pdf`](../artifacts/figures/fig4_pareto_frontier.pdf) / [`.png`](../artifacts/figures/fig4_pareto_frontier.png) | `4,144 B` / `219,465 B` | Tier-1 3-axis Pareto frontier (`p95 latency` vs `audited pass rate`, bubble radius = non-pass rate). |
| [`artifacts/figures/fig5_live_gpu_eval.pdf`](../artifacts/figures/fig5_live_gpu_eval.pdf) / [`.png`](../artifacts/figures/fig5_live_gpu_eval.png) | `3,907 B` / `179,666 B` | **Tier-2 RTX 5090 `n=32` 4-arm paired comparison** (`B1 v1 50.0%` vs `C4 7B 21.9%`, `No-C3 0.0%`, `No-Retry 18.8%`) with 10k cluster-bootstrap CIs and `ADR-033 Negative` annotation. |
| [`artifacts/figures/fig6_live_gpu_perf.pdf`](../artifacts/figures/fig6_live_gpu_perf.pdf) / [`.png`](../artifacts/figures/fig6_live_gpu_perf.png) | `3,898 B` / `186,436 B` | **Tier-2 RTX 5090 `T2` 5-step latency & VRAM scaling** (`168 -> 12,349` prompt tokens, `TTFT 0.20 -> 1.24 s` vs `200 s` `NFR-1`, `ITL 5.43 -> 7.02 ms/tok`, peak VRAM `10,670 MiB`). |
| [`artifacts/tables/eval_summary.md`](../artifacts/tables/eval_summary.md) & [`.tex`](../artifacts/tables/eval_summary.tex) | `977 B` / `630 B` | Tier-1 `n=16` code-generated Markdown and LaTeX evaluation tables. |
| [`artifacts/tables/eval_summary_live_gpu.md`](../artifacts/tables/eval_summary_live_gpu.md) & [`.tex`](../artifacts/tables/eval_summary_live_gpu.tex) | `868 B` / `969 B` | Tier-2 RTX 5090 `n=32` code-generated Markdown and LaTeX evaluation tables. |

---

## 9. Supply-Chain SBOM, Offline Policy Audit & Strict Verifier Bundle

- **CycloneDX 1.5 SBOM ([`artifacts/sbom.cdx.json`](../artifacts/sbom.cdx.json), `30,228 B`) & Policy Audit ([`artifacts/dep_audit.json`](../artifacts/dep_audit.json)):**
  - `audit_mode: "offline_policy_audit_only"`, `network_calls_made: false` (`--allow-network` opt-in available for live `pip-audit` advisory scanning), `sbom_scope: "transitive_closure"`.
  - **`50` transitive CycloneDX 1.5 components** captured; **`18/18` `requirements.lock` pins matched** verbatim including **`setuptools==84.0.0`** (clearing CVE-2024-6345 & CVE-2025-47273 from legacy `65.5.0`); **`6/6` slim `requirements-api.lock` runtime pins matched** (`api_lockfile_forbidden_found: []` — zero dev/test/PDF/build packages inside the runtime Docker container); **`0` banned packages**; `0` errors / `0` warnings.
- **Strict Submission Verifier ([`artifacts/verification_report.json`](../artifacts/verification_report.json) & [`artifacts/archive_summary.json`](../artifacts/archive_summary.json)):**
  - Command: `python tools/verify_submission.py --strict --build-zip artifacts/validation-artifacts.zip`
  - Result: **`PASS` (`0` errors, `0` warnings)** across all **14 verification checks** — including live PDF page/section validation (`implementation_report_pdf: ok`) and automated XML metadata sanitization verification (`xml_metadata_sanitized: ok` confirming `hostname="redacted-host"` in `pytest.xml` and `<source>.</source>` in `coverage.xml`, both now tracked in Git).
  - Archive: [`artifacts/validation-artifacts.zip`](../artifacts/validation-artifacts.zip) — **`767,998 B`**, **`20` verified artifact members** + POSIX `MANIFEST.sha256` (`21` zip entries total), archive SHA-256 `sha256:134ecbf69006ee8d163c191f712d89a8e3a4a7fa31005fb1533412fb429e24b2`, manifest SHA-256 `sha256:afc88c3c75f13b94d28e15c130dfbf500ef95316b9a7247b56c263af4c1a5bd2`, `verification_report_sha256_matches_zip: true`.
- **8-Stage Pipeline (`python tools/tasks.py all`) & Turnkey Live Demo (`python tools/tasks.py demo`):** All **8 stages** (`check-arch -> test -> infra-plan -> chaos -> figures -> sbom -> demo -> verify`) PASS; turnkey live demo executes **`7/7` stages PASS (`~9.3 s`, `api_token_ok: true`)** on live loopback `http://127.0.0.1:8000`.

---

## 10. Multi-Wave Adversarial Red-Team & Post-Audit Hardening Ledger (`Wave B3`, `RT1–RT5`, `Tier A+B+C`)

Beyond baseline unit and contract tests (`341` tests), the codebase underwent **6 adversarial red-team/stress waves (`c86f4a4..c992156`)** followed by a **3-tier post-audit architectural & real-hardware campaign (`2e36d70..b4b6a3b`)**, lifting the test suite from **`341 -> 564` tests (`+223`)**, combined coverage to **`90.10%`** (`40/40 >= 80%`), and AST mutation kill to **`50/50 (100.0%, 0 timeouts)`**:

| Wave / Round | Commit(s) | Orthogonal Attack Surface & Engineering Scope | Key Verified Outcome |
|---|---|---|---|
| **Wave B3** | `c86f4a4` | Independent full-codebase audit (`C1–C3`, `H1–H7`, `M1–M7`, `L1–L5`: `delete-expired` containment, `ack` CAS digests, concurrent revocation commit, `search_pass` vs `held_out` split, HTTP oversize -> `C5`, fail-closed `approve`) | **22** real defects closed; `+19` tests (`341 -> 360`) |
| **Round 1 (`RT1`)** | `0660a1b`, `afcbf58` | **Offensive Security, Fuzzing & Injection** (`362` live fuzz cases: API backup/export containment, C5+C6 ReDoS & Grok billion-laughs cap, Zip-Slip/duplicate zip, C5 `RecursionError`/`1e400`/surrogate & worker deadlock net, pre-body auth + `1 MiB` cap, evidence zip redaction, loopback `Host` header, `$ -> \Z`) | **15** exploits closed; `+26` tests (`test_rt1_security_fuzz.py`) |
| **Round 2 (`RT2`)** | `121a8bf` | **Concurrency, ACID Crash-Recovery & Scale** (12/16-thread, 2-process, 1,000-log torture: TX-2 revocation TOCTOU, non-LF torn-tail outbox, `activation.lock -> outbox.lock` snapshot atomicity, Win32 `kernel32.LockFileEx`, lock-free `os.link` CAS, atomic `.tmp_snapshot_*`) | **10** concurrency bugs closed; `+11` tests (`test_rt2_concurrency_crash.py`) |
| **Round 3 (`RT3`)** | `dee3e45` | **AI Gates Evasion, 10-Processor Fidelity, Sigma & Stats** (`_`-prefix field smuggling in G2/G5/C5, `ADR-033` `symmetric_verdict`, Java `date` `SSSSSS` crash, G5 scalar-on-object/calendar/int-width/port, G2 empty-oracle, G6 Thompson ReDoS, full-span Sigma tokenizer/modifiers, `MockES` shadowing) | **20** domain bugs closed; `+19` tests (`test_rt3_*.py`) |
| **Round 4 (`RT4`)** | `a9a0f70` | **Black-Box Live Loopback HTTP/CLI, Socket Torture & Meta-Security** (`Dockerfile` runtime fix, `scan -> CaseBundle`, `DockerESAdapter` non-2xx/RBAC, `HttpLLMAdapter` Slowloris deadline, corrupt SQLite fail-closed, CLI URL quoting/3xx/`--offset`, **`17` `ast_check.py`** + **`11` `validate_iac.py`** evasions) | **16** runtime/meta-security bugs closed; `+41` tests (`test_rt4_*.py`, `test_tools_and_iac.py`) |
| **Round 5 (`RT5`)** | `c992156` | **5-Cycle Persistent Multi-Stream Soak & 42-Mutant Expansion** (5 continuous ASA+Fortinet+OOB+rollback+cold-restart cycles, 0-FD-leak cleanup, `M035–M042` + closed `M037` short-circuit gap) | **`42/42 (100%)`** mutation kill; `+3` tests (`460` total) |
| **Tier A+B Wave 1–3** | `2e36d70`, `3592a94`, `378d77e`, `ec81b25`, `8184124` | **Post-Audit Architecture, Security, Packaging & Verification Hardening** (`core/grok_mapping.py` L0 & `core/control_plane.py` L4, God-function decomposition, ES 9.x `pipeline_substitutions` + fail-closed TLS, live `rsigma 0.23.0` NDJSON, `C1` fill-rate drop, `lifespan` `startup_check()`, `api_token_ok`, `sigma_rules_path` jail, `M014` killed, **`50/50`** true mutation kills [`0` timeouts], `setuptools==84.0.0`, `requirements-api.lock`, Compose `profiles: ["es"]`, non-root `mock-llm`, `var.tmpfs_mode`, `ADR-033` `n >= 30` + exact McNemar/sign-test, sanitized XMLs) | **`90.10%`** combined cov (**40/40 `>= 80%`**), **`50/50`** true kills (`0` timeouts), `0` CVEs, `563` tests |
| **Tier C Live-GPU** | `7cecd57`, `a7ca2ba`, `b4b6a3b` | **Multi-Vendor `n = 32` Corpus, Components `#17`/`#21`, Viva Sheet & Real RTX 5090 Execution** (`case_17..case_32`, `scripts/run_t2_live_gpu.py`, `scripts/startup_mac.sh`, `scripts/tag_release.py`, `docs/VIVA_CODE_WALKTHROUGH.md`, **2 real-hardware LM Studio / GBNF bugs caught & fixed live** in `a7ca2ba`, full `T2` + `NFR-11` 96-call + `n = 32` 4-arm artifacts in `b4b6a3b`) | Real RTX 5090 `T2` PASS (`<= 1.24 s`), `NFR-11` honest veto (`81.25%`), `n=32` honest `Negative` (`0` unsafe escapes); **`564` total tests** |

---

## 11. Tier-2 Apple Silicon Hardware Benchmarks Marked `[PENDING MAC EXECUTION]`

The following target-host evaluations require an Apple Silicon MacBook Pro M5 Max (`64 GB` unified memory, `arm64`) and are **explicitly unexecuted** (zero Mac metrics fabricated; our RTX 5090 CUDA/Windows results in §7 do **not** substitute for Apple Silicon Metal memory or macOS `pf` enforcement):
1. **`T2` Real Target-Model Benchmark (`Qwen3.8-27B Q4_K_M` vs `gpt-oss-20b` on Metal):** `30` prompts (~13.5k tokens) + `>= 30 min` sustained run logging live `TTFT`, `ITL`, `iogpu.wired_limit_mb`, swap delta, `NFR-11` `>= 29/30` Bundle Gate, and GBNF compile (`configs/model.lock.json`).
2. **`T1-Mac` & `T5` Live ES 9.5.5 `arm64` + `elastic-package 0.126.4`:** Live `DockerESAdapter` + `>= 20` differential oracle cases on a throwaway ES node.
3. **Live `rsigma 0.23.0` Binary Execution:** Native Rust `rsigma` CLI execution alongside the verified 15-rule Sigma YAML corpus.
4. **`T4` macOS `pf` / `pflog0` Egress Witness & `_assistant`/`_llama` `EACCES` Isolation:** Live host + Docker-VM positive egress probes using [`configs/ops/pf.conf`](../configs/ops/pf.conf) & [`scripts/startup_mac.sh`](../scripts/startup_mac.sh).
5. **`T9` APFS Encrypted SSD Restore Drill & Live Human `T11` Canary Session:** Full backup restore timing (`<= 10 min`) and live human operator review calibration (`human_audit_rejected` currently `None`).
