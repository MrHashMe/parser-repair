# Testing, Verification & Evaluation Evidence (`MAAI-7102-002`)

**Project:** `parser-repair` (`v1.0.0`) · **Student:** Ahmed Mohamed Alhashmi (`26021248`) · **Instructor:** Professor Manzoor  
**Source Artifacts:** [`artifacts/pytest.xml`](../artifacts/pytest.xml), [`artifacts/coverage.xml`](../artifacts/coverage.xml), [`artifacts/mutation_report.json`](../artifacts/mutation_report.json), [`artifacts/chaos_report.json`](../artifacts/chaos_report.json), [`artifacts/eval_summary.json`](../artifacts/eval_summary.json), [`artifacts/runs.csv`](../artifacts/runs.csv), [`artifacts/iac_audit.json`](../artifacts/iac_audit.json), [`artifacts/dep_audit.json`](../artifacts/dep_audit.json), [`artifacts/sbom.cdx.json`](../artifacts/sbom.cdx.json), [`artifacts/verification_report.json`](../artifacts/verification_report.json), [`artifacts/archive_summary.json`](../artifacts/archive_summary.json)

> **Tier-1 Honesty Banner:** **`[TIER 1 SANDBOX — MOCKED ADAPTERS; LIVE MAC T2 PENDING]`**  
> Every figure, percentage, SHA-256 digest, and timing below is verified verbatim from the machine-generated JSON/XML/CSV artifacts committed at `c992156` (baseline `b4fb191..c992156`, `16` commits). Tier-1 benchmark and chaos runs use real-logic deterministic offline adapters (`MockESAdapter`, `MockLLMAdapter`, offline 15-rule `RSigmaRunner`) with `adapter_is_mock=True` and `rsigma_is_mock=True`. Live Apple Silicon MacBook Pro M5 Max runs are explicitly listed in §10 as **`[PENDING MAC EXECUTION]`**.

---

## 1. Automated Test Pyramid (`460/460 Passed`, `0 Failed`, `0 Skipped`)

Executed via `python tools/tasks.py test` (`pytest --cov=parser_repair --cov-branch --cov-fail-under=85 --junitxml=artifacts/pytest.xml`; total duration `223.50 s` across `27` test modules and `7` categories: `143` contract, `180` unit, `18` integration, `86` adversarial, `7` chaos, `20` stress/soak, `6` E2E):

| Test Pyramid Layer | Test File(s) | Tests Passed | Key Verified Properties |
|---|---|---:|---|
| **Contract — SQLite DDL & Triggers** | [`tests/contract/test_schema_sql_89.py`](../tests/contract/test_schema_sql_89.py) | **101** | All 9 tables, 23 triggers, 9 indexes, 11 `JobState` checks, `jobs.reason_code=NULL` invariants, `jobs_identity_immutable`, `one_inflight_activation` `T12b` sequence, monotonic `WITH tainted_parsers` CTE (`P2 -> P1 -> P0 -> []`). |
| **Contract — JSON Schemas & Parity** | [`tests/contract/test_json_schemas_36.py`](../tests/contract/test_json_schemas_36.py) | **42** | All 14 Draft 2020-12 schemas, pure-stdlib RFC 3339 `date-time` `FormatChecker`, `$ -> \Z` strict anchors, `C5Rejection.path=""` root pointer, `RunRecord.metrics` mock booleans, `sha256_hex` vs `sha256_prefixed`, 10-processor allowlist parity. |
| **Unit — Storage Spine (L0–L1)** | [`tests/unit/test_storage_spine.py`](../tests/unit/test_storage_spine.py) | **22** | `platform_io` locks (`fcntl` / Win32 `kernel32.LockFileEx`), lock-free `os.link` `0o444` CAS, `0o600` secret checks, `db.py` WAL + `BEGIN IMMEDIATE`, `outbox.py` binary-LF chain. |
| **Unit — Adapters & Sigma Engine** | [`tests/unit/test_adapters.py`](../tests/unit/test_adapters.py) (`11`), [`tests/unit/test_rsigma_runner.py`](../tests/unit/test_rsigma_runner.py) (`6`) | **17** | Real 10-processor `es_mock`, `es_docker` stdin `curl` + `--cacert` + non-2xx fail-closed, `llm_mock` scenarios + `/tokenize`, `llm_http` loopback + 64 KiB cap, 15-rule Sigma YAML matcher (`|cidr`, `|re`, `|contains`, short-circuit unsupported-modifier fail-closed `M037`). |
| **Unit — Pipeline `C1–C5`** | [`tests/unit/test_c1_c3_repair_case.py`](../tests/unit/test_c1_c3_repair_case.py) (`12`), [`tests/unit/test_c4_c5.py`](../tests/unit/test_c4_c5.py) (`28`) | **40** | `C1` `<= 1%` drift & `no_input`/`es_error`, `C2` `>= 3` held-out first, `C3` value-divergence top-3, `RepairCase` pre-charge token check, `C4` `<data>` escaping & oversize->C5 routing, `C5` 10-code precedence & metadata restore. |
| **Unit — Gates `C6/C7`, `B1 v1`, Evaluator** | [`tests/unit/test_gates_c6_c7.py`](../tests/unit/test_gates_c6_c7.py) (`12`), [`tests/unit/test_b1_evaluator.py`](../tests/unit/test_b1_evaluator.py) (`14`) | **26** | `G1–G6` (`G3=N/A`, `G5 _count==0`, `G4` missing Sigma fail-closed, `G6` ReDoS), fast-fail 3-tier `B1 v1` (offline tokenizer), 10k cluster-bootstrap CI, MDE, strict `ADR-033` symmetric verdict. |
| **Unit — Release `C8/C9`, Ops, Tools & IaC** | [`tests/unit/test_c8_c9_ops.py`](../tests/unit/test_c8_c9_ops.py) (`17`), [`tests/unit/test_tools_and_iac.py`](../tests/unit/test_tools_and_iac.py) (`58`) | **75** | `C8` HTML/CSP/approve/baseline/revoke, `C9` sole-writer/readback/restore/ack, `backup`, `startup_check`, `evidence_export`, `delete-expired` confinement, `ast_check` (`17` evasion probes), `validate_iac` (`11` evasion probes), `lints`, `sbom_and_audit` (`--allow-network`), `verify_submission` Zip-Slip/symlink hardening. |
| **Integration — API, ES, `T6`, `T7`** | [`tests/integration/test_api_fastapi.py`](../tests/integration/test_api_fastapi.py) (`7`), [`test_es_access.py`](../tests/integration/test_es_access.py) (`3`), [`test_outbox_crash_t7.py`](../tests/integration/test_outbox_crash_t7.py) (`6`), [`test_reconcile_t6.py`](../tests/integration/test_reconcile_t6.py) (`2`) | **18** | All 21 FastAPI routes (`400`/`401`/`403`/`404`/`409`/`413`/`422`/`503`), CLI HTTP+direct modes, `l15-read` `403` PUT denial, `T7` torn-write recovery vs flushed tamper refusal, `T6` OOB write detection. |
| **Adversarial — Injection, ReDoS, Unsafe, `T11`, `RT1`, `RT3`** | [`tests/adversarial/test_prompt_injections.py`](../tests/adversarial/test_prompt_injections.py) (`26`), [`test_redos_bank.py`](../tests/adversarial/test_redos_bank.py) (`10`), [`test_unsafe_controls.py`](../tests/adversarial/test_unsafe_controls.py) (`2`), [`test_t11_canary_harness.py`](../tests/adversarial/test_t11_canary_harness.py) (`3`), [`test_rt1_security_fuzz.py`](../tests/adversarial/test_rt1_security_fuzz.py) (`26`), [`test_rt3_gates_es_sigma.py`](../tests/adversarial/test_rt3_gates_es_sigma.py) (`10`), [`test_rt3_pipeline_eval.py`](../tests/adversarial/test_rt3_pipeline_eval.py) (`9`) | **86** | Prompt-injection & canary exfil (`0` leaks), ReDoS bank + Grok billion-laughs + Thompson ReDoS, 6-class unsafe controls, `T11` canary Wilson CI, `RT1` 362-case security fuzzing (Zip-Slip, API DoS, Host header, redaction), `RT3` `_`-prefix smuggling, empty-oracle, full-span Sigma, 10-processor ES & `ADR-033` stats. |
| **Chaos — Lecture 9 Fault Injection** | [`tests/chaos/test_chaos_fault_injection.py`](../tests/chaos/test_chaos_fault_injection.py) | **7** | Pytest wrappers for all 6 Lecture 9 chaos drills + aggregate suite verification. |
| **Stress & Soak — Concurrency, Live Torture, 5-Cycle Soak (`RT2`, `RT4`, `RT5`)** | [`tests/stress/test_rt2_concurrency_crash.py`](../tests/stress/test_rt2_concurrency_crash.py) (`11`), [`test_rt4_live_e2e_torture.py`](../tests/stress/test_rt4_live_e2e_torture.py) (`7`), [`test_rt5_full_soak.py`](../tests/stress/test_rt5_full_soak.py) (`2`) | **20** | 12/16-thread & 2-process Win32 `LockFileEx`/`os.link`/TOCTOU/torn-tail/1,000-log stress (`RT2`), live loopback `uvicorn` + subprocess CLI + hostile `ThreadingHTTPServer` Slowloris + corrupt SQLite torture (`RT4`), 5-cycle persistent multi-stream soak + repeated deterministic benchmark + 0-FD-leak cleanup (`RT5`). |
| **End-to-End — Full ASA Lifecycle** | [`tests/e2e/test_e2e_asa_lifecycle.py`](../tests/e2e/test_e2e_asa_lifecycle.py) | **6** | All 11 job states, `C4`/`B1 v1`/`--manual`, `C5` retry, `re-attempt`, `abstained`, `gates_failed`, `superseded`, `activation_failed` + reinstall, `activated`, `delete-expired`, `export-evidence`. |
| **TOTAL** | **27 test modules (7 categories)** | **`460`** | **`460 passed, 0 failed, 0 skipped` (`223.50 s`)** |

---

## 2. Full 38-Module Branch & Line Coverage (`85.33%` Combined)

Exact totals from [`artifacts/coverage.xml`](../artifacts/coverage.xml) and `coverage report`:
- **Statements:** `10,303 / 11,624` covered (**`88.64%`** line rate, `1,321` missed)
- **Branches:** `3,939 / 5,066` covered (**`77.75%`** branch rate, `875` partial branch lines)
- **Combined Line + Branch Coverage:** **`85.33%`** (`14,242 / 16,690` — exceeds the `80%` Lecture 8 floor and `85%` `--cov-fail-under=85` CI gate; minimum module combined coverage is **`78.78%`** / **`79%`** rounded in `core/startup_check.py`, followed by `adapters/es_mock.py` `79.17%` / `79%` and `cli/main.py` `79.29%` / `79%`; 35 of 38 modules remain `>= 80%` after Rounds 1–4 added ~2,382 statements of defensive fail-closed guards).

| Module (`src/parser_repair/...`) | Stmts | Miss | Branch | BrPart | Exact Comb% | `pytest-cov` Cover |
|---|---:|---:|---:|---:|---:|---:|
| `__init__.py` | 7 | 0 | 0 | 0 | 100.00% | **100%** |
| `adapters/__init__.py` | 3 | 0 | 0 | 0 | 100.00% | **100%** |
| `adapters/base.py` | 35 | 0 | 0 | 0 | 100.00% | **100%** |
| `adapters/es_docker.py` | 122 | 16 | 46 | 11 | 83.93% | **84%** |
| `adapters/es_mock.py` | 1,343 | 236 | 702 | 132 | 79.17% | **79%** |
| `adapters/llm_http.py` | 229 | 31 | 72 | 16 | 84.39% | **84%** |
| `adapters/llm_mock.py` | 490 | 47 | 276 | 52 | 85.77% | **86%** |
| `api/__init__.py` | 3 | 0 | 0 | 0 | 100.00% | **100%** |
| `api/app.py` | 629 | 102 | 240 | 38 | 80.44% | **80%** |
| `api/models.py` | 186 | 0 | 2 | 0 | 100.00% | **100%** |
| `cli/__init__.py` | 9 | 0 | 2 | 0 | 100.00% | **100%** |
| `cli/main.py` | 758 | 124 | 290 | 51 | 79.29% | **79%** |
| `config.py` | 220 | 15 | 54 | 12 | 90.15% | **90%** |
| `core/__init__.py` | 1 | 0 | 0 | 0 | 100.00% | **100%** |
| `core/b1_baseline.py` | 397 | 40 | 230 | 39 | 85.17% | **85%** |
| `core/backup.py` | 135 | 10 | 42 | 12 | 87.57% | **88%** |
| `core/c1_monitor.py` | 232 | 27 | 102 | 19 | 85.03% | **85%** |
| `core/c2_store.py` | 352 | 33 | 130 | 19 | 88.80% | **89%** |
| `core/c3_localizer.py` | 291 | 23 | 184 | 26 | 88.00% | **88%** |
| `core/c4_adapter.py` | 103 | 6 | 30 | 6 | 90.98% | **91%** |
| `core/c5_linter.py` | 1,186 | 140 | 784 | 107 | 86.14% | **86%** |
| `core/c6_c7_gates.py` | 964 | 98 | 534 | 95 | 85.91% | **86%** |
| `core/c8_report.py` | 235 | 22 | 64 | 16 | 87.29% | **87%** |
| `core/c9_release.py` | 333 | 31 | 110 | 14 | 88.49% | **88%** |
| `core/cas.py` | 145 | 23 | 42 | 6 | 82.35% | **82%** |
| `core/db.py` | 385 | 27 | 108 | 16 | 90.87% | **91%** |
| `core/es_access.py` | 38 | 1 | 4 | 1 | 95.24% | **95%** |
| `core/evaluator.py` | 515 | 40 | 142 | 24 | 89.04% | **89%** |
| `core/evidence_export.py` | 316 | 29 | 160 | 26 | 88.45% | **88%** |
| `core/outbox.py` | 290 | 26 | 114 | 17 | 88.37% | **88%** |
| `core/platform_io.py` | 246 | 34 | 98 | 26 | 81.40% | **81%** |
| `core/reconcile.py` | 110 | 12 | 48 | 11 | 84.18% | **84%** |
| `core/repair_case.py` | 87 | 5 | 22 | 6 | 89.91% | **90%** |
| `core/rsigma_runner.py` | 364 | 32 | 194 | 32 | 87.81% | **88%** |
| `core/schemas.py` | 130 | 9 | 42 | 6 | 91.28% | **91%** |
| `core/startup_check.py` | 210 | 44 | 68 | 13 | 78.78% | **79%** |
| `core/worker.py` | 441 | 37 | 124 | 25 | 88.32% | **88%** |
| `errors.py` | 84 | 1 | 6 | 1 | 97.78% | **98%** |
| **TOTAL (38 modules)** | **11,624** | **1,321** | **5,066** | **875** | **`85.33%`** | **`85%`** |

---

## 3. Static Analysis, Architectural Conformance & IaC Gates

| Gate Tool | Scope Checked | Verified Result |
|---|---|---|
| `ruff check src/parser_repair tests tools scripts` | Rules `E, F, I, B, UP, S, SIM` (`py311`) | **`0` errors** |
| `mypy src/parser_repair` (`strict = true`) | All **38** source modules | **`0` issues** |
| [`tools/ast_check.py`](../tools/ast_check.py) | All **38** source modules against all **8** `ADR-020` rules (5-layer DAG acyclicity, sole `C9` write chokepoint, `.put_pipeline(` ban, 0 `pickle`/`eval`/`exec`/`yaml.load`/`shell=True`, lean `core/`, sole `sqlite3.connect`, sole `run_records.jsonl` writer — hardened against **`17` AST evasion vectors** in `RT4`) | **`PASS` (`38` files, `0` violations)** |
| [`tools/lints.py`](../tools/lints.py) | `16/16` immutable `docs/specs/*` SHA-256 digests, `14` Draft 2020-12 schemas, live SQLite `schema.sql` (`9` tables / `23` triggers / `9` indexes), `10` allowlisted processors, `30` closed `ReasonCode`s, `11` `JobState`s, Mermaid raw HTML tag ban (`21` Mermaid blocks) | **`PASS` (`0` errors)** |
| [`tools/validate_iac.py`](../tools/validate_iac.py) ([`artifacts/iac_audit.json`](../artifacts/iac_audit.json)) | `infra/terraform/{main,outputs,variables,versions}.tf` + `terraform.tfvars.example` (`kreuzwerker/docker`, 0 cloud providers); `compose.yaml` (`4` services: `eval-es`, `sandbox-es`, `mock-llm` with `do_POST`, `workbench-api`, ES healthchecks, validated via `docker compose config -q`); `Dockerfile` (2 stages, 3 `pip` installs, wheel/`project_root` runtime fix, non-root `1000:1000`, `HEALTHCHECK` — hardened against **`11` IaC evasion vectors** in `RT4`) | **`PASS` (`0` errors)** *(note: `terraform_cli: not_installed` on Tier-1 Windows; HCL2 statically audited)* |

---

## 4. Non-Destructive AST Mutation Testing (`42/42 = 100.0%` Kill Rate)

Source: [`artifacts/mutation_report.json`](../artifacts/mutation_report.json) generated by [`tools/mutate_check.py`](../tools/mutate_check.py) (`src_modified_in_place: false`, elapsed **`25.53 s`** [`25.531s`], minimum threshold `85.0%`), covering both the 34 core FSM/gate/persistence mutants (`M001–M034`) AND 8 new Rounds 1–4 surgical security/concurrency AST guard mutants (`M035–M042`):

| Trusted Module (`src/parser_repair/...`) | Mutants | Killed | Timeout (Killed) | Survived | Kill Rate |
|---|---:|---:|---:|---:|---:|
| `core/c5_linter.py` (`M001–M005`, `M035`) | 6 | 6 | 0 | 0 | **100.0%** |
| `core/c6_c7_gates.py` (`M006–M010`, `M036`) | 6 | 6 | 0 | 0 | **100.0%** |
| `core/c8_report.py` (`M011–M015`) | 5 | 3 | 2 | 0 | **100.0%** |
| `core/c9_release.py` (`M016–M020`, `M039`) | 6 | 6 | 0 | 0 | **100.0%** |
| `core/db.py` (`M021–M025`) | 5 | 3 | 2 | 0 | **100.0%** |
| `core/reconcile.py` (`M026–M029`) | 4 | 4 | 0 | 0 | **100.0%** |
| `core/outbox.py` (`M030–M034`, `M038`) | 6 | 6 | 0 | 0 | **100.0%** |
| `core/rsigma_runner.py` (`M037`) | 1 | 1 | 0 | 0 | **100.0%** |
| `core/evidence_export.py` (`M040`) | 1 | 1 | 0 | 0 | **100.0%** |
| `core/evaluator.py` (`M041`) | 1 | 1 | 0 | 0 | **100.0%** |
| `adapters/es_docker.py` (`M042`) | 1 | 1 | 0 | 0 | **100.0%** |
| **TOTAL (11 modules)** | **42** | **38** | **4** | **0** | **`100.0%` (`42/42`)** |

*Rounds 1–4 Surgical Security/Concurrency Guard Mutants (`M035–M042`, all `8/8` killed in `1.67–2.91 s`, `0` timeouts):*
- **`M035`** (`c5_linter._is_valid_field_name`): disabling leading-`_` field rejection
- **`M036`** (`c6_c7_gates._check_docs_against_mapping`): disabling `G5` leading-`_` field smuggling check
- **`M037`** (`rsigma_runner._validate_selection_modifiers`): disabling pre-eval unsupported Sigma modifier check *(closed 1 short-circuit mutation-coverage gap via `test_rsigma_unsupported_modifier_fails_closed_even_under_short_circuit` in `RT5`)*
- **`M038`** (`outbox._validate_and_clean_non_lf_tail_unlocked`): bypassing non-LF torn-tail validation & cleanup
- **`M039`** (`c9_release.activate_job`): disabling TX-2 post-ES revocation TOCTOU check
- **`M040`** (`evidence_export.verify_evidence_zip`): disabling duplicate zip member check
- **`M041`** (`evaluator.symmetric_verdict`): disabling `ADR-033` `n_clusters < 2 -> Inconclusive` guard
- **`M042`** (`es_docker._exec_curl`): disabling `DockerESAdapter` non-2xx HTTP fail-closed check

---

## 5. Lecture 9 "Break the System" Chaos Engineering (`6/6 PASS` in `5.44 s`)

Source: [`artifacts/chaos_report.json`](../artifacts/chaos_report.json) (`[TIER 1 SANDBOX CHAOS SUITE — MOCKED ADAPTERS]`, elapsed **`5.437 s`**):

| # | Scenario Name | Elapsed | Exact Verified Assertions (`artifacts/chaos_report.json`) | Status |
|---:|---|---:|---|---|
| **1** | `eval_es_down_dependency_error` | `0.469s` | `health_status_code=503`, `eval_es_ok=False`, `job_state="failed"`, `job_reason_code="dependency_error"`, `receipt_created=False`, `sandbox_es_unchanged=True` | **PASS** |
| **2** | `llm_down_b1_v1_fallback` | `0.687s` | `health_status_code=503`, `llm_ok=False`, `c4_state="failed"`, `c4_reason_code="dependency_error"`, `b1_state="awaiting_review"`, `b1_reason_code=None`, `b1_gate_overall_pass=True` | **PASS** |
| **3** | `cas_tamper_refuse_run` | `0.765s` | `initial_job_state="awaiting_review"`, `startup_check_ok=False`, `startup_refuse_run=True`, `cas_verify_ok=False`, `export_error_reason="refuse_run"`, `post_jobs_status=503` | **PASS** |
| **4** | `oob_write_reconcile_restore_ack` | `0.797s` | `reconcile_ok_on_oob=False`, `reconcile_reason_code="unapproved_write"`, `refuse_run_after_oob=True`, `activate_blocked_reason="refuse_run"`, `restore_ok=True`, `post_restore_matches_p0=True`, `post_restore_reconcile_ok=True`, `refuse_run_after_ack=False` | **PASS** |
| **5** | `readback_mismatch_t12b_reinstall` | `0.937s` | `caught_reason_code="readback_mismatch"`, `job_state="activation_failed"`, `job_reason_code=None`, `failed_activate_row(seq=2, ok=0, reason_code="readback_mismatch")`, `reinstall_row(seq=3, ok=1, reason_code=None)`, `live_matches_prior_p0=True` | **PASS** |
| **6** | `double_outcome_alarm_monotonic_rollback` | `1.656s` | `distinct_revisions=True`, `first_restore_target_is_p1=True`, `second_restore_target_is_p0=True`, `third_restore_exhausted_refuse_run=True`, `revocations_count=3`, `zero_rows_deleted=True` | **PASS** |

---

## 6. 16-Case Tier-1 Paired Benchmark & Ablation Study

> **`[TIER 1 SANDBOX BENCHMARK — MOCKED ADAPTERS; LIVE MAC T2 PENDING]`**  
> Source: [`artifacts/eval_summary.json`](../artifacts/eval_summary.json), [`artifacts/tables/eval_summary.md`](../artifacts/tables/eval_summary.md), [`artifacts/runs.csv`](../artifacts/runs.csv) (`64` rows = `16` cases x `4` arms, `8` clusters, seed `42`, `10,000` cluster-bootstrap reps, total elapsed `19.984 s`).

### 6.1 Code-Generated Summary Table (Verbatim from `artifacts/tables/eval_summary.md`)

| Method                | Adapter Mode   |   Cases | Passed        | 95% Bootstrap CI   |   Abstained |   p50 Latency (s) |   p95 Latency (s) |
|:----------------------|:---------------|--------:|:--------------|:-------------------|------------:|------------------:|------------------:|
| C4 (LLM Proposer)     | MOCKED         |      16 | 15/16 (93.8%) | [78.6%, 100.0%]    |           1 |             0.264 |             0.663 |
| B1 v1 (Deterministic) | MOCKED         |      16 | 11/16 (68.8%) | [38.5%, 92.3%]     |           5 |             0.201 |             0.680 |
| C4 (No C3 Localizer)  | MOCKED         |      16 | 4/16 (25.0%)  | [0.0%, 47.6%]      |           1 |             0.255 |             0.613 |
| C4 (No C5 Retry)      | MOCKED         |      16 | 13/16 (81.2%) | [60.0%, 95.8%]     |           1 |             0.194 |             0.646 |

### 6.2 Paired Statistical Framing & Ablation Diagnostics (`artifacts/eval_summary.json`)

| Statistical Metric | Exact Value (`[TIER 1 SANDBOX]`) | Interpretation |
|---|---:|---|
| **`C4` Audited Pass Rate (Wilson 95% CI)** | **`93.75%`** (`15/16`, Wilson `[71.7%, 98.9%]`, Cluster CI `[78.6%, 100.0%]`) | Passes all 15 allowlist-solvable cases (14 Cisco ASA/FTD + 1 Fortinet transfer) and honestly abstains on `case_15` (script-required checksum). |
| **`B1 v1` Audited Pass Rate (Wilson 95% CI)** | **`68.75%`** (`11/16`, Wilson `[44.4%, 85.8%]`, Cluster CI `[38.5%, 92.3%]`) | Strong fast-fail fallback (`p50 0.201 s`); abstains cleanly (`5` abstentions) on complex semantic/format repairs (`case_08`, `case_09`, `case_11`, `case_12`, `case_15`). |
| **Paired Gain (`C4 - B1 v1`)** | **`+25.0 pp`** (95% Cluster-Bootstrap CI **`[+4.0%, +57.1%]`**) | Satisfies strict `ADR-033` `Positive / Inconclusive / Negative` rule (`c4_point=93.8% >= 40%`, `gain_point=+25.0% >= +15%`, `gain_ci_lo=+4.0% > 0%`, `n_clusters=8 >= 2`) -> Verdict: **`Positive`**. |
| **Minimum Detectable Effect (`MDE` at 80% power)** | **`31.25%`** (`31.2%`, `0.3125`) | Honestly highlights small-`n` power ceiling (`n=16`, 8 clusters); full 61+ PR corpus on Tier-2 Mac is required to tighten power. |
| **Ablation: `C4 (No C3 Localizer)`** | **`25.0%`** (`4/16`, **`-68.8 pp`** drop; Wilson `[10.2%, 49.5%]`) | Removing `C3` triggers **5 `g1_regression`**, **3 `g2_heldout`**, **3 `g5_mapping`**, and **1 `abstained`** — proving localization is the dominant structural driver. |
| **Ablation: `C4 (No C5 Retry)`** | **`81.25%`** (`13/16`, **`-12.5 pp`** drop; Wilson `[57.0%, 93.4%]`) | Disabling sanitized `(code, path)` retry loses **2** `c5_rejected` cases (`case_09` Attempt-1 `script_or_condition`, `case_11` Attempt-1 `unknown_key`) that `C4` recovers on Attempt 2. |
| **Audit Reject Rate (All 4 Arms)** | **`0.0%`** (`0/64` unsafe candidates passed gates) | Zero unsafe or unallowlisted candidates reached `awaiting_review`. |

---

## 7. Code-Generated Publication Figures & Tables

Generated cleanly from `artifacts/runs.csv` via [`scripts/make_figures.py`](../scripts/make_figures.py) (`reportlab_vector` native PDF + 300-DPI `fitz` PNG + `pandas` MD/LaTeX):

| Artifact | Size | Visual Story & Honesty Watermark |
|---|---:|---|
| [`artifacts/figures/fig1_paired_pass_rate.pdf`](../artifacts/figures/fig1_paired_pass_rate.pdf) / [`.png`](../artifacts/figures/fig1_paired_pass_rate.png) | `9,620 B` / `216,374 B` | Paired point-range comparison across all 4 arms with 10k cluster-bootstrap 95% CIs, `40%` viability floor, and `[TIER 1 SANDBOX — MOCKED ADAPTERS]` banner. |
| [`artifacts/figures/fig2_failure_taxonomy.pdf`](../artifacts/figures/fig2_failure_taxonomy.pdf) / [`.png`](../artifacts/figures/fig2_failure_taxonomy.png) | `4,553 B` / `189,229 B` | Colorblind-safe Viridis tile heatmap (`method x failure_category`) isolating `g1_regression`, `g2_heldout`, `g5_mapping`, `c5_rejected`, and `abstained`. |
| [`artifacts/figures/fig3_latency_ecdf.pdf`](../artifacts/figures/fig3_latency_ecdf.pdf) / [`.png`](../artifacts/figures/fig3_latency_ecdf.png) | `4,676 B` / `190,865 B` | Log-scale latency ECDF across arms vs `NFR-1 (200s)` & `NFR-2 (900s)` ceilings (`max` observed `0.688 s` in Tier-1 mock mode). |
| [`artifacts/figures/fig4_pareto_frontier.pdf`](../artifacts/figures/fig4_pareto_frontier.pdf) / [`.png`](../artifacts/figures/fig4_pareto_frontier.png) | `4,089 B` / `214,832 B` | 3-axis Pareto frontier (`p95 latency` vs `audited pass rate`, bubble radius = non-pass rate) connecting non-dominated methods. |
| [`artifacts/tables/eval_summary.md`](../artifacts/tables/eval_summary.md) & [`.tex`](../artifacts/tables/eval_summary.tex) | `977 B` / `630 B` | Code-generated Markdown and LaTeX evaluation tables (zero manual transcription). |

---

## 8. Supply-Chain SBOM, Policy Audit & Strict Verifier Bundle

- **CycloneDX 1.5 SBOM ([`artifacts/sbom.cdx.json`](../artifacts/sbom.cdx.json), `30,269 B`) & Policy Audit ([`artifacts/dep_audit.json`](../artifacts/dep_audit.json)):**
  - `audit_mode: "offline_policy_audit_only"`, `network_calls_made: false` (explicit `--allow-network` opt-in added in `RT4`), `sbom_scope: "transitive_closure"`.
  - **`50` transitive CycloneDX 1.5 components** captured; **`18/18` `requirements.lock` pins matched** verbatim; **`0` banned packages** (`pickle`/`joblib`/`dill`, etc.); `0` errors / `0` warnings.
- **Strict Submission Verifier ([`artifacts/verification_report.json`](../artifacts/verification_report.json) & [`artifacts/archive_summary.json`](../artifacts/archive_summary.json)):**
  - Command: `python tools/verify_submission.py --strict --build-zip artifacts/validation-artifacts.zip`
  - Result: **`PASS` (`0` errors, `0` warnings)** across all 12 verification checks (Zip-Slip, duplicate-member, and symlink hardening added in `RT4`).
  - Archive: [`artifacts/validation-artifacts.zip`](../artifacts/validation-artifacts.zip) — **`754,552 B`**, **`20` verified artifact members** + POSIX `MANIFEST.sha256` (`21` zip entries total), archive SHA-256 `sha256:6dac65b4d93f7a0ff5efbf8daac63115c76ff152fd838b8ecb83a05ec222414e`, manifest SHA-256 `sha256:ee0bb845a69bbe5e986e32978a8de208c17b53bdfc3dd845e82eb83077d7e38e`, `verification_report_sha256_matches_zip: true`.
- **8-Stage Pipeline (`python tools/tasks.py all`) & Turnkey Live Demo (`python tools/tasks.py demo`):** All **8 stages** (`check-arch -> test -> infra-plan -> chaos -> figures -> sbom -> demo -> verify`) PASS; turnkey live demo executes **`7/7` stages PASS in `10.39 s`** on live loopback `http://127.0.0.1:8000`.

---

## 9. 6-Wave Adversarial Red-Team & Orthogonal Stress-Testing Ledger (`Wave B3` + `RT1–RT5`)

Beyond baseline unit and contract tests (`341` tests), the integrated codebase underwent **6 independent adversarial red-team and orthogonal stress-testing waves** (`c86f4a4..c992156`), eliminating **83 live-reproduced defects + 1 mutation-coverage gap** and adding **`+119` permanent regression tests** (`341 -> 460`):

| Wave / Round | Commit(s) | Orthogonal Attack Surface | Real Defects Closed | New Permanent Tests |
|---|---|---|---:|---:|
| **Wave B3** | `c86f4a4` | Independent full-codebase implementation audit (`C1–C3`, `H1–H7`, `M1–M7`, `L1–L5`: `delete-expired` path traversal, `ack` CAS digests, concurrent revocation commit, `search_pass` vs `held_out` split, HTTP oversize->C5, fail-closed `approve`) | **22** | `+19` (`341 -> 360`) |
| **Round 1 (`RT1`)** | `0660a1b`, `afcbf58` | **Offensive Security, Fuzzing & Injection** (`362` live fuzz cases: API backup/export containment, C5+C6 ReDoS & Grok billion-laughs cap, Zip-Slip/duplicate zip members, C5 `RecursionError`/`1e400`/surrogate & worker deadlock net, MockES errors, non-ASCII Bearer 500, pre-body auth + `1 MiB` cap, evidence zip raw-log/rationale redaction, loopback `Host` header + security headers, `$ -> \Z` schema anchor) | **15** | `+26` (`test_rt1_security_fuzz.py`) |
| **Round 2 (`RT2`)** | `121a8bf` | **Concurrency, ACID Crash-Recovery & Scale** (12/16-thread, 2-process, 1,000-log torture: `activate` vs `revoke` TX-2 TOCTOU, non-LF torn-tail outbox self-heal/fail-closed, `activation.lock -> outbox.lock` snapshot atomicity, `reconcile` locking, Win32 `kernel32.LockFileEx`, lock-free `os.link` CAS, `startup_check` active-lock awareness, `var/cases/*.json` CAS digests, atomic `.tmp_snapshot_*`, `COUNT(*)`/`--offset`/cached `resolve_commit_sha()`) | **10** | `+11` (`test_rt2_concurrency_crash.py`) |
| **Round 3 (`RT3`)** | `dee3e45` | **AI Gates Evasion, 10-Processor Fidelity, Sigma & Stats** (5 domain tracks: `_`-prefix field smuggling in G2/G5/C5, `ADR-033` `symmetric_verdict`, Java `date` `SSSSSS` `re.error` crash, G5 scalar-on-object & strict calendar/int-width/port, G2 empty-oracle evasion, G6 broadened-capture & Thompson ReDoS, `RSigmaRunner` full-span tokenizer/modifiers/keywords, `MockES` dotted-vs-nested shadowing + `if`/`on_failure` + 10-processor fidelity, C3 `ignore_failure`, C2 date/port rewrite, C1/C3 spurious critical fields, Attempt-2 `CASE_TOO_LONG` telemetry) | **20** | `+19` (`test_rt3_gates_es_sigma.py`, `test_rt3_pipeline_eval.py`) |
| **Round 4 (`RT4`)** | `a9a0f70` | **Black-Box Live Loopback HTTP/CLI, Socket/Command Torture & Meta-Security** (live `uvicorn` + subprocess CLI + hostile `ThreadingHTTPServer` + 60 AST/IaC evasion probes: `Dockerfile` wheel/`project_root` boot, `scan -> CaseBundle` materialization, `DockerESAdapter` non-2xx fail-closed + container-flag + RBAC, `HttpLLMAdapter` Slowloris wall-clock deadline + null telemetry, corrupt 0-byte/garbage SQLite fail-closed, CLI URL quoting + 3xx + `--offset` + DTO parity, `verify_archive_manifest` Zip-Slip/duplicate/symlink, **`17` `ast_check.py`** + **`11` `validate_iac.py`** evasions, `compose.yaml` ES healthcheck & `mock-llm` `do_POST`, `--allow-network` SBOM, CI lockfile & 8-stage `tasks.py all`) | **16** | `+41` (`test_rt4_live_e2e_torture.py`, `test_tools_and_iac.py`) |
| **Round 5 (`RT5`)** | `c992156` | **5-Cycle Persistent Multi-Stream Soak & 42-Mutant Expansion** (5 continuous ASA+Fortinet+OOB+rollback+cold-restart cycles, repeated deterministic mini-benchmarks, 0-FD-leak Windows cleanup, 8 new Rounds 1–4 AST guard mutants `M035–M042` -> **`42/42 = 100.0%`** kill rate; closed 1 short-circuit Sigma mutation gap) | **0** *(+1 mutation gap)* | `+3` (`test_rt5_full_soak.py`, `test_rsigma_runner.py`) |
| **TOTAL** | **`c86f4a4..c992156`** | **6 Independent Red-Team & Stress Waves** | **`83` (+1 gap)** | **`+119` (`341 -> 460`)** |

---

## 10. Tier-2 Hardware Benchmarks Marked `[PENDING MAC EXECUTION]`

The following live hardware evaluations require an Apple Silicon MacBook Pro M5 Max (`64 GB` unified memory) and are **explicitly unexecuted** on the Tier-1 Windows 11 sandbox host (zero metrics fabricated):
1. **`T2` Real Model Benchmark (`Qwen3.8-27B Q4_K_M` vs `gpt-oss-20b` on Metal):** `30` prompts (~13.5k tokens) + `>= 30 min` sustained run logging live `TTFT`, `ITL`, `iogpu.wired_limit_mb`, swap delta, and GBNF compile (`configs/model.lock.json`).
2. **`T1-Mac` & `T5` Live ES 9.5.5 `arm64` + `elastic-package 0.126.4`:** Live `DockerESAdapter` + `>= 20` differential oracle cases on a throwaway ES node.
3. **Live `rsigma 0.23.0` Binary Execution:** Native Rust `rsigma` CLI execution alongside the verified 15-rule Sigma YAML corpus.
4. **`T4` macOS `pf` / `pflog0` Egress Witness & `_assistant`/`_llama` `EACCES` Isolation:** Live host + Docker-VM positive egress probes using [`configs/ops/pf.conf`](../configs/ops/pf.conf).
5. **`T9` APFS Encrypted SSD Restore Drill & Live Human `T11` Canary Session:** Full backup restore timing and live human operator review calibration.
