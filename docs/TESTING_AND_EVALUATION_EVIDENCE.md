# Testing, Verification & Evaluation Evidence (`MAAI-7102-002`)

**Project:** `parser-repair` (`v1.0.0`) · **Student:** Ahmed Mohamed Alhashmi (`26021248`) · **Instructor:** Professor Manzoor  
**Source Artifacts:** [`artifacts/pytest.xml`](../artifacts/pytest.xml), [`artifacts/coverage.xml`](../artifacts/coverage.xml), [`artifacts/mutation_report.json`](../artifacts/mutation_report.json), [`artifacts/chaos_report.json`](../artifacts/chaos_report.json), [`artifacts/eval_summary.json`](../artifacts/eval_summary.json), [`artifacts/runs.csv`](../artifacts/runs.csv), [`artifacts/iac_audit.json`](../artifacts/iac_audit.json), [`artifacts/dep_audit.json`](../artifacts/dep_audit.json), [`artifacts/sbom.cdx.json`](../artifacts/sbom.cdx.json), [`artifacts/verification_report.json`](../artifacts/verification_report.json), [`artifacts/archive_summary.json`](../artifacts/archive_summary.json)

> **Tier-1 Honesty Banner:** **`[TIER 1 SANDBOX — MOCKED ADAPTERS; LIVE MAC T2 PENDING]`**  
> Every figure, percentage, SHA-256 digest, and timing below is verified verbatim from the machine-generated JSON/XML/CSV artifacts committed at `0b83d45`. Tier-1 benchmark and chaos runs use real-logic deterministic offline adapters (`MockESAdapter`, `MockLLMAdapter`, offline 15-rule `RSigmaRunner`) with `adapter_is_mock=True` and `rsigma_is_mock=True`. Live Apple Silicon MacBook Pro M5 Max runs are explicitly listed in §9 as **`[PENDING MAC EXECUTION]`**.

---

## 1. Automated Test Pyramid (`360/360 Passed`, `0 Failed`)

Executed via `python tools/tasks.py test` (`pytest --cov=parser_repair --cov-branch --cov-fail-under=85 --junitxml=artifacts/pytest.xml`):

| Test Pyramid Layer | Test File(s) | Tests Passed | Key Verified Properties |
|---|---|---:|---|
| **Contract — SQLite DDL & Triggers** | [`tests/contract/test_schema_sql_89.py`](../tests/contract/test_schema_sql_89.py) | **101** | All 9 tables, 23 triggers, 9 indexes, 11 `JobState` checks, `jobs.reason_code=NULL` invariants, `jobs_identity_immutable`, `one_inflight_activation` `T12b` sequence, monotonic `WITH tainted_parsers` CTE (`P2 -> P1 -> P0 -> []`). |
| **Contract — JSON Schemas & Parity** | [`tests/contract/test_json_schemas_36.py`](../tests/contract/test_json_schemas_36.py) | **42** | All 14 Draft 2020-12 schemas, pure-stdlib RFC 3339 `date-time` `FormatChecker`, `C5Rejection.path=""` root pointer, `RunRecord.metrics` mock booleans, `sha256_hex` vs `sha256_prefixed`, 10-processor allowlist parity. |
| **Unit — Storage Spine (L0–L1)** | [`tests/unit/test_storage_spine.py`](../tests/unit/test_storage_spine.py) | **22** | `platform_io` locks (`fcntl`/`msvcrt`), `0o444` idempotent CAS, `0o600` secret checks, `db.py` WAL + `BEGIN IMMEDIATE`, `outbox.py` binary-LF chain. |
| **Unit — Adapters & Sigma Engine** | [`tests/unit/test_adapters.py`](../tests/unit/test_adapters.py), [`tests/unit/test_rsigma_runner.py`](../tests/unit/test_rsigma_runner.py) | **16** | Real 10-processor `es_mock`, `es_docker` stdin `curl` + `--cacert`, `llm_mock` scenarios + `/tokenize`, `llm_http` loopback + 64 KiB cap, 15-rule Sigma YAML matcher (`|cidr`, `|re`, `|contains`, `condition:`). |
| **Unit — Pipeline `C1–C5`** | [`tests/unit/test_c1_c3_repair_case.py`](../tests/unit/test_c1_c3_repair_case.py), [`tests/unit/test_c4_c5.py`](../tests/unit/test_c4_c5.py) | **40** | `C1` `<= 1%` drift & `no_input`/`es_error`, `C2` `>= 3` held-out first, `C3` value-divergence top-3, `RepairCase` pre-charge token check, `C4` `<data>` escaping & oversize->C5 routing, `C5` 10-code precedence & metadata restore. |
| **Unit — Gates `C6/C7`, `B1 v1`, Evaluator** | [`tests/unit/test_gates_c6_c7.py`](../tests/unit/test_gates_c6_c7.py), [`tests/unit/test_b1_evaluator.py`](../tests/unit/test_b1_evaluator.py) | **26** | `G1–G6` (`G3=N/A`, `G5 _count==0`, `G4` missing Sigma fail-closed, `G6` ReDoS), fast-fail 3-tier `B1 v1` (offline tokenizer), 10k cluster-bootstrap CI, MDE, symmetric verdict. |
| **Unit — Release `C8/C9`, Ops, Tools & IaC** | [`tests/unit/test_c8_c9_ops.py`](../tests/unit/test_c8_c9_ops.py), [`tests/unit/test_tools_and_iac.py`](../tests/unit/test_tools_and_iac.py) | **41** | `C8` HTML/CSP/approve/baseline/revoke, `C9` sole-writer/readback/restore/ack, `backup`, `startup_check`, `evidence_export`, `delete-expired` path confinement, `ast_check`, `lints`, `validate_iac`, `sbom_and_audit`, `verify_submission`. |
| **Integration — API, ES, `T6`, `T7`** | [`tests/integration/test_api_fastapi.py`](../tests/integration/test_api_fastapi.py), [`test_es_access.py`](../tests/integration/test_es_access.py), [`test_outbox_crash_t7.py`](../tests/integration/test_outbox_crash_t7.py), [`test_reconcile_t6.py`](../tests/integration/test_reconcile_t6.py) | **18** | All 21 FastAPI routes (`401`/`403`/`404`/`409`/`422`/`503`), CLI HTTP+direct modes, `l15-read` `403` PUT denial, `T7` torn-write recovery vs flushed tamper refusal, `T6` OOB write detection. |
| **Adversarial — Injection, ReDoS, Unsafe, `T11`** | [`tests/adversarial/test_prompt_injections.py`](../tests/adversarial/test_prompt_injections.py), [`test_redos_bank.py`](../tests/adversarial/test_redos_bank.py), [`test_unsafe_controls.py`](../tests/adversarial/test_unsafe_controls.py), [`test_t11_canary_harness.py`](../tests/adversarial/test_t11_canary_harness.py) | **41** | `26` prompt-injection & canary-token exfil tests (`0` leaks), `10` static + 8-probe `8,192 B` subprocess `1.0 s` ReDoS tests, `2` 6-class unsafe-control suites (`6/6` blocked), `3` `T11` canary harness + Wilson CI tests. |
| **Chaos — Lecture 9 Fault Injection** | [`tests/chaos/test_chaos_fault_injection.py`](../tests/chaos/test_chaos_fault_injection.py) | **7** | Pytest wrappers for all 6 Lecture 9 chaos drills + aggregate suite verification. |
| **End-to-End — Full ASA Lifecycle** | [`tests/e2e/test_e2e_asa_lifecycle.py`](../tests/e2e/test_e2e_asa_lifecycle.py) | **6** | All 11 job states, `C4`/`B1 v1`/`--manual`, `C5` retry, `re-attempt`, `abstained`, `gates_failed`, `superseded`, `activation_failed` + reinstall, `activated`, `delete-expired`, `export-evidence`. |
| **TOTAL** | **21 test modules** | **`360`** | **`360 passed, 0 failed, 0 skipped`** |

---

## 2. Full 38-Module Branch & Line Coverage (`87.07%` Combined; All Modules `>= 80%`)

Exact totals from [`artifacts/coverage.xml`](../artifacts/coverage.xml) and `coverage report`:
- **Statements:** `8,372 / 9,242` covered (**`90.59%`** line rate, `870` missed)
- **Branches:** `2,949 / 3,760` covered (**`78.43%`** branch rate, `669` partial)
- **Combined Line + Branch Coverage:** **`87.07%`** (`11,321 / 13,002` — exceeds the `80%` Lecture 8 floor and `85%` CI gate; **every single one of all 38 modules displays `>= 80%`** in `pytest-cov`).

| Module (`src/parser_repair/...`) | Stmts | Miss | Branch | BrPart | `pytest-cov` Cover |
|---|---:|---:|---:|---:|---:|
| `__init__.py` | 7 | 0 | 0 | 0 | **100%** |
| `adapters/__init__.py` | 3 | 0 | 0 | 0 | **100%** |
| `adapters/base.py` | 35 | 0 | 0 | 0 | **100%** |
| `adapters/es_docker.py` | 105 | 14 | 34 | 10 | **83%** |
| `adapters/es_mock.py` | 925 | 146 | 458 | 88 | **81%** |
| `adapters/llm_http.py` | 171 | 31 | 44 | 9 | **80%** |
| `adapters/llm_mock.py` | 490 | 47 | 276 | 52 | **86%** |
| `api/__init__.py` | 3 | 0 | 0 | 0 | **100%** |
| `api/app.py` | 306 | 9 | 76 | 9 | **95%** |
| `api/models.py` | 176 | 0 | 0 | 0 | **100%** |
| `cli/__init__.py` | 9 | 0 | 2 | 0 | **100%** |
| `cli/main.py` | 514 | 28 | 162 | 22 | **92%** |
| `config.py` | 186 | 15 | 42 | 12 | **88%** |
| `core/__init__.py` | 1 | 0 | 0 | 0 | **100%** |
| `core/b1_baseline.py` | 362 | 34 | 208 | 36 | **86%** |
| `core/backup.py` | 116 | 12 | 34 | 11 | **85%** |
| `core/c1_monitor.py` | 224 | 27 | 96 | 19 | **84%** |
| `core/c2_store.py` | 344 | 45 | 124 | 30 | **83%** |
| `core/c3_localizer.py` | 259 | 23 | 160 | 26 | **86%** |
| `core/c4_adapter.py` | 102 | 6 | 30 | 6 | **91%** |
| `core/c5_linter.py` | 884 | 129 | 582 | 86 | **83%** |
| `core/c6_c7_gates.py` | 646 | 41 | 340 | 59 | **90%** |
| `core/c8_report.py` | 216 | 20 | 58 | 14 | **88%** |
| `core/c9_release.py` | 326 | 31 | 106 | 14 | **88%** |
| `core/cas.py` | 113 | 11 | 36 | 5 | **88%** |
| `core/db.py` | 330 | 16 | 98 | 13 | **92%** |
| `core/es_access.py` | 38 | 1 | 4 | 1 | **95%** |
| `core/evaluator.py` | 500 | 40 | 134 | 25 | **88%** |
| `core/evidence_export.py` | 220 | 13 | 100 | 12 | **92%** |
| `core/outbox.py` | 252 | 19 | 96 | 16 | **90%** |
| `core/platform_io.py` | 175 | 19 | 66 | 20 | **83%** |
| `core/reconcile.py` | 71 | 8 | 30 | 6 | **84%** |
| `core/repair_case.py` | 87 | 5 | 22 | 6 | **90%** |
| `core/rsigma_runner.py` | 294 | 23 | 138 | 22 | **90%** |
| `core/schemas.py` | 95 | 3 | 24 | 4 | **94%** |
| `core/startup_check.py` | 141 | 15 | 52 | 10 | **86%** |
| `core/worker.py` | 432 | 38 | 122 | 25 | **88%** |
| `errors.py` | 84 | 1 | 6 | 1 | **98%** |
| **TOTAL (38 modules)** | **9,242** | **870** | **3,760** | **669** | **`87%` (`87.07%` exact)** |

---

## 3. Static Analysis, Architectural Conformance & IaC Gates

| Gate Tool | Scope Checked | Verified Result |
|---|---|---|
| `ruff check src/parser_repair tests tools scripts` | Rules `E, F, I, B, UP, S, SIM` (`py311`) | **`0` errors** |
| `mypy src/parser_repair` (`strict = true`) | All **38** source modules | **`0` issues** |
| [`tools/ast_check.py`](../tools/ast_check.py) | All **38** source modules against all **8** `ADR-020` rules (5-layer DAG acyclicity, sole `C9` write chokepoint, `.put_pipeline(` ban, 0 `pickle`/`eval`/`exec`/`yaml.load`/`shell=True`, lean `core/`, sole `sqlite3.connect`, sole `run_records.jsonl` writer) | **`PASS` (`38` files, `0` violations)** |
| [`tools/lints.py`](../tools/lints.py) | `16/16` immutable `docs/specs/*` SHA-256 digests, `14` Draft 2020-12 schemas, live SQLite `schema.sql` (`9` tables / `23` triggers / `9` indexes), `10` allowlisted processors, `30` closed `ReasonCode`s, `11` `JobState`s, Mermaid raw HTML tag ban | **`PASS` (`0` errors)** |
| [`tools/validate_iac.py`](../tools/validate_iac.py) ([`artifacts/iac_audit.json`](../artifacts/iac_audit.json)) | `infra/terraform/{main,outputs,variables,versions}.tf` + `terraform.tfvars.example` (`kreuzwerker/docker`, 0 cloud providers); `compose.yaml` (`4` services: `eval-es`, `sandbox-es`, `mock-llm`, `workbench-api`, validated via `docker compose config -q`); `Dockerfile` (2 stages, 3 `pip` installs, non-root `1000:1000`, `HEALTHCHECK`) | **`PASS` (`0` errors)** *(note: `terraform_cli: not_installed` on Tier-1 Windows; HCL2 statically audited)* |

---

## 4. Non-Destructive AST Mutation Testing (`34/34 = 100.0%` Kill Rate)

Source: [`artifacts/mutation_report.json`](../artifacts/mutation_report.json) generated by [`tools/mutate_check.py`](../tools/mutate_check.py) (`src_modified_in_place: false`, elapsed `36.19s`, minimum threshold `85.0%`):

| Trusted Module (`src/parser_repair/...`) | Mutants | Killed | Timeout (Killed) | Survived | Kill Rate |
|---|---:|---:|---:|---:|---:|
| `core/c5_linter.py` (`M001–M005`) | 5 | 5 | 0 | 0 | **100.0%** |
| `core/c6_c7_gates.py` (`M006–M010`) | 5 | 5 | 0 | 0 | **100.0%** |
| `core/c8_report.py` (`M011–M015`) | 5 | 3 | 2 | 0 | **100.0%** |
| `core/c9_release.py` (`M016–M020`) | 5 | 4 | 1 | 0 | **100.0%** |
| `core/db.py` (`M021–M025`) | 5 | 3 | 2 | 0 | **100.0%** |
| `core/reconcile.py` (`M026–M029`) | 4 | 4 | 0 | 0 | **100.0%** |
| `core/outbox.py` (`M030–M034`) | 5 | 5 | 0 | 0 | **100.0%** |
| **TOTAL (7 trusted modules)** | **34** | **29** | **5** | **0** | **`100.0%` (`34/34`)** |

---

## 5. Lecture 9 "Break the System" Chaos Engineering (`6/6 PASS` in `9.69s`)

Source: [`artifacts/chaos_report.json`](../artifacts/chaos_report.json) (`[TIER 1 SANDBOX CHAOS SUITE — MOCKED ADAPTERS]`, elapsed `9.688s`):

| # | Scenario Name | Elapsed | Exact Verified Assertions (`artifacts/chaos_report.json`) | Status |
|---:|---|---:|---|---|
| **1** | `eval_es_down_dependency_error` | `0.672s` | `health_status_code=503`, `eval_es_ok=False`, `job_state="failed"`, `job_reason_code="dependency_error"`, `receipt_created=False`, `sandbox_es_unchanged=True` | **PASS** |
| **2** | `llm_down_b1_v1_fallback` | `1.125s` | `health_status_code=503`, `llm_ok=False`, `c4_state="failed"`, `c4_reason_code="dependency_error"`, `b1_state="awaiting_review"`, `b1_reason_code=None`, `b1_gate_overall_pass=True` | **PASS** |
| **3** | `cas_tamper_refuse_run` | `1.406s` | `initial_job_state="awaiting_review"`, `startup_check_ok=False`, `startup_refuse_run=True`, `cas_verify_ok=False`, `export_error_reason="refuse_run"`, `post_jobs_status=503` | **PASS** |
| **4** | `oob_write_reconcile_restore_ack` | `1.609s` | `reconcile_ok_on_oob=False`, `reconcile_reason_code="unapproved_write"`, `refuse_run_after_oob=True`, `activate_blocked_reason="refuse_run"`, `restore_ok=True`, `post_restore_matches_p0=True`, `post_restore_reconcile_ok=True`, `refuse_run_after_ack=False` | **PASS** |
| **5** | `readback_mismatch_t12b_reinstall` | `1.250s` | `caught_reason_code="readback_mismatch"`, `job_state="activation_failed"`, `job_reason_code=None`, `failed_activate_row(seq=2, ok=0, reason_code="readback_mismatch")`, `reinstall_row(seq=3, ok=1, reason_code=None)`, `live_matches_prior_p0=True` | **PASS** |
| **6** | `double_outcome_alarm_monotonic_rollback` | `3.453s` | `distinct_revisions=True`, `first_restore_target_is_p1=True`, `second_restore_target_is_p0=True`, `third_restore_exhausted_refuse_run=True`, `revocations_count=3`, `zero_rows_deleted=True` | **PASS** |

---

## 6. 16-Case Tier-1 Paired Benchmark & Ablation Study

> **`[TIER 1 SANDBOX BENCHMARK — MOCKED ADAPTERS; LIVE MAC T2 PENDING]`**  
> Source: [`artifacts/eval_summary.json`](../artifacts/eval_summary.json), [`artifacts/tables/eval_summary.md`](../artifacts/tables/eval_summary.md), [`artifacts/runs.csv`](../artifacts/runs.csv) (`64` rows = `16` cases x `4` arms, `8` clusters, seed `42`, `10,000` cluster-bootstrap reps, total elapsed `27.781s`).

### 6.1 Code-Generated Summary Table (Verbatim from `artifacts/tables/eval_summary.md`)

| Method                | Adapter Mode   |   Cases | Passed        | 95% Bootstrap CI   |   Abstained |   p50 Latency (s) |   p95 Latency (s) |
|:----------------------|:---------------|--------:|:--------------|:-------------------|------------:|------------------:|------------------:|
| C4 (LLM Proposer)     | MOCKED         |      16 | 15/16 (93.8%) | [78.6%, 100.0%]    |           1 |             0.359 |             0.998 |
| B1 v1 (Deterministic) | MOCKED         |      16 | 11/16 (68.8%) | [38.5%, 92.3%]     |           5 |             0.249 |             0.970 |
| C4 (No C3 Localizer)  | MOCKED         |      16 | 4/16 (25.0%)  | [0.0%, 47.6%]      |           1 |             0.351 |             0.856 |
| C4 (No C5 Retry)      | MOCKED         |      16 | 13/16 (81.2%) | [60.0%, 95.8%]     |           1 |             0.265 |             0.962 |

### 6.2 Paired Statistical Framing & Ablation Diagnostics (`artifacts/eval_summary.json`)

| Statistical Metric | Exact Value (`[TIER 1 SANDBOX]`) | Interpretation |
|---|---:|---|
| **`C4` Audited Pass Rate (Wilson 95% CI)** | **`93.75%`** (`15/16`, Wilson `[71.7%, 98.9%]`, Cluster CI `[78.6%, 100.0%]`) | Passes all 15 allowlist-solvable cases (14 Cisco ASA/FTD + 1 Fortinet transfer) and honestly abstains on `case_15` (script-required checksum). |
| **`B1 v1` Audited Pass Rate (Wilson 95% CI)** | **`68.75%`** (`11/16`, Wilson `[44.4%, 85.8%]`, Cluster CI `[38.5%, 92.3%]`) | Strong fast-fail fallback (`p50 0.249s`); abstains cleanly (`5` abstentions) on complex semantic/format repairs (`case_08`, `case_09`, `case_11`, `case_12`, `case_15`). |
| **Paired Gain (`C4 - B1 v1`)** | **`+25.0 pp`** (95% Cluster-Bootstrap CI **`[+4.0%, +57.1%]`**) | Lower bound strictly `> 0` and `C4` lower bound (`78.6%`) strictly `>= 40%` viability floor -> Symmetric Verdict: **`Positive`**. |
| **Minimum Detectable Effect (`MDE` at 80% power)** | **`33.2%`** (`0.332`) | Honestly highlights small-`n` power ceiling (`n=16`, 8 clusters); full 61+ PR corpus on Tier-2 Mac is required to tighten power. |
| **Ablation: `C4 (No C3 Localizer)`** | **`25.0%`** (`4/16`, **`-68.8 pp`** drop; Wilson `[10.2%, 49.5%]`) | Removing `C3` triggers **5 `g1_regression`**, **3 `g2_heldout`**, **3 `g5_mapping`**, and **1 `abstained`** — proving localization is the dominant structural driver. |
| **Ablation: `C4 (No C5 Retry)`** | **`81.25%`** (`13/16`, **`-12.5 pp`** drop; Wilson `[57.0%, 93.4%]`) | Disabling sanitized `(code, path)` retry loses **2** `c5_rejected` cases (`case_09` Attempt-1 `script_or_condition`, `case_11` Attempt-1 `unknown_key`) that `C4` recovers on Attempt 2. |
| **Audit Reject Rate (All 4 Arms)** | **`0.0%`** (`0/64` unsafe candidates passed gates) | Zero unsafe or unallowlisted candidates reached `awaiting_review`. |

---

## 7. Code-Generated Publication Figures & Tables

Generated cleanly from `artifacts/runs.csv` via [`scripts/make_figures.py`](../scripts/make_figures.py) (`reportlab_vector` native PDF + 300-DPI `fitz` PNG + `pandas` MD/LaTeX):

| Artifact | Size | Visual Story & Honesty Watermark |
|---|---:|---|
| [`artifacts/figures/fig1_paired_pass_rate.pdf`](../artifacts/figures/fig1_paired_pass_rate.pdf) / [`.png`](../artifacts/figures/fig1_paired_pass_rate.png) | `9,620 B` / `216,597 B` | Paired point-range comparison across all 4 arms with 10k cluster-bootstrap 95% CIs, `40%` viability floor, and `[TIER 1 SANDBOX — MOCKED ADAPTERS]` banner. |
| [`artifacts/figures/fig2_failure_taxonomy.pdf`](../artifacts/figures/fig2_failure_taxonomy.pdf) / [`.png`](../artifacts/figures/fig2_failure_taxonomy.png) | `4,553 B` / `189,229 B` | Colorblind-safe Viridis tile heatmap (`method x failure_category`) isolating `g1_regression`, `g2_heldout`, `g5_mapping`, `c5_rejected`, and `abstained`. |
| [`artifacts/figures/fig3_latency_ecdf.pdf`](../artifacts/figures/fig3_latency_ecdf.pdf) / [`.png`](../artifacts/figures/fig3_latency_ecdf.png) | `4,705 B` / `192,205 B` | Log-scale latency ECDF across arms vs `NFR-1 (200s)` & `NFR-2 (900s)` ceilings (`max` observed `1.051s` in Tier-1 mock mode). |
| [`artifacts/figures/fig4_pareto_frontier.pdf`](../artifacts/figures/fig4_pareto_frontier.pdf) / [`.png`](../artifacts/figures/fig4_pareto_frontier.png) | `4,091 B` / `215,605 B` | 3-axis Pareto frontier (`p95 latency` vs `audited pass rate`, bubble radius = non-pass rate) connecting non-dominated methods. |
| [`artifacts/tables/eval_summary.md`](../artifacts/tables/eval_summary.md) & [`.tex`](../artifacts/tables/eval_summary.tex) | `977 B` / `630 B` | Code-generated Markdown and LaTeX evaluation tables (zero manual transcription). |

---

## 8. Supply-Chain SBOM, Policy Audit & Strict Verifier Bundle

- **CycloneDX 1.5 SBOM ([`artifacts/sbom.cdx.json`](../artifacts/sbom.cdx.json), `30,269 B`) & Policy Audit ([`artifacts/dep_audit.json`](../artifacts/dep_audit.json)):**
  - `audit_mode: "offline_policy_audit_only"`, `network_calls_made: false`, `sbom_scope: "transitive_closure"`.
  - **`50` transitive CycloneDX 1.5 components** captured; **`18/18` `requirements.lock` pins matched** verbatim; **`0` banned packages** (`pickle`/`joblib`/`dill`, etc.); `0` errors / `0` warnings.
- **Strict Submission Verifier ([`artifacts/verification_report.json`](../artifacts/verification_report.json) & [`artifacts/archive_summary.json`](../artifacts/archive_summary.json)):**
  - Command: `python tools/verify_submission.py --strict --build-zip artifacts/validation-artifacts.zip`
  - Result: **`PASS` (`0` errors, `0` warnings)** across all 12 verification checks.
  - Archive: [`artifacts/validation-artifacts.zip`](../artifacts/validation-artifacts.zip) — **`743,712 B`**, **`20` verified artifact members** + POSIX `MANIFEST.sha256` (`21` zip entries total), archive SHA-256 `sha256:becf3677b8a2df44289b6a6600251e525548323fab741c2e5d59fa380205b32a`, `verification_report_sha256_matches_zip: true`.
- **Turnkey Live Demo (`python scripts/run_live_demo.py --headless`):** **`7/7` stages PASS in `16.00s`** on live loopback `http://127.0.0.1:8000`.

---

## 9. Tier-2 Hardware Benchmarks Marked `[PENDING MAC EXECUTION]`

The following live hardware evaluations require an Apple Silicon MacBook Pro M5 Max (`64 GB` unified memory) and are **explicitly unexecuted** on the Tier-1 Windows 11 sandbox host (zero metrics fabricated):
1. **`T2` Real Model Benchmark (`Qwen3.8-27B Q4_K_M` vs `gpt-oss-20b` on Metal):** `30` prompts (~13.5k tokens) + `>= 30 min` sustained run logging live `TTFT`, `ITL`, `iogpu.wired_limit_mb`, swap delta, and GBNF compile (`configs/model.lock.json`).
2. **`T1-Mac` & `T5` Live ES 9.5.5 `arm64` + `elastic-package 0.126.4`:** Live `DockerESAdapter` + `>= 20` differential oracle cases on a throwaway ES node.
3. **Live `rsigma 0.23.0` Binary Execution:** Native Rust `rsigma` CLI execution alongside the verified 15-rule Sigma YAML corpus.
4. **`T4` macOS `pf` / `pflog0` Egress Witness & `_assistant`/`_llama` `EACCES` Isolation:** Live host + Docker-VM positive egress probes using [`configs/ops/pf.conf`](../configs/ops/pf.conf).
5. **`T9` APFS Encrypted SSD Restore Drill & Live Human `T11` Canary Session:** Full backup restore timing and live human operator review calibration.
