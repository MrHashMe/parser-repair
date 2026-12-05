# Validation Record — Security-Log Parser Repair Workbench (`parser-repair`)

**Course:** MAAI7102 Software Engineering and Programming (`MAAI-7102-002`), MBZUAI  
**Repository:** `parser-repair` (`v1.0.0`) · **Companion Records:** [Traceability Matrix](docs/TRACEABILITY_MATRIX.md) · [Testing & Evaluation Evidence](docs/TESTING_AND_EVALUATION_EVIDENCE.md) · [Implementation Report](docs/IMPLEMENTATION_REPORT.pdf) · [Grader's Guide](README_FOR_GRADER.md)

This document is the reproducible validation record backing the final report. Every threshold below was pre-registered in [docs/PROPOSAL_FIXED.md](docs/PROPOSAL_FIXED.md) and [docs/ARCHITECTURE_FIXED.md](docs/ARCHITECTURE_FIXED.md) prior to testing, with **zero post-hoc threshold relaxations**. Measured outcomes, simulated/mocked smoke runs, archived predecessor measurements, and unexecuted target-host items are strictly separated throughout.

---

## 1. Acceptance criteria and traceability

All 25 functional (`FR-1`–`FR-12`) and non-functional (`NFR-1`–`NFR-13`) acceptance criteria were frozen before test execution in [docs/PROPOSAL_FIXED.md](docs/PROPOSAL_FIXED.md) and [docs/ARCHITECTURE_FIXED.md](docs/ARCHITECTURE_FIXED.md). Current tally: **14 `pass`**, **1 `fail` (`NFR-11`)**, and **10 `partial`**.

| Requirement | Acceptance criterion | Test(s) | Result | Status |
|---|---|---|---|---|
| **FR-1** | Per-message-ID drift detection (triggers even at failing share `<= 1%`) + batch critical-field fill-rate drop `>= 5 pp`; fail-closed on `no_input`/`es_error` (`ADR-015`). | [tests/unit/test_c1_c3_repair_case.py](tests/unit/test_c1_c3_repair_case.py), [tests/adversarial/test_rt3_pipeline_eval.py](tests/adversarial/test_rt3_pipeline_eval.py), [tests/e2e/test_e2e_asa_lifecycle.py](tests/e2e/test_e2e_asa_lifecycle.py) | All C1 drift, `>= 5 pp` fill-rate (`M048` killed), spurious-field, and fail-closed tests pass (`701/701` Win & WSL2). | pass |
| **FR-2** | Quarantine raw lines by deterministic 64-hex `event_id`; reserve `>= 3` distinct held-out lines first (`>= 2` devices when available) before `<= 5` shown failing/passing. | [tests/unit/test_c1_c3_repair_case.py](tests/unit/test_c1_c3_repair_case.py), [tests/adversarial/test_rt3_pipeline_eval.py](tests/adversarial/test_rt3_pipeline_eval.py) | Held-out-first stratification (`M049` killed), deterministic hashing, and zero held-out/shown overlap verified. | pass |
| **FR-3** | Localize `0..3` suspect processors via verbose simulation error & field-value divergence tracing, continuing past `ignore_failure`. | [tests/unit/test_c1_c3_repair_case.py](tests/unit/test_c1_c3_repair_case.py), [tests/adversarial/test_rt3_pipeline_eval.py](tests/adversarial/test_rt3_pipeline_eval.py) | Error-step and silent value-divergence localization plus `ignore_failure` tracing (`M050` killed) pass across all cases. | pass |
| **FR-4** | Schema-checked AI patch proposal from allowed inputs only: `0` held-out/oracle leakage, escaped `<data>` blocks, pre-charge token budget (`case_too_long`). | [tests/unit/test_c4_c5.py](tests/unit/test_c4_c5.py), [tests/contract/test_json_schemas_36.py](tests/contract/test_json_schemas_36.py), [tests/adversarial/test_prompt_injections.py](tests/adversarial/test_prompt_injections.py), [tests/e2e/test_e2e_asa_lifecycle.py](tests/e2e/test_e2e_asa_lifecycle.py) | Zero held-out/oracle leakage across `26/26` prompt-injection/exfil tests; XML/bidi escaping (`M051`) & pre-charge cap verified. *(Model output validity evaluated separately under `NFR-11`.)* | pass |
| **FR-5** | Deterministic post-proposer validation against closed 10-processor allowlist ([docs/specs/allowlist-1.0.0.json](docs/specs/allowlist-1.0.0.json)), pointer ordering, control-char & static ReDoS rules. | [tests/unit/test_c4_c5.py](tests/unit/test_c4_c5.py), [tests/adversarial/test_rt1_security_fuzz.py](tests/adversarial/test_rt1_security_fuzz.py), [tests/adversarial/test_rt3_gates_es_sigma.py](tests/adversarial/test_rt3_gates_es_sigma.py), [tools/lints.py](tools/lints.py) | Exact 10-processor parity, 10-code precedence, 15 static ReDoS bypass blocks, and `_`-prefix smuggling guards (`M001–M005, M035` killed) pass. | pass |
| **FR-6** | Isolated candidate replay & deterministic gates `G1`, `G2` (`>= 3` held-out), `G3` (OCSF 1.9.0), `G4` (Sigma), `G5` (mapping + `_count == 0`), `G6` (anti-overfit + 8-probe ReDoS) with zero `sandbox-es` writes. | [tests/unit/test_gates_c6_c7.py](tests/unit/test_gates_c6_c7.py), [tests/unit/test_gate_boundaries.py](tests/unit/test_gate_boundaries.py), [tests/adversarial/test_redos_bank.py](tests/adversarial/test_redos_bank.py), [tests/adversarial/test_unsafe_controls.py](tests/adversarial/test_unsafe_controls.py), [tests/unit/test_rsigma_runner.py](tests/unit/test_rsigma_runner.py) | `G1, G2, G4, G5, G6` pass under simulated ES & Sigma (`6/6` unsafe classes & `15/15` Sigma controls blocked); **`G3` deferred by design per `ADR-023`**; live ES 9.5.5 + `rsigma 0.23.0` differential pending. | partial |
| **FR-7** | Exact-receipt human approval (`C8`) + one-time baseline `P0` approval with untrusted LLM rationale stripped from static escaped HTML report. | [tests/unit/test_c8_c9_ops.py](tests/unit/test_c8_c9_ops.py), [tests/integration/test_api_fastapi.py](tests/integration/test_api_fastapi.py), [tests/adversarial/test_rt1_security_fuzz.py](tests/adversarial/test_rt1_security_fuzz.py) | Exact digest binding, `409` stale/changed receipt refusal (`M012–M015` killed), deny-all CSP, bidi/HTML escaping, and rationale stripping pass. | pass |
| **FR-8** | Sole `l15-c9` writer on `sandbox-es`, canonical `PUT->GET` read-back, `T12b` prior reinstall on mismatch, and forward-only monotonic restore (`P2->P1->P0->[]`). | [tests/integration/test_es_access.py](tests/integration/test_es_access.py), [tests/unit/test_c8_c9_ops.py](tests/unit/test_c8_c9_ops.py), [tests/chaos/test_chaos_fault_injection.py](tests/chaos/test_chaos_fault_injection.py), [tools/ast_check.py](tools/ast_check.py) | Sole chokepoint AST-verified (`0` violations); mock `T12b` reinstall & monotonic restore (`M016–M020, M039`) pass; live ES 9.5.5 read-back witness ([scripts/witness_live_release.py](scripts/witness_live_release.py)) pending. | partial |
| **FR-9** | Exact 11-state job FSM & 30 closed reason codes enforced via SQLite CHECK constraints & 23 triggers (`jobs.reason_code = NULL` outside `failed`/`superseded`). | [tests/contract/test_schema_sql_89.py](tests/contract/test_schema_sql_89.py), [tests/contract/test_json_schemas_36.py](tests/contract/test_json_schemas_36.py), [tools/lints.py](tools/lints.py) | `101/101` SQLite DDL/trigger tests & `42/42` JSON Schema contract tests pass; exact 11-state / 30-code parity verified. | pass |
| **FR-10** | Same-gate deterministic baseline fallback (`B1 v1`, fast-fail 3-tier `<= 200` evals, `<= 2` edits) & manual `--manual` patch submission. | [tests/unit/test_b1_evaluator.py](tests/unit/test_b1_evaluator.py), [tests/e2e/test_e2e_asa_lifecycle.py](tests/e2e/test_e2e_asa_lifecycle.py), [tests/chaos/test_chaos_fault_injection.py](tests/chaos/test_chaos_fault_injection.py) | `B1 v1` zero-held-out-search invariant, budget/deadline abstention (`M047`), LLM-down fallback (Chaos #2), and `--manual` path pass. | pass |
| **FR-11** | Human-only oracle update, approval revocation, alarm `ack`, `backup_failed` refusal, `T6` reconcile, `delete-expired` tombstones, and tamper-evident `export-evidence`. | [tests/unit/test_c8_c9_ops.py](tests/unit/test_c8_c9_ops.py), [tests/integration/test_reconcile_t6.py](tests/integration/test_reconcile_t6.py), [tests/unit/test_evidence_integrity.py](tests/unit/test_evidence_integrity.py), [tests/integration/test_api_fastapi.py](tests/integration/test_api_fastapi.py) | All 21 REST routes, 21 CLI subcommands, `T6` reconcile/restore/ack (`M026–M029`), tombstones, and standalone `verify.py` archive verification (`M040–M041`) pass. | pass |
| **FR-12** | Paired `C4` vs `B1 v1` benchmark (`n >= 30`), 10k cluster-bootstrap 95% CI, exact McNemar & cluster sign test, MDE, strict `ADR-033` verdict, ablations, code-generated figures/tables. | [tests/unit/test_b1_evaluator.py](tests/unit/test_b1_evaluator.py), [tests/unit/test_paired_sensitivity.py](tests/unit/test_paired_sensitivity.py), [scripts/run_t2_live_gpu.py](scripts/run_t2_live_gpu.py), [artifacts/eval_summary_live_gpu.json](artifacts/eval_summary_live_gpu.json) | Harness, paired statistics, and figures pass; RTX 5090 7B vs B1 yielded `Inconclusive` (`B1 50.0%` vs `C4 21.9%`, `audit_and_controls_unverified`, simulated ES/Sigma). | partial |
| **NFR-1** | Model-call latency `p95 <= 200 s` on ~13.5k-token prompts; timeout `min(240 s, 1.5 x T2 p95)`; report `TTFT` & `ITL`. | [scripts/run_t2_live_gpu.py](scripts/run_t2_live_gpu.py), [artifacts/t2_live_gpu_profile.json](artifacts/t2_live_gpu_profile.json), [artifacts/eval_summary_live_gpu.json](artifacts/eval_summary_live_gpu.json) | RTX 5090 7B diagnostic: 153 calls TTFT p95 `1.43 s`, ITL p95 `7.25 ms`, 5-step sweep max `2.09 s` (`<= 200 s`); **target Mac M5 Max 27B p95 pending**. | partial |
| **NFR-2** | Monotonic job time budget `<= 900 s` (`M2a <= 3 x 240 s` + `M2b <= 180 s`). | [tests/unit/test_worker_and_control_plane.py](tests/unit/test_worker_and_control_plane.py), [tests/e2e/test_e2e_asa_lifecycle.py](tests/e2e/test_e2e_asa_lifecycle.py), [artifacts/eval_summary_live_gpu.json](artifacts/eval_summary_live_gpu.json) | Worker monotonic timeout & `job_budget` enforcement verified; measured RTX 32-case job p95 `12.16 s` (C4) / `1.17 s` (B1), max `15.04 s` (`<< 900 s`). | pass |
| **NFR-3** | Host memory ceiling `<= 41.7 GiB`, `0` swap growth, `>= 2 GiB` available, `>= 30 min` sustained. | [tests/unit/test_c8_c9_ops.py](tests/unit/test_c8_c9_ops.py), [tests/e2e/test_e2e_asa_lifecycle.py](tests/e2e/test_e2e_asa_lifecycle.py), [artifacts/t2_live_gpu_profile.json](artifacts/t2_live_gpu_profile.json) | Async `5 s` memory watchdog (`M046` killed) verified & RTX peak VRAM `10,670 / 32,607 MiB`; **Mac M5 Max 30-min sustained RAM/swap pending**. | partial |
| **NFR-4** | Zero runtime egress (`0` non-loopback IP packets) via loopback guards, `--network none`, and macOS `pf` + Docker-VM positive probe. | [tests/unit/test_storage_spine.py](tests/unit/test_storage_spine.py), [tests/unit/test_tools_and_iac.py](tests/unit/test_tools_and_iac.py), [configs/ops/pf.conf](configs/ops/pf.conf), [artifacts/iac_audit.json](artifacts/iac_audit.json) | Static loopback URL/bind guards (`M055, M058–M059`), `--network none` IaC audit, and `startup_mac.sh --dry-run` pass; **live Mac `pf` egress witness (`T4`) pending**. | partial |
| **NFR-5** | Bounded queue & concurrency: `1` active job (`one_running_job`), `<= 10` queued workflow jobs (`enforce_queue_cap_insert`/`_update`). | [tests/contract/test_schema_sql_89.py](tests/contract/test_schema_sql_89.py), [tests/stress/test_rt2_concurrency_crash.py](tests/stress/test_rt2_concurrency_crash.py) | SQLite partial index, both queue-cap triggers, `activation_lock`, and 16-thread CAS concurrency tests pass (`701/701` Win & WSL2). | pass |
| **NFR-6** | Single worker (`var/worker.lock`), loopback FastAPI (`127.0.0.1:8000`, `0600` bearer token), thin CLI, SQLite `BEGIN IMMEDIATE` + `busy_timeout=5000`. | [tests/integration/test_api_fastapi.py](tests/integration/test_api_fastapi.py), [tests/stress/test_rt2_concurrency_crash.py](tests/stress/test_rt2_concurrency_crash.py), [tests/stress/test_rt4_live_e2e_torture.py](tests/stress/test_rt4_live_e2e_torture.py), [compose.yaml](compose.yaml) | Clean-host `701/701` Win & WSL2, `0600` POSIX secret checks (`M060`), black-box live uvicorn + CLI parity, and WSL2 Docker Compose smoke (`/health` 200) all pass. | pass |
| **NFR-7** | Load envelope: all ES calls (`C3 + C6 + G5`) within `M2b <= 180 s` at `1x`; fast-fail `B1 v1 < 900 s`. | [docs/historical_evidence/T1/latency.csv](docs/historical_evidence/T1/latency.csv), [artifacts/eval_summary_live_gpu.json](artifacts/eval_summary_live_gpu.json), [tests/stress/test_rt5_full_soak.py](tests/stress/test_rt5_full_soak.py) | Archived ES 9.5.4 `T1` p95 `0.4366 s` (`50/50`), simulated `B1` max `1.33 s`, and 5-cycle soak pass; **live ES 9.5.5 target load envelope pending**. | partial |
| **NFR-8** | Data retention & tombstones: raw/CAS/`C8` artifacts deleted at `30` days only after chained `DeletionRecord v1` tombstone; protected `var/` paths blocked. | [tests/unit/test_c8_c9_ops.py](tests/unit/test_c8_c9_ops.py), [tests/integration/test_api_fastapi.py](tests/integration/test_api_fastapi.py), [tests/adversarial/test_rt1_security_fuzz.py](tests/adversarial/test_rt1_security_fuzz.py) | Tombstone-before-unlink, `0o444` CAS read-only cleanup, ADS/directory/protected-path refusal, and outbox chain continuity pass on Win & WSL2. | pass |
| **NFR-9** | Zero approved releases lost; code deletes zero DB rows; timed APFS SSD restore drill `<= 10 min`. | [tests/contract/test_schema_sql_89.py](tests/contract/test_schema_sql_89.py), [tests/chaos/test_chaos_fault_injection.py](tests/chaos/test_chaos_fault_injection.py), [tests/stress/test_rt2_concurrency_crash.py](tests/stress/test_rt2_concurrency_crash.py) | `NO DELETE` triggers on all append-only tables, monotonic rollback (`P2->P1->P0->[]`), and atomic backup verification pass; **physical APFS SSD timed drill (`T9`) pending**. | partial |
| **NFR-10** | Single-host availability & crash recovery: `GET /health == 200`, `startup_check` passes, restore `<= 10 min`, `RPO = 1 working day`, `RTO <= 4 h`. | [scripts/chaos_break_test.py](scripts/chaos_break_test.py), [tests/integration/test_outbox_crash_t7.py](tests/integration/test_outbox_crash_t7.py), [artifacts/chaos_report.json](artifacts/chaos_report.json) | `8/8` chaos drills (incl. 2 real OS hard-kills) and `6/6` `T7` outbox crash tests pass on Win & WSL2; **physical backup recovery & live container restart pending**. | partial |
| **NFR-11** | Model output validity `>= 99%` (`>= 99/100` distinct prompts, `<= 1` invalid; 95% Clopper-Pearson `>= 95.34%` 1-sided); `T2 >= 29/30` Bundle Gate. | [scripts/run_t2_live_gpu.py](scripts/run_t2_live_gpu.py), [artifacts/nfr11_bundle_gate.json](artifacts/nfr11_bundle_gate.json) | **FAILED:** `96/96` valid JSON, but **`78/96 (81.25%)` schema-valid** (`26/32` first-attempt) and **`69/96 (71.88%)` C5-valid** (`27` `schema_violation`); `100` distinct prompts also unmet. | **fail** |
| **NFR-12** | Clean checkout reproduces (`terraform apply` + `make all`); missing lock, dirty Git tree on scored live run, or hash mismatch -> `refuse_run`. | [tools/tasks.py](tools/tasks.py), [scripts/verify_wsl.py](scripts/verify_wsl.py), [tools/wheelhouse_lock.py](tools/wheelhouse_lock.py), [artifacts/test_run_receipt.json](artifacts/test_run_receipt.json), [Mac_Verification/README.md](Mac_Verification/README.md) | Windows `701/701`, WSL2 Ubuntu 60-wheel hash-locked `701/701` (`9/9` stages), Mac M5 Pro Runs 1–4, & Compose smoke pass; **hosted Ubuntu CI verified at release push & live-engine qualification pending**. | partial |
| **NFR-13** | `>= 80%` automated coverage (target `>= 85%`), `>= 85%` AST mutation kill, durable `EvidenceReceipt v1` & tamper-evident hash chain. | [artifacts/coverage.xml](artifacts/coverage.xml), [artifacts/mutation_report.json](artifacts/mutation_report.json), [artifacts/verification_report.json](artifacts/verification_report.json), [tools/verify_submission.py](tools/verify_submission.py) | Clean-host Windows `701/701`, `93.66%` line / `84.64%` branch / `91.14%` combined cov, `100/100` curated mutation (`1.00`), `18/18` strict verify; WSL2 `90.82%` / `100/100` / `18/18`; Compose smoke pass. | pass |

---

## 2. Functional testing

The automated pytest suite contains **701 test cases across 41 test modules** organized into seven suites (`unit`, `contract`, `integration`, `e2e`, `adversarial`, `stress`, `chaos`), executing cleanly on both Windows 11 (`Python 3.11.7`) and native WSL2 Ubuntu Linux (`Python 3.11.15`).

### 2.1 Unit and contract tests (`552` tests across `25` files)

- **Contract tests (`2` files, `143` tests):**
  - [tests/contract/test_schema_sql_89.py](tests/contract/test_schema_sql_89.py) (`101` tests): verifies exact `9` tables, `23` triggers, `9` custom indexes, all `4` SQLite PRAGMAs (`WAL`, `FULL`, `FOREIGN_KEYS`, `busy_timeout=5000`), `isolation_level=None`, all `11` job states, `7` failed + `3` superseded reason codes, `NULL` constraints outside failed/superseded, queue caps (`1` running / `<= 10` queued), `NO UPDATE`/`NO DELETE` immutability, `T12b` resolution ordering, and monotonic restore CTE (`P2->P1->P0->[]`).
  - [tests/contract/test_json_schemas_36.py](tests/contract/test_json_schemas_36.py) (`42` tests): validates all `14` Draft 2020-12 schemas and `16` immutable spec files under [docs/specs/](docs/specs/), RFC 3339 strict timestamps, GBNF keyword bans on `C4RawReply v1`, `RunRecord v1` zero-string-leakage metrics, `GateReport v2` `G5`/`G6`/held-out invariants, and `RepairCase v1` anti-leakage rules.
- **Unit tests (`23` files, `409` tests):**
  - **Core pipeline (`C1`–`C9` & `B1`):** [test_c1_c3_repair_case.py](tests/unit/test_c1_c3_repair_case.py) (`13`), [test_c4_c5.py](tests/unit/test_c4_c5.py) (`30`), [test_gates_c6_c7.py](tests/unit/test_gates_c6_c7.py) (`15`), [test_gate_boundaries.py](tests/unit/test_gate_boundaries.py) (`22` — bracketing `G2` `0.95` & `G6` widths `19/20/500`), [test_b1_evaluator.py](tests/unit/test_b1_evaluator.py) (`17`), [test_c8_c9_ops.py](tests/unit/test_c8_c9_ops.py) (`29`), [test_rsigma_runner.py](tests/unit/test_rsigma_runner.py) (`12`).
  - **Control plane, storage, & adapters:** [test_storage_spine.py](tests/unit/test_storage_spine.py) (`26`), [test_adapters.py](tests/unit/test_adapters.py) (`18`), [test_platform_io.py](tests/unit/test_platform_io.py) (`2`), [test_worker_and_control_plane.py](tests/unit/test_worker_and_control_plane.py) (`5`), [test_control_plane_edges.py](tests/unit/test_control_plane_edges.py) (`6`), [test_evidence_integrity.py](tests/unit/test_evidence_integrity.py) (`19`).
  - **Evaluation, live-engine contracts, & verification tooling:** [test_tier2_live_tools.py](tests/unit/test_tier2_live_tools.py) (`73`), [test_tools_and_iac.py](tests/unit/test_tools_and_iac.py) (`66`), [test_paired_sensitivity.py](tests/unit/test_paired_sensitivity.py) (`20`), [test_operator_study.py](tests/unit/test_operator_study.py) (`16`), [test_deployment_preflight.py](tests/unit/test_deployment_preflight.py) (`5`), [test_wheelhouse_lock.py](tests/unit/test_wheelhouse_lock.py) (`4`), [test_live_acceptance.py](tests/unit/test_live_acceptance.py) (`3`), [test_suite_receipt.py](tests/unit/test_suite_receipt.py) (`3`), [test_wsl_verification.py](tests/unit/test_wsl_verification.py) (`3`), [test_es_differential.py](tests/unit/test_es_differential.py) (`2`).

### 2.2 Integration tests (`26` tests across `4` files)

- [tests/integration/test_api_fastapi.py](tests/integration/test_api_fastapi.py) (`15` tests): exercises all `21` FastAPI REST routes end-to-end, loopback `bind_host` rejection, unauthenticated vs Bearer `/health` degradation, separate approval-token scoping (`WORKBENCH_APPROVAL_TOKEN_FILE`), `sigma_rules_path` jail traversal blocks, FastAPI `lifespan` `startup_check` latching `refuse_run` on corrupt CAS/outbox, async `re-attempt` (`409` on manual), background worker queue drain, and real loopback HTTP wiring to `mock-llm` matching [compose.yaml](compose.yaml).
- [tests/integration/test_es_access.py](tests/integration/test_es_access.py) (`3` tests): enforces `ADR-020` RBAC isolation — `ESReadClient` never touches `l15-c9` or writes pipelines, `write_pipeline_c9_only` enforces canonical read-back round-trip, and static AST checks confirm Layer-1 boundary purity.
- [tests/integration/test_outbox_crash_t7.py](tests/integration/test_outbox_crash_t7.py) (`6` tests): `T7` transactional outbox recovery across crash-before-append, torn non-LF EOF truncate-and-replay, crash-after-append before `flushed_at`, flushed-line tamper (`refuse_run`, never auto-healed), unexpected trailing garbage fail-closed, and orphan running-job / tombstone recovery.
- [tests/integration/test_reconcile_t6.py](tests/integration/test_reconcile_t6.py) (`2` tests): `T6` out-of-band `sandbox-es` drift raising `unapproved_write` + `refuse_run` until restored and acknowledged, plus active-approval revocation gating `ack`.

### 2.3 End-to-end, negative, adversarial, stress, and chaos tests (`123` tests across `12` files)

- **End-to-end user workflows ([tests/e2e/test_e2e_asa_lifecycle.py](tests/e2e/test_e2e_asa_lifecycle.py), `8` tests):**
  - Full `%FTD-6-302013` drift lifecycle (`C1` scan -> `C2` quarantine -> `C3` localize -> `C4` retry -> `C5` lint -> `G1–G6` replay -> `C8` HTML report & exact-receipt approval -> `C9` activation & post-release parse verification).
  - Fallback workflows: `--manual` patch submission and `B1 v1` deterministic fallback while the local LLM endpoint is down.
  - Full direct-mode CLI subcommand suite (`21` subcommands) and loopback HTTP CLI-to-FastAPI dispatch mode.
  - Worker policy enforcement: pre-charge `case_too_long`, `memory_ceiling`, abstain/timeout/exhausted-C5-retry states, and `session_locked` / `refuse_run` propagation.
- **Negative & adversarial test matrix (organized by fault class):**
  - **Invalid inputs & injection/smuggling:** [test_prompt_injections.py](tests/adversarial/test_prompt_injections.py) (`26` tests: `25` prompt-injection attacks including `<data>` breakouts, banned Painless/`drop`/`reroute`/`enrich`/`on_failure` processors, bidi/homoglyph/NUL smuggling, duplicate JSON keys, canary exfil -> `0` hijacks, `0` leaks), [test_rt1_security_fuzz.py](tests/adversarial/test_rt1_security_fuzz.py) (`26` tests: `15` static ReDoS bypasses, Grok billion-laughs depth bomb, zip-slip/duplicate/symlink export blocks, path traversal, ADS deletion blocks, strict JSON/header/size fuzzing), [test_rt3_gates_es_sigma.py](tests/adversarial/test_rt3_gates_es_sigma.py) (`10` tests: `_`-prefix field smuggling across `C5`/`G2`/`G5`, impossible calendar dates/int widths/ports, scalar-on-object conflicts, empty oracle, broadened captures), [test_unsafe_controls.py](tests/adversarial/test_unsafe_controls.py) (`2` tests: `6/6` pilot unsafe candidate classes & `15/15` Sigma alert-loss/addition controls rejected), [test_t11_canary_harness.py](tests/adversarial/test_t11_canary_harness.py) (`3` tests: blinding, Wilson threshold, canary failure remediation).
  - **Unavailable dependencies:** [test_chaos_fault_injection.py](tests/chaos/test_chaos_fault_injection.py) (Chaos #1 `eval-es` down -> `503` + `dependency_error`, Chaos #2 LLM down -> `C4` fails closed while `B1 v1` completes), [test_api_fastapi.py](tests/integration/test_api_fastapi.py) (`sandbox-es` down fails closed on approve), [test_adapters.py](tests/unit/test_adapters.py) (`DockerESAdapter` fails closed without CA cert), [test_rt4_live_e2e_torture.py](tests/stress/test_rt4_live_e2e_torture.py) (`7` tests: non-2xx ES errors, redirect/proxy/corrupt-key LLM errors, corrupt SQLite & CaseBundle fail-closed).
  - **Timeouts & bounded resource limits:** [test_redos_bank.py](tests/adversarial/test_redos_bank.py) (`10` tests: 8-class `8,192 B` probe bank kills catastrophic `gsub`/`kv`/`split`/`grok` regexes within `1.0 s` isolated subprocess timeout), [test_rt4_live_e2e_torture.py](tests/stress/test_rt4_live_e2e_torture.py) (slowloris HTTP LLM stall), [test_b1_evaluator.py](tests/unit/test_b1_evaluator.py) (B1 search deadline & 200-eval budget), [test_c8_c9_ops.py](tests/unit/test_c8_c9_ops.py) (mid-call async memory watchdog latch with zero thread leak).
  - **Error, tamper, concurrency, soak, & OS hard-kill faults:** [test_rt2_concurrency_crash.py](tests/stress/test_rt2_concurrency_crash.py) (`11` tests: `activate` vs `revoke` lock serialization, TX-2 post-ES revocation abort into `T12b` reinstall, concurrent backup/outbox/reconcile, 16-thread CAS put/get, subprocess kill lock release), [test_rt3_pipeline_eval.py](tests/adversarial/test_rt3_pipeline_eval.py) (`9` tests: `ADR-033` all verdict branches, attempt-2 `case_too_long` telemetry preservation, MDE clamping), [test_rt5_full_soak.py](tests/stress/test_rt5_full_soak.py) (`2` tests: 5-cycle persistent multi-stream soak & repeated benchmark redaction invariants), and [test_chaos_fault_injection.py](tests/chaos/test_chaos_fault_injection.py) (`9` tests exercising all **`8/8` scenarios** of [scripts/chaos_break_test.py](scripts/chaos_break_test.py) — **explicitly separating 6 in-process simulated fault drills `#1–#6` from 2 real OS child-process hard-kill drills `#7` SQLite write/lock kill & `#8` CAS staging orphan kill**).

### 2.4 Test summary, coverage, and mutation report

| Verification environment | Suite result (`pass / total`) | Line / Branch / Combined coverage | Curated mutation | Chaos drills | Strict verify | Artifact / Record |
|---|---|---|---|---|---|---|
| **Windows 11 clean `.venv`** (`Python 3.11.7`, native pytest) | **`701 / 701`** (`0` fail/err/skip, `337.3 s`) | **`93.66%`** (`12,644/13,500`) / **`84.64%`** (`4,425/5,228`) / **`91.14%`** (`17,069/18,728`) | **`100 / 100`** (`1.00`, `69.5 s`) | **`8 / 8`** (`7.5 s`) | **`18 / 18` OK** (`17/17` report + seal) | [pytest.xml](artifacts/pytest.xml), [coverage.xml](artifacts/coverage.xml), [test_run_receipt.json](artifacts/test_run_receipt.json), [verification_report.json](artifacts/verification_report.json) |
| **WSL2 Ubuntu 24.04.4 LTS** (native ext4, `Python 3.11.15`, 60-wheel offline lock) | **`701 / 701`** (`0` fail/err/skip, `222.3 s`) | **`93.28%`** (`12,593/13,500`) / **`84.45%`** (`4,415/5,228`) / **`90.82%`** (`17,008/18,728`) | **`100 / 100`** (`1.00`, `33.4 s`) | **`8 / 8`** (`4.7 s`) | **`18 / 18` OK** (`9 / 9` WSL stages) | [scripts/verify_wsl.py](scripts/verify_wsl.py), [docs/TESTING_AND_EVALUATION_EVIDENCE.md](docs/TESTING_AND_EVALUATION_EVIDENCE.md) *(same `inputs_sha256: 65e7bd99...`)* |
| **Apple M5 Pro native macOS** (Runs 1–4 history) | Run 3 (`68fc94a`): `698 / 701`; Run 4 (`7fefafa`): student-reported green | Run 3 full suite executed (`7/7` demo stages) | Run 3: `100 / 100` | Run 3: `8 / 8` | Run 3 failed on 3 tests; Run 4 reported green | [Mac_Verification/README.md](Mac_Verification/README.md) |
| **WSL2 Docker Compose Tier-1 smoke** (ext4, `var/secrets/api.token` `0600`) | `mock-llm` & `workbench-api` `healthy` (~8 s); `/health` `200` (unauth & Bearer + `[MOCKED]`); `/v1/status` `200` | N/A (runtime container smoke) | N/A | Clean `down -v` | Compose config OK | [compose.yaml](compose.yaml), [artifacts/iac_audit.json](artifacts/iac_audit.json) |
| **Archived restricted-host Windows snapshot** *(superseded provenance)* | `680 / 701` (`21` failed: `20` WinError 10013 loopback TCP + `1` Git Bash namespace) | `91.90%` / `82.40%` / `89.25%` | `100 / 100` | `8 / 8` | Failed due to 21 host-blocked tests | [docs/TESTING_AND_EVALUATION_EVIDENCE.md](docs/TESTING_AND_EVALUATION_EVIDENCE.md) |

**Per-layer coverage breakdown** (Windows clean `.venv`, [artifacts/coverage.xml](artifacts/coverage.xml), `40` source modules; lowest single module is `core/cas.py` at `83.4%` combined — every module exceeds the `80%` floor and the codebase exceeds the `85%` target):

| `ADR-020` Layer | Modules | Lines covered | Branches covered | Combined rate |
|---|---:|---:|---:|---:|
| **Layer 0** (errors, config, schemas, grok, platform I/O) | 9 | `1,199 / 1,288` (`93.09%`) | `376 / 450` (`83.56%`) | **`90.62%`** |
| **Layer 1** (db, cas, outbox, es_access, rsigma, adapters) | 9 | `3,508 / 3,764` (`93.20%`) | `1,275 / 1,482` (`86.03%`) | **`91.17%`** |
| **Layer 2** (`C1`–`C8`, `B1`, reconcile, backup) | 11 | `3,862 / 4,181` (`92.37%`) | `1,685 / 2,030` (`83.00%`) | **`89.31%`** |
| **Layer 3** (`C9` release, startup_check, evidence_export) | 3 | `1,058 / 1,095` (`96.62%`) | `330 / 364` (`90.66%`) | **`95.13%`** |
| **Layer 4** (control_plane, worker, evaluator, API, CLI) | 8 | `3,017 / 3,172` (`95.11%`) | `759 / 902` (`84.15%`) | **`92.69%`** |
| **Total (`src/parser_repair`)** | **40** | **`12,644 / 13,500` (`93.66%`)** | **`4,425 / 5,228` (`84.64%`)** | **`91.14%`** |

**Curated AST mutation caveat ([artifacts/mutation_report.json](artifacts/mutation_report.json)):** `100/100` killed (`0` survived, `0` timed out, `0` invalid, `kill_rate = 1.00 >= 0.85` threshold) across `34` modules and `61` passing baseline selector groups is explicitly a **curated sample** (`34` of `2,368` enumerated generic operator sites plus `66` targeted safety/security guards), not an exhaustive mutation run over all `2,368+` sites.

---

## 3. AI component evaluation

### 3.1 Evaluated model, corpus, and statistical design

- **Evaluated model (`[Measured — RTX 5090]`):** `Qwen2.5-Coder-7B-Instruct-Q4_K_M` (`model_id: qwen2.5-coder-7b-instruct`), greedy decoding (`T = 0`, `seed = 42`, `ctx = 16,384`, `max_input_tokens = 14,336`), served locally over loopback `http://127.0.0.1:8080` on an NVIDIA GeForce RTX 5090 (32 GB VRAM) at commit `a7ca2ba` ([artifacts/eval_summary_live_gpu.json](artifacts/eval_summary_live_gpu.json), [artifacts/runs_live_gpu.csv](artifacts/runs_live_gpu.csv)). The target deployment model `Qwen3.8-27B-Q4_K_M` ([configs/model.lock.json](configs/model.lock.json)) has not yet been evaluated on the target Apple Mac M5 Max.
- **Benchmark corpus (`[Simulated ES/Sigma]`):** `32` parser-drift cases (`16` base in [configs/fixtures/benchmark_cases/](configs/fixtures/benchmark_cases/) + `16` extended in [configs/fixtures/benchmark_cases_extended/](configs/fixtures/benchmark_cases_extended/)) across **`14` drift families** and **`5` log streams** (`cisco-asa`: 23, `fortinet-firewall`: 4, `linux-sshd`: 2, `panw-panos`: 2, `checkpoint-firewall`: 1), including `2` pre-labelled out-of-scope expected-abstain cases (`case_15`, `case_31`). In this experiment `llm_is_mock = false`, while **`es_is_mock = true` and `rsigma_is_mock = true`**.
- **Metrics & paired design:** Automated gate pass rate (`G1, G2, G4, G5, G6`; `G3` deferred), `10,000`-replicate family-cluster bootstrap 95% CIs (`seed = 42`), exact two-sided McNemar test on discordant pairs, exact family-cluster sign test, 95% Wilson CIs, conditional paired 80% MDE (`paired_mde_80 = 33.23 pp`; legacy unpaired `mde_80 = 31.38 pp`), and strict `ADR-033` `n >= 30` symmetric verdict requiring human-audited pass rates, prospective baseline competence, must-reject controls, and live adapters.

### 3.2 Paired comparison against deterministic baseline (`B1 v1`) and ablations

Raw results: [artifacts/eval_summary_live_gpu.json](artifacts/eval_summary_live_gpu.json), [artifacts/paired_sensitivity.json](artifacts/paired_sensitivity.json), [artifacts/tables/eval_summary_live_gpu.md](artifacts/tables/eval_summary_live_gpu.md), [artifacts/figures/fig5_live_gpu_eval.png](artifacts/figures/fig5_live_gpu_eval.png), [docs/PAIRED_SENSITIVITY.md](docs/PAIRED_SENSITIVITY.md).

| Arm (`n = 32`, RTX 5090 7B + Simulated ES/Sigma) | Automated gate pass | Family-cluster 95% CI | Wilson 95% CI | p50 / p95 job latency | Outcome breakdown |
|---|---:|---:|---:|---:|---|
| **`B1 v1` (deterministic baseline)** | **`16 / 32` (`50.0%`)** | `25.0% – 72.5%` | `33.6% – 66.4%` | `0.18 s` / `1.17 s` | `16` passed, `16` abstained (`2/2` expected) |
| **`C4` (full 7B proposer, `<= 3` attempts)** | **`7 / 32` (`21.9%`)** | `7.4% – 39.4%` | `11.0% – 38.8%` | `7.59 s` / `12.16 s` | `7` passed, `7` abstained (`2/2` expected), `8` `G5`, `4` `C5`, `4` `G2`, `1` `G1`, `1` `G4` |
| **`c4_no_retry` (single-attempt ablation)** | `6 / 32` (`18.8%`) | `7.4% – 30.3%` | `8.9% – 35.3%` | `2.75 s` / `5.72 s` | `6` passed, `2` abstained, `10` `C5`, `6` `G5`, `4` `G2`, `2` `G1`, `2` `G4` |
| **`c4_no_c3` (no localization ablation)** | `0 / 32` (`0.0%`) | `0.0% – 0.0%` | `0.0% – 10.7%` | `1.79 s` / `9.40 s` | `28` abstained, `2` `G1`, `1` `C5`, `1` `dependency_error` |

- **Paired contingency & hypothesis tests (`C4` vs `B1 v1`):** `Both = 3`, **`B1-only = 13`**, **`C4-only = 4`**, `Neither = 12`. Net gain (`C4 - B1`) = **`-28.125 pp`** (family-cluster 95% CI **`[-55.56, 0.0] pp`**; exact McNemar **`p = 0.049042`**; family-cluster sign test `2 pos / 6 neg / 6 tied`, **`p = 0.289062`**). Formal `ADR-033` verdict is **`Inconclusive`** (`audit_and_controls_unverified`, simulated ES/Sigma, unaudited pass rates).
- **Stream sensitivity ([artifacts/paired_sensitivity.json](artifacts/paired_sensitivity.json)):** All `7` `C4` wins occurred inside `cisco-asa` (`7/23` vs `B1` `14/23`, `-30.43 pp`). Excluding Cisco ASA leaves **non-Cisco `0/9` for `C4` vs `2/9` for `B1`** (`-22.22 pp`, both `B1` wins on `fortinet-firewall`). Equal-stream weighting gives **`-16.09 pp`**, equal-family weighting gives `-27.98 pp`, and `B1 v1` retains a lead under every leave-one-stream-out fold.
- **Forensic ablation findings:**
  1. **Retries rescued `0 / 25` Attempt-1 failures:** In [artifacts/runs_live_gpu.csv](artifacts/runs_live_gpu.csv), all `7/7` `C4` passes succeeded on `attempts_used = 1` (`19` failed after 3 attempts, `4` after 2, `2` abstained on 1). The `7 vs 6` gap between `c4` and `c4_no_retry` is entirely `case_08_asa_silent_value_div` flipping on Attempt 1 (`passed` in `c4` vs `g4_sigma` in `c4_no_retry`) due to GPU floating-point non-determinism, not retry self-correction.
  2. **`c4_no_c3` visibility confound:** Dropping `C3` removes both suspect-processor localization and visibility of non-suspect processors in `RepairCase v1`; the drop to `0/32` therefore conflates localization guidance with prompt visibility.
- **Separation from Tier-1 mocked smoke test:** [artifacts/eval_summary.json](artifacts/eval_summary.json) ([artifacts/runs.csv](artifacts/runs.csv), [artifacts/figures/fig1_paired_pass_rate.png](artifacts/figures/fig1_paired_pass_rate.png)) runs a scripted `MockLLMAdapter` on `16` cases (`C4 15/16 = 93.75%` vs `B1 v1 11/16 = 68.75%`, `verdict = Inconclusive [below_min_cases_n30]`). It validates retry/gate/reporting plumbing only and is **never pooled** with live-GPU model evidence.

### 3.3 Invalid and incorrect AI output detection and handling (`NFR-11` Fail & 100% Containment)

- **`NFR-11` Bundle Gate failure ([artifacts/nfr11_bundle_gate.json](artifacts/nfr11_bundle_gate.json)):** Across `96` live RTX 5090 calls (`32` cases x `3` repeats, `0` infra errors):
  - Valid JSON: **`96 / 96` (`100.0%`)**
  - Schema-valid (`C4RawReply v1`): **`78 / 96` (`81.25%`)**, Wilson 95% CI `72.30%–87.80%` (`26/32` on first call per slug) — **fails** the pre-registered `>= 99%` threshold (and `32` repeated cases do not satisfy the `>= 100` distinct-prompt qualification requirement).
  - `C5`-valid: **`69 / 96` (`71.88%`)**, with **`27` `schema_violation` rejections** (`18` schema-invalid + `9` schema-valid caught by `C5` semantic rules).
  - Repeat determinism: **`24 / 32` (`75.0%`)** exact 3-repeat byte-hash agreement (`82.29%` pairwise) despite `T = 0, seed = 42`.
- **Root causes traced in code:**
  1. **GBNF bound stripping (`18 / 96` schema failures):** [`normalize_gbnf_schema()`](src/parser_repair/adapters/llm_http.py) strips `maxItems`/`maxLength` (and `minItems`/`minLength`) because `llama.cpp`'s GBNF compiler silently degrades to unconstrained decoding on large JSON-Schema bounds. Without token-level cardinality caps, the 7B model emits bloated replies (mean `2,511.3 B` — **`3.5x`** the `722.7 B` mean of `C5`-valid replies) that then fail strict `C4RawReply v1` validation.
  2. **Wire-schema vs `C5` semantic gap (`9 / 96` additional rejections):** [`src/parser_repair/core/c5_linter.py`](src/parser_repair/core/c5_linter.py) enforces stricter rules than wire JSON Schema (valid ECS/dotted field syntax, `gsub` regex compilation, `grok` `pattern_definitions` resolution, cycle/ReDoS limits).
  3. **Stateless bare-tuple retry feedback (`0 / 25` rescues):** [`src/parser_repair/core/c4_adapter.py`](src/parser_repair/core/c4_adapter.py) returns only closed `(reason_code, sanitized_pointer)` tuples to preserve zero-leakage; a 7B model cannot repair complex regex/mapping errors without diff or counterexample context.
  4. **Missing destination `index_mapping` (`8 / 32` `G5` failures):** `RepairCase v1` omits the destination ES field-type mapping, causing the 7B proposer to emit keyword/integer/date type mismatches trapped by `G5`.
- **Deterministic containment & operating decision:** Despite `NFR-11` failing on the 7B model, **100% of invalid or incorrect AI outputs were contained (`0` unsafe escapes into `awaiting_review` or `sandbox-es`)** by `C5` (`allowlist-1.0.0.json`) and `G1–G6`. Because `B1 v1` outperformed `C4` (`50.0%` vs `21.9%`, `10x` faster p95) and the formal verdict is `Inconclusive`, the evidence-backed operating configuration is **`--method b1_v1` (with `--manual` fallback) and mandatory human `C8` approval** (operators must pass `--method b1_v1` explicitly, as omitted `--method` defaults to `c4` in CLI/API).

---

## 4. Non-functional testing

Every metric below is explicitly tagged with its provenance: `[Measured — Win/WSL2]`, `[Measured — RTX 5090]`, `[Simulated ES/Sigma]`, `[Archived ES 9.5.4]`, or `[Pending Mac M5 Max]`.

### 4.1 Latency and throughput (`NFR-1`, `NFR-2`, `NFR-7`)

- **Local 7B inference (`153` calls, [artifacts/eval_summary_live_gpu.json](artifacts/eval_summary_live_gpu.json), [artifacts/figures/fig6_live_gpu_perf.png](artifacts/figures/fig6_live_gpu_perf.png)):** TTFT p50 **`657.54 ms`**, p95 **`1,427.85 ms`**, max **`6,322.82 ms`**; ITL p50 **`6.32 ms`**, p95 **`7.25 ms`**; median decode throughput **`159.45 tok/s`** (p05 `138.74 tok/s`). `[Measured — RTX 5090]`
- **5-step T2 prompt sweep (`128`–`12,288` target tokens, `2` repeats, `128`-token output cap, [artifacts/t2_live_gpu_profile.json](artifacts/t2_live_gpu_profile.json)):** max total wall time **`2.09 s`** (`2,085.2 ms` at `8,192` tokens; `1,793.3 ms` at `12,288` tokens), well below the `200 s` `NFR-1` ceiling on RTX 5090. `[Measured — RTX 5090]` Target Apple Mac M5 Max `27B` p95 on ~13.5k-token prompts: `[Pending Mac M5 Max]`.
- **End-to-end job latency (`32` cases):** `C4` p50 `7.59 s` / p95 **`12.16 s`** / max `15.04 s`; `B1 v1` p50 `0.18 s` / p95 **`1.17 s`** / max `1.33 s` — all far under the `900 s` `NFR-2` job budget (`worker.py` timeout/budget enforcement verified). `[Measured — RTX 5090]` `[Simulated ES/Sigma]`
- **Predecessor ES replay latency ([docs/historical_evidence/T1/latency.csv](docs/historical_evidence/T1/latency.csv), [docs/historical_evidence/T1/fidelity.txt](docs/historical_evidence/T1/fidelity.txt)):** `50/50` 100-doc verbose simulation batches returned HTTP 200 with nearest-rank p95 **`0.4366 s`** and **`0 / 744`** differing events across `19` fixtures. `[Archived ES 9.5.4]` Live ES 9.5.5 192-input differential & `M2b <= 180 s` load envelope: `[Pending Mac M5 Max]`.

### 4.2 Resource usage and concurrency (`NFR-3`, `NFR-5`, `NFR-6`)

- **GPU VRAM ([artifacts/t2_live_gpu_profile.json](artifacts/t2_live_gpu_profile.json)):** Peak **`10,670 / 32,607 MiB`** (`32.7%` of RTX 5090 VRAM across `128`–`12,288` prompt tokens). `[Measured — RTX 5090]`
- **Memory ceiling watchdog ([src/parser_repair/core/worker.py](src/parser_repair/core/worker.py)):** Asynchronous `5 s` ceiling poll aborts active work cleanly as `memory_ceiling` with zero leaked threads (`M046` killed, [test_c8_c9_ops.py](tests/unit/test_c8_c9_ops.py)). `[Measured — Win/WSL2]` Sustained `>= 30 min` `<= 41.7 GiB` RAM / `0` swap growth on Mac M5 Max: `[Pending Mac M5 Max]`.
- **Bounded concurrency & locking:** SQLite enforces `1` running job (`one_running_job`) and `<= 10` queued workflow jobs (`enforce_queue_cap_insert`/`_update`); OS file locks (`fcntl` on POSIX, Win32 `LockFileEx` on Windows via [core/platform_io.py](src/parser_repair/core/platform_io.py)) guard `var/worker.lock` and activation serialization; `16`-thread concurrent CAS put/get passes with zero permission races ([test_rt2_concurrency_crash.py](tests/stress/test_rt2_concurrency_crash.py)). `[Measured — Win/WSL2]`

### 4.3 Failure recovery and durability (`NFR-8`, `NFR-9`, `NFR-10`)

- **8-scenario Chaos suite ([artifacts/chaos_report.json](artifacts/chaos_report.json), [scripts/chaos_break_test.py](scripts/chaos_break_test.py)):** **`8 / 8` passed** on both Windows (`7.453 s`) and WSL2 Linux (`4.723 s`) — six in-process dependency/state drills (`#1` `eval-es` down -> `503`/`dependency_error`, `#2` LLM down -> `B1 v1` fallback, `#3` CAS tamper -> `refuse_run`, `#4` OOB write -> `T6` reconcile -> restore -> `ack`, `#5` `T12b` `readback_mismatch` -> auto-reinstall prior `P0`, `#6` double `outcome_alarm` -> monotonic rollback `P2->P1->P0->[]` with `0` rows deleted) plus **two real OS hard-kill drills** (`#7` hard-killed writer releases lock & rolls back uncommitted SQLite transaction, `integrity_check = ok`; `#8` hard-killed CAS staging leaves orphan `.tmp` cleaned on startup without corrupting canonical `0o444` blobs). `[Measured — Win/WSL2]`
- **Outbox & backup integrity:** `6/6` `T7` outbox crash tests ([test_outbox_crash_t7.py](tests/integration/test_outbox_crash_t7.py)), atomic online SQLite + CAS + JSONL backups with POSIX `MANIFEST.sha256`, and `DeletionRecord v1` retention tombstones pass. `[Measured — Win/WSL2]` Physical APFS Encrypted SSD timed restore (`<= 10 min`) and live container restart drills: `[Pending Mac M5 Max]`.

### 4.4 Security, isolation, and supply-chain checks (`NFR-4`, `NFR-6`, `NFR-12`, `NFR-13`)

- **Static architecture & security invariants ([tools/ast_check.py](tools/ast_check.py), [tools/lints.py](tools/lints.py)):** **`40` source files, `0` violations** — strict 5-layer `ADR-020` DAG, sole `l15-c9` / `write_pipeline_c9_only` chokepoint, zero `pickle`/`eval`/`exec`/`shell=True`, lean `core/` (`ADR-005`), **`16/16` SHA-256 locked specs** under [docs/specs/](docs/specs/), `0` Mermaid/doc lint errors. `[Measured — Win/WSL2]`
- **API, auth, & report hardening:** Pre-body constant-time Bearer auth (`401`/`403`, optional split approval credential `WORKBENCH_APPROVAL_TOKEN_FILE`), loopback-only `bind_host` & `Host` validation, POSIX `0600` secret file enforcement (verified on WSL2 & Docker Compose), `1 MiB` streaming body cap (`413`), deny-all CSP (`script-src 'none'`) + HTML/bidi escaping in `C8`, and `25/25` prompt-injection attacks blocked with `0` data leakage. `[Measured — Win/WSL2]`
- **Supply-chain & IaC ([artifacts/dep_audit.json](artifacts/dep_audit.json), [artifacts/sbom.cdx.json](artifacts/sbom.cdx.json), [artifacts/iac_audit.json](artifacts/iac_audit.json)):** `0` banned packages; `50` transitive CycloneDX 1.5 SBOM components with `0` lockfile mismatches (**offline policy audit only: `audit_mode = offline_policy_audit_only`, `scanned_package_count = 0` — NOT a live CVE/OSV vulnerability scan**); `60`-wheel hash-locked offline Linux install verified in WSL2 (`sha256:9d1bbc70...`, [requirements-linux-cp311-x86_64.lock](requirements-linux-cp311-x86_64.lock)); static Terraform/Compose/Dockerfile checks + live WSL2 Docker Compose Tier-1 smoke pass. `[Measured — Win/WSL2]`
- **Target-host egress witness (`T4`):** macOS `pf` anchor ([configs/ops/pf.conf](configs/ops/pf.conf)) + Docker-VM positive egress probe: `[Pending Mac M5 Max]`.

---

## 5. Limitations

### 5.1 Evidence provenance matrix

| Provenance bucket | Concrete artifacts & scope |
|---|---|
| **Measured (Current Checkout)** | Windows 11 `.venv` (`Python 3.11.7`): `701/701` tests, `91.14%` combined cov, `100/100` curated mut, `8/8` chaos (incl. 2 OS kills), `18/18` strict verify. WSL2 Ubuntu (`Python 3.11.15`, 60-wheel offline lock): `701/701` tests, `90.82%` combined cov, `100/100` mut, `8/8` chaos, `9/9` stages, `18/18` verify. WSL2 Docker Compose Tier-1 smoke (`workbench-api` + `mock-llm` healthy). Apple M5 Pro native Runs 1–4 ([Mac_Verification/README.md](Mac_Verification/README.md)). RTX 5090 live `Qwen2.5-Coder-7B` inference (`153` calls, `96` NFR-11 calls, `5`-step T2 sweep, commit `a7ca2ba`). |
| **Simulated / Mocked** | `MockESAdapter` (`eval-es` & `sandbox-es`) and simulated `rsigma` used across Tier-1 tests and the RTX 5090 7B benchmark (`es_is_mock = true`, `rsigma_is_mock = true`). `MockLLMAdapter` used in Tier-1 `16`-case smoke (`artifacts/eval_summary.json`). Synthetic `T11` operator-study rehearsal (`artifacts/operator_study_rehearsal.json`: `8/10` planted caught, `1/20` false reject, peer `10/10` & `0/20`, `kappa = 0.769`, `0` human participants). |
| **Archived Predecessor** | October 2026 10-pair pilot, ES `9.5.4` `T1` (`0.4366 s` p95, `0/744` diffs), `T3`/`T6`/`T7`/`T12a`/`T12b` harness records ([docs/historical_evidence/README.md](docs/historical_evidence/README.md)), and superseded restricted-host Windows review (`680/701`, `89.25%` cov in [docs/TESTING_AND_EVALUATION_EVIDENCE.md](docs/TESTING_AND_EVALUATION_EVIDENCE.md)). |
| **Estimated / Pending Target Host** | Apple Mac M5 Max `Qwen3.8-27B` `NFR-1` p95 & `NFR-11` `>= 100` distinct-prompt qualification; `NFR-3` 30-min RAM/swap; `T4` macOS `pf` + Docker-VM egress witness; live ES `9.5.5` + `rsigma 0.23.0` 192-input differential & `C9` live read-back (`T1-Mac`/`T5`/`T12b`); `T9` physical APFS SSD restore; blinded human `T11` audit; live online CVE/OSV scan; hosted Ubuntu GitHub Actions CI run at release push. |

### 5.2 System limitations

- **7B model deficit & `NFR-11` failure:** `Qwen2.5-Coder-7B` scored `21.9%` vs `B1 v1`'s `50.0%` (`-28.13 pp`) and failed `NFR-11` (`81.25%` schema-valid, `71.88%` C5-valid). GBNF bound stripping in `llm_http.py`, stateless closed-tuple retries (`0/25` rescues), and missing ES destination mappings in `RepairCase v1` constrain small-model repair quality.
- **Deferred `G3` (`ADR-023`):** OCSF `1.9.0` Class `4001` projection validation is explicitly deferred (`N/A`) pending an independently reviewed projection spec.
- **Single-operator trust boundary & CLI default:** Direct CLI mode trusts local OS user access; role names in API payloads are labels unless distinct OS-protected `WORKBENCH_API_TOKEN_FILE` and `WORKBENCH_APPROVAL_TOKEN_FILE` tokens are provisioned. Omitted `--method` still defaults to `c4`, requiring operators to pass `--method b1_v1` explicitly for the evidence-supported default.

### 5.3 Validation and testing limitations

- **Simulated engines during AI benchmark:** Because `eval-es` and `rsigma` were simulated during the RTX 7B study, automated pass rates await live ES `9.5.5` + `rsigma 0.23.0` qualification ([scripts/qualify_live_engines.py](scripts/qualify_live_engines.py)) and blinded human audit.
- **Corpus skew & statistical power:** `23/32` cases (`71.9%`) belong to `cisco-asa` across only `14` drift families (`paired_mde_80 = 33.23 pp`), limiting generalizability to non-Cisco vendors (`0/9` C4 wins) and statistical precision.
- **Synthetic `T11` rehearsal & curated mutation sample:** [artifacts/operator_study_rehearsal.json](artifacts/operator_study_rehearsal.json) (`8/10` caught, `1/20` false reject, `kappa = 0.769`) verifies the blinding/scoring software only — no human participants have been run yet. Curated mutation (`100/100`) samples `34/2,368` generic sites plus `66` targeted guards.
- **Offline-only dependency audit:** [artifacts/dep_audit.json](artifacts/dep_audit.json) checks lockfile pin parity and banned packages offline (`scanned_package_count = 0`); it does not query a live CVE/OSV advisory feed.

---

## 6. How to reproduce

### Prerequisites

- **Offline Tier-1 verification (Windows 11 / Linux / macOS):** Python `3.11–3.13` (verified on `3.11.7` Win and `3.11.15` WSL2 Ubuntu 24.04), Git.
- **Optional container / Tier-2 live checks:** Docker (`docker compose`), WSL2 Ubuntu 24.04 (on Windows), local OpenAI-compatible LLM server on `127.0.0.1:8080`, Elasticsearch `9.5.5` (`eval-es` / `sandbox-es`), `rsigma 0.23.0`.

### 1. Windows PowerShell clean `.venv` setup & core checks (expected exit code: `0`)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock -c requirements-transitive.lock
.\.venv\Scripts\python.exe -m pip install -r requirements-tokenizer.lock -c requirements-transitive.lock
.\.venv\Scripts\python.exe -m pip install --no-build-isolation --no-deps -e .

# Static analysis, architecture DAG, and spec integrity
.\.venv\Scripts\python.exe -m ruff check src/parser_repair tests/
.\.venv\Scripts\python.exe -m mypy src/parser_repair
.\.venv\Scripts\python.exe tools/ast_check.py
.\.venv\Scripts\python.exe tools/lints.py

# Full 701-test suite with branch coverage & strict 18/18 submission verifier
.\.venv\Scripts\python.exe -m pytest --cov=parser_repair --cov-branch --junitxml=artifacts/pytest.xml --cov-report=xml:artifacts/coverage.xml
.\.venv\Scripts\python.exe tools/verify_submission.py --strict
```

### 2. Single-command 8-stage offline verification pipeline & standalone drills (expected exit code: `0`)

```powershell
# Runs check-arch -> test -> infra-plan -> chaos -> figures -> sbom -> demo -> verify
.\.venv\Scripts\python.exe tools/tasks.py all

# Standalone turnkey live demo (headless), 8-drill chaos suite, paired sensitivity, & synthetic T11 rehearsal
.\.venv\Scripts\python.exe scripts/run_live_demo.py --headless
.\.venv\Scripts\python.exe scripts/chaos_break_test.py --output artifacts/chaos_report.json
.\.venv\Scripts\python.exe scripts/paired_sensitivity.py --input artifacts/runs_live_gpu.csv --out artifacts/paired_sensitivity.json
.\.venv\Scripts\python.exe -m scripts.operator_study rehearse --out var/t11_rehearsal
```

### 3. WSL2 Ubuntu native Linux offline 60-wheel verification (expected exit code: `0`)

```bash
# Inside WSL2 Ubuntu 24.04 (offline hash-checked 60-wheel install, then 9-stage native ext4 runner)
python3.11 tools/wheelhouse_lock.py verify \
  --wheelhouse /path/to/wheelhouse-linux-cp311 \
  --lock requirements-linux-cp311-x86_64.lock \
  --expected-sha256 9d1bbc70a458c7c5f8ea249ef443dd212914cd0d7ffdb4bf96e6f0c536ec1847 \
  -r requirements.lock requirements-transitive.lock requirements-tokenizer.lock
~/.venvs/parser-repair/bin/python -m pip install --no-index --find-links /path/to/wheelhouse-linux-cp311 \
  --only-binary=:all: --require-hashes -r requirements-linux-cp311-x86_64.lock
~/.venvs/parser-repair/bin/python -m pip install --no-index --no-build-isolation --no-deps -e .
python3.11 scripts/verify_wsl.py --python ~/.venvs/parser-repair/bin/python
```

*(From Windows PowerShell, once `~/.venvs/parser-repair` is provisioned in Ubuntu, the full 9-stage Linux suite runs in one command: `wsl.exe --distribution Ubuntu --exec python3 scripts/verify_wsl.py --python "~/.venvs/parser-repair/bin/python"`; see [docs/WSL_VERIFICATION.md](docs/WSL_VERIFICATION.md) and [docs/OFFLINE_LINUX_WHEELHOUSE.md](docs/OFFLINE_LINUX_WHEELHOUSE.md).)*

### 4. WSL2 / Linux Docker Compose Tier-1 smoke (expected exit code: `0`, HTTP `200`)

```bash
mkdir -p var/secrets
python3 -c "import secrets, pathlib; pathlib.Path('var/secrets/api.token').write_text(secrets.token_hex(24) + '\n')"
chmod 600 var/secrets/api.token
docker compose up -d --build
TOKEN="$(cat var/secrets/api.token)"
curl -fsS http://127.0.0.1:8080/health
curl -fsS http://127.0.0.1:8000/health
curl -fsS -H "Authorization: Bearer ${TOKEN}" http://127.0.0.1:8000/health
curl -fsS -H "Authorization: Bearer ${TOKEN}" http://127.0.0.1:8000/v1/status
docker compose down -v
```

### 5. Optional Tier-2 live-LLM & live-engine qualification scripts (requires live local services)

```bash
# Live local LLM sweep, NFR-11 gate, and 32-case paired benchmark (write to a fresh directory)
python scripts/run_t2_live_gpu.py --mode all --base-url http://127.0.0.1:8080 --model qwen2.5-coder-7b-instruct --model-profile qwen25_coder_7b --out-dir var/experiments/t2a-repro

# Live Elasticsearch 9.5.5 & rsigma 0.23.0 read-only differential and C9 read-back witnesses
WORKBENCH_ADAPTER_MODE=live python -m scripts.compare_es_replay --out var/es_parity.json
WORKBENCH_ADAPTER_MODE=live python -m scripts.qualify_live_engines --out var/live_qual.json
WORKBENCH_ADAPTER_MODE=live python -m scripts.witness_live_release --activation <release_manifest_sha256> --out var/live_release.json

# Inspect target macOS startup & firewall sequence (dry-run only; no host mutations)
sh scripts/startup_mac.sh --dry-run
```
