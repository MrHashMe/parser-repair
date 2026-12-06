# Validation record for the security-log parser repair workbench

**MAAI7102 Software Engineering and Programming, MBZUAI**

Implementation assessed at `v1.0.1`, commit `73d96dc8130cfea277641571b4b9bfdadcbbc939`. Evidence reviewed on 6 December 2026. The 7 December revision clarifies the report’s content security policy (CSP). The implementation, fixtures, test sources and archived measurements linked here are pinned to that release. The supplemental Windows stress measurement is identified by date, path and SHA-256 in Section 4. [Assessed repository](https://github.com/MrHashMe/parser-repair/tree/73d96dc8130cfea277641571b4b9bfdadcbbc939)

The workbench detects drift, proposes a parser change, replays it against reference and held-out events, then requires human approval of the exact reviewed change before release. The Windows suite passed 701 of 701 tests. On 32 paired fixtures the deterministic baseline passed 16 and the 7B model passed seven automated gate checks. Real model inference ran on an RTX 5090 with simulated Elasticsearch and Sigma. The accuracy of the seven accepted model cases still needs independent human adjudication.

## 1. Acceptance criteria and traceability

The frozen proposal specifies the thresholds. This review applies them to 25 requirements and assigns **13 pass, 1 fail and 11 partial**. A partial result identifies the unverified part of the criterion. The 7B diagnostic missed the schema-validity threshold for NFR-11, and qualification of the target model remains open. [Proposal §§4.5, 9.3 and 13.2](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/PROPOSAL_FIXED.md) · [Architecture requirements, Table 6](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/ARCHITECTURE_FIXED.md)

*Numbering note:* Row IDs `FR-1`–`FR-12` follow [PROPOSAL_FIXED.md](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/PROPOSAL_FIXED.md) §4.5 and [TRACEABILITY_MATRIX.md](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/TRACEABILITY_MATRIX.md) (`FR-2` quarantine/sampling, `FR-3` localization, `FR-4` proposal, `FR-5` C5 lint, `FR-6` replay/gates); [ARCHITECTURE_FIXED.md](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/ARCHITECTURE_FIXED.md) Table 6 groups the identical scope across `FR-2`–`FR-6` as `FR-2` quarantine, `FR-3` sampling+localization, `FR-4` proposal+C5, `FR-5` gates, and `FR-6` replay.

| Requirement | Acceptance criterion | Test(s) | Result | Status |
|---|---|---|---|---|
| **FR-1** | Per-message-ID drift detection (failing share `<= 1%`) + critical-field fill-rate drop `>= 5 pp`; fail-closed on `no_input`/`es_error` (`ADR-015`). | [test_c1_c3_repair_case.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c1_c3_repair_case.py), [test_rt3_pipeline_eval.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_rt3_pipeline_eval.py), [test_e2e_asa_lifecycle.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/e2e/test_e2e_asa_lifecycle.py) | All C1 drift, `>= 5 pp` fill-rate (`M048` killed), spurious-field, and fail-closed tests pass (`701/701` Win, WSL2 & GH CI). | pass |
| **FR-2** | Quarantine by deterministic 64-hex `event_id`; reserve `>= 3` held-out lines first (`>= 2` devices when available) before `<= 5` shown lines. | [test_c1_c3_repair_case.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c1_c3_repair_case.py), [test_rt3_pipeline_eval.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_rt3_pipeline_eval.py) | Held-out-first stratification (`M049` killed), deterministic hashing, and zero held-out/shown overlap verified. | pass |
| **FR-3** | Localize `0..3` suspect processors via verbose simulation error & field-value divergence tracing, continuing past `ignore_failure`. | [test_c1_c3_repair_case.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c1_c3_repair_case.py), [test_rt3_pipeline_eval.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_rt3_pipeline_eval.py) | Error-step and silent divergence localization plus `ignore_failure` tracing (`M050` killed) pass across all cases. | pass |
| **FR-4** | Schema-checked AI proposal from allowed inputs only: `0` held-out/oracle leaks, escaped `<data>` blocks, pre-charge token budget (`case_too_long`). | [test_c4_c5.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c4_c5.py), [test_json_schemas_36.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/contract/test_json_schemas_36.py), [test_prompt_injections.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_prompt_injections.py), [test_e2e_asa_lifecycle.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/e2e/test_e2e_asa_lifecycle.py) | Deterministic prompt projection, escaping and response validation passed in the scripted harness, including the 25 planted input cases. Target-model resistance to arbitrary inputs remains unmeasured. | pass |
| **FR-5** | Deterministic post-proposer validation against closed 10-processor [allowlist-1.0.0.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/specs/allowlist-1.0.0.json), pointer ordering, control-char & static ReDoS rules. | [test_c4_c5.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c4_c5.py), [test_rt1_security_fuzz.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_rt1_security_fuzz.py), [test_rt3_gates_es_sigma.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_rt3_gates_es_sigma.py), [lints.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tools/lints.py) | 10-processor parity, 10-code precedence, 15 static ReDoS blocks, and `_`-prefix smuggling guards (`M001–M005, M035`) pass. | pass |
| **FR-6** | Isolated candidate replay (`0` `sandbox-es` writes) & gates: `G1` (`0` regressions), `G2` (`>= 3` held-out, exact criticals, `F1 >= 0.95`), `G3` (OCSF `1.9.0`), `G4` (`0` lost/added Sigma alerts), `G5` (mapping + `_count == 0`), `G6` (anti-overfit + 8-probe `1.0 s` ReDoS). | [test_gates_c6_c7.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_gates_c6_c7.py), [test_gate_boundaries.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_gate_boundaries.py), [test_redos_bank.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_redos_bank.py), [test_unsafe_controls.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_unsafe_controls.py), [test_rsigma_runner.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_rsigma_runner.py) | `G1, G2, G4, G5, G6` pass under simulated ES & Sigma (candidate examples from `6/6` planted unsafe classes rejected and `30/30` lost/added alert mismatches detected across 15 Sigma rules); **`G3` deferred per `ADR-023`**; live ES `9.5.5` + `rsigma 0.23.0` differential pending. | partial |
| **FR-7** | Exact-receipt human approval (`C8`) + one-time baseline `P0` approval with untrusted LLM rationale stripped from static escaped HTML report. | [test_c8_c9_ops.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c8_c9_ops.py), [test_api_fastapi.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_api_fastapi.py), [test_rt1_security_fuzz.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_rt1_security_fuzz.py) | Approval binds the exact receipt. A stale or changed receipt is refused with status `409` (`M012–M015`). C8 escapes HTML and bidirectional controls and strips the model’s rationale. Its [content security policy](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/src/parser_repair/core/c8_report.py#L43-L47) blocks scripts and network connections and permits inline styles. | pass |
| **FR-8** | Sole `l15-c9` writer on `sandbox-es`, canonical `PUT->GET` read-back, `T12b` prior reinstall on mismatch, forward-only monotonic restore (`P2->P1->P0->[]`). | [test_es_access.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_es_access.py), [test_c8_c9_ops.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c8_c9_ops.py), [test_chaos_fault_injection.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/chaos/test_chaos_fault_injection.py), [ast_check.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tools/ast_check.py) | Sole chokepoint AST-verified (`0` violations); mock `T12b` reinstall & monotonic restore (`M016–M020, M039`) pass; live ES `9.5.5` witness ([witness_live_release.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/witness_live_release.py)) pending. | partial |
| **FR-9** | Exact 11-state job FSM & 30 closed reason codes via SQLite CHECK constraints & 23 triggers (`jobs.reason_code = NULL` outside `failed`/`superseded`). | [test_schema_sql_89.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/contract/test_schema_sql_89.py), [test_json_schemas_36.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/contract/test_json_schemas_36.py), [lints.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tools/lints.py) | `101/101` SQLite DDL/trigger tests & `42/42` JSON Schema tests pass; exact 11-state / 30-code parity verified. | pass |
| **FR-10** | Same-gate deterministic baseline fallback (`B1 v1`, fast-fail 3-tier `<= 200` evals, `<= 2` edits) & manual `--manual` patch submission. | [test_b1_evaluator.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_b1_evaluator.py), [test_e2e_asa_lifecycle.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/e2e/test_e2e_asa_lifecycle.py), [test_chaos_fault_injection.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/chaos/test_chaos_fault_injection.py) | `B1 v1` zero-held-out-search invariant, deadline/budget abstention (`M047`), LLM-down fallback (Chaos #2), and `--manual` path pass. | pass |
| **FR-11** | Human-only oracle update, approval revocation, alarm `ack`, `backup_failed` refusal, `T6` reconcile, `delete-expired` tombstones, `export-evidence`. | [test_c8_c9_ops.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c8_c9_ops.py), [test_reconcile_t6.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_reconcile_t6.py), [test_evidence_integrity.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_evidence_integrity.py), [test_api_fastapi.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_api_fastapi.py) | All 21 REST routes, 21 CLI commands, `T6` reconcile/restore/ack (`M026–M029`), tombstones, and standalone `verify.py` archive verification (`M040–M041`) pass. | pass |
| **FR-12** | Paired `C4` vs `B1 v1` (`n >= 30`), 10k cluster-bootstrap 95% CI, exact McNemar & cluster sign test, MDE, strict `ADR-033` verdict (`Positive`: `C4 >= 40%` audited pass, gain `>= +15 pp`, `CI_lo > 0`, check-set gain `> 0`; `T11` `>= 80%` caught / `<= 5%` false reject; `Negative`: `CI_hi < 40%` or `< +15 pp`). | [test_b1_evaluator.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_b1_evaluator.py), [test_paired_sensitivity.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_paired_sensitivity.py), [run_t2_live_gpu.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_t2_live_gpu.py), [eval_summary_live_gpu.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/eval_summary_live_gpu.json) | Harness, paired stats, and figures pass; RTX 5090 7B vs B1 yielded `Inconclusive` (`B1 50.0%` vs `C4 21.9%`, `audit_and_controls_unverified`, simulated ES/Sigma, `0` human `T11` raters). | partial |
| **NFR-1** | Model-call latency `p95 <= 200 s` on ~13.5k-token prompts; timeout `min(240 s, 1.5 x T2 p95)`; report `TTFT` & `ITL`. | [run_t2_live_gpu.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_t2_live_gpu.py), [t2_live_gpu_profile.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/t2_live_gpu_profile.json), [eval_summary_live_gpu.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/eval_summary_live_gpu.json) | Across 153 archived RTX 7B calls, TTFT p95 was 1.43 s and ITL p95 was 7.25 ms. The largest of five step medians in a separate two-repeat sweep was 2.09 s. Target Mac 27B p95 pending. | partial |
| **NFR-2** | Monotonic job time budget `<= 900 s` (`M2a <= 3 x 240 s` + `M2b <= 180 s`). | [test_worker_and_control_plane.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_worker_and_control_plane.py), [test_e2e_asa_lifecycle.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/e2e/test_e2e_asa_lifecycle.py), [eval_summary_live_gpu.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/eval_summary_live_gpu.json) | Worker monotonic `900 s` `job_budget` enforcement verified + measured RTX 7B/sim envelope (`C4` p95 `12.16 s`, max `15.04 s`; `B1` p95 `1.17 s`). *(Target Mac 27B + live ES timings tracked under `NFR-1`/`NFR-7`.)* | pass |
| **NFR-3** | Host memory ceiling `<= 41.7 GiB`, `0` swap growth, `>= 2 GiB` available, `>= 30 min` sustained. | [test_c8_c9_ops.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c8_c9_ops.py), [t2_live_gpu_profile.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/t2_live_gpu_profile.json), [run_nfr_stress.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_nfr_stress.py) | The five-second watchdog tests passed. The 7B RTX sweep peaked at 10,670 of 32,607 MiB VRAM. The separate Windows stress process peaked at 118.87 MiB RSS. Target host RAM and swap over 30 minutes remain unmeasured. | partial |
| **NFR-4** | Zero runtime egress (`0` non-loopback IP packets) via loopback guards, `--network none`, and macOS `pf` + Docker-VM positive probe. | [test_storage_spine.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_storage_spine.py), [test_tools_and_iac.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_tools_and_iac.py), [pf.conf](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/configs/ops/pf.conf), [iac_audit.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/iac_audit.json) | Static loopback URL/bind guards (`M055, M058–M059`), `--network none` IaC audit, and `startup_mac.sh --dry-run` pass; **live Mac `pf` egress witness (`T4`) pending**. | partial |
| **NFR-5** | Bounded queue & concurrency: `1` active job (`one_running_job`), `<= 10` queued workflow jobs (`enforce_queue_cap_insert`/`_update`). | [test_schema_sql_89.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/contract/test_schema_sql_89.py), [test_rt2_concurrency_crash.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/stress/test_rt2_concurrency_crash.py), [run_nfr_stress.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_nfr_stress.py) | SQLite partial index, both queue-cap triggers, `activation.lock`, 16-thread CAS concurrency, 16-thread dup race (`1x202+15x409`), and 16-thread queue-cap burst (`10x202+6x409`) pass. | pass |
| **NFR-6** | Single worker (`var/worker.lock`), loopback FastAPI (`127.0.0.1:8000`, `0600` bearer token), thin CLI, SQLite `BEGIN IMMEDIATE` + `busy_timeout=5000`. | [test_api_fastapi.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_api_fastapi.py), [test_rt2_concurrency_crash.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/stress/test_rt2_concurrency_crash.py), [test_rt4_live_e2e_torture.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/stress/test_rt4_live_e2e_torture.py), [run_nfr_stress.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_nfr_stress.py), [compose.yaml](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/compose.yaml) | Loopback guards and authentication checks passed. The retained Windows burst returned HTTP 200 on 400/400 requests at 74.6 req/s. Separate POSIX permission checks ran on Ubuntu. | pass |
| **NFR-7** | Load envelope: all ES calls (`C3 + C6 + G5`) within `M2b <= 180 s` at `1x`; fast-fail `B1 v1 < 900 s`. | [latency.csv](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/historical_evidence/T1/latency.csv), [eval_summary_live_gpu.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/eval_summary_live_gpu.json), [run_nfr_stress.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_nfr_stress.py), [test_rt5_full_soak.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/stress/test_rt5_full_soak.py) | Archived ES 9.5.4 T1 p95 was 0.4366 s on 50 batches. The Windows baseline batch completed 32 simulated cases in 7.401 s (137 candidate evaluations). Live ES 9.5.5 load-envelope verification remains open. | partial |
| **NFR-8** | Manual deletion of eligible raw, CAS and C8 data at 30 days, with a chained `DeletionRecord v1` first and protected paths excluded. | [test_c8_c9_ops.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c8_c9_ops.py), [test_api_fastapi.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_api_fastapi.py), [test_rt1_security_fuzz.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_rt1_security_fuzz.py) | Authorized deletion writes the tombstone before unlinking and refuses protected paths. The integration test immediately deletes a new blob under a `30d` label. There is no evidence of an operator selecting eligible files at the 30-day boundary. | partial |
| **NFR-9** | Zero approved releases lost; code deletes zero DB rows; timed APFS SSD restore drill `<= 10 min` (`600 s`). | [test_schema_sql_89.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/contract/test_schema_sql_89.py), [test_chaos_fault_injection.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/chaos/test_chaos_fault_injection.py), [run_nfr_stress.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_nfr_stress.py) | Five Windows backup, cold restore and rollback drills preserved the release chain (median 0.561 s, maximum 0.986 s). The physical target-Mac APFS SSD drill remains open. | partial |
| **NFR-10** | Single-host availability & crash recovery: `GET /health == 200`, `startup_check` passes, restore `<= 10 min`, `RPO = 1 working day`, `RTO <= 4 h`. | [chaos_break_test.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/chaos_break_test.py), [test_outbox_crash_t7.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_outbox_crash_t7.py), [chaos_report.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/chaos_report.json) | `8/8` chaos drills (incl. 2 real OS hard-kills) and `6/6` `T7` outbox crash tests pass on Win, WSL2 & CI; **physical SSD recovery & live container restart pending**. | partial |
| **NFR-11** | Model output validity `>= 99%` (`>= 99/100` distinct prompts, `<= 1` invalid; 95% Clopper-Pearson `>= 95.34%` 1-sided); `T2 >= 29/30` Bundle Gate. | [run_t2_live_gpu.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_t2_live_gpu.py), [nfr11_bundle_gate.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/nfr11_bundle_gate.json) | **FAILED:** `96/96` valid JSON, but **`78/96 (81.25%)` schema-valid** (`26/32` first-call) and **`69/96 (71.88%)` C5-valid** (`23/32` first-call; `27` `schema_violation`); `100` distinct prompts unmet. | **fail** |
| **NFR-12** | Clean checkout reproduces (`terraform apply` + `make all`); missing lock, dirty Git tree on scored live run, or hash mismatch -> `refuse_run`. | [tasks.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tools/tasks.py), [verify_wsl.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/verify_wsl.py), [wheelhouse_lock.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tools/wheelhouse_lock.py), [test_run_receipt.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/test_run_receipt.json), [ci.yml](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/.github/workflows/ci.yml) | Windows and hosted Ubuntu verification passed on the assessed release. WSL2 reproduced the earlier checkout with its locked 60-wheel environment. Mac Run 4 is student-reported at a different revision. Target live-engine qualification remains open. | partial |
| **NFR-13** | `>= 80%` automated coverage (target `>= 85%`), `>= 85%` AST mutation kill, durable `EvidenceReceipt v1` & tamper-evident hash chain. | [coverage.xml](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/coverage.xml), [mutation_report.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/mutation_report.json), [verification_report.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/verification_report.json), [verify_submission.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tools/verify_submission.py) | Windows 701/701, 93.64% line / 84.60% branch / 91.12% combined, 100/100 curated mutants, 18/18 strict verification. Hosted Ubuntu on this release achieved 90.82% combined. Separate environment records appear in §2.4. | pass |

---

## 2. Functional testing

The automated pytest suite contains **701 test cases across 41 test modules** organized into seven suites (`unit`, `contract`, `integration`, `e2e`, `adversarial`, `stress`, `chaos`), executing cleanly on Windows 11 (`Python 3.11.7`), Hosted GitHub Actions Ubuntu Linux (`Python 3.11`), and native WSL2 Ubuntu Linux (`Python 3.11.15`).

### 2.1 Unit and contract tests (`552` tests across `25` files)

- **Contract tests (`2` files, `143` tests):**
  - [test_schema_sql_89.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/contract/test_schema_sql_89.py) (`101` tests): verifies exact `9` tables, `23` triggers, `9` custom indexes, all `4` SQLite PRAGMAs (`WAL`, `FULL`, `FOREIGN_KEYS`, `busy_timeout=5000`), `isolation_level=None`, all `11` job states, `7` failed + `3` superseded reason codes, `NULL` constraints outside failed/superseded, queue caps (`1` running / `<= 10` queued), `NO UPDATE`/`NO DELETE` immutability, `T12b` resolution ordering, and monotonic restore CTE (`P2->P1->P0->[]`).
  - [test_json_schemas_36.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/contract/test_json_schemas_36.py) (`42` tests): validates all `14` Draft 2020-12 schemas and `16` immutable spec files under [docs/specs/](https://github.com/MrHashMe/parser-repair/tree/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/specs), RFC 3339 strict timestamps, GBNF keyword bans on `C4RawReply v1`, `RunRecord v1` zero-string-leakage metrics, `GateReport v2` `G5`/`G6`/held-out invariants, and `RepairCase v1` anti-leakage rules.
- **Unit tests (`23` files, `409` tests):**
  - **Core pipeline (`C1`–`C9` & `B1`):** [test_c1_c3_repair_case.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c1_c3_repair_case.py) (`13`), [test_c4_c5.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c4_c5.py) (`30`), [test_gates_c6_c7.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_gates_c6_c7.py) (`15`), [test_gate_boundaries.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_gate_boundaries.py) (`22` — bracketing `G2` `0.95` & `G6` widths `19/20/500`), [test_b1_evaluator.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_b1_evaluator.py) (`17`), [test_c8_c9_ops.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c8_c9_ops.py) (`29`), [test_rsigma_runner.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_rsigma_runner.py) (`12`).
  - **Control plane, storage, & adapters:** [test_storage_spine.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_storage_spine.py) (`26`), [test_adapters.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_adapters.py) (`18`), [test_platform_io.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_platform_io.py) (`2`), [test_worker_and_control_plane.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_worker_and_control_plane.py) (`5`), [test_control_plane_edges.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_control_plane_edges.py) (`6`), [test_evidence_integrity.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_evidence_integrity.py) (`19`).
  - **Evaluation, live-engine contracts, & verification tooling:** [test_tier2_live_tools.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_tier2_live_tools.py) (`73`), [test_tools_and_iac.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_tools_and_iac.py) (`66`), [test_paired_sensitivity.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_paired_sensitivity.py) (`20`), [test_operator_study.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_operator_study.py) (`16`), [test_deployment_preflight.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_deployment_preflight.py) (`5`), [test_wheelhouse_lock.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_wheelhouse_lock.py) (`4`), [test_live_acceptance.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_live_acceptance.py) (`3`), [test_suite_receipt.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_suite_receipt.py) (`3`), [test_wsl_verification.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_wsl_verification.py) (`3`), [test_es_differential.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_es_differential.py) (`2`).

### 2.2 Integration tests (`26` tests across `4` files)

- [test_api_fastapi.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_api_fastapi.py) (`15` tests): exercises all `21` FastAPI REST routes end-to-end, loopback `bind_host` rejection, unauthenticated vs Bearer `/health` degradation, separate approval-token scoping (`WORKBENCH_APPROVAL_TOKEN_FILE`), `sigma_rules_path` jail traversal blocks, FastAPI `lifespan` `startup_check` latching `refuse_run` on corrupt CAS/outbox, async `re-attempt` (`409` on manual), background worker queue drain, and real loopback HTTP wiring to `mock-llm` matching [compose.yaml](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/compose.yaml).
- [test_es_access.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_es_access.py) (`3` tests): enforces `ADR-020` RBAC isolation — `ESReadClient` never touches `l15-c9` or writes pipelines, `write_pipeline_c9_only` enforces canonical read-back round-trip, and static AST checks confirm Layer-1 boundary purity.
- [test_outbox_crash_t7.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_outbox_crash_t7.py) (`6` tests): `T7` transactional outbox recovery across crash-before-append, torn non-LF EOF truncate-and-replay, crash-after-append before `flushed_at`, flushed-line tamper (`refuse_run`, never auto-healed), unexpected trailing garbage fail-closed, and orphan running-job / tombstone recovery.
- [test_reconcile_t6.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_reconcile_t6.py) (`2` tests): `T6` out-of-band `sandbox-es` drift raising `unapproved_write` + `refuse_run` until restored and acknowledged, plus active-approval revocation gating `ack`.

### 2.3 End-to-end, negative, adversarial, stress, and chaos tests (`123` tests across `12` files)

- **End-to-end user workflows ([test_e2e_asa_lifecycle.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/e2e/test_e2e_asa_lifecycle.py), `8` tests):**
  - Full `%FTD-6-302013` drift lifecycle (`C1` scan -> `C2` quarantine -> `C3` localize -> `C4` retry -> `C5` lint -> five active replay gates (G3 deferred) -> `C8` HTML report & exact-receipt approval -> `C9` activation & post-release parse verification).
  - Fallback workflows (`--manual` patch submission & `B1 v1` deterministic fallback with LLM down), full direct-mode CLI suite (`21` subcommands), loopback HTTP CLI-to-FastAPI dispatch, and worker policy enforcement (`case_too_long`, `memory_ceiling`, abstain/timeout/C5-exhausted states, `session_locked` / `refuse_run`).

**Negative & fault-class test matrix:**

| Fault class | Test modules (`count`) | Verified adversarial & negative behaviors |
|---|---|---|
| **Invalid inputs, injection & smuggling** | [test_prompt_injections.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_prompt_injections.py) (`26`), [test_rt1_security_fuzz.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_rt1_security_fuzz.py) (`26`), [test_rt3_gates_es_sigma.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_rt3_gates_es_sigma.py) (`10`), [test_unsafe_controls.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_unsafe_controls.py) (`2`), [test_t11_canary_harness.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_t11_canary_harness.py) (`3`) | `25/25` planted input cases with scripted model replies (`<data>` breakouts, banned Painless/`drop`/`reroute`/`enrich`/`on_failure`, bidi/NUL/duplicate JSON keys, canary exfil -> `0` observed hijacks or leaks in this harness); `15` static ReDoS bypasses; Grok depth bomb; zip-slip/duplicate/symlink export blocks; ADS & path traversal blocks; `_`-prefix field smuggling; candidate examples from `6/6` planted unsafe classes rejected and `30/30` seeded alert mismatches detected across 15 Sigma rules. |
| **Unavailable dependencies** | [test_chaos_fault_injection.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/chaos/test_chaos_fault_injection.py) (`#1–#2`), [test_api_fastapi.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_api_fastapi.py), [test_adapters.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_adapters.py), [test_rt4_live_e2e_torture.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/stress/test_rt4_live_e2e_torture.py) (`7`) | `eval-es` down -> `503` + `dependency_error`; LLM down -> `C4` fails closed while `B1 v1` succeeds; `sandbox-es` down fails closed on approve; `DockerESAdapter` fails closed without CA cert; non-2xx ES errors, redirect/proxy/corrupt-key LLM failures, and corrupt SQLite/CaseBundle fail closed. |
| **Timeouts & bounded limits** | [test_redos_bank.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_redos_bank.py) (`10`), [test_rt4_live_e2e_torture.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/stress/test_rt4_live_e2e_torture.py), [test_b1_evaluator.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_b1_evaluator.py), [test_c8_c9_ops.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c8_c9_ops.py) | 8-class `8,192 B` dynamic ReDoS probe bank kills catastrophic `gsub`/`kv`/`split`/`grok` regexes inside `1.0 s` isolated subprocess timeout; slowloris HTTP LLM stall; B1 search deadline & 200-eval budget; mid-call async memory watchdog latch with zero leaked threads. |
| **Tamper, concurrency, soak & OS hard-kills** | [test_rt2_concurrency_crash.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/stress/test_rt2_concurrency_crash.py) (`11`), [test_rt3_pipeline_eval.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_rt3_pipeline_eval.py) (`9`), [test_rt5_full_soak.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/stress/test_rt5_full_soak.py) (`2`), [test_chaos_fault_injection.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/chaos/test_chaos_fault_injection.py) (`9`) | `activate` vs `revoke` lock serialization & TX-2 post-ES revocation -> `T12b` reinstall; 16-thread CAS concurrency; 5-cycle multi-stream soak; all **`8/8` Chaos drills** ([chaos_break_test.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/chaos_break_test.py)), explicitly separating **6 in-process drills (`#1–#6`)** from **2 real OS child-process hard-kill drills (`#7` SQLite write/lock kill & `#8` CAS staging orphan kill)**. |

### 2.4 Test summary, coverage, and mutation report

| Verification environment | Suite (`pass / total`) | Line / Branch / Combined coverage | Curated mutation | Chaos drills | Strict verify | Record |
|---|---|---|---|---|---|---|
| **Windows 11 clean `.venv`** (`Python 3.11.7`, sealed `v1.0.1`) | **`701 / 701`** (`0` fail/err/skip, `315.9 s`) | **`93.64%`** (`12,642/13,500`) / **`84.60%`** (`4,423/5,228`) / **`91.12%`** (`17,065/18,728`) | **`100 / 100`** (`1.00`, `63.8 s`) | **`8 / 8`** (`7.1 s`) | **`18 / 18` OK** (`17/17` + seal) | [pytest.xml](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/pytest.xml), [coverage.xml](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/coverage.xml), [test_run_receipt.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/test_run_receipt.json) (`inputs_sha256: 86aca71d...`) |
| **Hosted GitHub Actions Ubuntu CI, `v1.0.1`** (`73d96dc`, Python 3.11) | **`701 / 701`** (208.32 s) | **`90.82%`** combined | CI mutation stage passed | CI chaos stage passed | CI strict verification stage passed | [Current run 47577622672](https://github.com/MrHashMe/parser-repair/actions/runs/47577622672) · [Job log](https://github.com/MrHashMe/parser-repair/actions/runs/47577622672/job/145854481815) |
| **Earlier hosted Ubuntu CI, `v1.0.0`** (`b127fd5`, `ubuntu-latest`, `Python 3.11`, 60-wheel lock) | **`701 / 701`** (`0` fail/err/skip, `212.4 s`) | **`90.79%`** combined (`13,500` lines / `5,228` branches, `909` missed lines) | **`100 / 100`** (`1.00`, `97.8 s`) | **`8 / 8`** (`3.7 s`) | **`18 / 18` OK** (`14/14` steps, `6m54s`) | Run [`#47567530395`](https://github.com/MrHashMe/parser-repair/actions/runs/47567530395) (`v1.0.0`), [ci.yml](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/.github/workflows/ci.yml) |
| **WSL2 Ubuntu 24.04.4 LTS** (native ext4, `Python 3.11.15`, 60-wheel lock) | **`701 / 701`** (`0` fail/err/skip, `222.3 s`) | **`93.28%`** (`12,593/13,500`) / **`84.45%`** (`4,415/5,228`) / **`90.82%`** (`17,008/18,728`) | **`100 / 100`** (`1.00`, `33.4 s`) | **`8 / 8`** (`4.7 s`) | **`18 / 18` OK** (`9/9` WSL stages) | [verify_wsl.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/verify_wsl.py), [TESTING_AND_EVALUATION_EVIDENCE.md](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/TESTING_AND_EVALUATION_EVIDENCE.md) (earlier WSL2 receipt) |
| **Apple M5 Pro native macOS** (Runs 1–4 history) | Run 3 (`68fc94a`): `698 / 701`; Run 4 (`7fefafa`): student-reported green | Run 3 full suite executed (`7/7` demo stages) | Run 3: `100 / 100` | Run 3: `8 / 8` | Run 3 had three failures. Run 4 has no machine-recorded count | [Mac_Verification/README.md](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/Mac_Verification/README.md) |
| **WSL2 Docker Compose Tier-1 smoke** (6 December, assessed checkout) | Both services became healthy. The mock HTTP endpoint, authenticated model-health probe and protected status endpoint passed. | N/A (container smoke) | N/A | Containers, project network and volume removed | Compose config OK | [Timestamped Compose output](https://github.com/MrHashMe/parser-repair/blob/48a8661c47d30550a11d46d13ac838fc400dae3c/docs/validation_evidence/wsl_reproduction_2026-12-06.zip), [compose.yaml](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/compose.yaml) |
| **Archived restricted-host Windows** *(superseded provenance)* | `680 / 701` (`21` host-blocked: `20` WinError 10013 + `1` Git Bash) | `91.90%` / `82.40%` / `89.25%` | `100 / 100` | `8 / 8` | Failed on 21 host blocks | [TESTING_AND_EVALUATION_EVIDENCE.md](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/TESTING_AND_EVALUATION_EVIDENCE.md) |

**Per-layer coverage breakdown** (Windows clean `.venv`, [coverage.xml](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/coverage.xml), `40` source modules; lowest single combined module is `core/cas.py` at **`83.42%`** — every module exceeds the `>= 80%` combined floor and the codebase exceeds the `85%` target):

| `ADR-020` Layer | Modules | Lines covered | Branches covered | Combined rate |
|---|---:|---:|---:|---:|
| **Layer 0** (errors, config, schemas, grok, platform I/O) | 9 | `1,199 / 1,288` (`93.09%`) | `376 / 450` (`83.56%`) | **`90.62%`** |
| **Layer 1** (db, cas, outbox, es_access, rsigma, adapters) | 9 | `3,506 / 3,764` (`93.15%`) | `1,273 / 1,482` (`85.90%`) | **`91.10%`** |
| **Layer 2** (`C1`–`C8`, `B1`, reconcile, backup) | 11 | `3,862 / 4,181` (`92.37%`) | `1,685 / 2,030` (`83.00%`) | **`89.31%`** |
| **Layer 3** (`C9` release, startup_check, evidence_export) | 3 | `1,058 / 1,095` (`96.62%`) | `330 / 364` (`90.66%`) | **`95.13%`** |
| **Layer 4** (control_plane, worker, evaluator, API, CLI) | 8 | `3,017 / 3,172` (`95.11%`) | `759 / 902` (`84.15%`) | **`92.69%`** |
| **Total (`src/parser_repair`)** | **40** | **`12,642 / 13,500` (`93.64%`)** | **`4,423 / 5,228` (`84.60%`)** | **`91.12%`** |

- **Branch-coverage transparency (`9 / 40` modules `< 80%` standalone branch rate):** While all `40 / 40` modules exceed the `>= 80%` combined floor, `9` modules sit below `80%` on standalone branch coverage (mostly defensive OS/error branches): `core/es_access.py` (`4/6 = 66.67%`, combined `89.09%`), `core/reconcile.py` (`76.19%`), `core/backup.py` (`76.32%`), `core/worker.py` (`77.19%`), `core/repair_case.py` (`77.27%`), `core/outbox.py` (`77.36%`), `adapters/llm_mock.py` (`77.62%`), `core/c8_report.py` (`78.57%`), and `core/cas.py` (`78.57%`, combined `83.42%`).
- **Curated AST mutation caveat & mutant ID glossary ([mutation_report.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/mutation_report.json)):** `100 / 100` killed (`0` survived, `0` timed out, `0` invalid, `kill_rate = 1.00 >= 0.85` across `34` modules and `61` passing baseline selector groups) is a **curated sample**, not an exhaustive run over all `2,368` generic AST sites. Mutant IDs `M001–M034` are **`34` sampled generic AST operator mutations** (`==/!=`, `and/or` flips across `2,368` candidate sites), and `M035–M100` are **`66` targeted safety/security guard inversions** (e.g., `M035` leading-`_` smuggling, `M039` TX-2 revocation, `M040–M041` export duplicate/redaction, `M046` memory watchdog, `M047` B1 deadline, `M048` C1 `>= 5 pp` drift, `M049` C2 held-out-first, `M050` C3 `ignore_failure`, `M051` C4 XML/bidi escaping, `M055`/`M058–M060` loopback/Host/`0600` guards).

---

## 3. AI component evaluation

### 3.1 Evaluated model, corpus, and statistical design

- **Evaluated model on the RTX 5090.** `Qwen2.5-Coder-7B-Instruct-Q4_K_M` (`model_id: qwen2.5-coder-7b-instruct`), greedy decoding (`T = 0`, `seed = 42`, `ctx = 16,384`, `max_input_tokens = 14,336`), served locally over loopback `http://127.0.0.1:8080` on an NVIDIA GeForce RTX 5090 (32 GB VRAM) at commit `a7ca2ba` ([eval_summary_live_gpu.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/eval_summary_live_gpu.json), [runs_live_gpu.csv](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/runs_live_gpu.csv)). Target deployment model `Qwen3.8-27B-Q4_K_M` ([model.lock.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/configs/model.lock.json)) awaits evaluation on Apple Mac M5 Max. The installed 7B weights were hashed later. The identity reported by the historical inference server lacks independent weight attestation.
- **Benchmark corpus (`[Simulated ES/Sigma]`):** `32` parser-drift cases (`16` base in [benchmark_cases/](https://github.com/MrHashMe/parser-repair/tree/73d96dc8130cfea277641571b4b9bfdadcbbc939/configs/fixtures/benchmark_cases) + `16` extended in [benchmark_cases_extended/](https://github.com/MrHashMe/parser-repair/tree/73d96dc8130cfea277641571b4b9bfdadcbbc939/configs/fixtures/benchmark_cases_extended)) across **`14` drift families** and **`5` log streams** (`cisco-asa`: 23, `fortinet-firewall`: 4, `linux-sshd`: 2, `panw-panos`: 2, `checkpoint-firewall`: 1), including `2` pre-labelled out-of-scope expected-abstain cases (`case_15`, `case_31`). In this experiment `llm_is_mock = false`, while **`es_is_mock = true` and `rsigma_is_mock = true`**.
- **Scope of the comparison.** The original plan called for 61 test pairs and a temporal check set. The retained measurement used 32 authored fixtures. Across these fixtures the 96 held-out message texts are distinct and do not appear among the shown messages. Each fixture points to the same 15-rule Sigma pack (14 Cisco-labelled rules and one Fortinet rule). Cross-vendor alert preservation therefore remains open. [Original corpus design](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/PROPOSAL_FIXED.md) · [Fixture manifest](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/configs/fixtures/benchmark_cases/manifest.json) · [Sigma rule pack](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/configs/fixtures/sigma_rules_asa.yml)
- **Metrics & paired design:** Automated gate pass rate (`G1, G2, G4, G5, G6`; `G3` deferred), `10,000`-replicate family-cluster bootstrap 95% CIs (`seed = 42`), exact two-sided McNemar test on discordant pairs, exact family-cluster sign test, 95% Wilson CIs, conditional paired 80% MDE (`paired_mde_80 = 33.23 pp`; legacy unpaired `mde_80 = 31.38 pp`), and strict `ADR-033` `n >= 30` symmetric verdict requiring human-audited pass rates, prospective baseline competence, must-reject controls, and live adapters.

### 3.2 Paired comparison against deterministic baseline (`B1 v1`) and ablations

Raw artifacts: [eval_summary_live_gpu.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/eval_summary_live_gpu.json), [paired_sensitivity.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/paired_sensitivity.json), [eval_summary_live_gpu.md](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/tables/eval_summary_live_gpu.md), [PAIRED_SENSITIVITY.md](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/PAIRED_SENSITIVITY.md).

![Paired Live-GPU Evaluation: B1 v1 vs Qwen2.5-Coder-7B C4 and Ablations](https://raw.githubusercontent.com/MrHashMe/parser-repair/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/figures/fig5_live_gpu_eval.png)

| Arm (`n = 32`, RTX 5090 7B + Simulated ES/Sigma) | Automated gate pass | Family-cluster 95% CI | Wilson 95% CI | p50 / p95 job latency | Outcome breakdown |
|---|---:|---:|---:|---:|---|
| **`B1 v1` (deterministic baseline)** | **`16 / 32` (`50.0%`)** | `25.0% – 72.5%` | `33.6% – 66.4%` | `0.18 s` / `1.17 s` | `16` passed, `16` abstained (`2/2` expected) |
| **`C4` (full 7B proposer, `<= 3` attempts)** | **`7 / 32` (`21.9%`)** | `7.4% – 39.4%` | `11.0% – 38.8%` | `7.59 s` / `12.16 s` | `7` passed, `7` abstained (`2/2` expected), `8` `G5`, `4` `C5`, `4` `G2`, `1` `G1`, `1` `G4` |
| **`c4_no_retry` (single-attempt ablation)** | `6 / 32` (`18.8%`) | `7.4% – 30.3%` | `8.9% – 35.3%` | `2.75 s` / `5.72 s` | `6` passed, `2` abstained, `10` `C5`, `6` `G5`, `4` `G2`, `2` `G1`, `2` `G4` |
| **`c4_no_c3` (no localization ablation)** | `0 / 32` (`0.0%`) | `0.0% – 0.0%` | `0.0% – 10.7%` | `1.79 s` / `9.40 s` | `28` abstained, `2` `G1`, `1` `C5`, `1` `dependency_error` |

- **Paired contingency & hypothesis tests (`C4` vs `B1 v1`):** `Both = 3`, **`B1-only = 13`**, **`C4-only = 4`**, `Neither = 12`. Net gain (`C4 - B1`) = **`-28.125 pp`** (family-cluster 95% CI **`[-55.56, 0.0] pp`**; exact McNemar **`p = 0.049042`**; family-cluster sign test `2 pos / 6 neg / 6 tied`, **`p = 0.289062`**). Formal `ADR-033` verdict is **`Inconclusive`** (`audit_and_controls_unverified`, simulated ES/Sigma, unaudited pass rates).
- **Stream & competence-slice sensitivity ([paired_sensitivity.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/paired_sensitivity.json), [eval_summary_live_gpu.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/eval_summary_live_gpu.json)):**
  - All `7` `C4` wins occurred inside `cisco-asa` (`7/23` vs `B1` `14/23`, `-30.43 pp`). Excluding Cisco ASA leaves **non-Cisco `0/9` for `C4` vs `2/9` for `B1`** (`-22.22 pp`, both `B1` wins on `fortinet-firewall`). Equal-stream weighting gives **`-16.09 pp`**, equal-family weighting gives `-27.98 pp`, and `B1 v1` leads in every leave-one-stream-out fold.
  - On the `16` corpus fixtures retrospectively labelled as `B1`-solvable (`fixture_labelled_b1_slice`), **`B1 v1` passed `16 / 16` (`100.0%`) vs `C4` `3 / 16` (`18.8%`)** *(diagnostic only; retrospective fixture labels cannot substitute for `ADR-033`'s prospective competence audit)*.
- **Forensic ablation findings:**
  1. **Retries rescued `0 / 25` non-passing Attempt-1 cases:** In [runs_live_gpu.csv](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/runs_live_gpu.csv), all `7/7` `C4` passes succeeded on `attempts_used = 1` (alongside `2` Attempt-1 expected abstentions). Of the `23` cases entering retries, `4` terminated on Attempt 2 (all `4` `abstained`) and `19` exhausted Attempt 3 (`18` `gates_failed` + `1` `abstained`). The `7 vs 6` gap between `c4` and `c4_no_retry` is entirely `case_08_asa_silent_value_div` flipping on Attempt 1 (`passed` vs `g4_sigma`) on the first call. These outcomes establish the timing of the difference. Its cause is unknown. A matched rerun varying only the suspected factor would test the GPU-variability hypothesis.
  2. **`c4_no_c3` visibility confound:** Dropping `C3` removes both suspect-processor localization and visibility of non-suspect processors in `RepairCase v1`; the drop to `0/32` therefore conflates localization guidance with prompt visibility.
- **Separation from Tier-1 mocked smoke test:** [eval_summary.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/eval_summary.json) ([runs.csv](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/runs.csv), [fig1_paired_pass_rate.png](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/figures/fig1_paired_pass_rate.png)) runs a scripted `MockLLMAdapter` on `16` cases (`C4 15/16 = 93.75%` vs `B1 v1 11/16 = 68.75%`, `verdict = Inconclusive [below_min_cases_n30]`). It validates retry/gate/reporting plumbing only and is **never pooled** with live-GPU model evidence.

### 3.3 Output validity and safeguards

The RTX 5090 validity screen made 96 calls, three on each of 32 prompts, with zero infrastructure errors. All **96 / 96** calls returned valid JSON. **78 / 96** (81.25%) met the wire schema and **69 / 96** (71.88%) passed C5. C5 rejected **27** replies: 18 that failed the wire schema and nine additional replies that failed its stricter checks. These counts describe this screen. The separate paired benchmark contains 32 cases per arm. [Per-call results](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/nfr11_bundle_gate.json)

All three schema verdicts agreed for each prompt. On the first call **26/32** prompts were schema-valid. The two-sided Wilson 95% interval is **64.69%–91.11%** if distinct prompts are treated as independent. Shared case families further limit population inference. C5 passed **23/32** first replies. Exact response bytes agreed on all three calls for **24 / 32** prompts, despite greedy decoding. The historical file records a 95% diagnostic threshold alongside the proposal's 99% threshold. The measured rate is below both. The original qualification protocol also required at least 100 distinct enrolled prompts, a separate determinism screen, and audited controls. [Frozen bundle gate, §9.3](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/PROPOSAL_FIXED.md) · [NFR-11 result and its historical metadata](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/nfr11_bundle_gate.json)

The simulated candidate tests rejected examples from **6/6 planted unsafe classes**. A separate rule-level test detected **30/30 alert mismatches across 15 Sigma rules**, one lost alert and one added alert per rule. The injection suite used scripted replies. In the paired study seven C4 cases passed automated gates. Their independent semantic correctness remains unknown. A rejected-reply count, a gate rejection count and a count of unsafe patches that passed refer to different events. The last of these requires independent labels for the passing cases. [Planted controls](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_unsafe_controls.py) · [Scripted input tests](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/adversarial/test_prompt_injections.py) · [Audit fields](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/eval_summary_live_gpu.json)

Three observations motivate follow-up tests. The adapter removes size bounds from its grammar conversion and validates again after generation. The wire schema and the semantic linter enforce different rules. Eight of 32 primary C4 cases stopped at the mapping gate. Missing mapping context, grammar-bound removal and restricted retry feedback are plausible explanations. The retained data do not isolate their individual effects. [HTTP adapter](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/src/parser_repair/adapters/llm_http.py) · [Linter](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/src/parser_repair/core/c5_linter.py) · [Per-case outcomes](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/runs_live_gpu.csv)

For this workflow, explicitly pass `--method b1_v1` and require human C8 approval of the receipt. Omitting the method selects `c4` in both the API and CLI. The ordinary baseline p95 was 1.17 s in the archived comparison. A separate outage-specific fallback timing was not measured. [API defaults](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/src/parser_repair/api/models.py) · [CLI defaults](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/src/parser_repair/cli/main.py)

---

## 4. Non-functional testing

### Retained Windows measurement

On 6 December 2026 at 06:28:33 UTC the Windows AMD64 harness ran Python 3.11.7 against `73d96dc`. HTTP used the loopback interface. Baseline and recovery operations used simulated Elasticsearch and Sigma. The complete `NFRStressReport v1` JSON is included at `docs/validation_evidence/nfr_stress_2026-12-06.json` in supplementary evidence commit `6bf6800`. Its exact SHA-256 is `e8443f159beaba98c4da3e9aeaedfc3334e865c0dfe1373c7fb7ebcb68a1aa4b`. Sections 4.1–4.3 reproduce the measurement tables for anyone reading the standalone LMS file. Section 6 shows how to generate a new result. [Raw JSON at the evidence commit](https://github.com/MrHashMe/parser-repair/blob/6bf68007de0d1e5d48129dd8b4adc66b269a99c5/docs/validation_evidence/nfr_stress_2026-12-06.json) · [Measurement script at the assessed commit](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_nfr_stress.py)

### 4.1 Latency and throughput (`NFR-1`, `NFR-2`, `NFR-6`, `NFR-7`)

![Live-GPU Latency and VRAM Profile (RTX 5090, Qwen2.5-Coder-7B)](https://raw.githubusercontent.com/MrHashMe/parser-repair/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/figures/fig6_live_gpu_perf.png)

- **Local 7B inference (`153` calls, [eval_summary_live_gpu.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/eval_summary_live_gpu.json)):** TTFT p50 **`657.54 ms`**, p95 **`1,427.85 ms`**, max **`6,322.82 ms`**; ITL p50 **`6.32 ms`**, p95 **`7.25 ms`**; median decode throughput **`159.45 tok/s`** (p05 `138.74 tok/s`). `[Measured — RTX 5090]`
- **5-step T2 prompt sweep (`128`–`12,288` target tokens, `2` repeats, `128`-token output cap, [t2_live_gpu_profile.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/t2_live_gpu_profile.json)):** largest of five step medians **`2.09 s`** (`2,085.2 ms` at an `8,192`-token target and `1,793.3 ms` at `12,288`). The archived summary cannot establish the maximum individual call or a target-host p95. `[Measured — RTX 5090]` Target Apple Mac M5 Max `27B` p95 on ~13.5k-token prompts: `[Pending Mac M5 Max]`.
- **End-to-end job latency (`32` cases) & full `B1 v1` batch replay (`NFR-2`, `NFR-7`):**
  - RTX 32-case paired run: `C4` p50 `7.59 s` / p95 **`12.16 s`** / max `15.04 s`; `B1 v1` p50 `0.18 s` / p95 **`1.17 s`** / max `1.33 s` — all far under the `900 s` `NFR-2` job budget. `[Measured — RTX 5090]` `[Simulated ES/Sigma]`
  - Standalone full 32-case `B1 v1` batch replay ([run_nfr_stress.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_nfr_stress.py)): **`7.401 s` total** (`16/32` pass, `16/32` abstain, `0` errors), per-case `p50 = 133.27 ms`, `p95 = 640.01 ms`, `max = 1,044.00 ms`, **`137` candidate evaluations, `18.5 evals/s`**. `[Measured — Win/Loopback]` `[Simulated ES/Sigma]`
- **Loopback FastAPI HTTP latency & throughput ([run_nfr_stress.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_nfr_stress.py), `uvicorn 127.0.0.1`, `n = 200`/route + `400`-req burst) `[Measured — Win/Loopback]`:**

| Endpoint / workload | Expected HTTP | Samples (`matched`) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Throughput |
|---|---:|---:|---:|---:|---:|---:|---:|
| `GET /health` (unauthenticated) | 200 | 200 / 200 | 15.80 | 17.61 | 18.37 | 36.45 | 62.2 req/s |
| `GET /health` (Bearer) | 200 | 200 / 200 | 15.61 | 17.55 | 19.06 | 45.09 | 63.1 req/s |
| `GET /v1/status` (Bearer) | 200 | 200 / 200 | 16.50 | 20.30 | 23.10 | 25.60 | 59.0 req/s |
| `GET /v1/jobs` (Bearer) | 200 | 200 / 200 | 3.26 | 4.05 | 4.21 | 4.81 | 299.1 req/s |
| `GET /v1/status` (no credentials) | 401 | 200 / 200 | 0.62 | 0.82 | 1.01 | 1.09 | 1,574.6 req/s |
| `GET /v1/status` (invalid credentials) | 403 | 200 / 200 | 0.81 | 1.07 | 1.17 | 1.21 | 1,203.4 req/s |
| `POST /v1/jobs` (invalid JSON) | 422 | 200 / 200 | 1.36 | 1.70 | 1.88 | 18.64 | 673.5 req/s |
| **16 workers × 25 requests** (`GET /v1/status`) | 200 | **400 / 400** | 157.73 | 216.88 | 244.95 | 259.96 | **74.6 req/s** |

- **Predecessor ES replay latency ([latency.csv](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/historical_evidence/T1/latency.csv), [fidelity.txt](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/historical_evidence/T1/fidelity.txt)):** `50/50` 100-doc verbose simulation batches returned HTTP 200 with nearest-rank p95 **`0.4366 s`** and **`0 / 744`** differing events across `19` fixtures. `[Archived ES 9.5.4]` Live ES `9.5.5` 192-input differential & `M2b <= 180 s` load envelope: `[Pending Mac M5 Max]`.

### 4.2 Resource usage, concurrency, and HTTP security stress (`NFR-3`, `NFR-5`, `NFR-6`)

- **GPU VRAM ([t2_live_gpu_profile.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/t2_live_gpu_profile.json)):** Peak **`10,670 / 32,607 MiB`** (`32.7%` of RTX 5090 VRAM across `128`–`12,288` prompt tokens). `[Measured — RTX 5090]`
- **Host Python RSS & memory watchdog ([run_nfr_stress.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_nfr_stress.py), [worker.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/src/parser_repair/core/worker.py)):** Python process RSS was **95.23 MiB** at the start of the B1 batch and **96.17 MiB** at the end. The full harness peaked at **118.87 MiB**; this measures one process on Windows. The target criterion covers the whole Mac host. `[Measured — Win/Loopback]` Async `5 s` ceiling poll aborts active work cleanly as `memory_ceiling` with zero leaked threads (`M046`, [test_c8_c9_ops.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_c8_c9_ops.py)). `[Measured — Win/WSL2/CI]` Sustained `>= 30 min` `<= 41.7 GiB` RAM / `0` swap growth on Mac M5 Max: `[Pending Mac M5 Max]`.
- **Live HTTP security & concurrency stress ([run_nfr_stress.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_nfr_stress.py)) `[Measured — Win/Loopback]`:**
  - Oversized `> 1 MiB` (`Content-Length` & chunked streaming) -> **`413`** (`oversize`); bad `Host: evil.example.com:<port>` -> **`400`**; depth-80 JSON (`> 64`) -> **`422`**.
  - 16-thread synchronized duplicate `(case_id, method)` race -> **`1 x 202 + 15 x 409`** (`db_queued = 1`); 16-thread synchronized distinct-case queue-cap-10 burst (`NFR-5`) -> **`10 x 202 + 6 x 409` (`queue_full`, `db_queued = 10`, `0` errors)**.
  - OS file locks (`fcntl` on POSIX, Win32 `LockFileEx` on Windows via [platform_io.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/src/parser_repair/core/platform_io.py)) guard `var/worker.lock` & activation serialization; 16-thread concurrent CAS put/get passes ([test_rt2_concurrency_crash.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/stress/test_rt2_concurrency_crash.py)). `[Measured — Win/WSL2/CI]`

### 4.3 Failure recovery and durability (`NFR-8`, `NFR-9`, `NFR-10`)

- **Timed local backup, cold restore & monotonic rollback (`NFR-9 <= 600 s`, [run_nfr_stress.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_nfr_stress.py), `n = 5` runs, `31` snapshot files, `25` `0o444` CAS blobs) `[Measured — Win/Loopback]` `[Simulated ES/Sigma]`:**

| Recovery stage (`n = 5` independent runs) | Median (ms) | Max (ms) | Verified durability & integrity assertions |
|---|---:|---:|---|
| `POST /v1/backup` (HTTP 201) | 143.91 | 263.53 | Snapshot contained 31 files including the SQLite database, ledger and CAS. |
| Verify the manifest | 13.51 | 31.00 | All 31 files matched their listed SHA-256. |
| Restore into a fresh directory and run startup checks | 207.22 | 368.31 | 25 read-only CAS blobs were restored. Database integrity returned `ok`. |
| Roll back P2, P1 then P0 | 189.39 | 322.70 | Activations increased from 3 to 5 and the outbox from 11 to 21. Further rollback was refused. |
| **Total backup, verification, cold restore and rollback** | **561.05** | **985.53** | The five totals were 561.05, 556.29, 536.66, 578.97 and 985.53 ms. Each total is the sum of that trial's measured stages. |

The resulting local recovery median was **0.561 s** and the maximum **0.986 s**. Physical recovery on the target Mac SSD is a separate open acceptance test.

- **8-scenario Chaos suite ([chaos_report.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/chaos_report.json), [chaos_break_test.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/chaos_break_test.py)):** **`8 / 8` passed** on the recorded Windows, Ubuntu CI and WSL2 runs — six in-process dependency/state drills (`#1` `eval-es` down -> `503`/`dependency_error`, `#2` LLM down -> `B1 v1` fallback, `#3` CAS tamper -> `refuse_run`, `#4` OOB write -> `T6` reconcile -> restore -> `ack`, `#5` `T12b` `readback_mismatch` -> auto-reinstall prior `P0`, `#6` double `outcome_alarm` -> monotonic rollback `P2->P1->P0->[]` with `0` rows deleted) plus **two real OS hard-kill drills** (`#7` hard-killed writer releases lock & rolls back uncommitted SQLite tx, `integrity_check = ok`; `#8` hard-killed CAS staging cleans orphan `.tmp` without corrupting canonical `0o444` blobs). `[Measured — Win/WSL2/CI]`
- **Outbox & retention integrity:** `6/6` `T7` outbox crash tests ([test_outbox_crash_t7.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/integration/test_outbox_crash_t7.py)) and the tombstone-before-deletion mechanism pass. Checking the operator’s manual 30-day eligibility selection remains open. `[Measured — Win/WSL2/CI]` Physical APFS Encrypted SSD timed restore (`T9`) and live container restart drills: `[Pending Mac M5 Max]`.

### 4.4 Security, isolation, and supply-chain checks (`NFR-4`, `NFR-6`, `NFR-12`, `NFR-13`)

- **Static architecture & security invariants ([ast_check.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tools/ast_check.py), [lints.py](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tools/lints.py)):** **`40` source files, `0` violations** — strict 5-layer `ADR-020` DAG, sole `l15-c9` / `write_pipeline_c9_only` chokepoint, zero `pickle`/`eval`/`exec`/`shell=True`, lean `core/` (`ADR-005`), **`16/16` SHA-256 locked specs** under [docs/specs/](https://github.com/MrHashMe/parser-repair/tree/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/specs), `0` Mermaid/doc lint errors. `[Measured — Win/WSL2/CI]`
- **API, auth, & report hardening:** Pre-body constant-time Bearer auth (`401`/`403`, optional split approval credential `WORKBENCH_APPROVAL_TOKEN_FILE`), loopback-only `bind_host` & `Host` validation, POSIX `0600` secret enforcement (verified on WSL2, Hosted CI & Compose), `1 MiB` streaming body cap (`413`), a C8 policy that blocks scripts (`script-src 'none'`) and network connections (`connect-src 'none'`) while permitting inline styles (`style-src 'unsafe-inline'`), HTML and bidirectional-control escaping, and 25 planted input cases with `0` observed leakage in the scripted harness. `[Measured — Win/WSL2/CI]`
- **Supply-chain & IaC ([dep_audit.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/dep_audit.json), [sbom.cdx.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/sbom.cdx.json), [iac_audit.json](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/iac_audit.json)):** `0` banned packages; `50` transitive CycloneDX 1.5 SBOM components with `0` lockfile mismatches (**offline policy audit only: `audit_mode = offline_policy_audit_only`, `scanned_package_count = 0` — NOT a live CVE/OSV scan**); `60`-wheel hash-locked offline Linux install verified in WSL2 & Hosted CI (`sha256:9d1bbc70...`, [requirements-linux-cp311-x86_64.lock](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/requirements-linux-cp311-x86_64.lock)); static Terraform/Compose/Dockerfile checks + live WSL2 Docker Compose Tier-1 smoke pass. `[Measured — Win/WSL2/CI]`
- **Target-host egress witness (`T4`):** macOS `pf` anchor ([pf.conf](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/configs/ops/pf.conf)) + Docker-VM positive egress probe: `[Pending Mac M5 Max]`.

---

## 5. Limitations

### 5.1 What the evidence supports

The deterministic baseline performed better on these 32 cases. Four cases passed only with C4, leaving a reason to study a combined workflow on a new held-out set. All seven model passes occurred on Cisco ASA, which accounts for 23 of 32 cases. The other nine cases yielded zero C4 passes and two B1 passes. The paired minimum detectable effect was 33.23 percentage points under the study's conditional assumptions. The archived inference run at `a7ca2ba` predates the assessed release. Reanalysis of its CSV reproduces the paired estimates without making another model call. [Paired outcomes](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/paired_sensitivity.json) · [Measurement provenance](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/eval_summary_live_gpu.json)

Mock Elasticsearch and Sigma exercised pipeline logic, failure handling and deterministic controls. The 16-case Tier-1 run used a scripted model. The 30-card T11 rehearsal used **zero human participants**. Scripted responses caught 8/10 planted faults and falsely rejected 1/20 correct cases. Independent gold review, a prospective baseline-competence set, complete blinded pair audits, rejection controls and calibrated intervals are still needed for a formal adoption verdict. [Rehearsal record](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/operator_study_rehearsal.json) · [Study procedure](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/OPERATOR_STUDY.md)

The benchmark entry point currently accepts no prospective human audit record and writes five null formal prerequisites. A future qualifying score needs a scorer that consumes a frozen, verifiable audit record and its adjudicated outcomes. Repeating the ordinary benchmark alone cannot complete FR-12. The compatibility default is C4. A maintainer choosing B1 must pass `--method b1_v1`. The local CLI trusts the OS user, and distinct protected approval credentials are necessary for split API roles. [Verdict scorer](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/src/parser_repair/core/evaluator.py) · [Implementation and deployment details](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/IMPLEMENTATION_REPORT.md)

### 5.2 Outstanding verification

| Target | Evidence needed |
|---|---|
| Live engines and data preservation | Run ES 9.5.5 and rsigma 0.23.0 on the target, record the 192-input differential and exact C9 release/read-back, and test the manual selection of data at the 30-day retention boundary. G3 OCSF projection validation remains deferred. |
| Target M5 Max and 27B model | Record real-size call p95, at least 30 minutes of host RAM and swap, the network egress witness, physical APFS restore and live container restart. M5 Pro history and Windows process RSS cover different environments. |
| AI acceptance | Freeze at least 100 distinct eligible prompts and an independent post-cutoff check set before viewing outcomes. Attest the serving model weights, acquire blinded human judgments and complete the prospective controls. |
| Supply chain | The SBOM and offline policy audit checked locked packages. A dated online advisory scan remains open (`scanned_package_count = 0`). |

Windows achieved 91.12% combined coverage. Nine modules remain below 80% on branch coverage alone. The mutation result covers 100 curated mutants. It samples 34 of 2,368 generic sites and adds 66 hand-selected guards. These measures describe the exercised software paths. [Coverage](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/coverage.xml) · [Mutation results](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/mutation_report.json) · [Dependency audit](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/artifacts/dep_audit.json)

---

## 6. How to reproduce

### 6.1 Install the assessed release

Use a new directory, Git and 64-bit CPython 3.11 on Windows. Install Git Bash with Git for Windows for the shell preview test, and permit local loopback connections for the HTTP tests. The repo supports Python 3.11–3.13. The sealed Windows run used 3.11.7. Initial installation needs the pinned packages from a package index or a populated wheelhouse. After installation the checks below use local test fixtures. The source revision reproduces the implementation and sealed evidence; this revised validation file and the supplementary NFR receipt accompany the final submission.

```powershell
git clone -c core.autocrlf=false https://github.com/MrHashMe/parser-repair.git parser-repair-assessed
Set-Location parser-repair-assessed
git checkout --detach 73d96dc8130cfea277641571b4b9bfdadcbbc939
if ((git rev-parse HEAD) -ne "73d96dc8130cfea277641571b4b9bfdadcbbc939") { throw "Wrong release" }
py -3.11 -m venv .venv
$py = (Resolve-Path .\.venv\Scripts\python.exe).Path
if (-not (Get-Command sh -ErrorAction SilentlyContinue)) {
    $gitDir = Split-Path (Split-Path (Get-Command git).Source)
    $env:Path = (Join-Path $gitDir 'bin') + ';' + $env:Path
}
& $py -m pip install -r requirements.lock -c requirements-transitive.lock
if ($LASTEXITCODE) { throw "Dependency installation failed" }
& $py -m pip install -r requirements-tokenizer.lock -c requirements-transitive.lock
if ($LASTEXITCODE) { throw "Tokenizer installation failed" }
& $py -m pip install --no-build-isolation --no-deps -e .
if ($LASTEXITCODE) { throw "Editable install failed" }
```

### 6.2 Verify while preserving the seal

Run from the checkout above in the same shell. The mutation runner defaults to the sealed `artifacts/mutation_report.json`, so supply its output path explicitly. Store test XML, the coverage database and the mutation result in a unique temporary directory. The strict verifier must pass both before and after the test sequence.

```powershell
$runDir = Join-Path ([IO.Path]::GetTempPath()) ("parser-verification-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $runDir | Out-Null
$env:COVERAGE_FILE = Join-Path $runDir '.coverage'
& $py tools/verify_submission.py --strict
if ($LASTEXITCODE) { throw "Initial strict verification failed" }
& $py -m pip check
if ($LASTEXITCODE) { throw "Dependency check failed" }
& $py -m ruff check src/parser_repair tests tools scripts
if ($LASTEXITCODE) { throw "Ruff failed" }
& $py -m mypy src/parser_repair
if ($LASTEXITCODE) { throw "Mypy failed" }
& $py tools/ast_check.py
if ($LASTEXITCODE) { throw "Architecture check failed" }
& $py tools/lints.py
if ($LASTEXITCODE) { throw "Specification check failed" }
& $py tools/mutate_check.py --min-kill 0.85 --out (Join-Path $runDir 'mutation_report.json')
if ($LASTEXITCODE) { throw "Mutation gate failed" }
& $py -m pytest --cov=parser_repair --cov-branch --junitxml="$runDir/pytest.xml" --cov-report="xml:$runDir/coverage.xml"
if ($LASTEXITCODE) { throw "Test suite failed" }
& $py tools/verify_submission.py --strict
if ($LASTEXITCODE) { throw "Post-test verification failed" }
git diff --exit-code HEAD -- artifacts
if ($LASTEXITCODE) { throw "Sealed evidence changed" }
```

To intentionally regenerate the entire evidence package in a separate disposable checkout with its own installed environment, run `python tools/tasks.py all` followed by `python tools/verify_submission.py --strict`. That workflow generates new evidence and timestamps. The original archive belongs to the assessed release.

A separate Windows rerun on 6 December used the assessed source in a disposable checkout. All 701 tests passed with 91.12% combined coverage. All 100 curated mutants were killed, eight recovery drills passed and the release seal passed all 18 checks before and after testing. The archive contains JUnit and coverage XML, machine-readable mutation and stress results, the paired reanalysis and the verifier logs. [Download the Windows verification evidence](https://github.com/MrHashMe/parser-repair/blob/247418eda5c442b5d2da8cedea12293b82e743e9/docs/validation_evidence/windows_verification_2026-12-06.zip)

### 6.3 Reproduce the local demonstrations, stress measurements and paired analysis

Use the same `$py` and `$runDir`. The demo, HTTP burst and rollback exercise a real loopback API and local storage with simulated ES/Sigma. Timing varies with CPU load. The paired reanalysis is deterministic and consumes the archived GPU CSV without contacting a model server.

```powershell
& $py scripts/run_live_demo.py --headless
if ($LASTEXITCODE) { throw "Demo failed" }
& $py scripts/run_nfr_stress.py --http-n 200 --restore-runs 5 --out (Join-Path $runDir 'nfr_stress.json')
if ($LASTEXITCODE) { throw "Local stress check failed" }
& $py scripts/chaos_break_test.py --output (Join-Path $runDir 'chaos_report.json')
if ($LASTEXITCODE) { throw "Recovery drills failed" }
$pairedOut = Join-Path $runDir 'paired_sensitivity.json'
& $py scripts/paired_sensitivity.py --input artifacts/runs_live_gpu.csv --out $pairedOut
if ($LASTEXITCODE) { throw "Paired reanalysis failed" }
if ((Get-FileHash $pairedOut).Hash -ne (Get-FileHash artifacts/paired_sensitivity.json).Hash) {
    throw "Paired result differs from the sealed analysis"
}
```

#### T11 synthetic scoring in PowerShell

This example scores one scripted primary reviewer who accepts all 30 synthetic cards. It should catch 0/10 planted faults, falsely reject 0/20 correct items and return `Inconclusive`. The separate boundary regression reproduces the archived scripted 8/10 and 1/20 result and tests the two adjacent failing cases. Both exercises use zero human participants. [Blinding and scoring procedure](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/OPERATOR_STUDY.md) · [Boundary tests](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/tests/unit/test_operator_study.py)

```powershell
$study = Join-Path $runDir 'synthetic_t11'
& $py -m scripts.operator_study rehearse --out $study
if ($LASTEXITCODE) { throw "Synthetic study rehearsal failed" }
$commitment = (Get-Content -Raw (Join-Path $study 'commitment.txt')).Trim()
$responses = Get-Content -Raw (Join-Path $study 'primary/responses.json') | ConvertFrom-Json
foreach ($card in $responses.ratings) {
    $card.decision = 'accept'
    $card.reason = 'meets_requirement'
    $card.provenance_guess = 'unknown'
}
$primary = Join-Path $study 'scripted-primary.json'
[IO.File]::WriteAllText($primary, ($responses | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
$aggregate = Join-Path $study 'aggregate.json'
& $py -m scripts.operator_study score --study $study --commitment $commitment --primary $primary --out $aggregate
if ($LASTEXITCODE) { throw "Synthetic study scoring failed" }
$result = Get-Content -Raw $aggregate | ConvertFrom-Json
$rater = $result.raters.primary
if ($result.source -ne 'rehearsal' -or $result.adoption_verdict -ne 'Inconclusive' -or
    $rater.planted_caught.k -ne 0 -or $rater.planted_caught.n -ne 10 -or
    $rater.correct_falsely_rejected.k -ne 0 -or $rater.correct_falsely_rejected.n -ne 20 -or
    $rater.thresholds_met) { throw "Unexpected synthetic result" }
& $py -m pytest -q tests/unit/test_operator_study.py::test_t11_boundaries_and_intervals
if ($LASTEXITCODE) { throw "Synthetic threshold regression failed" }
```

#### Tier-1 Docker Compose smoke and Tier-2 startup preview

Run the Compose block from the assessed checkout in Linux or WSL2 with Bash, Git, Python 3, a working Docker daemon and Compose with `up --wait` support. Use an ordinary Linux user with UID 1000, as the API runs with that UID and reads the private token from the bind mount. The fixed names `mock-llm` and `workbench-api` and loopback ports 8000 and 8080 must be free. A first build may need access to the registry and package index. This starts the two Tier-1 services in a disposable clone. It checks the HTTP mock, the authenticated API's model probe and the protected status endpoint. [Compose service definitions](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/compose.yaml)

```bash
(
  set -eu
  test "$(id -u)" = 1000
  smoke=$(mktemp -d)
  git clone --quiet --no-checkout . "$smoke/repo"
  cd "$smoke/repo"
  git -c core.autocrlf=false checkout --quiet --detach 73d96dc8130cfea277641571b4b9bfdadcbbc939
  export COMPOSE_PROJECT_NAME="parser-smoke-$(basename "$smoke" | tr '[:upper:].' '[:lower:]-')"
  export WORKBENCH_ADAPTER_MODE=mock LLM_BASE_URL=http://mock-llm:8080
  unset COMPOSE_FILE COMPOSE_PROFILES
  umask 077
  mkdir -p var/secrets
  python3 -c "import secrets; from pathlib import Path; Path('var/secrets/api.token').write_text(secrets.token_hex(24))"
  trap 'docker compose down --volumes; rm -f var/secrets/api.token' EXIT
  docker compose config --quiet
  docker compose up --build --wait --wait-timeout 150 mock-llm workbench-api
  python3 - <<'PY'
import json
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener
client = build_opener(ProxyHandler({}))
token = Path("var/secrets/api.token").read_text().strip()
def fetch(url, authenticated=False):
    headers = {"Authorization": "Bearer " + token} if authenticated else {}
    with client.open(Request(url, headers=headers), timeout=10) as response:
        return json.load(response)
assert fetch("http://127.0.0.1:8080/health")["mode"] == "mock"
health = fetch("http://127.0.0.1:8000/health", True)
assert health["status"] == "ok" and health["adapter_mode"] == "mock" and health["llm_ok"] is True
fetch("http://127.0.0.1:8000/v1/status", True)
print("Tier-1 mock HTTP, authenticated health and status passed")
PY
)
```

From the assessed checkout, run the following in a POSIX shell to preview all six Mac startup stages. A non-Darwin host skips the packet-filter check. The dry run emits the intended recovery and service commands. Physical host isolation, power behavior and engine health require a separately witnessed target run. [Mac startup script](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/startup_mac.sh)

```bash
WORKBENCH_ADAPTER_MODE=live sh scripts/startup_mac.sh --dry-run
```

#### 60-wheel Linux environment and native verification

Start at the assessed checkout in x86-64 glibc Linux with CPython 3.11, the `venv` module, a bootstrapped pip 23.1+ and `sha256sum`. Native verification also needs Git, `ssh-keygen`, a POSIX shell and local TCP. The lock covers 49 applicable main pins and 11 tokenizer dependencies. Acquire wheels on a compatible connected machine. To use a disconnected target, transfer the checkout and wheel directory, create a fresh virtual environment there, and point `wheels` to the transferred files before resuming at `verify` below. The installer checks all wheel hashes and resolves from that directory. [Assessed CI recipe](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/.github/workflows/ci.yml) · [60-wheel lock](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/requirements-linux-cp311-x86_64.lock) · [Offline wheelhouse procedure](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/OFFLINE_LINUX_WHEELHOUSE.md)

```bash
set -eu
work=$(mktemp -d)
lock=requirements-linux-cp311-x86_64.lock
digest=9d1bbc70a458c7c5f8ea249ef443dd212914cd0d7ffdb4bf96e6f0c536ec1847
printf '%s  %s\n' "$digest" "$lock" | sha256sum --check -
python3.11 -m venv "$work/venv"
py="$work/venv/bin/python"
wheels="$work/wheels"
mkdir "$wheels"
"$py" -m pip download --only-binary=:all: --require-hashes -r "$lock" --dest "$wheels"
"$py" tools/wheelhouse_lock.py verify --wheelhouse "$wheels" --lock "$lock" \
  -r requirements.lock requirements-transitive.lock requirements-tokenizer.lock --expected-sha256 "$digest"
"$py" -m pip install --force-reinstall --no-index --find-links "$wheels" \
  --only-binary=:all: --require-hashes -r "$lock"
"$py" -m pip install --no-index --no-build-isolation --no-deps -e .
"$py" -m pip check
"$py" scripts/verify_wsl.py --python "$py"
```

The 6 December WSL2 rerun verified all 60 wheels, installed the packages from the wheelhouse and passed `pip check`. The archived package-installation log ends there. [WSL2 installation output](https://github.com/MrHashMe/parser-repair/blob/48a8661c47d30550a11d46d13ac838fc400dae3c/docs/validation_evidence/wsl_reproduction_2026-12-06.zip)

Expect 60 verified wheels, no broken requirements and a final `PASSED` from the native verifier. The verifier stages a source copy, runs nine checks and prints the path to its own `/tmp/parser-repair-verify-…/run.json` and logs. Record the source commit and verify the receipt’s platform before citing a new execution. [Native Ubuntu procedure](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/WSL_VERIFICATION.md) · [Native verifier](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/verify_wsl.py)

### 6.4 Reproduce the 7B diagnostic or enroll a qualification corpus

Use a clean release checkout with the package installed, a loopback OpenAI-compatible model service, the indicated model profile and a fresh output location. The following POSIX-shell commands assume the current virtual environment contains the dependencies. For the archived engine configuration, omit rsigma from PATH so the Sigma adapter is simulated. Confirm the resulting `llm_is_mock`, `es_is_mock` and `rsigma_is_mock` fields. For a faithful provenance comparison, preserve the served weights digest, platform and service configuration. The run at `a7ca2ba` predates changes to the evaluator. The default fixture set in the assessed release produces a new diagnostic, whereas the CSV recipe in §6.3 reproduces the archived statistics.

```bash
out=$(mktemp -d)
python scripts/run_t2_live_gpu.py --mode all --include-ablations \
  --base-url http://127.0.0.1:8080 --model qwen2.5-coder-7b-instruct \
  --model-profile qwen25_coder_7b --out-dir "$out/diagnostic"
```

For a separate NFR-11 qualification attempt, first enroll 26 development and at least 74 disjoint non-test synthetic case slugs in a frozen UTF-8 JSON manifest using keys `dev` and `non_test_synthetic`. Stage their compatible fixtures and fixture manifest(s) in `CASE_DIR`. Supply the actual local paths through `NFR11_MANIFEST` and `CASE_DIR`. These 100 or more independent enrollment inputs are outstanding. On a provisioned loopback server, an example using the 7B profile is:

```bash
python scripts/run_t2_live_gpu.py --mode nfr11 \
  --base-url http://127.0.0.1:8080 --model qwen2.5-coder-7b-instruct \
  --model-profile qwen25_coder_7b --cases-dirs "$CASE_DIR" \
  --nfr11-corpus "$NFR11_MANIFEST" --out-dir "$out/enrolled-screen"
```

Read `distinct_prompts`, `distinct_schema_valid_rate`, `schema_screen_pass`, `gate_pass` and `qualification_status` in the result. A successful CLI exit indicates that the run produced output. Even a passing schema screen leaves the prospective controls and audited development regressions to verify. Acceptance of the target deployment also requires its pinned 27B model and Mac host. [Scheduling and scoring implementation](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/scripts/run_t2_live_gpu.py) · [Target model profiles](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/configs/model.lock.json)

### 6.5 Target engines, restore and egress

The target-host procedure specifies the local ES digest, certificate, credentials, immutable rsigma binary, fixtures and enrolled release digests. With those prerequisites met, run the differential, current-state release and subsequent restore witnesses in that order. Each command below writes a new evidence file in the temporary directory. Set `WORKBENCH_ADAPTER_MODE=live`, `ES_IMAGE_REF`, `ES_CA_CERT_PATH` and `RSIGMA_BIN` to the reviewed site values specified by the procedure. Supply `ACTIVATION_DIGEST` and `RESTORE_DIGEST` from the corresponding approved actions. Run the first witness before performing the operational restore. A missing dependency or an unavailable run leaves the requirement open. [Target engines and release runbook](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/LIVE_ENGINE_ACCEPTANCE.md) · [Mac isolation and restore design](https://github.com/MrHashMe/parser-repair/blob/73d96dc8130cfea277641571b4b9bfdadcbbc939/docs/ARCHITECTURE_FIXED.md)

```bash
out=$(mktemp -d)
python -m scripts.compare_es_replay --out "$out/es-parity.json"
python -m scripts.qualify_live_engines --out "$out/live-engines.json"
python -m scripts.witness_live_release --activation "$ACTIVATION_DIGEST" --out "$out/live-activation.json"
# After the authorized restore, record the new independent read-back.
python -m scripts.witness_live_release --activation "$ACTIVATION_DIGEST" --restore "$RESTORE_DIGEST" --out "$out/live-restore.json"
```
