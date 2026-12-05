# Requirements, components and evidence

The frozen baselines describe the intended system. Rows below identify delivered source and the scope of its evidence. The recorded RTX study used a real 7B model and simulated Elasticsearch and Sigma. Current test outcomes are listed in [the evidence register](TESTING_AND_EVALUATION_EVIDENCE.md).

## Functional requirements

| ID | Requirement | Implementation | Evidence status |
|---|---|---|---|
| **`FR-1`** | Per-message-ID drift monitoring (triggers even when failing type share `<= 1%`) + batch critical-field fill-rate drop (`>= 5 pp`); fails closed on `no_input`/`es_error` (`ADR-015`) | [`src/parser_repair/core/c1_monitor.py`](../src/parser_repair/core/c1_monitor.py), [`src/parser_repair/core/control_plane.py`](../src/parser_repair/core/control_plane.py) | Implemented; local regression evidence. |
| **`FR-2`** | Quarantine raw lines by deterministic raw 64-hex `event_id`; reserve `>= 3` distinct held-out lines FIRST (`>= 2` devices when available) before `<= 5` shown failing/passing | [`src/parser_repair/core/c2_store.py`](../src/parser_repair/core/c2_store.py) | Implemented; local regression evidence. |
| **`FR-3`** | Localize `0..3` suspect processors via verbose simulation error & field-value divergence tracing | [`src/parser_repair/core/c3_localizer.py`](../src/parser_repair/core/c3_localizer.py) | Implemented; local regression evidence. |
| **`FR-4`** | Schema-checked AI patch proposal strictly from allowed inputs (0 held-out/oracle leakage, escaped `<data>` blocks, pre-charge token budget) | [`src/parser_repair/core/repair_case.py`](../src/parser_repair/core/repair_case.py), [`src/parser_repair/core/c4_adapter.py`](../src/parser_repair/core/c4_adapter.py), [`src/parser_repair/adapters/llm_http.py`](../src/parser_repair/adapters/llm_http.py), [`src/parser_repair/adapters/llm_mock.py`](../src/parser_repair/adapters/llm_mock.py) | Proposal stage implemented; local 7B measured. |
| **`FR-5`** | Deterministic post-proposer re-validation against closed 10-processor allowlist, pointer ordering, control-char & static ReDoS rules | [`src/parser_repair/core/c5_linter.py`](../src/parser_repair/core/c5_linter.py), [`src/parser_repair/core/grok_mapping.py`](../src/parser_repair/core/grok_mapping.py), [`src/parser_repair/core/schemas.py`](../src/parser_repair/core/schemas.py), [`docs/specs/allowlist-1.0.0.json`](specs/allowlist-1.0.0.json) | Implemented; local regression evidence. |
| **`FR-6`** | Isolated candidate-copy replay & deterministic gates `G1`, `G2`, `G3(N/A)`, `G4`, `G5`, `G6` on `eval-es` (zero writes to `sandbox-es`; strict `search_pass` vs `held_out` separation) | [`src/parser_repair/core/c6_c7_gates.py`](../src/parser_repair/core/c6_c7_gates.py), [`src/parser_repair/core/grok_mapping.py`](../src/parser_repair/core/grok_mapping.py), [`src/parser_repair/core/rsigma_runner.py`](../src/parser_repair/core/rsigma_runner.py), [`src/parser_repair/adapters/es_docker.py`](../src/parser_repair/adapters/es_docker.py) | G3 deferred. Other gates exercised with simulated engines. Live equality and positive-control witnesses are implemented. |
| **`FR-7`** | Exact-receipt human approval (`C8`) + one-time baseline approval (`P0`) with rationale stripped from static escaped HTML report | [`src/parser_repair/core/c8_report.py`](../src/parser_repair/core/c8_report.py) | Implemented; local regression evidence. |
| **`FR-8`** | Single-writer activation on `sandbox-es`, canonical `PUT->GET` read-back, immediate prior reinstall on mismatch (`T12b`), and forward-only monotonic restore (`P2->P1->P0->[]`) | [`src/parser_repair/core/c9_release.py`](../src/parser_repair/core/c9_release.py), [`src/parser_repair/core/es_access.py`](../src/parser_repair/core/es_access.py) | Mock release tested; live ES read-back pending. |
| **`FR-9`** | Exact 11-state job FSM & 30 closed reason codes enforced via SQLite CHECK constraints & 23 triggers (`jobs.reason_code=NULL` outside `failed`/`superseded`) | [`src/parser_repair/errors.py`](../src/parser_repair/errors.py), [`src/parser_repair/core/db.py`](../src/parser_repair/core/db.py), [`src/parser_repair/core/worker.py`](../src/parser_repair/core/worker.py) | State machine and reason-code parity tested. |
| **`FR-10`** | Same-gate deterministic baseline fallback (`B1 v1`, fast-fail 3-tier `<= 200` evals, `<= 2` edits + alternation) & manual `--manual` patch submission | [`src/parser_repair/core/b1_baseline.py`](../src/parser_repair/core/b1_baseline.py), [`src/parser_repair/core/worker.py`](../src/parser_repair/core/worker.py) | Implemented; local regression evidence. |
| **`FR-11`** | Human-only oracle freeze/update (`/v1/oracle`), approval revocation (`revoke`), alarm acknowledgement (`ack`), `backup_failed` refusal, `T6` reconcile, `delete-expired` tombstones, `export-evidence` | [`src/parser_repair/core/reconcile.py`](../src/parser_repair/core/reconcile.py), [`src/parser_repair/core/backup.py`](../src/parser_repair/core/backup.py), [`src/parser_repair/core/startup_check.py`](../src/parser_repair/core/startup_check.py), [`src/parser_repair/core/evidence_export.py`](../src/parser_repair/core/evidence_export.py) | Implemented; local regression evidence. |
| **`FR-12`** | Paired `C4` vs `B1 v1` benchmark, 10k cluster-bootstrap 95% CI, exact McNemar & cluster sign-test, MDE (`mde_80_reachable`), strict `ADR-033` `n >= 30` symmetric verdict, ablations, code-generated figures & tables (`elastic-package 0.126.4` on Tier-2 Mac) | [`src/parser_repair/core/evaluator.py`](../src/parser_repair/core/evaluator.py), [`src/parser_repair/core/worker.py`](../src/parser_repair/core/worker.py), [`scripts/run_benchmark.py`](../scripts/run_benchmark.py), [`scripts/run_t2_live_gpu.py`](../scripts/run_t2_live_gpu.py) | Paired outcomes and stream sensitivity available. Formal adoption inconclusive. |

## Non-functional requirements

| ID | Requirement | Target from the design | Evidence status |
|---|---|---|---|
| **`NFR-1`** | **Model-call latency (`TTFT` / `ITL` / p95)** | `p95 <= 200 s` on ~13.5k-token prompts; timeout `min(240 s, 1.5 x T2 p95)`; report `TTFT` (`c4_prefill_ms`) & `ITL` (`c4_decode_ms / completion_tokens`) | Short RTX diagnostic; Mac p95 pending. |
| **`NFR-2`** | **Job time budget** | `<= 900 s` monotonic running time = `M2a (<= 3 x 240 s)` + `M2b (<= 180 s)` | Budget enforced in worker. |
| **`NFR-3`** | **Host memory ceiling** | Peak `<= 41.7 GiB (44.8 GB)`, `0` swap growth, `>= 2 GiB` available, `>= 30 min` sustained | Watchdog implemented; sustained Mac envelope pending. |
| **`NFR-4`** | **Zero runtime egress** | `0` outbound non-loopback IP packets; `pf` + `--network none` + Docker-VM positive probe | Partial. Static controls and startup checks; Mac witness pending. |
| **`NFR-5`** | **Bounded queue & concurrency** | `1` active job (`one_running_job`); `<= 10` queued workflow (`enforce_queue_cap_insert`/`_update`) | Queue and locking tested locally. |
| **`NFR-6`** | **Single worker, API & thin CLI** | Single `worker.py` (`var/worker.lock`); loopback `Workbench API` (`127.0.0.1:8000`, `0600` bearer key) + thin `cli.py` (`BEGIN IMMEDIATE`, `busy_timeout=5000`) | Local API, CLI and worker implemented. |
| **`NFR-7`** | **Load envelope** | All ES calls (`C3` + `C6` + `G5`) within `M2b <= 180 s` at `1x`; fast-fail `B1 v1 < 900 s` | Target load measurements pending. |
| **`NFR-8`** | **Data retention & tombstones** | Raw/CAS/C8 reports deleted manually at `30` days via chained `DeletionRecord v1` | Retention logic tested locally; operational run pending. |
| **`NFR-9`** | **Restore time** | Zero approved releases lost; code deletes nothing; timed restore drill `<= 10 min` | Rollback tested locally; target-host timing pending. |
| **`NFR-10`** | **Availability & recovery** | Single host (no HA SLA); `GET /health == 200`, start-up check passes, restore `<= 10 min`, `RPO = 1 working day`, `RTO <= 4 h` | Crash drills exercised; physical backup recovery pending. |
| **`NFR-11`** | **Model output validity** | `>= 99%` valid (`>= 99/100` distinct screen; `<= 1` invalid; 95% Clopper-Pearson `95.34%` 1-sided / `94.55%` 2-sided); `T2` `>= 29/30` Bundle Gate | 7B diagnostic failed; qualifying distinct-prompt screen pending. |
| **`NFR-12`** | **Reproducibility** | Clean checkout reproduces (`terraform apply` + `make all`); missing lock, dirty Git tree on scored run, or hash mismatch -> `refuse_run` | Run receipt, Linux wheel hashes and Ubuntu runner implemented. Complete native Linux and Mac acceptance pending. |
| **`NFR-13`** | **Maintainability & auditability** | `>= 80%` automated test coverage (`pytest --cov`, target `>= 85%`) + `>= 85%` AST mutation kill + diff review (L8 p. 7); durable receipt ID (`EvidenceReceipt v1`) & who/when/old->new hash chain | Static checks and independent regression evidence; see current mutation results. |

## Architecture components

| # | Component | Source | Layer | Delivery status |
|---|---|---|---|---|
| 1 | `CLI` | [`src/parser_repair/cli/main.py`](../src/parser_repair/cli/main.py) | L4 | Implemented; scope depends on adapter. |
| 2 | `Workbench API (FastAPI)` + Shared Control Plane *(Component #23)* | [`src/parser_repair/api/app.py`](../src/parser_repair/api/app.py), [`src/parser_repair/api/models.py`](../src/parser_repair/api/models.py), [`src/parser_repair/core/control_plane.py`](../src/parser_repair/core/control_plane.py) | L4 | Implemented; scope depends on adapter. |
| 3 | `worker daemon` | [`src/parser_repair/core/worker.py`](../src/parser_repair/core/worker.py) | L4 | Implemented; scope depends on adapter. |
| 4 | `C1 Monitor` | [`src/parser_repair/core/c1_monitor.py`](../src/parser_repair/core/c1_monitor.py) | L2 | Implemented; scope depends on adapter. |
| 5 | `C2 Store / Sample` | [`src/parser_repair/core/c2_store.py`](../src/parser_repair/core/c2_store.py) | L2 | Implemented; scope depends on adapter. |
| 6 | `C3 Localiser` | [`src/parser_repair/core/c3_localizer.py`](../src/parser_repair/core/c3_localizer.py) | L2 | Implemented; scope depends on adapter. |
| 7 | `RepairCase builder` | [`src/parser_repair/core/repair_case.py`](../src/parser_repair/core/repair_case.py) | L2 | Implemented; scope depends on adapter. |
| 8 | `C4 Proposer` (Adapter + LLM) | [`src/parser_repair/core/c4_adapter.py`](../src/parser_repair/core/c4_adapter.py), [`adapters/llm_http.py`](../src/parser_repair/adapters/llm_http.py), [`adapters/llm_mock.py`](../src/parser_repair/adapters/llm_mock.py) | L2 / L1 | Implemented; scope depends on adapter. |
| 9 | `B1 v1 baseline` | [`src/parser_repair/core/b1_baseline.py`](../src/parser_repair/core/b1_baseline.py) | L2 | Implemented; scope depends on adapter. |
| 10 | `C5 Linter` + Canonical Grok Table | [`src/parser_repair/core/c5_linter.py`](../src/parser_repair/core/c5_linter.py), [`src/parser_repair/core/grok_mapping.py`](../src/parser_repair/core/grok_mapping.py) | L2 / L0 | Implemented; scope depends on adapter. |
| 11–12 | C6 gates and C7 replay sandbox | [c6_c7_gates.py](../src/parser_repair/core/c6_c7_gates.py) | L2 | Replay checks implemented. G3 explicitly deferred. Live ES/Sigma differential pending. |
| 13 | `C8 Report & Approval` | [`src/parser_repair/core/c8_report.py`](../src/parser_repair/core/c8_report.py) | L2 | Implemented; scope depends on adapter. |
| 14 | `C9 Activate / Restore` | [`src/parser_repair/core/c9_release.py`](../src/parser_repair/core/c9_release.py) | L3 | Implemented; scope depends on adapter. |
| 15 | `es_access` + ES Adapters | [`src/parser_repair/core/es_access.py`](../src/parser_repair/core/es_access.py), [`adapters/es_docker.py`](../src/parser_repair/adapters/es_docker.py), [`adapters/es_mock.py`](../src/parser_repair/adapters/es_mock.py) | L1 | Implemented; scope depends on adapter. |
| 16 | `Storage Spine` (`SQLite`/`CAS`/`Outbox`/`Schemas`/`PlatformIO`/`GrokMapping`) | [`core/db.py`](../src/parser_repair/core/db.py), [`core/cas.py`](../src/parser_repair/core/cas.py), [`core/outbox.py`](../src/parser_repair/core/outbox.py), [`core/schemas.py`](../src/parser_repair/core/schemas.py) | L0 / L1 | Implemented; scope depends on adapter. |
| 17 | `start-up script` & Local IaC | [`scripts/startup_mac.sh`](../scripts/startup_mac.sh), [`infra/terraform/`](../infra/terraform/), [`compose.yaml`](../compose.yaml), [`Dockerfile`](../Dockerfile) | Ops | Implemented; macOS execution pending. |
| 18 | `start-up check` | [`src/parser_repair/core/startup_check.py`](../src/parser_repair/core/startup_check.py) | L3 | Implemented; scope depends on adapter. |
| 19 | `reconciliation check` | [`src/parser_repair/core/reconcile.py`](../src/parser_repair/core/reconcile.py) | L2 | Implemented; scope depends on adapter. |
| 20 | `egress witness` | [`configs/ops/pf.conf`](../configs/ops/pf.conf), [`scripts/startup_mac.sh`](../scripts/startup_mac.sh), [`tools/validate_iac.py`](../tools/validate_iac.py) | Ops | Partial. Firewall and egress test require target host. |
| 21 | `backup`, `evidence export` & `tag script` | [`scripts/tag_release.py`](../scripts/tag_release.py), [`src/parser_repair/core/backup.py`](../src/parser_repair/core/backup.py), [`src/parser_repair/core/evidence_export.py`](../src/parser_repair/core/evidence_export.py) | Ops / L2 / L3 | Local backup and signing checks; physical recovery pending. |
| 22 | `Evaluator` + Live-GPU Suite + Figures | [`src/parser_repair/core/evaluator.py`](../src/parser_repair/core/evaluator.py), [`scripts/run_benchmark.py`](../scripts/run_benchmark.py), [`scripts/run_t2_live_gpu.py`](../scripts/run_t2_live_gpu.py), [`scripts/make_figures.py`](../scripts/make_figures.py) | L4 / Scripts | Mock and historical 7B results; human audit pending. |
| 23 | `Architecture Linter` & Quality Harness *(Component #22)* | [`tools/lints.py`](../tools/lints.py), [`tools/ast_check.py`](../tools/ast_check.py), [`tools/mutate_check.py`](../tools/mutate_check.py), [`tools/sbom_and_audit.py`](../tools/sbom_and_audit.py) | Build / CI | Implemented; strict measurement may report failures. |

## Interfaces and gates

| Interface or gate | Contract or acceptance condition | Status |
|---|---|---|
| **`I1` (Operator <-> Control Plane)** | CLI & Loopback FastAPI (`127.0.0.1:8000`) | Implemented; exercised locally. |
| **`I2` (Worker <-> Local LLM :8080)** | `C4Request v1`, `C4RawReply v1`, `/tokenize` | Implemented; exercised locally. |
| **`I3` (Proposer/Baseline <-> C5 Linter)** | `PatchProposal v1`, `C5Rejection v1`, `allowlist-1.0.0.json` | Implemented; exercised locally. |
| **`I4` (Core <-> ES Read / G5 Sim)** | `ESReadClient` (`l15-read`, `l15-g5-sim`) | Implemented; exercised locally. |
| **`I5` (Operator <-> C8 Approval/Revoke)** | `Approval v1`, `RevocationRecord v1`, `EvidenceReceipt v1` | Implemented; exercised locally. |
| **`I6` (C9 <-> `sandbox-es` Write)** | Sole `l15-c9` chokepoint, `ReleaseManifest v1` | Single writer; real ES release witness pending. |
| **`I7` (ACID Store, CAS & Outbox)** | `schema.sql` (9 tables, 23 triggers, 9 indexes), `RunRecord v1`, `DeletionRecord v1` | Implemented; exercised locally. |
| **`G1` (Legacy Regression)** | 0 regressions on approved `old_events` | Implemented; exercised locally. |
| **`G2` (Held-Out New-Format Accuracy)** | `distinct_heldout_count >= 3` on `held_out` (else `Inconclusive`); `0` on `search_pass`; empty-oracle & `_`-prefix smuggling blocked | Implemented; exercised locally. |
| **`G3` (OCSF `1.9.0` Class `4001`)** | Deferred per `ADR-023` | Deferred by design; N/A. |
| **`G4` (Sigma Alert Fidelity)** | 0 lost alerts, 0 engine errors, non-vacuous check (`rsigma 0.23.0`) | Simulated rules; live rsigma pending. |
| **`G5` (Index Mapping & Zero Leak)** | `_ingest/{index}/_simulate` (`pipeline_substitutions`) + `_count == 0` post-check (`T12a`), `_`-prefix smuggling, scalar-on-object, strict calendar/int-width/port checks | Mock tested; real ES differential pending. |
| **`G6` (Anti-Overfit & Bounded ReDoS)** | Static copied-literal/broadened-capture & Thompson ReDoS check + 8-probe `8,192 B` `1.0 s` subprocess ReDoS kill | Implemented; exercised locally. |

## Validation experiments

| Experiment | Intended observation | Current evidence |
|---|---|---|
| **`T0`** | Reproducibility, XML sanitization & strict archive parity (`verify_submission.py --strict`) | Current checkout and acceptance results in evidence register. |
| **`T1` / `T1-Mac`** | `es_access` RBAC `403`, G5 `_count == 0`, ES 9.x `pipeline_substitutions`, fail-closed TLS, `DockerESAdapter` non-2xx (`M043`, `M044`) | Adapter contracts tested; real ES and Mac T1 pending. |
| **`T2`** | Local LLM `TTFT`/`ITL`, VRAM/RAM fit, GBNF compile, `NFR-11` Bundle Gate | Archived RTX sweep; Mac T2 and qualified 100-prompt screen pending. |
| **`T3` / `T3-Mac`** | `C5` 10-code precedence, control chars, pointer order, 11 states, `receipt_changed` (`M014`) | Local C5 regression tests; on-device permission witness pending. |
| **`T4`** | Zero non-loopback network egress | No observed target-host witness. |
| **`T5`** | Must-reject adversarial controls + `elastic-package 0.126.4` differential check | Local must-reject tests; live differential pending. |
| **`T6`** | Out-of-band `sandbox-es` write -> reconcile `unapproved_write` -> `refuse_run` -> restore -> `ack` | Mock reconciliation, restore and acknowledgement tested. |
| **`T7`** | Outbox torn-write recovery (`flushed_at IS NULL` & non-LF tail) vs flushed tamper (`refuse_run`) & CAS tamper | Local outbox recovery tested. |
| **`T8` / `T9`** | Backup snapshot + APFS Encrypted SSD restore drill | Local backup tests; APFS drill pending. |
| **`T10`** | Fast-fail `B1 v1` competence & paired `C4` vs `B1 v1` evaluation (`ADR-033`) | Paired automated rates available; prospective competence and audit pending. |
| **`T11`** | Human-in-the-loop canary harness (`>= 10` planted bad among `>= 20` correct, Wilson CI) | Harness implemented; human completion pending. |
| **`T12a` / `T12b`** | `G5` doc leak (`_count > 0`) & `C9` `readback_mismatch` resolve-before-reinstall | Local simulation and read-back fault tests. |
| **Chaos `#1..#8`** | Lecture 9 "Break the System" 8-scenario automated fault-injection suite (incl. real OS subprocess `proc.kill()` drills **C7** & **C8**) | Six in-process drills and two actual OS child termination drills. |

## Revisions to earlier decisions

The revised evidence for model selection, container placement, audit prerequisites, target-host verification and G3 is recorded in [implementation report section 3](IMPLEMENTATION_REPORT.md). The optional multi-model scaling study, interactive UI and Kubernetes deployment were not used to grade the existing single-host workflow.
