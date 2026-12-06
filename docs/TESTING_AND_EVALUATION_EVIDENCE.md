# Verification and outstanding evidence

**Assessed release and receipts.** The Windows suite passed 701/701 with 91.12% combined coverage on release `v1.0.1` (`73d96dc`). Hosted Ubuntu CI on the same release passed 701/701 with 90.82% combined coverage. The earlier hosted run on `v1.0.0` (`b127fd5`) achieved 90.79%. The WSL2 run below has its own receipt and coverage. The final validation record gives the criteria, separate environment results and exact reproduction commands. [Current CI job](https://github.com/MrHashMe/parser-repair/actions/runs/47577622672/job/145854481815) · [Earlier CI run](https://github.com/MrHashMe/parser-repair/actions/runs/47567530395) · [Final validation](../VALIDATION.md)

| Recorded check | Windows (Python 3.11.7, v1.0.1) | Earlier hosted Ubuntu CI (v1.0.0, run 47567530395) | Earlier WSL2 Ubuntu 24.04.4 LTS (Python 3.11.15, ext4) | Evidence |
|---|---|---|---|---|
| Full pytest suite | **`701 / 701` passed** (`0` fail/err/skip, `315.9 s`) | **`701 / 701` passed** (`0` fail/err/skip, `212.4 s`) | **`701 / 701` passed** (`0` fail/err/skip, `222.3 s`) | `artifacts/pytest.xml`, `artifacts/test_run_receipt.json` (`inputs_sha256: 86aca71d...`) |
| Coverage (line / branch / combined) | **`93.64%`** (`12,642/13,500`) / **`84.60%`** (`4,423/5,228`) / **`91.12%`** (`17,065/18,728`) | **`90.79%`** combined (`13,500` lines / `5,228` branches, `909` missed lines) | **`93.28%`** (`12,593/13,500`) / **`84.45%`** (`4,415/5,228`) / **`90.82%`** (`17,008/18,728`) | `artifacts/coverage.xml` |
| Static & architecture checks | Ruff `0`, mypy (`win32`/`linux`/`darwin`) `0` issues (40 files), `ast_check` `0`, `lints` `0` (16 specs) | Passed (`win32`/`darwin`/`linux` mypy + `check-arch`) | Passed in `check-arch` stage (`37.8 s`) | `tools/ast_check.py`, `tools/lints.py`, `.github/workflows/ci.yml` |
| Curated AST mutation | **`100 / 100` killed** (`1.00`, 34 modules, 34/2,368 generic + 66 guards, `63.8 s`) | **`100 / 100` killed** (`1.00`, `97.8 s`) | **`100 / 100` killed** (`1.00`, `33.4 s`) | `artifacts/mutation_report.json` |
| Chaos fault-injection drills | **`8 / 8` passed** (6 in-process + 2 real OS hard-kill drills, `7.1 s`) | **`8 / 8` passed** (`3.7 s`) | **`8 / 8` passed** (`4.7 s`) | `artifacts/chaos_report.json` |
| Strict submission verification | **`18 / 18` OK** (`17/17` report + seal, `0` errors/warnings) | **`18 / 18` OK** (`14/14` CI steps `success`, `6m54s`, 60-wheel lock `9d1bbc70...`) | **`18 / 18` OK** across all **`9 / 9` `verify_wsl.py` stages** (60-wheel lock `9d1bbc70...`) | `artifacts/verification_report.json`, `artifacts/archive_summary.json` |
| Windows stress harness, 6 December 2026 | 400/400 loopback responses at 74.6 req/s, five backup+cold-restore+rollback trials with median 0.561 s and maximum 0.986 s, and B1 batch 16/32 pass in 7.401 s. Peak process RSS was 118.87 MiB. | — | Separate Compose smoke returned HTTP 200 for health and status. | [Retained raw measurement](validation_evidence/nfr_stress_2026-12-06.json) · [Harness](../scripts/run_nfr_stress.py) |

**MacBook update, 23 November 2026.** The student reports successful execution on the submitted revision, `7fefafa`. The independent Windows review on the submitted source recorded 699/701 passes and 100/100 mutation checks. The preceding Mac transcript records 698/701 tests, 100/100 mutation checks and all seven demo stages. [Mac run history](../Mac_Verification/README.md).


This register distinguishes clean-host observations from the revised checkout, the earlier restricted-host review snapshot (`680/701` below, preserved for provenance), and the earlier hardware experiment. The implementation report explains how the results affect the operating decision.

## Mac portability follow-up

The student-run Apple M5 Pro smoke suite passed 22 tests. The full verification command stopped during mypy before the full suite. The corrected source uses a Windows platform guard recognized by the type checker. See the [revision note](../Mac_Verification/README.md) for the two revisions, logs and subsequent Windows checks.

## Preceding Windows review

| Check | Revised checkout | Evidence |
|---|---|---|
| Full suite | 680/701 passed, 21 failed, zero errors and zero skipped. The 21 failing test identities exactly match the preceding Windows run. Twenty use real loopback TCP. One requires a Git Bash process that this host cannot start. | `artifacts/pytest.xml`, `artifacts/test_run_receipt.json`. The independent collection includes every case ID. |
| Coverage | 89.25% combined, 91.90% line and 82.40% branch. | `artifacts/coverage.xml`. Combined calculation is (12,406 + 4,308) / (13,499 + 5,228). |
| Mutation tests | 100/100 detected across 34 modules. All 61 baseline selector groups passed. 96 mutations failed assertions and four raised an unexpected exception type inside a test that explicitly specifies the expected type. Zero timeouts, unclassified outcomes or survivors. | `artifacts/mutation_report.json`. The sample contains 34 out of 2,368 enumerated generic sites and 66 deliberately targeted guards. |
| Architecture and static checks | Ruff passed. Mypy checked 40 source files. The AST checker found zero violations. All 16 frozen specification files passed integrity validation. | `tools/ast_check.py`, `tools/lints.py`, `tools/verify_submission.py` and the current source. |
| Fault and lifecycle evidence | All eight fault drills passed. A direct-mode CLI run approved, activated and read back the candidate at sequence 2. | `artifacts/chaos_report.json`, `artifacts/demo_walkthrough.mp4`. |
| Deployment evidence | Docker Compose configuration and static checks passed. Neither actual deployment nor live advisory coverage was observed. | `artifacts/iac_audit.json`, `artifacts/dep_audit.json`. |
| Strict release verification | The master verification remains unsuccessful because the recorded JUnit has 21 failures. A separate integrity check can verify archive contents regardless of the test results. | `artifacts/verification_report.json`, `artifacts/archive_summary.json`. |

The Windows host restricted real loopback TCP connections (WinError 10013). A probe against localhost confirmed the restriction. The review ran in-process ASGI tests with a real Python asyncio loop using a threading event for cross-thread wakeups because the default Windows event loop attempts a socket pair on startup. The test runner left all real socket calls subject to the operating system. Git Bash also failed to initialize its Windows namespace. The recorded full-suite result includes those failures. The downloadable project includes the review-only scheduler at `review_environment/asgi_tests.py`. To reproduce this host-specific invocation, set `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` and run `python review_environment/asgi_tests.py -p pytest_cov.plugin --cov=parser_repair --cov-branch`. For normal deployment verification use `python tools/tasks.py test`.

The walk-through used seven successful direct-mode CLI calls. The mock benchmark produced 64 rows over 16 cases and the four arms. The full fault suite ran six dependency or state injections and two OS hard-kill drills. The live qualification tool checks ES fields and Sigma attribution for each old and held-out event, requires non-vacuous controls and records target identities. Its offline contract tests exercised 32 cases and 192 inputs. Live output parity still needs a provisioned engine.

## Evidence from the earlier restricted-host review

The limits in this table describe that review environment. The Windows, WSL2 and hosted Ubuntu receipts at the top of this register record later verification. Section 6 of the final validation gives the commands for the complete Linux wheel installation, mock Compose checks, Mac startup preview and synthetic operator scoring. [Final validation](../VALIDATION.md)

| Evidence | Observed result | Limit |
|---|---|---|
| [Historical pilot and Windows ES records](historical_evidence/README.md) | Eight preserved records, 20 source digests, 14 identical handoff copies. ES 9.5.4 returned all 50 timed batches and the p95 was 0.4366 s. The earlier comparison observed zero differences on 744 events. | Predecessor measurements. The current 9.5.5 release and the target Mac still need their own evidence. |
| [Paired sensitivity](PAIRED_SENSITIVITY.md) | Excluding Cisco ASA gives B1 2/9 and C4 0/9. B1 retained a lead when each of five streams was left out. Equal weighting of streams gives a 16.09-point model deficit. | Three streams tied. The archived comparison has two informative stream directions, limited vendor coverage and no independent audited pass rate. |
| [Operator study](OPERATOR_STUDY.md) | A 30-card synthetic run detected 8/10 planted faults with 1/20 false rejections. Sixteen targeted tests exercised blinding, artifact integrity and scoring. | Scripted decisions. Human acceptance, independent review and prospective gold remain open. |
| [Linux wheel reproduction](OFFLINE_LINUX_WHEELHOUSE.md) | 60 published Linux wheel digests, 34 cached byte matches and 28 mutually installable packages verified in an isolated Windows environment. `artifacts/wheel_rehearsal.json` records all 28 digests and versions. | The complete 60-wheel native install and a hosted CI run were unavailable here. |
| [Live integration acceptance](LIVE_ENGINE_ACCEPTANCE.md) | Fifteen focused tests exercised the command contracts and refusal behavior. The Sigma runner now requests the matched event and fails when attribution is missing. | The current Docker engine and rsigma binary were unavailable on this host. |
| [Ubuntu verification](WSL_VERIFICATION.md) | Real working-tree staging and process status regressions passed. `wsl.exe --distribution Ubuntu --exec /usr/bin/uname -s` returned `Wsl/E_ACCESSDENIED` before guest startup. | The host probe is recorded in `artifacts/host_preflight.json`. Shell escalation was unavailable. No Ubuntu execution is claimed. |

## Scientific evidence

| Run | Result | Limitation |
|---|---|---|
| Historical RTX 5090, Qwen2.5-Coder-7B, commit `a7ca2ba` | B1 16/32, C4 7/32. Four C4-only, thirteen B1-only, three both, twelve neither. Exact McNemar p = 0.04904. | ES and Sigma simulated. Human-audited pass rates unavailable. |
| Sensitivity | On the 16 fixtures the corpus authors expected B1 to solve, B1 passed 16 and C4 passed 3. Both methods abstained on the two pre-labelled out-of-scope cases. | Retrospective fixture labels cannot satisfy the prospective competence prerequisite. |
| Statistical power | Conditional paired 80% minimum detectable net gain was 33.23 percentage points holding 17/32 discordance fixed, under independent pairs. | Clustering and small family counts limit precision. The recorded clustered gain interval touches zero. |
| Archived output diagnostic | 96/96 valid JSON, 78/96 schema-valid, 69/96 C5-valid. First responses by case slug were valid for 26/32. | Historical request digests were not captured. Qualification needs at least 100 distinct substantive prompts and the prospective controls. |
| Short latency profile | Five prompt lengths, two repeats, output capped at 128 tokens. | This is a Windows GPU profile. Target Mac p95, sustained memory and swap remain open. |

The original CSV and per-call observations retain their provenance. The summary, tables and charts distinguish reanalysis from new inference. The current 7B file hash is in `configs/model.lock.json`. The retrospective cannot establish which bytes the server loaded during the old run.

## Disposition at the earlier implementation review

The following rows preserve the actions and remaining work at that milestone. Later WSL2 and hosted Ubuntu runs completed the 60-wheel install. Hosted CI also passed on the signed assessed revision. Live target engines and a dated advisory-database scan still require separate evidence.

| Findings | Action and evidence | Residual work |
|---|---|---|
| F1–F2, baseline destination and recovery | Enroll stream and bootstrap content, persist destination binding, check legacy baselines, reconcile interrupted restore claims. Tests cover benign mismatches, storage errors and delayed audit flushes. | Live ES read-back and a real storage outage remain deployment acceptance work. |
| F3, held-out diversity | Added 12 independently specified challenge inputs for Cisco and Fortinet. Corrected parsers pass; original parsers fail the challenges. | The old 32-case study still used three held-out examples per case. |
| F4, real model throttling | HTTP timeout handling preserves provider-supplied throughput when present and distinguishes unknown causes. | No new claim about hardware throttling. |
| F5–F6, mock effects and unsafe escapes | The evaluator labels smoke runs, counts correct abstention separately, omits unaudited rates and enforces prerequisite checks. G6 counts alone cannot estimate unsafe escapes. | Prospective gold and candidate audit, real-engine ablations and a post-cutoff check set. |
| F7, weak threshold tests | G2 tests bracket 0.95. G6 tests cover widths 19, 20 and 500. Isolated changes to either guard now fail assertions. Sampled mutation results have a validated unmodified baseline. | Curated mutation coverage remains a sample. |
| F8, old model evidence | Retained original inference commit, split repeats from distinct first responses, added paired power sensitivity and a frozen NFR-11 corpus interface. | Repeated real-hardware measurement on a frozen new development protocol. Scored test cases are closed to prompt tuning. |
| F9, drill descriptions | Distinguishes six in-process drills from two real child-process terminations. | Live container recovery remains open. |
| F10–F11, demo and ownership | Added recorded CLI output, scoped narration and an updated contribution declaration. | Student supplies personal observations, signature and viva defense. |
| F12, deployment | Platform-aware constraints, optional tokenizer dependencies, persistent Compose state, image preflight, credential bootstrap and explicit Mac checks. | Real Docker/ES, Terraform, live rsigma and hosted CI have not been demonstrated. |
| F13–F15, readability and claims | Replaced the dense report with a nine-page report, revised quick start and evidence register, and removed unmeasured performance and safety claims from the delivery documents. | Frozen proposal, architecture and change log retain historical wording. Report section 3 provides corrections. |
| F16–F18, G3 and architecture feedback | Record G3 as explicitly deferred, the 27B model as a candidate, and egress as pending. | G3 needs an independently reviewed OCSF projection before implementation and validation. |
| F19, real-engine fidelity | `python -m scripts.compare_es_replay` compares field values and error outcomes for 32 original pipelines on a healthy live eval-es. Machine outputs contain identifiers and mismatch categories. | Real Elasticsearch and sigma witnesses remain outstanding. |
| F20–F21, complexity and sizing | Report explains the transaction, replay and single-writer choices. The 7B result supplies no evidence that the larger model will outperform B1. | Additional services require a demonstrated operator need. Larger-model experiments need fresh inputs. |
| F22, Git history | Kept the dated history. Release tooling checks the SSH-signed commit and verifies the new tag with a trusted signer. A disposable signed repository exercised the mechanism. | The student's key and actual signed release are separate from the test. |
| F23–F24, maintainability | Reused one manual-patch limit across API, CLI and worker. The earlier revision also decomposed long functions and enforced style checks. | Large core modules remain; further splits need a separate change to the frozen layer/module contract. |
| F25, configuration and identity | Hashed the installed 7B weights; protected expensive health probes; disabled API fault injection by default; added distinct operator/approval credentials when configured. | Names in requests are role labels. A 60-wheel native Linux lock records published hashes. A complete Linux installation and dated live advisory scan remain open. |
| F26, telemetry and failure handling | Live host telemetry failure can abort active work as a dependency error. Darwin swap can be unknown. Atomic job submission allows retry if its input cannot be persisted. | On-device sustained measurement remains open. |

## What would change the operating decision?

A new controlled comparison would need a frozen development and test split, pre-unblinding gold audit, a nonempty competent baseline set, rejection controls, live integration and the post-cutoff adoption checks. The proposed multi-model study could then be informative. Adding a dashboard, Kubernetes or changing prompts on the scored cases would not provide this missing evidence.

## AI 2 enhancement options

| Option | Decision and acceptance condition |
|---|---|
| A · Compare model sizes and architectures | A follow-up experiment. Register the model hashes, shared prompt, decode settings and paired test cases before observing outcomes. A scaling curve cannot presume that a larger model wins. |
| B · Live container replay and recovery | The deployment preflight and 32-case comparison are available. On the target host, capture the validated image digest, run `python -m scripts.compare_es_replay --out es-parity.json` with a healthy live eval-es, then measure release read-back and container recovery. |
| C · Operator dashboard | The operator can already inspect a C8 review page. Add another UI if a timed operator study identifies a decision the existing page or CLI makes difficult. |
| D · Additional observability and Kubernetes | Measure latency, queue depth and memory on the specified single host first. New cluster infrastructure would change the deployment under evaluation. |
| E · Advisory scan, IaC and hosted CI | Hosted Ubuntu CI ran the suite on the assessed release. Target-image Terraform deployment and a dated advisory-database scan of the resolved packages remain open. |
| F · Larger corpus and generative tests | Twelve new held-out challenges and a real-engine differential harness strengthen the current tests. A 64-case, ten-vendor study needs independently authored cases, reviewed labels and a new frozen split. |
| G · Prompt ablation | Implemented the distinct-prompt qualification protocol. Tune future prompts on development cases, freeze their hashes and evaluate once on unused cases. Selection against the six failed scored cases would compromise the comparison. |
| H · Demo and defense materials | A 5:04 recording, contribution declaration and viva guide are included. Personal narration, firsthand observations and signature belong to the student. The optional slide deck and simulator add no independent implementation evidence. |

## Release priorities

1. On a host permitting loopback TCP and shell execution, run the normal full suite and strict verifier from the same checkout. Retain a clean JUnit result and the archive digest before assigning release status.
2. Verify the actual Elasticsearch image digest and roles. Compare all 192 replay inputs on a live isolated node, inspect every disagreement and repeat activation, refusal and recovery against the sandbox. Add live Sigma alert evidence.
3. On the specified Mac, record p95 latency, sustained memory and swap, the separate-user check, the egress witness and physical backup recovery. Keep these separate from the archived RTX measurements.
4. Before another scored model run, freeze the development and untouched test sets, human reference answers, model bytes and pass criteria. Review false acceptances and abstentions separately.
5. Complete the personal declaration and sign the exact tested revision. Keep the actual signature, student observations and CI run identifier together with the delivery.

## Current rubric judgment

My provisional implementation assessment is **86/100**, up from 83/100 for the preceding checkout. Full criterion-level marks and the conditional 96-point allocation are in the [distinction plan](DISTINCTION_PLAN.md). The largest new contributions are authentic earlier measurements, corrected Sigma match attribution, protection against biased paired comparisons, a prospective reviewer instrument, hash-locked Linux dependencies and stronger reproducibility evidence. Student performance and target-host execution still require direct observation.
