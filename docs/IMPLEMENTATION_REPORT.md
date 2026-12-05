# AI-assisted security-log parser repair
MAAI-7102-002 • Implementation report • Ahmed Mohamed Alhashmi • 23 November 2026

## 1. Executive summary
A network device can change its log format without interrupting delivery. A parser can then stop populating fields such as the source IP address, which downstream detection rules depend on. This workbench detects that drift, proposes a limited repair, replays it against reference events and requires an operator to approve the resulting evidence before installation.

### What worked
A fresh local CLI run took the supplied Cisco ASA fixture through detection, repair, review and activation. The baseline occupied sequence 1. The candidate reached review in one deterministic attempt and activated at sequence 2 with a new parser digest. The final status showed an empty queue and no refusal alarm. The recorded walkthrough shows selected outputs from those commands. Its Elasticsearch and Sigma components are simulated.

### What the research supports
In the archived RTX 5090 study, the deterministic baseline (B1) passed 16 of 32 cases and the 7B model proposer (C4) passed 7. Only inference ran on real model hardware. Choose B1 explicitly with --method b1_v1 and review each release. The CLI and API retain C4 as their compatibility default. The formal adoption verdict is Inconclusive because the required human audits and prospective controls are incomplete.

### Reading the evidence
A gate pass means that the configured checks accepted a candidate on the available events. A human-audited pass additionally requires independent evaluation of the reference answers and outcome. Those two quantities answer different questions.
Evidence: artifacts/demo_walkthrough.mp4 • artifacts/runs_live_gpu.csv • docs/PROPOSAL_FIXED.md §13.2

## 2. Architecture and operator workflow
The workbench has one local control plane, one worker and two Elasticsearch roles in the workflow: an evaluation environment and a release sandbox. The API or CLI accepts a scan. The worker builds a case, localizes the suspected processor and invokes either bounded deterministic search, a model, or a manual input. Every proposed edit follows the same downstream validation path.

| Stage | Responsibility | What the operator can inspect |
| --- | --- | --- |
| Monitor and case store (C1/C2) | Compare events, persist the case and separate test inputs. | Incident and case identifiers. |
| Localization and proposal (C3/C4/B1) | Supply a limited view and return a proposed edit or abstention. | Method, attempt count and proposal digest. |
| Validation (C5–C7) | Check edit structure, replay old and held-out events, check field and alert behavior. | Per-gate outcome, coverage of inputs and evidence receipt. |
| Review and release (C8/C9) | Show the diff, bind approval to the receipt, install and read back the candidate. | Approval, activation sequence and release manifest. |

### One release authority
The model has no release credential. C9 owns pipeline installation. A failed read-back, a stale approval or an unresolved alarm can stop release. For a restoration the enrolled stream, destination and trusted bootstrap content must agree before an external write. This matters even when the configuration names two streams with similar pipelines.
Evidence: src/parser_repair/core/control_plane.py • core/c8_report.py • core/c9_release.py • docs/TRACEABILITY_MATRIX.md

## 3. Traceability and decisions since the architecture
The proposal and architecture are frozen design records. The implementation matrix maps requirements to code and tests. The following corrections govern the delivery claims in the earlier documents.

| Design reference | Implementation decision or evidence |
| --- | --- |
| Architecture opening and Appendix C, model availability | A real 7B model was run on Windows at a7ca2ba. The proposed Mac 27B and fallback profiles still require measurement. |
| ADR-002b, model selection | Retain the 27B as a candidate. The 7B result justifies retaining B1 today. It supplies no comparative measurement for 27B. |
| Architecture deployment drawings | The live control plane runs on the host; Docker provides the local ES containers. Keep SQLite and its WAL together on one host filesystem. Compose also supports a separate mock deployment. |
| Delivery and score statements in the frozen change log | Treat these as historical author assessments. Current acceptance requires the executable gates and corresponding external evidence. |
| Instructor feedback on egress, approval and backup | Restore and revocation have executable tests. Mac firewall state, a separate OS user and on-device backup recovery require target-host evidence. |
| G3 mapping parity | Deferred in the proposal and implementation contract. Required gates retain an explicit N/A entry for this optional gate. |

### Scope of the comparison
The recovered predecessor records show zero differences across 744 ES 9.5.4 fixture events and a 0.4366 s p95 over 50 measured batches on Windows. The current 32-case corpus spans 14 families over five streams. Cisco accounts for 23 of 32 cases. The primary comparisons therefore describe these fixtures and this model configuration. They cannot estimate performance across an enterprise's full vendor mix.
Evidence: docs/PROPOSAL_FIXED.md §§12–13 • docs/ARCHITECTURE_FIXED.md • docs/TRACEABILITY_MATRIX.md

## 4. Core engineering and failure behavior
SQLite holds workflow state and uses write transactions for state changes. A transactional outbox couples a decision to its audit event. Content-addressed storage retains evidence by digest. These choices let an operator reconstruct which candidate and receipt were approved, and let a restarted process recover from interrupted work.

### Queue publication
A manual repair needs both a queue row and its input bytes. The initial submission persists and flushes the bytes while the queue transaction is open. A worker cannot claim the row until that transaction commits. If staging fails, the insert rolls back, allowing a normal retry. Startup removes generated input files left by an uncommitted insert. The deployed API uses its own worker and adapter instances for queued jobs.

### Release failures
Restore checks the enrolled destination and the reviewed bootstrap content, including compatible legacy records. If the external write succeeds and recording the manifest subsequently fails, the component resolves an outstanding claim and records a refusal alarm where storage is available. A complete loss of the database still requires startup recovery and operator reconciliation.

### Boundaries of trust
A local operator controls the workstation and storage. The audit chain detects accidental inconsistencies. Independent verification against a privileged administrator requires an external signed anchor or a separately held copy. The default deployment has one operator. A second approval credential can separate API roles. Free-text names still do not establish individual identity.
Evidence: src/parser_repair/core/db.py • core/outbox.py • core/control_plane.py • tests/unit/test_c8_c9_ops.py

## 5. Testing and validation
The test suite covers database transitions, schema parity, approved-release lifecycle, worker interruption, gate boundaries and intentional abstention. Contract tests protect the upstream interfaces. Behavior tests exercise decisions those schemas cannot establish on their own.

| Evidence | What it establishes | Limit |
| --- | --- | --- |
| Current pytest and coverage | 680/701 passed, 21 failed, 89.25% combined coverage. | Twenty checks required real TCP. One Git Bash dry run could not start. |
| Curated mutation sample | 100/100 detected across 34 modules with 61 passing baseline groups. | 34 of 2,368 generic sites plus 66 targeted changes. The full mutation space is larger. |
| Fault-injection drills | All six in-process scenarios and both child process termination drills passed. | Killing a local child process does not demonstrate recovery of live ES. |
| Regression and challenge cases | Threshold tests pin field F1 at 0.95 and wildcard widths around 20. Additional KV inputs exercise field reordering, optional keys and quoted separators. | Extra diagnostic fixtures do not enlarge the archived 32-case experiment. |

### Evidence acceptance
Strict verification parses the test and coverage outputs and checks the archive. A full-suite receipt binds the collected case identities, source inputs, coverage and JUnit bytes. The live Sigma adapter requests the event body and refuses a match it cannot attribute. The evidence register records the current verification results and execution restrictions.
Evidence: docs/TESTING_AND_EVALUATION_EVIDENCE.md • tools/mutate_check.py • tools/verify_submission.py • configs/fixtures/generalization/

## 6. Empirical evaluation
The recorded study paired B1 and C4 on the same 32 cases. C4 and B1 both passed 3, only B1 passed 13, only C4 passed 4, and neither passed 12. This yields an automated gain of −28.125 percentage points for C4. The exact paired McNemar test on 17 discordant pairs gives p = 0.04904. All seven C4 passes occurred on Cisco ASA. Removing Cisco leaves C4 at 0/9 and B1 at 2/9. Equal stream weighting reduces the deficit to 16.09 percentage points. Both family- and stream-clustered gain intervals reach zero.

| Measure | Deterministic B1 | Real 7B proposer |
| --- | --- | --- |
| Automated gate passes | 16 / 32 (50.0%) | 7 / 32 (21.9%) |
| Passed exclusively by this arm | 13 | 4 |
| Human-audited pass rate | Unavailable | Unavailable |

### Model validity, ablations and abstention
The qualification diagnostic produced valid JSON in 96/96 calls, schema-valid output in 78/96, and C5 acceptance in 69/96. Three repeats agreed on 24/32 cases. Repeating 32 cases cannot meet the requirement for at least 100 distinct prompts and 99% schema validity. Timing at five prompt lengths is a profile, not a deployment p95.

The separate 16-case smoke run uses a scripted proposer. Two first-attempt failures are deliberately injected. Its retry and localization differences show that software paths work. In the 7B study the localization ablation also changed accessible processor context. B1 v1 lacks date, split and JSON generators. Preserve this version for the paired comparison and preregister any expanded baseline on fresh cases. Correct abstention is useful behavior and should be counted separately from successful repairs.
Evidence: artifacts/runs.csv • artifacts/runs_live_gpu.csv • artifacts/nfr11_bundle_gate.json • artifacts/eval_summary_live_gpu.json

## 7. Reproducibility and deployment
A native Apple M5 Pro run passed 22 smoke tests and Ruff, then stopped at mypy before the full suite. The adapter now uses an explicit Windows platform guard. Static typing passes for macOS, Windows and Linux. A native repeat on the corrected revision is pending.
Use Python 3.11 on a fresh environment. The main README gives the platform-specific activation and offline installation commands. Install the project's direct requirements with its platform-aware transitive constraints. Use an operator-owned local state directory and keep secrets outside version control.

| Command | Expected evidence |
| --- | --- |
| python tools/ast_check.py | Source import and release-authority checks. |
| python tools/tasks.py test | JUnit and coverage output from this checkout. |
| python tools/tasks.py figures | Regenerated mock benchmark figures and tables. |
| python tools/tasks.py verify | Strict evidence checks and a manifest-bearing archive. |
| python scripts/run_live_demo.py | Full local API and CLI demonstration on a host permitting loopback. |

### Deployment readiness
The local GGUF file for the 7B model was hashed during remediation. That measurement identifies the installed bytes today. The archived server did not attest the weight hash used at inference time. The Linux CPython 3.11 lock pins 60 wheel digests. Complete native installation and the current live ES deployment require a separate witness. An offline package-policy check lacks advisory coverage. An unrun hosted CI workflow carries no green build claim.
Evidence: README.md • compose.yaml • configs/model.lock.json • .github/workflows/ci.yml • infra/terraform/

## 8. Limitations and next validation
The strongest unresolved question is whether a model improves repair after independent review on the intended host. Use development cases for prompt changes, freeze model and prompt digests, human-audit the reference answers before opening outcomes, run the prospective baseline-competence and rejection controls, and reserve an independent post-cutoff check set. Do not select a prompt because it fixes cases from the scored set.

| Unverified claim | Evidence needed for closure |
| --- | --- |
| Accepted proposals preserve detection with real engines | Run the opt-in ES replay comparison on old and held-out events. Then use live rsigma to investigate per-alert disagreements. |
| Target-host latency and resource envelope | Repeat on the specified Mac. Record time to first token, inter-token latency, peak host use, available memory and swap change over the sustained interval. |
| Host isolation | Capture pf enforcement and dedicated-user permission tests, including an independent egress witness. |
| Suitable operator review | Use the supplied blinded operator workflow, acquire real responses and report counts with intervals. The 30-card synthetic rehearsal validates scoring. |
| Archival evidence and release ownership | Earlier T1, T3, T12 and pilot records are indexed with hashes. Sign the exact tested revision with the student’s own credentials. |

A dashboard, additional Kubernetes services or larger downloads cannot answer these questions. Expand the corpus prospectively before claiming better vendor coverage or smaller uncertainty.
Evidence: docs/PROPOSAL_FIXED.md §13.2 • docs/TRACEABILITY_MATRIX.md • scripts/startup_mac.sh

## 9. Contribution and technical defense
The student is responsible for the submitted design, the decisions made with assistance and the ability to explain the code. The declaration records the AI assistance used. The revised implementation, report text, regression checks and narrated CLI replay also received Codex assistance. The synthetic voice in the recording is identified on screen.

### Demonstration
The recording follows a real direct-mode run from baseline enrollment through activation and status. Command timing is edited for explanation. The displayed fields come from command output, and the final comparison comes from the archived GPU study. A separate live presentation should use a permitted local host and identify the adapters before interpreting any figures.

### Questions for the defense
Why keep the deterministic baseline when the model solved four different cases? Which inputs may the proposer see? What happens when the pipeline write succeeds but evidence persistence fails? What additional measurement would close the gap between a gate pass and a safe repair? The implementation and recorded evidence give different, concrete answers to each question.

### Student verification
Only the student can describe which checks they personally performed and sign their declaration. Record the exact checkout identifier, actions and results when signing. Preserve the original dated commits, as they document how the work actually progressed.
Evidence: docs/AI_CONTRIBUTION_DECLARATION.md • docs/DEMO_SCRIPT.md • docs/VIVA_CODE_WALKTHROUGH.md

## 10. MacBook verification update
The student reports that the updated implementation ran successfully on their MacBook on 23 November 2026. This package contains source revision 7fefafa. The supplied terminal transcript records the preceding revision, 68fc94a. Its results are reported separately below.

### Recorded Mac run
On macOS 27.2.1 (Apple Silicon, CPython 3.11.15), 698 of 701 tests passed. Coverage was 91% as displayed by the runner. All 100 mutation checks, eight fault-injection drills and seven demonstration stages passed. The strict verifier rejected the three unsuccessful tests. The full command took 3 minutes 54 seconds. The run used simulated service adapters.

### Changes since that run
The API health test now recreates its temporary token with owner-only file permissions. The LM Studio compatibility test uses the same private key-file fixture as its neighboring tests. The startup-preview test selects live mode in its own environment and calls the script with --dry-run. The production permission checks, adapters and test thresholds are unchanged across these two revisions.

### Evidence available
The Mac transcript excerpt is in Mac_Verification/Run_3/terminal-excerpt.txt. The student's confirmation for the corrected revision is in Mac_Verification/Run_4/README.md. The latter is a student-reported execution outcome. The exact test count, coverage and duration above belong to the recorded preceding run.
