# Implementation distinction plan

MAAI-7102-002 • 23 November 2026 • Decision and execution record

## Decision

A defensible target is 96/100 under the seven implementation-rubric weights. The instructor awards the grade. The original proposal and architecture are frozen and have separate rubrics. A combined course grade would require the instructor's phase weights. This plan begins at the preceding 83/100 implementation assessment. The final Windows run passed 680/701 tests with 89.25% combined coverage. All 100 sampled mutations were detected and all eight recovery drills passed. The same 21 transport and shell checks remain unresolved.

| Rubric area | Previous | Current estimate | Target and required evidence |
|---|---:|---:|---|
| Proposal and architecture alignment | 14/15 | 14.5/15 | 15/15. Map each instructor concern to a dated result or an explicitly accepted deviation, including Mac, G3 and target model choice. |
| Functional correctness | 17.5/20 | 18/20 | 19.5/20. Run the unfiltered suite in Ubuntu. Compare all 192 fixture events with the live ES engine. Demonstrate one approved release, independent read-back and controlled rollback on the sandbox. |
| Code quality and engineering | 16/20 | 16.5/20 | 19/20. Close concrete maintainability findings in a second-person review of release and recovery. Re-run regression and mutation checks against the signed revision. Retain the review and commit history. |
| Architecture and integration | 8/10 | 8.5/10 | 9.5/10. Produce references to real engine versions, observed alerts including a positive control, observed evaluation-role privileges and durable release state on the specified stack. |
| Testing and evaluation | 12.5/15 | 13/15 | 14/15. Complete the prospective gold, rejection and baseline-competence checks and blinded operator evaluation. Report the declared decision even if B1 wins. |
| Reproducibility, deployment and documentation | 8/10 | 8.5/10 | 9.5/10. Reproduce from the verified artifact on fresh Linux and the target Mac, retain the exact input and dependency digests, and show a successful physical restore. |
| Demonstration and defense | 7/10 | 7/10 | 9.5/10. Personally explain a recorded decision, modify and test one boundary under questioning, and sign an accurate declaration tied to the reviewed revision. |
| **Total** | **83/100** | **86/100** | **96/100 conditional on successful execution and examiner judgment.** |

The figures in the target column describe one allocation that exceeds 95. The outstanding ten points are distributed over distinct rubric criteria. The same passing test does not earn ten points by itself.

## Execution order and acceptance criteria

1. **Reproduce the portable release in Ubuntu.** The student or an authorized Linux runner needs a supported Python environment. Start from this exact snapshot, on a native Linux filesystem, using the WSL guide. Keep the full JUnit inventory, coverage, native runner status, current source digest, mutation report and verified archive. Resolve product failures and repeat on the resulting revision. A successful rehearsal is useful even if there is no GitHub remote.
2. **Exercise the actual release stack.** On an isolated deployment, confirm the exact ES 9.5.5 digest, both roles and a real Sigma executable. Exercise read-only replay first. Compare document and alert outcomes, then approve a benign sandbox candidate through the normal application. Read back the installed digest, restore through C9, and verify state and audit after restart. An empty result for every alert requires investigation even when both methods agree. Keep aggregate identifiers, counts and digests. The recovered ES 9.5.4 Windows experiment is historical support.
3. **Verify the target Mac.** Collect T1/T3 on the specified host and the 30-minute T2 resource trace, including realistic prompt length, p95, available memory and swap change. Verify the dedicated user and firewall, conduct the physical backup recovery and report any failed requirement. Record the hardware actually used; a different Mac is an additional measurement. Do this before committing to a 27B production profile.
4. **Run the independent evaluation.** Freeze case selection, development/test separation, model and prompt hashes, baseline eligibility and gold labels before unblinding. Run both arms through the same gates. Obtain the blind primary review and peer check as available, preserve the frozen assignment, score the must-reject and accepted controls, and report intervals. The T11 human task has at least 10 bad and 20 correct candidates. Its targets are at least 80% caught and at most 5% falsely rejected. Apply proposal §13.2 separately to at least 30 complete primary pairs. An inconclusive or negative model result can earn strong evaluation credit.
5. **Defend and sign the verified revision.** A second reader follows the grader guide without intervention and records confusing or irreproducible steps. The student then performs the 12-minute rehearsal, explains why the four C4-only successes matter and where the evidence stops, makes the boundary edit on a disposable copy, and supplies personal observations and signature. Preserve the tested revision and the actual evidence from the defense.

Linux verification is the first dependency. The historical evidence audit, scientific reanalysis, study preparation and defense rehearsal can proceed in parallel. A failed live check is a result to record, diagnose and repeat. Keep the first failing result with the corrected result so a grader can distinguish a fix from a change in test conditions.

## First command and handoff

From PowerShell in the Windows project root, with the documented Ubuntu Python environment provisioned, run:

```powershell
wsl.exe --distribution Ubuntu --exec python3 scripts/verify_wsl.py --python "~/.venvs/parser-repair/bin/python"
```

Read the returned Linux evidence directory. A successful native run has a zero process exit status, a passing full-suite receipt, a passing strict verifier and a matching archive. The current managed session returned `Wsl/E_ACCESSDENIED` before the guest started. The Windows runner cannot certify the guest.

The execution instructions are in [Ubuntu setup](WSL_VERIFICATION.md), [offline Linux dependencies](OFFLINE_LINUX_WHEELHOUSE.md), [live engine and Mac checks](LIVE_ENGINE_ACCEPTANCE.md), [blinded evaluation](OPERATOR_STUDY.md), and [the timed defense](VIVA_CODE_WALKTHROUGH.md).

## Work performed in this revision

| Deliverable | What the reviewer can now verify |
|---|---|
| Historical evidence index | Eight preserved records trace to 20 source documents. The old ES test completed 50 timed batches, with 0.4366 s nearest-rank p95. An earlier role could index an existing index; the current deployment must independently test its privileges. |
| Paired model reanalysis | B1 passed 16/32 and C4 passed 7/32. Removing Cisco leaves B1 at 2/9 and C4 at 0/9. The estimated model deficit changes from 28.13 to 16.09 percentage points when observed streams receive equal weight. The evaluator rejects incomplete or mismatched arm records. |
| Independent reviewer materials | Preparation and grading are executable. The synthetic rehearsal tests the assignment and scoring, and the results file identifies its simulated reviewer. Only genuine participant decisions can close T11. |
| Reproducible test evidence | A separate full test collection records the expected identities. Source/configuration digests and output hashes allow the verifier to detect a partial run, stale reports or mixed outputs. The receipt records the runner's exit status even on failure. |
| Deployment and dependency checks | A native Linux/WSL entry point, a hash-verified wheel workflow and live-engine checks are supplied with procedures and focused tests. Each has an explicit real-host acceptance step. |
| Live defense rehearsal | A controlled G2 threshold edit makes the equality case fail. Restoring the comparison makes all three boundary cases pass. The student can repeat the demonstration and explain it unaided. |

## What a 100/100 submission would add

Every rubric category would need direct evidence at its top descriptor, including a successful live recovery demonstration, reviewable empirical design, independently reproducible installation, and an observed oral defense. Ask the instructor to resolve the formally deferred G3 scope and any submission-specific signature or target-host expectations. Optional dashboards and larger models add little grading evidence until the existing acceptance conditions are met.

The four additional points in the illustrative 100-point case have specific evidence attached:

| Remaining category room | Evidence that would justify asking for full credit |
|---|---|
| Functionality, 0.5 | On the real sandbox, interrupt a release between installation and evidence persistence. Observe the refusal alarm, restart and recover the intended previous digest. Preserve timestamps and read-back. |
| Engineering quality, 1.0 | An independent maintainer follows the highest-risk release/recovery path, identifies a real weakness or explains why it is adequately covered, and reproduces the result from the signed revision. Resolve substantive findings. |
| Integration, 0.5 | Demonstrate actual privilege boundaries for the evaluation and release identities. Show that evaluation credentials cannot change a sandbox pipeline and that C9 refuses a mismatched destination. Test direct indexing on eval-es separately and record the scope of any required ES cluster privilege. |
| Testing and evaluation, 1.0 | Independently audit the primary pairs; show credible interval calibration, sensitivity to clustering and the untouched post-cutoff comparison. Publish discrepancies and limitations alongside the result. |
| Reproducibility, 0.5 | A second operator rebuilds offline from reviewed wheel and model bytes, restores a fresh host from backup and meets the stated recovery targets. |
| Defense, 0.5 | The student handles an unseen trade-off question and debugging change, demonstrates why a gate accepts or rejects, and reconciles the answer with the recorded evidence. |

## Earlier phases if amendments are accepted

**Proposal.** Its largest single category is MLOps and lifecycle (20 points), followed by production design (15). Supply the dated evidence chain from data selection to proposal, human review, activation and recovery. Justify the minimum useful repair gain and the 40% pass threshold using operator time, review cost or an explicitly recorded stakeholder decision. Report the real pilot denominators and the unresolved assumptions. Ask whether a dated supplement can be assessed against the submitted proposal.

**Architecture.** Component design, interfaces and AI/ML architecture together carry 45 points. Deliver one deployment drawing consistent with the running system, one exact request/response and actor trace, and the measured comparison that governs model selection. Label the host and ES version for each measurement. Include the recorded failed privilege assumption and how the real target test would catch it. Use the original [rubric weights and sources](historical_evidence/README.md) and preserve the original submission history.

## Reusable execution prompt

```text
Use the course rubrics and the current checkout to improve this parser-repair submission toward an independently defensible grade above 95. Establish the starting evidence, rank the deductions, and implement the highest-impact feasible corrections. Keep upstream contracts frozen. Run the applicable tests and retain their complete results, source identities and environment. Separate earlier experiments, simulations, live measurements and personal attestations. For each remaining deduction name the owner, the next action and the artifact that would close it. Score only verified outcomes. Deliver the plan, actual results and revised project.
```

The prompt was applied in this project session. Its wording received a read-through and this execution is a self-trial. The executable checks, human review and the instructor's grade are separate sources of evidence.

See `TESTING_AND_EVALUATION_EVIDENCE.md` for the final run and `historical_evidence/README.md` for the original-source index.
