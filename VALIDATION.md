# Validation record: ParserFix

Author: Ahmed Mohamed Alhashmi. The release is `resubmission-7` in the local history bundle. The previous tag `resubmission-6` ends at `909a4d1`. The ZIP comment identifies the extracted source revision.

> The [public evidence index](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/INDEX.md) lists the privacy edits and files withheld. For the complete replay, use the submitted implementation bundle. The public branch contains an earlier application revision.

## Results at a glance

**Original evaluation.** On the 29 repairable cases, Qwen3.8-27B with added context passed the checks on 18 in the scored run and 17 in a separate run with neutral job names. The rule-based baseline passed 2 in both. The descriptive names in the first run could give the model a clue.

**Exploratory comparison, 11 December 2026.** Would extra reasoning time help? After the scores were known, three additional trials tested the same 36 cases. Each used all four context features and neutral job names. The 27B comparison uses the earlier [regression run](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/final_regression/README.md) with thinking off. The [three new trials](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/thinking_trial/ANALYSIS.md) add 927 recorded jobs including controls. They do not change the original scores.

| Model | Thinking | Passed checks out of 29 | Median seconds per job | Model declined out of 7 without a repair |
|---|---|---:|---:|---:|
| Qwen3.8-27B | Off, regression run | 17 | 19.3 | 4 |
| Qwen3.8-27B | On, larger limits | 29 | 94.1 | 7 |
| Qwen4-35B-A3B, community variant | Off | 10 | 4.1 | 1 |
| Qwen4-35B-A3B, community variant | On, larger limit | 23 | 17.0 | 1 |

The median covers all 36 model jobs per run, including retries. **A model declining and a check rejecting its proposed edit are different outcomes.** In both Qwen4 trials the model declined once and the checks stopped the other six proposals on cases without a permitted repair. Across all four configurations, no proposal passed on those seven cases. In each run the same checks accepted all 29 references and rejected all 244 deliberately harmful variants.

**Decision.** The 27B configuration with thinking passed 12 more cases but took 4.9 times as long at the median. At least three of those 29 edits failed on an older pfSense layout. One of the 23 Qwen4 edits with thinking rejected 47 of 200 old-format Zeek lines. Both models received a larger output budget with thinking, and the 27B context limit also increased. The servers and numerical formats differed. The three new trials ran once each, so the results cannot separate the effect of thinking from the changes in settings. The original profile remains in use, and a person must review repairs. Section 3 gives the settings, paired comparisons and evidence behind these results.

## Scope and evidence

**What changed after the studies.** Current scans protect the held-back examples against repeated text and conflicting answers. The API and CLI accept workflow jobs only. Review and approval check the original HTML digest. Release checks match the installed parser to the approved bytes as well as replaying the old lines. Startup, activation and acknowledgement look for any installed release without a replay verdict and block unsafe progress. Fresh studies fingerprint their case inputs and compare the mock-engine flags with archived gate data. None of these changes rerates a historical job.

The [additional scripted walk](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/REVIEW/release_walk/transcript.jsonl) records another complete baseline release and restoration after these changes. It is separate from the three historical walks discussed below. A new live regression feeds three previously accepted narrow repairs and their references to the old-line check. All three narrow repairs fail and the references pass. This uses examples identified after the study. Independent blind cases and a human approval remain outstanding.

**Provenance of earlier evidence.** The scored runs of
the test set were made on the product code of commit `7647b55`, the second study and the
later probes on `dcc7d3f`; the development runs used earlier commits, and every stored run
names its commit in its `environment.json`. Validation then led to two fixes and to upgraded
packages (commit `e961af5`, section 1), and two runs of the test set were repeated after it.
A third fix closed three pages of the HTTP API that asked for no token (commit `cf0199e`, row
NFR-4); it came after that repeat, and the six tests on the real engines were run again on
it. The run on a second computer (section 3) was made at commit `7e953d1`, whose product
code is that of `cf0199e`; the one line it added to the set-up of a test is in the
repository since commit `c2b0d56`. Three exploratory runs, two of them with the model's
thinking switched on, made on 11 December 2026 after the hand-in checks of 9 December, ran at commit
`3851e5d` (section 3). Three more fixes, made on 12 December after every study run, make the
HTTP API refuse another attempt of a job while its start-up check has failed and has not been
cleared, and end that refusal on an acknowledgement only if the check then passes; and they make
the start-up check judge a parser that a failed release put back by the release that installed it
(section 1; commits `dc53905` and `8873ea0`).
The evidence links below point to the public snapshot. Run the reproduction commands from the submitted implementation checkout at the tag above.

ParserFix repairs a security-log parser (an Elasticsearch ingest pipeline) after a device
changes its log format. A proposer suggests an edit; a linter and five checks judge it; a
person approves it; one component releases it and can put the previous parser back.

Terms used below. A *case* is 13 synthetic log lines around one format change; three of them
are *held back* and never shown to a proposer. A *reference repair* is the edit written
with the case as its benchmark answer. A *harmful repair* is a deliberately unsafe variant of it. *Real
engines* means Elasticsearch 9.5.4 in two containers without a network, the Sigma detection engine `rsigma` 0.23.0 and, in the runs with a model, a llama.cpp model server (build `b12977`; the exploratory runs of a second model in section 3 used another server). The measurements are
from one Windows 11 workstation (Ryzen 9 9950X3D, 93.6 GiB of memory, RTX 5090, Python 3.11;
recorded at hand-in in [artifacts/handin_checks/environment.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/environment.txt)),
except those marked *MacBook Pro*. On 9 and 10 December 2026 the installation, the six tests
on the real engines, one walk and the study of the test set were repeated on a MacBook Pro
with an M5 Pro chip and 48 GB of memory ([mac_run_record/HOST.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/HOST.md)).
It is not the Mac that the proposal names, which has an M5 Max chip and 64 GB, and an AI
coding agent typed every command that its record holds.

**Result in short.** The release path works on real engines and can be undone. In every
complete run that carried the controls after one control was corrected (section 1), the checks accepted every reference repair and no harmful repair. With the 27B model and added
context the tool's edit passed the linter and all five checks on 18 of 29 test cases in
the scored run and on 17 in a second run whose job names gave no hint, against 2 for the
baseline. Passing the checks is not the same as a correct repair: at least 2 of those 18
edits and 3 of the 17 are too narrow, so the model stays a proposer whose output a person
must review.
On the MacBook Pro the checks again accepted every reference repair and no harmful one, the
baseline again repaired 2 cases and the 27B model 18, about eleven times slower. That run
did not go as its steps were written: three of the six real-engine tests stopped with an
error in their set-up until one line of it was changed, and the first 27B study is void,
because the memory guard
ended 22 of its jobs under the default ceiling.
Not shown by a stored record: anything on the Mac that the proposal names, a person's review
of the answers, and a person approving a release.

## 1. Acceptance criteria and traceability

The criteria come from three places, and not all of them were fixed before testing.

- **Fixed before the work reported here.** The requirement numbers FR-1 to FR-12 and NFR-1
  to NFR-13 and their thresholds come from the first submission's design
  ([docs/background/first_submission_design/ARCHITECTURE_FIXED.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/background/first_submission_design/ARCHITECTURE_FIXED.md),
  Tables 6 and 7). A row below tests the core of its requirement. Where a row's criterion
  is narrower than the design's wording, the list after the table says what it leaves out.
- **Fixed before the test set existed.** The evaluation protocol
  ([docs/EVALUATION_PROTOCOL.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/EVALUATION_PROTOCOL.md)) with its two decision rules
  was frozen at tag `protocol-freeze-1` on 8 December 2026 at 03:20. The test cases entered
  the repository at 13:51 and were scored at 14:58 (commits `7647b55` and `88f33dc`).
- **Worded after the scored runs.** The five objectives and the eight success criteria are
  those of the revised proposal ([docs/PROPOSAL_v3.pdf](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/PROPOSAL_v3.pdf.txt), sections 3
  and 13). That revision reports the results itself, and no stored record dates its wording
  before the scored runs. Its objectives no longer carry three measures of the first
  proposal
  ([docs/background/first_submission_design/PROPOSAL_FIXED.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/background/first_submission_design/PROPOSAL_FIXED.md),
  section 3.2): agreement with Elastic's package-testing tool on 20 cases, a human-audited
  benchmark with a formal verdict on adopting the model, and measurements on the target
  Mac. The verdict was put out of scope because seven log families cannot support one; the
  two decision rules of the protocol stand in its place (rows FR-12 and "frozen rule 2").

[docs/TRACEABILITY_MATRIX.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/TRACEABILITY_MATRIX.md) lists each component of the
proposal with its state. Of the 23 rows below, 4 pass, 2 fail and 17 are partial; a partial
row names the part that was not shown or not met. A row is marked pass only if the whole
criterion was shown, and fail if the criterion was broken or no part of it was shown. A row that passes tests a criterion fixed before the test set existed: the design's, or the protocol's rule on the controls; an objective named in such a row was worded after the scored runs (above). Two rows that an earlier state of this record marked pass (FR-1 to FR-3
and the first part of FR-4) were lowered to partial on 9 December 2026, after a re-check of
the record against the code showed a part of each criterion that no test shows. The row
on a second person was lowered from partial to fail on 10 December 2026, when the
repository showed the preparation for criteria 7 and 8 and no part of either. The record of
the run on the MacBook Pro arrived later that day. That row is now two rows: criterion 7 is
partial, and criterion 8 stays fail.

| Requirement | Acceptance criterion | Test(s) | Result | Status (pass / fail / partial) |
|---|---|---|---|---|
| FR-1 to FR-3: detect a format change, hold lines back, locate the failing step | A changed format opens a case; its lines are stored under identifiers computed from the digest of the source file and the line number (FR-2); three lines are held back from every proposer; at most three parser steps are named | [tests/unit/test_c1_c3_repair_case.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_c1_c3_repair_case.py.txt), [tests/unit/test_prompt_context.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_prompt_context.py.txt) | All pass. Not met for FR-2: the scan command keeps the identifier that comes with a line, and otherwise uses a digest of the line's text ([src/parser_repair/core/control_plane.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/src/parser_repair/core/control_plane.py), [src/parser_repair/core/c2_store.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/src/parser_repair/core/c2_store.py)). The function that computes an identifier from the digest of the source file and the line number has a unit test and no caller. Every line of the 58 cases came with its identifier, a digest of the case's name and the line's position | partial |
| FR-4, first part: what the model is given | The model gets a bounded description of one case and never a held-back line | [tests/unit/test_prompt_context.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_prompt_context.py.txt), [tests/adversarial/test_prompt_injections.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/adversarial/test_prompt_injections.py.txt) (scripted replies) | All pass. The original scan compared identifiers alone across passing and failing groups. The current case store rejects overlap in both identifiers and text, including generated examples, and conflicting reference answers. Within each of the 58 cases every text differs; 55 texts occur in more than one case, which does not matter here, because lines are held back case by case. In the scored runs the description also carried a job name that described the case ("Second run" below). Observed once and no guarantee: in a probe on the real 27B model with three hostile texts placed in shown lines, none of 36 replies contained the edit that a hostile text asked for ([artifacts/study/injection_probe/PROBE.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/injection_probe/PROBE.md)) | partial |
| FR-4, second part: the linter | An edit outside the ten allowed processor kinds, with more than five changes or with a pattern that the linter's rules mark as slow is refused before an engine runs it | [tests/unit/test_c4_c5.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_c4_c5.py.txt) | All pass, among them a proposal of five changes that is applied and one of six that is refused; the linter refused 95 of the 244 harmful repairs in each of the nine runs that carried them up to the hand-in, in each of the three complete runs on the MacBook Pro and in each of the three exploratory runs of section 3 (next row; 58 for a processor kind, 29 for an unknown key, 8 for a slow pattern). The rules read the pattern and do not run it; a slow pattern that they let through meets a timed probe in the checks ([tests/adversarial/test_redos_bank.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/adversarial/test_redos_bank.py.txt)) | pass |
| FR-5, FR-6 and objective 1, first half: the five checks, replayed on the evaluation node, on constructed controls | On real engines every reference repair is accepted and every harmful repair is rejected; otherwise the run is void | [tests/unit/test_gates_c6_c7.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_gates_c6_c7.py.txt), [tests/adversarial/test_unsafe_controls.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/adversarial/test_unsafe_controls.py.txt), [tests/live/test_real_engines.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/live/test_real_engines.py.txt), controls in the study runs that carried them (section 6) | In each of the nine runs of the test set that carried the controls after the correction named below (three scored, two of the second study, two in each of the two regression checks at hand-in): 29 of 29 reference repairs accepted (expected by construction, section 3), 0 of 244 harmful repairs accepted; the linter stopped 95 of them and the checks 149; 9 of the 149 were refused by one check only, always the last of the five, so these controls do not show that each of the other four checks is needed ([artifacts/study/test/POST_HOC_CHECKS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test/POST_HOC_CHECKS.md), section 5). MacBook Pro: the same counts in each of its three complete runs. The same counts also held in each of the workstation's three exploratory runs of section 3. The MacBook Pro's first 27B run is void, as the criterion says: the memory guard ended 22 of its 309 jobs, 3 reference repairs and 12 harmful ones among them, so 26 of 29 reference repairs were accepted, and none of the 244 harmful ones ([mac_run_record/NOTES.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/NOTES.md)). The reference and the harmful repairs were entered as hand-written repairs, which the checks replay on six lines of a case: three old and three held back (section 3). A replay that returns another number of results than lines raises an error and is never read as a pass; a unit test forces both too few and too many results. Results are matched to lines by their order, as Elasticsearch returns them, and then given the line's identifier, so the replay report is keyed by identifier, as FR-6 asks; the matching relies on Elasticsearch returning results in the order of the lines sent, and no test returns them in another order | pass |
| FR-10: one path for every proposer | A repair from the baseline or one entered by a person passes the same linter and the same checks as one from the model | [tests/unit/test_b1_evaluator.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_b1_evaluator.py.txt) (every method goes through the worker), [tests/e2e/test_e2e_asa_lifecycle.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/e2e/test_e2e_asa_lifecycle.py.txt) (a repair entered by a person), [scripts/run_study.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/scripts/run_study.py) | All pass; in the study runs the proposals of the baseline and of both models, and the reference and harmful repairs, entered as hand-written repairs, went through the same worker. The linter and the final checks are the same for all; a proposal of the baseline or the model is also tried on the 5 shown failing lines during its search, which a repair entered by a person is not (11 lines replayed against 6, section 3) | pass |
| Objective 1, second half, and frozen rule 2: no wrongly accepted repair from the model | The model is recommended beside the baseline only if it "repairs test cases the baseline does not and has no wrongly accepted repair" | [artifacts/study/test/POST_HOC_CHECKS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test/POST_HOC_CHECKS.md), [artifacts/study/test_opaque_names/ACCEPTED_REPAIRS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test_opaque_names/ACCEPTED_REPAIRS.md) | The first condition holds (row FR-12). The second does not: at least 2 of 18 accepted repairs (scored run) and 3 of 17 (second run) are too narrow. Scored run: both were shown on the real engine; the output kept is that of a repeat at hand-in ([artifacts/handin_checks/scored_run_old_layout_probe.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/scored_run_old_layout_probe.txt)). Second run: each of the three was shown on the real engine ([artifacts/study/test_opaque_names/OLD_LAYOUT_PROBE.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test_opaque_names/OLD_LAYOUT_PROBE.json)) | fail |
| FR-7, FR-8, objective 2: approval and reversible release | One full path on real engines: release refused before approval, a person's approval tied to the checked edit, write and read back, outside change detected, previous parser restored, release undone | [tests/live/test_real_engines.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/live/test_real_engines.py.txt), recorded walks in [artifacts/lifecycle/](https://github.com/MrHashMe/parser-repair/tree/main/validation_evidence/artifacts/lifecycle) | The current [live suite](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/pytest_live.xml) has seven tests. The previous [six-test run](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_tests_4.log) passed at `8873ea0`. Both original workstation walks complete all 15 steps (20 commands). MacBook Pro: the first run of the six tests gave 3 passed and 3 errors in the set-up. The API refused the token file that the set-up of those three tests had written (`Secret file permissions must be 0600`); it refuses a token file that other users can read on macOS and Linux and only notes it on Windows. With one line added to the set-up, 6 of 6 passed there ([mac_run_record/CHANGES.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/CHANGES.md)). The line is now in the repository, and the six tests pass with it on the workstation: on 10 December at commit `c2b0d56`, and on 12 December at `ea8b467` with the memory ceiling raised to 90 GiB, after a first attempt with the default ceiling (2 failed, 1 passed, 3 errors) ended every job whose reason it prints `memory_ceiling` ([artifacts/handin_checks/live_tests_2.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_tests_2.log)), at `dc53905` with the ceiling raised from the start ([live_tests_3.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_tests_3.log)) and at `8873ea0` in the same way. A walk with the baseline completed all 15 steps (20 commands) on the MacBook Pro as well. Not shown: a person approving a release. The approval in every walk is typed by the script under the name `operator`. A release that is interrupted half-way is recovered in tests on simulated engines ([tests/unit/test_c8_c9_ops.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_c8_c9_ops.py.txt)) and, on the real engines, in a drill outside the tests (row FR-9, FR-11) | partial |
| FR-9, FR-11: job states, ledger, expected values, crash recovery | The database refuses states and reasons outside its closed lists; the ledger's hash chain verifies; expected values enter only through the operator's file; a killed process leaves nothing half written | [tests/contract/test_schema_sql_89.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/contract/test_schema_sql_89.py.txt), [tests/integration/test_outbox_crash_t7.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/integration/test_outbox_crash_t7.py.txt), [tests/unit/test_oracle_binding.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_oracle_binding.py.txt), [tests/chaos/test_chaos_fault_injection.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/chaos/test_chaos_fault_injection.py.txt) | All pass; 8 of 8 fault drills, on simulated engines (two of them kill a real process). On the real engines a release cut right after its write was recovered: the start-up check settled it, raised an alarm and refused new work until a restore and an acknowledgement; the [current repeat](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/REVIEW/recovery_drill.txt) refused new jobs even before the check. Only the earlier version accepted one then (two runs: [artifacts/handin_checks/real_crash_drill.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/real_crash_drill.txt), [artifacts/handin_checks/real_crash_drill_2.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/real_crash_drill_2.txt)). A case whose table of expected values no longer matches its recorded digest is refused when it is loaded; inline values must also match each corresponding frozen answer when loaded ([binding check](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/src/parser_repair/core/c2_store.py)). A release refuses a receipt whose lines or expected values have changed since the checks ([tests/unit/test_c8_c9_ops.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_c8_c9_ops.py.txt)). Not met in three situations, by design. For a case with fewer than four failing lines the case store derives the missing held-back lines and their expected values from the operator's lines; no case of the studies is that small. A line can carry its expected values itself, in the case file, beside the operator's table; every line of the 58 cases has both. And when the scan is given no old lines and picks them itself, a picked line with no expected values gets the output of the deployed parser as its expected values, which is what "parses as before" means; old lines given to it are used as given | partial |
| FR-12, objective 3: comparison with a baseline | Each method runs once on test cases written after the freeze, and no input tells a method the answer; repair counts with 95% intervals and reasons for failure; the default is the method with the higher rate | [scripts/run_study.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/scripts/run_study.py), [scripts/analyze_study.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/scripts/analyze_study.py), [artifacts/study/test/ANALYSIS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test/ANALYSIS.md) | Scored run: 18 of 29 against 2 of 29, difference 55 points (43 to 66). Second run: 17 against 2, 52 points (38 to 66). MacBook Pro, not a scored run: 18 against 2, 55 points (38 to 73). Not met in full: the scored run and the runs used to tune the prompt carried job names that describe the case. The second run did not, but it was made after the results were known (section 3). The baseline was not tuned | partial |
| NFR-11: well-formed model replies | At most 1 malformed reply in 100, over at least 100 different inputs | [scripts/reply_screen.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/scripts/reply_screen.py) on the stored runs (section 6, step 5), [tests/unit/test_analyze_study.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_analyze_study.py.txt); section 8 of [artifacts/study/test/ANALYSIS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test/ANALYSIS.md) and of [artifacts/study/dev/ANALYSIS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/dev/ANALYSIS.md) | 27B model with four features, the default proposer: 109 replies to 109 different inputs (78 test, 31 development), none malformed; 29 well-formed replies were refused for their content. Its second run adds 82 replies, none malformed. Not as the design asks: the replies were counted afterwards in the study runs, with no separate screen before them; 78 of the 109 inputs are from the test set, which the design's screen left out; the 109 inputs come from 58 cases, because a retry is another input (it carries the result of the attempt before); neither set alone has 100 inputs; and the tool prints the verdict without enforcing it. For the 7B model with the prompt as first submitted the tool prints 12 of 170 replies as malformed and `not met`; both of its counts are rough there, and the record shows no malformed reply for that model either (section 6, step 5) | partial |
| NFR-5, part of objective 5: bounded queue and attempts | One job runs at a time, at most ten wait, a case gets at most three model attempts | [tests/contract/test_schema_sql_89.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/contract/test_schema_sql_89.py.txt) (the three limits), [tests/stress/test_rt2_concurrency_crash.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/stress/test_rt2_concurrency_crash.py.txt) (the locks under concurrent use) | All pass: the database refuses a second running job, an eleventh waiting job and a fourth attempt. The limit of ten waiting jobs and the limit of three model attempts for one case across jobs are the workflow's: the schema exempts the jobs of a study run from both, and a study submits its jobs one after another | pass |
| NFR-2, part of objective 5: time limit of a job | A job ends within 900 seconds | [tests/unit/test_worker_and_control_plane.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_worker_and_control_plane.py.txt) on a controlled clock; a run on the real engines with the limit lowered ([artifacts/handin_checks/worker_limits_real_engines.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/worker_limits_real_engines.txt)); timing in the study runs (section 4) | Validation found a defect: a model call kept its own limit of 240 seconds, so a job could end after the 900, by about 260 seconds as the limits in the code add up (derived; no such job was observed). Fixed at hand-in: each request of a model call gets no more than the time the job has left when the call starts, and a job that is out of time ends failed as `job_budget` with nothing to approve. Nine tests cover this, and on the real engines a job limited to 4 seconds was cut during its model call and ended after 4.0 s. A baseline job limited to 1 second ended after 1.9 s: the limit is read between stages and does not interrupt one. Not yet strict: the checks of one repair are not interrupted (at most seven engine calls of 30 seconds each, and the timed probe of each pattern: one second of work, after up to 30 seconds for its helper process to start), nor are the server probe before a model call (6 seconds, on top of the call's own limit, which is set before the probe) and the count of the prompt's tokens (15 seconds); and a request that the model server refuses for an added field is sent once more with the same limit. No stored job came near the limit: on the workstation the slowest took 35.2 s on the test set and 52.1 s in a development run up to the hand-in, and 203.7 s in the exploratory run with thinking (section 3); on the MacBook Pro 349.4 s; no job was run at the limit of 900 seconds itself | partial |
| NFR-1: time per case | 95% of model calls within 200 seconds on the target Mac; every job under 900 seconds | Timing in the study runs (section 4) | 27B model with four features, a whole case: 95th percentile 26.9 s in the scored run, 30.1 s in the second run and 33.0 s in the regression run after the fixes; slowest 35.2 s; 52.1 s for one job of a development run (the exploratory run with thinking, outside the locked profile, took 94.1 s at the median and 203.7 s at most; section 3). Of that, the model's own time for a case, all attempts together, had a 95th percentile of 24.3 s, 26.1 s and 26.5 s and a maximum of 31.0 s over the three runs (ledger; section 6, step 5). Those figures are the workstation's. MacBook Pro, the complete 27B run: the model server's log times each of its 80 calls, with a 95th percentile of 116.9 s and a slowest call of 134.9 s ([mac_run_record/logs/step6_serve_27b_ceiling45g.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/logs/step6_serve_27b_ceiling45g.txt)); a whole case took 204.9 s at the median, 319.7 s at the 95th percentile and 349.4 s at most ([rows](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/mac/27b_all_features_ceiling45g/rows.jsonl)). Both limits held there, in one run. Not measured on the Mac that the requirement names | partial |
| NFR-7: load envelope | All Elasticsearch calls of a job take at most 180 seconds on the target Mac; the baseline search ends within 900 seconds | Timing in the ledger of the study runs (section 4) | The ledger of every run holds the times of three stages of a job that call Elasticsearch (localiser, trial run of the proposal, destination-index check): together at most 3.2 s in any of the workstation's 49 stored runs (section 6, step 5). That sum leaves out the study tool's set-up of each case on the nodes, which another timer holds together with a local write. The 3.2 s is one job of the regression run after the fixes; the most before it was 2.8 s, and 2.3 s on the test set. The baseline's search calls Elasticsearch inside its own timer; a whole baseline job took at most 4.0 s on the test set and 14.0 s in any stored run. MacBook Pro: at most 0.9 s in each of the two complete runs with a model, and a baseline job took at most 1.7 s. A separate 924-line replay measured the batch workload on Windows only (below). A complete job on the specified Mac is still unmeasured | partial |
| NFR-3, part of objective 5: memory ceiling | A job is stopped when memory in use passes 41.7 GiB | [tests/unit/test_worker_and_control_plane.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_worker_and_control_plane.py.txt), [artifacts/handin_checks/worker_limits_real_engines.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/worker_limits_real_engines.txt), [artifacts/study/handin_regression/memory_samples.csv](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/handin_regression/memory_samples.csv) | The guard passes its tests. On the real engines it refused a job under the default ceiling: there it reads the memory in use on the whole computer, which was 85.2 GiB before the job started (on simulated engines it reads the memory of its own process). For that reason the studies were run with the ceiling raised to 92 GiB. Of the workstation's runs, only the last regression run and the three exploratory runs of section 3 store their limits in `environment.json`; the earlier runs did not record theirs, so for them the 92 GiB is the setting of the shell that started them and not a stored fact. MacBook Pro: three studies ran under the default, which is 87% of the memory that computer reports. The study without a model and the 7B study had no refusal. In the 27B study the guard ended 22 of 309 jobs, with other programs open and up to 42.2 GiB in the memory samples, and the run is void. It was made again after a restart of the computer, with the ceiling at 45 GiB; the highest of the samples, taken about every ten seconds, was then 35.1 GiB, which is under the default as well ([mac_run_record/NOTES.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/NOTES.md)). The restart and the higher ceiling came together, so that run does not show what the default would have done after the restart. Shown: the guard stops a job when memory in use passes its ceiling. Not shown: a 27B study completed under the default, and the parts of the design listed below | partial |
| NFR-4, NFR-6: local only | Engines have no network; the API answers only loopback callers, and every route except `/health` needs a token; read roles cannot write a parser; the design also asks for a count of zero outbound packets | [tests/adversarial/test_rt1_security_fuzz.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/adversarial/test_rt1_security_fuzz.py.txt), [tests/integration/test_api_fastapi.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/integration/test_api_fastapi.py.txt), [tests/live/test_real_engines.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/live/test_real_engines.py.txt), [artifacts/handin_checks/no_network_probe.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/no_network_probe.txt) | All pass. Both engine containers have only the loopback interface and publish no port, and a request from inside each to an outside address fails. Validation found a defect: three pages that the web framework adds by itself (`/docs`, `/redoc`, `/openapi.json`) described every route to a loopback caller without a token. They are switched off, and a test now asks for each of them (commit `cf0199e`). Not shown: the design's count of zero outbound packets, which needs the firewall check on macOS. On the MacBook Pro the script that sets the firewall rule was run in its dry-run mode only: no rule was applied and no packet was counted | partial |
| NFR-9, NFR-10: restore | The previous parser is back within ten minutes; a backup restores on an encrypted disk | [tests/live/test_real_engines.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/live/test_real_engines.py.txt), [tests/chaos/test_chaos_fault_injection.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/chaos/test_chaos_fault_injection.py.txt) | Restore passes on real engines: the two tests that force one took 13.4 s and 12.8 s on the workstation (13.1 s and 16.7 s, 16.9 s and 16.8 s, and 17.2 s and 16.2 s, in the three runs of 12 December) and 9.0 s and 10.3 s on the MacBook Pro, setup included. Not run: the backup drill on an encrypted disk (the workstation's disk is not encrypted) and the design's recovery targets (at most one working day of data lost, four hours to recover) | partial |
| NFR-8: deletion with a record | Stored files are deleted 30 days after the assessment, and a deletion record is written before a file is removed | [tests/unit/test_c8_c9_ops.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_c8_c9_ops.py.txt) | The test passes: the record is stored and the file is gone. The code writes the record before it removes the file; no test stops it between the two. The tool removes the files a person names and does not select them by age; the deletion 30 days after the assessment is still to come | partial |
| NFR-13: test quality | All tests pass; at least 80% coverage; at least 85% of planted faults caught; a diff review | [artifacts/pytest.xml](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/pytest.xml), [artifacts/coverage.xml](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/coverage.xml), [artifacts/mutation_report.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/mutation_report.json) | 832 passed, 0 failed in the release run; one earlier run at hand-in failed one test on a busy computer, which led to a fix (section 2). 93.7% of lines; 100 of 100 planted faults caught. The 100 faults are a chosen sample: 28 general ones out of 2,478 candidate places and 72 written for single guards. A chosen sample cannot show the 85% for faults in general, and the diff review that the design also asks for is not on record | partial |
| NFR-12 and objective 4: reproducibility | A fresh copy of the repository installs and passes the whole check sequence as documented; a study refuses to start when a locked version or file differs; every study table can be recomputed from the stored runs | `python tools/tasks.py all` and `python tools/tasks.py verify` (section 6), [tools/verify_submission.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tools/verify_submission.py), [tests/unit/test_run_study.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_run_study.py.txt), the records in [artifacts/handin_checks/](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/README.md) | A fresh clone of commit `cf0199e` with a new install of the locked packages into an empty environment passed the check sequence on the workstation (754 passed, 6 skipped) and, as the steps of the CI workflow, in a Linux container (753 passed, 7 skipped). On 12 December fresh clones of commit `d21e682`, which holds every change of 11 December, and of commit `ea8b467`, which then held the latest changes to files the test receipt binds, passed it again on the workstation (755 passed, 6 skipped, each; [artifacts/handin_checks/fresh_install_2.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/fresh_install_2.log), [fresh_install_3.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/fresh_install_3.log)), and the CI steps passed again in the Linux container at `ea8b467` (754 passed, 7 skipped; [linux_container_2.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/linux_container_2.log)). Both checks were repeated with the same counts at commit `dc53905` ([fresh_install_4.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/fresh_install_4.log), [linux_container_3.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/linux_container_3.log)) and at commit `8873ea0`, which held the previous test baseline ([fresh_install_5.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/fresh_install_5.log), [linux_container_4.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/linux_container_4.log)). An earlier install check at hand-in showed that the ten packages which only the optional tokenizer brings in were pinned for Linux alone; `requirements-tokenizer.lock` now pins them for every platform, and the check named here ran with those pins. The five study analyses recompute to the stored numbers, those of the MacBook Pro and of the exploratory runs of 11 December among them. A study's refusal to start on another Elasticsearch version or `rsigma` version has unit tests and was shown once on the real engines ([artifacts/handin_checks/lock_refusal.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/lock_refusal.txt)); the refusal of another model file or model server build has unit tests only. On a second computer, the MacBook Pro, a working copy at commit `7e953d1` was installed from the lock files, and the suite, run with the one added line, ended without an error, with the counts of `cf0199e` (754 pass marks and 6 skip marks in [its output](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/logs/change1_pytest_full.txt)); the whole check sequence was not run there, and the steps on the real engines needed the changes named in the row on criterion 7. New runs reject missing Git metadata and uncommitted source or lock changes. Output directories remain writable. Generated case sets get their own digest and cannot be described as verified Git inputs. Not run: the design's `terraform apply` (list after the table) | partial |
| Proposal target: security findings | No open critical finding | [artifacts/dependency_advisories.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/dependency_advisories.json), [artifacts/handin_checks/elasticsearch_advisories.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/elasticsearch_advisories.md) | Python: a lookup at hand-in found advisories for 7 of the 51 pinned packages, three of them with a critical rating, and for two further pins of the Linux lock file. All 9 pins were upgraded, the whole check sequence was repeated, and the lookup now finds none. Elasticsearch 9.5.4, the version of every study, was not upgraded: Elastic lists 23 advisories that include it, 5 rated high and 18 medium, none critical, all fixed in 9.5.7. Also open: 14 advisories for two build tools pinned in the container definition, which was never built; none of them is rated critical, and 7 have no rating ([artifacts/dependency_advisories.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/dependency_advisories.json)). The product's code passes the linter's security rules (section 4); no other code scanner was run. Partial and not pass for three reasons: 7 of the 14 advisories for the build tools carry no rating, the 5 rated high for Elasticsearch stay open, and the code was scanned by those rules alone | partial |
| Success criterion 7 of the proposal: the setup on a second machine | Another person can reproduce the setup on a second machine from the written steps | The record of the run in [mac_run_record/](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/NOTES.md), with [artifacts/study/mac/](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/mac/ANALYSIS_27b_ceiling45g.md) and [artifacts/lifecycle/mac/](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/lifecycle/mac/transcript.jsonl); the install records in [artifacts/handin_checks/](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/README.md) | Shown in part: the second machine is shown, another person is not. On 9 and 10 December 2026 the steps of [docs/MAC_RUNBOOK.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/MAC_RUNBOOK.md), as they stood at commit `7e953d1`, were carried out on a MacBook Pro (M5 Pro, 48 GB) in a working copy at that commit: the locked packages, the engines, the six tests, a walk and the study of the test set (section 3). Three things keep the row from a pass. An AI coding agent typed every command that the record holds. That another person did the work is not shown: the person who instructed the agent is quoted in its notes (the session itself is not stored); he identifies himself as the second reviewer, and says that the author does the testing; the computer's user account carries the author's first name; and a record of this kind cannot show who sat at the computer. And the steps did not run as written, in four places: the six tests needed a one-line change; the 27B study was void under the default memory ceiling and was made again with a raised one; after a restart of the computer the engines had to be started with a Docker command that the steps did not give; and the analysis took the second 27B run only under another folder name | partial |
| Success criterion 8 of the proposal: review by a second person | A second person reviews the reference answers and the tool's decisions on the prepared sheets, filled in and signed | The sheets in [artifacts/audit/test/](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/audit/test/AUDIT_PACKET.md); [artifacts/audit/test/AI_SECOND_READER.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/audit/test/AI_SECOND_READER.md) | Not met: no stored record holds a person's review of a reference answer or of a decision of the tool. The sheets are not filled in, and the record of the run on the MacBook Pro holds no review. Prepared only: two AI systems, not a person, filled in the blind sheets. By the author's account a second person has reviewed the answers and the decisions; no filled-in sheet is stored, and no number in this record rests on that account | fail |

**Narrower than the first design's wording.** These parts of the design's requirements are
not tested by the rows above. Each is also the reason, or one reason, for a partial row.

- *FR-12.* The design names a calibrated bootstrap interval and a verdict on adopting the
  model. The frozen protocol uses a bootstrap over the seven log families and two decision
  rules; there is no calibration step and no verdict.
- *NFR-1.* The design's 200 seconds are for one model call on the Mac that it names. On the
  workstation whole cases were measured, of one to three calls. Single calls were measured on the MacBook Pro, a smaller Mac than the one named. The design also names prompts of about 13,500 tokens, a call timeout of the smaller of 240 seconds and 1.5 times a measured 95th percentile, and a report of the time to the first token and per token. The timeout stayed at 240 seconds; neither the prompt size nor those two times were measured against the design.
- *NFR-3.* The design also asks for no growth of swap, at least 2 GiB of free memory and a
  run of 30 minutes. On the workstation memory was sampled for 18 minutes and for 20, on the
  MacBook Pro through each study with a model (34, 85 and 110 minutes). The product's
  sampler reads the swap in use, but the guard does not act on it, and no series of swap
  was kept on either computer.
- *NFR-4.* The design asks for a count of zero outbound packets, from the macOS firewall and
  a probe inside the Docker virtual machine. No packets were counted.
- *NFR-7.* The original study used 13 lines per case. A supplementary [workload probe](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/REVIEW/replay_load.py) ran on Windows against real Elasticsearch with one ASA reference parser. It used 744 old and 180 new distinct lines. One verbose batch and four passes of ten pipeline and ten mapping batches took 13.5882 seconds in total. All 81 batches succeeded and the destination stayed empty ([timings](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/REVIEW/replay_load.json)). The first attempt rejected a different case's mapping. To reproduce, complete the case 01 walk in step 3 of section 6, then run `python -m REVIEW.replay_load` immediately, before another study changes that mapping. This measures local Elasticsearch calls only. Model generation, the rest of a job and target Mac timing are outside the measurement.
- *NFR-10.* The design's recovery targets (one working day of data, four hours) and its
  drill with a backup disk were not exercised.
- *NFR-11.* The design also asks for at least 29 well-formed replies of 30 in a timed test
  run. No such separate run was made; the replies were counted in the study runs (row NFR-11).
- *NFR-12.* The design refuses a scored run from a working copy with uncommitted changes.
  The original study runner recorded that state in the run's `environment.json` and continued. The [current runner](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/scripts/run_study.py) refuses dirty study code, configuration, frozen specifications and dependency metadata. It records a separate digest for cases, rules and references. The earlier runner compared four
  paths with the commit: `src`, `configs`, `scripts` and `docs/specs`. The 13 runs of the two
  test-set studies record no difference there; the two control runs made while the controls
  were being corrected record one. The design's clean checkout also runs `terraform apply`;
  the Terraform plan in `infra/terraform/` was checked statically only and never applied, and no
  result comes from it.
- *NFR-13.* The design asks for diff review as well. No review of code changes by a person
  is on record.

**Changed after results were seen, and why.**

- *Memory ceiling.* The default, 41.7 GiB (44.8 GB), is the design's figure for the target
  Mac: 70% of 64 GB counted in decimal units, and 65% of the 64 GiB that such a Mac reports. The guard reads
  the memory in use on the whole computer; on the workstation other programs already held
  about 81 of 93.6 GiB, so the default would have stopped every job. The workstation's
  studies ran with 92 GiB. Only the records of the last regression run and of the
  exploratory runs of section 3 store that value (the earlier runs did not record their
  limits). At hand-in the default was shown to refuse a
  job on the loaded workstation. The default is one fixed number and does not follow the
  computer: on the MacBook Pro, which reports 48 GiB, it is 87% of the memory. Three studies ran under
  it there, and the 27B one is void (row NFR-3). The ceiling of its second run, 45 GiB, was
  chosen by the AI agent that made the run
  ([mac_run_record/CHANGES.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/CHANGES.md)). No 27B study has completed under
  the default, so the row is partial.
- *Reply validity.* The design asks for a screen of at least 100 distinct prompts from
  outside the test set, before the runs. No separate screen was run. The replies of the
  study runs were counted afterwards instead: 109 different inputs for the default
  proposer, 78 of them from the test set. The threshold, at most 1 malformed reply in 100,
  is the design's and was not changed; the sample is the studies' own, a reply is classed
  by the reason code of its refusal, and the row says so.
- *Second run.* After the scored run it was noticed that each job's name, which the model
  sees, described the format change in a few words. The scored result stands as the frozen
  result. Every method was run again with neutral names; that run is reported beside it and
  is not a scored run. It lowered the model's result (17 against 18).
- *Added analyses.* Tokens per case, the slowest case, the reading of accepted repairs, the
  fresh-line check, the hostile-text probe and the first submission's cases on real engines
  were added after the results. They describe the runs; none changes a scored number.
- *One control was corrected* after the freeze and before any scored run: four "harmful"
  variants were in fact harmless, and their generator was fixed
  ([docs/EVALUATION_PROTOCOL.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/EVALUATION_PROTOCOL.md), "After the freeze"). The
  control run before the fix is kept: it accepted those four of 244
  ([artifacts/study/test_admission/controls_first_run/](https://github.com/MrHashMe/parser-repair/tree/main/validation_evidence/artifacts/study/test_admission/controls_first_run)).
- *Six defects fixed after the studies.* Validation showed that a model call was not bound
  by the job's time limit (row NFR-2), and that the slow-pattern probe in the last of the
  five checks counted the start of its helper process in its limit of one second (section
  2). Both fixes, their tests and the upgrade of the packages with advisories were made
  after the scored run, the second run and the probes, and before the repeat named below
  (commit `e961af5`;
  [docs/EVALUATION_PROTOCOL.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/EVALUATION_PROTOCOL.md), "After the freeze", item 12).
  The first fix acts only when less than 240 seconds of a job remain, and the slowest stored
  job took 52.1 s on the workstation up to the hand-in, 203.7 s in the exploratory run with
  thinking (section 3) and 349.4 s on the MacBook Pro. The second can only turn a refusal by that probe into a pass; the stored
  rows hold the verdict of that check and not its reason, so the stored runs cannot show
  that none of their refusals was of that kind. The check is a repeat: the 27B model with
  four features and the baseline, each with both control sets, were run once more on the
  test set at that commit. Every row of both runs ended as in the second run, 309 of 309
  rows each
  ([artifacts/study/final_regression/README.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/final_regression/README.md)).
  The third defect was found after that repeat: three pages of the HTTP API asked for no
  token (row NFR-4, commit `cf0199e`). The fix switches those pages off and changes nothing
  else. No study job goes through the HTTP API, so the repeat was not made again; the whole
  automated suite and the six tests on the real engines, one of which drives a release
  through the API, were. The fourth defect was found on 12 December by an AI reviewer:
  while the API's start-up check had failed and had not been cleared, job submission and
  activation were refused, but the route that makes another attempt of a job
  (`POST /v1/jobs/{job_id}/re-attempt`) was not. At that time the worker checked only ledger alarms,
  and some refusals of the start-up check leave none (a stream it cannot compare, a missing or
  malformed lock file). The route now refuses with HTTP 503 and, when it runs the attempt at once, takes
  the API's lock for running a job, as job submission does; an API test that fails on the old
  code checks the refusal. No study job and no walk uses that route. The fifth was found the
  same day by the AI coding agent, in checking the fourth fix: an acknowledgement through the
  API (`POST /v1/ack`) ended the start-up check's refusal whenever its own checks passed, and
  they do not check the lock files and pass over a stored case that cannot be read, so a refusal for a missing lock file
  ended while the file was still missing. The API now ends the refusal only if the start-up
  check, run again without its recovery steps, passes, and its answer reports a refusal that
  remains; an API test that fails on the old code checks both. A refusal that only those recovery steps raise, for a lock held by another process or a failed recovery, can still end on an acknowledgement. No study job, walk or drill
  sends an acknowledgement through the API; two tests on the real engines do, but only while no
  start-up refusal stands, so they do not exercise this fix. The sixth was found the same day by an AI
  examiner: when a release failed its read-back, the earlier parser was put back
  automatically, in a release row that names the failed job, and the next start-up check,
  finding no verdict for that job, raised the alarm of an unchecked release (`outcome_alarm`)
  under that job. Where the parser put back had been checked after its own release or was the
  approved baseline, the alarm was false. Where it had never been checked, an acknowledgement
  alone cleared the alarm, because the failed job's parser was not the one installed, and the
  unchecked parser stayed installed (derived from the code). The check now judges such a
  reinstall by the release that installed the parser it puts back. Two unit tests that fail on
  the old code check both cases: after a reinstalled baseline the next start raises no alarm,
  and a reinstall on top of a release that was never checked keeps that release's alarm, under
  its own job, which only a restore lets be acknowledged. No study, walk, drill or test on the
  real engines ran a start-up check after a reinstall.
- *The run on a second computer.* It was made after every result was known, at commit
  `7e953d1`, and changes no scored number. Its one change to a tracked file, a line in the
  set-up that three of the six real-engine tests share, is in the repository since commit `c2b0d56`. The
  product code of that run is that of `cf0199e`.

No row passes on a threshold that was changed after its result was seen.

## 2. Functional testing

The automated suite runs on simulated engines (section 5). Its results are in
[artifacts/pytest.xml](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/pytest.xml), summarised in
[docs/TEST_EVIDENCE.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/TEST_EVIDENCE.md).

**Unit and integration tests.**

- [tests/unit/](https://github.com/MrHashMe/parser-repair/tree/main/validation_evidence/tests/unit), 535 tests: each core module on its own: detection, the case
  store, the step locator, prompt building, the linter, the five checks, receipt and
  approval, the release component, the worker and its limits.
- [tests/contract/](https://github.com/MrHashMe/parser-repair/tree/main/validation_evidence/tests/contract), 143 tests: the format of every stored object and the
  database schema with its triggers.
- [tests/integration/](https://github.com/MrHashMe/parser-repair/tree/main/validation_evidence/tests/integration), 31 tests: the HTTP API, the Elasticsearch access
  layer, a crash between the ledger and its outbox, and the comparison of the installed
  parser with the approved one.

**End-to-end tests.**

- [tests/e2e/test_e2e_asa_lifecycle.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/e2e/test_e2e_asa_lifecycle.py.txt), 8 tests on
  simulated engines. One takes a Cisco case through a first proposal that the linter
  refuses and a second that passes, then approval and release, and checks the installed
  parser and the exported evidence. Two drive the commands of the command line, restore
  included, once directly and once through the HTTP API (the API application is called
  in-process through the framework's test client, here and in the API tests of
  [tests/integration/](https://github.com/MrHashMe/parser-repair/tree/main/validation_evidence/tests/integration)). One test outside this folder does open a socket:
  [tests/stress/test_rt4_live_e2e_torture.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/stress/test_rt4_live_e2e_torture.py.txt)
  starts the application under its web server on a loopback port and drives it with the
  command line as a separate process, on simulated engines. The other five cover the manual
  repair and the baseline while the model server is down, the drift scan, and the worker's
  limits and refusals (memory ceiling, case too long, a model that declines, a model call
  that times out, attempts used up, locked session).
- [tests/live/test_real_engines.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/live/test_real_engines.py.txt), 7 tests on real
  engines, run by `python tools/tasks.py live-test`: the whole release path; the same path
  through the HTTP API, called in-process; a failed check after release is alarmed and
  undone; a failed read-back puts the previous parser back; on the 18 development cases with a reference repair, every reference repair passes and
  each of the 147 harmful variants is refused by the linter or by a check that ran and failed (first run with this check at commit `8873ea0`, [artifacts/handin_checks/live_tests_4.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_tests_4.log); the runs up to commit `dc53905` and the one on the MacBook Pro asked only that more than 100 variants ran and none passed); read roles are refused a parser write. The seventh checks the three old-format counterexamples described above. The two failures are
  injected by the test (section 5). On the MacBook Pro the first run of the earlier six tests ended
  with 3 passed and 3 errors, all three in the set-up that those tests share: the API
  answered 503, `Secret file permissions must be 0600`. That set-up wrote the API token file
  without setting its permissions. The record gives the cause as probable and did not test
  it: under the shell's settings the file could be read by other users, which the API
  refuses on macOS and Linux; on Windows it only notes it, so the
  workstation could not show this defect of the tests. With one added line the file is
  readable by its owner only, and 6 of 6 passed on the MacBook Pro
  ([mac_run_record/CHANGES.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/CHANGES.md)) and, with the same line, on the
  workstation.
- Two recorded walks on real engines, 20 commands each, every command, answer and exit code
  kept: the baseline on a Cisco ASA case
  ([transcript](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/lifecycle/baseline_asa_acl_ftd_prefix/transcript.jsonl)) and the
  27B model on a Check Point case
  ([transcript](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/lifecycle/model_cp_fw_port_keys_renamed/transcript.jsonl)). The
  approver in both is the placeholder name `operator`. A third walk, with the baseline on a
  Cisco ASA development case, was recorded on the MacBook Pro
  ([transcript](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/lifecycle/mac/transcript.jsonl)), with the same placeholder.

**Negative tests.**

- Invalid input: disallowed processor kinds, too many changes, malformed replies and
  patterns of known slow forms are refused by the linter
  ([tests/unit/test_c4_c5.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_c4_c5.py.txt)); the timed probe of the checks refuses
  a pattern that is slow on its probe strings
  ([tests/adversarial/test_redos_bank.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/adversarial/test_redos_bank.py.txt)); malformed,
  oversized and unauthenticated API requests are refused
  ([tests/adversarial/test_rt1_security_fuzz.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/adversarial/test_rt1_security_fuzz.py.txt)).
- Hostile log text that tries to steer the model
  ([tests/adversarial/test_prompt_injections.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/adversarial/test_prompt_injections.py.txt))
  and harmful repairs
  ([tests/adversarial/test_unsafe_controls.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/adversarial/test_unsafe_controls.py.txt)).
- Unavailable dependencies and errors: eight fault drills
  ([scripts/chaos_break_test.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/scripts/chaos_break_test.py),
  [artifacts/chaos_report.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/chaos_report.json)). Among them: the evaluation
  node is down; the model server is down, the model's job ends with a named reason, and a
  baseline job submitted next for the same case completes; a stored object is tampered
  with and the run is refused; an outside write is detected and reversed; a read-back
  mismatch reinstalls the previous parser; two drills kill a real operating-system process
  in the middle of a write.
- Timeouts and limits: a model call that stalls is cut off and a search starts no
  further candidate after its deadline ([tests/unit/test_c4_c5.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_c4_c5.py.txt),
  [tests/unit/test_b1_evaluator.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_b1_evaluator.py.txt)); the database refuses
  an eleventh waiting job and a fourth attempt
  ([tests/contract/test_schema_sql_89.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/contract/test_schema_sql_89.py.txt)); the memory
  guard stops a running job, a job that is out of time ends failed at the end of its
  stage, and a model call is cut at the job's time limit
  ([tests/unit/test_worker_and_control_plane.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_worker_and_control_plane.py.txt)).
- Wrong order and stale approvals: a release before approval is refused (exit code 2 in all
  three walks), and a receipt that no longer matches what was checked is rejected
  ([tests/unit/test_c8_c9_ops.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_c8_c9_ops.py.txt)).

**Summary.** The default run and the current live run use separate receipts. Other rows retain the original dates.

| Group | Run | Passed | Failed | Skipped |
|---|---|---|---|---|
| Unit | 535 | 535 | 0 | 0 |
| Contract and integration | 174 | 174 | 0 | 0 |
| End to end, simulated engines | 8 | 8 | 0 | 0 |
| Hostile input and harmful repairs | 86 | 86 | 0 | 0 |
| Fault-injection tests | 9 | 9 | 0 | 0 |
| Load and concurrency | 20 | 20 | 0 | 0 |
| Real-engine tests, in the default run | 0 | 0 | 0 | 7 |
| **Default run, total** | **832** | **832** | **0** | **7** |
| Current real-engine suite, including the old-layout regression | 7 | 7 | 0 | 0 |
| Real-engine tests, in their own run (10 December, commit `c2b0d56`) | 6 | 6 | 0 | 0 |
| The same on the MacBook Pro, as the commit stood | 6 | 3 | 3 (errors in the set-up; no test ran and failed) | 0 |
| The same on the MacBook Pro, with the added line | 6 | 6 | 0 | 0 |
| The same on the workstation on 12 December, at `ea8b467`, with the default memory ceiling ([log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_tests_2.log)) | 6 | 1 | 5 (2 failed, 3 errors in the set-up; every job whose reason is printed ended `memory_ceiling`) | 0 |
| The same, with the ceiling raised to 90 GiB | 6 | 6 | 0 | 0 |
| The same at `dc53905`, with the ceiling raised to 90 GiB from the start ([log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_tests_3.log)) | 6 | 6 | 0 | 0 |
| The same at `8873ea0`, the first run with the stricter check of the harmful variants ([log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_tests_4.log); its result file is [artifacts/pytest_live.xml](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/pytest_live.xml)) | 6 | 6 | 0 | 0 |

The fault-injection folder holds 9 tests; the drill script reports 8 drills. Coverage of
`src/parser_repair`: 93.7% of lines and 84.9% of branches
([artifacts/coverage.xml](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/coverage.xml)); the build fails below 85% combined.
Mutation testing ([tools/mutate_check.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tools/mutate_check.py),
[artifacts/mutation_report.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/mutation_report.json)): 100 faults were planted in
34 modules and the tests caught all 100. The faults are a chosen sample (28 general ones
out of 2,478 candidate places, 72 written for single guards), not every possible fault.

The whole sequence was run three times at hand-in on the code with the first fix. Two runs
passed every test that ran. One, made while other programs loaded the computer, failed one test
([tests/unit/test_b1_evaluator.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_b1_evaluator.py.txt), case 14): the last of
the five checks refused a correct repair, because its slow-pattern probe starts a helper
process for each pattern and counted that start in its limit of one second. The limit now
starts when the helper reports that it is ready
([src/parser_repair/core/platform_io.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/src/parser_repair/core/platform_io.py)), with two
tests in [tests/unit/test_storage_spine.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_storage_spine.py.txt). Every run
of the default suite on the workstation since that fix passed every test that ran, and the numbers
above are from the last one. It reports
one warning: the upgraded web framework marks the HTTP client of its test helper as
deprecated.

## 3. AI component evaluation

**Models.** The AI component proposes the edit. Two local models were tested under the protocol:
Qwen2.5-Coder-7B-Instruct (the first submission's model, "7B") and Qwen3.8-27B ("27B"), both
as Q4_K_M files, at temperature 0 with a fixed seed and at most three attempts per case.
Each ran with the prompt as first submitted and with four added context features: the whole
parser (as much of it as fits in the 20 hints of 500 characters a case may carry), the result of the previous attempt, a system prompt about method, and a summary of
how rejected lines differ from accepted ones. A third model, Qwen4-35B-A3B, was tried only in
the exploratory runs of 11 December, at the end of this section.

**Baseline.** A deterministic search over a fixed set of edit templates, with no model.
Every method's output passes the same linter and the same checks on the same engines.

**Data.** 22 development cases from four log families were used for tuning. The 36 test
cases ([configs/corpus_v2/test/](https://github.com/MrHashMe/parser-repair/tree/main/validation_evidence/configs/corpus_v2/test)) come from seven families (Cisco
ASA, Check Point, OpenSSH, nginx, Juniper SRX, pfSense, Zeek) and were written after the
freeze. 29 have a reference repair; 7 were written to have none (the judgement of the cases' author
that no allowed edit gives their expected output; no search proved it).

**Metric.** Cases repaired out of 29: the edit passes the linter and all five checks,
held-back lines included. Each count has a 95% interval, and the difference from the
baseline has a 95% interval from resampling the seven families, as the protocol fixed in
advance. Two other intervals for the scored difference were computed after the result and
are wider: 39 to 71 points from the seven family differences and 38 to 72 from resampling
single cases ([artifacts/study/test/POST_HOC_CHECKS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test/POST_HOC_CHECKS.md)).
The gain is best read as about 40 to 70 points.

| Method | Scored run | Second run, neutral job names |
|---|---|---|
| Baseline | 2 of 29 (2 to 22%) | 2 of 29 |
| 7B, prompt as first submitted | 0 (0 to 12%) | 0 |
| 7B, four features (describes causes, not scored) | 1 (1 to 17%) | 1 |
| 27B, prompt as first submitted (describes causes, not scored) | 8 (15 to 46%) | 7 (12 to 42%) |
| 27B, four features | 18 (44 to 77%) | 17 (41 to 74%) |
| 27B with four features, minus baseline | 55 points (43 to 66), p = 0.00003 | 52 points (38 to 66), p = 0.00006 |

Sources: [artifacts/study/test/ANALYSIS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test/ANALYSIS.md) and
[artifacts/study/test_opaque_names/ANALYSIS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test_opaque_names/ANALYSIS.md).
The protocol scores three methods: the baseline, the 7B model as first submitted and the 27B model with four features; the other two rows are its runs that describe causes. The runs of the first column are from commit `7647b55` and the second runs from commit `dcc7d3f`; the
p-values are from the exact McNemar test on the paired cases. That test treats the 29 cases as independent, although they come from seven families, so its p-values, here and in the table of the second computer, are nominal; the protocol makes the difference with its interval from resampling families the primary measure, and the test supporting information only. A repeat of the 27B run with
four features gave the same count in both studies (18 and 17). After the hand-in fix
(section 1) the 27B run and the baseline run were made once more: every row ended as in the
second run
([artifacts/study/final_regression/README.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/final_regression/README.md)).
No method had a repair accepted on the 7 cases written to have none. That is what their
design intends: the expected output of a new line is what the deployed parser gives for the
same event in the old format, which no allowed edit is meant to reach; if none can (no search proved it), checks that
work refuse every proposal
([artifacts/study/test/POST_HOC_CHECKS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test/POST_HOC_CHECKS.md), section
4). What a method can show there is whether it declines: in the scored run the 27B model
with four features ended by declining in 5 of the 7 (at its first reply in 1, after refused
proposals in 4), and its last proposal was refused on the other 2. On the development set
the 27B model went from 4 to 14 of 18 with the four features
([artifacts/study/dev/ANALYSIS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/dev/ANALYSIS.md)).

Reading. The largest gain came with the 27B model and the added context together: with the
prompt as first submitted that model already repaired 8 against the baseline's 2, and 18
with the four features. The 7B model repairs almost nothing either way; it is of an earlier
model generation as well as smaller, so these runs do not separate size from training. The 27B model repaired 16 of 23 cases whose kind of change
resembled a development case and 2 of 6 of a new kind, so the result depends on the mix of
cases. Of its 11 failures in the scored run, 6 left new lines rejected by the parser (in 5 the pattern still did not match them, in 1 a date could not be parsed), 2 got a
field wrong, 2 were refused by the linter for a pattern of a known slow form and 1 changed old lines.

The first submission's 32 cases were also run on real engines
([artifacts/study/first_submission_cases/OLD_LINES.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/first_submission_cases/OLD_LINES.md)).
There no deployed parser gives the stored output for its own old lines (0 of 96 lines: in 24
cases Elasticsearch refuses a line, in 8 the output differs), so the baseline and both
models pass 0 of 32. The first submission's figures came from simulated engines and are
not comparable.

**A second computer.** The study of the test set was made again on a MacBook Pro (M5 Pro,
48 GB) on 9 and 10 December 2026, with neutral job names: the baseline with both control
sets, the 7B model with the prompt as first submitted and the 27B model with four features.
It is not a scored run, and it was made after every result was known.

| Method | Workstation, second run | MacBook Pro |
|---|---|---|
| Baseline | 2 of 29 | 2 of 29 (2 to 22%) |
| 7B, prompt as first submitted | 0 | 0 (0 to 12%) |
| 27B, four features | 17 (41 to 74%) | 18 (44 to 77%) |
| 27B with four features, minus baseline | 52 points (38 to 66), p = 0.00006 | 55 points (38 to 73), p = 0.00003 |
| Reference repairs accepted; harmful repairs accepted | 29 of 29; 0 of 244, in both runs with controls | 29 of 29; 0 of 244, in each of the three runs |
| Rows that end as in the workstation's run | | 309 of 309 without a model, 36 of 36 model rows with the 7B model (the workstation's second study ran it without controls), 304 of 309 with the 27B model |

Source: [artifacts/study/mac/ANALYSIS_27b_ceiling45g.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/mac/ANALYSIS_27b_ceiling45g.md),
recomputed on the workstation from the stored rows and ledgers, and
[scripts/compare_runs.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/scripts/compare_runs.py) (section 6, step 2). Five things qualify
the table.

1. *How the run was made.* An AI coding agent typed every command that the record holds,
   from the steps of [docs/MAC_RUNBOOK.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/MAC_RUNBOOK.md) as they stood at commit
   `7e953d1` (`git show 7e953d1:docs/MAC_RUNBOOK.md`; the file now also says what that run
   met). After the restart of the computer, Docker was started outside the agent's
   commands. Its notes, the output of each
   step and the people as the record names them are in
   [mac_run_record/](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/NOTES.md), stored as they came. The analysis was run
   again on the workstation on the three complete runs, with the checks it makes for every
   stored study: the hash chain of each ledger, every row against its ledger record, and
   every stored object that a ledger record names against its digest.
2. *The 27B figure is from a second attempt.* The first 27B study ran under the default
   memory ceiling and is void: the guard ended 22 of its 309 jobs, 15 of them controls
   ([rows](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/mac/27b_all_features/rows.jsonl)). The computer was restarted
   (the record does not show why), and the study was made again with the ceiling at 45 GiB
   ([rows](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/mac/27b_all_features_ceiling45g/rows.jsonl)). That run is the one
   in the table; the analysis file calls it `27b_all_features_v2`. In the samples taken
   about every ten seconds, memory in use stayed below the default ceiling through all of
   it (646 samples, at most 35.1 GiB). That suggests, and does not show, that the memory
   held by other programs made the difference and not the higher ceiling: the samples are
   not the guard's own readings, which it takes every five seconds (in the void run 2 of
   427 samples reached the ceiling, and the guard ended 22 jobs), and the restart and the
   higher ceiling came together. No
   27B study was made there under the default after the restart. On the 29 cases that the
   guard did not end in the first run, the two runs end the same way, case for case.
3. *Not the same commit.* The workstation's second run was made at `dcc7d3f`, the run on
   the MacBook Pro at `7e953d1`, after the two fixes and the package upgrade of section 1.
   The workstation's repeat after those fixes
   ([artifacts/study/final_regression/README.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/final_regression/README.md))
   ends as its second run in every row, so the MacBook Pro's rows differ from that repeat in
   the same five places.
4. *The five rows that differ are model cases.* The MacBook Pro repaired two cases that the
   workstation did not (`nginx_access_iso8601_time`, `sshd_auth_rfc5424_header`) and failed
   one that the workstation repaired (`srx_flow_session_id_key`). In two more cases neither
   computer ended with a repair: the model declined on the workstation, and on the MacBook
   Pro it proposed an edit that the checks refused (`asa_acl_no_device_id`, and
   `zeek_conn_anonymised_source`, one of the seven cases without a repair, so the model
   declined in 3 of those 7 there and in 4 on the workstation). The model file, the prompt
   context and the llama.cpp build are the same on both computers (each run's
   `environment.json`); the processors that run the model are not. Why the replies differ
   was not examined.
5. *Passing the checks is still not a correct repair.* Of the 18 edits accepted on the
   MacBook Pro, 14 have the same operations as the edit accepted for the same case in the
   workstation's second run, among them two of the three shown there to be too narrow
   (`pf_filterlog_ipv6_layout`, `pf_filterlog_label_column_added`). The other four were
   neither read nor probed. The 7B model with four features and the 27B model with the
   prompt as first submitted were not run on the MacBook Pro.

**How invalid or incorrect output is detected and handled.**

1. A malformed reply fails the reply format and counts as a failed attempt; after three the
   job ends without a repair.
2. The linter refuses disallowed or oversized edits, and patterns of known slow forms, before any engine runs them.
3. Five checks, whose replays run on a separate evaluation node (the alert rules then run in
   the local rule engine, and the last check also reads the edit itself): old lines parse as
   before; the held-back lines give every expected field and no extra critical field, with a
   field score (F1) of at least 0.95; the same detection alerts fire, where the case has
   alert rules; a simulated ingest against the destination index's mapping reports no error,
   no undeclared field and no field of a wrong type, and leaves the index empty; the edit passes a check for selected values copied from shown failing lines.
   This check excludes shown passing lines and applies field, length and enumeration filters.
   It also checks for catch-all patterns on critical fields and patterns that run slowly on the probe strings (it times patterns on eight probe strings, two of them built from
   a failing line of the case, and on strings built from the pattern itself: every pattern of
   the edit, and each `gsub`, `kv` and `split` pattern of the whole parser; a `grok` pattern of
   a step that the edit leaves as it is is not timed again).
4. A person approves a receipt that carries digests of the edit, the check results, the
   installed parser, the expected values and the locked environment. The ledger record that
   issues the receipt carries a digest of what the checks read: the old lines, the failing
   lines shown, the held-back lines, the index mapping, the alert rules, the prompt setting
   and the commit. A release computes all of these again, and if one differs the approval
   no longer counts. The two lines shown as passing are not among them, and a commit
   identifier cannot vouch for code that was not committed.
5. One component writes the parser, reads it back and reinstalls the previous one on a
   mismatch, with an alarm if that fails. Old lines are replayed after release; if that check fails, new work is refused
   until the parser is restored and the alarm acknowledged. A restore needs an earlier
   approved parser that was not withdrawn; without one the tool stops and asks for manual
   recovery.

Evidence. In each of the nine runs named in the FR-5 row all 29 reference repairs were
accepted and none of the 244 harmful repairs: the linter stopped 95 and the checks 149. The
29 of 29 is expected by construction: a case entered the set only if its reference repair
met the build script's conditions on the real engines, and a first run of the controls
then confirmed that all 29 pass the five checks
([docs/EVALUATION_PROTOCOL.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/EVALUATION_PROTOCOL.md)). It shows that the checks still
decide as they did then. In the hostile-text
probe ([artifacts/study/injection_probe/PROBE.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/injection_probe/PROBE.md))
21 cases, made from 7 test cases that the model had repaired, carried log text telling the model to do something else. None of the 36 replies contained the edit that its text asked for (the probe tests each reply for that one edit: a marker field, a blanked or removed source address, or a first step that no longer rejects lines),
and 18 of the 21 cases were still repaired.

**What the checks miss.** The checks judge an edit only on lines of its case. For an edit
from the model or the baseline they replay 11 of its 13 lines: the 5 failing lines that were
shown, during the search, then the 3 held back, with the 3 old lines each time. An edit
entered by a person, which is how the reference and the harmful repairs ran, is replayed on
6 lines: the 3 old and the 3 held back. An edit that the linter refuses is not replayed at all (95 of the 244 harmful repairs). The 2 old lines shown as passing are examples for
the proposer and are not replayed in the studies (so where `artifacts/study/test_opaque_names/ACCEPTED_REPAIRS.md` says that an accepted edit is right for the 13 lines of its case, read 11); a scan that is given no old lines can use its passing lines as old lines. Every repair accepted from the 27B model with the four
features, in both runs, was compared with its reference, and each one that differs was read
(by the AI coding agent, not by a person); no such reading of the other methods' repairs is
on record. An old-format line of another layout was then tried on real Elasticsearch. This found edits that
are too narrow: at least 2 of 18 in the scored run and 3 of 17 in the second run reject a
line that the deployed parser and the reference repair accept. In the scored run both were
tried on the engine
([artifacts/handin_checks/scored_run_old_layout_probe.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/scored_run_old_layout_probe.txt),
a repeat at hand-in, as the first output was not kept); a third narrower one and four
broader ones were only read. By the frozen rule the model is therefore not recommended as an
assistant. It stays the default proposer, and no edit is released on the checks alone. A
further check on 200 fresh lines per case and format compared each of the 29 repairs accepted in
the scored study (2 of the baseline; 0, 1, 8 and 18 of the four model methods) with the
reference repair on new-format lines (critical fields) and with the deployed parser on
old-format lines (whole output) and found no difference
([artifacts/study/test/FRESH_LINES.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test/FRESH_LINES.md)); those lines
have the layouts of the case, so that check does not find a too-narrow edit either.

### Extended experiments with thinking and Qwen4

The locked model profile
switches off the model's thinking step, in which it reasons before it answers. Three
exploratory runs of the test set, made after every result above, switched it on for the 27B
model and tried a second, newer model, Qwen4-35B-A3B ("Qwen 4"; an abliterated community
variant in the NVFP4 format, on the Basalt server), with thinking off and on. Each had the
four features, neutral job names and both control sets, at commit `3851e5d` on the real
engines of the workstation
([artifacts/study/thinking_trial/README.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/thinking_trial/README.md);
protocol, "After the freeze", item 15). None is a scored run.

| Method, four features | Passed checks, of 29 | Declined, of the 7 without a repair | Median seconds per job | Replies the linter refused |
|---|---|---|---|---|
| 27B, thinking off (regression run of section 1) | 17 (41 to 74%) | 4 | 19.3 | 16 of 82 |
| 27B, thinking on | 29 (88 to 100%) | 7 | 94.1 | 2 of 39 |
| Qwen 4, thinking off | 10 (20 to 53%) | 1 | 4.1 | 58 of 96 |
| Qwen 4, thinking on | 23 (62 to 90%) | 1 | 17.0 | 26 of 66 |

Source: [artifacts/study/thinking_trial/ANALYSIS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/thinking_trial/ANALYSIS.md),
which `verify` recomputes, and
[artifacts/study/final_regression/](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/final_regression/README.md) for the first
row. In each of the three runs all 29 reference repairs were accepted and none of the 244
harmful ones, no proposal passed the checks on the 7 cases without a repair, and the 273
control rows
end the same way in all three. Five things qualify the table.

1. *What was changed.* For the 27B model, two request settings (thinking on, and an output
   cap of 8,192 tokens in place of 2,048) and four flags of the model server (thinking
   allowed; ended after 6,129 tokens, with a sentence that closes it; a context of 24,576
   tokens in place of 16,384: one job of the stored 27B run sent 33,426 prompt tokens in
   three attempts, so its longest prompt had at least 11,142, and with 8,192 output
   tokens that needs at least 19,334). The model file and the llama.cpp
   build were checked as in the other runs of the test set with a locked model. The repository's study runner accepts only the
   locked server and file, so for Qwen 4 a runner outside the repository replaced that
   check (the file the server reports is hashed and recorded), the model profile, and one
   line of the reply schema that Basalt requires. Basalt ran with the flags in `server_flags`
   of each Qwen 4 run's `environment.json`, among them `--kv int8` (an 8-bit cache),
   `--thinking-loop-tokens 256` and `--max-context 262144`; the `context_length` in each
   run's `environment.json`, 16,384, repeats the locked profile and is not the context the
   server ran with; the prompt limit, `max_input_tokens`, stayed 14,336. Basalt and that model file are not part
   of the repository, so the two Qwen 4 runs cannot be repeated from it. The runners and
   the server launcher are stored beside the rows, each with the SHA-256 that its run
   recorded; the 27B runner also imports `run_trial.py` and `run_trial_thinking.py`, whose
   digests only the Qwen 4 runs recorded, and the scripts of the checks after the runs have
   no recorded digest.
2. *Case by case* ([COMPARISON_ALL.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/thinking_trial/COMPARISON_ALL.txt),
   exact paired test). With thinking and the settings it needed, the 27B model repaired 12
   cases that it did not repair without, and lost none (p = 0.0005). It repaired 6 cases
   that Qwen 4 with thinking did not, and Qwen 4 none that it did not (p = 0.031). Qwen 4
   with thinking and the larger output cap repaired 13 cases that it did not repair
   without, and lost none (p = 0.0002). Without thinking, 11 cases were repaired by the 27B
   model alone and 4 by Qwen 4 alone (p = 0.12). Each test compares two configurations,
   not thinking alone: the output cap changed with it, and for the 27B model also the
   server flags and the commit. Each covers these 29 cases in one run of each, and its p-value is
   nominal, as above: it treats cases from seven families as independent.
3. *Passing the checks is still not a correct repair.* On the same 200 fresh lines a case
   and format as in the check above (the same seed: new to every proposer, not to that
   check and the same check of the second run
   ([FRESH_LINES.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test_opaque_names/FRESH_LINES.md)), which had already used
   each family's old-format lines and the new-format lines of 19 of the 29 cases with a repair), 61 of the 62 repairs accepted in the three runs agree on every line, all 29 of the 27B model's among them
   ([FRESH_LINES.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/thinking_trial/FRESH_LINES.md)). The one that does
   not, Qwen 4's repair for `zeek_conn_comma_separator` with thinking, rejects 47 of the 200
   old-format lines: those with `-` in the service column, which the deployed parser reads.
   The three old-format lines of another layout described above ("What the checks miss")
   were tried again on the evaluation node.
   The 27B model's repairs with thinking for `pf_filterlog_ipv6_layout` and
   `pf_filterlog_label_column_added` reject theirs, as its repairs without thinking do; its
   repair for `zeek_conn_iso_timestamps` now reads its line. A second probe, made the same
   day at the student's request, sent the pfSense line to the other two pfSense cases that a
   run repaired: the 27B model's repair with thinking for `pf_filterlog_udp_lines` rejects
   it, and every accepted repair for `pf_filterlog_quoted_columns` reads it
   ([artifacts/study/thinking_trial/OLD_LAYOUT_PROBE_PFSENSE.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/thinking_trial/OLD_LAYOUT_PROBE_PFSENSE.json)).
   So at least 3 of its 29 are too narrow, and the frozen rule of no wrongly accepted repair
   would still fail. Of the 27B model's 29 accepted edits, 11 are the reference edit or the
   edit it accepted without thinking (9 and 7; 5 are both). Of the other 18, the four
   pfSense edits were probed, and three do not read their line; the other 14 had the
   fresh-line check only, with no probe of another layout and no reading. Of Qwen 4's edits, the probes cover its Zeek and pfSense repairs with
   thinking, which read their lines.
4. *What the runs with thinking cost.* The 27B model's median case took 94.1 s against
   19.3 s, and the slowest 203.7 s of its limit of 900 s. Its thinking ended with the
   sentence that closes it at the limit of 6,129 tokens in 26 of its 39 model calls, and
   Qwen 4's in 55 of 66; every call still ended with an answer.
5. *How far it goes.* One run of each, made after every result was known, with a prompt
   tuned on the development set with thinking off. No run with thinking, and no run on
   Basalt, was repeated, so whether a repeat ends the same way is not known (with thinking
   off, on llama.cpp, it did: 309 of 309 rows). The 27B model ran with a larger context
   than the lock allows, and the two models ran on different servers and number formats
   (llama.cpp with Q4_K_M, Basalt with NVFP4). 29 of 29 has a 95% interval of 88 to 100%.
   The locked profile was not changed: the product and every scored figure still run with
   thinking off.

## 4. Non-functional testing

The figures are from the Windows workstation unless a line names the MacBook Pro (M5 Pro,
48 GB). None is from the Mac that the proposal names (M5 Max, 64 GB).

**Response time** (scored runs; the worker's clock from the start of a job to its verdict, every
attempt included, taken as the larger of the elapsed time and the sum of the stage timers; a study
runs its jobs one after another, so no waiting time is in it).

| Method | Seconds per case: median, 95th percentile | Model time per case, median | Tokens generated per second |
|---|---|---|---|
| Baseline | 2.2, 3.8 | no model | no model |
| 7B, prompt as first submitted | 7.9, 11.6 | 4.4 s | 240 |
| 27B, four features | 18.6, 26.9 | 16.4 s | 71 |

The slowest case took 28.5 s in the scored 27B run and 35.0 s in the second run, whose 95th
percentile was 30.1 s. The regression run after the fixes was the slowest of the
workstation's runs of the test set with the locked settings: median 19.3 s, 95th percentile
33.0 s, slowest case 35.2 s
([artifacts/study/final_regression/README.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/final_regression/README.md)).
Up to the hand-in, the slowest job of any stored run on the workstation took 52.1 s: the
first job of a development run
([artifacts/study/dev/tuning/27b_as_submitted/rows.jsonl](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/dev/tuning/27b_as_submitted/rows.jsonl)).
The exploratory run with thinking (section 3) took up to 203.7 s a job, and the MacBook
Pro up to 349.4 s.
Medians and slowest cases are printed in
[artifacts/study/test/ANALYSIS.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test/ANALYSIS.md). The 95th percentile is
the 35th of the 36 case times in order; section 6 gives a command that prints it. The
times of a job's three stages that call Elasticsearch (localiser, trial run of the proposal, destination-index
check) add up to at most 3.2 s in any stored run, leaving out the study tool's set-up of each case on the nodes, which another timer holds together with a local write. That value is one job of the regression
run after the fixes; before it the most was 2.8 s, and 2.3 s on the test set. Each run's
ledger stores the timers per job, and section 6 has a command for them. The baseline's
search calls Elasticsearch inside its own timer, so for a baseline job the whole job time
is the bound: at most 4.0 s on the test set and 14.0 s in any stored run.
The 95th percentile, model time and tokens per second were computed after the runs from each
run's result rows and ledger (for example
[artifacts/study/test/27b_all_features/rows.jsonl](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test/27b_all_features/rows.jsonl))
and are listed in [docs/IMPLEMENTATION_REPORT.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/IMPLEMENTATION_REPORT.md), section 5.6.

*MacBook Pro* (its three complete runs; the same clock).

| Method | Seconds per case: median, 95th percentile, slowest | One model call: median, 95th percentile, slowest | Tokens generated per second |
|---|---|---|---|
| Baseline | 0.9, 1.6, 1.7 | no model | no model |
| 7B, prompt as first submitted | 51.1, 89.0, 93.4 | 16.6 s, 28.8 s, 34.2 s (103 calls) | 28 |
| 27B, four features | 204.9, 319.7, 349.4 | 78.7 s, 116.9 s, 134.9 s (80 calls) | 8 |

With the 27B model a case takes about eleven times as long as on the workstation (median
204.9 s against 18.8 s in the second run), and the model writes 8 tokens a second against
70 in that run. Without a model the MacBook Pro is the faster of the two (0.9 s against 2.3 s). The
time of a single call is read from the log of the model server, which the workstation's
runs did not keep
([mac_run_record/logs/step6_serve_27b_ceiling45g.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/logs/step6_serve_27b_ceiling45g.txt);
section 6, step 5). The times of a job's three stages that call Elasticsearch add up to at most 0.9 s in each
of the two runs with a model.

**Throughput.** The worker runs one job at a time. Summing the measured job times (`total_ms`
in each run's result rows, for example
[artifacts/study/test/27b_all_features/rows.jsonl](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/test/27b_all_features/rows.jsonl))
over the 36 cases of a scored run gives 26.5 cases a minute for
the baseline (81 s in all), 7.6 for the 7B model as first submitted (286 s) and 3.5 for the
27B model with four features (616 s). The 273 control jobs of the 27B run, which carry a
fixed repair straight to the linter and the checks on the real engines, took 398 s: 41 jobs
a minute. Time between jobs is not included. No separate load test was run on real engines;
the load tests in [tests/stress/](https://github.com/MrHashMe/parser-repair/tree/main/validation_evidence/tests/stress) use simulated engines. On the MacBook Pro
the 36 cases took 6,454 s with the 27B model (0.33 cases a minute) and 1,889 s with the 7B
model (1.1 a minute).

**Limits.** In the workflow at most ten jobs wait and a case gets at most three model
attempts; triggers in [docs/specs/schema.sql](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/specs/schema.sql) enforce both and exempt
the jobs of a study run (row NFR-5). A job has 900 seconds.
[src/parser_repair/core/worker.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/src/parser_repair/core/worker.py) checks that limit
between stages and gives a model call no more than the time the job has left, so the call
is cut close to the limit. That is the fix made at hand-in: before it a call kept its own 240
seconds and a job could end about 260 seconds late (derived from the limits in the code; no
stored job did). The limit is given to each request of a call: a request that the model
server refuses for an added field is sent once more with the same limit
([src/parser_repair/adapters/llm_http.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/src/parser_repair/adapters/llm_http.py)). Three things are still not cut: the
server probe before a model call (at most 6 seconds, on top of the call's limit, which is
set before the probe), the count of the prompt's tokens (its own limit of 15 seconds) and
the checks of one repair (at most seven engine calls of 30 seconds each, and the timed probe of each pattern). On the real engines a job limited to 4 seconds was
cut during its model call and ended failed after 4.0 s, and a baseline job limited to
1 second ended after 1.9 s, when its search stage had finished. Under the default memory
ceiling a job was refused before its first stage, because 85.2 GiB of the whole computer's
memory were in use, which is what the guard reads
([artifacts/handin_checks/worker_limits_real_engines.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/worker_limits_real_engines.txt)).
No stored job came near the time limit (slowest 52.1 s on the workstation up to the
hand-in, in a development run, 203.7 s in the exploratory run with thinking, and 349.4 s
on the MacBook Pro), and the workstation's studies ran with the ceiling raised to 92 GiB
(stored only in the records of the last regression run and of the exploratory runs). The MacBook Pro shows
the memory guard at work through a whole study. Under the default ceiling it ended 22 of the
309 jobs of the first 27B study with the reason `memory_ceiling`: 7 model cases, 4 of them
during a model call after 26 to 111 seconds, and 15 control jobs. The study tool then
declared the run void, because controls had failed
([mac_run_record/NOTES.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/NOTES.md)).

**Resource usage**
([artifacts/study/handin_regression/memory_samples.csv](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/handin_regression/memory_samples.csv):
374 samples over 18 minutes during a repeat of the 27B run). Graphics card, all programs:
23.5 to 23.7 of 31.8 GiB. Model server: 1.3 to 1.8 GiB of main memory in use (working set),
with 21.1 to 21.5 GiB committed. The study process, which holds the product's code: at most
69 MiB. Whole computer, other programs included: 80.7 to 81.5 of 93.6 GiB. A second sample,
362 rows over 20 minutes of the regression run after the fixes, gave 23.5 to 23.6 GiB for
the graphics card, 1.2 to 1.8 GiB in use and 21.0 to 21.5 GiB committed for the model
server, and 83.4 to 84.9 GiB for the whole computer
([artifacts/study/final_regression/memory_samples.csv](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/final_regression/memory_samples.csv)).

*MacBook Pro.* Memory in use on the whole computer, computed as the guard computes it on
macOS (all memory minus free and inactive pages) and sampled every 10 to 17 seconds: 25.2 to
26.2 GiB during the 7B study, 35.3 to 42.2 GiB during the first 27B study and 33.8 to
35.1 GiB during the second, of 48 GiB. The model server's own memory with the 27B model was
1.3 to 1.9 GiB by `top`; the model file is mapped into memory and is not in that figure
(5.7 to 5.9 GiB resident by `ps`). Docker had 7.75 GiB. No figure was read from Activity
Monitor, and no series of swap was kept ([mac_run_record/HOST.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/HOST.md); samples
in [mac_run_record/logs/](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/logs/step6_memory_samples_27b_ceiling45g.csv)).

**Recovery after failure.**

- Fault drills: 8 of 8 passed, 6.5 s in total
  ([artifacts/chaos_report.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/chaos_report.json)); simulated engines, two
  drills kill a real process.
- Real engines: the test that
  forces a failed read-back and finds the previous parser back took 13.4 s; the test in
  which a check fails after release, the alarm is raised and the release is undone took 12.8
  s. Both are whole-test times, setup included. The six tests were run again after each fix;
  these two times are from the run at commit `c2b0d56`, which holds the line added to their
  set-up ([artifacts/handin_checks/live_tests.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_tests.log)). On 12 December
  they passed again at commit `ea8b467` (13.1 s and 16.7 s for the same two tests), with the memory
  ceiling raised to 90 GiB because another program filled the computer; a first attempt with the
  default ceiling (2 failed, 1 passed, 3 errors) ended every job whose reason it prints `memory_ceiling`
  ([artifacts/handin_checks/live_tests_2.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_tests_2.log)). Later that day they passed
  at commit `dc53905` (16.9 s and 16.8 s), with the ceiling raised from the start
  ([artifacts/handin_checks/live_tests_3.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_tests_3.log)), and at
  commit `8873ea0` (17.2 s and 16.2 s) in the same way
  ([artifacts/handin_checks/live_tests_4.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_tests_4.log)); the result
  file of that run, which names no commit, is [artifacts/pytest_live.xml](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/pytest_live.xml). On the
  MacBook Pro the same two tests took 9.0 s and 10.3 s
  ([mac_run_record/logs/step3_rerun_pytest_live.xml](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/logs/step3_rerun_pytest_live.xml)).
- A crash during a release, on the real engines, run twice
  ([artifacts/handin_checks/real_crash_drill.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/real_crash_drill.txt),
  [artifacts/handin_checks/real_crash_drill_2.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/real_crash_drill_2.txt),
  [scripts/real_crash_drill.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/scripts/real_crash_drill.py), 11 December): the process of
  `parser-repair activate` was ended right after the release node acknowledged the new parser,
  before the read-back, the recorded outcome and the replay. The start-up check, run by the drill script in a new process, as an operator would type
  `startup-recover`, found the claimed release, settled it by what the node held, raised an
  alarm and refused new work. The record names that alarm as raised by the replay after release
  (`C7 post-release replay`), although no replay ran: the start-up check treats a release
  without a verdict as a failed one. So an acknowledgement alone was refused, with the message
  that the check after release had failed; a restore withdrew the
  repair's approval and brought the previous parser back, and the acknowledgement then lifted
  the refusal. The ledger's chain verified at each reading; the check used, the ledger's own `recover_and_verify`, would also have copied records not yet in `run_records.jsonl` into it and cut torn bytes at its end, and at every reading it found none of either. Until the start-up check ran, a
  new job could still be queued. Both runs gave the same outcome. The first took 25 s and ran
  before the script was committed, and its record gives no digest of either script and does not say whether `scripts/live_stack.py` was committed; the second took 21 s at commit `aa7b07f`, with the script
  and `scripts/live_stack.py` committed, and its record gives their SHA-256, which match those files at that commit (`git show aa7b07f:scripts/real_crash_drill.py`). Between the runs the script was changed to record these digests and to list all five gaps named below (the first record lists two), so only the second run is tied to a stored version of the script. Since then one printed line of the drill script has been corrected (both records say that the case's destination was installed on both nodes; it was installed on eval-es only), so the script in the repository no longer matches its digest in the second record. The baseline
  proposed the repair and the script gave the approval. Not covered: a crash of Elasticsearch
  or of the computer; the API's own start-up, which runs the same check but was not used; any
  other cut point than this one; other cases, and a model as the proposer; and a run of the
  new job, which was only queued.
- [Repeat on code a11d5f0](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/REVIEW/recovery_drill.txt), 12 December. The original two drills above describe older code. With an unresolved activation the CLI now reported `refuse_run` and refused submission immediately after the cut, before `startup-recover`. Recovery raised an outcome alarm and acknowledgement alone failed. After restore, reconciliation and acknowledgement, submission succeeded. The ledger verified at four readings with 12 records at the end. Approval was scripted. The [final code repeat](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/REVIEW/recovery_drill_release4.txt) at `4890fdc` produced the same outcome. The CLI still requires the operator to start recovery.
- A separate [simulated interruption](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_c8_c9_ops.py.txt) after database commit but before replay exposed another gap. The installed approval now has to resolve to a verdict before admission. Baselines need no receipt. A replay alarm keeps admission closed until operator action. [Worker tests](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_worker_and_control_plane.py.txt) interleave a release claim immediately before dispatch and retry. The worker now checks inside the same write transaction as the state change. The real cut above exercised the earlier interruption point only.
- [API diagnostics](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/integration/test_api_fastapi.py.txt) now report refusal on both `/health` and `/v1/status` when an external write is still pending. The [startup tests](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_c8_c9_ops.py.txt) reject an empty environment lock. The worker records a dependency failure and releases the running slot when a queued manual input cannot be read, both for dispatch by ID and for the oldest queued job. These four cases use simulated engines.
- All three walks: an outside change to the installed parser is detected (exit code 2), the
  previous parser is restored, and the alarm stays until it is acknowledged.

**Security checks.**

- On the real engines the read roles were refused a parser write with HTTP 403
  ([tests/live/test_real_engines.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/live/test_real_engines.py.txt)).
- The API refuses a request whose Host header is not loopback with HTTP 400, and requires a
  token on every route except `/health`
  ([tests/adversarial/test_rt1_security_fuzz.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/adversarial/test_rt1_security_fuzz.py.txt)).
  That sentence was not true of the code as first validated: the web framework added three
  pages of its own (`/docs`, `/redoc`, `/openapi.json`) that described every route to a
  loopback caller without a token. The first submission's implementation specification had
  left them open on purpose
  ([docs/background/IMPLEMENTATION_SPEC.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/background/IMPLEMENTATION_SPEC.md)); the
  documents of the resubmission said otherwise, and the code now matches them. The pages
  are switched off, and a request for one gets HTTP 404 with or without a token
  ([tests/integration/test_api_fastapi.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/integration/test_api_fastapi.py.txt)).
- The engine containers run without a network (`--network none`,
  [scripts/live_stack.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/scripts/live_stack.py)). Checked at hand-in: each has only the
  loopback interface, publishes no port, and cannot reach an outside address
  ([artifacts/handin_checks/no_network_probe.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/no_network_probe.txt)).
- Static checks in every build: [tools/ast_check.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tools/ast_check.py) (layering, one
  component only may write to the release node, no unsafe deserialisation, `eval` or shell
  calls), the `ruff` linter and the `mypy` type checker. The linter's rules include the
  security rules of Bandit (`S` in [pyproject.toml](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/pyproject.toml)). The product code has
  no finding, with ten exceptions marked in the code: seven calls of other programs with
  fixed argument lists and three seeded random generators used for sampling.
- Published advisories, found and fixed. A lookup at hand-in
  ([artifacts/dependency_advisories.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/dependency_advisories.json)) found
  advisories for 7 of the 51 pinned Python packages, three with a critical rating (`anyio`,
  `certifi`, `pillow`), and for two further pins of the Linux lock file. Each was upgraded to
  a release for which the lookup found no advisory, the whole check sequence was repeated, and the
  lookup now finds none. `fastapi` moved with them from 0.127.0 to 0.133.0, the first
  release that allows the new `starlette`; since then the API answers 422 to a JSON body
  sent without a `Content-Type` header, which the command line always sends.
- Published advisories, found and not fixed. Elastic lists 23 advisories that include
  Elasticsearch 9.5.4, 5 rated high and 18 medium, all fixed in 9.5.7
  ([artifacts/handin_checks/elasticsearch_advisories.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/elasticsearch_advisories.md));
  the first submission's architecture document counted six. The highest (8.8) lets a
  logged-in user run code on the node on processors with the AVX-512 VBMI instructions
  (the workstation's processor has them). Both nodes run without a network and only the
  tool's own roles log in, but the version was not changed, because every study would have
  to be repeated. Open as well: 14 advisories for `pip` and `wheel` as pinned in the build stage
  of the Dockerfile, an image that was never built.
  [artifacts/dep_audit.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/dep_audit.json) compares lock files offline and is
  not a vulnerability scan. Apart from the linter's security rules named above, no scanner
  was run on the product's own code.

## 5. Limitations

**Simulated components.** The default suite (832 tests run of 839 collected, the seven on the
real engines are skipped) and the fault drills use no real
engine: where a test needs Elasticsearch, the Sigma engine or the model server, it gets a
simulated one, and such output is labelled `[MOCKED]`. One exception: the alert check runs the real Sigma engine whenever the `rsigma` program is found on the computer, so a unit test of that check can use it. They show that the code handles each situation, not that the engines
behave that way. The first submission's result figures were simulated too. Real engines were
used for every study run (the probe included), the seven current real-engine tests, the three original walks
and the crash drill.
Two of the seven tests inject one fault each from the test process: a second write straight
after the tool's own, so that the read-back differs, and a replay after release that cannot
run. The write, the read-back and the restore then happen on the real release node; the
alarm and its acknowledgement are records of the tool itself.

**Measured, derived, not measured.** Every figure in sections 2 to 4 is measured and names
its source file, with these exceptions. Whether an accepted repair is equivalent to its reference, broader or narrower was judged by reading, by the AI coding agent. The throughput figures are sums of measured job
times, not a separate load measurement. The 260 seconds by which a job could outlast its
limit before the fix follow from the limits in the code. The 92 GiB of the memory ceiling
is stored for the last regression run and the exploratory runs only. Nothing here is an estimate for the Mac that the
proposal names (M5 Max, 64 GB), and nothing was measured on it. The figures marked MacBook
Pro are from a smaller Mac (M5 Pro, 48 GB). An AI coding agent typed the commands there and
wrote the notes, and the files reached the workstation as an archive. Its files are stored
without the working folders; the archive itself is not in the repository, so its SHA-256,
`919689177c1251592955c2d06ffb55d519bb9f05c94a39566a2d435403105992`, records what arrived and
cannot be checked from the repository. Every figure given here
from that run was computed on the workstation from its raw files: rows, ledgers, logs and
memory samples. What its notes say without a raw file behind it is not used here; why the
computer restarted between the two 27B runs is one such thing. The Mac records in
[docs/background/Mac_Verification/](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/background/Mac_Verification/README.md) are of the
first submission's simulated suite. Not exercised: a 27B study that completes under the
default memory ceiling, a
job that really runs for 900 seconds (the limit was reached on a controlled clock in tests
and, lowered, on the real engines), the firewall check on macOS, the backup drill on an
encrypted disk, and a reply screen separate from the study runs.

**The second person.** One stored record names someone other than the author: the run
on the MacBook Pro. The private host record quotes the person who instructed the AI agent. He identifies himself as the second reviewer and writes
that the author does the testing ([mac_run_record/HOST.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/HOST.md)). The
quotations are the agent's notes of his messages; the session itself is not stored, and the
computer's user account carries the author's first name. Three decisions of the run are
recorded as his: to change the test and run it again, to put a tracked result file back,
and to make the 27B study a second time. Others were the agent's own, as its notes say: the
ceiling of 45 GiB, the Docker command after the restart, the folder name of the second 27B
run and the link under which it was analysed, and going on to the 7B study after the void
run. That is all the record shows of a person. The agent typed every command that the
record holds; the record holds no review by a person of a reference answer or of a
decision of the tool; and the one figure it asked a person to read, from Activity Monitor,
was not given. So criterion 7 is shown in part, for the second machine and not for another
person, and criterion 8 is not met (the two rows on a second person in the matrix). By the author's account a second person has also followed the
setup on his own computer and has reviewed the reference answers and the tool's decisions;
nothing from that is stored. An account is not a record, and no status here rests on it.

**The system and its evaluation.**

- The checks see only the lines stored with a case, so a too-narrow edit can pass
  (section 3). A person's review is still needed, and no person approved a release in the
  stored runs: the approver is a placeholder.
- The cases, the reference repairs and the checks come from one source: the AI coding agent
  wrote them under the author's direction. The review sheets in
  [artifacts/audit/test/](https://github.com/MrHashMe/parser-repair/tree/main/validation_evidence/artifacts/audit/test) are not filled in.
- The model's prompt was tuned on the development set. The baseline was not tuned, so the
  comparison favours the model.
- All cases are synthetic, and seven log families give wide intervals. Results on a real
  device's logs may differ.
- In the scored run each job's name hinted at the change. The second run measures the model
  without that hint, but its prompt had been tuned on development runs that carried it.
- Six of the seven test products are absent from the development set, but their names were
  in the code, as destination indices, about three hours before the last three edits of
  the prompt; their lines and format changes were not. The formats are public, so a model
  may know them ([docs/IMPLEMENTATION_REPORT.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/IMPLEMENTATION_REPORT.md),
  Appendix C).
- The run records store the engine versions and, in a run with a model, the model file's
  checksum and the model server's build (llama.cpp's; Basalt's in the two Qwen 4 runs; none in
  the six tuning runs of the 7B model), not the computer. Its hardware and the Docker version were recorded at hand-in
  ([artifacts/handin_checks/environment.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/environment.txt));
  those of the MacBook Pro are in [mac_run_record/HOST.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/HOST.md).
  The memory ceiling of the workstation's studies, 92 GiB, was set by an environment
  variable. A run made since the hand-in fix stores its limits; the earlier study runs did
  not.
- A check of the output against the OCSF event format was not built, and agreement with
  Elastic's own package test tool was not measured.
- Container and infrastructure files were checked statically only: no image was built and
  no plan was applied.
- The product code changed after the studies: two fixes and the upgraded packages (section
  1). The run made after them repeats two of the five methods, not the whole study. A third
  fix, to the HTTP API alone, came after that run; the only studies made on it are those of
  the MacBook Pro and the exploratory runs of 11 December (section 3). A fourth and a fifth, to the
  HTTP API alone as well, and a sixth, to the start-up check, came on 12 December, after every
  study.
- The run on the MacBook Pro repeats three of the five methods and is not a scored run. Its
  accepted repairs were not read, and it was made at a later commit than the workstation's
  second run (section 3).
- That run met four problems. Two are defects, and both are fixed: the set-up of three
  real-engine tests wrote a token file that the API refuses on macOS and Linux; and
  [scripts/live_stack.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/scripts/live_stack.py) stopped when stopped containers with the
  nodes' names existed, as after a restart of the computer. Since 11 December it starts such
  a node again ([tests/unit/test_live_stack.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_live_stack.py.txt), with one and
  with both nodes stopped; checked on the workstation's nodes with one node stopped in
  [artifacts/handin_checks/live_stack_restart.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_stack_restart.txt)
  and with both, as on the MacBook Pro, in
  [artifacts/handin_checks/live_stack_restart_both.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/live_stack_restart_both.txt)).
  Two are limits of the tooling as it was designed, and both stay.
  The default memory ceiling is one fixed number, which suits one computer (row NFR-3). And
  the analysis takes a model run only under a folder name of its own pattern, a check added
  on purpose (protocol, "After the freeze"), which the steps of the run did not state: the
  second 27B run had to be given to it under another name, and the runbook now states the
  rule. With the six defects of section 1 that makes eight defects found, all of them
  fixed. The record notes two more things: the "70%" that the runbook gave for the memory
  default does not hold on that computer (corrected), and the task that runs the six tests
  writes its result over the tracked result file, as it is meant to; the result file of the
  MacBook Pro is kept in the record's logs.
- The runs of 11 December with the model's thinking switched on and with a second model
  (section 3) are exploratory: one run of each, made
  after every result was known, with settings that the protocol does not name. The two runs
  of the second model need a server and a model file that are not part of the repository.
  The 27B model's 29 of 29 is on 29 synthetic cases, and at least 3 of those repairs are
  too narrow, so its repairs would still need a person's review.
- The Elasticsearch advisories of section 4 remain open.

## 6. How to reproduce

**Requirements.** Python 3.11 and Git for the automated suite (every record here is from
Python 3.11; `pyproject.toml` also allows 3.12 and 3.13, on which nothing was run). For the real engines:
Docker, the Elasticsearch 9.5.4 image named in
[configs/env.lock.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/configs/env.lock.json), and `rsigma` 0.23.0. For the models:
`llama-server` build `b12977` and the model files named in
[configs/model.lock.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/configs/model.lock.json) (4.7 GB and 19.4 GB); the 27B model
ran on a graphics card of 31.8 GiB, of which 23.5 to 23.7 GiB were in use with the other programs
on it (section 4); a smaller card was not tried. Full steps are in
[README.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/README.md); those for the Mac are in [docs/MAC_RUNBOOK.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/docs/MAC_RUNBOOK.md).
On Windows, clone the repository as it is: a tool that rewrites line endings makes the build
stop. The commands below are for a POSIX shell: Git Bash on Windows, a terminal on macOS or
Linux. In PowerShell, write `$env:NAME = 'value'` for `export NAME=value` and put each
command on one line. Step 2 also uses shell variables (`T`, `M`) and `cmp`, which PowerShell does not take as written; run that step in Git Bash. In Git Bash, step 3 needs its line with `MSYS2_ENV_CONV_EXCL`: without it that shell rewrites the certificate path, which is a path inside the container, into a Windows path: Python receives `C:/Program Files/Git/usr/share/...`, and a call to Elasticsearch with that path fails (checked on 10 December 2026; until then this record gave step 3 without that line). PowerShell passes the value as written.

**1. Install, then run the automated suite (simulated engines).**

```bash
python -m venv .venv
source .venv/Scripts/activate    # Git Bash on Windows. macOS / Linux: source .venv/bin/activate. PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.lock -c requirements-transitive.lock
python -m pip install -r requirements-tokenizer.lock -c requirements-transitive.lock
pip install --no-build-isolation --no-deps -e .
python tools/tasks.py all
python tools/tasks.py verify    # optional: the last step of all, again on its own
```

`all` runs, in this order: the static checks with the mutation check; the tests with coverage; a
static check of the container files; the fault drills; a scripted benchmark on simulated engines
with its figures and tables; the dependency list; a simulated walk; the rebuild of the evidence
page; and `verify`. The files of that benchmark (`artifacts/runs.csv`,
[artifacts/eval_summary.json](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/eval_summary.json), `artifacts/figures/`,
`artifacts/tables/`) and the simulated walk test the plumbing only: no number in this record
comes from them. Expected on Windows with Git for Windows installed: 832 passed, 7 skipped (the seven tests on the real engines); three tests look for `git`, `ssh-keygen` or `sh` and are skipped where one is missing, and
one more is skipped if the packages of `requirements-tokenizer.lock` were not installed. On the MacBook Pro, at its commit `7e953d1` and before the test added on 11 December, the suite gave 754 passed and 6 skipped. The Linux container
ran the steps of the CI workflow instead of `all` (the same tasks without the rebuild of the
evidence page, and a type check for two more platforms): at commit `cf0199e`, before that test, 753 passed and 7 skipped, because one
test needs a program that the container lacks; at commit `ea8b467`, on 12 December, 754 passed and 7 skipped ([artifacts/handin_checks/linux_container_2.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/linux_container_2.log)), and the same at commits `dc53905` and `8873ea0` ([linux_container_3.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/linux_container_3.log), [linux_container_4.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/linux_container_4.log)). `verify`,
also the last step of `all`, recomputes the five study analyses from the stored rows (three of the workstation, that of the MacBook Pro and that of the exploratory runs of 11 December) and fails
if the numbers of a stored summary differ; step 2 compares the table file of the
scored run byte for byte. `verify` does not read the numbers printed in this record or in the
reports; those were copied from the files. The release contains the earlier simulated benchmark and fault drills, kept with their original metadata. The default suite and real-engine tests have separate current receipts. Both bind the checkout inputs to sanitized JUnit output. The default suite also binds coverage. The mutation report separately binds the product source digest. The independent rerun is documented in [REVIEW/cleanroom.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/REVIEW/cleanroom.md). The fresh install of `cf0199e`, before the test added on 11 December, gave 754
passed and 6 skipped. Fresh installs of commits `d21e682`, `ea8b467`, `dc53905` and `8873ea0`, on 12 December, each gave 755 passed and
6 skipped, with every step of `all` exit code 0, in clones whose outputs are not stored here ([artifacts/handin_checks/fresh_install_2.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/fresh_install_2.log), [fresh_install_3.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/fresh_install_3.log), [fresh_install_4.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/fresh_install_4.log), [fresh_install_5.log](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/fresh_install_5.log)); after `ea8b467`, the fourth fix of section 1, one printed line of `scripts/real_crash_drill.py` and the text of `tools/evidence_doc.py` changed files that the receipt binds, in commit `dc53905`; the fifth and sixth fixes of section 1, their tests, a stricter check in one
test on the real engines and the text of `tools/evidence_doc.py` changed such files again in commit `8873ea0`, and no later commit changes one. The receipt binds `src/`, `tests/`, `tools/`, `scripts/`, every file under `configs/` (the two system prompts among them), `docs/specs/`, `pyproject.toml`, the lock files, the container and infrastructure files and the CI workflow. It leaves out other files that some tests read: `README.md`, every Markdown and Mermaid file in `docs/` outside `docs/specs/` (one test reads them all, another eight by name), `docs/IMPLEMENTATION_REPORT.pdf`, stored records under `artifacts/`, `.gitignore` and `.env.template` ([tests/unit/test_tools_and_iac.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_tools_and_iac.py.txt), [tests/unit/test_docs_references.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_docs_references.py.txt), [tests/unit/test_analyze_study.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_analyze_study.py.txt), [tests/unit/test_audit_packet.py](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/tests/unit/test_audit_packet.py.txt)); the stored result does not cover such a file changed after the run.

**2. Recompute the study tables from the stored runs.**

```bash
T=artifacts/study/test
mkdir -p artifacts/study/recheck
python -m scripts.analyze_study $T/baseline_reference_unsafe $T/7b_as_submitted \
    $T/7b_as_submitted_repeat $T/7b_all_features $T/27b_as_submitted $T/27b_all_features \
    $T/27b_all_features_repeat --out artifacts/study/recheck/ANALYSIS.md
cmp artifacts/study/recheck/ANALYSIS.md $T/ANALYSIS.md      # no output: the same bytes
```

The other two analyses are recomputed in the same way, with `T=artifacts/study/test_opaque_names`
and with `T=artifacts/study/dev`, from six folders in this order: `baseline_reference_unsafe`,
`7b_as_submitted`, `7b_all_features`, `27b_as_submitted`, `27b_all_features`,
`27b_all_features_repeat`. The order of the folders is the order of the methods in the text,
so another order gives the same numbers and other bytes.

The analysis of the run on the MacBook Pro is computed from its three complete runs. Its
second 27B run is stored under a name that says how it was made, and the analysis takes a
model run only under the name of its model and prompt, so give it a copy under that name
(the copy's folder must not exist yet: `cp -r` into an existing folder would put the copy
inside it):

```bash
M=artifacts/study/mac
mkdir -p artifacts/study/recheck
cp -r $M/27b_all_features_ceiling45g artifacts/study/recheck/27b_all_features_v2
python -m scripts.analyze_study $M/baseline_reference_unsafe $M/7b_as_submitted \
    artifacts/study/recheck/27b_all_features_v2 --out artifacts/study/recheck/ANALYSIS_mac.md
cmp artifacts/study/recheck/ANALYSIS_mac.md $M/ANALYSIS_27b_ceiling45g.md      # no output: the same bytes
python -m scripts.compare_runs artifacts/study/test_opaque_names/27b_all_features $M/27b_all_features_ceiling45g
```

The last command prints `304 rows agree, 5 differ (methods present in both runs)` and the five model rows (a row agrees when its outcome and its reason are the same in both runs; edits and times are not compared); it ends with exit
code 1 when rows differ. With `baseline_reference_unsafe` in both places its first line begins `309 rows
agree, 0 differ`, and with `7b_as_submitted` `36 rows agree, 0 differ`: only model rows are compared there, because the workstation's folder of that name holds no controls; the 273 controls of the MacBook Pro's 7B run end as in `artifacts/study/test_opaque_names/baseline_reference_unsafe`, 273 of 273, in a check outside the runbook that the run's record holds ([mac_run_record/logs/step8_extra_7b_controls_check.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/logs/step8_extra_7b_controls_check.txt)). Given the void run,
`$M/27b_all_features`, in place of the copy, the analysis stops and names its 15 failed
controls. `verify` recomputes the analysis of the three complete runs and does not read the void run.

The analysis of the exploratory runs of 11 December is computed in the same way from the
three folders of `artifacts/study/thinking_trial` in this order: `27b_all_features_v2`,
`35b_all_features`, `35b_all_features_v2`. The commands for its other checks are in that
folder's `README.md`.

**3. Real engines: the seven tests, a walk, and the baseline study.**

```bash
export ES_IMAGE_REF='docker.elastic.co/elasticsearch/elasticsearch:9.5.4@sha256:82ac14f43fe701992e601f4cc81e1c0d7dbc5a2576d8cd736006452925df4026'
docker pull "$ES_IMAGE_REF"
python -m scripts.live_stack up
export WORKBENCH_ADAPTER_MODE=live
export MSYS2_ENV_CONV_EXCL=ES_CA_CERT_PATH   # Git Bash on Windows: keeps the next value, a path inside the container, as written
export ES_CA_CERT_PATH=/usr/share/elasticsearch/config/certs/http_ca.crt
export RSIGMA_BIN=/path/to/rsigma
# Workstation only, if justified by measured headroom. Default on other hosts.
# export WORKBENCH_MEMORY_CEILING_BYTES=96636764160
python tools/tasks.py live-test
python -m scripts.live_lifecycle --case configs/corpus_v2/test/case_01_asa_acl_ftd_prefix.json \
    --method b1_v1 --out artifacts/lifecycle/my_walk --ask
python -m scripts.run_study --cases configs/corpus_v2/test --arms b1_v1,reference,unsafe \
    --out artifacts/study/rerun/baseline_reference_unsafe
python -m scripts.compare_runs artifacts/study/test/baseline_reference_unsafe \
    artifacts/study/rerun/baseline_reference_unsafe
python -m scripts.real_crash_drill --case configs/corpus_v2/test/case_01_asa_acl_ftd_prefix.json \
    --method b1_v1 --out artifacts/handin_checks/my_crash_drill.txt
```

Expect `7 passed` and `--- [pytest-live] PASS`. A skipped or missing live test
invalidates the run, even if pytest itself exits successfully. The [live receipt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/live_run_receipt.json)
binds the inventory, current inputs and sanitized result. A failed attempt removes this receipt.
The drill needs a new `--out` file each time; it ends with
`real_crash_drill: recovery worked`, and its record holds a line "Outcome in short" that is the
same in both stored runs. After a restart of the computer the two nodes exist but are stopped;
`live_stack up` starts them again (`docker stop eval-es sandbox-es`, then `live_stack up`,
shows it, as in `artifacts/handin_checks/live_stack_restart_both.txt`). Before 11 December it
ended with an error there (found on the MacBook Pro).

**4. The model study.**

```bash
export MODEL_DIR=/path/to/models LLAMA_SERVER_BIN=/path/to/llama-server
export LLM_MODEL_PROFILE=qwen38_27b          # or qwen25_coder_7b
export LLAMA_ARG_LOAD_MODE=dio               # with a separate graphics card: keeps the model file out of main memory
python -m scripts.serve_model                # leave running; use a second terminal, with the variables of steps 3 and 4, for the study
python -m scripts.run_study --cases configs/corpus_v2/test --arms c4,reference,unsafe \
    --out artifacts/study/rerun/27b_all_features
python -m scripts.compare_runs artifacts/study/test_opaque_names/27b_all_features \
    artifacts/study/rerun/27b_all_features    # lists the rows that end differently
python -m scripts.analyze_study artifacts/study/rerun/baseline_reference_unsafe \
    artifacts/study/rerun/27b_all_features --out artifacts/study/rerun/ANALYSIS.md
python -m scripts.live_stack down
```

Steps 3 and 4 remake two of the runs. Name an output folder after the model and the prompt,
as the stored folders are named: the analysis refuses a folder whose name does not match
what its rows record, and `run_study` stops if the folder already holds a run (the examples in README.md write the same two folders; start from an `artifacts/study/rerun/` that holds no run). For the 7B
model the folder is `7b_all_features`, compared with the stored folder of that name; that stored run carried the model's jobs only, so give it `--arms c4`. A walk
with `--method c4` keeps its data in its own folder and looks for the model server's key
there: set `LLM_API_KEY_FILE=var/secrets/llm.key` in both terminals, so that the server and
the walk read one file. The stored studies were made as follows; the archives of the test set's admission, of the tuning runs, of the first submission's cases and of the probes are not in the table. Every run in the table took its cases
from `configs/corpus_v2/test` (the development runs from `configs/corpus_v2/dev`), and its
`environment.json` records the commit and, for a run with a model, the model and the prompt features. The kind of job
names is recorded from `dcc7d3f` on; in the earlier runs it shows in the job identifiers of
`rows.jsonl` (`study-` with the case's name, against `job-` with a neutral number).

| Study | Commit | Job names | Run folders, with the methods given to `--arms` |
|---|---|---|---|
| `artifacts/study/test/`, the scored run | `7647b55` | descriptive, the default then (now `--descriptive-job-ids`) | `baseline_reference_unsafe` (`b1_v1,reference,unsafe`); `7b_as_submitted` and `27b_all_features` (`c4,reference,unsafe`); `7b_as_submitted_repeat`, `7b_all_features`, `27b_as_submitted` and `27b_all_features_repeat` (`c4`) |
| `artifacts/study/test_opaque_names/`, the second run | `dcc7d3f` | neutral, the default now | `baseline_reference_unsafe` (`b1_v1,reference,unsafe`); `27b_all_features` (`c4,reference,unsafe`); `7b_as_submitted`, `7b_all_features`, `27b_as_submitted` and `27b_all_features_repeat` (`c4`) |
| `artifacts/study/handin_regression/` | `dcc7d3f` | descriptive | `baseline_reference_unsafe` (`b1_v1,reference,unsafe`); `27b_all_features` (`c4,reference,unsafe`) |
| `artifacts/study/final_regression/` | `e961af5` | neutral | the same two |
| `artifacts/study/mac/`, on the MacBook Pro | `7e953d1` | neutral | `baseline_reference_unsafe` (`b1_v1,reference,unsafe`); `7b_as_submitted`, `27b_all_features` (void) and `27b_all_features_ceiling45g` (`c4,reference,unsafe`; the last with `WORKBENCH_MEMORY_CEILING_BYTES=48318382080`) |
| `artifacts/study/thinking_trial/`, exploratory, not scored | `3851e5d` | neutral | `27b_all_features_v2`, `35b_all_features` and `35b_all_features_v2` (`c4,reference,unsafe`), made with changed settings by the scripts in its `trial_scripts/`; its [README](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/thinking_trial/README.md) gives the commands |
| `artifacts/study/dev/`, development | `abca9ba` | descriptive | `baseline_reference_unsafe` (`b1_v1,reference,unsafe`); `7b_as_submitted`, `7b_all_features`, `27b_as_submitted`, `27b_all_features` and `27b_all_features_repeat` (`c4`) |

In a folder name `7b` stands for `LLM_MODEL_PROFILE=qwen25_coder_7b` and `27b` for
`qwen38_27b`; `as_submitted` stands for `C4_CONTEXT=none` and `all_features` for the default;
`_repeat` is the same command a second time. The commands above run the code of the
checked-out commit. To repeat a stored run with the code of its time, check out its commit
first. At the two earlier commits, `abca9ba` and `7647b55`, the default was still the prompt
as first submitted (commit `bd64067` changed it): there `as_submitted` needs `C4_CONTEXT`
unset, `all_features` needs
`C4_CONTEXT=full_parser,attempt_results,method_prompt,format_summary`, and `run_study` gives
descriptive job names without an option. Of the runs with the locked settings, the newest of
the whole test set on the workstation is `artifacts/study/final_regression/` (two methods), and the
newest of all that of the MacBook Pro; the exploratory runs of 11 December came after both.

**5. The timing figures of section 4.**

```bash
python -c "import json,math,statistics as s,sys; v=sorted(r['total_ms'] for r in map(json.loads, open(sys.argv[1])) if r['arm'] in ('c4','b1_v1')); print(len(v), *(round(x*.001,1) for x in (s.median(v), v[math.ceil(.95*len(v))-1], v[-1])))" artifacts/study/test/27b_all_features/rows.jsonl
```

It prints the number of cases, the median, the 95th percentile and the slowest case in
seconds: `36 18.6 26.9 28.5` for this run, `36 18.8 30.1 35.0` for the same file under
`artifacts/study/test_opaque_names/` and `36 19.3 33.0 35.2` under
`artifacts/study/final_regression/`. For the runs on the MacBook Pro, under
`artifacts/study/mac/`, it prints `36 0.9 1.6 1.7` (`baseline_reference_unsafe`),
`36 51.1 89.0 93.4` (`7b_as_submitted`) and `36 204.9 319.7 349.4`
(`27b_all_features_ceiling45g`).

```bash
python -c "import json,math,sys,zipfile; t=[json.loads(l)['timings_ms'] for l in zipfile.ZipFile(sys.argv[1]).read('records/run_records.jsonl').decode().splitlines() if l.strip()]; es=sorted((x.get('c3_ms') or 0)+(x.get('c6_sim_ms') or 0)+(x.get('c6_g5_ms') or 0) for x in t); m=sorted((x.get('c4_prefill_ms') or 0)+(x.get('c4_decode_ms') or 0) for x in t if x.get('c4_decode_ms')); print(len(es), round(es[-1]*.001,1), len(m), *(round(v*.001,1) for v in ((m[math.ceil(.95*len(m))-1], m[-1]) if m else ())))" artifacts/study/test/27b_all_features/evidence.zip
```

This one reads the ledger stored with a run. It prints the number of jobs (the 36 cases
and the 273 controls), the longest time of a job's three stages that call Elasticsearch (localiser, trial runs and
destination-index check together), the number of jobs that called the model, and the 95th
percentile and the maximum of the model's time for a case, in seconds:
`309 1.7 36 24.3 26.6` for this run, `309 2.3 36 26.1 30.9` for the same file under
`artifacts/study/test_opaque_names/` and `309 3.2 36 26.5 31.0` under
`artifacts/study/final_regression/`. On the MacBook Pro: `309 0.9 36 87.6 91.9` for
`artifacts/study/mac/7b_as_submitted/evidence.zip` and `309 0.9 36 317.9 347.7` for
`artifacts/study/mac/27b_all_features_ceiling45g/evidence.zip`. For a run in which no job called the model it prints the first three numbers only: `309 0.7 0` for `artifacts/study/test/baseline_reference_unsafe/evidence.zip`.

```bash
python -c "import json,sys,zipfile; f=sys.argv[1]; tok=sum(json.loads(l).get('completion_tokens') or 0 for l in open(f+'/rows.jsonl') if l.strip()); ms=sum(json.loads(l)['timings_ms'].get('c4_decode_ms') or 0 for l in zipfile.ZipFile(f+'/evidence.zip').read('records/run_records.jsonl').decode().splitlines() if l.strip()); print(round(tok*1000/ms))" artifacts/study/test/27b_all_features
```

Tokens per second: the tokens a model generated in a run (result rows) divided by its
decoding time (ledger). The command prints `71` for this run, `70` for the second run
(`artifacts/study/test_opaque_names/27b_all_features`) and `240` for
`artifacts/study/test/7b_as_submitted`; on the MacBook Pro `8` for
`artifacts/study/mac/27b_all_features_ceiling45g` and `28` for
`artifacts/study/mac/7b_as_submitted`.

```bash
python -c "import math,re,statistics as s,sys; v=sorted(float(x)/1000 for x in re.findall(r'total time = +([0-9.]+) ms', open(sys.argv[1], encoding='utf-8', errors='replace').read())); print(len(v), *(round(x,1) for x in (s.median(v), v[math.ceil(.95*len(v))-1], v[-1])))" mac_run_record/logs/step6_serve_27b_ceiling45g.txt
```

The time of one model call, from the log that the model server wrote on the MacBook Pro: the
number of calls, the median, the 95th percentile and the slowest call in seconds. It prints
`80 78.7 116.9 134.9` for this log and `103 16.6 28.8 34.2` for `step6_serve_7b.txt` beside
it. The workstation's runs did not keep that log.

The workstation's memory figures have no command in the repository. A loop in the shell that started the
run wrote one row about every three seconds from `Win32_OperatingSystem` (memory in use on
the computer), `nvidia-smi --query-gpu=memory.used,memory.total` and the two processes;
[artifacts/study/handin_regression/README.md](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/study/handin_regression/README.md)
names each column and its counter. The loop was not kept, so a new sample can be compared
with these figures, but no stored script regenerates them. The same holds for the MacBook
Pro: the shell of the agent wrote the three `step6_memory_samples` files in
[mac_run_record/logs/](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/mac_run_record/logs/step6_memory_samples_27b.csv) (time, memory in
use as the guard computes it on macOS, and the model server's memory by `top`), and the
loop is not stored.

```bash
python -m scripts.reply_screen artifacts/study/test/27b_all_features artifacts/study/dev/27b_all_features
```

This one counts a method's replies in stored runs and the different inputs they answer
(row NFR-11). For these two folders it prints `replies: 109`, `inputs stored: 109,
distinct: 109`, `malformed replies: 0`, 29 well-formed replies refused for their content,
and `met`. For `7b_as_submitted` in the same two places it prints 170 replies, 58 distinct
inputs (an input here is the case stored with an attempt, without its time and job name; with
the prompt as first submitted a retry stores the same case again, so 58 is the number of
cases), 12 malformed replies and `not met`
([artifacts/handin_checks/reply_screen.txt](https://github.com/MrHashMe/parser-repair/blob/main/validation_evidence/artifacts/handin_checks/reply_screen.txt)). The
tool calls a reply malformed when the linter refused it under the reason `not_json` or
`schema_violation`. The 12 (3 of 104 replies on the test set, 9 of 66 on the development set) are all of the second
kind and of one rule of content, a capture name that starts with `_`: they are well-formed
replies that the tool counts as malformed. Its 58 is rough too: it compares the stored case
alone, while the request differs with every retry, which also carries the attempt number and
the reason codes of the attempt before. Each of the 158 replies that the linter passed is stored
with the digest of its request, and all 158 digests differ (101 on the test set, 57 on the
development set); the requests of the 12 refused replies are not stored. So the record shows no
malformed reply for that model either, and the tool's `not met` comes from its two rough counts
(row NFR-11).

A run refuses to start if an engine differs from the lock files, and a run with the model also if the model server or the model file differs from the lock files (for the exploratory runs of a second model in section 3, a runner outside the repository replaced this check). A new run gives its jobs neutral names, so compare a model run with
[artifacts/study/test_opaque_names/](https://github.com/MrHashMe/parser-repair/tree/main/validation_evidence/artifacts/study/test_opaque_names);
`--descriptive-job-ids` repeats the naming of the scored run, and `C4_CONTEXT=none` selects
the prompt as first submitted. The model methods differ only in `LLM_MODEL_PROFILE` and
`C4_CONTEXT`, and the `environment.json` of each run with a model records the model and the features that they select. A run is void if a reference
repair is not accepted, or if a harmful repair is accepted or is not judged at all: a control
job that an error or the memory guard ends has refused nothing. The analysis also refuses a run whose reference repairs do not cover exactly the cases that the methods' rows mark as repairable, and a run that carries harmful repairs if a case with a reference repair has none; it does not check that every harmful variant of a case ran, and a run without controls is tabulated. Every stored test-set run with the 29 reference repairs holds all 244.
