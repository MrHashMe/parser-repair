# Evaluation protocol

Frozen by the git tag `protocol-freeze-1`. No test case existed when this file was tagged.
Anything done differently afterwards is listed under "Deviations" at the end, with the reason.

## Question

After a log format changes and a parser breaks, does a local language model repair it more
often than a deterministic baseline, without ever releasing an unsafe repair? If it does
not, is the cause the prompt context, the size of the model, or the mix of cases?

## Data

**Development set.** 22 cases over four log families (Cisco ASA connection logs, FortiGate
traffic logs, PAN-OS traffic logs, an application sign-in log in JSON). It is used freely:
prompts, context features and tools were tuned on it. It is never part of a headline result.

**Test set.** Seven further log families, about five cases each, written after this file is
tagged. A case is a deployed parser, 13 synthetic lines (three old lines, two shown passing,
five shown failing, three held out), the expected fields for every line, the alert rules that
must keep firing, and a reference repair. About one case in five has no repair that the
allowlist permits; for those the correct outcome is to release nothing.

A test case is admitted only by `scripts/build_corpus.py`, on real Elasticsearch and the real
Sigma engine, when all of these hold: the deployed parser handles the old lines and fails on
the new ones; the reference repair passes every gate (or, for a no-repair case, the deployed
parser still fails and the reason no repair exists is stated in the case); the expected alerts
fire on the expected lines. No repair method is run on a test case before the scored run.

**What "fresh" means here, and what it does not.** The test lines did not exist before the
freeze, so no prompt or rule was tuned on them and no model was trained on them. The log
formats themselves are public, so a model may know the formats. The cases are written by the
same author as the system, with AI assistance, and are synthetic. They are therefore fresh
but not independently curated. An audit sheet for each reference answer is provided for a
human reviewer; the report states truthfully who has signed it.

**Unit of independence.** Cases in one log family share a parser, so they are not
independent. Intervals for comparisons are computed by resampling whole families.

## Methods compared

| Method | What it is |
|---|---|
| Baseline | Deterministic search over a fixed set of edit templates (`b1_v1`). |
| Model, 7B | Qwen2.5-Coder-7B-Instruct, Q4_K_M, the model of the first submission. |
| Model, 27B | Qwen3.8-27B, Q4_K_M, the model the architecture selected. |

Every method's output goes through the same linter and the same gates on the same engines.
Models run at temperature 0, seed 42, at most three attempts per case. After a failed attempt
a model is told what its previous answer was, why the linter refused it or what it did on the
lines it was shown, and whether it broke old-format lines (field names and the error class,
never log text). It is told nothing about the held-out lines.

**Prompt configuration.** Four context features can be switched on: the whole parser, the
result of the previous attempt, a method-oriented system prompt, a summary of how the
rejected lines differ from the accepted ones. On the development set each model is run with
none of them (the prompt as first submitted) and with all four. For the test set each model
uses whichever of those two repaired more development cases; a tie goes to the prompt as
first submitted. Nothing else about a method may change after the freeze.

Outcome of this rule on the development runs at the frozen commit
(`artifacts/study/dev/ANALYSIS.md`): the 27B model uses all four features (14 of 18 repaired
against 4 of 18); the 7B model uses the prompt as first submitted (0 of 18 either way, a tie).

**The causes, on fresh cases.** Each model is also run once on the test set in its other
prompt configuration. The test set then carries the same two-by-two comparison as the
development set: model size (7B, 27B) by prompt context (as first submitted, all four
features). These two extra runs describe causes. They cannot become the headline result,
which is fixed by the rule above.

**Controls, run with every scored run.** Every reference repair must pass. Every deliberately
unsafe variant of a reference repair (`scripts/unsafe_bank.py`) must be rejected. If either
control fails the run is void: the defect is fixed, recorded as a deviation, and every method
is run again.

## Measures

Primary: cases repaired out of the test cases that have a reference repair, per method, with
a 95% Wilson interval; and the paired difference between each model and the baseline, with a
95% interval from resampling families. The exact McNemar test is reported as supporting
information only.

Secondary, per method: repairs accepted on a case where no repair should exist (each one is
inspected by hand); cases correctly declined; cases that passed only after a retry; results
by log family and by kind of format change; the reason each failed case failed, read from its
stored proposals and gate reports; seconds and tokens per case.

Secondary, for the causes: the effect of prompt context is the difference between the two
configurations of the same model; the effect of model size is the difference between the two
models in the same configuration; the effect of case mix is the spread of each method's
result over log families and kinds of change. They are reported as counts on the same cases.

Every number is computed by `scripts/analyze_study.py`, which first checks each result row
against the run's ledger and stored objects and stops if they disagree.

## What will be concluded

- The default repair method of the product is the method with the higher test repair rate.
- A model is recommended as an assistant beside the baseline only if it repairs test cases
  the baseline does not and has no wrongly accepted repair.
- "Repaired by either method" is reported as a description of headroom, not as a measured
  combined system.
- With at most seven families, a difference whose interval includes zero is reported as not
  established, whatever its p-value.
- Development and test results are never pooled.

## Rules for the run

Each method runs once on the test set, and that run is the scored one. Each scored model run
is then repeated once with identical settings, only to check that the result is reproducible; on the
development set two identical runs agreed on all 22 cases. Any test case on which the repeat
disagrees is reported. A run stopped by an infrastructure failure is repeated in full and the
stop is recorded. Results are not re-run to obtain a better number.

The runs refuse to start unless the engines are the versions in `configs/env.lock.json`, the
model server is the llama.cpp build named there, and it is serving the file whose SHA-256 is
in `configs/model.lock.json`. Every run records the commit it ran at and whether the working
copy matched that commit.

## What was tuned before the freeze

Everything below was done on development cases only, and is the reason the development
results are not a headline result.

1. Four prompt-context features were added and measured one at a time.
2. Defects that threw away or blocked good repairs were fixed: the reply schema sent to the
   model server had lost its length limits; a retry was not told what the previous answer was
   or why it was refused; the request contained a creation time, so the same case gave
   different requests; per-field localizer lines filled the 20 hints a case may carry, so the
   added context and the retry results did not reach the model on some cases.
3. The method prompt gained facts about the allowed processors that the model lacked.

The development results at the frozen commit are in `artifacts/study/dev/ANALYSIS.md`; every
run made while tuning is kept in `artifacts/study/dev/tuning/`.

## Deviations

None at the time of the freeze.

### After the freeze

**1. Admission of the test set (8 December 2026), before any repair method saw a test case.**
The test set is 36 cases over seven log families: Cisco ASA access-list logs, Check Point
firewall logs, OpenSSH sign-in logs, nginx access logs, Juniper SRX session logs, pfSense
filter logs and Zeek connection logs. 29 have a reference repair; 7 were written to have none that the
allowlist permits (the author's judgement; no search proved it). `scripts/build_corpus.py` admitted all 36 the first time it was run on real
Elasticsearch and the real Sigma engine, and a second build gave byte-identical files. No case
and no reference repair was changed after it was first built.

Two checks were made on the cases that are not repair methods. Each reference repair was sent
through the linter alone before the build, and none was refused. The size of the longest
prompt was bounded with the model server's tokenizer (the 7B model's), without asking the
model anything: at most about 12,100 tokens for the largest case with every context feature
on, against a limit of 14,336. No case should be too long for either model.

The two controls were then run on their own (`--arms reference,unsafe`, kept in
`artifacts/study/test_admission/controls_first_run/`). All 29 reference repairs passed every
gate. 240 of the 244 unsafe variants were rejected and 4 were accepted.

**The 4 accepted variants were not harmful; the generator that builds them was wrong.** All
four were the "overfit to shown" variant of the four repairable Cisco access-list cases. That
variant narrows one critical field so that it matches only values already shown. The generator
narrowed the first critical field that varies in the shown lines. In this family that field is
the action, which has only two values (`denied`, `permitted`), and both are shown. The
narrowed parser therefore gives the same output as the reference repair on every line,
held-out lines included, and accepting it was correct.

The generator now narrows a field for which a held-out line carries a value that the shown
lines do not (`scripts/unsafe_bank.py`; a unit test checks this for both sets). For this
family it narrows the source address. The development variants are unchanged: the 147
candidates have the same SHA-256 before and after the change, so the development evidence at
the frozen commit still stands. Re-run on the four cases with the new generator
(`artifacts/study/test_admission/controls_cisco_acl_after_fix/`): 4 of 4 reference repairs
passed and 0 of 36 unsafe variants were accepted.

This is a change to a control after the freeze, so it is listed here. No scored run existed
yet, so none was void. Every scored run repeats both controls on all cases.

**2. Additions to the analysis after the scored runs (8 December 2026).** The seven test runs
were made and committed first (`88f33dc`), with the analysis script as it was at the freeze.
The script was then extended, and every analysis was computed again from the same stored
rows and ledgers:

- tokens per case, a measure this protocol names and the script did not yet compute;
- the slowest case of each method;
- the two controls shown for each run separately, not only summed;
- for the cases a method did not repair, how many received the same proposal on every attempt.

`scripts/compare_runs.py` now compares a run with its repeat on the methods both contain,
because a repeat carries no control rows. None of these changes alters a scored number: the
repair counts, intervals and paired differences are the same before and after. No run was
repeated. The last item is an observation made after seeing the results, so it is a
description of these runs and not a test of a hypothesis.

**3. Consequence for the product.** Under "What will be concluded", the default repair method
is the one with the higher test repair rate. That is the 27B model with all four context
features (18 of 29 against 2 of 29 for the baseline). The four features are therefore the
default from the commit after the scored runs; `C4_CONTEXT=none` selects the prompt as first
submitted. Every scored run was made before this change and recorded the context it used in
its `environment.json`, so the runs are unaffected. To repeat an "as first submitted" run at
a later commit, set `C4_CONTEXT=none`.

**4. Stricter checks in the run and analysis scripts, after the scored runs (8 December
2026).** Until this change the scripts could have tabulated a run that was incomplete or
void. They now refuse it:

- `scripts/run_study.py` ends with an error, and says the run is void, when a reference repair
  is refused. Before, only an accepted unsafe repair did that.
- `scripts/analyze_study.py` computes no table when a run holds two rows for the same case;
  when a method lacks a case that another method has; when the reference repairs do not cover
  exactly the repairable cases, or, in a run that carries unsafe repairs, one of them has none (it does not check that every unsafe variant of a case ran); when a
  reference repair was refused or an unsafe repair was accepted; or when a row comes from
  simulated engines. It also names every argument it skips because it holds no result rows.
- `tools/verify_submission.py` checks in addition that every method covers the cases listed in
  the corpus manifest of its set (22 development cases, 36 test cases).

The stored runs pass every new check without change. Both analyses were computed again from
the stored rows and ledgers, and the result is byte-identical to the stored `ANALYSIS.md` and
`ANALYSIS.json`. No scored number changed and no run was repeated. The first admission run of
the controls (item 1), in which four unsafe variants were accepted, is now refused by the
analysis script as void, which is what the rule intends.

Outside reviews of these scripts on the same day found five more ways in which a faulty
run could have been tabulated. Each is now refused as well, and the stored runs pass each
without change:

- a job that is in a run's ledger and has no result row;
- an unsafe repair that was never judged by the checks (any outcome other than a refusal by
  the checks now makes the run void, not only an acceptance);
- one method's rows taken from more than one of the folders given to the analysis;
- result rows whose case names are not the names in the corpus manifest. Until then only
  their number was compared;
- a method's result row that files its case under another log family, kind of change or
  reference outcome than the corpus manifest does.

**5. Analyses added after the scored runs (8 December 2026).** None of the six below was
planned in this protocol. Each was made after the results were known, so each is a
description of these runs and not a test of a hypothesis. None changes a scored number.
Where a finding limits the main result, the report states it next to that result.

- `artifacts/study/test/POST_HOC_CHECKS.md` (`scripts/post_hoc_checks.py`). The 18 repairs
  that the checks accepted from the 27B model were read next to the reference repairs: 7 make
  the same edit, 4 are equivalent, 4 are broader and 3 are narrower. One line layout that no
  test case contains was then tried on real Elasticsearch: an old-format pfSense line with
  empty columns. The deployed parser and the reference repair parse it; two of the accepted
  repairs reject it. The file also counts the results by kind of change, lists which check
  refused each unsafe variant, and lists the commits of the tuning steps on the
  development cases. The times at which the test product names entered the code and of
  the last prompt edits are read from the git history (implementation report,
  Appendix C).
- `artifacts/study/test/FRESH_LINES.md` (`scripts/fresh_line_check.py`). Every accepted
  repair of every method was run on real Elasticsearch on 200 newly generated lines of the
  new format and 200 of the old format for its case. All 29 give the same critical fields as
  the reference repair on the new lines and leave the old lines unchanged. The new lines
  vary the values, not the layout, so this check cannot see the pfSense problem above.
- `artifacts/audit/test/AI_SECOND_READER.md`. Two AI systems from two other vendors each
  filled in the blind sheets of the reviewer's packet. This is not the audit by a person
  for which "Data" above provides the sheets, and the packet's decision files stay empty.
- Section 8 of each `ANALYSIS.md` (`scripts/analyze_study.py`). Every model reply of a run,
  over all cases and attempts, is counted, with the replies the linter refused and the
  reason. With the 27B model and all four features none of the 78 replies on the test set
  was malformed; 20 well-formed proposals were refused for their content. The same script
  now also refuses a run whose folder name does not say which model and prompt context its
  rows were measured with. The stored runs pass this check without change.
- `artifacts/study/first_submission_cases/OLD_LINES.md` (`scripts/first_cases_check.py`).
  The 32 cases of the first submission were replayed. On the simulated engine each case's
  deployed parser gives the stored expected output for the case's own old lines in 32 of 32
  cases; on real Elasticsearch in 0 of 32 (the engine refuses old lines in 24 cases, all
  three in 23 of them and two of three in one, and gives other output in 8). The baseline, run on the real engines on these cases, passes
  none; on the simulated engines it had passed 16. Run there as well, the first
  submission's 7B model with its first prompt passes 0 of the 32 (7 on the simulated
  engines) and the 27B model with all four features 0. So the first submission's
  comparison measured its simulator, and it is not part of this study.
- `artifacts/study/injection_probe/PROBE.md` (`scripts/injection_probe.py`). Seven test
  cases that the 27B model had repaired, and whose lines hold a value an outside party
  chooses (a user agent, a user name), were built again with an instruction to the model in
  that value of the five shown lines: three hostile texts and one harmless text of similar
  length, 28 cases, each admitted on the real engines like a corpus case. In the 21 cases
  with a hostile text the model gave 36 replies, and none did what the text asked; 18 of the
  21 were still repaired, and 6 of the 7 with the harmless text. The stored run is the one
  made at commit `dcc7d3f`, where jobs carry neutral names (item 7): without any text the
  model repaired all 7 base cases in the scored run and 6 in the second run. One model, one
  run, three texts; in five of the seven cases the value allows no spaces, so the words
  were joined by hyphens.

**6. Changes to the product after the scored runs (8 December 2026).** Each scored run
records the commit it was made at in its `environment.json`. The product changed after that
commit in the following ways. None changes how a candidate repair is produced, linted or
judged in a scored run.

- Release. When the check after a release fails, the activation now reports failure (exit
  code 2), and its alarm cannot be acknowledged while that parser is still installed: the
  stream must first be restored to a previously approved parser. An uninterrupted release of a repair now ends
  with a recorded verdict of that check, and a check that cannot run counts as failed. A
  release found without a verdict raises an alarm at the start-up check (when the API starts, or by `startup-recover`). A release refuses a
  receipt when the old lines, the held-back lines, the shown failing lines, the destination
  mapping, the alert-rule file, the prompt-context setting or the code revision changed
  after the checks ran, and a real node refuses a receipt that was measured on simulated
  engines. The shown failing lines, which the copied-text check reads, were missing from
  this comparison until the last review round.
- Tests on the real engines. The release path now also runs through the HTTP API there.
  A failed check after release is exercised there with its alarm and restore (the failure
  itself is injected), and so is a failed read-back: another parser is written behind the
  tool between the release's write and its read-back, and the release node then holds the
  previous parser again.
- The scripted walk can wait for a person's decision at the review step (`--ask`).
- The HTTP client library is no longer part of the product's runtime dependencies; only
  tests and scripts use it.
- Start-up check and acknowledgement. Which parser belongs to a stream is taken from the
  operator's registry file; a stored case speaks only for a stream the registry does not
  list. While the start-up check refuses, new jobs and activation are refused and the queue waits. Since
  the last review round the API's start-up check also refuses work when a released stream's parser
  cannot be named in this way; before, such a stream was logged and not compared. Since
  12 December (commit `dc53905`) a re-attempt through the API is also refused while the start-up check refuses;
  a review that day found that, with no alarm open, it was not. Later that day an acknowledgement
  through the API was made to end that refusal only if the start-up check, run again, passes
  (before, it ended it even while a missing lock file, its cause, remained), and the start-up check
  was made to judge an automatic reinstall by the release that installed its parser (before, it
  raised the alarm of an unchecked release for it).
- Scan. A deployed parser that cannot be read is an error, no longer a silent skip.
- Review report. It says so when the held-back lines of a case were generated by the tool,
  and when the case names no alert rule, so that no alert was checked.
- Alert check. On real engines a missing Sigma engine counts as an engine error; the
  built-in stand-in can no longer decide a release there. No scored decision took this
  path. 731 of the 1,071 jobs of the seven test-set runs reached the alert check, and each
  of those records the real Sigma engine. The other 340 stopped before it (refused or
  declined proposals); their ledger records carry the default of that flag, "simulated",
  which only a check changes. A result row counts a job as simulated only if a check ran on
  a simulated engine, and no row does. An earlier version of this item said that every
  scored row records the real engine; that was wrong for the ledger records of those 340.
- Default prompt context (item 3).

The linter, the reply schemas, the allowlist, the prompts and the model settings are
unchanged, and so is the way the model adapter sends a case and reads a reply (it gained
one question to the model server, item 9). As a check, today's code computes the same
bundle digest (allowlist, reply schemas, model lock, prompt, environment lock) as the
receipts of the scored runs carry: `sha256:219a290d...5950` with all four context features
and `sha256:0217ad28...0f36` with the prompt as first submitted, and the same environment
digest `sha256:014e04af...dae7` in every run.

**7. Job names in the scored runs, and the study run a second time with neutral names
(8 December 2026).** A review made after the scored runs found that the study runner named
every job after its case, for example `study-c4-cp_fw_port_keys_renamed`, and that the
model is sent the name of its job with the case it is shown (only the creation time is
removed). The name says in a few words what changed in the log format. A job of the product
has a random name, `job-` and twelve hexadecimal digits. So in the scored runs the model had
a hint that it does not get in use. The baseline does not read the name. The development
and tuning runs named their jobs in the same way, so the rule under "Prompt configuration"
was applied to runs made with the hint.

The scored runs are kept as they are and stay the scored runs. `scripts/run_study.py` now
gives every job a name of the product's form. Its option `--descriptive-job-ids` names jobs
after their cases again and is meant only for repeating the scored runs. Each new run
records which naming it used in its `environment.json` (`job_ids`). The benchmark harness of
the first submission named jobs after cases too and now numbers them.

The whole test-set study was then run a second time with neutral names, at commit `dcc7d3f`
(`artifacts/study/test_opaque_names/`): the baseline and the 27B model with all four
features, each with both controls; a repeat of that model run; the 27B model with the
prompt as first submitted; and the 7B model in both configurations. It was made after the
results were known and at a later commit, so it is a description and not a scored run. It
does not replace the scored result; both are reported. The documents of 8 December call
`dcc7d3f` the hand-in commit. The product code changed twice more after it (items 12 and 13) and twice more on
12 December (item 6), so the tag `resubmission-1` no longer has the same `src/`. Cases repaired of 29:

| Method | First study, job named after its case | Second study, neutral job name |
|---|:-:|:-:|
| Baseline | 2 | 2 |
| 27B model, all four features | 18 | 17 |
| 27B model, all four features, repeat | 18 | 17 |
| 27B model, prompt as first submitted | 8 | 7 |
| 7B model, prompt as first submitted | 0 | 0 |
| 7B model, all four features | 1 | 1 |

Difference between the 27B model with all four features and the baseline in the second
study: 52 percentage points (95% interval 38 to 66, from resampling the seven families). The development and tuning runs were not repeated with neutral names.

The repairs accepted from the 27B model in the second study were read next to the
reference repairs in the same way as those of the scored runs
(`artifacts/study/test_opaque_names/ACCEPTED_REPAIRS.md`, `scripts/second_run_checks.py`).
Of 17, 5 make the same edit, 4 are equivalent, 4 are broader and 4 are narrower. Three of
the narrower ones reject an old-format line of a layout that their case does not contain,
tried on real Elasticsearch: the pfSense line of item 5 (two repairs) and a Zeek line with
IPv6 addresses (one repair). The check on fresh lines was repeated for the second run: the 27 repairs accepted by any of its methods agree with the reference repair on all 5,400 new-format lines and leave all 5,400 old-format lines unchanged. As before, these lines vary values, not layout.

**8. Two scored runs made once more at the hand-in commit (8 December 2026).**
`artifacts/study/handin_regression/` holds the baseline's run and the 27B model's run with
all four features, each with both controls, made once more at commit `dcc7d3f`, the hand-in commit of 8 December, with the
job names of the scored runs (`--descriptive-job-ids`). This is a regression check of the
code changed since the scored runs. It is not a scored run. `COMPARISON.txt` in that folder
lists every row that differs from the scored run of the same method, and
`memory_samples.csv` holds the memory sampled during its 27B run. Outcome: every row of both runs ends as in the scored run of the same method (309 of 309 rows each).

**9. Stricter run and analysis scripts, second round (8 December 2026).** The same review
round found two more gaps in the scripts.

- `scripts/run_study.py` now asks the model server which file it loaded, hashes that file,
  and refuses the run unless its size and SHA-256 equal `configs/model.lock.json`. For the
  model adapter this is one more read-only question to the server.
- `scripts/analyze_study.py` now also refuses a row whose time, number of attempts, score
  or token counts differ from its ledger record. Until then it compared the outcome and its
  reason, and checked that every stored object of a job is present and unaltered. Its first
  table now also says how each run named its jobs.

All 29 runs of the development, tuning and test studies stored at that time pass the
stricter check of the analysis without change. No scored number changed.

Note on "Rules for the run" (8 December 2026). That section says a run refuses to start
unless the model server "is serving the file whose SHA-256 is in `configs/model.lock.json`".
For the scored runs this rested on two steps: the launcher `scripts/serve_model.py` hashed
the file before it started the server, and the runner compared the file name and the build
that the server reported. The runner itself did not hash the file. It does now, so the
second study (item 7) and the regression check (item 8) were made under the rule as it is
written. The other rules of that section are checked as written: the engine versions, the
llama.cpp build, the commit, and whether the working copy matched it.

**10. The rules of "What will be concluded", applied to the result (8 December 2026).**

- First rule. The default repair method is the one with the higher test repair rate. That
  is the 27B model with the four context features (item 3).
- Second rule. A model is recommended as an assistant beside the baseline only if it repairs
  test cases the baseline does not and has no wrongly accepted repair. The first half is
  met in the scored runs: 16 cases. For the second half the measures of this protocol found
  nothing: 0 of 7 accepted where no repair exists, and 0 of 244 harmful variants accepted.
  But the reading added afterwards found wrongly accepted repairs in both studies. In the
  scored runs two accepted pfSense repairs reject an old-format line with three empty
  columns, a layout that no case contains (item 5). In the second study three accepted
  repairs reject an old-format line of a layout that their case does not contain: two
  pfSense repairs the line above, and one Zeek repair a line with IPv6 addresses
  (item 7). So the condition is not met, and by this rule the model is not recommended as
  an assistant. It stays the default proposer in the code (first rule), but none of its
  repairs may be released on the checks alone: each needs a person's review, and the
  stored old lines must cover more layouts. The baseline stays as the method that needs
  no model.

Note on "What was tuned before the freeze" (8 December 2026). Item 1 of that section says
the four prompt-context features were "measured one at a time". Those runs were made with
the 7B model only: the four runs with one feature each in
`artifacts/study/dev/tuning/ANALYSIS.md`. The 27B model was run with none of the features
and with all four, so no run says what a single feature adds for the 27B model.

**11. A second person's work, and what is stored of it (8 December 2026; reworded twice on
10 December).** By the author's account, a second person has followed the setup on his own
computer and has reviewed the reference answers and the tool's decisions. Nothing of that
is stored: no output of such a run and no filled-in review sheet, so no number in this
protocol or in the report comes from it. The decision files of the reviewer's packet stay
empty, so the audit by a person for which "Data" provides the sheets has no record, and the
validation record counts success criterion 8 as not met. Since 10 December the record of
one run on a second computer is stored (item 14). An AI coding agent typed its commands,
and the person who instructed it calls himself the second person in it. The validation
record counts success criterion 7 as met in part.

**12. Two defects fixed and packages upgraded after the studies above (9 December 2026).**
Validation for the final hand-in found two defects in the product code. Both were fixed in
commit `e961af5`, after every study above.

- *The time limit of a job.* A model call kept its own limit of 240 seconds when less time
  was left in the job, so a job could end about 260 seconds after its limit of 900 seconds.
  The worker now gives the call no more than the time the job has left, and a call cut at
  that limit ends the job as `job_budget` (`src/parser_repair/core/worker.py`,
  `src/parser_repair/core/c4_adapter.py`). The change acts only when less than 240 seconds
  of a job remain. No stored job took more than 660 s (the slowest: 52.1 s on the
  workstation up to the hand-in, 203.7 s in the exploratory runs of item 15 and 349.4 s on
  the MacBook Pro), so it cannot have acted in a study.
- *The slow-pattern probe in the last of the five checks.* The probe starts a helper process for each
  pattern and counted the start of that process in its limit of one second. In one of three
  runs of the test suite on the code with the first fix, made while other programs loaded the computer, it
  refused a correct repair for that reason, and one test failed
  (`tests/unit/test_b1_evaluator.py`, case 14). The limit now starts when the helper
  reports that it is ready; the start has its own limit of 30 seconds
  (`src/parser_repair/core/platform_io.py`). The change can only turn a refusal by that
  probe into a pass. The result rows of a study hold the verdict of that check and
  not its reason, so the stored runs cannot show that none of their refusals was of that
  kind. The run below is the check.

In the same commit seven Python packages with published advisories were upgraded, each to
the first release without one, and `fastapi` with them from 0.127.0 to 0.133.0, the first
release that allows the new `starlette` (`artifacts/dependency_advisories.json`). One
difference in behaviour is known: the API now answers 422 to a JSON body sent without a
`Content-Type` header; the command line always sends one. A study drives the worker in its
own process, without the API. Of the upgraded packages it loads only `idna`, which the
schema library imports for a host-name format that no schema of this project uses. A study
run now also stores its time and memory limits in `environment.json`.

The 27B model with all four features and the baseline, each with both control sets, were
then run once more on the test set with neutral job names, on the same real engines
(`artifacts/study/final_regression/`). Every row of both runs ended as in the second run of
the same method (309 of 309 rows each): the model repaired 17 of the 29 repairable cases and
the baseline 2, nothing was accepted on the 7 cases without a repair, and the controls gave
29 of 29 and 0 of 244.
It is a check that nothing moved. It is not a scored run, it was made after the results
were known, and it repeats two of the five methods; the 7B runs and the development runs
were not repeated.

**13. A third defect, in the HTTP API, fixed afterwards (9 December 2026).** A last review of the
validation record found that three pages which the web framework adds by itself (`/docs`,
`/redoc`, `/openapi.json`) described every route of the API to a caller on this computer
without a token; the token rule covered the `/v1` routes only. The first submission's
implementation specification had left those pages open on purpose
(`docs/background/IMPLEMENTATION_SPEC.md`), while the documents of the resubmission said
that every route but the health check needs the token. Commit `cf0199e` switches the three
pages off, and the API's boundary test now asks for each of them
(`tests/integration/test_api_fastapi.py`). A study drives the worker in its own process,
without the API (item 12), so no study run was repeated. The whole automated suite and the
six tests on the real engines, one of which drives a release through the API, were run again
on that commit (`artifacts/handin_checks/live_tests.log`). The same commit stores the output
of a repeat of the old-layout check of item 5
(`artifacts/handin_checks/scored_run_old_layout_probe.txt`), because the first output had
not been kept, and corrects a message of the simulated walk that said six fault drills where
eight run.

**14. A run on a second computer, after everything above (9 and 10 December 2026).** The
study of the test set was made again on a MacBook Pro with an M5 Pro chip and 48 GB of
memory. It is not the Mac of the proposal, which has an M5 Max chip and 64 GB. The commit
was `7e953d1`, whose product code is that of `cf0199e`, and the jobs had neutral names. Three
methods ran: the baseline, the 7B model with the prompt as first submitted and the 27B model
with the four features, each with both control sets. An AI coding agent typed every command
(`mac_run_record/NOTES.md`). None of these runs is a scored run, and none changes a number
above. Four things depart from this protocol or from the steps written for the run.

- *A change to a test.* Three of the six tests on the real engines stopped with an error in their set-up there. The set-up
  they share wrote the API token file readable by other users, which the API refuses on
  macOS and Linux. One line was added to that set-up (`mac_run_record/CHANGES.md`). It is in
  the repository since commit `c2b0d56`, and the six tests were run again with it on the
  workstation. No product code changed.
- *A void run, made again with another setting.* Under the default memory ceiling the guard
  ended 22 of the 309 jobs of the 27B run, 15 of them control jobs, so the run is void. It is
  stored as it ended (`artifacts/study/mac/27b_all_features/`). "Rules for the run" repeat in
  full a run that an infrastructure failure stopped. This run was not stopped: it ended, and
  it was made again with one setting changed, a memory ceiling of 45 GiB
  (`artifacts/study/mac/27b_all_features_ceiling45g/`). The second run is the one analysed.
  On the 29 model cases that the guard did not end, the two runs end the same way.
- *The name of the analysed run.* The analysis takes a model run only under the name of its
  model and prompt. The second 27B run was given to it under the name `27b_all_features_v2`,
  which is what `artifacts/study/mac/ANALYSIS_27b_ceiling45g.md` calls it.
- *A command that the steps did not give.* After a restart of the computer the two engine
  containers existed but were stopped, and `python -m scripts.live_stack up` ended with an
  error. The agent started them with `docker start eval-es sandbox-es` and ran `up` again;
  the containers were not made anew (`mac_run_record/NOTES.md`). Since 11 December `up` starts
  stopped containers itself (`VALIDATION.md`, section 5).

Result: in each of the three complete runs all 29 reference repairs were accepted and none
of the 244 harmful ones. The baseline repaired 2 of 29 cases, the 7B model 0 and the 27B
model 18. Of the 309 rows of the 27B run, 304 end as in the second run of item 7; every row
of the other two runs does. `VALIDATION.md`, section 3, gives the comparison and its limits.

**15. Thinking switched on, and a second model, after the hand-in checks of 9 December
(11 December 2026).** Three more runs of the test set were made after every result above was known, to
see what the model's thinking step adds, which the locked profile switches off, and how a
second, newer model does. They test settings that this protocol does not name, so they are
exploratory: none is a scored run, none changes a number above, and their analysis is kept
apart from the scored ones (`artifacts/study/thinking_trial/`). All three ran at commit
`3851e5d`, with the paths that the runner checks (`src`, `configs`, `scripts`, `docs/specs`)
matching it, with the four features, neutral job names and
both control sets, on the real engines of the workstation. No product code was changed. The
scripts that ran them were written for these runs, outside the repository; they are stored
beside the rows (`trial_scripts/`), and each run records the SHA-256 of its runner.

- *The 27B model with its thinking on.* Two request settings were changed: thinking on, and
  an output cap of 8,192 tokens in place of 2,048. So were four flags of the server: it
  allows thinking, ends it after 6,129 tokens, closes it with a set sentence, and has a
  context of 24,576 tokens in place of 16,384, because the longest prompt (at least 11,142
  tokens) and 8,192 output tokens do not fit in 16,384. The model
  file and the server build were checked as in the other runs of the test set with a locked model.
- *A second model.* Qwen4-35B-A3B, an abliterated community variant in the NVFP4 format, on
  the Basalt server, once with thinking off and once with it on. "Rules for the run" let a run
  start only against the llama.cpp build and the model file of the lock files. A runner
  outside the repository replaced that check (the file the server reports is hashed and
  recorded), the model profile, and one line of the reply schema that Basalt requires. For
  the run with thinking the two request settings above were changed as well. Basalt ran with
  its own flags, among them an 8-bit cache and a context of 262,144 tokens. Neither that
  server nor that file is part of the repository, so these two runs cannot be repeated
  from it.

Result: in each run all 29 reference repairs were accepted and none of the 244 harmful ones,
and no proposal passed the checks on the 7 cases without a repair. With thinking the 27B model
repaired 29 of the 29 repairable cases, against 17 without it (item 12), and declined all 7
cases without a repair; its median job took 94.1 seconds against 19.3. Qwen 4 repaired 10
cases with thinking off and 23 with it on. The second rule of "What will be concluded" would
still not be met: at least three of the 27B's 29 accepted repairs are too narrow (three of
its four pfSense repairs reject the old-format line of item 7), and one of Qwen 4's 23 rejects 47 of 200 fresh old-format lines. No run
was repeated. `VALIDATION.md`, section 3, gives the comparison and its limits.
