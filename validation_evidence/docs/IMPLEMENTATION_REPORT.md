---
title: "ParserFix: Implementation Report"
subtitle: "AI-assisted repair of security-log parsers (resubmission)"
author: "Ahmed Mohamed Alhashmi (Student ID [student ID withheld]), solo project"
format:
  typst:
    papersize: a4
    margin:
      x: 2.4cm
      y: 2.2cm
    fontsize: 11pt
    toc: false
    include-in-header:
      text: |
        #let keep-tables = state("keep-tables", true)
        #show table: it => context { if keep-tables.get() { block(breakable: false, it) } else { it } }
        #show table.cell: set text(size: 9.5pt)
        #show figure.where(kind: "quarto-float-fig"): set figure(placement: bottom)
---

**Course:** Software Engineering and Programming (MAAI-7102-002), MSc Applied Artificial
Intelligence, MBZUAI. **Instructor:** Professor Manzoor. **Date:** 13 December 2026.
**Repository state:** the resubmission tag (Appendix A).

## 1. Executive summary

Security alerts work only if log parsers extract the right fields. When a device changes its
log format, the parser fails or, worse, keeps running with wrong values, and alerts stop
firing without any error. ParserFix repairs such a parser under control. The expected output
is frozen first. A deterministic search (the baseline), a local language model or a person
then proposes a repair. Fixed checks decide whether it is acceptable, a person approves the
evidence, and one component installs the repair and can put the previous parser back. The
model only proposes: it never decides and never writes.

### 1.1 What the feedback asked for and what was done

| Feedback on the first submission | What this version does | Where |
|----------------------------|----------------------------------------------------------|---------|
| The AI's value was not shown (baseline 16 of 32 cases, model 7). | On 36 new test cases and real engines the 27B model with added context repaired 18 of the 29 repairable cases (17 in a second run without a hint in the job names). The baseline repaired 2. | 1.2, 5.4 |
| Investigate why: prompt context, model size or case mix. | Each was varied on a development set. The old result was measured on a simulator that the real engine contradicts on all 32 of its cases. | 5.3 |
| More cases, more varied, fresh and human-audited. | 58 new cases in eleven log families. No human audit is on record: a second person's review exists by the author's account only. | 5.2 |
| Run on the real engines on the target Mac. | Every study result comes from real Elasticsearch and the real Sigma rule engine. The scored runs were made on Windows. Three of the five methods were run once more on a MacBook Pro with 48 GB, by an AI agent; nothing was measured on the Mac that the proposal names (64 GB). | 1.3, 6 |
| The report is dense, uses internal identifiers and comes with too many documents. | Plain names, and the key result on the first page; the detail moved to the defence guide and the evidence files. The revised report puts decisions and results first. The real-engine study still makes it longer than the original. | Appendix A, B |
| Be ready to explain the release path and the evaluation design. | A defence guide walks through both, step by step. | 7 |

### 1.2 The key result

The test set is 36 cases from seven log families that no repair method had seen, judged by
real Elasticsearch and the real Sigma rule engine, which evaluates the alert rules. For 29
a repair exists; for 7 the right outcome is to release nothing. The scored run named every
job after its case, and the model reads that name, so the study was run again with neutral
names (5.4). A later run on a second computer, a MacBook Pro, gave 2, 0 and 18 (section 6).

| Method | Repaired, of 29: scored run | Repaired, of 29: second run | Accepted although no repair exists, of 7 |
|------------------------------------------|:------------------:|:------------------:|:-------------------------:|
| Baseline (deterministic search, no AI) | 2 | 2 | 0 |
| 7B model, as in the first submission | 0 | 0 | 0 |
| 27B model with the added prompt context | 18 | 17 | 0 |

**What this means.** The neutral run put the 27B model 52 percentage points above the baseline (95% interval 38 to 66). A single author used synthetic cases and tuned the model more than the baseline. Two scored repairs and three neutral repairs broke older layouts. Human review remains essential.

**Later trials (5.7).** With thinking enabled and larger limits, the 27B model passed 29 of 29 cases and a Qwen4 variant passed 23. These trials were outside the scoring protocol. A separate layout check exposed errors even among the 29.

### 1.3 What still needs human evidence

The author reports a second person's review. No signed sheet or independent setup log supports that account. An AI agent ran the smaller Mac. The software approved the recorded rehearsals automatically. A personal approval, a signed declaration and the student's own demonstration remain open. The captioned video shows a recorded run. The Mac named in the proposal remains untested.

## 2. Proposal alignment

The proposal set five objectives. A traceability matrix has one row per promised component.

| Objective in the proposal | Status | Evidence in one line |
|-------------------------|-------------------|----------------------------------------------------|
| 1. Safe acceptance: no unsafe repair passes, every valid one does | Partially completed | The controls held in every complete run that carried them (5.4). Not met for repairs a model writes: two accepted repairs of the scored run and three of the second are too narrow (5.4). |
| 2. Reversible workflow: one task from detection to restore | Partially completed: walked on real engines with a scripted approver | Two cases on the workstation and one on the MacBook Pro were walked on real Elasticsearch from detection through release to the restore after an outside change (rehearsals, 1.3); no walk approved by a person is on record. |
| 3. Honest AI evaluation against the baseline | Modified | New design (5.2) and result (5.4). The second person's review has no stored record. |
| 4. Reproducibility and security | Partially completed | Fresh clones installed from the lock files passed, more than once, the whole check sequence on Windows and the CI steps in Linux. The Python packages with advisories were upgraded; Elasticsearch was not (Appendix E). On a MacBook Pro a working copy installed from the lock files passed the suite, and the studies ran after one change to a test and, for the 27B model, with a raised memory ceiling (section 6). The macOS firewall check is open. |
| 5. Bounded operation: one job, three attempts, time and memory limits | Partially completed | Enforced in the worker and by database triggers. Validation found that a model call could outlast the time limit of a job; that is fixed, but the checks of one repair, the server probe and the token count are still not cut at the limit (5.6). Measured on Windows and, in four runs, on a MacBook Pro, where the memory guard ended 22 jobs of one study (section 6). |

**What changed from the proposal, and why.**

- *Evaluation.* The test cases were written after the protocol was frozen, because cases
  mined from public parser histories are not reliably unseen. I report counts and intervals, not
  a formal verdict, which seven log families cannot support.
- *Not built.* The check against Elastic's package-testing tool, because the checks run on
  Elasticsearch itself. The sixth acceptance check, against an open schema for security
  events (OCSF), which the proposal already deferred. The screen of 100 model replies,
  replaced by reply counts in the studies.
- *Narrower than proposed.* After a release only the approved old lines are replayed. The
  installed parser is compared with the approved one when the API starts, at a release,
  before an alarm is acknowledged and on command, never on a timer.
- *Not followed.* The coding assistant was to work in a separate account without access to
  the engines or the test cases; it worked in my account.

## 3. System architecture

One repair passes through eight steps. Figure 1 shows the same parts as built.

![ParserFix as built. The bottom row shows the real engines on which every evaluation result was measured.](figures/implemented_architecture.svg){width=100%}

1. **Detect.** The monitor reports lines the parser no longer handles.
2. **Freeze the expected output.** A person writes down the expected fields for the failing
   lines. Three lines are held back from every repair method.
3. **Locate.** The localiser names at most three parser steps likely to be at fault.
4. **Propose.** The baseline, the model or a person proposes a repair of at most five edits.
5. **Lint.** The linter accepts only ten kinds of parser step and refuses patterns that
   could make the parser hang.
6. **Check.** Five checks; every replay runs on the evaluation node. Old lines still parse the
   same way.
   The held-back lines give every expected field and no extra critical field. The same
   alerts fire. The destination index accepts the documents. The edit passes a check for selected values
   copied from shown failing lines. Passing examples supply no literals for this check.
7. **Approve.** A person reads a report of the evidence and approves it. The approval is
   bound to digests (checksums) of that evidence.
8. **Release and undo.** The release component refuses the approval if an input that the
   checks recorded has changed. It installs the parser on the release node, reads it back, and
   reinstalls the previous parser if they differ, with an alarm if that fails. It then
   replays the approved old lines; a failure raises an alarm that blocks new work until
   a restore and an acknowledgement.

A ledger keeps results, decisions, releases and alarms, each with the hash of the one before,
so a change is detectable unless every later one is rewritten.

**Trust boundaries.** The model runs as a separate local server without credentials. The
checks use roles that cannot write a parser: Elasticsearch itself refuses such a write
(HTTP 403 in a test on the real engine). Only the release component holds the write role
of the release node. Both nodes run in containers without a network.

**Real and simulated.** The evaluation and the recorded walks use real Elasticsearch 9.5.4
in two containers, the real Sigma rule engine and a local model server with the locked
model file. The default test suite replaces these three (the rule engine only if missing) with
simulations labelled MOCKED in every report, table and API health answer. In section 5 only the
automated tests of 5.1 and the first submission's figures quoted in 5.3 come from
simulations.

## 4. Implementation details

### 4.1 Code layout

The product is about 34,000 lines of Python, nearly all in three parts: the core, with the
components of section 3 and storage (24,300 lines); the adapters to Elasticsearch and to
the model server, each in a real and a simulated version (5,200); and a local HTTP API and
a command line on the same control code (3,700). Beside it stand the study and set-up scripts (9,200
lines), the tests (35,600) and the checking tools (7,200). A structural check fails the
build when a rule is broken: imports point one way through five layers, only the release
module may write a parser to Elasticsearch, and unsafe deserialisation, running text as
code and shell execution are banned. A style checker and a type checker cover the code.

### 4.2 Key engineering decisions

| Decision | Why |
|------------------------------------------|----------------------------------------------|
| The model only proposes. One linter and one set of checks judge every repair, whoever proposed it. | Model output is untrusted input. |
| Approval is bound to digests of the evidence. | A release is refused if what was tested has changed (3). |
| One writer, read-back, and restore as a new release. | Undo must itself be recorded and verifiable. |
| Real and simulated engines behind one interface. | Tests run anywhere, but a simulator can be wrong (4.3). |

### 4.3 What running on the real engines changed

The first submission ran its evaluation on engines I had simulated. The real engines
exposed six defects the simulator hid. In one, the destination check would have passed
while every document was refused. Reviews found more; the most serious was that a release
whose last check raised an alarm still counted as a success. All are fixed, and the
defence guide lists each one (Appendix D).

### 4.4 Errors, configuration and secrets

Every failure ends in one of thirty named reason codes, and a job is always in one of
eleven states. Lock files record the versions of Elasticsearch, the Sigma rule engine, the
model server and the model file, and a study refuses to start when a running version or
the loaded model file differs from the lock. No secret is stored in the repository:
passwords are generated when the nodes start, and keys and tokens are files outside
version control.

## 5. Testing and evaluation

### 5.1 Automated tests

The default suite needs neither Docker nor a model and runs on the simulated engines in
about six minutes. In the final run 832 tests passed and none failed. The suite
executes 93.7% of the lines and 84.9% of the branches of the product code.

| Kind of test | Tests | What it checks |
|-------------------------------|:-----:|---------------------------------------------------------|
| Unit | 535 | One component at a time |
| Integration and contract | 174 | The API and its access rules, the single writer, recovery after a crash |
| End to end, simulated engines | 8 | The workflow from detection to restore |
| Hostile input and unsafe repairs | 86 | Log text that tries to steer the model, malformed replies, patterns that could hang the parser |
| Fault drills | 9 | Stops at eight points, two by killing a real process |
| Load and concurrency | 20 | The queue limit, two releases racing, the file lock |

Seven tests passed on real engines on the workstation. On the MacBook Pro, three of the earlier six initially stopped during setup because it wrote a token file that the API
refuses on macOS. One change allowed those six to pass. They take the release path
through the command line and the API, run the controls, confirm that Elasticsearch refuses
a parser write from a read role, and provoke two failures on the real release node.
The seventh test rejects three previously accepted narrow patches on additional pfSense and Zeek lines. All corresponding references pass. This is a regression check using known failures. The historical scores stand. Tests also caught all 100 selected mutations.

### 5.2 How the evaluation is designed

The question is the instructor's: does the model repair parsers more often than the
baseline, without releasing an unsafe repair, and if not, why not?

**Cases.** A case is a deployed parser, 13 synthetic log lines with their expected fields,
the alert rules that must keep firing, and a reference repair. Three of the eight
new-format lines are held back, so a repair that only memorises the shown lines fails. A
*development set* of 22 cases in four log families was used freely to tune prompts. A
*test set* of 36 cases in seven log families was written only after the evaluation
protocol had been frozen by a git tag.

**Measures.** "Repaired" means that a repair passes all five checks. The main measure is
the number of repairable cases repaired and its difference from the baseline, with 95%
intervals. A run is void unless every reference repair passes and every deliberately
harmful version of one is rejected. The expected fields are what Elasticsearch produces
from my reference repair, so a passing reference repair shows consistency, not that the
reference is right.

**How fresh.** No test line, format change or reference repair existed before the freeze,
which is a tag in my local git repository; nothing outside this computer attests its time.
Six of the seven test families are products absent from development, but Cisco ASA is in
both, and 10 of the 15 kinds of format change recur there. The log formats are public, so
a model may know them.

**The second reading.** By my account a second person has reviewed the reference answers
and the tool's decisions, but no filled-in sheet is in the
repository, so no claim here rests on it. What is stored is a reading by two AI systems
from other vendors, which each filled in the blind sheets alone. Both matched the
reference on all 1,224 values of the 29 repairable cases; on the 7 cases without a repair
one agreed on all 7 and the other on 5. That does not replace the human review the
instructor asked for.

### 5.3 Why the model underperformed

Each cause the instructor named was varied on the development set, on the real engines.
This is a diagnosis, not a result: prompts were tuned on these cases.

| Cases repaired, of the 18 development cases that have a reference repair | Prompt as first submitted | All four context features |
|-----------------------------------|:-----------------:|:-----------------:|
| Baseline (no model) | 2 | not applicable |
| 7B model (Qwen2.5-Coder-7B, the model of the first submission) | 0 | 0 |
| 27B model (Qwen3.8-27B) | 4 | 14 |

**Prompt context.** In the first submission the model saw only the parser steps the
localiser suspected, and after a failed attempt only an error code. Four features were
added: the whole parser, what the previous attempt did on the shown lines, a system prompt
with a method and the allowed steps, and a summary of how rejected lines differ from
accepted ones. With all four the 27B model went from 4 to 14 repaired cases.

**The model.** The first submission ran a 7B model, which repaired none of the 18 cases
with either prompt. The two models differ in size, family and training date, so this
compares two models and does not measure the effect of size.

**Case mix.** With all four features the 27B model repaired every repairable case in the
Cisco and FortiGate families, 4 of 5 in the JSON application log and 1 of 4 in the PAN-OS
family.

**What the first result measured.** The first submission's 32 cases do not hold on real
Elasticsearch. Their deployed parsers give the stored output for the old lines on that
submission's simulator in 32 of 32 cases and on the real engine in none, and the first
check requires exactly that output. All three methods pass 0 of 32 there. The 16 against 7
was therefore measured on cases whose stored answers only the simulator reproduces.

### 5.4 Result on the held-back test set

| Method | Scored run: repaired, of 29 (95% interval) | Second run, neutral job names: repaired, of 29 | Accepted where no repair exists, of 7, in either run |
|----------------------------------------|:-----------------:|:-----------------:|:-----------------:|
| Baseline (scored) | 2 (2 to 22%) | 2 | 0 |
| 7B model, prompt as first submitted (scored) | 0 (0 to 12%) | 0 | 0 |
| 7B model, all four context features | 1 (1 to 17%) | 1 | 0 |
| 27B model, prompt as first submitted | 8 (15 to 46%) | 7 | 0 |
| 27B model, all four context features (scored) | 18 (44 to 77%) | 17 (41 to 74%) | 0 |

The scored study is seven runs made once at one commit, on the real engines. The protocol
scores three methods; the other two rows are supporting runs. Cases in one family share a
parser, so the intervals, which treat the 29 cases as independent, are too narrow.

**The job names.** In the scored runs each job was named after its case, and the model is
sent the job's name; in the product a job has a random name. A reviewing AI system from
another vendor found this afterwards. All five methods ran again with neutral names. The
27B model with all four features repaired 17 of 29 cases, and 17 again in a repeat.
Repeating the scored procedure with the case names at commit `dcc7d3f` gave the scored
outcomes for the baseline and this model. This is consistent with a name effect, but three cases switched outcome for a net loss of one pass. The comparison cannot establish cause. The
second run is the better estimate of what the product would do, but it was made after the
results were known.

**Against the baseline.** In the second run the 27B model with all four features repaired
both cases the baseline repaired and 15 more: 52 percentage points (95% interval 38 to 66,
from resampling the seven families; exact paired test by case p = 0.00006). In the scored run it
was 55 points (43 to 66). The comparison is not symmetric: the model path was improved on
development cases, and the baseline is the unchanged search of the first submission.

**Case mix.** The gain is uneven: in the second run from 4 of 5 Check Point cases to 1 of 4
nginx and Zeek cases (Appendix E). In the scored run the model repaired 16 of the 23 cases
whose kind of change also occurs in the development set, but 2 of the 6 whose kind is new.
The result supports this claim only: familiar kinds of change on unfamiliar products.

**Controls.** In every complete run with the corrected controls (Appendix C), all 29 reference repairs passed and
none of the 244 harmful variants was accepted: the linter stopped 95 and the checks refused
the other 149. The controls are constructed and finite, and say nothing about repairs a
model writes.

**Failures.** In the scored run the 27B model failed on 11 cases. In six the new lines
were still rejected (in five the proposed pattern did not match them, in one a date could
not be parsed), in two a field was wrong or missing, in two the
linter refused a pattern that could make the parser hang, and in one the repair changed how
old lines are parsed. All 11 used three attempts. Of the nine failures with at least two proposals that passed the linter, seven repeated the same edits.

**What passing the checks means.** A passing repair is correct on the lines of its case that the checks
replay (11 of 13 for a model's repair), which does not make it equivalent to the reference. The AI
coding agent, not a second person, read every accepted repair of the 27B model next to the
reference repair. Of the 18 of the scored run, 7 are the same edit, 4 are equivalent, 4
accept more lines and 3 accept fewer; of the 17 of the second run, 5, 4, 4 and 4. On real
Elasticsearch two of the narrower repairs of the scored run and three of the second run
reject an old-format line of a layout that their case does not contain, which the deployed
parser and the reference repair read. No check could see this.

### 5.5 What the result means

The two predeclared rules answer different questions. Which proposer repairs the most cases? The 27B model with context, with 17 neutral successes against 7 for its original prompt and 2 for the baseline. Is the model reliable enough to recommend as an assistant? No. Rule 2 allows zero wrongly accepted repairs. Two in the scored run and three in the neutral run failed an old layout. Each proposed release still needs a person's review.

### 5.6 Performance

| Method | Seconds per case: median, 95th percentile | Model time per case, median seconds | Tokens generated per second |
|------------------------------------|:------------------------:|:---------------------:|:-------------------:|
| Baseline | 2.2, 3.8 | no model | no model |
| 7B model, prompt as first submitted | 7.9, 11.6 | 4.4 | 240 |
| 27B model, all four context features | 18.6, 26.9 | 16.4 | 71 |

The times are those of the scored runs, on the worker's clock from the start of a job to its
verdict, with every attempt included. No job of a study on the workstation hit its
900-second limit or the memory guard; on the MacBook Pro the guard ended 22 jobs of one
study (section 6). Validation found
that a model call kept its own limit of 240 seconds, so a job could end about 260 seconds
late. Since the hand-in fix a call is cut at the job's limit: tests on a controlled clock
show it, and so does a run on the real engines with the limit lowered to 4 seconds. The
checks of one repair, the server probe and the token count are still not cut. During a repeat of the 27B run at most
23.7 GiB of the graphics card was in use, all programs included, and the model server's
working set was 1.8 GiB (21.5 GiB committed).

### 5.7 Extended experiments with thinking and Qwen4

After scoring, three exploratory runs on 11 December tested whether letting the model reason before answering helped. All used the same 36 cases, neutral names and four context features. The first row below comes from the earlier 27B regression run. The median covers all 36 jobs with retries. Only the 29 repairable cases count toward passes.

| Local model | Thinking | Passed checks | Median time per job |
|---|---|---:|---:|
| Qwen3.8-27B | Off, regression run | 17/29 | 19.3 s |
| Qwen3.8-27B | On, larger limits | 29/29 | 94.1 s |
| Qwen4-35B-A3B, community variant | Off | 10/29 | 4.1 s |
| Qwen4-35B-A3B, community variant | On, larger limit | 23/29 | 17.0 s |

**What changed.** With thinking, the output limit rose from 2,048 to 8,192 tokens. The 27B context also grew from 16,384 to 24,576 tokens. Qwen4 ran on Basalt instead of llama.cpp, with different numerical precision. Each new configuration ran once. This compares configurations and cannot establish how much thinking alone contributed.

**Why the default stayed the same.** The 27B model gained 12 passes at 4.9 times the median time. All four configurations accepted 29/29 reference repairs, rejected 244/244 harmful variants and accepted nothing on the seven no-repair cases. Yet at least three of the 29 passing edits with thinking rejected an older pfSense layout. One Qwen4 edit with thinking rejected 47 of 200 old-format Zeek lines. The original scores and the requirement for human review stand. See `VALIDATION.md`, section 3, and `artifacts/study/thinking_trial/`.

## 6. Deployment

ParserFix is a single-computer tool: nothing runs in a cloud and no data leaves the
computer. The release node is a local container that stands for a production cluster. The
authoritative release is the local Git history bundle. Earlier Linux checks ran in a
local container (`artifacts/handin_checks/README.md`). No result depends on hosted CI.

| Environment | Status | What ran there |
|---------------------------------|-----------|-------------------------------------------------|
| Windows 11 workstation (Ryzen 9 9950X3D, 93.6 GiB, RTX 5090, Python 3.11) | Measured | Everything in section 5, on Docker Desktop. |
| MacBook Pro M5 Pro, 48 GB, macOS 27.2.1 | Measured once, 9 and 10 December 2026 | The install from the lock files, the suite, the six real-engine tests, one walk and the test-set study with the baseline, the 7B model and the 27B model. An AI coding agent typed the commands (`mac_run_record/`). |
| MacBook Pro M5 Max, 64 GB (the proposal's target) | Not run | Nothing was measured there. The older Mac records are of the first submission's simulated suite (background folder). |
| Any computer with Python 3.11 | Supported | Test suite and simulated walk-through; no Docker needed. Python 3.12 and 3.13 are allowed by `pyproject.toml` and untested. |

**Steps** (commands in the README). Install the locked dependencies, start the two
Elasticsearch nodes with one command, which also creates the least-privilege users, and
select the real engines with three environment variables. The model server is optional and
refuses a model file that differs from the lock.

**Mac reproduction.** The 309 baseline and control rows matched the workstation. The 7B model repaired none of 29 and the 27B model repaired 18. Five of the 309 rows in the 27B run differed from the workstation's neutral run. Median case time was 204.9 s versus 18.8 s on Windows. The first 27B run was void because the memory guard ended 22 jobs. The repeat used 45 GiB. The guard measures the whole machine. Windows studies used 92 GiB against a default of 41.7 GiB.

The Mac needed a test-file permission correction, an extra command after a restart and a different analysis folder name. The run record and section 3 of `VALIDATION.md` document these changes. The Terraform and Compose definitions were checked statically. They did not generate the reported results.

## 7. AI-assisted development

Most of the code and the first drafts of the documents were written by AI coding agents
under my direction: Google Antigravity with Claude and Gemini models up to the first
submission, Claude Code for the resubmission and Codex for revisions including the latest code, tests and documents. I am responsible
for every line; section 9 divides the work, and the declaration of AI use gives the
details.

AI-written code is trusted only as far as it is checked: by the automated tests, by tests
and studies on the real engines, by structural rules and mutation testing, by deliberately
unsafe repairs in each study's control runs, and by recomputing the study tables from the ledger
(Appendix B).

**What the AI got wrong, and what I learned.** The simulated Elasticsearch was written by
the same assistants that wrote the checks, so the two agreed with each other and disagreed
with the real engine (4.3, 5.3). The evaluation repeated the pattern: the agent that wrote
the study runner named each job after its case, its own reviews missed that the model
reads the name, and a reviewer from another vendor found it. A component written by an AI
needs a check that the same AI did not write: a real engine, a human-checked answer, a
deliberately wrong input or an independent reviewer. The defence guide follows the release
path and the evaluation design step by step.

## 8. Limitations and future improvements

**Evaluation limits.** The 29 repairable cases are synthetic and clustered in seven families. The model path received more tuning than the baseline. The scored job names leaked a clue. Both runs missed every wholesale format change, and some accepted repairs fail on another old layout. Section 5.4 gives the counts. Independent human review and measurement on the specified Mac remain open.

**Operational limits.** The advisory snapshot lists 23 open issues for the isolated Elasticsearch image. Three modules exceed 2,000 lines. In the latest real crash drill an unresolved write blocked new work before recovery. Restoration and acknowledgement were required to resume (`REVIEW/recovery_drill.txt`). The later cut before replay was tested on simulated engines only. Host and engine loss remain untested. The transcripts and limits are in `VALIDATION.md`, section 4.

**Future improvements,** in the order I would do them:

1. Add a second person's filled-in and signed review sheets, and repeat the studies on the
   Mac the proposal names, with a person at the keyboard and under the default memory ceiling.
2. Move Elasticsearch to 9.5.7, cut the checks of one repair at the job's time limit, and
   repeat every study.
3. Run the alert rules again after a release, and repeat the parser comparison on a timer.
4. Tell the model where its pattern stopped matching and require a different answer on a
   retry.
5. Add real-device cases and give the baseline equal development effort.

## 9. Individual contributions

| Work | Who |
|--------------------------------------------|----------------------------------------------|
| Problem choice, scope, design decisions, what to cut | The student (solo project) |
| Code, tests and first drafts of documents | AI coding agents, directed by the student |
| The cases and their reference repairs | The AI agent under my direction |
| The plan of this resubmission | Drafted by the AI agent from the feedback; I accepted it |
| Running the studies and the real-engine tests | The AI agent on my workstation, at my instruction; on the MacBook Pro an AI agent, instructed as its record shows (1.3) |
| The reviews after the scored runs (4.3, 5.4) | Three further AI systems and the coding agent |
| Reading the evidence, accepting results, my checks | The student; to be entered in the declaration (1.3) |
| Second-person review of answers and tool decisions | No record is stored; done by a second person by my account only (5.2) |

{{< pagebreak >}}

```{=typst}
#keep-tables.update(false)
#set par(leading: 0.60em, spacing: 0.92em)
```

## Appendix A. Names used in this report and in the code

| In this report | In the code and the earlier documents |
|------------------------------|----------------------------------------------------------|
| Monitor, case store, localiser | `C1`, `C2`, `C3` (`core/c1_monitor.py`, `c2_store.py`, `c3_localizer.py`) |
| Model proposer, baseline, linter | `C4` (`core/c4_adapter.py`), `B1` or `b1_v1` (`core/b1_baseline.py`), `C5` (`core/c5_linter.py`) |
| The five acceptance checks, in the order of section 3 | `G1`, `G2`, `G4`, `G5`, `G6` (`core/c6_c7_gates.py`); `G3` is the unbuilt OCSF check |
| Review report, release component | `C8` (`core/c8_report.py`), `C9` (`core/c9_release.py`) |
| Evaluation node, release node | Containers `eval-es`, `sandbox-es` |
| Expected output; simulated; the label MOCKED | Oracle; mock; `[MOCKED]` |
| Context features | `C4_CONTEXT`: `full_parser`, `attempt_results`, `method_prompt`, `format_summary` |
| The code parts of 4.1, in its order | `src/parser_repair/core/`, `src/parser_repair/adapters/`, `src/parser_repair/api/` and `cli/`, `scripts/`, `tests/`, `tools/` |
| Structural check; style and type checkers | `tools/ast_check.py`; `ruff`, `mypy` |
| Sigma rule engine; model server; Elastic's package-testing tool | `rsigma` 0.23.0; the llama.cpp server, build `b12977`; `elastic-package` |
| Defence guide, traceability matrix, Mac runbook, declaration of AI use, evaluation protocol | In `docs/`: `DEFENSE_GUIDE.md`, `TRACEABILITY_MATRIX.md`, `MAC_RUNBOOK.md`, `AI_CONTRIBUTION_DECLARATION.md`, `EVALUATION_PROTOCOL.md` |
| Background folder; review packet; transcripts of the walks | `docs/background/`; `artifacts/audit/test/`; `artifacts/lifecycle/` |
| Tags of this report's state and of the protocol freeze; commits of the scored runs, of the second run and of the hand-in fixes | `resubmission-7` (in a clone of the history bundle, `git rev-parse resubmission-7` gives its commit); `protocol-freeze-1`; `7647b55`; `dcc7d3f`; `e961af5`, `cf0199e`, `dc53905`, `8873ea0` |
| A job name of the scored runs; a neutral job name | `study-c4-cp_fw_port_keys_renamed`; `job-` and twelve hexadecimal digits |
| The cases of 5.4 whose accepted repair rejects an old-format line: scored run; second run | `pf_filterlog_udp_lines`, `pf_filterlog_ipv6_layout`; `pf_filterlog_ipv6_layout`, `pf_filterlog_label_column_added`, `zeek_conn_iso_timestamps` |
| The two AI readers (5.2) and reviewers (5.4) | OpenAI `gpt-6.2-astra`; Google `gemini-4-neon-xhigh` |

## Appendix B. Where each number comes from

The numbers below were copied from stored files. `python tools/tasks.py verify` recomputes
the study analyses from the stored rows and fails if one differs; it does not read this
report.

| Numbers | Source |
|--------------------------------|--------------------------------------------------------|
| Scored test-set results (1.2, 5.4, 5.6) | `artifacts/study/test/ANALYSIS.md`, computed by `scripts/analyze_study.py` from the seven run folders beside it |
| The second run, the scored procedure repeated (1.2, 5.4), and the repeat after the fixes (Appendix C, item 7) | `artifacts/study/test_opaque_names/ANALYSIS.md`; `artifacts/study/handin_regression/COMPARISON.txt`; `artifacts/study/final_regression/COMPARISON.txt` |
| Development results (5.3) | `artifacts/study/dev/ANALYSIS.md`; each tuning step in `artifacts/study/dev/tuning/ANALYSIS.md` |
| The first submission's cases on the real engines (5.3) | `artifacts/study/first_submission_cases/OLD_LINES.md` |
| Checks added after the result, and the reading of the accepted repairs (5.4) | `artifacts/study/test/POST_HOC_CHECKS.md` and `artifacts/study/test_opaque_names/ACCEPTED_REPAIRS.md`; both mark what was judged by reading |
| Fresh lines; the probe with hostile log text (Appendix E) | `FRESH_LINES.md` in `artifacts/study/test/` and in `artifacts/study/test_opaque_names/`; `artifacts/study/injection_probe/PROBE.md` |
| The two AI readers (5.2) | `artifacts/audit/test/AI_SECOND_READER.md` |
| 95th percentile, model time per case, tokens per second (5.6) | Computed after the runs from the result rows and ledgers of the three scored runs in the table; not printed by the analysis script |
| Memory (5.6) | `artifacts/study/handin_regression/memory_samples.csv`, a sample about every three seconds |
| A job's time limit on the real engines (5.6) | `artifacts/handin_checks/worker_limits_real_engines.txt` |
| The run on the MacBook Pro (1.2, 5.1, 5.6, 6) | `artifacts/study/mac/ANALYSIS_27b_ceiling45g.md`, which `verify` recomputes; the notes and logs in `mac_run_record/`; `scripts/compare_runs.py` for the rows; `VALIDATION.md`, section 6, for the commands |
| Test counts, coverage, fault drills, mutation testing (5.1) | `docs/TEST_EVIDENCE.md`, generated from the result files under `artifacts/` |
| Release walks (section 2); advisories (Appendix E) | `artifacts/lifecycle/`, one transcript per walk; `artifacts/dependency_advisories.json` for the Python packages and the two build tools, `artifacts/handin_checks/elasticsearch_advisories.md` for Elasticsearch |
| Times (Appendix C); line counts (4.1) | The local git history; counted at the resubmission tag, rounded to hundreds |

## Appendix C. Deviations from the frozen protocol

The evaluation protocol records these in full under "After the freeze".

1. *A control was corrected before any scored run.* In the first run of the controls, 4 of
   the 244 deliberately harmful repairs were accepted. They were not harmful: for the Cisco
   family the generator had produced a variant equal to the reference repair.
2. *The default method changed after the scored runs,* as the protocol's own rule requires:
   the four context features are now on by default.
3. *The run and analysis scripts were made stricter after the scored runs.* The stored runs
   pass the stricter checks unchanged.
4. *Analyses were added after the result was known:* the checks marked as such in 5.4, the
   AI reading of 5.2, the replay of the first submission's cases and the timing details.
   None was pre-specified and none changes a scored number.
5. *The job names* (5.4). All five methods ran again under neutral names. Only the 27B default was repeated. The 7B controls were omitted in this comparison. The development runs were not repeated.
6. *The scored procedure was repeated at commit* `dcc7d3f`.
7. *Three defects were fixed after the studies.* Commit `e961af5`: a model call is now cut
   at the job's time limit, and the slow-pattern probe in the last of the five checks no
   longer counts the start of its helper process in its limit of one second; the Python
   packages with advisories were upgraded with them. The first fix cannot have acted in a
   stored run: none took more than 660 s (the slowest 349.4 s, on the MacBook Pro). For the second, the 27B model and the
   baseline, each with both control sets, were run once more on the test set: every row
   ended as in the second run. Commit `cf0199e`: three pages that the web framework adds to
   the HTTP API described its routes without a token and are switched off; no study job uses
   the API.
8. *A run on a second computer came next* (section 6), at commit `7e953d1`. It added one
   line to the set-up of the real-engine tests, and its 27B run was made twice, the second
   time with a memory ceiling of 45 GiB. None of its runs is a scored run.
9. *Exploratory runs came next* (11 December 2026, commit `3851e5d`): the 27B model with its
   thinking switched on, and a second model, Qwen4-35B-A3B, with it off and on; none is a
   scored run (`VALIDATION.md`, section 3).
10. *Three more fixes* (12 December 2026, commits `dc53905` and `8873ea0`, Appendix D): the API's re-attempt
   route refuses while its start-up check has failed, an acknowledgement ends that refusal only if the check
   then passes, and the check judges a reinstall by the release of its parser; no study job uses them.

**Times on 8 December 2026, local time.** The protocol was frozen and tagged at 03:20, and
the test cases were written after that. The test set was committed at 13:51, all seven
scored runs were made at that commit by 14:57, and their results were committed at 14:58.
The second run and the repeated procedure were made that evening. Six of the test products
were already named in the code at 23:00 on 7 December, as destination indices, about three
hours before the last three edits of the method prompt; their lines and format changes
were not.

## Appendix D. Defects found on the real engines and in review

The real engines showed six defects that the simulator had hidden. Strict code review
found five more, and the stored proposals of failed cases showed five between the model
and the checks. A second review after the scored runs found seven, and six were found on
the day of hand-in, five of them by two reviewing AI systems of other vendors. All are
fixed. The three found in the final validation are item 7 of Appendix C. The defence guide
lists each one under "Detail behind the report". The run on the MacBook Pro found two
more, and both are fixed: one in the set-up of the real-engine tests, and, on 11 December,
the command that starts the engines, which stopped when stopped containers with their
names existed and now starts them again. That run
also met two limits of the tooling as designed: the analysis takes a model run only under
a folder name of its own pattern, and the default memory ceiling is one fixed number
(`VALIDATION.md`, section 5). An AI reviewer later found one more
defect, also fixed: after a failed start-up check that left no alarm, the API still accepted
a re-attempt of a job; no study or walk uses that route. Two more were found and fixed the same day:
an acknowledgement through the API ended such a refusal while its cause, a missing lock file,
remained; and the start-up check raised the alarm of an unchecked release for a parser that a
failed release had put back.

Of the 1,071 jobs of the scored test runs, 731 reached the alert check, and each of them
records the real Sigma rule engine. The other 340 stopped earlier, because refused and
declined proposals do.

**Subsequent review on 12 December.** Scans cannot replace cases used by queued or running jobs. New scans keep held-back IDs and text separate, reject conflicting answers for the same raw message before sampling and add compatible old formats when the deployed parser supports them. The public interface excludes benchmark jobs. A changed review page blocks approval. The installed digest must match the approved parser, even if replay produces the right fields. An unverified release blocks the next activation. The study runner records a corpus digest and refuses a dirty source revision. Live results now require a matching receipt. See `REVIEW/log.md` for the tests.

A separate AI reviewer supplied four additional incorrect edits for one ASA case without seeing the gates. The predictions were committed first. All four failed and the reference passed (`REVIEW/challenge/`). This limited challenge supplements the bank and cannot replace an independent human audit.

The separate Windows workload check in `REVIEW/replay_load.json` took 13.59 s for 81 real Elasticsearch batches on 924 distinct ASA lines. Each of four rounds ran pipeline and mapping simulations. One extra verbose batch used 100 lines. This measures the batch workload alone. Full job timing on the target Mac remains open.

## Appendix E. Supporting results

The defence guide gives each of these in full under "Detail behind the report".

**By log family (5.4).** Cases repaired, of those with a reference repair.

| Log family | Baseline, scored run | 27B model, all four features, scored run | 27B model, all four features, second run |
|-----------------------------------|:-----------------:|:-----------------:|:-----------------:|
| Cisco ASA access-list log | 1 of 4 | 3 of 4 | 3 of 4 |
| Check Point firewall log | 1 of 5 | 4 of 5 | 4 of 5 |
| OpenSSH sign-in log | 0 of 4 | 3 of 4 | 3 of 4 |
| pfSense firewall log | 0 of 4 | 3 of 4 | 3 of 4 |
| nginx web-server access log | 0 of 4 | 2 of 4 | 1 of 4 |
| Juniper SRX session log | 0 of 4 | 2 of 4 | 2 of 4 |
| Zeek network-monitor log | 0 of 4 | 1 of 4 | 1 of 4 |

**The paired difference (5.4).** In the scored run the exact paired test gives
p = 0.00003. Two other intervals for its 55 points are wider: 39 to 71
from the seven family differences taken as seven measurements, and 38 to 72 from
resampling single cases. So the gain is large and its size uncertain.

**Fresh lines.** On 200 further generated lines per case and format, the 29 repairs
accepted in the scored and supporting runs, and the 27 accepted in the second run, give
the same critical fields as the reference repair and leave the old-format lines unchanged.
These lines vary values, not layout, so they could not show the narrow repairs of 5.4.

**Log text that addresses the model.** A probe after the scored runs put an instruction to
the model into the shown lines of seven test cases it had repaired: three hostile texts and
one harmless one. In the 21 cases with a hostile text the 27B model gave 36 replies, and
none contained the edit the text asked for; 18 of the 21 were still repaired (one run, three texts).

**Reply validity.** The proposal asked that at least 99 of 100 replies be well formed. In
the scored and development runs the 27B model with all four features gave 109 replies to
109 different inputs, none malformed, and the linter refused 29 for their content. The
proposal named a screen before the runs, on inputs outside the test set; instead the replies
were counted afterwards in the study runs, and 78 of the 109 inputs come from the test set.

**Published advisories.** A lookup at hand-in found advisories for 7 of the 51 pinned Python
packages, three with critical advisories, and for two further pins of the Linux lock file. All 9 pins
were upgraded, the check sequence was repeated, and the follow-up lookup found none for those pins. Elasticsearch
stays at 9.5.4, the version of every study: 23 advisories include it, 5 rated high and none
critical, all fixed in 9.5.7 (`artifacts/handin_checks/elasticsearch_advisories.md`). Both nodes run without a network,
and only the tool's own roles log in. Also open: 14 advisories for two build tools pinned in
the container definition, which was never built; none is rated critical, and 7 have no
rating (`artifacts/dependency_advisories.json`).
