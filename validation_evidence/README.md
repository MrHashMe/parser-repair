# ParserFix

ParserFix repairs a security-log parser after a device changes its log format. A repair is
proposed by a deterministic search or by a local language model. Fixed checks then decide
whether it is acceptable, a person approves the receipt of that test, and one component
installs it and can put the previous parser back. The model only proposes; it never decides
and never writes.

Start with the [implementation report](docs/IMPLEMENTATION_REPORT.pdf) (the system, the key
result and its limits in plain language). The other documents:

| Document | What it is for |
|---|---|
| [Architecture diagram](Updated_Architecture.pdf) | The system as built, its interfaces, and what changed from the design. |
| [Proposal-to-implementation matrix](docs/TRACEABILITY_MATRIX.md) | What was proposed, what was built, what changed and why. |
| [Testing and evaluation evidence](docs/TEST_EVIDENCE.md) | Test counts, coverage, fault drills and study results, generated from the result files, and an index of every evidence file. |
| [Validation record](VALIDATION.md) | The acceptance criteria and their thresholds, the tests, the evaluation of the AI component, the measured non-functional results and the limits, each with a link to its evidence file. |
| [Evaluation protocol](docs/EVALUATION_PROTOCOL.md) | The question, the data rule and the measures, fixed before the test cases were written. |
| [Study results](artifacts/study/test/ANALYSIS.md) | The numbers of the scored study, computed from the stored evidence. The second run has its own page ([ANALYSIS.md](artifacts/study/test_opaque_names/ANALYSIS.md)). |
| [Defense guide](docs/DEFENSE_GUIDE.md) | The release path and the evaluation design, step by step, with the code locations. Its last part holds the detail behind the report's appendices. |
| [Demonstration script](docs/DEMO_SCRIPT.md) | The commands shown in the video. |
| [Run on a Mac](docs/MAC_RUNBOOK.md) | The steps of the run on a Mac, and what happened when they were carried out on a MacBook Pro (M5 Pro, 48 GB) on 9 and 10 December 2026. The record of that run is in [mac_run_record/](mac_run_record/NOTES.md). Nothing was run on the Mac that the proposal names (M5 Max, 64 GB). |
| [Contribution and AI usage](docs/AI_CONTRIBUTION_DECLARATION.md) | Who did what, and which tools were used. |

## Which revision to use

The local history bundle is authoritative. Its tag `resubmission-7` adds the exploratory comparison
to the reports on 13 December. The tested code is unchanged. The previous hand-in `resubmission-6` points to `909a4d1`. Earlier Mac records
refer to `7e953d1`. Use the bundle for Git-dependent runs. The source ZIP has no Git history.
Start in the package folder and run these commands before the install below.

```bash
git clone ParserFix_Implementation_history.bundle parserfix
cd parserfix
git checkout --detach resubmission-7
git rev-parse HEAD
```

Compare the result with the commit in the package README and ZIP comment. The public
repository may lag this copy. The first install needs Internet access or a complete package cache. After installation the short check runs offline. Run
`python -m scripts.simulated_walkthrough --headless` and recompute the stored results below.
Use a separate checkout for reproductions so the supplied evidence remains intact.

## Findings and limits

36 held-back test cases from seven log families, judged by real Elasticsearch 9.5.4 and the
real Sigma engine `rsigma` 0.23.0. For 29 of them a repair exists; for 7 the right outcome is
to accept nothing.

| Method | Repaired, of 29 | Accepted although no repair exists, of 7 |
|---|:-:|:-:|
| Baseline (deterministic search, no AI) | 2 | 0 |
| 7B model with the prompt of the first submission | 0 | 0 |
| 27B model with the added prompt context (now the default) | 18 | 0 |

In each of these three runs all 29 reference repairs passed the checks and none of 244
deliberately harmful repairs was accepted. The numbers are computed from the stored evidence
in [artifacts/study/test/ANALYSIS.md](artifacts/study/test/ANALYSIS.md).

In these runs every job was named after its case, and the model is sent the name of its
job. The name says in a few words what changed in the log format, a hint the model does not
get in use. A review found this after the scored runs. The study was therefore run a second
time at commit `dcc7d3f` with neutral job
names (`artifacts/study/test_opaque_names/`,
not a scored run): baseline 2 of 29, 7B model with the prompt of the first submission
0, 27B model with the added prompt context 17.

The final validation ([VALIDATION.md](VALIDATION.md)) then found three defects in the
product code. Two were fixed after both runs of the test set (commit `e961af5`): a model call could
outlast the time limit of a job, and a safety probe counted the start of its helper process
in its own limit. The packages with published advisories were upgraded in the same commit,
and the 27B model and the baseline were then run once more on the test set
(`artifacts/study/final_regression/`): every row ended as in the second run. The third
defect was fixed after that (commit `cf0199e`): three pages that the web framework adds to the
local API described its routes to a caller on this computer without a token. They are
switched off. No study job uses the API, so no study was repeated for it; the automated
suite and the six tests on the real engines were run again. A fourth defect, found on
12 December by an AI reviewer, is fixed too: after a failed start-up check that left no
alarm, the API still accepted a re-attempt of a job; it now refuses one. No study job or
walk uses that route; the suite, a new install, the CI steps in Linux and the six tests on the
real engines were run again at the commit of that fix, `dc53905`. Two more, found the same day,
are fixed as well: an acknowledgement through the API ended such a refusal even while its cause,
a missing lock file, remained; and after a release failed its read-back and the earlier parser
was put back, the next start-up check raised the alarm of an unchecked release for it. The
refusal now ends only when the start-up check, run again, passes, and a reinstall is judged by
the release that installed its parser. The suite, a new install, the CI steps in Linux and the six
tests on the real engines passed again at the commit of those two fixes, `8873ea0`.

Three of the five methods were then run on a second computer, a MacBook Pro with an M5 Pro chip and 48 GB of
memory, at commit `7e953d1` (`artifacts/study/mac/`, not a scored run): baseline 2 of 29, 7B
model with the prompt of the first submission 0, 27B model with the added prompt context 18.
In each of these three runs all 29 reference repairs passed the checks and none of the 244
harmful ones was accepted. Four things qualify that run. An AI coding agent typed every
command that its record holds. The 27B figure is from a second attempt: the first run is
void, because the memory guard ended 22 of its 309 jobs under the default ceiling. The 18
repairs accepted there were not probed for being too narrow: 14 are the edits accepted on
the workstation, two of them among those shown there to be too narrow, and the other four
were not read. And a case took about eleven times as long as on the workstation. The record is in [mac_run_record/](mac_run_record/NOTES.md), and
[VALIDATION.md](VALIDATION.md), section 3, says what it shows and what it does not.

The first submission reported the opposite order (baseline 16 of 32 cases, model 7) on
simulated engines. Those cases do not hold on real engines: on real Elasticsearch the
deployed parser of every one of the 32 fails the case's own old lines. Run there, the
baseline passes 0 of the 32, the first submission's 7B model 0 and the 27B model 0
([OLD_LINES.md](artifacts/study/first_submission_cases/OLD_LINES.md)).

One stored record names someone other than the author: the run on the MacBook Pro. The
person who instructed the AI agent there is named in the record and calls himself the second
person, for the review; he also says there that the author does the testing
([mac_run_record/HOST.md](mac_run_record/HOST.md)). The agent typed every command that the
record holds, and the record holds no review by a person; the review sheets in
`artifacts/audit/test/` are empty. The validation record therefore counts the criterion on
a second machine as met in part and the criterion on a second person's review as not met.
Reported by the author, without a record: a second person has also followed the setup on
his own computer and has reviewed the reference answers and the tool's decisions. No number
here comes from that. The MacBook Pro is not the Mac that the proposal names (M5 Max,
64 GB). The older Mac records are of the first submission's simulated suite
([records](docs/background/Mac_Verification/README.md)).

Not done: a release approved by a person (the recorded walks are scripted, with a
placeholder approver; `--ask` makes a walk wait for a person's decision).

How far the result reaches: the cases are synthetic, were written by an AI coding agent
under the author's direction, and are scored against the author's own reference repairs. The
model path was improved on development cases and the baseline was not. So the result shows
that the approach works on these formats against that baseline, not how often it would work
in the field.

"Repaired" means that a repair passed every check on the lines of its case, not that it
equals the reference repair. Two analyses made after the scored runs, outside the frozen
protocol, look at that gap. Of the 18 repairs accepted from the 27B model, 7 are the same
edit as the reference, and 2 of the others reject an old-format pfSense line with empty
columns, a layout that no line of their cases has
([POST_HOC_CHECKS.md](artifacts/study/test/POST_HOC_CHECKS.md)). In the second run 3 of the 17
accepted repairs reject an old-format line of another layout
([ACCEPTED_REPAIRS.md](artifacts/study/test_opaque_names/ACCEPTED_REPAIRS.md)). On 200 further generated
lines per case, with new values in the same layouts, all 29 repairs accepted in the scored
and supporting runs (20 in the three runs of the table, 9 in two supporting runs) gave the
same critical fields as the reference repair and left the old-format lines unchanged
([FRESH_LINES.md](artifacts/study/test/FRESH_LINES.md)), and so did the 27 repairs accepted
in the second run ([FRESH_LINES.md](artifacts/study/test_opaque_names/FRESH_LINES.md)). An
accepted repair is therefore a candidate for a person's review, not a finished fix.

A small probe, also made after the scored runs, put instructions addressed to the model into
a value an outside party controls (a user agent, a user name) in the lines the model is
shown, on seven test cases it had repaired. None of the model's 36 replies did what a text
asked, and 18 of the 21 cases were still repaired, against 6 of 7 with a harmless text of
similar length ([PROBE.md](artifacts/study/injection_probe/PROBE.md)) and 6 of 7 without
any text in the second run (its result rows). It is one run with three texts.

After the hand-in checks of 9 December, on 11 December 2026, three exploratory runs switched on the 27B
model's thinking step, which the locked profile switches off, and tried a second, newer
model (Qwen4-35B-A3B on the Basalt server) with it off and on, each with the added prompt
context and neutral job names (`artifacts/study/thinking_trial/`, not scored runs). With
thinking on, with larger output and context limits, the 27B model repaired 29 of 29, against
17 with the locked profile, and declined all 7 cases without a repair; a case
took about five times as long (median 94.1 s against 19.3 s), and at least 3 of its 29
repairs are still too narrow: they reject an old-format pfSense line of another layout. Qwen 4 repaired 10 with thinking off
and 23 with it on. In each run all 29 reference repairs passed and none of the 244 harmful
ones. It is one run of each, made after every result was known, and the product still runs
with thinking off. [VALIDATION.md](VALIDATION.md), section 3, says what was changed for
these runs and what they show.

## What you need

| To do this | You need |
|---|---|
| Run the test suite and the simulated walk-through | Python 3.11 and Git, nothing else. Python 3.12 and 3.13 are allowed by `pyproject.toml` and untested. |
| Run on the real engines | Docker, the Elasticsearch 9.5.4 image named in `configs/env.lock.json` (pulled once while online), and the `rsigma` 0.23.0 binary. |
| Run the language model | `llama-server` from llama.cpp build `b12977` (release v1.1.1; the build is named in `configs/env.lock.json`) and the model file named in `configs/model.lock.json`. The model files are 4.7 GB (7B) and 19.4 GB (27B). The server loads the whole file onto the GPU or into unified memory, so it needs the file size plus room for a 16,384-token context. Peak memory was not recorded in the scored studies; it was sampled during the 27B run of the regression check (`artifacts/study/handin_regression/memory_samples.csv`, on the Windows workstation). Older llama.cpp builds cannot load the 27B file. |

No cloud service, cloud account or cloud API key is used; the local model server reads a
key file made on this computer. The Elasticsearch containers run without a
network. Credentials are generated locally and are never part of the repository.

## Install

```bash
python -m venv .venv
# Choose ONE line for your shell.
source .venv/Scripts/activate     # Git Bash on Windows
# source .venv/bin/activate        # macOS / Linux
# .\.venv\Scripts\Activate.ps1    # Windows PowerShell
python -m pip install -r requirements.lock -c requirements-transitive.lock
python -m pip install -r requirements-tokenizer.lock -c requirements-transitive.lock
python -m pip install --no-build-isolation --no-deps -e .
python -m pip check
```

## Check it without Docker (simulated engines)

```bash
pytest -q                     # unit, integration and end-to-end tests on simulated engines
python tools/tasks.py all     # architecture rules, tests with coverage, fault drills, a scripted
                              # regression benchmark, a simulated walk-through, and the checks
                              # of the stored evidence (docs/TEST_EVIDENCE.md is written from it)
```

The walk uses loopback port 8000 by default. Its historical Mac T2 banner refers to the original target-machine qualification, still pending. The later Mac run used different hardware.

The simulated workflow is labelled `[MOCKED]` in its output. It checks the logic of the
workflow, not the behaviour of Elasticsearch.

## Recompute the stored results

No engine is needed for this either. Every stored row is checked against its ledger record
and the tables are computed again. The commands are for Git Bash or another POSIX shell, as
in [VALIDATION.md](VALIDATION.md), section 6. This folder order reproduces
`artifacts/study/test/ANALYSIS.md` byte for byte; a glob gives the same numbers with the
runs in another order.

```bash
T=artifacts/study/test
mkdir -p artifacts/study/recheck
python -m scripts.analyze_study $T/baseline_reference_unsafe $T/7b_as_submitted \
    $T/7b_as_submitted_repeat $T/7b_all_features $T/27b_as_submitted $T/27b_all_features \
    $T/27b_all_features_repeat --out artifacts/study/recheck/ANALYSIS.md
cmp artifacts/study/recheck/ANALYSIS.md $T/ANALYSIS.md      # no output: the same bytes
```

For `artifacts/study/dev/ANALYSIS.md` the order is the same without `7b_as_submitted_repeat`.
The second study is recomputed the same way from the run folders in
`artifacts/study/test_opaque_names/`. The study of the MacBook Pro needs one more step,
given in [VALIDATION.md](VALIDATION.md), section 6, step 2. The exploratory runs of
11 December are recomputed from the three folders of `artifacts/study/thinking_trial/`, as
its [README.md](artifacts/study/thinking_trial/README.md) says.

## Run on the real engines

These commands use Git Bash or a POSIX shell. Start Docker first. Keep the default memory
guard unless the host has measured headroom. It counts **all** memory in use on the host.
The workstation recheck used `WORKBENCH_MEMORY_CEILING_BYTES=96636764160` (90 GiB on
93.6 GiB hardware). That value is specific to this workstation. Do not copy it to a Mac.
Use a new output folder on each attempt. The interactive step needs the operator.

The default suite skips the live tests. A separate `live-test` run must pass every live
test and produce `artifacts/live_run_receipt.json`. A failure withdraws that receipt
while preserving the last successful XML as historical evidence. The supplied receipt
covers the packaged inputs. After changing those inputs, rerun the real tests before
strict verification. A developer can still run the simulated suite alone.

```bash
# 1. Two Elasticsearch nodes with no network, and their least-privilege users
export ES_IMAGE_REF='docker.elastic.co/elasticsearch/elasticsearch:9.5.4@sha256:82ac14f43fe701992e601f4cc81e1c0d7dbc5a2576d8cd736006452925df4026'
docker pull "$ES_IMAGE_REF"
python -m scripts.live_stack up
#    After a restart of the computer the two nodes exist but are stopped; this command
#    starts them again.

# 2. Tell the tool to use them (PowerShell: $env:NAME='value')
export WORKBENCH_ADAPTER_MODE=live
export MSYS2_ENV_CONV_EXCL=ES_CA_CERT_PATH   # Git Bash on Windows: keeps the next value, a path inside the container, as written
export ES_CA_CERT_PATH=/usr/share/elasticsearch/config/certs/http_ca.crt
# Install once with Rust and Cargo available, or use an existing 0.23.0 binary.
cargo install rsigma --version 0.23.0 --locked
export RSIGMA_BIN="$(command -v rsigma)"
"$RSIGMA_BIN" --version

# 3. One case through the whole release path in 15 steps: detect, repair, refuse an early
#    release, approve, release, detect tampering, restore, then undo the release (withdraw
#    the approval, put the previous parser back) and export the evidence.
#    It ends with "lifecycle complete" and stops at the first step that goes wrong.
#    With --ask it waits at the review step until you have read the report and typed the
#    first characters of the receipt, so the approval is your decision and not the script's.
python -m scripts.live_lifecycle --case configs/corpus_v2/test/case_01_asa_acl_ftd_prefix.json \
    --method b1_v1 --out artifacts/lifecycle/my_walk --ask

# 4. The seven tests that need the real engines: the walk above, the same path through the
#    HTTP API, a failed check after release with its restore, a failed read-back with the
#    automatic reinstall, the reference and harmful repairs of the development set,
#    the read-role write refusal and old-format regression cases for pfSense and Zeek
python tools/tasks.py live-test

# 5. A study on the test set: baseline, reference repairs and deliberately unsafe repairs.
#    The stored runs are in artifacts/study/test/; write a repetition to a folder of its own.
#    A run names its jobs as the product does: "job-" and twelve hexadecimal digits.
python -m scripts.run_study --cases configs/corpus_v2/test --arms b1_v1,reference,unsafe \
    --out artifacts/study/rerun/baseline_reference_unsafe
python -m scripts.analyze_study artifacts/study/rerun/baseline_reference_unsafe --out artifacts/study/rerun/ANALYSIS.md
python -m scripts.compare_runs artifacts/study/test/baseline_reference_unsafe \
    artifacts/study/rerun/baseline_reference_unsafe      # same answers as the stored run?
```

Each new study needs a Git checkout with clean source, configuration, frozen specifications
and dependency locks. It records a digest of the actual case inputs, including its references
and rule files. External or generated cases can be explored, but an unverified input set
cannot claim to match the commit. Archived results keep their original provenance.

A run ends with an error when a harmful repair was accepted or a reference repair was
refused: such a run is void. `analyze_study` computes no table from a void run, from a run in
which a case appears twice or a method lacks a case, or from rows of simulated engines.

To include the language model, serve it first. The server starts only if the file's size and
SHA-256 equal `configs/model.lock.json`. A study refuses to start if the server is not the
llama.cpp build named in `configs/env.lock.json` or serves a file of another name. The study
runner also hashes the file the server reports having loaded, and refuses the run unless its
size and SHA-256 equal the lock.

```bash
# In BOTH terminals, enter the same checkout, activate the environment and repeat
# the four live exports in step 2. Use absolute paths to the model and executable.
export LLM_API_KEY_FILE=var/secrets/llm.key
export MODEL_DIR=/path/to/models LLAMA_SERVER_BIN=/path/to/llama-server
export LLM_MODEL_PROFILE=qwen38_27b          # or qwen25_coder_7b
python -m scripts.serve_model                # terminal 1 only. Wait for the model to load.
# Terminal 2 only, after the same exports
python -m scripts.run_study --cases configs/corpus_v2/test --arms c4,reference,unsafe \
    --out artifacts/study/rerun/27b_all_features
```

The scored runs were made this way: the reference repairs and the harmful repairs of each
case go through the same checks in the same run as the method. One thing differs. The
scored runs named each job after its case, and the model is sent that name. A run now gives
its jobs neutral names, so a model run made as above is to be compared with
`artifacts/study/test_opaque_names/`. Add `--descriptive-job-ids` only to repeat the scored
runs with their own job names, as `artifacts/study/handin_regression/` did. Rows without a
model do not depend on the name.

The model is given all four prompt-context features by default, the configuration that was
measured best. `C4_CONTEXT=none` selects the prompt of the first submission.

`python -m scripts.live_stack down` removes the two nodes.

`scripts/live_stack.py` is the tested way to start the nodes. It reuses
`infra/terraform/bootstrap_es.py` to install the roles and least-privilege users. The
Elasticsearch profile of `compose.yaml` and the Terraform plan in `infra/terraform/` are
untested alternatives: they were checked statically, never started, and no result comes from
them.

## Review by a second person

No review by a person is on record: the answer files of the packet are empty, and the
record of the run on the MacBook Pro holds no review. By the
author's account a second person has reviewed the reference answers and the tool's
decisions; nothing in the repository records that review. The packet for a reviewer is in
`artifacts/audit/test/` and has three parts, to be read in this order:

| Part | What the reviewer does |
|---|---|
| `BLIND_SHEETS.pdf` | Reads the log lines of each case and writes the values the parser should extract, before seeing any answer. |
| `AUDIT_PACKET.pdf` | Compares those values with the author's reference answers and judges the reference repair. |
| `PATCH_DECISIONS.pdf` | Says whether the tool was right to accept or refuse each repair the 27B model proposed in the scored run. |

The answers go into `decisions.csv` and `patch_decisions.csv` in the same folder, with the
reviewer's name. A row without a name counts as not reviewed.

As a weaker stand-in, two AI readers from two other vendors each filled in the blind sheets.
On the 29 repairable cases both wrote the same value as the reference answer in all 1,224
cells. On the 7 cases without a repair one agreed with the reference on 5 and the other on 7
(`artifacts/audit/test/AI_SECOND_READER.md`). That is not a review by a person, and the two
CSV files stay empty until a person fills them in.

```bash
# Build the packet again (answers already recorded in the two CSV files are kept)
python -m scripts.audit_packet configs/corpus_v2/test --out artifacts/audit/test \
    --decisions-from artifacts/study/test/27b_all_features
# Report what has been recorded
python -m scripts.audit_packet configs/corpus_v2/test --out artifacts/audit/test --status
# Compare an AI reader's blind answers with the reference answers (or ai_reader_gemini.json)
python -m scripts.audit_packet configs/corpus_v2/test --out artifacts/audit/test \
    --reader artifacts/audit/test/ai_reader_codex.json
```

## Use it by hand

For the API, provision a local token before the first start. This example uses the
default location and creates the file exclusively. It will refuse to overwrite an existing
credential. Keep it private and send its value only as a local bearer token. On Windows,
restrict the directory to your own account. On POSIX the file must have mode 0600.
An optional second file set through `WORKBENCH_APPROVAL_TOKEN_FILE` must contain a
different value. It is used for baseline and receipt approvals.

```bash
python -c "import os,secrets,pathlib; p=pathlib.Path('var/secrets/api.token'); p.parent.mkdir(mode=0o700,parents=True,exist_ok=True); f=os.fdopen(os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'w'); f.write(secrets.token_hex(32)); f.close()"
```

```bash
parser-repair --help          # every command; each has its own --help
parser-repair serve           # the same operations as a local API on 127.0.0.1:8000; every route but /health needs the token
```

| Step | Command |
|---|---|
| Approve the deployed parser as the starting point | `approve-baseline` |
| Find lines the parser no longer handles | `scan` |
| Write down and freeze the expected fields | `oracle` |
| Propose and check a repair | `submit --method b1_v1` (baseline), `c4` (model) or `manual` |
| Decide | `approve`, `reject`; `revoke` withdraws an approval |
| Install, verify, undo | `activate`, `reconcile`, `restore`, `ack` |
| After a crash or a restart: check the lock files and stores, and settle an interrupted job or release (the API does this when it starts) | `startup-recover --stream ... --pipeline ...`: it compares only the parser of the stream named; an interrupted release of any other stream cannot be read back and is closed as failed, with an alarm |
| Keep and hand over the evidence | `backup`, `export-evidence` |

## Settings you are likely to change

| Variable | Default | Meaning |
|---|---|---|
| `WORKBENCH_ADAPTER_MODE` | `mock` | `mock` uses simulated engines; `live` uses Docker Elasticsearch, `rsigma` and the model server. |
| `ES_CA_CERT_PATH` | unset | Path of the nodes' certificate inside the Elasticsearch container (`/usr/share/elasticsearch/config/certs/http_ca.crt`), not a file on the host. A live run refuses to start without it. In Git Bash on Windows set `MSYS2_ENV_CONV_EXCL=ES_CA_CERT_PATH` first: that shell otherwise rewrites the value into a Windows path. |
| `RSIGMA_BIN` | `rsigma` | The Sigma engine binary. |
| `LLM_MODEL_PROFILE` | `qwen38_27b` | Which model in `configs/model.lock.json` is expected. |
| `LLM_BASE_URL` | `http://127.0.0.1:8080` | Model server address; only loopback is accepted. |
| `C4_CONTEXT` | all four | Prompt-context features for the model: `full_parser`, `attempt_results`, `method_prompt`, `format_summary`. `none` gives the prompt of the first submission. |
| `WORKBENCH_MEMORY_CEILING_BYTES` | 41.7 GiB | A job is stopped when the whole computer uses more memory than this. The default is the design's figure for the target Mac with 64 GB (65% of the 64 GiB such a Mac reports). It is one fixed number: on a Mac with 48 GB it is 87% of the memory. |
| `WORKBENCH_API_TOKEN_FILE` | `var/secrets/api.token` | Token for the local API. |

The full list is in [`.env.template`](.env.template).

## If something goes wrong

| What you see | Likely cause | What to do |
|---|---|---|
| A live run stops with "... runs ...; the environment lock names ..." | Another Elasticsearch version or image is running. | `python -m scripts.live_stack status`, then `down` and `up` with the image in `configs/env.lock.json`. |
| A study stops with "the model server serves ..." or "the model server did not load the locked file" | The server was started with another file, or the file it loaded does not have the size and SHA-256 of the lock. | Stop it and start `python -m scripts.serve_model` with the right `LLM_MODEL_PROFILE` and the model file named in `configs/model.lock.json`. |
| `python tools/tasks.py all` stops with "Spec drift detected in docs/specs/..." on a fresh copy | The files were checked out with a line-ending conversion (Git's default on Windows), which changes their digests. | Clone the repository again as it is: its `.gitattributes` begins with `* -text`, which switches the conversion off. Do not pass the files through a tool that rewrites line endings. |
| A release stopped before its outcome was recorded | An unfinished write or a committed repair without a replay verdict blocks submission, dispatch and retry even before recovery. | Both `/health` and `/v1/status` report refusal. Check `parser-repair status`. Run `startup-recover` for the affected stream and pipeline. For an outcome alarm, restore the approved parser, reconcile and acknowledge before resuming. |
| New jobs are refused (`refuse_run`) | An alarm is open: the installed parser is not the approved one (found by the start-up check, at a release or by `reconcile`), the check after release failed or, after a crash, never ran, its approval was withdrawn, or a stored object failed its hash check. Or the API started and could not tell which parser belongs to a released stream (`stream_not_compared` in its start-up errors, no alarm), or found a lock file missing or malformed (`missing_lock:` and the like in its start-up errors, no alarm). Or the last `backup` failed. | `parser-repair status`, then `restore` with the matching `--reason` (`unapproved_write`, `approval_revoked` or `outcome_alarm`) and `ack`. For `stream_not_compared`: name the stream's parser in the stream registry (the file that `WORKBENCH_STREAM_REGISTRY` points to) and start the API again. For a lock file: put back the committed file, then `ack` through the API (`WORKBENCH_API_URL` set); it ends the refusal only when its start-up check, run again, passes. After a failed backup, a `backup` that succeeds lifts the refusal. `restore` does not mend a stored object that failed its hash check, and `ack` is refused while that check fails. |
| `activate` answers `ok: false` with `post_release_check: alarm` and exits with code 2 | The parser was installed, but the check after release failed (the approved old lines no longer give the same fields) or could not finish. | Put the previous approved parser back with `restore --stream ... --pipeline ... --reason outcome_alarm --operator ...`, then `ack`. An `ack` before the restore is refused. |
| `ack` is refused with "restore the stream first" | An alarm from the check after release is open and that parser is still installed. The start-up check raises the same alarm for a release it finds without a verdict; the message then says the check failed, although none ran. | Run the `restore` above first. |
| A scan cannot replace a case | A queued or running job uses the same case ID. | Wait for the job to finish and then scan again. Check the review report for each job separately. |
| A case is refused for conflicting expected outputs | Identical line text has different answers, even if source IDs differ. | Resolve the expected values before rescanning. |
| `activate` is refused with `receipt_stale` | Something the receipt was measured with has changed since the checks ran (the old, held-back or shown failing lines, the destination mapping stored with the case, the alert-rule file, the prompt-context setting or the code revision), or the receipt was measured on simulated engines and the node is real. | Submit the repair again, so that the checks run on the current inputs, and approve the new receipt. |
| `activate` reports a read-back mismatch | The installed parser is not the approved one. | Usually nothing: the previous approved parser is reinstalled automatically. Check `status`. If that reinstall fails, an alarm is raised: see the `refuse_run` row. |
| On real Elasticsearch a repair fails the alert check with an engine error | `rsigma` was not found. The Python stand-in is not accepted on the real engines. | Set `RSIGMA_BIN` to the `rsigma` 0.23.0 binary. |
| A study stops with "the model server is llama.cpp ..." | The server is another llama.cpp build than the lock names. | Use build `b12977`, or change `llama_cpp_build` in `configs/env.lock.json` and say so in the results. |
| The model server exits with "missing tensor" while loading the 27B file | The llama.cpp build is older than the model file. | Use build `b12977` or newer. |
| Every model case ends `memory_ceiling` | The memory guard measures the whole computer. With a separate graphics card the server also keeps the model file in main memory. | Start the server with `LLAMA_ARG_LOAD_MODE=dio` (seen on the Windows PC: 18 GiB less main memory). If other programs fill the computer, close them, or raise `WORKBENCH_MEMORY_CEILING_BYTES` and report the value. A study in which a control job ended this way is void (seen on the MacBook Pro). |
| The local API answers 503 on `/health` | The token file is missing or, on macOS and Linux, readable by others. | Create `var/secrets/api.token`; `chmod 600` it. |
| `live_stack up` stops with "Local Docker operation failed" although Docker is running | Before 11 December: the two nodes existed but were stopped, as after a restart of the computer, and the command started a node only when no container had its name. It now starts a stopped node again. | On an older checkout only: update to the current commit, or run `docker start eval-es sandbox-es` and then `python -m scripts.live_stack up` again. |
| `analyze_study` stops with "the folder name labels the results" | A model run is taken only under the name of its model and prompt, such as `27b_all_features`, with `_v2` or `_repeat` after it for a further run. | Give it a copy of the folder under such a name ([VALIDATION.md](VALIDATION.md), section 6, step 2). |

## Where things are

| Path | Contents |
|---|---|
| `src/parser_repair/` | The product: `core/` (monitor, case store, linter, checks, release), `adapters/` (Elasticsearch, model), `api/`, `cli/`. |
| `scripts/` | Tooling around the product. Real engines: `live_stack`, `serve_model`, `live_lifecycle`, `run_study`, `analyze_study`, `compare_runs`, `reply_screen`, `build_corpus`, `unsafe_bank`, `audit_packet`, `render_replay`. Analyses made after the scored runs: `fresh_line_check` and `first_cases_check` (both need the running Elasticsearch nodes), `injection_probe` (needs the nodes and the model server for a new run; recomputes its report from the stored run without them), `post_hoc_checks` (from the stored evidence; `--probe` repeats its one check on the real engine). A drill of 11 December: `real_crash_drill` (a release on the real engines cut right after its write, as a crash would cut it, and the recovery; run twice). Simulated engines: `run_benchmark`, `make_figures`, `simulated_walkthrough`, `chaos_break_test`. Release housekeeping: `tag_release`, `startup_mac.sh`. |
| `tools/` | Checks of the repository itself: architecture rules, mutation testing, dependency list, the evidence document and the submission check (`tasks.py` runs them). |
| `configs/corpus_v2/` | The development and test cases with their reference repairs and alert rules. |
| `tests/` | `unit/`, `integration/`, `contract/`, `e2e/`, `adversarial/`, `chaos/`, `stress/` on simulated engines; `live/` on the real ones. |
| `artifacts/study/` | Result rows, measured environment and the ledger archive of every study. `artifacts/study/test/` holds the scored runs. `artifacts/study/test/POST_HOC_CHECKS.md`, `artifacts/study/test/FRESH_LINES.md`, `artifacts/study/first_submission_cases/` (the first submission's 32 cases replayed on both kinds of engine) and `artifacts/study/injection_probe/` (instructions to the model placed in log lines) are analyses made after the scored runs; they are outside the frozen protocol and change no scored number. So are the two folders made at commit `dcc7d3f`: `artifacts/study/test_opaque_names/` (the whole test-set study a second time, with neutral job names; results in `artifacts/study/test_opaque_names/ANALYSIS.md`) and `artifacts/study/handin_regression/` (two scored runs made once more with the job names of the scored runs, compared row by row in `artifacts/study/handin_regression/COMPARISON.txt`, with memory samples of its 27B run), and `artifacts/study/final_regression/` (two runs of the second study made once more at commit `e961af5`, after the first two hand-in fixes). `artifacts/study/mac/` holds the study made on the MacBook Pro: four runs, one of them void, and the analysis of the other three. `artifacts/study/thinking_trial/` holds three exploratory runs of 11 December 2026, not scored: the 27B model with its thinking switched on, and a second model with it off and on. `artifacts/handin_checks/` holds records made at hand-in: new installs of commit `cf0199e` on the workstation and, as the CI steps, in a Linux container, the limits of a job on the real engines, the engines' missing network, and the published advisories for Elasticsearch; four of 11 December: one stopped node and then both started again, and two runs of the crash drill; and seven of 12 December: new installs of commits `d21e682`, `ea8b467` and `dc53905` on the workstation, and the CI steps in the Linux container and the tests on the real engines at `ea8b467` and again at `dc53905`. |
| `artifacts/lifecycle/`, `artifacts/audit/` | Transcripts of the release path walked on the real engines (scripted, with a placeholder approver; the walk in `mac/` was recorded on the MacBook Pro); the packet for a second reviewer, whose sheets are empty (no filled-in sheet is stored); `artifacts/audit/test/AI_SECOND_READER.md`, the blind sheets as filled in by two AI readers from two other vendors, which is not a human review. |
| `mac_run_record/` | The record of the run on the MacBook Pro on 9 and 10 December 2026, stored as it came: the notes of the AI agent that typed the commands, the computer and the people as the record names them, the two changes made during the run, and the output of every step. |
| `docs/` | Report, protocol, matrix and guides. `docs/specs/` holds the schemas the code loads. `docs/background/` and `docs/historical_evidence/` hold the documents and result files of the first submission and the pilot; they are not needed to follow the work. `docs/background/first_submission_design/` holds the design texts the first build followed, unchanged (`PROPOSAL_FIXED.md`, `ARCHITECTURE_FIXED.md`, `CHANGE_LOG_AND_REDTEAM_REPORT.md`). |
