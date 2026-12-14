# Run on a Mac

> **Historical procedure.** These paths describe the recorded Mac run. For a new test, use
> a fresh clone at `resubmission-7` and the README installation and environment steps.
> Choose a new directory under `artifacts/study/` for every output. The earlier run has six
> real-engine tests. The current suite has seven and treats skipped tests as a failure in
> `live-test`. The Windows memory override is specific to that workstation.


**Status: carried out once, on a smaller Mac than the proposal names.** On 9 and 10
December 2026 these steps were carried out on a MacBook Pro with an M5 Pro chip and 48 GB of
memory, in a working copy at commit `7e953d1`. An AI coding agent typed every command of the record. Its notes,
the output of each step and the changes it had to make are in
[mac_run_record/](../mac_run_record/NOTES.md); the results are in `artifacts/study/mac/` and
`artifacts/lifecycle/mac/`, and `VALIDATION.md` reports them (sections 3 and 4). The proposal
names a MacBook Pro with an M5 Max chip and 64 GB as the target; nothing was run on it. The
other real-engine results were measured on a Windows 11 workstation with an RTX 5090. The
older Mac records are of the first submission's simulated suite, in November 2026
(`docs/background/Mac_Verification/README.md`).

The steps below are the ones that were followed, as they stood at commit `7e953d1`
(`git show 7e953d1:docs/MAC_RUNBOOK.md`), with notes added since on what that run met. What
that run showed, and where it did not go as written, is in the last section. On a Mac of that size allow about two and a half
hours for the runs alone: the study without a model took under 4 minutes, the 7B study 34
minutes and the 27B study 1 hour 51 minutes. That counts the three complete studies only;
the 27B study that came out void took another 85 minutes.

The repository now holds the record of that run in `artifacts/lifecycle/mac/` and
`artifacts/study/mac/`, and both runners refuse an output folder that exists. For a new
run, write another name in place of `mac` in the paths of steps 4 to 8, for example `mac2`.

Nothing here needs a cloud account. The network is needed only for the three one-time
downloads in "Before you start".

## Before you start

| Need | How |
|---|---|
| Docker | Docker Desktop or Colima, running. |
| The pinned Elasticsearch image | `docker pull "$ES_IMAGE_REF"` (value below). The digest is a multi-architecture list that contains a `linux/arm64` image, so the same pin works on Apple Silicon. The first design planned to move to 9.5.5 on the Mac, because six advisories had been published for 9.5.4 by then; Elastic now lists 23 that include 9.5.4, all fixed in 9.5.7 (`artifacts/handin_checks/elasticsearch_advisories.md`). Keep 9.5.4 for this run so that its results can be compared with the Windows ones (the nodes have no network); an upgrade means changing the lock file and repeating the studies. |
| Python 3.11 and the repository | Install as in the [README](../README.md). |
| The Sigma engine | `cargo install rsigma --version 0.23.0 --locked` |
| The model server | `llama-server` from llama.cpp build `b12977`, the build named in `configs/env.lock.json` (the release has a macOS arm64 archive). A study refuses to start on another build. If you have to use another one, change `llama_cpp_build` in the lock file and say so with the results. |
| The two model files | `qwen2.5-coder-7b-instruct-q4_k_m.gguf` (4.7 GB) and `Qwen3.8-27B-Q4_K_M.gguf` (19.4 GB), from the repositories named in `configs/model.lock.json`, into one folder. The server refuses to start unless size and SHA-256 equal the lock, and the study runner hashes the file the server loaded once more before each model run. |
| Free memory | Close the programs that are not needed. The memory guard counts the memory in use on the whole computer, not that of the tool. |

## Steps

```bash
# 1. Engines: two nodes without a network
export ES_IMAGE_REF='docker.elastic.co/elasticsearch/elasticsearch:9.5.4@sha256:82ac14f43fe701992e601f4cc81e1c0d7dbc5a2576d8cd736006452925df4026'
python -m scripts.live_stack up
python -m scripts.live_stack status          # both nodes: 9.5.4, network none, green
#    After a restart of the computer the two nodes exist but are stopped. Since 11 December
#    "up" starts them again; before, it ended with an error, and "docker start eval-es
#    sandbox-es" was needed first.

# 2. Point the tool at them. ES_CA_CERT_PATH is the certificate's path inside the
#    Elasticsearch container, not a file on the Mac: use this value as it is.
export WORKBENCH_ADAPTER_MODE=live
export ES_CA_CERT_PATH=/usr/share/elasticsearch/config/certs/http_ca.crt
export RSIGMA_BIN="$(command -v rsigma)"
export PYTHONPATH="src:."

# 3. Tests that need the real engines. At commit 7e953d1 three of the six fail on macOS;
#    the line that corrects their set-up is in the repository since commit c2b0d56.
python tools/tasks.py live-test

# 4. One case through the whole release path, 15 steps: seed, approve the deployed parser,
#    scan, submit, release refused before approval, approve, release, reconcile, tamper,
#    restore, acknowledge, revoke, restore the previous parser, acknowledge, export evidence
python -m scripts.live_lifecycle --case configs/corpus_v2/dev/case_01_asa_conn_ftd_prefix.json \
    --method b1_v1 --out artifacts/lifecycle/mac

# 5. The study without a model: baseline, reference repairs, unsafe repairs
python -m scripts.run_study --cases configs/corpus_v2/test --arms b1_v1,reference,unsafe \
    --out artifacts/study/mac/baseline_reference_unsafe

# 6. The two models, each in the prompt configuration the protocol fixed for it, with the
#    reference repairs and the harmful repairs in the same run, as in the scored runs
#    (second terminal for the server; stop it before starting the other model).
#    One difference from the scored runs: a run now gives its jobs neutral names. The
#    scored runs named each job after its case, and the model is sent that name.
export MODEL_DIR=/path/to/models LLAMA_SERVER_BIN=/path/to/llama-server
export LLM_API_KEY_FILE=var/secrets/llm.key

export LLM_MODEL_PROFILE=qwen38_27b
python -m scripts.serve_model                 # terminal 2, leave running
C4_CONTEXT=full_parser,attempt_results,method_prompt,format_summary \
    python -m scripts.run_study --cases configs/corpus_v2/test --arms c4,reference,unsafe \
    --out artifacts/study/mac/27b_all_features

export LLM_MODEL_PROFILE=qwen25_coder_7b
python -m scripts.serve_model                 # terminal 2, after stopping the 27B server
C4_CONTEXT=none python -m scripts.run_study --cases configs/corpus_v2/test \
    --arms c4,reference,unsafe --out artifacts/study/mac/7b_as_submitted

# 7. Tables, checked against the ledger (baseline first, the order of the stored analysis)
M=artifacts/study/mac
python -m scripts.analyze_study $M/baseline_reference_unsafe $M/7b_as_submitted \
    $M/27b_all_features --out $M/ANALYSIS.md

# 8. Same answers as the Windows runs? The model rows are compared with the second Windows
#    study, whose jobs had neutral names too. Rows without a model do not depend on the
#    name, so the scored study (artifacts/study/test) serves for them as well.
W=artifacts/study/test_opaque_names
for run in baseline_reference_unsafe 27b_all_features 7b_as_submitted; do
    python -m scripts.compare_runs $W/$run artifacts/study/mac/$run
done
```

## What to expect, and what to report

- Step 4 must end with the line `lifecycle complete`. By then the release has been undone
  (the previously approved parser is back on the node and was read back), both alarms have
  been acknowledged (the last `status` shows `refuse_run: false`), and the evidence archive
  is in `evidence/` under the output folder. The walk stops at the first step that does not
  go as expected and names it; report that step.
- Step 8, first comparison (no model): every row must agree. No model is involved, so a
  difference means Elasticsearch or the Sigma engine behaves differently on this host and
  must be investigated before anything else is concluded.
- Step 8, the two model comparisons: a few rows may differ, because Metal and CUDA do not
  produce bit-identical numbers. Report both sets of results; do not pick one. The 7B folder
  of the second Windows study holds model rows only; the reference and unsafe rows of the
  Mac's 7B run are the same repairs as in the other two runs and must end the same way.
  Do not compare the Mac's model rows with `artifacts/study/test/`: those runs gave the
  model a job name that describes the format change. `compare_runs` ends with exit code 1
  when rows differ.
- Do not set `WORKBENCH_MEMORY_CEILING_BYTES` for the first attempt. Its default, 41.7 GiB,
  is one fixed number: 65% of the memory that the Mac of the proposal reports (64 GiB) and
  87% of a Mac with 48 GB. If a job ends with the reason `memory_ceiling`, report that as a
  result. If a control job ends that way the run is void, and the analysis refuses it. A
  second run with a raised ceiling goes into a folder of its own, and the value is reported
  with it.
- The analysis takes a model run only under the name of its model and prompt
  (`27b_all_features`, with `_v2` or `_repeat` after it for a further run). A run stored
  under another name has to be given to it as a copy or a link under such a name.
- `environment.json` in each folder records the engines, the model file, the commit, the
  memory ceiling and how the jobs were named, so the Mac results name what they ran on.
- Things only this host can show, worth one line each in the report: seconds per case for
  each model, peak memory while the 27B model is loaded (Activity Monitor), and whether the
  optional firewall rule in `configs/ops/pf.conf` was applied (`scripts/startup_mac.sh --dry-run`
  prints what it would do).

## What the run of December 2026 showed

The figures below were recomputed on the workstation from the stored files of that run.

| Step | Result on the MacBook Pro (M5 Pro, 48 GB) |
|---|---|
| Install | The three install commands of the README ended without an error, and the automated suite passed with the same counts as on the workstation at the time (754 passed, 6 skipped; the test added on 11 December came later). |
| 1. Engines | Both nodes green. After a restart of the computer between two studies, `up` ended with an error until the two stopped nodes were started with `docker start eval-es sandbox-es`. |
| 3. Real-engine tests | First run: 3 passed, 3 errors. The set-up of three tests wrote the API token file readable by other users, and the API refuses such a file on macOS. With one line added to the set-up: 6 passed. |
| 4. Walk | `lifecycle complete`, with the baseline on the Cisco ASA development case; the approver is the placeholder name `operator`. |
| 5. Study without a model | Baseline 2 of 29, reference repairs 29 of 29, harmful repairs 0 of 244. All 309 rows end as on the workstation. |
| 6. 27B model, default ceiling | Void. The memory guard ended 22 of the 309 jobs, 15 of them control jobs, with other programs open and up to 42.2 GiB in use. |
| 6. 27B model, again | After a restart of the computer, with `WORKBENCH_MEMORY_CEILING_BYTES=48318382080` (45 GiB), in the folder `27b_all_features_ceiling45g`: 18 of 29, controls 29 of 29 and 0 of 244. 304 of 309 rows end as in the workstation's second study. Memory in use stayed between 33.8 and 35.1 GiB, which is under the default as well. |
| 6. 7B model | 0 of 29, controls 29 of 29 and 0 of 244. All 36 model rows end as on the workstation. |
| 7. Tables | The analysis refused the void run, and then the folder name of the second 27B run. It was given that run under the name `27b_all_features_v2` (`artifacts/study/mac/ANALYSIS_27b_ceiling45g.md`). |
| Seconds per case, median and slowest | Baseline 0.9 and 1.7; 7B model 51.1 and 93.4; 27B model 204.9 and 349.4. With the 27B model that is about eleven times the workstation's time. |

Not done in that run: a command typed by a person, and a release approved by a person; a reading
from Activity Monitor; the firewall rule, for which the script ran in its dry-run mode only;
the 7B model with the four features and the 27B model with the prompt as first submitted;
and the whole check sequence (`python tools/tasks.py all`).

A record of a further run goes into a folder of its own beside `mac_run_record/`, with the
folders written in steps 4 to 7.
