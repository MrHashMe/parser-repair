# The test set run once more after the fixes and upgrade of commit `e961af5`

The second study in `artifacts/study/test_opaque_names/` was made at commit `dcc7d3f`. After
it the product code was changed twice and seven Python packages were upgraded
(`docs/EVALUATION_PROTOCOL.md`, "After the freeze", item 12). To check that these changes
alter no judgement, two runs of the second study were made once more on the 36 test cases, on
the same real engines, at commit `e961af5` (named in each run's `environment.json`, which also
records that the working copy matched the commit):

| Folder | What ran | Result |
|---|---|---|
| `27b_all_features/` | The 27B model with all four context features, the 29 reference repairs and the 244 deliberately harmful repairs | 17 of 29 repairable cases repaired (17 in the second study); 0 of 7 accepted where no repair exists; reference repairs 29 of 29; harmful repairs accepted 0 of 244 |
| `baseline_reference_unsafe/` | The baseline with the same controls | 2 of 29 repaired (2 in the second study); 0 of 7 accepted where no repair exists; reference repairs 29 of 29; harmful repairs accepted 0 of 244 |

Both runs name their jobs neutrally, as the second study does (`"job_ids": "opaque"` in
`environment.json`).

This is a regression check. It is not a scored run and it was made after the results were
known. `COMPARISON.txt` holds the output of `python -m scripts.compare_runs` for each folder
against the run of the same name in `artifacts/study/test_opaque_names/`: the rows whose
outcome differs, or a line saying that none does. The rows are matched by method, case and
kind of harmful change, not by job name.

Outcome: every row of both runs ends as in the second study's run of the same method (309 of 309 rows each).

## What this check can show

- **The time limit of a job.** The change acts only when fewer than 240 seconds of a job's
  900 seconds remain. The slowest job of these two runs took 35.2 seconds, so the
  changed code path was not taken here. It is exercised by nine unit tests on a controlled clock
  and by two walks on the real engines with a shortened limit
  (`artifacts/handin_checks/worker_limits_real_engines.txt`).
- **The slow-pattern probe.** The change can only turn a refusal by that probe into a pass. A
  stored row says whether the check that holds the probe passed, not why it failed, so the rows
  of the earlier studies cannot show that none of their refusals came from a slow start of the
  helper process. Equal rows in this run are the evidence that no judgement of the second study
  depended on it.
- **The package upgrade.** A study run drives the worker in the same process and does not use
  the web API. Of the upgraded packages it loads only `idna`, which `jsonschema` imports for a
  host-name format that no schema of this project uses.

## Time and limits

Model cases of `27b_all_features/` (309 rows in the run, 36 of them model cases): median
19.3 s, 95th percentile 33.0 s, slowest 35.2 s. A run made now stores its limits, which
the earlier studies did not: `"limits"` in `environment.json` gives the time limit of a job
(900 s), the model call's own limit (240 s) and the memory ceiling the run was started
with (98784247808 bytes, 92 GiB; the product's default is 70% of 64 GB).

## Memory during the 27B run

`memory_samples.csv` was written by the shell that started the 27B run, one row about every
three seconds (a pause of two seconds, plus the time a sample takes) from the start of that
run to its end: 362 rows from 04:40:05 to 05:00:37. The loop that wrote it was not kept, so no
stored script regenerates it (`VALIDATION.md`, section 6, step 5). It is a measurement of this computer,
not of the target Mac. The columns are:

| Column | Read from | Highest value |
|---|---|---|
| `computer_memory_in_use_bytes`, `computer_memory_total_bytes` | Windows (`Win32_OperatingSystem`): all memory minus free memory. This is the figure the product's memory guard reads. It includes every other program on the computer | 84.9 GiB in use of 93.6 GiB (lowest 83.4 GiB) |
| `graphics_memory_in_use_mib`, `graphics_memory_total_mib` | `nvidia-smi --query-gpu=memory.used,memory.total`: the whole card, other programs included | 23.6 GiB |
| `model_server_working_set_bytes`, `model_server_private_bytes` | The `llama-server` process | 21.5 GiB private |
| `study_process_working_set_bytes` | The Python process running `scripts.run_study`, which holds the product's own code | 63 MiB |

## Later changes that this check does not cover

After these runs the product code changed once more (commit `cf0199e`;
`docs/EVALUATION_PROTOCOL.md`, "After the freeze", item 13): three pages that the web framework
adds to the HTTP API are switched off. A study run does not use the API (above), so these runs
were not made again. The automated suite and the six tests on the real engines were run again on
that commit. On 12 December three more fixes changed the product code (`VALIDATION.md`,
section 1): the route of the HTTP API that makes another attempt of a job now refuses while
the API's start-up check has failed and has not been cleared; an acknowledgement through the
API ends that refusal only if the check, run again without its recovery steps, passes; and
the start-up check no longer raises an alarm for a parser that a failed release put back,
unless that parser came from a job's release that was never checked. A study run uses
neither the API nor the product's start-up check, so these runs were not made again for those
changes either.
