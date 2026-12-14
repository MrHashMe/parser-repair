# The test set run again at the hand-in commit

Note of 9 December 2026: "the hand-in commit" and "the code as handed in" mean commit `dcc7d3f`,
the state handed in on 8 December. The product code changed twice after it
(`docs/EVALUATION_PROTOCOL.md`, "After the freeze", items 12 and 13), and three more fixes changed it
after this note, on 12 December: two in the HTTP API and one in the start-up check
(`VALIDATION.md`, section 1).

The scored runs in `artifacts/study/test/` were made at commit `7647b55`. The product changed
after that commit (`docs/EVALUATION_PROTOCOL.md`, "After the freeze", item 6). To check that
those changes alter no judgement, two of the scored runs were made once more on the 36 test
cases, on the same real engines, at the commit named in each run's `environment.json`:

| Folder | What ran |
|---|---|
| `baseline_reference_unsafe/` | The baseline, the 29 reference repairs and the 244 deliberately harmful repairs |
| `27b_all_features/` | The 27B model with all four context features, with the same controls |

Both runs were started with `--descriptive-job-ids`, so every job carries the name of its
case, as in the scored runs; `environment.json` records this as `"job_ids": "descriptive"`.
The model is sent the job's name with the case, and such a name says in a few words what
changed in the log format. A study run therefore names its jobs neutrally by default since
the last review round (`docs/EVALUATION_PROTOCOL.md`, "After the freeze", item 7). The old
names are used here on purpose: this check asks whether the code as handed in gives the
same judgements as the code of the scored runs under the conditions of the scored runs.
What the model repairs without the hint is measured in `artifacts/study/test_opaque_names/`.

This is a regression check. It is not a scored run and it was made after the results were
known. `COMPARISON.txt` holds the output of `python -m scripts.compare_runs` for each folder
against the scored run of the same name: the rows whose outcome differs, or a line saying that
none does. The rows are matched by method, case and kind of harmful change, not by job name.

Outcome: every row of both runs ends as in the scored run of the same method (309 of 309 rows each).

## Memory during the 27B run

`memory_samples.csv` was written by the shell that started the 27B run, one row about every
three seconds (a pause of two seconds, plus the time a sample takes) from the start of that run
to its end. The loop that wrote it was not kept, so no stored script regenerates it
(`VALIDATION.md`, section 6, step 5). It is a measurement of this computer, not of the target
Mac. The columns are:

| Column | Read from |
|---|---|
| `computer_memory_in_use_bytes`, `computer_memory_total_bytes` | Windows (`Win32_OperatingSystem`): all memory minus free memory. This is the figure the product's memory guard reads. It includes every other program on the computer. |
| `graphics_memory_in_use_mib`, `graphics_memory_total_mib` | `nvidia-smi --query-gpu=memory.used,memory.total`: the whole card, other programs included |
| `model_server_working_set_bytes`, `model_server_private_bytes` | The `llama-server` process |
| `study_process_working_set_bytes` | The Python process running `scripts.run_study`, which holds the product's own code |
