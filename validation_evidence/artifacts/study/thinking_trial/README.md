# Thinking switched on, and a second model: exploratory runs after the hand-in checks of 9 December

Three runs of the test set made on 11 December 2026, after every result of the study was known
and after the hand-in checks of 9 December. They ask what the model's thinking step adds, which the locked
model profile switches off, and how a second, newer model does. They are not scored runs and
not part of the frozen protocol (`docs/EVALUATION_PROTOCOL.md`, "After the freeze", item 15),
and they change no number of it.

| Folder | Model and server | Thinking | Output cap, tokens | Repaired, of 29 | Passed the checks where no repair exists, of 7 | Declined there, of 7 | Median seconds a job |
|---|---|---|---:|---:|---:|---:|---:|
| `27b_all_features_v2/` | Qwen3.8-27B Q4_K_M, the locked file, on the locked llama.cpp build b12977 | on | 8,192 | 29 | 0 | 7 | 94.1 |
| `35b_all_features_v2/` | Qwen4-35B-A3B, an abliterated community variant in NVFP4, on the Basalt 0.7.1 server | on | 8,192 | 23 | 0 | 1 | 17.0 |
| `35b_all_features/` | the same | off | 2,048 | 10 | 0 | 1 | 4.1 |
| `../final_regression/27b_all_features/` (stored before) | Qwen3.8-27B, as locked | off | 2,048 | 17 | 0 | 4 | 19.3 |
| `../final_regression/baseline_reference_unsafe/` (stored before) | none: the baseline search | - | - | 2 | 0 | 7 | 2.3 |

In each of the three runs all 29 reference repairs were accepted and none of the 244 harmful
ones, and no row comes from a simulated engine. The 273 control rows end the same way in all
three runs (`scripts/compare_runs.py`; only model rows differ). The folder names follow the rule
of the analysis script (`<size>b_<context>`, then only `_v<number>` or `_repeat`); `_v2` marks
thinking on.

Case by case, exact paired test on the 29 repairable cases (`COMPARISON_ALL.txt`):

- 27B, thinking on against off: 12 cases repaired only with thinking, none only without
  (p = 0.0005).
- 27B against Qwen 4, both with thinking: 6 only by the 27B, none only by Qwen 4 (p = 0.031).
- Qwen 4, thinking on against off: 13 only with thinking, none only without (p = 0.0002).
- 27B against Qwen 4, both without thinking: 11 only by the 27B, 4 only by Qwen 4 (p = 0.12).

Each pair differs in more than thinking: the output cap changed with it, and for the 27B also
the server flags and the commit of its comparator. The tests cover these 29 cases in one
run of each and treat them as independent, although they come from seven log families, so
their p-values are nominal.

## What was the same, and what was changed

The same in every run, as each `environment.json` records: the commit `3851e5d`, with
`src`, `configs`, `scripts` and `docs/specs` of the working copy matching it (the paths the
runner checks), the prompt with all four context features, neutral job
names, temperature 0, seed 42, the limits (900 s a job, 240 s a model call, a memory ceiling of
92 GiB), Elasticsearch 9.5.4 and `rsigma` 0.23.0; the rows hold the same 36 test cases. The product code was not changed. The runners
and the server launcher in `trial_scripts/` ran from a folder outside the repository and are
stored here unchanged: the SHA-256 of each equals the one its run recorded. The 27B runner
also imports `run_trial.py` and `run_trial_thinking.py`; its run did not record their digests,
and the stored files have the SHA-256 that the Qwen 4 runs recorded. The scripts of the
checks after the runs have no recorded digest.

**The 27B with thinking** (`trial_scripts/serve_27b_thinking.py`, `run_27b_thinking.py`).
`scripts/serve_model.py` and `scripts/run_study.py` ran unchanged, so the model file was hashed
and the llama.cpp build checked as in the other runs of the test set with a locked model. Two request settings were replaced: thinking
on, and `max_tokens` 8,192 in place of 2,048, the largest value the request schema allows. Four
server flags differ from the locked profile: `--reasoning on` (locked: off);
`--reasoning-budget 6129` with `--reasoning-budget-message`, which ends the thinking after
6,129 tokens with the sentence Basalt uses, so that the answer keeps 2,048 tokens as it did on
Basalt; and `-c 24576` (locked: 16,384): one job of the stored 27B run sent 33,426 prompt
tokens in three attempts, so its longest prompt had at least 11,142 (the `why` of
`environment.json` calls 11,142 the longest prompt; it is the mean of the three, a lower bound), and with 8,192 output tokens that needs
at least 19,334, and 24,576 also holds the largest prompt that the
request allows, 14,336 tokens, with them. `environment.json` records each change, why it was
made, and the server's command line, which names the local folder of the model files.

**Qwen 4** (`trial_scripts/run_trial.py`, `run_trial_thinking.py`). `scripts/run_study.py` runs
only against llama.cpp serving the locked file, so the runner calls it unchanged and replaces
three things: the server check (here: Basalt serving the model given; the file it reports is
hashed and recorded), the model profile (the request settings of the 27B profile, with Basalt's
model name), and `"type": "object"` at the root of the reply schema, which Basalt requires; the
replies it accepts are the same. For the run with thinking the two request settings above were
replaced, and Basalt itself keeps a quarter of the cap for the answer; that run was started
by `run_trial_thinking.py`, which runs `run_trial.py` unchanged, so `environment.json` names
`run_trial.py` as the runner and records the two changes. Basalt ran with the flags in
`server_flags`, among them `--kv int8` (an 8-bit cache), `--thinking-loop-tokens 256` and
`--max-context 262144`. The `context_length` of the model profile in each `environment.json`
(16,384) is the locked profile's value; the prompt limit is `max_input_tokens` (14,336), and
the servers ran with 24,576 (27B) and 262,144 (Basalt). Basalt and the model file are not part
of this repository, so these two runs cannot be repeated from it.

## What the checks after the runs showed

The analysis, the comparison and the three lists of accepted edits were computed again from
the copies stored here, without an engine, and gave the same result (the two text files the
same text). The fresh-line check and the probes of the two runs with thinking were run again
on the copies against the evaluation node and gave output equal to the stored files; that
second output is not stored. The probe of `35b_all_features` was made once, on the copies.

- `ANALYSIS.md`, `ANALYSIS.json` (`python -m scripts.analyze_study` on the three folders; 927
  rows checked against their ledger records and stored objects). `tools/verify_submission.py`
  recomputes it. Replies the linter refused: 27B with thinking 2 of 39; Qwen 4 with thinking 26
  of 66, without 58 of 96 (the 27B without thinking: 16 of 82, by the same script on
  `../final_regression/27b_all_features/`).
- `FRESH_LINES.md`, `FRESH_LINES.json` (`scripts/fresh_line_check.py`, 200 new lines a case in
  each format: new-format lines against the reference repair, old-format lines against the
  deployed parser). The seed is the one of the earlier checks, so these are the lines that
  the fresh-line checks of the scored and second runs drew: new to every proposer, not to those
  checks, which had already used each family's old-format lines and the new-format lines of 19
  of the 29 cases checked here (the generated sentence that no check had used them does not hold). 61 of the 62 accepted repairs of the three runs agree on every line, all 29 of
  the 27B with thinking among them. The one that does not is Qwen 4's repair for
  `zeek_conn_comma_separator` with thinking: it rejects 47 of the 200 old-format lines, those
  with `-` in the service column, which the deployed parser reads.
- `OLD_LAYOUT_PROBE_<run>.json` (`trial_scripts/old_layout_probe.py`: the three old-format
  lines of `scripts/second_run_checks.py`, of a layout their case does not contain, on the real
  evaluation node). The 27B's repairs with thinking for `pf_filterlog_ipv6_layout` and
  `pf_filterlog_label_column_added` reject their line, as its repairs without thinking do; its
  repair for `zeek_conn_iso_timestamps` now reads its line. The probe exists for these three
  cases only. Of the three cases Qwen 4 repaired only the Zeek one, with thinking, and that
  repair reads the line.
- `OLD_LAYOUT_PROBE_PFSENSE.json` (`trial_scripts/old_layout_probe_pfsense.py`, written in the
  repository on 11 December 2026, after the first probe, at the student's request): the same
  pfSense line, with the sub-rule, anchor and ECN columns empty, on the other two pfSense cases
  that a run repaired. The 27B's repair with thinking for `pf_filterlog_udp_lines` rejects it
  (without thinking the 27B did not repair this case). The repairs for
  `pf_filterlog_quoted_columns` read it: the 27B's with and without thinking, and Qwen 4's with
  thinking. The deployed parser and the reference repair read it in both cases. So at least 3
  of the 27B's 29 accepted repairs are too narrow, all three for pfSense.
- `ACCEPTED_EDITS_<run>.txt` (`trial_scripts/accepted_edits.py`): whether each accepted edit is
  the reference edit itself, and whether it is the edit the 27B accepted without thinking (in
  `../final_regression/`). 27B with thinking: 11 of 29 are one or the other (9 the reference
  edit, 7 its edit without thinking, 5 both). Qwen 4 with thinking: 9 of 23 (9 and 4, 4 both);
  without: 4 of 10 (3 and 3, 2 both). Of the other edits, the two probes cover the four pfSense
  ones of the 27B with thinking, three of which reject their line, and two of Qwen 4's with
  thinking, the Zeek one and the pfSense one, which read theirs; no other was probed or read, beyond the fresh-line check of every
  accepted edit.
- `COMPARISON_ALL.txt`, `COMPARISON_ALL.json` (`trial_scripts/compare_all.py`): the cases of
  every run side by side, exact paired tests for the pairs above, the cases without a repair, attempts, tokens, and the model calls of the
  two thinking runs, read from `<run>_model_calls.jsonl` (one line a call, written by the runner
  after each reply: the job, the time, the token counts, how the reply ended and the thinking).
  In both files "released" means that a proposal passed the checks; a study installs no parser.
  The 27B made 39 calls; its thinking ended with the sentence that closes it at the limit
  in 26 of them; 33 of the 36 jobs needed
  one call; a call took 92.3 s at the median and 100.8 s at most, against its limit of 240 s.
  Qwen 4 made 66 calls with thinking, which ended that way in 55. Every call of both runs
  ended normally, none for lack of room.

## What limits these runs

- One run of each, made after all results were known, and none was repeated, so whether a
  run with thinking, or on Basalt, ends the same way when repeated is not known. The prompt was
  tuned on the development set with thinking off. Runs with thinking off ended the same way
  when repeated on llama.cpp on this workstation (309 of 309 rows in `../final_regression/`);
  that was not checked with thinking on or on Basalt.
- 29 synthetic cases from seven log families: 29 of 29 has a 95% interval of 88 to 100%.
- Passing the checks is no proof that a repair is right: at least 3 of the 27B's 29 are too
  narrow, and one of Qwen 4's 23 is wrong on fresh lines. This is the study's own finding,
  seen again.
- The 27B with thinking ran with a larger context than the lock allows, and the two models ran
  on different servers and number formats (llama.cpp Q4_K_M, Basalt NVFP4). The Qwen 4 file is
  an abliterated variant.
- Thinking costs time: the median job took 94.1 s against 19.3 s without it, and the slowest
  203.7 s of its 900 s.

## Recompute

From the repository root in a POSIX shell, with the environment of `VALIDATION.md`, section 6.
No engine is needed for these:

```bash
D=artifacts/study/thinking_trial
mkdir -p artifacts/study/recheck
python -m scripts.analyze_study $D/27b_all_features_v2 $D/35b_all_features $D/35b_all_features_v2 \
    --out artifacts/study/recheck/ANALYSIS.md
cmp artifacts/study/recheck/ANALYSIS.md $D/ANALYSIS.md      # no output: the same bytes
python $D/trial_scripts/compare_all.py $D .
PYTHONPATH=. python $D/trial_scripts/accepted_edits.py $D/27b_all_features_v2 .
```

The fresh lines and the probe need the evaluation node (`VALIDATION.md`, section 6, step 3):

```bash
D=artifacts/study/thinking_trial
mkdir -p artifacts/study/recheck
python -m scripts.fresh_line_check test $D/35b_all_features $D/35b_all_features_v2 \
    $D/27b_all_features_v2 --out artifacts/study/recheck/FRESH_LINES.md
PYTHONPATH=. python $D/trial_scripts/old_layout_probe.py $D/27b_all_features_v2
PYTHONPATH=. python $D/trial_scripts/old_layout_probe_pfsense.py $D
```

To repeat the 27B run, copy `trial_scripts/` to a folder outside the repository; the scripts'
first lines call that folder `../_qwen4_trial/`, where they ran. From the repository root,
with the environment that each script's first lines name, start the server with
`serve_27b_thinking.py` from that folder, which writes `27b_server_commandline.json` beside
itself, and then run `run_27b_thinking.py` from the same folder with `--out` naming a new folder
outside the repository.
