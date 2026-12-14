# Changes made during this run

Every change to a tracked file during the run, with its reason and diff. The tree started
clean at `7e953d182dadcbd7b0517ed83e29b8841297317d` (`resubmission-1`).

## Change 1: the live test fixture makes its API token file owner-only

- **File:** `tests/live/test_real_engines.py`, fixture `at_review` (one line added). No source,
  config, lock file or stored result was changed.
- **Agreed by:** [reviewer name withheld], before the rerun at 20:49 (the exact time was not recorded), answering "Fix test, rerun" to the
  question of how to go on after the failure of step 3.
- **Why:** step 3 (`python tools/tasks.py live-test`) failed on this Mac with 3 errors, all
  `{"reason_code":"dependency_error","detail":"Secret file permissions must be 0600","http_status":503}`
  from `POST /v1/approvals/baseline` (`logs/step3_live_test.txt`). The fixture writes the API
  token with `write_text`, which under this shell's umask `022` creates a 0644 file. The API's
  `check_secret_file_permissions` (`src/parser_repair/core/platform_io.py`) refuses any group
  or other permission bit on POSIX hosts and only gives an advisory on Windows, where the
  stored live run was made. The product's check was left as it is; the test now creates the
  file the way the README tells an operator to (`chmod 600`).
- **Diff** (also in `logs/change1_test_token_chmod.diff`):

```diff
diff --git a/tests/live/test_real_engines.py b/tests/live/test_real_engines.py
index 0c5fa21..c098382 100644
--- a/tests/live/test_real_engines.py
+++ b/tests/live/test_real_engines.py
@@ -60,6 +60,7 @@ def at_review(
     config = WorkbenchConfig.from_env(project_root=project_root, var_dir=tmp_path / "var")
     config.ensure_var_dirs()
     config.api_token_file.write_text("live-api-test-token\n", encoding="utf-8")
+    config.api_token_file.chmod(0o600)  # owner-only, as the API requires on macOS and Linux
     headers = {"Authorization": "Bearer live-api-test-token"}
     target = {"stream": stream, "pipeline_id": pipeline}
 
```

- **Checks after the change** (AGENTS.md section 4):
  - `ruff check src/parser_repair tests/`: All checks passed; `mypy src/parser_repair`: Success,
    no issues in 40 source files; `python tools/ast_check.py`: PASS, 0 violations
    (`logs/change1_checks.txt`).
  - `pytest -q` on the simulated engines (live variables unset), 20:52:13–20:55:29, exit 0
    (`logs/change1_pytest_full.txt`). The `-q` on the command line plus `-q` in `addopts` hid
    the summary line; the progress lines show 760 results: 754 `.` (passed) and 6 `s`
    (skipped).
  - Step 3 run again with the change, 20:49:20–20:52:05: `6 passed, 1 warning in 165.31s`,
    exit 0 (`logs/step3_live_test_rerun_after_change1.txt`).
- **Status:** the change is left in the working tree, not committed.

## Tracked file restored: `artifacts/pytest_live.xml`

Not a change of this run but an effect of it: `tools/tasks.py live-test` writes its JUnit
report to the tracked file `artifacts/pytest_live.xml` (the stored Windows result). After each
of the two step-3 runs, this run's report was copied into `logs/` (`step3_pytest_live.xml`,
`step3_rerun_pytest_live.xml`; first diff in `logs/step3_pytest_live_xml.diff`) and the
tracked file was put back with `git checkout -- artifacts/pytest_live.xml`, as [reviewer name withheld]
decided ("Restore it").

## Change 2: a second 27B run with a raised memory ceiling

- **What:** the environment variable `WORKBENCH_MEMORY_CEILING_BYTES=48318382080` (45 GiB,
  about 94% of this machine's 51539607552 bytes) was set for one further 27B study only. No
  tracked file was changed: this is a setting of the run, read by
  `WorkbenchConfig.from_env` (`src/parser_repair/config.py`, line 395), not a code change.
- **Output folder of its own:** `artifacts/study/mac/27b_all_features_ceiling45g`. The first 27B
  run, `artifacts/study/mac/27b_all_features`, was kept as it was and stays the result made
  under the default ceiling.
- **Agreed by:** [reviewer name withheld], "Yes, rerun 27B", answering whether the 27B study should be
  run again with a raised ceiling (rule 4: "A further run with a raised ceiling is my decision;
  it would get its own output folder and an entry in `CHANGES.md`").
- **Why this figure:** [reviewer name withheld] named no figure; Claude Code chose it. In the first 27B
  run the default ceiling of 44775034060 bytes (41.70 GiB) refused 22 cases, and the highest of
  the 10-second samples taken the tool's way was 45262389248 bytes (42.15 GiB,
  `logs/step6_memory_samples_27b.csv`). 45 GiB is 3.3 GiB above the default and 2.85 GiB above
  that highest sample, and still below the machine's memory. The guard compares only this
  RAM figure with the ceiling (`_MemoryWatchdog._poll_once`, `src/parser_repair/core/worker.py`);
  it does not read swap.
- **Diff:** none (no tracked file changed).
