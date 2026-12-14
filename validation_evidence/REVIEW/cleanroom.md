# Fresh installation and reproduction of the main study

**Starting revision** `7ad343b1702aff507e1a75694321ed0e2151bdfd`

**Run** 12 December 2026, 12:44–12:46 UTC+04, Windows build 10.0.26300.10248,
Git for Windows 2.52.0.windows.1, Python 3.11.7 and pip 23.2.1.

A separate AI reviewer followed the [README](../README.md) on the same workstation.
At that point the new bundle was still being prepared and the clone had no
`resubmission-2` tag. The reviewer used `git clone --no-local . ../_cleanroom_review`
from the implementation checkout, entered the clone, ran `git checkout --detach 7ad343b`
and verified the full revision with `git rev-parse HEAD`. The starting tree was clean.
This substitution leaves the bundle, release tag and ZIP comparison for a release check.

## What ran

1. In Git Bash, the reviewer ran the README's **Install** block from `python -m venv .venv`
   through `python -m pip check`, choosing `source .venv/Scripts/activate`. Python and pip
   both resolved inside the clone's new environment. Both dependency installs used
   `requirements-transitive.lock`. The editable install built `parser-repair 1.0.0`.
   All commands exited 0. Pip reported “No broken requirements found.”
2. `python -m scripts.simulated_walkthrough --headless` exited 0 and reported all seven
   stages passed in 16.17 seconds. The loopback API reported mock adapters. The first
   proposed repair failed the lint check and the second reached review. The script
   approved its receipt, activated the parser, checked the read-back and verified the
   21-file evidence archive. The simulated failures produced alarm messages on stderr.
   All eight fault drills passed.
3. The reviewer ran the entire **Recompute the stored results** block in Git Bash,
   preserving the seven input directories in the printed order. The analyzer reported
   checks of 1,071 stored rows against ledger records and stored objects for runs at
   `7647b55c9c6f`. It reproduced 2, 0 and 18 repairs out of 29 for the baseline, original
   7B prompt and expanded 27B prompt, respectively. Each accepted zero of seven cases
   without a repair.
4. `cmp artifacts/study/recheck/ANALYSIS.md artifacts/study/test/ANALYSIS.md` exited 0.
   Both files were 7,623 bytes with SHA-256
   `2735eda673779677ba6b52f74cae8cc0367d31ff2d7e7a9fffeff8784692b485`.
   The clone's final Git status showed only the new, untracked `artifacts/study/recheck/`.

## Setup and limits

No source edits, manual dependency choices or project settings were needed after checkout.
Pip used cached packages with network access available. A first installation on a disconnected
machine with an empty cache remains untested. The walkthrough used `127.0.0.1:8000`. Its
“LIVE MAC T2 PENDING” banner does not reflect the Mac run described in this revision's README.

This check covered the scripted simulation and recalculation from stored evidence. It
did not rerun the models, live engines, other studies or full test suite. It provides
no human approval or second-machine validation. Raw stdout, stderr and command statuses
remain outside the repository in the sibling folder `_cleanroom_review_logs/`.

## Additional runs by the maintainer agent

A separate clean installation ran `python tools/tasks.py all` at 06b4ffa and exited 0. Ruff, mypy, the AST and frozen-contract checks, all 100 mutation cases, 817 default tests with seven live skips, infrastructure validation, fault drills, the simulated benchmark, figures, dependency inventory, walkthrough and evidence generation completed. Strict verification had zero errors or warnings. The raw log is `../_before_codex_acaf882/checks/allClean.log` outside the repository. This run predates the last five regressions. Its simulation did not re-execute the model.

For the control repeat, use the live exports in the README and a new output directory. The study runs seed their own disposable nodes. Do not run two studies against the same nodes concurrently.

```bash
python -m scripts.run_study --cases configs/corpus_v2/test --arms b1_v1,reference,unsafe --out artifacts/study/my_replay/baseline_reference_unsafe
python -m scripts.compare_runs artifacts/study/test/baseline_reference_unsafe artifacts/study/my_replay/baseline_reference_unsafe
python -m scripts.analyze_study artifacts/study/my_replay/baseline_reference_unsafe --out artifacts/study/my_replay/ANALYSIS.md
python -m REVIEW.run_challenge --out artifacts/study/my_challenge
```

The 309 compared rows agreed. The separate challenge returned one passing reference and four rejected controls. Both kept their evidence archives. The supplementary workload probe needs the ASA case 01 mapping specifically. Replay that case before running `python -m REVIEW.replay_load`. An earlier run against another case's mapping correctly failed on the first destination batch.

At 589e79a a further clone into a new directory installed the three README dependency steps into a new virtual environment and passed `python -m pip check`. The same final code passed the full default suite in the implementation checkout with 822 passes and seven skips. Ruff, mypy, all 16 frozen contract checks, the AST rules and the 100 mutation cases passed. The earlier clean run remains the source for the complete `all` sequence. No report treats the extra Windows checks as another independent host.

The new 589e79a checkout also ran `python tools/tasks.py live-test` using the same two isolated Docker nodes and the 90 GiB workstation limit. Seven tests passed in 328.33 s. Before importing the two generated evidence files, the live receipt was verified against the implementation checkout. Its SHA-256 input digest agrees with the 822-pass default run. The final strict verifier accepted both receipts. Both test runs emitted one Starlette test-client deprecation warning.

## Follow-up at a11d5f0

The release-2 checkout and virtual environment described above were reused for live verification after checking out the recovery change. This was a distinct checkout on the same host, without another installation. All seven live tests passed in 353.51 seconds on the two real nodes. In the working checkout 825 ordinary tests passed in 361.23 seconds and seven live tests were skipped. Both runs reported the same Starlette test-client deprecation. The receipts matched the current source, test inventory and result files before the live evidence was imported. The [new crash transcript](recovery_drill.txt) records the separate activation interruption and the restored admission of work. No independent human or target Mac installation is implied.

## Release 4 setup

A separate `git clone --no-local` into `_admission_check` started at `ef1c136`. On this Windows workstation the operator created a new virtual environment with `python -m venv .venv` and used its Python for the following README steps.

1. `python -m pip install -r requirements.lock -c requirements-transitive.lock`
2. `python -m pip install -r requirements-tokenizer.lock -c requirements-transitive.lock`
3. `python -m pip install --no-build-isolation --no-deps -e .`
4. `python -m pip check` reported no broken requirements.

The checkout advanced to `4890fdc` during installation, before live testing. That commit changes only the mutation selectors in `tools/mutate_check.py`. Pip reused locally cached downloads when available. The live run used the two running isolated nodes and the separately installed rsigma binary. A second clone, `_admission_suite`, was detached at `4890fdc` for the complete ordinary run. It used the working environment and its own source on the import path. The module path was checked before starting. An ordinary run begun before the mutation selector change failed its mutation tooling check, with 827 passes, one failure and seven live skips. The loaded selector still expected the original guard. The receipt writer detected the input change and declined to issue evidence. That run was excluded and the new checkout used to run the entire suite with the corrected selectors.

The stable-input clone ran `python tools/tasks.py test` in 362.13 s of pytest time. There were 828 passes and seven live skips. The fresh installation ran `python tools/tasks.py live-test` in 362.32 s of pytest time, with seven passes. Each run reported the same Starlette test-client warning. Both receipts agreed with the working checkout before import and after copying. A separate [real interruption drill](recovery_drill_release4.txt) on the same code verified the earlier post-write cut with both live nodes.

## Release 5 diagnostic checks

After code changes only, the fresh installation from release 4 was used again. Git initially refused to switch revisions because the previous two live evidence files were locally generated. Those exact results were already in the verified package, and a named stash preserved both in the disposable clone. The clone then checked out `98a5185`. The dependency locks were unchanged, and `python -m pip check` again found no broken requirements. The complete default run used the working checkout. The separate live run used the prior installation and two running nodes. The independently calculated input digest agreed across the two trees.

The default suite passed 832 tests in 338.80 seconds with seven live skips. All seven passed separately on the real nodes in 348.17 seconds. Both receipts were checked against the final code and result files. Each run reported a deprecation warning for the Starlette test client and httpx.
