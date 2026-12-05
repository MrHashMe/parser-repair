# Verify the checkout in Ubuntu

Use this path to re-run the complete suite on a machine that can start WSL and open local TCP connections. The run uses the current Windows working tree, including eligible uncommitted changes, and keeps its reports in a new Linux directory.

## Launch from PowerShell

Open the project root in PowerShell. With the Ubuntu verification environment described below provisioned, run this single command.

```powershell
wsl.exe --distribution Ubuntu --exec python3 scripts/verify_wsl.py --python "~/.venvs/parser-repair/bin/python"
```

WSL starts in the Windows checkout mounted inside the guest. If the provisioned interpreter is elsewhere, replace the value of `--python` with its Linux path. If `python3` itself already has the pinned project dependencies, omit `--python`. Use the installed distribution name when it differs from `Ubuntu`.

## Ubuntu prerequisites

Use a guest with Python 3.11–3.13, Git, a working POSIX shell, `ssh-keygen` for signing tests and local TCP enabled. Provision the verification interpreter with the project’s full development, API, visualization and tokenizer requirements. To set up a new environment using an approved package index, run the following **in Ubuntu**, from the checkout. Python’s `venv` package must be installed for the chosen Python version.

```bash
python3 -m venv ~/.venvs/parser-repair
~/.venvs/parser-repair/bin/python -m pip install -r requirements.lock -c requirements-transitive.lock
~/.venvs/parser-repair/bin/python -m pip install -r requirements-tokenizer.lock -c requirements-transitive.lock
```

For the graded CPython 3.11 x86-64 Linux run, use the [60-wheel hash-locked setup](OFFLINE_LINUX_WHEELHOUSE.md) for the same interpreter before starting the command above. The simple development install is also available for a local rehearsal.

For an offline build, provision the interpreter from a reviewed Linux wheelhouse for this Python and architecture. [The wheelhouse tool](../tools/wheelhouse_lock.py) verifies the native resolution against an independently retained lock digest before a hash-checked installation. The verification runner uses the interpreter you supply and performs no package downloads. The mock acceptance commands exercise local processes; production Terraform, live engines and the physical Mac require their own witnesses.

## Read the run

At start the runner prints a Linux path such as `/tmp/parser-repair-verify-<id>`. Keep it until you have retained the required evidence. From Windows Explorer open `\\wsl.localhost\Ubuntu\tmp` and select that run. Starting a second run gives it its own directory.

| Output | What it establishes |
|---|---|
| `run.json` | Actual kernel, distribution, interpreter, Git baseline, SHA-256 of staged inputs, per-command exit codes and final status. A crashed run may remain `incomplete`. |
| `staged-inputs.json` | The files staged from this working tree, with hashes and executable flags. The Git baseline alone cannot identify uncommitted changes. |
| `test.log` and `repo/artifacts/pytest.xml` | Full test output and individual test results. Inspect failures, errors, skips and collection count before claiming acceptance. |
| `repo/artifacts/coverage.xml` and `repo/artifacts/test_run_receipt.json` | Fresh coverage and test provenance from the canonical test command. |
| `check-arch.log`, `chaos.log` and other task logs | Actual output from each stage, including command failures. |
| `repo/artifacts/validation-artifacts.zip`, `verify.log`, `verify-seal.log` | The newly built evidence archive, strict build result and subsequent read-only seal check. |

The runner stages the exact base commit with its tree and overlays working-file bytes under Linux `/tmp`. It preserves index executable flags and working-tree deletions. It includes untracked project code, fixtures, public documents and selected historical artifacts. It excludes runtime state, credential paths and past acceptance outputs. Historical model and video files retain their original provenance. Nothing is copied back into the Windows checkout.

The command order is full tests, architecture and mutation checks, infrastructure configuration, chaos drills, figures, SBOM, headless HTTP demonstration, strict archive build and strict read-back. Later stages run even when an earlier stage fails, so the logs retain independent results. A failed stage makes the overall exit status nonzero. A passing WSL run supports an Ubuntu software acceptance claim. Hosted CI, macOS performance, real-engine qualification and student verification each require separate evidence.
