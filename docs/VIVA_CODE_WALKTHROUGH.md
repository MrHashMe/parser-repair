# Technical defense rehearsal

The implementation rubric allocates 4 points to demonstrating the system, 3 to explaining code and design decisions, and 3 to answering questions and showing ownership. Ask a classmate to select a follow-up question without announcing it first. The recorded demonstration is one source of evidence. Personal understanding is assessed during the defense.

## Twelve-minute rehearsal

| Time | Examiner request | What a defensible answer shows |
|---|---|---|
| 0:00–4:00 | Demonstrate one release, then pause before approval. | Follow the [CLI demonstration](DEMO_SCRIPT.md). Read the G1/G2 checks in the HTML and identify the receipt. After approval, compare the baseline and activation sequences and digests. Say which engines ran. |
| 4:00–6:00 | Trace how an approved edit reaches the sandbox. | Open `approve_baseline` in [c8_report.py](../src/parser_repair/core/c8_report.py), then `activate_job` and `restore_stream` in [c9_release.py](../src/parser_repair/core/c9_release.py). Identify what is bound to the stream and where read-back is checked. Explain why a reviewed digest alone cannot authorize a different destination. |
| 6:00–9:00 | Change one decision and predict its observable effect. | Use the G2 exercise below. Predict which of three cases will fail before running pytest. Trace the result back to the comparison and restore the code in the practice copy. |
| 9:00–11:00 | Would you deploy C4 as the preferred repair method? | Open the paired [GPU results](../artifacts/runs_live_gpu.csv). B1 alone passed 13, C4 alone passed 4, both passed 3 and neither passed 12. Give a decision for these 32 cases and name the missing human evidence. |
| 11:00–12:00 | Identify one decision you personally verified and one open dependency. | Supply your own command, observed output, interpretation and limitation. Record personal work only after doing it in the [declaration](AI_CONTRIBUTION_DECLARATION.md). |

## Modify and debug a real boundary

G2 compares parsed fields with reference fields on held-out events. The rule accepts field F1 of at least 0.95 if the other guards also hold. This exercise changes equality behavior on an isolated copy. Begin at the repository root in a fresh PowerShell session with the project's Python environment activated.

```powershell
$checkout = (Get-Location).Path
$exercise = Join-Path ([IO.Path]::GetTempPath()) ('parser-g2-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $exercise | Out-Null
Copy-Item -Path src,tests,pyproject.toml -Destination $exercise -Recurse
Set-Location -LiteralPath $exercise
$env:PYTHONPATH = (Resolve-Path src).Path
$gates = 'src/parser_repair/core/c6_c7_gates.py'
$selector = 'tests/unit/test_gate_boundaries.py::test_g2_field_f1_with_extra_noncritical_fields'
python -m pytest -v $selector
```

The baseline should pass all three cases. In **the temporary copy** identified by `$exercise`, open `$gates` and find `_eval_g2_heldout`. Change only `and field_f1 >= 0.95` to `and field_f1 > 0.95`. Before running the test, predict the status on each row.

| Expected fields per event | Extra noncritical fields | Field F1 | Contract status |
|---:|---:|---:|---|
| 949 | 102 | 0.949 | Fail |
| 19 | 2 | 0.950 | Pass |
| 20 | 2 | 40/42 | Pass |

Run `python -m pytest -v $selector`. Expect exactly one failure, `[19-2-0.95-True]`. The candidate has 19 correct fields among 21 actual and 19 expected, giving F1 of 38/40. The stricter comparison rejects it at precisely the permitted boundary. This predicts an unnecessary rejection by G2. The other release gates still have independent responsibilities.

```powershell
Copy-Item -LiteralPath (Join-Path $checkout $gates) -Destination $gates -Force
python -m pytest -v $selector
Set-Location -LiteralPath $checkout
```

All three cases should pass again. The exercised comparator and its independent expected outcomes are in [c6_c7_gates.py](../src/parser_repair/core/c6_c7_gates.py) and [test_gate_boundaries.py](../tests/unit/test_gate_boundaries.py).

## Follow-up questions

| Question | Where to look | Evidence to explain |
|---|---|---|
| Which information can C4 see? | [repair_case.py](../src/parser_repair/core/repair_case.py) and [c4_adapter.py](../src/parser_repair/core/c4_adapter.py) | Point to the shown input used for proposing an edit. Trace how held-out events and reference answers are reserved for evaluation. |
| What happens if storing the release evidence fails after an external write? | [c9_release.py](../src/parser_repair/core/c9_release.py) and [test_c8_c9_ops.py](../tests/unit/test_c8_c9_ops.py) | Run `python -m pytest -v tests/unit/test_c8_c9_ops.py::test_restore_storage_interruption_closes_claim_and_allows_retry`. Identify what happens to the outstanding claim, refusal alarm and retry. |
| Why can an archive pass verification of its contents while the project fails a release check? | [verify_submission.py](../tools/verify_submission.py) | Explain the evidence each check reads. A SHA-256 match can establish that a failed test result was packaged faithfully. |
| How would four cases solved only by C4 affect your decision? | [evaluator.py](../src/parser_repair/core/evaluator.py) and the [evidence register](TESTING_AND_EVALUATION_EVIDENCE.md) | Explain why these cases motivate testing a combined approach on fresh inputs. The current comparison used simulated ES and Sigma and lacks independent human scoring. |
