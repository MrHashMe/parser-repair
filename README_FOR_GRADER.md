# Grader's guide

The project repairs security-log parsers under human release control. Start with the nine-page [implementation report](docs/IMPLEMENTATION_REPORT.pdf) and the [5:04 recorded CLI walkthrough](artifacts/demo_walkthrough.mp4). The recording uses actual local command results, simulated adapters, edited timing and synthetic narration.

| Deliverable | Location | How to interpret it |
|---|---|---|
| Source and configuration | `src/parser_repair/`, `configs/`, `pyproject.toml` | API, CLI and the evaluator share the worker. |
| Repository and setup | [README](README.md), `git log` | Use `git rev-parse HEAD` and `git status --short` to identify the exact checkout. |
| Implementation report | [PDF](docs/IMPLEMENTATION_REPORT.pdf) and [Markdown](docs/IMPLEMENTATION_REPORT.md) | Design, results, deviations and limitations. |
| Requirements and decisions | [Traceability matrix](docs/TRACEABILITY_MATRIX.md) | The frozen earlier deliverables are historical. Their corrections are recorded in report section 3. |
| Test and evaluation evidence | [Evidence register](docs/TESTING_AND_EVALUATION_EVIDENCE.md), `artifacts/` | Distinguish fresh results from the archived 7B inference run at `a7ca2ba`. |
| Demo | [Recording](artifacts/demo_walkthrough.mp4), [guide](docs/DEMO_SCRIPT.md) | The recorded run follows baseline, scan, repair, review, approval, activation and status. |
| Deployment | `compose.yaml`, `infra/terraform/`, `scripts/startup_mac.sh` | Mock Compose and host-based live execution have different prerequisites. |
| Contribution and viva | [Declaration](docs/AI_CONTRIBUTION_DECLARATION.md), [code walkthrough](docs/VIVA_CODE_WALKTHROUGH.md) | The student completes the personal verification and signature. |

The implementation plan PDF and earlier phase PDFs are archived design documents. For acceptance evidence from this checkout, use the dated implementation report and evidence register above.

## Verification added after the first review

| Question | Reproducible evidence |
|---|---|
| Which work could justify an implementation grade above 95? | [Rubric plan, projected criteria and present score](docs/DISTINCTION_PLAN.md) |
| Which design claims have original records? | [Earlier Windows ES 9.5.4 measurements and pilot](docs/historical_evidence/README.md) |
| Can another runner reproduce the submitted checkout? | [Ubuntu verification](docs/WSL_VERIFICATION.md) and [Linux wheel hashes](docs/OFFLINE_LINUX_WHEELHOUSE.md) |
| How are real alerts and releases checked? | [Target-host engine and release procedure](docs/LIVE_ENGINE_ACCEPTANCE.md) |
| How sensitive is the model result to Cisco representation? | [Paired sensitivity analysis](docs/PAIRED_SENSITIVITY.md) |
| How would an independent operator complete the blind study? | [Assignment, scoring and data handling](docs/OPERATOR_STUDY.md) |

See the [Mac portability revision](Mac_Verification/README.md) for the student-run M5 Pro smoke test and the subsequent source correction.

## Reproduce the checks

After installing the pinned dependencies, run the following from the repository root.

```console
ruff check src/parser_repair tests/
mypy src/parser_repair
python tools/ast_check.py
python tools/tasks.py test
python tools/tasks.py check-arch
python tools/tasks.py chaos
python tools/tasks.py figures
python tools/tasks.py verify
```

The PDF can be regenerated from the Markdown with `python scripts/render_implementation_report.py`. The renderer uses fonts shipped with the pinned ReportLab package.

The full suite includes actual loopback socket traffic and a shell-script dry run. An in-process API success does not discharge those transport checks. The strict verifier reports any failing or unavailable acceptance evidence. An archive manifest verifies file integrity, even when tests recorded inside the archive failed.

## Reading the empirical result

On 32 archived cases, B1 passed 16 and the real 7B proposer passed 7. Elasticsearch and Sigma were simulated. Formal verdict **Inconclusive**; the study lacks the prospective controls and complete human audit required in proposal §13.2. The separate Tier-1 mock benchmark tests wiring and must not be used to rank models.
