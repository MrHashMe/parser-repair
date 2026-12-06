# Grader's guide

The project repairs security-log parsers under human release control. For the final assessment, start with the submitted final report PDF, presentation and [root validation record](VALIDATION.md). The assessed implementation is release `v1.0.1` at `73d96dc8130cfea277641571b4b9bfdadcbbc939`. The earlier implementation report and 5:04 CLI recording below document the implementation milestone. The recording uses edited timing and synthetic narration.

| Deliverable | Location | How to interpret it |
|---|---|---|
| Source and configuration | `src/parser_repair/`, `configs/`, `pyproject.toml` | API, CLI and the evaluator share the worker. |
| Repository and setup | [README](README.md), `git log` | Use `git rev-parse HEAD` and `git status --short` to identify the exact checkout. |
| Implementation report | [PDF](docs/IMPLEMENTATION_REPORT.pdf) and [Markdown](docs/IMPLEMENTATION_REPORT.md) | Design, results, deviations and limitations. |
| Requirements and decisions | [Traceability matrix](docs/TRACEABILITY_MATRIX.md) | The frozen earlier deliverables are historical. Their corrections are recorded in report section 3. |
| Test and evaluation evidence | [Validation record](VALIDATION.md), [December 6 Windows NFR measurement](docs/validation_evidence/nfr_stress_2026-12-06.json), [archived 7B results](artifacts/eval_summary_live_gpu.json) | The Windows measurement used simulated engines. Only the 7B inference component ran on real GPU hardware in the archived experiment at `a7ca2ba`. |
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

Follow section 6 of the [validation record](VALIDATION.md#6-how-to-reproduce) for the exact checkout, tool installation, test and evaluation commands. It sends new mutation, test, coverage and stress results to a unique temporary directory and verifies the original seal before and after the run. For a deliberate rebuild, use the separately described disposable checkout.

The PDF can be regenerated from the Markdown with `python scripts/render_implementation_report.py`. The renderer uses fonts shipped with the pinned ReportLab package.

The full suite includes actual loopback socket traffic and a shell-script dry run. An in-process API success does not discharge those transport checks. The strict verifier reports any failing or unavailable acceptance evidence. An archive manifest verifies file integrity, even when tests recorded inside the archive failed.

## Reading the empirical result

On 32 archived cases, B1 passed 16 and the real 7B proposer passed 7. Elasticsearch and Sigma were simulated. Formal verdict **Inconclusive**; the study lacks the prospective controls and complete human audit required in proposal §13.2. The separate Tier-1 mock benchmark tests wiring and must not be used to rank models.
