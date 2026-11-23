# Grader Verification Map — `parser-repair` (`MAAI-7102-002`)

**Student:** Ahmed Mohamed Alhashmi (`26021248`) · **Instructor:** Professor Manzoor · **Course:** `MAAI-7102-002` (MBZUAI MSc Applied AI)  
**Scope Transparency Notice:** **`[TIER 1 SANDBOX — MOCKED ADAPTERS; LIVE MAC T2 PENDING]`** — All numbers below are **live-measured Tier-1 offline results** from `artifacts/` (zero fabricated figures). Target-host Apple Silicon MacBook Pro M5 Max runs (`Qwen3.8-27B`/`gpt-oss-20b`, live `DockerESAdapter` + `elastic-package 0.126.4`, live `rsigma`, macOS `pf` `T4`, APFS SSD `T9`) are explicitly marked **`[PENDING MAC EXECUTION]`** with turnkey commands in [`README.md`](README.md#9-tier-2-apple-silicon-macbook-pro-m5-max-runbook-pending-mac-execution).

---

## 1. `< 5-Minute` End-to-End Verification Commands

Run these four commands from the repository root (`Python 3.11.x`) to independently confirm every single claim:

```bash
# 1. Verify immutable docs/specs/* (16 files), AST 5-layer DAG (38 files), ruff, mypy --strict & 42/42 (100%) mutation kill (~30 s)
python tools/tasks.py check-arch

# 2. Run all 460 automated tests across 7 categories with branch+line coverage report (~225 s)
python tools/tasks.py test

# 3. Boot live loopback FastAPI (:8000) & run the 7-stage Cisco ASA %FTD-6-302013 + 6/6 Chaos + evidence.zip demo (~10.4 s)
python tools/tasks.py demo

# 4. Run strict submission verifier against artifacts/validation-artifacts.zip (~5 s)
python tools/verify_submission.py --strict
```

*(Alternatively, `python tools/tasks.py all` executes all **8 stages** end-to-end: `check-arch -> test -> infra-plan -> chaos -> figures -> sbom -> demo -> verify` in one command, matching `.github/workflows/ci.yml`.)*

---

## 2. Direct 100-Point Rubric Mapping

| # | Rubric Category (Weight) | Verified Evidence & Ground-Truth Numbers (`[TIER 1 SANDBOX]`) | Exact Files / Inspection Points |
|---:|---|---|---|
| **1** | **Alignment with Proposal & Architecture (15 pts)** | `100%` of `FR-1..FR-12`, `NFR-1..NFR-13`, all 23 components, 11 job states, 30 closed reason codes, 14 Draft 2020-12 schemas, 10 allowlisted processors, and `schema.sql` (`9` tables, `23` triggers, `9` indexes) loaded verbatim from immutable [`docs/specs/`](docs/specs/) (`16/16` SHA-256 verified, `0` drift). | [`docs/TRACEABILITY_MATRIX.md`](docs/TRACEABILITY_MATRIX.md), [`tools/lints.py`](tools/lints.py), [`docs/specs/`](docs/specs/) |
| **2** | **Functional Completeness & Correctness (20 pts)** | Full `%FTD-6-302013` repair lifecycle (`C1 -> C2 -> C3 -> C4/B1/manual -> C5 raw-bytes lint + retry -> G1–G6 -> C8 HTML -> approve -> C9 sole-writer activate + canonical PUT->GET read-back`), `re-attempt`, `revoke`, `ack`, `backup_failed` refusal, `delete-expired` tombstones, redacted `export-evidence` + `verify.py`, and monotonic `outcome_alarm` restore (`P2 -> P1 -> P0 -> []`). All 21 REST routes & 21 CLI subcommands functional across HTTP and direct SQLite modes. | [`src/parser_repair/core/`](src/parser_repair/core/), [`src/parser_repair/api/app.py`](src/parser_repair/api/app.py), [`src/parser_repair/cli/main.py`](src/parser_repair/cli/main.py), [`tests/e2e/test_e2e_asa_lifecycle.py`](tests/e2e/test_e2e_asa_lifecycle.py) |
| **3** | **Code Quality & Engineering Practices (20 pts)** | Clean PEP 621 `src/` layout (`38` source modules); `ruff` **`0`** errors; `mypy --strict` **`0`** errors across all 38 files; `tools/ast_check.py` **`0`** violations of all 8 `ADR-020` rules (hardened against `17` AST evasion probes in `RT4`: 0 cycles, sole `C9` write chokepoint, 0 `pickle`/`eval`/`exec`/`yaml.load`/`shell=True`, lean `core/`); **`16`** clean atomic Conventional Commits (`b4fb191..c992156`). | [`AGENTS.md`](AGENTS.md), [`pyproject.toml`](pyproject.toml), [`tools/ast_check.py`](tools/ast_check.py), [`git log --oneline`](.) |
| **4** | **Architecture, Integration & Technical Decisions (10 pts)** | Strict 5-layer `ADR-020` DAG + 4-service isolation topology (`workbench-api :8000`, `mock-llm`/`llama-server :8080`, `eval-es --network none`, `sandbox-es --network none`); ACID SQLite WAL + `record_outbox` (`T7`, Win32 `LockFileEx`, `os.link` CAS, torn-tail recovery) vs CQRS projections (`C8`/`runs.csv`) vs compensating monotonic rollback (`C9`); **6 adversarial red-team & stress-testing waves** (Wave B3 `c86f4a4` + 5 orthogonal post-implementation rounds `RT1–RT5` `0660a1b..c992156`: **83** real defects + `1` mutation-coverage gap closed). | [`docs/figures/implemented_architecture.mmd`](docs/figures/implemented_architecture.mmd), [`src/parser_repair/core/es_access.py`](src/parser_repair/core/es_access.py), [`src/parser_repair/core/outbox.py`](src/parser_repair/core/outbox.py) |
| **5** | **Testing, Validation & Performance (15 pts)** | **`460/460`** tests passed (`143` contract, `180` unit, `86` adversarial, `20` stress/soak, `18` integration, `7` chaos, `6` E2E across `27` test modules); **`85.33%`** combined line+branch coverage (`88.64%` line `10,303/11,624`, `77.75%` branch `3,939/5,066`; min module `78.78%` / `79%` rounded `core/startup_check.py`); **`42/42 (100.0%)`** AST mutation kill (`38` killed + `4` timeout in `25.53 s` across 11 modules incl. 8 Rounds 1–4 security/concurrency guards); **`6/6 PASS`** Chaos drills (`5.44 s`); 16-case benchmark **`C4 15/16 (93.8%)` vs `B1 v1 11/16 (68.8%)`** (`+25.0 pp`, 95% CI `[+4.0%, +57.1%]`, `MDE(80%)=31.25%`, strict `ADR-033` Verdict `Positive`), plus `-68.8 pp` No-C3 & `-12.5 pp` No-Retry ablations. | [`docs/TESTING_AND_EVALUATION_EVIDENCE.md`](docs/TESTING_AND_EVALUATION_EVIDENCE.md), [`artifacts/eval_summary.json`](artifacts/eval_summary.json), [`artifacts/mutation_report.json`](artifacts/mutation_report.json), [`artifacts/chaos_report.json`](artifacts/chaos_report.json), [`artifacts/figures/`](artifacts/figures/) |
| **6** | **Reproducibility, Deployment & Documentation (10 pts)** | 1-command 8-stage `python tools/tasks.py all`; local-only Terraform (`infra/terraform/`, `kreuzwerker/docker`, `--network none`, `3072 MiB`, `tmpfs /run/cm4`) + 4-service `compose.yaml` (`docker compose config -q` valid, ES healthchecks, `mock-llm` `do_POST`) + 2-stage non-root `Dockerfile` (hardened against `11` IaC evasion probes); CycloneDX 1.5 SBOM (`50` transitive components, `18/18` lock pins, `0` banned, `0` network calls, `--allow-network` opt-in); strict `validation-artifacts.zip` (`754,552 B`, `20` files + `MANIFEST.sha256`, `sha256:6dac65b4...2414e`, `manifest_sha256: sha256:ee0bb845...7e38e`, `0` errors/warnings). | [`infra/terraform/main.tf`](infra/terraform/main.tf), [`compose.yaml`](compose.yaml), [`Dockerfile`](Dockerfile), [`artifacts/sbom.cdx.json`](artifacts/sbom.cdx.json), [`artifacts/validation-artifacts.zip`](artifacts/validation-artifacts.zip) |
| **7** | **Demonstration, Understanding & Technical Defense (10 pts)** | Turnkey 7-stage live demo (`scripts/run_live_demo.py --headless`, **`7/7 PASS` in `10.39 s`**, integrated as Stage 7 of `tasks.py all`) paired 1-to-1 with timed 7:30 storyboard & 12 Lecture 01–09 Viva Q&As (`docs/DEMO_SCRIPT.md`), plus transparent AI Contribution Declaration (`docs/AI_CONTRIBUTION_DECLARATION.md`). *(Manual pre-upload items: student records `.mp4` screen capture & signs attestation.)* | [`scripts/run_live_demo.py`](scripts/run_live_demo.py), [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md), [`docs/AI_CONTRIBUTION_DECLARATION.md`](docs/AI_CONTRIBUTION_DECLARATION.md) |

---

## 3. Required Submission Artifacts Checklist (8/8 Mapped)

| # | Submission Artifact | Repository Location | Verified Status |
|---:|---|---|---|
| **1** | Source Code Repository & Git History | Root (`src/parser_repair/`, `tests/`, `tools/`, `scripts/`, `infra/`, `configs/`, `docs/specs/`) | **Verified** (`38` src files, `27` test modules / `460` tests, `16` atomic commits `b4fb191..c992156`, `0` AST/lint/mypy errors) |
| **2** | Implementation Report (9 Sections) | [`docs/IMPLEMENTATION_REPORT.md`](docs/IMPLEMENTATION_REPORT.md) & [`docs/IMPLEMENTATION_REPORT.pdf`](docs/IMPLEMENTATION_REPORT.pdf) | **Included** (companion build synchronized to `c992156`; zero fabricated numbers) |
| **3** | Updated Implemented Architecture Diagram | [`docs/figures/implemented_architecture.mmd`](docs/figures/implemented_architecture.mmd) | **Verified** (0 raw HTML tags via `tools/lints.py`; 38 modules + 4 services) |
| **4** | Proposal-to-Implementation Traceability Matrix | [`docs/TRACEABILITY_MATRIX.md`](docs/TRACEABILITY_MATRIX.md) | **Verified** (100% FR/NFR/Component/Gate/Test traceability + 6-wave hardening ledger + honest Tier-2 flags) |
| **5** | README & Grader Setup Guide | [`README.md`](README.md) & [`README_FOR_GRADER.md`](README_FOR_GRADER.md) | **Verified** (install, `.env`, 21 API routes, 21 CLI cmds, L6 troubleshooting, Tier-2 Mac runbook) |
| **6** | Testing & Evaluation Evidence Bundle | [`docs/TESTING_AND_EVALUATION_EVIDENCE.md`](docs/TESTING_AND_EVALUATION_EVIDENCE.md) & [`artifacts/validation-artifacts.zip`](artifacts/validation-artifacts.zip) | **Verified** (`754,552 B`, `20` files + `MANIFEST.sha256`, `sha256:6dac65b4...2414e`, `manifest_sha256: sha256:ee0bb845...7e38e`, `0` errors / `0` warnings) |
| **7** | Demonstration Script & Turnkey Runner | [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) & [`scripts/run_live_demo.py`](scripts/run_live_demo.py) | **Runner Verified (`7/7` in `10.39 s`)** · *Manual step: student records `.mp4` screen capture before LMS upload* |
| **8** | Contribution & AI Usage Declaration | [`docs/AI_CONTRIBUTION_DECLARATION.md`](docs/AI_CONTRIBUTION_DECLARATION.md) | **Prepared** · *Manual step: student signature required before LMS upload* |
