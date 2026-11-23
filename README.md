# `parser-repair` — AI-Assisted Security-Log Parser Repair Workbench

**Course:** `MAAI-7102-002` — Systems Engineering for Applied AI (MBZUAI MSc Applied AI)  
**Author:** Ahmed Mohamed Alhashmi (`26021248`) · **Instructor:** Professor Manzoor  
**Package Version:** `1.0.0` · **Python:** `3.11.x` · **Repository Baseline:** `b4fb191..c992156`

> **Zero-Fabrication & Honesty Banner:** **`[TIER 1 SANDBOX — MOCKED ADAPTERS; LIVE MAC T2 PENDING]`**  
> All code, schemas, SQLite triggers, AST boundaries, gates, chaos drills, mutation tests, and 16-case benchmark numbers reported in this repository were **executed and verified live** on Windows 11 using real-logic deterministic Tier-1 adapters (`MockESAdapter`, `MockLLMAdapter`, offline 15-rule `RSigmaRunner`). Every `RunRecord v1` stamps `adapter_is_mock=True` and `rsigma_is_mock=True`, and `[MOCKED]` banners appear explicitly across `C8` HTML reports, `GET /health`, `artifacts/runs.csv`, and all 4 vector figures. Target-host Apple Silicon MacBook Pro M5 Max runs (`Qwen3.8-27B`/`gpt-oss-20b` via `llama-server`, live `DockerESAdapter` + `elastic-package 0.126.4`, live `rsigma`, macOS `pf` firewall `T4`, APFS SSD drill `T9`) are explicitly marked **`[PENDING MAC EXECUTION]`** with a turnkey runbook below.

---

## 1. System Overview & Key Verified Tier-1 Results

`parser-repair` repairs drifted Elasticsearch security-log ingest pipelines (e.g., Cisco ASA `%ASA-6-302013` drifting to Firepower `%FTD-6-302013`, plus Fortinet FortiGate transfer) under **SAE L2–L3 bounded autonomy**:

1. **Frozen Deterministic Gates (`C5` + `G1–G6`):** Raw LLM reply bytes pass a 10-check allowlist/ReDoS/pointer linter (`C5`) and independent replay/mapping/Sigma/ReDoS gates (`G1`, `G2`, `G3=N/A`, `G4`, `G5`, `G6`) on an isolated evaluation node (`eval-es`) with held-out lines and oracles strictly excluded from model prompts.
2. **Human Exact-Receipt Approval (`C8`):** Reviewers inspect a static, bidi/HTML-escaped, deny-all-CSP HTML diff (`var/reports/{job_id}.html`) with untrusted LLM rationales completely stripped to mitigate human inattentional blindness (*"Gorillas in Our Midst"* / `T11`).
3. **Sole-Writer Reversible Releases (`C9`):** Only `core/c9_release.py` may call `core/es_access.py::write_pipeline_c9_only` (role `l15-c9`, enforced statically by `tools/ast_check.py`), executing canonical `PUT -> GET` read-back verification, `T12b` resolve-before-reinstall on fault, and strictly monotonic forward-only rollback (`P2 -> P1 -> P0 -> []`) backed by SQLite WAL (`9` tables, `23` triggers, `9` indexes), `0o444` CAS, and a crash-safe binary-LF hash-chained outbox (`T7`).

### Tier-1 Verified Core vs. Tier-2 Mac Hardware Scope

| Scope Tier | Execution Status | Key Verified Evidence / Pending Target |
|---|---|---|
| **Tier 1 — Executable Core** *(Windows 11 / POSIX offline)* | **VERIFIED `[TIER 1 SANDBOX — MOCKED ADAPTERS]`** | **`460/460`** tests (`0` failed across `27` test modules & `7` categories); **`85.33%`** combined line+branch coverage (`88.64%` line `10,303/11,624`, `77.75%` branch `3,939/5,066`; min module `78.78%` / `79%` rounded `core/startup_check.py`); `ruff` (`0`), `mypy --strict` (`0`), `ast_check.py` (`38` files, `0` violations, hardened against `17` evasion probes), `lints.py` (`16/16` immutable `docs/specs/*`, `0` errors); **`42/42 (100.0%)`** AST mutation kill (`38` killed + `4` timeout in `25.53 s`); **`6/6 PASS`** Chaos suite (`5.44 s`); 16-case benchmark **`C4 15/16 (93.8%)` vs `B1 v1 11/16 (68.8%)`** (`+25.0 pp`, 95% CI `[+4.0%, +57.1%]`, `MDE(80%)=31.25%`, strict `ADR-033` Verdict `Positive`); `50` transitive CycloneDX 1.5 SBOM components (`18/18` lockfile pins, `0` network calls); `7/7` live demo (`10.39 s`); strict `validation-artifacts.zip` (`754,552 B`, `20` files + `MANIFEST.sha256`, `sha256:6dac65b4...2414e`, `0` errors / `0` warnings); **6 adversarial red-team & stress waves** (Wave B3 + 5 orthogonal post-implementation rounds `RT1–RT5`: **83** real defects + `1` mutation-coverage gap closed, `+119` permanent tests `341 -> 460`). |
| **Tier 2 — MacBook Pro M5 Max** *(`arm64`, 64 GB unified)* | **`[PENDING MAC EXECUTION]`** | Live `llama-server` (`Qwen3.8-27B Q4_K_M` / `gpt-oss-20b`), live `DockerESAdapter` (ES 9.5.5 `arm64`), live `rsigma 0.23.0`, `elastic-package 0.126.4` (`T5`), macOS `pf`/`pflog0` zero-egress witness (`T4`), `_assistant`/`_llama` `EACCES` isolation, APFS Encrypted SSD restore drill (`T9`), live human `T11` canary. |
| **Tier 3 — Explicitly Deferred** | **Deferred by Design** | `G3` OCSF `1.9.0` class `4001` (emits `status="N/A"`), cloud workers / public API (`ADR-018`), K8s/MLflow/Airflow (`ADR-028`), model fine-tuning/RAG. |

---

## 2. Implemented Architecture Overview

Full 38-module diagram source: [`docs/figures/implemented_architecture.mmd`](docs/figures/implemented_architecture.mmd).

```mermaid
flowchart LR
    CLI["CLI (21 cmds)\ncli/main.py"] --> API["FastAPI :8000 (21 routes)\napi/app.py (127.0.0.1)"]
    API --> WRK["Worker & Evaluator (L4)\ncore/worker.py · evaluator.py"]
    WRK --> PIPE["Pipeline C1-C8 & B1 v1 (L2)\nZero sandbox-es Writes"]
    API --> C9["C9 Release Authority (L3)\nSOLE l15-c9 Writer (AST-Enforced)"]
    PIPE --> DB[("SQLite WAL + 0444 CAS\n+ Binary LF Outbox (L1)")]
    PIPE --> LLM["LLM Service :8080\nllama-server / mock-llm"]
    PIPE --> EES[("eval-es\n--network none")]
    C9 == "write_pipeline_c9_only" ==> SES[("sandbox-es\n--network none")]
```

Internal imports across all 38 modules under `src/parser_repair/` obey the strict acyclic 5-layer `ADR-020` DAG enforced by `tools/ast_check.py`:
- **Layer 0:** `__init__` -> `errors` -> `config` -> `core.platform_io` -> `core.schemas` -> `adapters.base`
- **Layer 1:** `core.{db,cas,outbox,es_access,rsigma_runner}`, `adapters.{es_mock,es_docker,llm_mock,llm_http}`
- **Layer 2:** `core.{c1_monitor,c2_store,c3_localizer,repair_case,c4_adapter,c5_linter,c6_c7_gates,b1_baseline,c8_report,reconcile,backup}`
- **Layer 3:** `core.{c9_release,startup_check,evidence_export}` (no Layer-3 -> Layer-3 imports)
- **Layer 4:** `core.{worker,evaluator}`, `api.{models,app}`, `cli.main`

---

## 3. Prerequisites & Installation

### Prerequisites
- **Required (Tier-1 Offline Verification):** Python **`3.11.x`** (`>=3.11,<3.12`), Git.
- **Optional (Live Local Containers / Tier-2):** Docker Desktop / Colima (`docker compose`), Terraform `>= 1.6` (`kreuzwerker/docker`), `llama-server` (`b11429`), `rsigma 0.23.0`, `elastic-package 0.126.4`.

### Online Installation (Fresh Virtualenv)
```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
pip install -e ".[api,viz,dev]"
```

### Offline / Air-Gapped Installation (Host-Pinned `requirements.lock`)
```bash
pip install --no-build-isolation --no-deps -e .
```
All 18 pinned package versions (`fastapi==0.127.0`, `uvicorn==0.40.0`, `pydantic==2.12.5`, `httpx==0.28.1`, `PyYAML==6.0.2`, `jsonschema==4.23.0`, `pandas==2.3.3`, `scipy==1.16.3`, `numpy==2.2.6`, `reportlab==4.4.7`, `PyMuPDF==1.26.7`, `tabulate==0.9.0`, `jinja2==3.1.6`, `pytest==9.0.2`, `pytest-cov==7.0.0`, `ruff==0.14.10`, `mypy==1.19.1`, `setuptools==65.5.0`) are audited offline by `tools/sbom_and_audit.py` against [`requirements.lock`](requirements.lock).

---

## 4. Configuration & Secrets (12-Factor)

Copy [`.env.template`](.env.template) to `.env` (never commit `.env` or `var/`):

```bash
cp .env.template .env
mkdir -p var/secrets
python -c "import secrets, pathlib; pathlib.Path('var/secrets/api.token').write_text(secrets.token_hex(24) + '\n', encoding='utf-8')"
python -c "import secrets, pathlib; pathlib.Path('var/secrets/llm.key').write_text(secrets.token_hex(24) + '\n', encoding='utf-8')"
# On POSIX (macOS / Linux) — enforced strictly by core/platform_io.py:
chmod 600 var/secrets/api.token var/secrets/llm.key
```

Key environment variables (validated at startup in [`src/parser_repair/config.py`](src/parser_repair/config.py)):

| Variable | Default | Purpose & Security Guard |
|---|---|---|
| `WORKBENCH_ADAPTER_MODE` | `mock` | `mock` (Tier-1 deterministic real-logic adapters) or `live` (Docker ES + `llama-server`) |
| `WORKBENCH_BIND_HOST` | `127.0.0.1` | Strictly validated in `{127.0.0.1, localhost, ::1}` (non-loopback raises `ValueError`) |
| `WORKBENCH_BIND_PORT` | `8000` | Loopback FastAPI port |
| `WORKBENCH_API_TOKEN_FILE` | `var/secrets/api.token` | Bearer token for all 20 `/v1/*` routes (`hmac.compare_digest`; POSIX `0600` required) |
| `WORKBENCH_API_URL` | *(unset)* | Optional; when set, CLI dispatches over loopback HTTP instead of direct SQLite WAL |
| `LLM_BASE_URL` | `http://127.0.0.1:8080` | Loopback-only in live mode (`mock-llm` hostname allowed only when `WORKBENCH_ADAPTER_MODE=mock`) |
| `LLM_API_KEY_FILE` | `var/secrets/llm.key` | Local `llama-server` key (POSIX `0600` required; never shared with ES) |
| `LLM_MODEL_PROFILE` | `qwen38_27b` | Selects profile from [`configs/model.lock.json`](configs/model.lock.json) (`qwen38_27b` or `gpt_oss_20b`) |
| `EVAL_ES_CONTAINER` / `SANDBOX_ES_CONTAINER` | `eval-es` / `sandbox-es` | Local Docker container names for `DockerESAdapter` |
| `WORKBENCH_SEED` / `RSIGMA_BIN` | `42` / `rsigma` | Global RNG seed and Sigma CLI binary path |

---

## 5. One-Command Verification & Turnkey Live Demo

[`tools/tasks.py`](tools/tasks.py) is the zero-dependency cross-platform runner (identical on Windows 11 PowerShell, macOS, and Linux; [`Makefile`](Makefile) delegates every target to it):

```bash
# Run the complete 8-stage verification pipeline (check-arch -> test -> infra-plan -> chaos -> figures -> sbom -> demo -> verify)
python tools/tasks.py all

# Run the 7-stage turnkey live demo standalone (boots loopback FastAPI :8000, runs %FTD-6-302013 C1->C9 + 6/6 Chaos + evidence zip)
python tools/tasks.py demo
```

| Target (`python tools/tasks.py <target>`) | Underlying Command(s) | Verified Tier-1 Gate |
|---|---|---|
| `check-arch` | `ruff`, `mypy`, `ast_check.py`, `lints.py`, `mutate_check.py --min-kill 0.85` | `0` errors; **`42/42 (100.0%)`** mutation kill (`25.53 s`) |
| `test` | `pytest --cov=parser_repair --cov-branch --cov-fail-under=85` | **`460/460 passed`**, **`85.33%`** combined coverage (`88.64%` line / `77.75%` branch) |
| `infra-plan` | `tools/validate_iac.py --out artifacts/iac_audit.json` | `0` errors (Terraform + Compose + Dockerfile; `11` IaC evasion checks) |
| `chaos` | `scripts/chaos_break_test.py --output artifacts/chaos_report.json` | **`6/6 PASS`** (`5.44 s`) |
| `figures` | `scripts/run_benchmark.py --mode mock` + `scripts/make_figures.py` | `64` CSV rows, 4 PDFs + 4 PNGs, MD/LaTeX tables (`19.98 s`) |
| `sbom` | `tools/sbom_and_audit.py` *(offline default; `--allow-network` opt-in)* | `50` CycloneDX 1.5 components, `18/18` pins, `0` network calls |
| `demo` | `scripts/run_live_demo.py --headless` | **`7/7 stages PASS`** (`10.39 s`) |
| `verify` | `tools/verify_submission.py --strict --build-zip artifacts/validation-artifacts.zip` | **`PASS`** (`0` errors, `0` warnings, `754,552 B`, `sha256:6dac65b4...2414e`) |
| `all` | **All 8 stages:** `check-arch` -> `test` -> `infra-plan` -> `chaos` -> `figures` -> `sbom` -> `demo` -> `verify` | Complete green offline build (matches `.github/workflows/ci.yml`) |

To launch the live demo with interactive browser preview of the `C8` HTML report:
```bash
python scripts/run_live_demo.py
```

---

## 6. Control-Plane API (`127.0.0.1:8000`) & CLI Reference

### Starting the Loopback API Server
```bash
# Via uvicorn factory (default 127.0.0.1:8000):
uvicorn parser_repair.api.app:create_app --factory --host 127.0.0.1 --port 8000

# Or via the CLI entrypoint:
parser-repair serve --host 127.0.0.1 --port 8000
```
Interactive OpenAPI docs are served on loopback at `http://127.0.0.1:8000/docs`. `GET /health` is public on loopback; all 20 `/v1/*` routes enforce pre-body `Authorization: Bearer <token>` (`401` missing/non-ASCII, `403` wrong token), a strict `1 MiB` request-body cap (`413`), loopback `Host` header validation (`400`), and hardened security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).

### All 21 REST Routes ([`src/parser_repair/api/app.py`](src/parser_repair/api/app.py))

| # | Method & Endpoint | Auth | Purpose |
|---:|---|---|---|
| 1 | `GET /health` | Public | Liveness & dependency status (`200` healthy / `503` degraded or `refuse_run`) |
| 2 | `GET /v1/status` | Bearer | Alarm flags, queue depth, active stream digests, `chain_head_seq` |
| 3 | `GET /v1/metrics` | Bearer | Aggregated `RunRecord v1` counts, `TTFT`/`ITL` p50/p95, gate pass rate |
| 4 | `POST /v1/scan` | Bearer | Run `C1` per-type drift scan and materialize `CaseBundle` (`no_input` / `es_error` fail-closed) |
| 5 | `POST /v1/jobs` | Bearer | Enqueue `c4`, `b1_v1`, or `manual` repair job (`run_immediately` optional) |
| 6 | `GET /v1/jobs` | Bearer | List jobs filtered by `state`, `case_id`, `method`, `limit`, `offset` (with exact SQL `COUNT(*)` `total`) |
| 7 | `GET /v1/jobs/{job_id}` | Bearer | Inspect job state, attempts, receipt digest, approval, timings |
| 8 | `POST /v1/jobs/{job_id}/re-attempt` | Bearer | Void current receipt and run attempt `k + 1` (strict cap `< 3`) |
| 9 | `POST /v1/jobs/{job_id}/approve` | Bearer | Approve exact `EvidenceReceipt v1` digest (`409` on stale/changed) |
| 10 | `POST /v1/jobs/{job_id}/reject` | Bearer | Reject candidate (`awaiting_review -> rejected`) |
| 11 | `POST /v1/jobs/{job_id}/activate` | Bearer | Sole `C9` release (`l15-c9`, canonical `PUT->GET`, `T12b` reinstall on fault) |
| 12 | `POST /v1/approvals/baseline` | Bearer | Approve baseline `P0`, write baseline HTML, seed `activations(seq=1, ok=1)` |
| 13 | `POST /v1/restore` | Bearer | Forward-only monotonic rollback (`unapproved_write`, `outcome_alarm`, `approval_revoked`) |
| 14 | `POST /v1/revoke` | Bearer | Write `RevocationRecord v1` (raises `refuse_run` if currently active) |
| 15 | `POST /v1/ack` | Bearer | Clear `refuse_run` only after verified outbox, CAS, reconcile, and backup checks |
| 16 | `POST /v1/oracle` | Bearer | Freeze/update `CaseBundle` oracle and recompute `oracle_sha256` |
| 17 | `POST /v1/reconcile` | Bearer | Compare live `sandbox-es` digest vs latest active unrevoked activation (`T6`) |
| 18 | `POST /v1/backup` | Bearer | Online SQLite + CAS + JSONL snapshot with POSIX `MANIFEST.sha256` |
| 19 | `POST /v1/delete-expired` | Bearer | Record `DeletionRecord v1` tombstone before unlinking expired artifacts |
| 20 | `GET /v1/jobs/{job_id}/report` | Bearer | Serve static escaped `C8` HTML with deny-all `Content-Security-Policy` |
| 21 | `POST /v1/jobs/{job_id}/export-evidence` | Bearer | Build tamper-evident `evidence_{job_id}.zip` + standalone `verify.py` |

### All 21 CLI Subcommands ([`src/parser_repair/cli/main.py`](src/parser_repair/cli/main.py))

```bash
parser-repair --help
parser-repair --version          # parser-repair 1.0.0
```
Global flags: `--json`, `--version`, `--var-dir <path>`. Exit codes: `0` success, `1` runtime/dependency error, `2` policy/validation/refusal conflict.

| Category | Subcommands (21 Total) |
|---|---|
| **Observability & Server** | `status`, `serve`, `startup-recover`, `worker` |
| **Detection & Job Lifecycle** | `scan`, `oracle`, `submit`, `jobs`, `job`, `re-attempt` |
| **Human Review (`C8`)** | `approve-baseline`, `approve`, `reject`, `revoke` |
| **Release & Ops (`C9` / L3)** | `activate`, `restore`, `reconcile`, `ack`, `backup`, `delete-expired`, `export-evidence` |

---

## 7. Local-Only Infrastructure (Terraform, Compose & Dockerfile)

Zero cloud providers (`AWS`/`GCP`/`Azure`) are used anywhere (`NFR-4` / `ADR-018`):
- **Terraform ([`infra/terraform/`](infra/terraform/)):** Uses `kreuzwerker/docker ~> 3.0` (`main.tf`, `variables.tf`, `outputs.tf`, `versions.tf`, `terraform.tfvars.example`) to provision `eval-es` and `sandbox-es` strictly with `network_mode = "none"`, `memory = 3072` MiB, `tmpfs /run/cm4` (`mode = 448` / `0700`, `16 MiB`), zero published ports, and optional loopback `mock-llm` (`127.0.0.1:8080`).
- **Docker Compose ([`compose.yaml`](compose.yaml)):** 4-service topology (`eval-es`, `sandbox-es`, `mock-llm` with `do_POST` `/v1/chat/completions` & `/tokenize`, `workbench-api`) with ES healthchecks, validated cleanly via `docker compose config -q`.
- **Multi-Stage Container ([`Dockerfile`](Dockerfile)):** 2-stage `python:3.11-slim` build, `--no-cache-dir`, pinned `requirements.lock`, wheel + `project_root` runtime layout, non-root `USER 1000:1000`, loopback-default `API_HOST=127.0.0.1`, and `/health` `HEALTHCHECK`.

```bash
# Audit IaC offline (runs static HCL2/Compose/Dockerfile checks + docker compose config -q):
python tools/tasks.py infra-plan

# Optional local Compose boot (after creating var/secrets/api.token):
docker compose up -d --build
```

---

## 8. Troubleshooting (Lecture 06 *Symptom -> Cause -> Action*)

| Observed Symptom | Most Likely Root Cause | Deterministic Diagnostic & Action |
|---|---|---|
| `GET /v1/*` returns `503` on startup | Missing `var/secrets/api.token` or non-`0600` permissions on POSIX | Generate `var/secrets/api.token` (`chmod 600` on POSIX); verify with `GET /health` |
| `POST /v1/jobs` returns `503` (`refuse_run`) | Unacknowledged `alarm_raised` (CAS tamper, `T6` OOB write, `backup_failed`, or revoked active parser) | Run `parser-repair status` and `parser-repair startup-recover`; restore via `parser-repair restore --reason <code...>` then run `parser-repair ack` |
| `C9 activate` fails with `readback_mismatch` (`503`) | `sandbox-es` GC pause (`T12b`) or out-of-band modification during `PUT` | `C9` automatically resolves `activate (ok=0)` then reinstalls prior approved digest (`reinstall ok=1`); inspect `activations` table and `ReleaseManifest v1` |
| `G5` fails with `destination_doc_count_post_check > 0` | Non-zero document leak on `eval-es` simulation index | Fail-closed by design; recreate `eval-es` cleanly (`docker compose up -d --force-recreate eval-es`) |
| `C4` fails with `case_too_long` (0 attempts charged) | Prompt exceeded model profile `max_input_tokens` (`14,336` Qwen / `12,288` gpt-oss) | Reduce batch size in `CaseBundle` or run deterministic fallback `parser-repair submit --method b1_v1` |
| `C4` times out under slow throughput (`< 75%` median tok/s) | Thermal throttling or Metal wired-memory pressure (Tier-2 Mac) | Classified automatically as `dependency_error`; switch `LLM_MODEL_PROFILE=gpt_oss_20b` or fall back to `b1_v1` |
| `T4` Docker-VM probe missing from macOS `pflog0` (Tier-2) | Docker Desktop `gvproxy` bypassed host `pf` anchor | Mark `T4` Inconclusive per `ADR-032`; switch to Colima/Podman or disconnect physical NICs |
| Windows `[WinError 5]` during custom cleanup of `var/cas/` | CAS blobs are intentionally locked read-only (`0o444`) | Use `parser-repair delete-expired` (writes `DeletionRecord v1` tombstone and clears read-only bit safely via `core/platform_io.py`) |

---

## 9. Tier-2 Apple Silicon MacBook Pro M5 Max Runbook `[PENDING MAC EXECUTION]`

All live hardware adapters (`adapters/es_docker.py`, `adapters/llm_http.py`, `core/rsigma_runner.py` CLI path) and lock manifests ([`configs/model.lock.json`](configs/model.lock.json), [`configs/env.lock.json`](configs/env.lock.json), [`configs/ops/pf.conf`](configs/ops/pf.conf)) are implemented and unit-tested, awaiting live execution on a 64 GB Apple Silicon MacBook Pro M5 Max:

```bash
# M1: Record target host hardware/software facts and model GGUF SHA-256 into configs/env.lock.json & configs/model.lock.json
sysctl -n hw.memsize hw.perflevel0.physicalcpu hw.perflevel1.physicalcpu && sw_vers && docker version
shasum -a 256 /opt/maai-models/Qwen3.8-27B-Q4_K_M.gguf

# M2: Verify macOS _assistant and _llama EACCES OS-user isolation (ADR-022 / ADR-025)
sudo -u _assistant ls -la var/ && echo "FAIL" || echo "PASS: EACCES"
sudo -u _llama ls -la var/     && echo "FAIL" || echo "PASS: EACCES"

# M3: Enable macOS Packet Filter zero-egress witness (T4 / NFR-4)
sudo ifconfig pflog0 create && sudo pfctl -f configs/ops/pf.conf -e
sudo tcpdump -i pflog0 -w artifacts/mac_tier2/t4_pflog.pcap &

# M4: Provision ES 9.5.5 arm64 containers declaratively via Terraform (--network none, 3 GiB, tmpfs /run/cm4)
terraform -chdir=infra/terraform init && terraform -chdir=infra/terraform apply -auto-approve

# M5: Start llama-server b11429 as _llama using exact flags from configs/model.lock.json (qwen38_27b or gpt_oss_20b)
# Run Lecture 6 5-step empirical profiling (TTFT, ITL, iogpu.wired_limit_mb, swap delta, GBNF compile)

# M6: T5 Differential Oracle Cross-Check via elastic-package 0.126.4 on throwaway node (sandbox-es stopped)
docker stop sandbox-es
# Run >= 20 elastic-package cases, then restart sandbox-es:
docker start sandbox-es

# M7: Execute live paired benchmark, APFS Encrypted SSD restore drill (T9), and rebuild strict archive
WORKBENCH_ADAPTER_MODE=live python scripts/run_benchmark.py --mode live --out artifacts/runs.csv --summary artifacts/eval_summary.json
python tools/tasks.py figures && python tools/tasks.py verify
```

---

## 10. Companion Documentation Map

| Document | Purpose |
|---|---|
| [`README_FOR_GRADER.md`](README_FOR_GRADER.md) | 1-page `< 5-minute` executive rubric & submission artifact verification guide |
| [`docs/IMPLEMENTATION_REPORT.md`](docs/IMPLEMENTATION_REPORT.md) / `.pdf` | Full 9-section Implementation Deliverable Report |
| [`docs/TRACEABILITY_MATRIX.md`](docs/TRACEABILITY_MATRIX.md) | Proposal (`v2.2`) -> Architecture (`v3.1`) -> Implementation -> Test traceability |
| [`docs/TESTING_AND_EVALUATION_EVIDENCE.md`](docs/TESTING_AND_EVALUATION_EVIDENCE.md) | Complete test pyramid, 38-module coverage, 100% mutation, 6/6 chaos, 16-case benchmark & SBOM digest |
| [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) | Timed 7:30 screen-recording storyboard + 12 M6 Viva Defense Q&As |
| [`docs/AI_CONTRIBUTION_DECLARATION.md`](docs/AI_CONTRIBUTION_DECLARATION.md) | Transparent AI-assisted workflow, Git commit ledger & student attestation block |
| [`docs/figures/implemented_architecture.mmd`](docs/figures/implemented_architecture.mmd) | Full 5-layer DAG & 4-service implemented architecture Mermaid source |
| [`AGENTS.md`](AGENTS.md) | Binding repository safety harness (`ADR-020` / `ADR-025` invariants) |
