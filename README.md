# `parser-repair` — AI-Assisted Security-Log Parser Repair Workbench

**Course:** `MAAI-7102-002` — Systems Engineering for Applied AI (MBZUAI MSc Applied AI)  
**Author:** Ahmed Mohamed Alhashmi (`26021248`) · **Instructor:** Professor Manzoor  
**Package Version:** `1.0.0` · **Python:** `3.11.x` · **Repository Baseline:** `HEAD = 96c5cf1` (`36` commits `b4fb191..96c5cf1`)

> **Zero-Fabrication & Multi-Tier Honesty Banner:** **`[TIER 1 SANDBOX + TIER 2 LOCAL LIVE-GPU RTX 5090; LIVE MAC M5 MAX PENDING]`**  
> All code, schemas, SQLite triggers, AST boundaries, gates, chaos drills, mutation tests, and Tier-1 `n = 16` sandbox numbers were **executed and verified live** on Windows 11 using real-logic deterministic offline adapters (`MockESAdapter`, `MockLLMAdapter`, offline 15-rule `RSigmaRunner`, `adapter_is_mock=True`, `rsigma_is_mock=True`). In addition, **real local GPU LLM verification** (`qwen2.5-coder-7b-instruct Q4_K_M` on `NVIDIA GeForce RTX 5090 32 GB`, `llm_is_mock=False`, `es_is_mock=True`, `rsigma_is_mock=True`, clean checkout `a7ca2ba`) was executed for `T2`, `NFR-11` (`96` calls), and `n = 32` (`14` clusters, 5 vendors) paired benchmarking (`artifacts/*_live_gpu*`, `artifacts/nfr11_bundle_gate.json`). Target-host Apple Silicon MacBook Pro M5 Max runs (`Qwen3.8-27B`/`gpt-oss-20b` Metal, live `DockerESAdapter` + `ES 9.5.5 arm64`, `elastic-package 0.126.4`, live `rsigma 0.23.0`, macOS `pf` firewall `T4`, APFS SSD drill `T9`) remain strictly **`[PENDING MAC EXECUTION]`** with a turnkey runbook below.

---

## 1. System Overview & Key Verified Results

`parser-repair` repairs drifted Elasticsearch security-log ingest pipelines (Cisco ASA/FTD, Fortinet, Palo Alto PAN-OS, OpenSSH/Linux, Check Point) under **SAE L2–L3 bounded autonomy**:

1. **Frozen Deterministic Gates (`C5` + `G1–G6`):** Raw LLM reply bytes pass a 10-check allowlist/ReDoS/pointer linter (`C5` + Layer-0 43-macro `core/grok_mapping.py`) and independent replay/mapping/Sigma/ReDoS gates (`G1`, `G2`, `G3=N/A`, `G4`, `G5`, `G6`) on an isolated evaluation node (`eval-es`) with held-out lines and oracles strictly excluded from model prompts.
2. **Human Exact-Receipt Approval (`C8`):** Reviewers inspect a static, bidi/HTML-escaped, deny-all-CSP HTML diff (`var/reports/{job_id}.html`) with untrusted LLM rationales completely stripped to mitigate human inattentional blindness (*"Gorillas in Our Midst"* / `T11`).
3. **Sole-Writer Reversible Releases (`C9`):** Only `core/c9_release.py` may call `core/es_access.py::write_pipeline_c9_only` (role `l15-c9`, enforced statically across all `40` modules by `tools/ast_check.py`), executing canonical `PUT -> GET` read-back verification, `T12b` resolve-before-reinstall on fault, and strictly monotonic forward-only rollback (`P2 -> P1 -> P0 -> []`) backed by SQLite WAL (`9` tables, `23` triggers, `9` indexes), `0o444` lock-free `os.link` CAS, and a crash-safe binary-LF hash-chained outbox (`T7`).

### 3-Tier Verified Execution Scope

| Scope Tier | Execution Status | Key Verified Evidence / Pending Target |
|---|---|---|
| **Tier 1 — Executable Core** *(Windows 11 / POSIX offline)* | **VERIFIED `[TIER 1 SANDBOX — MOCKED ADAPTERS]`** | **`584 / 584` PASS** across `31` modules (`0` fail/err/skip, sanitized `artifacts/pytest.xml`, `250.06 s`, incl. `tests/unit/test_worker_and_control_plane.py` verifying cooperative mid-flight `_MemoryWatchdog` preemption across active B1 search & stalling HTTP server in `< 0.7 s` with `0` leaked threads, plus `tests/unit/test_platform_io.py::test_sample_process_rss_bytes_live_positive_on_host` verifying Win64 typed `GetCurrentProcess`/`GetProcessMemoryInfo` handles live returning `22,269,952` bytes); **`91.23%`** combined coverage (`93.80%` line `12,349/13,165`, `84.56%` branch `4,299/5,084`; **ALL `40/40` modules strictly `>= 83.4%` exact**, min `83.42%` `core/cas.py`, `core/platform_io.py` **`90.49%`**, `adapters/es_docker.py` **`99.13%`**); `ruff` with **`E501` (`<= 100` chars) & `C901 <= 20` permanently enabled in `pyproject.toml`** (`ignore = []`, `0` errors across all `40/40` source modules), **`0` functions `> 150` LOC** (`max = 146` LOC in `core/reconcile.py:check_stream`), **`927/927 (100.0%)`** function docstring coverage, `mypy --strict` (`0` errors, `40` files), `ast_check.py` (`40` files, `0` violations), `lints.py` (`16/16` immutable `docs/specs/*`, `0` errors); **`100/100 (100.0%)`** true assertion AST mutation kill (`0` timeouts, `0` survived across **all `34/34` functional non-init modules**, `min = 2` / `max = 6` per module in `32.55 s`); **`8/8 PASS`** Chaos suite (`5.06 s`, incl. real OS subprocess `proc.kill()` drills **C7** `0.610 s` & **C8** `0.234 s`); `n=16` Tier-1 benchmark (unified `EVAL -> WRK` via `RepairWorker.run_benchmark_arm_job()`) **`C4 15/16 (93.8%)` vs `B1 v1 11/16 (68.8%)`** (`+25.0 pp`, CI `[+4.0%, +57.1%]`, `MDE(80%)=31.25%` [`reachable=False`], honest **`ADR-033` `Verdict: Inconclusive (n=16 < 30)`** + `Smoke: Positive`); `50` CycloneDX 1.5 SBOM components with **`50/50` transitive pins** (`requirements-transitive.lock`) + `18/18` (`requirements.lock`, `setuptools==84.0.0`) + `6/6` (`requirements-api.lock`, pinned with `-c requirements-transitive.lock` in `Dockerfile`) verified offline (`audit_mode: "offline_policy_audit_only"`, `network_calls_made: false`, `0` banned packages); `7/7` live demo (`9.62 s`, `api_token_ok: true`); strict `validation-artifacts.zip` (`1,100,069 B`, `30` verified members + `MANIFEST.sha256` [`31` entries], `14/14` verifier checks, `page_count=13`, `0` errors/warnings). |
| **Tier 2A — Local Live-GPU** *(`RTX 5090 32 GB`, `qwen2.5-coder-7b-instruct Q4_K_M`, `a7ca2ba` -> `b4b6a3b`)* | **VERIFIED `[TIER 2 LIVE-GPU — REAL LOCAL LLM; ES/SIGMA SIMULATED]`** | Caught & fixed **2 real LM Studio/GBNF wire bugs** live (`normalize_gbnf_schema()`, HTTP-200 error fallback); real `T2` 5-step sweep (`TTFT 0.20–1.24 s` up to `12,349` tok, `ITL 5.43–7.02 ms/tok`, `143.6–185.7 tok/s`, peak VRAM `10,670/32,607 MiB`, `all_within_nfr1=True`); real `NFR-11` 96-call Bundle Gate (`96/96 = 100%` `json_valid`, `78/96 = 81.25%` `schema_valid`, **`gate_pass: false`**); real `n = 32 >= 30` (`14` clusters, 5 vendors) paired study (**`B1 v1 16/32 = 50.0%`** vs **`C4 7B 7/32 = 21.9%`**, `No-C3 0.0%`, `No-Retry 18.8%`, exact McNemar `p = 0.049042`, `b=4` [`case_08`, `case_09`, `case_12`, `case_24`], `c=13`, **`ADR-033 Verdict: Negative`**, **`0` unsafe escapes**!). |
| **Tier 2B — MacBook Pro M5 Max** *(`arm64`, 64 GB unified)* | **`[PENDING MAC EXECUTION]`** | Live `llama-server` (`Qwen3.8-27B Q4_K_M` / `gpt-oss-20b`), live `DockerESAdapter` (ES 9.5.5 `arm64`), live `rsigma 0.23.0`, `elastic-package 0.126.4` (`T5`), macOS `pf`/`pflog0` zero-egress witness (`T4`) via `scripts/startup_mac.sh`, `_assistant`/`_llama` `EACCES` isolation, APFS Encrypted SSD restore drill (`T9`), live human `T11` canary. |
| **Tier 3 — Explicitly Deferred** | **Deferred by Design** | `G3` OCSF `1.9.0` class `4001` (emits `status="N/A"`), cloud workers / public API (`ADR-018`), K8s/MLflow/Airflow (`ADR-028`), model fine-tuning/RAG. |

---

## 2. Implemented Architecture Overview (`40` Modules)

Full 40-module diagram source: [`docs/figures/implemented_architecture.mmd`](docs/figures/implemented_architecture.mmd).

```mermaid
flowchart LR
    CLI["CLI (21 cmds)\ncli/main.py"] --> API["FastAPI :8000 (21 routes)\napi/app.py (127.0.0.1)"]
    API --> CP["Control Plane & Worker (L4)\ncore/control_plane.py · worker.py · evaluator.py"]
    CP --> PIPE["Pipeline C1-C8 & B1 v1 (L2)\nZero sandbox-es Writes"]
    API --> C9["C9 Release Authority (L3)\nSOLE l15-c9 Writer (AST-Enforced)"]
    PIPE --> DB[("SQLite WAL + 0444 CAS\n+ Binary LF Outbox (L1)")]
    PIPE --> LLM["LLM Service :8080\nLM Studio / llama-server / mock-llm"]
    PIPE --> EES[("eval-es\n--network none")]
    C9 == "write_pipeline_c9_only" ==> SES[("sandbox-es\n--network none")]
```

Internal imports across all **40 modules** under `src/parser_repair/` obey the strict acyclic 5-layer `ADR-020` DAG enforced by `tools/ast_check.py`:
- **Layer 0:** `__init__` -> `errors` -> `config` -> `core.platform_io` -> `core.grok_mapping` -> `core.schemas` -> `adapters.base`
- **Layer 1:** `core.{db,cas,outbox,es_access,rsigma_runner}`, `adapters.{es_mock,es_docker,llm_mock,llm_http}`
- **Layer 2:** `core.{c1_monitor,c2_store,c3_localizer,repair_case,c4_adapter,c5_linter,c6_c7_gates,b1_baseline,c8_report,reconcile,backup}`
- **Layer 3:** `core.{c9_release,startup_check,evidence_export}` (no Layer-3 -> Layer-3 imports)
- **Layer 4:** `core.{control_plane,worker,evaluator}`, `api.{models,app}`, `cli.main`

---

## 3. Prerequisites & Installation

### Prerequisites
- **Required (Tier-1 Offline Verification):** Python **`3.11–3.13`** (`>=3.11,<3.14`; tested on Python `3.11.7`), Git.
- **Optional (Live Local Containers / Tier-2):** Docker Desktop / Colima (`docker compose`), Terraform `>= 1.6` (`kreuzwerker/docker`), local LM Studio or `llama-server` (`b11429`), `rsigma 0.23.0`, `elastic-package 0.126.4`.

### Online Installation (Fresh Virtualenv — Pinned)
```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
pip install -r requirements-transitive.lock   # or -r requirements.lock for direct pins
pip install --no-build-isolation --no-deps -e .
```
*(For slim API-only production runtime installs — matching [`Dockerfile`](Dockerfile) — install `-r requirements-api.lock -c requirements-transitive.lock` instead, which installs only the 6 core/API runtime packages strictly pinned to the transitive closure.)*

### Offline / Air-Gapped Installation (Pre-Populated Wheelhouse / Environment)
```bash
# With a local wheelhouse directory:
# pip install --no-index --find-links /path/to/wheels -r requirements-transitive.lock
pip install --no-build-isolation --no-deps -e .
```
All three lockfiles — 18 direct pins in [`requirements.lock`](requirements.lock) (`fastapi==0.127.0`, `uvicorn==0.40.0`, `pydantic==2.12.5`, `httpx==0.28.1`, `PyYAML==6.0.2`, `jsonschema==4.23.0`, `pandas==2.3.3`, `scipy==1.16.3`, `numpy==2.2.6`, `reportlab==4.4.7`, `PyMuPDF==1.26.7`, `tabulate==0.9.0`, `Jinja2==3.1.6`, `pytest==9.0.2`, `pytest-cov==7.0.0`, `ruff==0.14.10`, `mypy==1.19.1`, **`setuptools==84.0.0`** clearing legacy CVE-2024-6345 & CVE-2025-47273 from `65.5.0`), 6 slim runtime pins in [`requirements-api.lock`](requirements-api.lock), and the complete **50-package transitive closure** in [`requirements-transitive.lock`](requirements-transitive.lock) matching [`artifacts/sbom.cdx.json`](artifacts/sbom.cdx.json) — are audited offline by `tools/sbom_and_audit.py` (`audit_mode: "offline_policy_audit_only"`, `network_calls_made: false`, `0` banned packages; pass `--allow-network` for optional live `pip-audit` advisory scanning).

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
| `WORKBENCH_ADAPTER_MODE` | `mock` | `mock` (Tier-1 deterministic real-logic adapters) or `live` (Docker ES + local LLM) |
| `WORKBENCH_USE_HTTP_MOCK_LLM` | `0` (`false`) | When `1` in `mock` mode (enabled in `compose.yaml`), routes LLM calls over real HTTP to `mock-llm:8080` via `HttpLLMAdapter(..., declare_mock=True)` while keeping `adapter_mode="mock"` & `[MOCKED]` banner |
| `WORKBENCH_BIND_HOST` | `127.0.0.1` | Strictly validated in `{127.0.0.1, localhost, ::1}` (non-loopback raises `ValueError`) |
| `WORKBENCH_BIND_PORT` | `8000` | Loopback FastAPI port |
| `WORKBENCH_API_TOKEN_FILE` | `var/secrets/api.token` | Bearer token for all 20 `/v1/*` routes (`hmac.compare_digest`; POSIX `0600` required; probed via `api_token_ok` in `/health`) |
| `WORKBENCH_API_URL` | *(unset)* | Optional; when set, CLI dispatches over loopback HTTP instead of direct SQLite WAL |
| `WORKBENCH_HTTP_TIMEOUT_S` | `30.0` | CLI HTTP client timeout (auto-raised to `>= 930.0 s` on `--run`) |
| `LLM_BASE_URL` | `http://127.0.0.1:8080` | Loopback-only in live mode (`mock-llm` hostname allowed only when `WORKBENCH_ADAPTER_MODE=mock`) |
| `LLM_API_KEY_FILE` | `var/secrets/llm.key` | Local LLM key (POSIX `0600` required; never shared with ES) |
| `LLM_MODEL_PROFILE` / `LLM_MODEL_NAME` | `qwen38_27b` / *(unset)* | Selects profile from [`configs/model.lock.json`](configs/model.lock.json) or live-GPU model ID override |
| `EVAL_ES_CONTAINER` / `SANDBOX_ES_CONTAINER` | `eval-es` / `sandbox-es` | Local Docker container names for `DockerESAdapter` |
| `ES_CA_CERT_PATH` / `ES_ALLOW_INSECURE_TLS` | *(unset)* / `false` | `DockerESAdapter` fails closed (`503`) unless CA cert path or explicit opt-in is configured |
| `WORKBENCH_SEED` / `RSIGMA_BIN` | `42` / `rsigma` | Global RNG seed and Sigma CLI binary path |

---

## 5. One-Command Verification, Turnkey Live Demo & Live-GPU Runner

[`tools/tasks.py`](tools/tasks.py) is the zero-dependency cross-platform runner (identical on Windows 11 PowerShell, macOS, and Linux; [`Makefile`](Makefile) delegates every target to it):

```bash
# Run the complete 8-stage offline verification pipeline (check-arch -> test -> infra-plan -> chaos -> figures -> sbom -> demo -> verify)
python tools/tasks.py all

# Run the 7-stage turnkey live demo standalone (boots loopback FastAPI :8000, runs %FTD-6-302013 C1->C9 + 8/8 Chaos + evidence zip)
python tools/tasks.py demo

# Optional Tier-2A local live-GPU profiling, NFR-11 (96 calls) & n=32 evaluation (requires local LM Studio / llama-server on 127.0.0.1:8080)
python scripts/run_t2_live_gpu.py --mode all --base-url http://127.0.0.1:8080 --model qwen2.5-coder-7b-instruct

# Component #21 release-tagging gate (default --dry-run; checks semver, clean tree, verify_submission --strict, duplicate tag)
python scripts/tag_release.py --tag v1.0.0
```

| Target (`python tools/tasks.py <target>`) | Underlying Command(s) | Verified Tier-1 Gate |
|---|---|---|
| `check-arch` | `ruff` (`E501 <= 100`, `C901 <= 20`), `mypy`, `ast_check.py`, `lints.py`, `mutate_check.py --min-kill 0.85` | `0` errors (`40` files, `0` funcs `> 150` LOC [max `146`], `927/927 = 100.0%` docstrings); **`100/100 (100.0%)`** true mutation kill (`0` timeouts across **all `34/34` functional modules**, `min=2`/`max=6` per module in `32.55 s`) |
| `test` | `pytest --cov=parser_repair --cov-branch --cov-fail-under=85` + XML sanitizer | **`584 / 584` PASS** (`250.06 s`, `31` modules, sanitized `pytest.xml`); **`91.23%`** combined cov (**ALL `40/40` modules `>= 83.4%` exact**, min `83.42%`) |
| `infra-plan` | `tools/validate_iac.py --out artifacts/iac_audit.json` | `0` errors (Terraform + Compose [`WORKBENCH_USE_HTTP_MOCK_LLM=1`] + slim Dockerfile [`-r requirements-api.lock -c requirements-transitive.lock`]; `11` IaC evasion checks) |
| `chaos` | `scripts/chaos_break_test.py --output artifacts/chaos_report.json` | **`8/8 PASS`** (`5.06 s`, incl. real OS `proc.kill()` drills **C7** & **C8**) |
| `figures` | `scripts/run_benchmark.py --mode mock` + `scripts/make_figures.py` | `64` CSV rows (unified `EVAL -> WRK`), 4 Tier-1 PDFs/PNGs + MD/LaTeX tables (`14.72 s`) |
| `sbom` | `tools/sbom_and_audit.py` *(offline default; `--allow-network` opt-in)* | `50` CycloneDX 1.5 components, **`50/50`** transitive + `18/18` + `6/6` pins (`setuptools==84.0.0`, `audit_mode: "offline_policy_audit_only"`, `0` banned packages) |
| `demo` | `scripts/run_live_demo.py --headless` | **`7/7 stages PASS`** (`9.62 s`, `api_token_ok: true`) |
| `verify` | `tools/verify_submission.py --strict --build-zip artifacts/validation-artifacts.zip` | **`PASS`** (`14/14` checks, `page_count=13`, `0` errors/warnings, `1,100,069 B`, `30` members, `sha256:9219dd8b...9d669`) |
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
Interactive OpenAPI docs are served on loopback at `http://127.0.0.1:8000/docs`. FastAPI's `lifespan` executes `startup_check.run_startup_check()` on boot (latching `refuse_run=True` on corruption). `GET /health` is public on loopback (surfacing `api_token_ok`); all 20 `/v1/*` routes sit behind pure ASGI `_WorkbenchSecurityMiddleware` enforcing pre-body `Authorization: Bearer <token>` (`401`/`403` via `hmac.compare_digest`), a streaming `1 MiB` request-body cap (`413`), loopback `Host` header validation (`400`), and hardened security headers.

### All 21 REST Routes ([`src/parser_repair/api/app.py`](src/parser_repair/api/app.py))

| # | Method & Endpoint | Auth | Purpose |
|---:|---|---|---|
| 1 | `GET /health` | Public | Liveness & dependency status incl. `api_token_ok` (`200` healthy / `503` degraded or `refuse_run`) |
| 2 | `GET /v1/status` | Bearer | Alarm flags, queue depth, active stream digests, `chain_head_seq` |
| 3 | `GET /v1/metrics` | Bearer | Aggregated `RunRecord v1` counts, `TTFT`/`ITL` p50/p95, gate pass rate |
| 4 | `POST /v1/scan` | Bearer | Run `C1` drift scan (per-type + `>= 5 pp` fill-rate drop) with `configs_dir` `sigma_rules_path` jail |
| 5 | `POST /v1/jobs` | Bearer | Enqueue `c4`, `b1_v1`, or `manual` repair job (`run_immediately` optional) |
| 6 | `GET /v1/jobs` | Bearer | List jobs filtered by `state`, `case_id`, `method`, `limit`, `offset` (with SQL `COUNT(*)` `total`) |
| 7 | `GET /v1/jobs/{job_id}` | Bearer | Inspect job state, attempts, receipt digest, approval, timings |
| 8 | `POST /v1/jobs/{job_id}/re-attempt` | Bearer | Void current receipt and queue (`202`, default) or run (`200`) attempt `k + 1` (strict cap `< 3`) |
| 9 | `POST /v1/jobs/{job_id}/approve` | Bearer | Approve exact `EvidenceReceipt v1` digest (`409` on stale/changed; protects newer valid receipts & `M014` base-digest parity) |
| 10 | `POST /v1/jobs/{job_id}/reject` | Bearer | Reject candidate (`awaiting_review -> rejected`) |
| 11 | `POST /v1/jobs/{job_id}/activate` | Bearer | Sole `C9` release (`l15-c9`, canonical `PUT->GET`, TX-2 revocation guard, `T12b` reinstall on fault) |
| 12 | `POST /v1/approvals/baseline` | Bearer | Approve baseline `P0`, write baseline HTML, seed `activations(seq=1, ok=1)` |
| 13 | `POST /v1/restore` | Bearer | Forward-only monotonic rollback with pre-claim CAS verification (`unapproved_write`, `outcome_alarm`, `approval_revoked`) |
| 14 | `POST /v1/revoke` | Bearer | Write `RevocationRecord v1` (raises `refuse_run` if currently active) |
| 15 | `POST /v1/ack` | Bearer | Clear `refuse_run` only after verified outbox, CAS, all-active-stream reconcile, and backup checks |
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
Global flags: `--json`, `--version`, `--var-dir <path>`, `--http-timeout <seconds>`. Exit codes: `0` success, `1` runtime/dependency error, `2` policy/validation/refusal conflict.

| Category | Subcommands (21 Total) |
|---|---|
| **Observability & Server** | `status`, `serve`, `startup-recover`, `worker` |
| **Detection & Job Lifecycle** | `scan`, `oracle`, `submit`, `jobs`, `job`, `re-attempt` |
| **Human Review (`C8`)** | `approve-baseline`, `approve`, `reject`, `revoke` |
| **Release & Ops (`C9` / L3)** | `activate`, `restore`, `reconcile`, `ack`, `backup`, `delete-expired`, `export-evidence` |

---

## 7. Local-Only Infrastructure (Terraform, Compose & Slim Dockerfile)

Zero cloud providers (`AWS`/`GCP`/`Azure`) are used anywhere (`NFR-4` / `ADR-018`):
- **Terraform ([`infra/terraform/`](infra/terraform/)):** Uses `kreuzwerker/docker ~> 3.0` (`main.tf`, `variables.tf`, `outputs.tf`, `versions.tf`, `terraform.tfvars.example`) to provision `eval-es` and `sandbox-es` strictly with `network_mode = "none"`, `memory = 3072` MiB, `tmpfs /run/cm4` (`mode = var.tmpfs_mode` = `448` / `0700`, `16 MiB`), zero published ports, and optional non-root loopback `mock-llm` (`user = "1000:1000"`, `127.0.0.1:8080`).
- **Docker Compose ([`compose.yaml`](compose.yaml)):** 4-service topology where `eval-es` and `sandbox-es` are opt-in under `profiles: ["es"]` (preventing pull failures on the Tier-2 placeholder ES digest), so default `docker compose up -d --build` cleanly boots `workbench-api` + non-root `mock-llm` (`user: "1000:1000"`) out of the box with **`WORKBENCH_USE_HTTP_MOCK_LLM: "1"`** routing live HTTP calls over `workbench-bridge` to `http://mock-llm:8080` (`HttpLLMAdapter(..., declare_mock=True)`, preserving honest `adapter_mode="mock"` & `[MOCKED]` banner); validated via `docker compose config -q`.
- **Multi-Stage Container ([`Dockerfile`](Dockerfile)):** 2-stage `python:3.11-slim` build copying [`requirements-transitive.lock`](requirements-transitive.lock) into the builder stage and installing `-r requirements-api.lock -c requirements-transitive.lock` (verified conflict-free via `pip install --dry-run`), stripping `pip`/`wheel`/`setuptools` before copying `/opt/venv` into runtime (`0` dev/test/PDF bloat), non-root `USER 1000:1000`, loopback-default `API_HOST=127.0.0.1`, and `/health` `HEALTHCHECK`.

```bash
# Audit IaC offline (runs static HCL2/Compose/Dockerfile checks + docker compose config -q):
python tools/tasks.py infra-plan

# Tier-1 local Compose boot (after creating var/secrets/api.token; boots workbench-api + mock-llm):
docker compose up -d --build

# Tier-2 ES profile (ONLY after pulling real ES 9.5.5 and exporting its immutable RepoDigest):
# export ES_IMAGE_REF="$(docker inspect --format='{{index .RepoDigests 0}}' docker.elastic.co/elasticsearch/elasticsearch:9.5.5)"
# docker compose --profile es up -d eval-es sandbox-es
```

---

## 8. Troubleshooting (Lecture 06 *Symptom -> Cause -> Action*)

| Observed Symptom | Most Likely Root Cause | Deterministic Diagnostic & Action |
|---|---|---|
| `GET /health` returns `503` with `api_token_ok: false` | Missing/empty `var/secrets/api.token` or non-`0600` permissions on POSIX | Generate `var/secrets/api.token` (`chmod 600` on POSIX); re-verify `GET /health` |
| `POST /v1/jobs` returns `503` (`refuse_run`) | Unacknowledged `alarm_raised` (CAS tamper, `T6` OOB write, `backup_failed`, or revoked active parser) | Run `parser-repair status` and `parser-repair startup-recover`; restore via `parser-repair restore --reason <code...>` then run `parser-repair ack --streams-map ...` |
| `C9 activate` fails with `readback_mismatch` (`503`) | `sandbox-es` GC pause (`T12b`) or out-of-band modification during `PUT` | `C9` automatically resolves `activate (ok=0)` then reinstalls prior approved digest (`reinstall ok=1`); inspect `activations` table and `ReleaseManifest v1` |
| `G5` fails with `destination_doc_count_post_check > 0` | Non-zero document leak on `eval-es` simulation index | Fail-closed by design; recreate `eval-es` cleanly (`docker compose --profile es up -d --force-recreate eval-es`) |
| `scripts/run_benchmark.py --mode live` refuses to run | Uncommitted tracked changes in Git working tree (`NFR-12` dirty-tree guard) | Commit or stash tracked changes before scored live runs (or pass `--allow-dirty` strictly for dev debugging) |
| `C4` fails with `case_too_long` (0 attempts charged) | Prompt exceeded model profile `max_input_tokens` (`14,336` Qwen / `12,288` gpt-oss) | Reduce batch size in `CaseBundle` or run deterministic fallback `parser-repair submit --method b1_v1` |
| `NFR-11` Bundle Gate returns `gate_pass: false` (e.g., `81.25%` on 7B) | Model under-capacity for strict `C4RawReply v1` bounds or GBNF compiler drop | Verify `gbnf_normalize=True` in `HttpLLMAdapter`; upgrade to 20B–27B model profile (`qwen38_27b` / `gpt_oss_20b`) |
| `T4` Docker-VM probe missing from macOS `pflog0` (Tier-2) | Docker Desktop `gvproxy` bypassed host `pf` anchor | Mark `T4` Inconclusive per `ADR-032`; switch to Colima/Podman or disconnect physical NICs |
| Windows `[WinError 5]` during custom cleanup of `var/cas/` | CAS blobs are intentionally locked read-only (`0o444`) | Use `parser-repair delete-expired` (writes `DeletionRecord v1` tombstone and clears read-only bit safely via `core/platform_io.py`) |

---

## 9. Tier-2 Apple Silicon MacBook Pro M5 Max Runbook `[PENDING MAC EXECUTION]`

All live hardware adapters (`adapters/es_docker.py`, `adapters/llm_http.py`, `core/rsigma_runner.py` CLI path), lock manifests ([`configs/model.lock.json`](configs/model.lock.json), [`configs/env.lock.json`](configs/env.lock.json), [`configs/ops/pf.conf`](configs/ops/pf.conf)), and Component `#17` bring-up script ([`scripts/startup_mac.sh`](scripts/startup_mac.sh)) are implemented and tested, awaiting live execution on a 64 GB Apple Silicon MacBook Pro M5 Max:

```bash
# M1: Record target host hardware/software facts and model GGUF SHA-256 into configs/env.lock.json & configs/model.lock.json
sysctl -n hw.memsize hw.perflevel0.physicalcpu hw.perflevel1.physicalcpu && sw_vers && docker version
shasum -a 256 /opt/maai-models/Qwen3.8-27B-Q4_K_M.gguf

# M2: Verify macOS _assistant and _llama EACCES OS-user isolation (ADR-022 / ADR-025)
sudo -u _assistant ls -la var/ && echo "FAIL" || echo "PASS: EACCES"
sudo -u _llama ls -la var/     && echo "FAIL" || echo "PASS: EACCES"

# M3: Dry-run and launch Component #17 macOS bring-up (pf anchor, caffeinate, ES --network none, llama-server, startup-recover, uvicorn)
sh scripts/startup_mac.sh --dry-run
sh scripts/startup_mac.sh --apply-pf

# M4: Provision ES 9.5.5 arm64 containers declaratively via Terraform (--network none, 3 GiB, tmpfs /run/cm4)
# First pull ES 9.5.5 and pin real RepoDigest in infra/terraform/terraform.tfvars!
terraform -chdir=infra/terraform init && terraform -chdir=infra/terraform apply -auto-approve

# M5: Run Tier-2 Mac T2/NFR-11/n=32 profiling against local llama-server (Qwen3.8-27B or gpt-oss-20b)
python scripts/run_t2_live_gpu.py --mode all --base-url http://127.0.0.1:8080 --model qwen3.8-27b

# M6: T5 Differential Oracle Cross-Check via elastic-package 0.126.4 on throwaway node (sandbox-es stopped)
docker stop sandbox-es
# Run >= 20 elastic-package cases, then restart sandbox-es:
docker start sandbox-es

# M7: Execute live paired benchmark (clean Git checkout enforced by NFR-12), APFS SSD restore drill (T9), and tag release
WORKBENCH_ADAPTER_MODE=live python scripts/run_benchmark.py --mode live --out artifacts/runs.csv --summary artifacts/eval_summary.json
python tools/tasks.py figures && python tools/tasks.py verify
python scripts/tag_release.py --tag v1.0.0 --apply --message "MAAI-7102-002 v1.0.0"
```

---

## 10. Companion Documentation Map

| Document | Purpose |
|---|---|
| [`README_FOR_GRADER.md`](README_FOR_GRADER.md) | 1-page `< 5-minute` executive rubric & submission artifact verification guide |
| [`docs/IMPLEMENTATION_REPORT.md`](docs/IMPLEMENTATION_REPORT.md) / `.pdf` | Full 9-section Implementation Deliverable Report (`v1.3`) |
| [`docs/TRACEABILITY_MATRIX.md`](docs/TRACEABILITY_MATRIX.md) | Proposal (`v2.2`) -> Architecture (`v3.1`, Table 7 NFRs 1-to-1) -> 40-module Implementation -> Test & Live-GPU traceability |
| [`docs/TESTING_AND_EVALUATION_EVIDENCE.md`](docs/TESTING_AND_EVALUATION_EVIDENCE.md) | Complete 584-test pyramid (`31` modules), 40-module `91.23%` coverage (`>= 83.4%` exact all modules), `100/100` all-module true mutation kills (`min=2`/`max=6`), `8/8` OS hard-kill chaos, Tier-1 `n=16` & Tier-2 RTX 5090 empirical study |
| [`docs/VIVA_CODE_WALKTHROUGH.md`](docs/VIVA_CODE_WALKTHROUGH.md) | 8-subsystem line-by-line oral viva walkthrough + RTX 5090 Live-GPU Defense Card |
| [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) | Timed 7:30 screen-recording storyboard + 12 M6 Viva Defense Q&As |
| [`docs/AI_CONTRIBUTION_DECLARATION.md`](docs/AI_CONTRIBUTION_DECLARATION.md) | Transparent AI-assisted workflow, full 36-commit Git ledger & student attestation block |
| [`docs/IMPLEMENTATION_SPEC.md`](docs/IMPLEMENTATION_SPEC.md) | Complete interface specification including `§9. v1.2 Implementation Parity Addendum` |
| [`docs/figures/implemented_architecture.mmd`](docs/figures/implemented_architecture.mmd) | Full 5-layer DAG (`40` modules) & 4-service implemented architecture Mermaid source |
| [`AGENTS.md`](AGENTS.md) | Binding repository safety harness (`ADR-020` / `ADR-025` invariants) |
