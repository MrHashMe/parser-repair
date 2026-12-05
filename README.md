# Security-log parser repair workbench

This local workbench detects parser drift, proposes a bounded edit and replays it before an operator can approve a release. The model proposes changes. A separate release component installs the approved candidate and checks the installed bytes.

[Validation record](VALIDATION.md) · [Implementation report](docs/IMPLEMENTATION_REPORT.pdf) · [Recorded CLI walkthrough, 5:04](artifacts/demo_walkthrough.mp4) · [Grader's guide](README_FOR_GRADER.md) · [Verification results](docs/TESTING_AND_EVALUATION_EVIDENCE.md)

[Distinction plan](docs/DISTINCTION_PLAN.md) · [Ubuntu verification](docs/WSL_VERIFICATION.md) · [Live-engine acceptance](docs/LIVE_ENGINE_ACCEPTANCE.md) · [Independent review protocol](docs/OPERATOR_STUDY.md)

## 1. Results and limitations

| Setting | Observed outcome | Interpretation |
|---|---|---|
| Mock workflow, 16 cases | Scripted C4 15/16, deterministic B1 11/16 | Smoke test of the workflow, including deliberate retry cases. |
| Archived real 7B inference on RTX 5090, 32 cases | B1 16/32, C4 7/32. Four C4-only passes and 13 B1-only passes. | Elasticsearch and Sigma were simulated. Formal adoption verdict **Inconclusive**. |
| Output-validity diagnostic | 78/96 schema-valid calls on 32 repeated cases | The proposed screen requires 100 distinct prompts and at least 99% validity. |
| Target Mac deployment | Mac execution, live ES/Sigma comparison and blind operator audit remain open. | See report sections 7–8 and the evidence register. |

For the operating choice supported by these measurements, select `submit --method b1_v1` and retain human approval. The existing CLI and API default the method to `c4` when it is omitted.

## 2. Architecture

The API and CLI call a common control plane and worker. The worker isolates held-out data, validates proposed edits and records evidence in SQLite and content-addressed storage. A receipt binds the exact candidate to the approval. Restore checks the enrolled stream and destination. A public loopback health probe reports process availability. In an external-adapter deployment an authenticated health request performs dependency probes; an unauthenticated probe reports those fields as unknown.

The normal API factory starts a polling worker with its own shared adapters. An embedded application can supply `poll_jobs=True` to enable the same lifecycle. A standalone CLI can use `submit --run` for synchronous execution or `worker` for a persisted queue. Set `WORKBENCH_APPROVAL_TOKEN_FILE` to a separate owner-readable token file to separate API approval and operations. The CLI selects the credential for the requested operation. Direct CLI mode assumes trusted local OS access.

The default registered pipeline is `logs-cisco_asa.log-default` for `cisco-asa`. To enroll additional streams, deploy an operator-owned `configs/stream_registry.json` mapping each pipeline ID to a unique stream and a reviewed canonical pipeline digest (`baseline_sha256`) or local baseline fixture filename (`base_pipeline`). This file supplies the complete registry. Keep it outside API write access and under configuration review.

## 3. Prerequisites & Installation

### Prerequisites
- **Required (Tier-1 Offline Verification):** Python **`3.11–3.13`** (`>=3.11,<3.14`; tested on Python `3.11.7`), Git.
- **Optional (Live Local Containers / Tier-2):** Docker Desktop / Colima (`docker compose`), Terraform `>= 1.6` (`kreuzwerker/docker`), local LM Studio or `llama-server` (`b11429`), `rsigma 0.23.0`, `elastic-package 0.126.4`.

### Online Installation (Fresh Virtualenv — Pinned)
```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
python -m pip install -r requirements.lock -c requirements-transitive.lock
python -m pip install -r requirements-tokenizer.lock -c requirements-transitive.lock
pip install --no-build-isolation --no-deps -e .
```
*(For slim API-only production runtime installs — matching [`Dockerfile`](Dockerfile) — install `-r requirements-api.lock -c requirements-transitive.lock` instead, which installs only the 6 core/API runtime packages strictly pinned to the transitive closure.)*

### Offline / Air-Gapped Installation (Pre-Populated Wheelhouse / Environment)
```bash
# With a wheelhouse populated for this Python and operating system
python -m pip install --no-index --find-links /path/to/wheels -r requirements.lock -c requirements-transitive.lock
python -m pip install --no-index --find-links /path/to/wheels -r requirements-tokenizer.lock -c requirements-transitive.lock
python -m pip install --no-index --no-build-isolation --no-deps -e .
```
Install the direct requirements with their transitive constraints. The optional tokenizer test dependencies have their own lock. The offline supply-chain audit compares installed versions with the applicable pins.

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
| `WORKBENCH_API_TOKEN_FILE` | `var/secrets/api.token` | Operator credential. Approval actions share this credential when a separate approval token is unconfigured. |
| `WORKBENCH_APPROVAL_TOKEN_FILE` | *(unset)* | Optional distinct credential for approval operations. Protect both credential files at the OS level. |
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

# Exploratory Tier-2A run on a loopback model server. Write into a new directory.
python scripts/run_t2_live_gpu.py --mode all --base-url http://127.0.0.1:8080 --model qwen2.5-coder-7b-instruct --model-profile qwen25_coder_7b --out-dir var/experiments/t2a-new
# For qualification, also supply --nfr11-corpus pointing to a frozen development and synthetic manifest.

# Component #21 release-tagging gate (default --dry-run; checks semver, clean tree, verify_submission --strict, duplicate tag)
python scripts/tag_release.py --tag v1.0.0
```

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
Interactive OpenAPI docs are served on loopback at `http://127.0.0.1:8000/docs`. FastAPI's `lifespan` executes `startup_check.run_startup_check()` on boot (latching `refuse_run=True` on corruption). `GET /health` is public on loopback (surfacing `api_token_ok`); the `/v1/*` routes sit behind pure ASGI `_WorkbenchSecurityMiddleware` enforcing pre-body `Authorization: Bearer <token>` (`401`/`403` via `hmac.compare_digest`), a streaming `1 MiB` request-body cap (`413`), loopback `Host` header validation (`400`), and hardened security headers.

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

## 7. Local infrastructure

The default Compose stack provides the mock API and an HTTP stub which abstains. Use B1 to demonstrate an actual repair in this mode. The API state uses a named volume. Create the token with owner-only permissions as described in compose.yaml. The ES profile requires a real local RepoDigest and the configured roles. The static Compose/IaC checks do not establish live service behavior.

```bash
# Audit IaC offline (runs static HCL2/Compose/Dockerfile checks + docker compose config -q):
python tools/tasks.py infra-plan

# Tier-1 local Compose boot (after creating var/secrets/api.token; boots workbench-api + mock-llm):
docker compose up -d --build

# Tier-2 ES profile (ONLY after pulling real ES 9.5.5 and exporting its immutable RepoDigest):
# export ES_IMAGE_REF="$(docker inspect --format='{{index .RepoDigests 0}}' docker.elastic.co/elasticsearch/elasticsearch:9.5.5)"
# docker compose --profile es up -d eval-es sandbox-es
```

## 8. Troubleshooting (Lecture 06 *Symptom -> Cause -> Action*)

| Observed Symptom | Most Likely Root Cause | Deterministic Diagnostic & Action |
|---|---|---|
| `GET /health` returns `503` with `api_token_ok: false` | Missing/empty `var/secrets/api.token` or non-`0600` permissions on POSIX | Generate `var/secrets/api.token` (`chmod 600` on POSIX); re-verify `GET /health` |
| `POST /v1/jobs` returns `503` (`refuse_run`) | Unacknowledged `alarm_raised` (CAS tamper, `T6` OOB write, `backup_failed`, or revoked active parser) | Run `parser-repair status` and `parser-repair startup-recover`; restore via `parser-repair restore --reason <code...>` then run `parser-repair ack --streams-map ...` |
| `C9 activate` fails with `readback_mismatch` (`503`) | `sandbox-es` GC pause (`T12b`) or out-of-band modification during `PUT` | `C9` automatically resolves `activate (ok=0)` then reinstalls prior approved digest (`reinstall ok=1`); inspect `activations` table and `ReleaseManifest v1` |
| `G5` fails with `destination_doc_count_post_check > 0` | Non-zero document leak on `eval-es` simulation index | Fail-closed by design; recreate `eval-es` cleanly (`docker compose --profile es up -d --force-recreate eval-es`) |
| `scripts/run_benchmark.py --mode live` refuses to run | Uncommitted tracked changes in Git working tree (`NFR-12` dirty-tree guard) | Commit or stash tracked changes before scored live runs (or pass `--allow-dirty` strictly for dev debugging) |
| `C4` fails with `case_too_long` (0 attempts charged) | Prompt exceeded model profile `max_input_tokens` (`14,336` Qwen / `12,288` gpt-oss) | Reduce batch size in `CaseBundle` or run deterministic fallback `parser-repair submit --method b1_v1` |
| NFR-11 qualification is incomplete | Too few distinct prompts or insufficient schema-valid responses | Inspect the corpus manifest, first-response counts and repeat agreement before comparing models. |
| `T4` Docker-VM probe missing from macOS `pflog0` (Tier-2) | Docker Desktop `gvproxy` bypassed host `pf` anchor | Mark `T4` Inconclusive per `ADR-032`; switch to Colima/Podman or disconnect physical NICs |
| Windows `[WinError 5]` during custom cleanup of `var/cas/` | CAS blobs are intentionally locked read-only (`0o444`) | Use `parser-repair delete-expired` (writes `DeletionRecord v1` tombstone and clears read-only bit safely via `core/platform_io.py`) |

## Target Mac acceptance

Record the host, OS, model identity and weight SHA-256 before running the protocol. Obtain a real ES image RepoDigest and review a Terraform plan. Create the intended containers and credentials before launching the host API. The default `python infra/terraform/bootstrap_es.py --help` documents the maintenance bootstrap. Use `sh scripts/startup_mac.sh --dry-run` to inspect the startup sequence. Apply firewall policy only on the target with the operator present.

For a live read-only differential replay, run `python -m scripts.compare_es_replay --out es-parity.json` with `WORKBENCH_ADAPTER_MODE=live`. Each mismatch names a fixture event and compares result status or parsed source.

Collect a separate-user access test (confirm the user exists and the refusal is actually EACCES), pf and Docker-VM egress witnesses, live ES and rsigma replay, the sustained host resource trace, and the physical backup restore. The 32-case live runner supplies exploratory numbers. For NFR-11 use a frozen corpus manifest through `--nfr11-corpus` as documented by the runner. Use an independent, clean checkout and separate output directory for new scored results.

## Documentation

- [Validation record](VALIDATION.md)
- [Traceability matrix](docs/TRACEABILITY_MATRIX.md)
- [Testing and evaluation evidence](docs/TESTING_AND_EVALUATION_EVIDENCE.md)
- [Defense walkthrough](docs/VIVA_CODE_WALKTHROUGH.md)
- [Contribution and AI declaration](docs/AI_CONTRIBUTION_DECLARATION.md)
