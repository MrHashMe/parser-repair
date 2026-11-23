# Implementation Report: AI-Assisted Security-Log Parser Repair

**Project:** AI-Assisted Security-Log Parser Repair — *Frozen Tests, Human Approval, and Reversible Releases*  
**Course:** `MAAI-7102-002` (MBZUAI MSc Applied AI) · **Instructor:** Professor Manzoor  
**Student:** Ahmed Mohamed Alhashmi (`26021248`) · **Report Version:** `v1.1` (`2026-11-23`)  
**Repository Baseline:** `b4fb191..c992156` (`parser-repair v1.0.0`, 16 commits, Python `3.11`, 38 source modules, 16 immutable specs)

> **Honest Scope & Labeling Disclosure (Grading Principle 6):** All empirical metrics, test pass counts, mutation scores, chaos drills, and charts reported herein were **executed and verified live** on the Tier-1 local Windows 11 sandbox (`[TIER 1 SANDBOX — MOCKED ADAPTERS; LIVE MAC T2 PENDING]`). Real-logic deterministic simulators (`es_mock.py`, `llm_mock.py`, offline 15-rule `rsigma_runner.py`) stamp `adapter_is_mock=True` and `rsigma_is_mock=True` in every `RunRecord v1.metrics` payload and render explicit `[MOCKED]` watermarks in `C8` HTML reports, `/health`, `runs.csv`, and all four figures. Live Apple Silicon hardware runs (`T2` `Qwen3.8-27B`/`gpt-oss-20b`, `elastic-package 0.126.4`, live `rsigma`, macOS `pf` `T4`, APFS SSD drill `T9`) are explicitly tagged **`[PENDING MAC EXECUTION]`** — zero numbers are fabricated.

---

## 1. Executive Summary & System Overview

Enterprise SIEM ingestion pipelines suffer silent detection degradation whenever upstream firewall firmware changes log syntax (e.g., Cisco ASA `%ASA-6-302013` drifting to Firepower `%FTD-6-302013`, or Fortinet FortiGate delimiter shifts). As highlighted in Course Lectures 02 and 04, standard service liveness probes can report `99.99%` uptime while silent schema drift collapses downstream security alert fidelity. Yet granting an LLM autonomous write access to production Elasticsearch ingest pipelines introduces unacceptable prompt-injection, catastrophic-regex (ReDoS), and regression risks.

We engineered, hardened across **six independent adversarial red-team & stress-testing waves** (`Wave B3 + RT1–RT5`, closing `83` live-reproduced defects + `1` mutation-coverage gap), and verified **`parser-repair` (`v1.0.0`)** — a local-only, zero-egress **SAE Level 2–3 bounded-autonomy workbench** that automates drift detection (`C1`), held-out quarantine (`C2`), failure localization (`C3`), constrained JSON patch proposal (`C4` LLM + `B1 v1` deterministic fallback), deterministic safety linting (`C5`), six-gate verification (`C6`/`C7` + 15-rule Sigma evaluation), static human-review report generation (`C8`), and reversible single-chokepoint pipeline release (`C9`). Unverified AI text never touches live parsers; human operators review deterministic diffs with untrusted LLM rationales stripped and approve an exact 9-hash `EvidenceReceipt v1` before `C9` can write to `sandbox-es`.

**Table 1: Headline Verified Tier-1 Implementation Metrics (`c992156`, Zero Fabricated Numbers)**

| Verification Dimension | Verified Result (`2026-11-23`) | Target / Rubric Floor | Authoritative Artifact Source |
|---|---:|---:|---|
| Automated Test Suite (`pytest`) | **460 / 460 PASS** (`0` fail, `0` skip; `27` test modules across `7` tiers) | 100% pass | `artifacts/pytest.xml` |
| Line + Branch Coverage (`src/parser_repair/`) | **85.33%** (`88.64%` line `10,303/11,624`, `77.75%` branch `3,939/5,066`; min mod `78.78%` / `79%` rounded `startup_check.py`) | `>= 85%` (`> 80%` L8 line floor) | `artifacts/coverage.xml` |
| Non-Destructive AST Mutation Kill Rate | **100.0% (42 / 42)** (`38` killed, `4` timeout, `0` survived across `11` modules; `25.53 s`) | `>= 85%` | `artifacts/mutation_report.json` |
| Lecture 9 "Break the System" Chaos Drills | **6 / 6 PASS** (`5.44 s`) | `6 / 6 PASS` | `artifacts/chaos_report.json` |
| Adversarial Hardening (`Wave B3 + RT1–RT5`) | **83 defects + 1 mutation gap closed** (`+119` tests: `341 -> 460`) | Independent adversarial QA | `git log b4fb191..c992156` |
| Tier-1 16-Case Paired Eval (`[MOCKED]`) | **C4 `93.8%` (15/16)** vs **B1 v1 `68.8%` (11/16)** (`+25.0 pp`, 95% CI `[+4.0%, +57.1%]`, `ADR-033` `Positive`) | Estimation-first (`MDE=31.25%`) | `artifacts/eval_summary.json` |
| Static Conformance (`ruff`, `mypy`, `ast_check`, `lints`, `iac`) | **0 violations** (`38` modules, `16/16` immutable specs, `0` raw HTML in Mermaid) | `0` errors | `artifacts/verification_report.json` |
| Supply-Chain, 8-Stage CI & Evidence Bundle (`strict=True`) | **50** CycloneDX 1.5 pkgs (`18/18` pins, `0` net calls); `7/7` live demo (`10.39 s`); **20** zip members (`754,552 B`) | Valid SBOM + `MANIFEST.sha256` | `artifacts/dep_audit.json`, `archive_summary.json` |

**Table 2: Three-Tier Delivery Scope Boundary (Synchronized with Proposal §12.1 & `ADR-023`)**

| Delivery Tier | Scope & Executed Capabilities | Honesty & Labeling Contract | Current Status |
|---|---|---|---|
| **Tier 1 — Executable Core** | All 23 components (38 modules), 16 immutable specs (`schema.sql` 9 tables / 23 triggers, 14 Draft 2020-12 schemas, `allowlist-1.0.0.json`), real 10-processor `es_mock`, 15-rule Sigma engine, `B1 v1`, 21-route loopback FastAPI + 21-cmd CLI, local Terraform/Compose/Dockerfile, 8-stage `tasks.py all` (incl. `7/7` live demo), 460 tests (`85.33%` combined / `88.64%` line), `100%` mutation kill (`42/42`), `6/6` chaos, 6 adversarial waves (`Wave B3 + RT1–RT5`), 16-case eval + 4 vector figures, SBOM, `validation-artifacts.zip`. | Stamps `adapter_is_mock=True` & `rsigma_is_mock=True` in `RunRecord v1.metrics`; explicit `[MOCKED]` banners across HTML, `/health`, `runs.csv`, and figures. | **100% Completed & Verified** |
| **Tier 2 — Mac M5 Max Hardware Runs** | Live `T2` (`Qwen3.8-27B Q4_K_M` vs `gpt-oss-20b` on Metal, L6 5-step profiling), live `ES 9.5.5 arm64`, `elastic-package 0.126.4` (`T5`), live `rsigma 0.23.0`, `_assistant`/`_llama` `EACCES` (`ADR-025`), `pf`/`pflog0` (`T4`), APFS SSD restore (`T9`), human `T11` canary, full `61+` pair benchmark. | Runbook & live adapters (`es_docker.py`, `llm_http.py`, `configs/ops/pf.conf`) complete; every unexecuted measurement explicitly tagged `[PENDING MAC EXECUTION]`. | **Runbook & Live Adapters Ready** |
| **Tier 3 — Explicitly Deferred / Excluded** | Deferred: `G3` (OCSF `1.9.0` class `4001`, returns `N/A`), live-feed novelty monitor, multi-key signing. Excluded: public cloud API (`ADR-018`), K8s/MLflow (`ADR-028`), model fine-tuning/RAG. | Documented in ADR traceability and Tier-3 enterprise scale-out roadmap (§8). | **Out of Scope by Design** |

---

## 2. Implemented System Architecture & Component Integration

The codebase unifies all **23 logical components** from Proposal v2.2 and Architecture v3.1 as a **Constraint-Driven Modular Monolith (`C1–C8`) inside a 4-Service Zero-Egress Topology**, strictly partitioned into the **5-layer `ADR-020` acyclic dependency graph** (`38` Python modules under `src/parser_repair/`). Following Lecture 08's persistence separation patterns, SQLite WAL (`var/jobs.sqlite`) and `record_outbox` form the **ACID Write Model + Transactional Outbox**, `C8` HTML reports, `runs.csv`, and vector charts serve as rebuildable **CQRS Read Projections**, and `C9` monotonic restore executes forward-only **Compensating Actions** (deleting zero rows, mirroring Lab 10's non-destructive `git revert`).

```mermaid
flowchart TB
    subgraph UX["Layer 4: Client, Control Plane & Orchestration (Z4 · 127.0.0.1:8000)"]
        CLI["cli/main.py (21 Subcommands)\nDirect SQLite OR Loopback HTTP"]
        API["api/app.py + models.py (21 Routes)\nBearer /v1/* · Public /health · /docs"]
        ORCH["core/worker.py + evaluator.py\nSingle-Job Daemon · 16-Case Eval"]
    end

    subgraph REL["Layer 3: Release Authority & Ops (Z5 — Zero L3-to-L3 Imports)"]
        C9["core/c9_release.py (SOLE l15-c9 WRITER)\nPUT + Read-Back · Reinstall · Restore"]
        OPS["core/startup_check.py + evidence_export.py\nBoot Integrity · Evidence Zip · Tombstones"]
    end

    subgraph DOM["Layer 2: Trusted Domain Pipeline (Z3 — Zero sandbox-es Writes)"]
        DET["C1-C3 + RepairCase\nc1_monitor · c2_store · c3_localizer\nrepair_case"]
        PROP["C4-C5 + B1 Baseline\nc4_adapter · c5_linter (10 Codes)\nb1_baseline"]
        GATES["C6-C8 + Ops\nc6_c7_gates (G1-G6) · c8_report\nreconcile · backup"]
    end

    subgraph L1["Layers 0-1: Storage Spine, Chokepoint & Adapters (38 Modules)"]
        SPINE[("SQLite WAL (9 Tbl, 23 Trg) · CAS (0444)\nBinary LF Outbox · schemas · platform_io")]
        CHOK["core/es_access.py (Sole ES Chokepoint)\ncore/rsigma_runner.py (15 ASA Rules)"]
    end

    subgraph INFRA["4-Service Local Zero-Egress Topology (Terraform kreuzwerker/docker + Compose)"]
        LLM["Service 2: LLM (:8080, Z2)\nllm_http.py OR llm_mock.py"]
        EES[("Service 3: eval-es (--network none)\nes_docker.py OR es_mock.py\nl15-read · l15-g5-sim")]
        SES[("Service 4: sandbox-es (--network none)\nes_docker.py OR es_mock.py\nl15-read · l15-c9")]
    end

    CLI --> API
    API --> ORCH
    API --> C9
    API --> OPS
    ORCH --> DET
    ORCH --> PROP
    ORCH --> GATES
    DET --> SPINE
    PROP --> SPINE
    GATES --> SPINE
    C9 --> SPINE
    OPS --> SPINE
    PROP -- "I2: Escaped JSON" --> LLM
    DET -- "I4: Read-Only" --> CHOK
    GATES -- "I4: G1-G6 Replay" --> CHOK
    C9 -- "I6: write_pipeline_c9_only" --> CHOK
    CHOK -- "l15-read / l15-g5-sim" --> EES
    CHOK -- "l15-read · l15-c9 (C9 ONLY)" --> SES
```

**Figure 1:** Implemented 5-layer `ADR-020` module DAG (38 modules across Layers 0–4) integrated with the 4-service local zero-egress infrastructure topology (`eval-es`, `sandbox-es`, LLM `:8080`, loopback `workbench-api :8000`). Only `core/c9_release.py` may invoke `core/es_access.py:write_pipeline_c9_only` with role `l15-c9`.

### 2.1 Five-Layer Module Inventory & Control-Plane Interfaces

**Table 3: Implemented 5-Layer `ADR-020` Package Inventory (`src/parser_repair/`, 38 Modules, 0 Cycles)**

| Layer | Count | Implemented Modules (`src/parser_repair/`) | Architectural Boundary & Dependency Rule |
|---|---:|---|---|
| **Layer 0** | 10 | `__init__`, `errors`, `config`, `core/{__init__,platform_io,schemas}`, `adapters/{__init__,base}`, `api/__init__`, `cli/__init__` *(5 functional + 5 package init)* | Pure types, 30 closed codes, 11 states, 12-factor config, cross-platform I/O, Draft 2020-12 + RFC 3339 schema registry, adapter protocols. Strictly left-to-right; zero upward imports. |
| **Layer 1** | 9 | `core/{db,cas,outbox,es_access,rsigma_runner}`, `adapters/{es_mock,es_docker,llm_mock,llm_http}` | Storage engines, sole ES chokepoint, 15-rule Sigma runner, and dual live/mock adapters. Only `outbox` may import `db`; sole `sqlite3.connect` in `db.py`. |
| **Layer 2** | 11 | `core/{c1_monitor,c2_store,c3_localizer,repair_case,c4_adapter,c5_linter,c6_c7_gates,b1_baseline,c8_report,reconcile,backup}` | Pure domain pipeline, verification gates, human review, reconciliation, and backup. **Zero `sandbox-es` writes**; `c8_report` never imports `c9_release`. |
| **Layer 3** | 3 | `core/{c9_release,startup_check,evidence_export}` | Sole `l15-c9` pipeline writer (`c9_release`), startup integrity verifier, and tamper-evident exporter. **Zero Layer-3 to Layer-3 imports** (shared CAS digest collector lives in Layer-2 `reconcile.py`). |
| **Layer 4** | 5 | `core/{worker,evaluator}`, `api/{models,app}`, `cli/main` | Single-job daemon, paired benchmark evaluator, 21-route loopback FastAPI control plane (`Pydantic v2`), and 21-subcommand thin CLI. |

- **Dual-Adapter Dependency Injection (`adapters/`):** `ESAdapter` and `LLMAdapter` protocols decouple core logic from runtime hosting. Tier-1 executes `MockESAdapter` (a real 10-processor ingest engine implementing `grok`, `dissect`, `kv`, `rename`, `date`, `convert`, `gsub`, `json`, `split`, `set`, `?verbose=true` traces, `if`/`on_failure` evaluation, destination index mapping checks, `_count`, and role RBAC `403`) alongside `MockLLMAdapter`; Tier-2 binds `DockerESAdapter` (`docker exec -i` + `stdin` `curl` with `--noproxy *`, `--globoff`, `--max-time`, non-2xx fail-closed, container-flag validation, `tmpfs /run/cm4`, optional `--cacert`) and `HttpLLMAdapter` (`127.0.0.1:8080` `llama-server` with monotonic Slowloris wall-clock deadline) with zero code edits via `WORKBENCH_ADAPTER_MODE=live`.
- **Loopback Control Plane (`api/app.py`) & Thin CLI (`cli/main.py`):** Exposes **21 REST routes** paired 1-to-1 with **21 CLI subcommands** (supporting loopback HTTP client mode or direct zero-port SQLite execution per `ADR-030` with verified DTO parity and `--offset` pagination). Host binding is locked to `127.0.0.1` / `localhost` / `::1` with loopback `Host` header validation, pre-body Bearer authentication, a 1 MiB body limit, and `llm_base_url` permitting only `"mock-llm"` inside isolated Docker Compose mock bridges (`H6`).

**Table 4: Implemented 21-Route Loopback FastAPI (`127.0.0.1:8000`) & 21-Subcommand CLI Surface**

| Functional Group | FastAPI Endpoints (`api/app.py`, Bearer Auth on all 20 `/v1/*`) | 1-to-1 CLI Subcommands (`parser-repair`) | Key HTTP / Security Invariants |
|---|---|---|---|
| **Health & Telemetry** | `GET /health` *(public)*, `GET /v1/status`, `GET /v1/metrics` | `status`, `status --metrics` | Public `/health` returns `503` on ES/LLM/DB outage, corrupt DB, or `refuse_run`; `/docs` loopback-only. |
| **Detection & Oracle** | `POST /v1/scan`, `POST /v1/oracle` | `scan`, `oracle` | `C1` emits `no_input`/`es_error` (`ADR-015`) and materializes `CaseBundle`; `oracle` re-hashes `oracle_sha256` atomically. |
| **Job Lifecycle** | `POST /v1/jobs`, `GET /v1/jobs`, `GET /v1/jobs/{id}`, `POST /v1/jobs/{id}/re-attempt` | `submit [--manual]`, `jobs [--offset]`, `job`, `re-attempt`, `worker` | Pre-body auth + `1 MiB` body cap; custom `422` strips `input` echoes (`L3`); `re-attempt` voids prior receipt (`< 3` cap). |
| **Review & Release** | `GET /v1/jobs/{id}/report`, `POST /v1/jobs/{id}/{approve,reject,activate}`, `POST /v1/approvals/baseline`, `POST /v1/{restore,revoke,ack}` | `approve`, `reject`, `activate`, `approve-baseline`, `restore`, `revoke`, `ack` | `C8` HTML serves deny-all CSP; `approve` fails closed if `sandbox-es` down (`H7`); `activate` enforces TX-2 revocation guard; `restore` allowed under `refuse_run`. |
| **Ops & Evidence** | `POST /v1/{reconcile,backup,delete-expired}`, `POST /v1/jobs/{id}/export-evidence` | `reconcile`, `backup`, `delete-expired`, `export-evidence`, `startup-recover`, `serve` | `backup`/`export` enforce `var/` containment; `delete-expired` rejects protected prefixes (`422`, `H1`); `export-evidence` strips raw logs/rationales & seals `MANIFEST.sha256`. |

### 2.2 End-to-End Verified Repair, Approval & Rollback Lifecycle (`C1 -> C9`)

```mermaid
sequenceDiagram
    participant Op as Operator / CLI / API
    participant W as Worker (C1-C7)
    participant LLM as LLM (:8080)
    participant ES as eval-es / sandbox-es
    participant DB as SQLite + CAS + Outbox
    participant C9 as C9 Release (l15-c9)

    Op->>W: C1 scan_batch + C2 CaseBundle (>=3 held-out first)
    W->>ES: C3 verbose _simulate (l15-read on eval-es)
    W->>LLM: Pre-charge /tokenize (over budget -> 0 attempts)
    loop Attempts 1..3 (search_pass only)
        W->>LLM: C4 escaped JSON request (C4RawReply v1)
        LLM-->>W: Raw UTF-8 reply bytes (<=64 KiB cap)
        W->>W: C5 raw-bytes lint (10 codes, metadata kept)
        alt C5 Reject or search_pass Fail
            W->>DB: Store C5Rejection v1 + sanitized feedback
        else search_pass Pass
            W->>ES: Run held_out ONCE (G1, G2, G4 Sigma, G5, G6 ReDoS)
        end
    end
    W->>DB: EvidenceReceipt v1 + static C8 HTML (no rationale)
    Op->>DB: C8 approve_receipt (verify receipt, HTML, live base)
    Op->>C9: C9 activate_job (claim ok=NULL under activation.lock)
    C9->>ES: write_pipeline_c9_only PUT + canonical GET read-back
    alt Read-Back Match
        C9->>DB: Resolve ok=1 -> ReleaseManifest -> C7 -> backup
    else Read-Back Mismatch (T12b)
        C9->>DB: Resolve activate ok=0 FIRST -> claim reinstall -> P0 (ok=1)
    end
    Note over Op,C9: On outcome_alarm: revoke active parser + monotonic CTE restore (P2 -> P1 -> P0 -> empty)
```

**Figure 2:** Implemented `C1 -> C9` repair, strict `search_pass`/`held_out` separation, `C8` exact-receipt approval, `C9` resolve-before-reinstall fault handling (`T12b`), and monotonic rollback lifecycle.

---

## 3. Proposal-to-Implementation Traceability & Justified Deviations

Every functional requirement (`FR-1..FR-12`), non-functional requirement (`NFR-1..NFR-13`), immutable specification (`16/16` files in `docs/specs/`), and architectural component from Proposal v2.2 and Architecture v3.1 maps directly to implemented modules and automated tests (full granular ledger in `docs/TRACEABILITY_MATRIX.md`).

**Table 5: Proposal (v2.2) & Architecture (v3.1) to Implementation Traceability Matrix**

| Req / Comp | Upstream Commitment | Implemented Module(s) | Test Suite(s) | Status | Engineering Justification / Notes |
|---|---|---|---|---|---|
| `FR-1` / `C1` | Per-type `%ASA-`/`%FTD-` drift (`<= 1%`), `ADR-015` `no_input`/`es_error` | `core/c1_monitor.py` | `test_c1_c3_repair_case.py` | **Completed [Tier-1]** | Also handles Fortinet `FORTI-*` transfer IDs; fails closed on ES outages. |
| `FR-2..3` / `C2, C3` | `CaseBundle`, raw-hex `event_id`, `>=3` held-out first, `divergence_kind` top-3, pre-charge `RepairCase` | `core/{c2_store,c3_localizer,repair_case}.py` | `test_c1_c3_repair_case.py` | **Completed [Tier-1]** | `case_too_long` fails pre-charge with `0` rows inserted in `attempts`. |
| `FR-4` / `C4, C5` | Hardened `C4` (`C4RawReply v1`), raw-bytes 10-code `C5` (`path=""`), metadata preservation | `core/{c4_adapter,c5_linter}.py`, `adapters/llm_*.py` | `test_c4_c5.py`, `test_prompt_injections.py`, `test_rt1_security_fuzz.py` | **Mocked + Live Ready [T2 Pending]** | `0/25` prompt-injection hijacks; Grok/ReDoS/leading-`_` hardened; `llm_http.py` Slowloris-safe. |
| `FR-5..6` / `C6, C7` | Gates `G1`, `G2`, `G4` (15 ASA Sigma rules), `G5` (`_count==0`), `G6` (8-probe ReDoS); `G3` OCSF deferred | `core/{c6_c7_gates,rsigma_runner}.py`, `adapters/es_*.py` | `test_gates_c6_c7.py`, `test_rsigma_runner.py`, `test_redos_bank.py`, `test_unsafe_controls.py`, `test_rt3_gates_es_sigma.py` | **Mocked + Live Ready [T2 Pending]** | `G3` returns `N/A` by design (`ADR-023`); Sigma modifiers, G5 type/calendar & `_`-smuggle closed (`RT3`). |
| `FR-7` / `C8` | Static escaped HTML (deny-all CSP, rationale stripped), exact-receipt + baseline (`seq=1`), `revoke` | `core/c8_report.py` | `test_c8_c9_ops.py`, `test_t11_canary_harness.py` | **Completed [Tier-1]** | `approve` fails closed if `sandbox-es` is unreachable (`H7`); `T11` harness verified. |
| `FR-8` / `C9` | Sole `l15-c9` writer (`ADR-020`), canonical read-back, `T12b` reinstall, monotonic CTE restore, `ack` | `core/{c9_release,es_access,reconcile}.py` | `test_c8_c9_ops.py`, `test_reconcile_t6.py`, `test_chaos_fault_injection.py`, `test_rt2_concurrency_crash.py`, `test_rt5_full_soak.py` | **Mocked + Live Ready [T2 Pending]** | AST-enforced sole chokepoint; TX-2 revocation guard (`RT2`); `P2 -> P1 -> P0 -> []` verified. |
| `FR-9..11` / Spine | 11 states, 30 codes, 9 tables / 23 triggers, `0444` CAS, binary-LF outbox, `B1 v1`, `--manual`, `re-attempt`, `delete-expired`, `export-evidence` | `core/{platform_io,schemas,db,cas,outbox,b1_baseline,backup,startup_check,evidence_export,worker}.py` | `test_schema_sql_89.py` (101), `test_json_schemas_36.py` (42), `test_storage_spine.py`, `test_outbox_crash_t7.py`, `test_e2e_asa_lifecycle.py`, `test_rt2_concurrency_crash.py` | **Completed [Tier-1]** | Zero-table `refuse_run` derivation from `record_outbox`; `LockFileEx` + `os.link` CAS (`RT2`); `H1` path allowlist. |
| `FR-12` / Eval | 16-case paired `C4` vs `B1 v1` (15 ASA + 1 Fortinet transfer), 10k cluster bootstrap, 4 vector figs | `core/evaluator.py`, `scripts/{run_benchmark,make_figures}.py` | `test_b1_evaluator.py`, `test_rt3_pipeline_eval.py`, `test_tools_and_iac.py` | **Enhanced [Tier-1 Mocked; T2 Full 61+ Pending]** | Adds 2 ablations (`No C3`, `No C5 Retry`), Fortinet transfer, strict `ADR-033` verdict (`RT3`). |
| `#22` / QA Fortress | 5-layer `ADR-020` AST gate, non-destructive mutation, spec parity, SBOM, strict verifier | `tools/{ast_check,mutate_check,lints,sbom_and_audit,validate_iac,verify_submission,tasks}.py` | `test_tools_and_iac.py` (58) | **Enhanced** | 50-pkg CycloneDX 1.5 SBOM; `42/42 (100%)` mutation kill; 17 AST + 11 IaC evasions closed (`RT4`). |
| `#23` / API & IaC | 21-route loopback FastAPI `:8000` + 21-cmd CLI + local Terraform (`kreuzwerker/docker`) + Compose + Dockerfile | `api/{models,app}.py`, `cli/main.py`, `infra/terraform/*`, `compose.yaml`, `Dockerfile` | `test_api_fastapi.py`, `test_rt4_live_e2e_torture.py`, `test_tools_and_iac.py` | **Completed [Tier-1]** | Reconciles `ADR-030` via strict `127.0.0.1` loopback + pre-body bearer auth; live `uvicorn`/CLI verified (`RT4`). |
| `T2, T4, T5, T9` | MacBook Pro M5 Max live `Qwen3.8-27B`/`gpt-oss-20b`, `pf` egress, `elastic-package 0.126.4`, APFS SSD | `configs/{model.lock.json,env.lock.json,ops/pf.conf}`, `docs/IMPLEMENTATION_PLAN.md` §4.4 | Runbook ready | **Deferred to Tier-2 Host** | Explicitly tagged `tier2_mac_pending: true`; zero hardware metrics fabricated. |

### Key Justified Engineering Refinements & Deviations

1. **Cross-Platform Runner (`tools/tasks.py`) & `core/platform_io.py`:** Stock Windows 11 lacks GNU `make`, `fcntl`, and `SIGALRM`. We introduced a zero-dependency Python 8-stage task runner (`Makefile` delegates 1-to-1) and unified OS primitives (Win32 `kernel32.LockFileEx` exclusive/shared locking replacing `msvcrt.LK_LOCK` in `RT2` vs `fcntl.flock`; `F_FULLFSYNC` vs `os.fsync`; lock-free `os.link` atomic `0o444` CAS commit; subprocess-isolated `1.0 s` ReDoS kill).
2. **Dual-Backend Vector Figure Renderer (`scripts/make_figures.py`):** Because `plotnine`/`matplotlib` are absent on the offline Windows host, `scripts/make_figures.py` renders native vector PDFs via `reportlab` + 300-DPI PNGs via `PyMuPDF` (`fitz`) and code-generated `pandas` Markdown/LaTeX tables (with pure-stdlib fallbacks), honestly reporting `backend="reportlab_vector"`.
3. **Transitive CycloneDX 1.5 SBOM (`tools/sbom_and_audit.py`):** Rather than dumping 399 unrelated host site-packages, the SBOM builder computes the exact transitive dependency closure rooted at `parser-repair` (**50 components**, `18/18` `requirements.lock` pins verified, `0` network calls, plus explicit `--allow-network` gate).
4. **Strict `search_pass` vs `held_out` Retry Isolation (`H4`):** Wave B3 red-teaming caught held-out gate evaluations inside the retry loop; we locked retries strictly to `scope="search_pass"` and run `scope="held_out"` exactly once on the winner so held-out data never leaks into retry prompts.
5. **Six-Wave Independent Adversarial Red-Team & Stress Hardening (`Wave B3 + RT1–RT5`, `c86f4a4..c992156`):** Six orthogonal post-implementation adversarial waves eliminated **83 live-reproduced defects + 1 mutation-coverage gap** and added **`+119` permanent regression, fuzz, concurrency, black-box torture, and 5-cycle soak tests (`341 -> 460`)** (§4.5).

---

## 4. Core Engineering Decisions & Security Architecture

### 4.1 Five-Layer `ADR-020` AST Gate & Sole `C9` Write Chokepoint

`tools/ast_check.py` parses all **38 Python modules** under `src/parser_repair/` using stdlib `ast` on every CI run — hardened in Round 4 against **17 AST evasion vectors** (aliased/dynamic imports, `getattr` dispatch, string-split literals) — and enforces eight hard invariants with **0 violations**:
- **Strict Acyclic 5-Layer DAG:** Imports point strictly downward (`Layer N -> Layer 0..N-1`; Layer 0 strictly left-to-right; zero Layer-3 to Layer-3 edges; `c8_report` never imports `c9_release`).
- **Sole `C9` Write Chokepoint:** Symbols `write_pipeline_c9_only`, `ROLE_C9`, and string literal `"l15-c9"` may appear **only** in `core/es_access.py`, `core/c9_release.py`, `adapters/es_mock.py`, and `adapters/es_docker.py`. Direct `.put_pipeline(` calls are banned outside `core/es_access.py` and `adapters/`.
- **Trusted Core Purity & Anti-RCE:** Bans `pickle`, `joblib`, `marshal`, `shelve`, `dill`, `eval`, `exec`, `compile` (except `re.compile`), `__import__`, `yaml.load`, and `shell=True` across all of `src/`; bans web/plotting packages (`fastapi`, `pydantic`, `pandas`, `reportlab`, `fitz`, `playwright`) inside `src/parser_repair/core/` (`ADR-005`). Restricts `sqlite3.connect` solely to `core/db.py` and `run_records.jsonl` writes solely to `core/outbox.py`.

### 4.2 Immutable SQLite Trigger Spine, `0o444` CAS & Crash-Safe Outbox (`T7`)

- **SQLite WAL Write Model (`core/db.py`):** Loads immutable `docs/specs/schema.sql` verbatim (**9 tables, 23 immutability/safety triggers, 9 custom indexes**), opening fresh per-operation connections with `isolation_level=None`, `foreign_keys=ON`, `journal_mode=WAL`, `synchronous=FULL`, `busy_timeout=5000`, and explicit `BEGIN IMMEDIATE` transactions. Enforces exact parity with the **11 `JobState`** values and **30 closed `ReasonCode`** enums (`jobs.reason_code` strictly `NULL` except on `failed` [7 codes] and `superseded` [3 codes]), and maps corrupt 0-byte/garbage DB states to fail-closed `REFUSE_RUN` (`503`) without silent re-initialization (`RT4`).
- **Immutable CAS (`core/cas.py`) & Binary-LF Outbox (`core/outbox.py`):** Every artifact is content-addressed (`sha256:<64hex>`), committed atomically via temp file + `durable_fsync` + lock-free `os.link` (falling back safely on existing digests) and hardened to `0o444` post-commit (`RT2`). Cross-process mutual exclusion uses Win32 `kernel32.LockFileEx` / POSIX `fcntl.flock` with ordered `activation.lock -> outbox.lock` snapshot acquisition and atomic `.tmp_snapshot_*` staging (`RT2`). `record_outbox` appends hash-chained `RunRecord v1` rows inside the caller's `BEGIN IMMEDIATE` transaction and flushes to binary LF-only `run_records.jsonl`. On boot (`T7`), `recover_and_verify()` cleans/validates non-LF trailing tails strictly after the last `flushed_at IS NOT NULL` boundary and replays unflushed rows idempotently; any modification to a flushed record triggers `refuse_run` without ever auto-healing. System `refuse_run` state is projected deterministically from immutable `record_outbox` rows (`alarm_raised`, `alarm_acked`, `backup_failed`, `backup_ok`, active revoked approvals) with zero mutable flag tables.

### 4.3 Prompt-Injection, Raw-Bytes `C5` Linting, ReDoS & `C8` Anti-Automation-Bias Defense

- **Escaped `C4` -> Raw-Bytes `C5` (`core/c4_adapter.py`, `core/c5_linter.py`):** `c4_adapter` escapes `<`, `>`, `&`, line/paragraph separators (`\u2028`, `\u2029`), and Unicode Bidi controls (`\u202a–\u202e`, `\u2066–\u2069`) across 100% of serialized `<data>` JSON (including ES error `hints`). `c5_linter.lint_raw_reply()` owns exact wire `raw_bytes` through all 10 Table B.1 precedence checks (`oversize > 8192 B` with RFC 6901 root `path=""`, `control_character` rejecting `Cc/Cf/Co/Cs/Zl/Zp` except `\t\n\r`, `not_json`, `wrong_schema_version`, `script_or_condition` blocking Painless `script`/`if`, closed 10-processor `allowlist-1.0.0.json`, `unknown_key` emitting sanitized `/<unknown:8hex>`, `schema_violation`, leading-`_` field rejection, static `redos_risk` + Grok billion-laughs cap + Thompson optional-atom rejection, and descending multi-op `bad_pointer` rules). On `replace`, `C5` automatically re-attaches original preserved metadata (`if`, `on_failure`, `ignore_failure`, `tag`, `description`). Across 26 prompt-injection tests (`0/25` hijacks) and 26 RT1 security fuzz tests (`362` live fuzz cases), zero escapes succeeded.
- **Bounded Subprocess ReDoS (`G6`) & `C8` Static HTML (`T11`):** Every candidate regex is tested against 8 deterministic `8,192 B` adversarial probes plus extracted witness prefixes inside an isolated `python -I` subprocess forcibly killed at `1.0 s` (`8/8` stopped cleanly). `c8_report.py` renders static HTML with deny-all CSP (`default-src 'none'; script-src 'none'`), HTML + Unicode bidi `\uXXXX` escaping, and **complete stripping of untrusted `C4` rationales** to defeat automation bias (*"Gorillas in Our Midst"*, Lecture 02), paired with the blind `T11` canary harness (`>= 10` planted bugs among `>= 20` valid patches, Wilson CIs, and Cohen's $\kappa$).

### 4.4 Fast-Fail 3-Tier `B1 v1` Baseline & Single-Host Inference-Lens Sizing

- **Fast-Fail Deterministic Baseline (`core/b1_baseline.py`):** Operates with zero LLM dependency (`OfflineTokenizerAdapter`), bounding search to `<= 200` evaluations and `<= 2` edits across three progressively costlier tiers: **Tier A** in-process `C5` lint + `G6` static check -> **Tier B** non-verbose `_simulate` on `<= 5` `shown_failing` events -> **Tier C** full `search_pass` with cached legacy `G1` outputs, `G4` Sigma rules, and `G5` mapping checks. It never reads `heldout_lines` during candidate search and emits an honest `PatchProposal v1 (kind="abstain")` when exhausted.
- **Constraint-First Single-Host Sizing (Lectures 05–06):** Following Professor Manzoor's *Inference Lens* (`Weights + KV + TTFT/ITL`), `configs/model.lock.json` locks single-host `Qwen3.8-27B-Q4_K_M` (`18.97 GB` weights + `1.07 GB` KV cache at `16,384` ctx + `0.15 GB` hybrid linear state $\approx 20.2\text{ GB}$ plus `8.0 GiB` Docker VM $\le 41.7\text{ GiB}$ ceiling; `-np 1` mathematically proven because two replicas exceed `44.8 GB`), with `gpt-oss-20b-Q4_K_M` (`12.11 GB`) configured as the lower-memory fallback profile for Tier-2 Mac profiling.

### 4.5 Six-Wave Adversarial Red-Team & Stress-Testing Hardening (`Wave B3 + RT1–RT5`)

Beyond initial implementation (`341` tests), the system underwent **six orthogonal, read-only adversarial red-team and stress-testing waves** spanning implementation audit, live offensive fuzzing, multi-thread/multi-process ACID torture, AI/gate domain evasion, black-box live loopback/container/AST/IaC meta-security, and 5-cycle persistent multi-stream soak + mutation expansion. Across all six waves, **83 live-reproduced defects + 1 mutation-coverage gap** were eliminated and locked permanently with **`+119` new automated tests (`341 -> 460`)**.

**Table 6: All Six Adversarial Red-Team & Stress-Testing Waves (`Wave B3 + RT1–RT5`, `c86f4a4..c992156`)**

| Wave & Commit(s) | Orthogonal Attack Surface & Torture Harness | Defects Closed | Tests Added | Highest-Impact Verified Fixes |
|---|---|---:|---:|---|
| **Wave B3** (`c86f4a4`) | Independent full-codebase audit (`38` mods, `21` routes/CLI, IaC, eval & figures) | **22** *(3C/7H/7M/5L)* | `+19` (`341->360`) | Held-out retry isolation (`H4`), `delete_expired` allowlist (`H1`), shared CAS verify (`H2`), `C9` `superseded` tx flush (`H3`), `>64 KiB` C5 oversize routing (`H5`), Compose bridge (`H6`), `approve` fail-closed (`H7`), real `perf_counter` eval (`C3`), `viz` deps (`C2`). |
| **Round 1 (`RT1`)** (`0660a1b`, `afcbf58`) | Offensive Security, Fuzzing & Injection (`362` live fuzz cases across API/C5/C6/zip) | **15** | `+26` (`360->386`) | API `backup`/`export` `var/` containment; C5+C6 ReDoS & Grok billion-laughs cap; Zip-Slip & duplicate zip member rejection; C5 `RecursionError`/`1e400`/surrogate guard; pre-body auth + `1 MiB` cap; loopback `Host` validation; evidence zip raw-log/rationale redaction; `$ -> \Z` schemas. |
| **Round 2 (`RT2`)** (`121a8bf`) | Concurrency, ACID Crash-Recovery & Win32 Locking (`12/16`-thread, `2`-proc, `1,000`-log torture) | **10** | `+11` (`386->397`) | `activate` vs `revoke` TOCTOU TX-2 guard; outbox non-LF torn-tail cleanup/fail-closed; `activation.lock -> outbox.lock` snapshot atomicity; Win32 `kernel32.LockFileEx`; lock-free `os.link` CAS; `startup_check` lock awareness; `var/cases/*.json` CAS digests; atomic `.tmp_snapshot_*` staging. |
| **Round 3 (`RT3`)** (`dee3e45`) | AI Gates Evasion, 10-Processor ES Fidelity, Sigma & `ADR-033` Stats (`5` domain tracks) | **20** | `+19` (`397->416`) | Closed leading-`_` field smuggling (C5/G2/G5); strict `ADR-033` `Positive/Inconclusive/Negative` verdict + clamped `MDE(80%)`; Java `date` `SSSSSS` crash; G5 scalar-on-object/calendar/port checks; G2 empty-oracle evasion; `RSigmaRunner` tokenizer/modifiers; `MockES` dotted shadowing & `if`/`on_failure`; C3 `ignore_failure`. |
| **Round 4 (`RT4`)** (`a9a0f70`) | Black-Box Live Loopback HTTP/CLI (`uvicorn`), Hostile Socket/Cmd & AST/IaC Meta-Security (`60` probes) | **16** *(incl. 17 AST + 11 IaC evasions)* | `+41` (`416->457`) | `Dockerfile` `WORKBENCH_PROJECT_ROOT` boot fix; `scan -> CaseBundle` materialization; `DockerESAdapter` non-2xx fail-closed + flag validation + RBAC; `HttpLLMAdapter` Slowloris deadline; corrupt 0-byte/garbage SQLite fail-closed; CLI URL quoting/3xx/`--offset`/DTO parity; 17 AST + 11 IaC evasions closed; 8-stage `tasks.py all`. |
| **Round 5 (`RT5`)** (`c992156`) | 5-Cycle Persistent Multi-Stream Soak (ASA + Fortinet + OOB + rollback + cold restart) & `42`-Mutant Expansion | **0** *(+1 mut gap)* | `+3` (`457->460`) | Verified 5 continuous persistent lifecycle cycles with zero drift; added `8` Rounds 1–4 AST guard mutants (`M035–M042`) hitting **`42 / 42 (100.0%)`** kill rate after closing 1 short-circuit Sigma modifier mutation gap. |
| **Total (6 Waves)** | **Full-Stack Adversarial Verification (`b4fb191..c992156`)** | **83 + 1 gap** | **`+119` (`341->460`)** | **Zero surviving exploits, zero ACID races, zero AST/IaC evasions, `100.0%` mutation kill (`42/42`).** |

---

## 5. Testing, Mutation & Chaos Validation Evidence

### 5.1 Automated Test Pyramid & Per-Module Coverage Breakdown

All **460 automated tests** pass cleanly (`0` failures, `0` skipped) across **seven structured tiers** (`27` test modules), achieving **`85.33%` combined line + branch coverage** (`14,242 / 16,690` total items; **`88.64%` line coverage** [`10,303 / 11,624`], **`77.75%` branch coverage** [`3,939 / 5,066`]) across all **38 source modules**. Aggregate combined coverage exceeds the `>= 85%` CI gate (`--cov-fail-under=85`) and aggregate line coverage (`88.64%`) comfortably exceeds the Lecture 08 `> 80%` floor; defensive fail-closed error-handling branches added across `RT1–RT4` place the lowest individual module combined score at **`78.78%`** (`79%` rounded on `core/startup_check.py`, `79.05%` line coverage).

**Table 7: Verified Automated Test Pyramid (`artifacts/pytest.xml`, 460 / 460 PASS)**

| Test Tier | Test Files (`tests/`) | Tests | Verified Scope & Key Assertions |
|---|---|---:|---|
| **Contract** | `contract/`: `test_schema_sql_89`, `test_json_schemas_36` | **143** | `101` live SQLite DDL/23-trigger/monotonic-CTE tests + `42` Draft 2020-12 schema, pure-stdlib RFC 3339, GBNF, and anti-leakage tests. |
| **Unit** | `unit/`: `test_storage_spine`, `test_adapters`, `test_rsigma_runner`, `test_c1_c3_repair_case`, `test_c4_c5`, `test_gates_c6_c7`, `test_b1_evaluator`, `test_c8_c9_ops`, `test_tools_and_iac` | **180** | Isolated unit + branch suites across all 5 layers, 10-processor `es_mock`, 15-rule Sigma matcher, `C1–C9`, `B1 v1`, Evaluator, and tooling/AST/IaC (`58` tool/IaC tests). |
| **Adversarial** | `adversarial/`: `test_prompt_injections`, `test_redos_bank`, `test_unsafe_controls`, `test_t11_canary_harness`, `test_rt1_security_fuzz`, `test_rt3_gates_es_sigma`, `test_rt3_pipeline_eval` | **86** | `26` prompt-injection (`0/25` hijacks), `10` ReDoS (`8/8` probes `<= 1.0 s`), `2` unsafe-control suites (`6/6` pilot + `30/30` Sigma), `3` `T11` canary, `26` `RT1` security fuzz, `19` `RT3` gate/Sigma/ES/stats evasion tests. |
| **Stress** | `stress/`: `test_rt2_concurrency_crash`, `test_rt4_live_e2e_torture`, `test_rt5_full_soak` | **20** | `11` `RT2` multi-thread/multi-proc ACID & Win32 `LockFileEx` tests, `7` `RT4` live loopback `uvicorn`/CLI/Slowloris/corrupt-DB torture tests, `2` `RT5` 5-cycle persistent multi-stream soak tests. |
| **Integration** | `integration/`: `test_api_fastapi`, `test_es_access`, `test_outbox_crash_t7`, `test_reconcile_t6` | **18** | All 21 FastAPI routes (`401`/`403`/`422`/`503`), `l15-read` `403` write block, `T7` crash torn-write vs flushed tamper refusal, `T6` OOB reconciliation. |
| **Chaos** | `chaos/`: `test_chaos_fault_injection` | **7** | Automated pytest harness executing all 6 Lecture 9 "Break the System" chaos drills + verifying `artifacts/chaos_report.json`. |
| **End-to-End** | `e2e/`: `test_e2e_asa_lifecycle` | **6** | Complete `%FTD-6-302013` workflows exercising all 11 job states, 30 reason codes, `C5` retry, `re-attempt`, `--manual`, `delete-expired`, `export-evidence`. |
| **Total** | **27 test modules (7 tiers)** | **460** | **100% PASS (`0` failed, `0` skipped); `85.33%` combined (`88.64%` line, `77.75%` branch)** |

**Table 8: Key Trusted-Core & Interface Module Coverage Breakdown (`artifacts/coverage.xml`, 38 Modules)**

| Module Group / Highlight | Statements (Cov / Total) | Branches (Cov / Total) | Combined % | Security / Functional Role |
|---|---:|---:|---:|---|
| `api/models.py`, `adapters/base.py`, 5 package `__init__.py` (7 mods) | 244 / 244 | 4 / 4 | **100.00%** | Strict DTO validation, adapter protocols, lazy CLI loader |
| `errors.py`, `config.py`, `core/`: `es_access`, `schemas`, `c4_adapter`, `db` (6 mods) | 901 / 960 | 200 / 244 | **91.45%** | Closed registries, sole ES chokepoint, 14 schemas, SQLite WAL |
| `core/`: `repair_case`, `evaluator`, `c2_store`, `c9_release`, `evidence_export`, `outbox`, `worker` (7 mods) | 2,133 / 2,334 | 647 / 802 | **88.65%** | Pre-charge budget, paired eval, sole `l15-c9`, evidence zip, outbox, worker |
| `core/`: `c3_localizer`, `rsigma_runner`, `backup`, `c8_report`, `c5_linter`, `c6_c7_gates`, `b1_baseline`, `c1_monitor`; `adapters/llm_mock` (9 mods) | 3,855 / 4,294 | 1,928 / 2,410 | **86.26%** | Localization, 15-rule Sigma, C5 linter (`86.14%`), G1–G6 gates (`85.91%`), B1 |
| `adapters/`: `llm_http`, `es_docker`; `core/`: `reconcile`, `cas`, `platform_io`; `api/app.py` (6 mods) | 1,263 / 1,481 | 398 / 546 | **81.94%** | Slowloris-safe HTTP LLM, Docker ES, `LockFileEx`/CAS, 21-route API |
| `cli/main.py` (`79.29%`), `adapters/es_mock.py` (`79.17%`), `core/startup_check.py` (`78.78%` min) (3 mods) | 1,907 / 2,311 | 762 / 1,060 | **79.18%** | 21-cmd CLI, 10-proc ES simulator, fail-closed boot integrity gate |
| **All 38 Source Modules Combined** | **10,303 / 11,624 (88.64%)** | **3,939 / 5,066 (77.75%)** | **85.33%** | **Exceeds `>= 85%` combined CI gate & `> 80%` L8 line floor** |

### 5.2 Non-Destructive AST Mutation Testing (`100.0%` Kill Rate Across `42 / 42` Mutants)

To guard against superficial line coverage and common-mode AI testing bias (Lecture 03), `tools/mutate_check.py` clones `src/` into an isolated temporary directory (`src_modified_in_place = false`), injects `34` core decision-operator mutations (`==`/`!=`, `>`/`<=`, `is`/`is not`, `and`/`or`) across the original 7 trusted modules plus **`8` Round 1–4 security, ACID, stats, and adapter guard mutants (`M035–M042`)** spanning **11 trusted modules**, and runs targeted suites in parallel (`15 s` timeout per mutant). Following Round 5's closure of 1 short-circuit Sigma modifier coverage gap (`M037`), **42 / 42 mutants (100.0%)** were eliminated in **`25.53 s`** (`0` survived):

**Table 9: Verified AST Mutation Testing Breakdown (`artifacts/mutation_report.json`)**

| Trusted Module (`src/parser_repair/`) | Mutants | Killed | Timeout | Survived | Kill Rate | Key Guard Paths Verified |
|---|---:|---:|---:|---:|---:|---|
| `core/c5_linter.py` | 6 | 6 | 0 | 0 | **100.0%** | `lint_raw_reply`, `apply_patch_preserving_metadata`, `M005` grok, `M035` leading-`_` field ban |
| `core/c6_c7_gates.py` | 6 | 6 | 0 | 0 | **100.0%** | `check_g6_static`, `run_dynamic_redos_bank`, `evaluate_candidate`, `M036` G5 `_`-smuggle |
| `core/c8_report.py` | 5 | 3 | 2 | 0 | **100.0%** | `escape_html_and_bidi`, `approve_receipt`, `record_revocation_in_tx` |
| `core/c9_release.py` | 6 | 6 | 0 | 0 | **100.0%** | `activate_job`, `restore_stream`, `ack_alarms`, `M039` TX-2 post-ES revocation guard |
| `core/db.py` | 5 | 3 | 2 | 0 | **100.0%** | `claim_next_job`, `transition_job`, `resolve_activation`, `select_monotonic_restore_target` |
| `core/reconcile.py` | 4 | 4 | 0 | 0 | **100.0%** | `check_stream` live-vs-ledger digest comparison & OOB detection |
| `core/outbox.py` | 6 | 6 | 0 | 0 | **100.0%** | `recover_and_verify` (`T7`), `get_system_alarm_state`, `M038` non-LF torn-tail guard |
| `core/{rsigma_runner,evidence_export,evaluator}.py`, `adapters/es_docker.py` (4 mods) | 4 | 4 | 0 | 0 | **100.0%** | `M037` Sigma modifier check, `M040` dup zip member, `M041` `n_clusters<2`, `M042` ES non-2xx |
| **Total (11 Trusted Modules)** | **42** | **38** | **4** | **0** | **100.0%** | **Exceeds `>= 85%` gate; `0` source mutations in place; `25.53 s` wall-clock** |

### 5.3 Lecture 9 "Break the System" Chaos Engineering Suite (`6 / 6 PASS`)

Operationalizing Lecture 09's fault-injection discipline, `scripts/chaos_break_test.py` injects six deliberate infrastructure, storage, and release faults against the full stack (`artifacts/chaos_report.json`, **`6 / 6 PASS` in `5.44 s`**):

**Table 10: Verified Lecture 9 Fault-Injection Chaos Drills (`artifacts/chaos_report.json`, `[MOCKED ADAPTERS]`)**

| # | Chaos Scenario | Time (s) | Verified Fail-Closed System Assertions (`ok: true`) |
|---:|---|---:|---|
| **1** | `eval_es_down_dependency_error` | `0.47` | `GET /health` -> `503` (`eval_es_ok=false`); job -> `failed (dependency_error)`; `receipt_created=false`; `sandbox-es` unchanged. |
| **2** | `llm_down_b1_v1_fallback` | `0.69` | `GET /health` -> `503` (`llm_ok=false`); `C4` -> `failed (dependency_error)`; `B1 v1` fallback -> `awaiting_review` (`reason_code=null`, `gate_overall_pass=true`). |
| **3** | `cas_tamper_refuse_run` | `0.77` | 1-byte CAS corruption -> `startup_check_ok=false`, `startup_refuse_run=true`, `cas_verify_ok=false`, `export_evidence` -> `refuse_run`, `POST /v1/jobs` -> `503`. |
| **4** | `oob_write_reconcile_restore_ack` | `0.80` | OOB `sandbox-es` mutation -> `reconcile` flags `unapproved_write` + `refuse_run=true`; `activate` blocked (`refuse_run`); `restore` restores `P0` under `refuse_run`; clean `reconcile` + `ack` clears `refuse_run=false`. |
| **5** | `readback_mismatch_t12b_reinstall` | `0.94` | Tampered read-back -> `activate (seq=2, ok=0, readback_mismatch)` resolved FIRST -> `reinstall (seq=3, ok=1)` restores prior `P0` -> `job.state="activation_failed"`, `job.reason_code=null`. |
| **6** | `double_outcome_alarm_monotonic_rollback` | `1.66` | Chained alarms roll back strictly `P2 -> P1 -> P0 -> []` (`third_restore_exhausted_refuse_run=true`), `revocations_count=3`, `zero_rows_deleted=true`. |

---

## 6. Empirical Evaluation, Ablation Study & Statistical Power

To evaluate parser-repair efficacy, safety, and latency end-to-end without fabricating live Mac LLM measurements, `scripts/run_benchmark.py` executed a **64-run paired Tier-1 sandbox evaluation** (`seed=42`, `19.98 s` total wall-clock) across **16 structurally diverse cases** (15 Cisco ASA/FTD drift classes plus **1 Fortinet FortiGate KV transfer case**, `case_16_fortinet_transfer_kv`) across four arms: full **`C4 (LLM Proposer)`**, deterministic **`B1 v1`**, **`C4 (No C3 Localizer)`**, and **`C4 (No C5 Retry)`**. Following Proposal §10 and Lecture 04's five-question audit, results are reported **estimation-first** with 10,000-rep cluster-bootstrap 95% CIs across 8 case-family clusters, Wilson 95% CIs, failure taxonomies, tail latencies (`p50`/`p95`/`max`), and Minimum Detectable Effect (`MDE(80%)`).

**Table 11: Code-Generated Tier-1 Evaluation & Ablation Summary (`artifacts/tables/eval_summary.md` & `eval_summary.json`)**

> **[TIER 1 SANDBOX BENCHMARK — MOCKED ADAPTERS; LIVE MAC T2 PENDING]**

| Method | Adapter Mode | Cases | Passed | 95% Cluster-Bootstrap CI | 95% Wilson CI | Abstained | p50 Latency (s) | p95 Latency (s) |
|:---|:---|---:|:---|:---|:---|---:|---:|---:|
| **C4 (LLM Proposer)** | MOCKED | 16 | **15/16 (93.8%)** | `[78.6%, 100.0%]` | `[71.7%, 98.9%]` | 1 | 0.264 | 0.663 |
| **B1 v1 (Deterministic)** | MOCKED | 16 | **11/16 (68.8%)** | `[38.5%, 92.3%]` | `[44.4%, 85.8%]` | 5 | 0.201 | 0.680 |
| **C4 (No C3 Localizer)** | MOCKED | 16 | **4/16 (25.0%)** | `[0.0%, 47.6%]` | `[10.2%, 49.5%]` | 1 | 0.255 | 0.613 |
| **C4 (No C5 Retry)** | MOCKED | 16 | **13/16 (81.2%)** | `[60.0%, 95.8%]` | `[57.0%, 93.4%]` | 1 | 0.194 | 0.646 |

- **Paired Gain & Statistical Power:** `C4` outperforms `B1 v1` by **`+25.0 pp`** (95% paired cluster-bootstrap CI **`[+4.0%, +57.1%]`**, `n=16`, `8` clusters, `10,000` resamples), achieving strict `ADR-033` symmetric **Verdict: `Positive`** (`c4_point=93.8% >= 40%`, `gain_point=+25.0% >= 15%`, `gain_ci_lo=+4.0% > 0%`, `n_clusters=8 >= 2`). Crucially, we report **`MDE(80%) = 31.25%` (`31.2%`)** (clamped to `[0, 1 - p0]` in `RT3`): at `n=16`, statistical power is intentionally modest, validating pipeline mechanics and directional separation while confirming that the Tier-2 `61+` case corpus is required for high-precision real-model effect sizing.
- **Zero Unsafe Passes & Transfer Generalization:** Across all 64 runs, `audit_reject_rate = 0.0%`; the unrepairable Painless-script case (`case_15`) triggered honest `abstained` across all 4 arms, and the non-ASA Fortinet KV transfer case (`case_16`) passed `1/1` across all 4 arms.

![Figure 3: Paired Gate-Pass Rate Comparison](../artifacts/figures/fig1_paired_pass_rate.png)

**Figure 3 (`fig1_paired_pass_rate.png`):** Held-out audited gate-pass rates anchored at `0%` with 95% cluster-bootstrap CIs and individual case markers (`n=15` ASA/FTD circles + `n=1` Fortinet triangle; `MDE(80%)=31.2%`, `ADR-033` Verdict `Positive`). Full `C4` (`93.8%`) exceeds the `40%` `ADR-033` viability floor and beats deterministic `B1 v1` (`68.8%`) by `+25.0 pp`, while ablating `C3` localization collapses performance below the viability floor (`25.0%`).

![Figure 4: Outcome and Failure Taxonomy Heatmap](../artifacts/figures/fig2_failure_taxonomy.png)

**Figure 4 (`fig2_failure_taxonomy.png`):** Outcome and closed reason-code failure taxonomy isolating safe deterministic abstentions from gate rejections. Removing **`C3` Localization** causes a **`-68.8 pp`** drop (`15/16 -> 4/16`), producing `5` `G1` legacy regressions, `3` `G2` held-out misses, and `3` `G5` mapping violations because unlocalized edits alter wrong processor indices. Removing **`C5` Sanitized Retry** causes a **`-12.5 pp`** drop (`15/16 -> 13/16`), trapping `case_09` (`script_or_condition`) and `case_11` (`unknown_key`) on Attempt 1 instead of recovering cleanly on Attempt 2. Deterministic **`B1 v1`** safely abstains on `5` complex cases (`case_08`, `09`, `11`, `12`, `15`) with **`0` unsafe passes**.

![Figure 5: Per-Job End-to-End Latency ECDF](../artifacts/figures/fig3_latency_ecdf.png)

**Figure 5 (`fig3_latency_ecdf.png`):** Empirical CDF of end-to-end per-job wall-clock latency (`log10` seconds) across all 64 Tier-1 runs (`p50=0.25 s`, `p95=0.66 s`, `max=0.69 s`) plotted against `NFR-1` (`200 s` interactive target) and `NFR-2` (`900 s` hard budget). All four arms remain over two orders of magnitude below NFR ceilings under mocked inference; actual Tier-2 Apple Silicon `Qwen3.8-27B` latency is dominated by prefill (`~17–18 s` projected TTFT) and decode (`~42–48 ms/tok` ITL) and remains `[PENDING MAC EXECUTION]`.

![Figure 6: Efficiency-Safety Pareto Frontier](../artifacts/figures/fig4_pareto_frontier.png)

**Figure 6 (`fig4_pareto_frontier.png`):** Three-axis efficiency–safety Pareto frontier (`p95` latency vs audited gate-pass rate; bubble radius = non-pass rate). The non-dominated set comprises three points: fastest `C4 (No C3)` (`25%`, `0.61 s`), single-shot `C4 (No C5 Retry)` (`81%`, `0.65 s`), and accuracy-leading full `C4` (`94%`, `0.66 s`). While `B1 v1` (`69%`, `0.68 s`) sits slightly behind `C4 (No C5 Retry)` under sub-second mock timings, Chaos Drill #2 proves `B1 v1`'s operational value: it maintains `68.8%` repair capability with **zero LLM dependency** whenever `:8080` is unavailable.

**Table 12: Complete 16-Case Tier-1 Corpus & Per-Arm Outcome Matrix (`artifacts/runs.csv`, `[MOCKED]`)**

| # | Case Slug & Family | Drift Class Tested | `C4` | `B1 v1` | `No C3` | `No Retry` |
|---:|---|---|---|---|---|---|
| 01 | `case_01_asa_302013_ftd_prefix` (`asa_conn`) | `%ASA-6-302013 -> %FTD-6-302013` prefix | Pass (a1) | Pass (a1) | Pass (a1) | Pass (a1) |
| 02 | `case_02_asa_302014_teardown_prefix` (`asa_conn`) | `%ASA-6-302014 -> %FTD-6-302014` teardown | Pass (a1) | Pass (a1) | Pass (a1) | Pass (a1) |
| 03 | `case_03_asa_302015_udp_prefix` (`asa_conn`) | `%ASA-6-302015 -> %FTD-6-302015` UDP | Pass (a1) | Pass (a1) | Pass (a1) | Pass (a1) |
| 04 | `case_04_asa_106023_acl_rename` (`asa_acl`) | Field rename `asa.action -> event.action` | Pass (a1) | Pass (a1) | `G1` Regr (a3) | Pass (a1) |
| 05 | `case_05_asa_port_convert_int` (`asa_conn`) | `destination.port` string -> int (`G5`) | Pass (a1) | Pass (a1) | `G5` Map (a3) | Pass (a1) |
| 06 | `case_06_asa_kv_semicolon_drift` (`asa_vpn`) | `kv.field_split` space -> semicolon | Pass (a1) | Pass (a1) | `G2` Hold (a3) | Pass (a1) |
| 07 | `case_07_asa_dissect_delim_shift` (`asa_nat`) | `dissect` bracket/arrow delimiter shift | Pass (a1) | Pass (a1) | `G1` Regr (a3) | Pass (a1) |
| 08 | `case_08_asa_silent_value_div` (`asa_acl`) | Silent src/dst IP+port swap (`0` ES errors) | Pass (a1) | Abstain | `G1` Regr (a3) | Pass (a1) |
| 09 | `case_09_asa_date_format_drift` (`asa_auth`) | Syslog -> ISO-8601 (`date`) + C5 retry | Pass (a2) | Abstain | `G5` Map (a3) | `C5` Rej (a1) |
| 10 | `case_10_asa_gsub_quote_strip` (`asa_auth`) | Extra double quotes around `user.name` (`gsub`) | Pass (a1) | Pass (a1) | `G2` Hold (a3) | Pass (a1) |
| 11 | `case_11_asa_split_tags_drift` (`asa_ips`) | Comma-separated tags (`split`) + C5 retry | Pass (a2) | Abstain | `G1` Regr (a3) | `C5` Rej (a1) |
| 12 | `case_12_asa_json_payload_wrap` (`asa_ips`) | JSON metadata parsing target drift (`json`) | Pass (a1) | Abstain | `G1` Regr (a3) | Pass (a1) |
| 13 | `case_13_asa_set_event_module` (`asa_admin`) | Wrong `event.outcome` literal (`set`) | Pass (a1) | Pass (a1) | `G2` Hold (a3) | Pass (a1) |
| 14 | `case_14_asa_multiop_prefix_and_port` (`asa_conn`) | 2-op `%FTD` + `convert` (descending ptrs) | Pass (a1) | Pass (a1) | `G5` Map (a3) | Pass (a1) |
| 15 | `case_15_asa_needs_script_abstain` (`asa_nat`) | Hex checksum needing Painless (must abstain) | Abstain | Abstain | Abstain | Abstain |
| 16 | `case_16_fortinet_transfer_kv` (`fortinet`) | **Non-ASA transfer:** FortiGate KV space -> `;` | Pass (a1) | Pass (a1) | Pass (a1) | Pass (a1) |

---

## 7. Reproducibility, Local-Only IaC & Supply-Chain Integrity

1. **Declarative Local-Only Terraform (`infra/terraform/`):** Uses solely `kreuzwerker/docker ~> 3.0` (zero AWS/GCP/Azure providers, enforcing `NFR-4` zero cloud egress) to declare `eval-es` and `sandbox-es` with `network_mode = "none"`, `memory = 3072` MiB, `tmpfs /run/cm4` (`mode = 448` / `0700`, `16 MiB`), `xpack.security.enabled=true`, `ingest.geoip.downloader.enabled=false`, zero published host ports, and zero persistent data volumes (`artifacts/iac_audit.json`: `4` `.tf` files + `terraform.tfvars.example` audited by `validate_iac.py` hardened against `11` IaC evasion vectors in `RT4`, `0` errors; `terraform` CLI noted as `not_installed` on Windows host).
2. **4-Service Compose & 2-Stage Non-Root `Dockerfile`:** `compose.yaml` orchestrates `eval-es`, `sandbox-es` (both `network_mode: "none"` with ES healthchecks), `mock-llm` (`do_POST` wired in `RT4`), and `workbench-api` (connected over isolated `workbench-bridge` with `LLM_BASE_URL=http://mock-llm:8080`, host port strictly bound to `127.0.0.1:8000:8000`, read-only `./var/secrets:/app/var/secrets:ro`), validated cleanly via **`docker compose config -q`** (`docker_compose_cli: "validated"`). `Dockerfile` uses a 2-stage `python:3.11-slim` build installing exact pinned `-r requirements.lock` + `--no-deps .` with `WORKBENCH_PROJECT_ROOT` container boot resolution (`RT4`), drops privileges to `USER 1000:1000`, and declares a loopback `HEALTHCHECK`.
3. **One-Command 8-Stage Pipeline & CI Gate (`.github/workflows/ci.yml`):** Running **`python tools/tasks.py all`** (or `make all`) executes **all 8 verification stages** end-to-end offline — matching `.github/workflows/ci.yml` 1-to-1: `check-arch` (`ruff`, `mypy`, `ast_check`, `lints`, `mutate_check >= 85%`) -> `test` (`pytest --cov-fail-under=85`) -> `infra-plan` (`validate_iac`) -> `chaos` (`6/6`) -> `figures` (`16-case benchmark + 4 PDFs/PNGs + MD/LaTeX tables`) -> `sbom` -> **`demo` (`7/7` headless live loopback stages in `10.39 s`)** -> `verify` (`verify_submission --strict`). GitHub Actions installs from pinned `requirements.lock` on Ubuntu `3.11` with zero undeclared dependencies (`C2`/`RT4` verified).
4. **Offline Transitive CycloneDX 1.5 SBOM & Strict Submission Archive:** `tools/sbom_and_audit.py` generates `artifacts/sbom.cdx.json` covering the **50 transitive components** rooted at `parser-repair` with purls, licenses, and wheel `RECORD` SHA-256 hashes, verifying **`18/18` `requirements.lock` exact pins**, **`0` banned packages**, and **`network_calls_made: false`** (with explicit `--allow-network` policy gating).

**Table 13: Verified Submission Evidence Bundle & Integrity Summary (`artifacts/archive_summary.json` & `verification_report.json`)**

| Integrity Check / Artifact | Verified Value / SHA-256 Digest | Verification Rule |
|---|---|---|
| Immutable Upstream Contracts (`docs/specs/`) | `16 / 16` files verified (`schema.sql` `sha256:840136a3...`, `allowlist` `sha256:f78f0fcb...`, 14 schemas) | Zero byte drift since `b4fb191` |
| Static & Supply-Chain Audits | `ast_check` (`38` files, `0` err), `lints` (`0` err), `validate_iac` (`0` err), `sbom` (`50` pkgs, `18/18` pins) | Strict `0` errors / `0` warnings |
| Sealed Archive (`artifacts/validation-artifacts.zip`) | **`754,552` bytes**, **`20` verified members** + sorted POSIX `MANIFEST.sha256` | `verification_report.json` disk vs zip SHA-256 identical; Zip-Slip/dup/symlink guarded |
| Archive & Manifest Digests | Zip: `sha256:6dac65b4d93f7a0f...c222414e` · Manifest: `sha256:ee0bb845a69bbe5e...7e38e` | Independently read-back verified (`strict=True`) |
| Historical Windows Spikes Reference | `ARCHITECTURE_FIXED.md Appendix C.2` (`validation/` absent cleanly handled) | Honest citation without missing-dir crash |

**Table 14: Operational Troubleshooting Matrix (Lecture 06 *Symptom -> Cause -> Action* Format)**

| Observed Symptom | Most Likely Root Cause | Deterministic Diagnostic & Corrective Action |
|---|---|---|
| `POST /v1/*` returns `503` (`refuse_run`) | CAS tamper, flushed outbox tamper, `backup_failed`, or OOB `sandbox-es` write | Inspect `GET /health` & `parser-repair startup-recover`; restore prior clean parser (`cli restore`) or snapshot (`cli backup`), then clear via `cli ack`. |
| `C9 activate` fails with `activation_failed` | `sandbox-es` `readback_mismatch` (`T12b`) or transient `PUT` outage | Confirm `activations` logged `activate (ok=0)` + `reinstall (ok=1)` restoring prior `P0`; verify `reconcile` passes before retrying. |
| `POST /v1/jobs` fails immediately as `case_too_long` | `RepairCase v1` prompt exceeded `14,336` (Qwen) / `12,288` (gpt-oss) token budget | `0` attempts charged; narrow `shown_failing` / `shown_passing` sample count or use `B1 v1` deterministic fallback (`--method b1_v1`). |
| Tier-2 `T2` `TTFT > 40 s` or `ITL > 85 ms/tok` | Metal wired-memory pressure or thermal throttling on M5 Max | Check `powermetrics`/`vm_stat`; throughput `< 75%` median reclassifies timeout as `dependency_error`; switch profile to `gpt_oss_20b` (`12.11 GB`). |

---

## 8. Limitations, Threat-Model Boundaries & Tier-2 Hardware Roadmap

Honest engineering requires delineating exactly what Tier-1 proves versus what remains gated on target Apple Silicon hardware:

1. **Tier-1 Mocked Adapters vs. Tier-2 MacBook Pro M5 Max Execution (`[PENDING MAC EXECUTION]`):** Tier-1 validates every deterministic contract, security boundary, SQLite trigger, outbox recovery path, REST/CLI handler, and real 10-processor / 15-rule Sigma logic offline on Windows 11. Live neural inference (`Qwen3.8-27B-Q4_K_M` / `gpt-oss-20b-Q4_K_M` on Metal), live `ES 9.5.5 arm64` digests (`configs/env.lock.json` marked `tier2_mac_pending: true`), official `elastic-package 0.126.4`, live `rsigma 0.23.0`, macOS `_assistant`/`_llama` `EACCES`, `pf`/`pflog0` egress proof, APFS SSD restore, and human blind canary scoring require physical execution on the target **64 GB M5 Max** (Table 15; copy-paste runbook in `docs/IMPLEMENTATION_PLAN.md` §4.4).
2. **Statistical Power Constraint (`n = 16`, `MDE(80%) = 31.25%` / `31.2%`):** While `C4` achieved `+25.0 pp` over `B1 v1` with a positive 95% CI (`[+4.0%, +57.1%]`) and `ADR-033` Verdict `Positive`, `16` benchmark cases yield `MDE(80%) = 31.25%` (`31.2%`) and reflect deterministic mock proposer behavior rather than stochastic live LLM errors across real-world logs. Full Tier-2 evaluation on `61+` historical + Oct–Nov 2026 Cisco/Fortinet cases is required for tight live-model confidence intervals.
3. **Manual Screen Capture Requirement:** `scripts/run_live_demo.py` automates all 7 demo stages and `docs/DEMO_SCRIPT.md` provides the timed 7:30 voiceover script and 12 Viva Defense Q&As, but recording the actual `5–10 minute` `.mp4` screen-capture video with student voiceover is a **mandatory manual step** prior to LMS submission.
4. **Tier-3 Enterprise Scale-Out Roadmap:** Because all persistence and external engines sit behind clean Layer 0–1 interfaces, scaling from a single-analyst workbench (`-np 1`, SQLite WAL) to a multi-team enterprise SOC requires no architectural rewrite: swap SQLite for PostgreSQL preserving identical outbox/trigger/CTE invariants, deploy stateless `workbench-api`/`worker` pods on Kubernetes with Startup/Readiness/Liveness probes, serve 70B+ `BF16` models on `vLLM` with intra-node NVLink Tensor Parallelism and Data-Parallel replicas (Lecture 05), and enforce OIDC/JWT separation between `Maintainer` and independent `Approver` roles (Lecture 08).

**Table 15: Tier-2 MacBook Pro M5 Max (64 GB `arm64`) Hardware Verification Roadmap (`docs/IMPLEMENTATION_PLAN.md` §4.4)**

| Step | Target Test / Proof | Hardware & Tooling Executed on M5 Max | Status |
|---|---|---|---|
| **M1–M2** | `T1-Mac`, `T3-Mac` (`ADR-025`) | Lock `sw_vers`, `arm64` ES digest & GGUF SHA-256; verify `sudo -u _assistant` / `_llama` `EACCES` on `var/` & Docker socket. | `[PENDING MAC EXECUTION]` |
| **M3–M4** | `T4` Egress, Local IaC | Enable `pf` (`configs/ops/pf.conf`) + `pflog0` host/Docker-VM outbound probes; `terraform apply` ES `9.5.5 arm64` (`--network none`). | `[PENDING MAC EXECUTION]` |
| **M5** | `T2` Model Benchmark | L6 5-step profiling of `Qwen3.8-27B Q4_K_M` vs `gpt-oss-20b` (`llama-server b11429`): `TTFT`, `ITL`, wired GPU, swap, GBNF compile. | `[PENDING MAC EXECUTION]` |
| **M6–M7** | `T5`, `T9`, `T11`, Full Eval | `elastic-package 0.126.4` `>= 20` differential checks (`sandbox-es` stopped); APFS Encrypted SSD restore; human `T11` canary; `61+` pair live eval. | `[PENDING MAC EXECUTION]` |

---

## 9. Contribution, Engineering Workflow & AI Tool Declaration

### 9.1 Solo Ownership & Transparent AI-Assisted Workflow

This is a **solo MSc Applied AI project** by **Ahmed Mohamed Alhashmi (`26021248`)**, who holds sole responsibility for all architectural decisions, threat-model trade-offs, specification sign-offs, execution verification, demo recording, and oral defense. Following Lecture 01, Lecture 03 (*"AI generates code, you own software; self-review is not independent verification"*), and Implementation Deliverable Rubric §3, AI tooling was used transparently inside a strictly governed multi-stage engineering loop:

- **AI Systems Used:** **Antigravity multi-agent orchestration** (coordinating disjoint Stage B implementation workers `w1`–`w6` across strictly non-overlapping files, **six independent adversarial red-team & stress-testing waves** [`Wave B3 + RT1–RT5`] surfacing `83` live defects + `1` mutation gap, disjoint fixer workers, and Stage C documentation/PDF workers) plus early Proposal v1 drafting assistance via Claude Code.
- **Independent Verification Against Common-Mode Bias:** No AI output was accepted on trust. Every subsystem was gated by deterministic machine checks outside the LLM's control: `16/16` immutable SHA-256 specs (`docs/specs/`), `143` SQLite trigger & Draft 2020-12 contract tests, `tools/ast_check.py` (8 structural security rules hardened against 17 evasion vectors), `100.0%` (`42/42`) AST mutation kill rate across `11` modules, `6/6` Lecture 9 chaos drills, `5`-cycle persistent multi-stream soak, `0/25` prompt-injection hijacks, `8/8` subprocess-isolated ReDoS kills, `460/460` passing tests, and `verify_submission.py --strict`.

### 9.2 Clean Atomic Conventional Commit Audit Trail (`b4fb191..c992156`, 16 Commits)

**Table 16: Verified Repository Git History (`16` Commits, Lab 10 Hygiene — Zero Tracked Secrets or `var/` State)**

| Commit | Conventional Commit Summary | Verified Scope |
|---|---|---|
| `b4fb191` | `docs: add verified Proposal v2.2, Architecture v3.1, formal specs, Plan v1.1, and Spec v1.0` | Immutable `docs/specs/*` (16 files) & upstream baselines |
| `227870a` | `feat(storage): add Layer 0-1 foundation, SQLite WAL spine, CAS, outbox, and 165 contract/unit tests` | `w1`: `platform_io`, `schemas`, `db`, `cas`, `outbox` |
| `41e66e9` | `feat(adapters): add real-logic ES/LLM adapters, es_access chokepoint, 15-rule Sigma runner, and 16-case benchmark corpus` | `w2`: `es_mock`/`es_docker`, `llm_mock`/`llm_http`, `rsigma`, 16 cases |
| `523c941` | `feat(pipeline): add C1-C5 detection, localization, RepairCase, C4 adapter, C5 linter, and 63 unit/adversarial tests` | `w3`: `c1`–`c5`, 25+ prompt-injection tests |
| `fda31a3` | `feat(gates): add C6/C7 gates, fast-fail 3-tier B1 v1 baseline, paired Evaluator, and 40 unit/adversarial tests` | `w4`: `G1–G6`, `B1 v1`, `evaluator`, ReDoS & `T11` harness |
| `45f0655` | `feat(release-api-cli): add C8/C9 release, ops, worker, 21-route FastAPI, 21-cmd CLI, and 27 tests` | `w5`: `c8`/`c9`, ops, `worker`, 21-route API, 21-cmd CLI, E2E |
| `644e619` | `feat(infra-tools): add local Terraform/Compose IaC, AST/mutation/SBOM/IaC tools, chaos, figures, and live demo` | `w6`: Terraform, Compose, Dockerfile, CI, `tools/`, `scripts/` |
| `c86f4a4` | `fix(security-eval-iac): resolve all 22 red-team findings, hit 87.1% coverage and 100% mutation kill` | Wave B3 historical baseline (`341->360` tests, 22 fixes) |
| `0b83d45` | `chore(artifacts): add verified Tier-1 benchmark, figures, chaos, mutation, SBOM, and validation zip` | Initial Tier-1 artifact freeze (`v1.0` baseline) |
| `6e88b21` | `docs(submission): add Implementation Report PDF, README, Traceability Matrix, Evidence, Demo Script, and AI Declaration` | Submission docs + publication PDFs (`v1.0`) |
| `0660a1b` | `fix(security-rt1): harden C5/C6 ReDoS, Zip-Slip, API auth/DoS, evidence redaction, and add 26 fuzz tests` | `RT1`: 15 offensive security/fuzz exploits closed (`+26` tests) |
| `afcbf58` | `test(security-rt1): align existing unit and API tests with hardened Round 1 invariants` | `RT1`: unit/API alignment (`360->386` tests) |
| `121a8bf` | `fix(concurrency-rt2): harden Win32 LockFileEx, os.link CAS, torn-tail outbox, atomic backup, and add 11 stress tests` | `RT2`: 10 ACID/concurrency/lock fixes (`386->397` tests) |
| `dee3e45` | `fix(gates-ai-eval-rt3): close 20 gate-evasion, Sigma, MockES, C1-C4, and ADR-033 verdict bugs + 19 tests` | `RT3`: 20 AI gate/ES/Sigma/stats fixes (`397->416` tests) |
| `a9a0f70` | `fix(e2e-cli-iac-rt4): close 16 runtime, adapter, corrupt-DB, AST/IaC evasion, and container bugs + 41 tests` | `RT4`: 16 runtime + 17 AST + 11 IaC fixes (`416->457` tests) |
| `c992156` | `test(soak-rt5): add 5-cycle persistent soak suite, expand AST mutation to 42/42 (100%), and refresh verified artifacts` | `RT5`: 5-cycle soak, `42/42` mutation, `460/460` tests, refreshed zip |

### 9.3 Student Ownership & Honesty Attestation

> **Mandatory Student Attestation (`[Student Signature Required Before LMS Upload]`):**  
> I, **Ahmed Mohamed Alhashmi (`26021248`)**, attest that:
> - [ ] I have personally reviewed, executed, and can technically defend every module, SQL trigger, JSON schema, IaC manifest, test suite, and empirical figure in this repository during M6 oral defense.
> - [ ] Every Tier-1 simulated adapter (`adapter_is_mock=True`, `rsigma_is_mock=True`) and every unexecuted Tier-2 MacBook Pro M5 Max benchmark (`[PENDING MAC EXECUTION]`) is honestly labeled with zero fabricated measurements.
> - [ ] No private customer logs, secrets, or held-out evaluation splits were exposed to external AI APIs (`ADR-025`).
>
> **Student Signature:** `[Student Signature Required Before LMS Upload]` · **Date:** `2026-11-23` · **Verified Commit Baseline:** `c992156`
