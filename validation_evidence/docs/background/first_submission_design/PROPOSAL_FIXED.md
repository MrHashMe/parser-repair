# AI-Assisted Security-Log Parser Repair
### Frozen Tests, Human Approval, and Reversible Releases

**Course:** Software Engineering and Programming (`MAAI-7102-002`) — Project Proposal (Course-Aligned & Reconciled Edition, v2.2)  
**Institution & Program:** Mohamed bin Zayed University of Artificial Intelligence (MBZUAI) — MSc Applied Artificial Intelligence  
**Author:** Ahmed Mohamed Alhashmi (Student ID: `[student ID withheld]`) — Solo Project (Builder, Operator, and Approver)  
**Instructor:** Professor Manzoor  
**Date:** 22 November 2026 *(reconciled with Architecture Deliverable v3.1 and the Implementation Deliverable)*

---

## Section 1 — Project Title, Team Information, and Executive Overview

**Project Title:** *AI-Assisted Security-Log Parser Repair: Frozen Tests, Human Approval, and Reversible Releases*

**Team & Role Structure:** Solo MSc project; the student holds builder, operator, detection-rule reviewer, and release-approver roles. Because approval and manual auditing are **not independent**, §§8, 9, and 11 enforce compensating controls (exact-receipt binding, blind auditing, `T11` canaries, and an optional peer second-rater sample).

**Current Status (Transparent Baseline):**
- **Completed:** Upstream mining and a 10-pair pilot (`pilot/`) measured silent drift and gate gaps `[MEASURED — Pilot, Oct 2026]`; three spikes (`VA-1 / T1`, `VA-2 / T3+T6+T7+ReDoS`, `VA-3 / T12`) verified ES access, linting, state guards, tamper detection, and simulated ingest on Windows 11/amd64 `[MEASURED — Windows 11/amd64, 24–27 Oct 2026]`.
- **Pending:** Local LLM download/benchmarking on target Apple Silicon (`MacBook Pro M5 Max, 64 GB, arm64`), macOS `pf` Docker-VM egress probing, and full workbench delivery under this reconciled spec `[PENDING MAC EXECUTION]`.

**Responsible AI-Assistance Summary:** Coding and multi-agent review assistants aided drafting, red-teaming, and spikes under student ownership (`Appendix B`). Inside the deployed system, **only `C4` (Patch Proposer) invokes AI**, locally with zero egress.

**Evidence Tags:** `[MEASURED — Pilot, Oct 2026]` | `[MEASURED — Windows 11/amd64, 24–27 Oct 2026]` *(never pooled with Mac)* | `[REPORTED]` *(Appendix A)* | `[ESTIMATED]` *(formula-backed)* | `[TARGET / SPEC]` | `[PENDING MAC EXECUTION]`.

**Rubric Coverage (`project_PROPOSAL_rubric.txt` — 100%):** Problem (10%): §2 | Requirements/Users (10%): §§3–4 | AI Approach (10%): §§5–6 | High-Level Design (15%): §6 | Deployment/Scalability (10%): §7 | Testing (10%): §8 | MLOps/Lifecycle (20%): §9 | Monitoring/Eval (10%): §10 | Privacy/RAI (5%): §11 | Scope/Criteria/Provenance: §§12–13, Appendices A–B.

---

## Section 2 — Problem Definition

### 2.1 The Problem and Who Experiences It
A security-log **parser** turns raw telemetry into typed fields — in Elasticsearch, an ordered **ingest pipeline** (`grok`, `dissect`, `kv`, `date`, `convert`, `rename`, `gsub`, `set`) feeding downstream **detection rules** (e.g., Sigma). When a source alters format — e.g., Cisco ASA/FTD changing `%ASA-` to `%FTD-`, reordering tokens, or shifting delimiters — **log-format drift** often causes **silent mis-parsing**: zero runtime errors, yet critical fields (`source.ip`, `destination.port`, `event.code`, `event.action`) go missing, mistype, or extract wrong values. Maintainers and detection engineers repair parsers; SOC analysts suffer silently missed alerts.

### 2.2 Empirical Significance and Observed Frequency
- **Pilot silent-drift rate:** Replaying new variants through an existing parser found **25 of 180 newly observed events (13.9%)** mis-parsed with **zero pipeline error** `[MEASURED — Pilot, Oct 2026]`.
- **Industry rule breakage:** `SigmaHQ/pySigma-pipeline-windows` PR #12 found **714 of 1,185 process-creation rules (60.3%)** referencing an unpopulated field silently `[REPORTED, 10]`; CardinalOps (2025) found **10% of production SIEM rules broken** by missing fields/parsing errors `[REPORTED, 11]`.
- **Observed upstream cadence:** Mining `elastic/integrations` (6 Aug 2025 – 30 Sep 2026) found **454 candidate repair PRs**, with **326 merged** pipeline+test fixes (~13.8 months ≈ **23.6 PRs/month**, yielding **87 usable benchmark pairs**: 26 dev, 61 test), open a **median of 2.99 days** (IQR: `0.91–5.99` days) `[MEASURED — Pilot, Oct 2026]`.

### 2.3 Current Practice and Gaps in Existing Tools
Maintainers currently reproduce failures, hand-edit pipelines, regenerate fixtures, and re-run tests, leaving four gaps:

| Dimension | Manual Repair | Elastic Tools (`elastic-package`, `maintain-integration`, Streams / Automatic Import) `[REPORTED, 1–2, 12–13]` | Google SecOps `[REPORTED, 3]` | Proposed Local Workbench |
|---|---|---|---|---|
| **Oracle integrity** | Co-editing fixtures hides silent errors | LLM tools generate patterns without freezing approved outputs first | Cloud parser comparison | **Freezes human-approved oracle first** before proposals/scoring |
| **Detection parity** | Rarely checked per event | No per-event Sigma detection gate | Proprietary YARA-L | **Deterministic per-event Sigma gate (`G4`)** banning lost/added alerts |
| **Privacy & locality** | Local, slow, manual | Streams/Automatic Import need Kibana, LLM connectors, Enterprise tier | Cloud SaaS; logs egress | **100% local single-host**, zero egress, open-weight LLM |
| **Approval & rollback** | Informal PR; manual revert | Git PR without hash-bound runtime receipt | Cloud rollback | **Exact-receipt approval (`C8`), single-writer (`C9`), read-back, monotonic restore** |

### 2.4 Consequences of Inaction and Software Engineering Suitability
Silent regressions suppress alerts indefinitely, while ad-hoc edits risk breaking legacy formats or adding unsafe scripts/regexes. Security-log parsers sit on Lecture 02's SDLC→MLOps fault line (L2 p. 15: *"code rarely degrades on its own, but models suffer from data drift"*): deterministic parser code silently degrades under upstream format drift, requiring MLOps closed-loop monitoring (`C1` + oracle-free checks), unseen-data validation (`C2` held-out + post-cutoff split), cryptographic receipts, least-privilege activation, and non-destructive rollback (L2 pp. 15–16; L7 pp. 21–22, 42). This is fundamentally a **software engineering problem**.

> **Problem Statement:** Maintainers lack a local, privacy-preserving parser-repair workflow that freezes expected outputs first, verifies legacy compatibility and per-event detection parity before release, enforces exact-receipt human approval, and guarantees non-destructive rollback — leaving drift and ad-hoc edits free to silently weaken security alerts.

---

## Section 3 — Objectives and Expected Outcomes

### 3.1 Main Objective
Design, build, test, and evaluate a **local-only, human-in-the-loop security-log parser-repair workbench** where a bounded local LLM (`C4`) proposes minimal Elasticsearch pipeline edits, deterministic gates (`C5`, `G1–G6`) prove safety against a frozen oracle, a human approves an exact cryptographic receipt (`C8`), and a single isolated writer (`C9`) runs reversible activations — honestly benchmarking `C4` against frozen deterministic `B1 v1` under pre-registered criteria.

### 3.2 Specific Measurable Semester Objectives
Mapped to the **3-tier scope contract** (§12.1: **Tier 1** mandatory executable core, **Tier 2** Mac M5 Max/full-corpus runs, **Tier 3** deferred/excluded):

| Objective | Measurable Semester Outcome `[TARGET / SPEC]` |
|---|---|
| **O1 · Trustworthy Acceptance** | **0** unsafe controls pass `C5` + `G1–G6`; valid gold passes (Tier 1); ≥ 20 supported cases match `elastic-package 0.126.4` invariant to key order/equivalences (Tier 2). |
| **O2 · Reversible Workflow** | ≥ **1 real Cisco ASA task** completes `scan → localize → propose → gates → C8 → C9 activation → read-back → monotonic restore` (**100% event-ID accounting**) in Tier 1 (live or labeled sandbox; 3 stretch), exercising reject, abstain, timeout, stale/revoked approval, `B1 v1`/manual fallback, and `backup_failed` refusal. |
| **O3 · Honest AI Evaluation** | Verify paired `Evaluator` (`C4` vs. frozen `B1 v1`, 1 job/pair) in Tier 1; run Mac benchmark in Tier 2 reporting audited pass rates, paired gain, calibrated 95% cluster-bootstrap CI, MDE, failure taxonomy, and symmetric verdict. |
| **O4 · Reproducibility & Security** | Clean-checkout repro, conformance tests, tamper (`T7`), out-of-band (`T6`), and restore pass (Tier 1); Mac zero-egress (`T4`), `ADR-025` isolation, and APFS restore run (Tier 2). |
| **O5 · Bounded Operation** | Enforce 1 active job, queue ≤ 10, ≤ 3 `C4` attempts/case, ≤ 900 s job cap, and ≤ 41.7 GiB (44.8 GB) ceiling (Tier 1); measure `TTFT`/`ITL`, cold/warm latency, memory, and swap on M5 Max (Tier 2). |

### 3.3 Expected Final Product (8-Artifact Implementation Package)
1. **Source code repository:** PEP 621 `pyproject.toml` + `src/` Python 3.11 workbench (**23 logical components**: `C1–C9`, `B1 v1`, loopback `Workbench API (FastAPI)`, thin `CLI`, `worker`, `es_access`, `RepairCase builder`, `Evaluator`, `Architecture Linter`, ops/integrity guards), SQLite DDL, 14 Draft 2020-12 schemas, `allowlist-1.0.0`, local Terraform (`infra/terraform/`, `kreuzwerker/docker`) + `compose.yaml` (`python:3.11-slim`), `Makefile` (`make all`), `plotnine` figures, and `ruff`/`pytest` tests (live + labeled sandbox/mock adapters).
2. **Implementation report (8–15 pp. + appendices):** Alignment, architecture, decisions, results, deployment, AI log, limitations.
3. **Updated architecture diagram:** Reflecting implemented components, interfaces, and flows.
4. **Proposal-to-Implementation Traceability Matrix:** Status (`Completed`/`Partially Completed`/`Modified`/`Mocked`/`Deferred`), evidence, justification.
5. **README & setup guide:** Install, configure, run, test, troubleshoot.
6. **Testing & evaluation evidence:** Test/mutation/conformance logs, `validation-artifacts.zip`, 1-command verifier.
7. **Demo video (5–10 min):** End-to-end repair, unsafe rejection, `C8` review, `C9` activation, chaos/tamper alarms, monotonic restore.
8. **Contribution & AI usage declaration:** Signed verification ledger for reviewed code, Sigma rules, and AI tools.

*Software-engineering success (O1, O2, O4, O5) is independent of whether `C4` beats `B1 v1` in O3.*

---

## Section 4 — Target Users, Use Case, and Requirements

### 4.1 Stakeholders and User Needs
- **Parser Maintainer (Primary, Student):** Per-type drift alerts, bounded samples, static diff/gate reports (`C8`), exact-receipt approval, guaranteed non-destructive rollback (`C9`).
- **Detection Engineer / Evaluator & Operator (Secondary, Student):** Event-level Sigma parity (`G4`), transparent no-rule/vacuous separation, reproducible frozen protocols, tamper-evident records, honest paired benchmarking.
- **SOC Analyst (Affected Non-User):** Safe parser updates preserving alerts. **Course Instructor (Build-Time):** Ratifies reserved governance calls (`†`) and evaluates deliverables/defense.

### 4.2 System Usage Context
Operated locally via a **loopback-only FastAPI Control-Plane Service (`Workbench API`, `127.0.0.1:8000`, `Pydantic v2`, `GET /health`, OpenAPI `/docs`, owner-only `0600` bearer token, 12-factor `os.getenv`)** paired with a thin stateless CLI (`cli.py`, calling loopback HTTP or local SQLite fallback) and static escaped `C8` HTML reports (**zero browser-mutating web UI, zero non-loopback ports**). When offline replay (`cli scan`) flags parse errors or silent drift, the maintainer freezes expected outputs in Git (`cli oracle`) and drives review/release. `C4` returns strictly untrusted JSON (`C4RawReply v1`), linted by `C5` and gated on isolated `eval-es` (`C6/C7`) before `C8` approval and `C9` release.

### 4.3 Use-Case Flow Diagram

```mermaid
flowchart LR
    U["Maintainer Thin CLI / FastAPI Control API (127.0.0.1:8000, Z4)"] -->|"1. scan events (I1)"| C1["C1 Monitor and C2 Quarantine (Z3)"]
    C1 -->|"2. freeze expected outputs"| O["Human Freezes Oracle in Git (Z4)"]
    O -->|"3. submit job (I1)"| C3["C3 Localiser and RepairCase Builder (Z3)"]
    C3 -->|"4. bounded RepairCase v1"| C4["C4 Local LLM Proposer (Z2)"]
    C4 -->|"5. raw JSON reply (I2 to I3)"| C5["C5 Deterministic Linter (Z3)"]
    C5 -->|"6. valid candidate copy"| C6["C6/C7 Replay Sandbox and Gates G1-G6 (Z3)"]
    C6 -->|"7. EvidenceReceipt v1"| C8["C8 Escaped HTML Report and Approval (Z4)"]
    C8 -->|"8. Approval v1 (I5)"| C9["C9 Activate, Read-Back and Restore (Z5)"]
    C5 -.->|"reject: sanitized code+path retry up to 3"| C4
    C6 -.->|"fail, abstain, or timeout: keep parser"| KEEP["Approved Parser Retained (Z5)"]
    C9 -.->|"write/read-back fail or alarm"| RESTORE["Monotonic Non-Destructive Restore (Z5)"]
```

### 4.4 Worked Walkthrough: Cisco ASA `%FTD-` Prefix Drift
1. **Detect (`C1`):** New `%FTD-6-302013` logs break `/processors/0` (`grok`, expecting `%ASA-6-302013`), dropping `event.code`, `source.ip`, and `destination.port`; `C1` normalizes `%ASA-`/`%FTD-`, logs `DriftIncident v1`, and mints `case-3333333333333333`.
2. **Quarantine & Oracle (`C2` + Human):** `C2` stores failing lines in read-only `CAS` by `event_id`, reserves ≥ 3 distinct failing lines as **held-out** first, picks ≤ 5 failing/passing shown lines (≥ 2 devices), and the maintainer commits verified outputs in Git (`cli oracle`).
3. **Localize & Seal (`C3` + `RepairCase builder`):** Verbose `eval-es` simulation ranks `/processors/0` first; `RepairCase v1` strips read-only metadata and enforces token budgets **before** charging attempt 1.
4. **Propose & Lint (`C4` → `C5`):** Local `llama-server` (`127.0.0.1:8080`) returns a 1-op `replace` (`%ASA-` → `%(?:ASA|FTD)-`); adapter enriches `PatchProposal v1`, and `C5` checks size, JSON, schema, 10-processor allowlist, pointers, control chars, and ReDoS.
5. **Gates & Release (`C6–C9`):** On `eval-es`, `C6/C7` enforces `G1` (legacy identical), `G2` (held-out exact values/types, `F1 ≥ 0.95`), `G4` (zero lost/added `rsigma 0.23.0` alerts), `G5` (zero errors + clean `_simulate`), and `G6` (no literal copy/wildcard widening), emitting `EvidenceReceipt v1` (9 SHA-256 hashes). `C8` renders escaped HTML (rationale stripped); maintainer signs `Approval v1`; `C9` activates on `sandbox-es`, verifies canonical read-back parity, and triggers monotonic restore on write/read-back failure or `outcome_alarm`.

### 4.5 Requirements Contract

| Category | Acceptance Contract `[TARGET / SPEC]` |
|---|---|
| **Detect & Sample (`FR-1`–`FR-3`)** | Per-message-ID monitoring (even ≤ 1% share); `event_id` quarantine; ≥ 3 held-out first, ≤ 5 failing/passing shown (≥ 2 devices); ≤ 3 suspects via error + value-divergence tracing. |
| **Propose & Gate (`FR-4`–`FR-6`)** | Schema-checked proposal from allowed inputs; deterministic `C5` re-validation; isolated candidate-copy replay on `eval-es` (`G1, G2, G4–G6`). |
| **Approve & Recover (`FR-7`–`FR-11`)** | Exact-receipt (`C8`) + one-time baseline approval; single-writer activation, read-back, monotonic restore (`C9`); 11 states; same-gate `B1 v1`/manual fallbacks; human-only oracle; `revoke`, `ack`, `backup_failed` refusal. |
| **Evaluate & NFRs (`FR-12`, `NFR-1`–`NFR-13`)** | Paired `C4` vs. `B1 v1` benchmark, blind audit, calibrated 95% CI, `elastic-package 0.126.4`; complete **12-NFR profile mapped to `NFR-1`–`NFR-13`** (L8 p. 7): performance (`p95`, `TTFT`/`ITL`), reliability (durable WAL/CAS + receipt ID `EvidenceReceipt v1`), maintainability (`NFR-13`: **`≥ 80%` automated coverage**, `≥ 85%` mutation kill, `ruff`, review) + auditability (who/when/old→new hash chain), security (zero egress, `0600` tokens, zero pickle, least privilege), DR (**`RPO = 1 working day`** with 0 loss on post-activation/restore snapshots; full clean-host **`RTO ≤ 4 h`** via Terraform + APFS restore; **parser restore `≤ 10 min`**), interoperability (OpenAPI `/docs`, Draft 2020-12), `≥ 99%` valid bundle, 1 job, queue ≤ 10, ≤ 3 attempts, ≤ 900 s, ≤ 41.7 GiB (44.8 GB), escaped `C8` HTML, clean-checkout repro. |

---

## Section 5 — Why Use AI?

### 5.1 AI vs. Conventional Software Boundary (SAE L2–L3 Bounded Autonomy & Zero Blackbox)
Capping authority deliberately at **SAE L2–L3 Human-in-the-Loop** (L2 pp. 5–6, never L5), monitoring, sampling, localization, linting, replay, Sigma evaluation, approval, activation, auditing, and rollback remain **100% deterministic software** (`C1–C3, C5–C9`). Only **synthesizing a minimal regex/field-extraction edit** from failing lines is delegated to local AI (`C4`) as an **empirical hypothesis**. Answering *"Blackbox??"* (L2 p. 17): release authority stays 100% transparent via allowlisted JSON diffs and deterministic ES/Sigma proof.

### 5.2 Pilot Empirical Evidence

| Pilot Finding `[MEASURED — Pilot, Oct 2026]` | Engineering Consequence |
|---|---|
| **87 usable pairs** (26 dev, 61 test) from 326 merged PRs | Real benchmark corpus (subject to admissibility and exposure tracking). |
| **`B1 v0` passed 1/10 pre-audit** (Wilson 95% CI: 2–40%); post-hoc search passed **5–6/10** | Naive heuristics fail; frozen deterministic search (`B1 v1`) gives an honest comparator. |
| **Gold passed 7/10** (3 schema-check failures → `CONDITIONAL GO`) | Gate specs (`G3`, `G5`, `C5`) corrected and re-verified (`T5`) before scoring. |
| **6 unsafe candidate classes passed initial gates** | Must-reject adversarial controls and strict deterministic gates are mandatory. |
| **≥ 26/87 fixes (29.9%) disclose AI assistance** | Upstream gold is partly AI-assisted (lower bound); AI-disclosure sensitivity slicing required. |

### 5.3 Model and Local Serving Runtime Selection
The system loads an open-weight local LLM **once at startup** on loopback (`127.0.0.1:8080`) behind `GET /health` liveness checks (L3 pp. 20–21) and enforces a **zero-pickle policy** (L3 p. 19: zero `pickle`/`joblib` in `Z1–Z5`, strictly SHA-256-attested GGUF + Draft 2020-12 JSON). Hosted `TypeSafe AI Jev` `[REPORTED, 7]` was **rejected** (violates zero egress and adds a forbidden second AI judge).

| Layer | Primary Selection | Alternatives & Fallback Ladder | Rationale |
|---|---|---|---|
| **Local LLM (`C4`)** | **`Qwen3.8-27B Q4_K_M` GGUF** (`18.97 GB`, Apache-2.0, `16,384` ctx) `[REPORTED, 4–5]` | **Fallback 1:** `gpt-oss-20b` (`12.11 GB`) `[REPORTED, 15]` (benchmarked in `T2`; replaces 27B if `M1–M5` fails). **Fallback 2:** `B1 v1`, then refusal. | Strong code/regex synthesis within `41.7 GiB` (`44.8 GB`) (`~21–22 GB` resident `[ESTIMATED]`); `gpt-oss-20b` gives a measured smaller backup. |
| **Serving Runtime** | **`llama.cpp v0.6.0 (b11429)`** (`llama-server`, Metal GPU) `[REPORTED, 6, 14]` | **Rejected:** `Ollama` (no local API key), `MLX-LM` (basic checks), `vLLM` (CPU-only on macOS), `b11342` (`CVE-2026-107183`, fixed `b11393`). | `127.0.0.1` bind, owner-only `--api-key-file`, `--no-webui`, `--offline`, no prompt cache, arm64 attestation, GBNF `[PENDING MAC EXECUTION]`. |

### 5.4 Limitations and Conditional Adoption
Hallucinated processors, literal overfitting, truncation, ReDoS, prompt injection, and pre-training recall are bounded by `C5`, `G1–G6`, `C8`, and contamination checks. **`C4` is adopted only if** primary audited gain over `B1 v1` is **≥ +15 pp** (calibrated 95% lower CI **> 0**), `C4` audited pass is **≥ 40%**, and post-cutoff check-set gain is **> 0** (§13.2); else deterministic workflow stays (`ADR-003`).

---

## Section 6 — AI Component and High-Level Production Design

### 6.1 AI Component & Guardrail Design (`C4` → `C5`)
- **Context-Window & Localization:** Because Cisco ASA `2.46.0` is **`127,834 B`** `[MEASURED — Windows 11/amd64]` (`~32k–37k` tokens `[ESTIMATED]`, >2× the `16,384` window), `C4` sees a bounded **`pipeline_excerpt`**: ≤ 3 `C3`-localized suspects (error + **field-value divergence** ranking) plus neighbor tags, capped at `14,336` input tokens (`16,384 − 2,048` output for Qwen; `12,288` + `4,096` for `gpt-oss-20b` `reasoning low` via `model.lock`). Over-budget cases **fail loudly** (`case_too_long`) before charging any attempt (L3 p. 15). Neither `C4` nor `B1 v1` sees held-out data, gold, PR prose, or changelogs.
- **Constrained Output, Zero-Pickle & Independent Verification:** Operationalizing L3's *Boundaries + Proof + `DO NOT` + Fail-Loudly* contract (L3 pp. 10, 15, 19), `RepairCase builder` strips read-only Elastic metadata (`if`, `tag`, `description`, `ignore_failure`, `on_failure`), states the 10-processor allowlist and prohibitions (`script`/`if`/copied literals/abstention), escapes `<`, `>`, `&` across all `<data>` JSON (including ES `hints`), and bans `pickle`/`joblib`. `I2` enforces a GBNF-safe schema (`C4RawReply v1`), enriched into `PatchProposal v1` (`I3`, `c4 | b1_v1 | manual`). Per L3 p. 22 (*"self-review is useful—but it is not independent verification"*), `C4` never grades itself: `C5` independently checks size, JSON, allowlist, `\t`/`\n`/`\r`-safe control chars, multi-op pointers, and ReDoS before `C6/C7` replay and `elastic-package 0.126.4` differential checks (**Architecture v3.1, Appendix B**). Retries receive `search_pass` results and sanitized `(reason_code, sanitized_path)` tuples.

### 6.2 High-Level Production Architecture, 4-Service Isolation & 5 Architectural Boundaries

The **23-component** system is a **Constraint-Driven Modular Monolith (`C1–C3, C5–C8`) + 4-Service Microservice Boundary** (`Workbench Control API :8000`, `llama-server :8080`, `eval-es`, `sandbox-es`) mapped onto Prof. Manzoor's **5 Architectural Boundaries** (L8 pp. 8–10; L9 pp. 5–16): **(1) Client/UX** — thin `cli.py` + static escaped `C8` HTML; **(2) API/Edge** — loopback `Workbench API (FastAPI, 127.0.0.1:8000, Pydantic v2, GET /health, /docs, 0600 bearer)`; **(3) Domain Services** — modular worker (`C1–C3, B1 v1, C5–C7, C8`), isolated `llama-server :8080` (`C4`), sole pipeline writer `C9`; **(4) Data & Events** — SQLite WAL **ACID Write Model + Transactional Outbox**, **CQRS Read Projection** (`C8`/views), CAS, hash-chained JSONL, Git oracle; **(5) Infrastructure** — local Terraform (`kreuzwerker/docker`) + `compose.yaml`, `es_access`, `Architecture Linter (ADR-020)`, `pf`, APFS backups. Per L6 p. 55 (*"start with constraints, not fashionable parallelism"*) and L8 p. 11 (*"start from business constraints"*), this hybrid avoids K8s/cloud overhead for a solo ~23.6 PRs/month offline workbench while statically enforcing boundaries via `Architecture Linter` (`tools/lints.py` / `make check-arch`).

```mermaid
flowchart TB
    subgraph HOST["Single Local Workstation — MacBook Pro M5 Max, 64 GB (Zero Runtime Egress)"]
        subgraph Z1["Zone Z1: Untrusted Data"]
            RAW["Stored Log Events and Vendor Fixtures (Read-Only)"]
        end

        subgraph Z4["Zone Z4: Client/UX and Loopback API/Edge"]
            CLI["Thin Stateless CLI (cli.py)"]
            API["Service 1: Workbench API (FastAPI 127.0.0.1:8000, 0600 Bearer, /health, /docs)"]
            C8["C8 Escaped HTML Report (CQRS Read) and Exact-Receipt Approval"]
        end

        subgraph Z3["Zone Z3: Trusted Modular Monolith and Data/Events"]
            WRK["Worker Daemon (worker.py): C1 Monitor, C2 Sampler, C3 Localiser, RepairCase Builder"]
            B1["B1 v1 Fast-Fail Deterministic Search"]
            C5["C5 Deterministic Linter (allowlist-1.0.0)"]
            C6["C6/C7 Replay Sandbox and Gates G1-G6 (eval-es + rsigma)"]
            ESA["es_access Module (docker exec -i + stdin)"]
            STORE["SQLite WAL (ACID Write + Outbox); Read-Only CAS; Hash-Chained JSONL; Git Oracle"]
            LINT["Architecture Linter (ADR-020) and tag script (Z3 SSH-Signed Tags)"]
        end

        subgraph Z2["Zone Z2: Model Zone (Only AI)"]
            C4["Service 2: C4 Adapter to llama-server (127.0.0.1:8080, 0600 Key, /health, 1 Slot)"]
        end

        subgraph Z5["Zone Z5: Release Authority (Single Pipeline Writer)"]
            C9["C9 Activate, Read-Back Parity and Monotonic Restore (Role l15-c9)"]
        end

        subgraph DOCKER["Local IaC: Terraform (kreuzwerker/docker) + compose.yaml (--network none)"]
            EVAL["Service 3: eval-es (ES 9.5.x, Gates and C3)"]
            SAND["Service 4: sandbox-es (ES 9.5.x, Active Parser and C1 Scan)"]
        end
    end

    RAW -->|"file read"| WRK
    CLI -->|"I1: loopback HTTP or SQLite fallback"| API
    API -->|"I1: SQLite WAL txn"| WRK
    API -->|"I1: approve, reject, revoke"| C8
    API -->|"I1: activate, restore"| C9
    WRK -->|"RepairCase v1"| C4
    WRK -->|"RepairCase v1"| B1
    C4 -->|"I2 to I3: C4RawReply to PatchProposal"| C5
    B1 -->|"I3: PatchProposal v1"| C5
    C5 -->|"valid candidate copy"| C6
    C6 -->|"I4: l15-read / l15-g5-sim"| ESA
    WRK -->|"I4: C3 and reconciliation"| ESA
    ESA -->|"docker exec -i"| EVAL
    ESA -->|"docker exec -i"| SAND
    C6 -->|"I7: EvidenceReceipt v1"| STORE
    STORE -->|"CQRS read"| C8
    C8 -->|"I5: Approval v1"| C9
    C9 -->|"I6: PUT + read-back (l15-c9)"| ESA
    WRK -->|"I7: outbox/chain"| STORE
    LINT -->|"check imports / read gates"| STORE
```

*Trust-boundary controls (23 logical components):* `C4` holds zero file/tool/ES credentials; `C9` is the sole `sandbox-es` writer (`Architecture Linter` AST + `T6`); `Workbench API` binds strictly to `127.0.0.1:8000` (`0600` bearer); `tag script` stays in `Z3`; dev assistants run under an unprivileged macOS user (`ADR-025`, §11).

### 6.3 Intent Engineering, 6-Layer Contract Stack & 5-Axis Acceptance Gates (`G1–G6`)
Operationalizing **Intent Engineering** (L4 pp. 28–32: *"when implementation becomes cheap, ambiguity becomes expensive"*; *"a prompt is not a software specification"*), `docs/specs/` encodes a **6-Layer Executable Contract Stack** (**Architecture v3.1, Appendix B**): **Behavior** (14 Draft 2020-12 schemas, 11-state FSM), **Failure** (30 closed reason codes incl. `outcome_alarm`/`backup_failed`, fail-loudly timeouts/retries), **Performance** (`TTFT`/`ITL`, `p95 ≤ 200 s`, `900 s` cap, `41.7 GiB`), **Security** (`0600` keys, zero egress/pickle, `ADR-020`/`ADR-025`), **Side Effects** (ACID outbox, `C9` single-writer, `G5 _count == 0`), and **AI Quality** (`C5`, `G1–G6`, `≥ 99%` valid bundle). Releases bind `Approval v1` to the 9-hash `EvidenceReceipt v1` + `C8` HTML digest; a one-time **baseline carve-out** (`receipt_sha256: null`) pins the upstream starting digest for restore. Gates map to L4 p. 27's **5-Axis Quality Gates**: **DATA** (`C5`/`G5`), **MODEL** (`G2`/Bundle Gate), **SAFETY** (`G1`/`G6`/must-reject), **SYSTEM** (`T2`), **BUSINESS/OUTCOME** (`G4`):

| Gate | Deterministic Check `[TARGET / SPEC]` | Tier |
|---|---|---|
| **G1 · Old Behaviour** | Legacy outputs bit-for-bit identical; zero old inputs fails closed. | **Tier 1** |
| **G2 · Held-Out Meaning** | Exact values/JSON types; zero added critical fields; `F1 ≥ 0.95` (~10.5% max extra non-critical); ≥ 3 distinct held-out inputs (reserved first by `C2` or frozen seeded variants), else `failed (inconclusive)`. | **Tier 1** |
| **G3 · Schema Consistency** | Optional OCSF 1.9.0 class 4001 projection parity between candidate and gold. | **Tier 3 (N/A)** |
| **G4 · Detection Decisions** | Event-level `rsigma 0.23.0` alert parity; any lost/added alert or error fails (`No rule → N/A`; `no hits → True (vacuous)`). `15–20+` student-reviewed SigmaHQ ASA/FTD rules. | **Tier 1** |
| **G5 · Pipeline & Fields** | Zero pipeline/undeclared/wrong-type field errors + `_ingest/<index>/_simulate` on `eval-es` asserting `destination _count == 0` (amendable pre-Stage A only if Mac ES 9.5.5 rejects it). | **Tier 1** |
| **G6 · Overfitting** | Static check banning copied shown literals and broadened critical wildcards (never reads gold); hard fails reject, flags require `C8` audit. | **Tier 1** |

*Acceptance:* `G1, G2, G5, G6 = True` and `G4 = True or N/A` (`G3 = N/A`).

### 6.4 Bounded Execution, CQRS/Outbox Consistency, and Rollback-as-Safety
- **11-State ACID Write Model + Outbox + CQRS:** SQLite WAL + 23 triggers enforce `queued → running → awaiting_review → approved → activated` plus terminals `gates_failed`, `abstained`, `rejected`, `failed`, `activation_failed`, and **`superseded`** (zero zombies), paired with a **Transactional Outbox** (`record_outbox`) for crash-safe JSONL flushing and a **CQRS Read Projection** (`C8` HTML/views, L8 pp. 34–35).
- **4 Resilience Pillars & Fast-Fail `B1 v1`:** Per L8 p. 25: **timeouts** (`≤ 900 s` cap), idempotent **retries** (`≤ 3` `C4` attempts charged *after* budget check; ≤ 1 infra re-run for `interrupted`, `dependency_error`, or throttling `< 75%` `T2` tok/s), **circuit breakers** (`refuse_run` / HTTP `503`), and **bulkheads** (1 job, queue ≤ 10, 1 LLM slot). Fixing the slowest-stage bottleneck (`~874 s` verbose ES replays `[ESTIMATED]`, L5 p. 44), `B1 v1` filters `C5` + `G6` + 5 shown lines first, uses non-verbose `_simulate`, and caches legacy outputs (`< 60 s` `[TARGET / SPEC]`).
- **Round-Trip Parity & Monotonic Compensating Action (Rollback-as-Safety):** Treating rollback as *"a designed safety mechanism"* (L4 p. 22) and a forward-only **compensating action** (L8 p. 34; Lab 10 Slides 36–37 `git revert` parallel), `C9` enforces **round-trip parity** (L3 p. 19: canonical `PUT → read-back` SHA-256). Write/read-back errors reinstall prior digest; `unapproved_write`, `outcome_alarm`, `approval_revoked`, or `backup_failed` raises `refuse_run` until `restore` + `ack`. An **`outcome_alarm` restore auto-revokes the faulty parser (`RevocationRecord v1`) and permanently excludes tainted digests**, guaranteeing monotonic rollback (`P2 → P1 → P0`) with zero ping-pong or deletion.

---

## Section 7 — Deployment and Scalability Strategy

### 7.1 Declarative Local IaC (Terraform + Docker Compose), Loopback Services & Persistence
- **Declarative Local IaC (`infra/terraform/` + `compose.yaml`):** Addressing L4 p. 6, L9 pp. 11–15, and Implementation Rubric §2.6 with **zero cloud egress**, **Terraform** (`init/plan/apply/destroy`) via the local **`kreuzwerker/docker`** provider declaratively provisions `eval-es` and `sandbox-es` (and optional Tier-1 `mock-llm`) on localhost with pinned ES 9.5.x digests, `--network none`, `--memory 3g` (`1536 MiB` heap each, `8 GiB` VM limit), zero published ports, identical index templates, and `tmpfs` per-role credentials. Companion **`compose.yaml`** (`FROM python:3.11-slim`, `--no-cache-dir` layer-cached `requirements.txt`, 12-factor `os.getenv` service URLs switching between local venv and Compose DNS, uniform `GET /health`) drives single-command dev and fault-injection drills.
- **Host Processes & Embedded Persistence:** One **MacBook Pro M5 Max (64 GB, `arm64`, macOS)** `[PENDING MAC EXECUTION]` runs `worker.py` (`caffeinate`), loopback `Workbench API` (`FastAPI`/`uvicorn`, `127.0.0.1:8000`, `0600` bearer, `/health`, `/docs`), thin `cli.py`, and native `llama-server` (`127.0.0.1:8080`, `0600` API key, `/health`, 1 slot, `--offline`). `es_access` reaches ES strictly via `docker exec -i`. Embedded SQLite 3 (WAL + outbox), read-only CAS, hash-chained JSONL, and Git avoid DB-server sprawl (**Architecture v3.1, §5 & Appendix B**); re-replay outputs (`ADR-017`) persist across container restarts.

### 7.2 Environments, Zero Egress, Disaster Recovery & Governance

| Environment | Isolation & Purpose `[TARGET / SPEC]` |
|---|---|
| **Development** | Separate paths; mock `C4` / `compose.yaml` first, then pinned local model on 26 dev pairs, `T2`, unit/mutation/AST tests. |
| **Testing** | Terraform-provisioned `eval-es`, frozen oracle, must-reject suite, throwaway `elastic-package 0.126.4` container (while `sandbox-es` stops inside `8 GiB` VM), bundle gate. |
| **Prototype Production** | Authenticated `sandbox-es` (replay only, zero live feeds), single maintainer, signed tags, start-up reconciliation, encrypted APFS SSD backups. |

- **Zero Egress, DR (`RTO`/`RPO`) & Guardrails:** Layered `--network none`, `127.0.0.1`-only binding (`:8000`/`:8080`), macOS `pf`, and network disconnect enforce zero egress; **T4** runs early with a **positive control probe** inside Docker VM and host Python (`ADR-032` fallback if bypassed). DR targets **`RPO = 1 working day`** (0 loss on immediate post-activation/restore snapshots), full clean-host **`RTO ≤ 4 h`** via `terraform apply` + APFS restore, and **parser restore `≤ 10 min`** (L8 p. 7). Single-job serialization, queue ≤ 10, and 5 s memory watchdog prevent thrashing. **Cloud workers, browser-mutating web UIs, public/non-loopback APIs, multi-host HA, and autoscaling stay excluded** (`ADR-018`).

### 7.3 Inference-Lens Feasibility, Scaling Defense & Operating Cost
Directly answering *"Do you need scaling in your project??"* (L5 p. 5; L6 p. 55) via the **Inference Lens (`Weights + KV cache + linear state + batching [-np 1] + TTFT/ITL`, L5 pp. 4–5, 13; L6 pp. 4, 55)**:
- **Capacity (*"Does it fit?"*) `[ESTIMATED — pending T2]`:** Ceiling `≤ 41.7 GiB` (`44.8 GB = 70% × 64 GB`). `Q4_K_M` (`INT4`) compresses `Qwen3.8-27B` from `~54 GB` BF16 to `18.97 GB` weights (`~21–22 GB` resident w/ `1.07 GB` KV + `0.15 GB` state + buffers) + Docker VM (`8.6 GB`), leaving `~14.2–15.2 GB` for macOS/Python with zero `PCIe` copy or multi-GPU collectives (2 copies `~50.6–52.6 GB` overflow, proving `-np 1` is constraint-optimal).
- **Bandwidth (*"How fast?"*), `TTFT`/`ITL` & Compute `[ESTIMATED — pending T2]`:** At 70–80% of M5 Max's `614 GB/s` over `20.19 GB/tok` (`~21–24 tok/s` decode; `30.4 tok/s` ceiling), estimated **`TTFT` ≈ `~17–18 s`** (`~13.5k`-tok prefill) and **`ITL` ≈ `~42–48 ms/tok`**, giving **`~27–41 s`** for typical `250–500`-tok patches and **`~84–115 s`** for worst-case `2,048`-tok replies (within NFR-1 `p95 ≤ 200 s` and `min(240 s, 1.5 × T2 p95)`). One `C4` + one `B1 v1` job across 61 test pairs caps compute at **`≤ 30.5` machine-hours** (`122 × 15 min`; `≤ 61 h` with 1 re-run each). *Tier-3 Scale-Out Path (unbuilt):* DP `vLLM` replicas, intra-node TP over `NVLink` (70B+ BF16), K8s Startup/Readiness/Liveness probes & isolated GPU/batch pools (L5 pp. 18–25; L8 pp. 37–40).
- **Hardware, Disk & Licences:** Existing M5 Max + APFS SSD (`USD 0` cloud/licence spend; Apache-2.0, Elastic License 2.0). Disk: **`~38 GB`** (`Qwen3.8-27B` + escrow; **`~50 GB`** during `T2` with `gpt-oss-20b`), **`~2.6 GB`** ES image, **`≥ 20 GB`** free `var/` (`≥ 75 GB` total during `T2`).

---

## Section 8 — Testing Strategy

Because ordinary unit tests missed 6 unsafe candidate classes in the pilot `[MEASURED — Pilot, Oct 2026]`, verification spans unit/coverage/mutation, contract/chaos, adversarial, differential, supply-chain, and human-canary drills (framed in L8 p. 36's Threat → Control → Test discipline):

| Level | Coverage & Measurable Acceptance Criterion `[TARGET / SPEC]` |
|---|---|
| **Unit, Coverage & Mutation** | **Core modules** (`C1–C3`, `C5`, `C6/C7`, `C8`, `C9`, `Workbench API`, `RepairCase builder`, `es_access`, SQLite WAL/outbox, hash chain, `Architecture Linter` `ADR-020`): `ruff check .` + `pytest -q` **100% Core pass**, **`≥ 80%` automated line/branch coverage** (L8 p. 7), and **≥ 85% decision-path AST mutants killed** (equivalents documented). |
| **Integration & Fault Injection ("Break the System")** | FastAPI `TestClient` (`GET /health`, `401/403` bad/missing `0600` bearer token, `422` Pydantic errors, `503` downstream timeout); CLI/API ↔ SQLite WAL (queue overflow, lock contention, `claim_activation` race); `es_access` (`403` least-privilege, G5 `_count == 0`); `llama-server` (API key, bounded read, 8 malformed classes, GBNF). **Lecture 9 "Break the System" chaos drill (L9 p. 16):** `docker compose stop eval-es` and stop `llama-server`, inspecting `docker compose ps`/`logs` to prove fail-closed `503`, clean `B1 v1` fallback, and zero partial writes. |
| **System (E2E)** | ≥ 1 real Cisco ASA lifecycle activates, reads back (`PUT → read-back` parity, L3 p. 19), and restores monotonically (**100% event-ID conservation**); exercises `rejected`, `abstained`, `c4_timeout`, `receipt_stale`, `approval_revoked`, `superseded`, `B1 v1`/manual fallback, `backup_failed` refusal, and crash outbox recovery. |
| **AI & Adversarial** | **0** unsafe controls pass across 6 pilot classes, per-gate planted failures, and **20–30 prompt-injection cases** (`</data>` breakouts in logs/`hints`): **0 hijacks** and **0 leaked markers**. Rejects empty, invalid-encoding, oversized, unsafe control/bidi chars (exempting `\t`/`\n`/`\r`), multi-op index shifts, and multi-class ReDoS probes. |
| **Oracle & Differential** | Student-reviewed `15–20+` SigmaHQ ASA/FTD rules: **100% gold passes**, **20+ lost/added-alert controls rejected** by `G4`. **≥ 20 supported cases** agree with `elastic-package 0.126.4` invariant to key order and equivalent substitutions (Tier 2). |
| **Performance (`T2` / `T1-Mac`)** | Target Mac (Tier 2): ≥ 30 real-sized `C4` prompts under L6 p. 58's **5-Step Empirical Profiling Workflow** (baseline → trace → slowest stage → single-variable change → re-profile), logging **`TTFT`**, **`ITL`**, cold/warm p50/p95/max latency, tok/s, peak RSS + Metal wired + Docker VM + total host memory (≤ 41.7 GiB, 0 swap growth, ≥ 2 GiB free, ≥ 30 min sustained); non-verbose `_simulate` + G5 verified against `M2b ≤ 180 s` and `B1 v1` budget. |
| **Security, SBOM, Canary & Repro** | **CI Supply Chain (L8 p. 38):** `pip-audit` dependency scan + CycloneDX **SBOM** + zero-pickle check. **T4 (Tier 2):** `0` outbound packets + Docker-VM positive probe. **ADR-025 (Tier 2):** `EACCES` isolation test. **T6/T7 (Tier 1):** 100% out-of-band & tamper detection (honoring `DeletionRecord v1`). **T11 (Tier 2, *"Gorillas in Our Midst"*, L2 p. 30):** `≥ 10` planted bad candidates among `≥ 20` correct (`≥ 8/10` caught, `≤ 1/20` falsely rejected; Wilson 95% CI). Clean-checkout, Terraform, and APFS restore drills pass. |

---

## Section 9 — MLOps and Lifecycle Management

Because behavior changes whenever code, prompts, schemas, allowlists, runtimes, decoding flags, oracle rules, or weights change, MLOps separates **three independent release lanes** with strict versioning, gates, tracking, and rollback.

### 9.1 Three-Lane Release Lifecycle

```mermaid
flowchart LR
    subgraph L1["Lane 1: Code Release (DevOps)"]
        C_DEV["Git Commit (Signed Trusted Code)"] --> C_GATE["Code Gate: Unit + Mutation + AST Rules + Mock C4 + Differential"]
        C_GATE -->|"pass"| C_TAG["Code Git Tag (Clean Tree)"]
    end

    subgraph L2["Lane 2: C4 Repairer Bundle (MLOps)"]
        B_PIN["Pinned Bundle: model.lock, llama-server, Prompt, C4RawReply Schema, Allowlist, RepairCase Builder"] --> B_GATE["Bundle Gate: >=99/100 Valid Screen + Injection Suite + 3x26 Determinism Check"]
        B_GATE -->|"pass + human approval"| B_TAG["Bundle Git Tag (Stage B Freeze)"]
    end

    subgraph L3["Lane 3: Parser Activation (Production Sandbox)"]
        P_CAND["Candidate Parser (C4, B1 v1, or Manual)"] --> P_GATE["C5 Linter + Gates G1-G6 on eval-es"]
        P_GATE -->|"EvidenceReceipt v1"| P_APP["C8 Human Exact-Receipt Approval"]
        P_APP -->|"Approval v1"| P_ACT["C9 Activate + Read-Back on sandbox-es"]
    end

    C_TAG --> B_PIN
    B_TAG --> P_CAND
    P_ACT --> MON["Monitoring: Health, Silent Drift, Behaviour, Outcome, Egress"]
    MON -.->|"code/bundle regression"| RB_B["Re-pin Prior Tag (Stales Pending Receipts)"]
    MON -.->|"outcome_alarm / unapproved_write"| RB_P["C9 Monotonic Non-Destructive Restore"]
```

### 9.2 Packaging, Versioning, Local IaC & Clean-Checkout Reproducibility

| Artifact Class | Versioning & Immutability `[TARGET / SPEC]` |
|---|---|
| **Code, Packaging & Git Flow** | PEP 621 `pyproject.toml` (`src/parser_repair/`), `ruff`, `pytest`, `pip-audit` + **CycloneDX SBOM** (L8 p. 38), `Makefile` (`make all`, `make check-arch`), day-one `.gitignore`, **GitHub Flow + Conventional Commits** (`feat:`, `fix:`, `test:`, `exp:`; forward-only `git revert` mirroring `C9`, L1 pp. 17–18, 95–97; Lab 10 Slides 29–37, 76); scored runs refuse dirty trees (`git rev-parse`). |
| **Prompts & Contracts** | SHA-256 of prompts, 14 schemas, `allowlist-1.0.0`, and `RepairCase builder` bound into `bundle_sha256`. |
| **Data, Splits & Oracle** | Git manifests of upstream revisions (`89393d09` + Oct–Nov 2026 refresh), splits, exposure tags, seeded variants, approved outputs, field defs, and reviewed Sigma rules (`oracle_sha256`). |
| **Model & Runtime** | `model.lock` pins repo, rev, GGUF SHA-256, size, quant, `llama.cpp` SHA-256 + attestation, decoding profile; escrow re-hashed at start-up. |
| **Local IaC & Environment** | Local **Terraform (`infra/terraform/`, `kreuzwerker/docker`) + `compose.yaml` (`python:3.11-slim`, `os.getenv`)** + dated `env.lock` (OS, Docker, multi-arch ES digests, Python `3.11.17`, hash-pinned `PyYAML 6.0.2`, `rsigma 0.23.0`, `elastic-package 0.126.4`); `ReleaseManifest v1` + signed tag per activation. |

A clean-checkout runbook verifies locks, installs the hash-pinned venv, runs `terraform apply` (or `compose.yaml`), launches `llama-server` and loopback `Workbench API`, passes `start-up check`, runs `make all` (regenerating **`plotnine` vector PDF figures** & **`pandas` tables** from `runs.csv` — zero hand-typed stats, `geom_pointrange` CIs, colour-blind-safe palette, L1 pp. 112–128), runs `verify_submission.py`, and verifies APFS restore. Windows logs (`VA-1`, `VA-2`, `T12`) never mix with Mac arm64 runs.

### 9.3 Canonical Bundle Gate, Updates & MLOps Parity Without Cloud Bloat
- **Canonical Bundle Gate (`NFR-11: ≥ 99%`):** Replacing Proposal v1's `0/78` temp-0 trap (`23%–54%` false-fail), the gate separates validity from determinism:
  1. **Schema-Validity Screen:** Run pinned `C4` once across **≥ 100 distinct prompts** (26 dev + ≥ 74 non-test synthetic/perturbed ASA cases), requiring **`≥ 99%` valid (`≥ 99/100`, `≤ 1` invalid; Clopper-Pearson 95% lower bound = `95.34%` one-sided / `94.55%` two-sided)**, 0 unsafe passes, 0 unexplained dev regressions, infra timeouts tracked apart.
  2. **Determinism Check:** Repeat 26 dev cases 3× (`temp = 0, seed = 42`) descriptively logging Metal nondeterminism.
- **Updates & Local MLOps Parity:** Model/runtime swaps re-run contract tests, licence checks, `T2`, bundle gate, and dated locks/tags; oracle edits bump `oracle_sha256` and mark pending receipts `superseded (receipt_stale)`. Diagnosis checks pins → unpinned env → drift. Hash-chained `RunRecord v1` entries (`TTFT`/`ITL`, per-phase timings, hashes, outcomes) feed `runs.csv` and SQLite; **MLflow, Airflow, and Kubernetes stay excluded** (`ADR-028`) while matching L4's Tracking/Registry/Control-vs-Data-Plane primitives locally (`RunRecord`/SQLite, `model.lock`/CAS, `Workbench API`+`worker` vs. `llama-server`/`eval-es`, L4 pp. 8–18).

### 9.4 Frozen-Protocol Evaluation Design (5-Question Audit & Estimation-First)
Answering Prof. Manzoor's **5-Question Evaluation Audit** (L4 p. 31 — *"The Model Is 94% Accurate"*):
1. **Dataset & Exposure:** 87 pilot pairs (26 dev, 61 test; 50 touched/read, 11 unexposed — **frozen-protocol**, never "sealed") plus Oct–Nov 2026 `elastic/integrations` PRs adding uncontaminated post-cutoff pairs (`target > 25` clean check-set pairs, since only `≤ 2` of 19 original post-`2026-08-14T15:00:39Z` pairs are unambiguous and unexposed `[MEASURED — Pilot, Oct 2026]`).
2. **Temporal & Package-Cluster Split:** Zero leakage; temporal post-cutoff check set and package-clustered resampling.
3. **Metrics Beyond Accuracy:** Paired gain (`C4 − B1 v1`, 1 job each, blind audit; optional 15–20 pair peer $\kappa$), `F1 ≥ 0.95`, Sigma parity, calibrated 95% cluster-bootstrap CI (`10,000` replicates, one-sided error ≤ 2.5%), MDE (80% power), sensitivity slices, dev ablation, failure taxonomy, and 3-axis Pareto frontier.
4. **Reproducibility & Production Readiness:** Dirty-tree refusal, `make all` (`plotnine` figures & tables from `runs.csv`), live `TTFT`/`ITL`/tail latency, drift alarms, and monotonic rollback.

---

## Section 10 — Monitoring and Evaluation

Production is local `sandbox-es` replay. Countering Lecture 04's ***"99.99% Uptime Trap"*** (L4 pp. 21, 24 — *"99.99% uptime, F1 falls 0.93 → 0.71: is it healthy?"*), monitoring spans all **4 Production Observability Layers**, decoupling worker/API `GET /health` liveness from silent drift and alert parity:

| Layer | Metrics Collected | Threshold / Target `[TARGET / SPEC]` | Action |
|---|---|---|---|
| **System: Latency & Load** | **`TTFT`** (`~17–18 s` est.), **`ITL`** (`~42–48 ms/tok` est.), `C2–C9` phases, p50/p95/max (tail-load, L7 p. 19; cold/warm), queue depth | 1 active job; queue ≤ 10; `C4` `p95 ≤ 200 s`; `M2b ≤ 180 s`; job `≤ 900 s`; 0 drops | `c4_timeout`, `job_budget`, or `queue_full`; keep parser |
| **System: Resources & Health** | Peak RSS, Metal wired, Docker VM, swap delta, `GET /health`, start-up checks, infra errors | Peak `≤ 41.7 GiB (44.8 GB)` (5 s poll); `0` swap growth; `≥ 20 GB` free `var/`; start-up 100% | Watchdog kills job (`memory_ceiling`); `dependency_error`/HTTP `503`; mismatch → `refuse_run` |
| **Data: Parse & Silent Drift** | Per-type parse errors, missing criticals, bad timestamps, ignored failures, new/missing types; **Oracle-free checks** (types, IP/port, fill rate) | Any parse error / missing critical (even ≤ 1% share); any type/IP/port violation; on `≥ 20` events, fill drop `≥ 5 pp`; 100% event IDs | Open `DriftIncident v1` (`C1`); anomaly triggers offline oracle replay |
| **Model / AI Quality** | Audited pass, invalid reply, abstention, C5 rejects, audit-rejected passes, dev regressions, hash mismatches | **`≥ 99%` valid (`≥ 99/100`, `≤ 1` invalid)**; `0` unsafe passes; `0` unexplained dev regressions | Block bundle tag; add audit-rejected pass to must-reject; §9.3 diagnosis |
| **Business / Outcome & Rollback** | Sigma parity (`G4`), live digest (`T6`), chain/CAS (`T7`), egress (`T4`), APFS backup manifest | `0` lost/added alerts; `0` unapproved writes; `0` chain/CAS breaks (honoring `DeletionRecord v1`); `0` outbound packets; `100%` backup verify | **Rollback-as-Safety (L4 p. 22):** `unapproved_write`/`outcome_alarm`/`approval_revoked`/`backup_failed` → `refuse_run` + monotonic `restore` |
| **Human Effort** | Gate passes, approvals, decision median/range, self-timed oracle writing | Descriptive only (elapsed time ≠ effort) | Logged for Pareto analysis |

*Three required demos:* (1) healthy worker + must-reject candidate → `gates_failed`, zero activation; (2) rare message type (`≤ 1%`) failing raises `C1` alert despite normal averages; (3) **Lecture 9 "Break the System"** (`docker compose stop eval-es` / stop `llama-server`) proves fail-closed `503`, `B1 v1` fallback, zero partial writes.

---

## Section 11 — Privacy and Responsible AI

### 11.1 Binding Project Constraints (Verbatim)
> *"No real customer data. No malware execution outside an isolated sandbox."*  
> *"Bounded authority: AI recommends and humans decide. No autonomous containment, deletion, or other destructive action."*  
> *"Responsible: no offensive capability (malware or exploit generation), and no surveillance of individuals beyond legitimate security telemetry."*

### 11.2 Privacy, Data Protection, and Assistant Isolation
- **Legal & Data Scope:** Only public fixtures (`elastic/integrations`, Elastic License 2.0) and synthetic events enter; **zero real customer data** under **UAE PDPL (Federal Decree-Law No. 45 of 2021)** `[REPORTED, 16]`. Fixture IPs/hostnames stay local and out of traces (hashes/codes only).
- **Development Isolation (`ADR-025`):** Hosted assistants require confirmed zero-retention/no-training settings, instructor triage sign-off, and **OS separation** (unprivileged macOS user with zero Docker/`var/`/SSH access; test split on unmounted encrypted APFS volume).
- **Tombstone-Safe Deletion:** Raw samples, diffs, logs, model text, and `C8` reports are deleted **30 days post-assessment** (per institutional policy), appending a signed `DeletionRecord v1` tombstone so chain and `Approval v1` checks stay valid.

### 11.3 Responsible AI Controls (Human Blind-Spot Defense)
Applying ***"Gorillas in Our Midst"*** (L2 p. 30; `[REPORTED, 17]`), `C8` **strips all persuasive `C4` rationales**, forcing review strictly on deterministic diffs and `G1–G6` evidence, while **`T11` canaries** (`≥ 10` planted bad among `≥ 20` correct) guard against automation bias. AI outputs, commits, and partly AI-assisted gold (`≥ 29.9%`) are transparently labeled; results slice uneven quality without scoring individuals. Exact-receipt binding, **SAE L2–L3 bounded authority** (L2 pp. 5–6), zero-pickle/zero-blackbox checks (L2 p. 17; L3 p. 19), blind auditing, and optional peer calibration prevent autonomous release, destructive action, offensive generation, or surveillance.

---

## Section 12 — Project Scope, Feasibility, and Limitations

### 12.1 Canonical 3-Tier Scope Contract (Synced with Architecture v3.1 & Implementation Deliverable)

| Scope Tier | Exact Deliverables & Transparency Standard |
|---|---|
| **Tier 1 — Mandatory Executable Core (Delivered & Live-Verified)** | **23 logical components** (`pyproject.toml` `src/`): `C1–C9`, fast-fail `B1 v1`, **`Workbench API (FastAPI, 127.0.0.1:8000, Pydantic v2, /health, /docs, 0600 bearer)`**, thin `CLI`, `worker`, `RepairCase builder`, `es_access`, `start-up`/`reconciliation` checks, `Evaluator`, `Architecture Linter (ADR-020)`; SQLite WAL ACID write model + outbox; 14 Draft 2020-12 schemas + `allowlist-1.0.0`; `G1, G2, G4 (reviewed SigmaHQ ASA), G5, G6`; static escaped `C8` HTML (CQRS read); exact-receipt + baseline approval; **`revoke`, `ack`, `backup_failed` refusal, monotonic `restore`**; `cli export-evidence`; **local Terraform (`infra/terraform/`, `kreuzwerker/docker`) + `compose.yaml` (`python:3.11-slim`, `os.getenv`)**; `ruff`/`pytest` (`≥ 80%` cov)/`≥ 85%` mutation/`pip-audit`+SBOM/**Lecture 9 "Break the System" chaos suite**; `plotnine` `make all`; ≥ 1 Cisco ASA activate → read-back → restore lifecycle; README, Report, Traceability Matrix, 5–10 min demo (live ES/LLM + explicitly labeled sandbox/mock adapters). |
| **Tier 2 — Target-Host Hardware & Full Evaluation (`MacBook Pro M5 Max arm64`, Tagged `[PENDING MAC EXECUTION]` / `[MOCKED]` Otherwise)** | Live `T2` (`Qwen3.8-27B` vs. `gpt-oss-20b`, L6 5-step profiling + `TTFT`/`ITL`), `T1-Mac`/`T3-Mac`/`T4` (`pf` + Docker-VM probe), `elastic-package 0.126.4` (`≥ 20`), `ADR-025 EACCES`, APFS restore (`RTO ≤ 4 h`; parser restore `≤ 10 min`), `T11` canary (`≥ 10/20`), full 61+ pair benchmark (incl. Oct–Nov 2026 PRs). |
| **Tier 3 — Explicitly Deferred / Excluded** | **Deferred post-CM6:** `G3` (OCSF 1.9.0, `N/A`), 2nd/3rd ASA & 1 non-ASA stretch activations, live-feed novelty monitor, multi-key signing, deterministic auto-restore. **Excluded:** live feeds, staged rollout, training/RAG/tools, browser-mutating web UI or public/non-loopback APIs, MLflow/Airflow/K8s (Tier-3 scale-out roadmap only), cloud workers, HA/autoscaling, hosted models. |

### 12.2 Feasibility, Limitations, and Transferability
- **Feasibility:** Proposal v1's 339–659 h estimate was infeasible for a solo build (`ADR-023`). Tier 1 strips unjustified infrastructure while retaining every release-safety control (`revoke`, `ack`, `backup_failed`, monotonic restore). On Mac (Tier 2), `T2` runs first (falling back to `gpt-oss-20b` or `ADR-003` deterministic-only if 27B fails `M1–M5`).
- **Limitations:** Mined PRs do not cover all enterprise drift; `Qwen3.8-27B` fit/speed await `T2`; finite gates cannot prove universal safety; solo auditing is non-independent; pre-cutoff pairs cannot exclude recall. **Transferability:** Extends to other Elastic integrations (Palo Alto, Fortinet, Zeek, Linux audit) once domain Sigma rules and message-ID extractors are supplied.

---

## Section 13 — Success Criteria, Pre-Registered Verdict, and Readiness Sign-Off

### 13.1 Software Engineering Success Criteria (Mapped to Implementation Rubric)
Assessed independently of whether `C4` beats `B1 v1`:

| Criterion | Required Measurable Evidence `[TARGET / SPEC]` | Implementation Rubric |
|---|---|---|
| **Aligned Tier-1 System** | All 23 Tier-1 components integrated across 4 local services & 5 boundaries; ≥ 1 real Cisco ASA activate → read-back → monotonic restore (100% event IDs); failure/fallback/refusal branches verified; transparent Traceability Matrix (Tier-1 live vs. Tier-2 pending/mocked). | Alignment (15), Completeness (20), Integration (10) |
| **Clean, Tested Code** | `pyproject.toml` `src/`, `ruff` clean, zero hardcoded secrets, hash-pinned deps + `pip-audit`/SBOM, GitHub Flow + Conventional Commits; `pytest` 100% Core pass, **`≥ 80%` coverage**, `≥ 85%` mutants killed, 0 unsafe controls, Lecture 9 "Break the System" chaos pass. | Code Quality (20), Testing (15) |
| **Security, Local IaC & Defense** | Terraform (`kreuzwerker/docker`) + `compose.yaml`, `T6`/`T7` + crash outbox recovery (Tier 1); Mac `T4`, `ADR-025 EACCES`, `elastic-package ≥ 20`, APFS restore (`RPO = 1 working day`, `RTO ≤ 4 h`, parser restore `≤ 10 min`) (Tier 2); README, `make all` (`plotnine`), `validation-artifacts.zip`, `verify_submission.py`, 5–10 min demo, M6 defense. | Repro & Docs (10), Demo & Defense (10) |
| **Honest Evaluation** | Frozen hashed protocol/bundles before scored runs; 5-Question Audit reported verbatim (exclusions, exposure slices, CIs, MDE, ablation, failure buckets). | Testing & Eval (15) |

### 13.2 Pre-Registered AI Adoption Verdict (Symmetric Rule)
**Prerequisites (any unmet prerequisite yields `Inconclusive`):** (1) ≥ 30 primary pairs remain after exclusions with complete audits; (2) gold passes human audit on every primary pair before outcomes open; (3) 100% of must-reject controls rejected; (4) `B1 v1` passes every eligible non-design development fix prospectively rated within 2 allowed edits; (5) remaining competence set nonempty.

| Verdict | Pre-Registered Symmetric Rule `[TARGET / SPEC]` | Required Action & Reporting |
|---|---|---|
| **Positive** | Primary paired gain (`C4 − B1 v1`) **≥ +15 pp**, calibrated 95% lower CI **> 0**, `C4` audited gate-pass **≥ 40%**, AND post-cutoff check-set gain point estimate **> 0**. | Adopt `C4`; report primary + check-set gains, calibrated 95% CIs, MDE, sensitivities, and failure taxonomy. |
| **Negative** | `C4` audited gate-pass **calibrated 95% upper CI < 40%**, OR paired gain **calibrated 95% upper CI < +15 pp**. | Retain deterministic `B1 v1` + manual workflow (`ADR-003`); report observed rates, 95% CIs, and failure taxonomy. |
| **Inconclusive** | All remaining cases (unmet prerequisites, CIs straddling thresholds, empty check set, or non-positive check-set veto when primary clauses pass). | Do not re-run or tune on test split; report estimation-first CIs, every clause verbatim, and diagnostic breakdown. |

*Statistical fix rationale:* Testing Negative via a raw point estimate (`< 40%`) in Proposal v1 caused a **51.39% false-Negative rate** ($\Pr(k \le 24 \mid n=61, p=0.40) = 0.5139$) at the exact target effect; symmetric 95% upper CI bounds eliminate that cliff while preserving one-sided Type-I error `≤ 2.5%`.

### 13.3 Readiness & Instructor Sign-Off Tracker

| Item | Owner | Status | Gate |
|---|---|---|---|
| **5 Instructor-Reserved Calls (`†`):** `ADR-023` (Tier 1/2/3 scope & ≥ 1 ASA lifecycle), `ADR-003` (no field-mapping pivot), `ADR-018` (single-host local only), script-only fixture triage, AI-provenance trailer coverage | Instructor & Student | 1-page Decision Memo ready (Architecture Appendix F.2) | Pre-Stage A / Implementation |
| **Student Sign-Offs:** `AI_REVIEW_RECORD`, `ADR-000a`, `pilot_report.md`, `15–20+` SigmaHQ ASA rules, Elastic License 2.0 subfolder check, institutional retention rule, LLM provider zero-retention confirmation | Student | Pending student signature | Pre-Stage A |
| **Tier-2 Mac Hardware Checks:** `sw_vers`/`sysctl`, `T2` (`Qwen3.8-27B` vs. `gpt-oss-20b`), `T1-Mac`, `T3-Mac`, `T4` (`pf` + Docker-VM probe), `T5`, `elastic-package 0.126.4`, `ADR-025` `EACCES`, `T11` canary | Student (on M5 Max) | `[PENDING MAC EXECUTION]` | Tier-2 Verification |

---

## Appendix A — References

1. Elastic. *Pipeline testing.* `https://www.elastic.co/docs/extend/integrations/pipeline-testing`
2. Elastic. *Maintain-integration agent skill.* `https://raw.githubusercontent.com/elastic/integration-skills/main/skills/maintain-integration/SKILL.md`
3. Google Cloud. *Manage parser updates, Google Security Operations.* `https://docs.cloud.google.com/chronicle/docs/event-processing/manage-parser-updates`
4. Qwen. *Qwen3.8-27B model card.* `https://huggingface.co/Qwen/Qwen3.8-27B`
5. ggml-org. *Qwen3.8-27B GGUF files.* `https://huggingface.co/ggml-org/Qwen3.8-27B-GGUF`
6. ggml-org. *llama.cpp server README (v0.6.0 / tag b11429).* `https://github.com/ggml-org/llama.cpp/blob/b11429/tools/server/README.md`
7. TypeSafe AI. *Jev introduction and customer agreement.* `https://docs.typesafe.ai/introduction` ; `https://typesafe.ai/legal/mca`
8. SigmaHQ. *Sigma Rule Specification.* `https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html`
9. Timescale. *rsigma v0.23.0.* `https://github.com/timescale/rsigma/releases/tag/v0.23.0`
10. SigmaHQ. *pySigma-pipeline-windows pull request #12.* `https://github.com/SigmaHQ/pySigma-pipeline-windows/pull/12`
11. CardinalOps. *2025 State of SIEM Detection Risk Report.* `https://cardinalops.com/wp-content/uploads/2025/06/25-CardinalOps-2025-State-of-SIEM-Report.pdf`
12. Elastic. *Elastic Streams — Generate Grok Patterns Documentation.* `https://www.elastic.co/docs/` *(Streams pattern-generation reference; Architecture Appendix C `S-27`)*
13. Elastic. *Automatic Import Documentation.* `https://www.elastic.co/docs/` *(Enterprise subscription feature; Architecture Appendix C `S-27`)*
14. NVD / ggml-org. *CVE-2026-107183 (fixed in llama.cpp b11393; pinned v0.6.0 / b11429).* `https://nvd.nist.gov/` ; `https://github.com/ggml-org/llama.cpp/releases`
15. OpenAI / ggml-org. *gpt-oss-20b model card & GGUF.* `https://huggingface.co/openai/gpt-oss-20b`
16. UAE Government. *Federal Decree-Law No. 45 of 2021 Regarding the Protection of Personal Data (PDPL).* `https://u.ae/en/about-the-uae/digital-uae/data/data-protection-laws`
17. Simons, D. J. & Chabris, C. F. (1999). *Gorillas in our midst: Sustained inattentional blindness for dynamic events.* Perception, 28(9), 1059–1074.
18. HashiCorp / Kreuzwerker & FastAPI. *Terraform Docker Provider (`kreuzwerker/docker`)* & *FastAPI.* `https://registry.terraform.io/providers/kreuzwerker/docker/latest/docs` ; `https://fastapi.tiangolo.com/`

---

## Appendix B — Revision Log & AI-Assistance Governance

### B.1 Summary of Fixes (Proposal v1 [5 Oct 2026] → v2.2 [22 Nov 2026])
- **v2.1 — 3-tier scope & Architecture v3 sync:** Replaced the infeasible 339–659 h / 3-activation promise with Tier 1/2/3 (`revoke`, `ack`, `backup_failed`, monotonic `outcome_alarm` restore in Tier 1; `G3` deferred); added bounded `pipeline_excerpt` (`127,834 B`), C3 value-divergence, separated `C4RawReply v1`/`PatchProposal v1`, unified `b1_v1`, metadata stripping, uniform `<data>` escaping, `\t`/`\n`/`\r`-safe control checks, multi-op pointer safety, baseline carve-out, synced latency (`~27–41 s` / `~84–115 s`) and disk (`~38–50 GB` + `~2.6 GB` + `≥ 20 GB`).
- **v2.1 — Statistical & rubric fixes:** Standardized Bundle Gate (`≥ 99%`, `≥ 99/100`, Clopper-Pearson `95.34%` 1-sided / `94.55%` 2-sided) + `3×26` determinism check; fixed check-set accounting + Oct–Nov 2026 expansion; symmetric Negative rule (fixing `51.39%` cliff); oracle-free drift checks, `DeletionRecord v1`, `T11` (`≥ 10/20`, `≥ 8/10`, `≤ 1/20`), `≥ 85%` mutation floor, and fixed `[12–13]`.
- **v2.2 — Lecture 01–10 alignment, Local IaC & 4-Service Control Plane (synced with Architecture v3.1):** Added declarative local Terraform (`kreuzwerker/docker`) + `compose.yaml` (`python:3.11-slim`, 12-factor `os.getenv`, zero cloud egress); introduced loopback-only `Workbench API (FastAPI, 127.0.0.1:8000, Pydantic v2, /health, /docs, 0600 bearer)` + thin CLI across 4 isolated local services and Prof. Manzoor's 5 Architectural Boundaries (23 logical components including `Architecture Linter`); integrated SAE L2–L3 bounded autonomy, zero-blackbox, SDLC→MLOps drift thesis, *"Gorillas in Our Midst"* (`T11` + stripped rationales), zero-pickle/fail-loudly/round-trip parity/independent verification, Intent Engineering & 6-Layer Contract Stack, 5-Axis Quality Gates, 4-Layer Observability & *"99.99% Uptime Trap"*, Rollback-as-Safety, 5-Question Audit, Inference Lens (`Weights + KV + TTFT/ITL`, Capacity vs. Bandwidth), 12-NFR completeness mapped to `NFR-1`–`NFR-13` (`NFR-13`: `≥ 80%` coverage + auditability; DR `RPO = 1 working day`, `RTO ≤ 4 h`, parser restore `≤ 10 min`), ACID/Outbox/CQRS/Compensating Action, SBOM/`pip-audit`, Lecture 9 *"Break the System"* chaos drill, and `pyproject.toml`/`ruff`/`pytest`/`plotnine`/`make all`/GitHub Flow (`git revert` parallel).

### B.2 AI-Assistance & Student Verification Record
- **Tools used:** Claude Code (v1 drafting and pilot/spike scripts) and Antigravity multi-agent audit/drafting workflow (v2.1–v2.2 reconciliation and red-teaming).
- **Student ownership (L1 p. 8; L3 pp. 6, 22):** Enforcing *"AI can generate the code; you still own the software"* and *"self-review is useful—but it is not independent verification,"* the student independently reviews, verifies, and signs off every decision, module, Sigma rule, and empirical claim in `docs/AI_REVIEW_RECORD.md`, with SSH-signed Git commits for all trusted-zone modules (`C5`, `C6/C7`, `C9`, `es_access`, `start-up check`, `tag script`, `Architecture Linter`, `T6`/`T7`).
