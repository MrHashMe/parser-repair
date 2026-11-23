# Contribution & AI Usage Declaration (`MAAI-7102-002`)

**Course:** `MAAI-7102-002` — Systems Engineering for Applied AI (MBZUAI MSc Applied AI)  
**Project:** `parser-repair` (`v1.0.0`) — AI-Assisted Security-Log Parser Repair Workbench  
**Student:** Ahmed Mohamed Alhashmi · **Student ID:** `26021248`  
**Instructor:** Professor Manzoor · **Submission Date:** `2026-11-23`

---

## 1. Transparent Declaration of AI Tools & Models Used

In full accordance with MBZUAI academic integrity guidelines and Professor Manzoor's Lecture 03 principle (*"AI generates code, you own software — self-review is not independent verification"*), AI engineering assistants were used systematically during design verification, implementation, adversarial red-teaming, real-GPU wire debugging, and documentation:

| Tool / Platform | Models / Roles Used | Scope of Assistance |
|---|---|---|
| **Google Antigravity IDE / Multi-Agent Swarm** | Claude & Gemini family models orchestrated across specialized worker roles | Spec-first planning (`docs/IMPLEMENTATION_PLAN.md`, `docs/IMPLEMENTATION_SPEC.md`), disjoint parallel implementation (`w1`–`w6`), Wave B3 red-teaming, 5 orthogonal post-implementation stress-testing & red-team hardening rounds (`RT1–RT5`), post-audit architectural/packaging/security refactoring (`Tier A+B`: `core/grok_mapping.py`, `core/control_plane.py`, `50/50` true mutation kills, `90.10%` cov across `40/40` modules), Tier-C multi-vendor `n=32` corpus & Components `#17`/`#21`, live-GPU LM Studio/GBNF wire fixes, Viva code walkthrough sheet (`docs/VIVA_CODE_WALKTHROUGH.md`), and companion documentation/report synthesis. |
| **Local Open-Weight LLM (Under Empirical Test — Zero Code Authoring)** | `qwen2.5-coder-7b-instruct` (`Q4_K_M`, local LM Studio on `NVIDIA GeForce RTX 5090 32 GB`, `127.0.0.1:8080`) | Strictly served as the evaluated Tier-2 local-GPU `C4` subject model for `T2`, `NFR-11` (96 calls), and `n = 32` 4-arm paired benchmarking (`artifacts/*_live_gpu*`, `artifacts/nfr11_bundle_gate.json`) — never used to author repository code or docs. |
| **Static & Automated Verification Gatekeepers** *(Deterministic — Zero AI)* | `pytest`, `pytest-cov`, `ruff`, `mypy --strict`, `tools/ast_check.py`, `tools/lints.py`, `tools/mutate_check.py`, `tools/validate_iac.py`, `tools/sbom_and_audit.py`, `tools/verify_submission.py`, `scripts/chaos_break_test.py` | Independent deterministic verification of every generated line against the 16 immutable upstream contracts in `docs/specs/`. |

---

## 2. Multi-Stage Verified Engineering Workflow

No AI-generated output was accepted on trust. Every stage followed a **Spec -> Disjoint Implementation -> Independent Adversarial Red-Team -> Deterministic & Real-Hardware Verification** loop:

1. **Stage A — Specification & Pre-Code Red-Teaming (`b4fb191`):**
   - Froze all 16 immutable upstream files in [`docs/specs/`](specs/) (`schema.sql`, `allowlist-1.0.0.json`, 14 Draft 2020-12 JSON Schemas) plus `PROPOSAL_FIXED.md` (`v2.2`) and `ARCHITECTURE_FIXED.md` (`v3.1`).
   - Authored [`docs/IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md) (`v1.1`) and [`docs/IMPLEMENTATION_SPEC.md`](IMPLEMENTATION_SPEC.md) (`v1.0` -> `v1.1` addendum in `ec81b25`) locking every module signature, layer edge, HTTP status, and error code before writing application code.
2. **Stage B — Disjoint 6-Worker Parallel Build (`227870a..644e619`):**
   - Partitioned initial 38 source modules, baseline test suites (`341` tests), IaC manifests, and 7 verification tools across 6 workers with strict non-overlapping file ownership (`w1-storage-spine` through `w6-iac-tools-chaos`).
3. **Stage C — Wave B3 Independent Audit & 5-Round Orthogonal Stress-Testing (`c86f4a4..9160d57`, `+119` Tests `341 -> 460`):**
   - **Wave B3 (`c86f4a4`):** Independent read-only red-team auditor closed **22** defects (`C1–C3`, `H1–H7`, `M1–M7`, `L1–L5`).
   - **Rounds 1–5 (`0660a1b..c992156`):** 5 orthogonal attack rounds — **RT1** offensive security/362-case fuzzing (`15` exploits), **RT2** 12/16-thread & 2-process concurrency/ACID crash (`10` bugs incl. Win32 `kernel32.LockFileEx` & lock-free `os.link` CAS), **RT3** AI gates/10-processor ES/Sigma/`ADR-033` stats (`20` bugs), **RT4** black-box live loopback HTTP/CLI/socket & 60 AST/IaC evasion probes (`16` bugs), and **RT5** 5-cycle persistent multi-stream soak + 42-mutant expansion.
4. **Stage D — Post-Audit Tier A+B Architectural, Security, Packaging & Verification Hardening (`2e36d70..8184124`, `40` Modules, `563` Tests in `pytest.xml`, `90.10%` Cov, `50/50` True Mutation Kills):**
   - Eliminated code duplication via Layer-0 `core/grok_mapping.py` (43 canonical Grok macros + shared G5 validator) and Layer-4 `core/control_plane.py` (shared zero-FastAPI API/CLI orchestration), decomposed God-functions in `c5_linter.py` and `worker.py`, implemented `C1` batch fill-rate drop (`>= 5 pp`), live ES 9.x `pipeline_substitutions` + fail-closed TLS, live `rsigma 0.23.0` nested NDJSON, FastAPI `lifespan` `startup_check()`, `api_token_ok` in `/health`, `sigma_rules_path` containment, async `202` `re-attempt`, and `scripts/run_benchmark.py --mode live` dirty Git tree guard.
   - Upgraded `setuptools==84.0.0` (`0` CVEs), introduced slim 6-dep `requirements-api.lock` for the runtime `Dockerfile`, gated placeholder ES services behind Compose `profiles: ["es"]`, ran `mock-llm` non-root `1000:1000`, bound `var.tmpfs_mode` in Terraform, and added automated XML sanitization (`hostname="redacted-host"`, `<source>.</source>`) plus PDF/section checks to `tools/verify_submission.py` (`14/14` checks).
   - Fixed and directly killed `M014` (`c8_report.approve_receipt`), eliminated all 4 prior timeouts, and expanded AST mutation to **`50/50 = 100.0%` true assertion kills (`0` timeouts across `19` modules in `22.95 s`)** alongside **`90.10%`** combined coverage (**40/40 modules `>= 80%`**).
   - Enforced strict `ADR-033` `n >= 30` (`verdict="Inconclusive"` on `n=16` Tier-1 smoke), exact McNemar & cluster sign-test, `mde_80_reachable`, and `g6_rejected` vs `human_audit_rejected: null` separation.
5. **Stage E — Tier-C Multi-Vendor Corpus, Ops Scripts, Viva Defense & Real RTX 5090 Live-GPU Empirical Campaign (`7cecd57`, `a7ca2ba`, `b4b6a3b`, `564` Live Tests):**
   - Added 16 extended multi-vendor benchmark cases (`case_17..case_32` across Cisco ASA/FTD, Fortinet, Palo Alto PAN-OS, OpenSSH, Check Point -> `n = 32`, `14` clusters), `scripts/run_t2_live_gpu.py`, Component `#17` (`scripts/startup_mac.sh`), Component `#21` (`scripts/tag_release.py`), and the line-anchored oral defense sheet [`docs/VIVA_CODE_WALKTHROUGH.md`](VIVA_CODE_WALKTHROUGH.md).
   - Executed real local GPU inference (`qwen2.5-coder-7b-instruct Q4_K_M` on NVIDIA RTX 5090 `32 GB`, clean checkout `a7ca2ba`, `git_dirty_tracked: false`), catching and fixing **2 genuine real-wire LM Studio / `llama.cpp` GBNF bugs** (`normalize_gbnf_schema()`, HTTP-200 error fallback, `+1` permanent test -> **`564` tests**), verifying `T2` (`TTFT <= 1.24 s` at `12,349` tok, peak VRAM `10,670 MiB`, `all_within_nfr1=True`), and honestly publishing `NFR-11` (`81.25%` -> `gate_pass: false`) and `n = 32` (`B1 v1 50.0%` vs `C4 7B 21.9%`, `p = 0.049042`, `ADR-033 Verdict: Negative`, `0` unsafe escapes).

---

## 3. Complete Auditable Git Commit Trail (`b4fb191..b4b6a3b`, `28` Commits)

Every milestone was committed atomically using Conventional Commits (zero destructive rewrites, zero secrets or `var/` files committed):

| Commit SHA | Timestamp (`+0400`) | Conventional Commit Message |
|---|---|---|
| `b4fb191` | `2026-11-23 02:43:44` | `docs: add verified Proposal v2.2, Architecture v3.1, formal specs, Plan v1.1, and Spec v1.0` |
| `227870a` | `2026-11-23 03:13:58` | `feat(storage): add Layer 0-1 foundation, SQLite WAL spine, CAS, outbox, and 165 contract/unit tests` |
| `41e66e9` | `2026-11-23 03:18:50` | `feat(adapters): add real-logic ES/LLM adapters, es_access chokepoint, 15-rule Sigma runner, and 16-case benchmark corpus` |
| `523c941` | `2026-11-23 03:44:27` | `feat(pipeline): add C1-C5 detection, localization, RepairCase, C4 adapter, C5 linter, and 63 unit/adversarial tests` |
| `fda31a3` | `2026-11-23 03:46:38` | `feat(gates): add C6/C7 gates, fast-fail 3-tier B1 v1 baseline, paired Evaluator, and 40 unit/adversarial tests` |
| `45f0655` | `2026-11-23 03:55:32` | `feat(release-api-cli): add C8/C9 release, ops, worker, 21-route FastAPI, 21-cmd CLI, and 27 tests` |
| `644e619` | `2026-11-23 03:58:01` | `feat(infra-tools): add local Terraform/Compose IaC, AST/mutation/SBOM/IaC tools, chaos, figures, and live demo` |
| `c86f4a4` | `2026-11-23 05:12:19` | `fix(security-eval-iac): resolve all 22 red-team findings, hit 87.1% coverage and 100% mutation kill` |
| `0b83d45` | `2026-11-23 05:13:04` | `chore(artifacts): add verified Tier-1 benchmark, figures, chaos, mutation, SBOM, and validation zip` |
| `6e88b21` | `2026-11-23 05:49:57` | `docs(submission): add Implementation Report PDF, README, Traceability Matrix, Evidence, Demo Script, and AI Declaration` |
| `0660a1b` | `2026-11-23 06:53:21` | `fix(security-rt1): harden C5/C6 ReDoS, Zip-Slip, API auth/DoS, evidence redaction, and add 26 fuzz tests` |
| `afcbf58` | `2026-11-23 06:53:52` | `test(security-rt1): align existing unit and API tests with hardened Round 1 invariants` |
| `121a8bf` | `2026-11-23 07:39:49` | `fix(concurrency-rt2): harden Win32 LockFileEx, os.link CAS, torn-tail outbox, atomic backup, and add 11 stress tests` |
| `dee3e45` | `2026-11-23 08:29:24` | `fix(gates-ai-eval-rt3): close 20 gate-evasion, Sigma, MockES, C1-C4, and ADR-033 verdict bugs + 19 tests` |
| `a9a0f70` | `2026-11-23 09:18:34` | `fix(e2e-cli-iac-rt4): close 16 runtime, adapter, corrupt-DB, AST/IaC evasion, and container bugs + 41 tests` |
| `c992156` | `2026-11-23 09:49:01` | `test(soak-rt5): add 5-cycle persistent soak suite, expand AST mutation to 42/42 (100%), and refresh verified artifacts` |
| `9160d57` | `2026-11-23 10:05:12` | `docs(submission-rt5): update all submission docs and v1.1 Report PDF with 5-round hardening metrics` |
| `2e36d70` | `2026-11-23 11:03:50` | `feat(tier-ab-w1): add grok_mapping, fix live ES/rsigma/security/M014, and harden IaC/packaging` |
| `3592a94` | `2026-11-23 11:48:47` | `feat(tier-ab-w23): deduplicate Grok/G5/control-plane, decompose God-functions, add 50/50 mutation & ADR-033 stats` |
| `7cecd57` | `2026-11-23 12:42:18` | `feat(tier-c): add n=32 multi-vendor corpus, live-GPU T2/NFR-11/eval runner, Components #17/#21, and Viva sheet` |
| `ddc8133` | `2026-11-23 12:45:35` | `chore(lint): remove 9 unused RUF100 noqa directives in stress and storage tests` |
| `ed5efab` | `2026-11-23 12:47:57` | `chore(lint): restore valid S603 and S104 noqa directives in tests` |
| `2806972` | `2026-11-23 12:56:30` | `chore(artifacts): refresh sanitized Tier-1 artifacts (558 tests, 89.49% cov, 50/50 mutation, ADR-033 stats)` |
| `378d77e` | `2026-11-23 13:03:16` | `test(control-plane): add edge-case tests lifting control_plane.py coverage >90% (all 40 modules >=80%)` |
| `ec81b25` | `2026-11-23 13:05:20` | `docs(arch-spec): update AGENTS.md, 40-module architecture diagram, and Spec v1.1 addendum` |
| `8184124` | `2026-11-23 13:16:23` | `chore(artifacts): refresh sanitized pytest.xml and coverage.xml (563 tests, 90.10% combined cov, 40/40 modules >=80%)` |
| `a7ca2ba` | `2026-11-23 13:45:39` | `fix(llm-http): handle LM Studio HTTP-200 endpoint errors and GBNF maxLength compiler drop + refine C4 prompt` |
| `b4b6a3b` | `2026-11-23 15:26:43` | `feat(tier-c-gpu): add real RTX 5090 live-GPU T2, NFR-11 (96 calls), and n=32 4-arm eval artifacts` |

---

## 4. Student Ownership & Mandatory Pre-Submission Manual Checklist

As the sole student author (`Ahmed Mohamed Alhashmi`, `26021248`), I take **100% technical, academic, and ethical ownership** of the submitted architecture, source code, tests, security boundaries, and empirical claims, and I am prepared to explain and defend any module or design decision during the M6 Viva Defense (supported by [`docs/VIVA_CODE_WALKTHROUGH.md`](VIVA_CODE_WALKTHROUGH.md)).

### Explicit Manual Actions Required Before Final LMS Upload
- [ ] **Screen-Capture Demo Video:** Manually record the 7.5-minute walkthrough (`artifacts/demo_walkthrough_7m30s.mp4`) following [`docs/DEMO_SCRIPT.md`](DEMO_SCRIPT.md) while running `python scripts/run_live_demo.py`.
- [ ] **Tier-2 Hardware Execution (Optional if M5 Max Available):** Execute Steps `M1–M7` in [`README.md`](../README.md#9-tier-2-apple-silicon-macbook-pro-m5-max-runbook-pending-mac-execution) (using `scripts/startup_mac.sh`) on Apple Silicon MacBook Pro M5 Max, OR retain all explicit `[PENDING MAC EXECUTION]` honesty labels as currently packaged.
- [ ] **Final Review & Physical/Digital Student Signature:** Review all deliverables and sign the attestation block below prior to LMS upload.

---

## 5. Student Attestation Block

> I, **Ahmed Mohamed Alhashmi** (Student ID: **`26021248`**), attest that:
> 1. All AI tools used during the development of `parser-repair` (`MAAI-7102-002`) are accurately disclosed above.
> 2. Every reported Tier-1 verification metric and Tier-2 RTX 5090 live-GPU empirical metric was independently executed and verified on disk without fabrication, and every mocked component and unexecuted Tier-2 MacBook Pro M5 Max benchmark is explicitly and honestly labeled.
> 3. I understand every architectural decision, security invariant, and source module in this repository and assume full responsibility for defending them in the M6 Viva Defense.

| Field | Value |
|---|---|
| **Student Full Name** | Ahmed Mohamed Alhashmi |
| **Student ID** | `26021248` |
| **Course** | `MAAI-7102-002` — Systems Engineering for Applied AI (MBZUAI) |
| **Signature** | **`[Student Signature Required Before LMS Upload]`** |
| **Date** | `[YYYY-MM-DD — Fill Upon Signing]` |
