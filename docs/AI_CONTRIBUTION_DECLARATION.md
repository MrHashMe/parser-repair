# Contribution & AI Usage Declaration (`MAAI-7102-002`)

**Course:** `MAAI-7102-002` — Systems Engineering for Applied AI (MBZUAI MSc Applied AI)  
**Project:** `parser-repair` (`v1.0.0`) — AI-Assisted Security-Log Parser Repair Workbench  
**Student:** Ahmed Mohamed Alhashmi · **Student ID:** `26021248`  
**Instructor:** Professor Manzoor · **Repository Baseline:** `HEAD = 96c5cf1` (`36` commits `b4fb191..96c5cf1`)

---

## 1. Transparent Declaration of AI Tools & Models Used

In full accordance with MBZUAI academic integrity guidelines and Professor Manzoor's Lecture 03 principle (*"AI generates code, you own software — self-review is not independent verification"*), AI engineering assistants were used systematically during design verification, implementation, adversarial red-teaming, real-GPU wire debugging, architectural polishing, and documentation:

| Tool / Platform | Models / Roles Used | Scope of Assistance |
|---|---|---|
| **Google Antigravity IDE / Multi-Agent Swarm** | Claude & Gemini family models orchestrated across specialized worker roles | Spec-first planning (`docs/IMPLEMENTATION_PLAN.md`, `docs/IMPLEMENTATION_SPEC.md` `v1.0` -> `v1.1` -> `v1.2 §9`), disjoint parallel implementation (`w1`–`w6`), Wave B3 red-teaming, 5 orthogonal post-implementation stress-testing & red-team hardening rounds (`RT1–RT5`), post-audit architectural/packaging/security refactoring (`Tier A+B`: `core/grok_mapping.py`, `core/control_plane.py`), Tier-C multi-vendor `n=32` corpus & Components `#17`/`#21`, live-GPU LM Studio/GBNF wire fixes, master polish, Win64 RSS handle typing, and complete-fixes seal (`96c5cf1`: permanent `E501 <= 100` & `C901 <= 20` with `0` violations, `0` funcs `> 150` LOC [max `146`], `927/927 = 100.0%` docstrings, unified `EVAL -> WRK`, async 5-second `_MemoryWatchdog` with cooperative mid-flight B1/HTTP preemption + `tests/unit/test_worker_and_control_plane.py` + live POSIX/Win64 RSS via typed `GetCurrentProcess`/`GetProcessMemoryInfo` handles + `tests/unit/test_platform_io.py`, Compose `WORKBENCH_USE_HTTP_MOCK_LLM=1`, `Dockerfile -r requirements-api.lock -c requirements-transitive.lock`, full deduplication, 50-pin `requirements-transitive.lock`, `100/100` all-module true mutation kills [`min=2`/`max=6`], `8/8` OS hard-kill chaos drills, `584/584` tests across `31` modules, `91.23%` cov across `40/40` modules `>= 83.4%` exact), Viva code walkthrough sheet (`docs/VIVA_CODE_WALKTHROUGH.md`), and companion documentation/report synthesis. |
| **Local Open-Weight LLM (Under Empirical Test — Zero Code Authoring)** | `qwen2.5-coder-7b-instruct` (`Q4_K_M`, local LM Studio on `NVIDIA GeForce RTX 5090 32 GB`, `127.0.0.1:8080`) | Strictly served as the evaluated Tier-2 local-GPU `C4` subject model for `T2`, `NFR-11` (96 calls), and `n = 32` 4-arm paired benchmarking (`artifacts/*_live_gpu*`, `artifacts/nfr11_bundle_gate.json`) — never used to author repository code or docs. |
| **Static & Automated Verification Gatekeepers** *(Deterministic — Zero AI)* | `pytest`, `pytest-cov`, `ruff` (`E501 <= 100`, `C901 <= 20`), `mypy --strict`, `tools/ast_check.py`, `tools/lints.py`, `tools/mutate_check.py`, `tools/validate_iac.py`, `tools/sbom_and_audit.py`, `tools/verify_submission.py`, `scripts/chaos_break_test.py` | Independent deterministic verification of every generated line against the 16 immutable upstream contracts in `docs/specs/`. |

---

## 2. Multi-Stage Verified Engineering Workflow

No AI-generated output was accepted on trust. Every stage followed a **Spec -> Disjoint Implementation -> Independent Adversarial Red-Team -> Deterministic & Real-Hardware Verification** loop:

1. **Stage A — Specification & Pre-Code Red-Teaming (`b4fb191`):**
   - Froze all 16 immutable upstream files in [`docs/specs/`](specs/) (`schema.sql`, `allowlist-1.0.0.json`, 14 Draft 2020-12 JSON Schemas) plus `PROPOSAL_FIXED.md` (`v2.2`) and `ARCHITECTURE_FIXED.md` (`v3.1`).
   - Authored [`docs/IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md) (`v1.1`) and [`docs/IMPLEMENTATION_SPEC.md`](IMPLEMENTATION_SPEC.md) (`v1.0` -> `v1.1` addendum in `ec81b25` -> `§9. v1.2 Implementation Parity Addendum` in `96c5cf1`) locking every module signature, layer edge, HTTP status, and error code before writing application code.
2. **Stage B — Disjoint 6-Worker Parallel Build (`227870a..644e619`):**
   - Partitioned initial 38 source modules, baseline test suites (`341` tests), IaC manifests, and 7 verification tools across 6 workers with strict non-overlapping file ownership (`w1-storage-spine` through `w6-iac-tools-chaos`).
3. **Stage C — Wave B3 Independent Audit & 5-Round Orthogonal Stress-Testing (`c86f4a4..9160d57`, `+119` Tests `341 -> 460`):**
   - **Wave B3 (`c86f4a4`):** Independent read-only red-team auditor closed **22** defects (`C1–C3`, `H1–H7`, `M1–M7`, `L1–L5`).
   - **Rounds 1–5 (`0660a1b..c992156`):** 5 orthogonal attack rounds — **RT1** offensive security/362-case fuzzing (`15` exploits), **RT2** 12/16-thread & 2-process concurrency/ACID crash (`10` bugs incl. Win32 `kernel32.LockFileEx` & lock-free `os.link` CAS), **RT3** AI gates/10-processor ES/Sigma/`ADR-033` stats (`20` bugs), **RT4** black-box live loopback HTTP/CLI/socket & 60 AST/IaC evasion probes (`16` bugs), and **RT5** 5-cycle persistent multi-stream soak + 42-mutant expansion.
4. **Stage D — Post-Audit Tier A+B Architectural, Security, Packaging & Verification Hardening (`2e36d70..8184124`, `40` Modules, `563` Tests, `90.10%` Cov, `50/50` Mutation):**
   - Eliminated code duplication via Layer-0 `core/grok_mapping.py` (43 canonical Grok macros + shared G5 validator) and Layer-4 `core/control_plane.py` (shared zero-FastAPI API/CLI orchestration), implemented `C1` batch fill-rate drop (`>= 5 pp`), live ES 9.x `pipeline_substitutions` + fail-closed TLS, live `rsigma 0.23.0` nested NDJSON, FastAPI `lifespan` `startup_check()`, `api_token_ok` in `/health`, `sigma_rules_path` containment, async `202` `re-attempt`, and `scripts/run_benchmark.py --mode live` dirty Git tree guard.
   - Upgraded `setuptools==84.0.0` (clearing legacy CVE-2024-6345 & CVE-2025-47273 from `65.5.0`), introduced slim 6-dep `requirements-api.lock` for the runtime `Dockerfile`, gated placeholder ES services behind Compose `profiles: ["es"]`, ran `mock-llm` non-root `1000:1000`, bound `var.tmpfs_mode` in Terraform, and added automated XML sanitization (`hostname="redacted-host"`, `<source>.</source>`) plus PDF/section checks to `tools/verify_submission.py` (`14/14` checks).
   - Fixed and directly killed `M014` (`c8_report.approve_receipt`), eliminated all 4 prior timeouts, enforced strict `ADR-033` `n >= 30`, exact McNemar & cluster sign-test, `mde_80_reachable`, and `g6_rejected` vs `human_audit_rejected: null` separation.
5. **Stage E — Tier-C Multi-Vendor Corpus, Ops Scripts, Viva Defense & Real RTX 5090 Live-GPU Empirical Campaign (`7cecd57`, `a7ca2ba`, `b4b6a3b`, `ca39a64`, `b37a9a7`):**
   - Added 16 extended multi-vendor benchmark cases (`case_17..case_32` across Cisco ASA/FTD, Fortinet, Palo Alto PAN-OS, OpenSSH, Check Point -> `n = 32`, `14` clusters), `scripts/run_t2_live_gpu.py`, Component `#17` (`scripts/startup_mac.sh`), Component `#21` (`scripts/tag_release.py`), and the line-anchored oral defense sheet [`docs/VIVA_CODE_WALKTHROUGH.md`](VIVA_CODE_WALKTHROUGH.md).
   - Executed real local GPU inference (`qwen2.5-coder-7b-instruct Q4_K_M` on NVIDIA RTX 5090 `32 GB`, clean checkout `a7ca2ba`, `git_dirty_tracked: false`), catching and fixing **2 genuine real-wire LM Studio / `llama.cpp` GBNF bugs** (`normalize_gbnf_schema()`, HTTP-200 error fallback), verifying `T2` (`TTFT <= 1.24 s` at `12,349` tok, peak VRAM `10,670 MiB`, `all_within_nfr1=True`), and honestly publishing `NFR-11` (`81.25%` -> `gate_pass: false`) and `n = 32` (`B1 v1 50.0%` vs `C4 7B 21.9%`, `p = 0.049042`, `ADR-033 Verdict: Negative`, `0` unsafe escapes).
6. **Stage F — Post-Regrade Precision Fixes, Master Polish & Win64 RSS Handle Typing *(Historical Progression `79010a8..4726a27`)*:**
   - Closed G5 `"error": None` doc-skip edge case (`grok_mapping.py`) and updated `scripts/startup_mac.sh` to `uvicorn parser_repair.api.app:create_app --factory`.
   - Permanently enabled `C901` (`max-complexity = 20`) in `pyproject.toml`, unified `EVAL -> WRK` (`core/evaluator.py` -> `RepairWorker.run_benchmark_arm_job()`), added the async 5-second `_MemoryWatchdog` daemon thread + live POSIX/Win64 RSS (`VmRSS` / `ps -o rss=` / Win64-typed `GetCurrentProcess` & `GetProcessMemoryInfo` verified live returning `22,269,952` bytes + `tests/unit/test_platform_io.py`), wired Compose `WORKBENCH_USE_HTTP_MOCK_LLM: "1"` (`HttpLLMAdapter(..., declare_mock=True)`), deduplicated `_load_env_sha256` (6->1), `schemas.check_json_depth`, `db.project_alarm_state_from_rows`, and `config.default_stream_fixtures`, and added the 50-pin `requirements-transitive.lock`.
7. **Stage G — Complete-Fixes Seal (`96c5cf1`, `584/584` Tests across `31` Modules, `91.23%` Cov, `100/100` All-Module Mutation, `8/8` OS Hard-Kill Chaos, `E501 <= 100`, `<= 150` LOC & `927/927` Docstrings):**
   - Permanently enforced `E501` (`<= 100` chars) on `src/parser_repair/` (`ignore = []` in `pyproject.toml`; `0` errors alongside `C901 <= 20` & `RUF100`), decomposed all `> 145`-LOC functions (`0` functions `> 150` LOC, `0 > 200`, max `146` LOC in `core/reconcile.py:check_stream`, next `126` LOC), and verified **`927 / 927 = 100.0%`** function docstrings by AST audit.
   - Wired **cooperative mid-flight `_MemoryWatchdog` preemption** (`breached_event` + `cancel_check` in `core/b1_baseline.py`, `cancel_event` in `adapters/base.py`, `adapters/llm_http.py`, `adapters/llm_mock.py`, `core/c4_adapter.py`, `core/worker.py`), verified in new [`tests/unit/test_worker_and_control_plane.py`](../tests/unit/test_worker_and_control_plane.py) preempting both active B1 search and a stalling 15 s HTTP server in `< 0.7 s` with `0` leaked threads.
   - Pinned `Dockerfile` builder installs to `-r requirements-api.lock -c requirements-transitive.lock` (`pip install --dry-run` exit `0`), appended `§9. v1.2 Implementation Parity Addendum` to [`docs/IMPLEMENTATION_SPEC.md`](IMPLEMENTATION_SPEC.md), expanded AST mutation testing to **`100/100 = 100.0%`** true assertion kills across ALL **`34/34`** functional modules (`min = 2`, `max = 6` per module; `0` single-mutant modules; `32.55 s`), expanded Chaos to **`8/8 PASS`** (`5.06 s`) by adding real OS subprocess `proc.kill()` drills **C7** (`0.610 s`) and **C8** (`0.234 s`), and re-sealed all 8 `python tools/tasks.py all` stages (`1,100,069 B`, `30` payload members, `page_count=13`, `0` errors/warnings).

---

## 3. Complete Auditable Git Commit Trail (`b4fb191..96c5cf1`, `36` Commits)

Every milestone was committed atomically using Conventional Commits (zero destructive rewrites, zero secrets or `var/` files committed):

| # | Commit SHA | Timestamp (`+0400`) | Conventional Commit Message |
|---:|---|---|---|
| 1 | `b4fb191` | `2026-11-23 02:43:44` | `docs: add verified Proposal v2.2, Architecture v3.1, formal specs, Plan v1.1, and Spec v1.0` |
| 2 | `227870a` | `2026-11-23 03:13:58` | `feat(storage): add Layer 0-1 foundation, SQLite WAL spine, CAS, outbox, and 165 contract/unit tests` |
| 3 | `41e66e9` | `2026-11-23 03:18:50` | `feat(adapters): add real-logic ES/LLM adapters, es_access chokepoint, 15-rule Sigma runner, and 16-case benchmark corpus` |
| 4 | `523c941` | `2026-11-23 03:44:27` | `feat(pipeline): add C1-C5 detection, localization, RepairCase, C4 adapter, C5 linter, and 63 unit/adversarial tests` |
| 5 | `fda31a3` | `2026-11-23 03:46:38` | `feat(gates): add C6/C7 gates, fast-fail 3-tier B1 v1 baseline, paired Evaluator, and 40 unit/adversarial tests` |
| 6 | `45f0655` | `2026-11-23 03:55:32` | `feat(release-api-cli): add C8/C9 release, ops, worker, 21-route FastAPI, 21-cmd CLI, and 27 tests` |
| 7 | `644e619` | `2026-11-23 03:58:01` | `feat(infra-tools): add local Terraform/Compose IaC, AST/mutation/SBOM/IaC tools, chaos, figures, and live demo` |
| 8 | `c86f4a4` | `2026-11-23 05:12:19` | `fix(security-eval-iac): resolve all 22 red-team findings, hit 87.1% coverage and 100% mutation kill` |
| 9 | `0b83d45` | `2026-11-23 05:13:04` | `chore(artifacts): add verified Tier-1 benchmark, figures, chaos, mutation, SBOM, and validation zip` |
| 10 | `6e88b21` | `2026-11-23 05:49:57` | `docs(submission): add Implementation Report PDF, README, Traceability Matrix, Evidence, Demo Script, and AI Declaration` |
| 11 | `0660a1b` | `2026-11-23 06:53:21` | `fix(security-rt1): harden C5/C6 ReDoS, Zip-Slip, API auth/DoS, evidence redaction, and add 26 fuzz tests` |
| 12 | `afcbf58` | `2026-11-23 06:53:52` | `test(security-rt1): align existing unit and API tests with hardened Round 1 invariants` |
| 13 | `121a8bf` | `2026-11-23 07:39:49` | `fix(concurrency-rt2): harden Win32 LockFileEx, os.link CAS, torn-tail outbox, atomic backup, and add 11 stress tests` |
| 14 | `dee3e45` | `2026-11-23 08:29:24` | `fix(gates-ai-eval-rt3): close 20 gate-evasion, Sigma, MockES, C1-C4, and ADR-033 verdict bugs + 19 tests` |
| 15 | `a9a0f70` | `2026-11-23 09:18:34` | `fix(e2e-cli-iac-rt4): close 16 runtime, adapter, corrupt-DB, AST/IaC evasion, and container bugs + 41 tests` |
| 16 | `c992156` | `2026-11-23 09:49:01` | `test(soak-rt5): add 5-cycle persistent soak suite, expand AST mutation to 42/42 (100%), and refresh verified artifacts` |
| 17 | `9160d57` | `2026-11-23 10:05:12` | `docs(submission-rt5): update all submission docs and v1.1 Report PDF with 5-round hardening metrics` |
| 18 | `2e36d70` | `2026-11-23 11:03:50` | `feat(tier-ab-w1): add grok_mapping, fix live ES/rsigma/security/M014, and harden IaC/packaging` |
| 19 | `3592a94` | `2026-11-23 11:48:47` | `feat(tier-ab-w23): deduplicate Grok/G5/control-plane, decompose God-functions, add 50/50 mutation & ADR-033 stats` |
| 20 | `7cecd57` | `2026-11-23 12:42:18` | `feat(tier-c): add n=32 multi-vendor corpus, live-GPU T2/NFR-11/eval runner, Components #17/#21, and Viva sheet` |
| 21 | `ddc8133` | `2026-11-23 12:45:35` | `chore(lint): remove 9 unused RUF100 noqa directives in stress and storage tests` |
| 22 | `ed5efab` | `2026-11-23 12:47:57` | `chore(lint): restore valid S603 and S104 noqa directives in tests` |
| 23 | `2806972` | `2026-11-23 12:56:30` | `chore(artifacts): refresh sanitized Tier-1 artifacts (558 tests, 89.49% cov, 50/50 mutation, ADR-033 stats)` |
| 24 | `378d77e` | `2026-11-23 13:03:16` | `test(control-plane): add edge-case tests lifting control_plane.py coverage >90% (all 40 modules >=80%)` |
| 25 | `ec81b25` | `2026-11-23 13:05:20` | `docs(arch-spec): update AGENTS.md, 40-module architecture diagram, and Spec v1.1 addendum` |
| 26 | `8184124` | `2026-11-23 13:16:23` | `chore(artifacts): refresh sanitized pytest.xml and coverage.xml (563 tests, 90.10% combined cov, 40/40 modules >=80%)` |
| 27 | `a7ca2ba` | `2026-11-23 13:45:39` | `fix(llm-http): handle LM Studio HTTP-200 endpoint errors and GBNF maxLength compiler drop + refine C4 prompt` |
| 28 | `b4b6a3b` | `2026-11-23 15:26:43` | `feat(tier-c-gpu): add real RTX 5090 live-GPU T2, NFR-11 (96 calls), and n=32 4-arm eval artifacts` |
| 29 | `ca39a64` | `2026-11-23 15:53:12` | `docs(tier-abc): sync all companion docs, NFR Table 7 parity, RTX 5090 study, and rebuild 11-page Report PDF v1.2` |
| 30 | `b37a9a7` | `2026-11-23 15:58:51` | `chore(artifacts): seal final 564-test, 50/50-mutation, 30-member validation-artifacts.zip (Tier A+B+C)` |
| 31 | `79010a8` | `2026-11-23 16:14:56` | `fix(post-regrade): close G5 error:None skip, startup_mac.sh --factory, and doc precision items` |
| 32 | `ac9b4c7` | `2026-11-23 17:41:57` | `feat(polish-master): enforce C901<=20 & 100% docstrings, unify EVAL->WRK, add async watchdog & 85/85 all-module mutation (577 tests, 91.13% cov)` *(historical progression commit)* |
| 33 | `75d5163` | `2026-11-23 18:13:04` | `docs(polish-master): lockstep sync all companion docs, Viva anchors (117/117), and 13-page Report PDF v1.3 to ac9b4c7` *(historical progression commit)* |
| 34 | `b639936` | `2026-11-23 18:34:52` | `fix(platform_io): type Win64 GetCurrentProcess/GetProcessMemoryInfo handles & re-seal 578-test artifacts` *(historical progression commit)* |
| 35 | `4726a27` | `2026-11-23 18:48:35` | `docs(win64-rss): lockstep sync companion docs, 118/118 Viva anchors & 13-page Report PDF v1.3 to b639936` *(historical progression commit)* |
| 36 | `96c5cf1` | `2026-11-23 19:38:17` | `feat(complete-fixes): enforce E501 & <=150 LOC, cooperative preemption, 100/100 mut & 8/8 OS-kill chaos` |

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
| **Verified Commit Baseline** | `96c5cf1` (`36` commits `b4fb191..96c5cf1`) |
| **Signature** | **`[Student Signature Required Before LMS Upload]`** |
| **Date** | `[YYYY-MM-DD — Fill Upon Signing]` |
