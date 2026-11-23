# Contribution & AI Usage Declaration (`MAAI-7102-002`)

**Course:** `MAAI-7102-002` — Systems Engineering for Applied AI (MBZUAI MSc Applied AI)  
**Project:** `parser-repair` (`v1.0.0`) — AI-Assisted Security-Log Parser Repair Workbench  
**Student:** Ahmed Mohamed Alhashmi · **Student ID:** `26021248`  
**Instructor:** Professor Manzoor · **Submission Date:** `2026-11-23`

---

## 1. Transparent Declaration of AI Tools & Models Used

In full accordance with MBZUAI academic integrity guidelines and Professor Manzoor's Lecture 03 principle (*"AI generates code, you own software — self-review is not independent verification"*), AI engineering assistants were used systematically during design verification, implementation, adversarial red-teaming, and documentation:

| Tool / Platform | Models / Roles Used | Scope of Assistance |
|---|---|---|
| **Google Antigravity IDE / Multi-Agent Swarm** | Claude & Gemini family models orchestrated across specialized worker roles | Spec-first planning (`docs/IMPLEMENTATION_PLAN.md`, `docs/IMPLEMENTATION_SPEC.md`), disjoint parallel implementation (`w1`–`w6`), Wave B3 red-teaming (`impl-redteam`, `fix-core-api-cli`, `fix-iac-tools-figs`), 5 orthogonal post-implementation stress-testing & red-team hardening rounds (`RT1–RT5`: security fuzzing, concurrency/crash, AI gates/ES/Sigma, black-box live loopback/socket/AST/IaC meta-security, 5-cycle soak + 42-mutant expansion), and companion documentation/report synthesis. |
| **Static & Automated Verification Gatekeepers** *(Deterministic — Zero AI)* | `pytest`, `pytest-cov`, `ruff`, `mypy --strict`, `tools/ast_check.py`, `tools/lints.py`, `tools/mutate_check.py`, `tools/validate_iac.py`, `tools/sbom_and_audit.py`, `tools/verify_submission.py`, `scripts/chaos_break_test.py` | Independent deterministic verification of every generated line against the 16 immutable upstream contracts in `docs/specs/`. |

---

## 2. Multi-Stage Verified Engineering Workflow

No AI-generated output was accepted on trust. Every stage followed a **Spec -> Disjoint Implementation -> Independent Adversarial Red-Team -> Deterministic Verification** loop:

1. **Stage A — Specification & Pre-Code Red-Teaming (`b4fb191`):**
   - Froze all 16 immutable upstream files in [`docs/specs/`](specs/) (`schema.sql`, `allowlist-1.0.0.json`, 14 Draft 2020-12 JSON Schemas) plus `PROPOSAL_FIXED.md` (`v2.2`) and `ARCHITECTURE_FIXED.md` (`v3.1`).
   - Authored [`docs/IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md) (`v1.1`, red-team hardened against live SQLite/schema/Windows host probes) and [`docs/IMPLEMENTATION_SPEC.md`](IMPLEMENTATION_SPEC.md) (`v1.0`) locking every module signature, layer edge, HTTP status, and error code before writing application code.
2. **Stage B — Disjoint 6-Worker Parallel Build (`227870a..644e619`):**
   - Partitioned all 38 source modules, initial test suites (`341` tests), IaC manifests, and 7 verification tools across 6 workers with strict non-overlapping file ownership (`w1-storage-spine`, `w2-adapters-fixtures`, `w3-pipeline-c1-c5`, `w4-gates-b1-eval`, `w5-release-api-cli`, `w6-iac-tools-chaos`).
3. **Wave B3 — Independent Implementation Red-Team & Remediation (`c86f4a4`, `0b83d45`, `6e88b21`):**
   - Dispatched a dedicated read-only red-team auditor (`impl-redteam`) to attack the integrated codebase across security boundaries, SQLite transactions, API auth/validation, IaC isolation, benchmark validity, and figure typography.
   - Identified and fixed **22 real defects** (`C1–C3`, `H1–H7`, `M1–M7`, `L1–L5` — `delete-expired` path confinement, `ack` CAS digests, concurrent revocation commit-before-raise, `search_pass` vs `held_out` split, HTTP oversize -> `C5`, fail-closed `approve`, honest wall-clock timings, figure typography), expanding tests from `341 -> 360` at the historical Wave B3 baseline.
4. **Stage D — 5-Round Post-Implementation Orthogonal Stress-Testing & Hardening (`0660a1b..c992156`, `+61` Real Defects + `1` Mutation Gap Closed, `+100` Permanent Tests `360 -> 460`):**
   - **Round 1 (`0660a1b`, `afcbf58`) — Offensive Security, Fuzzing & Injection:** 362 live fuzz cases closed **15 exploits** (API backup/export containment, C5+C6 ReDoS & Grok billion-laughs cap, Zip-Slip/duplicate zip members, C5 `RecursionError`/`1e400`/surrogate & worker deadlock net, MockES errors, non-ASCII Bearer 500, pre-body auth + `1 MiB` body cap, portable evidence zip raw-log/rationale redaction, loopback `Host` header + security headers, `$ -> \Z` schema anchor) + **26 tests** (`tests/adversarial/test_rt1_security_fuzz.py`).
   - **Round 2 (`121a8bf`) — Concurrency, ACID Crash-Recovery & Scale:** 12/16-thread, 2-process, and 1,000-log torture closed **10 bugs** (`activate` vs `revoke` TX-2 TOCTOU, non-LF torn-tail outbox self-heal/fail-closed, `activation.lock -> outbox.lock` snapshot atomicity, `reconcile` locking, Win32 `kernel32.LockFileEx`, lock-free `os.link` CAS, `startup_check` active-lock awareness, `var/cases/*.json` CAS digests, atomic `.tmp_snapshot_*` staging, `COUNT(*)`/`--offset`/cached `resolve_commit_sha()`) + **11 tests** (`tests/stress/test_rt2_concurrency_crash.py`).
   - **Round 3 (`dee3e45`) — AI Gates Evasion, 10-Processor Fidelity, Sigma & Stats:** 5 domain-adversarial tracks closed **20 bugs** (`_`-prefix field smuggling in G2/G5/C5, `ADR-033` `symmetric_verdict`, Java `date` `SSSSSS` `re.error`, G5 scalar-on-object/calendar/int-width/port checks, G2 empty-oracle evasion, G6 broadened-capture & Thompson ReDoS, `RSigmaRunner` full-span tokenizer/modifiers/keywords, `MockES` dotted-vs-nested shadowing + `if`/`on_failure` + 10-processor fidelity, C3 `ignore_failure`, C2 date/port rewrite, C1/C3 spurious critical fields, Attempt-2 `CASE_TOO_LONG` telemetry) + **19 tests** (`tests/adversarial/test_rt3_gates_es_sigma.py`, `test_rt3_pipeline_eval.py`).
   - **Round 4 (`a9a0f70`) — Black-Box Live Loopback HTTP/CLI, Socket/Command Torture & Meta-Security:** Live `uvicorn` + subprocess CLI dual-mode + hostile `ThreadingHTTPServer` + 60 AST/IaC evasion probes closed **16 bugs** (`Dockerfile` wheel/`project_root` boot, `scan -> CaseBundle` materialization, `DockerESAdapter` non-2xx fail-closed + container-flag + RBAC, `HttpLLMAdapter` Slowloris deadline + null telemetry, corrupt 0-byte/garbage SQLite fail-closed, CLI URL quoting + 3xx + `--offset` + DTO parity, `verify_archive_manifest` Zip-Slip/duplicate/symlink hardening, **`17` `ast_check.py`** + **`11` `validate_iac.py`** evasions, `compose.yaml` ES healthcheck & `mock-llm` `do_POST`, `--allow-network` SBOM, CI lockfile & 8-stage `tasks.py all`) + **41 tests** (`tests/stress/test_rt4_live_e2e_torture.py`, `tests/unit/test_tools_and_iac.py`).
   - **Round 5 (`c992156`) — 5-Cycle Persistent Multi-Stream Soak, 42-Mutant Expansion & Final Verification:** Verified 5 continuous ASA+Fortinet+OOB+rollback+cold-restart cycles with 0 FD leaks, expanded AST mutation from 34 -> **42** mutants (adding 8 surgical Rounds 1–4 security/concurrency guards `M035–M042` and closing 1 short-circuit Sigma mutation gap), added **3 tests** (`tests/stress/test_rt5_full_soak.py`, `tests/unit/test_rsigma_runner.py`), and regenerated all verified artifacts via the 8-stage `python tools/tasks.py all` pipeline: **`460/460` tests**, **`85.33%`** combined coverage (`88.64%` line / `77.75%` branch; min module `78.78%`), **`42/42 (100.0%)`** mutation kill (`25.53 s`), **`6/6`** Chaos (`5.44 s`), **`7/7`** live demo (`10.39 s`), **`50`** SBOM components (`18/18` pins), and strict [`artifacts/validation-artifacts.zip`](../artifacts/validation-artifacts.zip) (`754,552 B`, `sha256:6dac65b4...2414e`, `manifest_sha256: sha256:ee0bb845...7e38e`, `0` errors / `0` warnings).

---

## 3. Complete Auditable Git Commit Trail (`b4fb191..c992156`, 16 Commits)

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

---

## 4. Student Ownership & Mandatory Pre-Submission Manual Checklist

As the sole student author (`Ahmed Mohamed Alhashmi`, `26021248`), I take **100% technical, academic, and ethical ownership** of the submitted architecture, source code, tests, security boundaries, and empirical claims, and I am prepared to explain and defend any module or design decision during the M6 Viva Defense.

### Explicit Manual Actions Required Before Final LMS Upload
- [ ] **Screen-Capture Demo Video:** Manually record the 7.5-minute walkthrough (`artifacts/demo_walkthrough_7m30s.mp4`) following [`docs/DEMO_SCRIPT.md`](DEMO_SCRIPT.md) while running `python scripts/run_live_demo.py`.
- [ ] **Tier-2 Hardware Execution (Optional if M5 Max Available):** Execute Steps `M1–M7` in [`README.md`](../README.md#9-tier-2-apple-silicon-macbook-pro-m5-max-runbook-pending-mac-execution) on Apple Silicon MacBook Pro M5 Max, OR retain all explicit `[PENDING MAC EXECUTION]` honesty labels as currently packaged.
- [ ] **Final Review & Physical/Digital Student Signature:** Review all deliverables and sign the attestation block below prior to LMS upload.

---

## 5. Student Attestation Block

> I, **Ahmed Mohamed Alhashmi** (Student ID: **`26021248`**), attest that:
> 1. All AI tools used during the development of `parser-repair` (`MAAI-7102-002`) are accurately disclosed above.
> 2. Every reported Tier-1 verification metric was independently executed and verified on disk without fabrication, and every mocked component and unexecuted Tier-2 MacBook Pro M5 Max benchmark is explicitly and honestly labeled.
> 3. I understand every architectural decision, security invariant, and source module in this repository and assume full responsibility for defending them in the M6 Viva Defense.

| Field | Value |
|---|---|
| **Student Full Name** | Ahmed Mohamed Alhashmi |
| **Student ID** | `26021248` |
| **Course** | `MAAI-7102-002` — Systems Engineering for Applied AI (MBZUAI) |
| **Signature** | **`[Student Signature Required Before LMS Upload]`** |
| **Date** | `[YYYY-MM-DD — Fill Upon Signing]` |
