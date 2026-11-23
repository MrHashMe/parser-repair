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
| **Google Antigravity IDE / Multi-Agent Swarm** | Claude & Gemini family models orchestrated across specialized worker roles | Spec-first planning (`docs/IMPLEMENTATION_PLAN.md`, `docs/IMPLEMENTATION_SPEC.md`), disjoint parallel implementation (`w1`–`w6`), independent adversarial red-teaming (`impl-redteam`), parallel defect remediation (`fix-core-api-cli`, `fix-iac-tools-figs`), and companion documentation/report synthesis (`w7-repo-docs`, `w8-impl-report`). |
| **Static & Automated Verification Gatekeepers** *(Deterministic — Zero AI)* | `pytest`, `pytest-cov`, `ruff`, `mypy --strict`, `tools/ast_check.py`, `tools/lints.py`, `tools/mutate_check.py`, `tools/validate_iac.py`, `tools/sbom_and_audit.py`, `tools/verify_submission.py`, `scripts/chaos_break_test.py` | Independent deterministic verification of every generated line against the 16 immutable upstream contracts in `docs/specs/`. |

---

## 2. Multi-Stage Verified Engineering Workflow

No AI-generated output was accepted on trust. Every stage followed a **Spec -> Disjoint Implementation -> Adversarial Red-Team -> Independent Verification** loop:

1. **Stage A — Specification & Pre-Code Red-Teaming (`b4fb191`):**
   - Froze all 16 immutable upstream files in [`docs/specs/`](specs/) (`schema.sql`, `allowlist-1.0.0.json`, 14 Draft 2020-12 JSON Schemas) plus `PROPOSAL_FIXED.md` (`v2.2`) and `ARCHITECTURE_FIXED.md` (`v3.1`).
   - Authored [`docs/IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md) (`v1.1`, red-team hardened against live SQLite/schema/Windows host probes) and [`docs/IMPLEMENTATION_SPEC.md`](IMPLEMENTATION_SPEC.md) (`v1.0`) locking every module signature, layer edge, HTTP status, and error code before writing application code.
2. **Stage B — Disjoint 6-Worker Parallel Build (`227870a..644e619`):**
   - Partitioned all 38 source modules, 21 test modules, IaC manifests, and 7 verification tools across 6 workers with strict non-overlapping file ownership (`w1-storage-spine`, `w2-adapters-fixtures`, `w3-pipeline-c1-c5`, `w4-gates-b1-eval`, `w5-release-api-cli`, `w6-iac-tools-chaos`).
3. **Wave B3 — Independent Adversarial Red-Team & Remediation (`c86f4a4`):**
   - Dispatched a dedicated read-only red-team auditor (`impl-redteam`) to attack the integrated codebase across security boundaries, SQLite transactions, API auth/validation, IaC isolation, benchmark validity, and figure typography.
   - Identified **22 real defects** (`C1–C3`, `H1–H7`, `M1–M7`, `L1–L5`) — including `delete-expired` path traversal confinement (`H1`), required CAS digest checks on `ack_alarms` (`H2`), `commit-before-raise` on concurrent revocation (`H3`), strict `search_pass` vs `held_out` isolation (`H4`), HTTP oversize -> `C5` routing (`H5`), fail-closed `approve` when `sandbox-es` errors (`H7`), honest wall-clock mock timings + Attempt-1 `C5` retry cases (`C3`), and visual collision fixes across `fig1..fig4` (`M1`).
   - Resolved all 22 defects via 2 disjoint remediation workers (`fix-core-api-cli`, `fix-iac-tools-figs`), lifting branch+line coverage to **`87.07%`** (all 38 modules `>= 80%`) and AST mutation kill rate to **`34/34 (100.0%)`**.
4. **Stage C — Artifact Verification & Documentation Packaging (`0b83d45` + Docs):**
   - Executed the full offline suite (`python tools/tasks.py all` + `python tools/tasks.py demo`): **`360/360` tests**, **`0` ruff/mypy/AST/lint/IaC errors**, **`6/6` Chaos drills**, **`50` SBOM components (`18/18` pins)**, **`7/7` live demo (`16.00s`)**, and strict [`artifacts/validation-artifacts.zip`](../artifacts/validation-artifacts.zip) (`743,712 B`, `0` errors / `0` warnings).

---

## 3. Complete Auditable Git Commit Trail (`b4fb191..0b83d45`)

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
