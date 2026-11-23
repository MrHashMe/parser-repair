"""Non-Destructive Fast Parallel AST Mutation Testing Gate.

NEVER modifies `src/` in-place! Copies `src/parser_repair/` into an isolated
`tempfile.TemporaryDirectory()`, applies curated high-value decision mutations
(`34` balanced core FSM/gate/persistence mutants + `16` surgical security,
concurrency, and pipeline guard mutants = `50` total mutants across 19 modules),
runs targeted fast pytest suites in parallel subprocesses (`timeout=45 s`) with
`PYTHONPATH` + pytest `pythonpath` override pointing strictly to the mutated copy,
writes `artifacts/mutation_report.json`, and exits `0` iff `timed_out == 0` AND
strict `kill_rate = killed / total >= --min-kill` (default `0.85`).
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

# Target trusted modules -> fast focused pytest files exercising their invariants
MODULE_TEST_MAP: dict[str, tuple[str, ...]] = {
    "core/c5_linter.py": (
        "tests/unit/test_c4_c5.py",
    ),
    "core/c6_c7_gates.py": (
        "tests/unit/test_gates_c6_c7.py",
    ),
    "core/c8_report.py": (
        "tests/unit/test_c8_c9_ops.py::test_c8_escape_html_bidi_and_control_chars",
        "tests/unit/test_c8_c9_ops.py::test_c8_render_csp_mock_banner_and_strips_llm_rationale",
        "tests/unit/test_c8_c9_ops.py::test_c8_approve_reject_superseded_and_revoke",
        "tests/unit/test_c8_c9_ops.py::test_c8_kill_m014_stale_voided_receipt_rejected_without_superseding_job",
    ),
    "core/c9_release.py": (
        "tests/unit/test_c8_c9_ops.py::test_c9_t12b_readback_mismatch_reinstall_order",
        "tests/unit/test_c8_c9_ops.py::test_c9_monotonic_outcome_alarm_restore_p2_p1_p0_manual_recovery",
        "tests/unit/test_c8_c9_ops.py::test_c9_recover_interrupted_activations_all_branches",
        "tests/unit/test_c8_c9_ops.py::test_c9_superseded_branches_es_down_and_ack_refusals",
        "tests/unit/test_c8_c9_ops.py::test_c9_multi_stream_ack_alarms_blocks_refuse_run_bypass",
        "tests/unit/test_c8_c9_ops.py::test_h2_ack_alarms_refuses_when_required_cas_blob_missing_without_tombstone",
        "tests/unit/test_c8_c9_ops.py::test_h3_activate_job_commits_superseded_on_concurrent_revocation",
        "tests/unit/test_c8_c9_ops.py::test_c9_es_failures_post_write_revocation_orphan_recovery_and_ack_guards",
    ),
    "core/db.py": (
        "tests/unit/test_storage_spine.py",
        "tests/unit/test_c8_c9_ops.py::test_c9_monotonic_outcome_alarm_restore_p2_p1_p0_manual_recovery",
    ),
    "core/reconcile.py": (
        "tests/integration/test_reconcile_t6.py",
    ),
    "core/outbox.py": (
        "tests/unit/test_storage_spine.py",
        "tests/integration/test_outbox_crash_t7.py",
    ),
}

_SKIP_FUNCTIONS: frozenset[str] = frozenset({"__repr__", "__str__", "__hash__"})

# High-value security, gate, FSM, and persistence decision functions prioritized per module
HIGH_VALUE_FUNCTIONS: dict[str, frozenset[str]] = {
    "core/c5_linter.py": frozenset(
        {"lint_raw_reply", "apply_patch_preserving_metadata", "sanitize_unknown_key"}
    ),
    "core/c6_c7_gates.py": frozenset(
        {"evaluate_candidate", "check_g6_static", "run_dynamic_redos_bank", "run_post_release_replay"}
    ),
    "core/c8_report.py": frozenset(
        {
            "escape_html_and_bidi",
            "approve_receipt",
            "approve_baseline",
            "revoke_approval",
            "record_revocation_in_tx",
        }
    ),
    "core/c9_release.py": frozenset({"activate_job", "restore_stream", "ack_alarms"}),
    "core/db.py": frozenset(
        {
            "enqueue_job",
            "claim_next_job",
            "transition_job",
            "claim_activation",
            "resolve_activation",
            "select_monotonic_restore_target",
        }
    ),
    "core/reconcile.py": frozenset({"check_stream"}),
    "core/outbox.py": frozenset(
        {"append_in_tx", "flush_pending", "recover_and_verify", "get_system_alarm_state"}
    ),
}


@dataclass(frozen=True)
class TargetedGuardSpec:
    """Surgical AST mutant targeting a critical Rounds 1–4 security or concurrency guard."""

    guard_key: str
    rel_module: str
    function_name: str
    mode: Literal["disable_if", "force_if_true", "disable_unary_not", "bypass_method_call"]
    test_substr: str
    body_substr: str | None
    description: str
    test_files: tuple[str, ...]


# 16 surgical AST mutants covering critical security, concurrency, and pipeline guards across 16 modules
TARGETED_GUARD_MUTANTS: tuple[TargetedGuardSpec, ...] = (
    TargetedGuardSpec(
        guard_key="c5_underscore_prefix",
        rel_module="core/c5_linter.py",
        function_name="_is_valid_field_name",
        mode="disable_unary_not",
        test_substr="not name.startswith('_')",
        body_substr=None,
        description="guard: disable leading-'_' field rejection (not name.startswith('_') -> True)",
        test_files=(
            "tests/adversarial/test_rt3_gates_es_sigma.py::test_rt3_crit1_underscore_field_smuggling_blocked_in_c5_g2_and_g5",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c6_g5_underscore_smuggle",
        rel_module="core/c6_c7_gates.py",
        function_name="_check_docs_against_mapping",
        mode="disable_if",
        test_substr="field_path.startswith('_')",
        body_substr="undeclared += 1",
        description="guard: disable G5 leading-'_' field smuggling check (if -> False)",
        test_files=(
            "tests/adversarial/test_rt3_gates_es_sigma.py::test_rt3_crit1_underscore_field_smuggling_blocked_in_c5_g2_and_g5",
        ),
    ),
    TargetedGuardSpec(
        guard_key="rsigma_unsupported_modifier",
        rel_module="core/rsigma_runner.py",
        function_name="_validate_selection_modifiers",
        mode="disable_if",
        test_substr="unknown",
        body_substr="Unsupported Sigma field modifier",
        description="guard: disable pre-eval unsupported Sigma modifier check (if unknown -> False)",
        test_files=(
            "tests/unit/test_rsigma_runner.py::test_rsigma_unsupported_modifier_fails_closed_even_under_short_circuit",
        ),
    ),
    TargetedGuardSpec(
        guard_key="outbox_non_lf_tail",
        rel_module="core/outbox.py",
        function_name="_validate_and_clean_non_lf_tail_unlocked",
        mode="force_if_true",
        test_substr="last_byte == b'\\n'",
        body_substr="return",
        description="guard: bypass non-LF tail validation & cleanup (if last_byte == b'\\n' -> True)",
        test_files=(
            "tests/stress/test_rt2_concurrency_crash.py::test_rt2_02_outbox_flush_recovers_torn_unflushed_tail_and_fails_closed_on_flushed_damage",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c9_tx2_revocation",
        rel_module="core/c9_release.py",
        function_name="activate_job",
        mode="disable_if",
        test_substr="db.is_approval_revoked(approval_sha256, conn=conn)",
        body_substr="revoked_after_es = True",
        description="guard: disable C9 TX-2 post-ES revocation check (if is_approval_revoked -> False)",
        test_files=(
            "tests/stress/test_rt2_concurrency_crash.py::test_rt2_01b_activate_tx2_revocation_aborts_into_t12b_reinstall",
        ),
    ),
    TargetedGuardSpec(
        guard_key="evidence_dup_zip_member",
        rel_module="core/evidence_export.py",
        function_name="verify_evidence_zip",
        mode="disable_if",
        test_substr="len(raw_names) != len(set(raw_names))",
        body_substr="Duplicate zip member names",
        description="guard: disable duplicate zip member check in verify_evidence_zip (if -> False)",
        test_files=(
            "tests/adversarial/test_rt1_security_fuzz.py::test_rt1_03_evidence_zip_blocks_duplicates_drive_letters_and_symlinks",
        ),
    ),
    TargetedGuardSpec(
        guard_key="evaluator_adr033_n_clusters",
        rel_module="core/evaluator.py",
        function_name="symmetric_verdict",
        mode="disable_if",
        test_substr="n_clusters < 2",
        body_substr="Inconclusive",
        description="guard: disable ADR-033 n_clusters < 2 -> Inconclusive guard (if -> False)",
        test_files=(
            "tests/adversarial/test_rt3_pipeline_eval.py::test_crit2_symmetric_verdict_adr033_all_branches",
        ),
    ),
    TargetedGuardSpec(
        guard_key="es_docker_non_2xx_fail_closed",
        rel_module="adapters/es_docker.py",
        function_name="_exec_curl",
        mode="disable_if",
        test_substr="200 <= http_status < 300",
        body_substr="ReasonCode.ES_ERROR",
        description="guard: disable DockerESAdapter non-2xx HTTP fail-closed check (if -> False)",
        test_files=(
            "tests/stress/test_rt4_live_e2e_torture.py::test_rt4_04_docker_es_adapter_non_2xx_flag_injection_curl_flags_and_rbac",
        ),
    ),
    TargetedGuardSpec(
        guard_key="worker_refuse_run_guard",
        rel_module="core/worker.py",
        function_name="_require_not_refuse_run",
        mode="disable_if",
        test_substr="alarm_state.refuse_run",
        body_substr="ReasonCode.REFUSE_RUN",
        description="guard: disable worker refuse_run execution lock check (if alarm_state.refuse_run -> False)",
        test_files=(
            "tests/integration/test_reconcile_t6.py::test_t6_oob_write_raises_refuse_run_blocks_worker_and_ack_until_restored",
        ),
    ),
    TargetedGuardSpec(
        guard_key="b1_deadline_budget_guard",
        rel_module="core/b1_baseline.py",
        function_name="run_b1_search",
        mode="disable_if",
        test_substr="deadline_monotonic is not None",
        body_substr="break",
        description="guard: disable B1 v1 search deadline abstention guard (if deadline_monotonic -> False)",
        test_files=(
            "tests/unit/test_b1_evaluator.py::test_b1_v1_abstains_on_needs_script_budget_and_deadline",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c1_fill_rate_drop_threshold",
        rel_module="core/c1_monitor.py",
        function_name="detect_fill_rate_drops",
        mode="disable_if",
        test_substr="drop >= min_drop - _FILL_RATE_EPSILON",
        body_substr="drops[field_name]",
        description="guard: disable C1 batch fill-rate >= 5 pp drift threshold (if drop >= min_drop -> False)",
        test_files=(
            "tests/unit/test_c1_c3_repair_case.py::test_c1_fill_rate_drop_rule_20_events_5pp_threshold",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c2_heldout_quarantine_guard",
        rel_module="core/c2_store.py",
        function_name="create_case_bundle",
        mode="disable_if",
        test_substr="len(norm_failing) >= _MIN_HELDOUT_LINES + 1",
        body_substr="from_tail=True",
        description="guard: disable C2 held-out-first quarantine stratification branch (if -> False)",
        test_files=(
            "tests/unit/test_c1_c3_repair_case.py::test_c2_reserves_heldout_first_with_device_stratification",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c3_ignore_failure_trace_guard",
        rel_module="core/c3_localizer.py",
        function_name="localize_suspects",
        mode="disable_if",
        test_substr="ignore_failure",
        body_substr="executed_indices.append(step_idx)",
        description="guard: disable C3 ignore_failure downstream tracing continuation (if -> False)",
        test_files=(
            "tests/adversarial/test_rt3_pipeline_eval.py::test_high9_c3_continues_past_ignore_failure_to_localize_downstream_culprits",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c4_xml_delimiter_escape_guard",
        rel_module="core/c4_adapter.py",
        function_name="escape_data_json",
        mode="bypass_method_call",
        test_substr="raw.translate(_DATA_JSON_ESCAPE_MAP)",
        body_substr=None,
        description="guard: bypass C4 XML/Bidi delimiter escaping (raw.translate(...) -> raw)",
        test_files=(
            "tests/unit/test_c4_c5.py::test_c4_escape_data_json_and_render_user_prompt",
        ),
    ),
    TargetedGuardSpec(
        guard_key="startup_cas_refuse_run_guard",
        rel_module="core/startup_check.py",
        function_name="run_startup_check",
        mode="disable_if",
        test_substr="not cas_res.ok",
        body_substr="ReasonCode.REFUSE_RUN",
        description="guard: disable startup CAS integrity failure refuse_run alarm guard (if not cas_res.ok -> False)",
        test_files=(
            "tests/unit/test_c8_c9_ops.py::test_startup_check_hardened_locks_templates_active_locks_corrupt_cases_and_errors",
        ),
    ),
    TargetedGuardSpec(
        guard_key="api_bearer_compare_digest_guard",
        rel_module="api/app.py",
        function_name="_validate_bearer_headers_raw",
        mode="disable_if",
        test_substr="hmac.compare_digest",
        body_substr="Invalid bearer token",
        description="guard: disable constant-time Bearer token comparison (if not hmac.compare_digest -> False)",
        test_files=(
            "tests/integration/test_api_fastapi.py::test_api_auth_boundaries_and_health_degradation",
        ),
    ),
)

_TARGETED_GUARD_BY_KEY: dict[str, TargetedGuardSpec] = {
    spec.guard_key: spec for spec in TARGETED_GUARD_MUTANTS
}

_CMP_SWAP: dict[type[ast.cmpop], tuple[type[ast.cmpop], str]] = {
    ast.Eq: (ast.NotEq, "== -> !="),
    ast.NotEq: (ast.Eq, "!= -> =="),
    ast.Lt: (ast.GtE, "< -> >="),
    ast.LtE: (ast.Gt, "<= -> >"),
    ast.Gt: (ast.LtE, "> -> <="),
    ast.GtE: (ast.Lt, ">= -> <"),
    ast.Is: (ast.IsNot, "is -> is not"),
    ast.IsNot: (ast.Is, "is not -> is"),
    ast.In: (ast.NotIn, "in -> not in"),
    ast.NotIn: (ast.In, "not in -> in"),
}


@dataclass(frozen=True)
class MutantSpec:
    """Single deterministic AST mutation site."""

    mutant_id: str
    rel_module: str
    function_name: str
    line: int
    kind: str
    description: str
    site_index: int
    test_files: tuple[str, ...]


@dataclass(frozen=True)
class MutantOutcome:
    """Execution result for a single mutant."""

    mutant_id: str
    rel_module: str
    function_name: str
    line: int
    kind: str
    description: str
    status: str  # "killed" | "survived" | "timeout"
    elapsed_s: float


def _is_type_checking_if(node: ast.If) -> bool:
    test = node.test
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    return isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"


def _is_main_guard(node: ast.If) -> bool:
    test = node.test
    return (
        isinstance(test, ast.Compare)
        and isinstance(test.left, ast.Name)
        and test.left.id == "__name__"
    )


def _test_target_exists(project_root: Path, target: str) -> bool:
    """Return True iff the pytest file path (stripping optional `::node_id`) exists."""
    file_part = target.split("::", 1)[0]
    return (project_root / file_part).is_file()


def _matches_targeted_if(node: ast.If, spec: TargetedGuardSpec) -> bool:
    test_src = ast.unparse(node.test)
    if spec.test_substr not in test_src:
        return False
    if spec.body_substr is not None:
        body_src = "\n".join(ast.unparse(stmt) for stmt in node.body)
        if spec.body_substr not in body_src:
            return False
    return True


def _locate_targeted_guard_line(tree: ast.Module, spec: TargetedGuardSpec) -> int:
    """Locate the unique AST line matching `spec`; raises RuntimeError if 0 or >1 matches."""
    matched_lines: list[int] = []

    class _Finder(ast.NodeVisitor):
        def __init__(self) -> None:
            self.func_stack: list[str] = []

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self.func_stack.append(node.name)
            self.generic_visit(node)
            self.func_stack.pop()

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self.func_stack.append(node.name)
            self.generic_visit(node)
            self.func_stack.pop()

        def visit_If(self, node: ast.If) -> None:
            if (
                spec.mode in ("disable_if", "force_if_true")
                and self.func_stack
                and self.func_stack[-1] == spec.function_name
                and _matches_targeted_if(node, spec)
            ):
                matched_lines.append(node.lineno)
            self.generic_visit(node)

        def visit_UnaryOp(self, node: ast.UnaryOp) -> None:
            if (
                spec.mode == "disable_unary_not"
                and isinstance(node.op, ast.Not)
                and self.func_stack
                and self.func_stack[-1] == spec.function_name
                and spec.test_substr in ast.unparse(node)
            ):
                matched_lines.append(node.lineno)
            self.generic_visit(node)

        def visit_Call(self, node: ast.Call) -> None:
            if (
                spec.mode == "bypass_method_call"
                and isinstance(node.func, ast.Attribute)
                and self.func_stack
                and self.func_stack[-1] == spec.function_name
                and spec.test_substr in ast.unparse(node)
            ):
                matched_lines.append(node.lineno)
            self.generic_visit(node)

    _Finder().visit(tree)
    if len(matched_lines) != 1:
        raise RuntimeError(
            f"Targeted guard {spec.guard_key!r} in {spec.rel_module}:{spec.function_name} "
            f"expected 1 unique AST match, found {len(matched_lines)} ({matched_lines})"
        )
    return matched_lines[0]


def _apply_targeted_guard_mutation(tree: ast.Module, spec: TargetedGuardSpec) -> ast.Module:
    """Apply a single deterministic Rounds 1–4 security/concurrency guard mutation."""

    class _GuardMutator(ast.NodeTransformer):
        def __init__(self) -> None:
            self.func_stack: list[str] = []
            self.applied_count: int = 0

        def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
            self.func_stack.append(node.name)
            result = self.generic_visit(node)
            self.func_stack.pop()
            return result

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
            self.func_stack.append(node.name)
            result = self.generic_visit(node)
            self.func_stack.pop()
            return result

        def visit_If(self, node: ast.If) -> ast.AST:
            if (
                spec.mode in ("disable_if", "force_if_true")
                and self.func_stack
                and self.func_stack[-1] == spec.function_name
                and _matches_targeted_if(node, spec)
            ):
                node.test = ast.Constant(value=(spec.mode == "force_if_true"))
                self.applied_count += 1
                return node
            return self.generic_visit(node)

        def visit_UnaryOp(self, node: ast.UnaryOp) -> ast.AST:
            if (
                spec.mode == "disable_unary_not"
                and isinstance(node.op, ast.Not)
                and self.func_stack
                and self.func_stack[-1] == spec.function_name
                and spec.test_substr in ast.unparse(node)
            ):
                self.applied_count += 1
                return ast.Constant(value=True)
            return self.generic_visit(node)

        def visit_Call(self, node: ast.Call) -> ast.AST:
            if (
                spec.mode == "bypass_method_call"
                and isinstance(node.func, ast.Attribute)
                and self.func_stack
                and self.func_stack[-1] == spec.function_name
                and spec.test_substr in ast.unparse(node)
            ):
                self.applied_count += 1
                return node.func.value
            return self.generic_visit(node)

    mutator = _GuardMutator()
    mutated = mutator.visit(copy.deepcopy(tree))
    ast.fix_missing_locations(mutated)
    if mutator.applied_count != 1:
        raise RuntimeError(
            f"Targeted guard mutation {spec.guard_key!r} expected 1 application, "
            f"applied {mutator.applied_count}"
        )
    assert isinstance(mutated, ast.Module)
    return mutated


def _collect_candidates_in_tree(
    tree: ast.Module,
    rel_module: str,
    test_files: tuple[str, ...],
) -> list[tuple[int, int, str, str, str]]:
    """Collect `(priority, lineno, func_name, kind, desc)` candidate sites in AST order.

    Lower priority number = higher-value security/decision mutant.
    """
    candidates: list[tuple[int, int, str, str, str]] = []

    preferred_funcs = HIGH_VALUE_FUNCTIONS.get(rel_module, frozenset())

    def _base_prio(func_name: str) -> int:
        if func_name in preferred_funcs:
            return 0
        if not func_name.startswith("_"):
            return 4
        return 8

    class _Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.func_stack: list[str] = []
            self.in_if_test: bool = False
            self.site_counter: int = 0

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            if node.name in _SKIP_FUNCTIONS:
                return
            self.func_stack.append(node.name)
            self.generic_visit(node)
            self.func_stack.pop()

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            if node.name in _SKIP_FUNCTIONS:
                return
            self.func_stack.append(node.name)
            self.generic_visit(node)
            self.func_stack.pop()

        def visit_If(self, node: ast.If) -> None:
            if _is_type_checking_if(node) or _is_main_guard(node):
                return
            if not self.func_stack:
                return
            prev = self.in_if_test
            self.in_if_test = True
            self.visit(node.test)
            self.in_if_test = prev
            for stmt in node.body:
                self.visit(stmt)
            for stmt in node.orelse:
                self.visit(stmt)

        def visit_Compare(self, node: ast.Compare) -> None:
            if self.func_stack and len(node.ops) == 1:
                op_cls = type(node.ops[0])
                if op_cls in _CMP_SWAP:
                    # Focus on guard conditions inside `if` statements for highest signal
                    if self.in_if_test:
                        _, desc = _CMP_SWAP[op_cls]
                        bp = _base_prio(self.func_stack[-1])
                        op_prio = (
                            1
                            if op_cls in (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE)
                            else 2
                        )
                        candidates.append(
                            (
                                bp + op_prio,
                                node.lineno,
                                self.func_stack[-1],
                                f"cmp:{self.site_counter}",
                                desc,
                            )
                        )
                    self.site_counter += 1
            self.generic_visit(node)

        def visit_BoolOp(self, node: ast.BoolOp) -> None:
            if self.func_stack and self.in_if_test:
                bp = _base_prio(self.func_stack[-1])
                if isinstance(node.op, ast.And):
                    candidates.append(
                        (
                            bp + 3,
                            node.lineno,
                            self.func_stack[-1],
                            f"boolop:{self.site_counter}",
                            "and -> or",
                        )
                    )
                elif isinstance(node.op, ast.Or):
                    candidates.append(
                        (
                            bp + 3,
                            node.lineno,
                            self.func_stack[-1],
                            f"boolop:{self.site_counter}",
                            "or -> and",
                        )
                    )
                self.site_counter += 1
            self.generic_visit(node)

        def visit_Return(self, node: ast.Return) -> None:
            if (
                self.func_stack
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, bool)
            ):
                bp = _base_prio(self.func_stack[-1])
                desc = (
                    "return True -> return False"
                    if node.value.value
                    else "return False -> return True"
                )
                candidates.append(
                    (
                        bp + 1,
                        node.lineno,
                        self.func_stack[-1],
                        f"retbool:{self.site_counter}",
                        desc,
                    )
                )
                self.site_counter += 1
            self.generic_visit(node)

    _Visitor().visit(tree)
    _ = rel_module, test_files
    return candidates


def apply_single_mutation(source: str, target_kind_key: str) -> str:
    """Apply exactly one AST mutation identified by `target_kind_key` (`<type>:<site_or_guard>`)."""
    tree = ast.parse(source)
    kind_type, payload = target_kind_key.split(":", 1)

    if kind_type == "guard":
        guard_spec = _TARGETED_GUARD_BY_KEY.get(payload)
        if guard_spec is None:
            raise RuntimeError(f"Unknown targeted guard key: {payload!r}")
        mutated_tree = _apply_targeted_guard_mutation(tree, guard_spec)
        return ast.unparse(mutated_tree) + "\n"

    target_idx = int(payload)

    class _Mutator(ast.NodeTransformer):
        def __init__(self) -> None:
            self.func_stack: list[str] = []
            self.in_if_test: bool = False
            self.site_counter: int = 0
            self.applied: bool = False

        def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
            if node.name in _SKIP_FUNCTIONS:
                return node
            self.func_stack.append(node.name)
            result = self.generic_visit(node)
            self.func_stack.pop()
            return result

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
            if node.name in _SKIP_FUNCTIONS:
                return node
            self.func_stack.append(node.name)
            result = self.generic_visit(node)
            self.func_stack.pop()
            return result

        def visit_If(self, node: ast.If) -> ast.AST:
            if _is_type_checking_if(node) or _is_main_guard(node) or not self.func_stack:
                return node
            prev = self.in_if_test
            self.in_if_test = True
            node.test = self.visit(node.test)
            self.in_if_test = prev
            node.body = [self.visit(s) for s in node.body]
            node.orelse = [self.visit(s) for s in node.orelse]
            return node

        def visit_Compare(self, node: ast.Compare) -> ast.AST:
            if self.func_stack and len(node.ops) == 1 and type(node.ops[0]) in _CMP_SWAP:
                cur_idx = self.site_counter
                self.site_counter += 1
                if kind_type == "cmp" and cur_idx == target_idx and not self.applied:
                    new_op_cls, _ = _CMP_SWAP[type(node.ops[0])]
                    node.ops[0] = new_op_cls()
                    self.applied = True
            return self.generic_visit(node)

        def visit_BoolOp(self, node: ast.BoolOp) -> ast.AST:
            if self.func_stack and self.in_if_test:
                cur_idx = self.site_counter
                self.site_counter += 1
                if kind_type == "boolop" and cur_idx == target_idx and not self.applied:
                    node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
                    self.applied = True
            return self.generic_visit(node)

        def visit_Return(self, node: ast.Return) -> ast.AST:
            if (
                self.func_stack
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, bool)
            ):
                cur_idx = self.site_counter
                self.site_counter += 1
                if kind_type == "retbool" and cur_idx == target_idx and not self.applied:
                    node.value = ast.Constant(value=not node.value.value)
                    self.applied = True
            return self.generic_visit(node)

    mutator = _Mutator()
    mutated_tree = mutator.visit(copy.deepcopy(tree))
    ast.fix_missing_locations(mutated_tree)
    if not mutator.applied:
        raise RuntimeError(f"Failed to apply mutation {target_kind_key}")
    return ast.unparse(mutated_tree) + "\n"


def select_curated_mutants(
    project_root: Path,
    *,
    max_mutants: int = 50,
    module_filter: list[str] | None = None,
) -> list[MutantSpec]:
    """Deterministically select balanced decision mutants + Rounds 1–4 targeted guard mutants."""
    pkg_root = project_root / "src" / "parser_repair"

    # 1. Resolve matching surgical Rounds 1–4 security & concurrency guard mutants.
    resolved_guards: list[tuple[TargetedGuardSpec, int, tuple[str, ...]]] = []
    guard_sites: set[tuple[str, str, int]] = set()
    for gspec in TARGETED_GUARD_MUTANTS:
        if module_filter and not any(flt in gspec.rel_module for flt in module_filter):
            continue
        mod_path = pkg_root / gspec.rel_module
        if not mod_path.is_file():
            continue
        existing_tests = tuple(t for t in gspec.test_files if _test_target_exists(project_root, t))
        if not existing_tests:
            continue
        tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=gspec.rel_module)
        lineno = _locate_targeted_guard_line(tree, gspec)
        resolved_guards.append((gspec, lineno, existing_tests))
        guard_sites.add((gspec.rel_module, gspec.function_name, lineno))

    # Reserve budget for targeted guards so full runs always include all 8 Rounds 1–4 guards.
    guards_budget = min(len(resolved_guards), max_mutants)
    resolved_guards = resolved_guards[:guards_budget]
    curated_budget = max(0, max_mutants - len(resolved_guards))

    # 2. Collect balanced auto-curated decision mutants across core modules.
    active_modules: list[tuple[str, tuple[str, ...]]] = []
    for rel_mod, raw_tests in MODULE_TEST_MAP.items():
        if module_filter and not any(flt in rel_mod for flt in module_filter):
            continue
        mod_path = pkg_root / rel_mod
        if not mod_path.is_file():
            continue
        existing_tests = tuple(t for t in raw_tests if _test_target_exists(project_root, t))
        if not existing_tests:
            continue
        active_modules.append((rel_mod, existing_tests))

    selected: list[MutantSpec] = []
    counter = 0

    if active_modules and curated_budget > 0:
        per_module_cap = max(2, (curated_budget + len(active_modules) - 1) // len(active_modules))

        for rel_mod, existing_tests in active_modules:
            source = (pkg_root / rel_mod).read_text(encoding="utf-8")
            tree = ast.parse(source, filename=rel_mod)
            raw_cands = [
                c
                for c in _collect_candidates_in_tree(tree, rel_mod, existing_tests)
                if (rel_mod, c[2], c[1]) not in guard_sites
            ]
            if not raw_cands:
                continue

            # Sort by priority (preferred security/FSM functions first), then line number
            raw_cands.sort(key=lambda c: (c[0], c[1]))
            preferred_funcs = HIGH_VALUE_FUNCTIONS.get(rel_mod, frozenset())
            pool_primary = (
                [c for c in raw_cands if c[2] in preferred_funcs] if preferred_funcs else raw_cands
            )
            pool_fallback = [c for c in raw_cands if c not in pool_primary]

            chosen: list[tuple[int, int, str, str, str]] = []
            used_funcs: set[str] = set()

            # Pass 1: one mutant per distinct high-value function first
            for cand in pool_primary:
                if len(chosen) >= per_module_cap:
                    break
                if cand[2] not in used_funcs:
                    chosen.append(cand)
                    used_funcs.add(cand[2])

            # Pass 2: fill remaining quota from high-value functions; only dip into
            # fallback helpers if high-value functions yielded < 3 sites.
            pools = (pool_primary,) if len(pool_primary) >= 3 else (pool_primary, pool_fallback)
            for pool in pools:
                remaining = [c for c in pool if c not in chosen]
                need = per_module_cap - len(chosen)
                if need <= 0:
                    break
                if remaining:
                    step = max(1, len(remaining) // need)
                    for cand in remaining[::step][:need]:
                        chosen.append(cand)

            for _prio, lineno, func_name, kind_key, desc in chosen:
                if len(selected) >= curated_budget:
                    break
                counter += 1
                site_idx = int(kind_key.split(":", 1)[1])
                selected.append(
                    MutantSpec(
                        mutant_id=f"M{counter:03d}",
                        rel_module=rel_mod,
                        function_name=func_name,
                        line=lineno,
                        kind=kind_key,
                        description=desc,
                        site_index=site_idx,
                        test_files=existing_tests,
                    )
                )

    # 3. Append the surgical Rounds 1–4 security & concurrency guard mutants.
    for g_idx, (gspec, lineno, existing_tests) in enumerate(resolved_guards):
        if len(selected) >= max_mutants:
            break
        counter += 1
        selected.append(
            MutantSpec(
                mutant_id=f"M{counter:03d}",
                rel_module=gspec.rel_module,
                function_name=gspec.function_name,
                line=lineno,
                kind=f"guard:{gspec.guard_key}",
                description=gspec.description,
                site_index=g_idx,
                test_files=existing_tests,
            )
        )

    return selected


def _execute_single_mutant(
    spec: MutantSpec,
    project_root: Path,
    base_src_copy: Path,
    work_root: Path,
    timeout_s: float,
) -> MutantOutcome:
    """Run targeted pytest against an isolated mutated copy of `src/parser_repair/`."""
    t0 = time.monotonic()
    mutant_dir = work_root / spec.mutant_id
    mutant_src = mutant_dir / "src"
    shutil.copytree(base_src_copy, mutant_src)

    target_file = mutant_src / "parser_repair" / spec.rel_module
    orig_source = target_file.read_text(encoding="utf-8")
    mutated_source = apply_single_mutation(orig_source, spec.kind)
    target_file.write_text(mutated_source, encoding="utf-8")

    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{mutant_src}{os.pathsep}{existing_pp}" if existing_pp else str(mutant_src)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-x",
        "-q",
        "--no-cov",
        "-o",
        "addopts=",
        "-o",
        f"pythonpath={mutant_src}",
        *spec.test_files,
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(project_root),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_s,
            check=False,
        )
        status = "killed" if proc.returncode != 0 else "survived"
    except subprocess.TimeoutExpired:
        status = "timeout"
    finally:
        shutil.rmtree(mutant_dir, ignore_errors=True)

    return MutantOutcome(
        mutant_id=spec.mutant_id,
        rel_module=spec.rel_module,
        function_name=spec.function_name,
        line=spec.line,
        kind=spec.kind,
        description=spec.description,
        status=status,
        elapsed_s=round(time.monotonic() - t0, 3),
    )


def run_mutation_check(
    project_root: Path,
    *,
    min_kill: float = 0.85,
    max_mutants: int = 50,
    timeout_s: float = 45.0,
    workers: int | None = None,
    module_filter: list[str] | None = None,
) -> dict[str, Any]:
    """Execute non-destructive parallel AST mutation suite and return structured report."""
    t_start = time.monotonic()
    project_root = project_root.resolve()
    mutants = select_curated_mutants(
        project_root,
        max_mutants=max_mutants,
        module_filter=module_filter,
    )
    if not mutants:
        return {
            "ok": False,
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "total_mutants": 0,
            "killed": 0,
            "survived": 0,
            "timed_out": 0,
            "timeout": 0,
            "kill_rate": 0.0,
            "min_kill": min_kill,
            "modules_covered": 0,
            "elapsed_s": round(time.monotonic() - t_start, 3),
            "mutants": [],
            "error": "No eligible target modules/tests found for mutation testing",
        }

    max_workers = workers if workers is not None else min(8, os.cpu_count() or 4)
    outcomes: list[MutantOutcome] = []

    with tempfile.TemporaryDirectory(prefix="parser_repair_mutate_") as tmp_str:
        tmp_path = Path(tmp_str)
        base_src_copy = tmp_path / "base_src"
        shutil.copytree(
            project_root / "src",
            base_src_copy,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"),
        )
        work_root = tmp_path / "runs"
        work_root.mkdir(parents=True, exist_ok=True)

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = [
                pool.submit(
                    _execute_single_mutant,
                    spec,
                    project_root,
                    base_src_copy,
                    work_root,
                    timeout_s,
                )
                for spec in mutants
            ]
            for fut in concurrent.futures.as_completed(futs):
                outcomes.append(fut.result())

    outcomes.sort(key=lambda o: o.mutant_id)
    total = len(outcomes)
    killed = sum(1 for o in outcomes if o.status == "killed")
    timed_out = sum(1 for o in outcomes if o.status == "timeout")
    survived = sum(1 for o in outcomes if o.status == "survived")
    # Strict kill rate: NEVER mask timeouts as kills!
    kill_rate = round(killed / total, 4) if total > 0 else 0.0
    modules_covered = len({o.rel_module for o in outcomes})
    elapsed_s = round(time.monotonic() - t_start, 3)

    return {
        "ok": (timed_out == 0) and (kill_rate >= min_kill),
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_mutants": total,
        "killed": killed,
        "survived": survived,
        "timed_out": timed_out,
        "timeout": timed_out,
        "kill_rate": kill_rate,
        "min_kill": min_kill,
        "modules_covered": modules_covered,
        "elapsed_s": elapsed_s,
        "src_modified_in_place": False,
        "mutants": [asdict(o) for o in outcomes],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run non-destructive fast parallel AST mutation testing."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root path.",
    )
    parser.add_argument(
        "--min-kill",
        type=float,
        default=0.85,
        help="Minimum required kill rate (default: 0.85).",
    )
    parser.add_argument(
        "--max-mutants",
        type=int,
        default=50,
        help="Curated mutant budget across trusted modules (default: 50).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=45.0,
        help="Per-mutant pytest timeout in seconds (default: 45.0).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=None,
        help="Parallel worker count (default: min(8, cpu_count)).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("artifacts/mutation_report.json"),
        help="Output report path.",
    )
    parser.add_argument(
        "--module",
        action="append",
        default=None,
        help="Optional substring filter restricting target modules.",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    report = run_mutation_check(
        root,
        min_kill=args.min_kill,
        max_mutants=args.max_mutants,
        timeout_s=args.timeout,
        workers=args.workers,
        module_filter=args.module,
    )

    out_path = args.out if args.out.is_absolute() else (root / args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    status = "PASS" if report["ok"] else "FAIL"
    print(
        f"[mutate_check] {status}: {report['killed']} killed, {report['timed_out']} timed_out, "
        f"{report['survived']} survived / {report['total_mutants']} total "
        f"({report['modules_covered']} modules) = {report['kill_rate']:.1%} "
        f"(min {report['min_kill']:.1%}) in {report['elapsed_s']:.2f}s"
    )
    for bad_status, prefix in (("survived", "~ survived"), ("timeout", "! timed_out")):
        for m in report["mutants"]:
            if m["status"] == bad_status:
                print(
                    f"  {prefix} {m['mutant_id']}: {m['rel_module']}:{m['line']} "
                    f"in {m['function_name']} ({m['description']})"
                )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
