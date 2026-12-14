"""Run a curated sample of AST mutations against temporary source copies.

A kill requires a passing baseline and a matching test's call-phase assertion
under the mutated source. The gate requires zero invalid runs, zero timeouts,
and at least the selected minimum kill fraction (default 85%). The JSON report
records the source digest, sampling counts and evidence for each outcome.
"""

from __future__ import annotations

import argparse
import ast
import builtins
import concurrent.futures
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import pytest

# Target trusted modules -> fast focused pytest files exercising their invariants
_CLI_LIFECYCLE = "tests/e2e/test_e2e_asa_lifecycle.py::test_e2e_cli_subcommands_direct_mode"
MODULE_TEST_MAP: dict[str, tuple[str, ...]] = {
    "core/c5_linter.py": (
        "tests/unit/test_c4_c5.py",
    ),
    "core/c6_c7_gates.py": (
        _CLI_LIFECYCLE,
        "tests/adversarial/test_rt3_gates_es_sigma.py::test_rt3_high4_g6_broadened_captures_and_thompson_prefixed_redos",
        "tests/unit/test_gates_c6_c7.py",
    ),
    "core/c8_report.py": (
        _CLI_LIFECYCLE,
        "tests/unit/test_c8_c9_ops.py::test_c8_escape_html_bidi_and_control_chars",
        "tests/unit/test_c8_c9_ops.py::test_c8_render_csp_mock_banner_and_strips_llm_rationale",
        "tests/unit/test_c8_c9_ops.py::test_c8_approve_reject_superseded_and_revoke",
        "tests/unit/test_c8_c9_ops.py::test_c8_kill_m014_stale_voided_receipt_rejected_without_superseding_job",
    ),
    "core/c9_release.py": (
        "tests/unit/test_c8_c9_ops.py::test_c9_superseded_branches_es_down_and_ack_refusals",
        "tests/unit/test_c8_c9_ops.py::test_c9_es_failures_post_write_revocation_orphan_recovery_and_ack_guards",
        "tests/unit/test_c8_c9_ops.py::test_c9_multi_stream_ack_alarms_blocks_refuse_run_bypass",
        "tests/unit/test_c8_c9_ops.py::test_c9_t12b_readback_mismatch_reinstall_order",
        "tests/unit/test_c8_c9_ops.py::test_c9_monotonic_outcome_alarm_restore_p2_p1_p0_manual_recovery",
        "tests/unit/test_c8_c9_ops.py::test_c9_recover_interrupted_activations_all_branches",
        "tests/unit/test_c8_c9_ops.py::test_h2_ack_alarms_refuses_when_required_cas_blob_missing_without_tombstone",
        "tests/unit/test_c8_c9_ops.py::test_h3_activate_job_commits_superseded_on_concurrent_revocation",
        "tests/unit/test_c8_c9_ops.py::test_c9_post_release_c7_error_still_runs_backup_and_returns_activated",
        "tests/unit/test_c8_c9_ops.py::test_c9_release_without_old_lines_or_a_runnable_replay_alarms",
        "tests/unit/test_c8_c9_ops.py::test_c9_real_node_refuses_a_receipt_measured_on_simulated_engines",
        "tests/unit/test_c8_c9_ops.py::test_c9_refuses_a_receipt_whose_inputs_changed_since_it_was_measured",
    ),
    "core/db.py": (
        _CLI_LIFECYCLE,
        "tests/unit/test_storage_spine.py",
        "tests/unit/test_c8_c9_ops.py::test_c9_monotonic_outcome_alarm_restore_p2_p1_p0_manual_recovery",
    ),
    "core/reconcile.py": (
        "tests/integration/test_reconcile_t6.py",
    ),
    "core/outbox.py": (
        "tests/unit/test_storage_spine.py",
        "tests/integration/test_outbox_crash_t7.py",
        "tests/stress/test_rt2_concurrency_crash.py::test_rt2_02_outbox_flush_recovers_torn_unflushed_tail_and_fails_closed_on_flushed_damage",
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


# 72 surgical AST mutants covering critical security, concurrency, and pipeline guards across all 34 functional modules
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
            "tests/unit/test_tools_and_iac.py::test_verify_archive_manifest_blocks_zip_slip_duplicates_symlinks_and_corrupt_files",
        ),
    ),
    TargetedGuardSpec(
        guard_key="evidence_redact_llm_rationale",
        rel_module="core/evidence_export.py",
        function_name="_redact_exported_cas_doc",
        mode="disable_if",
        test_substr="schema_name == 'PatchProposal v1'",
        body_substr="[REDACTED]",
        description="guard: disable LLM explanation redaction in exported evidence zip (if -> False)",
        test_files=(
            "tests/adversarial/test_rt1_security_fuzz.py::test_rt1_08_evidence_zip_redacts_heldout_raw_logs_and_llm_rationale",
        ),
    ),
    TargetedGuardSpec(
        guard_key="evaluator_adr033_n_clusters",
        rel_module="core/evaluator.py",
        function_name="symmetric_verdict_reason",
        mode="disable_if",
        test_substr="n_clusters < 2",
        body_substr="below_min_clusters_k2",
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
        guard_key="es_docker_tls_ca_cert_guard",
        rel_module="adapters/es_docker.py",
        function_name="DockerESAdapter._exec_curl",
        mode="force_if_true",
        test_substr="self._allow_insecure_tls",
        body_substr="tls_args = ['-k']",
        description="guard: bypass fail-closed TLS CA certificate requirement (elif allow_insecure_tls -> True)",
        test_files=(
            "tests/unit/test_adapters.py::test_docker_es_adapter_tls_fails_closed_without_ca_cert",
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
        guard_key="worker_memory_ceiling_guard",
        rel_module="core/worker.py",
        function_name="_MemoryWatchdog._poll_once",
        mode="disable_if",
        test_substr="used > self._ceiling_bytes",
        body_substr="self._breach_event.set()",
        description="guard: disable worker async memory ceiling latch (if used > ceiling -> False)",
        test_files=(
            "tests/unit/test_c8_c9_ops.py::test_worker_async_memory_watchdog_breach_mid_call_and_zero_thread_leak",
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
        guard_key="c4_retry_feedback_closed_tokens_guard",
        rel_module="core/c4_adapter.py",
        function_name="format_retry_feedback",
        mode="disable_if",
        test_substr="raw_code not in _VALID_FEEDBACK_TOKENS",
        body_substr="continue",
        description="guard: disable C4 retry feedback closed reason-code filter (if -> False)",
        test_files=(
            "tests/unit/test_c4_c5.py::test_h4_gate_feedback_tokens_consistent_in_c4_adapter_and_repair_case",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c4_job_time_limit_guard",
        rel_module="core/c4_adapter.py",
        function_name="invoke_c4",
        mode="disable_if",
        test_substr="remaining_s < timeout_s",
        body_substr="cut_by_job_limit",
        description="guard: disable the cut of a model call at the job's time limit (if remaining_s < timeout_s -> False)",
        test_files=(
            "tests/unit/test_worker_and_control_plane.py::test_c4_call_never_waits_past_the_jobs_time_limit",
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
            "tests/unit/test_evidence_integrity.py::test_request_header_policy_without_transport",
        ),
    ),
    TargetedGuardSpec(
        guard_key="api_loopback_host_header_guard",
        rel_module="api/app.py",
        function_name="_is_allowed_loopback_host_header",
        mode="force_if_true",
        test_substr="allow_testserver and host_part == 'testserver'",
        body_substr="return True",
        description="guard: bypass loopback Host header DNS-rebinding check (if -> True)",
        test_files=(
            "tests/unit/test_evidence_integrity.py::test_request_header_policy_without_transport",
        ),
    ),
    TargetedGuardSpec(
        guard_key="errors_conflict_409_mapping",
        rel_module="errors.py",
        function_name="default_http_status",
        mode="disable_if",
        test_substr="code in _CONFLICT_409_CODES",
        body_substr="return 409",
        description="guard: disable HTTP 409 conflict status mapping for closed ReasonCodes (if -> False)",
        test_files=(
            "tests/unit/test_storage_spine.py::test_errors_taxonomy_and_http_mappings",
        ),
    ),
    TargetedGuardSpec(
        guard_key="errors_unavailable_503_mapping",
        rel_module="errors.py",
        function_name="default_http_status",
        mode="disable_if",
        test_substr="code in _UNAVAILABLE_503_CODES",
        body_substr="return 503",
        description="guard: disable HTTP 503 unavailable status mapping for closed ReasonCodes (if -> False)",
        test_files=(
            "tests/unit/test_storage_spine.py::test_errors_taxonomy_and_http_mappings",
        ),
    ),
    TargetedGuardSpec(
        guard_key="config_loopback_url_guard",
        rel_module="config.py",
        function_name="validate_loopback_url",
        mode="disable_if",
        test_substr="host not in allowed_hosts",
        body_substr="loopback host",
        description="guard: disable ADR-018 non-loopback URL rejection (if -> False)",
        test_files=(
            "tests/unit/test_storage_spine.py::test_config_from_env_and_loopback_guards",
        ),
    ),
    TargetedGuardSpec(
        guard_key="config_loopback_bind_host_guard",
        rel_module="config.py",
        function_name="WorkbenchConfig.__post_init__",
        mode="disable_if",
        test_substr="self.bind_host not in _LOOPBACK_HOSTS",
        body_substr="Non-loopback bind_host",
        description="guard: disable ADR-018/ADR-030 non-loopback bind_host rejection (if -> False)",
        test_files=(
            "tests/unit/test_storage_spine.py::test_config_from_env_and_loopback_guards",
        ),
    ),
    TargetedGuardSpec(
        guard_key="platform_io_secret_0600_guard",
        rel_module="core/platform_io.py",
        function_name="check_secret_file_permissions",
        mode="disable_if",
        test_substr="mode & 63",
        body_substr="Secret file permissions must be 0600",
        description="guard: disable POSIX 0600 secret permission enforcement (if mode & 0o077 -> False)",
        test_files=(
            "tests/unit/test_storage_spine.py::test_check_secret_file_permissions_windows_and_posix_monkeypatch",
        ),
    ),
    TargetedGuardSpec(
        guard_key="platform_io_unc_path_guard",
        rel_module="core/platform_io.py",
        function_name="resolve_contained_dir",
        mode="disable_if",
        test_substr="raw.startswith(('\\\\\\\\', '//'))",
        body_substr="UNC path",
        description="guard: disable UNC path rejection in resolve_contained_dir (if -> False)",
        test_files=(
            "tests/unit/test_storage_spine.py::test_durable_fsync_and_posix_relpath",
        ),
    ),
    TargetedGuardSpec(
        guard_key="grok_mapping_scalar_conflict_guard",
        rel_module="core/grok_mapping.py",
        function_name="lookup_mapping_field",
        mode="disable_if",
        test_substr="entry_type not in ('object', 'nested')",
        body_substr="return (None, is_strict, entry_type)",
        description="guard: disable object-on-scalar mapping conflict detection (if -> False)",
        test_files=(
            "tests/unit/test_adapters.py::test_grok_mapping_canonical_macros_validators_and_helpers",
        ),
    ),
    TargetedGuardSpec(
        guard_key="grok_mapping_es_port_range_guard",
        rel_module="core/grok_mapping.py",
        function_name="_validate_es_int_reason",
        mode="disable_if",
        test_substr="0 <= value <= 65535",
        body_substr="TCP/UDP port range",
        description="guard: disable ES mapping TCP/UDP port [0, 65535] bounds check (if -> False)",
        test_files=(
            "tests/unit/test_adapters.py::test_grok_mapping_canonical_macros_validators_and_helpers",
        ),
    ),
    TargetedGuardSpec(
        guard_key="schemas_json_depth_guard",
        rel_module="core/schemas.py",
        function_name="check_json_depth",
        mode="disable_if",
        test_substr="depth > max_depth",
        body_substr="ReasonCode.SCHEMA_VIOLATION",
        description="guard: disable Layer-0 iterative JSON nesting depth ceiling (if depth > max_depth -> False)",
        test_files=(
            "tests/unit/test_storage_spine.py::test_check_json_depth_guard_and_config_compose_fields",
        ),
    ),
    TargetedGuardSpec(
        guard_key="schemas_strict_pattern_ecma_end_guard",
        rel_module="core/schemas.py",
        function_name="_strict_pattern_validator",
        mode="disable_if",
        test_substr="re.search(strict_pat, instance) is None",
        body_substr="ValidationError",
        description="guard: disable ECMA-262 strict end-of-string pattern anchor check (if -> False)",
        test_files=(
            "tests/adversarial/test_rt1_security_fuzz.py::test_rt1_15_schema_registry_rejects_trailing_newline_on_anchored_patterns",
        ),
    ),
    TargetedGuardSpec(
        guard_key="cas_get_bytes_integrity_guard",
        rel_module="core/cas.py",
        function_name="CASStore.get_bytes",
        mode="disable_if",
        test_substr="sha256_prefixed(data) != digest",
        body_substr="CAS object corruption detected",
        description="guard: disable SHA-256 read integrity check in CASStore.get_bytes (if -> False)",
        test_files=(
            "tests/unit/test_storage_spine.py::test_cas_detects_corruption_on_get_put_and_verify_all",
        ),
    ),
    TargetedGuardSpec(
        guard_key="cas_verify_all_tombstone_missing_guard",
        rel_module="core/cas.py",
        function_name="CASStore.verify_all",
        mode="force_if_true",
        test_substr="digest in tombstones",
        body_substr="tombstoned_absent_count += 1",
        description="guard: bypass missing-untombstoned CAS blob failure (if digest in tombstones -> True)",
        test_files=(
            "tests/unit/test_storage_spine.py::test_cas_verify_all_honors_tombstones_and_rejects_missing_untombstoned",
        ),
    ),
    TargetedGuardSpec(
        guard_key="es_access_c9_role_guard",
        rel_module="core/es_access.py",
        function_name="write_pipeline_c9_only",
        mode="disable_if",
        test_substr="role != ROLE_C9",
        body_substr="Forbidden ES write role",
        description="guard: disable ADR-020 sole C9 write role RBAC check (if role != ROLE_C9 -> False)",
        test_files=(
            "tests/integration/test_es_access.py::test_write_pipeline_c9_only_enforces_role_and_canonical_roundtrip",
        ),
    ),
    TargetedGuardSpec(
        guard_key="es_access_template_hash_mapping_guard",
        rel_module="core/es_access.py",
        function_name="ESReadClient.get_index_template_hash",
        mode="disable_if",
        test_substr="callable(getter)",
        body_substr="self.get_index_mapping",
        description="guard: bypass destination index mapping hashing in get_index_template_hash (if -> False)",
        test_files=(
            "tests/unit/test_adapters.py::test_docker_es_adapter_cli_wrapping_and_rbac",
        ),
    ),
    TargetedGuardSpec(
        guard_key="es_mock_put_pipeline_rbac_guard",
        rel_module="adapters/es_mock.py",
        function_name="MockESAdapter.put_pipeline",
        mode="disable_if",
        test_substr="role != _ROLE_C9",
        body_substr="ES 403 Forbidden",
        description="guard: disable MockESAdapter put_pipeline C9 RBAC guard (if -> False)",
        test_files=(
            "tests/unit/test_adapters.py::test_mock_es_rbac_timestamps_and_chaos_controls",
        ),
    ),
    TargetedGuardSpec(
        guard_key="es_mock_banned_processor_guard",
        rel_module="adapters/es_mock.py",
        function_name="MockESAdapter._run_single_processor",
        mode="disable_if",
        test_substr="handler is None",
        body_substr="illegal_argument_exception",
        description="guard: disable MockESAdapter banned/unknown processor rejection (if handler is None -> False)",
        test_files=(
            "tests/unit/test_adapters.py::test_mock_es_convert_errors_ignore_failure_and_banned_processor",
            "tests/e2e/test_e2e_asa_lifecycle.py::test_cli_scan_reports_drift_with_an_unknown_optional_processor",
        ),
    ),
    TargetedGuardSpec(
        guard_key="llm_mock_custom_reply_oversize_guard",
        rel_module="adapters/llm_mock.py",
        function_name="MockLLMAdapter.chat_completions",
        mode="disable_if",
        test_substr="len(raw) > max_read_bytes",
        body_substr="ReasonCode.OVERSIZE",
        description="guard: disable MockLLMAdapter reply max_read_bytes cap (if -> False)",
        test_files=(
            "tests/unit/test_adapters.py::test_mock_llm_custom_replies_and_empty_case_abstain",
        ),
    ),
    TargetedGuardSpec(
        guard_key="llm_mock_c4_timeout_guard",
        rel_module="adapters/llm_mock.py",
        function_name="MockLLMAdapter.chat_completions",
        mode="disable_if",
        test_substr="self.scenario == 'c4_timeout'",
        body_substr="ReasonCode.C4_TIMEOUT",
        description="guard: disable MockLLMAdapter c4_timeout classification branch (if -> False)",
        test_files=(
            "tests/unit/test_adapters.py::test_mock_llm_tokenize_timeouts_and_all_10_c5_scenarios",
        ),
    ),
    TargetedGuardSpec(
        guard_key="llm_http_inner_content_oversize_guard",
        rel_module="adapters/llm_http.py",
        function_name="HttpLLMAdapter.chat_completions",
        mode="disable_if",
        test_substr="len(raw_reply_bytes) > reply_cap",
        body_substr="ReasonCode.OVERSIZE",
        description="guard: disable HttpLLMAdapter 64 KiB inner completion content cap (if -> False)",
        test_files=(
            "tests/unit/test_evidence_integrity.py::test_llm_byte_limit_at_boundary_without_transport",
        ),
    ),
    TargetedGuardSpec(
        guard_key="llm_http_non_json_oversize_guard",
        rel_module="adapters/llm_http.py",
        function_name="HttpLLMAdapter.chat_completions",
        mode="disable_if",
        test_substr="len(raw) > reply_cap",
        body_substr="ReasonCode.OVERSIZE",
        description="guard: disable HttpLLMAdapter non-JSON reply 64 KiB cap (if -> False)",
        test_files=(
            "tests/unit/test_evidence_integrity.py::test_llm_byte_limit_at_boundary_without_transport",
        ),
    ),
    TargetedGuardSpec(
        guard_key="repair_case_strip_metadata_guard",
        rel_module="core/repair_case.py",
        function_name="strip_processor_metadata",
        mode="disable_if",
        test_substr="meta_key in params_copy",
        body_substr="params_copy.pop",
        description="guard: disable read-only metadata stripping (if/on_failure/ignore_failure) in RepairCase (if -> False)",
        test_files=(
            "tests/unit/test_c1_c3_repair_case.py::test_repair_case_strips_metadata_isolates_heldout_and_checks_budget_precharge",
        ),
    ),
    TargetedGuardSpec(
        guard_key="repair_case_precharge_token_budget_guard",
        rel_module="core/repair_case.py",
        function_name="build_and_check_budget",
        mode="disable_if",
        test_substr="not within_budget and raise_on_exceeded",
        body_substr="ReasonCode.CASE_TOO_LONG",
        description="guard: disable pre-charge CASE_TOO_LONG token budget gate (if -> False)",
        test_files=(
            "tests/unit/test_c1_c3_repair_case.py::test_repair_case_strips_metadata_isolates_heldout_and_checks_budget_precharge",
        ),
    ),
    TargetedGuardSpec(
        guard_key="backup_simulate_failure_alarm_guard",
        rel_module="core/backup.py",
        function_name="create_snapshot",
        mode="disable_if",
        test_substr="simulate_failure",
        body_substr="ReasonCode.BACKUP_FAILED",
        description="guard: disable backup failure alarm emission branch (if simulate_failure -> False)",
        test_files=(
            "tests/unit/test_c8_c9_ops.py::test_backup_snapshot_failure_alarm_and_recovery",
        ),
    ),
    TargetedGuardSpec(
        guard_key="backup_cleanup_staging_dir_guard",
        rel_module="core/backup.py",
        function_name="_cleanup_staging_dir",
        mode="force_if_true",
        test_substr="not staging_dir.exists()",
        body_substr="return",
        description="guard: bypass aborted .tmp_snapshot staging directory cleanup (if not exists -> True)",
        test_files=(
            "tests/stress/test_rt2_concurrency_crash.py::test_rt2_09_atomic_backup_rollback_on_failure_and_timestamp_collision",
        ),
    ),
    TargetedGuardSpec(
        guard_key="control_plane_sigma_ctrl_char_guard",
        rel_module="core/control_plane.py",
        function_name="_validate_sigma_raw_path",
        mode="disable_if",
        test_substr="ord(ch) < 32",
        body_substr="NUL or control characters",
        description="guard: disable NUL/control-char rejection in sigma_rules_path (if -> False)",
        test_files=(
            "tests/unit/test_control_plane_edges.py::test_resolve_sigma_rules_path_edge_cases",
        ),
    ),
    TargetedGuardSpec(
        guard_key="control_plane_manual_patch_oversize_guard",
        rel_module="core/control_plane.py",
        function_name="encode_manual_patch_bytes",
        mode="disable_if",
        test_substr="len(raw) > MAX_MANUAL_PATCH_BYTES",
        body_substr="ReasonCode.OVERSIZE",
        description="guard: disable 64 KiB manual_patch_json ceiling in encode_manual_patch_bytes (if -> False)",
        test_files=(
            "tests/unit/test_control_plane_edges.py::test_encode_manual_patch_and_submit_oversize_and_ack_map",
        ),
    ),
    TargetedGuardSpec(
        guard_key="api_models_create_job_manual_size_guard",
        rel_module="api/models.py",
        function_name="CreateJobRequest._validate_manual_patch_size",
        mode="disable_if",
        test_substr="MAX_MANUAL_PATCH_BYTES",
        body_substr="raise ValueError",
        description="guard: disable 64 KiB manual_patch_json ceiling on CreateJobRequest DTO (if -> False)",
        test_files=(
            "tests/unit/test_control_plane_edges.py::test_api_models_manual_patch_size_ceiling",
        ),
    ),
    TargetedGuardSpec(
        guard_key="api_models_reattempt_manual_size_guard",
        rel_module="api/models.py",
        function_name="ReAttemptRequest._validate_manual_patch_size",
        mode="disable_if",
        test_substr="MAX_MANUAL_PATCH_BYTES",
        body_substr="raise ValueError",
        description="guard: disable 64 KiB manual_patch_json ceiling on ReAttemptRequest DTO (if -> False)",
        test_files=(
            "tests/unit/test_control_plane_edges.py::test_api_models_manual_patch_size_ceiling",
        ),
    ),
    TargetedGuardSpec(
        guard_key="cli_refusal_exit_code_guard",
        rel_module="cli/main.py",
        function_name="_exit_code_for_error",
        mode="disable_if",
        test_substr="exc.reason_code in _CONFLICT_OR_REFUSAL_CODES",
        body_substr="return _EXIT_REFUSAL",
        description="guard: disable CLI exit-code-2 mapping for policy/refuse_run ReasonCodes (if -> False)",
        test_files=(
            "tests/unit/test_evidence_integrity.py::test_cli_refusal_and_timeout_contract_without_transport",
        ),
    ),
    TargetedGuardSpec(
        guard_key="cli_http_timeout_finite_guard",
        rel_module="cli/main.py",
        function_name="_resolve_http_timeout",
        mode="disable_if",
        test_substr="not math.isfinite(base) or base <= 0.0",
        body_substr="http_timeout must be a finite positive number",
        description="guard: disable CLI non-finite/non-positive HTTP timeout guard (if -> False)",
        test_files=(
            "tests/unit/test_evidence_integrity.py::test_cli_refusal_and_timeout_contract_without_transport",
        ),
    ),
    TargetedGuardSpec(
        guard_key="b1_kv_char_class_dash_ordering_guard",
        rel_module="core/b1_baseline.py",
        function_name="_build_kv_char_class",
        mode="disable_if",
        test_substr="tok == '-'",
        body_substr="has_dash = True",
        description="guard: disable B1 kv char-class trailing-dash range prevention (if tok == '-' -> False)",
        test_files=(
            "tests/adversarial/test_rt3_pipeline_eval.py::test_med4_b1_kv_char_class_dash_ordering_and_escaped_pipe",
        ),
    ),
    TargetedGuardSpec(
        guard_key="b1_tier_b_zero_cas_gate_guard",
        rel_module="core/b1_baseline.py",
        function_name="_evaluate_b1_candidate",
        mode="disable_if",
        test_substr="_passes_tier_b_shown",
        body_substr="return None",
        description="guard: disable B1 Tier-B fast-fail filter before CAS persistence (if -> False)",
        test_files=(
            "tests/unit/test_gates_c6_c7.py::test_b1_rejected_tier_b_candidates_write_zero_cas_blobs",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c1_no_input_infra_guard",
        rel_module="core/c1_monitor.py",
        function_name="_simulate_batch_on_sandbox",
        mode="disable_if",
        test_substr="len(events) == 0",
        body_substr="ReasonCode.NO_INPUT",
        description="guard: disable C1 empty-batch fail-closed NO_INPUT incident guard (if -> False)",
        test_files=(
            "tests/unit/test_c1_c3_repair_case.py::test_c1_scan_batch_no_input_and_db_fallback_sha",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c1_spurious_critical_field_guard",
        rel_module="core/c1_monitor.py",
        function_name="_check_expected_output_divergence",
        mode="disable_if",
        test_substr="act_key in crit_guard",
        body_substr="oracle_value_mismatch = True",
        description="guard: disable C1 spurious unexpected critical-field drift detection (if -> False)",
        test_files=(
            "tests/adversarial/test_rt3_pipeline_eval.py::test_med1_c1_and_c3_flag_spurious_extra_critical_fields",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c2_empty_failing_no_input_guard",
        rel_module="core/c2_store.py",
        function_name="create_case_bundle",
        mode="disable_if",
        test_substr="not failing_events",
        body_substr="ReasonCode.NO_INPUT",
        description="guard: disable C2 empty failing_events NO_INPUT refusal guard (if -> False)",
        test_files=(
            "tests/unit/test_c1_c3_repair_case.py::test_c2_seeded_variant_fallback_for_small_cases",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c2_rewrite_exact_port_str_guard",
        rel_module="core/c2_store.py",
        function_name="_rewrite_expected_values",
        mode="disable_if",
        test_substr="exact_str_map and obj in exact_str_map",
        body_substr="return exact_str_map[obj]",
        description="guard: disable C2 exact-only port string rewrite preventing substring corruption (if -> False)",
        test_files=(
            "tests/adversarial/test_rt3_pipeline_eval.py::test_high10_c2_seeded_variants_preserve_iso_dates_and_non_port_substrings",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c3_spurious_critical_field_guard",
        rel_module="core/c3_localizer.py",
        function_name="_trace_changed_keys",
        mode="disable_if",
        test_substr="k in final_spurious_critical_keys",
        body_substr="value_divergence",
        description="guard: disable C3 localization of unexpected critical ECS fields (if -> False)",
        test_files=(
            "tests/adversarial/test_rt3_pipeline_eval.py::test_med1_c1_and_c3_flag_spurious_extra_critical_fields",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c3_upstream_setter_fatal_error_guard",
        rel_module="core/c3_localizer.py",
        function_name="_trace_fatal_processor_error",
        mode="disable_if",
        test_substr="rf != 'message' and rf in field_last_writer",
        body_substr="upstream_setter",
        description="guard: disable C3 upstream-setter attribution on fatal processor errors (if -> False)",
        test_files=(
            "tests/unit/test_c1_c3_repair_case.py::test_c3_localizer_detects_all_four_divergence_kinds",
        ),
    ),
    TargetedGuardSpec(
        guard_key="evaluator_adr033_min_cases_guard",
        rel_module="core/evaluator.py",
        function_name="symmetric_verdict_reason",
        mode="disable_if",
        test_substr="c4_ci.n_cases < min_req",
        body_substr="below_min_cases_n",
        description="guard: disable ADR-033 n < require_min_cases -> Inconclusive power gate (if -> False)",
        test_files=(
            "tests/unit/test_b1_evaluator.py::test_statistical_helpers_bootstrap_wilson_mde_and_symmetric_verdict",
        ),
    ),
    TargetedGuardSpec(
        guard_key="evaluator_mcnemar_discordant_c4_guard",
        rel_module="core/evaluator.py",
        function_name="mcnemar_exact_test",
        mode="disable_if",
        test_substr="c4_pass and (not b1_pass)",
        body_substr="b_c4_only += 1",
        description="guard: disable McNemar exact discordant C4-only win tally (if -> False)",
        test_files=(
            "tests/unit/test_b1_evaluator.py::test_statistical_helpers_bootstrap_wilson_mde_and_symmetric_verdict",
        ),
    ),
    TargetedGuardSpec(
        guard_key="rsigma_bool_int_strict_separation_guard",
        rel_module="core/rsigma_runner.py",
        function_name="_match_single_value",
        mode="disable_if",
        test_substr="isinstance(expected, bool) or isinstance(actual, bool)",
        body_substr="type(actual) is type(expected)",
        description="guard: disable strict JSON bool vs int separation in Sigma matcher (if -> False)",
        test_files=(
            "tests/unit/test_rsigma_runner.py::test_sigma_modifiers_and_recursive_condition_parser",
        ),
    ),
    TargetedGuardSpec(
        guard_key="rsigma_live_nonzero_fail_closed_guard",
        rel_module="core/rsigma_runner.py",
        function_name="RSigmaRunner._run_live_rsigma",
        mode="disable_if",
        test_substr="proc.returncode != 0",
        body_substr="raise RuntimeError",
        description="guard: disable fail-closed non-zero exit check in live rsigma runner (if -> False)",
        test_files=(
            "tests/unit/test_rsigma_runner.py::test_rsigma_engine_error_on_bad_condition_and_live_failure",
        ),
    ),
    TargetedGuardSpec(
        guard_key="startup_model_lock_schema_guard",
        rel_module="core/startup_check.py",
        function_name="_verify_lock_files",
        mode="disable_if",
        test_substr="not _is_valid_model_lock(model_data)",
        body_substr="invalid_model_lock_schema",
        description="guard: disable model.lock.json schema validation in startup lock verification (if -> False)",
        test_files=(
            "tests/unit/test_c8_c9_ops.py::test_startup_check_hardened_locks_templates_active_locks_corrupt_cases_and_errors",
        ),
    ),
    TargetedGuardSpec(
        guard_key="startup_orphan_activation_live_match_guard",
        rel_module="core/startup_check.py",
        function_name="_resolve_single_orphan_activation",
        mode="disable_if",
        test_substr="es_up and live_sha == act.parser_sha256",
        body_substr="ok=1",
        description="guard: disable startup orphan activation live-digest confirmation branch (if -> False)",
        test_files=(
            "tests/unit/test_c8_c9_ops.py::test_startup_check_recovers_inflight_activations_and_verify_zip_negatives",
        ),
    ),
    TargetedGuardSpec(
        guard_key="platform_io_win64_rss_platform_guard",
        rel_module="core/platform_io.py",
        function_name="_sample_windows_process_rss_bytes",
        mode="disable_if",
        test_substr="sys.platform != 'win32'",
        body_substr="return 0",
        description="guard: disable non-win32 guard on Win64 GetProcessMemoryInfo RSS sampler (if -> False)",
        test_files=(
            "tests/unit/test_platform_io.py::test_sample_process_rss_bytes_live_positive_on_host",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c9_post_release_failed_check_alarm",
        rel_module="core/c9_release.py",
        function_name="_run_post_release_c7_smoke",
        mode="disable_if",
        test_substr="not passed",
        body_substr="alarm_raised",
        description="guard: disable the alarm for a failed or unrunnable check after release (if -> False)",
        test_files=(
            "tests/unit/test_c8_c9_ops.py::test_c9_release_without_old_lines_or_a_runnable_replay_alarms",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c9_real_node_needs_real_engine_evidence",
        rel_module="core/c9_release.py",
        function_name="_load_and_verify_approved_receipt",
        mode="disable_if",
        test_substr="config.adapter_mode == 'live' and (issued is None or not issued[0])",
        body_substr="simulated engines",
        description="guard: disable the refusal of simulated-engine evidence on a real node (if -> False)",
        test_files=(
            "tests/unit/test_c8_c9_ops.py::test_c9_real_node_refuses_a_receipt_measured_on_simulated_engines",
        ),
    ),
    TargetedGuardSpec(
        guard_key="c9_receipt_inputs_unchanged",
        rel_module="core/c9_release.py",
        function_name="_load_and_verify_approved_receipt",
        mode="disable_if",
        test_substr="_current_inputs_sha256(job, config) not in issued[1]",
        body_substr="have changed",
        description="guard: disable the stale-inputs check (lines, mapping, rules, revision) at release (if -> False)",
        test_files=(
            "tests/unit/test_c8_c9_ops.py::test_c9_refuses_a_receipt_whose_inputs_changed_since_it_was_measured",
        ),
    ),
    TargetedGuardSpec(
        guard_key="startup_release_verdict_present",
        rel_module="core/reconcile.py",
        function_name="alarm_unchecked_releases",
        mode="force_if_true",
        test_substr="released_by is None",
        body_substr="continue",
        description="guard: skip recovery alarms for every installed release",
        test_files=(
            "tests/unit/test_c8_c9_ops.py::test_release_left_without_a_verdict_is_alarmed_at_startup_until_restored",
        ),
    ),
    TargetedGuardSpec(
        guard_key="startup_release_verdict_job_only",
        rel_module="core/db.py",
        function_name="unchecked_release_job",
        mode="force_if_true",
        test_substr="owner is None",
        body_substr="return None",
        description="guard: misclassify every release as a baseline with no owner (if -> True)",
        test_files=(
            "tests/unit/test_c8_c9_ops.py::test_release_left_without_a_verdict_is_alarmed_at_startup_until_restored",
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
    status: str  # "killed" | "survived" | "timeout" | "invalid"
    elapsed_s: float
    reason: str
    failing_test: str | None = None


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


def _matches_func_name(
    class_stack: list[str],
    func_stack: list[str],
    target_name: str,
) -> bool:
    """Match either bare `func_name` or class-qualified `ClassName.method_name`."""
    if not func_stack:
        return False
    if "." in target_name:
        if not class_stack:
            return False
        return f"{class_stack[-1]}.{func_stack[-1]}" == target_name
    return func_stack[-1] == target_name


def _locate_targeted_guard_line(tree: ast.Module, spec: TargetedGuardSpec) -> int:
    """Locate the unique AST line matching `spec`; raises RuntimeError if 0 or >1 matches."""
    matched_lines: list[int] = []

    class _Finder(ast.NodeVisitor):
        def __init__(self) -> None:
            self.class_stack: list[str] = []
            self.func_stack: list[str] = []

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            self.class_stack.append(node.name)
            self.generic_visit(node)
            self.class_stack.pop()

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
                and _matches_func_name(self.class_stack, self.func_stack, spec.function_name)
                and _matches_targeted_if(node, spec)
            ):
                matched_lines.append(node.lineno)
            self.generic_visit(node)

        def visit_UnaryOp(self, node: ast.UnaryOp) -> None:
            if (
                spec.mode == "disable_unary_not"
                and isinstance(node.op, ast.Not)
                and _matches_func_name(self.class_stack, self.func_stack, spec.function_name)
                and spec.test_substr in ast.unparse(node)
            ):
                matched_lines.append(node.lineno)
            self.generic_visit(node)

        def visit_Call(self, node: ast.Call) -> None:
            if (
                spec.mode == "bypass_method_call"
                and isinstance(node.func, ast.Attribute)
                and _matches_func_name(self.class_stack, self.func_stack, spec.function_name)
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
    """Apply a single deterministic security/concurrency guard mutation."""

    class _GuardMutator(ast.NodeTransformer):
        def __init__(self) -> None:
            self.class_stack: list[str] = []
            self.func_stack: list[str] = []
            self.applied_count: int = 0

        def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
            self.class_stack.append(node.name)
            result = self.generic_visit(node)
            self.class_stack.pop()
            return result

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
                and _matches_func_name(self.class_stack, self.func_stack, spec.function_name)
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
                and _matches_func_name(self.class_stack, self.func_stack, spec.function_name)
                and spec.test_substr in ast.unparse(node)
            ):
                self.applied_count += 1
                return ast.Constant(value=True)
            return self.generic_visit(node)

        def visit_Call(self, node: ast.Call) -> ast.AST:
            if (
                spec.mode == "bypass_method_call"
                and isinstance(node.func, ast.Attribute)
                and _matches_func_name(self.class_stack, self.func_stack, spec.function_name)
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
    max_mutants: int = 100,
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
        # Spread the budget evenly, the first modules taking the remainder: with a rounded-up
        # share the last module in the map was left with whatever the others had not used.
        base, extra = divmod(curated_budget, len(active_modules))

        for position, (rel_mod, existing_tests) in enumerate(active_modules):
            per_module_cap = max(2, base + (position < extra))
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


@dataclass(frozen=True)
class _TestRun:
    """Only bounded test identifiers and outcomes leave the temporary report."""

    state: str
    passed: frozenset[tuple[str, str]] = frozenset()
    failed: tuple[str, str] | None = None


def _violated_raises_expectation(item: pytest.Item, error: BaseException) -> bool:
    """Recognize a wrong exception escaping an explicit single-type pytest.raises block."""
    if isinstance(error, (OSError, ImportError, MemoryError)) or not isinstance(error, Exception):
        return False
    frame = error.__traceback__
    path = Path(str(item.path))
    while frame is not None:
        if frame.tb_frame.f_code.co_filename == str(path):
            try:
                tree = ast.parse(path.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeError, SyntaxError):
                return False
            for node in ast.walk(tree):
                if not isinstance(node, ast.With) or len(node.items) != 1:
                    continue
                if not node.body[0].lineno <= frame.tb_lineno <= (node.end_lineno or 0):
                    continue
                call = node.items[0].context_expr
                if not isinstance(call, ast.Call) or len(call.args) != 1:
                    continue
                if ast.unparse(call.func) != "pytest.raises" or not isinstance(call.args[0], ast.Name):
                    continue
                scope = frame.tb_frame
                # Resolve only a simple class name from the actual test frame; never execute source.
                name = call.args[0].id
                expected = scope.f_locals.get(name, scope.f_globals.get(name, vars(builtins).get(name)))
                if (scope.f_globals.get("pytest") is pytest and isinstance(expected, type)
                        and issubclass(expected, Exception) and not isinstance(error, expected)):
                    return True
        frame = frame.tb_next
    return False


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[Any]) -> None:
    """Mark the final call exception by type before pytest emits its JUnit result."""
    if call.when == "call" and call.excinfo is not None:
        is_assertion = call.excinfo.errisinstance((AssertionError, pytest.fail.Exception))
        if is_assertion:
            item.user_properties.append(("mutation_call_assertion", "assertion_failed"))
        elif _violated_raises_expectation(item, call.excinfo.value):
            item.user_properties.append(("mutation_call_assertion", "wrong_exception_type"))


def _run_selectors(
    src: Path,
    root: Path,
    selectors: tuple[str, ...],
    xml: Path,
    timeout: float,
) -> _TestRun:
    """Run the exact selectors with one source root and collect pytest call-phase evidence."""
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [str(src), str(Path(__file__).resolve().parent), env.get("PYTHONPATH", "")]
    )
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    # The isolated child run owns its arguments and writes only its private JUnit evidence.
    env.pop("PYTEST_ADDOPTS", None)
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "-p",
        "no:pytest_cov",
        "-p",
        "no:cacheprovider",
        "-p",
        "mutate_check",
        "-o",
        "addopts=",
        "-o",
        f"pythonpath={src}",
        "--junitxml",
        str(xml),
        *selectors,
    ]
    try:
        result = subprocess.run(
            cmd,
            cwd=root,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        if result.returncode not in (0, 1):
            return _TestRun(f"pytest_exit_{result.returncode}")
        root_node = ET.parse(xml).getroot()  # noqa: S314 -- private report written by pytest
    except subprocess.TimeoutExpired:
        return _TestRun("timeout")
    except (OSError, ET.ParseError):
        return _TestRun("unreadable_result")

    passed: set[tuple[str, str]] = set()
    failed: tuple[str, str] | None = None
    failure_kind = ""
    other_failure = None
    other_id = None
    for case in root_node.iter("testcase"):
        test_id = case.get("classname", ""), case.get("name", "")
        if not all(test_id) or case.find("error") is not None:
            other_failure = "setup_collection_or_teardown_error"
            other_id = test_id
            continue
        if case.find("skipped") is not None:
            continue
        failure = case.find("failure")
        if failure is None:
            passed.add(test_id)
        else:
            # Only pytest assertions or explicit pytest failures establish an assertion kill.
            # A transport failure, filesystem error, or interpreter exit is inconclusive.
            marker = case.find("./properties/property[@name='mutation_call_assertion']")
            kind = marker.get("value") if marker is not None else None
            if kind not in ("assertion_failed", "wrong_exception_type"):
                other_failure = other_failure or "non_assertion_failure"
                other_id = other_id or test_id
            elif failed is None:
                failed = test_id
                failure_kind = kind
    if result.returncode == 0 and passed and failed is None and other_failure is None:
        return _TestRun("passed", frozenset(passed))
    if result.returncode == 1 and failed is not None:
        return _TestRun(failure_kind, frozenset(passed), failed)
    return _TestRun(other_failure or "no_matching_test_evidence", frozenset(passed), other_id)


def _source_tree_digest(root: Path) -> str:
    """Identify the exact Python source snapshot tested, including uncommitted changes."""
    digest = hashlib.sha256()
    for source in sorted(root.rglob("*.py")):
        digest.update(source.relative_to(root).as_posix().encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(source.read_bytes()).digest())
    return "sha256:" + digest.hexdigest()


def _execute_single_mutant(
    spec: MutantSpec,
    project_root: Path,
    base_src_copy: Path,
    work_root: Path,
    timeout_s: float,
    baseline: _TestRun | None = None,
) -> MutantOutcome:
    """Run targeted pytest against an isolated mutated copy of `src/parser_repair/`."""
    t0 = time.monotonic()
    mutant_dir = work_root / spec.mutant_id
    mutant_src = mutant_dir / "src"
    mutant_dir.mkdir()
    failed_id = None
    status = "invalid"
    try:
        if baseline is None:
            baseline = _run_selectors(
                base_src_copy, project_root, spec.test_files, mutant_dir / "baseline.xml", timeout_s
            )
        failed_id = "::".join(baseline.failed) if baseline.failed else None
        reason = "baseline_" + baseline.state
        if baseline.state == "timeout":
            status = "timeout"
        elif baseline.state == "passed":
            shutil.copytree(base_src_copy, mutant_src)
            target_file = mutant_src / "parser_repair" / spec.rel_module
            source = target_file.read_text(encoding="utf-8")
            target_file.write_text(apply_single_mutation(source, spec.kind), encoding="utf-8")
            run = _run_selectors(
                mutant_src, project_root, spec.test_files, mutant_dir / "mutant.xml", timeout_s
            )
            failed_id = "::".join(run.failed) if run.failed else None
            reason = run.state
            if run.state == "timeout":
                status = "timeout"
            elif run.state == "passed" and run.passed == baseline.passed:
                status = "survived"
            elif run.state in {"assertion_failed", "wrong_exception_type"} and run.failed in baseline.passed:
                status = "killed"
    except (OSError, RuntimeError, SyntaxError) as exc:
        reason = "mutation_setup_" + type(exc).__name__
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
        reason=reason,
        failing_test=failed_id,
    )


def run_mutation_check(
    project_root: Path,
    *,
    min_kill: float = 0.85,
    max_mutants: int = 100,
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
            "invalid": 0,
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
        source_digest = _source_tree_digest(base_src_copy / "parser_repair")
        generic_sites = 0
        for module in sorted({m.rel_module for m in mutants}):
            module_path = base_src_copy / "parser_repair" / module
            tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=module)
            generic_sites += len(_collect_candidates_in_tree(tree, module, ()))
        work_root = tmp_path / "runs"
        work_root.mkdir(parents=True, exist_ok=True)

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            selector_groups = dict.fromkeys(spec.test_files for spec in mutants)
            baseline_jobs = {
                selectors: pool.submit(
                    _run_selectors,
                    base_src_copy,
                    project_root,
                    selectors,
                    tmp_path / f"baseline-{i}.xml",
                    timeout_s,
                )
                for i, selectors in enumerate(selector_groups)
            }
            baselines = {selectors: future.result() for selectors, future in baseline_jobs.items()}
            futs = [
                pool.submit(
                    _execute_single_mutant,
                    spec,
                    project_root,
                    base_src_copy,
                    work_root,
                    timeout_s,
                    baselines[spec.test_files],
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
    invalid = sum(1 for o in outcomes if o.status == "invalid")
    # Strict kill rate: NEVER mask timeouts as kills!
    kill_rate = round(killed / total, 4) if total > 0 else 0.0
    modules_covered = len({o.rel_module for o in outcomes})
    elapsed_s = round(time.monotonic() - t_start, 3)

    return {
        "ok": not (timed_out or invalid) and killed / total >= min_kill,
        "evidence_protocol": "passing_baseline_matched_assertion_v1",
        "sample_type": "curated",
        "generic_candidate_sites_in_sampled_modules": generic_sites,
        "sampled_generic_mutants": sum(not m.kind.startswith("guard:") for m in mutants),
        "sampled_targeted_guards": sum(m.kind.startswith("guard:") for m in mutants),
        "source_tree_sha256": source_digest,
        "baseline_selector_groups": len(baselines),
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_mutants": total,
        "killed": killed,
        "survived": survived,
        "timed_out": timed_out,
        "timeout": timed_out,
        "invalid": invalid,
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
        default=100,
        help="Curated mutant budget across all functional modules (default: 100).",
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
        f"{report['survived']} survived, {report['invalid']} invalid / {report['total_mutants']} total "
        f"({report['modules_covered']} modules) = {report['kill_rate']:.1%} "
        f"(min {report['min_kill']:.1%}) in {report['elapsed_s']:.2f}s"
    )
    for bad_status, prefix in (("survived", "~ survived"), ("timeout", "! timed_out"), ("invalid", "! invalid")):
        for m in report["mutants"]:
            if m["status"] == bad_status:
                print(
                    f"  {prefix} {m['mutant_id']}: {m['rel_module']}:{m['line']} "
                    f"in {m['function_name']} ({m['description']}; {m['reason']})"
                    + (f" [{m['failing_test']}]" if m.get("failing_test") else "")
                )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
