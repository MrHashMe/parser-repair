"""End-to-end Cisco ASA %FTD-6-302013 lifecycle tests (Worker, Manual, B1 Fallback, Watchdogs & CLI)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from parser_repair import PACKAGE_VERSION
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.cli.main import main as cli_main
from parser_repair.config import WorkbenchConfig
from parser_repair.core import (
    c1_monitor,
    c2_store,
    c6_c7_gates,
    c8_report,
    c9_release,
    evidence_export,
)
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.platform_io import MemorySample
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import SchemaRegistry
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import ReasonCode

_STREAM = "cisco-asa"
_PIPE_ID = "logs-cisco_asa.log-default"


def _load_asa_fixtures(project_root: Path) -> dict[str, Any]:
    fx = project_root / "configs" / "fixtures"
    base_pipe = json.loads((fx / "asa_base_pipeline.json").read_text(encoding="utf-8"))
    mapping = json.loads((fx / "asa_index_mapping.json").read_text(encoding="utf-8"))
    oracle = json.loads((fx / "asa_oracle_expected.json").read_text(encoding="utf-8"))
    old_events = [
        json.loads(line)
        for line in (fx / "asa_events_old.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    drift_events = [
        json.loads(line)
        for line in (fx / "asa_events_ftd_drift.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    exp_map = oracle["expected_by_event_id"]
    for ev in old_events:
        if ev["event_id"] in exp_map:
            ev["expected"] = exp_map[ev["event_id"]]
    for ev in drift_events:
        if ev["event_id"] in exp_map:
            ev["expected"] = exp_map[ev["event_id"]]
    return {
        "base_pipeline": base_pipe,
        "index_mapping": mapping,
        "oracle": oracle,
        "old_events": old_events,
        "drift_events": drift_events,
        "sigma_rules_path": "configs/fixtures/sigma_rules_asa.yml",
    }


def _bootstrap_case(
    *,
    project_root: Path,
    config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    es_adapter: MockESAdapter,
) -> tuple[dict[str, Any], c2_store.CaseBundle, str]:
    fx = _load_asa_fixtures(project_root)
    es_read = ESReadClient(es_adapter)
    _, _, p0_sha = c8_report.approve_baseline(
        stream=_STREAM,
        parser_pipeline=fx["base_pipeline"],
        package_version="1.0.0",
        git_commit="abcdef123456",
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=config,
    )
    scan_res = c1_monitor.scan_batch(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        events=fx["drift_events"],
        oracle=fx["oracle"],
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=config,
    )
    assert scan_res.case_ids
    bundle = c2_store.create_case_bundle(
        case_id=scan_res.case_ids[0],
        stream=_STREAM,
        base_pipeline=_PIPE_ID,
        base_pipeline_body=fx["base_pipeline"],
        incident_sha256=scan_res.incident_digests[0],
        failing_events=fx["drift_events"],
        passing_events=fx["old_events"],
        old_events=fx["old_events"],
        oracle=fx["oracle"],
        index_mapping=fx["index_mapping"],
        sigma_rules_path=fx["sigma_rules_path"],
        config=config,
        cas=cas,
    )
    return (fx, bundle, p0_sha)


def test_e2e_asa_ftd_retry_approve_activate_verify_live_parse(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    fx = _load_asa_fixtures(project_root)
    es_adapter = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    es_read = ESReadClient(es_adapter)
    llm = MockLLMAdapter(scenario="retry_then_valid")
    rsigma = RSigmaRunner(rsigma_bin=workbench_config.rsigma_bin)

    _, bundle, p0_sha = _bootstrap_case(
        project_root=project_root,
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
    )
    assert len(bundle.heldout_lines) >= 3

    worker = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
        es_read=es_read,
        llm=llm,
        rsigma=rsigma,
    )

    db.enqueue_job(
        job_id="job-e2e-asa-1",
        stream=_STREAM,
        case_id=bundle.case_id,
        method="c4",
        mode="workflow",
    )
    finished = worker.run_once()
    assert finished is not None
    assert finished.job_id == "job-e2e-asa-1"
    assert finished.state == "awaiting_review"
    assert finished.reason_code is None
    assert db.count_job_attempts("job-e2e-asa-1") == 2  # Attempt 1 rejected by C5, Attempt 2 passed!

    receipt_row = db.get_latest_receipt_for_job("job-e2e-asa-1")
    assert receipt_row is not None
    receipt_sha = str(receipt_row["receipt_sha256"])

    env_sha = c6_c7_gates.resolve_environment_sha256(workbench_config)
    bun_sha = c6_c7_gates.compute_bundle_sha256(workbench_config, schemas)

    c8_report.approve_receipt(
        job_id="job-e2e-asa-1",
        receipt_sha256=receipt_sha,
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        current_oracle_sha256=bundle.oracle_sha256,
        current_env_sha256=env_sha,
        current_bundle_sha256=bun_sha,
        live_base_sha256=p0_sha,
    )

    act = c9_release.activate_job(
        job_id="job-e2e-asa-1",
        pipeline_id=_PIPE_ID,
        es_adapter=es_adapter,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
        current_oracle_sha256=bundle.oracle_sha256,
        current_env_sha256=env_sha,
        current_bundle_sha256=bun_sha,
        expected_old_events=bundle.old_events,
    )
    assert act.ok is True

    # Verify live sandbox-es pipeline now parses BOTH %ASA and %FTD cleanly!
    live_pipe = es_read.get_pipeline("sandbox-es", _PIPE_ID)
    test_docs = [
        {"_source": {"message": fx["old_events"][0]["message"]}},
        {"_source": {"message": fx["drift_events"][0]["message"]}},
    ]
    sim = es_read.simulate("sandbox-es", live_pipe, test_docs)
    assert all("error" not in d for d in sim["docs"])
    assert sim["docs"][1]["doc"]["_source"]["event"]["code"] == "302013"
    assert sim["docs"][1]["doc"]["_source"]["destination"]["port"] == 443

    # Export & verify evidence bundle.
    exp = evidence_export.export_job_evidence(
        job_id="job-e2e-asa-1",
        db=db,
        cas=cas,
        outbox=outbox,
        config=workbench_config,
    )
    ok_zip, errs_zip = evidence_export.verify_evidence_zip(exp.zip_path)
    assert ok_zip is True and errs_zip == []


def test_e2e_manual_patch_and_b1_fallback_while_llm_down(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    fx = _load_asa_fixtures(project_root)
    es_adapter = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    es_read = ESReadClient(es_adapter)
    llm = MockLLMAdapter(scenario="valid_asa_patch", stopped=True)  # LLM is DOWN!
    rsigma = RSigmaRunner(rsigma_bin=workbench_config.rsigma_bin)

    _, bundle, _ = _bootstrap_case(
        project_root=project_root,
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
    )
    worker = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
        es_read=es_read,
        llm=llm,
        rsigma=rsigma,
    )

    # 1. B1 v1 fallback succeeds even while LLM service is stopped!
    db.enqueue_job(
        job_id="job-b1-fallback",
        stream=_STREAM,
        case_id=bundle.case_id,
        method="b1_v1",
        mode="workflow",
    )
    b1_done = worker.run_job_by_id("job-b1-fallback")
    assert b1_done.state == "awaiting_review"
    assert b1_done.reason_code is None
    assert db.count_job_attempts("job-b1-fallback") == 1

    # 2. Manual patch submission runs C5 -> proposals -> C6 -> receipts!
    fixed_pattern = fx["base_pipeline"]["processors"][0]["grok"]["patterns"][0].replace(
        "%ASA-", "%(?:ASA|FTD)-"
    )
    manual_patch = {
        "schema_version": "1.0.0",
        "kind": "patch",
        "ops": [
            {
                "op": "replace",
                "pipeline": _PIPE_ID,
                "pointer": "/processors/0",
                "processor": {
                    "grok": {
                        "field": "message",
                        "patterns": [fixed_pattern],
                    }
                },
            }
        ],
        "explanation": "Operator manual alternation patch.",
    }
    db.enqueue_job(
        job_id="job-manual-1",
        stream=_STREAM,
        case_id=bundle.case_id,
        method="manual",
        mode="workflow",
    )
    manual_done = worker.run_job_by_id(
        "job-manual-1",
        manual_patch_bytes=json.dumps(manual_patch).encode("utf-8"),
    )
    assert manual_done.state == "awaiting_review"
    assert db.count_job_attempts("job-manual-1") == 1
    assert db.get_latest_receipt_for_job("job-manual-1") is not None


def test_e2e_worker_memory_ceiling_and_precharge_case_too_long(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    fx = _load_asa_fixtures(project_root)
    es_adapter = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    es_read = ESReadClient(es_adapter)
    rsigma = RSigmaRunner(rsigma_bin=workbench_config.rsigma_bin)

    _, bundle, _ = _bootstrap_case(
        project_root=project_root,
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
    )

    # 1. Memory ceiling watchdog -> failed(memory_ceiling)
    over_ceiling = workbench_config.memory_ceiling_bytes + 1024
    worker_mem = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
        es_read=es_read,
        llm=MockLLMAdapter(),
        rsigma=rsigma,
        memory_sampler=lambda: MemorySample(
            used_bytes=over_ceiling,
            total_bytes=over_ceiling * 2,
            swap_used_bytes=0,
        ),
    )
    db.enqueue_job(
        job_id="job-mem-fail",
        stream=_STREAM,
        case_id=bundle.case_id,
        method="c4",
        mode="workflow",
    )
    mem_done = worker_mem.run_job_by_id("job-mem-fail")
    assert mem_done.state == "failed"
    assert mem_done.reason_code == ReasonCode.MEMORY_CEILING.value

    # 2. Pre-charge /tokenize budget failure -> failed(case_too_long) with ZERO attempts charged!
    huge_tok_llm = MockLLMAdapter(tokens_per_char=25.0)
    worker_tok = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
        es_read=es_read,
        llm=huge_tok_llm,
        rsigma=rsigma,
    )
    db.enqueue_job(
        job_id="job-too-long",
        stream=_STREAM,
        case_id=bundle.case_id,
        method="c4",
        mode="workflow",
    )
    tok_done = worker_tok.run_job_by_id("job-too-long")
    assert tok_done.state == "failed"
    assert tok_done.reason_code == ReasonCode.CASE_TOO_LONG.value
    assert db.count_job_attempts("job-too-long") == 0


def test_cli_scan_reports_drift_with_an_unknown_optional_processor(
    workbench_config: WorkbenchConfig, project_root: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """An unrecognized optional enrichment must not abort the operator's batch scan."""
    fx = _load_asa_fixtures(project_root)
    pipeline = fx["base_pipeline"]
    pipeline["processors"].insert(0, {"optional_vendor_enrichment": {"ignore_failure": True}})
    adapter = MockESAdapter(
        initial_pipelines={_PIPE_ID: pipeline}, index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    fixtures = project_root / "configs" / "fixtures"
    rc = cli_main(
        ["--var-dir", str(workbench_config.var_dir), "--json", "scan", "--stream", _STREAM,
         "--pipeline", _PIPE_ID, "--events", str(fixtures / "asa_events_ftd_drift.jsonl"),
         "--oracle", str(fixtures / "asa_oracle_expected.json")],
        es_adapter=adapter, llm_adapter=MockLLMAdapter(),
    )
    assert rc == 0
    output = json.loads(capsys.readouterr().out)
    assert output["case_ids"]
    for case_id in output["case_ids"]:
        case = c2_store.load_case_bundle(case_id, workbench_config.cases_dir)
        assert case.stream == _STREAM and case.base_pipeline == _PIPE_ID


def test_e2e_cli_subcommands_direct_mode(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fx = _load_asa_fixtures(project_root)
    es_adapter = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    llm = MockLLMAdapter(scenario="valid_asa_patch")
    var_arg = str(workbench_config.var_dir)

    # --version
    with pytest.raises(SystemExit) as exc_ver:
        cli_main(["--version"])
    assert exc_ver.value.code == 0
    assert PACKAGE_VERSION in capsys.readouterr().out

    # approve-baseline
    base_file = project_root / "configs" / "fixtures" / "asa_base_pipeline.json"
    rc = cli_main(
        [
            "--var-dir",
            var_arg,
            "--json",
            "approve-baseline",
            "--stream",
            _STREAM,
            "--pipeline-file",
            str(base_file),
            "--package-version",
            "1.0.0",
            "--git-commit",
            "abcdef123456",
            "--approver",
            "alice",
        ],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    base_out = json.loads(capsys.readouterr().out)
    assert base_out["parser_sha256"].startswith("sha256:")

    # scan
    events_file = project_root / "configs" / "fixtures" / "asa_events_ftd_drift.jsonl"
    oracle_file = project_root / "configs" / "fixtures" / "asa_oracle_expected.json"
    rc = cli_main(
        [
            "--var-dir",
            var_arg,
            "--json",
            "scan",
            "--stream",
            _STREAM,
            "--pipeline",
            _PIPE_ID,
            "--events",
            str(events_file),
            "--oracle",
            str(oracle_file),
        ],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    scan_out = json.loads(capsys.readouterr().out)
    case_id = scan_out["case_ids"][0]

    # Persist CaseBundle for submit --run
    cas = CASStore(workbench_config.cas_dir)
    c2_store.create_case_bundle(
        case_id=case_id,
        stream=_STREAM,
        base_pipeline=_PIPE_ID,
        base_pipeline_body=fx["base_pipeline"],
        incident_sha256=scan_out["incident_digests"][0],
        failing_events=fx["drift_events"],
        passing_events=fx["old_events"],
        old_events=fx["old_events"],
        oracle=fx["oracle"],
        index_mapping=fx["index_mapping"],
        sigma_rules_path=fx["sigma_rules_path"],
        config=workbench_config,
        cas=cas,
    )

    # submit --run
    rc = cli_main(
        [
            "--var-dir",
            var_arg,
            "--json",
            "submit",
            "--case",
            case_id,
            "--stream",
            _STREAM,
            "--method",
            "c4",
            "--run",
        ],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    sub_out = json.loads(capsys.readouterr().out)
    job_id = sub_out["job_id"]
    assert sub_out["state"] == "awaiting_review"

    # job <job_id>
    rc = cli_main(
        ["--var-dir", var_arg, "--json", "job", job_id],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    job_out = json.loads(capsys.readouterr().out)
    receipt_sha = job_out["latest_receipt_sha256"]

    # approve
    rc = cli_main(
        [
            "--var-dir",
            var_arg,
            "--json",
            "approve",
            "--job",
            job_id,
            "--receipt",
            receipt_sha,
            "--approver",
            "alice",
        ],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["state"] == "approved"

    # activate
    rc = cli_main(
        [
            "--var-dir",
            var_arg,
            "--json",
            "activate",
            "--job",
            job_id,
            "--pipeline",
            _PIPE_ID,
        ],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["state"] == "activated"

    # reconcile, backup, export-evidence, status --metrics, startup-recover
    for argv_tail in (
        ["jobs", "--state", "activated"],
        ["reconcile", "--stream", _STREAM, "--pipeline", _PIPE_ID],
        ["backup"],
        ["export-evidence", job_id],
        ["status", "--metrics"],
        ["startup-recover", "--stream", _STREAM, "--pipeline", _PIPE_ID],
    ):
        rc = cli_main(
            ["--var-dir", var_arg, "--json", *argv_tail],
            es_adapter=es_adapter,
            llm_adapter=llm,
        )
        assert rc == 0, f"CLI failed on {argv_tail}: {capsys.readouterr().err}"
        capsys.readouterr()

    # Exercise remaining CLI subcommands: submit + worker --once + reject + revoke + restore + ack + oracle + delete-expired
    rc = cli_main(
        [
            "--var-dir",
            var_arg,
            "--json",
            "submit",
            "--case",
            case_id,
            "--stream",
            _STREAM,
            "--method",
            "b1_v1",
        ],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    queued_id = json.loads(capsys.readouterr().out)["job_id"]

    rc = cli_main(
        ["--var-dir", var_arg, "--json", "worker", "--once"],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["processed"] == 1

    rc = cli_main(
        [
            "--var-dir",
            var_arg,
            "--json",
            "reject",
            "--job",
            queued_id,
            "--operator",
            "alice",
            "--reason",
            "CLI reject coverage",
        ],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["state"] == "rejected"

    # Lookup job approval & revoke -> restore -> ack
    rc = cli_main(
        ["--var-dir", var_arg, "--json", "job", job_id],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    active_app_sha = json.loads(capsys.readouterr().out)["approval_sha256"]
    assert active_app_sha is not None

    rc = cli_main(
        [
            "--var-dir",
            var_arg,
            "--json",
            "revoke",
            "--approval",
            active_app_sha,
            "--by",
            "alice",
            "--reason",
            "CLI revoke test",
        ],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["triggered_refuse_run"] is True

    rc = cli_main(
        [
            "--var-dir",
            var_arg,
            "--json",
            "restore",
            "--stream",
            _STREAM,
            "--pipeline",
            _PIPE_ID,
            "--reason",
            "approval_revoked",
            "--operator",
            "alice",
        ],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    rc = cli_main(
        [
            "--var-dir",
            var_arg,
            "--json",
            "ack",
            "--stream",
            _STREAM,
            "--pipeline",
            _PIPE_ID,
            "--operator",
            "alice",
            "--reason",
            "Restored cleanly via CLI",
        ],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["acked"] is True

    rc = cli_main(
        [
            "--var-dir",
            var_arg,
            "--json",
            "oracle",
            "--case",
            case_id,
            "--file",
            str(oracle_file),
        ],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    capsys.readouterr()

    # delete-expired via CLI manifest
    exp_blob = cas.put_bytes(b"cli-expired-blob")
    del_manifest = workbench_config.var_dir / "del_manifest.json"
    del_manifest.write_text(
        json.dumps(
            [
                {
                    "artifact_class": "processed_cas",
                    "relative_path": f"cas/{exp_blob[7:9]}/{exp_blob[7:]}.bin",
                }
            ]
        ),
        encoding="utf-8",
    )
    rc = cli_main(
        [
            "--var-dir",
            var_arg,
            "--json",
            "delete-expired",
            "--operator",
            "alice",
            "--policy",
            "30d",
            "--reason",
            "CLI cleanup",
            "--manifest",
            str(del_manifest),
        ],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["deleted_count"] == 1

    # Human-readable text output & refusal exit code 2 on missing job
    rc_human = cli_main(["--var-dir", var_arg, "status"], es_adapter=es_adapter, llm_adapter=llm)
    assert rc_human == 0
    assert "refuse_run:" in capsys.readouterr().out

    rc_missing = cli_main(
        ["--var-dir", var_arg, "--json", "job", "job-nonexistent"],
        es_adapter=es_adapter,
        llm_adapter=llm,
    )
    assert rc_missing == 2
    capsys.readouterr()


def test_e2e_worker_abstain_timeout_and_exhausted_c5_retries(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    fx = _load_asa_fixtures(project_root)
    es_adapter = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    es_read = ESReadClient(es_adapter)
    rsigma = RSigmaRunner(rsigma_bin=workbench_config.rsigma_bin)
    _, bundle, _ = _bootstrap_case(
        project_root=project_root,
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
    )

    # 1. Honest abstain -> state='abstained', reason_code=None
    w_abs = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
        es_read=es_read,
        llm=MockLLMAdapter(scenario="abstain"),
        rsigma=rsigma,
    )
    db.enqueue_job(
        job_id="job-abstain-1",
        stream=_STREAM,
        case_id=bundle.case_id,
        method="c4",
        mode="benchmark",
    )
    abs_done = w_abs.run_job_by_id("job-abstain-1")
    assert abs_done.state == "abstained" and abs_done.reason_code is None

    # 2. C4 timeout -> failed(c4_timeout)
    w_to = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
        es_read=es_read,
        llm=MockLLMAdapter(scenario="c4_timeout"),
        rsigma=rsigma,
    )
    db.enqueue_job(
        job_id="job-timeout-1",
        stream=_STREAM,
        case_id=bundle.case_id,
        method="c4",
        mode="benchmark",
    )
    to_done = w_to.run_job_by_id("job-timeout-1")
    assert to_done.state == "failed" and to_done.reason_code == ReasonCode.C4_TIMEOUT.value

    # 3. Exhaust all 3 C5 attempts -> gates_failed(reason_code=None) with 3 attempts charged!
    w_fail = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
        es_read=es_read,
        llm=MockLLMAdapter(scenario="c5_unknown_key"),
        rsigma=rsigma,
    )
    db.enqueue_job(
        job_id="job-c5-exhaust",
        stream=_STREAM,
        case_id=bundle.case_id,
        method="c4",
        mode="benchmark",
    )
    processed = w_fail.run_forever(max_jobs=1)
    assert processed == 1
    exhaust_job = db.get_job("job-c5-exhaust")
    assert exhaust_job is not None
    assert exhaust_job.state == "gates_failed" and exhaust_job.reason_code is None
    assert db.count_job_attempts("job-c5-exhaust") == 3


def test_e2e_cli_api_dispatch_mode(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify CLI dispatches authenticated requests via WORKBENCH_API_URL to all /v1/* endpoints."""
    from fastapi.testclient import TestClient

    from parser_repair.api.app import create_app

    fx = _load_asa_fixtures(project_root)
    es = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    llm = MockLLMAdapter(scenario="valid_asa_patch")
    app = create_app(workbench_config, es_adapter=es, llm_adapter=llm)
    client = TestClient(app)
    token = workbench_config.api_token_file.read_text(encoding="utf-8").strip()

    def _fake_api_request(
        _cfg: WorkbenchConfig,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        query: dict[str, Any] | None = None,
        *,
        timeout_s: float = 30.0,
    ) -> tuple[int, dict[str, Any]]:
        assert timeout_s > 0.0
        params = {k: v for k, v in (query or {}).items() if v is not None}
        resp = client.request(
            method,
            path,
            json=body,
            params=params,
            headers={"Authorization": f"Bearer {token}"},
        )
        data = resp.json()
        if resp.status_code >= 400:
            from parser_repair.errors import WorkbenchError

            rc = ReasonCode(data.get("reason_code", "dependency_error"))
            raise WorkbenchError(rc, str(data.get("detail", "error")), http_status=resp.status_code)
        return (resp.status_code, data)

    import importlib

    cli_mod = importlib.import_module("parser_repair.cli.main")
    monkeypatch.setenv("WORKBENCH_API_URL", "http://127.0.0.1:8000")
    monkeypatch.setattr(cli_mod, "_api_request", _fake_api_request)

    var_arg = str(workbench_config.var_dir)
    base_file = project_root / "configs" / "fixtures" / "asa_base_pipeline.json"
    events_file = project_root / "configs" / "fixtures" / "asa_events_ftd_drift.jsonl"
    oracle_file = project_root / "configs" / "fixtures" / "asa_oracle_expected.json"

    assert (
        cli_main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "approve-baseline",
                "--stream",
                _STREAM,
                "--pipeline-file",
                str(base_file),
                "--package-version",
                "1.0.0",
                "--git-commit",
                "abcdef123456",
                "--approver",
                "alice",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert (
        cli_main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "scan",
                "--stream",
                _STREAM,
                "--pipeline",
                _PIPE_ID,
                "--events",
                str(events_file),
                "--oracle",
                str(oracle_file),
            ]
        )
        == 0
    )
    scan_data = json.loads(capsys.readouterr().out)
    case_id = scan_data["case_ids"][0]

    c2_store.create_case_bundle(
        case_id=case_id,
        stream=_STREAM,
        base_pipeline=_PIPE_ID,
        base_pipeline_body=fx["base_pipeline"],
        incident_sha256=scan_data["incident_digests"][0],
        failing_events=fx["drift_events"],
        passing_events=fx["old_events"],
        old_events=fx["old_events"],
        oracle=fx["oracle"],
        index_mapping=fx["index_mapping"],
        sigma_rules_path=fx["sigma_rules_path"],
        config=workbench_config,
        cas=app.state.cas,
    )

    assert (
        cli_main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "submit",
                "--case",
                case_id,
                "--stream",
                _STREAM,
                "--method",
                "c4",
                "--run",
            ]
        )
        == 0
    )
    job_id = json.loads(capsys.readouterr().out)["job_id"]

    assert cli_main(["--var-dir", var_arg, "--json", "jobs"]) == 0
    capsys.readouterr()

    assert cli_main(["--var-dir", var_arg, "--json", "job", job_id]) == 0
    receipt_sha = json.loads(capsys.readouterr().out)["latest_receipt_sha256"]

    assert cli_main(["--var-dir", var_arg, "--json", "re-attempt", job_id, "--run"]) == 0
    capsys.readouterr()

    assert cli_main(["--var-dir", var_arg, "--json", "job", job_id]) == 0
    receipt_sha2 = json.loads(capsys.readouterr().out)["latest_receipt_sha256"]
    assert receipt_sha2 != receipt_sha

    assert (
        cli_main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "approve",
                "--job",
                job_id,
                "--receipt",
                receipt_sha2,
                "--approver",
                "alice",
            ]
        )
        == 0
    )
    app_sha = json.loads(capsys.readouterr().out)["approval_sha256"]

    assert (
        cli_main(
            ["--var-dir", var_arg, "--json", "activate", "--job", job_id, "--pipeline", _PIPE_ID]
        )
        == 0
    )
    capsys.readouterr()

    for cmd_args in (
        ["status", "--metrics"],
        ["reconcile", "--stream", _STREAM, "--pipeline", _PIPE_ID],
        ["backup"],
        ["export-evidence", job_id],
        ["oracle", "--case", case_id, "--file", str(oracle_file)],
        ["revoke", "--approval", app_sha, "--by", "alice", "--reason", "API CLI revoke"],
        [
            "restore",
            "--stream",
            _STREAM,
            "--pipeline",
            _PIPE_ID,
            "--reason",
            "approval_revoked",
            "--operator",
            "alice",
        ],
        [
            "ack",
            "--stream",
            _STREAM,
            "--pipeline",
            _PIPE_ID,
            "--operator",
            "alice",
            "--reason",
            "API CLI ack",
        ],
    ):
        assert cli_main(["--var-dir", var_arg, "--json", *cmd_args]) == 0, cmd_args
        capsys.readouterr()

    # Submit another job and reject via API dispatch + delete-expired via API dispatch
    assert (
        cli_main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "submit",
                "--case",
                case_id,
                "--stream",
                _STREAM,
                "--method",
                "b1_v1",
                "--run",
            ]
        )
        == 0
    )
    b1_id = json.loads(capsys.readouterr().out)["job_id"]
    assert (
        cli_main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "reject",
                "--job",
                b1_id,
                "--operator",
                "alice",
                "--reason",
                "Reject via API",
            ]
        )
        == 0
    )
    capsys.readouterr()

    blob_sha = app.state.cas.put_bytes(b"api-cli-expired")
    del_mf = workbench_config.var_dir / "api_del.json"
    del_mf.write_text(
        json.dumps(
            [
                {
                    "artifact_class": "processed_cas",
                    "relative_path": f"cas/{blob_sha[7:9]}/{blob_sha[7:]}.bin",
                }
            ]
        ),
        encoding="utf-8",
    )
    assert (
        cli_main(
            [
                "--var-dir",
                var_arg,
                "--json",
                "delete-expired",
                "--operator",
                "alice",
                "--policy",
                "30d",
                "--reason",
                "API CLI cleanup",
                "--manifest",
                str(del_mf),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["deleted_count"] == 1


def test_e2e_worker_charge_attempt_propagates_session_locked_and_refuse_run(
    workbench_config: WorkbenchConfig,
    project_root: Path,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from parser_repair.errors import WorkbenchError

    fx = _load_asa_fixtures(project_root)
    es_adapter = MockESAdapter(
        initial_pipelines={_PIPE_ID: fx["base_pipeline"]},
        index_mappings={_PIPE_ID: fx["index_mapping"]},
    )
    es_read = ESReadClient(es_adapter)
    rsigma = RSigmaRunner(rsigma_bin=workbench_config.rsigma_bin)
    _, bundle, _ = _bootstrap_case(
        project_root=project_root,
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
    )
    worker = RepairWorker(
        config=workbench_config,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        es_adapter=es_adapter,
        es_read=es_read,
        llm=MockLLMAdapter(scenario="valid_asa_patch"),
        rsigma=rsigma,
    )

    for idx, (rc_enum, http_st) in enumerate(
        (
            (ReasonCode.SESSION_LOCKED, 409),
            (ReasonCode.REFUSE_RUN, 503),
        ),
        start=1,
    ):
        jid = f"job-charge-prop-{idx}"
        db.enqueue_job(
            job_id=jid,
            stream=_STREAM,
            case_id=bundle.case_id,
            method="c4",
            mode="benchmark",
        )

        def _raise_err(
            _job_id: str,
            _attempt_no: int,
            *,
            _rc: ReasonCode = rc_enum,
            _st: int = http_st,
        ) -> None:
            raise WorkbenchError(_rc, f"injected {_rc.value}", http_status=_st)

        monkeypatch.setattr(db, "charge_attempt", _raise_err)
        with pytest.raises(WorkbenchError) as exc_info:
            worker.run_job_by_id(jid)
        assert exc_info.value.reason_code == rc_enum
        # Job MUST NOT be misclassified as gates_failed/attempt_cap_reached nor left running!
        row = db.get_job(jid)
        assert row is not None
        assert row.state == "failed"
        assert row.state != "gates_failed"
        assert db.list_jobs(state="running") == []
        monkeypatch.undo()



