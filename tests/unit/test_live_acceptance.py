"""Synthetic contracts for the target-host witnesses. These tests perform no live acceptance."""

from dataclasses import replace

import pytest

from parser_repair.adapters.base import AdapterMeta
from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.core import c8_report, c9_release
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.errors import ReasonCode
from scripts import qualify_live_engines as engines
from scripts import witness_live_release as release
from tests.release_fixtures import enroll_baseline
from tests.unit.test_c8_c9_ops import (
    _BUNDLE_SHA,
    _ENV_SHA,
    _ORACLE_SHA,
    _make_pipeline,
    _seed_awaiting_review_job,
)


def test_unavailable_mode_and_image_identity(workbench_config, monkeypatch):
    with pytest.raises(engines.Unavailable, match="live_mode_required"):
        engines.qualify(workbench_config)
    cfg = replace(workbench_config, adapter_mode="live", es_ca_cert_path="/test-ca")
    monkeypatch.setattr(engines, "check_local_es_image", lambda _: [])
    monkeypatch.setattr(engines.shutil, "which", lambda _: "test-docker")
    image_id = "sha256:" + "a" * 64

    def inspect(args):
        if "container" in args:
            return "f" * 64 + " " + image_id + " true bridge"
        return image_id

    monkeypatch.setattr(engines, "_command", inspect)
    with pytest.raises(engines.Unavailable, match="running_isolated_pinned_container_required"):
        engines.live_es(cfg, "eval-es")


def test_full_fixture_pairing_and_control_sensitivity(workbench_config, tmp_path):
    cases, checksum = engines.corpus(workbench_config)
    client = ESReadClient(MockESAdapter())
    expected, actual, differences = engines.compare_parsers(cases, client, client)
    assert checksum.startswith("sha256:") and len(expected) == 192 and not differences
    p, n = engines.CONTROL_IDS
    expected.update({p: {"event": {"code": "302013"}, "network": {"transport": "tcp"}}, n: {}})
    actual.update({p: {}, n: expected[p]})
    runner = RSigmaRunner(str(tmp_path / "absent-test-rsigma"))
    rules_path = workbench_config.configs_dir / "fixtures/sigma_rules_asa.yml"
    rules = runner.load_rules(rules_path)
    result = runner.evaluate(rules_path=rules_path, expected_events=list(expected.items()),
                             actual_events=list(actual.items()))
    with pytest.raises(engines.Unavailable, match="live_sigma_evidence_required"):
        engines.evaluate_verdicts(result, rules, expected, actual)
    # Exercise the validator with controlled input envelopes, without certifying a live CLI.
    synthetic = replace(result, is_mock=False)
    summary = engines.evaluate_verdicts(synthetic, rules, expected, actual)
    assert summary["controls_passed"] and summary["event_rule_pairs"] == 2880
    assert summary["oracle_hits"] > 0 and not summary["mismatches"]
    for row in synthetic.per_event_verdicts:
        if row["event_id"] == p and row["rule_id"] == engines.CONTROL_RULE:
            row["expected_alert"] = False
        if row["event_id"] == next(iter(expected)) and row["rule_id"] == engines.CONTROL_RULE:
            row["actual_alert"] = not row["actual_alert"]
    summary = engines.evaluate_verdicts(synthetic, rules, expected, actual)
    assert not summary["controls_passed"]
    assert summary["mismatches"] == [{"event_id": next(iter(expected)), "rule_id": engines.CONTROL_RULE}]
    with pytest.raises(engines.Unavailable, match="incomplete_sigma_verdicts"):
        engines.evaluate_verdicts(replace(synthetic, per_event_verdicts=[]), rules, expected, actual)


def test_cas_bound_readback_activation_then_restore(
    workbench_config, db, cas, schemas, outbox, make_run_record, monkeypatch,
):
    cfg = workbench_config
    common = {"db": db, "cas": cas, "outbox": outbox, "schemas": schemas, "config": cfg}
    stream, pipeline, job = "cisco-asa", "logs-cisco_asa.log-default", "test-witness"
    baseline, candidate = _make_pipeline("p0"), _make_pipeline("p1")
    enroll_baseline(cfg, stream, pipeline, baseline)
    adapter = MockESAdapter(initial_pipelines={pipeline: baseline})
    # This is a private temporary deployment. The synthetic transport emits test metadata only.
    adapter.meta = AdapterMeta(mode="live", is_mock=False, label="unit-test-double")
    reader = ESReadClient(adapter)
    monkeypatch.setattr(release, "live_es", lambda *_: (reader, {"label": "synthetic"}))
    _, _, baseline_sha = c8_report.approve_baseline(stream=stream, parser_pipeline=baseline,
        package_version="1", git_commit="abcdef1", approver="reviewer", **common)
    _, _, receipt = _seed_awaiting_review_job(job_id=job, base_pipeline=baseline,
        candidate_pipeline=candidate, db=db, cas=cas, schemas=schemas, config=cfg)
    approval = {"current_oracle_sha256": _ORACLE_SHA, "current_env_sha256": _ENV_SHA,
                "current_bundle_sha256": _BUNDLE_SHA}
    c8_report.approve_receipt(job_id=job, receipt_sha256=receipt, approver="reviewer",
                             live_base_sha256=baseline_sha, **common, **approval)
    with db.write_tx() as conn:
        outbox.append_in_tx(conn, make_run_record(job_id=job, step="awaiting_review",
            cas_digests=[receipt, cas.get_json(receipt)["gate_report_sha256"]],
            metrics={"overall_pass": True, "adapter_is_mock": False, "rsigma_is_mock": False}))
    act = c9_release.activate_job(job_id=job, pipeline_id=pipeline, es_adapter=adapter,
                                  es_read=reader, run_backup=False, **common, **approval)
    assert release.witness(cfg, act.manifest_sha256, None)["status"] == "passed"
    restored = c9_release.restore_stream(stream=stream, pipeline_id=pipeline, es_adapter=adapter,
        es_read=reader, reason_code=ReasonCode.OUTCOME_ALARM, operator="ops", **common)
    assert release.witness(cfg, act.manifest_sha256, None)["status"] == "failed"
    assert release.witness(cfg, act.manifest_sha256, restored.manifest_sha256)["status"] == "passed"
    records, _ = release._read_ledger(cfg.records_path, schemas)
    for row in records:
        row["metrics"]["adapter_is_mock"] = True
    with pytest.raises(engines.Unavailable, match="unique_live_release_record_required"):
        release._release_seq(records, act.manifest, act.manifest_sha256)
