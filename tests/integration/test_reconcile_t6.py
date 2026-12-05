"""Integration tests for T6 reconciliation, out-of-band tamper detection, restore & ack gating."""

from __future__ import annotations

from typing import Any

import pytest

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_mock import MockLLMAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core import c8_report, c9_release, reconcile
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import ReasonCode, WorkbenchError
from tests.release_fixtures import enroll_baseline

_STREAM = "cisco-asa"
_PIPE_ID = "logs-cisco_asa.log-default"


def _pipe(val: str) -> dict[str, Any]:
    return {
        "description": f"ASA {val}",
        "processors": [{"set": {"field": "event.module", "value": val}}],
    }


def test_t6_oob_write_raises_refuse_run_blocks_worker_and_ack_until_restored(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _pipe("cisco_asa_p0")
    rogue = _pipe("tampered_oob_rogue")

    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
    es_read = ESReadClient(es_adapter)
    llm = MockLLMAdapter()
    rsigma = RSigmaRunner(rsigma_bin=workbench_config.rsigma_bin)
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

    enroll_baseline(workbench_config, _STREAM, _PIPE_ID, p0)
    _, _, p0_sha = c8_report.approve_baseline(
        stream=_STREAM,
        parser_pipeline=p0,
        package_version="1.0.0",
        git_commit="abcdef123456",
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )

    # 1. Clean reconcile before tamper.
    clean = reconcile.check_stream(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        es_read=es_read,
        db=db,
        outbox=outbox,
        config=workbench_config,
    )
    assert clean.ok is True
    assert clean.expected_sha256 == p0_sha
    assert clean.live_sha256 == p0_sha
    assert outbox.get_system_alarm_state().refuse_run is False

    # 2. Out-of-band mutation bypassing C9!
    es_adapter.oob_mutate_pipeline(_PIPE_ID, rogue)
    dirty = reconcile.check_stream(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        es_read=es_read,
        db=db,
        outbox=outbox,
        config=workbench_config,
    )
    assert dirty.ok is False
    assert dirty.reason_code == ReasonCode.UNAPPROVED_WRITE
    assert outbox.get_system_alarm_state().refuse_run is True

    # 3. Worker MUST refuse execution while refuse_run is active!
    with pytest.raises(WorkbenchError) as exc_wrk:
        worker.run_once()
    assert exc_wrk.value.reason_code == ReasonCode.REFUSE_RUN
    assert exc_wrk.value.http_status == 503

    # 4. Ack MUST refuse while sandbox-es is still dirty!
    with pytest.raises(WorkbenchError) as exc_ack:
        c9_release.ack_alarms(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            reason="premature ack",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
        )
    assert exc_ack.value.reason_code == ReasonCode.REFUSE_RUN
    assert exc_ack.value.http_status == 409

    # 5. Restore (unapproved_write) IS permitted even under refuse_run!
    rst = c9_release.restore_stream(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        reason_code=ReasonCode.UNAPPROVED_WRITE,
        operator="alice",
        es_adapter=es_adapter,
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    assert rst.ok is True
    assert rst.parser_sha256 == p0_sha
    live_after = es_read.get_pipeline("sandbox-es", _PIPE_ID)
    assert sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(live_after))) == p0_sha

    # 6. Now reconcile passes AND ack clears refuse_run!
    clean2 = reconcile.check_stream(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        es_read=es_read,
        db=db,
        outbox=outbox,
        config=workbench_config,
    )
    assert clean2.ok is True

    ack_res = c9_release.ack_alarms(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        reason="Restored approved baseline digest after OOB tamper",
        operator="alice",
        es_read=es_read,
        db=db,
        cas=cas,
        outbox=outbox,
        config=workbench_config,
    )
    assert ack_res["acked"] is True
    assert ack_res["refuse_run"] is False
    assert outbox.get_system_alarm_state().refuse_run is False


def test_t6_active_approval_revocation_reconcile_and_ack_gate(
    workbench_config: WorkbenchConfig,
    db: Database,
    cas: CASStore,
    outbox: OutboxWriter,
    schemas: SchemaRegistry,
) -> None:
    p0 = _pipe("cisco_asa_p0")
    es_adapter = MockESAdapter(initial_pipelines={_PIPE_ID: p0})
    es_read = ESReadClient(es_adapter)

    enroll_baseline(workbench_config, _STREAM, _PIPE_ID, p0)
    _, app0, _ = c8_report.approve_baseline(
        stream=_STREAM,
        parser_pipeline=p0,
        package_version="1.0.0",
        git_commit="abcdef123456",
        approver="alice",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )
    c8_report.revoke_approval(
        approval_sha256=app0,
        revoked_by="alice",
        reason="Security defect in active baseline",
        db=db,
        cas=cas,
        outbox=outbox,
        schemas=schemas,
        config=workbench_config,
    )

    rec = reconcile.check_stream(
        stream=_STREAM,
        pipeline_id=_PIPE_ID,
        es_read=es_read,
        db=db,
        outbox=outbox,
        config=workbench_config,
        raise_alarm_on_mismatch=False,
    )
    assert rec.ok is False
    assert rec.reason_code == ReasonCode.APPROVAL_REVOKED

    with pytest.raises(WorkbenchError) as exc_ack:
        c9_release.ack_alarms(
            stream=_STREAM,
            pipeline_id=_PIPE_ID,
            reason="cannot ack while active approval revoked",
            operator="alice",
            es_read=es_read,
            db=db,
            cas=cas,
            outbox=outbox,
            config=workbench_config,
        )
    assert exc_ack.value.reason_code == ReasonCode.REFUSE_RUN
    assert exc_ack.value.http_status == 409
