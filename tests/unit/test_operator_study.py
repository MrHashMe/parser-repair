"""Behavioral contracts for the private, off-core T11 study instrument."""

from __future__ import annotations

import json

import pytest

from parser_repair.core.cas import CASStore
from parser_repair.core.schemas import SchemaRegistry, utc_now_iso
from scripts import operator_study as study
from tests.unit.test_c8_c9_ops import _make_gate_report


def _put(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def _responses(folder, role, caught=8, false_rejects=1):
    key = study._read(folder / "private" / "key.json")
    path = folder / role / "responses.json"
    response = study._read(path)
    for row in response["ratings"]:
        digest = key["roles"][role]["aliases"][row["card"]]
        truth = key["items"][digest]["truth"]
        if truth == "reject":
            reject = caught > 0
            caught -= 1
        else:
            reject = false_rejects > 0
            false_rejects -= 1
        row.update(
            decision="reject" if reject else "accept",
            reason="wrong_mapping" if reject else "meets_requirement",
            provenance_guess="unknown",
        )
    _put(path, response)
    return path


@pytest.fixture
def packet(tmp_path):
    folder = tmp_path / "t11"
    commitment = study.prepare(study.rehearsal_items(), "rehearsal", folder)
    return folder, commitment


def test_blinded_counterbalance_uses_different_aliases_and_preserves_private_truth(packet):
    folder, _ = packet
    key = study._read(folder / "private" / "key.json")
    primary, peer = (key["roles"][r]["aliases"] for r in ("primary", "peer"))
    assert set(primary).isdisjoint(peer)
    assert list(primary.values()) == list(reversed(peer.values()))
    assert len(primary) == 30
    for role in ("primary", "peer"):
        participant_files = list((folder / role).iterdir())
        assert {f.name for f in participant_files} == {"packet.html", "responses.json"}
        raw = (folder / role / "packet.html").read_text(encoding="utf-8")
        assert "illustrative" in raw and all(digest not in raw for digest in key["items"])
        assert all(alias in raw for alias in key["roles"][role]["aliases"])
        assert all(
            not value["decision"]
            for value in study._read(folder / role / "responses.json")["ratings"]
        )


@pytest.mark.parametrize(
    ("caught", "false_rejects", "expect"), [(8, 1, True), (7, 1, False), (8, 2, False)]
)
def test_t11_boundaries_and_intervals(packet, caught, false_rejects, expect):
    folder, commitment = packet
    primary = _responses(folder, "primary", caught, false_rejects)
    report = study.score(folder, commitment, primary)
    row = report["raters"]["primary"]
    assert row["thresholds_met"] is expect
    assert (row["planted_caught"]["k"], row["planted_caught"]["n"]) == (caught, 10)
    assert (row["correct_falsely_rejected"]["k"], row["correct_falsely_rejected"]["n"]) == (
        false_rejects,
        20,
    )
    ci = row["planted_caught"]
    assert 0 < ci["ci_lo"] < ci["point"] < ci["ci_hi"] < 1
    assert report["adoption_verdict"] == "Inconclusive" and report["source"] == "rehearsal"
    assert not report["independent_human_identity_verified"]


def test_peer_agreement_corrects_for_chance_and_degenerate_denominator(packet):
    folder, commitment = packet
    primary = _responses(folder, "primary", 10, 0)
    peer = _responses(folder, "peer", 0, 0)
    report = study.score(folder, commitment, primary, peer)
    assert report["peer_agreement"]["observed"] == pytest.approx(20 / 30)
    assert report["peer_agreement"]["cohen_kappa"] == pytest.approx(0)
    primary = _responses(folder, "primary", 0, 0)
    assert study.score(folder, commitment, primary, peer)["peer_agreement"]["cohen_kappa"] is None


@pytest.mark.parametrize(
    "alter",
    [
        "missing",
        "duplicate",
        "unknown",
        "blank",
        "unexpected",
        "mismatched_reason",
        "packet",
        "role",
    ],
)
def test_rejects_invalid_responses(packet, alter):
    folder, commitment = packet
    path = _responses(folder, "primary")
    sheet = study._read(path)
    rows = sheet["ratings"]
    if alter == "missing":
        rows.pop()
    elif alter == "duplicate":
        rows[-1] = rows[0].copy()
    elif alter == "unknown":
        rows[0]["card"] = "unknown"
    elif alter == "blank":
        rows[0]["decision"] = ""
    elif alter == "unexpected":
        rows[0]["private_notes"] = "private"
    elif alter == "mismatched_reason":
        rows[0].update(decision="reject", reason="meets_requirement")
    elif alter == "packet":
        sheet["packet_sha256"] = "altered"
    else:
        sheet["role"] = "peer"
    _put(path, sheet)
    with pytest.raises(ValueError):
        study.score(folder, commitment, path)


def test_receipt_enrollment_uses_frozen_contract_and_redacts_metadata(tmp_path):
    cas = CASStore(tmp_path / "cas")

    def pipeline(field):
        return {
            "description": "identity at pipeline",
            "processors": [
                {
                    "rename": {
                        "field": field,
                        "target_field": "source.port",
                        "tag": "identity at tag",
                    }
                }
            ],
        }

    base, candidate = (cas.put_json(pipeline(f)) for f in ("old", "new"))
    witness = "sha256:" + "a" * 64
    gate = _make_gate_report("sample", witness, candidate, witness)
    receipt = {
        "schema": "EvidenceReceipt v1",
        "job_id": "sample",
        "attempt_no": 1,
        "method": "b1_v1",
        "producer": "C6 Gates",
        "created_at": utc_now_iso(),
        "base_sha256": base,
        "candidate_sha256": candidate,
        "proposal_sha256": witness,
        "gate_report_sha256": cas.put_json(gate),
        "oracle_sha256": witness,
        "environment_sha256": witness,
        "model_sha256": None,
        "prompt_sha256": None,
        "bundle_sha256": witness,
    }
    SchemaRegistry(study.SPECS).validate("EvidenceReceipt v1", receipt)
    catalog = tmp_path / "catalog.json"
    entry = {
        "receipt_sha256": cas.put_json(receipt),
        "expected": "accept",
        "review_requirement": "Preserve source.port",
    }
    _put(catalog, {"schema": "T11 catalog v1", "items": [entry]})
    (row,) = study.catalog_items(catalog, cas.cas_dir)
    assert row["methods"] == ["b1_v1"] and row["receipts"] == [entry["receipt_sha256"]]
    assert "identity at" not in str(row["card"]) and "source.port" in row["card"]["diff"]
    receipt["job_id"] = "different"
    entry["receipt_sha256"] = cas.put_json(receipt)
    _put(catalog, {"schema": "T11 catalog v1", "items": [entry]})
    with pytest.raises(ValueError, match="disagree"):
        study.catalog_items(catalog, cas.cas_dir)


def test_edited_key_packet_wrong_participant_and_reuse_are_rejected(packet):
    folder, commitment = packet
    primary = _responses(folder, "primary")
    with pytest.raises(ValueError, match="assigned"):
        study.score(folder, commitment, folder / "peer" / "responses.json")
    with pytest.raises(ValueError, match="commitment"):
        study.score(folder, "sha256:" + "0" * 64, primary)
    with pytest.raises(ValueError, match="new output"):
        study.prepare(study.rehearsal_items(), "rehearsal", folder)
    with (folder / "primary" / "packet.html").open("ab") as handle:
        handle.write(b"edited")
    with pytest.raises(ValueError, match="changed"):
        study.score(folder, commitment, primary)


def test_shared_candidate_repeated_arms_are_rated_once():
    items = study.rehearsal_items()
    items[0]["methods"] = ["b1_v1"]
    duplicate = {**items[0], "methods": ["c4"]}
    index = study._index([*items, duplicate])
    assert len(index) == 30 and index[items[0]["candidate"]]["methods"] == ["b1_v1", "c4"]
    with pytest.raises(ValueError, match="Conflicting"):
        study._index([*items, {**duplicate, "truth": "accept"}])
    with pytest.raises(ValueError, match="distinct"):
        study._index([*items[:-1], duplicate])
