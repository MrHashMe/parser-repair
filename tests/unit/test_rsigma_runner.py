"""Unit tests for core/rsigma_runner.py and all 15 ASA/Fortinet Sigma rules."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from parser_repair.core.rsigma_runner import RSigmaRunner, evaluate_sigma_rule
from parser_repair.core.schemas import sha256_hex

REPO_ROOT = Path(__file__).resolve().parents[2]
SIGMA_RULES_PATH = REPO_ROOT / "configs" / "fixtures" / "sigma_rules_asa.yml"


def _eid(label: str) -> str:
    return sha256_hex(label.encode("utf-8"))


def test_load_all_15_sigma_rules_and_verify_each_rule_triggers() -> None:
    runner = RSigmaRunner(rsigma_bin="__offline_test_binary__")
    rules = runner.load_rules(SIGMA_RULES_PATH)
    assert len(rules) == 15

    expected_ids = [
        "asa-001-tcp-conn-built",
        "asa-002-tcp-conn-teardown",
        "asa-003-udp-conn-built",
        "asa-004-acl-deny",
        "asa-005-ssh-auth-failure",
        "asa-006-vpn-session-login",
        "asa-007-nat-translation",
        "asa-008-ips-threat-drop",
        "asa-009-high-risk-rdp-port",
        "asa-010-high-risk-smb-port",
        "asa-011-admin-config-change",
        "asa-012-port-scan-detected",
        "asa-013-dns-udp-53-external",
        "asa-014-rfc1918-to-external-ssh",
        "asa-015-fortinet-transfer-deny",
    ]
    assert [r["id"] for r in rules] == expected_ids

    by_id = {r["id"]: r for r in rules}

    positive_samples: dict[str, dict[str, Any]] = {
        "asa-001-tcp-conn-built": {"event": {"code": "302013"}, "network": {"transport": "tcp"}},
        "asa-002-tcp-conn-teardown": {"event": {"code": "302014"}},
        "asa-003-udp-conn-built": {"event": {"code": "302015"}, "network": {"transport": "udp"}},
        "asa-004-acl-deny": {"event": {"code": "106023", "action": "deny"}},
        "asa-005-ssh-auth-failure": {"event": {"code": "113015", "outcome": "failure"}},
        "asa-006-vpn-session-login": {"event": {"code": "113039"}},
        "asa-007-nat-translation": {"event": {"code": "305011"}},
        "asa-008-ips-threat-drop": {"event": {"code": "430001", "action": "drop"}},
        "asa-009-high-risk-rdp-port": {"event": {"code": "302013"}, "destination": {"port": 3389}},
        "asa-010-high-risk-smb-port": {"event": {"code": "302013"}, "destination": {"port": 445}},
        "asa-011-admin-config-change": {"event": {"code": "111008"}},
        "asa-012-port-scan-detected": {"event": {"code": "733100"}},
        "asa-013-dns-udp-53-external": {
            "destination": {"port": 53, "ip": "198.51.100.53"},
            "network": {"transport": "udp"},
        },
        "asa-014-rfc1918-to-external-ssh": {
            "destination": {"port": 22, "ip": "203.0.113.22"},
            "source": {"ip": "192.168.10.5"},
        },
        "asa-015-fortinet-transfer-deny": {"event": {"module": "fortinet", "action": "deny"}},
    }

    for rule_id, doc in positive_samples.items():
        assert evaluate_sigma_rule(by_id[rule_id], doc) is True, f"{rule_id} failed to match positive doc"

    # Negative CIDR filter checks on rules 13 & 14
    internal_dns = {
        "destination": {"port": 53, "ip": "10.10.1.53"},
        "network": {"transport": "udp"},
    }
    assert evaluate_sigma_rule(by_id["asa-013-dns-udp-53-external"], internal_dns) is False

    internal_ssh = {
        "destination": {"port": 22, "ip": "172.16.5.10"},
        "source": {"ip": "192.168.10.5"},
    }
    assert evaluate_sigma_rule(by_id["asa-014-rfc1918-to-external-ssh"], internal_ssh) is False


def test_sigma_modifiers_and_recursive_condition_parser() -> None:
    rule = {
        "id": "custom-modifier-test",
        "detection": {
            "sel_a": {
                "user.name|startswith": "adm",
                "user.name|endswith": "01",
                "message|contains|all": ["login", "ssh"],
                "source.ip|cidr": ["192.0.2.0/24", "198.51.100.0/24"],
            },
            "sel_b": {
                "event.code|re": r"^1130\d{2}$",
                "tags|contains": "critical",
            },
            "filter_ignore": {
                "observer.hostname": "test-*",
            },
            "condition": "(1 of sel_* and all of sel_*) and not filter_ignore",
        },
    }
    hit_doc = {
        "user": {"name": "admin_01"},
        "message": "SSH login succeeded",
        "source": {"ip": "192.0.2.55"},
        "event": {"code": "113015"},
        "tags": ["auth", "critical"],
        "observer": {"hostname": "prod-fw-01"},
    }
    assert evaluate_sigma_rule(rule, hit_doc) is True

    filtered_doc = dict(hit_doc)
    filtered_doc["observer"] = {"hostname": "test-fw-01"}
    assert evaluate_sigma_rule(rule, filtered_doc) is False

    # Strict bool != int check (True must NOT match 1)
    bool_rule = {
        "id": "bool-int-strict",
        "detection": {"sel": {"flag": 1}, "condition": "1 of them"},
    }
    assert evaluate_sigma_rule(bool_rule, {"flag": True}) is False
    assert evaluate_sigma_rule(bool_rule, {"flag": 1}) is True

    # Exists, cased, OR, list-of-dicts, keyword list, null check
    rich_rule = {
        "id": "rich-sigma-features",
        "detection": {
            "sel_exists": {"user.name|exists": True, "user.name|cased": "Admin"},
            "sel_keywords": ["critical_token"],
            "sel_list_maps": [{"event.code": "999"}, {"event.code": "100", "missing": None}],
            "condition": "sel_exists or sel_keywords or sel_list_maps",
        },
    }
    assert evaluate_sigma_rule(rich_rule, {"user": {"name": "Admin"}}) is True
    assert evaluate_sigma_rule(rich_rule, {"user": {"name": "admin"}}) is False
    assert evaluate_sigma_rule(rich_rule, {"msg": "found CRITICAL_TOKEN here"}) is True
    assert evaluate_sigma_rule(rich_rule, {"event": {"code": "100"}}) is True


def test_rsigma_engine_error_on_bad_condition_and_live_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bad_rules = tmp_path / "bad.yml"
    bad_rules.write_text(
        "title: Bad\nid: bad-1\ndetection:\n  sel:\n    a: 1\n  condition: unknown_ident\n",
        encoding="utf-8",
    )
    runner = RSigmaRunner(rsigma_bin="__offline_test_binary__")
    res = runner.evaluate(
        rules_path=bad_rules,
        expected_events=[(_eid("x"), {"a": 1})],
        actual_events=[(_eid("x"), {"a": 1})],
    )
    assert res.engine_errors == 1

    # Live CLI non-zero exit records engine_errors == 1 fail-closed
    monkeypatch.setattr("shutil.which", lambda _: "/usr/local/bin/rsigma")
    monkeypatch.setattr(
        "subprocess.run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2, "", "boom"),
    )
    live_err = RSigmaRunner(rsigma_bin="rsigma").evaluate(
        rules_path=SIGMA_RULES_PATH,
        expected_events=[(_eid("x"), {})],
        actual_events=[(_eid("x"), {})],
    )
    assert live_err.is_mock is False
    assert live_err.engine_errors == 1


def test_rsigma_evaluate_lost_added_and_vacuous() -> None:
    runner = RSigmaRunner(rsigma_bin="__offline_test_binary__")
    e1 = _eid("ev1")
    e2 = _eid("ev2")

    # Lost alert (actual dropped event.action) + added alert (actual spuriously got fortinet deny)
    expected = [
        (e1, {"event": {"code": "106023", "action": "deny"}}),
        (e2, {"event": {"code": "999999"}}),
    ]
    actual = [
        (e1, {"event": {"code": "106023"}}),
        (e2, {"event": {"module": "fortinet", "action": "deny"}}),
    ]
    res = runner.evaluate(
        rules_path=SIGMA_RULES_PATH,
        expected_events=expected,
        actual_events=actual,
    )
    assert res.rsigma_version == "0.23.0"
    assert res.is_mock is True
    assert res.rules_evaluated == 15
    assert res.lost_alerts == 1
    assert res.added_alerts == 1
    assert res.engine_errors == 0
    assert res.vacuous is False
    assert len(res.per_event_verdicts) == 30
    assert all(
        set(v.keys()) == {"event_id", "rule_id", "expected_alert", "actual_alert", "match"}
        for v in res.per_event_verdicts
    )

    # Vacuous when no rule triggers on either expected or actual
    vac = runner.evaluate(
        rules_path=SIGMA_RULES_PATH,
        expected_events=[(e2, {"event": {"code": "999999"}})],
        actual_events=[(e2, {"event": {"code": "999999"}})],
    )
    assert vac.vacuous is True
    assert vac.lost_alerts == 0 and vac.added_alerts == 0


def test_rsigma_live_cli_dispatch_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = RSigmaRunner(rsigma_bin="rsigma")
    e1 = _eid("live-ev1")

    monkeypatch.setattr("shutil.which", lambda _: "/usr/local/bin/rsigma")

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        # Verify fallback parsing when flat JSON lines are emitted
        out = json.dumps({"_workbench_event_id": e1, "rule_id": "asa-001-tcp-conn-built"}) + "\n"
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr("subprocess.run", fake_run)

    res = runner.evaluate(
        rules_path=SIGMA_RULES_PATH,
        expected_events=[(e1, {"event": {"code": "302013", "transport": "tcp"}})],
        actual_events=[(e1, {"event": {"code": "302013", "transport": "tcp"}})],
    )
    assert res.is_mock is False
    assert res.rules_evaluated == 15
    assert res.lost_alerts == 0
    assert res.added_alerts == 0
    assert res.vacuous is False


@pytest.mark.parametrize("result_kind", ["valid", "unattributed", "unknown_event", "unknown_rule", "malformed"])
def test_flat_match_requires_correlation_and_known_rule(monkeypatch, result_kind) -> None:
    eid = _eid("wire-contract")
    monkeypatch.setattr("shutil.which", lambda _: "/test/rsigma")

    def run(cmd, **kwargs):
        assert "--include-event" in cmd
        match = {"rule_id": "asa-001-tcp-conn-built", "event": {"_workbench_event_id": eid}}
        if result_kind == "unattributed":
            del match["event"]
        elif result_kind == "unknown_event":
            match["event"]["_workbench_event_id"] = "unseen"
        elif result_kind == "unknown_rule":
            match["rule_id"] = "absent"
        data = json.dumps([] if result_kind == "malformed" else match)
        return subprocess.CompletedProcess(cmd, 0, data + "\n", "")

    monkeypatch.setattr(subprocess, "run", run)
    result = RSigmaRunner().evaluate(rules_path=SIGMA_RULES_PATH,
                                     expected_events=[(eid, {})], actual_events=[(eid, {})])
    assert result.engine_errors == (0 if result_kind == "valid" else 1)
    if result_kind == "valid":
        assert not result.vacuous
        assert any(row["actual_alert"] for row in result.per_event_verdicts)


def test_rsigma_023_live_cli_contract_nested_ndjson(monkeypatch: pytest.MonkeyPatch) -> None:
    """Contract fixture verifying exact rsigma 0.23.0 CLI args and nested NDJSON parsing."""
    runner = RSigmaRunner(rsigma_bin="rsigma")
    e1 = _eid("rsigma023-ev1")
    e2 = _eid("rsigma023-ev2")

    monkeypatch.setattr("shutil.which", lambda _: "/usr/local/bin/rsigma")

    captured_cmds: list[list[str]] = []
    captured_events_batches: list[list[dict[str, Any]]] = []
    call_idx = {"n": 0}

    def fake_rsigma_023(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_cmds.append(list(cmd))
        # Event bodies carry the per-input ID needed to attribute a reported alert.
        assert cmd[:8] == [
            "/usr/local/bin/rsigma",
            "engine",
            "eval",
            "-r",
            str(SIGMA_RULES_PATH),
            "--output-format",
            "ndjson",
            "--include-event",
        ]
        assert cmd[8] == "-e"
        assert cmd[9].startswith("@")
        event_file = Path(cmd[9][1:])
        assert event_file.is_file()
        loaded = [
            json.loads(line)
            for line in event_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        captured_events_batches.append(loaded)

        call_idx["n"] += 1
        if call_idx["n"] == 1:
            # Expected batch: e1 triggers asa-001-tcp-conn-built
            ndjson = (
                json.dumps(
                    {
                        "header": {
                            "rule_id": "asa-001-tcp-conn-built",
                            "title": "Cisco ASA TCP Connection Built",
                            "level": "low",
                        },
                        "event": {
                            "_workbench_event_id": e1,
                            "event": {"code": "302013"},
                            "network": {"transport": "tcp"},
                        },
                    }
                )
                + "\n"
            )
        else:
            # Actual batch: e1 misses asa-001 (lost_alert=1), e2 triggers asa-015 (added_alert=1)
            ndjson = (
                json.dumps(
                    {
                        "header": {
                            "rule_id": "asa-015-fortinet-transfer-deny",
                            "title": "Fortinet Transfer Deny",
                            "level": "medium",
                        },
                        "event": {
                            "_workbench_event_id": e2,
                            "event": {"module": "fortinet", "action": "deny"},
                        },
                    }
                )
                + "\n"
            )
        return subprocess.CompletedProcess(cmd, 0, ndjson, "")

    monkeypatch.setattr("subprocess.run", fake_rsigma_023)

    res = runner.evaluate(
        rules_path=SIGMA_RULES_PATH,
        expected_events=[
            (e1, {"event": {"code": "302013"}, "network": {"transport": "tcp"}}),
            (e2, {"event": {"code": "999999"}}),
        ],
        actual_events=[
            (e1, {"event": {"code": "302013"}}),
            (e2, {"event": {"module": "fortinet", "action": "deny"}}),
        ],
    )
    assert len(captured_cmds) == 2
    assert len(captured_events_batches) == 2
    assert [ev["_workbench_event_id"] for ev in captured_events_batches[0]] == [e1, e2]
    assert res.is_mock is False
    assert res.rsigma_version == "0.23.0"
    assert res.rules_evaluated == 15
    assert res.lost_alerts == 1
    assert res.added_alerts == 1
    assert res.engine_errors == 0
    assert res.vacuous is False


def test_rsigma_unsupported_modifier_fails_closed_even_under_short_circuit() -> None:
    """Unsupported modifiers MUST fail closed in `_validate_selection_modifiers` even when an
    earlier AND/OR predicate short-circuits before `_match_field_predicate` runs.
    """
    short_circuit_and = {
        "id": "sc-and-unsupported-mod",
        "detection": {
            "sel": {
                "event.code": "302013",
                "destination.port|gt": 1024,
            },
            "condition": "sel",
        },
    }
    # First key (`event.code == "302013"`) fails on `event.code == "999999"`, so `all()`
    # short-circuits; `_validate_selection_modifiers` MUST still fail closed with ValueError!
    with pytest.raises(ValueError, match="Unsupported Sigma field modifier"):
        evaluate_sigma_rule(short_circuit_and, {"event": {"code": "999999"}})

    short_circuit_or = {
        "id": "sc-or-unsupported-mod",
        "detection": {
            "sel": [
                {"event.code": "302013"},
                {"destination.port|lte": 1024},
            ],
            "condition": "sel",
        },
    }
    # First list item matches; `_validate_selection_modifiers` MUST still reject `|lte`!
    with pytest.raises(ValueError, match="Unsupported Sigma field modifier"):
        evaluate_sigma_rule(short_circuit_or, {"event": {"code": "302013"}})
