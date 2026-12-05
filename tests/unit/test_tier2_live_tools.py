"""Tier-2 live-GPU tooling tests: Tier-C corpus (case_17..case_32), HttpLLMAdapter LM Studio
compatibility (/tokenize fallback, /health fallback, 400 retry, SSE TTFT/ITL profiler),
`scripts/run_t2_live_gpu.py` end-to-end against a loopback mock OpenAI server,
`scripts/tag_release.py` (Component #21), and `scripts/startup_mac.sh` (Component #17).
"""

from __future__ import annotations

import copy
import csv
import http.server
import importlib.util
import json
import os
import shutil
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.adapters.llm_http import (
    HttpLLMAdapter,
    StreamingProfile,
    resolve_llm_env_options,
)
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c5_linter import lint_raw_reply
from parser_repair.core.c6_c7_gates import evaluate_candidate
from parser_repair.core.cas import CASStore
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.evaluator import _load_benchmark_cases
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import SchemaRegistry, canonical_json_bytes, sha256_prefixed
from parser_repair.errors import ReasonCode, WorkbenchError

REPO_ROOT = Path(__file__).resolve().parents[2]
SPECS_DIR = REPO_ROOT / "docs" / "specs"
TIER1_DIR = REPO_ROOT / "configs" / "fixtures" / "benchmark_cases"
EXT_DIR = REPO_ROOT / "configs" / "fixtures" / "benchmark_cases_extended"
STARTUP_SH = REPO_ROOT / "scripts" / "startup_mac.sh"
EXT_FILES = sorted(EXT_DIR.glob("case_*.json"))
_ABSTAIN = '{"schema_version":"1.0.0","kind":"abstain","abstention_reason":{"code":"other","text":"ok"}}'

# Gold-standard reference repairs for the Tier-C corpus (NEVER shipped to C4; test-only oracle).
GOLD_REPAIRS: dict[str, dict[str, Any]] = {'case_17_asa_302020_icmp_ftd': {'schema_version': '1.0.0',
                                 'kind': 'patch',
                                 'ops': [{'op': 'insert',
                                          'pipeline': 'logs-cisco_asa.log-default',
                                          'pointer': '/processors/5',
                                          'processor': {'convert': {'field': 'destination.port',
                                                                    'type': 'integer',
                                                                    'ignore_missing': True}}},
                                         {'op': 'replace',
                                          'pipeline': 'logs-cisco_asa.log-default',
                                          'pointer': '/processors/0',
                                          'processor': {'grok': {'field': 'message',
                                                                 'patterns': ['%{SYSLOGTIMESTAMP:cisco.asa.timestamp} '
                                                                              '%{HOSTNAME:observer.hostname} '
                                                                              '%(?:ASA|FTD)-%{INT:cisco.asa.severity}-%{INT:event.code}: '
                                                                              'Built '
                                                                              '%{CISCO_DIRECTION:network.direction} '
                                                                              '%{WORD:network.transport} '
                                                                              'connection for faddr '
                                                                              '%{IPV4:source.ip}/%{INT:source.port} '
                                                                              'gaddr '
                                                                              '%{IPV4:destination.nat.ip}/%{INT:destination.nat.port} '
                                                                              'laddr '
                                                                              '%{IPV4:destination.ip}/%{INT:destination.port} '
                                                                              'type '
                                                                              '%{INT:cisco.asa.icmp_type} '
                                                                              'code '
                                                                              '%{INT:cisco.asa.icmp_code}']}}}],
                                 'explanation': 'Gold reference repair for case_17_asa_302020_icmp_ftd: '
                                                '%ASA-6-302020 -> %FTD-6-302020 ICMP prefix drift + missing '
                                                'destination.port integer convert (2-op)'},
 'case_18_asa_106015_deny_tcp_rename': {'schema_version': '1.0.0',
                                        'kind': 'patch',
                                        'ops': [{'op': 'replace',
                                                 'pipeline': 'logs-cisco_asa.log-default',
                                                 'pointer': '/processors/7',
                                                 'processor': {'rename': {'field': 'cisco.asa.action',
                                                                          'target_field': 'event.action',
                                                                          'ignore_missing': True,
                                                                          'override_target': True}}}],
                                        'explanation': 'Gold reference repair for '
                                                       'case_18_asa_106015_deny_tcp_rename: Field rename '
                                                       'cisco.asa.action -> event.action (106015 deny TCP no '
                                                       'connection; ECS template upgrade)'},
 'case_19_asa_710005_udp_dissect': {'schema_version': '1.0.0',
                                    'kind': 'patch',
                                    'ops': [{'op': 'replace',
                                             'pipeline': 'logs-cisco_asa.log-default',
                                             'pointer': '/processors/7',
                                             'processor': {'dissect': {'field': 'cisco.asa.nat_body',
                                                                       'pattern': 'from '
                                                                                  '%{source.ip}/%{source.port} '
                                                                                  '| '
                                                                                  '%{cisco.asa.interface.out}:%{destination.ip}/%{destination.port}'}}}],
                                    'explanation': 'Gold reference repair for '
                                                   'case_19_asa_710005_udp_dissect: dissect delimiter shift '
                                                   '` -> ` to ` | ` (710005 UDP request discarded)'},
 'case_20_asa_722022_vpn_kv_pipe': {'schema_version': '1.0.0',
                                    'kind': 'patch',
                                    'ops': [{'op': 'replace',
                                             'pipeline': 'logs-cisco_asa.log-default',
                                             'pointer': '/processors/7',
                                             'processor': {'kv': {'field': 'cisco.asa.kv_body',
                                                                  'field_split': '\\|',
                                                                  'value_split': '=',
                                                                  'target_field': 'cisco.asa.svc',
                                                                  'include_keys': ['group',
                                                                                   'user',
                                                                                   'ip',
                                                                                   'compression']}}}],
                                    'explanation': 'Gold reference repair for '
                                                   'case_20_asa_722022_vpn_kv_pipe: kv field_split changed '
                                                   'space -> pipe `|` (regex metachar; must be escaped) on '
                                                   '722022 SVC sessions'},
 'case_21_asa_113004_auth_date_iso': {'schema_version': '1.0.0',
                                      'kind': 'patch',
                                      'ops': [{'op': 'replace',
                                               'pipeline': 'logs-cisco_asa.log-default',
                                               'pointer': '/processors/1',
                                               'processor': {'date': {'field': 'cisco.asa.timestamp',
                                                                      'formats': ['MMM dd yyyy HH:mm:ss',
                                                                                  'MMM  d yyyy HH:mm:ss',
                                                                                  'ISO8601']}}}],
                                      'explanation': 'Gold reference repair for '
                                                     'case_21_asa_113004_auth_date_iso: Timestamp switched '
                                                     'syslog `MMM dd yyyy HH:mm:ss` -> ISO-8601 with `Z` '
                                                     '(date processor formats)'},
 'case_22_asa_419002_ips_split_semi': {'schema_version': '1.0.0',
                                       'kind': 'patch',
                                       'ops': [{'op': 'replace',
                                                'pipeline': 'logs-cisco_asa.log-default',
                                                'pointer': '/processors/7',
                                                'processor': {'split': {'field': 'cisco.asa.tags_raw',
                                                                        'target_field': 'cisco.asa.tags',
                                                                        'separator': ';'}}}],
                                       'explanation': 'Gold reference repair for '
                                                      'case_22_asa_419002_ips_split_semi: split separator '
                                                      'drift `,` -> `;` on 419002 threat tags'},
 'case_23_asa_111008_admin_gsub_brackets': {'schema_version': '1.0.0',
                                            'kind': 'patch',
                                            'ops': [{'op': 'replace',
                                                     'pipeline': 'logs-cisco_asa.log-default',
                                                     'pointer': '/processors/7',
                                                     'processor': {'gsub': {'field': 'user.name',
                                                                            'pattern': "['\\[\\]]",
                                                                            'replacement': ''}}}],
                                            'explanation': 'Gold reference repair for '
                                                           'case_23_asa_111008_admin_gsub_brackets: Square '
                                                           'brackets around user.name (`[netops2]` vs '
                                                           "`'netops2'`) need gsub character-class update"},
 'case_24_asa_305011_nat_json_nested': {'schema_version': '1.0.0',
                                        'kind': 'patch',
                                        'ops': [{'op': 'replace',
                                                 'pipeline': 'logs-cisco_asa.log-default',
                                                 'pointer': '/processors/7',
                                                 'processor': {'json': {'field': 'cisco.asa.payload',
                                                                        'target_field': 'cisco.asa.parsed'}}}],
                                        'explanation': 'Gold reference repair for '
                                                       'case_24_asa_305011_nat_json_nested: json processor '
                                                       'target_field drift cisco.asa.meta -> '
                                                       'cisco.asa.parsed (nested NAT xlate metadata)'},
 'case_25_fortinet_traffic_kv_comma': {'schema_version': '1.0.0',
                                       'kind': 'patch',
                                       'ops': [{'op': 'replace',
                                                'pipeline': 'logs-fortinet_fortigate.log-default',
                                                'pointer': '/processors/0',
                                                'processor': {'kv': {'field': 'message',
                                                                     'field_split': '[ ,]',
                                                                     'value_split': '=',
                                                                     'target_field': 'fortinet.firewall',
                                                                     'include_keys': ['devname',
                                                                                      'logid',
                                                                                      'type',
                                                                                      'subtype',
                                                                                      'action',
                                                                                      'srcip',
                                                                                      'srcport',
                                                                                      'dstip',
                                                                                      'dstport',
                                                                                      'proto',
                                                                                      'service',
                                                                                      'policyid']}}}],
                                       'explanation': 'Gold reference repair for '
                                                      'case_25_fortinet_traffic_kv_comma: Fortinet FortiGate '
                                                      'traffic KV field_split space -> comma (FortiOS 7.6 '
                                                      'CSV syslog mode); legacy space lines must still '
                                                      'parse'},
 'case_26_fortinet_sslvpn_rename_user': {'schema_version': '1.0.0',
                                         'kind': 'patch',
                                         'ops': [{'op': 'insert',
                                                  'pipeline': 'logs-fortinet_fortigate.log-default',
                                                  'pointer': '/processors/3',
                                                  'processor': {'rename': {'field': 'fortinet.vpn.srcuser',
                                                                           'target_field': 'user.name',
                                                                           'ignore_missing': True,
                                                                           'override_target': True}}},
                                                 {'op': 'insert',
                                                  'pipeline': 'logs-fortinet_fortigate.log-default',
                                                  'pointer': '/processors/2',
                                                  'processor': {'rename': {'field': 'fortinet.vpn.srcip',
                                                                           'target_field': 'source.ip',
                                                                           'ignore_missing': True,
                                                                           'override_target': True}}}],
                                         'explanation': 'Gold reference repair for '
                                                        'case_26_fortinet_sslvpn_rename_user: FortiOS 7.6 '
                                                        'SSL-VPN keys renamed remip/user -> srcip/srcuser; '
                                                        'ECS source.ip/user.name renames must cover both'},
 'case_27_fortinet_ips_port_convert': {'schema_version': '1.0.0',
                                       'kind': 'patch',
                                       'ops': [{'op': 'insert',
                                                'pipeline': 'logs-fortinet_fortigate.log-default',
                                                'pointer': '/processors/6',
                                                'processor': {'convert': {'field': 'destination.port',
                                                                          'type': 'integer',
                                                                          'ignore_missing': True}}}],
                                       'explanation': 'Gold reference repair for '
                                                      'case_27_fortinet_ips_port_convert: FortiOS 7.4 IPS '
                                                      'logs add dstport; destination.port arrives as string '
                                                      'and violates integer mapping (G5)'},
 'case_28_paloalto_traffic_dissect_csv': {'schema_version': '1.0.0',
                                          'kind': 'patch',
                                          'ops': [{'op': 'replace',
                                                   'pipeline': 'logs-panw.panos-default',
                                                   'pointer': '/processors/1',
                                                   'processor': {'dissect': {'field': 'message',
                                                                             'pattern': '%{?future_use},%{paloalto.receive_time},%{observer.serial_number},%{paloalto.type},%{paloalto.subtype},%{?config_version},%{paloalto.generated_time},%{source.ip},%{destination.ip},%{paloalto.rule},%{user.name},%{observer.ingress.zone},%{observer.egress.zone},%{source.port},%{destination.port},%{network.transport},%{event.action},%{network.bytes}'}}}],
                                          'explanation': 'Gold reference repair for '
                                                         'case_28_paloalto_traffic_dissect_csv: PAN-OS 11.1 '
                                                         'TRAFFIC CSV inserts source_user column after rule; '
                                                         'positional dissect shifts every later column'},
 'case_29_paloalto_threat_date_slash': {'schema_version': '1.0.0',
                                        'kind': 'patch',
                                        'ops': [{'op': 'replace',
                                                 'pipeline': 'logs-panw.panos-default',
                                                 'pointer': '/processors/1',
                                                 'processor': {'date': {'field': 'paloalto.generated_time',
                                                                        'formats': ['yyyy-MM-dd HH:mm:ss',
                                                                                    'yyyy/MM/dd '
                                                                                    'HH:mm:ss']}}}],
                                        'explanation': 'Gold reference repair for '
                                                       'case_29_paloalto_threat_date_slash: PAN-OS THREAT '
                                                       'generated_time format changed `yyyy-MM-dd HH:mm:ss` '
                                                       '-> `yyyy/MM/dd HH:mm:ss` (date processor)'},
 'case_30_openssh_auth_grok_sshd': {'schema_version': '1.0.0',
                                    'kind': 'patch',
                                    'ops': [{'op': 'replace',
                                             'pipeline': 'logs-system.auth-default',
                                             'pointer': '/processors/0',
                                             'processor': {'grok': {'field': 'message',
                                                                    'patterns': ['%{TIMESTAMP_ISO8601:system.auth.timestamp} '
                                                                                 '%{HOSTNAME:host.hostname} '
                                                                                 '%{WORD:process.name}\\[%{POSINT:process.pid}\\]: '
                                                                                 'Failed password for '
                                                                                 '(?:invalid user '
                                                                                 ')?%{USERNAME:user.name} '
                                                                                 'from %{IPV4:source.ip} '
                                                                                 'port %{POSINT:source.port} '
                                                                                 'ssh2']}}}],
                                    'explanation': 'Gold reference repair for '
                                                   'case_30_openssh_auth_grok_sshd: OpenSSH `Failed password '
                                                   'for invalid user <u>` variant breaks strict sshd grok '
                                                   '(optional prefix)'},
 'case_31_checkpoint_needs_script_abstain': {'schema_version': '1.0.0',
                                             'kind': 'abstain',
                                             'abstention_reason': {'code': 'needs_script',
                                                                   'text': 'HMAC-SHA256 integrity digest '
                                                                           'over loguid requires a Painless '
                                                                           'script processor (banned).'}},
 'case_32_openssh_silent_ip_port_swap': {'schema_version': '1.0.0',
                                         'kind': 'patch',
                                         'ops': [{'op': 'replace',
                                                  'pipeline': 'logs-system.auth-default',
                                                  'pointer': '/processors/0',
                                                  'processor': {'grok': {'field': 'message',
                                                                         'patterns': ['%{TIMESTAMP_ISO8601:system.auth.timestamp} '
                                                                                      '%{HOSTNAME:host.hostname} '
                                                                                      '%{WORD:process.name}\\[%{POSINT:process.pid}\\]: '
                                                                                      'Connection from '
                                                                                      '%{IPV4:source.ip} '
                                                                                      'port '
                                                                                      '%{POSINT:source.port} '
                                                                                      'on '
                                                                                      '%{IPV4:destination.ip} '
                                                                                      'port '
                                                                                      '%{POSINT:destination.port}',
                                                                                      '%{TIMESTAMP_ISO8601:system.auth.timestamp} '
                                                                                      '%{HOSTNAME:host.hostname} '
                                                                                      '%{WORD:process.name}\\[%{POSINT:process.pid}\\]: '
                                                                                      'Connection to '
                                                                                      '%{IPV4:destination.ip} '
                                                                                      'port '
                                                                                      '%{POSINT:destination.port} '
                                                                                      'from '
                                                                                      '%{IPV4:source.ip} '
                                                                                      'port '
                                                                                      '%{POSINT:source.port}']}}}],
                                         'explanation': 'Gold reference repair for '
                                                        'case_32_openssh_silent_ip_port_swap: Silent value '
                                                        'divergence: OpenSSH 9.x `Connection from <remote> '
                                                        'port <p> on <local> port 22` matches legacy generic '
                                                        'grok with source/destination swapped (0 ES errors)'}}


def _load_script(name: str) -> ModuleType:
    path = REPO_ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"_t2_scripts_{name}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _case(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def _simulate(es: MockESAdapter, pipe: dict[str, Any], msg: str) -> dict[str, Any]:
    doc: dict[str, Any] = es.simulate_pipeline("eval-es", "l15-read", pipe, [{"_source": {"message": msg}}])["docs"][0]
    return doc


# ---------------------------------------------------------------------------
# Tier-C corpus: case_17..case_32 structure, base-failure, and gold-repair gates
# ---------------------------------------------------------------------------


def test_extended_corpus_has_16_cases_and_combined_n32_over_10_clusters() -> None:
    assert [p.stem.split("_")[1] for p in EXT_FILES] == [str(n) for n in range(17, 33)]
    tier1 = [_case(p) for p in sorted(TIER1_DIR.glob("case_*.json"))]
    ext = [_case(p) for p in EXT_FILES]
    combined = tier1 + ext
    assert len(tier1) == 16 and len(ext) == 16 and len(combined) == 32
    assert len({c["case_id"] for c in combined}) == 32
    assert len({c["slug"] for c in combined}) == 32
    families = {c["family"] for c in combined}
    assert len(families) >= 10, families
    vendors = {c["stream"] for c in ext}
    assert {"cisco-asa", "fortinet-firewall", "panw-panos", "linux-sshd", "checkpoint-firewall"} <= vendors
    assert sum(1 for c in ext if c["expected_c4_outcome"] == "abstain") == 1
    assert set(GOLD_REPAIRS) == {c["slug"] for c in ext}
    # Same top-level JSON contract as the 16 Tier-1 cases
    tier1_keys = set(tier1[0].keys())
    for c in ext:
        assert set(c.keys()) == tier1_keys, c["slug"]


@pytest.mark.parametrize("case_path", EXT_FILES, ids=lambda p: p.stem)
def test_extended_case_structure_hashes_and_oracle(case_path: Path) -> None:
    case = _case(case_path)
    assert case["schema"] == "CaseBundle v1"
    assert case_path.stem == case["slug"]
    assert case["case_id"].startswith("case-") and len(case["case_id"]) == 21
    for key in ("old_events", "shown_failing", "heldout_lines", "shown_passing"):
        assert isinstance(case[key], list)
    for key in ("old_events", "shown_failing", "heldout_lines"):
        items = case[key]
        assert len(items) >= 3, f"{key} needs >= 3 entries"
        assert len({x["message"] for x in items}) == len(items), f"{key} messages not distinct"
        assert len({x["event_id"] for x in items}) == len(items)
        assert len({x["device"] for x in items}) >= 2
    assert len(case["shown_failing"]) <= 5
    shown_ids = {x["event_id"] for x in case["shown_failing"]}
    held_ids = {x["event_id"] for x in case["heldout_lines"]}
    assert shown_ids.isdisjoint(held_ids)
    assert {x["message"] for x in case["shown_failing"]}.isdisjoint({x["message"] for x in case["heldout_lines"]})
    assert case["base_sha256"] == sha256_prefixed(canonical_json_bytes(case["base_pipeline_body"]))
    assert case["oracle_sha256"] == sha256_prefixed(canonical_json_bytes(case["oracle"]))
    assert case["index_mapping"]["dynamic"] == "strict"
    assert (REPO_ROOT / case["sigma_rules_path"]).is_file()
    crit = case["oracle"]["critical_fields"]
    assert isinstance(crit, list) and crit
    exp_map = case["oracle"]["expected_by_event_id"]
    for ev in case["heldout_lines"] + case["shown_failing"]:
        assert exp_map[ev["event_id"]] == ev["expected"]
        assert ev["expected"] and set(ev["expected"]) - {"message"}, "oracle expected fields must be non-empty"
        assert ev["expected"]["message"] == ev["message"]


@pytest.mark.parametrize("case_path", EXT_FILES, ids=lambda p: p.stem)
def test_extended_case_base_passes_old_and_fails_drifted(case_path: Path) -> None:
    case = _case(case_path)
    base = case["base_pipeline_body"]
    es = MockESAdapter(index_mappings={case["index_name"]: case["index_mapping"]})
    for ev in case["old_events"] + case["shown_passing"]:
        doc = _simulate(es, base, ev["message"])
        assert "error" not in doc, ev["message"]
        assert doc["doc"]["_source"] == ev["expected"]
    for ev in case["shown_failing"] + case["heldout_lines"]:
        doc = _simulate(es, base, ev["message"])
        assert "error" in doc or doc["doc"]["_source"] != ev["expected"], ev["message"]
    if case["slug"] == "case_32_openssh_silent_ip_port_swap":
        # Silent drift: ZERO ES errors, only value divergence (src/dst swapped)
        for ev in case["shown_failing"]:
            doc = _simulate(es, base, ev["message"])
            assert "error" not in doc
            assert doc["doc"]["_source"]["source"]["ip"] == ev["expected"]["destination"]["ip"]


@pytest.fixture(scope="module")
def gate_env(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    tmp = tmp_path_factory.mktemp("tier_c_gates")
    cfg = WorkbenchConfig(project_root=REPO_ROOT, var_dir=tmp / "var")
    cfg.ensure_var_dirs()
    bundles = {b.slug: b for _, b in _load_benchmark_cases(EXT_DIR, seed=42)}
    return {
        "config": cfg,
        "schemas": SchemaRegistry(cfg.specs_dir),
        "cas": CASStore(cfg.cas_dir),
        "rsigma": RSigmaRunner("__offline_test__"),
        "bundles": bundles,
    }


@pytest.mark.parametrize("case_path", EXT_FILES, ids=lambda p: p.stem)
def test_extended_case_gold_repair_passes_c5_and_all_gates(case_path: Path, gate_env: dict[str, Any]) -> None:
    bundle = gate_env["bundles"][case_path.stem]
    gold = GOLD_REPAIRS[bundle.slug]
    lint = lint_raw_reply(
        json.dumps(gold).encode("utf-8"),
        job_id=f"gold-{bundle.slug}",
        case_id=bundle.case_id,
        attempt=1,
        producer="CLI manual",
        repairer="manual",
        model_id=None,
        request_digest=None,
        base_pipelines={bundle.base_pipeline: bundle.base_pipeline_body},
        schemas=gate_env["schemas"],
        cas=gate_env["cas"],
    )
    assert lint.ok, lint.rejection
    assert lint.proposal is not None
    if bundle.expected_c4_outcome == "abstain":
        assert gold["kind"] == "abstain" and gold["abstention_reason"]["code"] == "needs_script"
        assert lint.proposal["kind"] == "abstain"
        assert "log_hmac" in json.dumps(bundle.oracle["critical_fields"])
        return
    assert lint.candidate_pipelines is not None and lint.candidate_sha256 is not None
    es = MockESAdapter(index_mappings={bundle.index_name: bundle.index_mapping})
    es.seed_pipeline("eval-es", bundle.base_pipeline, bundle.base_pipeline_body)
    res = evaluate_candidate(
        job_id=f"gold-{bundle.slug}",
        attempt_no=1,
        method="c4",
        scope="held_out",
        bundle=bundle,
        proposal=lint.proposal,
        proposal_sha256=str(lint.proposal_sha256),
        candidate_pipeline=lint.candidate_pipelines[bundle.base_pipeline],
        candidate_sha256=lint.candidate_sha256,
        es_read=ESReadClient(es),
        rsigma=gate_env["rsigma"],
        schemas=gate_env["schemas"],
        cas=gate_env["cas"],
        config=gate_env["config"],
    )
    gates = res.gate_report["gates"]
    assert res.overall_pass, json.dumps(gates)
    for gk in ("g1", "g2", "g5", "g6"):
        assert gates[gk]["status"] == "True", gk
    assert gates["g4"]["status"] in ("True", "N/A")
    assert gates["g2"]["field_f1"] == 1.0
    assert res.receipt_sha256 is not None


def test_extended_case_abstain_oracle_is_unreachable_by_allowlisted_processors() -> None:
    case = _case(EXT_DIR / "case_31_checkpoint_needs_script_abstain.json")
    es = MockESAdapter()
    for ev in case["heldout_lines"]:
        out = _simulate(es, case["base_pipeline_body"], ev["message"])["doc"]["_source"]
        assert "log_hmac" not in out["checkpoint"]
        assert len(ev["expected"]["checkpoint"]["log_hmac"]) == 16
        trimmed = copy.deepcopy(ev["expected"])
        del trimmed["checkpoint"]["log_hmac"]
        assert out == trimmed


# ---------------------------------------------------------------------------
# HttpLLMAdapter: LM Studio / OpenAI-compatible hardening
# ---------------------------------------------------------------------------


def _key_file(tmp_path: Path) -> Path:
    key = tmp_path / "llm.key"
    key.write_text("helper-secret\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(key, 0o600)
    return key


@contextmanager
def _serve(handler_cls: type[http.server.BaseHTTPRequestHandler]) -> Iterator[int]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(port)
    finally:
        server.shutdown()
        server.server_close()


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else {}

    def _send_json(self, status: int, obj: Any) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_sse(self, events: list[tuple[float, bytes]]) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            for delay, payload in events:
                if delay:
                    time.sleep(delay)
                self.wfile.write(f"{len(payload):x}\r\n".encode() + payload + b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except OSError:
            return


def _chunk(content: str | None = None, finish: str | None = None, reasoning: str | None = None) -> bytes:
    delta: dict[str, Any] = {}
    if content is not None:
        delta["content"] = content
    if reasoning is not None:
        delta["reasoning_content"] = reasoning
    obj = {"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
    return b"data: " + json.dumps(obj).encode("utf-8") + b"\n\n"


def test_resolve_llm_env_options(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LLM_MODEL_NAME", raising=False)
    monkeypatch.delenv("LLM_DISABLE_THINKING", raising=False)
    assert resolve_llm_env_options() == (None, True)
    monkeypatch.setenv("LLM_MODEL_NAME", "  qwen3-27b-q4  ")
    monkeypatch.setenv("LLM_DISABLE_THINKING", "0")
    assert resolve_llm_env_options() == ("qwen3-27b-q4", False)
    monkeypatch.setenv("LLM_DISABLE_THINKING", "FALSE")
    assert resolve_llm_env_options()[1] is False
    monkeypatch.setenv("LLM_DISABLE_THINKING", "1")
    assert resolve_llm_env_options()[1] is True
    monkeypatch.setenv("LLM_MODEL_NAME", "   ")
    assert resolve_llm_env_options()[0] is None


def test_apply_model_overrides_deep_copies_and_respects_caller(tmp_path: Path) -> None:
    client = HttpLLMAdapter("http://127.0.0.1:8080", _key_file(tmp_path), model_name="m1")
    original: dict[str, Any] = {"model": "x", "messages": [{"role": "user", "content": "hi"}]}
    out = client._apply_model_overrides(original)
    assert out["model"] == "m1"
    assert out["chat_template_kwargs"] == {"enable_thinking": False}
    assert "chat_template_kwargs" not in original and original["model"] == "x"
    out["messages"][0]["content"] = "mutated"
    assert original["messages"][0]["content"] == "hi"
    caller = {"messages": [], "chat_template_kwargs": {"enable_thinking": True}}
    assert client._apply_model_overrides(caller)["chat_template_kwargs"] == {"enable_thinking": True}
    plain = HttpLLMAdapter("http://127.0.0.1:8080", _key_file(tmp_path), disable_thinking=False)
    assert plain.model_name is None and plain.disable_thinking is False
    assert plain._apply_model_overrides({"model": "keep", "messages": []}) == {"model": "keep", "messages": []}
    # Loopback guard still enforced for the new constructor kwargs
    with pytest.raises(ValueError):
        HttpLLMAdapter("http://10.0.0.5:8080", _key_file(tmp_path), model_name="m1")


def test_tokenize_404_falls_back_to_byte_estimator_and_caches(tmp_path: Path) -> None:
    hits = {"tokenize": 0}

    class _H(_QuietHandler):
        def do_POST(self) -> None:
            self._read_json()
            if self.path == "/tokenize":
                hits["tokenize"] += 1
                self._send_json(404, {"error": "not found"})
                return
            self._send_json(500, {})

    with _serve(_H) as port:
        client = HttpLLMAdapter(f"http://127.0.0.1:{port}", _key_file(tmp_path))
        assert client.last_tokenize_source == "server"
        assert client.tokenize("hello world") == (11 + 2) // 3 == 4
        assert client.last_tokenize_source == "byte_estimator"
        assert client.tokenize("") == 1
        assert client.tokenize("\u00e9" * 10) == (20 + 2) // 3
        assert hits["tokenize"] == 1  # cached: zero network after the first 404


def test_tokenize_405_uses_hf_tokenizer_when_available(tmp_path: Path) -> None:
    tokenizers = pytest.importorskip("tokenizers")
    from tokenizers.models import WordLevel
    from tokenizers.pre_tokenizers import Whitespace

    tok = tokenizers.Tokenizer(WordLevel({"[UNK]": 0, "hello": 1, "world": 2}, unk_token="[UNK]"))
    tok.pre_tokenizer = Whitespace()
    tok_path = tmp_path / "tokenizer.json"
    tok.save(str(tok_path))

    class _H(_QuietHandler):
        def do_POST(self) -> None:
            self._read_json()
            self._send_json(405, {})

    with _serve(_H) as port:
        client = HttpLLMAdapter(f"http://127.0.0.1:{port}", _key_file(tmp_path), tokenizer_json_path=tok_path)
        assert client.tokenize("hello world foo bar") == 4
        assert client.last_tokenize_source == "hf_tokenizers"


def test_tokenize_other_errors_still_raise(tmp_path: Path) -> None:
    class _H(_QuietHandler):
        def do_POST(self) -> None:
            self._read_json()
            self._send_json(500, {})

    with _serve(_H) as port:
        client = HttpLLMAdapter(f"http://127.0.0.1:{port}", _key_file(tmp_path))
        with pytest.raises(WorkbenchError) as exc:
            client.tokenize("x")
        assert exc.value.reason_code == ReasonCode.DEPENDENCY_ERROR
        assert client._tokenize_unsupported is False


def test_health_falls_back_to_v1_models_on_lm_studio(tmp_path: Path) -> None:
    mode = {"models": 200}

    class _H(_QuietHandler):
        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(404, {"error": "Unexpected endpoint"})
            elif self.path == "/v1/models":
                if mode["models"] == 200:
                    self._send_json(200, {"object": "list", "data": [{"id": "qwen3-8b"}]})
                else:
                    self._send_json(mode["models"], {})
            else:
                self._send_json(404, {})

    with _serve(_H) as port:
        client = HttpLLMAdapter(f"http://127.0.0.1:{port}", _key_file(tmp_path))
        assert client.health() is True
        assert client.verify_pid_liveness() is True
        mode["models"] = 401
        assert client.health() is False


def test_chat_400_retries_once_without_injected_kwargs(tmp_path: Path) -> None:
    bodies: list[dict[str, Any]] = []

    class _H(_QuietHandler):
        def do_POST(self) -> None:
            body = self._read_json()
            bodies.append(body)
            if "chat_template_kwargs" in body:
                self._send_json(400, {"error": "unknown field chat_template_kwargs"})
                return
            self._send_json(
                200,
                {
                    "choices": [{"finish_reason": "stop", "message": {"content": _ABSTAIN}}],
                    "usage": {"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10},
                },
            )

    with _serve(_H) as port:
        client = HttpLLMAdapter(f"http://127.0.0.1:{port}", _key_file(tmp_path), model_name="qwen")
        res = client.chat_completions({"model": "orig", "messages": []}, timeout_s=5.0)
        assert json.loads(res.raw_bytes)["kind"] == "abstain"
        assert len(bodies) == 2
        assert bodies[0]["chat_template_kwargs"] == {"enable_thinking": False}
        assert "chat_template_kwargs" not in bodies[1]
        assert bodies[0]["model"] == bodies[1]["model"] == "qwen"
        assert client._extra_body_rejected is True
        client.chat_completions({"messages": []}, timeout_s=5.0)
        assert len(bodies) == 3 and "chat_template_kwargs" not in bodies[2]
        # Caller-supplied chat_template_kwargs is NOT silently stripped on 400
        with pytest.raises(WorkbenchError) as exc:
            client.chat_completions({"messages": [], "chat_template_kwargs": {"enable_thinking": False}}, timeout_s=5.0)
        assert exc.value.reason_code == ReasonCode.DEPENDENCY_ERROR
        assert len(bodies) == 4


def test_list_models(tmp_path: Path) -> None:
    mode = {"m": "ok"}

    class _H(_QuietHandler):
        def do_GET(self) -> None:
            if self.headers.get("Authorization") != "Bearer helper-secret":
                self._send_json(401, {})
                return
            if mode["m"] == "ok":
                self._send_json(200, {"object": "list", "data": [{"id": "qwen3-27b"}, {"id": "gpt-oss-20b"}, {"x": 1}]})
            elif mode["m"] == "malformed":
                self._send_json(200, {"object": "list"})
            else:
                self._send_json(503, {})

    with _serve(_H) as port:
        client = HttpLLMAdapter(f"http://127.0.0.1:{port}", _key_file(tmp_path))
        assert client.list_models() == ["qwen3-27b", "gpt-oss-20b"]
        for m in ("malformed", "error"):
            mode["m"] = m
            with pytest.raises(WorkbenchError) as exc:
                client.list_models(timeout_s=2.0)
            assert exc.value.reason_code == ReasonCode.DEPENDENCY_ERROR


def _sse_handler(events: list[tuple[float, bytes]], seen: list[dict[str, Any]], *, reject_injected: bool = False) -> type[_QuietHandler]:
    class _H(_QuietHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            body = self._read_json()
            seen.append(body)
            if reject_injected and "chat_template_kwargs" in body:
                self._send_json(400, {"error": "unsupported"})
                return
            self._send_sse(events)

    return _H


def test_profile_streaming_true_ttft_itl_and_usage(tmp_path: Path) -> None:
    usage = {"choices": [], "usage": {"prompt_tokens": 42, "completion_tokens": 4, "total_tokens": 46}}
    events = [
        (0.0, _chunk(content="")),  # empty delta never counts as the first token
        (0.15, _chunk(content='{"kind"')),
        (0.05, _chunk(content=':"abs')),
        (0.05, _chunk(content='tain"')),
        (0.05, _chunk(content="}", finish="stop")),
        (0.0, b": keep-alive comment\n\n"),
        (0.0, b"data: " + json.dumps(usage).encode() + b"\n\n"),
        (0.0, b"data: [DONE]\n\n"),
    ]
    seen: list[dict[str, Any]] = []
    with _serve(_sse_handler(events, seen)) as port:
        client = HttpLLMAdapter(f"http://127.0.0.1:{port}", _key_file(tmp_path), model_name="qwen")
        prof = client.profile_streaming_call({"messages": []}, timeout_s=10.0)
    assert isinstance(prof, StreamingProfile)
    assert seen[0]["stream"] is True and seen[0]["stream_options"] == {"include_usage": True}
    assert seen[0]["model"] == "qwen" and seen[0]["chat_template_kwargs"] == {"enable_thinking": False}
    assert prof.raw_bytes == b'{"kind":"abstain"}'
    assert prof.completion_chunks == 4
    assert prof.prompt_tokens == 42 and prof.completion_tokens == 4
    assert prof.finish_reason == "stop"
    assert prof.ttft_ms >= 120.0
    assert 30.0 <= prof.itl_ms_p50 <= 200.0
    assert 30.0 <= prof.itl_ms_mean <= 200.0
    assert prof.itl_ms_p95 >= prof.itl_ms_p50
    assert prof.total_ms >= prof.ttft_ms
    assert prof.decode_tok_s > 0.0


def test_profile_streaming_no_usage_reasoning_and_400_retry(tmp_path: Path) -> None:
    events = [
        (0.05, _chunk(reasoning="thinking")),
        (0.02, _chunk(content="a")),
        (0.02, _chunk(content="b", finish="length")),
        (0.0, b"data: [DONE]\n\n"),
    ]
    seen: list[dict[str, Any]] = []
    with _serve(_sse_handler(events, seen, reject_injected=True)) as port:
        client = HttpLLMAdapter(f"http://127.0.0.1:{port}", _key_file(tmp_path))
        prof = client.profile_streaming_call({"messages": []}, timeout_s=10.0)
    assert len(seen) == 2 and "chat_template_kwargs" not in seen[1]
    assert prof.raw_bytes == b"ab"
    assert prof.completion_chunks == 3
    assert prof.completion_tokens == 3
    assert prof.prompt_tokens == 0
    assert prof.finish_reason == "length"


def test_profile_streaming_content_cap_http_error_and_deadline(tmp_path: Path) -> None:
    events = [(0.0, _chunk(content="x" * 600)), (0.0, _chunk(content="y" * 600)), (0.0, b"data: [DONE]\n\n")]
    seen: list[dict[str, Any]] = []
    with _serve(_sse_handler(events, seen)) as port:
        client = HttpLLMAdapter(f"http://127.0.0.1:{port}", _key_file(tmp_path))
        with pytest.raises(WorkbenchError) as exc:
            client.profile_streaming_call({"messages": []}, timeout_s=5.0, max_read_bytes=1000)
        assert exc.value.reason_code == ReasonCode.OVERSIZE

    class _Err(_QuietHandler):
        def do_POST(self) -> None:
            self._read_json()
            self._send_json(503, {"error": "busy"})

    with _serve(_Err) as port:
        client = HttpLLMAdapter(f"http://127.0.0.1:{port}", _key_file(tmp_path))
        with pytest.raises(WorkbenchError) as exc2:
            client.profile_streaming_call({"messages": []}, timeout_s=5.0)
        assert exc2.value.reason_code == ReasonCode.DEPENDENCY_ERROR

    slow = [(0.0, _chunk(content="a")), (2.0, _chunk(content="b")), (0.0, b"data: [DONE]\n\n")]
    with _serve(_sse_handler(slow, [])) as port:
        client = HttpLLMAdapter(f"http://127.0.0.1:{port}", _key_file(tmp_path))
        t0 = time.monotonic()
        with pytest.raises(WorkbenchError) as exc3:
            client.profile_streaming_call({"messages": []}, timeout_s=0.5)
        assert exc3.value.reason_code == ReasonCode.C4_TIMEOUT
        assert time.monotonic() - t0 < 1.8


# ---------------------------------------------------------------------------
# scripts/run_t2_live_gpu.py end-to-end against a loopback mock LM Studio server
# ---------------------------------------------------------------------------


def _lm_studio_mock(calls: dict[str, int]) -> type[_QuietHandler]:
    gold17 = json.dumps(GOLD_REPAIRS["case_17_asa_302020_icmp_ftd"], separators=(",", ":"))

    class _H(_QuietHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            if self.path == "/v1/models":
                self._send_json(200, {"object": "list", "data": [{"id": "qwen3-8b-mock"}]})
            else:
                self._send_json(404, {"error": "Unexpected endpoint or method."})

        def do_POST(self) -> None:
            body = self._read_json()
            if self.path != "/v1/chat/completions":
                self._send_json(404, {"error": "Unexpected endpoint or method."})
                return
            calls["chat"] = calls.get("chat", 0) + 1
            user_text = json.dumps(body.get("messages", []))
            if "response_format" in body:
                content = gold17 if "302020" in user_text else _ABSTAIN
            else:
                content = '["cisco","fortinet","paloalto","openssh"]'
            usage = {"prompt_tokens": max(1, len(user_text) // 4), "completion_tokens": 6, "total_tokens": 0}
            if body.get("stream"):
                calls["stream"] = calls.get("stream", 0) + 1
                step = max(1, len(content) // 6)
                pieces = [content[i : i + step] for i in range(0, len(content), step)]
                events = [(0.004, _chunk(content=p)) for p in pieces]
                events.append((0.0, _chunk(content="", finish="stop")))
                events.append((0.0, b"data: " + json.dumps({"choices": [], "usage": usage}).encode() + b"\n\n"))
                events.append((0.0, b"data: [DONE]\n\n"))
                self._send_sse(events)
                return
            self._send_json(
                200,
                {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": content}}], "usage": usage},
            )

    return _H


def test_run_t2_live_gpu_end_to_end_all_modes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    runner = _load_script("run_t2_live_gpu")
    dir_a = tmp_path / "cases_tier1"
    dir_b = tmp_path / "cases_ext"
    dir_a.mkdir()
    dir_b.mkdir()
    shutil.copyfile(TIER1_DIR / "case_04_asa_106023_acl_rename.json", dir_a / "case_04_asa_106023_acl_rename.json")
    shutil.copyfile(EXT_DIR / "case_17_asa_302020_icmp_ftd.json", dir_b / "case_17_asa_302020_icmp_ftd.json")
    out_dir = tmp_path / "out"
    calls: dict[str, int] = {}
    with _serve(_lm_studio_mock(calls)) as port:
        rc = runner.main(
            [
                "--base-url", f"http://127.0.0.1:{port}",
                "--cases-dirs", str(dir_a), str(dir_b),
                "--mode", "all",
                "--nfr11-calls", "4",
                "--no-ablations",
                "--hardware-label", "NVIDIA GeForce RTX 5090 (32 GB VRAM) - test host",
                "--out-dir", str(out_dir),
                "--sweep-tokens", "64", "256",
                "--sweep-max-tokens", "8",
                "--sweep-repeats", "1",
                "--vram-sampler", "off",
                "--timeout-s", "30",
                "--declare-mock-llm",
            ]
        )
    captured = capsys.readouterr()
    assert rc == 0, captured.out + captured.err
    assert calls.get("stream", 0) >= 4 and calls.get("chat", 0) >= 8

    prof = json.loads((out_dir / "t2_live_gpu_profile.json").read_text(encoding="utf-8"))
    assert prof["model_id"] == "qwen3-8b-mock"  # auto-detected via GET /v1/models
    assert prof["llm_is_mock"] is True and prof["es_is_mock"] is True
    assert [s["target_prompt_tokens"] for s in prof["steps"]] == [64, 256]
    for step in prof["steps"]:
        assert step["error"] is None and step["repeats_ok"] == 1
        assert step["ttft_ms"] > 0.0 and step["itl_ms"] > 0.0 and step["decode_tok_s"] > 0.0
        assert step["tokenizer_source"] == "byte_estimator"  # LM Studio has no /tokenize
        assert step["median_below_target"] is True
    assert prof["nfr1_qualified"] is None

    nfr = json.loads((out_dir / "nfr11_bundle_gate.json").read_text(encoding="utf-8"))
    assert nfr["total_calls"] == 4 and nfr["distinct_cases"] == 2
    assert nfr["json_valid_rate"] == 1.0 and nfr["schema_valid_rate"] == 1.0 and nfr["c5_valid_rate"] == 1.0
    assert nfr["repeat_groups"] == 2 and nfr["deterministic_agreement_rate"] == 1.0
    assert nfr["gate_pass"] is False and nfr["distinct_prompts"] == 2
    assert nfr["kind_counts"] == {"abstain": 2, "patch": 2}

    summary = json.loads((out_dir / "eval_summary_live_gpu.json").read_text(encoding="utf-8"))
    assert summary["n_cases"] == 2 and summary["n_clusters"] == 2
    assert summary["verdict"] == "Inconclusive" and summary["verdict_reason"] == "below_min_cases_n30"
    assert summary["live_latency"]["n_calls"] >= 2 and summary["live_latency"]["ttft_ms"]["p50"] > 0.0
    assert "mcnemar_exact" in summary and "cluster_sign_test" in summary
    assert summary["banner"].startswith("[TEST HARNESS")
    with (out_dir / "runs_live_gpu.csv").open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 4 and {r["arm"] for r in rows} == {"c4", "b1_v1"}
    c4_by_slug = {r["slug"]: r for r in rows if r["arm"] == "c4"}
    assert c4_by_slug["case_17_asa_302020_icmp_ftd"]["outcome"] == "passed"
    assert all(r["llm_mode"] == "mock" and r["es_is_mock"] == "1" and r["model_id"] == "qwen3-8b-mock" for r in rows)
    assert float(c4_by_slug["case_17_asa_302020_icmp_ftd"]["ttft_ms"]) > 0.0

    md = (out_dir / "tables" / "eval_summary_live_gpu.md").read_text(encoding="utf-8")
    assert "McNemar" in md and "C4 proposer" in md
    assert (out_dir / "tables" / "eval_summary_live_gpu.tex").read_text(encoding="utf-8").count("\\\\") >= 3
    for stem in ("fig5_live_gpu_eval", "fig6_live_gpu_perf"):
        assert (out_dir / "figures" / f"{stem}.pdf").read_bytes().startswith(b"%PDF-")
        assert (out_dir / "figures" / f"{stem}.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n")

    # Zero leakage: no raw log line or oracle value lands in the NFR-11 / T2 evidence files
    leak_probe = _case(EXT_DIR / "case_17_asa_302020_icmp_ftd.json")["heldout_lines"][0]["message"]
    for name in ("nfr11_bundle_gate.json", "t2_live_gpu_profile.json", "eval_summary_live_gpu.json"):
        assert leak_probe not in (out_dir / name).read_text(encoding="utf-8")


def test_run_t2_live_gpu_helpers_and_cli_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    runner = _load_script("run_t2_live_gpu")
    assert runner.short_gpu_tag("NVIDIA GeForce RTX 5090 (32 GB VRAM) — Windows-11") == "RTX 5090"
    assert runner.short_gpu_tag("Apple M5 Max (128 GB unified)") == "M5 Max"
    label = runner.detect_hardware_label()
    assert isinstance(label, str) and "—" in label
    staged = runner.stage_cases([TIER1_DIR, EXT_DIR], tmp_path / "staged")
    assert len(staged) == 32 and not (tmp_path / "staged" / "manifest.json").exists()
    with pytest.raises(ValueError):
        runner.run_live_suite(
            base_url="http://127.0.0.1:9", model="m", cases_dirs=[EXT_DIR], mode="bogus",
            nfr11_calls=1, include_ablations=False, hardware_label="x", out_dir=tmp_path / "o",
        )
    # Non-loopback base URLs are rejected before any network I/O
    assert runner.main(["--base-url", "http://10.1.2.3:8080", "--model", "m", "--out-dir", str(tmp_path / "o2"), "--hardware-label", "x"]) == 1
    assert "ERROR" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# scripts/tag_release.py (Architecture Component #21)
# ---------------------------------------------------------------------------


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    git = shutil.which("git") or "git"
    return subprocess.run([git, *args], cwd=str(repo), capture_output=True, text=True, check=True, timeout=30)  # noqa: S603


@pytest.fixture()
def tmp_git_repo(tmp_path: Path) -> Path:
    if shutil.which("git") is None:
        pytest.skip("git not available")
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "tester")
    _git(repo, "config", "commit.gpgsign", "false")
    _git(repo, "config", "tag.gpgsign", "false")
    (repo / "README.md").write_text("x\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "init")
    return repo


def test_tag_release_dry_run_apply_and_refusals(tmp_git_repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tr = _load_script("tag_release")
    run: Callable[..., dict[str, Any]] = tr.run_tag_release
    dry = run(project_root=tmp_git_repo, tag="v1.0.0", apply=False, message=None, skip_verify=True)
    assert dry["ok"] is True and dry["dry_run"] is True and dry["git_clean"] is True
    assert dry["created"] is False and dry["tag_exists"] is False and dry["verify_ok"] is None
    assert set(dry) == {"ok", "dry_run", "tag", "git_clean", "dirty_entries", "verify_ok", "verify_errors", "tag_exists", "created", "signature_verified", "errors"}
    probe = subprocess.run(  # noqa: S603
        [shutil.which("git") or "git", "rev-parse", "-q", "--verify", "refs/tags/v1.0.0"],
        cwd=str(tmp_git_repo), capture_output=True, check=False, timeout=30,
    )
    assert probe.returncode != 0  # dry run created nothing

    bad = run(project_root=tmp_git_repo, tag="1.0", apply=False, message=None, skip_verify=True)
    assert bad["ok"] is False and any("invalid tag" in e for e in bad["errors"])

    (tmp_git_repo / "untracked.txt").write_text("u\n", encoding="utf-8")
    dirty = run(project_root=tmp_git_repo, tag="v1.0.0", apply=True, message=None, skip_verify=True)
    assert dirty["ok"] is False and dirty["git_clean"] is False and dirty["created"] is False
    assert any("untracked.txt" in e for e in dirty["dirty_entries"])
    (tmp_git_repo / "untracked.txt").unlink()

    rc = tr.main(["--root", str(tmp_git_repo), "--tag", "v1.0.0-rc.1", "--apply", "--skip-verify", "--message", "rc1", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["created"] is False and out["signature_verified"] is False
    assert any("--skip-verify" in issue for issue in out["errors"])
    _git(tmp_git_repo, "tag", "v1.0.0-rc.1")
    again = run(project_root=tmp_git_repo, tag="v1.0.0-rc.1", apply=True, message=None, skip_verify=True)
    assert again["ok"] is False and again["tag_exists"] is True and again["created"] is False


def test_tag_release_dry_run_cli_runs_strict_verifier_on_clean_tree(
    tmp_git_repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tr = _load_script("tag_release")
    seen: list[Path] = []

    def _fake_verify(root: Path) -> tuple[bool, list[str]]:
        seen.append(root)
        return (False, ["spec drift"])

    monkeypatch.setattr(tr, "_run_verify_submission", _fake_verify)
    assert tr.main(["--root", str(tmp_git_repo), "--tag", "v1.0.0", "--dry-run", "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True and out["verify_ok"] is False and out["verify_errors"] == ["spec drift"]
    assert out["created"] is False and seen


# ---------------------------------------------------------------------------
# scripts/startup_mac.sh (Architecture Component #17)
# ---------------------------------------------------------------------------


def test_startup_mac_sh_is_posix_lf_only() -> None:
    data = STARTUP_SH.read_bytes()
    assert data.startswith(b"#!/bin/sh\n")
    assert b"\r" not in data
    text = data.decode("utf-8")
    assert "set -eu" in text
    for needle in (
        "pfctl -a",
        "configs/ops/pf.conf",
        "caffeinate -dims",
        "{{.HostConfig.NetworkMode}}",
        "--noproxy '*'",
        "http://127.0.0.1:8080/health",
        "parser-repair startup-recover",
        "exec uvicorn parser_repair.api.app:create_app --factory",
        "--dry-run",
    ):
        assert needle in text, needle


def _find_sh() -> str | None:
    for cand in (shutil.which("sh"), r"C:\Program Files\Git\bin\sh.exe"):
        if cand and Path(cand).is_file():
            return cand
    return None


def test_startup_mac_sh_dry_run_executes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKBENCH_ADAPTER_MODE", "live")
    sh = _find_sh()
    if sh is None:
        pytest.skip("POSIX sh not available")
    proc = subprocess.run([sh, STARTUP_SH.as_posix(), "--dry-run"], capture_output=True, text=True, timeout=30, check=False)  # noqa: S603
    assert proc.returncode == 0, proc.stderr
    assert "[dry-run] parser-repair startup-recover" in proc.stdout
    assert "[dry-run] exec uvicorn parser_repair.api.app:create_app --factory --host 127.0.0.1 --port 8000" in proc.stdout
    bad = subprocess.run([sh, STARTUP_SH.as_posix(), "--bogus"], capture_output=True, text=True, timeout=30, check=False)  # noqa: S603
    assert bad.returncode == 2



def test_http_llm_adapter_lmstudio_200_error_fallback_and_gbnf_normalize(tmp_path: Path) -> None:
    """LM Studio returns HTTP 200 with {'error': 'Unexpected endpoint...'} on /health & /tokenize,
    and silently skips GBNF grammar if maxLength/minLength remain in response_format.json_schema."""
    from parser_repair.adapters.llm_http import normalize_gbnf_schema

    schema = json.loads((SPECS_DIR / "schemas" / "c4_raw_reply.v1.schema.json").read_text(encoding="utf-8"))
    compiled = normalize_gbnf_schema(schema)
    serialized = json.dumps(compiled)
    assert '"$defs"' not in serialized
    assert '"maxLength"' not in serialized
    assert '"minLength"' not in serialized
    assert '"maxItems"' not in serialized
    assert '"oneOf"' in serialized
    assert '"additionalProperties": false' in serialized
    assert '"grok"' in serialized and '"abstention_reason"' in serialized

    class _LMStudio200ErrorHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                body = json.dumps({"error": "Unexpected endpoint or method. (GET /health)"}).encode("utf-8")
            elif self.path == "/v1/models":
                body = json.dumps({"data": [{"id": "qwen2.5-coder-7b-instruct"}]}).encode("utf-8")
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({"error": "Unexpected endpoint or method. (POST /tokenize)"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    key = _key_file(tmp_path)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LMStudio200ErrorHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        adapter = HttpLLMAdapter(f"http://127.0.0.1:{port}", key)
        assert adapter.health() is True
        tok = adapter.tokenize("Nov 21 2026 %FTD-6-302013: Built outbound TCP connection")
        assert tok >= 1
        assert adapter.last_tokenize_source == "byte_estimator"
    finally:
        srv.shutdown()
        srv.server_close()



def test_grok_mapping_validate_mapping_types_checks_entry_with_error_none() -> None:
    """ES simulate entries containing `'error': None` must NOT bypass G5 mapping checks."""
    from parser_repair.core.grok_mapping import check_docs_against_mapping_detailed

    mapping = {"dynamic": "strict", "properties": {"event": {"properties": {"code": {"type": "keyword"}}}}}
    docs = [
        {
            "error": None,
            "doc": {"_source": {"_smuggled": "bad", "undeclared_field": 42}},
        }
    ]
    undeclared, wrong_type, errs = check_docs_against_mapping_detailed(docs, mapping)
    assert undeclared == 2
    assert wrong_type == 0
    assert len(errs) == 2


def test_nfr11_first_distinct_prompt_screen() -> None:
    from scripts.run_t2_live_gpu import distinct_prompt_screen

    good = [{"prompt_content_sha256": str(i), "schema_valid": True} for i in range(100)]
    assert not distinct_prompt_screen(good[:32] * 4)["schema_screen_pass"]
    failed_first = dict(good[0], schema_valid=False)
    screened = distinct_prompt_screen([failed_first, *good])
    assert screened["distinct_prompts"] == 100 and screened["distinct_schema_valid"] == 99
    assert screened["schema_screen_pass"] and screened["gate_pass"] is None
    assert not distinct_prompt_screen([dict(good[1], schema_valid=False), failed_first, *good])["schema_screen_pass"]
    assert not distinct_prompt_screen([{"schema_valid": False}, *good])["schema_screen_pass"]
    assert distinct_prompt_screen([*good, {"phase": "repeat", "schema_valid": False}])["schema_screen_pass"]


def test_nfr11_frozen_corpus_schedule(tmp_path: Path) -> None:
    from collections import Counter
    from dataclasses import replace

    from scripts.run_t2_live_gpu import schedule_nfr11

    _, prototype = _load_benchmark_cases(TIER1_DIR, seed=42)[0]
    slugs = [f"screen_{i:03}" for i in range(101)]
    loaded = [({}, replace(prototype, slug=name)) for name in slugs]
    path = tmp_path / "screen.json"
    manifest = {"dev": slugs[:26], "non_test_synthetic": slugs[26:]}
    path.write_text(json.dumps(manifest), encoding="utf-8")
    schedule, digest = schedule_nfr11(loaded, None, path)
    assert digest == sha256_prefixed(path.read_bytes())
    assert [b.slug for b in schedule[:101]] == slugs
    assert Counter(b.slug for b in schedule) == {s: (3 if i < 26 else 1) for i, s in enumerate(slugs)}
    with pytest.raises(ValueError, match="full scheduled call count"):
        schedule_nfr11(loaded, 32, path)
    manifest["non_test_synthetic"][0] = slugs[0]
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="disjoint"):
        schedule_nfr11(loaded, None, path)


def test_schema_screen_counts_repeat_responses_separately(
    workbench_config: WorkbenchConfig, schemas: SchemaRegistry, cas: CASStore,
) -> None:
    from parser_repair.adapters.llm_mock import MockLLMAdapter
    from scripts.run_t2_live_gpu import run_nfr11_screen

    loaded = _load_benchmark_cases(TIER1_DIR, seed=42)[:2]
    evidence = run_nfr11_screen(
        MockLLMAdapter(scenario="benchmark_solver"), loaded, calls=6, config=workbench_config,
        schemas=schemas, cas=cas,
        model_profile={"model_id": "test", "model_sha256": "sha256:" + "0" * 64},
    )
    assert evidence["screen_mode"] == "diagnostic_replay"
    assert evidence["distinct_prompts"] == 2
    assert evidence["repeat_groups"] == 2 and evidence["total_calls"] == 6
    assert evidence["gate_pass"] is False
    assert len({r["request_sha256"] for r in evidence["per_call"]}) == 2


def test_live_runner_binds_model_name_to_its_own_locked_digest(workbench_config: WorkbenchConfig) -> None:
    from scripts.run_t2_live_gpu import select_served_profile

    model_id = "qwen2.5-coder-7b-instruct"
    key, profile = select_served_profile(workbench_config, model_id, None, allow_unpinned=False)
    lock = json.loads(workbench_config.model_lock_path.read_text(encoding="utf-8"))
    assert key == "qwen25_coder_7b"
    assert profile["model_sha256"] == lock["profiles"][key]["model_sha256"]
    assert profile["model_sha256"] != lock["profiles"]["qwen38_27b"]["model_sha256"]
    with pytest.raises(ValueError, match="does not match"):
        select_served_profile(workbench_config, model_id, "qwen38_27b", allow_unpinned=False)
    with pytest.raises(ValueError, match="No matching"):
        select_served_profile(workbench_config, "other", None, allow_unpinned=False)
