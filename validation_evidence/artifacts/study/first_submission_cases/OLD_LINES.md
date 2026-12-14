# The first submission's 32 cases on real Elasticsearch

The first submission compared the methods on these cases with simulated engines: the baseline passed 16 and the model 7 (`docs/background/first_submission_results/runs_live_gpu.csv`). This check asks whether the cases are fair tests on a real engine. A case is fair only if its deployed parser already gives the expected output for the case's own old-format lines, because the first acceptance check requires a repaired parser to give exactly that output for them. Each case's old lines were sent through its deployed parser on Elasticsearch 9.5.4 (`python -m scripts.first_cases_check`). The check was made after the test-set results were known and changes no scored number.

**Result.** The deployed parser gives the expected output for every old line in 0 of 32 cases, and for 0 of 96 old lines in all. In 24 cases Elasticsearch refuses at least one old line outright; in 8 the lines are parsed but the output differs from the stored expectation. In 22 of the refusals the pattern matcher finds no match; in 21 of those every old line has a year in its timestamp while the parser uses the standard syslog timestamp pattern, which has none. On the simulated engine the first submission used, the same parsers give the expected output for every old line in 32 of 32 cases.

The methods were then run on the real engines on the same cases (`scripts/run_study.py`; the runs are stored beside this file). A method passes a case there only if its repair also makes the old lines give the stored output, which the deployed parser does not.

| Method | Cases passed, real engines | Cases passed in the first submission, simulated engines |
|---|---|---|
| Deterministic baseline | 0 of 32 | 16 of 32 |
| Qwen3.8-27B-Q4_K_M, all four added prompt features | 0 of 32 | not run |
| qwen2.5-coder-7b-instruct, prompt as first submitted | 0 of 32 | 7 of 32 |

| Case | Baseline passed, simulated | Model passed, simulated | Old lines with the expected output, simulated engine | The same, real engine | Refused by the real engine | Fields that differ on the first differing line | Passed on the real engines by |
|---|---|---|---|---|---|---|---|
| case_01_asa_302013_ftd_prefix | yes | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_02_asa_302014_teardown_prefix | yes | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_03_asa_302015_udp_prefix | yes | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_04_asa_106023_acl_rename | yes | yes | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_05_asa_port_convert_int | yes | yes | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_06_asa_kv_semicolon_drift | yes | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_07_asa_dissect_delim_shift | yes | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_08_asa_silent_value_div | no | yes | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_09_asa_date_format_drift | no | yes | 3/3 | 0/3 | 0 | @timestamp | - |
| case_10_asa_gsub_quote_strip | yes | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_11_asa_split_tags_drift | no | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_12_asa_json_payload_wrap | no | yes | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_13_asa_set_event_module | yes | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_14_asa_multiop_prefix_and_port | yes | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_15_asa_needs_script_abstain | no | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_16_fortinet_transfer_kv | yes | no | 3/3 | 0/3 | 2 (field [message] does not contain value_split [=]) | event.action, fortinet.firewall.logid, fortinet.firewall.msg, fortinet.firewall.proto, fortinet.firewall.type | - |
| case_17_asa_302020_icmp_ftd | yes | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_18_asa_106015_deny_tcp_rename | yes | yes | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_19_asa_710005_udp_dissect | yes | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_20_asa_722022_vpn_kv_pipe | yes | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_21_asa_113004_auth_date_iso | no | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_22_asa_419002_ips_split_semi | no | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_23_asa_111008_admin_gsub_brackets | no | no | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_24_asa_305011_nat_json_nested | no | yes | 3/3 | 0/3 | 3 (Provided Grok expressions do not match field value) | - | - |
| case_25_fortinet_traffic_kv_comma | yes | no | 3/3 | 0/3 | 0 | event.action, fortinet.firewall.devname, fortinet.firewall.logid, fortinet.firewall.service, fortinet.firewall.subtype, fortinet.firewall.type | - |
| case_26_fortinet_sslvpn_rename_user | no | no | 3/3 | 0/3 | 0 | event.action, fortinet.vpn.action, fortinet.vpn.devname, fortinet.vpn.group, fortinet.vpn.level, fortinet.vpn.logid, fortinet.vpn.reason, fortinet.vpn.subtype, fortinet.vpn.tunneltype, fortinet.vpn.type, user.name | - |
| case_27_fortinet_ips_port_convert | no | no | 3/3 | 0/3 | 0 | event.action, fortinet.ips.action, fortinet.ips.attack, fortinet.ips.devname, fortinet.ips.eventtype, fortinet.ips.logid, fortinet.ips.service, fortinet.ips.severity, fortinet.ips.subtype, fortinet.ips.type | - |
| case_28_paloalto_traffic_dissect_csv | no | no | 3/3 | 0/3 | 0 | @timestamp | - |
| case_29_paloalto_threat_date_slash | no | no | 3/3 | 0/3 | 0 | @timestamp | - |
| case_30_openssh_auth_grok_sshd | no | no | 3/3 | 0/3 | 0 | @timestamp | - |
| case_31_checkpoint_needs_script_abstain | no | no | 3/3 | 0/3 | 3 (unable to convert ["51515"] to integer) | - | - |
| case_32_openssh_silent_ip_port_swap | no | no | 3/3 | 0/3 | 0 | @timestamp | - |
