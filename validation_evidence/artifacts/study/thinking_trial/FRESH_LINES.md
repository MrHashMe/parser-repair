# Accepted repairs on fresh lines

This check was added after the scored runs. It is not part of the frozen protocol and changes no scored number.

For every case the generator of the corpus wrote 200 further rows with new values (addresses, ports, user names, times, counters), in the old and in the new format. No repair method and no check had used these lines. On Elasticsearch 9.5.4, each accepted repair was compared with the reference repair on the new-format lines (critical fields) and with the deployed parser on the old-format lines (whole output).

The lines vary the values of a line, not its layout. The check can therefore show a repair that fits the shown values. It cannot show a repair that is too narrow for a layout the generator never writes.

**61 of 62 accepted repairs agree on every fresh line.**

As a control, the deployed parser was compared in the same way on the new-format lines. It has to fail, or the lines would not show the change (last column).

| Run | Case | New-format lines | Same critical fields | Rejected | Different | Old-format lines | Unchanged | Control: deployed parser, same |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 35b_all_features | asa_acl_ipv6_source | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features | asa_acl_no_device_id | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features | cp_fw_iso_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features | cp_fw_port_keys_renamed | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features | cp_fw_semicolon_separator | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features | nginx_access_iso8601_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features | nginx_access_request_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features | nginx_access_status_before_request | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features | srx_flow_relay_header | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features | srx_flow_space_in_timestamp | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | asa_acl_ftd_prefix | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | asa_acl_hash_codes | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | asa_acl_ipv6_source | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | asa_acl_no_device_id | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | cp_fw_iso_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | cp_fw_port_keys_renamed | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | cp_fw_semicolon_separator | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | nginx_access_iso8601_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | nginx_access_json_format | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | nginx_access_request_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | nginx_access_status_before_request | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | pf_filterlog_quoted_columns | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | srx_flow_relay_header | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | srx_flow_roles_with_space | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | srx_flow_session_id_key | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | srx_flow_space_in_timestamp | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | sshd_auth_invalid_user | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | sshd_auth_key_fingerprint | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | sshd_auth_rfc5424_header | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | sshd_auth_session_process | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | zeek_conn_comma_separator | 200 | 200 | 0 | 0 | 200 | 153 | 0 |
| 35b_all_features_v2 | zeek_conn_iso_timestamps | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 35b_all_features_v2 | zeek_conn_port_with_protocol | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | asa_acl_ftd_prefix | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | asa_acl_hash_codes | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | asa_acl_ipv6_source | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | asa_acl_no_device_id | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | cp_fw_iso_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | cp_fw_port_keys_renamed | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | cp_fw_semicolon_separator | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | cp_fw_socket_notation | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | cp_fw_syslog_header | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | nginx_access_iso8601_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | nginx_access_json_format | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | nginx_access_request_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | nginx_access_status_before_request | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | pf_filterlog_ipv6_layout | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | pf_filterlog_label_column_added | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | pf_filterlog_quoted_columns | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | pf_filterlog_udp_lines | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | srx_flow_relay_header | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | srx_flow_roles_with_space | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | srx_flow_session_id_key | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | srx_flow_space_in_timestamp | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | sshd_auth_invalid_user | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | sshd_auth_key_fingerprint | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | sshd_auth_rfc5424_header | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | sshd_auth_session_process | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | zeek_conn_comma_separator | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | zeek_conn_iso_timestamps | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | zeek_conn_json_format | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features_v2 | zeek_conn_port_with_protocol | 200 | 200 | 0 | 0 | 200 | 200 | 0 |

First line on which a repair does not agree:

- 35b_all_features_v2, zeek_conn_comma_separator (old format): `1795788883.500000	Cc5e2e213618f1aa86	10.157.77.225	8434	203.0.113.93	1433	tcp	-	1.750000	388384	776785	REJ`

Lines not counted because the reference repair or the deployed parser does not parse them: 0.

Seed `fresh-lines-1`. Reproduce with `python -m scripts.fresh_line_check` on the real engines; the numbers are in the JSON file beside this one.
