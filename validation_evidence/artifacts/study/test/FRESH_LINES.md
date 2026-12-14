# Accepted repairs on fresh lines

This check was added after the scored runs. It is not part of the frozen protocol and changes no scored number.

For every case the generator of the corpus wrote 200 further rows with new values (addresses, ports, user names, times, counters), in the old and in the new format. No repair method and no check had used these lines. On Elasticsearch 9.5.4, each accepted repair was compared with the reference repair on the new-format lines (critical fields) and with the deployed parser on the old-format lines (whole output).

The lines vary the values of a line, not its layout. The check can therefore show a repair that fits the shown values. It cannot show a repair that is too narrow for a layout the generator never writes.

**29 of 29 accepted repairs agree on every fresh line.**

As a control, the deployed parser was compared in the same way on the new-format lines. It has to fail, or the lines would not show the change (last column).

| Run | Case | New-format lines | Same critical fields | Rejected | Different | Old-format lines | Unchanged | Control: deployed parser, same |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| baseline_reference_unsafe | asa_acl_ftd_prefix | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| baseline_reference_unsafe | cp_fw_semicolon_separator | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 7b_all_features | cp_fw_iso_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_as_submitted | asa_acl_ftd_prefix | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_as_submitted | asa_acl_hash_codes | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_as_submitted | asa_acl_ipv6_source | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_as_submitted | cp_fw_iso_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_as_submitted | cp_fw_semicolon_separator | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_as_submitted | sshd_auth_invalid_user | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_as_submitted | sshd_auth_key_fingerprint | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_as_submitted | sshd_auth_session_process | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | asa_acl_ftd_prefix | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | asa_acl_hash_codes | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | asa_acl_ipv6_source | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | cp_fw_iso_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | cp_fw_port_keys_renamed | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | cp_fw_semicolon_separator | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | cp_fw_syslog_header | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | nginx_access_request_time | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | nginx_access_status_before_request | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | pf_filterlog_ipv6_layout | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | pf_filterlog_quoted_columns | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | pf_filterlog_udp_lines | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | srx_flow_relay_header | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | srx_flow_session_id_key | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | sshd_auth_invalid_user | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | sshd_auth_key_fingerprint | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | sshd_auth_session_process | 200 | 200 | 0 | 0 | 200 | 200 | 0 |
| 27b_all_features | zeek_conn_iso_timestamps | 200 | 200 | 0 | 0 | 200 | 200 | 0 |

Lines not counted because the reference repair or the deployed parser does not parse them: 0.

Seed `fresh-lines-1`. Reproduce with `python -m scripts.fresh_line_check` on the real engines; the numbers are in the JSON file beside this one.
