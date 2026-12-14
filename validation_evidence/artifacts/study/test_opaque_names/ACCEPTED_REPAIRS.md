# The repairs accepted in the second run, next to the reference repairs (not pre-specified in the protocol)

This check was made after both runs of the test set were known. It is not part of the frozen protocol (`docs/EVALUATION_PROTOCOL.md`) and changes no count. `scripts/second_run_checks.py` checks every run against its ledger and computes the figures from the stored proposals, except where the text says "judged by reading". Section 6 of `artifacts/study/test/POST_HOC_CHECKS.md` is the same reading for the scored run.

## 1. Which edits were accepted

Of the 17 repairs accepted from the 27B model with all four features in the second run, 5 are the same edit as the reference repair, 8 are the edit that the scored run accepted for the same case, and 4 are new edits (computed from the stored proposals). For the 8, the judgement made for the scored run applies. The 4 new edits were read next to the reference (judged by reading, not run). Together: 5 the same edit, 4 equivalent, 4 broader, 4 narrower, where broader and narrower mean that the edit accepts more or fewer lines than the reference. In the scored run the same reading gave 4 equivalent, 4 broader, 3 narrower.

| Case | Edit | Compared with the reference | What differs |
|---|---|---|---|
| `asa_acl_ftd_prefix` | as in the scored run | equivalent | two patterns, one for `%ASA-` and one for `%FTD-`; the reference has one pattern with an either-or group |
| `asa_acl_hash_codes` | as in the scored run | broader | `%{WORD}` for the two hash codes; the reference has `%{BASE16NUM}` |
| `asa_acl_ipv6_source` | as in the scored run | broader | `%{IP}` for the destination as well; the reference keeps `%{IPV4}` there |
| `cp_fw_iso_time` | new | narrower | a date format with whole seconds and `Z`; the reference takes any ISO 8601 time (new-format lines only) |
| `cp_fw_syslog_header` | as in the scored run | broader | the header pattern takes any version number and any process id text |
| `nginx_access_request_time` | as in the scored run | equivalent | a separate `convert` to float; the reference converts inside the pattern |
| `pf_filterlog_ipv6_layout` | new | narrower | needs digits or letters in columns where the deployed parser and the reference take any text, also none |
| `pf_filterlog_label_column_added` | new | narrower | the same construction as `pf_filterlog_ipv6_layout` |
| `pf_filterlog_quoted_columns` | as in the scored run | equivalent | the same `gsub` with `ignore_missing` added; one processor sent back unchanged |
| `sshd_auth_key_fingerprint` | as in the scored run | broader | `%{DATA}` for the fingerprint; the reference has `%{NOTSPACE}` |
| `sshd_auth_session_process` | as in the scored run | equivalent | an either-or of `sshd` and `sshd-session`; the reference makes `-session` optional |
| `zeek_conn_iso_timestamps` | new | narrower | replaces the column split with a pattern that needs IPv4 addresses and digits in six columns, and a date with exactly six fractional digits; the deployed parser and the reference take any text in a column |

## 2. One old-format line of another layout, on the real engine

Passing the checks shows that an edit is right for the 13 lines of its case. For each narrower edit that also changes how old-format lines are read, one old-format line of the case was changed to a layout that the case does not contain and sent through three parsers on the evaluation node (read-only simulate requests, nothing stored; `--probe` repeats it and rewrites `OLD_LAYOUT_PROBE.json`).

| Case | The old-format line has | Deployed parser | Reference repair | Accepted repair |
|---|---|---|---|---|
| `pf_filterlog_ipv6_layout` | the sub-rule, anchor and ECN columns empty | parsed | parsed | rejected |
| `pf_filterlog_label_column_added` | the sub-rule, anchor and ECN columns empty | parsed | parsed | rejected |
| `zeek_conn_iso_timestamps` | IPv6 addresses in both address columns | parsed | parsed | rejected |

Measured on 2026-12-08 on Elasticsearch 9.5.4. 3 of the 17 accepted repairs stop parsing a form of old-format line that the deployed parser and the reference repair read. The cases contain no such line, so the check that old lines stay unchanged could not see it. The pfSense layout is the one of the scored run's check; whether devices write it was not confirmed on a device. IPv6 addresses in a Zeek connection log are ordinary.
