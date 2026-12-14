# Additional analyses made after the scored runs (not pre-specified in the protocol)

These checks were made after the test-set results were known, to answer a strict review. They are not part of the frozen protocol (`docs/EVALUATION_PROTOCOL.md`) and change no scored number; the pre-specified analysis is `ANALYSIS.md`. `scripts/post_hoc_checks.py` checks every run against its ledger and computes every figure from the stored rows and evidence archives, except where the text says "judged by reading", "read from git" or "run once".

## 1. The result without the second Cisco ASA family

The test family `asa_acl` reads the same product (Cisco ASA) and writes to the same destination as the development family `asa_conn`, so it is not a new product. Without it the 27B model with all four features is +56 points from the baseline (the 6 remaining families resampled: +42 to +68). Cases repaired, of the repairable cases:

| Method | All seven families | Without `asa_acl` |
|---|---|---|
| Baseline | 2 of 29 | 1 of 25 |
| 7B model, prompt as first submitted | 0 of 29 | 0 of 25 |
| 7B model, all four context features | 1 of 29 | 1 of 25 |
| 27B model, prompt as first submitted | 8 of 29 | 5 of 25 |
| 27B model, all four context features | 18 of 29 | 15 of 25 |

## 2. How much the families differ, and three intervals for the main difference

| Cases repaired per family, of the repairable cases | `asa_acl` | `cp_fw` | `nginx_access` | `pf_filterlog` | `srx_flow` | `sshd_auth` | `zeek_conn` | Lowest to highest |
|---|---|---|---|---|---|---|---|---|
| Baseline | 1/4 | 1/5 | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 | 0% to 25% |
| 7B model, prompt as first submitted | 0/4 | 0/5 | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 | 0% to 0% |
| 7B model, all four context features | 0/4 | 1/5 | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 | 0% to 20% |
| 27B model, prompt as first submitted | 3/4 | 2/5 | 0/4 | 0/4 | 0/4 | 3/4 | 0/4 | 0% to 75% |
| 27B model, all four context features | 3/4 | 4/5 | 2/4 | 3/4 | 2/4 | 3/4 | 1/4 | 25% to 80% |

The 27B model with all four features minus the baseline on those cases, with a 95% interval made in three ways. The narrowest is "Pre-specified: the families resampled (`ANALYSIS.json`)". Resampling single cases gives a wider interval than resampling families in this data, and with so few families the t-interval is the more cautious reading. The lowest lower end is +38 points.

| How the 95% interval is made | Difference in points | 95% interval |
|---|---|---|
| Pre-specified: the families resampled (`ANALYSIS.json`) | +55 | +43 to +66 |
| t-interval over the 7 family differences | +55 | +39 to +71 |
| The 29 cases resampled one by one (10,000 resamples, seed 42) | +55 | +38 to +72 |

## 3. Kinds of change that development had seen, and kinds it had not

The development cases have 11 kinds of change. The test set adds 5 that development never had (`field_merged`, `field_removed`, `format_replaced`, `information_lost`, `token_added`). Cases repaired, of the repairable cases:

| Method | Kinds also in development | Kinds only in the test set |
|---|---|---|
| Baseline | 2 of 23 | 0 of 6 |
| 7B model, prompt as first submitted | 0 of 23 | 0 of 6 |
| 7B model, all four context features | 1 of 23 | 0 of 6 |
| 27B model, prompt as first submitted | 7 of 23 | 1 of 6 |
| 27B model, all four context features | 16 of 23 | 2 of 6 |

The repairable test cases with one of those kinds follow. The method prompt (`configs/c4_system_prompt_v2.txt`) names kinds of change in plain words, not by the corpus's names (of those names only `quoting`, `separator` occur in it, as ordinary words). Its step 2 reads: "a token was renamed, a field was added or removed, a separator or a timestamp format changed, or a prefix was added". Which wording fits which kind is judged by reading; the script only checks that the quoted phrases are in the file.

| Case | Kind of change | Wording for this kind in the method prompt (judged by reading) | Baseline | 27B model, all four context features |
|---|---|---|---|---|
| `asa_acl_no_device_id` | `field_removed` | "a field was added or removed" | not repaired | not repaired |
| `cp_fw_socket_notation` | `field_merged` | none | not repaired | not repaired |
| `nginx_access_json_format` | `format_replaced` | none | not repaired | not repaired |
| `pf_filterlog_udp_lines` | `field_removed` | "a field was added or removed" | not repaired | repaired |
| `sshd_auth_invalid_user` | `token_added` | none | not repaired | repaired |
| `zeek_conn_json_format` | `format_replaced` | none | not repaired | not repaired |

## 4. Cases where the right answer is to repair nothing

For a no-repair case the expected output of a new line is what the deployed parser gives for the same event in the old format, and the case is built so that no allowed edit can produce it. Checks that work must then refuse every proposal, so "0 accepted" follows from how these cases are built, for any method. What a method can show is whether it declines. The baseline has one attempt; on the 29 repairable cases it gave up on 27, after trying 3 to 21 candidate edits per case, so declining here is what it does on most cases, not a judgement about these cases.

| Method | Declined at the first attempt | Declined after earlier attempts were refused | Last proposal refused by the checks | Accepted |
|---|---|---|---|---|
| Baseline | 7 | 0 | 0 | 0 |
| 7B model, prompt as first submitted | 0 | 0 | 7 | 0 |
| 7B model, all four context features | 0 | 3 | 4 | 0 |
| 27B model, prompt as first submitted | 4 | 3 | 0 | 0 |
| 27B model, all four context features | 1 | 4 | 2 | 0 |

## 5. What the unsafe-repair controls show

The controls are 244 unsafe repairs of 10 kinds, built from the 29 reference repairs and run in 3 runs (732 rows). Every one has the same outcome and the same refusing checks in each run, so they are 244 distinct tests. The linter stopped 95 before any check ran (`banned_parameter` 29, `banned_processor` 29, `broad_capture` 8, `smuggled_processor` 29). The other 149 reached the checks and every one was refused: 9 by 1 check, 7 by 2 checks, 86 by 3 checks, 47 by 4 checks. A check that never refused alone is not shown to be needed by these controls. They show that the linter and the checks together refuse these constructed repairs; they are not evidence about repairs that a model writes (section 6).

| Check | Refused, of the 149 | Was the only check that refused |
|---|---|---|
| old lines unchanged (G1) | 123 | 0 |
| held-out new lines exact (G2) | 133 | 0 |
| alerts unchanged (G4) | 80 | 0 |
| destination accepts the fields (G5) | 82 | 0 |
| no copied text, no catch-all (G6) | 51 | 9 |

## 6. The repairs accepted from the 27B model, next to the reference repairs

Of the 18 repairs accepted from the 27B model with all four features, 7 are the same edit as the reference repair and 11 are a different edit (computed from the stored proposals). Passing the checks shows that a different edit is right for the lines of its case, not for other lines. The 11 were therefore read next to the reference (judged by reading, not run): 4 equivalent, 4 broader, 3 narrower, where broader and narrower mean that the edit accepts more or fewer lines than the reference.

| Case | Compared with the reference | What differs |
|---|---|---|
| `asa_acl_ftd_prefix` | equivalent | two patterns, one for `%ASA-` and one for `%FTD-`; the reference has one pattern with an either-or group |
| `asa_acl_hash_codes` | broader | `%{WORD}` for the two hash codes; the reference has `%{BASE16NUM}` |
| `asa_acl_ipv6_source` | broader | `%{IP}` for the destination as well; the reference keeps `%{IPV4}` there |
| `cp_fw_syslog_header` | broader | the header pattern takes any version number and any process id text |
| `nginx_access_request_time` | equivalent | a separate `convert` to float; the reference converts inside the pattern |
| `pf_filterlog_ipv6_layout` | narrower | the same construction as `pf_filterlog_udp_lines` |
| `pf_filterlog_quoted_columns` | equivalent | the same `gsub` with `ignore_missing` added; one processor sent back unchanged |
| `pf_filterlog_udp_lines` | narrower | needs digits or letters in columns where the deployed parser and the reference take any text, also none |
| `sshd_auth_key_fingerprint` | broader | `%{DATA}` for the fingerprint; the reference has `%{NOTSPACE}` |
| `sshd_auth_session_process` | equivalent | an either-or of `sshd` and `sshd-session`; the reference makes `-session` optional |
| `zeek_conn_iso_timestamps` | narrower | needs exactly six fractional digits and `Z`; the reference takes any ISO 8601 time (new-format lines only) |

One narrower pair was then run once on the real engine (2026-12-08, Elasticsearch 9.5.4, read-only simulate requests; `--probe` repeats it). The output of that run was not kept; the output of a repeat on 2026-12-09 is in `artifacts/handin_checks/scored_run_old_layout_probe.txt`. The line is an old-format pfSense line with the sub-rule, anchor and ECN columns empty (`5,,,1000000103,igb0,match,pass,in,4,0x0,,64,...`). The deployed parser and the reference repair parse it. The accepted repairs of `pf_filterlog_udp_lines` and `pf_filterlog_ipv6_layout` reject it ("Provided Grok expressions do not match field value"). All 13 lines of each of these cases have a value in those columns, so the check that old lines stay unchanged could not see this. The vendor's description of the format lists the ECN column as possibly empty (docs.netgate.com, Raw Filter Log Format) and lines posted publicly by users have all three empty; no pfSense device was available to confirm it. So at least 2 of the 18 accepted repairs stop parsing a form of old-format line that the deployed parser reads.

## 7. How the method was tuned on the development cases

The 27B model with all four context features on the 18 development cases that have a reference repair, in the order of the runs. Each of the three steps changed product code and the method prompt together, so these runs cannot say how much of the move came from the code and how much from the prompt text. With the prompt as first submitted the same model repaired 4 (commit 30dad47), 4 (commit 698505e), 4 (commit abca9ba) of 18.

| Run | Commit | Product code changed by that commit (read from git) | Method prompt changed by that commit (read from git) | Cases repaired |
|---|---|---|---|---|
| `tuning/27b_all_features` | 30dad47 | starting point | starting point | 8 |
| `tuning/27b_all_features_v2` | 698505e | 5 files, +62 -16 lines | 1 line replaced | 7 |
| `tuning/27b_all_features_v2_repeat` | 698505e | 5 files, +62 -16 lines | 1 line replaced | 7 |
| `tuning/27b_all_features_v3` | d3b21ca | 2 files, +77 -19 lines | +22 -8 lines | 12 |
| `tuning/27b_all_features_v4` | 75b1a49 | 1 file, +3 lines | +2 lines | 14 |
| `27b_all_features` | abca9ba | none | none | 14 |
