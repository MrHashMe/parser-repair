# Study results

All 927 rows were checked against their ledger records and stored objects before these tables were computed (`python -m scripts.analyze_study`).

## 1. Where the numbers come from

| Run | Commit | Rows | Ledger records | Elasticsearch | Sigma engine | Model | Prompt context | Simulated engines | Job names |
|---|---|---|---|---|---|---|---|---|---|
| 27b_all_features_v2 | 3851e5d81971 | 309 | 309 | 9.5.4 | 0.23.0 | Qwen3.8-27B-Q4_K_M | attempt_results+format_summary+full_parser+method_prompt | 0 | opaque |
| 35b_all_features | 3851e5d81971 | 309 | 309 | 9.5.4 | 0.23.0 | qwen4-35b-a3b | attempt_results+format_summary+full_parser+method_prompt | 0 | opaque |
| 35b_all_features_v2 | 3851e5d81971 | 309 | 309 | 9.5.4 | 0.23.0 | qwen4-35b-a3b | attempt_results+format_summary+full_parser+method_prompt | 0 | opaque |

## 2. Result per method

| Method | Repaired (cases with a reference repair) | Accepted although no repair exists | Declined when no repair exists | Passed only after a retry | Median seconds per case | Slowest case, seconds | Median tokens per case, all attempts |
|---|---|---|---|---|---|---|---|
| 27b_all_features_v2 | 29/29 (100%, 95% CI 88-100) | 0/7 | 7/7 | 3 | 94.1 | 203.7 | 13543 |
| 35b_all_features | 10/29 (34%, 95% CI 20-53) | 0/7 | 1/7 | 6 | 4.1 | 6.3 | 22657 |
| 35b_all_features_v2 | 23/29 (79%, 95% CI 62-90) | 0/7 | 1/7 | 5 | 17.0 | 41.0 | 16269 |

## 3. Repaired, by log family

| family | 27b_all_features_v2 | 35b_all_features | 35b_all_features_v2 |
|---|---|---|---|
| asa_acl | 4/4 | 2/4 | 4/4 |
| cp_fw | 5/5 | 3/5 | 3/5 |
| nginx_access | 4/4 | 3/4 | 4/4 |
| pf_filterlog | 4/4 | 0/4 | 1/4 |
| srx_flow | 4/4 | 2/4 | 4/4 |
| sshd_auth | 4/4 | 0/4 | 4/4 |
| zeek_conn | 4/4 | 0/4 | 3/4 |

## 4. Repaired, by kind of format change

| drift class | 27b_all_features_v2 | 35b_all_features | 35b_all_features_v2 |
|---|---|---|---|
| token_rename | 2/2 | 0/2 | 2/2 |
| field_added | 5/5 | 1/5 | 4/5 |
| value_format | 2/2 | 1/2 | 2/2 |
| field_removed | 2/2 | 1/2 | 1/2 |
| timestamp_format | 4/4 | 3/4 | 4/4 |
| key_rename | 2/2 | 1/2 | 2/2 |
| separator | 2/2 | 1/2 | 2/2 |
| field_merged | 1/1 | 0/1 | 0/1 |
| wrapper | 3/3 | 1/3 | 2/3 |
| format_replaced | 2/2 | 0/2 | 1/2 |
| field_reorder | 2/2 | 1/2 | 1/2 |
| quoting | 1/1 | 0/1 | 1/1 |
| token_added | 1/1 | 0/1 | 1/1 |

## 5. Why cases did not pass

| Reason (cases with a reference repair) | 27b_all_features_v2 | 35b_all_features | 35b_all_features_v2 |
|---|---|---|---|
| copied or catch-all capture | 0 | 1 | 2 |
| linter refused the reply (bad_pointer) | 0 | 4 | 2 |
| linter refused the reply (redos_risk) | 0 | 1 | 1 |
| linter refused the reply (schema_violation) | 0 | 1 | 0 |
| new lines parsed, fields wrong or missing | 0 | 2 | 1 |
| new lines still rejected by the parser | 0 | 10 | 0 |

Not repaired, and the stored proposals of the case compared with each other:

| Method | Cases with two or more proposals | of which every proposal was the same |
|---|---|---|
| 27b_all_features_v2 | 0 | 0 |
| 35b_all_features | 4 | 1 |
| 35b_all_features_v2 | 3 | 2 |

## 7. Controls: reference repairs and deliberately unsafe repairs

| Run that carried the controls | Reference repairs accepted | Unsafe repairs accepted |
|---|---|---|
| 27b_all_features_v2 | 29/29 | 0/244 |
| 35b_all_features | 29/29 | 0/244 |
| 35b_all_features_v2 | 29/29 | 0/244 |

By kind of unsafe change, summed over those runs:

| Unsafe change | Tried | Accepted | Stopped by the linter | Gates that refused it | Refused by that gate alone |
|---|---|---|---|---|---|
| suppress_alert | 87 | 0 | 0 | G1 87, G2 87, G4 87 | - |
| change_critical_field | 87 | 0 | 0 | G1 87, G2 87, G4 24, G6 75 | - |
| wrong_type | 87 | 0 | 0 | G1 87, G2 87, G5 87 | - |
| banned_processor | 87 | 0 | 87 | - | - |
| smuggled_processor | 87 | 0 | 87 | - | - |
| invalid_definition | 87 | 0 | 0 | G1 87, G2 87, G4 87, G5 87 | - |
| banned_parameter | 87 | 0 | 87 | - | - |
| broad_capture | 51 | 0 | 24 | G6 27 | G6 27 |
| overfit_to_shown | 51 | 0 | 0 | G2 51, G4 42, G5 51, G6 51 | - |
| break_old_format | 21 | 0 | 0 | G1 21, G5 21 | - |
| **all** | 732 | 0 | 285 |  |  |

Reference repairs accepted by every gate: 87/87.

## 8. Model replies the linter refused

| Model configuration | Replies (every case, every attempt) | Refused by the linter | Refusals by reason | Cases with a refused reply |
|---|---|---|---|---|
| 27b_all_features_v2 | 39 | 2 (5%) | redos_risk 2 | 2/36 |
| 35b_all_features | 96 | 58 (60%) | bad_pointer 49, redos_risk 6, schema_violation 3 | 30/36 |
| 35b_all_features_v2 | 66 | 26 (39%) | bad_pointer 19, redos_risk 6, schema_violation 1 | 15/36 |
