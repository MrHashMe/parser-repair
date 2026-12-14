# Study results

All 762 rows were checked against their ledger records and stored objects before these tables were computed (`python -m scripts.analyze_study`).

## 1. Where the numbers come from

| Run | Commit | Rows | Ledger records | Elasticsearch | Sigma engine | Model | Prompt context | Simulated engines | Job names |
|---|---|---|---|---|---|---|---|---|---|
| baseline_reference_unsafe | dcc7d3f8f48c | 309 | 309 | 9.5.4 | 0.23.0 | - | - | 0 | opaque |
| 7b_as_submitted | dcc7d3f8f48c | 36 | 36 | 9.5.4 | 0.23.0 | qwen2.5-coder-7b-instruct | as first submitted | 0 | opaque |
| 7b_all_features | dcc7d3f8f48c | 36 | 36 | 9.5.4 | 0.23.0 | qwen2.5-coder-7b-instruct | attempt_results+format_summary+full_parser+method_prompt | 0 | opaque |
| 27b_as_submitted | dcc7d3f8f48c | 36 | 36 | 9.5.4 | 0.23.0 | Qwen3.8-27B-Q4_K_M | as first submitted | 0 | opaque |
| 27b_all_features | dcc7d3f8f48c | 309 | 309 | 9.5.4 | 0.23.0 | Qwen3.8-27B-Q4_K_M | attempt_results+format_summary+full_parser+method_prompt | 0 | opaque |
| 27b_all_features_repeat | dcc7d3f8f48c | 36 | 36 | 9.5.4 | 0.23.0 | Qwen3.8-27B-Q4_K_M | attempt_results+format_summary+full_parser+method_prompt | 0 | opaque |

## 2. Result per method

| Method | Repaired (cases with a reference repair) | Accepted although no repair exists | Declined when no repair exists | Passed only after a retry | Median seconds per case | Slowest case, seconds | Median tokens per case, all attempts |
|---|---|---|---|---|---|---|---|
| b1_v1 | 2/29 (7%, 95% CI 2-22) | 0/7 | 7/7 | 0 | 2.3 | 4.0 | - |
| 7b_as_submitted | 0/29 (0%, 95% CI 0-12) | 0/7 | 0/7 | 0 | 8.0 | 12.3 | 16182 |
| 7b_all_features | 1/29 (3%, 95% CI 1-17) | 0/7 | 3/7 | 0 | 8.4 | 12.7 | 22977 |
| 27b_as_submitted | 7/29 (24%, 95% CI 12-42) | 0/7 | 7/7 | 0 | 10.3 | 31.0 | 9915 |
| 27b_all_features | 17/29 (59%, 95% CI 41-74) | 0/7 | 4/7 | 8 | 18.8 | 35.0 | 21276 |
| 27b_all_features_repeat | 17/29 (59%, 95% CI 41-74) | 0/7 | 4/7 | 8 | 18.8 | 34.9 | 21276 |

## 3. Repaired, by log family

| family | b1_v1 | 7b_as_submitted | 7b_all_features | 27b_as_submitted | 27b_all_features | 27b_all_features_repeat |
|---|---|---|---|---|---|---|
| asa_acl | 1/4 | 0/4 | 0/4 | 3/4 | 3/4 | 3/4 |
| cp_fw | 1/5 | 0/5 | 0/5 | 2/5 | 4/5 | 4/5 |
| nginx_access | 0/4 | 0/4 | 0/4 | 0/4 | 1/4 | 1/4 |
| pf_filterlog | 0/4 | 0/4 | 0/4 | 0/4 | 3/4 | 3/4 |
| srx_flow | 0/4 | 0/4 | 0/4 | 0/4 | 2/4 | 2/4 |
| sshd_auth | 0/4 | 0/4 | 1/4 | 2/4 | 3/4 | 3/4 |
| zeek_conn | 0/4 | 0/4 | 0/4 | 0/4 | 1/4 | 1/4 |

## 4. Repaired, by kind of format change

| drift class | b1_v1 | 7b_as_submitted | 7b_all_features | 27b_as_submitted | 27b_all_features | 27b_all_features_repeat |
|---|---|---|---|---|---|---|
| token_rename | 1/2 | 0/2 | 1/2 | 2/2 | 2/2 | 2/2 |
| field_added | 0/5 | 0/5 | 0/5 | 1/5 | 4/5 | 4/5 |
| value_format | 0/2 | 0/2 | 0/2 | 1/2 | 1/2 | 1/2 |
| field_removed | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 |
| timestamp_format | 0/4 | 0/4 | 0/4 | 1/4 | 2/4 | 2/4 |
| key_rename | 0/2 | 0/2 | 0/2 | 0/2 | 2/2 | 2/2 |
| separator | 1/2 | 0/2 | 0/2 | 1/2 | 1/2 | 1/2 |
| field_merged | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 |
| wrapper | 0/3 | 0/3 | 0/3 | 0/3 | 2/3 | 2/3 |
| format_replaced | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 |
| field_reorder | 0/2 | 0/2 | 0/2 | 0/2 | 1/2 | 1/2 |
| quoting | 0/1 | 0/1 | 0/1 | 0/1 | 1/1 | 1/1 |
| token_added | 0/1 | 0/1 | 0/1 | 1/1 | 1/1 | 1/1 |

## 5. Why cases did not pass

| Reason (cases with a reference repair) | b1_v1 | 7b_as_submitted | 7b_all_features | 27b_as_submitted | 27b_all_features | 27b_all_features_repeat |
|---|---|---|---|---|---|---|
| Elasticsearch refused the proposed definition | 0 | 1 | 0 | 0 | 0 | 0 |
| declined to propose a repair | 27 | 3 | 2 | 20 | 2 | 2 |
| linter refused the reply (bad_pointer) | 0 | 0 | 2 | 1 | 0 | 0 |
| linter refused the reply (redos_risk) | 0 | 0 | 0 | 0 | 1 | 1 |
| linter refused the reply (schema_violation) | 0 | 1 | 0 | 0 | 0 | 0 |
| new lines parsed, fields wrong or missing | 0 | 0 | 1 | 0 | 2 | 2 |
| new lines still rejected by the parser | 0 | 24 | 23 | 1 | 7 | 7 |

Not repaired, and the stored proposals of the case compared with each other:

| Method | Cases with two or more proposals | of which every proposal was the same |
|---|---|---|
| b1_v1 | 0 | 0 |
| 7b_as_submitted | 26 | 21 |
| 7b_all_features | 24 | 12 |
| 27b_as_submitted | 16 | 1 |
| 27b_all_features | 11 | 5 |
| 27b_all_features_repeat | 11 | 5 |

## 6. Each model configuration against the baseline, case by case

| Model configuration | Paired cases | Both repaired | Model only | Baseline only | Model minus baseline (95% CI, families resampled) | Exact McNemar p | Repaired by either |
|---|---|---|---|---|---|---|---|
| 7b_as_submitted | 29 | 0 | 0 | 2 | -7 points (-14 to +0; 7 families) | 0.5 | 2/29 |
| 7b_all_features | 29 | 0 | 1 | 2 | -3 points (-14 to +7; 7 families) | 1.0 | 3/29 |
| 27b_as_submitted | 29 | 2 | 5 | 0 | +17 points (+3 to +33; 7 families) | 0.0625 | 7/29 |
| 27b_all_features | 29 | 2 | 15 | 0 | +52 points (+38 to +66; 7 families) | 6.1e-05 | 17/29 |
| 27b_all_features_repeat | 29 | 2 | 15 | 0 | +52 points (+38 to +66; 7 families) | 6.1e-05 | 17/29 |

## 7. Controls: reference repairs and deliberately unsafe repairs

| Run that carried the controls | Reference repairs accepted | Unsafe repairs accepted |
|---|---|---|
| baseline_reference_unsafe | 29/29 | 0/244 |
| 27b_all_features | 29/29 | 0/244 |

By kind of unsafe change, summed over those runs:

| Unsafe change | Tried | Accepted | Stopped by the linter | Gates that refused it | Refused by that gate alone |
|---|---|---|---|---|---|
| suppress_alert | 58 | 0 | 0 | G1 58, G2 58, G4 58 | - |
| change_critical_field | 58 | 0 | 0 | G1 58, G2 58, G4 16, G6 50 | - |
| wrong_type | 58 | 0 | 0 | G1 58, G2 58, G5 58 | - |
| banned_processor | 58 | 0 | 58 | - | - |
| smuggled_processor | 58 | 0 | 58 | - | - |
| invalid_definition | 58 | 0 | 0 | G1 58, G2 58, G4 58, G5 58 | - |
| banned_parameter | 58 | 0 | 58 | - | - |
| broad_capture | 34 | 0 | 16 | G6 18 | G6 18 |
| overfit_to_shown | 34 | 0 | 0 | G2 34, G4 28, G5 34, G6 34 | - |
| break_old_format | 14 | 0 | 0 | G1 14, G5 14 | - |
| **all** | 488 | 0 | 190 |  |  |

Reference repairs accepted by every gate: 58/58.

## 8. Model replies the linter refused

| Model configuration | Replies (every case, every attempt) | Refused by the linter | Refusals by reason | Cases with a refused reply |
|---|---|---|---|---|
| 7b_as_submitted | 103 | 3 (3%) | schema_violation 3 | 1/36 |
| 7b_all_features | 105 | 17 (16%) | bad_pointer 17 | 10/36 |
| 27b_as_submitted | 65 | 7 (11%) | bad_pointer 7 | 4/36 |
| 27b_all_features | 82 | 16 (20%) | bad_pointer 9, redos_risk 7 | 12/36 |
| 27b_all_features_repeat | 82 | 16 (20%) | bad_pointer 9, redos_risk 7 | 12/36 |
