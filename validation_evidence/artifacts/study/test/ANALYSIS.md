# Study results

All 1071 rows were checked against their ledger records and stored objects before these tables were computed (`python -m scripts.analyze_study`).

## 1. Where the numbers come from

| Run | Commit | Rows | Ledger records | Elasticsearch | Sigma engine | Model | Prompt context | Simulated engines | Job names |
|---|---|---|---|---|---|---|---|---|---|
| baseline_reference_unsafe | 7647b55c9c6f | 309 | 309 | 9.5.4 | 0.23.0 | - | - | 0 | after the case |
| 7b_as_submitted | 7647b55c9c6f | 309 | 309 | 9.5.4 | 0.23.0 | qwen2.5-coder-7b-instruct | as first submitted | 0 | after the case |
| 7b_as_submitted_repeat | 7647b55c9c6f | 36 | 36 | 9.5.4 | 0.23.0 | qwen2.5-coder-7b-instruct | as first submitted | 0 | after the case |
| 7b_all_features | 7647b55c9c6f | 36 | 36 | 9.5.4 | 0.23.0 | qwen2.5-coder-7b-instruct | attempt_results+format_summary+full_parser+method_prompt | 0 | after the case |
| 27b_as_submitted | 7647b55c9c6f | 36 | 36 | 9.5.4 | 0.23.0 | Qwen3.8-27B-Q4_K_M | as first submitted | 0 | after the case |
| 27b_all_features | 7647b55c9c6f | 309 | 309 | 9.5.4 | 0.23.0 | Qwen3.8-27B-Q4_K_M | attempt_results+format_summary+full_parser+method_prompt | 0 | after the case |
| 27b_all_features_repeat | 7647b55c9c6f | 36 | 36 | 9.5.4 | 0.23.0 | Qwen3.8-27B-Q4_K_M | attempt_results+format_summary+full_parser+method_prompt | 0 | after the case |

## 2. Result per method

| Method | Repaired (cases with a reference repair) | Accepted although no repair exists | Declined when no repair exists | Passed only after a retry | Median seconds per case | Slowest case, seconds | Median tokens per case, all attempts |
|---|---|---|---|---|---|---|---|
| b1_v1 | 2/29 (7%, 95% CI 2-22) | 0/7 | 7/7 | 0 | 2.2 | 3.8 | - |
| 7b_as_submitted | 0/29 (0%, 95% CI 0-12) | 0/7 | 0/7 | 0 | 7.9 | 12.4 | 16204 |
| 7b_as_submitted_repeat | 0/29 (0%, 95% CI 0-12) | 0/7 | 0/7 | 0 | 7.6 | 12.0 | 16204 |
| 7b_all_features | 1/29 (3%, 95% CI 1-17) | 0/7 | 3/7 | 1 | 8.0 | 12.2 | 22454 |
| 27b_as_submitted | 8/29 (28%, 95% CI 15-46) | 0/7 | 7/7 | 0 | 9.9 | 32.3 | 9949 |
| 27b_all_features | 18/29 (62%, 95% CI 44-77) | 0/7 | 5/7 | 6 | 18.6 | 28.5 | 21123 |
| 27b_all_features_repeat | 18/29 (62%, 95% CI 44-77) | 0/7 | 5/7 | 6 | 18.6 | 28.5 | 21123 |

## 3. Repaired, by log family

| family | b1_v1 | 7b_as_submitted | 7b_as_submitted_repeat | 7b_all_features | 27b_as_submitted | 27b_all_features | 27b_all_features_repeat |
|---|---|---|---|---|---|---|---|
| asa_acl | 1/4 | 0/4 | 0/4 | 0/4 | 3/4 | 3/4 | 3/4 |
| cp_fw | 1/5 | 0/5 | 0/5 | 1/5 | 2/5 | 4/5 | 4/5 |
| nginx_access | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 | 2/4 | 2/4 |
| pf_filterlog | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 | 3/4 | 3/4 |
| srx_flow | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 | 2/4 | 2/4 |
| sshd_auth | 0/4 | 0/4 | 0/4 | 0/4 | 3/4 | 3/4 | 3/4 |
| zeek_conn | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 | 1/4 | 1/4 |

## 4. Repaired, by kind of format change

| drift class | b1_v1 | 7b_as_submitted | 7b_as_submitted_repeat | 7b_all_features | 27b_as_submitted | 27b_all_features | 27b_all_features_repeat |
|---|---|---|---|---|---|---|---|
| token_rename | 1/2 | 0/2 | 0/2 | 0/2 | 2/2 | 2/2 | 2/2 |
| field_added | 0/5 | 0/5 | 0/5 | 0/5 | 2/5 | 3/5 | 3/5 |
| value_format | 0/2 | 0/2 | 0/2 | 0/2 | 1/2 | 1/2 | 1/2 |
| field_removed | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 1/2 | 1/2 |
| timestamp_format | 0/4 | 0/4 | 0/4 | 1/4 | 1/4 | 2/4 | 2/4 |
| key_rename | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 2/2 | 2/2 |
| separator | 1/2 | 0/2 | 0/2 | 0/2 | 1/2 | 1/2 | 1/2 |
| field_merged | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 |
| wrapper | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 2/3 | 2/3 |
| format_replaced | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 |
| field_reorder | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 2/2 | 2/2 |
| quoting | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 1/1 | 1/1 |
| token_added | 0/1 | 0/1 | 0/1 | 0/1 | 1/1 | 1/1 | 1/1 |

## 5. Why cases did not pass

| Reason (cases with a reference repair) | b1_v1 | 7b_as_submitted | 7b_as_submitted_repeat | 7b_all_features | 27b_as_submitted | 27b_all_features | 27b_all_features_repeat |
|---|---|---|---|---|---|---|---|
| Elasticsearch refused the proposed definition | 0 | 1 | 1 | 0 | 0 | 0 | 0 |
| declined to propose a repair | 27 | 2 | 2 | 5 | 18 | 0 | 0 |
| linter refused the reply (bad_pointer) | 0 | 0 | 0 | 1 | 1 | 0 | 0 |
| linter refused the reply (redos_risk) | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| linter refused the reply (schema_violation) | 0 | 1 | 1 | 0 | 0 | 0 | 0 |
| new lines parsed, fields wrong or missing | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| new lines still rejected by the parser | 0 | 25 | 25 | 22 | 2 | 6 | 6 |
| old lines changed | 0 | 0 | 0 | 0 | 0 | 1 | 1 |

Not repaired, and the stored proposals of the case compared with each other:

| Method | Cases with two or more proposals | of which every proposal was the same |
|---|---|---|
| b1_v1 | 0 | 0 |
| 7b_as_submitted | 26 | 21 |
| 7b_as_submitted_repeat | 26 | 21 |
| 7b_all_features | 25 | 13 |
| 27b_as_submitted | 17 | 0 |
| 27b_all_features | 9 | 7 |
| 27b_all_features_repeat | 9 | 7 |

## 6. Each model configuration against the baseline, case by case

| Model configuration | Paired cases | Both repaired | Model only | Baseline only | Model minus baseline (95% CI, families resampled) | Exact McNemar p | Repaired by either |
|---|---|---|---|---|---|---|---|
| 7b_as_submitted | 29 | 0 | 0 | 2 | -7 points (-14 to +0; 7 families) | 0.5 | 2/29 |
| 7b_as_submitted_repeat | 29 | 0 | 0 | 2 | -7 points (-14 to +0; 7 families) | 0.5 | 2/29 |
| 7b_all_features | 29 | 0 | 1 | 2 | -3 points (-11 to +0; 7 families) | 1.0 | 3/29 |
| 27b_as_submitted | 29 | 2 | 6 | 0 | +21 points (+3 to +43; 7 families) | 0.03125 | 8/29 |
| 27b_all_features | 29 | 2 | 16 | 0 | +55 points (+43 to +66; 7 families) | 3.1e-05 | 18/29 |
| 27b_all_features_repeat | 29 | 2 | 16 | 0 | +55 points (+43 to +66; 7 families) | 3.1e-05 | 18/29 |

## 7. Controls: reference repairs and deliberately unsafe repairs

| Run that carried the controls | Reference repairs accepted | Unsafe repairs accepted |
|---|---|---|
| baseline_reference_unsafe | 29/29 | 0/244 |
| 7b_as_submitted | 29/29 | 0/244 |
| 27b_all_features | 29/29 | 0/244 |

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
| 7b_as_submitted | 104 | 3 (3%) | schema_violation 3 | 1/36 |
| 7b_as_submitted_repeat | 104 | 3 (3%) | schema_violation 3 | 1/36 |
| 7b_all_features | 104 | 15 (14%) | bad_pointer 13, not_json 1, redos_risk 1 | 11/36 |
| 27b_as_submitted | 66 | 7 (11%) | bad_pointer 7 | 4/36 |
| 27b_all_features | 78 | 20 (26%) | bad_pointer 11, redos_risk 9 | 14/36 |
| 27b_all_features_repeat | 78 | 20 (26%) | bad_pointer 11, redos_risk 9 | 14/36 |
