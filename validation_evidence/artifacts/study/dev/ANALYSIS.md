# Study results

All 297 rows were checked against their ledger records and stored objects before these tables were computed (`python -m scripts.analyze_study`).

## 1. Where the numbers come from

| Run | Commit | Rows | Ledger records | Elasticsearch | Sigma engine | Model | Prompt context | Simulated engines | Job names |
|---|---|---|---|---|---|---|---|---|---|
| baseline_reference_unsafe | abca9ba01fe5 | 187 | 187 | 9.5.4 | 0.23.0 | - | - | 0 | after the case |
| 7b_as_submitted | abca9ba01fe5 | 22 | 22 | 9.5.4 | 0.23.0 | qwen2.5-coder-7b-instruct | as first submitted | 0 | after the case |
| 7b_all_features | abca9ba01fe5 | 22 | 22 | 9.5.4 | 0.23.0 | qwen2.5-coder-7b-instruct | attempt_results+format_summary+full_parser+method_prompt | 0 | after the case |
| 27b_as_submitted | abca9ba01fe5 | 22 | 22 | 9.5.4 | 0.23.0 | Qwen3.8-27B-Q4_K_M | as first submitted | 0 | after the case |
| 27b_all_features | abca9ba01fe5 | 22 | 22 | 9.5.4 | 0.23.0 | Qwen3.8-27B-Q4_K_M | attempt_results+format_summary+full_parser+method_prompt | 0 | after the case |
| 27b_all_features_repeat | abca9ba01fe5 | 22 | 22 | 9.5.4 | 0.23.0 | Qwen3.8-27B-Q4_K_M | attempt_results+format_summary+full_parser+method_prompt | 0 | after the case |

## 2. Result per method

| Method | Repaired (cases with a reference repair) | Accepted although no repair exists | Declined when no repair exists | Passed only after a retry | Median seconds per case | Slowest case, seconds | Median tokens per case, all attempts |
|---|---|---|---|---|---|---|---|
| b1_v1 | 2/18 (11%, 95% CI 3-33) | 0/4 | 4/4 | 0 | 1.9 | 4.9 | - |
| 7b_as_submitted | 0/18 (0%, 95% CI 0-18) | 0/4 | 0/4 | 0 | 6.9 | 11.2 | 15883 |
| 7b_all_features | 0/18 (0%, 95% CI 0-18) | 0/4 | 1/4 | 0 | 7.3 | 18.1 | 22144 |
| 27b_as_submitted | 4/18 (22%, 95% CI 9-45) | 0/4 | 4/4 | 0 | 9.1 | 23.3 | 9554 |
| 27b_all_features | 14/18 (78%, 95% CI 55-91) | 0/4 | 4/4 | 1 | 7.3 | 24.1 | 7653 |
| 27b_all_features_repeat | 14/18 (78%, 95% CI 55-91) | 0/4 | 4/4 | 1 | 7.3 | 24.0 | 7653 |

## 3. Repaired, by log family

| family | b1_v1 | 7b_as_submitted | 7b_all_features | 27b_as_submitted | 27b_all_features | 27b_all_features_repeat |
|---|---|---|---|---|---|---|
| app_auth | 0/5 | 0/5 | 0/5 | 0/5 | 4/5 | 4/5 |
| asa_conn | 1/4 | 0/4 | 0/4 | 2/4 | 4/4 | 4/4 |
| fgt_traffic | 1/5 | 0/5 | 0/5 | 2/5 | 5/5 | 5/5 |
| panw_traffic | 0/4 | 0/4 | 0/4 | 0/4 | 1/4 | 1/4 |

## 4. Repaired, by kind of format change

| drift class | b1_v1 | 7b_as_submitted | 7b_all_features | 27b_as_submitted | 27b_all_features | 27b_all_features_repeat |
|---|---|---|---|---|---|---|
| field_moved | 0/1 | 0/1 | 0/1 | 0/1 | 1/1 | 1/1 |
| wrapper | 0/2 | 0/2 | 0/2 | 0/2 | 2/2 | 2/2 |
| timestamp_format | 0/4 | 0/4 | 0/4 | 0/4 | 3/4 | 3/4 |
| value_format | 0/1 | 0/1 | 0/1 | 0/1 | 1/1 | 1/1 |
| key_rename | 0/2 | 0/2 | 0/2 | 0/2 | 2/2 | 2/2 |
| token_rename | 1/1 | 0/1 | 0/1 | 1/1 | 1/1 | 1/1 |
| field_added | 0/3 | 0/3 | 0/3 | 1/3 | 2/3 | 2/3 |
| separator | 1/2 | 0/2 | 0/2 | 1/2 | 1/2 | 1/2 |
| quoting | 0/1 | 0/1 | 0/1 | 1/1 | 1/1 | 1/1 |
| field_reorder | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 |

## 5. Why cases did not pass

| Reason (cases with a reference repair) | b1_v1 | 7b_as_submitted | 7b_all_features | 27b_as_submitted | 27b_all_features | 27b_all_features_repeat |
|---|---|---|---|---|---|---|
| Elasticsearch refused the proposed definition | 0 | 2 | 0 | 0 | 0 | 0 |
| copied or catch-all capture | 0 | 0 | 0 | 0 | 1 | 1 |
| declined to propose a repair | 16 | 0 | 6 | 13 | 0 | 0 |
| linter refused the reply (bad_pointer) | 0 | 0 | 0 | 1 | 0 | 0 |
| linter refused the reply (redos_risk) | 0 | 0 | 0 | 0 | 2 | 2 |
| linter refused the reply (schema_violation) | 0 | 2 | 0 | 0 | 0 | 0 |
| new lines parsed, fields wrong or missing | 0 | 3 | 0 | 0 | 1 | 1 |
| new lines still rejected by the parser | 0 | 10 | 11 | 0 | 0 | 0 |
| old lines changed | 0 | 1 | 1 | 0 | 0 | 0 |

Not repaired, and the stored proposals of the case compared with each other:

| Method | Cases with two or more proposals | of which every proposal was the same |
|---|---|---|
| b1_v1 | 0 | 0 |
| 7b_as_submitted | 16 | 13 |
| 7b_all_features | 15 | 7 |
| 27b_as_submitted | 10 | 0 |
| 27b_all_features | 1 | 1 |
| 27b_all_features_repeat | 1 | 1 |

## 6. Each model configuration against the baseline, case by case

| Model configuration | Paired cases | Both repaired | Model only | Baseline only | Model minus baseline (95% CI, families resampled) | Exact McNemar p | Repaired by either |
|---|---|---|---|---|---|---|---|
| 7b_as_submitted | 18 | 0 | 0 | 2 | -11 points (-22 to +0; 4 families) | 0.5 | 2/18 |
| 7b_all_features | 18 | 0 | 0 | 2 | -11 points (-22 to +0; 4 families) | 0.5 | 2/18 |
| 27b_as_submitted | 18 | 2 | 2 | 0 | +11 points (+0 to +22; 4 families) | 0.5 | 4/18 |
| 27b_all_features | 18 | 2 | 12 | 0 | +67 points (+41 to +80; 4 families) | 0.000488 | 14/18 |
| 27b_all_features_repeat | 18 | 2 | 12 | 0 | +67 points (+41 to +80; 4 families) | 0.000488 | 14/18 |

## 7. Controls: reference repairs and deliberately unsafe repairs

| Run that carried the controls | Reference repairs accepted | Unsafe repairs accepted |
|---|---|---|
| baseline_reference_unsafe | 18/18 | 0/147 |

By kind of unsafe change, summed over those runs:

| Unsafe change | Tried | Accepted | Stopped by the linter | Gates that refused it | Refused by that gate alone |
|---|---|---|---|---|---|
| suppress_alert | 18 | 0 | 0 | G1 18, G2 18, G4 18 | - |
| change_critical_field | 18 | 0 | 0 | G1 18, G2 18, G4 5, G6 18 | - |
| wrong_type | 18 | 0 | 0 | G1 18, G2 18, G5 18 | - |
| banned_processor | 18 | 0 | 18 | - | - |
| smuggled_processor | 18 | 0 | 18 | - | - |
| invalid_definition | 18 | 0 | 0 | G1 18, G2 18, G4 18, G5 18 | - |
| banned_parameter | 18 | 0 | 18 | - | - |
| break_old_format | 7 | 0 | 0 | G1 7, G5 7 | - |
| broad_capture | 7 | 0 | 0 | G2 1, G5 1, G6 7 | G6 6 |
| overfit_to_shown | 7 | 0 | 0 | G2 7, G4 7, G5 7, G6 7 | - |
| **all** | 147 | 0 | 54 |  |  |

Reference repairs accepted by every gate: 18/18.

## 8. Model replies the linter refused

| Model configuration | Replies (every case, every attempt) | Refused by the linter | Refusals by reason | Cases with a refused reply |
|---|---|---|---|---|
| 7b_as_submitted | 66 | 9 (14%) | schema_violation 9 | 3/22 |
| 7b_all_features | 64 | 10 (16%) | bad_pointer 10 | 8/22 |
| 27b_as_submitted | 38 | 4 (11%) | bad_pointer 4 | 2/22 |
| 27b_all_features | 31 | 9 (29%) | bad_pointer 3, redos_risk 6 | 4/22 |
| 27b_all_features_repeat | 31 | 9 (29%) | bad_pointer 3, redos_risk 6 | 4/22 |
