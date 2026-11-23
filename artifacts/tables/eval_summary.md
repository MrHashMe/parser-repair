# Evaluation Summary Table

> **[TIER 1 SANDBOX BENCHMARK — MOCKED ADAPTERS; LIVE MAC T2 PENDING]**

| Method                | Adapter Mode   |   Cases | Passed        | 95% Bootstrap CI   |   Abstained |   p50 Latency (s) |   p95 Latency (s) |
|:----------------------|:---------------|--------:|:--------------|:-------------------|------------:|------------------:|------------------:|
| C4 (LLM Proposer)     | MOCKED         |      16 | 15/16 (93.8%) | [78.6%, 100.0%]    |           1 |             0.264 |             0.663 |
| B1 v1 (Deterministic) | MOCKED         |      16 | 11/16 (68.8%) | [38.5%, 92.3%]     |           5 |             0.201 |             0.680 |
| C4 (No C3 Localizer)  | MOCKED         |      16 | 4/16 (25.0%)  | [0.0%, 47.6%]      |           1 |             0.255 |             0.613 |
| C4 (No C5 Retry)      | MOCKED         |      16 | 13/16 (81.2%) | [60.0%, 95.8%]     |           1 |             0.194 |             0.646 |
