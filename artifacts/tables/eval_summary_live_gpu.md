<!-- [TIER 2 LIVE-GPU — REAL LOCAL LLM ON RTX 5090; ES/SIGMA SIMULATED] -->
**[TIER 2 LIVE-GPU — REAL LOCAL LLM ON RTX 5090; ES/SIGMA SIMULATED]**

| Arm | n | Passed | Pass rate | 95% cluster-bootstrap CI | 95% Wilson CI | p50 latency (s) | p95 latency (s) | Abstain rate |
|---|---|---|---|---|---|---|---|---|
| C4 proposer | 32 | 7 | 0.219 | [0.074, 0.394] | [0.110, 0.388] | 7.592 | 12.161 | 0.219 |
| B1 v1 (deterministic) | 32 | 16 | 0.500 | [0.250, 0.725] | [0.336, 0.664] | 0.184 | 1.166 | 0.500 |
| C4 (no C3) | 32 | 0 | 0.000 | [0.000, 0.000] | [0.000, 0.107] | 1.791 | 9.397 | 0.875 |
| C4 (no retry) | 32 | 6 | 0.188 | [0.074, 0.303] | [0.089, 0.353] | 2.751 | 5.715 | 0.062 |

Verdict (ADR-033): Inconclusive (audit_and_controls_unverified); exact McNemar p=0.049042 (b=4, c=13); cluster sign-test p=0.289062 (+2/-6/=6); paired conditional MDE(80%)=0.332261
