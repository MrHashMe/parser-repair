# Does the result depend on Cisco ASA?

In the archived Qwen2.5-Coder-7B RTX 5090 run, the deterministic baseline passed 16 of 32 cases and the model passed 7. Three cases passed both methods, four passed only the model, thirteen passed only the baseline and twelve passed neither. The model's four exclusive passes show that the approaches sometimes repair different cases. All seven model passes occurred on the Cisco ASA stream. Elasticsearch and Sigma were simulated.

| Stream omitted | Remaining cases | Model passes | Baseline passes | Model minus baseline, percentage points |
|---|---:|---:|---:|---:|
| None | 32 | 7 | 16 | −28.13 |
| Check Point firewall | 31 | 7 | 16 | −29.03 |
| Cisco ASA | 9 | 0 | 2 | −22.22 |
| Fortinet firewall | 28 | 7 | 14 | −25.00 |
| Linux SSH | 30 | 7 | 16 | −30.00 |
| Palo Alto PAN-OS | 30 | 7 | 16 | −30.00 |

Removing any one stream retained the baseline's lead. Its size depends on how the cases are weighted. Equal weight for every case gives the model a −28.13 point gain. Equal weight for each of 14 case families gives −27.98 points. Equal weight for each of five streams gives −16.09 points. Three streams contained only failures for both methods, so those three each contribute a zero difference in the equal-stream calculation.

Two exact tests answer different questions. Across the 17 discordant pairs, McNemar's two-sided calculation gives *p* = 0.049 under the independent-case assumption. At the stream level, two streams favored the baseline and three tied. The exact two-sided sign test on the two informative streams gives *p* = 0.50, assuming independent signs. The descriptive 10,000-resample percentile intervals for case-weighted gain were [−55.56, 0.00] points when resampling families and [−37.50, 0.00] when resampling streams. Five observed streams offer little information about variation across future streams. These calculations support retaining B1 for this workflow while keeping formal model adoption **Inconclusive**.

## Reproduce the calculation

From a checkout with the package installed, run the following command. The JSON binds the report to its source CSV by SHA-256 and includes every denominator and the observed adapter flags. No model call is made.

```console
python -m scripts.paired_sensitivity --input artifacts/runs_live_gpu.csv --out artifacts/paired_sensitivity.json
```
