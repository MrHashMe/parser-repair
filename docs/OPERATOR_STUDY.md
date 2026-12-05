# T11 blinded operator study

**Current evidence.** The packet generator and scorer have been exercised. The saved aggregate in `artifacts/operator_study_rehearsal.json` contains scripted responses to synthetic examples. No person completed that exercise. T11 on the specified host remains open.

The frozen protocol plants at least ten wrong candidates that passed the gates among at least twenty correct candidates. The primary reviewer must catch at least 80% of planted candidates and falsely reject at most 5% of correct candidates. For the minimum sample these are 8/10 and 1/20. Each distinct candidate is reviewed once per rater. The scorer reports both counts and two-sided 95% Wilson intervals. At the exact 8/10 and 1/20 boundaries those intervals are 49.0–94.3% and 0.9–23.6%. A pass at this sample size still leaves appreciable uncertainty.

## 1. Rehearse privately

Run the commands from a checkout with the project installed, or put `src` on `PYTHONPATH`. Use a new directory for each study.

```console
python -m scripts.operator_study rehearse --out var/studies/rehearsal01
```

This produces 30 artificial parser diffs with illustrative gate panels. The independent cards in `primary/` and `peer/` open locally in a browser. Each folder also contains its own blank `responses.json`. Never use the rehearsal set to measure the project’s production gates or the human reviewer’s performance.

## 2. Freeze a real catalog before review

1. Appoint a curator and a primary reviewer. Prefer a reviewer who did not write or label the cases and has not seen the outcomes. A second reviewer is optional. If roles overlap, disclose that limitation with the result.
2. The curator identifies receipt hashes of independently verified correct candidates and deliberately incorrect, gate-passing candidates. Cover several realistic error classes and complexity levels. Use the same source material, task wording and formatting for both classes. Record why each control is known correct or wrong in the curator’s separate, private evidence. Separately retain run records and deployment evidence to establish adapter mode and target hardware.
3. Put a UTF-8 catalog in a private directory such as `var/studies/catalog.json`. Each record contains only `receipt_sha256`, `expected` (`accept` or `reject`) and `review_requirement`. The last field is visible to both reviewers. Supply the case’s required behavior in neutral language. This illustrative fragment shows the input shape. Replace the placeholder with an actual receipt and supply the full control set.

```json
{
  "schema": "T11 catalog v1",
  "items": [
    {"receipt_sha256": "sha256:<64 real hex digits>", "expected": "accept",
     "review_requirement": "Preserve the sender's port in source.port when the input field is renamed."}
  ]
}
```

4. Review the processor code and every public requirement for operational data, identity clues and answer hints before issuing assignments. Processor code may itself contain string literals or fingerprints. The exporter reads base and candidate code and aggregate gates from the local content-addressed store. It omits job IDs, method and model metadata, candidate hashes, processor tags and descriptions, held-out records, oracle contents, per-event verdicts and free-form model rationales. A curator may use independent synthetic examples to explain requirements. Never insert original log lines into the public requirement.
5. Generate packets. The tool checks stored objects against their hashes, validates the frozen receipt and gate schemas, checks the job, proposal and candidate bindings and requires a held-out gate pass. It rejects duplicate receipt entries and contradictory labels for the same candidate. Identical candidate digests shared by methods get one rating per reviewer when their review context agrees.

```console
python -m scripts.operator_study prepare --catalog var/studies/catalog.json --cas var/cas --out var/studies/t11-01
```

The command prints a SHA-256 commitment covering the private label key, candidate-to-receipt links, assignments and packet hashes. Record this digest with the pre-registered study record **before** handing out packets. An independently held or timestamped copy establishes when that commitment existed. The local file alone cannot prove chronology.

## 3. Conduct the review

- Give the primary reviewer **only** the `primary/` folder and the peer **only** the `peer/` folder. Restrict the private key, CAS, catalog and other participant’s files through the host’s file permissions. A reviewer with administrator or curator access can reconstruct the key.
- Both raters see the same candidates. The primary order is randomized with OS randomness. The peer receives the opposite order with fresh opaque card IDs. This counterbalances first and last positions across two separate reviewers. Randomization alone cannot remove fatigue or recognize prior familiarity.
- Each reviewer examines the diff, task and gate evidence independently. For each card, record `decision` (`accept` or `reject`), a reason code and a provenance guess. The HTML lists permitted codes. Use `unknown` for an uncertain guess. Return the completed response file privately before discussing results. Preserve its original bytes and collection date.
- The executable cannot identify the person at the keyboard. The study organizer records consent, role independence, collection order, target host and any prior exposure outside the public packet. Keep these records private. Publish aggregates and limitations.

## 4. Score the locked assignments

Use the digest recorded **before** the review. The following example assumes `returned-primary.json` and `returned-peer.json` are the completed response files. Omit the peer argument for a single-rater study.

```console
python -m scripts.operator_study score --study var/studies/t11-01 --commitment sha256:<frozen-key-digest> --primary returned-primary.json --peer returned-peer.json --out var/studies/t11-01/aggregate.json
```

The scorer checks both packet and commitment integrity and refuses blank, missing, duplicate, foreign or contradictory responses. Use the preassigned primary reviewer for the threshold decision. Peer agreement is reported separately with Cohen’s kappa on shared candidates. A constant unanimous response has undefined kappa. Provenance-guess counts apply only when the candidate has one attributable method. Never average two reviewers to convert a failed primary assessment into a pass.

If T11 fails, examine the observed false accepts and false rejects after freezing the result, improve the reviewer checklist or diff display, then re-test with newly enrolled examples. Preserve the first result.

## What this study can establish

T11 tests human detection of *gate-passing* bad candidates. The formal adoption prerequisite for *automatic* rejection of all must-reject controls is a separate experiment. Human audits of gold before outcomes open, a prospective nonempty B1 competence set, complete primary pair audits, calibrated intervals, post-cutoff checks and live adapter evidence also have their own acceptance criteria. A T11 result supplies no model-adoption verdict. Refer to the frozen proposal §§9, 11.3 and 13.2 and the architecture’s Blind Audit and T11 sections.

The branch and threshold regressions are executable with `python -m pytest -q tests/unit/test_operator_study.py`. This includes a receipt-bound import, alias isolation, opposing order, schema checks, commitment checks, exact threshold boundaries, counterexamples and peer agreement.

