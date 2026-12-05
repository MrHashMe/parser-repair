# Demonstrate one repair

[Watch the 5:04 walkthrough](../artifacts/demo_walkthrough.mp4). It shows selected outputs from an actual direct CLI run using synthetic Cisco fixtures, B1 deterministic repair, simulated Elasticsearch and simulated Sigma. Timing was edited and narration is synthetic.

| Recording | Decision to demonstrate | Evidence visible |
|---|---|---|
| 0:00–1:16 | Enroll the reviewed baseline, then detect drift after a message prefix changes. | Baseline parser digest at sequence 1, incident digest and case ID. |
| 1:16–2:32 | Submit B1, then inspect the resulting job. | One attempt reaches `awaiting_review` and the job returns a receipt digest. |
| 2:32–3:48 | Approve the receipt and activate the candidate. | Approval digest, sequence 2, changed parser digest and release manifest. |
| 3:48–4:26 | Read final state. | Empty queue and explicit mock flags. |
| 4:26–5:04 | Interpret the archived 7B experiment. | B1 passed 16/32; C4 passed 7/32. Human adoption evidence remains incomplete. |

## Reproduce the release in front of the examiner

Allow about four minutes, including time to read the report. In a fresh PowerShell session, start in the Git checkout with the Python environment from the README activated. These commands run a local demonstration with fresh temporary state and synthetic fixtures. The `demo-operator` name labels an action in this rehearsal.

```powershell
$env:PYTHONPATH = (Resolve-Path src).Path
$env:WORKBENCH_PROJECT_ROOT = (Get-Location).Path
$env:WORKBENCH_API_URL = ''
$env:WORKBENCH_ADAPTER_MODE = 'mock'
$env:WORKBENCH_USE_HTTP_MOCK_LLM = '0'
$demoState = Join-Path ([IO.Path]::GetTempPath()) ('parser-viva-' + [guid]::NewGuid())
$fixture = 'configs/fixtures'
$stream = 'cisco-asa'
$pipeline = 'logs-cisco_asa.log-default'
$revision = (git rev-parse --short HEAD)
if ($LASTEXITCODE -ne 0) { throw 'Run this rehearsal from the Git checkout.' }

function Invoke-Demo {
    $raw = & python -m parser_repair.cli.main --var-dir $demoState --json @args
    if ($LASTEXITCODE -ne 0) { throw "Workbench command failed: $($args[0])" }
    $raw | ConvertFrom-Json
}

$base = Invoke-Demo approve-baseline --stream $stream --pipeline-file "$fixture/asa_base_pipeline.json" --package-version 1.0.0 --git-commit $revision --approver demo-operator
$scan = Invoke-Demo scan --stream $stream --pipeline $pipeline --events "$fixture/asa_events_ftd_drift.jsonl" --oracle "$fixture/asa_oracle_expected.json"
$job = Invoke-Demo submit --case $scan.case_ids[0] --stream $stream --method b1_v1 --run
$review = Invoke-Demo job $job.job_id
$base | Select-Object seeded_activation_seq, parser_sha256 | ConvertTo-Json
$review | Select-Object job_id, method, state, latest_receipt_sha256 | ConvertTo-Json
$reviewPage = Join-Path $demoState ("reports/" + $job.job_id + ".html")
if ($review.state -ne 'awaiting_review' -or !(Test-Path -LiteralPath $reviewPage)) { throw 'Review evidence unavailable.' }
$reviewPage
```

Pause here. Open the HTML file whose path was printed. Show the candidate diff, its `[MOCKED]` banner and the receipt digest. For this fixture, look for three old events checked with zero changes in G1, three distinct held-out events with field F1 of 1.0 in G2, G3 marked deferred, and zero lost alerts in simulated G4. Match the receipt in the page to `$review.latest_receipt_sha256`. If the evidence supports the fixture repair, continue in the same session.

```powershell
$approval = Invoke-Demo approve --job $job.job_id --receipt $review.latest_receipt_sha256 --approver demo-operator
$activation = Invoke-Demo activate --job $job.job_id --pipeline $pipeline
$status = Invoke-Demo status --metrics
$approval | Select-Object state, approval_sha256 | ConvertTo-Json
$activation | ConvertTo-Json -Depth 5
$status | Select-Object adapter_mode, rsigma_mode, refuse_run, queue_depth, running_job_id | ConvertTo-Json
```

Sequence 2 should identify a different parser digest from sequence 1. Show the returned manifest digest, `state=activated`, both mock modes, `queue_depth=0` and `refuse_run=false`. Job, receipt, approval and manifest identifiers are generated for the current run. Retain the output from this session if it is part of a personal verification record.

For the separate HTTP demonstration on a host permitting loopback TCP, `python scripts/run_live_demo.py --headless` starts the API and runs the scripted workflow. This companion also runs broader verification steps. Use its actual exit status when describing what completed. Real-engine qualification requires independent live Elasticsearch and Sigma evidence.
