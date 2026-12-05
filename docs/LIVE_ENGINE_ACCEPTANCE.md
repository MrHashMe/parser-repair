# Live parser, alert and release evidence

Run these checks from the tested checkout on the isolated deployment. Record the checkout identifier and clean/dirty status next to the output. Each command prints JSON or creates a fresh file with `--out`. Exit 0 means the observations satisfy that check. Exit 1 records a measured disagreement. Exit 2 records an unmet prerequisite or incomplete observation. A rerun needs a fresh output path.

## 1. Confirm the deployment

Use the deployment instructions in the [README](../README.md). Supply the verified Elasticsearch repository digest through `ES_IMAGE_REF`, the in-container trusted CA through `ES_CA_CERT_PATH`, the installed rsigma 0.23.0 executable through `RSIGMA_BIN`, and set `WORKBENCH_ADAPTER_MODE=live`. Use different eval and sandbox containers, each with networking disabled. The checks verify that the selected container is running the approved image ID, require certificate verification and call its health endpoint using the read role. The operator's own inspection of the upstream image digest supplies its trust anchor.

## 2. Compare both engines

```console
python -m scripts.qualify_live_engines --out live-engine-parity.json
```

The script submits inline baseline pipelines to eval-es. It compares document fields, field types and dropped/error/parsed outcomes against the simulator for three old and three held-out events per case. For the same 192 inputs it compares rsigma and the local Sigma evaluator on the fixture reference documents and the documents actually emitted by Elasticsearch. There are 2,880 event/rule pairs per input representation. The two extra controls reverse a known expected hit and a non-hit to establish that live match records can be attributed to the correct input. Qualification requires agreement for every measured pair, at least one real reference hit, and both controls passing.

The report identifies disagreements by event and rule, and includes the corpus, rules, rsigma binary and container identity. Investigate an identified pair locally before drawing a conclusion about parser behavior. Two engines can agree on an erroneous result. Separately reviewed outcome labels are needed for the scientific adoption decision. The original drifted parser may legitimately miss a held-out event.

The G4 adapter requests the event in each detection record so it can correlate the result to an ephemeral input ID. Unattributable matches fail the evaluation. See the [rsigma evaluation guide](https://rsigma.io/guide/evaluating-rules/#including-the-event-body).

## 3. Observe an approved release and recovery

Use a disposable, provisioned sandbox and an enrolled baseline. Apply the live environment above and the workbench's normal scan, B1 submission and review steps. The [demo guide](DEMO_SCRIPT.md) illustrates their sequence on simulated adapters. Release an approved candidate through C9 and copy its actual `manifest_sha256` into `ACTIVATION_DIGEST`. On macOS or Linux the following commands use shell variables.

```sh
python -m scripts.witness_live_release --activation "$ACTIVATION_DIGEST" --out live-activation.json
```

Now exercise the operator-approved restoration drill on that sandbox, preserving its state directory. For the enrolled first-release Cisco fixture the restore command is:

```sh
parser-repair restore --stream cisco-asa --pipeline logs-cisco_asa.log-default --reason outcome_alarm --operator "$OPERATOR_ID" --json
```

Use the returned restore manifest digest for `RESTORE_DIGEST`.

```sh
python -m scripts.witness_live_release --activation "$ACTIVATION_DIGEST" --restore "$RESTORE_DIGEST" --out live-restore.json
```

The witness reads CAS, the hash-linked RunRecord ledger and the enrolled sandbox pipeline. It checks the exact approval, held-out receipt, candidate digest, successful non-vacuous Sigma gate, live adapter flags and independent pipeline read-back. The restoration witness requires the immediately following release sequence to restore the enrolled baseline and a different parser digest. Save **both** timed observations. A check after restoration cannot recover the previous live pipeline bytes. These witnesses establish observed content and ledger consistency. Independent signing or external anchoring establishes protection against an administrator who can rewrite the entire state directory.

## 4. Supply the target-Mac resource trace

On the specified M5 Max, start the intended 27B configuration, Docker VM, workbench and full-size prompt workload. Record the model digest and warm/cold conditions. Obtain the actual model-server and Docker VM PIDs from Activity Monitor, and set `MODEL_PID` and `VM_PID` in the shell. In a separate terminal, run the following while the workload remains active. The command samples host totals and process RSS every five seconds for 30 minutes. The shell creates a new local evidence file.

```sh
set -C
export MODEL_PID VM_PID
python - <<'PY' > mac-resource-trace.jsonl
import json, os, platform, subprocess, time
from datetime import UTC, datetime
from parser_repair.core.platform_io import sample_host_memory

def emit(**fields):
    print(json.dumps(dict(utc=datetime.now(UTC).isoformat(), **fields)), flush=True)

if platform.system() != "Darwin":
    raise SystemExit("This witness requires macOS")
pids = [str(int(os.environ[k])) for k in ("MODEL_PID", "VM_PID")]
if len(set(pids)) != 2 or not all(int(p) > 0 for p in pids):
    raise SystemExit("Supply two distinct running workload PIDs")
cpu = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
emit(chip=cpu, macos=platform.mac_ver()[0], pids=pids)
start = time.monotonic()
for i in range(361):
    time.sleep(max(0, start + 5*i - time.monotonic()))
    sample = sample_host_memory()
    rss = [int(subprocess.check_output(["ps", "-p", p, "-o", "rss="], text=True)) * 1024 for p in pids]
    emit(elapsed_s=time.monotonic()-start, used=sample.used_bytes, total=sample.total_bytes,
         swap=sample.swap_used_bytes, model_rss=rss[0], docker_vm_rss=rss[1])
    if not 0 < sample.used_bytes <= sample.total_bytes or sample.swap_used_bytes is None:
        raise SystemExit("Incomplete host counters")
PY
```

Retain time-aligned model-server or workbench request timings to establish sustained load. Check all 361 observations, actual sample intervals, hardware identity and elapsed duration. Calculate the maximum host usage, minimum `total - used`, and maximum swap above the first sample. The targets are at most 41.7 GiB used, at least 2 GiB available, and zero swap growth. Process RSS is supplemental and shared pages can overlap. Capture Metal allocation/wired usage separately using an on-device instrument. A configured wired limit measures a limit only. For latency, use at least 30 real-sized C4 requests with their actual token counts, time to first token, inter-token latency, and p50/p95/max; distinguish cold from warm. A trace from another chip, a short prompt sweep, missing swap counters or an idle workload leaves the target acceptance open.

The physical backup recovery, separate-user and egress witnesses in the traceability matrix are separate deployment checks.
