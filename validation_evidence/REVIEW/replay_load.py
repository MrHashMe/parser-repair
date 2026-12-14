"""Exercise the nominal Elasticsearch batch count in Architecture Table 8.

Run from the repository with python -m REVIEW.replay_load after real lifecycle
case 01 or the real-engine tests. Uses only the existing eval-es simulation APIs.
Outputs one JSON document to stdout. This is a workload probe, not a repair job.
"""

import hashlib
import json
import platform
import time
from pathlib import Path

from parser_repair.adapters.es_docker import DockerESAdapter
from parser_repair.core.c5_linter import apply_patch_preserving_metadata
from parser_repair.core.es_access import ESReadClient
from scripts import live_stack
from scripts.fresh_line_check import fresh_lines


def measure() -> dict:
    corpus = Path("configs/corpus_v2/test")
    path = corpus / "case_01_asa_acl_ftd_prefix.json"
    case = json.loads(path.read_bytes())
    patch = json.loads((corpus / "reference_repairs" / path.name).read_bytes())
    candidate = apply_patch_preserving_metadata(case["base_pipeline_body"], patch["ops"])
    seed = "load-replay-dec12"
    values = fresh_lines("test", 924, seed)[case["slug"]]
    lines = values["old"][:744] + values["new"][744:]
    if len(set(lines)) != 924:
        raise RuntimeError("Expected 744 old and 180 new distinct lines")
    docs = [{"_source": {"message": line}} for line in lines]
    es = ESReadClient(DockerESAdapter(ca_cert_path=live_stack.CA))
    index = case["index_name"]
    mapping = es.get_index_mapping(index)
    if mapping.get("dynamic") != "strict" or es.count_index_docs(index) != 0:
        raise RuntimeError("Run case 01 in a fresh local evaluation stack first")
    samples = []
    start = time.perf_counter()
    for step in range(81):
        verbose = step == 0
        offset = max(0, step - 1) % 10 * 100
        batch = docs[offset : offset + 100]
        ingest = not verbose and (step - 1) % 20 >= 10
        then = time.perf_counter()
        if ingest:
            reply = es.simulate_index_mapping(index, candidate, batch)
        else:
            reply = es.simulate("eval-es", candidate, batch, verbose=verbose)
        ms = round((time.perf_counter() - then) * 1000, 3)
        if len(reply["docs"]) != len(batch) or any("error" in item for item in reply["docs"]):
            raise RuntimeError(f"Document simulation failed at batch {step}")
        if ingest and (
            reply["pipeline_errors"]
            or reply["mapping_errors"]
            or reply["undeclared_fields"]
            or reply["wrong_type_fields"]
        ):
            raise RuntimeError(f"Destination check failed at batch {step}")
        samples.append(
            {
                "type": "verbose" if verbose else ("mapping" if ingest else "pipeline"),
                "lines": len(batch),
                "ms": ms,
            }
        )
    elapsed = round(time.perf_counter() - start, 4)
    if es.count_index_docs(index) != 0:
        raise RuntimeError("Expected empty destination after simulated ingest")
    return {
        "case": case["slug"],
        "seed": seed,
        "os": platform.system(),
        "python": platform.python_version(),
        "old": 744,
        "new": 180,
        "sha256": hashlib.sha256(json.dumps(lines).encode()).hexdigest(),
        "mapping_sha256": hashlib.sha256(json.dumps(mapping, sort_keys=True).encode()).hexdigest(),
        "seconds": elapsed,
        "batches": samples,
    }


if __name__ == "__main__":
    print(json.dumps(measure(), indent=2))
