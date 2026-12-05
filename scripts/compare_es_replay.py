"""Compare fixture replay on read-only eval-es with the simulator. Emit only identifiers."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from parser_repair.adapters.es_mock import MockESAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core.control_plane import build_local_adapters
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.schemas import canonical_json_bytes
from parser_repair.errors import WorkbenchError


def _outcomes(response: dict[str, Any], expected: int) -> list[tuple[str, bytes]]:
    """Extract comparable ingest outcomes without engine-specific timestamps or error wording."""
    docs = response.get("docs")
    if not isinstance(docs, list) or len(docs) != expected or expected == 0:
        raise ValueError("Incomplete simulation response")
    result = []
    for item in docs:
        if item is None:
            result.append(("dropped", b""))
        elif isinstance(item, dict) and item.get("error") is not None:
            result.append(("error", b""))
        elif isinstance(item, dict) and isinstance(item.get("doc"), dict):
            source = item["doc"].get("_source")
            if not isinstance(source, dict):
                raise ValueError("Invalid simulation document")
            result.append(("parsed", canonical_json_bytes(source)))
        else:
            raise ValueError("Invalid simulation outcome")
    return result


def compare_case(case: dict[str, Any], simulator: ESReadClient, reference: ESReadClient) -> dict[str, Any]:
    """Compare real and simulated output for each old and held-out event."""
    mismatches = []
    count = 0
    for split in ("old_events", "heldout_lines"):
        events = case[split]
        docs = [{"_source": {"message": event["message"]}} for event in events]
        expected = len(events)
        left, right = (
            _outcomes(client.simulate("eval-es", case["base_pipeline_body"], docs), expected)
            for client in (simulator, reference)
        )
        count += expected
        for index, (sim, real) in enumerate(zip(left, right, strict=True)):
            if sim != real:
                mismatches.append({
                    "split": split, "event_id": events[index]["event_id"],
                    "simulator_status": sim[0], "reference_status": real[0],
                })
    return {"slug": case["slug"], "events": count, "mismatches": mismatches}


def main() -> int:
    """Require an explicit live configuration; use only inline simulation calls on eval-es."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="Optional JSON report path")
    args = parser.parse_args()
    cfg = WorkbenchConfig.from_env()
    if cfg.adapter_mode != "live":
        parser.error("Set WORKBENCH_ADAPTER_MODE=live and provision the eval-es read credential")
    adapter, _ = build_local_adapters(cfg)
    reference = ESReadClient(adapter)
    simulator = ESReadClient(MockESAdapter())
    if reference.meta.is_mock or not reference.health("eval-es"):
        parser.exit(2, "A healthy live eval-es instance is required.\n")
    paths = sorted((cfg.configs_dir / "fixtures").glob("benchmark_cases*/case_*.json"))
    if not paths:
        parser.exit(2, "No benchmark fixtures found.\n")
    try:
        rows = [compare_case(json.loads(p.read_bytes()), simulator, reference) for p in paths]
    except (KeyError, ValueError, WorkbenchError, OSError) as exc:
        parser.exit(2, f"Differential replay incomplete ({type(exc).__name__}).\n")
    payload = {"ok": not any(row["mismatches"] for row in rows), "reference_is_mock": False,
               "cases": len(rows), "events": sum(row["events"] for row in rows), "results": rows}
    raw = json.dumps(payload, indent=2) + "\n"
    if args.out:
        args.out.write_text(raw, encoding="utf-8")
    else:
        sys.stdout.write(raw)
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
