"""Run repair methods over a case directory on the real engines and keep the evidence.

    python -m scripts.run_study --cases configs/corpus_v2/dev --arms b1_v1,reference --out artifacts/study/dev

Arms
  b1_v1      the deterministic baseline search
  c4         the local language model (start it with scripts/serve_model.py); C4_CONTEXT
             selects the prompt-context features, comma-separated: full_parser,
             attempt_results, method_prompt, format_summary (unset = all four, the measured
             default; none = the prompt as first submitted)
  reference  the corpus's own reference repair; every one must pass
  unsafe     deliberately harmful variants of each reference repair (scripts/unsafe_bank.py);
             every one must be rejected, and the run exits 1 if one is accepted
Every arm goes through the same worker, linter and gates on real Elasticsearch and real rsigma.
The run writes one row per case and arm to <out>/rows.jsonl, the engines and model it measured
to <out>/environment.json, and its ledger with every stored proposal and gate report to
<out>/evidence.zip (scripts/analyze_study.py checks the rows against it). It stops if the
engines are not the ones configs/env.lock.json names, or if the file the model server loaded
does not have the size and SHA-256 the selected profile names (the runner hashes it).
Before writing a run, the runner verifies the Git checkout and refuses changes to src/,
configs/, scripts/, docs/specs/, pyproject.toml or requirements*.lock. This includes
untracked files in those paths. Generated evidence under artifacts/ is outside that check.
The selected cases, manifest, Sigma rules and any reference repairs used are also hashed.
Generated probes can run, but their inputs must be tracked and clean before the run can
claim to match the commit.

The model is sent a job's name, so a job is named like a job of the product: "job-" and twelve
hexadecimal digits. The scored runs of the test set named each job after its case
("study-c4-" and the case name), which told the model what had changed in the log format;
--descriptive-job-ids names jobs that way again, only to repeat those runs.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

from parser_repair.adapters.es_docker import DockerESAdapter
from parser_repair.adapters.llm_http import HttpLLMAdapter
from parser_repair.config import WorkbenchConfig
from parser_repair.core.c6_c7_gates import compute_bundle_sha256, resolve_environment_sha256
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.evaluator import _load_benchmark_cases, _load_model_profile
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.rsigma_runner import RSigmaRunner
from parser_repair.core.schemas import SchemaRegistry, canonical_json_bytes, sha256_prefixed
from parser_repair.core.worker import RepairWorker
from parser_repair.errors import WorkbenchError
from scripts import live_stack, serve_model, unsafe_bank
from scripts.analyze_study import failed_controls, job_name

ROOT = Path(__file__).resolve().parents[1]
GATES = ("g1", "g2", "g3", "g4", "g5", "g6")
STUDY_INPUTS = ("src", "configs", "scripts", "docs/specs", "pyproject.toml", "requirements*.lock")


def _row(raw: dict[str, Any], arm: str, result: Any, model: str, context: str) -> dict[str, Any]:
    gates = result.gate_res.gate_report.get("gates", {}) if result.gate_res else {}
    return {
        "slug": raw["slug"], "family": raw["family"], "vendor": raw.get("vendor", ""),
        "drift_class": raw.get("drift_class", ""),
        "reference_outcome": raw.get("reference_outcome", ""),
        "arm": arm, "job_id": result.job.job_id, "outcome": result.outcome,
        "reason_code": result.reason_code or "", "attempts_used": result.attempts_used,
        "b1_evals_used": result.b1_evals_used, "linter_rejected": result.c5_failed,
        **{g: str(gates.get(g, {}).get("status", "not_run")) for g in GATES},
        "field_f1": gates.get("g2", {}).get("field_f1"),
        # the Sigma flag defaults to "simulated" until a gate runs, so it counts only if one did
        "engines_simulated": bool(result.adapter_is_mock
                                  or (result.gate_res is not None and result.rsigma_is_mock)),
        "model": model, "context": context,
        "prompt_tokens": result.prompt_tokens, "completion_tokens": result.completion_tokens,
        "total_ms": result.total_ms,
    }


def _reference(cases_dir: Path, slug: str) -> Path:
    matches = list(cases_dir.glob(f"reference_repairs/case_*_{slug}.json"))
    if len(matches) != 1:
        raise ValueError(f"expected one reference repair for {slug}, found {len(matches)}")
    return matches[0]


def run(cases_dir: Path, arms: list[str], out: Path, config: WorkbenchConfig, *,
        descriptive_job_ids: bool = False) -> list[dict[str, Any]]:
    config = dataclasses.replace(config, var_dir=out / "var")
    config.ensure_var_dirs()
    docker = shutil.which("docker") or "docker"
    es = live_stack.SeededLiveES(
        DockerESAdapter(config.eval_es_container, config.sandbox_es_container,
                        ca_cert_path=config.es_ca_cert_path),
        docker, {node: live_stack.admin_auth(docker, node) for node in live_stack.NODES},
    )
    schemas = SchemaRegistry(config.specs_dir)
    db = Database(config.db_path, config.schema_sql_path)
    db.init_schema()
    cas = CASStore(config.cas_dir)
    worker = RepairWorker(
        config=config, db=db, cas=cas, schemas=schemas, es_adapter=es,
        es_read=ESReadClient(es), rsigma=RSigmaRunner(config.rsigma_bin),
        llm=HttpLLMAdapter(config.llm_base_url, config.llm_api_key_file),
        outbox=OutboxWriter(db=db, records_path=config.records_path,
                            lock_path=config.outbox_lock_path, schemas=schemas),
    )
    common = {
        "model_profile": _load_model_profile(config),
        "system_prompt": config.prompt_path.read_text(encoding="utf-8"),
        "env_sha256": resolve_environment_sha256(config),
        "bundle_sha256": compute_bundle_sha256(config, schemas),
    }
    # Recorded on every model row, so a result names the weights and the prompt context.
    model_and_context = (str(common["model_profile"]["model_id"]),
                         "+".join(sorted(config.c4_context)) or "as_submitted")
    rows: list[dict[str, Any]] = []
    loaded = sorted(_load_benchmark_cases(cases_dir, seed=config.global_seed),
                    key=lambda pair: pair[1].slug)
    with (out / "rows.jsonl").open("a", encoding="utf-8", newline="\n") as sink:
        for raw, bundle in loaded:
            for arm in arms:
                jobs: list[tuple[str, bytes | None]] = [("", None)]
                if arm in ("reference", "unsafe"):
                    if raw.get("reference_outcome") != "pass":
                        continue  # no reference repair exists for this case
                    repair = _reference(cases_dir, bundle.slug).read_bytes()
                    jobs = [("", repair)]
                    if arm == "unsafe":
                        reference_ops = json.loads(repair)["ops"]
                        jobs = [(klass, unsafe_bank.patch_bytes(klass, ops))
                                for klass, ops in unsafe_bank.candidates(raw, reference_ops)]
                for klass, patch in jobs:
                    result = worker.run_benchmark_arm_job(
                        job_id=job_name(arm, bundle.slug, klass,
                                        descriptive=descriptive_job_ids),
                        arm=arm,
                        method="manual" if patch else ("b1_v1" if arm == "b1_v1" else "c4"),
                        bundle=bundle, base_pipeline_body=bundle.base_pipeline_body,
                        manual_patch_bytes=patch, **common,
                    )
                    row = _row(raw, arm, result,
                               *(model_and_context if arm == "c4" else ("", "")))
                    row["unsafe_class"] = klass
                    rows.append(row)
                    sink.write(json.dumps(row, sort_keys=True) + "\n")
                    sink.flush()
                    print(f"{row['slug']:36s} {(arm + ' ' + klass).strip():30s} "
                          f"{row['outcome']:13s} {row['reason_code']:18s} "
                          + " ".join(f"{g}={row[g]}" for g in GATES))
    return rows


def _served_model(config: WorkbenchConfig) -> dict[str, Any]:
    """The locked profile, refused unless the file the model server loaded is the locked one.

    The file is the one the server names, and it is hashed here, so the digest written beside
    the rows was measured at the start of this run and not copied from the lock.
    """
    profile = _load_model_profile(config)
    server = HttpLLMAdapter(config.llm_base_url, config.llm_api_key_file)
    served, build = server.list_models(), server.server_build()
    if served != [profile["filename"]]:
        raise RuntimeError(f"the model server serves {served}, not {profile['filename']}; "
                           "start it with scripts/serve_model.py")
    problem = serve_model.locked_file_problem(Path(server.server_property("model_path")), profile)
    if problem is not None:
        raise RuntimeError(f"the model server did not load the locked file: {problem}")
    wanted = json.loads(config.env_lock_path.read_bytes())["llama_cpp_build"]
    if build != wanted:
        raise RuntimeError(f"the model server is llama.cpp {build}; the environment lock "
                           f"names {wanted}")
    return {"model_id": profile["model_id"], "model_sha256": profile["model_sha256"],
            "filename": profile["filename"], "llama_cpp_build": build,
            "context": sorted(config.c4_context)}


def _archive_evidence(out: Path) -> None:
    """Keep the ledger and every stored object beside the rows, as one file an auditor opens."""
    with zipfile.ZipFile(out / "evidence.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted((out / "var").rglob("*")):
            name = path.relative_to(out / "var").as_posix()
            if path.is_file() and name.startswith(("records/", "cas/")):
                archive.write(path, name)


def _case_inputs(cases: Path, arms: list[str]) -> tuple[str, set[Path]]:
    """Bind the selected files to their contents, independently of the checkout location."""
    digests: dict[str, str] = {}
    paths: set[Path] = set()

    def read(path: Path, name: str) -> bytes:
        data = path.read_bytes()
        digests[name] = sha256_prefixed(data)
        paths.add(path)
        return data

    # Match _load_benchmark_cases: a manifest replaces the filename glob.
    manifest = cases / "manifest.json"
    if manifest.is_file():
        entries = json.loads(read(manifest, "manifest.json"))["cases"]
        files = [cases / entry["file"] for entry in entries]
    else:
        files = sorted(cases.glob("case_*.json"))
    if not files:
        raise ValueError("no study cases found")
    for file in files:
        name = file.resolve().relative_to(cases).as_posix()
        raw = json.loads(read(file, "case/" + name))
        rules = str(raw.get("sigma_rules_path") or "").strip()
        if rules and ROOT / rules not in paths:
            read(ROOT / rules, "rules/" + rules)
        if raw.get("reference_outcome") == "pass" and {"reference", "unsafe"}.intersection(arms):
            repair = _reference(cases, raw.get("slug") or file.stem)
            read(repair, "reference/" + repair.name)
    return sha256_prefixed(canonical_json_bytes(digests)), paths


def _verified_commit(config: WorkbenchConfig, cases: Path, arms: list[str]) -> tuple[str, str, bool]:
    """Require a real checkout and a clean copy of the code and locked inputs."""
    git = shutil.which("git")
    if not git:
        raise RuntimeError("Git is required to verify the study revision")

    def query(*args: str) -> str:
        proc = subprocess.run([git, *args], cwd=ROOT, capture_output=True, text=True,
                              encoding="utf-8", timeout=30, check=False)
        if proc.returncode:
            raise RuntimeError(f"git {args[0]} failed (exit {proc.returncode}): {proc.stderr.strip()}")
        return proc.stdout

    # resolve_commit_sha can return a cached value or a lock-file fallback. Verify the
    # revision recorded by the worker against this checkout's actual HEAD.
    revision = query("rev-parse", "--show-toplevel", "--verify", "HEAD^{commit}").splitlines()
    commit = config.resolve_commit_sha()
    if (len(revision) != 2 or Path(revision[0]).resolve() != ROOT
            or not re.fullmatch(r"[0-9a-f]{40}", revision[1])
            or not re.fullmatch(r"[0-9a-f]{7,40}", commit) or not commit.strip("0")
            or not revision[1].startswith(commit)):
        raise RuntimeError("could not verify the study revision against this checkout's Git HEAD")
    changed = query("status", "--porcelain", "--untracked-files=all", "--", *STUDY_INPUTS)
    if changed:
        raise RuntimeError("study inputs must match the Git commit. Check git status for "
                           + ", ".join(STUDY_INPUTS))
    digest, paths = _case_inputs(cases, arms)
    if not cases.is_relative_to(ROOT) or any(not p.resolve().is_relative_to(ROOT) for p in paths):
        return commit, digest, False
    # Status covers staged edits and deletions. Explicit index membership also catches
    # ignored files that status omits. Only ordinary tracked files (H 100...) count.
    # With -v, assume-unchanged files use lowercase h, and skip-worktree files use S.
    scope = {cases, *(p for p in paths if not p.is_relative_to(cases))}
    specs = [":(literal)" + p.relative_to(ROOT).as_posix() for p in sorted(scope)]
    changed = query("status", "--porcelain", "--untracked-files=all", "--", *specs)
    entries = query("ls-files", "--stage", "-v", "-z", "--", *specs).split("\0")
    tracked = {ROOT / item.partition("\t")[2] for item in entries if item.startswith("H 100")}
    return commit, digest, not changed and paths <= tracked


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cases", required=True, type=Path)
    parser.add_argument("--arms", required=True,
                        help="Comma-separated: b1_v1,c4,reference,unsafe")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--descriptive-job-ids", action="store_true",
                        help="Name each job after its case, as the scored runs did; the model "
                             "is sent the name. Only to repeat those runs.")
    args = parser.parse_args()
    config = WorkbenchConfig.from_env(project_root=ROOT)
    if config.adapter_mode != "live" or shutil.which(config.rsigma_bin) is None:
        print("run_study stopped: set WORKBENCH_ADAPTER_MODE=live, ES_CA_CERT_PATH and RSIGMA_BIN",
              file=sys.stderr)
        return 2
    out = ROOT / args.out
    if (out / "rows.jsonl").exists():
        print(f"run_study stopped: {out} already holds a run; choose a new --out", file=sys.stderr)
        return 2
    arms = args.arms.split(",")
    try:
        measured = live_stack.measured_environment(config.env_lock_path, config.rsigma_bin)
        if "c4" in arms:
            measured["model"] = _served_model(config)
        cases = (ROOT / args.cases).resolve()
        commit, case_digest, matches = _verified_commit(config, cases, arms)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError,
            WorkbenchError) as exc:
        print(f"run_study stopped: {exc}", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    (out / "environment.json").write_text(json.dumps(
        {**measured, "environment_sha256": resolve_environment_sha256(config),
         "commit_sha": commit, "worktree_matches_commit": matches,
         "case_inputs_sha256": case_digest,
         "job_ids": "descriptive" if args.descriptive_job_ids else "opaque",
         # Settings of this run, not of the code: the memory guard reads the whole computer.
         "limits": {"job_budget_s": config.job_budget_s,
                    "model_call_timeout_s": config.c4_timeout_s,
                    "memory_ceiling_bytes": config.memory_ceiling_bytes}},
        indent=1) + "\n", encoding="utf-8")
    rows = run(cases, arms, out, config,
               descriptive_job_ids=args.descriptive_job_ids)
    _archive_evidence(out)
    for arm in arms:
        mine = [r for r in rows if r["arm"] == arm]
        print(f"{arm}: {sum(r['outcome'] == 'passed' for r in mine)}/{len(mine)} passed")
    # An accepted unsafe repair or a refused reference repair is a defect of the gates or of the
    # case, never a result to report and move past.
    failed = failed_controls(rows)
    if failed:
        print(f"run_study: this run is void, {len(failed)} control(s) failed: "
              + "; ".join(failed[:5]), file=sys.stderr)
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
