"""Cut a parser release on the real engines where a crash does most harm, then recover it.

    python -m scripts.real_crash_drill --out artifacts/handin_checks/real_crash_drill.txt

The release of an approved repair runs as `parser-repair activate` in a child process. In that
process only, the name through which core/c9_release.py writes the parser to sandbox-es
(write_pipeline_c9_only) is wrapped: the real write runs and sandbox-es acknowledges it, then
the process ends at once with os._exit, as a hard kill would end it. No exception handler,
`finally` block or lock release of the product runs, and no product file is changed. At that
point the activation is claimed in the database without an outcome, the new parser is
installed, and nothing has read it back or replayed the old lines on it.

Then every command runs in a fresh process, as an operator would type it:

   status, submit        is new work refused before anything has looked at the release?
   startup-recover       the start-up check, which the API also runs when it starts: it
                         verifies the ledger and the stored objects, settles the interrupted
                         activation by what sandbox-es holds, and reconciles
   status, submit, ack   is new work refused now, and is an acknowledgement alone enough?
   restore               with the --reason that matches the open alarm (README.md, "What you see")
   reconcile, ack        the node matches the record; the refusal is lifted
   status, submit        is new work accepted again?

Before the cut, right after it, after the start-up check and at the end, the script reads
through the product's own code: the parser on sandbox-es (its digest, computed as the product
computes it), the job and the stream's activation rows, the ledger's hash-chain check
(OutboxWriter.recover_and_verify) with the records added since the last reading, and `status`.

The case is seeded as scripts/live_lifecycle.py seeds it. The repair comes from the baseline
(b1_v1) or from the case's reference repair (--method manual): no model server is used. The
script gives the approval itself, under the name passed as --approver: a rehearsal of the path,
not a person's decision. The database and stores are in a new temporary folder outside the
repository, removed at the end. sandbox-es is left with the case's deployed parser, as a walk
of scripts/live_lifecycle.py leaves it. The record names no path of this computer and no
credential. Exit code 0 when recovery worked, 1 when it did not or the drill stopped.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from parser_repair.adapters.es_docker import DockerESAdapter
from parser_repair.cli.main import main as cli_main
from parser_repair.config import WorkbenchConfig
from parser_repair.core import c9_release
from parser_repair.core.cas import CASStore
from parser_repair.core.db import Database
from parser_repair.core.es_access import ESReadClient
from parser_repair.core.outbox import OutboxWriter
from parser_repair.core.platform_io import acquire_lock_within, make_writable_for_cleanup
from parser_repair.core.schemas import (
    SchemaRegistry,
    canonical_json_bytes,
    sha256_prefixed,
    strip_es_pipeline_timestamps,
)
from parser_repair.errors import WorkbenchError
from scripts import live_stack

ROOT = Path(__file__).resolve().parents[1]
CASE = Path("configs/corpus_v2/test/case_01_asa_acl_ftd_prefix.json")  # the walk of README.md
CUT_EXIT_CODE = 86  # how the child ends when it was cut where intended, and only then
CHILD = ("import sys\n"
         "from scripts.real_crash_drill import cut_release\n"
         "raise SystemExit(cut_release(*sys.argv[1:]))\n")
# README.md, "What you see": restore with the reason of the open alarm, then ack
RESTORE_REASONS = ("outcome_alarm", "unapproved_write", "approval_revoked")
DEPLOYED, REPAIR = "the deployed parser", "the repair"


def cut_release(var_dir: str, job_id: str, pipeline: str) -> int:
    """`parser-repair activate`, ended right after sandbox-es acknowledged the release's write.

    Runs in the child process only. The product's files are untouched: the name the release
    calls is wrapped in this process, the real write runs, and the process ends without
    running anything else (no handler, no `finally`, no lock release).
    """
    names = vars(c9_release)  # the module's globals: the name the release looks up when it runs
    write = names["write_pipeline_c9_only"]

    def write_then_end(*args: Any, **kwargs: Any) -> Any:
        answer = write(*args, **kwargs)
        print(json.dumps({"cut_after_write_of": args[1], "sandbox_es_answer": answer},
                         sort_keys=True), file=sys.stderr, flush=True)
        os._exit(CUT_EXIT_CODE)

    names["write_pipeline_c9_only"] = write_then_end
    return cli_main(["--json", "--var-dir", var_dir, "activate", "--job", job_id,
                     "--pipeline", pipeline])


class Stopped(RuntimeError):
    """The drill could not go on as planned; the record says where and why."""


def _write(path: Path, value: Any, *, lines: bool = False) -> str:
    text = ("\n".join(json.dumps(v) for v in value) + "\n") if lines else json.dumps(value)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path.as_posix()


def _last_json(text: str) -> dict[str, Any]:
    """The last line of `text` that is a JSON object (a command's answer or refusal), or {}."""
    for line in reversed(text.splitlines()):
        if line.startswith("{"):
            try:
                value = json.loads(line)
            except ValueError:
                continue
            return value if isinstance(value, dict) else {}
    return {}


def _alarm(record: dict[str, Any]) -> str:
    return f"{record.get('reason_code')} ({record.get('raised_by')})"


def _brief(answer: dict[str, Any]) -> dict[str, Any]:
    """An answer without its nested objects; open alarms as 'seq reason_code (raised_by)'."""
    shown: dict[str, Any] = {}
    for key, value in answer.items():
        if key == "open_alarms" and isinstance(value, list):
            shown[key] = [f"{a.get('seq')} {_alarm(a)}" for a in value if isinstance(a, dict)]
        elif not isinstance(value, dict) and not (
                isinstance(value, list) and any(isinstance(v, dict) for v in value)):
            shown[key] = value
    return shown


def _probe(result: dict[str, Any]) -> str:
    """'accepted (<state>)' or 'refused (<reason_code>)' for the answer of a command."""
    if result["exit"] == 0:
        return f"accepted ({result['answer'].get('state', 'answered')})"
    return f"refused ({result['refusal'].get('reason_code', 'exit ' + str(result['exit']))})"


def _activation(row: dict[str, Any], name: Callable[[str], str]) -> str:
    ok = "NULL" if row["ok"] is None else str(row["ok"])
    reason = f" {row['reason_code']}" if row["reason_code"] else ""
    return f"{row['seq']} {row['action']} ok={ok}{reason} {name(row['parser_sha256'])}"


def _shown(args: tuple[str, ...] | list[str]) -> str:
    return " ".join(json.dumps(a) if " " in a else a for a in args)


def _in_repository(path: Path) -> str:
    full = ROOT / path
    return (full.relative_to(ROOT).as_posix() if full.is_relative_to(ROOT)
            else "<a file outside the repository>")


def _hide_paths(text: str, tmp: Path) -> str:
    for folder, label in ((tmp, "<temporary folder>"), (ROOT, "<repository>")):
        for form in {str(folder), folder.as_posix(), str(folder.resolve()),
                     folder.resolve().as_posix()}:
            text = text.replace(json.dumps(form)[1:-1], label).replace(form, label)
    return text


def _local_path_in(text: str) -> bool:
    home = Path.home()
    return (str(home) in text or home.as_posix() in text
            or re.search(r"\b[A-Za-z]:[\\/]", text) is not None)


def _line_of(source: list[str], needle: str, after: int = 0) -> int:
    for number, text in enumerate(source[after:], start=after + 1):
        if needle in text:
            return number
    raise Stopped(f"core/c9_release.py no longer contains {needle!r}")


def cut_point() -> str:
    """Where the child is cut, with the line numbers of the code it runs."""
    source = Path(c9_release.__file__).read_text(encoding="utf-8").splitlines()
    act = _line_of(source, "def activate_job(")
    helper = _line_of(source, "def _push_and_verify_readback(")
    return (
        f"in activate_job (src/parser_repair/core/c9_release.py, line {act}), after the "
        f"activation was claimed (_claim_activation_slot, line "
        f"{_line_of(source, '_claim_activation_slot(', act)}: activation row with ok NULL and "
        f"ledger record activation_claimed, both committed and written), inside "
        f"_push_and_verify_readback (called at line "
        f"{_line_of(source, '_push_and_verify_readback(', act)}): right after "
        f"write_pipeline_c9_only (line {_line_of(source, 'write_pipeline_c9_only(', helper)}) "
        f"returned sandbox-es's acknowledgement, before the read-back (line "
        f"{_line_of(source, 'es_read.get_pipeline(', helper)}), the commit of the outcome "
        f"(_commit_activation_success_in_tx, line "
        f"{_line_of(source, '_commit_activation_success_in_tx(', act)}) and the check after "
        f"release (_finalize_activation_success, line "
        f"{_line_of(source, '_finalize_activation_success(', act)})")


class Drill:
    """One drill: its temporary var directory, the product objects that read it, its record."""

    def __init__(self, case: Path, method: str, approver: str, tmp: Path) -> None:
        self.case_path, self.method, self.approver, self.tmp = case, method, approver, tmp
        self.case: dict[str, Any] = json.loads((ROOT / case).read_bytes())
        self.stream, self.pipeline = self.case["stream"], self.case["base_pipeline"]
        self.reference = case.parent / "reference_repairs" / case.name  # for --method manual
        self.var = tmp / "var"
        self.env = {**os.environ, "WORKBENCH_STREAM_REGISTRY": str(tmp / "stream_registry.json")}
        self.env.pop("WORKBENCH_API_URL", None)  # every command runs here, none through an API
        self.config = WorkbenchConfig.from_env(project_root=ROOT, var_dir=self.var)
        self.db = Database(self.config.db_path, self.config.schema_sql_path)
        self.outbox = OutboxWriter(db=self.db, records_path=self.config.records_path,
                                   lock_path=self.config.outbox_lock_path,
                                   schemas=SchemaRegistry(self.config.specs_dir))
        self.cas = CASStore(self.config.cas_dir)
        self.es_read = ESReadClient(DockerESAdapter(
            self.config.eval_es_container, self.config.sandbox_es_container,
            ca_cert_path=self.config.es_ca_cert_path,
            allow_insecure_tls=self.config.es_allow_insecure_tls))
        self.names = {str(self.case["base_sha256"]): DEPLOYED}
        self.lines: list[str] = []
        self.outcome: dict[str, Any] = {}
        self.case_id = self.job_id = ""
        self.records_seen = 0

    # -- output -------------------------------------------------------------------------------

    def say(self, *lines: str) -> None:
        """Print and keep lines of the record, with no path of this computer in them."""
        for line in lines:
            shown = _hide_paths(line, self.tmp)
            self.lines.append(shown)
            print(shown, flush=True)

    def name(self, digest: str | None) -> str:
        return self.names.get(digest or "", "another parser")

    # -- reading the product's state, without changing it ------------------------------------

    def run_cli(self, *args: str) -> dict[str, Any]:
        """One `parser-repair` command in a fresh process."""
        done = subprocess.run(
            [sys.executable, "-m", "parser_repair.cli.main", "--json", "--var-dir",
             self.var.as_posix(), *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=self.env,
            cwd=ROOT, check=False, timeout=900)
        return {"exit": done.returncode, "answer": _last_json(done.stdout),
                "refusal": _last_json(done.stderr)}

    def cli(self, title: str, *args: str, expect: int | None = 0) -> dict[str, Any]:
        """Run one command as an operator types it and record its answer."""
        result = self.run_cli(*args)
        answer = result["answer"]
        self.say(f"\n== {title}",
                 f"   $ parser-repair --json --var-dir {self.var.as_posix()} {_shown(args)}",
                 f"   exit {result['exit']}  "
                 + (json.dumps(_brief(answer), sort_keys=True) if answer else "no answer"))
        if result["refusal"]:
            self.say(f"   refused: {json.dumps(_brief(result['refusal']), sort_keys=True)}")
        if expect is not None and result["exit"] != expect:
            raise Stopped(f"'{title}' ended with exit code {result['exit']}, not {expect}")
        return result

    def live_parser(self) -> str:
        """The digest of the parser on sandbox-es, computed as the product computes it."""
        body = self.es_read.get_pipeline("sandbox-es", self.pipeline)
        return sha256_prefixed(canonical_json_bytes(strip_es_pipeline_timestamps(body)))

    def observe(self, label: str) -> dict[str, Any]:
        """sandbox-es, the job, its activations, the ledger and `status`, read as they are."""
        self.say(f"\n-- observation: {label}")
        live = self.live_parser()
        self.say(f"   sandbox-es, parser {self.pipeline}: {live} ({self.name(live)})")
        job = self.db.get_job(self.job_id)
        if job is None:
            raise Stopped(f"job {self.job_id} is not in the database")
        approval = self.db.get_approval_for_job(self.job_id)
        revoked = approval is not None and self.db.is_approval_revoked(
            str(approval["approval_sha256"]))
        in_force = "none" if approval is None else "revoked" if revoked else "in force"
        self.say(f"   job {self.job_id} (Database.get_job): state {job.state}, reason_code "
                 f"{job.reason_code}, approval {in_force}")
        with self.db.read_conn() as conn:
            rows = [dict(r) for r in conn.execute(
                "SELECT seq, action, ok, reason_code, job_id, parser_sha256 FROM activations "
                "WHERE stream = ? ORDER BY seq", (self.stream,)).fetchall()]
            unwritten = int(conn.execute(
                "SELECT COUNT(*) FROM record_outbox WHERE flushed_at IS NULL").fetchone()[0])
        self.say(f"   activation rows of stream {self.stream} (seq action ok reason_code parser;"
                 " ok NULL = claimed, no outcome):")
        for row in rows:
            job_of = f"   job {row['job_id']}" if row["job_id"] else ""
            self.say(f"     {_activation(row, self.name)}{job_of}")
        check = self.outbox.recover_and_verify()
        records = self.outbox.iter_records()
        added, self.records_seen = records[self.records_seen:], len(records)
        self.say(f"   ledger check (OutboxWriter.recover_and_verify): ok {check.ok}, "
                 f"{len(records)} records, chain head {check.head_seq}; before the check "
                 f"{unwritten} records were not yet in run_records.jsonl; torn bytes cut "
                 f"{check.truncated_bytes}; errors {check.errors or 'none'}")
        if added:
            self.say("   ledger records since the previous reading (seq step outcome reason_code "
                     "raised_by):")
            for rec in added:
                self.say(f"     {rec['seq']} {rec['step']} {rec['outcome']} {rec['reason_code']} "
                         f"{rec.get('raised_by')}")
        status = self.run_cli("status")
        state = status["answer"]
        alarms = [_alarm(a) for a in state.get("open_alarms", []) if isinstance(a, dict)]
        self.say(f"   status (parser-repair status, exit {status['exit']}): refuse_run "
                 f"{state.get('refuse_run')}, open alarms {alarms or 'none'}, queue depth "
                 f"{state.get('queue_depth')}")
        release = [r for r in rows if r["job_id"] == self.job_id and r["action"] == "activate"]
        return {
            "sandbox": self.name(live), "job": job.state, "approval": in_force,
            "release_activation": _activation(release[-1], self.name) if release else "none",
            "activations": [_activation(r, self.name) for r in rows],
            "in_flight": sum(1 for r in rows if r["ok"] is None),
            "ledger_ok": check.ok, "records": len(records),
            "refuse_run": state.get("refuse_run"), "open_alarms": alarms,
        }

    # -- the drill ----------------------------------------------------------------------------

    def run(self) -> None:
        docker = shutil.which("docker") or "docker"
        auth = {node: live_stack.admin_auth(docker, node) for node in live_stack.NODES}
        try:
            self.prepare(docker, auth)
            self.outcome["before"] = self.observe("before the release")
            if self.outcome["before"]["sandbox"] != DEPLOYED:
                raise Stopped("sandbox-es does not hold the deployed parser before the release")
            self.outcome["cut"] = self.cut()
            self.recover()
        finally:
            self.outcome["node_left_by"] = self.leave_node(docker, auth["sandbox-es"])

    def prepare(self, docker: str, auth: dict[str, str]) -> None:
        """Seed, approve the deployed parser, open a case, repair it, approve the repair."""
        s, p, case = self.stream, self.pipeline, self.case
        inputs = self.tmp / "inputs"
        inputs.mkdir(parents=True)
        _write(self.tmp / "stream_registry.json",
               {p: {"stream": s, "baseline_sha256": case["base_sha256"]}})
        self.say(f"== seed: the operator installs {p} on both nodes and its destination on "
                 "eval-es (scripts/live_stack.py, as scripts/live_lifecycle.py does)")
        live_stack.seed_case(docker, auth, case)
        base = self.cli(
            "approve-baseline", "approve-baseline", "--stream", s, "--pipeline-file",
            _write(inputs / "deployed_parser.json", case["base_pipeline_body"]),
            "--package-version", "resubmission", "--git-commit",
            self.config.resolve_commit_sha(), "--approver", self.approver)["answer"]
        if base.get("parser_sha256") != case["base_sha256"]:
            raise Stopped("the approved baseline is not the case's deployed parser")
        new_lines = [*case["shown_failing"], *case["heldout_lines"], *case["shown_passing"]]
        scan = self.cli(
            "scan", "scan", "--stream", s, "--pipeline", p,
            "--events", _write(inputs / "events.jsonl", new_lines, lines=True),
            "--oracle", _write(inputs / "oracle.json", case["oracle"]),
            "--old-events", _write(inputs / "old_events.jsonl", case["old_events"], lines=True),
            "--index-mapping", _write(inputs / "index_mapping.json", case["index_mapping"]),
            "--sigma-rules", case["sigma_rules_path"])["answer"]
        if not scan.get("case_ids"):
            raise Stopped("the scan opened no case")
        self.case_id = scan["case_ids"][0]
        submit = ["submit", "--case", self.case_id, "--stream", s, "--method", self.method,
                  "--run"]
        if self.method == "manual":
            submit += ["--manual", self.reference.as_posix()]
        job = self.cli(f"submit ({self.method})", *submit)["answer"]
        if job.get("state") != "awaiting_review":
            raise Stopped(f"the job ended {job.get('state')}; nothing to approve")
        self.job_id, receipt = str(job["job_id"]), str(job["latest_receipt_sha256"])
        self.names[str(self.cas.get_json(receipt)["candidate_sha256"])] = REPAIR
        self.cli("approve", "approve", "--job", self.job_id, "--receipt", receipt,
                 "--approver", self.approver)

    def cut(self) -> dict[str, Any]:
        """Run the release in a child process that ends right after the write to sandbox-es."""
        args = [self.var.as_posix(), self.job_id, self.pipeline]
        self.say("\n== activate, in a child process cut right after the write to sandbox-es",
                 f"   $ python -c <cut_release of scripts/real_crash_drill.py> {_shown(args)}",
                 f"     which runs: parser-repair --json --var-dir {args[0]} activate --job "
                 f"{self.job_id} --pipeline {self.pipeline}")
        started = time.monotonic()
        done = subprocess.run(
            [sys.executable, "-c", CHILD, *args], capture_output=True, text=True,
            encoding="utf-8", errors="replace", env=self.env, cwd=ROOT, check=False, timeout=900)
        answer, last = _last_json(done.stdout), _last_json(done.stderr)
        self.say(f"   exit {done.returncode} after {time.monotonic() - started:.1f} s; answer of "
                 "the command: " + (json.dumps(_brief(answer), sort_keys=True) if answer
                                    else "none (it never answered)"),
                 f"   last line the child wrote: {json.dumps(last, sort_keys=True)}")
        if done.returncode != CUT_EXIT_CODE or "cut_after_write_of" not in last:
            raise Stopped("the child was not cut where intended: the release ended before its "
                          "write to sandbox-es")
        lock = self.config.activation_lock_path
        started = time.monotonic()
        try:
            with acquire_lock_within(lock, timeout_s=10.0):
                freed = f"free {time.monotonic() - started:.2f} s after the child's exit"
        except WorkbenchError:
            freed = "STILL HELD 10 s after the child's exit"
        self.say(f"   release lock {lock.relative_to(self.var).as_posix()}, held by the child "
                 f"at the cut: {freed}")
        return {"exit": done.returncode, "answered": bool(answer),
                "sandbox_es_answer": last.get("sandbox_es_answer"), "lock": freed.split(" ")[0]}

    def new_work(self, when: str) -> dict[str, Any]:
        """Submit new work (queued, not run): is it accepted or refused, and why?

        The schema keeps one queued, running, awaiting-review or approved workflow job per case
        and proposer (docs/specs/schema.sql, one_active_workflow_job). The probe therefore takes
        a proposer that has no such job of the case now, so that rule cannot be what refuses it.
        """
        with self.db.read_conn() as conn:
            busy = {str(row[0]) for row in conn.execute(
                "SELECT method FROM jobs WHERE case_id = ? AND mode = 'workflow' AND state IN "
                "('queued', 'running', 'awaiting_review', 'approved')", (self.case_id,))}
        other = "manual" if self.method == "b1_v1" else "b1_v1"
        method = next((m for m in (other, self.method) if m not in busy), None)
        if method is None:
            self.say(f"\n== submit (new work), {when}: not tried, both proposers have an active "
                     "job of the case")
            return {"submit": "not tried", "submit_method": None}
        args = ["submit", "--case", self.case_id, "--stream", self.stream, "--method", method]
        if method == "manual":
            args += ["--manual", self.reference.as_posix()]
        result = self.cli(f"submit (new work: proposer {method}, queued, not run), {when}",
                          *args, expect=None)
        return {"submit": _probe(result), "submit_method": method}

    def recover(self) -> None:
        """The product's recovery path, each command in a fresh process."""
        s, p, o = self.stream, self.pipeline, self.outcome

        def ack(reason: str) -> tuple[str, ...]:
            return ("ack", "--stream", s, "--pipeline", p, "--operator", self.approver,
                    "--reason", reason)

        o["after_cut"] = self.observe("right after the cut, before any recovery")
        o["after_cut"].update(self.new_work("before any recovery"))
        startup = self.cli("startup-recover: the start-up check (the API runs it when it starts)",
                           "startup-recover", "--stream", s, "--pipeline", p, expect=None)
        answer = startup["answer"]
        o["startup_recover"] = {"exit": startup["exit"], "ok": answer.get("ok"),
                                "refuse_run": answer.get("refuse_run"),
                                "recovered_activations": answer.get("recovered_activations"),
                                "recovered_jobs": answer.get("recovered_jobs"),
                                "errors": answer.get("errors")}
        after = self.observe("after the start-up check")
        after.update(self.new_work("after the start-up check"))
        after["ack"] = _probe(self.cli("ack, before any restore",
                                       *ack("release interrupted after its write"), expect=None))
        o["after_startup"] = after
        reason = next((r for r in RESTORE_REASONS
                       if any(a.startswith(r + " ") for a in after["open_alarms"])), None)
        if reason is None:
            self.say("\n== restore: not run, no open alarm names a restore reason")
            o["restore"] = None
        else:
            restored = self.cli(f"restore --reason {reason} (the reason of the open alarm)",
                                "restore", "--stream", s, "--pipeline", p, "--reason", reason,
                                "--operator", self.approver, expect=None)
            o["restore"] = {"reason": reason, "exit": restored["exit"],
                            "parser": self.name(restored["answer"].get("parser_sha256"))}
        compared = self.cli("reconcile", "reconcile", "--stream", s, "--pipeline", p,
                            expect=None)
        o["reconcile"] = {"exit": compared["exit"], "ok": compared["answer"].get("ok")}
        acked = self.cli("ack", *ack("previous parser restored after an interrupted release"),
                         expect=None)
        o["ack"] = {"exit": acked["exit"], "refuse_run": acked["answer"].get("refuse_run")}
        o["end"] = self.observe("at the end")
        o["end"].update(self.new_work("at the end"))

    def leave_node(self, docker: str, admin: str) -> str:
        """Leave sandbox-es with the case's deployed parser, as a walk of live_lifecycle does."""
        live = self.live_parser()
        if live == self.case["base_sha256"]:
            self.say(f"\n== sandbox-es at the end: {live} ({self.name(live)}), as a walk of "
                     "scripts/live_lifecycle.py leaves it; nothing written by the drill")
            return "nothing to write"
        live_stack.seed_pipeline(docker, "sandbox-es", admin, self.pipeline,
                                 self.case["base_pipeline_body"])
        after = self.live_parser()
        self.say(f"\n== sandbox-es at the end held {live} ({self.name(live)}); the drill wrote "
                 f"the case's deployed parser back as the operator: now {after} "
                 f"({self.name(after)})")
        return "the drill, as the operator"


def verdict(o: dict[str, Any]) -> list[str]:
    """What kept recovery from working; empty when it worked."""
    problems: list[str] = []
    cut, after, end = o.get("after_cut", {}), o.get("after_startup", {}), o.get("end", {})
    if not end:
        return ["the drill did not reach its end"]
    wanted = {REPAIR: "ok=1", DEPLOYED: "ok=0"}.get(cut.get("sandbox", ""), "?")
    if after.get("in_flight") or f" {wanted}" not in after.get("release_activation", ""):
        problems.append("the start-up check did not settle the activation by what sandbox-es "
                        "held")
    if not after.get("refuse_run") or after.get("submit") != "refused (refuse_run)":
        problems.append(f"new work was not refused for refuse_run after the start-up check "
                        f"(it was {after.get('submit')})")
    if not after.get("ack", "").startswith("refused"):
        problems.append("an acknowledgement alone was accepted while the unchecked parser was "
                        "installed")
    if not o.get("reconcile", {}).get("ok") or o.get("ack", {}).get("exit") != 0:
        problems.append("reconcile or ack did not end clean")
    if end.get("refuse_run") or not end.get("submit", "").startswith("accepted"):
        problems.append(f"new work was not accepted at the end (it was {end.get('submit')})")
    if end.get("in_flight") or end.get("sandbox") != DEPLOYED:
        problems.append("at the end an activation was in flight or sandbox-es did not hold the "
                        "deployed parser")
    readings = [o[k] for k in ("before", "after_cut", "after_startup", "end") if k in o]
    if not all(r["ledger_ok"] for r in readings):
        problems.append("the ledger check failed at one reading or more")
    if o.get("node_left_by") != "nothing to write":
        problems.append("the drill had to write the deployed parser back itself")
    return problems


def result_paragraph(o: dict[str, Any], stopped: str | None) -> str:
    """The result in plain words, built from what was observed."""
    if stopped is not None:
        return (f"Result. The drill stopped: {stopped}. The steps above show what was observed "
                "up to there; recovery was not shown to work.")
    cut, ac, st, af, end = (o["cut"], o["after_cut"], o["startup_recover"], o["after_startup"],
                            o["end"])
    restore = o["restore"]
    readings = [o[k] for k in ("before", "after_cut", "after_startup", "end")]

    def new_job(probe: dict[str, Any]) -> str:
        if probe["submit_method"] is None:
            return "no new job could be tried"
        return f"a new job of the case ({probe['submit_method']}) was {probe['submit']}"

    text = [
        f"Result. The child process running `parser-repair activate` ended with exit code "
        f"{cut['exit']} right after sandbox-es acknowledged the write "
        f"({json.dumps(cut['sandbox_es_answer'])}), without answering. sandbox-es then held "
        f"{ac['sandbox']}; the release's activation row was '{ac['release_activation']}' and "
        f"the job was {ac['job']}. Until something ran the start-up check, `status` reported "
        f"refuse_run {ac['refuse_run']} and {new_job(ac)}.",
        f"In a fresh process, `startup-recover` (exit {st['exit']}) reported "
        f"recovered_activations {st['recovered_activations']}, errors {st['errors']} and "
        f"refuse_run {st['refuse_run']}: the activation became '{af['release_activation']}', "
        f"the job {af['job']}, sandbox-es still held {af['sandbox']}, and the open alarms were "
        f"{af['open_alarms'] or 'none'}. With that, {new_job(af)} and an acknowledgement alone "
        f"was {af['ack']}.",
        (f"`restore --reason {restore['reason']}` (exit {restore['exit']}) installed "
         f"{restore['parser']}" if restore else "No restore was run")
        + f"; `reconcile` answered ok {o['reconcile']['ok']}; `ack` (exit {o['ack']['exit']}) "
        f"answered refuse_run {o['ack']['refuse_run']}; then {new_job(end)}.",
        f"At the end sandbox-es held {end['sandbox']}, the job was {end['job']} with its "
        f"approval {end['approval']}, {end['in_flight']} activation(s) were without an "
        f"outcome, and the ledger's hash chain verified at {sum(r['ledger_ok'] for r in readings)}"
        f" of {len(readings)} readings ({end['records']} records at the end).",
    ]
    problems = verdict(o)
    text.append("The next start recovered the interrupted release: it settled the activation by "
                "what sandbox-es held, refused new work until an operator had put the previous "
                "approved parser back and acknowledged, and left the record and the node in "
                "agreement." if not problems else
                "Recovery did not work as the product documents it: " + "; ".join(problems) + ".")
    if ac["submit"].startswith("accepted"):
        text.append("Between the cut and the start-up check nothing refused new work: in the "
                    "direct command-line mode used here only `startup-recover` runs that check "
                    "(the API runs it when it starts).")
    return " ".join(text)


_SCRIPTS = ("scripts/real_crash_drill.py", "scripts/live_stack.py")


def _script_digests() -> str:
    return ", ".join(f"{name} sha256:{hashlib.sha256((ROOT / name).read_bytes()).hexdigest()}"
                     for name in _SCRIPTS)


def _code_state() -> str:
    commit = WorkbenchConfig(project_root=ROOT).resolve_commit_sha()
    git = shutil.which("git")
    if git is None:
        return f"commit {commit}; {_script_digests()}"

    def changed(*paths: str) -> str:
        return subprocess.run([git, "--no-optional-locks", "status", "--porcelain", "--", *paths],
                              capture_output=True, text=True, cwd=ROOT, check=False,
                              timeout=60).stdout.strip()

    product = changed("src", "configs", "docs/specs")
    scripts = changed(*_SCRIPTS)
    return (f"commit {commit}; " + ("src/, configs/ and docs/specs/ as committed (git status "
                                   "lists no change in them)" if not product else
                                   "UNCOMMITTED CHANGES in src/, configs/ or docs/specs/")
            + ("; this script and scripts/live_stack.py, which it uses, as committed"
               if not scripts else
               "; this script or scripts/live_stack.py, which it uses, was not yet committed "
               "when it ran")
            + f"; {_script_digests()}")


def _remove(tmp: Path) -> bool:
    for entry in tmp.rglob("*"):
        if entry.is_file():
            with contextlib.suppress(OSError):
                make_writable_for_cleanup(entry)  # stored objects are read-only
    shutil.rmtree(tmp, ignore_errors=True)
    return not tmp.exists()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--case", type=Path, default=CASE,
                        help=f"a case of configs/corpus_v2 or configs/fixtures (default {CASE})")
    parser.add_argument("--method", default="b1_v1", choices=("b1_v1", "manual"))
    parser.add_argument("--approver", default="operator")
    parser.add_argument("--out", required=True, type=Path,
                        help="the record to write; refused if the file exists")
    args = parser.parse_args()
    out = ROOT / args.out
    if out.exists():
        print(f"real_crash_drill stopped: {args.out} already exists; choose a new --out",
              file=sys.stderr)
        return 2
    if os.environ.get("WORKBENCH_ADAPTER_MODE") != "live":
        print("real_crash_drill stopped: it runs on the real engines only; set "
              "WORKBENCH_ADAPTER_MODE=live and the settings of README.md, 'Run on the real "
              "engines'", file=sys.stderr)
        return 2
    started, clock = datetime.now(UTC), time.monotonic()
    tmp = Path(tempfile.mkdtemp(prefix="parser_repair_crash_drill_"))
    drill: Drill | None = None
    stopped: str | None = None
    environment: dict[str, Any] = {}
    where = "not determined"
    try:
        where = cut_point()
        rsigma = shutil.which(os.environ.get("RSIGMA_BIN", "rsigma")) or "rsigma"
        environment = live_stack.measured_environment(ROOT / "configs" / "env.lock.json", rsigma)
        drill = Drill(args.case, args.method, args.approver, tmp)
        drill.run()
    except Exception as exc:  # whatever stopped it, the record says so
        stopped = f"{exc.__class__.__name__}: {exc}"
        print(f"real_crash_drill stopped: {_hide_paths(stopped, tmp)}", file=sys.stderr)
    finally:
        removed = _remove(tmp)
    ended = datetime.now(UTC)

    engines = environment.get("engines", {})
    facts = ", ".join(f"{node} Elasticsearch {f['es_version']} (network mode "
                      f"{f['network_mode']}, cluster health {f['cluster_health']})"
                      for node, f in engines.items()) or "not measured"
    names = {} if drill is None else drill.names
    shown_out, shown_case = _in_repository(args.out), _in_repository(args.case)
    command = (f"python -m scripts.real_crash_drill --case {shown_case} --method {args.method} "
               f"--out {shown_out}")
    ceiling = os.environ.get("WORKBENCH_MEMORY_CEILING_BYTES") or "not set (41.7 GiB)"
    header = [
        "Crash-recovery drill of a parser release on the real engines "
        "(scripts/real_crash_drill.py).",
        "",
        f"Date (UTC): {started:%Y-%m-%d %H:%M:%S} to {ended:%H:%M:%S}; run time "
        f"{time.monotonic() - clock:.0f} s.",
        "Ran on: the Windows workstation" if sys.platform == "win32" else
        f"Ran on: {sys.platform}",
        f"  {facts}; the image and versions those of configs/env.lock.json "
        f"(checked by live_stack.measured_environment), rsigma "
        f"{environment.get('rsigma_version', 'not measured')}; no network. Python "
        f"{sys.version.split()[0]}.",
        f"Code: {_code_state()}.",
        "Command (settings of README.md, 'Run on the real engines': WORKBENCH_ADAPTER_MODE=live, "
        "ES_CA_CERT_PATH, RSIGMA_BIN;",
        f"  WORKBENCH_MEMORY_CEILING_BYTES {ceiling}):",
        f"    {command}",
        f"Case: {shown_case} (stream "
        f"{drill.stream if drill else '?'}, parser {drill.pipeline if drill else '?'}).",
        f"Proposer: {args.method}"
        + (" (the deterministic baseline)" if args.method == "b1_v1" else
           " (the case's reference repair)")
        + f"; no model server was used. Approvals were given by the script as "
        f"'{args.approver}': a rehearsal of the path, not a person's decision.",
        "New work: tried with `submit` of the same case (queued, not run) by a proposer that "
        "has no queued, running, awaiting-review or approved job of the case at that moment. "
        "The schema allows one such job per case and proposer (docs/specs/schema.sql, "
        "one_active_workflow_job); with the release job's own proposer, that rule alone would "
        "refuse the try before recovery.",
        "Parsers named below: " + "; ".join(f"{n} = {d}" for d, n in names.items()) + ".",
        "Cut: the release ran as `parser-repair activate` (parser_repair.cli.main.main) in a "
        "child process. In that process only, the name write_pipeline_c9_only of "
        "parser_repair.core.c9_release was wrapped: the real write ran, then os._exit"
        f"({CUT_EXIT_CODE}) ended the process; no handler, `finally` block or lock release of "
        "the product ran, and no product file was changed. The cut is " + where + ".",
        "Database and stores: a new var directory in <temporary folder>, outside the "
        f"repository; {'removed' if removed else 'NOT removed'} at the end.",
                "Not covered: a crash of Elasticsearch or of the computer itself (only the release's "
        "own process was cut; its claim had been committed to the database and written to the "
        "ledger before the write); the API's own start-up (startup-recover runs the same "
        "check); a cut at another point of the release (this is the one cut point: after the "
        "write, before the read-back); other cases, and a model as the proposer; and a run of "
        "the new job, which was only queued.",
        "",
        "Steps and observations (each command in a fresh process; digests as the product "
        "computes them):",
    ]
    outcome = {} if drill is None else drill.outcome
    body = [] if drill is None else drill.lines
    text = "\n".join([
        *header, "", *body, "",
        "Outcome in short (the same fields for every run of the drill):",
        f"  {json.dumps(outcome, sort_keys=True)}", "",
        result_paragraph(outcome, stopped), "",
    ])
    text = _hide_paths(text, tmp)
    if _local_path_in(text):
        print("real_crash_drill stopped: the record would name a path of this computer; "
              "nothing written", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8", newline="\n")
    worked = stopped is None and not verdict(outcome)
    print(f"\nreal_crash_drill: recovery {'worked' if worked else 'did NOT work'}; record "
          f"written to {shown_out}")
    return 0 if worked else 1


if __name__ == "__main__":
    raise SystemExit(main())
