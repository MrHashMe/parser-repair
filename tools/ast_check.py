"""ADR-020 AST Architectural Boundary, 5-Layer DAG & Security Gate.

Enforces all 8 binding AST rules from `docs/IMPLEMENTATION_SPEC.md` §1.2 across
every `.py` file under `src/parser_repair/`:
1. Zero import cycles and zero 5-layer DAG inversions.
2. Sole C9 write chokepoint (`write_pipeline_c9_only`, `ROLE_C9`, `"l15-c9"`).
3. No direct `.put_pipeline(` bypass outside `core/es_access.py` and `adapters/`.
4. Zero banned deserialization (`pickle`, `joblib`, etc.) or dynamic code execution.
5. Zero `shell=True` anywhere in `src/parser_repair/`.
6. Trusted core purity (`core/` never imports FastAPI/Pydantic/Pandas/plotting libs).
7. Zero direct `sqlite3.connect` outside `core/db.py`.
8. Zero writes to `run_records.jsonl` outside `core/outbox.py` (and binary-only inside it).
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# Exact 5-layer DAG table synchronized with docs/IMPLEMENTATION_SPEC.md §1.1
# Value is (layer, intra_layer_order)
MODULE_LAYERS: dict[str, tuple[int, int]] = {
    # Layer 0 (strictly left-to-right; package __init__ modules sit at suborder 0)
    "parser_repair": (0, 0),
    "parser_repair.core": (0, 0),
    "parser_repair.errors": (0, 1),
    "parser_repair.config": (0, 2),
    "parser_repair.core.platform_io": (0, 3),
    "parser_repair.core.schemas": (0, 4),
    "parser_repair.adapters.base": (0, 5),
    "parser_repair.adapters": (0, 6),
    # Layer 1 (same-layer allowed ONLY: core.outbox -> core.db)
    "parser_repair.core.db": (1, 0),
    "parser_repair.core.cas": (1, 0),
    "parser_repair.core.outbox": (1, 1),
    "parser_repair.core.es_access": (1, 0),
    "parser_repair.core.rsigma_runner": (1, 0),
    "parser_repair.adapters.es_mock": (1, 0),
    "parser_repair.adapters.es_docker": (1, 0),
    "parser_repair.adapters.llm_mock": (1, 0),
    "parser_repair.adapters.llm_http": (1, 0),
    # Layer 2 (domain pipeline, review, reconcile, backup; zero sandbox-es writes)
    "parser_repair.core.c1_monitor": (2, 0),
    "parser_repair.core.c2_store": (2, 0),
    "parser_repair.core.c3_localizer": (2, 0),
    "parser_repair.core.c5_linter": (2, 1),
    "parser_repair.core.c4_adapter": (2, 2),
    "parser_repair.core.repair_case": (2, 3),
    "parser_repair.core.c6_c7_gates": (2, 2),
    "parser_repair.core.b1_baseline": (2, 3),
    "parser_repair.core.c8_report": (2, 0),
    "parser_repair.core.reconcile": (2, 0),
    "parser_repair.core.backup": (2, 0),
    # Layer 3 (release authority, startup check, evidence export; NO L3 -> L3 edges)
    "parser_repair.core.c9_release": (3, 0),
    "parser_repair.core.startup_check": (3, 0),
    "parser_repair.core.evidence_export": (3, 0),
    # Layer 4 (orchestration, evaluation, loopback API & thin CLI)
    "parser_repair.core.worker": (4, 0),
    "parser_repair.core.evaluator": (4, 1),
    "parser_repair.api": (4, 2),
    "parser_repair.api.models": (4, 0),
    "parser_repair.api.app": (4, 1),
    "parser_repair.cli": (4, 2),
    "parser_repair.cli.main": (4, 2),
}

# Explicit permitted same-layer edges for Layers 1, 2, 3, and 4 (Layer 0 uses strict suborder <)
PERMITTED_SAME_LAYER_EDGES: dict[int, set[tuple[str, str]]] = {
    1: {
        ("parser_repair.core.outbox", "parser_repair.core.db"),
    },
    2: {
        ("parser_repair.core.c4_adapter", "parser_repair.core.c5_linter"),
        ("parser_repair.core.repair_case", "parser_repair.core.c2_store"),
        ("parser_repair.core.repair_case", "parser_repair.core.c4_adapter"),
        ("parser_repair.core.c6_c7_gates", "parser_repair.core.c2_store"),
        ("parser_repair.core.c6_c7_gates", "parser_repair.core.c5_linter"),
        ("parser_repair.core.b1_baseline", "parser_repair.core.c2_store"),
        ("parser_repair.core.b1_baseline", "parser_repair.core.c5_linter"),
        ("parser_repair.core.b1_baseline", "parser_repair.core.c6_c7_gates"),
        ("parser_repair.core.c8_report", "parser_repair.core.c2_store"),
    },
    3: set(),  # Strictly NO Layer-3 -> Layer-3 imports!
    4: {
        ("parser_repair.core.evaluator", "parser_repair.core.worker"),
        ("parser_repair.api.app", "parser_repair.api.models"),
        ("parser_repair.api.app", "parser_repair.core.worker"),
        ("parser_repair.api", "parser_repair.api.app"),
        ("parser_repair.api", "parser_repair.api.models"),
        ("parser_repair.cli.main", "parser_repair.core.worker"),
        ("parser_repair.cli.main", "parser_repair.core.evaluator"),
        ("parser_repair.cli.main", "parser_repair.api.app"),
        ("parser_repair.cli", "parser_repair.cli.main"),
    },
}

C9_ALLOWED_RELPATHS: frozenset[str] = frozenset(
    {
        "core/es_access.py",
        "core/c9_release.py",
        "adapters/es_mock.py",
        "adapters/es_docker.py",
    }
)

C9_GUARDED_SYMBOLS: frozenset[str] = frozenset({"write_pipeline_c9_only", "ROLE_C9"})
C9_GUARDED_LITERAL: str = "l15-c9"

BANNED_IMPORTS_ALL: frozenset[str] = frozenset(
    {"pickle", "_pickle", "cPickle", "joblib", "marshal", "shelve", "dill"}
)
BANNED_DIRECT_CALLS: frozenset[str] = frozenset({"eval", "exec", "compile", "__import__"})
BANNED_CORE_IMPORTS: frozenset[str] = frozenset(
    {
        "fastapi",
        "starlette",
        "uvicorn",
        "pydantic",
        "pandas",
        "plotnine",
        "matplotlib",
        "reportlab",
        "fitz",
        "playwright",
    }
)


@dataclass(frozen=True)
class Violation:
    """Single AST architectural or security invariant breach."""

    rule: str
    file: str
    line: int
    detail: str


def _module_name_for_path(py_file: Path, pkg_root: Path) -> str:
    rel = py_file.relative_to(pkg_root)
    parts = list(rel.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(["parser_repair", *parts]) if parts else "parser_repair"


def _resolve_relative_module(current_mod: str, is_pkg_init: bool, level: int, module: str | None) -> str:
    pkg_parts = current_mod.split(".") if is_pkg_init else current_mod.split(".")[:-1]
    up = level - 1
    if up > len(pkg_parts):
        base: list[str] = []
    else:
        base = pkg_parts[: len(pkg_parts) - up] if up > 0 else list(pkg_parts)
    if module:
        base.extend(module.split("."))
    return ".".join(base)


def _extract_internal_targets(
    tree: ast.AST,
    current_mod: str,
    is_pkg_init: bool,
    known_modules: set[str],
) -> list[tuple[int, str]]:
    """Extract `(lineno, target_module)` pairs for internal `parser_repair` imports."""
    targets: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name
                if name == "parser_repair" or name.startswith("parser_repair."):
                    targets.append((node.lineno, name))
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                base = _resolve_relative_module(current_mod, is_pkg_init, node.level, node.module)
            else:
                base = node.module or ""
            if not (base == "parser_repair" or base.startswith("parser_repair.")):
                continue
            emitted_child = False
            for alias in node.names:
                if alias.name == "*":
                    continue
                candidate = f"{base}.{alias.name}"
                if candidate in known_modules or candidate in MODULE_LAYERS:
                    targets.append((node.lineno, candidate))
                    emitted_child = True
            if not emitted_child:
                targets.append((node.lineno, base))
    return targets


def _detect_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Deterministic DFS cycle detector across internal module graph."""
    visited: set[str] = set()
    in_stack: set[str] = set()
    stack: list[str] = []
    cycles: list[list[str]] = []
    seen_canonical: set[tuple[str, ...]] = set()

    def dfs(node: str) -> None:
        visited.add(node)
        in_stack.add(node)
        stack.append(node)
        for nxt in sorted(graph.get(node, set())):
            if nxt not in visited:
                dfs(nxt)
            elif nxt in in_stack:
                idx = stack.index(nxt)
                cyc = [*stack[idx:], nxt]
                body = cyc[:-1]
                min_i = min(range(len(body)), key=lambda i: body[i])
                canon = tuple(body[min_i:] + body[:min_i])
                if canon not in seen_canonical:
                    seen_canonical.add(canon)
                    cycles.append(cyc)
        stack.pop()
        in_stack.remove(node)

    for mod in sorted(graph):
        if mod not in visited:
            dfs(mod)
    return cycles


def _expr_references_run_records(expr: ast.AST) -> bool:
    """Return True if an AST expression references `run_records.jsonl` or `records_path`."""
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and "run_records.jsonl" in sub.value:
            return True
        if isinstance(sub, ast.Name) and sub.id == "records_path":
            return True
        if isinstance(sub, ast.Attribute) and sub.attr == "records_path":
            return True
    return False


def _extract_open_mode(call: ast.Call, is_path_method: bool) -> str | None:
    """Extract constant string mode argument from `open(...)` or `Path.open(...)`."""
    mode_arg_index = 0 if is_path_method else 1
    if len(call.args) > mode_arg_index:
        arg = call.args[mode_arg_index]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            return arg.value
    for kw in call.keywords:
        if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return None


def _is_write_mode(mode: str | None) -> bool:
    if mode is None:
        return False
    return any(ch in mode for ch in ("w", "a", "x", "+"))


def check_architecture(pkg_root: Path) -> dict[str, Any]:
    """Run all 8 ADR-020 AST checks against `pkg_root` (typically `src/parser_repair`)."""
    pkg_root = pkg_root.resolve()
    py_files = sorted(pkg_root.rglob("*.py"))
    violations: list[Violation] = []

    file_meta: list[tuple[Path, str, str, bool, ast.AST]] = []
    known_modules: set[str] = set()

    for py_file in py_files:
        rel_posix = py_file.relative_to(pkg_root).as_posix()
        mod_name = _module_name_for_path(py_file, pkg_root)
        known_modules.add(mod_name)
        is_pkg_init = py_file.name == "__init__.py"
        try:
            source = py_file.read_text(encoding="utf-8")
            tree: ast.AST = ast.parse(source, filename=rel_posix)
        except SyntaxError as exc:
            violations.append(
                Violation(
                    rule="syntax_error",
                    file=rel_posix,
                    line=exc.lineno or 1,
                    detail=f"Failed to parse Python AST: {exc.msg}",
                )
            )
            continue
        file_meta.append((py_file, rel_posix, mod_name, is_pkg_init, tree))

    import_graph: dict[str, set[str]] = defaultdict(set)

    for _py_file, rel_posix, mod_name, is_pkg_init, tree in file_meta:
        in_core = rel_posix.startswith("core/")
        c9_allowed = rel_posix in C9_ALLOWED_RELPATHS
        put_pipeline_allowed = rel_posix == "core/es_access.py" or rel_posix.startswith("adapters/")
        sqlite_allowed = rel_posix == "core/db.py"
        outbox_file = rel_posix == "core/outbox.py"

        # Track aliases for sqlite3 and yaml inside this file
        sqlite_aliases: set[str] = {"sqlite3"}
        yaml_aliases: set[str] = {"yaml"}
        imported_yaml_load: set[str] = set()
        imported_sqlite_connect: set[str] = set()

        # Rule 1: Internal import DAG & layer inversion
        internal_targets = _extract_internal_targets(tree, mod_name, is_pkg_init, known_modules)
        src_layer_info = MODULE_LAYERS.get(mod_name)
        for lineno, tgt_mod in internal_targets:
            if tgt_mod == mod_name:
                continue
            import_graph[mod_name].add(tgt_mod)
            tgt_layer_info = MODULE_LAYERS.get(tgt_mod)
            if src_layer_info is None or tgt_layer_info is None:
                continue
            src_layer, src_sub = src_layer_info
            tgt_layer, tgt_sub = tgt_layer_info

            if tgt_layer > src_layer:
                violations.append(
                    Violation(
                        rule="rule1_layer_inversion",
                        file=rel_posix,
                        line=lineno,
                        detail=(
                            f"Layer inversion: {mod_name} (Layer {src_layer}) "
                            f"imports {tgt_mod} (Layer {tgt_layer})"
                        ),
                    )
                )
            elif tgt_layer == src_layer:
                if src_layer == 0:
                    # Package __init__ modules (suborder 0) may be imported by Layer 0 modules;
                    # non-init Layer 0 modules must point strictly left-to-right (tgt_sub < src_sub).
                    if tgt_sub != 0 and tgt_sub >= src_sub:
                        violations.append(
                            Violation(
                                rule="rule1_layer0_order",
                                file=rel_posix,
                                line=lineno,
                                detail=(
                                    f"Layer 0 ordering violation: {mod_name} (order {src_sub}) "
                                    f"imports {tgt_mod} (order {tgt_sub})"
                                ),
                            )
                        )
                else:
                    allowed_edges = PERMITTED_SAME_LAYER_EDGES.get(src_layer, set())
                    if (mod_name, tgt_mod) not in allowed_edges:
                        violations.append(
                            Violation(
                                rule="rule1_same_layer_forbidden",
                                file=rel_posix,
                                line=lineno,
                                detail=(
                                    f"Forbidden same-layer import in Layer {src_layer}: "
                                    f"{mod_name} -> {tgt_mod}"
                                ),
                            )
                        )

        # Single AST pass for Rules 2-8
        for node in ast.walk(tree):
            # Imports (Rules 2, 4, 6, 7)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".")[0]
                    local_name = alias.asname or root_mod
                    if root_mod == "sqlite3":
                        sqlite_aliases.add(local_name)
                    if root_mod == "yaml":
                        yaml_aliases.add(local_name)
                    if root_mod in BANNED_IMPORTS_ALL:
                        violations.append(
                            Violation(
                                rule="rule4_banned_deserialization",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Banned unsafe deserialization import: {alias.name}",
                            )
                        )
                    if in_core and root_mod in BANNED_CORE_IMPORTS:
                        violations.append(
                            Violation(
                                rule="rule6_core_purity",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Forbidden third-party import in core/: {alias.name}",
                            )
                        )

            elif isinstance(node, ast.ImportFrom):
                mod_str = node.module or ""
                root_mod = mod_str.split(".")[0]
                if root_mod in BANNED_IMPORTS_ALL:
                    violations.append(
                        Violation(
                            rule="rule4_banned_deserialization",
                            file=rel_posix,
                            line=node.lineno,
                            detail=f"Banned unsafe deserialization import from {mod_str}",
                        )
                    )
                if in_core and root_mod in BANNED_CORE_IMPORTS:
                    violations.append(
                        Violation(
                            rule="rule6_core_purity",
                            file=rel_posix,
                            line=node.lineno,
                            detail=f"Forbidden third-party import in core/: from {mod_str}",
                        )
                    )
                for alias in node.names:
                    if not c9_allowed and (
                        alias.name in C9_GUARDED_SYMBOLS or alias.asname in C9_GUARDED_SYMBOLS
                    ):
                        violations.append(
                            Violation(
                                rule="rule2_c9_chokepoint",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Forbidden C9 symbol import `{alias.name}` outside C9 chokepoint",
                            )
                        )
                    if root_mod == "yaml" and alias.name in ("load", "unsafe_load"):
                        imported_yaml_load.add(alias.asname or alias.name)
                        violations.append(
                            Violation(
                                rule="rule4_unsafe_yaml_load",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Forbidden unsafe YAML import `from yaml import {alias.name}`; use yaml.safe_load",
                            )
                        )
                    if root_mod == "sqlite3" and alias.name == "connect" and not sqlite_allowed:
                        imported_sqlite_connect.add(alias.asname or alias.name)
                        violations.append(
                            Violation(
                                rule="rule7_sqlite_connect",
                                file=rel_posix,
                                line=node.lineno,
                                detail="Forbidden `from sqlite3 import connect` outside core/db.py",
                            )
                        )

            # Rule 2: C9 symbols & literal "l15-c9"
            if not c9_allowed:
                if isinstance(node, ast.Name) and node.id in C9_GUARDED_SYMBOLS:
                    violations.append(
                        Violation(
                            rule="rule2_c9_chokepoint",
                            file=rel_posix,
                            line=node.lineno,
                            detail=f"Forbidden C9 reference `{node.id}` outside C9 chokepoint",
                        )
                    )
                elif isinstance(node, ast.Attribute) and node.attr in C9_GUARDED_SYMBOLS:
                    violations.append(
                        Violation(
                            rule="rule2_c9_chokepoint",
                            file=rel_posix,
                            line=node.lineno,
                            detail=f"Forbidden C9 attribute `{node.attr}` outside C9 chokepoint",
                        )
                    )
                elif isinstance(node, ast.Constant) and node.value == C9_GUARDED_LITERAL:
                    violations.append(
                        Violation(
                            rule="rule2_c9_chokepoint",
                            file=rel_posix,
                            line=node.lineno,
                            detail='Forbidden string literal "l15-c9" outside C9 chokepoint',
                        )
                    )

            # Calls (Rules 3, 4, 5, 7, 8)
            if isinstance(node, ast.Call):
                func = node.func

                # Rule 3: .put_pipeline(
                if (
                    not put_pipeline_allowed
                    and isinstance(func, ast.Attribute)
                    and func.attr == "put_pipeline"
                ):
                    violations.append(
                        Violation(
                            rule="rule3_put_pipeline_bypass",
                            file=rel_posix,
                            line=node.lineno,
                            detail="Direct `.put_pipeline(` call forbidden outside core/es_access.py and adapters/",
                        )
                    )

                # Rule 4: eval / exec / compile / __import__ / yaml.load
                if isinstance(func, ast.Name) and func.id in BANNED_DIRECT_CALLS:
                    violations.append(
                        Violation(
                            rule="rule4_banned_exec",
                            file=rel_posix,
                            line=node.lineno,
                            detail=f"Banned dynamic execution call `{func.id}(...)`",
                        )
                    )
                elif isinstance(func, ast.Name) and func.id in imported_yaml_load:
                    violations.append(
                        Violation(
                            rule="rule4_unsafe_yaml_load",
                            file=rel_posix,
                            line=node.lineno,
                            detail=f"Banned unsafe YAML call `{func.id}(...)`; use yaml.safe_load",
                        )
                    )
                elif isinstance(func, ast.Attribute):
                    if (
                        isinstance(func.value, ast.Name)
                        and func.value.id == "builtins"
                        and func.attr in BANNED_DIRECT_CALLS
                    ):
                        violations.append(
                            Violation(
                                rule="rule4_banned_exec",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Banned dynamic execution call `builtins.{func.attr}(...)`",
                            )
                        )
                    if (
                        isinstance(func.value, ast.Name)
                        and func.value.id in yaml_aliases
                        and func.attr in ("load", "unsafe_load")
                    ):
                        violations.append(
                            Violation(
                                rule="rule4_unsafe_yaml_load",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Banned `{func.value.id}.{func.attr}(...)`; use yaml.safe_load",
                            )
                        )
                    # Rule 7: sqlite3.connect outside core/db.py
                    if (
                        not sqlite_allowed
                        and isinstance(func.value, ast.Name)
                        and func.value.id in sqlite_aliases
                        and func.attr == "connect"
                    ):
                        violations.append(
                            Violation(
                                rule="rule7_sqlite_connect",
                                file=rel_posix,
                                line=node.lineno,
                                detail="Direct `sqlite3.connect(...)` forbidden outside core/db.py",
                            )
                        )
                elif isinstance(func, ast.Name) and func.id in imported_sqlite_connect and not sqlite_allowed:
                    violations.append(
                        Violation(
                            rule="rule7_sqlite_connect",
                            file=rel_posix,
                            line=node.lineno,
                            detail="Direct `sqlite3.connect(...)` forbidden outside core/db.py",
                        )
                    )

                # Rule 5: shell=True
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        violations.append(
                            Violation(
                                rule="rule5_shell_true",
                                file=rel_posix,
                                line=node.lineno,
                                detail="Forbidden `shell=True` argument in subprocess/command call",
                            )
                        )

                # Rule 8: run_records.jsonl writes
                if isinstance(func, ast.Name) and func.id == "open" and node.args:
                    if _expr_references_run_records(node.args[0]):
                        mode = _extract_open_mode(node, is_path_method=False)
                        if not outbox_file and _is_write_mode(mode):
                            violations.append(
                                Violation(
                                    rule="rule8_run_records_write",
                                    file=rel_posix,
                                    line=node.lineno,
                                    detail="Only core/outbox.py may open run_records.jsonl for writing",
                                )
                            )
                        elif outbox_file and mode is not None and _is_write_mode(mode) and "b" not in mode:
                            violations.append(
                                Violation(
                                    rule="rule8_run_records_binary_only",
                                    file=rel_posix,
                                    line=node.lineno,
                                    detail=f"core/outbox.py must open run_records.jsonl in binary mode, got {mode!r}",
                                )
                            )
                elif isinstance(func, ast.Attribute) and _expr_references_run_records(func.value):
                    if func.attr == "open":
                        mode = _extract_open_mode(node, is_path_method=True)
                        if not outbox_file and _is_write_mode(mode):
                            violations.append(
                                Violation(
                                    rule="rule8_run_records_write",
                                    file=rel_posix,
                                    line=node.lineno,
                                    detail="Only core/outbox.py may open run_records.jsonl for writing",
                                )
                            )
                        elif outbox_file and mode is not None and _is_write_mode(mode) and "b" not in mode:
                            violations.append(
                                Violation(
                                    rule="rule8_run_records_binary_only",
                                    file=rel_posix,
                                    line=node.lineno,
                                    detail=f"core/outbox.py must open run_records.jsonl in binary mode, got {mode!r}",
                                )
                            )
                    elif func.attr in ("write_text", "write_bytes"):
                        if not outbox_file:
                            violations.append(
                                Violation(
                                    rule="rule8_run_records_write",
                                    file=rel_posix,
                                    line=node.lineno,
                                    detail=f"Only core/outbox.py may call `.{func.attr}()` on run_records.jsonl",
                                )
                            )
                        elif func.attr == "write_text":
                            violations.append(
                                Violation(
                                    rule="rule8_run_records_binary_only",
                                    file=rel_posix,
                                    line=node.lineno,
                                    detail="core/outbox.py must write run_records.jsonl strictly in binary mode",
                                )
                            )

    # Rule 1 (cont.): Cycle detection across internal import graph
    for cycle in _detect_cycles(import_graph):
        violations.append(
            Violation(
                rule="rule1_import_cycle",
                file=cycle[0],
                line=1,
                detail="Circular import detected: " + " -> ".join(cycle),
            )
        )

    violations.sort(key=lambda v: (v.file, v.line, v.rule, v.detail))
    return {
        "ok": len(violations) == 0,
        "files_checked": len(py_files),
        "violations": [asdict(v) for v in violations],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Enforce ADR-020 5-layer DAG & AST security boundaries."
    )
    parser.add_argument(
        "--src-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "src" / "parser_repair",
        help="Path to parser_repair package root.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output to stdout.")
    args = parser.parse_args(argv)

    result = check_architecture(args.src_dir)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        status = "PASS" if result["ok"] else "FAIL"
        print(
            f"[ast_check] {status}: checked {result['files_checked']} files, "
            f"{len(result['violations'])} violations"
        )
        for v in result["violations"]:
            print(f"  - [{v['rule']}] {v['file']}:{v['line']} -- {v['detail']}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
