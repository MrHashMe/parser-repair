"""ADR-020 AST Architectural Boundary, 5-Layer DAG & Security Gate.

Enforces all 8 binding AST rules from `docs/background/IMPLEMENTATION_SPEC.md` §1.2 across
every `.py` file under `src/parser_repair/`:
1. Zero import cycles, zero unregistered modules, and zero 5-layer DAG inversions.
2. Sole C9 write chokepoint (`write_pipeline_c9_only`, `ROLE_C9`, `"l15-c9"`).
3. No direct or `getattr`-based `.put_pipeline(` bypass outside `core/es_access.py` and `adapters/`.
4. Zero banned deserialization (`pickle`, `joblib`, etc.), dynamic `importlib.import_module`,
   unsafe YAML loaders, or dynamic code execution (`eval`/`exec`/`compile`/`__import__`).
5. Zero non-False `shell=`, `subprocess.*(**kwargs)`, `os.system`, or `os.popen` in `src/parser_repair/`.
6. Trusted core purity (`core/` never imports FastAPI/Pydantic/Pandas/plotting libs).
7. Zero direct `sqlite3.connect` / `sqlite3.Connection(...)` / `from sqlite3 import *` outside `core/db.py`.
8. Zero writes to `run_records.jsonl` (direct or via local aliases) outside `core/outbox.py`
   (and binary-only inside it).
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

# Exact 5-layer DAG table synchronized with docs/background/IMPLEMENTATION_SPEC.md §1.1
# Value is (layer, intra_layer_order)
MODULE_LAYERS: dict[str, tuple[int, int]] = {
    # Layer 0 (strictly left-to-right; package __init__ modules sit at suborder 0)
    "parser_repair": (0, 0),
    "parser_repair.core": (0, 0),
    "parser_repair.errors": (0, 1),
    "parser_repair.config": (0, 2),
    "parser_repair.core.platform_io": (0, 3),
    "parser_repair.core.grok_mapping": (0, 4),
    "parser_repair.core.schemas": (0, 5),
    "parser_repair.adapters.base": (0, 6),
    "parser_repair.adapters": (0, 7),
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
    "parser_repair.core.control_plane": (4, 0),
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
        ("parser_repair.core.control_plane", "parser_repair.core.worker"),
        ("parser_repair.core.control_plane", "parser_repair.core.evaluator"),
        ("parser_repair.api.app", "parser_repair.api.models"),
        ("parser_repair.api.app", "parser_repair.core.worker"),
        ("parser_repair.api.app", "parser_repair.core.control_plane"),
        ("parser_repair.api", "parser_repair.api.app"),
        ("parser_repair.api", "parser_repair.api.models"),
        ("parser_repair.cli.main", "parser_repair.core.worker"),
        ("parser_repair.cli.main", "parser_repair.core.evaluator"),
        ("parser_repair.cli.main", "parser_repair.core.control_plane"),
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
BANNED_YAML_LOADERS: frozenset[str] = frozenset(
    {"load", "unsafe_load", "full_load", "load_all", "unsafe_load_all"}
)
BANNED_OS_SHELL_FUNCS: frozenset[str] = frozenset({"system", "popen"})
SUBPROCESS_CALL_FUNCS: frozenset[str] = frozenset(
    {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
)
BANNED_SUBPROCESS_SHELL_FUNCS: frozenset[str] = frozenset({"getoutput", "getstatusoutput"})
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

# Sole explicitly allowlisted dynamic import in src/parser_repair/ (lazy PEP 562 __getattr__)
IMPORTLIB_ALLOWLIST: dict[str, frozenset[str]] = {
    "cli/__init__.py": frozenset({"parser_repair.cli.main"}),
}

_PATH_WRAPPER_NAMES: frozenset[str] = frozenset(
    {"Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath", "str"}
)
_PATH_WRAPPER_ATTRS: frozenset[str] = frozenset(
    {
        "Path",
        "PurePath",
        "PosixPath",
        "WindowsPath",
        "fspath",
        "join",
        "abspath",
        "realpath",
        "normpath",
        "expanduser",
    }
)
_PATH_SELF_METHODS: frozenset[str] = frozenset({"resolve", "absolute", "expanduser"})
_NON_PATH_ATTRS: frozenset[str] = frozenset(
    {"name", "stem", "suffix", "suffixes", "parent", "parents"}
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


def _resolve_relative_module(
    current_mod: str, is_pkg_init: bool, level: int, module: str | None
) -> str:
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


def _eval_static_strs(
    expr: ast.AST,
    str_vars: dict[str, set[str]],
    *,
    _depth: int = 0,
) -> set[str]:
    """Statically fold string literals, local string vars, `+` concatenations, f-strings, and `.join()`."""
    if _depth > 8:
        return set()
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return {expr.value}
    if isinstance(expr, ast.Name):
        return set(str_vars.get(expr.id, ()))
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        lefts = _eval_static_strs(expr.left, str_vars, _depth=_depth + 1)
        rights = _eval_static_strs(expr.right, str_vars, _depth=_depth + 1)
        if lefts and rights and len(lefts) * len(rights) <= 16:
            return {lv + rv for lv in lefts for rv in rights}
        return set()
    if isinstance(expr, ast.JoinedStr):
        acc: list[str] = [""]
        for part in expr.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                options = {part.value}
            elif isinstance(part, ast.FormattedValue):
                options = _eval_static_strs(part.value, str_vars, _depth=_depth + 1)
            else:
                return set()
            if not options or len(acc) * len(options) > 16:
                return set()
            acc = [prefix + opt for prefix in acc for opt in options]
        return set(acc)
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "join"
        and len(expr.args) == 1
        and isinstance(expr.args[0], (ast.List, ast.Tuple))
    ):
        seps = _eval_static_strs(expr.func.value, str_vars, _depth=_depth + 1)
        if not seps:
            return set()
        elem_sets: list[set[str]] = []
        for elem in expr.args[0].elts:
            vals = _eval_static_strs(elem, str_vars, _depth=_depth + 1)
            if not vals:
                return set()
            elem_sets.append(vals)
        results: set[str] = set()
        for sep in seps:
            combos: list[list[str]] = [[]]
            for vals in elem_sets:
                if len(combos) * len(vals) > 16:
                    return set()
                combos = [[*c, v] for c in combos for v in vals]
            for combo in combos:
                results.add(sep.join(combo))
        return results
    return set()


def _collect_str_vars(tree: ast.AST) -> dict[str, set[str]]:
    """Collect simple static string variable assignments across an AST via bounded fixed-point."""
    str_vars: dict[str, set[str]] = defaultdict(set)
    for _ in range(4):
        changed = False
        for node in ast.walk(tree):
            targets: list[str] = []
            val: ast.AST | None = None
            if isinstance(node, ast.Assign):
                val = node.value
                targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and isinstance(
                node.target, ast.Name
            ):
                val = node.value
                targets = [node.target.id]
            if val is None or not targets:
                continue
            folded = _eval_static_strs(val, str_vars)
            if not folded:
                continue
            for name in targets:
                if len(str_vars[name]) >= 8:
                    continue
                before = len(str_vars[name])
                str_vars[name].update(folded)
                if len(str_vars[name]) != before:
                    changed = True
        if not changed:
            break
    return dict(str_vars)


def _expr_references_run_records(
    expr: ast.AST,
    str_vars: dict[str, set[str]] | None = None,
    aliases: set[str] | None = None,
) -> bool:
    """Return True if an AST expression references `run_records.jsonl` or `records_path`."""
    sv = str_vars or {}
    al = aliases or set()

    if any("run_records.jsonl" in s for s in _eval_static_strs(expr, sv)):
        return True
    if isinstance(expr, ast.Name):
        return expr.id == "records_path" or expr.id in al
    if isinstance(expr, ast.Attribute):
        if expr.attr == "records_path":
            return True
        if expr.attr in _NON_PATH_ATTRS:
            return False
        if expr.attr in _PATH_SELF_METHODS:
            return _expr_references_run_records(expr.value, sv, al)
        return False
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Div, ast.Add)):
        return _expr_references_run_records(expr.left, sv, al) or _expr_references_run_records(
            expr.right, sv, al
        )
    if isinstance(expr, ast.JoinedStr):
        for part in expr.values:
            if isinstance(part, ast.FormattedValue) and _expr_references_run_records(
                part.value, sv, al
            ):
                return True
        return False
    if isinstance(expr, ast.Call):
        fn = expr.func
        if isinstance(fn, ast.Name) and fn.id in _PATH_WRAPPER_NAMES:
            return any(_expr_references_run_records(arg, sv, al) for arg in expr.args)
        if isinstance(fn, ast.Attribute):
            if fn.attr in _PATH_WRAPPER_ATTRS:
                return any(_expr_references_run_records(arg, sv, al) for arg in expr.args)
            if fn.attr in _PATH_SELF_METHODS:
                return _expr_references_run_records(fn.value, sv, al)
            if fn.attr == "with_name":
                return any(_expr_references_run_records(arg, sv, al) for arg in expr.args)
        return False
    if isinstance(expr, ast.IfExp):
        return _expr_references_run_records(expr.body, sv, al) or _expr_references_run_records(
            expr.orelse, sv, al
        )
    return False


def _collect_run_records_aliases(tree: ast.AST, str_vars: dict[str, set[str]]) -> set[str]:
    """Track local variable aliases assigned from `run_records.jsonl` or `records_path`."""
    aliases: set[str] = set()
    for _ in range(6):
        changed = False
        for node in ast.walk(tree):
            targets: list[str] = []
            val: ast.AST | None = None
            if isinstance(node, ast.Assign):
                val = node.value
                targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and isinstance(
                node.target, ast.Name
            ):
                val = node.value
                targets = [node.target.id]
            if val is None or not targets:
                continue
            if _expr_references_run_records(val, str_vars, aliases):
                for name in targets:
                    if name not in aliases:
                        aliases.add(name)
                        changed = True
        if not changed:
            break
    return aliases


def _extract_open_mode(
    call: ast.Call,
    is_path_method: bool,
    str_vars: dict[str, set[str]] | None = None,
) -> tuple[bool, set[str]]:
    """Return `(mode_specified, static_mode_values)` from `open(...)` or `Path.open(...)`."""
    sv = str_vars or {}
    mode_arg_index = 0 if is_path_method else 1
    if len(call.args) > mode_arg_index:
        return True, _eval_static_strs(call.args[mode_arg_index], sv)
    for kw in call.keywords:
        if kw.arg == "mode":
            return True, _eval_static_strs(kw.value, sv)
    return False, set()


def _is_write_mode(mode: str | None) -> bool:
    if mode is None:
        return False
    return any(ch in mode for ch in ("w", "a", "x", "+"))


def _extract_open_file_arg(call: ast.Call) -> ast.AST | None:
    if call.args:
        return call.args[0]
    for kw in call.keywords:
        if kw.arg == "file":
            return kw.value
    return None


def _is_allowlisted_import_module(rel_posix: str, call: ast.Call) -> bool:
    allowed_targets = IMPORTLIB_ALLOWLIST.get(rel_posix)
    if not allowed_targets:
        return False
    if len(call.args) != 1 or call.keywords:
        return False
    arg0 = call.args[0]
    return isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) and arg0.value in allowed_targets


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

        # Rule 1: Fail closed on ANY module unregistered in ADR-020 MODULE_LAYERS
        src_layer_info = MODULE_LAYERS.get(mod_name)
        if src_layer_info is None:
            violations.append(
                Violation(
                    rule="rule1_unregistered_module",
                    file=rel_posix,
                    line=1,
                    detail=f"Unregistered module `{mod_name}` is not listed in ADR-020 MODULE_LAYERS",
                )
            )

        # Rule 1: Internal import DAG & layer inversion
        internal_targets = _extract_internal_targets(tree, mod_name, is_pkg_init, known_modules)
        for lineno, tgt_mod in internal_targets:
            if tgt_mod == mod_name:
                continue
            import_graph[mod_name].add(tgt_mod)
            tgt_layer_info = MODULE_LAYERS.get(tgt_mod)
            if tgt_layer_info is None:
                violations.append(
                    Violation(
                        rule="rule1_unregistered_module",
                        file=rel_posix,
                        line=lineno,
                        detail=f"Import of unregistered internal module `{tgt_mod}`",
                    )
                )
                continue
            if src_layer_info is None:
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

        # Pass A: Collect module aliases, imported names, static string constants, and path aliases
        sqlite_aliases: set[str] = {"sqlite3"}
        yaml_aliases: set[str] = {"yaml"}
        builtins_aliases: set[str] = {"builtins", "__builtins__"}
        os_aliases: set[str] = {"os"}
        subprocess_aliases: set[str] = {"subprocess"}
        importlib_aliases: set[str] = {"importlib"}
        io_aliases: set[str] = {"io"}

        imported_yaml_load: set[str] = set()
        imported_sqlite_connect: set[str] = set()
        imported_banned_exec: set[str] = set()
        imported_os_shell: set[str] = set()
        imported_subprocess_funcs: set[str] = set()
        imported_subprocess_shell_funcs: set[str] = set()
        imported_import_module: set[str] = set()
        imported_getattr: set[str] = {"getattr"}
        imported_open: set[str] = {"open"}

        str_vars = _collect_str_vars(tree)
        run_records_aliases = _collect_run_records_aliases(tree, str_vars)

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".")[0]
                    local_name = alias.asname or root_mod
                    if root_mod == "sqlite3":
                        sqlite_aliases.add(local_name)
                    elif root_mod == "yaml":
                        yaml_aliases.add(local_name)
                    elif root_mod == "builtins":
                        builtins_aliases.add(local_name)
                    elif root_mod == "os":
                        os_aliases.add(local_name)
                    elif root_mod == "subprocess":
                        subprocess_aliases.add(local_name)
                    elif root_mod == "importlib":
                        importlib_aliases.add(local_name)
                    elif root_mod == "io":
                        io_aliases.add(local_name)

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
                    bound = alias.asname or alias.name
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
                    if root_mod == "yaml" and (alias.name in BANNED_YAML_LOADERS or alias.name == "*"):
                        if alias.name != "*":
                            imported_yaml_load.add(bound)
                        violations.append(
                            Violation(
                                rule="rule4_unsafe_yaml_load",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Forbidden unsafe YAML import `from yaml import {alias.name}`; use yaml.safe_load",
                            )
                        )
                    if root_mod == "sqlite3" and not sqlite_allowed and alias.name in ("connect", "Connection", "*"):
                        if alias.name != "*":
                            imported_sqlite_connect.add(bound)
                        violations.append(
                            Violation(
                                rule="rule7_sqlite_connect",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Forbidden `from sqlite3 import {alias.name}` outside core/db.py",
                            )
                        )
                    if root_mod == "builtins":
                        if alias.name in BANNED_DIRECT_CALLS or alias.name == "*":
                            if alias.name != "*":
                                imported_banned_exec.add(bound)
                            violations.append(
                                Violation(
                                    rule="rule4_banned_exec",
                                    file=rel_posix,
                                    line=node.lineno,
                                    detail=f"Forbidden dynamic execution import `from builtins import {alias.name}`",
                                )
                            )
                        elif alias.name == "getattr":
                            imported_getattr.add(bound)
                        elif alias.name == "open":
                            imported_open.add(bound)
                    if root_mod == "io" and alias.name == "open":
                        imported_open.add(bound)
                    if root_mod == "os" and (alias.name in BANNED_OS_SHELL_FUNCS or alias.name == "*"):
                        if alias.name != "*":
                            imported_os_shell.add(bound)
                        violations.append(
                            Violation(
                                rule="rule5_shell_true",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Forbidden shell execution import `from os import {alias.name}`",
                            )
                        )
                    if root_mod == "subprocess":
                        if alias.name == "*":
                            violations.append(
                                Violation(
                                    rule="rule5_shell_true",
                                    file=rel_posix,
                                    line=node.lineno,
                                    detail="Forbidden wildcard `from subprocess import *`",
                                )
                            )
                        else:
                            if alias.name in SUBPROCESS_CALL_FUNCS:
                                imported_subprocess_funcs.add(bound)
                            if alias.name in BANNED_SUBPROCESS_SHELL_FUNCS:
                                imported_subprocess_shell_funcs.add(bound)
                                violations.append(
                                    Violation(
                                        rule="rule5_shell_true",
                                        file=rel_posix,
                                        line=node.lineno,
                                        detail=f"Forbidden shell subprocess import `from subprocess import {alias.name}`",
                                    )
                                )
                    if root_mod == "importlib" and alias.name in ("import_module", "__import__", "*"):
                        if alias.name != "*":
                            imported_import_module.add(bound)
                        if rel_posix not in IMPORTLIB_ALLOWLIST or alias.name != "import_module":
                            violations.append(
                                Violation(
                                    rule="rule4_dynamic_import",
                                    file=rel_posix,
                                    line=node.lineno,
                                    detail=f"Forbidden dynamic import `from {mod_str} import {alias.name}`",
                                )
                            )

        # Pass B: Enforce Rules 2-8 with full alias & constant tables populated
        for node in ast.walk(tree):
            # Rule 2: C9 symbols, literal "l15-c9", and folded/f-string constructions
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
                elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                    folded_bin = _eval_static_strs(node, str_vars)
                    if C9_GUARDED_LITERAL in folded_bin:
                        violations.append(
                            Violation(
                                rule="rule2_c9_chokepoint",
                                file=rel_posix,
                                line=node.lineno,
                                detail='Forbidden constructed string literal "l15-c9" outside C9 chokepoint',
                            )
                        )
                    elif (
                        isinstance(node.left, ast.Constant)
                        and isinstance(node.left.value, str)
                        and "l15-" in node.left.value
                    ):
                        violations.append(
                            Violation(
                                rule="rule2_c9_chokepoint",
                                file=rel_posix,
                                line=node.lineno,
                                detail='Forbidden dynamic "l15-..." concatenation outside C9 chokepoint',
                            )
                        )
                elif isinstance(node, ast.JoinedStr):
                    folded_fstr = _eval_static_strs(node, str_vars)
                    if C9_GUARDED_LITERAL in folded_fstr:
                        violations.append(
                            Violation(
                                rule="rule2_c9_chokepoint",
                                file=rel_posix,
                                line=node.lineno,
                                detail='Forbidden f-string constructing "l15-c9" outside C9 chokepoint',
                            )
                        )
                    elif any(isinstance(v, ast.FormattedValue) for v in node.values) and any(
                        isinstance(v, ast.Constant) and isinstance(v.value, str) and "l15-" in v.value
                        for v in node.values
                    ):
                        violations.append(
                            Violation(
                                rule="rule2_c9_chokepoint",
                                file=rel_posix,
                                line=node.lineno,
                                detail='Forbidden dynamic f-string constructing "l15-..." role outside C9 chokepoint',
                            )
                        )

            # Rule 4: Subscript access to __builtins__["eval"] etc.
            if (
                isinstance(node, ast.Subscript)
                and isinstance(node.value, ast.Name)
                and node.value.id in builtins_aliases
            ):
                keys = _eval_static_strs(node.slice, str_vars)
                for bad_key in sorted(keys & BANNED_DIRECT_CALLS):
                    violations.append(
                        Violation(
                            rule="rule4_banned_exec",
                            file=rel_posix,
                            line=node.lineno,
                            detail=f"Banned dynamic execution lookup `{node.value.id}[{bad_key!r}]`",
                        )
                    )

            # Calls (Rules 2, 3, 4, 5, 7, 8)
            if isinstance(node, ast.Call):
                func = node.func

                # Rule 2: "".join(["l15", "-", "c9"])
                if (
                    not c9_allowed
                    and isinstance(func, ast.Attribute)
                    and func.attr == "join"
                    and C9_GUARDED_LITERAL in _eval_static_strs(node, str_vars)
                ):
                    violations.append(
                        Violation(
                            rule="rule2_c9_chokepoint",
                            file=rel_posix,
                            line=node.lineno,
                            detail='Forbidden `.join(...)` constructing "l15-c9" outside C9 chokepoint',
                        )
                    )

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

                # Rules 2/3/4/5/7: getattr(...) dynamic indirection bypasses
                is_getattr_call = (isinstance(func, ast.Name) and func.id in imported_getattr) or (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and func.value.id in builtins_aliases
                    and func.attr == "getattr"
                )
                if is_getattr_call and len(node.args) >= 2:
                    attr_names = _eval_static_strs(node.args[1], str_vars)
                    if not put_pipeline_allowed and "put_pipeline" in attr_names:
                        violations.append(
                            Violation(
                                rule="rule3_put_pipeline_bypass",
                                file=rel_posix,
                                line=node.lineno,
                                detail='Forbidden `getattr(..., "put_pipeline")` bypass outside core/es_access.py and adapters/',
                            )
                        )
                    if not c9_allowed:
                        for sym in sorted(attr_names & C9_GUARDED_SYMBOLS):
                            violations.append(
                                Violation(
                                    rule="rule2_c9_chokepoint",
                                    file=rel_posix,
                                    line=node.lineno,
                                    detail=f"Forbidden `getattr(..., {sym!r})` outside C9 chokepoint",
                                )
                            )
                    if "import_module" in attr_names and rel_posix not in IMPORTLIB_ALLOWLIST:
                        violations.append(
                            Violation(
                                rule="rule4_dynamic_import",
                                file=rel_posix,
                                line=node.lineno,
                                detail='Forbidden `getattr(..., "import_module")` dynamic import bypass',
                            )
                        )
                    for bad_exec in sorted(attr_names & BANNED_DIRECT_CALLS):
                        violations.append(
                            Violation(
                                rule="rule4_banned_exec",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Forbidden `getattr(..., {bad_exec!r})` dynamic execution bypass",
                            )
                        )
                    if (
                        not sqlite_allowed
                        and isinstance(node.args[0], ast.Name)
                        and node.args[0].id in sqlite_aliases
                        and (attr_names & {"connect", "Connection"})
                    ):
                        violations.append(
                            Violation(
                                rule="rule7_sqlite_connect",
                                file=rel_posix,
                                line=node.lineno,
                                detail="Forbidden `getattr(sqlite3, ...)` outside core/db.py",
                            )
                        )
                    if (
                        isinstance(node.args[0], ast.Name)
                        and node.args[0].id in os_aliases
                        and (attr_names & BANNED_OS_SHELL_FUNCS)
                    ):
                        violations.append(
                            Violation(
                                rule="rule5_shell_true",
                                file=rel_posix,
                                line=node.lineno,
                                detail="Forbidden `getattr(os, ...)` shell execution bypass",
                            )
                        )
                    if (
                        isinstance(node.args[0], ast.Name)
                        and node.args[0].id in yaml_aliases
                        and (attr_names & BANNED_YAML_LOADERS)
                    ):
                        violations.append(
                            Violation(
                                rule="rule4_unsafe_yaml_load",
                                file=rel_posix,
                                line=node.lineno,
                                detail="Forbidden `getattr(yaml, ...)` unsafe YAML loader bypass",
                            )
                        )

                # Rule 4: importlib.import_module(...)
                is_import_module_call = (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and func.value.id in importlib_aliases
                    and func.attr in ("import_module", "__import__")
                ) or (isinstance(func, ast.Name) and func.id in imported_import_module)
                if is_import_module_call and not _is_allowlisted_import_module(rel_posix, node):
                    violations.append(
                        Violation(
                            rule="rule4_dynamic_import",
                            file=rel_posix,
                            line=node.lineno,
                            detail="Forbidden dynamic import `importlib.import_module(...)` outside allowlisted lazy CLI __getattr__",
                        )
                    )

                # Rule 4: eval / exec / compile / __import__ / yaml unsafe loaders
                if isinstance(func, ast.Name) and (
                    func.id in BANNED_DIRECT_CALLS or func.id in imported_banned_exec
                ):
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
                elif isinstance(func, ast.Name) and func.id in imported_sqlite_connect and not sqlite_allowed:
                    violations.append(
                        Violation(
                            rule="rule7_sqlite_connect",
                            file=rel_posix,
                            line=node.lineno,
                            detail=f"Direct `{func.id}(...)` SQLite connection forbidden outside core/db.py",
                        )
                    )
                elif isinstance(func, ast.Name) and (
                    func.id in imported_os_shell or func.id in imported_subprocess_shell_funcs
                ):
                    violations.append(
                        Violation(
                            rule="rule5_shell_true",
                            file=rel_posix,
                            line=node.lineno,
                            detail=f"Forbidden shell command execution call `{func.id}(...)`",
                        )
                    )
                elif isinstance(func, ast.Attribute):
                    if (
                        isinstance(func.value, ast.Name)
                        and func.value.id in builtins_aliases
                        and func.attr in BANNED_DIRECT_CALLS
                    ):
                        violations.append(
                            Violation(
                                rule="rule4_banned_exec",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Banned dynamic execution call `{func.value.id}.{func.attr}(...)`",
                            )
                        )
                    if (
                        isinstance(func.value, ast.Name)
                        and func.value.id in yaml_aliases
                        and func.attr in BANNED_YAML_LOADERS
                    ):
                        violations.append(
                            Violation(
                                rule="rule4_unsafe_yaml_load",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Banned `{func.value.id}.{func.attr}(...)`; use yaml.safe_load",
                            )
                        )
                    # Rule 7: sqlite3.connect / sqlite3.Connection outside core/db.py
                    if (
                        not sqlite_allowed
                        and isinstance(func.value, ast.Name)
                        and func.value.id in sqlite_aliases
                        and func.attr in ("connect", "Connection")
                    ):
                        violations.append(
                            Violation(
                                rule="rule7_sqlite_connect",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Direct `{func.value.id}.{func.attr}(...)` forbidden outside core/db.py",
                            )
                        )
                    # Rule 5: os.system / os.popen / subprocess.getoutput / subprocess.getstatusoutput
                    if (
                        isinstance(func.value, ast.Name)
                        and func.value.id in os_aliases
                        and func.attr in BANNED_OS_SHELL_FUNCS
                    ):
                        violations.append(
                            Violation(
                                rule="rule5_shell_true",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Forbidden shell execution call `{func.value.id}.{func.attr}(...)`",
                            )
                        )
                    if (
                        isinstance(func.value, ast.Name)
                        and func.value.id in subprocess_aliases
                        and func.attr in BANNED_SUBPROCESS_SHELL_FUNCS
                    ):
                        violations.append(
                            Violation(
                                rule="rule5_shell_true",
                                file=rel_posix,
                                line=node.lineno,
                                detail=f"Forbidden shell execution call `{func.value.id}.{func.attr}(...)`",
                            )
                        )

                # Rule 5: Non-False shell= keyword AND **kwargs unpacking on subprocess.* calls
                is_subprocess_call = (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and func.value.id in subprocess_aliases
                ) or (isinstance(func, ast.Name) and func.id in imported_subprocess_funcs)
                for kw in node.keywords:
                    if kw.arg == "shell" and not (
                        isinstance(kw.value, ast.Constant) and kw.value.value is False
                    ):
                        violations.append(
                            Violation(
                                rule="rule5_shell_true",
                                file=rel_posix,
                                line=node.lineno,
                                detail="Forbidden non-False `shell=` argument in subprocess/command call",
                            )
                        )
                    elif kw.arg is None and is_subprocess_call:
                        violations.append(
                            Violation(
                                rule="rule5_shell_true",
                                file=rel_posix,
                                line=node.lineno,
                                detail="Forbidden `**kwargs` splat in subprocess call (could inject `shell=True`)",
                            )
                        )

                # Rule 8: run_records.jsonl writes (direct & local-alias tracked)
                is_builtin_open = (isinstance(func, ast.Name) and func.id in imported_open) or (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and func.value.id in (builtins_aliases | io_aliases)
                    and func.attr == "open"
                )
                if is_builtin_open:
                    file_arg = _extract_open_file_arg(node)
                    if file_arg is not None and _expr_references_run_records(
                        file_arg, str_vars, run_records_aliases
                    ):
                        mode_specified, mode_vals = _extract_open_mode(
                            node, is_path_method=False, str_vars=str_vars
                        )
                        if not outbox_file:
                            if mode_specified and (
                                not mode_vals or any(_is_write_mode(m) for m in mode_vals)
                            ):
                                violations.append(
                                    Violation(
                                        rule="rule8_run_records_write",
                                        file=rel_posix,
                                        line=node.lineno,
                                        detail="Only core/outbox.py may open run_records.jsonl for writing",
                                    )
                                )
                        elif mode_specified:
                            for m in sorted(mode_vals):
                                if _is_write_mode(m) and "b" not in m:
                                    violations.append(
                                        Violation(
                                            rule="rule8_run_records_binary_only",
                                            file=rel_posix,
                                            line=node.lineno,
                                            detail=f"core/outbox.py must open run_records.jsonl in binary mode, got {m!r}",
                                        )
                                    )
                elif isinstance(func, ast.Attribute) and _expr_references_run_records(
                    func.value, str_vars, run_records_aliases
                ):
                    if func.attr == "open":
                        mode_specified, mode_vals = _extract_open_mode(
                            node, is_path_method=True, str_vars=str_vars
                        )
                        if not outbox_file:
                            if mode_specified and (
                                not mode_vals or any(_is_write_mode(m) for m in mode_vals)
                            ):
                                violations.append(
                                    Violation(
                                        rule="rule8_run_records_write",
                                        file=rel_posix,
                                        line=node.lineno,
                                        detail="Only core/outbox.py may open run_records.jsonl for writing",
                                    )
                                )
                        elif mode_specified:
                            for m in sorted(mode_vals):
                                if _is_write_mode(m) and "b" not in m:
                                    violations.append(
                                        Violation(
                                            rule="rule8_run_records_binary_only",
                                            file=rel_posix,
                                            line=node.lineno,
                                            detail=f"core/outbox.py must open run_records.jsonl in binary mode, got {m!r}",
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
