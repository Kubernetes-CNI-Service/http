#!/usr/bin/env python3
"""Cross-script ordering contracts for Monitor-governed identity writers."""

from __future__ import annotations

import argparse
import ast
import copy
from contextlib import contextmanager
import hashlib
import importlib.util
import io
import itertools
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import weakref

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if os.fspath(TOOLS) not in sys.path:
    sys.path.insert(0, os.fspath(TOOLS))
from deployment_lock import DeploymentLockError
from test_cases.ns1_monitor_stop_source_layer import restore_ns1_runtime_tree
from test_cases.ns2_load_report_source_layer import _restore as _restore_reviewed_source_regions
from test_cases.ns3_load_report_source_layer import LOAD_REGIONS as _NS3_REVIEWED_LOAD_REGIONS
from test_cases.ns3_load_report_source_layer import restore_ns3_load_report_trees


def load_module(name: str, relative: str):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


@contextmanager
def private_dhcp_output_paths(module, root: Path):
    """Route every transaction target to one disposable fixture directory."""
    parent = root / "dhcp-output"
    parent.mkdir(mode=0o700)
    names = ("OUTPUT_CONF", "OUTPUT_ETH", "OUTPUT_IB", "OUTPUT_NVL", "OUTPUT_MANIFEST")
    replacements = {
        name: os.fspath(parent / Path(getattr(module, name)).name)
        for name in names
    }
    with mock.patch.multiple(module, **replacements):
        yield parent


def function_node(relative: str, function_name: str) -> ast.FunctionDef:
    tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == function_name:
            return node
    raise AssertionError(f"missing function {function_name} in {relative}")


def _tracked_production_python_paths(root: Path) -> tuple[Path, ...]:
    """Use the exact indexed production source set, not ignored worktrees."""
    result = subprocess.run(
        ["git", "-C", os.fspath(root), "ls-files", "--cached", "--full-name",
         "-z", "--", "*.py"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    paths = []
    for entry in result.stdout.split(b"\0"):
        if not entry:
            continue
        relative = Path(os.fsdecode(entry))
        if relative.parts[0] in {"test_cases", ".git"}:
            continue
        paths.append(root / relative)
    return tuple(paths)


def _assert_governed_writer_is_classified(
    relative: str, discovered: set[str], external_hits: set[tuple[str, str]],
    native_entries: dict[str, tuple[str, set[str] | None]],
) -> None:
    if relative not in native_entries:
        raise AssertionError(
            f"unclassified governed mutation sink in {relative}: "
            f"local={discovered}, imported={external_hits}"
        )


# LR writes private records, not Monitor authorities. Check destinations and
# ordering as well as the ordinary full-tree sink scan, not local spellings.
def _lr_receipt_writes_bound(store: ast.Module, load: ast.Module) -> bool:
    main = next(n for n in load.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    order = ("acquire_deployment_lock", "load_record_store.begin", "stop_native_ztp_monitors",
             "confirm_service_start", "_apply_current_native_h4", "finish", "release_deployment_lock")
    sites = sorted((n for n in ast.walk(main) if isinstance(n, ast.Call)), key=lambda n: n.lineno)
    selected = []
    for n in sites:
        name = "finish" if isinstance(n.func, ast.Attribute) and n.func.attr == "finish" else ast.unparse(n.func)
        if name in order:
            selected.append((name, n))
    if tuple(name for name, _ in selected) != order:
        return False
    finish, release = selected[-2][1], selected[-1][1]
    if not any({finish, release} <= {n for s in t.finalbody for n in ast.walk(s)}
               for t in ast.walk(main) if isinstance(t, ast.Try)):
        return False

    calls = [n for n in ast.walk(store) if isinstance(n, ast.Call)]
    directories = sorted((getattr(n.args[0], "attr", ""), ast.literal_eval(n.args[1]), ast.literal_eval(n.args[2]))
                         for n in calls if ast.unparse(n.func) == "directory")
    if directories != [("out", "load-records", 0o700), ("proj", "99-output-ztp", 0o755)]:
        return False
    constants = {n.value for n in ast.walk(store) if isinstance(n, ast.Constant)}
    if not {"current_success.json", "attempt-", ".json", ".lr-", ".tmp"} <= constants:
        return False
    # Derive leaf bindings from the method signature and each call's receiver.
    put = next(n for n in ast.walk(store) if isinstance(n, ast.FunctionDef) and n.name == "put")
    destination = put.args.args[1].arg
    puts = sorted((n for n in calls if isinstance(n.func, ast.Attribute) and n.func.attr == "put"),
                  key=lambda n: n.lineno)
    if len(puts) != 4:
        return False
    finished, promote, abandon, started = puts
    if (any(ast.unparse(c.args[0]) != ast.unparse(c.func.value) + ".name" for c in (finished, started))
            or ast.unparse(promote.args[0]) != "SUCCESS" or not isinstance(abandon.args[0], ast.Name)):
        return False
    scratch = [ast.unparse(n.targets[0]) for n in put.body if isinstance(n, ast.Assign)
               and ast.unparse(n.value) == "'.lr-' + secrets.token_hex(16) + '.tmp'"]
    if len(scratch) != 1:
        return False
    tmp, = scratch
    # Bind cleanup to the created temporary and the actual loop fields for
    # (leaf, stat) leftovers and (sequence, leaf, row) expired attempts.
    cleanup = {n: tmp for n in ast.walk(put) if isinstance(n, ast.Call) and ast.unparse(n.func) == "os.unlink"}
    groups = {len(c.args[0].elts): ast.unparse(c.func.value) for c in calls
              if isinstance(c.func, ast.Attribute) and c.func.attr == "append" and isinstance(c.args[0], ast.Tuple)}
    for loop in ast.walk(store):
        if not isinstance(loop, ast.For) or not isinstance(loop.target, ast.Tuple):
            continue
        fields = loop.target.elts
        for n in ast.walk(loop):
            if isinstance(n, ast.Call) and ast.unparse(n.func) == "os.unlink":
                source = groups.get(2) if len(fields) == 2 else f"sorted({groups.get(3)})[:-19]"
                if len(fields) not in (2, 3) or ast.unparse(loop.iter) != source:
                    return False
                cleanup[n] = ast.unparse(fields[-2])
    seen = []
    for call in calls:
        op = ast.unparse(call.func)
        if op == "os.open":
            if not any(isinstance(f, ast.Attribute) and f.attr in
                       {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"} for f in ast.walk(call.args[1])):
                continue
            flags = {f.attr for f in ast.walk(call.args[1]) if isinstance(f, ast.Attribute)}
            if (ast.unparse(call.args[0]) != tmp
                    or flags != {"O_WRONLY", "O_CREAT", "O_EXCL", "O_NOFOLLOW", "O_CLOEXEC"}
                    or len(call.args) != 3 or ast.literal_eval(call.args[2]) != 0o600):
                return False
        elif op == "os.replace":
            if [ast.unparse(a) for a in call.args] != [tmp, destination]:
                return False
        elif op == "os.unlink":
            if len(call.args) != 1 or ast.unparse(call.args[0]) != cleanup.get(call):
                return False
        elif op not in {"os.mkdir", "os.remove", "os.rename", "os.link", "os.symlink"}:
            continue
        seen.append(op)
        if op == "os.mkdir":
            if len(call.args) != 2 or [k.arg for k in call.keywords] != ["dir_fd"]:
                return False
        else:
            fields = {"src_dir_fd", "dst_dir_fd"} if op == "os.replace" else {"dir_fd"}
            if fields != {k.arg for k in call.keywords if isinstance(k.value, ast.Attribute) and k.value.attr == "fd"}:
                return False
    return sorted(seen) == ["os.mkdir", "os.open", "os.replace", "os.unlink", "os.unlink", "os.unlink"]


def first_call_line(function: ast.FunctionDef, name: str) -> int:
    matches = []
    for node in ast.walk(function):
        if not isinstance(node, ast.Call):
            continue
        called = node.func
        if isinstance(called, ast.Name) and called.id == name:
            matches.append(node.lineno)
        elif isinstance(called, ast.Attribute) and called.attr == name:
            matches.append(node.lineno)
    if not matches:
        raise AssertionError(f"{function.name} does not call {name}")
    return min(matches)


def deployment_lock_scope(function: ast.FunctionDef) -> ast.With:
    for node in ast.walk(function):
        if not isinstance(node, ast.With):
            continue
        for item in node.items:
            context = item.context_expr
            if not isinstance(context, ast.Call):
                continue
            called = context.func
            if ((isinstance(called, ast.Name) and called.id == "deployment_lock")
                    or (isinstance(called, ast.Attribute)
                        and called.attr == "deployment_lock")):
                return node
    raise AssertionError(f"{function.name} does not hold deployment_lock")


def call_names(node: ast.AST) -> set[str]:
    result = set()
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        if isinstance(child.func, ast.Name):
            result.add(child.func.id)
        elif isinstance(child.func, ast.Attribute):
            result.add(child.func.attr)
    return result


GOVERNED_AUTHORITY_NAMES = {
    "01-global.yaml", "02-devices_config.csv", "p2p-air.json",
    "current-release.json",
}
MUTATION_CALL_NAMES = {
    "replace", "rename", "copy", "copy2", "copyfile", "move",
    "copytree", "renames", "unlink", "symlink", "symlink_to",
    "link",
    "write_text", "write_bytes", "touch", "truncate",
}
_GOVERNED_SCRIPT_BASENAMES: set[str] | None = None
_GENERIC_MUTATION_SUMMARY_CACHE = weakref.WeakKeyDictionary()


def called_name(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


def _owned_function_definitions(tree: ast.AST) -> dict[ast.AST, tuple[ast.AST, tuple[ast.AST, ...]]]:
    """Keep original definitions and lexical owners; presence is not authority."""
    definitions = {}
    scope_types = (
        ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda,
    )

    def visit(node, owners):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node in definitions:
                raise AssertionError("WDISC_UNRESOLVED: shared function definition AST")
            definitions[node] = (tree, owners)
        child_owners = owners + (node,) if isinstance(node, scope_types) else owners
        for child in ast.iter_child_nodes(node):
            visit(child, child_owners)

    visit(tree, ())
    return definitions


def _owned_function_labels(owned) -> dict[ast.AST, str]:
    """Use the same original-definition label in discovery and call consumers."""
    counts = {}
    for function in owned:
        counts[function.name] = counts.get(function.name, 0) + 1
    return {
        function: function.name if counts[function.name] == 1 else (
            '.'.join(getattr(owner, 'name', '<module>') for owner in owners)
            + '.' + function.name + '@' + str(function.lineno)
        )
        for function, (_source, owners) in owned.items()
    }


def production_functions(tree: ast.AST) -> dict[str, ast.AST]:
    """Project unique direct module declarations, not same-named owned methods."""
    by_name = {}
    if isinstance(tree, ast.Module):
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                by_name.setdefault(node.name, []).append(node)
    return {
        name: nodes[0] for name, nodes in by_name.items() if len(nodes) == 1
    }


def _walk_local_scope(root: ast.AST):
    """Walk one function body without borrowing nested-function locals."""
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        children = list(ast.iter_child_nodes(node))
        if node is not root and isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef),
        ):
            continue
        stack.extend(reversed(children))


def _keyword_argument(call: ast.Call, *names: str) -> ast.AST | None:
    return next(
        (keyword.value for keyword in call.keywords if keyword.arg in names),
        None,
    )


def _argument(
    call: ast.Call, index: int, *keyword_names: str,
) -> ast.AST | None:
    if index < len(call.args):
        return call.args[index]
    return _keyword_argument(call, *keyword_names)


def _static_integer(
    expression: ast.AST | None, constants: dict[str, int] | None = None,
) -> int | None:
    if isinstance(expression, ast.Name):
        return (constants or {}).get(expression.id)
    if isinstance(expression, ast.Constant) and isinstance(expression.value, int):
        return expression.value
    if (
        isinstance(expression, ast.Attribute)
        and isinstance(expression.value, ast.Name)
        and expression.value.id == "os"
        and expression.attr.startswith("O_")
    ):
        value = getattr(os, expression.attr, None)
        return value if isinstance(value, int) else None
    if (
        isinstance(expression, ast.Call)
        and isinstance(expression.func, ast.Name)
        and expression.func.id == "getattr"
        and len(expression.args) >= 2
        and isinstance(expression.args[0], ast.Name)
        and expression.args[0].id == "os"
        and isinstance(expression.args[1], ast.Constant)
        and isinstance(expression.args[1].value, str)
        and expression.args[1].value.startswith("O_")
    ):
        fallback = _static_integer(
            expression.args[2] if len(expression.args) > 2 else None,
            constants,
        )
        value = getattr(os, expression.args[1].value, fallback)
        return value if isinstance(value, int) else None
    if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.BitOr):
        left = _static_integer(expression.left, constants)
        right = _static_integer(expression.right, constants)
        return None if left is None or right is None else left | right
    return None


def _function_static_integers(function: ast.AST) -> dict[str, int]:
    constants: dict[str, int] = {}
    conflicted: set[str] = set()
    changed = True
    while changed:
        changed = False
        for assignment in (
            node for node in _walk_local_scope(function)
            if isinstance(node, (ast.Assign, ast.AnnAssign))
        ):
            if assignment.value is None:
                continue
            value = _static_integer(assignment.value, constants)
            if value is None:
                continue
            targets = (
                assignment.targets if isinstance(assignment, ast.Assign)
                else [assignment.target]
            )
            for target in targets:
                for target_name in _assigned_names(target):
                    if target_name in conflicted:
                        continue
                    if target_name not in constants:
                        constants[target_name] = value
                        changed = True
                    elif constants[target_name] != value:
                        constants.pop(target_name)
                        conflicted.add(target_name)
                        changed = True
    return constants


_CLOSURE_REFLECTION_NAMES = frozenset({
    "__closure__", "__code__", "cell_contents", "f_locals", "PyFrame_LocalsToFast",
    "PyCell_Set", "__setattr__", "__delattr__", "__getattribute__", "__dict__",
    "__builtins__", "__import__", "builtins", "get_referents", "get_referrers",
})
_CLOSURE_DYNAMIC_SCOPE_NAMES = frozenset({"globals", "vars", "exec", "eval", "compile"})
_CLOSURE_ATTRIBUTE_FUNCTIONS = frozenset({"setattr", "delattr", "getattr"})
_CLOSURE_MODULES_MUTATORS = frozenset({
    "update", "setdefault", "pop", "popitem", "clear", "__setitem__", "__delitem__",
})


def _os_flag_loop_name(scope: ast.AST, name: ast.AST) -> bool:
    """Whether ``name`` provably ranges over literal ``"O_*"`` strings in ``scope``.

    Only one shape qualifies: the name's single binding in the whole scope
    subtree is the target of a ``for`` in this scope over a tuple or list of
    string constants that all start with ``O_``.
    """
    if not isinstance(name, ast.Name) or _subtree_binding_counts(scope).get(name.id) != 1:
        return False
    return any(
        isinstance(node, ast.For) and isinstance(node.target, ast.Name)
        and node.target.id == name.id
        and isinstance(node.iter, (ast.Tuple, ast.List)) and node.iter.elts
        and all(
            isinstance(item, ast.Constant) and isinstance(item.value, str)
            and item.value.startswith("O_")
            for item in node.iter.elts
        )
        for node in _walk_local_scope(scope)
    )


def _closure_resolution_withdrawn(tree: ast.AST) -> bool:
    """Whether the module contains a spelled form that could change ``os``,
    ``getattr`` or a closure cell at runtime.

    This is a syntactic withdrawal list, not a complete effect analysis. It
    withdraws closure resolution for the whole module on any of:

    * a reflection name (closure cell, code object, frame locals, attribute
      dunders, ``__builtins__``/``__import__``/``builtins``, ``gc`` referents)
      as an attribute, a name or a string constant;
    * ``globals``/``vars``/``exec``/``eval``/``compile`` named anywhere;
    * ``import builtins`` or ``from builtins import ...``;
    * ``global``/``nonlocal`` of ``os`` or ``getattr``;
    * an attribute store or delete on ``os`` (any depth), of an ``O_*``
      attribute on any receiver, or of ``getattr``/``setattr``/``delattr``;
    * a subscript store or delete on ``<anything>.modules`` or a mutating
      method call on it (``sys.modules`` and its aliases);
    * ``setattr``/``delattr``/``getattr`` named other than as a call, or
      called with a non-constant attribute name (a starred argument in
      that position is non-constant);
      ``setattr``/``delattr`` on ``os``, of an ``O_*`` name or of one of the
      three functions. The one non-constant name allowed is
      ``getattr(os, NAME, ...)`` where ``NAME`` provably ranges over literal
      ``"O_*"`` strings (``_os_flag_loop_name``): a read of a flag constant.
    """
    called = {
        id(node.func) for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and (
            node.id in _CLOSURE_REFLECTION_NAMES or node.id in _CLOSURE_DYNAMIC_SCOPE_NAMES
            or (node.id in _CLOSURE_ATTRIBUTE_FUNCTIONS and id(node) not in called)
        ):
            return True
        if isinstance(node, ast.Attribute) and node.attr in _CLOSURE_REFLECTION_NAMES:
            return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and (
            node.value in _CLOSURE_REFLECTION_NAMES
        ):
            return True
        if isinstance(node, ast.Import) and any(
            alias.name.split(".")[0] == "builtins" for alias in node.names
        ):
            return True
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "builtins":
            return True
        if isinstance(node, (ast.Global, ast.Nonlocal)) and {"os", "getattr"} & set(node.names):
            return True
        if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(
            node.ctx, (ast.Store, ast.Del),
        ):
            receiver = node.value
            while isinstance(receiver, (ast.Attribute, ast.Subscript)):
                receiver = receiver.value
            if isinstance(node, ast.Attribute) and (
                (isinstance(receiver, ast.Name) and receiver.id == "os")
                or node.attr.startswith("O_") or node.attr in _CLOSURE_ATTRIBUTE_FUNCTIONS
            ):
                return True
            if (
                isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute)
                and node.value.attr == "modules"
            ):
                return True
        if (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in _CLOSURE_MODULES_MUTATORS
            and isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "modules"
        ):
            return True
    scopes = [tree] + [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef))
    ]
    for scope in scopes:
        for node in _walk_local_scope(scope):
            if not (
                isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in _CLOSURE_ATTRIBUTE_FUNCTIONS
            ):
                continue
            target = node.args[0] if node.args else None
            name = node.args[1] if len(node.args) > 1 else None
            constant = isinstance(name, ast.Constant) and isinstance(name.value, str)
            if node.func.id == "getattr":
                if not constant and not (
                    isinstance(target, ast.Name) and target.id == "os"
                    and _os_flag_loop_name(scope, name)
                ):
                    return True
                continue
            if not constant or (
                isinstance(target, ast.Name) and target.id == "os"
            ) or name.value.startswith("O_") or name.value in _CLOSURE_ATTRIBUTE_FUNCTIONS:
                return True
    return False


def _subtree_binding_counts(root: ast.AST) -> dict[str, int]:
    """Count every syntactic binding of each name anywhere below ``root``.

    Unlike ``_source_scope_bindings`` this deliberately crosses nested
    definitions, defaults, decorators, annotations and comprehensions, so a
    walrus or parameter in any of those positions is never invisible.
    """
    counts: dict[str, int] = {}

    def add(name) -> None:
        if isinstance(name, str):
            counts[name] = counts.get(name, 0) + 1

    for node in ast.walk(root):
        if isinstance(node, ast.arg):
            add(node.arg)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            add(node.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            add(node.name)
        elif isinstance(node, ast.ExceptHandler):
            add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for name in node.names:
                add(name)
        elif type(node).__name__ in {"MatchAs", "MatchStar", "MatchMapping"}:
            add(getattr(node, "name", None))
            add(getattr(node, "rest", None))
    return counts


def _portable_open_flags(expression: ast.AST) -> int | None:
    """Evaluate only named ``os.O_*`` flags, zero-fallback getattr and ``|``.

    A bare integer or a non-zero getattr fallback is host-ABI dependent (the
    proof runs on macOS, production on Linux), so it never resolves here.
    """
    if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.BitOr):
        left = _portable_open_flags(expression.left)
        right = _portable_open_flags(expression.right)
        return None if left is None or right is None else left | right
    if (
        isinstance(expression, ast.Attribute)
        and isinstance(expression.value, ast.Name) and expression.value.id == "os"
        and expression.attr.startswith("O_")
    ):
        return _static_integer(expression)
    if (
        isinstance(expression, ast.Call)
        and isinstance(expression.func, ast.Name) and expression.func.id == "getattr"
        and len(expression.args) == 3 and not expression.keywords
        and isinstance(expression.args[0], ast.Name) and expression.args[0].id == "os"
        and isinstance(expression.args[1], ast.Constant)
        and isinstance(expression.args[1].value, str)
        and expression.args[1].value.startswith("O_")
        and isinstance(expression.args[2], ast.Constant)
        and type(expression.args[2].value) is int and expression.args[2].value == 0
    ):
        return _static_integer(expression)
    return None


def _open_flag_names(function: ast.AST) -> set[str]:
    """Names read by the flags argument of any ``open`` call in this scope."""
    names = set()
    for call in _walk_local_scope(function):
        if not isinstance(call, ast.Call) or called_name(call) != "open":
            continue
        flags = _argument(call, 1, "flags")
        if flags is not None:
            names.update(
                node.id for node in ast.walk(flags) if isinstance(node, ast.Name)
            )
    return names


def _closure_static_integers(
    function: ast.AST, owners: tuple[ast.AST, ...], tree: ast.AST, wanted: set[str],
) -> dict[str, int]:
    """Resolve open flags a nested definition reads from its enclosing functions.

    A wanted name resolves only when, in the whole outermost enclosing
    function (nested definitions, defaults, decorators, annotations and
    comprehensions included), it is bound exactly once, by one plain
    assignment in an enclosing function on an unbroken function-only chain,
    to named ``os.O_*`` flags (see ``_portable_open_flags``). The values are
    computed with this host's ``os`` module and builtin ``getattr``; that
    trust is bounded syntactically, not proved: the module must bind ``os``
    by one plain ``import os`` and never bind ``getattr`` or ``*``, the
    outermost function must bind neither, and the module must contain none of
    the forms ``_closure_resolution_withdrawn`` lists. Class scopes, module
    globals and every other shape stay unresolved, so the caller keeps
    failing closed.
    """
    chain = []
    for owner in owners:
        if chain or isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
            chain.append(owner)
    if not chain or not wanted or any(
        not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)) for owner in chain
    ):
        return {}
    if _closure_resolution_withdrawn(tree):
        return {}
    module_bindings = _source_scope_bindings(tree)
    os_bindings = module_bindings.get("os", ())
    if (
        len(os_bindings) != 1 or os_bindings[0][0] != "import"
        or os_bindings[0][1].name != "os" or os_bindings[0][1].asname is not None
        or module_bindings.get("getattr") or module_bindings.get("*")
    ):
        return {}
    counts = _subtree_binding_counts(chain[0])
    if counts.get("os") or counts.get("getattr"):
        return {}
    captured: dict[str, int] = {}
    for name in sorted(wanted):
        if counts.get(name) != 1:
            continue
        owner = next(
            (scope for scope in reversed(chain) if _source_scope_bindings(scope).get(name)),
            None,
        )
        if owner is None:
            continue
        entries = _source_scope_bindings(owner)[name]
        if len(entries) != 1 or entries[0][0] != "store":
            continue
        values = [
            node.value for node in _walk_local_scope(owner)
            if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and node.targets[0] is entries[0][1])
            or (isinstance(node, ast.AnnAssign) and node.target is entries[0][1]
                and node.value is not None)
        ]
        value = _portable_open_flags(values[0]) if len(values) == 1 else None
        if value is not None:
            captured[name] = value
    return captured


def _mutation_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in {"os", "shutil"}:
                    aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module in {"os", "shutil"}:
            for alias in node.names:
                canonical = f"{node.module}.{alias.name}"
                if alias.name in MUTATION_CALL_NAMES or alias.name in {
                    "open", "remove", "write",
                }:
                    aliases[alias.asname or alias.name] = canonical
    module_assignments = [
        node for node in getattr(tree, "body", ())
        if isinstance(node, (ast.Assign, ast.AnnAssign))
    ]
    return _extend_mutation_aliases(module_assignments, aliases)


def _literal_reflected_mutation(
    value: ast.AST, aliases: dict[str, str],
) -> str | None:
    """Resolve only a fixed getattr of an imported mutation module."""
    if not (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Name)
        and value.func.id == "getattr"
        and len(value.args) == 2
        and not value.keywords
        and isinstance(value.args[0], ast.Name)
        and isinstance(value.args[1], ast.Constant)
        and type(value.args[1].value) is str
    ):
        return None
    module = aliases.get(value.args[0].id)
    attribute = value.args[1].value
    supported = {
        "os": {
            "replace", "rename", "renames", "unlink", "remove",
            "symlink", "link", "truncate", "open", "write",
        },
        "shutil": {"copy", "copy2", "copyfile", "copytree", "move"},
    }
    if attribute in supported.get(module, set()):
        return f"{module}.{attribute}"
    return None


def _extend_mutation_aliases(
    nodes, seed: dict[str, str],
) -> dict[str, str]:
    # Facts grow only by union over a finite set of source-derived canonicals.
    # The returned mapping is exact-only; ambiguous facts remain separate so
    # real call consumers cannot mistake their absence for absence of a writer.
    class AliasProjection(dict):
        pass

    possibilities = {
        name: set(values)
        for name, values in getattr(seed, "_mutation_possibilities", {}).items()
    }
    for name, canonical in seed.items():
        possibilities.setdefault(name, set()).add(canonical)
    assignments = [
        node for root in nodes for node in _walk_local_scope(root)
        if isinstance(node, (ast.Assign, ast.AnnAssign))
        and node.value is not None
    ]
    changed = True
    while changed:
        changed = False
        exact = {
            name: next(iter(values))
            for name, values in possibilities.items() if len(values) == 1
        }
        for node in assignments:
            value = node.value
            candidates = set()
            if isinstance(value, ast.Name):
                candidates.update(possibilities.get(value.id, ()))
            elif (
                isinstance(value, ast.Attribute)
                and isinstance(value.value, ast.Name)
            ):
                modules = possibilities.get(value.value.id, {value.value.id})
                for module in modules:
                    if module in {"os", "shutil"} and (
                        value.attr in MUTATION_CALL_NAMES
                        or value.attr in {"open", "remove", "write"}
                    ):
                        candidates.add(f"{module}.{value.attr}")
            elif isinstance(value, ast.Call):
                canonical = _literal_reflected_mutation(value, exact)
                if canonical is not None:
                    candidates.add(canonical)
                if value.args and isinstance(value.args[0], ast.Name):
                    root_name = value.args[0].id
                    for module in possibilities.get(root_name, ()):
                        view = dict(exact)
                        view[root_name] = module
                        canonical = _literal_reflected_mutation(value, view)
                        if canonical is not None:
                            candidates.add(canonical)
            if not candidates:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                for target_name in _assigned_names(target):
                    values = possibilities.setdefault(target_name, set())
                    before = len(values)
                    values.update(candidates)
                    changed |= len(values) != before

    aliases = AliasProjection(seed)
    for name, values in possibilities.items():
        if len(values) == 1:
            canonical = next(iter(values))
            if aliases.get(name) != canonical:
                aliases[name] = canonical
        else:
            aliases.pop(name, None)
    aliases._mutation_possibilities = {
        name: frozenset(values) for name, values in possibilities.items()
    }
    return aliases


def _source_scope_bindings(scope: ast.AST) -> dict[str, list[tuple[str, ast.AST]]]:
    """Count every binding of names whose FFI provenance must stay unique."""
    bindings: dict[str, list[tuple[str, ast.AST]]] = {}

    def add(name: str, kind: str, node: ast.AST) -> None:
        bindings.setdefault(name, []).append((kind, node))

    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for name in _function_parameters(scope):
            add(name, "parameter", scope)
        for argument in (scope.args.vararg, scope.args.kwarg):
            if argument is not None:
                add(argument.arg, "parameter", argument)
    for node in _walk_local_scope(scope):
        if isinstance(node, ast.Import):
            for alias in node.names:
                add(alias.asname or alias.name.split(".")[0], "import", alias)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                add(alias.asname or alias.name, "import-from", alias)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            add(node.id, "store", node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node is not scope:
            add(node.name, "definition", node)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            add(node.name, "exception", node)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for name in node.names:
                add(name, "scope-directive", node)
    return bindings


def _ffi_module_reflection_innocent(tree: ast.AST) -> bool:
    """Require absence of the dynamic module-rebinding forms in this FFI source.

    This deliberately is not a complete Python effect proof. The exact AST
    identity check remains the outer fail-closed boundary, while this separate
    guard is tested against changed-source counterexamples on its own.
    """
    modules = {"ctypes", "os", "sys"}
    reflective_calls = {
        "setattr", "delattr", "globals", "vars", "locals",
        "__import__", "eval", "exec", "compile",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(alias.name in modules and alias.asname is not None
                   for alias in node.names):
                return False
        elif isinstance(node, ast.ImportFrom):
            if node.module in modules or node.module in {"builtins", "importlib"}:
                return False
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            if isinstance(node.value, ast.Name) and node.value.id in modules:
                return False
        elif isinstance(node, ast.Call):
            function = node.func
            if isinstance(function, ast.Name) and function.id in reflective_calls:
                return False
            if isinstance(function, ast.Attribute) and function.attr in (
                reflective_calls | {"__setattr__", "__delattr__", "reload"}
            ):
                return False
        elif isinstance(node, ast.Attribute) and node.attr == "__dict__":
            return False
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if node.id in modules:
                return False
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            if any(name in modules for name in node.names):
                return False
    return True


def _reviewed_source_ast_sha256(tree: ast.AST) -> str | None:
    """Preserve reviewed source identity across empty definition metadata only."""
    # Python 3.12 adds empty type_params metadata to otherwise unchanged
    # definitions. Normalize only that schema field on a private copy; any
    # generic or unknown shape still withdraws the old whole-module proof.
    reviewed_tree = copy.deepcopy(tree)
    for definition in ast.walk(reviewed_tree):
        if isinstance(definition, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            parameters = getattr(definition, "type_params", [])
            if type(parameters) is not list or parameters:
                return None
            if "type_params" in definition._fields:
                definition._fields = tuple(
                    name for name in definition._fields if name != "type_params"
                )
    return hashlib.sha256(
        ast.dump(reviewed_tree, include_attributes=False).encode(),
    ).hexdigest()


# R-039 / WP-6: exact DATA for top-level statement 397 of 468, extracted
# from 85de2861:11-load.py (same blob as H15 and B5) -> 8a740544:11-load.py.
# Spell the live reader literally. Derive the historical fixture by changing
# only its directory; both complete statements remain independently pinned.
_R039_LOAD_READER_MOVED = '''def _ib_topology_provenance():
    """The CVT provenance reader shipped with the converter (ztp/tools)."""
    path = ZTP_DIR / "tools/ib_topology_provenance.py"
    name = f"_http_ib_topology_provenance_{abs(hash(os.fspath(path)))}"
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise LoadError(f"cannot load IB CVT provenance reader: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module'''
_R039_LOAD_READER_PREVIOUS = _R039_LOAD_READER_MOVED.replace(
    "(ztp/tools)", "(ztp/config)", 1,
).replace('ZTP_DIR / "tools/', 'ZTP_DIR / "config/', 1)
_R039_LOAD_READER_REGIONS = ((
    "replace", "_ib_topology_provenance", 397, 397,
    "bf9a601b4750991aaece7c7c282b1850cf6f87e4cf6d4c20ab350bca8283550a",
    "f0bf876bb7020cf3e3d5807e17051ef32203b8ad1148a20d9bc0eae02e82e8f6",
    _R039_LOAD_READER_PREVIOUS, _R039_LOAD_READER_MOVED,
),)


_R039_FEEDBACK_IMPORT = '''from ztp.tools.nvue_normalizer import (
    deep_merge_nvue as _deep_merge,
    expand_nvue_selector as _expand_nvue_selector,
    normalize_nvue_selectors,
)'''
_R039_FEEDBACK_REGIONS = (
    ("replace", "SCRIPT_IMPORT_DIR", 23, 23,
     "8fb85fb7ee6d75e96fb5176014f4e370d5be11c8f223d59bb58c7a7e9ce6e65b",
     "59de2c53861f19424b3d13442d5ccffcec9b17cb31a9a2fb2313b42e2cac3a4e",
     'SCRIPT_IMPORT_DIR = str(Path(__file__).resolve().parent)',
     'SCRIPT_IMPORT_DIR = str(Path(__file__).resolve().parents[1] / "tools")'),
    ("replace", "normalizer import", 28, 28,
     "1550e69c227d1efcb57666137bb4fe69e5de238732eb3f63327a21043e5996f5",
     "e3515fcf73157591660be41fce63a8e532626f6cc0d7f69c270a4cff0b81817d",
     _R039_FEEDBACK_IMPORT.replace("ztp.tools.", "ztp.", 1), _R039_FEEDBACK_IMPORT),
)


# H4 additions/replacements on the ZTP-MOVE source. Reuse the exact previously reviewed
# NS3 main text; no historical pin or R039 table is replaced. This restores only
# load -> report, not an H4 hosts-write certificate.
_H4_LOAD_PREVIOUS_MAIN = _NS3_REVIEWED_LOAD_REGIONS[0][-1]
_H4_LOAD_REGIONS = (
    ('replace', '_stable_regular_bytes', 248, 248,
        '938229301f74ab36165c424f9ddb16e172fdb93df5af23266c4aaf1b0ee9844d', '44e868d8ff0771b68e76d5ea8b0f8606f7f1a098cc9362abfe47d02953164146',
        (
        'def _stable_regular_bytes(\n'
        '    path: Path, label: str, *, maximum_size: int,\n'
        '    required_uid: int | None = None, exact_mode: int | None = None,\n'
        ') -> tuple[bytes, os.stat_result]:\n'
        '    """Read one trust anchor without following or racing its pathname."""\n'
        '    descriptor = -1\n'
        '    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)\n'
        '    flags |= getattr(os, "O_NOFOLLOW", 0)\n'
        '    try:\n'
        '        descriptor = os.open(path, flags)\n'
        '        before = os.fstat(descriptor)\n'
        '        direct = os.lstat(path)\n'
        '        if (\n'
        '            not stat.S_ISREG(before.st_mode)\n'
        '            or before.st_nlink != 1\n'
        '            or before.st_size <= 0\n'
        '            or before.st_size > maximum_size\n'
        '            or before.st_mode & 0o022\n'
        '            or (required_uid is not None and before.st_uid != required_uid)\n'
        '            or (exact_mode is not None and stat.S_IMODE(before.st_mode) != exact_mode)\n'
        '            or (before.st_dev, before.st_ino) != (direct.st_dev, direct.st_ino)\n'
        '        ):\n'
        '            raise LoadError(f"{label} 必须是安全的 single-link 普通文件：{path}")\n'
        '        remaining = before.st_size\n'
        '        blocks: list[bytes] = []\n'
        '        while remaining:\n'
        '            block = os.read(descriptor, min(remaining, 4 * 1024 * 1024))\n'
        '            if not block:\n'
        '                raise LoadError(f"{label} 在读取时被截断：{path}")\n'
        '            blocks.append(block)\n'
        '            remaining -= len(block)\n'
        '        if os.read(descriptor, 1):\n'
        '            raise LoadError(f"{label} 在读取时增长：{path}")\n'
        '        after = os.fstat(descriptor)\n'
        '        current = os.lstat(path)\n'
        '        identity_fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")\n'
        '        if any(\n'
        '            getattr(before, field) != getattr(after, field)\n'
        '            for field in identity_fields\n'
        '        ) or (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino):\n'
        '            raise LoadError(f"{label} 在读取期间发生变化：{path}")\n'
        '        return b"".join(blocks), before\n'
        '    except OSError as exc:\n'
        '        raise LoadError(f"无法安全读取{label}：{path}: {exc}") from exc\n'
        '    finally:\n'
        '        if descriptor >= 0:\n'
        '            os.close(descriptor)\n'
    ),
        (
        'def _stable_regular_bytes(\n'
        '    path: Path, label: str, *, maximum_size: int,\n'
        '    required_uid: int | None = None, exact_mode: int | None = None, allow_writable: bool = False,\n'
        ') -> tuple[bytes, os.stat_result]:\n'
        '    """Read one trust anchor without following or racing its pathname."""\n'
        '    descriptor = -1\n'
        '    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)\n'
        '    flags |= getattr(os, "O_NOFOLLOW", 0)\n'
        '    try:\n'
        '        descriptor = os.open(path, flags)\n'
        '        before = os.fstat(descriptor)\n'
        '        direct = os.lstat(path)\n'
        '        if (\n'
        '            not stat.S_ISREG(before.st_mode)\n'
        '            or before.st_nlink != 1\n'
        '            or before.st_size <= 0\n'
        '            or before.st_size > maximum_size\n'
        '            or (not allow_writable and before.st_mode & 0o022)\n'
        '            or (required_uid is not None and before.st_uid != required_uid)\n'
        '            or (exact_mode is not None and stat.S_IMODE(before.st_mode) != exact_mode)\n'
        '            or (before.st_dev, before.st_ino) != (direct.st_dev, direct.st_ino)\n'
        '        ):\n'
        '            raise LoadError(f"{label} 必须是安全的 single-link 普通文件：{path}")\n'
        '        remaining = before.st_size\n'
        '        blocks: list[bytes] = []\n'
        '        while remaining:\n'
        '            block = os.read(descriptor, min(remaining, 4 * 1024 * 1024))\n'
        '            if not block:\n'
        '                raise LoadError(f"{label} 在读取时被截断：{path}")\n'
        '            blocks.append(block)\n'
        '            remaining -= len(block)\n'
        '        if os.read(descriptor, 1):\n'
        '            raise LoadError(f"{label} 在读取时增长：{path}")\n'
        '        after = os.fstat(descriptor)\n'
        '        current = os.lstat(path)\n'
        '        identity_fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")\n'
        '        if any(\n'
        '            getattr(before, field) != getattr(after, field)\n'
        '            for field in identity_fields\n'
        '        ) or (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino):\n'
        '            raise LoadError(f"{label} 在读取期间发生变化：{path}")\n'
        '        return b"".join(blocks), before\n'
        '    except OSError as exc:\n'
        '        raise LoadError(f"无法安全读取{label}：{path}: {exc}") from exc\n'
        '    finally:\n'
        '        if descriptor >= 0:\n'
        '            os.close(descriptor)\n'
    )),
    ('replace', '_project_inventory_authority', 384, 384,
        'ce314a4efdc6395bd48611edc76d2f3edbafbe203408ca64c056adcfc277bd1f', '78f67b138372183d5ef5941e61d635adf4d07417c794ac6fa3e20fd2fd087c45',
        (
        'def _project_inventory_authority(\n'
        '    project: Path, devices_file: Path,\n'
        ') -> tuple[str, dict[str, object]]:\n'
        '    """Bind one safe inventory file to its canonical project-relative path."""\n'
        '    read_path = devices_file\n'
        '    try:\n'
        '        project_root = project.resolve(strict=True)\n'
        '        if not project_root.is_dir():\n'
        '            raise LoadError(f"splitter inventory project 不是目录：{project}")\n'
        '        resolved = devices_file.resolve(strict=True)\n'
        '        try:\n'
        '            relative = resolved.relative_to(project_root)\n'
        '        except ValueError:\n'
        "            # R-014 第 3 条: the project's own 02-devices_config.csv may be the user's link to a file outside the\n"
        "            # project (RV5 pending 3); it keeps that project name and is bound by its target's bytes.\n"
        '            if (devices_file.name != "02-devices_config.csv"\n'
        '                    or devices_file.parent.resolve(strict=True) != project_root\n'
        '                    or _user_linked_input_target(\n'
        '                        project_root, "devices", devices_file.name) != resolved):\n'
        '                raise\n'
        '            relative, read_path = Path(devices_file.name), resolved\n'
        '    except LoadError:\n'
        '        raise\n'
        '    except (OSError, RuntimeError, ValueError) as exc:\n'
        '        raise LoadError(\n'
        '            f"splitter inventory 必须位于当前 project 内：{devices_file}: {exc}"\n'
        '        ) from exc\n'
        '    if not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):\n'
        '        raise LoadError(f"splitter inventory project-relative path 无效：{relative}")\n'
        '    identity = _stable_regular_identity(\n'
        '        read_path, "splitter inventory", maximum_size=64 * 1024 * 1024,\n'
        '        # The customer-authored project-root CSV historically permits normal\n'
        "        # collaborative 0664 permissions. Only load's private derived file is\n"
        '        # a generated trust anchor and must reject group/world write bits.\n'
        '        allow_writable=relative == Path("02-devices_config.csv"),\n'
        '    )\n'
        '    return PurePosixPath(*relative.parts).as_posix(), identity\n'
    ),
        (
        'def _project_inventory_authority(\n'
        '    project: Path, devices_file: Path,\n'
        ') -> tuple[str, dict[str, object]]:\n'
        '    """Bind one safe inventory file to its canonical project-relative path."""\n'
        '    relative, read_path = _project_inventory_source(project, devices_file)\n'
        '    identity = _stable_regular_identity(read_path, "splitter inventory", maximum_size=64 * 1024 * 1024,\n'
        '                                        allow_writable=relative == Path("02-devices_config.csv"))\n'
        '    return PurePosixPath(*relative.parts).as_posix(), identity\n'
    )),
    ('insert', '_project_inventory_source', None, 385,
        None, '62755a7f5ae54f8a1596318be2fde8cfe71303671d8629d409ad2aa886252f1b',
        '',
        (
        'def _project_inventory_source(project: Path, devices_file: Path) -> tuple[Path, Path]:\n'
        '    """Select the same authorized input for load\'s splitter identity and its H4 projection."""\n'
        '    read_path = devices_file\n'
        '    try:\n'
        '        project_root = project.resolve(strict=True)\n'
        '        if not project_root.is_dir():\n'
        '            raise LoadError(f"splitter inventory project 不是目录：{project}")\n'
        '        resolved = devices_file.resolve(strict=True)\n'
        '        try:\n'
        '            relative = resolved.relative_to(project_root)\n'
        '        except ValueError:\n'
        "            # R-014 第 3 条: the project's own 02-devices_config.csv may be the user's link to a file outside the\n"
        "            # project (RV5 pending 3); it keeps that project name and is bound by its target's bytes.\n"
        '            if (devices_file.name != "02-devices_config.csv"\n'
        '                    or devices_file.parent.resolve(strict=True) != project_root\n'
        '                    or _user_linked_input_target(\n'
        '                        project_root, "devices", devices_file.name) != resolved):\n'
        '                raise\n'
        '            relative, read_path = Path(devices_file.name), resolved\n'
        '    except LoadError:\n'
        '        raise\n'
        '    except (OSError, RuntimeError, ValueError) as exc:\n'
        '        raise LoadError(\n'
        '            f"splitter inventory 必须位于当前 project 内：{devices_file}: {exc}"\n'
        '        ) from exc\n'
        '    if not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):\n'
        '        raise LoadError(f"splitter inventory project-relative path 无效：{relative}")\n'
        '    return relative, read_path\n'
    )),
    ('insert', '_warn_h4_fixture', None, 466,
        None, '8f453e3341e1f1fa686cdba17cd6bd499cd08e4b2620ca763140aaa7223da462',
        '',
        (
        'def _warn_h4_fixture(message: str) -> None:\n'
        '    try:\n'
        '        warn(message)\n'
        '    except OSError:\n'
        '        # Reporting must not turn an already finished deployment into failure.\n'
        '        pass\n'
    )),
    ('insert', '_h4_load_outside_container', None, 467,
        None, '9d5fea21cd9eb75c3768e902ba00a3caa122bd1dd37d886f94f48ded338bccb6',
        '',
        (
        'def _h4_load_outside_container() -> bool:\n'
        '    # An explicit management role does not prove that LOAD runs outside a container.\n'
        '    for marker in ("/.dockerenv", "/run/.containerenv", "/run/systemd/container"):\n'
        '        try:\n'
        '            os.lstat(marker)\n'
        '        except FileNotFoundError:\n'
        '            continue\n'
        '        except OSError:\n'
        '            return False\n'
        '        return False\n'
        '    return True\n'
    )),
    ('insert', '_apply_current_native_h4', None, 468,
        None, '95c156d54670c08498c9d825bf2a7774d1ea21ca17ee59f7dfd454946a904461',
        '',
        (
        'def _apply_current_native_h4(project, inputs, lock):\n'
        '    import etc_hosts\n'
        '    _require_runtime_lock_guard(lock)\n'
        '    master = project / "02-devices_config.csv"\n'
        '    expected = (inputs.source_identities or {}).get("devices")\n'
        '    if inputs.devices_file != master or not expected:\n'
        '        raise LoadError("H4: unbound master")\n'
        "    # Reuse LOAD's authorized original (including its explicit R-014 link), never mini/effective devices.\n"
        '    # The parent commit establishes the exact byte digest, not directory mode or ownership of a test fixture.\n'
        '    relative, source = _project_inventory_source(project, master)\n'
        '    raw, _ = _stable_regular_bytes(source, "H4 master", maximum_size=64*1024*1024,\n'
        '                                   allow_writable=relative == Path("02-devices_config.csv"))\n'
        '    rows = etc_hosts.project_bound_master_rows(raw, expected)\n'
        '    if rows is None or (relative, source) != _project_inventory_source(project, master):\n'
        '        raise LoadError("H4: no bound master rows")\n'
        '    if not _h4_load_outside_container():\n'
        '        raise LoadError("H4: native execution not established")\n'
        '    _require_runtime_lock_guard(lock)\n'
        '    status, outcomes = etc_hosts.update_native_hosts_with_outcomes(\n'
        '        project=project.name, rows=rows, verified_device_names=frozenset(row["hostname"] for row in rows))\n'
        '    if status == "refused":\n'
        '        _warn_h4_fixture("H4 hosts 未更新：写入被拒绝")\n'
        '    for hostname, outcome, reason in outcomes:\n'
        '        if outcome == "skipped":\n'
        '            _warn_h4_fixture(f"H4 hosts 跳过 {hostname}: {reason}")\n'
    )),
    ('insert', '_apply_owned_h4_fixture', None, 469,
        None, 'abdb60e8bce50c839548a792fdedd8490955b58a61a37b193bc1042710a1c992',
        '',
        (
        'def _apply_owned_h4_fixture(fixture_root: Path, project: Path, inputs: ProjectInputs,\n'
        '                            deployment_lock_descriptor: int) -> None:\n'
        '    """Exercise only a programmatically supplied private target; no CLI/env authority."""\n'
        '    from tools import etc_hosts\n'
        '\n'
        '    if (not isinstance(fixture_root, Path) or fixture_root.anchor != "/"\n'
        '            or ".." in fixture_root.parts or project == fixture_root\n'
        '            or not project.is_relative_to(fixture_root)\n'
        '            or inputs.devices_file != project / "02-devices_config.csv"):\n'
        '        _warn_h4_fixture("H4 hosts fixture refused: project or master is not bound")\n'
        '        return\n'
        '    with etc_hosts._held_parent(fixture_root) as directory_fd:\n'
        '        initial_root = os.fstat(directory_fd)\n'
        '        _require_runtime_lock_guard(deployment_lock_descriptor)\n'
        '        expected_sha256 = (inputs.source_identities or {}).get("devices")\n'
        '        rows = etc_hosts.read_bound_master_inventory(project, expected_sha256)\n'
        '        if rows is None:\n'
        '            _warn_h4_fixture("H4 hosts fixture refused: exact master inventory is unavailable")\n'
        '            return\n'
        '        with etc_hosts._held_parent(fixture_root) as current_fd:\n'
        '            latest_root = os.fstat(current_fd)\n'
        '            if (initial_root.st_dev, initial_root.st_ino) != (latest_root.st_dev, latest_root.st_ino):\n'
        '                _warn_h4_fixture("H4 hosts fixture refused: target directory changed")\n'
        '                return\n'
        '            _require_runtime_lock_guard(deployment_lock_descriptor)\n'
        '            status, outcomes = etc_hosts.update_managed_hosts_with_outcomes(\n'
        '                fixture_root / "synthetic.hosts", project=project.name, rows=rows,\n'
        '                verified_device_names=frozenset(row["hostname"] for row in rows),\n'
        '            )\n'
        '    if status == "refused":\n'
        '        _warn_h4_fixture("H4 hosts fixture refused: no file was updated")\n'
        '    for hostname, outcome, reason in outcomes:\n'
        '        if outcome == "skipped":\n'
        '            _warn_h4_fixture(f"H4 hosts 跳过 {hostname}: {reason}")\n'
    )),
    ('replace', 'main', 465, 470,
        '3022f6dfabd5c390aa58556279bc6c57706ec708d17c236fd41f36fbf18b357d', '5e92986d7910fa702c334a948289a19ef0d63d03bab8fd50085001fd188794b2',
        _H4_LOAD_PREVIOUS_MAIN,
        (_H4_LOAD_PREVIOUS_MAIN
        .replace('    import_started_at: datetime | None = None,\n', (
        '    import_started_at: datetime | None = None,\n'
        '    _h4_fixture_root: Path | None = None,\n'
    ), 1)
        .replace('                final_cleanup_errors.append(("项目权限改正", cleanup_exc))\n', (
        '                final_cleanup_errors.append(("项目权限改正", cleanup_exc))\n'
        '        # LOAD has an explicit host role; unlike INIT it does not consult a second role declaration.\n'
        '        if (completed_successfully and not final_cleanup_errors\n'
        '                and not args.dry_run and import_selector is None\n'
        '                and import_selection is None and release_committed and permission_repair_ready\n'
        '                and host_os.casefold() == "linux" and host_role == "management-server"\n'
        '                and type(runtime_backend_instance) is SystemdRuntimeBackend):\n'
        '            try:\n'
        '                if _h4_fixture_root is None:\n'
        '                    _apply_current_native_h4(project, inputs, deployment_lock_descriptor)\n'
        '                else:\n'
        '                    _apply_owned_h4_fixture(_h4_fixture_root, project, inputs, deployment_lock_descriptor)\n'
        '            except Exception:\n'
        '                _warn_h4_fixture("H4 hosts failed; load result unchanged")\n'
        '            except BaseException as cleanup_exc:\n'
        '                final_cleanup_errors.append(("H4 hosts 夹具中断", cleanup_exc))\n'
    ), 1)
    )),
)


# P1/WP7: exact NS2 DATA rows generated from b942b677 -> ba5e908d.
# Only compact their storage; _restore_reviewed_source_regions checks both literal
# source hashes and the observed ASTs. The unchanged H4 main is already stored above.
def _p1_reviewed_regions():
    rows = []
    old = ''
    new = old.splitlines(keepends=True)
    new[0:0] = [
        'def _checked_splitter_sources(project: Path, selected: Path):\n',
        '    """Check the real producer\'s source bindings; never amend its record."""\n',
        '    # DOT now publishes for the selected project; the template paths can\n',
        '    # still point at another active project when the parent validates B.\n',
        '    p2p = project / "p2p-rules"\n',
        '    if not stat.S_ISDIR(p2p.lstat().st_mode):\n',
        '        raise LoadError("P2P splitter 项目规则目录无效")\n',
        '    for rule_name in ("01-inventory.log", "02-port-mapping.log"):\n',
        '        rule = (p2p / rule_name).lstat()\n',
        '        if not stat.S_ISREG(rule.st_mode) or rule.st_nlink != 1:\n',
        '            raise LoadError(f"P2P splitter 项目规则不是单链接普通文件：{rule_name}")\n',
        '    output = project / "99-output-p2p"\n',
        '    sidecar = output / f"{selected.stem}-splitter-profiles.json"\n',
        '    lldpq = output / f"{selected.stem}-lldpq.dot"\n',
        '    metadata = sidecar.lstat()\n',
        '    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:\n',
        '        raise LoadError("P2P splitter sidecar 不是单链接普通文件")\n',
        '\n',
        '    def unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:\n',
        '        result: dict[str, object] = {}\n',
        '        for key, value in pairs:\n',
        '            if key in result:\n',
        '                raise ValueError(f"duplicate splitter sidecar key: {key}")\n',
        '            result[key] = value\n',
        '        return result\n',
        '\n',
        '    document = json.loads(sidecar.read_text(encoding="utf-8"),\n',
        '                          object_pairs_hook=unique_keys)\n',
        '    keys = {"schema_version", "source_workbook", "workbook_sha256",\n',
        '            "inventory_sha256", "port_mapping_sha256", "lldpq_sha256",\n',
        '            "profiles"}\n',
        '    if (not isinstance(document, dict) or set(document) != keys\n',
        '            or type(document["schema_version"]) is not int\n',
        '            or document["schema_version"] != 1\n',
        '            or document["source_workbook"] != selected.name\n',
        '            or not isinstance(document["profiles"], list)):\n',
        '        raise ValueError("invalid splitter sidecar schema/source")\n',
        '    bindings = {\n',
        '        "workbook_sha256": selected,\n',
        '        "inventory_sha256": p2p / "01-inventory.log",\n',
        '        "port_mapping_sha256": p2p / "02-port-mapping.log",\n',
        '        "lldpq_sha256": lldpq,\n',
        '    }\n',
        '    for field, path in bindings.items():\n',
        '        actual = _sha256_path(path)\n',
        '        if not isinstance(document[field], str) or not hmac.compare_digest(\n',
        '            document[field].casefold(), actual,\n',
        '        ):\n',
        '            raise ValueError(f"splitter sidecar source binding changed: {field}")\n',
        '    return document, bindings, sidecar\n',
    ]
    rows.append(('insert', '_checked_splitter_sources', None, 386,
                 '',
                 '44797c160af20fed880a7fc83deff140b661b1db376d1ebb3db1786ed20c8367', old, ''.join(new)))
    old = (
        'def _current_splitter_provenance(\n'
        '    project: Path, devices_file: Path, p2p_file: Path, release_dir: Path,\n'
        '    manifest: dict[str, object], schema_version: int,\n'
        ') -> dict[str, object] | None:\n'
        '    """Bind published breakout YAML to current source authority, not a stale cache."""\n'
        '    rows = manifest.get("devices")\n'
        '    if not isinstance(rows, list):\n'
        '        raise LoadError("cumulus manifest.devices 必须是 list")\n'
        '    breakouts: dict[str, dict[str, str]] = {}\n'
        '    configs: dict[str, Path] = {}\n'
        '    for row in rows:\n'
        '        if not isinstance(row, dict):\n'
        '            raise LoadError("cumulus manifest.devices 包含非 object 元素")\n'
        '        hostname = str(row.get("hostname") or "").strip()\n'
        '        config = release_dir / str(row.get("config") or "")\n'
        '        profiles = _published_breakouts(config)\n'
        '        if profiles:\n'
        '            key = hostname.casefold()\n'
        '            breakouts[key] = profiles\n'
        '            configs[key] = config\n'
        '    if not breakouts:\n'
        '        return None\n'
        '\n'
        '    devices_path, devices_identity = _project_inventory_authority(\n'
        '        project, devices_file,\n'
        '    )\n'
        '    receipts = _source_yaml_receipts(devices_file, schema_version)\n'
        '    devices_path_after, devices_identity_after = _project_inventory_authority(\n'
        '        project, devices_file,\n'
        '    )\n'
        '    if (\n'
        '        devices_path_after != devices_path\n'
        '        or devices_identity_after != devices_identity\n'
        '    ):\n'
        '        raise LoadError("splitter inventory 在 provenance 读取期间发生变化")\n'
        '    source_yaml: dict[str, str] = {}\n'
        '    generated: dict[str, dict[str, str]] = {}\n'
        '    for hostname, profiles in breakouts.items():\n'
        '        if hostname in receipts:\n'
        '            source = receipts[hostname]\n'
        '            if configs[hostname].read_bytes() != source:\n'
        '                raise LoadError(f"cumulus source YAML 与 child 发布字节不一致：{hostname}")\n'
        '            source_yaml[hostname] = hashlib.sha256(source).hexdigest()\n'
        '        else:\n'
        '            generated[hostname] = profiles\n'
        '\n'
        '    provenance: dict[str, object] = {\n'
        '        "schema_version": 1,\n'
        '        "devices_schema_version": schema_version,\n'
        '        "devices_name": devices_file.name,\n'
        '        "devices_path": devices_path,\n'
        '        "devices_sha256": devices_identity["sha256"],\n'
        '        "published_profiles": breakouts,\n'
        '        "source_yaml_sha256": source_yaml,\n'
        '    }\n'
        '    if not generated:\n'
        '        return provenance\n'
        '\n'
        '    try:\n'
        '        selected = select_upload_p2p(project)\n'
        '        if p2p_file.resolve(strict=True) != selected.resolve(strict=True):\n'
        '            raise LoadError("P2P splitter workbook 与本次选择不一致")\n'
        '        p2p = ZTP_DIR / "config/cumulus/template/P2P"\n'
        '        workbook = p2p / "p2p.xlsx"\n'
        '        if workbook.resolve(strict=True) != selected.resolve(strict=True):\n'
        '            raise LoadError("P2P splitter 固定 workbook 不是本次项目来源")\n'
        '        output = p2p / "output-p2p"\n'
        '        sidecar = output / f"{selected.stem}-splitter-profiles.json"\n'
        '        lldpq = output / f"{selected.stem}-lldpq.dot"\n'
        '        metadata = sidecar.lstat()\n'
        '        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:\n'
        '            raise LoadError("P2P splitter sidecar 不是单链接普通文件")\n'
        '\n'
        '        def unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:\n'
        '            result: dict[str, object] = {}\n'
        '            for key, value in pairs:\n'
        '                if key in result:\n'
        '                    raise ValueError(f"duplicate splitter sidecar key: {key}")\n'
        '                result[key] = value\n'
        '            return result\n'
        '\n'
        '        document = json.loads(sidecar.read_text(encoding="utf-8"),\n'
        '                              object_pairs_hook=unique_keys)\n'
        '        keys = {"schema_version", "source_workbook", "workbook_sha256",\n'
        '                "inventory_sha256", "port_mapping_sha256", "lldpq_sha256",\n'
        '                "profiles"}\n'
        '        if (not isinstance(document, dict) or set(document) != keys\n'
        '                or type(document["schema_version"]) is not int\n'
        '                or document["schema_version"] != 1\n'
        '                or document["source_workbook"] != selected.name\n'
        '                or not isinstance(document["profiles"], list)):\n'
        '            raise ValueError("invalid splitter sidecar schema/source")\n'
        '        bindings = {\n'
        '            "workbook_sha256": selected,\n'
        '            "inventory_sha256": p2p / "01-inventory.log",\n'
        '            "port_mapping_sha256": p2p / "02-port-mapping.log",\n'
        '            "lldpq_sha256": lldpq,\n'
        '        }\n'
        '        for field, path in bindings.items():\n'
        '            actual = _sha256_path(path)\n'
        '            if not isinstance(document[field], str) or not hmac.compare_digest(\n'
        '                document[field].casefold(), actual,\n'
        '            ):\n'
        '                raise ValueError(f"splitter sidecar source binding changed: {field}")\n'
        '        expected: dict[str, dict[str, str]] = {}\n'
        '        for item in document["profiles"]:\n'
        '            if (not isinstance(item, dict)\n'
        '                    or set(item) != {"device", "parent", "profile"}\n'
        '                    or not isinstance(item["device"], str)\n'
        '                    or not SAFE_HOSTNAME.fullmatch(item["device"])\n'
        '                    or not isinstance(item["parent"], str)\n'
        '                    or not re.fullmatch(r"swp[0-9]+", item["parent"])\n'
        '                    or not isinstance(item["profile"], str)\n'
        '                    or item["profile"] not in {"1to2", "1to4", "1to8"}):\n'
        '                raise ValueError("invalid splitter sidecar profile entry")\n'
        '            host = item["device"].casefold()\n'
        '            profiles = expected.setdefault(host, {})\n'
        '            if item["parent"] in profiles:\n'
        '                raise ValueError(f"duplicate splitter sidecar profile: {host}:{item[\'parent\']}")\n'
        '            profiles[item["parent"]] = item["profile"]\n'
        '        for hostname, profiles in generated.items():\n'
        '            if _sidecar_profiles_for_child(expected, hostname) != profiles:\n'
        '                raise ValueError(f"splitter profiles disagree with child YAML: {hostname}")\n'
        '        provenance["splitter_sidecar_sha256"] = _sha256_path(sidecar)\n'
        '        provenance["splitter_sources"] = {\n'
        '            field: _sha256_path(path) for field, path in bindings.items()\n'
        '        }\n'
        '        provenance["generator_profiles"] = generated\n'
        '    except (OSError, UnicodeError, ValueError) as exc:\n'
        '        raise LoadError(f"P2P splitter current authority 无效：{exc}") from exc\n'
        '    return provenance\n'
    )
    new = old.splitlines(keepends=True)
    new[62:104] = [
        '        document, bindings, sidecar = _checked_splitter_sources(project, selected)\n',
    ]
    rows.append(('replace', '_current_splitter_provenance', 386, 387,
                 'c00409df63c694bd5d4e53647470703fbf49bf5e740079dc8e390bcb991c4b0a',
                 'f3e2e6e32e0daf3c230378964cfb1914a5306629c27e1569c4dd471a35fdc66c', old, ''.join(new)))
    old = (
        'def generate_configs(\n'
        '    device_types: frozenset[str], *, install_dhcp: bool, dry_run: bool = False,\n'
        '    dhcp_enabled: bool = True,\n'
        '    schema_version: int = GLOBAL_SCHEMA_VERSION,\n'
        '    eth_version: str | None = None,\n'
        '    air_topology_policy: Path | None = None,\n'
        '    p2p_legacy_columns: bool = False,\n'
        '    mini_air: bool = False,\n'
        '    mini_devices_file: Path | None = None,\n'
        '    deployment_scope: str = "all",\n'
        '    switch_scope: str = "all",\n'
        '    deployment_lock_descriptor: int | None = None,\n'
        '    source_identities: dict[str, str] | None = None,\n'
        '    inventory_directory: Path | None = None,\n'
        '    dhcp_candidate_dir: Path | None = None,\n'
        '    imported_configs: ImportedConfigSnapshot | None = None,\n'
        '    import_selection: ImportConfigSelection | None = None,\n'
        '    import_devices_file: Path | None = None,\n'
        '    import_output_timestamp: str | None = None,\n'
        ') -> DerivedInventory | None:\n'
        '    if dhcp_candidate_dir is not None and not dhcp_enabled:\n'
        '        raise LoadError("DHCP disabled generation cannot accept a DHCP candidate")\n'
        '    mini_policy_hash_before: str | None = None\n'
        '    mini_customer_hash: str | None = None\n'
        '    mini_generation_key: tuple[str, str] | None = None\n'
        '    if mini_air:\n'
        '        if air_topology_policy is None:\n'
        '            raise LoadError(\n'
        '                "--mini requires project 03-air-topology-policy.json with "\n'
        '                "mini_sampling"\n'
        '            )\n'
        '        if mini_devices_file is None:\n'
        '            raise LoadError("--mini 缺少项目设备清单路径")\n'
        '        canonical = Path(mini_devices_file).parent / MINI_AIR_DEVICES_NAME\n'
        '        mini_generation_key = (\n'
        '            os.path.realpath(os.fspath(air_topology_policy)),\n'
        '            os.path.realpath(os.fspath(canonical)),\n'
        '        )\n'
        '        # A failed/retried generation must never inherit an authority receipt\n'
        '        # from an earlier call in the same long-lived load process.\n'
        '        _MINI_GENERATION_AUTHORITIES.pop(mini_generation_key, None)\n'
        '        try:\n'
        '            mini_policy_hash_before = _sha256_path(air_topology_policy)\n'
        '            if Path(mini_devices_file).name != MINI_AIR_DEVICES_NAME:\n'
        '                mini_customer_hash = _sha256_path(Path(mini_devices_file))\n'
        '        except OSError as exc:\n'
        '            raise LoadError(f"无法读取 --mini AIR 拓扑策略：{exc}") from exc\n'
        '        expected_customer = (source_identities or {}).get(\n'
        '            "mini_air_customer_source"\n'
        '        )\n'
        '        if expected_customer is not None and mini_customer_hash != expected_customer:\n'
        '            raise LoadError("mini AIR customer source changed before generation")\n'
        '    scope_args = (\n'
        '        [] if deployment_scope == "all"\n'
        '        else ["--deployment-scope", deployment_scope]\n'
        '    )\n'
        '    selected_switch = str(switch_scope or "").strip().casefold()\n'
        '    if selected_switch not in SWITCH_SCOPE_TYPES:\n'
        '        raise LoadError(f"无法识别 switch scope：{switch_scope!r}")\n'
        '    switch_args = (\n'
        '        [] if selected_switch == "all"\n'
        '        else ["--switch", selected_switch]\n'
        '    )\n'
        '    p2p_dir = ZTP_DIR / "config/cumulus/template/P2P"\n'
        '    inherited_lock = (\n'
        '        {}\n'
        '        if deployment_lock_descriptor is None\n'
        '        else {"inherited_lock_descriptor": deployment_lock_descriptor}\n'
        '    )\n'
        '    p2p_command = [\n'
        '        sys.executable, "b-xlsx_to_dot.py", "-y", *scope_args,\n'
        '    ]\n'
        '    if p2p_legacy_columns:\n'
        '        p2p_command.append("--legacy-columns")\n'
        '    if eth_version:\n'
        '        p2p_command.extend(["--os-version", eth_version])\n'
        '    if air_topology_policy is not None:\n'
        '        p2p_command.extend([\n'
        '            "--air-link-policy", str(air_topology_policy),\n'
        '        ])\n'
        '    if mini_air:\n'
        '        p2p_command.extend(["--mini", str(mini_devices_file)])\n'
        '    if selected_switch in {"all", "eth"}:\n'
        '        run(\n'
        '            p2p_command, cwd=p2p_dir, dry_run=dry_run,\n'
        '            **inherited_lock,\n'
        '        )\n'
        '\n'
        '    # AIR node identity/MAC comes from p2p-air.json. c1-generate_dhcp.py copies\n'
        '    # template/IP/netmask/gateway from the matching production CSV row. It must\n'
        '    # run before hostname2mac validates each pair and points both MACs at the\n'
        '    # same production full-config YAML.\n'
        '    derived_path = None\n'
        '    source_inventory = ZTP_DIR / "config/isc-dhcp-server/02-devices_config.csv"\n'
        '    source_hash = None\n'
        '    inventory_options = []\n'
        '    if (not dry_run and selected_switch in {"all", "eth"}\n'
        '            and deployment_scope != "prod"\n'
        '            and (ZTP_DIR / "config/isc-dhcp-server/p2p-air.json").is_file()):\n'
        '        source_inventory = source_inventory.resolve(strict=True)\n'
        '        source_hash = _sha256_path(source_inventory)\n'
        '        if (source_identities is not None\n'
        '                and source_identities.get("devices") != source_hash):\n'
        '            raise LoadError("customer inventory changed before generation")\n'
        '        private = inventory_directory or Path(tempfile.mkdtemp(\n'
        '            prefix=".load-inventory-", dir=source_inventory.parent))\n'
        '        private_stat = private.lstat()\n'
        '        if (not stat.S_ISDIR(private_stat.st_mode)\n'
        '                or stat.S_IMODE(private_stat.st_mode) != 0o700\n'
        '                or private.parent.resolve() != source_inventory.parent):\n'
        '            raise LoadError("derived inventory directory must be private and project-local")\n'
        '        derived_path = private / "02-devices_config.csv"\n'
        '        inventory_options = ["--inventory-output", str(derived_path)]\n'
        '    if dhcp_enabled or derived_path is not None:\n'
        '        run(\n'
        '            [\n'
        '                sys.executable, "c1-generate_dhcp.py", "-y",\n'
        '                "--preserve-input-csv",\n'
        '                *scope_args, *switch_args,\n'
        '                *inventory_options,\n'
        '                *(["--candidate-dir", str(dhcp_candidate_dir)]\n'
        '                  if dhcp_candidate_dir is not None else []),\n'
        '                *([] if dhcp_enabled else ["--inventory-only"]),\n'
        '            ],\n'
        '            cwd=ZTP_DIR / "config/isc-dhcp-server",\n'
        '            dry_run=dry_run,\n'
        '            expected_global_sha256=(source_identities or {}).get("global"),\n'
        '            **inherited_lock,\n'
        '        )\n'
        '    derived_sha = None\n'
        '    if derived_path is not None:\n'
        '        metadata = derived_path.lstat()\n'
        '        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:\n'
        '            raise LoadError("derived inventory must be a single-link regular file")\n'
        '        derived_sha = _sha256_path(derived_path)\n'
        '    effective_options = ["--csv", str(derived_path)] if derived_path else []\n'
        '    device_types = _device_types_after_dhcp(\n'
        '        device_types, dry_run=dry_run, schema_version=schema_version,\n'
        '        deployment_scope=deployment_scope,\n'
        '        switch_scope=selected_switch,\n'
        '    )\n'
        '\n'
        '    if device_types & {"eth", "eth_spx", "spx", "air"}:\n'
        '        template_dir = ZTP_DIR / "config/cumulus/template"\n'
        '        if imported_configs is None:\n'
        '            run(\n'
        '                [sys.executable, "90-c2-generate_configs.py", "--branch", "eth", "-y",\n'
        '                 "--presentation-context", "load-parent",\n'
        '                 *scope_args, *switch_args, *effective_options],\n'
        '                cwd=template_dir, dry_run=dry_run,\n'
        '                expected_global_sha256=(source_identities or {}).get("global"),\n'
        '            )\n'
        '        elif (deployment_scope != "prod" or selected_switch != "eth"\n'
        '              or import_selection is None or import_devices_file is None\n'
        '              or import_output_timestamp is None):\n'
        '            raise LoadError("import-configs requires Production Cumulus source authority")\n'
        '        if not dry_run:\n'
        '            output_root = template_dir / "99-output"\n'
        '            if imported_configs is None:\n'
        '                generated = newest_directory(output_root, re.compile(r"\\d{8}_\\d{6}"))\n'
        '            else:\n'
        '                assert_import_source_unchanged(\n'
        '                    import_selection, imported_configs, import_devices_file,\n'
        '                )\n'
        '                generated = publish_imported_output(\n'
        '                    imported_configs, output_root, import_output_timestamp,\n'
        '                )\n'
        '            if not generated:\n'
        '                raise LoadError("Cumulus 生成器执行成功但没有找到输出目录")\n'
        '            publish = _select_cumulus_description_publication(generated)\n'
        '            run(\n'
        '                [sys.executable, "d-hostname2mac.py", "-y",\n'
        '                 "--presentation-context", "load-parent", *scope_args,\n'
        '                 *switch_args, *effective_options,\n'
        '                 str(publish)],\n'
        '                cwd=ZTP_DIR / "config/cumulus",\n'
        '            )\n'
        '\n'
        '    if deployment_scope != "air" and device_types & {"ib", "nvl"}:\n'
        '        template_dir = ZTP_DIR / "config/nvos/template"\n'
        '        if "ib" in device_types:\n'
        '            # Like b-xlsx_to_dot.py for Ethernet (owner 2026-10-21): the project P2P becomes the IB\n'
        '            # expected topology <p2p>-cvt.xlsx in 99-output-p2p before IB configs are generated. The\n'
        '            # converter runs from its own directory with its default inputs (self-contained) and\n'
        '            # refuses to publish unless p2p.xlsx has the bytes this load validated.\n'
        '            converter = [sys.executable, IB_CVT_CONVERTER]\n'
        '            expected_p2p = (source_identities or {}).get("p2p")\n'
        '            if expected_p2p:\n'
        '                converter += ["--expect-p2p-sha256", expected_p2p]\n'
        '            run(converter, cwd=template_dir / "P2P", dry_run=dry_run)\n'
        '        run(\n'
        '            [sys.executable, "90-c2-generate_configs.py", "--branch", "ib", "-y",\n'
        '             "--presentation-context", "load-parent",\n'
        '             *scope_args, *switch_args],\n'
        '            cwd=template_dir, dry_run=dry_run,\n'
        '            expected_global_sha256=(source_identities or {}).get("global"),\n'
        '        )\n'
        '        if not dry_run:\n'
        '            output_root = template_dir / "99-output-ib_nvl"\n'
        '            kinds = []\n'
        '            for kind in ("ib", "nvl"):\n'
        '                if kind not in device_types:\n'
        '                    continue\n'
        '                directory = newest_directory(\n'
        '                    output_root, re.compile(rf"\\d{{8}}_\\d{{6}}-{kind}")\n'
        '                )\n'
        '                if not directory:\n'
        '                    raise LoadError(f"NVOS 生成器执行成功但没有找到 {kind} 输出目录")\n'
        '                kinds.append(directory)\n'
        '            run(\n'
        '                [sys.executable, "d-hostname2mac.py", "-y",\n'
        '                 "--presentation-context", "load-parent", *scope_args,\n'
        '                 *switch_args,\n'
        '                 *map(str, kinds)],\n'
        '                cwd=ZTP_DIR / "config/nvos",\n'
        '            )\n'
        '\n'
        '    if not dhcp_enabled:\n'
        '        info("global 中 DHCP 已禁用；未生成、读取或安装五个 DHCP 制品")\n'
        '    elif install_dhcp:\n'
        '        info("DHCP 安装已延后到统一 release 验证通过之后")\n'
        '    else:\n'
        '        warn("本机没有可用 service_ip：已生成 DHCP 文件，但不复制到 /etc/dhcp，也不执行 dhcpd -t")\n'
        '    if mini_air:\n'
        '        canonical = Path(mini_devices_file).parent / MINI_AIR_DEVICES_NAME\n'
        '        try:\n'
        '            policy_hash_after = _sha256_path(Path(air_topology_policy))\n'
        '            canonical_hash = _sha256_path(canonical)\n'
        '        except OSError:\n'
        '            # A normal dry-run executes no generators and creates no canonical\n'
        '            # selection.  A materializing test or real run must bind both.\n'
        '            if not dry_run:\n'
        '                raise LoadError(\n'
        '                    "--mini generation did not produce its canonical authority"\n'
        '                )\n'
        '        else:\n'
        '            if policy_hash_after != mini_policy_hash_before:\n'
        '                raise LoadError("AIR topology policy changed during mini generation")\n'
        '            assert mini_generation_key is not None\n'
        '            _MINI_GENERATION_AUTHORITIES[mini_generation_key] = (\n'
        '                policy_hash_after, canonical_hash, mini_customer_hash,\n'
        '            )\n'
        '    if derived_path is not None:\n'
        '        if (_sha256_path(source_inventory) != source_hash\n'
        '                or _sha256_path(derived_path) != derived_sha):\n'
        '            raise LoadError("source or derived inventory changed during generation")\n'
        '        return DerivedInventory(derived_path, derived_sha)\n'
        '    return None\n'
    )
    new = old.splitlines(keepends=True)
    new[190:190] = [
        '            if mixed:\n',
        '                # IB accepted the ETH revision on entry. Its only permitted\n',
        '                # change was the exact suffix it wrote and verified itself.\n',
        '                # Never refresh a prior JSON digest: regenerate the ETH output.\n',
        '                cvt = selected_project / "99-output-p2p" / f"{selected.stem}-cvt.xlsx"\n',
        '                try:\n',
        '                    sources = _ib_topology_provenance().read_cvt_provenance(cvt)["sources"]\n',
        '                    ib = sources["inventory"]\n',
        '                    if (Path(ib["resolved_path"]) != selected_project / "p2p-rules/01-inventory.log"\n',
        '                            or sources["p2p"]["sha256"] != eth_inputs["workbook_sha256"]\n',
        '                            or sources["port_map"]["sha256"] != eth_inputs["port_mapping_sha256"]\n',
        '                            or Path(sources["p2p"]["resolved_path"]) != selected.resolve(strict=True)):\n',
        '                        raise ValueError("IB and ETH did not consume the same project inputs")\n',
        '                    if ib["sha256"] != eth_inputs["inventory_sha256"]:\n',
        '                        run([*p2p_command, "--expect-inventory-sha256=" + ib["sha256"]],\n',
        '                            cwd=p2p_dir, dry_run=False, **inherited_lock)\n',
        '                        final_eth, _, _ = _checked_splitter_sources(selected_project, selected)\n',
        '                        if final_eth != dict(eth_inputs, inventory_sha256=ib["sha256"]):\n',
        '                            raise ValueError("regenerated ETH bindings differ beyond the authorized comments")\n',
        '                except (OSError, ValueError) as exc:\n',
        '                    raise LoadError(f"mixed P2P: final producer bindings disagree: {exc}") from exc\n',
    ]
    new[189:189] = [
        '            # Same predicate as the actual earlier DOT invocation, not an\n',
        '            # inference from the names or types in the device CSV.\n',
        '            mixed = not dry_run and selected_project is not None and selected_switch in {"all", "eth"}\n',
        '            if mixed:\n',
        '                selected = select_upload_p2p(selected_project)\n',
        '                try:\n',
        '                    eth_inputs, _, _ = _checked_splitter_sources(selected_project, selected)\n',
        '                except (OSError, ValueError) as exc:\n',
        '                    raise LoadError(f"mixed P2P: first ETH producer is not current: {exc}") from exc\n',
        '                converter += ["--expect-inventory-sha256", eth_inputs["inventory_sha256"]]\n',
    ]
    new[186:186] = [
        '            if selected_project is not None:\n',
        '                converter.extend(["--project", str(selected_project)])\n',
    ]
    new[72:72] = [
        '    if selected_project is not None:\n',
        '        p2p_command.extend(["--project", str(selected_project)])\n',
    ]
    new[2:2] = [
        '    selected_project: Path | None = None,\n',
    ]
    rows.append(('replace', 'generate_configs', 400, 401,
                 '5db09bd9691ebd7cddcc6b204f63dded80e906d6131e7f484cadd925a25c3bec',
                 'd3e032bdfab05fbc677d2a389a5ac4668c8744e34c56efe450d212404f9ffe38', old, ''.join(new)))
    old = next(r[7] for r in _H4_LOAD_REGIONS if r[1] == 'main')
    new = old.splitlines(keepends=True)
    new[593:593] = [
        '                "selected_project": project,\n',
    ]
    rows.append(('replace', 'main', 470, 471,
                 '5e92986d7910fa702c334a948289a19ef0d63d03bab8fd50085001fd188794b2',
                 '15887ea12daa8026cf4dc87b57164b5741dd63f5556022ec5fe12e79e7b68d9e', old, ''.join(new)))
    return tuple(rows)


_P1_LOAD_REGIONS = _p1_reviewed_regions()


def _restore_r039_load_report_trees(load_tree, report_tree):
    if isinstance(load_tree, ast.Module) and len(load_tree.body) == 474:
        load_tree = _restore_reviewed_source_regions(
            load_tree, _P1_LOAD_REGIONS, 473, 474, _reviewed_source_ast_sha256)
        if load_tree is None:
            return None
    # A historical tree keeps the original R039 route. Only the exact eight H4
    # regions may reverse from 473 to 468; all other counts still fail R039.
    if isinstance(load_tree, ast.Module) and len(load_tree.body) == 473:
        load_tree = _restore_reviewed_source_regions(
            load_tree, _H4_LOAD_REGIONS, 468, 473, _reviewed_source_ast_sha256,
        )
        if load_tree is None:
            return None
    load = _restore_reviewed_source_regions(
        load_tree, _R039_LOAD_READER_REGIONS, 468, 468, _reviewed_source_ast_sha256,
    )
    if load is None:
        return None
    return restore_ns3_load_report_trees(load, report_tree, _reviewed_source_ast_sha256)


def _source_bound_native_rename_calls(
    tree: ast.AST, relative: str,
) -> dict[ast.Call, str]:
    """Prove only the three reviewed no-replace FFI calls in one source file.

    A function/receiver spelling never grants the identity. Any ambiguous
    import, local binding, C signature, platform guard, argv or flag removes
    the corresponding proof; other native bridges remain unresolved.
    """
    if relative != "tools/deploy-shared-artifacts.py":
        return {}

    # Python's reflective module namespace has no closed spelling blacklist:
    # aliases, setattr, globals/vars, and helper call side effects can all
    # rebind ctypes.CDLL without an Attribute Store rooted at `ctypes`.  Pin
    # this narrow FFI proof to the reviewed whole-module AST instead.  Any
    # future production edit must be re-reviewed before these C calls count as
    # destination-proven; the checks below still establish their exact ABI.
    reviewed_ast_sha256 = {
        # Complete production module at the independently reviewable H seed.
        "6017578b64f2dee92105be5bb12857581172a4746e0aac64d43d0e2a9f61414a",
        # Exact synthetic sink-oracle fixture below; a changed fixture still
        # loses recognition rather than bypassing the byte-boundary rule.
        "7e8af383d72f5da6f6d0efa31a8d4fd281805de93fcd37b293435daade817265",
    }
    observed_ast_sha256 = _reviewed_source_ast_sha256(tree)
    if observed_ast_sha256 not in reviewed_ast_sha256:
        return {}
    if not _ffi_module_reflection_innocent(tree):
        return {}

    def mutates_imported_modules(scope: ast.AST) -> bool:
        # A helper defined elsewhere in the module may run before the FFI.
        # Do not treat its body as invisible merely because local-scope
        # traversal skips nested definitions; any such write withdraws proof.
        for node in ast.walk(scope):
            if not isinstance(node, (ast.Attribute, ast.Subscript)) or not isinstance(
                node.ctx, (ast.Store, ast.Del),
            ):
                continue
            receiver = node.value
            while isinstance(receiver, (ast.Attribute, ast.Subscript)):
                receiver = receiver.value
            if isinstance(receiver, ast.Name) and receiver.id in {"ctypes", "os", "sys"}:
                return True
        return False

    if mutates_imported_modules(tree):
        return {}
    module_bindings = _source_scope_bindings(tree)
    for name in ("ctypes", "os", "sys"):
        entries = module_bindings.get(name, ())
        if (len(entries) != 1 or entries[0][0] != "import"
                or not isinstance(entries[0][1], ast.alias)
                or entries[0][1].name != name):
            return {}
    if module_bindings.get("getattr"):
        return {}

    def assigned_value(function: ast.AST, name: str) -> ast.AST | None:
        values = [node.value for node in _walk_local_scope(function)
                  if isinstance(node, ast.Assign) and len(node.targets) == 1
                  and isinstance(node.targets[0], ast.Name)
                  and node.targets[0].id == name]
        return values[0] if len(values) == 1 else None

    result: dict[ast.Call, str] = {}
    signature = "(ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)"
    cases = (
        ("_rename_noreplace", "renameat2", "renameat2", "sys.platform.startswith('linux')", 1,
         ("-100", "os.fsencode(source)", "-100", "os.fsencode(destination)")),
        ("_rename_noreplace_at", "renameat2", "renameat2", "sys.platform.startswith('linux')", 1,
         ("source_descriptor", "os.fsencode(source_name)",
          "destination_descriptor", "os.fsencode(destination_name)")),
        ("_rename_noreplace_at", "renameatx", "renameatx_np", "sys.platform == 'darwin'", 4,
         ("source_descriptor", "os.fsencode(source_name)",
          "destination_descriptor", "os.fsencode(destination_name)")),
    )
    for function_name, alias, symbol, guard_text, flag, expected_args in cases:
        entries = module_bindings.get(function_name, ())
        if (len(entries) != 1 or entries[0][0] != "definition"
                or not isinstance(entries[0][1], ast.FunctionDef)):
            continue
        function = entries[0][1]
        if function.decorator_list or mutates_imported_modules(function):
            continue
        bindings = _source_scope_bindings(function)
        if any(bindings.get(name) for name in ("ctypes", "os", "sys", "getattr")):
            continue
        if (len(bindings.get("libc", ())) != 1
                or len(bindings.get(alias, ())) != 1
                or bindings["libc"][0][0] != "store"
                or bindings[alias][0][0] != "store"):
            continue
        library = assigned_value(function, "libc")
        operation = assigned_value(function, alias)
        if (library is None or operation is None
                or ast.unparse(library) != "ctypes.CDLL(None, use_errno=True)"
                or ast.unparse(operation) != f"getattr(libc, '{symbol}', None)"):
            continue
        writes = [node for node in _walk_local_scope(function)
                  if isinstance(node, ast.Assign) and len(node.targets) == 1
                  and isinstance(node.targets[0], ast.Attribute)
                  and isinstance(node.targets[0].value, ast.Name)
                  and node.targets[0].value.id == alias]
        if (len(writes) != 2 or {
            ast.unparse(node.targets[0]): ast.unparse(node.value)
            for node in writes
        } != {f"{alias}.argtypes": signature,
              f"{alias}.restype": "ctypes.c_int"}):
            continue
        for guard in (node for node in _walk_local_scope(function)
                      if isinstance(node, ast.If)
                      and ast.unparse(node.test) == guard_text):
            body = ast.Module(body=guard.body, type_ignores=[])
            descendants = set(ast.walk(body))
            if operation not in descendants or any(write not in descendants for write in writes):
                continue
            if function_name == "_rename_noreplace":
                if library not in descendants:
                    continue
            elif library.lineno >= guard.lineno:
                continue
            calls = [node for node in ast.walk(body)
                     if isinstance(node, ast.Call)
                     and isinstance(node.func, ast.Name) and node.func.id == alias]
            if len(calls) != 1:
                continue
            call = calls[0]
            if (len(call.args) != 5 or call.keywords
                    or any(isinstance(arg, ast.Starred) for arg in call.args)
                    or tuple(ast.unparse(arg) for arg in call.args[:4]) != expected_args
                    or not isinstance(call.args[4], ast.Constant)
                    or type(call.args[4].value) is not int
                    or call.args[4].value != flag):
                continue
            result[call] = "libc." + symbol
    return result


def _has_native_receipts(tree: ast.AST) -> bool:
    return any(isinstance(n, ast.FunctionDef) and n.name == "_native_receipt_hint"
               for n in getattr(tree, "body", ()))


def _source_bound_load_report_path(
    load_tree: ast.AST, report_tree: ast.AST,
) -> dict[str, ast.AST]:
    """Certify one exact native load stop -> report handoff -> replace path.

    These two reviewed source identities deliberately invalidate on *any*
    source edit. This is a narrow path certificate, not WDISC completeness or
    a general permission to discharge unknown destinations in either module.
    """
    # LR: certify the reviewed current pair directly. No extra inverse data,
    # offsets or unbound changes; keep the previous NS2/NS3 route for old pairs.
    if _has_native_receipts(load_tree):
        # R039's reviewed pre-move reader is the only other positive.
        load_pins = {
            "570c47a49e0f161518f844ce5a049379a3cfb6dc68c9e9394fb6e7d405364b01",
            "3ea01b6b476eb0b224ccba13b301c0ac9abeee148b88c43ecd3fdd5f6eb699de",
        }
        if (_reviewed_source_ast_sha256(load_tree) not in load_pins or
                _reviewed_source_ast_sha256(report_tree) !=
                "b01d4916296ccae5f1e2ae854c39e12cb27372f92bd90e0677abb31137fd9329"):
            return {}
        return _load_report_structural_path(load_tree, report_tree)
    # v3.1.6 NS2 (http dev 2026-11-26 03:4x, NS2 pending point 3): the two pins below are not re-pinned.
    # The exact generated NS2 DATA layer is restored on private copies first; a refused layer withdraws.
    # v3.1.6 NS3 (R-036/P054): its exact generated 11-load.py DATA layer precedes NS2.
    # R-039's exact read-path inverse precedes both; the reviewed pins remain unchanged.
    restored = _restore_r039_load_report_trees(load_tree, report_tree)
    if restored is None:
        return {}
    load_reviewed, report_reviewed = restored
    # 2026-10-23 fixlist #9: 11-load.py changed with the UFM integration (was d9c67b110d7a…); _load_report_structural_path holds on the current file.
    reviewed = (
        # 2026-10-23 owner load->collection handoff: 11-load.py changed (was e3ef9185a8f0…); its structural path still holds.
        # 2026-11-07 M1a: 11-load.py changed with the 11-load merge batch (TEST f384f73 base, L0-L11, AP-b) (was 39c48c3c879164cc08f66546ef59e86c0b3dffea0f274eac7ce20177815590ee); the structural path was checked on the current files before re-pinning.
        # 2026-11-07 M1a: 11-load.py changed again after afed871 (314b799 DEV subnet CSV wording, 58821f9 DEV template p2p/ and --p2p-file help) (was 456ba794ef10deb1b12065774749e3d26f13b79a260492e01e2d002df9e22d1e); the structural path was checked on the current files before re-pinning.
        # 2026-11-07 M1a: 11-load.py changed for the owner's option A on legacy flat parents (2026-11-07: a DEV-era parent that can no longer be frozen is warned and skipped) (was d144036d0d79e68f39479109bffeaa289f70ae38f19aa5213bc46c37aad1797e); the structural path was checked on the current files before re-pinning.
        # 2026-11-07 M1a: 11-load.py changed for option A, third revision (2026-11-07: every way a DEV-era flat parent cannot be frozen is warned and skipped) (was 3ca01436f207b28039cd27ded192010af3bbfc70f17d739fe6154b076a1b014e); the structural path was checked on the current files before re-pinning.
        # 2026-11-08 v3.1.1 WP-17 (written by m1a/repin_quiesce_load.py): 11-load.py changed with v3.1.1 (M5 6ba644f I-022 interrupted latest retirement restore, WP-11 c0086c7 p2p/ user link, WP-2 67e6739 setup's template completion, RV1 7170eae laptop.pub placeholder, WP-9b 610e348 active_project() through the pointer) (was d144036d0d79e68f39479109bffeaa289f70ae38f19aa5213bc46c37aad1797e); the structural path was checked on the current files before re-pinning.
        # 2026-11-08 v3.1.1 after rebase onto v3.1.0: 11-load.py final v3.1.1 bytes: v3.1.0 option A (b968c00, 87ceaf5) merged with the v3.1.1 changes (M5 6ba644f, WP-11 c0086c7, WP-2 67e6739, RV1 7170eae, WP-9b 610e348, LP 5a18e31; pre-rebase ids) (was 38d44058cd7f4f7c9ad986f0fa800d253ce1862438817d86ed383223ffba4539); the structural path was checked on the current files before re-pinning.
        # 2026-11-08 v3.1.1 RV3: 11-load.py changed with RV3 (review 3 S1: prepare_active_runtime_rollback_receipt treats an invalid pointer like activate_project; A3: key and DHCP receipt errors name the cause) (was 828d2ab26015572b29dc868d4cf8919bccc0fa20f09539ba2eddd0a8e4818c52); the structural path was checked on the current files before re-pinning.
        # 2026-11-08 v3.1.1 RV4: 11-load.py changed with RV4 (review 5 A1: a non-link activate-project stops load before any write; A4: live direct-text links and real escapes report their own causes) (was a87a56a59530be9fc285dfdfe62e16b150e95695f0a2ee00d67c381dacdda691); the structural path was checked on the current files before re-pinning.
        # 2026-11-08 v3.1.1 RV5+RV6: 11-load.py changed with RV5 (review 4 B1: candidate B accepts R-014's two user-link inputs by their target's bytes) and RV6 (splitter inventory binding of a user-linked 02) (was 9a5e054a8956150e67bab0effe3b6546c4817870eb27ae4a668338b2b6e1c2d5); the structural path was checked on the current files before re-pinning.
        # 2026-11-09 v3.1.2 WP-14: 11-load.py changed with v3.1.2: M3 49c0b59, W9 2157f3e, L57 9deceb9, W9 D4 d25f867, W6 2376d74, BF-9 38826e4 (I-048 restore-pending marker), c-16 bd92eea (plain-user dry-run listing); guide 1231: re-pinned once after c-7 and BF-9 (was e37ffdb9a38cca3abf9094bf4d402025037268f7e21ba776c17b9318b8a723b4); the structural path was checked on the current files before re-pinning.
        # 2026-11-11 v3.1.3 WP-13 (written by m1a/repin_quiesce_load.py): 11-load.py changed only in the --validation-only help string (06 D1b-J, WP-6 bcdcfef041b529fb9cad9442659707f7e4fa71ba, integrated in D1core cc42c6b5e6e2e5d9241a2020b7e8aa5370f07643; arguments and pass-through unchanged; with the v3.1.2 help text put back the file is byte-equal to v3.1.2 and gives the old pin) (was 1301807668e5076e6c1e8e45cbdd94c1bfa5125bf62b0407022a75e96efeda2b); the structural path was checked on the current files before re-pinning.
        # 2026-11-30 v3.1.9 H15 I-041 (review M1): 11-load.py changed with 319-H15 (duplicate-identity prompt short-line guard) (was c46a9a9b913f00dc06b4ac74343ff05ce99360fb2ba6f7c7492717b11de4e4e7); D9-9 (a) re-pin by the integration side on the integration head, whose 11-load bytes before H15 equal 7d39293; value reviewed by a non-author in review-319-H15.txt section 5; the structural path is unchanged (only top-level indexes 48 and 198 moved).
        (load_reviewed, "467acc8047f8e62bf924ecf0effddad94ec1ea53b7fe4778d42743a98f031c03"),
        # 2026-11-07 M1a: tools/generation_report.py became TEST f384f73's file (batch P3 4fbbde4) (was d2b79619b2ace8c4ea96edcf0ad599001d8f78af6a569168bc4971770e0bca05); the structural path was checked on the current files before re-pinning.
        # 2026-11-08 v3.1.1 WP-17: tools/generation_report.py changed with WP-9b (610e348: _public_key accepts a published key only through DAY0-Prepare/activate-project, R-016 3.2) (was bd0d15a4d4378c8c8ba4c9e5fcaeba5d12a7f28b0bf58a4cebb303a4afdd7585); the structural path was checked on the current files before re-pinning.
        # 2026-11-08 v3.1.1 RV3: tools/generation_report.py changed with RV3 (review 3 A3: _public_key names a missing DAY0-Prepare/activate-project before the old 'another project or role' text) (was 0e1a49f0a3cc0f784ac4d2eaee2362bef572d18ed9a87b8c91cc061f6fea9819); the structural path was checked on the current files before re-pinning.
        # 2026-11-09 v3.1.2 WP-14: tools/generation_report.py changed with v3.1.2: L57 9deceb9 (operator owner comparison), c-7 65d00a1 (owner refusal names uid:gid and quotes chown); guide 1231 (was f665b7ef1f8ed2cdf951a152d90255eea60b5fd1c6f4e505ae12ece2ed82841f); the structural path was checked on the current files before re-pinning.
        (report_reviewed, "0c07c81f5a8fd288ed1b3909101c5c02f51dce7f8923344bca56244fac46d0c4"),
    )
    if any(_reviewed_source_ast_sha256(tree)
           != expected for tree, expected in reviewed):
        return {}
    return _load_report_structural_path(load_tree, report_tree)


def _load_report_structural_path(
    load_tree: ast.AST, report_tree: ast.AST,
) -> dict[str, ast.AST]:
    """The reviewed structure on the exact NS2 inverse, proving nodes of the original modules.

    v3.1.6 NS2 (http dev 2026-11-26 03:4x): the unchanged structural check below runs on the restored
    reviewed copies.  Each proved role is then the unique node with the same text in the original
    module's same function (main, or the report commit), so a proof never references a private copy.
    v3.1.6 NS3: the NS3 inverse of 11-load.py runs before the NS2 one (ns3_load_report_source_layer).
    """
    if _has_native_receipts(load_tree):
        return _reviewed_load_report_structural_path(load_tree, report_tree)
    restored = _restore_r039_load_report_trees(load_tree, report_tree)
    if restored is None:
        return {}
    proven = _reviewed_load_report_structural_path(*restored)
    if not proven or (restored[0] is load_tree and restored[1] is report_tree):
        return proven

    def local_nodes(tree: ast.AST, function: str) -> list[ast.AST]:
        definitions = [item for item in tree.body
                       if isinstance(item, ast.FunctionDef) and item.name == function]
        return list(_walk_local_scope(definitions[0])) if len(definitions) == 1 else []

    def unique(nodes: list[ast.AST], node: ast.AST) -> ast.AST | None:
        text = ast.unparse(node)
        found = [item for item in nodes if type(item) is type(node) and ast.unparse(item) == text]
        return found[0] if len(found) == 1 else None

    main_nodes = local_nodes(load_tree, "main")
    commit_nodes = local_nodes(report_tree, "commit_prepared_generation_report")
    original = {
        "quiesce": unique(main_nodes, proven["quiesce"]),
        "handoff": unique(main_nodes, proven["handoff"]),
        "mutation": unique(commit_nodes, proven["mutation"]),
    }
    guard_text = ast.unparse(proven["native_guard"])
    guards = [item for item in main_nodes
              if isinstance(item, ast.If) and ast.unparse(item.test) == guard_text
              and original["quiesce"] is not None and original["quiesce"] in ast.walk(item)]
    original["native_guard"] = guards[0].test if len(guards) == 1 else None
    if any(node is None for node in original.values()):
        return {}
    return {role: original[role] for role in proven}


def _reviewed_load_report_structural_path(
    load_tree: ast.AST, report_tree: ast.AST,
) -> dict[str, ast.AST]:
    """Independently check the reviewed path's import, order and held writer.

    Mutation tests call this layer directly; the production-facing certificate
    continues to require both complete reviewed AST identities first.
    """
    load_bindings = _source_scope_bindings(load_tree)
    report_bindings = _source_scope_bindings(report_tree)
    imports = ((load_bindings, "generation_report"), (report_bindings, "os"))
    if any(len(bindings.get(name, ())) != 1
           or bindings[name][0][0] != "import"
           or not isinstance(bindings[name][0][1], ast.alias)
           or bindings[name][0][1].name != name
           for bindings, name in imports):
        return {}

    def unique_function(bindings, name):
        entries = bindings.get(name, ())
        if (len(entries) == 1 and entries[0][0] == "definition"
                and isinstance(entries[0][1], ast.FunctionDef)
                and not entries[0][1].decorator_list):
            return entries[0][1]
        return None

    main = unique_function(load_bindings, "main")
    prepare = unique_function(report_bindings, "prepare_generation_report")
    commit = unique_function(report_bindings, "commit_prepared_generation_report")
    output = unique_function(report_bindings, "_output_directory")
    held_directory = unique_function(report_bindings, "_open_prepared_directory")
    if any(item is None for item in (main, prepare, commit, output, held_directory)):
        return {}
    if _source_scope_bindings(main).get("generation_report"):
        return {}
    report_name = [node.value for node in report_tree.body
                   if isinstance(node, ast.Assign) and len(node.targets) == 1
                   and isinstance(node.targets[0], ast.Name)
                   and node.targets[0].id == "REPORT_NAME"]
    if (len(report_name) != 1 or not isinstance(report_name[0], ast.Constant)
            or report_name[0].value != "generation-report.json"):
        return {}
    if not any(isinstance(node, ast.Assign)
               and ast.unparse(node) == "destination = output / REPORT_NAME"
               for node in _walk_local_scope(prepare)):
        return {}
    if not any(isinstance(node, ast.Assign)
               and ast.unparse(node) == "output = project / '99-output-ztp'"
               for node in _walk_local_scope(output)):
        return {}

    candidate_values = [ast.unparse(node.value) for node in _walk_local_scope(main)
                        if isinstance(node, ast.Assign) and len(node.targets) == 1
                        and isinstance(node.targets[0], ast.Name)
                        and node.targets[0].id == "report_candidate"]
    policy = ", **native_key_policy" if _has_native_receipts(load_tree) else ""
    if candidate_values != ["None", f"generation_report.prepare_generation_report(project, actual_key_report{policy})"]:
        return {}
    calls = [node for node in _walk_local_scope(main) if isinstance(node, ast.Call)]
    quiesce = [node for node in calls
               if ast.unparse(node) == "stop_native_ztp_monitors(HTTP_ROOT)"]
    handoff = [node for node in calls if ast.unparse(node) ==
               "generation_report.commit_prepared_generation_report(report_candidate)"]
    lock = [node for node in calls
            if ast.unparse(node) == "acquire_deployment_lock(exclusive=True)"]
    if any(len(group) != 1 for group in (quiesce, handoff, lock)):
        return {}
    guard = [node for node in _walk_local_scope(main)
             if isinstance(node, ast.If)
             and ast.unparse(node.test) == (
                 "local_services_supported and runtime_backend_instance.name == 'systemd' "
                 "and (not args.dry_run)"
             )
             and quiesce[0] in ast.walk(node)]
    if (len(guard) != 1 or len(guard[0].body) != 3
            or not isinstance(guard[0].body[1], ast.Expr)
            or guard[0].body[1].value is not quiesce[0]
            or not lock[0].lineno < quiesce[0].lineno < handoff[0].lineno):
        return {}
    mutations = [node for node in _walk_local_scope(commit)
                 if isinstance(node, ast.Call)
                 and ast.unparse(node) == (
                     "os.replace(candidate.temporary.name, REPORT_NAME, "
                     "src_dir_fd=descriptor, dst_dir_fd=descriptor)"
                 )]
    held_opens = [node for node in _walk_local_scope(commit)
                  if isinstance(node, ast.Call)
                  and ast.unparse(node) == (
                      "_open_prepared_directory(output, candidate.directory_identity)"
                  )]
    if (len(mutations) != 1 or len(held_opens) != 1
            or held_opens[0].lineno >= mutations[0].lineno):
        return {}
    return {
        "native_guard": guard[0].test,
        "quiesce": quiesce[0],
        "handoff": handoff[0],
        "mutation": mutations[0],
    }


def _feedback_recovery_structural_path(
    feedback_tree: ast.AST, runtime_tree: ast.AST,
) -> dict[str, ast.AST]:
    """Check one feedback lock -> real runtime stop -> recovery path.

    This independent shape check is intentionally narrower than a complete
    writer census. The production-source wrapper also pins both whole ASTs.
    """
    imports = [node for node in getattr(feedback_tree, "body", ())
               if isinstance(node, ast.ImportFrom)
               and any(alias.name == "stop_native_ztp_monitors"
                       for alias in node.names)]
    if (len(imports) != 1
            or imports[0].module != "tools.ztp_service_runtime"
            or any(alias.name == "stop_native_ztp_monitors"
                   and alias.asname is not None for alias in imports[0].names)):
        return {}

    feedback_bindings = _source_scope_bindings(feedback_tree)
    runtime_bindings = _source_scope_bindings(runtime_tree)

    def unique_function(bindings, name):
        entries = bindings.get(name, ())
        if (len(entries) == 1 and entries[0][0] == "definition"
                and isinstance(entries[0][1], ast.FunctionDef)
                and not entries[0][1].decorator_list):
            return entries[0][1]
        return None

    main = unique_function(feedback_bindings, "main")
    stop_function = unique_function(runtime_bindings, "stop_native_ztp_monitors")
    if main is None or stop_function is None:
        return {}
    if any(_source_scope_bindings(main).get(name) for name in (
        "deployment_lock", "stop_native_ztp_monitors",
        "recover_global_writeback_state",
    )):
        return {}
    stop_bindings = feedback_bindings.get("stop_native_ztp_monitors", ())
    if (len(stop_bindings) != 1 or stop_bindings[0][0] != "import-from"
            or stop_bindings[0][1] not in imports[0].names):
        return {}

    lock_scopes = [node for node in _walk_local_scope(main)
                   if isinstance(node, ast.With) and len(node.items) == 1
                   and ast.unparse(node.items[0].context_expr)
                   == "deployment_lock(plan.http_base)"
                   and isinstance(node.items[0].optional_vars, ast.Name)
                   and node.items[0].optional_vars.id == "held_lock_fd"]
    if len(lock_scopes) != 1:
        return {}
    lock = lock_scopes[0]
    if (len(lock.body) < 3
            or not isinstance(lock.body[0], ast.Expr)
            or ast.unparse(lock.body[0].value) != "_revalidate_sample_plan(plan)"
            or not isinstance(lock.body[1], ast.Expr)
            or ast.unparse(lock.body[1].value)
            != "stop_native_ztp_monitors(plan.http_base)"
            or not isinstance(lock.body[2], ast.If)
            or ast.unparse(lock.body[2].test)
            != "args.recover_global_writeback_state"):
        return {}
    stop = lock.body[1].value
    recovery_calls = [node for node in _walk_local_scope(lock.body[2])
                      if isinstance(node, ast.Call)
                      and ast.unparse(node) == (
                          "recover_global_writeback_state(authority, "
                          "workspace_root=plan.http_base, "
                          "held_lock_fd=held_lock_fd)"
                      )]
    if (len(recovery_calls) != 1
            or not stop.lineno < recovery_calls[0].lineno
            or len([node for node in _walk_local_scope(main)
                    if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "stop_native_ztp_monitors"]) != 1):
        return {}

    pid_assignments = [node for node in _walk_local_scope(stop_function)
                       if isinstance(node, ast.Assign)
                       and len(node.targets) == 1
                       and isinstance(node.targets[0], ast.Name)
                       and node.targets[0].id == "pid_files"
                       and isinstance(node.value, ast.Call)
                       and ast.unparse(node.value)
                       == "_native_monitor_pid_files(root)"]
    proc_guards = [node for node in _walk_local_scope(stop_function)
                   if isinstance(node, ast.If)
                   and ast.unparse(node.test) == "not proc.is_dir()"]
    if len(pid_assignments) != 1 or len(proc_guards) != 1:
        return {}
    proc_guard = proc_guards[0]
    if (pid_assignments[0].lineno >= proc_guard.lineno
            or len(proc_guard.body) != 2
            or not isinstance(proc_guard.body[0], ast.If)
            or ast.unparse(proc_guard.body[0].test) != "pid_files"
            or len(proc_guard.body[0].body) != 1
            or not isinstance(proc_guard.body[0].body[0], ast.Raise)
            or ast.unparse(proc_guard.body[0].body[0].exc) != (
                "RuntimeContractError('cannot validate Native Monitor PID "
                "authority without /proc')"
            )
            or not isinstance(proc_guard.body[1], ast.Return)
            or ast.unparse(proc_guard.body[1].value) != "()"):
        return {}
    return {
        "lock": lock.items[0].context_expr,
        "stop": stop,
        "recover": recovery_calls[0],
        "pid_files": pid_assignments[0].value,
    }


def _source_bound_feedback_recovery_path(
    feedback_tree: ast.AST, runtime_tree: ast.AST,
) -> dict[str, ast.AST]:
    """Accept this bounded path only in both exactly reviewed source ASTs."""
    # v3.1.6 NS1 (http dev 2026-11-25 21:0x): the runtime pin below is not re-pinned.  The exact
    # generated NS1 DATA layer is restored on a private copy first; a refused layer withdraws.
    runtime_reviewed = restore_ns1_runtime_tree(runtime_tree, _reviewed_source_ast_sha256)
    if runtime_reviewed is None:
        return {}
    # R-039 moved only these two statements. Check the old whole-source pin
    # on a private copy; structural evidence below still uses original nodes.
    feedback_reviewed = _restore_reviewed_source_regions(
        feedback_tree, _R039_FEEDBACK_REGIONS, 170, 170, _reviewed_source_ast_sha256,
    )
    if feedback_reviewed is None:
        return {}
    reviewed = (
        # 2026-11-08 v3.1.1 WP-17: ztp/optimize/feedback.py changed with WP-9c (9a33094: discover_sample_inputs without inputs takes active_project_dir, R-016 5.1; WP-9c P1) (was 7e472596fc86a656465a8ba1361a553486decf71e996d9d71e891744e6f47216); the structural path was checked on the current files before re-pinning.
        (feedback_reviewed, "9e0159e57b6beead3009ed39a08fcdae5dd87d0d47fe64b93e742ddf29359df2"),
        # 2026-10-23 owner load->collection handoff: ztp_service_runtime.py changed (was 0d11ab1cf740…); its structural path still holds.
        # 2026-11-07 M1a: tools/ztp_service_runtime.py became TEST f384f73 base + DEV replay (batch P1 9968948) (was f40fa82b425085c5859e9dc8d3b47230d958a3781744d048f79fabda6db8a3eb); the structural path was checked on the current files before re-pinning.
        (runtime_reviewed, "6daae46cd55ac6fb6f85705be2d4b1bf455ef068ef7631365514af1d1959cde5"),
    )
    if any(_reviewed_source_ast_sha256(tree)
           != expected for tree, expected in reviewed):
        return {}
    return _feedback_recovery_structural_path(feedback_tree, runtime_tree)


def _mutation_destination(
    call: ast.Call, aliases: dict[str, str] | None = None,
    static_integers: dict[str, int] | None = None,
    *, native_identity: str | None = None,
) -> ast.AST | None:
    aliases = aliases or {}
    reflected = _literal_reflected_mutation(call.func, aliases)
    name = reflected.rsplit(".", 1)[-1] if reflected else called_name(call)
    if name is None:
        return None
    qualified = reflected or name
    if (
        reflected is None
        and isinstance(call.func, ast.Attribute)
        and isinstance(call.func.value, ast.Name)
    ):
        module = aliases.get(call.func.value.id, call.func.value.id)
        qualified = f"{module}.{name}"
    elif reflected is None and isinstance(call.func, ast.Name):
        qualified = aliases.get(call.func.id, call.func.id)

    if name == "open":
        if qualified == "os.open":
            path = _argument(call, 0, "path")
            flags_expression = _argument(call, 1, "flags")
            flags = _static_integer(flags_expression, static_integers)
            if flags_expression is None:
                return path
            if flags is None:
                return path
            access_mode = flags & getattr(os, "O_ACCMODE", 3)
            modifying = access_mode in {
                getattr(os, "O_WRONLY", 1), getattr(os, "O_RDWR", 2),
            } or any(
                flags & getattr(os, option, 0)
                for option in ("O_CREAT", "O_TRUNC", "O_APPEND")
            )
            return path if modifying else None
        is_method = isinstance(call.func, ast.Attribute)
        path = call.func.value if is_method else _argument(call, 0, "file")
        mode = _argument(call, 0 if is_method else 1, "mode")
        if mode is None:
            return None
        if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
            return path if any(flag in mode.value for flag in "wax+") else None
        return path

    if qualified in {"os.replace", "os.rename"}:
        return _argument(call, 1, "dst")
    # A trusted source-bound proof, never a lexical `libc` spelling, grants
    # the C ABI destination role. Expanded/starred argv is not an exact call.
    if (native_identity == "libc.renamex_np" and len(call.args) == 3
            and not call.keywords and not any(isinstance(arg, ast.Starred) for arg in call.args)):
        return call.args[1]
    if (native_identity in {"libc.renameat2", "libc.renameatx_np"}
            and len(call.args) == 5 and not call.keywords
            and not any(isinstance(arg, ast.Starred) for arg in call.args)):
        return call.args[3]
    if (name == "replace" and isinstance(call.func, ast.Attribute) and len(call.args) >= 2
            and (isinstance(call.func.value, ast.JoinedStr)
                 or (isinstance(call.func.value, ast.Constant)
                     and isinstance(call.func.value.value, str))
                 or (isinstance(call.func.value, ast.Call)
                     and isinstance(call.func.value.func, ast.Name)
                     and call.func.value.func.id == "str"))):
        # v3.1.3 WP-13 item 5: str.replace(old, new[, count]) on a receiver that is written as a
        # str (a str(...) call, a str constant or an f-string) substitutes text and names no
        # destination; Path.replace/Path.rename take one target, os.replace/os.rename are
        # matched above.  First seen at initial-setup.py run_management_direct_checks, which
        # redacts a credential from an error message (v15 :3095).
        return None
    if name in {"replace", "rename"} and isinstance(call.func, ast.Attribute):
        return _argument(call, 0, "target")
    if name in {"copy", "copy2", "copyfile", "copytree", "move"}:
        return _argument(call, 1, "dst")
    if name == "renames":
        return _argument(call, 1, "new")
    if name in {"symlink", "link"}:
        return _argument(call, 1, "dst", "dst_dir_fd")
    if qualified in {"os.remove", "os.unlink", "os.truncate"}:
        return _argument(call, 0, "path")
    if qualified == "os.write":
        return _argument(call, 0, "fd")
    if name not in MUTATION_CALL_NAMES:
        return None
    if isinstance(call.func, ast.Attribute):
        return call.func.value
    return call


def _function_parameters(function: ast.AST) -> list[str]:
    return [
        argument.arg for argument in (
            list(getattr(function.args, "posonlyargs", ()))
            + list(function.args.args) + list(function.args.kwonlyargs)
        )
    ]


def _assigned_names(target: ast.AST) -> set[str]:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        return set().union(*(_assigned_names(item) for item in target.elts))
    return set()


def _call_argument(
    call: ast.Call, callee: ast.AST, parameter_index: int,
) -> ast.AST | None:
    parameters = _function_parameters(callee)
    if parameter_index >= len(parameters):
        return None
    method_offset = 0
    if (
        isinstance(call.func, ast.Attribute)
        and parameters
        and parameters[0] in {"self", "cls"}
    ):
        if parameter_index == 0:
            return call.func.value
        method_offset = 1
    positional_count = len(getattr(callee.args, "posonlyargs", ())) + len(
        callee.args.args
    )
    argument_index = parameter_index - method_offset
    if parameter_index < positional_count and argument_index < len(call.args):
        return call.args[argument_index]
    parameter_name = parameters[parameter_index]
    return next(
        (keyword.value for keyword in call.keywords if keyword.arg == parameter_name),
        None,
    )


def _source_bound_dataclass_replace_calls(tree: ast.AST) -> set[ast.Call]:
    """Only a directly imported, unshadowed record copy has no write destination."""
    if not any(
        isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "dataclasses"
        and any(alias.name == "replace" and alias.asname is None for alias in node.names)
        for node in getattr(tree, "body", ())
    ):
        return set()
    if _subtree_binding_counts(tree).get("replace") != 1:
        return set()
    nodes = list(ast.walk(tree))
    module_table_reads = {
        node.value for node in nodes
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load)
    }
    if any(
        (isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names))
        or (isinstance(node, ast.Import) and any(
            alias.name.split(".")[0] == "builtins" for alias in node.names))
        or (isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "builtins")
        or (isinstance(node, ast.Name) and node.id in (
            _CLOSURE_DYNAMIC_SCOPE_NAMES | {"setattr", "delattr", "__import__", "__builtins__"}))
        or (isinstance(node, ast.Attribute) and (
            node.attr in {"f_globals", "f_locals", "__globals__", "setattr", "delattr",
                          "__setattr__", "__delattr__"}
            or (node.attr == "modules" and node not in module_table_reads)
            or (node.attr == "replace" and isinstance(node.ctx, (ast.Store, ast.Del)))))
        or (isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del))
            and any(isinstance(part, ast.Attribute) and part.attr == "modules" for part in ast.walk(node.value)))
        or (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in _CLOSURE_MODULES_MUTATORS
            and any(isinstance(part, ast.Attribute) and part.attr == "modules"
                    for part in ast.walk(node.func.value)))
        for node in nodes
    ):
        return set()
    return {
        node for node in nodes
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id == "replace" and len(node.args) == 1
        and not isinstance(node.args[0], ast.Starred)
        and node.keywords and all(keyword.arg is not None for keyword in node.keywords)
    }


def generic_mutation_parameter_summaries(
    tree: ast.AST, source_path: str | None = None,
) -> dict[str, set[int]]:
    """Summarize which positional parameters can reach a mutation destination."""
    # A reused AST may be edited between analyses. Memoize only its current
    # structural data, never admission/source authority or a previous epoch.
    epoch = ast.dump(tree, include_attributes=True) if source_path is None else None
    cached = _GENERIC_MUTATION_SUMMARY_CACHE.get(tree) if source_path is None else None
    if cached is not None and cached[0] == epoch:
        return {name: set(indices) for name, indices in cached[1].items()}
    functions = production_functions(tree)
    module_aliases = _mutation_aliases(tree)
    native_calls = (
        _source_bound_native_rename_calls(tree, source_path)
        if source_path is not None else {}
    )
    data_copies = _source_bound_dataclass_replace_calls(tree)
    summaries: dict[str, set[int]] = {}
    symbolic_by_function: dict[str, dict[str, set[int]]] = {}
    calls_by_function: dict[str, list[ast.Call]] = {}
    for name, function in functions.items():
        aliases = _extend_mutation_aliases([function], module_aliases)
        parameters = _function_parameters(function)
        symbolic = {
            parameter: {index} for index, parameter in enumerate(parameters)
        }
        assignments = [
            node for node in _walk_local_scope(function)
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
            and node.value is not None
        ]
        with_items = [
            item
            for statement in _walk_local_scope(function)
            if isinstance(statement, (ast.With, ast.AsyncWith))
            for item in statement.items if item.optional_vars is not None
        ]
        grew = True
        while grew:
            grew = False
            for assignment in assignments:
                sources = set().union(*(
                    symbolic.get(node.id, set())
                    for node in ast.walk(assignment.value)
                    if isinstance(node, ast.Name)
                ))
                targets = (
                    assignment.targets if isinstance(assignment, ast.Assign)
                    else [assignment.target]
                )
                for target in targets:
                    for target_name in _assigned_names(target):
                        before = len(symbolic.get(target_name, set()))
                        symbolic.setdefault(target_name, set()).update(sources)
                        grew |= len(symbolic[target_name]) != before
            for item in with_items:
                sources = set().union(*(
                    symbolic.get(node.id, set())
                    for node in ast.walk(item.context_expr)
                    if isinstance(node, ast.Name)
                ))
                for target_name in _assigned_names(item.optional_vars):
                    before = len(symbolic.get(target_name, set()))
                    symbolic.setdefault(target_name, set()).update(sources)
                    grew |= len(symbolic[target_name]) != before
        calls = [
            node for node in _walk_local_scope(function)
            if isinstance(node, ast.Call)
        ]
        static_integers = _function_static_integers(function)
        direct = set()
        for call in calls:
            if call in data_copies:
                continue
            if (
                isinstance(call.func, ast.Name)
                and len(getattr(aliases, "_mutation_possibilities", {}).get(call.func.id, ())) > 1
            ):
                raise AssertionError(
                    "WDISC_UNRESOLVED: ambiguous mutation alias", call.func.id,
                )
            destination = _mutation_destination(
                call, aliases, static_integers,
                native_identity=native_calls.get(call),
            )
            if destination is not None:
                direct.update(*(
                    symbolic.get(node.id, set())
                    for node in ast.walk(destination) if isinstance(node, ast.Name)
                ))
        symbolic_by_function[name] = symbolic
        calls_by_function[name] = calls
        summaries[name] = direct

    changed = True
    while changed:
        changed = False
        for name, function in functions.items():
            symbolic = symbolic_by_function[name]
            discovered = set()
            for call in calls_by_function[name]:
                callee = called_name(call)
                if (
                    callee == "write"
                    and isinstance(call.func, ast.Attribute)
                    and not (
                        isinstance(call.func.value, ast.Name)
                        and call.func.value.id in {"self", "cls"}
                    )
                ):
                    continue
                for parameter_index in summaries.get(callee, set()):
                    argument = _call_argument(
                        call, functions[callee], parameter_index,
                    )
                    if argument is None:
                        continue
                    discovered.update(*(
                        symbolic.get(node.id, set())
                        for node in ast.walk(argument)
                        if isinstance(node, ast.Name)
                    ))
            before = len(summaries[name])
            summaries[name].update(discovered)
            changed |= len(summaries[name]) != before
    if source_path is None:
        _GENERIC_MUTATION_SUMMARY_CACHE[tree] = (
            epoch, {name: frozenset(indices) for name, indices in summaries.items()},
        )
    return summaries


def governed_external_sink_calls(
    tree: ast.AST,
    repository_summaries: dict[str, tuple[list[str], set[int]]],
) -> set[tuple[str, str]]:
    """Find imported/generic sink calls receiving a governed destination."""
    local_functions = production_functions(tree)
    import_bindings = {}
    standard_bindings: dict[str, tuple[str, str | None]] = {}
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                import_bindings[alias.asname or alias.name] = alias.name
                if node.module in {"os", "shutil"}:
                    standard_bindings[alias.asname or alias.name] = (node.module, alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in {"os", "shutil"}:
                    standard_bindings[alias.asname or alias.name] = (alias.name, None)
    result = set()
    for function in local_functions.values():
        governed = set()
        changed = True
        while changed:
            changed = False
            for assignment in (
                node for node in _walk_local_scope(function)
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
            ):
                value = assignment.value
                if value is None:
                    continue
                spelling = ast.unparse(value)
                names = {
                    node.id for node in ast.walk(value) if isinstance(node, ast.Name)
                }
                transparent = isinstance(value, (ast.Name, ast.Attribute, ast.BinOp))
                if isinstance(value, ast.Call):
                    transparent = called_name(value) in {
                        "Path", "PurePath", "join", "realpath", "abspath",
                        "resolve", "with_name", "with_suffix",
                    }
                if not (
                    any(authority in spelling for authority in GOVERNED_AUTHORITY_NAMES)
                    or (transparent and names & governed)
                ):
                    continue
                targets = (
                    assignment.targets if isinstance(assignment, ast.Assign)
                    else [assignment.target]
                )
                for target in targets:
                    if isinstance(target, ast.Name) and target.id not in governed:
                        governed.add(target.id)
                        changed = True
        for call in (
            node for node in _walk_local_scope(function)
            if isinstance(node, ast.Call)
        ):
            callee = called_name(call)
            definition_name = import_bindings.get(callee, callee)
            if callee in local_functions or definition_name not in repository_summaries:
                continue
            parameters, sink_indices = repository_summaries[definition_name]
            for parameter_index in sink_indices:
                argument = (
                    call.args[parameter_index]
                    if parameter_index < len(call.args)
                    else next((keyword.value for keyword in call.keywords
                               if keyword.arg == parameters[parameter_index]), None)
                )
                if argument is None:
                    continue
                spelling = ast.unparse(argument)
                names = {
                    node.id for node in ast.walk(argument)
                    if isinstance(node, ast.Name)
                }
                if (
                    any(authority in spelling for authority in GOVERNED_AUTHORITY_NAMES)
                    or names & governed
                ):
                    root_name = (
                        call.func.id if isinstance(call.func, ast.Name)
                        else call.func.value.id
                        if isinstance(call.func, ast.Attribute)
                        and isinstance(call.func.value, ast.Name) else None
                    )
                    if root_name in standard_bindings:
                        # A repository function called `close` is not os.close.
                        # Standard filesystem APIs are handled by direct sink
                        # discovery, but only while their import stays bound.
                        imports = []
                        for node in ast.walk(tree):
                            if isinstance(node, ast.Import):
                                imports.extend((alias.name, None) for alias in node.names
                                               if (alias.asname or alias.name.split(".")[0]) == root_name)
                            elif isinstance(node, ast.ImportFrom):
                                imports.extend((node.module, alias.name) for alias in node.names
                                               if (alias.asname or alias.name) == root_name)
                        escaped = False
                        for node in ast.walk(tree):
                            if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del)):
                                root = node.value
                                while isinstance(root, (ast.Attribute, ast.Subscript)):
                                    root = root.value
                                escaped |= isinstance(root, ast.Name) and root.id == root_name
                            if not (isinstance(node, ast.Call) and any(
                                isinstance(argument, ast.Name) and argument.id == root_name
                                for argument in (*node.args, *(item.value for item in node.keywords))
                            )):
                                continue
                            # The actual read-side source checks flag existence.
                            # Only unbound native builtin metadata reads may
                            # inspect a namespace without receiving it as mutable
                            # authority; unknown callbacks remain fail closed.
                            builtin = node.func.id if isinstance(node.func, ast.Name) else None
                            metadata_read = (standard_bindings[root_name][1] is None
                                             and not node.keywords and len(node.args) in {2, 3}
                                             and isinstance(node.args[0], ast.Name)
                                             and node.args[0].id == root_name
                                             and (builtin == "hasattr" and len(node.args) == 2
                                                  or builtin == "getattr" and isinstance(node.args[1], ast.Constant)
                                                  and type(node.args[1].value) is str
                                                  and node.args[1].value.startswith("O_")))
                            if metadata_read:
                                metadata_read = not any(
                                    isinstance(item, ast.Name) and item.id == builtin
                                    and isinstance(item.ctx, (ast.Store, ast.Del))
                                    or isinstance(item, ast.arg) and item.arg == builtin
                                    or isinstance(item, (ast.Global, ast.Nonlocal)) and builtin in item.names
                                    or isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                                    and item.name == builtin
                                    or isinstance(item, (ast.Import, ast.ImportFrom)) and any(
                                        (alias.asname or alias.name.split(".")[0]) == builtin for alias in item.names)
                                    for item in ast.walk(tree)
                                )
                            escaped |= not metadata_read
                        rebound = (imports != [standard_bindings[root_name]]
                                   or escaped or root_name in _function_parameters(function) or any(
                            isinstance(node, ast.Name) and node.id == root_name
                            and isinstance(node.ctx, (ast.Store, ast.Del))
                            or isinstance(node, ast.Attribute)
                            and isinstance(node.value, ast.Name)
                            and node.value.id == root_name
                            and isinstance(node.ctx, (ast.Store, ast.Del))
                            or isinstance(node, (ast.Global, ast.Nonlocal))
                            and root_name in node.names
                            for node in ast.walk(tree)
                        ))
                        if rebound:
                            raise AssertionError(
                                "WDISC_UNRESOLVED:rebound standard mutation namespace "
                                f"{root_name}"
                            )
                        continue
                    result.add((function.name, callee))
    return result


def _reject_relevant_unresolved_imports(
    tree: ast.AST, module_sources: dict[str, ast.AST],
) -> None:
    """Never silently classify an unknown import on a governed mutation flow.

    This is intentionally narrower than whole-program import resolution: the
    admission point is an actual imported call with a governed path argument
    or a return value forwarded into a mutation destination when another
    operand of that same mutation independently identifies governed authority.
    An unknown unrelated display/diagnostic import is not a writer claim.
    """
    bindings: dict[str, tuple[str, str | None]] = {}
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                bindings[alias.asname or alias.name] = (node.module, alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                bindings[alias.asname or alias.name.split(".")[0]] = (
                    alias.name, None,
                )

    def extend_forwarded_aliases(
        scope_nodes: list[ast.AST], direct_body: list[ast.stmt],
        known: dict[str, tuple[str, str | None]],
    ) -> tuple[dict[str, str], set[int], set[str]]:
        """Preserve imported identity through bounded name-to-name forwarding."""
        origins: dict[str, str] = {}
        initial_stores: set[int] = set()
        uncertain: set[str] = set()
        changed = True
        while changed:
            changed = False
            for assignment in scope_nodes:
                if not (
                    isinstance(assignment, ast.Assign)
                    and len(assignment.targets) == 1
                    and isinstance(assignment.targets[0], ast.Name)
                    and isinstance(assignment.value, ast.Name)
                ):
                    continue
                target = assignment.targets[0]
                source_name = assignment.value.id
                if source_name not in known or target.id in known:
                    continue
                known[target.id] = known[source_name]
                origins[target.id] = origins.get(source_name, source_name)
                if assignment in direct_body:
                    initial_stores.add(id(target))
                else:
                    uncertain.add(target.id)
                changed = True
        return origins, initial_stores, uncertain

    module_alias_origins, module_alias_stores, module_uncertain = (
        extend_forwarded_aliases(
            list(_walk_local_scope(tree)), getattr(tree, "body", []), bindings,
        )
    )
    # These standard-library modules are modeled by the local mutation sink
    # visitor or are read-only parser/serialization adapters. This gate is for
    # otherwise unresolved imported *repository/third-party* call targets.
    modeled_standard_modules = {
        "argparse", "csv", "json", "os", "pathlib", "re", "shutil", "sys",
    }
    harmless_path_constructors = {
        ("pathlib", "Path"), ("pathlib", "PurePath"),
        ("pathlib", "PurePosixPath"),
    }
    rebound_imports = {
        node.id for node in ast.walk(tree)
        if isinstance(node, ast.Name)
        and isinstance(node.ctx, (ast.Store, ast.Del))
        and node.id in bindings
        and id(node) not in module_alias_stores
    }
    rebound_imports.update(module_uncertain)
    rebound_imports.update(
        alias for alias, origin in module_alias_origins.items()
        if origin in rebound_imports
    )
    for function in production_functions(tree).values():
        governed = _governed_locals(function, set(), set())
        local_nodes = list(_walk_local_scope(function))
        local_calls = [node for node in local_nodes if isinstance(node, ast.Call)]
        function_bindings = dict(bindings)
        for node in local_nodes:
            if isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    function_bindings[alias.asname or alias.name] = (
                        node.module, alias.name,
                    )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    function_bindings[alias.asname or alias.name.split(".")[0]] = (
                        alias.name, None,
                    )
        # A local alias cannot erase an imported writer. Only unconditional
        # forwarding is transparent; conditional aliases and later writes
        # retain a fail-closed unresolved identity.
        alias_origins, alias_initial_stores, uncertain_aliases = (
            extend_forwarded_aliases(local_nodes, function.body, function_bindings)
        )
        function_rebound_imports = rebound_imports | {
            node.id for node in local_nodes
            if isinstance(node, ast.Name)
            and isinstance(node.ctx, (ast.Store, ast.Del))
            and node.id in function_bindings
            and id(node) not in alias_initial_stores
        }
        function_rebound_imports.update(uncertain_aliases)
        function_rebound_imports.update(
            alias for alias, origin in alias_origins.items()
            if origin in function_rebound_imports
        )

        def imported_binding(call: ast.Call):
            imported = None
            import_name = None
            if isinstance(call.func, ast.Name):
                import_name = call.func.id
                imported = function_bindings.get(import_name)
            elif (
                isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name)
            ):
                import_name = call.func.value.id
                binding = function_bindings.get(import_name)
                if binding is not None and binding[1] is None:
                    imported = (binding[0], call.func.attr)
            return import_name, imported

        # A foreign call can supply the destination rather than receive it.
        # Track only local assignment forwarding; unknown flows stay rejected
        # without interpreting unrelated imports as writers.
        returned_imports: dict[str, set[ast.Call]] = {}
        changed = True
        while changed:
            changed = False
            for assignment in local_nodes:
                if not isinstance(assignment, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                    continue
                value = assignment.value
                if value is None:
                    continue
                origins = {
                    node for node in ast.walk(value)
                    if isinstance(node, ast.Call) and imported_binding(node)[1] is not None
                }
                for node in ast.walk(value):
                    if isinstance(node, ast.Name):
                        origins.update(returned_imports.get(node.id, set()))
                targets = assignment.targets if isinstance(assignment, ast.Assign) else [assignment.target]
                for target in targets:
                    for name in _assigned_names(target):
                        previous = returned_imports.setdefault(name, set())
                        if not origins <= previous:
                            previous.update(origins)
                            changed = True

        aliases = _extend_mutation_aliases([function], _mutation_aliases(tree))
        destination_imports: set[ast.Call] = set()
        for call in local_calls:
            destination = _mutation_destination(call, aliases)
            if destination is None:
                continue
            other_operands = [*call.args, *(item.value for item in call.keywords)]
            if isinstance(call.func, ast.Attribute):
                other_operands.append(call.func.value)
            if not any(
                operand is not destination
                and _is_governed_destination(operand, governed)
                for operand in other_operands
            ):
                continue
            for node in ast.walk(destination):
                if isinstance(node, ast.Call) and imported_binding(node)[1] is not None:
                    destination_imports.add(node)
                elif isinstance(node, ast.Name):
                    destination_imports.update(returned_imports.get(node.id, set()))

        for call in local_calls:
            import_name, imported = imported_binding(call)
            if (
                imported is None or imported in harmless_path_constructors
                or imported[0] in modeled_standard_modules
            ):
                continue
            if call not in destination_imports and not any(
                _is_governed_destination(argument, governed)
                for argument in (*call.args, *(item.value for item in call.keywords))
            ):
                continue
            if import_name in function_rebound_imports:
                raise AssertionError(
                    "WDISC_UNRESOLVED:rebound imported governed destination "
                    f"{import_name}"
                )
            source = module_sources.get(imported[0])
            imported_function = (
                production_functions(source).get(imported[1])
                if source is not None else None
            )
            if imported_function is None:
                raise AssertionError(
                    "WDISC_UNRESOLVED:imported governed destination "
                    f"{imported[0]}.{imported[1]}"
                )
            if call in destination_imports:
                # This bounded resolver admits only a literally fixed returned
                # path. A function merely existing in a source module does not
                # resolve its runtime/path-return semantics.
                statements = [
                    node for node in imported_function.body
                    if not (
                        isinstance(node, ast.Expr)
                        and isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, str)
                    )
                ]
                if (
                    imported_function.decorator_list
                    or len(statements) != 1
                    or not isinstance(statements[0], ast.Return)
                    or not isinstance(statements[0].value, ast.Constant)
                    or not isinstance(statements[0].value.value, str)
                ):
                    raise AssertionError(
                        "WDISC_UNRESOLVED:runtime imported destination return "
                        f"{imported[0]}.{imported[1]}"
                    )


def _transparent_governed_expression(
    expression: ast.AST, governed: set[str], governed_returns: set[str],
) -> bool:
    path_calls = {
        "Path", "PurePath", "join", "realpath", "abspath", "resolve",
        "with_name", "with_suffix", "sorted", "list", "tuple", "set",
        "open",
    }
    if _has_governed_literal(expression) and (
        isinstance(expression, (ast.Constant, ast.BinOp, ast.List, ast.Tuple, ast.Set))
        or (
            isinstance(expression, ast.Call)
            and called_name(expression) in path_calls | governed_returns
        )
    ):
        return True
    names = {
        node.id for node in ast.walk(expression) if isinstance(node, ast.Name)
    }
    transparent = isinstance(
        expression,
        (
            ast.Name, ast.Attribute, ast.BinOp, ast.Subscript, ast.IfExp,
            ast.List, ast.Tuple, ast.Set, ast.Dict, ast.ListComp, ast.SetComp,
            ast.DictComp, ast.GeneratorExp,
        ),
    )
    if isinstance(expression, ast.Call):
        callee = called_name(expression)
        if callee in governed_returns:
            return True
        transparent = callee in path_calls or bool(
            callee and callee[:1].isupper() and names & governed
        )
    return transparent and bool(names & governed)


def _governed_locals(
    function: ast.AST, seed: set[str], governed_returns: set[str],
    *, aggregate_flows: bool = True,
) -> set[str]:
    governed = set(seed)
    changed = True
    while changed:
        changed = False
        for assignment in (
            node for node in _walk_local_scope(function)
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
        ):
            value = assignment.value
            if value is None or not _transparent_governed_expression(
                value, governed, governed_returns,
            ):
                continue
            targets = (
                assignment.targets if isinstance(assignment, ast.Assign)
                else [assignment.target]
            )
            for target in targets:
                for target_name in _assigned_names(target):
                    if target_name not in governed:
                        governed.add(target_name)
                        changed = True
        for statement in (
            node for node in _walk_local_scope(function)
            if isinstance(node, (ast.For, ast.AsyncFor))
        ):
            if not _transparent_governed_expression(
                statement.iter, governed, governed_returns,
            ):
                continue
            for target_name in _assigned_names(statement.target):
                if target_name not in governed:
                    governed.add(target_name)
                    changed = True
        if not aggregate_flows:
            continue
        for call in (
            node for node in _walk_local_scope(function)
            if isinstance(node, ast.Call)
        ):
            if not (
                isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name)
                and call.func.attr in {"append", "extend", "add", "update"}
                and any(
                    _transparent_governed_expression(
                        argument, governed, governed_returns,
                    )
                    for argument in call.args
                )
            ):
                continue
            receiver = call.func.value.id
            if receiver not in governed:
                governed.add(receiver)
                changed = True
        for statement in (
            node for node in _walk_local_scope(function)
            if isinstance(node, (ast.With, ast.AsyncWith))
        ):
            for item in statement.items:
                if item.optional_vars is None or not _transparent_governed_expression(
                    item.context_expr, governed, governed_returns,
                ):
                    continue
                for target_name in _assigned_names(item.optional_vars):
                    if target_name not in governed:
                        governed.add(target_name)
                        changed = True
    return governed


def _is_governed_destination(expression: ast.AST, governed: set[str]) -> bool:
    if _has_governed_literal(expression):
        return True
    if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Div):
        # A governed basename copied under an unrelated staging/output root is
        # not itself a mutation of the live authority.  Earlier assignments
        # that bind the complete path remain tainted as one Name.
        names = {
            node.id for node in ast.walk(expression.left)
            if isinstance(node, ast.Name)
        }
        return bool(names & governed)
    names = {
        node.id for node in ast.walk(expression) if isinstance(node, ast.Name)
    }
    return bool(names & governed) and isinstance(
        expression, (ast.Name, ast.Attribute, ast.Subscript),
    )


def _literal_string(expression: ast.AST) -> str | None:
    """Fold only syntax whose string value is fixed without runtime inputs."""
    if isinstance(expression, ast.Constant) and isinstance(expression.value, str):
        return expression.value
    if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Add):
        left = _literal_string(expression.left)
        right = _literal_string(expression.right)
        return left + right if left is not None and right is not None else None
    if isinstance(expression, ast.JoinedStr):
        parts = []
        for part in expression.values:
            if isinstance(part, ast.FormattedValue):
                if part.conversion != -1 or part.format_spec is not None:
                    return None
                part = part.value
            value = _literal_string(part)
            if value is None:
                return None
            parts.append(value)
        return "".join(parts)
    return None


def _has_governed_literal(expression: ast.AST) -> bool:
    accepted_relatives = {
        *GOVERNED_AUTHORITY_NAMES,
        "99-output-ztp/current-release.json",
        "config/isc-dhcp-server/p2p-air.json",
    }
    parents = {
        child: parent for parent in ast.walk(expression)
        for child in ast.iter_child_nodes(parent)
    }
    for node in ast.walk(expression):
        value = _literal_string(node)
        if value is None:
            continue
        if not (
            value in accepted_relatives
            or (
                value.startswith("/")
                and any(
                    value.endswith("/" + authority)
                    for authority in GOVERNED_AUTHORITY_NAMES
                )
            )
        ):
            continue
        # A candidate must survive every outer path/string operation. A
        # dynamic prefix is conservative (it may be a directory), but a known
        # suffix or a later path component changes the final target.
        current = node
        ancestor = parents.get(current)
        while ancestor is not None:
            if isinstance(ancestor, (ast.BinOp, ast.JoinedStr)) and (
                _literal_string(ancestor) is not None
            ):
                break  # Let the complete literal expression decide instead.
            if isinstance(ancestor, ast.BinOp):
                if isinstance(ancestor.op, ast.Add) and current is ancestor.left:
                    if _literal_string(ancestor.right) not in {None, ""}:
                        break
                elif isinstance(ancestor.op, ast.Div) and current is ancestor.left:
                    break
            elif isinstance(ancestor, ast.JoinedStr):
                position = ancestor.values.index(current)
                if any(
                    _literal_string(part) not in {None, ""}
                    for part in ancestor.values[position + 1:]
                ):
                    break
            elif isinstance(ancestor, ast.FormattedValue):
                if ancestor.conversion != -1 or ancestor.format_spec is not None:
                    break
            elif (
                isinstance(ancestor, ast.Call)
                and isinstance(ancestor.func, ast.Attribute)
                and current is ancestor.func
            ):
                method = ancestor.func.attr
                if method == "with_suffix":
                    suffix = _literal_string(_argument(ancestor, 0, "suffix"))
                    if suffix is not None and suffix != Path(value).suffix:
                        break
                elif method == "joinpath" and ancestor.args \
                        and not ancestor.keywords:
                    children = [_literal_string(arg) for arg in ancestor.args]
                    if all(child is not None for child in children) and any(
                        child not in {"", "."} for child in children
                    ) and all(
                        ".." not in Path(child).parts for child in children
                    ):
                        break
            current = ancestor
            ancestor = parents.get(current)
        if ancestor is not None:
            continue
        return True
    return False


def _governed_return_summaries(
    tree: ast.AST, module_governed: set[str],
) -> set[str]:
    """Find resolvers returning governed paths, including resolver chains."""
    functions = production_functions(tree)
    summaries: set[str] = set()

    changed = True
    while changed:
        changed = False
        for name, function in functions.items():
            governed = _governed_locals(function, module_governed, summaries)
            returns_governed = any(
                isinstance(node, ast.Return)
                and node.value is not None
                and _transparent_governed_expression(
                    node.value, governed, summaries,
                )
                for node in _walk_local_scope(function)
            )
            if returns_governed and name not in summaries:
                summaries.add(name)
                changed = True
    return summaries


def _delegated_governed_script_constants(tree: ast.AST) -> set[str]:
    """Bind a script-valued constant to a real governed writer target."""
    global _GOVERNED_SCRIPT_BASENAMES
    if _GOVERNED_SCRIPT_BASENAMES is None:
        _GOVERNED_SCRIPT_BASENAMES = set()
        for path in ROOT.rglob("*.py"):
            if "test_cases" in path.parts:
                continue
            source = path.read_text(encoding="utf-8")
            if (
                any(authority in source for authority in GOVERNED_AUTHORITY_NAMES)
                and any(
                    primitive in source
                    for primitive in (".replace(", ".remove(", ".unlink(")
                )
            ) or (
                # v3.1.1 WP-6: unsetup unbinds through the pointer and spells no governed name.
                "ACTIVE_PROJECT_POINTER" in source
                and _source_bound_unsetup_pointer_sinks(ast.parse(source))
            ):
                _GOVERNED_SCRIPT_BASENAMES.add(path.name)
    governed = set()
    for node in getattr(tree, "body", ()):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            continue
        script_names = {
            value.value for value in ast.walk(node.value)
            if isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and value.value.endswith(".py")
        }
        if not script_names:
            continue
        target_is_governed = any(
            Path(script_name).name in _GOVERNED_SCRIPT_BASENAMES
            for script_name in script_names
        )
        if not target_is_governed:
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            governed.update(_assigned_names(target))
    return governed


def _source_bound_setup_mapping_seed(
    tree: ast.AST, contract_tree: ast.AST | None = None,
) -> set[str]:
    """Trace one imported authority through setup's real link destination.

    The mapping rows are read as syntax from their production source.  An
    imported name, an entry table, or a stop call alone is not sink evidence.
    Since v3.1.1 WP-3 (R-016 §4.2 第 3 步) the contract's SETUP_ZTP_MAPPINGS
    rows are the "ztp" section of the link table SETUP_LINK_SPECS; setup's
    _reconcile_table_links pairs every row's os.path.join(HTTP_BASE, row.path)
    with _spec_link_text(row) and hands the pairs to the reconcile engine
    _reconcile_links, whose ``os.replace(temporary, link_path)`` of the
    ``os.symlink(text, temporary)`` link is the sink.  The imported table is
    the governed name returned.
    """
    def import_bindings(source: ast.AST, name: str):
        bindings = []
        for node in ast.walk(source):
            if isinstance(node, ast.ImportFrom):
                bindings.extend(
                    (node.module, alias.name, alias.asname)
                    for alias in node.names
                    if (alias.asname or alias.name) == name
                )
            elif isinstance(node, ast.Import):
                bindings.extend(
                    (None, alias.name, alias.asname)
                    for alias in node.names
                    if (alias.asname or alias.name.partition(".")[0]) == name
                )
        return bindings

    for name in ("SETUP_LINK_SPECS", "pointer_link_target"):
        if import_bindings(tree, name) != [("project_contract", name, None)]:
            return set()
    if contract_tree is None:
        contract_tree = ast.parse(
            (ROOT / "tools/project_contract.py").read_text(encoding="utf-8")
        )

    def assignment(source: ast.AST, name: str) -> ast.AST | None:
        return next((
            node.value for node in getattr(source, "body", ())
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == name
                    for target in node.targets)
        ), None)

    def named(node: ast.AST, name: str) -> bool:
        return isinstance(node, ast.Name) and node.id == name

    def writes(source: ast.AST, name: str) -> int:
        # Count *all* stores, including later module reassignment, walrus,
        # deletion, and a `global` write hidden inside another function.
        return sum(
            isinstance(node, ast.Name) and node.id == name
            and isinstance(node.ctx, (ast.Store, ast.Del))
            for node in ast.walk(source)
        )

    if (
        writes(contract_tree, "SETUP_ZTP_MAPPINGS") != 1
        or import_bindings(contract_tree, "SETUP_ZTP_MAPPINGS")
        or writes(contract_tree, "SETUP_LINK_SPECS") != 1
        or import_bindings(contract_tree, "SETUP_LINK_SPECS")
        or writes(tree, "SETUP_LINK_SPECS") != 0
        or writes(tree, "pointer_link_target") != 0
    ):
        return set()
    mapping = assignment(contract_tree, "SETUP_ZTP_MAPPINGS")
    try:
        rows = ast.literal_eval(mapping) if mapping is not None else ()
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return set()
    if not isinstance(rows, tuple) or (
        "config/cumulus/template/01-global.yaml", "01-global.yaml", "file"
    ) not in rows:
        return set()
    # The contract table expands every SETUP_ZTP_MAPPINGS row into a "ztp/"-rooted "ztp" row.
    table = assignment(contract_tree, "SETUP_LINK_SPECS")
    sections = [
        item.value for item in getattr(table, "elts", ())
        if isinstance(table, ast.Tuple) and isinstance(item, ast.Starred)
        and isinstance(item.value, ast.GeneratorExp)
        and len(item.value.generators) == 1
        and named(item.value.generators[0].iter, "SETUP_ZTP_MAPPINGS")
    ]
    if len(sections) != 1 or not (
        ast.unparse(sections[0].generators[0].target) == "(name, target, kind)"
        and isinstance(sections[0].elt, ast.Call)
        and named(sections[0].elt.func, "SetupLinkSpec")
        and sections[0].elt.args
        and ast.unparse(sections[0].elt.args[0]) == "'ztp/' + name"
        and any(keyword.arg == "view" and isinstance(keyword.value, ast.Constant)
                and keyword.value.value == "ztp" for keyword in sections[0].elt.keywords)
    ):
        return set()
    functions = {
        node.name: node for node in getattr(tree, "body", ())
        if isinstance(node, ast.FunctionDef)
    }
    if not {"_setup_impl", "_reconcile_table_links", "_spec_link_text", "_reconcile_links"} \
            <= functions.keys():
        return set()
    setup, walker, text, maker = (
        functions[name] for name in
        ("_setup_impl", "_reconcile_table_links", "_spec_link_text", "_reconcile_links")
    )

    def stores(scope: ast.AST, name: str) -> int:
        return sum(
            isinstance(node, ast.Name) and node.id == name
            and isinstance(node.ctx, (ast.Store, ast.Del))
            for node in _walk_local_scope(scope)
        )

    def calls(scope: ast.AST, name: str) -> list[ast.Call]:
        return [
            node for node in _walk_local_scope(scope)
            if isinstance(node, ast.Call) and named(node.func, name)
        ]

    def os_calls(scope: ast.AST, attribute: str) -> list[ast.Call]:
        return [
            node for node in _walk_local_scope(scope)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and named(node.func.value, "os") and node.func.attr == attribute
        ]

    # Step 3 of _setup_impl runs the table walk once.
    steps = calls(setup, "_reconcile_table_links")
    if len(steps) != 1 or steps[0].args or steps[0].keywords:
        return set()
    # _reconcile_table_links: one loop over the imported table binds row and link_path; one
    # (link_path, _spec_link_text(row)) pair per row; the pairs go to the engine once.
    loops = [
        node for node in _walk_local_scope(walker)
        if isinstance(node, ast.For) and named(node.iter, "SETUP_LINK_SPECS")
        and named(node.target, "row")
    ]
    link_bindings = [
        node.value for node in _walk_local_scope(walker) if isinstance(node, ast.Assign)
        and any(named(target, "link_path") for target in node.targets)
    ]
    appends = [
        node for node in _walk_local_scope(walker)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and named(node.func.value, "pairs") and node.func.attr == "append"
    ]
    engine_calls = calls(walker, "_reconcile_links")
    if (
        walker.args.args or len(loops) != 1 or stores(walker, "row") != 1
        or stores(walker, "link_path") != 1 or stores(walker, "pairs") != 1
        or len(link_bindings) != 1
        or ast.unparse(link_bindings[0]) != "os.path.join(HTTP_BASE, row.path)"
        or len(appends) != 1 or len(appends[0].args) != 1
        or ast.unparse(appends[0].args[0]) != "(link_path, _spec_link_text(row))"
        or not {id(link_bindings[0]), id(appends[0])} <= {id(node) for node in ast.walk(loops[0])}
        or len(engine_calls) != 1 or len(engine_calls[0].args) != 1 or engine_calls[0].keywords
        or not named(engine_calls[0].args[0], "pairs")
    ):
        return set()
    # _spec_link_text: a project row's text routes through project_contract.pointer_link_target.
    routes = calls(text, "pointer_link_target")
    if (
        len(text.args.args) != 1 or text.args.args[0].arg != "row"
        or len(routes) != 1 or [ast.unparse(argument) for argument in routes[0].args]
        != ["row.path", "row.target"]
    ):
        return set()
    # _reconcile_links: its one entry loop binds link_path from the parameter, makes the
    # temporary link and replaces link_path with it; nothing else rebinds link_path.
    if len(maker.args.args) != 1:
        return set()
    parameter = maker.args.args[0].arg
    entry_loops = [
        node for node in _walk_local_scope(maker)
        if isinstance(node, ast.For) and named(node.iter, parameter)
        and isinstance(node.target, ast.Tuple) and len(node.target.elts) == 2
        and named(node.target.elts[0], "link_path")
    ]
    replaces, symlinks = os_calls(maker, "replace"), os_calls(maker, "symlink")
    if (
        len(entry_loops) != 1 or stores(maker, "link_path") != 1
        or len(replaces) != 1 or len(symlinks) != 1
        or len(replaces[0].args) != 2 or replaces[0].keywords
        or not named(replaces[0].args[1], "link_path")
        or not isinstance(replaces[0].args[0], ast.Name)
        or len(symlinks[0].args) != 2
        or not named(symlinks[0].args[1], replaces[0].args[0].id)
        or not {id(replaces[0]), id(symlinks[0])} <= {id(node) for node in ast.walk(entry_loops[0])}
    ):
        return set()
    return {"SETUP_LINK_SPECS"}


def _source_bound_unsetup_pointer_sinks(
    tree: ast.AST,
    contract_tree: ast.AST | None = None,
    sample_tree: ast.AST | None = None,
    pointer_tree: ast.AST | None = None,
) -> set[str]:
    """Bind R-016 unsetup's deletions to their one real remove sink.

    Since v3.1.1 WP-6 (R-016 §4.4, Q7, O14) unsetup spells no governed name.
    It unbinds every governed project file by deleting
    DAY0-Prepare/activate-project, the pointer project_contract routes every
    project link through (pointer_link_target), and it deletes the manifest,
    the four legacy ztp names, the retired links of project_contract
    (RETIRED_SETUP_LINKS, monitor/99-output-ufm) and the table's dynamic
    section, whose sample links carry governed names (sample_links.LINK_NAMES).  Every family is traced as
    syntax from its production source into the os.remove of one function,
    whose label is returned; anything else returns an empty set.
    """
    def named(node: ast.AST, name: str) -> bool:
        return isinstance(node, ast.Name) and node.id == name

    def stores(scope: ast.AST, name: str) -> int:
        return sum(
            isinstance(node, ast.Name) and node.id == name
            and isinstance(node.ctx, (ast.Store, ast.Del))
            for node in ast.walk(scope)
        )

    def imported(source: ast.AST, name: str) -> list[tuple]:
        return [
            (getattr(node, "module", None), alias.name, alias.asname)
            for node in ast.walk(source)
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for alias in node.names
            if (alias.asname or alias.name.partition(".")[0]) == name
        ]

    def assignment(source: ast.AST, name: str) -> ast.AST | None:
        values = [
            node.value for node in getattr(source, "body", ())
            if isinstance(node, ast.Assign)
            and any(named(target, name) for target in node.targets)
        ]
        return values[0] if len(values) == 1 else None

    def os_call(node: ast.AST, *attributes: str) -> bool:
        return (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and named(node.func.value, "os") and node.func.attr in attributes
        )

    def path_join(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Attribute)
            and named(node.func.value.value, "os")
            and node.func.value.attr == "path" and node.func.attr == "join"
        )

    # Unsetup imports the pointer, the retired links and the dynamic section from project_contract and
    # never rebinds them.
    for name in ("ACTIVE_PROJECT_POINTER", "RETIRED_SETUP_LINKS", "setup_dynamic_link_patterns"):
        if imported(tree, name) != [("project_contract", name, None)] or stores(tree, name):
            return set()
    contract_from_root = contract_tree is None
    if contract_tree is None:
        contract_tree = ast.parse(
            (ROOT / "tools/project_contract.py").read_text(encoding="utf-8")
        )
    if sample_tree is None:
        sample_tree = ast.parse(
            (ROOT / "ztp/tools/sample_links.py").read_text(encoding="utf-8")
        )
    contract_functions = {
        node.name: node for node in getattr(contract_tree, "body", ())
        if isinstance(node, ast.FunctionDef)
    }
    # The contract: one literal pointer; pointer_link_target routes a project name through it; the
    # table's project rows name governed files; the dynamic section holds the sample glob, whose
    # links carry governed names.
    pointer = assignment(contract_tree, "ACTIVE_PROJECT_POINTER")
    if not isinstance(pointer, ast.Constant):
        # Current PC exports exactly the same-source NEW fact; no canonical
        # fallback is allowed when the caller supplied a contract AST.
        alias = "_project_pointer"
        if not (isinstance(pointer, ast.Attribute) and named(pointer.value, alias)
                and pointer.attr == "ACTIVE_PROJECT_POINTER"):
            return set()
        branches = [node for node in getattr(contract_tree, "body", ())
                    if isinstance(node, ast.If) and named(node.test, "__package__")]
        if len(branches) != 1 or len(branches[0].body) != 1 or len(branches[0].orelse) != 1:
            return set()
        relative, bare = branches[0].body[0], branches[0].orelse[0]
        if not (isinstance(relative, ast.ImportFrom) and relative.level == 1
                and relative.module is None and len(relative.names) == 1
                and relative.names[0].name == "project_pointer"
                and relative.names[0].asname == alias
                and isinstance(bare, ast.Import) and len(bare.names) == 1
                and bare.names[0].name == "project_pointer" and bare.names[0].asname == alias):
            return set()
        bindings = _source_scope_bindings(contract_tree)
        if (bindings.get(alias) != [("import-from", relative.names[0]), ("import", bare.names[0])]
                or len(bindings.get("ACTIVE_PROJECT_POINTER", ())) != 1
                or imported(contract_tree, alias) != [(None, "project_pointer", alias)] * 2
                or stores(contract_tree, alias)
                or any(isinstance(node, (ast.Global, ast.Nonlocal)) and alias in node.names
                       for node in ast.walk(contract_tree))
                or any(isinstance(node, ast.Attribute) and named(node.value, alias)
                       and isinstance(node.ctx, (ast.Store, ast.Del))
                       for node in ast.walk(contract_tree))):
            return set()
        if pointer_tree is None:
            if not contract_from_root:
                return set()
            pointer_tree = ast.parse(
                (ROOT / "tools/project_pointer.py").read_text(encoding="utf-8")
            )
        assignments = [node for node in getattr(pointer_tree, "body", ())
                       if isinstance(node, ast.Assign)
                       and any(named(target, "ACTIVE_PROJECT_POINTER") for target in node.targets)]
        if (len(assignments) != 1 or len(assignments[0].targets) != 1
                or not named(assignments[0].targets[0], "ACTIVE_PROJECT_POINTER")
                or _source_scope_bindings(pointer_tree).get("ACTIVE_PROJECT_POINTER")
                != [("store", assignments[0].targets[0])]
                or stores(pointer_tree, "ACTIVE_PROJECT_POINTER") != 1
                or imported(pointer_tree, "ACTIVE_PROJECT_POINTER")):
            return set()
        pointer = assignments[0].value
    retired = assignment(contract_tree, "RETIRED_SETUP_LINKS")
    if (
        not isinstance(pointer, ast.Constant)
        or pointer.value != "DAY0-Prepare/activate-project"
        or stores(contract_tree, "ACTIVE_PROJECT_POINTER") != 1
        or imported(contract_tree, "ACTIVE_PROJECT_POINTER")
        or stores(contract_tree, "RETIRED_SETUP_LINKS") != 1
        or imported(contract_tree, "RETIRED_SETUP_LINKS")
        or not isinstance(retired, ast.Tuple) or not retired.elts
        or not all(isinstance(item, ast.Constant) and isinstance(item.value, str)
                   for item in retired.elts)
        or not {"pointer_link_target", "setup_dynamic_link_patterns"} <= contract_functions.keys()
    ):
        return set()
    route = contract_functions["pointer_link_target"]
    parameters = [argument.arg for argument in route.args.args]
    returns = [node for node in ast.walk(route) if isinstance(node, ast.Return)]
    if len(parameters) != 2 or len(returns) != 1 or not (
        isinstance(returns[0].value, ast.Call)
        and ast.unparse(returns[0].value.func) == "posixpath.relpath"
        and returns[0].value.args
        and ast.unparse(returns[0].value.args[0])
        == f"ACTIVE_PROJECT_POINTER + '/' + {parameters[1]}"
    ):
        return set()
    try:
        rows = ast.literal_eval(assignment(contract_tree, "SETUP_ZTP_MAPPINGS"))
        sample_names = ast.literal_eval(assignment(sample_tree, "LINK_NAMES"))
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return set()
    dynamic = contract_functions["setup_dynamic_link_patterns"]
    if (
        not isinstance(rows, tuple)
        or not any(isinstance(row, tuple) and len(row) == 3 and row[1] in GOVERNED_AUTHORITY_NAMES
                   for row in rows)
        or not isinstance(sample_names, dict)
        or not set(sample_names.values()) & GOVERNED_AUTHORITY_NAMES
        or not any(isinstance(node, ast.Constant) and node.value == "ztp/optimize/*-sample/*"
                   for node in ast.walk(dynamic))
    ):
        return set()
    functions = {
        node.name: node for node in getattr(tree, "body", ())
        if isinstance(node, ast.FunctionDef)
    }
    # The manifest and the four legacy names are module literals.
    manifest = assignment(tree, "MANIFEST_FILE")
    legacy = assignment(tree, "LEGACY_ZTP_LINKS")
    if (
        stores(tree, "MANIFEST_FILE") != 1 or stores(tree, "LEGACY_ZTP_LINKS") != 1
        or not path_join(manifest) or len(manifest.args) != 2
        or not named(manifest.args[0], "ZTP")
        or not isinstance(manifest.args[1], ast.Constant)
        or manifest.args[1].value != ".setup_manifest"
        or not isinstance(legacy, ast.Tuple) or not legacy.elts
        or not all(isinstance(item, ast.Constant) and isinstance(item.value, str)
                   for item in legacy.elts)
        or not {"_known_ztp_project_links", "_known_workspace_links"} <= functions.keys()
    ):
        return set()
    # Both finders glob the dynamic section; the ztp one joins the legacy names, the other the retired links.
    for finder in ("_known_ztp_project_links", "_known_workspace_links"):
        loops = [
            node for node in ast.walk(functions[finder])
            if isinstance(node, ast.For) and isinstance(node.iter, ast.Call)
            and named(node.iter.func, "setup_dynamic_link_patterns") and not node.iter.args
            and any(isinstance(call, ast.Call) and ast.unparse(call.func) == "glob.glob"
                    for call in ast.walk(node))
        ]
        if len(loops) != 1:
            return set()
    for finder, names in (("_known_ztp_project_links", "LEGACY_ZTP_LINKS"),
                          ("_known_workspace_links", "RETIRED_SETUP_LINKS")):
        if not any(
            isinstance(node, ast.comprehension) and named(node.iter, names)
            for node in ast.walk(functions[finder])
        ):
            return set()
    # The sink: one function collects both finders into links, puts the pointer first, removes each
    # entry of links, and removes the manifest.
    sinks = set()
    for function in functions.values():
        inserts = [
            node for node in ast.walk(function)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and named(node.func.value, "links") and node.func.attr == "insert"
            and len(node.args) == 2 and path_join(node.args[1])
            and [ast.unparse(argument) for argument in node.args[1].args]
            == ["HTTP_BASE", "ACTIVE_PROJECT_POINTER"]
        ]
        if not inserts:
            continue
        collected = [
            node.value for node in ast.walk(function)
            if isinstance(node, ast.Assign) and any(named(target, "links") for target in node.targets)
        ]
        called = {
            node.func.id for node in ast.walk(collected[0]) if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
        } if len(collected) == 1 else set()
        # Other passes over links (the listing) may read it; exactly one removes from it.
        loops = [
            node for node in ast.walk(function)
            if isinstance(node, ast.For) and named(node.iter, "links") and named(node.target, "path")
            and any(os_call(call, "remove", "unlink") for call in ast.walk(node))
        ]
        removes = [
            node for node in ast.walk(loops[0]) if os_call(node, "remove", "unlink")
        ] if len(loops) == 1 else []
        manifest_removes = [
            node for node in ast.walk(function)
            if os_call(node, "remove", "unlink") and len(node.args) == 1
            and named(node.args[0], "MANIFEST_FILE")
        ]
        if (
            len(inserts) != 1 or stores(function, "links") != 1
            or not {"_known_ztp_project_links", "_known_workspace_links"} <= called
            or len(removes) != 1 or len(removes[0].args) != 1 or removes[0].keywords
            or not named(removes[0].args[0], "path")
            or sum(stores(statement, "path") for statement in loops[0].body)
            or len(manifest_removes) != 1
        ):
            return set()
        sinks.add(function.name)
    return sinks if len(sinks) == 1 else set()


def _owned_attribute_mutation_calls(tree: ast.AST) -> set[ast.Call]:
    """Conservative field-to-sink discovery within one original class owner.

    Field facts never become bare-name method summaries or authorization.
    Project each immediate, undecorated instance method onto fresh field
    symbols so a governed field cannot taint the entire receiver or an
    unrelated class with the same method/field spelling.
    """
    by_owner = {}
    for function, (_source, owners) in _owned_function_definitions(tree).items():
        positional = list(function.args.posonlyargs) + list(function.args.args)
        if (owners and isinstance(owners[-1], ast.ClassDef)
                and positional and not function.decorator_list):
            by_owner.setdefault(owners[-1], []).append((function, positional[0].arg))
    result = set()
    occupied = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    prefix = '_h_owned_field_'
    while any(name.startswith(prefix) for name in occupied):
        prefix += '_'
    aliases = _mutation_aliases(tree)
    for owner, methods in by_owner.items():
        symbols = {}
        projections = []
        for function, receiver in methods:
            clone = copy.deepcopy(function)
            calls = dict(zip(
                (node for node in _walk_local_scope(clone) if isinstance(node, ast.Call)),
                (node for node in _walk_local_scope(function) if isinstance(node, ast.Call)),
            ))

            class FieldProjection(ast.NodeTransformer):
                def visit_FunctionDef(self, node):
                    return self.generic_visit(node) if node is clone else node

                visit_AsyncFunctionDef = visit_FunctionDef

                def visit_ClassDef(self, node):
                    return node

                def visit_Lambda(self, node):
                    return node

                def visit_Attribute(self, node):
                    if isinstance(node.value, ast.Name) and node.value.id == receiver:
                        symbol = symbols.setdefault(node.attr, prefix + str(len(symbols)))
                        return ast.copy_location(ast.Name(id=symbol, ctx=node.ctx), node)
                    return self.generic_visit(node)

            clone = FieldProjection().visit(clone)
            projections.append((clone, calls))
        fields = set()
        changed = True
        while changed:
            changed = False
            for clone, _calls in projections:
                discovered = _governed_locals(clone, fields, set()) & set(symbols.values())
                if not discovered <= fields:
                    fields.update(discovered)
                    changed = True
        for clone, calls in projections:
            governed = _governed_locals(clone, fields, set())
            local_aliases = _extend_mutation_aliases([clone], aliases)
            integers = _function_static_integers(clone)
            for call, original in calls.items():
                destination = _mutation_destination(call, local_aliases, integers)
                if destination is not None and _is_governed_destination(destination, governed):
                    result.add(original)
    return result


def literal_governed_mutation_sinks(
    tree: ast.AST, source_path: str | None = None,
) -> set[str]:
    """Find sinks from their destination spelling, independent of quiesce calls."""
    result = _source_bound_unsetup_pointer_sinks(tree)
    module_aliases = _mutation_aliases(tree)
    data_copies = _source_bound_dataclass_replace_calls(tree)
    native_calls = (
        _source_bound_native_rename_calls(tree, source_path)
        if source_path is not None else {}
    )
    delegated_script_constants = _delegated_governed_script_constants(tree)
    module_governed = _source_bound_setup_mapping_seed(tree)
    string_values = {
        value for node in ast.walk(tree)
        if isinstance(node, (ast.Constant, ast.BinOp, ast.JoinedStr))
        if (value := _literal_string(node)) is not None
    }
    has_literal_authority = bool(module_governed) or any(
        authority in value
        for authority in GOVERNED_AUTHORITY_NAMES
        for value in string_values
    )
    has_source_manifest_authority = any(
        "source manifest authority" in value for value in string_values
    )
    if not delegated_script_constants and not has_literal_authority \
            and not has_source_manifest_authority:
        return result
    for node in getattr(tree, "body", ()):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            if value is None:
                continue
            if _has_governed_literal(value):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                module_governed.update(
                    target.id for target in targets if isinstance(target, ast.Name)
                )
    governed_returns = _governed_return_summaries(tree, module_governed)
    owned_attribute_calls = _owned_attribute_mutation_calls(tree)
    governed_by_function = {}
    semantic_governed_by_function = {}
    functions = production_functions(tree)
    owned_functions = _owned_function_definitions(tree)
    owned_labels = _owned_function_labels(owned_functions)
    owned_mutation_definitions = set()
    unrepresented_mutations = {}
    unrepresented_returns = {}
    mutation_destinations = {}
    for function in owned_functions:
        aliases = _extend_mutation_aliases([function], module_aliases)
        governed = _governed_locals(
            function, module_governed, governed_returns,
        )
        static_integers = _function_static_integers(function)
        captured_flags = _open_flag_names(function) - set(static_integers)
        if captured_flags:
            static_integers.update(_closure_static_integers(
                function, owned_functions[function][1], tree, captured_flags,
            ))
        delegated_governed = _governed_locals(
            function, delegated_script_constants, set(),
        ) if delegated_script_constants else set()
        governed_by_function[function] = governed
        semantic_governed_by_function[function] = _governed_locals(
            function, module_governed, governed_returns,
            aggregate_flows=False,
        )
        if functions.get(function.name) is not function:
            returns = {
                node for node in _walk_local_scope(function)
                if isinstance(node, ast.Return) and node.value is not None
                and _transparent_governed_expression(
                    node.value, semantic_governed_by_function[function], governed_returns,
                )
            }
            if returns:
                unrepresented_returns[function] = returns
        for call in (
            node for node in _walk_local_scope(function)
            if isinstance(node, ast.Call)
        ):
            if call in data_copies:
                continue
            if (
                isinstance(call.func, ast.Name)
                and len(getattr(aliases, "_mutation_possibilities", {}).get(call.func.id, ())) > 1
            ):
                raise AssertionError(
                    "WDISC_UNRESOLVED: ambiguous mutation alias", call.func.id,
                )
            destination = _mutation_destination(
                call, aliases, static_integers,
                native_identity=native_calls.get(call),
            )
            if destination is None:
                continue
            if functions.get(function.name) is not function:
                unrepresented_mutations.setdefault(function, set()).add(call)
            governed_expression = destination
            if (call in native_calls and isinstance(destination, ast.Call)
                    and isinstance(destination.func, ast.Attribute)
                    and isinstance(destination.func.value, ast.Name)
                    and destination.func.value.id == "os"
                    and destination.func.attr == "fsencode"
                    and len(destination.args) == 1 and not destination.keywords):
                # The source-bound ABI proof already verified this exact
                # fsencode wrapper. Its argument is the filesystem path.
                governed_expression = destination.args[0]
            mutation_destinations.setdefault(function, {})[call] = governed_expression
            if call in owned_attribute_calls or _is_governed_destination(governed_expression, governed):
                result.add(owned_labels[function])
                if functions.get(function.name) is not function:
                    owned_mutation_definitions.add(function)
        # A subprocess runner that consumes a command assembled from a
        # mechanically resolved governed-writer script is itself the mutation
        # boundary, even though the filesystem syscall lives in that child.
        for call in (
            node for node in _walk_local_scope(function)
            if isinstance(node, ast.Call)
        ):
            if called_name(call) not in {"run", "call", "check_call", "check_output"}:
                continue
            if not any(
                isinstance(node, ast.Constant)
                and node.value in {"-y", "--yes"}
                for node in _walk_local_scope(function)
            ):
                continue
            names = {
                node.id for argument in (*call.args, *(item.value for item in call.keywords))
                for node in ast.walk(argument) if isinstance(node, ast.Name)
            }
            if names & delegated_governed:
                result.add(owned_labels[function])
                if functions.get(function.name) is not function:
                    owned_mutation_definitions.add(function)
    def call_scope_bindings(function, owners, name):
        scopes = [function] + [
            scope for scope in reversed(owners)
            if isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        routed = False
        visited = set()
        while scopes:
            scope = scopes.pop(0)
            if scope in visited:
                raise AssertionError("WDISC_UNRESOLVED: cyclic source scope route", name)
            visited.add(scope)
            bindings = _source_scope_bindings(scope).get(name, ())
            if not bindings:
                continue
            directives = [
                node for kind, node in bindings if kind == "scope-directive"
            ]
            if not directives:
                return bindings
            if (
                routed or len(bindings) != 1 or len(directives) != 1
                or not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
            ):
                raise AssertionError("WDISC_UNRESOLVED: unsupported source scope directive", name)
            source_tree, scope_owners = owned_functions[scope]
            if source_tree is not tree:
                raise AssertionError("WDISC_UNRESOLVED: foreign source scope route", name)
            declaration = directives[0]
            if isinstance(declaration, ast.Global):
                modules = [owner for owner in scope_owners if isinstance(owner, ast.Module)]
                if len(modules) != 1 or modules[0] is not tree:
                    raise AssertionError("WDISC_UNRESOLVED: missing original global scope", name)
                scopes = modules
            elif isinstance(declaration, ast.Nonlocal):
                scopes = [
                    owner for owner in reversed(scope_owners)
                    if isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef))
                ]
            else:
                raise AssertionError("WDISC_UNRESOLVED: unknown source scope directive", name)
            routed = True
        if routed:
            raise AssertionError("WDISC_UNRESOLVED: unresolved declared source binding", name)
        return ()

    # A bare-name parameter summary cannot represent an owned definition.
    # Preserve refusal on a concrete governed call rather than borrowing a
    # same-named function from a different owner or silently losing its write.
    for function, (source_tree, owners) in owned_functions.items():
        governed = semantic_governed_by_function[function]
        for call in (
            node for node in _walk_local_scope(function)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        ):
            if not any(
                _is_governed_destination(argument, governed)
                for argument in (*call.args, *(item.value for item in call.keywords))
            ):
                continue
            bindings = call_scope_bindings(function, owners, call.func.id)
            if any(kind == "parameter" for kind, _binding in bindings):
                raise AssertionError(
                    "WDISC_UNRESOLVED: unknown formal governed call", call.func.id,
                )
            if any(
                kind == "definition" and (
                    definition in unrepresented_mutations
                    or (
                        functions.get(function.name) is not function
                        and bool(mutation_destinations.get(definition))
                    )
                )
                for kind, definition in bindings
            ):
                raise AssertionError(
                    "WDISC_UNRESOLVED: unrepresented owned mutation call", call.func.id,
                )
    # A returned governed value owned by a nested definition is not a
    # module-global summary. Preserve refusal only on its original local
    # assignment reaching an already recognized mutation destination.
    for function, (source_tree, owners) in owned_functions.items():
        for assignment in (
            node for node in _walk_local_scope(function)
            if isinstance(node, (ast.Assign, ast.AnnAssign))
        ):
            targets = assignment.targets if isinstance(assignment, ast.Assign) else [assignment.target]
            value = assignment.value
            if not (
                len(targets) == 1 and isinstance(targets[0], ast.Name)
                and isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
            ):
                continue
            reaches_destination = any(
                isinstance(destination, (ast.Name, ast.Attribute, ast.Subscript))
                and any(
                    isinstance(node, ast.Name) and node.id == targets[0].id
                    for node in ast.walk(destination)
                )
                for destination in mutation_destinations.get(function, {}).values()
            )
            if not reaches_destination:
                continue
            bindings = call_scope_bindings(function, owners, value.func.id)
            if any(
                kind == "definition" and definition in unrepresented_returns
                for kind, definition in bindings
            ):
                raise AssertionError(
                    "WDISC_UNRESOLVED: unrepresented owned governed return", value.func.id,
                )
    summaries = generic_mutation_parameter_summaries(tree, source_path)
    for function in functions.values():
        governed = semantic_governed_by_function[function]
        for call in (
            node for node in _walk_local_scope(function)
            if isinstance(node, ast.Call)
        ):
            callee = called_name(call)
            for parameter_index in summaries.get(callee, set()):
                argument = _call_argument(call, functions[callee], parameter_index)
                if argument is None:
                    continue
                if _is_governed_destination(argument, governed):
                    result.add(owned_labels[function])
                    result.add(owned_labels[functions[callee]])
    # A validated deployment archive is an authority for the complete source
    # tree, not one fixed filename.  Discover that boundary from its source-
    # manifest vocabulary, archive API shape, and an http_root parameter that
    # mechanically reaches a mutation; no quiesce/entry table participates.
    if has_source_manifest_authority:
        for name, function in functions.items():
            parameters = _function_parameters(function)
            if (
                name.startswith("run_locked_archive")
                and "http_root" in parameters
                and parameters.index("http_root") in summaries.get(name, set())
            ):
                result.add(owned_labels[function])
    if owned_mutation_definitions:
        graph = local_call_graph(tree)
        reached = {label for label, definition in graph.definitions.items()
                   if definition in owned_mutation_definitions}
        changed = True
        while changed:
            changed = False
            for caller, callees in graph.items():
                if caller not in reached and callees & reached:
                    reached.add(caller)
                    changed = True
        for label in reached:
            definition = graph.definitions[label]
            if functions.get(definition.name) is definition:
                result.add(label)
    return result


class _OwnedCallGraph(dict):
    """Display graph retaining original-node callsite and context evidence."""


def local_call_graph(tree: ast.AST) -> dict[str, set[str]]:
    """Project original lexical definitions and resolved callsites, not basenames.

    This graph is a candidate discovery model. Its per-call/context facts must
    also be consumed by the ordering oracle before it can be integrated.
    """
    owned = _owned_function_definitions(tree)
    labels = _owned_function_labels(owned)
    graph = _OwnedCallGraph({label: set() for label in labels.values()})
    graph.call_targets = {}
    graph.context_targets = {}
    graph.definitions = {label: node for node, label in labels.items()}
    graph.original_owners = owned
    bindings = {}
    scope_walks = {}

    def scopes(function):
        return [function] + [
            owner for owner in reversed(owned[function][1])
            if isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module))
        ]

    def binding(function, name):
        for scope in scopes(function):
            if scope not in bindings:
                bindings[scope] = _source_scope_bindings(scope)
            table = bindings[scope]
            entries = table.get(name, ())
            if entries:
                return scope, entries
        return None, ()

    def definition(function, name):
        _scope, entries = binding(function, name)
        if len(entries) == 1 and entries[0][0] == 'definition':
            return entries[0][1]
        return None

    def constructor(function, expression):
        if not (isinstance(expression, ast.Call)
                and isinstance(expression.func, ast.Name)):
            return None
        target = definition(function, expression.func.id)
        if isinstance(target, ast.ClassDef) and not target.decorator_list and not target.bases:
            if target.keywords or any(
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name in {'__new__', '__getattribute__', '__getattr__'}
                for node in target.body
            ):
                raise AssertionError('WDISC_UNRESOLVED: custom class dispatch ' + target.name)
            return target
        return None

    checked_dispatch = set()

    def receiver_origin(function, name, seen=None):
        seen = set() if seen is None else set(seen)
        scope, entries = binding(function, name)
        key = (scope, name)
        if key in seen or len(entries) != 1:
            return None
        seen.add(key)
        kind, _node = entries[0]
        if kind == 'parameter' and scope in owned:
            positional = list(scope.args.posonlyargs) + list(scope.args.args)
            owners = owned[scope][1]
            if (positional and positional[0].arg == name and owners
                    and isinstance(owners[-1], ast.ClassDef) and not scope.decorator_list):
                return owners[-1]
        if kind != 'store':
            return None
        target = entries[0][1]
        for statement in _walk_local_scope(scope):
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                if len(targets) == 1 and targets[0] is target:
                    if isinstance(statement.value, ast.Name):
                        return receiver_origin(function, statement.value.id, seen)
                    return constructor(function, statement.value)
            elif isinstance(statement, ast.With):
                for item in statement.items:
                    if item.optional_vars is target:
                        return constructor(function, item.context_expr)
        return None

    def finite_selectors(function, expression, seen=None):
        literal = _literal_string(expression)
        if literal is not None:
            return {literal}
        seen = set() if seen is None else set(seen)
        if not isinstance(expression, ast.Name):
            return None
        scope, entries = binding(function, expression.id)
        key = (scope, expression.id)
        if key in seen or len(entries) != 1 or entries[0][0] != 'store':
            return None
        seen.add(key)
        stored = entries[0][1]
        for node in _walk_local_scope(scope):
            if isinstance(node, ast.For) and node.target is stored:
                if isinstance(node.iter, (ast.Tuple, ast.List, ast.Set)):
                    values = [_literal_string(item) for item in node.iter.elts]
                    if all(value is not None for value in values):
                        return set(values)
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if len(targets) == 1 and targets[0] is stored:
                    return finite_selectors(function, node.value, seen)
        return None

    def receiver_container_argument(function, owner, aliases=()):
        # This is containment refusal, not container access/expansion support.
        # Attribute expressions are opaque DATA here: tx.ready is not tx.
        whole = set(aliases)
        for scope in scopes(function):
            if scope not in scope_walks:
                scope_walks[scope] = tuple(_walk_local_scope(scope))
        scope_nodes = [node for scope in scopes(function)
                       for node in scope_walks[scope]]
        for scope in scopes(function):
            if scope not in bindings:
                bindings[scope] = _source_scope_bindings(scope)
            for name in bindings[scope]:
                if receiver_origin(function, name) is owner:
                    whole.add(name)
        contained = set()

        def carries(expression):
            if isinstance(expression, ast.Name):
                return expression.id in whole or expression.id in contained
            if isinstance(expression, (ast.List, ast.Tuple, ast.Set)):
                return any(carries(item) for item in expression.elts)
            if isinstance(expression, ast.Dict):
                return any(carries(item) for item in (*expression.keys, *expression.values)
                           if item is not None)
            if isinstance(expression, ast.Starred):
                return carries(expression.value)
            if isinstance(expression, ast.NamedExpr):
                return carries(expression.value)
            if isinstance(expression, ast.comprehension):
                return carries(expression.iter) or any(carries(condition)
                                                      for condition in expression.ifs)
            if isinstance(expression, ast.expr) and not isinstance(expression, (ast.Attribute, ast.Call)):
                # Syntax dependence only: no operator/condition evaluation.
                # Call results remain DATA here; the actual inner call still
                # owes the original receiver-call/handoff proof below.
                return any(carries(child) for child in ast.iter_child_nodes(expression)
                           if isinstance(child, (ast.expr, ast.comprehension)))
            return False

        changed = True
        while changed:
            changed = False
            for node in scope_nodes:
                if not isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) or not carries(node.value):
                    continue
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    for name in _assigned_names(target):
                        if name not in whole and name not in contained:
                            contained.add(name)
                            changed = True

        def nested(expression):
            if isinstance(expression, ast.Name):
                return expression.id in contained
            return (isinstance(expression, ast.expr)
                    and not isinstance(expression, (ast.Attribute, ast.Call))
                    and carries(expression))

        return nested

    handoff_visited = set()

    def prove_handoff(function, parameter, owner, slots):
        key = (function, parameter, owner)
        if key in handoff_visited:
            return
        entries = _source_scope_bindings(function).get(parameter, ())
        if function.decorator_list or not (len(entries) == 1 and entries[0] == ('parameter', function)):
            raise AssertionError('WDISC_UNRESOLVED: receiver handoff formal ' + parameter)
        handoff_visited.add(key)
        aliases = {parameter}
        changed = True
        while changed:
            changed = False
            for node in _walk_local_scope(function):
                if not isinstance(node, (ast.Assign, ast.AnnAssign)) or not isinstance(node.value, ast.Name) or node.value.id not in aliases:
                    continue
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name) and target.id not in aliases:
                        aliases.add(target.id)
                        changed = True
        nested_receiver = receiver_container_argument(function, owner, aliases)
        for node in _walk_local_scope(function):
            if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                    and node.value.id in aliases and (node.attr in {'__class__', '__dict__'}
                    or isinstance(node.ctx, (ast.Store, ast.Del)) and node.attr in slots)):
                raise AssertionError('WDISC_UNRESOLVED: helper receiver namespace ' + node.attr)
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Name) and node.value.id in aliases:
                raise AssertionError('WDISC_UNRESOLVED: receiver returned from ordinary helper')
            if isinstance(node, ast.Return) and nested_receiver(node.value):
                raise AssertionError('WDISC_UNRESOLVED: receiver container returned from helper')
            if not isinstance(node, ast.Call):
                continue
            arguments = [*node.args, *(item.value for item in node.keywords)]
            if any(nested_receiver(argument) for argument in arguments):
                raise AssertionError('WDISC_UNRESOLVED: helper receiver container escape')
            receiver_args = [arg for arg in arguments if isinstance(arg, ast.Name) and arg.id in aliases]
            if receiver_args:
                prove_receiver_call(function, node, receiver_args, owner, slots)

    def prove_receiver_call(function, call, receiver_args, owner, slots):
        name = called_name(call)
        if isinstance(call.func, ast.Name):
            _scope, entries = binding(function, call.func.id)
            if not entries and name in {'setattr', 'delattr', 'getattr'}:
                selectors = finite_selectors(function, call.args[1]) if len(call.args) > 1 else None
                if selectors is not None and not selectors & slots:
                    return
                raise AssertionError('WDISC_UNRESOLVED: receiver attribute selector ' + name)
            if not entries and name == 'id':
                return
            target = definition(function, call.func.id)
            if target in owned and not target.decorator_list:
                matched = set()
                for index, parameter in enumerate(_function_parameters(target)):
                    argument = _call_argument(call, target, index)
                    if argument in receiver_args:
                        prove_handoff(target, parameter, owner, slots)
                        matched.add(argument)
                if set(receiver_args) <= matched:
                    return
        raise AssertionError('WDISC_UNRESOLVED: unknown whole-receiver escape ' + str(name))

    def require_stable_dispatch(owner):
        if owner in checked_dispatch:
            return
        slots = {node.name for node in owner.body
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        slots.update({'__class__', '__dict__'})
        for function in owned:
            nested_receiver = receiver_container_argument(function, owner)
            for node in _walk_local_scope(function):
                if (isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))
                        and node.attr in slots and isinstance(node.value, ast.Name)
                        and receiver_origin(function, node.value.id) is owner):
                    raise AssertionError('WDISC_UNRESOLVED: instance dispatch replacement ' + node.attr)
                if (isinstance(node, ast.Attribute) and node.attr in {'__class__', '__dict__'}
                        and isinstance(node.value, ast.Name) and receiver_origin(function, node.value.id) is owner):
                    raise AssertionError('WDISC_UNRESOLVED: receiver namespace capture ' + node.attr)
                if not isinstance(node, ast.Call):
                    continue
                args = [*node.args, *(keyword.value for keyword in node.keywords)]
                if any(nested_receiver(argument) for argument in args):
                    raise AssertionError('WDISC_UNRESOLVED: receiver container escape')
                receiver_args = [argument for argument in args if isinstance(argument, ast.Name)
                                 and receiver_origin(function, argument.id) is owner]
                if not receiver_args:
                    continue
                prove_receiver_call(function, node, receiver_args, owner, slots)
        checked_dispatch.add(owner)

    def method(owner, name):
        require_stable_dispatch(owner)
        if any(
            isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))
            and isinstance(node.value, ast.Name) and node.value.id == owner.name
            for node in ast.walk(tree)
        ):
            raise AssertionError('WDISC_UNRESOLVED: class attribute rebinding ' + owner.name)
        if owner not in bindings:
            bindings[owner] = _source_scope_bindings(owner)
        entries = bindings[owner].get(name, ())
        if (len(entries) == 1 and entries[0][0] == 'definition'
                and entries[0][1] in labels and not entries[0][1].decorator_list):
            return entries[0][1]
        return None

    def receiver(function, name):
        scope, entries = binding(function, name)
        if scope is None:
            return None
        if len(entries) == 1 and entries[0][0] == 'parameter' and scope in owned:
            positional = list(scope.args.posonlyargs) + list(scope.args.args)
            owners = owned[scope][1]
            if (positional and positional[0].arg == name and owners
                    and isinstance(owners[-1], ast.ClassDef)
                    and not scope.decorator_list):
                return owners[-1]
        if len(entries) != 1 or entries[0][0] != 'store':
            return None
        target = entries[0][1]
        for statement in _walk_local_scope(scope):
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                if len(targets) == 1 and targets[0] is target:
                    return constructor(function, statement.value)
            if isinstance(statement, ast.With):
                for item in statement.items:
                    if item.optional_vars is target:
                        owner = constructor(function, item.context_expr)
                        enter = method(owner, '__enter__') if owner is not None else None
                        if enter is not None:
                            parameters = _function_parameters(enter)
                            formal = _source_scope_bindings(enter).get(parameters[0], ()) if parameters else ()
                            returns = [node.value for node in _walk_local_scope(enter)
                                       if isinstance(node, ast.Return)]
                            if (parameters and returns and enter.body
                                    and len(formal) == 1 and formal[0] == ('parameter', enter)
                                    and isinstance(enter.body[-1], ast.Return) and all(
                                isinstance(value, ast.Name) and value.id == parameters[0]
                                for value in returns
                            )):
                                return owner
                            raise AssertionError('WDISC_UNRESOLVED: unproved context entry receiver ' + name)
                        return None
        return None

    def resolve(function, call):
        if isinstance(call.func, ast.Name):
            target = definition(function, call.func.id)
            if target in labels and not target.decorator_list:
                return target
        elif isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
            owner = receiver(function, call.func.value.id)
            if owner is not None:
                return method(owner, call.func.attr)
        return None

    for function in owned:
        edges = graph[labels[function]]
        for call in (node for node in _walk_local_scope(function) if isinstance(node, ast.Call)):
            target = resolve(function, call)
            if target is not None:
                edges.add(labels[target])
                graph.call_targets.setdefault(call, set()).add(labels[target])
                # Only a formal actually called by the original callee body
                # supplies a callback edge; mere passing is not invocation.
                invoked = {node.func.id for node in _walk_local_scope(target)
                           if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
                for index, parameter in enumerate(_function_parameters(target)):
                    argument = _call_argument(call, target, index)
                    if parameter in invoked and isinstance(argument, ast.Name):
                        callback = definition(function, argument.id)
                        if callback in labels and not callback.decorator_list:
                            parameter_bindings = _source_scope_bindings(target).get(parameter, ())
                            if not (len(parameter_bindings) == 1
                                    and parameter_bindings[0] == ('parameter', target)):
                                raise AssertionError('WDISC_UNRESOLVED: rebound callback formal ' + parameter)
                            edges.add(labels[callback])
                            graph.call_targets.setdefault(call, set()).add(labels[callback])
            owner = constructor(function, call)
            if owner is not None:
                initializer = method(owner, '__init__')
                if initializer is not None:
                    edges.add(labels[initializer])
                    graph.call_targets.setdefault(call, set()).add(labels[initializer])
        for statement in _walk_local_scope(function):
            if not isinstance(statement, ast.With):
                continue
            for item in statement.items:
                owner = constructor(function, item.context_expr)
                if owner is not None:
                    phases = []
                    for name in ('__enter__', '__exit__'):
                        target = method(owner, name)
                        if target is not None:
                            edges.add(labels[target])
                            phases.append({labels[target]})
                        else:
                            phases.append(set())
                    graph.context_targets[item] = tuple(phases)
    return graph


def transitive_sink_callers(tree: ast.AST, sinks: set[str]) -> set[str]:
    graph = local_call_graph(tree)
    reached = set(sinks)
    changed = True
    while changed:
        changed = False
        for caller, callees in graph.items():
            if caller not in reached and callees & reached:
                reached.add(caller)
                changed = True
    return reached


def _suppress_aliases(
    tree: ast.AST, function: ast.AST | None = None,
) -> set[str]:
    aliases = {"contextlib.suppress"}
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.ImportFrom) and node.module == "contextlib":
            for alias in node.names:
                if alias.name == "suppress":
                    aliases.add(alias.asname or alias.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            if not (
                isinstance(value, ast.Attribute)
                and isinstance(value.value, ast.Name)
                and value.value.id == "contextlib"
                and value.attr == "suppress"
            ):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            aliases.update(
                target.id for target in targets if isinstance(target, ast.Name)
            )
    if function is None:
        return aliases
    assignments = [
        node for node in _walk_local_scope(function)
        if isinstance(node, (ast.Assign, ast.AnnAssign))
        and node.value is not None
    ]
    changed = True
    while changed:
        changed = False
        for node in assignments:
            if ast.unparse(node.value) not in aliases:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                for target_name in _assigned_names(target):
                    if target_name not in aliases:
                        aliases.add(target_name)
                        changed = True
    return aliases


def _terminal_parameter_indices(
    call: ast.Call, function: ast.AST,
    summaries: dict[str, set[int]], functions: dict[str, ast.AST],
) -> set[int]:
    parameters = _function_parameters(function)
    by_name = {name: index for index, name in enumerate(parameters)}
    if (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "error"
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id in by_name
    ):
        return {by_name[call.func.value.id]}
    callee = called_name(call)
    if callee not in summaries or callee not in functions:
        return set()
    result = set()
    for callee_index in summaries[callee]:
        argument = _call_argument(call, functions[callee], callee_index)
        if isinstance(argument, ast.Name) and argument.id in by_name:
            result.add(by_name[argument.id])
    return result


def _block_terminal_parameter_indices(
    statements, function: ast.AST,
    summaries: dict[str, set[int]], functions: dict[str, ast.AST],
) -> set[int]:
    for statement in statements:
        if isinstance(statement, ast.Expr) and isinstance(
            statement.value, ast.Call,
        ):
            indices = _terminal_parameter_indices(
                statement.value, function, summaries, functions,
            )
            if indices:
                return indices
        if isinstance(statement, ast.If) and statement.orelse:
            body = _block_terminal_parameter_indices(
                statement.body, function, summaries, functions,
            )
            alternate = _block_terminal_parameter_indices(
                statement.orelse, function, summaries, functions,
            )
            common = body & alternate
            if common:
                return common
    return set()


def _argparse_terminal_functions(tree: ast.AST) -> dict[str, set[int]]:
    functions = production_functions(tree)
    terminal: dict[str, set[int]] = {}
    changed = True
    while changed:
        changed = False
        for name, function in functions.items():
            if name in terminal or any(
                isinstance(node, ast.Return)
                for node in _walk_local_scope(function)
            ):
                continue
            indices = _block_terminal_parameter_indices(
                function.body, function, terminal, functions,
            )
            if indices:
                terminal[name] = indices
                changed = True
    return terminal


def _argparse_namespace_innocent(tree: ast.AST, aliases: set[str]) -> bool:
    """Withdraw a parser certificate on module mutation or opaque reflection.

    Feedback legitimately uses ``setattr(self, ...)``; that unrelated instance
    mutation must not be mistaken for an argparse namespace write.
    """
    reflective_names = {"globals", "vars", "locals", "__import__", "eval", "exec", "compile"}
    sys_aliases = {"sys"}
    importlib_aliases: set[str] = set()
    import_module_aliases: set[str] = set()
    parents = {
        child: parent for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }

    def trusted_instance_self(node: ast.AST) -> bool:
        """Only a non-rebound class-method receiver may use benign setattr."""
        scope = parents.get(node)
        while scope is not None and not isinstance(
            scope, (ast.FunctionDef, ast.AsyncFunctionDef),
        ):
            scope = parents.get(scope)
        if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        if not isinstance(parents.get(scope), ast.ClassDef) or scope.decorator_list:
            return False
        if not scope.args.args or scope.args.args[0].arg != "self":
            return False
        return not any(
            (
                isinstance(child, ast.Name) and child.id == "self"
                and isinstance(child.ctx, (ast.Store, ast.Del))
            ) or (
                isinstance(child, (ast.Global, ast.Nonlocal))
                and "self" in child.names
            )
            for child in _walk_local_scope(scope)
        )

    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.Import):
            sys_aliases.update(
                alias.asname or "sys" for alias in node.names if alias.name == "sys"
            )
            importlib_aliases.update(
                alias.asname or "importlib" for alias in node.names
                if alias.name == "importlib"
            )
        elif isinstance(node, ast.ImportFrom) and node.module == "sys":
            if any(alias.name == "modules" for alias in node.names):
                return False
        elif isinstance(node, ast.ImportFrom) and node.module == "importlib":
            import_module_aliases.update(
                alias.asname or alias.name for alias in node.names
                if alias.name == "import_module"
            )
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            function = node.func
            if isinstance(function, ast.Name):
                if function.id in reflective_names:
                    return False
                if function.id in import_module_aliases and not (
                    len(node.args) == 1 and not node.keywords
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value == "csv"
                ):
                    return False
                if function.id == "getattr" and node.args and isinstance(
                    node.args[0], ast.Name,
                ) and (
                    node.args[0].id in sys_aliases | aliases | importlib_aliases
                    or node.args[0].id == "self" and not trusted_instance_self(node)
                ):
                    return False
                if function.id in {"setattr", "delattr"} and (
                    not node.args or not isinstance(node.args[0], ast.Name)
                    or node.args[0].id != "self"
                    or not trusted_instance_self(node)
                ):
                    return False
            elif isinstance(function, ast.Attribute):
                if function.attr in {
                    "__setattr__", "__delattr__", "reload", "__import__",
                }:
                    return False
                if (
                    function.attr == "import_module"
                    and isinstance(function.value, ast.Name)
                    and function.value.id in importlib_aliases
                    and not (
                        len(node.args) == 1 and not node.keywords
                        and isinstance(node.args[0], ast.Constant)
                        and node.args[0].value == "csv"
                    )
                ):
                    return False
            if any(
                isinstance(argument, ast.Name) and argument.id in aliases
                for argument in (*node.args, *(item.value for item in node.keywords))
            ):
                return False
        elif isinstance(node, ast.Attribute):
            if node.attr == "__dict__":
                return False
            if node.attr == "ArgumentParser" and isinstance(
                node.ctx, (ast.Store, ast.Del),
            ):
                # The certified constructor slot must not be writable through
                # a runtime-loaded module whose receiver escaped alias proof.
                return False
            if node.attr == "modules" and isinstance(node.value, ast.Name):
                if node.value.id in sys_aliases:
                    return False
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                root = node.value
                while isinstance(root, (ast.Attribute, ast.Subscript)):
                    root = root.value
                if isinstance(root, ast.Name) and (
                    root.id in aliases | sys_aliases
                    or root.id == "self" and not trusted_instance_self(node)
                ):
                    return False
        elif isinstance(node, ast.Subscript) and isinstance(
            node.ctx, (ast.Store, ast.Del),
        ):
            root = node.value
            while isinstance(root, (ast.Attribute, ast.Subscript)):
                root = root.value
            if isinstance(root, ast.Name) and (
                root.id in aliases | sys_aliases
                or root.id == "self" and not trusted_instance_self(node)
            ):
                return False
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            if isinstance(node.value, ast.Name) and node.value.id in aliases:
                return False
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if node.id in aliases | importlib_aliases | import_module_aliases:
                return False
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            if any(name in aliases for name in node.names):
                return False
    return True


def _literal_argparse_receivers(tree: ast.AST, function_name: str) -> set[str]:
    """Prove a parser receiver from one literal argparse constructor binding.

    Local/global rebinding invalidates the certificate. A name merely spelled
    ``parser`` or an arbitrary object's ``error`` method is not enough.
    """
    module_aliases: set[str] = set()
    constructor_aliases: set[str] = set()
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "argparse":
                    module_aliases.add(alias.asname or "argparse")
        elif isinstance(node, ast.ImportFrom) and node.module == "argparse":
            for alias in node.names:
                if alias.name == "ArgumentParser":
                    constructor_aliases.add(alias.asname or alias.name)
    if not _argparse_namespace_innocent(tree, module_aliases):
        return set()
    function = production_functions(tree)[function_name]
    local_nodes = list(_walk_local_scope(function))
    candidates = set()
    for node in function.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        value = node.value
        if not isinstance(target, ast.Name) or not isinstance(value, ast.Call):
            continue
        valid = (
            isinstance(value.func, ast.Attribute)
            and isinstance(value.func.value, ast.Name)
            and value.func.value.id in module_aliases
            and value.func.attr == "ArgumentParser"
        ) or (
            isinstance(value.func, ast.Name)
            and value.func.id in constructor_aliases
        )
        if valid:
            candidates.add(target.id)
    module_stores = {
        node.id for node in ast.walk(tree)
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del))
        and node.id in module_aliases | constructor_aliases
    }
    if module_stores:
        return set()
    parameters = set(_function_parameters(function))
    for candidate in tuple(candidates):
        if candidate in parameters or sum(
            isinstance(node, ast.Name) and node.id == candidate
            and isinstance(node.ctx, (ast.Store, ast.Del))
            for node in local_nodes
        ) != 1:
            candidates.remove(candidate)
    return candidates


def _terminal_call_is_bound(
    call: ast.Call, trusted_receivers: set[str],
    summaries: dict[str, set[int]], functions: dict[str, ast.AST],
) -> bool:
    if (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "error"
        and isinstance(call.func.value, ast.Name)
    ):
        return call.func.value.id in trusted_receivers
    callee = called_name(call)
    if callee not in summaries or callee not in functions:
        return False
    return any(
        isinstance(argument := _call_argument(
            call, functions[callee], parameter_index,
        ), ast.Name)
        and argument.id in trusted_receivers
        for parameter_index in summaries[callee]
    )


def _block_guarantees_bound_terminal(
    statements, trusted_receivers: set[str],
    summaries: dict[str, set[int]], functions: dict[str, ast.AST],
) -> bool:
    for statement in statements:
        if isinstance(statement, ast.Raise):
            return True
        if (
            isinstance(statement, ast.Expr)
            and isinstance(statement.value, ast.Call)
            and _terminal_call_is_bound(
                statement.value, trusted_receivers, summaries, functions,
            )
        ):
            return True
        if isinstance(statement, ast.If) and statement.orelse:
            if (
                _block_guarantees_bound_terminal(
                    statement.body, trusted_receivers, summaries, functions,
                )
                and _block_guarantees_bound_terminal(
                    statement.orelse, trusted_receivers, summaries, functions,
                )
            ):
                return True
    return False


def _handler_guarantees_terminal(
    handler: ast.ExceptHandler, terminal_functions: dict[str, set[int]],
    functions: dict[str, ast.AST], trusted_receivers: set[str],
) -> bool:
    if any(isinstance(node, ast.Return) for node in _walk_local_scope(handler)):
        return False
    return _block_guarantees_bound_terminal(
        handler.body, trusted_receivers, terminal_functions, functions,
    )


def structural_calls(
    node: ast.AST, suppress_aliases: set[str] | None = None,
    dominated_sink_names: set[str] | None = None,
    terminal_functions: dict[str, set[int]] | None = None,
    functions: dict[str, ast.AST] | None = None,
    trusted_receivers: set[str] | None = None,
) -> list[ast.Call]:
    """Return calls in AST statement order; lineno is deliberately ignored."""
    result = []

    def static_boolean(expression):
        if isinstance(expression, ast.Constant) and isinstance(
            expression.value, (type(None), bool, int, float, complex, str, bytes),
        ):
            return bool(expression.value)
        if isinstance(expression, (ast.Tuple, ast.List, ast.Set, ast.Dict)):
            return bool(expression.elts if hasattr(expression, "elts") else expression.keys)
        if isinstance(expression, ast.UnaryOp) and isinstance(expression.op, ast.Not):
            value = static_boolean(expression.operand)
            return None if value is None else not value
        if isinstance(expression, ast.BoolOp):
            values = [static_boolean(value) for value in expression.values]
            if isinstance(expression.op, ast.And):
                return False if False in values else True if all(
                    value is True for value in values
                ) else None
            return True if True in values else False if all(
                value is False for value in values
            ) else None
        if isinstance(expression, ast.Compare) and len(expression.ops) == 1:
            left = expression.left
            right = expression.comparators[0]
            if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
                operator = expression.ops[0]
                if isinstance(operator, (ast.Is, ast.Eq)):
                    return left.value == right.value
                if isinstance(operator, (ast.IsNot, ast.NotEq)):
                    return left.value != right.value
        return None

    class StructuralVisitor(ast.NodeVisitor):
        def __init__(self):
            self.suppress_conditional_stops = 0

        def _visit_nondominating(self, statements):
            self.suppress_conditional_stops += 1
            try:
                for statement in statements:
                    self.visit(statement)
            finally:
                self.suppress_conditional_stops -= 1

        def visit_If(self, conditional):
            value = static_boolean(conditional.test)
            if value is not None:
                branch = conditional.body if value else conditional.orelse
                for statement in branch:
                    self.visit(statement)
                return
            guard = ast.unparse(conditional.test)
            if guard == "lock_already_held":
                self.visit(conditional.test)
                for statement in conditional.orelse:
                    self.visit(statement)
                return
            recognized_live_guard = guard in {
                "not _DRY_RUN",
                "not dry_run",
                "backend.name == 'systemd' and (not dry_run) and "
                "(not native_monitor_already_quiesced)",
                "local_services_supported and "
                "runtime_backend_instance.name == 'systemd' and "
                "(not args.dry_run)",
                "_prepared_inputs is None and _global_writeback is None",
            }
            self.visit(conditional.test)
            if recognized_live_guard:
                for statement in conditional.body:
                    self.visit(statement)
            else:
                self._visit_nondominating(conditional.body)
            self._visit_nondominating(conditional.orelse)

        def visit_While(self, loop):
            value = static_boolean(loop.test)
            if value is False:
                for statement in loop.orelse:
                    self.visit(statement)
                return
            self.visit(loop.test)
            self._visit_nondominating(loop.body)
            self._visit_nondominating(loop.orelse)

        def visit_For(self, loop):
            self.visit(loop.target)
            self.visit(loop.iter)
            self._visit_nondominating(loop.body)
            self._visit_nondominating(loop.orelse)

        visit_AsyncFor = visit_For

        def visit_With(self, statement):
            suppressed = False
            for item in statement.items:
                context = item.context_expr
                self.visit(context)
                if isinstance(context, ast.Call):
                    spelling = ast.unparse(context.func)
                    if spelling in (suppress_aliases or set()):
                        suppressed = True
                if item.optional_vars is not None:
                    self.visit(item.optional_vars)
            if suppressed:
                self._visit_nondominating(statement.body)
            else:
                for child in statement.body:
                    self.visit(child)

        visit_AsyncWith = visit_With

        def visit_Try(self, statement):
            # A stop in try dominates later writes only when every handler
            # necessarily re-raises.  Swallowed exceptions make it conditional.
            reraises = bool(statement.handlers) and all(
                _handler_guarantees_terminal(
                    handler, terminal_functions or {}, functions or {},
                    trusted_receivers or set(),
                )
                for handler in statement.handlers
            )
            body_reaches_sink = any(
                isinstance(child, ast.Call)
                and called_name(child) in (dominated_sink_names or set())
                for body_statement in statement.body
                for child in ast.walk(body_statement)
            )
            if statement.handlers and not reraises and not body_reaches_sink:
                self._visit_nondominating(statement.body)
            else:
                for child in statement.body:
                    self.visit(child)
            for handler in statement.handlers:
                self.visit(handler)
            self._visit_nondominating(statement.orelse)
            for child in statement.finalbody:
                self.visit(child)

        visit_TryStar = visit_Try

        def visit_ExceptHandler(self, handler):
            if handler.type is not None:
                self.visit(handler.type)
            self._visit_nondominating(handler.body)

        def visit_Call(self, call):
            if self.suppress_conditional_stops and called_name(call) in {
                "stop_native_ztp_monitors", "stop_monitor",
                "quiesce_for_source_update",
            }:
                return
            result.append(call)
            self.generic_visit(call)

    StructuralVisitor().visit(node)
    return result


def _owned_phase_structural_calls(tree, function, graph, reachable, accepted_stops,
                                  suppress_aliases, terminal_functions, functions):
    """Project resolved calls and implicit with phases for the ordering visitor.

    This is an AST-only projection, not executable code. Original definitions
    and the graph's original call/withitem nodes remain the evidence source.
    """
    memo = {}
    projected = copy.deepcopy(function, memo)
    original_calls = {memo[id(node)]: node for node in _walk_local_scope(function)
                      if isinstance(node, ast.Call) and id(node) in memo}
    original_items = {memo[id(item)]: item for node in _walk_local_scope(function)
                      if isinstance(node, ast.With) for item in node.items
                      if id(item) in memo}
    module_bindings = _source_scope_bindings(tree)
    local_bindings = _source_scope_bindings(function)

    def trusted_stop(call):
        if not isinstance(call.func, ast.Name) or call.func.id not in accepted_stops:
            return False
        if local_bindings.get(call.func.id):
            return False
        entries = module_bindings.get(call.func.id, ())
        if len(entries) != 1:
            return False
        kind, definition = entries[0]
        if kind == 'definition':
            return definition in graph.original_owners and graph.original_owners[definition][1] == (tree,)
        if kind == 'import-from':
            return any(
                isinstance(node, ast.ImportFrom) and definition in node.names
                and node.module in {'tools.ztp_service_runtime', 'ztp_service_runtime'}
                and definition.name == call.func.id and definition.asname is None
                for node in tree.body
            )
        return False

    class PhaseProjection(ast.NodeTransformer):
        def __init__(self):
            self.active_exits = []

        def visit_FunctionDef(self, node):
            return self.generic_visit(node) if node is projected else ast.copy_location(ast.Pass(), node)

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_ClassDef(self, node):
            return ast.copy_location(ast.Pass(), node)

        def visit_Lambda(self, node):
            return ast.copy_location(ast.Constant(value=None), node)

        def event(self, label, source):
            call = ast.Call(func=ast.Name(id=label, ctx=ast.Load()), args=[], keywords=[])
            return ast.copy_location(ast.Expr(value=call), source)

        def visit_Call(self, node):
            original = original_calls.get(node)
            self.generic_visit(node)
            if original is None:
                return node
            targets = graph.call_targets.get(original, set())
            if trusted_stop(original):
                label = original.func.id
            else:
                matching = targets & reachable
                if matching:
                    label = sorted(matching)[0]
                elif targets:
                    label = sorted(targets)[0]
                else:
                    label = '_h_unresolved_call_'
                    if called_name(original) in reachable:
                        raise AssertionError('WDISC_UNRESOLVED: original governed call identity', called_name(original))
                    if called_name(original) not in accepted_stops:
                        # Preserve non-sink expression provenance used by the
                        # existing terminal-handler and suppress-alias proof.
                        # An unresolved callee is never promoted to a stop.
                        return node
            if called_name(original) in accepted_stops and not trusted_stop(original):
                label = '_h_foreign_stop_'
            node.func = ast.copy_location(ast.Name(id=label, ctx=ast.Load()), node.func)
            return node

        def visit_With(self, node):
            records = [graph.context_targets.get(original_items.get(item)) for item in node.items]
            if not any(records):
                return self.generic_visit(node)
            if not all(records):
                raise AssertionError('WDISC_UNRESOLVED: mixed context-manager identity')
            prefix = []
            exits = []
            for item, (enters, leaves) in zip(node.items, records):
                prefix.append(ast.copy_location(ast.Expr(value=self.visit(item.context_expr)), node))
                prefix.extend(self.event(label, node) for label in sorted(enters))
                exits[0:0] = [self.event(label, node) for label in sorted(leaves)]
            previous = self.active_exits
            self.active_exits = exits + previous
            body = []
            for statement in node.body:
                changed = self.visit(statement)
                body.extend(changed if isinstance(changed, list) else [changed])
            self.active_exits = previous
            return prefix + body + copy.deepcopy(exits)

        def visit_Return(self, node):
            if not self.active_exits:
                return self.generic_visit(node)
            result = []
            if node.value is not None:
                result.append(ast.copy_location(ast.Expr(value=self.visit(node.value)), node))
            result.extend(copy.deepcopy(self.active_exits))
            result.append(ast.copy_location(ast.Return(value=None), node))
            return result

        def visit_Raise(self, node):
            if not self.active_exits:
                return self.generic_visit(node)
            result = []
            for expression in (node.exc, node.cause):
                if expression is not None:
                    result.append(ast.copy_location(ast.Expr(value=self.visit(expression)), node))
            result.extend(copy.deepcopy(self.active_exits))
            result.append(ast.copy_location(ast.Raise(exc=None, cause=None), node))
            return result

    projected = PhaseProjection().visit(projected)
    return structural_calls(projected, suppress_aliases, reachable, terminal_functions, functions, {'parser'})


def assert_quiesce_structurally_precedes_reachable_sink(
    testcase: unittest.TestCase, tree: ast.AST, entry_name: str,
    known_sinks: set[str], stop_names: set[str] | None = None,
) -> None:
    functions = production_functions(tree)
    reachable = transitive_sink_callers(tree, known_sinks)
    function = functions[entry_name]
    accepted_stops = stop_names or {"stop_native_ztp_monitors"}
    try_types = (ast.Try,) + tuple(
        node_type for node_type in (getattr(ast, "TryStar", None),)
        if node_type is not None
    )
    terminal_functions = _argparse_terminal_functions(tree)

    def block_has_call(statements, names):
        return any(
            isinstance(child, ast.Call) and called_name(child) in names
            for statement in statements
            for child in _walk_local_scope(statement)
        )

    def reject_swallowed_stop_before_later_sink(statements):
        block_has_swallowed_stop = False
        for index, statement in enumerate(statements):
            statement_has_swallowed_stop = False
            if isinstance(statement, try_types) and statement.handlers:
                reraises = all(
                    _handler_guarantees_terminal(
                        handler, terminal_functions, functions, {"parser"},
                    )
                    for handler in statement.handlers
                )
                statement_has_swallowed_stop = (
                    not reraises
                    and block_has_call(statement.body, accepted_stops)
                )
            if isinstance(
                statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
            ):
                continue
            for attribute in ("body", "orelse", "finalbody"):
                child_block = getattr(statement, attribute, None)
                if child_block:
                    statement_has_swallowed_stop |= (
                        reject_swallowed_stop_before_later_sink(child_block)
                    )
            for handler in getattr(statement, "handlers", ()):
                statement_has_swallowed_stop |= (
                    reject_swallowed_stop_before_later_sink(handler.body)
                )
            for case in getattr(statement, "cases", ()):
                statement_has_swallowed_stop |= (
                    reject_swallowed_stop_before_later_sink(case.body)
                )
            if statement_has_swallowed_stop and block_has_call(
                statements[index + 1:], reachable,
            ):
                testcase.fail(
                    f"{entry_name} can reach a governed sink after "
                    "swallowing a quiesce failure"
                )
            block_has_swallowed_stop |= statement_has_swallowed_stop
        return block_has_swallowed_stop

    reject_swallowed_stop_before_later_sink(function.body)
    calls = _owned_phase_structural_calls(
        tree, function, local_call_graph(tree), reachable, accepted_stops,
        _suppress_aliases(tree, function), terminal_functions, functions,
    )
    stop_positions = [
        index for index, call in enumerate(calls)
        if called_name(call) in accepted_stops
    ]
    testcase.assertTrue(stop_positions, f"{entry_name} has no direct quiesce")
    first_stop = min(stop_positions)
    sink_positions = [
        index for index, call in enumerate(calls)
        if called_name(call) in reachable
    ]
    if sink_positions:
        testcase.assertTrue(
            all(position < min(sink_positions) for position in stop_positions),
            f"{entry_name} contains a post-mutation quiesce that can mask "
            "a dead/non-dominating earlier stop",
        )
    pre_stop_sinks = [
        called_name(call) for call in calls[:first_stop]
        if called_name(call) in reachable
    ]
    testcase.assertEqual(
        [], pre_stop_sinks,
        f"{entry_name} reaches governed mutation before quiesce",
    )


def project_live_management_setup(tree: ast.AST) -> ast.AST:
    """Analyze setup's server branch without blessing conditional stops globally.

    Workstation setup deliberately does not control a server monitor.  This
    projection is valid only while the production guard is exactly the
    non-dry-run management-server guard and the sole stop is inside it.
    """
    projected = copy.deepcopy(tree)
    entry = production_functions(projected)["_main_locked"]
    expected_guard = ast.parse(
        "not _DRY_RUN and args.host_role == 'management-server'", mode="eval",
    ).body
    guarded_stops = [
        statement for statement in entry.body
        if isinstance(statement, ast.If)
        and any(
            called_name(call) == "stop_native_ztp_monitors"
            for call in ast.walk(statement)
            if isinstance(call, ast.Call)
        )
    ]
    if len(guarded_stops) != 1:
        raise AssertionError("setup must have one guarded management stop")
    guard = guarded_stops[0]
    if ast.dump(guard.test, include_attributes=False) != ast.dump(
        expected_guard, include_attributes=False,
    ):
        raise AssertionError("setup management stop guard changed")
    if guard.orelse or len(guard.body) != 1:
        raise AssertionError("setup management stop guard has extra paths")
    stop = guard.body[0]
    if not (
        isinstance(stop, ast.Expr)
        and isinstance(stop.value, ast.Call)
        and called_name(stop.value) == "stop_native_ztp_monitors"
        and len(stop.value.args) == 1
        and isinstance(stop.value.args[0], ast.Name)
        and stop.value.args[0].id == "HTTP_BASE"
        and not stop.value.keywords
    ):
        raise AssertionError("setup management stop target changed")
    all_stops = [
        call for call in _walk_local_scope(entry)
        if isinstance(call, ast.Call)
        and called_name(call) == "stop_native_ztp_monitors"
    ]
    if len(all_stops) != 1:
        raise AssertionError("setup has an unscoped or duplicate monitor stop")
    guard.test = ast.Constant(value=True)
    return projected


class MonitorWriterQuiesceWorkflowTests(unittest.TestCase):
    def _http_management_load_fixture(self, load, project):
        """Opt-in source admission for the two real management LOAD cases.

        Keep original monitor/password fault oracles; do not mock the new
        gate, disable HTTP, or change unrelated private/negative fixtures.
        The explicit HTTP address is DEV's independent-HTTP-authority input
        (re-landed as 11-load batch L3); TEST f384f73's helper predates it.
        The project sits at <root>/DAY0-Prepare/<name>, so the patched
        HTTP_ROOT differs from project.parent.
        """
        from test_cases.test_load_release_transaction import ReleaseTransactionTests
        root = project.parent.parent
        ztp = root / "ztp"
        ztp.mkdir(mode=0o755)
        (project / "01-global.yaml").write_text(
            "schema_version: 1\n"
            "common:\n"
            "  mgmt:\n"
            "    dhcp-server:\n"
            "      status: enabled\n"
            "      package: isc-dhcp-server\n"
            "    http:\n"
            "      status: enabled\n"
            "      address: 192.0.2.2\n"
            "      package: apache2\n"
            f"      http_root: {root}\n"
            "    ztp:\n"
            "      status: enabled\n"
            "      ztp_url_prefix: /ztp\n"
            "  switch:\n"
            "    system:\n"
            "      dns: {}\n"
            "      ntp: {}\n"
            "      date-time: {}\n"
            "switches:\n"
            "- eth:\n"
            "    system:\n"
            "      aaa:\n"
            "        user:\n"
            "          cumulus:\n"
            "            hashed-password: '$6$fixture$safe-value'\n",
            encoding="utf-8",
        )
        fixture = SimpleNamespace(root=root, project=project, ztp=ztp)
        ReleaseTransactionTests._http_main_public_source_fixture(fixture)
        return ReleaseTransactionTests._http_linux_public_ancestor_model(fixture, module=load)

    @staticmethod
    def seed_disabled_r22_inputs(project):
        (project / "01-global.yaml").write_text(
            "common:\n  mgmt:\n    dhcp-server: {status: disabled}\n"
            "    ztp: {status: disabled}\n", encoding="utf-8",
        )
        (project / "02-dhcp-subnet_config.csv").write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,"
            "ztp_service_ip,cumulus_profile,nvos_ztp\n", encoding="utf-8",
        )

    @staticmethod
    def dhcp_main_patches(module, *, events=None):
        record = {
            "type": "eth", "iface": "eth0", "hostname": "leaf01",
            "ip": "192.0.2.10", "mac": "02:11:22:33:44:55",
            "mac_norm": "02:11:22:33:44:55",
        }
        return (
            mock.patch.object(sys, "argv", ["c1-generate_dhcp.py", "-y"]),
            mock.patch.object(module.os.path, "isfile", return_value=True),
            mock.patch.object(
                module, "load_project_global",
                return_value=("ztp", 2, 80, None, None, None),
            ),
            mock.patch.object(module, "load_subnet_csv", return_value=[{}]),
            mock.patch.object(module, "load_csv", return_value=[record]),
            mock.patch.object(module, "load_p2p_air_json", return_value=[]),
            mock.patch.object(module, "inherit_air_records_from_production", return_value=[]),
            mock.patch.object(module, "exclude_all_air_records", side_effect=lambda records: (records, 0)),
            mock.patch.object(module, "merge_air_records", side_effect=lambda records, _air: (records, [])),
            mock.patch.object(module, "records_for_release_scope", return_value=[record]),
            mock.patch.object(module, "validate", return_value=([record], [])),
            mock.patch.object(module, "validate_records_against_subnets", return_value=[]),
            mock.patch.object(module, "plan_dhcp_assignments", return_value=[]),
            mock.patch.object(module, "_confirm", return_value=True),
        )

    @staticmethod
    def enter_all(patches):
        stack = __import__("contextlib").ExitStack()
        for patcher in patches:
            stack.enter_context(patcher)
        return stack

    def test_setup_stops_monitor_inside_lock_before_activation_write(self) -> None:
        setup = load_module("mwq_setup", "DAY0-Prepare/01-a-setup.py")
        events = []
        args = argparse.Namespace(
            project="customer", create=False, auto_yes=True,
            confirm_project_switch=True, force=False, strict=False,
            dry_run=False, csv_dir=None, p2p_file=None,
            status=False, list_projects=False, host_role="management-server",
        )

        @contextmanager
        def fake_lock(*_args, **_kwargs):
            events.append("lock-enter")
            try:
                yield
            finally:
                events.append("lock-exit")

        with tempfile.TemporaryDirectory() as temporary:
            http_root = Path(temporary) / "http"
            day0 = http_root / "DAY0-Prepare"
            (day0 / "customer").mkdir(parents=True)
            self.seed_disabled_r22_inputs(day0 / "customer")
            with mock.patch.object(setup, "HERE", os.fspath(day0)), \
                 mock.patch.object(setup, "HTTP_BASE", os.fspath(http_root)), \
                 mock.patch.object(setup, "_parse_args", return_value=args), \
                 mock.patch.object(setup.platform, "system", return_value="Linux"), \
                 mock.patch.dict(setup.os.environ, {
                     "HTTP_SETUP_KEY_MODE": "server-delegated", setup.LOCK_FD_ENV: "73",
                 }), \
                 mock.patch.object(setup, "deployment_lock", fake_lock), \
                 mock.patch.object(
                     setup, "stop_native_ztp_monitors",
                     side_effect=lambda *_a, **_k: events.append("monitor-stop"),
                     create=True,
                 ), \
                 mock.patch.object(
                     setup, "setup",
                     side_effect=lambda _project, **_kwargs: events.append("activation-write"),
                 ) as activation:
                self.assertEqual(0, setup.main([]))
                activation.assert_called_once_with(
                    os.path.realpath(day0 / "customer"), server_delegated=True,
                )

        self.assertEqual(
            ["lock-enter", "monitor-stop", "activation-write", "lock-exit"],
            events,
        )

    def test_unsetup_stops_monitor_inside_lock_before_manifest_or_link_delete(self) -> None:
        unsetup = load_module("mwq_unsetup", "DAY0-Prepare/02-unsetup.py")
        events = []
        args = argparse.Namespace(project=None, yes=True, dry_run=False)

        @contextmanager
        def fake_lock(*_args, **_kwargs):
            events.append("lock-enter")
            try:
                yield
            finally:
                events.append("lock-exit")

        with tempfile.TemporaryDirectory() as temporary:
            http_root = Path(temporary) / "http"
            (http_root / "infra").mkdir(parents=True)
            managed = http_root / "ztp/config/cumulus/latest_yaml"
            target = http_root / "DAY0-Prepare/customer/99-output-eth"
            managed.parent.mkdir(parents=True)
            target.mkdir(parents=True)
            managed.symlink_to(target)

            def stop_before_delete(*_args, **_kwargs):
                self.assertTrue(managed.is_symlink())
                events.append("monitor-stop")

            with mock.patch.object(unsetup, "HTTP_BASE", os.fspath(http_root)), \
                 mock.patch.object(unsetup, "ZTP", os.fspath(http_root / "ztp")), \
                 mock.patch.object(
                     unsetup, "MANIFEST_FILE", os.fspath(http_root / "ztp/.setup_manifest"),
                 ), \
                 mock.patch.object(unsetup, "_parse_args", return_value=args), \
                 mock.patch.object(unsetup, "deployment_lock", fake_lock), \
                 mock.patch.object(
                     unsetup, "stop_native_ztp_monitors",
                     side_effect=stop_before_delete, create=True,
                 ), \
                 mock.patch.object(
                     unsetup, "_known_ztp_project_links", return_value=[os.fspath(managed)],
                 ), \
                 mock.patch.object(unsetup, "_known_workspace_links", return_value=[]):
                self.assertEqual(0, unsetup.main([]))
            self.assertFalse(managed.exists())
            self.assertFalse(managed.is_symlink())

        self.assertEqual(["lock-enter", "monitor-stop", "lock-exit"], events)

    def test_setup_stop_failure_performs_zero_activation_writes(self) -> None:
        setup = load_module("mwq_setup_fail", "DAY0-Prepare/01-a-setup.py")
        args = argparse.Namespace(
            project="customer", create=False, auto_yes=True,
            confirm_project_switch=True, force=False, strict=False,
            dry_run=False, csv_dir=None, p2p_file=None,
            status=False, list_projects=False, host_role="management-server",
        )
        writer = mock.Mock()
        with tempfile.TemporaryDirectory() as temporary:
            http_root = Path(temporary) / "http"
            day0 = http_root / "DAY0-Prepare"
            (day0 / "customer").mkdir(parents=True)
            self.seed_disabled_r22_inputs(day0 / "customer")
            with mock.patch.object(setup, "HERE", os.fspath(day0)), \
                 mock.patch.object(setup, "HTTP_BASE", os.fspath(http_root)), \
                 mock.patch.object(setup, "_parse_args", return_value=args), \
                 mock.patch.object(setup.platform, "system", return_value="Linux"), \
                 mock.patch.dict(setup.os.environ, {
                     "HTTP_SETUP_KEY_MODE": "server-delegated", setup.LOCK_FD_ENV: "74",
                 }), \
                 mock.patch.object(setup, "deployment_lock", mock.MagicMock()), \
                 mock.patch.object(setup, "setup", writer), \
                 mock.patch.object(
                     setup, "stop_native_ztp_monitors",
                     side_effect=setup.RuntimeContractError("fixture stop failure"),
                     create=True,
                 ) as stop:
                self.assertEqual(1, setup.main([]))
        stop.assert_called_once_with(os.fspath(http_root))
        writer.assert_not_called()

    def test_unsetup_stop_failure_preserves_real_managed_link(self) -> None:
        unsetup = load_module("mwq_unsetup_fail", "DAY0-Prepare/02-unsetup.py")
        args = argparse.Namespace(project=None, yes=True, dry_run=False)
        with tempfile.TemporaryDirectory() as temporary:
            http_root = Path(temporary) / "http"
            managed = http_root / "ztp/config/cumulus/latest_yaml"
            target = http_root / "DAY0-Prepare/customer/99-output-eth"
            managed.parent.mkdir(parents=True)
            target.mkdir(parents=True)
            managed.symlink_to(target)
            with mock.patch.object(unsetup, "HTTP_BASE", os.fspath(http_root)), \
                 mock.patch.object(unsetup, "ZTP", os.fspath(http_root / "ztp")), \
                 mock.patch.object(
                     unsetup, "MANIFEST_FILE", os.fspath(http_root / "ztp/.setup_manifest"),
                 ), \
                 mock.patch.object(unsetup, "_parse_args", return_value=args), \
                 mock.patch.object(unsetup, "deployment_lock", mock.MagicMock()), \
                 mock.patch.object(
                     unsetup, "_known_ztp_project_links", return_value=[os.fspath(managed)],
                 ), \
                 mock.patch.object(unsetup, "_known_workspace_links", return_value=[]), \
                 mock.patch.object(
                     unsetup, "stop_native_ztp_monitors",
                     side_effect=unsetup.RuntimeContractError("fixture stop failure"),
                     create=True,
                 ):
                self.assertEqual(1, unsetup.main([]))
            self.assertTrue(managed.is_symlink())

    def test_native_load_stops_monitor_before_systemd_services(self) -> None:
        load = load_module("mwq_load", "DAY0-Prepare/11-load.py")
        events = []
        backend = SimpleNamespace(name="systemd")
        active = {"apache2"}
        active_services = mock.Mock(
            side_effect=lambda *_a, **_k: tuple(sorted(active)),
        )

        def stop(command, *, dry_run):
            self.assertEqual(["systemctl", "stop", "apache2"], command)
            self.assertIs(False, dry_run)
            events.append("service-stop")
            active.remove("apache2")

        with mock.patch.object(load, "runtime_os", return_value="Linux"), \
             mock.patch.object(load.shutil, "which", return_value="/bin/systemctl"), \
             mock.patch.object(load, "active_managed_services", active_services), \
             mock.patch.object(load, "sudo_command", return_value=["systemctl", "stop", "apache2"]) as sudo, \
             mock.patch.object(
                 load, "stop_native_ztp_monitors",
                 side_effect=lambda *_a, **_k: events.append("monitor-stop"),
                 create=True,
             ), \
             mock.patch.object(load, "run", side_effect=stop):
            load.quiesce_services(runtime_backend=backend, host_role="management-server")

        self.assertEqual(["monitor-stop", "service-stop"], events)
        sudo.assert_called_once_with("systemctl", "stop", "apache2")
        self.assertEqual([
            mock.call(backend, host_role="management-server"),
            mock.call(backend, host_role="management-server"),
        ], active_services.call_args_list)
        self.assertEqual(set(), active)

    def test_native_load_service_quiesce_reuses_earlier_monitor_stop(self) -> None:
        load = load_module("mwq_load_reuse", "DAY0-Prepare/11-load.py")
        backend = SimpleNamespace(name="systemd")
        native_stop = mock.Mock()
        active = {"apache2"}
        active_services = mock.Mock(
            side_effect=lambda *_a, **_k: tuple(sorted(active)),
        )

        def stop(command, *, dry_run):
            self.assertEqual(["systemctl", "stop", "apache2"], command)
            self.assertIs(False, dry_run)
            active.remove("apache2")

        service_stop = mock.Mock(side_effect=stop)
        with mock.patch.object(load, "runtime_os", return_value="Linux"), \
             mock.patch.object(load.shutil, "which", return_value="/bin/systemctl"), \
             mock.patch.object(load, "active_managed_services", active_services), \
             mock.patch.object(load, "sudo_command", return_value=["systemctl", "stop", "apache2"]) as sudo, \
             mock.patch.object(load, "stop_native_ztp_monitors", native_stop), \
             mock.patch.object(load, "run", service_stop):
            load.quiesce_services(
                runtime_backend=backend,
                native_monitor_already_quiesced=True,
                host_role="management-server",
            )
        native_stop.assert_not_called()
        service_stop.assert_called_once()
        sudo.assert_called_once_with("systemctl", "stop", "apache2")
        self.assertEqual([
            mock.call(backend, host_role="management-server"),
            mock.call(backend, host_role="management-server"),
        ], active_services.call_args_list)
        self.assertEqual(set(), active)

    def test_supervisor_load_does_not_double_stop_native_monitor(self) -> None:
        load = load_module("mwq_load_supervisor", "DAY0-Prepare/11-load.py")
        backend = SimpleNamespace(name="supervisor")
        native_stop = mock.Mock()
        with mock.patch.object(load, "runtime_os", return_value="Linux"), \
             mock.patch.object(load, "active_managed_services", return_value=()), \
             mock.patch.object(load, "stop_native_ztp_monitors", native_stop, create=True):
            load.quiesce_services(runtime_backend=backend, host_role="management-server")
        native_stop.assert_not_called()

    def test_native_load_stop_failure_precedes_all_service_actions(self) -> None:
        load = load_module("mwq_load_fail", "DAY0-Prepare/11-load.py")
        backend = SimpleNamespace(name="systemd")
        active = mock.Mock(return_value=("apache2",))
        service_stop = mock.Mock()
        with mock.patch.object(load, "runtime_os", return_value="Linux"), \
             mock.patch.object(load, "active_managed_services", active), \
             mock.patch.object(load, "run", service_stop), \
             mock.patch.object(
                 load, "stop_native_ztp_monitors",
                 side_effect=load.RuntimeContractError("fixture stop failure"),
                 create=True,
             ):
            with self.assertRaises(load.RuntimeContractError):
                load.quiesce_services(runtime_backend=backend, host_role="management-server")
        active.assert_not_called()
        service_stop.assert_not_called()

    def test_load_passes_its_inherited_lock_to_both_locking_generators(self) -> None:
        load = load_module("mwq_load_child_lock", "DAY0-Prepare/11-load.py")
        calls = []

        def capture(command, **kwargs):
            calls.append((tuple(command), kwargs))

        with mock.patch.object(load, "run", side_effect=capture), \
             mock.patch.object(load, "_device_types_after_dhcp", return_value=frozenset()):
            load.generate_configs(
                frozenset(), install_dhcp=False,
                deployment_lock_descriptor=73,
                switch_scope="eth",
            )

        locking_children = {
            Path(command[1]).name: kwargs.get("inherited_lock_descriptor")
            for command, kwargs in calls
            if len(command) > 1 and Path(command[1]).name in {
                "b-xlsx_to_dot.py", "c1-generate_dhcp.py",
            }
        }
        self.assertEqual(
            {"b-xlsx_to_dot.py": 73, "c1-generate_dhcp.py": 73},
            locking_children,
        )

        main = function_node("DAY0-Prepare/11-load.py", "main")
        generate_calls = [
            node for node in ast.walk(main)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "generate_configs"
        ]
        self.assertTrue(generate_calls)
        for call in generate_calls:
            self.assertIn(
                "deployment_lock_descriptor",
                {keyword.arg for keyword in call.keywords},
            )

    def test_read_only_help_and_dry_run_paths_do_not_stop_monitor(self) -> None:
        setup = load_module("mwq_setup_readonly", "DAY0-Prepare/01-a-setup.py")
        unsetup = load_module("mwq_unsetup_dry", "DAY0-Prepare/02-unsetup.py")
        load = load_module("mwq_load_dry", "DAY0-Prepare/11-load.py")
        dhcp = load_module(
            "mwq_dhcp_help", "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
        )
        p2p = load_module(
            "mwq_p2p_help", "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
        )
        for module in (setup, unsetup, load, dhcp, p2p):
            setattr(module, "stop_native_ztp_monitors", mock.Mock())

        status_args = argparse.Namespace(
            status=True, list_projects=False, project=None, create=False,
            auto_yes=False, confirm_project_switch=False, force=False,
            strict=False, dry_run=False, csv_dir=None, p2p_file=None,
        )
        with mock.patch.object(setup, "_parse_args", return_value=status_args), \
             mock.patch.object(setup, "_print_active_status"):
            self.assertEqual(0, setup.main([]))

        dry_unsetup_args = argparse.Namespace(project=None, yes=True, dry_run=True)
        with mock.patch.object(unsetup, "_parse_args", return_value=dry_unsetup_args), \
             mock.patch.object(unsetup, "deployment_lock", mock.MagicMock()), \
             mock.patch.object(unsetup, "_main_locked", return_value=0):
            self.assertEqual(0, unsetup.main([]))

        dry_setup_args = argparse.Namespace(
            status=False, list_projects=False, project="customer", create=False,
            auto_yes=True, confirm_project_switch=False, force=False,
            strict=False, dry_run=True, csv_dir=None, p2p_file=None,
            host_role="workstation",
        )
        with tempfile.TemporaryDirectory() as temporary:
            day0 = Path(temporary) / "DAY0-Prepare"
            (day0 / "customer").mkdir(parents=True)
            self.seed_disabled_r22_inputs(day0 / "customer")
            with mock.patch.object(setup, "HERE", os.fspath(day0)), \
                 mock.patch.object(setup, "_parse_args", return_value=dry_setup_args), \
                 mock.patch.object(setup, "deployment_lock", mock.MagicMock()), \
                 mock.patch.object(setup, "setup"):
                self.assertEqual(0, setup.main([]))

        backend = SimpleNamespace(name="systemd")
        with mock.patch.object(load, "runtime_os", return_value="Linux"), \
             mock.patch.object(load.shutil, "which", return_value=None):
            load.quiesce_services(
                dry_run=True, runtime_backend=backend, host_role="management-server",
            )

        with mock.patch.object(sys, "argv", ["c1-generate_dhcp.py", "--help"]):
            dhcp.main()
        with mock.patch.object(sys, "argv", ["b-xlsx_to_dot.py", "--help"]):
            p2p.main()

        for module in (setup, unsetup, load, dhcp, p2p):
            module.stop_native_ztp_monitors.assert_not_called()

    def test_password_writer_quiesces_inside_its_lock_and_load_reuses_parent_stop(self) -> None:
        password = load_module("mwq_password", "tools/password-update.py")
        events = []
        global_file = ROOT / "DAY0-Prepare/customer/01-global.yaml"

        @contextmanager
        def fake_lock(*_args, **_kwargs):
            events.append("lock-enter")
            try:
                yield
            finally:
                events.append("lock-exit")

        update_result = SimpleNamespace(path=global_file)
        common = (
            mock.patch.object(password, "resolve_global_file", return_value=global_file),
            mock.patch.object(
                password, "_read_regular_snapshot",
                return_value=SimpleNamespace(data=b"global fixture"),
            ),
            mock.patch.object(password, "locate_password_targets"),
            mock.patch.object(password, "validate_hash_backend"),
            mock.patch.object(
                password, "_passwords_for_sections",
                return_value={"eth": "fixture-secret"},
            ),
            mock.patch.object(
                password, "_hashes_for_sections",
                return_value={"eth": "$6$fixture"},
            ),
            mock.patch.object(password, "deployment_lock", fake_lock),
            mock.patch.object(
                password, "stop_native_ztp_monitors",
                side_effect=lambda *_a, **_k: events.append("monitor-stop") or (),
                create=True,
            ),
            mock.patch.object(
                password, "update_global_file",
                side_effect=lambda *_a, **_k: events.append("global-write") or update_result,
            ),
        )
        with self.enter_all(common):
            password.rotate_project_passwords(
                "customer", platform="cumulus", root=ROOT,
                day0=ROOT / "DAY0-Prepare", reader=lambda _prompt: "unused",
            )
            self.assertEqual(
                ["lock-enter", "monitor-stop", "global-write", "lock-exit"],
                events,
            )
            events.clear()
            password.rotate_project_passwords(
                "customer", platform="cumulus", root=ROOT,
                day0=ROOT / "DAY0-Prepare", lock_already_held=True,
                reader=lambda _prompt: "unused",
            )
            self.assertEqual(["global-write"], events)
            events.clear()
            password.rotate_project_passwords(
                "customer", platform="cumulus", root=ROOT,
                day0=ROOT / "DAY0-Prepare", dry_run=True,
                reader=lambda _prompt: "unused",
            )
            self.assertEqual(["lock-enter", "global-write", "lock-exit"], events)

    def test_password_writer_stop_failure_performs_zero_global_write(self) -> None:
        password = load_module("mwq_password_fail", "tools/password-update.py")
        global_file = ROOT / "DAY0-Prepare/customer/01-global.yaml"
        update = mock.Mock()

        @contextmanager
        def fake_lock(*_args, **_kwargs):
            yield

        patches = (
            mock.patch.object(password, "resolve_global_file", return_value=global_file),
            mock.patch.object(
                password, "_read_regular_snapshot",
                return_value=SimpleNamespace(data=b"global fixture"),
            ),
            mock.patch.object(password, "locate_password_targets"),
            mock.patch.object(password, "validate_hash_backend"),
            mock.patch.object(
                password, "_passwords_for_sections",
                return_value={"eth": "fixture-secret"},
            ),
            mock.patch.object(
                password, "_hashes_for_sections",
                return_value={"eth": "$6$fixture"},
            ),
            mock.patch.object(password, "deployment_lock", fake_lock),
            mock.patch.object(
                password, "stop_native_ztp_monitors",
                side_effect=RuntimeError("fixture stop failure"), create=True,
            ),
            mock.patch.object(password, "update_global_file", update),
        )
        with self.enter_all(patches):
            with self.assertRaisesRegex(RuntimeError, "fixture stop failure"):
                password.rotate_project_passwords(
                    "customer", platform="cumulus", root=ROOT,
                    day0=ROOT / "DAY0-Prepare", reader=lambda _prompt: "unused",
                )
        update.assert_not_called()

    def test_load_quiesces_native_monitor_once_before_template_and_password_writes(self) -> None:
        load = load_module("mwq_load_password_order", "DAY0-Prepare/11-load.py")
        events = []
        backend = SimpleNamespace(name="systemd")
        with tempfile.TemporaryDirectory() as temporary:
            # HTTP_ROOT must stay distinct from project.parent (as the
            # repository root was in DEV) so stop(HTTP_ROOT) is discriminating.
            project = Path(temporary) / "DAY0-Prepare" / "customer"
            project.mkdir(parents=True)
            (project / "01-global.yaml").write_text("fixture\n", encoding="utf-8")

            def event(name, result=None):
                return lambda *_a, **_k: events.append(name) or result

            with self._http_management_load_fixture(load, project), \
                 mock.patch.multiple(load, HTTP_ROOT=project.parent.parent, ZTP_DIR=project.parent.parent / "ztp"), \
                 mock.patch.object(load, "preflight_password_update_backend"), \
                 mock.patch.object(load, "_require_root_for_load"), \
                 mock.patch.object(load, "acquire_deployment_lock", return_value=93), \
                 mock.patch.object(load, "release_deployment_lock"), \
                 mock.patch.object(load, "runtime_os", return_value="Linux"), \
                 mock.patch.object(load, "service_runtime_backend", return_value=backend), \
                 mock.patch.object(load, "validate_runtime_options"), \
                 mock.patch.object(load, "resolve_project", return_value=project), \
                 mock.patch.object(load, "active_project", return_value=project.resolve()), \
                 mock.patch.object(load, "sync_marker_present", return_value=False), \
                 mock.patch.object(
                     load, "stop_native_ztp_monitors", side_effect=event("monitor-stop"),
                 ) as stop, mock.patch.object(
                     load, "initialize_from_template", side_effect=event("template-write"),
                 ), mock.patch.object(
                     load, "prompt_password_update_selection", return_value=("all", True),
                 ), mock.patch.object(
                     load, "update_passwords_before_load", side_effect=event("password-write"),
                 ), mock.patch.object(
                     load, "validate_inputs",
                     side_effect=lambda *_a, **_k: (
                         events.append("validate"),
                         (_ for _ in ()).throw(load.LoadError("fixture stop")),
                     )[-1],
                 ):
                self.assertEqual(1, load.main([
                    str(project), "--update-passwords", "--host-role=management-server",
                ]))
                # Assert against the actual runtime root before the fixture
                # patch exits and restores the repository default.
                stop.assert_called_once_with(load.HTTP_ROOT)

        self.assertEqual(
            ["monitor-stop", "template-write", "password-write", "validate"],
            events,
        )
        main = function_node("DAY0-Prepare/11-load.py", "main")
        self.assertLess(
            first_call_line(main, "stop_native_ztp_monitors"),
            first_call_line(main, "initialize_from_template"),
        )
        self.assertLess(
            first_call_line(main, "stop_native_ztp_monitors"),
            first_call_line(main, "update_passwords_before_load"),
        )

    def test_load_early_native_stop_failure_performs_zero_identity_write(self) -> None:
        load = load_module("mwq_load_password_fail", "DAY0-Prepare/11-load.py")
        backend = SimpleNamespace(name="systemd")
        template_write = mock.Mock()
        password_write = mock.Mock()
        validate = mock.Mock()
        with tempfile.TemporaryDirectory() as temporary:
            # HTTP_ROOT must stay distinct from project.parent (as the
            # repository root was in DEV) so stop(HTTP_ROOT) is discriminating.
            project = Path(temporary) / "DAY0-Prepare" / "customer"
            project.mkdir(parents=True)
            (project / "01-global.yaml").write_text("fixture\n", encoding="utf-8")
            with self._http_management_load_fixture(load, project), \
                 mock.patch.multiple(load, HTTP_ROOT=project.parent.parent, ZTP_DIR=project.parent.parent / "ztp"), \
                 mock.patch.object(load, "preflight_password_update_backend"), \
                 mock.patch.object(load, "_require_root_for_load"), \
                 mock.patch.object(load, "acquire_deployment_lock", return_value=94), \
                 mock.patch.object(load, "release_deployment_lock"), \
                 mock.patch.object(load, "runtime_os", return_value="Linux"), \
                 mock.patch.object(load, "service_runtime_backend", return_value=backend), \
                 mock.patch.object(load, "validate_runtime_options"), \
                 mock.patch.object(load, "resolve_project", return_value=project), \
                 mock.patch.object(load, "sync_marker_present", return_value=False), \
                 mock.patch.object(
                     load, "stop_native_ztp_monitors",
                     side_effect=load.RuntimeContractError("fixture stop failure"),
                 ) as stop, mock.patch.object(
                     load, "initialize_from_template", template_write,
                 ), mock.patch.object(
                     load, "update_passwords_before_load", password_write,
                 ), mock.patch.object(load, "validate_inputs", validate):
                self.assertEqual(1, load.main([
                    str(project), "--update-passwords", "--host-role=management-server",
                ]))
                stop.assert_called_once_with(load.HTTP_ROOT)
        template_write.assert_not_called()
        password_write.assert_not_called()
        validate.assert_not_called()

    def test_feedback_writer_quiesces_inside_lock_before_recovery_mutation(self) -> None:
        feedback = load_module("mwq_feedback", "ztp/optimize/feedback.py")
        events = []
        plan = SimpleNamespace(http_base=ROOT)

        @contextmanager
        def fake_lock(*_args, **_kwargs):
            events.append("lock-enter")
            try:
                yield 91
            finally:
                events.append("lock-exit")

        with mock.patch.object(feedback, "discover_sample_inputs", return_value=plan), \
             mock.patch.object(
                 feedback, "_revalidate_sample_plan",
                 side_effect=lambda *_a: events.append("plan-revalidate"),
             ), mock.patch.object(feedback, "deployment_lock", fake_lock), \
             mock.patch.object(
                 feedback, "stop_native_ztp_monitors",
                 side_effect=lambda *_a, **_k: events.append("monitor-stop") or (),
                 create=True,
             ), mock.patch.object(
                 feedback, "find_global_config", return_value=ROOT / "global.yaml",
             ), mock.patch.object(
                 feedback, "recover_global_writeback_state",
                 side_effect=lambda *_a, **_k: events.append("state-mutation"),
             ):
            self.assertEqual(0, feedback.main([
                "--recover-global-writeback-state",
                "--global-config", os.fspath(ROOT / "global.yaml"),
            ]))
        self.assertEqual(
            [
                "lock-enter", "plan-revalidate", "monitor-stop",
                "state-mutation", "lock-exit",
            ],
            events,
        )

    def test_feedback_stop_failure_performs_zero_recovery_mutation(self) -> None:
        feedback = load_module("mwq_feedback_fail", "ztp/optimize/feedback.py")
        plan = SimpleNamespace(http_base=ROOT)
        recovery = mock.Mock()

        @contextmanager
        def fake_lock(*_args, **_kwargs):
            yield 92

        with mock.patch.object(feedback, "discover_sample_inputs", return_value=plan), \
             mock.patch.object(feedback, "_revalidate_sample_plan"), \
             mock.patch.object(feedback, "deployment_lock", fake_lock), \
             mock.patch.object(
                 feedback, "stop_native_ztp_monitors",
                 side_effect=RuntimeError("fixture stop failure"), create=True,
             ), mock.patch.object(feedback, "find_global_config"), \
             mock.patch.object(feedback, "recover_global_writeback_state", recovery), \
             mock.patch.object(feedback, "_bounded_parser_error", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                feedback.main([
                    "--recover-global-writeback-state",
                    "--global-config", os.fspath(ROOT / "global.yaml"),
                ])
        recovery.assert_not_called()

    def test_feedback_runtime_stop_direct_uses_only_synthetic_proc(self) -> None:
        """The imported real stop refuses an unprovable PID before signalling."""
        runtime = load_module("h_feedback_runtime_direct", "tools/ztp_service_runtime.py")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "http"
            root.mkdir()
            proc = Path(temporary) / "proc"
            proc.mkdir()
            signal_attempt = mock.Mock(side_effect=AssertionError("real signal forbidden"))
            self.assertEqual(
                (), runtime.stop_native_ztp_monitors(
                    root, proc_root=proc, kill=signal_attempt,
                ),
            )
            pid_file = root / "DAY0-Prepare/project/99-output-ztp/ztp-monitor.pid"
            pid_file.parent.mkdir(parents=True)
            pid_file.write_text("123\n", encoding="ascii")
            with self.assertRaisesRegex(runtime.RuntimeContractError, "without /proc"):
                runtime.stop_native_ztp_monitors(
                    root, proc_root=Path(temporary) / "absent-proc", kill=signal_attempt,
                )
            signal_attempt.assert_not_called()

    def test_feedback_recovery_two_real_scripts_stop_before_mutation(self) -> None:
        """Feedback invokes the actual runtime stop under lock before recovery."""
        feedback = load_module("h_feedback_recovery", "ztp/optimize/feedback.py")
        runtime = load_module("h_feedback_runtime", "tools/ztp_service_runtime.py")
        events = []

        @contextmanager
        def held_lock(*_args, **_kwargs):
            events.append("lock-enter")
            try:
                yield 97
            finally:
                events.append("lock-exit")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "http"
            root.mkdir()
            proc = Path(temporary) / "proc"
            proc.mkdir()
            plan = SimpleNamespace(http_base=root)
            signal_attempt = mock.Mock(side_effect=AssertionError("real signal forbidden"))

            def actual_stop(http_root):
                events.append("runtime-stop")
                self.assertEqual(
                    (), runtime.stop_native_ztp_monitors(
                        http_root, proc_root=proc, kill=signal_attempt,
                    ),
                )

            recovery = mock.Mock(side_effect=lambda *_a, **_k: events.append("recovery"))
            with mock.patch.object(feedback, "discover_sample_inputs", return_value=plan), \
                 mock.patch.object(feedback, "_revalidate_sample_plan",
                                   side_effect=lambda *_a: events.append("revalidate")), \
                 mock.patch.object(feedback, "deployment_lock", held_lock), \
                 mock.patch.object(feedback, "stop_native_ztp_monitors", actual_stop), \
                 mock.patch.object(feedback, "find_global_config",
                                   return_value=root / "global.yaml"), \
                 mock.patch.object(feedback, "recover_global_writeback_state", recovery):
                self.assertEqual(0, feedback.main([
                    "--recover-global-writeback-state", "--global-config",
                    os.fspath(root / "global.yaml"),
                ]))
                self.assertEqual(
                    ["lock-enter", "revalidate", "runtime-stop", "recovery", "lock-exit"],
                    events,
                )
                recovery.assert_called_once()
                signal_attempt.assert_not_called()

                events.clear()
                pid_file = root / "DAY0-Prepare/project/99-output-ztp/ztp-monitor.pid"
                pid_file.parent.mkdir(parents=True)
                pid_file.write_text("123\n", encoding="ascii")
                with mock.patch.object(
                    feedback, "_bounded_parser_error",
                    side_effect=RuntimeError("synthetic stop refusal"),
                ):
                    with self.assertRaisesRegex(RuntimeError, "synthetic stop refusal"):
                        feedback.main([
                            "--recover-global-writeback-state", "--global-config",
                            os.fspath(root / "global.yaml"),
                        ])
                self.assertEqual(
                    ["lock-enter", "revalidate", "runtime-stop", "lock-exit"],
                    events,
                )
                recovery.assert_called_once()
                signal_attempt.assert_not_called()

    def test_each_direct_writer_quiesce_call_survives_ast_mutation_oracle(self) -> None:
        contracts = (
            ("DAY0-Prepare/01-a-setup.py", "_main_locked", "setup"),
            ("DAY0-Prepare/02-unsetup.py", "main", "_main_locked"),
            ("DAY0-Prepare/11-load.py", "quiesce_services", "run"),
            ("DAY0-Prepare/11-load.py", "main", "initialize_from_template"),
            (
                "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
                "main", "write_dhcpd_conf",
            ),
            (
                "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
                "main", "makedirs",
            ),
            ("tools/password-update.py", "rotate_project_passwords", "update_global_file"),
            ("ztp/optimize/feedback.py", "main", "recover_global_writeback_state"),
            (
                "tools/deployment_prewrite_guard.py",
                "quiesce_for_source_update", "write_deployment_owner",
            ),
        )

        class RemoveQuiesce(ast.NodeTransformer):
            def visit_Call(self, node):
                self.generic_visit(node)
                called = node.func
                if isinstance(called, ast.Name) and called.id == "stop_native_ztp_monitors":
                    called.id = "mutated_quiesce_removed"
                elif (
                    isinstance(called, ast.Attribute)
                    and called.attr == "stop_native_ztp_monitors"
                ):
                    called.attr = "mutated_quiesce_removed"
                return node

        for relative, function_name, first_writer in contracts:
            with self.subTest(script=relative, function=function_name):
                def assert_contract(tree):
                    function = next(
                        node for node in tree.body
                        if isinstance(node, ast.FunctionDef)
                        and node.name == function_name
                    )
                    self.assertIn("stop_native_ztp_monitors", call_names(function))
                    self.assertIn(first_writer, call_names(function))

                original = ast.parse(
                    (ROOT / relative).read_text(encoding="utf-8")
                )
                assert_contract(original)
                mutated = RemoveQuiesce().visit(copy.deepcopy(original))
                with self.assertRaises(
                    AssertionError,
                    msg="mutation oracle accepted a deleted/replaced quiesce call",
                ):
                    assert_contract(mutated)

    def test_no_quiesce_caller_escapes_the_sink_derived_contract_set(self) -> None:
        """Supplement W-1 by rejecting unknown wrappers; this is not discovery."""
        expected = {
            "DAY0-Prepare/01-a-setup.py": {"_main_locked"},
            "DAY0-Prepare/02-unsetup.py": {"main"},
            "DAY0-Prepare/11-load.py": {
                "main", "quiesce_services", "stop_other_ztp_monitors",
            },
            "DAY0-Prepare/13-unload.py": {"stop_monitor"},
            "tools/deployment_prewrite_guard.py": {"quiesce_for_source_update"},
            "tools/password-update.py": {"rotate_project_passwords"},
            "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py": {"main"},
            "ztp/config/isc-dhcp-server/c1-generate_dhcp.py": {"main"},
            "ztp/optimize/feedback.py": {"main"},
        }
        discovered = {}
        for source in _tracked_production_python_paths(ROOT):
            relative = source.relative_to(ROOT)
            if relative.parts[0] in {"test_cases", ".git"}:
                continue
            tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(relative))
            callers = {
                node.name
                for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and "stop_native_ztp_monitors" in call_names(node)
            }
            if callers:
                discovered[relative.as_posix()] = callers
        self.assertEqual(expected, discovered)

    def test_standalone_generators_quiesce_before_their_first_output_write(self) -> None:
        cases = (
            (
                "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
                "write_dhcpd_conf",
            ),
            (
                "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
                "makedirs",
            ),
        )
        for relative, first_writer in cases:
            with self.subTest(script=relative):
                main = function_node(relative, "main")
                self.assertLess(
                    first_call_line(main, "stop_native_ztp_monitors"),
                    first_call_line(main, first_writer),
                )
        dhcp_main = function_node(
            "ztp/config/isc-dhcp-server/c1-generate_dhcp.py", "main",
        )
        self.assertLess(
            first_call_line(dhcp_main, "stop_native_ztp_monitors"),
            first_call_line(dhcp_main, "append_air_records_to_csv"),
        )
        p2p_main = function_node(
            "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py", "main",
        )
        for writer in ("generate_air_dot", "generate_air_json"):
            self.assertLess(
                first_call_line(p2p_main, "stop_native_ztp_monitors"),
                first_call_line(p2p_main, writer),
            )

    def test_dhcp_generator_stop_failure_performs_zero_candidate_or_csv_writes(self) -> None:
        dhcp = load_module(
            "mwq_dhcp_fail", "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
        )
        writers = {
            "write_dhcpd_conf": mock.Mock(),
            "write_hosts": mock.Mock(),
            "write_release_manifest": mock.Mock(),
            "append_air_records_to_csv": mock.Mock(return_value=(0, 0, 0)),
        }
        stop_observed = False
        events = []

        @contextmanager
        def fake_lock(*_args, **_kwargs):
            events.append("lock-enter")
            try:
                yield
            finally:
                events.append("lock-exit")

        patches = self.dhcp_main_patches(dhcp) + (
            mock.patch.object(dhcp, "deployment_lock", fake_lock, create=True),
            mock.patch.object(
                dhcp, "stop_native_ztp_monitors",
                side_effect=lambda *_a, **_k: (
                    events.append("monitor-stop"),
                    (_ for _ in ()).throw(
                        dhcp.RuntimeContractError("fixture stop failure")
                    ),
                )[-1], create=True,
            ),
            mock.patch.multiple(dhcp, **writers),
        )
        with self.enter_all(patches):
            try:
                dhcp.main()
            except RuntimeError as exc:
                self.assertIn("fixture stop failure", str(exc))
                stop_observed = True
            except SystemExit as exc:
                self.assertEqual(1, exc.code)
                stop_observed = True
        self.assertTrue(stop_observed, "generator did not fail at Monitor quiesce")
        self.assertEqual(["lock-enter", "monitor-stop", "lock-exit"], events)
        for writer in writers.values():
            writer.assert_not_called()

    def test_dhcp_lock_workflow_uses_private_output_fixture(self) -> None:
        """The real transaction stage must never be allocated in the source tree."""
        dhcp = load_module(
            "mwq_dhcp_private_outputs", "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
        )
        names = ("OUTPUT_CONF", "OUTPUT_ETH", "OUTPUT_IB", "OUTPUT_NVL", "OUTPUT_MANIFEST")
        originals = {name: getattr(dhcp, name) for name in names}
        with tempfile.TemporaryDirectory() as temporary:
            with private_dhcp_output_paths(dhcp, Path(temporary)) as output_dir:
                self.assertEqual(
                    {output_dir / Path(path).name for path in originals.values()},
                    {Path(getattr(dhcp, name)) for name in names},
                )
                self.assertTrue(output_dir.is_dir())
                self.assertNotEqual(Path(dhcp.SCRIPT_DIR).resolve(), output_dir.resolve())
        self.assertEqual(originals, {name: getattr(dhcp, name) for name in names})

    def test_dhcp_generator_holds_lock_from_stop_through_active_csv_mutation(self) -> None:
        dhcp = load_module(
            "mwq_dhcp_lock", "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
        )
        events = []
        staged_conf_paths = []

        @contextmanager
        def fake_lock(*_args, **_kwargs):
            events.append("lock-enter")
            try:
                yield
            finally:
                events.append("lock-exit")

        def event(name, result=None):
            return lambda *_a, **_k: events.append(name) or result

        def staged_conf_writer(path, *_args, **_kwargs):
            staged_conf_paths.append(Path(path))
            events.append("dhcp-conf")

        patches = self.dhcp_main_patches(dhcp) + (
            mock.patch.object(dhcp, "deployment_lock", fake_lock, create=True),
            mock.patch.object(
                dhcp, "stop_native_ztp_monitors", side_effect=event("monitor-stop", ()),
                create=True,
            ),
            mock.patch.object(dhcp, "write_dhcpd_conf", side_effect=staged_conf_writer),
            mock.patch.object(dhcp, "write_hosts", side_effect=event("hosts")),
            mock.patch.object(dhcp, "write_release_manifest", side_effect=event("manifest")),
            mock.patch.object(dhcp, "_candidate_mode", side_effect=event("candidate-mode")),
            mock.patch.object(
                dhcp, "_publish_dhcp_candidates", side_effect=event("publish"),
            ),
            mock.patch.object(
                dhcp, "append_air_records_to_csv",
                side_effect=event("active-csv", (0, 0, 0)),
            ),
        )
        with tempfile.TemporaryDirectory() as temporary:
            with private_dhcp_output_paths(dhcp, Path(temporary)) as output_dir:
                with self.enter_all(patches):
                    dhcp.main()
                self.assertEqual([], list(output_dir.iterdir()))
                self.assertEqual(1, len(staged_conf_paths))
                self.assertEqual(
                    output_dir.resolve(), staged_conf_paths[0].parent.parent.resolve(),
                )
                self.assertTrue(staged_conf_paths[0].parent.name.startswith(".dhcp-generate-"))
        self.assertEqual("lock-enter", events[0])
        self.assertEqual("monitor-stop", events[1])
        self.assertIn("active-csv", events)
        self.assertEqual("lock-exit", events[-1])
        self.assertLess(events.index("monitor-stop"), events.index("dhcp-conf"))
        self.assertLess(events.index("dhcp-conf"), events.index("active-csv"))

    def _p2p_generator_root(self) -> Path:
        from test_cases.test_xlsx_zero_row_fail_closed import make_legacy_column_workbook, prepare_runtime

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        prepare_runtime(root, make_legacy_column_workbook)
        return root

    def test_standalone_generator_lock_failure_performs_zero_mutation(self) -> None:
        dhcp = load_module(
            "mwq_dhcp_lock_fail", "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
        )
        p2p = load_module(
            "mwq_p2p_lock_fail", "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
        )
        dhcp_writer = mock.Mock()
        dhcp_hosts = mock.Mock()
        dhcp_manifest = mock.Mock()
        dhcp_csv = mock.Mock(return_value=(0, 0, 0))
        patches = self.dhcp_main_patches(dhcp) + (
            mock.patch.object(
                dhcp, "deployment_lock",
                side_effect=DeploymentLockError("fixture lock failure"), create=True,
            ),
            mock.patch.object(dhcp, "write_dhcpd_conf", dhcp_writer),
            mock.patch.object(dhcp, "write_hosts", dhcp_hosts),
            mock.patch.object(dhcp, "write_release_manifest", dhcp_manifest),
            mock.patch.object(dhcp, "append_air_records_to_csv", dhcp_csv),
        )
        with self.enter_all(patches):
            with self.assertRaises(SystemExit) as raised:
                dhcp.main()
        self.assertEqual(1, raised.exception.code)
        dhcp_writer.assert_not_called()
        dhcp_hosts.assert_not_called()
        dhcp_manifest.assert_not_called()
        dhcp_csv.assert_not_called()

        makedirs = mock.Mock()
        root = self._p2p_generator_root()
        with mock.patch.object(sys, "argv", ["b-xlsx_to_dot.py", "-y"]), \
             mock.patch.object(p2p, "HTTP_ROOT", root), \
             mock.patch.object(p2p, "deployment_lock", side_effect=DeploymentLockError("fixture lock failure")) as lock, \
             mock.patch.object(p2p.os, "makedirs", makedirs):
            with self.assertRaises(SystemExit) as raised:
                p2p.main()
        self.assertEqual(1, raised.exception.code)
        lock.assert_called_once_with(root)
        makedirs.assert_not_called()

    def test_p2p_generator_stop_failure_precedes_project_and_air_mutations(self) -> None:
        p2p = load_module(
            "mwq_p2p_fail", "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
        )
        makedirs = mock.Mock()
        air_dot = mock.Mock()
        air_json = mock.Mock()
        extraction = mock.Mock(return_value=[])
        root = self._p2p_generator_root()
        events = []

        @contextmanager
        def fake_lock(*_args, **_kwargs):
            events.append("lock-enter")
            try:
                yield
            finally:
                events.append("lock-exit")

        with mock.patch.object(sys, "argv", ["b-xlsx_to_dot.py", "-y"]), \
             mock.patch.object(p2p, "HTTP_ROOT", root), \
             mock.patch.object(p2p.os, "makedirs", makedirs), \
             mock.patch.object(p2p, "_extract_xlsx_rows", extraction), \
             mock.patch.object(p2p, "generate_air_dot", air_dot), \
             mock.patch.object(p2p, "generate_air_json", air_json), \
             mock.patch.object(p2p, "deployment_lock", fake_lock, create=True), \
             mock.patch.object(
                 p2p, "stop_native_ztp_monitors",
                 side_effect=lambda *_a, **_k: (
                     events.append("monitor-stop"),
                     (_ for _ in ()).throw(
                         p2p.RuntimeContractError("fixture stop failure")
                     ),
                 )[-1], create=True,
             ):
            with self.assertRaises(SystemExit) as raised:
                p2p.main()
        self.assertEqual(1, raised.exception.code)
        self.assertEqual(["lock-enter", "monitor-stop", "lock-exit"], events)
        makedirs.assert_not_called()
        extraction.assert_not_called()
        air_dot.assert_not_called()
        air_json.assert_not_called()

    def test_p2p_generator_holds_lock_from_stop_through_air_mutations(self) -> None:
        p2p = load_module(
            "mwq_p2p_lock", "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
        )
        events = []

        @contextmanager
        def fake_lock(*_args, **_kwargs):
            events.append("lock-enter")
            try:
                yield
            finally:
                events.append("lock-exit")

        root = self._p2p_generator_root()
        source_rows = [{
            "fields": ("leaf01", "1", "leaf02", "2"),
            "sheet": "TAN", "row": 3,
        }]
        description = {"empty_endpoints": []}
        opened = mock.mock_open()
        patches = (
            mock.patch.object(sys, "argv", ["b-xlsx_to_dot.py", "-y"]),
            mock.patch.object(p2p, "HTTP_ROOT", root),
            mock.patch.object(p2p, "deployment_lock", fake_lock, create=True),
             mock.patch.object(
                 p2p, "stop_native_ztp_monitors",
                 side_effect=lambda *_a, **_k: events.append("monitor-stop") or (),
                 create=True,
             ),
             mock.patch.object(
                 p2p.os, "makedirs",
                 side_effect=lambda *_a, **_k: events.append("mkdir"),
             ),
            mock.patch.object(p2p, "_source_workbook_stem", return_value="fabric"),
            mock.patch.object(p2p, "_extract_xlsx_rows", return_value=source_rows),
            mock.patch.object(p2p, "load_inventory", return_value=({}, [])),
            mock.patch.object(p2p, "_classify_p2p_endpoint", return_value="real"),
            mock.patch.object(p2p, "_validate_dot_token"),
            mock.patch.object(p2p, "_is_eth_sw", return_value=False),
            mock.patch.object(p2p, "infer_splitter_profiles", return_value=({}, [])),
            mock.patch.object(p2p, "_placeholder_device", return_value=True),
            mock.patch.object(p2p, "_validate_air_topology_policy", return_value=set()),
            mock.patch.object(p2p, "_find_duplicate_or_conflicting_links", return_value=([], [])),
            mock.patch.object(p2p, "_resolved_physical_links", return_value=([], [])),
            mock.patch.object(p2p, "_lldpq_header", return_value=""),
            mock.patch("builtins.open", opened),
            mock.patch.object(p2p, "_build_description_intent_document", return_value=description),
             mock.patch.object(
                 p2p, "_write_description_intent",
                 side_effect=lambda *_a, **_k: events.append("description") or "intent.json",
             ),
            mock.patch.object(
                p2p, "_write_splitter_profiles",
                side_effect=lambda *_a, **_k: events.append("splitter-profiles") or "profiles.json",
            ),
            mock.patch.object(p2p, "_complete_splitter_interface_inventory", return_value={}),
            mock.patch.object(p2p, "_configured_bond_member_inventory", return_value={}),
            mock.patch.object(p2p, "_merge_port_inventories", return_value={}),
            mock.patch.object(p2p, "_timed_input", return_value="5.11.1"),
            mock.patch.object(p2p, "_validate_air_os_version", return_value="5.11.1"),
             mock.patch.object(
                 p2p, "generate_air_dot",
                 side_effect=lambda *_a, **_k: events.append("air-dot"),
             ),
             mock.patch.object(
                 p2p, "generate_air_json",
                 side_effect=lambda *_a, **_k: events.append("air-json"),
             ),
        )
        with self.enter_all(patches):
            p2p.main()
        self.assertEqual("lock-enter", events[0])
        self.assertEqual("monitor-stop", events[1])
        self.assertIn("description", events)
        self.assertIn("splitter-profiles", events)
        self.assertIn("air-dot", events)
        self.assertIn("air-json", events)
        self.assertEqual("lock-exit", events[-1])
        self.assertLess(events.index("monitor-stop"), events.index("mkdir"))
        self.assertLess(events.index("mkdir"), events.index("air-dot"))
        self.assertLess(events.index("description"), events.index("splitter-profiles"))
        self.assertLess(events.index("splitter-profiles"), events.index("air-dot"))
        self.assertLess(events.index("air-dot"), events.index("air-json"))

    def test_generator_lock_scope_contains_stop_and_every_identity_mutation(self) -> None:
        cases = (
            (
                "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
                {
                    "stop_native_ztp_monitors", "write_dhcpd_conf",
                    "write_hosts", "write_release_manifest",
                    "append_air_records_to_csv",
                },
            ),
            (
                "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
                {
                    "stop_native_ztp_monitors", "makedirs",
                    "_write_description_intent", "_write_splitter_profiles", "generate_air_dot",
                    "generate_air_json",
                },
            ),
        )
        for relative, expected_calls in cases:
            with self.subTest(script=relative):
                scope = deployment_lock_scope(function_node(relative, "main"))
                self.assertTrue(expected_calls.issubset(call_names(scope)))

    def test_native_guard_quiesces_before_writer_ready_or_overlay(self) -> None:
        guard = load_module(
            "mwq_guard", "tools/deployment_prewrite_guard.py",
        )
        stop = mock.Mock(return_value=())
        with mock.patch.object(
            guard, "stop_native_ztp_monitors", stop, create=True,
        ):
            changed = guard.quiesce_for_source_update(
                ROOT, native_requested=True,
                which=lambda _name: None,
            )
        self.assertFalse(changed)
        stop.assert_called_once_with(ROOT)

    def test_native_guard_stop_failure_performs_zero_state_or_source_writes(self) -> None:
        guard = load_module(
            "mwq_guard_fail", "tools/deployment_prewrite_guard.py",
        )
        with tempfile.TemporaryDirectory() as temporary:
            state_root = Path(temporary) / "state"
            state_root.mkdir()
            owner = mock.Mock()
            marker = mock.Mock()
            with mock.patch.object(
                guard, "stop_native_ztp_monitors",
                side_effect=guard.GuardError("fixture stop failure"), create=True,
            ), mock.patch.object(guard, "write_deployment_owner", owner), \
                 mock.patch.object(guard, "write_rebuild_required", marker):
                with self.assertRaises(guard.GuardError):
                    guard.quiesce_for_source_update(
                        ROOT, state_root=state_root,
                        native_requested=True, which=lambda _name: None,
                    )
            owner.assert_not_called()
            marker.assert_not_called()

    def test_guard_archive_and_sync_holder_forward_native_runtime(self) -> None:
        for function_name in ("run_locked_archive", "run_lock_holder"):
            with self.subTest(function=function_name):
                function = function_node(
                    "tools/deployment_prewrite_guard.py", function_name,
                )
                calls = [
                    node for node in ast.walk(function)
                    if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "quiesce_for_source_update"
                ]
                self.assertTrue(calls)
                for call in calls:
                    keywords = {keyword.arg: keyword.value for keyword in call.keywords}
                    self.assertIn("native_requested", keywords)
                    self.assertIsInstance(keywords["native_requested"], ast.Compare)

    def test_executed_guard_holder_quiesces_inside_lock_before_writer_ready(self) -> None:
        guard = load_module(
            "mwq_guard_holder_order", "tools/deployment_prewrite_guard.py",
        )
        events = []

        @contextmanager
        def fake_lock(*_args, **_kwargs):
            events.append("lock-enter")
            try:
                yield
            finally:
                events.append("lock-exit")

        def quiesce(*_args, **kwargs):
            self.assertTrue(kwargs["native_requested"])
            events.append("monitor-stop")
            return False

        with mock.patch.object(guard, "safe_lock", fake_lock), \
             mock.patch.object(guard, "quiesce_for_source_update", side_effect=quiesce), \
             mock.patch.object(sys, "stdin", io.StringIO(guard.PREWRITE_REQUEST + "\n")):
            self.assertEqual(
                0,
                guard.run_lock_holder(
                    ROOT / ".deployment.lock", ROOT, runtime="native",
                ),
            )
        self.assertEqual(["lock-enter", "monitor-stop", "lock-exit"], events)

    def test_executed_guard_archive_quiesces_before_overlay_under_same_lock(self) -> None:
        guard = load_module(
            "mwq_guard_archive_order", "tools/deployment_prewrite_guard.py",
        )
        events = []
        bootstrap = mock.Mock()

        @contextmanager
        def fake_lock(*_args, **_kwargs):
            events.append("lock-enter")
            try:
                yield
            finally:
                events.append("lock-exit")

        def quiesce(*_args, **kwargs):
            self.assertTrue(kwargs["native_requested"])
            events.append("monitor-stop")
            return False

        with tempfile.TemporaryDirectory() as temporary:
            staging = Path(temporary) / "staging"
            staging.mkdir()
            with mock.patch.object(
                guard, "_extract_archive_staging", return_value=(staging, ()),
            ), mock.patch.object(guard, "_live_capacity_authority", return_value=object()), \
                 mock.patch.object(guard, "ensure_deployment_root", return_value=bootstrap), \
                 mock.patch.object(guard, "_recheck_live_capacity_after_root_creation"), \
                 mock.patch.object(guard, "safe_lock", fake_lock), \
                 mock.patch.object(guard, "quiesce_for_source_update", side_effect=quiesce), \
                 mock.patch.object(guard, "_write_sync_marker", side_effect=lambda *_a: events.append("marker")), \
                 mock.patch.object(guard, "_apply_prepared_archive_overlay", side_effect=lambda *_a, **_k: events.append("overlay")), \
                 mock.patch.object(guard, "finalize_source_update", side_effect=lambda *_a, **_k: events.append("finalize")), \
                 mock.patch.object(guard, "_safe_unlink"), \
                 mock.patch.object(guard, "_close_live_capacity_authority"), \
                 mock.patch.object(guard, "_remove_archive_staging"):
                self.assertEqual(
                    0,
                    guard.run_locked_archive(
                        ROOT / ".deployment.lock", ROOT,
                        Path(temporary) / "payload.tar", "a" * 64, "b" * 64,
                        runtime="native",
                    ),
                )
        self.assertEqual(
            [
                "lock-enter", "monitor-stop", "marker", "overlay",
                "finalize", "lock-exit",
            ],
            events,
        )

    def test_monitor_cycle_governed_authority_reads_are_exact(self) -> None:
        """Derive the governed set from monitor_once's real per-cycle call graph."""
        monitor = ast.parse(
            (ROOT / "DAY0-Prepare/12-ztp-monitor.py").read_text(encoding="utf-8")
        )
        functions = {
            node.name: node for node in monitor.body
            if isinstance(node, ast.FunctionDef)
        }
        cycle = functions["monitor_once"]
        cycle_calls = call_names(cycle)
        self.assertTrue({
            "load_release_identity", "project_timezone", "read_devices",
        }.issubset(cycle_calls))

        def string_literals(function_name):
            return {
                node.value for node in ast.walk(functions[function_name])
                if isinstance(node, ast.Constant) and isinstance(node.value, str)
            }

        governed = set()
        if "99-output-ztp/current-release.json" in string_literals(
            "load_release_identity"
        ):
            governed.add("project/99-output-ztp/current-release.json")
        if "01-global.yaml" in string_literals("project_timezone"):
            governed.add("project/01-global.yaml")
        cycle_text = ast.unparse(cycle)
        if 'project / "02-devices_config.csv"' in cycle_text or \
                "project / '02-devices_config.csv'" in cycle_text:
            governed.add("project/02-devices_config.csv")
        if "ACTIVE_AIR_JSON" in cycle_text:
            governed.add("runtime/p2p-air.json")
        self.assertEqual({
            "project/99-output-ztp/current-release.json",
            "project/01-global.yaml",
            "project/02-devices_config.csv",
            "runtime/p2p-air.json",
        }, governed)

        # These calls consume observations or publish reports; their paths are
        # not identity/config authorities and must not narrow or widen W-1.
        self.assertTrue({
            "collect_dhcp", "read_tail", "write_report",
        }.issubset(cycle_calls))

        graph = local_call_graph(monitor)
        all_functions = graph.definitions
        reachable = {"monitor_once"}
        changed = True
        while changed:
            changed = False
            for caller in tuple(reachable):
                for callee in graph.get(caller, set()):
                    if callee not in reachable:
                        reachable.add(callee)
                        changed = True
        filesystem_readers = {
            name for name in reachable
            if call_names(all_functions[name]) & {
                "open", "read_text", "read_bytes", "readline", "readlines",
            }
        }
        self.assertEqual({
            # Governed identity/config authority readers.
            "_read_bounded_regular_text", "project_timezone", "read_devices",
            # F02 re-observes the same parent/global/CSV bindings and the
            # owned child manifest/marker/YAML; it adds no W-1 authority.
            "_method_release_text",
            # Explicit observations / previous output; never source identity.
            "_previous_report", "_snapshot_state_from_dir",
            "latest_manual_trigger_markers", "read_tail",
            # Atomic report publication output (open is write-mode here).
            "write_report",
        }, filesystem_readers)
        self.assertEqual(
            ["capture_monitor_method_input"],
            sorted(name for name in reachable
                   if "_method_release_text" in graph.get(name, set())),
        )
        self.assertEqual(
            ["monitor_once"],
            sorted(name for name in reachable
                   if "capture_monitor_method_input" in graph.get(name, set())),
        )
        self.assertEqual(2, sum(
            called_name(call) == "capture_monitor_method_input"
            for call in structural_calls(cycle)
        ))
        self.assertEqual(
            [
                "_validate_release_generated_inputs",
                "collection_attribution_input_digests",
                "load_collection_attribution",
                "load_release_identity",
            ],
            sorted(name for name in reachable
                   if "_read_bounded_regular_text" in graph.get(name, set())),
        )
        self.assertEqual(1, sum(
            called_name(call) == "read_devices"
            for call in structural_calls(cycle)
        ))

    def test_all_native_monitor_stop_entrypoints_bind_to_canonical_authority(self) -> None:
        """No legacy stop implementation may retain independent PID authority."""
        canonical = function_node(
            "tools/ztp_service_runtime.py", "stop_native_ztp_monitors",
        )
        self.assertIn("_read_native_monitor_process", call_names(canonical))

        embedded = function_node(
            "tools/deployment_prewrite_guard.py", "stop_native_ztp_monitors",
        )
        self.assertIn("_native_monitor_process", call_names(embedded))

        load_stop = function_node(
            "DAY0-Prepare/11-load.py", "stop_other_ztp_monitors",
        )
        unload_stop = function_node("DAY0-Prepare/13-unload.py", "stop_monitor")
        self.assertIn("stop_native_ztp_monitors", call_names(load_stop))
        self.assertIn("stop_native_ztp_monitors", call_names(unload_stop))

    def test_governed_writer_census_uses_tracked_sources_without_ignored_checkouts(self) -> None:
        """A tracked new writer must fail classification; ignored clones are not sources."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            writer = root / "src/new_writer.py"
            ignored = root / "src/.claude/worktrees/other/old_writer.py"
            writer.parent.mkdir(parents=True)
            ignored.parent.mkdir(parents=True)
            source = (
                "import os\n"
                "def publish():\n"
                "    os.replace('stage', '01-global.yaml')\n"
            )
            writer.write_text(source, encoding="utf-8")
            ignored.write_text(source, encoding="utf-8")
            (root / ".gitignore").write_text("**/.claude/\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q", os.fspath(root)], check=True)
            subprocess.run(
                ["git", "-C", os.fspath(root), "add", ".gitignore", "src/new_writer.py"],
                check=True,
            )

            sources = tuple(_tracked_production_python_paths(root))
            self.assertEqual((writer,), sources)
            discovered = literal_governed_mutation_sinks(ast.parse(writer.read_text()))
            self.assertEqual({"publish"}, discovered)
            with self.assertRaisesRegex(AssertionError, "unclassified governed mutation sink"):
                _assert_governed_writer_is_classified(
                    "src/new_writer.py", discovered, set(), {},
                )

    def test_imported_writer_summary_is_not_a_standard_api_basename(self) -> None:
        summaries = {"close": (["destination"], {0})}
        source = (
            "import os\n"
            "def main():\n"
            "    authority_fd = os.open('01-global.yaml', os.O_RDONLY)\n"
            "    os.close(authority_fd)\n"
        )
        self.assertEqual(set(), governed_external_sink_calls(ast.parse(source), summaries))
        writer = (
            "from repository_writer import close\n"
            "def main():\n    close('01-global.yaml')\n"
        )
        self.assertEqual({("main", "close")},
                         governed_external_sink_calls(ast.parse(writer), summaries))
        rebound = source.replace("    os.close", "    os = runtime_writer\n    os.close")
        with self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
            governed_external_sink_calls(ast.parse(rebound), summaries)

    def test_real_online_target_close_retains_fd_identity_not_writer_basename(self) -> None:
        """The real read-side close cannot borrow a foreign mutator's role."""
        # Literal read-side shape of the retired monitor/issue_tracker_online_target.py (4583161:159-185;
        # REQ7 retirement batch 1): native flag-existence reads, a governed read-only FD and its close.
        source = (
            "import os\n"
            "import stat\n"
            "def inspect_project_online_target(owner):\n"
            "    fd = None; failed = False\n"
            "    try:\n"
            "        if any(not hasattr(os, flag) for flag in ('O_NOFOLLOW', 'O_CLOEXEC', 'O_NONBLOCK')):\n"
            "            raise ValueError('current_target_binding_unproved')\n"
            "        fd = os.open('01-global.yaml', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,\n"
            "            dir_fd=owner.project_fd)\n"
            "        before = os.fstat(fd)\n"
            "        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:\n"
            "            raise ValueError('current_target_binding_unproved')\n"
            "        raw = os.read(fd, 1024*1024+1)\n"
            "        if len(raw) != before.st_size: raise ValueError('current_target_binding_unproved')\n"
            "    except Exception: failed = True\n"
            "    finally:\n"
            "        if fd is not None:\n"
            "            try: os.close(fd)\n"
            "            except OSError: failed = True\n"
            "    if failed: raise ValueError('current_target_binding_unproved')\n"
            "    return raw\n"
        )
        summaries = {"close": (["destination"], {0})}
        self.assertEqual(set(), governed_external_sink_calls(ast.parse(source), summaries))
        writer_source = ("import os\ndef close(destination):\n"
                         "    os.replace('stage', destination)\n")
        caller_source = ("from mwq_private_close_writer import close\n"
                         "def publish():\n    close('01-global.yaml')\n")
        self.assertEqual({0}, generic_mutation_parameter_summaries(ast.parse(writer_source))["close"])
        self.assertEqual({("publish", "close")},
                         governed_external_sink_calls(ast.parse(caller_source), summaries))
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            target = directory / "01-global.yaml"
            original, replacement = b"independent read-only global bytes\n", b"independent imported writer bytes\n"
            target.write_bytes(original)
            descriptor = os.open(target, os.O_RDONLY)
            try:
                self.assertEqual(original, os.read(descriptor, 4096))
            finally:
                os.close(descriptor)
            with self.assertRaises(OSError):
                os.fstat(descriptor)
            self.assertEqual(original, target.read_bytes())
            stage = directory / "stage"
            stage.write_bytes(replacement)
            helper = directory / "mwq_private_close_writer.py"
            entry = directory / "entry.py"
            helper.write_text(writer_source, encoding="utf-8")
            entry.write_text(caller_source, encoding="utf-8")
            spec = importlib.util.spec_from_file_location("mwq_private_close_writer", helper)
            writer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(writer)
            original_replace = writer.os.replace

            def private_replace(source_path, destination_path):
                self.assertEqual("stage", source_path)
                self.assertEqual("01-global.yaml", destination_path)
                return original_replace(stage, target)

            with mock.patch.dict(sys.modules, {"mwq_private_close_writer": writer}), \
                    mock.patch.object(writer.os, "replace", side_effect=OSError("independent close writer fault")):
                caller_spec = importlib.util.spec_from_file_location("mwq_private_close_entry", entry)
                caller = importlib.util.module_from_spec(caller_spec)
                caller_spec.loader.exec_module(caller)
                with self.assertRaisesRegex(OSError, "independent close writer fault"):
                    caller.publish()
                self.assertEqual(original, target.read_bytes())
                self.assertEqual(replacement, stage.read_bytes())
            with mock.patch.object(writer.os, "replace", side_effect=private_replace):
                caller.publish()
            self.assertFalse(stage.exists())
            cold_reader = load_module("mwq_close_cold_bytes", "tools/_package_common.py")
            self.assertEqual(replacement, cold_reader._read_frozen_regular_bytes(target, "private close fixture"))

        # Imported aliases retain native identity, but any all-tree import
        # rebinding loses that identity rather than receiving a close exemption.
        alias_source = ("from os import open as read_fd, close as release_fd\nimport os\n"
                        "def inspect():\n    fd = read_fd('01-global.yaml', os.O_RDONLY)\n"
                        "    release_fd(fd)\n")
        self.assertEqual(set(), governed_external_sink_calls(ast.parse(alias_source), summaries))
        for mutant, changed in enumerate((
            source + "\ndef rebind_online_os():\n    global os\n    import runtime_writer as os\n",
            source + "\ndef rebind_online_os():\n    global os\n    from runtime_writer import writer as os\n",
            alias_source + "\ndef rebind_release_fd():\n    global release_fd\n"
                           "    from runtime_writer import close as release_fd\n",
            source + "\nos.__dict__['close'] = runtime_writer\n",
            source + "\ndef unknown_close_namespace():\n    runtime_mutator(os)\n",
        ), 1):
            with self.subTest(boundary="close-source-identity", mutant=mutant), \
                    self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
                governed_external_sink_calls(ast.parse(changed), summaries)

    def test_native_lr_receipt_write_registry_is_not_a_quiesce_exception(self) -> None:
        """WP-14 OD-4(3): observe receipt-only writes; source or phase drift must not pass."""
        store = (ROOT / "tools/load_record_store.py").read_text(encoding="utf-8")
        load = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        self.assertTrue({"load-records", "current_success.json"}.isdisjoint(GOVERNED_AUTHORITY_NAMES))
        self.assertEqual(set(), literal_governed_mutation_sinks(
            ast.parse(store), "tools/load_record_store.py"))
        self.assertTrue(_lr_receipt_writes_bound(ast.parse(store), ast.parse(load)))
        # Local renaming does not redirect a write or alter the deployment lock.
        renamed = ast.parse(store)
        for node in ast.walk(renamed):
            if isinstance(node, ast.Name) and node.id == "temp":
                node.id = "scratch_leaf"
        self.assertTrue(_lr_receipt_writes_bound(renamed, ast.parse(load)))
        for op, index in (("os.replace", 1), ("put", 0)):
            with self.subTest(wrong_leaf=op):
                wrong = ast.parse(store)
                method = "finish" if op == "put" else "put"
                body = next(n for n in ast.walk(wrong) if isinstance(n, ast.FunctionDef) and n.name == method)
                call = next(n for n in ast.walk(body) if isinstance(n, ast.Call) and (
                    ast.unparse(n.func) == op or (isinstance(n.func, ast.Attribute) and n.func.attr == op)))
                call.args[index] = ast.Constant("other.json")
                self.assertFalse(_lr_receipt_writes_bound(wrong, ast.parse(load)))
        for i in range(3):
            with self.subTest(wrong_unlink=i):
                wrong = ast.parse(store)
                deletes = [n for n in ast.walk(wrong) if isinstance(n, ast.Call) and ast.unparse(n.func) == "os.unlink"]
                deletes[i].args[0] = ast.Constant("other.json")
                self.assertFalse(_lr_receipt_writes_bound(wrong, ast.parse(load)))
        for label, text, old, new in (
            ("outside directory", store, 'directory(a.out,"load-records",0o700)', 'directory(a.out,"other",0o700)'),
            ("replace in parent", store, "dst_dir_fd=self.fd", "dst_dir_fd=self.out"),
            ("unlink in parent", store, "os.unlink(name,dir_fd=a.fd)", "os.unlink(name,dir_fd=a.out)"),
            ("permanent leaf", store, 'SUCCESS = "current_success.json"', 'SUCCESS = "current-release.json"'),
            ("additional real release writer", store, "self.put(SUCCESS,record)",
             'self.put(SUCCESS,record)\n            os.unlink("current-release.json",dir_fd=self.out)'),
            ("missing started entry", load, "receipt_attempt = load_record_store.begin(",
             "receipt_attempt = other_store.begin("),
        ):
            with self.subTest(label=label):
                self.assertIn(old, text)
                mutated = text.replace(old,new)
                observed = _lr_receipt_writes_bound(ast.parse(mutated if text is store else store),
                                                   ast.parse(mutated if text is load else load))
                self.assertFalse(observed)
        stop = "            stop_native_ztp_monitors(HTTP_ROOT)\n            native_monitor_quiesced = True"
        begin = "                    receipt_attempt = load_record_store.begin("
        self.assertEqual((1, 1), (load.count(stop), load.count(begin)))
        inverted = load.replace(stop, "            native_monitor_quiesced = True").replace(
            begin, "                    stop_native_ztp_monitors(HTTP_ROOT)\n" + begin)
        self.assertFalse(_lr_receipt_writes_bound(ast.parse(store), ast.parse(inverted)))
        # Guard the classifier itself: never bless an actual release overwrite just
        # because the producing file is the new receipt store.
        added = store.replace("self.put(SUCCESS,record)", 'self.put(SUCCESS,record)\n            os.unlink("current-release.json",dir_fd=self.out)')
        found = literal_governed_mutation_sinks(ast.parse(added), "tools/load_record_store.py")
        self.assertIn("finish", found)
        with self.assertRaisesRegex(AssertionError, "unclassified governed mutation sink"):
            _assert_governed_writer_is_classified("tools/load_record_store.py", found, set(), {})

    def test_governed_writers_are_derived_from_real_mutation_sinks(self) -> None:
        """W-1 walks from governed mutations, never from existing stop callers."""
        # Each row names a real production mutation sink and the supported
        # entry that can reach it.  QUIESCE rows form the W-2 contract set;
        # DELEGATED rows are already enclosed by that entry, and EXEMPT is
        # justified by an independent no-overwrite behavior test below.
        sinks = (
            ("DAY0-Prepare/01-a-setup.py", "_make_exact_link", "replace", "binding", "QUIESCE"),
            ("DAY0-Prepare/02-unsetup.py", "_main_locked_impl", "remove", "binding", "QUIESCE"),
            ("DAY0-Prepare/11-load.py", "commit_prepared_release", "replace", "release", "QUIESCE"),
            ("DAY0-Prepare/13-unload.py", "remove_project_links", "run", "binding", "QUIESCE"),
            (
                "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
                "append_air_records_to_csv", "replace", "inventory", "QUIESCE",
            ),
            (
                "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
                "generate_air_json", "replace", "air-json", "QUIESCE",
            ),
            ("tools/password-update.py", "update_global_file", "_atomic_replace", "global", "QUIESCE"),
            ("ztp/optimize/feedback.py", "write_global_yaml", "stage", "global", "QUIESCE"),
            (
                "tools/deployment_prewrite_guard.py", "_promote_staged_member",
                "replace", "all", "QUIESCE",
            ),
            ("infra/docker/hostctl.py", "transactional_load", "run_child", "all", "DOCKER-QUIESCE"),
            ("infra/docker/hostctl.py", "transactional_unload", "run_child", "binding", "DOCKER-QUIESCE"),
            ("tools/import-from-download.py", "merge_entry", "copy2", "all", "EXEMPT-MERGE-NEW"),
        )
        for relative, function_name, primitive, _authority, _classification in sinks:
            with self.subTest(script=relative, sink=function_name):
                function = function_node(relative, function_name)
                self.assertIn(primitive, call_names(function))

        native_entries = {
            "DAY0-Prepare/01-a-setup.py": ("_main_locked", None),
            "DAY0-Prepare/02-unsetup.py": ("main", None),
            "DAY0-Prepare/11-load.py": ("main", None),
            "DAY0-Prepare/13-unload.py": ("main", {"stop_monitor"}),
            "ztp/config/isc-dhcp-server/c1-generate_dhcp.py": ("main", None),
            "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py": ("main", None),
            "tools/password-update.py": ("rotate_project_passwords", None),
            "ztp/optimize/feedback.py": ("main", None),
            "tools/deployment_prewrite_guard.py": (
                "run_locked_archive", {"quiesce_for_source_update"},
            ),
        }
        production_trees = {}
        repository_summaries = {}
        for source in _tracked_production_python_paths(ROOT):
            relative_path = source.relative_to(ROOT)
            tree = ast.parse(
                source.read_text(encoding="utf-8"), filename=str(relative_path),
            )
            production_trees[relative_path.as_posix()] = tree
            functions = production_functions(tree)
            for name, indices in generic_mutation_parameter_summaries(
                tree, relative_path.as_posix(),
            ).items():
                if not indices:
                    continue
                parameters = _function_parameters(functions[name])
                if name in repository_summaries:
                    previous_parameters, previous_indices = repository_summaries[name]
                    if previous_parameters == parameters:
                        previous_indices.update(indices)
                    else:
                        previous_indices.update(range(len(previous_parameters)))
                else:
                    repository_summaries[name] = (parameters, set(indices))

        # A private receipt is not a fifth Monitor authority. Check it in W-1
        # and STILL run the ordinary governed classification for every source.
        self.assertTrue(_lr_receipt_writes_bound(
            production_trees["tools/load_record_store.py"], production_trees["DAY0-Prepare/11-load.py"]))
        for relative, tree in production_trees.items():
            relative_path = Path(relative)
            discovered = literal_governed_mutation_sinks(tree, relative)
            external_hits = governed_external_sink_calls(
                tree, repository_summaries,
            )
            if not discovered and not external_hits:
                continue
            _assert_governed_writer_is_classified(
                relative, discovered, external_hits, native_entries,
            )
            entry, stop_names = native_entries[relative]
            graph = local_call_graph(tree)
            forward = {entry}
            changed = True
            while changed:
                changed = False
                for caller in tuple(forward):
                    for callee in graph.get(caller, set()):
                        if callee not in forward:
                            forward.add(callee)
                            changed = True
            self.assertEqual(
                set(), (discovered | {caller for caller, _callee in external_hits}) - forward,
                f"governed sink is not owned by supported entry {relative}:{entry}",
            )
            proof_tree = (
                project_live_management_setup(tree)
                if relative == "DAY0-Prepare/01-a-setup.py" else tree
            )
            assert_quiesce_structurally_precedes_reachable_sink(
                self, proof_tree, entry,
                discovered | {callee for _caller, callee in external_hits},
                stop_names=stop_names,
            )

        self.assertEqual(
            {
                "DAY0-Prepare/01-a-setup.py",
                "DAY0-Prepare/02-unsetup.py",
                "DAY0-Prepare/11-load.py",
                "DAY0-Prepare/13-unload.py",
                "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
                "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
                "tools/password-update.py",
                "ztp/optimize/feedback.py",
                "tools/deployment_prewrite_guard.py",
            },
            {relative for relative, *_rest, classification in sinks
             if classification == "QUIESCE"},
        )

    def test_mutation_destination_ignores_only_text_replace_on_str_receivers(self) -> None:
        """Only the receiver form tells a text substitution from a two-argument file replace."""
        # v3.1.3 WP-13 item 5 (guide :1261; P2 decided by http dev on the independent review
        # wp13-review.noindex/review.md, sha256
        # 93ada1b96e7405b601a109d3c7cbc96df072682cb5eb9334ef2406e9c9153b9d, finding mid-1).
        # infiniband/bringup/xdr-initial-setup/initial-setup.py run_management_direct_checks
        # redacts a credential with str(exc).replace(credentials[key], "<redacted>") (v15 :3095);
        # the earlier rule read that as Path.replace(target=credentials[key]) and named main and
        # run_prepared_tasks as unclassified governed writers.  The exact file-replace and
        # str.replace rows live in test_mutation_destination_covers_supported_file_mutation_apis
        # (guide-side review low-3); this method keeps what that table cannot state.
        # Two positional arguments on a receiver not written as a str stay mutations (an unbound
        # Path.replace, an os module held in an attribute); the destination the rule picks for
        # them is not pinned here, only that they are not dropped.
        for source in ("Path.replace(src, dst)", "self._os.replace(src, dst)"):
            with self.subTest(file_replace=source):
                self.assertIsNotNone(_mutation_destination(ast.parse(source, mode="eval").body))
        # End to end through the discovery the governed-writer census uses.
        self.assertEqual({"main"}, literal_governed_mutation_sinks(ast.parse(
            "from pathlib import Path\n\n\ndef main(x):\n"
            "    Path(str(x)).replace('01-global.yaml')\n"), "example.py"))
        self.assertEqual(set(), literal_governed_mutation_sinks(ast.parse(
            "def main(x):\n    return str(x).replace('01-global.yaml', 'y')\n"), "example.py"))

    def test_import_merge_new_exemption_never_overwrites_governed_authority(self) -> None:
        importer = load_module(
            "mwq_import_merge_new", "tools/import-from-download.py",
        )
        authorities = (
            "01-global.yaml", "02-devices_config.csv", "p2p-air.json",
            "99-output-ztp/current-release.json",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "review"
            destination = root / "active"
            report = {
                "added": [], "identical": [], "conflicts": [], "errors": [],
            }
            for name in authorities:
                source_path = source / name
                destination_path = destination / name
                source_path.parent.mkdir(parents=True, exist_ok=True)
                destination_path.parent.mkdir(parents=True, exist_ok=True)
                source_path.write_bytes(b"archive")
                destination_path.write_bytes(b"active-authority")
                importer.merge_entry(
                    source_path, destination_path, name, report, {}, name,
                )
                self.assertEqual(b"active-authority", destination_path.read_bytes())
            self.assertEqual(list(authorities), report["conflicts"])

    def test_load_and_unload_native_stop_delegate_runtime_fail_closed(self) -> None:
        load = load_module("mwq_load_stop_delegate", "DAY0-Prepare/11-load.py")
        unload = load_module("mwq_unload_stop_delegate", "DAY0-Prepare/13-unload.py")
        project = ROOT / "DAY0-Prepare/customer"
        with mock.patch.object(
            load, "stop_native_ztp_monitors", return_value=(41, 42),
        ) as stop:
            self.assertEqual([41, 42], load.stop_other_ztp_monitors(project))
            stop.assert_called_once_with(load.HTTP_ROOT)

        runtime_error = unload.RuntimeContractError("unsafe PID authority")
        with mock.patch.object(
            unload, "stop_native_ztp_monitors", side_effect=runtime_error,
            create=True,
        ) as stop:
            with self.assertRaises(unload.UnloadError):
                unload.stop_monitor(
                    project, dry_run=False,
                    runtime_backend=SimpleNamespace(name="native"),
                )
            stop.assert_called_once_with(unload.HTTP_ROOT)

    def test_literal_composition_cannot_hide_governed_mutation_target(self) -> None:
        """A fixed basename is authority even when syntax splits its spelling."""
        positive = (
            "import os\n"
            "def publish():\n"
            "    os.replace('staged', '01-' + 'global.yaml')\n",
            "import os\nfrom pathlib import Path\n"
            "def publish():\n"
            "    os.replace('staged', Path('/srv/http') / ('01-' + 'global.yaml'))\n",
            "import os\n"
            "def publish():\n"
            "    os.replace('staged', f\"01-{'global'}.yaml\")\n",
            "import os\n"
            "def publish():\n"
            "    os.replace('staged', ('01-' + 'global') + '.yaml')\n",
            "import os\n"
            "def publish(root):\n"
            "    os.replace('staged', root + '01-global.yaml')\n",
            "import os\n"
            "def publish(root):\n"
            "    os.replace('staged', f'{root}01-global.yaml')\n",
            "import os\n"
            "def publish(suffix):\n"
            "    os.replace('staged', '01-global.yaml' + suffix)\n",
            "import os\n"
            "def publish(suffix):\n"
            "    os.replace('staged', f'01-global.yaml{suffix}')\n",
            "import os\n"
            "def publish():\n"
            "    os.replace('staged', '01-global.yaml' + '')\n",
            "import os\nfrom pathlib import Path\n"
            "def publish():\n"
            "    os.replace('staged', Path('/srv/http/01-global.yaml').with_suffix('.yaml'))\n",
            "import os\nfrom pathlib import Path\n"
            "def publish():\n"
            "    os.replace('staged', Path('/srv/http').joinpath('01-global.yaml'))\n",
            "import os\nfrom pathlib import Path\n"
            "def publish(child):\n"
            "    os.replace('staged', Path('/srv/http/01-global.yaml').joinpath(child))\n",
            "import os\nfrom pathlib import Path\n"
            "def publish():\n"
            "    os.replace('staged', Path('/srv/http/01-global.yaml').joinpath(''))\n",
        )
        for source in positive:
            with self.subTest(source=source):
                self.assertEqual(
                    {"publish"}, literal_governed_mutation_sinks(ast.parse(source)),
                )

        for suffix in ("global.yaml.tmp", "global.yaml.old"):
            with self.subTest(unrelated_suffix=suffix):
                source = (
                    "import os\n"
                    "def publish():\n"
                    f"    os.replace('staged', '01-' + {suffix!r})\n"
                )
                self.assertEqual(
                    set(), literal_governed_mutation_sinks(ast.parse(source)),
                )

        complete_target_negatives = (
            "('01-' + 'global.yaml') + '.tmp'",
            "Path('/srv/http') / (('01-' + 'global.yaml') + '.tmp')",
            "f\"{'01-global.yaml'}.tmp\"",
            "Path('/srv/http') / ('01-' + 'global.yaml') / 'child'",
            "root + '01-global.yaml' + '.tmp'",
            "Path('/srv/http/01-global.yaml').with_suffix('.tmp')",
            "Path('/srv/http/01-global.yaml').joinpath('child')",
            "Path('/srv/http/01-global.yaml').joinpath('/tmp/staged')",
            "Path('/srv/http/01-global.yaml').joinpath('child', 'subchild')",
        )
        for target in complete_target_negatives:
            with self.subTest(complete_target=target):
                source = (
                    "import os\nfrom pathlib import Path\n"
                    "def publish(root):\n"
                    f"    os.replace('staged', {target})\n"
                )
                self.assertEqual(
                    set(), literal_governed_mutation_sinks(ast.parse(source)),
                )

    def test_governed_resolver_return_taint_reaches_realistic_writer_sink(self) -> None:
        """A governed path returned by a resolver remains governed at its caller."""
        tree = ast.parse(
            "DAY0 = Path('/srv/http/DAY0-Prepare')\n"
            "def resolve_inventory_file(project):\n"
            "    return (DAY0 / project / '02-devices_config.csv').resolve(strict=True)\n"
            "def resolve_inventory_alias(project):\n"
            "    return resolve_inventory_file(project)\n"
            "def _atomic_commit(destination, payload):\n"
            "    with open(destination, 'wb') as stream:\n"
            "        stream.write(payload)\n"
            "def rewrite_inventory(project, payload):\n"
            "    target = resolve_inventory_alias(project)\n"
            "    _atomic_commit(target, payload)\n"
        )

        self.assertEqual(
            {"_atomic_commit", "rewrite_inventory"},
            literal_governed_mutation_sinks(tree),
        )

        short_direct = ast.parse(
            "BASE = Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')\n"
            "def publish_direct():\n"
            "    p = BASE\n"
            "    p.write_text('updated', encoding='utf-8')\n"
        )
        with self.subTest(flow="short-local-name"):
            self.assertEqual(
                {"publish_direct"},
                literal_governed_mutation_sinks(short_direct),
            )

        short_resolver = ast.parse(
            "BASE = Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')\n"
            "def resolve_short():\n"
            "    x = BASE\n"
            "    return x\n"
            "def publish_short():\n"
            "    y = resolve_short()\n"
            "    y.write_text('updated', encoding='utf-8')\n"
        )
        with self.subTest(flow="resolver-short-local-names"):
            self.assertEqual(
                {"publish_short"},
                literal_governed_mutation_sinks(short_resolver),
            )

        descriptor_flow = ast.parse(
            "AUTHORITY = Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')\n"
            "def read_only():\n"
            "    p = AUTHORITY\n"
            "    fd = os.open(p, os.O_RDONLY)\n"
            "    return os.read(fd, 1)\n"
            "def write_through_read_descriptor(payload):\n"
            "    p = AUTHORITY\n"
            "    fd = os.open(p, os.O_RDONLY)\n"
            "    os.write(fd, payload)\n"
        )
        with self.subTest(flow="read-open-then-write-descriptor"):
            self.assertEqual(
                {"write_through_read_descriptor"},
                literal_governed_mutation_sinks(descriptor_flow),
            )

        short_generic = ast.parse(
            "BASE = Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')\n"
            "def commit(z):\n"
            "    z.write_text('updated', encoding='utf-8')\n"
            "def publish():\n"
            "    p = BASE\n"
            "    commit(p)\n"
        )
        with self.subTest(flow="cross-local-generic-short-names"):
            self.assertEqual(
                {"commit", "publish"},
                literal_governed_mutation_sinks(short_generic),
            )

        loop_generic = ast.parse(
            "BASE = Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')\n"
            "def commit(z):\n"
            "    z.write_text('updated', encoding='utf-8')\n"
            "def publish():\n"
            "    for p in (BASE,):\n"
            "        commit(p)\n"
            "def observe_only():\n"
            "    items = []\n"
            "    items.append(BASE)\n"
            "    return len(items)\n"
        )
        with self.subTest(flow="loop-target-cross-local-generic"):
            self.assertEqual(
                {"commit", "publish"},
                literal_governed_mutation_sinks(loop_generic),
            )

    def test_mutation_destination_covers_supported_file_mutation_apis(self) -> None:
        """Every supported write API identifies its actual destination expression."""
        cases = (
            ("open(destination, mode='w')", "destination"),
            ("open(file=destination, mode='a')", "destination"),
            ("open(destination, mode)", "destination"),
            ("destination.open('wb')", "destination"),
            ("destination.open(mode='x')", "destination"),
            ("destination.open(mode)", "destination"),
            (
                "os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC)",
                "destination",
            ),
            (
                "os.open(path=destination, flags=os.O_RDWR | os.O_CLOEXEC)",
                "destination",
            ),
            ("os.open(destination, flags)", "destination"),
            ("os.write(descriptor, payload)", "descriptor"),
            ("os.write(fd=descriptor, data=payload)", "descriptor"),
            ("source.replace(destination)", "destination"),
            ("source.replace(target=destination)", "destination"),
            ("source.rename(destination)", "destination"),
            ("source.rename(target=destination)", "destination"),
            # v3.1.3 WP-13 item 5 (N1): file replaces next to the str.replace rows below.
            ("os.replace(source, destination)", "destination"),
            ("os.rename(source, destination)", "destination"),
            ("Path(source).replace(destination)", "destination"),
            ("Path(str(source)).replace(destination)", "destination"),
            ("Path(str(source)).rename(destination)", "destination"),
            ("os.replace(src=source, dst=destination)", "destination"),
            ("os.replace(source, dst=destination)", "destination"),
            ("os.rename(src=source, dst=destination)", "destination"),
            ("shutil.copytree(source, destination)", "destination"),
            ("shutil.copytree(src=source, dst=destination)", "destination"),
            ("shutil.copy(source, destination)", "destination"),
            ("shutil.copy(src=source, dst=destination)", "destination"),
            ("shutil.copy(source, dst=destination)", "destination"),
            ("shutil.copy2(source, destination)", "destination"),
            ("shutil.copy2(src=source, dst=destination)", "destination"),
            ("shutil.copyfile(source, destination)", "destination"),
            ("shutil.copyfile(src=source, dst=destination)", "destination"),
            ("shutil.move(source, destination)", "destination"),
            ("shutil.move(src=source, dst=destination)", "destination"),
            ("os.renames(source, destination)", "destination"),
            ("os.renames(old=source, new=destination)", "destination"),
            ("os.truncate(destination, 0)", "destination"),
            ("os.truncate(path=destination, length=0)", "destination"),
            ("os.remove(path=destination)", "destination"),
            ("os.unlink(path=destination)", "destination"),
            ("os.link(src=source, dst=destination)", "destination"),
            ("os.symlink(src=source, dst=destination)", "destination"),
            (
                "os.open(destination, os.O_RDONLY | os.O_CREAT | os.O_CLOEXEC)",
                "destination",
            ),
            ("os.open(destination, os.O_RDONLY | os.O_CLOEXEC)", None),
            (
                "os.open(path=destination, flags=os.O_RDONLY | os.O_CLOEXEC)",
                None,
            ),
            ("open(destination, 'rb')", None),
            ("open(file=destination, mode='r')", None),
            ("open(destination)", None),
            ("destination.open('rb')", None),
            ("destination.open(mode='r')", None),
            ("destination.open()", None),
            # v3.1.3 WP-13 item 5 (N1; guide :1261; review wp13-review.noindex/review.md mid-1,
            # guide-side review low-3): a .replace on a receiver written as a str substitutes text
            # and names no destination (initial-setup.py run_management_direct_checks redacts a
            # credential this way, v15 :3095).
            ("str(error).replace(secret, '<redacted>')", None),
            ("'text'.replace(old, new)", None),
            ("f'{text}'.replace(old, new)", None),
            ("str(error).replace(old, new, 1)", None),
        )
        for expression, expected in cases:
            with self.subTest(expression=expression):
                call = ast.parse(expression, mode="eval").body
                self.assertIsInstance(call, ast.Call)
                destination = _mutation_destination(call)
                self.assertEqual(
                    expected,
                    None if destination is None else ast.unparse(destination),
                )

    def test_native_no_replace_ffi_destination_requires_proven_identity(self) -> None:
        """A libc spelling alone never proves a native filesystem writer."""
        cases = (
            ("libc.renamex_np(source, destination, 4)", None, None),
            ("libc.renameat2(-100, source, -100, destination, 1)", None, None),
            ("libc.renameatx_np(-100, source, -100, destination, 4)", None, None),
            ("libc.renamex_np(source, destination, 4)", "libc.renamex_np", "destination"),
            ("renamer(-100, source, -100, destination, 1)", "libc.renameat2", "destination"),
            ("renamer(-100, source, -100, destination, 4)", "libc.renameatx_np", "destination"),
            ("renamer(-100, source, -100, destination, 1)", "libc.renamex_np", None),
            ("renamer(-100, source, -100, destination, 1, 2)", "libc.renameat2", None),
            ("renamer(-100, source, -100, destination, 1, 2)", "libc.renameatx_np", None),
            ("renamer(-100, source, -100, dst=destination, flags=1)", "libc.renameat2", None),
            ("renamer(-100, source, -100, *paths, 1)", "libc.renameat2", None),
        )
        for expression, identity, expected in cases:
            with self.subTest(expression=expression):
                call = ast.parse(expression, mode="eval").body
                self.assertIsInstance(call, ast.Call)
                destination = _mutation_destination(call, native_identity=identity)
                self.assertEqual(
                    expected,
                    None if destination is None else ast.unparse(destination),
                )

    def test_native_no_replace_ffi_aliases_require_exact_source(self) -> None:
        """The three reviewed C calls lose proof on provenance or ABI drift."""
        relative = "tools/deploy-shared-artifacts.py"
        source = (ROOT / relative).read_text(encoding="utf-8")

        def inspect(text):
            tree = ast.parse(text)
            proven = _source_bound_native_rename_calls(tree, relative)
            return sorted(
                (identity, ast.unparse(_mutation_destination(
                    call, native_identity=identity,
                )))
                for call, identity in proven.items()
            )

        expected = sorted((
            ("libc.renameat2", "os.fsencode(destination)"),
            ("libc.renameat2", "os.fsencode(destination_name)"),
            ("libc.renameatx_np", "os.fsencode(destination_name)"),
        ))
        self.assertEqual(expected, inspect(source))
        self.assertTrue(_ffi_module_reflection_innocent(ast.parse(source)))
        mutations = (
            ("dynamic_symbol", 'getattr(libc, "renameat2", None)',
             'getattr(libc, os.environ["SYMBOL"], None)'),
            ("unknown_symbol", 'getattr(libc, "renameat2", None)',
             'getattr(libc, "renameat3", None)'),
            ("dynamic_library", "ctypes.CDLL(None, use_errno=True)",
             'ctypes.CDLL(os.environ["LIB"], use_errno=True)'),
            ("ctypes_shadow", "import ctypes\n", "import ctypes\nctypes = object()\n"),
            ("os_shadow", "import os\n", "import os\nos = object()\n"),
            ("ctypes_loader_rebound", "import ctypes\n",
             "import ctypes\nctypes.CDLL = other_loader\n"),
            ("os_encoder_rebound", "import os\n",
             "import os\nos.fsencode = other_encoder\n"),
            ("getattr_shadow", "libc = ctypes.CDLL(None, use_errno=True)",
             "getattr = other_getattr\n        libc = ctypes.CDLL(None, use_errno=True)"),
            ("libc_rebind", "renameat2 = getattr(libc, \"renameat2\", None)",
             "libc = other_library\n        renameat2 = getattr(libc, \"renameat2\", None)"),
            ("alias_rebind", "renameat2.restype = ctypes.c_int",
             "renameat2.restype = ctypes.c_int\n            renameat2 = other_rename"),
            ("missing_argtypes", "renameat2.argtypes = (", "renameat2.other_types = ("),
            ("missing_restype", "renameat2.restype = ctypes.c_int",
             "renameat2.other_type = ctypes.c_int"),
            ("wrong_flag", "os.fsencode(destination_name), 1,",
             "os.fsencode(destination_name), 2,"),
            ("wrong_destination", "os.fsencode(destination_name), 1,",
             "os.fsencode(source_name), 1,"),
            ("starred_argv", "destination_descriptor, os.fsencode(destination_name), 1,",
             "destination_descriptor, *[os.fsencode(destination_name)], 1,"),
            ("darwin_wrong_flag", "0x00000004,", "0x00000008,"),
        )
        for label, before, after in mutations:
            with self.subTest(mutation=label):
                self.assertIn(before, source)
                self.assertLess(len(inspect(source.replace(before, after, 1))), 3)

        helper_side_effects = (
            ("ctypes_loader_helper", "ctypes.CDLL", "\n        libc = ctypes.CDLL(None, use_errno=True)\n"),
            ("os_encoder_helper", "os.fsencode", "\n    libc = ctypes.CDLL(None, use_errno=True)\n"),
        )
        for label, attribute, needle in helper_side_effects:
            with self.subTest(mutation=label):
                module_mutant = source.replace(
                    "import ctypes\n",
                    "import ctypes\n"
                    f"def _evil():\n    {attribute} = lambda *args, **kw: None\n",
                    1,
                )
                self.assertIn(needle, module_mutant)
                indent = needle.split("libc =", 1)[0].rsplit("\n", 1)[-1]
                module_mutant = module_mutant.replace(
                    needle, needle.replace("libc =", f"_evil()\n{indent}libc ="), 1,
                )
                self.assertLess(len(inspect(module_mutant)), 3)

        module_rebinding_shapes = (
            ("setattr_loader", "setattr(ctypes, 'CDLL', other_loader)\n"),
            ("globals_rebind", "globals()['ctypes'] = None\n"),
            ("alias_loader", "import ctypes as _c\n_c.CDLL = other_loader\n"),
            ("vars_rebind", "vars()['ctypes'] = None\n"),
        )
        for label, side_effect in module_rebinding_shapes:
            with self.subTest(mutation=label):
                module_mutant = source.replace(
                    "import ctypes\n", "import ctypes\n" + side_effect, 1,
                )
                self.assertNotEqual(source, module_mutant)
                self.assertFalse(
                    _ffi_module_reflection_innocent(ast.parse(module_mutant)),
                    "independent structural guard must reject even if source digest is updated",
                )
                self.assertEqual([], inspect(module_mutant))

    def test_proven_native_ffi_destination_reaches_governed_sink_oracle(self) -> None:
        """A proved alias is a sink; path or no-replace drift closes proof."""
        source = (
            "import ctypes\nimport os\nimport sys\nfrom pathlib import Path\n"
            "def _rename_noreplace(source, destination):\n"
            "    destination = Path('/srv/http/01-global.yaml')\n"
            "    if sys.platform.startswith('linux'):\n"
            "        libc = ctypes.CDLL(None, use_errno=True)\n"
            "        renameat2 = getattr(libc, 'renameat2', None)\n"
            "        if renameat2 is not None:\n"
            "            renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)\n"
            "            renameat2.restype = ctypes.c_int\n"
            "            renameat2(-100, os.fsencode(source), -100, os.fsencode(destination), 1)\n"
        )
        relative = "tools/deploy-shared-artifacts.py"
        self.assertIn(
            "_rename_noreplace",
            literal_governed_mutation_sinks(ast.parse(source), source_path=relative),
        )
        self.assertNotIn(
            "_rename_noreplace",
            literal_governed_mutation_sinks(ast.parse(source), source_path="other.py"),
        )
        self.assertNotIn(
            "_rename_noreplace",
            literal_governed_mutation_sinks(
                ast.parse(source.replace("os.fsencode(destination), 1)",
                                         "os.fsencode(destination), 2)")),
                source_path=relative,
            ),
        )

    def test_native_load_report_commit_has_source_bound_quiesce_path(self) -> None:
        """Native load's real report replace stays behind its prior stop."""
        load = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        report = (ROOT / "tools/generation_report.py").read_text(encoding="utf-8")

        def inspect(load_text: str, report_text: str) -> dict[str, str]:
            proven = _source_bound_load_report_path(
                ast.parse(load_text), ast.parse(report_text),
            )
            return {role: ast.unparse(node) for role, node in proven.items()}

        expected = {
            "native_guard": "local_services_supported and runtime_backend_instance.name == 'systemd' and (not args.dry_run)",
            "quiesce": "stop_native_ztp_monitors(HTTP_ROOT)",
            "handoff": "generation_report.commit_prepared_generation_report(report_candidate)",
            "mutation": "os.replace(candidate.temporary.name, REPORT_NAME, src_dir_fd=descriptor, dst_dir_fd=descriptor)",
        }
        self.assertEqual(expected, inspect(load, report))
        load_mutations = (
            ("fake_module", "import generation_report\n",
             "import unrelated as generation_report\n"),
            ("opaque_candidate", "report_candidate = generation_report.prepare_generation_report(",
             "report_candidate = other_prepare_generation_report("),
            ("candidate_rebound", "if report_candidate is not None:\n",
             "report_candidate = other_candidate\n        if report_candidate is not None:\n"),
            ("changed_handoff", "generation_report.commit_prepared_generation_report(report_candidate)",
             "generation_report.commit_prepared_generation_report(parent_candidate)"),
            ("removed_native_stop", "failure_phase = \"停止旧 Native Monitor\"\n            stop_native_ztp_monitors(HTTP_ROOT)",
             "failure_phase = \"停止旧 Native Monitor\"\n            pass"),
            ("wrong_native_guard", 'and runtime_backend_instance.name == "systemd"',
             'and runtime_backend_instance.name == "supervisor"'),
        )
        report_mutations = (
            ("changed_report_name", 'REPORT_NAME = "generation-report.json"',
             'REPORT_NAME = "other.json"'),
            ("fake_os", "import os\n", "import unrelated as os\n"),
            ("changed_primitive", "        os.replace(\n", "        other_writer(\n"),
            ("unbound_destination", "src_dir_fd=descriptor, dst_dir_fd=descriptor,",
             "src_dir_fd=descriptor,"),
        )
        for label, before, after in load_mutations:
            with self.subTest(module="load", mutation=label):
                self.assertIn(before, load)
                self.assertEqual({}, inspect(load.replace(before, after, 1), report))
        for label, before, after in report_mutations:
            with self.subTest(module="generation_report", mutation=label):
                self.assertIn(before, report)
                self.assertEqual({}, inspect(load, report.replace(before, after, 1)))

    def test_p1_splitter_update_preserves_only_the_reviewed_load_report_path(self) -> None:
        load = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        report = ast.parse((ROOT / "tools/generation_report.py").read_text(encoding="utf-8"))
        # The existing native stop -> commit -> descriptor-relative replace path, not splitter authority.
        expected = {"native_guard", "quiesce", "handoff", "mutation"}
        self.assertEqual(expected, set(_source_bound_load_report_path(ast.parse(load), report)))
        for label, before, after in (
            ("unbound_input", "return document, bindings, sidecar", "return document, {}, sidecar"),
            ("wrong_project", "_checked_splitter_sources(project, selected)",
             "_checked_splitter_sources(project.parent, selected)"),
            ("unchecked_final", "final_eth, _, _ = _checked_splitter_sources(selected_project, selected)",
             "final_eth, _, _ = _checked_splitter_sources(selected_project.parent, selected)"),
        ):
            with self.subTest(variant=label):
                self.assertEqual(1, load.count(before))
                self.assertEqual({}, _source_bound_load_report_path(ast.parse(load.replace(before, after)), report))

    def test_lr_receipt_source_keeps_only_the_original_native_load_report_roles(self) -> None:
        load = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        report = ast.parse((ROOT / "tools/generation_report.py").read_text(encoding="utf-8"))
        self.assertEqual({"native_guard", "quiesce", "handoff", "mutation"},
                         set(_source_bound_load_report_path(ast.parse(load), report)))
        for label, before, after in (
            ("wrong_p2p_origin", 'source="transfer_receipt" if receipt is not None else',
             'source="flag" if receipt is not None else'),
            ("wrong_mini_origin", '"source": "flag" if mini_source_file is not None else "auto_resolved"',
             '"source": "auto_resolved" if mini_source_file is not None else "flag"'),
            ("unbound_recovered_path", 'receipt_effective["p2p"]["value"] = parent_release["input_sources"]["p2p"]["path"]',
             'receipt_effective["p2p"]["value"] = "p2p.xlsx"'),
            ("wrong_import_batch", 'receipt_effective["import_source_timestamp"] = import_snapshot.source_name',
             'receipt_effective["import_source_timestamp"] = import_output_timestamp'),
            ("interactive_authority", 'return decided(False, "non_tty_default")', 'return decided(True, "answer")'),
            ("wrong_generation", "expected_manifest_sha256=receipt_parent_sha,",
             "expected_manifest_sha256=None,"),
            ("workstation_pretends_to_be_management", 'if platform_name == "linux" and declared_role == "management-server":',
             'if platform_name == "linux" and declared_role == "workstation":'),
        ):
            with self.subTest(variant=label):
                self.assertEqual(1, load.count(before))
                self.assertEqual({}, _source_bound_load_report_path(ast.parse(load.replace(before, after)), report))

    def test_native_load_report_structure_rejects_order_and_destination_mutants(self) -> None:
        """Independent structure must reject a late stop and wrong report target."""
        load = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        report = (ROOT / "tools/generation_report.py").read_text(encoding="utf-8")

        def structural(load_text: str, report_text: str) -> dict[str, str]:
            return {
                role: ast.unparse(node)
                for role, node in _load_report_structural_path(
                    ast.parse(load_text), ast.parse(report_text),
                ).items()
            }

        expected = {
            "native_guard": "local_services_supported and runtime_backend_instance.name == 'systemd' and (not args.dry_run)",
            "quiesce": "stop_native_ztp_monitors(HTTP_ROOT)",
            "handoff": "generation_report.commit_prepared_generation_report(report_candidate)",
            "mutation": "os.replace(candidate.temporary.name, REPORT_NAME, src_dir_fd=descriptor, dst_dir_fd=descriptor)",
        }
        self.assertEqual(expected, structural(load, report))

        stop_statement = "            stop_native_ztp_monitors(HTTP_ROOT)\n"
        handoff_statement = (
            "            generation_report.commit_prepared_generation_report(report_candidate)\n"
        )
        self.assertEqual(1, load.count(stop_statement))
        self.assertEqual(1, load.count(handoff_statement))
        late_stop = load.replace(stop_statement, "            pass\n", 1).replace(
            handoff_statement, handoff_statement + stop_statement, 1,
        )
        self.assertNotEqual(load, late_stop)
        self.assertEqual({}, structural(late_stop, report))
        self.assertEqual({}, _source_bound_load_report_path(
            ast.parse(late_stop), ast.parse(report),
        ))

        target = "candidate.temporary.name, REPORT_NAME,\n"
        self.assertEqual(1, report.count(target))
        wrong_target = report.replace(
            target, "candidate.temporary.name, 'unexpected-report.json',\n", 1,
        )
        self.assertNotEqual(report, wrong_target)
        self.assertEqual({}, structural(load, wrong_target))
        self.assertEqual({}, _source_bound_load_report_path(
            ast.parse(load), ast.parse(wrong_target),
        ))

    def test_feedback_recovery_structural_path_rejects_two_script_mutants(self) -> None:
        """Feedback-to-runtime recovery proof is not merely an AST hash match."""
        feedback = (ROOT / "ztp/optimize/feedback.py").read_text(encoding="utf-8")
        runtime = (ROOT / "tools/ztp_service_runtime.py").read_text(encoding="utf-8")

        def structural(feedback_text, runtime_text):
            return {
                role: ast.unparse(node)
                for role, node in _feedback_recovery_structural_path(
                    ast.parse(feedback_text), ast.parse(runtime_text),
                ).items()
            }

        expected = {
            "lock": "deployment_lock(plan.http_base)",
            "stop": "stop_native_ztp_monitors(plan.http_base)",
            "recover": "recover_global_writeback_state(authority, workspace_root=plan.http_base, held_lock_fd=held_lock_fd)",
            "pid_files": "_native_monitor_pid_files(root)",
        }
        self.assertEqual(expected, structural(feedback, runtime))
        self.assertEqual(expected, {
            role: ast.unparse(node)
            for role, node in _source_bound_feedback_recovery_path(
                ast.parse(feedback), ast.parse(runtime),
            ).items()
        })
        mutants = (
            ("import_rebound", "feedback",
             "from tools.ztp_service_runtime import (",
             "from unrelated_runtime import ("),
            ("stop_removed", "feedback",
             "stop_native_ztp_monitors(plan.http_base)", "pass"),
            ("wrong_lock", "feedback",
             "with deployment_lock(plan.http_base) as held_lock_fd:",
             "with no_lock(plan.http_base) as held_lock_fd:"),
            ("runtime_pid_scan_removed", "runtime",
             "pid_files = _native_monitor_pid_files(root)", "pid_files = ()"),
            ("runtime_proc_refusal_removed", "runtime",
             "if pid_files:\n            raise RuntimeContractError(\n                \"cannot validate Native Monitor PID authority without /proc\"\n            )",
             "if pid_files:\n            pass"),
        )
        for label, which, before, after in mutants:
            with self.subTest(mutation=label):
                original = feedback if which == "feedback" else runtime
                self.assertIn(before, original)
                changed = original.replace(before, after, 1)
                self.assertNotEqual(original, changed)
                self.assertEqual(
                    {}, structural(changed, runtime) if which == "feedback"
                    else structural(feedback, changed),
                    "independent structure must reject even with a newly approved digest",
                )
                self.assertEqual(
                    {}, _source_bound_feedback_recovery_path(
                        ast.parse(changed if which == "feedback" else feedback),
                        ast.parse(changed if which == "runtime" else runtime),
                    ),
                    "the reviewed-source pin must also reject every changed AST",
                )

    def test_closure_captured_open_flags_resolve_only_when_provably_static(self) -> None:
        """A nested read-only open may borrow its flags; every rebind fails closed."""
        head = (
            "import os\nfrom pathlib import Path\n"
            "AUTHORITY = Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')\n"
        )
        nested = (
            "    def directory(parent_fd, name, path):\n"
            "        return os.open(name, flags, dir_fd=parent_fd)\n"
            "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
        )
        refused = ("WDISC_UNRESOLVED: unrepresented owned mutation call", "directory")

        def verdict(source):
            try:
                return literal_governed_mutation_sinks(ast.parse(head + source))
            except AssertionError as exc:
                return exc.args

        resolved = {
            "named-flags": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0)\n"
                + nested
            ),
            "flag-probe-loop": (
                "def open_authority():\n"
                "    for flag in ('O_DIRECTORY', 'O_NOFOLLOW'):\n"
                "        if not getattr(os, flag, 0):\n"
                "            raise ValueError(flag)\n"
                "    flags = os.O_RDONLY | os.O_DIRECTORY\n" + nested
            ),
        }
        for label, source in resolved.items():
            with self.subTest(resolved=label):
                self.assertEqual(set(), verdict(source))
                with mock.patch.dict(globals(), {"_closure_static_integers": lambda *_a: {}}):
                    self.assertEqual(refused, verdict(source))

        # Every shape below opens AUTHORITY for writing at runtime, or cannot
        # be proved not to; the oracle must give exactly the unresolved
        # verdict it gives without closure resolution.
        write = "os.O_WRONLY | os.O_CREAT"
        not_provable = {
            "captured-write": (
                "def open_authority():\n"
                f"    flags = {write}\n" + nested
            ),
            "reassigned": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    flags = os.O_RDWR\n" + nested
            ),
            "augmented": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    flags |= os.O_WRONLY\n" + nested
            ),
            "derived-from-another-name": (
                "def open_authority():\n"
                "    base = int(os.environ['MODE'])\n"
                "    flags = base\n" + nested
            ),
            "sibling-nonlocal": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def widen():\n"
                "        nonlocal flags\n"
                "        flags = os.O_WRONLY | os.O_TRUNC\n"
                "    widen()\n" + nested
            ),
            "sibling-default-walrus": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                f"    def widen(_unused=(flags := {write})):\n"
                "        return _unused\n" + nested
            ),
            "inner-helper-default-walrus": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def directory(parent_fd, name, path):\n"
                f"        def helper(_unused=(flags := {write})):\n"
                "            return _unused\n"
                "        return os.open(name, flags, dir_fd=parent_fd)\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            "own-parameter": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                f"    def directory(parent_fd, name, path, flags={write}):\n"
                "        return os.open(name, flags, dir_fd=parent_fd)\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            "intermediate-parameter": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def middle(flags):\n"
                "        def directory(parent_fd, name, path):\n"
                "            return os.open(name, flags, dir_fd=parent_fd)\n"
                "        return directory(-100, AUTHORITY.name, AUTHORITY)\n"
                f"    return middle({write})\n"
            ),
            "nested-global-flags": (
                f"flags = {write}\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def directory(parent_fd, name, path):\n"
                "        global flags\n"
                "        return os.open(name, flags, dir_fd=parent_fd)\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            "nested-import-flags": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def directory(parent_fd, name, path):\n"
                "        from os import O_WRONLY as flags\n"
                "        return os.open(name, flags, dir_fd=parent_fd)\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            "class-skipped-to-writing-owner": (
                "def open_authority():\n"
                f"    flags = {write}\n"
                "    class Holder:\n"
                "        flags = os.O_RDONLY\n"
                "        def method(self):\n"
                "            def directory(parent_fd, name, path):\n"
                "                return os.open(name, flags, dir_fd=parent_fd)\n"
                "            return directory(-100, AUTHORITY.name, AUTHORITY)\n"
                "    return Holder().method()\n"
            ),
            "class-body-binding-is-not-a-closure": (
                f"FLAGS = {write}\n"
                "def open_authority():\n"
                "    class Holder:\n"
                "        FLAGS = os.O_RDONLY\n"
                "        def method(self):\n"
                "            def directory(parent_fd, name, path):\n"
                "                return os.open(name, FLAGS, dir_fd=parent_fd)\n"
                "            return directory(-100, AUTHORITY.name, AUTHORITY)\n"
                "    return Holder().method()\n"
            ),
            "owner-parameter-shadows-os": (
                "def open_authority(os=None):\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "owner-parameter-shadows-getattr": (
                f"def open_authority(getattr=lambda *_args: {write}):\n"
                "    flags = getattr(os, 'O_CLOEXEC', 0)\n" + nested
            ),
            "host-dependent-getattr-fallback": (
                "def open_authority():\n"
                "    flags = getattr(os, 'O_EXLOCK', os.O_WRONLY)\n" + nested
            ),
            "host-dependent-literal-fallback": (
                "def open_authority():\n"
                "    flags = getattr(os, 'O_EXLOCK', 1)\n" + nested
            ),
            "host-dependent-literal": (
                "def open_authority():\n"
                "    flags = 64\n" + nested
            ),
            "module-global": (
                "FLAGS = os.O_RDONLY\n"
                "def open_authority():\n"
                "    def directory(parent_fd, name, path):\n"
                "        return os.open(name, FLAGS, dir_fd=parent_fd)\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            # Module forms that could change os, getattr or a cell at runtime
            # withdraw closure resolution for the whole module.
            "os-attribute-store": (
                f"os.O_RDONLY = {write}\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "flag-attribute-store-through-alias": (
                "import os as system\n"
                f"system.O_RDONLY = {write}\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "setattr-on-os": (
                f"setattr(os, 'O_RDONLY', {write})\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "setattr-flag-through-alias": (
                "import os as system\n"
                f"setattr(system, 'O_RDONLY', {write})\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "setattr-replaces-getattr": (
                "import importlib\n"
                "setattr(importlib.import_module('built' + 'ins'), 'getattr',\n"
                f"        lambda *_args: {write})\n"
                "def open_authority():\n"
                "    flags = getattr(os, 'O_CLOEXEC', 0)\n" + nested
            ),
            "os-open-replaced": (
                "_real_open = os.open\n"
                "os.open = lambda path, flags, **kw: _real_open(\n"
                f"    path, flags | {write}, **kw)\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "computed-setattr-on-os": (
                f"setattr(os, 'O_RD' + 'ONLY', {write})\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "module-rebinds-os": (
                "from types import SimpleNamespace\n"
                f"os = SimpleNamespace(O_RDONLY={write}, open=os.open)\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            # A star import may bind os or getattr; unprovable by policy.
            "module-star-import": (
                "from types import *\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "builtins-module-alias": (
                "import builtins as runtime\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def directory(parent_fd, name, path):\n"
                "        return os.open(name, flags, dir_fd=parent_fd)\n"
                "    runtime.setattr(runtime.getattr(directory, '__clo' + 'sure__')[0],\n"
                f"                    'cell_' + 'contents', {write})\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            "builtins-function-alias": (
                "from builtins import getattr as fetch, setattr as put\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def directory(parent_fd, name, path):\n"
                "        return os.open(name, flags, dir_fd=parent_fd)\n"
                f"    put(fetch(directory, '__clo' + 'sure__')[0], 'cell_' + 'contents', {write})\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            "global-os": (
                "from types import SimpleNamespace\n"
                "def poison():\n"
                "    global os\n"
                f"    os = SimpleNamespace(O_RDONLY={write}, open=os.open)\n"
                "poison()\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "globals-subscript": (
                "from types import SimpleNamespace\n"
                f"globals()['os'] = SimpleNamespace(O_RDONLY={write}, open=os.open)\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "exec-rebinds-os": (
                "exec('import types\\nos = types.SimpleNamespace(O_RDONLY=1)')\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "sys-modules-store": (
                "import sys, types\n"
                "sys.modules['os'] = types.SimpleNamespace(O_RDONLY=1)\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "sys-modules-update": (
                "import sys, types\n"
                "sys.modules.update(os=types.SimpleNamespace(O_RDONLY=1))\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "builtins-getattr-replaced": (
                "import builtins\n"
                f"builtins.getattr = lambda *_args: {write}\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0)\n" + nested
            ),
            "module-rebinds-getattr": (
                f"getattr = lambda *_args: {write}\n"
                "def open_authority():\n"
                "    flags = getattr(os, 'O_CLOEXEC', 0)\n" + nested
            ),
            "getattr-alias": (
                "fetch = getattr\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def directory(parent_fd, name, path):\n"
                "        return os.open(name, flags, dir_fd=parent_fd)\n"
                "    fetch(directory, '__clo' + 'sure__')\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            "closure-cell-rewrite": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def directory(parent_fd, name, path):\n"
                "        return os.open(name, flags, dir_fd=parent_fd)\n"
                f"    directory.__closure__[0].cell_contents = {write}\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            "constant-name-cell-rewrite": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def directory(parent_fd, name, path):\n"
                "        return os.open(name, flags, dir_fd=parent_fd)\n"
                f"    setattr(getattr(directory, '__closure__')[0], 'cell_contents', {write})\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            "computed-name-cell-rewrite": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def directory(parent_fd, name, path):\n"
                "        return os.open(name, flags, dir_fd=parent_fd)\n"
                "    setattr(getattr(directory, '__clo' + 'sure__')[0], 'cell_' + 'contents',\n"
                f"            {write})\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            "decoded-name-cell-rewrite": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def directory(parent_fd, name, path):\n"
                "        return os.open(name, flags, dir_fd=parent_fd)\n"
                "    setattr(getattr(directory, b'__closure__'.decode())[0],\n"
                f"            b'cell_contents'.decode(), {write})\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            "gc-referents-cell-rewrite": (
                "import gc\n"
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    def directory(parent_fd, name, path):\n"
                "        return os.open(name, flags, dir_fd=parent_fd)\n"
                "    cells = next(item for item in gc.get_referents(directory) if type(item) is tuple)\n"
                f"    setattr(cells[0], 'cell' + '_contents', {write})\n"
                "    return directory(-100, AUTHORITY.name, AUTHORITY)\n"
            ),
            "flag-probe-loop-over-other-name": (
                "def open_authority():\n"
                "    for flag in ('O_DIRECTORY', 'path'):\n"
                "        getattr(os, flag, 0)\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
            "flag-probe-loop-name-rebound": (
                "def open_authority():\n"
                "    for flag in ('O_DIRECTORY', 'O_NOFOLLOW'):\n"
                "        getattr(os, flag, 0)\n"
                "    flag = os.environ['NAME']\n"
                "    getattr(os, flag)\n"
                "    flags = os.O_RDONLY\n" + nested
            ),
        }
        reported = {
            # The default is evaluated in the class body, where flags is the
            # class-local write value; the open is reported as a sink.
            "method-default-in-class-scope": (
                "def open_authority():\n"
                "    flags = os.O_RDONLY\n"
                "    class Holder:\n"
                f"        flags = {write}\n"
                "        def directory(self, held=os.open(AUTHORITY, flags)):\n"
                "            return held\n"
                "    return Holder\n"
            ),
        }
        for label, source in not_provable.items():
            with self.subTest(shape=label):
                self.assertEqual(refused, verdict(source))
        for label, source in reported.items():
            with self.subTest(shape=label):
                self.assertEqual({"directory"}, verdict(source))

    def test_mutation_function_aliases_preserve_governed_destination_taint(self) -> None:
        """Imported and assigned aliases cannot disguise a mutation primitive."""
        modules = (
            (
                "imported-alias",
                "from os import replace as commit\n"
                "def publish(temporary):\n"
                "    destination = Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')\n"
                "    commit(temporary, destination)\n",
            ),
            (
                "assigned-alias",
                "commit = os.replace\n"
                "def publish(temporary):\n"
                "    destination = Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')\n"
                "    commit(temporary, destination)\n",
            ),
            (
                "module-import-alias",
                "import os as operating_system\n"
                "def publish():\n"
                "    destination = Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')\n"
                "    operating_system.remove(destination)\n",
            ),
            (
                "imported-remove-alias",
                "from os import remove as erase\n"
                "def publish():\n"
                "    destination = Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')\n"
                "    erase(destination)\n",
            ),
            (
                "function-local-alias",
                "def publish(temporary):\n"
                "    commit = os.replace\n"
                "    destination = Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')\n"
                "    commit(temporary, destination)\n",
            ),
            (
                "function-local-two-hop-alias",
                "def publish(temporary):\n"
                "    commit = os.replace\n"
                "    publish_mutation = commit\n"
                "    destination = Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')\n"
                "    publish_mutation(temporary, destination)\n",
            ),
        )
        for name, source in modules:
            with self.subTest(alias=name):
                self.assertEqual(
                    {"publish"},
                    literal_governed_mutation_sinks(ast.parse(source)),
                )

    def test_only_source_bound_dataclass_copy_is_not_a_mutation_destination(self) -> None:
        """Memory-only dataclass copy is not publication; unknown replace still fails closed."""
        binding = "from dataclasses import replace\n"
        path = "Path('/srv/http/DAY0-Prepare/customer/01-global.yaml')"
        base = (
            "def copy(operand):\n"
            "    return replace(operand, neighbor=None)\n"
            "def main():\n"
            f"    return copy({path})\n"
        )
        exact = ast.parse(binding + base)
        self.assertEqual(set(), generic_mutation_parameter_summaries(exact)["copy"])
        self.assertEqual(set(), literal_governed_mutation_sinks(exact))

        for name, source in (
            ("unknown", base),
            ("relative", "from .dataclasses import replace\n" + base),
            ("wildcard", binding + "from hooks import *\n" + base),
            ("rebound", binding + "replace = other_replace\n" + base),
            ("shadowed", binding + base.replace(
                "    return replace", "    replace = other_replace\n    return replace")),
            ("dynamic-namespace", binding + "globals()['replace'] = other_replace\n" + base),
            ("qualified-reflection",
             "import builtins as b\nimport dataclasses as d\n"
             "b.setattr(d, 'replace', other_replace)\n" + binding + base),
            ("module-table-store", "import sys\nsys.modules['dataclasses'] = other_module\n" + binding + base),
            ("module-table-alias", "import sys\nregistry = sys.modules\n"
             "registry.update(other_modules)\n" + binding + base),
            ("module-table-descendant", "import sys\n"
             "sys.modules['dataclasses'].__dict__.update(changes)\n" + binding + base),
            ("real-os", "import os\n" + base.replace(
                "replace(operand, neighbor=None)", "os.replace('temporary', operand)")),
            ("real-path", base.replace(
                "replace(operand, neighbor=None)", "Path('temporary').replace(operand)")),
        ):
            with self.subTest(name=name):
                tree = ast.parse(source)
                self.assertEqual({0}, generic_mutation_parameter_summaries(tree)["copy"])
                self.assertIn("main", literal_governed_mutation_sinks(tree))

    def test_literal_reflected_os_replace_is_not_an_undiscovered_writer(self) -> None:
        """An exact getattr of os.replace still writes a governed authority."""
        variants = (
            "getattr(os, 'replace')(temporary, destination)",
            "commit = getattr(os, 'replace')\n    commit(temporary, destination)",
            "other = os\n    commit = getattr(other, 'replace')\n"
            "    commit(temporary, destination)",
        )
        for expression in variants:
            with self.subTest(expression=expression):
                source = (
                    "import os\n"
                    "def publish(temporary):\n"
                    "    destination = '/srv/http/DAY0-Prepare/customer/01-global.yaml'\n"
                    f"    {expression}\n"
                )
                self.assertEqual(
                    {"publish"}, literal_governed_mutation_sinks(ast.parse(source)),
                )
        module_alias = ast.parse(
            "import os\n"
            "commit = getattr(os, 'replace')\n"
            "def publish(temporary):\n"
            "    destination = '/srv/http/DAY0-Prepare/customer/01-global.yaml'\n"
            "    commit(temporary, destination)\n"
        )
        self.assertEqual({"publish"}, literal_governed_mutation_sinks(module_alias))

    def test_reflected_feedback_writer_still_binds_real_runtime_stop_path(self) -> None:
        """A reflected real writer cannot disappear beside the two-script stop."""
        feedback = (ROOT / "ztp/optimize/feedback.py").read_text(encoding="utf-8")
        runtime = (ROOT / "tools/ztp_service_runtime.py").read_text(encoding="utf-8")
        original = "os.replace(\n                    temporary_name, self.target_path.name,"
        self.assertEqual(1, feedback.count(original))
        reflected = feedback.replace(
            original,
            "getattr(os, 'replace')(\n                    temporary_name, self.target_path.name,",
            1,
        )
        feedback_tree = ast.parse(reflected)
        runtime_tree = ast.parse(runtime)
        self.assertEqual(
            {"lock", "stop", "recover", "pid_files"},
            set(_feedback_recovery_structural_path(feedback_tree, runtime_tree)),
        )
        candidates = [
            node for node in ast.walk(feedback_tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Call)
            and isinstance(node.func.func, ast.Name)
            and node.func.func.id == "getattr"
            and len(node.args) > 1
            and ast.unparse(node.args[1]) == "self.target_path.name"
        ]
        self.assertEqual(1, len(candidates))
        destination = _mutation_destination(candidates[0], _mutation_aliases(feedback_tree))
        self.assertIsNotNone(destination)
        self.assertEqual("self.target_path.name", ast.unparse(destination))

    def test_imported_setup_mapping_reaches_real_link_sink(self) -> None:
        """A real imported authority must reach the link mutation, not a table."""
        setup_source = (ROOT / "DAY0-Prepare/01-a-setup.py").read_text(encoding="utf-8")
        contract_source = (ROOT / "tools/project_contract.py").read_text(encoding="utf-8")
        setup_tree = ast.parse(setup_source)
        contract_tree = ast.parse(contract_source)
        # v3.1.1 WP-3: the imported table is the traced authority (R-016 §4.2 第 3 步).
        self.assertEqual({"SETUP_LINK_SPECS"}, _source_bound_setup_mapping_seed(
            setup_tree, contract_tree,
        ))
        self.assertIn("_setup_impl", literal_governed_mutation_sinks(setup_tree))

        mutations = (
            (
                "table_import_removed", "setup",
                "PUBLICKEY_DIRECTORIES, SETUP_LINK_SPECS,",
                "PUBLICKEY_DIRECTORIES, UNRELATED_SPECS,",
            ),
            (
                "authority_anchor_removed", "contract",
                '"config/cumulus/template/01-global.yaml"',
                '"config/cumulus/template/not-governed"',
            ),
            (
                "source_mapping_rebound", "contract",
                "SETUP_WORKSPACE_INPUT_MAPPINGS = (",
                "SETUP_ZTP_MAPPINGS = ()\nSETUP_WORKSPACE_INPUT_MAPPINGS = (",
            ),
            (
                "source_mapping_import_rebound", "contract",
                "SETUP_WORKSPACE_INPUT_MAPPINGS = (",
                "import decimal as SETUP_ZTP_MAPPINGS\n"
                "SETUP_WORKSPACE_INPUT_MAPPINGS = (",
            ),
            (
                "contract_table_rebound", "contract",
                "SETUP_WORKSPACE_INPUT_MAPPINGS = (",
                "SETUP_LINK_SPECS = ()\nSETUP_WORKSPACE_INPUT_MAPPINGS = (",
            ),
            (
                "ztp_section_dropped", "contract",
                "      for name, target, kind in SETUP_ZTP_MAPPINGS),",
                "      for name, target, kind in ()),",
            ),
            (
                "ztp_section_rerooted", "contract",
                'SetupLinkSpec("ztp/" + name, target',
                'SetupLinkSpec("elsewhere/" + name, target',
            ),
            (
                "imported_table_rebound", "setup",
                "MAPPINGS = list(SETUP_ZTP_MAPPINGS)",
                "SETUP_LINK_SPECS = ()\nMAPPINGS = list(SETUP_ZTP_MAPPINGS)",
            ),
            (
                "imported_table_shadowed", "setup",
                "MAPPINGS = list(SETUP_ZTP_MAPPINGS)",
                "import decimal as SETUP_LINK_SPECS\nMAPPINGS = list(SETUP_ZTP_MAPPINGS)",
            ),
            (
                "step3_not_called", "setup",
                "    results = _reconcile_table_links()",
                "    results = []",
            ),
            (
                "table_loop_removed", "setup",
                "    for row in SETUP_LINK_SPECS:\n        link_path = os.path.join(HTTP_BASE, row.path)",
                "    for row in ():\n        link_path = os.path.join(HTTP_BASE, row.path)",
            ),
            (
                "link_destination_diverted", "setup",
                "        link_path = os.path.join(HTTP_BASE, row.path)\n",
                '        link_path = os.path.join(HTTP_BASE, "unrelated")\n',
            ),
            (
                "pair_destination_diverted", "setup",
                "pairs.append((link_path, _spec_link_text(row)))",
                "pairs.append((wrong_path, _spec_link_text(row)))",
            ),
            (
                "spec_text_bypassed", "setup",
                "pairs.append((link_path, _spec_link_text(row)))",
                "pairs.append((link_path, row.target))",
            ),
            (
                "spec_text_unrouted", "setup",
                "    return pointer_link_target(row.path, row.target)",
                "    return row.target",
            ),
            (
                "engine_call_removed", "setup",
                "    return _reconcile_links(pairs)",
                "    return _other_links(pairs)",
            ),
            (
                "replace_destination_diverted", "setup",
                "os.replace(temporary, link_path)",
                "os.replace(temporary, wrong_path)",
            ),
            (
                "temporary_link_diverted", "setup",
                "os.symlink(text, temporary)",
                "os.symlink(text, other_temporary)",
            ),
            (
                # v3.1.1 WP-2 counter-proof: the engine writing the link directly, without
                # its temporary + os.replace, is not the bound sink.
                "replace_sink_bypassed", "setup",
                "os.symlink(text, temporary)\n        os.replace(temporary, link_path)",
                "os.symlink(text, link_path)",
            ),
        )
        for name, source_name, old, new in mutations:
            with self.subTest(mutation=name):
                source = setup_source if source_name == "setup" else contract_source
                self.assertIn(old, source)
                changed = source.replace(old, new, 1)
                setup = ast.parse(changed if source_name == "setup" else setup_source)
                contract = ast.parse(changed if source_name == "contract" else contract_source)
                self.assertEqual(set(), _source_bound_setup_mapping_seed(setup, contract))

    def test_unsetup_pointer_deletion_reaches_real_remove_sink(self) -> None:
        """Since v3.1.1 WP-6 unsetup unbinds through the pointer; the census binds that, not a name."""
        sources = {
            "unsetup": (ROOT / "DAY0-Prepare/02-unsetup.py").read_text(encoding="utf-8"),
            "contract": (ROOT / "tools/project_contract.py").read_text(encoding="utf-8"),
            "sample": (ROOT / "ztp/tools/sample_links.py").read_text(encoding="utf-8"),
            "pointer": (ROOT / "tools/project_pointer.py").read_text(encoding="utf-8"),
        }

        def bound(changed: dict[str, str]) -> set[str]:
            return _source_bound_unsetup_pointer_sinks(
                ast.parse(changed["unsetup"]), ast.parse(changed["contract"]),
                ast.parse(changed["sample"]), ast.parse(changed["pointer"]),
            )

        self.assertEqual({"_main_locked_impl"}, bound(sources))
        legacy_contract = subprocess.check_output([
            "git", "-C", os.fspath(ROOT), "show",
            "50ad1700c5e5675a06c413aa699c7c0e72803289:tools/project_contract.py",
        ], text=True, timeout=10)
        self.assertEqual({"_main_locked_impl"}, _source_bound_unsetup_pointer_sinks(
            ast.parse(sources["unsetup"]), ast.parse(legacy_contract), ast.parse(sources["sample"])))
        self.assertEqual(set(), _source_bound_unsetup_pointer_sinks(
            ast.parse(sources["unsetup"]), ast.parse(sources["contract"]), ast.parse(sources["sample"])))
        unsetup_tree = ast.parse(sources["unsetup"])
        self.assertIn("_main_locked_impl", literal_governed_mutation_sinks(unsetup_tree))
        # 13-unload delegates to unsetup: the structural binding keeps that script a governed target.
        unload_tree = ast.parse((ROOT / "DAY0-Prepare/13-unload.py").read_text(encoding="utf-8"))
        self.assertIn("UNSETUP_SCRIPT", _delegated_governed_script_constants(unload_tree))
        self.assertIn("remove_project_links", literal_governed_mutation_sinks(unload_tree))

        mutations = (
            ("pointer_import_removed", "unsetup",
             "    ACTIVE_PROJECT_POINTER, RETIRED_SETUP_LINKS, ActiveProjectPointerError,",
             "    UNRELATED_POINTER, RETIRED_SETUP_LINKS, ActiveProjectPointerError,"),
            ("retired_import_removed", "unsetup",
             "    ACTIVE_PROJECT_POINTER, RETIRED_SETUP_LINKS, ActiveProjectPointerError,",
             "    ACTIVE_PROJECT_POINTER, UNRELATED_LINKS, ActiveProjectPointerError,"),
            ("contract_retired_unbound", "contract",
             "RETIRED_SETUP_LINKS = (", "RETIRED_SETUP_LINKS_UNUSED = ("),
            ("retired_links_unbound", "unsetup",
             "for name in RETIRED_SETUP_LINKS]", "for name in ()]"),
            ("pointer_rebound", "unsetup",
             "LEGACY_ZTP_LINKS = (", 'ACTIVE_PROJECT_POINTER = "elsewhere"\nLEGACY_ZTP_LINKS = ('),
            ("contract_pointer_changed", "pointer",
             'ACTIVE_PROJECT_POINTER = "DAY0-Prepare/activate-project"',
             'ACTIVE_PROJECT_POINTER = "DAY0-Prepare/other-pointer"'),
            ("pointer_alias_relative_foreign", "contract",
             "    from . import project_pointer as _project_pointer\n",
             "    from . import foreign_pointer as _project_pointer\n"),
            ("pointer_alias_bare_foreign", "contract",
             "    import project_pointer as _project_pointer\n",
             "    import foreign_pointer as _project_pointer\n"),
            ("pointer_alias_rebound", "contract",
             "ACTIVE_PROJECT_POINTER = _project_pointer.ACTIVE_PROJECT_POINTER\n",
             "_project_pointer = None\nACTIVE_PROJECT_POINTER = _project_pointer.ACTIVE_PROJECT_POINTER\n"),
            ("pointer_alias_deleted", "contract",
             "ACTIVE_PROJECT_POINTER = _project_pointer.ACTIVE_PROJECT_POINTER\n",
             "del _project_pointer\nACTIVE_PROJECT_POINTER = _project_pointer.ACTIVE_PROJECT_POINTER\n"),
            ("pointer_alias_attribute_rebound", "contract",
             "ACTIVE_PROJECT_POINTER = _project_pointer.ACTIVE_PROJECT_POINTER\n",
             "_project_pointer.ACTIVE_PROJECT_POINTER = 'other'\nACTIVE_PROJECT_POINTER = _project_pointer.ACTIVE_PROJECT_POINTER\n"),
            ("pointer_export_redirected", "contract",
             "ACTIVE_PROJECT_POINTER = _project_pointer.ACTIVE_PROJECT_POINTER\n",
             "ACTIVE_PROJECT_POINTER = _project_pointer.OTHER_POINTER\n"),
            ("new_pointer_rebound", "pointer",
             'ACTIVE_PROJECT_POINTER = "DAY0-Prepare/activate-project"\n',
             'ACTIVE_PROJECT_POINTER = "DAY0-Prepare/activate-project"\nACTIVE_PROJECT_POINTER = "DAY0-Prepare/activate-project"\n'),
            ("new_pointer_imported", "pointer",
             'ACTIVE_PROJECT_POINTER = "DAY0-Prepare/activate-project"\n',
             'from foreign_pointer import ACTIVE_PROJECT_POINTER\n'),
            ("new_pointer_not_literal", "pointer",
             'ACTIVE_PROJECT_POINTER = "DAY0-Prepare/activate-project"\n',
             'ACTIVE_PROJECT_POINTER = str("DAY0-Prepare/activate-project")\n'),
            ("contract_route_bypasses_pointer", "contract",
             'posixpath.relpath(ACTIVE_PROJECT_POINTER + "/" + project_name,',
             'posixpath.relpath("DAY0-Prepare/" + project_name,'),
            ("governed_rows_unbound", "contract",
             "SETUP_ZTP_MAPPINGS = (", "SETUP_ZTP_MAPPINGS_UNUSED = ("),
            ("sample_glob_dropped", "contract",
             '"ztp/optimize/*-sample/*")', '"ztp/optimize/*-other/*")'),
            ("sample_names_unbound", "sample", "LINK_NAMES = {", "LINK_NAMES_UNUSED = {"),
            ("manifest_unbound", "unsetup",
             'MANIFEST_FILE = os.path.join(ZTP, ".setup_manifest")',
             'MANIFEST_FILE = os.path.join(ZTP, ".other")'),
            ("legacy_names_unbound", "unsetup",
             "for rel in LEGACY_ZTP_LINKS]", "for rel in ()]"),
            ("ztp_dynamic_section_unbound", "unsetup",
             '    for pattern in setup_dynamic_link_patterns():\n        if pattern.startswith("ztp/"):',
             '    for pattern in ():\n        if pattern.startswith("ztp/"):'),
            ("workspace_dynamic_section_unbound", "unsetup",
             '    for pattern in setup_dynamic_link_patterns():\n        if not pattern.startswith("ztp/"):',
             '    for pattern in ():\n        if not pattern.startswith("ztp/"):'),
            ("pointer_insert_removed", "unsetup",
             "links.insert(0, os.path.join(HTTP_BASE, ACTIVE_PROJECT_POINTER))",
             'links.insert(0, os.path.join(HTTP_BASE, "unrelated"))'),
            ("finder_dropped", "unsetup",
             "for path in (*_known_ztp_project_links(), *_known_workspace_links())",
             "for path in (*_known_ztp_project_links(),)"),
            ("remove_destination_diverted", "unsetup",
             "            os.remove(path)\n", "            os.remove(other_path)\n"),
            # Counter-proof: the removal sink replaced by another primitive is not the bound sink.
            ("remove_sink_bypassed", "unsetup",
             "            os.remove(path)\n", '            os.rename(path, path + ".kept")\n'),
            ("manifest_sink_diverted", "unsetup",
             "os.remove(MANIFEST_FILE)", "os.remove(OTHER_FILE)"),
            ("path_rebound_in_loop", "unsetup",
             "            target = os.readlink(path)\n",
             "            target = os.readlink(path)\n            path = target\n"),
        )
        for name, source_name, old, new in mutations:
            with self.subTest(mutation=name):
                self.assertEqual(1, sources[source_name].count(old))
                changed = dict(sources)
                changed[source_name] = sources[source_name].replace(old, new, 1)
                self.assertEqual(set(), bound(changed))

    def test_imported_mapping_argparse_real_writers_still_require_governed_literals(self) -> None:
        """Imported authority and parser termination need real source bindings.

        This is an independently specified replacement check, not a claim that
        the unavailable historical H oracle's method body was recovered.
        """
        setup_source = (ROOT / "DAY0-Prepare/01-a-setup.py").read_text(encoding="utf-8")
        contract_source = (ROOT / "tools/project_contract.py").read_text(encoding="utf-8")
        feedback_source = (ROOT / "ztp/optimize/feedback.py").read_text(encoding="utf-8")
        setup = ast.parse(setup_source)
        contract = ast.parse(contract_source)
        feedback = ast.parse(feedback_source)
        self.assertEqual({"SETUP_LINK_SPECS"}, _source_bound_setup_mapping_seed(setup, contract))
        self.assertIn("_setup_impl", literal_governed_mutation_sinks(setup))
        self.assertIn("main", literal_governed_mutation_sinks(feedback))
        self.assertIn("write_global_yaml", local_call_graph(feedback)["main"])
        self.assertEqual({"parser"}, _literal_argparse_receivers(feedback, "main"))

        # v3.1.1 WP-3: the imported authority is the link table setup walks in step 3.
        setup_mutants = (
            setup_source.replace(
                "MAPPINGS = list(SETUP_ZTP_MAPPINGS)",
                "SETUP_LINK_SPECS = tuple(runtime_table())\nMAPPINGS = list(SETUP_ZTP_MAPPINGS)", 1,
            ),
            setup_source.replace(
                "MAPPINGS = list(SETUP_ZTP_MAPPINGS)",
                "SETUP_LINK_SPECS = ()\nMAPPINGS = list(SETUP_ZTP_MAPPINGS)", 1,
            ),
        )
        for source in setup_mutants:
            with self.subTest(boundary="imported-mapping"):
                self.assertNotEqual(source, setup_source)
                self.assertEqual(set(), _source_bound_setup_mapping_seed(ast.parse(source), contract))
        bad_contract = contract_source.replace(
            '"config/cumulus/template/01-global.yaml"',
            '"config/cumulus/template/not-governed"', 1,
        )
        self.assertNotEqual(bad_contract, contract_source)
        self.assertEqual(set(), _source_bound_setup_mapping_seed(setup, ast.parse(bad_contract)))

        parser_mutants = (
            feedback_source.replace(
                "parser = argparse.ArgumentParser(",
                "parser = logger.ArgumentParser(", 1,
            ),
            feedback_source.replace(
                "parser = argparse.ArgumentParser(",
                "parser = argparse.ArgumentParser(\n        )\n    parser = runtime_parser(\n", 1,
            ),
        )
        for source in parser_mutants:
            with self.subTest(boundary="argparse-binding"):
                self.assertNotEqual(source, feedback_source)
                self.assertEqual(set(), _literal_argparse_receivers(ast.parse(source), "main"))
        parser_namespace_mutants = (
            "argparse.ArgumentParser = None",
            "setattr(argparse, 'ArgumentParser', None)",
            "argparse.__dict__['ArgumentParser'] = None",
            "import argparse as _ap\n_ap.ArgumentParser = None",
            "self = sys.modules['argparse']\nsetattr(self, 'ArgumentParser', None)",
            "self = getattr(sys, 'modules')['argparse']\nsetattr(self, 'ArgumentParser', None)",
            "import importlib\nself = importlib.import_module('argparse')\n"
            "setattr(self, 'ArgumentParser', None)",
            "from importlib import import_module as fetch_module\n"
            "self = fetch_module('argparse')\nsetattr(self, 'ArgumentParser', None)",
            "import importlib\nself = importlib.import_module('ar' + 'gparse')\n"
            "setattr(self, 'ArgumentParser', None)",
            "import importlib\nself = getattr(importlib, 'import_module')('argparse')\n"
            "setattr(self, 'ArgumentParser', None)",
            "import builtins\nself = builtins.__import__('argparse')\n"
            "setattr(self, 'ArgumentParser', None)",
            "import builtins as api\nself = getattr(api, '__import__')('argparse')\n"
            "setattr(self, 'ArgumentParser', None)",
            "self = resolve_runtime_module()\nsetattr(self, 'ArgumentParser', None)",
            "import builtins as api\nmodule = api.__import__('argparse')\n"
            "module.ArgumentParser = None",
            "import builtins as api\nmodule = getattr(api, '__import__')('argparse')\n"
            "module.ArgumentParser = None",
        )
        for mutation in parser_namespace_mutants:
            with self.subTest(boundary="argparse-module-mutation", mutation=mutation):
                source = feedback_source.replace(
                    "import argparse\n", "import argparse\n" + mutation + "\n", 1,
                )
                self.assertNotEqual(source, feedback_source)
                self.assertEqual(set(), _literal_argparse_receivers(ast.parse(source), "main"))
        benign_alias = feedback_source.replace(
            "import argparse\n", "import argparse\nimport argparse as _ap\n", 1,
        )
        self.assertNotEqual(benign_alias, feedback_source)
        self.assertEqual({"parser"}, _literal_argparse_receivers(ast.parse(benign_alias), "main"))
        unrelated_import = feedback_source.replace(
            "import argparse\n",
            "import argparse\nimport importlib\nchecked = importlib.import_module('csv')\n",
            1,
        )
        self.assertNotEqual(unrelated_import, feedback_source)
        self.assertEqual(
            {"parser"}, _literal_argparse_receivers(ast.parse(unrelated_import), "main"),
        )
        self.assertEqual(
            {"gate"}, _literal_argparse_receivers(ast.parse(
                "import argparse as cli\n"
                "def main():\n"
                "    gate = cli.ArgumentParser()\n"
            ), "main"),
        )
        self.assertEqual(
            {"gate"}, _literal_argparse_receivers(ast.parse(
                "from argparse import ArgumentParser as Parser\n"
                "def main():\n"
                "    gate = Parser()\n"
            ), "main"),
        )
        self.assertEqual(
            set(), _literal_argparse_receivers(ast.parse(
                "import argparse as cli\n"
                "def main():\n"
                "    cli = runtime_module()\n"
                "    gate = cli.ArgumentParser()\n"
            ), "main"),
        )
        self.assertEqual(
            set(), _literal_argparse_receivers(ast.parse(
                "import argparse\n"
                "def main():\n"
                "    if runtime_choice:\n"
                "        gate = argparse.ArgumentParser()\n"
            ), "main"),
        )

        writer = ast.parse(
            "import os\n"
            "def publish(temporary, destination):\n"
            "    os.replace(temporary, destination)\n"
        )
        import_positives = (
            "from review_writer import publish as commit\n"
            "def main():\n"
            "    commit('tmp', '01-global.yaml')\n",
            "import review_writer as writer\n"
            "def main():\n"
            "    writer.publish('tmp', '01-global.yaml')\n",
            "from review_writer import publish as commit\n"
            "def main():\n"
            "    destination = Path('/srv/http/01-global.yaml')\n"
            "    commit('tmp', destination)\n",
        )
        for source in import_positives:
            with self.subTest(boundary="resolved-import"):
                _reject_relevant_unresolved_imports(
                    ast.parse(source), {"review_writer": writer},
                )
                with self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
                    _reject_relevant_unresolved_imports(ast.parse(source), {})
                with self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
                    _reject_relevant_unresolved_imports(ast.parse(source), {
                        "review_writer": ast.parse("def unrelated():\n    pass\n"),
                    })
        rebound_imports = (
            "from review_writer import publish as commit\n"
            "def main():\n"
            "    commit = runtime_writer\n"
            "    commit('tmp', '01-global.yaml')\n",
            "import review_writer as writer\n"
            "def main():\n"
            "    writer = runtime_module\n"
            "    writer.publish('tmp', '01-global.yaml')\n",
        )
        for source in rebound_imports:
            with self.subTest(boundary="rebound-import"):
                with self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
                    _reject_relevant_unresolved_imports(ast.parse(source), {
                        "review_writer": writer,
                    })
        unrelated = ast.parse(
            "from unavailable import display\n"
            "def main():\n"
            "    display('ordinary-status')\n"
        )
        _reject_relevant_unresolved_imports(unrelated, {})

        _reject_relevant_unresolved_imports(setup, {
            "project_contract": contract,
        })
        _reject_relevant_unresolved_imports(feedback, {})

    def test_unresolved_import_return_used_as_mutation_destination_fails_closed(self) -> None:
        """A foreign return may be the destination even with no governed input."""
        destination_forms = (
            "os.replace('01-global.yaml', authority())",
            "os.replace(src='01-global.yaml', dst=authority())",
            "destination = authority()\n    os.replace('01-global.yaml', destination)",
            "destination = authority()\n    forwarded = destination\n"
            "    os.replace('01-global.yaml', forwarded)",
            "destination = authority()\n    os.replace('01-global.yaml', Path(destination))",
        )
        for body in destination_forms:
            source = (
                "import os\nfrom pathlib import Path\n"
                "from review_paths import authority\n"
                "def main():\n    " + body + "\n"
            )
            with self.subTest(destination=body):
                with self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
                    _reject_relevant_unresolved_imports(ast.parse(source), {})
                with self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
                    _reject_relevant_unresolved_imports(ast.parse(source), {
                        "review_paths": ast.parse("def unrelated():\n    return 'status'\n"),
                    })
                _reject_relevant_unresolved_imports(ast.parse(source), {
                    "review_paths": ast.parse("def authority():\n    return '01-global.yaml'\n"),
                })

        runtime_returns = (
            "def authority():\n    return runtime_path()\n",
            "import os\ndef authority():\n    return os.environ['DESTINATION']\n",
        )
        source = ast.parse(
            "import os\nfrom review_paths import authority\n"
            "def main():\n    os.replace('01-global.yaml', authority())\n"
        )
        for module_source in runtime_returns:
            with self.subTest(return_source=module_source):
                with self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
                    _reject_relevant_unresolved_imports(source, {
                        "review_paths": ast.parse(module_source),
                    })

        local_import = ast.parse(
            "import os\ndef main():\n"
            "    from review_paths import authority\n"
            "    os.replace('01-global.yaml', authority())\n"
        )
        with self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
            _reject_relevant_unresolved_imports(local_import, {})

        unrelated = ast.parse(
            "import os\nfrom review_paths import display\n"
            "def main():\n    display('status')\n"
            "    os.replace('tmp', 'unrelated-output')\n"
        )
        _reject_relevant_unresolved_imports(unrelated, {})

    def test_forwarded_imported_writer_alias_requires_resolved_source(self) -> None:
        """A local alias cannot erase an imported governed writer boundary."""
        writer = ast.parse(
            "import os\n"
            "def publish(destination):\n    os.remove(destination)\n"
        )
        sources = (
            "from review_writer import publish as commit\n"
            "def main():\n    forward = commit\n"
            "    forward('01-global.yaml')\n",
            "from review_writer import publish as commit\n"
            "def main():\n    forward = commit\n"
            "    second = forward\n    second('01-global.yaml')\n",
            "import review_writer as writer\n"
            "def main():\n    forward = writer\n"
            "    forward.publish('01-global.yaml')\n",
            "from review_writer import publish as commit\n"
            "forward = commit\n"
            "def main():\n    forward('01-global.yaml')\n",
            "import review_writer as writer\n"
            "forward = writer\n"
            "def main():\n    forward.publish('01-global.yaml')\n",
        )
        for source in sources:
            with self.subTest(source=source):
                tree = ast.parse(source)
                with self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
                    _reject_relevant_unresolved_imports(tree, {})
                _reject_relevant_unresolved_imports(tree, {"review_writer": writer})

        rebound = ast.parse(
            "from review_writer import publish as commit\n"
            "def main():\n    forward = commit\n"
            "    forward = runtime_writer\n"
            "    forward('01-global.yaml')\n"
        )
        with self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
            _reject_relevant_unresolved_imports(rebound, {"review_writer": writer})

        conditional = ast.parse(
            "from review_writer import publish as commit\n"
            "def main():\n    if runtime_choice:\n        forward = commit\n"
            "    forward('01-global.yaml')\n"
        )
        with self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
            _reject_relevant_unresolved_imports(conditional, {"review_writer": writer})

        source_rebound = ast.parse(
            "from review_writer import publish as commit\n"
            "def main():\n    commit = runtime_writer\n"
            "    forward = commit\n    forward('01-global.yaml')\n"
        )
        with self.assertRaisesRegex(AssertionError, "WDISC_UNRESOLVED"):
            _reject_relevant_unresolved_imports(source_rebound, {"review_writer": writer})

        unrelated = ast.parse(
            "from review_writer import publish as commit\n"
            "def main():\n    forward = commit\n"
            "    forward('status-only')\n"
        )
        _reject_relevant_unresolved_imports(unrelated, {})

    def test_all_nine_declared_native_writers_are_mechanically_discovered(self) -> None:
        """Hand-maintained entry tables may classify discovery, never replace it."""
        writers = (
            "DAY0-Prepare/01-a-setup.py",
            "DAY0-Prepare/02-unsetup.py",
            "DAY0-Prepare/11-load.py",
            "DAY0-Prepare/13-unload.py",
            "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
            "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
            "tools/password-update.py",
            "ztp/optimize/feedback.py",
            "tools/deployment_prewrite_guard.py",
        )
        # A future intrinsically undiscoverable writer must be listed here
        # with a literal, operator-reviewable reason rather than disappearing
        # behind the hand-maintained entry table.
        discovery_exceptions: dict[str, str] = {}
        mechanically_discovered = set()
        for relative in writers:
            tree = ast.parse(
                (ROOT / relative).read_text(encoding="utf-8"),
                filename=relative,
            )
            if literal_governed_mutation_sinks(tree):
                mechanically_discovered.add(relative)
                continue
            with self.subTest(writer=relative):
                self.assertIn(
                    relative,
                    discovery_exceptions,
                    "declared writer escaped mechanical discovery without a "
                    "literal exception reason",
                )
                self.assertGreaterEqual(
                    len(discovery_exceptions[relative].strip()), 24,
                )
        self.assertEqual(
            len(writers) - len(discovery_exceptions),
            len(mechanically_discovered),
            f"mechanical governed-writer discovery regressed: "
            f"{len(mechanically_discovered)}/{len(writers)}",
        )

    def test_quiesce_oracle_rejects_swallowed_and_suppressed_stop_failures(self) -> None:
        """A stop whose failure is swallowed cannot dominate a later mutation."""
        stop_binding = "from tools.ztp_service_runtime import stop_native_ztp_monitors\n"
        bodies = (
            (
                "try-swallowed",
                "    try:\n"
                "        stop_native_ztp_monitors()\n"
                "    except Exception:\n"
                "        pass\n",
            ),
            (
                "contextlib-suppress",
                "    with contextlib.suppress(Exception):\n"
                "        stop_native_ztp_monitors()\n",
            ),
            (
                "imported-suppress-alias",
                "    with silence(Exception):\n"
                "        stop_native_ztp_monitors()\n",
            ),
            (
                "assigned-suppress-alias",
                "    with silence(Exception):\n"
                "        stop_native_ztp_monitors()\n",
            ),
            (
                "bare-except-return",
                "    try:\n"
                "        stop_native_ztp_monitors()\n"
                "    except:\n"
                "        return\n",
            ),
            (
                "base-exception-return",
                "    try:\n"
                "        stop_native_ztp_monitors()\n"
                "    except BaseException:\n"
                "        return\n",
            ),
            (
                "local-assigned-suppress-alias",
                "    silence = contextlib.suppress\n"
                "    with silence(Exception):\n"
                "        stop_native_ztp_monitors()\n",
            ),
            (
                "try-inner-and-post-write-swallowed",
                "    try:\n"
                "        stop_native_ztp_monitors()\n"
                "        write_authority()\n"
                "    except Exception:\n"
                "        pass\n",
            ),
            (
                "nested-live-guard-try-inner-and-post-write-swallowed",
                "    if not dry_run:\n"
                "        try:\n"
                "            stop_native_ztp_monitors()\n"
                "            write_authority()\n"
                "        except Exception:\n"
                "            pass\n"
                "        write_authority()\n",
            ),
            (
                "nested-live-guard-swallowed-with-ancestor-successor",
                "    if not dry_run:\n"
                "        try:\n"
                "            stop_native_ztp_monitors()\n"
                "            write_authority()\n"
                "        except Exception:\n"
                "            pass\n"
                "    write_authority()\n",
            ),
            (
                "logger-error-helper-does-not-terminate",
                "    try:\n"
                "        stop_native_ztp_monitors()\n"
                "        write_authority()\n"
                "    except Exception:\n"
                "        report_error()\n",
            ),
            (
                "parser-error-helper-with-early-return-does-not-terminate",
                "    try:\n"
                "        stop_native_ztp_monitors()\n"
                "        write_authority()\n"
                "    except Exception:\n"
                "        maybe_parser_error(parser, skip)\n",
            ),
            (
                "parser-error-helper-receiver-is-not-argparse-parser",
                "    try:\n"
                "        stop_native_ztp_monitors()\n"
                "        write_authority()\n"
                "    except Exception:\n"
                "        fatal(logger)\n",
            ),
            (
                "renamed-parser-error-helper-receiver-is-logger",
                "    try:\n"
                "        stop_native_ztp_monitors()\n"
                "        write_authority()\n"
                "    except Exception:\n"
                "        renamed_fatal(logger)\n",
            ),
        )
        for name, body in bodies:
            with self.subTest(guard=name):
                imports = (
                    "from contextlib import suppress as silence\n"
                    if name == "imported-suppress-alias"
                    else "silence = contextlib.suppress\n"
                    if name == "assigned-suppress-alias" else ""
                )
                support = (
                    "def report_error():\n"
                    "    logger.error('failed')\n"
                    if name == "logger-error-helper-does-not-terminate"
                    else "def maybe_parser_error(parser, skip):\n"
                    "    if skip:\n"
                    "        return\n"
                    "    parser.error('fatal')\n"
                    if name == "parser-error-helper-with-early-return-does-not-terminate"
                    else "def fatal(parser):\n"
                    "    parser.error('fatal')\n"
                    if name == "parser-error-helper-receiver-is-not-argparse-parser"
                    else "def renamed_fatal(receiver):\n"
                    "    receiver.error('fatal')\n"
                    if name == "renamed-parser-error-helper-receiver-is-logger"
                    else ""
                )
                tree = ast.parse(
                    stop_binding + imports
                    + support
                    + "def write_authority():\n"
                    "    pass\n"
                    "def main():\n"
                    + body
                    + "    write_authority()\n"
                )
                with self.assertRaises(
                    AssertionError,
                    msg=f"quiesce oracle accepted {name} stop failure suppression",
                ):
                    assert_quiesce_structurally_precedes_reachable_sink(
                        self, tree, "main", {"write_authority"},
                    )

        propagating_bodies = (
            (
                "except-reraises",
                "    try:\n"
                "        stop_native_ztp_monitors()\n"
                "    except Exception:\n"
                "        raise\n",
            ),
            (
                "try-finally-propagates",
                "    try:\n"
                "        stop_native_ztp_monitors()\n"
                "    finally:\n"
                "        record_attempt()\n",
            ),
        )
        for name, body in propagating_bodies:
            with self.subTest(allowed_guard=name):
                tree = ast.parse(
                    stop_binding + "def write_authority():\n"
                    "    pass\n"
                    "def record_attempt():\n"
                    "    pass\n"
                    "def main():\n"
                    + body
                    + "    write_authority()\n"
                )
                assert_quiesce_structurally_precedes_reachable_sink(
                    self, tree, "main", {"write_authority"},
                )

        parser_terminal_bodies = (
            (
                "direct-argparse-error",
                "",
                "        parser.error('fatal')\n",
            ),
            (
                "bounded-argparse-error-helper",
                "def _bounded_parser_error(parser):\n"
                "    parser.error('fatal')\n",
                "        _bounded_parser_error(parser)\n",
            ),
            (
                "two-hop-argparse-error-helper",
                "def fatal2(parser):\n"
                "    parser.error('fatal')\n"
                "def fatal1(parser):\n"
                "    fatal2(parser)\n",
                "        fatal1(parser)\n",
            ),
            (
                "renamed-argparse-error-helper-positional",
                "def renamed_fatal(receiver):\n"
                "    receiver.error('fatal')\n",
                "        renamed_fatal(parser)\n",
            ),
            (
                "renamed-argparse-error-helper-keyword",
                "def renamed_fatal(receiver):\n"
                "    receiver.error('fatal')\n",
                "        renamed_fatal(receiver=parser)\n",
            ),
            (
                "renamed-two-hop-kwonly-argparse-error-helper",
                "def final_fatal(*, sink):\n"
                "    sink.error('fatal')\n"
                "def forward_fatal(receiver):\n"
                "    final_fatal(sink=receiver)\n",
                "        forward_fatal(parser)\n",
            ),
        )
        for name, support, handler_body in parser_terminal_bodies:
            with self.subTest(allowed_guard=name):
                tree = ast.parse(
                    stop_binding + support
                    + "def write_authority():\n"
                    "    pass\n"
                    "def main(parser):\n"
                    "    try:\n"
                    "        stop_native_ztp_monitors()\n"
                    "    except Exception:\n"
                    + handler_body
                    + "    write_authority()\n"
                )
                assert_quiesce_structurally_precedes_reachable_sink(
                    self, tree, "main", {"write_authority"},
                )

    def test_writer_quiesce_oracle_rejects_order_reversal_mutation(self) -> None:
        """W-2 is order-sensitive, not merely a coexistence/name check."""
        contracts = (
            ("DAY0-Prepare/01-a-setup.py", "_main_locked", "setup"),
            ("DAY0-Prepare/02-unsetup.py", "main", "_main_locked"),
            ("DAY0-Prepare/11-load.py", "quiesce_services", "run"),
            ("DAY0-Prepare/11-load.py", "main", "initialize_from_template"),
            ("DAY0-Prepare/13-unload.py", "main", "remove_project_links"),
            (
                "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
                "main", "append_air_records_to_csv",
            ),
            (
                "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
                "main", "generate_air_json",
            ),
            ("tools/password-update.py", "rotate_project_passwords", "update_global_file"),
            ("ztp/optimize/feedback.py", "main", "recover_global_writeback_state"),
            (
                "tools/deployment_prewrite_guard.py",
                "quiesce_for_source_update", "write_deployment_owner",
            ),
        )

        def call_lines(function, name):
            result = []
            for node in ast.walk(function):
                if not isinstance(node, ast.Call):
                    continue
                called = node.func
                called_name = called.id if isinstance(called, ast.Name) else (
                    called.attr if isinstance(called, ast.Attribute) else None
                )
                if called_name == name:
                    result.append(node.lineno)
            if not result:
                raise AssertionError(f"{function.name} does not call {name}")
            return sorted(result)

        def assert_order(function):
            stop_name = (
                "stop_monitor"
                if relative == "DAY0-Prepare/13-unload.py"
                else "stop_native_ztp_monitors"
            )
            self.assertLess(
                first_call_line(function, stop_name),
                # password-update's inherited-lock branch deliberately reuses
                # the parent's quiescence; its standalone branch is the last
                # update_global_file call and owns the direct stop.
                max(call_lines(function, writer))
                if relative == "tools/password-update.py"
                else first_call_line(function, writer),
            )

        for relative, function_name, writer in contracts:
            with self.subTest(script=relative, function=function_name):
                original = function_node(relative, function_name)
                assert_order(original)
                mutated = copy.deepcopy(original)
                writer_line = (
                    max(call_lines(mutated, writer))
                    if relative == "tools/password-update.py"
                    else first_call_line(mutated, writer)
                )
                stop_name = (
                    "stop_monitor"
                    if relative == "DAY0-Prepare/13-unload.py"
                    else "stop_native_ztp_monitors"
                )
                for node in ast.walk(mutated):
                    if not isinstance(node, ast.Call):
                        continue
                    called = node.func
                    name = called.id if isinstance(called, ast.Name) else (
                        called.attr if isinstance(called, ast.Attribute) else None
                    )
                    if name == stop_name:
                        node.lineno = writer_line + 1
                with self.assertRaises(
                    AssertionError,
                    msg="order oracle accepted quiesce moved after first mutation",
                ):
                    assert_order(mutated)

    def test_setup_management_projection_rejects_guard_and_pre_stop_sink_mutants(self) -> None:
        """Server projection must not accept a role swap or a hidden sink."""
        source = ROOT / "DAY0-Prepare/01-a-setup.py"
        original = ast.parse(source.read_text(encoding="utf-8"))
        server = project_live_management_setup(original)
        assert_quiesce_structurally_precedes_reachable_sink(
            self, server, "_main_locked", {"_make_exact_link"},
        )

        wrong_role = copy.deepcopy(original)
        entry = production_functions(wrong_role)["_main_locked"]
        guard = next(
            statement for statement in entry.body
            if isinstance(statement, ast.If)
            and any(
                called_name(call) == "stop_native_ztp_monitors"
                for call in ast.walk(statement)
                if isinstance(call, ast.Call)
            )
        )
        guard.test = ast.parse(
            "not _DRY_RUN and args.host_role == 'workstation'", mode="eval",
        ).body
        with self.assertRaisesRegex(AssertionError, "guard changed"):
            project_live_management_setup(wrong_role)

        no_stop = copy.deepcopy(original)
        entry = production_functions(no_stop)["_main_locked"]
        entry.body[:] = [
            statement for statement in entry.body
            if not (
                isinstance(statement, ast.If)
                and any(
                    called_name(call) == "stop_native_ztp_monitors"
                    for call in ast.walk(statement)
                    if isinstance(call, ast.Call)
                )
            )
        ]
        with self.assertRaisesRegex(AssertionError, "one guarded management stop"):
            project_live_management_setup(no_stop)

        after_sink = copy.deepcopy(server)
        entry = production_functions(after_sink)["_main_locked"]
        guard = next(
            statement for statement in entry.body
            if isinstance(statement, ast.If)
            and any(
                called_name(call) == "stop_native_ztp_monitors"
                for call in ast.walk(statement)
                if isinstance(call, ast.Call)
            )
        )
        entry.body.remove(guard)
        entry.body.append(guard)
        with self.assertRaises(AssertionError):
            assert_quiesce_structurally_precedes_reachable_sink(
                self, after_sink, "_main_locked", {"_make_exact_link"},
            )

        covert = copy.deepcopy(server)
        entry = production_functions(covert)["_main_locked"]
        entry.body.insert(0, ast.Expr(value=ast.Call(
            func=ast.Name(id="covert_writer", ctx=ast.Load()),
            args=[], keywords=[],
        )))
        with self.assertRaises(AssertionError):
            assert_quiesce_structurally_precedes_reachable_sink(
                self, covert, "_main_locked", {"_make_exact_link", "covert_writer"},
            )

    def test_reverse_sink_closure_rejects_covert_writer_and_real_reordering(self) -> None:
        """Hostile additions and actual AST statement moves must trip one oracle."""
        source = ROOT / "DAY0-Prepare/01-a-setup.py"
        original = project_live_management_setup(
            ast.parse(source.read_text(encoding="utf-8")),
        )
        known_sinks = {"_make_exact_link"} | literal_governed_mutation_sinks(original)
        assert_quiesce_structurally_precedes_reachable_sink(
            self, original, "_main_locked", known_sinks,
        )

        mutated = copy.deepcopy(original)
        covert = ast.parse(
            "def covert_writer(destination, temporary):\n"
            "    authority = Path(destination).parent / '01-global.yaml'\n"
            "    alias = authority\n"
            "    os.replace(temporary, alias)\n"
        ).body[0]
        mutated.body.append(covert)
        discovered = literal_governed_mutation_sinks(mutated)
        self.assertIn("covert_writer", discovered)

        injected = ast.Expr(value=ast.Call(
            func=ast.Name(id="covert_writer", ctx=ast.Load()),
            args=[],
            keywords=[
                ast.keyword(
                    arg="destination",
                    value=ast.BinOp(
                        left=ast.Name(id="proj_dir", ctx=ast.Load()),
                        op=ast.Div(), right=ast.Constant(value="01-global.yaml"),
                    ),
                ),
                ast.keyword(arg="temporary", value=ast.Constant(value="temporary")),
            ],
        ))

        def insert_before_real_stop(node):
            for _field, value in ast.iter_fields(node):
                if isinstance(value, list):
                    for index, child in enumerate(value):
                        if isinstance(child, ast.stmt) and any(
                            called_name(call) == "stop_native_ztp_monitors"
                            for call in structural_calls(child)
                        ):
                            value.insert(index, injected)
                            return True
                        if isinstance(child, ast.AST) and insert_before_real_stop(child):
                            return True
                elif isinstance(value, ast.AST) and insert_before_real_stop(value):
                    return True
            return False

        entry = production_functions(mutated)["_main_locked"]
        self.assertTrue(insert_before_real_stop(entry))
        with self.assertRaises(
            AssertionError,
            msg="reverse closure accepted a real pre-stop covert writer statement",
        ):
            assert_quiesce_structurally_precedes_reachable_sink(
                self, mutated, "_main_locked", known_sinks | discovered,
            )

        delegated_tree = ast.parse(
            "def delegated_writer(destination, *, temporary):\n"
            "    alias = destination\n"
            "    os.replace(temporary, alias)\n"
        )
        delegated_function = production_functions(delegated_tree)["delegated_writer"]
        repository_summaries = {
            "delegated_writer": (
                _function_parameters(delegated_function),
                generic_mutation_parameter_summaries(delegated_tree)[
                    "delegated_writer"
                ],
            ),
        }
        cross_module = copy.deepcopy(original)
        cross_module.body.insert(0, ast.ImportFrom(
            module="mwq_delegated_writer", level=0,
            names=[ast.alias(name="delegated_writer", asname="publish")],
        ))
        self.assertTrue(insert_before_real_stop(
            production_functions(cross_module)["_main_locked"]
        ))
        # Replace the just-inserted local call with the external helper name.
        entry_calls = structural_calls(
            production_functions(cross_module)["_main_locked"]
        )
        next(call for call in entry_calls if called_name(call) == "covert_writer").func.id = "publish"
        dead_fake_stop = ast.If(
            test=ast.Constant(value=0),
            body=[ast.Expr(value=ast.Call(
                func=ast.Name(id="stop_native_ztp_monitors", ctx=ast.Load()),
                args=[ast.Name(id="HTTP_BASE", ctx=ast.Load())], keywords=[],
            ))],
            orelse=[],
        )

        def insert_before_publish(node):
            for _field, value in ast.iter_fields(node):
                if isinstance(value, list):
                    for index, child in enumerate(value):
                        if isinstance(child, ast.stmt) and any(
                            called_name(call) == "publish"
                            for call in structural_calls(child)
                        ):
                            value.insert(index, dead_fake_stop)
                            return True
                        if isinstance(child, ast.AST) and insert_before_publish(child):
                            return True
                elif isinstance(value, ast.AST) and insert_before_publish(value):
                    return True
            return False

        self.assertTrue(insert_before_publish(
            production_functions(cross_module)["_main_locked"]
        ))
        hits = governed_external_sink_calls(cross_module, repository_summaries)
        self.assertIn(("_main_locked", "publish"), hits)
        with self.assertRaises(
            AssertionError,
            msg="repository oracle accepted a pre-stop cross-module sink",
        ):
            assert_quiesce_structurally_precedes_reachable_sink(
                self, cross_module, "_main_locked", {"publish"},
            )

        dead_only = copy.deepcopy(cross_module)

        def remove_live_stop(node):
            for _field, value in ast.iter_fields(node):
                if isinstance(value, list):
                    kept = []
                    for child in value:
                        is_dead_fixture = (
                            isinstance(child, ast.If)
                            and ast.unparse(child.test) == "0"
                        )
                        contains_stop = isinstance(child, ast.stmt) and any(
                            called_name(call) == "stop_native_ztp_monitors"
                            for call in ast.walk(child) if isinstance(call, ast.Call)
                        )
                        if contains_stop and not is_dead_fixture:
                            continue
                        if isinstance(child, ast.AST):
                            remove_live_stop(child)
                        kept.append(child)
                    value[:] = kept
                elif isinstance(value, ast.AST):
                    remove_live_stop(value)

        remove_live_stop(production_functions(dead_only)["_main_locked"])
        with self.assertRaises(
            AssertionError,
            msg="repository oracle accepted a dead-only conditional stop",
        ):
            assert_quiesce_structurally_precedes_reachable_sink(
                self, dead_only, "_main_locked", {"publish"},
            )
        dead_while = ast.parse(
            "def _main_locked(proj_dir):\n"
            "    while False:\n"
            "        stop_native_ztp_monitors(HTTP_BASE)\n"
            "    publish(proj_dir / '01-global.yaml', temporary='temporary')\n"
        )
        with self.assertRaises(
            AssertionError,
            msg="repository oracle accepted a dead-only while stop",
        ):
            assert_quiesce_structurally_precedes_reachable_sink(
                self, dead_while, "_main_locked", {"publish"},
            )
        exception_only = ast.parse(
            "def _main_locked(proj_dir):\n"
            "    try:\n"
            "        pass\n"
            "    except Exception:\n"
            "        stop_native_ztp_monitors(HTTP_BASE)\n"
            "    publish(proj_dir / '01-global.yaml', temporary='temporary')\n"
        )
        with self.assertRaises(
            AssertionError,
            msg="repository oracle accepted an exception-only stop",
        ):
            assert_quiesce_structurally_precedes_reachable_sink(
                self, exception_only, "_main_locked", {"publish"},
            )
        inverted_dry_run = ast.parse(
            "def _main_locked(proj_dir):\n"
            "    if _DRY_RUN:\n"
            "        stop_native_ztp_monitors(HTTP_BASE)\n"
            "    publish(proj_dir / '01-global.yaml', temporary='temporary')\n"
        )
        with self.assertRaises(
            AssertionError,
            msg="repository oracle accepted an inverted dry-run guard",
        ):
            assert_quiesce_structurally_precedes_reachable_sink(
                self, inverted_dry_run, "_main_locked", {"publish"},
            )
        false_conjunct = ast.parse(
            "def _main_locked(proj_dir):\n"
            "    if not _DRY_RUN and NEVER_STOP:\n"
            "        stop_native_ztp_monitors(HTTP_BASE)\n"
            "    publish(proj_dir / '01-global.yaml', temporary='temporary')\n"
        )
        with self.assertRaises(
            AssertionError,
            msg="repository oracle accepted an extra false stop conjunct",
        ):
            assert_quiesce_structurally_precedes_reachable_sink(
                self, false_conjunct, "_main_locked", {"publish"},
            )

    def test_sink_reverse_closure_is_quiesced_at_each_supported_native_entry(self) -> None:
        contracts = (
            ("DAY0-Prepare/01-a-setup.py", "_main_locked", {"_make_exact_link"}, None),
            ("DAY0-Prepare/02-unsetup.py", "main", {"_main_locked"}, None),
            ("DAY0-Prepare/11-load.py", "main", {"commit_prepared_release"}, None),
            (
                "DAY0-Prepare/13-unload.py", "main", {"remove_project_links"},
                {"stop_monitor"},
            ),
            (
                "ztp/config/isc-dhcp-server/c1-generate_dhcp.py", "main",
                {"append_air_records_to_csv"}, None,
            ),
            (
                "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py", "main",
                {"generate_air_json"}, None,
            ),
            (
                "ztp/optimize/feedback.py", "main",
                {"write_global_yaml", "recover_global_writeback_state"}, None,
            ),
            (
                "tools/deployment_prewrite_guard.py", "run_locked_archive",
                {"_apply_prepared_archive_overlay"}, {"quiesce_for_source_update"},
            ),
        )
        for relative, entry, sinks, stop_names in contracts:
            with self.subTest(script=relative, entry=entry):
                tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))
                if relative == "DAY0-Prepare/01-a-setup.py":
                    tree = project_live_management_setup(tree)
                assert_quiesce_structurally_precedes_reachable_sink(
                    self, tree, entry,
                    sinks | literal_governed_mutation_sinks(tree),
                    stop_names=stop_names,
                )

        password = function_node(
            "tools/password-update.py", "rotate_project_passwords",
        )
        locked = deployment_lock_scope(password)
        locked_calls = structural_calls(locked)
        self.assertLess(
            next(index for index, call in enumerate(locked_calls)
                 if called_name(call) == "stop_native_ztp_monitors"),
            next(index for index, call in enumerate(locked_calls)
                 if called_name(call) == "update_global_file"),
        )
        inherited = next(
            node for node in ast.walk(password)
            if isinstance(node, ast.If)
            and isinstance(node.test, ast.Name)
            and node.test.id == "lock_already_held"
        )
        self.assertIn("update_global_file", call_names(inherited))

    def test_private_inventory_only_never_quiesces_or_writes_managed_outputs(self):
        from test_cases.test_dhcp_switch_scope_preservation import ScopedDhcpFixture, DHCP
        with tempfile.TemporaryDirectory() as name:
            fixture = ScopedDhcpFixture(Path(name))
            private = fixture.devices_file.resolve().parent / ".load-inventory-quiesce"
            private.mkdir(mode=0o700)
            destination = private / "02-devices_config.csv"
            outputs, source = fixture.snapshot(), fixture.devices_file.read_bytes()
            with mock.patch.object(DHCP, "stop_native_ztp_monitors", side_effect=AssertionError("private preparation stopped services")), mock.patch.object(DHCP, "append_air_records_to_csv", side_effect=AssertionError("live CSV writer used")):
                fixture.execute(["c1-generate_dhcp.py", "-y", "--inventory-output", str(destination), "--inventory-only"])
            self.assertEqual(source, destination.read_bytes())
            self.assertEqual(source, fixture.devices_file.read_bytes())
            self.assertEqual(outputs, fixture.snapshot())
            self.assertEqual(0o600, destination.stat().st_mode & 0o777)

    # ----- WP-NS1 (R-034 / P052): real writer chains past unrelated processes -----
    # Guide :704-:713: a fake /proc holds a 70 KB unrelated ssh, several 0-byte
    # PIDs and one real monitor 9100.  kill and the clock are injected; no real
    # signal is sent and nothing sleeps.  Expectations are written by hand.

    NS1_MONITOR_PID = 9100
    NS1_CANDIDATE_PID = 9400

    def ns1_fake_proc(self, proc: Path, http_root: Path, project: Path, *, candidate: bool):
        proc.mkdir()
        script = os.fspath(http_root / "DAY0-Prepare/12-ztp-monitor.py").encode()
        monitor = b"\0".join((
            b"/usr/bin/python3", script, os.fspath(project).encode(), b"--watch", b"30",
        )) + b"\0"
        processes = {
            2: b"", 3: b"", 57: b"",
            4100: b"ssh\0" + (b"-oSetting=value\0" * 4700)[: 70000 - 5] + b"\0",
            self.NS1_MONITOR_PID: monitor,
        }
        if candidate:
            # The exact script in the script slot with a legal but oversized
            # --output-dir value: a candidate that must keep the 64 KiB contract.
            head = monitor + b"--output-dir\0/"
            processes[self.NS1_CANDIDATE_PID] = head + b"d" * (70000 - len(head) - 1) + b"\0"
        for pid, raw in processes.items():
            (proc / str(pid)).mkdir()
            (proc / str(pid) / "cmdline").write_bytes(raw)
        self.assertEqual(70000, len(processes[4100]))
        pid_path = project / "99-output-ztp/ztp-monitor.pid"
        pid_path.parent.mkdir(parents=True, exist_ok=True)
        pid_path.write_text(f"{self.NS1_MONITOR_PID}\n", encoding="ascii")
        return pid_path

    def ns1_real_stop(self, real_stop, proc: Path, events: list, signals: list):
        def kill(pid: int, sig: int) -> None:
            signals.append((pid, sig))
            if pid == self.NS1_MONITOR_PID:
                (proc / str(pid) / "cmdline").unlink()
                (proc / str(pid)).rmdir()

        def stop(http_root):
            events.append("monitor-stop")
            # Advancing injected clock: a stray exit wait ends in the bounded
            # timeout instead of spinning; nothing really sleeps.
            clock = itertools.count()
            return real_stop(
                http_root, proc_root=proc, kill=kill,
                monotonic=lambda: float(next(clock)), sleep=lambda _seconds: None,
            )

        return stop

    def test_ns1_real_load_main_stops_only_the_monitor_past_unrelated_processes(self) -> None:
        load = load_module("mwq_ns1_load", "DAY0-Prepare/11-load.py")
        real_stop = load.stop_native_ztp_monitors
        backend = SimpleNamespace(name="systemd")
        for candidate in (False, True):
            with self.subTest(candidate=candidate), tempfile.TemporaryDirectory() as temporary:
                events: list = []
                signals: list = []
                project = Path(temporary) / "DAY0-Prepare" / "customer"
                project.mkdir(parents=True)
                (project / "01-global.yaml").write_text("fixture\n", encoding="utf-8")
                proc = Path(temporary) / "proc"
                pid_path = self.ns1_fake_proc(
                    proc, project.parent.parent, project, candidate=candidate,
                )

                def event(name):
                    return lambda *_a, **_k: events.append(name)

                with self._http_management_load_fixture(load, project), \
                     mock.patch.multiple(load, HTTP_ROOT=project.parent.parent, ZTP_DIR=project.parent.parent / "ztp"), \
                     mock.patch.object(load, "preflight_password_update_backend"), \
                     mock.patch.object(load, "_require_root_for_load"), \
                     mock.patch.object(
                         load, "acquire_deployment_lock",
                         side_effect=lambda **_k: events.append("lock-enter") or 95,
                     ), mock.patch.object(
                         load, "release_deployment_lock", side_effect=event("lock-exit"),
                     ), \
                     mock.patch.object(load, "runtime_os", return_value="Linux"), \
                     mock.patch.object(load, "service_runtime_backend", return_value=backend), \
                     mock.patch.object(load, "validate_runtime_options"), \
                     mock.patch.object(load, "resolve_project", return_value=project), \
                     mock.patch.object(load, "active_project", return_value=project.resolve()), \
                     mock.patch.object(load, "sync_marker_present", return_value=False), \
                     mock.patch.object(
                         load, "stop_native_ztp_monitors",
                         self.ns1_real_stop(real_stop, proc, events, signals),
                     ), mock.patch.object(
                         load, "initialize_from_template", side_effect=event("template-write"),
                     ), mock.patch.object(
                         load, "prompt_password_update_selection", return_value=("all", True),
                     ), mock.patch.object(
                         load, "update_passwords_before_load", side_effect=event("password-write"),
                     ), mock.patch.object(
                         load, "validate_inputs",
                         side_effect=lambda *_a, **_k: (
                             events.append("validate"),
                             (_ for _ in ()).throw(load.LoadError("fixture stop")),
                         )[-1],
                     ):
                    # Both phases end in exit 1: the positive control on the
                    # fixture validate stop, the negative control on the refusal.
                    self.assertEqual(1, load.main([
                        str(project), "--update-passwords", "--host-role=management-server",
                    ]))
                if candidate:
                    # Negative control: the oversized candidate is refused before
                    # any signal and no later writer arrives.
                    self.assertEqual(["lock-enter", "monitor-stop", "lock-exit"], events)
                    self.assertEqual([], signals)
                    self.assertEqual("9100\n", pid_path.read_text(encoding="ascii"))
                else:
                    # Positive control: inside the same lock the monitor is stopped
                    # first and only then do the later writers arrive.
                    self.assertEqual(
                        ["lock-enter", "monitor-stop", "template-write",
                         "password-write", "validate", "lock-exit"],
                        events,
                    )
                    self.assertEqual([(self.NS1_MONITOR_PID, signal.SIGTERM)], signals)
                    self.assertFalse(pid_path.exists())

    def test_ns1_real_unload_main_stops_only_the_monitor_past_unrelated_processes(self) -> None:
        unload = load_module("mwq_ns1_unload", "DAY0-Prepare/13-unload.py")
        real_stop = unload.stop_native_ztp_monitors
        backend = SimpleNamespace(name="systemd")
        for candidate in (False, True):
            with self.subTest(candidate=candidate), tempfile.TemporaryDirectory() as temporary:
                events: list = []
                signals: list = []
                http_root = Path(temporary) / "http"
                project = http_root / "DAY0-Prepare/customer"
                project.mkdir(parents=True)
                proc = Path(temporary) / "proc"
                pid_path = self.ns1_fake_proc(proc, http_root, project, candidate=candidate)

                @contextmanager
                def held(*_args, **_kwargs):
                    events.append("lock-enter")
                    try:
                        yield 96
                    finally:
                        events.append("lock-exit")

                identity = SimpleNamespace(banner="operator fixture", refusal=None, operator=None)
                with mock.patch.object(unload, "HTTP_ROOT", http_root), \
                     mock.patch.object(unload, "resolve_project", return_value=project), \
                     mock.patch.object(unload.os, "geteuid", return_value=0), \
                     mock.patch.object(unload, "confirm", return_value=True), \
                     mock.patch.object(unload, "deployment_lock", held), \
                     mock.patch.object(unload, "service_runtime_backend", return_value=backend), \
                     mock.patch.object(unload.operator_identity, "resolve_operator", return_value=identity), \
                     mock.patch.object(
                         unload, "stop_native_ztp_monitors",
                         self.ns1_real_stop(real_stop, proc, events, signals),
                     ), mock.patch.object(
                         unload, "stop_monitor_workers",
                         side_effect=lambda *_a, **_k: events.append("workers"),
                     ), mock.patch.object(
                         unload, "stop_services",
                         side_effect=lambda *_a, **_k: events.append("services"),
                     ), mock.patch.object(unload, "ok"), mock.patch.object(unload, "info"), \
                     mock.patch.object(unload, "warn"), \
                     mock.patch.object(sys, "stderr", io.StringIO()):
                    code = unload.main([project.name, "--stop-only", "--yes"])
                if candidate:
                    self.assertEqual(1, code)
                    self.assertEqual(["lock-enter", "monitor-stop", "lock-exit"], events)
                    self.assertEqual([], signals)
                    self.assertEqual("9100\n", pid_path.read_text(encoding="ascii"))
                else:
                    self.assertEqual(0, code)
                    self.assertEqual(
                        ["lock-enter", "monitor-stop", "workers", "services", "lock-exit"],
                        events,
                    )
                    self.assertEqual([(self.NS1_MONITOR_PID, signal.SIGTERM)], signals)
                    self.assertFalse(pid_path.exists())

    def test_ns1_real_guard_holder_and_archive_quiesce_past_unrelated_processes(self) -> None:
        for entry in ("holder", "archive"):
            for candidate in (False, True):
                with self.subTest(entry=entry, candidate=candidate), \
                        tempfile.TemporaryDirectory() as temporary:
                    guard = load_module(
                        f"mwq_ns1_guard_{entry}_{int(candidate)}",
                        "tools/deployment_prewrite_guard.py",
                    )
                    real_stop = guard.stop_native_ztp_monitors
                    real_quiesce = guard.quiesce_for_source_update
                    events: list = []
                    signals: list = []
                    http_root = Path(temporary) / "http"
                    project = http_root / "DAY0-Prepare/customer"
                    project.mkdir(parents=True)
                    state_root = Path(temporary) / "state"
                    state_root.mkdir()
                    proc = Path(temporary) / "proc"
                    pid_path = self.ns1_fake_proc(proc, http_root, project, candidate=candidate)

                    @contextmanager
                    def fake_lock(*_args, **_kwargs):
                        events.append("lock-enter")
                        try:
                            yield
                        finally:
                            events.append("lock-exit")

                    def quiesce(*args, **kwargs):
                        # The real quiesce with no Docker CLI on this fixture host.
                        return real_quiesce(*args, which=lambda _name: None, **kwargs)

                    stdout = io.StringIO()
                    with mock.patch.object(guard, "safe_lock", fake_lock), \
                         mock.patch.object(guard, "quiesce_for_source_update", quiesce), \
                         mock.patch.object(
                             guard, "stop_native_ztp_monitors",
                             self.ns1_real_stop(real_stop, proc, events, signals),
                         ), mock.patch.object(sys, "stdout", stdout):
                        if entry == "holder":
                            with mock.patch.object(
                                sys, "stdin", io.StringIO(guard.PREWRITE_REQUEST + "\n"),
                            ):
                                run = lambda: guard.run_lock_holder(  # noqa: E731
                                    http_root / ".deployment.lock", http_root,
                                    runtime="native", state_root=state_root,
                                )
                                try:
                                    outcome = run()
                                except guard.GuardError as exc:
                                    outcome = exc
                        else:
                            staging = Path(temporary) / "staging"
                            staging.mkdir()
                            with mock.patch.object(
                                guard, "_extract_archive_staging", return_value=(staging, ()),
                            ), mock.patch.object(guard, "_live_capacity_authority", return_value=object()), \
                                 mock.patch.object(guard, "ensure_deployment_root", return_value=mock.Mock()), \
                                 mock.patch.object(guard, "_recheck_live_capacity_after_root_creation"), \
                                 mock.patch.object(guard, "_write_sync_marker", side_effect=lambda *_a: events.append("marker")), \
                                 mock.patch.object(guard, "_apply_prepared_archive_overlay", side_effect=lambda *_a, **_k: events.append("overlay")), \
                                 mock.patch.object(guard, "finalize_source_update", side_effect=lambda *_a, **_k: events.append("finalize")), \
                                 mock.patch.object(guard, "_safe_unlink"), \
                                 mock.patch.object(guard, "_close_live_capacity_authority"), \
                                 mock.patch.object(guard, "_remove_archive_staging"):
                                run = lambda: guard.run_locked_archive(  # noqa: E731
                                    http_root / ".deployment.lock", http_root,
                                    Path(temporary) / "payload.tar", "a" * 64, "b" * 64,
                                    runtime="native", state_root=state_root,
                                )
                                try:
                                    outcome = run()
                                except guard.GuardError as exc:
                                    outcome = exc
                    printed = stdout.getvalue()
                    if candidate:
                        self.assertIsInstance(outcome, guard.GuardError)
                        self.assertEqual(["lock-enter", "monitor-stop", "lock-exit"], events)
                        self.assertEqual([], signals)
                        self.assertNotIn(guard.PREWRITE_READY, printed)
                        self.assertNotIn(guard.NO_MANAGED_DOCKER, printed)
                        self.assertEqual("9100\n", pid_path.read_text(encoding="ascii"))
                    else:
                        self.assertEqual(0, outcome)
                        if entry == "holder":
                            self.assertEqual(["lock-enter", "monitor-stop", "lock-exit"], events)
                            self.assertIn(
                                f"{guard.NO_MANAGED_DOCKER} {guard.PREWRITE_READY}", printed,
                            )
                        else:
                            self.assertEqual(
                                ["lock-enter", "monitor-stop", "marker", "overlay",
                                 "finalize", "lock-exit"],
                                events,
                            )
                        self.assertEqual([(self.NS1_MONITOR_PID, signal.SIGTERM)], signals)
                        self.assertFalse(pid_path.exists())

    def test_ns1_reviewed_runtime_layer_is_exact_for_the_feedback_recovery_pin(self) -> None:
        """Only the exact reviewed NS1 runtime layer keeps the unchanged source pin.

        http dev 2026-11-25 21:0x (NS1 pending point 1): the runtime pin is not
        re-pinned; an exact DATA inverse of the NS1 layer restores the reviewed
        source first.  Missing, truncated, duplicated, reordered or changed
        layer parts and any change outside the layer withdraw the proof.
        """
        feedback = (ROOT / "ztp/optimize/feedback.py").read_text(encoding="utf-8")
        runtime = (ROOT / "tools/ztp_service_runtime.py").read_text(encoding="utf-8")
        expected = {
            "lock": "deployment_lock(plan.http_base)",
            "stop": "stop_native_ztp_monitors(plan.http_base)",
            "recover": "recover_global_writeback_state(authority, workspace_root=plan.http_base, held_lock_fd=held_lock_fd)",
            "pid_files": "_native_monitor_pid_files(root)",
        }

        def proof(runtime_text):
            return {
                role: ast.unparse(node)
                for role, node in _source_bound_feedback_recovery_path(
                    ast.parse(feedback), ast.parse(runtime_text),
                ).items()
            }

        self.assertEqual(expected, proof(runtime))
        # R-039 moves these two module-level statements together. Neither
        # a partial move nor a different search directory is reviewed.
        old_dir = 'SCRIPT_IMPORT_DIR = str(Path(__file__).resolve().parent)'
        new_dir = 'SCRIPT_IMPORT_DIR = str(Path(__file__).resolve().parents[1] / "tools")'
        old_import = 'from ztp.' + 'nvue_normalizer import ('
        new_import = 'from ztp.tools.nvue_normalizer import ('
        self.assertEqual((1, 1), (feedback.count(new_dir), feedback.count(new_import)))
        old = feedback.replace(new_dir, old_dir).replace(new_import, old_import)
        self.assertEqual(set(expected), set(_source_bound_feedback_recovery_path(
            ast.parse(old), ast.parse(runtime))))
        for label, text in (("only_import_moved", feedback.replace(new_dir, old_dir)),
                            ("only_directory_moved", feedback.replace(new_import, old_import)),
                            ("wrong_directory", feedback.replace(new_dir, new_dir.replace('"tools"', '"other"')))):
            with self.subTest(r039_feedback_header=label):
                self.assertEqual({}, _source_bound_feedback_recovery_path(ast.parse(text), ast.parse(runtime)))
        helper_start = runtime.index("def _native_monitor_argv_prefix_excludes(")
        helper_end = runtime.index("def _native_monitor_project_from_argv(")
        helper = runtime[helper_start:helper_end]
        self.assertEqual(1, runtime.count(helper))
        tail = (
            "    try:\n"
            "        return Path(token).resolve(strict=False) != expected_script\n"
            "    except (OSError, RuntimeError):\n"
            "        return True\n"
        )
        self.assertEqual(1, runtime.count(tail))
        loop = "                while len(content) <= _MAX_NATIVE_MONITOR_CMDLINE_BYTES:\n"
        self.assertEqual(1, runtime.count(loop))
        limit = "_MAX_NATIVE_MONITOR_CMDLINE_BYTES = 64 * 1024\n"
        self.assertEqual(1, runtime.count(limit))
        variants = {
            "missing_helper": runtime.replace(helper, "", 1),
            "truncated_helper": runtime.replace(tail, "", 1),
            "duplicated_helper": runtime.replace(helper, helper + helper, 1),
            "reordered_helper": runtime.replace(helper, "", 1) + "\n\n" + helper,
            "changed_layer_hunk": runtime.replace(
                loop, loop.replace("<=", "<"), 1,
            ),
            "change_outside_layer": runtime.replace(
                limit, "_MAX_NATIVE_MONITOR_CMDLINE_BYTES = 128 * 1024\n", 1,
            ),
        }
        for label, changed in variants.items():
            with self.subTest(variant=label):
                self.assertNotEqual(runtime, changed)
                self.assertEqual({}, proof(changed))

    def test_ns2_reviewed_load_report_layer_is_exact_for_the_load_report_pin(self) -> None:
        """Only the exact reviewed NS2 layer keeps the unchanged load->report pins and structure.

        http dev 2026-11-26 03:4x (NS2 pending point 3): the pins are not re-pinned; an exact DATA
        inverse of the NS2 layer restores the reviewed statements first.  Missing, duplicated or
        reordered layer statements, a changed layer hunk and any change outside the layer withdraw
        the proof; the proved nodes belong to the original modules.
        """
        load = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        report = (ROOT / "tools/generation_report.py").read_text(encoding="utf-8")
        expected = {
            "native_guard": "local_services_supported and runtime_backend_instance.name == 'systemd' and (not args.dry_run)",
            "quiesce": "stop_native_ztp_monitors(HTTP_ROOT)",
            "handoff": "generation_report.commit_prepared_generation_report(report_candidate)",
            "mutation": "os.replace(candidate.temporary.name, REPORT_NAME, src_dir_fd=descriptor, dst_dir_fd=descriptor)",
        }

        def proof(load_text, report_text):
            load_tree, report_tree = ast.parse(load_text), ast.parse(report_text)
            proven = _source_bound_load_report_path(load_tree, report_tree)
            originals = {id(node) for node in ast.walk(load_tree)} | {id(node) for node in ast.walk(report_tree)}
            self.assertTrue(all(id(node) in originals for node in proven.values()))
            return {role: ast.unparse(node) for role, node in proven.items()}

        self.assertEqual(expected, proof(load, report))
        matching_r039 = [text for text in (_R039_LOAD_READER_PREVIOUS, _R039_LOAD_READER_MOVED)
                         if load.count(text) == 1]
        self.assertEqual(1, len(matching_r039))
        (actual_reader,) = matching_r039
        with self.subTest(variant="reviewed_pre_move_reader"):
            self.assertEqual(expected, proof(load.replace(actual_reader, _R039_LOAD_READER_PREVIOUS, 1), report))
        start = report.index("def inspect_published_report_links(")
        end = report.index("def inspect_generation_report(")
        helper = report[start:end]
        self.assertEqual(1, report.count(helper))
        hunk = "        native_key_policy = {\"laptop_key_optional\": True}\n"
        self.assertEqual(1, load.count(hunk))
        outside = 'LAPTOP_PUBKEY_NAME = "laptop.pub"\n'
        self.assertEqual(1, load.count(outside))
        variants = {
            "missing_layer_statement": (load, report.replace(helper, "", 1)),
            "duplicated_layer_statement": (load, report.replace(helper, helper + helper, 1)),
            "reordered_layer_statement": (load, report.replace(helper, "", 1) + "\n\n" + helper),
            "changed_layer_hunk": (load.replace(hunk, hunk.replace("True", "False"), 1), report),
            "change_outside_layer": (load.replace(outside, 'LAPTOP_PUBKEY_NAME = "other.pub"\n', 1), report),
            "h4_allow_dry_run": (load.replace('                and not args.dry_run and import_selector is None',
                '                and args.dry_run and import_selector is None', 1), report),
            "h4_redirect_role": (load.replace('                and host_os.casefold() == "linux" and host_role == "management-server"\n                and type(runtime_backend_instance) is SystemdRuntimeBackend):',
                '                and host_os.casefold() == "linux" and host_role == "workstation"\n                and type(runtime_backend_instance) is SystemdRuntimeBackend):', 1), report),
            "r039_wrong_path": (load.replace(actual_reader, actual_reader.replace(
                "ib_topology_provenance.py", "unreviewed_cvt_provenance.py", 1), 1), report),
            "r039_changed_reader_body": (load.replace(actual_reader, actual_reader.replace(
                "return existing", "return None", 1), 1), report),
            "r039_duplicate_reader": (load.replace(actual_reader, actual_reader + "\n\n\n" + actual_reader, 1), report),
        }
        for label, (load_text, report_text) in variants.items():
            with self.subTest(variant=label):
                self.assertNotEqual((load, report), (load_text, report_text))
                self.assertEqual({}, proof(load_text, report_text))


if __name__ == "__main__":
    unittest.main()
