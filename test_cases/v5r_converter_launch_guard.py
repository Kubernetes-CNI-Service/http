"""V5-T01 r3 §6.1 D6b: distinguish converter entrypoints from ordinary child commands."""
import ast
from contextlib import contextmanager
import os
import re
import subprocess
from unittest import mock

CLI = re.compile(r"""(?:^|[/\s'"])(?:b-xlsx_to_dot\.py|p2p-to-validation\.py)(?=$|[\s'";|&])""")
MODULES = {"_http_v5_eth_converter", "_http_v5_ib_converter"}


def converter_argument(value):
    if isinstance(value, (list, tuple)):
        return any(converter_argument(item) for item in value)
    return isinstance(value, (str, bytes, os.PathLike)) and bool(CLI.search(os.fsdecode(value)))


@contextmanager
def no_converter_children():
    # Only suppress the prohibited command itself. All other argv, options, I/O,
    # exceptions and return values stay with the original subprocess machinery.
    attempts = []
    def recorder(operation):
        def checked(*args, **kwargs):
            command = args[0] if args else kwargs.get("args")
            if converter_argument(command) or converter_argument(kwargs.get("executable")):
                attempts.append(operation.__name__)
                raise AssertionError("page launched a converter CLI")
            return operation(*args, **kwargs)
        return checked
    with mock.patch.object(subprocess, "run", recorder(subprocess.run)), \
            mock.patch.object(subprocess, "Popen", recorder(subprocess.Popen)):
        try:
            yield
        finally:
            # Page error handling must not turn an intercepted CLI into a clean result.
            if attempts:
                raise AssertionError("converter argv observed through " + ", ".join(attempts))


def forbidden_calls(source):
    """Follow named paths/specs/loaded converter aliases in their actual lexical scope."""
    bad = []
    def scan(body, inherited_paths, inherited_modules, parent_aliases):
        nodes, nested = [], []
        def walk(n):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                nested.append(n.body)
                return
            nodes.append(n)
            for child in ast.iter_child_nodes(n):
                walk(child)
        for item in body:
            walk(item)
        paths, modules, aliases = set(inherited_paths), set(inherited_modules), dict(parent_aliases)
        for n in nodes:
            if isinstance(n, ast.Import):
                for a in n.names:
                    aliases[a.asname or a.name] = a.name
            elif isinstance(n, ast.ImportFrom):
                for a in n.names:
                    aliases[a.asname or a.name] = (n.module or "")+"."+a.name
        def dotted(n):
            if isinstance(n, ast.Name): return aliases.get(n.id, n.id)
            if isinstance(n, ast.Attribute): return dotted(n.value)+"."+n.attr
            return ""
        def refers(n):
            return any(dotted(x) in paths or isinstance(x, ast.Constant) and
                       (converter_argument(x.value) or isinstance(x.value, str) and x.value in MODULES)
                       for x in ast.walk(n))
        assignments = [n for n in nodes if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None]
        while True:
            before = len(paths), len(modules)
            for n in assignments:
                names = {dotted(t) for t in (n.targets if isinstance(n, ast.Assign) else [n.target])}
                names.discard("")
                if refers(n.value): paths.update(names)
                value = n.value
                if dotted(value) in modules or (isinstance(value, ast.Call)
                        and dotted(value.func) in ("importlib.util.module_from_spec", "sys.modules.get")
                        and any(refers(a) for a in value.args)):
                    modules.update(names)
            if before == (len(paths), len(modules)): break
        for n in (x for x in nodes if isinstance(x, ast.Call)):
            func = dotted(n.func)
            launch = (func.startswith(("subprocess.", "os.exec", "os.spawn"))
                      or func in ("os.system", "os.popen"))
            if (launch and any(refers(v) for v in [*n.args, *(k.value for k in n.keywords)])
                    or isinstance(n.func, ast.Attribute) and n.func.attr in ("main", "convert")
                    and dotted(n.func.value) in modules):
                bad.append((n.lineno, func))
        for child in nested:
            scan(child, paths, modules, aliases)
    scan(ast.parse(source).body, set(), set(), {})
    return bad
