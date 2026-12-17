#!/usr/bin/env python3
"""Contracts for the canonical, extensible test-case repository."""

from __future__ import annotations

import ast
import collections
import fnmatch
import importlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest
import uuid
from unittest import mock

from tools.project_contract import path_disposition


ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "test_cases"
LEGACY = ROOT / "tests"

BORROW_FIX_HINT = (
    "canonical discovery must collect every TestCase class exactly once, from its "
    "defining test module: do not bind another test module's TestCase class at module "
    "level (import, rename, star import or assignment) and do not subclass a collected "
    "TestCase that has test methods; bind the module instead "
    "(`from test_cases import test_x as X`, then `X.SomeTests`), import inside a "
    "function, or move shared helpers into a mixin without test methods. Every TestCase "
    "class defined at the top level of a discovered module must stay bound there."
)


class _OriginTaggingLoader(unittest.TestLoader):
    """Remember which module namespace produced each module-level suite."""

    def loadTestsFromModule(self, module, *args, pattern=None, **kws):
        suite = super().loadTestsFromModule(module, *args, pattern=pattern, **kws)
        suite._collected_by = module.__name__
        return suite


def discovery_occurrences(start_dir, top_level_dir, pattern="test_*.py"):
    """Repeat the canonical discover call with a private loader (never the shared one).

    Returns (loader errors, rows); one row per collected case instance:
    (collecting module, case class, class in the MRO that defines the method, case id).
    Only the top-level sys.path entry inserted here is removed again, by object identity;
    paths declared by imported test modules stay, as after any canonical discovery.
    """
    loader = _OriginTaggingLoader()
    top = os.path.abspath(str(top_level_dir))
    own_entry = None
    if top not in sys.path:
        # discover() then sees an equal entry and inserts nothing itself; only this exact
        # object is removed afterwards, never an equal path that a test module declared.
        own_entry = top
        sys.path.insert(0, own_entry)
    try:
        suite = loader.discover(str(start_dir), pattern=pattern, top_level_dir=top)
    finally:
        if own_entry is not None:
            for index, entry in enumerate(sys.path):
                if entry is own_entry:
                    del sys.path[index]
                    break
    rows = []

    def walk(node, collected_by):
        collected_by = getattr(node, "_collected_by", collected_by)
        for child in node:
            if isinstance(child, unittest.TestSuite):
                walk(child, collected_by)
            else:
                case_class = type(child)
                method = getattr(child, "_testMethodName", "")
                owner = next(
                    (klass for klass in case_class.__mro__ if method in vars(klass)),
                    case_class,
                )
                rows.append((collected_by, case_class, owner, child.id()))

    walk(suite, None)
    return list(loader.errors), rows


_FAILED_IMPORT_PREFIX = "unittest.loader._FailedTest."


def split_import_failures(rows):
    """Split discovery rows into module-collected cases, modules whose import failed and
    any other case that no module collected.

    A failed import is a unittest `_FailedTest` placeholder that the same discovery
    already reports as its own ERROR case (for example a module that needs the private
    fixture input); such a module cannot be checked for repeats here.
    """
    checked, failed, unattributed = [], [], []
    for row in rows:
        collected_by, case_class, _owner, case_id = row
        if collected_by is not None:
            checked.append(row)
        elif case_class.__name__ == "_FailedTest" and case_id.startswith(_FAILED_IMPORT_PREFIX):
            failed.append(case_id[len(_FAILED_IMPORT_PREFIX):])
        else:
            unattributed.append(case_id)
    return checked, sorted(failed), sorted(unattributed)


def _qualified(klass):
    return f"{klass.__module__}.{klass.__qualname__}"


def borrowed_collections(rows):
    """(collecting module, defining class) -> occurrences collected outside the definer."""
    return dict(collections.Counter(
        (collected_by, _qualified(case_class))
        for collected_by, case_class, _owner, _case_id in rows
        if collected_by != case_class.__module__
    ))


def repeated_case_classes(rows):
    """class path -> extra occurrences of an already collected case id."""
    occurrences = collections.Counter(case_id for *_prefix, case_id in rows)
    return dict(collections.Counter(
        case_id.rsplit(".", 1)[0]
        for case_id, count in occurrences.items() for _extra in range(count - 1)
    ))


def inherited_collected_methods(rows):
    """(subclass, owner) -> test methods a subclass re-runs from another collected class."""
    collected = {case_class for _by, case_class, _owner, _case_id in rows}
    return dict(collections.Counter(
        (_qualified(case_class), _qualified(owner))
        for _by, case_class, owner, _case_id in rows
        if owner is not case_class and owner in collected
    ))


def uncollected_definitions(rows, module_files, package):
    """Top-level class definitions of discovered modules that discovery never runs there.

    Reads each module's source independently of the loader (AST) and reports
    `module.Class` for (a) a TestCase class with test methods that its own module does
    not collect, and (b) a class statement with its own test methods whose module-level
    name no longer refers to that class (rebound or deleted after definition).
    """
    collected = {(collected_by, case_class) for collected_by, case_class, *_rest in rows}
    names_loader = unittest.TestLoader()
    missing = []
    for path in module_files:
        module_name = f"{package}.{Path(path).stem}"
        module = sys.modules.get(module_name)
        tree = ast.parse(Path(path).read_bytes(), filename=str(path))
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            own_tests = any(
                isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and item.name.startswith(names_loader.testMethodPrefix)
                for item in node.body
            )
            bound = vars(module).get(node.name) if module is not None else None
            if not (
                isinstance(bound, type)
                and bound.__module__ == module_name
                and bound.__qualname__ == node.name
            ):
                if own_tests:
                    missing.append(f"{module_name}.{node.name}")
                continue
            if (
                issubclass(bound, unittest.TestCase)
                and names_loader.getTestCaseNames(bound)
                and (module_name, bound) not in collected
            ):
                missing.append(f"{module_name}.{node.name}")
    return sorted(missing)


GOVERNED_TREE_EXCLUDED_ROOTS = frozenset({".git", ".codex", ".agents", "outputs"})
GOVERNED_TREE_EXCLUDED_PREFIX = ".codex_tmp"


def governed_tree_excluded(top_level_name: str) -> bool:
    return (
        top_level_name in GOVERNED_TREE_EXCLUDED_ROOTS
        or top_level_name.startswith(GOVERNED_TREE_EXCLUDED_PREFIX)
    )


def governed_tree_key(root: Path = ROOT):
    """Cache key for anything derived from governed_tree_paths(..., root=root)."""
    return (os.fspath(Path(root)), GOVERNED_TREE_EXCLUDED_ROOTS, GOVERNED_TREE_EXCLUDED_PREFIX)


def governed_tree_paths(pattern: str, root: Path = ROOT, *, prune=()):
    """Entries matching one path-component glob, like ``Path(root).rglob(pattern)``.

    Differences from rglob: no entry whose first component below ``root`` is a
    runner non-source root is returned or entered, and directories named in
    ``prune`` are not entered at any depth.  Symlinked directories are listed but
    never entered (as rglob and os.walk(followlinks=False) do); matching is
    case-sensitive (fnmatchcase).  Order is os.walk top-down order.
    """
    root = Path(root)
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        top = current_path == root
        if top:
            directories[:] = [name for name in directories if not governed_tree_excluded(name)]
        for name in [*directories, *files]:
            if fnmatch.fnmatchcase(name, pattern) and not (top and governed_tree_excluded(name)):
                yield current_path / name
        directories[:] = [name for name in directories if name not in prune]


def diagnostics_dir(root: Path = ROOT) -> Path:
    """<root>/outputs/test-diagnostics, created first (with its parents) when absent."""
    path = Path(root) / "outputs" / "test-diagnostics"
    path.mkdir(parents=True, exist_ok=True)
    return path


def repository_test_paths(root: Path) -> list[Path]:
    """Find tests in this checkout, never in an embedded Git checkout or runtime root."""
    pruned = {
        ".git", "__pycache__", "99-output-eth",
        "99-output-ib_nvl", "99-output-p2p", "99-output-ztp",
    }
    discovered = []
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        top = current_path == root
        directories[:] = [
            name for name in directories
            if name not in pruned
            and not (top and governed_tree_excluded(name))
            and not os.path.lexists(current_path / name / ".git")
        ]
        for name in files:
            if name.startswith("test_") and name.endswith(".py"):
                discovered.append(current_path / name)
    return discovered


class TestCaseRepositoryTests(unittest.TestCase):
    def test_canonical_directory_is_unique(self):
        self.assertTrue(CASES.is_dir())
        self.assertFalse(os.path.lexists(LEGACY))

    def test_all_repository_regressions_live_in_canonical_directory(self):
        discovered = repository_test_paths(ROOT)
        outside = [
            path.relative_to(ROOT).as_posix()
            for path in discovered
            if CASES not in path.parents
        ]
        reference_root = ROOT / "monitor/cabletracker-main"
        reference_tests = sorted((
            "monitor/cabletracker-main/tests/test_cvt_sum.py",
            "monitor/cabletracker-main/tests/test_offline_workflow.py",
        ))
        expected_outside = reference_tests if reference_root.is_dir() else []
        # The owner's CableTracker reference project (tools/cabletracker, owner 2026-10-23) is refreshed by
        # the owner, so only its disposition is pinned, never its file list (as in
        # test_reference_only_path_disposition): its test files may be present, each reference-only below.
        lldpq_reference = [path for path in outside if path.startswith("tools/cabletracker/")]
        self.assertEqual(expected_outside, sorted(path for path in outside if path not in lldpq_reference))
        for relative in outside:
            self.assertEqual("reference-only", path_disposition(relative))
        self.assertGreaterEqual(len(discovered), 20)

    def test_embedded_checkout_is_excluded_but_main_tree_rogue_test_is_found(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            embedded = root / "vendor/other-checkout"
            embedded.mkdir(parents=True)
            (embedded / ".git").write_text("gitdir: elsewhere\n", encoding="ascii")
            (embedded / "test_foreign.py").write_text("", encoding="ascii")
            rogue = root / "vendor/test_rogue.py"
            rogue.write_text("", encoding="ascii")
            self.assertEqual([rogue], repository_test_paths(root))

    def test_no_alias_or_persistent_symlink_can_duplicate_discovery(self):
        for alias in ("test", "tests", "test-case", "test-cases"):
            self.assertFalse(os.path.lexists(ROOT / alias), alias)
        links = [
            path.relative_to(ROOT).as_posix()
            for path in CASES.rglob("*") if path.is_symlink()
        ]
        self.assertEqual([], links)

    def test_every_test_module_is_reached_by_canonical_discovery(self):
        suite = unittest.defaultTestLoader.discover(
            str(CASES), pattern="test_*.py", top_level_dir=str(ROOT),
        )

        def case_ids(node):
            for child in node:
                if isinstance(child, unittest.TestSuite):
                    yield from case_ids(child)
                else:
                    yield child.id()

        loaded_modules = {
            case_id.rsplit(".", 2)[0] for case_id in case_ids(suite)
        }
        expected_modules = {
            f"test_cases.{path.stem}" for path in CASES.glob("test_*.py")
        }
        self.assertEqual(expected_modules, loaded_modules)

    def test_every_executable_case_has_a_module_purpose(self):
        missing = []
        for path in sorted(CASES.glob("test_*.py")):
            module = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            if not ast.get_docstring(module):
                missing.append(path.name)
        self.assertEqual([], missing)

    def test_extension_contract_is_present(self):
        readme = (CASES / "README.md").read_text(encoding="utf-8")
        self.assertIn("CASE_TEMPLATE.md", readme)
        self.assertIn("REAL_ENVIRONMENT.md", readme)
        self.assertIn("CHANGE_AWARE_TESTING.md", readme)
        self.assertIn("run_related_tests.py --check", readme)
        self.assertIn("run_related_tests.py --all", readme)
        self.assertIn("run_related_tests.py --list-suites", readme)
        self.assertIn("run_related_tests.py --suite deployment-runtime", readme)
        self.assertIn("分类运行不会更新批准哈希", readme)
        self.assertIn("discover -s test_cases", readme)
        self.assertTrue((CASES / "CASE_TEMPLATE.md").is_file())
        self.assertTrue((CASES / "REAL_ENVIRONMENT.md").is_file())
        self.assertTrue((CASES / "CHANGE_AWARE_TESTING.md").is_file())
        self.assertTrue((CASES / "run_related_tests.py").is_file())
        self.assertTrue((CASES / "script_test_manifest.json").is_file())

        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("script_test_manifest.json", agents)
        self.assertIn("direct", agents)
        self.assertIn("workflow", agents)
        self.assertIn("REAL_ENVIRONMENT.md", agents)
        self.assertIn("run_related_tests.py --all", agents)
        self.assertIn("run_related_tests.py --check", agents)

    def test_req16_real_environment_card_records_owner_key_dispositions(self):
        real_environment = (CASES / "REAL_ENVIRONMENT.md").read_text(
            encoding="utf-8"
        )
        marker = "## TC-REAL-REQ16-GENERATION-REPORT-001"
        self.assertEqual(1, real_environment.count(marker))
        card = real_environment.split(marker, 1)[1].split("\n## ", 1)[0]
        self.assertIn("既有有效公钥与 HOME 不一致时拒绝", card)
        self.assertIn("原有公钥逐字节不动", card)
        self.assertIn("RSA-only 管理服务器 HOME 在 PRE 范围内 fail closed", card)
        self.assertIn("不读取 RSA 私钥", card)
        self.assertNotIn("A/B owner 事实选择", card)
        self.assertNotIn("RSA-only 私钥读取例外", card)

    def test_case_repository_is_never_deployed(self):
        contract_path = ROOT / "tools/project_contract.py"
        spec = importlib.util.spec_from_file_location(
            "test_case_project_contract", contract_path,
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        contract = importlib.util.module_from_spec(spec)
        with mock.patch.object(sys, "path", [str(ROOT / "tools"), *sys.path]), \
                mock.patch.dict(sys.modules, clear=False):
            sys.modules.pop("project_pointer", None)
            sys.modules[spec.name] = contract
            try:
                try:
                    spec.loader.exec_module(contract)
                except ModuleNotFoundError as error:
                    if error.name != "project_pointer":
                        raise
                    self.fail("the actual deployment contract must load its declared same-source pointer dependency")
            finally:
                sys.modules.pop(spec.name, None)
            self.assertEqual(
                (ROOT / "tools/project_pointer.py").resolve(),
                Path(contract._project_pointer.__file__).resolve(),
            )
        self.assertIsNotNone(
            contract.transfer_exclude_reason("test_cases/test_example.py")
        )
        self.assertIn("test_cases/", contract.rsync_excludes())

    def test_canonical_discovery_collects_each_case_once_in_its_defining_module(self):
        errors, rows = discovery_occurrences(CASES, ROOT)
        checked, unimportable, unattributed = split_import_failures(rows)
        # Every loader error must be one of the import failures, which this same discovery
        # already turns into ERROR cases; any other error stays visible here.
        self.assertEqual(len(unimportable), len(errors), errors)
        self.assertGreater(len(checked), 0)
        importable = [
            path for path in sorted(CASES.glob("test_*.py"))
            if f"test_cases.{path.stem}" not in unimportable
        ]
        self.assertEqual(
            {"borrowed": {}, "repeated": {}, "inherited": {}, "uncollected": [],
             "unattributed": []},
            {
                "borrowed": borrowed_collections(checked),
                "repeated": repeated_case_classes(checked),
                "inherited": inherited_collected_methods(checked),
                "uncollected": uncollected_definitions(checked, importable, "test_cases"),
                "unattributed": unattributed,
            },
            f"{BORROW_FIX_HINT} [not importable here, reported as their own ERROR cases "
            f"and not checked: {unimportable}]",
        )

    def test_discovery_origin_detector_flags_rebinding_repeat_subclass_and_lost_forms(self):
        # Synthetic files use case_*.py, never test_*.py: an interrupted run with an in-tree
        # TMPDIR must not leave files that the canonical-directory scan would report.
        package = "discovery_origin_" + uuid.uuid4().hex
        declared = f"/nonexistent/{package}/module-declared-path"
        files = {
            "__init__.py": "",
            "case_origin.py": (
                "import sys\n"
                "import unittest\n"
                f"sys.path.append({declared!r})\n"
                "class OriginTests(unittest.TestCase):\n"
                "    def test_one(self): pass\n"
                "    def test_two(self): pass\n"
                "class FixtureBase(unittest.TestCase):\n"
                "    def helper(self): return 1\n"
                "class SharedChecks:\n"
                "    def test_shared(self): pass\n"
            ),
            "case_reexport.py": f"from {package}.case_origin import OriginTests\n",
            "case_renamed.py": f"from {package}.case_origin import OriginTests as Borrowed\n",
            "case_star.py": f"from {package}.case_origin import *\n",
            "case_assigned.py": (
                f"from {package} import case_origin as ORIGIN\nCOPY = ORIGIN.OriginTests\n"
            ),
            "case_self_alias.py": (
                "import unittest\n"
                "class LocalTests(unittest.TestCase):\n"
                "    def test_local(self): pass\n"
                "AGAIN = LocalTests\n"
            ),
            "case_subclassed.py": (
                f"from {package} import case_origin as ORIGIN\n"
                "class Again(ORIGIN.OriginTests):\n"
                "    pass\n"
            ),
            "case_module_alias.py": (
                "import unittest\n"
                f"from {package} import case_origin as ORIGIN\n"
                "class UsesFixture(unittest.TestCase):\n"
                "    def test_uses(self): ORIGIN.OriginTests('test_one')\n"
            ),
            "case_function_local.py": (
                "import unittest\n"
                "class UsesLocal(unittest.TestCase):\n"
                "    def test_local_import(self):\n"
                f"        from {package}.case_origin import OriginTests\n"
                "        OriginTests('test_one')\n"
            ),
            "case_fixture_base.py": f"from {package}.case_origin import FixtureBase\n",
            "case_mixin.py": (
                "import unittest\n"
                f"from {package} import case_origin as ORIGIN\n"
                "class MixedTests(ORIGIN.SharedChecks, unittest.TestCase):\n"
                "    pass\n"
                "class ExtendsBase(ORIGIN.FixtureBase):\n"
                "    def test_extends(self): pass\n"
            ),
            "case_rebound.py": (
                "import unittest\n"
                "class Hidden(unittest.TestCase):\n"
                "    def test_hidden(self): pass\n"
                "Hidden = None\n"
                "class Removed(unittest.TestCase):\n"
                "    def test_removed(self): pass\n"
                "del Removed\n"
                "class Kept(unittest.TestCase):\n"
                "    def test_kept(self): pass\n"
            ),
            "case_broken.py": "raise ImportError('synthetic module that cannot be imported')\n",
        }
        self.addCleanup(self._forget_package, package)
        self.addCleanup(self._forget_path, declared)
        with tempfile.TemporaryDirectory(prefix="discovery-origin-") as directory:
            top = Path(directory).resolve()
            root = top / package
            root.mkdir()
            for name, text in files.items():
                (root / name).write_text(text, encoding="utf-8")
            errors, rows = discovery_occurrences(root, top, pattern="case_*.py")
            self.assertNotIn(str(top), sys.path)
            checked, unimportable, unattributed = split_import_failures(rows)
            uncollected = uncollected_definitions(
                checked, sorted(root.glob("case_*.py")), package,
            )
        self.assertIn(declared, sys.path)
        origin = f"{package}.case_origin.OriginTests"
        self.assertEqual(1, len(errors))
        self.assertIn(f"{package}.case_broken", errors[0])
        self.assertEqual([f"{package}.case_broken"], unimportable)
        self.assertEqual([], unattributed)
        self.assertEqual(len(rows) - 1, len(checked))
        rows = checked
        self.assertEqual({
            (f"{package}.case_reexport", origin): 2,
            (f"{package}.case_renamed", origin): 2,
            (f"{package}.case_star", origin): 2,
            (f"{package}.case_assigned", origin): 2,
        }, borrowed_collections(rows))
        self.assertEqual({
            origin: 8,
            f"{package}.case_self_alias.LocalTests": 1,
        }, repeated_case_classes(rows))
        self.assertEqual({
            (f"{package}.case_subclassed.Again", origin): 2,
        }, inherited_collected_methods(rows))
        self.assertEqual([
            f"{package}.case_rebound.Hidden",
            f"{package}.case_rebound.Removed",
        ], uncollected)
        self.assertIn(
            f"{package}.case_rebound.Kept.test_kept", {row[3] for row in rows},
        )

    @staticmethod
    def _forget_package(package):
        for name in [n for n in sys.modules if n == package or n.startswith(package + ".")]:
            sys.modules.pop(name, None)
        importlib.invalidate_caches()

    @staticmethod
    def _forget_path(declared):
        sys.path[:] = [entry for entry in sys.path if entry != declared]


# The formal full proof runs on the bound macOS CLT CPython 3.9 interpreter
# (test_cases/README.md P phase "绑定的 macOS CPython 3.9 环境"; the approved
# full_suite_attestation records python_version 3.9.6).  unittest APIs that
# CPython added after 3.9 raise AttributeError there, so a test that relies on
# them can pass on a newer development interpreter and still ERROR in the formal
# full.  The introduction versions below come from the CPython 3.10/3.11 "What's
# New" unittest sections, not from any repository implementation.
FORMAL_PYTHON_FLOOR = (3, 9)
UNITTEST_API_INTRODUCED = {
    "enterContext": (3, 11),
    "enterClassContext": (3, 11),
    "enterModuleContext": (3, 11),
    "assertNoLogs": (3, 10),
}


def newer_unittest_api_uses(paths, floor=FORMAL_PYTHON_FLOOR):
    """Return sorted ``name:line:attr`` for every attribute use of a listed
    unittest API that is newer than ``floor`` (AST only; nothing is imported)."""
    findings = []
    for path in paths:
        path = Path(path)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Attribute)
                    and UNITTEST_API_INTRODUCED.get(node.attr, (0, 0)) > floor):
                findings.append(f"{path.name}:{node.lineno}:{node.attr}")
    return sorted(findings)


class FormalInterpreterUnittestApiFloorTests(unittest.TestCase):
    """Test code must run on the formal full interpreter, not only on newer ones."""

    def test_api_introduction_table_matches_running_interpreter(self):
        for name, introduced in UNITTEST_API_INTRODUCED.items():
            owner = unittest if name == "enterModuleContext" else unittest.TestCase
            with self.subTest(api=name):
                self.assertEqual(sys.version_info[:2] >= introduced, hasattr(owner, name))

    def test_scanner_detects_known_newer_api_use_and_ignores_strings(self):
        with tempfile.TemporaryDirectory(prefix="formal-api-floor-") as directory:
            positive = Path(directory) / "positive_case.py"
            positive.write_text(
                "class Case:\n"
                "    def setUp(self):\n"
                "        self.enterContext(object())\n"
                "        self.assertNoLogs()\n",
                encoding="utf-8",
            )
            negative = Path(directory) / "negative_case.py"
            negative.write_text(
                "NAMES = ('enterContext', 'assertNoLogs')\n"
                "class Case:\n"
                "    def setUp(self):\n"
                "        self.addCleanup(print)\n"
                "        self.assertLogs()\n",
                encoding="utf-8",
            )
            self.assertEqual(
                ["positive_case.py:3:enterContext", "positive_case.py:4:assertNoLogs"],
                newer_unittest_api_uses([positive, negative]),
            )

    def test_test_code_uses_no_unittest_api_newer_than_formal_interpreter(self):
        self.assertEqual([], newer_unittest_api_uses(sorted(CASES.glob("*.py"))))


# A literal source string that a test hands to ast.parse() or compile() is
# parsed by the interpreter running the test.  The formal full proof runs on the
# bound macOS CLT CPython 3.9 interpreter, so a literal written in 3.10+ grammar
# such as `match` raises SyntaxError there even if it passes on a newer
# interpreter.  A version-specific literal must sit, within the call's own
# function (and not deferred inside a generator expression), either on the
# branch that runs only beyond the formal grammar -- the body of an `if` or
# conditional expression testing `sys.version_info >= (3, N)` with
# (3, N) >= (3, 10), or `hasattr(ast, <node class added in 3.10+>)`; or the else
# of `sys.version_info < (3, N)` -- or inside `with self.assertRaises(SyntaxError)`.
FORMAL_SOURCE_FEATURE_VERSION = (3, 9)
NEWER_GRAMMAR_AST_NODES = frozenset({
    "Match", "match_case", "pattern", "MatchValue", "MatchSingleton",
    "MatchSequence", "MatchMapping", "MatchClass", "MatchStar", "MatchAs",
    "MatchOr", "TryStar", "TypeAlias", "type_param", "TypeVar", "ParamSpec",
    "TypeVarTuple",
})


def _source_parse_call_mode(node):
    """Return the parse mode of an ast.parse()/compile() call, else None."""
    if not isinstance(node, ast.Call):
        return None
    function = node.func
    if (isinstance(function, ast.Attribute) and function.attr == "parse"
            and isinstance(function.value, ast.Name) and function.value.id == "ast"):
        position = 2
    elif isinstance(function, ast.Name) and function.id == "compile":
        position = 2
    else:
        return None
    mode = node.args[position] if len(node.args) > position else next(
        (keyword.value for keyword in node.keywords if keyword.arg == "mode"), None)
    if (isinstance(mode, ast.Constant) and isinstance(mode.value, str)
            and mode.value in ("exec", "eval", "single")):
        return mode.value
    return "exec"


def _newer_grammar_branch(test):
    """Return 'body'/'orelse' for the branch of `test` that runs only beyond 3.9."""
    if (isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1
            and isinstance(test.left, ast.Attribute) and test.left.attr == "version_info"
            and isinstance(test.left.value, ast.Name) and test.left.value.id == "sys"
            and isinstance(test.comparators[0], ast.Tuple) and test.comparators[0].elts
            and all(isinstance(item, ast.Constant) and type(item.value) is int
                    for item in test.comparators[0].elts)):
        version = tuple(item.value for item in test.comparators[0].elts)
        if version >= (3, 10):
            if isinstance(test.ops[0], ast.GtE):
                return "body"
            if isinstance(test.ops[0], ast.Lt):
                return "orelse"
        return None
    if (isinstance(test, ast.Call) and isinstance(test.func, ast.Name)
            and test.func.id == "hasattr" and len(test.args) == 2 and not test.keywords
            and isinstance(test.args[0], ast.Name) and test.args[0].id == "ast"
            and isinstance(test.args[1], ast.Constant)
            and test.args[1].value in NEWER_GRAMMAR_AST_NODES):
        return "body"
    return None


def _asserts_syntax_error(expression):
    return (isinstance(expression, ast.Call) and isinstance(expression.func, ast.Attribute)
            and expression.func.attr == "assertRaises"
            and isinstance(expression.func.value, ast.Name) and expression.func.value.id == "self"
            and len(expression.args) == 1 and not expression.keywords
            and isinstance(expression.args[0], ast.Name)
            and expression.args[0].id == "SyntaxError")


def _behind_formal_grammar_gate(node, parents):
    child = node
    while child in parents:
        parent = parents[child]
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda,
                               ast.GeneratorExp)):
            # A deferred body (including a lazily consumed generator) may run
            # outside any gate seen here.
            return False
        if (isinstance(parent, (ast.With, ast.AsyncWith))
                and any(child is statement for statement in parent.body)
                and any(_asserts_syntax_error(item.context_expr) for item in parent.items)):
            return True
        if isinstance(parent, (ast.If, ast.IfExp)):
            branch = _newer_grammar_branch(parent.test)
            body = parent.body if isinstance(parent, ast.If) else [parent.body]
            orelse = parent.orelse if isinstance(parent, ast.If) else [parent.orelse]
            if ((branch == "body" and any(child is part for part in body))
                    or (branch == "orelse" and any(child is part for part in orelse))):
                return True
        child = parent
    return False


def ungated_literal_sources_beyond_formal_grammar(paths, floor=FORMAL_SOURCE_FEATURE_VERSION):
    """Return sorted ``name:line`` of ungated literal parse sources the floor rejects.

    AST only: the scanned files are never imported or executed.
    """
    findings = []
    for path in paths:
        path = Path(path)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        parents = {child: node for node in ast.walk(tree)
                   for child in ast.iter_child_nodes(node)}
        bound = collections.defaultdict(list)
        for node in ast.walk(tree):
            if (isinstance(node, ast.Assign) and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)):
                bound[node.targets[0].id].append(node.value)
        for node in ast.walk(tree):
            mode = _source_parse_call_mode(node)
            if mode is None or not node.args:
                continue
            argument = node.args[0]
            if isinstance(argument, ast.Name) and len(bound[argument.id]) == 1:
                argument = bound[argument.id][0]
            if not (isinstance(argument, ast.Constant) and isinstance(argument.value, str)):
                continue
            if _behind_formal_grammar_gate(node, parents):
                continue
            try:
                ast.parse(argument.value, filename="<literal>", mode=mode,
                          feature_version=floor)
            except SyntaxError:
                findings.append(f"{path.name}:{node.lineno}")
    return sorted(findings)


class FormalInterpreterLiteralSourceSyntaxTests(unittest.TestCase):
    """Literal sources parsed by tests must parse on the formal full interpreter."""

    def test_detector_flags_only_an_ungated_newer_grammar_literal(self):
        with tempfile.TemporaryDirectory(prefix="formal-literal-source-") as directory:
            sample = Path(directory) / "sample_case.py"
            sample.write_text(
                "import ast, sys\n"
                "NEWER = 'match value:\\n    case other:\\n        pass\\n'\n"
                "OLDER = 'value = 1\\n'\n"
                "def ungated():\n"
                "    ast.parse(NEWER)\n"
                "def gated_by_version():\n"
                "    if sys.version_info >= (3, 10):\n"
                "        ast.parse(NEWER)\n"
                "def gated_by_feature():\n"
                "    return ast.parse(NEWER) if hasattr(ast, 'Match') else None\n"
                "def older_grammar():\n"
                "    compile(OLDER, '<sample>', 'exec')\n"
                "def computed(text):\n"
                "    ast.parse(text)\n",
                encoding="utf-8",
            )
            self.assertEqual(
                ["sample_case.py:5"],
                ungated_literal_sources_beyond_formal_grammar([sample]),
            )

    def test_detector_gate_needs_newer_branch_or_a_syntax_error_assertion(self):
        source = (
            "import ast, sys, unittest\n"
            "NEWER = 'match value:\\n    case other:\\n        pass\\n'\n"
            "def reversed_gate():\n"
            "    if sys.version_info < (3, 10):\n"
            "        ast.parse(NEWER)  # FLAGGED\n"
            "def else_of_newer_gate():\n"
            "    if sys.version_info >= (3, 10):\n"
            "        pass\n"
            "    else:\n"
            "        ast.parse(NEWER)  # FLAGGED\n"
            "def unrelated_probe():\n"
            "    if hasattr(ast, 'Constant'):\n"
            "        ast.parse(NEWER)  # FLAGGED\n"
            "def else_of_older_gate():\n"
            "    if sys.version_info < (3, 10):\n"
            "        pass\n"
            "    else:\n"
            "        ast.parse(NEWER)\n"
            "def newer_node_probe():\n"
            "    if hasattr(ast, 'TryStar'):\n"
            "        ast.parse(NEWER)\n"
            "class SampleCase(unittest.TestCase):\n"
            "    def test_rejected(self):\n"
            "        with self.assertRaises(SyntaxError):\n"
            "            ast.parse(NEWER)\n"
            "    def test_other_exception(self):\n"
            "        with self.assertRaises(ValueError):\n"
            "            ast.parse(NEWER)  # FLAGGED\n"
            "    def test_escapes_the_assertion(self):\n"
            "        with self.assertRaises(SyntaxError):\n"
            "            def later():\n"
            "                ast.parse(NEWER)  # FLAGGED\n"
            "        later()\n"
        )
        expected = [
            f"sample_case.py:{number}"
            for number, line in enumerate(source.splitlines(), 1)
            if line.endswith("# FLAGGED")
        ]
        self.assertEqual(5, len(expected))
        with tempfile.TemporaryDirectory(prefix="formal-literal-gate-") as directory:
            sample = Path(directory) / "sample_case.py"
            sample.write_text(source, encoding="utf-8")
            self.assertEqual(
                sorted(expected),
                ungated_literal_sources_beyond_formal_grammar([sample]),
            )

    def test_detector_gate_does_not_follow_a_deferred_generator(self):
        # f90fb25 / dee0237: a generator expression runs its parse only when
        # consumed, which can happen after the SyntaxError assertion has exited;
        # so a gate seen from inside a generator expression does not hold.
        source = (
            "import ast, unittest\n"
            "NEWER = 'match value:\\n    case other:\\n        pass\\n'\n"
            "class SampleCase(unittest.TestCase):\n"
            "    def test_escapes_through_a_generator(self):\n"
            "        with self.assertRaises(SyntaxError):\n"
            "            pending = (ast.parse(NEWER) for _ in range(1))  # FLAGGED\n"
            "        list(pending)\n"
            "    def test_list_is_consumed_inside(self):\n"
            "        with self.assertRaises(SyntaxError):\n"
            "            [ast.parse(NEWER) for _ in range(1)]\n"
        )
        expected = [
            f"sample_case.py:{number}"
            for number, line in enumerate(source.splitlines(), 1)
            if line.endswith("# FLAGGED")
        ]
        self.assertEqual(1, len(expected))
        with tempfile.TemporaryDirectory(prefix="formal-literal-generator-") as directory:
            sample = Path(directory) / "sample_case.py"
            sample.write_text(source, encoding="utf-8")
            self.assertEqual(expected, ungated_literal_sources_beyond_formal_grammar([sample]))

    def test_literal_parse_sources_fit_the_formal_interpreter_grammar(self):
        self.assertEqual(
            [], ungated_literal_sources_beyond_formal_grammar(sorted(CASES.glob("*.py"))),
        )


class GovernedRepositoryTreeTests(unittest.TestCase):
    """governed_tree_paths is Path.rglob without the runner's non-source roots."""

    RUNTIME_ROOTS = {".git", ".codex", ".agents", "outputs"}

    def runtime(self, relative: str) -> bool:
        first = relative.split("/", 1)[0]
        return first in self.RUNTIME_ROOTS or first.startswith(".codex_tmp")

    def test_runtime_roots_match_the_change_aware_runner_definition(self):
        runner = ast.parse((CASES / "run_related_tests.py").read_text(encoding="utf-8"))
        assigned = [
            node.value for node in runner.body if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "NON_SOURCE_ROOTS"
                    for target in node.targets)
        ]
        self.assertEqual(1, len(assigned))
        self.assertEqual("frozenset", ast.unparse(assigned[0].func))
        runner_roots = frozenset(ast.literal_eval(assigned[0].args[0]))
        self.assertEqual(self.RUNTIME_ROOTS, set(runner_roots))
        self.assertEqual(runner_roots, GOVERNED_TREE_EXCLUDED_ROOTS)

    def test_governed_tree_skips_only_runtime_roots_and_matches_rglob_otherwise(self):
        sources = {
            "top.py": "VALUE = 0\n",
            "DAY0-Prepare/13-unload.py": "VALUE = 1\n",
            "tools/helper.py": "VALUE = 2\n",
            "tools/outputs/nested.py": "VALUE = 3\n",
            "test_cases/test_example.py": "VALUE = 4\n",
        }
        runtime = {
            "outputs/test-diagnostics/download-parent-red-x/http/DAY0-Prepare/13-unload.py":
                "NONSECRET fixture for DAY0-Prepare/13-unload.py\n",
            ".codex/state.py": "not python\n",
            ".agents/agent.py": "not python\n",
            ".codex_tmp-1234/scratch.py": "not python\n",
            ".git/objects/scratch.py": "not python\n",
        }
        with tempfile.TemporaryDirectory(prefix="governed-tree-") as directory:
            root = Path(directory).resolve()
            for relative, text in {**sources, **runtime}.items():
                (root / relative).parent.mkdir(parents=True, exist_ok=True)
                (root / relative).write_text(text, encoding="utf-8")
            (root / "linked-tools").symlink_to(root / "tools", target_is_directory=True)
            (root / "alias.py").symlink_to(root / "tools/helper.py")
            governed = list(governed_tree_paths("*.py", root=root))
            relative = [path.relative_to(root).as_posix() for path in governed]
            self.assertEqual(len(relative), len(set(relative)))
            self.assertEqual(sorted([*sources, "alias.py"]), sorted(relative))
            self.assertEqual(
                sorted(path.relative_to(root).as_posix() for path in root.rglob("*.py")
                       if not self.runtime(path.relative_to(root).as_posix())),
                sorted(relative),
            )

    def test_cache_key_follows_the_root_and_the_exclusions(self):
        key = governed_tree_key(ROOT)
        self.assertEqual(key, governed_tree_key(Path(str(ROOT))))
        self.assertNotEqual(key, governed_tree_key(ROOT / "tools"))
        self.assertIn(GOVERNED_TREE_EXCLUDED_ROOTS, key)
        self.assertIn(GOVERNED_TREE_EXCLUDED_PREFIX, key)


class DiagnosticsDirectoryTests(unittest.TestCase):
    """diagnostics_dir() creates <root>/outputs/test-diagnostics and changes nothing else."""

    def test_creates_the_runtime_parent_in_a_clean_checkout_and_is_idempotent(self):
        with tempfile.TemporaryDirectory(prefix="diagnostics-dir-") as directory:
            root = Path(directory).resolve()
            self.assertFalse(os.path.lexists(root / "outputs"))
            created = diagnostics_dir(root)
            self.assertEqual(root / "outputs" / "test-diagnostics", created)
            self.assertTrue(created.is_dir())
            sentinel = created / "retained-sentinel"
            sentinel.write_bytes(b"independent bytes\n")
            self.assertEqual(created, diagnostics_dir(root))
            self.assertEqual(b"independent bytes\n", sentinel.read_bytes())

    def test_refuses_a_non_directory_without_replacing_it(self):
        with tempfile.TemporaryDirectory(prefix="diagnostics-dir-file-") as directory:
            root = Path(directory).resolve()
            (root / "outputs").mkdir()
            blocker = root / "outputs" / "test-diagnostics"
            blocker.write_bytes(b"not a directory\n")
            with self.assertRaises(FileExistsError):
                diagnostics_dir(root)
            self.assertEqual(b"not a directory\n", blocker.read_bytes())

    def test_default_root_is_this_repository_and_outputs_stays_a_non_source_root(self):
        self.assertEqual(ROOT, inspect.signature(diagnostics_dir).parameters["root"].default)
        self.assertTrue(governed_tree_excluded("outputs"))


if __name__ == "__main__":
    unittest.main()
