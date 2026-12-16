#!/usr/bin/env python3
"""Contracts for the canonical, extensible test-case repository."""

from __future__ import annotations

import ast
import collections
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
from types import SimpleNamespace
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


def repository_test_paths(root: Path) -> list[Path]:
    """Find tests in this checkout, never in an embedded Git checkout."""
    discovered = []
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        directories[:] = [
            name for name in directories
            if name not in {".git", "__pycache__", "99-output-eth",
                            "99-output-ib_nvl", "99-output-p2p",
                            "99-output-ztp"}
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


# v3.1.8 WP-7 (PUB; TEST 2ba0704 adapted, guide :245-:247): a historical S checkout is owned by the
# module that created it and is released at that module's own unittest boundary, after success and
# after failure; nothing it does not own is removed, and each module keeps a fixture of its own.
class HistoricalSFixtureLifecycleContracts(unittest.TestCase):
    """Module-boundary lifetime of the two historical S replay fixtures."""

    HISTORY_PREFIXES = {
        "test_cases.test_public_s_phase_contract": "http-s-direct-history-",
        "test_cases.test_public_s_phase_workflow": "http-s-workflow-history-",
    }
    HISTORY_CASES = {
        "test_cases.test_public_s_phase_contract": (
            "test_cases.test_public_s_phase_contract.PublicSPhaseDirectTests."
            "test_literal_inventory_and_current_reviewed_bytes_are_frozen"
        ),
        "test_cases.test_public_s_phase_workflow": (
            "test_cases.test_public_s_phase_workflow.PublicSPhaseWorkflowTests."
            "test_s_stage_delta_is_exact_and_excludes_deferred_families"
        ),
    }

    def history_modules(self):
        from test_cases import test_public_s_phase_contract, test_public_s_phase_workflow
        return (test_public_s_phase_contract, test_public_s_phase_workflow)

    def test_direct_history_module_cleanup_removes_only_owned_root_and_resets_cache(self):
        for history in self.history_modules():
            with self.subTest(module=history.__name__):
                self.assert_owned_cleanup(history)

    def assert_owned_cleanup(self, history):
        with tempfile.TemporaryDirectory(prefix="history-owner-contract-") as directory:
            parent = Path(directory)
            sentinel = parent / "unrelated-sentinel"
            sentinel.write_bytes(b"independent unrelated bytes\n")
            owner = tempfile.TemporaryDirectory(prefix="owned-history-", dir=parent)
            checkout = Path(owner.name) / "checkout"
            checkout.mkdir()
            (checkout / "owned-sentinel").write_bytes(b"owned fixture\n")
            try:
                with mock.patch.object(history, "_S_HISTORY_TEMP", owner), \
                        mock.patch.object(history, "_S_HISTORY_CHECKOUT", checkout):
                    cleanup = getattr(history, "tearDownModule", None)
                    self.assertTrue(callable(cleanup), "history module must release its owned fixture at module end")
                    cleanup()
                    self.assertFalse(os.path.lexists(owner.name))
                    self.assertIsNone(history._S_HISTORY_TEMP)
                    self.assertIsNone(history._S_HISTORY_CHECKOUT)
                    cleanup()
                    self.assertEqual(b"independent unrelated bytes\n", sentinel.read_bytes())
            finally:
                owner.cleanup()

    def test_direct_history_module_cleanup_failure_remains_visible_with_owner_retained(self):
        for history in self.history_modules():
            with self.subTest(module=history.__name__):
                self.assert_cleanup_failure(history)

    def assert_cleanup_failure(self, history):
        owner = mock.Mock()
        owner.cleanup.side_effect = OSError("independent fixture cleanup refusal")
        checkout = Path("independent-owned-checkout")
        with mock.patch.object(history, "_S_HISTORY_TEMP", owner), \
                mock.patch.object(history, "_S_HISTORY_CHECKOUT", checkout):
            cleanup = getattr(history, "tearDownModule", None)
            self.assertTrue(callable(cleanup), "history cleanup failure must fail the module")
            with self.assertRaisesRegex(OSError, "independent fixture cleanup refusal"):
                cleanup()
            self.assertIs(owner, history._S_HISTORY_TEMP)
            self.assertEqual(checkout, history._S_HISTORY_CHECKOUT)

    def test_module_cleanup_unregisters_the_owner_exit_callback_only_after_cleanup(self):
        for history in self.history_modules():
            with self.subTest(module=history.__name__):
                self.assert_exit_callback_released(history)

    def assert_exit_callback_released(self, history):
        checkout = Path("independent-owned-checkout")
        owner = mock.Mock()
        with mock.patch.object(history, "_S_HISTORY_TEMP", owner), \
                mock.patch.object(history, "_S_HISTORY_CHECKOUT", checkout), \
                mock.patch.object(history, "atexit") as exit_hooks:
            cleanup = getattr(history, "tearDownModule", None)
            self.assertTrue(callable(cleanup), "history module must release its owned fixture at module end")
            cleanup()
            cleanup()
        self.assertEqual(1, owner.cleanup.call_count)
        self.assertEqual([mock.call(owner.cleanup)], exit_hooks.unregister.call_args_list)
        failing = mock.Mock()
        failing.cleanup.side_effect = OSError("independent fixture cleanup refusal")
        with mock.patch.object(history, "_S_HISTORY_TEMP", failing), \
                mock.patch.object(history, "_S_HISTORY_CHECKOUT", checkout), \
                mock.patch.object(history, "atexit") as exit_hooks:
            with self.assertRaisesRegex(OSError, "independent fixture cleanup refusal"):
                history.tearDownModule()
        self.assertEqual([], exit_hooks.unregister.call_args_list,
                         "a cleanup that failed keeps its exit-time retry registered")

    def test_each_history_module_releases_only_its_own_fixture(self):
        contract, workflow = self.history_modules()
        for first, second in ((contract, workflow), (workflow, contract)):
            with self.subTest(released=first.__name__, kept=second.__name__):
                self.assert_only_own_fixture_released(first, second)

    def assert_only_own_fixture_released(self, first, second):
        # The temporary root is the module's real tempfile directory, and it also holds directories
        # named like history fixtures (the other module's prefix and this module's own prefix) that
        # this module does not own: release goes by ownership, never by name (README; guide :246).
        with tempfile.TemporaryDirectory(prefix="history-pair-contract-") as directory:
            parent = Path(directory)
            lookalikes = [parent / (self.HISTORY_PREFIXES[second.__name__] + "sentinel"),
                          parent / (self.HISTORY_PREFIXES[first.__name__] + "foreign")]
            for lookalike in lookalikes:
                (lookalike / "checkout").mkdir(parents=True)
                (lookalike / "checkout" / "not-owned").write_bytes(b"name-alike fixture\n")
            owners = [tempfile.TemporaryDirectory(prefix=self.HISTORY_PREFIXES[module.__name__], dir=directory)
                      for module in (first, second)]
            checkouts = [Path(owner.name) / "checkout" for owner in owners]
            for checkout in checkouts:
                checkout.mkdir()
                (checkout / "owned-sentinel").write_bytes(b"owned fixture\n")
            try:
                with mock.patch.object(tempfile, "tempdir", directory), \
                        mock.patch.object(first, "_S_HISTORY_TEMP", owners[0]), \
                        mock.patch.object(first, "_S_HISTORY_CHECKOUT", checkouts[0]), \
                        mock.patch.object(second, "_S_HISTORY_TEMP", owners[1]), \
                        mock.patch.object(second, "_S_HISTORY_CHECKOUT", checkouts[1]):
                    cleanup = getattr(first, "tearDownModule", None)
                    self.assertTrue(callable(cleanup), "each history module must release its own fixture")
                    cleanup()
                    self.assertFalse(os.path.lexists(owners[0].name))
                    self.assertEqual(b"owned fixture\n", (checkouts[1] / "owned-sentinel").read_bytes())
                    self.assertIs(owners[1], second._S_HISTORY_TEMP)
                    self.assertEqual(checkouts[1], second._S_HISTORY_CHECKOUT)
                    for lookalike in lookalikes:
                        self.assertEqual(b"name-alike fixture\n",
                                         (lookalike / "checkout" / "not-owned").read_bytes(),
                                         "a history module must not remove directories by fixture name")
            finally:
                for owner in owners:
                    owner.cleanup()

    def test_failed_history_checkout_is_released_at_its_own_module_boundary(self):
        for history in self.history_modules():
            with self.subTest(module=history.__name__):
                self.assert_failed_checkout_released(history)

    def assert_failed_checkout_released(self, history):
        # The real historical method runs through unittest's own module handling; only its clone
        # source is replaced by a directory that is not a repository, so the checkout fails after
        # the module has created its owned temporary root.
        case_id = self.HISTORY_CASES[history.__name__]
        prefix = self.HISTORY_PREFIXES[history.__name__]
        suite = unittest.TestLoader().loadTestsFromName(case_id)
        result = unittest.TestResult()
        with tempfile.TemporaryDirectory(prefix="history-boundary-contract-") as directory:
            parent = Path(directory)
            source = parent / "not-a-repository"
            source.mkdir()
            sentinel = parent / "unrelated-sentinel"
            sentinel.write_bytes(b"independent unrelated bytes\n")
            other_prefix = next(value for key, value in self.HISTORY_PREFIXES.items() if key != history.__name__)
            lookalike = parent / (other_prefix + "sentinel") / "checkout"
            lookalike.mkdir(parents=True)
            (lookalike / "not-owned").write_bytes(b"name-alike fixture\n")
            with mock.patch.object(tempfile, "tempdir", directory), \
                    mock.patch.object(history, "ROOT", source), \
                    mock.patch.object(history, "_S_HISTORY_TEMP", None), \
                    mock.patch.object(history, "_S_HISTORY_CHECKOUT", None), \
                    mock.patch.object(history, "atexit") as exit_hooks:
                try:
                    suite.run(result)
                    left = sorted(path.name for path in parent.glob(prefix + "*"))
                    state = (history._S_HISTORY_TEMP, history._S_HISTORY_CHECKOUT)
                finally:
                    if history._S_HISTORY_TEMP is not None:
                        history._S_HISTORY_TEMP.cleanup()
            self.assertEqual(1, result.testsRun)
            self.assertEqual([case_id], [test.id() for test, _trace in result.failures + result.errors])
            self.assertEqual([], left, "the failed module's owned checkout must not outlive its module")
            self.assertEqual((None, None), state)
            self.assertEqual(b"independent unrelated bytes\n", sentinel.read_bytes())
            self.assertEqual(b"name-alike fixture\n", (lookalike / "not-owned").read_bytes(),
                             "a history module must not remove directories by fixture name")
            self.assertEqual([], list(source.iterdir()))
            # The owned root is registered for exit-time cleanup as soon as it exists (before the
            # checkout can fail), and the module boundary unregisters exactly that callback.
            self.assertEqual(1, len(exit_hooks.register.call_args_list))
            (callback,), _keywords = exit_hooks.register.call_args
            self.assertEqual("cleanup", callback.__name__)
            self.assertEqual(parent, Path(callback.__self__.name).parent)
            self.assertTrue(Path(callback.__self__.name).name.startswith(prefix))
            self.assertEqual([mock.call(callback)], exit_hooks.unregister.call_args_list)

    @staticmethod
    def _history_diagnostic_parent():
        area = ROOT / "outputs/test-diagnostics"
        token = os.environ.get("HTTP_TEST_S_HISTORY_LEAF")
        if token is None:
            area.mkdir(parents=True, exist_ok=True)
            return area
        # The managed runner precreates only this run's private directory, not
        # a different source checkout; the original replay still runs in ROOT.
        if len(token) != 32 or any(c not in "0123456789abcdef" for c in token):
            raise ValueError("invalid S history diagnostic token")
        leaf = area / ("s-history-" + token)
        st = leaf.lstat()
        if (leaf != leaf.resolve(strict=True) or not leaf.is_dir()
                or st.st_uid != os.geteuid() or st.st_mode & 0o7777 != 0o700):
            raise ValueError("not an owned S history diagnostic directory")
        return leaf

    def test_real_history_replays_then_canonical_scan_in_one_process_with_tree_local_tmpdir(self):
        ledger = ROOT / "test_cases/script_test_approved_hashes.json"
        before = ledger.read_bytes()
        child = '''
import unittest
from test_cases import test_public_s_phase_contract as history
from test_cases import test_public_s_phase_workflow as workflow
ids = [
    "test_cases.test_public_s_phase_contract.PublicSPhaseDirectTests.test_literal_inventory_and_current_reviewed_bytes_are_frozen",
    "test_cases.test_public_s_phase_contract.PublicSPhaseDirectTests.test_s_manifest_has_exact_forward_and_reverse_closure",
    "test_cases.test_public_s_phase_workflow.PublicSPhaseWorkflowTests.test_s_stage_delta_is_exact_and_excludes_deferred_families",
    "test_cases.test_test_case_repository.TestCaseRepositoryTests.test_all_repository_regressions_live_in_canonical_directory",
]
suite = unittest.defaultTestLoader.loadTestsFromNames(ids)
result = unittest.TextTestRunner(verbosity=2).run(suite)
cleared = all(module._S_HISTORY_TEMP is None and module._S_HISTORY_CHECKOUT is None
              for module in (history, workflow))
print("MODULE_HISTORY_CACHE_CLEARED=" + str(cleared))
raise SystemExit(0 if result.wasSuccessful() and cleared else 1)
'''
        area = self._history_diagnostic_parent()
        with tempfile.TemporaryDirectory(prefix="history-canonical-workflow-", dir=area) as directory:
            env = dict(os.environ, TMPDIR=directory, PYTHONPYCACHEPREFIX=str(Path(directory) / "pyc"))
            result = subprocess.run([sys.executable, "-B", "-c", child], cwd=ROOT,
                                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, check=False, timeout=300)
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)
            self.assertIn("MODULE_HISTORY_CACHE_CLEARED=True", result.stdout)
            self.assertIn("Ran 4 tests in", result.stderr)
            self.assertTrue(result.stderr.rstrip().endswith("OK"), result.stderr)
            self.assertEqual([], list(Path(directory).glob("http-s-direct-history-*")))
            self.assertEqual([], list(Path(directory).glob("http-s-workflow-history-*")))
        self.assertEqual(before, ledger.read_bytes())

    def test_reentered_history_modules_in_another_order_rebuild_and_release_their_own_fixtures(self):
        # Workflow, then contract (two cases), then workflow again (two cases) in one process: each entry builds a
        # fixture of its own exactly once and its later cases reuse it, the previous module's fixture
        # is already gone when the next one is built, and the tree-local TMPDIR holds no test file
        # afterwards. The canonical denominator check alone cannot see a leftover in DEV, whose scan
        # skips embedded checkouts; the stray-test, cache and leftover assertions are the ones that do.
        ledger = ROOT / "test_cases/script_test_approved_hashes.json"
        before = ledger.read_bytes()
        child = '''
import json
import os
from pathlib import Path
import unittest
from test_cases import test_public_s_phase_contract as contract
from test_cases import test_public_s_phase_workflow as workflow
from test_cases.test_test_case_repository import ROOT, repository_test_paths

created = []
calls = []
for module in (contract, workflow):
    def record(module=module, original=module._historical_s_checkout):
        fresh = module._S_HISTORY_CHECKOUT is None
        owner = module._S_HISTORY_TEMP
        checkout = original()
        calls.append({
            "module": module.__name__,
            "root": module._S_HISTORY_TEMP.name,
            "built": module._S_HISTORY_TEMP is not owner,
        })
        if fresh:
            created.append({
                "module": module.__name__,
                "root": module._S_HISTORY_TEMP.name,
                "others_alive": [row["root"] for row in created if os.path.lexists(row["root"])],
            })
        return checkout
    module._historical_s_checkout = record
denominator = sorted(str(path) for path in repository_test_paths(ROOT))
ids = [
    "test_cases.test_public_s_phase_workflow.PublicSPhaseWorkflowTests.test_s_stage_delta_is_exact_and_excludes_deferred_families",
    "test_cases.test_public_s_phase_contract.PublicSPhaseDirectTests.test_s_manifest_has_exact_forward_and_reverse_closure",
    "test_cases.test_public_s_phase_contract.PublicSPhaseDirectTests.test_literal_inventory_and_current_reviewed_bytes_are_frozen",
    "test_cases.test_public_s_phase_workflow.PublicSPhaseWorkflowTests.test_s_stage_delta_is_exact_and_excludes_deferred_families",
    "test_cases.test_public_s_phase_workflow.PublicSPhaseWorkflowTests.test_committed_s_tree_has_exact_partition_and_no_forbidden_entries",
]
suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in ids)
result = unittest.TextTestRunner(verbosity=2).run(suite)
print("HISTORY_LIFECYCLE=" + json.dumps({
    "ok": result.wasSuccessful(),
    "created": created,
    "calls": calls,
    "denominator_kept": denominator == sorted(str(path) for path in repository_test_paths(ROOT)),
    "stray_tests": sorted(str(path) for path in Path(os.environ["TMPDIR"]).rglob("test_*.py")),
    "cleared": [module._S_HISTORY_TEMP is None and module._S_HISTORY_CHECKOUT is None
                for module in (contract, workflow)],
}, sort_keys=True))
'''
        area = self._history_diagnostic_parent()
        with tempfile.TemporaryDirectory(prefix="history-reentry-workflow-", dir=area) as directory:
            env = dict(os.environ, TMPDIR=directory, PYTHONPYCACHEPREFIX=str(Path(directory) / "pyc"))
            result = subprocess.run([sys.executable, "-B", "-c", child], cwd=ROOT,
                                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, check=False, timeout=300)
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)
            lines = [line for line in result.stdout.splitlines() if line.startswith("HISTORY_LIFECYCLE=")]
            self.assertEqual(1, len(lines), result.stdout + result.stderr)
            report = json.loads(lines[0].split("=", 1)[1])
            contract, workflow = (module.__name__ for module in self.history_modules())
            self.assertEqual([workflow, contract, workflow], [row["module"] for row in report["created"]],
                             "every module entry must build a fixture of its own")
            self.assertEqual(3, len({row["root"] for row in report["created"]}))
            self.assertEqual([[], [], []], [row["others_alive"] for row in report["created"]],
                             "the previous module's fixture must be released before the next module runs")
            self.assertEqual([workflow, contract, contract, workflow, workflow],
                             [row["module"] for row in report["calls"]])
            self.assertEqual([True, True, False, True, False], [row["built"] for row in report["calls"]],
                             "a module entry builds its historical checkout once and its later cases reuse it")
            self.assertEqual(report["calls"][1]["root"], report["calls"][2]["root"])
            self.assertEqual(report["calls"][3]["root"], report["calls"][4]["root"])
            self.assertEqual([], report["stray_tests"])
            self.assertTrue(report["denominator_kept"])
            self.assertEqual([True, True], report["cleared"])
            self.assertTrue(report["ok"], result.stderr)
            self.assertEqual([], list(Path(directory).glob("http-s-*-history-*")))
        self.assertEqual(before, ledger.read_bytes())


class Version314RegistrationTests(unittest.TestCase):
    """r521 §5.1/5.2/9.5 and the accepted package specs: mapping, not product revalidation."""

    # Formal public ancestor; its manifest is byte-identical to the private synthesis base.
    BASE = "50ad1700c5e5675a06c413aa699c7c0e72803289"
    INITIAL = "infiniband/bringup/xdr-initial-setup/initial-setup.py"
    # Private rehearsal ledger; A.2/A.5 approval remains separate. The exact
    # retired literal names below are independently bound to 8655bec (57),
    # 007b831, a88b578 and the B5→A6 archive, not read from the manifest.
    R1_RETIRED_MODULES = {
        'test_cases.test_ibsw225_access_recovery',
        'test_cases.test_ibsw225_cooperative_pipeline',
        'test_cases.test_ibsw225_delayed_owned_exit_witness',
        'test_cases.test_ibsw225_device_globs',
        'test_cases.test_ibsw225_input_isolation',
        'test_cases.test_ibsw225_known_hosts',
        'test_cases.test_ibsw225_os_alternatives',
        'test_cases.test_ibsw225_os_canary_coverage',
        'test_cases.test_ibsw225_three_component_workflow',
        'test_cases.test_ibsw3_cpld_os22_template_gate',
        'test_cases.test_ibsw3_main_transfer_choice',
        'test_cases.test_ibsw3_native_bios_bridge',
        'test_cases.test_ibsw3_native_borrow_hybrid_provenance',
        'test_cases.test_ibsw3_native_borrow_phase_boundary',
        'test_cases.test_ibsw3_native_cpld_bridge',
        'test_cases.test_ibsw3_native_foreign_probe_regression',
        'test_cases.test_ibsw3_native_os_manager_workflow',
        'test_cases.test_ibsw3_native_probe_target_query_stop',
        'test_cases.test_ibsw3_native_scp_cli_borrow_capability',
        'test_cases.test_ibsw3_native_scp_launch_context',
        'test_cases.test_ibsw3_native_scp_no_write_capability',
        'test_cases.test_ibsw3_native_source_preflight_workflow',
        'test_cases.test_ibsw3_scp_download_display',
        'test_cases.test_ibsw3_scp_empty_wire_shell_boundary',
        'test_cases.test_ibsw3_scp_native_declaration_capability',
        'test_cases.test_ibsw3_scp_parent_cleanup_boundary',
        'test_cases.test_ibsw3_scp_parent_content_owner',
        'test_cases.test_ibsw3_scp_parent_source_binding',
        'test_cases.test_ibsw3_scp_probe_api_python_model',
        'test_cases.test_ibsw3_scp_probe_shared_hold',
        'test_cases.test_ibsw3_scp_provider_absent',
        'test_cases.test_ibsw3_scp_provider_cache',
        'test_cases.test_ibsw3_scp_provider_close',
        'test_cases.test_ibsw3_scp_provider_source',
        'test_cases.test_ibsw3_scp_request_cpld_sources',
        'test_cases.test_ibsw3_scp_scope_request_content',
        'test_cases.test_ibsw3_scp_source_api_close',
        'test_cases.test_ibsw3_scp_source_api_python_model',
        'test_cases.test_ibsw3_scp_source_binding',
        'test_cases.test_ibsw3_scp_source_cli_prompt_binding',
        'test_cases.test_ibsw3_scp_source_constructor_semantics',
        'test_cases.test_ibsw3_scp_source_dependency_faults',
        'test_cases.test_ibsw3_scp_source_factory_provenance',
        'test_cases.test_ibsw3_scp_source_probe_channel',
        'test_cases.test_ibsw3_scp_stage_constructor',
        'test_cases.test_ibsw3_scp_stage_durability',
        'test_cases.test_ibsw3_scp_stage_scope',
        'test_cases.test_ibsw3_scp_stdout_packet_direct',
        'test_cases.test_ibsw3_stdin_owned_cpld_protocol',
        'test_cases.test_ibsw3_transfer_method_selector',
        'test_cases.test_ibsw_upgrade_usability',
        'test_cases.test_ibsw_upgrade_usability_workflow',
        'test_cases.test_ibsw225_flat_tools_layout',
        'test_cases.test_ibsw225_genuine_fixture_discovery_contract',
        'test_cases.test_ibsw225_http_initializer_guard_protocol',
        'test_cases.test_ibsw225_runtime_bootstrap_identity',
        'test_cases.test_ibsw3_native_os_canonical_carrier_contract',
        'test_cases.test_native_os_cancel_boundary',
        'test_cases.test_ibsw3_native_scp_landing_docs',
    }
    R1_REMOVED_PATHS = {
        "DAY0-Prepare/template/99-output-ib_nvl/bringup/xdr-upgrade-v2-logs/.gitkeep",
        "infiniband/bringup/xdr-upgrade/HANDOFF-CODEX-TEST.md",
        "infiniband/bringup/xdr-upgrade/requirements.txt",
        "ztp/config/cumulus/template/03-templates-j2/_extra_aaa_users.yaml.j2",
        "tools/ibsw_upgrade_driver.py", "tools/ibsw_upgrade_inputs.py",
        "tools/ibsw_upgrade_pipeline.py", "tools/ibsw_upgrade_scp.py",
    }
    R1_RENAMED_PATHS = {
        "infiniband/bringup/xdr-upgrade/upgrade2.py": "infiniband/bringup/xdr-upgrade/upgrade.py",
        "infiniband/bringup/xdr-upgrade/ibsw-v2-check.sh": "infiniband/bringup/xdr-upgrade/ibsw-check.sh",
        "tools/ibsw_v2_device.py": "tools/ibsw_device.py",
        "test_cases/ibsw_v2_switch_sim.py": "test_cases/ibsw_switch_sim.py",
        # WP6: sixteen explicit moves from the pre-move source contract.
        "ztp/config_sync_authority.py": "ztp/tools/config_sync_authority.py",
        "ztp/dhcp_runtime_inventory.py": "ztp/tools/dhcp_runtime_inventory.py",
        "ztp/dynamic_air_inventory.py": "ztp/tools/dynamic_air_inventory.py",
        "ztp/environment_probe.py": "ztp/tools/environment_probe.py",
        "ztp/nvue_normalizer.py": "ztp/tools/nvue_normalizer.py",
        "ztp/config/topology_rules.py": "ztp/tools/topology_rules.py",
        "ztp/config/ib_topology_provenance.py": "ztp/tools/ib_topology_provenance.py",
        "ztp/backup/_bounded_process.py": "ztp/tools/_bounded_process.py",
        "ztp/backup/_bounded_process_launcher.py": "ztp/tools/_bounded_process_launcher.py",
        "ztp/optimize/sample_links.py": "ztp/tools/sample_links.py",
        "monitor/collection_ufm_run_binding.py": "monitor/tools/collection_ufm_run_binding.py",
        "monitor/collection_v2_emitter.py": "monitor/tools/collection_v2_emitter.py",
        "monitor/dot_to_html.py": "monitor/tools/dot_to_html.py",
        "monitor/issue_tracker_activity_source.py": "monitor/tools/issue_tracker_activity_source.py",
        "monitor/switch_collection_gate.py": "monitor/tools/switch_collection_gate.py",
        "monitor/issue_tracker_cycle_source.py": "monitor/tools/issue_tracker_cycle_source.py",
    }
    R1_RENAMED_MODULES = {
        "test_cases.test_ibsw_v2_device": "test_cases.test_ibsw_device",
        "test_cases.test_ibsw_v2_device_scripts": "test_cases.test_ibsw_device_scripts",
        "test_cases.test_ibsw_v2_entry": "test_cases.test_ibsw_entry",
        "test_cases.test_ibsw_v2_hostname_identity": "test_cases.test_ibsw_hostname_identity",
        "test_cases.test_ibsw_v2_workflow": "test_cases.test_ibsw_workflow",
    }
    R1_REMOVED_REGISTRATIONS = {
        "ibsw3-scp-declaration-related", "ibsw3-scp-request-content-related", "ibsw3-source-stage-related",
        "ibsw3_local_stage_source_scope_direct", "ibsw3_scp_declaration_only_direct",
        "ibsw3_scp_request_content_scope_direct", "ibsw3_scp_source_receiver_direct",
        "ibsw3_local_scope_package_source_companion_workflow", "ibsw3_scp_declaration_request_shell_hold_workflow",
        "ibsw3_scp_original_request_content_companion_workflow", "ibsw3_scp_source_key_endpoint_workflow",
    }
    # WP-3 (H2), OD-2=A: the original 11 direct and 9 workflow registrations
    # retire at the release-wide A.5. Preserve the independent A6 exceptions.
    H2_RETIRED_IDS = frozenset({
        # test_rules
        "f01_project_public_keys_and_auth_refusal_direct", "f01_dependency_identity_direct",
        "f01_stage_syntax_direct", "f01_staging_source_owner_direct", "f01_original_sftp_staging_direct",
        "f01_restored_direct_ipv4_identity_direct", "f01_initial_setup_and_generation_direct",
        "ufm_input_discovery_direct", "ufm_collection_contract_direct", "ufm_jump_transport_direct",
        "ufm_identity_binding_direct",
        # workflows (the typed-argv one keeps one real script, so its rewritten test moves to a direct rule)
        "f01_real_password_durable_backup_apply_fresh_key", "f01_real_input_builder_syntax_original_child",
        "f01_original_held_source_owner_input", "f01_real_local_sftp_staging_protocol",
        "f01_restored_direct_ipv4_input_identity_three_reads", "f01_initial_setup_real_input_to_private_generation",
        "ufm_readonly_discovery_from_inventory_and_leases", "ufm_jump_transport_day0_typed_argv_boundary",
        "ufm_identity_binding_from_inventory_and_transport",
    })
    R1_RENAMED_RULES = {
        "ibsw225_schedule_pipeline_direct": "ibsw_upgrade_schedule_direct",
        "ibsw_v2_device_direct": "ibsw_device_direct",
    }
    R1_DORMANT_SUPPORT = {
        "test_cases/fixtures/native-cpld-template-pre-os22.sh.txt",
        "test_cases/fixtures/native-cpld-template-with-os22.sh.txt",
        "test_cases/ibsw3_scp_cpld_test_isolation.py", "test_cases/ibsw3_scp_request_test_isolation.py",
        "test_cases/ibsw3_scp_test_isolation.py", "test_cases/native_bios_flow.py",
        "test_cases/native_bios_physical_io.py", "test_cases/scp_foreign_probe_fixture.py",
        "test_cases/scp_main_selector_fixture.py", "test_cases/scp_native_cli_fixture_v2.py",
        "test_cases/scp_native_source_preflight_fixture.py", "test_cases/scp_stdin_cpld_protocol_fixture.py",
    }
    R1_SIM_CONSUMERS = (
        "test_ibsw_device", "test_ibsw_entry", "test_ibsw_upgrade_canary_routes_workflow",
        "test_ibsw_upgrade_connection_drops", "test_ibsw_upgrade_connection_drops_workflow",
        "test_ibsw_upgrade_layout_independence_workflow", "test_ibsw_workflow",
        "test_native_cpld_safe_image_fail_closed",
    )
    R1_EXACT_SUPPORT = {
        "test_cases/fixtures/ibsw-a6-historical-project-pointer.v1.txt":
            "test_project_pointer_contract test_native_display_source_inverse test_native_os_source_inverse "
            "test_ibsw225_runtime_source_manifest_contract",
        "test_cases/fixtures/ibsw-a6-native34-provider-prefix.v1.txt": "test_ibsw225_runtime_source_manifest_contract",
        "test_cases/fixtures/ibsw-a6-project-pointer-data.v1.txt":
            "test_project_pointer_contract test_native_display_source_inverse test_native_os_source_inverse "
            "test_ibsw225_runtime_source_manifest_contract",
        "test_cases/fixtures/ibsw-a6-ready-display.spans.txt":
            "test_native_display_source_inverse test_ibsw225_runtime_source_manifest_contract",
        "test_cases/fixtures/ibsw-a6-source-inverse.spans.txt": "test_ibsw_upgrade_layout_independence",
        "test_cases/fixtures/ibsw-a6-u2-pipeline-history.v1.txt":
            "test_native_os_source_inverse test_ibsw225_runtime_source_manifest_contract",
        "test_cases/ibsw225_fixture_support/historical_project_pointer_data.py":
            "test_project_pointer_contract test_native_display_source_inverse test_native_os_source_inverse "
            "test_ibsw225_runtime_source_manifest_contract",
        "test_cases/ibsw_linux_fixture_tools.py": " ".join(
            R1_SIM_CONSUMERS + ("test_ibsw_device_scripts", "test_troot_checkscript_env_control")),
        "test_cases/ibsw_upgrade_runtime_fixture.py":
            "test_ibsw_hostname_identity test_ibsw_upgrade_entry_runtime test_ibsw_upgrade_project_inventory_workflow "
            "test_ibsw_upgrade_runtime_lock_workflow test_ibsw_upgrade_unversioned_workflow "
            "test_initial_setup_linux_hostname_workflow test_project_pointer_entry_workflow",
        "test_cases/native_v2_source_cohort.py": "test_ibsw225_runtime_source_manifest_contract",
        # File/PTY vector only: direct importers plus the tests borrowing those worlds.
        "test_cases/initial_setup_public_workflow_vector.py":
            "test_eth_jump_transport_contract test_ibsw225_managed_outer_guard_workflow "
            "test_initial_setup_bare_expiry_readonly test_initial_setup_bringup_results "
            "test_initial_setup_bringup_results_workflow test_initial_setup_cache_admission_mode_auto_workflow "
            "test_initial_setup_cache_admission_output test_initial_setup_comma_interfaces_workflow "
            "test_initial_setup_config_mode test_initial_setup_credentials_fd_workflow "
            "test_initial_setup_direct_observers test_initial_setup_direct_transport "
            "test_initial_setup_direct_transport_workflow test_initial_setup_explicit_consumer_context "
            "test_initial_setup_ib_phase_protocol test_initial_setup_identity_and_backup "
            "test_initial_setup_initial_closed_facts test_initial_setup_jump_gate test_initial_setup_jump_sessions "
            "test_initial_setup_jump_unreachable_workflow test_initial_setup_key_receipt_workflow "
            "test_initial_setup_linux_hostname_workflow test_initial_setup_login_path_workflow "
            "test_initial_setup_main_caller_precommit test_initial_setup_main_profile_custody "
            "test_initial_setup_managed_merge_contract test_initial_setup_management_stage_roles "
            "test_initial_setup_network_diagnostics test_initial_setup_oob_spine_main test_initial_setup_pending_diff "
            "test_initial_setup_replace_workflow test_initial_setup_strict_stage_skeleton "
            "test_initial_setup_target_credentials_workflow test_initial_setup_target_outcome_summary "
            "test_initial_setup_target_password_policy test_initial_setup_worker_queue "
            "test_req10b_global_link_workflow test_req10b_services_keys_workflow",
    }
    R1_V2_PIN_SUPPORT_IMPACT = (
        "test_cases/module_loader.py", "test_cases/native_cpld_physical_io.py",
        "test_cases/native_cpld_safe_image.py", "test_cases/native_os_safe_image.py",
    )
    R1_V2_PIN_ADDITIONAL_DIRECT = (
        "tools/ib_bringup_runtime_guard.py", "tools/ibsw_upgrade_access.py",
        "tools/ibsw_upgrade_observer.py", "tools/ibsw_upgrade_schedule.py",
        "tools/project_contract.py", "tools/ssh_key_preparation.py",
    )
    R1_MODULE_ROLES = (
        ("ibsw225-canonical-runtime", "w1", "test_ibsw225_runtime_source_manifest_contract"),
        ("fleet-upgrade-v2", "w1", "test_ibsw_device test_ibsw_device_scripts test_ibsw_entry "
         "test_ibsw_hostname_identity test_ibsw_upgrade_retirement test_ibsw_upgrade_schedule "
         "test_ibsw_upgrade_unversioned_workflow test_ibsw_workflow"),
        ("repository-governance", "w0", "test_device_selector_census"),
        ("monitoring-collection", "w0", "test_backup_dialog_clear test_config_sync_sort_metadata "
         "test_cron_device_selection test_cron_device_selection_workflow"),
        ("configuration-generation", "w1", "test_hostname_rules_ztp_inputs"),
        ("configuration-generation", "w3", "test_mac_entry_points_workflow"),
        ("monitoring-collection", "w3", "test_mini_target_producer_workflow test_monitor_hostname_rules"),
        ("issue-tracker-sync", "w4", "test_switch_status_hostname_workflow"),
        ("deployment-runtime", "w4", "test_ufm_hostname_rules test_ufm_node_selection"),
        # v3.1.8 MZTP and MON-HTML specs own these primary memberships.
        ("monitoring-collection", "w4", "test_worker_status_publication test_ztp_sort_restore_headers"),
    )
    DIRECT = {
        "initial_setup_jump_sessions_direct": ([INITIAL], ["test_initial_setup_jump_sessions"]),
        "initial_setup_jump_gate_direct": ([INITIAL], ["test_initial_setup_jump_gate"]),
        "initial_setup_ipv4_readiness_direct": ([INITIAL, "tools/login_path.py"], ["test_initial_setup_ipv4_readiness"]),
        "login_path_direct": (["tools/login_path.py"], ["test_login_path"]),
        "initial_setup_host_key_refresh_direct": ([INITIAL], ["test_initial_setup_host_key_refresh"]),
        "helper_scripts_direct": (["*/helper-*"], ["test_all_script_entrypoints"]),
    }
    APPEND_DIRECT = {
        "ibsw225_entry_render_component_direct": ["test_ibsw_upgrade_layout_independence"],
        "ibsw_v2_entry_direct": ["test_ibsw_upgrade_entry_runtime"],
        "fleet_engine_direct": ["test_ibsw_upgrade_entry_runtime", "test_fleet_canary_routes"],
        "ibsw_device_direct": ["test_ibsw_upgrade_entry_runtime", "test_ibsw_upgrade_connection_drops",
                                  "test_fleet_canary_routes", "test_troot_checkscript_env_control"],
        "fleet_ssh_direct": ["test_ibsw_upgrade_connection_drops"],
    }
    WORKFLOWS = {
        "initial_setup_jump_sessions_handoff": (["DAY0-Prepare/01-a-setup.py", INITIAL],
                                                ["test_initial_setup_jump_sessions"]),
        "initial_setup_jump_multiplex_and_unreachable": (
            [INITIAL, "ztp/config/cumulus/template/90-c2-generate_configs.py"],
            ["test_initial_setup_jump_unreachable_workflow"]),
        "initial_setup_host_key_refresh": (
            ["ztp/tools/config_sync_authority.py", INITIAL, "tools/login_path.py",
             "tools/hostname_ranges.py", "tools/device_identity.py"],
            ["test_initial_setup_host_key_refresh_workflow"]),
        "helper_scripts_with_initial_setup": (["*/helper-*", INITIAL], ["test_all_script_entrypoints"]),
        "ibsw_upgrade_project_inventory": (
            ["infiniband/bringup/xdr-upgrade/upgrade.py", "tools/inventory_subset.py",
             "tools/device_identity.py", "tools/project_contract.py"],
            ["test_ibsw_upgrade_project_inventory_workflow"]),
        "operator_identity_sealed_environment_transport": (
            ["tools/operator_identity.py", "tools/credentials_fd.py"], ["test_operator_identity"]),
    }
    APPEND_WORKFLOWS = {
        "ibsw_v2_upgrade_flow": ["test_ibsw_upgrade_layout_independence_workflow",
                                "test_ibsw_upgrade_connection_drops_workflow",
                                "test_ibsw_upgrade_canary_routes_workflow",
                                "test_ibsw_upgrade_runtime_lock_workflow",
                                "test_troot_checkscript_env_control"],
        "ibsw_v2_same_kernel_guard": ["test_ibsw_upgrade_runtime_lock_workflow"],
    }
    DEPLOYMENT = ["test_initial_setup_jump_sessions", "test_initial_setup_jump_gate",
                  "test_initial_setup_jump_unreachable_workflow", "test_initial_setup_ipv4_readiness",
                  "test_login_path", "test_initial_setup_host_key_refresh",
                  "test_initial_setup_host_key_refresh_workflow"]
    FLEET = ["test_ibsw_upgrade_layout_independence", "test_ibsw_upgrade_layout_independence_workflow",
             "test_ibsw_upgrade_entry_runtime", "test_ibsw_upgrade_project_inventory_workflow",
             "test_ibsw_upgrade_runtime_lock_workflow", "test_ibsw_upgrade_connection_drops",
             "test_ibsw_upgrade_connection_drops_workflow", "test_fleet_canary_routes",
             "test_ibsw_upgrade_canary_routes_workflow", "test_troot_checkscript_env_control"]
    LANES = {
        # A6 independently reviewed canonical rows + v3.1.3 timing weights;
        # retain all five keys so the original alphabetical-order checks stay active.
        "w0": [],
        "w1": [name for name in FLEET if name != "test_troot_checkscript_env_control"],
        "w2": [],
        "w3": [name for name in DEPLOYMENT if name != "test_initial_setup_jump_sessions"]
              + ["test_project_pointer_contract", "test_project_pointer_entry_workflow"],
        "w4": ["test_troot_checkscript_env_control"],
        # v3.1.5 R611 moves this one timing-sensitive module; exact uniqueness stays.
        "wq": ["test_initial_setup_jump_sessions"],
    }

    def setUp(self):
        self.manifest = json.loads((CASES / "script_test_manifest.json").read_text(encoding="utf-8"))
        self.plan = json.loads((CASES / "full_shard_plan.json").read_text(encoding="utf-8"))

    def table(self, name):
        rows = self.manifest[name]
        self.assertEqual(len(rows), len({row["id"] for row in rows}), "registration IDs must be unique")
        return {row["id"]: row for row in rows}

    @staticmethod
    def names(short_names):
        return ["test_cases." + name for name in short_names]

    def r1_project_paths(self, items):
        retired_tests = {name.replace(".", "/") + ".py" for name in self.R1_RETIRED_MODULES}
        dropped = self.R1_REMOVED_PATHS | retired_tests | self.h2_paths
        renamed = self.R1_RENAMED_PATHS | {before.replace(".", "/") + ".py": after.replace(".", "/") + ".py"
                                           for before, after in self.R1_RENAMED_MODULES.items()}
        return list(dict.fromkeys(renamed.get(item, item) for item in items if item not in dropped))

    def r1_project_tests(self, items):
        return list(dict.fromkeys(self.R1_RENAMED_MODULES.get(item, item)
                                  for item in items if item not in self.R1_RETIRED_MODULES and item not in self.h2_tests))

    def r1_project_path_rules(self, historic_rules):
        """Independent ordered historic rules + fixed R1 exceptions; no manifest-derived expected rows."""
        result = []
        for prior in historic_rules:
            projected = dict(prior, paths=self.r1_project_paths(prior["paths"]))
            if "tests" in prior:
                projected["tests"] = self.r1_project_tests(prior["tests"])
            locations = projected["paths"]
            if locations == ["test_cases/ibsw_switch_sim.py"]:
                projected["tests"] = self.names(self.R1_SIM_CONSUMERS)
            elif locations == ["test_cases/fixtures/mac_spellings.tsv"]:
                projected["tests"] += self.names(("test_cron_inventory_identity", "test_cron_mac_rule_workflow",
                                                   "test_ibsw_upgrade_unversioned_workflow",
                                                   "test_mac_entry_points_workflow"))
            elif "infiniband/bringup/xdr-upgrade/README.md" in locations and not projected.get("tests"):
                projected = {"paths": ["infiniband/bringup/xdr-upgrade/README.md", "infra/dependencies.json"],
                             "tests": self.names(["test_ibsw_upgrade_retirement"])}
            elif "test_cases/native_bios_safe_image.py" in locations and not projected.get("tests"):
                result.append({"paths": ["test_cases/native_bios_isolation.py"],
                               "tests": self.names(["test_native_cpld_safe_image_fail_closed"])})
                result.append({"paths": ["test_cases/native_bios_safe_image.py", "test_cases/native_bios_stub_sources.py"],
                               "tests": self.names(["test_project_pointer_contract", "test_native_cpld_safe_image_fail_closed"])})
            if projected["paths"] and (projected.get("tests") or projected.get("full_suite")):
                result.append(projected)
            else:
                dormant = [path for path in locations if path in self.R1_DORMANT_SUPPORT]
                if dormant:
                    result.append({"paths": dormant, "full_suite": True})
        for path, use in sorted(self.R1_EXACT_SUPPORT.items()):
            result.append({"paths": [path], "tests": self.names(use.split())})
        result.append({"paths": list(self.R1_V2_PIN_SUPPORT_IMPACT),
                       "tests": self.names(["test_ibsw225_runtime_source_manifest_contract"])})
        return result

    def test_r1_rehearsal_keeps_exact_primary_lane_and_fixture_consumer_bindings(self):
        roles = self.table("test_suites")
        phase_a = self.plan["phase_a"]
        for suite, lane, modules in self.R1_MODULE_ROLES:
            for module in self.names(modules.split()):
                with self.subTest(module=module):
                    self.assertEqual([suite], [name for name, row in roles.items() if module in row["tests"]])
                    owners = [row["lane"] for row in phase_a if module in row["units"]]
                    self.assertEqual([lane], owners)
                    self.assertNotIn(module, self.plan["phase_b"]["units"])
        for path, users in self.R1_EXACT_SUPPORT.items():
            with self.subTest(support=path):
                self.assertEqual(1, self.manifest["tracked_support"].count(path))
                self.assertEqual([{"paths": [path], "tests": self.names(users.split())}],
                                 [r for r in self.manifest["path_rules"] if r["paths"] == [path]])
        self.assertEqual({"id": "ibsw_upgrade_schedule_direct", "paths": ["tools/ibsw_upgrade_schedule.py"],
                          "tests": self.names(["test_ibsw_upgrade_schedule"])},
                         self.table("test_rules")["ibsw_upgrade_schedule_direct"])
        self.assertEqual({"id": "a6_v2_reused_source_pins_direct", "paths": list(self.R1_V2_PIN_ADDITIONAL_DIRECT),
                          "tests": self.names(["test_ibsw225_runtime_source_manifest_contract"])},
                         self.table("test_rules")["a6_v2_reused_source_pins_direct"])

    def test_new_production_canonical_paths_and_helper_exception_are_registered(self):
        # Approved r521 :1252; AGENTS helper exception; filesystem is an independent canonical oracle.
        for path in ("tools/login_path.py", "infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.sh"):
            with self.subTest(path=path):
                self.assertEqual(path, self.manifest["scripts"].get(path))
                self.assertTrue((ROOT / path).is_file())
                self.assertEqual(path, (ROOT / path).resolve(strict=True).relative_to(ROOT.resolve()).as_posix())
        index = subprocess.check_output(["git", "-C", str(ROOT), "ls-files", "-s"], text=True)
        for line in index.splitlines():
            metadata, path = line.split("\t", 1)
            if metadata.split()[0] != "120000" or Path(path).suffix not in {".py", ".sh"}:
                continue
            if path_disposition(path) != "production":
                continue
            with self.subTest(release_alias=path):
                canonical = (ROOT / path).resolve(strict=True).relative_to(ROOT.resolve()).as_posix()
                self.assertEqual(canonical, self.manifest["scripts"].get(path))

    def test_required_direct_rules_cover_actual_paths(self):
        # r521 :1253/:1256, plus accepted RV92 test-carrier-only additive mapping.
        rows = self.table("test_rules")
        for identity, (paths, tests) in self.DIRECT.items():
            with self.subTest(rule=identity):
                entry = rows.get(identity, {})
                self.assertTrue(set(paths) <= set(entry.get("paths", [])), "required direct paths missing")
                self.assertTrue(set(self.names(tests)) <= set(entry.get("tests", [])), "required direct tests missing")
        for identity, tests in self.APPEND_DIRECT.items():
            with self.subTest(existing_rule=identity):
                self.assertTrue(set(self.names(tests)) <= set(rows.get(identity, {}).get("tests", [])))

    def test_workflow_members_retain_full_real_producer_consumer_union(self):
        # r521 :1254/:1257/:1258 and original WP3 authority path, never replaced by narrower WP5 list.
        rows = self.table("workflows")
        for identity, (members, tests) in self.WORKFLOWS.items():
            with self.subTest(workflow=identity):
                entry = rows.get(identity, {})
                self.assertTrue(set(members) <= set(entry.get("members", [])), "real producer/consumer member missing")
                self.assertTrue(set(self.names(tests)) <= set(entry.get("tests", [])), "real workflow module missing")
        for identity, tests in self.APPEND_WORKFLOWS.items():
            with self.subTest(existing_workflow=identity):
                self.assertTrue(set(self.names(tests)) <= set(rows.get(identity, {}).get("tests", [])))
        self.assertIn("tools/credentials_fd.py", rows["initial_setup_operator_reexec"]["members"])
        dependency_members = rows["deps_table_to_cron_image_and_code_copies"]["members"]
        self.assertTrue({"infiniband/bringup/xdr-upgrade/upgrade.py", "tools/fleet_ssh.py"} <= set(dependency_members))

    def test_original_entries_are_retained_without_canonical_or_support_changes(self):
        # r521 :1259 retains the ordered base except for the explicit R1 retirement and rename.
        # Read the shared H2 test-oracle literal, not the manifest under test.
        # Do not import unrelated product modules just to get a list of paths.
        source = ast.parse((CASES / "test_change_aware_test_runner.py").read_text(encoding="utf-8"))
        (retired,) = [item.value for item in source.body if isinstance(item, ast.Assign)
                      and any(isinstance(key, ast.Name) and key.id == "RETIRED_UFM_LOCAL_SOURCE_PATHS"
                              for key in item.targets)]
        self.h2_paths = set(ast.literal_eval(retired))
        self.h2_tests = {"test_cases." + Path(path).stem for path in self.h2_paths
                         if path.startswith("test_cases/test_") and path.endswith(".py")}
        raw = subprocess.check_output(["git", "-C", str(ROOT), "show", self.BASE + ":test_cases/script_test_manifest.json"])
        original = json.loads(raw)
        for path, canonical in original["scripts"].items():
            with self.subTest(original_script=path):
                revised = self.r1_project_paths([path])
                if path not in revised:
                    self.assertNotIn(path, self.manifest["scripts"])
                if revised:
                    revised_canonical = self.r1_project_paths([canonical])
                    self.assertEqual(revised_canonical, [self.manifest["scripts"].get(revised[0])])
        # v3.1.5 P050 (r757 §5.1, WP9-SUPPORT-01): keep the original ordered
        # lists exactly, with only this approved helper and its literal rule,
        # then (v3.1.6 A.5) only the three NS source layers listed below.
        # The fourteen original consumers plus the approved WP6/WP8 workflows
        # are independent of the manifest being checked.
        support = "test_cases/initial_setup_jump_fixture.py"
        p050_consumers = [
            "test_cases.test_ibsw225_managed_outer_guard_workflow",
            "test_cases.test_initial_setup_bringup_results_workflow",
            "test_cases.test_initial_setup_credentials_fd_workflow",
            "test_cases.test_initial_setup_host_key_refresh_workflow",
            "test_cases.test_initial_setup_jump_sessions",
            "test_cases.test_initial_setup_offline_main",
            "test_cases.test_initial_setup_oob_spine_main",
            "test_cases.test_initial_setup_operator_reexec",
            "test_cases.test_initial_setup_operator_reexec_workflow",
            "test_cases.test_initial_setup_project_names_workflow",
            "test_cases.test_initial_setup_replace_workflow",
            "test_cases.test_initial_setup_strict_stage_skeleton",
            "test_cases.test_initial_setup_summary_output",
            "test_cases.test_initial_setup_target_credentials_workflow",
            "test_cases.test_initial_setup_worker_queue",
            "test_cases.test_req10b_services_keys_workflow",
        ]
        # v3.1.6 A.5: the NS1/NS2/NS3 exact DATA inverse layers (http dev accepted, NS1 pending 2 /
        # NS3 pending 1 after NS2 pending 3; agentNS1/2/3-manifest-spec.json) each add one tracked
        # support path and its literal rule, appended after P050 in spec file-name order.
        v316_ns_support = [
            "test_cases/ns1_monitor_stop_source_layer.py",
            "test_cases/ns2_load_report_source_layer.py",
            "test_cases/ns3_load_report_source_layer.py",
        ]
        v316_ns_rules = [
            {
                "paths": ["test_cases/ns1_monitor_stop_source_layer.py"],
                "tests": [
                    "test_cases.test_monitor_writer_quiesce_workflow",
                    "test_cases.test_h_graph_local_scope_memo",
                ],
            },
            {
                "paths": ["test_cases/ns2_load_report_source_layer.py"],
                "tests": [
                    "test_cases.test_monitor_writer_quiesce_workflow",
                    "test_cases.test_h_graph_local_scope_memo",
                ],
            },
            {
                "paths": ["test_cases/ns3_load_report_source_layer.py"],
                "tests": [
                    "test_cases.test_monitor_writer_quiesce_workflow",
                    "test_cases.test_h_graph_local_scope_memo",
                ],
            },
        ]
        historic_support = original["tracked_support"] + [support] + v316_ns_support
        # WP-7 release registration: retain full AIR and add the shipped CVT seed in order.
        prefix = "DAY0-Prepare/template/p2p-rules/"
        seeds = ("01-inventory.log", "02-port-mapping.log", "03-splitter.log",
                 "air-template-no-oob.json", "air-template.json", "cvt-template.xlsx", "lldpq-template.dot")
        def seed_rule(names, tests):
            return {"paths": [prefix + name for name in names], "tests": self.names(tests.split())}
        rules = [
            dict(seed_rule(["*"], "test_p2p_selection_contract test_setup_link_spec_contract "
                           "test_upload_package_contract test_deploy_upload_archive test_deployment_writer_lock "
                           "test_ztp_container_runtime test_image_context_safety"), complete_tracked_support=True),
            seed_rule(["01-inventory.log", "02-port-mapping.log", "03-splitter.log"],
                      "test_ib_cvt_project_output test_load_ib_cvt test_p2p_selection_workflow "
                      "test_load_release_transaction"),
            seed_rule(["01-inventory.log", "02-port-mapping.log", "air-template-no-oob.json", "lldpq-template.dot"],
                      "test_xlsx_zero_row_fail_closed test_activate_project_air_contract "
                      "test_req14_active_provenance_workflow test_splitter_profile_breakout_workflow"),
            seed_rule(["02-port-mapping.log"], "test_collection_cycle_worker_contract test_collection_cycle_handoff_workflow"),
            seed_rule(["air-template-no-oob.json", "air-template.json"], "test_project_contracts test_air_retained_servers_contract"),
            seed_rule(["cvt-template.xlsx"], "test_load_ib_cvt test_setup_link_reconcile_contract "
                      "test_p10_unclassified_raw_links test_v5r_page_lock_workflow"),
            seed_rule(["01-inventory.log"], "test_ztp_release_core_review test_topology_consistency "
                      "test_air_retained_servers_contract"),
            seed_rule(["03-splitter.log", "air-template.json"], "test_ztp_release_core_review"),
            seed_rule(["air-template-no-oob.json"], "test_ztp_release_core_review test_topology_consistency "
                      "test_generation_input_binding_workflow"),
            seed_rule(["lldpq-template.dot"], "test_ztp_release_core_review test_generation_input_binding_workflow"),
            # Initial project setup copies missing seed files; this is distinct from parsing each format.
            seed_rule(seeds, "test_project_link_inputs_workflow test_activate_project_air_workflow "
                      "test_activate_project_readers_workflow test_activate_project_services_workflow "
                      "test_activate_project_status_workflow test_activate_project_unsetup_workflow "
                      "test_independent_ib_csv_workflow"),
            {"paths": ["test_cases/fixtures/nvos-25.02.8008-system-version.txt"],
             "tests": ["test_cases.test_helper_info_collect_full"]},
        ]
        img_catalog = "tools/os-image-sources.json"
        page_guard = "test_cases/v5r_converter_launch_guard.py"
        self.assertEqual(self.r1_project_paths(historic_support) + sorted(self.R1_EXACT_SUPPORT)
                         + [prefix + n for n in seeds] + [img_catalog, page_guard],
                         self.manifest["tracked_support"])
        # Q116: both workflows recreate this alias using the shipped link text.
        rules.append({"paths": ["DAY0-Prepare/template/ib.csv"],
                      "tests": ["test_cases.test_config_sync_authority_workflow",
                                "test_cases.test_ztp_monitor_watch_resilience"]})
        # NTPB: actual neutral-file readers not covered by the existing default globs.
        rules.append({"paths": ["ztp/config/cumulus/default.yaml",
                                "ztp/config/cumulus/default_5.16.5.yaml"],
                      "tests": ["test_cases.test_ntpb_minimal_render",
                                "test_cases.test_req8_template_refactor_contract"]})
        rules.append({"paths": ["ztp/config/nvos/default.yaml"],
                      "tests": ["test_cases.test_ntpb_minimal_render",
                                "test_cases.test_flow_release_platform_matrix"]})
        rules.append({"paths": [img_catalog], "tests": ["test_cases.test_os_image_download"]})
        rules.append({"paths": [page_guard],
                      "tests": ["test_cases.test_ib_post_collect",
                                "test_cases.test_monitor_switch_status_eth_dot_workflow",
                                "test_cases.test_monitor_switch_status_view",
                                "test_cases.test_monitor_switch_status_view_workflow",
                                "test_cases.test_v5r_page_lock_workflow"]})
        # XDR: the catalogue reads the design, the migration check requires the unversioned path.
        rules.append({"paths": ["infiniband/bringup/xdr-upgrade/DESIGN.md"],
                      "tests": ["test_cases.test_documentation_catalog",
                                "test_cases.test_ibsw_upgrade_unversioned_workflow"]})
        self.assertEqual(
            self.r1_project_path_rules(original["path_rules"] + [{"paths": [support], "tests": p050_consumers}]
                                       + v316_ns_rules) + rules,
            self.manifest["path_rules"],
        )
        for name in ("test_rules", "workflows", "test_suites"):
            current = self.table(name)
            self.assertFalse(self.H2_RETIRED_IDS.intersection(current), "retired H2 registration still present")
            for before in original[name]:
                with self.subTest(table=name, entry=before["id"]):
                    identity = before["id"]
                    if identity in self.H2_RETIRED_IDS:
                        # The mixed typed-argv workflow retains a real INIT test
                        # registered separately; do not retire its surviving FQN.
                        continue
                    if identity in self.R1_REMOVED_REGISTRATIONS:
                        self.assertNotIn(identity, current)
                        self.assertFalse(self.r1_project_tests(before["tests"]))
                        continue
                    revised_id = self.R1_RENAMED_RULES.get(identity, identity)
                    if revised_id != identity:
                        self.assertNotIn(identity, current)
                    self.assertIn(revised_id, current)
                    after = current[revised_id]
                    for field, value in before.items():
                        if field == "tests":
                            expected = self.r1_project_tests(value)
                            if revised_id == "ibsw_upgrade_schedule_direct":
                                expected = self.names(["test_ibsw_upgrade_schedule"])
                            self.assertEqual(expected, after[field][:len(expected)], "old ordered tests must remain")
                        elif field == "members":
                            expected = self.r1_project_paths(value)
                            self.assertEqual(expected, after[field][:len(expected)], "old ordered members must remain")
                        elif field == "paths":
                            self.assertEqual(self.r1_project_paths(value), after[field])
                        elif field == "id":
                            self.assertEqual(revised_id, after[field])
                        else:
                            self.assertEqual(value, after[field])

    def test_all_version_modules_belong_their_approved_suites(self):
        # r521 :1260 supplies the independent literal 16; RV92 adds only its accepted test-control module.
        rows = self.table("test_suites")
        for identity, tests in (("deployment-runtime", self.DEPLOYMENT), ("fleet-upgrade-v2", self.FLEET)):
            self.assertTrue(set(self.names(tests)) <= set(rows[identity]["tests"]))
            for name in tests:
                with self.subTest(module=name):
                    self.assertTrue((CASES / (name + ".py")).is_file())

    def test_new_modules_have_exactly_one_supported_lane(self):
        # r521 :1272–1275; RV92 follows its original device_scripts consumer's w1, not quiet phase.
        assignments = collections.defaultdict(list)
        for lane in [*self.plan["phase_a"], self.plan["phase_b"]]:
            for unit in lane["units"]:
                if isinstance(unit, str):
                    assignments[unit].append(lane["lane"])
        for lane, tests in self.LANES.items():
            for name in self.names(tests):
                with self.subTest(module=name):
                    self.assertEqual([lane], assignments[name])
        # Existing COMMON A.6 :1717 says to insert while retaining lane-internal alphabetical order.
        for lane in self.plan["phase_a"]:
            if lane["lane"] in self.LANES:
                self.assertEqual(sorted(lane["units"]), lane["units"], "free lane units must remain sorted")


# KAT-free PUBLIC peer pin guard: TEST 5a89839 adapted to DEV (v3.1.8 guide WP-6 :237, :238).
# One PUBLIC peer program is derived from
# test_initial_setup_target_credentials_workflow.SSH_PROGRAM and pinned:
# test_initial_setup_main_caller_precommit.peer_program() is the current summary peer
# (SUMMARY_PEER_CURRENT_SHA256), test_initial_setup_target_outcome_summary's
# _summary_current_history() reconstructs its historical base (SUMMARY_PEER_BASE_SHA256) and
# _summary_two_target_peer() qualifies it (SUMMARY_PEER_TWO_TARGET_SHA256).  The KAT-only
# summary workflows only reach NOT_READY when SSH_PROGRAM changes without these pins.  TEST's
# other pin, the linkdown PEER_SHA256, belongs to an --auto module that DEV does not have.
# The defining functions run themselves, compiled from their own syntax with their literal
# module constants: no test module is imported and no KAT input is read.
PEER_PIN_MODULES = {
    "basis": "test_initial_setup_target_credentials_workflow.py",
    "caller": "test_initial_setup_main_caller_precommit.py",
    "summary": "test_initial_setup_target_outcome_summary.py",
}
SUMMARY_QUALIFICATION = ("_summary_layer", "_summary_current_history", "_summary_two_target_peer")
SUMMARY_NOT_READY = "^NOT_READY: original PUBLIC summary peer changed$"


def _module_literals_and_functions(name, sources=None):
    """Literal module constants and top-level functions of one PEER_PIN_MODULES file.

    ``sources`` maps a PEER_PIN_MODULES key to replacement text (tamper controls only).
    """
    path = CASES / PEER_PIN_MODULES[name]
    text = (sources or {}).get(name)
    if text is None:
        text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(path))
    literals, functions = {}, {}
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)):
            try:
                literals[node.targets[0].id] = ast.literal_eval(node.value)
            except (ValueError, TypeError, SyntaxError, RecursionError):
                pass
        elif isinstance(node, ast.FunctionDef):
            functions[node.name] = node
    return path, literals, functions


def defined_functions(name, function_names, sources=None, **bindings):
    """Module-level functions compiled alone over their literal constants plus ``bindings``."""
    path, literals, functions = _module_literals_and_functions(name, sources)
    namespace = {"__name__": f"peer_pin_{name}", **literals, **bindings}
    module = ast.Module(body=[functions[function] for function in function_names], type_ignores=[])
    exec(compile(module, f"{path}::{','.join(function_names)}", "exec"), namespace)
    return [namespace[function] for function in function_names]


def public_summary_peer(sources=None):
    """The caller's peer_program() over the SSH_PROGRAM literal of the basis module."""
    _path, basis_literals, _functions = _module_literals_and_functions("basis", sources)
    basis = SimpleNamespace(SSH_PROGRAM=basis_literals["SSH_PROGRAM"])
    (peer_program,) = defined_functions("caller", ("peer_program",), sources, base=basis)
    return peer_program


def _sha256_text(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class PublicPeerQualificationPinTests(unittest.TestCase):
    """KAT-free check that the PUBLIC summary peer pins still match their SSH_PROGRAM source."""

    def test_outcome_summary_peer_pins_match_the_current_ssh_program(self):
        # TEST 5a89839: the pins follow the current SSH_PROGRAM; guide WP-6 :238 "PUBLIC 两文件正确".
        caller_peer = public_summary_peer()
        current = caller_peer()
        _path, literals, _functions = _module_literals_and_functions("summary")
        self.assertEqual(literals["SUMMARY_PEER_CURRENT_SHA256"], _sha256_text(current))
        _layer, history, qualify = defined_functions("summary", SUMMARY_QUALIFICATION, hashlib=hashlib)
        _value, historical = history(current)
        self.assertEqual(literals["SUMMARY_PEER_BASE_SHA256"], _sha256_text(historical))
        program = qualify(SimpleNamespace(peer_program=caller_peer))
        self.assertNotEqual(current, program)
        self.assertEqual(literals["SUMMARY_PEER_TWO_TARGET_SHA256"], _sha256_text(program))

    def test_one_tampered_byte_in_either_public_file_is_refused(self):
        # Guide WP-6 :238 "一项篡改负对照": one byte changed in the SSH_PROGRAM literal or in one
        # summary pin must make the qualification refuse, never pass.
        texts = {name: (CASES / file).read_text(encoding="utf-8") for name, file in PEER_PIN_MODULES.items()}
        program_head = "SSH_PROGRAM = r'''import base64, fcntl,"
        _path, literals, _functions = _module_literals_and_functions("summary")
        cases = {"SSH_PROGRAM": ("basis", program_head, program_head.replace("base64, ", "base64,  "))}
        for pin in ("SUMMARY_PEER_CURRENT_SHA256", "SUMMARY_PEER_BASE_SHA256"):
            lines = [line for line in texts["summary"].splitlines(keepends=True)
                     if line.startswith(pin + " = ")]
            self.assertEqual(1, len(lines))
            value = literals[pin]
            tampered = ("0" if value[0] != "0" else "1") + value[1:]
            cases[pin] = ("summary", lines[0], lines[0].replace(value, tampered))
        for label, (name, old, new) in cases.items():
            with self.subTest(tampered=label):
                self.assertEqual(1, texts[name].count(old))
                self.assertNotEqual(old, new)
                sources = {name: texts[name].replace(old, new, 1)}
                caller_peer = public_summary_peer(sources)
                _layer, _history, qualify = defined_functions(
                    "summary", SUMMARY_QUALIFICATION, sources, hashlib=hashlib)
                with self.assertRaisesRegex(RuntimeError, SUMMARY_NOT_READY):
                    qualify(SimpleNamespace(peer_program=caller_peer))


if __name__ == "__main__":
    unittest.main()
