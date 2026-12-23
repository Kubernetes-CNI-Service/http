#!/usr/bin/env python3
"""Direct contracts for selecting one project-root or linked-directory P2P workbook."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def load_day0():
    spec = importlib.util.spec_from_file_location(
        "req15_direct_day0", ROOT / "DAY0-Prepare/11-load.py",
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(spec.name)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            sys.modules.pop(spec.name, None)
        else:
            sys.modules[spec.name] = previous
    return module


def workbook(path: Path, *, mtime_ns: int = 1_700_000_000_000_000_000) -> Path:
    """Create a small valid XLSX independently of the selector under test."""
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("xl/workbook.xml", "<workbook/>")
    os.utime(path, ns=(mtime_ns, mtime_ns))
    return path


class P2PSelectionContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.load = load_day0()

    def test_root_and_p2p_directory_share_one_versioned_candidate_pool(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            workbook(project / "Fabric P2P_v2.1.xlsx")
            workbook(project / "ip assignment_v99.9.xlsx")
            nested = project / "p2p"
            nested.mkdir()
            workbook(nested / "Fabric P2P_v999.9.xlsx")
            self.assertEqual(nested / "Fabric P2P_v999.9.xlsx", self.load.select_p2p(project))

    def test_linked_external_p2p_directory_uses_same_version_date_mtime_order(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "project"
            external = root / "external"
            project.mkdir()
            external.mkdir()
            root_candidate = workbook(
                project / "Fabric P2P_v2.10_2026-0915-root.xlsx",
                mtime_ns=1_600_000_000_000_000_000,
            )
            external_candidate = workbook(
                external / "Fabric P2P_v2.10_2026-0915-external.xlsx",
                mtime_ns=1_700_000_000_000_000_000,
            )
            (project / "p2p").symlink_to(external, target_is_directory=True)
            self.assertEqual(project / "p2p" / external_candidate.name,
                             self.load.select_p2p(project))
            os.utime(root_candidate, ns=(1_800_000_000_000_000_000,) * 2)
            self.assertEqual(root_candidate, self.load.select_p2p(project))

    def test_cross_directory_equal_rank_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "project"
            external = root / "external"
            project.mkdir()
            external.mkdir()
            tie_mtime_ns = 1_700_000_000_000_000_000
            workbook(project / "A P2P_v2.10_2026-0915.xlsx", mtime_ns=tie_mtime_ns)
            workbook(external / "B P2P_v2.10_2026-0915.xlsx", mtime_ns=tie_mtime_ns)
            (project / "p2p").symlink_to(external, target_is_directory=True)
            with self.assertRaisesRegex(self.load.LoadError, "无法裁决"):
                self.load.select_p2p(project)

    def test_root_candidate_filter_ignores_temporary_empty_and_canonical(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            expected = workbook(project / "rack P2P_v2.1.xlsx")
            workbook(project / "~$rack P2P_v99.9.xlsx")
            workbook(project / "._rack P2P_v98.9.xlsx")
            (project / "rack P2P_v97.9.xlsx").touch()
            workbook(project / "p2p.xlsx")
            self.assertEqual(expected, self.load.select_p2p(project))

    def test_single_unversioned_candidate_needs_no_comparison(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            expected = workbook(project / "renamed P2P workbook.xlsx")
            self.assertEqual(expected, self.load.select_p2p(project))

    def test_symlinked_root_candidate_does_not_count_as_regular(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            expected = workbook(project / "Fabric P2P_v1.0.xlsx")
            (project / "Fabric P2P_v99.0.xlsx").symlink_to(expected.name)
            self.assertEqual(expected, self.load.select_p2p(project))

    def test_numeric_version_beats_mtime_and_lexical_order(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            workbook(project / "Fabric P2P_v2.9.xlsx", mtime_ns=1_900_000_000_000_000_000)
            expected = workbook(project / "Fabric P2P_v2.10.xlsx", mtime_ns=1_600_000_000_000_000_000)
            self.assertEqual(expected, self.load.select_p2p(project))

    def test_newer_valid_date_precedes_mtime_when_versions_equal(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            workbook(project / "Fabric P2P_v2.1_2026-09-06.xlsx", mtime_ns=1_900_000_000_000_000_000)
            expected = workbook(project / "Fabric P2P_v2.1_2026-0915.xlsx", mtime_ns=1_600_000_000_000_000_000)
            self.assertEqual(expected, self.load.select_p2p(project))

    def test_dated_candidate_beats_undated_at_same_version(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            workbook(project / "Fabric P2P_v2.1.xlsx", mtime_ns=1_900_000_000_000_000_000)
            expected = workbook(project / "Fabric P2P_v2.1_2026-0915.xlsx", mtime_ns=1_600_000_000_000_000_000)
            self.assertEqual(expected, self.load.select_p2p(project))

    def test_mtime_breaks_equal_version_and_date(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            workbook(project / "Fabric P2P_v2.1_2026-0915-A.xlsx", mtime_ns=1_600_000_000_000_000_000)
            expected = workbook(project / "Fabric P2P_v2.1_2026-0915-B.xlsx", mtime_ns=1_700_000_000_000_000_000)
            self.assertEqual(expected, self.load.select_p2p(project))

    def test_equal_version_date_and_mtime_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            workbook(project / "Fabric P2P_v2.1_2026-0915-A.xlsx")
            workbook(project / "Fabric P2P_v2.1_2026-0915-B.xlsx")
            with self.assertRaises(self.load.LoadError):
                self.load.select_p2p(project)

    def test_invalid_calendar_date_fails_instead_of_becoming_undated(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            workbook(project / "Fabric P2P_v2.1_2026-0230.xlsx")
            workbook(project / "Fabric P2P_v1.9_2026-0215.xlsx")
            with self.assertRaises(self.load.LoadError):
                self.load.select_p2p(project)

    def test_compared_candidate_with_two_version_tokens_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            workbook(project / "Fabric P2P_v2.1-v3.0.xlsx")
            workbook(project / "Fabric P2P_v1.9.xlsx")
            with self.assertRaises(self.load.LoadError):
                self.load.select_p2p(project)

    def test_override_selects_older_regular_root_workbook(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            expected = workbook(project / "Fabric P2P_v1.0.xlsx")
            workbook(project / "Fabric P2P_v2.0.xlsx")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(expected, self.load.select_p2p(project, expected.name))

    def test_explicit_root_workbook_need_not_have_p2p_in_its_name(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            expected = workbook(project / "Customer topology.xlsx")
            workbook(project / "Fabric P2P_v9.0.xlsx")
            self.assertEqual(expected, self.load.select_p2p(project, expected.name))

    def test_p2p_guide_lives_in_root_template_without_copying_p2p_directory(self):
        template = (ROOT / "DAY0-Prepare/template/README.txt").read_text(
            encoding="utf-8",
        )
        help_text = self.load._build_parser().format_help()

        self.assertFalse((ROOT / "DAY0-Prepare/template/p2p").exists())
        for expected in ("自动选择候选", "显式 --p2p-file", "无需包含 p2p",
                         "唯一候选", "多候选", "[-N]", "无原子无覆盖移动能力时停止"):
            self.assertIn(expected, template)
        self.assertIn("项目根目录或 p2p/ 下", help_text)

    def test_transfer_help_explains_selected_workbook_receipt_and_conflicts(self):
        setup_source = (ROOT / "DAY0-Prepare/01-a-setup.py").read_text(encoding="utf-8")
        load_source = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        download_source = (ROOT / "tools/tar-for-download.py").read_text(encoding="utf-8")
        import_source = (ROOT / "tools/import-from-download.py").read_text(encoding="utf-8")
        package_source = (ROOT / "tools/_package_common.py").read_text(encoding="utf-8")
        self.assertIn("--p2p-file", setup_source)
        self.assertIn("p2p/", setup_source)
        self.assertIn("p2p/", load_source)
        self.assertIn("收据", load_source)
        self.assertIn("03-selected-p2p.json", package_source)
        self.assertIn("symlink-manifest.json", download_source)
        self.assertIn("conflict", import_source)

    def test_explicit_pin_distinguishes_same_basename_and_rejects_unsafe_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "project"
            project.mkdir()
            nested = project / "p2p"
            nested.mkdir()
            nested_source = workbook(nested / "Fabric P2P_v1.0.xlsx")
            root_source = workbook(project / nested_source.name)
            outside = workbook(root / "outside P2P_v1.0.xlsx")
            (project / "outside P2P_v1.0.xlsx").symlink_to(outside)
            self.assertEqual(root_source, self.load.select_p2p(project, root_source.name))
            self.assertEqual(nested_source, self.load.select_p2p(
                project, f"p2p/{nested_source.name}"))
            for name in ("outside P2P_v1.0.xlsx", "../outside P2P_v1.0.xlsx",
                         str(outside), "p2p/../Fabric P2P_v1.0.xlsx",
                         "p2p/deeper/Fabric P2P_v1.0.xlsx"):
                with self.subTest(name=name), self.assertRaises(self.load.LoadError):
                    self.load.select_p2p(project, name)

    def test_dangling_p2p_directory_does_not_silently_select_stale_root(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            workbook(project / "Fabric P2P_v1.0.xlsx")
            (project / "p2p").symlink_to(project / "gone", target_is_directory=True)
            with self.assertRaises(self.load.LoadError):
                self.load.select_p2p(project)

    def test_management_server_receipt_pins_older_materialized_workbook(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            chosen = workbook(project / "Fabric P2P_v1.0.xlsx")
            workbook(project / "Fabric P2P_v9.0.xlsx")
            digest = hashlib.sha256(chosen.read_bytes()).hexdigest()
            (project / "03-selected-p2p.json").write_text(json.dumps({
                "schema_version": 1, "basename": chosen.name, "sha256": digest,
            }) + "\n", encoding="ascii")
            self.assertEqual(chosen, self.load.select_p2p(
                project, management_server=True))
            with self.assertRaisesRegex(self.load.LoadError, "收据"):
                self.load.select_p2p(
                    project, "Fabric P2P_v9.0.xlsx", management_server=True)
            chosen.write_bytes(b"modified-after-transfer")
            with self.assertRaisesRegex(self.load.LoadError, "收据"):
                self.load.select_p2p(project, management_server=True)

    def test_management_server_multiple_candidates_without_receipt_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            workbook(project / "Fabric P2P_v1.0.xlsx")
            workbook(project / "Fabric P2P_v2.0.xlsx")
            with self.assertRaisesRegex(self.load.LoadError, "缺少本次传输收据"):
                self.load.select_p2p(project, management_server=True)

    def test_external_directory_swap_between_selection_and_zip_read_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            project = base / "project"
            first = base / "source-one"
            second = base / "source-two"
            project.mkdir()
            first.mkdir()
            second.mkdir()
            name = "Fabric P2P_v2.0.xlsx"
            workbook(first / name)
            workbook(second / name)
            alias = project / "p2p"
            alias.symlink_to(first, target_is_directory=True)
            original = zipfile.ZipFile

            def swap_before_read(*args, **kwargs):
                alias.unlink()
                alias.symlink_to(second, target_is_directory=True)
                return original(*args, **kwargs)

            with mock.patch.object(self.load.zipfile, "ZipFile", side_effect=swap_before_read):
                with self.assertRaisesRegex(self.load.LoadError, "变化"):
                    self.load.select_p2p(project)

    def test_release_source_binding_names_selected_real_workbook_and_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            older = workbook(project / "Fabric P2P_v1.0.xlsx")
            workbook(project / "Fabric P2P_v2.0.xlsx")
            (project / "p2p.xlsx").symlink_to(older.name)

            expected = {
                "path": older.name,
                "sha256": hashlib.sha256(older.read_bytes()).hexdigest(),
            }
            self.assertEqual(
                expected, self.load.p2p_release_source_binding(project, older),
            )
            self.assertNotEqual("p2p.xlsx", expected["path"])


class P1ProjectRulesTemplateTests(unittest.TestCase):
    def test_legacy_rule_paths_follow_only_the_active_project(self):
        from test_cases.native_cpld_physical_io import owned_test_root

        # Fixed names, not a projection of the production link table. Stage only
        # their link texts: never follow the repository's own activation pointer.
        logs = ("01-inventory.log", "02-port-mapping.log", "03-splitter.log")
        families = {"cumulus": logs + ("lldpq-template.dot", "air-template-no-oob.json",
                                      "air-template.json"), "nvos": logs}
        with tempfile.TemporaryDirectory(dir=owned_test_root()) as directory:
            root = Path(directory)
            day0 = root / "DAY0-Prepare"
            for name in ("site-a", "site-b"):
                rules = day0 / name / "p2p-rules"
                rules.mkdir(parents=True)
                for member in families["cumulus"]:
                    (rules / member).write_bytes(f"{name}:{member}".encode())
            links = []
            for family, members in families.items():
                folder = Path("ztp/config") / family / "template/P2P"
                (root / folder).mkdir(parents=True)
                for member in members:
                    tracked = ROOT / folder / member
                    self.assertTrue(tracked.is_symlink(), str(folder / member))
                    expected = "../../../../../DAY0-Prepare/activate-project/p2p-rules/" + member
                    self.assertEqual(expected, os.readlink(tracked))
                    bridge = root / folder / member
                    bridge.symlink_to(os.readlink(tracked))
                    with self.assertRaises(FileNotFoundError):
                        bridge.read_bytes()
                    links.append(bridge)
            pointer = day0 / "activate-project"
            for name in ("site-a", "site-b"):
                pointer.symlink_to(name)
                for bridge in links:
                    self.assertEqual(f"{name}:{bridge.name}".encode(), bridge.read_bytes())
                pointer.unlink()

    def test_full_air_seed_is_preserved_and_existing_rules_get_only_a_notice(self):
        import shutil
        from unittest import mock
        from test_cases.module_loader import load_script
        from test_cases.native_cpld_physical_io import owned_test_root

        setup = load_script("p1_retained_air_rule_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
        seed = ROOT / "DAY0-Prepare/template/p2p-rules/air-template.json"
        self.assertTrue(seed.is_file() and not seed.is_symlink())
        self.assertEqual("aa0a54187961c0e321adf3eb43317ebbdb38bf2eeeec3d092940fef791d44cec",
                         hashlib.sha256(seed.read_bytes()).hexdigest())
        with tempfile.TemporaryDirectory(dir=owned_test_root()) as directory:
            root = Path(directory)
            template = root / "template"
            (template / "p2p-rules").mkdir(parents=True)
            shutil.copyfile(seed, template / "p2p-rules/air-template.json")
            (template / "p2p-rules/02-port-mapping.log").write_bytes(b"NEW,swp9\n")
            project = root / "site"
            (project / "p2p-rules").mkdir(parents=True)
            kept = project / "p2p-rules/02-port-mapping.log"
            kept.write_bytes(b"OPERATOR,swp2\n")
            old = kept.stat()
            csv = root / "public-devices.csv"
            csv.write_bytes(b"hostname,type\npublic-leaf,eth\n")
            (project / "02-devices_config.csv").symlink_to(csv)
            (template / "02-devices_config.csv").write_bytes(b"template header only\n")
            output = io.StringIO()
            with mock.patch.multiple(setup, TEMPLATE_DIR=str(template), HERE=str(root),
                                     _DRY_RUN=False, _LINK_ERRORS=0), contextlib.redirect_stdout(output):
                setup._initialize_project_from_template(str(project))
                self.assertEqual(0, setup._LINK_ERRORS)
            self.assertEqual(seed.read_bytes(), (project / "p2p-rules/air-template.json").read_bytes())
            self.assertEqual(b"OPERATOR,swp2\n", kept.read_bytes())
            self.assertEqual((old.st_ino, old.st_mtime_ns), (kept.stat().st_ino, kept.stat().st_mtime_ns))
            self.assertEqual(str(csv), os.readlink(project / "02-devices_config.csv"))
            self.assertEqual(b"hostname,type\npublic-leaf,eth\n", csv.read_bytes())
            self.assertIn("手动", output.getvalue())

    def test_native_setup_installs_only_a_missing_tracked_project_dot_template(self):
        import stat
        from types import SimpleNamespace
        from unittest import mock

        from test_cases.module_loader import load_script
        from test_cases.native_cpld_physical_io import owned_test_root

        # R-033/P1-0 WP-7 :558,565,573. Freeze the existing tracked DOT
        # comment (not a substituted “default rule”), and use the real
        # setup template initializer, also delegated by 11-load.
        member = Path("p2p-rules/lldpq-template.dot")
        source = ROOT / "DAY0-Prepare/template" / member
        original_comment = (
            b"/*\n"
            b" * Synthetic LLDP topology template.\n"
            b" *\n"
            b" * The P2P converter preserves this comment and replaces the graph body with\n"
            b" * the topology generated from the selected workbook.  Device and interface\n"
            b" * tokens use GraphViz DOT edge syntax:\n"
            b' *   "DeviceA":"InterfaceX" -- "DeviceB":"InterfaceY"\n'
            b" */\n"
        )
        setup = load_script("p1_project_rules_native_setup", ROOT / "DAY0-Prepare/01-a-setup.py")

        def denied(*_args, **_kwargs):
            self.fail("an isolated template copy must not activate a project or launch anything")

        parent = owned_test_root()
        with tempfile.TemporaryDirectory(prefix="p1-rule-member-", dir=parent) as folder:
            root = Path(folder)
            self.assertEqual((root.parent, root.resolve(strict=True)), (parent, root))
            self.assertEqual((root.lstat().st_uid, stat.S_IMODE(root.lstat().st_mode)),
                             (os.geteuid(), 0o700))
            staged = root / "template"
            (staged / member.parent).mkdir(mode=0o700, parents=True)
            try:
                source_item = source.lstat()
            except FileNotFoundError:
                raw = None
            else:
                self.assertEqual(source.resolve(strict=True), source)
                self.assertTrue(stat.S_ISREG(source_item.st_mode) and 0 < source_item.st_size <= 65536,
                                "tracked project rule must be a bounded regular template")
                fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as stream:
                    held = os.fstat(stream.fileno())
                    self.assertEqual((held.st_dev, held.st_ino), (source_item.st_dev, source_item.st_ino))
                    raw = stream.read(65537)
                self.assertEqual(len(raw), source_item.st_size)
                self.assertTrue(raw.startswith(original_comment), "preserve the approved existing DOT comment")
                (staged / member).write_bytes(raw)

            missing, existing = root / "project-missing", root / "project-custom"
            for project in (missing, existing):
                (project / member.parent).mkdir(mode=0o700, parents=True)
            kept = existing / member
            custom = b'/* User-maintained example */\ngraph "CUSTOM" {}\n'
            kept.write_bytes(custom)
            kept.chmod(0o600)

            def file_identity(path):
                item = path.lstat()
                return (item.st_dev, item.st_ino, item.st_mode, item.st_mtime_ns)

            before = file_identity(kept)
            self.assertFalse((missing / member).exists())
            with mock.patch.multiple(
                setup, TEMPLATE_DIR=os.fspath(staged), HERE=os.fspath(root), HTTP_BASE=os.fspath(root),
                _DRY_RUN=False, _LINK_ERRORS=0, _switch_active_project=denied, _reconcile_links=denied,
                subprocess=SimpleNamespace(Popen=denied, run=denied, check_output=denied),
            ), contextlib.redirect_stdout(io.StringIO()):
                setup._initialize_project_from_template(os.fspath(existing))
                setup._initialize_project_from_template(os.fspath(missing))
                self.assertEqual(setup._LINK_ERRORS, 0, "no unrelated invalid-path or template error")
            self.assertEqual((kept.read_bytes(), file_identity(kept)), (custom, before))
            added = missing / member
            self.assertTrue(added.is_file() and not added.is_symlink(),
                            "native setup did not fill the missing tracked p2p-rules DOT template")
            self.assertIsNotNone(raw, "the copy must originate in the tracked project template")
            self.assertEqual(added.read_bytes(), raw)

    def test_native_setup_preserves_the_port_mapping_payload_and_inline_placeholders(self):
        import ast
        import re
        import stat
        from collections import OrderedDict
        from types import SimpleNamespace
        from unittest import mock

        from test_cases.module_loader import load_script
        from test_cases.native_cpld_physical_io import owned_test_root

        # R-033/P1-0 plan §2.7 and WP-7 step 1: only whole lines
        # beginning with # are comments. WP-7 step 3 moves only server IB
        # mappings to the CVT. Keep the pre-migration 02 pin as the oracle.
        member = Path("p2p-rules/02-port-mapping.log")
        seed = ROOT / "DAY0-Prepare/template" / member
        payload_sha = "a0f7da9cb1fc752efc468e97456c8e49b51266d89066da26eacaca43a0444431"
        setup = load_script("p1_port_rules_native_setup", ROOT / "DAY0-Prepare/01-a-setup.py")

        def deny(*_args, **_kwargs):
            self.fail("this private setup test must not activate a project or launch anything")

        def stamp(item):
            return item.st_dev, item.st_ino, item.st_mode, item.st_size, item.st_mtime_ns

        def read_seed(path):
            try:
                before = path.lstat()
            except FileNotFoundError:
                return None
            self.assertEqual(path.resolve(strict=True), path)
            self.assertTrue(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 65536)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                self.assertEqual(stamp(os.fstat(stream.fileno())), stamp(before))
                raw = stream.read(65537)
                self.assertEqual(stamp(os.fstat(stream.fileno())), stamp(before))
            self.assertEqual(stamp(path.lstat()), stamp(before))
            self.assertEqual(len(raw), before.st_size)
            return raw

        parent = owned_test_root()
        with tempfile.TemporaryDirectory(prefix="p1-port-template-", dir=parent) as folder, \
                contextlib.ExitStack() as fences:
            root = Path(folder)
            self.assertEqual((root.parent, root.resolve(strict=True)), (parent, root))
            self.assertEqual((root.lstat().st_uid, stat.S_IMODE(root.lstat().st_mode)),
                             (os.geteuid(), 0o700))
            template = root / "template"
            (template / member.parent).mkdir(mode=0o700, parents=True)
            raw = read_seed(seed)
            if raw is not None:
                (template / member).write_bytes(raw)
            missing, custom = root / "project-missing", root / "project-custom"
            for project in (missing, custom):
                (project / member.parent).mkdir(mode=0o700, parents=True)
            user_file = custom / member
            user_data = b"# User-maintained mapping\n[FW]\n1to1#,user#\n"
            user_file.write_bytes(user_data)
            user_file.chmod(0o600)
            user_identity = stamp(user_file.lstat())
            installed = missing / member
            self.assertFalse(os.path.lexists(installed))
            with mock.patch.multiple(
                setup, TEMPLATE_DIR=os.fspath(template), HERE=os.fspath(root), HTTP_BASE=os.fspath(root),
                _DRY_RUN=False, _LINK_ERRORS=0, _switch_active_project=deny, _reconcile_links=deny,
                subprocess=SimpleNamespace(Popen=deny, run=deny, check_output=deny),
            ), contextlib.redirect_stdout(io.StringIO()):
                setup._initialize_project_from_template(os.fspath(custom))
                setup._initialize_project_from_template(os.fspath(missing))
                self.assertEqual(setup._LINK_ERRORS, 0, "no unrelated setup error")
            self.assertEqual((user_file.read_bytes(), stamp(user_file.lstat())), (user_data, user_identity))
            self.assertTrue(installed.is_file() and not installed.is_symlink(),
                            "native setup did not fill the missing tracked 02-port-mapping.log")
            self.assertIsNotNone(raw)
            self.assertEqual(installed.read_bytes(), raw)
            lines = raw.splitlines(keepends=True)
            first_rule = next((index for index, line in enumerate(lines)
                               if line.strip() and not line.lstrip().startswith(b"#")), None)
            self.assertIsNotNone(first_rule, "the project template still needs the original rules")
            self.assertTrue(any(line.lstrip().startswith(b"#") for line in lines[:first_rule]),
                            "new template header must contain whole-line comments")
            payload = b"".join(lines[first_rule:])
            # Reinsert exactly the two retired IB blocks for the old-byte
            # comparison only. Both parsers below still see the new payload.
            boundary = (
                b"BF-P2,enP22s22f1np1\n"
                b"P1,enP22s22f0np0\nP2,enP22s22f1np1\n\n"
                b"[SMC-B300]\n\n"
                b"[Gigabyte]\n"
                b"BF-P1,enP22s22f0np0\nBF-P2,enP22s22f1np1\n"
                b"P1,enP22s22f0np0\nP2,enP22s22f1np1\n"
            )
            self.assertEqual(payload.count(boundary), 1)
            original = payload.replace(boundary, (
                b"BF-P2,enP22s22f1np1\n"
                b"G1,ibp3s0\nG2,ibP2p3s0\nG3,ibP16p3s0\nG4,ibP18p3s0\n\n[SMC-B300]\n"
                b"1,ibp61s0\n2,ibp95s0\n3,ibp23s0\n4,ibp112s0\n"
                b"5,ibp220s0\n6,ibp186s0\n7,ibp237s0\n8,ibp151s0\n\n[Gigabyte]\n"
                b"BF-P1,enP22s22f0np0\nBF-P2,enP22s22f1np1\n"
            ))
            self.assertEqual(hashlib.sha256(original).hexdigest(), payload_sha)
            bare = root / "reviewed-payload.log"
            bare.write_bytes(payload)

            def owned_open(path, mode="r", **options):
                if Path(path) not in (installed, bare) or mode != "r":
                    deny()
                return fences.enter_context(Path(path).open(mode, **options))

            def actual_parser(relative, name):
                # Execute only the parser definitions. Deliberately
                # do not import the full converter (ETH has openpyxl and
                # runtime-service imports). This is a pure function assay.
                path = ROOT / relative
                tree = ast.parse(path.read_bytes(), filename=os.fspath(path))
                matches = [node for node in tree.body
                           if isinstance(node, ast.FunctionDef) and node.name == name]
                self.assertEqual(len(matches), 1)
                node = matches[0]
                self.assertFalse(node.decorator_list or node.args.defaults or node.args.kw_defaults
                                 or getattr(node, "type_params", []))
                scope = {"__builtins__": {"open": owned_open}, "re": re, "OrderedDict": OrderedDict}
                definitions = [node]
                if name == "load_port_map":
                    # The ETH path reader and immutable-snapshot reader now share
                    # this pure rows parser; the file-opening fence stays in place.
                    helpers = [n for n in tree.body if isinstance(n, ast.FunctionDef)
                               and n.name == "_parse_port_map_rows"]
                    self.assertEqual(len(helpers), 1)
                    self.assertFalse(helpers[0].decorator_list or helpers[0].args.defaults
                                     or helpers[0].args.kw_defaults or getattr(helpers[0], "type_params", []))
                    definitions.extend(helpers)
                compiler = ast.Module(body=definitions, type_ignores=[])
                # This test module already defers annotations; any parser
                # type hint is not an executable converter dependency.
                exec(compile(compiler, os.fspath(path), "exec"), scope)
                return scope[name]

            for role, relative, name, lookup in (
                ("ETH", "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py", "load_port_map", "FW:1to1#"),
                ("IB", "ztp/config/nvos/template/P2P/p2p-to-validation.py", "parse_port_map", ("fw", "1to1#")),
            ):
                with self.subTest(role=role):
                    parse = actual_parser(relative, name)
                    subject = parse(installed)
                    self.assertEqual(subject, parse(bare), "whole-line header must not change any parsed rules")
                    self.assertEqual("swp#", subject[1].get(lookup),
                                     "inline # is the [FW] rule placeholder, not a comment")

    def _p1_probe_original_rule_seed(self, filename, payload_sha, custom_bytes, check_rules):
        import stat
        from types import SimpleNamespace
        from unittest import mock

        from test_cases.module_loader import load_script
        from test_cases.native_cpld_physical_io import owned_test_root

        # R-033 / approved v3.1.10 WP-7 :558,565,573. Never source
        # this copy from the old path: that path is to become a bridge.
        member = Path("p2p-rules") / filename
        seed = ROOT / "DAY0-Prepare/template" / member
        setup = load_script("p1_rule_seed_native_setup", ROOT / "DAY0-Prepare/01-a-setup.py")

        def deny(*_args, **_kwargs):
            self.fail("isolated setup template copy cannot activate a project or launch anything")

        def stamp(info):
            return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                    info.st_size, info.st_mtime_ns, info.st_ctime_ns)

        parent = owned_test_root()
        with tempfile.TemporaryDirectory(prefix="p1-rule-seed-", dir=parent) as folder:
            root = Path(folder)
            self.assertEqual((root.parent, root.resolve(strict=True)), (parent, root))
            self.assertEqual((root.lstat().st_uid, stat.S_IMODE(root.lstat().st_mode)),
                             (os.geteuid(), 0o700))
            template = root / "template"
            (template / member.parent).mkdir(mode=0o700, parents=True)
            try:
                before = seed.lstat()
            except FileNotFoundError:
                raw = None
            else:
                self.assertEqual(seed.resolve(strict=True), seed)
                self.assertTrue(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 65536)
                fd = os.open(seed, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as stream:
                    self.assertEqual(stamp(os.fstat(stream.fileno())), stamp(before))
                    raw = stream.read(65537)
                    self.assertEqual(stamp(os.fstat(stream.fileno())), stamp(before))
                self.assertEqual(stamp(seed.lstat()), stamp(before))
                self.assertEqual(len(raw), before.st_size)
                (template / member).write_bytes(raw)

            missing, existing = root / "project-missing", root / "project-existing"
            for project in (missing, existing):
                (project / member.parent).mkdir(mode=0o700, parents=True)
            kept, installed = existing / member, missing / member
            kept.write_bytes(custom_bytes)
            kept.chmod(0o600)
            kept_identity = stamp(kept.lstat())
            self.assertFalse(os.path.lexists(installed))
            with mock.patch.multiple(
                setup, TEMPLATE_DIR=os.fspath(template), HERE=os.fspath(root), HTTP_BASE=os.fspath(root),
                _DRY_RUN=False, _LINK_ERRORS=0, _switch_active_project=deny, _reconcile_links=deny,
                subprocess=SimpleNamespace(Popen=deny, run=deny, check_output=deny),
            ), contextlib.redirect_stdout(io.StringIO()):
                setup._initialize_project_from_template(os.fspath(existing))
                setup._initialize_project_from_template(os.fspath(missing))
                self.assertEqual(setup._LINK_ERRORS, 0, "no unrelated setup error")
            self.assertEqual((kept.read_bytes(), stamp(kept.lstat())), (custom_bytes, kept_identity))
            self.assertTrue(installed.is_file() and not installed.is_symlink(),
                            f"native setup did not fill the missing tracked {filename}")
            self.assertIsNotNone(raw)
            self.assertEqual(installed.read_bytes(), raw)
            lines = raw.splitlines(keepends=True)
            first_rule = next((i for i, line in enumerate(lines)
                               if line.strip() and not line.lstrip().startswith(b"#")), None)
            self.assertIsNotNone(first_rule, "the migrated project template needs its rules")
            self.assertTrue(any(line.lstrip().startswith(b"#") and line.lstrip()[1:].strip()
                                for line in lines[:first_rule]),
                            "the new header needs explanatory whole-line comments")
            payload = b"".join(lines[first_rule:])
            original = payload
            if filename == "01-inventory.log":
                # WP-7 step 3: only *gpusrv* moves to Gigabyte before SMC.
                moved = b"[Gigabyte-B300]\n*gpusrv*\n\n[SMC-B300]\n*HGX*\n"
                self.assertEqual(payload.count(moved), 1)
                original = payload.replace(moved, b"[SMC-B300]\n*HGX*\n*gpusrv*\n")
            self.assertEqual(hashlib.sha256(original).hexdigest(), payload_sha,
                             "no rule payload changes beyond the approved migration")
            bare = root / "reviewed-payload.log"
            bare.write_bytes(payload)
            check_rules(installed, bare, root)

    def test_native_setup_keeps_inventory_seed_bytes_and_rule_precedence(self):
        from ztp.tools.topology_rules import load_inventory_sections, resolve_inventory_device_type

        def check_rules(installed, bare, root):
            sections = load_inventory_sections(installed)
            self.assertEqual(sections, load_inventory_sections(bare))
            self.assertEqual(resolve_inventory_device_type("public-fw01", sections), "FW")
            self.assertEqual(resolve_inventory_device_type("gpusrv-GPU-01", sections), "Gigabyte-B300")
            self.assertEqual(resolve_inventory_device_type("HGX-GPU-01", sections), "SMC-B300")
            synthetic = root / "synthetic-hash-inventory.log"
            synthetic.write_bytes(b"[PUBLIC]\n   # not a pattern\nexample#leaf\n")
            sections = load_inventory_sections(synthetic)
            self.assertEqual(sections[0].patterns, ("example#leaf",))
            self.assertEqual(resolve_inventory_device_type("example#leaf", sections), "PUBLIC")
            self.assertEqual(resolve_inventory_device_type("example", sections), "unknown")

        self._p1_probe_original_rule_seed(
            "01-inventory.log", "4fc5c1f35896136dc74f09415faaaec88d098ad36ef68969868cb9e08210e083",
            b"# User-maintained inventory\n[FW]\nPUBLIC-CUSTOM*\n", check_rules,
        )

    def test_native_setup_keeps_splitter_seed_bytes_and_exact_default_rules(self):
        import ast
        import csv

        def check_rules(installed, bare, _root):
            # Only the original pure parser body, not the converter
            # module/CLI or any deployment/monitor side effects.
            source = ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py"
            tree = ast.parse(source.read_bytes(), filename=os.fspath(source))
            matches = [node for node in tree.body
                       if isinstance(node, ast.FunctionDef) and node.name == "parse_splitters"]
            self.assertEqual(len(matches), 1)
            node = matches[0]
            self.assertFalse(node.decorator_list or node.args.defaults or node.args.kw_defaults
                             or getattr(node, "type_params", []))
            scope = {"__builtins__": {"len": len, "next": next}, "csv": csv}
            exec(compile(ast.Module(body=[node], type_ignores=[]), os.fspath(source), "exec"), scope)
            parse = scope["parse_splitters"]
            parsed = parse(installed)
            self.assertEqual(parsed, parse(bare))
            self.assertEqual(parsed, (
                {("example-leaf01", "15"): "1to4"}, {"example-leaf01": "1to2", "example-spine01": "1to8"},
            ))

        self._p1_probe_original_rule_seed(
            "03-splitter.log", "60a3cb49f0825b72e1d070c9ebbdfc8c5da1b8d3c46a627d7ea6d2508350fffb",
            b"# User-maintained splitter rule\nPUBLIC-CUSTOM01,*,1to8\n", check_rules,
        )

    def test_native_setup_installs_only_the_exact_missing_project_air_no_oob_template(self):
        import socket
        import stat
        import subprocess
        from unittest import mock

        from test_cases.module_loader import load_script
        from test_cases.native_cpld_physical_io import owned_test_root

        # Approved WP-7 :558,565,573. The old, already approved public
        # template pins the expected bytes, not a runtime fallback source.
        member = Path("p2p-rules/air-template-no-oob.json")
        source = ROOT / "DAY0-Prepare/template" / member
        expected_size = 143298
        expected_sha = "12f1f91d93c1fcaef1ff0dfdf782577d3ec65067fba4fa35f402bad648ad7d20"

        def deny(*_args, **_kwargs):
            self.fail("the isolated AIR template copy attempted activation, a process, or network I/O")

        def stamp(info):
            return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                    info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

        def read_member(path, before, size):
            self.assertTrue(stat.S_ISREG(before.st_mode) and before.st_nlink == 1)
            self.assertEqual(path.resolve(strict=True), path)
            self.assertEqual(before.st_size, size)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                self.assertEqual(stamp(os.fstat(stream.fileno())), stamp(before))
                data = stream.read(size + 1)
                self.assertEqual(stamp(os.fstat(stream.fileno())), stamp(before))
            self.assertEqual(stamp(path.lstat()), stamp(before))
            self.assertEqual(len(data), size)
            return data

        parent = owned_test_root()
        with tempfile.TemporaryDirectory(prefix="p1-air-nooob-template-", dir=parent) as folder, \
                contextlib.ExitStack() as fences:
            root = Path(folder)
            self.assertEqual((root.parent, root.resolve(strict=True)), (parent, root))
            self.assertEqual((root.lstat().st_uid, stat.S_IMODE(root.lstat().st_mode)),
                             (os.geteuid(), 0o700))
            template = root / "template"
            local_tmp = root / "tmp"
            local_tmp.mkdir(mode=0o700)
            (template / member.parent).mkdir(mode=0o700, parents=True)
            try:
                source_item = source.lstat()
            except FileNotFoundError:
                raw = None
            else:
                raw = read_member(source, source_item, expected_size)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), expected_sha)
                (template / member).write_bytes(raw)

            missing, existing = root / "project-missing", root / "project-existing"
            for project in (missing, existing):
                (project / member.parent).mkdir(mode=0o700, parents=True)
            installed, kept = missing / member, existing / member
            custom = b'{"content":{"nodes":{"SYNTHETIC-CUSTOM":{}},"links":{}}}\n'
            kept.write_bytes(custom)
            kept.chmod(0o600)
            kept_item = kept.lstat()
            self.assertFalse(os.path.lexists(installed))

            fences.enter_context(mock.patch.dict(os.environ, {"TMPDIR": os.fspath(local_tmp)}))
            fences.enter_context(mock.patch.object(tempfile, "tempdir", os.fspath(local_tmp)))
            for module, names in (
                (socket, ("socket", "create_connection", "getaddrinfo")),
                (subprocess, ("Popen", "run", "check_output")),
                (os, ("system", "fork", "posix_spawn", "posix_spawnp")),
            ):
                for name in names:
                    if hasattr(module, name):
                        fences.enter_context(mock.patch.object(module, name, side_effect=deny))
            setup = load_script("p1_air_nooob_native_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
            fences.enter_context(mock.patch.multiple(
                setup, TEMPLATE_DIR=os.fspath(template), HERE=os.fspath(root), HTTP_BASE=os.fspath(root),
                _DRY_RUN=False, _LINK_ERRORS=0, _switch_active_project=deny, _reconcile_links=deny,
            ))
            fences.enter_context(contextlib.redirect_stdout(io.StringIO()))
            setup._initialize_project_from_template(os.fspath(existing))
            setup._initialize_project_from_template(os.fspath(missing))
            self.assertEqual(setup._LINK_ERRORS, 0, "no unrelated setup error")
            self.assertEqual(read_member(kept, kept_item, len(custom)), custom)
            self.assertTrue(os.path.lexists(installed),
                            "native setup did not fill the missing tracked no-OOB project template")
            self.assertIsNotNone(raw, "the install must originate in the tracked project template")
            installed_raw = read_member(installed, installed.lstat(), expected_size)
            self.assertTrue(installed_raw == raw, "the installed template must preserve the donor's bytes")


class P1ProjectPortMapSnapshotTests(unittest.TestCase):
    """R-033 WP-7: bind read-only rules to the requested project, not a global default."""

    def setUp(self):
        from test_cases.native_cpld_physical_io import owned_test_root

        helper = "tools.p2p_project_rules"
        spec = importlib.util.find_spec(helper)
        self.assertIsNotNone(spec, "P1-0 project port-map snapshot interface has not been implemented")
        from tools import p2p_project_rules

        self.assertEqual(ROOT / "tools/p2p_project_rules.py",
                         Path(p2p_project_rules.__file__).resolve(strict=True))
        self.assertTrue(issubclass(p2p_project_rules.ProjectRulesError, ValueError))
        self.reader = p2p_project_rules.read_project_port_map
        self.error = p2p_project_rules.ProjectRulesError

        owned = owned_test_root()
        temporary = tempfile.TemporaryDirectory(prefix="p1-port-map-selection-", dir=owned)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.assertEqual(self.root, self.root.resolve(strict=True))
        self.assertEqual(owned, self.root.parent)
        self.assertEqual(0o700, self.root.stat().st_mode & 0o777)
        self.day0 = self.root / "DAY0-Prepare"
        self.day0.mkdir(mode=0o700)
        self.a = self.day0 / "site-a"
        self.b = self.day0 / "site-b"
        self.member = Path("p2p-rules/02-port-mapping.log")
        self.a_rule, self.b_rule = self.a / self.member, self.b / self.member
        self.a_bytes = b"[Eth-SW]\n1to1#,swp#\n"
        self.b_bytes = b"[Eth-SW]\n1to4#,swp#s0\n"
        for project, path, data in ((self.a, self.a_rule, self.a_bytes),
                                    (self.b, self.b_rule, self.b_bytes)):
            project.mkdir(mode=0o700)
            path.parent.mkdir(mode=0o700)
            path.write_bytes(data)
        self.pointer = self.day0 / "activate-project"
        self.pointer.symlink_to(self.a.name)

    def _assert_snapshot(self, snapshot, project, data):
        self.assertEqual(project, snapshot.project)
        self.assertIsInstance(snapshot.data, bytes)
        self.assertEqual(data, snapshot.data)
        self.assertEqual(hashlib.sha256(data).hexdigest(), snapshot.sha256)

    def test_explicit_b_never_uses_active_a_or_inspects_the_pointer(self):
        from unittest import mock

        inquired = []

        def reject_pointer_lookup(operation, delegate):
            def call(path, *args, **kwargs):
                if not isinstance(path, int) and Path(os.fsdecode(path)).name == self.pointer.name:
                    inquired.append(operation)
                    self.fail("explicit project B must not consult activate-project")
                return delegate(path, *args, **kwargs)
            return call

        for state in ("active-a", "malformed", "absent"):
            with self.subTest(state=state):
                if state != "active-a":
                    self.pointer.unlink()
                    if state == "malformed":
                        self.pointer.symlink_to("template")
                with contextlib.ExitStack() as stack:
                    for operation in ("readlink", "lstat", "stat", "open"):
                        stack.enter_context(mock.patch.object(
                            os, operation, side_effect=reject_pointer_lookup(operation, getattr(os, operation)),
                        ))
                    result = self.reader(self.root, project=self.b)
                self._assert_snapshot(result, self.b, self.b_bytes)
                self.assertEqual([], inquired)
                with self.assertRaises(AttributeError):
                    result.data = self.a_bytes

    def test_implicit_uses_active_a_and_distinguishes_missing_and_malformed_pointer(self):
        self._assert_snapshot(self.reader(self.root), self.a, self.a_bytes)
        self.pointer.unlink()
        with self.assertRaisesRegex(self.error, r"(?i)no active project|activate-project.*missing|没有活动项目|未激活"):
            self.reader(self.root)
        self.pointer.symlink_to("template")
        with self.assertRaises(self.error):
            self.reader(self.root)

    def test_implicit_rejects_project_replaced_at_final_eligibility_control_with_stable_pointer(self):
        from unittest import mock
        from tools import project_pointer

        self._assert_snapshot(self.reader(self.root), self.a, self.a_bytes)
        pointer_identity = (self.pointer.lstat().st_ino, os.readlink(self.pointer))
        original = self.a.stat()
        replacement = self.day0 / "replacement-site"
        replacement.mkdir(mode=0o700)
        replacement_rule = replacement / self.member
        replacement_rule.parent.mkdir(mode=0o700)
        replacement_rule.write_bytes(b"[Eth-SW]\n1to8#,swp#s7\n")
        (replacement / project_pointer.REHYDRATE_READY_NAME).write_bytes(b"{}\n")
        with self.assertRaisesRegex(ValueError, "no completed commit"):
            project_pointer.require_project_eligible(replacement)
        replacement_dir = replacement.stat()
        replacement_leaf = replacement_rule.stat()
        backup = self.day0 / "parked-site-a"
        swapped = []
        replacement_opens = []
        actual_control = project_pointer._read_rehydrate_control
        actual_open = os.open

        def replace_at_last_control(directory_fd, name, limit):
            data = actual_control(directory_fd, name, limit)
            subject = os.fstat(directory_fd)
            if (not swapped and name == project_pointer.REHYDRATE_COMMIT_NAME
                    and (subject.st_dev, subject.st_ino) == (original.st_dev, original.st_ino)):
                self.assertIsNone(data, "the original project is eligible without restore controls")
                self.a.rename(backup)
                replacement.rename(self.a)
                swapped.append(self.a.stat().st_ino)
            return data

        def observe_project_open(path, flags, *args, **kwargs):
            descriptor = actual_open(path, flags, *args, **kwargs)
            subject = os.fstat(descriptor)
            if (subject.st_dev, subject.st_ino) == (replacement_leaf.st_dev, replacement_leaf.st_ino):
                replacement_opens.append(subject.st_ino)
            return descriptor

        rejection = None
        with mock.patch.object(project_pointer, "_read_rehydrate_control",
                               side_effect=replace_at_last_control), \
                mock.patch.object(os, "open", side_effect=observe_project_open):
            try:
                self.reader(self.root)
            except self.error as exc:
                rejection = exc
        self.assertEqual([replacement_dir.st_ino], swapped, "the final eligibility read must cause a real swap")
        self.assertEqual(pointer_identity, (self.pointer.lstat().st_ino, os.readlink(self.pointer)))
        self.assertEqual(original.st_ino, backup.stat().st_ino)
        self.assertIsNotNone(rejection, "an unqualified replacement behind the unchanged pointer was accepted")
        self.assertEqual([], replacement_opens, "must not open the unqualified replacement's rule data")

    def test_explicit_project_and_direct_rule_reject_unsafe_shapes_without_fallback(self):
        nested_project = self.b / "nested"
        nested_project.mkdir(mode=0o700)
        (nested_project / self.member.parent).mkdir(mode=0o700)
        (nested_project / self.member).write_bytes(self.b_bytes)
        alias = self.day0 / "alias-of-b"
        alias.symlink_to(self.b.name)
        for project in (nested_project, alias, self.root):
            with self.subTest(project=project.name), self.assertRaises(self.error):
                self.reader(self.root, project=project)

        self.b_rule.unlink()
        nested_leaf = self.b_rule.parent / "nested"
        nested_leaf.mkdir(mode=0o700)
        (nested_leaf / self.b_rule.name).write_bytes(self.b_bytes)
        with self.assertRaises(self.error):
            self.reader(self.root, project=self.b)

        self.b_rule.symlink_to(self.a_rule)
        with self.assertRaises(self.error):
            self.reader(self.root, project=self.b)
        self.b_rule.unlink()
        os.link(self.a_rule, self.b_rule)
        with self.assertRaises(self.error):
            self.reader(self.root, project=self.b)
        self.b_rule.unlink()
        self.b_rule.parent.rename(self.b / "original-rules")
        self.b_rule.parent.symlink_to(self.a_rule.parent)
        with self.assertRaises(self.error):
            self.reader(self.root, project=self.b)
        self._assert_snapshot(self.reader(self.root), self.a, self.a_bytes)

    def test_explicit_b_rejects_same_bytes_path_rebind_after_nofollow_open(self):
        from unittest import mock

        self._assert_snapshot(self.reader(self.root, project=self.b), self.b, self.b_bytes)
        original = self.b_rule.stat()
        replacement = self.b / "same-public-bytes"
        replacement.write_bytes(self.b_bytes)
        self.assertNotEqual(original.st_ino, replacement.stat().st_ino)
        rebound = []
        actual_open = os.open

        def open_and_rebind(path, flags, *args, **kwargs):
            descriptor = actual_open(path, flags, *args, **kwargs)
            try:
                opened = os.fstat(descriptor)
                if not rebound and (opened.st_dev, opened.st_ino) == (original.st_dev, original.st_ino):
                    self.assertTrue(flags & os.O_NOFOLLOW)
                    self.assertEqual(os.O_RDONLY, flags & os.O_ACCMODE)
                    os.replace(replacement, self.b_rule)
                    rebound.append(self.b_rule.stat().st_ino)
            except BaseException:
                os.close(descriptor)
                raise
            return descriptor

        with mock.patch.object(os, "open", side_effect=open_and_rebind), self.assertRaises(self.error):
            self.reader(self.root, project=self.b)
        self.assertEqual([self.b_rule.stat().st_ino], rebound, "the held leaf must actually have been rebound")
        self.assertEqual(self.b_bytes, self.b_rule.read_bytes())
        self._assert_snapshot(self.reader(self.root), self.a, self.a_bytes)


if __name__ == "__main__":
    unittest.main()
