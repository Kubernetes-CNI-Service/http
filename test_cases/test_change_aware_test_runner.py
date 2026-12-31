#!/usr/bin/env python3
"""Contracts for complete script impact mapping and change-aware test runs."""

from __future__ import annotations

import importlib.util
import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from jinja2 import Environment, FileSystemLoader, meta, nodes


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
RUNNER_PATH = ROOT / "test_cases/run_related_tests.py"
MANIFEST_PATH = ROOT / "test_cases/script_test_manifest.json"
CONTAINER_TOPLEVEL_LOCK = ROOT / "requirements-dev.txt"
EXPECTED_CONTAINER_TOPLEVEL_VERSIONS = sorted(
    (
        "Jinja2==3.1.6",
        "PyYAML==6.0.3",
        "pandas==2.3.3",
        "openpyxl==3.1.5",
        "XlsxWriter==3.2.9",
    ),
    key=str.casefold,
)
CONTAINER_TOPLEVEL_LOCK_SUPPORT = {
    "requirements-dev.txt": hashlib.sha256(
        CONTAINER_TOPLEVEL_LOCK.read_bytes()
    ).hexdigest(),
}
EXPECTED_TEST_SUITES = [
    "repository-governance",
    "packaging-sync",
    "deployment-runtime",
    "configuration-generation",
    "monitoring-collection",
    "ztp-runtime",
    "vm-validation",
    "operator-cli-help",
    "issue-tracker-local",
    "ufm-local-source-bridge",
    "ibsw225-canonical-runtime",
    "fleet-upgrade-v2",
    "issue-tracker-sync",
]
RETIRED_R1_TEST_SUITES = (
    "ibsw3-source-stage-related",
    "ibsw3-scp-declaration-related",
    "ibsw3-scp-request-content-related",
)


def load_runner():
    spec = importlib.util.spec_from_file_location("change_aware_runner", RUNNER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot import {RUNNER_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


RUNNER = load_runner()


# Literal census of the DEV tree before G1 (v3.1 work clone 29232ec, static AST census
# scripts/shard/census_ast.py in the v3.1 docs): the three module-level TestCase re-exports
# through which canonical discovery ran a borrowed class a second time (165 executions).
# TEST's census of e769395 had seven; the other four borrowers do not exist on DEV.  The
# fourth DEV borrower, test_switch_status_workflow, binds UfmCronCase, which has no test
# methods and never ran twice, so it is not an edge.  After the re-exports became module
# aliases, every non-full related selection that runs the borrower must keep running the
# defining module, as the re-export used to do.  Deliberately NOT generalised to every
# module-alias borrower: that would add selections that never ran before.
FORMER_REEXPORT_EDGES = (
    ("test_cases.test_p2p_selection_workflow", "test_cases.test_load_release_transaction"),
)


def former_reexport_closure_violations(root, manifest, paths):
    """(path, borrower, definer) for each non-full related selection that loses a definer."""
    violations = []
    for path in paths:
        selection = RUNNER.select_tests(root, manifest, [path], RUNNER.PendingChanges())
        if selection.full_suite:
            continue
        for borrower, definer in FORMER_REEXPORT_EDGES:
            if borrower in selection.tests and definer not in selection.tests:
                violations.append((path, borrower, definer))
    return violations


def former_reexport_manifest_gaps(manifest):
    """(table, entry, borrower, definer) for each mapping entry that names a borrower alone."""
    entries = [("baseline_tests", "baseline_tests", manifest.get("baseline_tests", []))]
    for table in ("test_rules", "workflows", "path_rules"):
        for index, entry in enumerate(manifest.get(table, [])):
            label = entry.get("id") or f"{index}:{entry['paths'][0]}"
            entries.append((table, label, entry.get("tests", [])))
    return [
        (table, label, borrower, definer)
        for table, label, tests in entries
        for borrower, definer in FORMER_REEXPORT_EDGES
        if borrower in tests and definer not in tests
    ]


def load_repository_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot import {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ARCHIVE = load_repository_module(
    "change_aware_archive_authority", ROOT / "tools/_package_common.py",
)
CUMULUS_GENERATOR = load_repository_module(
    "change_aware_cumulus_generator",
    ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py",
)
from test_cases import validation_unittest as VALIDATION_UNITTEST


TEMPLATE_AUTHORITY_PATTERN = (
    "ztp/config/cumulus/template/03-templates-j2/*.yaml.j2"
)
DEFAULT_AUTHORITY_PATTERNS = (
    "ztp/config/cumulus/default*.yaml",
    "ztp/config/nvos/default*.yaml",
)
EXPECTED_TEMPLATE_AUTHORITY_NAMES = {
    "_bridge_l2vlans.yaml.j2",
    "_dhcp_relay.yaml.j2",
    "_direct_vlan_ports.yaml.j2",
    "_global_evpn.yaml.j2",
    "_l2_svis.yaml.j2",
    "_management_eth0_dhcp.yaml.j2",
    "_management_eth0_static.yaml.j2",
    "_management_eth1.yaml.j2",
    "border.yaml.j2",
    "oob-core.yaml.j2",
    "oob-leaf.yaml.j2",
    "oob-rack-tor.yaml.j2",
    "oob-su-leaf.yaml.j2",
    "oob-su-spine.yaml.j2",
    "oobofoob-leaf.yaml.j2",
    "oobofoob-spine.yaml.j2",
    "tan-cp-1gleaf.yaml.j2",
    "tan-cp-leaf.yaml.j2",
    "tan-hps-leaf.yaml.j2",
    "tan-leaf.yaml.j2",
    "tan-spine.yaml.j2",
    "tan-su-leaf.yaml.j2",
}


def assert_static_jinja_closure(template_root: Path, governed: set[str]) -> None:
    """Independent full-suite oracle for the governed Jinja reference graph."""
    environment = Environment(autoescape=False)
    visited: set[str] = set()
    active: set[str] = set()

    def visit(name: str) -> None:
        if name in visited:
            return
        if name in active:
            raise AssertionError(f"template reference cycle is not resolvable: {name}")
        if name not in governed or Path(name).name != name:
            raise AssertionError(f"template reference is outside governed set: {name}")
        path = template_root / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise AssertionError(f"governed template is not one regular file: {name}")
        syntax = environment.parse(path.read_text(encoding="utf-8"))
        reference_nodes = tuple(syntax.find_all((
            nodes.Extends, nodes.Include, nodes.Import, nodes.FromImport,
        )))
        literal_references: list[str] = []
        for reference in reference_nodes:
            target = reference.template
            if not isinstance(target, nodes.Const) or not isinstance(
                target.value, str
            ):
                raise AssertionError(
                    f"template reference must be one static string: {name}"
                )
            literal_references.append(target.value)
        discovered = tuple(meta.find_referenced_templates(syntax))
        if any(not isinstance(item, str) for item in discovered):
            raise AssertionError(
                f"template reference has an unsupported dynamic shape: {name}"
            )
        if sorted(discovered) != sorted(literal_references):
            raise AssertionError(
                f"template reference has an unsupported candidate shape: {name}"
            )
        active.add(name)
        try:
            for target in literal_references:
                visit(target)
        finally:
            active.remove(name)
        visited.add(name)

    for template_name in sorted(governed):
        visit(template_name)


class ImpactManifestTests(unittest.TestCase):
    def test_manifest_catalog_is_bounded_and_rechecked_per_invocation(self):
        with mock.patch.object(
            RUNNER, "discover_tests", wraps=RUNNER.discover_tests,
        ) as discover:
            first = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
            self.assertEqual(2, discover.call_count)
            second = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
            self.assertEqual(4, discover.call_count)
        self.assertEqual(first, second)

    def test_catalog_cli_keeps_real_selectors_and_ledger_unchanged(self):
        ledger = ROOT / "test_cases/script_test_approved_hashes.json"
        before = ledger.read_bytes()
        output = io.StringIO()
        with (
            redirect_stdout(output),
            mock.patch.object(RUNNER, "discover_tests", wraps=RUNNER.discover_tests) as discover,
            mock.patch.object(
                RUNNER, "_load_deployment_selector", wraps=RUNNER._load_deployment_selector,
            ) as selectors,
        ):
            self.assertEqual(0, RUNNER.main(["--list-suites"]))
        self.assertEqual(2, discover.call_count)
        self.assertEqual(
            ["tools/_package_common.py"],
            [call.args[1] for call in selectors.call_args_list],
        )
        self.assertEqual(before, ledger.read_bytes())
        for suite_id in EXPECTED_TEST_SUITES:
            self.assertIn(suite_id, output.getvalue())

    def test_cached_test_reference_rechecks_actual_leaf_at_use(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "test_probe.py"
            path.write_text("# independent probe\n", encoding="utf-8")
            available = {"test_cases.test_probe": path}
            RUNNER._validate_test_ids(
                root, available, "probe", available=available,
            )
            path.unlink()
            for kind in ("missing", "symlink", "directory"):
                with self.subTest(kind=kind):
                    if kind == "symlink":
                        target = root / "target.py"
                        target.write_text("# different leaf\n", encoding="utf-8")
                        path.symlink_to(target)
                    elif kind == "directory":
                        path.mkdir()
                    with self.assertRaisesRegex(RUNNER.ImpactError, "missing test module"):
                        RUNNER._validate_test_ids(
                            root, available, "probe", available=available,
                        )
                    if kind == "symlink":
                        path.unlink()

    def test_catalog_end_rescan_rejects_added_removed_and_rebound_mapping(self):
        original = RUNNER.discover_tests(ROOT)
        for kind in ("added", "removed", "rebound"):
            changed = dict(original)
            key = sorted(original)[0]
            if kind == "added":
                changed["test_cases.test_unmapped_private_probe"] = ROOT / "test_cases/probe.py"
            elif kind == "removed":
                changed.pop(key)
            else:
                changed[key] = ROOT / "test_cases/different_probe.py"
            with (
                self.subTest(kind=kind),
                mock.patch.object(RUNNER, "discover_tests", side_effect=[original, changed]),
                self.assertRaisesRegex(RUNNER.ImpactError, "inventory changed"),
            ):
                RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)

    @staticmethod
    def _write_hostile_deployment_selectors(
        root: Path,
    ) -> tuple[set[str], set[str]]:
        nonce = hashlib.sha256(os.fspath(root).encode("utf-8")).hexdigest()[:12]
        archive_selected = f"tools/ARCHIVE-SELECTOR-{nonce}.opaque"
        selected = {archive_selected}
        decoys = {
            f"SYNC-DECOY-{nonce}.opaque",
            f"tools/ARCHIVE-DECOY-{nonce}.opaque",
        }
        for relative in selected | decoys:
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"sentinel: {relative}\n", encoding="utf-8")

        package_selector = root / "tools/_package_common.py"
        package_selector.parent.mkdir(parents=True, exist_ok=True)
        package_selector.write_text(
            "def deployment_archive_source_paths(root):\n"
            f"    return ({archive_selected!r},)\n",
            encoding="utf-8",
        )
        return selected, decoys

    def test_runner_consumes_each_real_selector_through_unpatched_helper(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected, decoys = self._write_hostile_deployment_selectors(root)
            actual = RUNNER.deployment_authority_paths(root)
            self.assertEqual(expected, actual)
            self.assertTrue(decoys.isdisjoint(actual))

    def test_real_archive_selector_matches_real_package_filter_growth(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            day0 = root / "DAY0-Prepare"
            project = day0 / "customer"
            project.mkdir(parents=True)
            for name in (
                "01-global.yaml",
                "02-devices_config.csv",
                "02-dhcp-subnet_config.csv",
            ):
                (project / name).write_text(f"fixture: {name}\n", encoding="utf-8")
            # Archive selection is the subject of this test; keep its project
            # inputs valid under the independent R22 package-input contract.
            (project / "01-global.yaml").write_text(
                "common:\n  mgmt:\n    dhcp-server:\n      status: disabled\n"
                "    ztp:\n      status: disabled\n", encoding="utf-8",
            )
            (project / "02-dhcp-subnet_config.csv").write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n", encoding="utf-8",
            )
            # The upload selector now requires the setup-selected real workbook.
            # Keep this archive-growth fixture on that supported path so a
            # missing selector entry, rather than an invalid P2P input, fails it.
            from openpyxl import Workbook

            workbook = Workbook()
            workbook.active.title = "P2P"
            workbook.active.append(("src", "dst"))
            workbook.save(project / "p2p-20260923.xlsx")
            (project / "p2p.xlsx").symlink_to("p2p-20260923.xlsx")
            required = (
                ".dockerignore",
                "tools/_package_common.py",
                "tools/deployment_lock.py",
                "tools/tar-for-download.py",
                "tools/password-update.py",
                "DAY0-Prepare/11-load.py",
                "DAY0-Prepare/12-ztp-monitor.py",
                "DAY0-Prepare/13-unload.py",
                "ztp/tools/nvue_normalizer.py",
                "ztp/optimize/feedback.py",
                "ztp/tools/sample_links.py",
                "ztp/templates/ztp-bootstrap.sh",
                "ztp/templates/ztp.json",
            )
            for relative in required:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"fixture: {relative}\n", encoding="utf-8")
            nonce = hashlib.sha256(
                os.fspath(root).encode("utf-8"),
            ).hexdigest()[:12]
            selected = f"tools/archive-selector-{nonce}.mjs"
            decoys = {
                f"tools/README-{nonce}.md",
                f"tools/archive-selector-{nonce}.txt",
            }
            for relative in {selected} | decoys:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"candidate: {relative}\n", encoding="utf-8")

            with mock.patch.multiple(
                ARCHIVE,
                ROOT=root,
                DAY0=day0,
                MANIFEST=root / "ztp/.setup_manifest",
                TOOLS_DIR=root / "tools",
            ), redirect_stdout(io.StringIO()):
                output = root / "archive.tar.gz"
                args = type("Args", (), {
                    "project": os.fspath(project),
                    "output": output,
                    "force": False,
                    "max_file_size_mib": 50,
                    "include_images": False,
                    "include_apps": False,
                    "apps_platform": None,
                    "apps_platforms": set(),
                    "include_firmware": False,
                    "exclude_project_images": False,
                })()
                package_keywords = {"day0_all": True}
                if "artifact_kind" in inspect.signature(
                    ARCHIVE.create_package,
                ).parameters:
                    package_keywords["artifact_kind"] = "upload"
                ARCHIVE.create_package(args, **package_keywords)
                with tarfile.open(output, "r:gz") as archive:
                    packaged = {
                        member.name.removeprefix("./")
                        for member in archive.getmembers()
                    }
                selector_selected = set(
                    ARCHIVE.deployment_archive_source_paths(root),
                )

            self.assertIn(selected, packaged)
            self.assertIn(selected, selector_selected)
            self.assertTrue(decoys.isdisjoint(packaged))
            self.assertTrue(decoys.isdisjoint(selector_selected))

    def test_runner_distinguishes_selector_load_errors_from_ungoverned_output(self):
        selector_paths = (
            "tools/_package_common.py",
        )
        for relative in selector_paths:
            for failure in ("missing", "import-error"):
                with self.subTest(relative=relative, failure=failure), \
                        tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    self._write_hostile_deployment_selectors(root)
                    selector = root / relative
                    if failure == "missing":
                        selector.unlink()
                    else:
                        selector.write_text(
                            "raise RuntimeError('hostile selector import')\n",
                            encoding="utf-8",
                        )
                    with self.assertRaisesRegex(
                        RUNNER.ImpactError,
                        rf"selector.*(?:load|configuration).*{re.escape(relative)}|"
                        rf"{re.escape(relative)}.*selector.*(?:load|configuration)",
                    ) as raised:
                        RUNNER.deployment_authority_paths(root)
                    self.assertNotRegex(
                        str(raised.exception),
                        r"ungoverned|unmapped|deployment authority paths? missing",
                    )

    def test_manifest_rejects_every_real_selector_growth_before_approval(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        governed = set(manifest["scripts"]) | set(manifest["tracked_support"])
        forbidden = (
            "UNBOUND-ROOT.html",
            "ztp/config/cumulus/template/03-templates-j2/UNBOUND.yaml.j2",
            "infra/docker/UNBOUND.runtime-support",
        )
        for relative in forbidden:
            with self.subTest(relative=relative), mock.patch.object(
                RUNNER, "discover_source_scripts", return_value=manifest["scripts"],
            ), mock.patch.object(
                RUNNER, "deployment_authority_paths", create=True,
                return_value=governed | {relative},
            ), self.assertRaisesRegex(
                RUNNER.ImpactError,
                rf"deployment.*authority.*{re.escape(relative)}|"
                rf"{re.escape(relative)}.*deployment.*authority",
            ):
                RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)

    def test_all_runner_modes_reject_selector_growth_without_touching_ledger(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        governed = set(manifest["scripts"]) | set(manifest["tracked_support"])
        relative = "UNBOUND-SELECTED.html"
        modes = (
            ("require-full", ("--check", "--require-full")),
            ("list", ("--list",)),
            ("list-suites", ("--list-suites",)),
        )
        with tempfile.TemporaryDirectory() as directory:
            approvals = Path(directory) / "approved.json"
            with mock.patch.object(
                RUNNER, "discover_source_scripts", return_value=manifest["scripts"],
            ), mock.patch.object(
                RUNNER, "deployment_authority_paths", return_value=governed,
            ):
                valid = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
                snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, valid)
            RUNNER.atomic_write_approvals(approvals, snapshot)
            before = approvals.read_bytes()
            for label, mode in modes:
                with self.subTest(mode=label), mock.patch.object(
                    RUNNER, "discover_source_scripts", return_value=manifest["scripts"],
                ), mock.patch.object(
                    RUNNER, "deployment_authority_paths", create=True,
                    return_value=governed | {relative},
                ), redirect_stdout(io.StringIO()), redirect_stderr(
                    io.StringIO(),
                ) as stderr:
                    code = RUNNER.main([
                        "--manifest", str(MANIFEST_PATH),
                        "--approvals", str(approvals),
                        *mode,
                    ])
                    self.assertEqual(2, code)
                    self.assertRegex(
                        stderr.getvalue(),
                        rf"deployment.*authority.*{relative}|"
                        rf"{relative}.*deployment.*authority",
                    )
                    self.assertEqual(before, approvals.read_bytes())

    def test_every_deployment_writer_source_is_governed(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        governed = set(manifest["scripts"]) | set(manifest["tracked_support"])
        archive_sources = set(ARCHIVE.deployment_archive_source_paths(ROOT))

        self.assertLessEqual(
            archive_sources,
            governed,
            "every byte selected by archive deployment authority must invalidate "
            "the local full-test approval when it changes",
        )

    def test_tracked_support_symlink_binds_link_target_and_resolved_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = root / "first.log"
            second = root / "second.log"
            first.write_text("same payload\n", encoding="utf-8")
            second.write_text("same payload\n", encoding="utf-8")
            link = root / "selected.log"
            link.symlink_to("first.log")
            first_digest = RUNNER.sha256_support_path(root, "selected.log")
            link.unlink()
            link.symlink_to("second.log")
            second_digest = RUNNER.sha256_support_path(root, "selected.log")

        self.assertNotEqual(
            first_digest, second_digest,
            "retargeting a governed support link must invalidate approval even "
            "when both targets currently have identical bytes",
        )

    def test_p10_bridge_support_hash_is_project_independent_without_following_the_leaf(self):
        logs = ("01-inventory.log", "02-port-mapping.log", "03-splitter.log")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            day0 = root / "DAY0-Prepare"
            expected = {}
            for family, members in (("nvos", logs), ("cumulus", logs + (
                    "lldpq-template.dot", "air-template-no-oob.json", "air-template.json"))):
                for member in members:
                    name = f"ztp/config/{family}/template/P2P/{member}"
                    raw = "../../../../../DAY0-Prepare/activate-project/p2p-rules/" + member
                    (root / name).parent.mkdir(parents=True, exist_ok=True)
                    (root / name).symlink_to(raw)
                    # The whole-shard source identity uses link: + literal
                    # readlink text; retain the source path in this SHA too.
                    expected[name] = hashlib.sha256((name + "\0link:" + raw).encode()).hexdigest()
            for project in ("a", "b"):
                rules = day0 / project / "p2p-rules"
                rules.mkdir(parents=True)
                for member in {Path(n).name for n in expected}:
                    (rules / member).write_text(project + "-" + member)
            for selection in (None, "a", "b"):
                if selection:
                    (day0 / "activate-project").symlink_to(selection)
                with self.subTest(selection=selection), mock.patch.object(
                        RUNNER, "sha256_file", side_effect=AssertionError("must not read project bytes")):
                    self.assertEqual(expected, {n: RUNNER.sha256_support_path(root, n) for n in expected})
                if selection:
                    (day0 / "activate-project").unlink()

    def test_p10_bridge_support_hash_refuses_replacement_and_keeps_ordinary_support_rules(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            name = "ztp/config/cumulus/template/P2P/air-template.json"
            leaf = root / name
            leaf.parent.mkdir(parents=True)
            file = leaf.parent / "other.json"
            file.write_bytes(b"first")
            leaf.symlink_to(file.name)
            with self.assertRaises(RUNNER.ImpactError):
                RUNNER.sha256_support_path(root, name)
            leaf.unlink()
            leaf.write_bytes(b"regular substitute")
            with self.assertRaises(RUNNER.ImpactError):
                RUNNER.sha256_support_path(root, name)
            ordinary = leaf.parent / "other-link.json"
            ordinary.symlink_to(file.name)
            before = RUNNER.sha256_support_path(root, ordinary.relative_to(root).as_posix())
            file.write_bytes(b"second")
            self.assertNotEqual(before, RUNNER.sha256_support_path(root, ordinary.relative_to(root).as_posix()))
            file.unlink()
            with self.assertRaises(RUNNER.ImpactError):
                RUNNER.sha256_support_path(root, ordinary.relative_to(root).as_posix())
            for member in ("01-inventory.log", "02-port-mapping.log", "03-splitter.log",
                           "air-template-no-oob.json", "air-template.json", "lldpq-template.dot"):
                seed = "DAY0-Prepare/template/p2p-rules/" + member
                (root / seed).parent.mkdir(exist_ok=True, parents=True)
                for payload in (b"template-v1", b"template-v2"):
                    (root / seed).write_bytes(payload)
                    self.assertEqual(hashlib.sha256(payload).hexdigest(), RUNNER.sha256_support_path(root, seed))

    def test_every_test_module_has_exactly_one_primary_suite(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        suites = manifest["test_suites"]
        self.assertEqual(EXPECTED_TEST_SUITES, [suite["id"] for suite in suites])

        memberships = {}
        for suite in suites:
            self.assertTrue(suite["description"].strip())
            for test_id in suite["tests"]:
                memberships.setdefault(test_id, []).append(suite["id"])

        discovered = set(RUNNER.discover_tests(ROOT))
        self.assertEqual(discovered, set(memberships))
        self.assertEqual(
            {},
            {
                test_id: suite_ids
                for test_id, suite_ids in memberships.items()
                if len(suite_ids) != 1
            },
        )

    def test_manifest_rejects_test_missing_from_primary_suites(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        removed = manifest["test_suites"][0]["tests"].pop()
        self.assertTrue(removed.startswith("test_cases.test_"))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(RUNNER.ImpactError, "tests without primary suite"):
                RUNNER.load_and_validate_manifest(ROOT, path)

    def test_suite_selection_unions_categories_without_full_discovery(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        selection = RUNNER.select_test_suites(
            manifest, ["deployment-runtime", "ztp-runtime"],
        )
        self.assertFalse(selection.full_suite)
        self.assertIn("test_cases.test_v3122_generic_docker_deploy", selection.tests)
        self.assertIn("test_cases.test_ztp_release_core_review", selection.tests)
        self.assertNotIn("test_cases.test_documentation_catalog", selection.tests)
        self.assertTrue(any("deployment-runtime" in item for item in selection.reasons))
        self.assertTrue(any("ztp-runtime" in item for item in selection.reasons))

    def test_suite_dispatch_is_read_only_for_approval_ledger(self):
        with (
            mock.patch.object(RUNNER, "run_selection", return_value=0) as run,
            mock.patch.object(RUNNER, "atomic_write_approvals") as approve,
        ):
            code = RUNNER.main([
                "--suite", "repository-governance",
                "--suite", "vm-validation",
            ])
        self.assertEqual(0, code)
        approve.assert_not_called()
        selection = run.call_args.args[1]
        self.assertIn("test_cases.test_change_aware_test_runner", selection.tests)
        self.assertIn("test_cases.test_vm_validation_runner", selection.tests)

    def test_list_suites_prints_catalog_without_running_tests(self):
        output = io.StringIO()
        with (
            redirect_stdout(output),
            mock.patch.object(RUNNER, "run_selection") as run,
        ):
            code = RUNNER.main(["--list-suites"])
        self.assertEqual(0, code)
        run.assert_not_called()
        rendered = output.getvalue()
        for suite_id in EXPECTED_TEST_SUITES:
            self.assertIn(suite_id, rendered)
        for suite_id in RETIRED_R1_TEST_SUITES:
            self.assertNotIn(f"  {suite_id} (", rendered)

    def test_unittest_output_is_buffered_for_success_but_replayed_for_failure(self):
        real_run = subprocess.run

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cases = root / "test_cases"
            cases.mkdir()
            (cases / "__init__.py").write_text("", encoding="utf-8")
            (cases / "test_noisy_pass.py").write_text(
                "import unittest\n"
                "class NoisyPass(unittest.TestCase):\n"
                "    def test_expected_negative_path(self):\n"
                "        print('EXPECTED-NEGATIVE-OUTPUT')\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )

            calls = []

            def capture(command, **kwargs):
                completed = real_run(
                    command, capture_output=True, text=True, **kwargs,
                )
                calls.append((command, completed))
                return completed

            with mock.patch.object(RUNNER.subprocess, "run", side_effect=capture):
                result = RUNNER.run_selection(
                    root, RUNNER.Selection(full_suite=True), verbose=False,
                )

            self.assertEqual(0, result)
            command, completed = calls.pop()
            self.assertIn("-b", command)
            self.assertNotIn(
                "EXPECTED-NEGATIVE-OUTPUT", completed.stdout + completed.stderr,
            )

            (cases / "test_noisy_failure.py").write_text(
                "import unittest\n"
                "class NoisyFailure(unittest.TestCase):\n"
                "    def test_real_failure(self):\n"
                "        print('REAL-FAILURE-DIAGNOSTIC')\n"
                "        self.fail('real failure')\n",
                encoding="utf-8",
            )
            with mock.patch.object(RUNNER.subprocess, "run", side_effect=capture):
                result = RUNNER.run_selection(
                    root,
                    RUNNER.Selection(tests={"test_cases.test_noisy_failure"}),
                    verbose=False,
                )

            self.assertEqual(1, result)
            command, completed = calls.pop()
            self.assertIn("-b", command)
            combined = completed.stdout + completed.stderr
            self.assertIn("REAL-FAILURE-DIAGNOSTIC", combined)
            self.assertIn("FAILED", combined)

    def test_unittest_children_never_inherit_operator_stdin(self):
        selections = (
            RUNNER.Selection(full_suite=True),
            RUNNER.Selection(tests={"test_cases.test_dummy"}),
        )
        for selection in selections:
            with self.subTest(full_suite=selection.full_suite), mock.patch.object(
                RUNNER.subprocess, "run",
                return_value=subprocess.CompletedProcess([], 0),
            ) as execute, mock.patch.object(RUNNER, "preflight_selection"):
                self.assertEqual(0, RUNNER.run_selection(ROOT, selection, False))

            call = execute.call_args
            self.assertEqual(ROOT, call.kwargs["cwd"])
            self.assertFalse(call.kwargs["check"])
            self.assertEqual(
                subprocess.DEVNULL, call.kwargs.get("stdin"),
                "unittest must not consume an operator terminal or deployment prompt input",
            )

    def test_rendered_runtime_bootstraps_are_not_source_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = (
                "ztp/templates/ztp-bootstrap.sh",
                "ztp/ztp-bootstrap_oob.sh",
                "ztp/ztp-bootstrap_oobofoob.sh",
            )
            for relative in paths:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("#!/bin/sh\n", encoding="utf-8")
            scratch = root / ".codex_tmp_review/audit.py"
            scratch.parent.mkdir(parents=True)
            scratch.write_text("print('scratch')\n", encoding="utf-8")
            ignored_production = root / ".private/production.py"
            ignored_production.parent.mkdir(parents=True)
            ignored_production.write_text("print('production')\n", encoding="utf-8")
            exported_installer = (
                root / "outputs/docker-bundles/example/deploy-upload-archive.py"
            )
            exported_installer.parent.mkdir(parents=True)
            exported_installer.write_text(
                "print('immutable exported artifact copy')\n", encoding="utf-8",
            )
            (root / ".gitignore").write_text(
                ".private/production.py\n", encoding="utf-8"
            )

            discovered = RUNNER.discover_source_scripts(root)

        self.assertIn("ztp/templates/ztp-bootstrap.sh", discovered)
        self.assertNotIn("ztp/ztp-bootstrap_oob.sh", discovered)
        self.assertNotIn("ztp/ztp-bootstrap_oobofoob.sh", discovered)
        self.assertNotIn(".codex_tmp_review/audit.py", discovered)
        self.assertNotIn(
            "outputs/docker-bundles/example/deploy-upload-archive.py",
            discovered,
            "output bundles are immutable artifacts, not executable source roots",
        )
        self.assertIn(
            ".private/production.py", discovered,
            "an arbitrary hidden/ignored script must still fail closed into inventory",
        )

    def test_source_discovery_prunes_only_known_non_source_subtrees(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative in (
                "infra/entry.py",
                ".private/ignored_but_governed.py",
                ".codex_tmp-decoy.py",
                "99-output-decoy.py",
                "test_cases/node_modules/deep/irrelevant.py",
                "outputs/docker-bundles/deep/irrelevant.py",
                "monitor/cabletracker-main/deep/irrelevant.py",
            ):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("pass\n", encoding="utf-8")

            scanned = []
            real_scandir = os.scandir

            def observing_scandir(path):
                scanned.append(Path(path).relative_to(root).as_posix())
                return real_scandir(path)

            with mock.patch.object(os, "scandir", side_effect=observing_scandir), \
                    mock.patch.object(Path, "rglob", side_effect=AssertionError(
                        "source discovery traversed the entire tree"
                    )):
                discovered = RUNNER.discover_source_scripts(root)

        self.assertEqual(
            {".private/ignored_but_governed.py": ".private/ignored_but_governed.py",
             "infra/entry.py": "infra/entry.py"},
            discovered,
        )
        self.assertFalse(
            any(path.startswith(("test_cases", "outputs", "monitor/cabletracker-main"))
                for path in scanned),
            scanned,
        )

    def test_registered_nested_worktree_is_not_governed_but_decoys_are(self):
        public = load_repository_module(
            "nested_worktree_public_entrypoints",
            ROOT / "test_cases/test_all_script_entrypoints.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
            subprocess.run(
                ["git", "-C", str(root), "-c", "user.name=Fixture",
                 "-c", "user.email=fixture@example.invalid", "commit",
                 "--allow-empty", "-qm", "baseline"],
                check=True,
            )
            parent = root / "ztp/config/cumulus/template/.claude/worktrees"
            parent.mkdir(parents=True)
            nested = parent / "real-linked"
            subprocess.run(
                ["git", "-C", str(root), "worktree", "add", "-q", "--detach",
                 str(nested), "HEAD"],
                check=True,
            )
            (nested / "unrelated.py").write_text("pass\n", encoding="utf-8")
            decoy = parent / "fake-linked"
            decoy.mkdir()
            (decoy / ".git").write_text(
                "gitdir: /nonexistent/worktree\n", encoding="utf-8"
            )
            (decoy / "new-production.py").write_text(
                "pass\n", encoding="utf-8"
            )
            source = root / "infra/new-production.py"
            source.parent.mkdir()
            source.write_text("pass\n", encoding="utf-8")

            actual = RUNNER.discover_source_scripts(root)
            with mock.patch.object(public, "ROOT", root):
                public_paths = {
                    path.relative_to(root).as_posix()
                    for path in public.source_scripts()
                }
            dotgit = nested / ".git"
            original_marker = dotgit.read_text(encoding="utf-8")
            dotgit.write_text(
                "gitdir: /nonexistent/worktree\n", encoding="utf-8"
            )
            try:
                tampered = RUNNER.discover_source_scripts(root)
            finally:
                dotgit.write_text(original_marker, encoding="utf-8")

        self.assertNotIn(
            "ztp/config/cumulus/template/.claude/worktrees/real-linked/unrelated.py",
            actual,
        )
        self.assertIn(
            "ztp/config/cumulus/template/.claude/worktrees/fake-linked/new-production.py",
            actual,
        )
        self.assertIn("infra/new-production.py", actual)
        self.assertEqual(set(actual), public_paths)
        self.assertIn(
            "ztp/config/cumulus/template/.claude/worktrees/real-linked/unrelated.py",
            tampered,
            "a stale or forged Git marker must not exempt a production script",
        )

    def test_unmapped_governed_script_still_rejects_manifest(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        actual = dict(manifest["scripts"])
        actual["infra/new-production.py"] = "infra/new-production.py"
        with mock.patch.object(
            RUNNER, "discover_source_scripts", return_value=actual,
        ):
            with self.assertRaisesRegex(
                RUNNER.ImpactError,
                r"source inventory differs from manifest: unmapped=infra/new-production.py",
            ):
                RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)

    def test_public_entrypoint_gate_uses_same_pruned_source_frame(self):
        public = load_repository_module(
            "h22_public_entrypoints", ROOT / "test_cases/test_all_script_entrypoints.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative in (
                "infra/entry.py", ".private/entry.py",
                "outputs/deep/ignored.py", "test_cases/deep/ignored.py",
                "ztp/99-output-old/deep/ignored.py",
            ):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("pass\n", encoding="utf-8")
            (root / "alias.py").symlink_to("infra/entry.py")
            (root / "ethernet/monitor").mkdir(parents=True, exist_ok=True)
            (root / "ethernet/monitor/analyze-tool").symlink_to("../../infra/entry.py")
            with mock.patch.object(public, "ROOT", root), mock.patch.object(
                Path, "rglob", side_effect=AssertionError(
                    "public entrypoint gate must share pruned discovery"
                ),
            ):
                public_paths = {
                    path.relative_to(root).as_posix()
                    for path in public.source_scripts()
                }
            governed = RUNNER.discover_source_scripts(root)
        self.assertEqual(set(governed), public_paths)
        self.assertEqual("infra/entry.py", governed["alias.py"])
        self.assertEqual("infra/entry.py", governed["ethernet/monitor/analyze-tool"])
        self.assertEqual(
            {".private/entry.py", "alias.py", "ethernet/monitor/analyze-tool", "infra/entry.py"},
            public_paths,
        )

    def test_every_source_and_symlink_alias_has_direct_and_workflow_mapping(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        actual = RUNNER.discover_source_scripts(ROOT)
        self.assertEqual(actual, manifest["scripts"])
        self.assertGreaterEqual(len(actual), 100)
        self.assertNotIn("test_cases/run_related_tests.py", actual)
        self.assertEqual(
            [
                "test_cases/fixtures/bounded_inner_fd_fixture.py",
                ".dockerignore",
                ".gitattributes",
                ".github/workflows/monitor-authority-root.yml",
                ".github/workflows/tests.yml",
                ".gitignore",
                "AGENTS.md",
                "Dockerfile",
                "docker/logrotate-http-ztp.conf",
                "docker/rsyslog-dhcp.conf",
                "docker/supervisord.conf",
                "docs/scripts/README.md",
                "test_cases/fixtures/public-project/01-global.yaml.example",
                "test_cases/fixtures/public-project/02-devices_config.csv.example",
                "test_cases/fixtures/public-project/02-dhcp-subnet_config.csv.example",
                "index.html",
                "infra/infra-neutral.conf",
                "requirements-dev.txt",
                "test_cases/audit_public_tree.py",
                "test_cases/REAL_ENVIRONMENT.md",
                "test_cases/monitor_authority_root_warden.py",
                "test_cases/monitor_authority_source_guard.py",
                "test_cases/private_public_fixture_input.py",
                "test_cases/public_project_fixture.py",
                "test_cases/splitter_profile_fixture.py",
                "test_cases/module_loader.py",
                "test_cases/run_monitor_authority_entrypoints.sh",
                "test_cases/run_related_tests.py",
                "test_cases/full_shard_plan.json",
                "test_cases/run_vm_validation.py",
                "user-manual.html",
                "DAY0-Prepare/template/.management-pubkeys",
                "DAY0-Prepare/template/01-global.yaml",
                "DAY0-Prepare/template/02-devices_config.csv",
                "DAY0-Prepare/template/02-dhcp-subnet_config.csv",
                "DAY0-Prepare/template/99-output-backup/.gitkeep",
                "DAY0-Prepare/template/99-output-dhcp/.gitkeep",
                "DAY0-Prepare/template/99-output-eth/.gitkeep",
                "DAY0-Prepare/template/99-output-ib_nvl/.gitkeep",
                "DAY0-Prepare/template/99-output-ib_nvl/bringup/ndr-upgrade-logs/.gitkeep",
                "DAY0-Prepare/template/99-output-ib_nvl/bringup/xdr-initial-setup-logs/.gitkeep",
                "DAY0-Prepare/template/99-output-ib_nvl/bringup/xdr-upgrade-logs/.gitkeep",
                "DAY0-Prepare/template/99-output-infra/.gitkeep",
                "DAY0-Prepare/template/99-output-monitor/.gitkeep",
                "DAY0-Prepare/template/99-output-p2p/.gitkeep",
                "DAY0-Prepare/template/99-output-ztp/.gitkeep",
                "DAY0-Prepare/template/laptop.pub",
                "DAY0-Prepare/template/mgmt-server.pub",
                "tools/lldp-analyze-tool/04-lldp-device-aliases.json",
                "ztp/config/cumulus/ar_profile_custom.conf",
                "ztp/config/cumulus/default.yaml",
                "ztp/config/cumulus/default_5.16.5.yaml",
                "ztp/config/cumulus/template/P2P/01-inventory.log",
                "ztp/config/cumulus/template/P2P/02-port-mapping.log",
                "ztp/config/cumulus/template/P2P/03-splitter.log",
                "ztp/config/cumulus/template/P2P/air-template-no-oob.json",
                "ztp/config/cumulus/template/P2P/air-template.json",
                "ztp/config/cumulus/template/P2P/lldpq-template.dot",
                "ztp/config/cumulus/template/03-templates-j2/_bridge_l2vlans.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/_dhcp_relay.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/_direct_vlan_ports.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/_global_evpn.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/_l2_svis.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/_management_eth0_dhcp.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/_management_eth0_static.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/_management_eth1.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/border.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/oob-core.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/oob-leaf.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/oob-rack-tor.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/oob-su-leaf.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/oob-su-spine.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/oobofoob-leaf.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/oobofoob-spine.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/tan-cp-1gleaf.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/tan-cp-leaf.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/tan-hps-leaf.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/tan-leaf.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/tan-spine.yaml.j2",
                "ztp/config/cumulus/template/03-templates-j2/tan-su-leaf.yaml.j2",
                "ztp/config/nvos/default.yaml",
                "ztp/config/nvos/disable-password-hardening.nv",
                "ztp/config/nvos/template/P2P/01-inventory.log",
                "ztp/config/nvos/template/P2P/02-port-mapping.log",
                "ztp/config/nvos/template/P2P/03-splitter.log",
                "ztp/templates/ztp.json",
                "test_cases/fixtures/nvos-system-health.txt",
                "test_cases/fixtures/nvos-25.02.8008-system-version.txt",
                "test_cases/fixtures/nvos-six-cpld-firmware.txt",
                "test_cases/native_bios_isolation.py",
                "test_cases/native_bios_physical_io.py",
                "test_cases/native_bios_safe_image.py",
                "test_cases/native_bios_stub_sources.py",
                "test_cases/native_cpld_physical_io.py",
                "test_cases/native_cpld_safe_image.py",
                "test_cases/native_cpld_stub_sources.py",
                "test_cases/native_os_dual_channel.py",
                "test_cases/native_os_physical_bridge.py",
                "test_cases/native_os_safe_image.py",
                "test_cases/native_os_stub_sources.py",
                "test_cases/native_os_test_isolation.py",
                "test_cases/scp_native_cpld_bridge_isolation.py",
                "test_cases/ibsw_switch_sim.py",
                "monitor/issue-tracker/cabletracker/mapping_v4.json",
                "test_cases/issue_tracker_template.py",
                "monitor/issue-tracker/engine.lock.json",
                # 2026-10-23 unified dependency table (phase 1).
                "infra/dependencies.json",
                "infra/requirements-issue-tracker-engine.txt",
                "infra/requirements-ibsw-upgrade.txt",
                # H2 removes the retired SDK routing helper; retain the supported macOS upgrade venv.
                "infra/requirements-ibsw-upgrade-macos-cp39.txt",
                "infiniband/bringup/xdr-initial-setup/infra-neutral.conf",
                # 2026-11-07 (v3.1.0 M1a): support modules of the tests the 11-load batch brought in.
                "test_cases/linux_runtime_lock_model.py",
                "test_cases/source_tools_fixture.py",
                "test_cases/subprocess_timeout_evidence.py",
                # 2026-11-07 (v3.1.1 WP-14, M4): the shared MAC spelling fixture of the identity module.
                "test_cases/fixtures/mac_spellings.tsv",
                # 2026-11-07 (v3.1.1 WP-13, I-034): the IB analyzer's port model table ships
                # with its code until G14-1, so it is deployment authority.
                "tools/ibdiagnet-analyze-tool/config/port_profiles.csv",
                # 2026-11-07 (v3.1.1 WP-8, R-013): the template's new directory sentinels.
                "DAY0-Prepare/template/99-output-ib_nvl/bringup/ufm-setup-upgrade-logs/.gitkeep",
                "DAY0-Prepare/template/99-output-monitor/ethernet/.gitkeep",
                "DAY0-Prepare/template/99-output-monitor/spectrumX/.gitkeep",
                "DAY0-Prepare/template/99-output-monitor/infiniband/.gitkeep",
                "DAY0-Prepare/template/99-output-monitor/infiniband/ufm-ibdiagnet/.gitkeep",
                "DAY0-Prepare/template/99-output-monitor/infiniband/ufm-info/.gitkeep",
                "DAY0-Prepare/template/99-output-monitor/nvlink/.gitkeep",
                # v3.1.5 WP-9 P050: the exact shared initial-setup test helper.
                "test_cases/initial_setup_jump_fixture.py",
                "test_cases/ibsw_linux_fixture_tools.py",
                "test_cases/ibsw_upgrade_runtime_fixture.py",
                "test_cases/initial_setup_public_workflow_vector.py",
                "DAY0-Prepare/template/p2p-rules/01-inventory.log",
                "DAY0-Prepare/template/p2p-rules/02-port-mapping.log",
                "DAY0-Prepare/template/p2p-rules/03-splitter.log",
                "DAY0-Prepare/template/p2p-rules/air-template-no-oob.json",
                "DAY0-Prepare/template/p2p-rules/air-template.json",
                "DAY0-Prepare/template/p2p-rules/cvt-template.xlsx",
                "DAY0-Prepare/template/p2p-rules/lldpq-template.dot",
                "tools/os-image-sources.json",
                "test_cases/v5r_converter_launch_guard.py",
                "monitor/templates/monitor_app.js",
                "monitor/templates/monitor_shell.html",
                "monitor/templates/monitor_styles.css",
                "monitor/templates/topology_viewer.html",
                "test_cases/initial_setup_cache_file_fixture.py",
                "test_cases/validation_unittest.py",
                "ztp/tools/spx_config/profiles/leaf-5.17.json",
                "ztp/tools/spx_config/profiles/leaf-5.18.json",
                "ztp/tools/spx_config/profiles/nvue-schema-5.18.json",
                "ztp/tools/spx_config/profiles/spine-5.17.json",
                "ztp/tools/spx_config/profiles/spine-5.18.json",
                "ztp/tools/spx_config/profiles/telemetry-5.18.json",
                "ztp/tools/spx_config/site_network/inventory.ini",
                "ztp/tools/spx_config/site_network/profiles/denver-v1.json",
                "ztp/tools/spx_config/site_network/profiles/tainan-v1.json",
                "ztp/tools/spx_config/site_network/templates/aaa.j2",
                "ztp/tools/spx_config/site_network/templates/acl.j2",
                "ztp/tools/spx_config/site_network/templates/bonding_ports.j2",
                "ztp/tools/spx_config/site_network/templates/control.j2",
                "ztp/tools/spx_config/site_network/templates/dhcp_relay.j2",
                "ztp/tools/spx_config/site_network/templates/dhcp_server.j2",
                "ztp/tools/spx_config/site_network/templates/dns.j2",
                "ztp/tools/spx_config/site_network/templates/enable_routing_protocols.j2",
                "ztp/tools/spx_config/site_network/templates/hostname.j2",
                "ztp/tools/spx_config/site_network/templates/ipv6_neighbor_discovery.j2",
                "ztp/tools/spx_config/site_network/templates/lo_port.j2",
                "ztp/tools/spx_config/site_network/templates/mgmt_port.j2",
                "ztp/tools/spx_config/site_network/templates/mlag.j2",
                "ztp/tools/spx_config/site_network/templates/mlag_peerlink.j2",
                "ztp/tools/spx_config/site_network/templates/ntp.j2",
                "ztp/tools/spx_config/site_network/templates/qos.j2",
                "ztp/tools/spx_config/site_network/templates/radius.j2",
                "ztp/tools/spx_config/site_network/templates/roce.j2",
                "ztp/tools/spx_config/site_network/templates/routing_configs.j2",
                "ztp/tools/spx_config/site_network/templates/snmp.j2",
                "ztp/tools/spx_config/site_network/templates/stp.j2",
                "ztp/tools/spx_config/site_network/templates/svi_ports.j2",
                "ztp/tools/spx_config/site_network/templates/switch_nvue_yaml_conf_template.j2",
                "ztp/tools/spx_config/site_network/templates/swp_ports.j2",
                "ztp/tools/spx_config/site_network/templates/syslog.j2",
                "ztp/tools/spx_config/site_network/templates/tacacs.j2",
                "ztp/tools/spx_config/site_network/templates/telemetry.j2",
                "ztp/tools/spx_config/site_network/templates/timezone.j2",
                "ztp/tools/spx_config/site_network/templates/vlans.j2",
                "ztp/tools/spx_config/site_network/templates/vtep.j2",
                "ztp/tools/spx_config/site_network/templates/vtep_anycast_mac.j2",
                "ztp/tools/spx_config/templates/interfaces/loopback.j2",
                "ztp/tools/spx_config/templates/interfaces/management.j2",
                "ztp/tools/spx_config/templates/interfaces/switch_ports.j2",
                "ztp/tools/spx_config/templates/lld.html.j2",
                "ztp/tools/spx_config/templates/lld/routing_l3evpn.j2",
                "ztp/tools/spx_config/templates/lld/routing_pure_l3.j2",
                "ztp/tools/spx_config/templates/nvue-5.17.yaml.j2",
                "ztp/tools/spx_config/templates/nvue-generated.yaml.j2",
                "ztp/tools/spx_config/templates/qos/roce.j2",
                "ztp/tools/spx_config/templates/routing/adaptive_routing.j2",
                "ztp/tools/spx_config/templates/routing/bfd.j2",
                "ztp/tools/spx_config/templates/routing/overlay.j2",
                "ztp/tools/spx_config/templates/routing/policies.j2",
                "ztp/tools/spx_config/templates/routing/tenants.j2",
                "ztp/tools/spx_config/templates/routing/underlay.j2",
                "ztp/tools/spx_config/templates/snippets/adaptive_routing.conf.j2",
                "ztp/tools/spx_config/templates/system/accounts.j2",
                "ztp/tools/spx_config/templates/system/base.j2",
                "ztp/tools/spx_config/templates/system/lldp.j2",
                "ztp/tools/spx_config/templates/system/ntp.j2",
                "ztp/tools/spx_config/templates/system/snippets.j2",
                "ztp/tools/spx_config/templates/telemetry/telemetry.j2",
                "ztp/tools/spx_config/web/account.css",
                "ztp/tools/spx_config/web/account.js",
                "ztp/tools/spx_config/web/air-console.js",
                "ztp/tools/spx_config/web/air-report.css",
                "ztp/tools/spx_config/web/air-report.html",
                "ztp/tools/spx_config/web/air-report.js",
                "ztp/tools/spx_config/web/air-shell-page.js",
                "ztp/tools/spx_config/web/air-shell.css",
                "ztp/tools/spx_config/web/air-shell.html",
                "ztp/tools/spx_config/web/air-topology.css",
                "ztp/tools/spx_config/web/air-topology.js",
                "ztp/tools/spx_config/web/air.css",
                "ztp/tools/spx_config/web/air.js",
                "ztp/tools/spx_config/web/app.js",
                "ztp/tools/spx_config/web/appearance.css",
                "ztp/tools/spx_config/web/clusters.css",
                "ztp/tools/spx_config/web/examples/two-tier-pure-l3.yaml",
                "ztp/tools/spx_config/web/examples/two-tier-small.yaml",
                "ztp/tools/spx_config/web/examples/two-tier.yaml",
                "ztp/tools/spx_config/web/g6-LICENSE.txt",
                "ztp/tools/spx_config/web/g6-vendor.json",
                "ztp/tools/spx_config/web/g6.min.js",
                "ztp/tools/spx_config/web/index.html",
                "ztp/tools/spx_config/web/nvidia-logo.svg",
                "ztp/tools/spx_config/web/preferences.js",
                "ztp/tools/spx_config/web/site-choices.js",
                "ztp/tools/spx_config/web/site-network.css",
                "ztp/tools/spx_config/web/site-network.js",
                "ztp/tools/spx_config/web/style.css",
                "ztp/tools/spx_config/web/translations.json",
                "ztp/tools/spx_config/web/xterm-LICENSE.txt",
                "ztp/tools/spx_config/web/xterm.css",
                "ztp/tools/spx_config/web/xterm.js",
                "apps/README.md",
                "firmware/README.md",
                "image/README.md",
                "DAY0-Prepare/template/intra-rack.xlsx",
                "test_cases/fixtures/v3128/bcm-active.info.txt",
                "test_cases/fixtures/v3128/bcm-passive.info.txt",
                "test_cases/fixtures/v3128/cmsh-device-list-2312.txt",
                "test_cases/fixtures/v3128/cmsh-device-list.txt",
            ],
            manifest["tracked_support"],
        )
        self.assertNotEqual(
            actual["infiniband/monitor/cron.sh"],
            "infiniband/monitor/cron.sh",
        )

        image_test = "test_cases.test_os_image_download"
        [direct] = [rule for rule in manifest["test_rules"] if rule["id"] == "os_image_download_direct"]
        self.assertEqual(["tools/os-image-download.py", "tools/os_image_transfer.py"], direct["paths"])
        self.assertEqual([image_test, "test_cases.test_v3122_cli_unified"], direct["tests"])
        [workflow] = [
            rule for rule in manifest["workflows"] if rule["id"] == "os_image_prepare_load_and_v2_route"
        ]
        self.assertEqual(
            [
                "tools/os-image-download.py",
                "tools/os_image_transfer.py",
                "DAY0-Prepare/11-load.py",
                "tools/deployment_lock.py",
                "infiniband/bringup/xdr-upgrade/upgrade.py",
                "tools/ibsw_upgrade_contract.py",
                "tools/ibsw_device.py",
                "tools/fleet_engine.py",
                "tools/project_contract.py",
                "tools/project_pointer.py",
            ],
            workflow["members"],
        )
        self.assertEqual([image_test], workflow["tests"])
        image_policy_selection = RUNNER.select_tests(
            ROOT, manifest, ["tools/os-image-sources.json"], RUNNER.PendingChanges(),
        )
        self.assertFalse(image_policy_selection.full_suite)
        self.assertIn(image_test, image_policy_selection.tests)

    def test_new_unmapped_script_fails_closed(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        removed = next(iter(manifest["scripts"]))
        del manifest["scripts"][removed]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(RUNNER.ImpactError, "source inventory differs"):
                RUNNER.load_and_validate_manifest(ROOT, path)

    def test_runtime_contract_asset_change_invalidates_approval_and_selects_tests(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        relative = "docker/supervisord.conf"
        self.assertIn(relative, manifest["tracked_support"])
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        approvals = RUNNER.snapshot_as_json(snapshot)
        changed = RUNNER.Snapshot(
            manifest_sha256=snapshot.manifest_sha256,
            scripts=snapshot.scripts,
            tests=snapshot.tests,
            support={
                **snapshot.support,
                relative: "f" * 64,
            },
        )
        pending = RUNNER.detect_pending(changed, approvals)
        self.assertEqual({relative}, pending.support)

        selection = RUNNER.select_tests(ROOT, manifest, [], pending)
        self.assertIn(relative, selection.changed_paths)
        self.assertIn("test_cases.test_v3122_generic_docker_deploy", selection.tests)

    def test_output_infra_sentinel_bytes_invalidate_approval_and_select_req19(self):
        relative = "DAY0-Prepare/template/99-output-infra/.gitkeep"
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        self.assertIn(relative, manifest["tracked_support"])
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        self.assertEqual(
            hashlib.sha256((ROOT / relative).read_bytes()).hexdigest(),
            snapshot.support[relative],
        )
        changed = RUNNER.Snapshot(
            manifest_sha256=snapshot.manifest_sha256,
            scripts=snapshot.scripts,
            tests=snapshot.tests,
            support={**snapshot.support, relative: "f" * 64},
        )
        pending = RUNNER.detect_pending(
            changed, RUNNER.snapshot_as_json(snapshot),
        )
        self.assertEqual({relative}, pending.support)
        selected = RUNNER.select_tests(ROOT, manifest, [], pending)
        self.assertIn(relative, selected.changed_paths)
        self.assertIn("test_cases.test_req19_infra_log_contract", selected.tests)
        self.assertIn("test_cases.test_req19_infra_log_workflow", selected.tests)

    def test_real_environment_card_change_selects_req10c_and_req14_contracts(self):
        relative = "test_cases/REAL_ENVIRONMENT.md"
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        self.assertIn(relative, manifest["tracked_support"])
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        changed = RUNNER.Snapshot(
            manifest_sha256=snapshot.manifest_sha256,
            scripts=snapshot.scripts,
            tests=snapshot.tests,
            support={**snapshot.support, relative: "f" * 64},
        )
        pending = RUNNER.detect_pending(
            changed, RUNNER.snapshot_as_json(snapshot),
        )
        self.assertEqual({relative}, pending.support)
        selected = RUNNER.select_tests(ROOT, manifest, [], pending)
        self.assertIn(relative, selected.changed_paths)
        self.assertIn("test_cases.test_req10c_auto_contract", selected.tests)
        self.assertIn("test_cases.test_req14_active_provenance_workflow", selected.tests)

    def test_xdr_v1_retirement_selects_from_dependency_table_and_readme(self):
        # WP-4a's retirement check reads both files. Select it directly, not
        # via a manifest-change full suite or by replacing existing consumers.
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        retirement = "test_cases.test_ibsw_upgrade_retirement"
        for path, preserved in (
            ("docs/scripts/infiniband/bringup/xdr-upgrade/upgrade.md", {
                "test_cases.test_documentation_catalog",
                "test_cases.test_project_contracts",
                "test_cases.test_deployment_writer_lock",
            }),
            ("infra/dependencies.json", {
                "test_cases.test_deps_table",
                "test_cases.test_deps_table_workflow",
                "test_cases.test_issue_tracker_engine_runtime",
                "test_cases.test_change_aware_test_runner",
            }),
        ):
            with self.subTest(path=path):
                selection = RUNNER.select_tests(
                    ROOT, manifest, [path], RUNNER.PendingChanges(),
                )
                self.assertEqual({path}, selection.changed_paths)
                self.assertFalse(selection.full_suite, selection.reasons)
                self.assertLessEqual(preserved, selection.tests)
                self.assertIn(retirement, selection.tests)

    def test_script_selects_direct_contract_and_multi_script_workflow(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        approvals = RUNNER.snapshot_as_json(snapshot)
        pending = RUNNER.detect_pending(snapshot, approvals)
        selection = RUNNER.select_tests(
            ROOT, manifest, ["ztp/config/isc-dhcp-server/c1-generate_dhcp.py"], pending,
        )
        self.assertFalse(selection.full_suite)
        self.assertIn("test_cases.test_load_release_transaction", selection.tests)
        self.assertIn("test_cases.test_full_flow_integration", selection.tests)
        self.assertTrue(any("workflow" in reason for reason in selection.reasons))

    def test_req8_emitter_change_selects_public_cli_help_contract(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        selection = RUNNER.select_tests(
            ROOT,
            manifest,
            ["monitor/tools/collection_v2_emitter.py"],
            RUNNER.PendingChanges(),
        )
        self.assertFalse(selection.full_suite)
        self.assertIn("test_cases.test_req8_public_cli_help_contract", selection.tests)
        self.assertTrue(
            any("-> rule req8_public_cli_help" in reason for reason in selection.reasons)
        )

    def test_global_template_change_selects_service_endpoint_contract(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        selection = RUNNER.select_tests(
            ROOT,
            manifest,
            ["DAY0-Prepare/template/01-global.yaml"],
            RUNNER.PendingChanges(),
        )
        self.assertFalse(selection.full_suite)
        self.assertIn("test_cases.test_service_endpoint_convergence", selection.tests)

    def test_nvos_ztp_template_selects_its_render_contract(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        selection = RUNNER.select_tests(
            ROOT, manifest, ["ztp/templates/ztp.json"],
            RUNNER.detect_pending(snapshot, RUNNER.snapshot_as_json(snapshot)),
        )
        self.assertFalse(selection.full_suite)
        self.assertIn("test_cases.test_project_contracts", selection.tests)
        self.assertIn("test_cases.test_ztp_release_core_review", selection.tests)

    def test_canonical_script_change_expands_all_shared_symlink_paths(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        selection = RUNNER.select_tests(
            ROOT,
            manifest,
            ["ethernet/monitor/cron.sh"],
            RUNNER.detect_pending(snapshot, RUNNER.snapshot_as_json(snapshot)),
        )
        self.assertTrue(
            {
                "ethernet/monitor/cron.sh",
                "infiniband/monitor/cron.sh",
                "nvlink/monitor/cron.sh",
            }.issubset(selection.changed_paths)
        )
        self.assertIn("test_cases.test_monitor_stack_review", selection.tests)

    def test_unknown_changed_path_falls_back_to_full_suite(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        selection = RUNNER.select_tests(
            ROOT, manifest, ["new-domain/behavior.conf"],
            RUNNER.detect_pending(snapshot, RUNNER.snapshot_as_json(snapshot)),
        )
        self.assertTrue(selection.full_suite)

    def test_complete_rules_bind_exact_template_and_default_authorities(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        complete = [
            rule for rule in manifest["path_rules"]
            if rule.get("complete_tracked_support") is True
        ]
        self.assertEqual(4, len(complete))
        by_paths = {tuple(rule["paths"]): rule for rule in complete}
        self.assertEqual(
            {TEMPLATE_AUTHORITY_PATTERN, *DEFAULT_AUTHORITY_PATTERNS,
             "DAY0-Prepare/template/p2p-rules/*", "monitor/templates/*"},
            {path for paths in by_paths for path in paths},
        )
        template_rule = by_paths[(TEMPLATE_AUTHORITY_PATTERN,)]
        default_rule = by_paths[DEFAULT_AUTHORITY_PATTERNS]
        self.assertNotIn("full_suite", template_rule)
        self.assertNotIn("full_suite", default_rule)
        self.assertEqual(
            [
                "test_cases.test_project_contracts",
                "test_cases.test_v2_project_schema",
                "test_cases.test_v2_generation_flow",
                "test_cases.test_issue0007_role_link_contract",
                "test_cases.test_issue0007_role_link_workflow",
                "test_cases.test_req8_template_refactor_contract",
                "test_cases.test_change_aware_test_runner",
                "test_cases.test_flow_release_platform_matrix",
            ],
            template_rule["tests"],
        )
        self.assertEqual(
            [
                "test_cases.test_load_release_transaction",
                "test_cases.test_project_contracts",
                "test_cases.test_v2_generation_flow",
                "test_cases.test_v2_project_schema",
                "test_cases.test_change_aware_test_runner",
            ],
            default_rule["tests"],
        )

    def test_p10_rule_seed_registration_is_exact_and_selects_its_consumers(self):
        prefix = "DAY0-Prepare/template/p2p-rules/"
        expected = {"01-inventory.log", "02-port-mapping.log", "03-splitter.log",
                    "air-template-no-oob.json", "air-template.json", "cvt-template.xlsx", "lldpq-template.dot"}
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.assertEqual(sorted(prefix + n for n in expected),
                         [p for p in manifest["tracked_support"] if p.startswith(prefix)])
        actual = RUNNER._complete_tracked_support_snapshot(ROOT, prefix + "*")
        self.assertEqual({prefix + n for n in expected}, set(actual))
        [authority] = [r for r in manifest["path_rules"] if r["paths"] == [prefix + "*"]]
        self.assertIs(True, authority["complete_tracked_support"])
        for member in sorted(expected):
            with self.subTest(member=member):
                required = {"test_p2p_selection_contract", "test_setup_link_spec_contract",
                            "test_deployment_writer_lock"}
                if member.endswith(".log"):
                    required.update(("test_ib_cvt_project_output", "test_load_ib_cvt",
                                     "test_p2p_selection_workflow", "test_load_release_transaction"))
                if member == "02-port-mapping.log":
                    required.update(("test_collection_cycle_worker_contract", "test_collection_cycle_handoff_workflow"))
                if member == "cvt-template.xlsx":
                    required.update(("test_load_ib_cvt", "test_setup_link_reconcile_contract",
                                     "test_p10_unclassified_raw_links", "test_v5r_page_lock_workflow"))
                if member in ("01-inventory.log", "03-splitter.log", "air-template.json",
                              "air-template-no-oob.json", "lldpq-template.dot"):
                    required.add("test_ztp_release_core_review")
                if member in ("01-inventory.log", "air-template-no-oob.json"):
                    required.add("test_topology_consistency")
                if member == "01-inventory.log":
                    required.add("test_air_retained_servers_contract")
                if member in ("lldpq-template.dot", "air-template-no-oob.json"):
                    required.add("test_generation_input_binding_workflow")
                required.update(("test_project_link_inputs_workflow", "test_activate_project_air_workflow",
                                 "test_activate_project_readers_workflow", "test_activate_project_services_workflow",
                                 "test_activate_project_status_workflow", "test_activate_project_unsetup_workflow",
                                 "test_independent_ib_csv_workflow"))
                if member in ("01-inventory.log", "02-port-mapping.log", "lldpq-template.dot", "air-template-no-oob.json"):
                    required.add("test_xlsx_zero_row_fail_closed")
                if member.endswith(".json"):
                    required.add("test_air_retained_servers_contract")
                selected = RUNNER.select_tests(ROOT, manifest, [prefix + member], RUNNER.PendingChanges())
                self.assertFalse(selected.full_suite)
                self.assertLessEqual({"test_cases." + n for n in required}, selected.tests)

    def test_manifest_rejects_unbound_complete_member_with_proof_diagnostic(self):
        template_missing = (
            "_bridge_l2vlans.yaml.j2", "_dhcp_relay.yaml.j2",
            "_direct_vlan_ports.yaml.j2", "_global_evpn.yaml.j2",
        )
        missing_paths = [
            "ztp/config/cumulus/template/03-templates-j2/" + name
            for name in template_missing
        ] + [
            "ztp/config/cumulus/default.yaml",
            "ztp/config/cumulus/default_5.16.5.yaml",
            "ztp/config/nvos/default.yaml",
        ]
        for missing in missing_paths:
            with self.subTest(missing=missing):
                manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
                complete = [
                    rule for rule in manifest["path_rules"]
                    if rule.get("complete_tracked_support") is True
                    and any(
                        RUNNER.path_matches(missing, [pattern])
                        for pattern in rule["paths"]
                    )
                ]
                self.assertEqual(1, len(complete), missing)
                manifest["tracked_support"].remove(missing)
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / "manifest.json"
                    path.write_text(json.dumps(manifest), encoding="utf-8")
                    deployment_authority = RUNNER.deployment_authority_paths(ROOT)
                    with mock.patch.object(
                        RUNNER, "deployment_authority_paths",
                        return_value=deployment_authority | {missing},
                    ), self.assertRaisesRegex(
                        RUNNER.ImpactError,
                        rf"^deployment authority paths are ungoverned: "
                        rf"{re.escape(missing)}$",
                    ):
                        RUNNER.load_and_validate_manifest(ROOT, path)
                    with self.assertRaisesRegex(
                        RUNNER.ImpactError,
                        rf"unbound-on-disk=.*{re.escape(Path(missing).name)}"
                        r".*full-suite proof",
                    ):
                        RUNNER.load_and_validate_manifest(ROOT, path)

    def test_complete_set_reconciliation_reports_both_sorted_asymmetries(self):
        with self.assertRaisesRegex(
            RUNNER.ImpactError,
            r"unbound-on-disk=a/one, a/two; pinned-but-missing=a/old; "
            r"full-suite proof",
        ):
            RUNNER._reconcile_complete_tracked_support(
                "path_rules[fixture]",
                {"a/two", "a/one"},
                {"a/old"},
            )

    def test_complete_rule_schema_rejects_unknown_keys_and_non_boolean_flag(self):
        mutations = (
            ("unknown", "unreviewed_complete_policy", True, "unknown keys"),
            ("string", "complete_tracked_support", "true", "boolean"),
            ("integer", "complete_tracked_support", 1, "boolean"),
            ("null", "complete_tracked_support", None, "boolean"),
            ("full-suite-string", "full_suite", "true", "boolean"),
            ("full-suite-integer", "full_suite", 1, "boolean"),
        )
        for label, key, value, diagnostic in mutations:
            with self.subTest(label=label):
                manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
                manifest["path_rules"][1][key] = value
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / "manifest.json"
                    path.write_text(json.dumps(manifest), encoding="utf-8")
                    with self.assertRaisesRegex(RUNNER.ImpactError, diagnostic):
                        RUNNER.load_and_validate_manifest(ROOT, path)

    def test_complete_discovery_uses_positive_direct_authority_roots(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            templates = root / "authority/templates"
            templates.mkdir(parents=True)
            (templates / "role.yaml.j2").write_text("role\n", encoding="utf-8")
            (templates / "_partial.yaml.j2").write_text(
                "partial\n", encoding="utf-8",
            )
            nested = templates / "nested"
            nested.mkdir()
            (nested / "hidden.yaml.j2").write_text("hidden\n", encoding="utf-8")
            generated = root / "DAY0-Prepare/demo/99-output-eth/x_combine"
            generated.mkdir(parents=True)
            (generated / "default.yaml").write_text("output\n", encoding="utf-8")
            defaults = root / "authority/defaults"
            defaults.mkdir()
            (defaults / "default.yaml").write_text("input\n", encoding="utf-8")

            self.assertEqual(
                {
                    "authority/templates/_partial.yaml.j2",
                    "authority/templates/role.yaml.j2",
                },
                RUNNER._complete_tracked_support_matches(
                    root, "authority/templates/*.yaml.j2",
                ),
            )
            self.assertEqual(
                {"authority/defaults/default.yaml"},
                RUNNER._complete_tracked_support_matches(
                    root, "authority/defaults/default*.yaml",
                ),
            )

    def test_manifest_never_hashes_complete_members_through_ordinary_path_api(self):
        complete_paths = {
            "ztp/config/cumulus/template/03-templates-j2/" + name
            for name in EXPECTED_TEMPLATE_AUTHORITY_NAMES
        } | {
            "ztp/config/cumulus/default.yaml",
            "ztp/config/cumulus/default_5.16.5.yaml",
            "ztp/config/nvos/default.yaml",
            "monitor/templates/monitor_app.js",
            "monitor/templates/monitor_shell.html",
            "monitor/templates/monitor_styles.css",
            "monitor/templates/topology_viewer.html",
        }
        ordinary_hasher = RUNNER.sha256_support_path

        def guarded_hash(root, relative):
            if relative in complete_paths:
                self.fail(
                    f"complete member reached ordinary pathname hasher: {relative}"
                )
            return ordinary_hasher(root, relative)

        with mock.patch.object(
            RUNNER, "sha256_support_path", side_effect=guarded_hash,
        ):
            RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)

    def test_complete_root_fstat_fault_closes_every_held_descriptor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            authority = root / "authority"
            authority.mkdir()
            (authority / "match.yaml").write_text("safe\n", encoding="utf-8")
            before = set(os.listdir("/dev/fd"))
            with (
                mock.patch.object(
                    RUNNER.os, "fstat", side_effect=OSError("injected fstat fault"),
                ),
                self.assertRaisesRegex(RUNNER.ImpactError, "authority root"),
            ):
                RUNNER._complete_tracked_support_matches(
                    root, "authority/*.yaml",
                )
            self.assertEqual(before, set(os.listdir("/dev/fd")))

    def test_complete_discovery_rejects_unsafe_pattern_grammar(self):
        bad_patterns = (
            "/absolute/*.yaml", "../outside/*.yaml", "authority/**/x.yaml",
            "authority/wild*/x.yaml", "authority/exact.yaml",
            "authority/nu\x00l/*.yaml", r"authority\windows\*.yaml",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "authority").mkdir()
            for pattern in bad_patterns:
                with self.subTest(pattern=pattern), self.assertRaisesRegex(
                    RUNNER.ImpactError, "complete tracked support pattern",
                ):
                    RUNNER._complete_tracked_support_matches(root, pattern)

    def test_complete_discovery_rejects_root_and_matching_member_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outside = root / "outside"
            outside.mkdir()
            (outside / "x.yaml").write_text("x\n", encoding="utf-8")
            (root / "linked-root").symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(RUNNER.ImpactError, "authority root"):
                RUNNER._complete_tracked_support_matches(
                    root, "linked-root/*.yaml",
                )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real_parent = root / "real-parent"
            authority = real_parent / "authority"
            authority.mkdir(parents=True)
            (authority / "x.yaml").write_text("x\n", encoding="utf-8")
            (root / "linked-parent").symlink_to(
                real_parent, target_is_directory=True,
            )
            with self.assertRaisesRegex(RUNNER.ImpactError, "authority root"):
                RUNNER._complete_tracked_support_matches(
                    root, "linked-parent/authority/*.yaml",
                )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            authority = root / "authority"
            authority.mkdir()
            (authority / "match.yaml").write_text("payload\n", encoding="utf-8")
            self.assertEqual(
                {"authority/match.yaml"},
                RUNNER._complete_tracked_support_matches(root, "authority/*.yaml"),
            )

        for shape in ("symlink-inside", "symlink-outside", "hardlink", "directory"):
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                authority = root / "authority"
                authority.mkdir()
                target = (
                    authority / "nonmatching.source"
                    if shape == "symlink-inside" else root / "target"
                )
                target.write_text("payload\n", encoding="utf-8")
                member = authority / "match.yaml"
                if shape.startswith("symlink"):
                    member.symlink_to(target)
                elif shape == "hardlink":
                    os.link(target, member)
                else:
                    member.mkdir()
                with self.assertRaisesRegex(
                    RUNNER.ImpactError, "complete tracked support member",
                ):
                    RUNNER._complete_tracked_support_matches(
                        root, "authority/*.yaml",
                    )

    def test_complete_snapshot_rejects_root_and_member_rebinding_races(self):
        phases = (
            "root-before-open",
            "root-after-scan",
            "member-before-open",
            "member-after-read",
        )
        for phase in phases:
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                authority = root / "authority"
                authority.mkdir()
                member = authority / "match.yaml"
                member.write_text("reviewed\n", encoding="utf-8")
                mutated = False

                def mutate(observed_phase, _relative):
                    nonlocal mutated, authority, member
                    if mutated or observed_phase != phase:
                        return
                    mutated = True
                    if phase.startswith("root-"):
                        authority.rename(root / "held-authority")
                        authority = root / "authority"
                        authority.mkdir()
                        member = authority / "match.yaml"
                        member.write_text("replacement-root\n", encoding="utf-8")
                    else:
                        member.rename(authority / "held.source")
                        member.write_text("replacement-member\n", encoding="utf-8")

                with self.assertRaisesRegex(
                    RUNNER.ImpactError, "authority root|complete tracked support member",
                ):
                    RUNNER._complete_tracked_support_snapshot(
                        root, "authority/*.yaml", _test_hook=mutate,
                    )
                self.assertTrue(mutated, phase)

    def test_governed_jinja_reference_closure_is_static_and_complete(self):
        template_root = ROOT / "ztp/config/cumulus/template/03-templates-j2"
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        prefix = template_root.relative_to(ROOT).as_posix() + "/"
        governed = {
            path[len(prefix):]
            for path in manifest["tracked_support"]
            if path.startswith(prefix) and path.endswith(".yaml.j2")
        }
        self.assertEqual(EXPECTED_TEMPLATE_AUTHORITY_NAMES, governed)
        assert_static_jinja_closure(template_root, governed)

        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            (fixture / "a.yaml.j2").write_text(
                "{% include 'b.yaml.j2' %}\n", encoding="utf-8",
            )
            (fixture / "b.yaml.j2").write_text(
                "{% import 'c.yaml.j2' as c %}\n", encoding="utf-8",
            )
            (fixture / "c.yaml.j2").write_text(
                "{% from 'd.yaml.j2' import value %}\n", encoding="utf-8",
            )
            (fixture / "d.yaml.j2").write_text(
                "{% extends 'e.yaml.j2' %}\n", encoding="utf-8",
            )
            (fixture / "e.yaml.j2").write_text(
                "{% macro value() %}value{% endmacro %}\n"
                "{% block body %}body{% endblock %}\n",
                encoding="utf-8",
            )
            assert_static_jinja_closure(
                fixture, {
                    "a.yaml.j2", "b.yaml.j2", "c.yaml.j2", "d.yaml.j2",
                    "e.yaml.j2",
                },
            )

        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            (fixture / "a.yaml.j2").write_text(
                "{% include 'b.yaml.j2' %}\n", encoding="utf-8",
            )
            (fixture / "b.yaml.j2").write_text(
                "{% extends 'a.yaml.j2' %}\n", encoding="utf-8",
            )
            with self.assertRaisesRegex(AssertionError, "cycle"):
                assert_static_jinja_closure(
                    fixture, {"a.yaml.j2", "b.yaml.j2"},
                )

        bad_sources = {
            "dynamic": "{% include selected_template %}\n",
            "candidate-list": "{% include ['b.yaml.j2', 'c.yaml.j2'] %}\n",
            "nested": "{% include 'nested/b.yaml.j2' %}\n",
            "missing": "{% include 'missing.yaml.j2' %}\n",
            "unpinned": "{% include 'b.yaml.j2' %}\n",
        }
        for label, source in bad_sources.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                fixture = Path(directory)
                (fixture / "a.yaml.j2").write_text(source, encoding="utf-8")
                (fixture / "b.yaml.j2").write_text("b\n", encoding="utf-8")
                (fixture / "c.yaml.j2").write_text("c\n", encoding="utf-8")
                with self.assertRaises(AssertionError):
                    assert_static_jinja_closure(fixture, {"a.yaml.j2"})

        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            (fixture / "target.source").write_text("safe: true\n", encoding="utf-8")
            (fixture / "linked.yaml.j2").symlink_to("target.source")
            with self.assertRaisesRegex(AssertionError, "regular file"):
                assert_static_jinja_closure(fixture, {"linked.yaml.j2"})

    def test_governed_jinja_closure_test_has_no_skip_predicate(self):
        method = type(self).test_governed_jinja_reference_closure_is_static_and_complete
        self.assertFalse(getattr(method, "__unittest_skip__", False))
        self.assertFalse(getattr(method, "__unittest_skip_why__", ""))

    def test_complete_authority_change_drops_proof_without_eager_full_selection(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        relatives = (
            "ztp/config/cumulus/template/03-templates-j2/"
            "_direct_vlan_ports.yaml.j2",
            "ztp/config/cumulus/template/03-templates-j2/tan-leaf.yaml.j2",
            "ztp/config/cumulus/default.yaml",
            "ztp/config/cumulus/default_5.16.5.yaml",
            "ztp/config/nvos/default.yaml",
        )
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        prior_attestation = RUNNER.full_suite_attestation(snapshot)
        for index, relative in enumerate(relatives, start=1):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as directory:
                changed = RUNNER.Snapshot(
                    manifest_sha256=snapshot.manifest_sha256,
                    scripts=snapshot.scripts,
                    tests=snapshot.tests,
                    support={**snapshot.support, relative: f"{index:x}" * 64},
                )
                self.assertFalse(
                    RUNNER.full_suite_attestation_is_current(
                        changed, prior_attestation,
                    )
                )
                pending = RUNNER.detect_pending(
                    changed,
                    {**RUNNER.snapshot_as_json(snapshot),
                     "full_suite_attestation": prior_attestation},
                )
                selection = RUNNER.select_tests(ROOT, manifest, [], pending)
                self.assertFalse(selection.full_suite)
                self.assertIn(
                    "test_cases.test_change_aware_test_runner", selection.tests,
                )
                if relative.endswith(".yaml.j2"):
                    self.assertIn(
                        "test_cases.test_flow_release_platform_matrix",
                        selection.tests,
                    )

                approvals = Path(directory) / "approved.json"
                RUNNER.atomic_write_approvals(
                    approvals, snapshot, full_suite=True,
                )
                args = RUNNER.parser().parse_args([
                    "--approvals", str(approvals), "--changed", relative,
                ])
                with (
                    mock.patch.object(
                        RUNNER, "make_snapshot", return_value=changed,
                    ),
                    mock.patch.object(RUNNER, "run_selection", return_value=0),
                ):
                    code, _state = RUNNER._one_cycle(args)
                self.assertEqual(0, code)
                approved = json.loads(approvals.read_text(encoding="utf-8"))
                self.assertNotIn("full_suite_attestation", approved)

                check = RUNNER.parser().parse_args([
                    "--approvals", str(approvals), "--check", "--require-full",
                ])
                with (
                    mock.patch.object(
                        RUNNER, "make_snapshot", return_value=changed,
                    ),
                    redirect_stderr(io.StringIO()),
                ):
                    code, _state = RUNNER._one_cycle(check)
                self.assertEqual(5, code)

    def test_new_runtime_template_is_rejected_until_safely_pinned(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            authority = root / "templates"
            authority.mkdir()
            (authority / "tan-new-role.yaml.j2").write_text(
                "- set: { {% include '_partial.yaml.j2' %} }\n", encoding="utf-8",
            )
            (authority / "_partial.yaml.j2").write_text(
                "safe: true\n", encoding="utf-8",
            )
            discovered = RUNNER._complete_tracked_support_matches(
                root, "templates/*.yaml.j2",
            )
            pinned = {"templates/tan-new-role.yaml.j2"}
            with self.assertRaisesRegex(RUNNER.ImpactError, "unbound-on-disk"):
                RUNNER._reconcile_complete_tracked_support(
                    "runtime-template-fixture", discovered, pinned,
                )
            pinned.add("templates/_partial.yaml.j2")
            RUNNER._reconcile_complete_tracked_support(
                "runtime-template-fixture", discovered, pinned,
            )
            assert_static_jinja_closure(
                authority, {Path(path).name for path in pinned},
            )
            with mock.patch.object(
                CUMULUS_GENERATOR, "TEMPLATES_DIR", str(authority),
            ):
                template_name, is_exact = CUMULUS_GENERATOR._best_template(
                    "tan-new-role", "Tan-New-Role-01",
                )
                self.assertEqual("tan-new-role.yaml.j2", template_name)
                self.assertTrue(is_exact)
                env = CUMULUS_GENERATOR.build_env()
                self.assertEqual("safe: true", env.get_template("_partial.yaml.j2").render().strip())
                rendered = CUMULUS_GENERATOR.render(
                    env, {}, "Tan-New-Role-01",
                    {"template": "tan-new-role"},
                )
            import yaml
            document = yaml.safe_load(rendered)
            self.assertEqual(1, len(document))
            self.assertIs(document[0]["set"]["safe"], True)
            self.assertEqual("enabled", document[0]["set"]["system"]["ntp"]["state"])

    def test_former_reexport_closure_detects_a_borrower_without_its_definer(self):
        borrower = "test_cases.test_p2p_selection_workflow"
        definer = "test_cases.test_load_release_transaction"
        toy = {
            "baseline_tests": [],
            "scripts": {"tools/x.py": "tools/x.py"},
            "test_rules": [{"id": "x", "paths": ["tools/x.py"], "tests": [borrower]}],
            "workflows": [],
            "path_rules": [{"paths": ["docs/y.md"], "tests": [borrower, definer]}],
        }
        self.assertEqual(
            [("tools/x.py", borrower, definer)],
            former_reexport_closure_violations(ROOT, toy, ["tools/x.py", "docs/y.md"]),
        )
        self.assertEqual(
            [("test_rules", "x", borrower, definer)], former_reexport_manifest_gaps(toy),
        )
        toy["path_rules"].append({"paths": ["docs/z.md"], "tests": [], "full_suite": True})
        toy["baseline_tests"] = [borrower]
        self.assertEqual(
            [("tools/x.py", borrower, definer)],
            former_reexport_closure_violations(ROOT, toy, ["tools/x.py", "docs/z.md"]),
        )
        self.assertEqual(
            [("baseline_tests", "baseline_tests", borrower, definer),
             ("test_rules", "x", borrower, definer)],
            former_reexport_manifest_gaps(toy),
        )

    def test_former_testcase_reexport_borrowers_keep_definers_in_related_selection(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        listed = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z"],
            env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        ).stdout.decode("utf-8").split("\0")
        paths = sorted(
            path for path in set(filter(None, listed)) | set(manifest["scripts"])
            if not (path.startswith("test_cases/test_") and path.endswith(".py"))
        )
        self.assertGreater(len(paths), 0)
        self.assertEqual([], former_reexport_closure_violations(ROOT, manifest, paths))

    def test_manifest_entries_naming_a_former_borrower_also_name_its_definer(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        self.assertEqual([], former_reexport_manifest_gaps(manifest))


class PrivateSubmoduleConsumersTests(unittest.TestCase):
    """ARCH-A4: internal non-CLI _*.py submodules inherit consumer direct + workflow tests."""

    BASE = "test_cases.test_baseline_probe"
    DIRECT_A = "test_cases.test_consumer_a_direct"
    WORKFLOW_A = "test_cases.test_consumer_a_workflow"
    DIRECT_B = "test_cases.test_consumer_b_direct"
    WORKFLOW_B = "test_cases.test_consumer_b_workflow"
    ALIAS_DIRECT = "test_cases.test_consumer_alias_direct"
    ALL_TESTS = (BASE, DIRECT_A, WORKFLOW_A, DIRECT_B, WORKFLOW_B, ALIAS_DIRECT)

    def _build_fixture(
        self,
        root: Path,
        *,
        extra_files: dict[str, str] | None = None,
        private_consumers: object = None,
        include_private_in_scripts: bool = False,
    ) -> tuple[Path, dict]:
        path = root / "tools/_package_common.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "def deployment_archive_source_paths(root): return ()\n",
            encoding="utf-8",
        )
        (root / "tools/entry-a.py").write_text(
            "def run_a():\n    return 'a'\n",
            encoding="utf-8",
        )
        (root / "monitor/entry-b.py").parent.mkdir(parents=True, exist_ok=True)
        (root / "monitor/entry-b.py").write_text(
            "def run_b():\n    return 'b'\n",
            encoding="utf-8",
        )
        (root / "ethernet/monitor").mkdir(parents=True, exist_ok=True)
        (root / "ethernet/monitor/entry-b.py").symlink_to("../../monitor/entry-b.py")
        for relative, body in (extra_files or {}).items():
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")

        (root / "test_cases").mkdir(parents=True, exist_ok=True)
        for test_id in self.ALL_TESTS:
            (root / (test_id.replace(".", "/") + ".py")).write_text(
                '"""Fixture test."""\nimport unittest\n',
                encoding="utf-8",
            )
        (root / "requirements-dev.txt").write_text(
            "# fixture lock\n",
            encoding="utf-8",
        )

        scripts = {
            "ethernet/monitor/entry-b.py": "monitor/entry-b.py",
            "monitor/entry-b.py": "monitor/entry-b.py",
            "tools/_package_common.py": "tools/_package_common.py",
            "tools/entry-a.py": "tools/entry-a.py",
        }
        if include_private_in_scripts and isinstance(private_consumers, dict):
            for key in private_consumers:
                if isinstance(key, str):
                    scripts[key] = key

        manifest: dict[str, object] = {
            "schema_version": 1,
            "baseline_tests": [self.BASE],
            "test_suites": [
                {"id": "fixture-suite", "description": "fixture", "tests": list(self.ALL_TESTS)},
            ],
            "scripts": dict(sorted(scripts.items())),
            "test_rules": [
                {"id": "entry-a-direct", "paths": ["tools/entry-a.py"], "tests": [self.DIRECT_A]},
                {"id": "entry-b-direct", "paths": ["monitor/entry-b.py"], "tests": [self.DIRECT_B]},
                {"id": "entry-b-alias-direct", "paths": ["ethernet/monitor/entry-b.py"], "tests": [self.ALIAS_DIRECT]},
                {
                    "id": "selectors-direct",
                    "paths": ["tools/_package_common.py"],
                    "tests": [self.BASE],
                },
            ],
            "workflows": [
                {
                    "id": "entry-a-workflow",
                    "members": ["tools/entry-a.py", "tools/_package_common.py"],
                    "tests": [self.WORKFLOW_A],
                },
                {
                    "id": "entry-b-workflow",
                    "members": ["monitor/entry-b.py", "ethernet/monitor/entry-b.py", "tools/_package_common.py"],
                    "tests": [self.WORKFLOW_B],
                },
            ],
            "tracked_support": ["requirements-dev.txt"],
            "path_rules": [
                {"paths": ["requirements-dev.txt"], "full_suite": True},
            ],
        }
        if private_consumers is not None:
            manifest["private_submodule_consumers"] = private_consumers
        manifest_path = root / "test_cases/script_test_manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        return manifest_path, manifest

    def test_single_and_multi_consumer_private_submodules_inherit_union_tests(self):
        for include_in_scripts in (False, True):
            with self.subTest(include_in_scripts=include_in_scripts), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                manifest_path, _raw = self._build_fixture(
                    root,
                    extra_files={
                        "tools/_single_helper.py": "def helper_a():\n    return 1\n",
                        "ztp/tools/_shared_helper.py": "def helper_ab():\n    return 2\n",
                        "monitor/tools/_monitor_helper.py": "def helper_b():\n    return 3\n",
                    },
                    private_consumers={
                        "tools/_single_helper.py": ["tools/entry-a.py"],
                        "ztp/tools/_shared_helper.py": ["tools/entry-a.py", "monitor/entry-b.py"],
                        "monitor/tools/_monitor_helper.py": ["monitor/entry-b.py"],
                    },
                    include_private_in_scripts=include_in_scripts,
                )
                validated = RUNNER.load_and_validate_manifest(root, manifest_path)
                snapshot = RUNNER.make_snapshot(root, manifest_path, validated)
                self.assertIn("tools/_single_helper.py", snapshot.scripts)
                self.assertIn("ztp/tools/_shared_helper.py", snapshot.scripts)
                self.assertIn("monitor/tools/_monitor_helper.py", snapshot.scripts)

                single = RUNNER.select_tests(
                    root, validated, ["tools/_single_helper.py"], RUNNER.PendingChanges(),
                )
                self.assertFalse(single.full_suite, single.reasons)
                self.assertEqual(
                    {self.BASE, self.DIRECT_A, self.WORKFLOW_A},
                    single.tests,
                )

                union = RUNNER.select_tests(
                    root, validated, ["ztp/tools/_shared_helper.py"], RUNNER.PendingChanges(),
                )
                self.assertFalse(union.full_suite, union.reasons)
                self.assertEqual(
                    {
                        self.BASE,
                        self.DIRECT_A,
                        self.WORKFLOW_A,
                        self.DIRECT_B,
                        self.ALIAS_DIRECT,
                        self.WORKFLOW_B,
                    },
                    union.tests,
                )

                # Pending hash change without explicit --changed also selects inherited tests.
                approvals = RUNNER.snapshot_as_json(snapshot)
                (root / "monitor/tools/_monitor_helper.py").write_text(
                    "def helper_b():\n    return 4\n",
                    encoding="utf-8",
                )
                after = RUNNER.make_snapshot(root, manifest_path, validated)
                pending = RUNNER.detect_pending(after, approvals)
                self.assertEqual({"monitor/tools/_monitor_helper.py"}, pending.scripts)
                from_pending = RUNNER.select_tests(root, validated, [], pending)
                self.assertFalse(from_pending.full_suite, from_pending.reasons)
                self.assertEqual(
                    {self.BASE, self.DIRECT_B, self.ALIAS_DIRECT, self.WORKFLOW_B},
                    from_pending.tests,
                )

    def test_unmapped_empty_or_invalid_private_submodule_fails_closed(self):
        # 1. Unmapped internal _*.py module on disk fails closed in both manifest validation and select_tests.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            manifest_path, manifest = self._build_fixture(
                root,
                extra_files={"tools/_orphan_internal.py": "VALUE = 1\n"},
            )
            with self.assertRaisesRegex(RUNNER.ImpactError, r"unmapped=tools/_orphan_internal\.py"):
                RUNNER.load_and_validate_manifest(root, manifest_path)
            with self.assertRaisesRegex(RUNNER.ImpactError, r"unmapped internal private submodule: tools/_orphan_internal\.py"):
                RUNNER.select_tests(
                    root, manifest, ["tools/_orphan_internal.py"], RUNNER.PendingChanges(),
                )

        # 2. Empty consumer list, unknown consumer, chained private consumer, CLI __main__, or non-private name fail closed.
        bad_cases = (
            (
                "empty-consumers",
                {"tools/_empty_helper.py": "VALUE = 1\n"},
                {"tools/_empty_helper.py": []},
                r"private_submodule_consumers\.tools/_empty_helper\.py cannot be empty",
            ),
            (
                "unknown-consumer",
                {"tools/_unknown_consumer.py": "VALUE = 1\n"},
                {"tools/_unknown_consumer.py": ["tools/does-not-exist.py"]},
                r"unknown consumer script: tools/does-not-exist\.py",
            ),
            (
                "chained-private-consumer",
                {
                    "tools/_first.py": "VALUE = 1\n",
                    "tools/_second.py": "VALUE = 2\n",
                },
                {
                    "tools/_first.py": ["tools/_second.py"],
                    "tools/_second.py": ["tools/entry-a.py"],
                },
                r"non-private consumer scripts: tools/_second\.py",
            ),
            (
                "cli-main-guard",
                {"tools/_cli_disguised.py": "if __name__ == '__main__':\n    pass\n"},
                {"tools/_cli_disguised.py": ["tools/entry-a.py"]},
                r"CLI __main__ entrypoint: tools/_cli_disguised\.py",
            ),
            (
                "public-module-name",
                {"tools/public_helper.py": "VALUE = 1\n"},
                {"tools/public_helper.py": ["tools/entry-a.py"]},
                r"internal _\*\.py path",
            ),
            (
                "missing-on-disk",
                {},
                {"tools/_missing_on_disk.py": ["tools/entry-a.py"]},
                r"removed=tools/_missing_on_disk\.py",
            ),
        )
        for label, extra_files, private_consumers, expected_error in bad_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                manifest_path, manifest = self._build_fixture(
                    root,
                    extra_files=extra_files,
                    private_consumers=private_consumers,
                )
                with self.assertRaisesRegex(RUNNER.ImpactError, expected_error):
                    RUNNER.load_and_validate_manifest(root, manifest_path)
                if label == "empty-consumers":
                    with self.assertRaisesRegex(RUNNER.ImpactError, expected_error):
                        RUNNER.select_tests(
                            root, manifest, ["tools/_empty_helper.py"], RUNNER.PendingChanges(),
                        )

    def test_optional_pending_manifest_sidecar_registers_batch_tests_and_submodules(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            manifest_path, _raw = self._build_fixture(
                root,
                extra_files={
                    "tools/_sidecar_helper.py": "VALUE = 7\n",
                    "test_cases/test_sidecar_batch.py": '"""Sidecar test."""\nimport unittest\n',
                },
            )
            sidecar_path = root / "test_cases/pending_manifest_sidecar.json"
            sidecar_path.write_text(
                json.dumps({
                    "schema_version": 1,
                    "private_submodule_consumers": {
                        "tools/_sidecar_helper.py": ["tools/entry-a.py"],
                    },
                    "test_suites": {
                        "fixture-suite": ["test_cases.test_sidecar_batch"],
                    },
                    "test_rules": [
                        {
                            "id": "sidecar-entry-a",
                            "paths": ["tools/entry-a.py"],
                            "tests": ["test_cases.test_sidecar_batch"],
                        },
                    ],
                }),
                encoding="utf-8",
            )
            validated = RUNNER.load_and_validate_manifest(root, manifest_path)
            selected = RUNNER.select_tests(
                root, validated, ["tools/_sidecar_helper.py"], RUNNER.PendingChanges(),
            )
            self.assertFalse(selected.full_suite, selected.reasons)
            self.assertEqual(
                {self.BASE, self.DIRECT_A, self.WORKFLOW_A, "test_cases.test_sidecar_batch"},
                selected.tests,
            )


class InitialSetupJumpSupportContractsTests(unittest.TestCase):
    """P050: preserve fourteen historical consumers and the two approved workflows."""

    SUPPORT = "test_cases/initial_setup_jump_fixture.py"
    CONSUMERS = (
        "test_cases.test_ibsw225_managed_outer_guard_workflow",
        "test_cases.test_initial_setup_bringup_results_workflow",
        "test_cases.test_initial_setup_credentials_fd_workflow",
        "test_cases.test_initial_setup_host_key_refresh_workflow",
        "test_cases.test_initial_setup_jump_sessions",
        "test_cases.test_initial_setup_offline_main",
        "test_cases.test_initial_setup_oob_spine_main",
        "test_cases.test_initial_setup_operator_reexec",
        # This consumer copies/imports the helper in its cold child source;
        # it is not a fourteenth parent-module AST ImportFrom.
        "test_cases.test_initial_setup_operator_reexec_workflow",
        "test_cases.test_initial_setup_project_names_workflow",
        "test_cases.test_initial_setup_replace_workflow",
        "test_cases.test_initial_setup_strict_stage_skeleton",
        "test_cases.test_initial_setup_summary_output",
        "test_cases.test_initial_setup_target_credentials_workflow",
        "test_cases.test_initial_setup_worker_queue",
        "test_cases.test_req10b_services_keys_workflow",
    )
    BEFORE = b"# PUBLIC-WP9-JUMP-A\n"
    AFTER = b"# PUBLIC-WP9-JUMP-B\n"
    LOCK = "requirements-dev.txt"
    LOCK_BYTES = b"# PUBLIC-WP9 lock only\n"

    def snapshot_fixture(self, root):
        """Only own inert bytes; no helper or consumer is imported/executed."""
        (root / "test_cases").mkdir()
        (root / self.SUPPORT).write_bytes(self.BEFORE)
        (root / self.LOCK).write_bytes(self.LOCK_BYTES)
        for test_id in self.CONSUMERS:
            (root / (test_id.replace(".", "/") + ".py")).write_bytes(
                b"# PUBLIC-WP9 inert consumer\n",
            )
        manifest = {
            "schema_version": 1,
            "scripts": {}, "baseline_tests": [], "test_rules": [], "workflows": [],
            "test_suites": [{"id": "public-wp9", "description": "PUBLIC toy only",
                             "tests": list(self.CONSUMERS)}],
            "tracked_support": [self.SUPPORT, self.LOCK],
            "path_rules": [{"paths": [self.SUPPORT], "tests": list(self.CONSUMERS)},
                           {"paths": [self.LOCK], "tests": list(self.CONSUMERS)}],
        }
        path = root / "test_cases/script_test_manifest.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        return path, manifest

    def test_helper_registration_is_exact_and_keeps_all_fourteen_consumers(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.assertEqual(1, manifest["tracked_support"].count(self.SUPPORT))
        self.assertNotIn(self.SUPPORT, manifest["scripts"])
        matching = [rule for rule in manifest["path_rules"]
                    if RUNNER.path_matches(self.SUPPORT, rule["paths"])]
        self.assertEqual(
            [{"paths": [self.SUPPORT], "tests": list(self.CONSUMERS)}], matching,
            "one literal path, no glob/full-suite fallback or omitted cold child",
        )
        self.assertEqual(
            hashlib.sha256((ROOT / self.SUPPORT).read_bytes()).hexdigest(),
            RUNNER.sha256_support_path(ROOT, self.SUPPORT),
        )

    def test_helper_change_selects_baseline_and_exact_fourteen_including_cold_child(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        selected = RUNNER.select_tests(
            ROOT, manifest, [self.SUPPORT], RUNNER.PendingChanges(),
        )
        self.assertFalse(selected.full_suite, "unknown-path safe full is not support mapping")
        self.assertEqual({self.SUPPORT}, selected.changed_paths)
        self.assertEqual(set(manifest["baseline_tests"]) | set(self.CONSUMERS), selected.tests)
        self.assertIn("test_cases.test_initial_setup_operator_reexec_workflow", selected.tests)

    def test_same_size_helper_byte_change_invalidates_only_its_snapshot_and_proof(self):
        with tempfile.TemporaryDirectory(prefix="wp9-jump-support-") as directory:
            root = Path(directory)
            manifest_path, manifest = self.snapshot_fixture(root)
            lock_digest = hashlib.sha256(self.LOCK_BYTES).hexdigest()
            before = RUNNER.make_snapshot(root, manifest_path, manifest)
            self.assertEqual(
                {self.SUPPORT: hashlib.sha256(self.BEFORE).hexdigest(), self.LOCK: lock_digest},
                before.support,
            )
            self.assertEqual({}, before.scripts)
            # PUBLIC metadata is independent of the machine and the real lock.
            # Only is_current's environment observation is modeled below.
            environment = {
                "python_executable": "/PUBLIC/wp9/python3", "python_implementation": "PUBLIC",
                "python_version": [3, 9, 0], "python_cache_tag": "PUBLIC-wp9",
                "platform": "PUBLIC", "machine": "PUBLIC",
                "container_toplevel_versions": ["PUBLIC-WP9==1"],
                "container_toplevel_lock_sha256": lock_digest,
            }
            proof = RUNNER.full_suite_attestation(before, environment=environment)
            self.assertEqual(environment, proof["environment"])
            approved = RUNNER.snapshot_as_json(before)
            self.assertFalse(RUNNER.detect_pending(before, approved).any())
            with mock.patch.object(RUNNER, "full_suite_environment", return_value=environment) as observed:
                self.assertTrue(RUNNER.full_suite_attestation_is_current(before, proof))
                self.assertEqual(len(self.BEFORE), len(self.AFTER))
                self.assertEqual(1, sum(a != b for a, b in zip(self.BEFORE, self.AFTER)))
                (root / self.SUPPORT).write_bytes(self.AFTER)
                after = RUNNER.make_snapshot(root, manifest_path, manifest)
                self.assertEqual(
                    {self.SUPPORT: hashlib.sha256(self.AFTER).hexdigest(), self.LOCK: lock_digest},
                    after.support,
                )
                self.assertEqual(before.manifest_sha256, after.manifest_sha256)
                self.assertEqual(before.scripts, after.scripts)
                self.assertEqual(before.tests, after.tests)
                self.assertNotEqual(before.support[self.SUPPORT], after.support[self.SUPPORT])
                self.assertEqual(
                    RUNNER.PendingChanges(support={self.SUPPORT}),
                    RUNNER.detect_pending(after, approved),
                )
                self.assertFalse(RUNNER.full_suite_attestation_is_current(after, proof))
                current = RUNNER.full_suite_attestation(after, environment=environment)
                self.assertNotEqual(proof["snapshot_sha256"], current["snapshot_sha256"])
                self.assertTrue(RUNNER.full_suite_attestation_is_current(after, current))
            self.assertEqual(
                [mock.call(expected_lock_sha256=lock_digest)] * 3, observed.call_args_list,
                "before true/old proof false/new proof true share the identical PUBLIC environment",
            )

    def test_missing_required_helper_fails_closed_in_real_snapshot(self):
        with tempfile.TemporaryDirectory(prefix="wp9-jump-missing-") as directory:
            root = Path(directory)
            manifest_path, manifest = self.snapshot_fixture(root)
            self.assertIn(self.SUPPORT, RUNNER.make_snapshot(root, manifest_path, manifest).support)
            (root / self.SUPPORT).unlink()  # Only this newly created inert toy file.
            with self.assertRaisesRegex(
                RUNNER.ImpactError,
                r"^missing tracked support file: test_cases/initial_setup_jump_fixture\.py$",
            ):
                RUNNER.make_snapshot(root, manifest_path, manifest)


class ApprovalLedgerTests(unittest.TestCase):
    def test_validation_report_accepts_only_zero_failures_and_baseline_skips(self):
        # v3.1.3 guide O2 (decided 2026-11-08 00:28) and table 4-3 row 1: the REQ10C narrow
        # exception retires with --auto, so a validation-only report is accepted only with no
        # failure at all; the other six rejections are unchanged (AGENTS.md: no weakening).
        report = {
            "tests_run": 3735,
            "failures": [],
            "errors": [],
            "skipped": [
                {"id": test_id, "reason": "existing real-environment exclusion"}
                for test_id in RUNNER.VALIDATION_BASELINE_SKIP_IDS
            ],
            "expected_failures": [],
            "unexpected_successes": [],
        }
        self.assertTrue(RUNNER.validation_report_is_exact(report))
        former_exception = (
            "test_cases.test_req10c_auto_workflow.Req10CAutoUnsetupWorkflowTests."
            "test_unsetup_preserves_noncooperating_foreign_cron_or_stops_before_write"
        )
        for changed in (
            {**report, "tests_run": 3734},
            # Any failure is refused, including a former ISSUE-0016 case with its old text.
            {**report, "failures": [{"id": "other", "traceback": "x"}]},
            {**report, "failures": [{
                "id": former_exception,
                "traceback": "AssertionError: unsetup silently erased a non-cooperating foreign entry",
            }]},
            {**report, "errors": [{"id": "other", "traceback": "x"}]},
            {**report, "skipped": report["skipped"][:-1]},
            {**report, "skipped": report["skipped"] + [{"id": "other", "reason": "x"}]},
            {**report, "expected_failures": [{"id": "other", "traceback": "x"}]},
            {**report, "unexpected_successes": ["other"]},
        ):
            with self.subTest(changed=changed):
                self.assertFalse(RUNNER.validation_report_is_exact(changed))

    def test_validation_attestation_is_not_normal_release_proof(self):
        # Table 4-3 row 2 (O2): the known-failure list is gone; the proof still says it is
        # not a release proof, and the three "not a release proof" checks are unchanged.
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        validation = RUNNER.full_suite_attestation(snapshot, validation_only=True)
        self.assertTrue(validation["validation_only"]["not_a_release_proof"])
        self.assertTrue(RUNNER.full_suite_attestation_is_current(
            snapshot, validation, validation_only=True,
        ))
        self.assertFalse(RUNNER.full_suite_attestation_is_current(snapshot, validation))
        self.assertFalse(RUNNER.full_suite_attestation_is_current(
            snapshot, RUNNER.full_suite_attestation(snapshot), validation_only=True,
        ))

    def test_validation_only_runner_intent_is_explicit(self):
        self.assertTrue(RUNNER.parser().parse_args(["--all", "--validation-only"]).validation_only)
        self.assertTrue(RUNNER.parser().parse_args([
            "--check", "--require-full", "--validation-only",
        ]).validation_only)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            RUNNER.main(["--validation-only"])

    def test_validation_only_ledger_cannot_pass_the_normal_full_gate(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        with tempfile.TemporaryDirectory() as directory:
            approvals = Path(directory) / "approved.json"
            RUNNER.atomic_write_approvals(
                approvals, snapshot, full_suite=True, validation_only=True,
            )
            strict = RUNNER.parser().parse_args([
                "--approvals", str(approvals), "--check", "--require-full",
            ])
            validation = RUNNER.parser().parse_args([
                "--approvals", str(approvals), "--check", "--require-full",
                "--validation-only",
            ])
            with redirect_stderr(io.StringIO()):
                self.assertEqual(5, RUNNER._one_cycle(strict)[0])
            self.assertEqual(0, RUNNER._one_cycle(validation)[0])

    def test_validation_only_full_approval_requires_the_exact_runner_result(self):
        with tempfile.TemporaryDirectory() as directory:
            approvals = Path(directory) / "approved.json"
            args = RUNNER.parser().parse_args([
                "--approvals", str(approvals), "--all", "--validation-only",
            ])
            with mock.patch.object(RUNNER, "run_validation_selection", return_value=1):
                self.assertEqual(1, RUNNER._one_cycle(args)[0])
            self.assertFalse(approvals.exists())
            with mock.patch.object(RUNNER, "run_validation_selection", return_value=0):
                self.assertEqual(0, RUNNER._one_cycle(args)[0])
            payload = json.loads(approvals.read_text(encoding="utf-8"))
            # Table 4-3 row 5 (O2): the retired "issue" field gives way to the release-proof flag.
            self.assertTrue(
                payload["full_suite_attestation"]["validation_only"]["not_a_release_proof"],
            )

    def test_hash_change_is_pending_and_approval_snapshot_is_exact(self):
        snapshot = RUNNER.Snapshot(
            manifest_sha256="a" * 64,
            scripts={"x.py": {"canonical": "x.py", "sha256": "b" * 64}},
            tests={"test_cases.test_x": "c" * 64},
        )
        approved = RUNNER.snapshot_as_json(snapshot)
        self.assertFalse(RUNNER.detect_pending(snapshot, approved).any())
        changed = RUNNER.Snapshot(
            manifest_sha256=snapshot.manifest_sha256,
            scripts={"x.py": {"canonical": "x.py", "sha256": "d" * 64}},
            tests=snapshot.tests,
        )
        self.assertEqual({"x.py"}, RUNNER.detect_pending(changed, approved).scripts)

    def test_test_harness_change_is_hash_tracked_without_becoming_runtime_source(self):
        baseline = RUNNER.Snapshot(
            manifest_sha256="a" * 64,
            scripts={}, tests={},
            support={"test_cases/run_related_tests.py": "b" * 64},
        )
        approved = RUNNER.snapshot_as_json(baseline)
        changed = RUNNER.Snapshot(
            manifest_sha256=baseline.manifest_sha256,
            scripts={}, tests={},
            support={"test_cases/run_related_tests.py": "c" * 64},
        )
        self.assertEqual(
            {"test_cases/run_related_tests.py"},
            RUNNER.detect_pending(changed, approved).support,
        )

    def test_failed_related_tests_do_not_update_approval_ledger(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        with tempfile.TemporaryDirectory() as directory:
            approvals = Path(directory) / "approved.json"
            RUNNER.atomic_write_approvals(approvals, snapshot)
            before = approvals.read_bytes()
            args = RUNNER.parser().parse_args([
                "--approvals", str(approvals),
                "--changed", "DAY0-Prepare/11-load.py",
            ])
            with mock.patch.object(RUNNER, "run_selection", return_value=1):
                code, _state = RUNNER._one_cycle(args)
            self.assertEqual(1, code)
            self.assertEqual(before, approvals.read_bytes())

    def test_full_suite_success_records_a_distinct_exact_attestation(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        with tempfile.TemporaryDirectory() as directory:
            approvals = Path(directory) / "approved.json"
            args = RUNNER.parser().parse_args([
                "--approvals", str(approvals), "--all",
            ])
            with mock.patch.object(RUNNER, "run_selection", return_value=0):
                code, _state = RUNNER._one_cycle(args)

            self.assertEqual(0, code)
            payload = json.loads(approvals.read_text(encoding="utf-8"))
            expected_snapshot_digest = hashlib.sha256(
                json.dumps(
                    RUNNER.snapshot_as_json(snapshot),
                    ensure_ascii=False,
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()
            self.assertEqual(
                {
                    "schema_version": 1,
                    "snapshot_sha256": expected_snapshot_digest,
                    "environment": {
                        "python_executable": str(Path(sys.executable).resolve()),
                        "python_implementation": platform.python_implementation(),
                        "python_version": list(sys.version_info[:3]),
                        "python_cache_tag": sys.implementation.cache_tag,
                        "platform": sys.platform,
                        "machine": platform.machine(),
                        "container_toplevel_versions": (
                            EXPECTED_CONTAINER_TOPLEVEL_VERSIONS
                        ),
                        "container_toplevel_lock_sha256": hashlib.sha256(
                            CONTAINER_TOPLEVEL_LOCK.read_bytes()
                        ).hexdigest(),
                    },
                    "scenario_coverage": {
                        "root-entrypoint-workflow": (
                            "NOT COVERED (requires Linux EUID 0 private namespace)"
                        ),
                    },
                },
                payload.get("full_suite_attestation"),
            )

    def test_full_suite_environment_binds_sorted_toplevel_versions_and_lock(self):
        self.assertTrue(CONTAINER_TOPLEVEL_LOCK.is_file())
        environment = RUNNER.full_suite_environment()
        self.assertEqual(
            EXPECTED_CONTAINER_TOPLEVEL_VERSIONS,
            environment["container_toplevel_versions"],
        )
        self.assertEqual(
            hashlib.sha256(CONTAINER_TOPLEVEL_LOCK.read_bytes()).hexdigest(),
            environment["container_toplevel_lock_sha256"],
        )
        self.assertEqual(
            sorted(environment["container_toplevel_versions"], key=str.casefold),
            environment["container_toplevel_versions"],
        )
        self.assertEqual(5, len(environment["container_toplevel_versions"]))

        exact_versions = {
            item.split("==", 1)[0]: item.split("==", 1)[1]
            for item in EXPECTED_CONTAINER_TOPLEVEL_VERSIONS
        }
        with mock.patch.object(
            RUNNER.importlib_metadata,
            "version",
            side_effect=lambda name: exact_versions[name],
        ) as version:
            self.assertEqual(environment, RUNNER.full_suite_environment())
        self.assertEqual(
            [mock.call(name) for name, _expected in RUNNER.CONTAINER_TOPLEVEL_REQUIREMENTS],
            version.call_args_list,
            "metadata lookup must use the five canonical distribution names exactly once",
        )

        for changed_name, expected in RUNNER.CONTAINER_TOPLEVEL_REQUIREMENTS:
            drifted = dict(exact_versions)
            drifted[changed_name] = "9.9.9"
            with (
                self.subTest(version_drift=changed_name),
                mock.patch.object(
                    RUNNER.importlib_metadata,
                    "version",
                    side_effect=lambda name, values=drifted: values[name],
                ),
                self.assertRaisesRegex(
                    RUNNER.ImpactError,
                    rf"{re.escape(changed_name)}.*{re.escape(expected)}|"
                    rf"{re.escape(expected)}.*{re.escape(changed_name)}",
                ),
            ):
                RUNNER.full_suite_environment()

        def version_without_pandas(name):
            if name == "pandas":
                raise RUNNER.importlib_metadata.PackageNotFoundError(name)
            return dict(
                item.split("==", 1) for item in EXPECTED_CONTAINER_TOPLEVEL_VERSIONS
            )[name]

        with (
            mock.patch.object(
                RUNNER.importlib_metadata,
                "version",
                side_effect=version_without_pandas,
            ),
            self.assertRaisesRegex(RUNNER.ImpactError, "top-level.*pandas|pandas.*top-level"),
        ):
            RUNNER.full_suite_environment()

        snapshot = RUNNER.Snapshot(
            manifest_sha256="a" * 64,
            scripts={}, tests={}, support=dict(CONTAINER_TOPLEVEL_LOCK_SUPPORT),
        )
        current = RUNNER.full_suite_attestation(snapshot)
        current["environment"]["container_toplevel_versions"][0] = "Jinja2==0"
        self.assertFalse(RUNNER.full_suite_attestation_is_current(snapshot, current))

        current = RUNNER.full_suite_attestation(snapshot)
        current["environment"]["container_toplevel_lock_sha256"] = "0" * 64
        self.assertFalse(RUNNER.full_suite_attestation_is_current(snapshot, current))

    def test_environment_drift_before_or_during_approval_write_keeps_the_prior_ledger(self):
        # Moved from the retired test_req7_cable_runner_workflow (7d5518d:249-310, its drift loop; REQ7
        # retirement step 3b, 2026-10-24), which drifted the retired Cable metadata: atomic_write_approvals
        # re-derives the full-suite environment before writing and again while the temporary ledger exists;
        # a drift at either point refuses, leaves no temporary file and keeps the prior ledger bytes.
        snapshot = RUNNER.Snapshot(
            manifest_sha256="a" * 64,
            scripts={}, tests={}, support=dict(CONTAINER_TOPLEVEL_LOCK_SUPPORT),
        )
        environment = RUNNER.full_suite_environment()
        real_machine = platform.machine()
        prior = b'{"prior":"must-preserve"}\n'
        for drift_call, message in ((1, "changed before approval write"),
                                    (2, "changed during approval write")):
            with self.subTest(drift=message), tempfile.TemporaryDirectory() as directory:
                approvals = Path(directory) / "approved.json"
                approvals.write_bytes(prior)
                calls = []

                def machine(drift_call=drift_call):
                    calls.append(sorted(path.name for path in Path(directory).glob(".approved.json.*")))
                    return "drifted-machine" if len(calls) == drift_call else real_machine

                with mock.patch.object(RUNNER.platform, "machine", side_effect=machine), \
                        self.assertRaisesRegex(RUNNER.ImpactError, message):
                    RUNNER.atomic_write_approvals(
                        approvals, snapshot, full_suite=True,
                        full_suite_environment_value=environment,
                    )
                self.assertEqual(drift_call, len(calls))
                self.assertEqual([], calls[0], "nothing is written before the first re-check")
                if drift_call == 2:
                    self.assertEqual(1, len(calls[1]), "the second re-check sees the temporary ledger")
                self.assertEqual(prior, approvals.read_bytes())
                self.assertEqual([], sorted(path.name for path in Path(directory).iterdir()
                                            if path.name != "approved.json"))

    def test_toplevel_version_drift_blocks_full_run_and_stales_existing_proof(self):
        manifest = {"baseline_tests": []}
        snapshot = RUNNER.Snapshot(
            manifest_sha256="a" * 64,
            scripts={}, tests={}, support=dict(CONTAINER_TOPLEVEL_LOCK_SUPPORT),
        )
        exact_versions = dict(RUNNER.CONTAINER_TOPLEVEL_REQUIREMENTS)

        def drifted_version(name):
            return "9.9.9" if name == "pandas" else exact_versions[name]

        with tempfile.TemporaryDirectory() as directory:
            approvals = Path(directory) / "approved.json"
            with mock.patch.object(
                RUNNER.importlib_metadata,
                "version",
                side_effect=lambda name: exact_versions[name],
            ):
                RUNNER.atomic_write_approvals(
                    approvals, snapshot, full_suite=True,
                )
            before = approvals.read_bytes()

            with self.subTest(operation="full-run"):
                all_args = RUNNER.parser().parse_args([
                    "--approvals", str(approvals), "--all",
                ])
                with (
                    mock.patch.object(
                        RUNNER, "load_and_validate_manifest", return_value=manifest,
                    ),
                    mock.patch.object(RUNNER, "make_snapshot", return_value=snapshot),
                    mock.patch.object(
                        RUNNER.importlib_metadata,
                        "version",
                        side_effect=drifted_version,
                    ),
                    mock.patch.object(
                        RUNNER, "run_selection", return_value=0,
                    ) as selected,
                    self.assertRaisesRegex(
                        RUNNER.ImpactError, "pandas.*2[.]3[.]3|2[.]3[.]3.*pandas",
                    ),
                ):
                    RUNNER._one_cycle(all_args)
                selected.assert_not_called()
                self.assertEqual(before, approvals.read_bytes())

            with self.subTest(operation="require-full-check"):
                check_args = RUNNER.parser().parse_args([
                    "--approvals", str(approvals), "--check", "--require-full",
                ])
                with (
                    mock.patch.object(
                        RUNNER, "load_and_validate_manifest", return_value=manifest,
                    ),
                    mock.patch.object(RUNNER, "make_snapshot", return_value=snapshot),
                    mock.patch.object(
                        RUNNER.importlib_metadata,
                        "version",
                        side_effect=drifted_version,
                    ),
                    redirect_stderr(io.StringIO()),
                ):
                    code, _state = RUNNER._one_cycle(check_args)
                self.assertEqual(5, code)

    def test_full_suite_reports_exact_root_entrypoint_coverage_boundary(self):
        snapshot = RUNNER.Snapshot(
            manifest_sha256="a" * 64,
            scripts={},
            tests={},
            support=dict(CONTAINER_TOPLEVEL_LOCK_SUPPORT),
        )
        expected = {
            "root-entrypoint-workflow": (
                "NOT COVERED (requires Linux EUID 0 private namespace)"
            ),
        }
        self.assertEqual(expected, RUNNER.full_suite_scenario_coverage())
        rendered = RUNNER.full_suite_coverage_summary(
            RUNNER.full_suite_attestation(snapshot),
        )
        self.assertEqual(
            "root-entrypoint-workflow: NOT COVERED "
            "(requires Linux EUID 0 private namespace)",
            rendered,
        )

    def test_require_full_rejects_plain_related_approval(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        with tempfile.TemporaryDirectory() as directory:
            approvals = Path(directory) / "approved.json"
            RUNNER.atomic_write_approvals(approvals, snapshot)
            args = RUNNER.parser().parse_args([
                "--approvals", str(approvals), "--check",
            ])
            args.require_full = True
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code, _state = RUNNER._one_cycle(args)

            self.assertEqual(5, code)
            self.assertIn("full-suite attestation", stderr.getvalue())

    def test_full_approval_never_mixes_snapshot_with_post_snapshot_lock_bytes(self):
        exact_versions = dict(RUNNER.CONTAINER_TOPLEVEL_REQUIREMENTS)
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            lock = base / "requirements-dev.txt"
            original = CONTAINER_TOPLEVEL_LOCK.read_bytes()
            replacement = original + b"# post-snapshot replacement\n"
            lock.write_bytes(original)
            original_hash = hashlib.sha256(original).hexdigest()
            replacement_hash = hashlib.sha256(replacement).hexdigest()
            snapshot = RUNNER.Snapshot(
                manifest_sha256="a" * 64,
                scripts={}, tests={},
                support={
                    **CONTAINER_TOPLEVEL_LOCK_SUPPORT,
                    "requirements-dev.txt": original_hash,
                },
            )
            approvals = base / "approved.json"
            args = RUNNER.parser().parse_args([
                "--approvals", str(approvals), "--all",
            ])

            def successful_selection(_root, _selection, _verbose):
                return 0

            real_atomic_write = RUNNER.atomic_write_approvals

            def replace_lock_at_atomic_write(*call_args, **call_kwargs):
                lock.write_bytes(replacement)
                return real_atomic_write(*call_args, **call_kwargs)

            with (
                mock.patch.object(RUNNER, "CONTAINER_TOPLEVEL_LOCK", lock),
                mock.patch.object(
                    RUNNER, "load_and_validate_manifest",
                    return_value={"baseline_tests": []},
                ),
                mock.patch.object(RUNNER, "make_snapshot", return_value=snapshot),
                mock.patch.object(
                    RUNNER.importlib_metadata, "version",
                    side_effect=lambda name: exact_versions[name],
                ),
                mock.patch.object(
                    RUNNER, "run_selection", side_effect=successful_selection,
                ),
                mock.patch.object(
                    RUNNER,
                    "atomic_write_approvals",
                    side_effect=replace_lock_at_atomic_write,
                ),
                self.assertRaisesRegex(
                    RUNNER.ImpactError,
                    "top-level.*lock|lock.*snapshot|source.*changed",
                ),
            ):
                RUNNER._one_cycle(args)
            self.assertFalse(
                approvals.exists(),
                "lock replacement must not mint or overwrite an approval ledger",
            )
            self.assertNotEqual(original_hash, replacement_hash)

    def test_full_approval_rolls_back_if_lock_changes_at_publish_boundary(self):
        exact_versions = dict(RUNNER.CONTAINER_TOPLEVEL_REQUIREMENTS)
        original = CONTAINER_TOPLEVEL_LOCK.read_bytes()
        replacement = original + b"# approval-publish replacement\n"
        original_hash = hashlib.sha256(original).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            lock = base / "requirements-dev.txt"
            lock.write_bytes(original)
            snapshot = RUNNER.Snapshot(
                manifest_sha256="a" * 64,
                scripts={}, tests={},
                support={
                    **CONTAINER_TOPLEVEL_LOCK_SUPPORT,
                    "requirements-dev.txt": original_hash,
                },
            )
            prior_payload = (
                json.dumps(RUNNER.snapshot_as_json(snapshot), sort_keys=True)
                + "\n"
            ).encode("utf-8")
            real_replace = RUNNER.os.replace

            for prior in (None, prior_payload):
                with self.subTest(prior_ledger=prior is not None):
                    lock.write_bytes(original)
                    approvals = base / "approved.json"
                    if prior is None:
                        approvals.unlink(missing_ok=True)
                    else:
                        approvals.write_bytes(prior)
                    replaced = False

                    def replace_and_swap_lock(source, destination, *args, **kwargs):
                        nonlocal replaced
                        if Path(destination) == approvals and not replaced:
                            replaced = True
                            lock.write_bytes(replacement)
                        return real_replace(source, destination, *args, **kwargs)

                    args = RUNNER.parser().parse_args([
                        "--approvals", str(approvals), "--all",
                    ])
                    with (
                        mock.patch.object(RUNNER, "CONTAINER_TOPLEVEL_LOCK", lock),
                        mock.patch.object(
                            RUNNER, "load_and_validate_manifest",
                            return_value={"baseline_tests": []},
                        ),
                        mock.patch.object(
                            RUNNER, "make_snapshot", return_value=snapshot,
                        ),
                        mock.patch.object(
                            RUNNER.importlib_metadata, "version",
                            side_effect=lambda name: exact_versions[name],
                        ),
                        mock.patch.object(RUNNER, "run_selection", return_value=0),
                        mock.patch.object(
                            RUNNER.os, "replace", side_effect=replace_and_swap_lock,
                        ),
                        self.assertRaisesRegex(
                            RUNNER.ImpactError,
                            "changed.*approval|approval.*changed|lock.*snapshot",
                        ),
                    ):
                        RUNNER._one_cycle(args)
                    self.assertTrue(replaced)
                    if prior is None:
                        self.assertFalse(approvals.exists())
                    else:
                        self.assertEqual(prior, approvals.read_bytes())

    def test_full_attestation_rejects_environment_or_snapshot_drift(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        payload = RUNNER.snapshot_as_json(snapshot)
        payload["full_suite_attestation"] = {
            "schema_version": 1,
            "snapshot_sha256": hashlib.sha256(
                json.dumps(
                    RUNNER.snapshot_as_json(snapshot),
                    ensure_ascii=False,
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest(),
            "environment": {
                "python_executable": str(Path(sys.executable).resolve()),
                "python_implementation": platform.python_implementation(),
                "python_version": list(sys.version_info[:3]),
                "python_cache_tag": sys.implementation.cache_tag,
                "platform": sys.platform,
                "machine": "tampered-machine",
            },
            "scenario_coverage": {
                "root-entrypoint-workflow": (
                    "NOT COVERED (requires Linux EUID 0 private namespace)"
                ),
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            approvals = Path(directory) / "approved.json"
            approvals.write_text(json.dumps(payload), encoding="utf-8")
            args = RUNNER.parser().parse_args([
                "--approvals", str(approvals), "--check",
            ])
            args.require_full = True
            with redirect_stderr(io.StringIO()):
                code, _state = RUNNER._one_cycle(args)
        self.assertEqual(5, code)

        current = RUNNER.full_suite_attestation(snapshot)
        current.pop("scenario_coverage")
        self.assertFalse(RUNNER.full_suite_attestation_is_current(snapshot, current))

        current = RUNNER.full_suite_attestation(snapshot)
        current["scenario_coverage"]["root-entrypoint-workflow"] = "PASS"
        self.assertFalse(RUNNER.full_suite_attestation_is_current(snapshot, current))

    def test_related_rerun_preserves_only_an_already_current_full_attestation(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        with tempfile.TemporaryDirectory() as directory:
            approvals = Path(directory) / "approved.json"
            RUNNER.atomic_write_approvals(
                approvals, snapshot, full_suite=True,
            )
            before = json.loads(approvals.read_text(encoding="utf-8"))[
                "full_suite_attestation"
            ]
            args = RUNNER.parser().parse_args([
                "--approvals", str(approvals),
                "--changed", "DAY0-Prepare/11-load.py",
            ])
            with mock.patch.object(RUNNER, "run_selection", return_value=0):
                code, _state = RUNNER._one_cycle(args)

            self.assertEqual(0, code)
            after = json.loads(approvals.read_text(encoding="utf-8"))
            self.assertEqual(before, after.get("full_suite_attestation"))

            RUNNER.atomic_write_approvals(approvals, snapshot)
            with mock.patch.object(RUNNER, "run_selection", return_value=0):
                code, _state = RUNNER._one_cycle(args)
            self.assertEqual(0, code)
            self.assertNotIn(
                "full_suite_attestation",
                json.loads(approvals.read_text(encoding="utf-8")),
            )

    def test_require_full_is_check_only_and_no_skip_option_exists(self):
        help_text = RUNNER.parser().format_help()
        self.assertIn("--require-full", help_text)
        self.assertNotIn("--skip-tests", help_text)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            RUNNER.main(["--require-full"])

    def test_list_mode_never_rewrites_tests_or_approvals(self):
        manifest = RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH)
        snapshot = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
        test_hashes = dict(snapshot.tests)
        with tempfile.TemporaryDirectory() as directory:
            approvals = Path(directory) / "approved.json"
            RUNNER.atomic_write_approvals(approvals, snapshot)
            before = approvals.read_bytes()
            result = subprocess.run(
                [
                    sys.executable, "-B", str(RUNNER_PATH),
                    "--approvals", str(approvals),
                    "--changed", "ztp/manual-ztp.py", "--list",
                ],
                cwd=ROOT, text=True, capture_output=True, timeout=30,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("test_cases.test_manual_applied_config", result.stdout)
            self.assertEqual(before, approvals.read_bytes())
            current = RUNNER.make_snapshot(ROOT, MANIFEST_PATH, manifest)
            self.assertEqual(test_hashes, current.tests)


class ValidationTimingDiagnosticTests(unittest.TestCase):
    """Timing is diagnostic only; the canonical validation result stays exact."""

    class _ExactValidationProbe(unittest.TestCase):
        def __init__(self, identity, outcome):
            super().__init__("runTest")
            self.identity = identity
            self.outcome = outcome

        def id(self):
            return self.identity

        def runTest(self):
            if self.outcome == "skip":
                self.skipTest("unchanged real-environment skip")

    def _exact_validation_suite(self):
        # Table 4-3 row 6 (O2): no failures any more; the four baseline skips and 3735 in all stay.
        cases = [
            self._ExactValidationProbe(identity, "skip")
            for identity in RUNNER.VALIDATION_BASELINE_SKIP_IDS
        ]
        cases.extend(
            self._ExactValidationProbe(f"synthetic.success.{index}", "pass")
            for index in range(3735 - len(cases))
        )
        return unittest.TestSuite(cases)

    class _Probe(unittest.TestCase):
        def test_success(self):
            return None

        def test_failure(self):
            self.fail("intentional diagnostic failure")

    def _suite(self):
        return unittest.TestSuite([
            self._Probe("test_success"),
            self._Probe("test_failure"),
        ])

    def test_result_measures_one_test_between_start_and_stop(self):
        case = self._Probe("test_success")
        result = VALIDATION_UNITTEST.TimedTextTestResult(io.StringIO(), True, 2)
        with mock.patch.object(
            VALIDATION_UNITTEST.time, "perf_counter", side_effect=[10.0, 10.375],
        ):
            result.startTest(case)
            result.stopTest(case)
        self.assertEqual([
            {"id": case.id(), "duration_seconds": 0.375},
        ], result.timings)

    def test_opt_in_timing_preserves_result_and_writes_one_record_per_test(self):
        with tempfile.TemporaryDirectory(prefix="validation-timing-contract-") as directory:
            root = Path(directory)
            ordinary_report = root / "ordinary-result.json"
            timed_report = root / "timed-result.json"
            timings = root / "timings.jsonl"
            with mock.patch.object(
                VALIDATION_UNITTEST.unittest.defaultTestLoader,
                "discover", side_effect=lambda **_kwargs: self._suite(),
            ), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                ordinary_code = VALIDATION_UNITTEST.main([str(ordinary_report)])
                self.assertFalse(timings.exists())
                timed_code = VALIDATION_UNITTEST.main([
                    str(timed_report), "-v", "--timings", str(timings),
                ])
            self.assertEqual(1, ordinary_code)
            self.assertEqual(ordinary_code, timed_code)
            ordinary = json.loads(ordinary_report.read_text(encoding="utf-8"))
            timed = json.loads(timed_report.read_text(encoding="utf-8"))
            self.assertEqual(ordinary, timed)
            self.assertEqual(2, ordinary["tests_run"])
            self.assertEqual(1, len(ordinary["failures"]))
            self.assertEqual([], ordinary["errors"])
            self.assertEqual([], ordinary["skipped"])
            self.assertEqual([], list(root.glob("ordinary-*.jsonl")))
            rows = [json.loads(line) for line in timings.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(
                {self._Probe("test_success").id(), self._Probe("test_failure").id()},
                {row["id"] for row in rows},
            )
            self.assertEqual(2, len(rows))
            for row in rows:
                self.assertEqual({"id", "duration_seconds"}, set(row))
                self.assertIsInstance(row["duration_seconds"], float)
                self.assertGreaterEqual(row["duration_seconds"], 0.0)
            self.assertEqual(0o600, stat.S_IMODE(timings.stat().st_mode))

    def test_timing_requires_absolute_new_destination_before_discovery(self):
        with tempfile.TemporaryDirectory(prefix="validation-timing-destination-") as directory:
            root = Path(directory)
            existing = root / "existing.jsonl"
            existing.write_text("keep\n", encoding="utf-8")
            with mock.patch.object(
                VALIDATION_UNITTEST.unittest.defaultTestLoader, "discover",
            ) as discover, redirect_stderr(io.StringIO()):
                self.assertEqual(2, VALIDATION_UNITTEST.main([
                    str(root / "result.json"), "--timings", "relative.jsonl",
                ]))
                self.assertEqual(2, VALIDATION_UNITTEST.main([
                    str(root / "result.json"), "--timings", str(existing),
                ]))
                self.assertEqual(2, VALIDATION_UNITTEST.main([
                    os.path.relpath(root / "result.json", start=Path.cwd()),
                    "--timings", str(root / "result.json"),
                ]))
            discover.assert_not_called()
            self.assertEqual("keep\n", existing.read_text(encoding="utf-8"))
            self.assertFalse((root / "result.json").exists())

    def test_governance_runner_rejects_invalid_timing_before_selection(self):
        with tempfile.TemporaryDirectory(prefix="governance-timing-destination-") as directory:
            root = Path(directory)
            existing = root / "existing.jsonl"
            existing.write_text("keep\n", encoding="utf-8")
            into_repository = root / "repository-alias"
            into_repository.symlink_to(ROOT, target_is_directory=True)
            invalid = (
                ("--all", "--validation-only", "--timings", "relative.jsonl"),
                ("--all", "--validation-only", "--timings", str(existing)),
                ("--all", "--validation-only", "--timings", str(ROOT / "timings.jsonl")),
                ("--all", "--validation-only", "--timings", str(into_repository / "timings.jsonl")),
                ("--all", "--timings", str(root / "ordinary.jsonl")),
                ("--check", "--require-full", "--validation-only", "--timings", str(root / "check.jsonl")),
                ("--all", "--validation-only", "--list", "--timings", str(root / "list.jsonl")),
            )
            with mock.patch.object(RUNNER, "_one_cycle") as cycle:
                for arguments in invalid:
                    with self.subTest(arguments=arguments), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                        RUNNER.main(list(arguments))
                    self.assertEqual(2, raised.exception.code)
            cycle.assert_not_called()
            self.assertEqual("keep\n", existing.read_text(encoding="utf-8"))

    def test_governance_runner_preserves_exact_validation_with_opt_in_timings(self):
        selection = RUNNER.Selection(full_suite=True)
        with tempfile.TemporaryDirectory(prefix="governance-timing-workflow-") as directory:
            root = Path(directory)
            timing_path = root / "timings.jsonl"
            observed_commands = []
            observed_reports = []

            def run_helper(command, **kwargs):
                observed_commands.append(list(command))
                self.assertEqual(
                    [sys.executable, "-B", "-m", "test_cases.validation_unittest"],
                    list(command[:4]),
                )
                with mock.patch.object(
                    VALIDATION_UNITTEST.unittest.defaultTestLoader,
                    "discover", side_effect=lambda **_kwargs: self._exact_validation_suite(),
                ):
                    code = VALIDATION_UNITTEST.main(list(command[4:]))
                observed_reports.append(json.loads(Path(command[4]).read_text(encoding="utf-8")))
                return subprocess.CompletedProcess(command, code)

            with mock.patch.object(RUNNER, "preflight_selection"), mock.patch.object(
                RUNNER.subprocess, "run", side_effect=run_helper,
            ), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                ordinary_code = RUNNER.run_validation_selection(ROOT, selection, False)
                self.assertFalse(timing_path.exists())
                timed_code = RUNNER.run_validation_selection(
                    ROOT, selection, False, timing_path,
                )

            self.assertEqual(0, ordinary_code)
            self.assertEqual(ordinary_code, timed_code)
            self.assertEqual(observed_reports[0], observed_reports[1])
            self.assertTrue(RUNNER.validation_report_is_exact(observed_reports[1]))
            self.assertEqual(2, len(observed_commands))
            self.assertEqual(5, len(observed_commands[0]))
            self.assertEqual(["--timings", str(timing_path)], observed_commands[1][-2:])
            rows = [json.loads(line) for line in timing_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(3735, len(rows))
            self.assertEqual(0o600, stat.S_IMODE(timing_path.stat().st_mode))

    def test_opt_in_timings_do_not_change_validation_approval_payload(self):
        with tempfile.TemporaryDirectory(prefix="governance-timing-ledger-") as directory:
            root = Path(directory)
            ordinary_ledger = root / "ordinary-approvals.json"
            timed_ledger = root / "timed-approvals.json"
            timing_path = root / "timings.jsonl"
            ordinary = RUNNER.parser().parse_args([
                "--approvals", str(ordinary_ledger), "--all", "--validation-only",
            ])
            timed = RUNNER.parser().parse_args([
                "--approvals", str(timed_ledger), "--all", "--validation-only",
                "--timings", str(timing_path),
            ])
            with mock.patch.object(RUNNER, "run_validation_selection", return_value=0) as run:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(0, RUNNER._one_cycle(ordinary)[0])
                    self.assertEqual(0, RUNNER._one_cycle(timed)[0])
            self.assertEqual(ordinary_ledger.read_bytes(), timed_ledger.read_bytes())
            self.assertIsNone(run.call_args_list[0].args[3])
            self.assertEqual(timing_path, run.call_args_list[1].args[3])
            self.assertFalse(timing_path.exists())


# DEV re-derivation (v3.1.0 step 3, 2026-11-06): the quiet phase of the DEV plan, frozen here from the
# reviewed decision list (v3.1 docs scripts/shard/dev_shard_config.py, with the evidence per item),
# independent of the runner and of the plan file.  TEST's twelve modules and six cases were re-checked on
# DEV: five issue-tracker modules and the gib cases do not exist here, collection_cycle_worker_contract
# lost its failing case and runs in parallel; DEV adds the host-wide runtime-guard users and the DEV
# timing hazards found by the census.
FROZEN_QUIET_MODULES = tuple("test_cases.test_" + name for name in (
    # R27: real shell timeouts reproduced under parallel load with both 500 and 502.
    "bootstrap_config_fetch_contract",
    "backup_bounded_process_workflow", "collection_cycle_handoff_workflow",
    "collector_retrieval", "config_sync_authority",
    "config_sync_authority_workflow",
    "cron_operator_identity",
    "eth_activity_cycle_handoff_workflow",
    # H2 retires its two whole quiet modules; it does not replace A6's retirement below.
    # R1/WP-4a retires the five legacy whole modules rather than moving live work.
    # v3.1.21 K6r: retires req10c_auto_workflow (O11) and returns isolated non-singleton,
    # non-subsecond UFM/monitor modules to parallel phase A.
    "ibsw3_native_os_event_clock", "monitor_authority_semantic_workflow",
    "initial_setup_bare_expiry_readonly", "initial_setup_handoff_transport",
    "initial_setup_ib_phase_protocol", "initial_setup_jump_sessions",
    "initial_setup_main_caller_precommit", "initial_setup_oob_credentials",
    "initial_setup_pty_cleanup", "initial_setup_target_credentials_workflow",
    "initial_setup_target_outcome_summary",
    "monitor_stack_review", "req10b_services_keys_workflow",
    "runner_preflight", "ztp_group_handoff_display",
    "ztp_monitor_watch_resilience", "ztp_release_core_review",
    "helper_info_collect_full",
    # v3.1.16 WP-6: SFTP drop recovery workflow with tight real subprocess budgets.
    "ibsw_upgrade_connection_drops_workflow",
))
FROZEN_QUIET_CASES = (
    "test_cases.test_bootstrap_config_fetch_workflow::"
    "test_cases.test_bootstrap_config_fetch_workflow.RenderedBootstrapFetchWorkflowTests.test_both_rendered_entrypoints_retry_transient_fetch_then_apply_dedicated",
    # R1/WP-4a retires the legacy three-component module, including its split quiet case.
    # v3.1.5 R611/A.6: only the WP3 methods with actual owned PTY peer startup and reap.
    # The remaining methods in these fixture-free modules stay in their ordinary lane.
    "test_cases.test_initial_setup_direct_observers::"
    "test_cases.test_initial_setup_direct_observers.DirectBoundaryObserverTests.test_phase_builder_entry_has_no_outer_endpoint",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_phase_split_hostkey_warning_requires_both_active_reads",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_phase_network_close_failure_is_unknown_without_address_retry",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_phase_foreign_or_partial_hostkey_warning_never_authorizes_refresh",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_phase_network_with_one_conflicting_fact_never_retries_or_sends_input",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_phase_named_network_failure_falls_back_after_clean_reap",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_phase_hostkey_warning_preserves_attempt_and_readonly_never_removes",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_phase_authentication_and_post_change_read_each_use_one_endpoint",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_phase_rejects_only_completed_endpoint_attributable_denial",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_phase_bare255_wrong_markers_endpoint_and_missing_exit_are_unknown",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_phase_foreign_or_bare_outer_prompt_never_receives_input",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_phase_incomplete_current_write_is_unknown_not_authentication_rejection",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_readonly_expiry_cancels_before_pam_writes",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_password_change_retains_same_project_pam_and_current_input",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_pam_fixed_eight_second_reserve_refuses_before_pam_input",
    "test_cases.test_initial_setup_direct_transport_workflow::"
    "test_cases.test_initial_setup_direct_transport_workflow.DirectTransportWorkflowTests.test_real_pam_rechecks_changed_project_before_any_pam_input",
    "test_cases.test_manual_applied_config::"
    "test_cases.test_manual_applied_config.MonitorLiveConfigTransportTests.test_actual_private_shell_monitor_and_manual_observe_same_raw_live_bytes",
    "test_cases.test_ztp_applied_receipt::"
    "test_cases.test_ztp_applied_receipt.AppliedReceiptPersistenceTests.test_writer_rejects_fifo_rebound_at_receipt_stage_without_blocking",
    "test_cases.test_ztp_applied_receipt::"
    "test_cases.test_ztp_applied_receipt.AppliedReceiptPersistenceTests.test_writer_rejects_fifo_rebound_at_yaml_stage_without_blocking",
    "test_cases.test_ztp_applied_receipt::"
    "test_cases.test_ztp_applied_receipt.AppliedReceiptPersistenceTests.test_writer_rejects_fifo_rebound_before_stage_fsync_without_blocking",
    "test_cases.test_ufm_monitor_cron_workflow::"
    "test_cases.test_ufm_monitor_cron_workflow.UfmCronCleanupCustodyContractTests.test_fake_sender_waits_for_independent_admission_ack_or_fails_on_its_eof",
)


def shard_rows(spec):
    """Canonical rows in loader order from {module: [(class, [methods], class_fixture)]}.

    module keys may end with '!' to mark setUpModule/tearDownModule on that module.
    """
    rows = []
    for raw_module, classes in spec:
        module_fixture = raw_module.endswith("!")
        module = raw_module.rstrip("!")
        for class_name, methods, class_fixture in classes:
            for method in methods:
                rows.append({
                    "id": f"{module}.{class_name}.{method}", "module": module,
                    "class_module": module, "class": class_name,
                    "class_fixture": class_fixture, "module_fixture": module_fixture,
                })
    return rows


SHARD_ROWS_SPEC = (
    ("test_cases.test_a", [("A", ["test_1", "test_2"], False)]),
    ("test_cases.test_b", [("B", ["test_1", "test_2", "test_3", "test_4"], False)]),
    ("test_cases.test_c", [("C", ["test_1"], True)]),
    ("test_cases.test_d", [("D", ["test_1", "test_2"], False)]),
)


def shard_plan(**overrides):
    plan = {
        "schema_version": 1,
        "description": "synthetic direct-test plan",
        "derivation": {"status": "synthetic"},
        "lane_deadline_seconds": 9000,
        "phase_a": [
            {"lane": "w0", "units": ["test_cases.test_a", "test_cases.test_d"]},
            {"lane": "w1", "units": ["test_cases.test_b#0/2"]},
            {"lane": "w2", "units": ["test_cases.test_b#1/2"]},
        ],
        "phase_b": {"lane": "wq", "units": [
            "test_cases.test_c", "test_cases.test_d::test_cases.test_d.D.test_2",
        ]},
        "slices": {"test_cases.test_b": ["test_cases.test_b.B.test_3"]},
        "same_lane": [["test_cases.test_a", "test_cases.test_d"]],
        "phase_b_reasons": {
            "test_cases.test_c": "synthetic quiet module",
            "test_cases.test_d::test_cases.test_d.D.test_2": "synthetic quiet case",
        },
    }
    plan.update(overrides)
    return plan


class FullShardDirectTests(unittest.TestCase):
    """PROP-14 D-series: the opt-in two-phase sharded full mode, argv, plan and merge.

    Expectations come from PROP-14 (D1-D17, Q2(a), Q17-Q19, Q22) and the G5Q-RA
    landing form, not from the runner implementation.
    """

    def parse_error(self, argv):
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
            RUNNER.main(argv)
        self.assertEqual(2, raised.exception.code)
        return stderr.getvalue()

    def evidence_path(self):
        directory = tempfile.TemporaryDirectory(prefix="shard-direct-")
        self.addCleanup(directory.cleanup)
        return Path(directory.name).resolve() / "evidence"

    def test_sharded_argv_is_opt_in_and_serial_default_is_unchanged(self):
        default = RUNNER.parser().parse_args(["--all", "-v"])
        self.assertIsNone(default.sharded)
        destination = self.evidence_path()
        args = RUNNER.parser().parse_args(["--all", "--sharded", str(destination), "-v"])
        self.assertEqual(destination, args.sharded)
        self.assertIn("--sharded requires --all", self.parse_error(["--sharded", str(destination)]))

    def test_sharded_rejects_validation_only_and_every_non_full_mode(self):
        destination = str(self.evidence_path())
        self.assertIn(
            "--sharded cannot be combined with --validation-only",
            self.parse_error(["--all", "--validation-only", "--sharded", destination]),
        )
        for extra in (
            ["--check", "--require-full"], ["--list"], ["--preflight"],
            ["--changed", "DAY0-Prepare/11-load.py"], ["--git"], ["--suite", "repository-governance"],
        ):
            with self.subTest(extra=extra):
                message = self.parse_error(["--all", "--sharded", destination, *extra])
                self.assertTrue(
                    "--sharded cannot be combined with" in message or "cannot be combined" in message,
                    message,
                )
                self.assertNotIn("unrecognized arguments: --sharded", message)

    def test_sharded_destination_is_absolute_new_and_outside_the_repository(self):
        with tempfile.TemporaryDirectory(prefix="shard-destination-") as directory:
            existing = Path(directory).resolve()
            cases = (
                ("relative/evidence", "--sharded requires an absolute path"),
                (str(existing), "--sharded destination already exists"),
                (str(ROOT / "outputs-shard-evidence"), "--sharded destination must be outside the repository"),
                (str(existing / "missing-parent" / "evidence"), "--sharded parent directory is unavailable"),
            )
            for value, expected in cases:
                with self.subTest(value=value):
                    with self.assertRaisesRegex(RUNNER.ImpactError, re.escape(expected)):
                        RUNNER.validate_full_shard_destination(ROOT, Path(value))
            RUNNER.validate_full_shard_destination(ROOT, existing / "evidence")

    def test_help_lists_sharded_and_still_offers_no_proof_skip(self):
        help_text = RUNNER.parser().format_help()
        self.assertIn("--sharded", help_text)
        options = {
            option for action in RUNNER.parser()._actions for option in action.option_strings
        }
        self.assertFalse({option for option in options if "skip" in option or "force" in option})

    def test_real_plan_has_one_quiet_lane_with_the_frozen_g5_units(self):
        plan = RUNNER.load_full_shard_plan(ROOT)
        RUNNER.validate_full_shard_plan(plan)
        self.assertIsInstance(plan["phase_b"], dict)  # N-c: phase B concurrency is one lane
        units = plan["phase_b"]["units"]
        self.assertEqual(set(FROZEN_QUIET_MODULES), {unit for unit in units if "::" not in unit})
        self.assertEqual(set(FROZEN_QUIET_CASES), {unit for unit in units if "::" in unit})
        self.assertEqual(len(units), len(set(units)))
        self.assertEqual(set(units), set(plan["phase_b_reasons"]))
        self.assertTrue(all(reason.strip() for reason in plan["phase_b_reasons"].values()))
        self.assertGreaterEqual(plan["lane_deadline_seconds"], RUNNER.FULL_SHARD_MIN_LANE_DEADLINE_SECONDS)
        self.assertGreaterEqual(RUNNER.FULL_SHARD_MIN_LANE_DEADLINE_SECONDS, 7800)

    def test_real_plan_splits_only_fixture_free_units_and_balances_ufm_slices(self):
        import ast as ast_module
        plan = RUNNER.load_full_shard_plan(ROOT)
        self.assertEqual([], plan["same_lane"])
        self.assertEqual({"test_cases.test_ufm_setup_upgrade"}, set(plan["slices"]))
        phase_a_units = [
            unit for lane in plan["phase_a"] for unit in lane["units"]
        ]
        self.assertNotIn("test_cases.test_ufm_setup_upgrade", phase_a_units)
        self.assertEqual(
            {f"test_cases.test_ufm_setup_upgrade#{i}/7" for i in range(7)},
            {unit for unit in phase_a_units if unit.startswith("test_cases.test_ufm_setup_upgrade#")},
        )
        split_modules = set(plan["slices"]) | {unit.split("::", 1)[0] for unit in FROZEN_QUIET_CASES}
        for module in sorted(split_modules):
            with self.subTest(module=module):
                tree = ast_module.parse(
                    (ROOT / (module.replace(".", "/") + ".py")).read_text(encoding="utf-8"),
                )
                names = {node.name for node in ast_module.walk(tree) if isinstance(node, ast_module.FunctionDef)}
                self.assertFalse(names & {"setUpModule", "tearDownModule", "setUpClass", "tearDownClass"})

    def test_plan_schema_rejects_concurrent_quiet_lanes_and_malformed_units(self):
        RUNNER.validate_full_shard_plan(shard_plan())
        bad = {
            "phase B list": shard_plan(phase_b=[shard_plan()["phase_b"]]),
            "unknown key": {**shard_plan(), "jobs": 2},
            "short deadline": shard_plan(lane_deadline_seconds=RUNNER.FULL_SHARD_MIN_LANE_DEADLINE_SECONDS - 1),
            "boolean deadline": shard_plan(lane_deadline_seconds=True),
            "missing reason": shard_plan(phase_b_reasons={"test_cases.test_c": "x"}),
            "blank reason": shard_plan(phase_b_reasons={
                "test_cases.test_c": " ", "test_cases.test_d::test_cases.test_d.D.test_2": "x",
            }),
            "duplicate unit": shard_plan(phase_a=[
                {"lane": "w0", "units": ["test_cases.test_a", "test_cases.test_d", "test_cases.test_a"]},
                {"lane": "w1", "units": ["test_cases.test_b#0/2"]},
                {"lane": "w2", "units": ["test_cases.test_b#1/2"]},
            ]),
            "whole and sliced": shard_plan(phase_a=[
                {"lane": "w0", "units": ["test_cases.test_a", "test_cases.test_d", "test_cases.test_b"]},
                {"lane": "w1", "units": ["test_cases.test_b#0/2"]},
                {"lane": "w2", "units": ["test_cases.test_b#1/2"]},
            ]),
            "slice count": shard_plan(slices={"test_cases.test_b": ["test_cases.test_b.B.test_2",
                                                                     "test_cases.test_b.B.test_3"]}),
            "duplicate lane": shard_plan(phase_a=[
                {"lane": "w0", "units": ["test_cases.test_a", "test_cases.test_d"]},
                {"lane": "w0", "units": ["test_cases.test_b#0/2"]},
                {"lane": "w2", "units": ["test_cases.test_b#1/2"]},
            ]),
            "bad lane name": shard_plan(phase_b={"lane": "../wq", "units": shard_plan()["phase_b"]["units"]}),
            "case outside module": shard_plan(phase_b={"lane": "wq", "units": [
                "test_cases.test_c", "test_cases.test_d::test_cases.test_a.A.test_1",
            ]}),
        }
        for label, plan in bad.items():
            with self.subTest(label=label):
                with self.assertRaisesRegex(RUNNER.ImpactError, "full shard plan"):
                    RUNNER.validate_full_shard_plan(plan)

    def test_plan_application_is_an_exact_partition_in_canonical_order(self):
        rows = shard_rows(SHARD_ROWS_SPEC)
        applied = RUNNER.apply_full_shard_plan(shard_plan(), rows)
        self.assertEqual(["w0", "w1", "w2"], applied["phase_a"])
        self.assertEqual("wq", applied["phase_b"])
        # rows: a.1=0 a.2=1 b.1=2 b.2=3 b.3=4 b.4=5 c.1=6 d.1=7 d.2=8
        self.assertEqual(
            {"w0": [0, 1, 7], "w1": [2, 3], "w2": [4, 5], "wq": [6, 8]},
            applied["lanes"],
        )
        flat = sorted(index for indices in applied["lanes"].values() for index in indices)
        self.assertEqual(list(range(len(rows))), flat)

    def test_unassigned_or_stale_plan_modules_fail_closed(self):
        rows = shard_rows(SHARD_ROWS_SPEC + (("test_cases.test_e", [("E", ["test_1"], False)]),))
        with self.assertRaisesRegex(RUNNER.ImpactError, "unassigned canonical modules: test_cases.test_e"):
            RUNNER.apply_full_shard_plan(shard_plan(), rows)
        rows = shard_rows(SHARD_ROWS_SPEC[:2] + SHARD_ROWS_SPEC[3:])
        with self.assertRaisesRegex(RUNNER.ImpactError, "names modules canonical discovery does not collect"):
            RUNNER.apply_full_shard_plan(shard_plan(), rows)

    def test_stale_slice_boundary_or_case_unit_fails_closed(self):
        rows = shard_rows(SHARD_ROWS_SPEC)
        for label, plan, pattern in (
            ("missing boundary", shard_plan(slices={"test_cases.test_b": ["test_cases.test_b.B.test_9"]}),
             "slice boundary"),
            ("boundary at first row", shard_plan(slices={"test_cases.test_b": ["test_cases.test_b.B.test_1"]}),
             "slice boundary"),
            ("missing case", shard_plan(
                phase_b={"lane": "wq", "units": ["test_cases.test_c", "test_cases.test_d::test_cases.test_d.D.test_9"]},
                phase_b_reasons={"test_cases.test_c": "x", "test_cases.test_d::test_cases.test_d.D.test_9": "x"},
            ), "case unit"),
        ):
            with self.subTest(label=label):
                with self.assertRaisesRegex(RUNNER.ImpactError, pattern):
                    RUNNER.apply_full_shard_plan(plan, rows)
        reversed_rows = shard_rows((
            ("test_cases.test_a", [("A", ["test_1", "test_2"], False)]),
            ("test_cases.test_b", [("B", ["test_1", "test_3", "test_2", "test_4"], False)]),
            ("test_cases.test_c", [("C", ["test_1"], True)]),
            ("test_cases.test_d", [("D", ["test_1", "test_2"], False)]),
        ))
        RUNNER.apply_full_shard_plan(shard_plan(), reversed_rows)
        with self.assertRaisesRegex(RUNNER.ImpactError, "slice boundary"):
            RUNNER.apply_full_shard_plan(shard_plan(slices={"test_cases.test_b": [
                "test_cases.test_b.B.test_2", "test_cases.test_b.B.test_3",
            ]}, phase_a=[
                {"lane": "w0", "units": ["test_cases.test_a", "test_cases.test_d"]},
                {"lane": "w1", "units": ["test_cases.test_b#0/3", "test_cases.test_b#2/3"]},
                {"lane": "w2", "units": ["test_cases.test_b#1/3"]},
            ]), reversed_rows)

    def test_units_split_across_processes_must_have_no_class_or_module_fixture(self):
        with_class_fixture = shard_rows((
            ("test_cases.test_a", [("A", ["test_1", "test_2"], False)]),
            ("test_cases.test_b", [("B", ["test_1", "test_2", "test_3", "test_4"], True)]),
            ("test_cases.test_c", [("C", ["test_1"], True)]),
            ("test_cases.test_d", [("D", ["test_1", "test_2"], False)]),
        ))
        with self.assertRaisesRegex(RUNNER.ImpactError, "fixture"):
            RUNNER.apply_full_shard_plan(shard_plan(), with_class_fixture)
        with_module_fixture = shard_rows((
            ("test_cases.test_a", [("A", ["test_1", "test_2"], False)]),
            ("test_cases.test_b", [("B", ["test_1", "test_2", "test_3", "test_4"], False)]),
            ("test_cases.test_c", [("C", ["test_1"], True)]),
            ("test_cases.test_d!", [("D", ["test_1", "test_2"], False)]),
        ))
        with self.assertRaisesRegex(RUNNER.ImpactError, "fixture"):
            RUNNER.apply_full_shard_plan(shard_plan(), with_module_fixture)
        # A whole module with class fixtures (test_c) is not split and stays accepted.
        RUNNER.apply_full_shard_plan(shard_plan(), shard_rows(SHARD_ROWS_SPEC))

    def test_same_lane_declaration_is_enforced(self):
        plan = shard_plan(phase_a=[
            {"lane": "w0", "units": ["test_cases.test_a"]},
            {"lane": "w1", "units": ["test_cases.test_b#0/2", "test_cases.test_d"]},
            {"lane": "w2", "units": ["test_cases.test_b#1/2"]},
        ])
        with self.assertRaisesRegex(RUNNER.ImpactError, "same_lane"):
            RUNNER.apply_full_shard_plan(plan, shard_rows(SHARD_ROWS_SPEC))

    def test_rows_outside_their_defining_module_or_untagged_fail_closed(self):
        rows = shard_rows(SHARD_ROWS_SPEC)
        borrowed = [dict(row) for row in rows]
        borrowed[0]["class_module"] = "test_cases.test_b"
        with self.assertRaisesRegex(RUNNER.ImpactError, "outside its defining module"):
            RUNNER.apply_full_shard_plan(shard_plan(), borrowed)
        untagged = [dict(row) for row in rows]
        untagged[3]["module"] = None
        with self.assertRaisesRegex(RUNNER.ImpactError, "untagged"):
            RUNNER.apply_full_shard_plan(shard_plan(), untagged)

    def lane_records(self, rows, indices, *, outcome="success", digest="c" * 64, identity=None):
        identity = identity or RUNNER.full_shard_lane_identity()
        records = [{"event": "start", "canonical_sha256": digest, "count": len(rows), **identity}]
        for index in indices:
            records.append({"event": "test", "index": index, "id": rows[index]["id"],
                            "outcome": outcome, "seconds": 0.01})
        records.append({"event": "finished", "tests_run": len(indices), "successful": True})
        return records

    def merge(self, rows, assigned, records, exit_code=0, **extra):
        return RUNNER.merge_full_shard_lane(
            "w1", rows, assigned, records,
            {"exit": exit_code, "seconds": 1.0, "deadline_exceeded": extra.pop("deadline", False)},
            identity=RUNNER.full_shard_lane_identity(), canonical_sha256="c" * 64,
        )

    def test_merge_accepts_the_exact_lane_and_rejects_every_coverage_fault(self):
        rows = shard_rows(SHARD_ROWS_SPEC)
        assigned = [2, 3]
        clean = self.merge(rows, assigned, self.lane_records(rows, assigned))
        self.assertEqual([], clean["problems"])
        self.assertEqual([2, 3], clean["executed"])
        faults = {
            "missing result file": (None, 0, "missing result file"),
            "wrong lane": (self.lane_records(rows, [2, 3, 4]), 0, "outside its assigned lane"),
            "duplicate": (self.lane_records(rows, [2, 3, 3]), 0, "executed more than once"),
            "not executed": (self.lane_records(rows, [2]), 0, "assigned rows were not executed"),
            "no finished": (self.lane_records(rows, assigned)[:-1], 0, "no finished record"),
            "killed": (self.lane_records(rows, [2])[:-1], -9, "exit"),
            "id mismatch": ([*self.lane_records(rows, [2])[:-1],
                             {"event": "test", "index": 3, "id": "test_cases.test_b.B.other",
                              "outcome": "success", "seconds": 0.1},
                             {"event": "finished", "tests_run": 2, "successful": True}], 0, "id"),
            "fatal": ([*self.lane_records(rows, assigned)[:1], {"event": "fatal", "reason": "x"}], 3, "fatal"),
        }
        for label, (records, exit_code, pattern) in faults.items():
            with self.subTest(label=label):
                merged = self.merge(rows, assigned, records, exit_code)
                self.assertTrue(any(pattern in problem for problem in merged["problems"]), merged["problems"])
        deadline = self.merge(rows, assigned, self.lane_records(rows, assigned), -15, deadline=True)
        self.assertTrue(any("lane deadline" in problem for problem in deadline["problems"]))

    def test_merge_suppresses_only_rows_of_a_recognised_holder_skip(self):
        rows = shard_rows((
            ("test_cases.test_a", [("A", ["test_1", "test_2"], False)]),
            ("test_cases.test_b", [("B", ["test_1"], False), ("S", ["test_1", "test_2"], True)]),
        ))
        assigned = [2, 3, 4]
        records = self.lane_records(rows, [2])
        records.insert(-1, {"event": "holder", "kind": "skip",
                            "description": "setUpClass (test_cases.test_b.S)"})
        merged = self.merge(rows, assigned, records)
        self.assertEqual([], merged["problems"])
        self.assertEqual([3, 4], merged["suppressed"])
        unknown = self.lane_records(rows, [2])
        unknown.insert(-1, {"event": "holder", "kind": "skip", "description": "tearDownClass (x.Y)"})
        merged = self.merge(rows, assigned, unknown)
        self.assertTrue(any("unrecognised holder" in problem for problem in merged["problems"]))
        error = self.lane_records(rows, [2])
        error.insert(-1, {"event": "holder", "kind": "error",
                          "description": "setUpClass (test_cases.test_b.S)"})
        merged = self.merge(rows, assigned, error, 1)
        self.assertTrue(any("fixture error" in problem for problem in merged["problems"]))

    def test_merge_outcomes_follow_serial_was_successful(self):
        rows = shard_rows(SHARD_ROWS_SPEC)
        for outcome, accepted in (
            ("success", True), ("skipped", True), ("expected_failure", True),
            ("unexpected_success", False), ("failure", False), ("error", False),
        ):
            with self.subTest(outcome=outcome):
                merged = self.merge(rows, [2, 3], self.lane_records(rows, [2, 3], outcome=outcome),
                                    0 if accepted else 1)
                self.assertEqual(accepted, merged["problems"] == [], merged["problems"])

    def test_merge_rejects_foreign_interpreter_or_discovery(self):
        rows = shard_rows(SHARD_ROWS_SPEC)
        identity = dict(RUNNER.full_shard_lane_identity())
        identity["executable"] = "/nonexistent/python"
        merged = self.merge(rows, [2, 3], self.lane_records(rows, [2, 3], identity=identity))
        self.assertTrue(any("interpreter identity" in problem for problem in merged["problems"]))
        merged = self.merge(rows, [2, 3], self.lane_records(rows, [2, 3], digest="d" * 64))
        self.assertTrue(any("canonical discovery differs" in problem for problem in merged["problems"]))

    def test_coverage_requires_every_canonical_row_exactly_once(self):
        complete = {"w0": {"executed": [0, 1], "suppressed": []}, "wq": {"executed": [2], "suppressed": [3]}}
        self.assertEqual([], RUNNER.full_shard_coverage_problems(4, complete))
        for label, merged in (
            ("missing", {"w0": {"executed": [0, 1], "suppressed": []}, "wq": {"executed": [2], "suppressed": []}}),
            ("twice", {"w0": {"executed": [0, 1, 2], "suppressed": []}, "wq": {"executed": [2], "suppressed": [3]}}),
            ("extra", {"w0": {"executed": [0, 1, 4], "suppressed": []}, "wq": {"executed": [2], "suppressed": [3]}}),
        ):
            with self.subTest(label=label):
                self.assertNotEqual([], RUNNER.full_shard_coverage_problems(4, merged))

    def test_lane_cleanup_escalates_before_reaping_its_leader(self):
        events = mock.Mock()
        process = events.process
        process.pid = 420001
        process.returncode = None
        with mock.patch.object(RUNNER.os, "killpg", events.send_group), \
                mock.patch.object(RUNNER.time, "sleep", events.grace):
            RUNNER._full_shard_kill_group(process)

        self.assertEqual([
            mock.call.send_group(420001, RUNNER.signal.SIGTERM),
            mock.call.grace(10.0),
            mock.call.send_group(420001, RUNNER.signal.SIGKILL),
            mock.call.process.wait(),
        ], events.mock_calls)

    def test_residue_discovery_never_authorizes_numeric_signals(self):
        finding = {"pid": 420011, "pgid": 420012, "command": "fixture marker",
                   "reasons": ["lane process group", "argv names a lane path",
                               "working directory inside a lane path"]}
        with mock.patch.object(RUNNER, "FULL_SHARD_RESIDUE_GRACE_SECONDS", 0), \
                mock.patch.object(RUNNER, "_full_shard_residue", return_value=[finding]), \
                mock.patch.object(RUNNER.os, "kill", side_effect=ProcessLookupError) as send:
            findings, _ = RUNNER._full_shard_residue_gate(("/owned/lane",), (420012,))
        self.assertEqual([420011], [row["pid"] for row in findings], "residue must still block proof")
        send.assert_not_called()
        self.assertEqual("unowned-not-signalled", findings[0]["cleanup"])

    def test_residue_stop_uses_matching_preexisting_handle_without_numeric_fallback(self):
        matched, stale, missing = 420014, 420015, 420016
        rows = [{"pid": pid, "reasons": ["argv names a lane path"]} for pid in (matched, stale)]
        held, wrong = mock.Mock(), mock.Mock()
        held.recv.side_effect = [b"!", b""]
        with mock.patch.object(RUNNER, "FULL_SHARD_RESIDUE_GRACE_SECONDS", 0), \
                mock.patch.object(RUNNER, "_full_shard_residue", return_value=rows), \
                mock.patch.object(RUNNER.os, "kill") as signal_process:
            findings, _ = RUNNER._full_shard_residue_gate(
                ("/owned/lane",), (), owned={matched: held, missing: wrong},
            )
        self.assertEqual(["owned-peer-stopped", "unowned-not-signalled"],
                         [row["cleanup"] for row in findings])
        self.assertEqual([matched, stale], [row["pid"] for row in findings])
        held.sendall.assert_called_once_with(b"X")
        self.assertEqual([mock.call(1), mock.call(1)], held.recv.call_args_list)
        self.assertEqual([], wrong.mock_calls)
        signal_process.assert_not_called()

    def test_lane_cleanup_never_signals_an_already_reaped_group(self):
        process = mock.Mock(pid=420002, returncode=-15)
        with mock.patch.object(RUNNER.os, "killpg") as send_group, \
                mock.patch.object(RUNNER.time, "sleep") as grace:
            RUNNER._full_shard_kill_group(process)
        send_group.assert_not_called()
        grace.assert_not_called()
        self.assertEqual([], process.mock_calls)

    def test_lane_cleanup_escalates_before_reaping_even_if_grace_is_interrupted(self):
        events = mock.Mock()
        process = events.process
        process.pid = 420003
        process.returncode = None
        events.grace.side_effect = KeyboardInterrupt
        with mock.patch.object(RUNNER.os, "killpg", events.send_group), \
                mock.patch.object(RUNNER.time, "sleep", events.grace):
            with self.assertRaises(KeyboardInterrupt):
                RUNNER._full_shard_kill_group(process)
        self.assertEqual([
            mock.call.send_group(420003, RUNNER.signal.SIGTERM),
            mock.call.grace(10.0),
            mock.call.send_group(420003, RUNNER.signal.SIGKILL),
            mock.call.process.wait(),
        ], events.mock_calls)

    def test_lane_deadline_terminates_the_whole_process_group(self):
        import select
        import signal
        import time as time_module
        self.assertEqual(signal.SIG_DFL, signal.getsignal(signal.SIGCHLD))
        ready_read, ready_write = os.pipe()
        rescue_read, rescue_write = os.pipe()
        with os.fdopen(ready_read, "rb", buffering=0) as ready, \
                os.fdopen(ready_write, "wb", buffering=0) as announce, \
                os.fdopen(rescue_read, "rb", buffering=0) as rescue_child, \
                os.fdopen(rescue_write, "wb", buffering=0) as rescue_parent:
            grandchild_program = (
                "import os, signal\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                f"os.write({ready_write}, (str(os.getpid()) + '\\n').encode('ascii'))\n"
                f"os.read({rescue_read}, 1)\n"
            )
            # The session leader uses TERM's default disposition. Only the
            # actual grandchild holds the readiness/lifetime writer and ignores
            # TERM, forcing the real runner to send its escalated group signal.
            program = (
                "import os, signal, subprocess, sys, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_DFL)\n"
                f"child = subprocess.Popen([sys.executable, '-I', '-S', '-B', '-c', {grandchild_program!r}], "
                f"pass_fds=({ready_write}, {rescue_read}))\n"
                f"os.close({ready_write}); os.close({rescue_read})\n"
                "time.sleep(60)\n"
            )
            process = subprocess.Popen(
                [sys.executable, "-I", "-S", "-B", "-c", program],
                pass_fds=(ready_write, rescue_read), start_new_session=True,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                announce.close()
                rescue_child.close()
                self.assertEqual([ready], select.select([ready], [], [], 10)[0])
                receipt = ready.read(64)
                self.assertRegex(receipt, rb"^[1-9][0-9]*\n$")
                grandchild = int(receipt)
                self.assertEqual(process.pid, os.getpgid(grandchild))
                self.assertIsNone(process.returncode)
                with open(os.devnull, "wb") as log:
                    finished = RUNNER._full_shard_wait_lanes(
                        {"w0": (process, log, time_module.monotonic(), time_module.time())},
                        deadline_seconds=0.5, poll=0.05,
                    )
                self.assertTrue(finished["w0"]["deadline_exceeded"])
                self.assertNotEqual(0, finished["w0"]["exit"])
                self.assertEqual(-signal.SIGTERM, process.returncode)
                self.assertEqual(process.returncode, finished["w0"]["exit"])
                # The emergency control writer remains open during all checks.
                # EOF proves the original TERM-resistant child's writer is
                # gone. Preserve the original non-signaling PID disappearance
                # assertion separately; never give that number cleanup power.
                self.assertEqual([ready], select.select([ready], [], [], 10)[0])
                self.assertEqual(b"", ready.read(1))
                deadline = time_module.monotonic() + 10
                while time_module.monotonic() < deadline:
                    try:
                        os.kill(grandchild, 0)
                    except ProcessLookupError:
                        break
                    time_module.sleep(0.05)
                with self.assertRaises(ProcessLookupError):
                    os.kill(grandchild, 0)
            finally:
                rescue_parent.close()  # Private EOF, even if the leader was reaped.
                if process.poll() is None:
                    process.kill()     # Original direct child only, never its old PGID.
                process.wait(timeout=10)

    def test_lane_temporary_roots_must_carry_the_user_primary_gid(self):
        with tempfile.TemporaryDirectory(prefix="shard-gid-") as directory:
            path = Path(directory)
            # M1 (REVIEW-1): on BSD a new directory inherits its parent's group, so the
            # positive case must not depend on the group that owns TMPDIR's parent.
            os.chown(path, -1, os.getgid())
            self.assertEqual([], RUNNER._full_shard_gid_problems([path]))
            real_stat = os.stat

            def foreign_group(target, *args, **kwargs):
                info = real_stat(target, *args, **kwargs)
                values = list(info)
                values[stat.ST_GID] = os.getgid() + 1
                return os.stat_result(values)

            with mock.patch.object(RUNNER.os, "stat", side_effect=foreign_group):
                problems = RUNNER._full_shard_gid_problems([path])
            self.assertTrue(any("gid" in problem for problem in problems), problems)

    def test_cleanup_failure_is_reported_and_keeps_the_tree(self):
        with tempfile.TemporaryDirectory(prefix="shard-cleanup-") as directory:
            tree = Path(directory) / "lane"
            (tree / "inner").mkdir(parents=True)
            (tree / "inner/file").write_text("x", encoding="utf-8")
            with mock.patch.object(RUNNER.shutil, "rmtree", side_effect=OSError("denied")):
                problem = RUNNER._full_shard_remove_tree(tree)
            self.assertIn("cleanup", problem)
            self.assertTrue(tree.exists())
            self.assertIsNone(RUNNER._full_shard_remove_tree(tree))
            self.assertFalse(tree.exists())

    def test_sharded_success_records_the_serial_attestation_bytes(self):
        # Q2(a): the attestation is byte-identical to the serial one; execution form is
        # recorded only in the external audit. A failed sharded run writes nothing (D11).
        with tempfile.TemporaryDirectory(prefix="shard-attestation-") as directory:
            base = Path(directory).resolve()
            serial_ledger = base / "serial.json"
            sharded_ledger = base / "sharded.json"
            serial = RUNNER.parser().parse_args(["--approvals", str(serial_ledger), "--all"])
            sharded = RUNNER.parser().parse_args([
                "--approvals", str(sharded_ledger), "--all", "--sharded", str(base / "evidence"),
            ])
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with mock.patch.object(RUNNER, "run_sharded_selection", return_value=1) as failed:
                    self.assertEqual(1, RUNNER._one_cycle(sharded)[0])
                self.assertFalse(sharded_ledger.exists())
                self.assertEqual(base / "evidence", failed.call_args.args[3])
                with mock.patch.object(RUNNER, "run_selection", return_value=0):
                    self.assertEqual(0, RUNNER._one_cycle(serial)[0])
                with mock.patch.object(RUNNER, "run_sharded_selection", return_value=0), \
                        mock.patch.object(RUNNER, "run_selection", side_effect=AssertionError("serial path")):
                    self.assertEqual(0, RUNNER._one_cycle(sharded)[0])
            self.assertEqual(serial_ledger.read_bytes(), sharded_ledger.read_bytes())
            check = RUNNER.parser().parse_args([
                "--approvals", str(sharded_ledger), "--check", "--require-full",
            ])
            with redirect_stdout(io.StringIO()):
                self.assertEqual(0, RUNNER._one_cycle(check)[0])


class FullShardReviewFixTests(unittest.TestCase):
    """REVIEW-1 M2, L1-L3, L5 and L6 of the opt-in sharded full mode.

    Expectations come from the review findings and the serial unittest contract
    (what `python -m unittest discover` reports as skipped), not from the runner.
    """

    SKIP_ROWS_SPEC = (
        ("test_cases.test_a", [("A", ["test_1", "test_2"], False)]),
        ("test_cases.test_b", [("B", ["test_1"], False), ("S", ["test_1", "test_2"], True)]),
    )
    HOLDER = "setUpClass (test_cases.test_b.S)"

    def test_lane_deadline_floor_is_not_below_the_recorded_serial_wall_clock(self):
        # L3: the hang guard must never stop a lane that legitimately runs as long as the
        # whole serial suite.  CHANGE_AWARE_TESTING.md records 8,816.975 s for the most
        # recent formal serial --all baseline; the floor may not be lower than that.
        recorded_serial_wall_seconds = 8816.975
        self.assertGreaterEqual(RUNNER.FULL_SHARD_MIN_LANE_DEADLINE_SECONDS, recorded_serial_wall_seconds)
        with self.assertRaisesRegex(RUNNER.ImpactError, "lane_deadline_seconds"):
            RUNNER.validate_full_shard_plan(shard_plan(lane_deadline_seconds=8816))
        RUNNER.validate_full_shard_plan(
            shard_plan(lane_deadline_seconds=RUNNER.FULL_SHARD_MIN_LANE_DEADLINE_SECONDS),
        )

    def test_plan_runtime_skips_are_exact_reasons_for_serial_skip_entries(self):
        # M2: skips that only arise at run time (skipTest, SkipTest in setUp/setUpClass/
        # setUpModule) cannot be known before the run; the plan may allow them only by
        # their serial skip entry id with the exact reason.  The key is optional and its
        # absence allows no runtime skip at all.
        RUNNER.validate_full_shard_plan(shard_plan())
        RUNNER.validate_full_shard_plan(shard_plan(runtime_skips={
            "test_cases.test_b.B.test_2": "requires a private tier",
            "test_cases.test_b.B.test_3 (case=1)": "sub-test skip",
            "setUpClass (test_cases.test_c.C)": "fixture holder skip",
            "setUpModule (test_cases.test_d)": "fixture module skip",
        }))
        for label, value in (
            ("list", ["test_cases.test_b.B.test_2"]),
            ("module id", {"test_cases.test_b": "x"}),
            ("class id", {"test_cases.test_b.B": "x"}),
            ("teardown holder", {"tearDownClass (test_cases.test_c.C)": "x"}),
            ("blank reason", {"test_cases.test_b.B.test_2": " "}),
            ("non-string reason", {"test_cases.test_b.B.test_2": 1}),
        ):
            with self.subTest(label=label):
                with self.assertRaisesRegex(RUNNER.ImpactError, "full shard plan: runtime_skips"):
                    RUNNER.validate_full_shard_plan(shard_plan(runtime_skips=value))

    def test_real_plan_allows_zero_runtime_skips_after_seq37_retirement(self):
        plan = RUNNER.load_full_shard_plan(ROOT)
        self.assertEqual({}, plan.get("runtime_skips"))
        self.assertFalse((ROOT / "test_cases/test_private_documentation_contract.py").exists())
        self.assertFalse((ROOT / "test_cases/private_documentation_contract.py").exists())

    def test_runtime_skip_entries_must_name_canonical_tests_classes_or_modules(self):
        rows = shard_rows(SHARD_ROWS_SPEC)
        self.assertEqual([], RUNNER.full_shard_runtime_skip_problems({
            "test_cases.test_b.B.test_2": "r",
            "test_cases.test_b.B.test_3 (case=1)": "r",
            "setUpClass (test_cases.test_c.C)": "r",
            "setUpModule (test_cases.test_d)": "r",
        }, rows))
        for entry in (
            "test_cases.test_b.B.test_9",
            "test_cases.test_b.B.test_9 (case=1)",
            "setUpClass (test_cases.test_c.Missing)",
            "setUpClass (test_cases.test_d)",
            "setUpModule (test_cases.test_e)",
        ):
            with self.subTest(entry=entry):
                problems = RUNNER.full_shard_runtime_skip_problems({entry: "r"}, rows)
                self.assertTrue(any("stale" in problem and entry in problem for problem in problems), problems)

    def lane_records(self, rows, indices):
        records = [{"event": "start", "canonical_sha256": "c" * 64, "count": len(rows),
                    **RUNNER.full_shard_lane_identity()}]
        for index in indices:
            records.append({"event": "test", "index": index, "id": rows[index]["id"],
                            "outcome": "success", "seconds": 0.01})
        records.append({"event": "finished", "tests_run": len(indices), "successful": True})
        return records

    def merge(self, rows, assigned, records):
        return RUNNER.merge_full_shard_lane(
            "w1", rows, assigned, records, {"exit": 0, "seconds": 1.0, "deadline_exceeded": False},
            identity=RUNNER.full_shard_lane_identity(), canonical_sha256="c" * 64,
        )

    def test_merge_records_every_skip_entry_with_its_reason(self):
        # M2: the audit must name every skip entry (as serial unittest reports them:
        # the test id, or the class/module fixture holder) together with its reason.
        rows = shard_rows(self.SKIP_ROWS_SPEC)
        assigned = [1, 2, 3, 4]
        records = self.lane_records(rows, [1, 2])
        records[1]["outcome"] = "skipped"
        records.insert(1, {"event": "skip", "index": 1, "id": rows[1]["id"], "reason": "platform"})
        records.insert(-1, {"event": "holder", "kind": "skip", "description": self.HOLDER,
                            "reason": "holder reason"})
        merged = self.merge(rows, assigned, records)
        self.assertEqual([], merged["problems"])
        self.assertEqual([3, 4], merged["suppressed"])
        self.assertEqual(
            sorted([(rows[1]["id"], "platform"), (self.HOLDER, "holder reason")]),
            sorted((entry["id"], entry["reason"]) for entry in merged["skips"]),
        )
        outside = self.lane_records(rows, [1, 2])
        outside.insert(1, {"event": "skip", "index": 0, "id": rows[0]["id"], "reason": "x"})
        merged = self.merge(rows, assigned, outside)
        self.assertTrue(
            any("skip entry" in problem and "outside" in problem for problem in merged["problems"]),
            merged["problems"],
        )
        # A skip entry is the running test's id or one of its sub-test ids, never another row's.
        foreign = self.lane_records(rows, [1, 2])
        foreign[1]["outcome"] = "skipped"
        foreign.insert(1, {"event": "skip", "index": 1, "id": rows[2]["id"], "reason": "platform"})
        merged = self.merge(rows, assigned, foreign)
        self.assertTrue(
            any("skip entry" in problem and "does not belong" in problem for problem in merged["problems"]),
            merged["problems"],
        )
        subtest = self.lane_records(rows, [1, 2])
        subtest.insert(1, {"event": "skip", "index": 1, "id": rows[1]["id"] + " (case=1)", "reason": "sub"})
        merged = self.merge(rows, [1, 2], subtest)
        self.assertEqual([], merged["problems"])
        self.assertEqual(
            [(rows[1]["id"] + " (case=1)", "sub")],
            [(entry["id"], entry["reason"]) for entry in merged["skips"]],
        )

    def test_skip_entries_must_match_enumeration_decorators_and_plan_runtime_skips(self):
        # M2: decorator skips are known at canonical enumeration (evaluated in the
        # coordinator's environment) and must be reported, with the same reason, by their
        # lane; every other skip entry must be an allowed runtime skip with the exact
        # reason.  Anything else is a skip the serial run would not have made.
        rows = shard_rows(self.SKIP_ROWS_SPEC)
        a1, a2, b1 = rows[0]["id"], rows[1]["id"], rows[2]["id"]
        decorated = [{"index": 1, "reason": "platform"}]
        runtime = {b1: "runtime reason", self.HOLDER: "holder reason"}

        def merged(*lanes):
            return {
                name: {"skips": [{"id": entry_id, "reason": reason} for entry_id, reason in entries],
                       "suppressed": list(suppressed)}
                for name, entries, suppressed in lanes
            }

        clean = merged(("w0", [(a2, "platform")], []),
                       ("wq", [(b1, "runtime reason"), (self.HOLDER, "holder reason")], [3, 4]))
        self.assertEqual([], RUNNER.full_shard_skip_problems(rows, decorated, runtime, clean))
        # An allowed runtime skip that does not happen in this checkout is not a problem.
        self.assertEqual([], RUNNER.full_shard_skip_problems(
            rows, decorated, runtime, merged(("w0", [(a2, "platform")], []), ("wq", [], [])),
        ))
        # A decorated test of a class whose setUpClass skipped is reported by the holder
        # only, exactly as in serial unittest.
        self.assertEqual([], RUNNER.full_shard_skip_problems(
            rows, [{"index": 3, "reason": "platform"}], runtime,
            merged(("wq", [(self.HOLDER, "holder reason")], [3, 4])),
        ))
        faults = {
            "decorator skip ran": (decorated, runtime, merged(("w0", [], [])), a2),
            "decorator reason": (decorated, runtime, merged(("w0", [(a2, "other")], [])), "reason"),
            "lane-only skip": (decorated, runtime,
                               merged(("w0", [(a2, "platform"), (a1, "lane only")], [])), "unexpected skip"),
            "runtime reason": (decorated, runtime,
                               merged(("w0", [(a2, "platform")], []), ("wq", [(b1, "other")], [])), "reason"),
            "holder not allowed": (decorated, {}, clean, "unexpected skip"),
            "duplicate": (decorated, runtime,
                          merged(("w0", [(a2, "platform")], []), ("w1", [(a2, "platform")], [])),
                          "more than once"),
        }
        for label, (decorator_skips, runtime_skips, result, keyword) in faults.items():
            with self.subTest(label=label):
                problems = RUNNER.full_shard_skip_problems(rows, decorator_skips, runtime_skips, result)
                self.assertTrue(any(keyword in problem for problem in problems), problems)

    def test_cleanup_retry_reraises_the_original_error_for_non_unlink_functions(self):
        # L1: Python 3.12's fd-based rmtree reports os.open/os.scandir failures through
        # onexc; re-calling os.open(path) raised TypeError and escaped the problem path.
        with tempfile.TemporaryDirectory(prefix="shard-onexc-") as directory:
            tree = Path(directory) / "lane"
            tree.mkdir()
            original = PermissionError(13, "fixture refusal", str(tree))
            raised = []

            def fake_rmtree(path, **kwargs):
                callback = kwargs.get("onexc") or kwargs.get("onerror")
                argument = original if "onexc" in kwargs else (PermissionError, original, None)
                try:
                    callback(os.open, os.fspath(path), argument)
                except BaseException as exc:
                    raised.append(exc)
                    raise

            with mock.patch.object(RUNNER.shutil, "rmtree", side_effect=fake_rmtree):
                problem = RUNNER._full_shard_remove_tree(tree)
            self.assertEqual([original], raised)
            self.assertIn("fixture refusal", problem)
            self.assertTrue(tree.exists())

    def test_cleanup_retry_still_removes_entries_of_read_only_directories(self):
        with tempfile.TemporaryDirectory(prefix="shard-readonly-") as directory:
            tree = Path(directory) / "lane"
            inner = tree / "inner"
            inner.mkdir(parents=True)
            (inner / "file").write_text("x", encoding="utf-8")
            inner.chmod(0o500)
            self.assertIsNone(RUNNER._full_shard_remove_tree(tree))
            self.assertFalse(tree.exists())

    def test_cleanup_exception_is_a_problem_and_the_audit_is_still_written(self):
        # L1: an unexpected exception during cleanup must not skip the audit; the run
        # fails closed with a recorded problem.
        with tempfile.TemporaryDirectory(prefix="shard-cleanup-audit-") as directory:
            base = Path(directory).resolve()
            root = base / "repository"
            (root / "test_cases").mkdir(parents=True)
            (root / "test_cases/full_shard_plan.json").write_text("{}\n", encoding="utf-8")
            evidence = base / "evidence"
            with mock.patch.object(RUNNER, "FULL_SHARD_PLATFORMS", frozenset({sys.platform})), \
                    mock.patch.object(RUNNER, "load_full_shard_plan", return_value=shard_plan()), \
                    mock.patch.object(RUNNER, "preflight_selection"), \
                    mock.patch.object(RUNNER, "_full_shard_gid_problems", return_value=[]), \
                    mock.patch.object(RUNNER, "_full_shard_execute"), \
                    mock.patch.object(RUNNER, "_full_shard_cleanup", side_effect=TypeError("cleanup callback")), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                code = RUNNER.run_sharded_selection(root, RUNNER.Selection(full_suite=True), False, evidence)
            self.assertEqual(1, code)
            audit = json.loads((evidence / "audit.json").read_text(encoding="utf-8"))
            self.assertEqual("failed", audit["status"])
            self.assertTrue(
                any("cleanup" in problem and "TypeError" in problem for problem in audit["problems"]),
                audit["problems"],
            )

    def test_audit_json_is_ascii_and_keeps_undecodable_path_text(self):
        # L2: problem text carries os.fsdecode() output; a non-UTF-8 file name decodes to
        # a lone surrogate, which a UTF-8 writer cannot encode.
        with tempfile.TemporaryDirectory(prefix="shard-ascii-") as directory:
            path = Path(directory) / "audit.json"
            value = {"problems": ["lane w0: untracked leftovers in the lane checkout: bad-\udcff-name"]}
            RUNNER._full_shard_write_json(path, value)
            text = path.read_bytes().decode("ascii")
            self.assertEqual(value, json.loads(text))

    def test_coordinator_git_ignores_inherited_git_environment(self):
        # L5: in a hook context GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE would redirect
        # `git -C <lane clone>` to another repository.
        with tempfile.TemporaryDirectory(prefix="shard-git-env-") as directory:
            base = Path(directory).resolve()
            lane, foreign = base / "lane", base / "foreign"
            clean = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
            for repository in (lane, foreign):
                repository.mkdir()
                subprocess.run(
                    ["git", "init", "--quiet", str(repository)], env=clean, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
                )
            hostile = {
                "GIT_DIR": str(foreign / ".git"), "GIT_WORK_TREE": str(foreign),
                "GIT_INDEX_FILE": str(foreign / ".git/index"),
            }
            with mock.patch.dict(os.environ, hostile):
                completed = RUNNER._full_shard_git(lane, "rev-parse", "--absolute-git-dir")
            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertEqual(
                os.path.realpath(lane / ".git"),
                os.path.realpath(completed.stdout.decode("utf-8").strip()),
            )

    def test_lane_environment_drops_inherited_git_variables(self):
        # L5: a lane runs in its own clone; inherited repository-location variables
        # would point its tests at the main checkout.  The three config-source selectors
        # name no repository, index or work tree and keep hermetic callers (this suite's
        # own fixtures set GIT_CONFIG_NOSYSTEM/GIT_CONFIG_GLOBAL) independent of the
        # user's global excludes or fsmonitor settings.
        config_selectors = {"GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_GLOBAL"}
        with tempfile.TemporaryDirectory(prefix="shard-lane-env-") as directory:
            base = Path(directory).resolve()
            lanes_dir = base / "lanes"
            lanes_dir.mkdir()
            lane = RUNNER._FullShardLane("w0", "A", base / "work", lanes_dir, base)
            lane.tmpdir = base / "lane-tmp"
            lane.pycache = base / "lane-pyc"
            captured = {}

            def fake_popen(argv, **kwargs):
                captured.update(kwargs)
                return mock.Mock(pid=0)

            hostile = {
                "GIT_DIR": "/nonexistent/foreign/.git", "GIT_INDEX_FILE": "/nonexistent/foreign/index",
                "GIT_WORK_TREE": "/nonexistent/foreign", "GIT_CONFIG_GLOBAL": os.devnull,
                "SHARD_ENV_SENTINEL": "kept",
            }
            with mock.patch.dict(os.environ, hostile), \
                    mock.patch.object(RUNNER.subprocess, "Popen", side_effect=fake_popen):
                launched = lane.launch("run", {"verbose": False, "indices": []})
            launched[1].close()
            environment = captured["env"]
            self.assertEqual(
                [], sorted(key for key in environment if key.startswith("GIT_") and key not in config_selectors),
            )
            self.assertEqual(os.devnull, environment["GIT_CONFIG_GLOBAL"])
            self.assertEqual("kept", environment["SHARD_ENV_SENTINEL"])
            self.assertEqual(str(lane.tmpdir), environment["TMPDIR"])
            self.assertEqual(str(lane.pycache), environment["PYTHONPYCACHEPREFIX"])

    def _capture_explicit_lane_roots(self, private_tmpdir):
        # Same Popen-capture fixture as the original lane environment test: no
        # child, shard, enumeration, process inventory or cleanup gate executes.
        with tempfile.TemporaryDirectory(prefix="shard-owned-env-") as directory:
            base = Path(directory).resolve()
            lanes = base / "lanes"
            lanes.mkdir()
            coordinator = base / "coordinator-owned"
            coordinator.mkdir(mode=0o700)
            coordinator_tmp = base / "coordinator-tmp"
            coordinator_tmp.mkdir(mode=0o700)
            lane = RUNNER._FullShardLane("w0", "A", base / "work", lanes, base)
            lane.tmpdir = base / "lane-tmp"
            lane.tmpdir.mkdir(mode=0o700)
            lane.pycache = base / "lane-pyc"
            captured = {}
            def fake_popen(argv, **kwargs):
                captured.update(kwargs)
                return mock.Mock(pid=0)
            with mock.patch.dict(os.environ, HTTP_TEST_OWNED_ROOT=str(coordinator),
                                 TMPDIR=str(coordinator_tmp)), \
                    mock.patch.object(RUNNER.subprocess, "Popen", side_effect=fake_popen):
                launched = lane.launch("run" if private_tmpdir else "enum", {},
                                       private_tmpdir=private_tmpdir)
            launched[1].close()
            return captured["env"], str(lane.tmpdir), str(coordinator), str(coordinator_tmp)

    def test_normal_lane_explicit_root_and_tmpdir_both_bind_the_prepared_lane(self):
        environment, lane, coordinator, coordinator_tmp = self._capture_explicit_lane_roots(True)
        self.assertNotEqual(coordinator, lane)
        self.assertNotEqual(coordinator_tmp, lane)
        self.assertEqual(lane, environment["HTTP_TEST_OWNED_ROOT"])
        self.assertEqual(lane, environment["TMPDIR"])

    def test_enumeration_retains_each_original_coordinator_root(self):
        environment, lane, coordinator, coordinator_tmp = self._capture_explicit_lane_roots(False)
        self.assertNotEqual(coordinator, lane)
        self.assertEqual(coordinator, environment["HTTP_TEST_OWNED_ROOT"])
        self.assertEqual(coordinator_tmp, environment["TMPDIR"])

    def test_residue_gate_runs_ps_and_lsof_by_absolute_path(self):
        # L6: lsof lives in /usr/sbin, which an operator PATH may omit; a PATH lookup
        # failure made every sharded run fail closed.
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(list(argv))
            stdout = "" if len(calls) == 1 else f"p{os.getpid()}\nn/\n"
            return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

        with mock.patch.object(RUNNER.subprocess, "run", side_effect=fake_run):
            self.assertEqual([], RUNNER._full_shard_residue(["/nonexistent/shard-lane"], []))
        self.assertEqual(["/bin/ps", "/usr/sbin/lsof"], [argv[0] for argv in calls])


class FullShardS0FixTests(unittest.TestCase):
    """S0 (first real sharded run, 2026-10-24) fixes of the opt-in sharded full mode.

    Expectations come from the S0 evidence and from the serial `--all` contract (what
    the serial path runs, re-reads and refuses), not from the runner implementation.
    """

    SKIP_ROWS_SPEC = (
        ("test_cases.test_a", [("A", ["test_1", "test_2"], False)]),
        ("test_cases.test_b", [("B", ["test_1"], False), ("S", ["test_1", "test_2"], True)]),
    )

    def test_lane_roots_must_be_outside_the_machine_shared_temporary_directories(self):
        # S0: every lane TMPDIR sat below /private/tmp.  The suite writes there directly
        # (test_load_release_transaction creates /tmp/http-rt-*.noindex in each
        # ReleaseTransactionTests.setUp) while other lanes run quiet-window checks that pin
        # the stat of every ancestor directory from "/" (11-load escrow, b-xlsx_to_dot
        # private workspace, monitor publication path).  Serial runs never overlap them.
        self.assertEqual(("/tmp", "/var/tmp"), RUNNER.FULL_SHARD_SHARED_TEMP_ROOTS)
        with tempfile.TemporaryDirectory(prefix="shard-shared-") as directory:
            base = Path(directory).resolve()
            shared, other, sibling = base / "shared", base / "other", base / "shared-sibling"
            for path in (shared, other, sibling):
                path.mkdir()
            alias = base / "alias"
            alias.symlink_to(shared)

            def problems(path):
                return RUNNER.full_shard_shared_temp_problems(
                    {"lane temporary parent": path}, shared_roots=(str(shared),),
                )

            for inside in (shared, shared / "lane", alias / "lane"):
                with self.subTest(inside=str(inside)):
                    found = problems(inside)
                    self.assertEqual(1, len(found), found)
                    self.assertIn("machine-shared temporary directory", found[0])
                    self.assertIn("lane temporary parent", found[0])
            for outside in (other, other / "lane", sibling / "lane"):
                with self.subTest(outside=str(outside)):
                    self.assertEqual([], problems(outside))
            # Second review C3: on a case-insensitive volume another spelling of the same
            # directory is the same directory and must be refused as well.
            respelled = Path(str(shared).swapcase())
            if respelled.exists() and os.path.samefile(respelled, shared):
                found = problems(respelled / "lane")
                self.assertEqual(1, len(found), found)
        # The real defaults refuse anything below /tmp (on macOS the /private/tmp alias
        # target), judged by path whether or not it exists.
        found = RUNNER.full_shard_shared_temp_problems(
            {"evidence work directory": Path("/tmp/shard-s0-probe-never-created/work")},
        )
        self.assertEqual(1, len(found), found)
        self.assertIn("evidence work directory", found[0])

    def test_leftover_inventory_lists_counts_and_hashes_the_paths(self):
        # S0: ignored files and lane-TMPDIR entries are recorded per lane (list, count,
        # sha256 over the NUL-joined file-system bytes of the sorted list), not judged.
        inventory = RUNNER.full_shard_inventory(["outputs/b.txt", ".deployment.lock", "a/c"])
        self.assertEqual({
            "paths": [".deployment.lock", "a/c", "outputs/b.txt"],
            "count": 3,
            "sha256": hashlib.sha256(b".deployment.lock\0a/c\0outputs/b.txt").hexdigest(),
        }, inventory)
        self.assertEqual(
            {"paths": [], "count": 0, "sha256": hashlib.sha256(b"").hexdigest()},
            RUNNER.full_shard_inventory([]),
        )
        undecodable = RUNNER.full_shard_inventory(["bad-\udcff-name"])
        self.assertEqual(hashlib.sha256(b"bad-\xff-name").hexdigest(), undecodable["sha256"])

    def test_plan_leftover_allowlist_is_reviewed_patterns_with_reasons(self):
        # S0 review: a lane cannot see another lane's ignored files, while serial --all
        # shows every later test the ignored files of earlier tests.  Only shapes reviewed
        # as unobservable by other tests may change a lane checkout's ignored set without
        # refusing the proof.  The key is optional; absent, every change refuses it.
        RUNNER.validate_full_shard_plan(shard_plan())
        RUNNER.validate_full_shard_plan(shard_plan(leftover_allowlist={
            ".deployment.lock": "lock file, never read for content",
            "outputs/test-diagnostics/collector-prefix-feedback-*": "retained fixture",
        }))
        for label, value in (
            ("list", [".deployment.lock"]),
            ("absolute", {"/tmp/x": "r"}),
            ("parent component", {"outputs/../x": "r"}),
            ("empty pattern", {"": "r"}),
            ("blank reason", {"x.lock": " "}),
            ("non-string reason", {"x.lock": 1}),
            # Second review A5b: the first component must be literal, never a catch-all.
            ("match everything", {"*": "r"}),
            ("wildcard first component", {"*/x": "r"}),
            ("character class first component", {"[o]utputs/x": "r"}),
            ("single-character wildcard", {"?utputs/x": "r"}),
        ):
            with self.subTest(label=label):
                with self.assertRaisesRegex(RUNNER.ImpactError, "full shard plan: leftover_allowlist"):
                    RUNNER.validate_full_shard_plan(shard_plan(leftover_allowlist=value))

    def test_unreviewed_leftovers_are_the_paths_no_allowlist_pattern_matches(self):
        allowlist = {
            ".deployment.lock": "r",
            "outputs/test-diagnostics/collector-prefix-feedback-*": "r",
        }
        self.assertEqual(
            ["DAY0-Prepare/x.py", "outputs/test-diagnostics/download-parent-red-ab12cd34/http/13-unload.py"],
            RUNNER.full_shard_unreviewed_leftovers([
                ".deployment.lock",
                "outputs/test-diagnostics/collector-prefix-feedback-65y3krn9/bin/ssh",
                "outputs/test-diagnostics/download-parent-red-ab12cd34/http/13-unload.py",
                "DAY0-Prepare/x.py",
            ], allowlist),
        )
        self.assertEqual([".Deployment.lock"], RUNNER.full_shard_unreviewed_leftovers([".Deployment.lock"], allowlist))
        self.assertEqual(["a"], RUNNER.full_shard_unreviewed_leftovers(["a"], {}))
        # Second review A5a, scoped by F6 (integration, after batch A): a file of a shape the
        # suite's whole-checkout traversals or the serial source discovery read (*.py, *.sh,
        # *.cgi, *.service, *.timer, 02-AIR-devices_config.csv) is never accepted outside the
        # runner's non-source roots, even inside a reviewed tree.
        names = ("a.py", "test_b.py", "c.sh", "d.cgi", "e.service", "f.timer", "deep/02-AIR-devices_config.csv")
        source_tree = "DAY0-Prepare/scratch-65y3krn9/"
        observed = [source_tree + name for name in names]
        self.assertEqual(
            sorted(observed),
            RUNNER.full_shard_unreviewed_leftovers(
                [*observed, source_tree + "kept.csv"], {"DAY0-Prepare/scratch-*": "r"},
            ),
        )
        self.assertEqual(
            ["monitor/x/a.py"], RUNNER.full_shard_unreviewed_leftovers(["monitor/x/a.py"], {"monitor/x/*": "r"}),
        )
        # Inside the non-source roots (outputs/, .codex*, .agents: the serial source discovery
        # skips them and, after batch A, no test-side whole-checkout walk enters them) a
        # reviewed pattern accepts those shapes too ...
        tree = "outputs/test-diagnostics/collector-prefix-feedback-65y3krn9/"
        under_outputs = [tree + name for name in names]
        self.assertEqual(
            [], RUNNER.full_shard_unreviewed_leftovers([*under_outputs, tree + "kept.csv", tree + "bin/ssh"], allowlist),
        )
        for root in (".codex_tmp-ab12/", ".codex/", ".agents/"):
            with self.subTest(root=root):
                self.assertEqual(
                    [], RUNNER.full_shard_unreviewed_leftovers([root + "x/a.py"], {root + "x/*": "r"}),
                )
        # ... but only a reviewed one: an unmatched path there stays unreviewed.
        self.assertEqual(
            ["outputs/elsewhere/a.py"], RUNNER.full_shard_unreviewed_leftovers(["outputs/elsewhere/a.py"], allowlist),
        )

    def test_real_plan_reviews_no_leftover_shape_on_dev(self):
        # DEV re-derivation (v3.1.0 step 3, 2026-11-06).  TEST reviewed two retained fixture
        # trees under outputs/test-diagnostics because, after its batch A, no test-side
        # whole-checkout walk entered outputs/.  DEV has no test that writes
        # outputs/test-diagnostics (static census: only the runner and its own tests name it)
        # and no batch A (governed_tree_paths), so the DEV plan reviews nothing: every ignored
        # leftover a lane leaves fails the run until a diagnostic sharded run shows the actual
        # DEV shapes and they are reviewed one by one.  The two lock files stay unreviewed, as
        # on TEST: a sharded run needs them to exist in the main checkout beforehand.
        plan = RUNNER.load_full_shard_plan(ROOT)
        self.assertEqual({}, plan.get("leftover_allowlist"))
        leftovers = [
            ".deployment.lock",
            "monitor/.generate-monitor-html.lock",
            "outputs/test-diagnostics/download-parent-red-26amxbnl/http/DAY0-Prepare/13-unload.py",
            "outputs/test-diagnostics/collector-prefix-feedback-65y3krn9/bin/ssh",
        ]
        self.assertEqual(sorted(leftovers), RUNNER.full_shard_unreviewed_leftovers(leftovers, {}))

    def test_serial_post_run_check_of_a_checkout_restores_sys_path(self):
        # Second review E1: the post-run check executes the checkout's deployment
        # selectors in the coordinator; infra/docker/activate.py inserts its own
        # directories into sys.path at import.  The check must leave sys.path as it was
        # and return exactly the serial cycle's snapshot of that checkout.
        before = list(sys.path)
        checked = RUNNER._full_shard_serial_check(ROOT, ROOT, MANIFEST_PATH)
        self.assertEqual(before, sys.path)
        expected = RUNNER.snapshot_as_json(RUNNER.make_snapshot(
            ROOT, MANIFEST_PATH, RUNNER.load_and_validate_manifest(ROOT, MANIFEST_PATH),
        ))
        self.assertEqual(expected, checked)

    def test_leftover_gate_turns_unexpected_errors_into_problems(self):
        # Second review E2: an unexpected exception in a lane gate must become a recorded
        # problem, never escape and skip the residue gate of the phase.
        with tempfile.TemporaryDirectory(prefix="shard-gate-error-") as directory:
            base = Path(directory).resolve()
            (base / "lanes").mkdir()
            lane = RUNNER._FullShardLane("w0", "A", base / "work", base / "lanes", base)
            lane.tmpdir = base / "lane-tmp"
            lane.tmpdir.mkdir()
            with mock.patch.object(RUNNER, "_full_shard_tracked_digest", side_effect=RuntimeError("fixture boom")):
                gate, proof_only, inventory = lane.leftover_gate({})
            self.assertTrue(any("fixture boom" in problem for problem in gate), gate)
            self.assertEqual([], proof_only)
            self.assertEqual(0, inventory["tmpdir"]["count"])

    def records(self, rows, outcomes, *, successful, finished=True, holders=()):
        records = [{"event": "start", "canonical_sha256": "c" * 64, "count": len(rows),
                    **RUNNER.full_shard_lane_identity()}]
        for index, outcome in outcomes:
            records.append({"event": "test", "index": index, "id": rows[index]["id"],
                            "outcome": outcome, "seconds": 0.01})
        records.extend(holders)
        if finished:
            records.append({"event": "finished", "tests_run": len(outcomes), "successful": successful})
        return records

    def merge(self, rows, assigned, records, exit_code, *, deadline=False):
        return RUNNER.merge_full_shard_lane(
            "w1", rows, assigned, records,
            {"exit": exit_code, "seconds": 1.0, "deadline_exceeded": deadline},
            identity=RUNNER.full_shard_lane_identity(), canonical_sha256="c" * 64,
        )

    def test_merge_separates_isolation_and_coverage_problems_from_test_outcomes(self):
        # S0: serial --all runs every test even after a failure.  A lane whose only
        # problems are test outcomes (consistent records, exit 1) reports no gate
        # problem, so the quiet phase still runs; the run still fails without a proof.
        rows = shard_rows(self.SKIP_ROWS_SPEC)
        assigned = [0, 1, 2, 3, 4]
        everything = [(index, "success") for index in assigned]
        failed = self.merge(rows, assigned, self.records(
            rows, [(0, "success"), (1, "failure"), (2, "error"), (3, "success"), (4, "success")],
            successful=False,
        ), 1)
        self.assertTrue(failed["problems"])
        self.assertEqual([], failed["gate_problems"])
        # A setUpClass error: serial unittest does not run that class's tests either.
        holder = {"event": "holder", "kind": "error", "description": "setUpClass (test_cases.test_b.S)"}
        errored = self.merge(rows, assigned, self.records(
            rows, [(0, "success"), (1, "success"), (2, "success")], successful=False, holders=[holder],
        ), 1)
        self.assertTrue(any("fixture error" in problem for problem in errored["problems"]))
        self.assertEqual([], errored["gate_problems"])
        self.assertEqual([3, 4], errored["errored"])
        self.assertEqual([], RUNNER.full_shard_coverage_problems(5, {"w1": errored}))
        gate_cases = {
            "crash": (self.records(rows, everything[:2], successful=False, finished=False), -9, {}),
            "exit 1 with a successful finished record": (
                self.records(rows, everything, successful=True), 1, {}),
            "failure with a successful finished record": (
                self.records(rows, [(0, "failure"), *everything[1:]], successful=True), 1, {}),
            "exit 0 with an unsuccessful finished record": (
                self.records(rows, [(0, "failure"), *everything[1:]], successful=False), 0, {}),
            "rows not executed": (self.records(rows, everything[:3], successful=True), 0, {}),
            "error holder explains other rows only": (
                self.records(rows, everything[:2], successful=False, holders=[holder]), 1, {}),
            "deadline": (self.records(rows, everything, successful=True), -15, {"deadline": True}),
            "fatal": (self.records(rows, [], successful=False, finished=False)
                      + [{"event": "fatal", "reason": "x"}], 3, {}),
            "duplicate": (self.records(rows, [*everything, (0, "success")], successful=True), 0, {}),
        }
        for label, (records, exit_code, extra) in gate_cases.items():
            with self.subTest(label=label):
                merged = self.merge(rows, assigned, records, exit_code, **extra)
                self.assertTrue(merged["gate_problems"], merged["problems"])
                self.assertTrue(set(merged["gate_problems"]) <= set(merged["problems"]))

    def test_ancestor_chain_and_drift_name_each_changed_directory(self):
        # S0 attribution: the audit records which ancestor of the lane temporary parent and
        # of the lane work directory changed while a phase ran (it is not a gate).
        with tempfile.TemporaryDirectory(prefix="shard-chain-") as directory:
            top = Path(directory).resolve() / "top"
            leaf = top / "leaf"
            leaf.mkdir(parents=True)
            chain = RUNNER.full_shard_chain(leaf)
            self.assertEqual([str(path) for path in [*reversed(leaf.parents), leaf]],
                             [path for path, _nine in chain])
            self.assertEqual("/", chain[0][0])
            self.assertTrue(all(isinstance(nine, list) and len(nine) == 9 for _path, nine in chain))
            before = RUNNER.full_shard_chain(leaf)
            (top / "sibling").mkdir()
            after = RUNNER.full_shard_chain(leaf)
            drifted = {item["path"] for item in RUNNER.full_shard_chain_drift(before, after)}
            self.assertIn(str(top), drifted)
            self.assertNotIn(str(leaf), drifted)
        self.assertEqual(
            [{"path": "/a", "before": [2], "after": [3]}, {"path": "/a/b", "before": None, "after": [4]}],
            RUNNER.full_shard_chain_drift(
                [["/", [1]], ["/a", [2]]], [["/", [1]], ["/a", [3]], ["/a/b", [4]]],
            ),
        )

    def test_lane_wait_records_epochs_and_wall_seconds(self):
        import time as time_module
        process = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", "pass"], start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.addCleanup(process.wait)
        log = open(os.devnull, "wb")
        self.addCleanup(log.close)
        finished = RUNNER._full_shard_wait_lanes(
            {"w0": (process, log, time_module.monotonic(), round(time_module.time(), 3))}, 9000, poll=0.05,
        )
        info = finished["w0"]
        self.assertEqual(0, info["exit"])
        self.assertEqual(info["seconds"], info["wall_seconds"])
        self.assertGreaterEqual(info["wall_seconds"], 0)
        self.assertLessEqual(info["started_epoch"], info["ended_epoch"])

    def test_one_cycle_hands_its_manifest_path_to_the_sharded_run(self):
        # Each lane checkout must pass the serial post-run check (manifest re-validation
        # and snapshot), which needs the manifest path the serial cycle reads (--manifest).
        with tempfile.TemporaryDirectory(prefix="shard-manifest-") as directory:
            base = Path(directory).resolve()
            args = RUNNER.parser().parse_args([
                "--approvals", str(base / "approvals.json"), "--all", "--sharded", str(base / "evidence"),
            ])
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), \
                    mock.patch.object(RUNNER, "run_sharded_selection", return_value=1) as run:
                self.assertEqual(1, RUNNER._one_cycle(args)[0])
            self.assertEqual(base / "evidence", run.call_args.args[3])
            self.assertEqual(MANIFEST_PATH, run.call_args.kwargs["manifest_path"])
            self.assertFalse((base / "approvals.json").exists())


# v3.1.10 H2 (guide WP-3 :401-438; D-6 owner 2026-11-02 "退役，不补齐"; OD-2 = A, owner 2026-11-28 04 Q-124
# "Q-124 全部按建议", guide :282): the eight f01 tools, their twelve tests, the SDK venv helper, the f01 lock and
# the two UFM notes (the 24 files of guide :411), then the five UFM local source bridges and their eight tests
# (guide :282, :418).  test_ufm_jump_transport_workflow is rewritten, not removed (guide :418).  Literal and
# independent of the manifest, the plan and the tree.
RETIRED_UFM_LOCAL_SOURCE_PATHS = (
    "tools/ufm_initial_setup.py",
    "tools/ufm_bootstrap_auth_adapter.py",
    "tools/ufm_project_key_install.py",
    "tools/ufm_deployment_script_builder.py",
    "tools/ufm_deployment_script_syntax.py",
    "tools/ufm_deployment_staging_owner.py",
    "tools/ufm_deployment_staging_sftp.py",
    "tools/f01_ssh_dependency_identity.py",
    "test_cases/test_f01_initial_setup_entry.py",
    "test_cases/test_f01_initial_setup_live_gate.py",
    "test_cases/test_f01_recovery_project_key_backup_durable_workflow.py",
    "test_cases/test_f01_recovery_project_key_install.py",
    "test_cases/test_f01_recovery_project_key_original_save.py",
    "test_cases/test_f01_recovery_stage_script_builder.py",
    "test_cases/test_f01_recovery_stage_script_syntax.py",
    "test_cases/test_f01_recovery_staging_owner.py",
    "test_cases/test_f01_recovery_staging_sftp.py",
    "test_cases/test_f01_recovery_staging_sftp_encrypted_workflow.py",
    "test_cases/test_f01_ssh_dependency_identity.py",
    "test_cases/test_f01_recovery_project_key_install_bash_workflow.py",
    "test_cases/f01_sdk_venv.py",
    "requirements-f01-ssh.lock",
    "UFM-AUTH-KEY-EXTENSION.md",
    "UFM-INITIAL-SETUP-README.md",
    "tools/ufm-discover.py",
    "tools/ufm_identity_binding.py",
    "tools/ufm_input_contract.py",
    "infra/ufm_jump_transport.py",
    "tools/ufm_collection_contract.py",
    "test_cases/test_f01_restored_direct_ipv4_identity.py",
    "test_cases/test_f01_identity_read_cleanup_priority.py",
    "test_cases/test_ufm_collection_contract.py",
    "test_cases/test_ufm_identity_binding.py",
    "test_cases/test_ufm_identity_binding_workflow.py",
    "test_cases/test_ufm_input_contract.py",
    "test_cases/test_ufm_jump_transport.py",
    "test_cases/test_ufm_collection_archive_retrieval.py",
)
# The two f01 cards (guide :429) and the two bridge cards (guide :282, :429).
RETIRED_UFM_LOCAL_SOURCE_CARDS = (
    "TC-F01-UFM-INITIAL-SETUP-DEVICE-20261019",
    "TC-F01-UFM-AUTH-KEY-LIVE-20261019",
    "TC-REAL-UFM-PRE-SOURCE-BRIDGE-001",
    "TC-REAL-UFM-REMOTE-SOURCE-001",
)
# The only tracked files that may still name them: the runner-owned approval ledger (问题文档 D-6: approval
# hashes are refreshed by the runner after a passing run, never by hand) and this literal list.
RETIRED_UFM_LOCAL_SOURCE_HISTORY = (
    "test_cases/script_test_approved_hashes.json",
    "test_cases/test_change_aware_test_runner.py",
)


def retired_ufm_local_source_pattern():
    """Whole-token pattern of every retired file stem (path, module or lock name) and card ID."""
    names = {relative.rsplit("/", 1)[-1].rsplit(".", 1)[0] for relative in RETIRED_UFM_LOCAL_SOURCE_PATHS}
    names.update(RETIRED_UFM_LOCAL_SOURCE_CARDS)
    alternatives = "|".join(re.escape(name) for name in sorted(names, key=len, reverse=True))
    return re.compile(r"(?<![\w-])(" + alternatives + r")(?![\w-])")


class RetiredUfmLocalSourceTests(unittest.TestCase):
    """v3.1.10 H2: the retired f01 tools and UFM local source bridges leave the tree and every reference."""

    maxDiff = None

    def test_the_retired_files_are_gone_and_the_rewritten_workflow_stays(self):
        self.assertEqual(37, len(set(RETIRED_UFM_LOCAL_SOURCE_PATHS)))  # 24 (guide :411) + 5 bridges + 8 tests
        tracked = set(subprocess.check_output(["git", "-C", str(ROOT), "ls-files", "-z"]).decode().split("\0"))
        for relative in RETIRED_UFM_LOCAL_SOURCE_PATHS:
            with self.subTest(path=relative):
                self.assertFalse(relative in tracked, f"{relative} is still tracked")
                self.assertFalse(os.path.lexists(ROOT / relative), f"{relative} still exists")
        self.assertIn("test_cases/test_ufm_jump_transport_workflow.py", tracked)

    def test_no_tracked_file_names_a_retired_file_module_or_card(self):
        # guide :421 "全仓普查 ... 确认无悬空引用"; A.5 :1073 "删除的脚本或测试模块 | 从所有引用处删掉":
        # the manifest, the shard plan, .gitignore, the dependency table, docs, cards and the manual included.
        pattern = retired_ufm_local_source_pattern()
        tracked = subprocess.check_output(["git", "-C", str(ROOT), "ls-files", "-z"]).decode().split("\0")
        hits = {}
        for relative in tracked:
            if not relative or relative in RETIRED_UFM_LOCAL_SOURCE_HISTORY:
                continue
            path = ROOT / relative
            if not os.path.lexists(path) or not stat.S_ISREG(os.lstat(path).st_mode):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            found = sorted(set(pattern.findall(text)))
            if found:
                hits[relative] = found
        self.assertEqual([], [f"{relative}: {' '.join(names)}" for relative, names in sorted(hits.items())])

    def test_the_census_pattern_matches_whole_tokens_only(self):
        pattern = retired_ufm_local_source_pattern()
        for text in ("tools/ufm_input_contract.py", "test_cases.test_ufm_input_contract", "tools/ufm-discover.py",
                     "requirements-f01-ssh.lock", "`TC-REAL-UFM-REMOTE-SOURCE-001`", "ufm_jump_transport",
                     "from test_cases import f01_sdk_venv"):
            with self.subTest(text=text):
                self.assertTrue(pattern.search(text))
        for text in ("test_cases.test_ufm_jump_transport_workflow", "ufm_initial_setup_contract",
                     "ufm-discovery", "tools/ufm_collection_agent.py", "TC-REAL-UFM-REMOTE-SOURCE-0012"):
            with self.subTest(text=text):
                self.assertIsNone(pattern.search(text))


if __name__ == "__main__":
    unittest.main()
