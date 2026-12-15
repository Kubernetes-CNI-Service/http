#!/usr/bin/env python3
"""Direct fail-closed contracts for the P2P workbook extractor entrypoint."""

from __future__ import annotations

from contextlib import nullcontext, redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import hashlib
import shutil
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import openpyxl


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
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


P2P = load_module("xlsx_zero_row_direct", SCRIPT)


class LegacyReached(RuntimeError):
    """Sentinel proving extraction advanced into topology resolution."""


def _detected_headers(sheet) -> None:
    sheet.append(["Source", "", "Dest", ""])
    sheet.append(["name", "port", "name", "port"])


def make_zero_row_workbook(path: Path) -> None:
    workbook = openpyxl.Workbook()
    first = workbook.active
    first.title = "TAN-Links"
    _detected_headers(first)
    second = workbook.create_sheet("OOB-Links")
    _detected_headers(second)
    workbook.save(path)
    workbook.close()


def make_legacy_column_workbook(path: Path) -> None:
    workbook = openpyxl.Workbook()
    sheet = workbook.active
    sheet.title = "TAN-Legacy"
    sheet.append(["unrecognised section labels"])
    sheet.append(["unrecognised column labels"])
    row = [None] * 14
    row[6], row[7] = "leaf01", "swp1"
    row[12], row[13] = "leaf02", "swp1"
    sheet.append(row)
    workbook.save(path)
    workbook.close()


def prepare_runtime(root: Path, workbook_writer, *, project_name="site") -> dict[str, Path]:
    root = root.resolve()
    p2p_dir = root / "ztp/config/cumulus/template/P2P"
    p2p_dir.mkdir(parents=True)
    project = root / "DAY0-Prepare" / project_name
    rules = project / "p2p-rules"
    rules.mkdir(parents=True)
    pointer = project.parent / "activate-project"
    if not pointer.is_symlink():
        pointer.symlink_to(project.name)
    source = project / "rack-links.xlsx"
    workbook_writer(source)
    (project / "p2p.xlsx").symlink_to(source.name)
    (p2p_dir / "p2p.xlsx").symlink_to(project / "p2p.xlsx")
    inventory = rules / "01-inventory.log"
    inventory.write_text("[Eth-SW]\n*leaf*\n", encoding="utf-8")
    port_map = rules / "02-port-mapping.log"
    port_map.write_text("[Eth-SW]\nswp1,swp1\n", encoding="utf-8")
    devices = project / "02-devices_config.csv"
    if not devices.exists():
        devices.write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,"
            "eth1_ip,netmask,eth1_gw,eth1_mac\n",
            encoding="utf-8",
        )
    (p2p_dir.parent / "02-devices_config.csv").symlink_to(devices)
    for rule in (inventory, port_map):
        (p2p_dir / rule.name).symlink_to(rule)
    air_template = rules / "air-template-no-oob.json"
    (rules / "lldpq-template.dot").write_text("/* project A */\n", encoding="utf-8")
    air_template.write_text('{"content": {"nodes": {}, "links": {}}}\n', encoding="utf-8")
    output = project / "99-output-p2p"
    output.mkdir()
    (p2p_dir / "output-p2p").symlink_to(output, target_is_directory=True)
    return {
        "p2p_dir": p2p_dir,
        "inventory": inventory,
        "port_map": port_map,
        "devices": devices,
        "air_template": air_template,
        "output": output,
    }


def stale_artifacts(paths: dict[str, Path]) -> tuple[Path, Path, list[Path]]:
    output = paths["output"]
    exact_dot = output / "rack-links-lldpq.dot"
    exact_intent = output / "rack-links-description-intent.json"
    unrelated = [
        output / "other-lldpq.dot",
        output / "rack-links-air.dot",
        output / "rack-links-air.json",
        output / "other-description-intent.json",
    ]
    for path in (exact_dot, exact_intent, *unrelated):
        path.write_text(f"stale:{path.name}\n", encoding="utf-8")
    return exact_dot, exact_intent, unrelated


def invoke_main(
    paths: dict[str, Path], args: list[str], *,
    load_inventory=None, extractor=None,
):
    stdout = io.StringIO()
    stderr = io.StringIO()
    inventory_behavior = load_inventory or P2P.load_inventory
    patches = mock.patch.multiple(
        P2P,
        SCRIPT_DIR=str(paths["p2p_dir"]),
        DEFAULT_INV=str(paths["inventory"]),
        DEFAULT_PORT_MAP=str(paths["port_map"]),
        DEVICES_CONFIG=str(paths["devices"]),
        AIR_JSON_TEMPLATE=str(paths["air_template"]),
        HTTP_ROOT=paths["p2p_dir"].parents[4],
        deployment_lock=lambda _root: nullcontext(),
        stop_native_ztp_monitors=mock.Mock(),
        load_inventory=inventory_behavior,
        _extract_xlsx_rows=extractor or P2P._extract_xlsx_rows,
    )
    caught = None
    with patches, mock.patch.object(sys, "argv", ["b-xlsx_to_dot.py", *args]), \
            redirect_stdout(stdout), redirect_stderr(stderr):
        try:
            P2P.main()
        except BaseException as exc:  # preserve SystemExit and the sentinel
            caught = exc
    return caught, stdout.getvalue(), stderr.getvalue()


class XlsxFailClosedDirectTests(unittest.TestCase):
    @staticmethod
    def _linked_workbook(path):
        book = openpyxl.Workbook()
        sheet = book.active
        sheet.title = "TAN-Links"
        _detected_headers(sheet)
        sheet.append(["leaf01", "P1", "leaf02", "P1"])
        book.save(path)
        book.close()

    def test_explicit_project_uses_its_workbook_rules_and_output_even_with_other_active(self):
        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), self._linked_workbook)
            a = paths["devices"].parent
            paths["port_map"].write_bytes(b"[Eth-SW]\nP1,swp11\n")
            b = a.parent / "site-b"
            rules = b / "p2p-rules"
            shutil.copytree(a / "p2p-rules", rules)
            b_map = b"[Eth-SW]\nP1,swp22\n"
            (rules / "02-port-mapping.log").write_bytes(b_map)
            (rules / "lldpq-template.dot").write_bytes(b"/* project B */\n")
            outside = Path(name) / "public-b-inventory.csv"
            outside.write_bytes(paths["devices"].read_bytes())
            (b / "02-devices_config.csv").symlink_to(outside)
            self._linked_workbook(b / "b-design.xlsx")
            (b / "p2p.xlsx").symlink_to("b-design.xlsx")
            for pointer_exists in (True, False):
                if not pointer_exists:
                    (a.parent / "activate-project").unlink()
                with self.subTest(active_a=pointer_exists):
                    caught, out, err = invoke_main(paths, ["-y", "--project", str(b), "--deployment-scope", "prod"])
                    self.assertIsNone(caught, (repr(caught), out, err))
                    product = b / "99-output-p2p/b-design-lldpq.dot"
                    text = product.read_text()
                    self.assertIn("/* project B */", text)
                    self.assertIn('"leaf01":"swp22" -- "leaf02":"swp22"', text)
                    record = json.loads((product.parent / "b-design-splitter-profiles.json").read_text())
                    self.assertEqual(hashlib.sha256(b_map).hexdigest(), record["port_mapping_sha256"])
                    self.assertEqual([], list(paths["output"].iterdir()))

    def test_unknown_dot_names_are_suggestions_only_in_the_selected_project(self):
        # WP-7 step 3 / §32.4: both the CSV-matched and workbook-only devices
        # must be reported. The CSV recommends a section but cannot grant it.
        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), self._linked_workbook)
            a = paths["devices"].parent
            a_inventory = paths["inventory"].read_bytes()
            b = a.parent / "site-b"
            rules = b / "p2p-rules"
            shutil.copytree(a / "p2p-rules", rules)
            inv = rules / "01-inventory.log"
            old = "# operator note\n[Eth-SW]\nleaf01\nleaf02\n"
            inv.write_text(old, encoding="utf-8")
            (rules / "02-port-mapping.log").write_text(
                "[Eth-SW]\nP1,swp11\n[NVL-SW]\nP2,sw999p1\n", encoding="utf-8")
            devices = b / "02-devices_config.csv"
            devices.write_text(paths["devices"].read_text() + "amber,nvl\n", encoding="utf-8")
            book = openpyxl.Workbook()
            try:
                sheet = book.active
                sheet.title = "TAN-Links"
                _detected_headers(sheet)
                for row in (("leaf01", "P1", "leaf02", "P1"),
                            ("amber", "P2", "birch", "P3")):
                    sheet.append(row)
                book.save(b / "plant.xlsx")
            finally:
                book.close()
            (b / "p2p.xlsx").symlink_to("plant.xlsx")

            def active(text):
                return [s.strip() for s in text.splitlines()
                        if s.strip() and not s.lstrip().startswith("#")]

            counts = []
            for attempt in range(2):
                with self.subTest(attempt=attempt):
                    exc, out, err = invoke_main(paths, ["-y", "--project", str(b), "--deployment-scope", "prod"])
                    self.assertIsNone(exc, (repr(exc), out, err))
                    # The unrelated classified cable is still delivered.
                    dot = (b / "99-output-p2p/plant-lldpq.dot").read_text()
                    self.assertIn('"leaf01":"swp11"', dot)
                    self.assertIn('"leaf02":"swp11"', dot)
                    # CSV says nvl, but only the inventory can enable NVL port normalization.
                    self.assertIn('"amber":"P2"', dot)
                    self.assertIn('"birch":"P3"', dot)
                    self.assertNotIn("sw999p1", dot)
                    for host in ("amber", "birch"):
                        self.assertIn(host, out + err)
                    actual = inv.read_text(encoding="utf-8")
                    self.assertIn("# operator note", actual.splitlines())
                    self.assertEqual(active(old), active(actual))
                    comments = [s.strip() for s in actual.splitlines() if s.lstrip().startswith("#")]
                    for needle in ("amber", "birch", "NVL-SW"):
                        self.assertIn(needle, "\n".join(comments))
                    # Accept a suggestion per line or a section heading with names below.
                    nvl_advice = set()
                    in_nvl = False
                    for s in comments:
                        hosts = {h for h in ("amber", "birch") if h in s}
                        if "NVL-SW" in s:
                            nvl_advice.update(hosts)
                            in_nvl = not hosts
                        elif "[" in s and "]" in s:
                            in_nvl = False
                        elif in_nvl:
                            nvl_advice.update(hosts)
                    self.assertEqual({"amber"}, nvl_advice)
                    counts.append(tuple(sum(host in s for s in comments) for host in ("amber", "birch")))
                    self.assertEqual(a_inventory, paths["inventory"].read_bytes())
                    self.assertEqual([], list(paths["output"].iterdir()))
            if len(counts) == 2:
                self.assertEqual(counts[0], counts[1], "a second run must not duplicate the hints")

    def test_r014_workbook_contract_with_active_a_selected_b(self):
        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), self._linked_workbook)
            a = paths["devices"].parent
            b = a.parent / "project-b"
            shutil.copytree(a, b, symlinks=True)
            entry = b / "p2p.xlsx"
            entry.unlink()
            directory = b / "p2p"
            directory.mkdir()
            external = a.parent.parent / "operator-books"
            external.mkdir()
            self._linked_workbook(directory / "fabric.xlsx")
            shutil.copyfile(directory / "fabric.xlsx", external / "fabric.xlsx")
            shutil.copyfile(directory / "fabric.xlsx", a / "other.xlsx")
            entry.symlink_to("./p2p/fabric.xlsx")
            output = b / "99-output-p2p/fabric-lldpq.dot"
            args = ["-y", "--project", str(b), "--deployment-scope", "prod"]
            for parent in (directory, external):
                with self.subTest(accepted=parent.name):
                    if parent == external:
                        (directory / "fabric.xlsx").unlink()
                        directory.rmdir()
                        directory.symlink_to(external, target_is_directory=True)
                    caught, out, err = invoke_main(paths, args)
                    self.assertIsNone(caught, (out, err))
                    self.assertIn('"leaf01":"P1" -- "leaf02":"P1"', output.read_text())
                    self.assertFalse((paths["output"] / output.name).exists())
                    if parent == directory:
                        output.unlink()
            before = {p.name: p.read_bytes() for p in output.parent.iterdir()}
            for target in (str(external / "fabric.xlsx"), "../site/other.xlsx", "p2p/leaf-link.xlsx"):
                with self.subTest(refused=target):
                    if target.endswith("leaf-link.xlsx"):
                        (external / "leaf-link.xlsx").symlink_to("fabric.xlsx")
                    entry.unlink()
                    entry.symlink_to(target)
                    caught, out, err = invoke_main(paths, args)
                    self.assertIsInstance(caught, SystemExit, (out, err))
                    self.assertNotEqual(0, caught.code)
                    self.assertEqual(before, {p.name: p.read_bytes() for p in output.parent.iterdir()})

            # The operator alias itself is part of R-014's workbook snapshot.
            entry.unlink()
            entry.symlink_to("p2p/fabric.xlsx")
            copied = external.with_name("replacement")
            copied.mkdir()
            shutil.copyfile(external / "fabric.xlsx", copied / "fabric.xlsx")
            real_extract = P2P._extract_xlsx_rows

            def replace_after_read(path):
                rows = real_extract(path)
                directory.unlink()
                directory.symlink_to(copied, target_is_directory=True)
                return rows

            caught, out, err = invoke_main(paths, args, extractor=replace_after_read)
            self.assertIsInstance(caught, SystemExit, (out, err))
            self.assertNotEqual(0, caught.code)
            self.assertFalse(output.exists())  # original stale DOT removed, never republished

    def test_no_active_project_refuses_before_old_outputs_are_removed(self):
        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), self._linked_workbook)
            (paths["devices"].parent.parent / "activate-project").unlink()
            old, _, _ = stale_artifacts(paths)
            caught, _, err = invoke_main(paths, ["-y", "--deployment-scope", "prod"])
            self.assertIsInstance(caught, SystemExit)
            self.assertIn("no active project", err)
            self.assertEqual("stale:rack-links-lldpq.dot\n", old.read_text())

    def test_missing_selected_rule_is_not_replaced_with_template_or_active_rule(self):
        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), self._linked_workbook)
            a = paths["devices"].parent
            b = a.parent / "site-b"
            shutil.copytree(a, b, symlinks=True)
            (b / "p2p-rules/01-inventory.log").unlink()
            caught, _, err = invoke_main(paths, ["-y", "--project=" + str(b), "--deployment-scope", "prod"])
            self.assertIsInstance(caught, SystemExit)
            self.assertIn(str(b / "p2p-rules/01-inventory.log"), err)
            self.assertEqual([], list((b / "99-output-p2p").iterdir()))

    def test_profile_writer_rejects_invalid_parent_and_mode_without_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = [root / name for name in ("design.xlsx", "inventory.log", "mapping.log", "design-lldpq.dot")]
            for path in inputs:
                path.write_bytes(b"synthetic input only\n")
            workbook, inventory, mapping, dot = inputs
            destination = root / "design-splitter-profiles.json"
            destination.write_bytes(b"previous authority\n")
            for parent, profile in (("swp9", "1to8"), ("9", "1to16")):
                with self.subTest(parent=parent, profile=profile), self.assertRaisesRegex(
                    ValueError, "invalid splitter profile: EXAMPLE:"
                ):
                    P2P._write_splitter_profiles(dot, {("EXAMPLE", parent): profile}, workbook, inventory, mapping)
                self.assertEqual(b"previous authority\n", destination.read_bytes())

    def test_duplicate_legacy_switch_is_rejected_before_extraction(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = prepare_runtime(Path(directory), make_legacy_column_workbook)
            extractor = mock.Mock(side_effect=AssertionError("must not extract"))
            caught, stdout, stderr = invoke_main(paths, ["-y", "--legacy-columns", "--legacy-columns"], extractor=extractor)
            self.assertIsInstance(caught, SystemExit)
            self.assertNotEqual(0, caught.code)
            self.assertRegex(stdout + stderr, r"(?i)duplicate.*legacy-columns")
            extractor.assert_not_called()

    def test_real_entrypoint_loads_policy_without_mini_and_publishes_profiles(self):
        def workbook_writer(path):
            book = openpyxl.Workbook()
            sheet = book.active
            sheet.title = "TAN-Links"
            _detected_headers(sheet)
            sheet.append(["leaf01", "swp1", "leaf02", "swp1"])
            book.save(path)
            book.close()

        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), workbook_writer)
            policy = Path(name) / "03-air-topology-policy.json"
            policy.write_text('{}\n', encoding="utf-8")
            caught, stdout, stderr = invoke_main(paths, [
                "-y", "--deployment-scope", "prod", "--air-link-policy", str(policy),
            ])
            self.assertTrue(caught is None or isinstance(caught, SystemExit) and caught.code == 0,
                            (repr(caught), stdout, stderr))
            sidecar = paths["output"] / "rack-links-splitter-profiles.json"
            self.assertEqual([], json.loads(sidecar.read_text())["profiles"])
            self.assertIn('"leaf01":"swp1" -- "leaf02":"swp1"',
                          (paths["output"] / "rack-links-lldpq.dot").read_text())

    def test_real_entrypoint_mini_still_requires_project_sampling_policy(self):
        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), make_zero_row_workbook)
            # R-016 §5.1 (O4 左列): --mini resolves the project by DAY0-Prepare/activate-project.
            project = paths["p2p_dir"].parents[4] / "DAY0-Prepare/site"
            project = project.resolve()
            policy = project / "03-air-topology-policy.json"
            policy.write_text('{}\n', encoding="utf-8")
            caught, _stdout, stderr = invoke_main(paths, [
                "-y", "--deployment-scope", "air", "--mini",
                "--air-link-policy", str(policy),
            ])
            self.assertIsInstance(caught, SystemExit, repr(caught))
            self.assertEqual(1, caught.code)
            self.assertIn("mini_sampling is required for --mini", stderr)
            self.assertEqual([], list(paths["output"].iterdir()))

    def test_exact_stale_pair_is_absent_before_workbook_extraction_begins(self):
        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), make_zero_row_workbook)
            exact_dot, exact_intent, unrelated = stale_artifacts(paths)

            def observe_cleanup(_xlsx_path):
                self.assertFalse(exact_dot.exists())
                self.assertFalse(exact_intent.exists())
                self.assertTrue(all(path.is_file() for path in unrelated), unrelated)
                raise SystemExit(17)

            caught, _stdout, _stderr = invoke_main(
                paths, ["-y"], extractor=observe_cleanup,
            )
            self.assertIsInstance(caught, SystemExit)
            self.assertEqual(17, caught.code)

    def test_zero_rows_exit_one_name_all_scanned_sheets_and_remove_only_exact_stale_pair(self):
        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), make_zero_row_workbook)
            exact_dot, exact_intent, unrelated = stale_artifacts(paths)
            caught, stdout, stderr = invoke_main(paths, ["-y"])

            self.assertIsInstance(caught, SystemExit)
            self.assertEqual(1, caught.code)
            diagnostic = stdout + stderr
            self.assertIn("TAN-Links", diagnostic)
            self.assertIn("OOB-Links", diagnostic)
            self.assertIn("0", diagnostic)
            self.assertFalse(exact_dot.exists())
            self.assertFalse(exact_intent.exists())
            self.assertTrue(all(path.is_file() for path in unrelated), unrelated)

    def test_header_auto_detection_failure_is_fatal_before_topology_resolution(self):
        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), make_legacy_column_workbook)
            exact_dot, exact_intent, unrelated = stale_artifacts(paths)
            resolver = mock.Mock(side_effect=LegacyReached("must not resolve"))
            caught, stdout, stderr = invoke_main(
                paths, ["-y"], load_inventory=resolver,
            )

            self.assertIsInstance(caught, SystemExit)
            self.assertEqual(1, caught.code)
            resolver.assert_not_called()
            self.assertIn("TAN-Legacy", stdout + stderr)
            self.assertRegex(stdout + stderr, r"(?i)header|表头")
            self.assertFalse(exact_dot.exists())
            self.assertFalse(exact_intent.exists())
            self.assertTrue(all(path.is_file() for path in unrelated), unrelated)

    def test_explicit_legacy_columns_allows_only_the_legacy_fallback_extraction(self):
        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), make_legacy_column_workbook)
            exact_dot, exact_intent, unrelated = stale_artifacts(paths)
            resolver = mock.Mock(side_effect=LegacyReached("legacy extracted"))
            caught, _stdout, _stderr = invoke_main(
                paths, ["-y", "--legacy-columns"], load_inventory=resolver,
            )

            self.assertIsInstance(caught, LegacyReached)
            resolver.assert_called_once_with(str(paths["inventory"]))
            self.assertFalse(exact_dot.exists())
            self.assertFalse(exact_intent.exists())
            self.assertTrue(all(path.is_file() for path in unrelated), unrelated)

    def test_legacy_columns_must_not_be_repeated(self):
        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), make_legacy_column_workbook)
            caught, stdout, stderr = invoke_main(
                paths, ["-y", "--legacy-columns", "--legacy-columns"],
            )
            self.assertIsInstance(caught, SystemExit)
            self.assertEqual(1, caught.code)
            self.assertRegex(stdout + stderr, r"(?i)duplicate.*legacy-columns")


if __name__ == "__main__":
    unittest.main()
