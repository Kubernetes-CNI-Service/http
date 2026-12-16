#!/usr/bin/env python3
"""Direct fail-closed contracts for the P2P workbook extractor entrypoint."""

from __future__ import annotations

from contextlib import nullcontext, redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import hashlib
import os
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
    def test_eth_triplet_publication_fault_restores_prior_names_and_bytes(self):
        import stat
        from test_cases.native_cpld_physical_io import owned_test_root

        names = ("rack-links-lldpq.dot", "rack-links-description-intent.json",
                 "rack-links-splitter-profiles.json")
        old = (b"previous dot\n", b"previous intent\n", b"previous splitter\n")
        new = (b"next dot\n", b"next intent\n", b"next splitter\n")
        for present in (True, False):
            for fault in (1, 2, 3, "final-directory-sync"):
                with self.subTest(present=present, fault=fault), \
                        tempfile.TemporaryDirectory(dir=owned_test_root()) as folder:
                    directory = Path(folder).resolve()
                    sentinel = directory / "other-lldpq.dot"
                    sentinel.write_bytes(b"unrelated topology")
                    if present:
                        for name, payload in zip(names, old):
                            (directory / name).write_bytes(payload)
                    before = {p.name: p.read_bytes() for p in directory.iterdir()}
                    installed, attempts = [], []
                    injected = OSError("D7 controlled publication failure")
                    real_replace, real_fsync = os.replace, os.fsync

                    def observe():
                        visible = {p.name for p in directory.glob("*-lldpq.dot")}
                        self.assertLessEqual(visible, {names[0], sentinel.name})
                        if present:
                            for name in names:
                                self.assertEqual(1, (directory / name).lstat().st_nlink)

                    def replace(src, dst, *args, **kwargs):
                        observe()
                        publish = os.fsdecode(src).endswith(".new.tmp")
                        dst_name = Path(os.fsdecode(dst)).name
                        if publish:
                            attempts.append(dst_name)
                            if len(attempts) == fault:
                                raise injected
                        value = real_replace(src, dst, *args, **kwargs)
                        if publish:
                            installed.append(dst_name)
                        observe()
                        return value

                    def fsync(fd):
                        if (fault == "final-directory-sync" and installed == list(names)
                                and stat.S_ISDIR(os.fstat(fd).st_mode)):
                            # Fail once. Rollback's own fsync must remain real.
                            if not injected_once:
                                injected_once.append(True)
                                raise injected
                        return real_fsync(fd)

                    injected_once = []
                    with mock.patch.object(os, "replace", replace), mock.patch.object(os, "fsync", fsync):
                        with self.assertRaises(OSError) as caught:
                            P2P.publish_lldpq_products(directory / names[0], new, lambda: None)
                    self.assertIs(injected, caught.exception)
                    count = 3 if fault == "final-directory-sync" else fault
                    self.assertEqual(list(names[:count]), attempts)
                    self.assertEqual(list(names[:3 if fault == "final-directory-sync" else fault - 1]), installed)
                    self.assertEqual(before, {p.name: p.read_bytes() for p in directory.iterdir()})

    def test_eth_triplet_refuses_unsafe_target_before_writing(self):
        from test_cases.native_cpld_physical_io import owned_test_root

        for kind in ("directory", "symlink", "hardlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=owned_test_root()) as tmp:
                root = Path(tmp).resolve()
                dot = root / "rack-links-lldpq.dot"
                intent = root / "rack-links-description-intent.json"
                splitter = root / "rack-links-splitter-profiles.json"
                original = root / "unrelated.json"
                dot.write_bytes(b"old dot")
                splitter.write_bytes(b"old splitter")
                original.write_bytes(b"unrelated bytes")
                if kind == "directory":
                    intent.mkdir()
                    (intent / "child").write_bytes(b"directory sentinel")
                elif kind == "symlink":
                    intent.symlink_to(original.name)
                else:
                    os.link(original, intent)
                    self.assertEqual(2, intent.lstat().st_nlink)
                leaves = {p: p.lstat() for p in root.iterdir()}
                with mock.patch.object(os, "open", wraps=os.open) as opened, \
                        mock.patch.object(os, "replace", wraps=os.replace) as replaced:
                    with self.assertRaises(ValueError) as caught:
                        P2P.publish_lldpq_products(dot, (b"dot", b"intent", b"splitter"), lambda: None)
                self.assertEqual("unsafe P2P output: " + intent.name, str(caught.exception))
                self.assertFalse(any(call.args[1] & (os.O_CREAT | os.O_WRONLY | os.O_RDWR | os.O_TRUNC)
                                     for call in opened.call_args_list))
                replaced.assert_not_called()
                self.assertEqual(set(leaves), set(root.iterdir()))
                for p, previous in leaves.items():
                    self.assertTrue(os.path.samestat(previous, p.lstat()))
                    self.assertEqual(previous.st_nlink, p.lstat().st_nlink)
                self.assertEqual((b"old dot", b"old splitter", b"unrelated bytes"),
                                 (dot.read_bytes(), splitter.read_bytes(), original.read_bytes()))
                if kind == "directory":
                    self.assertEqual(["child"], [p.name for p in intent.iterdir()])
                    self.assertEqual(b"directory sentinel", (intent / "child").read_bytes())
                elif kind == "symlink":
                    self.assertEqual(original.name, os.readlink(intent))

    def test_eth_triplet_refuses_old_leaf_replaced_during_keep_copy(self):
        from test_cases.native_cpld_physical_io import owned_test_root

        with tempfile.TemporaryDirectory(dir=owned_test_root()) as tmp:
            root = Path(tmp).resolve()
            dot = root / "rack-links-lldpq.dot"
            intent = root / "rack-links-description-intent.json"
            splitter = root / "rack-links-splitter-profiles.json"
            dot.write_bytes(b"previous dot")
            intent.write_bytes(b"previous intent")
            splitter.write_bytes(b"previous splitter")
            incoming = root / "operator-edit"
            incoming.write_bytes(b"operator's replacement")
            original_dot, incoming_dot = dot.lstat(), incoming.lstat()
            untouched = {intent: intent.lstat(), splitter: splitter.lstat()}
            real_sync, operator_replace = os.fsync, os.replace
            copied = []

            def sync_and_exchange(fd):
                real_sync(fd)
                # Exchange only while the real keep copy has these bytes on its own open fd.
                for keep in root.glob("." + dot.name + ".*.keep.tmp"):
                    if not copied and os.path.samestat(os.fstat(fd), keep.lstat()):
                        self.assertTrue(os.path.samestat(original_dot, dot.lstat()))
                        copied.append(keep.read_bytes())
                        operator_replace(incoming, dot)

            with mock.patch.object(os, "fsync", sync_and_exchange), \
                    mock.patch.object(os, "replace", wraps=operator_replace) as publisher_replace:
                with self.assertRaises(ValueError) as caught:
                    P2P.publish_lldpq_products(dot, (b"dot", b"intent", b"splitter"), lambda: None)
            self.assertEqual("P2P output changed during backup", str(caught.exception))
            self.assertEqual([b"previous dot"], copied)
            publisher_replace.assert_not_called()
            self.assertEqual({dot, intent, splitter}, set(root.iterdir()))
            self.assertTrue(os.path.samestat(incoming_dot, dot.lstat()))
            self.assertEqual(b"operator's replacement", dot.read_bytes())
            for p, previous in untouched.items():
                self.assertTrue(os.path.samestat(previous, p.lstat()))
            self.assertEqual((b"previous intent", b"previous splitter"),
                             (intent.read_bytes(), splitter.read_bytes()))

    def test_v5r_project_air_policy_matches_load_for_optional_regular_and_rejected_files(self):
        # V5-T01 r3 D23: observe both real discovery entrypoints against a
        # separately specified outcome, not against one another's output.
        with mock.patch.object(sys, "path", sys.path.copy()):
            loader = load_module("v5r_d23_load", ROOT / "DAY0-Prepare/11-load.py")
        readers = (("converter", P2P.project_air_topology_policy, ValueError),
                   ("load", loader.project_air_topology_policy, loader.LoadError))
        with tempfile.TemporaryDirectory() as name:
            for case in ("absent", "regular", "zero", "symlink", "hardlink", "oversize"):
                project = Path(name) / case
                project.mkdir()
                policy = project / "03-air-topology-policy.json"
                if case in ("regular", "zero", "oversize"):
                    policy.write_bytes({"regular": b"{}\n", "zero": b"",
                                        "oversize": b"x" * (1024 * 1024 + 1)}[case])
                elif case in ("symlink", "hardlink"):
                    source = project / "original.json"
                    source.write_bytes(b"{}\n")
                    if case == "symlink":
                        policy.symlink_to(source)
                    else:
                        os.link(source, policy)
                for label, reader, rejected in readers:
                    with self.subTest(case=case, entry=label):
                        if case == "absent":
                            self.assertIsNone(reader(project))
                        elif case == "regular":
                            self.assertEqual(policy, reader(project))
                        else:
                            with self.assertRaises(rejected):
                                reader(project)

    def test_v5r_input_list_uses_the_selected_port_map_project_and_cli_overrides(self):
        from tools.p2p_project_rules import read_project_port_map

        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), self._linked_workbook)
            a = paths["devices"].parent
            b = a.parent / "site-b"
            shutil.copytree(a, b, symlinks=True)
            root = a.parent.parent
            def expected(project):
                rules = project / "p2p-rules"
                return list(map(str, (project / "p2p.xlsx", rules / "01-inventory.log",
                                      rules / "02-port-mapping.log", rules / "air-template-no-oob.json",
                                      rules / "lldpq-template.dot", project / "02-devices_config.csv")))

            with mock.patch.object(P2P, "HTTP_ROOT", root):
                authority = read_project_port_map(root, project=b)
                self.assertEqual(P2P.required_input_paths(), expected(a))
                selected = P2P.required_input_paths(project_map=authority)
                self.assertEqual(selected, expected(b))
                self.assertTrue(all(Path(path).is_file() for path in selected))
                selected.pop()
                self.assertEqual(P2P.required_input_paths(project_map=authority), expected(b))
                alternate = expected(b)
                alternate[3] = str(paths["p2p_dir"] / "custom-air.json")
                alternate.append(str(paths["p2p_dir"] / "custom-policy.json"))
                self.assertEqual(P2P.required_input_paths(project_map=authority,
                                 air_template=alternate[3], air_link_policy=alternate[-1]), alternate)

                # Observe the actual shared list passed to CLI preflight, before any conversion.
                outputs = []
                exported = P2P.required_input_paths
                def observe(**kwargs):
                    outputs.append(exported(**kwargs))
                    return outputs[-1]
                with mock.patch.object(P2P, "required_input_paths", side_effect=observe) as called, \
                        mock.patch.object(P2P, "_missing_required_files", side_effect=LegacyReached) as gate:
                    caught, _, _ = invoke_main(paths, ["--project", str(b), "--air-template",
                                                       "custom-air.json", "--air-link-policy", "custom-policy.json"])
                self.assertIsInstance(caught, LegacyReached)
                self.assertEqual(called.call_count, 1)
                self.assertEqual(outputs, [alternate])
                self.assertIs(gate.call_args.args[0], outputs[0])

    def test_v5r_missing_selected_dot_template_never_falls_back_to_active_project(self):
        with tempfile.TemporaryDirectory() as name:
            paths = prepare_runtime(Path(name), self._linked_workbook)
            a = paths["devices"].parent
            b = a.parent / "site-b"
            shutil.copytree(a, b, symlinks=True)
            missing = b / "p2p-rules/lldpq-template.dot"
            missing.unlink()
            self.assertTrue((a / "p2p-rules/lldpq-template.dot").is_file())
            extract = mock.Mock(side_effect=AssertionError("missing template reached conversion"))
            caught, _, err = invoke_main(paths, ["-y", "--project", str(b), "--deployment-scope", "prod"],
                                         extractor=extract)
            self.assertIsInstance(caught, SystemExit)
            self.assertEqual(caught.code, 1)
            self.assertIn(f"ERROR: File not found: {missing}", err.splitlines())
            extract.assert_not_called()
            self.assertEqual([], list((b / "99-output-p2p").iterdir()))
            self.assertEqual([], list(paths["output"].iterdir()))
            self.assertEqual((a.parent / "activate-project").readlink(), Path(a.name))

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
