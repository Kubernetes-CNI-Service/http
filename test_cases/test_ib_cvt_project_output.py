"""The CVT lives in the project's 99-output-p2p (owner 2026-10-21: "放项目的 99-output-p2p，和历史用法以及
ETH 一致"), beside Ethernet's <p2p>-lldpq.dot, and the converter runs on its own from its directory.

Only that one place opens: every other DAY0 project path stays refused, so the two REQ7 refusal tests
(test_req7_ib_provenance*.py) keep their meaning (docs/scripts/ztp/config/nvos/template/P2P/p2p-to-validation.md)."""

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

import xlsxwriter

ROOT = Path(__file__).resolve().parents[1]
CONVERTER = ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py"


def load_converter():
    spec = importlib.util.spec_from_file_location("ib_cvt_project_output_converter", CONVERTER)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    return module


def write_p2p(path: Path) -> None:
    book = xlsxwriter.Workbook(str(path))
    sheet = book.add_worksheet("CL links")
    for column, value in enumerate(("Name", "Port", "Name", "Port")):
        sheet.write(0, column, value)
    for column, value in enumerate(("leaf01", "sw1p1", "server01", "mlx5_0")):
        sheet.write(1, column, value)
    book.close()


CVT_STEP2_HEADERS = {
    "Nodes": "FabricId Rack Unit TrayIndex NodeName NodeType NodeOs NodeModel ServerProfile Managed CredentialProfile IP",
    "DC Floor Layout": "FabricId DataHall ScalableUnit Rack RackType RackGroup",
    "Links": "Protocol A-Node A-Port A-Module-PN A-Connector A-MPO-Connector Z-Node Z-Port Z-MPO-Connector Source-Ref",
    "Server Profile": "ServerProfile PhysicalPort RDMAName CustomNICName NICOSName PCIAddress",
}


def write_one_port_cvt_template(directory: Path) -> Path:
    """An operator's public one-port project fixture, not the 8/8/4 release seed."""
    directory.mkdir(exist_ok=True)
    path = directory / "cvt-template.xlsx"
    with xlsxwriter.Workbook(str(path)) as book:
        for name, headers in CVT_STEP2_HEADERS.items():
            sheet = book.add_worksheet(name)
            sheet.write_row(0, 0, headers.split())
            if name == "Server Profile":
                sheet.write_row(1, 0, ("SMC_B300_CX8", "1", "mlx5_1", None, "ibp61s0", "0000:3d:00.0"))
    return path


def link_project_cvt_template(p2p_dir: Path, project: Path) -> None:
    write_one_port_cvt_template(project / "p2p-rules")
    (p2p_dir / "cvt-template.xlsx").symlink_to("../../../../../DAY0-Prepare/activate-project/p2p-rules/cvt-template.xlsx")


def converter_layout(root: Path) -> tuple[Path, Path, Path]:
    """root/ztp as load's ZTP_DIR with the converter and the links setup creates."""
    config = root / "ztp/config"
    p2p_dir = config / "nvos/template/P2P"
    p2p_dir.mkdir(parents=True)
    shutil.copy2(ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py", p2p_dir / "p2p-to-validation.py")
    (root / "ztp/tools").mkdir(parents=True, exist_ok=True)   # R-039: the converter's shared modules
    for name in ("topology_rules.py", "ib_topology_provenance.py"):
        shutil.copy2(ROOT / "ztp/tools" / name, root / "ztp/tools" / name)
    (root / "tools").mkdir(exist_ok=True)   # may share the real worker fixture's tools directory
    shutil.copy2(ROOT / "tools/device_identity.py", root / "tools/device_identity.py")
    shutil.copy2(ROOT / "tools/hostname_ranges.py", root / "tools/hostname_ranges.py")   # WP-12: compress
    project = root / "DAY0-Prepare/fabric-a"
    (project / "99-output-p2p").mkdir(parents=True)
    write_p2p(project / "fabric-blue.xlsx")
    (project / "p2p.xlsx").symlink_to("fabric-blue.xlsx")
    # setup's links name the pointer, which selects the project (R-016 §2)
    (root / "DAY0-Prepare/activate-project").symlink_to("fabric-a")
    (p2p_dir / "p2p.xlsx").symlink_to("../../../../../DAY0-Prepare/activate-project/p2p.xlsx")
    (p2p_dir / "output-p2p").symlink_to("../../../../../DAY0-Prepare/activate-project/99-output-p2p")
    for name, text in (("01-inventory.log", "[IB-SW]\n*leaf*\n\n[server]\n*server*\n"),
                       ("02-port-mapping.log", ""), ("03-splitter.log", "")):
        (p2p_dir / name).write_text(text, encoding="utf-8")
    link_project_cvt_template(p2p_dir, project)
    return p2p_dir, project, project / "fabric-blue.xlsx"


def run_converter(p2p_dir: Path) -> None:
    completed = subprocess.run([sys.executable, "-B", "p2p-to-validation.py"], cwd=p2p_dir,
                               capture_output=True, text=True, timeout=120, check=False,
                               env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert completed.returncode == 0, completed.stdout + completed.stderr


class CvtProjectOutputDirectTest(unittest.TestCase):
    def setUp(self):
        self.converter = load_converter()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.config = self.root / "ztp/config"
        self.config.mkdir(parents=True)
        self.project = self.root / "DAY0-Prepare/demo"
        (self.project / "99-output-p2p").mkdir(parents=True)
        patcher = mock.patch.object(self.converter, "CONFIG_ROOT", self.config)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def test_hall_row_and_rack_isolate_repeated_numbers(self):
        c = self.converter
        conf = ROOT / "DAY0-Prepare/template/p2p-rules"
        rules = c.RuleSet(*(conf / f for f in ("01-inventory.log", "02-port-mapping.log", "03-splitter.log")))
        meta = {
            "ew-leaf001": dict(floor="102", row="02", rack="14", ru="10", su_pod="SU1"),
            "gpu-gb300-001": dict(floor="102.0", row="05", rack="14", ru="11", su_pod="SU5"),
            "gpu-gb300-002": dict(floor="102", row="05", rack="14", ru="12", su_pod="SU5"),
            "gpu-gb300-003": dict(floor="202", row="05", rack="14", ru="11", su_pod="SU5"),
        }
        links = [c.ExtractedLink("CL", i + 1, "ew-leaf001", f"sw{i}p1", "", "", "",
                                 name, "G1", "", "", "") for i, name in enumerate(list(meta)[1:], 1)]
        nodes, layout = c.build_nodes_and_layout(links, rules, "fabric", meta)
        self.assertEqual(3, len(layout))
        self.assertEqual({(row[1], row[2], row[3], row[4]) for row in layout}, {
            ("102F", "SU1", "102F-02-14", "NetworkRack"),
            ("102F", "SU5", "102F-05-14", "GPURack"),
            ("202F", "SU5", "202F-05-14", "GPURack"),
        })
        self.assertEqual({row[4]: (row[1], row[2]) for row in nodes}, {
            "ew-leaf001": ("102F-02-14", "10"), "gpu-gb300-001": ("102F-05-14", "11"),
            "gpu-gb300-002": ("102F-05-14", "12"), "gpu-gb300-003": ("202F-05-14", "11"),
        })
        # A workbook without row/hall context keeps the original rack label.
        single = {"ew-leaf001": dict(rack="R01", ru="10")}
        self.assertEqual(c.build_nodes_and_layout(links[:1], rules, "", single)[1][0][3], "R01")

    def test_a_cvt_may_go_into_the_project_99_output_p2p(self):
        target = self.project / "99-output-p2p/fabric-blue-cvt.xlsx"
        self.converter.publish_cvt_workbook(target, [], [], [], [])
        self.assertTrue(target.is_file())

    def test_every_other_day0_path_stays_refused(self):
        (self.project / "01-global.yaml").write_bytes(b"PRESERVE\n")
        for relative in ("01-global.yaml", "99-output-p2p/report.xlsx", "99-output-p2p/sub/x-cvt.xlsx",
                         "99-output-ztp/x-cvt.xlsx", "x-cvt.xlsx"):
            with self.subTest(relative=relative):
                with self.assertRaises(self.converter.ConversionError):
                    self.converter.publish_cvt_workbook(self.project / relative, [], [], [], [])
        self.assertEqual(b"PRESERVE\n", (self.project / "01-global.yaml").read_bytes())
        self.assertFalse((self.project / "99-output-p2p/report.xlsx").exists())


class CvtPublicationTransactionTest(unittest.TestCase):
    def test_p2p_replaced_after_digest_raises_conversion_error_without_publishing(self):
        from argparse import Namespace
        from openpyxl import load_workbook
        from test_cases.test_load_ib_cvt import converter_layout

        with tempfile.TemporaryDirectory() as folder:
            entry, project, source = converter_layout(Path(folder).resolve())
            output = project / "99-output-p2p"
            converter = load_converter()
            args = Namespace(output=None, fabric_id="", report_only_inventory_hints=True,
                             expect_p2p_sha256=hashlib.sha256(source.read_bytes()).hexdigest())

            def published_files():
                return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in output.iterdir()}

            with mock.patch.dict(os.environ, {"XLSX_TO_CSV_BASE_DIR": str(entry)}):
                converter.convert(args)
                before = published_files()
                self.assertIn("fabric-blue-cvt.xlsx", before)
                self.assertIn("fabric-blue-cvt.xlsx.provenance.json", before)

                replacement = project / "replacement.xlsx"
                book = load_workbook(source)
                try:
                    book["CL links"]["C2"] = "server02"
                    book.save(replacement)
                finally:
                    book.close()
                replacement.replace(source)
                current = hashlib.sha256(source.read_bytes()).hexdigest()
                self.assertNotEqual(args.expect_p2p_sha256, current)
                with self.assertRaisesRegex(converter.ConversionError, "not the workbook this load validated"):
                    converter.convert(args)
                self.assertEqual(before, published_files())

                args.expect_p2p_sha256 = current
                converter.convert(args)
                proof = json.loads((output / "fabric-blue-cvt.xlsx.provenance.json").read_text(encoding="utf-8"))
                self.assertEqual(current, proof["sources"]["p2p"]["sha256"])

    def test_failed_restore_keeps_old_workbook_and_still_restores_backup(self):
        with tempfile.TemporaryDirectory() as folder:
            converter, build, inventory = self.build_fixture(folder)
            converter.publish_cvt_build(build)
            cvt = build.path
            proof, bak = Path(f"{cvt}.provenance.json"), Path(f"{cvt}.bak")
            prior_cvt, prior_proof = cvt.read_bytes(), proof.read_bytes()
            prior_backup = b"earlier operator backup, different from current CVT"
            bak.write_bytes(prior_backup)
            inventory.write_bytes(inventory.read_bytes() + b"\n# changed after build\n")

            replace = os.replace
            def fail_restoring_workbook(src, dst, **kwargs):
                if os.fsdecode(src).endswith(".keep.tmp") and dst == cvt.name:
                    raise OSError("injected restoration failure for workbook")
                return replace(src, dst, **kwargs)
            with mock.patch.object(os, "replace", side_effect=fail_restoring_workbook):
                with self.assertRaises(Exception) as caught:
                    converter.publish_cvt_build(build)
            self.assertEqual(prior_backup, bak.read_bytes(), "failure restoring CVT must not stop .bak recovery")
            self.assertEqual(prior_proof, proof.read_bytes())
            kept = list(cvt.parent.glob("." + cvt.name + ".*.keep.tmp"))
            # Backup and provenance copies have an extra dotted component; identify the
            # actual prior workbook by its bytes, not by a token chosen by the implementation.
            workbook_copies = [p for p in kept if p.read_bytes() == prior_cvt]
            self.assertEqual(1, len(workbook_copies))
            message = str(caught.exception)
            for fragment in ("sources changed", "injected restoration failure", "复原未完成", workbook_copies[0].name):
                self.assertIn(fragment, message)

    def build_fixture(self, folder):
        from argparse import Namespace
        from test_cases.test_load_ib_cvt import converter_layout

        nvos, _, _ = converter_layout(Path(folder).resolve())
        converter = load_converter()
        with mock.patch.object(converter, "runtime_dir", return_value=nvos):
            build = converter.build_cvt(Namespace(output=None, fabric_id="", report_only_inventory_hints=True))
        return converter, build, nvos / "01-inventory.log"

    @contextmanager
    def observe_publication(self, cvt, original):
        real_replace, real_unlink = os.replace, os.unlink
        samples, changes = [], []

        def observe():
            names = tuple((p.name, p.lstat().st_nlink if p.exists() else 0) for p in original)
            workbooks = sorted(p.name for p in cvt.parent.iterdir() if p.name.endswith(".xlsx"))
            samples.append((names, workbooks))

        def observed(operation, *args, **kwargs):
            observe()
            try:
                result = operation(*args, **kwargs)
                changes.append(os.fsdecode(args[-1]))
                return result
            finally:
                observe()

        def unlink(path, **kwargs):
            if os.fsdecode(path) in (cvt.name, cvt.name + ".bak"):
                return observed(real_unlink, path, **kwargs)
            return real_unlink(path, **kwargs)

        with mock.patch.object(os, "replace", side_effect=lambda *a, **kw: observed(real_replace, *a, **kw)), \
                mock.patch.object(os, "unlink", side_effect=unlink):
            yield changes
        self.assertIn(cvt.name, changes, "refresh used no workbook replacement")
        expected = tuple((p.name, 1) for p in original)
        allowed = ([cvt.name],) if cvt in original else ([], [cvt.name])
        self.assertTrue(all(names == expected and books in allowed for names, books in samples),
                        "each original leaf must remain visible and single-linked; no extra XLSX may be exposed")

    def test_source_fault_restores_the_exact_old_cvt_sidecar_and_backup(self):
        from ztp.tools.ib_topology_provenance import ProvenanceError, read_cvt_provenance

        for existing in ("all", "pair", "none"):
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as folder:
                converter, build, inventory = self.build_fixture(folder)
                cvt = build.path
                proof, bak = Path(f"{cvt}.provenance.json"), Path(f"{cvt}.bak")
                if existing != "none":
                    converter.publish_cvt_build(build)
                    self.assertTrue(read_cvt_provenance(cvt))
                    cvt.chmod(0o640)
                if existing == "all":
                    bak.write_bytes(b"earlier synthetic backup, not the current workbook")
                    bak.chmod(0o644)
                def snapshot():
                    return {p.name: (p.read_bytes(), p.stat().st_mode & 0o7777,
                                     p.stat().st_uid, p.stat().st_gid) for p in cvt.parent.iterdir()}
                before = snapshot()
                with inventory.open("a", encoding="utf-8") as st:
                    st.write("# operator changes a rule after build\n")
                if existing != "none":
                    with self.assertRaisesRegex(ProvenanceError, "inventory source bytes changed"):
                        read_cvt_provenance(cvt)
                original = {"all": (cvt, proof, bak), "pair": (cvt, proof), "none": ()}[existing]
                with self.observe_publication(cvt, original) as changes:
                    with self.assertRaisesRegex(ValueError, "sources changed during conversion"):
                        converter.publish_cvt_build(build)
                self.assertGreaterEqual(changes.count(cvt.name), 2, "must observe CVT install and rollback")
                if existing != "none":
                    self.assertGreaterEqual(changes.count(bak.name), 2, "must observe backup install and rollback")
                self.assertTrue(before == snapshot(), "rollback must restore every original name, byte, uid/gid and mode without temp artifacts")
                if existing != "none":
                    with self.assertRaisesRegex(ProvenanceError, "inventory source bytes changed"):
                        read_cvt_provenance(cvt)

    def test_all_existing_cvt_names_stay_readable_across_each_replacement(self):
        with tempfile.TemporaryDirectory() as folder:
            converter, build, _ = self.build_fixture(folder)
            cvt = build.path
            proof, bak = Path(f"{cvt}.provenance.json"), Path(f"{cvt}.bak")
            converter.publish_cvt_build(build)
            bak.write_bytes(b"previous backup")
            with self.observe_publication(cvt, (cvt, proof, bak)):
                converter.publish_cvt_build(build)


class ShippedInventoryRulesTest(unittest.TestCase):
    """Owner 2026-10-22: the shipped 01-inventory.log also names IB switches called ew-spineNNN /
    ew-leafNNN (the B300 fabric of 2026-10, short or FQDN); a project with other names adds its own."""

    def test_ew_spine_and_ew_leaf_are_ib_switches_and_other_names_keep_their_type(self):
        converter = load_converter()
        p2p = ROOT / "DAY0-Prepare/template/p2p-rules"
        rules = converter.RuleSet(p2p / "01-inventory.log", p2p / "02-port-mapping.log", p2p / "03-splitter.log")
        expected = {
            "ew-spine001.site.example.test": "IB-SW", "ew-leaf108": "IB-SW", "EW-LEAF001": "IB-SW",
            "IB-Spine01": "IB-SW", "IBSW-SU1-Leaf01": "IB-SW", "TAN-SU1-Leaf01": "Eth-SW",
            "OOB-SU1-Leaf01": "Eth-SW", "hgx0019": "SMC-B300", "ufm01": "ufm",
            # the B300 GPU servers by their P2P Hostname (owner 2026-10-22: GPUs use that column too)
            "su01-gpu-b300l-019.site.example.test": "SMC-B300", "gpu-gb300-001": "GB300-GPU",
        }
        self.assertEqual({name: rules.device_type(name) for name in expected}, expected)


DEVICES_CONFIG = ("hostname,type,eth0_ip\n"
                  "ew-leaf001.site.example.test,ib,192.0.2.11\n"
                  "ew-spine001.site.example.test,ib,192.0.2.12\n"
                  "ufm01.site.example.test,server_ufm,192.0.2.30\n")
INVENTORY_RULES = "[IB-SW]\n*ew-leaf*\n*ew-spine*\n\n[SMC-B300]\n*gpu*\n*hgx*\n\n[ufm]\n*ufm*\n"
PORT_RULES = "[IB-SW]\n1to2#/1,sw#p1\n1to2#/2,sw#p2\n"
BOUND_CVT_ROLES = {"p2p", "inventory", "port_map", "splitter", "converter", "topology_rules", "cvt_template"}


def write_endpoint_sheets(path: Path, gpu_rows, switch_rows, *, name_first=True) -> None:
    """Two CL/CS sheets laid out like the 2026-10 B300 P2P: each side has two name columns before its
    port column. name_first=True: `name` (a rack label) then `Hostname`; False: `Hostname` then `name`."""
    book = xlsxwriter.Workbook(str(path))
    labels = ("name", "Hostname") if name_first else ("Hostname", "name")
    for sheet_name, port_header, rows in (("IB GPU-CL", "HCA/port", gpu_rows), ("IB CL-CS", "port", switch_rows)):
        sheet = book.add_worksheet(sheet_name)
        header = ("Room", "rack", "U", *labels, port_header, "Transceiver", "Room", "rack", "U", *labels, "port")
        for column, value in enumerate(header):
            sheet.write(0, column, value)
        for number, row in enumerate(rows, 1):
            first_a, second_a, port_a, first_b, second_b, port_b = row
            values = ("HALL", "R1", "1", first_a, second_a, port_a, "X", "HALL", "R2", "2", first_b, second_b, port_b)
            for column, value in enumerate(values):
                sheet.write(number, column, value)
    book.close()


class CvtDeviceNameColumnTest(unittest.TestCase):
    """Owner 2026-10-22: the converter finds which P2P column holds the device names by matching it
    against the hostnames in 02-devices_config.csv, and every device (GPUs too) takes its name from
    that column. Without 02-devices_config.csv the column next to the port is used, as before."""

    def run_converter(self, gpu_rows, switch_rows, *, devices=True, name_first=True):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name).resolve()
        config = root / "ztp/config"
        p2p_dir = config / "nvos/template/P2P"
        p2p_dir.mkdir(parents=True)
        shutil.copy2(CONVERTER, p2p_dir / "p2p-to-validation.py")
        (root / "ztp/tools").mkdir(parents=True, exist_ok=True)   # R-039: the converter's shared modules
        for name in ("topology_rules.py", "ib_topology_provenance.py"):
            shutil.copy2(ROOT / "ztp/tools" / name, root / "ztp/tools" / name)
        (root / "tools").mkdir()   # the converter imports M4 by package name (v3.1.7 H10 WP-6)
        shutil.copy2(ROOT / "tools/device_identity.py", root / "tools/device_identity.py")
        shutil.copy2(ROOT / "tools/hostname_ranges.py", root / "tools/hostname_ranges.py")   # WP-12: compress
        project = root / "DAY0-Prepare/fabric-a"
        output = project / "99-output-p2p"
        output.mkdir(parents=True)
        write_endpoint_sheets(project / "fabric-blue.xlsx", gpu_rows, switch_rows, name_first=name_first)
        (project / "p2p.xlsx").symlink_to("fabric-blue.xlsx")
        (project / "02-devices_config.csv").write_text(DEVICES_CONFIG, encoding="utf-8")
        # the links setup creates in the converter's own directory, through the pointer (R-016 §2)
        (root / "DAY0-Prepare/activate-project").symlink_to("fabric-a")
        (p2p_dir / "p2p.xlsx").symlink_to("../../../../../DAY0-Prepare/activate-project/p2p.xlsx")
        (p2p_dir / "output-p2p").symlink_to("../../../../../DAY0-Prepare/activate-project/99-output-p2p")
        if devices:
            (p2p_dir / "02-devices_config.csv").symlink_to(
                "../../../../../DAY0-Prepare/activate-project/02-devices_config.csv")
        for name, text in (("01-inventory.log", INVENTORY_RULES), ("02-port-mapping.log", PORT_RULES),
                           ("03-splitter.log", "")):
            (p2p_dir / name).write_text(text, encoding="utf-8")
        link_project_cvt_template(p2p_dir, project)
        completed = subprocess.run(
            [sys.executable, "-B", str(p2p_dir / "p2p-to-validation.py")],
            cwd=p2p_dir, text=True, capture_output=True, timeout=120, check=False,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        return completed, output / "fabric-blue-cvt.xlsx"

    @staticmethod
    def links(cvt: Path) -> set:
        import openpyxl
        book = openpyxl.load_workbook(cvt, read_only=True, data_only=True)
        rows = list(book["Links"].iter_rows(min_row=2, values_only=True))
        return {(row[1], row[2], row[6], row[7]) for row in rows if row and row[1]}

    @staticmethod
    def advisory(cvt: Path, name_column: str) -> dict:
        """The advisory fields a run with the fixture's 02-devices_config.csv link writes (never verified)."""
        link = cvt.parents[3] / "ztp/config/nvos/template/P2P/02-devices_config.csv"
        return {"devices_path": str(link),
                "devices_sha256": hashlib.sha256(DEVICES_CONFIG.encode("utf-8")).hexdigest(),
                "name_column": name_column, "verified": False}

    GPU = [("hgx0001", "gpu-001.site.example.test", "1", "IBSW-Leaf01", "ew-leaf001", "1/1")]
    SWITCHES = [("IBSW-Leaf01", "ew-leaf001", "37/1", "IBSW-Spine01", "ew-spine001", "1/1")]

    def test_the_column_holding_devices_config_names_names_every_device(self):
        completed, cvt = self.run_converter(self.GPU, self.SWITCHES)
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        self.assertEqual(self.links(cvt), {
            ("gpu-001.site.example.test", "1", "ew-leaf001", "sw1p1"),
            ("ew-leaf001", "sw37p1", "ew-spine001", "sw1p1")})
        self.assertIn("'Hostname'", completed.stdout)
        provenance = json.loads(Path(f"{cvt}.provenance.json").read_text(encoding="utf-8"))
        # Owner 2026-11-27 (04 Q-115 (c)): 02-devices_config.csv picks the name column but is no longer
        # recorded; the CVT is bound to the six original source roles and the selected CVT template.
        self.assertEqual(BOUND_CVT_ROLES, set(provenance["sources"]), "Q-115: devices is not recorded")
        # http dev 2026-11-27 (Q-115 (c) detail): the list's sha256 and the chosen name column stay beside
        # the verified roles as advisory fields for the closed loop's note; they are never verified.
        self.assertEqual(self.advisory(cvt, "hostname"), provenance.get("advisory"))
        sys.path.insert(0, str(ROOT / "ztp/tools"))
        try:
            from ib_topology_provenance import ProvenanceError, read_cvt_provenance
            self.assertEqual(read_cvt_provenance(cvt)["sources"], provenance["sources"])
            # only a legacy `devices` entry may join the verified roles: any other extra role is refused
            sidecar = Path(f"{cvt}.provenance.json")
            provenance["sources"]["extra"] = provenance["sources"]["p2p"]
            sidecar.write_text(json.dumps(provenance), encoding="utf-8")
            with self.assertRaises(ProvenanceError):
                read_cvt_provenance(cvt)
        finally:
            sys.path.remove(str(ROOT / "ztp/tools"))

    def test_editing_devices_config_later_keeps_the_cvt_valid_and_the_name_warning_stays(self):
        # Owner 2026-11-27 (04 Q-115 (c)): ib.csv is 02-devices_config.csv; editing it must not make the
        # CVT stale. The converter still warns about P2P switch/UFM names missing from the list.
        gpu = self.GPU + [("UFM-01", "ufm-01", "IB0", "IBSW-Leaf01", "ew-leaf001", "FNM")]
        completed, cvt = self.run_converter(gpu, self.SWITCHES)
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        self.assertIn("WARNING: 1 switch/UFM name(s) in the P2P are not in 02-devices_config.csv: ufm-01",
                      completed.stderr)
        devices = cvt.parent.parent / "02-devices_config.csv"
        before = devices.stat()
        devices.write_text(DEVICES_CONFIG + "ew-leaf002.site.example.test,ib,192.0.2.13\n", encoding="utf-8")
        os.utime(devices, ns=(before.st_atime_ns, before.st_mtime_ns))
        sys.path.insert(0, str(ROOT / "ztp/tools"))
        try:
            from ib_topology_provenance import ProvenanceError, read_cvt_provenance
            try:
                record = read_cvt_provenance(cvt)
            except ProvenanceError as exc:
                self.fail(f"Q-115: editing 02-devices_config.csv must not make the CVT stale: {exc}")
            self.assertEqual(BOUND_CVT_ROLES, set(record["sources"]))
        finally:
            sys.path.remove(str(ROOT / "ztp/tools"))

    def test_the_matching_column_wins_even_when_it_is_not_next_to_the_port(self):
        # here `name` holds the switch names and sits before `Hostname`, which holds rack labels
        gpu = [("gpu-001.site.example.test", "R3-U7", "1", "ew-leaf001", "IBSW-Leaf01", "1/1")]
        switches = [("ew-leaf001", "IBSW-Leaf01", "37/1", "ew-spine001", "IBSW-Spine01", "1/1")]
        completed, cvt = self.run_converter(gpu, switches, name_first=True)
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        self.assertEqual(self.links(cvt), {
            ("gpu-001.site.example.test", "1", "ew-leaf001", "sw1p1"),
            ("ew-leaf001", "sw37p1", "ew-spine001", "sw1p1")})
        provenance = json.loads(Path(f"{cvt}.provenance.json").read_text(encoding="utf-8"))
        self.assertEqual(self.advisory(cvt, "name"), provenance.get("advisory"), "the chosen column is recorded")

    def test_without_devices_config_the_column_next_to_the_port_is_used(self):
        gpu = [("gpu-001.site.example.test", "R3-U7", "1", "ew-leaf001", "IBSW-Leaf01", "1/1")]
        switches = [("ew-leaf001", "IBSW-Leaf01", "37/1", "ew-spine001", "IBSW-Spine01", "1/1")]
        completed, cvt = self.run_converter(gpu, switches, devices=False)
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        self.assertEqual({(a, c) for a, _b, c, _d in self.links(cvt)},
                         {("R3-U7", "IBSW-Leaf01"), ("IBSW-Leaf01", "IBSW-Spine01")})
        self.assertIn("02-devices_config.csv", completed.stdout)
        provenance = json.loads(Path(f"{cvt}.provenance.json").read_text(encoding="utf-8"))
        self.assertNotIn("devices", provenance["sources"], "the six source roles as before")
        self.assertNotIn("advisory", provenance, "no device list, nothing to advise about")

    def test_switch_and_ufm_names_missing_from_devices_config_are_reported(self):
        gpu = self.GPU + [("UFM-01", "ufm-01", "IB0", "IBSW-Leaf01", "ew-leaf001", "FNM")]
        completed, _cvt = self.run_converter(gpu, self.SWITCHES)
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        self.assertIn("ufm-01", completed.stderr)
        self.assertNotIn("gpu-001", completed.stderr, "GPUs are not in 02-devices_config.csv")

    def test_no_link_record_publishes_nothing(self):
        completed, cvt = self.run_converter([], [])
        self.assertNotEqual(0, completed.returncode)
        self.assertIn("0", completed.stderr)
        self.assertFalse(cvt.exists())


class CvtProjectOutputWorkflowTest(unittest.TestCase):
    def test_repeated_rack_numbers_survive_converter_and_ib_payload(self):
        import pandas as pd
        from test_cases.test_ib_analysis_domain import IBDIAGNET_ROOT, isolated_tool_imports

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            setup, project, source = converter_layout(root)
            with xlsxwriter.Workbook(str(source)) as book:
                cl = book.add_worksheet("CL links")
                cl.write_row(0, 0, ("Name", "Port", "Name", "Port"))
                cl.write_row(1, 0, ("leaf01", "sw1p1", "server01", "mlx5_0"))
                cl.write_row(2, 0, ("leaf01", "sw10p1", "server02", "mlx5_0"))
                bd = book.add_worksheet("Basicdata")
                bd.write_row(0, 0, ("hostname", "Data Hall", "ROW", "RACK", "U", "SU"))
                bd.write_row(1, 0, ("leaf01", 102, "02", "14", 10, 1))
                bd.write_row(2, 0, ("server01", "102.0", "05", "14", 11, 5))
                bd.write_row(3, 0, ("server02", 202, "05", "14", 11, 5))
            run_converter(setup)
            cvt = project / "99-output-p2p/fabric-blue-cvt.xlsx"
            sheets = pd.read_excel(cvt, sheet_name=None, dtype=str, keep_default_na=False)
            self.assertEqual(3, len(sheets["DC Floor Layout"]))
            self.assertEqual(sheets["Nodes"].set_index("NodeName")["Rack"].to_dict(), {
                "leaf01": "102F-02-14", "server01": "102F-05-14", "server02": "202F-05-14"})
            wire = root / "iblinkinfo.log"
            wire.write_text('Switch: 0x0100000000000100 MF0;leaf01:MQM9700/U1:\n'
                            '  1   sw10p1[  ] ==( 4X 200 Gbps Active/  LinkUp)==>  101   1[  ] "server01 mlx5_0" ( )\n')
            with isolated_tool_imports(IBDIAGNET_ROOT) as load:
                topology = load("lib.topology")
                plan = topology.parse_cvt_plan(sheets, [])
                payload = topology.build_cvt_payload_from_iblinkinfo(
                    plan, wire, collected_epoch=1700000000, location_payload={})
            self.assertEqual(len(payload), 2)
            endpoints = {r[k]["node"]: r[k] for r in payload for k in ("a_endpoint", "z_endpoint")}
            self.assertEqual({k: (v["data_hall"], v["rack"], v["unit"]) for k, v in endpoints.items()},
                             {"leaf01": ("102F", "14", 10), "server01": ("102F", "14", 11),
                              "server02": ("202F", "14", 11)})
            wire_link = next(r for r in payload if r["a_endpoint"]["port"] == "sw10p1")
            sw, host = wire_link["a_endpoint"], wire_link["z_endpoint"]
            self.assertEqual((sw["node"], sw["actual_node"], sw["actual_port"]), ("leaf01", "leaf01", "sw10p1"))
            self.assertEqual((host["node"], host["actual_node"], host["actual_port"]),
                             ("server02", "server01", "mlx5_0"))

    def test_the_converter_run_on_its_own_publishes_the_cvt_into_the_project(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            config = root / "ztp/config"
            p2p_dir = config / "nvos/template/P2P"
            p2p_dir.mkdir(parents=True)
            shutil.copy2(CONVERTER, p2p_dir / "p2p-to-validation.py")
            (root / "ztp/tools").mkdir(parents=True, exist_ok=True)   # R-039: the converter's shared modules
            for name in ("topology_rules.py", "ib_topology_provenance.py"):
                shutil.copy2(ROOT / "ztp/tools" / name, root / "ztp/tools" / name)
            (root / "tools").mkdir()   # the converter imports M4 by package name (v3.1.7 H10 WP-6)
            shutil.copy2(ROOT / "tools/device_identity.py", root / "tools/device_identity.py")
            shutil.copy2(ROOT / "tools/hostname_ranges.py", root / "tools/hostname_ranges.py")   # WP-12: compress
            project = root / "DAY0-Prepare/fabric-a"
            output = project / "99-output-p2p"
            output.mkdir(parents=True)
            write_p2p(project / "fabric-blue.xlsx")
            (project / "p2p.xlsx").symlink_to("fabric-blue.xlsx")
            # the links setup creates in the converter's own directory, through the pointer (R-016 §2)
            (root / "DAY0-Prepare/activate-project").symlink_to("fabric-a")
            (p2p_dir / "p2p.xlsx").symlink_to("../../../../../DAY0-Prepare/activate-project/p2p.xlsx")
            (p2p_dir / "output-p2p").symlink_to("../../../../../DAY0-Prepare/activate-project/99-output-p2p")
            for name, text in (("01-inventory.log", "[IB-SW]\n*leaf*\n\n[server]\n*server*\n"),
                               ("02-port-mapping.log", ""), ("03-splitter.log", "")):
                (p2p_dir / name).write_text(text, encoding="utf-8")
            link_project_cvt_template(p2p_dir, project)
            completed = subprocess.run(
                [sys.executable, "-B", str(p2p_dir / "p2p-to-validation.py")],
                cwd=p2p_dir, text=True, capture_output=True, timeout=120, check=False,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
            self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
            cvt = output / "fabric-blue-cvt.xlsx"
            self.assertTrue(cvt.is_file(), completed.stdout)
            self.assertFalse(cvt.is_symlink())
            provenance = json.loads(Path(f"{cvt}.provenance.json").read_text(encoding="utf-8"))
            self.assertEqual(str(project / "fabric-blue.xlsx"), provenance["sources"]["p2p"]["resolved_path"])
            # a second run replaces it through the same link
            again = subprocess.run(
                [sys.executable, "-B", str(p2p_dir / "p2p-to-validation.py")],
                cwd=p2p_dir, text=True, capture_output=True, timeout=120, check=False,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
            self.assertEqual(0, again.returncode, again.stdout + again.stderr)

            # load binds the run to the P2P bytes it validated (--expect-p2p-sha256)
            published = cvt.read_bytes()
            wrong = subprocess.run(
                [sys.executable, "-B", str(p2p_dir / "p2p-to-validation.py"), "--expect-p2p-sha256", "0" * 64],
                cwd=p2p_dir, text=True, capture_output=True, timeout=120, check=False,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
            self.assertNotEqual(0, wrong.returncode)
            self.assertIn("P2P", wrong.stderr)
            self.assertEqual(published, cvt.read_bytes(), "nothing is published for another P2P")
            right = subprocess.run(
                [sys.executable, "-B", str(p2p_dir / "p2p-to-validation.py"), "--expect-p2p-sha256",
                 hashlib.sha256((project / "fabric-blue.xlsx").read_bytes()).hexdigest()],
                cwd=p2p_dir, text=True, capture_output=True, timeout=120, check=False,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
            self.assertEqual(0, right.returncode, right.stdout + right.stderr)


if __name__ == "__main__":
    unittest.main()
