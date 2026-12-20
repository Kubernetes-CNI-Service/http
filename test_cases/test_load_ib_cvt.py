"""Load turns the project P2P into the IB expected topology, as it does for Ethernet.

Owner 2026-10-21 ("review load 处理 eth 设备的流程，然后用来做 ib 的处理"; CVT "放项目的 99-output-p2p"):
Ethernet runs cumulus/template/P2P/b-xlsx_to_dot.py and verifies its splitter sidecar and lldpq.dot;
for IB devices load runs nvos/template/P2P/p2p-to-validation.py from its own directory and verifies
the published <p2p>-cvt.xlsx and its provenance against this load's P2P
(docs/scripts/ztp/config/nvos/template/P2P/p2p-to-validation.md)."""

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from test_cases.test_ib_cvt_project_output import (
    CVT_STEP2_HEADERS, converter_layout, run_converter, write_one_port_cvt_template, write_p2p,
)

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("day0_load_ib_cvt", ROOT / "DAY0-Prepare/11-load.py")
LOAD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = LOAD
SPEC.loader.exec_module(LOAD)


class IbCvtVerificationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.p2p_dir, self.project, self.workbook = converter_layout(self.root)
        run_converter(self.p2p_dir)
        self.cvt = self.project / "99-output-p2p/fabric-blue-cvt.xlsx"
        self.identities = {"p2p": hashlib.sha256(self.workbook.read_bytes()).hexdigest()}
        patcher = mock.patch.object(LOAD, "ZTP_DIR", self.root / "ztp")
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_published_cvt_is_bound_to_this_loads_p2p(self):
        record = LOAD.verify_ib_cvt(self.identities)
        self.assertEqual(str(self.cvt), record["cvt"])
        self.assertEqual(hashlib.sha256(self.cvt.read_bytes()).hexdigest(), record["cvt_sha256"])
        sidecar = Path(f"{self.cvt}.provenance.json")
        self.assertEqual(hashlib.sha256(sidecar.read_bytes()).hexdigest(), record["provenance_sha256"])

    def test_another_p2p_than_this_load_selected_is_refused(self):
        with self.assertRaisesRegex(LOAD.LoadError, "P2P"):
            LOAD.verify_ib_cvt({"p2p": "0" * 64})

    def test_a_p2p_changed_after_the_cvt_is_refused(self):
        with open(self.workbook, "ab") as stream:
            stream.write(b"\0")
        with self.assertRaises(LOAD.LoadError):
            LOAD.verify_ib_cvt(None)

    def test_a_missing_cvt_or_sidecar_is_refused(self):
        Path(f"{self.cvt}.provenance.json").unlink()
        with self.assertRaises(LOAD.LoadError):
            LOAD.verify_ib_cvt(self.identities)
        self.cvt.unlink()
        with self.assertRaises(LOAD.LoadError):
            LOAD.verify_ib_cvt(self.identities)

    def test_a_cvt_that_is_not_one_regular_file_is_refused(self):
        os.link(self.cvt, self.root / "second-name.xlsx")
        with self.assertRaisesRegex(LOAD.LoadError, "单链接"):
            LOAD.verify_ib_cvt(self.identities)


# Independently transcribed logical port/RDMA/NIC from the approved §32.3 table.
# PCI values below are canonical text for the domain and bus of each synthetic NIC.
CVT_STEP2_MODELS = (
    ("fixture-smc", "SMC_B300_CX8",
     "1:1:ibp61s0:0000/3d 2:2:ibp95s0:0000/5f 3:0:ibp23s0:0000/17 4:3:ibp112s0:0000/70 "
     "5:10:ibp220s0:0000/dc 6:9:ibp186s0:0000/ba 7:11:ibp237s0:0000/ed 8:4:ibp151s0:0000/97"),
    ("fixture-gpusrv", "GIGABYTE_B300_CX8",
     "C1:1:ibp90s0:0000/5a C2:0:ibp23s0:0000/17 C3:2:ibp115s0:0000/73 C4:3:ibp122s0:0000/7a "
     "C5:11:ibp247s0:0000/f7 C6:10:ibp240s0:0000/f0 C7:4:ibp151s0:0000/97 C8:9:ibp215s0:0000/d7"),
    ("fixture-gb300", "GB300_CX8",
     "G1:0:ibp3s0:0000/03 G2:1:ibP2p3s0:0002/03 G3:2:ibP16p3s0:0010/03 G4:3:ibP18p3s0:0012/03"),
)


class ShippedIbCvtSeedTest(unittest.TestCase):
    def test_tracked_template_contains_only_examples_and_the_three_public_profiles(self):
        """The repository seed, not the active project, a developer draft, or a generated sheet."""
        from io import BytesIO
        from openpyxl import load_workbook
        from ztp.tools.topology_rules import load_inventory_sections, resolve_inventory_device_type

        # Assert the defaults a new project actually receives, not the tailored
        # active-project fixture below. Read the reviewed revision, not a local copy.
        def shipped(name):
            ref = "HEAD:DAY0-Prepare/template/p2p-rules/" + name
            return subprocess.check_output(["git", "show", ref], cwd=ROOT)

        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "01-inventory.log"
            inventory.write_bytes(shipped(inventory.name))
            sections = load_inventory_sections(inventory)
        self.assertEqual("gigabyte-b300",
                         resolve_inventory_device_type("fixture-gpusrv-01", sections).casefold())
        self.assertFalse(any("*gpusrv*" in {p.casefold() for p in s.patterns}
                             for s in sections if s.name.casefold() == "smc-b300"))

        section, mappings = None, {}
        for line in shipped("02-port-mapping.log").decode("utf-8-sig").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].casefold()
                continue
            source, target = [v.strip() for v in line.split(",")]
            mappings.setdefault(section, []).append((source, target))
        for role, prefix, size in (("smc-b300", "", 8), ("gigabyte-b300", "C", 8),
                                   ("gb300-gpu", "G", 4)):
            keys = {s.casefold() for s, _ in mappings.get(role, ())}
            self.assertFalse(keys & {(prefix + str(i)).casefold() for i in range(1, size + 1)}, role)
        self.assertIn(("1to2#/1", "sw#p1"), mappings.get("ib-sw", ()))
        for eth in (("BF-P1", "enP22s22f0np0"), ("BF-P2", "enP22s22f1np1")):
            self.assertIn(eth, mappings.get("gb300-gpu", ()))

        relative = "DAY0-Prepare/template/p2p-rules/cvt-template.xlsx"
        entry = subprocess.check_output(["git", "ls-tree", "-z", "HEAD", "--", relative], cwd=ROOT)
        self.assertTrue(entry, "The repository must ship cvt-template.xlsx in the template rules directory")
        meta, name = entry.removesuffix(b"\0").split(b"\t")
        mode, kind, oid = meta.split()
        self.assertIn(mode, (b"100644", b"100755"), "The shipped seed must be a regular Git file")
        self.assertEqual((b"blob", relative.encode()), (kind, name))
        seed = subprocess.check_output(["git", "cat-file", "blob", oid.decode("ascii")], cwd=ROOT)
        book = load_workbook(BytesIO(seed), read_only=True)
        try:
            self.assertCountEqual(CVT_STEP2_HEADERS, book.sheetnames)
            for name, header in CVT_STEP2_HEADERS.items():
                sheet = book[name]
                columns = tuple(next(sheet.values))
                self.assertCountEqual(header.split(), columns, name)
                if name != "Server Profile":
                    rows = [row for row in sheet.iter_rows(min_row=2, values_only=True)
                            if any(value is not None for value in row)]
                    self.assertTrue(rows, f"{name}: missing example")
                    self.assertTrue(all(any(isinstance(value, str) and "EXAMPLE" in value.upper()
                                            for value in row) for row in rows), f"{name}: unmarked row")
            sheet = book["Server Profile"]
            columns = tuple(next(sheet.values))
            fields = ["ServerProfile", "PhysicalPort", "RDMAName", "NICOSName", "PCIAddress"]
            indexes = [columns.index(field) for field in fields]
            actual = []
            for row in sheet.iter_rows(min_row=2):
                if not any(cell.value is not None for cell in row):
                    continue
                self.assertEqual("s", row[indexes[-1]].data_type, "PCIAddress must be stored as text")
                profile, port, rdma, nic, pci = (row[i].value for i in indexes)
                actual.append((profile, str(port), rdma, nic, pci))
            expected = []
            for _, profile, ports in CVT_STEP2_MODELS:
                for item in ports.split():
                    port, rdma_id, nic, bus = item.split(":")
                    expected.append((profile, port, "mlx5_" + rdma_id, nic, bus.replace("/", ":") + ":00.0"))
            self.assertCountEqual(expected, actual)
        finally:
            book.close()


class SelectedIbProjectTests(unittest.TestCase):
    """WP-7: dispatch for B must never publish or bind the still-active A."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self._prepare_selected_projects(Path(self.tmp.name).resolve())

    def _prepare_selected_projects(self, root):
        self.root = root
        self.entry, self.a, _ = converter_layout(self.root)
        shutil.copy2(ROOT / "tools/project_pointer.py", self.root / "tools/project_pointer.py")
        self.b = self.a.parent / "fabric-b"
        (self.b / "99-output-p2p").mkdir(parents=True)
        (self.b / "p2p-rules").mkdir()
        self.book = self.b / "second-fabric.xlsx"
        write_p2p(self.book)
        with zipfile.ZipFile(self.book, "a") as workbook:
            workbook.comment = b"public selected project B"
        (self.b / "p2p.xlsx").symlink_to(self.book.name)
        (self.b / "02-devices_config.csv").write_text("hostname\nserver01\n", encoding="utf-8")
        for leaf in ("01-inventory.log", "02-port-mapping.log", "03-splitter.log"):
            (self.b / "p2p-rules" / leaf).write_bytes(
                b"# public B only\n" + (self.entry / leaf).read_bytes())
        write_one_port_cvt_template(self.b / "p2p-rules")

    def run_selected(self, *extra):
        return subprocess.run(
            [sys.executable, "-B", "p2p-to-validation.py", "--project", str(self.b),
             "--expect-p2p-sha256", hashlib.sha256(self.book.read_bytes()).hexdigest(), *extra],
            cwd=self.entry, capture_output=True, text=True, timeout=60, check=False)

    def write_public_profile_fixture(self):
        from openpyxl import Workbook
        models = CVT_STEP2_MODELS
        rules = self.b / "p2p-rules"
        # The GB hosts also match a later SMC rule; only their first matching section owns them.
        (rules / "01-inventory.log").write_text(
            "[IB-SW]\nfixture-leaf\n[GB300-GPU]\nfixture-gb300*\n"
            "[SMC-B300]\nfixture-smc\nfixture-gb300*\n[Gigabyte-B300]\n*gpusrv*\n", encoding="utf-8")
        (rules / "02-port-mapping.log").write_text("[IB-SW]\n1to2#/1,sw#p1\n", encoding="utf-8")
        (rules / "03-splitter.log").write_text("fixture-leaf,*,1to2\n", encoding="utf-8")
        headers = CVT_STEP2_HEADERS
        template = Workbook()
        template.remove(template.active)
        for name, columns in headers.items():
            sheet = template.create_sheet(name)
            sheet.append(columns.split())
            if name != "Server Profile":
                sheet.append(["EXAMPLE"] * len(columns.split()))
        expected_profiles, wires, expected_links = [], [], []
        for host, profile, ports in models:
            for item in ports.split():
                port, rdma_id, nic, bus = item.split(":")
                rdma = f"mlx5_{rdma_id}"
                row = (profile, port, rdma, None, nic, bus.replace("/", ":") + ":00.0")
                template["Server Profile"].append(row)
                expected_profiles.append(row)
                slot = len(wires) + 1
                wires.append((host, host, port, "fixture-leaf", "fixture-leaf", f"{slot}/1"))
                expected_links.append((host, rdma, "fixture-leaf", f"sw{slot}p1"))
        template.save(rules / "cvt-template.xlsx")
        template.close()
        return expected_profiles, wires, expected_links

    def test_one_project_cvt_resolves_three_server_models_without_a_port_catalog(self):
        """WP-7 §32.3: same fabric, different server models. No customer workbook or ibdiagnet dump."""
        from openpyxl import load_workbook
        from test_cases.test_ib_cvt_project_output import write_endpoint_sheets

        models, headers = CVT_STEP2_MODELS, CVT_STEP2_HEADERS
        expected_profiles, wires, expected_links = self.write_public_profile_fixture()
        project_template = self.b / "p2p-rules/cvt-template.xlsx"
        expected_digest = hashlib.sha256(project_template.read_bytes()).hexdigest()
        write_endpoint_sheets(self.book, wires, [])
        completed = self.run_selected()
        self.assertEqual(0, completed.returncode, completed.stderr)
        cvt = self.b / "99-output-p2p/second-fabric-cvt.xlsx"
        actual = load_workbook(cvt, read_only=True)
        try:
            self.assertCountEqual(headers, actual.sheetnames)
            for name in ("Nodes", "DC Floor Layout", "Links"):
                self.assertFalse(any(v == "EXAMPLE" for row in actual[name].values for v in row), name)
            link_headers, *link_rows = actual["Links"].values
            switch_ports = [row[link_headers.index(side + "-Port")] for row in link_rows
                            for side in ("A", "Z") if row[link_headers.index(side + "-Node")] == "fixture-leaf"]
            self.assertCountEqual([f"sw{i}p1" for i in range(1, 21)], switch_ports)
            nodes = list(actual["Nodes"].values)
            node_col, profile_col = (nodes[0].index(key) for key in ("NodeName", "ServerProfile"))
            assignments = {row[node_col]: row[profile_col] for row in nodes[1:]}
            self.assertEqual({host: profile for host, profile, _ in models},
                             {host: assignments.get(host) for host, _, _ in models})
            rows = list(actual["Server Profile"].iter_rows(min_row=2))
            self.assertCountEqual(expected_profiles, [tuple(c.value for c in row) for row in rows])
            self.assertTrue(all(row[5].data_type == "s" for row in rows))
        finally:
            actual.close()
        raw, failed, links = self.read_published_links(cvt)
        self.assertEqual((20, 0), (raw, failed))
        self.assertCountEqual(expected_links, map(tuple, links))
        # Only B was selected. Bind the bytes of its template, not a shipped
        # default, the still-active project A, or the generated CVT itself.
        from ztp.tools.ib_topology_provenance import ProvenanceError, read_cvt_provenance
        bound = read_cvt_provenance(cvt)["sources"]["cvt_template"]
        self.assertEqual(str(project_template.resolve()), bound["resolved_path"])
        self.assertEqual(expected_digest, bound["sha256"])
        # A normal edit of one NIC mapping must make the old result stale.
        edited = load_workbook(project_template)
        try:
            edited["Server Profile"]["E2"] = "fixture-edited-nic"
            edited.save(project_template)
        finally:
            edited.close()
        with self.assertRaises(ProvenanceError):
            read_cvt_provenance(cvt)

    def read_published_links(self, cvt):
        # Invoke the shipped reader on the published workbook, with no CSV fallback. Keep its
        # package named 'lib' out of this shared unittest process.
        read = subprocess.run([sys.executable, "-B", "-c",
            "import json,sys; from pathlib import Path; from lib.topology import parse_plan; "
            "p=parse_plan(Path(sys.argv[1])); "
            "print(json.dumps([p.raw_count, len(p.mapping_failed), "
            "p.links[['DstDevice','DstPort','SrcDevice','SrcPort']].values.tolist()]))", str(cvt)],
            cwd=ROOT / "tools/ibdiagnet-analyze-tool", capture_output=True, text=True, timeout=60)
        self.assertEqual(0, read.returncode, read.stderr)
        return json.loads(read.stdout)

    # Fixed peer wires and ranks, not obtained by sorting with production code.
    # IB2 and IB10 occur on both machines but occupy different ranks; shuffle
    # both file order and host order so neither row order nor a global map works.
    GB_WIRES = (
        ("a", "IB10", 1, "mlx5_1"), ("b", "IB4", 2, "mlx5_2"),
        ("a", "IB30", 3, "mlx5_3"), ("b", "IB2", 4, "mlx5_1"),
        ("b", "IB10", 5, "mlx5_3"), ("a", "IB2", 6, "mlx5_0"),
        ("b", "IB1", 7, "mlx5_0"), ("a", "IB20", 8, "mlx5_2"),
    )

    def write_gb_links(self, wires):
        from test_cases.test_ib_cvt_project_output import write_endpoint_sheets
        rows = []
        for suffix, port, switch_port, _ in wires:
            host = "fixture-gb300-" + suffix
            rows.append((host, host, port, "fixture-leaf", "fixture-leaf", f"{switch_port}/1"))
        write_endpoint_sheets(self.book, rows, [])

    def test_fallback_ports_rank_naturally_within_each_server_not_globally(self):
        import re
        self.write_public_profile_fixture()
        self.write_gb_links(self.GB_WIRES)
        completed = self.run_selected()
        self.assertEqual(0, completed.returncode, completed.stderr)
        raw, failed, links = self.read_published_links(self.b / "99-output-p2p/second-fabric-cvt.xlsx")
        self.assertEqual((8, 0), (raw, failed))
        self.assertCountEqual(
            [("fixture-gb300-" + host, rdma, "fixture-leaf", f"sw{peer}p1")
             for host, _, peer, rdma in self.GB_WIRES], map(tuple, links))
        # §32.3 also promises a human-readable mapping. Allow either CLI stream,
        # host headings or repeated host names, and arbitrary punctuation/wording.
        # Collect only tokens in the same host and source-port entry: IB20 is not IB2.
        observed = {}
        for stream in (completed.stdout, completed.stderr):
            host = source = None
            for token in re.findall(r"(?<![A-Za-z0-9_])(?:fixture-gb300-[ab]|IB\d+|G\d+|mlx5_\d+)(?![A-Za-z0-9_])", stream):
                if token.startswith("fixture-"):
                    host, source = token, None
                elif token.startswith("IB"):
                    source = token
                elif host and source:
                    observed.setdefault((host, source), set()).add(token)
        self.assertEqual({"G1", "mlx5_0"}, observed.get(("fixture-gb300-a", "IB2")))
        self.assertEqual({"G2", "mlx5_1"}, observed.get(("fixture-gb300-b", "IB2")))

    def test_unusable_profile_refuses_without_replacing_existing_cvt_or_provenance(self):
        from openpyxl import load_workbook
        from test_cases.test_ib_cvt_project_output import write_endpoint_sheets
        _, previous_wires, _ = self.write_public_profile_fixture()
        cvt = self.b / "99-output-p2p/second-fabric-cvt.xlsx"
        sidecar = Path(str(cvt) + ".provenance.json")
        template = self.b / "p2p-rules/cvt-template.xlsx"
        valid_template = template.read_bytes()

        def published_pair():
            return [(p.stat().st_dev, p.stat().st_ino, hashlib.sha256(p.read_bytes()).hexdigest())
                    for p in (cvt, sidecar)]

        for fault, diagnostic in (
                ("short-one-host", r"(?i)数量|数目|不匹配|不足|count|cardinal|mismatch|number of ports"),
                ("conflicting-logical-port", r"(?i)重复|歧义|冲突|duplicate|ambig|conflict"),
                ("profile-absent", r"(?i)缺|不存在|未找到|未定义|找不到|missing|absent|no (?:matching )?profile|not found|unknown profile")):
            with self.subTest(fault=fault):
                template.write_bytes(valid_template)
                write_endpoint_sheets(self.book, previous_wires, [])
                prior = self.run_selected()
                self.assertEqual(0, prior.returncode, prior.stderr)
                old = published_pair()  # real prior publication, fresh for each independent fault
                wires = self.GB_WIRES
                if fault == "short-one-host":
                    wires = wires[:-1]  # A has three ports; B still has all four.
                else:
                    book = load_workbook(template)
                    try:
                        sheet = book["Server Profile"]
                        if fault == "conflicting-logical-port":
                            # Still four distinct physical keys. G2 now has TWO RDMA targets.
                            sheet.append(["GB300_CX8", "G2", "mlx5_99", None, "ibp99s0", "0000:63:00.0"])
                        else:
                            for i in range(sheet.max_row, 1, -1):
                                if sheet.cell(i, 1).value == "GB300_CX8":
                                    sheet.delete_rows(i)
                        book.save(template)
                    finally:
                        book.close()
                self.write_gb_links(wires)
                rejected = self.run_selected()
                self.assertGreater(rejected.returncode, 0, "invalid input must not publish")
                self.assertNotIn("Traceback", rejected.stderr)
                self.assertRegex(rejected.stderr, diagnostic)
                self.assertEqual(old, published_pair())

    def test_r014_workbook_contract_with_active_a_selected_b(self):
        entry = self.b / "p2p.xlsx"
        entry.unlink()
        external = self.root / "operator-books"
        external.mkdir()
        self.book.rename(external / "fabric.xlsx")
        self.book = external / "fabric.xlsx"
        directory = self.b / "p2p"
        directory.mkdir()
        shutil.copyfile(self.book, directory / "fabric.xlsx")
        entry.symlink_to("./p2p/fabric.xlsx")
        output = self.b / "99-output-p2p/fabric-cvt.xlsx"
        for parent in (directory, external):
            with self.subTest(accepted=parent.name):
                if parent == external:
                    (directory / "fabric.xlsx").unlink()
                    directory.rmdir()
                    directory.symlink_to(external, target_is_directory=True)
                completed = self.run_selected()
                self.assertEqual(0, completed.returncode, completed.stderr)
                record = json.loads(Path(f"{output}.provenance.json").read_text())
                self.assertEqual(str(parent / "fabric.xlsx"), record["sources"]["p2p"]["resolved_path"])
                self.assertEqual([], list((self.a / "99-output-p2p").iterdir()))
                output.unlink()
                Path(f"{output}.provenance.json").unlink()
        shutil.copyfile(self.book, self.a / "other.xlsx")  # same bytes do not permit another project
        for target in (str(self.book), "../fabric-a/other.xlsx", "p2p/leaf-link.xlsx"):
            with self.subTest(refused=target):
                if target.endswith("leaf-link.xlsx"):
                    (external / "leaf-link.xlsx").symlink_to("fabric.xlsx")
                entry.unlink()
                entry.symlink_to(target)
                completed = self.run_selected()
                self.assertNotEqual(0, completed.returncode)
                self.assertEqual([], list(output.parent.iterdir()))

    def test_active_a_selected_b_binds_workbook_rules_and_output_to_b(self):
        completed = self.run_selected()
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual([], list((self.a / "99-output-p2p").iterdir()))
        output = self.b / "99-output-p2p/second-fabric-cvt.xlsx"
        self.assertTrue(output.is_file())
        record = json.loads(Path(f"{output}.provenance.json").read_text(encoding="utf-8"))
        for role, path in (("p2p", self.book), ("inventory", self.b / "p2p-rules/01-inventory.log"),
                           ("port_map", self.b / "p2p-rules/02-port-mapping.log"),
                           ("splitter", self.b / "p2p-rules/03-splitter.log")):
            with self.subTest(role=role):
                self.assertEqual(str(path), record["sources"][role]["resolved_path"])
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                                 record["sources"][role]["sha256"])

    def test_missing_b_rule_never_falls_back_to_template_or_active_a(self):
        (self.b / "p2p-rules/03-splitter.log").unlink()
        completed = self.run_selected()
        self.assertNotEqual(0, completed.returncode)
        self.assertIn("03-splitter.log", completed.stderr)
        for project in (self.a, self.b):
            self.assertEqual([], list((project / "99-output-p2p").iterdir()))

    def test_q116_renewal_uses_selected_b_and_cannot_bypass_its_rule_admission(self):
        # WP-7 selects B even though setup still points to A. Exercise the
        # WP-8 regeneration helper itself, not just a second direct conversion.
        from test_cases.test_project_contracts import load_module
        post = load_module("q116_selected_project_post", ROOT / "infiniband/monitor/post-collect.py")
        prov = load_module("q116_selected_project_prov", self.root / "ztp/tools/ib_topology_provenance.py")
        active = self.root / "DAY0-Prepare/activate-project"
        self.assertEqual(self.a, active.resolve(strict=True))
        from openpyxl import load_workbook
        from test_cases.test_ib_cvt_project_output import write_endpoint_sheets

        rel = Path("p2p-rules/cvt-template.xlsx")
        shipped = subprocess.check_output(["git", "show", f"HEAD:DAY0-Prepare/template/{rel}"], cwd=ROOT)
        # Both fallbacks are valid public templates. Neither has B's project-specific mapping.
        for fallback in (self.a / rel, self.b.parent / "template" / rel):
            fallback.parent.mkdir(parents=True, exist_ok=True)
            fallback.write_bytes(shipped)

        def smc_ports(path):
            wb = load_workbook(path, read_only=True)
            try:
                header, *rows = wb["Server Profile"].values
                ports = {str(row[header.index("PhysicalPort")]): row[header.index("RDMAName")]
                         for row in rows if row[header.index("ServerProfile")] == "SMC_B300_CX8"}
                return ports["1"], ports["2"]
            finally:
                wb.close()

        self.assertEqual(("mlx5_1", "mlx5_2"), smc_ports(fallback))
        _, wires, _ = self.write_public_profile_fixture()
        write_endpoint_sheets(self.book, wires, [])
        selected = self.b / rel
        book = load_workbook(selected)
        try:
            sheet = book["Server Profile"]
            self.assertEqual(("mlx5_1", "mlx5_2"), (sheet["C2"].value, sheet["C3"].value))
            sheet["C2"], sheet["C3"] = "mlx5_2", "mlx5_1"
            book.save(selected)
        finally:
            book.close()
        digest = hashlib.sha256(selected.read_bytes()).hexdigest()
        self.assertNotEqual(digest, hashlib.sha256(shipped).hexdigest())
        initial = self.run_selected()
        self.assertEqual(0, initial.returncode, initial.stderr)
        cvt = self.b / "99-output-p2p/second-fabric-cvt.xlsx"
        sidecar = Path(str(cvt) + ".provenance.json")
        cvt_bytes, original = cvt.read_bytes(), prov.read_cvt_provenance(cvt)
        # Neither a six-role receipt nor six plus advisory devices establishes which
        # template originally rendered these cells. Never mint the omitted identity.
        signed = sidecar.read_bytes()
        for include_devices in (False, True):
            with self.subTest(old_six_with_devices=include_devices):
                stale = json.loads(signed)
                del stale["sources"]["cvt_template"]
                if include_devices:
                    stale["sources"]["devices"] = dict(stale["sources"]["inventory"])
                unsigned_template = json.dumps(stale).encode()
                sidecar.write_bytes(unsigned_template)
                with self.assertRaisesRegex(prov.ProvenanceError, "重新 load"):
                    prov.read_cvt_provenance(cvt)
                with mock.patch.object(post.subprocess, "run", side_effect=AssertionError("old CVT must not renew")):
                    post.renew_cvt_if_same(cvt, prov, self.root)
                self.assertEqual(unsigned_template, sidecar.read_bytes())
                self.assertEqual(cvt_bytes, cvt.read_bytes())
        sidecar.write_bytes(signed)
        # The normalized regeneration must also use B: either fallback would
        # produce different cell values, so the real renewer could not issue the new receipt.
        self.assertEqual(("mlx5_2", "mlx5_1"), smc_ports(cvt))
        rule = self.b / "p2p-rules/01-inventory.log"
        rule.write_bytes(rule.read_bytes() + b"\n# B, no matching rule changed\n")
        post.renew_cvt_if_same(cvt, prov, self.root)
        fresh = prov.read_cvt_provenance(cvt)
        self.assertNotEqual(original["sources"]["inventory"]["sha256"], fresh["sources"]["inventory"]["sha256"])
        self.assertEqual(digest, hashlib.sha256(selected.read_bytes()).hexdigest())
        for stage, receipt in (("original", original), ("renewed", fresh)):
            with self.subTest(stage=stage):
                source = receipt["sources"]["cvt_template"]
                self.assertEqual((str(selected.resolve(strict=True)), digest), (source["resolved_path"], source["sha256"]))
        self.assertEqual(original["advisory"], fresh["advisory"])
        for role in ("p2p", "inventory", "port_map", "splitter", "converter", "topology_rules"):
            with self.subTest(role=role):
                self.assertEqual(original["sources"][role]["resolved_path"],
                                 fresh["sources"][role]["resolved_path"])
        self.assertEqual(str(rule), fresh["sources"]["inventory"]["resolved_path"])
        self.assertEqual(hashlib.sha256(rule.read_bytes()).hexdigest(),
                         fresh["sources"]["inventory"]["sha256"])
        self.assertEqual(cvt_bytes, cvt.read_bytes())

        # Docker's /tmp is tmpfs, separate from the mounted HTTP tree. Keep the
        # converter and comparison real; change only the default temp area's st_dev.
        import stat
        # Even if the old fallback exists, a different device must not redirect output.
        (self.root / "monitor/status").mkdir(parents=True, exist_ok=True)
        rule.write_bytes(rule.read_bytes() + b"# B, default temp on another device\n")
        compared_in = []
        real_stat, compare = os.stat, post.same_cvt_content
        with tempfile.TemporaryDirectory() as tmp:
            other = Path(tmp).resolve()
            device = cvt.parent.stat().st_dev

            def split_device(path, *args, **kwargs):
                info = real_stat(path, *args, **kwargs)
                # Keep lstat/fstat identity checks on the real directory.
                if kwargs.get("follow_symlinks") is False:
                    return info
                if isinstance(path, (str, Path)) and Path(path).is_relative_to(other):
                    fields = list(info)
                    fields[stat.ST_DEV] = device + 1
                    return os.stat_result(fields)
                return info

            def check_workspace(saved, rebuilt):
                work = rebuilt.resolve(strict=True).parent
                self.assertEqual(saved, cvt)
                self.assertEqual(other, work.parent)
                self.assertNotIn(self.b.parent, work.parents)
                self.assertNotEqual(device, work.stat().st_dev)
                self.assertEqual(0o700, stat.S_IMODE(work.stat().st_mode))
                compared_in.append(work)
                return compare(saved, rebuilt)

            with mock.patch.object(tempfile, "tempdir", str(other)), mock.patch.object(
                    Path, "stat", split_device), mock.patch.object(post, "same_cvt_content", check_workspace):
                post.renew_cvt_if_same(cvt, prov, self.root)
            self.assertEqual([], list(other.iterdir()))
        self.assertEqual(1, len(compared_in))
        self.assertFalse(compared_in[0].exists())
        self.assertEqual(cvt_bytes, cvt.read_bytes())
        self.assertEqual(hashlib.sha256(rule.read_bytes()).hexdigest(),
                         prov.read_cvt_provenance(cvt)["sources"]["inventory"]["sha256"])
        renewed_sidecar = sidecar.read_bytes()

        # A comparison is not a new load. Remove B's exact SMC classifier for
        # a host with eight real links; leave its operator-edited 01 as-is.
        with self.subTest(comparison_of_unclassified_endpoint="fixture-smc"):
            initial_rule = rule.read_bytes()
            self.assertEqual(8, sum(row[0] == "fixture-smc" for row in wires))
            self.assertEqual(1, initial_rule.count(b"\nfixture-smc\n"))
            edited = initial_rule.replace(b"\nfixture-smc\n", b"\n", 1)
            rule.write_bytes(edited)
            try:
                compare = post.same_cvt_content
                with mock.patch.object(post, "same_cvt_content", wraps=compare) as compared:
                    with self.assertRaisesRegex(ValueError, "工作表内容不同"):
                        post.renew_cvt_if_same(cvt, prov, self.root)
                # The real converter succeeded and its real temporary workbook
                # reached the cell comparison. A subprocess or digest error is not enough.
                compared.assert_called_once()
                self.assertEqual(cvt, compared.call_args.args[0])
                self.assertNotEqual(cvt, compared.call_args.args[1])
                self.assertEqual(edited, rule.read_bytes())
                self.assertEqual(cvt_bytes, cvt.read_bytes())
                self.assertEqual(renewed_sidecar, sidecar.read_bytes())
            finally:
                rule.write_bytes(initial_rule)  # isolate the existing hard-link refusal below

        # Same project path, still a nonsemantic content change, but B's rule
        # now has a second link: the real explicit-project converter refuses it.
        rule.write_bytes(rule.read_bytes() + b"# B, still no matching rule changed\n")
        os.link(rule, self.root / "alias-of-B-rule.log")
        control_path = self.root / "control.xlsx"
        refusal = self.run_selected("--output", str(control_path))
        self.assertNotEqual(0, refusal.returncode)
        self.assertIn("not a single-link project rule file", refusal.stderr)
        self.assertFalse(control_path.exists())
        try:
            post.renew_cvt_if_same(cvt, prov, self.root)
        except (OSError, ValueError):
            pass  # A refusal can propagate or leave the strict validator in charge.
        self.assertEqual(renewed_sidecar, sidecar.read_bytes())
        with self.assertRaises(prov.ProvenanceError):
            prov.read_cvt_provenance(cvt)
        self.assertEqual(cvt_bytes, cvt.read_bytes())
        self.assertEqual(self.a, active.resolve(strict=True))
        self.assertEqual([], list((self.a / "99-output-p2p").iterdir()))

    def test_explicit_output_cannot_overwrite_another_projects_cvt(self):
        target = self.a / "99-output-p2p/existing-cvt.xlsx"
        receipt = Path(f"{target}.provenance.json")
        target.write_bytes(b"original A workbook")
        receipt.write_bytes(b"original A receipt")
        completed = self.run_selected("--output", str(target))
        self.assertNotEqual(0, completed.returncode)
        self.assertEqual(b"original A workbook", target.read_bytes())
        self.assertEqual(b"original A receipt", receipt.read_bytes())
        self.assertEqual({target, receipt}, set(target.parent.iterdir()))
        self.assertEqual([], list((self.b / "99-output-p2p").iterdir()))

    def test_b_devices_csv_can_be_the_operators_external_link(self):
        name = self.b / "02-devices_config.csv"
        external = self.root / "operator-source.csv"
        name.rename(external)
        name.symlink_to(external)
        completed = self.run_selected()
        self.assertEqual(0, completed.returncode, completed.stderr)
        path = self.b / "99-output-p2p/second-fabric-cvt.xlsx.provenance.json"
        advisory = json.loads(path.read_text(encoding="utf-8"))["advisory"]
        self.assertEqual(str(name), advisory["devices_path"])
        self.assertEqual(hashlib.sha256(external.read_bytes()).hexdigest(),
                         advisory["devices_sha256"])

    def test_load_selected_b_produces_dot_and_ib_cvt_from_one_workbook(self):
        self._produce_selected_b()

    def _produce_selected_b(self, *, for_worker=False):
        import openpyxl
        from test_cases.test_xlsx_zero_row_fail_closed import invoke_main

        # Retain R-014's external-workbook test; the worker contract admits a direct project leaf.
        operator = self.b if for_worker else self.root / "operator-books"
        if not for_worker:
            operator.mkdir()
        self.book = self.book.rename(operator / "dual-b.xlsx")
        book = openpyxl.load_workbook(self.book)
        sheet = book.create_sheet("TAN-Links")
        for row in (("Source", "", "Dest", ""), ("Name", "Port", "Name", "Port"),
                    ("eth-b-one", "P1", "eth-b-two", "P1")):
            sheet.append(row)
        book.save(self.book)
        book.close()
        if not for_worker:
            (self.b / "p2p").symlink_to(operator, target_is_directory=True)
        (self.b / "p2p.xlsx").unlink()
        (self.b / "p2p.xlsx").symlink_to("dual-b.xlsx" if for_worker else "p2p/dual-b.xlsx")
        rules = self.b / "p2p-rules"
        (rules / "01-inventory.log").write_text("[Eth-SW]\neth-b-*\n[IB-SW]\nleaf*\n[server]\nserver*\n")
        (rules / "02-port-mapping.log").write_text("[Eth-SW]\nP1,swp17\n[IB-SW]\nsw1p1,port29\n")
        (rules / "lldpq-template.dot").write_text("/* selected B */\n")
        (rules / "air-template-no-oob.json").write_text('{"content":{"nodes":{},"links":{}}}')
        if for_worker:
            from test_cases.module_loader import load_script
            setup = load_script("stage1_selected_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
            # Exercise native setup's actual producer. B already owns the first two rules.
            template = self.root / "DAY0-Prepare/template"
            source = template / "p2p-rules"
            source.mkdir(parents=True)
            retained = {leaf: (rules / leaf).read_bytes() for leaf in
                        ("01-inventory.log", "02-port-mapping.log")}
            missing = "03-splitter.log"
            (rules / missing).unlink()
            # Both arms get the same independent public input, including on the old tree
            # where the shipped rule directory does not yet exist. No post-change oracle.
            seeds = {"01-inventory.log": b"[Eth-SW]\npublic-unused-*\n",
                     "02-port-mapping.log": b"[Eth-SW]\nP1,swp99\n",
                     "03-splitter.log": b"# PUBLIC setup default\npublic-unused,*,1to2\n"}
            for leaf, value in seeds.items():
                (source / leaf).write_bytes(value)
            with mock.patch.multiple(setup, TEMPLATE_DIR=str(template), HTTP_BASE=str(self.root),
                                     HERE=str(self.b.parent), _DRY_RUN=False, _LINK_ERRORS=0):
                setup._initialize_project_from_template(str(self.b))
                self.assertEqual(0, setup._LINK_ERRORS)
            self.assertTrue((rules / missing).is_file(), "native setup did not supply B's missing splitter rule")
            self.assertEqual(seeds[missing], (rules / missing).read_bytes())
            self.assertEqual(retained, {name: (rules / name).read_bytes() for name in retained})
        (self.b / "02-devices_config.csv").write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac\n")
        ztp = self.root / "ztp"
        eth = ztp / "config/cumulus/template/P2P"
        eth.mkdir(parents=True)
        # Keep both legacy entry directories pointed at A; a missed --project must be observable.
        if for_worker:
            from tools.project_contract import pointer_link_target
            for leaf, member in (("p2p.xlsx", "p2p.xlsx"), ("output-p2p", "99-output-p2p")):
                path = eth / leaf
                path.symlink_to(pointer_link_target(path.relative_to(self.root).as_posix(), member))
        else:
            (eth / "p2p.xlsx").symlink_to(self.a / "p2p.xlsx")
            (eth / "output-p2p").symlink_to(self.a / "99-output-p2p", target_is_directory=True)
        eth_paths = dict(p2p_dir=eth, devices=self.a / "02-devices_config.csv",
                         inventory=self.entry / "01-inventory.log", port_map=self.entry / "02-port-mapping.log",
                         air_template=self.a / "air-template-no-oob.json")
        # Config rendering/publishing is outside this scenario. Only its directory handoffs are fixtures.
        (eth.parent / "99-output/20261201_123456").mkdir(parents=True)
        (self.entry.parent / "99-output-ib_nvl/20261201_123456-ib").mkdir(parents=True)
        real_run = LOAD.run
        seen = []
        def dispatch(command, *, cwd, **kwargs):
            script = command[1]
            if script == "b-xlsx_to_dot.py":
                self.assertEqual(eth, cwd)
                seen.append(command[1:])
                caught, out, err = invoke_main(eth_paths, command[2:])  # real main, synthetic lock/monitor
                self.assertIsNone(caught, (out, err))
            elif script == "p2p-to-validation.py":
                self.assertEqual(self.entry, cwd)
                seen.append(command[1:])
                real_run(command, cwd=cwd, **kwargs)  # real LOAD subprocess and entrypoint
            else:
                self.assertIn(script, ("90-c2-generate_configs.py", "d-hostname2mac.py"))

        def digest(p):
            return hashlib.sha256(p.read_bytes()).hexdigest()

        def project_a_state():
            return [(p.relative_to(self.a), os.readlink(p) if p.is_symlink() else
                     digest(p) if p.is_file() else None) for p in sorted(self.a.rglob("*"))]

        if for_worker:
            # A is not empty: a misdirected converter or worker must not alter this prior group.
            previous = self.a / "99-output-p2p"
            (previous / "fabric-blue-lldpq.dot").write_text('graph { "old-a":"swp1" -- "peer-a":"swp1" }')
            shutil.copyfile(self.a / "fabric-blue.xlsx", previous / "fabric-blue-cvt.xlsx")
            (previous / "fabric-blue-splitter-profiles.json").write_text('{"fixture":"prior-A"}')
        unchanged_a = project_a_state()
        identity = {"p2p": digest(self.book)}
        # Start with an actual CVT and the pre-template form of its receipt.
        # Merely viewing or trying to use it must not upgrade either file.
        seeded = self.run_selected()
        self.assertEqual(0, seeded.returncode, seeded.stderr)
        cvt = self.b / "99-output-p2p/dual-b-cvt.xlsx"
        sidecar = Path(f"{cvt}.provenance.json")
        previous = json.loads(sidecar.read_text())
        del previous["sources"]["cvt_template"]
        sidecar.write_text(json.dumps(previous), encoding="utf-8")
        before_use = (digest(cvt), digest(sidecar))
        actual = self.root / "iblinkinfo.log"
        actual.write_text(
            "Switch: 0x1 MF0;leaf01:MQM9700/U1:\n"
            ' 10 1[  ] ==( 4X 200 Gbps Active / LinkUp )==> 20 1[  ] "server01 mlx5_0"\n',
            encoding="utf-8")
        report = self.root / "validation.xlsx"
        validator = ROOT / "tools/ibdiagnet-analyze-tool/scripts/validate_ib_topology.py"
        def validate():
            return subprocess.run([sys.executable, "-B", str(validator), "--iblinkinfo", str(actual),
                                   "--p2p", str(cvt), "--output", str(report)], cwd=self.root,
                                  capture_output=True, text=True, timeout=60, check=False)
        rejected = validate()
        self.assertEqual(1, rejected.returncode, rejected.stderr)
        self.assertIn("重新 load", rejected.stderr)
        self.assertEqual(before_use, (digest(cvt), digest(sidecar)))
        self.assertFalse(report.exists())
        # The second (IB) producer must receive the selected project's inventory
        # as read by the preceding Ethernet conversion, not a value from argv.
        expected_inventory_sha = digest(rules / "01-inventory.log")
        kinds = frozenset({"eth", "ib"})
        with mock.patch.object(LOAD, "ZTP_DIR", ztp), mock.patch.object(LOAD, "run", dispatch), \
                mock.patch.object(LOAD, "_device_types_after_dhcp", return_value=kinds):
            LOAD.generate_configs(kinds, install_dhcp=False, dhcp_enabled=False, selected_project=self.b,
                                  source_identities=identity, deployment_scope="prod")
        self.assertEqual([["b-xlsx_to_dot.py", "-y", "--deployment-scope", "prod", "--project", str(self.b)],
                          ["p2p-to-validation.py", "--project", str(self.b), "--expect-p2p-sha256", identity["p2p"],
                           "--expect-inventory-sha256", expected_inventory_sha]], seen)
        output = self.b / "99-output-p2p"
        dot = output / "dual-b-lldpq.dot"
        self.assertIn('"eth-b-one":"swp17" -- "eth-b-two":"swp17"', dot.read_text())
        splitter = json.loads((output / "dual-b-splitter-profiles.json").read_text())
        for key, value in (("source_workbook", "dual-b.xlsx"), ("workbook_sha256", identity["p2p"]),
                           ("lldpq_sha256", digest(dot)), ("inventory_sha256", digest(rules / "01-inventory.log")),
                           ("port_mapping_sha256", digest(rules / "02-port-mapping.log"))):
            self.assertEqual(value, splitter[key], key)
        cvt = output / "dual-b-cvt.xlsx"
        book = openpyxl.load_workbook(cvt, read_only=True)
        try:
            self.assertEqual([("leaf01", "port29", "server01", "mlx5_0")],
                [(r[1], r[2], r[6], r[7]) for r in book["Links"].iter_rows(min_row=2, values_only=True)])
        finally:
            book.close()
        record = json.loads(Path(f"{cvt}.provenance.json").read_text())
        self.assertEqual(digest(cvt), record["cvt_sha256"])
        for role, path in (("p2p", self.book), ("inventory", rules / "01-inventory.log"),
                           ("port_map", rules / "02-port-mapping.log"), ("splitter", rules / "03-splitter.log")):
            self.assertEqual((str(path), digest(path)), (record["sources"][role]["resolved_path"],
                                                         record["sources"][role]["sha256"]))
        self.assertEqual("fabric-a", os.readlink(self.a.parent / "activate-project"))
        if not for_worker:
            self.assertEqual([], list((self.a / "99-output-p2p").iterdir()))
        self.assertEqual(unchanged_a, project_a_state())
        chosen_template = rules / "cvt-template.xlsx"
        self.assertEqual((str(chosen_template), digest(chosen_template)),
                         (record["sources"]["cvt_template"]["resolved_path"], record["sources"]["cvt_template"]["sha256"]))
        accepted = validate()
        self.assertEqual(0, accepted.returncode, accepted.stderr)
        self.assertTrue(report.is_file())
        if for_worker:
            # LOAD's explicit B outputs are verified while A is active. Now perform the real
            # B pointer transition before a B cycle (the worker must reject a different active).
            with mock.patch.multiple(setup, HTTP_BASE=str(self.root), _DRY_RUN=False), \
                    mock.patch.object(setup, "_authorize_project_switch", return_value=True):
                self.assertTrue(setup._switch_active_project(str(self.b), server_delegated=True))
            self.assertEqual("fabric-b", os.readlink(self.a.parent / "activate-project"))
            return self.b, self.book, dot, cvt, unchanged_a, project_a_state

    def test_load_passes_same_selected_project_to_dot_and_ib_conversion(self):
        with mock.patch.object(LOAD, "ZTP_DIR", self.root / "ztp"), \
                mock.patch.object(LOAD, "_device_types_after_dhcp", return_value=frozenset({"eth", "ib"})), \
                mock.patch.object(LOAD, "run") as runner:
            LOAD.generate_configs(frozenset({"eth", "ib"}), install_dhcp=False,
                                  dry_run=True, selected_project=self.b,
                                  source_identities={"p2p": "a" * 64}, deployment_scope="prod")
        argv = [item.args[0] for item in runner.call_args_list]
        for entry in ("b-xlsx_to_dot.py", "p2p-to-validation.py"):
            (command,) = [row for row in argv if row[1:2] == [entry]]
            self.assertEqual(1, command.count("--project"))
            self.assertEqual(str(self.b), command[command.index("--project") + 1])
        self.assertEqual("fabric-a", os.readlink(self.a.parent / "activate-project"))


class IbCvtGenerationOrderTest(unittest.TestCase):
    def commands(self, device_types, deployment_scope="prod"):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(LOAD, "ZTP_DIR", Path(directory)), \
                mock.patch.object(LOAD, "_device_types_after_dhcp", return_value=frozenset(device_types)), \
                mock.patch.object(LOAD, "run") as runner:
            LOAD.generate_configs(frozenset(device_types), install_dhcp=False, dry_run=True,
                                  eth_version="5.18.1", deployment_scope=deployment_scope,
                                  switch_scope="all")
            return [(call.args[0], call.kwargs.get("cwd")) for call in runner.call_args_list]

    def test_ib_devices_get_the_cvt_before_their_configs(self):
        calls = self.commands({"ib"})
        argv = [command for command, _cwd in calls]
        converter = argv.index([sys.executable, "p2p-to-validation.py"])   # no P2P identity: no binding
        generator = next(index for index, command in enumerate(argv) if "--branch" in command)
        self.assertLess(converter, generator, "like b-xlsx_to_dot.py before the Ethernet generator")
        self.assertEqual("config/nvos/template/P2P", "/".join(Path(calls[converter][1]).parts[-4:]))

    def test_no_cvt_without_ib_devices_or_in_air(self):
        for device_types, scope in (({"eth"}, "prod"), ({"nvl"}, "prod"), ({"ib"}, "air")):
            with self.subTest(device_types=device_types, scope=scope):
                argv = [command for command, _cwd in self.commands(device_types, scope)]
                self.assertNotIn([sys.executable, "p2p-to-validation.py"], argv)

    def test_a_real_load_binds_the_converter_to_the_p2p_it_validated(self):
        # The converter itself refuses another P2P (test_ib_cvt_project_output), as Ethernet's
        # b-xlsx_to_dot.py does its own work; the parent release check is verify_ib_cvt.
        commands = []

        def fake_run(command, **_kwargs):
            commands.append(list(command))
            if "--branch" in command:
                raise RuntimeError("stop after the ordering is known")

        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(LOAD, "ZTP_DIR", Path(directory)), \
                mock.patch.object(LOAD, "_device_types_after_dhcp", return_value=frozenset({"ib"})), \
                mock.patch.object(LOAD, "run", side_effect=fake_run):
            with self.assertRaises(RuntimeError):
                LOAD.generate_configs(frozenset({"ib"}), install_dhcp=False, dry_run=False,
                                      deployment_scope="prod", switch_scope="ib",
                                      source_identities={"p2p": "a" * 64})
        self.assertEqual([sys.executable, "p2p-to-validation.py", "--expect-p2p-sha256", "a" * 64],
                         commands[-2])
        self.assertIn("--branch", commands[-1])


if __name__ == "__main__":
    unittest.main()
