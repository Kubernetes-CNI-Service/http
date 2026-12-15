"""WP-7 / R-033 §32.4: classification suggestions and the original-link denominator."""

import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import openpyxl

from test_cases.test_load_ib_cvt import converter_layout
from ztp.tools.ib_topology_provenance import read_report_provenance


ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "tools/ibdiagnet-analyze-tool/scripts/validate_ib_topology.py"


class UnclassifiedRawLinkTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.entry, self.project, self.book = converter_layout(self.root)
        shutil.copy2(ROOT / "tools/project_pointer.py", self.root / "tools/project_pointer.py")
        rules = self.project / "p2p-rules"
        self.assertTrue((rules / "cvt-template.xlsx").is_file(),
                        "the public converter layout must provide its active project's template")
        for name in ("01-inventory.log", "02-port-mapping.log", "03-splitter.log"):
            shutil.copy2(self.entry / name, rules / name)
        # Exercise Step 3 after Step 2, with the real public seed that normal
        # project setup would install. Never substitute an empty/fake workbook.
        seed = "DAY0-Prepare/template/p2p-rules/cvt-template.xlsx"
        entry = subprocess.check_output(["git", "-C", str(ROOT), "ls-tree", "HEAD", "--", seed])
        self.assertTrue(entry, "WP-7 Step 2 shipped seed missing: fixture prerequisite, not a Step 3 RED")
        mode, kind, oid = entry.split(b"\t", 1)[0].split()
        self.assertIn(mode, (b"100644", b"100755"))
        self.assertEqual(b"blob", kind)
        (rules / "cvt-template.xlsx").write_bytes(subprocess.check_output(
            ["git", "-C", str(ROOT), "cat-file", "blob", oid.decode("ascii")]))
        self.inventory = rules / "01-inventory.log"
        self.inventory.write_text("# public operator comment\n[IB-SW]\nleaf01\nleaf02\n")
        # This public CSV suggests IB-SW for amber. Birch has no CSV entry.
        (self.project / "02-devices_config.csv").write_text(
            "hostname,type\nleaf01,ib\nleaf02,ib\namber,ib\n"
        )
        workbook = openpyxl.Workbook()
        try:
            sheet = workbook.active
            sheet.title = "CL links"
            for row in (
                ("Name", "Port", "Name", "Port"),
                ("leaf01", "sw1p1", "leaf02", "sw1p1"),       # classified switch-switch control
                ("amber", "P1", "birch", "P1"),              # both unknown: one cable
                ("amber", "P2", "leaf01", "sw1p2"),          # still one despite known peer
                ("birch", "P3", "amber", "P3"),              # separate ports: another cable
            ):
                sheet.append(row)
            workbook.save(self.book)
        finally:
            workbook.close()

    def convert(self):
        result = subprocess.run(
            [sys.executable, "-B", "p2p-to-validation.py", "--project", str(self.project)],
            cwd=self.entry, capture_output=True, text=True, timeout=120, check=False,
        )
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def test_csv_matched_and_p2p_only_names_are_comment_suggestions_not_rules(self):
        # R-033 §32.4(1–5): name both, never silently promote csv.type to an active rule.
        old = self.inventory.read_text().splitlines()
        output = self.convert()
        for name in ("amber", "birch"):
            self.assertIn(name, output)
        first = self.inventory.read_text().splitlines()
        comments = [line.strip() for line in first if line.lstrip().startswith("#")]
        self.assertIn("# public operator comment", comments)
        hints = "\n".join(line for line in comments if line != "# public operator comment")
        self.assertIn("amber", hints)
        self.assertIn("birch", hints)
        self.assertIn("IB-SW", hints)

        def active(lines):
            return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]

        self.assertEqual(active(old), active(first))
        self.convert()
        again = self.inventory.read_text().splitlines()
        self.assertEqual(active(old), active(again))
        for name in ("amber", "birch"):
            self.assertEqual(sum(name in row for row in first), sum(name in row for row in again), name)

    def validated_report_text(self, label):
        output = self.project / "99-output-p2p"
        cvt = output / "fabric-blue-cvt.xlsx"
        # §32.6: this human report is NOT a program input. Its partial rows
        # omit the third affected cable; they must not determine the count.
        (output / "fabric-blue-all-links.csv").write_text(
            "sheet,row,a_host,a_port,z_host,z_port\n"
            "CL links,3,amber,P1,birch,P1\nCL links,4,amber,P2,leaf01,sw1p2\n"
        )
        actual = self.root / "iblinkinfo.log"
        actual.write_text(
            "Switch: 0x1 MF0;leaf01:MQM9700/U1:\n"
            ' 10 1[  ] ==( 4X 200 Gbps Active / LinkUp )==> 20 1[  ] "MF0;leaf02:MQM9700/U1"\n'
        )
        report = output / (label + "-topology-validation.xlsx")
        completed = subprocess.run(
            [sys.executable, "-B", str(VALIDATOR), "--iblinkinfo", str(actual),
             "--p2p", str(cvt), "--output", str(report)],
            cwd=self.root, capture_output=True, text=True, timeout=120, check=False,
        )
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        self.assertEqual(hashlib.sha256(cvt.read_bytes()).hexdigest(),
                         read_report_provenance(report)["expected_topology_sha256"])
        workbook = openpyxl.load_workbook(report, read_only=True, data_only=True)
        try:
            text = "\n".join(" ".join(str(v) for v in row if v is not None)
                             for sheet in workbook for row in sheet.values)
        finally:
            workbook.close()
        return text

    def test_converter_and_validator_report_three_unchecked_original_links(self):
        # R-033 §32.4(6), WP-7: two unknown devices, five unknown endpoints,
        # but three distinct affected physical links; one good link stays out.
        unconfirmed = self.convert()
        self.assertRegex(self.validated_report_text("unconfirmed"),
                         r"未归类\s*3\s*条\s*[,，、:：]?\s*未检查")
        # Same CSV, actual log, raw cables and human report. Only a human
        # rule for amber is new. Rows 3 and 5 still have birch; row 4 is known.
        rule_lines = self.inventory.read_text().splitlines()
        self.assertEqual(1, rule_lines.count("[IB-SW]"))
        rule_lines.insert(rule_lines.index("[IB-SW]") + 1, "amber")
        self.inventory.write_text("\n".join(rule_lines) + "\n")
        confirmed = self.convert()
        self.assertRegex(self.validated_report_text("confirmed"),
                         r"未归类\s*2\s*条\s*[,，、:：]?\s*未检查")
        # The console shown during load must not count only unknown protocols.
        # One classified peer is enough to infer a protocol, not to check a cable.
        for output, count in ((unconfirmed, 3), (confirmed, 2)):
            with self.subTest(unchecked_cables=count):
                self.assertRegex(output, rf"未归类\s*{count}\s*条\s*[,，、:：]?\s*未检查")
