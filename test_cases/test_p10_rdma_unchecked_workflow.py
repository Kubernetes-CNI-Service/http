"""WP-7 step 3 / §35.4: a public analyzer-to-page fixture, not a field deployment."""

import hashlib
import json
from html import unescape
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from openpyxl import Workbook, load_workbook
from test_cases.test_ib_cvt_project_output import CVT_STEP2_HEADERS
from test_cases.test_project_contracts import load_module
from ztp.tools.ib_topology_provenance import read_cvt_provenance, read_report_provenance, write_cvt_provenance


ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "tools/ibdiagnet-analyze-tool/scripts/validate_ib_topology.py"
# One physical link per row. No unclassified device, catalogue CSV, or per-server override.
LINKS = (
    ("leaf01", "amber", "IB1"), ("leaf02", "amber", "IB2"),
    ("leaf03", "amber", "IB3"), ("leaf04", "amber", "IB4"),
    ("leaf05", "amber", "IB5"), ("leaf06", "amber", "IB6"),
    ("leaf07", "amber", "IB7"), ("leaf08", "amber", "IB8"),
    ("leaf09", "birch", "IB2"),
)
RDMA = ("mlx5_1", "mlx5_2", "mlx5_0", "mlx5_3", "mlx5_10", "mlx5_9", "mlx5_11", "mlx5_4")
def unchecked(n):
    return (rf"(?:未检查(?:的?原始链路|链路)?\s*[:：]?\s*{n}(?!\d)|(?<!\d){n}\s*条(?:链路)?\s*[,，]?\s*未检查"
            rf"|[Uu]nchecked(?:\s+[Ll]inks)?\s*[:：]?\s*{n}(?!\d))")


def workbook(path, sheets):
    book = Workbook()
    try:
        book.remove(book.active)
        for name, rows in sheets:
            sheet = book.create_sheet(name)
            for row in rows:
                sheet.append(row)
        book.save(path)
    finally:
        book.close()


def visible(html):
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


class CvtUncheckedDirectTests(unittest.TestCase):
    def test_unknown_endpoints_count_physical_rows_before_the_protocol_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            cvt = Path(tmp) / "fixture.xlsx"
            workbook(cvt, [
                ("Nodes", [("NodeName", "NodeType")] + [(x, "switch") for x in
                           ("leaf01", "leaf02", "amber", "birch", "eth01")]),
                ("Links", [("Protocol", "A-Node", "A-Port", "Z-Node", "Z-Port", "Source-Ref"),
                           ("unknown", "amber", "P1", "birch", "P1", "CL links!3"),
                           ("ib", "amber", "P2", "leaf01", "sw1p2", "CL links!4"),
                           ("ib", "leaf01", "sw1p1", "leaf02", "sw1p1", "CL links!5"),
                           ("eth", "eth01", "P3", "leaf01", "sw1p3", "CL links!6")]),
            ])
            code = (
                "import json, sys; from pathlib import Path; from lib.topology import parse_plan; "
                "known={'leaf01':'IB-SW','leaf02':'IB-SW','eth01':'Eth-SW'}; "
                "p=parse_plan(Path(sys.argv[1]),device_type_for=lambda n:known.get(n,'unknown')); "
                "print(json.dumps([p.unclassified['Source-Ref'].tolist(),p.links['Source-Ref'].tolist(),"
                "len(p.mapping_failed)]))"
            )
            proc = subprocess.run([sys.executable, "-B", "-c", code, str(cvt)],
                                  cwd=ROOT / "tools/ibdiagnet-analyze-tool",
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(0, proc.returncode, proc.stderr)
            self.assertEqual([["CL links!3", "CL links!4"], ["CL links!5"], 0], json.loads(proc.stdout))


class RdmaUncheckedWorkflowTests(unittest.TestCase):
    def test_project_conversion_reports_one_wrong_hca_and_eight_unmapped_server_ports(self):
        from test_cases.test_ib_cvt_project_output import converter_layout, run_converter

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            entry, project, raw = converter_layout(root)
            rules = project / "p2p-rules"
            for name in ("01-inventory.log", "02-port-mapping.log", "03-splitter.log"):
                (entry / name).rename(rules / name)
                (entry / name).symlink_to("../../../../../DAY0-Prepare/activate-project/p2p-rules/" + name)
            (rules / "01-inventory.log").write_text("[IB-SW]\nleaf*\n\n[server]\namber\nbirch\n")
            # Generic servers have no model profile. Only row 2 names its HCA directly;
            # IB2..IB8 and birch's IB2 remain aliases, not inferred mlx5 numbers.
            wires = (("leaf01", "amber", "mlx5_1"),) + LINKS[1:]
            workbook(raw, [("CL links", [("Name", "Port", "Name", "Port")] +
                            [(leaf, "sw1p1", host, port) for leaf, host, port in wires])])
            run_converter(entry)
            out = project / "99-output-p2p"
            cvt = out / "fabric-blue-cvt.xlsx"
            sources = read_cvt_provenance(cvt)["sources"]
            self.assertEqual(str(raw), sources["p2p"]["resolved_path"])
            self.assertEqual(str(rules / "01-inventory.log"), sources["inventory"]["resolved_path"])
            digest = hashlib.sha256(cvt.read_bytes()).hexdigest()
            actual = root / "iblinkinfo.log"
            actual.write_text('Switch: 0x1 MF0;leaf01:MQM9700/U1:\n'
                              ' 10 1[  ] ==( 4X 200 Gbps Active / LinkUp )==> 20 1[  ] "amber mlx5_99"\n')
            report = out / "iblinkinfo-topology-validation.xlsx"
            proc = subprocess.run([sys.executable, "-B", str(VALIDATOR), "--iblinkinfo", str(actual),
                                   "--p2p", str(cvt), "--output", str(report)],
                                  cwd=root, capture_output=True, text=True, timeout=120)
            self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
            self.assertEqual(digest, read_report_provenance(report)["expected_topology_sha256"])
            page = load_module("p10_project_mixed_page", ROOT / "monitor/generate-monitor-html.py")
            tab = page.load_topology_validation(out, "infiniband", "prod")
            html = page.render_topology_panel(tab, "itop", "InfiniBand")
            book = load_workbook(report, read_only=True, data_only=True)
            try:
                totals = {row[0]: row[1] for row in book["Summary"].values}
                self.assertEqual((9, 1, 8, 1, 8, 0, 0), tuple(totals[key] for key in (
                    "P2P Raw Links", "P2P Valid Links", "P2P Mapping Failed",
                    "Miswired", "Unchecked Links", "Down", "Undefined")))
                wrong = [{"CL links!2", "leaf01", "sw1p1", "amber", "mlx5_1", "mlx5_99"}]
                rest = [{f"CL links!{n}", leaf, "sw1p1", host, alias}
                        for n, (leaf, host, alias) in enumerate(LINKS[1:], 3)]
                for category, expected in (("Miswired", wrong), ("Unchecked", rest)):
                    self.assertRegex(visible(html), rf"\b{category} {len(expected)}\b")
                    rows = [set(row) for row in list(book[category + "_Links"].values)[1:]]
                    body = re.findall(rf'<tr\b[^>]*\bclass="[^"]*\btopo-row\b[^"]*"[^>]*\bdata-category="{category.lower()}"[^>]*>(.*?)</tr>', html, re.S)
                    rendered = [{visible(cell) for cell in re.findall(r"<td\b[^>]*>(.*?)</td>", row, re.S)}
                                for row in body]
                    for projection in (rows, rendered):
                        self.assertEqual(len(expected), len(projection))
                        for wire in expected:
                            self.assertEqual(1, sum(wire <= row for row in projection), wire)
            finally:
                book.close()

    def test_nine_raw_cables_reappear_and_only_the_wrong_live_hca_is_miswired(self):
        # This is the validator's input boundary: an explicitly synthetic CVT and its real
        # byte-bound sidecar. This test does not stand in for the separate converter workflow.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            raw = root / "wires.xlsx"
            workbook(raw, [("CL links", [("Name", "Port", "Name", "Port")] +
                      [(leaf, "sw1p1", host, port) for leaf, host, port in LINKS])])
            inventory = root / "01-inventory.log"
            inventory.write_text("[IB-SW]\nleaf*\n[SMC-B300]\namber\nbirch\n")
            sources = {"p2p": raw, "inventory": inventory, "converter": Path(__file__).resolve(),
                       "topology_rules": ROOT / "ztp/tools/topology_rules.py"}
            for role in ("port_map", "splitter"):
                sources[role] = root / (role + ".log")
                sources[role].write_text("# no port rewrite\n")
            actual = root / "iblinkinfo.log"
            # Same live snapshot: leaf01 is connected to amber but to the WRONG HCA.
            actual.write_text('Switch: 0x1 MF0;leaf01:MQM9700/U1:\n'
                              ' 10 1[  ] ==( 4X 200 Gbps Active / LinkUp )==> 20 1[  ] "amber mlx5_99"\n')
            page = load_module("p10_rdma_validation_page", ROOT / "monitor/generate-monitor-html.py")
            for mapped_ports, case in ((0, "no-rdma"), (len(RDMA), "complete"), (1, "only-ib1"),
                                       (0, "extra-live-port")):
                if case == "extra-live-port":
                    # Same switch and host, but sw1p2 is absent from every original row.
                    with actual.open("a", encoding="utf-8") as stream:
                        stream.write(' 10 2[  ] ==( 4X 200 Gbps Active / LinkUp )==> 21 1[  ] "amber mlx5_98"\n')
                out = root / case
                out.mkdir()
                cvt = out / "fabric-cvt.xlsx"
                profile = "SMC_B300_CX8"
                # Exercise report handling of a supplied CVT, including incomplete
                # RDMA data. This is intentionally not an assertion that the
                # release converter accepts the incomplete profile for publication.
                rules = root / (case + "-rules")
                rules.mkdir()
                template = rules / "cvt-template.xlsx"
                profile_rows = [(profile, f"IB{i}", name if i <= mapped_ports else None, None,
                                 f"public-ib{i}", f"0000:{i:02x}:00.0")
                                for i, name in enumerate(RDMA, 1)]
                workbook(template, [(name, [header.split()] +
                                     (profile_rows if name == "Server Profile" else []))
                                    for name, header in CVT_STEP2_HEADERS.items()])
                source_book = load_workbook(template, read_only=True)
                try:
                    profile_sheet = list(source_book["Server Profile"].values)
                finally:
                    source_book.close()
                workbook(cvt, [
                    ("Nodes", [("NodeName", "NodeType", "ServerProfile")] +
                     [(leaf, "switch", "") for leaf, _, _ in LINKS] +
                     [(host, "host", profile) for host in ("amber", "birch")]),
                    ("DC Floor Layout", [("Rack",)]),
                    ("Links", [("Protocol", "A-Node", "A-Port", "Z-Node", "Z-Port", "Source-Ref")] +
                     [("ib", leaf, "sw1p1", host, port, f"CL links!{n}")
                      for n, (leaf, host, port) in enumerate(LINKS, 2)]),
                    ("Server Profile", profile_sheet),
                ])
                write_cvt_provenance(cvt, {**sources, "cvt_template": template})
                bound = read_cvt_provenance(cvt)["sources"]["cvt_template"]
                self.assertEqual((str(template.resolve()), hashlib.sha256(template.read_bytes()).hexdigest()),
                                 (bound["resolved_path"], bound["sha256"]))
                expected_digest = hashlib.sha256(cvt.read_bytes()).hexdigest()
                report = out / "iblinkinfo-topology-validation.xlsx"
                proc = subprocess.run([sys.executable, "-B", str(VALIDATOR), "--iblinkinfo", str(actual),
                                       "--p2p", str(cvt), "--output", str(report)],
                                      cwd=root, capture_output=True, text=True, timeout=120)
                self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
                self.assertEqual(expected_digest, read_report_provenance(report)["expected_topology_sha256"])
                tab = page.load_topology_validation(out, "infiniband", "prod")
                self.assertEqual("Production: " + report.name, tab["source"])
                html = page.render_topology_panel(tab, "itop", "InfiniBand")
                self.assertEqual(expected_digest, hashlib.sha256(cvt.read_bytes()).hexdigest(),
                                 "a wrong live HCA must not rewrite the shared expected profile")
                book = load_workbook(report, read_only=True, data_only=True)
                try:
                    summary = {row[0]: row[1] for row in book["Summary"].values if len(row) >= 2}
                    with self.subTest(case=case):
                        if case == "only-ib1":
                            self.check_mixed_projection(summary, html, book)
                        else:
                            self.check_projection(bool(mapped_ports), summary, tab, html, book)
                            if not mapped_ports:
                                # A missing mapping leaves the raw wire unchecked; it
                                # does not turn its observed peer into an extra cable.
                                extra = case == "extra-live-port"
                                self.assertEqual(2 if extra else 1, summary["Actual Logical Links"])
                                self.assertEqual((9, 9, 0, 0), tuple(summary[k] for k in
                                    ("P2P Raw Links", "Unchecked Links", "Down", "Matching")))
                                self.assertEqual(1 if extra else 0, summary["Undefined"])
                                self.assertEqual(1 if extra else 0, tab["counts"]["Undefined"])
                                self.assertEqual("FAIL" if extra else "INCOMPLETE", tab["result"])
                                self.assertIn("Production (10 rows)" if extra else "Production (9 rows)", visible(html))
                                if extra:
                                    rows = list(book["Undefined_Links"].values)[1:]
                                    self.assertEqual(1, len(rows))
                                    self.assertTrue({"leaf01", "sw1p2", "amber", "mlx5_98"} <= set(rows[0]))
                finally:
                    book.close()

    def check_mixed_projection(self, summary, html, book):
        # Only the first cable uses IB1. All other raw rows still lack a mapping,
        # including birch/IB2 which uses the same shared profile as amber/IB2.
        self.assertEqual((1, 8, 0), (summary["Miswired"], summary["Unchecked Links"], summary["Down"]))
        for label in (r"Miswired\s*\(?1\)?", r"Unchecked\s*\(?8\)?", r"Down\s*\(?0\)?"):
            self.assertRegex(visible(html), rf"\b{label}")

        workbook_rows = {}
        html_rows = {}
        for category in ("Miswired", "Unchecked"):
            workbook_rows[category] = [set(row) for row in list(book[category + "_Links"].values)[1:]]
            body = re.findall(rf'<tr\b[^>]*\bclass="[^"]*\btopo-row\b[^"]*"[^>]*\bdata-category="{category.lower()}"[^>]*>(.*?)</tr>', html, re.S)
            html_rows[category] = [{visible(cell) for cell in re.findall(r"<td\b[^>]*>(.*?)</td>", row, re.S)}
                                   for row in body]

        wrong = {"CL links!2", "leaf01", "sw1p1", "amber", "IB1", "mlx5_1", "mlx5_99"}
        rest = [{f"CL links!{n}", leaf, "sw1p1", host, port}
                for n, (leaf, host, port) in enumerate(LINKS[1:], 3)]
        for projection, rows in (("XLSX", workbook_rows), ("HTML", html_rows)):
            with self.subTest(projection=projection):
                self.assertEqual(1, len(rows["Miswired"]))
                self.assertTrue(wrong <= rows["Miswired"][0], rows["Miswired"])
                self.assertEqual(8, len(rows["Unchecked"]))
                for cable in rest:
                    self.assertEqual(1, sum(cable <= row for row in rows["Unchecked"]), cable)

    def check_projection(self, mapped, summary, tab, html, book):
        totals = " ".join(f"{k} {v}" for k, v in summary.items())
        if mapped:
            self.assertEqual((1, 8), (summary["Miswired"], summary["Down"]))
            self.assertEqual((1, 8), (tab["counts"]["Miswired"], tab["counts"]["Down"]))
            bad = list(book["Miswired_Links"].values)
            self.assertEqual(2, len(bad))
            for term in ("leaf01", "amber", "mlx5_1", "mlx5_99"):
                self.assertIn(term, bad[1])
            self.assertTrue(any(all(k in visible(row).split() for k in ("leaf01", "amber", "mlx5_1", "mlx5_99"))
                                for row in re.findall(r"<tr\b[^>]*>(.*?)</tr>", html, re.S)))
            # §32.4/35.4: identify the affected server and tell the operator where to fix it.
            # Counts and the planned profile digest alone do not communicate a recovery action.
            server_action = r"(?i:(?:verify|check|inspect|fix)).{0,28}(?i:(?:host|server))"
            self.assertRegex(" ".join(str(value) for value in bad[1]), server_action)
            self.assertTrue(any("amber" in visible(row) and re.search(server_action, visible(row))
                                for row in re.findall(r"<tr\b[^>]*>(.*?)</tr>", html, re.S)))
            for projection in (totals, visible(html)):
                self.assertNotRegex(projection, unchecked(r"[1-9]\d*"))
        else:
            self.assertEqual(0, summary["Miswired"])
            self.assertRegex(totals, unchecked("9"))
            self.assertRegex(visible(html), unchecked("9"))
            rows = [set(str(cell) for cell in row if cell is not None)
                    for sheet in book for row in sheet.values]
            rendered = [set(visible(row).split()) for row in re.findall(r"<tr\b[^>]*>(.*?)</tr>", html, re.S)]
            for leaf, host, port in LINKS:
                wire = {leaf, "sw1p1", host, port}
                self.assertTrue(any(wire <= row for row in rows), wire)
                self.assertTrue(any(wire <= row for row in rendered), wire)
