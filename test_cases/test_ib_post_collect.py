"""IB closed loop, modelled on Ethernet's post-collect.py (owner 2026-10-21: "参考 eth 来做 ib").

The exact ibdiagnet archive that cron.sh fetched from the UFM in this run is analysed against the
project's CVT and published to 99-output-p2p, where the IB Link Validation tab reads it
(infiniband/monitor/UFM-MONITOR.md section 13)."""

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import xlsxwriter

from test_cases.test_ib_analysis_domain import write_ibdiagnet_fixture
from test_cases.test_ib_cvt_project_output import write_one_port_cvt_template
from test_cases.test_project_contracts import load_module

ROOT = Path(__file__).resolve().parents[1]
POST_COLLECT = ROOT / "infiniband/monitor/post-collect.py"
RUN_ID = "20261021-0300-prod-0123456789abcdef"
# I-065 fixed expectations (Q-056, http dev material section 6 C1 :296-297): the collector's reason for a
# timed-out run with usable output, and the page's suffix after the original collection text.
PARTIAL_NOTICE = "ibdiagnet timed out after 900s; partial output"
PAGE_SUFFIX = "（超时，部分结果）"

# Records its argv and writes the --output workbook with the provenance beside it, like the real
# analyzer on success (ztp/tools/ib_topology_provenance.py::write_report_provenance).
FAKE_ANALYZER = r"""import hashlib, json, os, sys
args = sys.argv[1:]
def identity(path):
    real = os.path.realpath(path)
    return {"path": os.path.abspath(path), "resolved_path": real, "kind": "file",
            "sha256": hashlib.sha256(open(real, "rb").read()).hexdigest()}
option = "--iblinkinfo" if "--iblinkinfo" in args else "--ibdiagnet"
actual = args[args.index(option) + 1]
with open(os.environ["FAKE_ANALYZER_LOG"], "a") as log:
    text = open(actual).read() if option == "--iblinkinfo" else ""
    log.write(json.dumps({"argv": args, "iblinkinfo_text": text}) + "\n")
if os.environ.get("FAKE_ANALYZER_RC"):
    sys.exit("ERROR: fixture analyzer failure")
if not os.environ.get("FAKE_ANALYZER_NO_REPORT"):
    output = args[args.index("--output") + 1]
    open(output, "wb").write(b"PK fixture workbook")
    if not os.environ.get("FAKE_ANALYZER_NO_PROVENANCE"):
        record = {"schema": "ib-report-provenance-v1", "report": identity(output),
                  "cvt": identity(args[args.index("--p2p") + 1]), "actual": identity(actual)}
        if os.environ.get("FAKE_ANALYZER_OTHER_INPUT"):   # a report written for another run's input
            record["actual"]["sha256"] = "0" * 64
        open(output + ".provenance.json", "w").write(json.dumps(record))
"""


def load_post_collect():
    spec = importlib.util.spec_from_file_location("ib_post_collect_under_test", POST_COLLECT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ibdiagnet_archive(directory: Path, name: str) -> Path:
    """The UFM's archive as ufm-ibdiagnet.sh builds it: members under ibdiagnet2/."""
    snapshot = directory / "snapshot" / "ibdiagnet2"
    snapshot.mkdir(parents=True)
    write_ibdiagnet_fixture(snapshot)
    archive = directory / name
    with tarfile.open(archive, "w:gz") as bundle:
        bundle.add(snapshot, arcname="ibdiagnet2")
    return archive


class IbPostCollectDirectTest(unittest.TestCase):
    def test_q116_compares_sheet_values_and_yellow_not_archive_bytes(self):
        import zipfile
        from test_cases.test_ib_cvt_project_output import load_converter
        module = load_module("q116_public_compare", POST_COLLECT)
        writer = load_converter()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            original = root / "base.xlsx"
            writer.write_cvt_workbook(original, [], [], [], [])
            with zipfile.ZipFile(original) as src:
                parts = {name: src.read(name) for name in src.namelist()}
            def modified(name, key, old, new):
                out = root / name
                self.assertIn(old, parts[key])
                with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
                    for path, raw in parts.items():
                        z.writestr(zipfile.ZipInfo(path, (2002, 1, 2, 3, 4, 6)), raw.replace(old, new, 1) if path == key else raw)
                return out
            sheet = "xl/worksheets/sheet1.xml"
            packed = modified("packed.xlsx", sheet, b"<sheetData>", b"<sheetData>")
            self.assertNotEqual(original.read_bytes(), packed.read_bytes())
            self.assertTrue(module.same_cvt_content(original, packed))
            # Q116: the reader must also work before the analyzer environment is loaded.
            probe = subprocess.run(
                [sys.executable, "-ISB", "-c",
                 "import runpy, sys; from pathlib import Path; "
                 "same = runpy.run_path(sys.argv[1])['same_cvt_content']; "
                 "sys.exit(0 if same(Path(sys.argv[2]), Path(sys.argv[3])) else 1)",
                 str(POST_COLLECT), str(original), str(packed)],
                capture_output=True, text=True, cwd=root)
            self.assertEqual(probe.returncode, 0, probe.stderr)
            for label, key, old, new, equivalent in (
                    ("position", sheet, b'r="L1"', b'r="M1"', False),
                    ("fill-by-color", "xl/styles.xml", b'FF1F4E78', b'FFFFF2CC', False),
                    ("other-color", "xl/styles.xml", b'FF1F4E78', b'FF227733', True),
                    ("space", sheet, b"<t>", b"<t> ", False),
                    ("yellow", sheet, b' s="1"', b' s="3"', False),
                    ("other-style", sheet, b' s="1"', b' s="2"', True),
                    ("blank-yellow", sheet, b"</row>", b'<c r="Z1" s="3" t="inlineStr"><is><t></t></is></c></row>', False),
                    ("sheet-name", "xl/workbook.xml", b'name="Nodes"', b'name="Nodes X"', False)):
                with self.subTest(label=label):
                    self.assertEqual(module.same_cvt_content(original, modified(label + ".xlsx", key, old, new)), equivalent)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.module = load_post_collect()
        self.project = self.root / "project"
        self.output = self.project / "99-output-p2p"
        self.output.mkdir(parents=True)
        (self.project / "fabric-blue.xlsx").write_bytes(b"p2p")
        (self.project / "p2p.xlsx").symlink_to("fabric-blue.xlsx")
        self.cvt = self.output / "fabric-blue-cvt.xlsx"
        self.cvt.write_bytes(b"cvt")
        self.data = self.root / "ufm-ibdiagnet"
        self.data.mkdir()
        analyzer = self.root / "analyze.py"
        analyzer.write_text(FAKE_ANALYZER, encoding="utf-8")
        self.calls = self.root / "analyzer.jsonl"
        for name, value in (("ANALYZER", analyzer), ("OUTPUT_DIR", self.root / "tool-link"),
                            ("ARCHIVE_DIR", self.data)):
            patcher = mock.patch.object(self.module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        (self.root / "tool-link").symlink_to(self.output)   # the setup-managed 99-output-p2p link
        self.env = mock.patch.dict(os.environ, {"FAKE_ANALYZER_LOG": str(self.calls)})
        self.env.start()
        self.addCleanup(self.env.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def archive(self, name=f"{RUN_ID}_ufm01_ibdiagnet2.tgz", done="rc=0\nreason=\nhostname=ufm01.example.test\n"):
        """What cron.sh keeps: the fetched file and the UFM's .done record beside it."""
        path = self.data / name
        if name.endswith(".log"):
            path.write_text("Switch: 0x0200000000000001 MF0;leaf01:Q3400/U1:\n", encoding="utf-8")
        else:
            path.write_bytes(b"\x1f\x8b fixture ibdiagnet archive")
        if done is not None and "_" in name:
            path.with_name(name.rsplit(".", 1)[0] + ".done").write_text(done, encoding="utf-8")
        return path

    def call(self):
        return [json.loads(line) for line in self.calls.read_text().splitlines()][-1]

    def receipt(self, stem, kind):
        return json.loads((self.output / f"{stem}-{kind}-topology-validation.receipt.json").read_text())

    def test_the_exact_ibdiagnet_archive_is_analysed_against_the_project_cvt(self):
        archive = self.archive()
        self.assertEqual(0, self.module.main(["--archive", str(archive)]))
        argv = self.call()["argv"]
        report = self.output / f"{RUN_ID}_ufm01-ibdiagnet-topology-validation.xlsx"
        self.assertEqual(["--ibdiagnet", str(archive), "--p2p", str(self.cvt.resolve()),
                          "--output", str(report.resolve())], argv)
        self.assertTrue(report.is_file())
        # Owner 2026-10-22: a receipt says which run, which UFM, and whether iblinkinfo stood in.
        receipt = self.receipt(f"{RUN_ID}_ufm01", "ibdiagnet")
        self.assertEqual((receipt["schema"], receipt["run_id"], receipt["node"], receipt["kind"], receipt["degraded"]),
                         ("ufm-ib-report-receipt-v1", RUN_ID, "ufm01", "ibdiagnet", False))
        self.assertEqual(receipt["collector"], {"rc": "0", "reason": "", "hostname": "ufm01.example.test"})
        for key, path in (("input", archive), ("cvt", self.cvt), ("report", report),
                          ("provenance", report.with_name(report.name + ".provenance.json"))):
            self.assertEqual(receipt[key], {"name": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()},
                             key)

    def test_a_timed_out_collectors_notice_is_carried_into_the_receipt(self):
        # I-065 8.2 item 3: the receipt keeps the collector's rc and reason and names the exact .done bytes.
        done = (f"result=ok\nkind=ibdiagnet\nrun_id={RUN_ID}\nrc=124\nhostname=ufm01.example.test\n"
                f"reason={PARTIAL_NOTICE}\n")
        archive = self.archive(done=done)
        self.assertEqual(0, self.module.main(["--archive", str(archive)]))
        receipt = self.receipt(f"{RUN_ID}_ufm01", "ibdiagnet")
        self.assertEqual(receipt["collector"], {"rc": "124", "reason": PARTIAL_NOTICE,
                                                "hostname": "ufm01.example.test"})
        done_path = archive.with_name(archive.name.rsplit(".", 1)[0] + ".done")
        self.assertEqual(receipt["done"], {"name": done_path.name,
                                           "sha256": hashlib.sha256(done_path.read_bytes()).hexdigest()})

    def test_an_iblinkinfo_log_is_analysed_as_it_is_and_marked_degraded(self):
        log = self.archive(f"{RUN_ID}_ufm02_iblinkinfo.log")
        self.assertEqual(0, self.module.main(["--archive", str(log)]))
        call = self.call()
        self.assertEqual(["--iblinkinfo", str(log)], call["argv"][:2], "stdout-only log, no unpacking")
        self.assertIn("leaf01", call["iblinkinfo_text"])
        self.assertTrue((self.output / f"{RUN_ID}_ufm02-iblinkinfo-topology-validation.xlsx").is_file())
        receipt = self.receipt(f"{RUN_ID}_ufm02", "iblinkinfo")
        self.assertEqual((receipt["kind"], receipt["node"], receipt["degraded"]), ("iblinkinfo", "ufm02", True))

    def test_the_cvt_of_the_current_p2p_wins_and_ambiguity_fails_closed(self):
        (self.output / "other-cvt.xlsx").write_bytes(b"cvt")
        self.assertEqual(0, self.module.main(["--archive", str(self.archive())]))
        self.assertEqual(str(self.cvt.resolve()), self.call()["argv"][3])
        (self.project / "p2p.xlsx").unlink()
        self.assertEqual(2, self.module.main(["--archive", str(self.archive())]), "two CVTs, no P2P to choose")
        for path in self.output.glob("*-cvt.xlsx"):
            path.unlink()
        self.assertEqual(2, self.module.main(["--archive", str(self.archive())]), "no CVT at all")

    def test_a_report_is_accepted_only_with_provenance_for_this_input(self):
        # Owner 2026-10-22: provenance (input and CVT sha256), not the modification time, ties the
        # report to this run.
        archive = self.archive()
        report = self.output / f"{RUN_ID}_ufm01-ibdiagnet-topology-validation.xlsx"
        receipt = self.output / f"{RUN_ID}_ufm01-ibdiagnet-topology-validation.receipt.json"
        for env in ({"FAKE_ANALYZER_RC": "1"}, {"FAKE_ANALYZER_NO_REPORT": "1"},
                    {"FAKE_ANALYZER_NO_PROVENANCE": "1"}, {"FAKE_ANALYZER_OTHER_INPUT": "1"}):
            with self.subTest(env=sorted(env)), mock.patch.dict(os.environ, env):
                for path in self.output.glob(f"{RUN_ID}_*"):
                    path.unlink()
                self.assertEqual(2, self.module.main(["--archive", str(archive)]))
                self.assertFalse(receipt.exists())
        # a report left by an earlier analysis of the same name is not taken for this run's
        report.write_bytes(b"old")
        with mock.patch.dict(os.environ, {"FAKE_ANALYZER_NO_REPORT": "1"}):
            self.assertEqual(2, self.module.main(["--archive", str(archive)]), "an old report without provenance")

    def test_only_a_ufm_snapshot_of_this_naming_is_accepted(self):
        for name in ("latest.tgz", f"{RUN_ID}_ufm01.tar.gz", f"{RUN_ID}_ufm01_ibdiagnet2.tar.gz",
                     f"{RUN_ID}_ufm_01_ibdiagnet2.tgz", f"x{RUN_ID}_ufm01_ibdiagnet2.tgz",
                     f"{RUN_ID}_ufm01_iblinkinfo.txt"):
            with self.subTest(name=name):
                path = self.data / name
                path.write_bytes(b"x")
                self.assertEqual(2, self.module.main(["--archive", str(path)]))
        self.assertFalse(self.calls.exists(), "nothing was analysed")

    def test_run_on_its_own_it_takes_the_newest_input_beside_it(self):
        # Owner 2026-10-21: every script is self-contained; its inputs sit in its own directory.
        older = self.archive("20261021-0200-prod-0000000000000001_ufm01_ibdiagnet2.tgz")
        newer = self.archive("20261021-0300-prod-0000000000000002_ufm02_iblinkinfo.log")
        os.utime(newer, (1, 1))   # the run-id time decides, not the file time
        (self.data / "20261022-daily.tar.gz").write_bytes(b"x")   # retention bundles are not runs
        self.assertEqual(0, self.module.main([]))
        self.assertEqual(str(newer.resolve()), self.call()["argv"][1])
        self.assertNotEqual(str(older.resolve()), self.call()["argv"][1])

    def test_run_on_its_own_without_any_archive_fails_cleanly(self):
        self.assertEqual(2, self.module.main([]))
        self.assertFalse(self.calls.exists())

    def test_without_the_setup_output_link_nothing_runs(self):
        (self.root / "tool-link").unlink()
        self.assertEqual(2, self.module.main(["--archive", str(self.archive())]))


class IbUncheckedPageTest(unittest.TestCase):
    def test_scoped_original_links_are_unchecked_not_miswired_or_passed(self):
        page = load_module("p1_scoped_unchecked_page", ROOT / "monitor/generate-monitor-html.py")
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            report = out / "ibdiagnet-topology-validation.xlsx"
            rows = (
                ("leaf01", "sw1p1", "amber", "IB1", "CL links!2", "RDMA absent"),
                ("air-leaf02", "sw1p1", "air-birch", "IB2", "CL links!3", "RDMA absent"),
                ("air-leaf03", "sw1p1", "air-birch", "IB3", "CL links!4", "RDMA absent"),
            )
            headers = ("SrcDevice", "SrcPort_Alias", "DstDevice", "DstPort_Alias", "Source-Ref", "Reason")
            for mark in ("PASS", "FAIL", "ERROR"):
                with xlsxwriter.Workbook(str(report)) as book:
                    summary = book.add_worksheet("Summary")
                    for i, row in enumerate((("Item", "Value"), ("Validation Result", mark), ("Unchecked Links", 3))):
                        summary.write_row(i, 0, row)
                    sheet = book.add_worksheet("Unchecked_Links")
                    for i, row in enumerate((headers, *rows)):
                        sheet.write_row(i, 0, row)
                for scope, expected in (("prod", (rows[0],)), ("air", rows[1:]), ("all", rows)):
                    with self.subTest(mark=mark, scope=scope):
                        tab = page.load_topology_validation(out, "infiniband", scope)
                        self.assertEqual(mark if mark != "PASS" else "INCOMPLETE", tab["result"])
                        self.assertEqual((len(expected), 0), (tab["counts"]["Unchecked"], tab["counts"]["Miswired"]))
                        section = next(s for s in tab["sections"] if s["label"] == "Unchecked")
                        self.assertCountEqual(expected, [tuple(r) for r in section["rows"]])
                        html = page.render_topology_panel(tab, "itop", "InfiniBand")
                        self.assertIn(f"Unchecked {len(expected)}", html)
                        self.assertIn('<option value="unchecked">', html)
                        for row in rows:
                            self.assertEqual(row in expected, f"<td>{row[4]}</td>" in html)

    def test_old_ib_and_ethernet_keep_four_results(self):
        page = load_module("p1_previous_topology_page", ROOT / "monitor/generate-monitor-html.py")
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            for network, filename in (("infiniband", "iblinkinfo-topology-validation.xlsx"),
                                      ("ethernet", "ethernet-topology-validation.xlsx")):
                with xlsxwriter.Workbook(str(out / filename)) as book:
                    summary = book.add_worksheet("Summary")
                    summary.write_row(0, 0, ("Item", "Value"))
                    summary.write_row(1, 0, ("Validation Result", "PASS"))
                    if network == "ethernet":
                        sheet = book.add_worksheet("Unchecked_Links")
                        sheet.write_row(0, 0, ("SrcDevice", "DstDevice"))
                        sheet.write_row(1, 0, ("leaf01", "other01"))
                tab = page.load_topology_validation(out, network, "prod")
                self.assertEqual(["Matching", "Miswired", "Missing", "Undefined"], list(tab["counts"]))
                self.assertEqual("PASS", tab["result"])
                self.assertNotIn("Unchecked", page.render_topology_panel(tab, "topo", network))


class IbPagePartialNoticeTest(unittest.TestCase):
    """I-065 8.2 item 4: the IB Link Validation page reads the collector metadata only from a receipt that
    names this report's bytes, adds the fixed suffix after the original collection text in the existing
    warning colour (orange), and never renders the reason as markup."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.output = Path(self.tmp.name).resolve()
        self.page = load_module("ib_partial_notice_page", ROOT / "monitor/generate-monitor-html.py")
        self.report = self.output / f"{RUN_ID}_ufm01-ibdiagnet-topology-validation.xlsx"
        book = xlsxwriter.Workbook(str(self.report))
        book.add_worksheet("Summary").write(0, 0, "Item")
        book.close()

    def publish(self, rc, reason, report_sha256=None):
        receipt = {"schema": "ufm-ib-report-receipt-v1", "run_id": RUN_ID, "node": "ufm01", "kind": "ibdiagnet",
                   "degraded": False,
                   "collector": {"rc": rc, "reason": reason, "hostname": "ufm01.example.test"},
                   "report": {"name": self.report.name,
                              "sha256": report_sha256 or hashlib.sha256(self.report.read_bytes()).hexdigest()}}
        self.report.with_name(self.report.name[:-len(".xlsx")] + ".receipt.json").write_text(
            json.dumps(receipt), encoding="utf-8")
        tab = self.page.load_topology_validation(self.output, "infiniband", "prod")
        return tab, self.page.render_topology_panel(tab, "itop", "InfiniBand")

    def test_a_timed_out_run_shows_the_suffix_after_the_original_text_in_orange(self):
        for rc in ("124", "137"):
            with self.subTest(rc=rc):
                tab, html = self.publish(rc, PARTIAL_NOTICE)
                self.assertEqual(f"UFM ufm01 · ibdiagnet · run-id {RUN_ID}{PAGE_SUFFIX}", tab["collection"])
                self.assertRegex(html, re.escape(f"采集：<strong>UFM ufm01 · ibdiagnet · run-id {RUN_ID}")
                                 + r"(?:</strong>)?\s*<span class=\"i-warn\">" + re.escape(PAGE_SUFFIX) + "</span>")
        # the existing warning colour: .i-warn is orange (#e67e22)
        self.assertRegex((ROOT / "monitor/generate-monitor-html.py").read_text(encoding="utf-8"),
                         r"\.i-warn \{\{ color: #e67e22;")

    def test_other_runs_and_receipts_without_a_reason_keep_the_original_text(self):
        # rc 1 is the original plain success; a receipt without the reason is not turned into a timeout.
        for rc, reason in (("0", ""), ("1", ""), ("124", ""), ("137", "")):
            with self.subTest(rc=rc, reason=reason):
                tab, html = self.publish(rc, reason)
                self.assertEqual(f"UFM ufm01 · ibdiagnet · run-id {RUN_ID}", tab["collection"])
                self.assertNotIn(PAGE_SUFFIX, html)

    def test_the_reason_is_not_markup_and_a_receipt_for_other_bytes_shows_nothing(self):
        tab, html = self.publish("124", "<script>alert(1)</script>")
        self.assertNotIn("<script>", html)
        tab, html = self.publish("124", PARTIAL_NOTICE, report_sha256="0" * 64)
        self.assertEqual("", tab["collection"])
        self.assertNotIn(PAGE_SUFFIX, html)


class IbPostCollectRealAnalyzerWorkflowTest(unittest.TestCase):
    """Real P2P→CVT converter, real UFM-layout ibdiagnet archive, real analyzer, real page reader."""

    def test_a_ufm_ibdiagnet_archive_reaches_the_ib_link_validation_tab(self):
        with tempfile.TemporaryDirectory(prefix="ib-post-collect-") as directory:
            root = Path(directory).resolve()
            # the published layout: this post-collect with its own-directory links (setup), and the
            # shared analyzer code
            monitor = root / "infiniband/monitor"
            monitor.mkdir(parents=True)
            shutil.copy2(POST_COLLECT, monitor / "post-collect.py")
            tool = root / "tools/ibdiagnet-analyze-tool"
            tool.mkdir(parents=True)
            (tool / "analyze.py").symlink_to(ROOT / "tools/ibdiagnet-analyze-tool/analyze.py")
            project = root / "DAY0-Prepare/fabric-a"
            output = project / "99-output-p2p"
            output.mkdir(parents=True)
            (monitor / "99-output-p2p").symlink_to(output)
            # P2P: leaf01 sw1p1 <-> server01 mlx5_0, converted by the real p2p-to-validation.py
            p2p = project / "fabric-blue.xlsx"
            book = xlsxwriter.Workbook(str(p2p))
            sheet = book.add_worksheet("CL links")
            for column, value in enumerate(("Name", "Port", "Name", "Port")):
                sheet.write(0, column, value)
            for column, value in enumerate(("leaf01", "sw1p1", "server01", "mlx5_0")):
                sheet.write(1, column, value)
            book.close()
            (project / "p2p.xlsx").symlink_to(p2p.name)
            setup = root / "converter"
            setup.mkdir()
            write_one_port_cvt_template(setup)
            # [IB-SW] as in the real template inventory: a section name with "-sw" makes a switch
            for name, text in (("01-inventory.log", "[IB-SW]\n*leaf*\n\n[server]\n*server*\n"),
                               ("02-port-mapping.log", ""), ("03-splitter.log", "")):
                (setup / name).write_text(text, encoding="utf-8")
            (setup / "p2p.xlsx").symlink_to(project / "p2p.xlsx")
            converted = subprocess.run(
                [sys.executable, "-B", str(ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py"),
                 "--output", str(output / "fabric-blue-cvt.xlsx"),
                 "--inventory", str(setup / "01-inventory.log"),
                 "--port-map", str(setup / "02-port-mapping.log"),
                 "--splitter", str(setup / "03-splitter.log")],
                cwd=setup, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "XLSX_TO_CSV_BASE_DIR": str(setup)},
                capture_output=True, text=True, timeout=120, check=False)
            self.assertEqual(0, converted.returncode, converted.stdout + converted.stderr)
            data = root / "infiniband/monitor/ufm-ibdiagnet"
            data.mkdir()
            archive = ibdiagnet_archive(data, f"{RUN_ID}_ufm01_ibdiagnet2.tgz")

            # run on its own, as an operator would: no arguments, inputs from its own directory
            completed = subprocess.run(
                [sys.executable, "-B", str(monitor / "post-collect.py")],
                capture_output=True, text=True, timeout=300, check=False, cwd=root,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
            self.assertIn(str(archive), completed.stdout)
            self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
            report_name = f"{RUN_ID}_ufm01-ibdiagnet-topology-validation.xlsx"
            self.assertTrue((output / report_name).is_file(), completed.stdout)
            # the real analyzer's provenance names this archive and CVT, so the report is accepted
            receipt = json.loads((output / report_name.replace(".xlsx", ".receipt.json")).read_text())
            self.assertEqual((receipt["run_id"], receipt["node"], receipt["kind"]), (RUN_ID, "ufm01", "ibdiagnet"))
            self.assertEqual(receipt["input"]["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())

            page = load_module("ib_post_collect_page", ROOT / "monitor/generate-monitor-html.py")
            tab = page.load_topology_validation(output, "infiniband", "prod")
            self.assertEqual(f"Production: {report_name}", tab["source"])
            self.assertEqual(1, tab["counts"]["Matching"], tab["counts"])
            self.assertEqual(0, tab["counts"]["Missing"] + tab["counts"]["Miswired"] + tab["counts"]["Undefined"])
            self.assertEqual("PASS", tab["result"])
            # Owner 2026-10-22: the IB Link Validation page names the run, the UFM and whether it degraded.
            self.assertEqual(f"UFM ufm01 · ibdiagnet · run-id {RUN_ID}", tab["collection"])
            self.assertIn(f"采集：<strong>UFM ufm01 · ibdiagnet · run-id {RUN_ID}</strong>",
                          page.render_topology_panel(tab, "itop", "InfiniBand"))
            receipt_path = output / report_name.replace(".xlsx", ".receipt.json")
            receipt = json.loads(receipt_path.read_text())
            receipt["report"]["sha256"] = "0" * 64   # a receipt for other report bytes is not shown
            receipt_path.write_text(json.dumps(receipt))
            self.assertEqual("", page.load_topology_validation(output, "infiniband", "prod")["collection"])


# Owner 2026-11-27 (04 Q-115 (c), v3.1.6 DEVHASH): the one line the analyzer prints when a CVT recorded
# 02-devices_config.csv (a legacy source role, or the advisory fields since v3.1.6) and the list has changed
# since; the analysis still runs.
DEVICES_CHANGED_TAG = "[CVT-DEVICES-CHANGED]"
DEVICES_CHANGED_TEXT = "设备清单 02-devices_config.csv 自生成 CVT 后已变；CVT 未重生成，名称列沿用生成时的选择"


class IbPostCollectDeviceListChangeWorkflowTest(unittest.TestCase):
    """Field 2026-11-27: editing ib.csv (= 02-devices_config.csv) stopped cron's IB closed loop with
    `devices source bytes changed`. Real converter (with the device list) and either its own sidecar
    (advisory fields) or that sidecar reshaped like a pre-v3.1.6 one (an injected `devices` source entry),
    real post-collect, real analyzer, real page reader."""

    def run_post_collect(self, monitor, data, run_id):
        archive = ibdiagnet_archive(data / run_id, f"{run_id}_ufm01_ibdiagnet2.tgz")
        completed = subprocess.run(
            [sys.executable, "-B", str(monitor / "post-collect.py"), "--archive", str(archive)],
            capture_output=True, text=True, timeout=300, check=False, cwd=monitor.parent.parent,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        return completed, f"{run_id}_ufm01-ibdiagnet-topology-validation.xlsx"

    def test_a_changed_device_list_neither_stops_the_closed_loop_nor_needs_a_new_cvt(self):
        # a legacy-shaped sidecar: the CVT is made by the current converter, then a pre-v3.1.6 `devices` source
        # entry is injected and the advisory fields removed; no column is recorded. (A real pre-v3.1.6 CVT also
        # records the old converter bytes, so after an upgrade it is refused until load regenerates it.)
        self.check_device_list_change(legacy=True, shown_column="旧 CVT 未记录")

    def test_a_new_cvt_names_the_column_it_chose_when_the_device_list_changed(self):
        # http dev 2026-11-27 (Q-115 (c) detail, Codex LC316-066): the list chose the endpoint name column, so a
        # new CVT keeps the list's sha256 and that column as advisory fields; the note names the column.
        self.check_device_list_change(legacy=False, shown_column="「name」")

    def test_operator_can_renew_with_a_root_owned_0644_deployment_lock(self):
        self.check_device_list_change(legacy=False, shown_column="「name」", operator_lock=True)

    def test_pre_move_release_converter_receipt_requires_reload_after_template_binding(self):
        # Original .9 release, before ZTP-MOVE. The converter must itself issue the
        # six-role record. Do not remove a role from a record made by today's writer.
        release = "8872744c50435143cee5541df7dc375fe1f755f7"
        expected = {
            "ztp/config/nvos/template/P2P/p2p-to-validation.py": ("100755", "ee18dfa38e5cae0848e72bd8b8c7414c3646471f"),
            "ztp/config/ib_topology_provenance.py": ("100644", "a71d5f85693cbfb1e10e79aabb5d1c0b943136ce"),
            "ztp/config/topology_rules.py": ("100644", "caa892607d9eda3b0e025c895a5aca51a2c49507"),
        }
        with tempfile.TemporaryDirectory() as temp:
            prior = Path(temp)
            env = dict(PATH=os.defpath, HOME=temp, LC_ALL="C", GIT_CONFIG_NOSYSTEM="1",
                       GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_REPLACE_OBJECTS="1",
                       GIT_OPTIONAL_LOCKS="0", GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1")
            def git(*args):
                result = subprocess.run(["git", "-C", str(ROOT), *args], env=env, capture_output=True)
                self.assertEqual(0, result.returncode,
                                 "Q116 fixture prerequisite: this local checkout must contain the .9 release objects")
                return result.stdout
            self.assertEqual(ROOT, Path(os.fsdecode(git("rev-parse", "--show-toplevel")).rstrip("\n")))
            objects = (ROOT / os.fsdecode(git("rev-parse", "--git-path", "objects")).rstrip("\n")).resolve()
            self.assertIn(ROOT, objects.parents, "Q116 fixture requires a checkout-local object database")
            self.assertFalse(os.path.lexists(objects / "info/alternates"), "no external Git fixture fallback")
            listing = git("ls-tree", "-rz", release, "--", *expected)
            self.assertEqual(sorted(f"{mode} blob {oid}\t{path}".encode() for path,(mode,oid) in expected.items()),
                             sorted(listing.rstrip(b"\0").split(b"\0")))
            for path,(mode,oid) in expected.items():
                data = git("cat-file", "blob", oid)
                self.assertEqual(oid, hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest())
                target = prior / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                target.chmod(int(mode, 8) & 0o777)
            self.check_device_list_change(legacy=False, shown_column="「name」", prior_root=prior)

    def check_device_list_change(self, *, legacy, shown_column, prior_root=None, operator_lock=False):
        with tempfile.TemporaryDirectory(prefix="ib-post-collect-devices-") as directory:
            root = Path(directory).resolve()
            monitor = root / "infiniband/monitor"
            monitor.mkdir(parents=True)
            shutil.copy2(POST_COLLECT, monitor / "post-collect.py")
            # A real, isolated deployed converter/rules copy may itself drift without touching this checkout.
            converter_rel = Path("ztp/config/nvos/template/P2P/p2p-to-validation.py")
            local_converter = root / converter_rel
            local_converter.parent.mkdir(parents=True)
            installed_tools = root / "ztp/tools"
            installed_tools.mkdir(parents=True)
            members = ("topology_rules.py", "ib_topology_provenance.py")
            def install_current():
                shutil.copy2(ROOT / converter_rel, local_converter)
                for member in members:
                    shutil.copy2(ROOT / "ztp/tools" / member, installed_tools / member)
            install_current()
            if prior_root is not None:
                shutil.copy2(prior_root / converter_rel, local_converter)
                for member in members:
                    shutil.copy2(prior_root / "ztp/config" / member, root / "ztp/config" / member)
            tool = root / "tools/ibdiagnet-analyze-tool"
            tool.mkdir(parents=True)
            for tool_module in ("device_identity.py", "hostname_ranges.py"):
                shutil.copy2(ROOT / "tools" / tool_module, root / "tools" / tool_module)
            (tool / "analyze.py").symlink_to(ROOT / "tools/ibdiagnet-analyze-tool/analyze.py")
            project = root / "DAY0-Prepare/fabric-a"
            output = project / "99-output-p2p"
            output.mkdir(parents=True)
            (monitor / "99-output-p2p").symlink_to(output)
            p2p = project / "fabric-blue.xlsx"
            book = xlsxwriter.Workbook(str(p2p))
            sheet = book.add_worksheet("CL links")
            for column, value in enumerate(("Name", "Port", "Name", "Port")):
                sheet.write(0, column, value)
            for column, value in enumerate(("leaf01", "sw1p1", "server01", "mlx5_0")):
                sheet.write(1, column, value)
            book.close()
            (project / "p2p.xlsx").symlink_to(p2p.name)
            devices = project / "02-devices_config.csv"
            devices.write_text("hostname,type,eth0_ip\nleaf01,ib,192.0.2.11\n", encoding="utf-8")
            setup = root / "converter"
            setup.mkdir()
            write_one_port_cvt_template(setup)
            for name, text in (("01-inventory.log", "[IB-SW]\n*leaf*\n\n[server]\n*server*\n"),
                               ("02-port-mapping.log", ""), ("03-splitter.log", "")):
                (setup / name).write_text(text, encoding="utf-8")
            (setup / "p2p.xlsx").symlink_to(project / "p2p.xlsx")
            (setup / "02-devices_config.csv").symlink_to(devices)   # setup's link beside the converter
            cvt = output / "fabric-blue-cvt.xlsx"
            converted = subprocess.run(
                [sys.executable, "-B", str(local_converter),
                 "--output", str(cvt), "--devices", str(setup / "02-devices_config.csv"),
                 "--inventory", str(setup / "01-inventory.log"),
                 "--port-map", str(setup / "02-port-mapping.log"),
                 "--splitter", str(setup / "03-splitter.log")],
                cwd=setup, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "XLSX_TO_CSV_BASE_DIR": str(setup)},
                capture_output=True, text=True, timeout=120, check=False)
            self.assertEqual(0, converted.returncode, converted.stdout + converted.stderr)
            self.assertIn("1 name(s) found in 02-devices_config.csv", converted.stdout)
            sidecar = Path(f"{cvt}.provenance.json")
            record = json.loads(sidecar.read_text(encoding="utf-8"))
            if legacy:
                # built by the current converter, then reshaped: a pre-v3.1.6 `devices` source entry is injected
                record.pop("advisory", None)
                record["sources"]["devices"] = {
                    "path": str(setup / "02-devices_config.csv"), "resolved_path": str(devices), "kind": "file",
                    "sha256": hashlib.sha256(devices.read_bytes()).hexdigest()}
                sidecar.write_text(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n",
                                   encoding="utf-8")
            else:
                self.assertNotIn("devices", record["sources"])
                self.assertEqual({"devices_path": str(setup / "02-devices_config.csv"),
                                  "devices_sha256": hashlib.sha256(devices.read_bytes()).hexdigest(),
                                  "name_column": "name", "verified": False}, record.get("advisory"))
            cvt_bytes, sidecar_bytes = cvt.read_bytes(), sidecar.read_bytes()
            if operator_lock:
                self.check_operator_renewal_on_root_0644_lock(root, cvt, local_converter, installed_tools)
                return
            data = root / "infiniband/monitor/ufm-ibdiagnet"

            if prior_root is not None:
                # This helper's historical producer predates the project-template role.
                # A path move and equal regenerated cells cannot prove that missing input.
                self.assertEqual({"p2p", "inventory", "port_map", "splitter", "converter", "topology_rules"},
                                 set(record["sources"]) - {"devices"})
                self.assertEqual(str(root / "ztp/config/topology_rules.py"),
                                 record["sources"]["topology_rules"]["path"])
                for member in members:
                    (root / "ztp/config" / member).unlink()
                install_current()
                refused, name = self.run_post_collect(monitor, data, "20261127-0300-prod-0123456789abcdef")
                self.assertEqual(2, refused.returncode, refused.stdout + refused.stderr)
                self.assertIn("重新 load", refused.stdout + refused.stderr)
                self.assertNotIn("[CVT-RENEWED]", refused.stdout + refused.stderr)
                self.assertFalse((output / name).exists())
                self.assertEqual((cvt_bytes, sidecar_bytes), (cvt.read_bytes(), sidecar.read_bytes()))
                return

            unchanged, _report = self.run_post_collect(monitor, data, "20261127-0300-prod-0123456789abcdef")
            self.assertEqual(0, unchanged.returncode, unchanged.stdout + unchanged.stderr)
            self.assertNotIn(DEVICES_CHANGED_TAG, unchanged.stdout, "the list has not changed yet")

            # the operator edits ib.csv, i.e. 02-devices_config.csv; nobody reruns the converter
            devices.write_text("hostname,type,eth0_ip\nleaf01,ib,192.0.2.11\nufm01,server_ufm,192.0.2.30\n",
                               encoding="utf-8")
            edited, report_name = self.run_post_collect(monitor, data, "20261127-0310-prod-0123456789abcdef")
            self.assertEqual(0, edited.returncode, edited.stdout + edited.stderr)
            self.assertNotIn("devices source bytes changed", edited.stdout + edited.stderr)
            notes = [line for line in edited.stdout.splitlines() if DEVICES_CHANGED_TAG in line]
            self.assertEqual(1, len(notes), edited.stdout)
            self.assertIn("[IB-CLOSED-LOOP] [stdout] " + DEVICES_CHANGED_TAG, notes[0])
            self.assertIn(DEVICES_CHANGED_TEXT, notes[0])
            self.assertIn(f"名称列沿用生成时的选择：{shown_column}；若清单改了名称，可能需重跑 p2p-to-validation.py",
                          notes[0])
            self.assertIn(f"validation report published: {report_name}", edited.stdout)
            self.assertTrue((output / report_name).is_file())
            self.assertEqual((cvt_bytes, sidecar_bytes), (cvt.read_bytes(), sidecar.read_bytes()),
                             "the CVT and its provenance are neither regenerated nor rewritten")
            page = load_module("ib_post_collect_devices_page", ROOT / "monitor/generate-monitor-html.py")
            tab = page.load_topology_validation(output, "infiniband", "prod")
            self.assertEqual(f"Production: {report_name}", tab["source"])
            self.assertEqual("PASS", tab["result"])

            # A rule for a non-existent switch cannot change this CVT's cells.
            (setup / "01-inventory.log").write_text("[IB-SW]\n*leaf*\n*spine*\n\n[server]\n*server*\n",
                                                    encoding="utf-8")
            old_cvt = cvt.read_bytes()
            if legacy:
                import fcntl
                lock = root / ".deployment.lock"
                with lock.open("xb") as handle:
                    lock.chmod(0o444)
                    fcntl.flock(handle, fcntl.LOCK_EX)
                    busy, _ = self.run_post_collect(monitor, data, "20261127-0312-prod-0123456789abcdef")
                    self.assertEqual(busy.returncode, 2)
                    self.assertIn("load 进行中，本轮跳过续签", busy.stdout)
                    self.assertEqual(sidecar.read_bytes(), sidecar_bytes)
            if not legacy:
                previous = output.stat().st_mode & 0o777
                try:
                    output.chmod(0o500)
                    refused_perm, _ = self.run_post_collect(monitor, data, "20261127-0313-prod-0123456789abcdef")
                    self.assertEqual(refused_perm.returncode, 2)
                    self.assertIn("请手工重跑", refused_perm.stdout)
                    self.assertEqual(sidecar.read_bytes(), sidecar_bytes)
                finally:
                    output.chmod(previous)
                converter_bytes = local_converter.read_bytes()
                try:
                    with local_converter.open("ab") as faulty:
                        faulty.write(b"\nraise SyntaxError(\n")
                    broken, _ = self.run_post_collect(monitor, data, "20261127-0314-prod-0123456789abcdef")
                    self.assertEqual(broken.returncode, 2)
                    self.assertIn("重生成失败", broken.stdout)
                    self.assertIn("请手工重跑", broken.stdout)
                    self.assertEqual(sidecar.read_bytes(), sidecar_bytes)
                    self.assertEqual(cvt.read_bytes(), old_cvt)
                finally:
                    local_converter.write_bytes(converter_bytes)
            renewed, renewed_report = self.run_post_collect(monitor, data, "20261127-0315-prod-0123456789abcdef")
            self.assertEqual(renewed.returncode, 0, renewed.stdout + renewed.stderr)
            roles = "inventory"
            self.assertIn(f"[CVT-RENEWED] {roles} 内容未变", renewed.stdout)
            self.assertTrue((output / renewed_report).is_file())
            self.assertEqual(cvt.read_bytes(), old_cvt)
            renewed_record = json.loads(sidecar.read_text())
            self.assertEqual(renewed_record["cvt_sha256"], record["cvt_sha256"])
            self.assertEqual(renewed_record.get("advisory"), record.get("advisory"))
            if legacy:
                # The CVT did not change: keep the original devices observation,
                # not today's list and not a guessed name-column advisory.
                self.assertNotIn("advisory", renewed_record)
                self.assertEqual(record["sources"]["devices"], renewed_record["sources"].get("devices"))
                renew_notes = [line for line in renewed.stdout.splitlines() if DEVICES_CHANGED_TAG in line]
                self.assertEqual(1, len(renew_notes), renewed.stdout)
                self.assertIn(DEVICES_CHANGED_TEXT, renew_notes[0])
                self.assertIn("名称列沿用生成时的选择：旧 CVT 未记录；", renew_notes[0])
            self.assertEqual(renewed_record["sources"]["topology_rules"]["path"], str(installed_tools/"topology_rules.py"))
            self.assertEqual((root / ".deployment.lock").exists(), legacy, "do not create a missing deployment lock")
            if not legacy:
                for minute, role, asset in (("0316","converter",local_converter),
                                            ("0317","topology_rules",installed_tools/"topology_rules.py")):
                    with asset.open("a", encoding="utf-8") as handle:
                        handle.write("\n# equivalent public rules\n")
                    same, _ = self.run_post_collect(monitor, data, f"20261127-{minute}-prod-0123456789abcdef")
                    self.assertEqual(same.returncode, 0, same.stdout + same.stderr)
                    self.assertEqual(same.stdout.count("[CVT-RENEWED]"), 1)
                    self.assertIn(f"[CVT-RENEWED] {role}", same.stdout)
                    self.assertEqual(cvt.read_bytes(), old_cvt)
            (setup / "01-inventory.log").write_text("[Eth-SW]\n*leaf*\n\n[server]\n*server*\n", encoding="utf-8")
            refusal_snapshot = sidecar.read_bytes()
            refused, refused_report = self.run_post_collect(monitor, data, "20261127-0320-prod-0123456789abcdef")
            self.assertNotEqual(0, refused.returncode, refused.stdout)
            self.assertIn("inventory source bytes changed", refused.stdout)
            self.assertIn("[IB-CLOSED-LOOP] [stderr] [CVT-REMEDY] ", refused.stdout, "one remedy line (add-on A3)")
            self.assertIn("python3 p2p-to-validation.py", refused.stdout)
            self.assertFalse((output / refused_report).exists())
            self.assertEqual(sidecar.read_bytes(), refusal_snapshot)
            (setup / "01-inventory.log").write_text("[IB-SW]\n*leaf*\n*spine*\n\n[server]\n*server*\n", encoding="utf-8")
            with p2p.open("ab") as changed_p2p:
                changed_p2p.write(b"public p2p revision")
            current_post = load_module("q116_fixed_post", monitor/"post-collect.py")
            prov = load_module("q116_fixed_provenance", installed_tools/"ib_topology_provenance.py")
            with mock.patch.object(current_post.subprocess, "run", side_effect=AssertionError("P2P must not regenerate")):
                current_post.renew_cvt_if_same(cvt, prov, root)
            rejected, no_report = self.run_post_collect(monitor, data, "20261127-0330-prod-0123456789abcdef")
            self.assertEqual(rejected.returncode, 2)
            self.assertIn("p2p source bytes changed", rejected.stdout)
            self.assertIn("请重新 load", rejected.stdout)
            self.assertNotIn("[CVT-RENEWED]", rejected.stdout)
            self.assertFalse((output/no_report).exists())
            self.assertEqual(sidecar.read_bytes(), refusal_snapshot)

    def check_operator_renewal_on_root_0644_lock(self, root, cvt, converter, tools):
        # Inject only the credential boundary. The fd, both flock probes, the
        # converter child, the workbook comparison and the receipt write are real.
        import fcntl
        import stat
        import zipfile
        post = load_module("q116_operator_post", POST_COLLECT)
        prov = load_module("q116_operator_provenance", tools / "ib_topology_provenance.py")
        lock = root / ".deployment.lock"
        lock.touch(exist_ok=False)
        lock.chmod(0o644)
        opened = []

        class OperatorOS:
            def __getattr__(self, key):
                return getattr(os, key)

            @staticmethod
            def geteuid():
                return 501

            getuid = geteuid

            def open(self, path, flags, *args, **kwargs):
                if Path(path) == lock:
                    owner_uid = 0
                    mode = stat.S_IMODE(lock.stat().st_mode)
                    permission = (mode >> 6 if self.geteuid() == owner_uid else mode) & 7
                    if not permission & 4 or (flags & os.O_ACCMODE) != os.O_RDONLY and not permission & 2:
                        raise PermissionError("operator cannot write this root-owned lock")
                    opened.append(flags)
                return os.open(path, flags, *args, **kwargs)

        capture = prov.capture_sources
        def check_lock_then_capture(sources):
            with lock.open("rb") as reader:
                # Shared access remains possible, but a second exclusive open cannot proceed.
                fcntl.flock(reader, fcntl.LOCK_SH | fcntl.LOCK_NB)
                fcntl.flock(reader, fcntl.LOCK_UN)
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(reader, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return capture(sources)

        # Bind a real, equivalent workbook that fresh regeneration cannot match byte for byte.
        previous = prov.read_cvt_provenance(cvt)
        marker = b"Q116 public original archive"
        with zipfile.ZipFile(cvt, "a") as archive:
            archive.comment = marker  # No workbook member is rewritten.
        sources = {role: Path(item["path"]) for role, item in previous["sources"].items()}
        prov.write_cvt_provenance(cvt, sources, expected_sources=previous["sources"],
                                  advisory=previous["advisory"])
        original = cvt.read_bytes()
        self.assertEqual(hashlib.sha256(original).hexdigest(), prov.read_cvt_provenance(cvt)["cvt_sha256"])
        compare = post.same_cvt_content

        def compare_distinct_containers(saved, rebuilt):
            with zipfile.ZipFile(saved) as left, zipfile.ZipFile(rebuilt) as right:
                self.assertEqual(marker, left.comment)
                self.assertNotEqual(marker, right.comment)
            return compare(saved, rebuilt)  # Still require the real worksheet comparison.

        with converter.open("ab") as f:
            f.write(b"\n# public equivalent converter: operator renewal\n")
        with mock.patch.object(post, "os", OperatorOS()), mock.patch.object(
                prov, "capture_sources", side_effect=check_lock_then_capture) as checked, mock.patch.object(
                post, "same_cvt_content", side_effect=compare_distinct_containers) as observed:
            post.renew_cvt_if_same(cvt, prov, root)
        self.assertTrue(observed.called, "the real comparison must see the byte-distinct containers")
        self.assertTrue(checked.called)
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0] & os.O_NOFOLLOW)
        self.assertFalse(opened[0] & os.O_CREAT)
        with lock.open("rb") as reader:
            fcntl.flock(reader, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertEqual(prov.read_cvt_provenance(cvt)["sources"]["converter"]["sha256"],
                         hashlib.sha256(converter.read_bytes()).hexdigest())
        self.assertEqual(original, cvt.read_bytes())


if __name__ == "__main__":
    unittest.main()
