"""Independent declared-header restore contract and real report/page workflow.

Python tests do not claim JS/browser execution. Offline event/reload evidence
uses separately admitted bundled runtimes, never implicit Node or a new skip.

Ported from TEST 9c9327d (C219, v3.1.8 WP-1). ``ZtpRestoreColumn16GuideTests``
pins 指导 :182「restoreSortState 去掉 ztp.column <= 15，改为该列存在、是
th.ztp-sortable 且 dataset.sortKind 等于记录才恢复，否则回默认」 and :185「列 16（总体/诊断，
现 <= 15 恢复不了的那一列）恢复」 on the generated page source.
"""
from __future__ import annotations

import csv
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import tempfile
import unittest

from test_cases.module_loader import load_script

ROOT = Path(__file__).resolve().parents[1]
STAGES = ("dhcp", "bootstrap", "config_http", "ssh", "network", "version", "config_apply", "ssh_keys", "complete")
CSV_HEADER = ["hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw", "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac"]
DEVICES = (("leaf2", "192.0.2.2", "02:00:00:00:00:02", "failed"), ("leaf10", "192.0.2.10", "02:00:00:00:00:10", "success"), ("leaf20", "192.0.2.20", "02:00:00:00:00:20", "warning"))


class ZtpHeaders(HTMLParser):
    def __init__(self):
        super().__init__()
        self.active = False
        self.headers = []
        self.texts = []
        self.in_header = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "table" and attributes.get("id") == "ztp-tbl":
            self.active = True
        if self.active and tag == "th":
            self.headers.append(attributes)
            self.texts.append("")
            self.in_header = True

    def handle_endtag(self, tag):
        if tag == "th":
            self.in_header = False
        if self.active and tag == "table":
            self.active = False

    def handle_data(self, data):
        if self.active and self.in_header:
            self.texts[-1] += data


def function(page, name):
    match = re.search(r"^function " + re.escape(name) + r"\([^\n]*\) \{\n.*?^\}", page, re.M | re.S)
    if match is None:
        raise AssertionError("missing complete generated function " + name)
    return match.group(0)


def produce_page(private):
    """Real write_report→load_ztp_status→build_html, no service/probe mock."""
    private = Path(private)
    inventory = private / "02-devices_config.csv"
    with inventory.open("w", newline="", encoding="utf-8") as stream:
        csv.writer(stream).writerows([CSV_HEADER, *[
            [name, "eth", "leaf", ip, "24", "192.0.2.1", mac, "NA", "NA", "NA", "NA"]
            for name, ip, mac, _status in DEVICES
        ]])
    report = {
        "schema_version": 1, "generated_at": "2026-10-12T22:00:00+08:00",
        "scope": "prod", "project": str(private),
        "devices": [{
            "hostname": name, "type": "eth", "ip": ip, "mac": mac,
            "stages": {stage: {"status": status} for stage in STAGES},
            "overall": status, "progress": {"percent": 100 if status == "success" else 20},
            "issues": [],
        } for name, ip, mac, status in DEVICES],
    }
    monitor = load_script("sort_restore_real_report", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
    html = load_script("sort_restore_real_page", ROOT / "monitor/generate-monitor-html.py")
    output = private / "99-output-ztp"
    published = monitor.write_report(report, output, {})
    observed = html.load_ztp_status(output, inventory, scope="prod")
    stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
    page = html.build_html(
        {}, "", 0, "", "", 0, {}, "",
        "", "", stats, None, 0, "", "", stats, None, 0,
        "", "", 0, "", "", "", stats, None, 0,
        {}, {}, {}, {}, observed,
    )
    return page, published, observed, report


class ZtpRestoreDeclaredHeaderTests(unittest.TestCase):
    def setUp(self):
        # The private fixture lives under the run's own TMPDIR, not in the source tree.
        self.temporary = tempfile.TemporaryDirectory(prefix="ztp-sort-restore-")
        self.addCleanup(self.temporary.cleanup)
        self.private = Path(self.temporary.name)
        self.page, self.published, self.observed, self.report = produce_page(self.private)

    def test_restore_admission_uses_actual_header_not_a_fixed_numeric_last_column(self):
        restore = function(self.page, "restoreSortState")
        self.assertNotRegex(restore, r"ztp\.column\s*<=?\s*\d+", "declared column16 must not be silently excluded")
        self.assertIn("Number.isInteger(ztp.column)", restore)
        self.assertIn("ztp.column >= 0", restore)
        self.assertIn("['text', 'ip', 'status', 'number'].includes(ztp.kind)", restore)
        self.assertIn("['ascending', 'descending'].includes(ztp.direction)", restore)
        self.assertIn("document.getElementById('ztp-tbl')?.tHead?.rows[0]?.cells[ztp.column]", restore)
        self.assertIn("header?.dataset.sortKind === ztp.kind", restore)
        self.assertIn("sortZtpStatus(ztp.column, ztp.kind, ztp.direction, false)", restore)

    def test_generated_declarations_and_corrupt_state_original_contract_remain(self):
        parser = ZtpHeaders()
        parser.feed(self.page)
        self.assertEqual(18, len(parser.headers))
        self.assertEqual(17, sum("ztp-sortable" in item.get("class", "").split() for item in parser.headers))
        self.assertEqual("text", parser.headers[0]["data-sort-kind"])
        self.assertEqual("ip", parser.headers[2]["data-sort-kind"])
        self.assertEqual("status", parser.headers[16]["data-sort-kind"])
        self.assertIn("ztp-sortable", parser.headers[16]["class"].split())
        self.assertNotIn("data-sort-kind", parser.headers[17])
        read = function(self.page, "readSortState")
        self.assertIn("JSON.parse(storageGet(SORT_STATE_KEY) || '{}')", read)
        self.assertIn("!Array.isArray(parsed)", read)
        self.assertIn("catch (_error) { return {}; }", read)
        sorter = function(self.page, "sortZtpStatus")
        self.assertIn("if (!header || !header.classList.contains('ztp-sortable')) return;", sorter)
        restore = function(self.page, "restoreSortState")
        for prefix in ("spx", "spx_link", "ibl", "nvl"):
            self.assertIn(prefix + ".restoreSort(state." + prefix + ");", restore)

    def test_real_report_writer_reader_and_generated_column16_share_literal_devices(self):
        self.assertTrue((self.private / "99-output-ztp/latest").is_symlink())
        self.assertEqual(self.published, (self.private / "99-output-ztp/latest").resolve())
        serialized = json.loads((self.published / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(self.report, serialized)
        self.assertEqual(["leaf2", "leaf10", "leaf20"], [item["hostname"] for item in self.observed["devices"]])
        self.assertEqual({"leaf2": "failed", "leaf10": "success", "leaf20": "warning"}, {item["hostname"]: item["overall"] for item in self.observed["devices"]})
        for name, _ip, _mac, status in DEVICES:
            self.assertIn('data-hostname="' + name + '"', self.page)
            self.assertIn('data-sort-status="' + status + '"', self.page)
        restore = function(self.page, "restoreSortState")
        self.assertNotIn("ztp.column <= 15", restore)


class ZtpRestoreColumn16GuideTests(unittest.TestCase):
    """指导 :182、:185：列 16（总体/诊断）能恢复；准入只看实际声明的表头。"""

    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory(prefix="ztp-sort-restore-guide-") as private:
            cls.page = produce_page(private)[0]

    def test_column16_overall_header_is_a_restorable_declared_status_column(self):
        parser = ZtpHeaders()
        parser.feed(self.page)
        overall = parser.headers[16]
        self.assertEqual("Overall / Diagnosis", parser.texts[16].strip())
        self.assertEqual("status", overall["data-sort-kind"])
        self.assertIn("ztp-sortable", overall["class"].split())
        self.assertEqual("sortZtpStatus(16,'status')", overall["onclick"])
        # Every declared sortable header is admitted by its own column number and kind
        # (指导 :182); the guard has no fixed numeric upper bound in either direction.
        restore = function(self.page, "restoreSortState")
        condition = restore.split("if (ztp && ", 1)[1].split(") {\n", 1)[0]
        bounds = re.findall(r"ztp\.column\s*(?:<|>|<=|>=|===|!==)\s*(\d+)", condition)
        self.assertEqual(["0"], bounds, "only the non-negative lower bound may be numeric")
        self.assertIn("ztp.column >= 0", condition)
        for index, header in enumerate(parser.headers):
            if "ztp-sortable" in header.get("class", "").split():
                with self.subTest(column=index):
                    self.assertEqual("sortZtpStatus(%d,'%s')" % (index, header["data-sort-kind"]), header["onclick"])

    def test_restore_requires_the_live_sortable_header_with_the_recorded_kind(self):
        # 该列存在（cells[...] 可选链）、是 th.ztp-sortable（sortZtpStatus 的门禁）且 kind 相等才恢复；
        # 否则什么都不做，表保持首渲染的默认顺序，也不回写存储。
        restore = function(self.page, "restoreSortState")
        guarded = restore.split("const header = document.getElementById('ztp-tbl')?.tHead?.rows[0]?.cells[ztp.column];\n", 1)[1]
        self.assertTrue(guarded.startswith("    if (header?.dataset.sortKind === ztp.kind)\n      sortZtpStatus(ztp.column, ztp.kind, ztp.direction, false);\n  }"), guarded[:200])
        self.assertEqual(1, restore.count("sortZtpStatus("))
        self.assertNotIn("saveSortState", restore)
        self.assertNotIn("storageSet", restore)
        sorter = function(self.page, "sortZtpStatus")
        gate = sorter.index("if (!header || !header.classList.contains('ztp-sortable')) return;")
        self.assertLess(gate, sorter.index("setAttribute('aria-sort'"))
        self.assertLess(gate, sorter.index("rows.sort("))
        self.assertIn("if (persist) saveSortState('ztp', column, type, directionName);", sorter)
        self.assertIn("\nrestoreSortState();\n", self.page)

    def test_restore_function_is_exactly_the_declared_header_admission(self):
        # 独审 S1：只看 if 条件或 header 行之后的文字，挡不住在分支里换一种写法把上界加回来
        # （如 `if (ztp.column > 15) return;`，还会顺带跳过四张链路表的恢复）。整段逐字比较；
        # 期望取自 TEST 9c9327d 的源码块（去掉 `&& ztp.column <= 15`）与指导 :182。v3.1.28 新增独立 SPX 链路排序。
        expected = (
            "function restoreSortState() {\n"
            "  const state = readSortState();\n"
            "  const ztp = state.ztp;\n"
            "  if (ztp && Number.isInteger(ztp.column)\n"
            "      && ztp.column >= 0\n"
            "      && ['text', 'ip', 'status', 'number'].includes(ztp.kind)\n"
            "      && ['ascending', 'descending'].includes(ztp.direction)) {\n"
            "    const header = document.getElementById('ztp-tbl')?.tHead?.rows[0]?.cells[ztp.column];\n"
            "    if (header?.dataset.sortKind === ztp.kind)\n"
            "      sortZtpStatus(ztp.column, ztp.kind, ztp.direction, false);\n"
            "  }\n"
            "  spx.restoreSort(state.spx);\n"
            "  spx_link.restoreSort(state.spx_link);\n"
            "  ibl.restoreSort(state.ibl);\n"
            "  nvl.restoreSort(state.nvl);\n"
            "}"
        )
        self.assertEqual(expected, function(self.page, "restoreSortState"))
        self.assertEqual(1, len(re.findall(r"^function restoreSortState\(", self.page, re.M)))

    def test_link_tables_restore_through_their_own_contexts(self):
        # spx/spx_link/ibl/nvl 四张表在 ZTP 之后各自恢复：上面逐字比较钉住四条调用且其前没有 return；
        # 这里钉住四个上下文在 restoreSortState 之前于顶层建立、并对外给出 restoreSort。
        restore_at = self.page.index("\nfunction restoreSortState() {\n")
        for prefix in ("spx", "spx_link", "ibl", "nvl"):
            with self.subTest(table=prefix):
                declaration = "\nconst " + prefix + " = makeCtx('" + prefix + "');\n"
                self.assertEqual(1, self.page.count(declaration))
                self.assertLess(self.page.index(declaration), restore_at)
        context = function(self.page, "makeCtx")
        exported = context.rsplit("\n  return {\n", 1)[1]
        self.assertIn("restoreSort", re.findall(r"\b\w+\b", exported.split("};", 1)[0]))
        self.assertIn("\n  function restoreSort(state) {\n", context)


if __name__ == "__main__":
    unittest.main()
