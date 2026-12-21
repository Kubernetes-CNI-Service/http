"""Independent status metadata and real report/worker/CGI/page contracts.

Canonical tests use Python. Actual generated-JS update/sort evidence is a
separate offline diagnostic, not an implicit Node/browser/daemon dependency.

Ported from TEST 88ba39a (C229, v3.1.8 WP-1). ``ConfigSyncSwapGuideTests`` pins
指导 :183「configSyncCell 同步写 sortKind='status'、sortValue=String(ZTP_SORT_STATUS_RANK[badge])、
sortMissing='false'；JS 侧常量由 Python ZTP_SORT_STATUS_RANK json.dumps 注入」 and :185「两行徽标
交换后排序与首渲染一致」: the generated update statements are applied, as a DOM ``dataset`` overlay,
to the first-render cell attributes, and must give exactly the first-render attributes of the new badge.
"""
from __future__ import annotations

from html.parser import HTMLParser
import itertools
import json
from pathlib import Path
import re
import stat
import tempfile
import unittest
from unittest import mock

from test_cases.module_loader import load_script
from test_cases.test_ztp_sort_restore_headers import function, produce_page

ROOT = Path(__file__).resolve().parents[1]
RANK = {"failed": 0, "warning": 1, "running": 2, "pending": 3, "unknown": 4, "skipped": 5, "not_applicable": 6, "success": 7}
# The five badges the live config-sync updater can show (TEST 88ba39a message, C229).
LIVE_BADGES = ("unknown", "running", "success", "failed", "pending")


class Cells(HTMLParser):
    def __init__(self):
        super().__init__()
        self.active = False
        self.hostname = ""
        self.config = {}
        self.first = {}

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if not self.first:
            self.first = values
        if tag == "table" and values.get("id") == "ztp-tbl":
            self.active = True
        if self.active and tag == "tr":
            self.hostname = values.get("data-hostname", "")
        if self.active and tag == "td" and values.get("data-config-sync") == "status":
            self.config[self.hostname] = values

    def handle_endtag(self, tag):
        if tag == "tr":
            self.hostname = ""
        if self.active and tag == "table":
            self.active = False


def config_update_block(page):
    body = function(page, "renderManualZtpControl")
    return body.split("if (configSyncCell) {", 1)[1].split("\n    }", 1)[0]


class ConfigSyncTypedSortTests(unittest.TestCase):
    def setUp(self):
        # The private fixture lives under the run's own TMPDIR, not in the source tree.
        self.temporary = tempfile.TemporaryDirectory(prefix="config-sync-sort-")
        self.addCleanup(self.temporary.cleanup)
        self.private = Path(self.temporary.name)
        self.page, self.published, self.observed, self.report = produce_page(self.private)
        self.html = load_script("config_sync_sort_html", ROOT / "monitor/generate-monitor-html.py")

    def test_python_status_formatter_preserves_all_ranks_and_unknown_not_missing(self):
        declaration = re.search(r"^const ZTP_SORT_STATUS_RANK = (\{[^\n]+\});$", self.page, re.MULTILINE)
        self.assertIsNotNone(declaration, "the live updater must share the independently fixed eight-rank contract")
        self.assertEqual(RANK, json.loads(declaration.group(1)))
        for status, rank in RANK.items():
            with self.subTest(status=status):
                parser = Cells()
                parser.feed("<td " + self.html._status_sort_attributes(status) + "></td>")
                self.assertEqual({"data-sort-kind": "status", "data-sort-value": str(rank), "data-sort-missing": "false", "data-sort-status": status}, parser.first)
        for invalid in (None, "", "SUCCESS", "invalid-status", "__proto__", "NaN", -1, True, {}):
            with self.subTest(invalid=repr(invalid)):
                parser = Cells()
                parser.feed("<td " + self.html._status_sort_attributes(invalid) + "></td>")
                self.assertEqual({"data-sort-kind": "status", "data-sort-value": "4", "data-sort-missing": "false", "data-sort-status": "unknown"}, parser.first)

    def test_live_config_sync_badge_updates_value_missing_and_status_together(self):
        block = config_update_block(self.page)
        self.assertIn("configSyncCell.dataset.sortStatus = badge;", block)
        self.assertRegex(block, r"configSyncCell\.dataset\.sortValue\s*=", "a visible new badge must not keep the initial pending rank")
        self.assertRegex(block, r"configSyncCell\.dataset\.sortMissing\s*=\s*['\"]false['\"]", "all existing badge outcomes are finite known status ranks")
        # Unknown identity and unsupported/missing worker state classification
        # are original contracts, not new admission or action semantics.
        self.assertIn("const badge = !manualEligible ? 'unknown'", block)
        self.assertIn("device?.state === 'config_sync_success' ? 'success'", block)
        self.assertIn("(device?.state === 'failed' && configSyncOperation) ? 'failed'", block)
        self.assertIn(": 'pending';", block)
        consumer = function(self.page, "cellSortValue")
        self.assertIn("if (!cell) return {kind: fallbackKind, value: '', missing: true};", consumer)
        self.assertIn("cell.dataset.sortMissing === 'true'", consumer)
        self.assertIn("raw === '' || raw === '-' || raw === '\\u2014' || raw.toLowerCase() === 'n/a'", consumer)
        self.assertIn("if (!Number.isFinite(numeric)) missing = true;", consumer)
        compare = function(self.page, "compareSortValues")
        self.assertIn("return left.missing ? 1 : -1;", compare)

    def test_real_report_worker_status_cgi_reader_and_page_share_sort_metadata(self):
        worker = load_script("config_sync_sort_worker", ROOT / "monitor/manual-ztp-worker.py")
        control = load_script("config_sync_sort_control", ROOT / "monitor/manual-ztp-control.cgi")
        status_dir = self.private / "manual-status"
        status_dir.mkdir(mode=0o700)
        status_file = status_dir / "manual-ztp.status.json"
        with mock.patch.multiple(worker, STATUS_DIR=status_dir, STATUS_FILE=status_file):
            worker.initialize_status("prod")
            for hostname, state in (("leaf2", "config_sync_success"), ("leaf10", "failed"), ("leaf20", "config_sync_running")):
                worker.write_device_status(hostname, state, scope="prod", operation="replace-config")
        self.assertEqual(0o644, stat.S_IMODE(status_file.stat().st_mode))
        with mock.patch.multiple(control, STATUS_FILE=status_file, REQUEST_FILE=status_dir / "absent-request.json"):
            status = control.status_with_queue()
        self.assertEqual("prod", status["scope"])
        self.assertEqual({"leaf2": "config_sync_success", "leaf10": "failed", "leaf20": "config_sync_running"}, {name: value["state"] for name, value in status["devices"].items()})
        self.assertEqual({"leaf2": "replace-config", "leaf10": "replace-config", "leaf20": "replace-config"}, {name: value["operation"] for name, value in status["devices"].items()})
        parser = Cells()
        parser.feed(self.page)
        self.assertEqual({"leaf2", "leaf10", "leaf20"}, set(parser.config))
        for hostname, values in parser.config.items():
            with self.subTest(hostname=hostname):
                self.assertEqual("status", values["data-sort-kind"])
                self.assertEqual("3", values["data-sort-value"])
                self.assertEqual("false", values["data-sort-missing"])
                self.assertEqual("pending", values["data-sort-status"])
        # The same actual generated update handler consumes the CGI shape in
        # the offline dynamic workflow; these source checks are not JS execution.
        block = config_update_block(self.page)
        self.assertRegex(block, r"configSyncCell\.dataset\.sortValue\s*=")
        self.assertRegex(block, r"configSyncCell\.dataset\.sortMissing\s*=")
        self.assertFalse((status_dir / "absent-request.json").exists())


_DATASET_NAMES = {"sortKind": "data-sort-kind", "sortValue": "data-sort-value",
                  "sortMissing": "data-sort-missing", "sortStatus": "data-sort-status"}


def live_dataset_writes(page):
    """The generated `configSyncCell.dataset.<name> = <expr>;` statements, in order.

    Only the right-hand sides this contract allows are evaluated; anything else is a
    test failure, never a guess. The rank table is the one the page itself declares.
    """
    block = config_update_block(page)
    declared = re.search(r"^const ZTP_SORT_STATUS_RANK = (\{[^\n]+\});$", page, re.MULTILINE)
    if declared is None:
        raise AssertionError("the page declares no ZTP_SORT_STATUS_RANK for the live updater")
    page_rank = json.loads(declared.group(1))
    writes = []
    for name, expression in re.findall(r"configSyncCell\.dataset\.(\w+)\s*=\s*([^;\n]+);", block):
        if name not in _DATASET_NAMES:
            raise AssertionError("unexpected live dataset write " + name)
        literal = re.fullmatch(r"'([^']*)'", expression)
        if expression == "badge":
            writes.append((name, lambda badge: badge))
        elif literal:
            writes.append((name, lambda badge, value=literal.group(1): value))
        elif expression == "String(ZTP_SORT_STATUS_RANK[badge])":
            writes.append((name, lambda badge: str(page_rank[badge]) if badge in page_rank else "undefined"))
        else:
            raise AssertionError("unsupported live dataset expression: " + expression)
    return writes


class ConfigSyncSwapGuideTests(unittest.TestCase):
    """指导 :183、:185：实时徽标更新后，单元格的排序数据与首渲染逐项相同。"""

    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory(prefix="config-sync-swap-guide-") as private:
            cls.page = produce_page(private)[0]
        cls.html = load_script("config_sync_swap_html", ROOT / "monitor/generate-monitor-html.py")

    def first_render(self, status):
        parser = Cells()
        parser.feed("<td " + self.html._status_sort_attributes(status) + "></td>")
        return {key: value for key, value in parser.first.items() if key.startswith("data-sort-")}

    def updated(self, before, badge):
        after = dict(before)
        for name, value in live_dataset_writes(self.page):
            after[_DATASET_NAMES[name]] = value(badge)
        return after

    def test_rank_table_is_injected_from_the_python_constant(self):
        # 指导 :183「JS 侧常量由 Python ZTP_SORT_STATUS_RANK json.dumps 注入」，键序固定。
        self.assertEqual(RANK, self.html.ZTP_SORT_STATUS_RANK)
        self.assertEqual(1, len(re.findall(r"^const ZTP_SORT_STATUS_RANK = ", self.page, re.MULTILINE)))
        self.assertIn("\nconst ZTP_SORT_STATUS_RANK = " + json.dumps(RANK, sort_keys=True) + ";\n", self.page)

    def test_every_live_badge_writes_exactly_its_first_render_sort_data(self):
        self.assertEqual(sorted(_DATASET_NAMES), sorted(name for name, _value in live_dataset_writes(self.page)))
        for start, badge in itertools.product(LIVE_BADGES, repeat=2):
            with self.subTest(start=start, badge=badge):
                self.assertEqual(self.first_render(badge), self.updated(self.first_render(start), badge))

    def test_two_rows_swapping_badges_sort_like_a_first_render(self):
        # cellSortValue 只读 sortKind/sortValue/sortMissing（有 sortValue 时不看文字），比较相等后按
        # 主机名；所以两行交换徽标后，四项 data-sort-* 与按新状态首渲染相同，排序结果就与首渲染一致。
        for left, right in itertools.permutations(LIVE_BADGES, 2):
            with self.subTest(left=left, right=right):
                rows = {"leaf2": self.first_render(left), "leaf10": self.first_render(right)}
                swapped = {"leaf2": self.updated(rows["leaf2"], right), "leaf10": self.updated(rows["leaf10"], left)}
                self.assertEqual({"leaf2": self.first_render(right), "leaf10": self.first_render(left)}, swapped)
                ascending = sorted(swapped, key=lambda host: int(swapped[host]["data-sort-value"]))
                self.assertEqual(sorted(("leaf2", "leaf10"), key=lambda host: RANK[{"leaf2": right, "leaf10": left}[host]]), ascending)
        consumer = function(self.page, "cellSortValue")
        self.assertEqual(
            ["sortKind", "sortValue", "sortValue", "sortMissing"],
            re.findall(r"cell\.dataset\.(\w+)", consumer),
        )

    def test_config_sync_cell_is_written_only_by_the_four_dataset_lines(self):
        # 独审 S2：上面的求值只认 `configSyncCell.dataset.X = …;`，且只看 if (configSyncCell) 块；
        # setAttribute('data-sort-…')、dataset[…]、块外再写一次都会漏过。这里在整个
        # renderManualZtpControl 上封闭：提到 configSyncCell 的行恰好是下面 7 行（4 条赋值逐字），
        # 函数里不出现别的排序属性写法。期望取自 TEST 88ba39a 与指导 :183。
        body = function(self.page, "renderManualZtpControl")
        self.assertEqual(
            [
                "    const configSyncCell = row?.querySelector('[data-config-sync=\"status\"]');",
                "    if (configSyncCell) {",
                "      configSyncCell.innerHTML = `<span class=\"ztp-state ztp-${badge}\">${label}</span>`;",
                "      configSyncCell.dataset.sortStatus = badge;",
                "      configSyncCell.dataset.sortKind = 'status';",
                "      configSyncCell.dataset.sortValue = String(ZTP_SORT_STATUS_RANK[badge]);",
                "      configSyncCell.dataset.sortMissing = 'false';",
            ],
            [line for line in body.splitlines() if "configSyncCell" in line],
        )
        for forbidden in ("data-sort-", "dataset[", "setAttribute(", "removeAttribute(", "toggleAttribute(",
                          "Object.assign(", "attributes"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, body)


if __name__ == "__main__":
    unittest.main()
