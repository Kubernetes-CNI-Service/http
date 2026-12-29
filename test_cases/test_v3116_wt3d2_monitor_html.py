#!/usr/bin/env python3
"""WT-3D2 independent direct & workflow contracts for `monitor/generate-monitor-html.py`.

Covers:
1. `H10NAME-9` (v3.1.11 §3.4): `align_with_inventory` (IB/NVL/UFM) and ETH main flow
   pre-align archive snapshots by same-network `device_identity.short_key` (and explicit
   `04-device-aliases.csv`), preserving FQDN CSV hostnames when archives hold short names,
   supporting cross-network shared `short_key`, and refusing ambiguous duplicates.
2. `PEER` & `LOCATION` (v3.1.11 §4.2 & §5): Header-aligned topology table stitching across
   new (`SU/POD`, `Expected_DstDevice_Alias`) and historical XLSX reports without backfilling
   from current `04-device-aliases.csv`, plus `SU/POD` natural sort order via
   `ztp.tools.p2p_standardize.natural_location_sort_key`.
3. `F19` + `C218` (v3.1.15 §2.2 item 2): `formatControlError(error)` alongside canonical
   control URLs and wired into all 10 frontend control alert functions (11 `catch` sites).
4. `BUG-04` (v3.1.15 §2.2 item 3, all 5 parsing fixes + mutation verification) & `BUG-08` #4
   (v3.1.16 §5.3 item 4, `/etc/ufm-release` surrounding single/double quote stripping).
"""

from __future__ import annotations

from datetime import datetime, timezone
from functools import partial
import hashlib
from html.parser import HTMLParser
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
for _candidate_path in (ROOT, ROOT / "tools"):
    if str(_candidate_path) not in sys.path:
        sys.path.insert(0, str(_candidate_path))

from ztp.tools import p2p_standardize as P2P_STD  # noqa: E402

PAGE_PATH = ROOT / "monitor/generate-monitor-html.py"
DOMAIN = "oob.example"
SEP = "#" * 52


def load_page_module(name: str = "wt3d2_monitor_html"):
    spec = importlib.util.spec_from_file_location(name, PAGE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    saved_path = list(sys.path)
    sys.modules[name] = module
    sys.path.insert(0, str(PAGE_PATH.parent))
    try:
        with mock.patch.dict(os.environ, {"MONITOR_TIMEZONE": "UTC"}):
            spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved_path
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


def _cmd_section(command: str, body: str) -> str:
    return f"\n{SEP}\n# Execute Command: {command}\n{SEP}\n{body}\n"


def _write_minimal_xlsx(path: Path, sheets: list[tuple[str, list[list[object]]]]) -> None:
    """Write a standard OOXML `.xlsx` file using stdlib `zipfile` (no external writer needed)."""

    def col_letters(idx: int) -> str:
        out = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            out = chr(65 + rem) + out
        return out

    def xml_escape(text: str) -> str:
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    content_types = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
        '  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
        '  <Default Extension="xml" ContentType="application/xml"/>',
        '  <Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
    ]
    wb_sheets = []
    wb_rels = []
    sheet_xmls: dict[str, str] = {}

    for sheet_idx, (sheet_name, rows) in enumerate(sheets, start=1):
        part_name = f"worksheets/sheet{sheet_idx}.xml"
        rel_id = f"rId{sheet_idx}"
        content_types.append(
            f'  <Override PartName="/xl/{part_name}" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
        wb_sheets.append(
            f'    <sheet name="{xml_escape(sheet_name)}" sheetId="{sheet_idx}" r:id="{rel_id}"/>'
        )
        wb_rels.append(
            f'  <Relationship Id="{rel_id}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="{part_name}"/>'
        )
        row_xml = []
        for r_idx, row in enumerate(rows, start=1):
            cells = []
            for c_idx, val in enumerate(row):
                ref = f"{col_letters(c_idx)}{r_idx}"
                if val is None or val == "":
                    cells.append(f'<c r="{ref}" t="inlineStr"><is><t></t></is></c>')
                elif isinstance(val, (int, float)) and not isinstance(val, bool):
                    cells.append(f'<c r="{ref}"><v>{val}</v></c>')
                else:
                    cells.append(
                        f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">'
                        f"{xml_escape(str(val))}</t></is></c>"
                    )
            row_xml.append(f'    <row r="{r_idx}">{"".join(cells)}</row>')
        sheet_xmls[f"xl/{part_name}"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
            f'  <sheetData>\n{chr(10).join(row_xml)}\n  </sheetData>\n'
            "</worksheet>\n"
        )

    content_types.append("</Types>")
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        '  <Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>\n'
        "</Relationships>\n"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">\n'
        f'  <sheets>\n{chr(10).join(wb_sheets)}\n  </sheets>\n'
        "</workbook>\n"
    )
    workbook_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        f"{chr(10).join(wb_rels)}\n"
        "</Relationships>\n"
    )

    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "\n".join(content_types))
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", workbook_rels_xml)
        for member_name, xml_body in sheet_xmls.items():
            zf.writestr(member_name, xml_body)


def _write_info_tar(tar_path: Path, batch_name: str, members: dict[str, str]) -> None:
    tar_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, "w:gz") as bundle:
        for filename, content in members.items():
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(f"{batch_name}/{filename}")
            info.size = len(raw)
            info.mtime = 1765958400
            bundle.addfile(info, io.BytesIO(raw))


class _TableHTMLParser(HTMLParser):
    """Extract rendered unified topology environment tables, category bars, headers, and row cells."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.env_banners: list[tuple[str, str]] = []
        self.tables: list[dict[str, object]] = []
        self.sections: list[dict[str, object]] = []
        self._in_env: Optional[str] = None
        self._env_buf: list[str] = []
        self._cur_table: Optional[dict[str, object]] = None
        self._cur_cat_map: dict[str, dict[str, object]] = {}
        self._in_thead = False
        self._in_tbody = False
        self._cur_tr_cat = ""
        self._cur_row: Optional[list[str]] = None
        self._cur_cell: Optional[list[str]] = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        attr_map = {k: (v or "") for k, v in attrs}
        cls = attr_map.get("class", "")
        if tag == "div" and "topo-environment" in cls.split():
            self._in_env = attr_map.get("data-environment", "")
            self._env_buf = []
        elif tag == "section" and "topo-section" in cls.split():
            self._cur_table = {
                "environment": attr_map.get("data-environment", ""),
                "headers": [],
                "cat_bars": [],
            }
            self.tables.append(self._cur_table)
            self._cur_cat_map = {}
        elif tag == "thead" and self._cur_table is not None:
            self._in_thead = True
        elif tag == "tbody" and self._cur_table is not None:
            self._in_tbody = True
        elif tag == "tr" and self._cur_table is not None:
            if self._in_thead and "topo-filter-row" not in cls.split():
                self._cur_row = []
                self._cur_tr_cat = "__thead__"
            elif self._in_tbody and "lst-cat" in cls.split():
                cat = attr_map.get("data-category", "")
                sec = {
                    "environment": self._cur_table["environment"],
                    "category": cat,
                    "collapsed": "collapsed" in cls.split(),
                    "headers": self._cur_table["headers"],
                    "rows": [],
                }
                self._cur_table["cat_bars"].append(cat)  # type: ignore[union-attr]
                self._cur_cat_map[cat] = sec
                self.sections.append(sec)
                self._cur_row = None
            elif self._in_tbody and "topo-row" in cls.split():
                self._cur_tr_cat = attr_map.get("data-category", "")
                self._cur_row = []
            else:
                self._cur_row = None
        elif tag in ("th", "td") and self._cur_row is not None:
            self._cur_cell = []

    def handle_data(self, data: str) -> None:
        if self._in_env is not None:
            self._env_buf.append(data)
        if self._cur_cell is not None:
            self._cur_cell.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "div" and self._in_env is not None:
            self.env_banners.append((self._in_env, "".join(self._env_buf).strip()))
            self._in_env = None
        elif tag in ("th", "td") and self._cur_cell is not None and self._cur_row is not None:
            self._cur_row.append("".join(self._cur_cell))
            self._cur_cell = None
        elif tag == "tr" and self._cur_row is not None and self._cur_table is not None:
            if self._in_thead and self._cur_tr_cat == "__thead__":
                self._cur_table["headers"] = self._cur_row
            elif self._in_tbody:
                sec = self._cur_cat_map.get(self._cur_tr_cat)
                if sec is not None:
                    sec["headers"] = self._cur_table["headers"]
                    sec["rows"].append(self._cur_row)  # type: ignore[union-attr]
            self._cur_row = None
        elif tag == "thead":
            self._in_thead = False
        elif tag == "tbody":
            self._in_tbody = False
        elif tag == "section":
            self._cur_table = None
            self._cur_cat_map = {}


class WT3D2Bug04AndBug08Tests(unittest.TestCase):
    """BUG-04 (5 parsing fixes + `_parse_dash_columns` + mutation check) & BUG-08 #4."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = load_page_module("wt3d2_bug04_page")

    def test_dash_column_slicer_preserves_blank_middle_and_multiword_cells(self) -> None:
        self.assertTrue(
            hasattr(self.page, "_parse_dash_columns"),
            "monitor/generate-monitor-html.py must define _parse_dash_columns(lines)",
        )
        lines = [
            "Component       HW Version  Model   Serial  State   Type",
            "--------------- ----------- ------- ------- ------- ------",
            "PSU1            A3          M1      S1      not ok  psu",
            "PSU2            N/A                         absent  psu",
        ]
        headers, rows = self.page._parse_dash_columns(lines)
        self.assertEqual(
            ["Component", "HW Version", "Model", "Serial", "State", "Type"],
            headers,
        )
        self.assertEqual(
            [
                ["PSU1", "A3", "M1", "S1", "not ok", "psu"],
                ["PSU2", "N/A", "", "", "absent", "psu"],
            ],
            rows,
        )

    def test_bug04_1_temperature_blank_crit_and_nonpositive_thresholds(self) -> None:
        # Sensor 1: blank Crit Temp, Max Temp 85.0, Min Temp 0.0, Cur Temp 40.0 -> t-ok
        # Sensor 2: blank Crit Temp AND blank Max Temp, Min Temp 0.0, Cur Temp 40.0 -> t-ok
        table = "\n".join([
            "Name                       Cur Temp (°C)  Crit Temp  Max Temp  Min Temp  State",
            "-------------------------  -------------  ---------  --------  --------  -----",
            "ASIC-Temp-Sensor           40.0                      85.0      0.0       ok",
            "PSU1-Temp-Sensor           40.0                                0.0       ok",
        ])
        details = self.page.parse_temp_table_details(table)
        self.assertEqual(2, len(details))

        asic, psu = details[0], details[1]
        self.assertEqual("ASIC-Temp-Sensor", asic["name"])
        self.assertEqual(40.0, asic["current"])
        self.assertIsNone(asic["critical"])
        self.assertEqual(85.0, asic["maximum"])
        self.assertEqual(0.0, asic["minimum"])
        self.assertEqual("ok", asic["state"])
        self.assertEqual("t-ok", self.page.temperature_status_class(asic))

        self.assertEqual("PSU1-Temp-Sensor", psu["name"])
        self.assertEqual(40.0, psu["current"])
        self.assertIsNone(psu["critical"])
        self.assertIsNone(psu["maximum"])
        self.assertEqual(0.0, psu["minimum"])
        self.assertEqual("ok", psu["state"])
        self.assertEqual("t-ok", self.page.temperature_status_class(psu))

        # Direct threshold guard: None / <= 0.0 critical or maximum never marks 40.0°C as crit/warn
        for bad_crit in (None, 0.0, -5.0, ""):
            for bad_max in (None, 0.0, -10.0, ""):
                with self.subTest(critical=bad_crit, maximum=bad_max):
                    cls_name = self.page.temperature_status_class({
                        "name": "Sensor",
                        "current": 40.0,
                        "critical": bad_crit,
                        "maximum": bad_max,
                        "state": "ok",
                    })
                    self.assertEqual("t-ok", cls_name)

        # Positive thresholds and bad hardware states still trigger warn/crit accurately
        self.assertEqual(
            "t-warn",
            self.page.temperature_status_class(
                {"name": "Sensor", "current": 86.0, "critical": None, "maximum": 85.0, "state": "ok"}
            ),
        )
        self.assertEqual(
            "t-crit",
            self.page.temperature_status_class(
                {"name": "Sensor", "current": 95.0, "critical": 90.0, "maximum": 85.0, "state": "ok"}
            ),
        )
        self.assertEqual(
            "t-crit",
            self.page.temperature_status_class(
                {"name": "Sensor", "current": 40.0, "critical": None, "maximum": None, "state": "critical"}
            ),
        )

        # End-to-end render_sw_list_row check
        sw = self.page.parse_info_file(
            "leaf01",
            "Switch Type: ETH (SN5600)\n"
            + _cmd_section("nv show platform environment temperature", table),
            family="ETH",
        )
        rendered_row = self.page.render_sw_list_row(sw, "eth")
        self.assertNotIn("t-crit", rendered_row)
        self.assertNotIn("t-warn", rendered_row)
        self.assertEqual(2, rendered_row.count('class="t-ok"'))

    def test_bug04_2_inventory_fixed_width_preserves_two_word_not_ok_and_empty_slots(self) -> None:
        explicit_table = "\n".join([
            "Component       HW Version  Model      Serial        State   Type",
            "--------------- ----------- ---------- ------------- ------- ------",
            "PSU1            A3          PWR-001    SER-PSU-0001  not ok  psu",
            "PSU2            A3          PWR-001    SER-PSU-0002  ok      psu",
            "FAN1/1          A1          FAN-001    SER-FAN-0001  not ok  fan",
            "FAN1/2          A1                                   ok      fan",
        ])
        parsed = self.page.parse_inventory(explicit_table)
        self.assertEqual(1, parsed["psu_ok"])
        self.assertEqual(1, parsed["psu_fail"])
        self.assertEqual(1, parsed["fan_ok"])
        self.assertEqual(1, parsed["fan_fail"])
        self.assertEqual(
            [
                {"name": "PSU1", "type": "psu", "state": "not ok"},
                {"name": "PSU2", "type": "psu", "state": "ok"},
                {"name": "FAN1/1", "type": "fan", "state": "not ok"},
                {"name": "FAN1/2", "type": "fan", "state": "ok"},
            ],
            parsed["inventory_components"],
        )

        unnamed_table = "\n".join([
            "          HW Version  Model      Serial        State   Type",
            "--------  ----------- ---------- ------------- ------- ------",
            "PSU1      A3          PWR-001    SER-PSU-0001  not ok  psu",
            "PSU2      A3          PWR-001    SER-PSU-0002  ok      psu",
        ])
        parsed_unnamed = self.page.parse_inventory(unnamed_table)
        self.assertEqual(1, parsed_unnamed["psu_ok"])
        self.assertEqual(1, parsed_unnamed["psu_fail"])
        self.assertEqual("not ok", parsed_unnamed["inventory_components"][0]["state"])

        sw = self.page.parse_info_file(
            "leaf01",
            "Switch Type: ETH (SN5600)\n"
            + _cmd_section("nv show platform inventory", explicit_table),
            family="ETH",
        )
        row_html = self.page.render_sw_list_row(sw, "eth")
        self.assertIn("PSU1 (not ok)", row_html)
        self.assertIn("FAN1/1 (not ok)", row_html)

    def test_bug04_3_eth_bgp_neighbor_blank_hostname_counted_in_total_and_mutation_check(self) -> None:
        bgp_table = "\n".join([
            "Neighbor        Hostname        AS          State        Up/Down Time  PfxRcvd",
            "--------------  --------------  ----------  -----------  ------------  -------",
            "swp51           spine01         4200081001  established  8d02h11m      120",
            "swp52                           4200081002  active       never         0",
            "192.0.2.2                       65002       connect      00:01:15      0",
        ])
        info_text = (
            "Switch Type: ETH (SN5600)\n"
            + _cmd_section("nv show vrf default router bgp neighbor", bgp_table)
        )
        parsed = self.page.parse_info_file("leaf01", info_text, family="ETH")
        self.assertEqual(1, parsed["bgp_established"])
        self.assertEqual(3, parsed["bgp_total"])

        row_html = self.page.render_sw_list_row(parsed, "eth")
        self.assertIn('<span class="i-warn">1/3</span>', row_html)
        self.assertIn("(2 down)", row_html)

        # Mutation flip check (.15 §2.3): disabling _parse_dash_columns MUST fail to count
        # blank-Hostname Down neighbors (confirming fixed-width slicing is load-bearing).
        with mock.patch.object(self.page, "_parse_dash_columns", return_value=([], [])):
            degraded = self.page.parse_info_file("leaf01", info_text, family="ETH")
            self.assertNotEqual(3, degraded["bgp_total"])

    def test_bug04_4_dell_ufm_psu_deduplicates_by_entity_and_flags_any_fault_row(self) -> None:
        healthy_sdr = "\n".join([
            "PS Redundancy    | 77h | ok  |  7.1 | Fully Redundant",
            "PS1 Status       | C8h | ok  | 10.1 | Presence detected",
            "PS2 Status       | C9h | ok  | 10.2 | Presence detected",
            "PS1 Input Power  | 79h | ok  | 10.1 | 144 Watts",
            "PS2 Input Power  | 7Ah | ok  | 10.2 | 136 Watts",
        ])
        healthy_text = (
            "Device:       ufm01.oob.example\n"
            "Server Type:  UFM\n"
            "Collect Time: 2026-12-17 08:00:00\n"
            + _cmd_section("ipmitool sdr type 'Power Supply'", healthy_sdr)
            + _cmd_section("systemctl is-active ufm-enterprise", "active")
        )
        healthy = self.page.parse_ufm_info_file(
            "ufm01.oob.example",
            healthy_text,
            datetime(2026, 12, 17, 8, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(2, healthy["psu_ok"])
        self.assertEqual(0, healthy["psu_fail"])
        psu_components = [c for c in healthy["inventory_components"] if c["type"] == "psu"]
        self.assertEqual(
            [
                {"type": "psu", "name": "PSU1", "state": "ok"},
                {"type": "psu", "name": "PSU2", "state": "ok"},
            ],
            psu_components,
        )
        self.assertEqual("ok", healthy["health"])

        # Faulty PSU2: row 1 shows AC lost / cr, row 2 shows 0 Watts / ok -> still 1 failed PSU2!
        faulty_sdr = "\n".join([
            "PS Redundancy    | 77h | cr  |  7.1 | Redundancy Lost",
            "PS1 Status       | C8h | ok  | 10.1 | Presence detected",
            "PS1 Input Power  | 79h | ok  | 10.1 | 280 Watts",
            "PS2 Input Power  | 7Ah | ok  | 10.2 | 0 Watts",
            "PS2 Status       | C9h | cr  | 10.2 | Presence detected, Power Supply AC lost",
        ])
        faulty_text = (
            "Device:       ufm01.oob.example\n"
            "Server Type:  UFM\n"
            "Collect Time: 2026-12-17 08:00:00\n"
            + _cmd_section("ipmitool sdr type 'Power Supply'", faulty_sdr)
            + _cmd_section("systemctl is-active ufm-enterprise", "active")
        )
        faulty = self.page.parse_ufm_info_file(
            "ufm01.oob.example",
            faulty_text,
            datetime(2026, 12, 17, 8, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(1, faulty["psu_ok"])
        self.assertEqual(1, faulty["psu_fail"])
        faulty_psus = [c for c in faulty["inventory_components"] if c["type"] == "psu"]
        self.assertEqual(2, len(faulty_psus))
        self.assertEqual({"type": "psu", "name": "PSU1", "state": "ok"}, faulty_psus[0])
        self.assertEqual("PSU2", faulty_psus[1]["name"])
        self.assertIn("AC lost", faulty_psus[1]["state"])
        self.assertEqual("warning", faulty["health"])

    def test_bug04_5_extract_nvlink_group_supports_hyphenated_nvsw_and_nvl_sw(self) -> None:
        cases = (
            ("pod1-nvsw01", ("nv-group-pod1", "pod1")),
            ("pod1-nvsw-01", ("nv-group-pod1", "pod1")),
            ("pod1-nvsw_02", ("nv-group-pod1", "pod1")),
            ("pod1-nvl-sw01", ("nv-group-pod1", "pod1")),
            ("pod1-nvl-sw-02", ("nv-group-pod1", "pod1")),
            ("pod1-nvlsw03", ("nv-group-pod1", "pod1")),
            (f"SU2-pod10-nvl_sw_04.{DOMAIN}", ("nv-group-su2-pod10", "SU2-pod10")),
        )
        for hostname, expected in cases:
            with self.subTest(hostname=hostname):
                self.assertEqual(expected, self.page.extract_nvlink_group(hostname))

        for ungrouped in ("nvsw01", "nvsw-01", "nvl-sw01", "nvl-sw-01", "---nvsw01"):
            with self.subTest(ungrouped=ungrouped):
                self.assertIsNone(self.page.extract_nvlink_group(ungrouped))

        devices = [
            {"hostname": "pod10-nvl-sw-01", "sw_type": "NVL"},
            {"hostname": "pod2-nvsw-01", "sw_type": "NVL"},
        ]
        self.assertEqual(
            [("nv-group-pod2", "pod2"), ("nv-group-pod10", "pod10")],
            self.page.switch_status_categories("nvl", devices),
        )

    def test_bug08_4_ufm_release_strips_surrounding_single_and_double_quotes(self) -> None:
        quoted_text = (
            "Device:       ufm01.oob.example\n"
            "Server Type:  UFM\n"
            "Collect Time: 2026-12-17 08:00:00\n"
            + _cmd_section(
                "cat /etc/ufm-release",
                'UFM_OS="26.07.24-9"\nUFM_APPLIANCE="2.6.1-5"\nUFM_ENTERPRISE=\'6.26.1-5\'\n',
            )
            + _cmd_section("systemctl is-active ufm-enterprise", "active")
        )
        parsed = self.page.parse_ufm_info_file(
            "ufm01.oob.example",
            quoted_text,
            datetime(2026, 12, 17, 8, 0, tzinfo=timezone.utc),
        )
        self.assertEqual("2.6.1-5", parsed["version"])
        self.assertEqual("UFM_APPLIANCE", parsed["version_source"])
        cmp_res = self.page.compare_switch_versions(parsed, "ib", {"ufm": {"sw": "2.6.1-5"}})
        self.assertEqual("same", cmp_res["states"].get("sw"))
        self.assertEqual([], cmp_res["diff"])

        # Empty quoted UFM_APPLIANCE="" must strip to "" and fall through to UFM_ENTERPRISE
        empty_appliance_text = (
            "Device:       ufm02.oob.example\n"
            "Server Type:  UFM\n"
            "Collect Time: 2026-12-17 08:00:00\n"
            + _cmd_section(
                "cat /etc/ufm-release",
                'UFM_APPLIANCE=""\nUFM_ENTERPRISE="6.26.1-5"\n',
            )
            + _cmd_section("systemctl is-active ufm-enterprise", "active")
        )
        parsed_ent = self.page.parse_ufm_info_file(
            "ufm02.oob.example",
            empty_appliance_text,
            datetime(2026, 12, 17, 8, 0, tzinfo=timezone.utc),
        )
        self.assertEqual("6.26.1-5", parsed_ent["version"])
        self.assertEqual("UFM_ENTERPRISE", parsed_ent["version_source"])


class WT3D2H10Name9AlignmentTests(unittest.TestCase):
    """H10NAME-9 (v3.1.11 §3.4): short archive + FQDN CSV alignment across IB/NVL/UFM/ETH."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = load_page_module("wt3d2_h10name9_page")

    def setUp(self) -> None:
        self.logs: list[str] = []
        patcher = mock.patch.object(self.page, "log", self.logs.append)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.page._NAME_WARNINGS.clear()

    def test_h10name9_align_with_inventory_preserves_short_archive_for_fqdn_csv(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt3d2-align-") as tmp:
            root = Path(tmp)
            csv_path = root / "02-devices_config.csv"
            csv_path.write_text(
                "hostname,type,template,eth0_ip,eth0_mac\n"
                f"sw01.eth.{DOMAIN},eth,tan-leaf,192.0.2.11,02:00:00:00:01:01\n"
                f"sw01.ib.{DOMAIN},ib,NA,192.0.2.21,02:00:00:00:02:01\n"
                f"ib-leaf01.{DOMAIN},ib,NA,192.0.2.22,02:00:00:00:02:02\n"
                f"ib-spine01.{DOMAIN},ib,NA,192.0.2.23,02:00:00:00:02:03\n"
                f"pod1-nvsw-01.{DOMAIN},nvl,NA,192.0.2.31,02:00:00:00:03:01\n"
                f"ufm01.{DOMAIN},server_ufm,NA,192.0.2.41,02:00:00:00:04:01\n",
                encoding="utf-8",
            )
            # Archive holds short names ("sw01", "ib-leaf01") + retired "retired-ib99"
            ib_collected = [
                self.page.parse_info_file(
                    "sw01",
                    "Switch Type: IB (QM9790)\n" + _cmd_section("nv show system health", "status  OK"),
                    family="IB",
                ),
                self.page.parse_info_file(
                    "ib-leaf01",
                    "Switch Type: IB (QM9790)\n" + _cmd_section("nv show system health", "status  OK"),
                    family="IB",
                ),
                self.page.parse_info_file(
                    "retired-ib99",
                    "Switch Type: IB (QM9790)\n" + _cmd_section("nv show system health", "status  OK"),
                    family="IB",
                ),
            ]
            aligned_ib = self.page.align_with_inventory(
                ib_collected, csv_path, {"ib"}, "IB", "IB", "2026-12-17 08:00:00"
            )
            by_host = {item["hostname"]: item for item in aligned_ib}
            self.assertEqual(
                {f"sw01.ib.{DOMAIN}", f"ib-leaf01.{DOMAIN}", f"ib-spine01.{DOMAIN}"},
                set(by_host),
            )
            self.assertEqual("ok", by_host[f"sw01.ib.{DOMAIN}"]["health"])
            self.assertEqual("ok", by_host[f"ib-leaf01.{DOMAIN}"]["health"])
            self.assertEqual("missing", by_host[f"ib-spine01.{DOMAIN}"]["health"])

            # NVL short-name archive aligns with FQDN CSV
            nvl_collected = [
                self.page.parse_info_file(
                    "pod1-nvsw-01",
                    "Switch Type: NVLINK (MNV5000)\n"
                    + _cmd_section("nv show system health", "status  OK"),
                    family="NVL",
                )
            ]
            aligned_nvl = self.page.align_with_inventory(
                nvl_collected, csv_path, {"nvl"}, "NVL", "NV", "2026-12-17 08:00:00"
            )
            self.assertEqual(1, len(aligned_nvl))
            self.assertEqual(f"pod1-nvsw-01.{DOMAIN}", aligned_nvl[0]["hostname"])
            self.assertEqual("ok", aligned_nvl[0]["health"])

            # UFM short-name archive aligns with FQDN CSV
            ufm_collected = [
                self.page.parse_ufm_info_file(
                    "ufm01",
                    "Device: ufm01\nServer Type: UFM\n"
                    + _cmd_section("hostname", "ufm01")
                    + _cmd_section("systemctl is-active ufm-enterprise", "active"),
                )
            ]
            aligned_ufm = self.page.align_with_inventory(
                ufm_collected,
                csv_path,
                {"server_ufm"},
                "UFM",
                "UFM",
                "2026-12-17 08:00:00",
                device_kind="ufm",
            )
            self.assertEqual(1, len(aligned_ufm))
            self.assertEqual(f"ufm01.{DOMAIN}", aligned_ufm[0]["hostname"])
            self.assertEqual("ok", aligned_ufm[0]["health"])

            # Ambiguous duplicate snapshots sharing one short name are NEVER guessed (I-007 rule 5 / S3)
            self.page._NAME_WARNINGS.clear()
            dup_snapshots = [
                self.page.parse_info_file(
                    "ib-leaf01.a.example",
                    "Switch Type: IB (QM9790)\n" + _cmd_section("nv show system health", "status  OK"),
                    family="IB",
                ),
                self.page.parse_info_file(
                    "ib-leaf01.b.example",
                    "Switch Type: IB (QM9790)\n" + _cmd_section("nv show system health", "status  OK"),
                    family="IB",
                ),
            ]
            aligned_dup = self.page.align_with_inventory(
                dup_snapshots, csv_path, {"ib"}, "IB", "IB", "2026-12-17 08:00:00"
            )
            dup_by_host = {item["hostname"]: item for item in aligned_dup}
            self.assertEqual("missing", dup_by_host[f"ib-leaf01.{DOMAIN}"]["health"])

    def test_h10name9_eth_main_flow_aligns_fqdn_csv_with_short_archive_and_cross_network_short_key(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="wt3d2-eth-flow-") as tmp:
            root = Path(tmp)
            empty = root / "empty"
            empty.mkdir()
            eth_info_dir = root / "eth-info"
            ib_info_dir = root / "ib-info"
            nv_info_dir = root / "nvsw-info"
            devices_csv = root / "02-devices_config.csv"
            devices_csv.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                f"tan-leaf01.{DOMAIN},eth,tan-leaf,192.0.2.11,24,192.0.2.254,02:00:00:00:01:11\n"
                f"tan-leaf02.{DOMAIN},eth,tan-leaf,192.0.2.12,24,192.0.2.254,02:00:00:00:01:12\n"
                f"sw01.eth.{DOMAIN},eth,oob-leaf,192.0.2.13,24,192.0.2.254,02:00:00:00:01:13\n"
                f"air-site-tan-leaf01.sim.{DOMAIN},air,tan-leaf,192.0.2.51,24,192.0.2.254,02:00:00:00:01:51\n"
                f"sw01.ib.{DOMAIN},ib,NA,192.0.2.21,24,192.0.2.254,02:00:00:00:02:21\n"
                f"pod1-nvl-sw-01.{DOMAIN},nvl,NA,192.0.2.31,24,192.0.2.254,02:00:00:00:03:31\n",
                encoding="utf-8",
            )
            eth_ok = (
                "Switch Type: ETH (SN5600)\nCollect Time: 2026-12-17 08:00:00\n"
                + _cmd_section("nv show system health", "status  OK")
            )
            _write_info_tar(
                eth_info_dir / "20261217-0800-prod.tar.gz",
                "20261217-0800-prod",
                {
                    "tan-leaf01.info": eth_ok,
                    "sw01.info": eth_ok,
                    "retired-eth99.info": eth_ok,
                },
            )
            _write_info_tar(
                eth_info_dir / "20261217-0800-air.tar.gz",
                "20261217-0800-air",
                {
                    "air-site-tan-leaf01.info": eth_ok,
                },
            )
            _write_info_tar(
                ib_info_dir / "20261217-0800.tar.gz",
                "20261217-0800",
                {
                    "sw01.info": (
                        "Switch Type: IB (QM9790)\nCollect Time: 2026-12-17 08:00:00\n"
                        + _cmd_section("nv show system health", "status  OK")
                    ),
                },
            )
            _write_info_tar(
                nv_info_dir / "20261217-0800.tar.gz",
                "20261217-0800",
                {
                    "pod1-nvl-sw-01.info": (
                        "Switch Type: NVLINK (MNV5000)\nCollect Time: 2026-12-17 08:00:00\n"
                        + _cmd_section("nv show system health", "status  OK")
                    ),
                },
            )

            out_html = root / "monitor.html"
            page_lock = partial(self.page.generation_lock, root / ".generate-monitor-html.lock")
            with mock.patch.object(self.page, "load_dynamic_air_inventory", return_value=[]), \
                    mock.patch.multiple(
                        self.page,
                        generation_lock=page_lock,
                        DEVICES_CSV=devices_csv,
                        ETH_LOG=devices_csv,
                        IB_LOG=devices_csv,
                        NV_LOG=devices_csv,
                        ETH_INFO_DIR=eth_info_dir,
                        SPX_LINK_DIR=empty,
                        IB_INFO_DIR=ib_info_dir,
                        IBL_LINK_DIR=empty,
                        UFM_INFO_DIR=empty,
                        NV_INFO_DIR=nv_info_dir,
                        NVL_LINK_DIR=empty,
                        P2P_OUTPUT_DIR=empty,
                        ZTP_STATUS_DIR=empty,
                        OUTPUT=out_html,
                    ):
                self.page.main("all", convert_p2p=False)

            rendered = out_html.read_text(encoding="utf-8")
            self.assertNotIn("retired-eth99", rendered)
            for ok_host in (
                f"tan-leaf01.{DOMAIN}",
                f"sw01.eth.{DOMAIN}",
                f"air-site-tan-leaf01.sim.{DOMAIN}",
                f"sw01.ib.{DOMAIN}",
                f"pod1-nvl-sw-01.{DOMAIN}",
            ):
                with self.subTest(ok_host=ok_host):
                    match = re.search(
                        r'<tr class="lst-row"[^>]*data-hostname="'
                        + re.escape(ok_host)
                        + r'"[^>]*>.*?</tr>',
                        rendered,
                        re.DOTALL,
                    )
                    self.assertIsNotNone(match, f"{ok_host} must render as a collected row, not missing")
                    self.assertIn('data-bucket="ok"', match.group(0))
                    self.assertIn("collect-ok", match.group(0))

            miss_match = re.search(
                r'<tr class="lst-row lst-row-miss"[^>]*data-hostname="'
                + re.escape(f"tan-leaf02.{DOMAIN}")
                + r'"[^>]*>',
                rendered,
            )
            self.assertIsNotNone(miss_match, "uncollected tan-leaf02 FQDN must render as missing")

    def test_h10name9_mini_release_air_targets_short_key_and_explicit_aliases(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="wt3d2-mini-", dir=os.environ.get("HTTP_TEST_OWNED_ROOT") or None
        ) as tmp:
            project = Path(tmp).resolve() / "site"
            output = project / "99-output-ztp"
            private_dir = project / ".load-inventory-mini01"
            output.mkdir(parents=True, exist_ok=True)
            private_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(private_dir, 0o700)

            source_csv = project / "02-devices_config.csv"
            source_csv.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                f"prod-leaf01.{DOMAIN},eth,tan-leaf,192.0.2.11,24,192.0.2.254,02:00:00:00:01:11\n"
                f"AIR-Picked.{DOMAIN}.,air,tan-leaf,192.0.2.21,24,192.0.2.254,02:00:00:00:02:21\n"
                f"AIR-Stray.{DOMAIN}.,air,tan-leaf,192.0.2.22,24,192.0.2.254,02:00:00:00:02:22\n",
                encoding="utf-8",
            )
            effective_csv = private_dir / "02-devices_config.csv"
            effective_csv.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                f"prod-leaf01.{DOMAIN},eth,tan-leaf,192.0.2.11,24,192.0.2.254,02:00:00:00:01:11\n"
                f"AIR-Picked.{DOMAIN}.,air,tan-leaf,192.0.2.21,24,192.0.2.254,02:00:00:00:02:21\n"
                f"AIR-Stray.{DOMAIN}.,air,tan-leaf,192.0.2.22,24,192.0.2.254,02:00:00:00:02:22\n",
                encoding="utf-8",
            )
            os.chmod(effective_csv, 0o600)

            (project / "04-device-aliases.csv").write_text(
                "P2P Device Name,Alias\n"
                f"prod-leaf01.{DOMAIN},rack1-prod-leaf01-alt\n",
                encoding="utf-8",
            )
            global_path = project / "01-global.yaml"
            global_path.write_bytes(
                b"common:\n  mgmt:\n    dhcp-server:\n      status: disabled\n  timezone: UTC\n"
            )
            subnet_path = project / "02-dhcp-subnet_config.csv"
            subnet_path.write_bytes(b"shared_network,subnet\noob,192.0.2.0\n")
            workbook = project / "site-p2p.xlsx"
            with zipfile.ZipFile(workbook, "w") as zf:
                zf.writestr("xl/workbook.xml", "<workbook/>")
            (project / "p2p.xlsx").symlink_to(workbook.name)

            air_json = project / "p2p-air.json"
            air_json.write_text(
                json.dumps(
                    {
                        "content": {
                            "nodes": {
                                f"AIR-Baseline.{DOMAIN}": {
                                    "os": "cumulus-vx-5.11.0",
                                    "management_interfaces": {
                                        "eth0": {"mac_address": "02:00:00:00:02:29"}
                                    },
                                },
                                f"AIR-Unselected.{DOMAIN}": {
                                    "os": "cumulus-vx-5.11.0",
                                    "management_interfaces": {
                                        "eth0": {"mac_address": "02:00:00:00:02:30"}
                                    },
                                },
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

            def _sha256(p: Path) -> str:
                return hashlib.sha256(p.read_bytes()).hexdigest()

            parent: dict[str, object] = {
                "schema_version": 2,
                "validation": "passed",
                "project": project.name,
                "deployment_scope": "all",
                "switch_scope": "all",
                "dhcp_status": "disabled",
                "generated_at": "2026-12-17T00:00:00+00:00",
                "inputs": {
                    "devices": _sha256(source_csv),
                    "global": _sha256(global_path),
                    "subnet": _sha256(subnet_path),
                    "p2p": _sha256(workbook),
                },
                "input_paths": {
                    "devices": source_csv.name,
                    "global": global_path.name,
                    "subnet": subnet_path.name,
                    "p2p": workbook.name,
                },
                "generated_inputs": {
                    "effective_devices": {
                        "path": f"{private_dir.name}/{effective_csv.name}",
                        "sha256": _sha256(effective_csv),
                    }
                },
                "input_sources": {},
                "components": {},
                "inventory": [
                    {
                        "hostname": f"prod-leaf01.{DOMAIN}",
                        "type": "eth",
                        "eth0_mac": "02:00:00:00:01:11",
                    },
                    {
                        "hostname": f"AIR-Picked.{DOMAIN}.",
                        "type": "air",
                        "eth0_mac": "02:00:00:00:02:21",
                    },
                    {
                        "hostname": f"AIR-Baseline.{DOMAIN}",
                        "type": "air",
                        "eth0_mac": "02:00:00:00:02:29",
                    },
                ],
            }
            rel_keys = (
                "project", "deployment_scope", "switch_scope", "dhcp_status",
                "inputs", "input_sources", "components", "inventory", "generated_inputs",
            )
            parent["release_id"] = hashlib.sha256(
                json.dumps(
                    {k: parent[k] for k in rel_keys},
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()[:20]
            (output / "current-release.json").write_text(
                json.dumps(parent) + "\n", encoding="utf-8"
            )

            with mock.patch.multiple(
                self.page,
                DEVICES_CSV=source_csv,
                ACTIVE_AIR_JSON=air_json,
            ):
                inv = self.page.load_ztp_inventory(source_csv)
                self.assertEqual(
                    {f"prod-leaf01.{DOMAIN}", f"air-picked.{DOMAIN}."},
                    set(inv),
                )
                hosts = self.page.read_host_csv(source_csv, {"eth", "air"})
                self.assertEqual(
                    [f"prod-leaf01.{DOMAIN}", f"AIR-Picked.{DOMAIN}."],
                    hosts,
                )
                dyn = self.page.load_dynamic_air_inventory(source_csv)
                self.assertEqual(
                    [f"AIR-Baseline.{DOMAIN}"],
                    [item["hostname"] for item in dyn],
                )
                # Explicit 04-device-aliases.csv resolves rack1-prod-leaf01-alt -> prod-leaf01.oob.example
                aligned = self.page.align_with_inventory(
                    [
                        self.page.parse_info_file(
                            "rack1-prod-leaf01-alt",
                            "Switch Type: ETH (SN5600)\n"
                            + _cmd_section("nv show system health", "status  OK"),
                            family="ETH",
                        )
                    ],
                    source_csv,
                    {"eth"},
                    "ETH",
                    "ETH",
                    "2026-12-17 08:00:00",
                )
                self.assertEqual(1, len(aligned))
                self.assertEqual(f"prod-leaf01.{DOMAIN}", aligned[0]["hostname"])
                self.assertEqual("ok", aligned[0]["health"])


class WT3D2TopologyStitchingAndLocationSortTests(unittest.TestCase):
    """PEER header-aligned stitching (.11 §4.2) & LOCATION SU/POD natural sort (.11 §5)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = load_page_module("wt3d2_topology_page")

    def test_topology_header_aligned_stitching_never_backfills_historical_reports(self) -> None:
        old_eth_headers = [
            "Link Type", "Status", "Device A", "Interface A", "A Oper",
            "A Remote Host", "A Remote Port", "Expected Device B", "Expected Interface B",
            "B Oper", "B Remote Host", "B Remote Port", "Detail", "Source Ref",
        ]
        new_eth_headers = [
            "SU/POD", "Link Type", "Status", "Device A", "Interface A", "A Oper",
            "A Remote Host", "A Remote Port", "Expected Device B", "Expected_DstDevice_Alias",
            "Expected Interface B", "B Oper", "B Remote Host", "B Remote Port", "Detail", "Source Ref",
        ]
        old_undef_headers = [
            "Device", "Interface", "Oper Status", "LLDP Remote Host", "LLDP Remote Port", "Detail",
        ]
        new_undef_headers = [
            "SU/POD", "Device", "Interface", "Oper Status",
            "LLDP Remote Host", "LLDP Remote Port", "Detail",
        ]

        # Test both directions:
        # Direction 1: AIR report is NEW (16 cols), Production report is OLD historical (14 cols)
        # Direction 2: AIR report is OLD historical (14 cols), Production report is NEW (16 cols)
        for air_is_new in (True, False):
            with self.subTest(air_is_new=air_is_new), tempfile.TemporaryDirectory(
                prefix="wt3d2-topo-"
            ) as tmp:
                root = Path(tmp)
                p2p_dir = root / "99-output-p2p"
                p2p_dir.mkdir()
                # Present a live 04-device-aliases.csv with FORBIDDEN_BACKFILL_ALIAS to prove
                # historical reports are NEVER backfilled from current 04-device-aliases.csv!
                aliases_csv = root / "04-device-aliases.csv"
                aliases_csv.write_text(
                    "P2P Device Name,Alias\n"
                    "spine01,FORBIDDEN_BACKFILL_ALIAS\n"
                    "air-spine01,FORBIDDEN_BACKFILL_AIR_ALIAS\n",
                    encoding="utf-8",
                )

                air_xlsx = p2p_dir / "20261217-0800-air-ethernet-topology-validation.xlsx"
                prod_xlsx = p2p_dir / "20261101-0800-prod-ethernet-topology-validation.xlsx"

                if air_is_new:
                    _write_minimal_xlsx(
                        air_xlsx,
                        [
                            ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"]]),
                            (
                                "Matching_Links",
                                [
                                    new_eth_headers,
                                    [
                                        "SU2", "SW-SW", "CONFIRMED_BOTH_SIDE", "air-leaf02", "swp1",
                                        "up", "air-spine01", "swp2", "air-spine01", "AIR-SP1-ALT",
                                        "swp2", "up", "air-leaf02", "swp1", "ok", "DOT:10",
                                    ],
                                ],
                            ),
                            ("Miswired_Links", [new_eth_headers]),
                            ("Missing_Links", [new_eth_headers]),
                            (
                                "Undefined_Links",
                                [
                                    new_undef_headers,
                                    ["SU1", "air-leaf01", "swp9", "up", "air-extra", "swp1", "extra"],
                                ],
                            ),
                        ],
                    )
                    _write_minimal_xlsx(
                        prod_xlsx,
                        [
                            ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"]]),
                            (
                                "Matching_Links",
                                [
                                    old_eth_headers,
                                    [
                                        "SW-SW", "CONFIRMED_BOTH_SIDE", "leaf01", "swp1",
                                        "up", "spine01", "swp1", "spine01", "swp1",
                                        "up", "leaf01", "swp1", "legacy-ok", "DOT:20",
                                    ],
                                ],
                            ),
                            ("Miswired_Links", [old_eth_headers]),
                            ("Missing_Links", [old_eth_headers]),
                            (
                                "Undefined_Links",
                                [
                                    old_undef_headers,
                                    ["leaf01", "swp10", "up", "rogue01", "eth0", "legacy-undef"],
                                ],
                            ),
                        ],
                    )
                else:
                    _write_minimal_xlsx(
                        air_xlsx,
                        [
                            ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"]]),
                            (
                                "Matching_Links",
                                [
                                    old_eth_headers,
                                    [
                                        "SW-SW", "CONFIRMED_BOTH_SIDE", "air-leaf01", "swp1",
                                        "up", "air-spine01", "swp1", "air-spine01", "swp1",
                                        "up", "air-leaf01", "swp1", "legacy-air-ok", "DOT:11",
                                    ],
                                ],
                            ),
                            ("Miswired_Links", [old_eth_headers]),
                            ("Missing_Links", [old_eth_headers]),
                            ("Undefined_Links", [old_undef_headers]),
                        ],
                    )
                    _write_minimal_xlsx(
                        prod_xlsx,
                        [
                            ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"]]),
                            (
                                "Matching_Links",
                                [
                                    new_eth_headers,
                                    [
                                        "SU2", "SW-SW", "CONFIRMED_BOTH_SIDE", "leaf02", "swp1",
                                        "up", "spine01", "swp2", "spine01", "PROD-SP1-ALT",
                                        "swp2", "up", "leaf02", "swp1", "new-prod-ok", "DOT:22",
                                    ],
                                ],
                            ),
                            ("Miswired_Links", [new_eth_headers]),
                            ("Missing_Links", [new_eth_headers]),
                            ("Undefined_Links", [new_undef_headers]),
                        ],
                    )

                with mock.patch.multiple(
                    self.page,
                    BASE_DIR=root,
                    DEVICES_CSV=root / "02-devices_config.csv",
                    P2P_OUTPUT_DIR=p2p_dir,
                ):
                    merged = self.page.load_topology_validation(p2p_dir, "ethernet", scope="all")
                    panel_html = self.page.render_topology_panel(merged, "etop", "Ethernet")

                self.assertNotIn("FORBIDDEN_BACKFILL_ALIAS", panel_html)
                self.assertNotIn("FORBIDDEN_BACKFILL_AIR_ALIAS", panel_html)

                matching_sec = next(s for s in merged["sections"] if s["label"] == "Matching")
                undef_sec = next(s for s in merged["sections"] if s["label"] == "Undefined")
                self.assertEqual(new_eth_headers, matching_sec["headers"])
                self.assertEqual(new_undef_headers, undef_sec["headers"])
                self.assertNotIn("Expected_DstDevice_Alias", undef_sec["headers"])

                # R25-33: Rendered HTML projects all 5 categories into ONE unified 19-col ETH single table per env
                expected_eth_19 = [
                    "ID", "Category", "SU/POD", "Link_Type",
                    "SrcDevice", "SrcPort", "SrcOper",
                    "Expected_DstDevice", "Expected_DstDevice_Alias", "Expected_DstPort",
                    "Actual_DstDevice", "Actual_DstPort",
                    "B_Oper", "B_Remote_Host", "B_Remote_Port",
                    "Detail", "Fix_Group", "Suggested_Action", "Source-Ref",
                ]
                dom = _TableHTMLParser()
                dom.feed(panel_html)
                self.assertEqual(2, len(dom.tables))
                for t_blk in dom.tables:
                    self.assertEqual(expected_eth_19, t_blk["headers"])
                    self.assertEqual(
                        ["matching", "loose_matching", "miswired", "down", "undefined"],
                        t_blk["cat_bars"],
                    )

                matching_tables = [s for s in dom.sections if s["category"] == "matching"]
                self.assertEqual(2, len(matching_tables))  # AIR block + Production block
                air_tbl, prod_tbl = matching_tables[0], matching_tables[1]
                self.assertTrue(air_tbl["collapsed"])
                self.assertTrue(prod_tbl["collapsed"])
                hidx = {h: i for i, h in enumerate(expected_eth_19)}

                if air_is_new:
                    # AIR row is new (has SU2 and AIR-SP1-ALT); Prod row is historical ("-" for both, NEVER backfilled!)
                    self.assertEqual("SU2", air_tbl["rows"][0][hidx["SU/POD"]])
                    self.assertEqual("AIR-SP1-ALT", air_tbl["rows"][0][hidx["Expected_DstDevice_Alias"]])
                    self.assertEqual("DOT:10", air_tbl["rows"][0][hidx["Source-Ref"]])

                    self.assertEqual("-", prod_tbl["rows"][0][hidx["SU/POD"]])
                    self.assertEqual("SW-SW", prod_tbl["rows"][0][hidx["Link_Type"]])
                    self.assertEqual("spine01", prod_tbl["rows"][0][hidx["Expected_DstDevice"]])
                    self.assertEqual("-", prod_tbl["rows"][0][hidx["Expected_DstDevice_Alias"]])
                    self.assertEqual("swp1", prod_tbl["rows"][0][hidx["Expected_DstPort"]])
                    self.assertEqual("legacy-ok", prod_tbl["rows"][0][hidx["Detail"]])
                    self.assertEqual("DOT:20", prod_tbl["rows"][0][hidx["Source-Ref"]])
                else:
                    # AIR row is historical ("-" for SU/POD and Expected_DstDevice_Alias); Prod row is new!
                    self.assertEqual("-", air_tbl["rows"][0][hidx["SU/POD"]])
                    self.assertEqual("SW-SW", air_tbl["rows"][0][hidx["Link_Type"]])
                    self.assertEqual("air-spine01", air_tbl["rows"][0][hidx["Expected_DstDevice"]])
                    self.assertEqual("-", air_tbl["rows"][0][hidx["Expected_DstDevice_Alias"]])
                    self.assertEqual("swp1", air_tbl["rows"][0][hidx["Expected_DstPort"]])
                    self.assertEqual("DOT:11", air_tbl["rows"][0][hidx["Source-Ref"]])

                    self.assertEqual("SU2", prod_tbl["rows"][0][hidx["SU/POD"]])
                    self.assertEqual("PROD-SP1-ALT", prod_tbl["rows"][0][hidx["Expected_DstDevice_Alias"]])
                    self.assertEqual("DOT:22", prod_tbl["rows"][0][hidx["Source-Ref"]])

        # Also verify InfiniBand (DstDevice / Expected_DstDevice) unified 17-col single-table projection
        old_ib_match = ["Status", "SrcDevice", "SrcPort", "DstDevice", "DstPort", "Detail"]
        new_ib_match = [
            "SU/POD", "Status", "SrcDevice", "SrcPort",
            "DstDevice", "Expected_DstDevice_Alias", "DstPort", "Detail",
        ]
        old_ib_miswired = [
            "Status", "SrcDevice", "SrcPort", "Expected_DstDevice",
            "Expected_DstPort", "Actual_DstDevice", "Actual_DstPort", "Detail",
        ]
        new_ib_miswired = [
            "SU/POD", "Status", "SrcDevice", "SrcPort", "Expected_DstDevice",
            "Expected_DstDevice_Alias", "Expected_DstPort", "Actual_DstDevice", "Actual_DstPort", "Detail",
        ]
        expected_ib_17 = [
            "ID", "Category", "SU/POD",
            "SrcDevice", "SrcPort_Alias", "SrcPort", "SrcOper",
            "Expected_DstDevice", "Expected_DstDevice_Alias", "Expected_DstPort_Alias", "Expected_DstPort",
            "Actual_DstDevice", "Actual_DstPort",
            "Detail", "Fix_Group", "Suggested_Action", "Source-Ref",
        ]
        with tempfile.TemporaryDirectory(prefix="wt3d2-ib-topo-") as tmp:
            root = Path(tmp)
            p2p_dir = root / "99-output-p2p"
            p2p_dir.mkdir()
            (root / "04-device-aliases.csv").write_text(
                "P2P Device Name,Alias\nib-sp01,FORBIDDEN_IB_BACKFILL\n",
                encoding="utf-8",
            )
            _write_minimal_xlsx(
                p2p_dir / "20261217-0800-air-infiniband-topology-validation.xlsx",
                [
                    ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"]]),
                    ("Matching_Links", [new_ib_match, ["SU1", "OK", "air-ib-l1", "P1", "air-ib-sp1", "AIR-IB-ALT", "P1", "ok"]]),
                    ("Miswired_Links", [new_ib_miswired, ["SU1", "MISWIRED", "air-ib-l1", "P2", "air-ib-sp1", "AIR-IB-ALT", "P2", "air-ib-sp2", "P2", "wrong"]]),
                    ("Missing_Links", [new_ib_miswired]),
                    ("Undefined_Links", [["SU/POD", "Device", "Port", "Detail"]]),
                ],
            )
            _write_minimal_xlsx(
                p2p_dir / "20261101-0800-prod-infiniband-topology-validation.xlsx",
                [
                    ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"]]),
                    ("Matching_Links", [old_ib_match, ["OK", "ib-l1", "P1", "ib-sp01", "P1", "legacy-ib-ok"]]),
                    ("Miswired_Links", [old_ib_miswired, ["MISWIRED", "ib-l1", "P2", "ib-sp01", "P2", "ib-sp02", "P2", "legacy-wrong"]]),
                    ("Missing_Links", [old_ib_miswired]),
                    ("Undefined_Links", [["Device", "Port", "Detail"]]),
                ],
            )
            with mock.patch.multiple(self.page, BASE_DIR=root, P2P_OUTPUT_DIR=p2p_dir):
                ib_merged = self.page.load_topology_validation(p2p_dir, "infiniband", scope="all")
                ib_html = self.page.render_topology_panel(ib_merged, "itop", "InfiniBand")
            self.assertNotIn("FORBIDDEN_IB_BACKFILL", ib_html)
            ib_dom = _TableHTMLParser()
            ib_dom.feed(ib_html)
            for t_blk in ib_dom.tables:
                self.assertEqual(expected_ib_17, t_blk["headers"])
            ib_match_tbls = [s for s in ib_dom.sections if s["category"] == "matching"]
            self.assertEqual(
                ["-", "Matching", "-", "ib-l1", "-", "P1", "-", "ib-sp01", "-", "-", "P1", "ib-sp01", "P1", "legacy-ib-ok", "-", "-", "-"],
                ib_match_tbls[1]["rows"][0],
            )
            ib_mis_tbls = [s for s in ib_dom.sections if s["category"] == "miswired"]
            self.assertEqual(
                ["-", "Miswired", "-", "ib-l1", "-", "P2", "-", "ib-sp01", "-", "-", "P2", "ib-sp02", "P2", "legacy-wrong", "-", "-", "-"],
                ib_mis_tbls[1]["rows"][0],
            )

    def test_topology_su_pod_natural_location_sort_order(self) -> None:
        headers = [
            "SU/POD", "Link Type", "Status", "Device A", "Interface A",
            "Expected Device B", "Expected_DstDevice_Alias", "Expected Interface B",
        ]
        unsorted_rows = [
            ["AIR", "SW-SW", "DOWN", "oob-sw01", "swp1", "oob-sw02", "", "swp1"],
            ["Core", "SW-SW", "DOWN", "core-sw01", "swp1", "spine01", "SP1", "swp1"],
            ["POD10", "SW-SW", "DOWN", "pod10-leaf01", "swp1", "spine01", "", "swp10"],
            ["SU10", "SW-SW", "DOWN", "su10-leaf01", "swp1", "spine01", "", "swp10"],
            ["POD2", "SW-SW", "DOWN", "pod2-leaf01", "swp1", "spine01", "", "swp2"],
            ["SU2", "SW-SW", "DOWN", "su2-leaf01", "swp1", "spine01", "", "swp2"],
            ["POD1", "SW-SW", "DOWN", "pod1-leaf01", "swp1", "spine01", "", "swp1"],
            ["SU1", "SW-SW", "DOWN", "su1-leaf01", "swp1", "spine01", "", "swp1"],
            ["Core", "SW-SW", "DOWN", "air-core01", "swp1", "air-spine01", "", "swp1"],
            ["SU10", "SW-SW", "DOWN", "air-su10-leaf01", "swp1", "air-spine01", "", "swp10"],
            ["SU2", "SW-SW", "DOWN", "air-su2-leaf01", "swp1", "air-spine01", "", "swp2"],
        ]
        expected_pairs = [
            # AIR partition first (is_air=True -> air_rank=0 in natural_location_sort_key)
            ("SU2", "air-su2-leaf01"),
            ("SU10", "air-su10-leaf01"),
            ("Core", "air-core01"),
            # Production partition: SU1 < SU2 < SU10 < POD1 < POD2 < POD10 < Core < AIR (tail)
            ("SU1", "su1-leaf01"),
            ("SU2", "su2-leaf01"),
            ("SU10", "su10-leaf01"),
            ("POD1", "pod1-leaf01"),
            ("POD2", "pod2-leaf01"),
            ("POD10", "pod10-leaf01"),
            ("Core", "core-sw01"),
            ("AIR", "oob-sw01"),
        ]

        # 1) Legacy workbook (`Missing_Links`) maps compatibly to logical `Down` with identical natural sort:
        with tempfile.TemporaryDirectory(prefix="wt3d2-sort-legacy-") as tmp:
            xlsx_path = Path(tmp) / "20261217-0900-ethernet-topology-validation.xlsx"
            _write_minimal_xlsx(
                xlsx_path,
                [
                    ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"]]),
                    ("Matching_Links", [headers]),
                    ("Miswired_Links", [headers]),
                    ("Missing_Links", [headers, *unsorted_rows]),
                    ("Undefined_Links", [["SU/POD", "Device", "Interface"]]),
                ],
            )
            loaded = self.page.load_topology_report(xlsx_path, network="ethernet")
            self.assertTrue(loaded["legacy_unsplit_loose"])
            self.assertTrue(loaded["legacy_missing_sheet"])
            down_sec = next(s for s in loaded["sections"] if s["label"] == "Down")
            actual_pairs = [(r[0], r[3]) for r in down_sec["rows"]]
            self.assertEqual(expected_pairs, actual_pairs)

            prod_locations = [loc for loc, dev in actual_pairs if not dev.startswith("air-")]
            self.assertEqual(
                sorted(prod_locations, key=lambda loc: P2P_STD.natural_location_sort_key(loc)),
                prod_locations,
            )

            val = self.page.load_topology_validation(Path(tmp), "ethernet", scope="all")
            panel_html = self.page.render_topology_panel(val, "etop", "Ethernet")
            dom = _TableHTMLParser()
            dom.feed(panel_html)
            down_tables = [s for s in dom.sections if s["category"] == "down"]
            self.assertEqual(2, len(down_tables))
            su_col = dom.tables[0]["headers"].index("SU/POD")  # type: ignore[union-attr]
            self.assertEqual(["SU2", "SU10", "Core"], [r[su_col] for r in down_tables[0]["rows"]])
            self.assertEqual(
                ["SU1", "SU2", "SU10", "POD1", "POD2", "POD10", "Core", "AIR"],
                [r[su_col] for r in down_tables[1]["rows"]],
            )

        # 2) New v3.1.25 workbook (`Down_Links` + `Loose_Matching_Links`) preserves fixed 5-category order,
        #    raw `scout` placeholder in `Actual_DstDevice`, and 100% link ID & row count conservation:
        with tempfile.TemporaryDirectory(prefix="wt3d2-sort-v3125-") as tmp_new:
            new_headers = [
                "ID", "SU/POD", "Link Type", "Status", "Device A", "Interface A", "A Oper",
                "Expected Device B", "Expected_DstDevice_Alias", "Expected Interface B",
                "A Remote Host", "A Remote Port", "B Oper", "B Remote Host", "B Remote Port",
                "Detail", "Source Ref",
            ]
            xlsx_new = Path(tmp_new) / "20261225-0900-ethernet-topology-validation.xlsx"
            down_with_id = [
                [f"1000{idx:02d}", r[0], r[1], r[2], r[3], r[4], "down", r[5], r[6], r[7], "", "", "", "", "", "CONFIRMED_DOWN", f"DOT:{idx}"]
                for idx, r in enumerate(unsorted_rows, 1)
            ]
            _write_minimal_xlsx(
                xlsx_new,
                [
                    ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"]]),
                    ("Matching_Links", [new_headers]),
                    (
                        "Loose_Matching_Links",
                        [
                            new_headers,
                            [
                                "100901", "SU1", "SW-HOST", "LOOSE_HOST_MAC", "oob-leaf01", "swp1", "up",
                                "gpu-node01", "R01-N01", "lom", "scout", "eth0", "", "", "",
                                "LOOSE_HOST_MAC(oem:aa:bb:cc:dd:ee:01->lom)", "DOT:901",
                            ],
                        ],
                    ),
                    ("Miswired_Links", [new_headers]),
                    ("Down_Links", [new_headers, *down_with_id]),
                    ("Undefined_Links", [["ID", "SU/POD", "Device", "Interface"]]),
                ],
            )
            loaded_new = self.page.load_topology_report(xlsx_new, network="ethernet")
            self.assertFalse(loaded_new["legacy_unsplit_loose"])
            self.assertEqual(
                ["Matching", "Loose_Matching", "Miswired", "Down", "Undefined"],
                [s["label"] for s in loaded_new["sections"]],
            )
            self.assertEqual(1, loaded_new["counts"]["Loose_Matching"])
            self.assertEqual(len(unsorted_rows), loaded_new["counts"]["Down"])
            val_new = self.page.load_topology_validation(Path(tmp_new), "ethernet", scope="all")
            panel_new = self.page.render_topology_panel(val_new, "etop", "Ethernet")
            self.assertIn("Loose Match 1", panel_new)
            self.assertNotIn("toggleTopologyChip", panel_new)
            dom_new = _TableHTMLParser()
            dom_new.feed(panel_new)
            prod_loose = [s for s in dom_new.sections if s["environment"] == "production" and s["category"] == "loose_matching"][0]
            self.assertTrue(prod_loose["collapsed"])
            hmap_n = {h: i for i, h in enumerate(prod_loose["headers"])}  # type: ignore[arg-type]
            self.assertEqual("100901", prod_loose["rows"][0][hmap_n["ID"]])
            self.assertEqual("gpu-node01", prod_loose["rows"][0][hmap_n["Expected_DstDevice"]])
            self.assertEqual("scout", prod_loose["rows"][0][hmap_n["Actual_DstDevice"]])


class WT3D2FrontendControlErrorTests(unittest.TestCase):
    """F19 + C218 (.15 §2.2 item 2): `formatControlError` and all 10 control functions."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = load_page_module("wt3d2_f19_page")
        stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
        cls.rendered_html = cls.page.build_html(
            {}, "", 0, "", "", 0, {}, [],
            "", "", stats, None, 0,
            "", "", stats, None, 0,
            "", "", 0, [],
            "", "", stats, None, 0,
            {}, {}, {}, {},
            {"available": False, "counts": {}, "environment_updates": {}, "devices": []},
        )

    def test_format_control_error_defined_beside_control_urls_and_wired_to_all_ten_functions(
        self,
    ) -> None:
        html = self.rendered_html
        url_idx = html.index("const MANUAL_ZTP_URL = '/monitor/control/manual-ztp';")
        helper_idx = html.index("function formatControlError(error)")
        self.assertGreater(helper_idx, url_idx)
        self.assertLess(helper_idx - url_idx, 300)

        # Required C218 + F19 guidance strings inside formatControlError
        helper_block = html[helper_idx : html.index("\n}\n", helper_idx) + 3]
        self.assertIn("error instanceof TypeError", helper_block)
        self.assertIn("HTTP response was interrupted and submission status is unknown", helper_block)
        self.assertIn(
            "invalid Host header|same-origin POST is required|cross-site control request rejected",
            helper_block,
        )
        self.assertIn("['127.0.0.1', 'localhost', '[::1]']", helper_block)
        self.assertIn("Plain SSH -L supports literal 127.0.0.1 and any valid local port", helper_block)
        self.assertIn("Host/Origin match that exact local address/port", helper_block)
        self.assertIn("localhost, IPv6, or other 127.x addresses are excluded", helper_block)

        # Verify all 10 required functions (11 catch alert sites, since confirmManualPreview has 2)
        expected_alert_counts = (
            ("toggleZtpMonitor", 1),
            ("requestSwitchCollection", 1),
            ("requestYamlBackup", 1),
            ("requestContinuousCollectionStart", 1),
            ("requestContinuousBackupStart", 1),
            ("toggleContinuousCollection", 1),
            ("toggleContinuousBackup", 1),
            ("requestTimeSync", 1),
            ("confirmManualPreview", 2),
            ("requestManualOperation", 1),
        )
        for func_name, expected_calls in expected_alert_counts:
            with self.subTest(function=func_name):
                marker = f"async function {func_name}("
                self.assertIn(marker, html)
                func_body = html.split(marker, 1)[1].split("\n}\n", 1)[0]
                alerts = re.findall(r"window\.alert\([^\n;]+\)", func_body)
                formatted_alerts = [a for a in alerts if "formatControlError(error)" in a]
                self.assertEqual(
                    expected_calls,
                    len(formatted_alerts),
                    f"{func_name} must wire {expected_calls} catch alert(s) to formatControlError(error), got {alerts}",
                )
                self.assertNotIn("${error.message || error}", func_body)

    def test_format_control_error_runtime_behavior_across_hosts_and_errors(self) -> None:
        node_bin = shutil.which("node")
        if node_bin is None:
            for candidate in ("/opt/homebrew/bin/node", "/usr/local/bin/node"):
                if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                    node_bin = candidate
                    break
        if node_bin is None:
            return

        html = self.rendered_html
        helper_idx = html.index("function formatControlError(error)")
        helper_js = html[helper_idx : html.index("\n}\n", helper_idx) + 3]
        driver = (
            "global.window = { location: { hostname: '' } };\n"
            + helper_js
            + """
const out = {};
window.location.hostname = '192.0.2.40';
out.transport_service_ip = formatControlError(new TypeError('Failed to fetch'));
out.origin_service_ip = formatControlError(new Error('same-origin POST is required'));

for (const host of ['127.0.0.1', 'localhost', '[::1]', 'LOCALHOST']) {
  window.location.hostname = host;
  out['origin_' + host] = formatControlError(new Error('invalid Host header'));
  out['transport_' + host] = formatControlError(new TypeError('network down'));
}
console.log(JSON.stringify(out));
"""
        )
        proc = subprocess.run(
            [node_bin, "-e", driver],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        results = json.loads(proc.stdout)
        self.assertIn("HTTP response was interrupted and submission status is unknown", results["transport_service_ip"])
        self.assertNotIn("Plain SSH -L", results["transport_service_ip"])
        self.assertEqual("same-origin POST is required", results["origin_service_ip"])

        for host in ("127.0.0.1", "localhost", "[::1]", "LOCALHOST"):
            with self.subTest(host=host):
                msg = results[f"origin_{host}"]
                self.assertIn("invalid Host header", msg)
                self.assertIn("Plain SSH -L supports literal 127.0.0.1 and any valid local port", msg)
                self.assertIn("localhost, IPv6, or other 127.x addresses are excluded", msg)
                # Transport failure on loopback warns about unknown commit, not origin denial
                t_msg = results[f"transport_{host}"]
                self.assertIn("HTTP response was interrupted and submission status is unknown", t_msg)
                self.assertNotIn("Same-origin security check rejected this request", t_msg)


if __name__ == "__main__":
    unittest.main()
