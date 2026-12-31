#!/usr/bin/env python3
"""WT-22-2A (`v3.1.22` Batch 2 `#16`–`#19`) direct & workflow tests for Monitor 5-in-1.

Covers:
1. `P7-1` Per-Family Column Picker:
   - 7 common fixed columns (`hostname`, `serial`, `model`, `sw_version`,
     `interfaces`, `health`, `collect`) never hideable; independent per-family
     `显示列` menu (`eth`, `ib`, `nvl`) with `localStorage` persistence and `恢复默认`.
2. `P7-2` & `P7-3` ASIC LID & NVSW New Metrics (`switch-status.py` + `generate-monitor-html.py`):
   - `nv show ib device` fixed-width column boundary parser (`NVLink-5 switch`
     multi-word Type, `SYSTEM` row skipped, valid `LID = 0` preserved without false fault).
   - Liquid-cooled NVSW without standalone PSU/Fan (`N/A` / `absent`) not flagged faulty.
   - `Leaking` (`nv show platform environment leakage`): dynamic sensors; all `ok` -> green `NO`;
     any != `ok` -> red `YES` + displayed health `NOT OK` (preserving raw `nv show system health`
     value & reason) + `switch-status.py` issue; missing section -> `未采集` without false alarm.
   - `NMX-C/T` (`nv config show` `cluster.state` + `nv show cluster apps running`):
     `Yes` / `No` / `—` (missing or contradictory).
   - `BMC` / `FPGA` / `ERoT` firmware columns: exact component match (`FPGA` vs `EROT-FPGA`),
     per-member expansion when `ERoT` members differ.
   - `P7-4` Browser-local manual reclassification for registered uncategorized devices.
3. `P8` NVSW Physical Location Grouping & Natural Sort:
   - `Data Hall -> Pod/SU -> Row -> Rack` active hierarchy, `Row 2` before `Row 10`,
     missing levels skipped without `"Unknown"` groups, unlocatable devices as ordinary rows.
4. `REQ16` Display-Layer Incremental Merge for `--devices` Partial Snapshots:
   - Merges most recent valid snapshot (preserving original collection timestamp) ONLY for
     unselected devices without mutating `.tar.gz` files; selected failed devices show
     `Offline`/`MISSING`; fleet-wide issues on unselected devices are never cleared.
5. `REQ17` Optical `Signal` (`H/N/L`) + `Bad Signal` Filter & `REQ18` Topology Columns
   + `REQ23` CLI (`--scope`, `--device-type`, `--project-dir`, hidden `--type` compat).
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
import hashlib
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
for _p in (ROOT, ROOT / "tools", ROOT / "monitor/tools"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

PAGE_SCRIPT = ROOT / "monitor/generate-monitor-html.py"
SWITCH_STATUS_SCRIPT = ROOT / "monitor/issue-tracker/switch-status.py"
TEMPLATES_DIR = ROOT / "monitor/templates"
SEP = "#" * 52


def _cmd_section(command: str, body: str) -> str:
    return f"\n{SEP}\n# Execute Command: {command}\n{SEP}\n{body}\n"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(name)
    saved_path = list(sys.path)
    sys.modules[name] = mod
    sys.path.insert(0, str(path.parent))
    try:
        with mock.patch.dict(os.environ, {"MONITOR_TIMEZONE": "UTC"}):
            spec.loader.exec_module(mod)
    finally:
        sys.path[:] = saved_path
        if prev is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = prev
    return mod


def _write_tar_gz(path: Path, batch: str, members: dict[str, str], *, mtime: int = 1764550800) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, content in sorted(members.items()):
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(name=f"{batch}/{name}")
            info.size = len(raw)
            info.mtime = mtime
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(raw))
    os.utime(path, (mtime, mtime))


def _write_minimal_xlsx(path: Path, sheets: list[tuple[str, list[list[object]]]]) -> None:
    def col_letters(idx: int) -> str:
        out, n = "", idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            out = chr(65 + rem) + out
        return out

    def esc(text: str) -> str:
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

    ctypes = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
        '  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
        '  <Default Extension="xml" ContentType="application/xml"/>',
        '  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
    ]
    wb_sheets, wb_rels, sheet_xmls = [], [], {}
    for idx, (sname, rows) in enumerate(sheets, start=1):
        part = f"worksheets/sheet{idx}.xml"
        ctypes.append(
            f'  <Override PartName="/xl/{part}" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
        wb_sheets.append(f'    <sheet name="{esc(sname)}" sheetId="{idx}" r:id="rId{idx}"/>')
        wb_rels.append(
            f'  <Relationship Id="rId{idx}" '
            f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="{part}"/>'
        )
        srows = []
        for r_idx, row in enumerate(rows, start=1):
            cells = "".join(
                f'<c r="{col_letters(c_idx)}{r_idx}" t="inlineStr"><is><t xml:space="preserve">{esc(str(v))}</t></is></c>'
                for c_idx, v in enumerate(row)
            )
            srows.append(f'<row r="{r_idx}">{cells}</row>')
        sheet_xmls[f"xl/{part}"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>" + "".join(srows) + "</sheetData></worksheet>"
        )
    ctypes.append("</Types>")
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "\n".join(ctypes))
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/></Relationships>',
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            "<sheets>" + "\n".join(wb_sheets) + "</sheets></workbook>",
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "\n".join(wb_rels) + "</Relationships>",
        )
        for arc, xml_body in sheet_xmls.items():
            zf.writestr(arc, xml_body)


def _extract_js_json_const(html_text: str, const_name: str) -> object:
    match = re.search(rf"^const {re.escape(const_name)} = (.+);$", html_text, flags=re.MULTILINE)
    if match is None:
        raise AssertionError(f"missing JS constant {const_name} in rendered HTML")
    return json.loads(match.group(1))


class _SimpleDomNode:
    def __init__(self, tag: str, attrs: dict[str, str], parent=None) -> None:
        self.tag, self.attrs, self.parent, self.children = tag, attrs, parent, []

    def classes(self) -> list[str]:
        return (self.attrs.get("class") or "").split()

    def text(self) -> str:
        return "".join(c if isinstance(c, str) else c.text() for c in self.children)

    def iter(self):
        for c in self.children:
            if isinstance(c, _SimpleDomNode):
                yield c
                yield from c.iter()

    def find_all(self, tag: str | None = None, cls: str | None = None, **attrs):
        return [
            n for n in self.iter()
            if (tag is None or n.tag == tag)
            and (cls is None or cls in n.classes())
            and all(n.attrs.get(k.replace("_", "-")) == v for k, v in attrs.items())
        ]


class _SimpleDomParser(HTMLParser):
    _VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = _SimpleDomNode("#root", {})
        self.cur = self.root

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = _SimpleDomNode(tag, {k: (v or "") for k, v in attrs}, self.cur)
        self.cur.children.append(node)
        if tag not in self._VOID:
            self.cur = node

    def handle_endtag(self, tag: str) -> None:
        node = self.cur
        while node is not self.root and node.tag != tag:
            node = node.parent
        if node is not self.root:
            self.cur = node.parent

    def handle_data(self, data: str) -> None:
        self.cur.children.append(data)


def _parse_dom(html_text: str) -> _SimpleDomNode:
    parser = _SimpleDomParser()
    parser.feed(html_text)
    parser.close()
    return parser.root


REAL_NVSW_FIRMWARE_TABLE = (
    "Name         Actual FW            Part Number                     FW Source\n"
    "-----------  -------------------  ------------------------------  ---------\n"
    "ASIC         35.2014.5112         920-9K33R-00MV-GS0_Ax           default  \n"
    "BIOS         0ACTV_00.01.020      N/A                             N/A      \n"
    "BMC          88.0002.1962         692-13809-4404-000              N/A      \n"
    "CPLD1        CPLD000420_REV0300   0x01a4                          N/A      \n"
    "CPLD2        CPLD000419_REV0500   0x01a3                          N/A      \n"
    "CPLD3        CPLD000418_REV0300   0x01a2                          N/A      \n"
    "EROT         01.04.0031.0000_n04  N/A                             N/A      \n"
    "EROT-ASIC1   01.04.0031.0000_n04  N/A                             N/A      \n"
    "EROT-ASIC2   01.04.0031.0000_n04  N/A                             N/A      \n"
    "EROT-BMC     01.04.0031.0000_n04  N/A                             N/A      \n"
    "EROT-CPU     01.04.0031.0000_n04  N/A                             N/A      \n"
    "EROT-FPGA    01.04.0031.0000_n04  N/A                             N/A      \n"
    "FPGA         0.24                 N/A                             N/A      \n"
    "SSD          CE00A474             Virtium VTPM24CEXI080-BM110006  N/A      \n"
    "transceiver  N/A                  N/A                             N/A      \n"
)

REAL_NVSW_IB_DEVICE_TABLE = (
    "Device  Type             IB Subnet           GUID                     LID\n"
    "------  ---------------  ------------------  -----------------------  ---\n"
    "ASIC1   NVLink-5 switch  infiniband-default  02:02:02:02:02:02:02:10  1  \n"
    "ASIC2   NVLink-5 switch  infiniband-default  02:02:02:02:02:02:02:20  4  \n"
    "SYSTEM                                       02:02:02:02:02:02:02:10     \n"
)


class P7ColumnPickerAndMetricsDirectTests(unittest.TestCase):
    """Direct contracts for `P7-1`..`P7-4` (`generate-monitor-html.py` + `switch-status.py` + `monitor_app.js`)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_module("v3122_p7_page", PAGE_SCRIPT)
        cls.sw_status = _load_module("v3122_p7_sw_status", SWITCH_STATUS_SCRIPT)

    def test_p7_1_per_family_columns_keep_seven_common_fixed_and_emit_independent_pickers(self) -> None:
        expected_fixed = ("hostname", "serial", "model", "sw_version", "interfaces", "health", "collect")
        self.assertEqual(7, len(expected_fixed))
        fam_cols = self.page.SWITCH_FAMILY_COLUMNS
        for fam in ("eth", "ib", "nvl"):
            with self.subTest(family=fam):
                specs = fam_cols[fam]
                fixed_keys = tuple(c["key"] for c in specs if c["fixed"])
                self.assertEqual(expected_fixed, fixed_keys)

        eth_sw = self.page.parse_info_file(
            "tan-leaf01", "Switch Type: ETH (SN5600)\n" + _cmd_section("nv show system health", "status  OK"), family="ETH"
        )
        eth_sw["template"] = "tan-leaf"
        ib_sw = self.page.parse_info_file(
            "ib-leaf01", "Switch Type: IB (QM3400)\n" + _cmd_section("nv show system health", "status  OK"), family="IB"
        )
        nv_sw = self.page.parse_info_file(
            "pod1-nvsw01", "Switch Type: NVLINK (N5500_LD)\n" + _cmd_section("nv show system health", "status  OK"), family="NVL"
        )
        empty_stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
        html = self.page.build_html(
            {}, "", 1, "", "", 1, {"production": [eth_sw]}, [ib_sw],
            "", "", empty_stats, None, 0,
            "", "", empty_stats, None, 0,
            "", "", 1, [nv_sw],
            "", "", empty_stats, None, 0,
            {}, {}, {}, {},
            {"available": False, "counts": {}, "environment_updates": {}, "devices": []},
        )
        dom = _parse_dom(html)
        pickers = dom.find_all("details", cls="sw-col-picker")
        self.assertEqual(["eth", "ib", "nvl"], [p.attrs.get("data-family") for p in pickers])
        for picker in pickers:
            self.assertIn("Columns", picker.find_all("summary")[0].text())
            reset_btns = picker.find_all("button", cls="sw-col-reset")
            self.assertEqual(1, len(reset_btns))
            self.assertIn("Reset", reset_btns[0].text())
            fixed_inputs = [
                inp for inp in picker.find_all("input")
                if inp.attrs.get("data-col") in expected_fixed
            ]
            self.assertEqual(7, len(fixed_inputs))
            for inp in fixed_inputs:
                self.assertIn("disabled", inp.attrs)
        col_meta = _extract_js_json_const(html, "SWITCH_FAMILY_COLUMNS")
        self.assertEqual({"eth", "spx", "ib", "nvl"}, set(col_meta.keys()))
        self.assertIn("network-monitor:switch-cols:", html)

    def _row_cells_by_key(self, row_html: str, family: str) -> dict:
        dom = _parse_dom(row_html)
        trs = dom.find_all("tr")
        self.assertEqual(1, len(trs))
        tds = [ch for ch in trs[0].children if getattr(ch, "tag", None) == "td"]
        specs = self.page.SWITCH_FAMILY_COLUMNS[family]
        self.assertEqual(len(specs), len(tds))
        return {str(col["key"]): tds[idx] for idx, col in enumerate(specs)}

    def test_p7_2_parse_ib_devices_handles_multiword_nvlink5_type_system_row_and_zero_lid(self) -> None:
        devs = self.page.parse_ib_devices(REAL_NVSW_IB_DEVICE_TABLE)
        self.assertEqual(
            [
                {
                    "device": "ASIC1",
                    "type": "NVLink-5 switch",
                    "subnet": "infiniband-default",
                    "guid": "02:02:02:02:02:02:02:10",
                    "lid": 1,
                },
                {
                    "device": "ASIC2",
                    "type": "NVLink-5 switch",
                    "subnet": "infiniband-default",
                    "guid": "02:02:02:02:02:02:02:20",
                    "lid": 4,
                },
            ],
            devs,
        )

        # Valid LID `0` must be preserved as integer `0` ("0 / 0") and NEVER cause false health/issue failure!
        zero_lid_table = (
            "Device  Type      IB Subnet           GUID                     LID\n"
            "------  --------  ------------------  -----------------------  ---\n"
            "ASIC1   Quantum3  infiniband-default  02:02:02:02:02:02:06:80  0  \n"
            "ASIC2   Quantum3  infiniband-default  02:02:02:02:02:02:06:A0  0  \n"
            "SYSTEM                                02:02:02:02:02:02:06:80     \n"
        )
        ib_sw = self.page.parse_info_file(
            "ib-leaf01",
            "Switch Type: IB (QM3400)\n"
            + _cmd_section("nv show system health", "status  OK")
            + _cmd_section("nv show ib device", zero_lid_table),
            family="IB",
        )
        self.assertEqual(2, ib_sw["ib_asic_count"])
        self.assertEqual("Quantum3", ib_sw["ib_asic_type"])
        self.assertEqual([0, 0], [d["lid"] for d in ib_sw["ib_devices"]])
        self.assertEqual("ok", self.page.switch_status_bucket(ib_sw))
        self.assertEqual([], self.sw_status.device_issues(ib_sw, ufm=False))

        ib_cells = self._row_cells_by_key(self.page.render_sw_list_row(ib_sw, "ib"), "ib")
        lid_cell = ib_cells["asic_lid"]
        self.assertIn("0 / 0", lid_cell.text())
        self.assertIn("02:02:02:02:02:02:06:80", lid_cell.text())

    def test_p7_3_liquid_cooled_nvsw_no_psu_fan_false_fault_and_firmware_bmc_fpga_erot(self) -> None:
        # Both absent PSU/FAN rows AND placeholder N/A/absent PSU/FAN rows on liquid-cooled NVSW:
        na_inv = (
            "Component  HW Version  Model               Serial         State   Type  \n"
            "---------  ----------  ------------------  -------------  ------  ------\n"
            "BMC        N/A         P3809               1321226020435  ok      bmc   \n"
            "SWITCH     A8          920-9K33R-00MV-GS0  MT2619606D3F   ok      switch\n"
            "PSU1       N/A         N/A                 N/A            N/A     psu   \n"
            "FAN1       N/A         N/A                 N/A            absent  fan   \n"
        )
        nv_sw = self.page.parse_info_file(
            "nvlsw-102-r02rack06-sw01",
            "Switch Type: NVLINK (N5500_LD)\n"
            + _cmd_section("nv show platform", "serial-number  MT2619606D3F\nsystem-type  N5500_LD")
            + _cmd_section("nv show platform inventory", na_inv)
            + _cmd_section("nv show platform firmware", REAL_NVSW_FIRMWARE_TABLE)
            + _cmd_section("nv show system health", "status  OK"),
            family="NVL",
        )
        self.assertEqual(0, nv_sw["psu_fail"])
        self.assertEqual(0, nv_sw["fan_fail"])
        self.assertEqual([], self.sw_status.device_issues(nv_sw, ufm=False))

        # Exact firmware component matching: FPGA ("0.24") != EROT-FPGA ("01.04.0031.0000_n04")!
        self.assertEqual("88.0002.1962", nv_sw["bmc_version"])
        self.assertEqual("0.24", nv_sw["fpga_version"])
        self.assertEqual("01.04.0031.0000_n04", nv_sw["erot_version"])

        # Diverging ERoT members expand per-member list!
        diverged_fw = REAL_NVSW_FIRMWARE_TABLE.replace(
            "EROT-FPGA    01.04.0031.0000_n04",
            "EROT-FPGA    01.04.0029.0000_n02",
        )
        nv_div = self.page.parse_info_file(
            "nvlsw-102-r02rack06-sw02",
            "Switch Type: NVLINK (N5500_LD)\n"
            + _cmd_section("nv show platform firmware", diverged_fw)
            + _cmd_section("nv show system health", "status  OK"),
            family="NVL",
        )
        row_cells = self._row_cells_by_key(self.page.render_sw_list_row(nv_div, "nvl"), "nvl")
        fpga_td = row_cells["fpga_version"]
        erot_td = row_cells["erot_version"]
        self.assertEqual("0.24", fpga_td.text().strip())
        erot_detail = erot_td.find_all("div", cls="erot-detail")[0]
        self.assertNotIn("hidden", erot_detail.attrs, "diverged ERoT members must expand automatically")
        self.assertIn("EROT-FPGA: 01.04.0029.0000_n02", erot_detail.text())
        self.assertIn("EROT-ASIC1: 01.04.0031.0000_n04", erot_detail.text())

    def test_p7_3_nvsw_leakage_dynamic_sensors_health_override_and_legacy_archive_uncollected(self) -> None:
        # 1) Legacy archive without leakage section -> 未采集, no false alarm!
        nv_legacy = self.page.parse_info_file(
            "pod1-nvsw01",
            "Switch Type: NVLINK (N5500_LD)\n" + _cmd_section("nv show system health", "status  OK\n\nHealth issues\n================\nNo Data"),
            family="NVL",
        )
        self.assertEqual("uncollected", nv_legacy["leakage_status"])
        self.assertEqual("ok", self.page.switch_status_bucket(nv_legacy))
        self.assertEqual([], self.sw_status.device_issues(nv_legacy, ufm=False))
        legacy_cells = self._row_cells_by_key(self.page.render_sw_list_row(nv_legacy, "nvl"), "nvl")
        self.assertEqual("Uncollected", legacy_cells["leaking"].text().strip())

        # 2) All 3 sensors ok -> green NO!
        leak_ok = "Name          State\n------------  -----\nleakage1      ok\nleakage2      ok\nleakage_rope  ok\n"
        nv_ok = self.page.parse_info_file(
            "pod1-nvsw02",
            "Switch Type: NVLINK (N5500_LD)\n"
            + _cmd_section("nv show system health", "status  OK")
            + _cmd_section("nv show platform environment leakage", leak_ok),
            family="NVL",
        )
        self.assertEqual("ok", nv_ok["leakage_status"])
        self.assertEqual(3, len(nv_ok["leakage_sensors"]))
        ok_cells = self._row_cells_by_key(self.page.render_sw_list_row(nv_ok, "nvl"), "nvl")
        self.assertEqual("NO", ok_cells["leaking"].text().strip())
        self.assertEqual("OK", ok_cells["health"].text().strip())

        # 3) 6 sensors with leakage2=leak while raw `nv show system health` still says `OK` (`No Data`):
        #    -> red YES, displayed health NOT OK, bucket="notok", raw health_raw="OK" & reason="No Data" preserved!
        leak_bad = (
            "Name           State\n"
            "-------------  -----\n"
            "leakage1       ok\n"
            "leakage2       leak\n"
            "leakage3       ok\n"
            "leakage4       ok\n"
            "leakage1_rope  ok\n"
            "leakage2_rope  leak\n"
        )
        nv_leak = self.page.parse_info_file(
            "pod1-nvsw03",
            "Switch Type: NVLINK (N5500_LD)\n"
            + _cmd_section("nv show system health", "status  OK\nstatus-led  green\n\nHealth issues\n================\nNo Data")
            + _cmd_section("nv show platform environment leakage", leak_bad),
            family="NVL",
        )
        self.assertEqual("leak", nv_leak["leakage_status"])
        self.assertEqual("ok", nv_leak["health"])
        self.assertEqual("OK", nv_leak["health_raw"])
        self.assertEqual("No Data", nv_leak["system_health_reason"])
        self.assertEqual("notok", self.page.switch_status_bucket(nv_leak))
        issues = self.sw_status.device_issues(nv_leak, ufm=False)
        self.assertTrue(any(i["kind"] == "leakage" for i in issues))

        before_copy = copy.deepcopy(nv_leak)
        leak_row_html = self.page.render_sw_list_row(nv_leak, "nvl")
        self.assertEqual(before_copy, nv_leak, "render_sw_list_row must never mutate raw device dict")
        leak_cells = self._row_cells_by_key(leak_row_html, "nvl")
        self.assertEqual("YES", leak_cells["leaking"].text().strip())
        health_td = leak_cells["health"]
        self.assertEqual("NOT OK", health_td.text().strip())
        self.assertIn("OK", health_td.attrs.get("title", ""))
        self.assertIn("No Data", health_td.attrs.get("title", ""))
        self.assertIn("leakage2", health_td.attrs.get("title", ""))

    def test_p7_3_nmx_ct_combines_nv_config_show_and_cluster_apps_running(self) -> None:
        cfg_enabled = "- header:\n    model: n5500\n- set:\n    cluster:\n      state: enabled\n"
        cfg_disabled = "- header:\n    model: n5500\n- set:\n    cluster:\n      state: disabled\n"
        cfg_unset = "- header:\n    model: n5500\n- set:\n    system:\n      ztp:\n        config-save: enabled\n"
        apps_running = (
            "Name            Status  Reason  Additional Information        \n"
            "--------------  ------  ------  ------------------------------\n"
            "nmx-controller  ok              CONTROL_PLANE_STATE_CONFIGURED\n"
            "nmx-telemetry   ok                                            \n"
        )
        apps_none = "No Data\n"

        self.assertEqual("Yes", self.page.parse_nmx_status(cfg_enabled, apps_running)["display"])
        self.assertEqual("No", self.page.parse_nmx_status(cfg_disabled, apps_none)["display"])
        self.assertEqual("No", self.page.parse_nmx_status(cfg_unset, apps_none)["display"])
        # Contradictory or missing -> "-"
        self.assertEqual("-", self.page.parse_nmx_status(cfg_enabled, apps_none)["display"])
        self.assertEqual("-", self.page.parse_nmx_status(cfg_disabled, apps_running)["display"])
        self.assertEqual("-", self.page.parse_nmx_status(cfg_enabled, None)["display"])
        self.assertEqual("-", self.page.parse_nmx_status("", apps_running)["display"])

    def test_p7_4_manual_reclassification_metadata_and_validation(self) -> None:
        tan = self.page.parse_info_file("tan-leaf01", "Switch Type: ETH (SN5600)\n", family="ETH")
        tan.update({"template": "tan-leaf", "environment": "production"})
        uncat_eth = self.page.parse_info_file("misc-eth01", "Switch Type: ETH (SN5600)\n", family="ETH")
        uncat_eth.update({"template": "custom-misc", "environment": "production"})
        dyn_eth = self.page.make_missing_switch("DISCOVERED-CUMULUS-01", "ETH")
        dyn_eth.update({"dynamic_dhcp": True, "environment": "production"})

        self.assertTrue(self.page.is_reclassifiable_switch(uncat_eth))
        self.assertFalse(self.page.is_reclassifiable_switch(tan))
        self.assertFalse(self.page.is_reclassifiable_switch(dyn_eth))

        meta = self.page.build_manual_reclass_metadata({"production": [tan, uncat_eth, dyn_eth]}, [], [])
        self.assertIn("misc-eth01", meta["eligible_devices"])
        self.assertNotIn("DISCOVERED-CUMULUS-01", meta["eligible_devices"])
        self.assertTrue(self.page.validate_manual_reclassification("misc-eth01", "production-eth", "tan", meta))
        self.assertFalse(self.page.validate_manual_reclassification("misc-eth01", "air-eth", "tan", meta))
        self.assertFalse(self.page.validate_manual_reclassification("misc-eth01", "production-ib", "ib-leaf", meta))

        # Lightweight Node stdlib verification of P7-1 & P7-4 pure JS functions (zero headless browser, R22-5)
        node_bin = shutil.which("node")
        if node_bin:
            app_js = (TEMPLATES_DIR / "monitor_app.js").read_text(encoding="utf-8")
            # Reclassification works on the master body even when only a
            # viewport is mounted. Include its real accessors in the Node slice.
            body_js = app_js[app_js.index("let _switchShadowBody ="):app_js.index("function _masterSwitchTr(")]
            p7_js = app_js.split("// -- P7-1:", 1)[1].split("\n", 1)[1].split("function initSwitchStatus()", 1)[0]
            driver = (
                "const store = new Map();\n"
                "global.window = { localStorage: { removeItem: k => store.delete(k) } };\n"
                "function storageGet(k) { return store.get(k) ?? null; }\n"
                "function storageSet(k, v) { store.set(k, String(v)); }\n"
                "global.document = { querySelectorAll: () => [], getElementById: () => null, addEventListener: () => {} };\n"
                f"const SWITCH_FAMILY_COLUMNS = {json.dumps({k: list(v) for k, v in self.page.SWITCH_FAMILY_COLUMNS.items()})};\n"
                f"const SWITCH_RECLASS_META = {json.dumps(meta)};\n"
                "const SWITCH_COLS_KEY_PREFIX = 'network-monitor:switch-cols:';\n"
                "const SWITCH_MANUAL_RECLASS_KEY = 'network-monitor:manual-reclass:all|demo';\n"
                "function applySwitchFilters() {}\n"
                + body_js + p7_js
                + "\nconst pickerEth = { dataset: { family: 'eth' } };\n"
                "toggleSwitchColumn({ checked: false, dataset: { col: 'hostname' }, closest: () => pickerEth });\n"
                "toggleSwitchColumn({ checked: false, dataset: { col: 'bgp' }, closest: () => pickerEth });\n"
                "const afterHide = Array.from(loadFamilyVisibleColumns('eth'));\n"
                "const ibCols = Array.from(loadFamilyVisibleColumns('ib'));\n"
                "resetSwitchColumns({ closest: () => pickerEth });\n"
                "const afterReset = Array.from(loadFamilyVisibleColumns('eth'));\n"
                "setManualReclassification('misc-eth01', 'tan');\n"
                "setManualReclassification('DISCOVERED-CUMULUS-01', 'tan');\n"
                "const mapAfterSet = loadManualReclassMap();\n"
                "resetManualReclassification('misc-eth01');\n"
                "const mapAfterReset = loadManualReclassMap();\n"
                "console.log(JSON.stringify({afterHide, ibCols, afterReset, mapAfterSet, mapAfterReset}));\n"
            )
            proc = subprocess.run([node_bin, "-e", driver], capture_output=True, text=True, timeout=20)
            self.assertEqual(0, proc.returncode, proc.stderr)
            res = json.loads(proc.stdout)
            self.assertIn("hostname", res["afterHide"], "fixed column hostname can never be hidden")
            self.assertNotIn("bgp", res["afterHide"], "optional column bgp hidden in eth")
            self.assertIn("asic_lid", res["ibCols"], "per-family localStorage is isolated")
            self.assertIn("bgp", res["afterReset"], "恢复默认 restores bgp")
            self.assertEqual({"misc-eth01": {"group": "production-eth", "cat": "tan"}}, res["mapAfterSet"])
            self.assertEqual({}, res["mapAfterReset"])


class P8NvswLocationGroupingAndSortDirectTests(unittest.TestCase):
    """Direct contracts for `P8` NVSW physical location hierarchical grouping & natural sort."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_module("v3122_p8_page", PAGE_SCRIPT)

    def test_p8_hierarchical_grouping_natural_numeric_sort_skip_missing_and_unlocatable_rows(self) -> None:
        def mk_nv(host: str) -> dict:
            sw = self.page.parse_info_file(
                host,
                "Switch Type: NVLINK (N5500_LD)\n" + _cmd_section("nv show system health", "status  OK"),
                family="NVL",
            )
            sw["csv_type"] = "nvl"
            sw["environment"] = "production"
            return sw

        # Deliberately pass Row 10 before Row 2, Rack 10 before Rack 6, plus an unlocatable NVSW!
        switches = [
            mk_nv("nvlsw-102-r10rack02-sw01"),
            mk_nv("nvlsw-102-r02rack10-sw01"),
            mk_nv("nvlsw-102-r02rack06-sw02"),
            mk_nv("nvlsw-102-r02rack06-sw01"),
            mk_nv("lab-nvsw01"),  # Unlocatable -> must remain an ordinary row without "Unknown" group!
        ]
        cats = self.page.switch_status_categories("nvl", switches)
        html = self.page.build_switch_list_html(switches, cats, "NVL")

        # Natural sort order: Row 2 precedes Row 10; Rack 6 precedes Rack 10; sw01 precedes sw02!
        pos_r02_rk06_sw01 = html.index("nvlsw-102-r02rack06-sw01")
        pos_r02_rk06_sw02 = html.index("nvlsw-102-r02rack06-sw02")
        pos_r02_rk10_sw01 = html.index("nvlsw-102-r02rack10-sw01")
        pos_r10_rk02_sw01 = html.index("nvlsw-102-r10rack02-sw01")
        self.assertLess(pos_r02_rk06_sw01, pos_r02_rk06_sw02)
        self.assertLess(pos_r02_rk06_sw02, pos_r02_rk10_sw01)
        self.assertLess(pos_r02_rk10_sw01, pos_r10_rk02_sw01)

        # Missing Pod/SU level is skipped cleanly without creating any "Unknown" / "未知" group!
        dom = _parse_dom(html)
        cat_texts = [n.text().strip() for n in dom.find_all("tr", cls="lst-cat")]
        for txt in cat_texts:
            self.assertNotIn("Unknown", txt)
            self.assertNotIn("未知", txt)
            self.assertNotIn("lab", txt.casefold())
        self.assertTrue(any("102" in t for t in cat_texts))
        self.assertTrue(any(re.search(r"Row\s*0?2\b", t, re.IGNORECASE) for t in cat_texts))
        self.assertTrue(any(re.search(r"Row\s*10\b", t, re.IGNORECASE) for t in cat_texts))
        self.assertTrue(any(re.search(r"Rack\s*0?6\b", t, re.IGNORECASE) for t in cat_texts))

        # Unlocatable device `lab-nvsw01` stays as an ordinary row in NVLINK SWITCHES!
        row_hosts = [r.attrs.get("data-hostname") for r in dom.find_all("tr", cls="lst-row")]
        self.assertIn("lab-nvsw01", row_hosts)


class Req16IncrementalSubsetMergeTests(unittest.TestCase):
    """Contracts for `REQ16` display-layer incremental merge on `--devices` partial archives."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_module("v3122_req16_page", PAGE_SCRIPT)

    def test_req16_subset_archive_merges_unselected_preserving_timestamps_and_exposing_selected_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve()
            mon = ws / "monitor"
            eth_dir = mon / "ethernet/eth-info"
            eth_dir.mkdir(parents=True)
            (mon / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: UTC\n", encoding="utf-8")
            (mon / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,eth0_mac\n"
                "tan-leaf01,eth,tan-leaf,192.0.2.11,02:00:00:00:01:01\n"
                "tan-leaf02,eth,tan-leaf,192.0.2.12,02:00:00:00:01:02\n"
                "tan-leaf03,eth,tan-leaf,192.0.2.13,02:00:00:00:01:03\n"
                "tan-leaf04,eth,tan-leaf,192.0.2.14,02:00:00:00:01:04\n",
                encoding="utf-8",
            )

            def mk_info(ts_str: str, *, serial: str, health: str = "OK") -> str:
                return (
                    f"Switch Type: ETH (SN5600)\nCollect Time: {ts_str}\n"
                    + _cmd_section("nv show platform", f"serial-number  {serial}\nsystem-type  SN5600")
                    + _cmd_section("nv show system health", f"status  {health}")
                )

            # Round 1 (01:00 UTC): full archive (tan-leaf01 OK, tan-leaf02 OK, tan-leaf03 NOT OK; tan-leaf04 absent)
            r1_tar = eth_dir / "20261201-0100-prod.tar.gz"
            _write_tar_gz(
                r1_tar,
                "20261201-0100-prod",
                {
                    "collection.json": json.dumps({
                        "schema_version": 1,
                        "environment": "prod",
                        "subset": False,
                        "planned_devices": ["tan-leaf01", "tan-leaf02", "tan-leaf03", "tan-leaf04"],
                        "collected_devices": ["tan-leaf01", "tan-leaf02", "tan-leaf03"],
                    }),
                    "tan-leaf01.info": mk_info("2026-12-01 01:00:00", serial="SN-01", health="OK"),
                    "tan-leaf02.info": mk_info("2026-12-01 01:00:00", serial="SN-02", health="OK"),
                    "tan-leaf03.info": mk_info("2026-12-01 01:00:00", serial="SN-03", health="FATAL"),
                },
                mtime=1764550800,
            )

            # Round 2 (02:00 UTC): `--devices tan-leaf01,tan-leaf02` subset archive!
            # - tan-leaf01 succeeds at 02:00
            # - tan-leaf02 WAS SELECTED and FAILS (SSH timeout) -> MUST show Offline, NEVER masked by 01:00!
            # - tan-leaf03 WAS UNSELECTED -> MUST merge 01:00 snapshot keeping 01:00 timestamp & FATAL issue!
            # - tan-leaf04 WAS UNSELECTED & never succeeded -> stays MISSING!
            r2_tar = eth_dir / "20261201-0200-prod.tar.gz"
            _write_tar_gz(
                r2_tar,
                "20261201-0200-prod",
                {
                    "collection.json": json.dumps({
                        "schema_version": 1,
                        "environment": "prod",
                        "subset": True,
                        "partial": True,
                        "planned_devices": ["tan-leaf01", "tan-leaf02"],
                        "collected_devices": ["tan-leaf01"],
                        "failed_devices": [{"hostname": "tan-leaf02", "reason": "SSH banner timeout"}],
                    }),
                    "tan-leaf01.info": mk_info("2026-12-01 02:00:00", serial="SN-01", health="OK"),
                },
                mtime=1764554400,
            )

            r1_before = (r1_tar.stat().st_mtime_ns, hashlib.sha256(r1_tar.read_bytes()).hexdigest())
            r2_before = (r2_tar.stat().st_mtime_ns, hashlib.sha256(r2_tar.read_bytes()).hexdigest())

            with mock.patch.multiple(
                self.page,
                BASE_DIR=mon,
                GLOBAL_FILE=mon / "01-global.yaml",
                DEVICES_CSV=mon / "02-devices_config.csv",
                ETH_LOG=mon / "02-devices_config.csv",
                IB_LOG=mon / "02-devices_config.csv",
                NV_LOG=mon / "02-devices_config.csv",
                ETH_MON_DIR=mon / "ethernet",
                ETH_INFO_DIR=eth_dir,
                SPX_LINK_DIR=mon / "ethernet/eth_spx-link",
                IB_MON_DIR=mon / "infiniband",
                IB_INFO_DIR=mon / "infiniband/ib-info",
                IBL_LINK_DIR=mon / "infiniband/ib-link",
                UFM_INFO_DIR=mon / "infiniband/ufm-info",
                NV_MON_DIR=mon / "nvlink",
                NV_INFO_DIR=mon / "nvlink/nvsw-info",
                NVL_LINK_DIR=mon / "nvlink/nvsw-link",
                P2P_OUTPUT_DIR=mon / "99-output-p2p",
                ZTP_STATUS_DIR=mon / "ztp-status",
                OUTPUT=mon / "monitor.html",
                LOG_FILE=mon / "generate-monitor.log",
                GENERATION_LOCK=mon / ".generate-monitor-html.lock",
            ):
                self.page.main("prod", convert_p2p=False)

            # Verify zero archive mutation on disk!
            self.assertEqual(r1_before, (r1_tar.stat().st_mtime_ns, hashlib.sha256(r1_tar.read_bytes()).hexdigest()))
            self.assertEqual(r2_before, (r2_tar.stat().st_mtime_ns, hashlib.sha256(r2_tar.read_bytes()).hexdigest()))

            html = (mon / "monitor.html").read_text(encoding="utf-8")
            dom = _parse_dom(html)
            rows_by_host = {r.attrs.get("data-hostname"): r for r in dom.find_all("tr", cls="lst-row")}

            # tan-leaf01: Online at 02:00
            self.assertEqual("ok", rows_by_host["tan-leaf01"].attrs.get("data-bucket"))
            self.assertIn("2026-12-01 02:00:00", rows_by_host["tan-leaf01"].text())

            # tan-leaf02: Selected & failed -> Offline (NOT ok!), shows prior 01:00 + SSH banner timeout
            self.assertEqual("Offline", rows_by_host["tan-leaf02"].attrs.get("data-availability"))
            self.assertEqual("offline", rows_by_host["tan-leaf02"].attrs.get("data-bucket"))
            self.assertIn("2026-12-01 01:00:00", rows_by_host["tan-leaf02"].text())
            self.assertIn("SSH banner timeout", rows_by_host["tan-leaf02"].text())

            # tan-leaf03: Unselected -> merged from 01:00 keeping 01:00 timestamp AND FATAL notok state!
            self.assertEqual("Online", rows_by_host["tan-leaf03"].attrs.get("data-availability"))
            self.assertEqual("notok", rows_by_host["tan-leaf03"].attrs.get("data-bucket"))
            self.assertIn("2026-12-01 01:00:00", rows_by_host["tan-leaf03"].text())
            self.assertIn("SN-03", rows_by_host["tan-leaf03"].text())

            # tan-leaf04: Unselected & never collected -> MISSING
            self.assertEqual("MISSING", rows_by_host["tan-leaf04"].attrs.get("data-availability"))
            self.assertIn("lst-row-miss", rows_by_host["tan-leaf04"].classes())


class Req17OpticalSignalAndReq18TopologyTests(unittest.TestCase):
    """Contracts for `REQ17` optical `Signal` (`H/N/L`) + `Bad Signal` & `REQ18` Topology columns."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_module("v3122_req17_18_page", PAGE_SCRIPT)

    def test_req17_transceiver_signal_h_n_l_hl_unplugged_down_incomplete_and_bad_signal_filter(self) -> None:
        xcvr_detail = (
            "fnm1:\n"
            "  diagnostics-status     : Non present module\n"
            "  status                 : Removed\n\n"
            "sw1:\n"
            "  cable-type             : Optical module\n"
            "  status                 : Inserted\n"
            "  temperature:\n"
            "    temperature         : 52.00 C\n"
            "    high-alarm-threshold: 75.00 C\n"
            "  channel:\n"
            + "".join(
                f"    channel-{ch}:\n"
                f"      rx-power:\n"
                f"        power            : {'0.00 mW / -inf dBm' if ch <= 4 else '1.93 mW / 2.86 dBm'}\n"
                f"        high-alarm-thresh: 7.00 dBm\n"
                f"        low-alarm-thresh : -9.83 dBm\n"
                f"      tx-power:\n"
                f"        power            : 1.99 mW / 2.99 dBm\n"
                f"        high-alarm-thresh: 7.00 dBm\n"
                f"        low-alarm-thresh : -6.82 dBm\n"
                for ch in range(1, 9)
            )
            + "\nsw2:\n"
            "  cable-type             : Optical module\n"
            "  status                 : Inserted\n"
            "  channel:\n"
            "    channel-1:\n"
            "      rx-power:\n"
            "        power            : 6.50 mW / 8.13 dBm\n"
            "        high-alarm-thresh: 7.00 dBm\n"
            "        low-alarm-thresh : -9.83 dBm\n"
            "      tx-power:\n"
            "        power            : 2.00 mW / 3.01 dBm\n"
            "        high-alarm-thresh: 7.00 dBm\n"
            "        low-alarm-thresh : -6.82 dBm\n"
            "\nsw3:\n"
            "  cable-type             : Optical module\n"
            "  status                 : Inserted\n"
            "  channel:\n"
            "    channel-1:\n"
            "      rx-power:\n"
            "        power            : 0.05 mW / -13.01 dBm\n"
            "        high-alarm-thresh: 7.00 dBm\n"
            "        low-alarm-thresh : -9.83 dBm\n"
            "      tx-power:\n"
            "        power            : 2.00 mW / 3.01 dBm\n"
            "        high-alarm-thresh: 7.00 dBm\n"
            "        low-alarm-thresh : -6.82 dBm\n"
            "\nsw4:\n"
            "  cable-type             : Optical module\n"
            "  status                 : Inserted\n"
            "  channel:\n"
            "    channel-1:\n"
            "      rx-power:\n"
            "        power            : 7.50 mW / 8.75 dBm\n"
            "        high-alarm-thresh: 7.00 dBm\n"
            "        low-alarm-thresh : -9.83 dBm\n"
            "      tx-power:\n"
            "        power            : 0.10 mW / -10.00 dBm\n"
            "        high-alarm-thresh: 7.00 dBm\n"
            "        low-alarm-thresh : -6.82 dBm\n"
            "\nsw5:\n"
            "  cable-type             : Optical module\n"
            "  status                 : Inserted\n"
            "  channel:\n"
            "    channel-1:\n"
            "      rx-power:\n"
            "        power            : 2.00 mW / 3.01 dBm\n"
        )
        sw_info = self.page.parse_info_file(
            "ib-leaf01",
            "Switch Type: IB (QM3400)\n" + _cmd_section("nv show platform transceiver detail", xcvr_detail),
            family="IB",
        )
        signals = {"ib-leaf01": sw_info["transceiver_signals"]}
        temps = {"ib-leaf01": sw_info["transceiver_temps"]}

        ib_hdrs = [
            "Hostname", "Interface", "Effective-BER", "Effective-Error",
            "Carrier-Down-Count", "QP1-Drops-Receive", "QP1-Drops-Transmit", "State",
        ]
        now = datetime(2026, 12, 2, 12, 0)
        latest = {
            ("ib-leaf01", "sw1p1"): ["ib-leaf01", "sw1p1", "1E-254", "0", "0", "0", "0", "down"],  # Unplugged Down -> — (NOT L!)
            ("ib-leaf01", "sw1p2"): ["ib-leaf01", "sw1p2", "1E-254", "0", "0", "0", "0", "up"],    # Sibling Up -> N!
            ("ib-leaf01", "sw2p1"): ["ib-leaf01", "sw2p1", "1E-254", "0", "0", "0", "0", "up"],    # High -> H!
            ("ib-leaf01", "sw3p1"): ["ib-leaf01", "sw3p1", "1E-254", "0", "0", "0", "0", "up"],    # Connected Low -> L!
            ("ib-leaf01", "sw4p1"): ["ib-leaf01", "sw4p1", "1E-254", "0", "0", "0", "0", "up"],    # Both High & Low -> H/L!
            ("ib-leaf01", "sw5p1"): ["ib-leaf01", "sw5p1", "1E-254", "0", "0", "0", "0", "up"],    # Missing thresholds -> ?
            ("ib-leaf01", "sw6p1"): ["ib-leaf01", "sw6p1", "1E-254", "0", "0", "0", "0", "up"],    # No module -> —
        }
        meta_out: dict[str, object] = {}
        ib_th, ib_tb, ib_stats, _ = self.page.build_link_content(
            [(now, Path("20261202-1200.csv"), latest)],
            ib_hdrs,
            latest,
            now,
            self.page.IBL_DIFF_HOURS,
            self.page.IBL_WATCH_FIELDS,
            transceiver_temps=temps,
            transceiver_signals=signals,
            show_transceiver_temp=True,
            domain="ibl",
            meta_out=meta_out,
        )
        dom = _parse_dom(f"<table><thead>{ib_th}</thead><tbody>{ib_tb}</tbody></table>")
        rows_by_port = {r.attrs.get("data-port"): r for r in dom.find_all("tr") if r.attrs.get("data-port")}

        def sig_cell(port: str):
            return rows_by_port[port].find_all("td", cls="c-sig")[0]

        self.assertEqual("-", sig_cell("sw1p1").text().strip(), "unplugged Down port must NOT be misclassified as L")
        self.assertNotIn("signal", (rows_by_port["sw1p1"].attrs.get("data-problems") or "").split())
        self.assertIn("dBm", sig_cell("sw1p1").attrs.get("title", ""))

        self.assertEqual("N", sig_cell("sw1p2").text().strip(), "sibling subport on 8-ch OSFP stays green N")
        self.assertIn("sig-ok", sig_cell("sw1p2").classes())
        self.assertIn("2.86", sig_cell("sw1p2").attrs.get("title", ""))

        self.assertEqual("H", sig_cell("sw2p1").text().strip())
        self.assertIn("sig-bad", sig_cell("sw2p1").classes())
        self.assertIn("signal", rows_by_port["sw2p1"].attrs.get("data-problems", "").split())

        self.assertEqual("L", sig_cell("sw3p1").text().strip())
        self.assertIn("sig-bad", sig_cell("sw3p1").classes())
        self.assertIn("signal", rows_by_port["sw3p1"].attrs.get("data-problems", "").split())

        self.assertEqual("H/L", sig_cell("sw4p1").text().strip())
        self.assertIn("sig-bad", sig_cell("sw4p1").classes())
        self.assertIn("signal", rows_by_port["sw4p1"].attrs.get("data-problems", "").split())

        self.assertEqual("?", sig_cell("sw5p1").text().strip())
        self.assertNotIn("signal", (rows_by_port["sw5p1"].attrs.get("data-problems") or "").split())

        self.assertEqual("-", sig_cell("sw6p1").text().strip())
        self.assertEqual(3, meta_out["problem_counts"]["signal"])  # sw2p1 (H), sw3p1 (L), sw4p1 (H/L)

        # Verify Bad Signal button exists on ALL 3 link toolbars (SPX, IBL, NVL) right next to Down/Bad BER!
        empty_stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
        full_html = self.page.build_html(
            {}, "", 0, "", "", 0, {}, [],
            "", "", empty_stats, None, 0,
            ib_th, ib_tb, ib_stats, now, 1,
            "", "", 0, [],
            "", "", empty_stats, None, 0,
            {}, {}, {}, {},
            {"available": False, "counts": {}, "environment_updates": {}, "devices": []},
            link_meta={"ibl": meta_out},
        )
        for pfx in ("spx", "ibl", "nvl"):
            self.assertIn(f'id="{pfx}-prob-signal"', full_html)
        self.assertIn("Bad Signal (3)", full_html)

    def test_req18_topology_validation_renders_fix_group_and_suggested_action_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p2p_dir = Path(tmp) / "99-output-p2p"
            eth_xlsx = p2p_dir / "20261202-0100-prod-ethernet-topology-validation.xlsx"
            ib_xlsx = p2p_dir / "20261202-0100-infiniband-topology-validation.xlsx"
            _write_minimal_xlsx(
                eth_xlsx,
                [
                    ("Matching_Links", [["SU/POD", "Status", "Device A", "Interface A"], ["POD1", "PASS", "leaf01", "swp1"]]),
                    (
                        "Miswired_Links",
                        [
                            ["SU/POD", "Status", "Device A", "Interface A", "Detail", "Source Ref", "Fix_Group", "Suggested_Action"],
                            ["POD1", "FAIL", "leaf01", "swp2", "wrong peer", "TAN!2", "FIX-01", "Swap leaf01:swp2 <-> leaf01:swp3"],
                        ],
                    ),
                    (
                        "Missing_Links",
                        [
                            ["SU/POD", "Status", "Device A", "Interface A", "Detail", "Source Ref", "Fix_Group", "Suggested_Action"],
                            ["POD1", "FAIL", "leaf01", "swp4", "port down", "TAN!4", "FIX-02", "Move fiber from leaf01:swp99 back to leaf01:swp4"],
                        ],
                    ),
                ],
            )
            _write_minimal_xlsx(
                ib_xlsx,
                [
                    (
                        "Miswired_Links",
                        [
                            ["SU/POD", "SrcDevice", "SrcPort", "Actual_DstDevice", "Actual_DstPort", "Fix_Group", "Suggested_Action"],
                            ["SU1", "ib-leaf01", "sw1p1", "gpu01", "mlx5_1", "FIX-03", "do NOT unplug switch cage; swap server breakout fibers only"],
                        ],
                    ),
                ],
            )
            eth_topo = self.page.load_topology_validation(p2p_dir, "ethernet", scope="prod")
            ib_topo = self.page.load_topology_validation(p2p_dir, "infiniband", scope="prod")
            eth_html = self.page.render_topology_panel(eth_topo, "etop", "Ethernet")
            ib_html = self.page.render_topology_panel(ib_topo, "itop", "InfiniBand")

            for chunk, expected_fg, expected_action in (
                (eth_html, "FIX-01", "Swap leaf01:swp2 &lt;-&gt; leaf01:swp3"),
                (eth_html, "FIX-02", "Move fiber from leaf01:swp99 back to leaf01:swp4"),
                (ib_html, "FIX-03", "do NOT unplug switch cage; swap server breakout fibers only"),
            ):
                self.assertRegex(chunk, r"<th[^>]*>Fix_Group</th>")
                self.assertRegex(chunk, r"<th[^>]*>Suggested_Action</th>")
                self.assertIn("topo-fix-group", chunk)
                self.assertIn("topo-suggested-action", chunk)
                self.assertIn(expected_fg, chunk)
                self.assertIn(expected_action, chunk)


class Req23CliAndEndToEndWorkflowTests(unittest.TestCase):
    """`REQ23` CLI contracts + end-to-end workflow across `switch-status.py` & `generate-monitor-html.py`."""

    def test_req23_cli_contracts_on_generate_monitor_html_and_switch_status(self) -> None:
        # 1) generate-monitor-html.py: --scope visible, hidden --type compat, rejects -v/--verbose & abbrev
        help_page = subprocess.run(
            [sys.executable, "-B", str(PAGE_SCRIPT), "--help"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(0, help_page.returncode)
        self.assertIn("--scope", help_page.stdout)
        self.assertNotIn("[--type", help_page.stdout)
        self.assertNotRegex(help_page.stdout, r"(?m)^  --type\b")
        self.assertNotIn("--verbose", help_page.stdout)

        for bad_flag in (["-v"], ["--verbose"], ["--scop", "prod"]):
            bad_res = subprocess.run(
                [sys.executable, "-B", str(PAGE_SCRIPT), *bad_flag],
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(2, bad_res.returncode, f"expected rc=2 for {bad_flag}")

        page_mod = _load_module("v3122_cli_page", PAGE_SCRIPT)
        self.assertEqual("prod", page_mod.parse_args(["--scope", "prod"]).scope)
        self.assertEqual("air", page_mod.parse_args(["--scope", "air"]).scope)
        self.assertEqual("prod", page_mod.parse_args(["--type", "prod"]).scope)  # Batch 2 hidden compat!

        # 2) switch-status.py: --device-type & --project-dir visible, hidden --type compat, rejects -v/--verbose & abbrev
        help_sw = subprocess.run(
            [sys.executable, "-B", str(SWITCH_STATUS_SCRIPT), "--help"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(0, help_sw.returncode)
        self.assertIn("--device-type", help_sw.stdout)
        self.assertIn("--project-dir", help_sw.stdout)
        self.assertNotIn("[--type", help_sw.stdout)
        self.assertNotRegex(help_sw.stdout, r"(?m)^  --type\b")
        self.assertNotIn("--verbose", help_sw.stdout)

        for bad_flag in (["-v"], ["--verbose"], ["--device-typ", "ib"]):
            bad_sw = subprocess.run(
                [sys.executable, "-B", str(SWITCH_STATUS_SCRIPT), *bad_flag],
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(2, bad_sw.returncode, f"expected rc=2 for {bad_sw}")

        sw_mod = _load_module("v3122_cli_sw", SWITCH_STATUS_SCRIPT)
        self.assertEqual(["ib", "ufm"], sw_mod.parse_args(["--device-type", "ib", "--device-type", "server_ufm"]).types)
        self.assertEqual(["nvl"], sw_mod.parse_args(["--type", "nvl"]).types)  # Batch 2 hidden compat!

    def test_end_to_end_nvsw_ib_eth_workflow_switch_status_and_monitor_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            project = base / "proj-v3122"
            mon = project / "monitor"
            out = project / "99-output-monitor"
            for sub in (
                mon,
                out / "ethernet/eth-info",
                out / "ethernet/eth-status",
                out / "ethernet/eth_spx-link",
                out / "infiniband/ib-info",
                out / "infiniband/ib-status",
                out / "infiniband/ib-link",
                out / "nvlink/nvsw-info",
                out / "nvlink/nvsw-status",
                out / "nvlink/nvsw-link",
                project / "99-output-p2p",
                project / "ztp-status",
            ):
                sub.mkdir(parents=True, exist_ok=True)

            (project / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: UTC\n", encoding="utf-8")
            (project / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,eth0_mac\n"
                "tan-leaf01,eth,tan-leaf,192.0.2.11,02:00:00:00:01:01\n"
                "ib-leaf01,ib,NA,192.0.2.21,02:00:00:00:02:01\n"
                "nvlsw-102-r10rack01-sw01,nvl,NA,192.0.2.31,02:00:00:00:03:01\n"
                "nvlsw-102-r02rack06-sw01,nvl,NA,192.0.2.32,02:00:00:00:03:02\n",
                encoding="utf-8",
            )
            (mon / "01-global.yaml").symlink_to(project / "01-global.yaml")
            (mon / "02-devices_config.csv").symlink_to(project / "02-devices_config.csv")
            (mon / "ethernet").symlink_to(out / "ethernet")
            (mon / "infiniband").symlink_to(out / "infiniband")
            (mon / "nvlink").symlink_to(out / "nvlink")
            (mon / "99-output-p2p").symlink_to(project / "99-output-p2p")
            (mon / "ztp-status").symlink_to(project / "ztp-status")
            (mon / "generate-monitor-html.py").symlink_to(PAGE_SCRIPT)
            (project / "infiniband/monitor").mkdir(parents=True, exist_ok=True)
            (project / "infiniband/monitor/ib.csv").symlink_to(project / "02-devices_config.csv")

            _write_tar_gz(
                out / "ethernet/eth-info/20261202-0100-prod.tar.gz",
                "20261202-0100-prod",
                {
                    "tan-leaf01.info": (
                        "Switch Type: ETH (SN5600)\nCollect Time: 2026-12-02 01:00:00\n"
                        + _cmd_section("nv show platform", "serial-number  SN-ETH1\nsystem-type  SN5600")
                        + _cmd_section("nv show system health", "status  OK")
                    ),
                },
            )
            _write_tar_gz(
                out / "infiniband/ib-info/20261202-0100.tar.gz",
                "20261202-0100",
                {
                    "ib-leaf01.info": (
                        "Switch Type: IB (QM3400)\nCollect Time: 2026-12-02 01:00:00\n"
                        + _cmd_section("nv show platform", "serial-number  SN-IB1\nsystem-type  QM3400")
                        + _cmd_section("nv show system health", "status  OK")
                        + _cmd_section(
                            "nv show ib device",
                            "Device  Type      IB Subnet           GUID                     LID\n"
                            "------  --------  ------------------  -----------------------  ---\n"
                            "ASIC1   Quantum3  infiniband-default  02:02:02:02:02:02:06:80  0  \n"
                            "SYSTEM                                02:02:02:02:02:02:06:80     \n",
                        )
                    ),
                },
            )
            nv_common = (
                _cmd_section("nv show platform inventory", "Component  HW Version  Model  Serial  State  Type\nBMC  N/A  P3809  1321  ok  bmc\nSWITCH  A8  920-9K33R  MT26  ok  switch\n")
                + _cmd_section("nv show platform firmware", REAL_NVSW_FIRMWARE_TABLE)
                + _cmd_section("nv show ib device", REAL_NVSW_IB_DEVICE_TABLE)
                + _cmd_section("nv config show", "- header:\n    model: n5500\n- set:\n    cluster:\n      state: enabled\n")
                + _cmd_section(
                    "nv show cluster apps running",
                    "Name            Status  Reason  Additional Information        \n"
                    "--------------  ------  ------  ------------------------------\n"
                    "nmx-controller  ok              CONTROL_PLANE_STATE_CONFIGURED\n"
                    "nmx-telemetry   ok                                            \n",
                )
            )
            _write_tar_gz(
                out / "nvlink/nvsw-info/20261202-0100.tar.gz",
                "20261202-0100",
                {
                    "nvlsw-102-r02rack06-sw01.info": (
                        "Switch Type: NVLINK (N5500_LD)\nCollect Time: 2026-12-02 01:00:00\n"
                        + _cmd_section("nv show platform", "serial-number  MT2601\nsystem-type  N5500_LD")
                        + _cmd_section("nv show system health", "status  OK\n\nHealth issues\n================\nNo Data")
                        + _cmd_section("nv show platform environment leakage", "Name      State\n--------  -----\nleakage1  ok\nleakage2  ok\n")
                        + nv_common
                    ),
                    "nvlsw-102-r10rack01-sw01.info": (
                        "Switch Type: NVLINK (N5500_LD)\nCollect Time: 2026-12-02 01:00:00\n"
                        + _cmd_section("nv show platform", "serial-number  MT2602\nsystem-type  N5500_LD")
                        + _cmd_section("nv show system health", "status  OK\n\nHealth issues\n================\nNo Data")
                        + _cmd_section("nv show platform environment leakage", "Name      State\n--------  -----\nleakage1  ok\nleakage2  leak\n")
                        + nv_common
                    ),
                },
            )

            env = {**os.environ, "MONITOR_TIMEZONE": "UTC"}
            sw_proc = subprocess.run(
                [
                    sys.executable, "-B", str(SWITCH_STATUS_SCRIPT),
                    "--project-dir", str(project),
                    "--device-type", "eth",
                    "--device-type", "ib",
                    "--device-type", "nvl",
                ],
                env=env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, sw_proc.returncode, sw_proc.stdout + sw_proc.stderr)

            # Leaking NVSW is recorded in nvl-switch-status.json while LID=0 IB switch has 0 issues!
            ib_issue_doc = json.loads((out / "infiniband/issue-tracker/ib-switch-status.json").read_text(encoding="utf-8"))
            nvl_issue_doc = json.loads((out / "nvlink/issue-tracker/nvl-switch-status.json").read_text(encoding="utf-8"))
            self.assertEqual([], ib_issue_doc["rows"])
            self.assertEqual(["nvlsw-102-r10rack01-sw01"], [r["Host Name"] for r in nvl_issue_doc["rows"]])
            self.assertIn("leakage2", nvl_issue_doc["rows"][0]["Issue Description"])

            page_proc = subprocess.run(
                [sys.executable, "-B", str(mon / "generate-monitor-html.py"), "--scope", "all", "--no-p2p-convert"],
                env=env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, page_proc.returncode, page_proc.stdout + page_proc.stderr)
            rendered = (mon / "monitor.html").read_text(encoding="utf-8")
            self.assertLess(rendered.index("nvlsw-102-r02rack06-sw01"), rendered.index("nvlsw-102-r10rack01-sw01"))
            self.assertIn("88.0002.1962", rendered)
            self.assertIn("0.24", rendered)
            self.assertIn("01.04.0031.0000_n04", rendered)
            self.assertIn("1 / 4", rendered)


if __name__ == "__main__":
    unittest.main()

