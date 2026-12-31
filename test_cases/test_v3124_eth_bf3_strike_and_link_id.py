#!/usr/bin/env python3
"""v3.1.24 WT-24-2A tests: P2P strikethrough filtering, BF3 pf_mac+16/rf0 & non-BCM fallback,
ETH XLSX leftmost ID + reordered 5-group colored headers, systemd root venv discovery & fault-id-map export.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
from xml.etree import ElementTree as ET
import zipfile

import openpyxl
from openpyxl.styles import Font

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from monitor.tools import link_id_ledger  # noqa: E402
from test_cases.issue_tracker_template import TEMPLATE  # noqa: E402
from ztp.tools import p2p_standardize as P2P_STD  # noqa: E402

ANALYZER_PATH = ROOT / "tools/lldp-analyze-tool/analyze_lldp.py"
BUILDER_PATH = ROOT / "tools/lldp-analyze-tool/build_report.py"
ETH_POST_COLLECT_PATH = ROOT / "ethernet/monitor/post-collect.py"
ISSUE_SYNC_PATH = ROOT / "monitor/issue-tracker/issue-tracker-sync.py"
FORMAT_PRECHECK_PATH = ROOT / "monitor/issue-tracker/format_precheck.py"
PORT_MAP_TEMPLATE_PATH = ROOT / "DAY0-Prepare/template/p2p-rules/02-port-mapping.log"

EXPECTED_RESULT_HEADERS = [
    "ID",
    "SU/POD",
    "Link Type",
    "Status",
    "Device A",
    "Interface A",
    "A Oper",
    "Expected Device B",
    "Expected_DstDevice_Alias",
    "Expected Interface B",
    "A Remote Host",
    "A Remote Port",
    "B Oper",
    "B Remote Host",
    "B Remote Port",
    "Detail",
    "Source Ref",
]

EXPECTED_ANOMALY_HEADERS = [
    "ID",
    "SU/POD",
    "Link Type",
    "Status",
    "Device A",
    "Interface A",
    "A Oper",
    "Expected Device B",
    "Expected_DstDevice_Alias",
    "Expected Interface B",
    "A Remote Host",
    "A Remote Port",
    "B Oper",
    "B Remote Host",
    "B Remote Port",
    "Detail",
    "Fix_Group",
    "Suggested_Action",
    "Source Ref",
]

EXPECTED_UNDEFINED_HEADERS = [
    "ID",
    "SU/POD",
    "Device",
    "Interface",
    "Oper Status",
    "LLDP Remote Host",
    "LLDP Remote Port",
    "Detail",
]


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _write_eth_archive(archive_path: Path, members: dict[str, bytes]) -> str:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "w:gz") as tf:
        for name, data in sorted(members.items()):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mtime = 1798000000
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    return hashlib.sha256(archive_path.read_bytes()).hexdigest()


def _nv_show_interface_bytes(rows: list[tuple[str, str, str, str]]) -> bytes:
    widths = (16, 14, 14, 10, 8, 10, 52, 24, 10)
    headers = (
        "Interface", "Admin Status", "Oper Status", "Speed", "MTU",
        "Type", "Remote Host", "Remote Port", "Summary",
    )
    fmt = lambda cols: "".join(str(c).ljust(w) for c, w in zip(cols, widths))
    lines = [
        "# Execute Command: nv show interface",
        fmt(headers),
        fmt("-" * (w - 2) for w in widths),
    ]
    for port, oper, rhost, rport in rows:
        lines.append(fmt((port, "up", oper, "100G", "9216", "swp", rhost, rport, "-")))
    return ("\n".join(lines) + "\n").encode("utf-8")


def _read_sheet_rows(xlsx_path: Path, sheet_name: str) -> list[list[str]]:
    wb = openpyxl.load_workbook(xlsx_path, read_only=True, data_only=True)
    try:
        ws = wb[sheet_name]
        return [
            ["" if cell is None else str(cell) for cell in row]
            for row in ws.iter_rows(values_only=True)
        ]
    finally:
        wb.close()


def _extract_row1_header_styles(xlsx_path: Path, sheet_name: str) -> list[tuple[str, str, str, bool]]:
    """Return `[(header_text, bg_hex_upper, font_hex_upper, is_bold), ...]` from OOXML styles + sheet XML."""
    ns_main = {"x": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    rel_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    pkg_rel_ns = {"r": "http://schemas.openxmlformats.org/package/2006/relationships"}
    with zipfile.ZipFile(xlsx_path, "r") as zf:
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root.findall("x:si", ns_main):
                texts = [t.text or "" for t in si.findall(".//x:t", ns_main)]
                shared_strings.append("".join(texts))

        styles_root = ET.fromstring(zf.read("xl/styles.xml"))
        fonts: list[tuple[str, bool]] = []
        for font_el in styles_root.findall("x:fonts/x:font", ns_main):
            color_el = font_el.find("x:color", ns_main)
            rgb = (color_el.attrib.get("rgb", "") if color_el is not None else "")[-6:].upper()
            bold_el = font_el.find("x:b", ns_main)
            is_bold = bold_el is not None and bold_el.attrib.get("val", "1").casefold() not in {"0", "false"}
            fonts.append((f"#{rgb}" if rgb else "", is_bold))

        fills: list[str] = []
        for fill_el in styles_root.findall("x:fills/x:fill", ns_main):
            pat_el = fill_el.find("x:patternFill", ns_main)
            fg_el = pat_el.find("x:fgColor", ns_main) if pat_el is not None else None
            rgb = (fg_el.attrib.get("rgb", "") if fg_el is not None else "")[-6:].upper()
            fills.append(f"#{rgb}" if rgb else "")

        xfs: list[tuple[int, int]] = []
        for xf_el in styles_root.findall("x:cellXfs/x:xf", ns_main):
            f_id = int(xf_el.attrib.get("fontId", "0"))
            fill_id = int(xf_el.attrib.get("fillId", "0"))
            xfs.append((fill_id, f_id))

        wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
        rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
        rid_to_target = {
            rel.attrib["Id"]: rel.attrib["Target"].lstrip("/")
            for rel in rels_root.findall("r:Relationship", pkg_rel_ns)
        }
        sheet_part = ""
        for sh in wb_root.findall("x:sheets/x:sheet", ns_main):
            if sh.attrib.get("name") == sheet_name:
                rid = sh.attrib[f"{{{rel_ns}}}id"]
                tgt = rid_to_target[rid]
                sheet_part = tgt if tgt.startswith("xl/") else f"xl/{tgt}"
                break
        assert sheet_part, f"sheet {sheet_name!r} not found"

        sh_root = ET.fromstring(zf.read(sheet_part))
        row1 = sh_root.find("x:sheetData/x:row[@r='1']", ns_main)
        assert row1 is not None
        out: list[tuple[str, str, str, bool]] = []
        for c_el in row1.findall("x:c", ns_main):
            s_idx = int(c_el.attrib.get("s", "0"))
            c_type = c_el.attrib.get("t", "")
            v_el = c_el.find("x:v", ns_main)
            if c_type == "s" and v_el is not None and v_el.text is not None:
                txt = shared_strings[int(v_el.text)]
            elif c_type == "inlineStr":
                txt = "".join(t.text or "" for t in c_el.findall(".//x:t", ns_main))
            else:
                txt = (v_el.text or "") if v_el is not None else ""
            fill_id, font_id = xfs[s_idx]
            font_hex, is_bold = fonts[font_id]
            out.append((txt, fills[fill_id], font_hex, is_bold))
        return out


class ExcelStrikethroughDecommissionedRowTests(unittest.TestCase):
    """Spec 1 (Rule 5): `<strike/>` decommissioned row filtering in `ztp/tools/p2p_standardize.py`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt24-2a-strike-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_eth_and_ib_strikethrough_rows_skipped_while_strike_val_false_kept(self) -> None:
        devices_csv = self.workdir / "02-devices_config.csv"
        devices_csv.write_text(
            "hostname,type\n"
            "eth-leaf01,eth\n"
            "eth-leaf02,eth\n"
            "ib-spine01,ib\n"
            "ib-leaf01,ib\n",
            encoding="utf-8",
        )
        p2p_xlsx = self.workdir / "p2p-strike.xlsx"
        wb = openpyxl.Workbook()
        ws_eth = wb.active
        ws_eth.title = "TAN-Fabric"
        ws_eth.append(["Source Hostname", "Source Port", "Dest Hostname", "Dest Port"])
        # Row 2: active valid ETH link
        ws_eth.append(["eth-leaf01", "swp1", "eth-leaf02", "swp1"])
        # Row 3: full-row strikethrough decommissioned link referencing removed server
        ws_eth.append(["eth-leaf01", "swp1", "decomm-gpu-99", "P1"])
        for col in range(1, 5):
            ws_eth.cell(row=3, column=col).font = Font(strike=True)
        # Row 4: partial/incomplete row with strikethrough on Source Hostname -> MUST skip before ConversionError!
        ws_eth.append(["decomm-half-row", "", "", ""])
        ws_eth.cell(row=4, column=1).font = Font(strike=True)
        # Row 5: second active ETH link (will be styled with `<strike val="0"/>` in raw XML to prove non-strike!)
        ws_eth.append(["eth-leaf01", "swp2", "eth-leaf02", "swp2"])
        ws_eth.cell(row=5, column=1).font = Font(bold=True, strike=False)

        ws_clean_eth = wb.create_sheet("OOB-Fabric")
        ws_clean_eth.append(["Source Hostname", "Source Port", "Dest Hostname", "Dest Port"])
        ws_clean_eth.append(["eth-leaf01", "swp48", "eth-leaf02", "swp48"])

        ws_ib = wb.create_sheet("IB-CL-Fabric")
        ws_ib.append(["Source Hostname", "Source Port", "Dest Hostname", "Dest Port"])
        ws_ib.append(["ib-spine01", "1/1/1", "ib-leaf01", "1/1/1"])
        ws_ib.append(["ib-spine01", "1/1/2", "decomm-ib-leaf99", "1/1/2"])
        ws_ib.cell(row=3, column=3).font = Font(strike=True)
        wb.save(p2p_xlsx)
        wb.close()

        # Explicitly inject `<strike val="0"/>` and `<strike val="false"/>` into non-strikethrough fonts in xl/styles.xml
        raw_zip = p2p_xlsx.read_bytes()
        patched_xlsx = self.workdir / "p2p-strike-explicit-val0.xlsx"
        with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zin, zipfile.ZipFile(patched_xlsx, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "xl/styles.xml":
                    xml_txt = data.decode("utf-8")
                    # Inject `<strike val="0"/>` into the very first `<font>` (default non-strike font 0)
                    xml_txt = xml_txt.replace("<font>", '<font><strike val="0"/>', 1)
                    data = xml_txt.encode("utf-8")
                zout.writestr(item, data)

        # 1) ETH scope
        err_eth = io.StringIO()
        with redirect_stderr(err_eth):
            eth_model = P2P_STD.standardize_p2p_workbook(
                patched_xlsx,
                sheet_scope="eth",
                devices_csv_path=devices_csv,
            )
        self.assertEqual(3, len(eth_model.links))
        eth_pairs = [
            (lk.src.canonical_device, lk.src.raw_port, lk.dst.canonical_device, lk.dst.raw_port)
            for lk in eth_model.links
        ]
        self.assertEqual(
            [
                ("eth-leaf01", "swp1", "eth-leaf02", "swp1"),
                ("eth-leaf01", "swp2", "eth-leaf02", "swp2"),
                ("eth-leaf01", "swp48", "eth-leaf02", "swp48"),
            ],
            eth_pairs,
        )
        self.assertEqual(frozenset(), eth_model.unknown_devices)
        self.assertEqual(0, eth_model.unchecked_link_count)
        self.assertIn(
            "[P2P-STRIKE] Skipped 2 strikethrough decommissioned row(s) in 'TAN-Fabric'",
            err_eth.getvalue(),
        )
        self.assertTrue(
            any("Skipped 2 strikethrough decommissioned row(s) in 'TAN-Fabric'" in d for d in eth_model.diagnostics)
        )
        self.assertNotIn("OOB-Fabric", err_eth.getvalue())

        # 2) IB scope
        err_ib = io.StringIO()
        with redirect_stderr(err_ib):
            ib_model = P2P_STD.standardize_p2p_workbook(
                patched_xlsx,
                sheet_scope="ib",
                devices_csv_path=devices_csv,
            )
        self.assertEqual(1, len(ib_model.links))
        self.assertEqual("ib-spine01", ib_model.links[0].src.canonical_device)
        self.assertEqual("ib-leaf01", ib_model.links[0].dst.canonical_device)
        self.assertEqual(frozenset(), ib_model.unknown_devices)
        self.assertIn(
            "[P2P-STRIKE] Skipped 1 strikethrough decommissioned row(s) in 'IB-CL-Fabric'",
            err_ib.getvalue(),
        )


class Bf3FirmwareLldpAndNonBcmFallbackTests(unittest.TestCase):
    """Spec 2 (Rule 1 & Rule 2): BF3 firmware `pf_mac + 16` / `rf0` (`21`/`20`) & non-BCM host fallback."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt24-2a-bf3-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()
        self.analyzer = _load_module("wt24_2a_lldp_analyzer", ANALYZER_PATH)

    def test_bf3_pf_mac_plus_16_rf0_delta_spare_tray_ambiguous_bmc_and_non_bcm_fallback(self) -> None:
        proj = self.workdir / "proj-gb300"
        (proj / "p2p-rules").mkdir(parents=True, exist_ok=True)
        (proj / "p2p-rules/01-inventory.log").write_text(
            "[Eth-SW]\nleaf*\n[GB300-GPU]\nsu*\n[Server]\ncpu-gen6-*\n",
            encoding="utf-8",
        )
        shutil.copy2(PORT_MAP_TEMPLATE_PATH, proj / "p2p-rules/02-port-mapping.log")
        (proj / "p2p-rules/03-splitter.log").write_text("", encoding="utf-8")
        (proj / "04-device-aliases.csv").write_text(
            "P2P Device Name,Alias\n"
            "su01-068,su01-068.cm.example.invalid\n"
            "su01-069,su01-069.cm.example.invalid\n"
            "su01-070,su01-070.cm.example.invalid\n"
            "su01-071,su01-071.cm.example.invalid\n"
            "su05-1173,su05-1173.cm.example.invalid\n"
            "cpu-gen6-01,cpu-gen6-01.cm.example.invalid\n",
            encoding="utf-8",
        )
        (proj / "04-host-interfaces.csv").write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            # 1) su01-068: BCM stores rf0 + PCIe PF MACs; BF3 advertises port_mac = pf_mac + 16 (0x10)!
            "bcm,su01-068,SN068,rf0,02:00:00:aa:01:68,192.0.2.68,,2026-12-23T01:00:00Z\n"
            "bcm,su01-068,SN068,enP22s22f0np0,02:00:00:bb:01:00,198.51.100.68,,2026-12-23T01:00:00Z\n"
            "bcm,su01-068,SN068,enP22s22f1np1,02:00:00:bb:01:01,198.51.100.168,,2026-12-23T01:00:00Z\n"
            # 2) su01-069: P1 & P2 cables swapped under pf_mac + 16!
            "bcm,su01-069,SN069,rf0,02:00:00:aa:01:69,192.0.2.69,,2026-12-23T01:00:00Z\n"
            "bcm,su01-069,SN069,enP22s22f0np0,02:00:00:bb:02:00,198.51.100.69,,2026-12-23T01:00:00Z\n"
            "bcm,su01-069,SN069,enP22s22f1np1,02:00:00:bb:02:01,198.51.100.169,,2026-12-23T01:00:00Z\n"
            # 3) Spare tray su05-1173 (installed by mistake into su01-071's slot!)
            "bcm,su05-1173,SN1173,rf0,02:00:00:aa:05:73,192.0.2.173,,2026-12-23T01:00:00Z\n"
            "bcm,su05-1173,SN1173,enP22s22f0np0,02:00:00:bb:05:00,198.51.100.173,,2026-12-23T01:00:00Z\n"
            # 4) su01-070: rf0 ONLY in CSV (no PF MACs populated yet!) -> dev_mac - port_mac == 21 (P1) vs 20 (P2)
            "bcm,su01-070,SN070,rf0,02:00:00:aa:01:70,192.0.2.70,,2026-12-23T01:00:00Z\n"
            "bcm,su01-072,SN072,rf0,02:00:00:aa:01:72,192.0.2.72,,2026-12-23T01:00:00Z\n"
            # 5) Ambiguous duplicate rf0 MAC across two hosts -> SW_LLDP_PRESENT ("ambiguous BMC MAC across multiple hosts")
            "bcm,dup-host-a,SNA,rf0,02:00:00:aa:99:99,192.0.2.201,,2026-12-23T01:00:00Z\n"
            "bcm,dup-host-b,SNB,rf0,02:00:00:aa:99:99,192.0.2.202,,2026-12-23T01:00:00Z\n"
            "bcm,dup-host-a,SNA,enP22s22f0np0,02:00:00:bb:98:00,,,\n"
            # 6) cpu-gen6-02 has manual rf0 ONLY (zero non-BMC MAC entries!) -> Rule 2 still confirms data port!
            "manual,cpu-gen6-02,,rf0,02:00:00:dd:02:00,192.0.2.220,,\n",
            encoding="utf-8",
        )

        dot_file = self.workdir / "gb300-lldpq.dot"
        dot_file.write_text(
            'graph "lldp" {\n'
            # swp1: su01-068:P1 with pf_mac + 16 (02:00:00:bb:01:10) -> CONFIRMED_HOST_MAC
            '  "leaf01":"swp1" -- "su01-068":"P1"\n'
            # swp2 & swp3: su01-069 P1/P2 swapped with pf_mac + 16 -> WRONG_HOST_MAC + FIX-01 Swap
            '  "leaf01":"swp2" -- "su01-069":"P1"\n'
            '  "leaf01":"swp3" -- "su01-069":"P2"\n'
            # swp4: expected su01-071:P1, actual spare tray su05-1173 -> WRONG_HOST_MAC naming su05-1173
            '  "leaf01":"swp4" -- "su01-071":"P1"\n'
            # swp5: su01-070:P1 (rf0 only in CSV, dev_mac 0x25 - port_mac 0x10 == 21 -> P1) -> CONFIRMED_HOST_MAC
            '  "leaf01":"swp5" -- "su01-070":"P1"\n'
            # swp6: su01-070:P2 expected, but dev_mac 0x25 - port_mac 0x10 == 21 (P1) -> WRONG_HOST_MAC
            '  "leaf01":"swp6" -- "su01-070":"P2"\n'
            # swp7: su01-072:P1 expected, dev_mac 0x25 - port_mac 0x01 == 36 (unrecognized) -> SW_LLDP_PRESENT
            '  "leaf01":"swp7" -- "su01-072":"P1"\n'
            # swp8: ambiguous duplicate rf0 BMC MAC -> SW_LLDP_PRESENT ("ambiguous BMC MAC across multiple hosts")
            '  "leaf01":"swp8" -- "su01-068":"P2"\n'
            # swp9: Rule 2 non-BCM host cpu-gen6-01 (zero entries in CSV) with OS hostname + MAC -> unverified
            '  "leaf01":"swp9" -- "cpu-gen6-01":"enp1s0f0"\n'
            # swp10: Rule 2 non-BCM host cpu-gen6-02 (only rf0 in CSV, zero non-BMC MACs) -> unverified
            '  "leaf01":"swp10" -- "cpu-gen6-02":"enp1s0f0"\n'
            # swp11: Rule 2 negative guard: su01-068 HAS non-BMC NIC MACs in CSV, unknown MAC -> SW_LLDP_PRESENT!
            '  "leaf02":"swp11" -- "su01-068":"P1"\n'
            # swp12: Rule 2 negative guard: cpu-gen6-01 advertises MAC owned by su01-068 -> WRONG_HOST_MAC!
            '  "leaf02":"swp12" -- "cpu-gen6-01":"enp1s0f1"\n'
            '  "leaf02":"swp13" -- "dup-host-a":"enP22s22f0np0"\n'
            '}\n',
            encoding="utf-8",
        )
        archive = self.workdir / "20261223-0300-prod.tar.gz"
        _write_eth_archive(
            archive,
            {
                "leaf01.info": _nv_show_interface_bytes([
                    ("swp1", "up", "node-02-00-00-aa-01-68-device-02-00-00-bb-01-25", "02:00:00:bb:01:10"),
                    ("swp2", "up", "node-02-00-00-aa-01-69-device-02-00-00-bb-02-25", "02:00:00:bb:02:11"),
                    ("swp3", "up", "node-02-00-00-aa-01-69-device-02-00-00-bb-02-25", "02:00:00:bb:02:10"),
                    ("swp4", "up", "node-02-00-00-aa-05-73-device-02-00-00-bb-05-25", "02:00:00:bb:05:10"),
                    ("swp5", "up", "node-02-00-00-aa-01-70-device-02-00-00-cc-01-25", "02:00:00:cc:01:10"),
                    ("swp6", "up", "node-02-00-00-aa-01-70-device-02-00-00-cc-01-25", "02:00:00:cc:01:10"),
                    ("swp7", "up", "node-02-00-00-aa-01-72-device-02-00-00-cc-02-25", "02:00:00:cc:02:01"),
                    ("swp8", "up", "node-02-00-00-aa-99-99-device-02-00-00-bb-99-25", "02:00:00:bb:99:10"),
                    ("swp9", "up", "cpu-gen6-01.cm.example.invalid", "02:00:00:dd:01:01"),
                    ("swp10", "up", "cpu-gen6-02", "02:00:00:dd:02:11"),
                ]),
                "leaf02.info": _nv_show_interface_bytes([
                    ("swp11", "up", "su01-068", "02:00:00:ee:ff:99"),
                    ("swp12", "up", "cpu-gen6-01", "02:00:00:bb:01:00"),
                    ("swp13", "up", "node-02-00-00-aa-99-99-device-02-00-00-bb-98-25", "02:00:00:bb:98:10"),
                ]),
            },
        )
        out_dir = self.workdir / "reports"
        payload_json = self.workdir / "eth-lldpq.json"
        proc = subprocess.run(
            [
                sys.executable, "-B", str(ANALYZER_PATH),
                "--project-dir", str(proj),
                "--archive", str(archive),
                "--dot", str(dot_file),
                "--inventory", str(proj / "p2p-rules/01-inventory.log"),
                "--device-aliases", str(proj / "04-device-aliases.csv"),
                "--output-dir", str(out_dir),
                "--payload-json", str(payload_json),
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)

        payload = json.loads(payload_json.read_text(encoding="utf-8"))
        matching = {r["interface_a"]: r for r in payload["matching_links"]}
        loose_matching = {r["interface_a"]: r for r in payload["loose_matching_links"]}
        miswired = {r["interface_a"]: r for r in payload["miswired_links"]}
        wire_by_port = {r["local_port"]: r for r in payload["rows"]}

        # Rule 1a: pf_mac + 16 match -> CONFIRMED_HOST_MAC in Loose_Matching_Links (OCP-25-03)
        self.assertEqual("CONFIRMED_HOST_MAC", loose_matching["swp1"]["status"])
        self.assertEqual("su01-068", loose_matching["swp1"]["actual_peer_host"])
        self.assertEqual("enP22s22f0np0", loose_matching["swp1"]["actual_peer_port"])

        # Rule 1b: pf_mac + 16 P1/P2 swap -> WRONG_HOST_MAC + shared FIX-XX Swap group
        self.assertEqual("WRONG_HOST_MAC", miswired["swp2"]["status"])
        self.assertEqual("WRONG_HOST_MAC", miswired["swp3"]["status"])
        self.assertTrue(miswired["swp2"].get("fix_group", "").startswith("FIX-"))
        self.assertEqual(miswired["swp2"]["fix_group"], miswired["swp3"]["fix_group"])

        # Rule 1c: Spare tray su05-1173 in su01-071 slot -> WRONG_HOST_MAC naming su05-1173
        self.assertEqual("WRONG_HOST_MAC", miswired["swp4"]["status"])
        self.assertEqual("su05-1173", miswired["swp4"]["actual_peer_host"])
        self.assertEqual("enP22s22f0np0", miswired["swp4"]["actual_peer_port"])
        self.assertIn("su05-1173", miswired["swp4"]["detail"])
        self.assertTrue(wire_by_port["swp4"]["connection_health"].startswith("wrong device:"))

        # Rule 1d: rf0-only host in CSV with dev_mac - port_mac == 21 -> P1 in Loose_Matching_Links (OCP-25-03)
        self.assertEqual("CONFIRMED_HOST_MAC", loose_matching["swp5"]["status"])
        self.assertEqual("su01-070", loose_matching["swp5"]["actual_peer_host"])
        self.assertEqual("WRONG_HOST_MAC", miswired["swp6"]["status"])
        pending = {r["interface_a"]: r for r in payload["unconfirmed_links"]}
        self.assertEqual("SW_LLDP_PRESENT", pending["swp7"]["status"])
        self.assertIn("host confirmed via BMC MAC, port unverified", pending["swp7"]["detail"])

        # Rule 1e: Ambiguous BMC MAC across multiple hosts -> SW_LLDP_PRESENT
        self.assertEqual("SW_LLDP_PRESENT", pending["swp8"]["status"])
        self.assertIn("ambiguous BMC MAC across multiple hosts", pending["swp8"]["detail"])

        # Its own unique PF MAC is sufficient even when the BMC MAC was filtered.
        self.assertEqual("dup-host-a", loose_matching["swp13"]["actual_peer_host"])
        self.assertEqual("enP22s22f0np0", loose_matching["swp13"]["actual_peer_port"])

        # A hostname and MAC Port ID alone cannot prove a named interface.
        for port in ("swp9", "swp10"):
            self.assertNotIn(port, matching)
            self.assertNotIn(port, loose_matching)
            self.assertIn("lacks a verified LLDP interface", pending[port]["detail"])

        # Rule 2 negative guards
        self.assertEqual("SW_LLDP_PRESENT", pending["swp11"]["status"])
        self.assertEqual("WRONG_HOST_MAC", miswired["swp12"]["status"])

        # Direct unit check on expected_peer_matches for BF3 pf_mac+16 & Rule 2
        inv_pats, inv_order = self.analyzer.load_inventory(proj / "p2p-rules/01-inventory.log")
        pm_rules = self.analyzer.load_port_mapping_rules(proj / "p2p-rules/02-port-mapping.log")
        aliases = self.analyzer.load_device_aliases(proj / "04-device-aliases.csv")
        hi, _ = self.analyzer.load_host_interfaces_index(
            proj / "04-host-interfaces.csv",
            inventory_patterns=inv_pats,
            inventory_order=inv_order,
            port_mapping_rules=pm_rules,
            aliases=aliases,
        )
        bf_state = self.analyzer.InterfaceState(
            "swp1", "up", "up", "100G", "swp",
            "node-02-00-00-aa-01-68-device-02-00-00-bb-01-25",
            "02:00:00:bb:01:10",
        )
        self.assertTrue(
            self.analyzer.expected_peer_matches(
                bf_state,
                self.analyzer.Endpoint("su01-068", "P1"),
                aliases,
                peer_role="gb300-gpu",
                port_mapping_rules=pm_rules,
                host_index=hi,
            )
        )
        cpu_state = self.analyzer.InterfaceState(
            "swp9", "up", "up", "100G", "swp", "cpu-gen6-01", "02:00:00:dd:01:01"
        )
        self.assertFalse(
            self.analyzer.expected_peer_matches(
                cpu_state,
                self.analyzer.Endpoint("cpu-gen6-01", "enp1s0f0"),
                aliases,
                peer_role="server",
                port_mapping_rules=pm_rules,
                host_index=hi,
            )
        )


class EthReportLinkIdColumnOrderAndHeaderPaletteTests(unittest.TestCase):
    """Spec 3: Leftmost `ID` (`100001+` / `NV30xxx`), reordered columns, and 5-group header colors."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt24-2a-id-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_persistent_link_ids_nv30xxx_overlay_wire_isolation_and_5_group_header_colors(self) -> None:
        proj = self.workdir / "DAY0-Prepare/2099-id-site"
        (proj / "p2p-rules").mkdir(parents=True, exist_ok=True)
        out_p2p = proj / "99-output-p2p"
        out_p2p.mkdir(parents=True, exist_ok=True)
        mon_dir = proj / "99-output-monitor"
        mon_dir.mkdir(parents=True, exist_ok=True)
        (proj / "01-global.yaml").write_text("schema_version: 2\ncommon:\n  timezone: UTC\n", encoding="utf-8")
        (proj / "02-devices_config.csv").write_text("hostname,type\nleaf01,eth\nleaf02,eth\n", encoding="utf-8")
        (proj / "p2p-rules/01-inventory.log").write_text("[Eth-SW]\nleaf*\n", encoding="utf-8")
        (proj / "04-device-aliases.csv").write_text(
            "P2P Device Name,Alias\ngpu-02,su01-gpu02\n", encoding="utf-8"
        )

        # Round 1: 3 planned links (1 Matching, 1 Miswired, 1 Missing) + 1 Undefined link
        dot1 = out_p2p / "plan-lldpq.dot"
        dot1.write_text(
            '"leaf01":"swp1" -- "leaf02":"swp1"\n'
            '"leaf01":"swp2" -- "gpu-02":"eth0"\n'
            '"leaf01":"swp3" -- "leaf02":"swp3"\n',
            encoding="utf-8",
        )
        arch1 = self.workdir / "20261223-0400-prod.tar.gz"
        _write_eth_archive(
            arch1,
            {
                "leaf01.info": _nv_show_interface_bytes([
                    ("swp1", "up", "leaf02", "swp1"),
                    ("swp2", "up", "rogue-srv", "eth9"),
                    ("swp3", "down", "", ""),
                    ("swp99", "up", "mystery-box", "eth0"),
                ]),
                "leaf02.info": _nv_show_interface_bytes([
                    ("swp1", "up", "leaf01", "swp1"),
                    ("swp3", "down", "", ""),
                ]),
            },
        )
        wire1 = self.workdir / "eth-lldpq-1.json"
        r1 = subprocess.run(
            [
                sys.executable, "-B", str(ANALYZER_PATH),
                "--project-dir", str(proj),
                "--archive", str(arch1),
                "--dot", str(dot1),
                "--inventory", str(proj / "p2p-rules/01-inventory.log"),
                "--device-aliases", str(proj / "04-device-aliases.csv"),
                "--output-dir", str(out_p2p),
                "--payload-json", str(wire1),
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(1, r1.returncode, r1.stdout + r1.stderr)
        xlsx1 = out_p2p / "20261223-0400-prod-ethernet-topology-validation.xlsx"
        self.assertTrue((mon_dir / "link-id-ledger.json").is_file())

        m1 = _read_sheet_rows(xlsx1, "Matching_Links")
        mis1 = _read_sheet_rows(xlsx1, "Miswired_Links")
        miss1 = _read_sheet_rows(xlsx1, "Down_Links")
        u1 = _read_sheet_rows(xlsx1, "Undefined_Links")

        self.assertEqual(EXPECTED_RESULT_HEADERS, m1[0])
        self.assertEqual(EXPECTED_ANOMALY_HEADERS, mis1[0])
        self.assertEqual(EXPECTED_ANOMALY_HEADERS, miss1[0])
        self.assertEqual(EXPECTED_UNDEFINED_HEADERS, u1[0])

        id_swp1 = m1[1][0]
        id_swp2 = mis1[1][0]
        id_swp3 = miss1[1][0]
        id_swp99 = u1[1][0]
        self.assertEqual({"100001", "100002", "100003", "100004"}, {id_swp1, id_swp2, id_swp3, id_swp99})
        # Verify Expected* before A Remote* and Source Ref at the very end!
        self.assertEqual(("gpu-02", "su01-gpu02", "eth0", "rogue-srv", "eth9"),
                         (mis1[1][7], mis1[1][8], mis1[1][9], mis1[1][10], mis1[1][11]))
        self.assertEqual("DOT:2", mis1[1][18])
        self.assertEqual("DOT:1", m1[1][16])

        # Verify wire JSON has ZERO `"ID"` keys anywhere
        wire_doc = json.loads(wire1.read_text(encoding="utf-8"))
        stack = [wire_doc]
        seen_keys: set[str] = set()
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                seen_keys.update(cur.keys())
                stack.extend(cur.values())
            elif isinstance(cur, list):
                stack.extend(cur)
        self.assertNotIn("ID", seen_keys)

        # Verify 5 semantic header group colors on row 0 across Matching, Miswired, Missing, Undefined!
        expected_miswired_colors = [
            "#1E3A5F", "#1E3A5F",                                          # Group 1: ID, SU/POD
            "#2B547E", "#2B547E", "#2B547E", "#2B547E", "#2B547E",        # Group 2: Link Type..A Oper
            "#2E6B3E", "#2E6B3E", "#2E6B3E",                              # Group 3: Expected*
            "#7A4B1E", "#7A4B1E", "#7A4B1E", "#7A4B1E", "#7A4B1E",        # Group 4: A Remote*..B Remote*
            "#4A3B6B", "#4A3B6B", "#4A3B6B", "#4A3B6B",                    # Group 5: Detail, Fix_Group, Suggested_Action, Source Ref
        ]
        mis_styles = _extract_row1_header_styles(xlsx1, "Miswired_Links")
        self.assertEqual(EXPECTED_ANOMALY_HEADERS, [h for h, _, _, _ in mis_styles])
        self.assertEqual(expected_miswired_colors, [bg for _, bg, _, _ in mis_styles])
        self.assertTrue(all(fg == "#FFFFFF" and bold for _, _, fg, bold in mis_styles))

        undef_styles = _extract_row1_header_styles(xlsx1, "Undefined_Links")
        self.assertEqual(
            ["#1E3A5F", "#1E3A5F", "#2B547E", "#2B547E", "#2B547E", "#7A4B1E", "#7A4B1E", "#4A3B6B"],
            [bg for _, bg, _, _ in undef_styles],
        )

        # Round 2: Write online `fault-id-map.json` (`NV30008` open on swp2, `NV30099` closed on swp3) -> rebuilds XLSX!
        link_id_ledger.write_fault_id_map(
            mon_dir,
            "eth",
            [
                {
                    "fault_id": "NV30008",
                    "status": "Open",
                    "local_device": "leaf01",
                    "local_port": "swp2",
                    "z_node": "su01-gpu02",
                    "z_port": "eth0",
                },
                {
                    "fault_id": "NV30099",
                    "status": "Closed",
                    "local_device": "leaf01",
                    "local_port": "swp3",
                    "z_node": "leaf02",
                    "z_port": "swp3",
                },
            ],
            alias_map={"su01-gpu02": "gpu-02"},
        )
        r2 = subprocess.run(
            [
                sys.executable, "-B", str(ANALYZER_PATH),
                "--project-dir", str(proj),
                "--archive", str(arch1),
                "--dot", str(dot1),
                "--inventory", str(proj / "p2p-rules/01-inventory.log"),
                "--device-aliases", str(proj / "04-device-aliases.csv"),
                "--output-dir", str(out_p2p),
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(1, r2.returncode, r2.stdout + r2.stderr)
        mis2 = _read_sheet_rows(xlsx1, "Miswired_Links")
        miss2 = _read_sheet_rows(xlsx1, "Down_Links")
        self.assertEqual(f"NV30008 ({id_swp2})", mis2[1][0])
        self.assertEqual(id_swp3, miss2[1][0], "Closed ticket must NOT prefix NV30xxx")

        # Round 3: Reorder DOT lines, fix swp2 & swp3 -> Matching, and add a brand-new link swp4 -> gets 100005!
        dot3 = out_p2p / "plan-lldpq.dot"
        dot3.write_text(
            '"leaf01":"swp4" -- "leaf02":"swp4"\n'
            '"leaf02":"swp3" -- "leaf01":"swp3"\n'
            '"leaf01":"swp2" -- "gpu-02":"eth0"\n'
            '"leaf01":"swp1" -- "leaf02":"swp1"\n',
            encoding="utf-8",
        )
        # Ticket NV30008 closed after fix
        link_id_ledger.write_fault_id_map(mon_dir, "eth", [])
        arch3 = self.workdir / "20261223-0405-prod.tar.gz"
        _write_eth_archive(
            arch3,
            {
                "leaf01.info": _nv_show_interface_bytes([
                    ("swp1", "up", "leaf02", "swp1"),
                    ("swp2", "up", "su01-gpu02", "eth0"),
                    ("swp3", "up", "leaf02", "swp3"),
                    ("swp4", "up", "leaf02", "swp4"),
                ]),
                "leaf02.info": _nv_show_interface_bytes([
                    ("swp1", "up", "leaf01", "swp1"),
                    ("swp3", "up", "leaf01", "swp3"),
                    ("swp4", "up", "leaf01", "swp4"),
                ]),
            },
        )
        r3 = subprocess.run(
            [
                sys.executable, "-B", str(ANALYZER_PATH),
                "--project-dir", str(proj),
                "--archive", str(arch3),
                "--dot", str(dot3),
                "--inventory", str(proj / "p2p-rules/01-inventory.log"),
                "--device-aliases", str(proj / "04-device-aliases.csv"),
                "--output-dir", str(out_p2p),
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, r3.returncode, r3.stdout + r3.stderr)
        xlsx3 = out_p2p / "20261223-0405-prod-ethernet-topology-validation.xlsx"
        m3 = {row[5]: row[0] for row in _read_sheet_rows(xlsx3, "Matching_Links")[1:]}
        self.assertEqual(id_swp1, m3["swp1"])
        self.assertEqual(id_swp2, m3["swp2"])
        self.assertEqual(id_swp3, m3["swp3"])
        self.assertEqual("100005", m3["swp4"])


class SystemdRootVenvDiscoveryAndFaultMapExportTests(unittest.TestCase):
    """Spec 4: Cross-user `systemd root` venv discovery (`t1029u`) + `fault-id-map.json` export."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt24-2a-sync-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()
        self.post_mod = _load_module("wt24_2a_eth_post", ETH_POST_COLLECT_PATH)
        self.sync_mod = _load_module("wt24_2a_it_sync", ISSUE_SYNC_PATH)
        self.precheck_mod = _load_module("wt24_2a_precheck", FORMAT_PRECHECK_PATH)

    def _make_venv_home(self, home_dir: Path, *, dir_mode: int = 0o755) -> Path:
        venv_bin = home_dir / ".venvs/http/cabletracker/bin"
        venv_bin.mkdir(parents=True, exist_ok=True)
        for d in (
            home_dir,
            home_dir / ".venvs",
            home_dir / ".venvs/http",
            home_dir / ".venvs/http/cabletracker",
            venv_bin,
        ):
            d.chmod(dir_mode)
        py = venv_bin / "python"
        py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        py.chmod(0o755)
        return py

    def test_systemd_root_discovers_operator_venv_via_ssh_home_and_project_owner_uid(self) -> None:
        root_home = self.workdir / "root-home"
        root_home.mkdir(mode=0o700)
        ssh_home = self.workdir / "ssh-op-home"
        ssh_py = self._make_venv_home(ssh_home)
        owner_home = self.workdir / "project-owner-home"
        owner_py = self._make_venv_home(owner_home)

        proj = self.workdir / "DAY0-Prepare/2026-t1029u"
        proj.mkdir(parents=True)
        activate_link = self.workdir / "DAY0-Prepare/activate-project"
        activate_link.symlink_to("2026-t1029u")

        fake_pw = pwd.struct_passwd(("t1029u", "x", os.geteuid(), os.getegid(), "", str(owner_home), "/bin/bash"))
        real_isfile = os.path.isfile

        def _hide_system_venvs(p):
            s = str(p)
            if s.startswith(("/var/lib/http-ztp/", "/opt/http-ztp/")):
                return False
            return real_isfile(p)

        with (
            mock.patch.object(os, "geteuid", return_value=0),
            mock.patch.object(pwd, "getpwuid", return_value=fake_pw),
            mock.patch.object(os.path, "isfile", side_effect=_hide_system_venvs),
            mock.patch.object(self.sync_mod, "CONTAINER_ENGINE_PYTHON", "/opt/http-ztp/venv/bin/python"),
            mock.patch.object(self.sync_mod, "HTTP_ROOT", self.workdir),
            mock.patch.object(self.post_mod, "HTTP_ROOT", self.workdir),
        ):
            # 1) When HTTP_ZTP_OPERATOR_SSH_HOME has a valid venv, it wins before project owner home
            with mock.patch.dict(
                os.environ,
                {"HOME": str(root_home), "HTTP_ZTP_OPERATOR_SSH_HOME": str(ssh_home)},
                clear=False,
            ):
                self.assertEqual(str(ssh_py), self.post_mod._discover_issue_tracker_engine_python(proj))
                self.assertEqual(str(ssh_py), self.sync_mod._default_engine_python(project=proj))

            # 2) When HOME=/root and HTTP_ZTP_OPERATOR_SSH_HOME is unset, project owner's pw_dir wins!
            env_root_only = {k: v for k, v in os.environ.items() if k != "HTTP_ZTP_OPERATOR_SSH_HOME"}
            env_root_only["HOME"] = str(root_home)
            with mock.patch.dict(os.environ, env_root_only, clear=True):
                self.assertEqual(str(owner_py), self.post_mod._discover_issue_tracker_engine_python(proj))
                self.assertEqual(str(owner_py), self.sync_mod._default_engine_python(project=proj))
                # Also works via DAY0-Prepare/activate-project when project=None!
                self.assertEqual(str(owner_py), self.post_mod._discover_issue_tracker_engine_python(None))
                self.assertEqual(str(owner_py), self.sync_mod.parse_args([]).engine_python)

                # 3) Group-writable `.venvs/http/cabletracker` (`0o775`) MUST be rejected!
                (owner_home / ".venvs/http/cabletracker").chmod(0o775)
                self.assertEqual(sys.executable, self.post_mod._discover_issue_tracker_engine_python(proj))
                self.assertEqual(sys.executable, self.sync_mod._default_engine_python(project=proj))
                (owner_home / ".venvs/http/cabletracker").chmod(0o755)

            # 4) Foreign UID (neither 0, geteuid, nor project_owner_uid) MUST be rejected!
            real_lstat = os.lstat

            def _foreign_uid_lstat(p):
                st = real_lstat(p)
                if str(owner_home) in str(p):
                    vals = list(st)
                    vals[4] = 99999  # foreign untrusted UID
                    return os.stat_result(vals)
                return st

            with (
                mock.patch.dict(os.environ, env_root_only, clear=True),
                mock.patch.object(os, "lstat", side_effect=_foreign_uid_lstat),
            ):
                self.assertEqual(sys.executable, self.post_mod._discover_issue_tracker_engine_python(proj))
                self.assertEqual(sys.executable, self.sync_mod._default_engine_python(project=proj))

            # 5) N20-06: Arbitrary HOME owned by foreign UID MUST NOT be added to trusted_uids!
            foreign_home = self.workdir / "foreign-env-home"
            self._make_venv_home(foreign_home)

            def _foreign_env_home_lstat(p):
                st = real_lstat(p)
                if str(foreign_home) in str(p) or str(owner_home) in str(p):
                    vals = list(st)
                    vals[4] = 99999
                    return os.stat_result(vals)
                return st

            env_foreign_home = dict(env_root_only)
            env_foreign_home["HOME"] = str(foreign_home)
            with (
                mock.patch.dict(os.environ, env_foreign_home, clear=True),
                mock.patch.object(os, "lstat", side_effect=_foreign_env_home_lstat),
            ):
                self.assertEqual(sys.executable, self.post_mod._discover_issue_tracker_engine_python(proj))
                self.assertEqual(sys.executable, self.sync_mod._default_engine_python(project=proj))

            # 6) Escaping DAY0-Prepare/activate-project (`../outside-proj`) MUST NOT be trusted when project=None!
            outside_proj = self.workdir / "outside-proj"
            outside_proj.mkdir(parents=True, exist_ok=True)
            activate_link.unlink()
            activate_link.symlink_to("../outside-proj")
            try:
                with mock.patch.dict(os.environ, env_root_only, clear=True):
                    self.assertEqual(sys.executable, self.post_mod._discover_issue_tracker_engine_python(None))
                    self.assertEqual(sys.executable, self.sync_mod._default_engine_python(project=None))
            finally:
                activate_link.unlink()
                activate_link.symlink_to("2026-t1029u")

    def test_issue_tracker_sync_exports_eth_and_ib_fault_id_maps_and_fails_open_on_read_error(self) -> None:
        proj = self.workdir / "DAY0-Prepare/proj-fmap"
        (proj / "99-output-p2p").mkdir(parents=True, exist_ok=True)
        mon_dir = proj / "99-output-monitor"
        mon_dir.mkdir(parents=True, exist_ok=True)
        (proj / "04-device-aliases.csv").write_text(
            "P2P Device Name,Alias\ngpu-04,su04-host01\n", encoding="utf-8"
        )

        eth_tpl = copy.deepcopy(TEMPLATE["ETH Cabling"])
        ib_tpl = copy.deepcopy(TEMPLATE["IB Cabling"])
        eth_headers = list(eth_tpl["headers"])
        ib_headers = list(ib_tpl["headers"])
        e_idx = {h: i for i, h in enumerate(eth_headers)}
        i_idx = {h: i for i, h in enumerate(ib_headers)}

        def _cabling_row(headers_len, idx_map, fid, status, a_n, a_p, z_n, z_p):
            r = [""] * headers_len
            r[idx_map["Fault ID"]] = fid
            r[idx_map["Status"]] = status
            r[idx_map["A-Node"]] = a_n
            r[idx_map["A-Port"]] = a_p
            r[idx_map["Z-Node"]] = z_n
            r[idx_map["Z-Port"]] = z_p
            return r

        sheets_data = {
            "ETH Cabling": [
                list(eth_tpl["title"]),
                eth_headers,
                _cabling_row(len(eth_headers), e_idx, "NV30011", "Open", "leaf01", "swp1", "su04-host01", "P1"),
                _cabling_row(len(eth_headers), e_idx, "NV30012", "Closed", "leaf01", "swp2", "gpu-04", "P2"),
            ],
            "IB Cabling": [
                list(ib_tpl["title"]),
                ib_headers,
                _cabling_row(len(ib_headers), i_idx, "NV40021", "In Progress", "ib-leaf01", "sw1p1", "gpu-04", "mlx5_0"),
                _cabling_row(len(ib_headers), i_idx, "NV40022", "Closed", "ib-leaf01", "sw1p2", "gpu-04", "mlx5_1"),
            ],
        }
        fail_reads = {"active": False}
        precheck_mod = self.precheck_mod

        class _FakeReq:
            def __init__(self, fn):
                self._fn = fn

            def execute(self):
                return self._fn()

        class _FakeValues:
            def get(self_v, *, spreadsheetId, range):
                def _do():
                    if fail_reads["active"]:
                        raise RuntimeError("transient Google API 503 error")
                    sh, r1, r2, c1, c2 = precheck_mod.parse_range(range)
                    rows = sheets_data[sh]
                    sliced = rows[(r1 or 1) - 1 : r2]
                    return {"values": [r[(c1 or 1) - 1 : c2] for r in sliced]}

                return _FakeReq(_do)

        class _FakeSpreadsheets:
            def get(self_s, *, spreadsheetId, fields=None):
                if fail_reads["active"]:
                    return _FakeReq(lambda: (_ for _ in ()).throw(RuntimeError("transient 503")))
                return _FakeReq(
                    lambda: {
                        "sheets": [
                            {"properties": {"sheetId": 10, "title": "ETH Cabling"}},
                            {"properties": {"sheetId": 20, "title": "IB Cabling"}},
                        ]
                    }
                )

            def values(self_s):
                return _FakeValues()

        class _FakeService:
            def spreadsheets(self_s):
                return _FakeSpreadsheets()

        svc = _FakeService()
        logs: list[str] = []

        # 1) Export ETH Cabling fault-id-map.json
        res_eth = self.sync_mod.export_cabling_fault_id_map(
            project=proj,
            monitor_dir=mon_dir,
            domain_name="eth",
            spreadsheet_id="1" + "E" * 43,
            cabling_sheet="ETH Cabling",
            service=svc,
            log=logs.append,
        )
        self.assertEqual("exported", res_eth["status"])
        eth_map = link_id_ledger.load_fault_id_map(mon_dir, "eth")
        self.assertEqual(
            "NV30011",
            link_id_ledger.lookup_fault_id(eth_map, "leaf01", "swp1", "gpu-04", "P1"),
        )
        self.assertEqual(
            "",
            link_id_ledger.lookup_fault_id(eth_map, "leaf01", "swp2", "gpu-04", "P2"),
        )

        # 2) Export IB Cabling fault-id-map.json
        res_ib = self.sync_mod.export_cabling_fault_id_map(
            project=proj,
            monitor_dir=mon_dir,
            domain_name="ib",
            spreadsheet_id="1" + "E" * 43,
            cabling_sheet="IB Cabling",
            service=svc,
            log=logs.append,
        )
        self.assertEqual("exported", res_ib["status"])
        ib_map = link_id_ledger.load_fault_id_map(mon_dir, "ib")
        self.assertEqual(
            "NV40021",
            link_id_ledger.lookup_fault_id(ib_map, "ib-leaf01", "sw1p1", "gpu-04", "mlx5_0"),
        )
        self.assertEqual(
            "",
            link_id_ledger.lookup_fault_id(ib_map, "ib-leaf01", "sw1p2", "gpu-04", "mlx5_1"),
        )

        # 3) Transient API read error fails open and NEVER wipes cached fault-id-map.json!
        fail_reads["active"] = True
        before_bytes = link_id_ledger.fault_map_path(mon_dir, "eth").read_bytes()
        res_err = self.sync_mod.export_cabling_fault_id_map(
            project=proj,
            monitor_dir=mon_dir,
            domain_name="eth",
            spreadsheet_id="1" + "E" * 43,
            cabling_sheet="ETH Cabling",
            service=svc,
            log=logs.append,
        )
        self.assertEqual("error", res_err["status"])
        self.assertEqual(before_bytes, link_id_ledger.fault_map_path(mon_dir, "eth").read_bytes())

        # 4) Variant header names (`Local Device`, `Local Port`, `Z Node`, `Z Port`) also parse cleanly!
        alt_rows = [
            ["Title"],
            ["Fault ID", "Status", "Local Device", "Local Port", "Z Node", "Z Port"],
            ["NV30055", "Open", "leaf01", "swp10", "su04-host01", "P2"],
            ["NV30056", "Closed", "leaf01", "swp11", "su04-host01", "P2"],
        ]
        res_alt = self.sync_mod.export_cabling_fault_id_map(
            project=proj,
            monitor_dir=mon_dir,
            domain_name="eth",
            spreadsheet_id="1" + "E" * 43,
            cabling_sheet="ETH Cabling",
            preloaded_rows=alt_rows,
            header_row_1based=2,
            log=logs.append,
        )
        self.assertEqual("exported", res_alt["status"])
        eth_alt_map = link_id_ledger.load_fault_id_map(mon_dir, "eth")
        self.assertEqual(
            "NV30055",
            link_id_ledger.lookup_fault_id(eth_alt_map, "leaf01", "swp10", "gpu-04", "P2"),
        )
        self.assertEqual(
            "",
            link_id_ledger.lookup_fault_id(eth_alt_map, "leaf01", "swp11", "gpu-04", "P2"),
        )

    def test_p1_1_link_id_ledger_root_fchowns_lock_and_json_to_nonroot_project_owner(self) -> None:
        proj = self.workdir / "DAY0-Prepare/proj-chown"
        mon_dir = proj / "99-output-monitor"
        proj.mkdir(parents=True, exist_ok=True)
        op_uid, op_gid = 1042, 1042
        real_lstat = os.lstat
        fchown_calls: list[tuple[int, int]] = []
        chown_calls: list[tuple[str, int, int]] = []

        def _fake_lstat(p, *args, **kwargs):
            st = real_lstat(p, *args, **kwargs)
            if Path(p).resolve(strict=False) == proj.resolve(strict=False):
                vals = list(st)
                vals[4] = op_uid
                vals[5] = op_gid
                return os.stat_result(vals)
            return st

        with (
            mock.patch.object(os, "geteuid", return_value=0),
            mock.patch.object(os, "lstat", side_effect=_fake_lstat),
            mock.patch.object(os, "fchown", side_effect=lambda _fd, u, g: fchown_calls.append((u, g))),
            mock.patch.object(os, "chown", side_effect=lambda p, u, g, **_kw: chown_calls.append((str(p), u, g))),
        ):
            assigned = link_id_ledger.assign_link_ids("eth", ["eth|plan|leaf01:swp1<->leaf02:swp1"], monitor_dir=mon_dir)
            self.assertEqual("100001", assigned["eth|plan|leaf01:swp1<->leaf02:swp1"])
            link_id_ledger.write_fault_id_map(
                mon_dir,
                "eth",
                [{"fault_id": "NV30001", "status": "Open", "local_device": "leaf01", "local_port": "swp1", "z_node": "leaf02", "z_port": "swp1"}],
            )
        self.assertGreaterEqual(fchown_calls.count((op_uid, op_gid)), 3)

    def test_codex_r22_root_engine_exec_identity_drops_to_project_owner_and_refuses_foreign_uid(self) -> None:
        """Codex R22 2.6a (P1): `_engine_exec_identity_kwargs` drops root privileges to verified project owner."""
        op_uid, op_gid = 1042, 1042
        owner_home = self.workdir / "op-exec-home"
        owner_py = self._make_venv_home(owner_home)
        proj = self.workdir / "DAY0-Prepare/2026-op-exec"
        proj.mkdir(parents=True, exist_ok=True)
        fake_pw = pwd.struct_passwd(("t1029u", "x", op_uid, op_gid, "", str(owner_home), "/bin/bash"))

        real_lstat = os.lstat
        real_stat = os.stat

        def _owner_stat_for(target_uid: int):
            def _stat_fn(p, *args, **kwargs):
                st = real_stat(p, *args, **kwargs)
                ps = str(Path(p).resolve(strict=False))
                if ps == str(proj.resolve(strict=False)):
                    vals = list(st)
                    vals[4], vals[5] = op_uid, op_gid
                    return os.stat_result(vals)
                if str(owner_home.resolve(strict=False)) in ps:
                    vals = list(st)
                    vals[4], vals[5] = target_uid, op_gid
                    return os.stat_result(vals)
                return st
            return _stat_fn

        def _owner_lstat_for(target_uid: int):
            def _lstat_fn(p, *args, **kwargs):
                st = real_lstat(p, *args, **kwargs)
                ps = str(Path(p))
                if Path(p).resolve(strict=False) == proj.resolve(strict=False):
                    vals = list(st)
                    vals[4], vals[5] = op_uid, op_gid
                    return os.stat_result(vals)
                if str(owner_home) in ps or str(owner_home.resolve(strict=False)) in ps:
                    vals = list(st)
                    vals[4], vals[5] = target_uid, op_gid
                    return os.stat_result(vals)
                return st
            return _lstat_fn

        priv_ops: list[tuple[str, object]] = []
        logs: list[str] = []
        with (
            mock.patch.object(os, "geteuid", return_value=0),
            mock.patch.object(os, "stat", side_effect=_owner_stat_for(op_uid)),
            mock.patch.object(os, "lstat", side_effect=_owner_lstat_for(op_uid)),
            mock.patch.object(pwd, "getpwuid", return_value=fake_pw),
            mock.patch.object(os, "initgroups", side_effect=lambda u, g: priv_ops.append(("initgroups", (u, g)))),
            mock.patch.object(os, "setgid", side_effect=lambda g: priv_ops.append(("setgid", g))),
            mock.patch.object(os, "setuid", side_effect=lambda u: priv_ops.append(("setuid", u))),
        ):
            kw = self.sync_mod._engine_exec_identity_kwargs(
                str(owner_py), proj, base_env={"PATH": "/usr/bin", "HOME": "/root", "USER": "root"}, log=logs.append
            )
            self.assertIn("preexec_fn", kw)
            self.assertEqual(str(owner_home), kw["env"]["HOME"])
            self.assertEqual("t1029u", kw["env"]["USER"])
            self.assertEqual("t1029u", kw["env"]["LOGNAME"])
            self.assertTrue(any(str(op_uid) in m and str(owner_py.resolve()) in m for m in logs), logs)
            kw["preexec_fn"]()
            self.assertEqual(
                [("initgroups", ("t1029u", op_gid)), ("setgid", op_gid), ("setuid", op_uid)],
                priv_ops,
            )

        # Foreign UID interpreter (99999 != project_owner_uid 1042) MUST raise SyncError!
        with (
            mock.patch.object(os, "geteuid", return_value=0),
            mock.patch.object(os, "stat", side_effect=_owner_stat_for(99999)),
            mock.patch.object(os, "lstat", side_effect=_owner_lstat_for(99999)),
            mock.patch.object(pwd, "getpwuid", return_value=fake_pw),
        ):
            with self.assertRaises(self.sync_mod.SyncError):
                self.sync_mod._engine_exec_identity_kwargs(str(owner_py), proj)

        # Group-writable venv directory (`0o775`) MUST raise SyncError under root!
        (owner_home / ".venvs/http/cabletracker").chmod(0o775)
        try:
            with (
                mock.patch.object(os, "geteuid", return_value=0),
                mock.patch.object(os, "stat", side_effect=_owner_stat_for(op_uid)),
                mock.patch.object(os, "lstat", side_effect=_owner_lstat_for(op_uid)),
                mock.patch.object(pwd, "getpwuid", return_value=fake_pw),
            ):
                with self.assertRaises(self.sync_mod.SyncError):
                    self.sync_mod._engine_exec_identity_kwargs(str(owner_py), proj)
        finally:
            (owner_home / ".venvs/http/cabletracker").chmod(0o755)


class IntraRackLoadFreeWildcardAndBf3OobTests(unittest.TestCase):
    """#53 (`t1066u`, `t1067u`, `t1068u`) + `P0-2`/`P0-3`/`P1-3`:
    - `*intra-rack*.xlsx` excluded from main `p2p.xlsx` candidate selection & worker activity P2P check
    - Highest-version auto-discovery (`v1.2 > v1.1 > v1.0 > unversioned` + symlink support)
    - `Wildcard_Rack_Template` & `Wildcard_Rack_Instances` expansion + plain `OOB*` link sheet support + main `p2p.xlsx` fallback
    - Load-free `analyze_lldp.py` integration + `BF3-BMC` (`delta == 1`) + local `.xlsx` cache invalidation
    - `P0-2` `rf0` multi-port/multi-dev_mac guard + x86 single-DPU BDF (`en*f0np0`/`en*f1np1`)
    - `P0-3`/`P1-3` compound SU/POD (`DH1-SU1`, `102-SU1`, `AZ1-POD2`, `Phase1`), `<xf applyFont="0">`, & `BasicData` strike skip.
    """

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(
            dir=os.environ.get("HTTP_TEST_OWNED_ROOT") or None,
            prefix="wt24-polish-53-",
        )
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    @staticmethod
    def _save_wildcard_intra_rack(path: Path, *, tray1_bf3_port: str = "swp48") -> None:
        wb = openpyxl.Workbook()
        ws_tpl = wb.active
        ws_tpl.title = "Wildcard_Rack_Template"
        ws_tpl.append(["Switch_Role", "Switch_Port", "Peer_Category", "Peer_Slot", "Peer_Port", "VLAN_And_Function"])
        ws_tpl.append(["{TOR_A}", "swp1", "Compute_Tray", "{TRAY_01}", "LOM", "VLAN 2100"])
        ws_tpl.append(["{TOR_A}", tray1_bf3_port, "Compute_Tray", "{TRAY_01}", "BF3-BMC", "VLAN 1111"])
        ws_tpl.append(["{TOR_A}", "swp47", "Compute_Tray", "{TRAY_02}", "BF3-BMC", "VLAN 1111"])
        ws_tpl.append(["{TOR_B}", "swp1", "Compute_Tray", "{TRAY_01}", "BMC", "VLAN 1110"])
        ws_tpl.append(["{TOR_B}", "swp28", "NVSwitch_OOB", "{NVSW_01}", "eth0", "VLAN 1112"])
        ws_tpl.append(["{TOR_B}", "swp41", "PowerShelf", "{PSU_01}", "eth0", "VLAN 1113"])
        ws_tpl.append(["{TOR_B}", "swp42", "PowerShelf", "{PSU_02}", "eth0", "VLAN 1113"])

        ws_inst = wb.create_sheet("Wildcard_Rack_Instances")
        ws_inst.append(["Rack_No", "SU", "Rack_ID", "TOR_A", "TOR_B", "TRAY_Pattern", "NVSW_Pattern", "PSU_List"])
        ws_inst.append([
            1, "SU1", "102-r02rack06", "oob-leaf014", "oob-leaf015",
            "su01-gpu-gb300-[001-002].site.example.invalid",
            "nvlsw-102-r02rack06-sw[01-02]",
            "psu-102-r02rack06-psu1A,psu-102-r02rack06-psu1B",
        ])

        ws_sum = wb.create_sheet("Summary_And_Anomalies")
        ws_sum.append(["Summary Only", "80 ports/rack"])
        path.parent.mkdir(parents=True, exist_ok=True)
        wb.save(path)
        wb.close()

    def test_intra_rack_candidate_isolation_version_order_wildcard_and_bf3_bmc_load_free(self) -> None:
        if str(ROOT / "tools") not in sys.path:
            sys.path.insert(0, str(ROOT / "tools"))
        import _package_common as pkg_common

        proj = self.workdir / "DAY0-Prepare/2099-intra-site"
        (proj / "p2p").mkdir(parents=True)
        (proj / "p2p-rules").mkdir(parents=True)
        out_p2p = proj / "99-output-p2p"
        out_p2p.mkdir(parents=True)

        main_p2p = proj / "p2p/Site_P2P_v1.0.xlsx"
        wb_main = openpyxl.Workbook()
        wb_main.active.title = "TAN-Fabric"
        wb_main.active.append(["Source Hostname", "Source Port", "Dest Hostname", "Dest Port"])
        wb_main.active.append(["oob-leaf014", "swp51", "oob-spine01", "swp1"])
        wb_main.save(main_p2p)
        wb_main.close()

        self._save_wildcard_intra_rack(proj / "intra-rack.xlsx", tray1_bf3_port="swp46")
        self._save_wildcard_intra_rack(proj / "p2p/intra-rack_v1.0.xlsx", tray1_bf3_port="swp46")
        self._save_wildcard_intra_rack(proj / "p2p/P2P_intra_rack_v1.1.xlsx", tray1_bf3_port="swp46")
        self._save_wildcard_intra_rack(proj / "intra-rack_v1.2.xlsx", tray1_bf3_port="swp48")

        # 1) Main P2P candidate discovery strictly excludes all *intra-rack*.xlsx files!
        cands = pkg_common.project_p2p_candidates(proj)
        self.assertEqual((main_p2p.resolve(),), cands)
        self.assertEqual(main_p2p.resolve(), pkg_common.select_project_p2p_source(proj))

        # 2) Highest version `intra-rack_v1.2.xlsx` wins (`v1.2 > v1.1 > v1.0 > unversioned`)!
        chosen_ir = P2P_STD.discover_latest_intra_rack_workbook(proj)
        self.assertEqual((proj / "intra-rack_v1.2.xlsx").resolve(), chosen_ir)
        expanded = P2P_STD.load_intra_rack_links(chosen_ir)
        self.assertIn(("oob-leaf014", "swp48", "su01-gpu-gb300-001.site.example.invalid", "BF3-BMC"), expanded)
        self.assertIn(("oob-leaf015", "swp28", "nvlsw-102-r02rack06-sw01", "eth0"), expanded)
        self.assertIn(("oob-leaf015", "swp42", "psu-102-r02rack06-psu1B", "eth0"), expanded)

        # Plain link sheet `OOB Server-LF` + skipped `Summary*` sheet in standalone intra-rack workbook:
        plain_ir = self.workdir / "plain_intra-rack_v2.0.xlsx"
        wb_plain = openpyxl.Workbook()
        wb_plain.active.title = "Summary_Notes"
        wb_plain.active.append(["Switch", "Port", "Peer", "Port"])
        wb_plain.active.append(["should-skip", "swp1", "bad-peer", "eth0"])
        ws_oob = wb_plain.create_sheet("OOB Server-LF")
        ws_oob.append(["Source Hostname", "Source Port", "Dest Hostname", "Dest Port"])
        ws_oob.append(["oob-leaf014", "swp10", "srv-plain-01", "BMC"])
        wb_plain.save(plain_ir)
        wb_plain.close()
        self.assertEqual([("oob-leaf014", "swp10", "srv-plain-01", "BMC")], P2P_STD.load_intra_rack_links(plain_ir))

        # Zero-Customer-Info `OEM_Rules` + `Rack_Templates` + empty `Rack_Instances` auto-binding from BasicData + CSVs:
        zci_proj = self.workdir / "zci-proj"
        (zci_proj / "p2p-rules").mkdir(parents=True)
        wb_zci_p2p = openpyxl.Workbook()
        ws_zbd = wb_zci_p2p.active
        ws_zbd.title = "Basicdata"
        ws_zbd.append(["Name", "hostname", "Fabric", "Data Hall", "ROW", "RACK", "U", "Seq", "ROLE"])
        ws_zbd.append(["gb300-102-r02rack06-ct-01", "tray-001.example.invalid", "gb300", 102, "02", "06", 11, 1, ""])
        ws_zbd.append(["gb300-102-r02rack06-ct-02", "tray-002.example.invalid", "gb300", 102, "02", "06", 12, 2, ""])
        ws_zbd.append(["gb300-102-02r06-oob-01", "oob-leaf014", "gb300", 102, "02", "06", 45, 1, "oob"])
        ws_zbd.append(["gb300-102-02r06-oob-02", "oob-leaf015", "gb300", 102, "02", "06", 46, 2, "oob"])
        wb_zci_p2p.save(zci_proj / "p2p.xlsx")
        wb_zci_p2p.close()
        (zci_proj / "04-host-interfaces.csv").write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            "bcm,nvlsw-102-r02rack06-sw01,,eth0,02:00:00:77:00:01,192.0.2.71,,\n"
            "bcm,psu-102-r02rack06-psu1A,,eth0,02:00:00:77:00:11,192.0.2.81,,\n",
            encoding="utf-8",
        )
        zci_ir = zci_proj / "intra-rack_v1.0.xlsx"
        wb_zir = openpyxl.Workbook()
        ws_oem = wb_zir.active
        ws_oem.title = "OEM_Rules"
        ws_oem.append(["Template_Name", "Device_Type_Keyword", "Trays_Per_Rack", "ToRs_Per_Rack", "NVSwitches_Per_Rack", "PowerShelves_Mode", "Default_Active"])
        ws_oem.append(["Mini_GB300", "gb300", 2, 2, 1, "auto", "yes"])
        ws_rt = wb_zir.create_sheet("Rack_Templates")
        ws_rt.append(["Template_Name", "Switch_Role", "Switch_Port", "Peer_Category", "Peer_Slot", "Peer_Port", "Description"])
        ws_rt.append(["Mini_GB300", "{TOR_A}", "swp48", "Compute_Tray", "{TRAY_01}", "BF3-BMC", ""])
        ws_rt.append(["Mini_GB300", "{TOR_B}", "swp28", "NVSwitch_OOB", "{NVSW_01}", "eth0", ""])
        ws_rt.append(["Mini_GB300", "{TOR_B}", "swp41", "PowerShelf", "{PSU_01}", "eth0", ""])
        ws_ri = wb_zir.create_sheet("Rack_Instances")
        ws_ri.append(["Rack_No", "Template_Name", "SU", "Rack_ID", "TOR_A", "TOR_B", "TRAY_Pattern", "NVSW_Pattern", "PSU_Pattern"])
        wb_zir.save(zci_ir)
        wb_zir.close()
        self.assertEqual(
            [
                ("oob-leaf014", "swp48", "tray-001.example.invalid", "BF3-BMC"),
                ("oob-leaf015", "swp28", "nvlsw-102-r02rack06-sw01", "eth0"),
                ("oob-leaf015", "swp41", "psu-102-r02rack06-psu1A", "eth0"),
            ],
            P2P_STD.load_intra_rack_links(zci_ir, project_dir=zci_proj),
        )

        # 3) Load-free `analyze_lldp.py` integration + BF3-BMC (`delta == 1`) + cache invalidation!
        (proj / "p2p-rules/01-inventory.log").write_text(
            "[Eth-SW]\noob-*\nhs-leaf*\n[GB300-GPU]\nsu01-*\nsu05-*\n[NVL-SW]\nnvlsw-*\n[Server]\nx86-*\nquad-*\n",
            encoding="utf-8",
        )
        shutil.copy2(PORT_MAP_TEMPLATE_PATH, proj / "p2p-rules/02-port-mapping.log")
        (proj / "p2p-rules/03-splitter.log").write_text("", encoding="utf-8")
        (proj / "04-device-aliases.csv").write_text(
            "P2P Device Name,Alias\n"
            "su01-gpu-gb300-001.site.example.invalid,su01-001\n"
            "su01-gpu-gb300-002.site.example.invalid,su01-002\n"
            "su05-gpu-gb300-999.site.example.invalid,su05-999\n",
            encoding="utf-8",
        )
        (proj / "04-host-interfaces.csv").write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            "bcm,su01-001,SN001,rf0,02:00:00:aa:00:01,192.0.2.11,,2026-12-23T01:00:00Z\n"
            "bcm,su01-001,SN001,enP22s22f0np0,02:00:00:bb:00:10,198.51.100.11,,2026-12-23T01:00:00Z\n"
            "bcm,su05-999,SN999,rf0,02:00:00:aa:09:99,192.0.2.99,,2026-12-23T01:00:00Z\n"
            "bcm,x86-01,SNX1,rf0,02:00:00:dd:01:00,192.0.2.101,,2026-12-23T01:00:00Z\n"
            "bcm,x86-01,SNX1,enp170s0f0np0,02:00:00:dd:01:10,198.51.100.101,,2026-12-23T01:00:00Z\n"
            "bcm,x86-01,SNX1,enp170s0f1np1,02:00:00:dd:01:11,198.51.100.102,,2026-12-23T01:00:00Z\n"
            "bcm,quad-01,SNQ1,rf0,02:00:00:ee:04:00,192.0.2.140,,2026-12-23T01:00:00Z\n"
            "bcm,dualdev-01,SND1,rf0,02:00:00:ee:05:00,192.0.2.150,,2026-12-23T01:00:00Z\n",
            encoding="utf-8",
        )

        dot_file = out_p2p / "Site_P2P_v1.0-lldpq.dot"
        dot_file.write_text(
            'graph "lldp" {\n'
            '  "oob-leaf014":"swp51" -- "oob-spine01":"swp1"\n'
            '  "hs-leaf01":"swp1" -- "x86-01":"P1"\n'
            '  "hs-leaf01":"swp2" -- "quad-01":"P1"\n'
            '  "hs-leaf01":"swp3" -- "quad-01":"P2"\n'
            '  "hs-leaf01":"swp4" -- "quad-01":"P3"\n'
            '  "hs-leaf01":"swp5" -- "quad-01":"P4"\n'
            '  "hs-leaf01":"swp6" -- "dualdev-01":"P1"\n'
            '  "hs-leaf01":"swp7" -- "dualdev-01":"P2"\n'
            '}\n',
            encoding="utf-8",
        )

        def _nv_with_speed(rows: list[tuple[str, str, str, str, str]]) -> bytes:
            widths = (16, 14, 14, 10, 8, 10, 52, 24, 10)
            headers = ("Interface", "Admin Status", "Oper Status", "Speed", "MTU", "Type", "Remote Host", "Remote Port", "Summary")
            fmt = lambda cols: "".join(str(c).ljust(w) for c, w in zip(cols, widths))
            lines = ["# Execute Command: nv show interface", fmt(headers), fmt("-" * (w - 2) for w in widths)]
            for port, oper, spd, rhost, rport in rows:
                lines.append(fmt((port, "up", oper, spd, "9216", "swp", rhost, rport, "-")))
            return ("\n".join(lines) + "\n").encode("utf-8")

        arch = self.workdir / "20261223-0500-prod.tar.gz"
        _write_eth_archive(
            arch,
            {
                "oob-leaf014.info": _nv_with_speed([
                    ("swp51", "up", "100G", "oob-spine01", "swp1"),
                    ("swp1", "up", "1G", "", ""),
                    ("swp48", "up", "1G", "node-02-00-00-aa-00-01-device-02-00-00-cc-10-31", "02:00:00:cc:10:30"),
                    ("swp47", "up", "1G", "node-02-00-00-aa-09-99-device-02-00-00-cc-99-31", "02:00:00:cc:99:30"),
                ]),
                "oob-spine01.info": _nv_with_speed([
                    ("swp1", "up", "100G", "oob-leaf014", "swp51"),
                ]),
                "oob-leaf015.info": _nv_with_speed([
                    ("swp1", "up", "1G", "", ""),
                    ("swp28", "up", "1G", "nvlsw-102-r02rack06-sw01", "eth0"),
                    ("swp41", "up", "1G", "", ""),
                    ("swp42", "up", "1G", "", ""),
                ]),
                "hs-leaf01.info": _nv_with_speed([
                    ("swp1", "up", "100G", "node-02-00-00-dd-01-00-device-02-00-00-dd-01-35", "02:00:00:dd:01:20"),
                    ("swp2", "up", "100G", "node-02-00-00-ee-04-00-device-02-00-00-ee-04-25", "02:00:00:ee:04:10"),
                    ("swp3", "down", "100G", "", ""),
                    ("swp4", "down", "100G", "", ""),
                    ("swp5", "down", "100G", "", ""),
                    ("swp6", "up", "100G", "node-02-00-00-ee-05-00-device-02-00-00-ee-05-25", "02:00:00:ee:05:10"),
                    ("swp7", "up", "100G", "node-02-00-00-ee-05-00-device-02-00-00-ee-06-25", "02:00:00:ee:06:11"),
                ]),
            },
        )
        wire_json = self.workdir / "intra-wire.json"
        cmd = [
            sys.executable, "-B", str(ANALYZER_PATH),
            "--dot", str(dot_file),
            "--archive", str(arch),
            "--inventory", str(proj / "p2p-rules/01-inventory.log"),
            "--device-aliases", str(proj / "04-device-aliases.csv"),
            "--output-dir", str(out_p2p),
            "--payload-json", str(wire_json),
        ]
        run1 = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(1, run1.returncode, run1.stdout + run1.stderr)

        payload1 = json.loads(wire_json.read_text(encoding="utf-8"))
        m_by_ap = {(r["device_a"], r["interface_a"]): r for r in payload1["matching_links"]}
        lm_by_ap = {(r["device_a"], r["interface_a"]): r for r in payload1["loose_matching_links"]}
        w_by_ap = {(r["device_a"], r["interface_a"]): r for r in payload1["miswired_links"]}

        self.assertEqual("CONFIRMED_HOST_MAC", lm_by_ap[("oob-leaf014", "swp48")]["status"])
        self.assertEqual("WRONG_HOST_MAC", w_by_ap[("oob-leaf014", "swp47")]["status"])
        self.assertEqual("su05-999", w_by_ap[("oob-leaf014", "swp47")]["actual_peer_host"])
        self.assertEqual("CONFIRMED_SW_SIDE", m_by_ap[("oob-leaf015", "swp28")]["status"])
        self.assertEqual("CONFIRMED_HOST_MAC", lm_by_ap[("hs-leaf01", "swp1")]["status"])
        pending = {(r["device_a"], r["interface_a"]): r for r in payload1["unconfirmed_links"]}
        self.assertEqual("SW_LLDP_PRESENT", pending[("hs-leaf01", "swp2")]["status"])
        self.assertEqual("SW_LLDP_PRESENT", pending[("hs-leaf01", "swp6")]["status"])

        run2 = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        self.assertIn("[SKIPPED]", run2.stdout)

        self._save_wildcard_intra_rack(proj / "p2p/intra-rack_v1.3.xlsx", tray1_bf3_port="swp45")
        run3 = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        self.assertNotIn("[SKIPPED]", run3.stdout)
        payload3 = json.loads(wire_json.read_text(encoding="utf-8"))
        miss_ports = {(r["device_a"], r["interface_a"]) for r in payload3["missing_links"]}
        self.assertIn(("oob-leaf014", "swp45"), miss_ports)

    def test_p0_3_and_p1_3_compound_su_pod_applyfont_zero_and_basicdata_strike_skip(self) -> None:
        if str(ROOT / "ztp/config/nvos/template/P2P") not in sys.path:
            sys.path.insert(0, str(ROOT / "ztp/config/nvos/template/P2P"))
        p2p_to_val = _load_module("wt24_polish_p2p_to_val", ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py")

        for raw, expected in (
            ("DH1-SU01", "DH1-SU1"),
            ("102-SU1", "102-SU1"),
            ("AZ1-POD02", "AZ1-POD2"),
            ("Phase1", "Phase1"),
            ("phase 02", "Phase2"),
        ):
            self.assertEqual((expected, None), P2P_STD.normalize_su_pod(raw, "SU/POD"))
            self.assertTrue(P2P_STD._is_valid_normalized_location(expected), expected)
            self.assertEqual(expected, p2p_to_val._normalize_bd_su_pod(raw, "su/pod"))

        wb_path = self.workdir / "bd-strike-applyfont.xlsx"
        wb = openpyxl.Workbook()
        ws_eth = wb.active
        ws_eth.title = "TAN-Fabric"
        ws_eth.append(["Source Hostname", "Source Port", "Dest Hostname", "Dest Port"])
        ws_eth.append(["leaf-a", "swp1", "leaf-b", "swp1"])
        ws_eth.cell(row=2, column=1).font = Font(strike=True, color="00112233")

        ws_bd = wb.create_sheet("BasicData")
        ws_bd.append(["SU/POD", "Hostname"])
        ws_bd.append(["DH1-SU01", "leaf-a"])
        ws_bd.append(["DH2-SU99", "leaf-a"])
        ws_bd.cell(row=3, column=2).font = Font(strike=True)
        ws_bd.append(["Phase1", "leaf-b"])
        wb.save(wb_path)
        wb.close()

        patched = self.workdir / "bd-strike-patched.xlsx"
        with zipfile.ZipFile(wb_path, "r") as zin, zipfile.ZipFile(patched, "w") as zout:
            styles_xml = zin.read("xl/styles.xml").decode("utf-8")
            s_root = ET.fromstring(styles_xml)
            ns = {"x": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
            target_fid = None
            for idx, f_el in enumerate(s_root.findall("x:fonts/x:font", ns)):
                c_el = f_el.find("x:color", ns)
                if c_el is not None and c_el.attrib.get("rgb", "").endswith("112233"):
                    target_fid = str(idx)
                    break
            self.assertIsNotNone(target_fid)
            for xf_el in s_root.findall("x:cellXfs/x:xf", ns):
                if xf_el.attrib.get("fontId") == target_fid:
                    xf_el.set("applyFont", "0")
            patched_styles = ET.tostring(s_root, encoding="utf-8", xml_declaration=True)
            for item in zin.infolist():
                zout.writestr(item, patched_styles if item.filename == "xl/styles.xml" else zin.read(item.filename))

        model = P2P_STD.standardize_p2p_workbook(patched, sheet_scope="eth")
        self.assertEqual(1, len(model.links))
        loc_payload = P2P_STD.extract_basicdata_locations(patched)
        self.assertEqual("DH1-SU1", loc_payload["locations"]["leaf-a"])
        self.assertEqual("Phase1", loc_payload["locations"]["leaf-b"])
        loc_file = self.workdir / "bd-location.json"
        P2P_STD.write_location_json(loc_file, loc_payload)
        reloaded = P2P_STD.read_location_json(loc_file)
        self.assertEqual("DH1-SU1", reloaded["locations"]["leaf-a"])

        bd_meta = p2p_to_val._extract_basicdata_device_metadata(patched)
        self.assertEqual("DH1-SU1", bd_meta["leaf-a"]["su_pod"])


class P2pHotConversionAndDoctorZtpDisabledTests(unittest.TestCase):
    """#54 (`t1072u`): Load-free `p2p.xlsx` hot conversion in ETH/IB `post-collect.py` & `http-doctor` `ztp: disabled`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(
            dir=os.environ.get("HTTP_TEST_OWNED_ROOT") or None,
            prefix="wt24-polish-54-",
        )
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_http_doctor_ignores_p2p_drift_when_ztp_disabled_and_warns_when_ztp_enabled(self) -> None:
        doctor = _load_module("wt24_polish_doctor", ROOT / "tools/http-doctor.py")
        proj = self.workdir / "DAY0-Prepare/site-doc"
        (proj / "99-output-ztp/load-records").mkdir(parents=True)
        (proj / "02-devices_config.csv").write_text("hostname,type\nleaf01,eth\n", encoding="utf-8")
        (proj / "02-dhcp-subnet_config.csv").write_text("subnet,netmask\n", encoding="utf-8")
        p2p_v1 = proj / "Site_P2P_v1.4.xlsx"
        p2p_v1.write_bytes(b"v1.4-bytes")

        def _write_global(ztp_status: str) -> str:
            txt = (
                "schema_version: 2\n"
                "common:\n"
                "  timezone: UTC\n"
                "  mgmt:\n"
                "    dhcp-server:\n"
                "      status: disabled\n"
                "    ztp:\n"
                f"      status: {ztp_status}\n"
            )
            (proj / "01-global.yaml").write_text(txt, encoding="utf-8")
            return hashlib.sha256(txt.encode("utf-8")).hexdigest()

        g_sha = _write_global("disabled")
        d_sha = hashlib.sha256((proj / "02-devices_config.csv").read_bytes()).hexdigest()
        s_sha = hashlib.sha256((proj / "02-dhcp-subnet_config.csv").read_bytes()).hexdigest()
        old_p2p_sha = hashlib.sha256(b"v1.4-bytes").hexdigest()
        (proj / "99-output-ztp/load-records/current_success.json").write_text(
            json.dumps({"result": "committed_serving"}), encoding="utf-8"
        )
        (proj / "99-output-ztp/current-release.json").write_text(
            json.dumps({
                "release_id": "rel-01",
                "inputs": {"global": g_sha, "devices": d_sha, "subnet": s_sha, "p2p": old_p2p_sha},
                "input_sources": {"p2p": {"path": "Site_P2P_v1.4.xlsx"}},
            }),
            encoding="utf-8",
        )
        p2p_v1.write_bytes(b"v1.5-updated-bytes")
        res_disabled = doctor._inspect_load_drift(proj, http_root=ROOT)
        self.assertEqual("OK", res_disabled["status"], res_disabled)
        self.assertNotIn("p2p", res_disabled["drifted_inputs"])

        g_en_sha = _write_global("enabled")
        (proj / "99-output-ztp/current-release.json").write_text(
            json.dumps({
                "release_id": "rel-02",
                "inputs": {"global": g_en_sha, "devices": d_sha, "subnet": s_sha, "p2p": old_p2p_sha},
                "input_sources": {"p2p": {"path": "Site_P2P_v1.4.xlsx"}},
            }),
            encoding="utf-8",
        )
        res_enabled = doctor._inspect_load_drift(proj, http_root=ROOT)
        self.assertEqual("WARN", res_enabled["status"])
        self.assertIn("p2p", res_enabled["drifted_inputs"])

    def test_eth_and_ib_post_collect_hot_convert_newer_p2p_version_without_load(self) -> None:
        if str(ROOT / "tools") not in sys.path:
            sys.path.insert(0, str(ROOT / "tools"))
        from tools import topology_refresh

        proj = self.workdir / "DAY0-Prepare/2099-hot-p2p"
        (proj / "p2p").mkdir(parents=True)
        (proj / "p2p-rules").mkdir(parents=True)
        out_p2p = proj / "99-output-p2p"
        out_p2p.mkdir(parents=True)
        (proj / "99-output-monitor/ethernet/eth-info").mkdir(parents=True)
        (proj / "99-output-monitor/ethernet/eth-status").mkdir(parents=True)
        (proj / "99-output-monitor/infiniband/ufm-ibdiagnet").mkdir(parents=True)
        (proj / "99-output-monitor/infiniband/ib-status").mkdir(parents=True)

        (proj / "01-global.yaml").write_text("schema_version: 2\ncommon:\n  timezone: UTC\n", encoding="utf-8")
        (proj / "02-devices_config.csv").write_text(
            "hostname,type,eth0_ip\neth-leaf01,eth,192.0.2.11\neth-leaf02,eth,192.0.2.12\nib-leaf01,ib,192.0.2.21\nib-spine01,ib,192.0.2.22\n",
            encoding="utf-8",
        )
        (proj / "p2p-rules/01-inventory.log").write_text(
            "[Eth-SW]\neth-leaf*\n[IB-SW]\nib-leaf*\nib-spine*\n", encoding="utf-8"
        )
        shutil.copy2(PORT_MAP_TEMPLATE_PATH, proj / "p2p-rules/02-port-mapping.log")
        (proj / "p2p-rules/03-splitter.log").write_text("", encoding="utf-8")
        shutil.copy2(ROOT / "DAY0-Prepare/template/p2p-rules/cvt-template.xlsx", proj / "p2p-rules/cvt-template.xlsx")

        def _write_site_p2p(path: Path, eth_port: str, ib_port: str, su_name: str) -> None:
            wb = openpyxl.Workbook()
            ws_eth = wb.active
            ws_eth.title = "TAN-Fabric"
            ws_eth.append(["Source Hostname", "Source Port", "Dest Hostname", "Dest Port"])
            ws_eth.append(["eth-leaf01", eth_port, "eth-leaf02", eth_port])
            ws_ib = wb.create_sheet("IB-CL-Fabric")
            ws_ib.append(["Source Hostname", "Source Port", "Dest Hostname", "Dest Port"])
            ws_ib.append(["ib-leaf01", ib_port, "ib-spine01", ib_port])
            ws_bd = wb.create_sheet("BasicData")
            ws_bd.append(["SU/POD", "Hostname"])
            ws_bd.append([su_name, "eth-leaf01"])
            ws_bd.append([su_name, "ib-leaf01"])
            wb.save(path)
            wb.close()

        p2p_v14 = proj / "p2p/Site_P2P_v1.4.xlsx"
        _write_site_p2p(p2p_v14, "swp1", "sw1p1", "SU1")
        (proj / "p2p.xlsx").symlink_to("p2p/Site_P2P_v1.4.xlsx")

        topology_refresh.ensure_project_p2p_converted(proj, out_p2p, http_root=ROOT, network="eth", environment="prod")
        topology_refresh.ensure_project_p2p_converted(proj, out_p2p, http_root=ROOT, network="ib", environment="prod")
        self.assertTrue((out_p2p / "Site_P2P_v1.4-lldpq.dot").is_file())
        self.assertTrue((out_p2p / "Site_P2P_v1.4-cvt.xlsx").is_file())

        p2p_v15 = proj / "p2p/Site_P2P_v1.5.xlsx"
        _write_site_p2p(p2p_v15, "swp2", "sw2p1", "DH1-SU2")

        eth_arch = proj / "99-output-monitor/ethernet/eth-info/20261223-0600-prod.tar.gz"
        _write_eth_archive(
            eth_arch,
            {
                "collection.json": json.dumps({
                    "schema_version": 1, "environment": "prod", "collector": "cron.sh",
                    "collected_at": "2026-12-23T06:00:00+00:00", "device_count": 2,
                }).encode("utf-8"),
                "eth-leaf01.info": _nv_show_interface_bytes([("swp2", "up", "eth-leaf02", "swp2")]),
                "eth-leaf02.info": _nv_show_interface_bytes([("swp2", "up", "eth-leaf01", "swp2")]),
            },
        )
        eth_env = {**os.environ, "HTTP_TOPOLOGY_REFRESH_DEFER_HTML": "1"}
        eth_res = subprocess.run(
            [
                sys.executable, "-B", str(ETH_POST_COLLECT_PATH),
                "--archive", str(eth_arch),
                "--scope", "prod",
                "--project-dir", str(proj),
                "--status-dir", str(proj / "99-output-monitor/ethernet/eth-status"),
            ],
            cwd=ROOT, env=eth_env, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, eth_res.returncode, eth_res.stdout + eth_res.stderr)
        self.assertEqual("p2p/Site_P2P_v1.5.xlsx", os.readlink(proj / "p2p.xlsx"))
        self.assertTrue((out_p2p / "Site_P2P_v1.5-lldpq.dot").is_file())
        self.assertTrue((out_p2p / "Site_P2P_v1.5-location.json").is_file())

        _write_site_p2p(p2p_v15, "swp2", "sw3p1", "DH1-SU3")
        ib_run = "20261223-0605-prod-0123456789abcdef"
        ib_log = proj / f"99-output-monitor/infiniband/ufm-ibdiagnet/{ib_run}_ufm01_iblinkinfo.log"
        ib_log.write_text(
            'Switch: 0x0200000000000001 MF0;ib-leaf01:MQM9700/U1:\n'
            ' 10 5[  ] ==( 4X 200 Gbps Active / LinkUp )==> 20 5[  ] "MF0;ib-spine01:MQM9700/U1"\n'
            'Switch: 0x0200000000000002 MF0;ib-spine01:MQM9700/U1:\n'
            ' 20 5[  ] ==( 4X 200 Gbps Active / LinkUp )==> 10 5[  ] "MF0;ib-leaf01:MQM9700/U1"\n',
            encoding="utf-8",
        )
        ib_res = subprocess.run(
            [
                sys.executable, "-B", str(ROOT / "infiniband/monitor/post-collect.py"),
                "--archive", str(ib_log),
                "--project-dir", str(proj),
                "--status-dir", str(proj / "99-output-monitor/infiniband/ib-status"),
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=90, check=False,
        )
        self.assertEqual(0, ib_res.returncode, ib_res.stdout + ib_res.stderr)
        self.assertTrue((out_p2p / "Site_P2P_v1.5-cvt.xlsx").is_file())
        loc_after = json.loads((out_p2p / "Site_P2P_v1.5-location.json").read_text(encoding="utf-8"))
        self.assertEqual("DH1-SU3", loc_after["locations"]["ib-leaf01"])

    def test_link_id_ledger_missing_domain_key_and_short_write_and_template_intra_rack(self) -> None:
        """Codex Round 21 2.5 + multi-OEM template intra-rack.xlsx verification."""
        from importlib.util import module_from_spec, spec_from_file_location
        import openpyxl

        ledger_spec = spec_from_file_location("_ledger_r21", ROOT / "monitor/tools/link_id_ledger.py")
        assert ledger_spec and ledger_spec.loader
        ledger_mod = module_from_spec(ledger_spec)
        sys.modules["_ledger_r21"] = ledger_mod
        ledger_spec.loader.exec_module(ledger_mod)

        with tempfile.TemporaryDirectory(
            dir=os.environ.get("HTTP_TEST_OWNED_ROOT") or None,
            prefix="v3124-r21-ledger-",
        ) as td_raw:
            td = Path(td_raw)
            # 1) Missing 'ib' top-level section must raise ValueError instead of resetting to 200001
            bad_mon = td / "missing-ib-mon"
            bad_mon.mkdir(parents=True, exist_ok=True)
            bad_ledger = bad_mon / "link-id-ledger.json"
            bad_ledger.write_text(
                json.dumps({
                    "schema": "link-id-ledger-v1",
                    "next_seq": {"eth": 100005},
                    "links": {"eth": {}},
                }),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "missing required ib section"):
                ledger_mod.assign_link_ids("eth", ["eth|plan|sw1:swp1<->h1:eth0"], monitor_dir=bad_mon)

            # 2) Short os.write chunks still write full payload cleanly
            short_mon = td / "short-write-mon"
            short_mon.mkdir(parents=True, exist_ok=True)
            short_ledger = short_mon / "link-id-ledger.json"
            real_os_write = os.write

            def _chunked_write(fd: int, buf) -> int:
                mv = memoryview(buf)
                return real_os_write(fd, mv[: max(1, min(7, len(mv)))])

            with mock.patch.object(os, "write", side_effect=_chunked_write):
                assigned = ledger_mod.assign_link_ids(
                    "ib",
                    ["ib|plan|dgx01:mlx5_0<->ib-sw1:1", "ib|plan|dgx01:mlx5_1<->ib-sw1:2"],
                    monitor_dir=short_mon,
                )
            self.assertEqual("200001", next(iter(assigned.values())))
            saved = json.loads(short_ledger.read_text(encoding="utf-8"))
            self.assertEqual(200003, saved["next_seq"]["ib"])
            self.assertEqual(100001, saved["next_seq"]["eth"])

        # 3) The shared workbook contains generic OEM mappings only.
        tpl_wb = openpyxl.load_workbook(ROOT / "DAY0-Prepare/template/intra-rack.xlsx", data_only=True)
        self.assertEqual(["Summary", "OEM_Rules", "Rack_Templates", "Rack_Instances"], tpl_wb.sheetnames)
        rt_rows = list(tpl_wb["Rack_Templates"].iter_rows(min_row=2, values_only=True))
        counts: dict[str, int] = {}
        for row in rt_rows:
            if row and row[0] and not str(row[0]).startswith("#"):
                counts[str(row[0])] = counts.get(str(row[0]), 0) + 1
        self.assertEqual(
            {
                "Gigabyte_GB300_NVL72": 80,
                "Dell_GB300_NVL72": 62,
                "Foxconn_GB300_NVL72": 72,
                "Supermicro_B300_HGX_9Node": 33,
                "HPE_VR_NVL72": 64,
            },
            counts,
        )
        # HPE's updated wiring sheet includes the port 50 ISL once per rack.
        hpe = [r for r in rt_rows if r[0] == "HPE_VR_NVL72"]
        self.assertIn(("HPE_VR_NVL72", "vr", 18, 2, 9, "no", "no"), list(tpl_wb["OEM_Rules"].values))
        expected = {("{TOR_A}", "swp50", "{TOR_B}", "swp50")}
        for i in range(1, 19):
            tray = f"{{TRAY_{i:02d}}}"
            expected.add(("{TOR_A}", f"swp{i + 12}", tray, "BF4-BMC"))
            expected.add(("{TOR_A}", f"swp{49 - i}", tray, "BMC/OS NIC"))
        for i in range(1, 10):
            nvsw = f"{{NVSW_{i:02d}}}"
            expected.add(("{TOR_A}", f"swp{i}", nvsw, "COMe-2"))
            expected.add(("{TOR_B}", f"swp{i}", nvsw, "COMe-1"))
            expected.add(("{TOR_B}", f"swp{12 + i}", nvsw, "BMC"))
        self.assertEqual(expected, {(r[1], r[2], r[4], r[5]) for r in hpe})
        tpl_wb.close()

    def test_codex_r22_intra_rack_slot_preservation_missing_sw02_duplicate_slot_and_partial_external_psu(self) -> None:
        """Codex R22 2.3 (P1): Preserve actual 1-based hardware slot numbers in intra-rack auto-binding."""
        tpl_path = ROOT / "DAY0-Prepare/template/intra-rack.xlsx"

        def _build_gb300_rack_proj(
            name: str,
            *,
            nvl_slots: list[str],
            psus: list[str] = (),
            ext_oob_rows: list[list[str]] = (),
        ) -> Path:
            proj = self.workdir / name
            proj.mkdir(parents=True, exist_ok=True)
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = "Basicdata"
            ws.append(["Name", "hostname", "Fixed parameters", "Data Hall", "ROW", "RACK", "U", "Seq", "ROLE"])
            for i in range(1, 19):
                u_val = 10 + i if i <= 8 else 19 + i
                ws.append([
                    f"gb300-102-r02rack06-su1-ct-{i:02d}",
                    f"su01-gpu-gb300-{i + 18:03d}.site.example.invalid",
                    "gb300", 102, "02", "06", str(u_val), f"{i:02d}", "",
                ])
            ws.append(["gb300-102-02r06-oob-01", "oob-leaf014", "gb300", 102, "02", "06", "45", "01", "oob"])
            ws.append(["gb300-102-02r06-oob-02", "oob-leaf015", "gb300", 102, "02", "06", "46", "02", "oob"])
            if ext_oob_rows:
                ws_oob = wb.create_sheet("OOB Network-LF")
                ws_oob.append(["Source Hostname", "Source Port", "Dest Hostname", "Dest Port"])
                for r in ext_oob_rows:
                    ws_oob.append(r)
            wb.save(proj / "p2p.xlsx")
            wb.close()

            dev_lines = ["hostname,type", "oob-leaf014,eth", "oob-leaf015,eth"]
            for nv_hn in nvl_slots:
                dev_lines.append(f"{nv_hn},nvl")
            (proj / "02-devices_config.csv").write_text("\n".join(dev_lines) + "\n", encoding="utf-8")

            if psus:
                hi_lines = ["source,hostname,sn,interface,mac,ip,bond_master,timestamp"]
                for idx, p_hn in enumerate(psus, start=1):
                    hi_lines.append(f"bcm,{p_hn},,eth0,02:00:00:88:00:{idx:02x},192.0.2.{100 + idx},,")
                (proj / "04-host-interfaces.csv").write_text("\n".join(hi_lines) + "\n", encoding="utf-8")
            return proj

        # 1) Complete rack without PSUs: 72 links, swp10 & swp29 -> sw02, complete=True
        p_full = _build_gb300_rack_proj(
            "r22-ir-full",
            nvl_slots=[f"nvlsw-102-r02rack06-sw{i:02d}" for i in range(1, 10)],
        )
        rep_full = P2P_STD.inspect_intra_rack_binding(tpl_path, project_dir=p_full)
        links_full = P2P_STD.load_intra_rack_links(tpl_path, project_dir=p_full)
        self.assertEqual(72, len(links_full))
        self.assertEqual(links_full, rep_full["links"])
        self.assertTrue(rep_full["racks"]["102-r02rack06"]["complete"])
        self.assertEqual([], rep_full["racks"]["102-r02rack06"]["missing_slots"])
        by_swp_full = {(sw, sp): (pd, pp) for sw, sp, pd, pp in links_full}
        self.assertEqual(("nvlsw-102-r02rack06-sw02", "BMC"), by_swp_full[("oob-leaf015", "swp10")])
        self.assertEqual(("nvlsw-102-r02rack06-sw02", "eth0"), by_swp_full[("oob-leaf015", "swp29")])

        # 2) Missing sw02 in the middle: 70 links, swp10/swp29 UNBOUND, swp11/swp30 stay sw03, sw09 stays swp17/swp36!
        p_no_sw02 = _build_gb300_rack_proj(
            "r22-ir-no-sw02",
            nvl_slots=[f"nvlsw-102-r02rack06-sw{i:02d}" for i in (1, 3, 4, 5, 6, 7, 8, 9)],
        )
        rep_no_sw02 = P2P_STD.inspect_intra_rack_binding(tpl_path, project_dir=p_no_sw02)
        links_no_sw02 = P2P_STD.load_intra_rack_links(tpl_path, project_dir=p_no_sw02)
        self.assertEqual(70, len(links_no_sw02))
        self.assertFalse(rep_no_sw02["racks"]["102-r02rack06"]["complete"])
        self.assertEqual(["NVSW_02"], rep_no_sw02["racks"]["102-r02rack06"]["missing_slots"])
        by_swp_gap = {(sw, sp): (pd, pp) for sw, sp, pd, pp in links_no_sw02}
        self.assertNotIn(("oob-leaf015", "swp10"), by_swp_gap)
        self.assertNotIn(("oob-leaf015", "swp29"), by_swp_gap)
        self.assertEqual(("nvlsw-102-r02rack06-sw01", "BMC"), by_swp_gap[("oob-leaf015", "swp9")])
        self.assertEqual(("nvlsw-102-r02rack06-sw03", "BMC"), by_swp_gap[("oob-leaf015", "swp11")])
        self.assertEqual(("nvlsw-102-r02rack06-sw03", "eth0"), by_swp_gap[("oob-leaf015", "swp30")])
        self.assertEqual(("nvlsw-102-r02rack06-sw09", "BMC"), by_swp_gap[("oob-leaf015", "swp17")])
        self.assertEqual(("nvlsw-102-r02rack06-sw09", "eth0"), by_swp_gap[("oob-leaf015", "swp36")])

        # 3) Missing first & last (sw01 and sw09 removed): 68 links, sw02 stays swp10/swp29
        p_no_ends = _build_gb300_rack_proj(
            "r22-ir-no-ends",
            nvl_slots=[f"nvlsw-102-r02rack06-sw{i:02d}" for i in range(2, 9)],
        )
        rep_no_ends = P2P_STD.inspect_intra_rack_binding(tpl_path, project_dir=p_no_ends)
        by_swp_ends = {(sw, sp): (pd, pp) for sw, sp, pd, pp in rep_no_ends["links"]}
        self.assertEqual(68, len(rep_no_ends["links"]))
        self.assertEqual(["NVSW_01", "NVSW_09"], rep_no_ends["racks"]["102-r02rack06"]["missing_slots"])
        self.assertNotIn(("oob-leaf015", "swp9"), by_swp_ends)
        self.assertNotIn(("oob-leaf015", "swp17"), by_swp_ends)
        self.assertEqual(("nvlsw-102-r02rack06-sw02", "BMC"), by_swp_ends[("oob-leaf015", "swp10")])

        # 4) Zero NVSwitches provided on NVSwitches_Per_Rack=9 rack: 54 tray links, complete=False, NVSW_01..09 missing
        p_zero_nvl = _build_gb300_rack_proj("r22-ir-zero-nvl", nvl_slots=[])
        rep_zero_nvl = P2P_STD.inspect_intra_rack_binding(tpl_path, project_dir=p_zero_nvl)
        self.assertEqual(54, len(rep_zero_nvl["links"]))
        self.assertFalse(rep_zero_nvl["racks"]["102-r02rack06"]["complete"])
        self.assertEqual([f"NVSW_{i:02d}" for i in range(1, 10)], rep_zero_nvl["racks"]["102-r02rack06"]["missing_slots"])

        # 5) Duplicate slot number (`sw02` claimed by two distinct devices in Basicdata/CSV) -> rejected (0 links)!
        p_dup = _build_gb300_rack_proj(
            "r22-ir-dup-sw02",
            nvl_slots=[f"nvlsw-102-r02rack06-sw{i:02d}" for i in range(1, 10)],
        )
        wb_dup = openpyxl.load_workbook(p_dup / "p2p.xlsx")
        wb_dup["Basicdata"].append(["nvlsw-102-r02rack06-sw02", "nvlsw-102-r02rack06-alt-sw02", "gb300", 102, "02", "06", "20", "02", "nvl"])
        wb_dup.save(p_dup / "p2p.xlsx")
        wb_dup.close()
        rep_dup = P2P_STD.inspect_intra_rack_binding(tpl_path, project_dir=p_dup)
        self.assertEqual([], rep_dup["links"])
        self.assertEqual("conflict", rep_dup["racks"]["102-r02rack06"]["status"])
        self.assertIn("NVSW_02", rep_dup["racks"]["102-r02rack06"]["duplicate_slots"])

        # 6) Partial external PSU (`psu1A`, `psu1B` wired in main_p2p -> `psu1C` stays `{PSU_03}` on `swp43`, NOT `swp41`!)
        all_8_psus = [
            f"psu-102-r02rack06-psu{sh}{u}" for sh in (1, 2) for u in ("A", "B", "C", "D")
        ]
        p_psu = _build_gb300_rack_proj(
            "r22-ir-ext-psu",
            nvl_slots=[f"nvlsw-102-r02rack06-sw{i:02d}" for i in range(1, 10)],
            psus=all_8_psus,
            ext_oob_rows=[
                ["ext-oob-sw01", "swp1", "psu-102-r02rack06-psu1A", "eth0"],
                ["ext-oob-sw01", "swp2", "psu-102-r02rack06-psu1B", "eth0"],
                # Also occupy 2 ToR ports directly in main_p2p (`oob-leaf014:1` and `oob-leaf015:9`)
                ["oob-leaf014", "1", "custom-mgmt-dev01", "eth0"],
                ["oob-leaf015", "9", "custom-mgmt-dev02", "eth0"],
            ],
        )
        links_psu = P2P_STD.load_intra_rack_links(tpl_path, project_dir=p_psu)
        by_swp_psu = {(sw, sp): (pd, pp) for sw, sp, pd, pp in links_psu}
        # 80 full links - 2 external PSUs (swp41, swp42) - 2 main_p2p occupied ports (leaf014:swp1, leaf015:swp9) = 76!
        self.assertEqual(76, len(links_psu))
        self.assertNotIn(("oob-leaf015", "swp41"), by_swp_psu)
        self.assertNotIn(("oob-leaf015", "swp42"), by_swp_psu)
        self.assertNotIn(("oob-leaf014", "swp1"), by_swp_psu)
        self.assertNotIn(("oob-leaf015", "swp9"), by_swp_psu)
        self.assertEqual(("psu-102-r02rack06-psu1C", "eth0"), by_swp_psu[("oob-leaf015", "swp43")])
        self.assertEqual(("psu-102-r02rack06-psu2D", "eth0"), by_swp_psu[("oob-leaf015", "swp48")])

        # 7) Codex R23 4.5: analyze_lldp.py surfaces [INTRA-RACK] summary, missing NVSW_02 warning, and metadata.intra_rack_binding!
        shutil.copy2(tpl_path, p_no_sw02 / "intra-rack.xlsx")
        rules_dir = p_no_sw02 / "p2p-rules"
        out_p2p = p_no_sw02 / "99-output-p2p"
        eth_info = p_no_sw02 / "99-output-monitor/ethernet/eth-info"
        for d in (rules_dir, out_p2p, eth_info):
            d.mkdir(parents=True, exist_ok=True)
        (rules_dir / "01-inventory.log").write_text(
            "[ETH-SW]\noob-leaf*\noob-spine*\n[NVL-SW]\nnvlsw-*\n[GB300]\nsu01-gpu-*\n",
            encoding="utf-8",
        )
        shutil.copy2(PORT_MAP_TEMPLATE_PATH, rules_dir / "02-port-mapping.log")
        (rules_dir / "03-splitter.log").write_text("", encoding="utf-8")
        dot_path = out_p2p / "expected_topology.dot"
        dot_path.write_text(
            'graph G {\n'
            '  "oob-leaf014":"swp49" -- "oob-spine001":"swp1";\n'
            '}\n',
            encoding="utf-8",
        )
        arch_path = eth_info / "20261224-0900-prod.tar.gz"
        _write_eth_archive(
            arch_path,
            {
                "oob-leaf014.info": _nv_show_interface_bytes([("swp49", "up", "oob-spine001", "swp1")]),
                "oob-leaf015.info": _nv_show_interface_bytes([("swp9", "down", "", "")]),
                "oob-spine001.info": _nv_show_interface_bytes([("swp1", "up", "oob-leaf014", "swp49")]),
            },
        )
        payload_json = out_p2p / "r23-no-sw02-lldpq.json"
        lldp_mod = _load_module("wt24_r23_analyze_lldp", ANALYZER_PATH)
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc_lldp = lldp_mod.main([
                "--project-dir", str(p_no_sw02),
                "--dot", str(dot_path),
                "--archive", str(arch_path),
                "--inventory-rules", str(rules_dir / "01-inventory.log"),
                "--port-mapping-rules", str(rules_dir / "02-port-mapping.log"),
                "--output-dir", str(out_p2p),
                "--payload-json", str(payload_json),
                "--collected-epoch", "1798000000",
            ])
        self.assertEqual(1, rc_lldp, out_buf.getvalue() + err_buf.getvalue())
        lldp_stdout = out_buf.getvalue()
        self.assertIn("[INTRA-RACK] racks=1 complete=0 incomplete=1 links=70", lldp_stdout)
        self.assertIn("[INTRA-RACK] WARN:", lldp_stdout)
        self.assertIn("NVSW_02", lldp_stdout)
        payload_doc = json.loads(payload_json.read_text(encoding="utf-8"))
        ir_meta = payload_doc["metadata"]["intra_rack_binding"]
        self.assertEqual(1, ir_meta["total_racks"])
        self.assertEqual(0, ir_meta["complete_racks"])
        self.assertEqual(1, ir_meta["incomplete_racks"])
        self.assertEqual(1, ir_meta["unbound_slots"])
        self.assertTrue(any("NVSW_02" in d for d in ir_meta["diagnostics"]), ir_meta)


if __name__ == "__main__":
    unittest.main()
