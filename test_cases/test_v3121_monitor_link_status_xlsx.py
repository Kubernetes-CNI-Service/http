#!/usr/bin/env python3
"""WT-21-2C (`v3.1.21` R3-Batch 2) direct & workflow tests for Monitor E1 / E4 / E2 / BU2.

Covers:
1. `.17 E1 LINKUI / NEW / FLAP` (`#19`):
   - IB / SPX / NVL default problem-union view (`Down`, Bad BER `> 15E-255`, 24h Flapping `>= 2`
     events against earliest valid snapshot in `[now - 24h, now)` with counter-reset handling and
     `Y21-3` configurable `FLAPPING_EVENT_MULTIPLIERS`, IB/SPX raw-float High Temp).
   - `I-062 NEW` badge against most recent prior valid same-domain snapshot (`new=0` without history).
   - Filter (`hidden`) vs collapse (`grp-hidden`) separation, `B4` green no-issues device badge +
     0-issues green summary badge, independent per-tab `sessionStorage` keys, `hl-sel` removal,
     scoped 10-minute (1-60 min) auto-refresh with one-time migration preserving `ztp`/`eth`, and
     dual CSV export (`All Links` & `Problem Links`) with 1-column-1-header flat headers (IB 37 cols).
2. `.17 E4 STATUS` (`#20`):
   - Direct consumption of `*-status/<kind>-device-status.json` via the shared 5-state table
     (unselected+history -> preserve; unselected+no-history -> `MISSING`; selected+ok -> `Online`;
     selected+failed+prior-success -> `Offline` in original group with last success timestamp &
     stale-data hint; selected+failed+never-succeeded -> `MISSING`), failing closed on corrupt or
     cross-project status JSON without falling back to raw `.tar.gz` archives.
3. `.17 E2 XLSX` (`#21`, `monitor/tools/switch_status_xlsx.py` + page integration):
   - Reuses the exact 5-state Switch Status records to export Category + 21 columns (22 total),
     100% text cells (`data_type == "s"`, `number_format == "@"`) with zero `<f>` formula tags,
     `quotePrefix` neutralization on `=`, `+`, `-`, `@`, frozen top row (`A2`), and auto-filter.
4. `.20 BU2` Read-Only Bringup Progress Board (`#22`):
   - Safely read-only consumes `<active-project>/99-output-bringup/device-state.json` via
     `tools/bringup_state.py`, projecting sanitized run state and per-stage counts for IB
     (`initial_setup`/`os`/`bios`/`cpld`/`collect`) and UFM (`config`/`upgrade`/`ha`/`collect`),
     with zero write controls/CGI/workers and strict `--air` isolation.
"""

from __future__ import annotations

import base64
import csv
from datetime import datetime, timedelta, timezone
import glob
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
from xml.etree import ElementTree as ET
import zipfile

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
for _candidate in (ROOT, ROOT / "tools", ROOT / "monitor/tools"):
    if str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from monitor.tools import domain_bundle_store  # noqa: E402
from tools import bringup_state  # noqa: E402

PAGE_SCRIPT = ROOT / "monitor/generate-monitor-html.py"
SWITCH_STATUS_SCRIPT = ROOT / "monitor/issue-tracker/switch-status.py"
XLSX_MODULE_PATH = ROOT / "monitor/tools/switch_status_xlsx.py"

SEP = "#" * 52
XLSX_MAIN_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"

EXPECTED_XLSX_HEADERS = [
    "Category",
    "Hostname",
    "SN",
    "Model",
    "SW Version",
    "BIOS Version",
    "SSD Version",
    "ASIC Version",
    "ASIC Temp",
    "PSU Temp",
    "PSU",
    "FAN",
    "CPU Use",
    "Disk Use",
    "Mem Use",
    "NTP Sync",
    "Interfaces",
    "BGP",
    "HA",
    "Health",
    "Uptime",
    "Collection",
]


def _owned_tmp_base() -> Path | None:
    raw = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR")
    if raw:
        candidate = Path(raw)
        if candidate.is_dir():
            return candidate
    return None


def _cmd_section(command: str, body: str) -> str:
    return f"\n{SEP}\n# Execute Command: {command}\n{SEP}\n{body}\n"


def _write_tar_gz(path: Path, batch: str, members: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, content in sorted(members.items()):
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(name=f"{batch}/{name}")
            info.size = len(raw)
            info.mtime = 1764550800
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(raw))


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    saved_path = list(sys.path)
    sys.modules[name] = module
    sys.path.insert(0, str(path.parent))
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


def _extract_js_json_const(html_text: str, const_name: str) -> object:
    pattern = rf"^const {re.escape(const_name)} = (.+);$"
    match = re.search(pattern, html_text, flags=re.MULTILINE)
    if match is None:
        raise AssertionError(f"missing JS constant {const_name} in rendered HTML")
    return json.loads(match.group(1))


def _find_node_bin() -> str | None:
    candidates = [
        shutil.which("node"),
        "/opt/homebrew/bin/node",
        "/usr/local/bin/node",
        "/Applications/Codex.app/Contents/Resources/node",
        "/Applications/Grok Build.app/Contents/Resources/app/resources/helpers/node",
        "/Applications/Cursor.app/Contents/Resources/app/resources/helpers/node",
        *glob.glob(os.path.expanduser("~/.nvm/versions/node/*/bin/node")),
        *glob.glob("/Applications/*.app/Contents/Resources/**/node", recursive=True),
    ]
    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _decode_embedded_mdb1_bundles(html_text: str, domains: tuple[str, ...] = ("spx", "ibl", "nvl")) -> dict[str, dict[str, object]]:
    found = {
        m.group(1): (m.group(2), m.group(3))
        for m in re.finditer(
            r'<script type="application/x-mdb1-base64" id="bundle-([a-z0-9_]+)" '
            r'data-encoding="mdb1-deflate-raw-base64" data-content-sha256="([0-9a-f]{64})">'
            r"([^<]+)</script>",
            html_text,
        )
    }
    out: dict[str, dict[str, object]] = {}
    for dom in domains:
        if dom not in found:
            raise AssertionError(f"missing embedded MDB1 bundle-{dom} in monitor.html")
        sha_hex, b64_payload = found[dom]
        out[dom] = domain_bundle_store.decode_mdb1_bundle(
            base64.b64decode(b64_payload), expected_content_sha256=sha_hex
        )
    return out


def _extract_js_function_block(js_text: str, signature_prefix: str) -> str:
    idx = js_text.find(signature_prefix)
    if idx < 0:
        raise AssertionError(f"missing JS block {signature_prefix!r}")
    depth = 0
    started = False
    for pos in range(idx, len(js_text)):
        ch = js_text[pos]
        if ch == "{":
            depth += 1
            started = True
        elif ch == "}":
            depth -= 1
            if started and depth == 0:
                return js_text[idx : pos + 1]
    raise AssertionError(f"unterminated JS block {signature_prefix!r}")


def _inspect_raw_xlsx_xml(xlsx_bytes: bytes) -> dict[str, object]:
    """Independent stdlib XML/ZIP inspection of OOXML cell types, styles, freeze pane, and formulas."""
    with zipfile.ZipFile(io.BytesIO(xlsx_bytes), "r") as zf:
        names = set(zf.namelist())
        styles_root = ET.fromstring(zf.read("xl/styles.xml"))
        sheet_root = ET.fromstring(zf.read("xl/worksheets/sheet1.xml"))

    cell_xfs = styles_root.find(f"{XLSX_MAIN_NS}cellXfs")
    assert cell_xfs is not None
    xf_records = [
        {
            "numFmtId": xf.attrib.get("numFmtId"),
            "quotePrefix": xf.attrib.get("quotePrefix", "0"),
        }
        for xf in cell_xfs.findall(f"{XLSX_MAIN_NS}xf")
    ]

    formula_nodes = sheet_root.findall(f".//{XLSX_MAIN_NS}f")
    pane = sheet_root.find(f".//{XLSX_MAIN_NS}pane")
    auto_filter = sheet_root.find(f"{XLSX_MAIN_NS}autoFilter")

    rows_data: list[list[dict[str, object]]] = []
    for row_el in sheet_root.findall(f".//{XLSX_MAIN_NS}sheetData/{XLSX_MAIN_NS}row"):
        row_cells = []
        for cell_el in row_el.findall(f"{XLSX_MAIN_NS}c"):
            style_idx = int(cell_el.attrib.get("s", "0"))
            t_attr = cell_el.attrib.get("t", "")
            text_nodes = cell_el.findall(f".//{XLSX_MAIN_NS}t")
            text_val = "".join(n.text or "" for n in text_nodes)
            row_cells.append(
                {
                    "ref": cell_el.attrib.get("r", ""),
                    "t": t_attr,
                    "style": xf_records[style_idx],
                    "value": text_val,
                }
            )
        rows_data.append(row_cells)

    return {
        "ArchiveMembers": names,
        "FormulaCount": len(formula_nodes),
        "Pane": dict(pane.attrib) if pane is not None else {},
        "AutoFilterRef": auto_filter.attrib.get("ref") if auto_filter is not None else None,
        "Rows": rows_data,
    }


class LinkNewAndFlappingDirectTests(unittest.TestCase):
    """Direct contracts for `.17 E1` (`LINKUI`, `I-062 NEW`, `N68 FLAP`, `Y21-3`)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_module("v3121_link_direct_page", PAGE_SCRIPT)

    def test_bad_ber_strict_decimal_threshold_and_edge_cases(self) -> None:
        # ND-017-001: strictly > 15E-255; equal, smaller, 0E-0, and blank are NOT Bad BER.
        false_cases = ("", "   ", "N/A", "0", "0E-0", "0.0E-0", "1E-255", "15E-255", "1.5E-254", "1E-254", "9E-300")
        for val in false_cases:
            with self.subTest(ber=val, expected=False):
                self.assertFalse(self.page.is_bad_ber(val))

        true_cases = ("15.0001E-255", "16E-255", "1.5001E-254", "2E-254", "1E-12", "1E-5")
        for val in true_cases:
            with self.subTest(ber=val, expected=True):
                self.assertTrue(self.page.is_bad_ber(val))

    def test_down_status_and_normalize_link_row_contracts(self) -> None:
        spx_hdrs = [
            "Hostname", "Interface", "Oper-Status", "Effective-BER", "Effective-Error",
            "Carrier-Transitions", "ECN-Marked", "PFC-Receive", "PFC-Send", "Peer",
        ]
        for valid_state in ("up", "UP", "down", "polling", "init", "no-carrier", "link_down", ""):
            row = ["spx-leaf01", "swp1", valid_state, "1E-254", "0", "0", "0", "0", "0", "peer:eth0"]
            with self.subTest(spx_state=valid_state):
                self.assertEqual(row, self.page.normalize_link_row(spx_hdrs, list(row)))

        for bad_state in ("123", "1E-12", "---", "up??", "peer:swp1"):
            bad_row = ["spx-leaf01", "swp1", bad_state, "1E-254", "0", "0", "0", "0", "0", "peer:eth0"]
            with self.subTest(bad_spx_state=bad_state):
                self.assertIsNone(self.page.normalize_link_row(spx_hdrs, bad_row))

        ib_hdrs = [
            "Hostname", "Interface", "Effective-BER", "Effective-Error",
            "Carrier-Down-Count", "QP1-Drops-Receive", "QP1-Drops-Transmit", "State",
        ]
        # Recoverable legacy short row with non-up word "polling"
        self.assertEqual(
            ["ib-leaf01", "sw1p1", "1E-254", "0", "2", "0", "", "polling"],
            self.page.normalize_link_row(ib_hdrs, ["ib-leaf01", "sw1p1", "1E-254", "0", "2", "0", "polling"]),
        )
        # Full-width IB row with empty state is preserved
        full_empty_state = ["ib-leaf01", "sw1p1", "1E-254", "0", "0", "0", "0", ""]
        self.assertEqual(full_empty_state, self.page.normalize_link_row(ib_hdrs, list(full_empty_state)))
        # Truncated IB row ending in numeric counter or BER is rejected
        self.assertIsNone(self.page.normalize_link_row(ib_hdrs, ["ib-leaf01", "sw1p1", "1E-254"]))
        self.assertIsNone(self.page.normalize_link_row(ib_hdrs, ["ib-leaf01", "sw1p1", "0", "0"]))

        self.assertFalse(self.page.is_down_link_state("up", alive=True))
        self.assertFalse(self.page.is_down_link_state("UP", alive=True))
        for down_val in ("down", "polling", "init", "no-carrier", ""):
            self.assertTrue(self.page.is_down_link_state(down_val, alive=True))
        self.assertTrue(self.page.is_down_link_state("up", alive=False))

    def test_high_temp_compares_raw_float_against_module_threshold_spx_ib_only(self) -> None:
        temps = {
            "ib-leaf01": {
                "sw1": (69.6, 70.0),   # Rounds to 70C for display, but raw 69.6 < 70.0 -> NOT High Temp!
                "sw2": (70.0, 70.0),   # Exact threshold -> High Temp!
                "sw3": (88.0, None),   # Missing threshold -> NOT High Temp!
            }
        }
        ib_hdrs = [
            "Hostname", "Interface", "Effective-BER", "Effective-Error",
            "Carrier-Down-Count", "QP1-Drops-Receive", "QP1-Drops-Transmit", "State",
        ]
        now = datetime(2026, 12, 1, 12, 0)
        latest = {
            ("ib-leaf01", "sw1p1"): ["ib-leaf01", "sw1p1", "1E-254", "0", "0", "0", "0", "up"],
            ("ib-leaf01", "sw2p1"): ["ib-leaf01", "sw2p1", "1E-254", "0", "0", "0", "0", "up"],
            ("ib-leaf01", "sw3p1"): ["ib-leaf01", "sw3p1", "1E-254", "0", "0", "0", "0", "up"],
        }
        _th, tbody, _stats, _hist = self.page.build_link_content(
            [(now, Path("cur.csv"), latest)],
            ib_hdrs,
            latest,
            now,
            [1],
            self.page.IBL_WATCH_FIELDS,
            transceiver_temps=temps,
            show_transceiver_temp=True,
            domain="ibl",
        )
        sw1_row = re.search(r'<tr[^>]*data-port="sw1p1"[^>]*>', tbody).group(0)
        sw2_row = re.search(r'<tr[^>]*data-port="sw2p1"[^>]*>', tbody).group(0)
        sw3_row = re.search(r'<tr[^>]*data-port="sw3p1"[^>]*>', tbody).group(0)
        self.assertEqual("0", re.search(r'data-has-problem="(\d)"', sw1_row).group(1))
        self.assertNotIn("temp", re.search(r'data-problems="([^"]*)"', sw1_row).group(1))
        self.assertIn("temp", re.search(r'data-problems="([^"]*)"', sw2_row).group(1))
        self.assertEqual("1", re.search(r'data-has-problem="(\d)"', sw2_row).group(1))
        self.assertEqual("0", re.search(r'data-has-problem="(\d)"', sw3_row).group(1))

    def test_i062_new_badge_uses_most_recent_prior_valid_snapshot_and_zero_without_history(self) -> None:
        nvl_hdrs = [
            "Hostname", "Interface", "Effective-BER", "Effective-Error",
            "Link-Downed", "QP1-Drops", "State",
        ]
        t0 = datetime(2026, 12, 1, 8, 0)
        t1 = datetime(2026, 12, 1, 11, 0)
        t1_5_corrupt = datetime(2026, 12, 1, 11, 30)
        t2 = datetime(2026, 12, 1, 12, 0)

        p_a = ("pod1-nvsw01", "acp1")
        p_b = ("pod1-nvsw01", "acp2")
        p_c = ("pod1-nvsw01", "acp3")
        row_ok = lambda port: ["pod1-nvsw01", port, "1E-254", "0", "0", "0", "up"]

        # 1) Single snapshot (no history) -> new == 0
        only_t2 = {p_a: row_ok("acp1"), p_b: row_ok("acp2")}
        _th, tbody_no_hist, stats_no_hist, _ = self.page.build_link_content(
            [(t2, Path("t2.csv"), only_t2)],
            nvl_hdrs,
            only_t2,
            t2,
            [1, 4],
            self.page.NVL_WATCH_FIELDS,
            show_transceiver_temp=False,
            domain="nvl",
        )
        self.assertEqual(0, stats_no_hist["new"])
        self.assertNotIn("r-new", tbody_no_hist)

        # 2) ND-017-004:
        #    - acp1: absent at t0, present at t1, present at t2 -> NOT new at t2!
        #    - acp2: present at t0, absent at t1 (disappeared), present at t2 (reappeared) -> NEW at t2!
        #    - acp3: present at t0 and t1, absent at t2 -> REMOVED at t2 (never counted as new)!
        #    - t1_5_corrupt has empty dict {} -> ignored as invalid snapshot!
        snap_t0 = {p_b: row_ok("acp2"), p_c: row_ok("acp3")}
        snap_t1 = {p_a: row_ok("acp1"), p_c: row_ok("acp3")}
        snap_t2 = {p_a: row_ok("acp1"), p_b: row_ok("acp2")}
        # Pass unsorted order to verify chronological normalization!
        unsorted_snaps = [
            (t0, Path("t0.csv"), snap_t0),
            (t2, Path("t2.csv"), snap_t2),
            (t1_5_corrupt, Path("corrupt.csv"), {}),
            (t1, Path("t1.csv"), snap_t1),
        ]
        _th, tbody, stats, _ = self.page.build_link_content(
            unsorted_snaps,
            nvl_hdrs,
            snap_t2,
            t2,
            [1, 4],
            self.page.NVL_WATCH_FIELDS,
            show_transceiver_temp=False,
            domain="nvl",
        )
        self.assertEqual(1, stats["new"])
        self.assertEqual(1, stats["removed"])
        r_acp1 = re.search(r'<tr[^>]*data-port="acp1"[^>]*>', tbody).group(0)
        r_acp2 = re.search(r'<tr[^>]*data-port="acp2"[^>]*>', tbody).group(0)
        r_acp3 = re.search(r'<tr[^>]*data-port="acp3"[^>]*>', tbody).group(0)
        self.assertNotIn("r-new", r_acp1)
        self.assertIn("r-new", r_acp2)
        self.assertIn("r-rm", r_acp3)
        self.assertNotIn("r-new", r_acp3)

    def test_flapping_uses_earliest_valid_snapshot_in_24h_window_and_configurable_multipliers(self) -> None:
        # Verify Y21-3 configurable constant dict exists with clean keys
        self.assertEqual({"spx", "spx_link", "ibl", "nvl"}, set(self.page.FLAPPING_EVENT_MULTIPLIERS.keys()))
        for v in self.page.FLAPPING_EVENT_MULTIPLIERS.values():
            self.assertIsInstance(v, int)
            self.assertGreaterEqual(v, 1)

        spx_hdrs = [
            "Hostname", "Interface", "Oper-Status", "Effective-BER", "Effective-Error",
            "Carrier-Transitions", "ECN-Marked", "PFC-Receive", "PFC-Send", "Peer",
        ]
        now = datetime(2026, 12, 2, 12, 0)
        over_24h = now - timedelta(hours=24, minutes=1)   # Excluded (> 24h)
        exact_24h = now - timedelta(hours=24)             # Included (earliest in 24h!)
        recent_1h = now - timedelta(hours=1)

        mk = lambda port, cnt: ["spx01", port, "up", "1E-254", "0", str(cnt), "0", "0", "0", "p:1"]
        # Port swp1: exact_24h=10, recent_1h=11, now=12 -> delta=2 -> FLAP!
        # Port swp2: over_24h=0, exact_24h=11, now=12 -> delta=1 -> NO FLAP!
        # Port swp3: exact_24h=50, now=1 (counter reset to 1) -> delta=1 -> NO FLAP!
        # Port swp4: exact_24h=50, now=3 (counter reset to 3) -> delta=3 -> FLAP!
        # Port swp5: absent at exact_24h, now=5 -> no baseline -> NO FLAP!
        s_over = {("spx01", "swp2"): mk("swp2", 0)}
        s_24h = {
            ("spx01", "swp1"): mk("swp1", 10),
            ("spx01", "swp2"): mk("swp2", 11),
            ("spx01", "swp3"): mk("swp3", 50),
            ("spx01", "swp4"): mk("swp4", 50),
        }
        s_1h = {
            ("spx01", "swp1"): mk("swp1", 11),
            ("spx01", "swp2"): mk("swp2", 12),
            ("spx01", "swp3"): mk("swp3", 50),
            ("spx01", "swp4"): mk("swp4", 50),
        }
        s_now = {
            ("spx01", "swp1"): mk("swp1", 12),
            ("spx01", "swp2"): mk("swp2", 12),
            ("spx01", "swp3"): mk("swp3", 1),
            ("spx01", "swp4"): mk("swp4", 3),
            ("spx01", "swp5"): mk("swp5", 5),
        }
        snaps = [
            (now, Path("now.csv"), s_now),
            (recent_1h, Path("1h.csv"), s_1h),
            (exact_24h, Path("24h.csv"), s_24h),
            (over_24h, Path("over.csv"), s_over),
        ]
        with mock.patch.dict(self.page.FLAPPING_EVENT_MULTIPLIERS, {"spx": 1, "ibl": 1, "nvl": 1}):
            _th, tbody, _stats, _ = self.page.build_link_content(
                snaps, spx_hdrs, s_now, now, [1, 24], self.page.SPX_WATCH_FIELDS,
                show_transceiver_temp=True, domain="spx",
            )

        def probs(port: str) -> set[str]:
            tag = re.search(rf'<tr[^>]*data-port="{port}"[^>]*>', tbody).group(0)
            raw = re.search(r'data-problems="([^"]*)"', tag).group(1)
            return set(raw.split()) if raw else set()

        self.assertIn("flap", probs("swp1"))
        self.assertNotIn("flap", probs("swp2"))
        self.assertNotIn("flap", probs("swp3"))
        self.assertIn("flap", probs("swp4"))
        self.assertNotIn("flap", probs("swp5"))

        # Custom multiplier = 2: swp1 delta=2 -> 1 event (<2, no flap); swp4 reset=3 -> 1 event (<2, no flap)
        with mock.patch.dict(self.page.FLAPPING_EVENT_MULTIPLIERS, {"spx": 2}):
            _th2, tbody2, _stats2, _ = self.page.build_link_content(
                snaps, spx_hdrs, s_now, now, [1, 24], self.page.SPX_WATCH_FIELDS,
                show_transceiver_temp=True, domain="spx",
            )
            tag_swp1 = re.search(r'<tr[^>]*data-port="swp1"[^>]*>', tbody2).group(0)
            self.assertNotIn("flap", re.search(r'data-problems="([^"]*)"', tag_swp1).group(1))

    def test_link_ui_structured_meta_dual_csv_flat_headers_session_storage_and_10m_refresh(self) -> None:
        spx_hdrs = [
            "Hostname", "Interface", "Effective-BER", "Effective-Error",
            "Carrier-Transitions", "Date", "Time", "ECN-Marked", "PFC-Receive", "PFC-Send",
            "Oper-Status", "Peer", "Peer-Interface",
        ]
        ib_hdrs = [
            "Hostname", "Interface", "Effective-BER", "Effective-Error",
            "Carrier-Down-Count", "QP1-Drops-Receive", "QP1-Drops-Transmit", "State",
        ]
        nvl_hdrs = [
            "Hostname", "Interface", "Effective-BER", "Effective-Error",
            "Link-Downed", "QP1-Drops", "State",
        ]
        now = datetime(2026, 12, 2, 12, 0)
        prev = now - timedelta(hours=6)

        # SPX fixture: includes AIR (`swp1`, `swp2`, `swp10` for natural port order), Production flapping + NEW port,
        # raw `Peer` + `Peer-Interface` input (must be stripped per R25-32 before adding PN/FW!), and unverified planned host `tan-missing-sw99`.
        spx_old = {
            ("air-spx-leaf01", "swp10"): ["air-spx-leaf01", "swp10", "1E-254", "0", "0", "2026-12-02", "06:00:00", "0", "0", "0", "up", "peerA", "eth10"],
            ("air-spx-leaf01", "swp1"): ["air-spx-leaf01", "swp1", "1E-254", "0", "0", "2026-12-02", "06:00:00", "0", "0", "0", "up", "peerA", "eth1"],
            ("air-spx-leaf01", "swp2"): ["air-spx-leaf01", "swp2", "1E-254", "0", "0", "2026-12-02", "06:00:00", "0", "0", "0", "up", "peerA", "eth2"],
            ("tan-leaf01", "swp1"): ["tan-leaf01", "swp1", "1E-254", "0", "1", "2026-12-02", "06:00:00", "0", "0", "0", "up", "peerB", "eth1"],
        }
        spx_cur = {
            ("tan-leaf01", "swp1"): ["tan-leaf01", "swp1", "1E-254", "0", "9", "2026-12-02", "12:00:00", "0", "0", "0", "up", "peerB", "eth1"],     # Flapping (delta 8 >= 2*4)
            ("tan-leaf01", "swp2"): ["tan-leaf01", "swp2", "2E-12", "3", "0", "2026-12-02", "12:00:00", "0", "0", "0", "down", "peerB", "eth2"],    # NEW + Down + Bad BER
            ("air-spx-leaf01", "swp10"): ["air-spx-leaf01", "swp10", "1E-254", "0", "0", "2026-12-02", "12:00:00", "0", "0", "0", "up", "peerA", "eth10"],
            ("air-spx-leaf01", "swp2"): ["air-spx-leaf01", "swp2", "1E-254", "0", "0", "2026-12-02", "12:00:00", "0", "0", "0", "up", "peerA", "eth2"],
            ("air-spx-leaf01", "swp1"): ["air-spx-leaf01", "swp1", "1E-254", "0", "0", "2026-12-02", "12:00:00", "0", "0", "0", "up", "peerA", "eth1"],
        }
        spx_raw_meta: dict[str, object] = {}
        spx_thead, spx_tbody, spx_stats, _spx_hist = self.page.build_link_content(
            [(now, Path("20261202-1200.csv"), spx_cur), (prev, Path("20261202-0600.csv"), spx_old)],
            spx_hdrs,
            spx_cur,
            now,
            self.page.SPX_DIFF_HOURS,
            self.page.SPX_WATCH_FIELDS,
            show_transceiver_temp=True,
            domain="spx",
            expected_inventory_hosts=["air-spx-leaf01", "tan-leaf01", "tan-missing-sw99"],
            meta_out=spx_raw_meta,
        )

        old_data = {
            ("air-ib-leaf01", "sw1p1"): ["air-ib-leaf01", "sw1p1", "1E-254", "0", "0", "0", "0", "up"],
            ("ib-leaf02", "sw1p1"): ["ib-leaf02", "sw1p1", "1E-254", "0", "1", "0", "0", "up"],
            ("ib-leaf02", "sw1p2"): ["ib-leaf02", "sw1p2", "1E-254", "0", "0", "0", "0", "up"],
            ("ib-leaf10", "sw1p1"): ["ib-leaf10", "sw1p1", "1E-254", "0", "0", "0", "0", "up"],
        }
        cur_data = {
            ("air-ib-leaf01", "sw1p1"): ["air-ib-leaf01", "sw1p1", "1E-254", "0", "0", "0", "0", "up"],
            ("ib-leaf02", "sw1p1"): ["ib-leaf02", "sw1p1", "2E-12", "5", "4", "0", "0", "up"],   # Bad BER (>= 1.5e-12) + Flapping
            ("ib-leaf02", "sw1p2"): ["ib-leaf02", "sw1p2", "1E-254", "0", "0", "0", "0", "down"], # Down
            ("ib-leaf10", "sw1p1"): ["ib-leaf10", "sw1p1", "1E-254", "0", "0", "0", "0", "up"],   # Healthy device!
        }
        snaps = [(now, Path("20261202-1200.csv"), cur_data), (prev, Path("20261202-0600.csv"), old_data)]
        ibl_raw_meta: dict[str, object] = {}
        ib_thead, ib_tbody, ib_stats, _ib_hist = self.page.build_link_content(
            snaps,
            ib_hdrs,
            cur_data,
            now,
            self.page.IBL_DIFF_HOURS,
            self.page.IBL_WATCH_FIELDS,
            show_transceiver_temp=True,
            domain="ibl",
            expected_inventory_hosts=["air-ib-leaf01", "ib-leaf02", "ib-leaf10", "ib-missing-sw99"],
            meta_out=ibl_raw_meta,
        )

        nvl_cur = {
            ("pod1-nvsw01", "acp1"): ["pod1-nvsw01", "acp1", "1E-254", "0", "0", "0", "down"],
        }
        nvl_raw_meta: dict[str, object] = {}
        nvl_thead, nvl_tbody, nvl_stats, _nvl_hist = self.page.build_link_content(
            [(now, Path("20261202-1200.csv"), nvl_cur)],
            nvl_hdrs,
            nvl_cur,
            now,
            self.page.NVL_DIFF_HOURS,
            self.page.NVL_WATCH_FIELDS,
            show_transceiver_temp=False,
            domain="nvl",
            expected_inventory_hosts=["pod1-nvsw01", "pod1-nvsw02"],
            meta_out=nvl_raw_meta,
        )

        base_shell_html = self.page.build_html(
            {}, "", 0, "", "", 0, {}, [],
            spx_thead, spx_tbody, spx_stats, now, 2,
            ib_thead, ib_tbody, ib_stats, now, 2,
            "", "", 0, [],
            nvl_thead, nvl_tbody, nvl_stats, now, 1,
            {}, {}, {}, {},
            {"available": False, "counts": {}, "environment_updates": {}, "devices": []},
            link_meta={"spx": spx_raw_meta, "ibl": ibl_raw_meta, "nvl": nvl_raw_meta},
        )
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base()) as pub_tmp:
            pub_root = Path(pub_tmp).resolve()
            mon_dir = pub_root / "monitor"
            proj_dir = pub_root / "proj-link-ui"
            mon_dir.mkdir(parents=True, exist_ok=True)
            proj_dir.mkdir(parents=True, exist_ok=True)
            empty_topo = {"path": None, "source": "(No Data)", "generated": "-", "result": "NO DATA", "summary": {}, "sections": [], "counts": {}, "sources": {}, "downloads": []}
            empty_diag = {"path": None, "source": "(No Data)", "href": "", "modified": "-"}
            domain_bundle_store.assemble_and_publish_monitor_snapshot(
                monitor_dir=mon_dir,
                project_dir=proj_dir,
                project_name="proj-link-ui",
                scope="all",
                templates_dir=ROOT / "monitor/templates",
                base_shell_html=base_shell_html,
                config_warnings=[],
                ztp_status={"available": False, "counts": {}, "environment_updates": {}, "devices": []},
                bringup_progress={"available": False},
                xlsx_payload={"headers": EXPECTED_XLSX_HEADERS, "rows": []},
                switch_device_rollups=[],
                link_meta_bundle={"spx": spx_raw_meta, "ibl": ibl_raw_meta, "nvl": nvl_raw_meta},
                spx_obs_at="2026-12-02 12:00:00",
                ibl_obs_at="2026-12-02 12:00:00",
                nvl_obs_at="2026-12-02 12:00:00",
                ethernet_topology=empty_topo,
                infiniband_topology=empty_topo,
                ethernet_diagram=empty_diag,
                air_diagram=empty_diag,
                global_file=None,
                devices_csv=None,
                p2p_output_dir=None,
                ztp_status_dir=None,
                row_env_fn=self.page.topology_row_environment,
                row_sort_key_fn=self.page.air_first_row_key,
                ascii_fn=self.page._ascii_ui,
            )
            html_text = (mon_dir / "monitor.html").read_text(encoding="utf-8")

        # 1) Invalid highlight window selector (`hl-sel`) removed across all 3 Link tabs
        for pfx in ("spx", "ibl", "nvl"):
            self.assertNotIn(f'id="{pfx}-hl-sel"', html_text)
        # NVL has no High Temp button; SPX & IBL have all 4 problem buttons
        self.assertIn('data-prob="temp"', html_text.split('id="panel-spx"', 1)[1].split('id="panel-ibl"', 1)[0])
        self.assertIn('data-prob="temp"', html_text.split('id="panel-ibl"', 1)[1].split('id="panel-nvl"', 1)[0])
        self.assertNotIn('data-prob="temp"', html_text.split('id="panel-nvl"', 1)[1].split('id="panel-ztp"', 1)[0])

        # 2) Lightweight inline `MONITOR_LINK_META` (`export_rows == []` per R25-12) + decoded `spx / ibl / nvl` MDB1 bundles
        link_meta = _extract_js_json_const(html_text, "MONITOR_LINK_META")
        ibl_meta = link_meta["ibl"]
        spx_meta = link_meta["spx"]
        self.assertEqual([], ibl_meta["export_rows"])
        self.assertEqual([], spx_meta["export_rows"])
        self.assertEqual(50, len(spx_meta["export_headers"]))
        self.assertNotIn("Peer", spx_meta["export_headers"])
        self.assertNotIn("Peer-Interface", spx_meta["export_headers"])
        self.assertEqual(42, len(ibl_meta["export_headers"]))
        self.assertEqual(
            [
                "Hostname", "Transceiver Temp", "PN", "FW", "Interface", "State",
                "Signal", "Effective-BER", "Effective-Error", "Carrier-Down-Count",
                "QP1-Drops-Receive", "QP1-Drops-Transmit",
            ],
            ibl_meta["export_headers"][:12],
        )
        self.assertIn("Signal", ibl_meta["export_headers"])
        self.assertIn("UFM_Unhealthy", ibl_meta["export_headers"])
        self.assertIn("UFM_Condition", ibl_meta["export_headers"])
        self.assertIn("1h Eff-Err", ibl_meta["export_headers"])
        self.assertIn("1d Carrier-Dn", ibl_meta["export_headers"])
        self.assertIn("7d QP1-Tx", ibl_meta["export_headers"])
        self.assertEqual({"down": 1, "ber": 1, "signal": 0, "flap": 1, "temp": 0, "unhealthy": 0}, ibl_meta["problem_counts"])
        self.assertEqual(2, ibl_meta["problem_union_count"])

        bundles = _decode_embedded_mdb1_bundles(html_text, ("spx", "ibl", "nvl"))
        spx_b, ibl_b, nvl_b = bundles["spx"], bundles["ibl"], bundles["nvl"]

        # Verify SPX MDB1 bundle: 50 business cols (no Peer / Peer-Interface per R25-32), AIR first + natural port sort, & is_new
        self.assertEqual(50, len(spx_b["headers"]["export_headers"]))
        self.assertNotIn("Peer", spx_b["headers"]["export_headers"])
        self.assertNotIn("Peer-Interface", spx_b["headers"]["export_headers"])
        spx_str = spx_b["strings"]
        spx_dev_port_order = [
            (spx_str[spx_b["devices"]["hostname_s"][d_i]], spx_str[p_s])
            for d_i, p_s in zip(spx_b["ports"]["dev_idx"], spx_b["ports"]["port_s"])
        ]
        self.assertEqual(
            [
                ("air-spx-leaf01", "swp1"),
                ("air-spx-leaf01", "swp2"),
                ("air-spx-leaf01", "swp10"),
                ("tan-leaf01", "swp1"),
                ("tan-leaf01", "swp2"),
            ],
            spx_dev_port_order,
        )
        self.assertEqual([0, 0, 0, 0, 1], spx_b["ports"]["is_new"])
        self.assertEqual(["tan-missing-sw99"], [spx_str[spx_b["devices"]["hostname_s"][i]] for i in spx_b["unverified_dev_indices"]])
        self.assertEqual(["pod1-nvsw02"], [nvl_b["strings"][nvl_b["devices"]["hostname_s"][i]] for i in nvl_b["unverified_dev_indices"]])

        # Execute real `monitor_app.js` `buildExportCsvText` & `buildAttentionCsvText` against the decoded MDB1 bundles!
        node_bin = _find_node_bin()
        self.assertIsNotNone(node_bin, "Node.js runtime is required for Link Monitor MDB1 CSV export assertions")
        app_js = (ROOT / "monitor/templates/monitor_app.js").read_text(encoding="utf-8")
        reason_bits_const = re.search(r"const _REASON_CODE_BITS = \[.*?\];", app_js, flags=re.S).group(0)
        js_blocks = "\n".join(
            _extract_js_function_block(app_js, sig)
            for sig in (
                "function naturalCompare(",
                "function sessionGet(",
                "function sessionSet(",
                "function _formatReasonCodesV25(",
                "function sanitizeCsvCell(",
                "function _buildPortCellsFromBundle(",
                "function _v25BuildLinkAttentionCsv(",
                "function _v25BuildLinkExportCsv(",
                "function makeCtx(",
            )
        )
        export_driver = f"""
global.window = {{ sessionStorage: {{ getItem: () => null, setItem: () => {{}} }} }};
global.document = {{ getElementById: () => null, querySelector: () => null, querySelectorAll: () => [] }};
const _bundles = {json.dumps({"spx": spx_b, "ibl": ibl_b, "nvl": nvl_b})};
const _expCache = new Map();
const RefreshCoordinator = {{
  getBundle: dom => _bundles[dom] || null,
  viewStorageKey: (_p, k) => k,
  _getExportCache: k => _expCache.get(k) || null,
  _setExportCache: (k, v) => _expCache.set(k, v),
}};
const MONITOR_LINK_META = {json.dumps(link_meta)};
{reason_bits_const}
{js_blocks}
const spx = makeCtx('spx');
const ibl = makeCtx('ibl');
const nvl = makeCtx('nvl');
console.log(JSON.stringify({{
  spxAll: spx.buildExportCsvText('all'),
  spxAttn: spx.buildAttentionCsvText(),
  iblAll: ibl.buildExportCsvText('all'),
  iblProb: ibl.buildExportCsvText('problems'),
  iblAttn: ibl.buildAttentionCsvText(),
  nvlAttn: nvl.buildAttentionCsvText(),
}}));
"""
        exp_out = json.loads(
            subprocess.run([node_bin, "-e", export_driver], capture_output=True, text=True, timeout=20, check=True).stdout
        )
        all_rows = list(csv.reader(io.StringIO(exp_out["iblAll"].lstrip("\ufeff"))))
        prob_rows = list(csv.reader(io.StringIO(exp_out["iblProb"].lstrip("\ufeff"))))
        self.assertEqual(5, len(all_rows))   # 1 header + 4 port rows (AIR first, then ib-leaf02, ib-leaf10)
        self.assertEqual(3, len(prob_rows))  # 1 header + 2 problem rows
        for r in all_rows + prob_rows:
            self.assertEqual(42, len(r), "strictly 1 column = 1 header")
        self.assertEqual(
            [("air-ib-leaf01", "sw1p1"), ("ib-leaf02", "sw1p1"), ("ib-leaf02", "sw1p2"), ("ib-leaf10", "sw1p1")],
            [(r[0], r[4]) for r in all_rows[1:]],
        )
        self.assertEqual(
            [("ib-leaf02", "sw1p1"), ("ib-leaf02", "sw1p2")],
            [(r[0], r[4]) for r in prob_rows[1:]],
        )

        # SPX All CSV (50 business cols, no Peer/Peer-Interface, AIR first + natural port sort):
        spx_all_rows = list(csv.reader(io.StringIO(exp_out["spxAll"].lstrip("\ufeff"))))
        self.assertEqual(6, len(spx_all_rows))  # 1 header + 5 port rows
        self.assertEqual(50, len(spx_all_rows[0]))
        self.assertNotIn("Peer", spx_all_rows[0])
        self.assertNotIn("Peer-Interface", spx_all_rows[0])
        self.assertEqual(spx_dev_port_order, [(r[0], r[4]) for r in spx_all_rows[1:]])

        # Record_Type (`port_attention` / `device_unverified`) Attention CSV verification across SPX, IBL, and NVL:
        spx_attn_rows = list(csv.DictReader(io.StringIO(exp_out["spxAttn"].lstrip("\ufeff"))))
        self.assertEqual(
            ["Record_Type", "Severity", "Port_Plan", "Attention_Reasons", "Optical_Evidence"],
            list(spx_attn_rows[0].keys())[:5],
        )
        self.assertEqual(5 + 50, len(spx_attn_rows[0]))
        self.assertNotIn("Peer", spx_attn_rows[0])
        self.assertNotIn("Peer-Interface", spx_attn_rows[0])
        self.assertEqual(
            [("port_attention", "tan-leaf01", "swp1"), ("port_attention", "tan-leaf01", "swp2"), ("device_unverified", "tan-missing-sw99", "-")],
            [(r["Record_Type"], r["Hostname"], r["Interface"]) for r in spx_attn_rows],
        )
        ibl_attn_rows = list(csv.DictReader(io.StringIO(exp_out["iblAttn"].lstrip("\ufeff"))))
        self.assertEqual(
            [("port_attention", "ib-leaf02", "sw1p1"), ("port_attention", "ib-leaf02", "sw1p2"), ("device_unverified", "ib-missing-sw99", "-")],
            [(r["Record_Type"], r["Hostname"], r["Interface"]) for r in ibl_attn_rows],
        )
        nvl_attn_rows = list(csv.DictReader(io.StringIO(exp_out["nvlAttn"].lstrip("\ufeff"))))
        self.assertEqual(
            [("port_attention", "pod1-nvsw01", "acp1"), ("device_unverified", "pod1-nvsw02", "-")],
            [(r["Record_Type"], r["Hostname"], r["Interface"]) for r in nvl_attn_rows],
        )

        # 3) Independent sessionStorage, filter/collapse separation, B4 badge, 10m auto-refresh
        self.assertIn("window.sessionStorage", html_text)
        self.assertIn("network-monitor:link-ui:", html_text)
        self.assertIn("No problem ports (", html_text)
        self.assertIn("LINK_REFRESH_TABS = new Set(['spx', 'spx_link', 'ibl', 'nvl'])", html_text)
        self.assertIn("LINK_REFRESH_MIGRATED_KEY", html_text)
        for pfx in ("spx", "spx_link", "ibl", "nvl"):
            panel_chunk = html_text.split(f'data-refresh-tab="{pfx}"', 1)[1].split("</label>", 1)[0]
            self.assertIn('min="1" max="60"', panel_chunk)
            self.assertIn('value="10"', panel_chunk)

    def test_link_ui_js_make_ctx_b4_collapse_csv_and_refresh_migration(self) -> None:
        node_bin = _find_node_bin()
        self.assertIsNotNone(node_bin, "Node.js runtime is required for Link UI makeCtx tests")

        app_js = (ROOT / "monitor/templates/monitor_app.js").read_text(encoding="utf-8")
        session_get_m = re.search(r"^function sessionGet\(key\) \{.*?\n\}\n", app_js, flags=re.DOTALL | re.MULTILINE)
        session_set_m = re.search(r"^function sessionSet\(key, value\) \{.*?\n\}\n", app_js, flags=re.DOTALL | re.MULTILINE)
        make_ctx_m = re.search(r"^function makeCtx\(pfx\) \{.*?\n\}\n", app_js, flags=re.DOTALL | re.MULTILINE)
        norm_min_m = re.search(r"^function normalizeLinkRefreshMinutes\(value\) \{.*?\n\}", app_js, flags=re.DOTALL | re.MULTILINE)
        self.assertIsNotNone(session_get_m)
        self.assertIsNotNone(session_set_m)
        self.assertIsNotNone(make_ctx_m)
        self.assertIsNotNone(norm_min_m)
        session_get_src = session_get_m.group(0)
        session_set_src = session_set_m.group(0)
        make_ctx_src = make_ctx_m.group(0)
        norm_min_src = norm_min_m.group(0)

        driver = f"""
const sessionStore = new Map();
let sessionThrow = false;
global.window = {{
  sessionStorage: {{
    getItem(k) {{
      if (sessionThrow) throw new Error('blocked');
      return sessionStore.has(k) ? sessionStore.get(k) : null;
    }},
    setItem(k, v) {{
      if (sessionThrow) throw new Error('blocked');
      sessionStore.set(k, String(v));
    }},
  }},
}};
{session_get_src}
{session_set_src}
global.CSS = {{ escape: s => s }};
const downloads = [];
global.Blob = class Blob {{ constructor(parts) {{ this.text = parts.join(''); }} }};
global.URL = {{ createObjectURL: blob => blob.text }};

function makeClassList(initial = []) {{
  const set = new Set(initial.filter(Boolean));
  return {{
    add: (...c) => c.forEach(x => set.add(x)),
    remove: (...c) => c.forEach(x => set.delete(x)),
    toggle: (c, force) => {{
      if (force === undefined) {{ if (set.has(c)) {{ set.delete(c); return false; }} set.add(c); return true; }}
      if (force) set.add(c); else set.delete(c); return force;
    }},
    contains: c => set.has(c),
    toString: () => Array.from(set).join(' '),
    _set: set,
  }};
}}

const elementsById = {{}};
function mkEl(id, cls = [], dataset = {{}}) {{
  const cl = makeClassList(cls);
  const attrs = {{}};
  const listeners = {{}};
  const el = {{
    id, dataset: {{...dataset}}, value: '', innerHTML: '', textContent: '',
    get className() {{ return cl.toString(); }},
    classList: cl,
    setAttribute: (k, v) => {{ attrs[k] = v; }},
    getAttribute: k => attrs[k],
    addEventListener: (ev, fn) => {{ (listeners[ev] ||= []).push(fn); }},
    click: () => {{ (listeners.click || []).forEach(fn => fn()); }},
    querySelector: () => null,
    querySelectorAll: () => [],
  }};
  if (id) elementsById[id] = el;
  return el;
}}

const searchEl = mkEl('ibl-search');
const showSel = mkEl('ibl-show-sel'); showSel.value = 'problems';
const rowInfo = mkEl('ibl-row-info');
['down', 'ber', 'flap', 'temp'].forEach(k => mkEl('ibl-prob-' + k, ['down-btn', 'prob-btn', 'active'], {{prob: k}}));

const envProd = mkEl('', ['link-env'], {{environment: 'production'}});
const grp1 = mkEl('', ['grp'], {{environment: 'production', dev: 'ib-leaf01', portCount: '2'}});
const b4Badge1 = mkEl('', ['grp-no-issue-badge', 'hidden']);
grp1.querySelector = sel => sel === '.grp-no-issue-badge' ? b4Badge1 : null;

const grp2 = mkEl('', ['grp'], {{environment: 'production', dev: 'ib-leaf02', portCount: '1'}});
const b4Badge2 = mkEl('', ['grp-no-issue-badge', 'hidden']);
grp2.querySelector = sel => sel === '.grp-no-issue-badge' ? b4Badge2 : null;

const r1 = mkEl('', ['r-chg'], {{environment: 'production', dev: 'ib-leaf01', port: 'sw1p1', origIdx: '1', problems: 'down ber', hasProblem: '1'}});
const r2 = mkEl('', [], {{environment: 'production', dev: 'ib-leaf01', port: 'sw1p2', origIdx: '2', problems: '', hasProblem: '0'}});
const r3 = mkEl('', ['r-new'], {{environment: 'production', dev: 'ib-leaf02', port: 'sw1p1', origIdx: '0', problems: '', hasProblem: '0'}});
const allTrs = [envProd, grp1, r1, r2, grp2, r3];

const tbody = mkEl('ibl-tbody');
tbody.children = allTrs;
tbody.querySelectorAll = sel => {{
  if (sel === 'tr:not(.grp):not(.link-env)') return [r1, r2, r3];
  if (sel === 'tr.grp') return [grp1, grp2];
  if (sel === 'tr.link-env') return [envProd];
  return [];
}};

global.document = {{
  getElementById: id => elementsById[id] || null,
  querySelector: () => null,
  querySelectorAll: sel => {{
    if (sel === '#ibl-tbody tr.grp') return [grp1, grp2];
    const m = sel.match(/^#ibl-tbody tr\\[data-dev="([^"]+)"\\]:not\\(\\.grp\\)$/);
    if (m) return [r1, r2, r3].filter(r => r.dataset.dev === m[1]);
    return [];
  }},
  createElement: () => ({{ click() {{ downloads.push({{name: this.download, body: this.href}}); }} }}),
  body: {{ appendChild() {{}}, removeChild() {{}} }},
}};

const MONITOR_LINK_META = {{
  ibl: {{
    export_headers: ['Hostname', 'Transceiver Temp', 'Interface', 'State', '1h Eff-Err'],
    export_rows: [
      {{orig_idx: 1, has_problem: true, problems: ['down', 'ber'], cells: ['ib-leaf01', '45°C', 'sw1p1', 'down', '+2']}},
      {{orig_idx: 0, has_problem: false, problems: [], cells: ['ib-leaf02', '40°C', 'sw1p1', 'up', 'NEW']}},
      {{orig_idx: 2, has_problem: false, problems: [], cells: ['ib-leaf01', '42°C', 'sw1p2', 'up', '—']}},
    ],
  }},
}};

{norm_min_src}
{make_ctx_src}

const ibl = makeCtx('ibl');
const spx = makeCtx('spx');
ibl.initCollapse();
ibl.restoreSessionState();
ibl.applyFilters();

const out = {{}};
// 1) Default union view: r1 visible, r2 & r3 hidden; grp2 (0 issues) hidden by default (#41), visible with B4 green badge when Show Good toggled!
out.default_r1_hidden = r1.classList.contains('hidden');
out.default_r2_hidden = r2.classList.contains('hidden');
out.default_r3_hidden = r3.classList.contains('hidden');
out.default_grp2_hidden = grp2.classList.contains('hidden');
ibl.toggleGoodDevices();
out.b4_grp2_visible = !grp2.classList.contains('hidden') && grp2.classList.contains('grp-no-issue') && !b4Badge2.classList.contains('hidden');
ibl.toggleGoodDevices();
out.default_info = rowInfo.innerHTML;

// 2) Collapse grp1: adds grp-hidden ONLY (never hidden!), vis count unchanged, CSV exports unchanged!
grp1.click();
ibl.applyFilters();
out.collapsed_r1_grp_hidden = r1.classList.contains('grp-hidden');
out.collapsed_r1_not_filter_hidden = !r1.classList.contains('hidden');
out.collapsed_info = rowInfo.innerHTML;

// 3) Search excludes ib-leaf02 -> grp2 MUST be hidden and NOT green B4!
searchEl.value = 'ib-leaf01';
ibl.applyFilters();
out.search_excludes_grp2 = grp2.classList.contains('hidden') && !grp2.classList.contains('grp-no-issue');

// 4) Dual CSV export while filtered & collapsed -> fixed original order (orig_idx 0, 1, 2) & full problem union!
ibl.downloadCsv(false);
ibl.downloadCsv(true);
out.csv_all = downloads[0].body;
out.csv_prob = downloads[1].body;

// 5) Pop all buttons via show-sel = 'all' -> all rows under search match become visible
searchEl.value = '';
ibl.onShowSelectChange('all');
out.all_mode_r2_visible = !r2.classList.contains('hidden');
out.all_mode_r3_visible = !r3.classList.contains('hidden');
out.ibl_session = sessionStore.get('network-monitor:link-ui:ibl');
out.spx_session = sessionStore.get('network-monitor:link-ui:spx') ?? null;

// 6) sessionStorage failure falls back cleanly to default problems union
sessionThrow = true;
ibl.restoreSessionState();
ibl.applyFilters();
out.fallback_show = showSel.value;
out.fallback_r2_hidden = r2.classList.contains('hidden');

// 7) Minute bounds 1..60
out.mins = [normalizeLinkRefreshMinutes('0'), normalizeLinkRefreshMinutes('99'), normalizeLinkRefreshMinutes('abc'), normalizeLinkRefreshMinutes('25')];
console.log(JSON.stringify(out));
"""
        proc = subprocess.run([node_bin, "-e", driver], capture_output=True, text=True, timeout=20, check=True)
        res = json.loads(proc.stdout)
        self.assertFalse(res["default_r1_hidden"])
        self.assertTrue(res["default_r2_hidden"])
        self.assertTrue(res["default_r3_hidden"])
        self.assertTrue(res["default_grp2_hidden"])
        self.assertTrue(res["b4_grp2_visible"])
        self.assertIn('<span class="row-vis">1</span> / <span class="row-total">3</span> ports', res["default_info"])
        self.assertTrue(res["collapsed_r1_grp_hidden"])
        self.assertTrue(res["collapsed_r1_not_filter_hidden"])
        self.assertEqual(res["default_info"], res["collapsed_info"])
        self.assertTrue(res["search_excludes_grp2"])

        csv_all_rows = list(csv.reader(io.StringIO(res["csv_all"])))
        csv_prob_rows = list(csv.reader(io.StringIO(res["csv_prob"])))
        self.assertEqual(["ib-leaf02", "ib-leaf01", "ib-leaf01"], [r[0] for r in csv_all_rows[1:]])
        self.assertEqual([["ib-leaf01", "45°C", "sw1p1", "down", "+2"]], csv_prob_rows[1:])
        self.assertTrue(res["all_mode_r2_visible"])
        self.assertTrue(res["all_mode_r3_visible"])
        self.assertIsNotNone(res["ibl_session"])
        self.assertIsNone(res["spx_session"])  # Per-tab sessionStorage keys are strictly isolated!
        self.assertEqual("problems", res["fallback_show"])
        self.assertTrue(res["fallback_r2_hidden"])
        self.assertEqual([1, 60, 10, 25], res["mins"])


class SwitchStatusFiveStateDirectTests(unittest.TestCase):
    """Direct contracts for `.17 E4 STATUS` (`#20`) shared 5-state table & fail-closed status read."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_module("v3121_e4_direct_page", PAGE_SCRIPT)

    def test_five_state_decision_table_all_five_rows(self) -> None:
        ok_snap = self.page.parse_info_file(
            "ib-sw",
            "Switch Type: IB (QM9700)\nCollect Time: 2026-12-01 01:00:00\n"
            + _cmd_section("nv show platform", "serial-number  SN-01\nsystem-type  QM9700")
            + _cmd_section("nv show system version", "product-release  25.02.1000")
            + _cmd_section("nv show system health", "status  OK")
            + _cmd_section("nv show interface", "sw1p1 up 800G 4096 ib Active LinkUp\nsw1p2 down 800G 4096 ib Down Disabled"),
            family="IB",
        )
        inv = [
            {"hostname": "ib-leaf01", "type": "ib", "template": "NA", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:01:01"},
            {"hostname": "ib-leaf02", "type": "ib", "template": "NA", "eth0_ip": "192.0.2.12", "eth0_mac": "02:00:00:00:01:02"},
            {"hostname": "ib-leaf03", "type": "ib", "template": "NA", "eth0_ip": "192.0.2.13", "eth0_mac": "02:00:00:00:01:03"},
            {"hostname": "ib-spine01", "type": "ib", "template": "NA", "eth0_ip": "192.0.2.14", "eth0_mac": "02:00:00:00:01:04"},
            {"hostname": "ib-spine02", "type": "ib", "template": "NA", "eth0_ip": "192.0.2.15", "eth0_mac": "02:00:00:00:01:05"},
        ]
        status_doc = {
            "schema": "switch-device-history-v1",
            "project": "demo-proj",
            "network": "infiniband",
            "network_domain": "ib",
            "device_type": "ib",
            "environment": "prod",
            "generated_at": "2026-12-01T03:00:00Z",
            "source": {
                "archive": "20261201-0300.tar.gz",
                "collected_at_utc": "2026-12-01T03:00:00Z",
                "attempt_at_utc": "2026-12-01T03:00:00Z",
                "planned": True,
            },
            "devices": [
                # Row 1: Unselected (`carried=True`) + has prior Online history -> preserve Online & 01:00!
                {
                    "project": "demo-proj",
                    "network": "infiniband",
                    "device_type": "ib",
                    "environment": "prod",
                    "hostname": "ib-leaf01",
                    "short_key": "ib-leaf01",
                    "availability_state": "Online",
                    "collected": True,
                    "carried": True,
                    "first_success_at": "2026-12-01T01:00:00Z",
                    "last_success_at": "2026-12-01T01:00:00Z",
                    "last_known_snapshot": {**ok_snap, "hostname": "ib-leaf01", "serial": "SN-L1"},
                    "current_attempt": {"timestamp": "2026-12-01T01:00:00Z", "status": "success", "failure_reason": None},
                    "physical_identity": {"serial": "SN-L1", "mgmt_mac": "02:00:00:00:01:01"},
                },
                # Row 2: Unselected (`skipped_unplanned`) + no history -> MISSING!
                {
                    "project": "demo-proj",
                    "network": "infiniband",
                    "device_type": "ib",
                    "environment": "prod",
                    "hostname": "ib-leaf02",
                    "short_key": "ib-leaf02",
                    "availability_state": "Never collected",
                    "collected": False,
                    "carried": False,
                    "first_success_at": None,
                    "last_success_at": None,
                    "last_known_snapshot": None,
                    "current_attempt": {"timestamp": "2026-12-01T03:00:00Z", "status": "skipped_unplanned", "failure_reason": "not planned"},
                    "physical_identity": {"serial": "", "mgmt_mac": "02:00:00:00:01:02"},
                },
                # Row 3: Selected + collected OK -> Online!
                {
                    "project": "demo-proj",
                    "network": "infiniband",
                    "device_type": "ib",
                    "environment": "prod",
                    "hostname": "ib-leaf03",
                    "short_key": "ib-leaf03",
                    "availability_state": "Online",
                    "collected": True,
                    "carried": False,
                    "first_success_at": "2026-12-01T01:00:00Z",
                    "last_success_at": "2026-12-01T03:00:00Z",
                    "last_known_snapshot": {**ok_snap, "hostname": "ib-leaf03", "serial": "SN-L3", "collect_time": "2026-12-01 03:00:00"},
                    "current_attempt": {"timestamp": "2026-12-01T03:00:00Z", "status": "success", "failure_reason": None},
                    "physical_identity": {"serial": "SN-L3", "mgmt_mac": "02:00:00:00:01:03"},
                },
                # Row 4: Selected + failed + had prior success -> Offline (in original Spine group, bucket="offline")!
                {
                    "project": "demo-proj",
                    "network": "infiniband",
                    "device_type": "ib",
                    "environment": "prod",
                    "hostname": "ib-spine01",
                    "short_key": "ib-spine01",
                    "availability_state": "Offline",
                    "collected": False,
                    "carried": False,
                    "first_success_at": "2026-12-01T01:00:00Z",
                    "last_success_at": "2026-12-01T01:00:00Z",
                    "last_known_snapshot": {**ok_snap, "hostname": "ib-spine01", "serial": "SN-S1"},
                    "current_attempt": {"timestamp": "2026-12-01T03:00:00Z", "status": "failed", "failure_reason": "SSH timeout"},
                    "physical_identity": {"serial": "SN-S1", "mgmt_mac": "02:00:00:00:01:04"},
                },
                # Row 5: Selected + failed + never succeeded -> MISSING!
                {
                    "project": "demo-proj",
                    "network": "infiniband",
                    "device_type": "ib",
                    "environment": "prod",
                    "hostname": "ib-spine02",
                    "short_key": "ib-spine02",
                    "availability_state": "Never collected",
                    "collected": False,
                    "carried": False,
                    "first_success_at": None,
                    "last_success_at": None,
                    "last_known_snapshot": None,
                    "current_attempt": {"timestamp": "2026-12-01T03:00:00Z", "status": "failed", "failure_reason": "no route"},
                    "physical_identity": {"serial": "", "mgmt_mac": "02:00:00:00:01:05"},
                },
            ],
        }
        switches = self.page.project_status_document_devices(
            status_doc,
            inv,
            kind="ib",
            environment="production",
        )
        by_host = {sw["hostname"]: sw for sw in switches}
        self.assertEqual("Online", by_host["ib-leaf01"]["availability_state"])
        self.assertEqual("ok", self.page.switch_status_bucket(by_host["ib-leaf01"]))
        self.assertEqual("MISSING", by_host["ib-leaf02"]["availability_state"])
        self.assertEqual("offline", self.page.switch_status_bucket(by_host["ib-leaf02"]))
        self.assertEqual("Online", by_host["ib-leaf03"]["availability_state"])
        self.assertEqual("ok", self.page.switch_status_bucket(by_host["ib-leaf03"]))
        # Offline stays in Spine, keeps last known serial/version, NEVER counts as online ok!
        self.assertEqual("Offline", by_host["ib-spine01"]["availability_state"])
        self.assertEqual("offline", self.page.switch_status_bucket(by_host["ib-spine01"]))
        self.assertEqual("ib-spine", self.page.switch_status_placement(by_host["ib-spine01"], "ib")["cat"])
        self.assertEqual("SN-S1", by_host["ib-spine01"]["serial"])
        self.assertEqual("MISSING", by_host["ib-spine02"]["availability_state"])
        self.assertEqual("offline", self.page.switch_status_bucket(by_host["ib-spine02"]))

        offline_html = self.page.render_sw_list_row(by_host["ib-spine01"], "ib")
        self.assertIn(">Offline<", offline_html)
        self.assertIn("2026-12-01 01:00:00", offline_html)
        self.assertIn("Cached", offline_html)
        self.assertIn("SSH timeout", offline_html)

    def test_corrupt_or_cross_project_status_json_fails_closed_without_raw_archive_fallback(self) -> None:
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base()) as tmp:
            project = Path(tmp) / "proj-alpha"
            mon = project / "monitor"
            out = project / "99-output-monitor"
            mon.mkdir(parents=True)
            (project / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: UTC\n", encoding="utf-8")
            (project / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,eth0_mac\n"
                "tan-leaf01,eth,tan-leaf,192.0.2.11,02:00:00:00:01:01\n",
                encoding="utf-8",
            )
            # Decoy raw archive with SN-DECOY-RAW that MUST NOT be parsed when eth-status exists!
            _write_tar_gz(
                out / "ethernet/eth-info/20261201-0100-prod.tar.gz",
                "20261201-0100-prod",
                {
                    "tan-leaf01.info": (
                        "Switch Type: ETH (SN5600)\nCollect Time: 2026-12-01 01:00:00\n"
                        + _cmd_section("nv show platform", "serial-number  SN-DECOY-RAW")
                        + _cmd_section("nv show system health", "status  OK")
                    )
                },
            )
            eth_status_dir = out / "ethernet/eth-status"
            eth_status_dir.mkdir(parents=True)
            (eth_status_dir / "eth-device-status.json").write_text("{corrupt json", encoding="utf-8")

            with mock.patch.multiple(
                self.page,
                BASE_DIR=mon,
                GLOBAL_FILE=project / "01-global.yaml",
                DEVICES_CSV=project / "02-devices_config.csv",
                ETH_LOG=project / "02-devices_config.csv",
                IB_LOG=project / "02-devices_config.csv",
                NV_LOG=project / "02-devices_config.csv",
                ETH_MON_DIR=out / "ethernet",
                ETH_INFO_DIR=out / "ethernet/eth-info",
                SPX_LINK_DIR=out / "ethernet/eth_spx-link",
                IB_MON_DIR=out / "infiniband",
                IB_INFO_DIR=out / "infiniband/ib-info",
                IBL_LINK_DIR=out / "infiniband/ib-link",
                UFM_INFO_DIR=out / "infiniband/ufm-info",
                NV_MON_DIR=out / "nvlink",
                NV_INFO_DIR=out / "nvlink/nvsw-info",
                NVL_LINK_DIR=out / "nvlink/nvsw-link",
                P2P_OUTPUT_DIR=project / "99-output-p2p",
                ZTP_STATUS_DIR=project / "ztp-status",
                OUTPUT=mon / "monitor.html",
                LOG_FILE=mon / "generate-monitor.log",
                GENERATION_LOCK=mon / ".generate-monitor-html.lock",
            ):
                self.page.main("prod", convert_p2p=False)

            rendered = (mon / "monitor.html").read_text(encoding="utf-8")
            self.assertNotIn("SN-DECOY-RAW", rendered)
            self.assertIn("eth-device-status.json", rendered)
            self.assertIn("lst-row-miss", rendered)


class SwitchStatusXlsxDirectTests(unittest.TestCase):
    """Direct contracts for `.17 E2 XLSX` (`#21`, `monitor/tools/switch_status_xlsx.py`)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.xlsx_mod = _load_module("v3121_xlsx_direct_mod", XLSX_MODULE_PATH)
        cls.page = _load_module("v3121_xlsx_direct_page", PAGE_SCRIPT)

    def test_xlsx_writer_produces_22_columns_100_percent_text_cells_frozen_header_and_autofilter(self) -> None:
        sw_eth_online = self.page.parse_info_file(
            "tan-leaf01",
            "Switch Type: ETH (SN5600)\nCollect Time: 2026-12-01 01:00:00\n"
            + _cmd_section("nv show platform", "serial-number  000123\nsystem-type  =1+1")
            + _cmd_section("nv show system version", "product-release  25.03.1014")
            + _cmd_section("nv show platform firmware", "Name  Actual FW  Part Number\nBIOS  +0ACLH010  P1\nSSD   -SSD99     P2\nASIC  @15E-255   P3")
            + _cmd_section("nv show system health", "status  OK"),
            family="ETH",
        )
        sw_eth_online["template"] = "tan-leaf"
        sw_eth_online["environment"] = "production"
        sw_eth_online["availability_state"] = "Online"

        sw_ib_offline = dict(sw_eth_online)
        sw_ib_offline.update({
            "hostname": "ib-spine01",
            "sw_type": "IB",
            "serial": "009900",
            "model": "QM9700",
            "availability_state": "Offline",
            "last_success_display": "2026-12-01 01:00:00",
            "offline_elapsed_text": "2h",
            "collection_attempt_time": "2026-12-01 03:00:00",
            "collection_error": "=SSH_TIMEOUT()",
        })

        sw_nvl_missing = self.page.make_missing_switch("pod1-nvsw01", "NVL")
        sw_nvl_missing["availability_state"] = "MISSING"
        sw_nvl_missing["serial"] = "000777"

        payload = self.page.build_switch_xlsx_payload(
            {"air": [], "production": [sw_eth_online]},
            [sw_ib_offline],
            [sw_nvl_missing],
            scope="all",
            gen_time_slug="20261201-0300",
        )
        self.assertEqual("switch-status-all-20261201-0300.xlsx", payload["filename"])
        self.assertEqual(EXPECTED_XLSX_HEADERS, payload["headers"])
        self.assertEqual(22, len(payload["headers"]))
        self.assertEqual(3, len(payload["rows"]))

        xlsx_bytes = self.xlsx_mod.build_switch_xlsx_bytes(payload["rows"], headers=payload["headers"])

        # 1) Independent openpyxl verification
        wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes), data_only=False)
        self.assertEqual(["Switch Status"], wb.sheetnames)
        ws = wb["Switch Status"]
        self.assertEqual("A2", ws.freeze_panes)
        self.assertEqual("A1:V4", ws.auto_filter.ref)
        self.assertEqual(4, ws.max_row)     # 1 header + 3 devices (no group title rows!)
        self.assertEqual(22, ws.max_column) # Category + 21 columns

        for row_cells in ws.iter_rows(min_row=1, max_row=4, min_col=1, max_col=22):
            for cell in row_cells:
                self.assertEqual("s", cell.data_type, f"cell {cell.coordinate} must be text ('s')")
                self.assertEqual("@", cell.number_format, f"cell {cell.coordinate} must have '@' format")

        row2 = [ws.cell(2, col).value for col in range(1, 23)]
        self.assertEqual("Production / Ethernet / TAN", row2[0])
        self.assertEqual("tan-leaf01", row2[1])
        self.assertEqual("000123", row2[2])      # Leading zeros preserved!
        self.assertEqual("=1+1", row2[3])        # Stored as literal string, NOT formula!
        self.assertEqual("25.03.1014", row2[4])  # Multi-segment version preserved!
        self.assertEqual("+0ACLH010", row2[5])
        self.assertEqual("-SSD99", row2[6])
        self.assertEqual("@15E-255", row2[7])

        row3 = [ws.cell(3, col).value for col in range(1, 23)]
        self.assertEqual("Production / InfiniBand / Spine", row3[0])
        self.assertEqual("Offline", row3[19])
        self.assertIn("Offline", row3[21])
        self.assertIn("2026-12-01 01:00:00", row3[21])

        # 2) Independent raw OOXML XML/ZIP verification
        raw_info = _inspect_raw_xlsx_xml(xlsx_bytes)
        self.assertEqual(0, raw_info["FormulaCount"], "XLSX must contain zero <f> formula elements")
        self.assertEqual("frozen", raw_info["Pane"].get("state"))
        self.assertEqual("A2", raw_info["Pane"].get("topLeftCell"))
        self.assertEqual("A1:V4", raw_info["AutoFilterRef"])
        for r_cells in raw_info["Rows"]:
            self.assertEqual(22, len(r_cells))
            for c_meta in r_cells:
                self.assertEqual("inlineStr", c_meta["t"])
                self.assertEqual("49", c_meta["style"]["numFmtId"])
                if str(c_meta["value"]).lstrip().startswith(("=", "+", "-", "@")):
                    self.assertEqual("1", c_meta["style"]["quotePrefix"])

    def test_zero_devices_disables_export_button_and_nonempty_enables_in_both_views(self) -> None:
        stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
        empty_html = self.page.build_html(
            {}, "", 0, "", "", 0, {}, [],
            "", "", stats, None, 0,
            "", "", stats, None, 0,
            "", "", 0, [],
            "", "", stats, None, 0,
            {}, {}, {}, {},
            {"available": False, "counts": {}, "environment_updates": {}, "devices": []},
        )
        btn_empty = re.search(r'<button[^>]*id="btn-export-xlsx"[^>]*>', empty_html)
        self.assertIsNotNone(btn_empty)
        self.assertIn("disabled", btn_empty.group(0))

        sw = self.page.make_missing_switch("tan-leaf01", "ETH")
        sw["template"] = "tan-leaf"
        nonempty_html = self.page.build_html(
            {}, "", 1, "", "", 0, {"production": [sw]}, [],
            "", "", stats, None, 0,
            "", "", stats, None, 0,
            "", "", 0, [],
            "", "", stats, None, 0,
            {}, {}, {}, {},
            {"available": False, "counts": {}, "environment_updates": {}, "devices": []},
        )
        btn_nonempty = re.search(r'<button[^>]*id="btn-export-xlsx"[^>]*>', nonempty_html)
        self.assertIsNotNone(btn_nonempty)
        self.assertNotIn("disabled", btn_nonempty.group(0))
        # Button lives in #eth-toolbar so it stays visible in both Pie and List views
        toolbar_chunk = nonempty_html.split('<div id="eth-toolbar">', 1)[1].split('<div id="pie-view">', 1)[0]
        self.assertIn('id="btn-export-xlsx"', toolbar_chunk)


class BringupProgressBoardDirectTests(unittest.TestCase):
    """Direct contracts for `.20 BU2` (`#22`) read-only sanitized bringup progress board."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_module("v3121_bu2_direct_page", PAGE_SCRIPT)

    def test_bu2_renders_sanitized_ib_and_ufm_stage_counts_and_run_states(self) -> None:
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base()) as tmp:
            project = Path(tmp) / "proj-bu2"
            project.mkdir(parents=True)
            doc = bringup_state.create_initial_device_state(
                ib_devices=["ib-leaf01", "ib-leaf02", "ib-spine01"],
                ufm_devices=[("ufm01", "primary"), ("ufm02", "secondary")],
                run_id="run-20261201-01",
                config_mode="replace",
                now="2026-12-01T01:00:00Z",
            )
            # ib-leaf01: finish initial_setup & os, in-progress bios
            doc = bringup_state.update_stage_state(doc, "ib-leaf01", "initial_setup", "finished", mode="replace", now="2026-12-01T01:05:00Z")
            doc = bringup_state.update_stage_state(doc, "ib-leaf01", "os", "finished", now="2026-12-01T01:10:00Z")
            doc = bringup_state.update_stage_state(doc, "ib-leaf01", "bios", "in-progress", now="2026-12-01T01:12:00Z")
            # ib-leaf02: manual on initial_setup with sensitive-looking reason + last dict
            doc = bringup_state.update_stage_state(
                doc,
                "ib-leaf02",
                "initial_setup",
                "manual",
                reason="SECRET_CONSOLE_REASON /home/ops/private 192.0.2.250",
                last={"raw_stderr": "SENSITIVE_SSH_BANNER"},
                now="2026-12-01T01:15:00Z",
            )
            # ufm01: finish config, in-progress upgrade; ufm02: finish config
            doc = bringup_state.update_stage_state(doc, "ufm01", "config", "finished", now="2026-12-01T01:06:00Z")
            doc = bringup_state.update_stage_state(doc, "ufm01", "upgrade", "in-progress", now="2026-12-01T01:16:00Z")
            doc = bringup_state.update_stage_state(doc, "ufm02", "config", "finished", now="2026-12-01T01:07:00Z")
            state_file = bringup_state.write_device_state(project, doc)
            before_bytes = state_file.read_bytes()

            # 1) While .bringup.lock is held -> running == True
            with bringup_state.acquire_bringup_lock(project):
                prog_running = self.page.load_sanitized_bringup_progress(project, scope="all")
            self.assertIsNotNone(prog_running)
            self.assertTrue(prog_running["running"])
            self.assertEqual("running", prog_running["run_state"])

            # 2) Unlocked -> running == False, run_state == "manual_required"
            prog_stopped = self.page.load_sanitized_bringup_progress(project, scope="all")
            self.assertFalse(prog_stopped["running"])
            self.assertEqual("manual_required", prog_stopped["run_state"])
            self.assertEqual("replace", prog_stopped["config_mode"])
            self.assertEqual("ha", prog_stopped["ufm_cluster_mode"])

            ib_stages = prog_stopped["families"]["ib"]["stages"]
            self.assertEqual((1, 0, 1), (ib_stages["initial_setup"]["finished"], ib_stages["initial_setup"]["in_progress"], ib_stages["initial_setup"]["manual"]))
            self.assertEqual((1, 0, 0), (ib_stages["os"]["finished"], ib_stages["os"]["in_progress"], ib_stages["os"]["manual"]))
            self.assertEqual((0, 1, 0), (ib_stages["bios"]["finished"], ib_stages["bios"]["in_progress"], ib_stages["bios"]["manual"]))
            self.assertEqual((0, 0, 0), (ib_stages["cpld"]["finished"], ib_stages["cpld"]["in_progress"], ib_stages["cpld"]["manual"]))
            self.assertEqual((0, 0, 0), (ib_stages["collect"]["finished"], ib_stages["collect"]["in_progress"], ib_stages["collect"]["manual"]))

            ufm_stages = prog_stopped["families"]["ufm"]["stages"]
            self.assertEqual((2, 0, 0), (ufm_stages["config"]["finished"], ufm_stages["config"]["in_progress"], ufm_stages["config"]["manual"]))
            self.assertEqual((0, 1, 0), (ufm_stages["upgrade"]["finished"], ufm_stages["upgrade"]["in_progress"], ufm_stages["upgrade"]["manual"]))
            self.assertEqual((0, 0, 0), (ufm_stages["ha"]["finished"], ufm_stages["ha"]["in_progress"], ufm_stages["ha"]["manual"]))
            self.assertEqual((0, 0, 0), (ufm_stages["collect"]["finished"], ufm_stages["collect"]["in_progress"], ufm_stages["collect"]["manual"]))

            stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
            rendered = self.page.build_html(
                {}, "", 0, "", "", 0, {}, [],
                "", "", stats, None, 0,
                "", "", stats, None, 0,
                "", "", 0, [],
                "", "", stats, None, 0,
                {}, {}, {}, {},
                {"available": False, "counts": {}, "environment_updates": {}, "devices": []},
                bringup_progress=prog_stopped,
            )
            self.assertIn('id="bringup-progress-board"', rendered)
            for forbidden in (
                "SECRET_CONSOLE_REASON",
                "SENSITIVE_SSH_BANNER",
                "/home/ops/private",
                "192.0.2.250",
                "bringup-control",
                str(project),
                "ufm01",
                "ib-leaf02",
            ):
                self.assertNotIn(forbidden, rendered)

            # Zero mutation of device-state.json
            self.assertEqual(before_bytes, state_file.read_bytes())

            # --air scope never exposes Production IB/UFM bringup progress
            self.assertIsNone(self.page.load_sanitized_bringup_progress(project, scope="air"))


class MonitorEndToEndWorkflowTests(unittest.TestCase):
    """Multi-script workflow: `switch-status.py` + `bringup_state.py` -> `generate-monitor-html.py` -> `.xlsx`."""

    def test_three_round_status_history_bringup_links_and_xlsx_end_to_end_workflow(self) -> None:
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base()) as tmp:
            base = Path(tmp).resolve()
            project = base / "demo-proj"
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
                out / "infiniband/ufm-info",
                out / "infiniband/ufm-status",
                out / "nvlink/nvsw-info",
                out / "nvlink/nvsw-status",
                out / "nvlink/nvsw-link",
                project / "99-output-p2p",
                project / "ztp-status",
            ):
                sub.mkdir(parents=True, exist_ok=True)

            (project / "01-global.yaml").write_text(
                "common:\n  mgmt:\n    timezone: UTC\n", encoding="utf-8"
            )
            csv_round1 = (
                "hostname,type,template,eth0_ip,eth0_mac\n"
                "tan-leaf01,eth_spx,tan-leaf,192.0.2.11,02:00:00:00:01:01\n"
                "ib-spine01,ib,NA,192.0.2.21,02:00:00:00:02:01\n"
                "ib-leaf01,ib,NA,192.0.2.22,02:00:00:00:02:02\n"
                "ib-leaf02,ib,NA,192.0.2.23,02:00:00:00:02:03\n"
                "ufm01,server_ufm,NA,192.0.2.31,02:00:00:00:03:01\n"
                "pod1-nvsw01,nvl,NA,192.0.2.41,02:00:00:00:04:01\n"
            )
            (project / "02-devices_config.csv").write_text(csv_round1, encoding="utf-8")

            # Link monitor workspace links inside project/monitor/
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

            def sw_info(kind: str, sn: str, model: str, mac: str, collect_ts: str) -> str:
                return (
                    f"Switch Type: {kind} ({model})\nCollect Time: {collect_ts}\n"
                    + _cmd_section("nv show platform", f"serial-number  {sn}\nsystem-type  {model}\nmgmt-mac  {mac}")
                    + _cmd_section("nv show system version", "product-release  25.03.1014")
                    + _cmd_section("nv show system health", "status  OK")
                )

            ufm_info_text = (
                "Device: ufm01\nServer Type: UFM\nCollect Time: 2026-12-01 01:00:00\n"
                + _cmd_section("dmidecode -s system-serial-number", "UFM-SN-01")
                + _cmd_section("dmidecode -s system-product-name", "UFM-Appliance")
                + _cmd_section("cat /etc/ufm-release", 'UFM_APPLIANCE="2.6.1-5"')
                + _cmd_section("systemctl is-active ufm-enterprise", "active")
            )

            # ── Round 1 (01:00 UTC): collect eth, ib (spine01 + leaf01; leaf02 missing), ufm, nvl
            eth_r1 = out / "ethernet/eth-info/20261201-0100-prod.tar.gz"
            ib_r1 = out / "infiniband/ib-info/20261201-0100.tar.gz"
            ufm_r1 = out / "infiniband/ufm-info/20261201-0100.tar.gz"
            nvl_r1 = out / "nvlink/nvsw-info/20261201-0100.tar.gz"
            _write_tar_gz(eth_r1, "20261201-0100-prod", {"tan-leaf01.info": sw_info("ETH", "000111", "=ETH+MODEL", "02:00:00:00:01:01", "2026-12-01 01:00:00")})
            _write_tar_gz(
                ib_r1,
                "20261201-0100",
                {
                    "ib-spine01.info": sw_info("IB", "SN-IBS1", "QM9700", "02:00:00:00:02:01", "2026-12-01 01:00:00"),
                    "ib-leaf01.info": sw_info("IB", "SN-IBL1", "QM9700", "02:00:00:00:02:02", "2026-12-01 01:00:00"),
                },
            )
            _write_tar_gz(ufm_r1, "20261201-0100", {"ufm01.info": ufm_info_text})
            _write_tar_gz(nvl_r1, "20261201-0100", {"pod1-nvsw01.info": sw_info("NVLINK", "000987", "@NVL-MODEL", "02:00:00:00:04:01", "2026-12-01 01:00:00")})

            env = {**os.environ, "MONITOR_TIMEZONE": "UTC"}
            r1_proc = subprocess.run(
                [sys.executable, "-B", str(SWITCH_STATUS_SCRIPT), "--project-dir", str(project)],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, r1_proc.returncode, r1_proc.stdout + r1_proc.stderr)

            # ── Round 2 (03:00 UTC): partial IB `--planned` only selects ib-spine01 (which FAILS -> Offline!),
            #    leaving ib-leaf01 unplanned (carried Online!) and ib-leaf02 unplanned (no history -> MISSING!).
            planned_ib = base / "planned-ib-r2.txt"
            planned_ib.write_text("ib-spine01\n", encoding="utf-8")
            r2_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SWITCH_STATUS_SCRIPT),
                    "--project-dir",
                    str(project),
                    "--type",
                    "ib",
                    "--no-archive",
                    "--planned",
                    str(planned_ib),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, r2_proc.returncode, r2_proc.stdout + r2_proc.stderr)

            # Delete ALL raw .tar.gz archives to prove generate-monitor-html.py consumes `*-status/` directly!
            for archive in (eth_r1, ib_r1, ufm_r1, nvl_r1):
                archive.unlink()

            # Add Link CSVs & active Bringup state
            (out / "ethernet/eth_spx-link/20261201-0100.csv").write_text(
                "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,PFC-Send,Oper-Status,Peer,Peer-Interface\n"
                "tan-leaf01,swp1,1E-254,0,2,2026-12-01,01:00:00,0,0,0,up,peer,swp1\n",
                encoding="utf-8",
            )
            (out / "ethernet/eth_spx-link/20261201-0300.csv").write_text(
                "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,PFC-Send,Oper-Status,Peer,Peer-Interface\n"
                "tan-leaf01,swp1,1E-254,0,8,2026-12-01,03:00:00,0,0,0,up,peer,swp1\n"
                "tan-leaf01,swp2,2E-12,3,1,2026-12-01,03:00:00,0,0,0,polling,peer,swp2\n",
                encoding="utf-8",
            )

            bu_doc = bringup_state.create_initial_device_state(
                ib_devices=["ib-spine01", "ib-leaf01", "ib-leaf02"],
                ufm_devices=["ufm01"],
                run_id="wf-run-01",
                now="2026-12-01T02:30:00Z",
            )
            bu_doc = bringup_state.update_stage_state(bu_doc, "ib-leaf01", "initial_setup", "finished", now="2026-12-01T02:40:00Z")
            bringup_state.write_device_state(project, bu_doc)

            page_proc = subprocess.run(
                [sys.executable, "-B", str(mon / "generate-monitor-html.py"), "--type", "all", "--no-p2p-convert"],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(0, page_proc.returncode, page_proc.stdout + page_proc.stderr)
            html_r2 = (mon / "monitor.html").read_text(encoding="utf-8")

            # Verify E4 5-state + E2 XLSX parity in Round 2 (with zero raw .tar.gz files on disk!)
            xlsx_mod = _load_module("v3121_wf_xlsx_mod", XLSX_MODULE_PATH)
            xlsx_payload = _extract_js_json_const(html_r2, "SWITCH_XLSX_PAYLOAD")
            self.assertEqual(6, len(xlsx_payload["rows"]))
            xlsx_bytes = xlsx_mod.build_switch_xlsx_bytes(xlsx_payload["rows"], headers=xlsx_payload["headers"])
            wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes), data_only=False)
            ws = wb["Switch Status"]
            self.assertEqual(7, ws.max_row)
            self.assertEqual(22, ws.max_column)
            by_host_r2 = {
                ws.cell(r, 2).value: [ws.cell(r, c).value for c in range(1, 23)]
                for r in range(2, ws.max_row + 1)
            }
            self.assertEqual("OK", by_host_r2["tan-leaf01"][19])
            self.assertEqual("000111", by_host_r2["tan-leaf01"][2])
            self.assertEqual("=ETH+MODEL", by_host_r2["tan-leaf01"][3])
            self.assertEqual("Offline", by_host_r2["ib-spine01"][19])      # Row 4: Offline in Spine!
            self.assertIn("2026-12-01 01:00:00", by_host_r2["ib-spine01"][21])
            self.assertEqual("OK", by_host_r2["ib-leaf01"][19])            # Row 1: Unplanned + history -> preserved Online!
            self.assertIn("MISSING", by_host_r2["ib-leaf02"][21])          # Row 2: Unplanned + no history -> MISSING!
            self.assertEqual("OK", by_host_r2["ufm01"][19])
            self.assertEqual("000987", by_host_r2["pod1-nvsw01"][2])

            # Verify E1 Link NEW & Flapping + embedded MDB1 bundles in Round 2
            link_meta = _extract_js_json_const(html_r2, "MONITOR_LINK_META")
            self.assertEqual({"down": 1, "ber": 1, "signal": 0, "flap": 1, "temp": 0}, link_meta["spx"]["problem_counts"])
            self.assertIn('class="r-new"', html_r2)  # swp2 is NEW relative to 01:00
            r2_bundles = _decode_embedded_mdb1_bundles(html_r2, ("spx", "ibl", "nvl"))
            self.assertEqual(50, len(r2_bundles["spx"]["headers"]["export_headers"]))
            self.assertNotIn("Peer", r2_bundles["spx"]["headers"]["export_headers"])
            self.assertNotIn("Peer-Interface", r2_bundles["spx"]["headers"]["export_headers"])
            self.assertEqual([0, 1], r2_bundles["spx"]["ports"]["is_new"])

            # Verify BU2 read-only board in Round 2
            bu_meta = _extract_js_json_const(html_r2, "BRINGUP_PROGRESS")
            self.assertEqual(1, bu_meta["families"]["ib"]["stages"]["initial_setup"]["finished"])
            self.assertIn('id="bringup-progress-board"', html_r2)

            # JS XLSX parity check via Node (never requires headless browser, R21-4)
            node_bin = _find_node_bin()
            if node_bin:
                js_fn_match = re.search(
                    r"// -- Switch Status XLSX Export --.*?// -- END Switch Status XLSX Export --",
                    html_r2,
                    flags=re.DOTALL,
                )
                self.assertIsNotNone(js_fn_match)
                driver = (
                    f"const payload = {json.dumps(xlsx_payload)};\n"
                    + js_fn_match.group(0)
                    + "\nconst bytes = buildSwitchXlsxBytes(payload);\n"
                    + "process.stdout.write(Buffer.from(bytes).toString('base64'));\n"
                )
                node_proc = subprocess.run([node_bin, "-e", driver], capture_output=True, text=True, timeout=20, check=True)
                js_xlsx_bytes = base64.b64decode(node_proc.stdout)
                wb_js = openpyxl.load_workbook(io.BytesIO(js_xlsx_bytes), data_only=False)
                ws_js = wb_js["Switch Status"]
                self.assertEqual(7, ws_js.max_row)
                self.assertEqual("A2", ws_js.freeze_panes)
                for row_cells in ws_js.iter_rows(min_row=1, max_row=7, min_col=1, max_col=22):
                    for cell in row_cells:
                        self.assertEqual("s", cell.data_type)
                        self.assertEqual("@", cell.number_format)

            # ── Round 3 (04:00 UTC): RMA replace pod1-nvsw01 MAC in CSV + fail collection -> resets to MISSING (Q-089)!
            csv_round3 = csv_round1.replace("02:00:00:00:04:01", "02:00:00:00:04:99")
            (project / "02-devices_config.csv").write_text(csv_round3, encoding="utf-8")
            planned_nvl = base / "planned-nvl-r3.txt"
            planned_nvl.write_text("pod1-nvsw01\n", encoding="utf-8")
            r3_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SWITCH_STATUS_SCRIPT),
                    "--project-dir",
                    str(project),
                    "--type",
                    "nvl",
                    "--no-archive",
                    "--planned",
                    str(planned_nvl),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, r3_proc.returncode, r3_proc.stdout + r3_proc.stderr)
            page_proc3 = subprocess.run(
                [sys.executable, "-B", str(mon / "generate-monitor-html.py"), "--type", "all", "--no-p2p-convert"],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(0, page_proc3.returncode, page_proc3.stdout + page_proc3.stderr)
            html_r3 = (mon / "monitor.html").read_text(encoding="utf-8")
            xlsx_r3 = _extract_js_json_const(html_r3, "SWITCH_XLSX_PAYLOAD")
            nvl_row_r3 = next(r for r in xlsx_r3["rows"] if r[1] == "pod1-nvsw01")
            self.assertNotEqual("Offline", nvl_row_r3[19], "RMA replacement must not inherit prior Offline state")
            self.assertIn("MISSING", nvl_row_r3[21])


if __name__ == "__main__":
    unittest.main()
