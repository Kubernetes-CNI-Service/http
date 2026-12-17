"""Direct and contract tests for MK-2 (`ztp/tools/p2p_standardize.py`: v3.1.11 §5 LOCATION + §7 PARSER + v3.1.13 F01).

Covers:
- Pure library governance (no `argparse`, no `__main__` entrypoint, mode 0644, PEP 420 namespace
  preservation) and R-039 unidirectional import boundary (never imports `monitor.*`);
- All frozen `.11 §5.1` constants, dataclasses (`RawEndpoint`, `StandardizedEndpoint`,
  `StandardizedLinkRow`, `SheetParseSummary`, `LocationRecord`, `P2PStandardizedModel`), and
  functions (`validate_xlsx_archive`, `normalize_su_pod`, `natural_location_sort_key`,
  `extract_basicdata_locations`, `write_location_json`, `read_location_json`,
  `standardize_p2p_workbook`, `write_all_links_report_csv`) under Python 3.9 runtime `get_type_hints`;
- Safe ZIP/XLSX pre-validation against corrupt archives, entry-count bombs, central-directory and
  spoofed-stream zip bombs, duplicate entries, ZipSlip/symlink entries, and XML DTD entity bombs;
- `.13 F01` auxiliary sheet skip (`tan fabric`, `oob fabric`, `oob plan` skipped ONLY when header
  detection fails; parsed normally when valid link headers exist) plus metadata sheet skipping;
- `R-021 LOCATION` (`BasicData` stacked sub-tables with swapped columns, `SU`/`POD` leading-zero
  stripping, conflict -> `Core` + diagnostic, formula/float/bool rejection, alias/FQDN resolution,
  deterministic `location.json` atomic write & SHA-bound `read_location_json` round-trip);
- Unified multi-sheet ETH + IB + NVL link parsing, intentional empty (`-`, `NA`, `N/A`, `none`,
  `null`, `empty`) vs blank/`#N/A`/Excel formula error (`#REF!`, `#VALUE!`, `#NAME?`) distinction,
  partial endpoint handling, `exact -> alias -> location_prefix -> raw_unmatched` matching,
  splitter inference + `03-splitter.log` + CVT `Server Profile`, and deduplicated `unchecked_link_count`.
"""
from __future__ import annotations

import ast
from contextlib import redirect_stderr
import csv
from dataclasses import FrozenInstanceError
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from typing import get_type_hints
import unittest
import zipfile

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import device_identity as DI  # noqa: E402
from ztp.tools import p2p_standardize as P2P_STD  # noqa: E402


MODULE_PATH = ROOT / "ztp/tools/p2p_standardize.py"
DOMAIN = "lab01.example.invalid"


def _save_workbook(path: Path, sheets: list[tuple[str, list[list[object]]]]) -> str:
    wb = openpyxl.Workbook()
    try:
        wb.remove(wb.active)
        for title, rows in sheets:
            ws = wb.create_sheet(title=title)
            for row in rows:
                ws.append(list(row))
        wb.save(path)
    finally:
        wb.close()
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_cvt_template(path: Path, profile_rows: list[list[str]]) -> None:
    sheets: list[tuple[str, list[list[object]]]] = [
        (
            "Nodes",
            [[
                "FabricId", "Rack", "Unit", "TrayIndex", "NodeName", "NodeType",
                "NodeOs", "NodeModel", "ServerProfile", "Managed", "CredentialProfile", "IP",
            ]],
        ),
        (
            "DC Floor Layout",
            [["FabricId", "DataHall", "ScalableUnit", "Rack", "RackType", "RackGroup"]],
        ),
        (
            "Links",
            [[
                "Protocol", "A-Node", "A-Port", "A-Module-PN", "A-Connector",
                "A-MPO-Connector", "Z-Node", "Z-Port", "Z-MPO-Connector", "Source-Ref",
            ]],
        ),
        (
            "Server Profile",
            [["ServerProfile", "PhysicalPort", "RDMAName", "CustomNICName", "NICOSName", "PCIAddress"]]
            + profile_rows,
        ),
    ]
    _save_workbook(path, sheets)


class GovernanceAndBoundaryContractTests(unittest.TestCase):
    def test_pure_library_governance_and_r039_import_boundary(self) -> None:
        self.assertTrue(MODULE_PATH.is_file())
        self.assertFalse(MODULE_PATH.is_symlink())
        self.assertEqual(0o644, stat.S_IMODE(MODULE_PATH.stat().st_mode))
        self.assertFalse((ROOT / "ztp/tools/__init__.py").exists())

        source = MODULE_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(MODULE_PATH))

        imported_modules: set[str] = set()
        has_main_guard = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_modules.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_modules.add(node.module)
            elif isinstance(node, ast.If):
                segment = ast.unparse(node.test) if hasattr(ast, "unparse") else ""
                if "__main__" in segment:
                    has_main_guard = True

        self.assertFalse(has_main_guard, "library module must not define a CLI main guard")
        self.assertNotIn("argparse", {m.split(".", 1)[0] for m in imported_modules})
        self.assertFalse(
            any(m == "monitor" or m.startswith("monitor.") for m in imported_modules),
            f"R-039 violation: ztp/tools/p2p_standardize.py imported monitor.*: {imported_modules}",
        )

    def test_frozen_constants_dataclasses_and_python39_type_hints(self) -> None:
        self.assertEqual(
            frozenset({"tan fabric", "oob fabric", "oob plan"}),
            P2P_STD.AUXILIARY_SHEET_NAMES,
        )
        self.assertEqual(
            frozenset({"-", "na", "n/a", "none", "null", "empty"}),
            P2P_STD.INTENTIONAL_EMPTY_TOKENS,
        )
        self.assertEqual(
            frozenset({"", "#n/a"}),
            P2P_STD.BLANK_OR_ERROR_TOKENS,
        )
        self.assertIs(P2P_STD.DeviceLocationEntry, P2P_STD.LocationRecord)
        self.assertIs(P2P_STD.StandardizedWorkbook, P2P_STD.P2PStandardizedModel)
        self.assertTrue(issubclass(P2P_STD.ConversionError, ValueError))
        self.assertTrue(issubclass(P2P_STD.ConversionError, RuntimeError))

        for symbol in (
            P2P_STD.RawEndpoint,
            P2P_STD.StandardizedEndpoint,
            P2P_STD.StandardizedLinkRow,
            P2P_STD.SheetParseSummary,
            P2P_STD.LocationRecord,
            P2P_STD.P2PStandardizedModel,
            P2P_STD.validate_xlsx_archive,
            P2P_STD.normalize_su_pod,
            P2P_STD.natural_location_sort_key,
            P2P_STD.extract_basicdata_locations,
            P2P_STD.write_location_json,
            P2P_STD.read_location_json,
            P2P_STD.standardize_p2p_workbook,
            P2P_STD.write_all_links_report_csv,
        ):
            with self.subTest(symbol=getattr(symbol, "__name__", repr(symbol))):
                hints = get_type_hints(symbol)
                self.assertTrue(hints)

        raw_ep = P2P_STD.RawEndpoint(raw_device="leaf01", raw_port="swp1", state="real")
        with self.assertRaises(FrozenInstanceError):
            raw_ep.raw_device = "leaf02"  # type: ignore[misc]


class ArchiveSafetyValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mk2-archive-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_corrupt_non_zip_and_missing_ooxml_rejected(self) -> None:
        bad = self.tmp / "corrupt.xlsx"
        bad.write_bytes(b"not-a-zip-payload-at-all")
        with self.assertRaises(P2P_STD.ConversionError):
            P2P_STD.validate_xlsx_archive(bad)
        with self.assertRaises(P2P_STD.ConversionError):
            P2P_STD.standardize_p2p_workbook(bad)

        non_ooxml = self.tmp / "plain_zip.xlsx"
        with zipfile.ZipFile(non_ooxml, "w") as zf:
            zf.writestr("hello.txt", "plain zip, not xlsx")
        with self.assertRaises(P2P_STD.ConversionError):
            P2P_STD.validate_xlsx_archive(non_ooxml)

    def test_zip_entry_count_size_caps_path_safety_and_dtd_rejected(self) -> None:
        valid = self.tmp / "base.xlsx"
        _save_workbook(valid, [("TAN-Links", [["Name", "Port", "Name", "Port"], ["sw01", "1", "sw02", "1"]])])
        base_bytes = valid.read_bytes()

        # 1) Path traversal member (`..`)
        traversal = self.tmp / "traversal.xlsx"
        traversal.write_bytes(base_bytes)
        with zipfile.ZipFile(traversal, "a") as zf:
            zf.writestr("xl/worksheets/../../evil.xml", "<x/>")
        with self.assertRaisesRegex(P2P_STD.ConversionError, r"(?i)unsafe"):
            P2P_STD.validate_xlsx_archive(traversal)

        # 2) Duplicate member names
        dup_path = self.tmp / "duplicate.xlsx"
        with zipfile.ZipFile(valid, "r") as src_zf, zipfile.ZipFile(dup_path, "w") as dst_zf:
            for item in src_zf.infolist():
                dst_zf.writestr(item, src_zf.read(item.filename))
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                dst_zf.writestr("xl/workbook.xml", src_zf.read("xl/workbook.xml"))
        with self.assertRaisesRegex(P2P_STD.ConversionError, r"(?i)duplicate"):
            P2P_STD.validate_xlsx_archive(dup_path)

        # 3) Symlink entry inside ZIP
        symlink_zip = self.tmp / "symlink.xlsx"
        with zipfile.ZipFile(valid, "r") as src_zf, zipfile.ZipFile(symlink_zip, "w") as dst_zf:
            for item in src_zf.infolist():
                dst_zf.writestr(item, src_zf.read(item.filename))
            info = zipfile.ZipInfo("xl/link.xml")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            dst_zf.writestr(info, "/etc/passwd")
        with self.assertRaisesRegex(P2P_STD.ConversionError, r"(?i)symlink|unsafe"):
            P2P_STD.validate_xlsx_archive(symlink_zip)

        # 4) XML DTD / entity expansion bomb
        dtd_zip = self.tmp / "dtd_bomb.xlsx"
        with zipfile.ZipFile(valid, "r") as src_zf, zipfile.ZipFile(dtd_zip, "w") as dst_zf:
            for item in src_zf.infolist():
                data = src_zf.read(item.filename)
                if item.filename == "xl/workbook.xml":
                    data = b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><workbook/>'
                dst_zf.writestr(item, data)
        with self.assertRaisesRegex(P2P_STD.ConversionError, r"(?i)doctype|entity|xml"):
            P2P_STD.validate_xlsx_archive(dtd_zip)

        # 5) High-ratio / oversize uncompressed stream bomb (with lowered cap via monkeypatch)
        bomb = self.tmp / "bomb.xlsx"
        with zipfile.ZipFile(valid, "r") as src_zf, zipfile.ZipFile(
            bomb, "w", compression=zipfile.ZIP_DEFLATED
        ) as dst_zf:
            for item in src_zf.infolist():
                dst_zf.writestr(item, src_zf.read(item.filename))
            dst_zf.writestr("xl/media/huge.bin", b"\x00" * (2 * 1024 * 1024))
        orig_cap = P2P_STD.MAX_XLSX_UNCOMPRESSED_BYTES
        try:
            P2P_STD.MAX_XLSX_UNCOMPRESSED_BYTES = 512 * 1024
            with self.assertRaisesRegex(P2P_STD.ConversionError, r"(?i)uncompressed|exceeds"):
                P2P_STD.validate_xlsx_archive(bomb)
            with self.assertRaisesRegex(P2P_STD.ConversionError, r"(?i)uncompressed|exceeds"):
                P2P_STD.standardize_p2p_workbook(bomb)
        finally:
            P2P_STD.MAX_XLSX_UNCOMPRESSED_BYTES = orig_cap

        # 6) Entry count cap
        orig_entries = P2P_STD.MAX_XLSX_ENTRIES
        try:
            P2P_STD.MAX_XLSX_ENTRIES = 3
            with self.assertRaisesRegex(P2P_STD.ConversionError, r"(?i)too many"):
                P2P_STD.validate_xlsx_archive(valid)
        finally:
            P2P_STD.MAX_XLSX_ENTRIES = orig_entries


class BasicDataLocationAndJsonTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mk2-location-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_normalize_su_pod_and_natural_sort_order(self) -> None:
        self.assertEqual(("SU2", None), P2P_STD.normalize_su_pod("SU02", "SU/POD"))
        self.assertEqual(("SU1", None), P2P_STD.normalize_su_pod(" su 01 ", "SU/POD"))
        self.assertEqual(("POD3", None), P2P_STD.normalize_su_pod("pod03", "SU"))
        self.assertEqual(("SU10", None), P2P_STD.normalize_su_pod("010", "SU"))
        self.assertEqual(("SU10", None), P2P_STD.normalize_su_pod(10, "SU / POD"))
        self.assertEqual(("POD2", None), P2P_STD.normalize_su_pod("02", "POD"))
        self.assertEqual(("POD5", None), P2P_STD.normalize_su_pod(5.0, "POD / SU"))
        self.assertEqual(("Core", None), P2P_STD.normalize_su_pod("Core", "SU/POD"))
        self.assertEqual(("Core", None), P2P_STD.normalize_su_pod(" core ", "POD"))

        for bad_val in (True, False, 1.5, "2.5", -1, "=A1+1", "#N/A", "#REF!", "", None, "TBD", "Spine-Rack"):
            with self.subTest(bad_val=bad_val):
                loc, reason = P2P_STD.normalize_su_pod(bad_val, "SU/POD")
                self.assertEqual("Core", loc)
                self.assertIsInstance(reason, str)
                self.assertTrue(reason)

        items = [
            ("Core", False),
            ("POD10", False),
            ("SU10", False),
            ("POD2", False),
            ("SU2", False),
            ("Core", True),
            ("SU10", True),
            ("SU2", True),
        ]
        ordered = sorted(items, key=lambda pair: P2P_STD.natural_location_sort_key(pair[0], is_air=pair[1]))
        self.assertEqual(
            [
                ("SU2", True),
                ("SU10", True),
                ("Core", True),
                ("SU2", False),
                ("SU10", False),
                ("POD2", False),
                ("POD10", False),
                ("Core", False),
            ],
            ordered,
        )

    def test_extract_basicdata_stacked_subtables_conflicts_aliases_and_json_roundtrip(self) -> None:
        # Missing BasicData sheet -> status='missing_sheet'
        no_bd = self.tmp / "no_basicdata.xlsx"
        no_bd_sha = _save_workbook(no_bd, [("TAN-Links", [["Name", "Port", "Name", "Port"]])])
        missing_payload = P2P_STD.extract_basicdata_locations(no_bd, expected_sha256=no_bd_sha)
        self.assertEqual("missing_sheet", missing_payload["status"])
        self.assertIsNone(missing_payload["sheet_name"])
        self.assertEqual({}, missing_payload["locations"])

        # >1 BasicData sheets (case/space variations) -> ConversionError
        dup_bd = self.tmp / "dup_basicdata.xlsx"
        _save_workbook(dup_bd, [("BasicData", []), (" basicdata ", [])])
        with self.assertRaises(P2P_STD.ConversionError):
            P2P_STD.extract_basicdata_locations(dup_bd)

        # Stacked BasicData with 3 sub-tables using completely different column positions + formulas + conflicts
        devices_csv = self.tmp / "02-devices_config.csv"
        devices_csv.write_text(
            "hostname,type,eth0_ip,eth0_mac\n"
            f"tan-leaf01.{DOMAIN},eth,192.0.2.11,02:00:00:00:00:11\n"
            f"tan-leaf02.{DOMAIN},eth,192.0.2.12,02:00:00:00:00:12\n"
            f"ib-leaf01.{DOMAIN},ib,192.0.2.21,02:00:00:00:00:21\n"
            f"ib-leaf02.{DOMAIN},ib,192.0.2.22,02:00:00:00:00:22\n"
            f"nvl-sw01.{DOMAIN},nvl,192.0.2.31,02:00:00:00:00:31\n"
            f"oob-core01.{DOMAIN},eth,192.0.2.41,02:00:00:00:00:41\n",
            encoding="utf-8",
        )
        aliases_csv = self.tmp / "04-device-aliases.csv"
        aliases_csv.write_text(
            "P2P Device Name,Alias\n"
            "ib-leaf01,P2P-IBL-01\n",
            encoding="utf-8",
        )
        alias_snap = DI.read_device_aliases(aliases_csv)

        stacked_xlsx = self.tmp / "stacked.xlsx"
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = " BasicData "
        ws.append(["Project Layout Preamble", "Ignored Before First Header"])
        ws.append([])
        # Sub-table 1: SU/POD at col 0, Name at col 1
        ws.append(["SU/POD", "Name", "Notes"])
        ws.append(["SU02", f"TAN-LEAF01.{DOMAIN}.", "leading zero"])
        ws.append(["SU2", "tan-leaf01", "duplicate same location -> no conflict"])
        ws.append(["SU10", "tan-leaf02", "two digits"])
        ws.append(["=1+1", "oob-core01", "formula must become Core"])
        ws.append([])
        # Sub-table 2: swapped columns! Hostname at col 1, POD/SU at col 3
        ws.append(["Floor", "Hostname", "Model", "POD / SU"])
        ws.append(["2F", "P2P-IBL-01", "QM9700", "02"])  # resolves via alias -> ib-leaf01 -> POD2
        ws.append(["2F", "ib-leaf02", "QM9700", "01"])
        ws.append(["2F", "ib-leaf02", "QM9700", "03"])  # conflict POD1 vs POD3 -> Core + diagnostic!
        # Sub-table 3: Device at col 2, SU at col 0
        ws.append(["SU", "Rack", "Device"])
        ws.append([1, "R09", "nvl-sw01"])
        ws.append(["Core", "R09", "nvl-sw01"])  # Core + single valid SU1 -> SU1 without conflict!
        wb.save(stacked_xlsx)
        wb.close()

        sha = hashlib.sha256(stacked_xlsx.read_bytes()).hexdigest()
        with self.assertRaises(P2P_STD.ConversionError):
            P2P_STD.extract_basicdata_locations(stacked_xlsx, expected_sha256="0" * 64)

        payload = P2P_STD.extract_basicdata_locations(
            stacked_xlsx,
            expected_sha256=sha,
            devices_csv_path=devices_csv,
            aliases=alias_snap,
        )
        self.assertEqual("p2p-device-locations-v1", payload["schema"])
        self.assertEqual(1, payload["schema_version"])
        self.assertEqual("loaded", payload["status"])
        self.assertEqual(" BasicData ", payload["sheet_name"])
        self.assertEqual(sha, payload["source_p2p"]["sha256"])  # type: ignore[index]

        locs = payload["locations"]
        scoped = payload["scoped_locations"]
        self.assertEqual("SU2", locs["tan-leaf01"])  # type: ignore[index]
        self.assertEqual("SU10", locs["tan-leaf02"])  # type: ignore[index]
        self.assertEqual("Core", locs["oob-core01"])  # type: ignore[index]
        self.assertEqual("POD2", locs["ib-leaf01"])  # type: ignore[index]
        self.assertEqual("Core", locs["ib-leaf02"])  # type: ignore[index]
        self.assertEqual("SU1", locs["nvl-sw01"])  # type: ignore[index]

        self.assertEqual("SU2", scoped["eth:tan-leaf01"])  # type: ignore[index]
        self.assertEqual("POD2", scoped["ib:ib-leaf01"])  # type: ignore[index]
        self.assertEqual("Core", scoped["ib:ib-leaf02"])  # type: ignore[index]
        self.assertEqual("SU1", scoped["nvl:nvl-sw01"])  # type: ignore[index]

        diag_text = "\n".join(payload["diagnostics"])  # type: ignore[arg-type]
        self.assertIn("ib-leaf02", diag_text)
        self.assertIn("oob-core01", diag_text)

        # Atomic JSON write + SHA-bound read round-trip
        loc_json = self.tmp / "99-output-p2p/stacked-location.json"
        P2P_STD.write_location_json(loc_json, payload)
        self.assertEqual(0o644, stat.S_IMODE(loc_json.stat().st_mode))

        loaded = P2P_STD.read_location_json(loc_json, expected_p2p_sha256=sha)
        self.assertEqual(payload["locations"], loaded["locations"])
        self.assertEqual(payload["scoped_locations"], loaded["scoped_locations"])

        # Wrong expected_p2p_sha256 MUST fail closed (never silently downgrade to Core!)
        with self.assertRaises(P2P_STD.ConversionError):
            P2P_STD.read_location_json(loc_json, expected_p2p_sha256="f" * 64)

        # Missing file handling: allow_missing=True vs False
        absent = self.tmp / "99-output-p2p/absent-location.json"
        with self.assertRaises(P2P_STD.ConversionError):
            P2P_STD.read_location_json(absent, allow_missing=False)
        fallback = P2P_STD.read_location_json(absent, allow_missing=True)
        self.assertEqual("missing_file", fallback["status"])
        self.assertEqual({}, fallback["locations"])

        # NaN / Infinity rejected in both write_location_json and read_location_json
        bad_payload = dict(payload, bad_metric=float("nan"))
        with self.assertRaises(ValueError):
            P2P_STD.write_location_json(self.tmp / "nan.json", bad_payload)

        nan_on_disk = self.tmp / "nan_disk.json"
        nan_on_disk.write_text('{"schema": "p2p-device-locations-v1", "schema_version": 1, "x": NaN}\n', encoding="utf-8")
        with self.assertRaises(P2P_STD.ConversionError):
            P2P_STD.read_location_json(nan_on_disk)


class AuxiliarySheetSkipF01Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mk2-f01-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_headerless_auxiliary_sheets_skip_cleanly_while_headered_ones_parse(self) -> None:
        # Workbook 1: headerless Tan Fabric, OOB Fabric, OOB Plan + metadata sheets + one real TAN sheet
        wb1 = self.tmp / "f01_skip.xlsx"
        _save_workbook(
            wb1,
            [
                ("Cover", [["Customer Cover Page"]]),
                ("README", [["Instructions"]]),
                ("Summary", [["Link Summary", 42]]),
                ("OOB Fabric", [[None, "Drawing Box"], ["Rack Diagram", None]]),
                ("OOB Plan", [["", "Core POD"], ["sum", "", "", "HPS(Weka BMC)"]]),
                ("Tan Fabric", [["Architecture Diagram Only"]]),
                ("BasicData", [["Device", "SU"], ["tan-leaf01", "SU1"]]),
                (
                    "TAN-Leaf-Spine",
                    [
                        ["Source", "", "Dest", ""],
                        ["name", "port", "name", "port"],
                        ["tan-leaf01", "1", "tan-spine01", "1"],
                    ],
                ),
            ],
        )
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            model1 = P2P_STD.standardize_p2p_workbook(wb1, sheet_scope="eth")
        stderr_text = stderr_buf.getvalue()
        for aux_name in ("OOB Fabric", "OOB Plan", "Tan Fabric"):
            self.assertIn(f"INFO: 跳过辅助工作表 {aux_name}（无 Source/Dest 链路表头）", stderr_text)

        by_sheet1 = {s.sheet: s for s in model1.sheets}
        self.assertEqual("skipped_auxiliary", by_sheet1["OOB Fabric"].status)
        self.assertEqual("skipped_auxiliary", by_sheet1["OOB Plan"].status)
        self.assertEqual("skipped_auxiliary", by_sheet1["Tan Fabric"].status)
        self.assertEqual("skipped_unmatched", by_sheet1["Cover"].status)
        self.assertEqual("skipped_unmatched", by_sheet1["BasicData"].status)
        self.assertEqual("parsed", by_sheet1["TAN-Leaf-Spine"].status)
        self.assertEqual(1, len(model1.links))

        # Workbook 2: `Tan Fabric` and `OOB Fabric` WITH valid link headers MUST be parsed!
        wb2 = self.tmp / "f01_headered_aux.xlsx"
        _save_workbook(
            wb2,
            [
                (
                    "Tan Fabric",
                    [
                        ["Source", "", "Dest", ""],
                        ["name", "port", "name", "port"],
                        ["tan-leaf01", "1", "tan-spine01", "1"],
                    ],
                ),
                (
                    "OOB Fabric",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["oob-leaf01", "swp1", "oob-spine01", "swp1"],
                    ],
                ),
            ],
        )
        stderr_buf2 = io.StringIO()
        with redirect_stderr(stderr_buf2):
            model2 = P2P_STD.standardize_p2p_workbook(wb2, sheet_scope="eth")
        self.assertEqual("", stderr_buf2.getvalue())
        by_sheet2 = {s.sheet: s for s in model2.sheets}
        self.assertEqual("parsed", by_sheet2["Tan Fabric"].status)
        self.assertEqual("parsed", by_sheet2["OOB Fabric"].status)
        self.assertEqual(2, len(model2.links))

        # Workbook 3: non-auxiliary TAN sheet without headers MUST fail closed on eth unless legacy_columns=True
        wb3 = self.tmp / "non_aux_bad_header.xlsx"
        legacy_row = [None] * 14
        legacy_row[6], legacy_row[7] = "tan-leaf01", "swp1"
        legacy_row[12], legacy_row[13] = "tan-leaf02", "swp1"
        _save_workbook(
            wb3,
            [("TAN-Legacy", [["unrecognised section"], ["unrecognised cols"], legacy_row])],
        )
        with self.assertRaisesRegex(P2P_STD.ConversionError, r"TAN-Legacy.*表头"):
            P2P_STD.standardize_p2p_workbook(wb3, sheet_scope="eth", legacy_columns=False)

        stderr_buf3 = io.StringIO()
        with redirect_stderr(stderr_buf3):
            model3 = P2P_STD.standardize_p2p_workbook(wb3, sheet_scope="eth", legacy_columns=True)
        self.assertEqual(1, len(model3.links))
        self.assertEqual(("tan-leaf01", "swp1", "tan-leaf02", "swp1"), (
            model3.links[0].src.raw_device,
            model3.links[0].src.raw_port,
            model3.links[0].dst.raw_device,
            model3.links[0].dst.raw_port,
        ))


class MultiSheetStandardizationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mk2-std-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_multisheet_eth_ib_nvl_matching_ports_tokens_and_unchecked_denominator(self) -> None:
        inv_path = self.tmp / "01-inventory.log"
        inv_path.write_text(
            "[FW]\n*fw*\n\n"
            "[Eth-SW]\n*tan-leaf*\n*tan-spine*\n*oob-leaf*\n\n"
            "[IB-SW]\n*ib-leaf*\n*ib-spine*\n\n"
            "[NVL-SW]\n*nvl-sw*\n\n"
            "[SMC-B300]\n*hgx*\n\n"
            "[weka]\n*weka*\n",
            encoding="utf-8",
        )
        port_map_path = self.tmp / "02-port-mapping.log"
        port_map_path.write_text(
            "[Eth-SW]\n"
            "mgmt,eth0\n"
            "1to1#,swp#\n"
            "1to2#/1,swp#s0\n"
            "1to2#/2,swp#s1\n\n"
            "[IB-SW]\n"
            "1to2#/1,sw#p1\n"
            "1to2#/2,sw#p2\n\n"
            "[NVL-SW]\n"
            "1to2#/1,sw#p1\n"
            "1to2#/2,sw#p2\n\n"
            "[weka]\n"
            "P1,enp97s0np0\n",
            encoding="utf-8",
        )
        splitter_path = self.tmp / "03-splitter.log"
        splitter_path.write_text(
            "ib-leaf01,*,1to2\n"
            "nvl-sw01,*,1to2\n",
            encoding="utf-8",
        )
        cvt_template = self.tmp / "cvt-template.xlsx"
        _write_cvt_template(
            cvt_template,
            [
                ["SMC_B300_CX8", "IB1", "mlx5_0", "net0", "ibp0", "0000:01:00.0"],
                ["SMC_B300_CX8", "IB2", "mlx5_1", "net1", "ibp1", "10000:02:00.0"],
            ],
        )
        devices_csv = self.tmp / "02-devices_config.csv"
        devices_csv.write_text(
            "hostname,type,eth0_ip,eth0_mac\n"
            f"tan-leaf01.{DOMAIN},eth,192.0.2.11,02:00:00:00:00:11\n"
            f"tan-spine01.{DOMAIN},eth,192.0.2.12,02:00:00:00:00:12\n"
            f"oob-leaf01.{DOMAIN},eth,192.0.2.13,02:00:00:00:00:13\n"
            f"ib-leaf01.{DOMAIN},ib,192.0.2.21,02:00:00:00:00:21\n"
            f"ib-spine01.{DOMAIN},ib,192.0.2.22,02:00:00:00:00:22\n"
            f"nvl-sw01.{DOMAIN},nvl,192.0.2.31,02:00:00:00:00:31\n"
            f"nvl-sw02.{DOMAIN},nvl,192.0.2.32,02:00:00:00:00:32\n",
            encoding="utf-8",
        )
        aliases_csv = self.tmp / "04-device-aliases.csv"
        aliases_csv.write_text(
            "P2P Device Name,Alias\n"
            "tan-spine01,LEGACY-SPINE-A\n",
            encoding="utf-8",
        )
        aliases = DI.read_device_aliases(aliases_csv)

        p2p_xlsx = self.tmp / "site_p2p.xlsx"
        _save_workbook(
            p2p_xlsx,
            [
                ("BasicData", [["Name", "SU/POD"], ["tan-leaf01", "SU01"], ["ib-leaf01", "POD02"]]),
                ("OOB Fabric", [["Topology Drawing Without Link Headers"]]),
                (
                    "TAN-Fabric-Links",
                    [
                        ["Source", "", "Dest", ""],
                        ["name", "port", "name", "port"],
                        # Row 3: exact + alias + breakout lane 1/1
                        ["tan-leaf01", "10/1", "LEGACY-SPINE-A", "1"],
                        # Row 4: location_prefix (SITE01-R02-oob-leaf01 -> oob-leaf01) + intentional empty NA
                        ["SITE01-R02-oob-leaf01", "5", "NA", "-"],
                        # Row 5: breakout lane 1/2 connected to weka server direct port P1
                        ["tan-leaf01", "10/2", "weka-node01", "P1"],
                        # Row 6: one-sided #N/A / #REF! error peer -> blank_or_na_error + diagnostic
                        ["tan-leaf01", "11", "#N/A", "#REF!"],
                        # Row 7: one-sided pure blank ("", "") peer -> blank_or_na_error (distinct from NA/-)
                        ["tan-leaf01", "12", "", ""],
                        # Row 8: one-sided #VALUE! / #NAME? formula errors -> blank_or_na_error + diagnostic
                        ["tan-leaf01", "13", "#VALUE!", "#NAME?"],
                        # Row 9: unknown device wire #1 (mystery-box01 -- mystery-box02)
                        ["mystery-box01", "P1", "mystery-box02", "P1"],
                    ],
                ),
                (
                    "CL-IB-Links",
                    [
                        [
                            "Floor", "Rack", "U", "Name", "Hostname", "Port",
                            "Floor", "Rack", "U", "Name", "Hostname", "Port",
                        ],
                        # Row 2: dual Name/Hostname columns (02-devices_config.csv picks Hostname!)
                        ["2F", "R01", "40U", "RACK-LBL-1", "ib-leaf01", "1/1", "2F", "R02", "1U", "SRV-1", "hgx-001", "HCA1"],
                        ["2F", "R01", "40U", "RACK-LBL-1", "ib-leaf01", "1/2", "2F", "R02", "1U", "SRV-1", "hgx-001", "HCA2"],
                        # Row 4: same unknown physical wire as TAN Row 7 in reverse direction (deduplicated!)
                        ["2F", "R09", "10U", "UNK-2", "mystery-box02", "P1", "2F", "R09", "11U", "UNK-1", "mystery-box01", "P1"],
                        # Row 5: second distinct unknown physical wire (mystery-box01:P2 -- ib-leaf01:2/1)
                        ["2F", "R09", "11U", "UNK-1", "mystery-box01", "P2", "2F", "R01", "40U", "RACK-LBL-1", "ib-leaf01", "2/1"],
                    ],
                ),
                (
                    "CS-NVL-Links",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvl-sw01", "3/1", "nvl-sw02", "4"],
                    ],
                ),
            ],
        )

        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            model = P2P_STD.standardize_p2p_workbook(
                p2p_xlsx,
                sheet_scope="all",
                inventory_path=inv_path,
                port_map_path=port_map_path,
                splitter_path=splitter_path,
                cvt_template_path=cvt_template,
                devices_csv_path=devices_csv,
                aliases=aliases,
            )

        # Verify BasicData integrated into model
        self.assertEqual("SU1", model.locations["tan-leaf01"].location)
        self.assertEqual("POD2", model.locations["ib-leaf01"].location)

        # Verify F01 skip on OOB Fabric
        sheet_status = {s.sheet: s for s in model.sheets}
        self.assertEqual("skipped_auxiliary", sheet_status["OOB Fabric"].status)
        self.assertEqual("skipped_unmatched", sheet_status["BasicData"].status)
        self.assertEqual("parsed", sheet_status["TAN-Fabric-Links"].status)
        self.assertEqual("hostname", sheet_status["CL-IB-Links"].selected_name_label)

        # Verify TAN Row 3: exact + alias + inferred breakout 1to2 -> swp10s0 & swp1
        tan_r3 = next(r for r in model.links if r.sheet == "TAN-Fabric-Links" and r.row == 3)
        self.assertEqual("eth", tan_r3.protocol)
        self.assertTrue(tan_r3.is_two_sided_physical)
        self.assertEqual("exact", tan_r3.src.match_method)
        self.assertEqual(1.0, tan_r3.src.confidence)
        self.assertEqual("swp10s0", tan_r3.src.resolved_port)
        self.assertEqual("alias", tan_r3.dst.match_method)
        self.assertEqual(f"tan-spine01.{DOMAIN}", tan_r3.dst.canonical_device)
        self.assertEqual("LEGACY-SPINE-A", tan_r3.dst.raw_device)
        self.assertEqual("swp1", tan_r3.dst.resolved_port)

        # Verify TAN Row 4: location_prefix + intentional_empty
        tan_r4 = next(r for r in model.links if r.sheet == "TAN-Fabric-Links" and r.row == 4)
        self.assertFalse(tan_r4.is_two_sided_physical)
        self.assertEqual("location_prefix", tan_r4.src.match_method)
        self.assertGreater(tan_r4.src.confidence, 0.0)
        self.assertLess(tan_r4.src.confidence, 1.0)
        self.assertEqual(f"oob-leaf01.{DOMAIN}", tan_r4.src.canonical_device)
        self.assertEqual("SITE01-R02-oob-leaf01", tan_r4.src.raw_device)
        self.assertEqual("intentional_empty", tan_r4.dst_raw.state)
        self.assertEqual("empty", tan_r4.dst.match_method)
        self.assertEqual((), tan_r4.diagnostics)

        # Verify TAN Row 5: direct weka port mapping P1 -> enp97s0np0
        tan_r5 = next(r for r in model.links if r.sheet == "TAN-Fabric-Links" and r.row == 5)
        self.assertEqual("swp10s1", tan_r5.src.resolved_port)
        self.assertEqual("enp97s0np0", tan_r5.dst.resolved_port)

        # Verify direct token classification across intentional_empty vs blank_or_na_error vs real
        for tok in ("-", "NA", "na", "N/A", "none", "null", "Empty"):
            self.assertEqual("intentional_empty", P2P_STD.classify_cell_token(tok), tok)
        for tok in ("", "   ", "#N/A", "#n/a", "#REF!", "#VALUE!", "#NAME?", "#DIV/0!", "#NUM!"):
            self.assertEqual("blank_or_na_error", P2P_STD.classify_cell_token(tok), tok)
        self.assertEqual("real", P2P_STD.classify_cell_token("tan-leaf01"))

        # Verify TAN Row 6, 7, 8: #N/A/#REF!, pure ("", ""), and #VALUE!/#NAME? -> blank_or_na_error
        tan_r6 = next(r for r in model.links if r.sheet == "TAN-Fabric-Links" and r.row == 6)
        self.assertFalse(tan_r6.is_two_sided_physical)
        self.assertEqual("blank_or_na_error", tan_r6.dst_raw.state)
        self.assertTrue(tan_r6.diagnostics)

        tan_r7 = next(r for r in model.links if r.sheet == "TAN-Fabric-Links" and r.row == 7)
        self.assertFalse(tan_r7.is_two_sided_physical)
        self.assertEqual("blank_or_na_error", tan_r7.dst_raw.state)

        tan_r8 = next(r for r in model.links if r.sheet == "TAN-Fabric-Links" and r.row == 8)
        self.assertFalse(tan_r8.is_two_sided_physical)
        self.assertEqual("blank_or_na_error", tan_r8.dst_raw.state)
        self.assertTrue(tan_r8.diagnostics)

        # Verify CL Row 2 & 3: Floor/Rack/U preserved + Server Profile HCA1/HCA2 -> IB1/IB2 + 03-splitter sw1p1/sw1p2
        cl_r2 = next(r for r in model.links if r.sheet == "CL-IB-Links" and r.row == 2)
        self.assertEqual("ib", cl_r2.protocol)
        self.assertEqual(("2F", "R01", "40U"), (cl_r2.src_raw.floor, cl_r2.src_raw.rack, cl_r2.src_raw.unit))
        self.assertEqual("sw1p1", cl_r2.src.resolved_port)
        self.assertEqual("IB1", cl_r2.dst.resolved_port)

        # Verify CS NVL Row 2: protocol == "nvl", splitter 3/1 -> sw3p1
        nvl_r2 = next(r for r in model.links if r.sheet == "CS-NVL-Links" and r.row == 2)
        self.assertEqual("nvl", nvl_r2.protocol)
        self.assertEqual("NVL-SW", nvl_r2.src.device_type)
        self.assertEqual("sw3p1", nvl_r2.src.resolved_port)

        # Verify unknown_devices & deduplicated unchecked_link_count (2 distinct wires, NOT 3!)
        self.assertEqual(frozenset({"mystery-box01", "mystery-box02"}), model.unknown_devices)
        self.assertEqual(2, model.unchecked_link_count)

        # Verify human-only all-links CSV writer
        report_csv = self.tmp / "99-output-p2p/site_p2p-all-links.csv"
        P2P_STD.write_all_links_report_csv(model, report_csv)
        self.assertEqual(0o644, stat.S_IMODE(report_csv.stat().st_mode))
        with report_csv.open(encoding="utf-8", newline="") as f:
            csv_rows = list(csv.DictReader(f))
        self.assertEqual(len(model.links), len(csv_rows))
        self.assertIn("LEGACY-SPINE-A", {r["dst_raw_device"] for r in csv_rows})

    def test_partial_endpoint_eth_fail_closed_vs_ib_diagnostic_and_ambiguous_prefix_refusal(self) -> None:
        # 1) Partial endpoint: device filled, port blank/NA -> fail closed on eth, diagnostic on ib
        partial_xlsx = self.tmp / "partial.xlsx"
        _save_workbook(
            partial_xlsx,
            [
                ("TAN-Partial", [["Name", "Port", "Name", "Port"], ["tan-leaf01", "", "tan-leaf02", "swp1"]]),
                ("CL-Partial", [["Name", "Port", "Name", "Port"], ["ib-leaf01", "1/1", "ib-leaf02", ""], ["ib-leaf01", "1/2", "ib-spine01", "1/1"]]),
            ],
        )
        with self.assertRaisesRegex(P2P_STD.ConversionError, r"端点只填写了一部分|partial"):
            P2P_STD.standardize_p2p_workbook(partial_xlsx, sheet_scope="eth")

        ib_model = P2P_STD.standardize_p2p_workbook(partial_xlsx, sheet_scope="ib")
        phys_rows = [r for r in ib_model.links if r.is_two_sided_physical]
        non_phys_rows = [r for r in ib_model.links if not r.is_two_sided_physical]
        self.assertEqual(1, len(phys_rows))
        self.assertEqual(1, len(non_phys_rows))
        self.assertEqual("blank_or_na_error", non_phys_rows[0].dst_raw.state)
        self.assertTrue(any("partial" in d.casefold() or "只填写了一部分" in d for d in ib_model.diagnostics))

        # 2) Ambiguous location_prefix (DC1-leaf01 and DC2-leaf01 in CSV vs bare leaf01 in P2P) -> raw_unmatched!
        ambig_csv = self.tmp / "ambig_devices.csv"
        ambig_csv.write_text(
            "hostname,type\n"
            "DC1-tan-leaf01,eth\n"
            "DC2-tan-leaf01,eth\n",
            encoding="utf-8",
        )
        ambig_xlsx = self.tmp / "ambig.xlsx"
        _save_workbook(
            ambig_xlsx,
            [("TAN-Ambig", [["Name", "Port", "Name", "Port"], ["tan-leaf01", "1", "DC1-tan-leaf01", "2"]])],
        )
        ambig_model = P2P_STD.standardize_p2p_workbook(
            ambig_xlsx, sheet_scope="eth", devices_csv_path=ambig_csv
        )
        link = ambig_model.links[0]
        self.assertEqual("raw_unmatched", link.src.match_method)
        self.assertEqual(0.0, link.src.confidence)
        self.assertEqual("exact", link.dst.match_method)

        # 3) FB2-03 (N6): Ambiguous exact short_key across networks (sw01.eth.corp + sw01.ib.corp)
        # MUST NOT fall through to a weaker location_prefix candidate (site-sw01.nvl.corp) when sheet has no network hint!
        for csv_order in (
            ["sw01.eth.corp,eth", "sw01.ib.corp,ib", "site-sw01.nvl.corp,nvl", "peer01.eth.corp,eth"],
            ["site-sw01.nvl.corp,nvl", "sw01.ib.corp,ib", "sw01.eth.corp,eth", "peer01.eth.corp,eth"],
        ):
            n6_csv = self.tmp / "n6_devices.csv"
            n6_csv.write_text("hostname,type\n" + "\n".join(csv_order) + "\n", encoding="utf-8")
            n6_generic_xlsx = self.tmp / "n6_generic.xlsx"
            _save_workbook(
                n6_generic_xlsx,
                [("Links", [["Name", "Port", "Name", "Port"], ["sw01", "1", "peer01", "2"]])],
            )
            n6_model = P2P_STD.standardize_p2p_workbook(
                n6_generic_xlsx, sheet_scope="all", devices_csv_path=n6_csv
            )
            n6_link = n6_model.links[0]
            self.assertEqual("raw_unmatched", n6_link.src.match_method)
            self.assertEqual("unknown", n6_link.src.network)
            self.assertEqual(0.0, n6_link.src.confidence)
            self.assertTrue(any("ambiguous exact match" in d for d in n6_link.diagnostics + n6_model.diagnostics))

            # When sheet name supplies an unambiguous network hint (TAN-Ambig -> eth), exact match in eth resolves cleanly
            n6_scoped_xlsx = self.tmp / "n6_scoped.xlsx"
            _save_workbook(
                n6_scoped_xlsx,
                [("TAN-Ambig", [["Name", "Port", "Name", "Port"], ["sw01", "1", "peer01", "2"]])],
            )
            n6_scoped_model = P2P_STD.standardize_p2p_workbook(
                n6_scoped_xlsx, sheet_scope="all", devices_csv_path=n6_csv
            )
            self.assertEqual("exact", n6_scoped_model.links[0].src.match_method)
            self.assertEqual("eth", n6_scoped_model.links[0].src.network)
            self.assertEqual("sw01.eth.corp", n6_scoped_model.links[0].src.canonical_device)


if __name__ == "__main__":
    unittest.main()
