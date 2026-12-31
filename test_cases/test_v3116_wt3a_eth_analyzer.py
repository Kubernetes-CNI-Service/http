#!/usr/bin/env python3
"""WT-3A (v3.1.11 §2, §3, §4, §5, §10): Ethernet LLDP analyzer & XLSX/wire dual-output tests.

Independent behavioral & workflow contract tests written test-first against:
- `ethernet/monitor/analyze-tool` -> `../../tools/lldp-analyze-tool/analyze_lldp.py`
- `tools/lldp-analyze-tool/analyze_lldp.py`
- `tools/lldp-analyze-tool/build_report.py`
- `tools/device_identity.py` (`read_device_aliases`, `DeviceAliasSnapshot`)
- `ztp/tools/p2p_standardize.py` (`extract_basicdata_locations`, `write_location_json`,
  `read_location_json`, `lookup_device_location`)
- `monitor/issue-tracker/cabletracker/cabletracker_runner.py` (`LldpqReportAdapter`)
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
from xml.etree import ElementTree as ET
import zipfile

from openpyxl import Workbook, load_workbook


ROOT = Path(__file__).resolve().parents[1]
ANALYZER_PATH = ROOT / "tools/lldp-analyze-tool/analyze_lldp.py"
BUILDER_PATH = ROOT / "tools/lldp-analyze-tool/build_report.py"
MANAGED_LINK_PATH = ROOT / "ethernet/monitor/analyze-tool"
CABLETRACKER_RUNNER = ROOT / "monitor/issue-tracker/cabletracker/cabletracker_runner.py"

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

FORBIDDEN_WIRE_KEYS = frozenset({
    "ID",
    "SU/POD",
    "su_pod",
    "Expected_DstDevice_Alias",
    "expected_dst_device_alias",
})

ENGINE_NORMALIZE_SNIPPET = r"""
import importlib.util, json, sys, types
for mod_name in ("openai", "httpx"):
    try:
        __import__(mod_name)
    except ImportError:
        stub = types.ModuleType(mod_name)
        stub.OpenAI = stub.Client = object
        sys.modules[mod_name] = stub
spec = importlib.util.spec_from_file_location("cabletracker_runner", sys.argv[1])
runner = importlib.util.module_from_spec(spec)
sys.modules["cabletracker_runner"] = runner
spec.loader.exec_module(runner)
with open(sys.argv[2], "r", encoding="utf-8") as fh:
    doc = json.load(fh)
links = runner.SOURCE_ADAPTERS["lldpq"]().normalize(doc, True)
print(json.dumps([
    {
        "status": item.status,
        "protocol": item.protocol,
        "a": [item.a.node, item.a.port, item.a.port_status, item.a.report],
        "z": [item.z.node, item.z.port, item.z.actual_node, item.z.actual_port],
        "last_update": item.last_update,
    }
    for item in links
]))
"""


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _nv_show_interface_bytes(rows: list[tuple[str, str, str, str]]) -> bytes:
    """Build synthetic `nv show interface` output: `(port, oper, remote_host, remote_port)`."""
    widths = (16, 16, 16, 12, 12, 12, 24, 16, 12)
    headers = (
        "Interface", "Admin Status", "Oper Status", "Speed", "MTU",
        "Type", "Remote Host", "Remote Port", "Summary",
    )
    fmt = lambda cols: "".join(str(c).ljust(w) for c, w in zip(cols, widths))
    lines = [
        "# Execute Command: nv show interface",
        fmt(headers),
        fmt("-" * (w - 1) for w in widths),
    ]
    for port, oper, rhost, rport in rows:
        lines.append(fmt((port, "up", oper, "100G", "9216", "swp", rhost, rport, "-")))
    return ("\n".join(lines) + "\n").encode("utf-8")


def _write_eth_archive(
    archive_path: Path,
    info_members: dict[str, bytes],
    *,
    collection_meta: dict[str, object] | bytes | None = None,
    subdir: str | None = None,
) -> str:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    prefix = f"{subdir.strip('/')}/" if subdir else ""
    with tarfile.open(archive_path, "w:gz") as bundle:
        for name, content in sorted(info_members.items()):
            ti = tarfile.TarInfo(f"{prefix}{name}")
            ti.size = len(content)
            bundle.addfile(ti, io.BytesIO(content))
        if collection_meta is not None:
            raw_meta = (
                collection_meta
                if isinstance(collection_meta, bytes)
                else (json.dumps(collection_meta, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            )
            ti = tarfile.TarInfo(f"{prefix}collection.json")
            ti.size = len(raw_meta)
            bundle.addfile(ti, io.BytesIO(raw_meta))
    return hashlib.sha256(archive_path.read_bytes()).hexdigest()


def _collect_all_dict_keys(obj: object) -> set[str]:
    found: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            found.add(str(k))
            found.update(_collect_all_dict_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            found.update(_collect_all_dict_keys(item))
    return found


def _read_sheet_rows(xlsx_path: Path, sheet_name: str) -> list[list[object]]:
    wb = load_workbook(xlsx_path, data_only=True)
    try:
        ws = wb[sheet_name]
        return [
            ["" if cell is None else cell for cell in row]
            for row in ws.iter_rows(values_only=True)
        ]
    finally:
        wb.close()


class ManagedEntrypointAndSnapshotTests(unittest.TestCase):
    """v3.1.11 §2: `ethernet/monitor/analyze-tool` context, snapshot qualification, and report idempotency."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt3a-entry-")
        self.addCleanup(self._tmp.cleanup)
        self.workspace = Path(self._tmp.name).resolve() / "repo"
        self._build_hermetic_workspace(self.workspace)

    def _build_hermetic_workspace(self, repo: Path) -> None:
        for rel in (
            "tools/device_identity.py",
            "tools/project_pointer.py",
            "tools/p2p_project_rules.py",
            "tools/lldp-analyze-tool/analyze_lldp.py",
            "tools/lldp-analyze-tool/build_report.py",
            "tools/lldp-analyze-tool/04-lldp-device-aliases.json",
            "monitor/tools/link_id_ledger.py",
            "ztp/tools/topology_rules.py",
            "ztp/tools/p2p_standardize.py",
        ):
            dst = repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)

        eth_mon = repo / "ethernet/monitor"
        eth_mon.mkdir(parents=True, exist_ok=True)
        (eth_mon / "analyze-tool").symlink_to("../../tools/lldp-analyze-tool/analyze_lldp.py")

        self.project = repo / "DAY0-Prepare/2099-site-alpha"
        (self.project / "p2p-rules").mkdir(parents=True, exist_ok=True)
        (self.project / "99-output-p2p").mkdir(parents=True, exist_ok=True)
        (self.project / "99-output-monitor/ethernet/eth-info").mkdir(parents=True, exist_ok=True)
        (repo / "DAY0-Prepare/activate-project").symlink_to("2099-site-alpha")

        (self.project / "p2p-rules/01-inventory.log").write_text(
            "[Eth-SW]\nleaf*\nspine*\ncore*\n", encoding="utf-8"
        )
        cumulus_p2p = repo / "ztp/config/cumulus/template/P2P"
        cumulus_p2p.mkdir(parents=True, exist_ok=True)
        (cumulus_p2p / "01-inventory.log").symlink_to(
            "../../../../../DAY0-Prepare/activate-project/p2p-rules/01-inventory.log"
        )
        (eth_mon / "99-output-p2p").symlink_to("../../DAY0-Prepare/activate-project/99-output-p2p")
        (eth_mon / "eth-info").symlink_to(
            "../../DAY0-Prepare/activate-project/99-output-monitor/ethernet/eth-info"
        )
        # Optional setup link pointing to not-yet-created 04-device-aliases.csv (dangling optional link!)
        (eth_mon / "04-device-aliases.csv").symlink_to(
            "../../DAY0-Prepare/activate-project/04-device-aliases.csv"
        )

        # Create real P2P workbook + location.json + DOT in project
        wb = Workbook()
        bd = wb.active
        bd.title = "BasicData"
        bd.append(["SU/POD", "Hostname"])
        bd.append(["SU02", "leaf01"])
        bd.append(["SU10", "leaf02"])
        p2p_file = self.project / "fabric-alpha.xlsx"
        wb.save(p2p_file)
        wb.close()
        (self.project / "p2p.xlsx").symlink_to("fabric-alpha.xlsx")

        from ztp.tools import p2p_standardize
        loc_payload = p2p_standardize.extract_basicdata_locations(p2p_file)
        p2p_standardize.write_location_json(
            self.project / "99-output-p2p/fabric-alpha-location.json", loc_payload
        )
        (self.project / "99-output-p2p/fabric-alpha-lldpq.dot").write_text(
            '"leaf01":"swp1" -- "leaf02":"swp1"\n', encoding="utf-8"
        )

    def _project_key(self, project: Path | None = None) -> str:
        target = (project or self.project).resolve()
        return hashlib.sha256(str(target).encode("utf-8")).hexdigest()

    def test_tracked_managed_symlink_exists_in_repo(self) -> None:
        self.assertTrue(MANAGED_LINK_PATH.is_symlink())
        self.assertEqual(
            "../../tools/lldp-analyze-tool/analyze_lldp.py",
            os.readlink(MANAGED_LINK_PATH),
        )
        self.assertEqual(ANALYZER_PATH.resolve(), MANAGED_LINK_PATH.resolve(strict=True))

    def test_direct_tools_invocation_without_inputs_refuses_active_project_and_spoofed_link(self) -> None:
        eth_info = self.project / "99-output-monitor/ethernet/eth-info"
        _write_eth_archive(
            eth_info / "20261115-1030-prod.tar.gz",
            {
                "leaf01.info": _nv_show_interface_bytes([("swp1", "up", "leaf02", "swp1")]),
                "leaf02.info": _nv_show_interface_bytes([("swp1", "up", "leaf01", "swp1")]),
            },
            collection_meta={
                "schema_version": 1,
                "environment": "prod",
                "collector": "cron.sh",
                "collected_at": "2026-11-15T10:30:00+00:00",
                "device_count": 2,
                "project_key": self._project_key(),
            },
            subdir="20261115-1030-prod",
        )

        # 1) Direct invocation of tools/lldp-analyze-tool/analyze_lldp.py with no arguments:
        direct = subprocess.run(
            [sys.executable, "-B", str(self.workspace / "tools/lldp-analyze-tool/analyze_lldp.py")],
            cwd=self.workspace,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(2, direct.returncode, direct.stdout + direct.stderr)
        self.assertIn("ethernet/monitor/analyze-tool", direct.stderr)
        self.assertEqual(
            [],
            list((self.project / "99-output-p2p").glob("*-ethernet-topology-validation.xlsx")),
            "direct tools/ invocation without explicit inputs must never write into active project",
        )

        # 2) Arbitrary foreign symlink named `ethernet/monitor/analyze-tool` outside repo:
        spoof_dir = Path(self._tmp.name).resolve() / "spoof/ethernet/monitor"
        spoof_dir.mkdir(parents=True, exist_ok=True)
        spoof_link = spoof_dir / "analyze-tool"
        spoof_link.symlink_to(self.workspace / "tools/lldp-analyze-tool/analyze_lldp.py")
        spoof = subprocess.run(
            [sys.executable, "-B", str(spoof_link)],
            cwd=self.workspace,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(2, spoof.returncode, spoof.stdout + spoof.stderr)
        self.assertEqual(
            [],
            list((self.project / "99-output-p2p").glob("*-ethernet-topology-validation.xlsx")),
        )

    def test_managed_entrypoint_selects_latest_qualified_archive_and_retains_idempotent_report(self) -> None:
        eth_info = self.project / "99-output-monitor/ethernet/eth-info"
        good_members = {
            "leaf01.info": _nv_show_interface_bytes([("swp1", "up", "leaf02", "swp1")]),
            "leaf02.info": _nv_show_interface_bytes([("swp1", "up", "leaf01", "swp1")]),
        }

        # Disqualified 1: newer `.part` file
        (eth_info / "20261115-1039-prod.tar.gz.part").write_bytes(b"incomplete")

        # Disqualified 2: newer archive named `-prod.tar.gz` whose collection.json is actually `air`!
        _write_eth_archive(
            eth_info / "20261115-1035-prod.tar.gz",
            good_members,
            collection_meta={
                "schema_version": 1,
                "environment": "air",
                "collector": "cron.sh",
                "collected_at": "2026-11-15T10:35:00+00:00",
                "device_count": 2,
            },
            subdir="20261115-1035-prod",
        )

        # Disqualified 3: same-minute archive with `.done` result=failed
        failed_archive = eth_info / "20261115-1030-prod-zfailed.tar.gz"
        failed_sha = _write_eth_archive(
            failed_archive,
            good_members,
            collection_meta={
                "schema_version": 1,
                "environment": "prod",
                "collector": "cron.sh",
                "collected_at": "2026-11-15T10:30:00+00:00",
                "device_count": 2,
            },
            subdir="20261115-1030-prod-zfailed",
        )
        (eth_info / "20261115-1030-prod-zfailed.done").write_text(
            f"result=failed\nsha256={failed_sha}\n", encoding="utf-8"
        )

        # Disqualified 4: newer archive with `.done` result=ok but mismatched SHA-256
        bad_sha_archive = eth_info / "20261115-1034-prod.tar.gz"
        _write_eth_archive(
            bad_sha_archive,
            good_members,
            collection_meta={
                "schema_version": 1,
                "environment": "prod",
                "collector": "cron.sh",
                "collected_at": "2026-11-15T10:34:00+00:00",
                "device_count": 2,
            },
            subdir="20261115-1034-prod",
        )
        (eth_info / "20261115-1034-prod.done").write_text(
            "result=ok\nsha256=" + ("0" * 64) + "\n", encoding="utf-8"
        )

        # Disqualified 5: newer archive belonging to a different project_key
        other_project = self.workspace / "DAY0-Prepare/other-project"
        other_project.mkdir(parents=True, exist_ok=True)
        _write_eth_archive(
            eth_info / "20261115-1033-prod.tar.gz",
            good_members,
            collection_meta={
                "schema_version": 1,
                "environment": "prod",
                "collector": "cron.sh",
                "collected_at": "2026-11-15T10:33:00+00:00",
                "device_count": 2,
                "project_key": self._project_key(other_project),
            },
            subdir="20261115-1033-prod",
        )

        # Disqualified 6: daily rollup archive without HHMM
        _write_eth_archive(eth_info / "20261116.tar.gz", good_members)

        # Qualified archive: 20261115-1030-prod-agood.tar.gz
        qualified = eth_info / "20261115-1030-prod-agood.tar.gz"
        qualified_sha = _write_eth_archive(
            qualified,
            good_members,
            collection_meta={
                "schema_version": 1,
                "environment": "prod",
                "collector": "cron.sh",
                "collected_at": "2026-11-15T10:30:00+00:00",
                "device_count": 2,
                "project_key": self._project_key(),
            },
            subdir="20261115-1030-prod-agood",
        )
        (eth_info / "20261115-1030-prod-agood.done").write_text(
            f"result=ok\nsha256={qualified_sha}\n", encoding="utf-8"
        )

        managed_cmd = [sys.executable, "-B", str(self.workspace / "ethernet/monitor/analyze-tool")]
        first = subprocess.run(
            managed_cmd, cwd=self.workspace, text=True, capture_output=True, check=False
        )
        self.assertEqual(0, first.returncode, first.stdout + first.stderr)

        expected_report = (
            self.project / "99-output-p2p/20261115-1030-prod-agood-ethernet-topology-validation.xlsx"
        )
        self.assertTrue(expected_report.is_file(), first.stdout + first.stderr)
        rows = _read_sheet_rows(expected_report, "Matching_Links")
        self.assertEqual(EXPECTED_RESULT_HEADERS, rows[0])
        self.assertEqual("100001", str(rows[1][0]))
        self.assertEqual("SU2", rows[1][1])
        self.assertEqual("leaf01", rows[1][4])

        # Backdate report mtime to prove zero-byte/zero-inode touch on idempotent rerun
        os.utime(expected_report, (1700000000, 1700000000))
        before_bytes = expected_report.read_bytes()
        before_stat = expected_report.stat()

        second = subprocess.run(
            managed_cmd, cwd=self.workspace, text=True, capture_output=True, check=False
        )
        self.assertEqual(0, second.returncode, second.stdout + second.stderr)
        after_stat = expected_report.stat()
        self.assertEqual(before_bytes, expected_report.read_bytes())
        self.assertEqual(before_stat.st_ino, after_stat.st_ino)
        self.assertEqual(before_stat.st_mtime_ns, after_stat.st_mtime_ns)

        # Now materialize `04-device-aliases.csv` -> provenance changes -> report MUST rebuild!
        (self.project / "04-device-aliases.csv").write_text(
            "P2P Device Name,Alias\nleaf02,Rack10-Leaf2\n", encoding="utf-8"
        )
        third = subprocess.run(
            managed_cmd, cwd=self.workspace, text=True, capture_output=True, check=False
        )
        self.assertEqual(0, third.returncode, third.stdout + third.stderr)
        rebuilt_rows = _read_sheet_rows(expected_report, "Matching_Links")
        self.assertEqual("100001", str(rebuilt_rows[1][0]))
        self.assertEqual("Rack10-Leaf2", rebuilt_rows[1][8])
        self.assertNotEqual(before_bytes, expected_report.read_bytes())


class UnifiedAliasesLocationAndXlsxReportTests(unittest.TestCase):
    """v3.1.11 §3, §4, §5: `04-device-aliases.csv`, `--location-json`, and 16-col / 7-col XLSX sheets."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt3a-report-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def test_csv_aliases_location_json_four_sheets_and_summary_counts(self) -> None:
        # Build BasicData workbook with stacked sub-tables, SU02/SU10/POD1, and unmapped core01
        wb = Workbook()
        bd = wb.active
        bd.title = "BasicData"
        bd.append(["SU/POD", "Name"])
        bd.append(["SU10", "leaf10"])
        bd.append(["SU02", "leaf02"])
        bd.append([])
        bd.append(["Hostname", "POD"])
        bd.append(["spine01", "01"])
        p2p_xlsx = self.base / "site.xlsx"
        wb.save(p2p_xlsx)
        wb.close()

        from ztp.tools import p2p_standardize
        loc_payload = p2p_standardize.extract_basicdata_locations(p2p_xlsx)
        loc_json = self.base / "site-location.json"
        p2p_standardize.write_location_json(loc_json, loc_payload)

        # BOM CSV with multiple ordered manual aliases, self-alias, bad row, conflict rows, and auto section
        aliases_csv = self.base / "04-device-aliases.csv"
        aliases_csv.write_bytes(
            "\ufeff"
            "# Project device aliases\n"
            "P2P Device Name,Alias\n"
            "leaf10,Rack10-SW\n"
            "gpu-srv01,Compute-01A\n"
            "gpu-srv01,Compute-01B\n"
            "gpu-srv02,ExpectedGPU02-Primary\n"
            "gpu-srv02,ExpectedGPU02-Secondary\n"
            "rogue-host,Rogue-Alias-Never-Used\n"
            "leaf02,LEAF02.\n"
            "bad-only-one-col\n"
            "conflict-a,shared-dup\n"
            "conflict-b,SHARED-DUP\n"
            "# --- AUTO-GENERATED-ALIASES ---\n"
            "gpu-srv03,Auto-Compute-03\n".encode("utf-8")
        )

        dot = self.base / "site-lldpq.dot"
        dot.write_text(
            '"leaf02":"swp1" -- "leaf10":"swp1"\n'
            '"leaf02":"swp2" -- "gpu-srv01":"eth0"\n'
            '"leaf10":"swp3" -- "gpu-srv02":"eth0"\n'
            '"leaf10":"swp4" -- "gpu-srv03":"eth0"\n'
            '"spine01":"swp5" -- "leaf02":"swp5"\n',
            encoding="utf-8",
        )
        inventory = self.base / "01-inventory.log"
        inventory.write_text("[Eth-SW]\nleaf*\nspine*\ncore*\n", encoding="utf-8")

        archive = self.base / "20261115-1100-prod.tar.gz"
        _write_eth_archive(
            archive,
            {
                # leaf02:swp1 sees Rack10-SW (alias of leaf10) -> CONFIRMED_BOTH_SIDE
                # leaf02:swp2 sees Compute-01B (2nd alias of gpu-srv01) -> CONFIRMED_SW_SIDE
                # leaf02:swp5 is down -> DOWN
                "leaf02.info": _nv_show_interface_bytes([
                    ("swp1", "up", "Rack10-SW", "swp1"),
                    ("swp2", "up", "Compute-01B", "eth0"),
                    ("swp5", "down", "", ""),
                ]),
                # leaf10:swp1 sees leaf02 -> CONFIRMED_BOTH_SIDE
                # leaf10:swp3 expected gpu-srv02:eth0, actually sees rogue-host:eth9 -> SW_LLDP_PRESENT (Miswired!)
                # leaf10:swp4 is up without LLDP -> NO_LLDP (Unconfirmed)
                "leaf10.info": _nv_show_interface_bytes([
                    ("swp1", "up", "leaf02", "swp1"),
                    ("swp3", "up", "rogue-host", "eth9"),
                    ("swp4", "up", "", ""),
                ]),
                "spine01.info": _nv_show_interface_bytes([
                    ("swp5", "down", "", ""),
                ]),
                # core01:swp99 is Up and not in DOT -> Undefined_Links (unmapped in BasicData -> Core)
                "core01.info": _nv_show_interface_bytes([
                    ("swp99", "up", "mystery-peer", "eth1"),
                ]),
            },
            collection_meta={
                "schema_version": 1,
                "environment": "prod",
                "collector": "cron.sh",
                "collected_at": "2026-11-15T11:00:00+00:00",
                "device_count": 4,
            },
            subdir="20261115-1100-prod",
        )

        out_dir = self.base / "reports"
        completed = subprocess.run(
            [
                sys.executable, "-B", str(ANALYZER_PATH),
                "--dot", str(dot),
                "--archive", str(archive),
                "--inventory", str(inventory),
                "--device-aliases", str(aliases_csv),
                "--location-json", str(loc_json),
                "--output-dir", str(out_dir),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(1, completed.returncode, completed.stdout + completed.stderr)

        report = out_dir / "20261115-1100-prod-ethernet-topology-validation.xlsx"
        self.assertTrue(report.is_file())

        # 1) Check Matching_Links headers & rows
        matching = _read_sheet_rows(report, "Matching_Links")
        self.assertEqual(EXPECTED_RESULT_HEADERS, matching[0])
        self.assertEqual(3, len(matching))  # header + 2 matching links
        by_iface = {row[5]: row for row in matching[1:]}
        self.assertTrue(str(by_iface["swp1"][0]).isdigit())
        self.assertEqual(
            ("SU2", "SW-SW", "CONFIRMED_BOTH_SIDE", "leaf02", "leaf10", "Rack10-SW"),
            (
                by_iface["swp1"][1],
                by_iface["swp1"][2],
                by_iface["swp1"][3],
                by_iface["swp1"][4],
                by_iface["swp1"][7],
                by_iface["swp1"][8],
            ),
        )
        self.assertEqual(
            ("SU2", "SW-OTHER", "CONFIRMED_SW_SIDE", "leaf02", "gpu-srv01", "Compute-01A, Compute-01B"),
            (
                by_iface["swp2"][1],
                by_iface["swp2"][2],
                by_iface["swp2"][3],
                by_iface["swp2"][4],
                by_iface["swp2"][7],
                by_iface["swp2"][8],
            ),
        )

        # 2) Check Miswired_Links: Expected_DstDevice_Alias MUST be expected peer's aliases, NEVER actual rogue-host!
        # v3.1.24 prepends ID, places Expected* before A Remote*, and places Source Ref at the very end!
        expected_attributed_headers = EXPECTED_ANOMALY_HEADERS
        miswired = _read_sheet_rows(report, "Miswired_Links")
        self.assertEqual(expected_attributed_headers, miswired[0])
        self.assertEqual(2, len(miswired))
        mis_by_iface = {row[5]: row for row in miswired[1:]}
        self.assertEqual("SU10", mis_by_iface["swp3"][1])
        self.assertEqual("SW_LLDP_PRESENT", mis_by_iface["swp3"][3])
        self.assertEqual("gpu-srv02", mis_by_iface["swp3"][7])
        self.assertEqual("ExpectedGPU02-Primary, ExpectedGPU02-Secondary", mis_by_iface["swp3"][8])
        self.assertNotIn("Rogue-Alias", mis_by_iface["swp3"][8])
        self.assertEqual("rogue-host", mis_by_iface["swp3"][10])
        self.assertTrue(str(mis_by_iface["swp3"][18]).startswith("DOT:"))

        # 3) Check Down_Links (OCP-25-04): POD1 source location & empty alias string when peer leaf02 has no valid alias
        missing = _read_sheet_rows(report, "Down_Links")
        self.assertEqual(expected_attributed_headers, missing[0])
        self.assertEqual(2, len(missing))
        # Ordered pair for SW-SW: leaf02 (SU2) < spine01 (POD1), so Device A is leaf02 -> SU2, Expected Device B is spine01 -> ""
        self.assertEqual("DOWN", missing[1][3])
        self.assertEqual("", missing[1][8])

        # 4) Check Undefined_Links: 8 columns starting with ID, SU/POD, NO Expected_DstDevice_Alias!
        undefined = _read_sheet_rows(report, "Undefined_Links")
        self.assertEqual(EXPECTED_UNDEFINED_HEADERS, undefined[0])
        self.assertNotIn("Expected_DstDevice_Alias", undefined[0])
        self.assertEqual(2, len(undefined))
        undef_by_iface = {row[3]: row for row in undefined[1:]}
        self.assertTrue(str(undef_by_iface["swp99"][0]).isdigit())
        self.assertEqual(
            ["Core", "core01", "swp99", "up", "mystery-peer", "eth1",
             "local interface is Up but absent from the expected DOT"],
            undef_by_iface["swp99"][1:],
        )
        pending = _read_sheet_rows(report, "Unconfirmed_Links")
        self.assertEqual(EXPECTED_RESULT_HEADERS, pending[0])
        self.assertEqual(2, len(pending))
        self.assertEqual(["leaf10", "swp4"], pending[1][4:6])
        self.assertIn("gpu-srv03:eth0", pending[1][15])

        # 5) Check Summary status counts (proving status_column=3 / row[3], NOT row[2]!)
        summary_rows = _read_sheet_rows(report, "Summary")
        summary_map = {str(r[0]): r[1] for r in summary_rows[1:] if r}
        self.assertEqual(2, summary_map["Matching Links"])
        self.assertEqual(1, summary_map["CONFIRMED_BOTH_SIDE"])
        self.assertEqual(1, summary_map["CONFIRMED_SW_SIDE"])
        self.assertEqual(1, summary_map["Miswired Links"])
        self.assertEqual(1, summary_map["SW_LLDP_PRESENT"])
        self.assertEqual(1, summary_map["Down Links"])
        self.assertEqual(1, summary_map["DOWN"])
        self.assertEqual(1, summary_map["Unconfirmed Links"])
        self.assertEqual(1, summary_map["Undefined Links"])
        self.assertEqual("FAIL", summary_map["Validation Result"])
        # Alias CSV diagnostics with physical line numbers surfaced in warnings
        summary_notes = {str(r[0]): str(r[2]) for r in summary_rows[1:] if len(r) > 2}
        self.assertIn("wrong_column_count", summary_notes["Collection Warnings"])
        self.assertIn("alias_conflicts_owner", summary_notes["Collection Warnings"])

        # 6) Check XLSX conditional formatting target column is D (index 3, Status) in worksheet XML
        with zipfile.ZipFile(report) as zf:
            wb_xml = ET.fromstring(zf.read("xl/workbook.xml"))
            ns = {"x": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
            sheet_index = [
                el.attrib["name"] for el in wb_xml.findall("x:sheets/x:sheet", ns)
            ].index("Matching_Links") + 1
            sheet_xml = zf.read(f"xl/worksheets/sheet{sheet_index}.xml").decode("utf-8")
            self.assertIn('sqref="D2:D3"', sheet_xml)

    def test_missing_location_json_defaults_core_and_corrupt_location_json_fails_closed(self) -> None:
        dot = self.base / "simple-lldpq.dot"
        dot.write_text('"leaf01":"swp1" -- "leaf02":"swp1"\n', encoding="utf-8")
        inventory = self.base / "01-inventory.log"
        inventory.write_text("[Eth-SW]\nleaf*\n", encoding="utf-8")
        archive = self.base / "20261115-1200-prod.tar.gz"
        _write_eth_archive(
            archive,
            {
                "leaf01.info": _nv_show_interface_bytes([("swp1", "up", "leaf02", "swp1")]),
                "leaf02.info": _nv_show_interface_bytes([("swp1", "up", "leaf01", "swp1")]),
            },
        )
        # Missing optional CSV alias path succeeds with empty aliases & Core location
        out_dir = self.base / "out-default-core"
        ok = subprocess.run(
            [
                sys.executable, "-B", str(ANALYZER_PATH),
                "--dot", str(dot),
                "--archive", str(archive),
                "--inventory", str(inventory),
                "--device-aliases", str(self.base / "04-device-aliases.csv"),
                "--output-dir", str(out_dir),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(0, ok.returncode, ok.stdout + ok.stderr)
        matching = _read_sheet_rows(
            out_dir / "20261115-1200-prod-ethernet-topology-validation.xlsx", "Matching_Links"
        )
        self.assertEqual("Core", matching[1][1])
        self.assertEqual("", matching[1][8])

        # Corrupt / non-existent explicit --location-json must fail closed (exit 2)
        bad_loc = self.base / "corrupt-location.json"
        bad_loc.write_text('{"schema_version": 999}\n', encoding="utf-8")
        for candidate in (bad_loc, self.base / "missing-location.json"):
            bad = subprocess.run(
                [
                    sys.executable, "-B", str(ANALYZER_PATH),
                    "--dot", str(dot),
                    "--archive", str(archive),
                    "--inventory", str(inventory),
                    "--location-json", str(candidate),
                    "--output-dir", str(self.base / "out-never"),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(2, bad.returncode)

    def test_legacy_json_aliases_backward_compatibility_and_dot_canonical_collision_diag(self) -> None:
        dot = self.base / "compat-lldpq.dot"
        dot.write_text(
            '"leaf01":"swp1" -- "leaf02":"swp1"\n'
            '"leaf01":"swp2" -- "gpu-srv09":"eth0"\n',
            encoding="utf-8",
        )
        inventory = self.base / "01-inventory.log"
        inventory.write_text("[Eth-SW]\nleaf*\n", encoding="utf-8")
        archive = self.base / "20261115-1215-prod.tar.gz"
        _write_eth_archive(
            archive,
            {
                "leaf01.info": _nv_show_interface_bytes([
                    ("swp1", "up", "LegacyLeaf2", "swp1"),
                    ("swp2", "up", "LegacyGPU9-A", "eth0"),
                ]),
                "leaf02.info": _nv_show_interface_bytes([
                    ("swp1", "up", "leaf01", "swp1"),
                ]),
            },
        )
        legacy_json = self.base / "legacy-aliases.json"
        legacy_json.write_text(
            json.dumps({
                "schema_version": 1,
                "canonical_to_aliases": {
                    "leaf02": ["LegacyLeaf2"],
                    "gpu-srv09": ["LegacyGPU9-A", "LegacyGPU9-B"],
                },
            }),
            encoding="utf-8",
        )
        out_legacy = self.base / "out-legacy"
        res_legacy = subprocess.run(
            [
                sys.executable, "-B", str(ANALYZER_PATH),
                "--dot", str(dot),
                "--archive", str(archive),
                "--inventory", str(inventory),
                "--device-aliases", str(legacy_json),
                "--output-dir", str(out_legacy),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(0, res_legacy.returncode, res_legacy.stdout + res_legacy.stderr)
        rows = _read_sheet_rows(
            out_legacy / "20261115-1215-prod-ethernet-topology-validation.xlsx",
            "Matching_Links",
        )
        by_iface = {r[5]: r for r in rows[1:]}
        self.assertEqual("LegacyLeaf2", by_iface["swp1"][8])
        self.assertEqual("LegacyGPU9-A, LegacyGPU9-B", by_iface["swp2"][8])

        # CSV where alias collides with DOT canonical `leaf02` (which has no CSV row of its own)
        collision_csv = self.base / "collision-aliases.csv"
        collision_csv.write_text(
            "P2P Device Name,Alias\ngpu-srv09,leaf02\ngpu-srv09,ValidGPU9\n",
            encoding="utf-8",
        )
        out_coll = self.base / "out-collision"
        res_coll = subprocess.run(
            [
                sys.executable, "-B", str(ANALYZER_PATH),
                "--dot", str(dot),
                "--archive", str(archive),
                "--inventory", str(inventory),
                "--device-aliases", str(collision_csv),
                "--output-dir", str(out_coll),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertIn(res_coll.returncode, (0, 1), res_coll.stdout + res_coll.stderr)
        summary = _read_sheet_rows(
            out_coll / "20261115-1215-prod-ethernet-topology-validation.xlsx", "Summary"
        )
        warn_notes = {str(r[0]): str(r[2]) for r in summary[1:] if len(r) > 2}
        self.assertIn("alias_collides_canonical", warn_notes["Collection Warnings"])

    def test_air_environment_selection_rejects_prod_archives(self) -> None:
        air_dot = self.base / "topo-air.dot"
        air_dot.write_text('"AIR-leaf01":"swp1" -- "AIR-leaf02":"swp1"\n', encoding="utf-8")
        inventory = self.base / "01-inventory.log"
        inventory.write_text("[Eth-SW]\n*leaf*\n", encoding="utf-8")
        eth_info = self.base / "eth-info-air"
        # Newer prod archive must be skipped when environment is air
        _write_eth_archive(
            eth_info / "20261115-1305-air.tar.gz",
            {
                "AIR-leaf01.info": _nv_show_interface_bytes([("swp1", "up", "AIR-leaf02", "swp1")]),
                "AIR-leaf02.info": _nv_show_interface_bytes([("swp1", "up", "AIR-leaf01", "swp1")]),
            },
            collection_meta={"schema_version": 1, "environment": "prod", "device_count": 2},
        )
        _write_eth_archive(
            eth_info / "20261115-1300-air.tar.gz",
            {
                "AIR-leaf01.info": _nv_show_interface_bytes([("swp1", "up", "AIR-leaf02", "swp1")]),
                "AIR-leaf02.info": _nv_show_interface_bytes([("swp1", "up", "AIR-leaf01", "swp1")]),
            },
            collection_meta={"schema_version": 1, "environment": "air", "device_count": 2},
        )
        out_air = self.base / "out-air"
        res_air = subprocess.run(
            [
                sys.executable, "-B", str(ANALYZER_PATH),
                "--dot", str(air_dot),
                "--archive-dir", str(eth_info),
                "--environment", "air",
                "--inventory", str(inventory),
                "--output-dir", str(out_air),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(0, res_air.returncode, res_air.stdout + res_air.stderr)
        self.assertTrue(
            (out_air / "20261115-1300-air-ethernet-topology-validation.xlsx").is_file()
        )
        self.assertFalse(
            (out_air / "20261115-1305-air-ethernet-topology-validation.xlsx").exists()
        )


class SinglePassDualOutputWireTests(unittest.TestCase):
    """v3.1.11 §10: `--payload-json` writes wire-format `eth-lldpq.json` in one pass with ZERO display columns."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt3a-dual-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def test_single_pass_writes_xlsx_and_engine_ready_wire_json_without_display_columns(self) -> None:
        wb = Workbook()
        bd = wb.active
        bd.title = "BasicData"
        bd.append(["SU/POD", "Hostname"])
        bd.append(["SU3", "leaf-a"])
        bd.append(["SU4", "leaf-b"])
        p2p_xlsx = self.base / "plan.xlsx"
        wb.save(p2p_xlsx)
        wb.close()

        from ztp.tools import p2p_standardize
        loc_json = self.base / "plan-location.json"
        p2p_standardize.write_location_json(
            loc_json, p2p_standardize.extract_basicdata_locations(p2p_xlsx)
        )

        aliases_csv = self.base / "04-device-aliases.csv"
        aliases_csv.write_text(
            "P2P Device Name,Alias\n"
            "leaf-z,RackZ-Leaf\n"
            "leaf-y,RackY-Leaf\n",
            encoding="utf-8",
        )
        dot = self.base / "plan-lldpq.dot"
        dot.write_text(
            '"leaf-a":"swp1" -- "leaf-z":"swp2"\n'
            '"leaf-b":"swp3" -- "leaf-y":"swp4"\n',
            encoding="utf-8",
        )
        inventory = self.base / "01-inventory.log"
        inventory.write_text("[Eth-SW]\nleaf-*\n", encoding="utf-8")

        # leaf-b:swp3 sees RackY-Leaf:swp9 (valid alias of leaf-y, wrong port swp9 != swp4 -> port mismatch!)
        members = {
            "leaf-a.info": _nv_show_interface_bytes([("swp1", "up", "RackZ-Leaf", "swp2")]),
            "leaf-z.info": _nv_show_interface_bytes([("swp2", "up", "leaf-a", "swp1")]),
            "leaf-b.info": _nv_show_interface_bytes([("swp3", "up", "RackY-Leaf", "swp9")]),
            "leaf-y.info": _nv_show_interface_bytes([("swp4", "up", "leaf-b", "swp9")]),
        }
        t1_archive = self.base / "20261115-1000-prod.tar.gz"
        t2_archive = self.base / "20261115-1005-prod.tar.gz"
        _write_eth_archive(t1_archive, members)
        _write_eth_archive(t2_archive, members)

        analyzer = _load_module("wt3a_single_pass_analyzer", ANALYZER_PATH)
        payload_t1 = self.base / "sync/eth-lldpq-t1.json"
        out_dir = self.base / "reports"

        with mock.patch.object(analyzer, "parse_dot", wraps=analyzer.parse_dot) as spy_dot, \
                mock.patch.object(
                    analyzer, "archive_snapshots", wraps=analyzer.archive_snapshots
                ) as spy_snap, \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc1 = analyzer.main([
                "--dot", str(dot),
                "--archive", str(t1_archive),
                "--inventory", str(inventory),
                "--device-aliases", str(aliases_csv),
                "--location-json", str(loc_json),
                "--output-dir", str(out_dir),
                "--payload-json", str(payload_t1),
            ])
            self.assertEqual(1, rc1)
            self.assertEqual(1, spy_dot.call_count, "DOT must be parsed exactly once in single pass")
            self.assertEqual(1, spy_snap.call_count, "archive must be parsed exactly once in single pass")

        xlsx_t1 = out_dir / "20261115-1000-prod-ethernet-topology-validation.xlsx"
        self.assertTrue(xlsx_t1.is_file())
        self.assertTrue(payload_t1.is_file())

        # XLSX has ID, SU/POD, and Expected_DstDevice_Alias
        xlsx_matching = _read_sheet_rows(xlsx_t1, "Matching_Links")
        self.assertEqual("SU3", xlsx_matching[1][1])
        self.assertEqual("RackZ-Leaf", xlsx_matching[1][8])

        # Wire JSON MUST NOT contain any display-only columns anywhere in its tree!
        wire_doc_t1 = json.loads(payload_t1.read_text(encoding="utf-8"))
        all_keys = _collect_all_dict_keys(wire_doc_t1)
        self.assertEqual(set(), all_keys & FORBIDDEN_WIRE_KEYS)

        # Wire JSON top-level conforms directly to LLDPQ schema v1 (`lldp_results`)
        expected_t1_epoch = datetime(2026, 11, 15, 10, 0, tzinfo=timezone.utc).timestamp()
        self.assertEqual(1, wire_doc_t1["schema_version"])
        self.assertEqual("lldp_results", wire_doc_t1["domain"])
        self.assertEqual("complete", wire_doc_t1["collection_status"])
        self.assertEqual(expected_t1_epoch, wire_doc_t1["generated_at"])
        self.assertEqual(2, wire_doc_t1["row_count"])
        self.assertEqual(2, len(wire_doc_t1["rows"]))

        # Alias-aware miswire classification: RackY-Leaf is an alias of leaf-y, so port mismatch (NOT wrong device)!
        rows_by_local = {r["local_device"]: r for r in wire_doc_t1["rows"]}
        self.assertEqual("SUCCESS", rows_by_local["leaf-a"]["status"])
        self.assertEqual("FAILED", rows_by_local["leaf-b"]["status"])
        self.assertTrue(
            rows_by_local["leaf-b"]["connection_health"].startswith("port mismatch:"),
            rows_by_local["leaf-b"]["connection_health"],
        )

        # Feed directly into locked CableTracker LldpqReportAdapter!
        engine_run = subprocess.run(
            [sys.executable, "-B", "-c", ENGINE_NORMALIZE_SNIPPET, str(CABLETRACKER_RUNNER), str(payload_t1)],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(0, engine_run.returncode, engine_run.stderr)
        normalized = json.loads(engine_run.stdout.strip().splitlines()[-1])
        self.assertEqual(2, len(normalized))

        # Run t2 (same link contents at a later minute): collection timestamp MUST advance!
        payload_t2 = self.base / "sync/eth-lldpq-t2.json"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc2 = analyzer.main([
                "--dot", str(dot),
                "--archive", str(t2_archive),
                "--inventory", str(inventory),
                "--device-aliases", str(aliases_csv),
                "--location-json", str(loc_json),
                "--output-dir", str(out_dir),
                "--payload-json", str(payload_t2),
            ])
        self.assertEqual(1, rc2)
        wire_doc_t2 = json.loads(payload_t2.read_text(encoding="utf-8"))
        expected_t2_epoch = datetime(2026, 11, 15, 10, 5, tzinfo=timezone.utc).timestamp()
        self.assertEqual(expected_t2_epoch, wire_doc_t2["generated_at"])
        self.assertGreater(wire_doc_t2["generated_at"], wire_doc_t1["generated_at"])

    def test_project_dot_auto_discovers_04_device_aliases_csv_when_output_dir_is_scratch(self) -> None:
        """`issue-tracker-sync` invokes `analyze_lldp.py` with project `--dot` and scratch `--output-dir`."""
        proj = self.base / "DAY0-Prepare/2099-sync-proj"
        (proj / "p2p-rules").mkdir(parents=True, exist_ok=True)
        (proj / "99-output-p2p").mkdir(parents=True, exist_ok=True)
        (proj / "p2p-rules/01-inventory.log").write_text("[Eth-SW]\nleaf-*\n", encoding="utf-8")
        (proj / "04-device-aliases.csv").write_text(
            "P2P Device Name,Alias\nleaf-z,SyncAlias-Z\n", encoding="utf-8"
        )
        dot = proj / "99-output-p2p/sync-lldpq.dot"
        dot.write_text('"leaf-a":"swp1" -- "leaf-z":"swp2"\n', encoding="utf-8")
        archive = self.base / "20261115-1400-prod.tar.gz"
        _write_eth_archive(
            archive,
            {
                "leaf-a.info": _nv_show_interface_bytes([("swp1", "up", "SyncAlias-Z", "swp2")]),
                "leaf-z.info": _nv_show_interface_bytes([("swp2", "up", "leaf-a", "swp1")]),
            },
        )
        scratch_work = self.base / "scratch-work"
        payload_out = scratch_work / "eth-lldpq.json"
        completed = subprocess.run(
            [
                sys.executable, "-B", str(ANALYZER_PATH),
                "--archive", str(archive),
                "--dot", str(dot),
                "--inventory", str(proj / "p2p-rules/01-inventory.log"),
                "--output-dir", str(scratch_work),
                "--payload-json", str(payload_out),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        doc = json.loads(payload_out.read_text(encoding="utf-8"))
        self.assertEqual(set(), _collect_all_dict_keys(doc) & FORBIDDEN_WIRE_KEYS)
        self.assertEqual("SUCCESS", doc["rows"][0]["status"])
        xlsx_rows = _read_sheet_rows(
            scratch_work / "20261115-1400-prod-ethernet-topology-validation.xlsx",
            "Matching_Links",
        )
        self.assertEqual("SyncAlias-Z", xlsx_rows[1][8])


class MutationFlipVerificationTests(unittest.TestCase):
    """Verify our assertions catch deliberate behavioral mutations (non-tautological guard)."""

    def test_mutation_flips_are_detected(self) -> None:
        builder = _load_module("wt3a_mut_builder", BUILDER_PATH)
        analyzer = _load_module("wt3a_mut_analyzer", ANALYZER_PATH)

        # 1) Mutation: leaking display column into wire payload must trip FORBIDDEN_WIRE_KEYS check
        mutated_wire = {
            "schema_version": 1,
            "domain": "lldp_results",
            "rows": [{"local_device": "leaf01", "su_pod": "SU1"}],
        }
        self.assertTrue(_collect_all_dict_keys(mutated_wire) & FORBIDDEN_WIRE_KEYS)
        mutated_wire_id = {
            "schema_version": 1,
            "domain": "lldp_results",
            "rows": [{"local_device": "leaf01", "ID": "100001"}],
        }
        self.assertTrue(_collect_all_dict_keys(mutated_wire_id) & FORBIDDEN_WIRE_KEYS)

        # 2) Mutation: building XLSX with wrong column count or wrong Summary status index
        with tempfile.TemporaryDirectory(prefix="wt3a-mut-") as tmp:
            out_xlsx = Path(tmp) / "mut.xlsx"
            sample_payload = {
                "metadata": {
                    "generated_local": "2026-11-15T10:00:00+00:00",
                    "expected_dot": "plan.dot",
                    "collection_archive": "cap.tar.gz",
                    "output": str(out_xlsx),
                    "collected_ethernet_switches": 2,
                },
                "p2p_links": [
                    {"left": {"device": "leaf01", "interface": "swp1"},
                     "right": {"device": "leaf02", "interface": "swp1"}, "line": 1}
                ],
                "interface_status": [],
                "matching_links": [{
                    "su_pod": "SU2",
                    "link_type": "SW-SW",
                    "status": "CONFIRMED_BOTH_SIDE",
                    "device_a": "leaf01",
                    "interface_a": "swp1",
                    "device_b": "leaf02",
                    "expected_dst_device_alias": "AliasLeaf2",
                    "interface_b": "swp1",
                    "detail": "ok",
                    "dot_line": 1,
                    "observation_a": {"admin": "up", "oper": "up", "remote_host": "leaf02", "remote_port": "swp1"},
                    "observation_b": {"admin": "up", "oper": "up", "remote_host": "leaf01", "remote_port": "swp1"},
                }],
                "miswired_links": [],
                "missing_links": [],
                "undefined_links": [{
                    "su_pod": "SU5",
                    "device_a": "leaf01",
                    "interface_a": "swp9",
                    "device_b": "rogue",
                    "interface_b": "eth0",
                    "detail": "unexpected",
                }],
                "warnings": [],
            }
            builder.build(sample_payload, out_xlsx)
            matching_rows = _read_sheet_rows(out_xlsx, "Matching_Links")
            undefined_rows = _read_sheet_rows(out_xlsx, "Undefined_Links")
            summary_rows = _read_sheet_rows(out_xlsx, "Summary")
            summary_map = {str(r[0]): r[1] for r in summary_rows[1:] if r}

            self.assertEqual(EXPECTED_RESULT_HEADERS, matching_rows[0])
            self.assertEqual(17, len(matching_rows[1]))
            self.assertEqual(("100001", "SU2", "CONFIRMED_BOTH_SIDE", "AliasLeaf2"),
                             (str(matching_rows[1][0]), matching_rows[1][1], matching_rows[1][3], matching_rows[1][8]))
            self.assertEqual(EXPECTED_UNDEFINED_HEADERS, undefined_rows[0])
            self.assertEqual(8, len(undefined_rows[1]))
            self.assertEqual("100002", str(undefined_rows[1][0]))
            self.assertEqual("SU5", undefined_rows[1][1])
            self.assertEqual(1, summary_map["CONFIRMED_BOTH_SIDE"])

            # Verify flipping result_rows back to 14 cols would immediately fail header/length parity
            with mock.patch.object(
                builder,
                "result_rows",
                side_effect=lambda items, display_ids: [[i["link_type"], i["status"]] for i in items],
            ):
                mut_xlsx = Path(tmp) / "mut-bad.xlsx"
                builder.build(sample_payload, mut_xlsx)
                bad_summary = {str(r[0]): r[1] for r in _read_sheet_rows(mut_xlsx, "Summary")[1:] if r}
                self.assertNotEqual(1, bad_summary["CONFIRMED_BOTH_SIDE"])

        # 3) Managed entrypoint helper rejects non-managed paths
        self.assertTrue(hasattr(analyzer, "is_managed_entrypoint"))
        self.assertFalse(analyzer.is_managed_entrypoint(ANALYZER_PATH))
        self.assertTrue(analyzer.is_managed_entrypoint(MANAGED_LINK_PATH))


if __name__ == "__main__":
    unittest.main()
