#!/usr/bin/env python3
"""Direct and multi-script workflow tests for v3.1.21 lane WT-21-2B (`#18`):
1. `.17 E1 RETENTION (N24)`: 168h (7-day) minimum archive retention calculation and rotation
   (`tools/collection_archive.py`, `ethernet/monitor/cron.sh`), keeping UI refresh decoupled.
2. `FB4/5-R2 + R4`: Immutable planned-devices binding in `collection.json` (plus durable status-dir
   copy when no archive is produced), startup-acknowledged background `post-collect.py` handoff
   before releasing `cron.lock` (Round 1 analysis blocked while Rounds 2 & 3 collect cleanly),
   fail-closed preservation on missing/corrupted/mismatched plan records, and single-publisher ETH
   status across normal, missing-DOT, analyzer-error, worker-context, and all-failed paths.
3. Shared 5-State Status Table (`R2` + `.17 E4`) in `monitor/issue-tracker/switch-status.py`:
   unselected+history, unselected+no-history (`MISSING`), selected+OK (`Online`),
   selected+failed+prior-success (`Offline`), selected+failed+never-succeeded (`MISSING`).
4. `FB4/5-R3`: Consumer dual defense in `monitor/tools/alias_extractor.py::is_complete_eth_snapshot`
   and `ethernet/monitor/post-collect.py` (subset/partial/count-mismatch/missing-plan rejection,
   preserving official full-network `latest-b.json` and writing separate diagnostic receipts so
   auto and manual `issue-tracker-sync.py` reject incomplete/subset rounds).
5. `FB4/5-R7`: `switch-status.py::write_bundle_documents` shared `bundle_generation` stamp,
   2nd-`os.replace` rollback from in-memory prior bytes, first-run empty unlink rollback, and
   reader refusal with clear recompute guidance on torn generation stamps.
"""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

COLLECTION_ARCHIVE = ROOT / "tools/collection_archive.py"
CRON_SH = ROOT / "ethernet/monitor/cron.sh"
COLLECTOR_PY = ROOT / "monitor/collector-cron.py"
ETH_POST_COLLECT = ROOT / "ethernet/monitor/post-collect.py"
SWITCH_STATUS = ROOT / "monitor/issue-tracker/switch-status.py"
ISSUE_TRACKER_SYNC = ROOT / "monitor/issue-tracker/issue-tracker-sync.py"
PINNED_PATH = 'export PATH="${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n'
SEP = "#" * 60


def _load_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _write_exec(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def _section(command: str, output: str) -> str:
    return f"{SEP}\n# Execute Command: {command}\n{SEP}\n{output}\n"


def _eth_info_text(
    host: str,
    *,
    serial: str = "SER-ETH-0001",
    mgmt_mac: str = "02:00:00:00:00:11",
    version: str = "5.18.0",
    health: str = "OK",
    psus: tuple[tuple[str, str], ...] = (("PSU1", "ok"), ("PSU2", "ok")),
    peers: tuple[tuple[str, str, str, str], ...] = (("swp1", "up", "leaf02", "swp1"),),
    collect_time: str = "2026-12-18 01:00:00",
) -> str:
    inv_lines = [
        "Component  HW Version  Model  Serial  State  Type",
        "---------  ----------  -----  ------  -----  ----",
    ]
    inv_lines.extend(f"{name}  A1  M1  S1  {st}  psu" for name, st in psus)
    inv_lines.append("FAN1/1  A1  M2  S2  ok  fan")
    temp_lines = [
        "Name  Cur Temp (C)  Crit Temp  Max Temp  Min Temp  State",
        "----  ------------  ---------  --------  --------  -----",
        "Asic-Temp-Sensor  55  105  95  5  ok",
    ]
    iface_header = (
        f"{'Interface':<14}{'Admin Status':<14}{'Oper Status':<14}"
        f"{'Speed':<10}{'MTU':<8}{'Type':<10}{'Remote Host':<24}{'Remote Port':<16}{'Summary':<12}"
    )
    iface_sep = (
        f"{'-' * 12:<14}{'-' * 12:<14}{'-' * 12:<14}"
        f"{'-' * 8:<10}{'-' * 6:<8}{'-' * 8:<10}{'-' * 22:<24}{'-' * 14:<16}{'-' * 10:<12}"
    )
    iface_rows = [iface_header, iface_sep]
    for port, oper, rhost, rport in peers:
        iface_rows.append(
            f"{port:<14}{'up':<14}{oper:<14}{'100G':<10}{'9216':<8}{'swp':<10}{rhost:<24}{rport:<16}{'ok':<12}"
        )
    return (
        f"Device: {host}\n"
        f"Switch Type: ETH (SN5600)\n"
        f"Collect Time: {collect_time}\n"
        + _section(
            "nv show platform",
            f"serial-number  {serial}\nsystem-type    SN5600\nsoftware       Cumulus Linux {version}\nmgmt-mac       {mgmt_mac}",
        )
        + _section("ip -br link", f"eth0             UP             {mgmt_mac} <BROADCAST,MULTICAST,UP,LOWER_UP>")
        + _section("nv show platform inventory", "\n".join(inv_lines))
        + _section("nv show platform environment temperature", "\n".join(temp_lines))
        + _section("nv show system health", f"status      {health}\nstatus-led  green")
        + _section("nv show interface", "\n".join(iface_rows))
        + "# Collect complete\n"
    )


def _make_tar_gz(target: Path, members: dict[str, bytes], *, top_dir: str | None = None) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    prefix = f"{top_dir}/" if top_dir else ""
    with tarfile.open(target, "w:gz") as tf:
        for name, payload in members.items():
            info = tarfile.TarInfo(f"{prefix}{name}")
            info.size = len(payload)
            info.mtime = 1797555600
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(payload))
    return target


def _make_p2p_workbook(path: Path, eth_links: list[tuple[str, str, str, str]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "TAN-Links"
    ws.append(["Source", "", "Dest", ""])
    ws.append(["Name", "Port", "Name", "Port"])
    for src_d, src_p, dst_d, dst_p in eth_links:
        ws.append([src_d, src_p, dst_d, dst_p])
    wb.save(path)
    wb.close()
    return path


class Retention168hDirectAndWorkflowTests(unittest.TestCase):
    """Deliverable 1: `.17 E1 RETENTION (N24)` 168h archive retention & UI refresh isolation."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="v3121-ret168-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.archive_mod = _load_module("v3121_collection_archive_test", COLLECTION_ARCHIVE)

    def test_168h_retention_calculation_scales_with_collection_interval_and_ignores_ui_refresh(self) -> None:
        # 15-min interval -> 168*60/15 = 672 baseline snapshots + safety margin, cleanly bounded.
        plan_15 = self.archive_mod.calculate_168h_retention(collection_interval_minutes=15)
        self.assertEqual(168, plan_15["baseline_hours"])
        self.assertEqual(15, plan_15["collection_interval_minutes"])
        self.assertEqual(672, plan_15["baseline_snapshots"])
        self.assertGreater(plan_15["safety_margin"], 0)
        self.assertGreaterEqual(plan_15["min_snapshots"], 672 + plan_15["safety_margin"])
        self.assertLessEqual(plan_15["min_snapshots"], plan_15["max_snapshots"])
        self.assertGreaterEqual(plan_15["retain_days"], 8)

        # 10-min continuous collection minimum -> >= 1008 + safety margin.
        plan_10 = self.archive_mod.calculate_168h_retention(collection_interval_minutes=10)
        self.assertEqual(1008, plan_10["baseline_snapshots"])
        self.assertGreaterEqual(plan_10["min_snapshots"], 1008 + plan_10["safety_margin"])

        # UI refresh interval (e.g. Link page 1m, 10m, 60m) MUST NEVER alter retention calculation!
        for ui_minutes in (1, 5, 10, 30, 60):
            with self.subTest(ui_refresh_minutes=ui_minutes):
                with_ui = self.archive_mod.calculate_168h_retention(
                    collection_interval_minutes=15,
                    ui_refresh_minutes=ui_minutes,
                )
                self.assertEqual(plan_15, with_ui)

        # Capacity ceiling bounds extreme intervals cleanly; invalid intervals fail closed.
        capped = self.archive_mod.calculate_168h_retention(
            collection_interval_minutes=1,
            max_snapshots_cap=1500,
        )
        self.assertEqual(1500, capped["min_snapshots"])
        for invalid in (0, -15, True, False):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.archive_mod.calculate_168h_retention(collection_interval_minutes=invalid)  # type: ignore[arg-type]

        # Configured continuous-collection status JSON is respected only when enabled=True.
        fake_http = self.base / "http-root"
        status_file = fake_http / "monitor/status/continuous-collection.status.json"
        status_file.parent.mkdir(parents=True)
        status_file.write_text(
            json.dumps({"state": "scheduled", "enabled": True, "interval_minutes": 20, "ui_refresh_minutes": 1}),
            encoding="utf-8",
        )
        from_worker = self.archive_mod.calculate_168h_retention(http_root=fake_http)
        self.assertEqual(20, from_worker["collection_interval_minutes"])
        self.assertEqual(504, from_worker["baseline_snapshots"])

    def test_default_rotation_retains_full_168h_across_utc_day_boundary_and_caps_loose_csvs(self) -> None:
        # At 23:45 UTC on Dec 18, t - 168h is 2026-12-11 23:45 UTC (date prefix 20261211).
        # Old RETAIN_DAYS=3 (and even naive RETAIN_DAYS=7, cutoff=2026-12-11 23:45 > 2026-12-11 00:00!)
        # would prematurely delete 20261211 snapshots. Default RETAIN_DAYS>=8 retains all of 20261211!
        fixed_now = datetime(2026, 12, 18, 23, 45, tzinfo=timezone.utc)
        spx_dir = self.base / "spx-link"
        spx_dir.mkdir()

        for days_ago in (0, 1, 3, 6, 7, 9):
            dt = fixed_now - timedelta(days=days_ago)
            stamp = dt.strftime("%Y%m%d-%H%M")
            (spx_dir / f"{stamp}.csv").write_text(f"port,err\nswp1,{days_ago}\n", encoding="utf-8")
            (spx_dir / f"{stamp}.tar.gz").write_bytes(f"tar-{days_ago}".encode("utf-8"))

        lines = self.archive_mod.archive_directory(spx_dir, now=fixed_now)
        remaining = {p.name for p in spx_dir.iterdir()}

        # Exact 168h (7 days ago = 20261211-2345) CSV stays loose and daily bundle is preserved!
        self.assertIn("20261211-2345.csv", remaining, lines)
        self.assertIn("20261211-daily.tar.gz", remaining, lines)
        self.assertIn("20261218-2345.csv", remaining, lines)
        self.assertIn("20261218-2345.tar.gz", remaining, lines)
        # 9 days ago (20261209, > 8 days) is expired and removed!
        self.assertNotIn("20261209-2345.csv", remaining, lines)
        self.assertNotIn("20261209-daily.tar.gz", remaining, lines)

        # Verify capacity bound prunes oldest excess loose CSVs while keeping newest `max_loose_csvs`.
        burst_dir = self.base / "burst-link"
        burst_dir.mkdir()
        for idx in range(12):
            stamp = f"20261218-10{idx:02d}"
            (burst_dir / f"{stamp}.csv").write_text(f"idx={idx}\n", encoding="utf-8")
        cap_lines = self.archive_mod.archive_directory(burst_dir, now=fixed_now, max_loose_csvs=8)
        kept_csvs = sorted(p.name for p in burst_dir.glob("*.csv"))
        self.assertEqual(8, len(kept_csvs), cap_lines)
        self.assertEqual("20261218-1004.csv", kept_csvs[0])
        self.assertEqual("20261218-1011.csv", kept_csvs[-1])

        # Verify collector-cron.py declares RETAIN_DAYS = 8 (>=8 for 168h) and passes it to collection_archive.py.
        cron_src = COLLECTOR_PY.read_text(encoding="utf-8")
        self.assertIn("RETAIN_DAYS = 8", cron_src)


class FiveStateStatusAndR7BundleRollbackTests(unittest.TestCase):
    """Deliverables 3 & 5: Shared 5-state status table (`R2` + `.17 E4`) & `R7` rollback/stamps."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="v3121-5state-r7-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.project = self.base / "DAY0-Prepare/site-five"
        self.output = self.project / "99-output-monitor"
        for sub in ("ethernet/eth-info", "ethernet/eth-status", "ethernet/issue-tracker"):
            (self.output / sub).mkdir(parents=True)
        (self.project / "01-global.yaml").write_text(
            "common:\n  mgmt:\n    timezone: Etc/UTC\n",
            encoding="utf-8",
        )
        self.sw_mod = _load_module("v3121_switch_status_test", SWITCH_STATUS)

    def _run_switch_status(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(SWITCH_STATUS), "--project-dir", str(self.project), *args],
            capture_output=True,
            text=True,
            timeout=60,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )

    def test_shared_five_state_table_covers_all_five_rows_and_preserves_unselected_timestamps(self) -> None:
        # 6 switches in CSV to exercise all 5 states + prior-Offline unselected preservation:
        # leaf-01: Round 1 Online -> Round 2 Unselected (Row 1a: stays Online, 01:00 timestamp kept)
        # leaf-02: Round 1 Online -> Round 1b Offline -> Round 2 Unselected (Row 1b: stays Offline, 01:30 attempt & 01:00 success kept)
        # leaf-03: Round 1 Unselected -> Round 2 Unselected (Row 2: MISSING, zero fabricated failure)
        # leaf-04: Round 2 Selected + collected OK (Row 3: Online, healthy=False when PSU2=fail)
        # leaf-05: Round 1 Online -> Round 2 Selected + failed (Row 4: Offline, retains 01:00 last_success_at)
        # leaf-06: Never succeeded -> Round 2 Selected + failed (Row 5: MISSING, last_success_at=None)
        csv_lines = [
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac",
            "leaf-01,eth,tan-leaf,192.0.2.11,24,192.0.2.254,02:00:00:00:00:01",
            "leaf-02,eth,tan-leaf,192.0.2.12,24,192.0.2.254,02:00:00:00:00:02",
            "leaf-03,eth,tan-leaf,192.0.2.13,24,192.0.2.254,02:00:00:00:00:03",
            "leaf-04,eth,tan-leaf,192.0.2.14,24,192.0.2.254,02:00:00:00:00:04",
            "leaf-05,eth,tan-leaf,192.0.2.15,24,192.0.2.254,02:00:00:00:00:05",
            "leaf-06,eth,tan-leaf,192.0.2.16,24,192.0.2.254,02:00:00:00:00:06",
        ]
        (self.project / "02-devices_config.csv").write_text("\n".join(csv_lines) + "\n", encoding="utf-8")

        # Round 1 (01:00Z): plan leaf-01, leaf-02, leaf-05 (all 3 succeed); leaf-03, leaf-04, leaf-06 unselected.
        t1 = _make_tar_gz(
            self.output / "ethernet/eth-info/20261218-0100-prod.tar.gz",
            {
                "collection.json": json.dumps({"schema_version": 1, "environment": "prod", "device_count": 3}).encode("utf-8"),
                "leaf-01.info": _eth_info_text("leaf-01", serial="SN-01", mgmt_mac="02:00:00:00:00:01").encode("utf-8"),
                "leaf-02.info": _eth_info_text("leaf-02", serial="SN-02", mgmt_mac="02:00:00:00:00:02").encode("utf-8"),
                "leaf-05.info": _eth_info_text("leaf-05", serial="SN-05", mgmt_mac="02:00:00:00:00:05").encode("utf-8"),
            },
            top_dir="20261218-0100-prod",
        )
        p1 = self.base / "plan1.txt"
        p1.write_text("leaf-01\nleaf-02\nleaf-05\n", encoding="utf-8")
        r1 = self._run_switch_status("--type", "eth", "--archive", str(t1), "--planned", str(p1))
        self.assertEqual(0, r1.returncode, r1.stdout + r1.stderr)

        # Round 1b (01:30Z): plan ONLY leaf-02, and leaf-02 fails (--no-archive) -> leaf-02 becomes Offline at 01:30Z.
        t1b = _make_tar_gz(
            self.output / "ethernet/eth-info/20261218-0130-prod.tar.gz",
            {
                "collection.json": json.dumps({"schema_version": 1, "environment": "prod", "device_count": 1}).encode("utf-8"),
                "leaf-01.info": _eth_info_text("leaf-01", serial="SN-01", mgmt_mac="02:00:00:00:00:01").encode("utf-8"),
            },
            top_dir="20261218-0130-prod",
        )
        p1b = self.base / "plan1b.txt"
        p1b.write_text("leaf-01\nleaf-02\n", encoding="utf-8")
        r1b = self._run_switch_status("--type", "eth", "--archive", str(t1b), "--planned", str(p1b))
        self.assertEqual(0, r1b.returncode, r1b.stdout + r1b.stderr)

        # Round 2 (02:00Z): plan ONLY leaf-04 (PSU2=fail, collected OK), leaf-05 (fails), leaf-06 (fails).
        # Unselected: leaf-01 (prior Online @ 01:30Z), leaf-02 (prior Offline @ 01:30Z), leaf-03 (no history).
        t2 = _make_tar_gz(
            self.output / "ethernet/eth-info/20261218-0200-prod.tar.gz",
            {
                "collection.json": json.dumps({"schema_version": 1, "environment": "prod", "device_count": 1}).encode("utf-8"),
                "leaf-04.info": _eth_info_text(
                    "leaf-04",
                    serial="SN-04",
                    mgmt_mac="02:00:00:00:00:04",
                    psus=(("PSU1", "ok"), ("PSU2", "fail")),
                ).encode("utf-8"),
            },
            top_dir="20261218-0200-prod",
        )
        p2 = self.base / "plan2.json"
        p2.write_text(
            json.dumps({
                "schema": "eth-collection-plan-v1",
                "environment": "prod",
                "planned_devices": ["leaf-04", "leaf-05", "leaf-06"],
                "planned_count": 3,
            }),
            encoding="utf-8",
        )
        r2 = self._run_switch_status("--type", "eth", "--archive", str(t2), "--planned", str(p2))
        self.assertEqual(0, r2.returncode, r2.stdout + r2.stderr)

        hist = json.loads((self.output / "ethernet/eth-status/eth-device-status.json").read_text(encoding="utf-8"))
        issues_doc = json.loads((self.output / "ethernet/issue-tracker/eth-switch-status.json").read_text(encoding="utf-8"))
        by_host = {d["hostname"]: d for d in hist["devices"]}

        # Shared generation stamp across the pair!
        self.assertTrue(hist.get("bundle_generation"))
        self.assertEqual(hist["bundle_generation"], issues_doc.get("bundle_generation"))

        # 1a) Unselected + prior Online -> Online, 01:30Z preserved, NO new Offline!
        self.assertEqual("Online", by_host["leaf-01"]["status"])
        self.assertEqual("Online", by_host["leaf-01"]["display_status"])
        self.assertEqual("2026-12-18T01:30:00Z", by_host["leaf-01"]["last_success_at"])
        self.assertEqual("2026-12-18T01:30:00Z", by_host["leaf-01"]["current_attempt"]["timestamp"])
        self.assertEqual([], by_host["leaf-01"]["issues"])
        self.assertTrue(by_host["leaf-01"]["carried"])

        # 1b) Unselected + prior Offline -> stays Offline, 01:00Z success & 01:30Z attempt preserved!
        self.assertEqual("Offline", by_host["leaf-02"]["status"])
        self.assertEqual("Offline", by_host["leaf-02"]["display_status"])
        self.assertEqual("2026-12-18T01:00:00Z", by_host["leaf-02"]["last_success_at"])
        self.assertEqual("2026-12-18T01:30:00Z", by_host["leaf-02"]["current_attempt"]["timestamp"])
        self.assertTrue(by_host["leaf-02"]["carried"])

        # 2) Unselected + no history -> MISSING, no fabricated failure or issue row!
        self.assertEqual("MISSING", by_host["leaf-03"]["status"])
        self.assertEqual("MISSING", by_host["leaf-03"]["display_status"])
        self.assertIsNone(by_host["leaf-03"]["last_success_at"])
        self.assertIsNone(by_host["leaf-03"]["current_attempt"]["timestamp"])
        self.assertEqual([], by_host["leaf-03"]["issues"])
        self.assertFalse(by_host["leaf-03"]["carried"])

        # 3) Selected + collected OK -> Online (with PSU2 health problem assessed)!
        self.assertEqual("Online", by_host["leaf-04"]["status"])
        self.assertEqual("Online", by_host["leaf-04"]["display_status"])
        self.assertEqual("2026-12-18T02:00:00Z", by_host["leaf-04"]["last_success_at"])
        self.assertFalse(by_host["leaf-04"]["healthy"])
        self.assertEqual(1, len(by_host["leaf-04"]["issues"]))

        # 4) Selected + failed + had prior success -> Offline, retaining 01:00Z last_success_at!
        self.assertEqual("Offline", by_host["leaf-05"]["status"])
        self.assertEqual("Offline", by_host["leaf-05"]["display_status"])
        self.assertEqual("2026-12-18T01:00:00Z", by_host["leaf-05"]["last_success_at"])
        self.assertEqual("2026-12-18T02:00:00Z", by_host["leaf-05"]["current_attempt"]["timestamp"])

        # 5) Selected + failed + never succeeded -> MISSING!
        self.assertEqual("MISSING", by_host["leaf-06"]["status"])
        self.assertEqual("MISSING", by_host["leaf-06"]["display_status"])
        self.assertIsNone(by_host["leaf-06"]["last_success_at"])
        self.assertEqual("2026-12-18T02:00:00Z", by_host["leaf-06"]["current_attempt"]["timestamp"])

        # Issue Tracker rows contain ONLY leaf-02 (carried Offline), leaf-04 (PSU2), leaf-05 (Offline), leaf-06 (Not collected);
        # NEVER leaf-01 or leaf-03!
        self.assertEqual(
            ["leaf-02", "leaf-04", "leaf-05", "leaf-06"],
            [row["Host Name"] for row in issues_doc["rows"]],
        )

    def test_r7_second_replace_rollback_first_run_unlink_and_generation_mismatch_refusal(self) -> None:
        hist_dest = self.output / "ethernet/eth-status/eth-device-status.json"
        issue_dest = self.output / "ethernet/issue-tracker/eth-switch-status.json"

        # Case 1: First-time run (neither file exists) -> 2nd os.replace fails -> 1st file is unlinked!
        real_replace = os.replace

        def fail_second_replace_initial(src, dst):
            if Path(dst) == issue_dest:
                raise OSError("simulated ENOSPC on 2nd os.replace (initial)")
            return real_replace(src, dst)

        with mock.patch("os.replace", side_effect=fail_second_replace_initial):
            with self.assertRaises(OSError):
                self.sw_mod.write_bundle_documents(
                    {"schema": "switch-device-history-v1", "devices": []},
                    hist_dest,
                    {"schema": "switch-status-v1", "rows": [], "devices": []},
                    issue_dest,
                )
        self.assertFalse(hist_dest.exists(), "1st file must be unlinked on initial-run 2nd-replace failure")
        self.assertFalse(issue_dest.exists())
        self.assertEqual([], list(hist_dest.parent.iterdir()))
        self.assertEqual([], list(issue_dest.parent.iterdir()))

        # Seed coherent Generation 1 on disk.
        self.sw_mod.write_bundle_documents(
            {
                "schema": "switch-device-history-v1",
                "project": "site-five",
                "network": "ethernet",
                "device_type": "eth",
                "environment": "prod",
                "devices": [],
            },
            hist_dest,
            {
                "schema": "switch-status-v1",
                "device_type": "eth",
                "network": "ethernet",
                "rows": [],
                "devices": [],
            },
            issue_dest,
            bundle_generation="gen-001",
        )
        gen1_hist_bytes = hist_dest.read_bytes()
        gen1_issue_bytes = issue_dest.read_bytes()
        coh_hist, coh_issue = self.sw_mod.read_coherent_bundle(self.project, "eth")
        self.assertEqual("gen-001", coh_hist["bundle_generation"])
        self.assertEqual("gen-001", coh_issue["bundle_generation"])

        # Case 2: Existing Generation 1 -> Generation 2 fails on 2nd os.replace -> hist_dest restored byte-for-byte!
        saw_hist_replaced_to_gen2 = {"observed": False}

        def fail_second_replace_existing(src, dst):
            if Path(dst) == issue_dest:
                # At this instant hist_dest was already replaced with gen-002!
                current_hist = json.loads(hist_dest.read_text(encoding="utf-8"))
                saw_hist_replaced_to_gen2["observed"] = current_hist.get("bundle_generation") == "gen-002"
                raise OSError("simulated EIO on 2nd os.replace")
            return real_replace(src, dst)

        with mock.patch("os.replace", side_effect=fail_second_replace_existing):
            with self.assertRaises(OSError):
                self.sw_mod.write_bundle_documents(
                    {
                        "schema": "switch-device-history-v1",
                        "project": "site-five",
                        "network": "ethernet",
                        "device_type": "eth",
                        "environment": "prod",
                        "devices": [{"hostname": "leaf-01"}],
                    },
                    hist_dest,
                    {
                        "schema": "switch-status-v1",
                        "device_type": "eth",
                        "network": "ethernet",
                        "rows": [{"Host Name": "leaf-01"}],
                        "devices": [{"hostname": "leaf-01"}],
                    },
                    issue_dest,
                    bundle_generation="gen-002",
                )
        self.assertTrue(saw_hist_replaced_to_gen2["observed"])
        self.assertEqual(gen1_hist_bytes, hist_dest.read_bytes(), "hist_dest must roll back to exact Gen 1 bytes")
        self.assertEqual(gen1_issue_bytes, issue_dest.read_bytes())
        self.assertEqual(["eth-device-status.json"], [p.name for p in hist_dest.parent.iterdir()])
        self.assertEqual(["eth-switch-status.json"], [p.name for p in issue_dest.parent.iterdir()])

        # Case 3: Simulated SIGKILL between 1st and 2nd replace (torn generations on disk):
        # Reader refuses consumption with clear recompute message, partial --planned refuses carry-over,
        # and full recompute heals both files to a new coherent generation!
        torn_hist = json.loads(gen1_hist_bytes.decode("utf-8"))
        torn_hist["bundle_generation"] = "gen-torn-999"
        hist_dest.write_text(json.dumps(torn_hist, indent=1) + "\n", encoding="utf-8")

        with self.assertRaises(self.sw_mod.BundleGenerationMismatchError) as ctx:
            self.sw_mod.read_coherent_bundle(self.project, "eth")
        self.assertIn("recompute", str(ctx.exception).casefold())
        self.assertIn("switch-status.py", str(ctx.exception))

        (self.project / "02-devices_config.csv").write_text(
            "hostname,type,template,eth0_ip,eth0_mac\nleaf-01,eth,tan-leaf,192.0.2.11,02:00:00:00:00:01\n",
            encoding="utf-8",
        )
        heal_tar = _make_tar_gz(
            self.output / "ethernet/eth-info/20261218-0300-prod.tar.gz",
            {
                "collection.json": json.dumps({"schema_version": 1, "environment": "prod", "device_count": 1}).encode("utf-8"),
                "leaf-01.info": _eth_info_text("leaf-01", serial="SN-01", mgmt_mac="02:00:00:00:00:01").encode("utf-8"),
            },
            top_dir="20261218-0300-prod",
        )
        p_sub = self.base / "sub.txt"
        p_sub.write_text("leaf-01\n", encoding="utf-8")
        torn_partial = self._run_switch_status("--type", "eth", "--archive", str(heal_tar), "--planned", str(p_sub))
        self.assertEqual(2, torn_partial.returncode)
        self.assertIn("recompute", (torn_partial.stdout + torn_partial.stderr).casefold())

        healed = self._run_switch_status("--type", "eth", "--archive", str(heal_tar))
        self.assertEqual(0, healed.returncode, healed.stdout + healed.stderr)
        h_after, i_after = self.sw_mod.read_coherent_bundle(self.project, "eth")
        self.assertEqual(h_after["bundle_generation"], i_after["bundle_generation"])
        self.assertNotEqual("gen-torn-999", h_after["bundle_generation"])


class R3AliasExtractorDualDefenseTests(unittest.TestCase):
    """Deliverable 4: `FB4/5-R3` `alias_extractor.py::is_complete_eth_snapshot` dual defense."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="v3121-r3-alias-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def test_is_complete_eth_snapshot_rejects_subset_partial_count_mismatch_and_missing_plan(self) -> None:
        from monitor.tools import alias_extractor

        p2p_path = _make_p2p_workbook(
            self.base / "site.xlsx",
            eth_links=[
                ("leaf01", "swp1", "gpu-node01", "eth0"),
                ("leaf02", "swp1", "gpu-node02", "eth0"),
            ],
        )
        devices_csv = self.base / "02-devices_config.csv"
        devices_csv.write_text(
            "hostname,type,eth0_ip\nleaf01,eth,192.0.2.11\nleaf02,eth,192.0.2.12\n",
            encoding="utf-8",
        )
        aliases_file = self.base / "04-device-aliases.csv"
        manual_bytes = b"P2P Device Name,Alias\ngpu-node99,MANUAL-NODE99\n"
        aliases_file.write_bytes(manual_bytes)

        info1 = _eth_info_text("leaf01", peers=(("swp1", "up", "SITE01-gpu-node01", "eth0"),)).encode("utf-8")
        info2 = _eth_info_text("leaf02", peers=(("swp1", "up", "SITE01-gpu-node02", "eth0"),)).encode("utf-8")

        invalid_cases = [
            (
                "subset_1_of_1",
                {
                    "schema_version": 1,
                    "environment": "prod",
                    "subset": True,
                    "partial": False,
                    "planned_devices": ["leaf01"],
                    "planned_count": 1,
                    "device_count": 1,
                    "failed_count": 0,
                },
                {"leaf01.info": info1},
                "subset",
            ),
            (
                "partial_flag_true",
                {
                    "schema_version": 1,
                    "environment": "prod",
                    "subset": False,
                    "partial": True,
                    "planned_devices": ["leaf01", "leaf02"],
                    "planned_count": 2,
                    "device_count": 1,
                    "failed_count": 1,
                },
                {"leaf01.info": info1},
                "partial",
            ),
            (
                "failed_count_nonzero",
                {
                    "schema_version": 1,
                    "environment": "prod",
                    "subset": False,
                    "partial": False,
                    "planned_devices": ["leaf01", "leaf02"],
                    "planned_count": 2,
                    "device_count": 1,
                    "failed_count": 1,
                },
                {"leaf01.info": info1},
                "partial",
            ),
            (
                "inconsistent_counts_2_vs_1",
                {
                    "schema_version": 1,
                    "environment": "prod",
                    "subset": False,
                    "partial": False,
                    "planned_devices": ["leaf01", "leaf02"],
                    "planned_count": 2,
                    "device_count": 2,
                    "failed_count": 0,
                },
                {"leaf01.info": info1},
                "inconsistent",
            ),
            (
                "missing_planned_devices_list",
                {
                    "schema_version": 1,
                    "environment": "prod",
                    "subset": False,
                    "partial": False,
                    "planned_count": 1,
                    "device_count": 1,
                    "failed_count": 0,
                },
                {"leaf01.info": info1},
                "missing_planned",
            ),
            (
                "stripped_collection_json_missing_plan_and_count",
                {"schema_version": 1, "environment": "prod"},
                {"leaf01.info": info1},
                "missing",
            ),
        ]

        for label, meta, info_map, expected_reason_substr in invalid_cases:
            with self.subTest(case=label):
                tar_path = _make_tar_gz(
                    self.base / f"{label}.tar.gz",
                    {"collection.json": json.dumps(meta).encode("utf-8"), **info_map},
                )
                ok, reason = alias_extractor.is_complete_eth_snapshot(tar_path)
                self.assertFalse(ok, f"{label} should be rejected, got ok with reason={reason}")
                self.assertIn(expected_reason_substr, reason)

                ext = alias_extractor.extract_auto_aliases(
                    aliases_path=aliases_file,
                    snapshot_path=tar_path,
                    network="eth",
                    p2p_path=p2p_path,
                    devices_csv_path=devices_csv,
                )
                self.assertTrue(ext.skipped_partial)
                self.assertFalse(ext.updated)
                self.assertEqual(manual_bytes, aliases_file.read_bytes())

        # Also test require_plan=True when collection.json is completely absent!
        no_meta_tar = _make_tar_gz(self.base / "no-meta.tar.gz", {"leaf01.info": info1, "leaf02.info": info2})
        ok_req, reason_req = alias_extractor.is_complete_eth_snapshot(no_meta_tar, require_plan=True)
        self.assertFalse(ok_req)
        self.assertIn("missing", reason_req)

        # Valid full 2/2 snapshot succeeds and updates auto-aliases while keeping manual prefix intact!
        full_tar = _make_tar_gz(
            self.base / "20261218-0400-prod.tar.gz",
            {
                "collection.json": json.dumps({
                    "schema_version": 1,
                    "plan_schema_version": 1,
                    "environment": "prod",
                    "scope": "prod",
                    "subset": False,
                    "partial": False,
                    "planned_devices": ["leaf01", "leaf02"],
                    "planned_count": 2,
                    "device_count": 2,
                    "failed_count": 0,
                }).encode("utf-8"),
                "leaf01.info": info1,
                "leaf02.info": info2,
            },
        )
        ok_full, reason_full = alias_extractor.is_complete_eth_snapshot(full_tar, require_plan=True)
        self.assertTrue(ok_full, reason_full)
        ext_full = alias_extractor.extract_auto_aliases(
            aliases_path=aliases_file,
            snapshot_path=full_tar,
            network="eth",
            p2p_path=p2p_path,
            devices_csv_path=devices_csv,
        )
        self.assertTrue(ext_full.updated)
        self.assertFalse(ext_full.skipped_partial)
        self.assertTrue(aliases_file.read_bytes().startswith(manual_bytes))


class MultiScriptCronPostCollectStatusSyncWorkflowTests(unittest.TestCase):
    """End-to-end multi-script workflow across real `cron.sh` + `post-collect.py` + `switch-status.py`
    + `alias_extractor.py` + `issue-tracker-sync.py` covering `R2`, `R3`, and `R4`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="v3121-wf-r234-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.root = self._stage_full_eth_tree(self.base)

    def _stage_full_eth_tree(self, base: Path) -> Path:
        root = base / "http"
        bin_dir = base / "bin"
        tmp_dir = base / "tmp"
        tmp_dir.mkdir(parents=True, mode=0o700)
        tmp_dir.chmod(0o700)
        bin_dir.mkdir(parents=True)

        # Fake `date` controlled via FAKE_UTC_EPOCH so consecutive rounds get distinct UTC minutes!
        _write_exec(
            bin_dir / "date",
            f"#!{sys.executable}\n"
            "from datetime import datetime, timezone\n"
            "import os, subprocess, sys\n"
            "ep = os.environ.get('FAKE_UTC_EPOCH')\n"
            "if ep:\n"
            "    dt = datetime.fromtimestamp(int(ep), tz=timezone.utc)\n"
            "    args = [a for a in sys.argv[1:] if a != '-u']\n"
            "    if args == ['-Iseconds']:\n"
            "        print(dt.isoformat(timespec='seconds'))\n"
            "        sys.exit(0)\n"
            "    if len(args) == 1 and args[0].startswith('+'):\n"
            "        print(dt.strftime(args[0][1:]))\n"
            "        sys.exit(0)\n"
            "os.execv('/bin/date', ['/bin/date', *sys.argv[1:]])\n",
        )
        template = shlex.quote(str(tmp_dir / "cron-tmp.XXXXXXXXXX"))
        _write_exec(
            bin_dir / "mktemp",
            "#!/bin/sh\n"
            f'if [ "$#" -eq 0 ]; then set -- {template}; fi\n'
            'exec /usr/bin/mktemp "$@"\n',
        )
        _write_exec(bin_dir / "python3", f"#!/bin/sh\nexec {shlex.quote(sys.executable)} \"$@\"\n")
        _write_exec(bin_dir / "sleep", "#!/bin/sh\nexit 0\n")
        _write_exec(
            bin_dir / "flock",
            f"#!{sys.executable}\n"
            "import fcntl, os, sys, time\n"
            "args = sys.argv[1:]\n"
            "shared = '-s' in args\n"
            "nonblock = '-n' in args\n"
            "wait_sec = 0.0\n"
            "if '-w' in args:\n"
            "    wait_sec = float(args[args.index('-w') + 1])\n"
            "fd = int(args[-1])\n"
            "op = fcntl.LOCK_SH if shared else fcntl.LOCK_EX\n"
            "deadline = time.monotonic() + wait_sec\n"
            "while True:\n"
            "    try:\n"
            "        fcntl.flock(fd, op | fcntl.LOCK_NB)\n"
            "        sys.exit(0)\n"
            "    except BlockingIOError:\n"
            "        if nonblock or time.monotonic() >= deadline:\n"
            "            sys.exit(1)\n"
            "        time.sleep(0.02)\n",
        )

        # Fake SSH/SCP serving deterministic Cumulus `.info` files per target IP, with FAKE_DOWN_IPS support!
        _write_exec(
            bin_dir / "ssh",
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "down = set((os.environ.get('FAKE_DOWN_IPS') or '').split(',')) - {''}\n"
            "target = next((a.split('@', 1)[1] for a in sys.argv[1:] if '@' in a), '')\n"
            "if target in down:\n"
            "    print('ssh: connect to host ' + target + ' port 22: Connection timed out', file=sys.stderr)\n"
            "    sys.exit(255)\n"
            "remote = sys.argv[-1]\n"
            "hosts = json.loads(os.environ['FAKE_SWITCH_MAP'])\n"
            "info = hosts.get(target, {})\n"
            "if 'actual_raw=' in remote:\n"
            "    expected_mac = info.get('mac_plain', '')\n"
            "    sys.exit(0)\n"
            "sys.exit(0)\n",
        )
        _write_exec(
            bin_dir / "scp",
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "down = set((os.environ.get('FAKE_DOWN_IPS') or '').split(',')) - {''}\n"
            "src_arg = sys.argv[-2]\n"
            "dst = sys.argv[-1]\n"
            "for a in sys.argv[1:]:\n"
            "    if '@' in a:\n"
            "        ip = a.split('@', 1)[1].split(':', 1)[0]\n"
            "        if ip in down:\n"
            "            sys.exit(1)\n"
            "if ':' not in dst and dst.endswith('.info'):\n"
            "    ip = src_arg.split('@', 1)[1].split(':', 1)[0]\n"
            "    hosts = json.loads(os.environ['FAKE_SWITCH_MAP'])\n"
            "    os.makedirs(os.path.dirname(dst), exist_ok=True)\n"
            "    with open(dst, 'w', encoding='utf-8') as fh:\n"
            "        fh.write(hosts[ip]['info_text'])\n"
            "sys.exit(0)\n",
        )

        # Copy real production scripts & modules into isolated root.
        for rel in (
            "ethernet/monitor/sw-info.sh",
            "ethernet/monitor/sw-link.sh",
            "ethernet/monitor/post-collect.py",
            "tools/lldp-analyze-tool/analyze_lldp.py",
            "tools/lldp-analyze-tool/build_report.py",
            "tools/lldp-analyze-tool/04-lldp-device-aliases.json",
            "monitor/generate-monitor-html.py",
            "monitor/issue-tracker/switch-status.py",
            "monitor/issue-tracker/issue-tracker-sync.py",
            "monitor/tools/dot_to_html.py",
            "monitor/tools/domain_bundle_store.py",
            "monitor/tools/health_classifier.py",
            "monitor/tools/nvue_json_normalizer.py",
            "monitor/tools/legacy_projection_adapter.py",
            "monitor/tools/auto_schedule_contract.py",
            "monitor/tools/link_id_ledger.py",
            "monitor/tools/switch_status_xlsx.py",
            "monitor/tools/alias_extractor.py",
            "monitor/tools/issue_tracker_activity_source.py",
            "ztp/tools/dynamic_air_inventory.py",
            "ztp/tools/dhcp_runtime_inventory.py",
            "ztp/tools/environment_probe.py",
            "ztp/tools/config_sync_authority.py",
            "ztp/tools/topology_rules.py",
            "ztp/tools/ib_topology_provenance.py",
            "ztp/tools/p2p_standardize.py",
            "monitor/collector-cron.py",
        ):
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)

        (root / "tools").mkdir(parents=True, exist_ok=True)
        for src_tool in (ROOT / "tools").glob("*.py"):
            shutil.copy2(src_tool, root / "tools" / src_tool.name)

        shutil.copytree(ROOT / "monitor/templates", root / "monitor/templates")

        # Inject controllable clock (`FAKE_UTC_EPOCH`) into staged `tools/collection_archive.py`
        # so retention rotation is 100% deterministic on any calendar date and across UTC midnight!
        staged_arch = root / "tools/collection_archive.py"
        arch_src = staged_arch.read_text(encoding="utf-8")
        self.assertIn("now = now or datetime.now(timezone.utc)", arch_src)
        staged_arch.write_text(
            arch_src.replace(
                "now = now or datetime.now(timezone.utc)",
                "now = now or (datetime.fromtimestamp(int(os.environ['FAKE_UTC_EPOCH']), tz=timezone.utc) "
                "if os.environ.get('FAKE_UTC_EPOCH', '').strip().lstrip('-').isdigit() "
                "else datetime.now(timezone.utc))",
                1,
            ),
            encoding="utf-8",
        )

        source_cron = CRON_SH.read_text(encoding="utf-8")
        patched_cron = source_cron.replace(
            PINNED_PATH,
            f"export PATH={bin_dir}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n",
        )
        _write_exec(root / "ethernet/monitor/cron.sh", patched_cron)
        for area in ("infiniband", "nvlink"):
            (root / area / "monitor").mkdir(parents=True, exist_ok=True)
            for name in ("cron.sh", "sw-info.sh", "sw-link.sh"):
                (root / area / "monitor" / name).symlink_to(f"../../ethernet/monitor/{name}")

        # Optional blocking wrapper around real analyze_lldp.py to test R4 / FB9-J8 Round 1 blocking!
        real_analyzer = root / "tools/lldp-analyze-tool/analyze_lldp.py"
        shutil.move(str(real_analyzer), str(root / "tools/lldp-analyze-tool/real_analyze_lldp.py"))
        _write_exec(
            real_analyzer,
            f"#!{sys.executable}\n"
            "# Delegate wrapper: Path(__file__).with_name(\"build_report.py\"), --project-dir, --payload-json, --collected-epoch, --location-json, read_device_aliases\n"
            "import json, os, subprocess, sys, time\n"
            "from pathlib import Path\n"
            "log_file = os.environ.get('ANALYZER_EVENT_LOG')\n"
            "hold_file = os.environ.get('ANALYZER_HOLD_ROUND1')\n"
            "hold_substr = os.environ.get('ANALYZER_HOLD_SUBSTR') or '0100-prod'\n"
            "entered_file = os.environ.get('ANALYZER_ENTERED_ROUND1')\n"
            "arch = sys.argv[sys.argv.index('--archive') + 1] if '--archive' in sys.argv else ''\n"
            "t_start = time.time_ns()\n"
            "if log_file:\n"
            "    open(log_file, 'a', encoding='utf-8').write(json.dumps({'event': 'enter', 'archive': os.path.basename(arch), 'ts': t_start}) + '\\n')\n"
            "if hold_file and os.path.exists(hold_file) and hold_substr in os.path.basename(arch):\n"
            "    if entered_file:\n"
            "        Path(entered_file).write_text(str(os.getpid()), encoding='utf-8')\n"
            "    deadline = time.monotonic() + 60.0\n"
            "    while os.path.exists(hold_file) and time.monotonic() < deadline:\n"
            "        time.sleep(0.05)\n"
            "if os.environ.get('ANALYZER_FORCE_RC2') == '1':\n"
            "    sys.exit(2)\n"
            "real = Path(__file__).with_name('real_analyze_lldp.py')\n"
            "rc = subprocess.call([sys.executable, '-B', str(real), *sys.argv[1:]])\n"
            "if log_file:\n"
            "    open(log_file, 'a', encoding='utf-8').write(json.dumps({'event': 'exit', 'archive': os.path.basename(arch), 'ts': time.time_ns(), 'rc': rc}) + '\\n')\n"
            "sys.exit(rc)\n",
        )
        (root / "ethernet/monitor/analyze-tool").symlink_to("../../tools/lldp-analyze-tool/analyze_lldp.py")

        # Count switch-status.py invocations by wrapping real switch-status.py!
        real_sw = root / "monitor/issue-tracker/switch-status.py"
        shutil.move(str(real_sw), str(root / "monitor/issue-tracker/real_switch_status.py"))
        _write_exec(
            real_sw,
            f"#!{sys.executable}\n"
            "import json, os, runpy, sys\n"
            "from pathlib import Path\n"
            "log_p = os.environ.get('SWITCH_STATUS_CALL_LOG')\n"
            "if log_p:\n"
            "    open(log_p, 'a', encoding='utf-8').write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "target = Path(__file__).with_name('real_switch_status.py')\n"
            "sys.argv[0] = str(target)\n"
            "runpy.run_path(str(target), run_name='__main__')\n",
        )

        # Create project & setup links.
        self.project = root / "DAY0-Prepare/site-prod"
        (self.project / "p2p-rules").mkdir(parents=True)
        (self.project / "99-output-p2p").mkdir(parents=True)
        (self.project / "99-output-monitor/ethernet/eth-info").mkdir(parents=True)
        (self.project / "99-output-monitor/ethernet/eth-status").mkdir(parents=True, mode=0o750)
        (root / "DAY0-Prepare/activate-project").symlink_to(self.project.name)

        (self.project / "01-global.yaml").write_text(
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            "    timezone: Etc/UTC\n"
            "    issue-tracker:\n"
            "      status: enabled\n"
            "      spreadsheet_id: 1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\n"
            "      credentials: cre.json\n",
            encoding="utf-8",
        )
        cre = self.project / "cre.json"
        cre.write_text(
            json.dumps({
                "type": "service_account",
                "client_email": "sync-bot@example.invalid",
                "private_key": "synthetic-test-marker-not-a-real-key",
                "token_uri": "https://oauth2.example.invalid/token",
            }),
            encoding="utf-8",
        )
        cre.chmod(0o600)

        (self.project / "02-devices_config.csv").write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            "leaf01,eth,tan-leaf,192.0.2.11,24,192.0.2.254,02:00:00:00:00:11\n"
            "leaf02,eth,tan-leaf,192.0.2.12,24,192.0.2.254,02:00:00:00:00:12\n",
            encoding="utf-8",
        )
        (self.project / "p2p-rules/01-inventory.log").write_text("[Eth-SW]\nleaf*\n", encoding="utf-8")
        p2p_book = _make_p2p_workbook(
            self.project / "site-eth.xlsx",
            eth_links=[
                ("leaf01", "swp1", "leaf02", "swp1"),
                ("leaf01", "swp2", "gpu-node01", "eth0"),
            ],
        )
        (self.project / "p2p.xlsx").symlink_to(p2p_book.name)
        (self.project / "99-output-p2p/site-eth-lldpq.dot").write_text(
            '"leaf01":"swp1" -- "leaf02":"swp1"\n'
            '"leaf01":"swp2" -- "gpu-node01":"eth0"\n',
            encoding="utf-8",
        )

        # Management SSH pubkey & setup symlinks.
        key_base = base / "mgmt-key"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "v3121", "-f", str(key_base)],
            check=True,
            capture_output=True,
        )
        pub_bytes = key_base.with_suffix(".pub").read_bytes()
        for area in ("ethernet", "infiniband", "nvlink"):
            (root / area / "publickey").mkdir(parents=True, exist_ok=True)
            (root / area / "publickey/mgmt-server.pub").write_bytes(pub_bytes)

        (root / "ethernet/monitor/eth.csv").symlink_to("../../DAY0-Prepare/activate-project/02-devices_config.csv")
        (root / "ethernet/monitor/99-output-p2p").symlink_to("../../DAY0-Prepare/activate-project/99-output-p2p")
        (root / "ethernet/monitor/eth-info").symlink_to(
            "../../DAY0-Prepare/activate-project/99-output-monitor/ethernet/eth-info"
        )
        (root / "ethernet/monitor/eth-status").symlink_to(
            "../../DAY0-Prepare/activate-project/99-output-monitor/ethernet/eth-status"
        )
        (root / "monitor/01-global.yaml").symlink_to("../DAY0-Prepare/activate-project/01-global.yaml")
        (root / "monitor/02-devices_config.csv").symlink_to("../DAY0-Prepare/activate-project/02-devices_config.csv")
        (root / "monitor/99-output-p2p").symlink_to("../DAY0-Prepare/activate-project/99-output-p2p")
        (root / "monitor/99-output-monitor").symlink_to("../DAY0-Prepare/activate-project/99-output-monitor")
        (root / "monitor/ethernet").symlink_to("../DAY0-Prepare/activate-project/99-output-monitor/ethernet")
        cumulus_p2p = root / "ztp/config/cumulus/template/P2P"
        cumulus_p2p.mkdir(parents=True, exist_ok=True)
        (cumulus_p2p / "01-inventory.log").symlink_to(
            "../../../../../DAY0-Prepare/activate-project/p2p-rules/01-inventory.log"
        )
        (base / "dhcpd.leases").write_text("", encoding="utf-8")
        (base / "dhcp-runtime.log").write_text("", encoding="utf-8")
        return root

    def _cron_env(self, *, utc_epoch: int, down_ips: str = "", extra: dict[str, str] | None = None) -> dict[str, str]:
        switch_map = {
            "192.0.2.11": {
                "mac_plain": "020000000011",
                "info_text": _eth_info_text(
                    "leaf01",
                    serial="SER-L01",
                    mgmt_mac="02:00:00:00:00:11",
                    peers=(
                        ("swp1", "up", "leaf02", "swp1"),
                        ("swp2", "up", "SITE01-gpu-node01", "eth0"),
                    ),
                ),
            },
            "192.0.2.12": {
                "mac_plain": "020000000012",
                "info_text": _eth_info_text(
                    "leaf02",
                    serial="SER-L02",
                    mgmt_mac="02:00:00:00:00:12",
                    peers=(("swp1", "up", "leaf01", "swp1"),),
                ),
            },
        }
        env = {
            **os.environ,
            "PATH": f"{self.base / 'bin'}:/usr/bin:/bin:/usr/sbin:/sbin",
            "TMPDIR": str(self.base / "tmp"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "DHCP_LEASES_FILE": str(self.base / "dhcpd.leases"),
            "DHCP_RUNTIME_LOG_FILE": str(self.base / "dhcp-runtime.log"),
            "FAKE_SWITCH_MAP": json.dumps(switch_map),
            "FAKE_UTC_EPOCH": str(utc_epoch),
            "FAKE_DOWN_IPS": down_ips,
            "HTTP_ZTP_RUNTIME_BACKEND": "supervisor",
            "HTTP_ZTP_ASKPASS_TMPDIR": str(self.base / "tmp"),
            "SWITCH_STATUS_CALL_LOG": str(self.base / "switch-status-calls.jsonl"),
            "ANALYZER_EVENT_LOG": str(self.base / "analyzer-events.jsonl"),
        }
        if extra:
            env.update(extra)
        return env

    def _wait_drain_idle(self, timeout: float = 30.0) -> None:
        status_dir = self.project / "99-output-monitor/ethernet/eth-status"
        lock_file = status_dir / ".post-collect.lock"
        pending_file = status_dir / ".pending-round.json"
        inflight_file = status_dir / ".inflight-round.json"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not pending_file.exists() and not inflight_file.exists():
                if not lock_file.exists():
                    return
                fd = os.open(lock_file, os.O_RDWR)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(fd, fcntl.LOCK_UN)
                    if not pending_file.exists() and not inflight_file.exists():
                        return
                except BlockingIOError:
                    pass
                finally:
                    os.close(fd)
            time.sleep(0.05)
        self.fail("Timed out waiting for background post-collect --drain to become idle")

    def test_r4_blocked_round1_allows_rounds_2_and_3_and_preserves_r2_r3_invariants(self) -> None:
        # Epochs: Round 1 = 2026-12-18 01:00Z, Round 2 = 02:00Z, Round 3 = 03:00Z
        ep_r1 = int(datetime(2026, 12, 18, 1, 0, tzinfo=timezone.utc).timestamp())
        ep_r2 = int(datetime(2026, 12, 18, 2, 0, tzinfo=timezone.utc).timestamp())
        ep_r3 = int(datetime(2026, 12, 18, 3, 0, tzinfo=timezone.utc).timestamp())

        hold_file = self.base / "hold-r1"
        entered_file = self.base / "entered-r1"
        hold_file.write_text("hold\n", encoding="utf-8")

        try:
            # Round 1 (full 2/2): analyzer blocks, YET cron.sh MUST hand off & release cron.lock promptly!
            r1 = subprocess.run(
                ["/bin/bash", str(self.root / "ethernet/monitor/cron.sh"), "--prod"],
                cwd=self.root / "ethernet/monitor",
                env=self._cron_env(
                    utc_epoch=ep_r1,
                    extra={
                        "ANALYZER_HOLD_ROUND1": str(hold_file),
                        "ANALYZER_ENTERED_ROUND1": str(entered_file),
                    },
                ),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, r1.returncode, r1.stdout + r1.stderr)

            # Wait until background --drain enters Round 1's blocked analyzer.
            deadline = time.monotonic() + 10.0
            while not entered_file.is_file() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(entered_file.is_file(), "Background --drain did not start Round 1 analysis")

            # Verify cron.lock is NOT held while Round 1 analysis is blocked!
            lock_fd = os.open(self.root / "ethernet/monitor/cron.lock", os.O_RDWR)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)

            # Round 2 (02:00Z, partial 1/2: leaf02 down) runs with --wait-lock 0 while Round 1 is STILL blocked!
            r2 = subprocess.run(
                ["/bin/bash", str(self.root / "ethernet/monitor/cron.sh"), "--prod", "--wait-lock", "0"],
                cwd=self.root / "ethernet/monitor",
                env=self._cron_env(utc_epoch=ep_r2, down_ips="192.0.2.12"),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, r2.returncode, r2.stdout + r2.stderr)
            self.assertNotIn("上一轮采集仍在运行", r2.stderr)

            # R27-21 publishes device status before the slow analyzer drains.
            status_dir = self.project / "99-output-monitor/ethernet/eth-status"
            r2_hist = json.loads((status_dir / "eth-device-status.json").read_text(encoding="utf-8"))
            self.assertEqual("20261218-0200-prod.tar.gz", r2_hist["source"]["archive"])
            r2_by_h = {d["hostname"]: d for d in r2_hist["devices"]}
            self.assertEqual("Online", r2_by_h["leaf01"]["status"])
            self.assertEqual("Offline", r2_by_h["leaf02"]["status"])
            self.assertEqual("2026-12-18T02:00:00Z", r2_by_h["leaf02"]["current_attempt"]["timestamp"])

            # Round 3 (03:00Z, subset `--devices leaf01` via worker `--preheld-lock-fd`!) runs while Round 1 is STILL blocked!
            preheld_fd = os.open(self.root / "ethernet/monitor/cron.lock", os.O_RDWR)
            try:
                fcntl.flock(preheld_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                r3 = subprocess.run(
                    [
                        "/bin/bash",
                        str(self.root / "ethernet/monitor/cron.sh"),
                        "--prod",
                        "--devices",
                        "leaf01",
                        "--preheld-lock-fd",
                        str(preheld_fd),
                    ],
                    cwd=self.root / "ethernet/monitor",
                    env=self._cron_env(utc_epoch=ep_r3),
                    pass_fds=(preheld_fd,),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            finally:
                fcntl.flock(preheld_fd, fcntl.LOCK_UN)
                os.close(preheld_fd)
            self.assertEqual(0, r3.returncode, r3.stdout + r3.stderr)
        finally:
            hold_file.unlink(missing_ok=True)

        self._wait_drain_idle()

        # 1) Check collection.json metadata inside all 3 archives!
        eth_info = self.project / "99-output-monitor/ethernet/eth-info"
        with tarfile.open(eth_info / "20261218-0100-prod.tar.gz", "r:gz") as tf:
            meta1 = json.loads(tf.extractfile("20261218-0100-prod/collection.json").read().decode("utf-8"))
        with tarfile.open(eth_info / "20261218-0200-prod.tar.gz", "r:gz") as tf:
            meta2 = json.loads(tf.extractfile("20261218-0200-prod/collection.json").read().decode("utf-8"))
        with tarfile.open(eth_info / "20261218-0300-prod.tar.gz", "r:gz") as tf:
            meta3 = json.loads(tf.extractfile("20261218-0300-prod/collection.json").read().decode("utf-8"))

        self.assertEqual((False, False, 2, 0, ["leaf01", "leaf02"]), (
            meta1["subset"], meta1["partial"], meta1["planned_count"], meta1["failed_count"], meta1["planned_devices"]
        ))
        self.assertEqual((False, True, 2, 1, ["leaf01", "leaf02"]), (
            meta2["subset"], meta2["partial"], meta2["planned_count"], meta2["failed_count"], meta2["planned_devices"]
        ))
        self.assertEqual((True, False, 1, 0, ["leaf01"]), (
            meta3["subset"], meta3["partial"], meta3["planned_count"], meta3["failed_count"], meta3["planned_devices"]
        ))

        # 2) Verify analyzer ran sequentially with ZERO overlap, coalescing Round 2 into newest Round 3!
        events = [
            json.loads(line)
            for line in (self.base / "analyzer-events.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(
            [
                ("enter", "20261218-0100-prod.tar.gz"),
                ("exit", "20261218-0100-prod.tar.gz"),
                ("enter", "20261218-0300-prod.tar.gz"),
                ("exit", "20261218-0300-prod.tar.gz"),
            ],
            [(ev["event"], ev["archive"]) for ev in events],
        )
        self.assertLessEqual(events[1]["ts"], events[2]["ts"], "Analyzer runs must never overlap")

        # 3) Verify single-publisher ETH switch status: one call per completed round, no duplicate from the analyzer.
        sw_calls = [
            json.loads(line)
            for line in (self.base / "switch-status-calls.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        eth_sw_calls = [
            c for c in sw_calls
            if ("--device-type" in c and c[c.index("--device-type") + 1] == "eth")
            or ("--type" in c and c[c.index("--type") + 1] == "eth")
        ]
        self.assertEqual(
            ["20261218-0100-prod.tar.gz", "20261218-0200-prod.tar.gz", "20261218-0300-prod.tar.gz"],
            [Path(c[c.index("--archive") + 1]).name for c in eth_sw_calls],
        )

        # 4) Verify final device status: leaf01 Online @ 03:00Z, unselected leaf02 preserves its last attempt (Offline @ 02:00Z).
        status_dir = self.project / "99-output-monitor/ethernet/eth-status"
        hist = json.loads((status_dir / "eth-device-status.json").read_text(encoding="utf-8"))
        issue_doc = json.loads(
            (self.project / "99-output-monitor/ethernet/issue-tracker/eth-switch-status.json").read_text(encoding="utf-8")
        )
        by_h = {d["hostname"]: d for d in hist["devices"]}
        self.assertEqual("Online", by_h["leaf01"]["status"])
        self.assertEqual("2026-12-18T03:00:00Z", by_h["leaf01"]["last_success_at"])
        self.assertEqual("Offline", by_h["leaf02"]["status"])
        self.assertEqual("2026-12-18T01:00:00Z", by_h["leaf02"]["last_success_at"])
        self.assertEqual("2026-12-18T02:00:00Z", by_h["leaf02"]["current_attempt"]["timestamp"])
        self.assertEqual(["leaf02"], [row["Host Name"] for row in issue_doc["rows"]])

        # 5) Verify R3: official `latest-b.json` STILL points to Round 1's full 2/2 archive, while Round 3 wrote `latest-diag-b.json`!
        latest_b = json.loads((status_dir / "latest-b.json").read_text(encoding="utf-8"))
        latest_diag_b = json.loads((status_dir / "latest-diag-b.json").read_text(encoding="utf-8"))
        self.assertEqual("20261218-0100-prod.tar.gz", latest_b["input"]["name"])
        self.assertFalse(latest_b["subset"])
        self.assertFalse(latest_b["partial"])
        self.assertEqual("20261218-0300-prod.tar.gz", latest_diag_b["input"]["name"])
        self.assertTrue(latest_diag_b["subset"])
        self.assertTrue((self.project / "04-device-aliases.csv").is_file(), "Full Round 1 must populate auto aliases!")
        self.assertIn("SITE01-gpu-node01", (self.project / "04-device-aliases.csv").read_text(encoding="utf-8"))
        self.assertEqual(
            hashlib.sha256((self.project / "99-output-monitor/ethernet/issue-tracker/eth-switch-status.json").read_bytes()).hexdigest(),
            latest_diag_b["switch_status"]["sha256"],
        )

        # Manual `issue-tracker-sync.py --only eth --convert-only` consumes Round 1's full 2/2 `latest-b.json` (0 NO INFO rows)!
        sync_conv = subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.root / "monitor/issue-tracker/issue-tracker-sync.py"),
                "--project-dir",
                str(self.project),
                "--only",
                "eth",
                "--convert-only",
            ],
            cwd=self.root,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(0, sync_conv.returncode, sync_conv.stdout + sync_conv.stderr)
        wire_lldpq = json.loads(
            (self.project / "99-output-monitor/ethernet/issue-tracker/eth-lldpq.json").read_text(encoding="utf-8")
        )
        self.assertEqual(["SUCCESS", "SUCCESS"], [r["status"] for r in wire_lldpq["rows"]])

        # 6) All-failed round (no archive created): cron.sh writes durable plan in eth-status/plans and publishes fallback status!
        ep_r4 = int(datetime(2026, 12, 18, 4, 0, tzinfo=timezone.utc).timestamp())
        r4 = subprocess.run(
            ["/bin/bash", str(self.root / "ethernet/monitor/cron.sh"), "--prod", "--devices", "leaf01"],
            cwd=self.root / "ethernet/monitor",
            env=self._cron_env(utc_epoch=ep_r4, down_ips="192.0.2.11"),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(1, r4.returncode)
        self.assertTrue(list((status_dir / "plans").glob("*failed*.plan.json")))
        hist_r4 = json.loads((status_dir / "eth-device-status.json").read_text(encoding="utf-8"))
        by_h4 = {d["hostname"]: d for d in hist_r4["devices"]}
        self.assertEqual("Offline", by_h4["leaf01"]["status"])
        self.assertEqual("2026-12-18T03:00:00Z", by_h4["leaf01"]["last_success_at"])
        self.assertEqual("Offline", by_h4["leaf02"]["status"])
        self.assertEqual("2026-12-18T02:00:00Z", by_h4["leaf02"]["current_attempt"]["timestamp"])
        self.assertEqual("2026-12-18T01:00:00Z", by_h4["leaf02"]["last_success_at"])

    def test_tampered_or_missing_plan_fails_closed_and_subset_only_project_sync_rejects(self) -> None:
        status_dir = self.project / "99-output-monitor/ethernet/eth-status"
        ep_sub = int(datetime(2026, 12, 18, 5, 0, tzinfo=timezone.utc).timestamp())

        # Fresh project runs ONLY a subset (`--devices leaf01`) round -> no `latest-b.json` may exist!
        r_sub = subprocess.run(
            ["/bin/bash", str(self.root / "ethernet/monitor/cron.sh"), "--prod", "--devices", "leaf01"],
            cwd=self.root / "ethernet/monitor",
            env=self._cron_env(utc_epoch=ep_sub),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(0, r_sub.returncode, r_sub.stdout + r_sub.stderr)
        self._wait_drain_idle()
        self.assertFalse((status_dir / "latest-b.json").exists())
        self.assertTrue((status_dir / "latest-diag-b.json").is_file())
        self.assertFalse((self.project / "04-device-aliases.csv").exists(), "Subset round must not write auto aliases!")

        # Manual `issue-tracker-sync.py --only eth` MUST reject incomplete/subset-only project with exit 2!
        sync_reject = subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.root / "monitor/issue-tracker/issue-tracker-sync.py"),
                "--project-dir",
                str(self.project),
                "--only",
                "eth",
            ],
            cwd=self.root,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(2, sync_reject.returncode, sync_reject.stdout + sync_reject.stderr)
        self.assertIn("no input to sync", sync_reject.stdout + sync_reject.stderr)

        # Capture current status bytes, then test missing `--planned`, corrupted plan record, AND replaced 2-device `--planned` fail-closed!
        prior_dev_bytes = (status_dir / "eth-device-status.json").read_bytes()
        prior_sw_bytes = (self.project / "99-output-monitor/ethernet/issue-tracker/eth-switch-status.json").read_bytes()
        sub_archive = self.project / "99-output-monitor/ethernet/eth-info/20261218-0500-prod.tar.gz"

        missing_plan = self.base / "vanished-planned.txt"
        bad_missing = subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.root / "ethernet/monitor/post-collect.py"),
                "--archive",
                str(sub_archive),
                "--environment",
                "prod",
                "--planned",
                str(missing_plan),
                "--no-p2p-convert",
            ],
            cwd=self.root,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(2, bad_missing.returncode)
        self.assertEqual(prior_dev_bytes, (status_dir / "eth-device-status.json").read_bytes())
        self.assertEqual(
            prior_sw_bytes,
            (self.project / "99-output-monitor/ethernet/issue-tracker/eth-switch-status.json").read_bytes(),
        )

        # Swapped 2-device plan against 1-device subset archive MUST fail closed (never marking leaf02 Offline)!
        swapped_plan = self.base / "swapped-two-devices.txt"
        swapped_plan.write_text("leaf01\nleaf02\n", encoding="utf-8")
        bad_swapped = subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.root / "ethernet/monitor/post-collect.py"),
                "--archive",
                str(sub_archive),
                "--environment",
                "prod",
                "--planned",
                str(swapped_plan),
                "--no-p2p-convert",
            ],
            cwd=self.root,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(2, bad_swapped.returncode)
        self.assertEqual(prior_dev_bytes, (status_dir / "eth-device-status.json").read_bytes())
        self.assertEqual(
            prior_sw_bytes,
            (self.project / "99-output-monitor/ethernet/issue-tracker/eth-switch-status.json").read_bytes(),
        )

        # Corrupted persisted plan record (`HTTP_ZTP_ETH_PLAN_RECORD`) MUST also fail closed (`rc=2`) and preserve status!
        corrupt_rec = self.base / "corrupt.plan.json"
        corrupt_rec.write_text("{broken-json", encoding="utf-8")
        bad_corrupt = subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.root / "ethernet/monitor/post-collect.py"),
                "--archive",
                str(sub_archive),
                "--environment",
                "prod",
                "--no-p2p-convert",
            ],
            cwd=self.root,
            env={
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "HTTP_ZTP_ETH_PLAN_RECORD": str(corrupt_rec),
            },
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(2, bad_corrupt.returncode)
        self.assertEqual(prior_dev_bytes, (status_dir / "eth-device-status.json").read_bytes())
        self.assertEqual(
            prior_sw_bytes,
            (self.project / "99-output-monitor/ethernet/issue-tracker/eth-switch-status.json").read_bytes(),
        )

        # Missing expected DOT on qualified archive publishes switch status once & unverified receipt!
        dot_file = self.project / "99-output-p2p/site-eth-lldpq.dot"
        dot_saved = dot_file.read_bytes()
        dot_file.unlink()
        try:
            calls_b_dot = len((self.base / "switch-status-calls.jsonl").read_text(encoding="utf-8").splitlines())
            no_dot_ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(self.root / "ethernet/monitor/post-collect.py"),
                    "--archive",
                    str(sub_archive),
                    "--environment",
                    "prod",
                    "--no-p2p-convert",
                ],
                cwd=self.root,
                env={
                    **os.environ,
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "SWITCH_STATUS_CALL_LOG": str(self.base / "switch-status-calls.jsonl"),
                },
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, no_dot_ok.returncode, no_dot_ok.stdout + no_dot_ok.stderr)
            calls_a_dot = len((self.base / "switch-status-calls.jsonl").read_text(encoding="utf-8").splitlines())
            self.assertEqual(calls_b_dot + 1, calls_a_dot)
        finally:
            dot_file.write_bytes(dot_saved)

        # Worker-context + analyzer error MUST still publish switch status once before returning 2!
        ctx_file = self.base / "worker-ctx.json"
        ctx_payload = {
            "source_slot": "ethernet/prod",
            "identity": {
                "project_key": hashlib.sha256(str(self.project.resolve()).encode("utf-8")).hexdigest(),
                "run_token": "0123456789abcdef0123456789abcdef",
                "scope": "prod",
                "sequence": 1,
                "source": "switch_collection",
            },
            "activity": {
                "sidecar_path": str(self.base / "sidecar.json"),
                "sources": {
                    "dot": {
                        "path": str(self.project / "99-output-p2p/site-eth-lldpq.dot"),
                        "sha256": hashlib.sha256(
                            (self.project / "99-output-p2p/site-eth-lldpq.dot").read_bytes()
                        ).hexdigest(),
                    },
                    "inventory": {
                        "path": str(self.project / "p2p-rules/01-inventory.log"),
                        "sha256": hashlib.sha256(
                            (self.project / "p2p-rules/01-inventory.log").read_bytes()
                        ).hexdigest(),
                    },
                    "device_aliases": {"path": str(self.project / "04-device-aliases.csv"), "sha256": None, "state": "missing"},
                },
            },
        }
        ctx_payload["identity"]["cycle_id"] = hashlib.sha256(
            json.dumps(ctx_payload["identity"], sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        ctx_file.write_text(json.dumps(ctx_payload, sort_keys=True) + "\n", encoding="utf-8")
        calls_before = len((self.base / "switch-status-calls.jsonl").read_text(encoding="utf-8").splitlines())
        with ctx_file.open("rb") as ctx_fh:
            w_err = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(self.root / "ethernet/monitor/post-collect.py"),
                    "--archive",
                    str(sub_archive),
                    "--environment",
                    "prod",
                    "--worker-context-fd",
                    "0",
                ],
                cwd=self.root,
                env={
                    **os.environ,
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "ANALYZER_FORCE_RC2": "1",
                    "SWITCH_STATUS_CALL_LOG": str(self.base / "switch-status-calls.jsonl"),
                },
                stdin=ctx_fh,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        self.assertEqual(2, w_err.returncode)
        calls_after = len((self.base / "switch-status-calls.jsonl").read_text(encoding="utf-8").splitlines())
        self.assertEqual(calls_before + 1, calls_after, "Worker-context analyzer failure must still publish ETH switch status!")

    def test_fb9_j8_cross_utc_midnight_2359_to_0001_concurrent_archive_and_drain(self) -> None:
        """FB9-J8 + FB8-N9: `23:59 -> 00:01` cross-UTC-day daily bundling unlinks `20261218-2359-prod.tar.gz`
        while background `post-collect --drain` is still in flight; pinned hardlink completes cleanly with 0 FileNotFoundError!"""
        ep_2359 = int(datetime(2026, 12, 18, 23, 59, tzinfo=timezone.utc).timestamp())
        ep_0001 = int(datetime(2026, 12, 19, 0, 1, tzinfo=timezone.utc).timestamp())

        hold_file = self.base / "hold-2359"
        entered_file = self.base / "entered-2359"
        hold_file.write_text("hold\n", encoding="utf-8")
        eth_info = self.project / "99-output-monitor/ethernet/eth-info"
        status_dir = self.project / "99-output-monitor/ethernet/eth-status"

        try:
            # 1) 23:59Z full 2/2 round collects `20261218-2359-prod.tar.gz` and blocks at analyzer entry!
            r_2359 = subprocess.run(
                ["/bin/bash", str(self.root / "ethernet/monitor/cron.sh"), "--prod"],
                cwd=self.root / "ethernet/monitor",
                env=self._cron_env(
                    utc_epoch=ep_2359,
                    extra={
                        "ANALYZER_HOLD_ROUND1": str(hold_file),
                        "ANALYZER_HOLD_SUBSTR": "2359-prod",
                        "ANALYZER_ENTERED_ROUND1": str(entered_file),
                    },
                ),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, r_2359.returncode, r_2359.stdout + r_2359.stderr)

            deadline = time.monotonic() + 10.0
            while not entered_file.is_file() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(entered_file.is_file(), "Background --drain did not enter 23:59 round")
            self.assertTrue((status_dir / ".inflight-round.json").is_file(), "FB8-N9 .inflight-round.json must exist during active drain!")

            # 2) 00:01Z next-UTC-day subset round runs `collection_archive.py`, bundling `20261218-2359-prod.tar.gz`
            #    into `20261218-daily.tar.gz` and UNLINKING the loose `eth-info/20261218-2359-prod.tar.gz`!
            r_0001 = subprocess.run(
                ["/bin/bash", str(self.root / "ethernet/monitor/cron.sh"), "--prod", "--devices", "leaf01"],
                cwd=self.root / "ethernet/monitor",
                env=self._cron_env(utc_epoch=ep_0001),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, r_0001.returncode, r_0001.stdout + r_0001.stderr)

            # Confirm UTC midnight daily rollup genuinely unlinked the loose 23:59 archive WHILE 23:59 drain is still held!
            self.assertTrue((eth_info / "20261218-daily.tar.gz").is_file())
            self.assertFalse((eth_info / "20261218-2359-prod.tar.gz").exists())
        finally:
            hold_file.unlink(missing_ok=True)

        # 3) Release 23:59 drain -> completes via pinned hardlink with ZERO FileNotFoundError and cleans up `.inflight-*`!
        self._wait_drain_idle()
        self.assertFalse((status_dir / ".inflight-round.json").exists())
        self.assertEqual([], list(status_dir.glob(".inflight-archive*")))

        latest_b = json.loads((status_dir / "latest-b.json").read_text(encoding="utf-8"))
        self.assertEqual("20261218-2359-prod.tar.gz", latest_b["input"]["name"])
        self.assertTrue(latest_b["full_network_complete"])
        self.assertTrue(
            (self.project / "99-output-p2p/20261218-2359-prod-ethernet-topology-validation.xlsx").is_file()
        )
        post_log = (status_dir / "post-collect.log").read_text(encoding="utf-8")
        self.assertIn("[ISSUE-TRACKER-SYNC] starting issue-tracker-sync", post_log)
        self.assertIn("[ISSUE-TRACKER-SYNC] finished issue-tracker-sync", post_log)
        self.assertNotIn("20261218-2359-prod.tar.gz': [Errno 2]", post_log)
        self.assertNotIn("disappeared before analysis", post_log)

        # And `issue-tracker-sync.py --only eth --convert-only` ALSO succeeds cleanly against bundled 23:59 `latest-b.json`!
        sync_res = subprocess.run(
            [
                sys.executable, "-B",
                str(self.root / "monitor/issue-tracker/issue-tracker-sync.py"),
                "--project-dir", str(self.project), "--only", "eth", "--convert-only",
            ],
            cwd=self.root,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(0, sync_res.returncode, sync_res.stdout + sync_res.stderr)


if __name__ == "__main__":
    unittest.main()
