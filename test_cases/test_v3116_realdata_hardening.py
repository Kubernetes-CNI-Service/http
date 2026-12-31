#!/usr/bin/env python3
"""v3.1.16 WT-REALDATA: real-project hardening contracts (synthetic fixtures only, R-009)."""

from __future__ import annotations

import csv
from contextlib import nullcontext
import datetime as dt
from functools import partial
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

import openpyxl

from test_cases.native_cpld_physical_io import owned_test_root
from test_cases.test_load_ib_cvt import converter_layout


ROOT = Path(__file__).resolve().parents[1]
SEP = "#" * 60


def _load_script_module(name: str, rel_path: str):
    target = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {target}")
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


def _section(command: str, output: str) -> str:
    return f"{SEP}\n# Execute Command: {command}\n{SEP}\n{output}\n"


def _make_switch_info(
    host: str,
    *,
    serial: str = "SER-SW-0001",
    system_type: str = "SN5600",
    system_mac: str = "02:00:00:00:10:00",
    eth0_link_mac: str | None = None,
    version: str = "5.18.0",
) -> str:
    platform_lines = [
        f"serial-number  {serial}",
        f"system-type    {system_type}",
        f"system-mac     {system_mac}",
    ]
    text = (
        f"Device: {host}\nSwitch Type: ETH ({system_type})\nCollect Time: 2026-10-23 03:00:00\n"
        + _section("nv show platform", "\n".join(platform_lines))
        + _section("nv show system version", f"product-release  {version}")
        + _section(
            "nv show platform inventory",
            "Component  HW Version  Model  Serial  State  Type\n"
            "---------  ----------  -----  ------  -----  ----\n"
            "PSU1  A1  M1  S1  ok  psu\n"
            "FAN1/1  A1  M2  S2  ok  fan",
        )
        + _section(
            "nv show platform environment temperature",
            "Name  Cur Temp (C)  Crit Temp  Max Temp  Min Temp  State\n"
            "----  ------------  ---------  --------  --------  -----\n"
            "Asic-Temp-Sensor  55  105  95  5  ok",
        )
        + _section("nv show interface", "swp1s0 up up 400G 9216 swp\n")
        + _section("nv show system health", "status      OK\nstatus-led  green")
    )
    if eth0_link_mac is not None:
        text += _section(
            "ip -br link show eth0",
            f"eth0             UP             {eth0_link_mac} <BROADCAST,MULTICAST,UP,LOWER_UP>",
        )
    return text + "# Collect complete\n"


def _write_tar_archive(path: Path, members: dict[str, str], environment: str | None = "prod") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = path.name[: -len(".tar.gz")]
    with tarfile.open(path, "w:gz") as bundle:
        entries = dict(members)
        if environment is not None:
            entries["collection.json"] = json.dumps(
                {
                    "schema_version": 1,
                    "environment": environment,
                    "collector": "cron.sh",
                    "device_count": len(members),
                }
            )
        for name, content in entries.items():
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(f"{stamp}/{name}")
            info.size = len(raw)
            bundle.addfile(info, io.BytesIO(raw))
    return path


def _make_minimal_xlsx(path: Path, *, mtime_ns: int = 1_700_000_000_000_000_000) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("xl/workbook.xml", "<workbook/>")
    os.utime(path, ns=(mtime_ns, mtime_ns))
    return path


class SwInfoAndSwitchStatusMacTests(unittest.TestCase):
    """Item 1: sw-info.sh eth0 MAC collection & switch-status.py observed_mgmt_mac vs system-mac."""

    def test_sw_info_collects_ip_br_link_eth0_and_switch_status_catches_eth0_mac_mismatch(self) -> None:
        sw_info_src = (ROOT / "ethernet/monitor/sw-info.sh").read_text(encoding="utf-8")
        self.assertIn('"ip -br link show eth0"', sw_info_src)

        with tempfile.TemporaryDirectory(dir=owned_test_root(), prefix="wt-rd1-swinfo-") as tmp:
            base = Path(tmp).resolve()
            work = base / "home"
            bin_dir = base / "bin"
            elsewhere = base / "tmp"
            for d in (work, bin_dir, elsewhere):
                d.mkdir(parents=True)

            fakes = {
                "hostname": "echo leaf-tan-01",
                "nv": (
                    'if [ "$2" = platform ] && [ -z "$3" ]; then\n'
                    '  printf "serial-number  SER-ETH-1001\\nsystem-type    SN5600\\nsystem-mac     02:00:00:00:10:00\\n"\n'
                    'elif [ "$2" = system ] && [ "$3" = version ]; then\n'
                    '  echo "product-release  5.18.0"\n'
                    'elif [ "$2" = system ] && [ "$3" = health ]; then\n'
                    '  printf "status      OK\\nstatus-led  green\\n"\n'
                    "else\n"
                    "  echo stub\n"
                    "fi"
                ),
                "ip": (
                    'if [ "$1" = "-br" ] && [ "$2" = "link" ] && [ "$3" = "show" ] && [ "$4" = "eth0" ]; then\n'
                    '  echo "eth0             UP             02:00:00:00:10:99 <BROADCAST,MULTICAST,UP,LOWER_UP>"\n'
                    "else\n"
                    "  echo stub\n"
                    "fi"
                ),
            }
            for cmd in ("timedatectl", "df", "free", "top", "uptime", "clagctl"):
                fakes[cmd] = "echo stub"
            for name, body in fakes.items():
                p = bin_dir / name
                p.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
                p.chmod(0o755)

            env = dict(os.environ, PATH=f"{bin_dir}:/usr/bin:/bin", TMPDIR=str(elsewhere))
            res = subprocess.run(
                ["bash", str(ROOT / "ethernet/monitor/sw-info.sh")],
                cwd=work,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(0, res.returncode, res.stderr)
            collected_text = (work / "monitor/leaf-tan-01.info").read_text(encoding="utf-8")
            self.assertIn("# Execute Command: ip -br link show eth0", collected_text)

            project = base / "DAY0-Prepare/site-alpha"
            (project / "99-output-monitor/ethernet/eth-info").mkdir(parents=True)
            (project / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
            (project / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                "leaf-tan-01,eth,tan-leaf,192.0.2.11,24,192.0.2.254,02:00:00:00:10:01\n",
                encoding="utf-8",
            )

            t0 = _write_tar_archive(
                project / "99-output-monitor/ethernet/eth-info/20261023-0100-prod.tar.gz",
                {
                    "leaf-tan-01.info": _make_switch_info(
                        "leaf-tan-01",
                        serial="SER-ETH-1001",
                        system_mac="02:00:00:00:10:00",
                        eth0_link_mac="02:00:00:00:10:01",
                    )
                },
            )
            r0 = subprocess.run(
                [sys.executable, "-B", str(ROOT / "monitor/issue-tracker/switch-status.py"),
                 "--project-dir", str(project), "--type", "eth", "--archive", str(t0)],
                capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r0.returncode, r0.stdout + r0.stderr)
            hist0 = json.loads(
                (project / "99-output-monitor/ethernet/eth-status/eth-device-status.json").read_text(encoding="utf-8")
            )
            dev0 = hist0["devices"][0]
            self.assertEqual("02:00:00:00:10:01", dev0["physical_identity"]["observed_mac"])
            self.assertEqual("02:00:00:00:10:01", dev0["physical_identity"]["mgmt_mac"])

            # t1: real sw-info.sh output has eth0 MAC 02:00:00:00:10:99 != CSV eth0_mac 02:00:00:00:10:01 -> caught!
            t1 = _write_tar_archive(
                project / "99-output-monitor/ethernet/eth-info/20261023-0200-prod.tar.gz",
                {"leaf-tan-01.info": collected_text},
            )
            r1 = subprocess.run(
                [sys.executable, "-B", str(ROOT / "monitor/issue-tracker/switch-status.py"),
                 "--project-dir", str(project), "--type", "eth", "--archive", str(t1)],
                capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r1.returncode, r1.stdout + r1.stderr)
            hist1 = json.loads(
                (project / "99-output-monitor/ethernet/eth-status/eth-device-status.json").read_text(encoding="utf-8")
            )
            dev1 = hist1["devices"][0]
            self.assertEqual("02:00:00:00:10:99", dev1["physical_identity"]["observed_mac"])
            self.assertEqual("rma_replaced", dev1["physical_identity"]["continuity"])
            self.assertEqual("2026-10-23T02:00:00Z", dev1["first_success_at"])

    def test_historical_snapshot_without_ip_br_link_never_compares_system_mac_against_csv_eth0_mac(self) -> None:
        with tempfile.TemporaryDirectory(dir=owned_test_root(), prefix="wt-rd1-histmac-") as tmp:
            base = Path(tmp).resolve()
            project = base / "DAY0-Prepare/site-beta"
            (project / "99-output-monitor/ethernet/eth-info").mkdir(parents=True)
            (project / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
            (project / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                "leaf-tan-01,eth,tan-leaf,192.0.2.21,24,192.0.2.254,02:00:00:00:20:01\n",
                encoding="utf-8",
            )

            # Historical .info has nv show platform system-mac 02:00:00:00:20:00 (!= CSV eth0_mac 02:00:00:00:20:01)
            # and NO ip -br link* section.
            t0 = _write_tar_archive(
                project / "99-output-monitor/ethernet/eth-info/20261020-0100-prod.tar.gz",
                {
                    "leaf-tan-01.info": _make_switch_info(
                        "leaf-tan-01",
                        serial="SER-HIST-2001",
                        system_mac="02:00:00:00:20:00",
                        eth0_link_mac=None,
                    )
                },
            )
            t1 = _write_tar_archive(
                project / "99-output-monitor/ethernet/eth-info/20261020-0200-prod.tar.gz",
                {
                    "leaf-tan-01.info": _make_switch_info(
                        "leaf-tan-01",
                        serial="SER-HIST-2001",
                        system_mac="02:00:00:00:20:00",
                        eth0_link_mac=None,
                    )
                },
            )

            for archive in (t0, t1):
                res = subprocess.run(
                    [sys.executable, "-B", str(ROOT / "monitor/issue-tracker/switch-status.py"),
                     "--project-dir", str(project), "--type", "eth", "--archive", str(archive)],
                    capture_output=True, text=True, timeout=60, check=False,
                )
                self.assertEqual(0, res.returncode, res.stdout + res.stderr)

            status_path = project / "99-output-monitor/ethernet/eth-status/eth-device-status.json"
            hist1 = json.loads(status_path.read_text(encoding="utf-8"))
            dev1 = hist1["devices"][0]
            self.assertEqual("", dev1["physical_identity"]["observed_mac"])
            self.assertEqual("02:00:00:00:20:01", dev1["physical_identity"]["mgmt_mac"])
            self.assertEqual("inherited", dev1["physical_identity"]["continuity"])
            self.assertEqual("2026-10-20T01:00:00Z", dev1["first_success_at"])
            self.assertEqual("2026-10-20T02:00:00Z", dev1["last_success_at"])


class IbCvtCsvProtocolFallbackTests(unittest.TestCase):
    """Item 2: p2p-to-validation.py CSV type=ib/nvl fallback in link_protocol."""

    def test_custom_csv_ib_and_nvl_switches_resolve_link_protocol_without_inventory_entry(self) -> None:
        with tempfile.TemporaryDirectory(dir=owned_test_root(), prefix="wt-rd1-cvt-") as tmp:
            root = Path(tmp).resolve()
            entry, project, book = converter_layout(root)
            shutil.copy2(ROOT / "tools/project_pointer.py", root / "tools/project_pointer.py")
            rules = project / "p2p-rules"
            for name in ("01-inventory.log", "02-port-mapping.log", "03-splitter.log"):
                shutil.copy2(entry / name, rules / name)

            seed = "DAY0-Prepare/template/p2p-rules/cvt-template.xlsx"
            blob_oid = subprocess.check_output(
                ["git", "--no-optional-locks", "-C", str(ROOT), "ls-tree", "HEAD", "--", seed]
            ).split(b"\t", 1)[0].split()[2].decode("ascii")
            (rules / "cvt-template.xlsx").write_bytes(
                subprocess.check_output(["git", "--no-optional-locks", "-C", str(ROOT), "cat-file", "blob", blob_oid])
            )

            # gpu01 matches HGX-B200 in 01-inventory.log; lf01-01.compute.example and nvsw01.compute.example
            # are intentionally absent from 01-inventory.log, only declared in 02-devices_config.csv!
            (rules / "01-inventory.log").write_text(
                "# synthetic inventory\n[HGX-B200]\ngpu*\n[IB-SW]\nib-core*\n",
                encoding="utf-8",
            )
            (project / "02-devices_config.csv").write_text(
                "hostname,type\n"
                "lf01-01.compute.example,ib\n"
                "nvsw01.compute.example,nvl\n",
                encoding="utf-8",
            )

            wb = openpyxl.Workbook()
            try:
                ws = wb.active
                ws.title = "CL links"
                ws.append(["Name", "Port", "Name", "Port"])
                for idx in range(1, 9):
                    peer = "lf01-01.compute.example" if idx <= 4 else "lf01-01"
                    ws.append(["gpu01", f"P{idx}", peer, f"sw1p{idx}"])
                ws.append(["nvsw01.compute.example", "acp1", "tray01", "nv1"])
                ws.append(["unlisted-a", "P1", "unlisted-b", "P1"])
                wb.save(book)
            finally:
                wb.close()

            res = subprocess.run(
                [sys.executable, "-B", "p2p-to-validation.py", "--project", str(project)],
                cwd=entry,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(0, res.returncode, res.stdout + res.stderr)

            cvt_path = project / "99-output-p2p/fabric-blue-cvt.xlsx"
            cvt_wb = openpyxl.load_workbook(cvt_path, read_only=True, data_only=True)
            try:
                links_rows = list(cvt_wb["Links"].iter_rows(values_only=True))
            finally:
                cvt_wb.close()

            by_pair = {(r[1], r[6]): r[0] for r in links_rows[1:] if r and r[1]}
            self.assertEqual("ib", by_pair[("gpu01", "lf01-01.compute.example")])
            self.assertEqual("ib", by_pair[("gpu01", "lf01-01")])
            self.assertEqual("nvl", by_pair[("nvsw01.compute.example", "tray01")])
            self.assertEqual("unknown", by_pair[("unlisted-a", "unlisted-b")])


class ZeroAirSwitchAndStandardizeFallbackTests(unittest.TestCase):
    """Item 3: b-xlsx_to_dot.py zero-AIR-node skip & p2p_standardize.py sibling name fallback."""

    def test_ib_only_csv_project_with_oob_sheet_skips_air_json_cleanly(self) -> None:
        from test_cases.test_xlsx_zero_row_fail_closed import invoke_main, prepare_runtime

        def make_ib_oob_workbook(path: Path) -> None:
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = "OOB-Links"
            ws.append(["Source", "", "Dest", ""])
            ws.append(["Name", "Port", "Name", "Port"])
            ws.append(["patch-panel-01", "P1", "ib-leaf-01", "eth0"])
            wb.save(path)
            wb.close()

        with tempfile.TemporaryDirectory(dir=owned_test_root(), prefix="wt-rd1-zeroair-") as tmp:
            paths = prepare_runtime(Path(tmp), make_ib_oob_workbook, project_name="site-ib-only")
            paths["inventory"].write_text("[IB-SW]\nib-*\n", encoding="utf-8")
            paths["devices"].write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,"
                "eth1_ip,netmask,eth1_gw,eth1_mac\n"
                "ib-leaf-01,ib,NA,198.51.100.11,24,198.51.100.254,02:00:00:00:30:11,NA,NA,NA,NA\n",
                encoding="utf-8",
            )

            caught, stdout, stderr = invoke_main(paths, ["-y"])
            self.assertIsNone(caught, f"unexpected exception={caught!r}\nstdout={stdout}\nstderr={stderr}")
            lldpq_dot = paths["output"] / "rack-links-lldpq.dot"
            self.assertTrue(lldpq_dot.is_file())
            self.assertIn('"ib-leaf-01":"eth0" -- "patch-panel-01":"P1"', lldpq_dot.read_text(encoding="utf-8"))
            self.assertFalse((paths["output"] / "p2p-air.json").exists())
            self.assertFalse((paths["output"] / "rack-links-air.dot").exists())

    def test_single_air_switch_with_zero_air_links_generates_air_json_cleanly(self) -> None:
        from test_cases.test_xlsx_zero_row_fail_closed import invoke_main, prepare_runtime

        def make_single_oob_switch_workbook(path: Path) -> None:
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = "OOB-Links"
            ws.append(["Source", "", "Dest", ""])
            ws.append(["Name", "Port", "Name", "Port"])
            ws.append(["oob-leaf01", "swp1", "compute-node01", "eno1"])
            wb.save(path)
            wb.close()

        with tempfile.TemporaryDirectory(dir=owned_test_root(), prefix="wt-rd1-oneair-") as tmp:
            paths = prepare_runtime(Path(tmp), make_single_oob_switch_workbook, project_name="site-one-air")
            shutil.copy2(ROOT / "DAY0-Prepare/template/p2p-rules/air-template-no-oob.json", paths["air_template"])
            caught, stdout, stderr = invoke_main(paths, ["-y"])
            self.assertIsNone(caught, f"unexpected exception={caught!r}\nstdout={stdout}\nstderr={stderr}")
            air_json = json.loads((paths["output"] / "p2p-air.json").read_text(encoding="utf-8"))
            self.assertIn("AIR-oob-leaf01", air_json["content"]["nodes"])

    def test_p2p_standardize_falls_back_to_sibling_name_cell_and_border_partial_diagnostic(self) -> None:
        from ztp.tools import p2p_standardize as p2p_std

        with tempfile.TemporaryDirectory(dir=owned_test_root(), prefix="wt-rd1-std-") as tmp:
            base = Path(tmp).resolve()
            csv_path = base / "02-devices_config.csv"
            csv_path.write_text(
                "hostname,type\n"
                "oob-leaf01.mgmt.example,eth\n"
                "oob-border01.mgmt.example,eth\n",
                encoding="utf-8",
            )
            xlsx_path = base / "oob-sibling.xlsx"
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = "OOB-Links"
            ws.append(["Name", "Hostname", "Port", "Name", "Hostname", "Port"])
            # Row 2: destination Hostname is blank, sibling Name cell has server BMC name -> must fall back!
            ws.append(["OOB Leaf 01", "oob-leaf01.mgmt.example", "swp1", "compute-bmc01", "", "bmc"])
            # Row 3: border switch uplink peer has device filled, port blank -> diagnostic, not ConversionError!
            ws.append(["OOB Border 01", "oob-border01.mgmt.example", "swp49", "Customer-Uplink-RTR", "", ""])
            wb.save(xlsx_path)
            wb.close()

            model = p2p_std.standardize_p2p_workbook(
                xlsx_path, sheet_scope="eth", devices_csv_path=csv_path
            )
            two_sided = [r for r in model.links if r.is_two_sided_physical]
            self.assertEqual(1, len(two_sided))
            self.assertEqual("oob-leaf01.mgmt.example", two_sided[0].src_raw.raw_device)
            self.assertEqual("compute-bmc01", two_sided[0].dst_raw.raw_device)
            self.assertTrue(any("partial endpoint" in d for d in model.diagnostics))

            # Non-border internal fabric partial row on eth scope must still fail closed!
            bad_xlsx = base / "tan-bad.xlsx"
            wb2 = openpyxl.Workbook()
            ws2 = wb2.active
            ws2.title = "TAN-Links"
            ws2.append(["Name", "Port", "Name", "Port"])
            ws2.append(["tan-leaf01", "", "tan-leaf02", "swp1"])
            wb2.save(bad_xlsx)
            wb2.close()
            with self.assertRaises(p2p_std.ConversionError):
                p2p_std.standardize_p2p_workbook(bad_xlsx, sheet_scope="eth")


class FeedbackSingleBackupDirectoryTests(unittest.TestCase):
    """Item 4: feedback.py single *-prod-backup/ directory runs in single-source mode."""

    def test_single_prod_backup_dir_with_ib_yaml_and_devices_config_runs_single_source(self) -> None:
        feedback = _load_script_module("wt_rd1_feedback", "ztp/optimize/feedback.py")

        with tempfile.TemporaryDirectory(dir=owned_test_root(), prefix="wt-rd1-fb-") as tmp:
            base = Path(tmp).resolve()
            backup_dir = base / "20261019_0157-prod-backup"
            ib_dir = backup_dir / "ib"
            ib_dir.mkdir(parents=True, mode=0o700)
            os.chmod(backup_dir, 0o700)
            os.chmod(ib_dir, 0o700)

            yaml_file = ib_dir / "ib-leaf-01.yaml"
            yaml_file.write_text("- set:\n    system:\n      hostname: ib-leaf-01\n", encoding="utf-8")
            os.chmod(yaml_file, 0o600)

            csv_file = backup_dir / "devices_config.csv"
            csv_file.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                "ib-leaf-01,ib,NA,198.51.100.11,24,198.51.100.254,02:00:00:00:40:11\n",
                encoding="utf-8",
            )
            os.chmod(csv_file, 0o600)

            self.assertEqual([], feedback.discover_comparison_sources(backup_dir))

            out_csv = base / "converted.csv"
            res = subprocess.run(
                [sys.executable, "-B", str(ROOT / "ztp/optimize/feedback.py"), str(backup_dir), "-o", str(out_csv)],
                env={**os.environ, "HTTP_ZTP_DEPLOYMENT_LOCK": str(base / ".deployment.lock")},
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(0, res.returncode, res.stdout + res.stderr)
            self.assertTrue((base / ".deployment.lock").is_file())
            self.assertTrue(out_csv.is_file())
            with out_csv.open(encoding="utf-8", newline="") as handle:
                rows = list(csv.reader(handle))
            self.assertTrue(any(r and r[0] == "ib-leaf-01" for r in rows))


class BackupSetupProjectRulesAndMonitorAirTests(unittest.TestCase):
    """Item 5: yaml-collect .DS_Store, 01-a-setup 0700, root p2p.xlsx symlink, p2p_project_rules /tmp, monitor air."""

    def test_yaml_collect_ignores_ds_store_in_backup_tree_and_rejects_symlink_ds_store(self) -> None:
        backup = _load_script_module("wt_rd1_yaml_collect", "ztp/backup/yaml-collect.py")

        with tempfile.TemporaryDirectory(dir=owned_test_root(), prefix="wt-rd1-ds-") as tmp:
            backup_root = Path(tmp).resolve() / "99-output-backup"
            backup_root.mkdir(mode=0o700)
            os.chmod(backup_root, 0o700)

            batch = backup_root / "20261019_0157-prod-backup"
            ib_dir = batch / "ib"
            ib_dir.mkdir(parents=True, mode=0o700)
            os.chmod(batch, 0o700)
            os.chmod(ib_dir, 0o700)
            leaf = ib_dir / "ib-leaf-01.yaml"
            leaf.write_text("- set: {}\n", encoding="utf-8")
            os.chmod(leaf, 0o600)

            for folder in (backup_root, batch, ib_dir):
                ds = folder / ".DS_Store"
                ds.write_bytes(b"\x00\x00\x00\x01Bud1")
                os.chmod(ds, 0o644)

            scanned = backup._scan_backup_tree(backup_root)
            self.assertEqual(1, len(scanned))
            self.assertIn(("ib", "ib-leaf-01"), scanned[0]["files"])
            self.assertEqual([], scanned[0]["metadata"])

            # Symlinked .DS_Store must still fail closed!
            (backup_root / ".DS_Store").unlink()
            (backup_root / ".DS_Store").symlink_to(leaf)
            with self.assertRaises(backup.BackupRetentionError):
                backup._scan_backup_tree(backup_root)

    def test_setup_ensures_99_output_backup_is_0700(self) -> None:
        setup = _load_script_module("wt_rd1_setup", "DAY0-Prepare/01-a-setup.py")

        with tempfile.TemporaryDirectory(dir=owned_test_root(), prefix="wt-rd1-setup700-") as tmp:
            base = Path(tmp).resolve()
            http_base = base / "http"
            ztp_dir = http_base / "ztp"
            (ztp_dir / "optimize").mkdir(parents=True)
            proj_existing = http_base / "DAY0-Prepare/site-existing"
            (proj_existing / "99-output-backup").mkdir(parents=True, mode=0o755)
            os.chmod(proj_existing / "99-output-backup", 0o755)

            proj_missing = http_base / "DAY0-Prepare/site-missing"
            proj_missing.mkdir(parents=True)

            with mock.patch.multiple(
                setup, HTTP_BASE=str(http_base), ZTP=str(ztp_dir), _DRY_RUN=False
            ), mock.patch("sys.stdout", new_callable=io.StringIO):
                setup._process_optimize_sample(str(proj_existing))
                setup._process_optimize_sample(str(proj_missing))

            self.assertEqual(0o700, stat.S_IMODE((proj_existing / "99-output-backup").lstat().st_mode))
            self.assertEqual(0o700, stat.S_IMODE((proj_missing / "99-output-backup").lstat().st_mode))

    def test_preserve_existing_valid_root_p2p_symlink_when_multiple_root_workbooks_exist(self) -> None:
        from tools import _package_common as package

        with tempfile.TemporaryDirectory(dir=owned_test_root(), prefix="wt-rd1-p2plink-") as tmp:
            proj = Path(tmp).resolve() / "site-multi"
            proj.mkdir(parents=True)
            wb_a = _make_minimal_xlsx(proj / "Cluster_P2P_20261010.xlsx")
            wb_b = _make_minimal_xlsx(proj / "Cluster_P2P_20261019.xlsx")
            (proj / "p2p.xlsx").symlink_to(wb_b.name)

            # Without --p2p-file, unversioned multiple root workbooks preserve existing valid root p2p.xlsx symlink
            self.assertEqual(wb_b, package.select_project_p2p_source(proj))

            # Explicit non-'p2p' root workbook previously linked via --p2p-file is also preserved alongside P2P candidates
            proj2 = Path(tmp).resolve() / "site-custom"
            proj2.mkdir(parents=True)
            custom_wb = _make_minimal_xlsx(proj2 / "Customer_Wiring_Sheet.xlsx")
            _make_minimal_xlsx(proj2 / "Cluster_P2P_v2.0.xlsx")
            (proj2 / "p2p.xlsx").symlink_to(custom_wb.name)
            self.assertEqual(custom_wb, package.select_project_p2p_source(proj2))
            self.assertEqual(wb_a, package.select_project_p2p_source(proj, wb_a.name))

    def test_p2p_project_rules_handles_symlinked_tmp_parent_and_rejects_project_symlink(self) -> None:
        from tools import p2p_project_rules as rules_mod

        with tempfile.TemporaryDirectory(dir=owned_test_root(), prefix="wt-rd1-rules-") as tmp:
            real_base = Path(tmp).resolve()
            http_root = real_base / "real-zone/http"
            project_real = http_root / "DAY0-Prepare/site-alpha"
            (project_real / "p2p-rules").mkdir(parents=True, mode=0o700)
            expected_bytes = b"[Eth-SW]\nswp1,swp1\n"
            (project_real / "p2p-rules/02-port-mapping.log").write_bytes(expected_bytes)

            # Simulate macOS /tmp -> /private/tmp symlinked parent directory
            alias_zone = real_base / "tmp-link"
            alias_zone.symlink_to(real_base / "real-zone")
            via_symlink_parent = alias_zone / "http/DAY0-Prepare/site-alpha"

            snap = rules_mod.read_project_port_map(http_root, project=via_symlink_parent)
            self.assertEqual(expected_bytes, snap.data)
            self.assertEqual(project_real, snap.project)

            # A symlinked project leaf itself must still fail closed!
            leaf_alias = http_root / "DAY0-Prepare/site-alias"
            leaf_alias.symlink_to("site-alpha")
            with self.assertRaises(rules_mod.ProjectRulesError):
                rules_mod.read_project_port_map(http_root, project=leaf_alias)

    def test_generate_monitor_html_air_skips_prod_info_extractors_and_anchors_link_3day_window(self) -> None:
        html_mod = _load_script_module("wt_rd1_monitor_html", "monitor/generate-monitor-html.py")

        with tempfile.TemporaryDirectory(dir=owned_test_root(), prefix="wt-rd1-monair-") as tmp:
            root = Path(tmp).resolve()
            empty = root / "empty"
            empty.mkdir()
            eth_info = root / "eth-info"
            ib_info = root / "ib-info"
            ufm_info = root / "ufm-info"
            nv_info = root / "nvsw-info"
            spx_link = root / "eth_spx-link"
            for d in (eth_info, ib_info, ufm_info, nv_info, spx_link):
                d.mkdir()

            _write_tar_archive(ib_info / "20261018-0100.tar.gz", {"ib-sw01.info": "stub\n"}, environment=None)
            _write_tar_archive(ufm_info / "20261018-0100.tar.gz", {"ufm01.info": "stub\n"}, environment=None)
            _write_tar_archive(nv_info / "20261018-0100.tar.gz", {"nv-sw01.info": "stub\n"}, environment=None)

            csv_header = (
                "Hostname,Interface,Effective-BER,Effective-Error,"
                "Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,"
                "PFC-Send,Oper-Status,Peer,Peer-Interface\n"
            )
            # Historical snapshots >30 days older than wall-clock datetime.now():
            # 20261018-1200 and 20261016-1200 are within 8 days of max_snap_ts (2026-10-18 12:00);
            # 20261009-1200 is 9 days older than max_snap_ts and must be outside the 8-day window.
            (spx_link / "20261018-1200.csv").write_text(
                csv_header + "AIR-oob-leaf01,swp1,1E-12,0,1,2026-10-18,12:00:00,0,0,0,up,AIR-oob-spine01,swp1\n",
                encoding="utf-8",
            )
            (spx_link / "20261016-1200.csv").write_text(
                csv_header + "AIR-oob-leaf01,swp1,1E-12,0,0,2026-10-16,12:00:00,0,0,0,up,AIR-oob-spine01,swp1\n",
                encoding="utf-8",
            )
            (spx_link / "20261009-1200.csv").write_text(
                csv_header + "AIR-oob-leaf99,swp9,1E-5,9,9,2026-10-09,12:00:00,0,0,0,down,AIR-oob-spine01,swp9\n",
                encoding="utf-8",
            )

            extracted_tars: list[Path] = []
            real_extract = html_mod.extract_info_files

            def spy_extract(tar_path: Path, *args, **kwargs):
                extracted_tars.append(Path(tar_path))
                return real_extract(tar_path, *args, **kwargs)

            output = root / "monitor-air.html"
            log_file = root / "generate-monitor.log"
            status_stub = {
                "available": False,
                "source": "none",
                "project": "site-air",
                "generated_at": "",
                "counts": {},
                "devices": [],
            }
            with mock.patch.object(html_mod, "extract_info_files", side_effect=spy_extract), \
                 mock.patch.object(html_mod, "load_ufm_status", side_effect=AssertionError("load_ufm_status called in air scope")), \
                 mock.patch.object(html_mod, "load_ztp_status", return_value=status_stub), \
                 mock.patch.object(html_mod, "load_dynamic_air_inventory", return_value=[]), \
                 mock.patch.multiple(
                     html_mod,
                     generation_lock=partial(html_mod.generation_lock, root / ".generate-monitor-html.lock"),
                     ETH_INFO_DIR=eth_info,
                     SPX_LINK_DIR=spx_link,
                     IB_INFO_DIR=ib_info,
                     UFM_INFO_DIR=ufm_info,
                     IBL_LINK_DIR=empty,
                     NV_INFO_DIR=nv_info,
                     NVL_LINK_DIR=empty,
                     P2P_OUTPUT_DIR=empty,
                     OUTPUT=output,
                     LOG_FILE=log_file,
                 ):
                html_mod.main("air")

            self.assertEqual([], extracted_tars, "air scope must not extract ib-info or nvsw-info archives")
            rendered = output.read_text(encoding="utf-8")
            self.assertIn("AIR-oob-leaf01", rendered)
            self.assertNotIn("AIR-oob-leaf99", rendered)
            self.assertIn("Found 2 7-day CSV snapshots", log_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
