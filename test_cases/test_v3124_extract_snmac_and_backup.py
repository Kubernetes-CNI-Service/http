#!/usr/bin/env python3
"""v3.1.24 WT-24-1D direct & workflow tests.

Covers:
1. `#16` `tools/helper-extract-snmac.py`:
   - `helper-*` governance (`chmod 0755`, stdlib + `tools.{cli_args,device_identity,fs_atomic}` only,
     zero third-party imports, `--help` in minimal `-I` environment with zero side effects,
     `allow_abbrev=False`, no `-v/--verbose`, unreferenced by other production scripts).
   - Extraction of `sn`, `eth0_mac`, `eth1_mac` across Cumulus (`decode-syseeprom` + `ip -o link`),
     NVOS IB (`nv show platform` + `eth0`), NVOS NVLink (`nv show platform` + `ip addr`),
     UFM (`dmidecode` System Information Serial Number + `eno8303`/`eno8403` + `01-global.yaml`
     regex interface alias), and newest `99-output-backup/*-backup/devices_config.csv` fallback.
   - Placeholder SN & zero/broadcast MAC rejection, `--scope {prod,air,all}`, `--check` exit codes,
     `--overwrite-conflicts`, `--json`, column layout preservation, and zero-write idempotency.
2. `#28, #32, #34` `ztp/backup/yaml-collect.py`:
   - `64 MiB` `startup.yaml` limit (`> 100 KiB` succeeding end-to-end while small commands stay capped at `64 KiB`).
   - Passwordless `sudo -n` tried first before `sudo -S -p '' -- cat` fallback.
   - `--passwords-json-fd FD` per-platform (`eth`/`spx`/`ib`/`nvl`) passwords + early Web failure `[HTTP_ZTP_TASK_RESULT]` marker.
   - `HTTP_BACKUP_MAX_WORKERS` (`64` default, clamped `1..128`), fast `socket.getaddrinfo` skip on
     unreachable/already-tried hostname fallback, single-SSH batched post-auth metadata read,
     and `root` (`euid=0`) compatibility + `fchown` on operator-owned `99-output-backup`.
3. `#40` `tools/tar-for-download.py`:
   - Default archive name `/tmp/<project>-download-<YYYYMMDD>.tar.gz`, `-o <existing_dir>` directory
     expansion, preservation of explicit `-o <file>.tar.gz`, and `HELP_EPILOG` `*-download-*.tar.gz`.
"""

from __future__ import annotations

import ast
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HELPER_SCRIPT = ROOT / "tools/helper-extract-snmac.py"
YAML_COLLECT_SCRIPT = ROOT / "ztp/backup/yaml-collect.py"
TAR_DOWNLOAD_SCRIPT = ROOT / "tools/tar-for-download.py"


def _owned_temp_root() -> Path:
    base = Path(os.environ.get("HTTP_TEST_OWNED_ROOT") or tempfile.gettempdir())
    base.mkdir(parents=True, exist_ok=True)
    return base


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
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


def _write_tar_gz(archive_path: Path, members: dict[str, str]) -> Path:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "w:gz") as tf:
        for name, text in members.items():
            raw = text.encode("utf-8")
            ti = tarfile.TarInfo(name)
            ti.size = len(raw)
            ti.mode = 0o644
            ti.mtime = 1798000000
            tf.addfile(ti, io.BytesIO(raw))
    return archive_path


def _cmd_block(cmd: str, body: str) -> str:
    return (
        "\n####################################################\n"
        f"# Execute Command: {cmd}\n"
        "####################################################\n"
        f"{body.rstrip()}\n"
    )


class HelperExtractSnMacTests(unittest.TestCase):
    """Direct & project-workflow tests for `tools/helper-extract-snmac.py` (`#16`)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="v3124-snmac-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def test_executable_safe_help_in_minimal_env_stdlib_only_and_strict_cli(self) -> None:
        self.assertTrue(HELPER_SCRIPT.is_file(), "tools/helper-extract-snmac.py must exist")
        self.assertTrue(os.access(HELPER_SCRIPT, os.X_OK), "helper-extract-snmac.py must be executable")
        self.assertEqual(0o755, stat.S_IMODE(HELPER_SCRIPT.stat().st_mode))

        # 1) AST check: zero third-party imports anywhere in helper-extract-snmac.py
        source = HELPER_SCRIPT.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(HELPER_SCRIPT))
        forbidden_pkgs = {"yaml", "pandas", "openpyxl", "numpy", "jinja2", "xlsxwriter"}
        imported_roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_roots.add(alias.name.split(".", 1)[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_roots.add(node.module.split(".", 1)[0])
        self.assertTrue(imported_roots.isdisjoint(forbidden_pkgs), imported_roots)

        # 2) `--help` in isolated `-I` environment with empty working dir -> rc=0, usage:, zero side effects
        caller_dir = self.base / "empty-caller"
        caller_dir.mkdir()
        minimal_env = {
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": str(self.base),
        }
        help_res = subprocess.run(
            [sys.executable, "-I", "-B", str(HELPER_SCRIPT), "--help"],
            cwd=caller_dir,
            env=minimal_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(0, help_res.returncode, help_res.stdout + help_res.stderr)
        self.assertIn("usage:", help_res.stdout.casefold())
        for flag in ("--project", "--csv", "--info", "--scope", "--check", "--overwrite-conflicts", "--json"):
            self.assertIn(flag, help_res.stdout)
        self.assertNotIn("--verbose", help_res.stdout)
        self.assertEqual([], list(caller_dir.iterdir()))

        # 3) `allow_abbrev=False` and retired `-v`/`--verbose` exit 2
        for bad_args in (["--ch"], ["--overw"], ["-v"], ["--verbose"]):
            with self.subTest(bad_args=bad_args):
                bad_res = subprocess.run(
                    [sys.executable, "-B", str(HELPER_SCRIPT), *bad_args],
                    cwd=caller_dir,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(2, bad_res.returncode, bad_res.stdout + bad_res.stderr)

    def _build_multi_family_project(self) -> Path:
        proj = self.base / "DAY0-Prepare/2099-site-alpha"
        (proj / "99-output-monitor/ethernet/eth-info").mkdir(parents=True)
        (proj / "99-output-monitor/infiniband/ib-info").mkdir(parents=True)
        (proj / "99-output-monitor/infiniband/ufm-info").mkdir(parents=True)
        (proj / "99-output-monitor/nvlink/nvsw-info").mkdir(parents=True)
        (proj / "99-output-backup/20261223_0105-prod-backup").mkdir(parents=True)

        (proj / "01-global.yaml").write_text(
            "schema_version: 2\n"
            "servers:\n"
            "  - ufm:\n"
            "      vip: 198.51.100.210\n"
            "      interfaces:\n"
            "        alias:\n"
            "          eth0: enp94s0f0   # custom mgmt NIC via regex parser\n"
            "          eth1: eno8403\n",
            encoding="utf-8",
        )

        # Cumulus `.info`: decode-syseeprom Product Serial Number + `ip -o link` (single-line!) + zero/bcast MACs
        cumulus_info = (
            "====================================================\n"
            "Device:       eth-leaf01.example.invalid\n"
            "Switch Type:  ETH (MSN4700)\n"
            "====================================================\n"
            + _cmd_block(
                "decode-syseeprom",
                "TlvInfo Header:\n"
                "Product Name         0x21  12 MSN4700\n"
                "Product Serial Number 0x23 12 mt2624eth001\n",
            )
            + _cmd_block(
                "ip -o link",
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 \\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master mgmt \\    link/ether 02-00-00-10-00-01 brd ff:ff:ff:ff:ff:ff\n"
                "3: eth1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 \\    link/ether 0200.0010.0002 brd ff:ff:ff:ff:ff:ff\n"
                "4: dummy0: <BROADCAST,NOARP> \\    link/ether ff:ff:ff:ff:ff:ff brd ff:ff:ff:ff:ff:ff\n",
            )
        )
        # AIR Cumulus VX `.info`: synthetic MAC serial must be rejected as hardware SN
        air_info = (
            "====================================================\n"
            "Device:       air-leaf01.example.invalid\n"
            "Switch Type:  ETH (VX)\n"
            "====================================================\n"
            + _cmd_block(
                "nv show platform",
                "operational        applied\n"
                "-----------------  -----------\n"
                "system-type        VX\n"
                "serial-number      02:00:00:99:00:01\n",
            )
            + _cmd_block(
                "ip -br link show eth0",
                "eth0             UP             02:00:00:99:00:01 <BROADCAST,MULTICAST,UP,LOWER_UP>\n",
            )
        )
        _write_tar_gz(
            proj / "99-output-monitor/ethernet/eth-info/20261223-0100.tar.gz",
            {
                "monitor/eth-leaf01.example.invalid.info": cumulus_info,
                "monitor/air-leaf01.example.invalid.info": air_info,
            },
        )

        # NVOS IB `.info`: `nv show platform` + `eth0` only (`eth1_mac` comes from backup CSV fallback!)
        ib_info = (
            "====================================================\n"
            "Device:       ib-spine01.example.invalid\n"
            "Switch Type:  IB (Q3400)\n"
            "====================================================\n"
            + _cmd_block(
                "nv show platform",
                "operational        applied\n"
                "-----------------  -----------\n"
                "system-type        Q3400\n"
                "serial-number      mt2624ib0001\n",
            )
            + _cmd_block(
                "ip -br link show eth0",
                "eth0             UP             02:00:00:20:00:01 <BROADCAST,MULTICAST,UP,LOWER_UP>\n",
            )
        )
        _write_tar_gz(
            proj / "99-output-monitor/infiniband/ib-info/20261223-0100.tar.gz",
            {"monitor/ib-spine01.example.invalid.info": ib_info},
        )

        # NVOS NVLink `.info`: `nv show platform` + `ip addr` (`eth0` + `eth1`)
        nvl_info = (
            "====================================================\n"
            "Device:       nvl-sw01.example.invalid\n"
            "Switch Type:  NVLINK (MNV3400)\n"
            "====================================================\n"
            + _cmd_block(
                "nv show platform",
                "operational        applied\n"
                "-----------------  -----------\n"
                "system-type        MNV3400\n"
                "serial-number      MT2624NVL001\n",
            )
            + _cmd_block(
                "ip addr",
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
                "    link/ether 02:00:00:30:00:01 brd ff:ff:ff:ff:ff:ff\n"
                "    inet 192.0.2.31/24 brd 192.0.2.255 scope global eth0\n"
                "3: eth1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
                "    link/ether 02:00:00:30:00:02 brd ff:ff:ff:ff:ff:ff\n"
                "    inet 198.51.100.31/24 brd 198.51.100.255 scope global eth1\n",
            )
        )
        _write_tar_gz(
            proj / "99-output-monitor/nvlink/nvsw-info/20261223-0100.tar.gz",
            {"monitor/nvl-sw01.example.invalid.info": nvl_info},
        )

        # UFM `.info`: full `dmidecode` with `System Information` Serial Number (plus Base Board decoy!)
        ufm_info = (
            "====================================================\n"
            "Device:       ufm01.example.invalid\n"
            "Server Type:  UFM\n"
            "====================================================\n"
            + _cmd_block(
                "dmidecode",
                "Handle 0x0001, DMI type 1, 27 bytes\n"
                "System Information\n"
                "\tManufacturer: NVIDIA\n"
                "\tProduct Name: UFM-Appliance\n"
                "\tSerial Number: mt2624ufm001\n"
                "\n"
                "Handle 0x0002, DMI type 2, 15 bytes\n"
                "Base Board Information\n"
                "\tSerial Number: BOARDDECOY99\n",
            )
            + _cmd_block(
                "ip -br link",
                "lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP>\n"
                "enp94s0f0        UP             02:00:00:40:00:01 <BROADCAST,MULTICAST,UP,LOWER_UP>\n"
                "eno8403          UP             02:00:00:40:00:02 <BROADCAST,MULTICAST,UP,LOWER_UP>\n",
            )
        )
        _write_tar_gz(
            proj / "99-output-monitor/infiniband/ufm-info/20261223-0100.tar.gz",
            {
                "monitor/ufm01.example.invalid.info": ufm_info,
                "monitor/ufm01.example.invalid.ha": "Device: ufm01.example.invalid\n",
            },
        )

        # Backup CSV fallback: provides `ib-spine01` missing `eth1_mac` (and `eth-leaf02` only in backup CSV!)
        (proj / "99-output-backup/20261223_0105-prod-backup/devices_config.csv").write_text(
            "hostname,type,sn,eth0_ip,eth0_pfx,eth0_gw,eth0_mac,eth1_ip,eth1_pfx,eth1_gw,eth1_mac\n"
            "ib-spine01,ib,MT2624IB0001,192.0.2.21,24,192.0.2.1,02:00:00:20:00:01,198.51.100.21,24,198.51.100.1,02:00:00:20:00:02\n"
            "eth-leaf02,eth,MT2624ETH002,192.0.2.12,24,192.0.2.1,02:00:00:10:00:11,,,,02:00:00:10:00:12\n",
            encoding="utf-8",
        )

        (proj / "02-devices_config.csv").write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,vlan_id,svi_ip,sn\n"
            "eth-leaf01,eth,leaf,192.0.2.11,24,192.0.2.1,,,,,,198.51.100.251,100,203.0.113.1,\n"
            "eth-leaf02,eth,leaf,192.0.2.12,24,192.0.2.1,02-00-00-10-00-11,,,,NA,198.51.100.252,100,203.0.113.2,NA\n"
            "ib-spine01,ib,NA,192.0.2.21,24,192.0.2.1,,,,,,,,,NA\n"
            "nvl-sw01.example.invalid,nvl,NA,192.0.2.31,24,192.0.2.1,02:00:00:30:00:01,,,,,,,,\n"
            "ufm01,server_ufm,NA,198.51.100.211,24,198.51.100.1,,,,,,,,,\n"
            "air-leaf01,air,leaf,192.0.2.11,24,192.0.2.1,,,,,,,,,\n",
            encoding="utf-8",
        )
        return proj

    def test_auto_discovery_multi_family_extraction_check_apply_and_zero_write_idempotency(self) -> None:
        proj = self._build_multi_family_project()
        csv_path = proj / "02-devices_config.csv"
        orig_bytes = csv_path.read_bytes()
        orig_stat = csv_path.stat()

        # 1) `--check` (read-only): exits 0 when 0 conflicts, previews `[FILL]`, does NOT touch CSV
        check_res = subprocess.run(
            [sys.executable, "-B", str(HELPER_SCRIPT), "-p", str(proj), "--check"],
            capture_output=True, text=True, timeout=20, check=False,
        )
        self.assertEqual(0, check_res.returncode, check_res.stdout + check_res.stderr)
        self.assertIn("[FILL]", check_res.stdout)
        self.assertEqual(orig_bytes, csv_path.read_bytes())
        self.assertEqual((orig_stat.st_ino, orig_stat.st_mtime_ns), (csv_path.stat().st_ino, csv_path.stat().st_mtime_ns))

        # 2) Apply mode (`--scope prod` default) with `--json`
        apply_res = subprocess.run(
            [sys.executable, "-B", str(HELPER_SCRIPT), "-p", str(proj), "--json"],
            capture_output=True, text=True, timeout=20, check=False,
        )
        self.assertEqual(0, apply_res.returncode, apply_res.stdout + apply_res.stderr)
        summary = json.loads(apply_res.stdout)
        self.assertTrue(summary["wrote_file"])
        self.assertEqual(0, summary["conflict_count"])
        self.assertGreaterEqual(summary["filled_count"], 11)

        lines = csv_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,vlan_id,svi_ip,sn",
            lines[0],
        )
        by_host = {row.split(",")[0]: row.split(",") for row in lines[1:]}
        # Cumulus: SN uppercased, MACs colon-lowercased, VLAN/lo_ip preserved
        self.assertEqual("02:00:00:10:00:01", by_host["eth-leaf01"][6])
        self.assertEqual("02:00:00:10:00:02", by_host["eth-leaf01"][10])
        self.assertEqual("198.51.100.251", by_host["eth-leaf01"][11])
        self.assertEqual("100", by_host["eth-leaf01"][12])
        self.assertEqual("MT2624ETH001", by_host["eth-leaf01"][14])
        # Backup-only device `eth-leaf02`: existing `02-00-00-10-00-11` kept as-is, `NA` eth1_mac & sn filled!
        self.assertEqual("02-00-00-10-00-11", by_host["eth-leaf02"][6])
        self.assertEqual("02:00:00:10:00:12", by_host["eth-leaf02"][10])
        self.assertEqual("MT2624ETH002", by_host["eth-leaf02"][14])
        # IB switch: `sn` + `eth0_mac` from ib-info, `eth1_mac` from backup CSV fallback!
        self.assertEqual("02:00:00:20:00:01", by_host["ib-spine01"][6])
        self.assertEqual("02:00:00:20:00:02", by_host["ib-spine01"][10])
        self.assertEqual("MT2624IB0001", by_host["ib-spine01"][14])
        # NVLink switch: exact FQDN match
        self.assertEqual("02:00:00:30:00:01", by_host["nvl-sw01.example.invalid"][6])
        self.assertEqual("02:00:00:30:00:02", by_host["nvl-sw01.example.invalid"][10])
        self.assertEqual("MT2624NVL001", by_host["nvl-sw01.example.invalid"][14])
        # UFM: `System Information` SN (NOT `BOARDDECOY99`!) + regex alias `enp94s0f0` -> eth0_mac, `eno8403` -> eth1_mac
        self.assertEqual("02:00:00:40:00:01", by_host["ufm01"][6])
        self.assertEqual("02:00:00:40:00:02", by_host["ufm01"][10])
        self.assertEqual("MT2624UFM001", by_host["ufm01"][14])
        # AIR row untouched under `--scope prod`
        self.assertEqual("", by_host["air-leaf01"][6])
        self.assertEqual("", by_host["air-leaf01"][14])

        # 3) Second run idempotency: ZERO disk write when `to_fill == 0` (exact same inode & mtime_ns)
        after_first = csv_path.stat()
        idem_res = subprocess.run(
            [sys.executable, "-B", str(HELPER_SCRIPT), "-p", str(proj), "--json"],
            capture_output=True, text=True, timeout=20, check=False,
        )
        self.assertEqual(0, idem_res.returncode, idem_res.stdout + idem_res.stderr)
        idem_doc = json.loads(idem_res.stdout)
        self.assertFalse(idem_doc["wrote_file"])
        self.assertEqual(0, idem_doc["filled_count"])
        after_second = csv_path.stat()
        self.assertEqual((after_first.st_ino, after_first.st_mtime_ns), (after_second.st_ino, after_second.st_mtime_ns))

        # 4) `--scope air`: fills `air-leaf01` `eth0_mac` while rejecting VX MAC-shaped serial as `sn`
        air_res = subprocess.run(
            [sys.executable, "-B", str(HELPER_SCRIPT), "-p", str(proj), "--scope", "air", "--json"],
            capture_output=True, text=True, timeout=20, check=False,
        )
        self.assertEqual(0, air_res.returncode, air_res.stdout + air_res.stderr)
        air_lines = csv_path.read_text(encoding="utf-8").splitlines()
        air_row = next(r.split(",") for r in air_lines[1:] if r.startswith("air-leaf01,"))
        self.assertEqual("02:00:00:99:00:01", air_row[6])
        self.assertEqual("", air_row[14])

    def test_conflict_handling_check_exit_1_and_overwrite_conflicts(self) -> None:
        info_file = self.base / "eth-leaf01.info"
        info_file.write_text(
            "Device: eth-leaf01.example.invalid\n"
            + _cmd_block("nv show platform", "serial-number      MT2624REAL01\n")
            + _cmd_block(
                "ip -o link",
                "2: eth0: <UP> \\ link/ether 02:00:00:aa:bb:01 brd ff:ff:ff:ff:ff:ff\n"
                "3: eth1: <UP> \\ link/ether 02:00:00:aa:bb:02 brd ff:ff:ff:ff:ff:ff\n",
            ),
            encoding="utf-8",
        )
        csv_file = self.base / "02-devices_config.csv"
        initial_csv = (
            "hostname,type,eth0_mac,eth1_mac,sn\n"
            "eth-leaf01,eth,02:00:00:ff:ff:99,,MT2624WRONG9\n"
        )
        csv_file.write_text(initial_csv, encoding="utf-8")

        # 1) `--check` exits 1 when conflicts exist and does not modify file
        chk = subprocess.run(
            [sys.executable, "-B", str(HELPER_SCRIPT), "--csv", str(csv_file), "--info", str(info_file), "--check"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(1, chk.returncode, chk.stdout + chk.stderr)
        self.assertIn("[CONFLICT]", chk.stdout + chk.stderr)
        self.assertIn("[FILL]", chk.stdout)
        self.assertEqual(initial_csv, csv_file.read_bytes().decode("utf-8"))

        # 2) Default mode without `--overwrite-conflicts`: fills empty `eth1_mac`, preserves conflicts, exits 1
        partial = subprocess.run(
            [sys.executable, "-B", str(HELPER_SCRIPT), "--csv", str(csv_file), "--info", str(info_file)],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(1, partial.returncode)
        self.assertEqual(
            "hostname,type,eth0_mac,eth1_mac,sn\n"
            "eth-leaf01,eth,02:00:00:ff:ff:99,02:00:00:aa:bb:02,MT2624WRONG9\n",
            csv_file.read_text(encoding="utf-8"),
        )

        # 3) `--overwrite-conflicts`: replaces conflicting `sn` and `eth0_mac`, exits 0
        ow = subprocess.run(
            [
                sys.executable, "-B", str(HELPER_SCRIPT),
                "--csv", str(csv_file), "--info", str(info_file),
                "--overwrite-conflicts", "--json",
            ],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(0, ow.returncode, ow.stdout + ow.stderr)
        ow_doc = json.loads(ow.stdout)
        self.assertEqual(0, ow_doc["conflict_count"])
        self.assertEqual(2, ow_doc["overwritten_count"])
        self.assertEqual(
            "hostname,type,eth0_mac,eth1_mac,sn\n"
            "eth-leaf01,eth,02:00:00:aa:bb:01,02:00:00:aa:bb:02,MT2624REAL01\n",
            csv_file.read_text(encoding="utf-8"),
        )

    def test_p1_4_ufm_ip_addr_single_nic_alias_duplicate_mac_guard_and_missing_sn_warn(self) -> None:
        helper_mod = _load_module("v3124_helper_snmac_mod", HELPER_SCRIPT)
        # 1) Single-NIC UFM alias defining eth0=eno8403 without eth1 -> eth1_cands=[] & eth1_mac != eth0_mac!
        ufm_single_info = (
            "Device: ufm-single\nServer Type: UFM\n"
            + _cmd_block(
                "ip addr",
                "2: eno8403: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
                "    link/ether 02:00:00:55:00:01 brd ff:ff:ff:ff:ff:ff\n"
                "    inet 198.51.100.51/24 scope global eno8403\n"
                "3: enp65s0f0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
                "    link/ether 02:00:00:55:00:09 brd ff:ff:ff:ff:ff:ff\n"
                "    inet 203.0.113.51/24 scope global enp65s0f0\n",
            )
        )
        facts_single = helper_mod.extract_facts_from_info_text(
            ufm_single_info,
            fallback_hostname="ufm-single",
            source_label="ufm-single.info",
            ufm_aliases={"eth0": "eno8403"},
        )
        self.assertIsNotNone(facts_single)
        self.assertEqual("02:00:00:55:00:01", facts_single.eth0_mac)
        self.assertEqual("", facts_single.eth1_mac, "eth1_mac must be empty when only eth0 is aliased or equal to eth0_mac")

        # 2) UFM eth0_ip / eth1_ip resolved via ip addr + missing `sn` column emits [WARN] to stderr
        info_path = self.base / "ufm-ip.info"
        info_path.write_text(ufm_single_info, encoding="utf-8")
        no_sn_csv = self.base / "no-sn-devices.csv"
        no_sn_csv.write_text(
            "hostname,type,eth0_ip,eth0_mac,eth1_ip,eth1_mac\n"
            "ufm-single,server_ufm,203.0.113.51,,198.51.100.51,\n",
            encoding="utf-8",
        )
        res = subprocess.run(
            [sys.executable, "-B", str(HELPER_SCRIPT), "--csv", str(no_sn_csv), "--info", str(info_path)],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(0, res.returncode, res.stdout + res.stderr)
        self.assertIn("[WARN]", res.stderr)
        self.assertIn("sn", res.stderr.casefold())
        self.assertEqual(
            "hostname,type,eth0_ip,eth0_mac,eth1_ip,eth1_mac\n"
            "ufm-single,server_ufm,203.0.113.51,02:00:00:55:00:09,198.51.100.51,02:00:00:55:00:01\n",
            no_sn_csv.read_text(encoding="utf-8"),
        )


class YamlCollectV3124Tests(unittest.TestCase):
    """Tests for `ztp/backup/yaml-collect.py` (`#28, #32, #34`)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.backup = _load_module("v3124_yaml_collect", YAML_COLLECT_SCRIPT)

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="v3124-yc-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.backup._AUTH_MODES.clear()

    def _stage_collector_tree(self) -> tuple[Path, Path]:
        repo = self.base / "repo"
        for rel in (
            "ztp/backup/yaml-collect.py",
            "ztp/tools/_bounded_process.py",
            "ztp/tools/_bounded_process_launcher.py",
            "ztp/tools/environment_probe.py",
            "ztp/tools/dynamic_air_inventory.py",
            "tools/cli_args.py",
            "tools/device_identity.py",
            "tools/devices_csv.py",
            "tools/hostname_ranges.py",
        ):
            src = ROOT / rel
            dst = repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        proj = repo / "DAY0-Prepare/site"
        out_backup = proj / "99-output-backup"
        out_backup.mkdir(parents=True, mode=0o700)
        os.chmod(out_backup, 0o700)
        (repo / "ztp/backup/yaml-backup").symlink_to(out_backup, target_is_directory=True)
        return repo / "ztp/backup/yaml-collect.py", proj

    def test_backup_current_then_active_project(self):
        local, project = self.base / 'backup', self.base / 'project'
        local.mkdir()
        project.mkdir()
        (local/'project-files').symlink_to(project)
        name = '02-devices_config.csv'
        (project/name).touch()
        self.assertEqual(Path(self.backup._inventory_paths(local, 'prod')[0]).resolve(),project/name)
        self.assertEqual(Path(self.backup._backup_root(local)).resolve(),project/'99-output-backup')
        (local/name).touch()
        (local/'yaml-backup').mkdir()
        self.assertEqual(Path(self.backup._inventory_paths(local, 'prod')[0]),local/name)
        self.assertEqual(Path(self.backup._backup_root(local)),local/'yaml-backup')

    def test_operator_key_is_shared_by_login_and_reads(self):
        from types import SimpleNamespace
        worker = _load_module("v27_yaml_worker", ROOT / "monitor/switch-collection-worker.py")
        home = self.base / "operator"
        keys = home / ".ssh"
        keys.mkdir(parents=True, mode=0o700)
        ed, rsa = keys / "id_ed25519", keys / "id_rsa"
        for path in (ed, rsa):
            path.write_text("sentinel")
            path.chmod(0o600)
        env = worker._apply_operator_ssh_env({"HTTP_ZTP_ROOT_PARENT": "1"}, SimpleNamespace(home=str(home)))
        backup = self.backup
        with (
            mock.patch.dict(os.environ, env),
            mock.patch.object(backup.os, "geteuid", return_value=0),
            mock.patch.object(backup, "_ssh_binary", return_value="/usr/bin/ssh"),
            mock.patch.object(backup, "_run_bounded_process") as run,
        ):
            for command in ("true", "sudo -n cat /etc/nvue.d/startup.yaml"):
                backup._run_ssh("cumulus", "192.0.2.1", command, 10, backup._KEY_AUTH_OPTS)
                argv = run.call_args.args[0]
                self.assertEqual([str(ed), str(rsa)], [argv[i+1] for i, x in enumerate(argv) if x == "-i"])
                self.assertIn("IdentitiesOnly=yes", argv)
                self.assertNotIn("sentinel", str(argv))
            ed.unlink()
            ed.symlink_to(rsa)
            backup._run_ssh("admin", "192.0.2.2", "true", 10, backup._KEY_AUTH_OPTS)
            self.assertNotIn(str(ed), run.call_args.args[0])
            self.assertIn(str(rsa), run.call_args.args[0])
            backup._run_ssh("admin", "192.0.2.2", "true", 10, backup._PASSWORD_AUTH_BASE_OPTS)
            self.assertNotIn("-i", run.call_args.args[0])
            os.environ.pop("HTTP_ZTP_ROOT_PARENT")
            backup._run_ssh("admin", "192.0.2.2", "true", 10, backup._KEY_AUTH_OPTS)
            self.assertNotIn("-i", run.call_args.args[0])

    def test_bounded_source_diagnostics_without_relaxation(self):
        collector, _ = self._stage_collector_tree()
        src = collector.parent.parent / "tools/_bounded_process.py"
        with mock.patch.object(self.backup, "__file__", str(collector)):
            for mode, reason in ((0o666, "permissions"), (0o644, "digest")):
                src.chmod(mode)
                if reason == "digest":
                    src.write_bytes(src.read_bytes()+b" ")
                with self.assertRaises(ValueError) as failure:
                    self.backup._read_bounded_source(src.name)
                self.assertIn(str(src), str(failure.exception))
                self.assertIn(f"owner={src.stat().st_uid}", str(failure.exception))
                self.assertIn(f"euid={os.geteuid()}", str(failure.exception))
                self.assertIn(reason, str(failure.exception))

    def test_large_startup_yaml_over_100kib_succeeds_while_small_cmd_stays_bounded(self) -> None:
        self.assertEqual(64 * 1024, self.backup.MAX_SSH_OUTPUT_BYTES)
        self.assertEqual(64 * 1024 * 1024, getattr(self.backup, "MAX_YAML_OUTPUT_BYTES", None))

        collector, proj = self._stage_collector_tree()
        csv_path = proj / "02-devices_config.csv"
        csv_path.write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            "leaf-big01,eth,leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11\n",
            encoding="utf-8",
        )
        (collector.parent / "02-devices_config.csv").symlink_to(csv_path)

        # Build a ~220 KiB realistic startup.yaml (> 100 KiB and > 65536 bytes!)
        lines = ["- set:", "    system:", "      hostname: leaf-big01", "    interface:"]
        for idx in range(3600):
            lines.append(f"      swp{idx}:")
            lines.append(f"        description: port-segment-{idx:04d}-0123456789abcdef")
        big_yaml = "\n".join(lines) + "\n"
        self.assertGreater(len(big_yaml.encode("utf-8")), 180 * 1024)
        big_yaml_file = self.base / "remote-startup.yaml"
        big_yaml_file.write_text(big_yaml, encoding="utf-8")

        fake_bin = self.base / "bin"
        fake_bin.mkdir()
        fake_ssh = fake_bin / "ssh"
        fake_ssh.write_text(
            f"#!{sys.executable}\n"
            "import os, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "if args == ['-V']:\n"
            "    sys.stderr.write('OpenSSH_9.9p1\\n'); sys.exit(0)\n"
            "if '-G' in args:\n"
            "    sys.stdout.write('knownhostscommand /usr/bin/printf\\n'); sys.exit(0)\n"
            "cmd = args[-1]\n"
            "if os.environ.get('FLOOD_SMALL_CMD') == '1' and cmd == 'hostname -s':\n"
            "    sys.stdout.write('H' * 150000)\n"
            "    sys.exit(0)\n"
            "if cmd == 'true':\n"
            "    sys.exit(0)\n"
            "if cmd.startswith('hostname'):\n"
            "    sys.stdout.write('leaf-big01\\n'); sys.exit(0)\n"
            "if 'eth0/address' in cmd:\n"
            "    sys.stdout.write('02:00:00:00:00:11\\n'); sys.exit(0)\n"
            "if 'serial-number' in cmd:\n"
            "    sys.stdout.write('MT2624BIG001\\n'); sys.exit(0)\n"
            "if cmd.startswith('sudo -n cat '):\n"
            f"    sys.stdout.buffer.write(pathlib.Path({str(big_yaml_file)!r}).read_bytes())\n"
            "    sys.exit(0)\n"
            "if '__HTTP_NET_META_BEGIN__' in cmd:\n"
            "    sys.stdout.write(\n"
            "        '__HTTP_NET_META_BEGIN__\\n'\n"
            "        'ETH1_MAC=02:00:00:00:00:12\\n'\n"
            "        'ETH0_CIDR=192.0.2.11/24\\n'\n"
            "        'ETH0_LINK=2: eth0: <UP> master mgmt state UP\\n'\n"
            "        '__ETH0_ROUTE_BEGIN__\\n'\n"
            "        'default via 192.0.2.1 proto static\\n'\n"
            "        '__ETH0_ROUTE_END__\\n'\n"
            "        'ETH1_CIDR=\\n'\n"
            "        'ETH1_LINK=\\n'\n"
            "        '__ETH1_ROUTE_BEGIN__\\n'\n"
            "        '__ETH1_ROUTE_END__\\n'\n"
            "        '__HTTP_NET_META_END__\\n'\n"
            "    )\n"
            "    sys.exit(0)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        fake_ssh.chmod(0o755)

        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"")
        os.close(write_fd)
        try:
            env = {
                **os.environ,
                "PATH": f"{fake_bin}:/usr/bin:/bin",
                "TMPDIR": str(self.base),
            }
            proc = subprocess.run(
                [sys.executable, "-B", str(collector), "-y", "--scope", "prod", "--password-fd", str(read_fd)],
                cwd=collector.parent,
                env=env,
                pass_fds=(read_fd,),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        finally:
            os.close(read_fd)

        self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
        batches = [p for p in (proj / "99-output-backup").iterdir() if p.is_dir() and p.name.endswith("-prod-backup")]
        self.assertEqual(1, len(batches))
        saved_yaml = batches[0] / "eth/leaf-big01.yaml"
        self.assertTrue(saved_yaml.is_file())
        self.assertEqual(0o600, stat.S_IMODE(saved_yaml.stat().st_mode))
        self.assertEqual(big_yaml.encode("utf-8"), saved_yaml.read_bytes())
        self.assertNotIn("[output exceeded", saved_yaml.read_text(encoding="utf-8"))

        # Verify small metadata command via `_run_ssh` still cuts off at `64 KiB` (rc=125)
        self.backup._SSH_BINARY = None
        self.backup._SSH_BINARY_IDENTITY = None
        small_res = self.backup._run_ssh(
            "cumulus",
            "192.0.2.11",
            "hostname -s",
            5,
            self.backup._KEY_AUTH_OPTS,
            env={**env, "FLOOD_SMALL_CMD": "1"},
        )
        self.assertEqual(125, small_res.returncode)
        self.assertLessEqual(len(small_res.stdout.encode("utf-8")), 65536)
        self.backup._SSH_BINARY = None
        self.backup._SSH_BINARY_IDENTITY = None

    def test_sudo_nopasswd_first_before_sudo_s_and_batched_post_auth_metadata(self) -> None:
        dev = {
            "hostname": "leaf01",
            "fmt": "eth",
            "eth0_ip": "192.0.2.10",
            "eth0_pfx": "24",
            "eth0_gw": "192.0.2.1",
            "eth0_mac": "02:00:00:00:00:01",
            "eth1_ip": "",
            "eth1_pfx": "",
            "eth1_gw": "",
            "eth1_mac": "",
            "alternate_ssh_ips": [],
            "transition_ssh_ips": [],
            "dynamic_dhcp": False,
        }

        # Case 1: `sudo -n` succeeds -> `sudo -S` is NEVER called even when password is provided!
        out1 = self.base / "proj1/run-backup"
        (out1 / "eth").mkdir(parents=True, mode=0o700)
        calls1: list[tuple[str, object]] = []

        def fake_ssh_nopass(_user, _pw, _ip, cmd, **kwargs):
            calls1.append((cmd, kwargs.get("stdin_text")))
            if cmd.startswith("hostname"):
                return "leaf01\n", "", 0
            if "eth0/address" in cmd:
                return "02:00:00:00:00:01\n", "", 0
            if cmd == self.backup.SN_CMD:
                return "MT2624SN0001\n", "", 0
            if cmd.startswith("sudo -n cat "):
                return "- set:\n    system:\n      hostname: leaf01\n", "", 0
            if cmd.startswith("sudo -S"):
                raise AssertionError("sudo -S must not run when sudo -n succeeded")
            if "__HTTP_NET_META_BEGIN__" in cmd:
                return (
                    "__HTTP_NET_META_BEGIN__\n"
                    "ETH1_MAC=02:00:00:00:00:02\n"
                    "ETH0_CIDR=192.0.2.10/24\n"
                    "ETH0_LINK=2: eth0: <UP> master mgmt state UP\n"
                    "__ETH0_ROUTE_BEGIN__\n"
                    "default via 192.0.2.254 proto static\n"
                    "__ETH0_ROUTE_END__\n"
                    "ETH1_CIDR=198.51.100.10/24\n"
                    "ETH1_LINK=3: eth1: <UP> state UP\n"
                    "__ETH1_ROUTE_BEGIN__\n"
                    "default via 198.51.100.254 proto static\n"
                    "__ETH1_ROUTE_END__\n"
                    "__HTTP_NET_META_END__\n"
                ), "", 0
            raise AssertionError(f"unexpected extra SSH command after batched metadata read: {cmd}")

        with mock.patch.object(self.backup, "_ENVIRONMENT", "prod"), mock.patch.object(
            self.backup, "_ssh", side_effect=fake_ssh_nopass
        ):
            _log1, res1 = self.backup.collect_device(dev, str(out1), "ProvidedSudoPass", "", "")
        self.assertIsNotNone(res1)
        self.assertTrue(res1["yaml_ok"])
        self.assertEqual("192.0.2.254", res1["eth0_gw"])
        self.assertEqual("198.51.100.10", res1["eth1_ip"])
        self.assertEqual("24", res1["eth1_pfx"])
        self.assertEqual("198.51.100.254", res1["eth1_gw"])
        self.assertEqual("02:00:00:00:00:02", res1["eth1_mac"])
        sudo_cmds1 = [(c, st) for c, st in calls1 if c.startswith("sudo ")]
        self.assertEqual(1, len(sudo_cmds1))
        self.assertTrue(sudo_cmds1[0][0].startswith("sudo -n cat "))
        self.assertIsNone(sudo_cmds1[0][1])

        # Case 2: `sudo -n` fails with password required -> retries `sudo -S -p '' -- cat` with password + "\n"!
        out2 = self.base / "proj2/run-backup"
        (out2 / "eth").mkdir(parents=True, mode=0o700)
        calls2: list[tuple[str, object]] = []

        def fake_ssh_needs_pass(_user, _pw, _ip, cmd, **kwargs):
            calls2.append((cmd, kwargs.get("stdin_text")))
            if cmd.startswith("hostname"):
                return "leaf01\n", "", 0
            if "eth0/address" in cmd:
                return "02:00:00:00:00:01\n", "", 0
            if cmd == self.backup.SN_CMD:
                return "MT2624SN0001\n", "", 0
            if cmd.startswith("sudo -n cat "):
                return "", "sudo: a password is required", 1
            if cmd.startswith("sudo -S -p '' -- cat "):
                return "- set:\n    system:\n      hostname: leaf01\n", "", 0
            if "__HTTP_NET_META_BEGIN__" in cmd:
                return "__HTTP_NET_META_BEGIN__\n__HTTP_NET_META_END__\n", "", 0
            return "", "", 0

        with mock.patch.object(self.backup, "_ENVIRONMENT", "prod"), mock.patch.object(
            self.backup, "_ssh", side_effect=fake_ssh_needs_pass
        ):
            _log2, res2 = self.backup.collect_device(dev, str(out2), "MySudoPass!", "", "")
        self.assertIsNotNone(res2)
        self.assertTrue(res2["yaml_ok"])
        sudo_cmds2 = [(c, st) for c, st in calls2 if c.startswith("sudo ")]
        self.assertEqual(2, len(sudo_cmds2))
        self.assertTrue(sudo_cmds2[0][0].startswith("sudo -n cat "))
        self.assertIsNone(sudo_cmds2[0][1])
        self.assertTrue(sudo_cmds2[1][0].startswith("sudo -S -p '' -- cat "))
        self.assertEqual("MySudoPass!\n", sudo_cmds2[1][1])

        # Case 3 (Codex Round 21 2.6): `sudo -n` fails WITHOUT password prompt -> must NOT send password via `sudo -S`!
        out3 = self.base / "proj3/run-backup"
        (out3 / "eth").mkdir(parents=True, mode=0o700)
        calls3: list[tuple[str, object]] = []

        def fake_ssh_sudoers_denied(_user, _pw, _ip, cmd, **kwargs):
            calls3.append((cmd, kwargs.get("stdin_text")))
            if cmd.startswith("hostname"):
                return "leaf01\n", "", 0
            if "eth0/address" in cmd:
                return "02:00:00:00:00:01\n", "", 0
            if cmd == self.backup.SN_CMD:
                return "MT2624SN0001\n", "", 0
            if cmd.startswith("sudo -n cat "):
                return "", "leaf01 is not in the sudoers file. This incident will be reported.", 1
            if cmd.startswith("sudo -S"):
                raise AssertionError("sudo -S must not run when sudo -n did not prompt for password")
            if "__HTTP_NET_META_BEGIN__" in cmd:
                return "__HTTP_NET_META_BEGIN__\n__HTTP_NET_META_END__\n", "", 0
            return "", "", 0

        with mock.patch.object(self.backup, "_ENVIRONMENT", "prod"), mock.patch.object(
            self.backup, "_ssh", side_effect=fake_ssh_sudoers_denied
        ):
            _log3, res3 = self.backup.collect_device(dev, str(out3), "MySudoPass!", "", "")
        self.assertIsNotNone(res3)
        self.assertFalse(res3["yaml_ok"])
        sudo_cmds3 = [(c, st) for c, st in calls3 if c.startswith("sudo ")]
        self.assertEqual(1, len(sudo_cmds3))
        self.assertTrue(sudo_cmds3[0][0].startswith("sudo -n cat "))
        self.assertIsNone(sudo_cmds3[0][1])

    def test_passwords_json_fd_per_platform_and_early_web_failure_marker(self) -> None:
        collector, proj = self._stage_collector_tree()

        # 1) Early Web failure when CSV is missing -> emits valid `[HTTP_ZTP_TASK_RESULT]` JSON before exit 1
        rfd, wfd = os.pipe()
        os.write(wfd, json.dumps({"eth": "p1", "ib": "p2", "nvl": "p3"}).encode("utf-8"))
        os.close(wfd)
        try:
            early_res = subprocess.run(
                [sys.executable, "-B", str(collector), "-y", "--scope", "prod", "--passwords-json-fd", str(rfd)],
                cwd=collector.parent,
                pass_fds=(rfd,),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        finally:
            os.close(rfd)
        self.assertEqual(1, early_res.returncode, early_res.stdout + early_res.stderr)
        markers = [
            json.loads(line.split(" ", 1)[1])
            for line in early_res.stdout.splitlines()
            if line.startswith("[HTTP_ZTP_TASK_RESULT] ")
        ]
        self.assertEqual(
            [
                {
                    "schema_version": 1,
                    "task": "yaml_backup",
                    "state": "failed",
                    "planned": 0,
                    "succeeded": 0,
                    "failed_count": 0,
                    "failed_devices": [],
                }
            ],
            markers,
        )

        # 2) Per-platform `--passwords-json-fd` delivers distinct eth / ib / nvl passwords
        rfd2, wfd2 = os.pipe()
        os.write(wfd2, json.dumps({"eth": "EthOnlyPw", "ib": "IbOnlyPw", "nvl": "NvlOnlyPw"}).encode("utf-8"))
        os.close(wfd2)
        parsed_pw = self.backup._read_passwords_json_fd(rfd2)
        self.assertEqual({"eth": "EthOnlyPw", "spx": "", "ib": "IbOnlyPw", "nvl": "NvlOnlyPw"}, parsed_pw)
        rfd3, wfd3 = os.pipe()
        os.write(wfd3, json.dumps({"eth": "EthOnlyPw", "spx": "SpxOnlyPw"}).encode("utf-8"))
        os.close(wfd3)
        self.assertEqual({"eth": "EthOnlyPw", "spx": "SpxOnlyPw", "ib": "", "nvl": ""},
                         self.backup._read_passwords_json_fd(rfd3))
        self.assertEqual(
            ("EthOnlyPw", "IbOnlyPw", "NvlOnlyPw"),
            self.backup._resolve_backup_passwords(1, 1, 1, None, platform_passwords=parsed_pw),
        )

    def test_max_workers_clamping_fast_unreachable_skip_and_root_operator_fchown(self) -> None:
        # 1) `HTTP_BACKUP_MAX_WORKERS` defaults to 64 and clamps 1..128
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("HTTP_BACKUP_MAX_WORKERS", None)
            self.assertEqual(64, self.backup._resolve_backup_max_workers())
        with mock.patch.dict(os.environ, {"HTTP_BACKUP_MAX_WORKERS": "0"}):
            self.assertEqual(1, self.backup._resolve_backup_max_workers())
        with mock.patch.dict(os.environ, {"HTTP_BACKUP_MAX_WORKERS": "500"}):
            self.assertEqual(128, self.backup._resolve_backup_max_workers())
        with mock.patch.dict(os.environ, {"HTTP_BACKUP_MAX_WORKERS": "48"}):
            self.assertEqual(48, self.backup._resolve_backup_max_workers())

        # 2) Powered-off switch: `eth0_ip` fails, and `hostname` either cannot resolve or resolves to same IP ->
        #    `_ssh` is NOT called a second time for `(hostname, "hostname")`!
        dead_dev = {
            "hostname": "dead-sw01.example.invalid",
            "fmt": "eth",
            "eth0_ip": "192.0.2.99",
            "eth0_pfx": "24",
            "eth0_gw": "192.0.2.1",
            "eth0_mac": "02:00:00:00:00:99",
            "eth1_ip": "",
            "eth1_pfx": "",
            "eth1_gw": "",
            "eth1_mac": "",
            "alternate_ssh_ips": [],
            "transition_ssh_ips": [],
            "dynamic_dhcp": False,
        }
        out_dead = self.base / "dead-proj/run-backup"
        (out_dead / "eth").mkdir(parents=True, mode=0o700)

        for mode in ("nxdomain", "same_ip_in_etc_hosts"):
            with self.subTest(mode=mode):
                ssh_targets: list[str] = []

                def fake_dead_ssh(_u, _pw, target, _cmd, **_kw):
                    ssh_targets.append(target)
                    return "", "Connection timed out", 255

                if mode == "nxdomain":
                    addrinfo_patch = mock.patch.object(
                        socket, "getaddrinfo", side_effect=socket.gaierror(8, "nodename nor servname provided"),
                    )
                else:
                    addrinfo_patch = mock.patch.object(
                        socket,
                        "getaddrinfo",
                        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.99", 22))],
                    )
                with addrinfo_patch, mock.patch.object(self.backup, "_ENVIRONMENT", "prod"), mock.patch.object(
                    self.backup, "_ssh", side_effect=fake_dead_ssh
                ):
                    dead_log, dead_res = self.backup.collect_device(dead_dev, str(out_dead), "", "", "")
                self.assertIsNone(dead_res)
                self.assertEqual(["192.0.2.99"], ssh_targets)
                self.assertTrue(any("Not able to use dead-sw01.example.invalid (hostname):" in ln for ln in dead_log))

        # 3) Root (`euid == 0`) opening operator-owned (`uid=1000, gid=1000`) `99-output-backup` fchowns created items!
        op_root = self.base / "op-project/99-output-backup"
        op_root.mkdir(parents=True, mode=0o700)
        os.chmod(op_root, 0o700)
        real_fstat = os.fstat
        real_lstat = os.lstat
        real_stat = os.stat
        chowned_fds: list[tuple[int, int]] = []
        created_inodes: dict[tuple[int, int], tuple[int, int]] = {}
        op_root_stat = real_lstat(op_root)
        created_inodes[(op_root_stat.st_dev, op_root_stat.st_ino)] = (1000, 1000)

        def _patch_stat_uid(st: os.stat_result) -> os.stat_result:
            owner = created_inodes.get((st.st_dev, st.st_ino))
            if owner is None:
                return st
            vals = list(st)
            vals[4], vals[5] = owner
            return os.stat_result(vals)

        def fake_fchown(fd: int, uid: int, gid: int) -> None:
            st = real_fstat(fd)
            created_inodes[(st.st_dev, st.st_ino)] = (uid, gid)
            chowned_fds.append((uid, gid))

        with (
            mock.patch.object(self.backup.os, "geteuid", return_value=0),
            mock.patch.object(self.backup.os, "fchown", side_effect=fake_fchown),
            mock.patch.object(self.backup.os, "fstat", side_effect=lambda fd: _patch_stat_uid(real_fstat(fd))),
            mock.patch.object(self.backup.os, "lstat", side_effect=lambda p, *a, **kw: _patch_stat_uid(real_lstat(p, *a, **kw))),
            mock.patch.object(self.backup.os, "stat", side_effect=lambda p, *a, **kw: _patch_stat_uid(real_stat(p, *a, **kw))),
        ):
            staging, final = self.backup._stage_private_backup_tree(op_root, "20261223_0200-prod-backup")
            self.backup._write_sensitive_backup_yaml(Path(staging) / "eth", "leaf01.yaml", "- set: {}\n")
            with self.backup._private_output_text(staging, "collection.json") as fh:
                fh.write('{"schema_version":1}\n')
        self.assertGreaterEqual(len(chowned_fds), 7)  # batch + 4 families + yaml + collection.json
        self.assertTrue(all(pair == (1000, 1000) for pair in chowned_fds), chowned_fds)

    def test_codex26b_mixed_sudo_errors_and_non_rc1_never_send_password(self) -> None:
        """Verify Codex 2.6b: mixed auth/account/policy/plugin/file sudo errors or rc!=1 never retry `sudo -S`."""
        helper = getattr(self.backup, "_sudo_nopass_can_retry_with_password")
        for ok_prompt in (
            "sudo: a password is required",
            "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper",
            "[sudo] password for cumulus: ",
            "Password:",
            "  password:  ",
        ):
            self.assertTrue(helper(1, ok_prompt), ok_prompt)

        # Non-1 exit codes must NEVER retry even with a clean password prompt!
        for bad_rc in (0, 2, 124, 125, 126, 127, 255):
            self.assertFalse(helper(bad_rc, "sudo: a password is required"), f"rc={bad_rc}")

        # Mixed / non-recoverable markers must NEVER retry even when rc==1 and "password" appears!
        for mixed_err in (
            "sudo: a password is required\nsudo: account validation failure, is your account locked?",
            ": ".join(("sudo", "password", "authentication failed")),
            "sudo: PAM authentication failure; [sudo] password for admin:",
            "sudo: pam_acct_mgmt: User account has expired; a password is required",
            "sudo: sorry, try again.\n[sudo] password for admin:",
            "sudo: incorrect password attempts; a password is required",
            "user1 is not in the sudoers file; a password is required",
            "Sorry, user admin is not allowed to execute '/bin/cat /etc/nvue.d/startup.yaml'; a password is required",
            "sudo: error in /etc/sudo.conf, line 0 while loading plugin 'sudoers_policy'; a password is required",
            "cat: /etc/nvue.d/startup.yaml: Permission denied\nsudo: a password is required",
            "cat: /etc/nvue.d/startup.yaml: No such file or directory\nsudo: a password is required",
            "sudo: unknown user: root; a password is required",
            "sudo: unable to resolve host leaf01; [sudo] password for cumulus: account locked",
            "[output exceeded 67108864-byte limit]\nsudo: a password is required",
        ):
            self.assertFalse(helper(1, mixed_err), mixed_err)

        # End-to-end `collect_device` check on mixed account+password failure (`rc=1`) and `rc=2` + password prompt
        dev = {
            "hostname": "leaf-mix01",
            "fmt": "eth",
            "eth0_ip": "192.0.2.15",
            "eth0_pfx": "24",
            "eth0_gw": "192.0.2.1",
            "eth0_mac": "02:00:00:00:00:15",
            "eth1_ip": "",
            "eth1_pfx": "",
            "eth1_gw": "",
            "eth1_mac": "",
            "alternate_ssh_ips": [],
            "transition_ssh_ips": [],
            "dynamic_dhcp": False,
        }
        for idx, (sim_rc, sim_err) in enumerate(
            (
                (1, "sudo: a password is required\nsudo: account validation failure, is your account locked?"),
                (1, ": ".join(("sudo", "password", "authentication failed"))),
                (2, "sudo: a password is required"),
            ),
            start=1,
        ):
            out_dir = self.base / f"mix-{idx}/run-backup"
            (out_dir / "eth").mkdir(parents=True, mode=0o700)
            sudo_calls: list[tuple[str, object]] = []

            def _fake_mix_ssh(_u, _pw, _ip, cmd, _rc=sim_rc, _err=sim_err, **kw):
                if cmd.startswith("sudo "):
                    sudo_calls.append((cmd, kw.get("stdin_text")))
                if cmd.startswith("hostname"):
                    return "leaf-mix01\n", "", 0
                if "eth0/address" in cmd:
                    return "02:00:00:00:00:15\n", "", 0
                if cmd == self.backup.SN_CMD:
                    return "MT2624MIX001\n", "", 0
                if cmd.startswith("sudo -n cat "):
                    return "", _err, _rc
                if cmd.startswith("sudo -S"):
                    raise AssertionError(f"must NEVER send password on rc={_rc} err={_err!r}")
                if "__HTTP_NET_META_BEGIN__" in cmd:
                    return "__HTTP_NET_META_BEGIN__\n__HTTP_NET_META_END__\n", "", 0
                return "", "", 0

            with mock.patch.object(self.backup, "_ENVIRONMENT", "prod"), mock.patch.object(
                self.backup, "_ssh", side_effect=_fake_mix_ssh
            ):
                _lg, res_mix = self.backup.collect_device(dev, str(out_dir), "SecretPass123", "", "")
            self.assertIsNotNone(res_mix)
            self.assertFalse(res_mix["yaml_ok"])
            self.assertEqual(1, len(sudo_calls))
            self.assertIsNone(sudo_calls[0][1])

    def test_codex26b_invalid_utf8_startup_yaml_refused_without_corrupt_file_or_receipt(self) -> None:
        """Verify Codex 2.6b: raw bytes `61 3a 20 31 ff 32 0a` are refused (no stripped 6-byte YAML, yaml_ok=False)."""
        collector, proj = self._stage_collector_tree()
        csv_path = proj / "02-devices_config.csv"
        csv_path.write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            "leaf-badutf8,eth,leaf,192.0.2.71,24,192.0.2.1,02:00:00:00:00:71\n"
            "leaf-fffd-ok,eth,leaf,192.0.2.72,24,192.0.2.1,02:00:00:00:00:72\n",
            encoding="utf-8",
        )
        (collector.parent / "02-devices_config.csv").symlink_to(csv_path)

        corrupt_bytes = bytes.fromhex("613a2031ff320a")  # 7 bytes: b"a: 1\xff2\n"
        self.assertEqual(7, len(corrupt_bytes))
        valid_fffd_text = "- set:\n    system:\n      description: literal-\ufffd-utf8\n"
        corrupt_file = self.base / "corrupt-startup.bin"
        corrupt_file.write_bytes(corrupt_bytes)
        valid_fffd_file = self.base / "valid-fffd.yaml"
        valid_fffd_file.write_bytes(valid_fffd_text.encode("utf-8"))

        fake_bin = self.base / "bin-utf8"
        fake_bin.mkdir()
        fake_ssh = fake_bin / "ssh"
        fake_ssh.write_text(
            f"#!{sys.executable}\n"
            "import pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "if args == ['-V']:\n"
            "    sys.stderr.write('OpenSSH_9.9p1\\n'); sys.exit(0)\n"
            "if '-G' in args:\n"
            "    sys.stdout.write('knownhostscommand /usr/bin/printf\\n'); sys.exit(0)\n"
            "target = args[-2]\n"
            "cmd = args[-1]\n"
            "is_bad = target.endswith('192.0.2.71')\n"
            "if cmd == 'true':\n"
            "    sys.exit(0)\n"
            "if cmd.startswith('hostname'):\n"
            "    sys.stdout.write(('leaf-badutf8\\n' if is_bad else 'leaf-fffd-ok\\n')); sys.exit(0)\n"
            "if 'eth0/address' in cmd:\n"
            "    sys.stdout.write(('02:00:00:00:00:71\\n' if is_bad else '02:00:00:00:00:72\\n')); sys.exit(0)\n"
            "if 'serial-number' in cmd:\n"
            "    sys.stdout.write(('MT2624BAD71\\n' if is_bad else 'MT2624OK072\\n')); sys.exit(0)\n"
            "if cmd.startswith('sudo -S'):\n"
            "    sys.stderr.write('UNEXPECTED_SUDO_S_RETRY\\n'); sys.exit(99)\n"
            "if cmd.startswith('sudo -n cat '):\n"
            f"    p = pathlib.Path({str(corrupt_file)!r} if is_bad else {str(valid_fffd_file)!r})\n"
            "    sys.stdout.buffer.write(p.read_bytes())\n"
            "    sys.exit(0)\n"
            "if '__HTTP_NET_META_BEGIN__' in cmd:\n"
            "    sys.stdout.write('__HTTP_NET_META_BEGIN__\\n__HTTP_NET_META_END__\\n'); sys.exit(0)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        fake_ssh.chmod(0o755)

        rfd, wfd = os.pipe()
        os.write(wfd, b"SomePassword")
        os.close(wfd)
        try:
            proc = subprocess.run(
                [sys.executable, "-B", str(collector), "-y", "--scope", "prod", "--password-fd", str(rfd)],
                cwd=collector.parent,
                env={**os.environ, "PATH": f"{fake_bin}:/usr/bin:/bin", "TMPDIR": str(self.base)},
                pass_fds=(rfd,),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        finally:
            os.close(rfd)

        batches = [p for p in (proj / "99-output-backup").iterdir() if p.is_dir() and p.name.endswith("-prod-backup")]
        self.assertEqual(1, len(batches), proc.stdout + proc.stderr)
        batch_dir = batches[0]
        # Corrupt UTF-8 device MUST NOT have a `.yaml` written on disk!
        self.assertFalse((batch_dir / "eth/leaf-badutf8.yaml").exists())
        # Valid UTF-8 containing literal U+FFFD MUST be written intact byte-for-byte!
        self.assertEqual(valid_fffd_text.encode("utf-8"), (batch_dir / "eth/leaf-fffd-ok.yaml").read_bytes())
        self.assertIn("非法 UTF-8 字节（原始长度 7 字节），拒绝写入损坏备份", proc.stdout)
        self.assertNotIn("UNEXPECTED_SUDO_S_RETRY", proc.stdout + proc.stderr)

        markers = [
            json.loads(ln.split(" ", 1)[1])
            for ln in proc.stdout.splitlines()
            if ln.startswith("[HTTP_ZTP_TASK_RESULT] ")
        ]
        self.assertEqual(1, len(markers))
        self.assertEqual("partial", markers[0]["state"])
        self.assertEqual((2, 1, 1), (markers[0]["planned"], markers[0]["succeeded"], markers[0]["failed_count"]))
        self.assertEqual(["leaf-badutf8"], [d["hostname"] for d in markers[0]["failed_devices"]])


class TarForDownloadV3124Tests(unittest.TestCase):
    """Tests for `tools/tar-for-download.py` (`#40`)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.download = _load_module("v3124_tar_download", TAR_DOWNLOAD_SCRIPT)

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="v3124-dl-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def test_default_output_directory_output_and_explicit_file_preservation(self) -> None:
        today = datetime.now().strftime("%Y%m%d")
        def_out = self.download.default_output("2099-example-site")
        self.assertEqual(Path("/tmp") / f"2099-example-site-download-{today}.tar.gz", def_out)
        self.assertRegex(def_out.name, r"^2099-example-site-download-\d{8}\.tar\.gz$")
        self.assertIn("*-download-*.tar.gz", self.download.HELP_EPILOG)

        http_root = self.base / "http"
        proj = http_root / "DAY0-Prepare/2099-example-site"
        proj.mkdir(parents=True)
        (http_root / "DAY0-Prepare/activate-project").symlink_to("2099-example-site")
        (proj / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        (proj / "02-devices_config.csv").write_text("hostname,type\n", encoding="utf-8")
        (proj / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")

        # 1) `-o <existing_dir>` resolves to `<existing_dir>/<project>-download-<YYYYMMDD>.tar.gz`
        out_dir = self.base / "downloads"
        out_dir.mkdir()
        with mock.patch.multiple(
            self.download.package_core, ROOT=http_root, DAY0=http_root / "DAY0-Prepare",
        ), redirect_stdout(io.StringIO()):
            published_dir_out = self.download.create_day0_archive(
                self.download.parse_args(["-p", "2099-example-site", "-o", str(out_dir)]),
                http_root=http_root,
            )
        expected_in_dir = out_dir / def_out.name
        self.assertEqual(expected_in_dir, published_dir_out)
        self.assertTrue(expected_in_dir.is_file())
        self.assertEqual(0o600, stat.S_IMODE(expected_in_dir.stat().st_mode))

        # 2) Explicit `-o customer-download.tar.gz` preserves exact file path
        explicit_file = self.base / "customer-download.tar.gz"
        with mock.patch.multiple(
            self.download.package_core, ROOT=http_root, DAY0=http_root / "DAY0-Prepare",
        ), redirect_stdout(io.StringIO()):
            published_file_out = self.download.create_day0_archive(
                self.download.parse_args(["-p", "2099-example-site", "-o", str(explicit_file)]),
                http_root=http_root,
            )
        self.assertEqual(explicit_file, published_file_out)
        self.assertTrue(explicit_file.is_file())

        # 3) Arbitrary symlink to a directory is still rejected as symlink output
        foreign_dir = self.base / "foreign"
        foreign_dir.mkdir()
        sym_dir = self.base / "sym-dir"
        sym_dir.symlink_to(foreign_dir, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "软链接"):
            self.download.resolve_output(sym_dir, "2099-example-site", proj, force=True)


if __name__ == "__main__":
    unittest.main()
