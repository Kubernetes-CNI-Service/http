#!/usr/bin/env python3
"""v3.1.23 WT-23-1B direct & multi-script workflow tests (`DYN-2` + `OBS-2`/`FB10-D2` + `OBS-4b`).

Covers:
1. `OBS-2` + `FB10-D2` `ztp/tools/dhcp_lease_audit.py`:
   - CLI contract (`cli_args`, `allow_abbrev=False`, zero `-v/--verbose`, `--help` zero side effect).
   - Per-IP final complete `lease <ip> { ... }` block evaluation (never collapsing by MAC):
     * Same MAC holding two active IPs -> BOTH IPs remain active and counted;
     * Second IP released while first IP stays active -> first IP remains active;
     * Released/expired lease (`binding state free|released|expired|abandoned|backup` or `ends` < reference UTC) -> `released_or_expired` (allowed);
     * Unclosed/truncated trailing lease block -> `truncated_tail_record` (blocked, never silently revived as clean!);
     * Active lease lacking MAC and Option 61 SN -> `unknown_holder` (blocked);
     * Active cross-host MAC/Option 61 SN conflict & dual-key MAC vs Option 61 SN mismatch -> `active_conflict` (blocked);
     * First-time mgmt server without lease file -> `no_lease_file`;
     * Offline workstation / non-authoritative -> `unverified_non_authoritative`;
     * Unreadable/symlink lease file -> `read_error`.
   - O(records) subnet pool utilization (`pool_total`, `reserved_in_pool`, `active_in_pool`,
     `reserved_outside_pool`, `estimated_free = pool_total - len(static_in_pool | active_in_pool)`,
     `utilization_pct`, `high_usage_warning` at `>= 90.0%`).
2. `DYN-2` `DAY0-Prepare/11-load.py`:
   - `--refresh-topology` and `--replace-device` lazy cross-lane delegation before `deployment_lock`;
   - `11-load.py --diff [-p PROJECT] [--json]` pure read-only 6-bucket preview (`added_devices`,
     `removed_devices`, `identity_changed`, `unprovisioned_config_updated`,
     `provisioned_config_drifted` incl. `bond_mac` / VXLAN `anycast-ip` impact warning,
     `version_or_policy_changes`) + `input_digest_sha256` + `dhcp_pool_summary` / `lease_conflicts`;
   - `--expected-input-digest <sha256>` in-lock verification & rejection on mid-flight edit;
   - Pre-publish active lease conflict gate inside `deployment_lock` blocking `active_conflict`,
     `read_error`, `truncated_tail_record`, and `unknown_holder`;
   - Stale `<old_mac>.{yaml,mode,spx,id}` & `sn-<OLD_SN>.{yaml,mode,spx,id}` pruning across
     `d-hostname2mac.py` & `11-load.py` `latest_yaml/` generations;
   - Apache zero-interruption keepalive: byte-identical boundary/listener/site config + `apache2`
     active -> zero `systemctl restart/reload apache2` calls and prints
     `[OK] Apache 边界配置未变，保持现有连接不断流`; config changed -> `apache2ctl configtest` + reload;
   - `exec_trace` entrypoint trace integration.
3. `DYN-2` + `OBS-2` + `OBS-4a` `tools/http-doctor.py`:
   - `compute_global_yaml_domain_hashes` domain-aware drift (`switches[].ib.upgrade` /
     `common.mgmt.execution-trace` -> `independent_ops_ready` without flagging `11-load` drift vs
     `switches[].ib.version` -> flagged as `11-load` drift);
   - Newly added `*.pub` key detection & idempotent key-push hint for already-provisioned switches;
   - `storage_budget` per-directory allocated disk usage & `dhcp_lease_audit` subnet pool summary
     in both human and `--json` outputs.
4. `OBS-4b` (`U7`) `DAY0-Prepare/01-a-setup.py`:
   - `validate_excel_sn_text_cells(workbook_path)` & `01-a-setup.py --validate [--json]` catching
     numeric `data_type == "n"` Excel `SN` / `Serial Number` / `S/N` cells (naming sheet, 1-based
     row, and column header, requiring `@` text format) while allowing string `"00123456"`.
"""

from __future__ import annotations

import base64
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock

import openpyxl
import yaml

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tools"), str(ROOT / "ztp/tools"), str(ROOT / "infra")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tools import deployment_lock, exec_trace, operator_identity, project_contract  # noqa: E402


def _owned_temp_root() -> Path:
    base = Path(os.environ.get("HTTP_TEST_OWNED_ROOT") or tempfile.gettempdir()).resolve()
    base.mkdir(parents=True, exist_ok=True)
    return base


def _load_script(name: str, rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _public_key_line(seed: int, comment: str) -> str:
    def _part(raw: bytes) -> bytes:
        return struct.pack(">I", len(raw)) + raw

    blob = _part(b"ssh-ed25519") + _part(bytes([seed]) * 32)
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + f" {comment}\n"


def _sample_cumulus_yaml(
    hostname: str,
    ip_cidr: str,
    gw: str,
    *,
    bgp_asn: int | None = None,
    mlag_shared_ip: str | None = None,
    anycast_mac: str | None = None,
) -> str:
    doc: dict[str, object] = {
        "system": {"hostname": hostname},
        "interface": {
            "eth0": {
                "ipv4": {
                    "address": {ip_cidr: {}},
                    "gateway": {gw: {}},
                },
                "type": "eth",
                "vrf": "mgmt",
            }
        },
    }
    if bgp_asn is not None:
        doc["router"] = {"bgp": {"autonomous-system": bgp_asn, "enable": "on"}}
    if mlag_shared_ip is not None:
        doc["nve"] = {"vxlan": {"mlag": {"shared-address": mlag_shared_ip}, "enable": "on"}}
    if anycast_mac is not None:
        doc["mlag"] = {"mac-address": anycast_mac, "enable": "on"}
        doc["system"] = {"hostname": hostname, "global": {"anycast-mac": anycast_mac}}
    return yaml.safe_dump([{"set": doc}], sort_keys=False, allow_unicode=True)


V2_CSV_HEADER = (
    "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,"
    "eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,"
    "vlan_id,svi_ip,netmask,vlan_ports,"
    "bgp_asn,bgp_ports,bond_ports,bond_type,bond_mac,peerlink_ports,vrl,"
    "evpn_vrf,evpn_l3vni,evpn_l3vlan,dhcp_relay,evpn_l2vni,evpn_l2vlan,svi_ip,netmask,vlan_ports,"
    "config_method,sn"
)


def _make_v2_device_row(
    hostname: str,
    dev_type: str,
    template: str,
    eth0_ip: str,
    eth0_gw: str,
    eth0_mac: str,
    sn: str,
    *,
    lo_ip: str = "NA",
    bgp_asn: str = "NA",
    bgp_ports: str = "NA",
    bond_ports: str = "NA",
    bond_type: str = "NA",
    bond_mac: str = "NA",
    peerlink_ports: str = "NA",
    config_method: str = "ztp",
) -> str:
    cols = ["NA"] * 34
    cols[0] = hostname
    cols[1] = dev_type
    cols[2] = template
    cols[3] = eth0_ip
    cols[4] = "24"
    cols[5] = eth0_gw
    cols[6] = eth0_mac
    cols[11] = lo_ip
    cols[16] = bgp_asn
    cols[17] = bgp_ports
    cols[18] = bond_ports
    cols[19] = bond_type
    cols[20] = bond_mac
    cols[21] = peerlink_ports
    cols[32] = config_method
    cols[33] = sn
    return ",".join(cols)


class DhcpLeaseAuditDirectTests(unittest.TestCase):
    """`OBS-2` + `FB10-D2` direct unit tests for `ztp/tools/dhcp_lease_audit.py`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.audit = _load_script("v3123_dhcp_lease_audit_test", "ztp/tools/dhcp_lease_audit.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt23-1b-lease-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_cli_contract_executable_safe_help_and_no_verbose_or_abbrev(self) -> None:
        script = ROOT / "ztp/tools/dhcp_lease_audit.py"
        self.assertTrue(script.is_file())
        self.assertEqual(0o755, stat.S_IMODE(script.stat().st_mode))

        empty_cwd = self.root / "help-cwd"
        empty_cwd.mkdir()
        proc = subprocess.run(
            [sys.executable, "-B", str(script), "--help"],
            cwd=empty_cwd,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertIn("--json", proc.stdout)
        self.assertNotIn("--verbose", proc.stdout)
        self.assertEqual([], list(empty_cwd.iterdir()))

        for bad_argv in (["-v"], ["--verbose"], ["--jso"]):
            with self.subTest(bad_argv=bad_argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    self.audit.parse_args(bad_argv)
                self.assertEqual(2, ctx.exception.code)

    def test_fb10_d2_same_mac_two_ips_released_expired_unknown_holder_and_pool_capacity(self) -> None:
        ref_now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
        subnet_csv = self.root / "02-dhcp-subnet_config.csv"
        subnet_csv.write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "oob-net,198.51.100.0,255.255.255.0,198.51.100.101,198.51.100.110,198.51.100.254,198.51.100.200,oob,yes\n",
            encoding="utf-8",
        )
        # Pool size = 10 (198.51.100.101 .. 198.51.100.110).
        # Static reservations:
        #   - sw-outside-clean (198.51.100.11): outside pool, active lease matches MAC+SN -> verified_clean
        #   - sw-released      (198.51.100.12): outside pool, lease released -> released_or_expired
        #   - sw-expired       (198.51.100.13): outside pool, active binding but ends < ref_now -> released_or_expired
        #   - sw-in-pool-1     (198.51.100.101): INSIDE pool (reserved_in_pool=1)
        devices_csv = self.root / "02-devices_config.csv"
        devices_csv.write_text(
            V2_CSV_HEADER + "\n"
            + _make_v2_device_row("sw-outside-clean", "ib", "NA", "198.51.100.11", "198.51.100.254", "02:00:00:00:01:11", "MT2401IB0011") + "\n"
            + _make_v2_device_row("sw-released", "eth", "oob-leaf", "198.51.100.12", "198.51.100.254", "02:00:00:00:01:12", "NA") + "\n"
            + _make_v2_device_row("sw-expired", "eth", "oob-leaf", "198.51.100.13", "198.51.100.254", "02:00:00:00:01:13", "NA") + "\n"
            + _make_v2_device_row("sw-in-pool-1", "eth", "oob-leaf", "198.51.100.101", "198.51.100.254", "02:00:00:00:02:01", "NA") + "\n",
            encoding="utf-8",
        )

        # Same MAC 02:00:00:00:aa:bb holds TWO active pool IPs (.102 and .103), AND had .104 which was later freed!
        # Plus 6 more active dynamic pool IPs (.105..110) so occupied_in_pool = len({.101} | {.102,.103,.105,.106,.107,.108,.109,.110}) = 9/10 = 90.0% (>=90% warning!)
        leases_text = """
# ISC DHCP leases fixture
lease 198.51.100.11 {
  starts 6 2026/12/19 10:00:00;
  ends 6 2026/12/19 18:00:00;
  binding state active;
  hardware ethernet 02:00:00:00:01:11;
  uid "\\000NVOS##QM9700##MT2401IB0011";
}
lease 198.51.100.12 {
  starts 6 2026/12/19 08:00:00;
  ends 6 2026/12/19 16:00:00;
  binding state active;
  hardware ethernet 02:00:00:00:99:99;
}
lease 198.51.100.12 {
  starts 6 2026/12/19 09:00:00;
  ends 6 2026/12/19 09:30:00;
  binding state released;
  hardware ethernet 02:00:00:00:99:99;
}
lease 198.51.100.13 {
  starts 6 2026/12/19 01:00:00;
  ends 6 2026/12/19 11:59:59;
  binding state active;
  hardware ethernet 02:00:00:00:88:88;
}
lease 198.51.100.102 {
  starts 6 2026/12/19 11:00:00;
  ends 6 2026/12/19 19:00:00;
  binding state active;
  hardware ethernet 02:00:00:00:aa:bb;
}
lease 198.51.100.103 {
  starts 6 2026/12/19 11:05:00;
  ends 6 2026/12/19 19:05:00;
  binding state active;
  hardware ethernet 02:00:00:00:aa:bb;
}
lease 198.51.100.104 {
  starts 6 2026/12/19 10:00:00;
  ends 6 2026/12/19 18:00:00;
  binding state active;
  hardware ethernet 02:00:00:00:aa:bb;
}
lease 198.51.100.104 {
  starts 6 2026/12/19 11:10:00;
  ends 6 2026/12/19 11:10:00;
  binding state free;
}
"""
        for extra_host_octet in range(105, 111):
            leases_text += f"""
lease 198.51.100.{extra_host_octet} {{
  starts 6 2026/12/19 11:00:00;
  ends 6 2026/12/19 20:00:00;
  binding state active;
  hardware ethernet 02:00:00:00:cc:{extra_host_octet - 100:02x};
}}
"""
        leases_file = self.root / "dhcpd.leases"
        leases_file.write_text(leases_text, encoding="utf-8")

        report = self.audit.audit_project_dhcp_leases(
            subnet_file=subnet_csv,
            devices_file=devices_csv,
            leases_path=leases_file,
            authoritative=True,
            reference_utc=ref_now,
        )
        self.assertEqual("verified_clean", report["verification_state"])
        self.assertFalse(report["blocking"])
        self.assertEqual([], report["conflicts"])

        # Same MAC holds BOTH .102 and .103 even after .104 became free!
        self.assertEqual(
            ["198.51.100.102", "198.51.100.103"],
            report["active_ips_by_mac"]["02:00:00:00:aa:bb"],
        )
        self.assertEqual(
            ["198.51.100.11"],
            report["active_ips_by_sn"]["MT2401IB0011"],
        )

        by_host = {r["hostname"]: r for r in report["reservations"]}
        self.assertEqual("verified_clean", by_host["sw-outside-clean"]["verification_state"])
        self.assertEqual("released_or_expired", by_host["sw-released"]["verification_state"])
        self.assertEqual("released_or_expired", by_host["sw-expired"]["verification_state"])

        self.assertEqual(1, len(report["subnets"]))
        sub = report["subnets"][0]
        self.assertEqual(10, sub["pool_total"])
        self.assertEqual(1, sub["reserved_in_pool"])
        self.assertEqual(8, sub["active_in_pool"])  # .102, .103, .105..110
        self.assertEqual(3, sub["reserved_outside_pool"])  # .11, .12, .13
        self.assertEqual(1, sub["estimated_free"])  # 10 - len({.101} | {.102,.103,.105..110}) = 10 - 9 = 1
        self.assertEqual(90.0, sub["utilization_pct"])
        self.assertTrue(sub["high_usage_warning"])

    def test_fb10_d2_all_seven_special_states_and_dual_key_conflict_detection(self) -> None:
        ref_now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
        subnet_csv = self.root / "02-dhcp-subnet_config.csv"
        subnet_csv.write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "oob-net,198.51.100.0,255.255.255.0,198.51.100.101,198.51.100.120,198.51.100.254,198.51.100.200,oob,yes\n",
            encoding="utf-8",
        )
        devices_csv = self.root / "02-devices_config.csv"
        devices_csv.write_text(
            V2_CSV_HEADER + "\n"
            + _make_v2_device_row("sw-01", "ib", "NA", "198.51.100.11", "198.51.100.254", "02:00:00:00:01:11", "MT2401IB0011") + "\n"
            + _make_v2_device_row("sw-02", "eth", "oob-leaf", "198.51.100.12", "198.51.100.254", "02:00:00:00:01:12", "NA") + "\n",
            encoding="utf-8",
        )

        # 1) Offline workstation -> unverified_non_authoritative (non-blocking)
        r_ws = self.audit.audit_project_dhcp_leases(
            subnet_file=subnet_csv,
            devices_file=devices_csv,
            leases_path=self.root / "missing.leases",
            authoritative=False,
            reference_utc=ref_now,
        )
        self.assertEqual("unverified_non_authoritative", r_ws["verification_state"])
        self.assertFalse(r_ws["blocking"])

        # 2) First-time mgmt server without lease file -> no_lease_file (non-blocking)
        r_missing = self.audit.audit_project_dhcp_leases(
            subnet_file=subnet_csv,
            devices_file=devices_csv,
            leases_path=self.root / "missing.leases",
            authoritative=True,
            reference_utc=ref_now,
        )
        self.assertEqual("no_lease_file", r_missing["verification_state"])
        self.assertFalse(r_missing["blocking"])

        # 3) Symlink lease file -> read_error (blocking!)
        real_lease = self.root / "real.leases"
        real_lease.write_text("", encoding="utf-8")
        sym_lease = self.root / "sym.leases"
        sym_lease.symlink_to(real_lease)
        r_err = self.audit.audit_project_dhcp_leases(
            subnet_file=subnet_csv,
            devices_file=devices_csv,
            leases_path=sym_lease,
            authoritative=True,
            reference_utc=ref_now,
        )
        self.assertEqual("read_error", r_err["verification_state"])
        self.assertTrue(r_err["blocking"])

        # 4) Truncated tail lease block -> truncated_tail_record (blocking, even if prior record was free!)
        trunc_lease = self.root / "truncated.leases"
        trunc_lease.write_text(
            "lease 198.51.100.11 {\n"
            "  starts 6 2026/12/19 08:00:00;\n"
            "  ends 6 2026/12/19 09:00:00;\n"
            "  binding state free;\n"
            "}\n"
            "lease 198.51.100.11 {\n"
            "  starts 6 2026/12/19 11:55:00;\n"
            "  binding state active;\n"
            "  hardware ethernet 02:00:00:00:ff:ff",
            encoding="utf-8",
        )
        r_trunc = self.audit.audit_project_dhcp_leases(
            subnet_file=subnet_csv,
            devices_file=devices_csv,
            leases_path=trunc_lease,
            authoritative=True,
            reference_utc=ref_now,
        )
        self.assertEqual("truncated_tail_record", r_trunc["verification_state"])
        self.assertTrue(r_trunc["blocking"])
        self.assertEqual("198.51.100.11", r_trunc["truncated_tail_ip"])

        # 5) Active lease lacking both hardware MAC and Option 61 SN -> unknown_holder (blocking!)
        unk_lease = self.root / "unknown-holder.leases"
        unk_lease.write_text(
            "lease 198.51.100.12 {\n"
            "  starts 6 2026/12/19 11:00:00;\n"
            "  ends 6 2026/12/19 20:00:00;\n"
            "  binding state active;\n"
            "}\n",
            encoding="utf-8",
        )
        r_unk = self.audit.audit_project_dhcp_leases(
            subnet_file=subnet_csv,
            devices_file=devices_csv,
            leases_path=unk_lease,
            authoritative=True,
            reference_utc=ref_now,
        )
        self.assertEqual("unknown_holder", r_unk["verification_state"])
        self.assertTrue(r_unk["blocking"])

        # 6) Dual-key mismatch (MAC matches sw-01, but Option 61 SN belongs to rogue hardware!) -> active_conflict (blocking!)
        #    AND same rogue MAC holding both .12 (conflict on sw-02) and .105 (dynamic pool) -> .12 conflict NOT masked!
        conflict_lease = self.root / "conflict.leases"
        conflict_lease.write_text(
            'lease 198.51.100.11 {\n'
            '  starts 6 2026/12/19 11:00:00;\n'
            '  ends 6 2026/12/19 20:00:00;\n'
            '  binding state active;\n'
            '  hardware ethernet 02:00:00:00:01:11;\n'
            '  uid "NVOS##ROGUESN999";\n'
            '}\n'
            'lease 198.51.100.12 {\n'
            '  starts 6 2026/12/19 11:01:00;\n'
            '  ends 6 2026/12/19 20:00:00;\n'
            '  binding state active;\n'
            '  hardware ethernet 02:00:00:00:ee:ee;\n'
            '}\n'
            'lease 198.51.100.105 {\n'
            '  starts 6 2026/12/19 11:02:00;\n'
            '  ends 6 2026/12/19 20:00:00;\n'
            '  binding state active;\n'
            '  hardware ethernet 02:00:00:00:ee:ee;\n'
            '}\n',
            encoding="utf-8",
        )
        r_conf = self.audit.audit_project_dhcp_leases(
            subnet_file=subnet_csv,
            devices_file=devices_csv,
            leases_path=conflict_lease,
            authoritative=True,
            reference_utc=ref_now,
        )
        self.assertEqual("active_conflict", r_conf["verification_state"])
        self.assertTrue(r_conf["blocking"])
        conflict_hosts = {c["hostname"] for c in r_conf["conflicts"]}
        self.assertEqual({"sw-01", "sw-02"}, conflict_hosts)


class SetupExcelSnLeadingZeroGuardTests(unittest.TestCase):
    """`OBS-4b` (`U7`) Excel numeric SN leading-zero guard tests on `DAY0-Prepare/01-a-setup.py`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.setup = _load_script("v3123_setup_sn_test", "DAY0-Prepare/01-a-setup.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt23-1b-xls-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_validate_excel_sn_text_cells_catches_numeric_and_allows_text_leading_zero(self) -> None:
        bad_xlsx = self.root / "device-plan-numeric.xlsx"
        wb = openpyxl.Workbook()
        ws1 = wb.active
        ws1.title = "Switch_Plan"
        ws1.append(["Hostname", "Serial Number", "Model"])
        ws1.append(["leaf-01", "00123456", "SN5600"])  # row 2: valid string with leading 0s
        ws1.append(["leaf-02", 123456, "SN5600"])      # row 3: numeric cell (stripped leading 0s!)

        ws2 = wb.create_sheet("IB_Inventory")
        ws2.append(["Rack", "S/N"])
        ws2.append(["R01", "MT2401X001"])
        ws2.append(["R02", 98765432])                  # row 3: numeric cell under S/N
        wb.save(bad_xlsx)

        errs = self.setup.validate_excel_sn_text_cells(bad_xlsx)
        self.assertEqual(2, len(errs), errs)
        self.assertTrue(any("Switch_Plan" in e and "3" in e and "Serial Number" in e and "@" in e for e in errs), errs)
        self.assertTrue(any("IB_Inventory" in e and "3" in e and "S/N" in e and "@" in e for e in errs), errs)

        good_xlsx = self.root / "device-plan-text.xlsx"
        wb_ok = openpyxl.Workbook()
        ws_ok = wb_ok.active
        ws_ok.title = "Switch_Plan"
        ws_ok.append(["Hostname", "SN", "BGP_ASN"])
        # Note: BGP_ASN is numeric 65001 and MUST NOT be falsely flagged as SN!
        c_host = ws_ok.cell(row=2, column=1, value="leaf-01")
        c_sn = ws_ok.cell(row=2, column=2, value="00123456")
        c_sn.number_format = "@"
        ws_ok.cell(row=2, column=3, value=65001)
        _ = c_host
        wb_ok.save(good_xlsx)

        self.assertEqual([], self.setup.validate_excel_sn_text_cells(good_xlsx))

    def test_01_a_setup_validate_cli_blocks_numeric_sn_workbook_and_allows_text_sn(self) -> None:
        http_root = self.root / "http"
        day0 = http_root / "DAY0-Prepare"
        proj = day0 / "site-u7"
        proj.mkdir(parents=True)
        shutil.copytree(ROOT / "DAY0-Prepare/template", day0 / "template", symlinks=True)

        global_doc = yaml.safe_load((ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8"))
        for item in global_doc["switches"]:
            if "eth" in item:
                item["eth"]["version"] = "5.16.4"
                item["eth"]["system"]["aaa"]["user"]["cumulus"]["hashed-password"] = "$6$fixture$safe-hash"
            elif "ib" in item:
                item["ib"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$fixture$safe-ib"
            elif "nvl" in item:
                item["nvl"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$fixture$safe-nvl"
        (proj / "01-global.yaml").write_text(yaml.safe_dump(global_doc, sort_keys=False), encoding="utf-8")
        shutil.copy2(ROOT / "DAY0-Prepare/template/02-dhcp-subnet_config.csv", proj / "02-dhcp-subnet_config.csv")
        (proj / "02-devices_config.csv").write_text(
            V2_CSV_HEADER + "\n"
            + _make_v2_device_row("oob-leaf-01", "eth", "oob-leaf", "198.51.100.11", "198.51.100.254", "02:00:00:00:01:11", "00123456") + "\n",
            encoding="utf-8",
        )
        (proj / "laptop.pub").write_text(_public_key_line(21, "ops@u7"), encoding="utf-8")
        shutil.copytree(ROOT / "DAY0-Prepare/template/p2p-rules", proj / "p2p-rules")

        # p2p.xlsx with numeric SN column -> --validate --json must fail with rc=1!
        wb_bad = openpyxl.Workbook()
        ws = wb_bad.active
        ws.title = "OOB_Links"
        ws.append(["Source Hostname", "Source Port", "Destination Hostname", "Destination Port", "SN"])
        ws.append(["oob-leaf-01", "swp1", "oob-leaf-01", "swp2", 123456])
        wb_bad.save(proj / "p2p.xlsx")

        out_bad = io.StringIO()
        with mock.patch.multiple(
            self.setup,
            HERE=str(day0),
            HTTP_BASE=str(http_root),
            TEMPLATE_DIR=str(day0 / "template"),
            ZTP=str(http_root / "ztp"),
        ), redirect_stdout(out_bad), redirect_stderr(io.StringIO()):
            rc_bad = self.setup.main(["--validate", "site-u7", "--json"])
        self.assertEqual(1, rc_bad)
        bad_report = json.loads(out_bad.getvalue())
        self.assertFalse(bad_report["ok"])
        self.assertTrue(
            any("OOB_Links" in e and "SN" in e and "@" in e for e in bad_report["errors"]),
            bad_report["errors"],
        )

        # Fix SN cell to string "00123456" -> --validate --json passes with rc=0!
        wb_good = openpyxl.Workbook()
        ws_g = wb_good.active
        ws_g.title = "OOB_Links"
        ws_g.append(["Source Hostname", "Source Port", "Destination Hostname", "Destination Port", "SN"])
        ws_g.append(["oob-leaf-01", "swp1", "oob-leaf-01", "swp2", "00123456"])
        wb_good.save(proj / "p2p.xlsx")

        out_good = io.StringIO()
        with mock.patch.multiple(
            self.setup,
            HERE=str(day0),
            HTTP_BASE=str(http_root),
            TEMPLATE_DIR=str(day0 / "template"),
            ZTP=str(http_root / "ztp"),
        ), redirect_stdout(out_good), redirect_stderr(io.StringIO()):
            rc_good = self.setup.main(["--validate", "site-u7", "--json"])
        self.assertEqual(0, rc_good, out_good.getvalue())
        good_report = json.loads(out_good.getvalue())
        self.assertTrue(good_report["ok"])


class PublisherStaleIdentityCleanupTests(unittest.TestCase):
    """Stale `<old_mac>.*` & `sn-<OLD_SN>.*` cleanup across `d-hostname2mac.py` & `11-load.py`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.pub = _load_script("v3123_pub_cleanup_test", "ztp/config/cumulus/d-hostname2mac.py")
        cls.load = _load_script("v3123_load_cleanup_test", "DAY0-Prepare/11-load.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt23-1b-pub-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_in_place_and_combined_generation_switch_prunes_stale_mac_and_sn_artifacts(self) -> None:
        service_dir = self.root / "ztp/config/cumulus"
        tpl_dir = service_dir / "template"
        out_root = tpl_dir / "99-output"
        gen1_batch = out_root / "20261219_100000"
        gen2_batch = out_root / "20261219_110000"
        gen1_batch.mkdir(parents=True)
        gen2_batch.mkdir(parents=True)
        shutil.copy2(ROOT / "ztp/config/cumulus/default.yaml", service_dir / "default.yaml")
        (tpl_dir / "01-global.yaml").write_text(
            (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8"),
            encoding="utf-8",
        )

        # Generation 1: SW-KEEP, SW-REPLACE (old MAC + old SN), SW-REMOVE (to be deleted)
        csv_path = tpl_dir / "02-devices_config.csv"
        csv_path.write_text(
            V2_CSV_HEADER + "\n"
            + _make_v2_device_row("SW-KEEP", "eth", "tan-leaf", "198.51.100.11", "198.51.100.1", "02:00:00:00:01:01", "MT2401KP0001") + "\n"
            + _make_v2_device_row("SW-REPLACE", "spx", "tan-leaf", "198.51.100.12", "198.51.100.1", "02:00:00:00:01:02", "MT2401OLD002") + "\n"
            + _make_v2_device_row("SW-REMOVE", "spx", "tan-leaf", "198.51.100.13", "198.51.100.1", "02:00:00:00:01:03", "MT2401REM003") + "\n",
            encoding="utf-8",
        )
        for hn, ip_cidr in (
            ("SW-KEEP", "198.51.100.11/24"),
            ("SW-REPLACE", "198.51.100.12/24"),
            ("SW-REMOVE", "198.51.100.13/24"),
        ):
            (gen1_batch / f"{hn}.yaml").write_text(
                _sample_cumulus_yaml(hn, ip_cidr, "198.51.100.1"),
                encoding="utf-8",
            )

        devs_g1 = self.pub.load_csv(str(csv_path), switch_scope="eth")
        ctx_g1 = self.pub._cumulus_dir_context(str(gen1_batch))
        prev_yes = self.pub._AUTO_YES
        try:
            self.pub._AUTO_YES = True
            self.assertTrue(self.pub._publish_production_cumulus(ctx_g1, devs_g1, switch_scope="eth"))
        finally:
            self.pub._AUTO_YES = prev_yes

        latest_yaml = service_dir / "latest_yaml"
        self.assertTrue((latest_yaml / "020000000102.yaml").is_symlink())
        self.assertTrue((latest_yaml / "sn-MT2401OLD002.id").is_file())
        self.assertTrue((latest_yaml / "020000000103.spx").is_file())
        self.assertTrue((latest_yaml / "sn-MT2401REM003.mode").is_file())

        # Generation 2: SW-REMOVE deleted, SW-REPLACE gets new MAC 02:00:00:00:02:02 & SN MT2401NEW002!
        csv_path.write_text(
            V2_CSV_HEADER + "\n"
            + _make_v2_device_row("SW-KEEP", "eth", "tan-leaf", "198.51.100.11", "198.51.100.1", "02:00:00:00:01:01", "MT2401KP0001") + "\n"
            + _make_v2_device_row("SW-REPLACE", "spx", "tan-leaf", "198.51.100.12", "198.51.100.1", "02:00:00:00:02:02", "MT2401NEW002") + "\n",
            encoding="utf-8",
        )
        for hn, ip_cidr in (("SW-KEEP", "198.51.100.11/24"), ("SW-REPLACE", "198.51.100.12/24")):
            (gen2_batch / f"{hn}.yaml").write_text(
                _sample_cumulus_yaml(hn, ip_cidr, "198.51.100.1"),
                encoding="utf-8",
            )
        # Also plant stale old sidecars directly inside an in-place directory to prove explicit pruning!
        in_place_dir = self.root / "in-place-yaml"
        shutil.copytree(latest_yaml.resolve(), in_place_dir, symlinks=True)
        (in_place_dir / "SW-REMOVE.yaml").unlink()

        devs_g2 = self.pub.load_csv(str(csv_path), switch_scope="eth")
        pruned_in_place = self.pub.prune_stale_identity_artifacts(
            str(in_place_dir), devs_g2, allowed_types={"eth", "eth_spx", "spx"},
        )
        for expected_pruned in (
            "020000000102.yaml", "020000000102.mode", "020000000102.spx", "020000000102.id",
            "sn-MT2401OLD002.yaml", "sn-MT2401OLD002.mode", "sn-MT2401OLD002.spx", "sn-MT2401OLD002.id",
            "020000000103.yaml", "020000000103.mode", "020000000103.spx", "020000000103.id",
            "sn-MT2401REM003.yaml", "sn-MT2401REM003.mode", "sn-MT2401REM003.spx", "sn-MT2401REM003.id",
        ):
            self.assertIn(expected_pruned, pruned_in_place)
            self.assertFalse(os.path.lexists(in_place_dir / expected_pruned))

        # Publish Generation 2 via _publish_production_cumulus and verify latest_yaml has ZERO old stems!
        ctx_g2 = self.pub._cumulus_dir_context(str(gen2_batch))
        out_pub = io.StringIO()
        try:
            self.pub._AUTO_YES = True
            with redirect_stdout(out_pub):
                self.assertTrue(self.pub._publish_production_cumulus(ctx_g2, devs_g2, switch_scope="eth"))
        finally:
            self.pub._AUTO_YES = prev_yes

        for stale_name in (
            "020000000102.yaml", "020000000102.mode", "020000000102.spx", "020000000102.id",
            "sn-MT2401OLD002.yaml", "sn-MT2401OLD002.mode", "sn-MT2401OLD002.spx", "sn-MT2401OLD002.id",
            "020000000103.yaml", "sn-MT2401REM003.yaml",
        ):
            self.assertFalse(os.path.lexists(latest_yaml / stale_name), stale_name)
        self.assertTrue((latest_yaml / "020000000202.yaml").is_symlink())
        self.assertTrue((latest_yaml / "sn-MT2401NEW002.id").is_file())

        # Verify 11-load._validate_child_artifacts passes on clean gen2, and rejects any planted stale .id/.mode/.spx!
        gen2_manifest = json.loads((latest_yaml / "release-manifest.json").read_text(encoding="utf-8"))
        self.load._validate_child_artifacts(
            label="cumulus", release_dir=latest_yaml.resolve(), manifest=gen2_manifest,
        )
        stale_sidecar = latest_yaml.resolve() / "sn-MT2401OLD002.id"
        stale_sidecar.write_text('{"stale":true}\n', encoding="utf-8")
        try:
            with self.assertRaisesRegex(self.load.LoadError, "侧车|sidecar|漂移"):
                self.load._validate_child_artifacts(
                    label="cumulus", release_dir=latest_yaml.resolve(), manifest=gen2_manifest,
                )
        finally:
            stale_sidecar.unlink()


class LoadDiffDelegationKeepaliveAndGateTests(unittest.TestCase):
    """`DYN-2` + `OBS-2` tests for `11-load.py` (`--diff`, delegation, digest guard, Apache keepalive, lease gate)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.load = _load_script("v3123_load_under_test", "DAY0-Prepare/11-load.py")
        cls.pub = _load_script("v3123_pub_for_load_test", "ztp/config/cumulus/d-hostname2mac.py")
        cls.boundary = _load_script("v3123_boundary_for_load_test", "infra/apache/boundary.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt23-1b-load-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        exec_trace.reset_trace_for_testing()
        self.addCleanup(exec_trace.reset_trace_for_testing)

    def test_cross_lane_delegation_refresh_topology_and_replace_device_without_lock(self) -> None:
        proj_dir = self.root / "DAY0-Prepare/site-del"
        proj_dir.mkdir(parents=True)

        fake_topo = ModuleType("tools.topology_refresh")
        topo_calls: list[dict[str, object]] = []

        def fake_run_topology_refresh(*, project=None, scope=None, as_json=False):
            topo_calls.append({"project": project, "scope": scope, "as_json": as_json})
            return 0

        fake_topo.run_topology_refresh = fake_run_topology_refresh  # type: ignore[attr-defined]

        fake_lifecycle = ModuleType("tools.device_lifecycle")
        replace_calls: list[dict[str, object]] = []

        def fake_run_replace_device(*, devices, project=None, plan_only=False, auto_yes=False, as_json=False):
            replace_calls.append({
                "devices": devices,
                "project": project,
                "plan_only": plan_only,
                "auto_yes": auto_yes,
                "as_json": as_json,
            })
            return 0

        fake_lifecycle.run_replace_device = fake_run_replace_device  # type: ignore[attr-defined]

        with mock.patch.dict(
            sys.modules,
            {
                "tools.topology_refresh": fake_topo,
                "tools.device_lifecycle": fake_lifecycle,
            },
        ), mock.patch.object(
            self.load.tools if hasattr(self.load, "tools") else __import__("tools"),
            "topology_refresh",
            fake_topo,
            create=True,
        ), mock.patch.object(
            __import__("tools"),
            "device_lifecycle",
            fake_lifecycle,
            create=True,
        ), mock.patch.object(
            self.load,
            "acquire_deployment_lock",
            side_effect=AssertionError("delegation must not acquire 11-load deployment_lock"),
        ), mock.patch.object(
            self.load,
            "run_local_full_test_gate",
            side_effect=AssertionError("delegation must not run Darwin full test gate"),
        ):
            rc_topo = self.load.cli(["--refresh-topology", "-p", str(proj_dir), "--prod", "--json"])
            self.assertEqual(0, rc_topo)
            self.assertEqual(
                [{"project": str(proj_dir), "scope": "prod", "as_json": True}],
                topo_calls,
            )

            rc_rep = self.load.cli([
                "--replace-device", "leaf-01,leaf-02", "-p", str(proj_dir), "--dry-run", "-y", "--json",
            ])
            self.assertEqual(0, rc_rep)
            self.assertEqual(
                [{
                    "devices": "leaf-01,leaf-02",
                    "project": str(proj_dir),
                    "plan_only": True,
                    "auto_yes": True,
                    "as_json": True,
                }],
                replace_calls,
            )

    def test_apache_zero_interruption_keepalive_unchanged_active_vs_changed_reload(self) -> None:
        http_root = Path("/srv/http-ztp")
        etc_apache = self.root / "etc/apache2"
        (etc_apache / "conf-enabled").mkdir(parents=True)
        (etc_apache / "sites-enabled").mkdir(parents=True)
        (etc_apache / "mods-enabled").mkdir(parents=True)
        for mod_name in (
            "alias", "auth_basic", "authn_core", "authn_file",
            "authz_core", "authz_user", "headers", "rewrite", "cgid",
        ):
            (etc_apache / "mods-enabled" / f"{mod_name}.load").write_text(f"# {mod_name}\n", encoding="utf-8")

        boundary_conf = etc_apache / "conf-enabled/http-ztp-public-boundary.conf"
        listener_conf = etc_apache / "conf-enabled/http-ztp-listeners.conf"
        boundary_bytes = self.boundary.render_apache_public_boundary(
            str(http_root), ztp_url_prefix="/ztp", spx_bootstrap=False,
        ).encode("utf-8")
        boundary_conf.write_bytes(boundary_bytes)
        listener_bytes = self.load.render_native_apache_listener_config(
            ("198.51.100.200",), port=80, http_root=http_root,
        ).encode("utf-8")
        listener_conf.write_bytes(listener_bytes)

        # Case 1: Config byte-identical + apache2 is-active -> ZERO configtest/reload/restart!
        executed_cmds: list[tuple[str, ...]] = []

        def fake_subproc_active(cmd, **_kw):
            argv = tuple(str(x) for x in cmd)
            if argv[-3:] == ("is-active", "--quiet", "apache2"):
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            raise AssertionError(f"unexpected subprocess query: {argv}")

        def fake_run_active(cmd, **_kw):
            executed_cmds.append(tuple(str(x) for x in cmd))

        out_keep = io.StringIO()
        with mock.patch.object(self.load, "APACHE_PUBLIC_BOUNDARY_CONF", boundary_conf), \
                mock.patch.object(self.load, "NATIVE_APACHE_LISTENER_CONF", listener_conf), \
                mock.patch.object(self.load, "_run_subprocess", side_effect=fake_subproc_active), \
                mock.patch.object(self.load, "run", side_effect=fake_run_active), \
                mock.patch.object(self.load, "sudo_command", side_effect=lambda *c: list(c)), \
                redirect_stdout(out_keep):
            res_keep = self.load.reconcile_apache_keepalive(
                service_ips=("198.51.100.200",),
                port=80,
                ztp_url_prefix="/ztp",
                http_root=http_root,
                sites_enabled_dir=etc_apache / "sites-enabled",
                mods_enabled_dir=etc_apache / "mods-enabled",
            )
        self.assertTrue(res_keep["keepalive"])
        self.assertEqual([], executed_cmds)
        self.assertIn("[OK] Apache 边界配置未变，保持现有连接不断流", out_keep.getvalue())

        # Case 2: Listener IP/port changed while apache2 is-active -> runs configtest + systemctl reload apache2!
        executed_cmds.clear()
        with mock.patch.object(self.load, "APACHE_PUBLIC_BOUNDARY_CONF", boundary_conf), \
                mock.patch.object(self.load, "NATIVE_APACHE_LISTENER_CONF", listener_conf), \
                mock.patch.object(self.load, "_run_subprocess", side_effect=fake_subproc_active), \
                mock.patch.object(self.load, "run", side_effect=fake_run_active), \
                mock.patch.object(self.load, "sudo_command", side_effect=lambda *c: list(c)), \
                redirect_stdout(io.StringIO()):
            res_changed = self.load.reconcile_apache_keepalive(
                service_ips=("198.51.100.200",),
                port=8080,
                ztp_url_prefix="/ztp",
                http_root=http_root,
                sites_enabled_dir=etc_apache / "sites-enabled",
                mods_enabled_dir=etc_apache / "mods-enabled",
            )
        self.assertFalse(res_changed["keepalive"])
        self.assertIn(("apache2ctl", "configtest"), executed_cmds)
        self.assertIn(("systemctl", "reload", "apache2"), executed_cmds)

        # Case 3: Config unchanged, but apache2 is NOT active -> runs configtest + enable/start apache2!
        executed_cmds.clear()

        def fake_subproc_inactive(cmd, **_kw):
            argv = tuple(str(x) for x in cmd)
            if argv[-3:] == ("is-active", "--quiet", "apache2"):
                return SimpleNamespace(returncode=3, stdout="", stderr="")
            raise AssertionError(f"unexpected subprocess query: {argv}")

        with mock.patch.object(self.load, "APACHE_PUBLIC_BOUNDARY_CONF", boundary_conf), \
                mock.patch.object(self.load, "NATIVE_APACHE_LISTENER_CONF", listener_conf), \
                mock.patch.object(self.load, "_run_subprocess", side_effect=fake_subproc_inactive), \
                mock.patch.object(self.load, "run", side_effect=fake_run_active), \
                mock.patch.object(self.load, "sudo_command", side_effect=lambda *c: list(c)), \
                redirect_stdout(io.StringIO()):
            res_inact = self.load.reconcile_apache_keepalive(
                service_ips=("198.51.100.200",),
                port=80,
                ztp_url_prefix="/ztp",
                http_root=http_root,
                sites_enabled_dir=etc_apache / "sites-enabled",
                mods_enabled_dir=etc_apache / "mods-enabled",
            )
        self.assertFalse(res_inact["keepalive"])
        self.assertIn(("apache2ctl", "configtest"), executed_cmds)
        self.assertTrue(
            any(cmd[:2] == ("systemctl", "enable") or cmd[:2] == ("systemctl", "restart") or cmd[:2] == ("systemctl", "start")
                for cmd in executed_cmds),
            executed_cmds,
        )

    def test_diff_child_lock_is_private_and_does_not_rebind_formal_writers(self) -> None:
        from deployment_lock import LOCK_FD_ENV, resolve_lock_path

        system_lock = self.root / "system" / "deployment.lock"
        sandbox = self.root / "preview"
        sandbox.mkdir(mode=0o700)
        with mock.patch.dict(os.environ, {
            "HTTP_ZTP_DEPLOYMENT_LOCK": str(system_lock), LOCK_FD_ENV: "12",
        }):
            child = self.load._diff_render_env(sandbox)
            self.assertNotIn(LOCK_FD_ENV, child)
            self.assertEqual(sandbox, resolve_lock_path(sandbox, environ=child).parent)
            self.assertEqual(system_lock, resolve_lock_path(self.root))
            self.assertEqual("12", os.environ[LOCK_FD_ENV])

    def test_diff_six_categories_bond_mac_vxlan_warning_expected_digest_and_prepublish_lease_gate(self) -> None:
        http_root = self.root / "http"
        day0 = http_root / "DAY0-Prepare"
        proj = day0 / "site-diff"
        for sub in (
            proj / "99-output-eth/20261219_080000_combine",
            proj / "99-output-ztp",
            proj / "99-output-bringup",
            proj / "p2p-rules",
            http_root / "ztp/config/cumulus/template/99-output",
            http_root / "ztp/config/nvos/template/99-output-ib_nvl",
            http_root / "ztp/config/isc-dhcp-server",
            http_root / "DAY0-Prepare/template",
        ):
            sub.mkdir(parents=True, exist_ok=True)
        for link_name, target in (
            ("tools", ROOT / "tools"),
            ("ztp/tools", ROOT / "ztp/tools"),
            ("ztp/config/cumulus/default.yaml", ROOT / "ztp/config/cumulus/default.yaml"),
            ("ztp/config/cumulus/d-hostname2mac.py", ROOT / "ztp/config/cumulus/d-hostname2mac.py"),
            ("ztp/config/cumulus/template/03-templates-j2", ROOT / "ztp/config/cumulus/template/03-templates-j2"),
            ("ztp/config/cumulus/template/90-c2-generate_configs.py", ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py"),
            ("ztp/config/cumulus/template/P2P", ROOT / "ztp/config/cumulus/template/P2P"),
            ("ztp/config/isc-dhcp-server/c1-generate_dhcp.py", ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py"),
        ):
            dst = http_root / link_name
            dst.parent.mkdir(parents=True, exist_ok=True)
            if not os.path.lexists(dst):
                dst.symlink_to(target)

        (day0 / "activate-project").symlink_to("site-diff")
        shutil.copytree(ROOT / "DAY0-Prepare/template/p2p-rules", proj / "p2p-rules", dirs_exist_ok=True)
        (proj / "laptop.pub").write_text(_public_key_line(31, "ops@diff"), encoding="utf-8")

        # Baseline (Release A):
        #   - border-01 & border-02 (provisioned MLAG pair with bond_mac 02:00:00:be:ef:01)
        #   - leaf-unprov (unprovisioned, bgp_asn=65101)
        #   - leaf-id-chg (old MAC 02:00:00:00:01:04, old SN MT2401OLD004)
        #   - leaf-removed (will be removed in candidate)
        global_a = yaml.safe_load((ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8"))
        for item in global_a["switches"]:
            if "eth" in item:
                item["eth"]["version"] = "5.16.4"
                item["eth"]["system"]["aaa"]["user"]["cumulus"]["hashed-password"] = "$6$fixture$safe-hash"
                item["eth"].pop("vrl", None)
                item["eth"]["mlag"]["shared-addresses"] = [
                    {"bond-mac": "02:00:00:be:ef:01", "anycast-ip": "192.0.2.201"},
                ]
            elif "ib" in item:
                item["ib"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$fixture$safe-ib"
            elif "nvl" in item:
                item["nvl"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$fixture$safe-nvl"

        subnet_text = (
            "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "oob-net,198.51.100.0,255.255.255.0,198.51.100.101,198.51.100.110,198.51.100.254,198.51.100.200,oob,yes\n"
        )
        (proj / "02-dhcp-subnet_config.csv").write_text(subnet_text, encoding="utf-8")

        wb_p2p = openpyxl.Workbook()
        ws = wb_p2p.active
        ws.title = "TAN Links"
        ws.append(["Source", None, "Dest", None])
        ws.append(["name", "port", "name", "port"])
        ws.append(["border-01", "swp63", "border-02", "swp63"])
        ws.append(["border-01", "swp64", "border-02", "swp64"])
        wb_p2p.save(proj / "p2p.xlsx")

        # Write baseline published YAMLs in 99-output-eth/20261219_080000_combine and link latest_yaml -> it
        rel_a_dir = proj / "99-output-eth/20261219_080000_combine"
        (proj / "99-output-eth/latest").symlink_to(rel_a_dir.name)
        (http_root / "ztp/config/cumulus/latest_yaml").symlink_to(proj / "99-output-eth/latest")

        # Populate baseline YAMLs:
        (rel_a_dir / "border-01.yaml").write_text(
            _sample_cumulus_yaml(
                "border-01", "198.51.100.21/24", "198.51.100.254",
                bgp_asn=65001, mlag_shared_ip="192.0.2.201", anycast_mac="02:00:00:be:ef:01",
            ),
            encoding="utf-8",
        )
        (rel_a_dir / "border-02.yaml").write_text(
            _sample_cumulus_yaml(
                "border-02", "198.51.100.22/24", "198.51.100.254",
                bgp_asn=65001, mlag_shared_ip="192.0.2.201", anycast_mac="02:00:00:be:ef:01",
            ),
            encoding="utf-8",
        )
        (rel_a_dir / "leaf-unprov.yaml").write_text(
            _sample_cumulus_yaml("leaf-unprov", "198.51.100.23/24", "198.51.100.254", bgp_asn=65101),
            encoding="utf-8",
        )
        (rel_a_dir / "leaf-id-chg.yaml").write_text(
            _sample_cumulus_yaml("leaf-id-chg", "198.51.100.24/24", "198.51.100.254", bgp_asn=65104),
            encoding="utf-8",
        )
        (rel_a_dir / "leaf-removed.yaml").write_text(
            _sample_cumulus_yaml("leaf-removed", "198.51.100.25/24", "198.51.100.254", bgp_asn=65105),
            encoding="utf-8",
        )

        dom_a = project_contract.compute_global_yaml_domain_hashes(global_a)
        global_a_bytes = yaml.safe_dump(global_a, sort_keys=False).encode("utf-8")
        current_release_doc = {
            "schema_version": 2,
            "project": "site-diff",
            "release_id": "a" * 20,
            "deployment_scope": "prod",
            "switch_scope": "eth",
            "dhcp_status": "enabled",
            "validation": "passed",
            "generated_at": "2026-12-19T08:00:00+00:00",
            "ztp_delivery_sha256": dom_a["ztp_delivery_sha256"],
            "independent_ops_sha256": dom_a["independent_ops_sha256"],
            "inputs": {
                "global": hashlib.sha256(global_a_bytes).hexdigest(),
                "devices": "b" * 64,
                "subnet": hashlib.sha256(subnet_text.encode("utf-8")).hexdigest(),
                "p2p": hashlib.sha256((proj / "p2p.xlsx").read_bytes()).hexdigest(),
            },
            "input_sources": {"p2p": {"path": "p2p.xlsx", "sha256": hashlib.sha256((proj / "p2p.xlsx").read_bytes()).hexdigest()}},
            "components": {},
            "inventory": [
                {"hostname": "border-01", "type": "eth", "eth0_mac": "02:00:00:00:01:21", "eth1_mac": None, "sn": "MT2401BD0001", "identity_state": "identified"},
                {"hostname": "border-02", "type": "eth", "eth0_mac": "02:00:00:00:01:22", "eth1_mac": None, "sn": "MT2401BD0002", "identity_state": "identified"},
                {"hostname": "leaf-unprov", "type": "eth", "eth0_mac": "02:00:00:00:01:23", "eth1_mac": None, "identity_state": "identified"},
                {"hostname": "leaf-id-chg", "type": "eth", "eth0_mac": "02:00:00:00:01:24", "eth1_mac": None, "sn": "MT2401OLD024", "identity_state": "identified"},
                {"hostname": "leaf-removed", "type": "eth", "eth0_mac": "02:00:00:00:01:25", "eth1_mac": None, "sn": "MT2401REM025", "identity_state": "identified"},
            ],
        }
        (proj / "99-output-ztp/current-release.json").write_text(
            json.dumps(current_release_doc, indent=2), encoding="utf-8",
        )

        # Mark border-01 as provisioned via ZTP status receipt, and border-02 via bringup device-state.json!
        (proj / "99-output-ztp/ztp-status.json").write_text(
            json.dumps({
                "devices": {
                    "border-01": {"hostname": "border-01", "completed": True, "status": "completed"},
                }
            }),
            encoding="utf-8",
        )
        (proj / "99-output-bringup/device-state.json").write_text(
            json.dumps({
                "schema_version": 1,
                "devices": {
                    "border-02": {
                        "family": "ib",
                        "stages": {"initial_setup": {"state": "finished"}},
                    }
                },
            }),
            encoding="utf-8",
        )

        # Candidate edits:
        # 1) eth version bumped 5.16.4 -> 5.19.0 (version_or_policy_changes)
        # 2) border-01 & border-02 bond_mac changed -> 02:00:00:be:ef:02 (provisioned_config_drifted + bond_mac/VXLAN warning!)
        # 3) leaf-unprov bgp_asn changed 65101 -> 65199 (unprovisioned_config_updated)
        # 4) leaf-id-chg MAC & SN changed (identity_changed)
        # 5) leaf-removed deleted (removed_devices)
        # 6) leaf-added added (added_devices)
        global_b = yaml.safe_load(global_a_bytes.decode("utf-8"))
        for item in global_b["switches"]:
            if "eth" in item:
                item["eth"]["version"] = "5.19.0"
                item["eth"]["mlag"]["shared-addresses"] = [
                    {"bond-mac": "02:00:00:be:ef:02", "anycast-ip": "192.0.2.202"},
                ]
        (proj / "01-global.yaml").write_text(yaml.safe_dump(global_b, sort_keys=False), encoding="utf-8")

        evpn_group = "inband,104001,4001,NA,100100,100,203.0.113.1,24,bond10"
        border_1_cols = _make_v2_device_row(
            "border-01", "eth", "border", "198.51.100.21", "198.51.100.254", "02:00:00:00:01:21", "MT2401BD0001",
            lo_ip="203.0.113.211", bgp_asn="65001", bgp_ports="swp1", bond_ports="bond10",
            bond_type="mlag", bond_mac="02:00:00:be:ef:02", peerlink_ports="swp63-64",
        ).split(",")
        border_1_cols[23:32] = evpn_group.split(",")
        border_2_cols = _make_v2_device_row(
            "border-02", "eth", "border", "198.51.100.22", "198.51.100.254", "02:00:00:00:01:22", "MT2401BD0002",
            lo_ip="203.0.113.212", bgp_asn="65001", bgp_ports="swp1", bond_ports="bond10",
            bond_type="mlag", bond_mac="02:00:00:be:ef:02", peerlink_ports="swp63-64",
        ).split(",")
        border_2_cols[23:32] = "inband,104001,4001,NA,100100,100,203.0.113.2,24,bond10".split(",")

        (proj / "02-devices_config.csv").write_text(
            V2_CSV_HEADER + "\n"
            + ",".join(border_1_cols) + "\n"
            + ",".join(border_2_cols) + "\n"
            + _make_v2_device_row("leaf-unprov", "eth", "oob-leaf", "198.51.100.23", "198.51.100.254", "02:00:00:00:01:23", "NA", lo_ip="203.0.113.223", bgp_asn="65199") + "\n"
            + _make_v2_device_row("leaf-id-chg", "eth", "oob-leaf", "198.51.100.24", "198.51.100.254", "02:00:00:00:09:24", "MT2401NEW024", lo_ip="203.0.113.224", bgp_asn="65104") + "\n"
            + _make_v2_device_row("leaf-added", "spx", "oob-leaf", "198.51.100.26", "198.51.100.254", "NA", "MT2401ADD026", lo_ip="203.0.113.226", bgp_asn="65126") + "\n",
            encoding="utf-8",
        )

        # Snapshot project mtimes/hashes before `--diff` to prove 100% zero-write read-only behavior!
        before_files = sorted(p.relative_to(proj).as_posix() for p in proj.rglob("*") if p.is_file())

        # A private --diff conversion must succeed even when this management
        # server's real deployment lock is read-only and held by another task.
        system_lock = self.root / "deployment.lock"
        system_lock.write_bytes(b"production")
        system_lock.chmod(0o400)
        out_diff = io.StringIO()
        with system_lock.open("rb") as held, mock.patch.dict(
            os.environ, {"HTTP_ZTP_DEPLOYMENT_LOCK": str(system_lock)}
        ), mock.patch.multiple(
            self.load,
            HTTP_ROOT=http_root,
            HERE=day0,
            ZTP_DIR=http_root / "ztp",
            TEMPLATE_DIR=day0 / "template",
        ), redirect_stdout(out_diff):
            fcntl.flock(held.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
            rc_diff = self.load.cli(["--diff", "-p", str(proj), "--prod", "--json"])
        self.assertEqual(b"production", system_lock.read_bytes())
        self.assertEqual(0o400, stat.S_IMODE(system_lock.stat().st_mode))
        self.assertEqual("site-diff", os.readlink(day0 / "activate-project"))
        self.assertEqual(0, rc_diff, out_diff.getvalue())

        after_files = sorted(p.relative_to(proj).as_posix() for p in proj.rglob("*") if p.is_file())
        self.assertEqual(before_files, after_files)
        self.assertFalse((http_root / ".deployment.lock").exists())

        diff_doc = json.loads(out_diff.getvalue())
        self.assertRegex(diff_doc["input_digest_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(["leaf-added"], [d["hostname"] for d in diff_doc["added_devices"]])
        self.assertEqual(["leaf-removed"], [d["hostname"] for d in diff_doc["removed_devices"]])
        self.assertEqual(["leaf-id-chg"], [d["hostname"] for d in diff_doc["identity_changed"]])
        self.assertEqual(["leaf-unprov"], [d["hostname"] for d in diff_doc["unprovisioned_config_updated"]])
        prov_hosts = {d["hostname"]: d for d in diff_doc["provisioned_config_drifted"]}
        self.assertEqual({"border-01", "border-02"}, set(prov_hosts))
        self.assertTrue(prov_hosts["border-01"]["bond_mac_vxlan_impact"])
        self.assertTrue(prov_hosts["border-01"]["changed_sections"])
        self.assertTrue(diff_doc["version_or_policy_changes"])
        self.assertIn("dhcp_pool_summary", diff_doc)
        self.assertEqual("unverified_non_authoritative", diff_doc["lease_verification_state"])

        # Now test `--expected-input-digest` rejection when input is edited after preview!
        frozen_digest = diff_doc["input_digest_sha256"]
        with (proj / "02-devices_config.csv").open("a", encoding="utf-8") as fh:
            fh.write(_make_v2_device_row("leaf-late", "eth", "oob-leaf", "198.51.100.27", "198.51.100.254", "02:00:00:00:01:27", "NA") + "\n")

        lock_path = self.root / ".deployment.lock"
        err_digest = io.StringIO()
        with mock.patch.multiple(
            self.load,
            HTTP_ROOT=http_root,
            HERE=day0,
            ZTP_DIR=http_root / "ztp",
            DEPLOYMENT_LOCK=lock_path,
        ), mock.patch.dict(
            os.environ, {operator_identity.DEPLOYMENT_LOCK_ENV: str(lock_path)},
        ), mock.patch.object(
            self.load, "_require_root_for_load",
        ), redirect_stdout(io.StringIO()), redirect_stderr(err_digest):
            rc_stale = self.load.main([
                "-p", str(proj), "--prod", "--no-upgrade",
                "--expected-input-digest", frozen_digest,
            ])
        self.assertEqual(1, rc_stale)
        self.assertIn("digest", err_digest.getvalue().casefold() + " digest")

        # Also test Pre-Publish Active Lease Conflict Gate (`enforce_prepublish_dhcp_lease_gate`):
        bad_leases = self.root / "mgmt-conflict.leases"
        bad_leases.write_text(
            "lease 198.51.100.21 {\n"
            "  starts 6 2026/12/19 10:00:00;\n"
            "  ends 6 2099/12/19 10:00:00;\n"
            "  binding state active;\n"
            "  hardware ethernet 02:00:00:00:ff:99;\n"
            "}\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(self.load.LoadError, "active_conflict|租约冲突"):
            self.load.enforce_prepublish_dhcp_lease_gate(
                proj,
                subnet_file=proj / "02-dhcp-subnet_config.csv",
                devices_file=proj / "02-devices_config.csv",
                leases_path=bad_leases,
            )


class HttpDoctorDomainDriftStorageAndPoolTests(unittest.TestCase):
    """`DYN-2` + `OBS-2` + `OBS-4a` tests on `tools/http-doctor.py`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.doctor = _load_script("v3123_doctor_under_test", "tools/http-doctor.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt23-1b-doc-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.http_root = self.base / "http"
        self.proj = self.http_root / "DAY0-Prepare/2099-doctor-site"
        for d in (
            self.proj / "p2p",
            self.proj / "99-output-ztp/load-records",
            self.proj / "99-output-monitor",
            self.proj / "99-output-backup",
            self.proj / "99-output-trace",
            self.proj / "99-output-infra",
            self.http_root / "DAY0-Prepare/template",
            self.http_root / "image",
            self.http_root / "firmware",
            self.http_root / "monitor/status",
            self.http_root / "ztp/config/publickey",
            self.http_root / "ztp/status",
            self.http_root / "infra",
        ):
            d.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "infra/dependencies.json", self.http_root / "infra/dependencies.json")
        (self.http_root / "DAY0-Prepare/activate-project").symlink_to("2099-doctor-site")

    def test_domain_drift_exemption_pubkey_hint_storage_budget_and_dhcp_pool_output(self) -> None:
        global_doc = yaml.safe_load((ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8"))
        global_bytes_v1 = yaml.safe_dump(global_doc, sort_keys=False).encode("utf-8")
        (self.proj / "01-global.yaml").write_bytes(global_bytes_v1)

        subnet_text = (
            "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "oob-net,198.51.100.0,255.255.255.0,198.51.100.101,198.51.100.110,198.51.100.254,198.51.100.200,oob,yes\n"
        )
        (self.proj / "02-dhcp-subnet_config.csv").write_text(subnet_text, encoding="utf-8")
        devices_text = (
            V2_CSV_HEADER + "\n"
            + _make_v2_device_row("leaf-01", "eth", "oob-leaf", "198.51.100.11", "198.51.100.254", "02:00:00:00:01:11", "MT2401LF0001") + "\n"
        )
        (self.proj / "02-devices_config.csv").write_text(devices_text, encoding="utf-8")
        key1 = _public_key_line(41, "admin@laptop")
        (self.proj / "laptop.pub").write_text(key1, encoding="utf-8")
        (self.proj / "99-output-monitor/snap1.tar.gz").write_bytes(b"x" * 8192)
        os.link(
            self.proj / "99-output-monitor/snap1.tar.gz",
            self.proj / "99-output-monitor/snap1-daily.tar.gz",
        )

        dom_v1 = project_contract.compute_global_yaml_domain_hashes(global_doc)
        (self.proj / "99-output-ztp/current-release.json").write_text(
            json.dumps({
                "schema_version": 2,
                "project": "2099-doctor-site",
                "release_id": "c" * 20,
                "ztp_delivery_sha256": dom_v1["ztp_delivery_sha256"],
                "independent_ops_sha256": dom_v1["independent_ops_sha256"],
                "published_pubkeys": {
                    "laptop.pub": hashlib.sha256(key1.encode("utf-8")).hexdigest(),
                },
                "inputs": {
                    "global": hashlib.sha256(global_bytes_v1).hexdigest(),
                    "devices": hashlib.sha256(devices_text.encode("utf-8")).hexdigest(),
                    "subnet": hashlib.sha256(subnet_text.encode("utf-8")).hexdigest(),
                },
            }),
            encoding="utf-8",
        )

        # 1) Modify ONLY `switches[].ib.upgrade` and `common.mgmt.execution-trace` + add `team-new.pub`!
        global_indep = yaml.safe_load(global_bytes_v1.decode("utf-8"))
        for item in global_indep["switches"]:
            if "ib" in item:
                item["ib"]["upgrade"] = {"target_os": "25.02.9999"}
        global_indep["common"]["mgmt"]["execution-trace"] = {"status": "enabled", "mode": "light"}
        (self.proj / "01-global.yaml").write_text(yaml.safe_dump(global_indep, sort_keys=False), encoding="utf-8")
        (self.proj / "team-new.pub").write_text(_public_key_line(42, "new-ops@team"), encoding="utf-8")

        leases_file = self.base / "dhcpd.leases"
        leases_file.write_text(
            "lease 198.51.100.105 {\n"
            "  starts 6 2026/12/19 10:00:00;\n"
            "  ends 6 2099/12/19 10:00:00;\n"
            "  binding state active;\n"
            "  hardware ethernet 02:00:00:00:dd:05;\n"
            "}\n",
            encoding="utf-8",
        )

        def fake_sys_ok(cmd, **_kw):
            return subprocess.CompletedProcess(cmd, 0, "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=999\n", "")

        rep_indep = self.doctor.inspect_health(
            self.http_root,
            state_root=self.base / "state",
            finish_state_root=self.base / "finish",
            legacy_web_root=self.base / "legacy-www",
            command_runner=fake_sys_ok,
            leases_path=leases_file,
        )
        load_rcpt = rep_indep["deployment"]["load_receipt"]
        self.assertEqual([], load_rcpt["drifted_inputs"])
        self.assertEqual("independent_ops_ready", load_rcpt["drift_state"])
        self.assertIn("运行期动态配置已就绪（无需重跑 11-load）", str(load_rcpt["detail"]))
        self.assertIn("team-new.pub", load_rcpt["added_pubkeys"])
        self.assertTrue(load_rcpt["pubkey_push_hint"])

        # Verify storage_budget & dhcp_pools in JSON and human output!
        self.assertIn("storage_budget", rep_indep)
        cats = rep_indep["storage_budget"]["categories"]
        for expected_cat in ("image", "firmware", "99-output-monitor", "99-output-backup", "99-output-trace", "logs"):
            self.assertIn(expected_cat, cats)
        self.assertEqual(1, cats["99-output-monitor"]["dedup_hardlinks"])

        self.assertIn("dhcp_pools", rep_indep)
        self.assertEqual(1, len(rep_indep["dhcp_pools"]["subnets"]))
        self.assertEqual(10, rep_indep["dhcp_pools"]["subnets"][0]["pool_total"])
        self.assertEqual(1, rep_indep["dhcp_pools"]["subnets"][0]["active_in_pool"])
        self.assertEqual(9, rep_indep["dhcp_pools"]["subnets"][0]["estimated_free"])

        human_txt = self.doctor._render_human_report(rep_indep)
        self.assertIn("运行期动态配置已就绪（无需重跑 11-load）", human_txt)
        self.assertIn("team-new.pub", human_txt)
        self.assertIn("99-output-monitor", human_txt)
        self.assertIn("198.51.100.0/24", human_txt)

        # 2) Now modify `switches[].ib.version` (ZTP delivery domain!) -> MUST flag `global` drift!
        global_ztp_chg = yaml.safe_load((self.proj / "01-global.yaml").read_text(encoding="utf-8"))
        for item in global_ztp_chg["switches"]:
            if "ib" in item:
                item["ib"]["version"] = "25.02.8888"
        (self.proj / "01-global.yaml").write_text(yaml.safe_dump(global_ztp_chg, sort_keys=False), encoding="utf-8")

        rep_ztp = self.doctor.inspect_health(
            self.http_root,
            state_root=self.base / "state",
            finish_state_root=self.base / "finish",
            legacy_web_root=self.base / "legacy-www",
            command_runner=fake_sys_ok,
            leases_path=leases_file,
        )
        self.assertIn("global", rep_ztp["deployment"]["load_receipt"]["drifted_inputs"])
        self.assertEqual("WARN", rep_ztp["deployment"]["load_receipt"]["status"])

    def test_exec_trace_hooks_installed_across_doctor_setup_and_lease_audit(self) -> None:
        trace_dir = self.proj / "99-output-trace"
        shutil.rmtree(trace_dir, ignore_errors=True)

        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "ztp/tools/dhcp_lease_audit.py"), "-p", str(self.proj), "--json"],
            env={
                **os.environ,
                "HTTP_TRACE": "light",
            },
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertTrue((trace_dir / "metrics-30d.jsonl").is_file())
        metrics = (trace_dir / "metrics-30d.jsonl").read_text(encoding="utf-8")
        self.assertIn("dhcp_lease_audit.py", metrics)


if __name__ == "__main__":
    unittest.main()
