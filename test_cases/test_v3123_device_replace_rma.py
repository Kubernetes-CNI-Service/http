#!/usr/bin/env python3
"""Independent contract & multi-script workflow tests for v3.1.23 lane WT-23-1C:
1. `DYN-3` + `FB10-D4` (`tools/device_lifecycle.py`):
   - CLI contract via `tools/cli_args.py` (`allow_abbrev=False`, zero `-v/--verbose`,
     retired-flag exit `2`, `--help` zero side effects) & `exec_trace` hook;
   - Frozen Cross-Lane API `run_replace_device(...)` & `main(...)`;
   - 4 Identity-Change Classification Modes:
     * Mode A (`MAC_A -> MAC_B`), Mode B (`SN_A -> SN_B`), Mode C (`MAC_A+SN_A -> MAC_B+SN_B`):
       full 5-step hardware replacement;
     * Mode D (`SN_A -> MAC_A+SN_A` enrichment & zero-history pre-boot typo fix):
       updates `.id`/`.yaml`/DHCP/`current-release.json` ONLY without wiping healthy
       `known_hosts` or `device-state.json` unless `--reset-state` is passed;
     * Conflict hard-blocks: duplicate `new_mac` / `new_sn` or contradictory partial
       dual-key edit against live hardware receipt -> non-zero exit with 0 writes;
   - `FB10-D4` dual-end target freezing in `0600` `replace-journal.json`, independent
     post-condition verification per step, idempotent mid-flight / `jump_pending` resume
     for `A -> B`, AND `A -> B` (`jump_pending`) followed by CSV edit `B -> C` marking
     `A -> B` `"superseded_by_new_target"` without wiping `C`'s new mappings or receipts;
   - Surgical `known_hosts` removal (literal + `|1|...` OpenSSH HMAC-SHA1 hashed entries)
     leaving neighbor hosts and comments byte-for-byte intact.
2. `B10` RMA `effective_at` Timestamp Cutoff & `OBS-1b` / `FB10-D1` UFM/IB `Unhealthy Port`
   Aggregation (`monitor/issue-tracker/switch-status.py`):
   - `reset_replaced_device_history` + `replaced_effective_at` cutoff rejecting late
     pre-replacement archives while accepting post-replacement archives;
   - `aggregate_ufm_unhealthy_ports` across `complete` empty (`green_zero_eligible=True`),
     `incomplete`/`failed`/`unavailable` (`green_zero_eligible=False`), legacy archives
     (`status="not_present"`), Standby UFM (`status="standby"`), and mixed
     `4 switch, 7 host, 15 Unknown` (`26` total, `12` resolved, `15` unknown/unresolved)
     preserving healthy IB switch `OK` status when only peer `host`/`Unknown` is unhealthy.
"""

from __future__ import annotations

import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import hmac
import importlib.machinery
import importlib.util
import inspect
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

LIFECYCLE_SCRIPT = ROOT / "tools/device_lifecycle.py"
SWITCH_STATUS_SCRIPT = ROOT / "monitor/issue-tracker/switch-status.py"
SEP = "#" * 60


def _load_mod(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(name)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        if prev is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = prev
    return mod


def _synthetic_ssh_key_blob(seed: int) -> str:
    """Build a deterministic runtime-only synthetic ssh-ed25519 public key blob."""
    key_type = b"ssh-ed25519"
    pub_raw = bytes([(seed + idx) % 251 for idx in range(32)])
    wire = struct.pack(">I", len(key_type)) + key_type + struct.pack(">I", len(pub_raw)) + pub_raw
    return base64.b64encode(wire).decode("ascii")


def _hashed_known_host_token(endpoint: str, salt_seed: int) -> str:
    salt = bytes([(salt_seed + i * 7) % 256 for i in range(20)])
    digest = hmac.new(salt, endpoint.encode("utf-8"), hashlib.sha1).digest()
    return f"|1|{base64.b64encode(salt).decode('ascii')}|{base64.b64encode(digest).decode('ascii')}"


def _known_host_line(host_field: str, seed: int, comment: str = "") -> str:
    alg = "ssh-" + "ed25519"
    blob = _synthetic_ssh_key_blob(seed)
    suffix = f" {comment}" if comment else ""
    return f"{host_field} {alg} {blob}{suffix}\n"


def _section(command: str, output: str) -> str:
    return f"{SEP}\n# Execute Command: {command}\n{SEP}\n{output}\n"


def _ib_switch_info(
    host: str,
    *,
    serial: str = "MT2401IB0001",
    version: str = "25.02.1000",
    mgmt_mac: str = "02:00:00:00:01:01",
    asic_guids: tuple[str, ...] = ("02:02:02:02:00:00:10:05",),
    system_guid: str | None = None,
    collect_time: str = "2026-12-19 12:05:00",
    health: str = "OK",
) -> str:
    ib_rows = [
        "Device  Type       IB Subnet           GUID                     LID",
        "------  ---------  ------------------  -----------------------  ---",
    ]
    for idx, g in enumerate(asic_guids, start=1):
        ib_rows.append(f"ASIC{idx:<3} Quantum-2  infiniband-default  {g:<23}  {idx}")
    sys_g = system_guid or (asic_guids[0] if asic_guids else "02:02:02:02:00:00:10:05")
    ib_rows.append(f"SYSTEM                                 {sys_g:<23}     ")

    return (
        f"Device: {host}\nSwitch Type: IB (QM9700)\nCollect Time: {collect_time}\n"
        + _section("nv show platform", f"serial-number  {serial}\nsystem-type    QM9700\nmgmt-mac       {mgmt_mac}")
        + _section("nv show system version", f"product-release  {version}")
        + _section("ip -br link show eth0", f"eth0             UP             {mgmt_mac} <BROADCAST,MULTICAST,UP,LOWER_UP>")
        + _section(
            "nv show platform inventory",
            "Component  HW Version  Model  Serial  State  Type\n"
            "---------  ----------  -----  ------  -----  ----\n"
            "PSU1  A1  M1  S1  ok  psu\nFAN1/1  A1  M2  S2  ok  fan",
        )
        + _section(
            "nv show platform environment temperature",
            "Name  Cur Temp (C)  Crit Temp  Max Temp  Min Temp  State\n"
            "----  ------------  ---------  --------  --------  -----\n"
            "Asic-Temp-Sensor  55  105  95  5  ok",
        )
        + _section("nv show system health", f"status      {health}\nstatus-led  green")
        + _section("nv show ib device", "\n".join(ib_rows))
        + "# Collect complete\n"
    )


def _ufm_server_info(
    host: str,
    *,
    serial: str = "MT2401UFM001",
    enterprise: str = "active",
    mgmt_ip: str = "203.0.113.41",
    mgmt_mac: str = "02:00:00:00:04:01",
    collect_time: str = "2026-12-19 12:05:00",
) -> str:
    return (
        f"Device:       {host}\nServer Type:  UFM\nCollect Time: {collect_time}\n"
        + _section("hostname", host)
        + _section("dmidecode -s system-serial-number", serial)
        + _section("dmidecode -s system-manufacturer", "NVIDIA")
        + _section("dmidecode -s system-product-name", "UFM3.5")
        + _section("cat /etc/ufm-release", "UFM_APPLIANCE=2.6.1-5\nUFM_ENTERPRISE=6.26.1-5")
        + _section("ip -br link", f"eno8303          UP             {mgmt_mac} <BROADCAST,MULTICAST,UP,LOWER_UP>")
        + _section("ip -br addr", f"eno8303          UP             {mgmt_ip}/24")
        + _section("mget_temp -d mlx5_0", "54")
        + _section("ipmitool sdr type Temperature", "PSU1 Temp        | 07h | ok  | 10.1 | 42 degrees C")
        + _section("ipmitool sdr type 'Power Supply'", "Status           | 85h | ok  | 10.1 | Presence detected")
        + _section("ipmitool sdr type Fan", "Fan1A            | 38h | ok  |  7.1 | 7560 RPM")
        + _section("systemctl is-active ufm-enterprise", enterprise)
        + "# Collect complete\n"
    )


def _ufm_ha_status_text(primary: str, standby: str) -> str:
    ha_body = (
        f"Current DC: {primary} (version 2.1.2) - partition with quorum\n"
        "2 nodes configured\n"
        f"Online: [ {primary} {standby} ]\n"
        "Full List of Resources:\n"
        "  * Clone Set: drbd_res-clone [drbd_res] (promotable):\n"
        f"    * Masters: [ {primary} ]\n"
        f"    * Slaves: [ {standby} ]\n"
        "  * Resource Group: ufm-ha-group:\n"
        f"    * ufm-vip\t(ocf::heartbeat:IPaddr2):\tStarted {primary}\n"
        f"    * ufm-enterprise\t(systemd:ufm-enterprise):\tStarted {primary}\n"
        "Daemon Status:\n"
        "  corosync: active/enabled\n"
        "  pacemaker: active/enabled\n"
        "DRBD_CONNECTIVITY: Connected\n"
        "DISK_STATE: UpToDate\n"
        "PEER_DISK_STATE: UpToDate\n"
        "VIRTUAL_IP: 203.0.113.40\n"
    )
    return (
        f"Device:       {primary}\nServer Type:  UFM-HA\nCollect Time: 2026-12-19 12:05:00\n"
        + _section("ufm_ha_cluster status", ha_body)
        + _section("ufm_enterprise_sanity.sh", "Sanity tests completed successfully!")
        + "# Collect complete\n"
    )


def _write_tar_gz(path: Path, members: dict[str, str | bytes], *, mtime: int = 1797681900) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = path.name[: -len(".tar.gz")]
    with tarfile.open(path, "w:gz") as tf:
        for rel_name, content in sorted(members.items()):
            raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
            info = tarfile.TarInfo(f"{stamp}/{rel_name}")
            info.size = len(raw)
            info.mtime = mtime
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(raw))
    os.utime(path, (mtime, mtime))
    return path


def _build_d1_mixed_26_fixture() -> list[dict[str, object]]:
    """Build the exact 26-record mixed fixture structure matching Codex FB10-D1 (`4 switch, 7 host, 15 Unknown`).

    - 4 `switch` records (all qualified, including 2 mutual unhealthy switch-to-switch ports on `ib-sw-04` <-> `ib-sw-05`)
    - 7 `host` records (all qualified, peer is IB switch)
    - 15 `Unknown` records (14 with `UnhealthyPortNumber == 0` -> `unresolved`, plus 1 with `UnhealthyPortNumber == 2` -> `qualified` link, `Unknown` node type)
    Total = 26, `resolved_link_ports` = 12 (`4 + 7 + 1`), `unknown_or_unresolved_records` = 15.
    """
    records: list[dict[str, object]] = [
        # [0] switch (ib-sw-01 port 77 -> ib-sw-02 port 140)
        {
            "Condition": ["UNRESPONSIVE"],
            "UnhealthyGUID": "0x0202020200001001",
            "UnhealthyNode": "ib-sw-01",
            "UnhealthyNodeType": "switch",
            "UnhealthyPort": "1/19/1",
            "UnhealthyPortNumber": 77,
            "PeerGUID": "0x0202020200001002",
            "PeerNode": "ib-sw-02",
            "PeerNodeType": "switch",
            "PeerPort": "1/35/1",
            "PeerPortNumber": 140,
            "State": "Info",
            "StatusTime": "2026-12-19T11:50:00Z",
        },
        # [1] switch mutual A->B (ib-sw-04 port 113 -> ib-sw-05 port 86)
        {
            "Condition": ["FLAPPING", "NOISY"],
            "UnhealthyGUID": "0x0202020200001004",
            "UnhealthyNode": "ib-sw-04",
            "UnhealthyNodeType": "switch",
            "UnhealthyPort": "1/29/1",
            "UnhealthyPortNumber": 113,
            "PeerGUID": "0x0202020200001005",
            "PeerNode": "ib-sw-05",
            "PeerNodeType": "switch",
            "PeerPort": "1/22/2",
            "PeerPortNumber": 86,
            "State": "Warning",
            "StatusTime": "2026-12-19T11:51:00Z",
        },
        # [2] switch mutual B->A (ib-sw-05 port 86 -> ib-sw-04 port 113)
        {
            "Condition": ["FLAPPING"],
            "UnhealthyGUID": "0x0202020200001005",
            "UnhealthyNode": "ib-sw-05",
            "UnhealthyNodeType": "switch",
            "UnhealthyPort": "1/22/2",
            "UnhealthyPortNumber": 86,
            "PeerGUID": "0x0202020200001004",
            "PeerNode": "ib-sw-04",
            "PeerNodeType": "switch",
            "PeerPort": "1/29/1",
            "PeerPortNumber": 113,
            "State": "Warning",
            "StatusTime": "2026-12-19T11:51:01Z",
        },
        # [3] switch second port on ib-sw-05 (asic2 0x0202020200001055 port 86 -> ib-sw-04 port 114)
        {
            "Condition": ["NOISY"],
            "UnhealthyGUID": "0x0202020200001055",
            "UnhealthyNode": "ib-sw-05",
            "UnhealthyNodeType": "switch",
            "UnhealthyPort": "2/22/2",
            "UnhealthyPortNumber": 86,
            "PeerGUID": "0x0202020200001004",
            "PeerNode": "ib-sw-04",
            "PeerNodeType": "switch",
            "PeerPort": "1/29/2",
            "PeerPortNumber": 114,
            "State": "Info",
            "StatusTime": "2026-12-19T11:52:00Z",
        },
    ]
    # 7 host records (3 on ib-sw-03, 4 on ib-sw-02)
    for idx in range(7):
        peer_sw = "ib-sw-03" if idx < 3 else "ib-sw-02"
        peer_guid = "0x0202020200001003" if idx < 3 else "0x0202020200001002"
        records.append(
            {
                "Condition": ["REBOOT"],
                "UnhealthyGUID": f"0x02020202000020{idx + 1:02x}",
                "UnhealthyNode": f"gpu-node-{idx + 1:02d}",
                "UnhealthyNodeType": "host",
                "UnhealthyPort": "mlx5_0/1",
                "UnhealthyPortNumber": (idx % 4) + 1,
                "PeerGUID": peer_guid,
                "PeerNode": peer_sw,
                "PeerNodeType": "switch",
                "PeerPort": f"1/{idx + 1}/1",
                "PeerPortNumber": idx + 1,
                "State": "Info",
                "StatusTime": "2026-12-19T11:53:00Z",
            }
        )
    # 14 Unknown unresolved records (UnhealthyPortNumber == 0; 4 on ib-sw-03, 10 on ib-sw-02)
    for idx in range(14):
        peer_sw = "ib-sw-03" if idx < 4 else "ib-sw-02"
        peer_guid = "0x0202020200001003" if idx < 4 else "0x0202020200001002"
        records.append(
            {
                "Condition": ["UNRESPONSIVE"],
                "UnhealthyGUID": "0x0202020200009000",
                "UnhealthyNode": "unknown-endpoint",
                "UnhealthyNodeType": "Unknown",
                "UnhealthyPort": "unknown-endpoint",
                "UnhealthyPortNumber": 0,
                "PeerGUID": peer_guid,
                "PeerNode": peer_sw,
                "PeerNodeType": "switch",
                "PeerPort": f"1/{20 + idx}/1",
                "PeerPortNumber": 20 + idx,
                "State": "Info",
                "StatusTime": "2026-12-19T11:54:00Z",
            }
        )
    # 1 Unknown record WITH non-zero UnhealthyPortNumber == 2 (qualified link, Unknown node type!)
    records.append(
        {
            "Condition": ["REBOOT"],
            "UnhealthyGUID": "0x0202020200009099",
            "UnhealthyNode": "unknown-box-99",
            "UnhealthyNodeType": "Unknown",
            "UnhealthyPort": "port-2",
            "UnhealthyPortNumber": 2,
            "PeerGUID": "0x0202020200001003",
            "PeerNode": "ib-sw-03",
            "PeerNodeType": "switch",
            "PeerPort": "1/40/1",
            "PeerPortNumber": 40,
            "State": "Info",
            "StatusTime": "2026-12-19T11:55:00Z",
        }
    )
    return records


class DeviceReplaceFixtureBase(unittest.TestCase):
    """Shared synthetic DAY0 project builder for `device_lifecycle.py` & `switch-status.py`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt231c-rma-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.day0 = self.root / "DAY0-Prepare"
        self.proj = self.day0 / "site-rma"
        self.proj.mkdir(parents=True)
        (self.day0 / "activate-project").symlink_to("site-rma")
        self.operator_home = self.root / "operator-home"
        (self.operator_home / ".ssh").mkdir(parents=True, mode=0o700)
        self.operator_kh = self.operator_home / ".ssh/known_hosts"

        for rel in (
            "99-output-ztp",
            "99-output-dhcp",
            "99-output-eth",
            "99-output-ib_nvl",
            "99-output-bringup",
            "99-output-p2p",
            "99-output-monitor/ethernet/eth-info",
            "99-output-monitor/ethernet/eth-status",
            "99-output-monitor/infiniband/ib-info",
            "99-output-monitor/infiniband/ib-status",
            "99-output-monitor/infiniband/ufm-info",
            "99-output-monitor/infiniband/ufm-status",
            "99-output-monitor/nvlink/nvsw-info",
            "99-output-monitor/nvlink/nvsw-status",
        ):
            (self.proj / rel).mkdir(parents=True, exist_ok=True)

        (self.proj / "01-global.yaml").write_text(
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            "    timezone: Etc/UTC\n"
            "    http:\n"
            "      address: 192.0.2.250\n"
            "      port: 8080\n",
            encoding="utf-8",
        )
        (self.proj / "02-dhcp-subnet_config.csv").write_text(
            "subnet,netmask,range_start,range_end,routers,domain_name_servers,broadcast_address\n"
            "192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,192.0.2.254,192.0.2.253,192.0.2.255\n"
            "198.51.100.0,255.255.255.0,198.51.100.100,198.51.100.200,198.51.100.254,198.51.100.253,198.51.100.255\n",
            encoding="utf-8",
        )
        (self.proj / "p2p.xlsx").write_bytes(b"synthetic-p2p")

        self.lifecycle = _load_mod("wt231c_lifecycle", LIFECYCLE_SCRIPT)
        self.sw_status = _load_mod("wt231c_sw_status", SWITCH_STATUS_SCRIPT)

    def _write_csv(self, rows: list[dict[str, str]]) -> Path:
        cols = [
            "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
            "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
            "config_method", "sn",
        ]
        lines = [",".join(cols)]
        for r in rows:
            vals = [
                r.get("hostname", ""),
                r.get("type", "eth"),
                r.get("template", "NA"),
                r.get("eth0_ip", ""),
                r.get("eth0_netmask", "24"),
                r.get("eth0_gw", "192.0.2.254"),
                r.get("eth0_mac", ""),
                r.get("eth1_ip", "NA"),
                r.get("eth1_netmask", "NA"),
                r.get("eth1_gw", "NA"),
                r.get("eth1_mac", "NA"),
                r.get("lo_ip", "NA"),
                r.get("config_method", ""),
                r.get("sn", ""),
            ]
            lines.append(",".join(vals))
        csv_path = self.proj / "02-devices_config.csv"
        csv_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return csv_path

    def _seed_release(
        self,
        rows: list[dict[str, str]],
        *,
        release_id: str = "a" * 20,
        cumulus_gen: str = "20261219_100000-cumulus",
        nvos_gen: str = "20261219_100000-nvos",
    ) -> None:
        csv_path = self._write_csv(rows)
        eth_rel = self.proj / "99-output-eth/20261219_100000"
        ib_rel = self.proj / "99-output-ib_nvl/20261219_100000"
        eth_rel.mkdir(parents=True, exist_ok=True)
        ib_rel.mkdir(parents=True, exist_ok=True)

        eth_latest = self.proj / "99-output-eth/latest"
        ib_latest = self.proj / "99-output-ib_nvl/latest"
        if os.path.lexists(eth_latest):
            eth_latest.unlink()
        if os.path.lexists(ib_latest):
            ib_latest.unlink()
        eth_latest.symlink_to("20261219_100000")
        ib_latest.symlink_to("20261219_100000")

        (eth_rel / "release.id").write_text(
            json.dumps({"generation": cumulus_gen, "schema_version": 1}, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="ascii",
        )
        (ib_rel / "release.id").write_text(
            json.dumps({"generation": nvos_gen, "schema_version": 1}, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="ascii",
        )

        eth_dhcp_blocks: list[str] = ["##### Generated at 2026-12-19 10:00:00\n\n##### Production reservations\n\n"]
        ib_dhcp_blocks: list[str] = ["##### Generated at 2026-12-19 10:00:00\n\n##### Production reservations\n\n"]
        eth_manifest_devs: list[dict[str, object]] = []
        ib_manifest_devs: list[dict[str, object]] = []
        parent_inv: list[dict[str, object]] = []

        for r in rows:
            host = r["hostname"]
            dtype = r.get("type", "eth")
            if dtype in {"eth_jump", "server_ufm", "server", "server_mgmt"}:
                continue
            mac = r.get("eth0_mac", "").strip().lower()
            sn = r.get("sn", "").strip().upper()
            ip = r.get("eth0_ip", "").strip()
            gw = r.get("eth0_gw", "192.0.2.254").strip()
            is_eth = dtype in {"eth", "eth_spx", "spx", "air"}
            target_dir = eth_rel if is_eth else ib_rel
            gen_str = cumulus_gen if is_eth else nvos_gen

            yaml_body = (
                f"- set:\n    system:\n      hostname: {host}\n"
                f"    interface:\n      eth0:\n        ip:\n          address:\n            {ip}/24: {{}}\n"
                f"          gateway:\n            {gw}: {{}}\n"
            )
            yaml_path = target_dir / f"{host}.yaml"
            yaml_path.write_text(yaml_body, encoding="utf-8")
            ysha = hashlib.sha256(yaml_path.read_bytes()).hexdigest()

            stems: list[str] = []
            if mac:
                stems.append(mac.replace(":", ""))
            if sn:
                stems.append(f"sn-{sn}")
            for st_name in stems:
                link_p = target_dir / f"{st_name}.yaml"
                if os.path.lexists(link_p):
                    link_p.unlink()
                link_p.symlink_to(f"{host}.yaml")
                if is_eth:
                    (target_dir / f"{st_name}.mode").write_text("replace\n", encoding="ascii")
                    if dtype in {"eth_spx", "spx"}:
                        (target_dir / f"{st_name}.spx").write_text(f"{dtype}\n", encoding="ascii")
                id_doc = {
                    "apply_mode": "replace",
                    "expected_mac": mac,
                    "expected_sn": sn,
                    "generation": gen_str,
                    "hostname": host,
                    "schema_version": 1,
                    "yaml_sha256": ysha,
                }
                (target_dir / f"{st_name}.id").write_text(
                    json.dumps(id_doc, sort_keys=True, separators=(",", ":")) + "\n",
                    encoding="ascii",
                )

            dev_entry: dict[str, object] = {
                "hostname": host,
                "config": f"{host}.yaml",
                "config_sha256": ysha,
                "macs": [mac] if mac else [],
                "identity_state": "managed" if (mac or sn) else "identity_pending",
                "apply_mode": "replace",
            }
            if sn:
                dev_entry["sn"] = sn
            if is_eth:
                dev_entry["environment"] = "air" if dtype == "air" else "production"
                dev_entry["profile"] = "full"
                eth_manifest_devs.append(dev_entry)
                if mac:
                    eth_dhcp_blocks.append(
                        f"host {host} {{\n"
                        f"        hardware ethernet {mac};\n"
                        f"        fixed-address {ip};\n"
                        f'        option host-name "{host}";\n'
                        "}\n\n"
                    )
            else:
                dev_entry["type"] = dtype
                ib_manifest_devs.append(dev_entry)
                label = f"{host}-eth0"
                if mac:
                    ib_dhcp_blocks.append(
                        f"host {label} {{\n"
                        f"        hardware ethernet {mac};\n"
                        f"        fixed-address {ip};\n"
                        f'        option host-name "{host}";\n'
                        "}\n\n"
                    )
                elif sn:
                    ib_dhcp_blocks.append(
                        f"host {label} {{\n"
                        f'        option dhcp-client-identifier "NVOS##{sn}";\n'
                        f"        fixed-address {ip};\n"
                        f'        option host-name "{host}";\n'
                        '        option bootfile-name "http://192.0.2.250:8080/ztp/ztp-bootstrap_oob.sh";\n'
                        "}\n\n"
                    )

            parent_inv.append(
                {
                    "hostname": host,
                    "type": dtype,
                    "eth0_mac": mac or None,
                    "eth1_mac": None,
                    **({"sn": sn} if sn else {}),
                    "identity_state": "managed" if (mac or sn) else "identity_pending",
                    "identity_source": "devices_config",
                }
            )

        (eth_rel / "release-manifest.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "deployment_scope": "all",
                    "switch_scope": "all",
                    "release_id": cumulus_gen,
                    "devices": eth_manifest_devs,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        (eth_rel / ".published-complete").write_text(f"{cumulus_gen}\n", encoding="utf-8")

        (ib_rel / "release-manifest.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "deployment_scope": "all",
                    "switch_scope": "all",
                    "release_id": nvos_gen,
                    "types": ["ib", "nvl"],
                    "devices": ib_manifest_devs,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        (ib_rel / ".published-complete").write_text(f"{nvos_gen}\n", encoding="utf-8")

        dhcp_dir = self.proj / "99-output-dhcp"
        (dhcp_dir / "dhcpd.conf").write_text("# synthetic dhcpd.conf\n", encoding="utf-8")
        (dhcp_dir / "dhcpd_eth.hosts").write_text("".join(eth_dhcp_blocks), encoding="utf-8")
        (dhcp_dir / "dhcpd_ib.hosts").write_text("".join(ib_dhcp_blocks), encoding="utf-8")
        (dhcp_dir / "dhcpd_nvl.hosts").write_text("##### Generated\n", encoding="utf-8")
        dhcp_manifest = {
            "schema_version": 1,
            "release_id": f"{release_id[:12]}-dhcp",
            "deployment_scope": "all",
            "switch_scope": "all",
            "host_declarations_by_family": {
                "eth": len(eth_manifest_devs),
                "ib": len(ib_manifest_devs),
                "nvl": 0,
            },
            "outputs": {
                name: {"sha256": hashlib.sha256((dhcp_dir / name).read_bytes()).hexdigest()}
                for name in ("dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts")
            },
        }
        (dhcp_dir / "dhcp-release-manifest.json").write_text(
            json.dumps(dhcp_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

        components: dict[str, object] = {
            "dhcp": {
                "release_id": dhcp_manifest["release_id"],
                "manifest_sha256": hashlib.sha256((dhcp_dir / "dhcp-release-manifest.json").read_bytes()).hexdigest(),
            }
        }
        if eth_manifest_devs:
            components["cumulus"] = {
                "release_id": cumulus_gen,
                "manifest_sha256": hashlib.sha256((eth_rel / "release-manifest.json").read_bytes()).hexdigest(),
                "published_marker_sha256": hashlib.sha256((eth_rel / ".published-complete").read_bytes()).hexdigest(),
                "release_dir": "99-output-eth/20261219_100000",
            }
        if ib_manifest_devs:
            components["nvos"] = {
                "release_id": nvos_gen,
                "manifest_sha256": hashlib.sha256((ib_rel / "release-manifest.json").read_bytes()).hexdigest(),
                "published_marker_sha256": hashlib.sha256((ib_rel / ".published-complete").read_bytes()).hexdigest(),
                "release_dir": "99-output-ib_nvl/20261219_100000",
            }

        parent = {
            "schema_version": 2,
            "release_id": release_id,
            "generated_at": "2026-12-19T10:00:00Z",
            "validation": "passed",
            "project": self.proj.name,
            "deployment_scope": "all",
            "switch_scope": "all",
            "dhcp_status": "enabled",
            "inputs": {
                "global": hashlib.sha256((self.proj / "01-global.yaml").read_bytes()).hexdigest(),
                "devices": hashlib.sha256(csv_path.read_bytes()).hexdigest(),
                "subnet": hashlib.sha256((self.proj / "02-dhcp-subnet_config.csv").read_bytes()).hexdigest(),
                "p2p": hashlib.sha256((self.proj / "p2p.xlsx").read_bytes()).hexdigest(),
            },
            "input_paths": {
                "global": "01-global.yaml",
                "devices": "02-devices_config.csv",
                "subnet": "02-dhcp-subnet_config.csv",
                "p2p": "p2p.xlsx",
            },
            "input_sources": {
                "p2p": {
                    "path": "p2p.xlsx",
                    "sha256": hashlib.sha256((self.proj / "p2p.xlsx").read_bytes()).hexdigest(),
                }
            },
            "components": components,
            "inventory": parent_inv,
        }
        (self.proj / "99-output-ztp/current-release.json").write_text(
            json.dumps(parent, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )


class DeviceLifecycleCliAndTraceContractTests(DeviceReplaceFixtureBase):
    """CLI strictness (`REQ23`), frozen Cross-Lane API, and `ET-2` `exec_trace` hook."""

    def test_cli_help_zero_side_effects_strict_abbrev_retired_flags_and_frozen_api(self) -> None:
        # 1) Frozen Cross-Lane API signature for WT-23-1B `11-load.py --replace-device`:
        sig = inspect.signature(self.lifecycle.run_replace_device)
        for param_name in ("devices", "project", "plan_only", "auto_yes", "reset_state", "as_json"):
            self.assertIn(param_name, sig.parameters)
            self.assertEqual(inspect.Parameter.KEYWORD_ONLY, sig.parameters[param_name].kind)
        self.assertIn("argv", inspect.signature(self.lifecycle.main).parameters)

        # 2) `--help` and `replace --help` have zero filesystem side effects and exit 0:
        empty_work = self.root / "empty-help-dir"
        empty_work.mkdir()
        for help_args in (["--help"], ["replace", "--help"]):
            proc = subprocess.run(
                [sys.executable, "-B", str(LIFECYCLE_SCRIPT), *help_args],
                cwd=str(empty_work),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(0, proc.returncode, proc.stderr)
            self.assertIn("--devices", proc.stdout + " " + (proc.stdout if "replace" in help_args else "--devices"))
        self.assertEqual([], list(empty_work.iterdir()))

        # 3) `-v` / `--verbose`, abbreviated flags, and retired flags exit 2:
        for bad_argv in (
            ["replace", "--devices", "sw01", "-v"],
            ["replace", "--devices", "sw01", "--verbose"],
            ["replace", "--dev", "sw01"],
            ["replace", "--node", "sw01"],
            ["replace", "--devices", "sw01", "--force"],
        ):
            err_buf = io.StringIO()
            with redirect_stderr(err_buf), self.assertRaises(SystemExit) as cm:
                self.lifecycle.main(bad_argv)
            self.assertEqual(2, cm.exception.code, f"expected rc=2 for {bad_argv}")

    def test_exec_trace_hook_records_replace_plan_and_stays_fail_open(self) -> None:
        self._seed_release(
            [
                {
                    "hostname": "eth-leaf-01",
                    "type": "eth",
                    "eth0_ip": "192.0.2.11",
                    "eth0_mac": "02:00:00:00:10:01",
                }
            ]
        )
        self._write_csv(
            [
                {
                    "hostname": "eth-leaf-01",
                    "type": "eth",
                    "eth0_ip": "192.0.2.11",
                    "eth0_mac": "02:00:00:00:10:02",
                }
            ]
        )
        env = dict(os.environ, HTTP_TRACE="light", PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [
                sys.executable, "-B", str(LIFECYCLE_SCRIPT),
                "replace", "--devices", "eth-leaf-01", "-p", str(self.proj), "--plan", "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(0, proc.returncode, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual("mode_a", payload["devices"][0]["mode"])
        sessions_dir = self.proj / "99-output-trace/sessions"
        self.assertTrue(sessions_dir.is_dir())
        session_files = list(sessions_dir.glob("*/session.json"))
        self.assertEqual(1, len(session_files))
        sdoc = json.loads(session_files[0].read_text(encoding="utf-8"))
        self.assertEqual("device_lifecycle.py", sdoc["entry_script"])
        self.assertEqual(0, sdoc["rc"])


class DeviceReplaceModesAndConflictsTests(DeviceReplaceFixtureBase):
    """Modes A, B, C, D (`--reset-state` vs preserve) + conflict hard-blocks + surgical `known_hosts`."""

    def test_modes_a_b_c_hardware_replacement_and_surgical_known_hosts(self) -> None:
        initial_rows = [
            {
                "hostname": "eth-leaf-01",
                "type": "eth_spx",
                "eth0_ip": "192.0.2.11",
                "eth0_mac": "02:00:00:00:01:01",
            },
            {
                "hostname": "eth-leaf-010",
                "type": "eth",
                "eth0_ip": "192.0.2.110",
                "eth0_mac": "02:00:00:00:01:10",
            },
            {
                "hostname": "ib-leaf-01",
                "type": "ib",
                "eth0_ip": "198.51.100.21",
                "eth0_gw": "198.51.100.254",
                "sn": "MT2401IBOLD1",
            },
            {
                "hostname": "ib-leaf-02",
                "type": "ib",
                "eth0_ip": "198.51.100.22",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:02:02",
                "sn": "MT2401IBOLD2",
            },
            {
                "hostname": "ib-leaf-03",
                "type": "ib",
                "eth0_ip": "198.51.100.23",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:02:03",
                "sn": "MT2401IBKEEP3",
            },
        ]
        self._seed_release(initial_rows)

        # Seed operator known_hosts & project known_hosts with literal, comma, [ip]:22, hashed |1|..., AND prefix neighbors!
        keep_comment = "# Managed lab cluster pinned host keys\n"
        keep_neighbor_lit = _known_host_line("eth-leaf-010,192.0.2.110", 10)
        keep_neighbor_hash = _known_host_line(_hashed_known_host_token("198.51.100.23", 30), 31)
        target_eth_lit = _known_host_line("eth-leaf-01,192.0.2.11", 1)
        target_eth_hash = _known_host_line(_hashed_known_host_token("192.0.2.11", 11), 2)
        target_ib1_hash = _known_host_line(_hashed_known_host_token("ib-leaf-01", 21), 3)
        target_ib2_bracket = _known_host_line("[198.51.100.22]:22", 4)
        mixed_shared_line = _known_host_line("eth-leaf-01,eth-leaf-010", 99)

        kh_content = (
            keep_comment
            + keep_neighbor_lit
            + target_eth_lit
            + target_eth_hash
            + target_ib1_hash
            + target_ib2_bracket
            + keep_neighbor_hash
            + mixed_shared_line
        )
        self.operator_kh.write_text(kh_content, encoding="utf-8")
        os.chmod(self.operator_kh, 0o600)
        proj_kh = self.proj / "99-output-ztp/ztp-known-hosts"
        proj_kh.write_text(kh_content, encoding="utf-8")

        # Seed stale ZTP manual-config-sync receipt for eth-leaf-01 and bringup device-state.json for IB switches:
        stale_sync_dir = self.proj / "99-output-ztp/manual-config-sync/20261219T101000Z/eth-leaf-01"
        stale_sync_dir.mkdir(parents=True)
        (stale_sync_dir / "result.json").write_text(
            json.dumps({"hostname": "eth-leaf-01", "state": "triggered", "mac": "02:00:00:00:01:01"}) + "\n",
            encoding="utf-8",
        )
        neighbor_sync_dir = self.proj / "99-output-ztp/manual-config-sync/20261219T101000Z/eth-leaf-010"
        neighbor_sync_dir.mkdir(parents=True)
        (neighbor_sync_dir / "result.json").write_text(
            json.dumps({"hostname": "eth-leaf-010", "state": "triggered", "mac": "02:00:00:00:01:10"}) + "\n",
            encoding="utf-8",
        )

        from tools import bringup_state as bs

        bdoc = bs.create_initial_device_state(
            ib_devices=["ib-leaf-01", "ib-leaf-02", "ib-leaf-03"],
            now="2026-12-19T10:30:00Z",
        )
        for h in ("ib-leaf-01", "ib-leaf-02", "ib-leaf-03"):
            for st_name in bs.IB_STAGES:
                bdoc["devices"][h]["stages"][st_name]["state"] = "finished"  # type: ignore[index]
        bs.write_device_state(self.proj, bdoc)

        # Update CSV for Mode A (eth-leaf-01 MAC_A->MAC_B), Mode B (ib-leaf-01 SN_A->SN_B), Mode C (ib-leaf-02 dual->dual):
        updated_rows = [
            {
                "hostname": "eth-leaf-01",
                "type": "eth_spx",
                "eth0_ip": "192.0.2.11",
                "eth0_mac": "02:00:00:00:01:99",
            },
            initial_rows[1],
            {
                "hostname": "ib-leaf-01",
                "type": "ib",
                "eth0_ip": "198.51.100.21",
                "eth0_gw": "198.51.100.254",
                "sn": "MT2401IBNEW1",
            },
            {
                "hostname": "ib-leaf-02",
                "type": "ib",
                "eth0_ip": "198.51.100.22",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:02:99",
                "sn": "MT2401IBNEW2",
            },
            initial_rows[4],
        ]
        self._write_csv(updated_rows)

        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = self.lifecycle.run_replace_device(
                devices="eth-leaf-01,ib-leaf-0[1-2]",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                operator_known_hosts=self.operator_kh,
                now="2026-12-19T12:00:00Z",
            )
        self.assertEqual(0, rc)
        report = json.loads(out_buf.getvalue())
        by_host = {item["hostname"]: item for item in report["devices"]}
        self.assertEqual("mode_a", by_host["eth-leaf-01"]["mode"])
        self.assertEqual("mode_b", by_host["ib-leaf-01"]["mode"])
        self.assertEqual("mode_c", by_host["ib-leaf-02"]["mode"])

        # Step 1 post-conditions: old stems gone, new stems + .id + .mode + .spx + release.id coherent!
        eth_latest = (self.proj / "99-output-eth/latest").resolve()
        ib_latest = (self.proj / "99-output-ib_nvl/latest").resolve()
        self.assertFalse(os.path.lexists(eth_latest / "020000000101.yaml"))
        self.assertFalse(os.path.lexists(eth_latest / "020000000101.id"))
        self.assertFalse(os.path.lexists(eth_latest / "020000000101.spx"))
        self.assertTrue((eth_latest / "020000000199.yaml").is_symlink())
        self.assertTrue((eth_latest / "020000000199.spx").is_file())
        eth_rel_gen = json.loads((eth_latest / "release.id").read_text(encoding="utf-8"))["generation"]
        new_eth_id = json.loads((eth_latest / "020000000199.id").read_text(encoding="utf-8"))
        neighbor_eth_id = json.loads((eth_latest / "020000000110.id").read_text(encoding="utf-8"))
        self.assertEqual(eth_rel_gen, new_eth_id["generation"])
        self.assertEqual(eth_rel_gen, neighbor_eth_id["generation"])
        self.assertEqual("02:00:00:00:01:99", new_eth_id["expected_mac"])

        self.assertFalse(os.path.lexists(ib_latest / "sn-MT2401IBOLD1.yaml"))
        self.assertFalse(os.path.lexists(ib_latest / "020000000202.yaml"))
        self.assertFalse(os.path.lexists(ib_latest / "sn-MT2401IBOLD2.yaml"))
        ib_rel_gen = json.loads((ib_latest / "release.id").read_text(encoding="utf-8"))["generation"]
        sn1_id = json.loads((ib_latest / "sn-MT2401IBNEW1.id").read_text(encoding="utf-8"))
        mac2_id = json.loads((ib_latest / "020000000299.id").read_text(encoding="utf-8"))
        sn2_id = json.loads((ib_latest / "sn-MT2401IBNEW2.id").read_text(encoding="utf-8"))
        self.assertEqual(ib_rel_gen, sn1_id["generation"])
        self.assertEqual("MT2401IBNEW1", sn1_id["expected_sn"])
        self.assertEqual(mac2_id, sn2_id)
        self.assertEqual("02:00:00:00:02:99", mac2_id["expected_mac"])
        self.assertEqual("MT2401IBNEW2", mac2_id["expected_sn"])

        # DHCP host files updated cleanly:
        eth_dhcp = (self.proj / "99-output-dhcp/dhcpd_eth.hosts").read_text(encoding="utf-8")
        self.assertIn("02:00:00:00:01:99", eth_dhcp)
        self.assertNotIn("02:00:00:00:01:01", eth_dhcp)
        self.assertIn("02:00:00:00:01:10", eth_dhcp)
        ib_dhcp = (self.proj / "99-output-dhcp/dhcpd_ib.hosts").read_text(encoding="utf-8")
        self.assertIn('NVOS##MT2401IBNEW1', ib_dhcp)
        self.assertNotIn('NVOS##MT2401IBOLD1', ib_dhcp)
        self.assertIn("02:00:00:00:02:99", ib_dhcp)

        # Step 2 post-condition: surgical known_hosts removal preserved neighbors & stripped only target token from shared line!
        cleaned_kh = self.operator_kh.read_text(encoding="utf-8")
        self.assertIn(keep_comment, cleaned_kh)
        self.assertIn(keep_neighbor_lit, cleaned_kh)
        self.assertIn(keep_neighbor_hash, cleaned_kh)
        self.assertNotIn("192.0.2.11\n", cleaned_kh)
        self.assertNotIn("192.0.2.11 ", cleaned_kh)
        self.assertNotIn("[198.51.100.22]:22", cleaned_kh)
        self.assertIn(_known_host_line("eth-leaf-010", 99), cleaned_kh)

        # Step 3 post-condition: eth-leaf-01 receipt archived; neighbor eth-leaf-010 receipt untouched!
        self.assertFalse(stale_sync_dir.exists())
        self.assertTrue((neighbor_sync_dir / "result.json").is_file())

        # Step 5 post-condition: ib-leaf-01 and ib-leaf-02 reset to ready; ib-leaf-03 stays 100% finished!
        after_bdoc = bs.load_device_state(self.proj)
        assert after_bdoc is not None
        self.assertEqual("ready", after_bdoc["devices"]["ib-leaf-01"]["stages"]["initial_setup"]["state"])  # type: ignore[index]
        self.assertEqual("not-ready", after_bdoc["devices"]["ib-leaf-01"]["stages"]["os"]["state"])  # type: ignore[index]
        self.assertEqual("ready", after_bdoc["devices"]["ib-leaf-02"]["stages"]["initial_setup"]["state"])  # type: ignore[index]
        for st_name in bs.IB_STAGES:
            self.assertEqual("finished", after_bdoc["devices"]["ib-leaf-03"]["stages"][st_name]["state"])  # type: ignore[index]

    def test_mode_d_identity_enrichment_preserves_state_unless_reset_state_and_conflicts_hard_block(self) -> None:
        initial_rows = [
            {
                "hostname": "ib-enrich-01",
                "type": "ib",
                "eth0_ip": "198.51.100.31",
                "eth0_gw": "198.51.100.254",
                "sn": "MT2401ENRICH1",
            },
            {
                "hostname": "ib-live-dual",
                "type": "ib",
                "eth0_ip": "198.51.100.32",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:03:02",
                "sn": "MT2401LIVED2",
            },
        ]
        self._seed_release(initial_rows)

        # Seed healthy known_hosts and finished device-state.json for ib-enrich-01:
        enrich_kh_line = _known_host_line("ib-enrich-01,198.51.100.31", 41)
        self.operator_kh.write_text(enrich_kh_line, encoding="utf-8")
        os.chmod(self.operator_kh, 0o600)

        from tools import bringup_state as bs

        bdoc = bs.create_initial_device_state(ib_devices=["ib-enrich-01", "ib-live-dual"], now="2026-12-19T10:30:00Z")
        for h in ("ib-enrich-01", "ib-live-dual"):
            for st_name in bs.IB_STAGES:
                bdoc["devices"][h]["stages"][st_name]["state"] = "finished"  # type: ignore[index]
        bs.write_device_state(self.proj, bdoc)

        # Seed live hardware receipt for ib-live-dual proving (02:00:00:00:03:02, MT2401LIVED2):
        live_rec_dir = self.proj / "99-output-ztp/applied"
        live_rec_dir.mkdir(parents=True)
        (live_rec_dir / "ib-live-dual.json").write_text(
            json.dumps(
                {
                    "hostname": "ib-live-dual",
                    "eth0_mac": "02:00:00:00:03:02",
                    "sn": "MT2401LIVED2",
                    "state": "success",
                }
            )
            + "\n",
            encoding="utf-8",
        )

        # 1) Mode D enrichment (`SN_A -> MAC_A + SN_A`): preserves known_hosts & finished device-state.json!
        self._write_csv(
            [
                {
                    "hostname": "ib-enrich-01",
                    "type": "ib",
                    "eth0_ip": "198.51.100.31",
                    "eth0_gw": "198.51.100.254",
                    "eth0_mac": "02:00:00:00:03:01",
                    "sn": "MT2401ENRICH1",
                },
                initial_rows[1],
            ]
        )
        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = self.lifecycle.run_replace_device(
                devices="ib-enrich-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                operator_known_hosts=self.operator_kh,
                now="2026-12-19T12:10:00Z",
            )
        self.assertEqual(0, rc)
        rep = json.loads(out_buf.getvalue())
        self.assertEqual("mode_d", rep["devices"][0]["mode"])
        self.assertEqual(enrich_kh_line, self.operator_kh.read_text(encoding="utf-8"))
        after_enrich = bs.load_device_state(self.proj)
        assert after_enrich is not None
        for st_name in bs.IB_STAGES:
            self.assertEqual("finished", after_enrich["devices"]["ib-enrich-01"]["stages"][st_name]["state"])  # type: ignore[index]
        ib_latest = (self.proj / "99-output-ib_nvl/latest").resolve()
        self.assertTrue((ib_latest / "020000000301.yaml").is_symlink())
        self.assertEqual(
            "02:00:00:00:03:01",
            json.loads((ib_latest / "sn-MT2401ENRICH1.id").read_text(encoding="utf-8"))["expected_mac"],
        )

        # 2) Mode D WITH `--reset-state` DOES wipe known_hosts and reset device-state.json!
        rc_reset = self.lifecycle.run_replace_device(
            devices="ib-enrich-01",
            project=self.proj,
            auto_yes=True,
            reset_state=True,
            operator_known_hosts=self.operator_kh,
            now="2026-12-19T12:15:00Z",
        )
        self.assertEqual(0, rc_reset)
        self.assertEqual("", self.operator_kh.read_text(encoding="utf-8"))
        after_forced = bs.load_device_state(self.proj)
        assert after_forced is not None
        self.assertEqual("ready", after_forced["devices"]["ib-enrich-01"]["stages"]["initial_setup"]["state"])  # type: ignore[index]

        # 3) Conflict hard-block A: duplicate MAC colliding with ib-enrich-01 -> non-zero exit, 0 writes!
        rel_before = (self.proj / "99-output-ztp/current-release.json").read_bytes()
        journals_before = sorted((self.proj / "99-output-ztp/replaced-history").glob("*/replace-journal.json"))
        self._write_csv(
            [
                {
                    "hostname": "ib-enrich-01",
                    "type": "ib",
                    "eth0_ip": "198.51.100.31",
                    "eth0_gw": "198.51.100.254",
                    "eth0_mac": "02:00:00:00:03:01",
                    "sn": "MT2401ENRICH1",
                },
                {
                    "hostname": "ib-live-dual",
                    "type": "ib",
                    "eth0_ip": "198.51.100.32",
                    "eth0_gw": "198.51.100.254",
                    "eth0_mac": "02:00:00:00:03:01",  # duplicate MAC!
                    "sn": "MT2401NEWDUAL",
                },
            ]
        )
        rc_dup = self.lifecycle.run_replace_device(
            devices="ib-live-dual",
            project=self.proj,
            auto_yes=True,
            operator_known_hosts=self.operator_kh,
        )
        self.assertNotEqual(0, rc_dup)
        self.assertEqual(rel_before, (self.proj / "99-output-ztp/current-release.json").read_bytes())
        self.assertEqual(
            journals_before,
            sorted((self.proj / "99-output-ztp/replaced-history").glob("*/replace-journal.json")),
        )

        # 4) Conflict hard-block B: contradictory partial dual-key edit against live receipt -> non-zero exit, 0 writes!
        self._write_csv(
            [
                {
                    "hostname": "ib-enrich-01",
                    "type": "ib",
                    "eth0_ip": "198.51.100.31",
                    "eth0_gw": "198.51.100.254",
                    "eth0_mac": "02:00:00:00:03:01",
                    "sn": "MT2401ENRICH1",
                },
                {
                    "hostname": "ib-live-dual",
                    "type": "ib",
                    "eth0_ip": "198.51.100.32",
                    "eth0_gw": "198.51.100.254",
                    "eth0_mac": "02:00:00:00:03:88",  # changed MAC, forgot to change SN_A!
                    "sn": "MT2401LIVED2",
                },
            ]
        )
        rc_partial = self.lifecycle.run_replace_device(
            devices="ib-live-dual",
            project=self.proj,
            auto_yes=True,
            operator_known_hosts=self.operator_kh,
        )
        self.assertNotEqual(0, rc_partial)
        self.assertEqual(rel_before, (self.proj / "99-output-ztp/current-release.json").read_bytes())

    def test_plan_zero_writes_zero_history_typo_fix_duplicate_sn_and_foreign_id_ownership_block(self) -> None:
        rows = [
            {
                "hostname": "ib-preboot-01",
                "type": "ib",
                "eth0_ip": "198.51.100.61",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:06:01",
                "sn": "MT2401PREB01",
            },
            {
                "hostname": "ib-neighbor-02",
                "type": "ib",
                "eth0_ip": "198.51.100.62",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:06:02",
                "sn": "MT2401NEIG02",
            },
        ]
        self._seed_release(rows)

        # Fix pre-boot typo in MAC while SN stays MT2401PREB01 (zero receipts, zero known_hosts, zero bringup):
        typo_fixed_rows = [
            {
                "hostname": "ib-preboot-01",
                "type": "ib",
                "eth0_ip": "198.51.100.61",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:06:11",
                "sn": "MT2401PREB01",
            },
            rows[1],
        ]
        self._write_csv(typo_fixed_rows)
        rel_before = (self.proj / "99-output-ztp/current-release.json").read_bytes()

        # 1) `--plan` (`plan_only=True`) makes zero disk writes and creates no `.deployment.lock`:
        plan_out = io.StringIO()
        with redirect_stdout(plan_out):
            rc_plan = self.lifecycle.run_replace_device(
                devices="ib-preboot-01",
                project=self.proj,
                plan_only=True,
                as_json=True,
                operator_known_hosts=self.operator_kh,
            )
        self.assertEqual(0, rc_plan)
        pdoc = json.loads(plan_out.getvalue())
        self.assertEqual("mode_d", pdoc["devices"][0]["mode"])
        self.assertEqual(rel_before, (self.proj / "99-output-ztp/current-release.json").read_bytes())
        self.assertFalse((self.root / ".deployment.lock").exists())
        self.assertFalse((self.proj / "99-output-ztp/replaced-history").exists())

        # 2) Duplicate `new_sn` colliding with `ib-neighbor-02` -> hard-block, 0 writes:
        self._write_csv(
            [
                {
                    "hostname": "ib-preboot-01",
                    "type": "ib",
                    "eth0_ip": "198.51.100.61",
                    "eth0_gw": "198.51.100.254",
                    "eth0_mac": "02:00:00:00:06:11",
                    "sn": "MT2401NEIG02",  # duplicate SN!
                },
                rows[1],
            ]
        )
        rc_dup_sn = self.lifecycle.run_replace_device(
            devices="ib-preboot-01",
            project=self.proj,
            auto_yes=True,
            operator_known_hosts=self.operator_kh,
        )
        self.assertNotEqual(0, rc_dup_sn)
        self.assertEqual(rel_before, (self.proj / "99-output-ztp/current-release.json").read_bytes())

        # 3) Foreign `.id` ownership tamper on `<old_mac>.id` -> hard-block, 0 writes:
        self._write_csv(typo_fixed_rows)
        ib_latest = (self.proj / "99-output-ib_nvl/latest").resolve()
        tampered_id_path = ib_latest / "020000000601.id"
        orig_id_bytes = tampered_id_path.read_bytes()
        tampered_obj = json.loads(orig_id_bytes.decode("utf-8"))
        tampered_obj["hostname"] = "ib-neighbor-02"
        tampered_id_path.write_text(json.dumps(tampered_obj, sort_keys=True) + "\n", encoding="ascii")

        rc_foreign = self.lifecycle.run_replace_device(
            devices="ib-preboot-01",
            project=self.proj,
            auto_yes=True,
            operator_known_hosts=self.operator_kh,
        )
        self.assertNotEqual(0, rc_foreign)
        self.assertEqual(rel_before, (self.proj / "99-output-ztp/current-release.json").read_bytes())

        # Restore valid `.id` ownership -> zero-history typo fix (`mode_d`) succeeds cleanly!
        tampered_id_path.write_bytes(orig_id_bytes)
        rc_ok = self.lifecycle.run_replace_device(
            devices="ib-preboot-01",
            project=self.proj,
            auto_yes=True,
            operator_known_hosts=self.operator_kh,
            now="2026-12-19T12:20:00Z",
        )
        self.assertEqual(0, rc_ok)
        self.assertTrue((ib_latest / "020000000611.yaml").is_symlink())
        self.assertFalse(os.path.lexists(ib_latest / "020000000601.yaml"))


class Fb10D4DualEndJournalAndTargetChangeTests(DeviceReplaceFixtureBase):
    """`FB10-D4`: `0600` dual-end journal, mid-flight resume, `jump_pending` resume, and `B -> C` target change."""

    def test_midflight_failure_resume_and_jump_pending_b_to_c_target_change_preserves_c(self) -> None:
        base_rows = [
            {
                "hostname": "oob-jump-01",
                "type": "eth_jump",
                "eth0_ip": "192.0.2.251",
                "eth0_mac": "02:00:00:00:09:01",
            },
            {
                "hostname": "ib-rma-01",
                "type": "ib",
                "eth0_ip": "198.51.100.51",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:05:01",
                "sn": "MT2401SWAAA1",
            },
        ]
        self._seed_release(base_rows)

        # Change A -> B in CSV:
        b_rows = [
            base_rows[0],
            {
                "hostname": "ib-rma-01",
                "type": "ib",
                "eth0_ip": "198.51.100.51",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:05:02",
                "sn": "MT2401SWBBB2",
            },
        ]
        self._write_csv(b_rows)

        # Phase 1: Inject mid-flight failure in Step 4 (`switch-status` reset) to prove step bits are ONLY
        # marked True after independent post-condition verification!
        with mock.patch.object(
            self.lifecycle, "_invoke_switch_status_reset", side_effect=RuntimeError("simulated disk busy")
        ):
            rc_fail = self.lifecycle.run_replace_device(
                devices="ib-rma-01",
                project=self.proj,
                auto_yes=True,
                operator_known_hosts=self.operator_kh,
                jump_runner=lambda *_a, **_kw: (False, "jump unreachable"),
                now="2026-12-19T12:00:00Z",
            )
        self.assertNotEqual(0, rc_fail)
        j_files = sorted((self.proj / "99-output-ztp/replaced-history").glob("*/replace-journal.json"))
        self.assertEqual(1, len(j_files))
        j_ab_path = j_files[0]
        self.assertEqual(0o600, stat.S_IMODE(j_ab_path.stat().st_mode))
        j_ab = json.loads(j_ab_path.read_text(encoding="utf-8"))
        self.assertEqual("02:00:00:00:05:01", j_ab["old_mac"])
        self.assertEqual("MT2401SWAAA1", j_ab["old_sn"])
        self.assertEqual("02:00:00:00:05:02", j_ab["new_mac"])
        self.assertEqual("MT2401SWBBB2", j_ab["new_sn"])
        self.assertTrue(j_ab["published_mapping"])
        self.assertFalse(j_ab["switch_status_reset"])
        self.assertFalse(j_ab["local_completed"])
        self.assertNotEqual("completed", j_ab["status"])

        # Phase 2: Re-run A -> B with jump host still unreachable -> resumes A -> B, finishes Steps 4 & 5,
        # sets `local_completed: True, jump_pending: True, status: "jump_pending"` and prints `[JUMP-PENDING]`!
        stdout_p2 = io.StringIO()
        with redirect_stdout(stdout_p2):
            rc_jp = self.lifecycle.run_replace_device(
                devices="ib-rma-01",
                project=self.proj,
                auto_yes=True,
                operator_known_hosts=self.operator_kh,
                jump_runner=lambda *_a, **_kw: (False, "ssh connect timeout"),
                now="2026-12-19T12:01:00Z",
            )
        self.assertEqual(0, rc_jp)
        self.assertIn("[JUMP-PENDING]", stdout_p2.getvalue())
        j_ab = json.loads(j_ab_path.read_text(encoding="utf-8"))
        self.assertTrue(j_ab["local_completed"])
        self.assertTrue(j_ab["switch_status_reset"])
        self.assertTrue(j_ab["bringup_state_reset"])
        self.assertTrue(j_ab["jump_pending"])
        self.assertFalse(j_ab["jump_known_hosts_cleaned"])
        self.assertEqual("jump_pending", j_ab["status"])

        # Phase 3 (`FB10-D4` critical test!): While A -> B is in `jump_pending`, user edits CSV from B -> C!
        # Also simulate a fresh receipt already belonging to C (`02:00:00:00:05:03`, `MT2401SWCCC3`) and a stale
        # receipt belonging to B (`02:00:00:00:05:02`, `MT2401SWBBB2`).
        applied_dir = self.proj / "99-output-ztp/applied"
        applied_dir.mkdir(parents=True, exist_ok=True)
        b_receipt = applied_dir / "ib-rma-01-b.json"
        b_receipt.write_text(
            json.dumps({"hostname": "ib-rma-01", "eth0_mac": "02:00:00:00:05:02", "sn": "MT2401SWBBB2"}) + "\n",
            encoding="utf-8",
        )
        c_receipt = applied_dir / "ib-rma-01-c.json"
        c_receipt.write_text(
            json.dumps({"hostname": "ib-rma-01", "eth0_mac": "02:00:00:00:05:03", "sn": "MT2401SWCCC3"}) + "\n",
            encoding="utf-8",
        )

        c_rows = [
            base_rows[0],
            {
                "hostname": "ib-rma-01",
                "type": "ib",
                "eth0_ip": "198.51.100.51",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:05:03",
                "sn": "MT2401SWCCC3",
            },
        ]
        self._write_csv(c_rows)

        jump_cleaned_calls: list[tuple[str, tuple[str, ...]]] = []

        def fake_jump_ok(jump_host: str, endpoints: tuple[str, ...], **_kw):
            jump_cleaned_calls.append((jump_host, tuple(endpoints)))
            return True, "cleaned"

        rc_bc = self.lifecycle.run_replace_device(
            devices="ib-rma-01",
            project=self.proj,
            auto_yes=True,
            operator_known_hosts=self.operator_kh,
            jump_runner=fake_jump_ok,
            now="2026-12-19T12:05:00Z",
        )
        self.assertEqual(0, rc_bc)

        # Verify A -> B journal was marked `superseded_by_new_target` and fresh B -> C journal completed!
        j_ab_after = json.loads(j_ab_path.read_text(encoding="utf-8"))
        self.assertEqual("superseded_by_new_target", j_ab_after["status"])

        all_journals = sorted((self.proj / "99-output-ztp/replaced-history").glob("*/replace-journal.json"))
        self.assertEqual(2, len(all_journals))
        j_bc_path = [p for p in all_journals if p != j_ab_path][0]
        j_bc = json.loads(j_bc_path.read_text(encoding="utf-8"))
        self.assertEqual("02:00:00:00:05:02", j_bc["old_mac"])
        self.assertEqual("MT2401SWBBB2", j_bc["old_sn"])
        self.assertEqual("02:00:00:00:05:03", j_bc["new_mac"])
        self.assertEqual("MT2401SWCCC3", j_bc["new_sn"])
        self.assertEqual("completed", j_bc["status"])
        self.assertTrue(j_bc["jump_known_hosts_cleaned"])
        self.assertFalse(j_bc["jump_pending"])
        self.assertEqual(1, len(jump_cleaned_calls))

        # C's mappings & C's receipt MUST be preserved, while B's mappings & B's stale receipt were retired!
        ib_latest = (self.proj / "99-output-ib_nvl/latest").resolve()
        self.assertFalse(os.path.lexists(ib_latest / "020000000502.yaml"))
        self.assertFalse(os.path.lexists(ib_latest / "sn-MT2401SWBBB2.yaml"))
        self.assertTrue((ib_latest / "020000000503.yaml").is_symlink())
        self.assertTrue((ib_latest / "sn-MT2401SWCCC3.yaml").is_symlink())
        self.assertFalse(b_receipt.exists())
        self.assertTrue(c_receipt.is_file(), "C's new receipt must NEVER be wiped by stale A->B journal!")

    def test_jump_pending_same_target_retry_completes_without_wiping_new_hardware_bringup_or_online_state(self) -> None:
        from tools import bringup_state as bs

        rows = [
            {
                "hostname": "oob-jump-01",
                "type": "eth_jump",
                "eth0_ip": "192.0.2.251",
                "eth0_mac": "02:00:00:00:09:01",
            },
            {
                "hostname": "ib-rma-02",
                "type": "ib",
                "eth0_ip": "198.51.100.52",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:05:11",
                "sn": "MT2401OLD511",
            },
        ]
        self._seed_release(rows)
        bdoc = bs.create_initial_device_state(ib_devices=["ib-rma-02"], now="2026-12-19T11:00:00Z")
        for st_name in bs.IB_STAGES:
            bdoc["devices"]["ib-rma-02"]["stages"][st_name]["state"] = "finished"  # type: ignore[index]
        bs.write_device_state(self.proj, bdoc)

        # Replace A -> B while jump host is unreachable:
        self._write_csv(
            [
                rows[0],
                {
                    "hostname": "ib-rma-02",
                    "type": "ib",
                    "eth0_ip": "198.51.100.52",
                    "eth0_gw": "198.51.100.254",
                    "eth0_mac": "02:00:00:00:05:22",
                    "sn": "MT2401NEW522",
                },
            ]
        )
        self.assertEqual(
            0,
            self.lifecycle.run_replace_device(
                devices="ib-rma-02",
                project=self.proj,
                auto_yes=True,
                operator_known_hosts=self.operator_kh,
                jump_runner=lambda *_a, **_kw: (False, "jump rebooting"),
                now="2026-12-19T12:00:00Z",
            ),
        )

        # Simulate new switch B completing bringup AND getting collected Online at 12:30Z before jump recovers:
        bdoc_new = bs.load_device_state(self.proj)
        assert bdoc_new is not None
        for st_name in bs.IB_STAGES:
            bdoc_new["devices"]["ib-rma-02"]["stages"][st_name]["state"] = "finished"  # type: ignore[index]
        bs.write_device_state(self.proj, bdoc_new)

        tar_1230 = _write_tar_gz(
            self.proj / "99-output-monitor/infiniband/ib-info/20261219-1230.tar.gz",
            {
                "ib-rma-02.info": _ib_switch_info(
                    "ib-rma-02",
                    serial="MT2401NEW522",
                    version="25.02.2000",
                    mgmt_mac="02:00:00:00:05:22",
                    collect_time="2026-12-19 12:30:00",
                ),
            },
        )
        self.assertEqual(
            0,
            self.sw_status.main(["--project-dir", str(self.proj), "--device-type", "ib", "--archive", str(tar_1230)]),
        )

        # Now jump recovers at 13:00Z; retry `[JUMP-PENDING]` command on same target B:
        self.assertEqual(
            0,
            self.lifecycle.run_replace_device(
                devices="ib-rma-02",
                project=self.proj,
                auto_yes=True,
                operator_known_hosts=self.operator_kh,
                jump_runner=lambda *_a, **_kw: (True, "cleaned"),
                now="2026-12-19T13:00:00Z",
            ),
        )
        journals = sorted((self.proj / "99-output-ztp/replaced-history").glob("*/replace-journal.json"))
        self.assertEqual(1, len(journals), "same-target jump_pending retry must resume existing journal in place")
        jdoc = json.loads(journals[0].read_text(encoding="utf-8"))
        self.assertEqual("completed", jdoc["status"])
        self.assertTrue(jdoc["jump_known_hosts_cleaned"])
        self.assertFalse(jdoc["jump_pending"])

        # New hardware B's finished bringup stages and Online switch-status snapshot MUST stay intact!
        bdoc_after = bs.load_device_state(self.proj)
        assert bdoc_after is not None
        for st_name in bs.IB_STAGES:
            self.assertEqual("finished", bdoc_after["devices"]["ib-rma-02"]["stages"][st_name]["state"])  # type: ignore[index]
        hist_after = json.loads(
            (self.proj / "99-output-monitor/infiniband/ib-status/ib-device-status.json").read_text(encoding="utf-8")
        )
        self.assertEqual("Online", hist_after["devices"][0]["availability_state"])
        self.assertEqual("MT2401NEW522", hist_after["devices"][0]["physical_identity"]["serial"])


class SwitchStatusRmaCutoffAndUnhealthyPortD1Tests(DeviceReplaceFixtureBase):
    """`B10` RMA `effective_at` archive cutoff + `OBS-1b`/`FB10-D1` UFM & IB `Unhealthy Port` aggregation."""

    def test_b10_rma_effective_at_cutoff_rejects_late_pre_replacement_archive_and_accepts_post(self) -> None:
        rows = [
            {
                "hostname": "ib-sw-01",
                "type": "ib",
                "eth0_ip": "198.51.100.21",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:01:01",
                "sn": "MT2401OLD001",
            },
            {
                "hostname": "ib-sw-02",
                "type": "ib",
                "eth0_ip": "198.51.100.22",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:01:02",
                "sn": "MT2401KEEP02",
            },
        ]
        self._seed_release(rows)

        # 1) Initial pre-RMA collection at 11:50Z: both switches Online (`MT2401OLD001` / FW `25.01.0001`).
        tar_1150 = _write_tar_gz(
            self.proj / "99-output-monitor/infiniband/ib-info/20261219-1150.tar.gz",
            {
                "ib-sw-01.info": _ib_switch_info(
                    "ib-sw-01",
                    serial="MT2401OLD001",
                    version="25.01.0001",
                    mgmt_mac="02:00:00:00:01:01",
                    collect_time="2026-12-19 11:50:00",
                ),
                "ib-sw-02.info": _ib_switch_info(
                    "ib-sw-02",
                    serial="MT2401KEEP02",
                    version="25.01.0001",
                    mgmt_mac="02:00:00:00:01:02",
                    collect_time="2026-12-19 11:50:00",
                ),
            },
        )
        self.assertEqual(
            0,
            self.sw_status.main(["--project-dir", str(self.proj), "--device-type", "ib", "--archive", str(tar_1150)]),
        )
        hist_path = self.proj / "99-output-monitor/infiniband/ib-status/ib-device-status.json"
        doc_1150 = json.loads(hist_path.read_text(encoding="utf-8"))
        by_h = {d["hostname"]: d for d in doc_1150["devices"]}
        self.assertEqual("Online", by_h["ib-sw-01"]["availability_state"])
        self.assertEqual("MT2401OLD001", by_h["ib-sw-01"]["physical_identity"]["serial"])

        # 2) At 12:00Z, replace `ib-sw-01` (`MT2401OLD001 -> MT2401NEW009`, `02:00:00:00:01:09`):
        rows_after = [
            {
                "hostname": "ib-sw-01",
                "type": "ib",
                "eth0_ip": "198.51.100.21",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:01:09",
                "sn": "MT2401NEW009",
            },
            rows[1],
        ]
        self._write_csv(rows_after)
        self.assertEqual(
            0,
            self.lifecycle.run_replace_device(
                devices="ib-sw-01",
                project=self.proj,
                auto_yes=True,
                operator_known_hosts=self.operator_kh,
                now="2026-12-19T12:00:00Z",
            ),
        )
        doc_reset = json.loads(hist_path.read_text(encoding="utf-8"))
        by_h_reset = {d["hostname"]: d for d in doc_reset["devices"]}
        self.assertEqual("Never collected", by_h_reset["ib-sw-01"]["availability_state"])
        self.assertIsNone(by_h_reset["ib-sw-01"]["last_known_snapshot"])
        self.assertEqual("2026-12-19T12:00:00Z", by_h_reset["ib-sw-01"]["replaced_effective_at"])
        self.assertEqual("Online", by_h_reset["ib-sw-02"]["availability_state"])

        # 3) Late pre-replacement archive `20261219-1155.tar.gz` (< 12:00Z!) arrives carrying old `MT2401OLD001`:
        tar_1155_late = _write_tar_gz(
            self.proj / "99-output-monitor/infiniband/ib-info/20261219-1155.tar.gz",
            {
                "ib-sw-01.info": _ib_switch_info(
                    "ib-sw-01",
                    serial="MT2401OLD001",
                    version="25.01.0001",
                    mgmt_mac="02:00:00:00:01:01",
                    collect_time="2026-12-19 11:55:00",
                ),
                "ib-sw-02.info": _ib_switch_info(
                    "ib-sw-02",
                    serial="MT2401KEEP02",
                    version="25.01.0002",
                    mgmt_mac="02:00:00:00:01:02",
                    collect_time="2026-12-19 11:55:00",
                ),
            },
        )
        self.assertEqual(
            0,
            self.sw_status.main(
                ["--project-dir", str(self.proj), "--device-type", "ib", "--archive", str(tar_1155_late)]
            ),
        )
        doc_1155 = json.loads(hist_path.read_text(encoding="utf-8"))
        by_h_1155 = {d["hostname"]: d for d in doc_1155["devices"]}
        self.assertEqual("Never collected", by_h_1155["ib-sw-01"]["availability_state"])
        self.assertFalse(by_h_1155["ib-sw-01"]["collected"])
        self.assertIsNone(by_h_1155["ib-sw-01"]["last_known_snapshot"])
        self.assertEqual("MT2401NEW009", by_h_1155["ib-sw-01"]["physical_identity"]["serial"])
        self.assertEqual("", by_h_1155["ib-sw-01"]["physical_identity"]["observed_serial"])
        # Neighbor ib-sw-02 accepted 11:55Z normally:
        self.assertEqual("Online", by_h_1155["ib-sw-02"]["availability_state"])
        self.assertEqual("25.01.0002", by_h_1155["ib-sw-02"]["last_known_snapshot"]["version"])

        # 4) Post-replacement archive `20261219-1205.tar.gz` (>= 12:00Z!) arrives carrying new `MT2401NEW009`:
        tar_1205 = _write_tar_gz(
            self.proj / "99-output-monitor/infiniband/ib-info/20261219-1205.tar.gz",
            {
                "ib-sw-01.info": _ib_switch_info(
                    "ib-sw-01",
                    serial="MT2401NEW009",
                    version="25.02.2000",
                    mgmt_mac="02:00:00:00:01:09",
                    collect_time="2026-12-19 12:05:00",
                ),
                "ib-sw-02.info": _ib_switch_info(
                    "ib-sw-02",
                    serial="MT2401KEEP02",
                    version="25.01.0002",
                    mgmt_mac="02:00:00:00:01:02",
                    collect_time="2026-12-19 12:05:00",
                ),
            },
        )
        self.assertEqual(
            0,
            self.sw_status.main(["--project-dir", str(self.proj), "--device-type", "ib", "--archive", str(tar_1205)]),
        )
        doc_1205 = json.loads(hist_path.read_text(encoding="utf-8"))
        by_h_1205 = {d["hostname"]: d for d in doc_1205["devices"]}
        self.assertEqual("Online", by_h_1205["ib-sw-01"]["availability_state"])
        self.assertEqual("MT2401NEW009", by_h_1205["ib-sw-01"]["physical_identity"]["serial"])
        self.assertEqual("25.02.2000", by_h_1205["ib-sw-01"]["last_known_snapshot"]["version"])

    def test_fb10_d1_ufm_and_ib_unhealthy_port_aggregation_across_all_states_and_26_record_fixture(self) -> None:
        rows = [
            {"hostname": "ufm-01", "type": "server_ufm", "eth0_ip": "203.0.113.41", "eth0_mac": "02:00:00:00:04:01"},
            {"hostname": "ufm-02", "type": "server_ufm", "eth0_ip": "203.0.113.42", "eth0_mac": "02:00:00:00:04:02"},
            {
                "hostname": "ib-sw-01",
                "type": "ib",
                "eth0_ip": "198.51.100.21",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:01:01",
                "sn": "MT2401IBSW01",
            },
            {
                "hostname": "ib-sw-02",
                "type": "ib",
                "eth0_ip": "198.51.100.22",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:01:02",
                "sn": "MT2401IBSW02",
            },
            {
                "hostname": "ib-sw-03",
                "type": "ib",
                "eth0_ip": "198.51.100.23",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:01:03",
                "sn": "MT2401IBSW03",
            },
            {
                "hostname": "ib-sw-04",
                "type": "ib",
                "eth0_ip": "198.51.100.24",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:01:04",
                "sn": "MT2401IBSW04",
            },
            {
                "hostname": "ib-sw-05",
                "type": "ib",
                "eth0_ip": "198.51.100.25",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:01:05",
                "sn": "MT2401IBSW05",
            },
            {
                "hostname": "ib-sw-06",
                "type": "ib",
                "eth0_ip": "198.51.100.26",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:01:06",
                "sn": "MT2401IBSW06",
            },
        ]
        self._write_csv(rows)

        # Case 1: Legacy archive without `ufm-obs/` -> `status="not_present"`, `green_zero_eligible=False`!
        legacy_ufm_tar = _write_tar_gz(
            self.proj / "99-output-monitor/infiniband/ufm-info/20261219-1100.tar.gz",
            {
                "ufm-01.info": _ufm_server_info("ufm-01", mgmt_ip="203.0.113.41", mgmt_mac="02:00:00:00:04:01"),
                "ufm-02.info": _ufm_server_info(
                    "ufm-02", enterprise="inactive", mgmt_ip="203.0.113.42", mgmt_mac="02:00:00:00:04:02"
                ),
                "ufm-01.ha": _ufm_ha_status_text("ufm-01", "ufm-02"),
            },
        )
        legacy_agg = self.sw_status.aggregate_ufm_unhealthy_ports(legacy_ufm_tar)
        self.assertEqual("not_present", legacy_agg["status"])
        self.assertFalse(legacy_agg["green_zero_eligible"])

        # Case 2: Complete empty `[]` -> `green_zero_eligible=True`!
        empty_agg = self.sw_status.aggregate_ufm_unhealthy_ports({"status": "complete", "records": []})
        self.assertEqual("complete", empty_agg["status"])
        self.assertEqual(0, empty_agg["total_records"])
        self.assertTrue(empty_agg["green_zero_eligible"])

        # Case 3: Incomplete / failed / truncated / NaN / duplicate JSON key -> `green_zero_eligible=False`!
        for bad_input in (
            {"status": "incomplete", "records": []},
            {"status": "failed", "records": []},
            b'[{"State": "Info", "UnhealthyGUID": "0x1"',  # truncated JSON
            b'[{"State": "Info", "UnhealthyGUID": "0x1", "UnhealthyGUID": "0x2"}]',  # duplicate key
            b'[{"State": "Info", "UnhealthyGUID": "0x1", "x": NaN}]',  # NaN
        ):
            bad_agg = self.sw_status.aggregate_ufm_unhealthy_ports(bad_input)
            self.assertIn(bad_agg["status"], {"incomplete", "failed"})
            self.assertFalse(bad_agg["green_zero_eligible"])

        # Case 4: Full end-to-end UFM HA + 6 IB switches with the 26-record (`4 switch, 7 host, 15 Unknown`) fixture!
        mixed_26 = _build_d1_mixed_26_fixture()
        ufm_tar_1205 = _write_tar_gz(
            self.proj / "99-output-monitor/infiniband/ufm-info/20261219-1205.tar.gz",
            {
                "ufm-01.info": _ufm_server_info("ufm-01", mgmt_ip="203.0.113.41", mgmt_mac="02:00:00:00:04:01"),
                "ufm-02.info": _ufm_server_info(
                    "ufm-02", enterprise="inactive", mgmt_ip="203.0.113.42", mgmt_mac="02:00:00:00:04:02"
                ),
                "ufm-01.ha": _ufm_ha_status_text("ufm-01", "ufm-02"),
                "ufm-obs/obs-manifest.json": json.dumps(
                    {"schema_version": 1, "endpoints": {"unhealthy_ports": {"status": "complete"}}}
                ),
                "ufm-obs/unhealthy_ports.json": json.dumps(mixed_26),
            },
        )
        ib_tar_1205 = _write_tar_gz(
            self.proj / "99-output-monitor/infiniband/ib-info/20261219-1205.tar.gz",
            {
                "ib-sw-01.info": _ib_switch_info(
                    "ib-sw-01", serial="MT2401IBSW01", mgmt_mac="02:00:00:00:01:01",
                    asic_guids=("02:02:02:02:00:00:10:01",),
                ),
                "ib-sw-02.info": _ib_switch_info(
                    "ib-sw-02", serial="MT2401IBSW02", mgmt_mac="02:00:00:00:01:02",
                    asic_guids=("02:02:02:02:00:00:10:02",),
                ),
                "ib-sw-03.info": _ib_switch_info(
                    "ib-sw-03", serial="MT2401IBSW03", mgmt_mac="02:00:00:00:01:03",
                    asic_guids=("02:02:02:02:00:00:10:03",),
                ),
                "ib-sw-04.info": _ib_switch_info(
                    "ib-sw-04", serial="MT2401IBSW04", mgmt_mac="02:00:00:00:01:04",
                    asic_guids=("02:02:02:02:00:00:10:04",),
                ),
                "ib-sw-05.info": _ib_switch_info(
                    "ib-sw-05", serial="MT2401IBSW05", mgmt_mac="02:00:00:00:01:05",
                    asic_guids=("02:02:02:02:00:00:10:05", "02:02:02:02:00:00:10:55"),
                ),
                "ib-sw-06.info": _ib_switch_info(
                    "ib-sw-06", serial="MT2401IBSW06", mgmt_mac="02:00:00:00:01:06",
                    asic_guids=("02:02:02:02:00:00:10:06",),
                ),
            },
        )

        self.assertEqual(
            0,
            self.sw_status.main(["--project-dir", str(self.proj), "--device-type", "ufm", "--device-type", "ib"]),
        )
        _ = ufm_tar_1205, ib_tar_1205

        ufm_hist = json.loads(
            (self.proj / "99-output-monitor/infiniband/ufm-status/ufm-device-status.json").read_text(encoding="utf-8")
        )
        ufm_by_host = {d["hostname"]: d for d in ufm_hist["devices"]}
        # Active Primary UFM-01:
        u1_sum = ufm_by_host["ufm-01"]["ufm_unhealthy_summary"]
        self.assertEqual("complete", u1_sum["status"])
        self.assertEqual(26, u1_sum["total_records"])
        self.assertEqual(12, u1_sum["resolved_link_ports"])
        self.assertEqual(4, u1_sum["self_switch_ports"])
        self.assertEqual(7, u1_sum["peer_host_ports"])
        self.assertEqual(15, u1_sum["unknown_or_unresolved_records"])
        self.assertFalse(u1_sum["green_zero_eligible"])

        # Standby Secondary UFM-02:
        u2_sum = ufm_by_host["ufm-02"]["ufm_unhealthy_summary"]
        self.assertEqual("standby", u2_sum["status"])
        self.assertFalse(u2_sum["green_zero_eligible"])
        self.assertEqual([], u2_sum["records"])

        ib_hist = json.loads(
            (self.proj / "99-output-monitor/infiniband/ib-status/ib-device-status.json").read_text(encoding="utf-8")
        )
        ib_by_host = {d["hostname"]: d for d in ib_hist["devices"]}
        # ib-sw-05 has 2 self switch ports (ASIC1 0x1005 + ASIC2 0x1055) + 1 peer-switch link from ib-sw-04:
        sw5_sum = ib_by_host["ib-sw-05"]["ib_unhealthy_summary"]
        self.assertEqual("complete", sw5_sum["status"])
        self.assertEqual(2, sw5_sum["self_switch_ports"])
        self.assertFalse(sw5_sum["green_zero_eligible"])

        # ib-sw-03 has ONLY peer_host (3) and peer_unknown (5: 4 port=0 + 1 port=2 Unknown):
        # Crucially: self_switch_ports == 0, AND healthy IB switch hardware status MUST remain OK (no issue row)!
        sw3_sum = ib_by_host["ib-sw-03"]["ib_unhealthy_summary"]
        self.assertEqual(0, sw3_sum["self_switch_ports"])
        self.assertEqual(3, sw3_sum["peer_host_ports"])
        self.assertEqual(5, sw3_sum["unknown_or_unresolved_records"])
        self.assertTrue(ib_by_host["ib-sw-03"]["healthy"])
        self.assertEqual("ok", ib_by_host["ib-sw-03"]["last_known_snapshot"]["health"])

        # ib-sw-06 has 0 unhealthy records on a complete fabric snapshot -> green_zero_eligible=True!
        sw6_sum = ib_by_host["ib-sw-06"]["ib_unhealthy_summary"]
        self.assertEqual("complete", sw6_sum["status"])
        self.assertEqual(0, sw6_sum["total_records"])
        self.assertTrue(sw6_sum["green_zero_eligible"])

        ib_issue_doc = json.loads(
            (self.proj / "99-output-monitor/infiniband/issue-tracker/ib-switch-status.json").read_text(encoding="utf-8")
        )
        self.assertEqual([], ib_issue_doc["rows"], "Peer host/Unknown unhealthy ports must NOT mark IB switch NOT OK!")


if __name__ == "__main__":
    unittest.main()
