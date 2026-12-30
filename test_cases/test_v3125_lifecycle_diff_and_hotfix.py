#!/usr/bin/env python3
"""Independent contract & multi-script workflow tests for v3.1.25 (`R25-29`, `R25-30`, `R25-14`, `R25-31`):
1. `TrackBLifecycleSealedPublisherAndDhcpTests` (`R25-29`):
   - `--plan` read-only zero mutation of active `02-devices_config.csv` & zero-identity-change idempotent `0` return;
   - Partial CLI `--new-mac` (omitting `--new-sn`) preserving original `sn`, and clearing all non-empty identities rejected;
   - Canonical 20-hex `release_id` sealed generation without inner `generation-report.json` (report strictly at outer
     `99-output-ztp/generation-report.json`), immutable prior generations, and real downstream reader verification
     (`open_release_inventory`, `open_selected_dhcp_release`, `12-ztp-monitor.load_release_identity`,
     `manual-ztp.validate_parent_release_binding`, `generation_report.inspect_generation_report`);
   - Same-SN historical MAC enrichment (`mode_d`) preserving `known_hosts` vs `--intent rma` cleaning target `known_hosts`
     and marking `identity_published_pending_verify`;
   - 73-column positional CSV diff rejecting `bgp_asn` / `eth0_ip` / `svi_ip` edits and duplicate MAC/SN collisions;
   - DHCP hooks: `disabled` zero trigger vs `enabled` lease audit + `dhcpd -t` syntax precheck + atomic install & reload.
2. `LoadDiffFourDeviationsRegressionTests` (`R25-30` & `R25-14`):
   - `--diff --p2p-file` passthrough into read-only diff sandbox & digest binding;
   - Compound `eth0_mac + bgp_asn` diff shown in both `identity_changed` and config buckets with `forbid_replace_device`,
     plus `eth1_mac`-only identity diff detection;
   - Recommended commands preserving `--host-role`, deployment/switch scope, `--p2p-file`, and `--expected-input-digest`;
   - `04-device-aliases.csv` blank lines and `#` comments producing zero false-positive input digest drift.
3. `HotfixSevenHardeningTests` (`R25-31`):
   - `invocation.argv == None` reconstructed from `effective`, and missing `effective.p2p.source == "flag"` returning `None`;
   - `host_mirror_map` sync backup/swap of CGI & `control_auth.py` host mirrors + mid-swap exception byte-for-byte rollback;
   - Pre-lock interception of malformed `.py/.cgi/.sh` (incl. `\r\n` CRLF) `/.json/.yaml` and `DAY0-Prepare/<proj>/02-devices_config.csv`;
   - Pin-Integrity Guard across `tools/control_auth.py`, `tools/control-auth.py` (4 anchor holders, without falsely rejecting
     `manual-ztp-control.cgi` / `switch-collection-control.cgi`), and `ztp/tools/_bounded_process.py`;
   - `TIER2_RESIDENT_DEPS` 1-to-many service checks: idle `Scheduled` restarts vs `ufm_slow.status == "running"` or
     `has_password == True` (without `--force-restart`) deferring as `[等待重启]`;
   - Tier 1B `monitor/templates/*` `--no-p2p-convert` hint & `--dry-run` zero-lock zero-write;
   - `--list --json` & `--rollback` (out-of-order guard, anti-nested `kind=="rollback"` guard, backup `old_sha256` check,
     and `http-doctor.py` reporting `OK` throughout).
"""

from __future__ import annotations

import base64
import csv
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import hmac
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import openpyxl
import yaml

ROOT = Path(__file__).resolve().parents[1]
for _rel in ("", "tools", "ztp/tools", "infra", "monitor/tools"):
    _p = str((ROOT / _rel).resolve()) if _rel else str(ROOT)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tools import deployment_lock  # noqa: E402
from tools import exec_trace  # noqa: E402
from tools import generation_report  # noqa: E402
from tools import project_contract  # noqa: E402
from tools import release_publisher  # noqa: E402


def _load_script_module(name: str, rel_path: str):
    path = ROOT / rel_path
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


LIFECYCLE_MOD = _load_script_module("v3125_lifecycle_under_test", "tools/device_lifecycle.py")
LOAD_MOD = _load_script_module("v3125_load_under_test", "DAY0-Prepare/11-load.py")
ZTP_MONITOR_MOD = _load_script_module("v3125_ztp_monitor_under_test", "DAY0-Prepare/12-ztp-monitor.py")
MANUAL_ZTP_MOD = _load_script_module("v3125_manual_ztp_under_test", "ztp/manual-ztp.py")
HOTFIX_MOD = _load_script_module("v3125_hotfix_under_test", "tools/hotfix.py")
DOCTOR_MOD = _load_script_module("v3125_doctor_under_test", "tools/http-doctor.py")
YAML_COLLECT_MOD = _load_script_module("v3125_yaml_collect_under_test", "ztp/backup/yaml-collect.py")


def _safe_owned_temp_root() -> Path:
    """Return a non-group/other-writable temp root compatible with strict release FD walkers."""
    cand_env = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR") or "/tmp"
    base = Path(cand_env).resolve()
    base.mkdir(parents=True, mode=0o700, exist_ok=True)
    st = base.lstat()
    if (st.st_mode & 0o022) and not (st.st_uid == 0 and (st.st_mode & stat.S_ISVTX)):
        os.chmod(base, 0o700)
    sub = base / "v3125-owned"
    sub.mkdir(mode=0o700, exist_ok=True)
    os.chmod(sub, 0o700)
    return sub


def _snapshot_tree_bytes(root: Path) -> dict[str, bytes]:
    if not root.exists():
        return {}
    snap: dict[str, bytes] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            snap[f"symlink:{rel}"] = os.readlink(p).encode("utf-8")
        elif p.is_file():
            snap[f"file:{rel}"] = p.read_bytes()
        elif p.is_dir():
            snap[f"dir:{rel}"] = b""
    return snap


def _public_key_line(seed: int, comment: str) -> str:
    key_type = b"ssh-ed25519"
    pub_raw = bytes([(seed + idx) % 251 for idx in range(32)])
    wire = struct.pack(">I", len(key_type)) + key_type + struct.pack(">I", len(pub_raw)) + pub_raw
    return "ssh-ed25519 " + base64.b64encode(wire).decode("ascii") + f" {comment}\n"


def _hashed_known_host_token(endpoint: str, salt_seed: int) -> str:
    salt = bytes([(salt_seed + i * 7) % 256 for i in range(20)])
    digest = hmac.new(salt, endpoint.encode("utf-8"), hashlib.sha1).digest()
    return f"|1|{base64.b64encode(salt).decode('ascii')}|{base64.b64encode(digest).decode('ascii')}"


def _known_host_line(host_field: str, seed: int, comment: str = "") -> str:
    key_line = _public_key_line(seed, comment).rstrip("\n")
    return f"{host_field} {key_line}\n"


# Exact 73-column V2 `02-devices_config.csv` header:
# 12 base + 2*4 (8) VLAN + 7 fixed + 5*9 (45) EVPN + 1 (`sn`) = 73 columns
CSV_73_COLUMNS: tuple[str, ...] = (
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
    "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
    *(("vlan_id", "svi_ip", "netmask", "vlan_ports") * 2),
    "bgp_asn", "bgp_ports", "bond_ports", "bond_type", "bond_mac", "peerlink_ports", "vrl",
    *(
        ("evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay",
         "evpn_l2vni", "evpn_l2vlan", "svi_ip", "netmask", "vlan_ports") * 5
    ),
    "sn",
)
assert len(CSV_73_COLUMNS) == 73


def _build_73col_row(row: dict[str, str]) -> list[str]:
    cells = ["NA"] * 73
    cells[0] = row.get("hostname", "")
    cells[1] = row.get("type", "eth")
    cells[2] = row.get("template", "oob-leaf")
    cells[3] = row.get("eth0_ip", "")
    cells[4] = row.get("eth0_netmask", "24")
    cells[5] = row.get("eth0_gw", "192.0.2.254")
    cells[6] = row.get("eth0_mac", "NA") or "NA"
    cells[7] = row.get("eth1_ip", "NA")
    cells[8] = row.get("eth1_netmask", "NA")
    cells[9] = row.get("eth1_gw", "NA")
    cells[10] = row.get("eth1_mac", "NA") or "NA"
    cells[11] = row.get("lo_ip", "203.0.113.10")
    # VLAN group 1 (indices 12..15)
    cells[12] = row.get("vlan1_id", "NA")
    cells[13] = row.get("vlan1_svi_ip", "NA")
    cells[14] = row.get("vlan1_netmask", "NA")
    cells[15] = row.get("vlan1_ports", "NA")
    # Fixed columns (indices 20..26)
    cells[20] = row.get("bgp_asn", "65101")
    cells[21] = row.get("bgp_ports", "swp49")
    cells[22] = row.get("bond_ports", "NA")
    cells[23] = row.get("bond_type", "NA")
    cells[24] = row.get("bond_mac", "NA")
    cells[25] = row.get("peerlink_ports", "NA")
    cells[26] = row.get("vrl", "NA")
    # EVPN group 1 (indices 27..35)
    if "evpn1_vrf" in row:
        cells[27] = row["evpn1_vrf"]
    cells[72] = row.get("sn", "NA") or "NA"
    return cells


def _serialize_73col_csv(rows: list[dict[str, str]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CSV_73_COLUMNS)
    for r in rows:
        writer.writerow(_build_73col_row(r))
    return buf.getvalue()


class TrackBLifecycleSealedPublisherAndDhcpTests(unittest.TestCase):
    """`R25-29` sealed 20-char generation identity publisher, 73-col CSV guard, RMA/enroll & DHCP hook tests."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_safe_owned_temp_root(), prefix="r25-29-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        os.chmod(self.base, 0o700)
        exec_trace.reset_trace_for_testing()
        self.addCleanup(exec_trace.reset_trace_for_testing)

        self.http_root = self.base / "http"
        self.day0 = self.http_root / "DAY0-Prepare"
        self.proj = self.day0 / "site-rma"
        self.pub_dir = self.http_root / "ztp/config/publickey"
        self.operator_kh = self.base / "operator-ssh/known_hosts"
        self.operator_kh.parent.mkdir(parents=True, mode=0o700)
        os.chmod(self.operator_kh.parent, 0o700)

        for d in (
            self.http_root,
            self.day0,
            self.proj,
            self.http_root / "ztp",
            self.http_root / "ztp/config",
            self.pub_dir,
            self.proj / "p2p",
            self.proj / "99-output-ztp/generations",
            self.proj / "99-output-eth",
            self.proj / "99-output-ib_nvl",
            self.proj / "99-output-bringup",
            self.proj / "99-output-monitor/ethernet/eth-status",
            self.proj / "99-output-monitor/infiniband/ib-status",
        ):
            d.mkdir(parents=True, mode=0o755, exist_ok=True)
            os.chmod(d, 0o755)

        (self.day0 / "activate-project").symlink_to("site-rma")
        (self.proj / "laptop.pub").write_text(_public_key_line(11, "laptop@ops"), encoding="utf-8")
        (self.proj / "mgmt-server.pub").write_text(_public_key_line(22, "mgmt@srv"), encoding="utf-8")
        (self.pub_dir / "laptop.pub").symlink_to("../../../DAY0-Prepare/activate-project/laptop.pub")
        (self.pub_dir / "mgmt-server.pub").symlink_to("../../../DAY0-Prepare/activate-project/mgmt-server.pub")

    def _seed_sealed_release(
        self,
        rows: list[dict[str, str]],
        *,
        dhcp_status: str = "enabled",
        child_stamp: str = "20261219_100000",
    ) -> str:
        cumulus_gen = f"{child_stamp}-cumulus"
        nvos_gen = f"{child_stamp}-nvos"

        global_text = (
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            "    timezone: Etc/UTC\n"
            "    dhcp-server:\n"
            f"      status: {dhcp_status}\n"
            "    http:\n"
            "      address: 192.0.2.250\n"
            "      port: 8080\n"
        )
        (self.proj / "01-global.yaml").write_text(global_text, encoding="utf-8")
        subnet_text = (
            "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "oob-mgmt,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,192.0.2.254,192.0.2.250,oob,yes\n"
        )
        (self.proj / "02-dhcp-subnet_config.csv").write_text(subnet_text, encoding="utf-8")

        p2p_real = self.proj / "site-p2p-v1.xlsx"
        p2p_real.write_bytes(b"PK\x03\x04synthetic-sealed-p2p")
        p2p_link = self.proj / "p2p.xlsx"
        if os.path.lexists(p2p_link):
            p2p_link.unlink()
        p2p_link.symlink_to("site-p2p-v1.xlsx")

        csv_text = _serialize_73col_csv(rows)
        csv_path = self.proj / "02-devices_config.csv"
        csv_path.write_text(csv_text, encoding="utf-8")

        eth_rel = self.proj / "99-output-eth" / child_stamp
        ib_rel = self.proj / "99-output-ib_nvl" / child_stamp
        eth_rel.mkdir(parents=True, mode=0o755, exist_ok=True)
        ib_rel.mkdir(parents=True, mode=0o755, exist_ok=True)

        for out_dir in (self.proj / "99-output-eth", self.proj / "99-output-ib_nvl"):
            lat = out_dir / "latest"
            if os.path.lexists(lat):
                lat.unlink()
            lat.symlink_to(child_stamp)

        (eth_rel / "release.id").write_text(
            json.dumps({"generation": cumulus_gen, "schema_version": 1}, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="ascii",
        )
        (ib_rel / "release.id").write_text(
            json.dumps({"generation": nvos_gen, "schema_version": 1}, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="ascii",
        )

        eth_dhcp_blocks = ["##### Generated at 2026-12-19 10:00:00\n\n##### Production reservations\n\n"]
        ib_dhcp_blocks = ["##### Generated at 2026-12-19 10:00:00\n\n##### Production reservations\n\n"]
        eth_manifest_devs: list[dict[str, object]] = []
        ib_manifest_devs: list[dict[str, object]] = []
        parent_inv: list[dict[str, object]] = []

        for r in rows:
            host = r["hostname"]
            dtype = r.get("type", "eth")
            mac = "" if r.get("eth0_mac", "NA") in {"", "NA"} else r["eth0_mac"].strip().lower()
            eth1_mac = "" if r.get("eth1_mac", "NA") in {"", "NA"} else r["eth1_mac"].strip().lower()
            sn = "" if r.get("sn", "NA") in {"", "NA"} else r["sn"].strip().upper()
            ip = r["eth0_ip"].strip()
            gw = r.get("eth0_gw", "192.0.2.254").strip()
            asn = r.get("bgp_asn", "65101").strip()
            is_eth = dtype in {"eth", "eth_spx", "spx", "air"}
            target_dir = eth_rel if is_eth else ib_rel
            gen_str = cumulus_gen if is_eth else nvos_gen

            yaml_body = (
                f"- set:\n"
                f"    system:\n      hostname: {host}\n"
                f"    router:\n      bgp:\n        autonomous-system: {asn}\n"
                f"    interface:\n      eth0:\n        ip:\n          address:\n            {ip}/24: {{}}\n"
                f"          gateway:\n            {gw}: {{}}\n"
            )
            yaml_path = target_dir / f"{host}.yaml"
            yaml_path.write_text(yaml_body, encoding="utf-8")
            ysha = hashlib.sha256(yaml_path.read_bytes()).hexdigest()

            stems: list[str] = []
            if mac:
                stems.append(mac.replace(":", ""))
            if eth1_mac and eth1_mac != mac:
                stems.append(eth1_mac.replace(":", ""))
            if sn:
                stems.append(f"sn-{sn}")
            for st_name in stems:
                link_p = target_dir / f"{st_name}.yaml"
                if os.path.lexists(link_p):
                    link_p.unlink()
                link_p.symlink_to(f"{host}.yaml")
                if is_eth:
                    (target_dir / f"{st_name}.mode").write_text("replace\n", encoding="ascii")
                id_doc = {
                    "apply_mode": "replace",
                    "expected_mac": eth1_mac if (eth1_mac and st_name == eth1_mac.replace(":", "")) else mac,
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

            macs_list = [m for m in (mac, eth1_mac) if m]
            dev_entry: dict[str, object] = {
                "hostname": host,
                "config": f"{host}.yaml",
                "config_sha256": ysha,
                "macs": macs_list,
                "identity_state": "managed" if (macs_list or sn) else "identity_pending",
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
                    "eth1_mac": eth1_mac or None,
                    **({"sn": sn} if sn else {}),
                    "identity_state": "managed" if (macs_list or sn) else "identity_pending",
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

        components: dict[str, object] = {}
        dhcp_dir = self.proj / "99-output-dhcp"
        if dhcp_status == "enabled":
            dhcp_dir.mkdir(parents=True, mode=0o755, exist_ok=True)
            (dhcp_dir / "dhcpd.conf").write_text(
                "# synthetic dhcpd.conf\n"
                'include "/etc/dhcp/dhcpd_eth.hosts";\n'
                'include "/etc/dhcp/dhcpd_ib.hosts";\n'
                'include "/etc/dhcp/dhcpd_nvl.hosts";\n',
                encoding="utf-8",
            )
            (dhcp_dir / "dhcpd_eth.hosts").write_text("".join(eth_dhcp_blocks), encoding="utf-8")
            (dhcp_dir / "dhcpd_ib.hosts").write_text("".join(ib_dhcp_blocks), encoding="utf-8")
            (dhcp_dir / "dhcpd_nvl.hosts").write_text("##### Generated\n", encoding="utf-8")
            dhcp_manifest = {
                "schema_version": 1,
                "release_id": f"{child_stamp}-dhcp",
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
                json.dumps(dhcp_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8",
            )
            components["dhcp"] = {
                "release_id": dhcp_manifest["release_id"],
                "manifest_sha256": hashlib.sha256((dhcp_dir / "dhcp-release-manifest.json").read_bytes()).hexdigest(),
            }
        else:
            shutil.rmtree(dhcp_dir, ignore_errors=True)

        if eth_manifest_devs:
            components["cumulus"] = {
                "release_id": cumulus_gen,
                "manifest_sha256": hashlib.sha256((eth_rel / "release-manifest.json").read_bytes()).hexdigest(),
                "published_marker_sha256": hashlib.sha256((eth_rel / ".published-complete").read_bytes()).hexdigest(),
                "release_dir": f"99-output-eth/{child_stamp}",
            }
        if ib_manifest_devs:
            components["nvos"] = {
                "release_id": nvos_gen,
                "manifest_sha256": hashlib.sha256((ib_rel / "release-manifest.json").read_bytes()).hexdigest(),
                "published_marker_sha256": hashlib.sha256((ib_rel / ".published-complete").read_bytes()).hexdigest(),
                "release_dir": f"99-output-ib_nvl/{child_stamp}",
            }

        parent: dict[str, object] = {
            "schema_version": 2,
            "generated_at": "2026-12-19T10:00:00+00:00",
            "validation": "passed",
            "project": self.proj.name,
            "deployment_scope": "all",
            "switch_scope": "all",
            "dhcp_status": dhcp_status,
            "inputs": {
                "global": hashlib.sha256((self.proj / "01-global.yaml").read_bytes()).hexdigest(),
                "devices": hashlib.sha256(csv_path.read_bytes()).hexdigest(),
                "subnet": hashlib.sha256((self.proj / "02-dhcp-subnet_config.csv").read_bytes()).hexdigest(),
                "p2p": hashlib.sha256(p2p_real.read_bytes()).hexdigest(),
            },
            "input_paths": {
                "global": "01-global.yaml",
                "devices": "02-devices_config.csv",
                "subnet": "02-dhcp-subnet_config.csv",
                "p2p": "p2p.xlsx",
            },
            "input_sources": {
                "p2p": {
                    "path": "site-p2p-v1.xlsx",
                    "sha256": hashlib.sha256(p2p_real.read_bytes()).hexdigest(),
                }
            },
            "components": components,
            "inventory": parent_inv,
        }
        rel_id = release_publisher.compute_canonical_release_id(parent)
        parent["release_id"] = rel_id
        parent_bytes = (json.dumps(parent, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")

        pinned_inputs = {
            "global": (self.proj / "01-global.yaml").read_bytes(),
            "devices": csv_path.read_bytes(),
            "subnet": (self.proj / "02-dhcp-subnet_config.csv").read_bytes(),
            "p2p": p2p_real.read_bytes(),
        }
        release_publisher._stage_sealed_generation_dir(
            self.proj,
            new_release_id=rel_id,
            parent_bytes=parent_bytes,
            pinned_inputs=pinned_inputs,
            staged_dhcp_dir=dhcp_dir if dhcp_status == "enabled" else None,
            dhcp_enabled=(dhcp_status == "enabled"),
        )
        ztp_out = self.proj / "99-output-ztp"
        cur_link = ztp_out / "current"
        if os.path.lexists(cur_link):
            cur_link.unlink()
        cur_link.symlink_to(f"generations/{rel_id}")
        (ztp_out / "current-release.json").write_bytes(parent_bytes)

        rep_doc = generation_report.build_report(
            self.proj,
            parent,
            published_dir=self.pub_dir,
            laptop_key_optional=False,
        )
        (ztp_out / "generation-report.json").write_text(
            json.dumps(rep_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.chmod(ztp_out / "generation-report.json", 0o644)
        return rel_id

    def test_plan_readonly_zero_csv_mutation_and_unchanged_identity_idempotent_noop(self) -> None:
        old_rid = self._seed_sealed_release([
            {"hostname": "eth-leaf-01", "type": "eth", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:01:11", "sn": "MT2401ETH001"},
            {"hostname": "ib-leaf-01", "type": "ib", "eth0_ip": "192.0.2.21", "eth0_mac": "02:00:00:00:02:21", "sn": "MT2401IB0001"},
        ])
        csv_before = (self.proj / "02-devices_config.csv").read_bytes()
        snap_before = _snapshot_tree_bytes(self.proj)

        # 1) `--plan` with `--new-mac` must NEVER mutate `02-devices_config.csv` or any project file
        out_plan = io.StringIO()
        with redirect_stdout(out_plan):
            rc_plan = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                plan_only=True,
                as_json=True,
                new_mac="02:00:00:00:09:99",
                intent="rma",
                operator_known_hosts=self.operator_kh,
                now="2026-12-25T06:00:00Z",
            )
        self.assertEqual(0, rc_plan)
        plan_doc = json.loads(out_plan.getvalue())
        self.assertEqual("plan", plan_doc["action"])
        self.assertFalse(plan_doc["noop"])
        self.assertEqual(csv_before, (self.proj / "02-devices_config.csv").read_bytes())
        self.assertEqual(snap_before, _snapshot_tree_bytes(self.proj))

        # 2) Unchanged identity apply returns `0` idempotently (`noop == True`, no new generation)
        out_noop = io.StringIO()
        with redirect_stdout(out_noop):
            rc_noop = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                plan_only=False,
                auto_yes=True,
                as_json=True,
                operator_known_hosts=self.operator_kh,
                now="2026-12-25T06:05:00Z",
            )
        self.assertEqual(0, rc_noop)
        noop_doc = json.loads(out_noop.getvalue())
        self.assertTrue(noop_doc["noop"])
        self.assertEqual(old_rid, noop_doc["release_id"])
        self.assertEqual(snap_before, _snapshot_tree_bytes(self.proj))

    def test_partial_cli_new_mac_preserves_sn_and_clearing_all_identities_rejected(self) -> None:
        self._seed_sealed_release([
            {"hostname": "eth-leaf-01", "type": "eth", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:01:11", "sn": "MT2401ETH001"},
            {"hostname": "eth-mac-only", "type": "eth", "eth0_ip": "192.0.2.12", "eth0_mac": "02:00:00:00:01:12", "sn": "NA"},
        ])
        clean_leases = self.base / "clean.leases"
        clean_leases.write_text("", encoding="utf-8")

        # 1) Clearing all non-empty identities on dual-key or single-key switch is rejected with zero writes
        snap_before_bad = _snapshot_tree_bytes(self.proj)
        for bad_kwargs in (
            {"devices": "eth-leaf-01", "new_mac": "NA", "new_sn": "NA"},
            {"devices": "eth-mac-only", "new_mac": ""},
        ):
            out_err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(out_err):
                rc_bad = LIFECYCLE_MOD.main([
                    "replace",
                    "--devices", str(bad_kwargs["devices"]),
                    "-p", str(self.proj),
                    "--new-mac", str(bad_kwargs["new_mac"]),
                    *(["--new-sn", str(bad_kwargs["new_sn"])] if "new_sn" in bad_kwargs else []),
                    "--apply", "-y",
                ])
            self.assertNotEqual(0, rc_bad)
            self.assertRegex(out_err.getvalue(), "清空|不能为空|无效")
        self.assertEqual(snap_before_bad, _snapshot_tree_bytes(self.proj))

        # 2) Passing ONLY `--new-mac` (omitting `--new-sn`) preserves `MT2401ETH001`!
        out_ok = io.StringIO()
        with redirect_stdout(out_ok):
            rc_ok = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:09:11",
                intent="rma",
                operator_known_hosts=self.operator_kh,
                leases_path=clean_leases,
                now="2026-12-25T06:10:00Z",
            )
        self.assertEqual(0, rc_ok, out_ok.getvalue())
        res_doc = json.loads(out_ok.getvalue())
        dev_res = res_doc["devices"][0]
        self.assertEqual("02:00:00:00:09:11", dev_res["new_mac"])
        self.assertEqual("MT2401ETH001", dev_res["new_sn"])

        # Active CSV and committed inventory both retain `MT2401ETH001`
        inv_after = project_contract.open_release_inventory(self.proj)
        self.assertEqual(res_doc["release_id"], inv_after.release_id)
        self.assertIn(b"MT2401ETH001", inv_after.effective_payload)
        parent_after = json.loads((self.proj / "99-output-ztp/current-release.json").read_text(encoding="utf-8"))
        by_host = {r["hostname"]: r for r in parent_after["inventory"]}
        self.assertEqual("02:00:00:00:09:11", by_host["eth-leaf-01"]["eth0_mac"])
        self.assertEqual("MT2401ETH001", by_host["eth-leaf-01"]["sn"])

    def test_single_device_replace_sealed_20char_generation_no_inner_report_and_downstream_readers(self) -> None:
        old_rid = self._seed_sealed_release([
            {"hostname": "eth-leaf-01", "type": "eth", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:01:11", "sn": "MT2401ETH001"},
            {"hostname": "ib-leaf-01", "type": "ib", "eth0_ip": "192.0.2.21", "eth0_mac": "02:00:00:00:02:21", "sn": "MT2401IB0001"},
        ])
        # R26-10: replacing one device must not rewrite the wiring plan or
        # change the identity of a switch outside the replacement selection.
        unchanged_inputs = [self.proj / name for name in ("p2p.xlsx", "01-global.yaml", "02-dhcp-subnet_config.csv")]
        input_snapshot = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in unchanged_inputs}

        def peer_rows():
            with (self.proj / "02-devices_config.csv").open(newline="", encoding="utf-8-sig") as fh:
                return [r for r in csv.reader(fh) if r and r[0] == "ib-leaf-01"]

        other_before = peer_rows()
        self.assertEqual(1, len(other_before))
        old_gen_dir = self.proj / "99-output-ztp/generations" / old_rid
        old_eth_child = self.proj / "99-output-eth/20261219_100000"
        old_gen_snap = _snapshot_tree_bytes(old_gen_dir)
        old_eth_snap = _snapshot_tree_bytes(old_eth_child)

        clean_leases = self.base / "clean.leases"
        clean_leases.write_text("", encoding="utf-8")

        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:08:11",
                new_sn="MT2401ETH811",
                operator_known_hosts=self.operator_kh,
                leases_path=clean_leases,
                now="2026-12-25T06:15:00Z",
            )
        self.assertEqual(0, rc, out_buf.getvalue())
        # Identity-only updates must not depend on parsing the sealed topology again.
        with (self.proj / "eth.csv").open(encoding="utf-8-sig", newline="") as source:
            self.assertEqual([(r["hostname"], r["sn"]) for r in csv.DictReader(source)],
                             [("eth-leaf-01", "MT2401ETH811")])
        with (self.proj / "ib.csv").open(encoding="utf-8-sig", newline="") as source:
            self.assertEqual([r["hostname"] for r in csv.DictReader(source)], ["ib-leaf-01"])
        payload = json.loads(out_buf.getvalue())
        new_rid = payload["release_id"]
        self.assertIsNotNone(re.fullmatch(r"[0-9a-f]{20}", new_rid))
        self.assertNotEqual(old_rid, new_rid)

        # 1) Sealed `generations/<new_rid>/` strictly contains ONLY `current-release.json`, `inputs`, `dhcp`
        new_gen_dir = self.proj / "99-output-ztp/generations" / new_rid
        self.assertTrue(new_gen_dir.is_dir())
        self.assertEqual({"current-release.json", "inputs", "dhcp"}, {e.name for e in new_gen_dir.iterdir()})
        self.assertFalse((new_gen_dir / "generation-report.json").exists())
        for p in (self.proj / "99-output-ztp/generations").rglob("generation-report.json"):
            self.fail(f"generation-report.json must NEVER exist inside generations/: {p}")

        # Outer `generation-report.json` exists and matches `new_rid`
        outer_rep_path = self.proj / "99-output-ztp/generation-report.json"
        self.assertTrue(outer_rep_path.is_file())
        outer_rep_doc = json.loads(outer_rep_path.read_text(encoding="utf-8"))
        self.assertEqual(new_rid, outer_rep_doc["release_id"])

        # 2) Prior sealed generation and prior child release directory are byte-for-byte untouched
        self.assertEqual(old_gen_snap, _snapshot_tree_bytes(old_gen_dir))
        self.assertEqual(old_eth_snap, _snapshot_tree_bytes(old_eth_child))

        self.assertEqual(other_before, peer_rows())
        self.assertEqual(input_snapshot, {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in unchanged_inputs})

        # 3) All 5 downstream readers validate the live published generation
        inv_sel = project_contract.open_release_inventory(self.proj)
        self.assertEqual(new_rid, inv_sel.release_id)

        dhcp_sel = project_contract.open_selected_dhcp_release(self.proj)
        self.assertEqual("pinned", dhcp_sel.mode)
        self.assertEqual(new_rid, dhcp_sel.parent["release_id"])

        mon_ident = ZTP_MONITOR_MOD.load_release_identity(self.proj)
        self.assertEqual(new_rid, mon_ident["release_id"])

        man_bind = MANUAL_ZTP_MOD.validate_parent_release_binding(
            self.proj,
            {
                "hostname": "eth-leaf-01",
                "type": "eth",
                "mac_plain": "020000000811",
                "sn": "MT2401ETH811",
                "identity_macs": {"eth0": "020000000811", "eth1": ""},
                "csv_identity_macs": {"eth0": "02:00:00:00:08:11", "eth1": ""},
            },
        )
        self.assertEqual(new_rid, man_bind["parent_release_id"])

        inspected_rep = generation_report.inspect_generation_report(self.proj, published_dir=self.pub_dir)
        self.assertEqual(new_rid, inspected_rep["release_id"])

    def test_same_sn_mac_enrichment_preserves_known_hosts_vs_intent_rma_cleans_and_marks_pending_verify(self) -> None:
        self._seed_sealed_release([
            {"hostname": "ib-leaf-01", "type": "ib", "eth0_ip": "192.0.2.21", "eth0_mac": "NA", "sn": "MT2401IB0001"},
            {"hostname": "ib-leaf-02", "type": "ib", "eth0_ip": "192.0.2.22", "eth0_mac": "02:00:00:00:02:22", "sn": "MT2401IB0002"},
        ])
        clean_leases = self.base / "clean.leases"
        clean_leases.write_text("", encoding="utf-8")

        # Seed `known_hosts` (literal + OpenSSH hashed entries for `ib-leaf-01` & `192.0.2.21` + neighbor `ib-leaf-02`)
        target_lit = _known_host_line("ib-leaf-01,192.0.2.21", 41, "target-lit")
        target_hash = _known_host_line(_hashed_known_host_token("192.0.2.21", 7), 42, "target-hashed")
        neighbor_line = _known_host_line("ib-leaf-02,192.0.2.22", 43, "neighbor")
        self.operator_kh.write_text(target_lit + target_hash + neighbor_line, encoding="utf-8")
        os.chmod(self.operator_kh, 0o600)

        # Seed historical bringup state (`finished`) and ZTP status receipt for `ib-leaf-01`
        bstate_path = self.proj / "99-output-bringup/device-state.json"
        bstate_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "updated_at": "2026-12-20T00:00:00Z",
                    "devices": {
                        "ib-leaf-01": {
                            "family": "ib",
                            "stages": {
                                "initial_setup": {"state": "finished", "updated_at": "2026-12-20T00:00:00Z", "reason": "", "attempts": 1, "next_at": None},
                                "upgrade": {"state": "finished", "updated_at": "2026-12-20T00:00:00Z", "reason": "", "attempts": 1, "next_at": None},
                                "collect": {"state": "finished", "updated_at": "2026-12-20T00:00:00Z", "reason": "", "attempts": 1, "next_at": None},
                            },
                        }
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        os.chmod(bstate_path, 0o600)
        (self.proj / "99-output-ztp/ztp-status.json").write_text(
            json.dumps({"devices": {"ib-leaf-01": {"hostname": "ib-leaf-01", "sn": "MT2401IB0001", "completed": True}}}),
            encoding="utf-8",
        )

        # Part 1: Enrolling missing MAC onto existing SN (`("", SN_A) -> (MAC_A, SN_A)`) preserves `known_hosts` & `device-state.json`
        kh_before_enroll = self.operator_kh.read_text(encoding="utf-8")
        out_enroll = io.StringIO()
        with redirect_stdout(out_enroll):
            rc_enroll = LIFECYCLE_MOD.run_replace_device(
                devices="ib-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:02:21",
                operator_known_hosts=self.operator_kh,
                leases_path=clean_leases,
                now="2026-12-25T06:20:00Z",
            )
        self.assertEqual(0, rc_enroll, out_enroll.getvalue())
        enroll_doc = json.loads(out_enroll.getvalue())["devices"][0]
        self.assertEqual("mode_d", enroll_doc["mode"])
        self.assertEqual("identity_enrolled", enroll_doc["verification_state"])
        self.assertEqual(kh_before_enroll, self.operator_kh.read_text(encoding="utf-8"))
        self.assertEqual(
            "finished",
            json.loads(bstate_path.read_text(encoding="utf-8"))["devices"]["ib-leaf-01"]["stages"]["initial_setup"]["state"],
        )

        # Part 2: `--intent rma` cleans target `known_hosts`, resets bringup state, and marks `identity_published_pending_verify`
        out_rma = io.StringIO()
        with redirect_stdout(out_rma):
            rc_rma = LIFECYCLE_MOD.run_replace_device(
                devices="ib-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:09:21",
                intent="rma",
                operator_known_hosts=self.operator_kh,
                leases_path=clean_leases,
                now="2026-12-25T06:25:00Z",
            )
        self.assertEqual(0, rc_rma, out_rma.getvalue())
        rma_dev = json.loads(out_rma.getvalue())["devices"][0]
        self.assertEqual("identity_published_pending_verify", rma_dev["verification_state"])
        self.assertTrue(rma_dev["state_reset_applied"])

        # Target literal & hashed lines removed; neighbor `ib-leaf-02` preserved byte-for-byte
        self.assertEqual(neighbor_line, self.operator_kh.read_text(encoding="utf-8"))
        # Journal also records `identity_published_pending_verify`
        jdoc = json.loads(Path(rma_dev["journal_path"]).read_text(encoding="utf-8"))
        self.assertEqual("identity_published_pending_verify", jdoc["verification_state"])
        # Bringup stage reset to `ready`
        self.assertEqual(
            "ready",
            json.loads(bstate_path.read_text(encoding="utf-8"))["devices"]["ib-leaf-01"]["stages"]["initial_setup"]["state"],
        )

    def test_73col_positional_diff_rejects_bgp_asn_eth0_ip_and_duplicate_mac_sn(self) -> None:
        base_rows = [
            {
                "hostname": "eth-leaf-01", "type": "eth", "eth0_ip": "192.0.2.11",
                "eth0_mac": "02:00:00:00:01:11", "bgp_asn": "65101", "sn": "MT2401ETH001",
                "vlan1_id": "100", "vlan1_svi_ip": "10.10.100.1", "vlan1_netmask": "24", "vlan1_ports": "swp1",
            },
            {
                "hostname": "eth-leaf-02", "type": "eth", "eth0_ip": "192.0.2.12",
                "eth0_mac": "02:00:00:00:01:12", "bgp_asn": "65102", "sn": "MT2401ETH002",
                "vlan1_id": "100", "vlan1_svi_ip": "10.10.100.2", "vlan1_netmask": "24", "vlan1_ports": "swp1",
            },
        ]
        self._seed_sealed_release(base_rows)
        base_bytes = (self.proj / "02-devices_config.csv").read_bytes()

        cases: list[tuple[str, list[dict[str, str]], str]] = [
            (
                "sneaked_bgp_asn",
                [
                    {**base_rows[0], "eth0_mac": "02:00:00:00:09:11", "bgp_asn": "65199"},
                    dict(base_rows[1]),
                ],
                r"bgp_asn",
            ),
            (
                "sneaked_eth0_ip",
                [
                    {**base_rows[0], "eth0_mac": "02:00:00:00:09:11", "eth0_ip": "192.0.2.99"},
                    dict(base_rows[1]),
                ],
                r"eth0_ip",
            ),
            (
                "sneaked_repeated_svi_ip",
                [
                    {**base_rows[0], "eth0_mac": "02:00:00:00:09:11", "vlan1_svi_ip": "10.10.100.99"},
                    dict(base_rows[1]),
                ],
                r"svi_ip",
            ),
            (
                "duplicate_mac_across_table",
                [
                    {**base_rows[0], "eth0_mac": "02:00:00:00:01:12"},
                    dict(base_rows[1]),
                ],
                r"02:00:00:00:01:12.*eth-leaf-02|eth-leaf-02.*02:00:00:00:01:12",
            ),
            (
                "duplicate_sn_across_table",
                [
                    {**base_rows[0], "sn": "MT2401ETH002"},
                    dict(base_rows[1]),
                ],
                r"MT2401ETH002.*eth-leaf-02|eth-leaf-02.*MT2401ETH002",
            ),
        ]

        for label, cand_rows, expected_regex in cases:
            with self.subTest(case=label):
                cand_bytes = _serialize_73col_csv(cand_rows).encode("utf-8")
                with self.assertRaisesRegex(release_publisher.IdentityCsvDiffError, expected_regex):
                    release_publisher.diff_devices_csv_identity_only(base_bytes, cand_bytes, ["eth-leaf-01"])

                cand_file = self.base / f"cand-{label}.csv"
                cand_file.write_bytes(cand_bytes)
                err_buf = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(err_buf):
                    rc = LIFECYCLE_MOD.main([
                        "replace",
                        "--devices", "eth-leaf-01",
                        "-p", str(self.proj),
                        "--from-csv", str(cand_file),
                        "--intent", "rma",
                        "--apply", "-y",
                    ])
                self.assertNotEqual(0, rc)
                self.assertRegex(err_buf.getvalue(), expected_regex)
                self.assertEqual(base_bytes, (self.proj / "02-devices_config.csv").read_bytes())

    def test_dhcp_hooks_disabled_zero_trigger_vs_enabled_lease_gate_syntax_precheck_and_install_reload(self) -> None:
        # 1) DHCP `disabled`: zero lease gate, zero `dhcpd -t` precheck, zero install/reload, no `dhcp/` in sealed gen
        self._seed_sealed_release(
            [{"hostname": "eth-leaf-01", "type": "eth", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:01:11", "sn": "MT2401ETH001"}],
            dhcp_status="disabled",
        )
        conflict_leases = self.base / "conflict.leases"
        conflict_leases.write_text(
            "lease 192.0.2.11 {\n"
            "  starts 6 2026/12/19 10:00:00;\n"
            "  ends 6 2099/12/19 10:00:00;\n"
            "  binding state active;\n"
            "  hardware ethernet 02:00:00:00:ff:ff;\n"
            "}\n",
            encoding="utf-8",
        )
        etc_dhcp = self.base / "etc-dhcp-disabled"
        syntax_calls: list[str] = []
        reload_calls: list[str] = []

        out_dis = io.StringIO()
        with redirect_stdout(out_dis):
            rc_dis = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:05:11",
                new_sn="MT2401ETH511",
                operator_known_hosts=self.operator_kh,
                leases_path=conflict_leases,
                etc_dhcp_dir=etc_dhcp,
                dhcp_syntax_checker=lambda p: syntax_calls.append(str(p)) or 0,
                dhcp_service_reloader=lambda svc="isc-dhcp-server": reload_calls.append(svc) or 0,
                now="2026-12-25T06:30:00Z",
            )
        self.assertEqual(0, rc_dis, out_dis.getvalue())
        self.assertEqual([], syntax_calls)
        self.assertEqual([], reload_calls)
        self.assertFalse(etc_dhcp.exists())
        dis_rid = json.loads(out_dis.getvalue())["release_id"]
        self.assertEqual(
            {"current-release.json", "inputs"},
            {e.name for e in (self.proj / "99-output-ztp/generations" / dis_rid).iterdir()},
        )
        self.assertEqual("disabled", project_contract.open_selected_dhcp_release(self.proj).mode)

        # 2) DHCP `enabled`: triggers active lease conflict check, `dhcpd -t` precheck, atomic `/etc/dhcp` install & reload
        en_rid_before = self._seed_sealed_release(
            [{"hostname": "eth-leaf-01", "type": "eth", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:01:11", "sn": "MT2401ETH001"}],
            dhcp_status="enabled",
            child_stamp="20261225_063100",
        )
        etc_dhcp_en = self.base / "etc-dhcp-enabled"

        # 2a) Active lease conflict blocks BEFORE `dhcp_syntax_checker`
        out_conf, err_conf = io.StringIO(), io.StringIO()
        with redirect_stdout(out_conf), redirect_stderr(err_conf):
            rc_conf = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:06:11",
                new_sn="MT2401ETH611",
                operator_known_hosts=self.operator_kh,
                leases_path=conflict_leases,
                etc_dhcp_dir=etc_dhcp_en,
                dhcp_syntax_checker=lambda p: syntax_calls.append(str(p)) or 0,
                dhcp_service_reloader=lambda svc="isc-dhcp-server": reload_calls.append(svc) or 0,
            )
        self.assertEqual(1, rc_conf)
        self.assertRegex(out_conf.getvalue() + err_conf.getvalue(), "active_conflict|租约冲突")
        self.assertEqual([], syntax_calls)

        # 2b) Failing `dhcpd -t` syntax precheck aborts BEFORE live cutover or reload
        clean_leases = self.base / "clean-en.leases"
        clean_leases.write_text("", encoding="utf-8")
        out_syn_fail, err_syn_fail = io.StringIO(), io.StringIO()
        with redirect_stdout(out_syn_fail), redirect_stderr(err_syn_fail):
            rc_syn_fail = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:06:11",
                new_sn="MT2401ETH611",
                operator_known_hosts=self.operator_kh,
                leases_path=clean_leases,
                etc_dhcp_dir=etc_dhcp_en,
                dhcp_syntax_checker=lambda _p: subprocess.CompletedProcess(["dhcpd", "-t"], 1, "", "semicolon expected"),
                dhcp_service_reloader=lambda svc="isc-dhcp-server": reload_calls.append(svc) or 0,
            )
        self.assertEqual(1, rc_syn_fail)
        self.assertIn("dhcpd -t", out_syn_fail.getvalue() + err_syn_fail.getvalue())
        self.assertEqual([], reload_calls)
        self.assertFalse(etc_dhcp_en.exists())
        self.assertEqual(en_rid_before, project_contract.open_release_inventory(self.proj).release_id)

        # 2c) Clean leases + passing `dhcpd -t` syntax precheck (with rewritten staged includes) + installs + reloads
        checked_conf_texts: list[str] = []

        def fake_dhcpd_t(tmp_conf: Path) -> subprocess.CompletedProcess:
            txt = tmp_conf.read_text(encoding="utf-8")
            checked_conf_texts.append(txt)
            # Rewritten include must point to staged `dhcpd_eth.hosts` containing the new MAC!
            m = re.search(r'include\s+"([^"]*dhcpd_eth\.hosts)"\s*;', txt)
            self.assertIsNotNone(m)
            assert m is not None
            self.assertIn("02:00:00:00:06:11", Path(m.group(1)).read_text(encoding="utf-8"))
            return subprocess.CompletedProcess(args=["dhcpd", "-t"], returncode=0, stdout="", stderr="")

        out_en = io.StringIO()
        with redirect_stdout(out_en):
            rc_en = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:06:11",
                new_sn="MT2401ETH611",
                operator_known_hosts=self.operator_kh,
                leases_path=clean_leases,
                etc_dhcp_dir=etc_dhcp_en,
                dhcp_syntax_checker=fake_dhcpd_t,
                dhcp_service_reloader=lambda svc="isc-dhcp-server": reload_calls.append(svc) or 0,
                now="2026-12-25T06:35:00Z",
            )
        self.assertEqual(0, rc_en, out_en.getvalue())
        self.assertEqual(1, len(checked_conf_texts))
        self.assertEqual(["isc-dhcp-server"], reload_calls)
        self.assertIn("02:00:00:00:06:11", (etc_dhcp_en / "dhcpd_eth.hosts").read_text(encoding="utf-8"))
        self.assertNotEqual(en_rid_before, json.loads(out_en.getvalue())["release_id"])

    def test_dhcp_reload_failure_rollback_retry_reinstalls_system_dhcp_and_third_csv_conflict_blocks(self) -> None:
        rid_init = self._seed_sealed_release(
            [{"hostname": "eth-leaf-01", "type": "eth", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:01:11", "sn": "MT2401ETH001"}],
            dhcp_status="enabled",
            child_stamp="20261225_070000",
        )
        clean_leases = self.base / "clean-retry.leases"
        clean_leases.write_text("", encoding="utf-8")
        etc_dhcp = self.base / "etc-dhcp-retry"
        etc_dhcp.mkdir(parents=True, mode=0o755)
        for dname in ("dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts"):
            shutil.copy2(self.proj / "99-output-dhcp" / dname, etc_dhcp / dname)
        self.assertIn("02:00:00:00:01:11", (etc_dhcp / "dhcpd_eth.hosts").read_text(encoding="utf-8"))

        # Case A: 1st run fails DHCP reload (`CompletedProcess(returncode=1)`) -> system `/etc/dhcp` rolls back to old MAC,
        # active CSV already has new MAC, `.replace-journal.json` stays `failed_retryable` (`dhcp_installed_and_reloaded=False`),
        # and `current` remains on `rid_init`; 2nd run retries identical command -> re-runs `dhcpd -t` + install + reload!
        syntax_calls_a: list[str] = []
        reload_calls_a: list[str] = []

        def reloader_a(svc: str = "isc-dhcp-server") -> subprocess.CompletedProcess:
            reload_calls_a.append(svc)
            if len(reload_calls_a) == 1:
                return subprocess.CompletedProcess(["systemctl", "reload-or-restart", svc], 1, "", "reload failed")
            return subprocess.CompletedProcess(["systemctl", "reload-or-restart", svc], 0, "", "")

        out_a1, err_a1 = io.StringIO(), io.StringIO()
        with redirect_stdout(out_a1), redirect_stderr(err_a1):
            rc_a1 = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:06:11",
                new_sn="MT2401ETH611",
                operator_known_hosts=self.operator_kh,
                leases_path=clean_leases,
                etc_dhcp_dir=etc_dhcp,
                dhcp_syntax_checker=lambda p: syntax_calls_a.append(str(p)) or 0,
                dhcp_service_reloader=reloader_a,
                now="2026-12-25T07:01:00Z",
            )
        self.assertEqual(1, rc_a1)
        self.assertEqual(1, len(syntax_calls_a))
        self.assertEqual(1, len(reload_calls_a))
        self.assertIn("02:00:00:00:01:11", (etc_dhcp / "dhcpd_eth.hosts").read_text(encoding="utf-8"))
        self.assertNotIn("02:00:00:00:06:11", (etc_dhcp / "dhcpd_eth.hosts").read_text(encoding="utf-8"))
        self.assertIn("02:00:00:00:06:11", (self.proj / "02-devices_config.csv").read_text(encoding="utf-8"))
        self.assertEqual(f"generations/{rid_init}", os.readlink(self.proj / "99-output-ztp/current"))
        txn_after_a1 = json.loads((self.proj / "99-output-ztp/.replace-journal.json").read_text(encoding="utf-8"))
        self.assertEqual("failed_retryable", txn_after_a1["status"])
        self.assertFalse(txn_after_a1["steps"]["dhcp_installed_and_reloaded"])

        out_a2 = io.StringIO()
        with redirect_stdout(out_a2):
            rc_a2 = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:06:11",
                new_sn="MT2401ETH611",
                operator_known_hosts=self.operator_kh,
                leases_path=clean_leases,
                etc_dhcp_dir=etc_dhcp,
                dhcp_syntax_checker=lambda p: syntax_calls_a.append(str(p)) or 0,
                dhcp_service_reloader=reloader_a,
                now="2026-12-25T07:02:00Z",
            )
        self.assertEqual(0, rc_a2, out_a2.getvalue())
        self.assertEqual(2, len(syntax_calls_a))
        self.assertEqual(2, len(reload_calls_a))
        eth_hosts_after_a2 = (etc_dhcp / "dhcpd_eth.hosts").read_text(encoding="utf-8")
        self.assertIn("02:00:00:00:06:11", eth_hosts_after_a2)
        self.assertNotIn("02:00:00:00:01:11", eth_hosts_after_a2)
        rid_after_a2 = json.loads(out_a2.getvalue())["release_id"]
        self.assertNotEqual(rid_init, rid_after_a2)
        self.assertEqual(f"generations/{rid_after_a2}", os.readlink(self.proj / "99-output-ztp/current"))
        txn_after_a2 = json.loads((self.proj / "99-output-ztp/.replace-journal.json").read_text(encoding="utf-8"))
        self.assertEqual("completed", txn_after_a2["status"])
        self.assertTrue(txn_after_a2["steps"]["dhcp_installed_and_reloaded"])

        # Case B: Hook returning non-bool integer `1` is rejected as failure + external 3rd-version CSV edit during
        # interruption is blocked without overwriting!
        syntax_calls_b: list[str] = []
        reload_calls_b: list[str] = []

        def reloader_b(svc: str = "isc-dhcp-server") -> int:
            reload_calls_b.append(svc)
            return 1 if len(reload_calls_b) == 1 else 0

        out_b1, err_b1 = io.StringIO(), io.StringIO()
        with redirect_stdout(out_b1), redirect_stderr(err_b1):
            rc_b1 = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:07:11",
                new_sn="MT2401ETH711",
                operator_known_hosts=self.operator_kh,
                leases_path=clean_leases,
                etc_dhcp_dir=etc_dhcp,
                dhcp_syntax_checker=lambda p: syntax_calls_b.append(str(p)) or 0,
                dhcp_service_reloader=reloader_b,
                now="2026-12-25T07:05:00Z",
            )
        self.assertEqual(1, rc_b1)
        self.assertEqual(1, len(syntax_calls_b))
        self.assertEqual(1, len(reload_calls_b))
        self.assertIn("02:00:00:00:06:11", (etc_dhcp / "dhcpd_eth.hosts").read_text(encoding="utf-8"))
        self.assertNotIn("02:00:00:00:07:11", (etc_dhcp / "dhcpd_eth.hosts").read_text(encoding="utf-8"))

        cand_csv_b_bytes = (self.proj / "02-devices_config.csv").read_bytes()
        third_csv_text = _serialize_73col_csv(
            [{"hostname": "eth-leaf-01", "type": "eth", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:09:99", "sn": "MT2401ETH999"}]
        )
        (self.proj / "02-devices_config.csv").write_text(third_csv_text, encoding="utf-8")
        third_csv_bytes = (self.proj / "02-devices_config.csv").read_bytes()

        out_conf3, err_conf3 = io.StringIO(), io.StringIO()
        with redirect_stdout(out_conf3), redirect_stderr(err_conf3):
            rc_conf3 = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:07:11",
                new_sn="MT2401ETH711",
                operator_known_hosts=self.operator_kh,
                leases_path=clean_leases,
                etc_dhcp_dir=etc_dhcp,
                dhcp_syntax_checker=lambda p: syntax_calls_b.append(str(p)) or 0,
                dhcp_service_reloader=reloader_b,
                now="2026-12-25T07:06:00Z",
            )
        self.assertEqual(1, rc_conf3)
        self.assertRegex(out_conf3.getvalue() + err_conf3.getvalue(), "第三版|original_csv_sha256|冲突")
        self.assertEqual(third_csv_bytes, (self.proj / "02-devices_config.csv").read_bytes())
        self.assertEqual(1, len(syntax_calls_b))
        self.assertEqual(1, len(reload_calls_b))

        # Restoring `02-devices_config.csv` to candidate bytes allows clean retry completion
        (self.proj / "02-devices_config.csv").write_bytes(cand_csv_b_bytes)
        out_b2 = io.StringIO()
        with redirect_stdout(out_b2):
            rc_b2 = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:07:11",
                new_sn="MT2401ETH711",
                operator_known_hosts=self.operator_kh,
                leases_path=clean_leases,
                etc_dhcp_dir=etc_dhcp,
                dhcp_syntax_checker=lambda p: syntax_calls_b.append(str(p)) or 0,
                dhcp_service_reloader=reloader_b,
                now="2026-12-25T07:07:00Z",
            )
        self.assertEqual(0, rc_b2, out_b2.getvalue())
        self.assertEqual(2, len(syntax_calls_b))
        self.assertEqual(2, len(reload_calls_b))
        self.assertIn("02:00:00:00:07:11", (etc_dhcp / "dhcpd_eth.hosts").read_text(encoding="utf-8"))
        self.assertNotIn("02:00:00:00:06:11", (etc_dhcp / "dhcpd_eth.hosts").read_text(encoding="utf-8"))

    def test_r29_03_real_systemctl_subprocess_three_facts_inactive_query_error_post_check_and_zero_action(self) -> None:
        """Codex R29-03: Subprocess-boundary `systemctl` replacement through `run_replace_device` verifying 3 DHCP facts."""
        stub_bin = self.base / "sys-dhcp-bin"
        stub_bin.mkdir(parents=True, mode=0o755)
        systemctl_plan_file = self.base / "systemctl-plan.json"
        systemctl_log_file = self.base / "systemctl-calls.jsonl"
        dhcpd_log_file = self.base / "dhcpd-calls.jsonl"

        dhcpd_stub = stub_bin / "dhcpd"
        dhcpd_stub.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            f"with open({str(dhcpd_log_file)!r}, 'a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        dhcpd_stub.chmod(0o755)

        systemctl_stub = stub_bin / "systemctl"
        systemctl_stub.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            f"log_p = pathlib.Path({str(systemctl_log_file)!r})\n"
            f"plan_p = pathlib.Path({str(systemctl_plan_file)!r})\n"
            "with log_p.open('a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps(args) + '\\n')\n"
            "plan = json.loads(plan_p.read_text(encoding='utf-8')) if plan_p.is_file() else []\n"
            "rc = int(plan.pop(0)) if plan else 1\n"
            "plan_p.write_text(json.dumps(plan), encoding='utf-8')\n"
            "sys.exit(rc)\n",
            encoding="utf-8",
        )
        systemctl_stub.chmod(0o755)

        def set_systemctl_plan(rcs: list[int]) -> None:
            systemctl_plan_file.write_text(json.dumps(list(rcs)), encoding="utf-8")
            systemctl_log_file.write_text("", encoding="utf-8")
            dhcpd_log_file.write_text("", encoding="utf-8")

        def read_systemctl_calls() -> list[list[str]]:
            if not systemctl_log_file.is_file():
                return []
            return [json.loads(ln) for ln in systemctl_log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]

        def read_dhcpd_calls() -> list[list[str]]:
            if not dhcpd_log_file.is_file():
                return []
            return [json.loads(ln) for ln in dhcpd_log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]

        rid_0 = self._seed_sealed_release(
            [{"hostname": "eth-leaf-01", "type": "eth", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:01:11", "sn": "MT2401ETH001"}],
            dhcp_status="enabled",
            child_stamp="20261227_090000",
        )
        clean_leases = self.base / "r29-03-clean.leases"
        clean_leases.write_text("", encoding="utf-8")
        etc_dhcp = self.base / "r29-03-etc-dhcp"
        etc_dhcp.mkdir(parents=True, mode=0o755)
        for dname in ("dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts"):
            shutil.copy2(self.proj / "99-output-dhcp" / dname, etc_dhcp / dname)

        orig_path = os.environ.get("PATH", "/usr/bin:/bin")
        with (
            mock.patch.dict(os.environ, {"PATH": f"{stub_bin}:{orig_path}"}),
            mock.patch.object(
                release_publisher,
                "_resolve_authoritative_system_dhcp",
                side_effect=lambda _proj, *, dhcp_enabled, **_kw: bool(dhcp_enabled),
            ),
        ):
            # ① Positive: `is-active=0 -> reload-or-restart=0 -> post is-active=0`
            set_systemctl_plan([0, 0, 0])
            out_1 = io.StringIO()
            with redirect_stdout(out_1):
                rc_1 = LIFECYCLE_MOD.run_replace_device(
                    devices="eth-leaf-01",
                    project=self.proj,
                    auto_yes=True,
                    as_json=True,
                    new_mac="02:00:00:00:02:11",
                    new_sn="MT2401ETH211",
                    operator_known_hosts=self.operator_kh,
                    leases_path=clean_leases,
                    etc_dhcp_dir=etc_dhcp,
                    now="2026-12-27T09:01:00Z",
                )
            self.assertEqual(0, rc_1, out_1.getvalue())
            self.assertEqual(
                [
                    ["is-active", "--quiet", "isc-dhcp-server"],
                    ["reload-or-restart", "isc-dhcp-server"],
                    ["is-active", "--quiet", "isc-dhcp-server"],
                ],
                read_systemctl_calls(),
            )
            self.assertEqual(1, len(read_dhcpd_calls()))
            rid_1 = json.loads(out_1.getvalue())["release_id"]
            self.assertNotEqual(rid_0, rid_1)
            self.assertEqual(f"generations/{rid_1}", os.readlink(self.proj / "99-output-ztp/current"))
            txn_1 = json.loads((self.proj / "99-output-ztp/.replace-journal.json").read_text(encoding="utf-8"))
            self.assertEqual("completed", txn_1["status"])
            self.assertTrue(txn_1["steps"]["dhcp_files_installed"])
            self.assertTrue(txn_1["steps"]["dhcp_reload_executed"])
            self.assertTrue(txn_1["steps"]["dhcp_active_confirmed"])
            self.assertTrue(txn_1["steps"]["dhcp_installed_and_reloaded"])
            self.assertIn("02:00:00:00:02:11", (etc_dhcp / "dhcpd_eth.hosts").read_text(encoding="utf-8"))

            # ② Inactive service (`is-active=3, is-failed=1`): must NOT run `reload-or-restart`, must NOT advance `current`,
            #    and must record `dhcp_files_installed=True, dhcp_reload_executed=False, dhcp_active_confirmed=False`!
            set_systemctl_plan([3, 1])
            out_2, err_2 = io.StringIO(), io.StringIO()
            with redirect_stdout(out_2), redirect_stderr(err_2):
                rc_2 = LIFECYCLE_MOD.run_replace_device(
                    devices="eth-leaf-01",
                    project=self.proj,
                    auto_yes=True,
                    as_json=True,
                    new_mac="02:00:00:00:03:11",
                    new_sn="MT2401ETH311",
                    operator_known_hosts=self.operator_kh,
                    leases_path=clean_leases,
                    etc_dhcp_dir=etc_dhcp,
                    now="2026-12-27T09:02:00Z",
                )
            self.assertEqual(1, rc_2)
            self.assertEqual(
                [
                    ["is-active", "--quiet", "isc-dhcp-server"],
                    ["is-failed", "--quiet", "isc-dhcp-server"],
                ],
                read_systemctl_calls(),
                "inactive service must NEVER be auto-started via reload-or-restart!",
            )
            self.assertEqual(f"generations/{rid_1}", os.readlink(self.proj / "99-output-ztp/current"))
            cur_rel_doc_2 = json.loads((self.proj / "99-output-ztp/current-release.json").read_text(encoding="utf-8"))
            self.assertEqual(rid_1, cur_rel_doc_2["release_id"])
            txn_2 = json.loads((self.proj / "99-output-ztp/.replace-journal.json").read_text(encoding="utf-8"))
            self.assertEqual("failed_retryable", txn_2["status"])
            self.assertTrue(txn_2["steps"]["dhcp_files_installed"])
            self.assertFalse(txn_2["steps"]["dhcp_reload_executed"])
            self.assertFalse(txn_2["steps"]["dhcp_active_confirmed"])
            self.assertFalse(txn_2["steps"]["dhcp_installed_and_reloaded"])
            self.assertIn("inactive", txn_2["last_error"])
            self.assertIn("请先检查/启动系统 DHCP 服务再重跑相同换机命令", txn_2["last_error"])

            # Also verify missing target file detection (`_system_dhcp_matches_candidate` with `require_target=True`) + retry:
            (etc_dhcp / "dhcpd_eth.hosts").unlink()
            self.assertFalse(
                release_publisher._system_dhcp_matches_candidate(
                    self.proj / "99-output-ztp/generations" / txn_2["target_release_id"] / "dhcp",
                    etc_dhcp,
                    require_target=True,
                )
            )
            self.assertFalse(
                release_publisher._system_dhcp_matches_candidate(
                    self.proj / "99-output-ztp/generations" / txn_2["target_release_id"] / "dhcp",
                    None,
                    require_target=True,
                )
            )

            # ③ Status query error (`is-active=1, is-failed=1`) on retry also blocks without advancing `current`!
            set_systemctl_plan([1, 1])
            out_3, err_3 = io.StringIO(), io.StringIO()
            with redirect_stdout(out_3), redirect_stderr(err_3):
                rc_3 = LIFECYCLE_MOD.run_replace_device(
                    devices="eth-leaf-01",
                    project=self.proj,
                    auto_yes=True,
                    as_json=True,
                    new_mac="02:00:00:00:03:11",
                    new_sn="MT2401ETH311",
                    operator_known_hosts=self.operator_kh,
                    leases_path=clean_leases,
                    etc_dhcp_dir=etc_dhcp,
                    now="2026-12-27T09:03:00Z",
                )
            self.assertEqual(1, rc_3)
            self.assertEqual(
                [
                    ["is-active", "--quiet", "isc-dhcp-server"],
                    ["is-failed", "--quiet", "isc-dhcp-server"],
                ],
                read_systemctl_calls(),
            )
            self.assertEqual(f"generations/{rid_1}", os.readlink(self.proj / "99-output-ztp/current"))
            txn_3 = json.loads((self.proj / "99-output-ztp/.replace-journal.json").read_text(encoding="utf-8"))
            self.assertEqual("failed_retryable", txn_3["status"])
            self.assertTrue(txn_3["steps"]["dhcp_files_installed"])
            self.assertFalse(txn_3["steps"]["dhcp_reload_executed"])
            self.assertFalse(txn_3["steps"]["dhcp_active_confirmed"])
            self.assertFalse(txn_3["steps"]["dhcp_installed_and_reloaded"])

            # ④ Post-reload `is-active != 0` (`is-active=0 -> reload-or-restart=0 -> post is-active=3`) blocks,
            #    recording `dhcp_files_installed=True, dhcp_reload_executed=True, dhcp_active_confirmed=False`;
            #    then service recovers to `active` (`0, 0, 0`) and re-running identical command completes!
            set_systemctl_plan([0, 0, 3])
            out_4a, err_4a = io.StringIO(), io.StringIO()
            with redirect_stdout(out_4a), redirect_stderr(err_4a):
                rc_4a = LIFECYCLE_MOD.run_replace_device(
                    devices="eth-leaf-01",
                    project=self.proj,
                    auto_yes=True,
                    as_json=True,
                    new_mac="02:00:00:00:03:11",
                    new_sn="MT2401ETH311",
                    operator_known_hosts=self.operator_kh,
                    leases_path=clean_leases,
                    etc_dhcp_dir=etc_dhcp,
                    now="2026-12-27T09:04:00Z",
                )
            self.assertEqual(1, rc_4a)
            self.assertEqual(
                [
                    ["is-active", "--quiet", "isc-dhcp-server"],
                    ["reload-or-restart", "isc-dhcp-server"],
                    ["is-active", "--quiet", "isc-dhcp-server"],
                ],
                read_systemctl_calls(),
            )
            self.assertEqual(f"generations/{rid_1}", os.readlink(self.proj / "99-output-ztp/current"))
            txn_4a = json.loads((self.proj / "99-output-ztp/.replace-journal.json").read_text(encoding="utf-8"))
            self.assertEqual("failed_retryable", txn_4a["status"])
            self.assertTrue(txn_4a["steps"]["dhcp_files_installed"])
            self.assertTrue(txn_4a["steps"]["dhcp_reload_executed"])
            self.assertFalse(txn_4a["steps"]["dhcp_active_confirmed"])
            self.assertFalse(txn_4a["steps"]["dhcp_installed_and_reloaded"])

            # Service now healthy -> retry identical command even though `etc_dhcp` bytes already match candidate!
            set_systemctl_plan([0, 0, 0])
            out_4b = io.StringIO()
            with redirect_stdout(out_4b):
                rc_4b = LIFECYCLE_MOD.run_replace_device(
                    devices="eth-leaf-01",
                    project=self.proj,
                    auto_yes=True,
                    as_json=True,
                    new_mac="02:00:00:00:03:11",
                    new_sn="MT2401ETH311",
                    operator_known_hosts=self.operator_kh,
                    leases_path=clean_leases,
                    etc_dhcp_dir=etc_dhcp,
                    now="2026-12-27T09:05:00Z",
                )
            self.assertEqual(0, rc_4b, out_4b.getvalue())
            self.assertEqual(
                [
                    ["is-active", "--quiet", "isc-dhcp-server"],
                    ["reload-or-restart", "isc-dhcp-server"],
                    ["is-active", "--quiet", "isc-dhcp-server"],
                ],
                read_systemctl_calls(),
            )
            rid_2 = json.loads(out_4b.getvalue())["release_id"]
            self.assertNotEqual(rid_1, rid_2)
            self.assertEqual(f"generations/{rid_2}", os.readlink(self.proj / "99-output-ztp/current"))
            txn_4b = json.loads((self.proj / "99-output-ztp/.replace-journal.json").read_text(encoding="utf-8"))
            self.assertEqual("completed", txn_4b["status"])
            self.assertTrue(txn_4b["steps"]["dhcp_files_installed"])
            self.assertTrue(txn_4b["steps"]["dhcp_reload_executed"])
            self.assertTrue(txn_4b["steps"]["dhcp_active_confirmed"])
            self.assertTrue(txn_4b["steps"]["dhcp_installed_and_reloaded"])
            self.assertIn("02:00:00:00:03:11", (etc_dhcp / "dhcpd_eth.hosts").read_text(encoding="utf-8"))

            # ⑤a Zero system DHCP action when DHCP bindings are unchanged (ETH SN-only update keeps MAC `02:00:00:00:03:11`):
            set_systemctl_plan([])
            out_5a = io.StringIO()
            with redirect_stdout(out_5a):
                rc_5a = LIFECYCLE_MOD.run_replace_device(
                    devices="eth-leaf-01",
                    project=self.proj,
                    auto_yes=True,
                    as_json=True,
                    new_mac="02:00:00:00:03:11",
                    new_sn="MT2401ETH399",
                    operator_known_hosts=self.operator_kh,
                    leases_path=clean_leases,
                    etc_dhcp_dir=etc_dhcp,
                    now="2026-12-27T09:06:00Z",
                )
            self.assertEqual(0, rc_5a, out_5a.getvalue())
            self.assertEqual([], read_systemctl_calls())
            self.assertEqual([], read_dhcpd_calls())
            txn_5a = json.loads((self.proj / "99-output-ztp/.replace-journal.json").read_text(encoding="utf-8"))
            self.assertEqual("completed", txn_5a["status"])
            self.assertFalse(txn_5a["dhcp_bindings_changed"])
            self.assertFalse(txn_5a["steps"]["dhcp_files_installed"])
            self.assertFalse(txn_5a["steps"]["dhcp_reload_executed"])
            self.assertFalse(txn_5a["steps"]["dhcp_active_confirmed"])
            self.assertTrue(txn_5a["steps"]["dhcp_installed_and_reloaded"])

            # ⑤b Zero system DHCP action when `dhcp_status == "disabled"`:
            self._seed_sealed_release(
                [{"hostname": "eth-leaf-01", "type": "eth", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:01:11", "sn": "MT2401ETH001"}],
                dhcp_status="disabled",
                child_stamp="20261227_091000",
            )
            set_systemctl_plan([])
            out_5b = io.StringIO()
            with redirect_stdout(out_5b):
                rc_5b = LIFECYCLE_MOD.run_replace_device(
                    devices="eth-leaf-01",
                    project=self.proj,
                    auto_yes=True,
                    as_json=True,
                    new_mac="02:00:00:00:09:11",
                    new_sn="MT2401ETH911",
                    operator_known_hosts=self.operator_kh,
                    leases_path=clean_leases,
                    now="2026-12-27T09:11:00Z",
                )
            self.assertEqual(0, rc_5b, out_5b.getvalue())
            self.assertEqual([], read_systemctl_calls())
            self.assertEqual([], read_dhcpd_calls())
            txn_5b = json.loads((self.proj / "99-output-ztp/.replace-journal.json").read_text(encoding="utf-8"))
            self.assertEqual("completed", txn_5b["status"])
            self.assertFalse(txn_5b["dhcp_enabled"])
            self.assertFalse(txn_5b["steps"]["dhcp_files_installed"])
            self.assertFalse(txn_5b["steps"]["dhcp_reload_executed"])
            self.assertFalse(txn_5b["steps"]["dhcp_active_confirmed"])
            self.assertTrue(txn_5b["steps"]["dhcp_installed_and_reloaded"])

    def test_r26_03_unmocked_authoritative_system_dhcp_missing_conf_binary_inactive_and_recovery(self) -> None:
        """`R26-03` unmocked authoritative system DHCP gate: missing `/etc/dhcp/dhcpd.conf`, missing `dhcpd`, `inactive` unit & recovery."""
        rid_0 = self._seed_sealed_release(
            [{"hostname": "eth-leaf-01", "type": "eth", "template": "oob-leaf", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:00:11", "sn": "MT2401ETH011"}],
            dhcp_status="enabled",
            child_stamp="20261228_010000",
        )
        clean_leases = self.base / "r26-03-clean.leases"
        clean_leases.write_text("", encoding="utf-8")

        rp_target = LIFECYCLE_MOD._release_publisher
        # All three downstream readers must be loadable on the first call,
        # independently of module caches populated by other lifecycle tests.
        for rel in ("DAY0-Prepare/12-ztp-monitor.py", "ztp/manual-ztp.py",
                    "monitor/issue-tracker/switch-status.py"):
            (self.http_root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, self.http_root / rel)
        for owner, name in ((rp_target, "_ZTP_MONITOR_MOD_CACHE"),
                            (rp_target, "_MANUAL_ZTP_MOD_CACHE"),
                            (LIFECYCLE_MOD, "_SWITCH_STATUS_MOD_CACHE")):
            self.addCleanup(setattr, owner, name, getattr(owner, name))
            setattr(owner, name, None)
        self.addCleanup(sys.path.__setitem__, slice(None), sys.path[:])
        fake_rp_sys = SimpleNamespace(**{k: getattr(sys, k) for k in dir(sys)})
        fake_rp_sys.platform = "linux"

        real_lstat = os.lstat
        container_markers = {"/.dockerenv", "/run/.containerenv", "/run/systemd/container"}

        def _non_container_lstat(p):
            if os.fspath(p) in container_markers:
                raise FileNotFoundError(os.fspath(p))
            return real_lstat(p)

        fake_rp_os = SimpleNamespace(**{k: getattr(os, k) for k in dir(os)})
        fake_rp_os.geteuid = lambda: 0
        fake_rp_os.lstat = _non_container_lstat

        orig_is_file = Path.is_file

        def _missing_default_etc_dhcp_conf(self_p: Path) -> bool:
            if os.fspath(self_p) == "/etc/dhcp/dhcpd.conf":
                return False
            return orig_is_file(self_p)

        # (a1) Default `/etc/dhcp/dhcpd.conf` missing on non-container Linux `euid == 0`:
        #      MUST NOT degrade to `system_action_required=False` and MUST NOT advance `99-output-ztp/current`!
        cur_before = os.readlink(self.proj / "99-output-ztp/current")
        self.assertEqual(f"generations/{rid_0}", cur_before)
        out_missing_default, err_missing_default = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, {"HTTP_ZTP_DEPLOYMENT_LOCK": str(self.base / ".r26-03.lock")}, clear=False),
            mock.patch.object(LIFECYCLE_MOD, "HTTP_ROOT", self.http_root),
            mock.patch.object(rp_target, "HTTP_ROOT", self.http_root),
            mock.patch.object(rp_target, "sys", fake_rp_sys),
            mock.patch.object(rp_target, "os", fake_rp_os),
            mock.patch.object(Path, "is_file", _missing_default_etc_dhcp_conf),
            redirect_stdout(out_missing_default),
            redirect_stderr(err_missing_default),
        ):
            os.environ.pop("HTTP_ZTP_ETC_DHCP_ROOT", None)
            rc_missing_default = LIFECYCLE_MOD.run_replace_device(
                devices="eth-leaf-01",
                project=self.proj,
                auto_yes=True,
                as_json=True,
                new_mac="02:00:00:00:09:99",
                new_sn="MT2401ETH999",
                operator_known_hosts=self.operator_kh,
                leases_path=clean_leases,
                now="2026-12-28T02:00:00Z",
            )
        self.assertNotEqual(0, rc_missing_default)
        self.assertIn("/etc/dhcp/dhcpd.conf", err_missing_default.getvalue())
        self.assertNotIn("deployment lock", err_missing_default.getvalue().casefold())
        self.assertEqual(cur_before, os.readlink(self.proj / "99-output-ztp/current"))
        j_path = self.proj / "99-output-ztp/.replace-journal.json"
        if j_path.is_file():
            j_doc_0 = json.loads(j_path.read_text(encoding="utf-8"))
            self.assertNotEqual("completed", j_doc_0.get("status"))
            self.assertFalse((j_doc_0.get("steps") or {}).get("dhcp_installed_and_reloaded", False))

        # Prepare isolated `etc_dhcp_root` and subprocess stubs for `dhcpd` + `systemctl`
        custom_etc_dhcp = self.base / "r26-03-etc-dhcp"
        custom_etc_dhcp.mkdir(parents=True, mode=0o755)
        stub_bin = self.base / "r26-03-bin"
        stub_bin.mkdir(parents=True, mode=0o755)
        systemctl_plan_file = self.base / "r26-03-systemctl-plan.json"
        systemctl_log_file = self.base / "r26-03-systemctl-calls.jsonl"
        dhcpd_log_file = self.base / "r26-03-dhcpd-calls.jsonl"

        systemctl_stub = stub_bin / "systemctl"
        systemctl_stub.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            f"log_p = pathlib.Path({str(systemctl_log_file)!r})\n"
            f"plan_p = pathlib.Path({str(systemctl_plan_file)!r})\n"
            "with log_p.open('a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps(args) + '\\n')\n"
            "plan = json.loads(plan_p.read_text(encoding='utf-8')) if plan_p.is_file() else []\n"
            "rc = int(plan.pop(0)) if plan else 1\n"
            "plan_p.write_text(json.dumps(plan), encoding='utf-8')\n"
            "sys.exit(rc)\n",
            encoding="utf-8",
        )
        systemctl_stub.chmod(0o755)

        def set_plan(rcs: list[int]) -> None:
            systemctl_plan_file.write_text(json.dumps(list(rcs)), encoding="utf-8")
            systemctl_log_file.write_text("", encoding="utf-8")
            dhcpd_log_file.write_text("", encoding="utf-8")

        def read_systemctl_calls() -> list[list[str]]:
            if not systemctl_log_file.is_file():
                return []
            return [json.loads(ln) for ln in systemctl_log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]

        with (
            mock.patch.dict(
                os.environ,
                {
                    "HTTP_ZTP_DEPLOYMENT_LOCK": str(self.base / ".r26-03.lock"),
                    "HTTP_ZTP_ETC_DHCP_ROOT": str(custom_etc_dhcp),
                    "PATH": str(stub_bin),
                },
                clear=False,
            ),
            mock.patch.object(LIFECYCLE_MOD, "HTTP_ROOT", self.http_root),
            mock.patch.object(rp_target, "HTTP_ROOT", self.http_root),
            mock.patch.object(rp_target, "sys", fake_rp_sys),
            mock.patch.object(rp_target, "os", fake_rp_os),
        ):
            # (a2) Missing `<etc_dhcp_root>/dhcpd.conf` fails closed without advancing `current`
            set_plan([0, 0, 0])
            out_a2, err_a2 = io.StringIO(), io.StringIO()
            with redirect_stdout(out_a2), redirect_stderr(err_a2):
                rc_a2 = LIFECYCLE_MOD.run_replace_device(
                    devices="eth-leaf-01",
                    project=self.proj,
                    auto_yes=True,
                    as_json=True,
                    new_mac="02:00:00:00:09:99",
                    new_sn="MT2401ETH999",
                    operator_known_hosts=self.operator_kh,
                    leases_path=clean_leases,
                    etc_dhcp_root=custom_etc_dhcp,
                    now="2026-12-28T02:01:00Z",
                )
            self.assertNotEqual(0, rc_a2)
            self.assertIn("/etc/dhcp/dhcpd.conf", err_a2.getvalue())
            self.assertEqual(f"generations/{rid_0}", os.readlink(self.proj / "99-output-ztp/current"))

            # Populate `<etc_dhcp_root>/dhcpd.conf` + `.hosts`, but keep `dhcpd` binary absent from `PATH`
            for dname in ("dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts"):
                shutil.copy2(self.proj / "99-output-dhcp" / dname, custom_etc_dhcp / dname)

            # (b1) Missing `dhcpd` binary fails closed without advancing `current`
            set_plan([0, 0, 0])
            out_b1, err_b1 = io.StringIO(), io.StringIO()
            with redirect_stdout(out_b1), redirect_stderr(err_b1):
                rc_b1 = LIFECYCLE_MOD.run_replace_device(
                    devices="eth-leaf-01",
                    project=self.proj,
                    auto_yes=True,
                    as_json=True,
                    new_mac="02:00:00:00:09:99",
                    new_sn="MT2401ETH999",
                    operator_known_hosts=self.operator_kh,
                    leases_path=clean_leases,
                    now="2026-12-28T02:02:00Z",
                )
            self.assertNotEqual(0, rc_b1)
            self.assertIn("dhcpd", err_b1.getvalue().casefold())
            self.assertEqual(f"generations/{rid_0}", os.readlink(self.proj / "99-output-ztp/current"))
            self.assertEqual([], read_systemctl_calls())

            # Restore executable `dhcpd` binary, but set `isc-dhcp-server` to `inactive` (`rc=3, is-failed=1`)
            dhcpd_stub = stub_bin / "dhcpd"
            dhcpd_stub.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                f"with open({str(dhcpd_log_file)!r}, 'a', encoding='utf-8') as fh:\n"
                "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            dhcpd_stub.chmod(0o755)

            # (b2) Inactive `isc-dhcp-server` fails closed without advancing `current`
            set_plan([3, 1])
            out_b2, err_b2 = io.StringIO(), io.StringIO()
            with redirect_stdout(out_b2), redirect_stderr(err_b2):
                rc_b2 = LIFECYCLE_MOD.run_replace_device(
                    devices="eth-leaf-01",
                    project=self.proj,
                    auto_yes=True,
                    as_json=True,
                    new_mac="02:00:00:00:09:99",
                    new_sn="MT2401ETH999",
                    operator_known_hosts=self.operator_kh,
                    leases_path=clean_leases,
                    now="2026-12-28T02:03:00Z",
                )
            self.assertNotEqual(0, rc_b2)
            self.assertIn("inactive", err_b2.getvalue().casefold())
            self.assertEqual(
                [
                    ["is-active", "--quiet", "isc-dhcp-server"],
                    ["is-failed", "--quiet", "isc-dhcp-server"],
                ],
                read_systemctl_calls(),
            )
            self.assertEqual(f"generations/{rid_0}", os.readlink(self.proj / "99-output-ztp/current"))

            # (c) Restore `isc-dhcp-server` to `active` (`[0, 0, 0]`) and retry: `current` advances & 5 readers converge!
            set_plan([0, 0, 0])
            out_ok, err_ok = io.StringIO(), io.StringIO()
            with redirect_stdout(out_ok), redirect_stderr(err_ok):
                rc_ok = LIFECYCLE_MOD.run_replace_device(
                    devices="eth-leaf-01",
                    project=self.proj,
                    auto_yes=True,
                    as_json=True,
                    new_mac="02:00:00:00:09:99",
                    new_sn="MT2401ETH999",
                    operator_known_hosts=self.operator_kh,
                    leases_path=clean_leases,
                    now="2026-12-28T02:04:00Z",
                )
            self.assertEqual(0, rc_ok, out_ok.getvalue() + err_ok.getvalue())
            res_ok = json.loads(out_ok.getvalue())
            new_rid = res_ok["release_id"]
            self.assertNotEqual(rid_0, new_rid)
            self.assertEqual(f"generations/{new_rid}", os.readlink(self.proj / "99-output-ztp/current"))
            self.assertEqual(
                [
                    ["is-active", "--quiet", "isc-dhcp-server"],
                    ["reload-or-restart", "isc-dhcp-server"],
                    ["is-active", "--quiet", "isc-dhcp-server"],
                ],
                read_systemctl_calls(),
            )
            for dname in ("dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts"):
                self.assertEqual(
                    (self.proj / "99-output-ztp/generations" / new_rid / "dhcp" / dname).read_bytes(),
                    (custom_etc_dhcp / dname).read_bytes(),
                )
            self.assertIn("02:00:00:00:09:99", (custom_etc_dhcp / "dhcpd_eth.hosts").read_text(encoding="utf-8"))
            self.assertNotIn("02:00:00:00:00:11", (custom_etc_dhcp / "dhcpd_eth.hosts").read_text(encoding="utf-8"))

            # Verify all 5 downstream readers converge on `new_rid`
            self.assertEqual(new_rid, project_contract.open_release_inventory(self.proj).release_id)
            dhcp_sel = project_contract.open_selected_dhcp_release(self.proj)
            self.assertEqual("pinned", dhcp_sel.mode)
            self.assertEqual(new_rid, dhcp_sel.parent["release_id"])
            self.assertEqual(new_rid, ZTP_MONITOR_MOD.load_release_identity(self.proj)["release_id"])
            man_bind = MANUAL_ZTP_MOD.validate_parent_release_binding(
                self.proj,
                {
                    "hostname": "eth-leaf-01",
                    "type": "eth",
                    "mac_plain": "020000000999",
                    "sn": "MT2401ETH999",
                    "identity_macs": {"eth0": "020000000999", "eth1": ""},
                    "csv_identity_macs": {"eth0": "02:00:00:00:09:99", "eth1": ""},
                },
            )
            self.assertEqual(new_rid, man_bind["parent_release_id"])
            self.assertEqual(new_rid, generation_report.inspect_generation_report(self.proj, published_dir=self.pub_dir)["release_id"])


class LoadDiffFourDeviationsRegressionTests(unittest.TestCase):
    """`R25-30` & `R25-14` regression tests for `11-load.py --diff` four deviations."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_safe_owned_temp_root(), prefix="r25-30-diff-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        os.chmod(self.base, 0o700)
        exec_trace.reset_trace_for_testing()
        self.addCleanup(exec_trace.reset_trace_for_testing)

        self.http_root = self.base / "http"
        self.day0 = self.http_root / "DAY0-Prepare"
        self.proj = self.day0 / "site-diff25"
        for sub in (
            self.proj / "99-output-eth/20261220_080000_combine",
            self.proj / "99-output-ztp",
            self.proj / "99-output-bringup",
            self.proj / "p2p",
            self.proj / "p2p-rules",
            self.http_root / "ztp/config/cumulus/template/99-output",
            self.http_root / "ztp/config/nvos/template/99-output-ib_nvl",
            self.http_root / "ztp/config/isc-dhcp-server",
            self.day0 / "template",
        ):
            sub.mkdir(parents=True, mode=0o755, exist_ok=True)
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
            dst = self.http_root / link_name
            dst.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
            if not os.path.lexists(dst):
                dst.symlink_to(target)

        (self.day0 / "activate-project").symlink_to("site-diff25")
        shutil.copytree(ROOT / "DAY0-Prepare/template/p2p-rules", self.proj / "p2p-rules", dirs_exist_ok=True)
        (self.proj / "laptop.pub").write_text(_public_key_line(51, "ops@diff25"), encoding="utf-8")

    @staticmethod
    def _sample_cumulus_stub(hostname: str, ip_cidr: str, gw: str, *, bgp_asn: int) -> str:
        doc = [{
            "set": {
                "system": {"hostname": hostname},
                "router": {"bgp": {"autonomous-system": bgp_asn, "enable": "on"}},
                "interface": {
                    "eth0": {
                        "ipv4": {"address": {ip_cidr: {}}, "gateway": {gw: {}}},
                        "type": "eth",
                        "vrf": "mgmt",
                    }
                },
            }
        }]
        return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)

    def test_diff_p2p_file_sandbox_compound_eth0_bgp_and_eth1_only_flag_preservation_and_aliases_comments(self) -> None:
        global_doc = yaml.safe_load((ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8"))
        for item in global_doc["switches"]:
            if "eth" in item:
                item["eth"]["version"] = "5.16.4"
                item["eth"]["system"]["aaa"]["user"]["cumulus"]["hashed-password"] = "$6$fixture$safe-hash"
                item["eth"].pop("vrl", None)
            elif "ib" in item:
                item["ib"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$fixture$safe-ib"
            elif "nvl" in item:
                item["nvl"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$fixture$safe-nvl"
        global_bytes = yaml.safe_dump(global_doc, sort_keys=False).encode("utf-8")
        (self.proj / "01-global.yaml").write_bytes(global_bytes)

        subnet_text = (
            "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "oob-net,198.51.100.0,255.255.255.0,198.51.100.101,198.51.100.110,198.51.100.254,198.51.100.200,oob,yes\n"
        )
        (self.proj / "02-dhcp-subnet_config.csv").write_text(subnet_text, encoding="utf-8")

        # Write explicit non-default P2P workbook at `p2p/custom-v2.xlsx` WITHOUT root `p2p.xlsx`!
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "TAN Links"
        ws.append(["Source", None, "Dest", None])
        ws.append(["name", "port", "name", "port"])
        ws.append(["leaf-compound", "swp49", "leaf-eth1-only", "swp49"])
        custom_p2p = self.proj / "p2p/custom-v2.xlsx"
        wb.save(custom_p2p)
        self.assertFalse(os.path.lexists(self.proj / "p2p.xlsx"))

        rel_dir = self.proj / "99-output-eth/20261220_080000_combine"
        (self.proj / "99-output-eth/latest").symlink_to(rel_dir.name)
        (self.http_root / "ztp/config/cumulus/latest_yaml").symlink_to(self.proj / "99-output-eth/latest")

        (rel_dir / "leaf-compound.yaml").write_text(
            self._sample_cumulus_stub("leaf-compound", "198.51.100.21/24", "198.51.100.254", bgp_asn=65101),
            encoding="utf-8",
        )
        (rel_dir / "leaf-eth1-only.yaml").write_text(
            self._sample_cumulus_stub("leaf-eth1-only", "198.51.100.22/24", "198.51.100.254", bgp_asn=65102),
            encoding="utf-8",
        )

        dom_hashes = project_contract.compute_global_yaml_domain_hashes(global_doc)
        current_rel = {
            "schema_version": 2,
            "project": self.proj.name,
            "release_id": "b" * 20,
            "deployment_scope": "prod",
            "switch_scope": "eth",
            "dhcp_status": "enabled",
            "validation": "passed",
            "generated_at": "2026-12-20T08:00:00+00:00",
            "ztp_delivery_sha256": dom_hashes["ztp_delivery_sha256"],
            "independent_ops_sha256": dom_hashes["independent_ops_sha256"],
            "inputs": {
                "global": hashlib.sha256(global_bytes).hexdigest(),
                "devices": "c" * 64,
                "subnet": hashlib.sha256(subnet_text.encode("utf-8")).hexdigest(),
                "p2p": hashlib.sha256(custom_p2p.read_bytes()).hexdigest(),
            },
            "input_sources": {"p2p": {"path": "p2p/custom-v2.xlsx", "sha256": hashlib.sha256(custom_p2p.read_bytes()).hexdigest()}},
            "components": {},
            "inventory": [
                {
                    "hostname": "leaf-compound",
                    "type": "eth",
                    "eth0_mac": "02:00:00:00:01:21",
                    "eth1_mac": None,
                    "sn": "MT2401CMP021",
                    "identity_state": "identified",
                },
                {
                    "hostname": "leaf-eth1-only",
                    "type": "eth",
                    "eth0_mac": "02:00:00:00:01:22",
                    "eth1_mac": "02:00:00:01:01:22",
                    "sn": "MT2401ETH022",
                    "identity_state": "identified",
                },
            ],
        }
        (self.proj / "99-output-ztp/current-release.json").write_text(
            json.dumps(current_rel, indent=2), encoding="utf-8",
        )

        # Candidate CSV:
        # - `leaf-compound`: BOTH `eth0_mac` (`02:00:00:00:01:21 -> 02:00:00:00:09:21`) AND `bgp_asn` (`65101 -> 65199`) changed!
        # - `leaf-eth1-only`: ONLY `eth1_mac` (`02:00:00:01:01:22 -> 02:00:00:01:09:22`) changed!
        (self.proj / "02-devices_config.csv").write_text(
            _serialize_73col_csv([
                {
                    "hostname": "leaf-compound",
                    "type": "eth",
                    "template": "oob-leaf",
                    "eth0_ip": "198.51.100.21",
                    "eth0_gw": "198.51.100.254",
                    "eth0_mac": "02:00:00:00:09:21",
                    "eth1_mac": "NA",
                    "lo_ip": "203.0.113.21",
                    "bgp_asn": "65199",
                    "sn": "MT2401CMP021",
                },
                {
                    "hostname": "leaf-eth1-only",
                    "type": "eth",
                    "template": "oob-leaf",
                    "eth0_ip": "198.51.100.22",
                    "eth0_gw": "198.51.100.254",
                    "eth0_mac": "02:00:00:00:01:22",
                    "eth1_mac": "02:00:00:01:09:22",
                    "lo_ip": "203.0.113.22",
                    "bgp_asn": "65102",
                    "sn": "MT2401ETH022",
                },
            ]),
            encoding="utf-8",
        )

        snap_before = _snapshot_tree_bytes(self.proj)
        out_diff = io.StringIO()
        with mock.patch.multiple(
            LOAD_MOD,
            HTTP_ROOT=self.http_root,
            HERE=self.day0,
            ZTP_DIR=self.http_root / "ztp",
            TEMPLATE_DIR=ROOT / "DAY0-Prepare/template",
        ), redirect_stdout(out_diff):
            rc = LOAD_MOD.cli([
                "--diff",
                "-p", str(self.proj),
                "--host-role", "workstation",
                "--prod",
                "--switch", "eth",
                "--p2p-file", "p2p/custom-v2.xlsx",
                "--json",
            ])
        self.assertEqual(0, rc, out_diff.getvalue())
        # Sandbox execution must leave `proj` 100% untouched (no root `p2p.xlsx` created!)
        self.assertEqual(snap_before, _snapshot_tree_bytes(self.proj))
        self.assertFalse(os.path.lexists(self.proj / "p2p.xlsx"))

        report = json.loads(out_diff.getvalue())
        digest = report["input_digest_sha256"]
        self.assertRegex(digest, r"^[0-9a-f]{64}$")

        # Deviation 2: Compound `eth0_mac + bgp_asn` appears in BOTH `identity_changed` & `unprovisioned_config_updated`
        # and forbids `--replace-device`; `leaf-eth1-only` is captured in `identity_changed` and allows `--replace-device`!
        id_by_host = {d["hostname"]: d for d in report["identity_changed"]}
        self.assertEqual({"leaf-compound", "leaf-eth1-only"}, set(id_by_host))

        comp_entry = id_by_host["leaf-compound"]
        self.assertTrue(comp_entry["config_changed"])
        self.assertTrue(comp_entry["compound_change"])
        self.assertFalse(comp_entry["replace_device_allowed"])
        self.assertTrue(comp_entry["forbid_replace_device"])
        self.assertIn("禁止走 --replace-device", comp_entry["replace_hint"])
        self.assertIn("identity", comp_entry["change_dimensions"])
        self.assertIn("config", comp_entry["change_dimensions"])

        cfg_by_host = {d["hostname"]: d for d in report["unprovisioned_config_updated"]}
        self.assertIn("leaf-compound", cfg_by_host)
        self.assertTrue(cfg_by_host["leaf-compound"]["identity_changed"])
        self.assertTrue(cfg_by_host["leaf-compound"]["compound_change"])
        self.assertFalse(cfg_by_host["leaf-compound"]["replace_device_allowed"])

        eth1_entry = id_by_host["leaf-eth1-only"]
        self.assertEqual("02:00:00:01:01:22", eth1_entry["old_eth1_mac"])
        self.assertEqual("02:00:00:01:09:22", eth1_entry["new_eth1_mac"])
        self.assertFalse(eth1_entry["compound_change"])
        self.assertTrue(eth1_entry["replace_device_allowed"])
        self.assertFalse(eth1_entry["forbid_replace_device"])
        self.assertIn("020000010122.yaml", eth1_entry["stale_artifacts"])

        # Deviation 3: Recommended commands preserve `--host-role`, `--prod`, `--switch eth`, `--p2p-file`, `--expected-input-digest`
        for cmd_str in (report["next_apply_command"], eth1_entry["replace_hint"]):
            self.assertIn("--host-role workstation", cmd_str)
            self.assertIn("--prod", cmd_str)
            self.assertIn("--switch eth", cmd_str)
            self.assertIn("--p2p-file p2p/custom-v2.xlsx", cmd_str)
            self.assertIn(f"--expected-input-digest {digest}", cmd_str)

        # Deviation 4 (`R25-30` & `R25-14`): `04-device-aliases.csv` blank lines & `#` comments produce zero false-positive drift
        aliases_path = self.proj / "04-device-aliases.csv"
        digest_absent = LOAD_MOD.compute_project_input_digest(self.proj, p2p_file="p2p/custom-v2.xlsx")
        self.assertEqual(digest, digest_absent)

        # Comment-only + header-only `04-device-aliases.csv` matches absent file digest!
        aliases_path.write_text(
            "# Auto-generated header comment\n\ncanonical_hostname,alias,source\n   \n# trailing comment\n",
            encoding="utf-8",
        )
        self.assertIsNone(release_publisher.canonicalize_auxiliary_table_bytes("04-device-aliases.csv", aliases_path.read_bytes()))
        self.assertEqual(digest_absent, LOAD_MOD.compute_project_input_digest(self.proj, p2p_file="p2p/custom-v2.xlsx"))

        # With real rule rows: adding/removing `#` comments, blank lines, and trailing commas yields identical digest!
        aliases_path.write_text(
            "canonical_hostname,alias,source\nleaf-compound,lf-cmp,manual\n",
            encoding="utf-8",
        )
        digest_with_rule = LOAD_MOD.compute_project_input_digest(self.proj, p2p_file="p2p/custom-v2.xlsx")
        self.assertNotEqual(digest_absent, digest_with_rule)

        aliases_path.write_text(
            "# Top comment\n\n"
            "canonical_hostname,alias,source\n\n"
            "# Mid-file comment\n"
            "  leaf-compound , lf-cmp , manual ,,\n\n"
            "# Bottom comment\n",
            encoding="utf-8",
        )
        self.assertEqual(digest_with_rule, LOAD_MOD.compute_project_input_digest(self.proj, p2p_file="p2p/custom-v2.xlsx"))


class HotfixSevenHardeningTests(unittest.TestCase):
    """`R25-31` seven hardening tests for `tools/hotfix.py` & `tools/http-doctor.py`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_safe_owned_temp_root(), prefix="r25-31-hf-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        os.chmod(self.base, 0o700)
        exec_trace.reset_trace_for_testing()
        self.addCleanup(exec_trace.reset_trace_for_testing)

        self.http_root = self.base / "http"
        self.proj = self.http_root / "DAY0-Prepare/2099-example-site"
        self.state_root = self.base / "private-state"
        self.finish_root = self.base / "finish-state"
        self.legacy_www = self.base / "legacy-www"
        self.stage = self.base / "stage"
        self.host_fs = self.base / "host-fs"
        self.fake_venvs = self.base / "fake-venvs"

        for d in (
            self.proj / "p2p",
            self.proj / "99-output-ztp/load-records",
            self.proj / "99-output-trace",
            self.http_root / "DAY0-Prepare/template",
            self.http_root / "tools",
            self.http_root / "infra",
            self.http_root / "monitor/status",
            self.http_root / "monitor/templates",
            self.http_root / "ethernet/monitor",
            self.http_root / "ztp/backup",
            self.http_root / "ztp/tools",
            self.http_root / "ztp/config/cumulus",
            self.http_root / "ztp/config/isc-dhcp-server",
            self.http_root / "ztp/status",
            self.stage,
            self.host_fs / "usr/lib/cgi-bin",
            self.host_fs / "usr/local/lib/http-ztp",
            self.host_fs / "etc/apache2/conf-enabled",
            self.fake_venvs,
        ):
            d.mkdir(parents=True, mode=0o755, exist_ok=True)

        (self.http_root / "DAY0-Prepare/activate-project").symlink_to("2099-example-site")
        global_txt = (
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            "    ztp: disabled\n"
            "    dhcp-server:\n"
            "      status: disabled\n"
        )
        (self.proj / "01-global.yaml").write_text(global_txt, encoding="utf-8")
        (self.proj / "02-devices_config.csv").write_text("hostname,type\nleaf-01,eth\n", encoding="utf-8")
        (self.proj / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")
        (self.proj / "p2p/site-p2p-v1.0.xlsx").write_bytes(b"PK\x03\x04minimal-xlsx")
        (self.proj / "p2p.xlsx").symlink_to("p2p/site-p2p-v1.0.xlsx")

        # Seed valid `current-release.json` + `current_success.json` + PIDs + venvs so `http-doctor.py` reports `OK`
        dom = project_contract.compute_global_yaml_domain_hashes(yaml.safe_load(global_txt))
        rel_doc = {
            "schema_version": 2,
            "project": "2099-example-site",
            "release_id": "d" * 20,
            "dhcp_status": "disabled",
            "ztp_delivery_sha256": dom["ztp_delivery_sha256"],
            "independent_ops_sha256": dom["independent_ops_sha256"],
            "inputs": {
                "global": hashlib.sha256(global_txt.encode("utf-8")).hexdigest(),
                "devices": hashlib.sha256((self.proj / "02-devices_config.csv").read_bytes()).hexdigest(),
                "subnet": hashlib.sha256((self.proj / "02-dhcp-subnet_config.csv").read_bytes()).hexdigest(),
                "p2p": hashlib.sha256((self.proj / "p2p/site-p2p-v1.0.xlsx").read_bytes()).hexdigest(),
            },
            "input_sources": {
                "p2p": {
                    "path": "p2p/site-p2p-v1.0.xlsx",
                    "sha256": hashlib.sha256((self.proj / "p2p/site-p2p-v1.0.xlsx").read_bytes()).hexdigest(),
                }
            },
        }
        rel_bytes = (json.dumps(rel_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        (self.proj / "99-output-ztp/current-release.json").write_bytes(rel_bytes)
        (self.proj / "99-output-ztp/load-records/current_success.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "project": "2099-example-site",
                    "result": "committed_serving",
                    "release_manifest_sha256": hashlib.sha256(rel_bytes).hexdigest(),
                    "invocation": {"argv": ["-p", "2099-example-site"]},
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        shutil.copy2(ROOT / "infra/dependencies.json", self.http_root / "infra/dependencies.json")
        deps_table = json.loads((self.http_root / "infra/dependencies.json").read_text(encoding="utf-8"))
        for t_name, t_row in deps_table.get("targets", {}).items():
            if isinstance(t_row, dict) and t_row.get("kind") == "venv":
                leaf = Path(str(t_row.get("path") or t_name)).name
                vdir = self.fake_venvs / leaf
                (vdir / "bin").mkdir(parents=True, exist_ok=True)
                (vdir / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
                (vdir / "bin/python").write_text("#!/bin/sh\n", encoding="utf-8")
                os.chmod(vdir / "bin/python", 0o755)

        pid_txt = f"{os.getpid()}\n"
        (self.http_root / "monitor/status/switch-collection.pid").write_text(pid_txt, encoding="utf-8")
        (self.http_root / "monitor/status/manual-ztp.pid").write_text(pid_txt, encoding="utf-8")
        (self.proj / "99-output-ztp/ztp-monitor.pid").write_text(pid_txt, encoding="utf-8")

        # Seed repo targets across Tiers 1, 1B, 2, 3 & Pin-Integrity groups
        (self.http_root / "ethernet/monitor/post-collect.py").write_text("#!/usr/bin/env python3\nVERSION = 1\n", encoding="utf-8")
        os.chmod(self.http_root / "ethernet/monitor/post-collect.py", 0o755)
        (self.http_root / "ethernet/monitor/sw-info.sh").write_text("#!/bin/bash\necho v1\n", encoding="utf-8")
        os.chmod(self.http_root / "ethernet/monitor/sw-info.sh", 0o755)
        (self.http_root / "monitor/templates/dashboard.html").write_text("<html>v1</html>\n", encoding="utf-8")
        (self.http_root / "tools/fs_atomic.py").write_text("# fs_atomic v1\n", encoding="utf-8")
        (self.http_root / "ztp/config/cumulus/default.yaml").write_text("version: 1\n", encoding="utf-8")
        (self.http_root / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py").write_text("#!/usr/bin/env python3\n# dhcp-v1\n", encoding="utf-8")
        os.chmod(self.http_root / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py", 0o755)

        self._seed_pin_integrity_files(core_ver="v1", helper_ver="v1", bp_ver="v1")

        self.boundary_conf = self.host_fs / "etc/apache2/conf-enabled/http-ztp-public-boundary.conf"
        self.boundary_conf.write_text(f'# Active http_root\nDefine HTTP_ZTP_ROOT "{self.http_root}"\n', encoding="utf-8")

    def _seed_pin_integrity_files(self, *, core_ver: str, helper_ver: str, bp_ver: str) -> dict[str, bytes]:
        core_bytes = f"# control_auth core {core_ver}\n".encode("utf-8")
        helper_bytes = f"#!/usr/bin/env python3\n# control-auth helper {helper_ver}\n".encode("utf-8")
        core_sha = hashlib.sha256(core_bytes).hexdigest()
        helper_sha = hashlib.sha256(helper_bytes).hexdigest()

        load_bytes = (
            "#!/usr/bin/env python3\n"
            f'CONTROL_AUTH_SOURCE_SHA256 = "{helper_sha}"\n'
            f'CONTROL_AUTH_CORE_SOURCE_SHA256 = "{core_sha}"\n'
        ).encode("utf-8")
        setup_bytes = (
            "#!/usr/bin/env python3\n"
            f'CONTROL_AUTH_SOURCE_SHA256 = "{helper_sha}"\n'
            f'CONTROL_AUTH_CORE_SOURCE_SHA256 = "{core_sha}"\n'
        ).encode("utf-8")
        teardown_bytes = (
            "#!/bin/bash\n"
            f'control_auth_helper_sha256="{helper_sha}"\n'
            f'control_auth_core_sha256="{core_sha}"\n'
        ).encode("utf-8")
        ztp_cgi_bytes = (
            "#!/usr/bin/env python3\n"
            f'CONTROL_AUTH_HELPER_SHA256 = "{helper_sha}"\n'
            f'CONTROL_AUTH_CORE_SHA256 = "{core_sha}"\n'
        ).encode("utf-8")

        # `manual-ztp-control.cgi` and `switch-collection-control.cgi` intentionally carry NO `CONTROL_AUTH_*` pin constants!
        man_cgi_bytes = b"#!/usr/bin/env python3\n# manual-ztp-control v1 (no pin constants)\n"
        coll_cgi_bytes = b"#!/usr/bin/env python3\n# switch-collection-control v1 (no pin constants)\n"

        bp_bytes = f"# _bounded_process {bp_ver}\n".encode("utf-8")
        bpl_bytes = b"# _bounded_process_launcher v1\n"
        yc_bytes = (
            "#!/usr/bin/env python3\n"
            "_BOUNDED_SOURCE_SHA256 = {\n"
            f'    "_bounded_process.py": "{hashlib.sha256(bp_bytes).hexdigest()}",\n'
            f'    "_bounded_process_launcher.py": "{hashlib.sha256(bpl_bytes).hexdigest()}",\n'
            "}\n"
        ).encode("utf-8")

        mapping = {
            "tools/control_auth.py": (core_bytes, 0o644),
            "tools/control-auth.py": (helper_bytes, 0o755),
            "DAY0-Prepare/11-load.py": (load_bytes, 0o755),
            "infra/infra-setup.py": (setup_bytes, 0o755),
            "infra/infra-teardown.sh": (teardown_bytes, 0o755),
            "monitor/ztp-monitor-control.cgi": (ztp_cgi_bytes, 0o755),
            "monitor/manual-ztp-control.cgi": (man_cgi_bytes, 0o755),
            "monitor/switch-collection-control.cgi": (coll_cgi_bytes, 0o755),
            "ztp/tools/_bounded_process.py": (bp_bytes, 0o644),
            "ztp/tools/_bounded_process_launcher.py": (bpl_bytes, 0o755),
            "ztp/backup/yaml-collect.py": (yc_bytes, 0o755),
        }
        for rel, (payload, mode) in mapping.items():
            fp = self.http_root / rel
            fp.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
            fp.write_bytes(payload)
            os.chmod(fp, mode)
        return {k: v[0] for k, v in mapping.items()}

    def _assert_doctor_ok(self) -> dict[str, object]:
        def fake_systemctl(cmd, **_kw):
            argv = tuple(str(x) for x in cmd)
            if argv[:2] == ("systemctl", "show"):
                unit = argv[-1]
                if unit.startswith("apache2"):
                    return subprocess.CompletedProcess(argv, 0, "LoadState=loaded\nActiveState=active\nSubState=running\n", "")
                return subprocess.CompletedProcess(argv, 0, "LoadState=loaded\nActiveState=inactive\nSubState=dead\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        fake_vfs = SimpleNamespace(f_frsize=4096, f_bsize=4096, f_blocks=250_000_000, f_bavail=125_000_000, f_bfree=125_000_000)
        out = io.StringIO()
        with mock.patch.object(DOCTOR_MOD.storage_budget.os, "statvfs", return_value=fake_vfs), redirect_stdout(out):
            rc = DOCTOR_MOD.main(
                ["--json"],
                http_root=self.http_root,
                state_root=self.state_root,
                finish_state_root=self.finish_root,
                legacy_web_root=self.legacy_www,
                command_runner=fake_systemctl,
                venv_roots=(self.fake_venvs,),
            )
        rep = json.loads(out.getvalue())
        self.assertEqual("OK", rep["deployment"]["interrupted_hotfix"]["status"], rep)
        self.assertEqual("OK", rep["overall_status"], rep)
        self.assertEqual(0, rc)
        return rep

    def test_1_reconstruct_argv_from_effective_when_invocation_argv_none_and_missing_flag_p2p(self) -> None:
        rel_bytes = (self.proj / "99-output-ztp/current-release.json").read_bytes()
        rec_path = self.proj / "99-output-ztp/load-records/current_success.json"

        # Case A: `invocation.argv == None` with valid `effective` + existing `p2p` regular file -> reconstructs argv!
        rec_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "project": self.proj.name,
                    "result": "committed_serving",
                    "release_manifest_sha256": hashlib.sha256(rel_bytes).hexdigest(),
                    "invocation": {"argv": None},
                    "effective": {
                        "host_role": {"value": "management-server"},
                        "scope": "prod",
                        "switch": ["eth"],
                        "no_upgrade": True,
                        "mini": {"enabled": True, "value": "fabric"},
                        "p2p": {"source": "flag", "path": "p2p/site-p2p-v1.0.xlsx"},
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        rebuilt = HOTFIX_MOD._read_matching_load_receipt(self.proj)
        self.assertEqual(
            [
                "-p", self.proj.name,
                "--host-role", "management-server",
                "--scope", "prod",
                "--switch", "eth",
                "--no-upgrade",
                "--mini=fabric",
                "--p2p-file", "p2p/site-p2p-v1.0.xlsx",
            ],
            rebuilt,
        )

        # Tier 3 hotfix prints `[LOAD-HINT]` containing reconstructed flags
        patch_dhcp = self.stage / "c1-generate_dhcp.py"
        patch_dhcp.write_text("#!/usr/bin/env python3\n# dhcp-v2\n", encoding="utf-8")
        out_hint = io.StringIO()
        with redirect_stdout(out_hint):
            rc = HOTFIX_MOD.main(
                ["-y", f"{patch_dhcp}:ztp/config/isc-dhcp-server/c1-generate_dhcp.py"],
                http_root=self.http_root,
                state_root=self.state_root,
            )
        self.assertEqual(0, rc)
        self.assertIn(
            "--host-role management-server --scope prod --switch eth --no-upgrade --mini=fabric --p2p-file p2p/site-p2p-v1.0.xlsx",
            out_hint.getvalue(),
        )

        # Case A2: Real SharonAI receipt shape (`invocation.argv=None`, `upgrade_enabled=False`, `p2p.value` with spaces)
        # fed directly to real `11-load.py` `parse_args`, plus shell-quoted display & list[str] execution!
        sharon_p2p_rel = "p2p/SharonAI GB300 P2P_v1.4.xlsx"
        (self.proj / sharon_p2p_rel).write_bytes(b"PK\x03\x04sharon-p2p")
        rec_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "project": self.proj.name,
                    "result": "committed_serving",
                    "release_manifest_sha256": hashlib.sha256(rel_bytes).hexdigest(),
                    "invocation": {"argv": None},
                    "effective": {
                        "host_role": "management-server",
                        "scope": "prod",
                        "upgrade_enabled": False,
                        "p2p": {"source": "flag", "value": sharon_p2p_rel},
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        rebuilt_sharon = HOTFIX_MOD._read_matching_load_receipt(self.proj)
        self.assertIsNotNone(rebuilt_sharon)
        assert rebuilt_sharon is not None
        parsed_sharon = LOAD_MOD.parse_args(rebuilt_sharon)
        self.assertTrue(parsed_sharon.no_upgrade)
        self.assertEqual(sharon_p2p_rel, parsed_sharon.p2p_file)
        self.assertEqual("prod", parsed_sharon.deployment_scope)
        self.assertEqual("management-server", parsed_sharon.host_role)

        patch_dhcp_v3 = self.stage / "c1-generate_dhcp_v3.py"
        patch_dhcp_v3.write_text("#!/usr/bin/env python3\n# dhcp-v3\n", encoding="utf-8")
        captured_load_cmds: list[list[str]] = []

        def verify_and_run_load(cmd, **_kw):
            argv_list = list(cmd)
            captured_load_cmds.append(argv_list)
            # Feed the replayed CLI tail directly to real `11-load.py` `parse_args`
            reparsed = LOAD_MOD.parse_args(argv_list[3:])
            self.assertTrue(reparsed.no_upgrade)
            self.assertEqual(sharon_p2p_rel, reparsed.p2p_file)
            return subprocess.CompletedProcess(argv_list, 0, "", "")

        out_sharon = io.StringIO()
        with mock.patch("sys.stdin.isatty", return_value=True), redirect_stdout(out_sharon):
            rc_sharon = HOTFIX_MOD.main(
                [f"{patch_dhcp_v3}:ztp/config/isc-dhcp-server/c1-generate_dhcp.py"],
                http_root=self.http_root,
                state_root=self.state_root,
                input_fn=lambda _p: "y",
                command_runner=verify_and_run_load,
            )
        self.assertEqual(0, rc_sharon)
        self.assertIn(
            "--host-role management-server --scope prod --no-upgrade --p2p-file 'p2p/SharonAI GB300 P2P_v1.4.xlsx'",
            out_sharon.getvalue(),
        )
        self.assertEqual(1, len(captured_load_cmds))
        self.assertEqual(
            ["-p", self.proj.name, "--host-role", "management-server", "--scope", "prod", "--no-upgrade", "--p2p-file", sharon_p2p_rel],
            captured_load_cmds[0][3:],
        )

        # Case A3: Contradictory `upgrade_enabled=True` + `no_upgrade=True` returns `None`!
        rec_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "project": self.proj.name,
                    "result": "committed_serving",
                    "release_manifest_sha256": hashlib.sha256(rel_bytes).hexdigest(),
                    "invocation": {"argv": None},
                    "effective": {
                        "host_role": "management-server",
                        "scope": "prod",
                        "upgrade_enabled": True,
                        "no_upgrade": True,
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        self.assertIsNone(HOTFIX_MOD._read_matching_load_receipt(self.proj))

        # Case B: `effective.p2p.source == "flag"` pointing to missing file -> returns `None`!
        rec_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "project": self.proj.name,
                    "result": "committed_serving",
                    "release_manifest_sha256": hashlib.sha256(rel_bytes).hexdigest(),
                    "invocation": {"argv": None},
                    "effective": {
                        "scope": "prod",
                        "p2p": {"source": "flag", "path": "p2p/missing-p2p.xlsx"},
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        self.assertIsNone(HOTFIX_MOD._read_matching_load_receipt(self.proj))

    def test_2_host_mirror_map_sync_swap_and_mid_swap_exception_dual_side_rollback(self) -> None:
        mirror_cgi = self.host_fs / "usr/lib/cgi-bin/manual-ztp-control"
        mirror_auth = self.host_fs / "usr/local/lib/http-ztp/control_auth.py"
        orig_cgi_bytes = (self.http_root / "monitor/manual-ztp-control.cgi").read_bytes()
        orig_auth_bytes = (self.http_root / "tools/control_auth.py").read_bytes()
        mirror_cgi.write_bytes(orig_cgi_bytes)
        os.chmod(mirror_cgi, 0o755)
        mirror_auth.write_bytes(orig_auth_bytes)
        os.chmod(mirror_auth, 0o644)

        mirror_map = {
            "monitor/manual-ztp-control.cgi": (mirror_cgi, 0o755),
            "tools/control_auth.py": (mirror_auth, 0o644),
        }

        # Prepare synchronized v2 batch for `manual-ztp-control.cgi` + `tools/control_auth.py` + 4 core anchors
        new_cgi = self.stage / "manual-ztp-control.cgi"
        new_cgi.write_bytes(b"#!/usr/bin/env python3\n# manual-ztp-control v2\n")
        new_auth_bytes = b"# control_auth core v2\n"
        new_auth_sha = hashlib.sha256(new_auth_bytes).hexdigest()
        cur_helper_sha = hashlib.sha256((self.http_root / "tools/control-auth.py").read_bytes()).hexdigest()

        specs: list[str] = [f"{new_cgi}:monitor/manual-ztp-control.cgi"]
        batch_files = {
            "tools/control_auth.py": new_auth_bytes,
            "DAY0-Prepare/11-load.py": (
                "#!/usr/bin/env python3\n"
                f'CONTROL_AUTH_SOURCE_SHA256 = "{cur_helper_sha}"\n'
                f'CONTROL_AUTH_CORE_SOURCE_SHA256 = "{new_auth_sha}"\n'
            ).encode("utf-8"),
            "infra/infra-setup.py": (
                "#!/usr/bin/env python3\n"
                f'CONTROL_AUTH_SOURCE_SHA256 = "{cur_helper_sha}"\n'
                f'CONTROL_AUTH_CORE_SOURCE_SHA256 = "{new_auth_sha}"\n'
            ).encode("utf-8"),
            "infra/infra-teardown.sh": (
                "#!/bin/bash\n"
                f'control_auth_helper_sha256="{cur_helper_sha}"\n'
                f'control_auth_core_sha256="{new_auth_sha}"\n'
            ).encode("utf-8"),
            "monitor/ztp-monitor-control.cgi": (
                "#!/usr/bin/env python3\n"
                f'CONTROL_AUTH_HELPER_SHA256 = "{cur_helper_sha}"\n'
                f'CONTROL_AUTH_CORE_SHA256 = "{new_auth_sha}"\n'
            ).encode("utf-8"),
        }
        orig_repo_snapshots = {
            rel: (self.http_root / rel).read_bytes()
            for rel in ["monitor/manual-ztp-control.cgi", *batch_files.keys()]
        }
        for idx, (rel, payload) in enumerate(batch_files.items()):
            sf = self.stage / f"pin-{idx}-{Path(rel).name}"
            sf.write_bytes(payload)
            specs.append(f"{sf}:{rel}")

        # Step A: Inject mid-swap exception on the LAST host mirror (`mirror_auth`) AFTER repo files & `mirror_cgi` swapped!
        def fail_on_second_mirror(_idx: int, hook_label: str) -> None:
            if hook_label == str(mirror_auth):
                # Confirm repo & first mirror were already mutated before fault triggers rollback
                self.assertEqual(new_cgi.read_bytes(), mirror_cgi.read_bytes())
                self.assertEqual(new_auth_bytes, (self.http_root / "tools/control_auth.py").read_bytes())
                raise OSError("simulated mid-swap mirror failure")

        err_rb = io.StringIO()
        with mock.patch.object(HOTFIX_MOD, "APACHE_PUBLIC_BOUNDARY_CONF", self.boundary_conf), \
                redirect_stdout(io.StringIO()), redirect_stderr(err_rb):
            rc_fail = HOTFIX_MOD.main(
                ["-y", *specs],
                http_root=self.http_root,
                state_root=self.state_root,
                host_mirror_map=mirror_map,
                mid_swap_hook=fail_on_second_mirror,
                command_runner=lambda *a, **k: subprocess.CompletedProcess(a[0], 3, "", ""),
            )
        self.assertEqual(1, rc_fail)
        self.assertIn("已从备份完整回滚", err_rb.getvalue())

        # Verify byte-for-byte rollback on BOTH repo side AND host mirror side!
        for rel, expected_orig in orig_repo_snapshots.items():
            self.assertEqual(expected_orig, (self.http_root / rel).read_bytes(), rel)
        self.assertEqual(orig_cgi_bytes, mirror_cgi.read_bytes())
        self.assertEqual(orig_auth_bytes, mirror_auth.read_bytes())
        self.assertEqual(0o755, stat.S_IMODE(mirror_cgi.stat().st_mode))
        self.assertEqual(0o644, stat.S_IMODE(mirror_auth.stat().st_mode))
        self._assert_doctor_ok()

        # Step B: Now apply cleanly without fault -> both repo and host mirrors update & back up originals!
        with mock.patch.object(HOTFIX_MOD, "APACHE_PUBLIC_BOUNDARY_CONF", self.boundary_conf), \
                redirect_stdout(io.StringIO()):
            rc_ok = HOTFIX_MOD.main(
                ["-y", *specs],
                http_root=self.http_root,
                state_root=self.state_root,
                host_mirror_map=mirror_map,
                command_runner=lambda *a, **k: subprocess.CompletedProcess(a[0], 3, "", ""),
            )
        self.assertEqual(0, rc_ok)
        self.assertEqual(new_cgi.read_bytes(), (self.http_root / "monitor/manual-ztp-control.cgi").read_bytes())
        self.assertEqual(new_cgi.read_bytes(), mirror_cgi.read_bytes())
        self.assertEqual(new_auth_bytes, (self.http_root / "tools/control_auth.py").read_bytes())
        self.assertEqual(new_auth_bytes, mirror_auth.read_bytes())
        self.assertEqual(0o755, stat.S_IMODE(mirror_cgi.stat().st_mode))
        self.assertEqual(0o644, stat.S_IMODE(mirror_auth.stat().st_mode))
        self._assert_doctor_ok()

    def test_3_prelock_rejects_bad_syntax_py_cgi_sh_crlf_json_yaml_and_project_csv(self) -> None:
        bad_cases: list[tuple[str, bytes, str, str]] = [
            ("bad.py", b"def broken(:\n    pass\n", "ethernet/monitor/post-collect.py", "语法"),
            ("bad.cgi", b"#!/usr/bin/env python3\nif True\n", "monitor/manual-ztp-control.cgi", "语法"),
            ("bad_syntax.sh", b"#!/bin/bash\nif [ -f a ; then\necho hi\n", "ethernet/monitor/sw-info.sh", "bash -n|语法"),
            ("bad_crlf.sh", b"#!/bin/bash\r\necho crlf\r\n", "ethernet/monitor/sw-info.sh", "CRLF"),
            ("bad.json", b'{"schema_version": 1, "trailing": }\n', "infra/dependencies.json", "JSON"),
            ("bad.yaml", b"version: [1, 2\n", "ztp/config/cumulus/default.yaml", "YAML"),
            ("bad_proj.csv", b"hostname,type\nleaf-99,eth\n", "DAY0-Prepare/2099-example-site/02-devices_config.csv", "禁止通过 hotfix.py 替换项目数据输入文件"),
        ]

        with mock.patch.object(
            deployment_lock,
            "deployment_lock",
            side_effect=AssertionError("pre-lock validation must reject BEFORE acquiring deployment_lock"),
        ):
            for fname, bad_bytes, target_rel, expected_re in bad_cases:
                with self.subTest(case=fname):
                    src = self.stage / fname
                    src.write_bytes(bad_bytes)
                    orig_target_bytes = (self.http_root / target_rel).read_bytes()
                    err = io.StringIO()
                    with redirect_stdout(io.StringIO()), redirect_stderr(err):
                        rc = HOTFIX_MOD.main(
                            ["-y", f"{src}:{target_rel}"],
                            http_root=self.http_root,
                            state_root=self.state_root,
                        )
                    self.assertEqual(1, rc)
                    self.assertRegex(err.getvalue(), expected_re)
                    self.assertEqual(orig_target_bytes, (self.http_root / target_rel).read_bytes())

    def test_4_pin_integrity_guard_prelock_blocks_partial_and_accepts_complete_batches_without_false_cgi_reject(self) -> None:
        new_core = self.stage / "control_auth_only.py"
        new_core.write_bytes(b"# solo core edit\n")
        new_helper = self.stage / "control-auth_only.py"
        new_helper.write_bytes(b"#!/usr/bin/env python3\n# solo helper edit\n")
        new_bp = self.stage / "_bounded_process_only.py"
        new_bp.write_bytes(b"# solo bounded_process edit\n")

        # 1) Single-file edits to `control_auth.py`, `control-auth.py`, or `_bounded_process.py` are blocked BEFORE lock!
        with mock.patch.object(
            deployment_lock,
            "deployment_lock",
            side_effect=AssertionError("Pin-Integrity Guard must block BEFORE acquiring deployment_lock"),
        ):
            for spec in (
                f"{new_core}:tools/control_auth.py",
                f"{new_helper}:tools/control-auth.py",
                f"{new_bp}:ztp/tools/_bounded_process.py",
            ):
                err = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(err):
                    rc = HOTFIX_MOD.main(
                        ["-y", spec],
                        http_root=self.http_root,
                        state_root=self.state_root,
                        host_mirror_map={},
                    )
                self.assertEqual(1, rc)
                self.assertIn("Pin-Integrity", err.getvalue())

        # 2) `manual-ztp-control.cgi` & `switch-collection-control.cgi` (no pin constants) are NOT falsely rejected!
        man_v2 = self.stage / "man-cgi-v2.cgi"
        man_v2.write_bytes(b"#!/usr/bin/env python3\n# manual-ztp-control v2\n")
        coll_v2 = self.stage / "coll-cgi-v2.cgi"
        coll_v2.write_bytes(b"#!/usr/bin/env python3\n# switch-collection-control v2\n")
        with redirect_stdout(io.StringIO()):
            rc_cgis = HOTFIX_MOD.main(
                [
                    "-y",
                    f"{man_v2}:monitor/manual-ztp-control.cgi",
                    f"{coll_v2}:monitor/switch-collection-control.cgi",
                ],
                http_root=self.http_root,
                state_root=self.state_root,
                host_mirror_map={},
            )
        self.assertEqual(0, rc_cgis)

        # 3) Complete batch for `tools/control-auth.py` + 4 anchor holders succeeds (even with those 2 CGIs present!)
        helper_sha = hashlib.sha256(new_helper.read_bytes()).hexdigest()
        core_sha = hashlib.sha256((self.http_root / "tools/control_auth.py").read_bytes()).hexdigest()
        h_load = self.stage / "11-load-h.py"
        h_load.write_text(f'CONTROL_AUTH_SOURCE_SHA256 = "{helper_sha}"\nCONTROL_AUTH_CORE_SOURCE_SHA256 = "{core_sha}"\n', encoding="utf-8")
        h_setup = self.stage / "infra-setup-h.py"
        h_setup.write_text(f'CONTROL_AUTH_SOURCE_SHA256 = "{helper_sha}"\nCONTROL_AUTH_CORE_SOURCE_SHA256 = "{core_sha}"\n', encoding="utf-8")
        h_td = self.stage / "infra-teardown-h.sh"
        h_td.write_text(f'#!/bin/bash\ncontrol_auth_helper_sha256="{helper_sha}"\ncontrol_auth_core_sha256="{core_sha}"\n', encoding="utf-8")
        h_zcgi = self.stage / "ztp-mon-h.cgi"
        h_zcgi.write_text(f'#!/usr/bin/env python3\nCONTROL_AUTH_HELPER_SHA256 = "{helper_sha}"\nCONTROL_AUTH_CORE_SHA256 = "{core_sha}"\n', encoding="utf-8")

        with redirect_stdout(io.StringIO()):
            rc_helper_ok = HOTFIX_MOD.main(
                [
                    "-y",
                    f"{new_helper}:tools/control-auth.py",
                    f"{h_load}:DAY0-Prepare/11-load.py",
                    f"{h_setup}:infra/infra-setup.py",
                    f"{h_td}:infra/infra-teardown.sh",
                    f"{h_zcgi}:monitor/ztp-monitor-control.cgi",
                ],
                http_root=self.http_root,
                state_root=self.state_root,
                host_mirror_map={},
            )
        self.assertEqual(0, rc_helper_ok)

        # 4) Complete batch for `ztp/tools/_bounded_process.py` + `ztp/backup/yaml-collect.py` succeeds!
        bp_sha = hashlib.sha256(new_bp.read_bytes()).hexdigest()
        bpl_sha = hashlib.sha256((self.http_root / "ztp/tools/_bounded_process_launcher.py").read_bytes()).hexdigest()
        yc_new = self.stage / "yaml-collect-new.py"
        yc_new.write_text(
            "#!/usr/bin/env python3\n"
            "_BOUNDED_SOURCE_SHA256 = {\n"
            f'    "_bounded_process.py": "{bp_sha}",\n'
            f'    "_bounded_process_launcher.py": "{bpl_sha}",\n'
            "}\n",
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()):
            rc_bp_ok = HOTFIX_MOD.main(
                [
                    "-y",
                    f"{new_bp}:ztp/tools/_bounded_process.py",
                    f"{yc_new}:ztp/backup/yaml-collect.py",
                ],
                http_root=self.http_root,
                state_root=self.state_root,
                host_mirror_map={},
            )
        self.assertEqual(0, rc_bp_ok)

    def test_5_tier2_resident_deps_one_to_many_scheduled_idle_vs_ufm_slow_running_and_ram_password(self) -> None:
        status_dir = self.http_root / "monitor/status"
        (status_dir / "manual-ztp.request.json").write_text(json.dumps({"requests": []}), encoding="utf-8")
        (status_dir / "manual-ztp.status.json").write_text(
            json.dumps({"updated_at": "2026-12-25T06:00:00Z", "devices": {}}), encoding="utf-8",
        )
        (status_dir / "switch-collection.request").write_text("idle\n", encoding="utf-8")
        (status_dir / "switch-collection.status.json").write_text(json.dumps({"state": "idle"}), encoding="utf-8")
        (status_dir / "yaml-backup.status.json").write_text(json.dumps({"state": "idle"}), encoding="utf-8")

        def write_auto_sched(*, ufm_status: str = "idle", has_pw: bool = False) -> None:
            doc = {
                "schema_version": 1,
                "categories": {
                    "link": {
                        "status": "Scheduled",
                        "in_flight_run_id": None,
                        "ufm_slow": {"status": ufm_status},
                    },
                    "device": {
                        "status": "Scheduled",
                        "in_flight_run_id": None,
                    },
                    "config": {
                        "status": "Scheduled",
                        "in_flight_run_id": None,
                        "credentials": {
                            "eth": {"has_password": has_pw},
                            "ib": {"has_password": False},
                            "nvl": {"has_password": False},
                        },
                    },
                },
            }
            (status_dir / "auto-schedule.status.json").write_text(json.dumps(doc), encoding="utf-8")

        restarted_units: list[str] = []

        def fake_runner(cmd, **_kw):
            argv = [str(x) for x in cmd]
            if argv[:2] == ["systemctl", "is-active"]:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[:2] == ["systemctl", "restart"]:
                restarted_units.append(argv[2])
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        # Case A: Idle `Scheduled` across 1-to-many `tools/fs_atomic.py` restarts ALL 3 dependent services!
        write_auto_sched(ufm_status="idle", has_pw=False)
        fs_v2 = self.stage / "fs_atomic_v2.py"
        fs_v2.write_text("# fs_atomic v2\n", encoding="utf-8")
        with mock.patch.object(HOTFIX_MOD.time, "time", return_value=1798178500.0), redirect_stdout(io.StringIO()):
            rc_a = HOTFIX_MOD.main(
                ["-y", f"{fs_v2}:tools/fs_atomic.py"],
                http_root=self.http_root,
                state_root=self.state_root,
                command_runner=fake_runner,
            )
        self.assertEqual(0, rc_a)
        self.assertEqual(
            [
                "http-ztp-collection-worker.service",
                "http-ztp-manual-worker.service",
                "http-ztp-monitor.service",
            ],
            restarted_units,
        )

        # Case B: `ufm_slow.status == "running"` (without `--force-restart`) defers `switch-collection-worker` as `[等待重启]`
        restarted_units.clear()
        write_auto_sched(ufm_status="running", has_pw=False)
        fs_v3 = self.stage / "fs_atomic_v3.py"
        fs_v3.write_text("# fs_atomic v3\n", encoding="utf-8")
        out_b = io.StringIO()
        with mock.patch.object(HOTFIX_MOD.time, "time", return_value=1798178500.0), redirect_stdout(out_b):
            rc_b = HOTFIX_MOD.main(
                ["-y", f"{fs_v3}:tools/fs_atomic.py"],
                http_root=self.http_root,
                state_root=self.state_root,
                command_runner=fake_runner,
            )
        self.assertEqual(0, rc_b)
        self.assertIn("[等待重启] switch-collection-worker", out_b.getvalue())
        self.assertIn("ufm_slow:running", out_b.getvalue())
        self.assertNotIn("http-ztp-collection-worker.service", restarted_units)
        self.assertIn("http-ztp-manual-worker.service", restarted_units)
        self.assertIn("http-ztp-monitor.service", restarted_units)

        # Case C: `has_password == True` (without `--force-restart`) defers `switch-collection-worker` as `[等待重启]`
        restarted_units.clear()
        write_auto_sched(ufm_status="idle", has_pw=True)
        fs_v4 = self.stage / "fs_atomic_v4.py"
        fs_v4.write_text("# fs_atomic v4\n", encoding="utf-8")
        out_c = io.StringIO()
        with mock.patch.object(HOTFIX_MOD.time, "time", return_value=1798178500.0), redirect_stdout(out_c):
            rc_c = HOTFIX_MOD.main(
                ["-y", f"{fs_v4}:tools/fs_atomic.py"],
                http_root=self.http_root,
                state_root=self.state_root,
                command_runner=fake_runner,
            )
        self.assertEqual(0, rc_c)
        self.assertIn("[等待重启] switch-collection-worker", out_c.getvalue())
        self.assertIn("内存备份口令", out_c.getvalue())
        self.assertNotIn("http-ztp-collection-worker.service", restarted_units)

    def test_6_tier1b_monitor_template_no_p2p_convert_hint_and_dry_run_zero_lock_zero_write(self) -> None:
        tpl_v2 = self.stage / "dashboard_v2.html"
        tpl_v2.write_text("<html>v2</html>\n", encoding="utf-8")
        snap_before = _snapshot_tree_bytes(self.http_root)

        # 1) `--dry-run` acquires zero lock and writes zero files
        out_dry = io.StringIO()
        with mock.patch.object(
            deployment_lock,
            "deployment_lock",
            side_effect=AssertionError("--dry-run must never acquire deployment_lock"),
        ), redirect_stdout(out_dry):
            rc_dry = HOTFIX_MOD.main(
                ["--dry-run", "--json", f"{tpl_v2}:monitor/templates/dashboard.html"],
                http_root=self.http_root,
                state_root=self.state_root,
            )
        self.assertEqual(0, rc_dry)
        dry_doc = json.loads(out_dry.getvalue())
        self.assertTrue(dry_doc["dry_run"])
        self.assertEqual(snap_before, _snapshot_tree_bytes(self.http_root))
        self.assertFalse((self.state_root / "hotfix-backup").exists())
        self.assertFalse((self.http_root / ".deployment.lock").exists())

        # 2) Forward apply on `monitor/templates/*` emits `--no-p2p-convert` refresh hint
        out_apply = io.StringIO()
        with redirect_stdout(out_apply):
            rc_apply = HOTFIX_MOD.main(
                ["-y", f"{tpl_v2}:monitor/templates/dashboard.html"],
                http_root=self.http_root,
                state_root=self.state_root,
            )
        self.assertEqual(0, rc_apply)
        self.assertIn("python3 -B monitor/generate-monitor-html.py --no-p2p-convert", out_apply.getvalue())

    def test_7_list_json_and_rollback_order_guard_no_nested_rollback_backup_hash_check_and_doctor_ok(self) -> None:
        self._assert_doctor_ok()

        target = self.http_root / "ethernet/monitor/post-collect.py"
        v1_bytes = target.read_bytes()
        v2_src = self.stage / "post_v2.py"
        v2_src.write_bytes(b"#!/usr/bin/env python3\nVERSION = 2\n")
        v3_src = self.stage / "post_v3.py"
        v3_src.write_bytes(b"#!/usr/bin/env python3\nVERSION = 3\n")

        # Apply Batch 1 (v1 -> v2) and Batch 2 (v2 -> v3)
        for src in (v2_src, v3_src):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    0,
                    HOTFIX_MOD.main(
                        ["-y", f"{src}:ethernet/monitor/post-collect.py"],
                        http_root=self.http_root,
                        state_root=self.state_root,
                    ),
                )
        self.assertEqual(v3_src.read_bytes(), target.read_bytes())
        self._assert_doctor_ok()

        # `--list --json` reports both batches
        out_list = io.StringIO()
        with redirect_stdout(out_list):
            self.assertEqual(0, HOTFIX_MOD.main(["--list", "--json"], http_root=self.http_root, state_root=self.state_root))
        list_doc = json.loads(out_list.getvalue())
        self.assertEqual(2, len(list_doc["batches"]))
        b1_id = list_doc["batches"][0]["batch_id"]
        b2_id = list_doc["batches"][1]["batch_id"]

        # Guard 1: Out-of-order rollback (`b1_id` while live file is at `b2_id`'s `v3`) rejected!
        err_oo = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err_oo):
            rc_oo = HOTFIX_MOD.main(
                ["--rollback", b1_id, "-y"],
                http_root=self.http_root,
                state_root=self.state_root,
            )
        self.assertEqual(1, rc_oo)
        self.assertIn("实时哈希与该批次替换后版本不符", err_oo.getvalue())
        self.assertEqual(v3_src.read_bytes(), target.read_bytes())

        # Guard 2: Tampered backup `old_sha256` rejected!
        b2_bak_file = self.state_root / "hotfix-backup" / b2_id / "files/ethernet/monitor/post-collect.py"
        valid_b2_bak = b2_bak_file.read_bytes()
        os.chmod(b2_bak_file, 0o600)
        b2_bak_file.write_bytes(b"#!/usr/bin/env python3\nTAMPERED = True\n")
        err_tamper = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err_tamper):
            rc_tamper = HOTFIX_MOD.main(
                ["--rollback", b2_id, "-y"],
                http_root=self.http_root,
                state_root=self.state_root,
            )
        self.assertEqual(1, rc_tamper)
        self.assertIn("备份文件哈希被篡改或不匹配", err_tamper.getvalue())
        self.assertEqual(v3_src.read_bytes(), target.read_bytes())
        b2_bak_file.write_bytes(valid_b2_bak)

        # Valid `--rollback latest -y` rolls back Batch 2 (`v3 -> v2`)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(
                0,
                HOTFIX_MOD.main(["--rollback", "latest", "-y"], http_root=self.http_root, state_root=self.state_root),
            )
        self.assertEqual(v2_src.read_bytes(), target.read_bytes())
        self._assert_doctor_ok()

        # Inspect updated `--list --json` to get the rollback batch ID (`kind == "rollback"`)
        out_list2 = io.StringIO()
        with redirect_stdout(out_list2):
            self.assertEqual(0, HOTFIX_MOD.main(["--list", "--json"], http_root=self.http_root, state_root=self.state_root))
        batches2 = json.loads(out_list2.getvalue())["batches"]
        self.assertEqual(3, len(batches2))
        rb_batch = batches2[-1]
        self.assertEqual("rollback", rb_batch["kind"])
        self.assertEqual(b2_id, rb_batch["rollback_of"])
        self.assertEqual(rb_batch["batch_id"], batches2[1]["reverted_by_batch"])

        # Guard 3: Anti-nested rollback on `kind == "rollback"` AND duplicate rollback on `b2_id` both rejected!
        for forbidden_id, expected_msg in (
            (rb_batch["batch_id"], "仅支持对正向 apply 批次执行回滚"),
            (b2_id, "已由批次"),
        ):
            err_fb = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err_fb):
                rc_fb = HOTFIX_MOD.main(
                    ["--rollback", str(forbidden_id), "-y"],
                    http_root=self.http_root,
                    state_root=self.state_root,
                )
            self.assertEqual(1, rc_fb)
            self.assertIn(expected_msg, err_fb.getvalue())

        # Subsequent `--rollback latest -y` automatically skips `rb_batch` & `b2_id` and rolls back `b1_id` (`v2 -> v1`)!
        with redirect_stdout(io.StringIO()):
            self.assertEqual(
                0,
                HOTFIX_MOD.main(["--rollback", "latest", "-y"], http_root=self.http_root, state_root=self.state_root),
            )
        self.assertEqual(v1_bytes, target.read_bytes())
        self._assert_doctor_ok()


class YamlCollectMidflightIdentityRecheckTests(unittest.TestCase):
    """`yaml-collect.py` secondary `(sn, eth0_mac, eth1_mac)` check before writing/publishing `startup.yaml`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_safe_owned_temp_root(), prefix="r25-yc-id-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        os.chmod(self.base, 0o700)
        exec_trace.reset_trace_for_testing()
        self.addCleanup(exec_trace.reset_trace_for_testing)

    def test_mid_backup_identity_swap_isolates_old_yaml_with_identity_changed_during_backup_while_publishing_unchanged(self) -> None:
        http_root = self.base / "http"
        proj = http_root / "DAY0-Prepare/pure-mon-site"
        script_dir = http_root / "ztp/backup"
        backup_root = proj / "99-output-ztp/yaml-backup"
        for d in (proj, script_dir, backup_root):
            d.mkdir(parents=True, mode=0o700)
            os.chmod(d, 0o700)

        csv_path = proj / "02-devices_config.csv"
        csv_path.write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,sn\n"
            "leaf01,eth,NA,192.0.2.11,24,192.0.2.254,02:00:00:00:00:11,OLD_SN_001\n"
            "leaf02,eth,NA,192.0.2.12,24,192.0.2.254,02:00:00:00:00:22,STAY_SN_002\n",
            encoding="utf-8",
        )
        (script_dir / "02-devices_config.csv").symlink_to(csv_path)
        (script_dir / "yaml-backup").symlink_to(backup_root)

        def fake_ssh(_user, _pw, ip, cmd, **_kw):
            is_leaf01 = ip == "192.0.2.11"
            if cmd.startswith("hostname"):
                return ("leaf01\n" if is_leaf01 else "leaf02\n", "", 0)
            if "eth0/address" in cmd:
                return ("02:00:00:00:00:11\n" if is_leaf01 else "02:00:00:00:00:22\n", "", 0)
            if cmd == YAML_COLLECT_MOD.SN_CMD:
                return ("OLD_SN_001\n" if is_leaf01 else "STAY_SN_002\n", "", 0)
            if cmd.startswith("sudo "):
                if is_leaf01:
                    # Simulate operator replacing `leaf01` MAC+SN in `02-devices_config.csv` mid-collection!
                    csv_path.write_text(
                        "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,sn\n"
                        "leaf01,eth,NA,192.0.2.11,24,192.0.2.254,02:00:00:00:00:99,NEW_SN_999\n"
                        "leaf02,eth,NA,192.0.2.12,24,192.0.2.254,02:00:00:00:00:22,STAY_SN_002\n",
                        encoding="utf-8",
                    )
                    return ("- set:\n    system:\n      hostname: leaf01-old-hw\n", "", 0)
                return ("- set:\n    system:\n      hostname: leaf02\n", "", 0)
            return ("__HTTP_NET_META_BEGIN__\n__HTTP_NET_META_END__\n", "", 0)

        out_buf = io.StringIO()
        with (
            mock.patch.object(YAML_COLLECT_MOD, "HTTP_ROOT", str(http_root)),
            mock.patch.object(YAML_COLLECT_MOD, "SCRIPT_DIR", str(script_dir)),
            mock.patch.object(YAML_COLLECT_MOD, "_ssh", side_effect=fake_ssh),
            mock.patch.object(YAML_COLLECT_MOD, "_resolve_backup_passwords", return_value=(None, "", "")),
            mock.patch.object(sys, "argv", ["yaml-collect.py", "-y", "--prod"]),
            redirect_stdout(out_buf),
        ):
            YAML_COLLECT_MOD.main()

        stdout_txt = out_buf.getvalue()
        marker_lines = [
            ln[len("[HTTP_ZTP_TASK_RESULT] "):]
            for ln in stdout_txt.splitlines()
            if ln.startswith("[HTTP_ZTP_TASK_RESULT] ")
        ]
        self.assertEqual(1, len(marker_lines), stdout_txt)
        task_res = json.loads(marker_lines[0])
        self.assertEqual("partial", task_res["state"])
        self.assertEqual(2, task_res["planned"])
        self.assertEqual(1, task_res["succeeded"])
        self.assertEqual(1, task_res["failed_count"])
        self.assertEqual(
            [{"hostname": "leaf01", "operation": "yaml_backup", "reason": "identity_changed_during_backup"}],
            task_res["failed_devices"],
        )

        published_batches = [p for p in backup_root.iterdir() if p.is_dir() and not p.name.startswith(".")]
        self.assertEqual(1, len(published_batches))
        batch_dir = published_batches[0]
        self.assertTrue((batch_dir / "eth/leaf02.yaml").is_file())
        self.assertFalse((batch_dir / "eth/leaf01.yaml").exists())

        # Also test late swap AFTER `leaf01` finished staging `.partial-*/eth/leaf01.yaml` (while `leaf02` is still running)
        backup_root_late = proj / "99-output-ztp/yaml-backup-late"
        backup_root_late.mkdir(parents=True, mode=0o700)
        os.chmod(backup_root_late, 0o700)
        (script_dir / "yaml-backup").unlink()
        (script_dir / "yaml-backup").symlink_to(backup_root_late)
        csv_path.write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,sn\n"
            "leaf01,eth,NA,192.0.2.11,24,192.0.2.254,02:00:00:00:00:11,OLD_SN_001\n"
            "leaf02,eth,NA,192.0.2.12,24,192.0.2.254,02:00:00:00:00:22,STAY_SN_002\n",
            encoding="utf-8",
        )

        def fake_ssh_late(_user, _pw, ip, cmd, **_kw):
            is_leaf01 = ip == "192.0.2.11"
            if cmd.startswith("hostname"):
                return ("leaf01\n" if is_leaf01 else "leaf02\n", "", 0)
            if "eth0/address" in cmd:
                return ("02:00:00:00:00:11\n" if is_leaf01 else "02:00:00:00:00:22\n", "", 0)
            if cmd == YAML_COLLECT_MOD.SN_CMD:
                return ("OLD_SN_001\n" if is_leaf01 else "STAY_SN_002\n", "", 0)
            if cmd.startswith("sudo "):
                if not is_leaf01:
                    # `leaf01` already finished when `max_workers=1`; swap `leaf01` in CSV while `leaf02` runs!
                    csv_path.write_text(
                        "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,sn\n"
                        "leaf01,eth,NA,192.0.2.11,24,192.0.2.254,02:00:00:00:00:88,NEW_SN_888\n"
                        "leaf02,eth,NA,192.0.2.12,24,192.0.2.254,02:00:00:00:00:22,STAY_SN_002\n",
                        encoding="utf-8",
                    )
                    return ("- set:\n    system:\n      hostname: leaf02\n", "", 0)
                return ("- set:\n    system:\n      hostname: leaf01-old-hw\n", "", 0)
            return ("__HTTP_NET_META_BEGIN__\n__HTTP_NET_META_END__\n", "", 0)

        out_late = io.StringIO()
        with (
            mock.patch.object(YAML_COLLECT_MOD, "HTTP_ROOT", str(http_root)),
            mock.patch.object(YAML_COLLECT_MOD, "SCRIPT_DIR", str(script_dir)),
            mock.patch.object(YAML_COLLECT_MOD, "_ssh", side_effect=fake_ssh_late),
            mock.patch.object(YAML_COLLECT_MOD, "_resolve_backup_passwords", return_value=(None, "", "")),
            mock.patch.object(YAML_COLLECT_MOD, "_resolve_backup_max_workers", return_value=1),
            mock.patch.object(sys, "argv", ["yaml-collect.py", "-y", "--prod"]),
            redirect_stdout(out_late),
        ):
            YAML_COLLECT_MOD.main()

        late_markers = [
            ln[len("[HTTP_ZTP_TASK_RESULT] "):]
            for ln in out_late.getvalue().splitlines()
            if ln.startswith("[HTTP_ZTP_TASK_RESULT] ")
        ]
        self.assertEqual(1, len(late_markers))
        late_res = json.loads(late_markers[0])
        self.assertEqual("partial", late_res["state"])
        self.assertEqual(
            [{"hostname": "leaf01", "operation": "yaml_backup", "reason": "identity_changed_during_backup"}],
            late_res["failed_devices"],
        )
        late_batches = [p for p in backup_root_late.iterdir() if p.is_dir() and not p.name.startswith(".")]
        self.assertEqual(1, len(late_batches))
        self.assertTrue((late_batches[0] / "eth/leaf02.yaml").is_file())
        self.assertFalse((late_batches[0] / "eth/leaf01.yaml").exists())


class UpgradeYamlSecretSanitizationTests(unittest.TestCase):
    """`R26-07a` (`AG-02-YAML-SECRET-SANITIZE`): `upgrade.py --json` never echoes malformed YAML secret lines."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_safe_owned_temp_root(), prefix="r26-07a-yaml-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        os.chmod(self.base, 0o700)
        try:
            os.chown(self.base, -1, os.getgid())
        except OSError:
            pass
        exec_trace.reset_trace_for_testing()
        self.addCleanup(exec_trace.reset_trace_for_testing)

    def test_r26_07a_upgrade_json_yaml_syntax_error_sanitizes_secrets_in_stdout_stderr_and_trace(self) -> None:
        import secrets
        marker = "SYNTHETIC_" + secrets.token_hex(12)
        cases = (
            (
                "broken_colon_snippet",
                marker,
                f'schema_version: 2\ncommon:\n  password: {json.dumps(marker)}: broken_colon\n',
            ),
            (
                "undefined_alias_token",
                "CANARY_ALIAS_SECRET_882716",
                "schema_version: 2\ncommon:\n  password: *CANARY_ALIAS_SECRET_882716\n",
            ),
            (
                "unknown_tag_token",
                "CANARY_TAG_SECRET_771625",
                'schema_version: 2\ncommon:\n  password: !CANARY_TAG_SECRET_771625 "CANARY_TAG_SECRET_771625"\n',
            ),
        )
        upgrade_script = ROOT / "infiniband/bringup/xdr-upgrade/upgrade.py"
        for label, canary, bad_yaml in cases:
            with self.subTest(case=label):
                proj = self.base / f"proj-{label}"
                shutil.copytree(ROOT / "DAY0-Prepare/template", proj)
                os.chmod(proj, 0o700)
                (proj / "01-global.yaml").write_text(bad_yaml, encoding="utf-8")

                env = dict(os.environ, HTTP_TRACE="light", PYTHONDONTWRITEBYTECODE="1")
                upg = subprocess.run(
                    [sys.executable, "-B", str(upgrade_script), "--project-dir", str(proj), "--plan", "--os", "--json"],
                    cwd=str(ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    preexec_fn=lambda: os.umask(0o077),
                    timeout=30,
                )
                self.assertNotEqual(0, upg.returncode)
                self.assertNotIn(canary, upg.stdout or "")
                self.assertNotIn(canary, upg.stderr or "")

                parsed = json.loads(upg.stdout)
                self.assertIsInstance(parsed, dict)
                self.assertIs(False, parsed.get("ok"))
                self.assertIn("01-global.yaml", str(parsed.get("error") or ""))
                self.assertRegex(str(parsed.get("error") or ""), r"line \d+, column \d+")

                tdir = proj / "99-output-trace"
                if tdir.is_dir():
                    for tfp in tdir.rglob("*"):
                        if tfp.is_file():
                            self.assertNotIn(canary, tfp.read_text(encoding="utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main()
