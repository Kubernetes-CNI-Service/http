#!/usr/bin/env python3
"""`v3.1.23` `CSV-EXT-ANY` (`WT-23-1H`) direct & multi-script workflow tests.

Verifies `02-devices_config.csv` native support for registered extension columns
(`sn`, `config_method`, and custom declarative extensions) at ANY non-ambiguous
column position (including the new default Column 2 `hostname,sn,type,template,...`),
while preserving 100% backward compatibility with legacy 12-col headers and
trailing `...,sn`, rejecting duplicate or group-splitting extension columns, and
exercising all downstream readers end-to-end.
"""

from __future__ import annotations

import base64
from contextlib import redirect_stderr, redirect_stdout
import csv
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from types import MappingProxyType
import unittest
from unittest import mock

import openpyxl
import yaml


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

from tools import devices_csv, project_contract  # noqa: E402


EXPECTED_TEMPLATE_HEADER = (
    "hostname,sn,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,"
    "eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,"
    "vlan_id,svi_ip,netmask,vlan_ports,"
    "vlan_id,svi_ip,netmask,vlan_ports,"
    "bgp_asn,bgp_ports,bond_ports,bond_type,bond_mac,peerlink_ports,vrl,"
    "evpn_vrf,evpn_l3vni,evpn_l3vlan,dhcp_relay,evpn_l2vni,evpn_l2vlan,svi_ip,netmask,vlan_ports,"
    "evpn_vrf,evpn_l3vni,evpn_l3vlan,dhcp_relay,evpn_l2vni,evpn_l2vlan,svi_ip,netmask,vlan_ports,"
    "evpn_vrf,evpn_l3vni,evpn_l3vlan,dhcp_relay,evpn_l2vni,evpn_l2vlan,svi_ip,netmask,vlan_ports,"
    "evpn_vrf,evpn_l3vni,evpn_l3vlan,dhcp_relay,evpn_l2vni,evpn_l2vlan,svi_ip,netmask,vlan_ports"
)


def _owned_temp_root() -> Path:
    base_str = os.environ.get("HTTP_TEST_OWNED_ROOT") or tempfile.gettempdir()
    base = Path(base_str).resolve()
    root = base / f"http-v3123-csv-ext-any-{os.getuid()}-{os.getpid()}"
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    return root


def _load_script(module_name: str, rel_path: str):
    target = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(module_name, target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _public_key_line(seed: int, comment: str) -> str:
    wire = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + bytes([seed % 251]) * 32
    return "ssh-ed25519 " + base64.b64encode(wire).decode("ascii") + f" {comment}\n"


def _bare_v2_header(*, vlan_groups: int = 2, evpn_groups: int = 4) -> list[str]:
    return (
        list(project_contract.DEVICE_BASE_COLUMNS)
        + list(project_contract.DEVICE_V2_VLAN_COLUMNS) * vlan_groups
        + list(project_contract.DEVICE_FIXED_COLUMNS)
        + list(project_contract.DEVICE_V2_EVPN_COLUMNS) * evpn_groups
    )


def _populate_row_by_layout(
    header: list[str],
    *,
    schema_version: int = 2,
    base: dict[str, str],
    vlan1: tuple[str, str, str, str] | None = None,
    fixed: dict[str, str] | None = None,
    evpn1: tuple[str, ...] | None = None,
    extensions: dict[str, str] | None = None,
) -> list[str]:
    layout = project_contract.parse_device_csv_layout(header, schema_version)
    row = [""] * len(header)
    for key, val in base.items():
        row[layout.base_indices[key]] = val
    if vlan1 is not None and layout.vlan_group_starts:
        vstart = layout.vlan_group_starts[0]
        row[vstart : vstart + 4] = list(vlan1)
    if fixed:
        fidx = layout.fixed_indices
        for key, val in fixed.items():
            row[fidx[key]] = val
    if evpn1 is not None and layout.evpn_group_starts:
        estart = layout.evpn_group_starts[0]
        row[estart : estart + len(evpn1)] = list(evpn1)
    if extensions:
        for key, val in extensions.items():
            if key in layout.extension_indices:
                row[layout.extension_indices[key]] = val
    return row


class CsvExtAnyColumnLayoutAndReaderTests(unittest.TestCase):
    """Direct tests for `project_contract.parse_device_csv_layout` and `devices_csv`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="direct-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_shipped_template_header_places_sn_at_column_2(self) -> None:
        tpl_path = ROOT / "DAY0-Prepare/template/02-devices_config.csv"
        lines = tpl_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(1, len(lines))
        self.assertEqual(EXPECTED_TEMPLATE_HEADER, lines[0])
        cols = lines[0].split(",")
        self.assertEqual(64, len(cols))
        self.assertEqual("hostname", cols[0])
        self.assertEqual("sn", cols[1])
        self.assertEqual("type", cols[2])
        self.assertEqual("vlan_ports", cols[-1])

        layout = project_contract.parse_device_csv_layout(cols, 2)
        self.assertEqual(1, layout.sn_index)
        self.assertIsNone(layout.config_method_index)
        self.assertEqual({"sn": 1}, dict(layout.extension_indices))
        self.assertEqual(
            {
                "hostname": 0,
                "type": 2,
                "template": 3,
                "eth0_ip": 4,
                "eth0_netmask": 5,
                "eth0_gw": 6,
                "eth0_mac": 7,
                "eth1_ip": 8,
                "eth1_netmask": 9,
                "eth1_gw": 10,
                "eth1_mac": 11,
                "lo_ip": 12,
            },
            dict(layout.base_indices),
        )
        self.assertEqual((13, 17), layout.vlan_group_starts)
        self.assertEqual(21, layout.fixed_start)
        self.assertEqual(
            {
                "bgp_asn": 21,
                "bgp_ports": 22,
                "bond_ports": 23,
                "bond_type": 24,
                "bond_mac": 25,
                "peerlink_ports": 26,
                "vrl": 27,
            },
            layout.fixed_indices,
        )
        self.assertEqual((28, 37, 46, 55), layout.evpn_group_starts)
        self.assertEqual(64, layout.metadata_start)

    def test_all_valid_extension_positions_and_projection_helpers(self) -> None:
        bare = _bare_v2_header(vlan_groups=1, evpn_groups=1)
        meta = list(project_contract.DEVICE_SOURCE_METADATA_COLUMNS)

        variants: dict[str, list[str]] = {
            "legacy_12col_no_ext": list(bare),
            "col2_sn": [bare[0], "sn", *bare[1:]],
            "middle_base_sn": [*bare[:2], "sn", *bare[2:]],
            "after_vlan_sn": [*bare[:16], "sn", *bare[16:]],
            "inside_fixed_sn": [*bare[:17], "sn", *bare[17:]],
            "tail_sn": [*bare, "sn"],
            "upfront_sn_and_method": [bare[0], "sn", "config_method", *bare[1:]],
            "split_sn_col2_method_tail_with_meta": [bare[0], "sn", *bare[1:], "config_method", *meta],
        }

        for label, hdr in variants.items():
            with self.subTest(variant=label):
                layout = project_contract.parse_device_csv_layout(hdr, 2)
                has_sn = "sn" in hdr
                has_cm = "config_method" in hdr
                has_meta = "source_yaml_b64" in hdr

                row = _populate_row_by_layout(
                    hdr,
                    base={
                        "hostname": "oob-leaf-01",
                        "type": "eth",
                        "template": "oob-leaf",
                        "eth0_ip": "192.0.2.11",
                        "eth0_netmask": "24",
                        "eth0_gw": "192.0.2.1",
                        "eth0_mac": "02-00-00-00-00-11",
                        "eth1_ip": "198.51.100.11",
                        "eth1_netmask": "25",
                        "eth1_gw": "198.51.100.1",
                        "eth1_mac": "02:00:00:00:00:12",
                        "lo_ip": "203.0.113.11",
                    },
                    vlan1=("110", "192.0.2.129", "26", "swp1"),
                    fixed={"bgp_asn": "65001", "bgp_ports": "swp49", "vrl": "false"},
                    evpn1=("vrf_prod", "1001", "4001", "192.0.2.200", "2001", "210", "198.51.100.129", "27", "swp2"),
                    extensions={"sn": "mt2601eth001", "config_method": "ztp"},
                )
                if has_meta:
                    src_bytes = b"- set:\n    system:\n      hostname: oob-leaf-01\n"
                    b64 = "gzip+base64:" + base64.b64encode(gzip.compress(src_bytes)).decode("ascii")
                    sha = hashlib.sha256(src_bytes).hexdigest()
                    fsha = hashlib.sha256(
                        json.dumps(row[: layout.metadata_start], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    ).hexdigest()
                    row[layout.metadata_start : layout.metadata_start + 3] = [b64, sha, fsha]

                projected = project_contract.project_row_to_canonical_base(row, layout)
                self.assertEqual(
                    [
                        "oob-leaf-01", "eth", "oob-leaf", "192.0.2.11", "24", "192.0.2.1",
                        "02-00-00-00-00-11", "198.51.100.11", "25", "198.51.100.1",
                        "02:00:00:00:00:12", "203.0.113.11",
                    ],
                    projected,
                )
                self.assertEqual(layout.base_indices["eth0_ip"], layout.canonical_col_index("eth0_ip"))
                self.assertEqual(layout.fixed_indices["bgp_asn"], layout.canonical_col_index("bgp_asn"))

                buf = io.StringIO()
                writer = csv.writer(buf, lineterminator="\n")
                writer.writerow(hdr)
                writer.writerow(row)
                parsed = devices_csv.read_columns(buf.getvalue(), schema_version=2)
                self.assertEqual(1, len(parsed))
                rec = parsed[0]
                self.assertEqual("oob-leaf-01", rec.hostname)
                self.assertEqual("eth", rec.type)
                self.assertEqual("oob-leaf", rec.template)
                self.assertEqual("192.0.2.11", rec.eth0_ip)
                self.assertEqual("24", rec.eth0_netmask)
                self.assertEqual("192.0.2.1", rec.eth0_gw)
                self.assertEqual("02:00:00:00:00:11", rec.eth0_mac)
                self.assertEqual("198.51.100.11", rec.eth1_ip)
                self.assertEqual("25", rec.eth1_netmask)
                self.assertEqual("203.0.113.11", rec.lo_ip)
                self.assertEqual("65001", rec.bgp_asn)
                self.assertEqual("26", rec.vlan_groups[0]["netmask"])
                self.assertEqual("27", rec.evpn_groups[0]["netmask"])
                self.assertEqual("MT2601ETH001" if has_sn else "", rec.sn)
                self.assertEqual("ztp", rec.config_method)
                self.assertEqual("mac+sn" if has_sn else "mac", rec.identity_mode)
                if has_cm:
                    self.assertEqual(hdr.index("config_method"), layout.config_method_index)

    def test_schema_v1_and_minimal_headers_with_col2_sn_and_ufm_short_rows(self) -> None:
        # 1) Schema v1 with sn at column 2
        v1_hdr = (
            ["hostname", "sn", *project_contract.DEVICE_BASE_COLUMNS[1:]]
            + list(project_contract.DEVICE_V1_VLAN_COLUMNS)
            + list(project_contract.DEVICE_FIXED_COLUMNS)
            + list(project_contract.DEVICE_V1_EVPN_COLUMNS)
        )
        v1_layout = project_contract.parse_device_csv_layout(v1_hdr, 1)
        self.assertEqual(1, v1_layout.sn_index)
        self.assertEqual(4, v1_layout.base_indices["eth0_ip"])
        self.assertEqual((14,), v1_layout.vlan_group_starts)
        self.assertEqual(20, v1_layout.fixed_start)
        self.assertEqual((27,), v1_layout.evpn_group_starts)

        # 2) Minimal 7-col legacy vs 8-col Col-2 sn vs 73-col (5 EVPN groups) server_ufm rows
        csv_7col = (
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            "ufm-01,server_ufm,NA,192.0.2.41,24,192.0.2.1,02:00:00:00:00:41\n"
        )
        r7 = devices_csv.read_columns(csv_7col)
        self.assertEqual(("ufm-01", "server_ufm", "192.0.2.41", "24", "02:00:00:00:00:41", ""),
                         (r7[0].hostname, r7[0].type, r7[0].eth0_ip, r7[0].eth0_netmask, r7[0].eth0_mac, r7[0].sn))

        csv_8col = (
            "hostname,sn,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            "ufm-01,mt2601ufm001,server_ufm,NA,192.0.2.41,24,192.0.2.1,02:00:00:00:00:41\n"
            "ufm-02,,server_ufm,NA,192.0.2.42,24,192.0.2.1,02:00:00:00:00:42\n"
        )
        r8 = devices_csv.read_columns(csv_8col)
        self.assertEqual(("ufm-01", "MT2601UFM001", "mac+sn", "24"),
                         (r8[0].hostname, r8[0].sn, r8[0].identity_mode, r8[0].eth0_netmask))
        self.assertEqual(("ufm-02", "", "mac", "24"),
                         (r8[1].hostname, r8[1].sn, r8[1].identity_mode, r8[1].eth0_netmask))

        # 3) 73-column full v2 header (base 12 + sn 1 + 2 VLANs 8 + fixed 7 + 5 EVPNs 45 = 73 cols)
        hdr_73 = ["hostname", "sn", *_bare_v2_header(vlan_groups=2, evpn_groups=5)[1:]]
        self.assertEqual(73, len(hdr_73))
        short_8 = ["ufm-01", "MT2601UFM01", "server_ufm", "NA", "192.0.2.41", "24", "192.0.2.1", "02:00:00:00:00:41"]
        full_73 = short_8 + [""] * (73 - len(short_8))
        full_73[0] = "ufm-02"
        full_73[1] = ""
        full_73[4] = "192.0.2.42"
        full_73[7] = "02:00:00:00:00:42"
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(hdr_73)
        w.writerow(short_8)
        w.writerow(full_73)
        r73 = devices_csv.read_columns(buf.getvalue(), schema_version=2)
        self.assertEqual(2, len(r73))
        self.assertEqual(("ufm-01", "MT2601UFM01", "192.0.2.41", "24"),
                         (r73[0].hostname, r73[0].sn, r73[0].eth0_ip, r73[0].eth0_netmask))
        self.assertEqual(("ufm-02", "", "192.0.2.42", "24"),
                         (r73[1].hostname, r73[1].sn, r73[1].eth0_ip, r73[1].eth0_netmask))

    def test_rejects_duplicate_wedged_and_shifted_headers_or_rows(self) -> None:
        bare = _bare_v2_header(vlan_groups=1, evpn_groups=1)
        meta = list(project_contract.DEVICE_SOURCE_METADATA_COLUMNS)

        bad_headers: dict[str, list[str]] = {
            "duplicate_sn_front_and_tail": ["hostname", "sn", *bare[1:], "sn"],
            "duplicate_sn_adjacent": ["hostname", "sn", "sn", *bare[1:]],
            "duplicate_config_method": ["hostname", "config_method", *bare[1:], "config_method"],
            "sn_before_hostname": ["sn", *bare],
            "method_before_hostname": ["config_method", *bare],
            "wedged_eth0_ip_sn_netmask": [*bare[:4], "sn", *bare[4:]],
            "wedged_eth1_ip_sn_netmask": [*bare[:8], "sn", *bare[8:]],
            "wedged_inside_vlan_group_after_vlan_id": [*bare[:13], "sn", *bare[13:]],
            "wedged_inside_vlan_group_svi_netmask": [*bare[:14], "sn", *bare[14:]],
            "wedged_inside_evpn_group_start": [*bare[:24], "sn", *bare[24:]],
            "wedged_inside_evpn_group_svi_netmask": [*bare[:30], "sn", *bare[30:]],
            "sn_after_source_metadata": ["hostname", "sn", *bare[1:], *meta, "config_method"],
        }

        for label, bad_hdr in bad_headers.items():
            with self.subTest(bad_header=label):
                with self.assertRaises(ValueError):
                    project_contract.parse_device_csv_layout(bad_hdr, 2)
                buf = io.StringIO()
                csv.writer(buf, lineterminator="\n").writerow(bad_hdr)
                with self.assertRaises(ValueError):
                    devices_csv.read_columns(buf.getvalue(), schema_version=2)

        # Minimal header with sn wedged between eth0_ip and netmask must also fail closed
        bad_min = "hostname,type,template,eth0_ip,sn,netmask,eth0_gw,eth0_mac\nleaf-01,eth,oob-leaf,192.0.2.11,MT2601BAD01,24,192.0.2.1,02:00:00:00:00:11\n"
        with self.assertRaises(ValueError):
            devices_csv.read_columns(bad_min)

        # Source-metadata 3-col shift guard with sn at Column 2
        hdr_meta = ["hostname", "sn", *bare[1:], *meta]
        short_meta_row = ["leaf-01", "MT2601META01", "eth", "oob-leaf", "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11"]
        short_meta_row += [""] * (len(hdr_meta) - len(short_meta_row) - 4) + ["Z3ppcA==", "a" * 64, "b" * 64]
        self.assertEqual(len(hdr_meta) - 1, len(short_meta_row))
        buf_shift = io.StringIO()
        w_shift = csv.writer(buf_shift, lineterminator="\n")
        w_shift.writerow(hdr_meta)
        w_shift.writerow(short_meta_row)
        with self.assertRaisesRegex(ValueError, "source_yaml|source metadata|列数"):
            devices_csv.read_columns(buf_shift.getvalue(), schema_version=2)

        # Cross-row duplicate SN value when sn is at Column 2
        dup_col2 = (
            "hostname,sn,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            "leaf-01,mt2601dup99,eth,oob-leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11\n"
            "ufm-01,MT2601DUP99,server_ufm,NA,192.0.2.41,24,192.0.2.1,02:00:00:00:00:41\n"
        )
        with self.assertRaisesRegex(ValueError, "MT2601DUP99"):
            devices_csv.read_columns(dup_col2)


class CsvExtAnyColumnWorkflowTests(unittest.TestCase):
    """End-to-end multi-script workflows with `hostname,sn,type,...` and `hostname,sn,config_method,type,...`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.setup_mod = _load_script("v3123_ext_any_setup", "DAY0-Prepare/01-a-setup.py")
        cls.dhcp_mod = _load_script("v3123_ext_any_dhcp", "ztp/config/isc-dhcp-server/c1-generate_dhcp.py")
        cls.gen_mod = _load_script("v3123_ext_any_c2", "ztp/config/cumulus/template/90-c2-generate_configs.py")
        cls.pub_mod = _load_script("v3123_ext_any_pub", "ztp/config/cumulus/d-hostname2mac.py")
        cls.ufm_mod = _load_script("v3123_ext_any_ufm", "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py")
        cls.gate_mod = _load_script("v3123_ext_any_gate", "monitor/tools/switch_collection_gate.py")
        cls.feedback_mod = _load_script("v3123_ext_any_feedback", "ztp/optimize/feedback.py")
        cls.yaml_collect_mod = _load_script("v3123_ext_any_yaml_collect", "ztp/backup/yaml-collect.py")
        cls.load_mod = _load_script("v3123_ext_any_load", "DAY0-Prepare/11-load.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wf-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        os.chmod(self.root, 0o700)

    def _build_col2_project(self, proj: Path, *, include_config_method: bool = False) -> list[str]:
        proj.mkdir(parents=True, exist_ok=True)
        global_doc = yaml.safe_load((ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8"))
        global_doc["common"]["mgmt"]["http"]["address"] = "198.51.100.200"
        for item in global_doc["switches"]:
            if "eth" in item:
                item["eth"]["version"] = "5.16.4"
                item["eth"]["system"]["aaa"]["user"]["cumulus"]["hashed-password"] = "$6$fixture$safe-eth-hash"
                item["eth"].pop("vrl", None)
                item["eth"]["mlag"]["shared-addresses"] = [
                    {"bond-mac": "02:00:00:ff:01:ff", "anycast-ip": "203.0.113.250"},
                ]
            elif "ib" in item:
                item["ib"]["version"] = "25.02.5002"
                item["ib"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$fixture$safe-ib-hash"
            elif "nvl" in item:
                item["nvl"]["version"] = "25.02.1884"
                item["nvl"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$fixture$safe-nvl-hash"
        (proj / "01-global.yaml").write_text(yaml.safe_dump(global_doc, sort_keys=False), encoding="utf-8")

        (proj / "02-dhcp-subnet_config.csv").write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "oob-net,198.51.100.0,255.255.255.0,198.51.100.101,198.51.100.150,198.51.100.254,198.51.100.200,oob,yes\n",
            encoding="utf-8",
        )

        tpl_cols = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0].split(",")
        if include_config_method:
            header = [tpl_cols[0], "sn", "config_method", *tpl_cols[2:]]
        else:
            header = list(tpl_cols)

        border1 = _populate_row_by_layout(
            header,
            base={
                "hostname": "border-01",
                "type": "eth",
                "template": "border",
                "eth0_ip": "198.51.100.11",
                "eth0_netmask": "24",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:01:11",
                "eth1_ip": "NA",
                "eth1_netmask": "NA",
                "eth1_gw": "NA",
                "eth1_mac": "NA",
                "lo_ip": "203.0.113.11",
            },
            vlan1=("100", "192.0.2.2", "24", "bond1"),
            fixed={
                "bgp_asn": "65001",
                "bgp_ports": "swp51",
                "bond_ports": "bond1",
                "bond_type": "mlag",
                "bond_mac": "02:00:00:ff:01:ff",
                "peerlink_ports": "swp63s0/swp64s0",
                "vrl": "false",
            },
            evpn1=("vrf_tenant", "10100", "4010", "NA", "20100", "210", "192.0.2.130", "25", "bond1"),
            extensions={"sn": "MT2602ETH001", "config_method": "ztp"},
        )
        border2 = _populate_row_by_layout(
            header,
            base={
                "hostname": "border-02",
                "type": "eth",
                "template": "border",
                "eth0_ip": "198.51.100.12",
                "eth0_netmask": "24",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:01:12",
                "eth1_ip": "NA",
                "eth1_netmask": "NA",
                "eth1_gw": "NA",
                "eth1_mac": "NA",
                "lo_ip": "203.0.113.12",
            },
            vlan1=("100", "192.0.2.3", "24", "bond1"),
            fixed={
                "bgp_asn": "65001",
                "bgp_ports": "swp51",
                "bond_ports": "bond1",
                "bond_type": "mlag",
                "bond_mac": "02:00:00:ff:01:ff",
                "peerlink_ports": "swp63s0/swp64s0",
                "vrl": "false",
            },
            evpn1=("vrf_tenant", "10100", "4010", "NA", "20100", "210", "192.0.2.131", "25", "bond1"),
            extensions={"sn": "MT2602ETH002", "config_method": "ztp"},
        )
        ib_pure_sn = _populate_row_by_layout(
            header,
            base={
                "hostname": "ib-spine-01",
                "type": "ib",
                "template": "NA",
                "eth0_ip": "198.51.100.21",
                "eth0_netmask": "24",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "NA",
                "eth1_ip": "198.51.100.22",
                "eth1_netmask": "24",
                "eth1_gw": "198.51.100.254",
                "eth1_mac": "NA",
                "lo_ip": "NA",
            },
            extensions={"sn": "MT2602IB0001", "config_method": "ztp"},
        )
        nvl_dual = _populate_row_by_layout(
            header,
            base={
                "hostname": "nvsw-01",
                "type": "nvl",
                "template": "NA",
                "eth0_ip": "198.51.100.31",
                "eth0_netmask": "24",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:03:31",
                "eth1_ip": "198.51.100.32",
                "eth1_netmask": "24",
                "eth1_gw": "198.51.100.254",
                "eth1_mac": "02:00:00:00:03:32",
                "lo_ip": "NA",
            },
            extensions={"sn": "MT2602NVL001", "config_method": "ztp"},
        )
        jump_row = _populate_row_by_layout(
            header,
            base={
                "hostname": "oob-leaf-jump-01",
                "type": "eth_jump",
                "template": "NA",
                "eth0_ip": "198.51.100.51",
                "eth0_netmask": "24",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "02:00:00:00:05:51",
                "eth1_ip": "NA",
                "eth1_netmask": "NA",
                "eth1_gw": "NA",
                "eth1_mac": "NA",
                "lo_ip": "NA",
            },
            extensions={"sn": "MT2602JMP001", "config_method": ""},
        )
        # Short server_ufm row omitting trailing commas (8 cols when sn only, 9 cols when sn+config_method)
        if include_config_method:
            ufm_short = ["ufm-node-01", "MT2602UFM001", "", "server_ufm", "NA", "198.51.100.41", "24", "198.51.100.254", "02:00:00:00:04:41"]
        else:
            ufm_short = ["ufm-node-01", "MT2602UFM001", "server_ufm", "NA", "198.51.100.41", "24", "198.51.100.254", "02:00:00:00:04:41"]

        with (proj / "02-devices_config.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(header)
            for r in (border1, border2, ib_pure_sn, nvl_dual, jump_row, ufm_short):
                w.writerow(r)

        if not os.path.lexists(proj / "ib.csv"):
            (proj / "ib.csv").symlink_to("02-devices_config.csv")
        (proj / "laptop.pub").write_text(_public_key_line(41, "operator@laptop"), encoding="ascii")
        (proj / "mgmt-server.pub").write_text(_public_key_line(42, "mgmt@server"), encoding="ascii")
        shutil.copytree(ROOT / "DAY0-Prepare/template/p2p-rules", proj / "p2p-rules", dirs_exist_ok=True)
        # Add splitter rule for swp63s0/swp64s0 so Cumulus splitter profile validation succeeds cleanly
        splitter_log = proj / "p2p-rules/03-splitter.log"
        splitter_log.write_text(
            splitter_log.read_text(encoding="utf-8") + "\nborder-01:swp63=2x,swp64=2x\nborder-02:swp63=2x,swp64=2x\n",
            encoding="utf-8",
        )

        wb = openpyxl.Workbook()
        ws_eth = wb.active
        ws_eth.title = "TAN Links"
        ws_eth.append(["Source", None, "Dest", None])
        ws_eth.append(["name", "port", "name", "port"])
        ws_eth.append(["border-01", "63s0", "border-02", "63s0"])
        ws_eth.append(["border-01", "64s0", "border-02", "64s0"])
        ws_eth.append(["oob-leaf-jump-01", "1", "ufm-node-01", "eno1"])

        ws_ib = wb.create_sheet("Compute_CL1")
        ws_ib.append(["Switch", None, "Host", None])
        ws_ib.append(["name", "port", "name", "port"])
        ws_ib.append(["ib-spine-01", "1/1/1", "gpu-node-01", "mlx5_0"])

        ws_nvl = wb.create_sheet("NVL_Fabric")
        ws_nvl.append(["Switch", None, "Tray", None])
        ws_nvl.append(["name", "port", "name", "port"])
        ws_nvl.append(["nvsw-01", "swp1", "gpu-tray-01", "nvlink1"])

        wb.save(proj / "p2p.xlsx")
        return header

    def test_end_to_end_validate_dhcp_air_eth_ib_publish_gate_and_load_diff_dryrun(self) -> None:
        http_root = self.root / "http"
        day0 = http_root / "DAY0-Prepare"
        shutil.copytree(ROOT / "DAY0-Prepare/template", day0 / "template", symlinks=True)
        for link_name, target in (
            ("tools", ROOT / "tools"),
            ("infra", ROOT / "infra"),
            ("ztp/tools", ROOT / "ztp/tools"),
            ("ztp/templates", ROOT / "ztp/templates"),
            ("ztp/config/cumulus/default.yaml", ROOT / "ztp/config/cumulus/default.yaml"),
            ("ztp/config/cumulus/d-hostname2mac.py", ROOT / "ztp/config/cumulus/d-hostname2mac.py"),
            ("ztp/config/cumulus/template/03-templates-j2", ROOT / "ztp/config/cumulus/template/03-templates-j2"),
            ("ztp/config/cumulus/template/90-c2-generate_configs.py", ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py"),
            ("ztp/config/cumulus/template/P2P", ROOT / "ztp/config/cumulus/template/P2P"),
            ("ztp/config/nvos/default.yaml", ROOT / "ztp/config/nvos/default.yaml"),
            ("ztp/config/nvos/disable-password-hardening.nv", ROOT / "ztp/config/nvos/disable-password-hardening.nv"),
            ("ztp/config/nvos/d-hostname2mac.py", ROOT / "ztp/config/nvos/d-hostname2mac.py"),
            ("ztp/config/nvos/template/90-c2-generate_configs.py", ROOT / "ztp/config/nvos/template/90-c2-generate_configs.py"),
            ("ztp/config/nvos/template/P2P", ROOT / "ztp/config/nvos/template/P2P"),
            ("ztp/config/isc-dhcp-server/c1-generate_dhcp.py", ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py"),
        ):
            dst = http_root / link_name
            dst.parent.mkdir(parents=True, exist_ok=True)
            if not os.path.lexists(dst):
                dst.symlink_to(target)
        for d in (
            http_root / "ztp/config/cumulus/template/99-output",
            http_root / "ztp/config/nvos/template/99-output-ib_nvl",
            http_root / "ztp/config/isc-dhcp-server",
            http_root / "image",
        ):
            d.mkdir(parents=True, exist_ok=True)

        proj = day0 / "site-col2"
        header = self._build_col2_project(proj, include_config_method=True)
        (day0 / "activate-project").symlink_to("site-col2")

        # 1) 01-a-setup.py --validate --json -> rc=0, 0 errors, 0 warnings
        val_out = io.StringIO()
        with mock.patch.multiple(
            self.setup_mod,
            HERE=str(day0),
            HTTP_BASE=str(http_root),
            TEMPLATE_DIR=str(day0 / "template"),
            ZTP=str(http_root / "ztp"),
            IMAGE_DIR=str(http_root / "image"),
        ), redirect_stdout(val_out), redirect_stderr(io.StringIO()):
            rc_val = self.setup_mod.main(["--validate", "site-col2", "--json"])
        val_payload = json.loads(val_out.getvalue())
        self.assertEqual(0, rc_val, val_payload)
        self.assertTrue(val_payload["ok"], val_payload)
        self.assertEqual(0, val_payload["error_count"], val_payload["errors"])
        self.assertEqual(0, val_payload["warning_count"], val_payload["warnings"])

        # 2) c1-generate_dhcp.py: load_csv + --inventory-output with AIR-* rows from p2p-air.json
        dhcp_records = self.dhcp_mod.load_csv(str(proj / "02-devices_config.csv"), schema_version=2)
        rec_by_host_iface = {(r["hostname"], r["iface"]): r for r in dhcp_records}
        self.assertEqual(
            ("198.51.100.11", "24", "02:00:00:00:01:11", "MT2602ETH001", "ztp"),
            (
                rec_by_host_iface[("border-01", "eth0")]["ip"],
                rec_by_host_iface[("border-01", "eth0")]["netmask"],
                rec_by_host_iface[("border-01", "eth0")]["mac"],
                rec_by_host_iface[("border-01", "eth0")]["sn"],
                rec_by_host_iface[("border-01", "eth0")]["config_method"],
            ),
        )
        self.assertEqual("MT2602IB0001", rec_by_host_iface[("ib-spine-01", "eth0")]["sn"])
        self.assertNotIn(("ib-spine-01", "eth1"), rec_by_host_iface)
        self.assertEqual("198.51.100.32", rec_by_host_iface[("nvsw-01", "eth1")]["ip"])

        air_json = proj / "99-output-p2p/p2p-air.json"
        air_json.parent.mkdir(parents=True, exist_ok=True)
        air_json.write_text(
            json.dumps({
                "content": {
                    "nodes": {
                        "AIR-border-01": {
                            "os": "cumulus-vx-5.16.4",
                            "management_interfaces": {"eth0": {"mac": "02:00:00:aa:01:11", "ip": "198.51.100.11"}},
                        },
                    },
                },
            }),
            encoding="utf-8",
        )
        air_recs = self.dhcp_mod.load_p2p_air_json(str(air_json))
        priv_inv_dir = proj / ".load-inventory-test01"
        priv_inv_dir.mkdir(mode=0o700)
        os.chmod(priv_inv_dir, 0o700)
        derived_csv = priv_inv_dir / "02-devices_config.csv"
        self.dhcp_mod.write_private_inventory(str(derived_csv), str(proj / "02-devices_config.csv"), air_records=air_recs)

        derived_rows = list(csv.reader(derived_csv.read_text(encoding="utf-8").splitlines()))
        self.assertEqual(header, derived_rows[0])
        air_row = derived_rows[-1]
        self.assertEqual("AIR-border-01", air_row[header.index("hostname")])
        self.assertEqual("", air_row[header.index("sn")])
        self.assertEqual("ztp", air_row[header.index("config_method")])
        self.assertEqual("air", air_row[header.index("type")])
        self.assertEqual("border", air_row[header.index("template")])
        self.assertEqual("198.51.100.11", air_row[header.index("eth0_ip")])
        self.assertEqual("24", air_row[header.index("eth0_ip") + 1])
        self.assertEqual("198.51.100.254", air_row[header.index("eth0_gw")])
        self.assertEqual("02:00:00:aa:01:11", air_row[header.index("eth0_mac")])

        # 3) 90-c2-generate_configs.py (--branch eth & --branch ib) + d-hostname2mac.py on derived CSV!
        gen_sbx = self.root / "gen-sbx"
        (gen_sbx / "ztp").mkdir(parents=True)
        (gen_sbx / "DAY0-Prepare").mkdir(parents=True)
        sbx_proj = gen_sbx / "DAY0-Prepare/site-col2"
        shutil.copytree(proj, sbx_proj, symlinks=True)
        sbx_derived_csv = sbx_proj / ".load-inventory-test01/02-devices_config.csv"
        os.chmod(sbx_derived_csv.parent, 0o700)
        (gen_sbx / "tools").symlink_to(ROOT / "tools")
        (gen_sbx / "ztp/tools").symlink_to(ROOT / "ztp/tools")
        (gen_sbx / "ztp/config/cumulus").mkdir(parents=True)
        shutil.copy2(ROOT / "ztp/config/cumulus/default.yaml", gen_sbx / "ztp/config/cumulus/default.yaml")
        shutil.copy2(ROOT / "ztp/config/cumulus/d-hostname2mac.py", gen_sbx / "ztp/config/cumulus/d-hostname2mac.py")
        (gen_sbx / "ztp/config/nvos").mkdir(parents=True)
        shutil.copy2(ROOT / "ztp/config/nvos/default.yaml", gen_sbx / "ztp/config/nvos/default.yaml")
        shutil.copy2(ROOT / "ztp/config/nvos/d-hostname2mac.py", gen_sbx / "ztp/config/nvos/d-hostname2mac.py")
        (gen_sbx / "ztp/config/nvos/template/99-output-ib_nvl").mkdir(parents=True)
        (gen_sbx / "ztp/config/nvos/template/01-global.yaml").symlink_to(sbx_proj / "01-global.yaml")
        (gen_sbx / "ztp/config/nvos/template/02-devices_config.csv").symlink_to(sbx_derived_csv)
        (gen_sbx / "DAY0-Prepare/activate-project").symlink_to("site-col2")
        cum_tpl = gen_sbx / "ztp/config/cumulus/template"
        cum_p2p = cum_tpl / "P2P"
        cum_p2p.mkdir(parents=True)
        for item in (ROOT / "ztp/config/cumulus/template").iterdir():
            if item.name in {"99-output", "99-output-ib_nvl", "P2P", "01-global.yaml", "02-devices_config.csv", "91-devices.yaml", "project-files"}:
                continue
            real = item.resolve()
            if real.is_file():
                shutil.copy2(real, cum_tpl / item.name)
            elif real.is_dir():
                shutil.copytree(real, cum_tpl / item.name)
        for item in (ROOT / "ztp/config/cumulus/template/P2P").iterdir():
            if item.name in {"p2p.xlsx", "output-p2p", "01-inventory.log", "02-port-mapping.log", "03-splitter.log", "lldpq-template.dot", "air-template.json", "air-template-no-oob.json", "project-files"}:
                continue
            real = item.resolve()
            if real.is_file():
                shutil.copy2(real, cum_p2p / item.name)
            elif real.is_dir():
                shutil.copytree(real, cum_p2p / item.name)
        (cum_tpl / "01-global.yaml").symlink_to(sbx_proj / "01-global.yaml")
        (cum_tpl / "02-devices_config.csv").symlink_to(sbx_derived_csv)
        (cum_tpl / "project-files").symlink_to(sbx_proj)
        (cum_tpl / "99-output").mkdir()
        (cum_tpl / "99-output-ib_nvl").mkdir()
        (cum_p2p / "output-p2p").symlink_to(sbx_proj / "99-output-p2p")
        (cum_p2p / "p2p.xlsx").symlink_to(sbx_proj / "p2p.xlsx")
        for rname in ("01-inventory.log", "02-port-mapping.log", "03-splitter.log", "lldpq-template.dot", "air-template.json", "air-template-no-oob.json"):
            (cum_p2p / rname).symlink_to(sbx_proj / "p2p-rules" / rname)

        res_dot = subprocess.run(
            [sys.executable, "-B", "b-xlsx_to_dot.py", "-y", "--project", str(sbx_proj), "--os-version", "5.16.4"],
            cwd=cum_p2p, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, res_dot.returncode, res_dot.stderr + res_dot.stdout)

        # Refresh sbx_derived_csv from the real b-xlsx_to_dot.py p2p-air.json so AIR MAC matches manifest!
        real_air_recs = self.dhcp_mod.load_p2p_air_json(str(sbx_proj / "99-output-p2p/p2p-air.json"))
        static_air_recs = self.dhcp_mod.inherit_air_records_from_production(
            str(sbx_proj / "02-devices_config.csv"), real_air_recs, skip_missing=True,
        )
        sbx_priv_dir2 = sbx_proj / ".load-inventory-real02"
        sbx_priv_dir2.mkdir(mode=0o700)
        os.chmod(sbx_priv_dir2, 0o700)
        sbx_derived_csv = sbx_priv_dir2 / "02-devices_config.csv"
        self.dhcp_mod.write_private_inventory(
            str(sbx_derived_csv), str(sbx_proj / "02-devices_config.csv"), air_records=static_air_recs,
        )
        (cum_tpl / "02-devices_config.csv").unlink()
        (cum_tpl / "02-devices_config.csv").symlink_to(sbx_derived_csv)
        (gen_sbx / "ztp/config/nvos/template/02-devices_config.csv").unlink()
        (gen_sbx / "ztp/config/nvos/template/02-devices_config.csv").symlink_to(sbx_derived_csv)
        real_air_mac = next(r["mac"].strip().lower() for r in static_air_recs if r["hostname"] == "AIR-border-01")

        res_eth = subprocess.run(
            [sys.executable, "-B", "90-c2-generate_configs.py", "--branch", "eth", "-y", "--devices-file", str(sbx_derived_csv)],
            cwd=cum_tpl, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, res_eth.returncode, res_eth.stderr + res_eth.stdout)
        devices_91 = yaml.safe_load((cum_tpl / "91-devices.yaml").read_text(encoding="utf-8"))
        self.assertEqual({"border-01", "border-02"}, set(devices_91["devices"]))
        self.assertEqual("198.51.100.11/24", devices_91["devices"]["border-01"]["eth0_ip"])
        self.assertEqual("203.0.113.11/32", devices_91["devices"]["border-01"]["lo_ip"])
        self.assertEqual(65001, devices_91["devices"]["border-01"]["bgp_asn"])

        res_ib = subprocess.run(
            [sys.executable, "-B", "90-c2-generate_configs.py", "--branch", "ib", "-y", "--devices-file", str(sbx_derived_csv)],
            cwd=cum_tpl, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, res_ib.returncode, res_ib.stderr + res_ib.stdout)
        nvos_out_dirs = sorted(d for d in (cum_tpl / "99-output-ib_nvl").iterdir() if d.is_dir())
        ib_dir = next(d for d in nvos_out_dirs if d.name.endswith("-ib"))
        nvl_dir = next(d for d in nvos_out_dirs if d.name.endswith("-nvl"))
        ib_yaml = yaml.safe_load((ib_dir / "ib-spine-01.yaml").read_text(encoding="utf-8"))
        nvl_yaml = yaml.safe_load((nvl_dir / "nvsw-01.yaml").read_text(encoding="utf-8"))
        self.assertIn("198.51.100.21/24", json.dumps(ib_yaml))
        self.assertIn("198.51.100.22/24", json.dumps(ib_yaml))
        self.assertIn("198.51.100.31/24", json.dumps(nvl_yaml))

        # d-hostname2mac.py load_csv + full CLI publication for Cumulus & NVOS on derived CSV
        pub_all = self.pub_mod.load_csv(str(derived_csv), switch_scope="all")
        self.assertEqual(
            {"border-01", "border-02", "air-border-01", "ib-spine-01", "nvsw-01"},
            set(pub_all),
        )
        self.assertEqual("198.51.100.11/24", pub_all["border-01"]["eth0_ip_cidr"])
        self.assertEqual("MT2602ETH001", pub_all["border-01"]["sn"])
        self.assertEqual("MT2602IB0001", pub_all["ib-spine-01"]["sn"])
        self.assertFalse(pub_all["ib-spine-01"]["identity_pending"])
        self.assertEqual("02:00:00:aa:01:11", pub_all["air-border-01"]["eth0_mac"])

        res_pub_eth = subprocess.run(
            [sys.executable, "-B", "d-hostname2mac.py", "-y", "--devices-file", str(sbx_derived_csv), "--deployment-scope", "all", "--switch", "eth"],
            cwd=gen_sbx / "ztp/config/cumulus", capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, res_pub_eth.returncode, res_pub_eth.stderr + res_pub_eth.stdout)
        cum_latest = gen_sbx / "ztp/config/cumulus/latest_yaml"
        self.assertTrue((cum_latest / "020000000111.yaml").is_file())
        self.assertTrue((cum_latest / "sn-MT2602ETH001.yaml").is_file())
        self.assertTrue((cum_latest / f"{real_air_mac.replace(':', '')}.yaml").is_file())
        eth_id_doc = json.loads((cum_latest / "sn-MT2602ETH001.id").read_text(encoding="utf-8"))
        self.assertEqual(("border-01", "MT2602ETH001"), (eth_id_doc["hostname"], eth_id_doc["expected_sn"]))

        nvos_ib_dir = gen_sbx / "ztp/config/nvos/template/99-output-ib_nvl" / ib_dir.name
        nvos_nvl_dir = gen_sbx / "ztp/config/nvos/template/99-output-ib_nvl" / nvl_dir.name
        shutil.copytree(ib_dir, nvos_ib_dir)
        shutil.copytree(nvl_dir, nvos_nvl_dir)
        res_pub_nvos = subprocess.run(
            [
                sys.executable, "-B", "d-hostname2mac.py", "-y",
                "--devices-file", str(sbx_derived_csv),
                "--deployment-scope", "prod", "--switch", "all",
                str(nvos_ib_dir), str(nvos_nvl_dir),
            ],
            cwd=gen_sbx / "ztp/config/nvos", capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, res_pub_nvos.returncode, res_pub_nvos.stderr + res_pub_nvos.stdout)
        nvos_latest = gen_sbx / "ztp/config/nvos/latest_yaml"
        self.assertTrue((nvos_latest / "sn-MT2602IB0001.yaml").is_file())
        self.assertTrue((nvos_latest / "020000000331.yaml").is_file())
        self.assertTrue((nvos_latest / "sn-MT2602NVL001.yaml").is_file())
        ib_id_doc = json.loads((nvos_latest / "sn-MT2602IB0001.id").read_text(encoding="utf-8"))
        self.assertEqual(("ib-spine-01", "MT2602IB0001"), (ib_id_doc["hostname"], ib_id_doc["expected_sn"]))

        # 4) switch_collection_gate.project_inventory_targets
        self.assertEqual(
            ("border-01", "border-02", "ib-spine-01", "nvsw-01", "AIR-border-01"),
            self.gate_mod.project_inventory_targets(str(derived_csv.parent), "all"),
        )
        self.assertEqual(
            ("border-01", "border-02", "ib-spine-01", "nvsw-01"),
            self.gate_mod.project_inventory_targets(str(proj), "prod"),
        )
        bad_gate_dir = self.root / "bad-gate"
        bad_gate_dir.mkdir()
        (bad_gate_dir / "02-devices_config.csv").write_text("type,hostname\neth,leaf-01\n", encoding="utf-8")
        with self.assertRaises(self.gate_mod.CollectionGateError):
            self.gate_mod.project_inventory_targets(str(bad_gate_dir), "prod")

        # 5) 11-load.py --diff --json AND 11-load.py --dry-run on standard Column-2 template header project
        shutil.copy2(ROOT / "DAY0-Prepare/11-load.py", day0 / "11-load.py")
        shutil.copy2(ROOT / "DAY0-Prepare/01-a-setup.py", day0 / "01-a-setup.py")
        shutil.copy2(ROOT / "DAY0-Prepare/12-ztp-monitor.py", day0 / "12-ztp-monitor.py")
        for fname in (
            "cumulus-linux-5.16.4-mlx-amd64.bin",
            "nvos-amd64-25.02.5002.bin",
            "nvos-amd64-25.02.1884.bin",
        ):
            img_p = http_root / "image" / fname
            img_p.parent.mkdir(parents=True, exist_ok=True)
            img_p.write_bytes(b"#!/bin/sh\nsynthetic-switch-image\n")
            os.truncate(img_p, 2 * 1024 * 1024)

        proj_std = day0 / "site-std-col2"
        self._build_col2_project(proj_std, include_config_method=False)

        diff_res = subprocess.run(
            [sys.executable, "-B", str(day0 / "11-load.py"), "--diff", "-p", "site-std-col2", "--json"],
            cwd=http_root, capture_output=True, text=True, timeout=90, check=False,
        )
        self.assertEqual(0, diff_res.returncode, diff_res.stderr + diff_res.stdout)
        diff_doc = json.loads(diff_res.stdout)
        added_by_host = {d["hostname"]: d for d in diff_doc["added_devices"]}
        self.assertEqual(
            {"border-01", "border-02", "ib-spine-01", "nvsw-01"},
            set(added_by_host),
        )
        self.assertEqual(("MT2602IB0001", "sn"), (added_by_host["ib-spine-01"]["sn"], added_by_host["ib-spine-01"]["identity_mode"]))
        self.assertEqual(("MT2602ETH001", "mac+sn"), (added_by_host["border-01"]["sn"], added_by_host["border-01"]["identity_mode"]))

        # Also verify load_device_types & --dry-run on Column-2 header
        methods_map: dict[str, str] = {}
        loaded_types = self.load_mod.load_device_types(
            proj_std / "02-devices_config.csv", 2, switch_scope="all", methods_out=methods_map,
        )
        self.assertEqual({"eth", "ib", "nvl", "eth_jump", "server_ufm"}, set(loaded_types))
        self.assertEqual("ztp", methods_map["border-01"])
        self.assertEqual("ztp", methods_map["ib-spine-01"])

        dry_res = subprocess.run(
            [sys.executable, "-B", str(day0 / "11-load.py"), "--dry-run", "site-std-col2"],
            cwd=http_root, capture_output=True, text=True, timeout=90, check=False,
        )
        self.assertEqual(0, dry_res.returncode, dry_res.stderr + dry_res.stdout)

    def test_ufm_8col_short_row_feedback_ibsw_contract_and_yaml_collect(self) -> None:
        # 1) ufm-setup-upgrade.py with 8-col `hostname,sn,type,template,eth0_ip,netmask,eth0_gw,eth0_mac`
        ufm_dir = self.root / "ufm-inputs"
        ufm_dir.mkdir(mode=0o700)
        (ufm_dir / "publickey").mkdir()
        (ufm_dir / "publickey/mgmt-server.pub").write_text(_public_key_line(51, "mgmt-server"), encoding="ascii")
        ufm_global = """schema_version: 2
common:
  switch:
    system:
      dns:
        server:
        - 192.0.2.53
      ntp:
        server:
        - 192.0.2.123
      date-time:
        timezone: Etc/UTC
  mgmt:
    http:
      status: enabled
      port: 8088
      address: 198.51.100.200
switches:
  - eth:
      system: {}
servers:
  - ufm:
      version: "2.6.1-8"
      vip: "198.51.101.133"
      interfaces:
        alias:
          eth0: eno8303
        primary:
          ipmi:
            address: "198.51.101.129/23"
          eno8403: "192.0.2.1/30"
          ib0: "100.126.255.1/16"
          ib1: "100.126.255.2/16"
        secondary:
          ipmi:
            address: "198.51.101.131/23"
          eno8403: "192.0.2.2/30"
          ib0: "100.126.255.3/16"
          ib1: "100.126.255.4/16"
"""
        (ufm_dir / "01-global.yaml").write_text(ufm_global, encoding="utf-8")
        csv_8col_text = (
            "hostname,sn,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            "ew-spine01,MT2603IBSP01,ib,NA,203.0.113.11,24,203.0.113.254,02:00:00:00:11:01\n"
            "ew-spine02,,ib,NA,203.0.113.12,24,203.0.113.254,02:00:00:00:11:02\n"
            "oob-jump01,MT2603JMP01,eth_jump,NA,203.0.113.50,24,203.0.113.254,02:00:00:00:11:50\n"
            "ufm01.site01.example.test,MT2603UFM01,server_ufm,NA,198.51.101.128,23,198.51.101.254,02:00:00:00:01:01\n"
            "ufm02.site01.example.test,,server_ufm,NA,198.51.101.132,/23,198.51.101.254,02:00:00:00:02:01\n"
        )
        for name in ("ib.csv", "02-devices_config.csv"):
            (ufm_dir / name).write_text(csv_8col_text, encoding="utf-8")

        wb_ufm = openpyxl.Workbook()
        ws = wb_ufm.active
        ws.title = "P2P"
        ws.append(["Name", "Port", "Name", "Port"])
        ws.append(["oob-jump01", "17", "ufm01", "8303"])
        ws.append(["oob-jump01", "18", "ufm02", "8303"])
        wb_ufm.save(ufm_dir / "p2p.xlsx")

        plan = self.ufm_mod.build_plan(ufm_dir)
        self.assertEqual([], plan.errors, plan.errors)
        self.assertEqual({}, plan.incomplete, plan.incomplete)
        self.assertEqual(2, len(plan.nodes))
        self.assertEqual(["ew-spine01", "ew-spine02"], self.ufm_mod.ib_switch_names(ufm_dir / "ib.csv"))

        # Extra non-empty eth1_ip column on server_ufm in 9-col header must still skip that UFM node!
        bad_ufm_csv = (
            "hostname,sn,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip\n"
            "ufm01.site01.example.test,MT2603UFM01,server_ufm,NA,198.51.101.128,23,198.51.101.254,02:00:00:00:01:01,192.0.2.99\n"
            "ufm02.site01.example.test,,server_ufm,NA,198.51.101.132,23,198.51.101.254,02:00:00:00:02:01,\n"
        )
        for name in ("ib.csv", "02-devices_config.csv"):
            (ufm_dir / name).write_text(bad_ufm_csv, encoding="utf-8")
        plan_extra = self.ufm_mod.build_plan(ufm_dir)
        self.assertEqual(["ufm02.site01.example.test"], [n.hostname for n in plan_extra.nodes])
        self.assertIn("eth1_ip", "\n".join(plan_extra.incomplete.get("ufm01.site01.example.test", [])))

        # 2) tools/ibsw_upgrade_contract.py with Column-2 sn + 8-col server_ufm short row
        from tools import ibsw_upgrade_contract

        ib_global = (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8")
        tpl_hdr = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0].split(",")
        ib_r1 = _populate_row_by_layout(
            tpl_hdr,
            base={
                "hostname": "ib-sw-01",
                "type": "ib",
                "template": "NA",
                "eth0_ip": "198.51.100.61",
                "eth0_netmask": "24",
                "eth0_gw": "198.51.100.254",
                "eth0_mac": "NA",
                "eth1_ip": "NA",
                "eth1_netmask": "NA",
                "eth1_gw": "NA",
                "eth1_mac": "NA",
                "lo_ip": "NA",
            },
            extensions={"sn": "MT2603IBSW01"},
        )
        ufm_short_8 = ["ufm-01", "MT2603UFMS01", "server_ufm", "NA", "198.51.100.62", "24", "198.51.100.254", "02:00:00:00:06:62"]
        buf_ib = io.StringIO()
        w_ib = csv.writer(buf_ib, lineterminator="\n")
        w_ib.writerow(tpl_hdr)
        w_ib.writerow(ib_r1)
        w_ib.writerow(ufm_short_8)
        ib_inv = ibsw_upgrade_contract.snapshot_inventory(buf_ib.getvalue(), ib_global, family="ib")
        self.assertEqual(1, len(ib_inv.devices))
        self.assertEqual("ib-sw-01", ib_inv.devices[0].hostname)
        self.assertEqual("198.51.100.61", ib_inv.devices[0].address)
        self.assertEqual("MT2603IBSW01", ib_inv.devices[0].sn)

        # 3) ztp/backup/yaml-collect.py load_devices_csv with Column-2 sn
        yc_csv = self.root / "yc-devices.csv"
        yc_csv.write_text(buf_ib.getvalue(), encoding="utf-8")
        yc_devs = self.yaml_collect_mod.load_devices_csv(str(yc_csv))
        self.assertEqual(1, len(yc_devs))
        self.assertEqual(("ib-sw-01", "ib", "198.51.100.61", "24", "MT2603IBSW01"),
                         (yc_devs[0]["hostname"], yc_devs[0]["fmt"], yc_devs[0]["eth0_ip"], yc_devs[0]["eth0_pfx"], yc_devs[0]["sn"]))

        # 4) ztp/optimize/feedback.py semantic headers & comparison across Col-2 sn vs tail sn
        bare = _bare_v2_header(vlan_groups=1, evpn_groups=1)
        hdr_col2 = ["hostname", "sn", *bare[1:]]
        hdr_tail = [*bare, "sn"]
        row_col2 = _populate_row_by_layout(
            hdr_col2,
            base={
                "hostname": "leaf-cmp-01", "type": "eth", "template": "oob-leaf",
                "eth0_ip": "192.0.2.11", "eth0_netmask": "24", "eth0_gw": "192.0.2.1",
                "eth0_mac": "02:00:00:00:00:11", "eth1_ip": "NA", "eth1_netmask": "NA",
                "eth1_gw": "NA", "eth1_mac": "NA", "lo_ip": "203.0.113.11",
            },
            vlan1=("10", "192.0.2.129", "25", "swp1"),
            fixed={"bgp_asn": "65010", "bgp_ports": "swp49", "vrl": "false"},
            extensions={"sn": "MT2603CMP001"},
        )
        row_tail = _populate_row_by_layout(
            hdr_tail,
            base={
                "hostname": "leaf-cmp-01", "type": "eth", "template": "oob-leaf",
                "eth0_ip": "192.0.2.11", "eth0_netmask": "24", "eth0_gw": "192.0.2.1",
                "eth0_mac": "02:00:00:00:00:11", "eth1_ip": "NA", "eth1_netmask": "NA",
                "eth1_gw": "NA", "eth1_mac": "NA", "lo_ip": "203.0.113.11",
            },
            vlan1=("10", "192.0.2.129", "25", "swp1"),
            fixed={"bgp_asn": "65010", "bgp_ports": "swp49", "vrl": "false"},
            extensions={"sn": "MT2603CMP001"},
        )
        csv_a = self.root / "cmp-col2.csv"
        csv_b = self.root / "cmp-tail.csv"
        for p, h, r in ((csv_a, hdr_col2, row_col2), (csv_b, hdr_tail, row_tail)):
            with p.open("w", newline="", encoding="utf-8") as fh:
                csv.writer(fh, lineterminator="\n").writerows([h, r])
        self.assertEqual((hdr_col2, 1, 1), self.feedback_mod.read_v2_format_header(str(csv_a)))
        devs_a, _fields_a = self.feedback_mod.read_comparison_csv(csv_a)
        devs_b, _fields_b = self.feedback_mod.read_comparison_csv(csv_b)
        self.assertEqual(devs_a, devs_b)


if __name__ == "__main__":
    unittest.main()
