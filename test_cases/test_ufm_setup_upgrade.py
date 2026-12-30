"""Direct and simulated-login tests for infiniband/bringup/ufm-setup-upgrade."""

import argparse
import atexit
from contextlib import ExitStack, redirect_stderr
import inspect
import io
import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock
from xml.sax.saxutils import escape

from test_cases.module_loader import load_script
from test_cases.test_ubuntu24_host import MANUAL_NETPLAN

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py"
ufm = load_script("ufm_setup_upgrade_under_test", SCRIPT)
_REAL_TIME_SLEEP = time.sleep
_REAL_TIME_MONOTONIC = time.monotonic

HEADER = ("hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,"
          "lo_ip,vlan_id,svi_ip,netmask,vlan_ports,vlan_id,svi_ip,netmask,vlan_ports,bgp_asn,bgp_ports,"
          "bond_ports,bond_type,bond_mac,peerlink_ports,vrl,evpn_vrf,evpn_l3vni,evpn_l3vlan,dhcp_relay,"
          "evpn_l2vni,evpn_l2vlan,svi_ip,netmask,vlan_ports")
UFM01 = "ufm01.site01.example.test,server_ufm,NA,198.51.101.130,23,198.51.101.254,02:00:00:00:01:01"
UFM02 = "ufm02.site01.example.test,server_ufm,NA,198.51.101.132,23,198.51.101.254,02:00:00:00:02:01"
OTHER_ROWS = [
    "ew-spine001.site01.example.test,ib,NA,198.51.100.1,/23,198.51.101.254,,198.51.100.2,/23,198.51.101.254,,,,,,,,,,,,,,,,,,,,,,,,,,",
    "oob-leaf115,eth_jump,NA,203.0.112.117,23,203.0.113.254,02:00:00:00:A1:15,,,,02:00:00:00:A1:16,,,,,,,,,,,,,,,,,,,,,,,,,",
    "oob-leaf117,eth_jump,NA,203.0.112.119,23,203.0.113.254,02:00:00:00:A1:17,,,,02:00:00:00:A1:18,,,,,,,,,,,,,,,,,,,,,,,,,",
]
GLOBAL = """\
schema_version: 2
common:
  switch:
    system:
      dns:
        server:
        - 160.250.70.5
        - 160.250.71.202
      ntp:
        server:
        - 160.250.71.253
        - ntp.ubuntu.com
      date-time:
        timezone: Etc/UTC
  mgmt:
    http:
      status: enabled
      port: 8088
      address: 198.51.103.200
switches:
  - eth:
      system: {}
servers:
  - ufm:
      version: "2.6.1-8"
      vip: "198.51.101.133"
      interfaces:
        alias:
          eth0: eno8303   # 逻辑管理接口 → 实际接口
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
IPMI_PRIMARY = '          ipmi:\n            address: "198.51.101.129/23"\n'
IPMI_SECONDARY = '          ipmi:\n            address: "198.51.101.131/23"\n'
P2P_ROWS = [
    ["Name", "Port", "Name", "Port"],
    ["ufm01", "8303", "oob-leaf117", "17"],
    ["ufm02", "8303", "oob-leaf117", "18"],
    ["ufm01", "8403", "ufm02", "8403"],
    ["ufm01", "BMC", "oob-leaf115", "17"],
    ["ufm02", "BMC", "oob-leaf115", "18"],
    ["UFM01", "IB0", "IBSW-SU1-Leaf01", "FNM"],
]
UFM01_LL = "fe80::ff:fe00:101"   # RFC 4291 EUI-64 of 02:00:00:00:01:01
UFM02_LL = "fe80::ff:fe00:201"   # EUI-64 of 02:00:00:00:02:01, here learnt from the ND table

LEAF_LINKS = """\
17: swp17: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 qdisc pfifo_fast master br_default state UP mode DEFAULT group default qlen 1000
    link/ether 02:00:00:00:a1:17 brd ff:ff:ff:ff:ff:ff promiscuity 1
    bridge_slave state forwarding priority 8 cost 2 hairpin off learning on flood on
18: swp18: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 qdisc pfifo_fast master br_default state UP mode DEFAULT group default qlen 1000
    link/ether 02:00:00:00:a1:17 brd ff:ff:ff:ff:ff:ff promiscuity 1
    bridge_slave state forwarding priority 8 cost 2 hairpin off learning on flood on
40: br_default: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 qdisc noqueue state UP mode DEFAULT group default qlen 1000
    link/ether 02:00:00:00:a1:17 brd ff:ff:ff:ff:ff:ff promiscuity 0
    bridge forward_delay 1500 hello_time 200 max_age 2000 vlan_filtering 1
41: vlan1000@br_default: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 qdisc noqueue master oob state UP mode DEFAULT group default qlen 1000
    link/ether 02:00:00:00:a1:17 brd ff:ff:ff:ff:ff:ff promiscuity 0
    vlan protocol 802.1Q id 1000 <REORDER_HDR>
    vrf_slave table 1001
"""
LEAF_FDB = """\
02:00:00:00:01:01 dev swp17 vlan 1000 master br_default
02:00:00:00:02:01 dev swp18 vlan 1000 master br_default
02:00:00:00:a1:17 dev swp17 vlan 1000 master br_default permanent
"""
LEAF_NEIGH = f"""\
{UFM02_LL} dev vlan1000 lladdr 02:00:00:00:02:01 STALE
203.0.112.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
"""
# `bridge vlan show` (Cumulus text layout): the login VLAN of a P2P port (v3.1.6 B0, D1b-O18 (a))
LEAF_VLANS = """\
port              vlan-id
swp17             1000 PVID Egress Untagged
swp18             1000 PVID Egress Untagged
br_default        1 PVID Egress Untagged
"""


def nv_interface_table(rows):
    """Cumulus 'nv show interface' layout as used by the ib-initial-setup v15 tests."""
    header = ["Interface", "Admin Status", "Oper Status", "Speed", "MTU", "Type",
              "Remote Host", "Remote Port", "Summary"]
    widths = [16, 15, 15, 8, 8, 12, 38, 18, 12]

    def line(values):
        return "".join(str(v).ljust(w) for v, w in zip(values, widths)).rstrip()
    lines = [line(header), line(["-" * (w - 2) for w in widths])]
    lines += [line([name, "up", oper, "1G", "9216", "swp", host, port, ""]) for name, oper, host, port in rows]
    return "\n".join(lines) + "\n"


# The eth0 MAC each switch reports in `ip -j address show`, the same as its CSV eth0_mac in OTHER_ROWS (v3.1.6
# B0-O1 (a): a jump reached on eth0 with a filled eth0_mac is checked against it).
SWITCH_ETH0_MACS = {"203.0.112.119": "02:00:00:00:a1:17", "203.0.112.117": "02:00:00:00:a1:15"}


def address_rows(*items):
    rows = []
    for name, ipv4, ipv6, state in items:
        info = []
        if ipv4:
            address, prefix = ipv4.split("/")
            info.append({"family": "inet", "local": address, "prefixlen": int(prefix), "scope": "global"})
        if ipv6:
            info.append({"family": "inet6", "local": ipv6, "prefixlen": 64, "scope": "link"})
        rows.append({"ifname": name, "flags": ["BROADCAST", "MULTICAST", "UP"] if state == "UP" else ["BROADCAST"],
                     "operstate": state, "addr_info": info})
        if name == "eth0" and ipv4 and ipv4.split("/")[0] in SWITCH_ETH0_MACS:
            rows[-1]["address"] = SWITCH_ETH0_MACS[ipv4.split("/")[0]]
    return rows


def switch_state(hostname, interfaces, links, fdb, neigh, addresses, *, reach, vrf="oob", iface="vlan1000",
                 vlans=LEAF_VLANS):
    return {"hostname": hostname, "interfaces": interfaces, "links": links, "fdb": fdb, "neigh": neigh,
            "addresses": addresses, "reach": reach, "vrf": vrf, "iface": iface, "vlans": vlans,
            "ifquery": {iface: f"auto {iface}\niface {iface}\n    vlan-id 1000\n    vrf {vrf}"}}


def csv_row(hostname, kind, *, eth0_ip="", netmask="", vlan_id="", svi_ip="", svi_mask=""):
    values = [""] * len(HEADER.split(","))
    values[0], values[1], values[2], values[3], values[4] = hostname, kind, "NA", eth0_ip, netmask
    values[12], values[13], values[14] = vlan_id, svi_ip, svi_mask
    return ",".join(values)


LEAF_INTERFACES = nv_interface_table([
    ("swp17", "up", "", ""), ("swp18", "up", "", ""),
    ("swp49", "up", "oob-spine01", "swp1"), ("swp50", "up", "oob-spine02.site01.example.test", "swp1")])
LEAF_LL = "fe80::2eb1:b7ff:fee4:9348"
LEAF_ADDRESSES_V4 = address_rows(("eth0", "203.0.112.119/23", None, "UP"),
                                 ("vlan1000", "198.19.0.117/24", LEAF_LL, "UP"))
LEAF_ADDRESSES_NO_V4 = address_rows(("eth0", "203.0.112.119/23", None, "UP"),
                                    ("vlan1000", None, LEAF_LL, "UP"))
SPINE_ROWS = [
    csv_row("oob-spine01", "eth_jump", vlan_id="4000", svi_ip="203.0.113.201", svi_mask="23"),
    csv_row("oob-spine02.site01.example.test", "eth_jump", eth0_ip="203.0.113.202", netmask="23"),
]
SPINE_LINKS = """\
1: br_default: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 qdisc noqueue state UP mode DEFAULT
    bridge forward_delay 1500 vlan_filtering 1
2: swp1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 master br_default state UP mode DEFAULT
    bridge_slave state forwarding
3: vlan1000@br_default: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 master oob state UP mode DEFAULT
    vlan protocol 802.1Q id 1000 <REORDER_HDR>
4: vlan1000-v0@vlan1000: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 master oob state UP mode DEFAULT
    macvlan mode private
"""
SPINE_INTERFACES = nv_interface_table([("swp1", "up", "oob-leaf117", "swp49")])


def write_xlsx(path, rows):
    main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    body = "".join(
        f'<row r="{r}">' + "".join(
            f'<c r="{chr(65 + c)}{r}" t="inlineStr"><is><t>{escape(v)}</t></is></c>'
            for c, v in enumerate(row)) + "</row>"
        for r, row in enumerate(rows, 1))
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("xl/workbook.xml", (
            f'<workbook xmlns="{main}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="P2P" sheetId="1" r:id="rId1"/></sheets></workbook>'))
        archive.writestr("xl/_rels/workbook.xml.rels", (
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="worksheet" Target="worksheets/sheet1.xml"/></Relationships>'))
        archive.writestr("xl/worksheets/sheet1.xml", f'<worksheet xmlns="{main}"><sheetData>{body}</sheetData></worksheet>')


def make_inputs(directory, *, csv_rows=None, global_text=GLOBAL, p2p_rows=P2P_ROWS):
    directory = Path(directory)
    rows = csv_rows if csv_rows is not None else OTHER_ROWS + [UFM01, UFM02]
    (directory / "ib.csv").write_text(HEADER + "\n" + "\n".join(rows) + "\n", encoding="utf-8")
    # v3.1.6 B0-O6 (b): an explicit --input-dir holds its own master inventory 02 (需求文档 :976)
    (directory / "02-devices_config.csv").write_text(HEADER + "\n" + "\n".join(rows) + "\n", encoding="utf-8")
    (directory / "01-global.yaml").write_text(global_text, encoding="utf-8")
    if p2p_rows is not None:
        write_xlsx(directory / "p2p.xlsx", p2p_rows)
    (directory / "publickey").mkdir(exist_ok=True)
    (directory / "publickey" / "mgmt-server.pub").write_text(f"ssh-ed25519 {TEST_KEY_BLOB} mgmt-server\n",
                                                             encoding="utf-8")
    return directory


class InputContractTest(unittest.TestCase):
    def plan(self, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            return ufm.build_plan(make_inputs(tmp, **kwargs))

    def assert_rejected(self, plan, *needles):
        self.assertTrue(plan.errors, "expected an input error")
        text = "\n".join(plan.errors)
        for needle in needles:
            self.assertIn(needle, text)

    def assert_skipped(self, plan, hostname, *needles):
        """v3.1.6 B0-O7 (a): a problem of one UFM's own data skips that UFM only (问题文档 :1619, :1621;
        D1b-O9 (b)); the run is not stopped."""
        self.assertEqual(plan.errors, [])
        self.assertNotIn(hostname, [node.hostname for node in plan.nodes])
        text = "\n".join(plan.incomplete.get(hostname, []))
        for needle in needles:
            self.assertIn(needle, text)

    def test_project_files_inputs_and_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            project = work / "project"
            project.mkdir()
            make_inputs(project)
            (work / "project-files").symlink_to(project)
            self.assertEqual(ufm.input_digests(project), ufm.input_digests(work))
            self.assertEqual(2, len(ufm.build_plan(work).nodes))
            (work / "ib.csv").write_text(HEADER + "\n" + UFM01 + "\n")
            (work / "01-global.yaml").write_text(GLOBAL.replace("2.6.1-8", "2.7.10-3"))
            plan = ufm.build_plan(work)
            self.assertEqual(1, plan.source_ufm_count)
            self.assertEqual("2.7.10-3", plan.version)
            name = "ufm-setup-upgrade-logs"
            self.assertEqual(project / "99-output-ib_nvl/bringup" / name, ufm.logs_dir(work))
            (work / name).mkdir()
            self.assertEqual(work / name, ufm.logs_dir(work))
            (work / "ib.csv").write_text(HEADER + "\n")
            args = argparse.Namespace(input_dir=work, inventory_checked=False, explicit_input_dir=False)
            self.assertEqual(2, ufm.check_inventory(args))

    def test_owner_format_is_accepted_with_roles_addresses_and_oob(self):
        plan = self.plan()
        self.assertEqual(plan.errors, [])
        self.assertEqual(plan.version, "2.6.1-8")
        self.assertEqual(plan.vip, "198.51.101.133")
        self.assertEqual(plan.mgmt_device, "eno8303")
        self.assertEqual(plan.roles, {"primary": "ufm01.site01.example.test",
                                      "secondary": "ufm02.site01.example.test"})
        self.assertEqual(plan.addresses["secondary"],
                         {"ipmi": "198.51.101.131/23", "eno8403": "192.0.2.2/30",
                          "ib0": "100.126.255.3/16", "ib1": "100.126.255.4/16"})
        node = {item.hostname: item for item in plan.nodes}["ufm02.site01.example.test"]
        self.assertEqual((node.address, node.interface, node.gateway, node.mac),
                         ("198.51.101.132", "198.51.101.132/23", "198.51.101.254", "02:00:00:00:02:01"))
        attachments = {host: (a.leaf.hostname, a.leaf.login_ip, a.port) for host, a in plan.attachments.items()}
        self.assertEqual(attachments, {
            "ufm01.site01.example.test": ("oob-leaf117", "203.0.112.119", "swp17"),
            "ufm02.site01.example.test": ("oob-leaf117", "203.0.112.119", "swp18"),
        })
        self.assertEqual(plan.public_keys, ["mgmt-server.pub"])

    def test_csv_row_order_does_not_decide_primary(self):
        plan = self.plan(csv_rows=OTHER_ROWS + [UFM02, UFM01])
        self.assertEqual(plan.errors, [])
        self.assertEqual(plan.roles["primary"], "ufm01.site01.example.test")

    def test_slash_prefix_netmask_is_equivalent(self):
        plan = self.plan(csv_rows=OTHER_ROWS + [UFM01.replace(",23,", ",/23,"), UFM02])
        self.assertEqual(plan.errors, [])

    def test_old_type_ufm_is_rejected(self):
        self.assert_rejected(self.plan(csv_rows=OTHER_ROWS + [UFM01.replace("server_ufm", "ufm"), UFM02]),
                             "server_ufm")

    def test_values_after_seventh_column_are_rejected(self):
        stale = UFM01 + ",192.0.2.1,/30"
        plan = self.plan(csv_rows=OTHER_ROWS + [stale, UFM02])
        self.assert_skipped(plan, "ufm01.site01.example.test", "eth1_ip", "01-global.yaml")
        self.assertEqual([node.hostname for node in plan.nodes], ["ufm02.site01.example.test"])

    def test_duplicate_mac_is_rejected(self):
        twin = UFM02.replace("02:00:00:00:02:01", "02:00:00:00:01:01")
        plan = self.plan(csv_rows=OTHER_ROWS + [UFM01, twin])
        self.assert_skipped(plan, "ufm01.site01.example.test", "eth0_mac")
        self.assert_skipped(plan, "ufm02.site01.example.test", "eth0_mac")

    def test_missing_gateway_and_gateway_outside_subnet_are_rejected(self):
        for gateway in ("", "198.51.102.1"):
            plan = self.plan(csv_rows=OTHER_ROWS + [UFM01.replace("198.51.101.254", gateway), UFM02])
            self.assert_skipped(plan, "ufm01.site01.example.test", "eth0_gw")
            self.assertEqual([node.hostname for node in plan.nodes], ["ufm02.site01.example.test"])

    def test_primary_must_be_uniquely_identifiable(self):
        renamed = UFM01.replace("ufm01.site01", "ufm03.site01")
        self.assert_rejected(self.plan(csv_rows=OTHER_ROWS + [renamed, UFM02]), "ufm01")

    def test_unknown_interface_section_is_rejected(self):
        self.assert_rejected(self.plan(global_text=GLOBAL.replace("        primary:\n", "        ipoib:\n          primary: \"198.51.100.1/24\"\n        primary:\n", 1)),
                             "ipoib")

    def test_unquoted_version_is_rejected(self):
        self.assert_rejected(self.plan(global_text=GLOBAL.replace('version: "2.6.1-8"', "version: 2.6")),
                             "version")

    def test_addresses_and_macs_owned_by_other_csv_rows_are_rejected(self):
        # Owner 2026-10-20: check validates the inputs; no UFM address may clash with another device.
        clash = "oob-leaf119,eth_jump,NA,198.51.101.130,23,203.0.113.254,02:00:00:00:a1:19,,,,,,,,,,,,,,,,,,,,,,,,,,,,,"
        self.assert_skipped(self.plan(csv_rows=OTHER_ROWS + [clash, UFM01, UFM02]), "ufm01.site01.example.test",
                            "198.51.101.130", "已在 ib.csv 中分配给 oob-leaf119 eth0_ip")
        same_mac = "oob-leaf119,eth_jump,NA,203.0.112.121,23,203.0.113.254,02:00:00:00:02:01,,,,,,,,,,,,,,,,,,,,,,,,,,,,,"
        self.assert_skipped(self.plan(csv_rows=OTHER_ROWS + [same_mac, UFM01, UFM02]), "ufm02.site01.example.test",
                            "02:00:00:00:02:01", "oob-leaf119 eth0_mac")
        vip_on_switch = "oob-leaf119,eth_jump,NA,198.51.101.133,23,203.0.113.254,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,"
        self.assert_rejected(self.plan(csv_rows=OTHER_ROWS + [vip_on_switch, UFM01, UFM02]), "198.51.101.133（vip）")

    def test_vip_collision_with_ipmi_is_rejected(self):
        self.assert_rejected(self.plan(global_text=GLOBAL.replace('vip: "198.51.101.133"', 'vip: "198.51.101.131"')),
                             "198.51.101.131")

    def test_two_nodes_require_vip(self):
        self.assert_rejected(self.plan(global_text=GLOBAL.replace('      vip: "198.51.101.133"\n', "")), "vip")

    def test_role_blocks_must_have_same_interfaces(self):
        text = GLOBAL.replace('          ib1: "100.126.255.4/16"\n', "")
        self.assert_rejected(self.plan(global_text=text), "secondary")

    def test_paired_interface_must_share_subnet(self):
        text = GLOBAL.replace('eno8403: "192.0.2.2/30"', 'eno8403: "192.0.2.6/30"')
        self.assert_rejected(self.plan(global_text=text), "eno8403")

    def test_management_interface_cannot_be_redefined_in_role_block(self):
        text = GLOBAL.replace('          eno8403: "192.0.2.1/30"\n',
                              '          eno8403: "192.0.2.1/30"\n          eno8303: "198.51.101.140/23"\n')
        self.assert_rejected(self.plan(global_text=text), "eno8303")

    def test_host_interface_overlapping_management_subnet_is_rejected(self):
        text = GLOBAL.replace('eno8403: "192.0.2.1/30"', 'eno8403: "198.51.101.200/23"').replace(
            'eno8403: "192.0.2.2/30"', 'eno8403: "198.51.101.201/23"')
        self.assert_rejected(self.plan(global_text=text), "eno8403")

    def test_duplicate_yaml_key_is_rejected(self):
        text = GLOBAL.replace('      vip: "198.51.101.133"\n', '      vip: "198.51.101.133"\n      vip: "198.51.101.134"\n')
        self.assert_rejected(self.plan(global_text=text), "vip")

    def test_missing_p2p_is_only_a_warning(self):
        plan = self.plan(p2p_rows=None)
        self.assertEqual(plan.errors, [])
        self.assertEqual(plan.attachments, {})
        self.assertTrue(any("p2p.xlsx" in warning for warning in plan.warnings))

    def test_ambiguous_management_link_is_rejected(self):
        rows = P2P_ROWS + [["ufm01", "eno8303", "oob-leaf115", "40"]]
        plan = self.plan(p2p_rows=rows)
        self.assert_skipped(plan, "ufm01.site01.example.test", "管理口", "oob-leaf115:40")
        self.assertEqual([node.hostname for node in plan.nodes], ["ufm02.site01.example.test"])

    def test_p2p_peer_missing_from_csv_is_rejected(self):
        rows = [row if row[0] != "ufm02" or row[1] != "8303" else ["ufm02", "8303", "oob-leaf999", "18"]
                for row in P2P_ROWS]
        # v3.1.6 B0 (问题文档 :1563; D1b-O16, O21): a peer that is not a *jump row of ib.csv is no error; the UFM
        # is logged into directly
        plan = self.plan(p2p_rows=rows)
        self.assertEqual(plan.errors, [])
        self.assertEqual(len(plan.nodes), 2)
        self.assertNotIn("ufm02.site01.example.test", plan.attachments)
        route = ufm.route_table(plan, frozenset())["ufm02.site01.example.test"]
        self.assertEqual((route.path, route.reason), ("direct", "PEER_NOT_JUMP"))


class P2PPortNamingTest(unittest.TestCase):
    U1, U2 = "ufm01.site01.example.test", "ufm02.site01.example.test"

    def plan(self, rows, global_text=GLOBAL):
        with tempfile.TemporaryDirectory() as tmp:
            return ufm.build_plan(make_inputs(tmp, p2p_rows=[["Name", "Port", "Name", "Port"]] + rows,
                                              global_text=global_text))

    def test_management_port_spellings_all_mean_eno8303(self):
        for spelling in ("8303", "eno8303", "eth0", "ENO8303", "Eth0"):
            with self.subTest(spelling=spelling):
                plan = self.plan([["ufm01", spelling, "oob-leaf117", "17"],
                                  ["ufm02", spelling, "oob-leaf117", "18"]])
                self.assertEqual(plan.errors, [])
                self.assertEqual({host: a.port for host, a in plan.attachments.items()},
                                 {self.U1: "swp17", self.U2: "swp18"})

    def test_ha_port_spellings_all_mean_eno8403(self):
        for left, right in (("8403", "8403"), ("eno8403", "eth1"), ("eth1", "ENO8403"), ("Eth1", "eth1")):
            with self.subTest(left=left, right=right):
                plan = self.plan([["ufm01", "8303", "oob-leaf117", "17"],
                                  ["ufm02", "8303", "oob-leaf117", "18"],
                                  ["ufm01", left, "ufm02", right]])
                self.assertEqual(plan.errors, [])
                self.assertEqual(plan.ha_links[self.U1][:3], (self.U2, "eno8403", "eno8403"))
                self.assertEqual(plan.ha_links[self.U2][:3], (self.U1, "eno8403", "eno8403"))
                self.assertFalse([w for w in plan.warnings if "eno8403" in w], plan.warnings)

    def test_eth1_is_inferred_as_the_ha_interface_when_alias_omits_it(self):
        plan = self.plan([["ufm01", "8303", "oob-leaf117", "17"]])
        self.assertEqual(plan.logical, {"eth0": "eno8303", "eth1": "eno8403"})

    def test_explicit_eth1_alias_is_honoured(self):
        text = GLOBAL.replace("          eth0: eno8303   # 逻辑管理接口 → 实际接口\n",
                              "          eth0: eno8303\n          eth1: eno8403\n")
        plan = self.plan([["ufm01", "eth1", "ufm02", "eth1"]], global_text=text)
        self.assertEqual(plan.errors, [])
        self.assertEqual(plan.logical["eth1"], "eno8403")
        self.assertEqual(plan.ha_links[self.U1][:3], (self.U2, "eno8403", "eno8403"))

    def test_ambiguous_eth1_is_not_guessed(self):
        text = (GLOBAL.replace('          eno8403: "192.0.2.1/30"\n',
                               '          eno8403: "192.0.2.1/30"\n          eno12399: "192.0.2.65/30"\n')
                .replace('          eno8403: "192.0.2.2/30"\n',
                         '          eno8403: "192.0.2.2/30"\n          eno12399: "192.0.2.66/30"\n'))
        plan = self.plan([["ufm01", "eth1", "ufm02", "eth1"]], global_text=text)
        self.assertEqual(plan.errors, [])
        self.assertNotIn("eth1", plan.logical)
        self.assertEqual(plan.ha_links, {})
        self.assertTrue([w for w in plan.warnings if "eth1" in w], plan.warnings)

    def test_numeric_port_never_matches_ib_interfaces(self):
        plan = self.plan([["ufm01", "1", "oob-leaf117", "17"], ["ufm02", "0", "oob-leaf117", "18"]])
        self.assertEqual(plan.attachments, {})

    def test_ha_port_cabled_to_a_switch_is_reported(self):
        plan = self.plan([["ufm01", "8303", "oob-leaf117", "17"],
                          ["ufm01", "8403", "oob-leaf117", "30"]])
        self.assertEqual(plan.errors, [])
        self.assertNotIn(self.U1, plan.ha_links)
        self.assertTrue([w for w in plan.warnings if "eno8403" in w and "oob-leaf117" in w], plan.warnings)

    def test_missing_ha_link_is_a_warning(self):
        plan = self.plan([["ufm01", "8303", "oob-leaf117", "17"], ["ufm02", "8303", "oob-leaf117", "18"]])
        self.assertEqual(plan.errors, [])
        self.assertEqual(plan.ha_links, {})
        self.assertTrue([w for w in plan.warnings if "eno8403" in w], plan.warnings)


STANDALONE_TOOLS = (
    "login_path.py",
    "inventory_subset.py",
    "device_identity.py",
    "hostname_ranges.py",
    "devices_csv.py",
    "cli_args.py",
)


def link_installed_pyyaml(tool):
    """Expose only the parent's installed PyYAML package to the copied entry script."""
    import yaml
    installed = Path(yaml.__file__).resolve(strict=True)
    if (installed.name != "__init__.py" or installed.parent.name != "yaml"
            or not installed.is_file() or installed.is_relative_to(ROOT)):
        raise AssertionError("standalone fixture requires the installed PyYAML package")
    (tool / "yaml").symlink_to(installed.parent, target_is_directory=True)


def standalone_tool(root):
    """Only the entry script, the shared host module, the four shared tools modules and the master 02 (v3.1.6
    B0-O6 (b); 需求文档 :976), then the inputs; no git, setup, load or lock files."""
    tool = Path(root) / "infiniband/bringup/ufm-setup-upgrade"
    tool.mkdir(parents=True)
    shutil.copy2(SCRIPT, tool / SCRIPT.name)
    link_installed_pyyaml(tool)
    (Path(root) / "infra").mkdir()
    shutil.copy2(ROOT / "infra/ubuntu24_host.py", Path(root) / "infra/ubuntu24_host.py")
    (Path(root) / "tools").mkdir()
    for name in STANDALONE_TOOLS:
        shutil.copy2(ROOT / "tools" / name, Path(root) / "tools" / name)
    (Path(root) / "infiniband/02-devices_config.csv").write_text(
        HEADER + "\n" + "\n".join(OTHER_ROWS + [UFM01, UFM02]) + "\n", encoding="utf-8")
    return tool


class StandaloneRunTest(unittest.TestCase):
    def run_check(self, tool, cwd):
        env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
        return subprocess.run([sys.executable, "-B", str(tool / SCRIPT.name), "check", "--inputs-only"],
                              cwd=cwd, env=env, capture_output=True, text=True, timeout=60)

    def test_check_runs_with_only_the_script_shared_module_and_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool = standalone_tool(tmp)
            make_inputs(tool)
            result = self.run_check(tool, tmp)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("oob-leaf117 (203.0.112.119) swp18", result.stdout)
        # Owner 2026-10-20 layout: per node, its interfaces, then where each one is cabled.
        self.assertIn("[primary] ufm01.site01.example.test\n"
                      "    Interfaces:\n"
                      "      eno8303: 198.51.101.130/23\n"
                      "      eno8403: 192.0.2.1/30\n"
                      "      ib0: 100.126.255.1/16\n"
                      "      ib1: 100.126.255.2/16\n"
                      "      ipmi: 198.51.101.129/23\n"
                      "    Connections:\n"
                      "      eno8303: oob-leaf117 (203.0.112.119) swp17  [P2P ufm01:8303]\n"
                      "      eno8403: ufm02.site01.example.test eno8403  [P2P ufm01:8403 - ufm02:8403]\n"
                      "      ipmi: oob-leaf115 (203.0.112.117) swp17  [P2P ufm01:BMC]\n", result.stdout)

    def test_check_exits_nonzero_on_input_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool = standalone_tool(tmp)
            make_inputs(tool, csv_rows=OTHER_ROWS + [UFM01])
            result = self.run_check(tool, "/")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("vip", result.stdout)


class LeafDiscoveryTest(unittest.TestCase):
    def setUp(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.plan = ufm.build_plan(make_inputs(tmp))
        self.nodes = {node.hostname.split(".")[0]: node for node in self.plan.nodes}

    def attachment(self, short):
        return self.plan.attachments[self.nodes[short].hostname]

    def tables(self, fdb=LEAF_FDB, vlans=LEAF_VLANS):
        return {"links": LEAF_LINKS, "fdb": fdb, "vlans": vlans}

    def test_neighbor_table_entry_is_used_when_present(self):
        # v3.1.6 B0 (I-037 rule 5, 问题文档 :1597 第 3 条): the neighbour table is never read; the link-local is
        # always the EUI-64 of the CSV MAC, source CSV_EUI64 (B0-O5)
        node = self.nodes["ufm02"]
        check = ufm.leaf_cable_check(node, self.attachment("ufm02"), self.tables())
        self.assertEqual((check.verdict, check.link_local, check.login_interface), ("MATCH", UFM02_LL, "vlan1000"))
        self.assertEqual(ufm.csv_neighbor(node.mac, check.login_interface, "oob"),
                         ufm.Neighbor(UFM02_LL, "vlan1000", "oob", "CSV_EUI64"))

    def test_eui64_candidate_uses_fdb_vlan_svi_when_neighbor_missing(self):
        # v3.1.6 B0 (D1b-O18 (a)): the login VLAN is the one `bridge vlan show` gives the expected port
        node = self.nodes["ufm01"]
        check = ufm.leaf_cable_check(node, self.attachment("ufm01"), self.tables())
        self.assertEqual((check.verdict, check.link_local, check.login_interface), ("MATCH", UFM01_LL, "vlan1000"))
        other = ufm.leaf_cable_check(node, self.attachment("ufm01"), self.tables(
            vlans="port vlan-id\nswp17 2000 PVID Egress Untagged\nswp18 1000 PVID Egress Untagged\n"))
        self.assertIsNone(other.login_interface, "VLAN 2000 has no SVI on this Leaf")

    def test_other_mac_on_port_stops(self):
        # v3.1.6 B0: another MAC beside the CSV MAC passes with a note (D1b-O3 (a)); the CSV MAC elsewhere or
        # nowhere is ELSEWHERE or NOT_LEARNED (问题文档 :1624 第 4 条, :1628-1633)
        node, attachment = self.nodes["ufm01"], self.attachment("ufm01")
        extra = LEAF_FDB + "02:11:22:33:44:55 dev swp17 vlan 1000 master br_default\n"
        check = ufm.leaf_cable_check(node, attachment, self.tables(fdb=extra))
        self.assertEqual((check.verdict, check.extra_macs), ("MATCH", ("02:11:22:33:44:55",)))
        fdb = LEAF_FDB.replace("02:00:00:00:01:01 dev swp17", "02:11:22:33:44:55 dev swp17")
        check = ufm.leaf_cable_check(node, attachment, self.tables(fdb=fdb))
        self.assertEqual((check.verdict, check.extra_macs), ("NOT_LEARNED", ("02:11:22:33:44:55",)))
        moved = LEAF_FDB.replace("02:00:00:00:01:01 dev swp17", "02:00:00:00:01:01 dev swp20")
        check = ufm.leaf_cable_check(node, attachment, self.tables(fdb=moved))
        self.assertEqual((check.verdict, check.actual), ("ELSEWHERE", (("oob-leaf117", "swp20"),)))

    def test_no_learned_mac_stops(self):
        # v3.1.6 B0 (I-037 设计 :99-106): not learned, and after the one ping and second read still not learned
        node = self.nodes["ufm01"]
        fdb = "\n".join(line for line in LEAF_FDB.splitlines() if "swp17" not in line or "permanent" in line)
        check = ufm.leaf_cable_check(node, self.attachment("ufm01"), self.tables(fdb=fdb))
        self.assertEqual((check.verdict, check.after_ping), ("NOT_LEARNED", False))
        again = ufm.leaf_cable_check(node, self.attachment("ufm01"), self.tables(fdb=fdb), after_ping=True,
                                     ping_ok=False)
        self.assertEqual((again.verdict, again.after_ping, again.ping_ok), ("NOT_LEARNED", True, False))

    def test_nested_command_matches_manual_hop(self):
        argv = ufm.nested_ufm_argv(self.attachment("ufm02").leaf, "cumulus",
                                   ufm.Neighbor(UFM02_LL, "vlan1000", "oob", "ND"), "root",
                                   ["true"], "abc123", 5, batch=False)
        self.assertEqual(argv[0], "ssh")
        self.assertIn("cumulus@203.0.112.119", argv)
        self.assertNotIn("StrictHostKeyChecking=no", " ".join(argv))
        remote = argv[-1]
        for fragment in ("ip vrf exec oob ssh -6 -tt", "-B vlan1000", f"root@{UFM02_LL}",
                         "PubkeyAuthentication=no", "StrictHostKeyChecking=accept-new"):
            self.assertIn(fragment, remote)


class ResponderTest(unittest.TestCase):
    DEST = f"root@{UFM02_LL}"
    MANUAL = [
        f"{DEST}'s password: ",
        "You are required to change your password immediately (administrator enforced).\n"
        "Welcome to Ubuntu 24.04.3 LTS\nChanging password for root.\nCurrent password: ",
        "New password: ",
        "Retype new password: ",
    ]

    def feed(self, responder, chunks):
        text, answers = "", []
        for chunk in chunks:
            text += chunk
            answers.append(responder(text))
        return answers

    def test_manual_forced_change_sequence(self):
        responder = ufm.Responder(ufm_destination=self.DEST, login_password="factory",
                                  new_password="NewPw", allow_change=True, outer_password="leaf")
        answers = self.feed(responder, ["cumulus@203.0.112.119's password: "] + self.MANUAL)
        self.assertEqual(answers, ["leaf", "factory", "factory", "NewPw", "NewPw"])
        self.assertTrue(responder.change_attempted)

    def test_forced_change_without_permission_aborts(self):
        responder = ufm.Responder(ufm_destination=self.DEST, login_password="factory",
                                  new_password="NewPw", allow_change=False)
        answers = self.feed(responder, self.MANUAL[:2])
        self.assertEqual(answers[0], "factory")
        self.assertIs(answers[1], ufm.ABORT)
        self.assertTrue(responder.change_blocked)

    def test_policy_rejection_of_new_password_aborts(self):
        responder = ufm.Responder(ufm_destination=self.DEST, login_password="factory",
                                  new_password="short", allow_change=True)
        answers = self.feed(responder, self.MANUAL + ["BAD PASSWORD: The password is shorter than 8 characters\nNew password: "])
        self.assertIs(answers[-1], ufm.ABORT)
        self.assertIn("BAD PASSWORD", responder.bad_password)

    def test_keyboard_interactive_prompt_format(self):
        responder = ufm.Responder(ufm_destination="root@198.51.101.130", login_password="pw",
                                  new_password="new", allow_change=False)
        self.assertEqual(responder("(root@198.51.101.130) Password: "), "pw")

    def test_l1_fd_outer_reply_follows_only_exact_selected_peer(self):
        # R-012 §8.3: a typed per-host answer must not cross to any other
        # peer. Public synthetic text only; no child or transport is started.
        target = "fixture@192.0.2.42"
        payload = "-".join(("PUBLIC", "outer-marker", "fixture"))

        def make():
            result = ufm.Responder(ufm_destination="root@198.51.100.7", login_password="",
                                   new_password="", allow_change=False, outer_password=payload)
            # Attach the future opt-in selector on the old object to get a
            # behavioral RED, rather than relying on a missing constructor arg.
            result.fd_outer_destination = target
            return result

        ordinary = f"{target}'s password: "
        keyboard = f"({target}) Password: "
        for prompt in (ordinary, keyboard):
            with self.subTest(variant="selected peer", prompt=prompt):
                responder = make()
                self.assertTrue(responder(prompt) == payload, "selected peer receives its synthetic reply")
                self.assertTrue(responder(prompt + "\n" + prompt) is ufm.ABORT,
                                "selected peer can receive at most one reply")

        for prompt in ("fixture@192.0.2.43's password: ",
                       "other-fixture@192.0.2.42's password: ",
                       f"untrusted prefix {target}'s password: "):
            with self.subTest(variant="other peer or malformed", prompt=prompt):
                responder = make()
                self.assertTrue(responder(prompt) is ufm.ABORT,
                                "an unbound prompt must never obtain the synthetic reply")


class ClassifyTest(unittest.TestCase):
    def outcome(self, output, code=255, destination="root@198.51.101.130"):
        responder = ufm.Responder(ufm_destination=destination, login_password="x",
                                  new_password="y", allow_change=False)
        return ufm.classify(ufm.SessionResult(output, code), responder, "m")

    def test_categories(self):
        self.assertEqual(self.outcome("ssh: connect to host 198.51.101.130 port 22: Connection timed out"), "UNREACHABLE")
        self.assertEqual(self.outcome("ssh: connect to host 198.51.101.130 port 22: No route to host"), "UNREACHABLE")
        self.assertEqual(self.outcome("ssh: connect to host 198.51.101.130 port 22: Connection refused"), "REFUSED")
        self.assertEqual(self.outcome("root@198.51.101.130: Permission denied (publickey,password)."), "AUTH_REJECTED")
        self.assertEqual(self.outcome("cumulus@203.0.112.119: Permission denied (publickey,password).",
                                      destination=f"root@{UFM02_LL}"), "LEAF_AUTH_REJECTED")
        self.assertEqual(self.outcome("@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@"), "HOSTKEY_CONFLICT")
        self.assertEqual(self.outcome("something odd"), "UNKNOWN")
        self.assertEqual(self.outcome("ok but no frame", code=0), "UNKNOWN")
        self.assertEqual(self.outcome("\n__UFM_BEGIN_m__\nmac=x\n__UFM_END_m__=0\n", code=0), "OK")


FAKE_SSH = r'''#!{python} -SIB
import json, os, sys
STATE = os.environ["FAKE_UFM_STATE"]
_sandbox = os.environ.get("FAKE_UFM_SANDBOX", "")
if _sandbox and os.path.isdir(_sandbox) and any(".bg." in _n for _n in os.listdir(_sandbox)):
    import time
    _bg_deadline = time.monotonic() + 15.0
    while any(".bg." in _n for _n in os.listdir(_sandbox)) and time.monotonic() < _bg_deadline:
        time.sleep(0.01)
state = json.load(open(STATE))
args = sys.argv[1:]
target = next(a for a in args if "@" in a and not a.startswith("-"))
remote = args[-1]
with open(STATE + ".calls", "a") as log:
    log.write(json.dumps({"target": target, "remote": remote,
                          "strict": "StrictHostKeyChecking=yes" in args}) + "\n")
user, host = target.split("@", 1)

def say(text):
    print(text, flush=True)

def changed_key(dest, blob, path, line):
    """OpenSSH's warning for a changed host key (v3.1.6 B0 WP-6 fixtures)."""
    import base64, hashlib
    digest = base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")
    say("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
        "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
        "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
        "The fingerprint for the ED25519 key sent by the remote host is\n"
        f"SHA256:{digest}.\n"
        f"Offending ED25519 key in {path}:{line}\n"
        "  remove with:\n"
        f"  ssh-keygen -f '{path}' -R '{dest}'\n"
        f"Host key for {dest} has changed and you have requested strict checking.\n"
        "Host key verification failed.")
    sys.exit(255)

def host_key_gate(dest, name):
    """v3.1.6 B0 WP-6: with FAKE_KNOWN_HOSTS, this server's known_hosts as OpenSSH treats it under
    StrictHostKeyChecking=accept-new: another key for the address is refused with the warning; a missing entry
    is added before authentication (state["no_direct_after_refresh"]: the address times out instead)."""
    path = os.environ.get("FAKE_KNOWN_HOSTS")
    if not path:
        return
    item = state["ufms"][name]
    kind, blob = item.get("presented_key", item.get("host_key", "")).split()[:2]
    rows = [line.split() for line in open(path).read().splitlines()] if os.path.exists(path) else []
    bad = [index for index, row in enumerate(rows, 1) if row[:1] == [dest] and row[2:3] != [blob]]
    if bad:
        changed_key(dest, blob, path, bad[0])
    if not any(row[:1] == [dest] for row in rows):
        if state.get("no_direct_after_refresh"):
            say(f"ssh: connect to host {dest} port 22: Connection timed out")
            sys.exit(255)
        with open(path, "a") as handle:
            handle.write(f"{dest} {kind} {blob}\n")

def _exec_ufm_command(_ufm_tool, name, base, command):
    import re, shlex, subprocess
    rewritten = _ufm_tool.rewrite(command, base)
    m = re.fullmatch(
        r'printf "\\n(__UFM_BEGIN_[A-Za-z0-9_]+__)\\n"; ([^|&;$<>`()\n]+); '
        r'rc=\$\?; printf "\\n(__UFM_END_[A-Za-z0-9_]+__)=%s\\n" "\$rc"; exit "\$rc"',
        rewritten,
    )
    if m:
        try:
            tokens = shlex.split(m.group(2))
        except ValueError:
            tokens = []
        if tokens and os.path.basename(tokens[0]) in {
            "hostname", "hostnamectl", "ip", "netplan", "ipmitool",
            "systemctl", "timedatectl", "getent", "ssh-keygen", "ssh", "ping", "wget", "tar",
            "ibstat", "arping", "ufm_ha_cluster", "drbdadm", "ufm_enterprise_sanity.sh",
            "docker", "pcs", "networkctl", "sleep", "dig",
        }:
            os.environ["FAKE_UFM_NAME"] = name
            os.environ["PATH"] = os.environ["FAKE_UFM_BIN"] + os.pathsep + os.environ["PATH"]
            sys.argv = [os.path.basename(tokens[0]), *tokens[1:]]
            print("\n" + m.group(1), flush=True)
            rc = _ufm_tool.main()
            print(f"\n{m.group(3)}={rc}", flush=True)
            sys.exit(rc)
    env = dict(os.environ, FAKE_UFM_NAME=name,
               PATH=os.environ["FAKE_UFM_BIN"] + os.pathsep + os.environ["PATH"])
    sys.exit(subprocess.call(["/bin/sh", "-c", rewritten], env=env))

def ufm_session(name, dest, command):
    import getpass
    item = state["ufms"][name]
    if item.get("down_sessions", 0) > 0:
        item["down_sessions"] -= 1
        json.dump(state, open(STATE, "w"))
        say(f"ssh: connect to host {dest} port 22: Connection timed out")
        sys.exit(255)
    sys.path.insert(0, os.environ["FAKE_UFM_BIN"])
    import _ufm_tool
    if "BatchMode=yes" in args and "PreferredAuthentications=publickey" in args:
        base = _ufm_tool.prepare(name)
        keys = os.path.join(base, "root/.ssh/authorized_keys")
        if not (os.path.exists(keys) and os.environ["FAKE_LOCAL_KEY_BLOB"] in open(keys).read()):
            say(f"root@{dest}: Permission denied (publickey).")
            sys.exit(255)
        _exec_ufm_command(_ufm_tool, name, base, command)
    password = getpass.getpass(f"root@{dest}'s password: ")
    if password != item["password"] and item.get("kbd_interactive"):
        # sshd with KbdInteractiveAuthentication retries through keyboard-interactive
        password = getpass.getpass(f"(root@{dest}) Password: ")
    if password != item["password"]:
        say(f"root@{dest}: Permission denied (publickey,password,keyboard-interactive).")
        sys.exit(255)
    if item["expired"]:
        # As ufm-manual.log: sshd + PAM change the password, then the session simply continues.
        say("You are required to change your password immediately (administrator enforced).")
        say("Changing password for root.")
        current = getpass.getpass("Current password: ")
        if current != item["password"]:
            say("fatal: PAM: pam_chauthtok(): Authentication token manipulation error")
            sys.exit(1)
        for _ in range(3):
            new = getpass.getpass("New password: ")
            if len(new) < item.get("min_length", 0):
                say("You must choose a longer password.")
                continue
            if getpass.getpass("Retype new password: ") != new:
                say("Sorry, passwords do not match.")
                continue
            break
        else:
            say("fatal: PAM: pam_chauthtok(): Authentication token manipulation error")
            sys.exit(1)
        item["password"], item["expired"] = new, False
        json.dump(state, open(STATE, "w"))
    base = _ufm_tool.prepare(name)
    _exec_ufm_command(_ufm_tool, name, base, command)

if user == "cumulus":
    import getpass, re, shlex
    sw = state["switches"].get(host)
    if sw is None:
        say(f"ssh: connect to host {host} port 22: Connection timed out")
        sys.exit(255)
    if "BatchMode=yes" in args and state.get("leaf_keys") is False:
        say(f"{target}: Permission denied (publickey,password).")
        sys.exit(255)
    answer = "" if "BatchMode=yes" in args else getpass.getpass(f"{target}'s password: ")
    if "BatchMode=yes" not in args and answer != state["leaf_password"]:
        say(f"{target}: Permission denied (publickey,password).")
        sys.exit(255)
    probe = re.search(r": addr-probe ([0-9.]+) (\S+)", remote)
    if probe:   # the OOB address-occupancy probe: sw["arp"] maps an address to the MAC that answers
        sw.setdefault("probes", []).append(probe.group(1))
        json.dump(state, open(STATE, "w"))
        mac = sw.get("arp", {}).get(probe.group(1))
        evpn = sw.get("evpn", {}).get(probe.group(1))   # learned from another VTEP: no ping reply comes back
        say("ping=yes" if mac else "ping=no")
        say(f"neigh={probe.group(1)} lladdr {mac} REACHABLE" if mac else
            f"neigh={probe.group(1)} lladdr {evpn} extern_learn NOARP proto zebra" if evpn else "neigh=")
        sys.exit(0)
    ping = re.search(r"exec ip vrf exec (\S+) ping -6 -c 2 -W 1 (fe80::[0-9a-f:]+)%([A-Za-z0-9_.:-]+)", remote)
    if ping:   # v3.1.6 B0: the one ping of a CSV link-local; a UFM it reaches may be learned (state["ping_learns"])
        sw.setdefault("pings", []).append(f"{ping.group(2)}%{ping.group(3)}")
        learned = state.get("ping_learns", {}).get(ping.group(2))
        if learned:
            state["switches"][learned[0]]["fdb"] += learned[1]
        json.dump(state, open(STATE, "w"))
        sys.exit(0 if ping.group(2) in sw["reach"] else 1)
    if "ip vrf exec" in remote:
        dest = re.search(r"root@(fe80::[0-9a-f:]+)", remote).group(1)
        if f"ip vrf exec {sw['vrf']} ssh -6" not in remote or f"-B {sw['iface']}" not in remote:
            say("wrong vrf/interface")
            sys.exit(97)
        name = next((n for n, u in state["ufms"].items() if u["lladdr"] == dest and dest in sw["reach"]), None)
        if name is None:
            say(f"ssh: connect to host {dest} port 22: No route to host")
            sys.exit(255)
        if state["ufms"][name].get("jump_known_hosts_conflict"):   # the inner ssh's file lives on the jump
            changed_key(dest, "AAAAC3NzaC1lZDI1NTE5AAAAIJUMPSIDEKEYFIXTURE0000000000000000000000000",
                        "/home/cumulus/.ssh/known_hosts", 2)
        ufm_session(name, dest, shlex.split(shlex.split(remote)[2])[-1])
    query = re.search(r"exec ifquery ([A-Za-z0-9_.:-]+)", remote)
    if query:
        text = sw["ifquery"].get(query.group(1))
        if text is None:
            sys.exit(1)
        say(text)
        sys.exit(0)
    for needle, key in (("nv show interface", "interfaces"), ("ip -j address show", "addresses"),
                        ("bridge fdb show", "fdb"), ("ip neighbor", "neigh"), ("ip -d link show", "links"),
                        ("bridge vlan show", "vlans"), ("exec hostname", "hostname")):
        if needle in remote:
            value = sw[key]
            say(value if isinstance(value, str) else json.dumps(value))
            sys.exit(0)
    say("unexpected switch command")
    sys.exit(98)

ha = state.get("ha", {})
if host == ha.get("vip") and ha.get("started"):
    # owner 2026-10-22: after a failover the VIP answers with the other UFM's host key
    name = ha["master"]
    key = state.get("vip_key_override") or state["ufms"][name].get(
        "host_key", f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTKEY{name.upper()}")
    known = next((a.split("=", 1)[1] for a in args if a.startswith("UserKnownHostsFile=")), "")
    if "StrictHostKeyChecking=yes" not in args or not known or f"{host} {key}" not in open(known).read():
        say(f"@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\nHost key for {host} has changed and "
            "you have requested strict checking.\nHost key verification failed.")
        sys.exit(255)
    ufm_session(name, host, remote)
if "%" in host:   # v3.1.6 B0: this server's own link-local login on the same subnet (I-037 设计 :111-113)
    name = next((n for n, u in state["ufms"].items() if u["lladdr"] == host.split("%")[0] and u.get("local_link")),
                None)
    if name is None:
        say(f"ssh: connect to host {host} port 22: Connection timed out")
        sys.exit(255)
    host_key_gate(host, name)
    ufm_session(name, host, remote)
name = next((n for n, u in state["ufms"].items() if u["answers_on"] and u["answers_on"] == host), None)
if name is None or host in state.get("no_direct", []):
    say(f"ssh: connect to host {host} port 22: Connection timed out")
    sys.exit(255)
host_key_gate(host, name)
ufm_session(name, host, remote)
'''

# This management server's own `ip` and `ping` (v3.1.6 B0, table 7-1; v3.1.6 指导 2.2 第 4 条): without
# state["local"] there is no such command, as on macOS; a test never reads the real host's interfaces.
FAKE_LOCAL = r'''#!{python} -SB
import json, os, sys
STATE = os.environ["FAKE_UFM_STATE"]
state = json.load(open(STATE)) if os.path.exists(STATE) else {}
local, tool, args = state.get("local"), os.path.basename(sys.argv[0]), sys.argv[1:]
if local is None:
    sys.exit(127)
if tool == "ip" and args == ["-j", "address", "show"]:
    print(json.dumps(local["addresses"]))
    sys.exit(0)
if tool == "ip" and args[:3] == ["-4", "neigh", "show"] and len(args) == 4:
    line = local.get("neigh", {}).get(args[3])
    if line:
        print(line)
    sys.exit(0)
if tool == "ping":
    local.setdefault("pings", []).append(args[-1])
    learned = local.get("ping_learns", {}).get(args[-1])
    if learned:
        local.setdefault("neigh", {})[args[-1]] = learned
    json.dump(state, open(STATE, "w"))
    sys.exit(0 if learned else 1)
print(f"fake local: unsupported {tool} {args}", file=sys.stderr)
sys.exit(2)
'''


def networkd_units(ethernets):
    """What the fake `netplan generate` leaves in /run/systemd/network: one 10-netplan-<interface>.network per
    interface (v3.1.6 B6; layout synthetic, the directive names as 问题文档 I-055 :1884 infers them)."""
    units = {}
    for device, config in sorted(ethernets.items()):
        lines = ["[Match]", f"Name={device}", "", "[Network]"]
        lines += [f"Address={value}" for value in config.get("addresses") or []]
        gateway = config.get("gateway4")
        for route in config.get("routes") or []:
            if str(route.get("to")) in ("default", "0.0.0.0/0"):
                gateway = route.get("via")
        lines += [f"Gateway={gateway}"] if gateway else []
        if config.get("ignore-carrier") in (True, "true", "yes"):
            lines += ["ConfigureWithoutCarrier=yes", "IgnoreCarrierLoss=yes"]
        units[f"10-netplan-{device}.network"] = "\n".join(lines) + "\n"
    return units


# A stateful stand-in for the UFM host tools seen in ufm-manual.log; one file, dispatched by argv[0].
FAKE_TOOL = r'''#!{python} -SIB
import json, os, sys
STATE = os.environ["FAKE_UFM_STATE"]
MGMT = "eno8303"


# {networkd_units}


def load():
    with open(STATE) as handle:
        return json.load(handle)


def save(state):
    temporary = f"{STATE}.tmp{os.getpid()}"
    with open(temporary, "w") as handle:
        json.dump(state, handle)
    os.replace(temporary, STATE)


def base_dir(name):
    return os.path.join(os.environ["FAKE_UFM_SANDBOX"], name)


def shared_dir():
    """/opt/ufm/files sits on the DRBD volume: the master of the moment sees the same files."""
    return os.path.join(os.environ["FAKE_UFM_SANDBOX"], "drbd")


def rewrite(text, base):
    # /tmp/ first: on Linux the sandbox itself may live under /tmp
    for old in ("/tmp/", "/etc/netplan", "/etc/os-release", "/etc/systemd", "/etc/hosts", "/usr/share/zoneinfo",
                "/sys/class/net", "/root/", "/etc/ufm-release", "/var/log/", "/etc/ssh/", "/run/systemd/network"):
        text = text.replace(old, base + old)
    text = text.replace(BOOT_ID, base + ".boot_id")
    return text.replace("/opt/ufm/", shared_dir() + "/opt/ufm/")


BOOT_ID = "/proc/sys/kernel/random/boot_id"


def new_boot_id(base):
    """The kernel's boot id (beside the sandbox, not in it); the fake reboot of the upgrade writes a new one."""
    import uuid
    with open(base + ".boot_id", "w") as handle:
        handle.write(f"{uuid.uuid4()}\n")


def unit_path(base, unit):
    """Transient units started by the fake systemd-run: one file per unit holding active/inactive."""
    return os.path.join(base + ".units", unit[:-len(".service")] if unit.endswith(".service") else unit)


def prepare(name):
    state = load()
    item = state["ufms"][name]
    base = base_dir(name)
    for sub in ("etc/netplan", "root", "var/log", "tmp"):
        os.makedirs(os.path.join(base, sub), exist_ok=True)
    if not os.path.exists(base + ".boot_id"):
        new_boot_id(base)
    with open(os.path.join(base, "etc/os-release"), "w") as handle:
        handle.write('PRETTY_NAME="Ubuntu 24.04.3 LTS"\n')
    os.makedirs(os.path.join(base, "etc/ssh"), exist_ok=True)
    with open(os.path.join(base, "etc/ssh/ssh_host_ed25519_key.pub"), "w") as handle:
        handle.write(item.get("host_key", f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTKEY{name.upper()}")
                     + f" root@{name}\n")
    devices = {MGMT: {"mac": item["reported_mac"], "oper": "up"}}
    devices.update(item.get("ifaces", {}))
    for device, info in devices.items():
        directory = os.path.join(base, "sys/class/net", device)
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, "address"), "w") as handle:
            handle.write(info.get("mac", "00:00:00:00:00:00") + "\n")
        with open(os.path.join(directory, "operstate"), "w") as handle:
            handle.write(info.get("oper", "down") + "\n")
    if not item.get("seeded"):
        for relative, text in item.get("files", {}).items():
            path = os.path.join(base, relative)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as handle:
                handle.write(text)
        item["seeded"] = True
        save(state)
    return base


def systemctl(state, item, args):
    unit = args[-1] if args else ""
    base = base_dir(os.environ["FAKE_UFM_NAME"])
    if args[:1] == ["is-active"] and unit.startswith("ufm-os-upgrade-"):
        path = unit_path(base, unit)
        active = open(path).read().strip() if os.path.exists(path) else "inactive"   # gone after the reboot
        print(active)
        return 0 if active == "active" else 3
    if args[:1] == ["list-units"]:
        import fnmatch
        folder = base + ".units"
        patterns = [arg for arg in args[1:] if not arg.startswith("--")] or ["*"]
        for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
            state_now = open(os.path.join(folder, name)).read().strip()
            if (any(fnmatch.fnmatch(name, pattern) for pattern in patterns)
                    and ("--state=active" not in args or state_now == "active")):
                print(f"{name}.service loaded {state_now} running /bin/bash -c ufm-os-upgrade.sh")
        return 0
    if args[:1] == ["list-jobs"]:
        print(item.get("jobs", "No jobs running."))
        if item.get("release_on_list_jobs"):   # stands in for the operator who frees the stuck upgrade
            open(base + ".upgrade-released", "w").close()
        return 0
    if args[:1] == ["status"]:
        unit = next(arg for arg in args[1:] if not arg.startswith("--"))
        print(f"● {unit}.service - /bin/bash -c ufm-os-upgrade.sh\n     Active: active (running)\n"
              f"     CGroup: /system.slice/{unit}.service\n"
              "             ├─4101 /bin/bash ./ufm-os-upgrade.sh --appliance-sw-upgrade -r -y\n"
              "             └─4242 apt-get -o Dpkg::Options::=--force-confold upgrade -y\n\n"
              "Nov 01 09:29:51 ufm01 bash[4101]: Upgrading packages...")
        return 0
    if args[:3] == ["show", "--property=LoadState", "--value"]:
        print("not-found" if unit in item.get("missing_units", []) else "loaded")
        return 0
    if args[:1] == ["is-enabled"]:
        print(item.get("unit_state", {}).get(unit, "enabled"))
        return 0
    if args[:1] == ["is-active"]:
        active = item.get("services", {}).get(unit, "active")
        print(active)
        return 0 if active == "active" else 3
    if args[:1] == ["stop"]:
        item.setdefault("systemctl", []).append(" ".join(args))
        if unit not in item.get("stop_fails", []):
            item.setdefault("services", {})[unit] = "inactive"
        save(state)
        return 0 if unit not in item.get("stop_fails", []) else 1
    if args[:1] in (["restart"], ["unmask"]) or args[:2] == ["enable", "--now"]:
        item.setdefault("systemctl", []).append(" ".join(args))
        if args[0] == "unmask":
            item.setdefault("unit_state", {})[unit] = "disabled"
        save(state)
        return 0
    return 1


def netplan(state, item, base, args):
    import glob
    sys.path.insert(0, "{yaml_site}")
    import yaml
    merged = {}
    for path in sorted(glob.glob(os.path.join(base, "etc/netplan/*.yaml"))):
        try:
            document = yaml.safe_load(open(path).read()) or {}
        except Exception as exc:
            print(f"Error in network definition {path}: {exc}", file=sys.stderr)
            return 1
        for device, config in ((document.get("network") or {}).get("ethernets") or {}).items():
            merged.setdefault(device, {}).update(config or {})
    if args[:1] == ["generate"]:
        item["generated"] = item.get("generated", 0) + 1
        save(state)
        if item.get("generate_fails"):
            print("netplan generate: invalid configuration (fake)", file=sys.stderr)
            return 1
        folder = os.path.join(base, "run/systemd/network")
        os.makedirs(folder, exist_ok=True)
        units = networkd_units(merged)
        for stale in glob.glob(os.path.join(folder, "10-netplan-*")):
            if os.path.basename(stale) not in units:
                os.remove(stale)
        for unit, text in units.items():
            with open(os.path.join(folder, unit), "w") as handle:
                handle.write(text)
        return 0
    if args[:1] == ["apply"]:
        config = merged.get(MGMT, {})
        addresses = [str(value) for value in config.get("addresses") or []]
        item["ipv4"] = " ".join(addresses)
        item["answers_on"] = addresses[0].split("/")[0] if addresses else ""
        gateway = config.get("gateway4")
        for route in config.get("routes") or []:
            if str(route.get("to")) in ("default", "0.0.0.0/0"):
                gateway = route.get("via")
        item["default"] = f"default via {gateway} dev {MGMT} proto static" if gateway else ""
        for device, info in item.get("ifaces", {}).items():
            info["addrs"] = [str(value) for value in merged.get(device, {}).get("addresses") or []]
        item["applied"] = item.get("applied", 0) + 1
        save(state)
        return 0
    return 1


def ipmitool(state, item, args):
    import getpass
    ipmi = item["ipmi"]
    lan, users = ipmi["lan"], ipmi["users"]
    if args[:2] == ["-I", "lanplus"]:   # over the network to the BMC: address, LAN access, user and password
        if "-a" not in args or "-P" in args or "-E" in args:
            print("fake ipmitool wants the password prompted (-a)", file=sys.stderr)
            return 9
        target, name = args[args.index("-H") + 1], args[args.index("-U") + 1]
        typed = getpass.getpass("Password: ")
        uid = next((key for key, user in users.items() if user.get("name") == name), None)
        user = users.get(uid, {})
        if (lan["ip"] != target or ipmi.get("access", "always available") != "always available"
                or ipmi.get("lan_sessions_fail") or not user.get("enabled") or not user.get("ipmi")
                or ipmi["passwords"].get(uid) != typed):
            print("Error: Unable to establish IPMI v2 / RMCP+ session", file=sys.stderr)
            return 1
        if args[args.index("-a") + 1:] == ["chassis", "power", "status"]:
            print("Chassis Power is on")
            return 0
        return 1
    if ipmi.get("unavailable"):
        print("Could not open device at /dev/ipmi0 or /dev/ipmi/0 or /dev/ipmidev/0: No such file or directory",
              file=sys.stderr)
        return 1
    # ufm01 on 2026-10-20: the iDRAC refused every in-band write (completion code 0xd4).
    if ipmi.get("refuse_writes") and args[:2] in (["lan", "set"], ["user", "set"], ["channel", "setaccess"],
                                                   ["user", "enable"]):
        return 1
    if args[:2] == ["channel", "info"]:
        mode = ipmi.get("access", "always available")
        print(f"Channel 0x{args[2]} info:\n  Channel Medium Type   : 802.3 LAN\n  Volatile(active) Settings\n"
              f"    Access Mode         : {mode}\n  Non-Volatile Settings\n    Access Mode         : {mode}")
        return 0
    if args[:2] == ["lan", "print"]:
        for key, value in (("Set in Progress", "Set Complete"), ("IP Address Source", lan["source"]),
                           ("IP Address", lan["ip"]), ("Subnet Mask", lan["mask"]),
                           ("MAC Address", "02:00:00:00:b0:01"), ("Default Gateway IP", lan["gw"]),
                           ("Default Gateway MAC", "00:00:00:00:00:00")):
            print(f"{key:<24}: {value}")
        return 0
    if args[:2] == ["lan", "set"]:
        rest = args[3:]
        if rest == ["access", "on"]:
            ipmi["access"] = "always available"
            print(f"Set Channel Access for channel {args[2]} was successful.")
        elif rest == ["ipsrc", "static"]:
            lan["source"] = "Static Address"
        elif rest[:1] == ["ipaddr"] and len(rest) == 2:
            lan["ip"] = rest[1]
            print(f"Setting LAN IP Address to {rest[1]}")
        elif rest[:1] == ["netmask"] and len(rest) == 2:
            lan["mask"] = rest[1]
            print(f"Setting LAN Subnet Mask to {rest[1]}")
        elif rest[:2] == ["defgw", "ipaddr"] and len(rest) == 3:
            lan["gw"] = rest[2]
            print(f"Setting LAN Default Gateway IP to {rest[2]}")
        else:
            return 1
        save(state)
        return 0
    if args[:2] == ["user", "list"]:
        print("ID  Name             Callin  Link Auth  IPMI Msg   Channel Priv Limit")
        for number in range(1, 17):
            user = users.get(str(number), {})
            print(f"{number:<4}{user.get('name', ''):<17}{'true':<8}{str(user.get('link', False)).lower():<11}"
                  f"{str(user.get('ipmi', False)).lower():<11}{user.get('priv', 'NO ACCESS')}")
        return 0
    if args[:3] == ["user", "set", "name"] and len(args) == 5:
        users[args[3]] = {"name": args[4], "link": False, "ipmi": False, "priv": "NO ACCESS", "enabled": False}
        if ipmi.get("lose_password_after_create"):   # ufm01 2026-10-21: the first password did not take
            ipmi.setdefault("lose_next", []).append(args[3])
        if ipmi.get("needs_settle"):   # I-010: right after the name the BMC does not take a password yet
            ipmi.setdefault("unsettled", []).append(args[3])
        save(state)
        return 0
    if args[:2] == ["user", "test"] and len(args) == 4:
        typed = getpass.getpass(f"Password for user {args[2]}: ")
        if ipmi["passwords"].get(args[2]) == typed:
            print("Success")
            return 0
        print("Failure: password incorrect")
        return 1
    if args[:3] == ["user", "set", "password"]:
        if len(args) != 4:
            print("fake ipmitool refuses passwords in argv", file=sys.stderr)
            return 9
        first = getpass.getpass(f"Password for user {args[3]}: ")
        second = getpass.getpass(f"Password for user {args[3]}: ")
        if first != second:
            print("Passwords do not match.")
            return 1
        if args[3] in ipmi.get("unsettled", []):   # lost; by the next attempt the BMC has settled
            ipmi["unsettled"].remove(args[3])
        elif args[3] in ipmi.get("lose_next", []) or ipmi.get("ignore_passwords"):
            if args[3] in ipmi.get("lose_next", []):
                ipmi["lose_next"].remove(args[3])
        else:
            ipmi["passwords"][args[3]] = first
        save(state)
        print(f"Set User Password command successful (user {args[3]})")
        return 0
    if args[:2] == ["channel", "setaccess"]:
        user = users[args[3]]
        options = dict(value.split("=", 1) for value in args[4:])
        user["link"], user["ipmi"] = options.get("link") == "on", options.get("ipmi") == "on"
        if options.get("privilege") == "4":
            user["priv"] = "ADMINISTRATOR"
        save(state)
        print(f"Set User Access (channel {args[2]} id {args[3]}) successful.")
        return 0
    if args[:2] == ["user", "enable"]:
        users[args[2]]["enabled"] = True
        save(state)
        return 0
    if args[:2] == ["channel", "getaccess"]:
        user = users.get(args[3], {})
        print("Maximum User IDs     : 16")
        print(f"Enabled User IDs     : {sum(1 for value in users.values() if value.get('enabled'))}")
        print()
        for key, value in (("User ID", args[3]), ("User Name", user.get("name", "")), ("Fixed Name", "No"),
                           ("Access Available", "call-in / callback"),
                           ("Link Authentication", "enabled" if user.get("link") else "disabled"),
                           ("IPMI Messaging", "enabled" if user.get("ipmi") else "disabled"),
                           ("Privilege Level", user.get("priv", "NO ACCESS")),
                           ("Enable Status", "enabled" if user.get("enabled") else "disabled")):
            print(f"{key:<21}: {value}")
        return 0
    return 1


FAKE_UPGRADE_SH = "#!/bin/bash\nexec ufm-fake-os-upgrade {version} \"$@\"\n"
FAKE_IMAGE = "fake appliance image\n"
STATUS_LOG = "var/log/ufm_os_upgrade_26.07.24-9_status.log"


def stamp():
    import time
    return time.strftime("%Y%m%d-%H_%M_%S")


def ufm_os_upgrade(state, item, base, args):
    """Mimics ufm-os-upgrade.sh from ufm-manual.log, including the reboot and first boot."""
    import glob, time
    version, options = args[0], args[1:]
    if options != ["--appliance-sw-upgrade", "-r", "-y"]:
        return 9
    log = os.path.join(base, STATUS_LOG)

    def line(step, outcome):
        with open(log, "a") as handle:
            handle.write(f"{stamp()}: {step:<36}[{outcome:<10}]\n")

    item["os_upgrade_runs"] = item.get("os_upgrade_runs", 0) + 1
    item["upgrade_saw_ufm_enterprise"] = item.get("services", {}).get("ufm-enterprise", "active")
    item["upgrade_tty"] = os.isatty(0)
    item["upgrade_needrestart_suspend"] = os.environ.get("NEEDRESTART_SUSPEND")
    save(state)
    line("UFM_OS_UPGRADE", "STARTED")
    if item.get("upgrade_hangs"):
        return 0
    if item.get("upgrade_fails"):
        # ufm-os-upgrade.sh 2.6.1-5 (04 Q-114): a fatal step logs its own FAILED and exits at once; the script
        # never writes UFM-OS-UPGRADE FAILED
        line("APPLIANCE-UPGRADE", "FAILED")
        return 1
    line("APPLIANCE-UPGRADE", "PASSED")
    line("TELEMETRY-REQUIREMENTS-UPGRADE", "PASSED")
    if item.get("upgrade_stuck_after") == "TELEMETRY-REQUIREMENTS-UPGRADE":
        # I-008: needrestart's `systemctl restart` waits on mdcheck_start; the upgrade goes on once released
        for marker in glob.glob(base + ".bg.*"):
            try:
                os.unlink(marker)
            except OSError:
                pass
        released = base + ".upgrade-released"
        deadline = time.monotonic() + 30
        while not os.path.exists(released):
            if time.monotonic() > deadline:
                return 1
            time.sleep(0.01)
        open(f"{base}.bg.resume.{os.getpid()}", "w").close()
    line("PACKAGES-UPGRADE", "PASSED")
    if item.get("upgrade_non_fatal_failed"):
        # ufm-os-upgrade.sh 2.6.1-5 (04 Q-111): a missing ufmcli package is logged FAILED and the run goes on
        line("UFMCLI-PREPERATION", "FAILED")
    line("UFM-OS-UPGRADE", "PASSED")
    state = load()
    state["ufms"][os.environ["FAKE_UFM_NAME"]]["down_sessions"] = 2   # the reboot: next two logins time out
    save(state)
    new_boot_id(base)
    release = os.path.join(base, "etc/ufm-release")
    text = open(release).read() if os.path.exists(release) else ""
    kept = [entry for entry in text.splitlines() if not entry.startswith("UFM_APPLIANCE=")]
    with open(release, "w") as handle:
        handle.write("\n".join(kept + [f"UFM_APPLIANCE={version}"]) + "\n")
    for relative, text in item.get("upgrade_resets", {}).items():
        with open(os.path.join(base, relative), "w") as handle:
            handle.write(text)
    if item.get("upgrade_non_fatal_failed"):
        line("UFMCLI-UPGRADE", "FAILED")   # the first-boot script logs it and still exits 0 (04 Q-111)
    line("UFM-OS-FIRSTBOOT", "PASSED")
    return 0


def systemd_run(args, base):
    import glob, subprocess, time
    index, delay, unit, env = 0, 0, "", dict(os.environ)
    while index < len(args) and args[index].startswith("--"):
        if args[index] == "--unit":
            index += 1
            unit = args[index]
        elif args[index].startswith("--on-active="):
            delay = int(args[index].split("=", 1)[1])
        elif args[index].startswith("--setenv="):
            key, _sep, value = args[index][len("--setenv="):].partition("=")
            env[key] = value
        index += 1
    command = args[index:]
    if unit:
        os.makedirs(os.path.dirname(unit_path(base, unit)), exist_ok=True)
        with open(unit_path(base, unit), "w") as handle:
            handle.write("active\n")
    bg_marker = f"{base}.bg.{os.getpid()}"
    os.makedirs(os.path.dirname(bg_marker), exist_ok=True)
    open(bg_marker, "w").close()
    if os.fork() == 0:
        try:
            os.setsid()
            null = os.open(os.devnull, os.O_RDWR)
            for descriptor in (0, 1, 2):
                os.dup2(null, descriptor)
            time.sleep(min(delay, 0.05))
            code = subprocess.call(command, env=env)
            if unit:
                with open(unit_path(base, unit), "w") as handle:
                    handle.write("inactive\n")
        finally:
            for marker in glob.glob(base + ".bg.*"):
                try:
                    os.unlink(marker)
                except OSError:
                    pass
        os._exit(code)
    return 0


def ping_ok(state, item, args):
    target, device = args[-1], args[args.index("-I") + 1] if "-I" in args else None
    if device == MGMT:
        local = {"oper": "up", "addrs": item.get("ipv4", "").split()}
    else:
        local = item.get("ifaces", {}).get(device, {}) if device else {"oper": "up", "addrs": ["any"]}
    if local.get("oper") != "up" or not local.get("addrs"):
        return False
    for other in state["ufms"].values():
        if other is item:
            continue
        if device in (None, MGMT) and target in [value.split("/")[0] for value in other.get("ipv4", "").split()]:
            return True
        # back-to-back links: only the same-named interface on the peer answers
        for peer_device, info in other.get("ifaces", {}).items():
            if (device in (None, peer_device) and info.get("oper") == "up"
                    and target in [value.split("/")[0] for value in info.get("addrs", [])]):
                return True
    host = state.get("lan_hosts", {}).get(target)
    return bool(host and host.get("icmp", True) and device in (None, MGMT))


def short(item):
    return item.get("hostname", "").split(".")[0]


def first_address(text):
    return text.split()[0].split("/")[0] if text.split() else ""


def ha_status_text(state, ha):
    """`ufm_ha_cluster status` in the Pacemaker 2 layout ufm01 printed on 2026-10-22. Before
    `ufm_ha_cluster start` the layout is inferred: the resources are Stopped (disabled)."""
    master, standby = state["ufms"][ha["master"]], state["ufms"][ha["standby"]]
    m, s = ha.get("names", [short(master), short(standby)])
    synced = ha.get("sync_left", 0) <= 0
    if ha.get("started"):
        clone = f"    * Promoted: [ {m} ]\n    * Unpromoted: [ {s} ]"
        running = f"Started {m}"
        enterprise = "Stopped" if master.get("ha_enterprise_fails") else running
    else:
        clone = f"    * Stopped (disabled): [ {m} {s} ]"
        running = enterprise = "Stopped (disabled)"
    return f"""Reading configuration from /var/lib/ufm_ha/ha_state
Loading enabled add-ons from registry
Cluster name: ufmcluster
Cluster Summary:
  * Stack: corosync (Pacemaker is running)
  * Current DC: {m} (version 2.1.6-6fdc9deea29) - partition with quorum
  * 2 nodes configured
  * 7 resource instances configured

Node List:
  * Online: [ {m} {s} ]

Full List of Resources:
  * Clone Set: ha_data_drbd-clone [ha_data_drbd] (promotable):
{clone}
  * Resource Group: ufmcluster-grp:
    * ha_data_file_system       (ocf:heartbeat:Filesystem):      {running}
    * cluster_virtual_ip_0      (ocf:heartbeat:IPaddr2):         {running}
    * ufm-ha-watcher    (systemd:ufm-ha-watcher):        {running}
    * ufm-enterprise    (systemd:ufm-enterprise):        {enterprise}
  * ha-monitor  (systemd:ha-monitor):    {running}

Daemon Status:
  corosync: active/enabled
  pacemaker: active/enabled
  pcsd: active/enabled

DRBD Status:
  DRBD_RESOURCE:              [ha_data]
  DRBD_CONNECTIVITY:          [{'Connected' if synced else 'SyncSource'}]
  DISK_STATE:                 [UpToDate]
  DRBD_ROLE:                  [Primary]
  PEER_DISK_STATE:            [{'UpToDate' if synced else 'Inconsistent'}]
  PEER_DRBD_ROLE:             [Secondary]
VIRTUAL_IP:                   [{ha['vip']}]"""


def ufm_ha_cluster(state, item, name, args):
    """`ufm_ha_cluster config/start/status` as the owner ran them on 2026-10-22."""
    ha = state.get("ha", {})
    if args[:1] == ["config"]:
        options = dict(zip(args[1::2], args[2::2]))
        role = options.get("-r")
        item.setdefault("ha_config_calls", []).append(args[1:])
        item["ha_config_stdout_tty"] = os.isatty(1)
        item["ha_saw_ufm_enterprise"] = item.get("services", {}).get("ufm-enterprise", "active")
        item["ha_saw_default_cluster"] = bool(item.get("default_cluster"))
        state.setdefault("ha_order", []).append(f"{name}:{role}")
        save(state)
        print(f"Assigning CLI IPs to nodes (role: {role})")
        print("Setting Cluster Password")
        # passwd fed by the tool itself; a session that saw this line would take it for a password change
        print(": ".join(["New password", "Retype new password", "passwd", "password updated successfully"]))
        if item.get("ha_config_fails"):
            print("Error: DRBD preflight validation failed (fake)")
            return 1
        peer_name = next(key for key in state["ufms"] if key != name)
        peer = state["ufms"][peer_name]
        expected = {"--local-primary-ip": first_address(" ".join(item["ifaces"]["eno8403"]["addrs"])),
                    "--peer-primary-ip": first_address(" ".join(peer["ifaces"]["eno8403"]["addrs"])),
                    "--local-secondary-ip": first_address(item["ipv4"]),
                    "--peer-secondary-ip": first_address(peer["ipv4"])}
        wrong = {key: options.get(key) for key, value in expected.items() if options.get(key) != value}
        if wrong or role not in ("standby", "master") or ("--virtual-ip" in options) != (role == "master"):
            print(f"Error: unexpected arguments (fake): {wrong}")
            return 2
        if role == "standby":
            state["ha"] = {"standby": name}
        else:
            if ha.get("standby") != peer_name:
                print("Error: the peer is not configured as standby (fake)")
                return 1
            state["ha"] = dict(ha, master=name, vip=options["--virtual-ip"], started=False,
                               sync_left=state.get("ha_sync_polls", 2))
        save(state)
        print("[*] Configuring HA cluster done.")
        if role == "master":
            print("Once DRBD sync is completed, you can start HA cluster using: ufm_ha_cluster start")
        return 0
    if args == ["failover"]:
        if ha.get("master") != name or not ha.get("started"):
            print("Error: this node is not the HA master (fake)")
            return 1
        old, new = state["ufms"][name], state["ufms"][ha["standby"]]
        old["ipv4"] = " ".join(value for value in old["ipv4"].split() if not value.startswith(ha["vip"] + "/"))
        new["ipv4"] = f"{new['ipv4']} {ha['vip']}/23"
        ha["master"], ha["standby"] = ha["standby"], name
        ha["failovers"] = ha.get("failovers", 0) + 1
        load_shared_configuration(state, ha)
        save(state)
        print("Cleaned up all resources on all nodes")
        print("Migration will take effect until: 2026-10-22 06:35:59Z")
        return 0
    if args == ["start"]:
        if ha.get("master") != name:
            print("Error: HA cluster is not configured on this node (fake)")
            return 1
        ha["started"] = True
        load_shared_configuration(state, ha)
        if not item.get("ha_enterprise_fails"):
            item.setdefault("services", {})["ufm-enterprise"] = "active"
        item["ipv4"] = f"{item['ipv4']} {ha['vip']}/23"   # IPaddr2 adds the VIP on the management port
        save(state)
        return 0
    if args == ["status"]:
        if not ha.get("master") or name not in (ha["master"], ha["standby"]):
            if item.get("default_cluster"):
                # I-009 (问题文档 :648-655, an excerpt): pacemaker's own single-node cluster on a freshly
                # upgraded UFM; the exit code was not recorded (inferred: not 0 after the Error line).
                print("Error: HA is not configured or is configured with old settings, please configure / "
                      "reconfigure it before running HA cluster commands.\nCluster name: debian\n"
                      "  * 1 node configured\n  * 0 resource instances configured\nNode List:\n"
                      f"  * Online: [ {item['hostname']} ]\nFull List of Resources:\n  * No resources")
                return 1
            if item.get("pcs_calls"):
                print("Error: HA Cluster is not configured!")   # after `pcs cluster stop --force` (问题文档 :668)
                return 1
            # inferred: on a node without a cluster pcs cannot read the cluster information base
            print("Error: error running crm_mon, is pacemaker running?")
            return 1
        if ha.get("failovers") and ha.get("status_errors", 0) > 0:
            # v3.1.6 B7 (Q-084/Q-086 timing): the cluster is still settling after the failover
            ha["status_errors"] -= 1
            save(state)
            print("Error: error running crm_mon, is pacemaker running?")
            return 1
        print(ha_status_text(state, ha))
        return 0
    return 2


def pcs(state, item, args):
    """`pcs cluster stop --force` as the owner ran it on the default cluster (问题文档 I-009 :665-669): without
    --force pcs refuses, since a single-node cluster loses its quorum (refusal wording inferred)."""
    item.setdefault("pcs_calls", []).append(args)
    save(state)
    if args[:2] != ["cluster", "stop"]:
        print(f"fake pcs: unsupported {args}", file=sys.stderr)
        return 2
    if "--force" not in args:
        print("Error: Stopping the node(s) will cause a loss of the quorum, use --force to override")
        return 1
    item["default_cluster"] = False
    save(state)
    return 0


def read_shared(files, path):
    """A file of /opt/ufm/files on the DRBD volume, or None."""
    local = os.path.join(files, path[len("/opt/ufm/files/"):]) if path.startswith("/opt/ufm/files/") else ""
    return open(local).read() if local and os.path.isfile(local) else None


def opensm_root_rule(files):
    """v3.1.6 B7: the root port group OpenSM loads, as in the owner's manual configuration (问题文档 18.2): the
    last active pgrp_policy_file and root_guid_file lines of opensm.conf; root_guid_file names root_switches and
    the policy file has that port-group with a port-regexp. None when any part is missing (no root group)."""
    conf = read_shared(files, "/opt/ufm/files/conf/opensm/opensm.conf") or ""
    active = {}
    for line in conf.splitlines():
        parts = line.split(None, 1)
        if parts and parts[0] in ("pgrp_policy_file", "root_guid_file"):
            active[parts[0]] = parts[1].strip() if len(parts) > 1 else ""
    roots = read_shared(files, active.get("root_guid_file", ""))
    policy = read_shared(files, active.get("pgrp_policy_file", ""))
    if roots is None or policy is None or "root_switches" not in [line.strip() for line in roots.splitlines()]:
        return None
    rule, inside = None, False
    for line in policy.splitlines():
        text = line.strip()
        if text == "port-group":
            inside, name, regexp = True, "", ""
        elif text == "end-port-group" and inside:
            inside = False
            if name == "root_switches":
                rule = regexp
        elif inside and text.startswith("name:"):
            name = text[len("name:"):].strip()
        elif inside and text.startswith("port-regexp:"):
            regexp = text[len("port-regexp:"):].strip()
    return rule


def load_shared_configuration(state, ha):
    """ufm-enterprise starting on the master reads gv.cfg and the licenses from /opt/ufm/files; with
    multi_port_sm = ha_enabled and ib1 added, opensm runs on both smi ports (ufm-manual.log 2085-2087).
    v3.1.6 B7 (问题文档 18.2, 20.4): OpenSM also loads the root port group, logs
    `osm_create_port_grp: New Port Group Added: root_switches` and dumps NODES and SWITCHES with each ASIC's
    Rank (the section layout of tools/ib-tool-Jie/ib_tool_box/lib/parsers/smdb.py): the matched switches are
    rank 0, the others 1. Without a root group OpenSM ranks by itself, here the spines 0 (inferred: on a
    two-tier fabric its own choice may look the same). state: keep_smdb (no new dump), rank_override
    {guid: rank}, no_load_event, no_smdb_sections, one_smi (gv.cfg not taken: one smi line)."""
    import re
    files = os.path.join(shared_dir(), "opt/ufm/files")
    gv = open(os.path.join(files, "conf/gv.cfg")).read() if os.path.exists(os.path.join(files, "conf/gv.cfg")) else ""
    master = state["ufms"][ha["master"]]
    lines = [f'{master.get("hca_guid", "0x0200000000000a01")}, VALID    , MAIN     ,    0, "smi0:1"']
    if "multi_port_sm = ha_enabled" in gv and "additional_fabric_interfaces = ib1" in gv and not state.get("one_smi"):
        lines.append(f'{master.get("hca_guid2", "0x0200000000000a02")}, VALID    , AUXILIARY,    0, "smi1:1"')
    rule = opensm_root_rule(files)
    if not state.get("no_smdb_sections"):
        lines += ["START_NODES", "SystemImageGUID, NodeGUID, NodeType, ExtNodeType, NumPorts, VendorID, DeviceID, NodeDesc",
                  '0x0200000000000a00, 0x0200000000000a00, 1, 0, 2, 713, 4131, "ufm-host mlx5_0"']
        lines += [f'{guid}, {guid}, 2, 0, 149, 713, 54004, "{description}"' for guid, description in state.get("fabric", [])]
        lines += ["END_NODES", "START_SWITCHES",
                  "NodeGUID, NumPorts, Status, Rank, Coordinate, ISSU, SharpMLIDStart, SharpMLIDEnd"]
        for guid, description in state.get("fabric", []):
            name = description.split(";", 1)[-1].split(":", 1)[0]
            rank = 0 if (re.search(rule, name) if rule else "spine" in name) else 1
            rank = state.get("rank_override", {}).get(guid, rank)
            lines.append(f"{guid}, 149, 0, {rank}, 0xffffffff, 0, 0, 0")
        lines.append("END_SWITCHES")
    os.makedirs(os.path.join(files, "log"), exist_ok=True)
    if not (state.get("keep_smdb") and os.path.exists(os.path.join(files, "log/opensm-smdb.dump"))):
        with open(os.path.join(files, "log/opensm-smdb.dump"), "w") as handle:
            handle.write("\n".join(lines) + "\n")
    with open(os.path.join(files, "log/opensm.log"), "a") as handle:
        handle.write("Nov 17 10:00:00 000001 [0001] 0x02 -> osm_opensm_init: OpenSM started\n")
        if rule and not state.get("no_load_event"):
            handle.write("Nov 17 10:00:02 000002 [0001] 0x02 -> osm_create_port_grp: "
                         "New Port Group Added: root_switches,  1 rules in group\n")
    licenses = os.path.join(files, "licenses")
    ha["loaded_licenses"] = sorted(os.listdir(licenses)) if os.path.isdir(licenses) else []


def docker(state, name, args):
    """`docker exec ufm ...` on the HA master: ibswitches and ufmlicense."""
    ha = state.get("ha", {})
    if args[:2] != ["exec", "ufm"] or ha.get("master") != name or not ha.get("started"):
        print("Error response from daemon: container ufm is not running", file=sys.stderr)
        return 1
    # the fake bash moved /opt/ufm/ into the sandbox, so match on the end of the path
    if len(args) == 3 and args[2].endswith("/opt/ufm/opensm/sbin/ibswitches"):
        print("src/query_smp.c:199; umad (DR path slid 0; dlid 0; 0,1,75) bad status 110; Connection timed out",
              file=sys.stderr)
        for guid, description in state.get("fabric", []):
            print(f'Switch  : {guid} ports 149 "{description}" enhanced port 0 lid 11 lmc 0')
        return 0
    if args[2:] == ["ufmlicense"]:
        # v3.1.6 B7 (Q-086): reads after a failover are counted, so a test can show an unchanged license is not read
        ha["ufmlicense_reads"] = ha.get("ufmlicense_reads", 0) + (1 if ha.get("failovers") else 0)
        save(state)
        rule = "|" + "-" * 120 + "|"
        print(rule)
        print("|   Customer ID   |     SN     |        swName      |        Type         |   MAC Address   "
              "|   Exp. Date   |Limit| Functionality | Status |")
        print(rule)
        print("|986799359        |1234567899  |UFM Enterprise      |Evaluation           |NA               "
              "|2026-11-21     |1024 |Advanced       |Valid   |")
        for _license in ha.get("loaded_licenses", []):
            for node in sorted(state["ufms"]):
                status = "Valid" if node == ha["master"] and not ha.get("license_invalid") else "Invalid"
                print(f"|986799359        |7777777777  |UFM Enterprise      |Subscription         "
                      f"|{state['ufms'][node]['reported_mac']}|2027-10-21     |1024 |Advanced       |{status}   |")
        print(rule)
        return 0
    print(f"fake docker: unsupported {args}", file=sys.stderr)
    return 2


def drbdadm(state, name):
    ha = state.get("ha", {})
    if ha.get("master") != name:
        print("ha_data: No such resource")
        return 10
    left = ha.get("sync_left", 0)
    if left > 0:
        ha["sync_left"] = left - 1
        save(state)
        print(f"ha_data role:Primary\n  disk:UpToDate\n  peer role:Secondary\n"
              f"    replication:SyncSource peer-disk:Inconsistent done:{100 - 10 * min(left, 9):.2f}")
    else:
        print("ha_data role:Primary\n  disk:UpToDate\n  peer role:Secondary\n"
              "    replication:Established peer-disk:UpToDate")
    return 0


def main():
    tool, args = os.path.basename(sys.argv[0]), sys.argv[1:]
    if tool == "nohup":
        import signal
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        os.execvp(args[0], args)
    if tool == "timeout":
        index = 0
        while args[index].startswith("-"):
            index += 2 if args[index] in ("-k", "-s") else 1
        os.execvp(args[index + 1], args[index + 1:])
    name = os.environ["FAKE_UFM_NAME"]
    state = load()
    item, base = state["ufms"][name], base_dir(name)
    if tool in ("ipmitool", "sleep"):   # v3.1.9 B3 (I-010): the order of the IPMI commands and the waits
        with open(base + ".ipmi-events", "a") as handle:
            handle.write(" ".join([tool] + args) + "\n")
    if tool == "sleep":
        if args == ["10"]:
            # 指导 WP-6 第 3 项「不真睡」: the 10 s wait after a new IPMI user returns at once; a BMC that needs it
            # (state "needs_settle") now takes the password of the users it just created.
            item["ipmi"]["unsettled"] = []
            save(state)
        return 0
    if tool == "ufm_ha_cluster":
        return ufm_ha_cluster(state, item, name, args)
    if tool == "pcs":
        return pcs(state, item, args)
    if tool == "drbdadm" and args == ["status"]:
        return drbdadm(state, name)
    if tool == "docker":
        return docker(state, name, args)
    if tool == "ufm_enterprise_sanity.sh":
        print("Checking Service...")
        if state.get("sanity_fails") or not state.get("ha", {}).get("started"):
            print("Failed")
            return 1
        print("Done\nChecking Images...\nDone\nChecking Containers...\nDone\nChecking ufm REST server...\nDone")
        print("Sanity tests completed successfully!")
        return 0
    if tool == "wget" and "--spider" in args:
        if args[-1].endswith('.sha256') and args[-1] not in state.get("served", {}):
            print("  HTTP/1.1 404 Not Found",file=sys.stderr)
            return 8
        if args[-1] != state.get("image_url"):
            return 8
        if "-S" in args:
            print(f"  HTTP/1.1 200 OK\n  Content-Length: {len(FAKE_IMAGE)}", file=sys.stderr)
        return 0
    if tool == "wget":
        output, url = args[args.index("-O") + 1], args[-1]
        item.setdefault("wget", []).append(url)
        save(state)
        if url in state.get("served", {}):
            with open(output, "w") as handle:
                handle.write(state["served"][url])
            return 0
        if url != state.get("image_url"):
            print(f"{url}: 404 Not Found", file=sys.stderr)
            return 8
        with open(output, "w") as handle:
            handle.write(FAKE_IMAGE)
        return 0
    if tool == "tar" and args[:1] == ["-C"] and args[2:3] == ["-xf"]:
        image = os.path.basename(args[3])
        folder = os.path.join(args[1], image[:-len(".tar")])
        version = image[len("ufm-appliance-"):-len("-omu.x86_64.tar")]
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "ufm-os-upgrade.sh"), "w") as handle:
            handle.write(FAKE_UPGRADE_SH.format(version=version))
        item["extracted"] = item.get("extracted", 0) + 1
        save(state)
        return 0
    if tool == "ufm-fake-os-upgrade":
        return ufm_os_upgrade(state, item, base, args)
    if tool == "systemd-run":
        return systemd_run(args, base)
    if tool == "arping" and "-D" in args:
        return 1 if args[-1] in state.get("lan_hosts", {}) else 0   # DAD: 0 means nobody answered
    if tool == "ibstat":
        for number, physical in enumerate(item.get("ib_ports", []), 1):
            print(f"CA 'mlx5_{number - 1}'\n\tPort 1:\n\t\tState: Initializing\n\t\tPhysical state: {physical}")
        return 0
    if tool == "hostname":
        print(item.get("hostname", "localhost"))
        return 0
    if tool == "hostnamectl" and args[:1] == ["set-hostname"] and len(args) == 2:
        item["hostname"] = args[1]
        save(state)
        return 0
    if tool == "ip":
        if args[:4] == ["-4", "-o", "addr", "show"] and args[4:5] == ["dev"]:
            device = args[5]
            if device == MGMT:
                addresses = item.get("ipv4", "").split()
            else:
                info = item.get("ifaces", {}).get(device, {})
                addresses = info.get("addrs", []) if info.get("oper") == "up" else []
            for value in addresses:
                print(f"2: {device}    inet {value} scope global {device}")
            return 0
        if args == ["-4", "-o", "addr", "show"]:
            for device, values in [(MGMT, item.get("ipv4", "").split())] + [
                    (device, info.get("addrs", [])) for device, info in item.get("ifaces", {}).items()]:
                for value in values:
                    print(f"2: {device}    inet {value} scope global {device}")
            return 0
        if args[:3] == ["route", "show", "default"]:
            if item.get("default"):
                print(item["default"])
            return 0
        if args[:3] == ["neigh", "flush", "to"] and args[4:5] == ["dev"]:
            item.get("stale_neigh", {}).pop(args[3], None)
            save(state)
            return 0
        if args[:2] == ["neigh", "show"] and args[3:4] == ["dev"]:
            host = state.get("lan_hosts", {}).get(args[2])
            stale = item.get("stale_neigh", {}).get(args[2])   # cache left by a VIP that was just removed
            if host and args[4] == MGMT:
                print(f"{args[2]} dev {MGMT} lladdr {host['mac']} REACHABLE")
            elif stale and args[4] == MGMT:
                print(f"{args[2]} dev {MGMT} lladdr {stale} REACHABLE")
            elif args[2] in item.get("probed", []):
                print(f"{args[2]} dev {args[4]} FAILED")
            return 0
        return 1
    if tool == "netplan":
        return netplan(state, item, base, args)
    if tool == "networkctl" and args == ["reload"]:
        item.setdefault("networkctl", []).append("reload")
        save(state)
        return 1 if item.get("networkctl_fails") else 0
    if tool == "ipmitool":
        return ipmitool(state, item, args)
    if tool == "systemctl":
        return systemctl(state, item, args)
    if tool == "timedatectl":
        if args == ["show", "-p", "Timezone", "--value"]:
            print(item.get("timezone", "Etc/UTC"))
            return 0
        if args == ["show", "-p", "NTPSynchronized", "--value"]:
            print(item.get("ntp_synced", "no"))
            return 0
        if args[:1] == ["set-timezone"] and len(args) == 2:
            item["timezone"] = args[1]
            save(state)
            return 0
        if args == ["timesync-status"]:   # v3.1.9 B4 (I-011): systemd 255 layout (inferred)
            synced = item.get("ntp_synced", "no") == "yes"
            print("       Server: " + ("203.0.113.123 (ntp.ubuntu.com)" if synced else "(null) (ntp.ubuntu.com)"))
            print(" Packet count: " + ("5" if synced else "0"))
            return 0
        return 1
    if tool == "dig":
        # v3.1.9 B4 (I-011): every DNS server answers unless the state silences it; nothing really waits
        server = next((value[1:] for value in args if value.startswith("@")), "")
        if item.get("dns_reply", {}).get(server, item.get("dns_default", "answer")) == "timeout":
            print(";; connection timed out; no servers could be reached")
            return 9
        print("203.0.113.123")
        return 0
    if tool == "ssh-keygen" and args[:2] == ["-q", "-t"] and "-f" in args:
        path = args[args.index("-f") + 1]
        with open(path, "w") as handle:
            handle.write("PRIVATE KEY\n")
        with open(path + ".pub", "w") as handle:
            handle.write(f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{name.upper()}KEY root@{item.get('hostname')}\n")
        return 0
    if tool == "ssh":
        target = next(value for value in args if "@" in value)
        peer_ip = target.split("@", 1)[1]
        peer = next((key for key, value in state["ufms"].items() if value.get("answers_on") == peer_ip), None)
        if peer is None:
            print(f"ssh: connect to host {peer_ip} port 22: Connection timed out", file=sys.stderr)
            return 255
        own = os.path.join(base, "root/.ssh/id_ed25519.pub")
        blob = open(own).read().split()[1] if os.path.exists(own) else None
        peer_keys = os.path.join(base_dir(peer), "root/.ssh/authorized_keys")
        known = os.path.join(base, "root/.ssh/known_hosts")
        recorded = os.path.exists(known) and f"{peer_ip} " in open(known).read()
        if not recorded and "StrictHostKeyChecking=accept-new" not in args:
            # real ssh prints this regardless of LogLevel=ERROR
            print(f"No ED25519 host key is known for {peer_ip}.\nHost key verification failed.", file=sys.stderr)
            return 255
        if not blob or not os.path.exists(peer_keys) or blob not in open(peer_keys).read():
            print(f"{target}: Permission denied (publickey).", file=sys.stderr)
            return 255
        if not recorded:
            with open(known, "a") as handle:
                handle.write(f"{peer_ip} ssh-ed25519 HOSTKEY{peer}\n")
            if "LogLevel=ERROR" not in args:
                print(f"Warning: Permanently added '{peer_ip}' (ED25519) to the list of known hosts.",
                      file=sys.stderr)
        remote = args[args.index(target) + 1:]
        if remote != ["ip", "-o", "addr", "show"]:
            print(f"fake peer ssh: unsupported remote command {remote}", file=sys.stderr)
            return 127
        other = state["ufms"][peer]
        rows = [(MGMT, value) for value in other.get("ipv4", "").split()] + [
            (device, value) for device, info in other.get("ifaces", {}).items() for value in info.get("addrs", [])]
        for index, (device, value) in enumerate(rows, 2):
            print(f"{index}: {device}    inet {value} scope global {device}\\       valid_lft forever")
        return 0
    if tool == "ping":
        item.setdefault("probed", []).append(args[-1])
        save(state)
        return 0 if ping_ok(state, item, args) else 1
    if tool == "getent" and args[:1] == ["hosts"] and len(args) == 2:
        if args[1] == item.get("hostname"):
            print(f"198.19.0.1  {args[1]}")   # systemd-resolved synthesises the local host name
            return 0
        for line in open(os.path.join(base, "etc/hosts")).read().splitlines():
            if args[1] in line.split()[1:]:
                print(line)
                return 0
        return 2
    if tool == "sha256sum" and not args:
        import hashlib
        print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest() + "  -")
        return 0
    if tool == "sha256sum" and args == ["-c", "--status"]:
        import hashlib
        valid = True
        for line in sys.stdin.read().splitlines():
            digest, path = line.split(None, 1)
            valid &= hashlib.sha256(open(path.strip(), "rb").read()).hexdigest() == digest
        return 0 if valid else 1
    if tool == "setsid":
        os.setsid()
        os.execvp(args[0], args)
    if tool == "bash" and args and os.path.isfile(args[0]):
        script_body = rewrite(open(args[0]).read(), base)
        # A script on the simulated UFM starts in that node's home, not the read-only checkout.
        os.chdir(os.path.join(base, "root"))
        os.execv("/bin/bash", ["/bin/bash", "-c", script_body, args[0]] + args[1:])
    print(f"fake tool: unsupported {tool} {args}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
'''
FAKE_TOOL_NAMES = ("hostname", "hostnamectl", "ip", "netplan", "ipmitool", "sha256sum", "setsid", "bash",
                   "systemctl", "timedatectl", "getent", "ssh-keygen", "ssh", "ping", "wget", "tar",
                   "systemd-run", "ufm-fake-os-upgrade", "ibstat", "arping",
                   "ufm_ha_cluster", "drbdadm", "ufm_enterprise_sanity.sh", "nohup", "timeout", "docker", "pcs",
                   "networkctl", "sleep", "dig")
FAKE_TOOL = FAKE_TOOL.replace("# {networkd_units}\n", inspect.getsource(networkd_units))
TEST_KEY_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAITESTKEYmgmtserver"
UBUNTU_RESOLVED = "[Resolve]\n#DNS=\n#FallbackDNS=\n#Domains=\n#DNSSEC=no\n"
UBUNTU_TIMESYNCD = "[Time]\n#NTP=\n#FallbackNTP=ntp.ubuntu.com\n#RootDistanceMaxSec=5\n"
UFM_RELEASE_SHIPPED = "UFM_OS=25.10.24-9\nUFM_APPLIANCE=2.3.1-8\nUFM_ENTERPRISE=6.23.1-6\nUFM_HA=6.1.1-2\n"
IMAGE_URL = "http://198.51.103.200:8088/image/ufm-appliance-2.6.1-8-omu.x86_64.tar"
# /opt/ufm/files/conf/gv.cfg as shipped, abridged (ufm-manual.log 1180-1187 shows the [Server] keys)
GV_CFG_SHIPPED = """[Server]
fabric_interface = ib0
# disabled (default) | enabled (configure opensm with multiple GUIDs) | ha_enabled (configure multiport SM with high availability).
multi_port_sm = disabled
# When enabling multi_port_sm, specify here the additional fabric interfaces for OpenSM conf.
additional_fabric_interfaces =
ws_port = 8000

[Logging]
level = INFO
"""
# v3.1.6 B7: opensm.conf in its default state (问题文档 18.2, owner 2026-11-17): an active pgrp_policy_file (null)
# and root_guid_file at the standard path; no policy file, no root_guid.conf
OPENSM_CONF = ("# Port Group policy file\npgrp_policy_file (null)\n\n"
               "root_guid_file /opt/ufm/files/conf/opensm/root_guid.conf\n"
               "# 0x2 - The root_guid_file is complete for all ranks.\n")
PGRP_FILE = "/opt/ufm/files/conf/opensm/port_groups_policy_file.conf"
# the rule from ib.csv's one spine (问题文档 18.4 第 2 条): shape ew-spine{n}
SPINE_RULE = r"^(ew-spine[0-9]+)(\..*)?$"
ROOT_POLICY = f"port-group\nname: root_switches\nport-regexp: {SPINE_RULE}\nend-port-group\n"
OPENSM_CONF_DONE = OPENSM_CONF.replace("pgrp_policy_file (null)\n",
                                       f"#pgrp_policy_file (null)\npgrp_policy_file {PGRP_FILE}\n")
LICENSE_TEXT = "fixture license, not a real one\n"
LICENSE_URL = "http://198.51.103.200:8088/image/site.lic"
SPINE = "ew-spine001.site01.example.test"   # the ib row in OTHER_ROWS
# ibswitches as on ufm01: one Q3400 has four ASICs (U1-U4); listed out of order on purpose
FABRIC = [["0x02000000000001a1", f"MF0;{SPINE}:Q3400_RA/U2"], ["0x02000000000001a0", f"MF0;{SPINE}:Q3400_RA/U1"],
          ["0x02000000000002b0", "MF0;ew-leaf001.site01.example.test:Q3400_RA/U1"]]


def ufm_state(lladdr, password, expired, mac):
    """A freshly racked UFM: no IPv4, DHCP IPMI with only root, links as in ufm-manual.log."""
    return {"lladdr": lladdr, "password": password, "expired": expired, "reported_mac": mac,
            "ipv4": "", "answers_on": "", "hostname": "localhost", "default": "",
            "ifaces": {"eno8403": {"mac": "02:00:00:00:02:02", "oper": "up", "addrs": []},
                       "ib0": {"mac": "02:00:00:00:1b:00", "oper": "down", "addrs": []},
                       "ib1": {"mac": "02:00:00:00:1b:01", "oper": "down", "addrs": []}},
            "ipmi": {"lan": {"source": "DHCP Address", "ip": "0.0.0.0", "mask": "0.0.0.0", "gw": "0.0.0.0"},
                     "users": {"2": {"name": "root", "link": True, "ipmi": True, "priv": "ADMINISTRATOR",
                                     "enabled": True}},
                     "passwords": {}},
            "services": {"ufm-enterprise": "active"}, "ib_ports": [],
            "files": {"etc/systemd/resolved.conf": UBUNTU_RESOLVED,
                      "etc/systemd/timesyncd.conf": UBUNTU_TIMESYNCD,
                      "etc/hosts": "127.0.0.1\tlocalhost\n",
                      "etc/ufm-release": UFM_RELEASE_SHIPPED,
                      "usr/share/zoneinfo/Etc/UTC": "TZif2\n"}}


_SHARED_UFM_FIXTURE_CACHE = {
    "tools_tmp": None,
    "tools_dir": None,
    "inputs": {},
}


def _ensure_shared_ufm_tools():
    tdir = _SHARED_UFM_FIXTURE_CACHE["tools_dir"]
    if tdir is None or not tdir.exists():
        if _SHARED_UFM_FIXTURE_CACHE["tools_tmp"] is not None:
            _SHARED_UFM_FIXTURE_CACHE["tools_tmp"].cleanup()
        import yaml
        yaml_site = str(Path(yaml.__file__).resolve().parents[1])
        tmp = tempfile.TemporaryDirectory(prefix="ufm-shared-tools-")
        tdir = Path(tmp.name)
        for fname, body in (("ssh", FAKE_SSH), ("_local_tool.py", FAKE_LOCAL), ("_ufm_tool.py", FAKE_TOOL)):
            target = tdir / fname
            rendered = body.replace("{python}", sys.executable).replace("{yaml_site}", yaml_site)
            target.write_text(rendered, encoding="utf-8")
            target.chmod(0o755)
        _SHARED_UFM_FIXTURE_CACHE["tools_tmp"] = tmp
        _SHARED_UFM_FIXTURE_CACHE["tools_dir"] = tdir
    return tdir


def _ensure_shared_ufm_inputs(csv_rows):
    key = None if csv_rows is None else tuple(csv_rows)
    cached = _SHARED_UFM_FIXTURE_CACHE["inputs"].get(key)
    if cached is None or not cached[1].exists():
        if cached is not None:
            cached[0].cleanup()
        tmp = tempfile.TemporaryDirectory(prefix="ufm-shared-inputs-")
        inputs_dir = Path(tmp.name) / "inputs"
        inputs_dir.mkdir()
        make_inputs(inputs_dir, csv_rows=csv_rows)
        _SHARED_UFM_FIXTURE_CACHE["inputs"][key] = (tmp, inputs_dir)
        return inputs_dir
    return cached[1]


def _cleanup_shared_ufm_fixtures():
    tools_tmp = _SHARED_UFM_FIXTURE_CACHE["tools_tmp"]
    if tools_tmp is not None:
        tools_tmp.cleanup()
    _SHARED_UFM_FIXTURE_CACHE["tools_tmp"] = None
    _SHARED_UFM_FIXTURE_CACHE["tools_dir"] = None
    inputs_cache = _SHARED_UFM_FIXTURE_CACHE["inputs"]
    while inputs_cache:
        _key, (tmp, _inputs_dir) = inputs_cache.popitem()
        tmp.cleanup()


class FakeSshCase(unittest.TestCase):
    NEW, FACTORY, LEAF, OTHER = "New-Pw-2026!", "Factory-Pw-1", "Leaf-Pw-9", "Someone-Else-Pw"
    CSV_ROWS = None

    @classmethod
    def _ensure_shared_tools(cls):
        return _ensure_shared_ufm_tools()

    @classmethod
    def _ensure_template_inputs(cls):
        return _ensure_shared_ufm_inputs(cls.CSV_ROWS)

    def switches(self):
        return {"203.0.112.119": switch_state("oob-leaf117", LEAF_INTERFACES, LEAF_LINKS, LEAF_FDB, LEAF_NEIGH,
                                               LEAF_ADDRESSES_V4, reach=[UFM01_LL, UFM02_LL])}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.inputs = base / "inputs"
        shutil.copytree(self._ensure_template_inputs(), self.inputs)
        shared_tools = self._ensure_shared_tools()
        self.bin = base / "bin"
        self.bin.mkdir()
        (self.bin / "ssh").symlink_to(shared_tools / "ssh")
        (self.bin / "_local_tool.py").symlink_to(shared_tools / "_local_tool.py")
        for name in ("ip", "ping"):
            (self.bin / name).symlink_to("_local_tool.py")
        self.devbin = base / "devbin"
        self.devbin.mkdir()
        (self.devbin / "_ufm_tool.py").symlink_to(shared_tools / "_ufm_tool.py")
        for name in FAKE_TOOL_NAMES:
            (self.devbin / name).symlink_to("_ufm_tool.py")
        self.sandbox = base / "sandbox"
        self.state_path = base / "state.json"
        self.state = {
            "leaf_password": self.LEAF,
            "switches": self.switches(),
            "ufms": {
                "ufm01": ufm_state(UFM01_LL, self.NEW, False, "02:00:00:00:01:01"),
                "ufm02": ufm_state(UFM02_LL, self.FACTORY, True, "02:00:00:00:02:01"),
            },
        }
        self.old_env = {key: os.environ.get(key) for key in (
            "PATH", "FAKE_UFM_STATE", "FAKE_UFM_BIN", "FAKE_UFM_SANDBOX", "FAKE_LOCAL_KEY_BLOB")}
        os.environ["FAKE_LOCAL_KEY_BLOB"] = TEST_KEY_BLOB
        os.environ["PATH"] = f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}"
        os.environ["FAKE_UFM_STATE"] = str(self.state_path)
        os.environ["FAKE_UFM_BIN"] = str(self.devbin)
        os.environ["FAKE_UFM_SANDBOX"] = str(self.sandbox)

    def tearDown(self):
        for key, value in self.old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.tmp.cleanup()

    def run_login(self, allow_change=True, choose=None, action="login", ipmi_password="", upgrade_wait=(1, 1, 30),
                  apply=True, confirm=None, factory=None, confirm_new_password=None,
                  eth_password=None, ask_eth=None, ha_wait=(0, 60, 0, 60), direct_access=frozenset(),
                  ignore_cable_check=False, refresh_host_key=frozenset(), failover_settle=0):
        if not self.state_path.exists():
            self.state.setdefault("image_url", IMAGE_URL)
            self.state_path.write_text(json.dumps(self.state), encoding="utf-8")
        plan = ufm.build_plan(self.inputs)
        self.assertEqual(plan.errors, [])
        self.run_dir = run_dir = Path(self.tmp.name) / f"run-{len(os.listdir(self.tmp.name))}"
        run_dir.mkdir()
        lines = []
        creds = ufm.Credentials("root", self.NEW, self.FACTORY if factory is None else factory, "cumulus",
                                ipmi_password=ipmi_password, eth_password=eth_password)
        session = ufm.Session(plan, creds, 5, run_dir, lines.append, ask_eth or (lambda: self.LEAF),
                              choose=choose or (lambda items: items[0]), apply_wait=(4, 1, 8),
                              ask_ufm_password=lambda: self.NEW, upgrade_wait=upgrade_wait,
                              apply=apply, confirm=confirm, confirm_new_password=confirm_new_password,
                              ha_wait=ha_wait, direct_access=direct_access, ignore_cable_check=ignore_cable_check,
                              refresh_host_key=refresh_host_key)
        # v3.1.6 B7 (指导 8.18 注入点): the fixed wait after a real failover (Q-084, production 60 s) is 0 here unless
        # a test sets it, or every case reaching a failover would sleep a minute
        session.failover_settle = failover_settle
        self.session = session
        with ExitStack() as clock_stack:
            if ufm.time.sleep is _REAL_TIME_SLEEP:
                offset = [0.0]

                def _virtual_sleep(seconds):
                    if seconds == 0:
                        offset[0] += 0.25
                    elif seconds < 0.05:
                        _REAL_TIME_SLEEP(seconds)
                    else:
                        offset[0] += seconds

                clock_stack.enter_context(mock.patch.object(ufm.time, "sleep", _virtual_sleep))
                clock_stack.enter_context(
                    mock.patch.object(ufm.time, "monotonic", lambda: _REAL_TIME_MONOTONIC() + offset[0])
                )
            if action in ("trust", "ha_setup", "check", "config_upgrade_all", "ha_post_config_command"):
                results = {item.hostname.split(".")[0]: item for item in getattr(session, action)(plan.nodes)}
            else:
                results = {node.hostname.split(".")[0]: getattr(session, action)(node, allow_change)
                           for node in plan.nodes}
        calls_path = Path(str(self.state_path) + ".calls")
        calls = [json.loads(line) for line in calls_path.read_text().splitlines()] if calls_path.exists() else []
        logs = "".join(path.read_text(encoding="utf-8") for path in run_dir.iterdir())
        return results, json.loads(self.state_path.read_text()), calls, logs + "\n".join(lines)


class SimulatedLoginTest(FakeSshCase):
    def test_leaf_with_ipv4_svi_is_the_jump(self):
        results, _state, calls, _logs = self.run_login()
        self.assertEqual({short: (item.status, item.route["jump"], item.route["reason"], item.route["port"])
                          for short, item in results.items()},
                         {"ufm01": ("VERIFIED", "oob-leaf117", "LEAF", "swp17"),
                          "ufm02": ("VERIFIED", "oob-leaf117", "LEAF", "swp18")})

    def test_access_port_down_stops_before_any_ufm_login(self):
        leaf = self.state["switches"]["203.0.112.119"]
        leaf["interfaces"] = nv_interface_table([("swp17", "down", "", ""), ("swp18", "up", "", "")])
        # a port that is down holds no dynamic FDB entry (fixture made physical, v3.1.6 B0; D1b-O4 (a))
        leaf["fdb"] = LEAF_FDB.replace("02:00:00:00:01:01 dev swp17 vlan 1000 master br_default\n", "")
        results, _state, calls, _logs = self.run_login()
        # v3.1.6 B0 (D1b-O4 (a), B0-O5): a port that is down is pinged and read again like one that learned
        # nothing; still not learned -> CABLE_CHECK_FAILED with the port state in the report
        self.assertEqual(results["ufm01"].status, "CABLE_CHECK_FAILED")
        self.assertIn("swp17", results["ufm01"].detail)
        self.assertFalse([c for c in calls if UFM01_LL in c["remote"] and "ssh -6" in c["remote"]])
        self.assertEqual(results["ufm02"].status, "VERIFIED")

    def test_jump_routed_ufm_logs_in_over_oob_and_completes_forced_change(self):
        # v3.1.6 B0 (问题文档 :1544 第 4 条, :1656; I-037 rules 3, 5): a UFM cabled to a *jump goes by the jump
        # only, no IPv4 password attempt first; its link-local is the CSV MAC's EUI-64
        results, state, calls, logs = self.run_login()
        one, two = results["ufm01"], results["ufm02"]
        self.assertEqual((one.status, one.path, one.password), ("VERIFIED", "OOB-IPv6", "new"))
        self.assertEqual(one.neighbor, {"ipv6": UFM01_LL, "interface": "vlan1000", "vrf": "oob", "source": "CSV_EUI64"})
        self.assertEqual((two.status, two.path, two.password), ("VERIFIED", "OOB-IPv6", "changed"))
        self.assertEqual(two.neighbor["source"], "CSV_EUI64")
        # The forced change is detected first without answering it, confirmed (--apply), then performed.
        self.assertEqual([(a["path"], a["password"], a["outcome"]) for a in two.attempts], [
            ("OOB-IPv6", "new", "AUTH_REJECTED"),
            ("OOB-IPv6", "factory", "PASSWORD_CHANGE_REQUIRED"),
            ("OOB-IPv6", "factory", "PASSWORD_CHANGED"),
            ("OOB-IPv6", "new", "OK"),
        ])
        self.assertEqual((state["ufms"]["ufm02"]["password"], state["ufms"]["ufm02"]["expired"]), (self.NEW, False))
        snapshots = [c for c in calls if c["target"].startswith("cumulus@") and "ip -j address show" in c["remote"]]
        self.assertEqual(len(snapshots), 1, "leaf tables must be collected once per leaf")
        for secret in (self.NEW, self.FACTORY, self.LEAF):
            self.assertNotIn(secret, logs)

    def test_forced_change_is_not_performed_without_permission(self):
        results, state, _calls, _logs = self.run_login(allow_change=False)
        self.assertEqual(results["ufm02"].status, "PASSWORD_CHANGE_REQUIRED")
        self.assertEqual((state["ufms"]["ufm02"]["password"], state["ufms"]["ufm02"]["expired"]),
                         (self.FACTORY, True))
        self.assertEqual(results["ufm01"].status, "VERIFIED")

    def test_keyboard_interactive_retry_counts_as_a_rejected_password(self):
        # Docker finding S1: sshd re-asks "(root@host) Password:" after a wrong password.
        self.state["ufms"]["ufm02"]["kbd_interactive"] = True
        results, state, _calls, _logs = self.run_login()
        two = results["ufm02"]
        self.assertEqual(two.status, "VERIFIED", two.detail)
        self.assertEqual([(a["password"], a["outcome"]) for a in two.attempts if a["path"] == "OOB-IPv6"], [
            ("new", "AUTH_REJECTED"), ("factory", "PASSWORD_CHANGE_REQUIRED"), ("factory", "PASSWORD_CHANGED"),
            ("new", "OK")])
        self.assertEqual(state["ufms"]["ufm02"]["password"], self.NEW)

    def test_pam_unix_rejection_of_a_short_new_password_stops_at_once(self):
        # Docker finding S4: Ubuntu's pam_unix says "You must choose a longer password."
        self.state["ufms"]["ufm02"]["min_length"] = 20
        results, state, _calls, _logs = self.run_login()
        two = results["ufm02"]
        self.assertEqual(two.status, "NEW_PASSWORD_REJECTED")
        self.assertIn("You must choose a longer password", two.detail)
        self.assertEqual((state["ufms"]["ufm02"]["password"], state["ufms"]["ufm02"]["expired"]),
                         (self.FACTORY, True))

    def test_management_mac_mismatch_stops(self):
        self.state["ufms"]["ufm01"]["reported_mac"] = "02:00:00:00:01:02"
        results, _state, _calls, _logs = self.run_login()
        self.assertEqual(results["ufm01"].status, "IDENTITY_MISMATCH")

    def test_reachable_ipv4_never_touches_the_leaf(self):
        for item, address in (("ufm01", "198.51.101.130/23"), ("ufm02", "198.51.101.132/23")):
            self.state["ufms"][item].update(answers_on=address.split("/")[0], ipv4=address,
                                            expired=False, password=self.NEW)
        # v3.1.6 B0: cabled to a *jump these are jump-routed; the IPv4 path is the --direct-access one (问题文档 :1561-1562)
        results, _state, calls, _logs = self.run_login(direct_access=frozenset({"ufm01.site01.example.test", "ufm02.site01.example.test"}))
        self.assertEqual({r.status for r in results.values()}, {"VERIFIED"})
        self.assertEqual({r.path for r in results.values()}, {"IPv4"})
        self.assertFalse([c for c in calls if c["target"].startswith("cumulus@")])

    def test_ipv4_authentication_rejection_does_not_switch_path(self):
        self.state["ufms"]["ufm01"].update(answers_on="198.51.101.130", ipv4="198.51.101.130/23")
        self.state["ufms"]["ufm01"]["password"] = self.OTHER
        results, _state, calls, _logs = self.run_login(direct_access=frozenset({"ufm01.site01.example.test"}))
        self.assertEqual(results["ufm01"].status, "AUTH_REJECTED")
        self.assertEqual([(a["path"], a["password"]) for a in results["ufm01"].attempts],
                         [("IPv4", "new"), ("IPv4", "factory")])
        self.assertFalse([c for c in calls if c["target"].startswith("cumulus@")
                          and UFM01_LL in c["remote"]])

    def test_ipv4_address_not_on_management_interface_stops(self):
        self.state["ufms"]["ufm01"].update(answers_on="198.51.101.130", ipv4="198.18.0.5/24")
        results, _state, _calls, _logs = self.run_login(direct_access=frozenset({"ufm01.site01.example.test"}))
        self.assertEqual(results["ufm01"].status, "IDENTITY_MISMATCH")
        self.assertEqual([a["path"] for a in results["ufm01"].attempts], ["IPv4"])
        # v3.1.6 B0 (问题文档 :1565, :1569; I-037 rule 8): the netmask and the default route are checked too
        for change in ({"ipv4": "198.51.101.130/24"},
                       {"ipv4": "198.51.101.130/23", "default": "default via 198.51.101.1 dev eno8303 proto static"}):
            with self.subTest(change=change):
                state = json.loads(self.state_path.read_text())
                state["ufms"]["ufm01"].update(change)
                self.state_path.write_text(json.dumps(state))
                results, _state, _calls, _logs = self.run_login(direct_access=frozenset({"ufm01.site01.example.test"}))
                self.assertEqual(results["ufm01"].status, "IDENTITY_MISMATCH")
                self.assertEqual([a["path"] for a in results["ufm01"].attempts], ["IPv4"])


class SpineDirectTest(unittest.TestCase):
    def plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            return ufm.build_plan(make_inputs(tmp, csv_rows=OTHER_ROWS + SPINE_ROWS + [UFM01, UFM02]))

    def test_spine_rows_log_in_through_eth0_or_their_single_vlan_svi(self):
        plan = self.plan()
        self.assertEqual(plan.errors, [])
        self.assertEqual(plan.transits["oob-spine01"][0].login_ip, "203.0.113.201")
        self.assertEqual(plan.transits["oob-spine02"][0].login_ip, "203.0.113.202")

    def test_default_spine_inventory_and_explicit_names(self):
        plan = self.plan()
        self.assertEqual([t.hostname for t in ufm.select_spine_inventory(plan)],
                         ["oob-spine01", "oob-spine02.site01.example.test"])
        self.assertEqual([t.hostname for t in ufm.select_spine_inventory(plan, "oob-leaf115")], ["oob-leaf115"])
        for value in ("unknown", "oob-spine01,oob-spine01"):
            with self.subTest(value=value), self.assertRaises(ufm.UfmError):
                ufm.select_spine_inventory(plan, value)

    def test_lldp_candidates_need_up_remote_host_with_exact_identity(self):
        inventory = ufm.select_spine_inventory(self.plan())
        table = nv_interface_table([("swp49", "down", "oob-spine01", "swp1"),
                                    ("swp50", "up", "oob-spine010", "swp1"),
                                    ("swp51", "up", "OOB-SPINE02", "swp1"),
                                    ("swp52", "up", "oob-spine02.site01.example.test", "swp2")])
        table += " " * 125 + "Description: TO oob-spine01\n"
        self.assertEqual([t.hostname for t in ufm.lldp_spine_candidates(table, inventory)],
                         ["oob-spine02.site01.example.test"])
        self.assertEqual(ufm.lldp_spine_candidates("swp49 up up oob-spine01\n", inventory), [])

    def test_lldp_ambiguous_short_name_fails_closed(self):
        inventory = [ufm.Transit("oob-spine01.a.test", "eth_jump", "192.0.2.1"),
                     ufm.Transit("oob-spine01.b.test", "eth_jump", "192.0.2.2")]
        with self.assertRaises(ufm.UfmError):
            ufm.lldp_spine_candidates(nv_interface_table([("swp49", "up", "oob-spine01", "swp1")]), inventory)

    def test_vrr_macvlan_is_not_an_svi(self):
        self.assertEqual(ufm.vlan_svi_interfaces(SPINE_LINKS, "1000"), ["vlan1000"])
        self.assertEqual(ufm.vlan_svi_interfaces(SPINE_LINKS, "1000", "br_other"), [])
        self.assertEqual(ufm.vlan_svi_interfaces(SPINE_LINKS, "2000"), [])

    def test_svi_readiness_rules(self):
        self.assertTrue(ufm.svi_address_ready(address_rows(("vlan1000", "198.18.0.1/24", "fe80::1", "UP")),
                                              "vlan1000", require_ipv6=True))
        self.assertTrue(ufm.svi_address_ready(address_rows(("vlan1000", "198.18.0.1/24", None, "UP")), "vlan1000"))
        for rows in (address_rows(("vlan1000", None, "fe80::1", "UP")),
                     address_rows(("vlan1000", "198.18.0.1/24", None, "UP")),
                     address_rows(("vlan1000", "198.18.0.1/24", "fe80::1", "DOWN")),
                     address_rows(("vlan1000", None, "fe80::1", "UP"), ("vlan1000-v0", "198.18.0.1/24", None, "UP"))):
            with self.subTest(rows=rows):
                self.assertFalse(ufm.svi_address_ready(rows, "vlan1000", require_ipv6=True))
        tentative = address_rows(("vlan1000", "198.18.0.1/24", "fe80::1", "UP"))
        tentative[0]["addr_info"][1]["flags"] = ["tentative"]
        self.assertFalse(ufm.svi_address_ready(tentative, "vlan1000", require_ipv6=True))

    def test_address_snapshot_must_be_valid(self):
        for text in ("", "{}", "not-json", '[{"ifname":"vlan1000"}]'):
            with self.subTest(text=text), self.assertRaises(ufm.UfmError):
                ufm.parse_oob_addresses(text)

    def test_spine_neighbor_prefers_nd_then_eui64_and_rejects_conflicts(self):
        # v3.1.6 B0-O4 (a) (I-037 rule 5; D1b-O1 ①): a Spine's neighbour table is no longer read; the link-local
        # is always the CSV MAC's EUI-64 (问题文档 :1587 第 3 条, :1597)
        mac = "02:00:00:00:02:01"
        self.assertEqual(ufm.csv_neighbor(mac, "vlan1000", "oob"), ufm.Neighbor(UFM02_LL, "vlan1000", "oob", "CSV_EUI64"))
        self.assertFalse(hasattr(ufm, "spine_neighbor"), "no ND-first neighbour selection is left")


class SpineJumpLoginTest(FakeSshCase):
    CSV_ROWS = OTHER_ROWS + SPINE_ROWS + [UFM01, UFM02]
    SPINE2 = "oob-spine02.site01.example.test"

    def switches(self):
        spine1 = switch_state("oob-spine01", SPINE_INTERFACES, SPINE_LINKS, "", "",
                              address_rows(("eth0", "203.0.113.201/23", None, "UP"),
                                           ("vlan1000", "198.19.0.201/24", None, "UP"),
                                           ("vlan1000-v0", "198.19.0.1/24", None, "UP")),
                              reach=[UFM01_LL, UFM02_LL])
        spine2 = switch_state("oob-spine02", SPINE_INTERFACES, SPINE_LINKS, "",
                              f"{UFM02_LL} dev vlan1000 lladdr 02:00:00:00:02:01 REACHABLE\n",
                              address_rows(("eth0", "203.0.113.202/23", None, "UP"),
                                           ("vlan1000", "198.19.0.202/24", "fe80::202", "UP")),
                              reach=[UFM01_LL, UFM02_LL])
        leaf = switch_state("oob-leaf117", LEAF_INTERFACES, LEAF_LINKS, LEAF_FDB, LEAF_NEIGH,
                            LEAF_ADDRESSES_NO_V4, reach=[])
        return {"203.0.112.119": leaf, "203.0.113.201": spine1, "203.0.113.202": spine2}

    @staticmethod
    def nested_targets(calls):
        # v3.1.6 B0 (I-037 设计 :101): only the nested ssh is a login through the switch, not its ping
        return sorted({c["target"] for c in calls if "ip vrf exec" in c["remote"] and "ssh -6" in c["remote"]})

    def test_leaf_svi_without_ipv4_uses_the_only_qualified_spine_for_both_nodes(self):
        results, _state, calls, _logs = self.run_login()
        for short in ("ufm01", "ufm02"):
            route = results[short].route
            self.assertEqual(results[short].status, "VERIFIED", results[short].detail)
            self.assertEqual((route["leaf"], route["jump"], route["reason"], route["vlan"]),
                             ("oob-leaf117", self.SPINE2, "LEAF_SVI_HAS_NO_IPV4", "1000"))
            self.assertIn("oob-spine01", route["rejected"])
        self.assertEqual(results["ufm02"].neighbor["source"], "CSV_EUI64")   # v3.1.6 B0-O4 (a), I-037 rule 5
        self.assertEqual(results["ufm01"].neighbor,
                         {"ipv6": UFM01_LL, "interface": "vlan1000", "vrf": "oob", "source": "CSV_EUI64"})
        self.assertEqual(self.nested_targets(calls), ["cumulus@203.0.113.202"])
        for ip in ("203.0.112.119", "203.0.113.201", "203.0.113.202"):
            snapshots = [c for c in calls if c["target"] == f"cumulus@{ip}" and "ip -j address show" in c["remote"]]
            self.assertEqual(len(snapshots), 1, ip)
            self.assertFalse([c for c in calls if c["target"] == f"cumulus@{ip}" and "exec hostname" in c["remote"]],
                             "switch identity is checked by address, never by host name")

    def test_one_random_choice_per_leaf_is_reused_for_the_second_node(self):
        self.state["switches"]["203.0.113.201"]["addresses"] = address_rows(
            ("eth0", "203.0.113.201/23", None, "UP"), ("vlan1000", "198.19.0.201/24", "fe80::201", "UP"))
        picks = []

        def choose(items):
            picks.append([spine.hostname for spine, _neighbor in items])
            return items[-1]
        results, _state, calls, _logs = self.run_login(choose=choose)
        self.assertEqual(picks, [["oob-spine01", self.SPINE2]])
        self.assertEqual({item.route["jump"] for item in results.values()}, {self.SPINE2})
        self.assertEqual(self.nested_targets(calls), ["cumulus@203.0.113.202"])

    def test_missing_leaf_svi_is_reported_as_the_reason(self):
        leaf = self.state["switches"]["203.0.112.119"]
        leaf["links"] = "\n".join(LEAF_LINKS.splitlines()[:9]) + "\n"
        leaf["addresses"] = address_rows(("eth0", "203.0.112.119/23", None, "UP"))
        results, _state, _calls, _logs = self.run_login()
        self.assertEqual({(item.status, item.route["reason"]) for item in results.values()},
                         {("VERIFIED", "LEAF_SVI_MISSING")})

    def test_no_lldp_spine_stops_without_ufm_login(self):
        self.state["switches"]["203.0.112.119"]["interfaces"] = nv_interface_table([
            ("swp17", "up", "", ""), ("swp18", "up", "", "")])
        results, _state, calls, _logs = self.run_login()
        for item in results.values():
            self.assertEqual(item.status, "OOB_DISCOVERY_FAILED")
            self.assertIn("LLDP", item.detail)
        self.assertEqual(self.nested_targets(calls), [])

    def test_a_spine_that_does_not_own_its_login_address_is_rejected(self):
        # Owner 2026-10-19: identity by IP/IPv6 address, never by host name.
        self.state["switches"]["203.0.113.202"]["addresses"] = address_rows(
            ("eth0", "203.0.113.99/23", None, "UP"), ("vlan1000", "198.19.0.202/24", "fe80::202", "UP"))
        results, _state, calls, _logs = self.run_login()
        for item in results.values():
            self.assertEqual(item.status, "OOB_DISCOVERY_FAILED")
            self.assertIn("交换机身份不符", item.route["rejected"][self.SPINE2])
        self.assertEqual(self.nested_targets(calls), [])

    def test_no_qualified_spine_stops_with_each_rejection_reason(self):
        self.state["switches"]["203.0.113.202"]["addresses"] = address_rows(
            ("eth0", "203.0.113.202/23", None, "UP"), ("vlan1000", None, "fe80::202", "UP"))
        results, _state, calls, _logs = self.run_login()
        for item in results.values():
            self.assertEqual(item.status, "OOB_DISCOVERY_FAILED")
            self.assertIn("oob-spine01", item.detail)
            self.assertIn("oob-spine02", item.detail)
        self.assertEqual(self.nested_targets(calls), [])


def desired_netplan(address, ha, ib0, ib1, carrier=True):
    """carrier: the HA link of a pair carries `ignore-carrier: true` (问题文档 I-055 修法 1, :1891); False builds
    the file deployed before v3.1.6."""
    return {"network": {"version": 2, "ethernets": {
        "eno8303": {"dhcp4": False, "addresses": [address], "routes": [{"to": "default", "via": "198.51.101.254"}]},
        "eno8403": {"dhcp4": False, "addresses": [ha], **({"ignore-carrier": True} if carrier else {})},
        "ib0": {"dhcp4": False, "addresses": [ib0]},
        "ib1": {"dhcp4": False, "addresses": [ib1]}}}}


UFM02_NETPLAN = desired_netplan("198.51.101.132/23", "192.0.2.2/30", "100.126.255.3/16", "100.126.255.4/16")
UFM01_NETPLAN = desired_netplan("198.51.101.130/23", "192.0.2.1/30", "100.126.255.1/16", "100.126.255.2/16")


class InitPureTest(unittest.TestCase):
    def setUp(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.plan = ufm.build_plan(make_inputs(tmp))
        self.nodes = {node.hostname.split(".")[0]: node for node in self.plan.nodes}

    def test_node_netplan_follows_csv_and_role_block(self):
        self.assertEqual(ufm.node_netplan(self.plan, self.nodes["ufm02"]), UFM02_NETPLAN)
        self.assertEqual(ufm.node_netplan(self.plan, self.nodes["ufm01"]), UFM01_NETPLAN)

    def test_only_the_ha_link_of_a_pair_is_ignore_carrier(self):
        # 问题文档 I-055 修法 1 (:1891); B6-O1 (a): two server_ufm rows in ib.csv, eth1 known, its address in the
        # role block. One server_ufm row or an eth1 that cannot be told apart: the netplan stays as it was.
        carriers = {name: [device for device, config in ufm.node_netplan(self.plan, node)["network"]["ethernets"]
                           .items() if config.get("ignore-carrier") is True]
                    for name, node in self.nodes.items()}
        self.assertEqual(carriers, {"ufm01": ["eno8403"], "ufm02": ["eno8403"]})
        one_node = GLOBAL.replace('      vip: "198.51.101.133"\n', "").replace(
            '        secondary:\n' + IPMI_SECONDARY + '          eno8403: "192.0.2.2/30"\n'
            '          ib0: "100.126.255.3/16"\n          ib1: "100.126.255.4/16"\n', "")
        self.assertNotIn("secondary", one_node)
        with tempfile.TemporaryDirectory() as tmp:
            single = ufm.build_plan(make_inputs(tmp, csv_rows=OTHER_ROWS + [UFM01], global_text=one_node))
        self.assertEqual((single.errors, single.logical.get("eth1")), ([], "eno8403"))
        self.assertEqual(ufm.node_netplan(single, single.nodes[0]),
                         desired_netplan("198.51.101.130/23", "192.0.2.1/30", "100.126.255.1/16", "100.126.255.2/16",
                                         carrier=False))
        text = (GLOBAL.replace('          eno8403: "192.0.2.1/30"\n',
                               '          eno8403: "192.0.2.1/30"\n          eno12399: "192.0.2.65/30"\n')
                .replace('          eno8403: "192.0.2.2/30"\n',
                         '          eno8403: "192.0.2.2/30"\n          eno12399: "192.0.2.66/30"\n'))
        with tempfile.TemporaryDirectory() as tmp:
            ambiguous = ufm.build_plan(make_inputs(tmp, global_text=text, p2p_rows=[
                ["Name", "Port", "Name", "Port"], ["ufm01", "eth1", "ufm02", "eth1"]]))
        self.assertEqual((ambiguous.errors, ambiguous.logical.get("eth1")), ([], None))
        for node in ambiguous.nodes:
            ethernets = ufm.node_netplan(ambiguous, node)["network"]["ethernets"]
            self.assertEqual([device for device, config in ethernets.items() if "ignore-carrier" in config], [])

    def test_infra_settings_come_from_common_switch_system(self):
        self.assertEqual((self.plan.dns, self.plan.ntp, self.plan.timezone),
                         (["160.250.70.5", "160.250.71.202"], ["160.250.71.253", "ntp.ubuntu.com"], "Etc/UTC"))
        with tempfile.TemporaryDirectory() as tmp:
            bad = ufm.build_plan(make_inputs(tmp, global_text=GLOBAL.replace("- 160.250.70.5", "- not-an-ip")))
        self.assertTrue([error for error in bad.errors if "dns" in error], bad.errors)

    def test_only_plain_public_keys_are_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = make_inputs(tmp)
            (directory / "publickey" / "forced.pub").write_text(
                f'command="reboot" ssh-ed25519 {TEST_KEY_BLOB} x\n', encoding="utf-8")
            plan = ufm.build_plan(directory)
        self.assertTrue([error for error in plan.errors if "forced.pub" in error], plan.errors)

    def test_ipmitool_password_prompts_are_answered_from_the_pty_only(self):
        responder = ufm.Responder(ufm_destination="root@198.51.101.132", login_password="pw", new_password="n",
                                  allow_change=False,
                                  extra=(("ipmi", ufm.host.IPMI_PASSWORD_PROMPT, "IpmiPw"),))
        self.assertEqual(responder("Password for user 3: "), "IpmiPw")
        self.assertEqual(responder("Password for user 3: \nPassword for user 3: "), "IpmiPw")

    def test_ipmi_outside_the_eth0_subnet_without_gateway_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan = ufm.build_plan(make_inputs(tmp, global_text=GLOBAL.replace(
                'address: "198.51.101.129/23"', 'address: "198.51.101.129/29"')))
        self.assertTrue([error for error in plan.errors if "ipmi" in error and "没有提供 gateway" in error],
                        plan.errors)

    def plan_with_ipmi(self, primary, secondary):
        text = GLOBAL.replace(IPMI_PRIMARY, primary).replace(IPMI_SECONDARY, secondary)
        with tempfile.TemporaryDirectory() as tmp:
            return ufm.build_plan(make_inputs(tmp, global_text=text))

    def test_ipmi_in_its_own_subnet_takes_its_own_gateway(self):
        # Owner 2026-10-21: the BMC may sit in another subnet than eno8303, with its own gateway.
        plan = self.plan_with_ipmi(
            '          ipmi:\n            address: "198.18.252.209/24"\n            gateway: "198.18.252.254"\n',
            '          ipmi:\n            address: "198.18.252.210/24"\n            gateway: "198.18.252.254"\n')
        self.assertEqual(plan.errors, [])
        self.assertEqual(plan.addresses["primary"]["ipmi"], "198.18.252.209/24")
        self.assertEqual(plan.ipmi_gateways, {"primary": "198.18.252.254", "secondary": "198.18.252.254"})
        printed = []
        ufm.print_plan(plan, printed.append)
        self.assertIn("      ipmi: 198.18.252.209/24  gw 198.18.252.254", printed)

    def test_without_gateway_the_eth0_subnet_uses_the_csv_gateway(self):
        # Owner 2026-10-21: gateway is optional; in the eno8303 subnet the IPMI uses the CSV eth0_gw.
        plan = self.plan_with_ipmi(IPMI_PRIMARY, IPMI_SECONDARY)
        self.assertEqual((plan.errors, plan.ipmi_gateways), ([], {}))
        printed = []
        ufm.print_plan(plan, printed.append)
        self.assertIn("      ipmi: 198.51.101.129/23", printed)

    def test_the_old_string_form_is_rejected_with_the_new_layout(self):
        plan = self.plan_with_ipmi(IPMI_PRIMARY, '          ipmi: "198.51.101.131/23"\n')
        errors = [error for error in plan.errors if "secondary.ipmi" in error]
        self.assertTrue(errors, plan.errors)
        self.assertIn('address: "198.51.101.131/23"', errors[0], "the message shows how to write it")

    def test_invalid_ipmi_mappings_are_rejected(self):
        cases = {
            "another subnet without gateway": ('          ipmi:\n            address: "198.18.252.209/24"\n',
                                               "没有提供 gateway"),
            "gateway outside the subnet": ('          ipmi:\n            address: "198.18.252.209/24"\n'
                                           '            gateway: "198.18.253.254"\n', "198.18.253.254"),
            "gateway is the address": ('          ipmi:\n            address: "198.18.252.209/24"\n'
                                       '            gateway: "198.18.252.209"\n', "198.18.252.209"),
            "unknown key": ('          ipmi:\n            address: "198.18.252.209/24"\n'
                            '            gw: "198.18.252.254"\n', "gw"),
            "no address": ('          ipmi:\n            gateway: "198.18.252.254"\n', "address"),
        }
        for label, (primary, needle) in cases.items():
            secondary = ('          ipmi:\n            address: "198.18.252.210/24"\n'
                         '            gateway: "198.18.252.254"\n')
            plan = self.plan_with_ipmi(primary, secondary)
            self.assertTrue([error for error in plan.errors if "ipmi" in error and needle in error],
                            (label, plan.errors))


MANUAL_RESOLVED = UBUNTU_RESOLVED.replace("#DNS=\n", "DNS=160.250.70.5 160.250.71.202 8.8.8.8\n")
MANUAL_TIMESYNCD = UBUNTU_TIMESYNCD.replace("#NTP=\n", "NTP=160.250.71.253 ntp.ubuntu.com\n")


class PhasesCase(FakeSshCase):
    """ufm01 freshly racked (factory password, DHCP), ufm02 configured by hand as in ufm-manual.log."""
    IPMI = "Ipmi-Pw-77"
    U1, U2 = "ufm01.site01.example.test", "ufm02.site01.example.test"

    def setUp(self):
        super().setUp()
        fresh = self.state["ufms"]["ufm01"]
        fresh["password"] = self.FACTORY
        fresh.update(expired=True, unit_state={"systemd-timesyncd.service": "masked"})
        fresh["files"]["etc/netplan/50-cloud-init.yaml"] = (
            "network:\n  version: 2\n  ethernets:\n    eno8303:\n      dhcp4: true\n")
        done = self.state["ufms"]["ufm02"]
        done["password"] = self.NEW
        done.update(expired=False, hostname=self.U2, ipv4="198.51.101.132/23",
                    answers_on="198.51.101.132", default="default via 198.51.101.254 dev eno8303 proto static")
        done["files"].update({
            "etc/netplan/01-netcfg.yaml": MANUAL_NETPLAN,
            "etc/systemd/resolved.conf": MANUAL_RESOLVED,
            "etc/systemd/timesyncd.conf": MANUAL_TIMESYNCD,
            # as ufm-manual.log leaves ufm02: both UFMs by their HA link address (owner 2026-10-22)
            "etc/hosts": (f"127.0.0.1\tlocalhost\n127.0.1.1\t{self.U2} ufm02\n\n"
                          f"192.0.2.1    {self.U1}  ufm01\n192.0.2.2    {self.U2}  ufm02\n"),
            "root/.ssh/authorized_keys": f"ssh-ed25519 {TEST_KEY_BLOB} operator@mgmt.example.test\n",
            "root/.ssh/id_ed25519": "PRIVATE KEY\n",
            "root/.ssh/id_ed25519.pub": f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUFM02KEY root@{self.U2}\n"})
        done["ifaces"]["eno8403"]["addrs"] = ["192.0.2.2/30"]
        done["ipmi"]["lan"] = {"source": "Static Address", "ip": "198.51.101.131", "mask": "255.255.254.0",
                               "gw": "198.51.101.254"}
        done["ipmi"]["users"]["3"] = {"name": "admin", "link": True, "ipmi": True, "priv": "ADMINISTRATOR",
                                      "enabled": True}

    def read(self, name, relative):
        return (self.sandbox / name / relative).read_text()

    @staticmethod
    def outcomes(result):
        return [(step["step"], step["outcome"]) for step in result.steps]


# After the upgrade and reboot every configuration step is checked again (owner 2026-10-20).
POST_UPGRADE_QUIET = [("post_upgrade_netplan", "UNCHANGED"), ("post_upgrade_authorized_keys", "UNCHANGED"),
                      ("post_upgrade_key_login", "OK"), ("post_upgrade_hostname", "UNCHANGED"),
                      ("post_upgrade_ipmi_lan", "UNCHANGED"), ("post_upgrade_ipmi_user", "UNCHANGED"),
                      ("post_upgrade_ipmi_power", "OK"),
                      ("post_upgrade_dns", "UNCHANGED"), ("post_upgrade_dns_domains", "UNCHANGED"),
                      ("post_upgrade_ntp", "UNCHANGED"), ("post_upgrade_timezone", "UNCHANGED"),
                      ("post_upgrade_hosts", "UNCHANGED")]


class SimulatedPhasesTest(PhasesCase):
    def test_config_upgrade_converges_fresh_and_manually_configured_nodes_in_one_pass(self):
        # Owner 2026-10-20: access + base config, then (UFM) the upgrade, in one command: config-upgrade.
        base, state, base_calls, base_logs = self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        one, two = base["ufm01"], base["ufm02"]
        self.assertEqual(one.status, "UPGRADED", one.detail)
        self.assertEqual(self.outcomes(one), [
            ("netplan", "CHANGED"), ("authorized_keys", "ADDED_1"), ("key_login", "OK"), ("hostname", "CHANGED"),
            ("ipmi_lan", "CHANGED"), ("ipmi_user", "CREATED"), ("ipmi_power", "OK"), ("dns", "CHANGED"),
            ("dns_domains", "CHANGED"),
            ("ntp", "CHANGED"), ("timezone", "UNCHANGED"), ("hosts", "CHANGED"),
            ("upgrade", "UPGRADED")] + POST_UPGRADE_QUIET)
        self.assertEqual([(a["path"], a["password"], a["outcome"]) for a in one.attempts if a["path"] == "OOB-IPv6"], [
            ("OOB-IPv6", "new", "AUTH_REJECTED"), ("OOB-IPv6", "factory", "PASSWORD_CHANGE_REQUIRED"),
            ("OOB-IPv6", "factory", "PASSWORD_CHANGED"), ("OOB-IPv6", "new", "OK")])
        self.assertEqual(one.path, "IPv4-KEY", "after the key probe the remaining steps use the key")
        self.assertEqual(two.status, "UPGRADED", two.detail)
        self.assertEqual(self.outcomes(two), [
            ("netplan", "CHANGED"), ("authorized_keys", "UNCHANGED"), ("key_login", "OK"), ("hostname", "UNCHANGED"),
            ("ipmi_lan", "UNCHANGED"), ("ipmi_user", "UPDATED"), ("ipmi_power", "OK"), ("dns", "CHANGED"),
            ("dns_domains", "CHANGED"),
            ("ntp", "UNCHANGED"), ("timezone", "UNCHANGED"), ("hosts", "UNCHANGED"),
            ("upgrade", "UPGRADED")] + POST_UPGRADE_QUIET)
        self.assertEqual(two.password, "key", "a node that already has the deployment key is not logged in by password")

        fresh, done = state["ufms"]["ufm01"], state["ufms"]["ufm02"]
        self.assertEqual(fresh["hostname"], self.U1)
        hosts = self.read("ufm01", "etc/hosts")
        self.assertIn(f"127.0.1.1\t{self.U1} ufm01\n", hosts, "the hostname step is unchanged")
        self.assertTrue(hosts.endswith(f"192.0.2.1    {self.U1}  ufm01\n192.0.2.2    {self.U2}  ufm02\n"),
                        "owner 2026-10-22: both UFMs by their HA link address, only appended")
        self.assertEqual(fresh["ipmi"]["lan"], {"source": "Static Address", "ip": "198.51.101.129",
                                                "mask": "255.255.254.0", "gw": "198.51.101.254"})
        self.assertEqual(fresh["ipmi"]["users"]["3"], {"name": "admin", "link": True, "ipmi": True,
                                                       "priv": "ADMINISTRATOR", "enabled": True})
        self.assertEqual((fresh["ipmi"]["passwords"], done["ipmi"]["passwords"]), ({"3": self.IPMI}, {"3": self.IPMI}))
        self.assertEqual((fresh["applied"], done["applied"]), (1, 1))
        import yaml
        self.assertEqual(sorted(os.listdir(self.sandbox / "ufm01/etc/netplan")), ["01-netcfg.yaml"])
        self.assertEqual(yaml.safe_load(self.read("ufm01", "etc/netplan/01-netcfg.yaml")), UFM01_NETPLAN)
        self.assertEqual(yaml.safe_load(self.read("ufm02", "etc/netplan/01-netcfg.yaml")), UFM02_NETPLAN)
        for name in ("ufm01", "ufm02"):
            resolved = self.read(name, "etc/systemd/resolved.conf").splitlines()
            self.assertEqual([line for line in resolved if "DNS=" in line and not line.startswith("#Fallback")],
                             ["DNS=160.250.70.5 160.250.71.202"], name)
            self.assertIn("Domains=site01.example.test", resolved, name)
            self.assertIn("NTP=160.250.71.253 ntp.ubuntu.com", self.read(name, "etc/systemd/timesyncd.conf"))
        self.assertIn("DNS=160.250.70.5 160.250.71.202 8.8.8.8", self.read(
            "ufm02", f"root/ufm-setup-upgrade-backup/{self.run_dir.name}/resolved.conf"))
        self.assertIn("unmask systemd-timesyncd.service", fresh["systemctl"])
        self.assertIn("enable --now systemd-timesyncd.service", fresh["systemctl"])
        self.assertEqual(self.read("ufm01", "root/.ssh/authorized_keys").count(TEST_KEY_BLOB), 1)
        self.assertEqual(sorted(item.split()[0] for item in one.facts["network_pending"]), ["ib0", "ib1"])
        for secret in (self.NEW, self.FACTORY, self.LEAF, self.IPMI):
            self.assertNotIn(secret, base_logs)
            self.assertNotIn(secret, json.dumps(base_calls))

        keys = self.sandbox / "ufm02/root/.ssh/authorized_keys"
        keys.write_text("".join(line + "\n" for line in keys.read_text().splitlines() if TEST_KEY_BLOB not in line))
        trust, _state, _calls, _logs = self.run_login(action="trust")
        self.assertEqual({item.status for item in trust.values()}, {"TRUSTED"}, [t.detail for t in trust.values()])
        # v3.1.6 B0 (I-037 设计 :13, :17): ufm02 is cabled to a *jump, so without its key it goes by the jump
        self.assertEqual((trust["ufm01"].path, trust["ufm02"].path), ("IPv4-KEY", "OOB-IPv6"),
                         "mutual trust must not depend on deployment-key login")
        self.assertEqual(self.outcomes(trust["ufm01"]),
                         [("root_keypair", "CREATED"), ("peer_key", "ADDED"), ("peer_login", "OK")])
        self.assertEqual(self.outcomes(trust["ufm02"]),
                         [("root_keypair", "UNCHANGED"), ("peer_key", "ADDED"), ("peer_login", "OK")])
        self.assertIn("AAAAC3NzaC1lZDI1NTE5AAAAIUFM02KEY", self.read("ufm01", "root/.ssh/authorized_keys"))
        self.assertIn("AAAAC3NzaC1lZDI1NTE5AAAAIUFM01KEY", self.read("ufm02", "root/.ssh/authorized_keys"))
        self.assertIn("198.51.101.132 ", self.read("ufm01", "root/.ssh/known_hosts"))
        again, _state, _calls, _logs = self.run_login(action="trust")
        self.assertEqual([self.outcomes(again[name]) for name in ("ufm01", "ufm02")],
                         [[("root_keypair", "UNCHANGED"), ("peer_key", "UNCHANGED"), ("peer_login", "OK")]] * 2)

    def test_trust_requires_the_ha_link_to_reach_the_peer(self):
        self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        state = json.loads(self.state_path.read_text())
        state["ufms"]["ufm02"]["ifaces"]["eno8403"]["oper"] = "down"
        self.state_path.write_text(json.dumps(state))
        results, _state, _calls, _logs = self.run_login(action="trust")
        self.assertEqual({item.status for item in results.values()}, {"NOT_READY"},
                         [item.detail for item in results.values()])
        self.assertIn("192.0.2.2", results["ufm01"].detail)
        self.assertIn("192.0.2.1", results["ufm02"].detail)
        self.assertFalse([step for item in results.values() for step in item.steps if step["step"] == "peer_key"])

    def test_trust_changes_nothing_until_both_nodes_are_configured(self):
        before = self.state["ufms"]["ufm02"]["files"]["root/.ssh/authorized_keys"]
        results, _state, _calls, _logs = self.run_login(action="trust")
        self.assertEqual((results["ufm01"].status, results["ufm02"].status), ("NOT_READY", "NOT_READY"))
        self.assertIn("198.51.101.130", results["ufm01"].detail)
        self.assertIn("192.0.2.1", results["ufm02"].detail, "ufm02 cannot reach the unconfigured peer's HA link")
        self.assertEqual(self.read("ufm02", "root/.ssh/authorized_keys"), before)
        self.assertEqual(results["ufm02"].steps, [])

    def test_config_upgrade_without_the_deployment_key_logs_in_by_password_and_installs_it(self):
        self.state["ufms"]["ufm02"]["files"].pop("root/.ssh/authorized_keys")
        results, _state, _calls, _logs = self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        two = results["ufm02"]
        self.assertEqual(two.status, "UPGRADED", two.detail)
        # v3.1.6 B0 (I-037 rule 3): by password over the jump it is cabled to, not over IPv4
        self.assertIn(("OOB-IPv6", "new", "OK"), [(a["path"], a["password"], a["outcome"]) for a in two.attempts])
        self.assertEqual(dict(self.outcomes(two))["authorized_keys"], "ADDED_1")
        self.assertEqual(self.read("ufm02", "root/.ssh/authorized_keys").count(TEST_KEY_BLOB), 1)

    def test_later_commands_report_only_the_password_they_tried(self):
        # Docker finding R3: ha-setup never uses the factory password.
        results, _state, _calls, _logs = self.run_login(action="ha_setup", factory="")
        detail = results["ufm01"].detail
        self.assertEqual(results["ufm01"].status, "HA_NOT_READY")
        self.assertEqual(detail.count("root 新密码被拒绝（该命令不使用出厂密码）"), 1, detail)
        self.assertNotIn("出厂密码都被拒绝", detail)

    def test_no_direct_route_from_the_deployment_server(self):
        self.state["no_direct"] = ["198.51.101.130", "198.51.101.132"]
        base, state, _calls, _logs = self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        for name in ("ufm01", "ufm02"):
            self.assertEqual((base[name].status, base[name].path), ("UPGRADED", "OOB-IPv6"), base[name].detail)
            outcomes = dict(self.outcomes(base[name]))
            self.assertEqual((outcomes["netplan"], outcomes["key_login"]), ("CHANGED", "WARN_NO_DIRECT_KEY_LOGIN"))
            self.assertIs(base[name].facts["ipv4_verified_from_server"], False)
        self.assertEqual(state["ufms"]["ufm01"]["hostname"], self.U1)
        trust, _state, _calls, _logs = self.run_login(action="trust")
        self.assertEqual({item.status for item in trust.values()}, {"TRUSTED"}, [t.detail for t in trust.values()])

    def test_netplan_generate_failure_in_phase_one_restores_original_files(self):
        self.state["ufms"]["ufm01"]["generate_fails"] = True
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        self.assertEqual(results["ufm01"].status, "STEP_FAILED_NETPLAN")
        self.assertEqual(sorted(os.listdir(self.sandbox / "ufm01/etc/netplan")), ["50-cloud-init.yaml"])
        self.assertIsNone(state["ufms"]["ufm01"].get("applied"))
        self.assertNotIn("root/.ssh/authorized_keys", os.listdir(self.sandbox / "ufm01"))

    def test_ipmi_in_its_own_subnet_is_set_with_its_own_gateway(self):
        # Owner 2026-10-21: `ipmi: {address, gateway}` in global; the BMC gets that gateway, not eth0_gw.
        text = GLOBAL.replace(IPMI_PRIMARY, '          ipmi:\n            address: "198.18.252.209/24"\n'
                                            '            gateway: "198.18.252.254"\n').replace(
            IPMI_SECONDARY,
            '          ipmi:\n            address: "198.18.252.210/24"\n            gateway: "198.18.252.254"\n')
        make_inputs(self.inputs, global_text=text)
        results, state, _calls, logs = self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        for name, address in (("ufm01", "198.18.252.209"), ("ufm02", "198.18.252.210")):
            self.assertEqual(dict(self.outcomes(results[name]))["ipmi_lan"], "CHANGED", results[name].detail)
            self.assertEqual(state["ufms"][name]["ipmi"]["lan"], {"source": "Static Address", "ip": address,
                                                                  "mask": "255.255.255.0", "gw": "198.18.252.254"})
        self.assertIn("网关 198.18.252.254", logs)

    def test_a_password_that_did_not_take_is_set_again_and_verified(self):
        # ufm01 2026-10-21: after creating admin the run said CREATED, yet the next run's `ipmitool user
        # test` showed the password was not the root new password. The password is now verified after it is set.
        self.state["ufms"]["ufm01"]["ipmi"]["lose_password_after_create"] = True
        results, state, _calls, logs = self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        self.assertEqual(dict(self.outcomes(results["ufm01"]))["ipmi_user"], "CREATED", results["ufm01"].detail)
        self.assertEqual(state["ufms"]["ufm01"]["ipmi"]["passwords"], {"3": self.IPMI})
        self.assertIn("密码设置后校验未通过，已重设一次并校验通过", logs)
        again, _state, _calls, _logs = self.run_login(action="check", apply=False, ipmi_password=self.IPMI)
        self.assertEqual(dict(self.outcomes(again["ufm01"]))["ipmi_user"], "UNCHANGED")

    def test_a_password_that_never_takes_fails_the_ipmi_user_step(self):
        self.state["ufms"]["ufm01"]["ipmi"]["ignore_passwords"] = True
        results, _state, _calls, _logs = self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        first = results["ufm01"]
        self.assertEqual(dict(self.outcomes(first))["ipmi_user"], "FAILED")
        self.assertEqual(first.status, "STEP_FAILED_IPMI_USER", first.detail)
        self.assertIn("user test", first.facts["deferred_failures"][0]["detail"])
        self.assertEqual(dict(self.outcomes(first))["timezone"], "UNCHANGED", "the rest still ran")

    def ipmi_user_events(self, name):
        """v3.1.9 B3: the in-band IPMI commands and waits of the ipmi_user step that applied (its last `user list`
        before the first power test over the network; a node already reachable is also read by the check pass)."""
        events = (self.sandbox / f"{name}.ipmi-events").read_text().splitlines()
        end = next(index for index, event in enumerate(events) if event.startswith("ipmitool -I lanplus"))
        start = max(index for index in range(end) if events[index] == "ipmitool user list 1")
        return events[start:end]

    def test_a_new_ipmi_user_waits_10_seconds_before_its_password_an_update_does_not(self):
        # I-010 (owner 2026-11-01): after creating the IPMI user wait 10 s, then set the password; on the two new
        # UFMs the BMC did not take a password right after the name (needs_settle), so every run retried once.
        self.state["ufms"]["ufm01"]["ipmi"]["needs_settle"] = True
        results, state, _calls, logs = self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        first = results["ufm01"]
        self.assertEqual(dict(self.outcomes(first))["ipmi_user"], "CREATED", first.detail)
        self.assertEqual(self.ipmi_user_events("ufm01"), [
            "ipmitool user list 1", "ipmitool user set name 3 admin", "sleep 10", "ipmitool user set password 3",
            "ipmitool channel setaccess 1 3 callin=on ipmi=on link=on privilege=4", "ipmitool user enable 3",
            "ipmitool channel getaccess 1 3", "ipmitool user test 3 16"])
        self.assertEqual(state["ufms"]["ufm01"]["ipmi"]["passwords"], {"3": self.IPMI})
        self.assertNotIn("ipmi_password_retried", first.facts)
        self.assertNotIn("已重设一次", logs)
        # the generated script itself, as kept beside the run (the UFM session's script sequence)
        scripts = sorted(self.run_dir.glob(f"{self.U1}-[0-9]*-ipmi-user-*.sh"))
        self.assertEqual([path.name.split("-", 2)[2] for path in scripts][:2], ["ipmi-user-read.sh", "ipmi-user-set.sh"])
        self.assertIn("ipmitool user set name 3 admin\nsleep 10\nipmitool user set password 3\n",
                      scripts[1].read_text())
        # I-010: "只在新建用户时等待，更新已有用户不等": ufm02 already has admin in ID 3, without the password.
        self.assertEqual(dict(self.outcomes(results["ufm02"]))["ipmi_user"], "UPDATED", results["ufm02"].detail)
        self.assertEqual(self.ipmi_user_events("ufm02"), [
            "ipmitool user list 1", "ipmitool channel getaccess 1 3", "ipmitool user test 3 16",
            "ipmitool user set password 3", "ipmitool channel setaccess 1 3 callin=on ipmi=on link=on privilege=4",
            "ipmitool user enable 3", "ipmitool channel getaccess 1 3", "ipmitool user test 3 16"])
        self.assertNotIn("sleep 10", (self.sandbox / "ufm02.ipmi-events").read_text().splitlines())

    def test_the_retry_after_a_new_user_still_runs_once_without_another_wait(self):
        # I-010: "保留现有的「校验失败再设一次」兜底；修复后如果仍然触发，照常在输出里提示"; acceptance:
        # "第一次校验失败时，仍会再设一次".
        self.state["ufms"]["ufm01"]["ipmi"]["lose_password_after_create"] = True
        results, _state, _calls, logs = self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        first = results["ufm01"]
        self.assertEqual(dict(self.outcomes(first))["ipmi_user"], "CREATED", first.detail)
        setup = ["ipmitool channel setaccess 1 3 callin=on ipmi=on link=on privilege=4", "ipmitool user enable 3",
                 "ipmitool channel getaccess 1 3"]
        self.assertEqual(self.ipmi_user_events("ufm01"), [
            "ipmitool user list 1", "ipmitool user set name 3 admin", "sleep 10", "ipmitool user set password 3",
            *setup, "ipmitool user test 3 16", "ipmitool user set password 3", *setup, "ipmitool user test 3 16"])
        self.assertIs(first.facts["ipmi_password_retried"], True)
        self.assertIn("密码设置后校验未通过，已重设一次并校验通过", logs)

    def test_ipmi_over_lan_is_switched_on_when_the_channel_access_is_disabled(self):
        # ufm01 2026-10-21: the LAN channel Access Mode was disabled, so the admin user could not manage
        # power over the network; the owner ran `ipmitool lan set 1 access on`.
        self.state["ufms"]["ufm02"]["ipmi"]["access"] = "disabled"
        checked, _state, _calls, logs = self.run_login(action="check", apply=False, ipmi_password=self.IPMI)
        self.assertEqual(dict(self.outcomes(checked["ufm02"]))["ipmi_lan"], "WOULD_CHANGE")
        self.assertIn("开启 IPMI over LAN（通道 1 Access Mode disabled → always available）", logs)
        lan_before = dict(self.state["ufms"]["ufm02"]["ipmi"]["lan"])
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        self.assertEqual(dict(self.outcomes(results["ufm02"]))["ipmi_lan"], "CHANGED", results["ufm02"].detail)
        self.assertEqual(state["ufms"]["ufm02"]["ipmi"]["access"], "always available")
        self.assertEqual(state["ufms"]["ufm02"]["ipmi"]["lan"], lan_before, "the LAN address was already right")
        again, _state, _calls, _logs = self.run_login(action="check", apply=False, ipmi_password=self.IPMI)
        self.assertEqual(dict(self.outcomes(again["ufm02"]))["ipmi_lan"], "UNCHANGED")

    def test_admin_reads_the_power_state_over_the_network_from_the_ufm(self):
        # Owner 2026-10-21: the admin user is for viewing/managing power; test it on the UFM itself.
        results, _state, calls, _logs = self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        for name, host_name, bmc in (("ufm01", self.U1, "198.51.101.129"), ("ufm02", self.U2, "198.51.101.131")):
            self.assertEqual(dict(self.outcomes(results[name]))["ipmi_power"], "OK", results[name].detail)
            self.assertEqual(results[name].facts["ipmi_power"], "on")
            scripts = sorted(self.run_dir.glob(f"{host_name}-[0-9]*-ipmi-power-status.sh"))
            self.assertTrue(scripts)
            self.assertIn(f"ipmitool -I lanplus -H {bmc} -U admin -a chassis power status", scripts[0].read_text())
        self.assertNotIn(self.IPMI, json.dumps(calls))
        for path in self.run_dir.iterdir():
            self.assertNotIn(self.IPMI, path.read_text(errors="replace"), path.name)

    def test_a_power_check_that_cannot_log_in_fails_the_node_without_blocking(self):
        self.state["ufms"]["ufm01"]["ipmi"]["lan_sessions_fail"] = True
        results, _state, _calls, _logs = self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        first = results["ufm01"]
        self.assertEqual(dict(self.outcomes(first))["ipmi_power"], "FAILED")
        self.assertEqual(first.status, "STEP_FAILED_IPMI_POWER", first.detail)
        self.assertIn("Unable to establish IPMI v2", first.facts["deferred_failures"][0]["detail"])
        self.assertEqual(dict(self.outcomes(first))["upgrade"], "UPGRADED", "the rest still ran")

    def test_ipmi_user_is_skipped_without_a_password(self):
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        self.assertEqual(dict(self.outcomes(results["ufm01"]))["ipmi_user"], "SKIPPED")
        self.assertNotIn("3", state["ufms"]["ufm01"]["ipmi"]["users"])


class InspectModeTest(PhasesCase):
    """Without --apply (as initial-setup): no password change, no configuration; the only thing left on the
    UFM is the copy of each script that ran, under /root/.setup/<run>/ (owner 2026-10-20)."""

    def assert_untouched(self, name):
        """Every seeded file is byte-identical; besides the kept scripts nothing else was written
        (prepare() only adds fixtures)."""
        seeded = self.state["ufms"][name]["files"]
        root = self.sandbox / name
        if not root.exists():
            return   # never logged in
        written = {str(path.relative_to(root)) for path in root.rglob("*") if path.is_file()}
        fixtures = {item for item in written
                    if item in ("etc/os-release", "etc/ssh/ssh_host_ed25519_key.pub") or item.startswith("sys/class/net/")}
        kept = {item for item in written if item.startswith(f"root/.setup/{self.run_dir.name}/")}
        for item in kept:
            self.assertRegex(item.rsplit("/", 1)[1], r"^\d{3}-[a-z0-9-]+\.sh$")
        self.assertEqual(written - fixtures - kept, set(seeded), name)
        for relative, text in seeded.items():
            self.assertEqual((root / relative).read_text(), text, (name, relative))

    def test_check_stops_at_a_new_device_and_reports_a_configured_one(self):
        base, state, calls, logs = self.run_login(action="check", apply=False)
        self.assertEqual(base["ufm01"].status, "NEW_DEVICE", "a forced password change means a new device: stop")
        self.assertEqual(base["ufm01"].steps, [], "nothing after the password prompt is checked")
        self.assertEqual((state["ufms"]["ufm01"]["password"], state["ufms"]["ufm01"]["expired"]), (self.FACTORY, True))
        two = base["ufm02"]
        self.assertEqual(two.status, "NEEDS_CONFIGURATION", two.detail)
        self.assertEqual(self.outcomes(two), [
            ("netplan", "WOULD_CHANGE"), ("authorized_keys", "UNCHANGED"), ("key_login", "OK"),
            ("hostname", "UNCHANGED"), ("ipmi_lan", "UNCHANGED"), ("ipmi_user", "WOULD_CHANGE"),
            ("ipmi_power", "NOT_TESTED"),
            ("dns", "WOULD_CHANGE"), ("dns_domains", "WOULD_CHANGE"), ("ntp", "UNCHANGED"), ("timezone", "UNCHANGED"),
            ("hosts", "UNCHANGED"), ("upgrade", "WOULD_CHANGE")])
        self.assertIn("[dns] WOULD_CHANGE：/etc/systemd/resolved.conf 中 DNS=", logs, "one line per step")
        self.assertIn("DNS=160.250.70.5 160.250.71.202", logs)
        done = state["ufms"]["ufm02"]
        self.assertNotIn("applied", done)
        self.assertNotIn("systemctl", done)
        self.assertEqual(done["ipmi"]["passwords"], {})
        for name in ("ufm01", "ufm02"):
            self.assert_untouched(name)
        self.assertFalse([call for call in calls if "/root/ufm-setup-upgrade/" in call["remote"]])
        self.assertTrue(list((self.sandbox / "ufm02/root/.setup" / self.run_dir.name).glob("001-*.sh")),
                        "check keeps its scripts too")

    def test_a_mistyped_confirmation_changes_no_password(self):
        # Owner 2026-10-21: one password per run; a second entry only right before a device's forced change.
        asked = []
        results, state, _calls, _logs = self.run_login(
            action="config_upgrade_all", ipmi_password=self.IPMI,
            confirm_new_password=lambda: asked.append(1) or "Mistyped-Pw")
        self.assertEqual(results["ufm01"].status, "NOT_AUTHORIZED", results["ufm01"].detail)
        self.assertIn("不一致", results["ufm01"].detail)
        self.assertEqual((state["ufms"]["ufm01"]["password"], state["ufms"]["ufm01"]["expired"]), (self.FACTORY, True))
        self.assertEqual(len(asked), 1)

    def test_a_matching_confirmation_lets_the_new_device_change_its_password(self):
        asked = []
        results, state, _calls, _logs = self.run_login(
            action="config_upgrade_all", ipmi_password=self.IPMI,
            confirm_new_password=lambda: asked.append(1) or self.NEW)
        self.assertNotEqual(results["ufm01"].status, "NOT_AUTHORIZED", results["ufm01"].detail)
        self.assertEqual(state["ufms"]["ufm01"]["password"], self.NEW)
        self.assertEqual(len(asked), 1, "asked once, only for the device that had to change")

    def test_declined_confirmation_writes_nothing(self):
        asked = []
        results, state, _calls, _logs = self.run_login(
            action="config_upgrade_all", ipmi_password=self.IPMI,
            confirm=lambda host, action: asked.append((host, action)) or False)
        self.assertEqual([results[name].status for name in ("ufm01", "ufm02")], ["NOT_AUTHORIZED"] * 2)
        self.assertEqual(len(asked), 1, "one question for the run; a refusal stops it")
        self.assertEqual(asked[0][0], self.U1)
        self.assertIn("出厂密码改为新密码", asked[0][1], "the confirmation shows the whole checked plan")
        self.assertIn(f"{self.U2}: 需要改动 netplan", asked[0][1])
        self.assertEqual((state["ufms"]["ufm01"]["password"], state["ufms"]["ufm01"]["expired"]), (self.FACTORY, True))
        self.assertNotIn("applied", state["ufms"]["ufm02"])
        for name in ("ufm01", "ufm02"):
            self.assert_untouched(name)


# A complete /var/log/ufm_os_upgrade_<UFM_OS>_status.log of one upgrade: steps, brackets and timestamps as
# ufm-manual.log 662-677 records them (the reboot falls between UFM-OS-UPGRADE and UFMCLI-UPGRADE).
UPGRADE_STATUS_LOG_COMPLETE = "".join(f"{stamp}: {step:<36}[{result:<10}]\n" for stamp, step, result in (
    ("20261019-12_55_39", "UFM_OS_UPGRADE", "STARTED"), ("20261019-12_56_00", "CERTIFICATE-VALIDATION", "PASSED"),
    ("20261019-12_57_59", "APPLIANCE-UPGRADE", "PASSED"), ("20261019-12_59_46", "FW-UPGRADE", "PASSED"),
    ("20261019-13_00_13", "KERNEL-UPGRADE", "PASSED"), ("20261019-13_00_44", "HA-PACKAGES-UPGRADE", "SKIPPED"),
    ("20261019-13_00_46", "TELEMETRY-REQUIREMENTS-UPGRADE", "PASSED"),
    ("20261019-13_04_13", "PACKAGES-UPGRADE", "PASSED"), ("20261019-13_04_15", "NEW-PACKAGES", "PASSED"),
    ("20261019-13_04_15", "DISABLE-SLEEP", "PASSED"), ("20261019-13_04_19", "FIREWALL-PORTS", "PASSED"),
    ("20261019-13_04_20", "UFMCLI-PREPERATION", "PASSED"), ("20261019-13_06_46", "UFM-OS-BIOS-UPGRADE", "PASSED"),
    ("20261019-13_06_46", "UFM-OS-UPGRADE", "PASSED"), ("20261019-13_18_58", "UFMCLI-UPGRADE", "PASSED"),
    ("20261019-13_18_58", "UFM-OS-FIRSTBOOT", "PASSED")))
COMPLIANT_RESOLVED = UBUNTU_RESOLVED.replace("#DNS=\n", "DNS=160.250.70.5 160.250.71.202\n").replace(
    "#Domains=\n", "Domains=site01.example.test\n")


class ConfiguredPairCase(PhasesCase):
    """Two nodes whose base configuration already matches CSV/global, so the config part of
    config-upgrade is all UNCHANGED and a test isolates the upgrade, HA or address checks."""

    def setUp(self):
        super().setUp()
        import yaml
        one, two = self.state["ufms"]["ufm01"], self.state["ufms"]["ufm02"]
        one["password"] = self.NEW
        one.update(expired=False, hostname=self.U1, ipv4="198.51.101.130/23", unit_state={},
                   answers_on="198.51.101.130", default=two["default"])
        one["files"]["root/.ssh/authorized_keys"] = two["files"]["root/.ssh/authorized_keys"]
        one["files"].pop("etc/netplan/50-cloud-init.yaml")
        one["files"]["etc/hosts"] = (f"127.0.0.1\tlocalhost\n127.0.1.1\t{self.U1} ufm01\n\n"
                                     f"192.0.2.1    {self.U1}  ufm01\n192.0.2.2    {self.U2}  ufm02\n")
        one["ifaces"]["eno8403"]["addrs"] = ["192.0.2.1/30"]
        one["ipmi"]["lan"] = {"source": "Static Address", "ip": "198.51.101.129", "mask": "255.255.254.0",
                              "gw": "198.51.101.254"}
        for item, netplan in ((one, UFM01_NETPLAN), (two, UFM02_NETPLAN)):
            item["files"]["etc/netplan/01-netcfg.yaml"] = yaml.safe_dump(netplan)
            item["files"]["etc/systemd/resolved.conf"] = COMPLIANT_RESOLVED
            item["files"]["etc/systemd/timesyncd.conf"] = MANUAL_TIMESYNCD
        # after HA (owner 2026-10-22): /opt/ufm/files on DRBD, the image directory, the fabric
        self.files = self.sandbox / "drbd/opt/ufm/files"
        for sub in ("conf/opensm", "licenses", "log"):
            (self.files / sub).mkdir(parents=True, exist_ok=True)
        (self.files / "conf/gv.cfg").write_text(GV_CFG_SHIPPED)
        (self.files / "conf/opensm/opensm.conf").write_text(OPENSM_CONF)
        (self.inputs / "image").mkdir()
        (self.inputs / "image/site.lic").write_text(LICENSE_TEXT)
        self.state["served"] = {LICENSE_URL: LICENSE_TEXT}
        self.state["fabric"] = FABRIC

    CONFIG_STEPS = (("netplan", "UNCHANGED"), ("authorized_keys", "UNCHANGED"), ("key_login", "OK"),
                    ("hostname", "UNCHANGED"), ("ipmi_lan", "UNCHANGED"), ("ipmi_user", "SKIPPED"),
                    ("ipmi_power", "SKIPPED"),
                    ("dns", "UNCHANGED"), ("dns_domains", "UNCHANGED"), ("ntp", "UNCHANGED"),
                    ("timezone", "UNCHANGED"), ("hosts", "UNCHANGED"))

    def make_upgraded(self, status_log=UPGRADE_STATUS_LOG_COMPLETE):
        """Both nodes already upgraded to the target version of global (v3.1.6 WP-1, shared with B2):
        UFM_APPLIANCE in /etc/ufm-release and one complete status log, steps and layout as ufm-manual.log
        662-677 records them (STARTED ... UFM-OS-UPGRADE PASSED, the reboot, ... UFM-OS-FIRSTBOOT PASSED).
        B2 passes a partial log (an upgrade still under way) or None (no status log at all)."""
        state = (json.loads(self.state_path.read_text()) if self.state_path.exists()
                 else dict(self.state, image_url=IMAGE_URL))
        files = {"etc/ufm-release": UFM_RELEASE_SHIPPED.replace("UFM_APPLIANCE=2.3.1-8", "UFM_APPLIANCE=2.6.1-8")}
        if status_log is not None:
            files["var/log/ufm_os_upgrade_26.07.24-9_status.log"] = status_log
        for name in ("ufm01", "ufm02"):
            item = state["ufms"][name]
            item["files"].update(files)
            # config-upgrade --apply also leaves the IPMI admin user with the root new password (owner
            # 2026-10-19), which the read-only review before HA checks (v3.1.6 B2, 问题文档 I-008 期望 5)
            item["ipmi"]["users"]["3"] = {"name": "admin", "link": True, "ipmi": True,
                                         "priv": "ADMINISTRATOR", "enabled": True}
            item["ipmi"]["passwords"]["3"] = self.NEW
            if item.get("seeded"):   # the fake writes item["files"] into the sandbox only once
                for relative, text in files.items():
                    path = self.sandbox / name / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text)
        self.state_path.write_text(json.dumps(state))



class SimulatedUpgradeAndHaTest(ConfiguredPairCase):
    def status_log(self, name):
        return self.sandbox / name / "var/log/ufm_os_upgrade_26.07.24-9_status.log"

    def test_upgrade_follows_the_manual_and_waits_through_the_reboot_then_is_idempotent(self):
        stale = ("20250101-00_00_00: UFM_OS_UPGRADE                      [STARTED   ]\n"
                 "20250101-00_01_00: APPLIANCE-UPGRADE                   [FAILED    ]\n")
        self.state["ufms"]["ufm01"]["files"]["var/log/ufm_os_upgrade_26.07.24-9_status.log"] = stale
        results, state, calls, logs = self.run_login(action="config_upgrade_all")
        for name in ("ufm01", "ufm02"):
            item = state["ufms"][name]
            self.assertEqual(results[name].status, "UPGRADED", results[name].detail)
            self.assertEqual(self.outcomes(results[name]),
                             list(self.CONFIG_STEPS) + [("upgrade", "UPGRADED")] +
                             [(f"post_upgrade_{step}", outcome) for step, outcome in self.CONFIG_STEPS],
                             "the upgrade runs after the base configuration, then everything is checked again")
            self.assertEqual(results[name].facts["post_upgrade_reconfigured"], [])
            self.assertEqual(item["wget"], [IMAGE_URL])
            self.assertIn("stop ufm-enterprise", item["systemctl"])
            self.assertEqual(item["upgrade_saw_ufm_enterprise"], "inactive",
                             "ufm-os-upgrade.sh must only run once ufm-enterprise is stopped")
            self.assertIs(item["upgrade_tty"], False, "the upgrade must not depend on the SSH session")
            self.assertEqual(item["os_upgrade_runs"], 1)
            self.assertIn("UFM_APPLIANCE=2.6.1-8", self.read(name, "etc/ufm-release").splitlines())
            self.assertEqual(results[name].facts["upgrade_before"], "2.3.1-8")
        self.assertIn("暂不可达", logs, "probes during the reboot are transient, not failures")
        self.assertTrue(self.status_log("ufm01").read_text().startswith(stale))
        for secret in (self.NEW, self.FACTORY, self.LEAF):
            self.assertNotIn(secret, logs)
            self.assertNotIn(secret, json.dumps(calls))

        again, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        for name in ("ufm01", "ufm02"):
            self.assertEqual(again[name].status, "UP_TO_DATE", again[name].detail)
            self.assertEqual(self.outcomes(again[name])[-1], ("upgrade", "UNCHANGED"))
            self.assertEqual((state["ufms"][name]["os_upgrade_runs"], len(state["ufms"][name]["wget"])), (1, 1))

    def test_i011_every_dns_server_silent_check_and_config_upgrade_end_as_with_dns_plus_attention(self):
        # v3.1.9 B4, 问题文档 I-011 验收 workflow: 在 DNS 全部不可用的模拟设备上，check 和 config-upgrade 都能跑完，
        # 结果与 DNS 可用时相同，只是多了「注意」行.
        self.make_upgraded()
        runs = {}
        for reply in ("answer", "timeout"):   # the same pair, first with every DNS server answering, then silent
            state = json.loads(self.state_path.read_text())
            for name in ("ufm01", "ufm02"):
                state["ufms"][name]["dns_default"] = reply
            self.state_path.write_text(json.dumps(state))
            checked, _state, _calls, logs = self.run_login(action="check", apply=False)
            applied, _state, _calls, _logs = self.run_login(action="config_upgrade_all")
            runs[reply] = (checked, applied, logs)
        dns = self.session.plan.dns
        for name in ("ufm01", "ufm02"):
            self.assertEqual(runs["answer"][1][name].status, "UP_TO_DATE", runs["answer"][1][name].detail)
            for index in (0, 1):   # check, config-upgrade
                quiet, silent = runs["answer"][index][name], runs["timeout"][index][name]
                self.assertEqual((silent.status, self.outcomes(silent)), (quiet.status, self.outcomes(quiet)),
                                 silent.detail)
                self.assertFalse([item for item in quiet.facts.get("attention", [])
                                  if "DNS 不可用" in item or "DNS 服务器" in item], quiet.facts)
                unavailable = [item for item in silent.facts.get("attention", []) if "DNS 不可用" in item]
                self.assertEqual(len(unavailable), 1, silent.facts)
                for server in dns:
                    self.assertIn(server, unavailable[0])
        self.assertRegex(runs["timeout"][2], r"注意: [^\n]*DNS 不可用")

    def test_check_reports_config_version_trust_and_ha_without_changes(self):
        # Owner 2026-10-20: a node that accepts the new password gets every read-only check.
        results, state, _calls, logs = self.run_login(action="check", apply=False)
        for name in ("ufm01", "ufm02"):
            outcomes = self.outcomes(results[name])
            self.assertEqual(results[name].status, "NEEDS_CONFIGURATION", results[name].detail)
            self.assertEqual([step for step, _outcome in outcomes][:len(self.CONFIG_STEPS) + 1],
                             [step for step, _outcome in self.CONFIG_STEPS] + ["upgrade"])
            self.assertEqual(dict(outcomes)["upgrade"], "WOULD_CHANGE")
            self.assertEqual(dict(outcomes)["peer_login"], "NOT_TESTED")
            # Owner 2026-10-22: `ufm_ha_cluster status` decides; no cluster yet, so ha-setup would configure it.
            self.assertEqual(dict(outcomes)["ha_config"], "WOULD_CHANGE")
            self.assertEqual(dict(outcomes)["ha_preconditions"], "NOT_MET")
            self.assertIn("ufm-enterprise 正在运行", results[name].facts["ha_problems"][0])
            self.assertNotIn("wget", state["ufms"][name])
            self.assertNotIn("systemctl", state["ufms"][name])
            self.assertEqual(state["ufms"][name]["services"]["ufm-enterprise"], "active")
            self.assertIn("UFM_APPLIANCE=2.3.1-8", self.read(name, "etc/ufm-release"))
        self.assertEqual(dict(self.outcomes(results["ufm01"]))["root_keypair"], "WOULD_CHANGE")
        self.assertEqual(dict(self.outcomes(results["ufm02"]))["root_keypair"], "UNCHANGED")
        self.assertIn("2.3.1-8 → 2.6.1-8", logs)
        self.assertFalse((self.sandbox / "ufm01/root/.ssh/id_ed25519").exists())
        for name in ("ufm01", "ufm02"):
            self.assertFalse((self.sandbox / name / "root/.ssh/known_hosts").exists())
            self.assertFalse((self.sandbox / name / "root/ufm-setup-upgrade").exists())
            self.assertEqual(os.listdir(self.sandbox / name / "tmp"), [], "nothing is left in /tmp")
            kept = sorted(os.listdir(self.sandbox / name / "root/.setup" / self.run_dir.name))
            self.assertEqual([int(item[:3]) for item in kept], list(range(1, len(kept) + 1)), kept)

    def test_first_change_is_confirmed_once_and_a_refusal_stops_everything(self):
        asked = []
        refused, state, _calls, _logs = self.run_login(
            action="config_upgrade_all", confirm=lambda host, action: asked.append(host) or False)
        self.assertEqual([refused[name].status for name in ("ufm01", "ufm02")], ["NOT_AUTHORIZED"] * 2)
        self.assertEqual(asked, [self.U1])
        for name in ("ufm01", "ufm02"):
            self.assertNotIn("wget", state["ufms"][name])
            self.assertNotIn("os_upgrade_runs", state["ufms"][name])
        asked.clear()
        granted, state, _calls, _logs = self.run_login(
            action="config_upgrade_all", confirm=lambda host, action: asked.append(host) or True)
        self.assertEqual([granted[name].status for name in ("ufm01", "ufm02")], ["UPGRADED"] * 2)
        self.assertEqual(asked, [self.U1], "one authorization covers the rest of the run")

    def test_a_left_over_image_is_reused_only_when_its_size_matches_the_server(self):
        # Docker finding S9: an older or interrupted download must not be upgraded from.
        image = "root/ufm-appliance-2.6.1-8-omu.x86_64.tar"
        self.state["ufms"]["ufm01"]["files"][image] = "partial\n"
        self.state["ufms"]["ufm02"]["files"][image] = "fake appliance image\n"   # same size as the server copy
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        self.assertEqual({item.status for item in results.values()}, {"UPGRADED"})
        self.assertEqual(state["ufms"]["ufm01"]["wget"], [IMAGE_URL])
        self.assertNotIn("wget", state["ufms"]["ufm02"])
        self.assertEqual(self.read("ufm01", image), "fake appliance image\n")

    def test_the_confirmed_upgrade_action_names_reuse_or_download_as_it_will_happen(self):
        # Docker finding R2: the probe applies the same size rule as the start script.
        image = "root/ufm-appliance-2.6.1-8-omu.x86_64.tar"
        self.state["ufms"]["ufm01"]["files"][image] = "partial\n"
        self.state["ufms"]["ufm02"]["files"][image] = "fake appliance image\n"   # server size
        results, _state, _calls, _logs = self.run_login(action="check", apply=False)
        self.assertIn(f"下载 {IMAGE_URL}", results["ufm01"].facts["upgrade_action"])
        self.assertNotIn("复用", results["ufm01"].facts["upgrade_action"])
        self.assertIn(f"复用设备上已下载的 /{image}", results["ufm02"].facts["upgrade_action"])
        upgraded, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        self.assertEqual({item.status for item in upgraded.values()}, {"UPGRADED"})
        self.assertEqual((state["ufms"]["ufm01"]["wget"], state["ufms"]["ufm02"].get("wget")), ([IMAGE_URL], None),
                         "what was confirmed is what ran")

    def test_no_ipmi_address_skips_the_ipmi_steps_in_both_modes(self):
        # Docker finding S6: inspect and --apply must agree.
        global_text = GLOBAL.replace(IPMI_PRIMARY, "").replace(IPMI_SECONDARY, "")
        make_inputs(self.inputs, global_text=global_text)
        for action, apply in (("check", False), ("config_upgrade_all", True)):
            results, _state, _calls, _logs = self.run_login(action=action, apply=apply)
            for name in ("ufm01", "ufm02"):
                outcomes = dict(self.outcomes(results[name]))
                self.assertEqual((outcomes["ipmi_lan"], outcomes["ipmi_user"]), ("SKIPPED", "SKIPPED"), (apply, name))

    def test_configuration_the_upgrade_overwrote_is_listed_and_configured_again(self):
        # Owner 2026-10-20: after the reboot confirm the version, check again, redo what changed.
        self.state["ufms"]["ufm01"]["upgrade_resets"] = {"etc/systemd/resolved.conf": UBUNTU_RESOLVED}
        results, state, _calls, logs = self.run_login(action="config_upgrade_all")
        one = results["ufm01"]
        self.assertEqual(one.status, "UPGRADED", one.detail)
        self.assertEqual(one.facts["post_upgrade_reconfigured"], ["dns", "dns_domains"])
        self.assertEqual(dict(self.outcomes(one))["post_upgrade_dns"], "CHANGED")
        self.assertIn("DNS=160.250.70.5 160.250.71.202", self.read("ufm01", "etc/systemd/resolved.conf"))
        self.assertIn("升级改动了以下配置，已重新配置: dns, dns_domains", logs)
        self.assertEqual(results["ufm02"].facts["post_upgrade_reconfigured"], [])

    def test_ipmi_failures_do_not_stop_the_rest_but_still_fail_the_node(self):
        # Owner 2026-10-20 (ufm01's iDRAC refused the writes): record the IPMI failures, carry on with
        # DNS, NTP, time zone and the upgrade, then still mark the node failed and list the IPMI errors.
        one = self.state["ufms"]["ufm01"]
        one["ipmi"]["lan"] = {"source": "DHCP Address", "ip": "0.0.0.0", "mask": "0.0.0.0", "gw": "0.0.0.0"}
        one["ipmi"]["refuse_writes"] = True
        results, state, _calls, logs = self.run_login(action="config_upgrade_all", ipmi_password=self.IPMI)
        first = results["ufm01"]
        config = [(step, "FAILED" if step in ("ipmi_lan", "ipmi_user") else
                   "NOT_TESTED" if step == "ipmi_power" else outcome) for step, outcome in self.CONFIG_STEPS]
        self.assertEqual(self.outcomes(first), config + [("upgrade", "UPGRADED")] +
                         [(f"post_upgrade_{step}", outcome) for step, outcome in config])
        self.assertEqual(first.status, "STEP_FAILED_IPMI_LAN", first.detail)
        self.assertEqual([item["step"] for item in first.facts["deferred_failures"]], ["ipmi_lan", "ipmi_user"])
        lan_error = first.facts["deferred_failures"][0]["detail"]
        self.assertIn("BMC 拒绝了全部写入", lan_error)
        self.assertIn("1 1 ipsrc static", lan_error)
        self.assertIn("不影响后续步骤", logs)
        self.assertEqual(state["ufms"]["ufm01"]["os_upgrade_runs"], 1)
        self.assertIn("UFM_APPLIANCE=2.6.1-8", self.read("ufm01", "etc/ufm-release").splitlines())
        self.assertEqual(state["ufms"]["ufm01"]["ipmi"]["lan"]["source"], "DHCP Address")
        self.assertEqual(results["ufm02"].status, "UPGRADED", results["ufm02"].detail)

        printed = []
        args = ufm.parse_args(["config-upgrade", "--apply"])
        with tempfile.TemporaryDirectory() as tmp:
            code = ufm.summarize(args, list(results.values()), Path(tmp), printed.append)
        self.assertEqual(code, 1)
        summary = "\n".join(printed)
        self.assertIn("ipmi_lan: IPMI LAN 设置后读回不符", summary)
        self.assertIn("ipmi_user: ", summary)

    def test_every_script_run_on_the_ufm_is_kept_under_root_setup_in_execution_order(self):
        # Owner 2026-10-20: the scripts that really ran on the UFM are kept under /root/.setup/ for manual
        # use, named with the execution order. The read-only pass, the change and the post-upgrade re-check
        # run the same steps; none overwrites another, on the UFM or in the local run directory.
        self.run_login(action="config_upgrade_all")
        kept = self.sandbox / "ufm01/root/.setup" / self.run_dir.name
        names = sorted(path.name for path in kept.iterdir())
        self.assertEqual([int(name[:3]) for name in names], list(range(1, len(names) + 1)),
                         "contiguous on the UFM: only scripts that ran there take a number")
        self.assertEqual(len([name for name in names if name.endswith("-ipmi-lan-read.sh")]), 3,
                         "check pass, change pass and post-upgrade re-check")
        for name in names:
            self.assertRegex(name, r"^\d{3}-[a-z0-9-]+\.sh$")
            local = self.run_dir / f"{self.U1}-{name}"
            self.assertEqual((kept / name).read_text(), local.read_text(), "the UFM keeps the script that ran")
            self.assertTrue(local.with_name(local.name[:-3] + ".out.txt").exists(), name)
        local_scripts = sorted(path.name[len(self.U1) + 1:] for path in self.run_dir.glob(f"{self.U1}-[0-9]*.sh"))
        self.assertEqual(local_scripts, names, "locally the same numbers as on the UFM")
        # The status probes during the reboot never reached the UFM: kept locally only, with the reason.
        not_run = sorted(self.run_dir.glob(f"*-{self.U1}-upgrade-status-*-not-run.out.txt"))
        self.assertTrue(not_run)
        for path in not_run:
            self.assertIn("Connection timed out", path.read_text())
        self.assertFalse([name for name in names if "not-run" in name])
        self.assertFalse((self.sandbox / "ufm01/root/ufm-setup-upgrade").exists())
        logs = sorted(path.name for path in self.run_dir.iterdir())
        keys = [name for name in logs if name.endswith(f"-{self.U1}-key-login.txt")]
        self.assertGreaterEqual(len(keys), 3, "one deployment-key login per pass, the reboot included")

    def test_check_reports_an_ipmi_failure_after_every_other_check(self):
        self.state["ufms"]["ufm01"]["ipmi"]["unavailable"] = True
        results, _state, _calls, _logs = self.run_login(action="check", apply=False)
        first = results["ufm01"]
        outcomes = dict(self.outcomes(first))
        self.assertEqual((outcomes["ipmi_lan"], outcomes["ipmi_user"]), ("FAILED", "FAILED"))
        self.assertEqual((outcomes["timezone"], outcomes["upgrade"]), ("UNCHANGED", "WOULD_CHANGE"))
        self.assertEqual(outcomes["ha_config"], "WOULD_CHANGE", "the HA checks still run")
        self.assertEqual(first.status, "STEP_FAILED_IPMI_LAN", first.detail)
        self.assertIn("Could not open device", first.facts["deferred_failures"][0]["detail"])
        self.assertEqual(results["ufm02"].status, "NEEDS_CONFIGURATION", results["ufm02"].detail)

    def test_an_address_conflict_is_not_hidden_by_an_ipmi_failure(self):
        results = {"ufm01": ufm.NodeResult("ufm01", "primary", status="ADDRESS_CONFLICT", detail="eth0 taken",
                                           facts={"deferred_failures": [{"step": "ipmi_lan", "detail": "boom"}]})}
        session = ufm.Session.__new__(ufm.Session)
        session.say = lambda _text: None
        self.assertEqual(session.settle_deferred(results["ufm01"]).status, "ADDRESS_CONFLICT")

    def test_the_long_wait_reports_progress_with_timestamps(self):
        # Owner 2026-10-20: the first 600 s printed nothing and looked stuck; a timestamped line every
        # 100 s (here 1 s), and timestamps on the start, probe and completion lines.
        with mock.patch.object(ufm.Session, "PROGRESS_EVERY", 1):
            results, _state, _calls, logs = self.run_login(action="config_upgrade_all", upgrade_wait=(3, 1, 30))
        self.assertEqual({item.status for item in results.values()}, {"UPGRADED"})
        stamp = r"\[\d{2}:\d{2}:\d{2}\] "
        self.assertEqual(len(re.findall(stamp + "升级已在设备上启动", logs)), 2)
        self.assertGreaterEqual(len(re.findall(stamp + r"等待升级：已等待 \d+s / 3s", logs)), 4, "two per node")
        self.assertEqual(len(re.findall(stamp + "升级完成", logs)), 2)
        for line in logs.splitlines():
            if "探测 [" in line:
                self.assertRegex(line, stamp + r"探测 \[")

    def test_upgrade_does_not_start_while_ufm_enterprise_keeps_running(self):
        self.state["ufms"]["ufm01"]["stop_fails"] = ["ufm-enterprise"]
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        self.assertEqual(results["ufm01"].status, "STEP_FAILED_UPGRADE")
        self.assertIn("result=ufm_enterprise_running", results["ufm01"].detail)
        self.assertNotIn("os_upgrade_runs", state["ufms"]["ufm01"])
        self.assertEqual(results["ufm02"].status, "UPGRADED", results["ufm02"].detail)

    def test_failed_status_line_stops_without_restarting_the_upgrade(self):
        self.state["ufms"]["ufm02"]["upgrade_fails"] = True
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        self.assertEqual(results["ufm02"].status, "STEP_FAILED_UPGRADE")
        self.assertIn("APPLIANCE-UPGRADE", results["ufm02"].detail)
        self.assertIn("[FAILED", results["ufm02"].detail)
        self.assertEqual(state["ufms"]["ufm02"]["os_upgrade_runs"], 1)

    def test_non_fatal_failed_steps_do_not_fail_the_upgrade_but_are_shown(self):
        # owner 2026-11-26 04 Q-111 (a): only UFM-OS-UPGRADE and UFM-OS-FIRSTBOOT decide; a FAILED of another
        # step (UFMCLI-PREPERATION, UFMCLI-UPGRADE at first boot) is an attention item, shown, never a failure
        for name in ("ufm01", "ufm02"):
            self.state["ufms"][name]["upgrade_non_fatal_failed"] = True
        results, state, _calls, logs = self.run_login(action="config_upgrade_all")
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "UPGRADED", results[name].detail)
            self.assertEqual(dict(self.outcomes(results[name]))["upgrade"], "UPGRADED")
            self.assertEqual(state["ufms"][name]["os_upgrade_runs"], 1)
            attention = " ".join(results[name].facts.get("attention", []))
            self.assertIn("UFMCLI-PREPERATION FAILED", attention)
            self.assertIn("UFMCLI-UPGRADE FAILED", attention)
        self.assertNotIn("STEP_FAILED_UPGRADE", logs)
        self.assertRegex(logs, r"升级完成[^\n]*UFMCLI-PREPERATION FAILED")
        checked, _state, _calls, check_logs = self.run_login(action="check", apply=False)
        for name in ("ufm01", "ufm02"):
            self.assertEqual(dict(self.outcomes(checked[name]))["upgrade"], "UNCHANGED", checked[name].detail)
            self.assertIn("UFMCLI-UPGRADE FAILED", " ".join(checked[name].facts.get("attention", [])))
        self.assertRegex(check_logs, r"注意[^\n]*UFMCLI-PREPERATION FAILED")

    def test_wait_limit_stops_and_reports_the_last_state(self):
        for name in ("ufm01", "ufm02"):
            self.state["ufms"][name]["upgrade_hangs"] = True
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all", upgrade_wait=(0, 1, 2))
        for name in ("ufm01", "ufm02"):
            # v3.1.6 B2-O3 (R-012 设计 :297 等待超时可改为重试、:594 启动升级前检测在途升级): a retry, not a FAILED line
            self.assertEqual(results[name].status, "UPGRADE_IN_PROGRESS")
            self.assertIn("等待 2s 仍未完成", results[name].detail)
            self.assertIn("UFM_APPLIANCE=2.3.1-8", results[name].detail)
            self.assertEqual(state["ufms"][name]["os_upgrade_runs"], 1)

    def test_a_half_done_upgrade_at_the_target_version_is_neither_compliant_nor_restarted(self):
        # 问题文档 I-008 期望 2 and 验收 (direct): UFM_APPLIANCE is written right after APPLIANCE-UPGRADE, long
        # before the reboot; then check must not report COMPLIANT and config-upgrade neither skips nor restarts.
        self.make_upgraded(status_log="".join(UPGRADE_STATUS_LOG_COMPLETE.splitlines(True)[:3]))
        checked, _state, _calls, _logs = self.run_login(action="check", apply=False)
        for name in ("ufm01", "ufm02"):
            self.assertEqual(checked[name].status, "UPGRADE_IN_PROGRESS", checked[name].detail)
            self.assertIn("APPLIANCE-UPGRADE", checked[name].detail)
        with tempfile.TemporaryDirectory() as tmp:
            code = ufm.summarize(ufm.parse_args(["check"]), list(checked.values()), Path(tmp), lambda _text: None)
        self.assertEqual(code, 1)
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "UPGRADE_IN_PROGRESS", results[name].detail)
            self.assertIn("APPLIANCE-UPGRADE", results[name].detail)
            self.assertNotIn("wget", state["ufms"][name])
            self.assertNotIn("os_upgrade_runs", state["ufms"][name])

    def test_the_upgrade_unit_carries_needrestart_suspend(self):
        # 问题文档 I-008 期望 1: systemd-run --setenv=NEEDRESTART_SUSPEND=1 (the fake passes it to the upgrade;
        # that the device passes it on to apt-get is the real-environment card's job)
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "UPGRADED", results[name].detail)
            self.assertEqual(state["ufms"][name]["upgrade_needrestart_suspend"], "1")

    def test_a_stuck_upgrade_is_reported_then_finishes_after_it_is_released(self):
        # 问题文档 I-008 期望 4 and 验收 (workflow): stuck in needrestart after TELEMETRY-REQUIREMENTS-UPGRADE with
        # mdcheck_start running -> released by hand -> reboot -> FIRSTBOOT; config-upgrade waits and decides.
        item = self.state["ufms"]["ufm01"]
        item.update(upgrade_stuck_after="TELEMETRY-REQUIREMENTS-UPGRADE", release_on_list_jobs=True,
                    jobs="JOB  UNIT                  TYPE  STATE\n4242 mdcheck_start.service start running\n\n"
                         "1 jobs listed.")
        with mock.patch.object(ufm.Session, "UPGRADE_STALL_AFTER", 1):
            results, state, _calls, logs = self.run_login(action="config_upgrade_all", upgrade_wait=(0, 1, 20))
        self.assertEqual(results["ufm01"].status, "UPGRADED", results["ufm01"].detail)
        self.assertEqual(state["ufms"]["ufm01"]["os_upgrade_runs"], 1)
        self.assertRegex(logs, r"最后一步 TELEMETRY-REQUIREMENTS-UPGRADE（设备时间 \d{8}-\d{2}_\d{2}_\d{2}），\d+s 无进展")
        self.assertIn("升级单元 active", logs)
        self.assertIn("4242 mdcheck_start.service start running", logs)
        self.assertIn("卡在 TELEMETRY-REQUIREMENTS-UPGRADE 之后的阶段", logs)
        self.assertIn("ufm-os-upgrade.sh --appliance-sw-upgrade", logs, "the CGroup of the upgrade unit")
        self.assertIn("pgrep -af '^systemctl restart'", logs, "the read-only commands of the field workaround")
        self.assertIn("已重启", logs, "the boot id changed after the release")
        for line in logs.splitlines():
            if "探测 [" in line:
                self.assertRegex(line, r"\[\d{2}:\d{2}:\d{2}\] ")

    def test_a_second_run_during_an_upgrade_does_not_start_another(self):
        # 问题文档 I-008 期望 2; R-012 设计 :594 (启动升级前检测在途升级): an active ufm-os-upgrade-* unit
        item = self.state["ufms"]["ufm01"]
        item["os_upgrade_runs"] = 1
        (self.sandbox / "ufm01.units").mkdir(parents=True)
        (self.sandbox / "ufm01.units/ufm-os-upgrade-1761900000").write_text("active\n")
        checked, _state, _calls, _logs = self.run_login(action="check", apply=False)
        self.assertEqual(checked["ufm01"].status, "UPGRADE_IN_PROGRESS", checked["ufm01"].detail)
        self.assertIn("ufm-os-upgrade-1761900000", checked["ufm01"].detail)
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        self.assertEqual(results["ufm01"].status, "UPGRADE_IN_PROGRESS", results["ufm01"].detail)
        self.assertEqual(state["ufms"]["ufm01"]["os_upgrade_runs"], 1)
        self.assertNotIn("wget", state["ufms"]["ufm01"])
        self.assertEqual(results["ufm02"].status, "UPGRADED", results["ufm02"].detail)

    def test_a_device_shipped_at_the_target_version_is_up_to_date(self):
        # B2-O2 (v3.1.6 指导 3.2): at the target version without any status log the upgrade is done
        self.make_upgraded(status_log=None)
        checked, _state, _calls, _logs = self.run_login(action="check", apply=False)
        for name in ("ufm01", "ufm02"):
            self.assertEqual(dict(self.outcomes(checked[name]))["upgrade"], "UNCHANGED", checked[name].detail)
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        for name in ("ufm01", "ufm02"):
            self.assertEqual(self.outcomes(results[name])[-1], ("upgrade", "UNCHANGED"), results[name].detail)
            self.assertNotIn("os_upgrade_runs", state["ufms"][name])

    def test_missing_image_stops_before_ufm_enterprise_is_touched(self):
        self.state["image_url"] = "http://198.51.103.200:8088/image/other.tar"
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "STEP_FAILED_UPGRADE")
            self.assertIn("IMAGE_UNAVAILABLE", results[name].detail)
            self.assertIn(IMAGE_URL, results[name].detail)
            self.assertNotIn("wget", state["ufms"][name])
            self.assertNotIn("systemctl", state["ufms"][name])
            self.assertFalse((self.sandbox / name / "root/ufm-appliance-2.6.1-8-omu.x86_64.tar").exists())

    def test_upgrade_is_skipped_without_a_version_and_needs_the_image_server(self):
        plan = ufm.build_plan(self.inputs)
        lines = []
        session = ufm.Session(plan, ufm.Credentials("root", "", "", "cumulus"), 5, Path(self.tmp.name),
                              lines.append, lambda: self.LEAF, apply=True)
        result = ufm.NodeResult(plan.nodes[0].hostname, "primary")
        plan.version = ""
        self.assertEqual(session.step_upgrade(plan.nodes[0], result), "SKIPPED")
        plan.version, plan.image_server = "2.6.1-8", ""
        with self.assertRaisesRegex(ufm.UfmError, "common.mgmt.http"):
            session.step_upgrade(plan.nodes[0], result)
        self.assertFalse(Path(str(self.state_path) + ".calls").exists(), "neither case may log in")

    def make_ha_ready(self):
        self.make_upgraded()   # HA needs both UFMs at the target version (owner 11-03, 需求文档 :737)
        state = json.loads(self.state_path.read_text())
        for name in ("ufm01", "ufm02"):
            state["ufms"][name]["services"]["ufm-enterprise"] = "inactive"
            state["ufms"][name]["ib_ports"] = ["Polling", "LinkUp"]
        self.state_path.write_text(json.dumps(state))

    def make_only_the_service_block(self):
        self.make_ha_ready()
        state = json.loads(self.state_path.read_text())
        for name in ("ufm01", "ufm02"):
            state["ufms"][name]["services"]["ufm-enterprise"] = "active"
        self.state_path.write_text(json.dumps(state))

    def test_ha_setup_stops_at_a_real_blocker_and_changes_nothing(self):
        # v3.1.6 B2 (问题文档 I-008 期望 5): both nodes have finished config-upgrade, so the real blocker is
        # still the IB LinkUp (the service stays active, no LinkUp)
        self.make_upgraded()
        results, state, _calls, _logs = self.run_login(action="ha_setup")
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "HA_NOT_READY")
            self.assertIn("LinkUp", results[name].detail)
            self.assertNotIn("不通", results[name].detail, "eth0 and eth1 both reach the peer")
            self.assertNotIn("VIP", results[name].detail)
            self.assertEqual(state["ufms"][name]["services"]["ufm-enterprise"], "active")
            self.assertNotIn("systemctl", state["ufms"][name])
            self.assertEqual(results[name].steps, [])
        self.assertFalse((self.sandbox / "ufm01/root/.ssh/id_ed25519").exists(), "no trust before HA is possible")

    def test_only_a_running_ufm_enterprise_is_offered_for_stop_then_ha_is_configured_and_started(self):
        # Owner 2026-10-20: ha-check comes first; ask before stopping ufm-enterprise; trust before HA.
        # Owner 2026-10-22 (ufm-manual.log): standby config, master config with the VIP, wait for the DRBD
        # sync, `ufm_ha_cluster start`; `ufm_ha_cluster status` alone decides, a failed sanity is a note.
        self.make_only_the_service_block()
        inspect, state, _calls, logs = self.run_login(action="check", apply=False)
        for name in ("ufm01", "ufm02"):
            self.assertEqual(inspect[name].facts["ha_problems"], ["ufm-enterprise 正在运行（active）"],
                             "check shows the running service as the only HA blocker")
            self.assertEqual(dict(self.outcomes(inspect[name]))["ha_config"], "WOULD_CHANGE")
            self.assertEqual(state["ufms"][name]["services"]["ufm-enterprise"], "active")
        self.assertIn(("root_keypair", "WOULD_CHANGE"), self.outcomes(inspect["ufm01"]))
        self.assertFalse((self.sandbox / "ufm01/root/.ssh/id_ed25519").exists())

        asked = []
        applied, state, _calls, logs = self.run_login(
            action="ha_setup", confirm=lambda host, action: asked.append(action) or True)
        self.assertEqual(len(asked), 1, "one confirmation covers the whole HA plan")
        for needle in ("停止", self.U1, self.U2, "/opt/ha_data", "ufm_ha_cluster start", "ha-post-config",
                       "ufm_ha_cluster config -r standby --local-primary-ip 192.0.2.2 --peer-primary-ip 192.0.2.1",
                       "--virtual-ip 198.51.101.133"):
            self.assertIn(needle, asked[0])
        self.assertEqual(state["ha_order"], ["ufm02:standby", "ufm01:master"], "the standby is configured first")
        self.assertEqual(state["ufms"]["ufm02"]["ha_config_calls"], [[
            "-r", "standby", "--local-primary-ip", "192.0.2.2", "--peer-primary-ip", "192.0.2.1",
            "--local-secondary-ip", "198.51.101.132", "--peer-secondary-ip", "198.51.101.130"]])
        self.assertEqual(state["ufms"]["ufm01"]["ha_config_calls"], [[
            "-r", "master", "--local-primary-ip", "192.0.2.1", "--peer-primary-ip", "192.0.2.2",
            "--local-secondary-ip", "198.51.101.130", "--peer-secondary-ip", "198.51.101.132",
            "--virtual-ip", "198.51.101.133"]])
        for name, role in (("ufm01", "master"), ("ufm02", "standby")):
            item = state["ufms"][name]
            self.assertEqual(applied[name].status, "HA_CONFIGURED", applied[name].detail)
            self.assertEqual(item["ha_saw_ufm_enterprise"], "inactive")
            self.assertIs(item["ha_config_stdout_tty"], False, "the configuration output goes to a log on the UFM")
            log = (self.sandbox / name / "root/.setup" / self.run_dir.name / f"ha-config-{role}.log").read_text()
            self.assertIn("[*] Configuring HA cluster done.", log)
            self.assertIn("New password", log)
            outcomes = self.outcomes(applied[name])
            self.assertEqual(outcomes[0], ("stop_ufm_enterprise", "STOPPED"), "the service is stopped before trust")
            self.assertLess(outcomes.index(("peer_login", "OK")), outcomes.index(("ha_config", "CONFIGURED")))
            self.assertIn(("ha_status", "OK"), outcomes)
        self.assertNotIn("New password", logs, "ufm_ha_cluster's own passwd prompts never reach the session")
        master = self.outcomes(applied["ufm01"])
        # Owner 2026-10-22: once HA is really set up, ha-setup goes on with ha-post-config.
        self.assertEqual(master[master.index(("ha_config", "CONFIGURED")):],
                         [("ha_config", "CONFIGURED"), ("drbd_sync", "SYNCED"), ("ha_start", "STARTED"),
                          ("ha_status", "OK"), ("post_ha_license", "INSTALLED"), ("post_ha_gv_cfg", "CHANGED"),
                          ("post_ha_root", "CHANGED"), ("post_ha_failover", "DONE")])
        # R-031 (指导 8.18 第 6、7、9 条): root is checked on the new master by itself, then the script is left there
        self.assertEqual(self.outcomes(applied["ufm02"])[-3:], [("post_ha_verify", "OK"),
                                                               ("post_ha_root_verify", "VERIFIED"),
                                                               ("post_ha_root_script", "WRITTEN")])
        self.assertEqual((state["ha"]["master"], state["ha"]["failovers"]), ("ufm02", 1), "no failback")
        self.assertEqual(state["ha"]["sync_left"], 0)
        self.assertIn("等待 DRBD 同步 [2]", logs, "a timestamped line per probe while the sync runs")
        self.assertIn("done:", logs)
        self.assertIn("DRBD 同步完成", logs)
        self.assertEqual(applied["ufm02"].facts["ha_sanity"], "passed", "on the master after the failover")
        self.assertEqual([note for item in applied.values() for note in item.facts.get("notes", [])], [])

        # Owner 2026-10-22: with an HA configuration present, ha-setup sets nothing up and ends with a hint.
        again, state, _calls, _logs = self.run_login(action="ha_setup",
                                                     confirm=lambda host, action: self.fail(action))
        for name in ("ufm01", "ufm02"):
            self.assertEqual(again[name].status, "HA_EXISTS", again[name].detail)
            self.assertEqual(again[name].steps, [])
            self.assertEqual(len(state["ufms"][name]["ha_config_calls"]), 1)
        self.assertEqual(len(again["ufm01"].facts["notes"]), 1)
        for needle in ("已有 HA 配置", "status 正常", "VIRTUAL_IP 198.51.101.133", "请先清除"):
            self.assertIn(needle, again["ufm01"].facts["notes"][0])

        checked, _state, _calls, _logs = self.run_login(action="check", apply=False)
        for name in ("ufm01", "ufm02"):
            outcomes = dict(self.outcomes(checked[name]))
            self.assertEqual((outcomes["ha_preconditions"], outcomes["ha_config"], outcomes["root_keypair"],
                              outcomes["peer_key"], outcomes["peer_login"]),
                             ("SKIPPED", "OK", "UNCHANGED", "UNCHANGED", "OK"), name)

    def test_a_failed_standby_configuration_leaves_the_master_untouched(self):
        self.make_ha_ready()
        state = json.loads(self.state_path.read_text())
        state["ufms"]["ufm02"]["ha_config_fails"] = True
        self.state_path.write_text(json.dumps(state))
        results, state, _calls, _logs = self.run_login(action="ha_setup")
        self.assertEqual(results["ufm02"].status, "HA_CONFIG_FAILED")
        self.assertIn("DRBD preflight validation failed", results["ufm02"].detail)
        self.assertIn("ha-config-standby.log", results["ufm02"].detail)
        self.assertNotIn("password", results["ufm02"].detail.casefold())
        self.assertEqual(results["ufm01"].status, "INCOMPLETE")
        self.assertNotIn("ha_config_calls", state["ufms"]["ufm01"])

    def test_a_sync_that_outlasts_the_wait_stops_before_start_and_the_next_run_changes_nothing(self):
        self.make_ha_ready()
        state = json.loads(self.state_path.read_text())
        state["ha_sync_polls"] = 1000
        self.state_path.write_text(json.dumps(state))
        results, state, _calls, _logs = self.run_login(action="ha_setup", ha_wait=(0, 1, 0, 60))
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "HA_SYNC_TIMEOUT", results[name].detail)
            self.assertIn(f"同步完成后在 {self.U1} 上执行 ufm_ha_cluster start", results[name].detail)
            self.assertIn("已有 HA 配置", results[name].detail)
        self.assertFalse(state["ha"]["started"])
        state["ha"]["sync_left"] = 0
        self.state_path.write_text(json.dumps(state))
        again, state, _calls, _logs = self.run_login(action="ha_setup",
                                                     confirm=lambda host, action: self.fail(action))
        for name in ("ufm01", "ufm02"):
            self.assertEqual(again[name].status, "HA_EXISTS", again[name].detail)
            self.assertEqual(len(state["ufms"][name]["ha_config_calls"]), 1)
        self.assertFalse(state["ha"]["started"], "a configured cluster is never started by a later run")
        self.assertIn("Stopped (disabled)", again["ufm01"].facts["notes"][0])

    def test_a_cluster_with_another_vip_is_an_existing_configuration_and_left_alone(self):
        self.make_ha_ready()
        state = json.loads(self.state_path.read_text())
        state["ha"] = {"master": "ufm01", "standby": "ufm02", "vip": "198.51.101.140", "started": True,
                       "sync_left": 0}
        self.state_path.write_text(json.dumps(state))
        results, state, _calls, _logs = self.run_login(action="ha_setup",
                                                       confirm=lambda host, action: self.fail(action))
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "HA_EXISTS")
            self.assertEqual(results[name].steps, [])
            self.assertNotIn("ha_config_calls", state["ufms"][name])
        note = results["ufm01"].facts["notes"][0]
        self.assertIn("集群的 VIRTUAL_IP 为 198.51.101.140，global 为 198.51.101.133", note)
        self.assertIn(f"{self.U1}, {self.U2} 上读到", note)
        self.assertFalse((self.sandbox / "ufm01/root/.ssh/id_ed25519").exists(), "no trust either")

    def test_the_status_after_start_decides_and_an_unhealthy_cluster_is_not_touched_again(self):
        self.make_ha_ready()
        state = json.loads(self.state_path.read_text())
        state["ufms"]["ufm01"]["ha_enterprise_fails"] = True
        self.state_path.write_text(json.dumps(state))
        results, state, _calls, _logs = self.run_login(action="ha_setup", ha_wait=(0, 60, 0, 1))
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "HA_UNHEALTHY", results[name].detail)
            self.assertIn("ufm-enterprise Stopped", results[name].detail)
        self.assertIn(("ha_start", "STARTED"), self.outcomes(results["ufm01"]))
        again, state, _calls, _logs = self.run_login(action="ha_setup",
                                                     confirm=lambda host, action: self.fail(action))
        for name in ("ufm01", "ufm02"):
            self.assertEqual(again[name].status, "HA_EXISTS")
            self.assertEqual(len(state["ufms"][name]["ha_config_calls"]), 1)
        self.assertIn("ufm-enterprise Stopped", again["ufm01"].facts["notes"][0])

    def test_a_failed_sanity_check_is_only_a_note_at_the_end(self):
        self.make_ha_ready()
        state = json.loads(self.state_path.read_text())
        state["sanity_fails"] = True
        self.state_path.write_text(json.dumps(state))
        results, _state, _calls, _logs = self.run_login(action="ha_setup")
        self.assertEqual({item.status for item in results.values()}, {"HA_CONFIGURED"})
        self.assertEqual(results["ufm02"].facts["ha_sanity"], "failed")
        self.assertIn("ufm_enterprise_sanity.sh 未通过（不影响 HA 判定）: Checking Service... Failed",
                      results["ufm02"].facts["notes"][0])

    def test_declining_the_stop_changes_nothing(self):
        self.make_only_the_service_block()
        results, state, _calls, _logs = self.run_login(action="ha_setup", confirm=lambda host, action: False)
        self.assertEqual({item.status for item in results.values()}, {"NOT_AUTHORIZED"})
        for name in ("ufm01", "ufm02"):
            self.assertEqual(state["ufms"][name]["services"]["ufm-enterprise"], "active")
        self.assertFalse((self.sandbox / "ufm01/root/.ssh/id_ed25519").exists())

    def test_ha_setup_detects_a_vip_holder_that_ignores_ping_and_a_down_ha_link(self):
        self.make_ha_ready()
        state = json.loads(self.state_path.read_text())
        state["lan_hosts"] = {"198.51.101.133": {"mac": "aa:bb:cc:00:11:22", "icmp": False}}
        state["ufms"]["ufm02"]["ifaces"]["eno8403"]["oper"] = "down"
        self.state_path.write_text(json.dumps(state))
        results, _state, _calls, _logs = self.run_login(action="ha_setup")
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "HA_NOT_READY")
            self.assertIn("VIP 198.51.101.133 已被网络中的设备使用（ARP 重复地址检测有应答）", results[name].detail)
            self.assertIn("HA 直连 eth1", results[name].detail)
            self.assertNotIn("管理口 eth0", results[name].detail)
        # Without arping the neighbour table is the fallback evidence.
        (self.devbin / "arping").unlink()
        if shutil.which("arping"):
            self.skipTest("a real arping on PATH would answer for the fake network")
        results, _state, _calls, _logs = self.run_login(action="ha_setup")
        self.assertIn("VIP 198.51.101.133 已被网络中的设备使用（lladdr aa:bb:cc:00:11:22）", results["ufm01"].detail)

    def test_a_stale_neighbour_entry_of_a_removed_vip_is_not_evidence(self):
        # Docker finding R1: right after the VIP moves away a REACHABLE cache entry remains.
        self.make_ha_ready()
        self.run_login(action="trust")
        for with_arping in (True, False):
            state = json.loads(self.state_path.read_text())
            for name in ("ufm01", "ufm02"):
                state["ufms"][name]["stale_neigh"] = {"198.51.101.133": "aa:bb:cc:00:11:22"}
            self.state_path.write_text(json.dumps(state))
            if not with_arping:
                (self.devbin / "arping").unlink()
                if shutil.which("arping"):
                    self.skipTest("a real arping on PATH would answer for the fake network")
            results, state, _calls, _logs = self.run_login(action="check", apply=False)
            self.assertEqual({dict(self.outcomes(item))["ha_preconditions"] for item in results.values()}, {"OK"},
                             (with_arping, [item.facts.get("ha_problems") for item in results.values()]))
            self.assertEqual(state["ufms"]["ufm01"]["stale_neigh"], {}, "the cached entry is flushed first")

    def make_default_clusters(self):
        """I-009: both freshly upgraded UFMs carry pacemaker's own single-node default cluster."""
        self.make_ha_ready()
        state = json.loads(self.state_path.read_text())
        for name in ("ufm01", "ufm02"):
            state["ufms"][name]["default_cluster"] = True
        self.state_path.write_text(json.dumps(state))

    def test_default_clusters_are_stopped_after_the_one_confirmation_then_ha_is_configured(self):
        # I-009 acceptance (问题文档 :686): listed in the plan, then after the confirmation stopped one by one,
        # the preconditions checked and HA configured.
        self.make_default_clusters()
        asked = []
        results, state, _calls, _logs = self.run_login(
            action="ha_setup", confirm=lambda host, action: asked.append(action) or True)
        self.assertEqual(len(asked), 1, "one confirmation covers the whole HA plan")
        for host in (self.U1, self.U2):
            # I-009 expectation 2 (问题文档 :678) with the way back (:669)
            self.assertIn(f"停止 {host} 上 pacemaker 自带的默认单节点集群（pcs cluster stop --force；"
                          "可用 pcs cluster start 恢复）", asked[0])
        for name in ("ufm01", "ufm02"):
            item = state["ufms"][name]
            self.assertEqual(results[name].status, "HA_CONFIGURED", results[name].detail)
            self.assertEqual(item["pcs_calls"], [["cluster", "stop", "--force"]])
            self.assertIs(item["ha_saw_default_cluster"], False, "stopped before ufm_ha_cluster config")
            outcomes = self.outcomes(results[name])
            self.assertLess(outcomes.index(("ha_default_cluster", "STOPPED")),
                            outcomes.index(("ha_config", "CONFIGURED")))

    def test_declining_leaves_the_default_clusters_running(self):
        self.make_default_clusters()   # I-009 acceptance (问题文档 :687): no confirmation, no change
        results, state, _calls, _logs = self.run_login(action="ha_setup", confirm=lambda host, action: False)
        self.assertEqual({item.status for item in results.values()}, {"NOT_AUTHORIZED"})
        for name in ("ufm01", "ufm02"):
            self.assertNotIn("pcs_calls", state["ufms"][name])
            self.assertIs(state["ufms"][name]["default_cluster"], True)
            self.assertNotIn("ha_config_calls", state["ufms"][name])

    def test_check_reports_a_default_cluster_as_would_change(self):
        self.make_default_clusters()   # I-009 expectation 3 (问题文档 :679)
        results, state, _calls, _logs = self.run_login(action="check", apply=False)
        for name in ("ufm01", "ufm02"):
            step = next(step for step in results[name].steps if step["step"] == "ha_config")
            self.assertEqual(step["outcome"], "WOULD_CHANGE", step)
            self.assertIn("默认单节点集群", step["detail"])
            self.assertEqual(dict(self.outcomes(results[name]))["ha_preconditions"], "OK",
                             results[name].facts.get("ha_problems"))
            self.assertNotIn("pcs_calls", state["ufms"][name])

    def test_one_node_below_the_target_version_blocks_ha_without_changes(self):
        # Owner 11-03 (需求文档 :737; R-012 设计 :621): both UFM_APPLIANCE equal the target version of global.
        self.make_ha_ready()
        state = json.loads(self.state_path.read_text())
        state["ufms"]["ufm02"]["files"]["etc/ufm-release"] = UFM_RELEASE_SHIPPED
        self.state_path.write_text(json.dumps(state))
        results, state, _calls, _logs = self.run_login(action="ha_setup")
        self.assertEqual(results["ufm02"].status, "HA_NOT_READY", results["ufm02"].detail)
        self.assertIn("UFM_APPLIANCE", results["ufm02"].detail)
        self.assertEqual(results["ufm01"].status, "WAITING_PEER", results["ufm01"].detail)
        for name in ("ufm01", "ufm02"):
            for key in ("systemctl", "pcs_calls", "ha_config_calls"):
                self.assertNotIn(key, state["ufms"][name])
        self.assertFalse((self.sandbox / "ufm01/root/.ssh/id_ed25519").exists(), "no trust either")

    def test_ha_setup_refuses_until_config_upgrade_has_finished_on_both(self):
        # 问题文档 I-008 期望 5 and 验收 (direct + workflow): a hostname reset to localhost stops ha-setup before
        # any HA change on both; once config-upgrade has corrected it, ha-setup passes.
        self.make_ha_ready()
        state = json.loads(self.state_path.read_text())
        state["ufms"]["ufm02"]["hostname"] = "localhost"
        self.state_path.write_text(json.dumps(state))
        results, state, _calls, _logs = self.run_login(action="ha_setup")
        self.assertEqual(results["ufm02"].status, "HA_NOT_READY", results["ufm02"].detail)
        self.assertIn("hostname", results["ufm02"].detail)
        self.assertIn("请先运行 config-upgrade --apply 完成配置和升级，再运行 ha-setup --apply", results["ufm02"].detail)
        self.assertEqual(results["ufm01"].status, "WAITING_PEER", results["ufm01"].detail)
        for name in ("ufm01", "ufm02"):
            for key in ("ha_config_calls", "systemctl", "pcs_calls"):
                self.assertNotIn(key, state["ufms"][name])
            self.assertEqual(results[name].steps, [], "the review is reported in facts, not as steps")
        self.assertIn("ha_review", results["ufm02"].facts)
        self.assertFalse((self.sandbox / "ufm01/root/.ssh/id_ed25519").exists(), "no trust either")

        fixed, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        self.assertEqual(state["ufms"]["ufm02"]["hostname"], self.U2, fixed["ufm02"].detail)
        again, _state, _calls, _logs = self.run_login(action="ha_setup")
        self.assertEqual({item.status for item in again.values()}, {"HA_CONFIGURED"},
                         {name: item.detail for name, item in again.items()})

    def test_warnings_do_not_block_ha_but_are_listed_before_the_confirmation(self):
        # B2-O7 (问题文档 I-008 期望 5, the default for warnings): NTP not synchronised does not block HA; it is
        # listed before the HA plan in the one confirmation.
        self.make_ha_ready()
        state = json.loads(self.state_path.read_text())
        state["ufms"]["ufm01"]["ntp_synced"] = "yes"
        state["ufms"]["ufm02"]["ntp_synced"] = "no"
        self.state_path.write_text(json.dumps(state))
        asked = []
        results, _state, _calls, _logs = self.run_login(
            action="ha_setup", confirm=lambda host, action: asked.append(action) or True)
        self.assertEqual({item.status for item in results.values()}, {"HA_CONFIGURED"},
                         {name: item.detail for name, item in results.items()})
        self.assertEqual(len(asked), 1)
        self.assertIn(f"{self.U2}: NTP 尚未同步", asked[0])
        self.assertNotIn(f"{self.U1}: NTP 尚未同步", asked[0])
        self.assertLess(asked[0].index("NTP 尚未同步"), asked[0].index("HA 部署"))

    def test_without_a_target_version_ha_setup_ends_before_any_device_contact(self):
        # Owner 11-03 (需求文档 :753, :757; R-012 设计 :240, :244): no servers.ufm.version in global, no HA.
        (self.inputs / "01-global.yaml").write_text(GLOBAL.replace('      version: "2.6.1-8"\n', ""), encoding="utf-8")
        self.assertIsNone(ufm.build_plan(self.inputs).version)
        results, _state, _calls, _logs = self.run_login(action="ha_setup", confirm=lambda host, action: self.fail(action))
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "HA_SKIPPED_NO_VERSION", results[name].detail)
            self.assertIn("global 未声明 servers.ufm.version，不做 HA", results[name].detail)
        self.assertFalse(Path(str(self.state_path) + ".calls").exists(), "no device is contacted")
        checked, _state, _calls, _logs = self.run_login(action="check", apply=False)
        for name in ("ufm01", "ufm02"):
            steps = dict(self.outcomes(checked[name]))
            self.assertEqual(steps["ha_config"], "SKIPPED", checked[name].steps)
            for absent in ("ha_preconditions", "root_keypair"):
                self.assertNotIn(absent, steps)

    # v3.1.6 B6 (问题文档 I-055 :1890-1895): the netplan of a pair as deployed before v3.1.6 has no ignore-carrier
    DEPLOYED_NETPLAN = {
        "ufm01": desired_netplan("198.51.101.130/23", "192.0.2.1/30", "100.126.255.1/16", "100.126.255.2/16",
                                 carrier=False),
        "ufm02": desired_netplan("198.51.101.132/23", "192.0.2.2/30", "100.126.255.3/16", "100.126.255.4/16",
                                 carrier=False)}

    def seed_deployed_netplan(self):
        """The old netplan file and the networkd units netplan rendered from it (networkd_units, synthetic)."""
        import yaml
        for name, document in self.DEPLOYED_NETPLAN.items():
            files = self.state["ufms"][name]["files"]
            files["etc/netplan/01-netcfg.yaml"] = yaml.safe_dump(document)
            for unit, text in networkd_units(document["network"]["ethernets"]).items():
                files[f"run/systemd/network/{unit}"] = text

    def make_running_pair(self):
        """Both nodes upgraded, HA configured and started: ufm01 the master with the global VIP on eno8303."""
        self.seed_deployed_netplan()
        self.make_upgraded()
        state = json.loads(self.state_path.read_text())
        state["ha"] = {"master": "ufm01", "standby": "ufm02", "vip": "198.51.101.133", "started": True,
                       "sync_left": 0}
        state["ufms"]["ufm01"]["ipv4"] += " 198.51.101.133/23"
        self.state_path.write_text(json.dumps(state))
        return state["ha"]

    def networkd_and_netplan(self, name):
        root = self.sandbox / name
        return {str(path.relative_to(root)): path.read_text()
                for folder in ("etc/netplan", "run/systemd/network") for path in (root / folder).iterdir()}

    def test_a_running_ha_pair_gets_ignore_carrier_by_networkd_reload_only(self):
        # 问题文档 I-055 修法 3 (:1893) and its check (:1895): generate, only the HA link's networkd file changed,
        # networkctl reload; never a whole `netplan apply`, the VIP and the cluster stay as they are
        import yaml
        ha = self.make_running_pair()
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        for name, desired in (("ufm01", UFM01_NETPLAN), ("ufm02", UFM02_NETPLAN)):
            item = state["ufms"][name]
            self.assertEqual(dict(self.outcomes(results[name]))["netplan"], "CHANGED", results[name].steps)
            self.assertNotIn("FAILED", results[name].status, results[name].detail)
            self.assertEqual(item.get("applied", 0), 0, "no whole netplan apply on an HA node")
            self.assertEqual(item["networkctl"], ["reload"])
            self.assertEqual(yaml.safe_load(self.read(name, "etc/netplan/01-netcfg.yaml")), desired)
            unit = self.read(name, "run/systemd/network/10-netplan-eno8403.network")
            self.assertIn("ConfigureWithoutCarrier=yes", unit)
            self.assertIn("IgnoreCarrierLoss=yes", unit)
            self.assertEqual(results[name].facts["netplan_reload"]["changed"], ["10-netplan-eno8403.network"])
        self.assertIn("198.51.101.133/23", state["ufms"]["ufm01"]["ipv4"].split(), "the VIP stays on the master")
        self.assertEqual(state["ha"], ha, "the cluster is untouched: no failover, still started")

        again, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        for name in ("ufm01", "ufm02"):
            self.assertEqual(dict(self.outcomes(again[name]))["netplan"], "UNCHANGED", again[name].steps)
            self.assertEqual(state["ufms"][name]["networkctl"], ["reload"], "no second reload")

    def test_a_running_ha_pair_with_other_netplan_changes_is_reported_not_applied(self):
        # 问题文档 I-055 修法 3 (:1893); B6-O4 (a): more than the HA link's ignore-carrier differs, nothing is written
        self.make_running_pair()
        (self.inputs / "01-global.yaml").write_text(
            GLOBAL.replace("100.126.255.2/16", "100.126.255.12/16").replace("100.126.255.4/16", "100.126.255.14/16"),
            encoding="utf-8")
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        for name in ("ufm01", "ufm02"):
            item = state["ufms"][name]
            seeded = {path: text for path, text in self.state["ufms"][name]["files"].items()
                      if path.startswith(("etc/netplan/", "run/systemd/network/"))}
            self.assertEqual(results[name].status, "STEP_FAILED_NETPLAN", results[name].detail)
            self.assertIn("不整机 netplan apply", results[name].detail)
            self.assertEqual(self.networkd_and_netplan(name), seeded)
            for key in ("generated", "applied", "networkctl"):
                self.assertNotIn(key, item)

    def test_check_previews_the_reload_for_a_running_ha_pair(self):
        # 问题文档 I-055 (:1892-1893); B6-O7 (a): check reads the HA state and shows the reload it would do
        self.make_running_pair()
        results, state, _calls, _logs = self.run_login(action="check", apply=False)
        for name in ("ufm01", "ufm02"):
            step = next(step for step in results[name].steps if step["step"] == "netplan")
            self.assertEqual(step["outcome"], "WOULD_CHANGE", results[name].steps)
            self.assertIn("networkctl reload", step["detail"])
            for key in ("generated", "applied", "networkctl"):
                self.assertNotIn(key, state["ufms"][name])
            InspectModeTest.assert_untouched(self, name)

    def test_a_default_single_node_cluster_still_gets_the_whole_netplan_applied(self):
        # 问题文档 I-009 期望 1 (:671-677): pacemaker's own default cluster is no HA; I-055 (:1893) 末句 照旧
        self.seed_deployed_netplan()
        self.make_upgraded()
        state = json.loads(self.state_path.read_text())
        for name in ("ufm01", "ufm02"):
            state["ufms"][name]["default_cluster"] = True
        self.state_path.write_text(json.dumps(state))
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        for name in ("ufm01", "ufm02"):
            self.assertEqual(dict(self.outcomes(results[name]))["netplan"], "CHANGED", results[name].steps)
            self.assertEqual(state["ufms"][name].get("applied", 0), 1, "one whole netplan apply")
            self.assertNotIn("networkctl", state["ufms"][name])

    def test_without_ha_the_whole_netplan_is_applied_and_carries_ignore_carrier(self):
        # 问题文档 I-055 :1893 末句「HA 还没配置的节点照旧」and :1891
        import yaml
        self.seed_deployed_netplan()
        self.make_upgraded()
        results, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        for name, desired in (("ufm01", UFM01_NETPLAN), ("ufm02", UFM02_NETPLAN)):
            self.assertEqual(dict(self.outcomes(results[name]))["netplan"], "CHANGED", results[name].steps)
            self.assertEqual(state["ufms"][name].get("applied", 0), 1, "one whole netplan apply")
            self.assertIs(results[name].facts["ipv4_verified_from_server"], True, "verified by a new session")
            self.assertNotIn("networkctl", state["ufms"][name])
            self.assertEqual(yaml.safe_load(self.read(name, "etc/netplan/01-netcfg.yaml")), desired)
            self.assertEqual(desired["network"]["ethernets"]["eno8403"]["ignore-carrier"], True)


class HaPostConfigTest(ConfiguredPairCase):
    """Owner 2026-10-22 (ufm-manual.log 1143-2088): ha-post-config through the VIP on a running HA."""
    VIP = "198.51.101.133"

    def make_ha_running(self, **ha):
        state = dict(self.state, image_url=IMAGE_URL)
        state["ha"] = dict({"master": "ufm01", "standby": "ufm02", "vip": self.VIP, "started": True,
                            "sync_left": 0, "loaded_licenses": []}, **ha)
        master = state["ufms"][state["ha"]["master"]]
        master["ipv4"] = f"{master['ipv4']} {self.VIP}/23"
        master["services"]["ufm-enterprise"] = "active"
        (self.files / "log/opensm-smdb.dump").write_text('0x0200000000000a01, VALID    , MAIN     ,    0, "smi0:1"\n')
        self.state_path.write_text(json.dumps(state))
        self.make_upgraded()   # v3.1.6 B2-O8 (问题文档 I-008 期望 5): an HA pair has finished config-upgrade

    def add_ib_rows(self, *names):
        with (self.inputs / "ib.csv").open("a", encoding="utf-8") as handle:
            for index, name in enumerate(names):
                handle.write(f"{name},ib,NA,198.51.100.{20 + 2 * index},/23,198.51.101.254,,"
                             f"198.51.100.{21 + 2 * index},/23,198.51.101.254" + "," * 26 + "\n")

    def set_state(self, **values):
        """Fake device knobs after make_ha_running (v3.1.6 B7)."""
        state = json.loads(self.state_path.read_text())
        for key, value in values.items():
            if key.startswith("ha_"):
                state["ha"][key[len("ha_"):]] = value
            else:
                state[key] = value
        self.state_path.write_text(json.dumps(state))

    def rename_ib_row(self, old, new):
        """Both ib.csv and the master inventory 02 (v3.1.6 B0: ib.csv is a subset of 02)."""
        for name in ("ib.csv", "02-devices_config.csv"):
            path = self.inputs / name
            path.write_text(path.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")

    def opensm(self, relative="opensm.conf"):
        path = self.files / "conf/opensm" / relative
        return path.read_text() if path.exists() else None

    def post_ha_backup(self, node="ufm01"):
        return self.sandbox / node / "root/ufm-setup-upgrade-backup" / self.run_dir.name / "post-ha"

    def notes(self, results):
        return [note for item in results.values() for note in item.facts.get("notes", [])]

    def test_changes_fail_over_once_and_are_checked_on_the_new_master(self):
        self.make_ha_running()
        asked = []
        results, state, calls, logs = self.run_login(
            action="ha_post_config_command", confirm=lambda host, action: asked.append(action) or True)
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "HA_POST_CONFIGURED", results[name].detail)
        self.assertEqual(len(asked), 1)
        self.assertIn("ha-post-config", asked[0])
        # license: downloaded by the master from the image server, into /opt/ufm/files/licenses
        self.assertEqual((self.files / "licenses/site.lic").read_text(), LICENSE_TEXT)
        self.assertEqual(state["ufms"]["ufm01"]["wget"], [LICENSE_URL])
        # gv.cfg: the three [Server] keys, every other byte as it was, the original backed up
        expected = (GV_CFG_SHIPPED.replace("multi_port_sm = disabled", "multi_port_sm = ha_enabled")
                    .replace("additional_fabric_interfaces =\n", "additional_fabric_interfaces = ib1\n"))
        self.assertEqual((self.files / "conf/gv.cfg").read_text(), expected)
        backup = self.post_ha_backup()
        self.assertEqual((backup / "gv.cfg").read_text(), GV_CFG_SHIPPED)
        # R-031 (问题文档 18.4 第 3 条, owner 2026-11-17): from the default state opensm.conf keeps the (null) line
        # as a comment with the standard path right below it, the policy file gets the root_switches group by
        # the ib.csv spine's shape, root_guid.conf names the group; the changed opensm.conf is backed up
        self.assertEqual(self.opensm(), OPENSM_CONF_DONE)
        self.assertIn("#pgrp_policy_file (null)\npgrp_policy_file " + PGRP_FILE + "\n", self.opensm(), "two lines")
        self.assertEqual(self.opensm("port_groups_policy_file.conf"), ROOT_POLICY)
        self.assertEqual(self.opensm("root_guid.conf"), "root_switches\n")
        self.assertEqual((backup / "opensm.conf").read_text(), OPENSM_CONF)
        # one failover; the new master shows two smi lines and a Valid license for its own MAC
        self.assertEqual((state["ha"]["master"], state["ha"]["failovers"]), ("ufm02", 1))
        self.assertEqual(state["ha"]["loaded_licenses"], ["site.lic"])
        self.assertEqual(self.outcomes(results["ufm01"]),
                         [("post_ha_license", "INSTALLED"), ("post_ha_gv_cfg", "CHANGED"),
                          ("post_ha_root", "CHANGED"), ("post_ha_failover", "DONE")])
        # R-031 (指导 8.18 第 6、7、9 条): root by its own rank and load evidence, then the script on the new master
        self.assertEqual(self.outcomes(results["ufm02"]), [("post_ha_verify", "OK"), ("post_ha_root_verify", "VERIFIED"),
                                                          ("post_ha_root_script", "WRITTEN")])
        verified = next(step for step in results["ufm02"].steps if step["step"] == "post_ha_root_verify")
        self.assertIn("root 生效：1 台 / 2 个 ASIC 为 rank 0", verified["detail"])
        self.assertEqual(self.notes(results), [])
        # every VIP login checked the host key against the two UFMs' own keys only
        vip_calls = [call for call in calls if call["target"].endswith("@" + self.VIP)]
        self.assertTrue(vip_calls)
        self.assertTrue(all(call["strict"] for call in vip_calls))
        known = (self.run_dir / "vip-known-hosts").read_text()
        self.assertIn(f"{self.VIP} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTKEYUFM01", known)
        self.assertIn(f"{self.VIP} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTKEYUFM02", known)
        # 指导 8.18 第 9 条 (问题文档 18.4 第 7 条): the script lands only on the host the VIP was last confirmed on
        script = self.post_ha_backup("ufm02") / "ufm-root-switches.py"
        self.assertEqual(script.stat().st_mode & 0o777, 0o700)
        self.assertFalse((self.post_ha_backup("ufm01") / "ufm-root-switches.py").exists())

        # run again: everything is as wanted, nothing changes, no failover, nothing to confirm
        again, state, _calls, _logs = self.run_login(action="ha_post_config_command",
                                                     confirm=lambda host, action: self.fail(action))
        for name in ("ufm01", "ufm02"):
            self.assertEqual(again[name].status, "HA_POST_UP_TO_DATE", again[name].detail)
        # R-031 (指导 8.18 第 6 条): no change and no failover still leave the script (Q-086: no check of effect)
        self.assertEqual(self.outcomes(again["ufm02"]),
                         [("post_ha_license", "UNCHANGED"), ("post_ha_gv_cfg", "UNCHANGED"),
                          ("post_ha_root", "UNCHANGED"), ("post_ha_failover", "NOT_NEEDED"),
                          ("post_ha_root_script", "WRITTEN")])
        self.assertEqual(state["ha"]["failovers"], 1)
        self.assertTrue((self.post_ha_backup("ufm02") / "ufm-root-switches.py").exists())

    def test_check_of_an_existing_ha_built_without_our_trust_counts_no_trust_change(self):
        # Owner 2026-10-23 (lab check of an HA set up by hand): ha-setup never touches an existing HA, so it
        # never builds trust for it, and config-upgrade does not either. A missing root key pair or peer key
        # is shown but never counted as a change to make, or check could never reach COMPLIANT.
        self.make_ha_running()
        self.assertFalse((self.sandbox / "ufm01/root/.ssh/id_ed25519").exists(), "the HA has no trust of ours")
        checked, _state, _calls, logs = self.run_login(action="check", apply=False)
        # As in the lab: ufm01 has no root key pair, ufm02 has one but not ufm01's key.
        self.assertEqual(dict(self.outcomes(checked["ufm01"]))["root_keypair"], "NOT_NEEDED")
        self.assertEqual(dict(self.outcomes(checked["ufm02"]))["peer_key"], "NOT_NEEDED")
        for name in ("ufm01", "ufm02"):
            outcomes = dict(self.outcomes(checked[name]))
            self.assertEqual(outcomes["ha_config"], "OK", name)
            for step in ("root_keypair", "peer_key", "peer_login"):
                self.assertIn(outcomes[step], {"UNCHANGED", "NOT_NEEDED", "NOT_TESTED", "OK"}, (name, step))
                self.assertNotIn(step, checked[name].detail or "", name)
        self.assertIn("已有 HA 配置：互信只作提示", logs)
        self.assertFalse((self.sandbox / "ufm01/root/.ssh/id_ed25519").exists(), "check never creates a key")

    def test_without_a_license_and_with_a_spine_missing_from_the_fabric_only_notes_are_left(self):
        (self.inputs / "image/site.lic").unlink()
        self.add_ib_rows("ew-spine002.site01.example.test")
        self.make_ha_running()
        results, state, _calls, _logs = self.run_login(action="ha_post_config_command")
        self.assertEqual({item.status for item in results.values()}, {"HA_POST_CONFIGURED"})
        notes = results["ufm01"].facts["notes"]
        self.assertIn("image 目录里没有 .lic 文件：未安装 license，跳过这一步；当前评估 license 到期日 2026-11-21", notes)
        # R-031 (问题文档 18.4 第 4 条): a root missing from ibswitches is only a note, the rule is written all the same
        self.assertTrue(any("ibswitches 里缺这些 root" in note and "ew-spine002" in note for note in notes), notes)
        self.assertEqual(self.opensm("root_guid.conf"), "root_switches\n", "the rule is written all the same")
        self.assertEqual(self.opensm("port_groups_policy_file.conf"), ROOT_POLICY, "spine002 has the same shape")
        # Q-085: a root that is not online leaves root NOT_VERIFIED with a note, not a failure
        self.assertEqual(self.outcomes(results["ufm02"])[:2], [("post_ha_verify", "OK"),
                                                              ("post_ha_root_verify", "NOT_VERIFIED")])
        self.assertTrue(any("这些 root 未上线" in note and "ew-spine002" in note for note in self.notes(results)))
        self.assertFalse(list((self.files / "licenses").iterdir()))
        self.assertNotIn("wget", state["ufms"]["ufm01"])

    def test_core_switches_are_the_only_roots_when_the_fabric_has_them(self):
        # Owner 2026-10-22: a large fabric has core switches (named "core"); then only they are roots.
        # R-031 (问题文档 18.4 第 1、2 条): the core group's shape is the only rule
        self.add_ib_rows("ew-core001.site01.example.test")
        self.state["fabric"] = FABRIC + [["0x02000000000003c0", "MF0;ew-core001.site01.example.test:Q3400_RA/U1"]]
        self.make_ha_running()
        results, _state, _calls, _logs = self.run_login(action="ha_post_config_command")
        self.assertEqual({item.status for item in results.values()}, {"HA_POST_CONFIGURED"})
        self.assertEqual(self.opensm("port_groups_policy_file.conf"),
                         "port-group\nname: root_switches\nport-regexp: ^(ew-core[0-9]+)(\\..*)?$\nend-port-group\n")
        self.assertEqual(self.opensm("root_guid.conf"), "root_switches\n")
        root = next(step for step in results["ufm01"].steps if step["step"] == "post_ha_root")
        self.assertIn("core", root["detail"])

    # ---- v3.1.6 B7 / R-031 (指导 8.18; 问题文档 18.4; 04 Q-081, Q-084～Q-086)

    def make_root_done(self, **policy):
        """The three root files already as R-031 wants them (指导 8.18 第 3、4 条)."""
        (self.files / "conf/opensm/opensm.conf").write_text(OPENSM_CONF_DONE)
        (self.files / "conf/opensm/port_groups_policy_file.conf").write_text(ROOT_POLICY)
        (self.files / "conf/opensm/root_guid.conf").write_text("root_switches\n")

    def make_gv_done(self):
        (self.files / "conf/gv.cfg").write_text(
            GV_CFG_SHIPPED.replace("multi_port_sm = disabled", "multi_port_sm = ha_enabled")
            .replace("additional_fabric_interfaces =\n", "additional_fabric_interfaces = ib1\n"))

    def test_q086_only_what_this_run_changed_is_checked_and_a_failover_always_checks_the_vip(self):
        # Q-086 (需求文档 R-031 后继): only gv/license/root changed now are checked; a failover always checks the VIP;
        # nothing changed: no failover and no check. An unchanged item's evidence is made wrong on the fake, so
        # reading it would fail the run (指导 8.18 测试「未改项读取替身一旦被调用须失败」).
        for license_changed in (True, False):
            for gv_changed in (True, False):
                for root_changed in (True, False):
                    with self.subTest(license=license_changed, gv=gv_changed, root=root_changed):
                        (self.files / "conf/gv.cfg").write_text(GV_CFG_SHIPPED)
                        (self.files / "conf/opensm/opensm.conf").write_text(OPENSM_CONF)
                        for name in ("port_groups_policy_file.conf", "root_guid.conf"):
                            if (self.files / "conf/opensm" / name).exists():
                                (self.files / "conf/opensm" / name).unlink()
                        for path in (self.files / "licenses").iterdir():
                            path.unlink()
                        if not license_changed:
                            (self.files / "licenses/site.lic").write_text(LICENSE_TEXT)
                        if not gv_changed:
                            self.make_gv_done()
                        if not root_changed:
                            self.make_root_done()
                        self.make_ha_running(license_invalid=not license_changed)
                        self.set_state(one_smi=not gv_changed,
                                       rank_override={} if root_changed else {"0x02000000000001a0": 1})
                        results, state, _calls, _logs = self.run_login(action="ha_post_config_command",
                                                                       ha_wait=(0, 60, 0, 2))
                        any_change = license_changed or gv_changed or root_changed
                        status = "HA_POST_CONFIGURED" if any_change else "HA_POST_UP_TO_DATE"
                        for name in ("ufm01", "ufm02"):
                            self.assertEqual(results[name].status, status, results[name].detail)
                        self.assertEqual(state["ha"].get("failovers", 0), 1 if any_change else 0)
                        self.assertEqual(state["ha"].get("ufmlicense_reads", 0) > 0, license_changed and any_change)
                        steps = {step["step"]: step for item in results.values() for step in item.steps}
                        self.assertEqual(steps["post_ha_root"]["outcome"], "CHANGED" if root_changed else "UNCHANGED")
                        self.assertEqual("post_ha_verify" in steps, any_change)
                        self.assertEqual("post_ha_root_verify" in steps, root_changed)
                        self.assertEqual(steps["post_ha_root_script"]["outcome"], "WRITTEN")
                        if any_change:
                            detail = steps["post_ha_verify"]["detail"]
                            self.assertIn("VIP 在 ufm02.site01.example.test 上", detail)
                            self.assertEqual("gv.cfg 已生效" in detail, gv_changed, detail)
                            self.assertEqual("license 有效" in detail, license_changed, detail)
                            self.assertNotIn("root", detail, "post_ha_verify OK never stands for root (指导 8.18 第 12 条)")

    def test_q086_a_changed_gv_cfg_still_fails_on_one_smi_line_beside_an_unready_root(self):
        # 指导 8.18 第 6 条 / Q-085: when gv.cfg changed, its old hard failure (smdb with one smi line) stays and an
        # unready root (here offline) never hides it
        self.make_ha_running()
        self.set_state(one_smi=True, fabric=[FABRIC[2]])
        results, state, _calls, _logs = self.run_login(action="ha_post_config_command", ha_wait=(0, 60, 0, 1))
        detail = results["ufm01"].detail
        self.assertEqual(results["ufm01"].status, "HA_POST_CONFIG_FAILED", detail)
        self.assertIn("只有 1 行 smi", detail)
        self.assertIn("这些 root 未上线", detail)
        self.assertEqual(state["ha"]["failovers"], 1)

    def test_q085_only_this_failovers_part_of_opensm_log_counts(self):
        # 问题文档 22.3 / Q-085: a root_switches line from an earlier failover never stands for this one
        self.make_ha_running()
        first, _state, _calls, _logs = self.run_login(action="ha_post_config_command")
        self.assertEqual(first["ufm01"].status, "HA_POST_CONFIGURED", first["ufm01"].detail)
        self.assertIn("New Port Group Added: root_switches", (self.files / "log/opensm.log").read_text())
        (self.files / "conf/opensm/opensm.conf").write_text(OPENSM_CONF)
        self.make_ha_running()
        self.set_state(no_load_event=True)
        results, state, _calls, _logs = self.run_login(action="ha_post_config_command", ha_wait=(0, 60, 0, 1))
        self.assertEqual(results["ufm01"].status, "HA_POST_CONFIG_FAILED", results["ufm01"].detail)
        self.assertIn("未看到 OpenSM 读入 root_switches 组", results["ufm01"].detail)
        self.assertEqual(state["ha"]["failovers"], 1)

    def test_q086_an_unchanged_license_is_not_read_after_the_failover(self):
        # Q-086: gv.cfg changed, the license already in place: the failover checks the VIP and gv.cfg, never the
        # license (the fake would report it Invalid)
        self.make_root_done()
        (self.files / "licenses/site.lic").write_text(LICENSE_TEXT)
        self.make_ha_running(license_invalid=True)
        results, state, _calls, _logs = self.run_login(action="ha_post_config_command", ha_wait=(0, 60, 0, 1))
        self.assertEqual(results["ufm01"].status, "HA_POST_CONFIGURED", results["ufm01"].detail)
        self.assertEqual(state["ha"]["failovers"], 1)
        self.assertEqual(state["ha"].get("ufmlicense_reads", 0), 0)

    def test_q084_one_settle_after_the_real_failover_then_two_phases_each_with_its_own_deadline(self):
        # Q-084 (需求文档 R-031): exactly one 60 s wait after this run's real failover and before wait_ha_status;
        # Q-086: wait_ha_status and post_verify keep their own ha_wait interval and limit, each from its own entry.
        # A fake clock: time.sleep advances time.monotonic, nothing really sleeps.
        self.make_ha_running(status_errors=2)
        self.set_state(rank_override={"0x02000000000001a0": 1})   # root never takes: post_verify runs to its limit
        now, events = [1000.0], []
        original = ufm.Session.run_script

        def recorded(session, node, result, step, script, **kwargs):
            events.append(step)
            return original(session, node, result, step, script, **kwargs)

        def sleep(seconds):
            # subprocess.Popen.wait polls through time.sleep in steps of a few ms: not a wait of the tool
            if seconds >= 1:
                events.append(seconds)
            now[0] += seconds

        with mock.patch.object(ufm.Session, "run_script", recorded), \
                mock.patch.object(ufm.time, "sleep", sleep), mock.patch.object(ufm.time, "monotonic", lambda: now[0]):
            results, state, _calls, _logs = self.run_login(action="ha_post_config_command", ha_wait=(0, 60, 15, 90),
                                                           failover_settle=60)
        self.assertEqual(state["ha"]["failovers"], 1)
        self.assertEqual(results["ufm01"].status, "HA_POST_CONFIG_FAILED", results["ufm01"].detail)
        self.assertIn("failover 后核对未通过", results["ufm01"].detail)
        self.assertIn("在线 root 有 ASIC 不是 rank 0", results["ufm01"].detail)
        sleeps = [item for item in events if not isinstance(item, str)]
        self.assertEqual(sleeps, [60, 15, 15] + [15] * 6,
                         "one 60 s wait; wait_ha_status 2 x 15 s; post_verify 6 x 15 s to its own 90 s limit")
        failover = events.index("post-ha-failover")
        self.assertEqual(events[failover + 1], 60, "the wait comes right after the failover command")
        self.assertTrue(str(events[failover + 2]).startswith("ha-status-"), events[failover:failover + 4])
        defaults = inspect.signature(ufm.Session).parameters
        self.assertEqual((defaults["ha_wait"].default, defaults["failover_settle"].default), ((100, 7200, 15, 900), 60),
                         "ha_wait keeps its meaning; the production wait is 60 s")

        # no change: no failover, no wait (Q-084: only after this run's real failover)
        self.make_root_done()
        self.make_gv_done()
        (self.files / "licenses/site.lic").write_text(LICENSE_TEXT)
        self.make_ha_running()
        events.clear()
        with mock.patch.object(ufm.time, "sleep", sleep), mock.patch.object(ufm.time, "monotonic", lambda: now[0]):
            again, state, _calls, _logs = self.run_login(action="ha_post_config_command", failover_settle=60)
        self.assertEqual(again["ufm01"].status, "HA_POST_UP_TO_DATE", again["ufm01"].detail)
        self.assertNotIn(60, events)

    def test_q085_confirmed_root_problems_fail_at_the_deadline_and_unready_ones_are_attention(self):
        # Q-085 (需求文档 R-031; 问题文档 18.4 第 5 条): confirmed problems are retried to the limit and then
        # HA_POST_CONFIG_FAILED; a root not online, no root online, a switch without a host name and missing
        # evidence are ATTENTION/NOT_VERIFIED only; an unready item never hides a confirmed one.
        old = time.time() - 3600
        cases = {
            "root_rank": ({"rank_override": {"0x02000000000001a1": 2}}, "在线 root 有 ASIC 不是 rank 0"),
            "non_root_rank0": ({"rank_override": {"0x02000000000002b0": 0}}, "非 root 交换机是 rank 0"),
            "old_smdb": ({"keep_smdb": True}, "smdb 早于本次 failover"),
            "no_load_event": ({"no_load_event": True}, "未看到 OpenSM 读入 root_switches 组"),
        }
        for name, (knobs, reason) in cases.items():
            with self.subTest(failed=name):
                (self.files / "conf/opensm/opensm.conf").write_text(OPENSM_CONF)
                self.make_ha_running()
                os.utime(self.files / "log/opensm-smdb.dump", (old, old))
                self.set_state(**knobs)
                results, state, _calls, _logs = self.run_login(action="ha_post_config_command", ha_wait=(0, 60, 0, 1))
                self.assertEqual(results["ufm01"].status, "HA_POST_CONFIG_FAILED", results["ufm01"].detail)
                self.assertIn("failover 后核对未通过", results["ufm01"].detail)
                self.assertIn(reason, results["ufm01"].detail)
                self.assertEqual(state["ha"]["failovers"], 1, "no rollback, no second failover")
        unready = {
            "root_offline": ({"fabric": [FABRIC[2]]}, "这些 root 未上线"),
            "no_host_name": ({"fabric": FABRIC + [["0x02000000000004d0", "MF0;:Q3400_RA/U1"]]}, "主机名未生效"),
            "no_sections": ({"no_smdb_sections": True}, "未能核对"),
        }
        for name, (knobs, reason) in unready.items():
            with self.subTest(unready=name):
                (self.files / "conf/opensm/opensm.conf").write_text(OPENSM_CONF)
                self.make_ha_running()
                self.set_state(**knobs)
                results, _state, _calls, _logs = self.run_login(action="ha_post_config_command", ha_wait=(0, 60, 0, 1))
                self.assertEqual(results["ufm01"].status, "HA_POST_CONFIGURED", results["ufm01"].detail)
                verify = next(step for step in results["ufm02"].steps if step["step"] == "post_ha_root_verify")
                self.assertEqual(verify["outcome"], "NOT_VERIFIED")
                self.assertTrue(any(reason in note for note in self.notes(results)), self.notes(results))
        with self.subTest(extra="a switch outside ib.csv matching the rule is only an extra match"):
            (self.files / "conf/opensm/opensm.conf").write_text(OPENSM_CONF)
            self.make_ha_running()
            self.set_state(fabric=FABRIC + [["0x02000000000009e0", "MF0;ew-spine009.site01.example.test:Q3400_RA/U1"]])
            results, _state, _calls, _logs = self.run_login(action="ha_post_config_command", ha_wait=(0, 60, 0, 1))
            self.assertEqual(results["ufm01"].status, "HA_POST_CONFIGURED", results["ufm01"].detail)
            verify = next(step for step in results["ufm02"].steps if step["step"] == "post_ha_root_verify")
            self.assertEqual(verify["outcome"], "VERIFIED", self.notes(results))
            self.assertTrue(any("ew-spine009" in note for note in self.notes(results)))
            self.assertFalse(any("非 root 交换机是 rank 0" in note for note in self.notes(results)))
        with self.subTest(mixed="a root offline and another root not at rank 0"):
            (self.files / "conf/opensm/opensm.conf").write_text(OPENSM_CONF)
            self.add_ib_rows("ew-spine002.site01.example.test")
            self.make_ha_running()
            self.set_state(rank_override={"0x02000000000001a1": 2})
            results, _state, _calls, _logs = self.run_login(action="ha_post_config_command", ha_wait=(0, 60, 0, 1))
            self.assertEqual(results["ufm01"].status, "HA_POST_CONFIG_FAILED", results["ufm01"].detail)
            self.assertIn("在线 root 有 ASIC 不是 rank 0", results["ufm01"].detail)
            self.assertIn("ew-spine002", results["ufm01"].detail, "the unready root is still listed")

    def test_no_core_or_spine_in_ib_csv_leaves_root_alone_but_not_license_and_gv(self):
        # 指导 8.18 第 1 条 (owner 2026-11-17, 问题文档 :1293, :1336): three files untouched, no script, the shapes listed;
        # license and gv.cfg still change and fail over once
        self.rename_ib_row("ew-spine001.site01.example.test", "ew-node001.site01.example.test")
        self.make_ha_running()
        results, state, _calls, _logs = self.run_login(action="ha_post_config_command")
        self.assertEqual({item.status for item in results.values()}, {"HA_POST_CONFIGURED"})
        self.assertEqual(state["ha"]["failovers"], 1)
        self.assertEqual(self.opensm(), OPENSM_CONF)
        self.assertIsNone(self.opensm("port_groups_policy_file.conf"))
        self.assertIsNone(self.opensm("root_guid.conf"))
        self.assertTrue(any("ib.csv 主机名里认不出 core/spine，root 配置未做" in note and "ew-node{n}" in note
                            for note in self.notes(results)), self.notes(results))
        steps = {step["step"]: step["outcome"] for item in results.values() for step in item.steps}
        self.assertEqual(steps["post_ha_root"], "SKIPPED")
        self.assertNotIn("post_ha_root_verify", steps)
        self.assertNotIn("post_ha_root_script", steps)
        for node in ("ufm01", "ufm02"):
            self.assertFalse((self.post_ha_backup(node) / "ufm-root-switches.py").exists())

    def test_a_shape_both_spine_and_leaf_is_refused_before_any_change(self):
        # 问题文档 18.4 第 1 条: a group that looks like spine and leaf is an error, listed; nothing is written
        self.rename_ib_row("ew-spine001.site01.example.test", "ew-spine-leaf001.site01.example.test")
        self.make_ha_running()
        results, state, _calls, _logs = self.run_login(action="ha_post_config_command")
        self.assertEqual(results["ufm01"].status, "HA_POST_CONFIG_FAILED", results["ufm01"].detail)
        self.assertIn("既像 spine 又像 leaf", results["ufm01"].detail)
        self.assertIn("ew-spine-leaf{n}", results["ufm01"].detail)
        self.assertEqual((self.files / "conf/gv.cfg").read_text(), GV_CFG_SHIPPED)
        self.assertFalse(list((self.files / "licenses").iterdir()))
        self.assertEqual(self.opensm(), OPENSM_CONF)
        self.assertNotIn("failovers", state["ha"])

    def test_custom_paths_other_groups_and_same_basename_backups(self):
        # 指导 8.18 第 3、4 条: custom files under /opt/ufm/files are kept as the targets; other groups and comments
        # stay; an old GUID list becomes the group name; two files of one basename in two directories both keep
        # their original bytes in the backup
        for sub in ("conf/opensm/a", "conf/opensm/b"):
            (self.files / sub).mkdir(parents=True)
        conf = ("pgrp_policy_file\t/opt/ufm/files/conf/opensm/a/site.conf\n"
                "root_guid_file   /opt/ufm/files/conf/opensm/b/site.conf\n")
        policy = ("# site groups\nport-group\nname: storage\nport-guid: 0x0200000000000005\nend-port-group\n")
        guids = "0x02000000000001a0\n0x02000000000001a1\n"
        (self.files / "conf/opensm/opensm.conf").write_text(conf)
        (self.files / "conf/opensm/a/site.conf").write_text(policy)
        (self.files / "conf/opensm/b/site.conf").write_text(guids)
        self.make_ha_running()
        results, state, _calls, _logs = self.run_login(action="ha_post_config_command")
        self.assertEqual(results["ufm01"].status, "HA_POST_CONFIGURED", results["ufm01"].detail)
        self.assertEqual(self.opensm(), conf, "custom paths are kept")
        self.assertEqual(self.opensm("a/site.conf"), policy + ROOT_POLICY)
        self.assertEqual(self.opensm("b/site.conf"), "root_switches\n")
        self.assertIsNone(self.opensm("port_groups_policy_file.conf"))
        backups = {path.name: path.read_text() for path in self.post_ha_backup().iterdir()}
        self.assertIn(policy, backups.values())
        self.assertIn(guids, backups.values())
        self.assertNotIn("opensm.conf", backups, "an unchanged opensm.conf is not backed up")
        self.assertEqual(state["ha"]["failovers"], 1)

    def test_a_bad_policy_block_stops_before_any_write(self):
        # 指导 8.18 第 4 条: every root file is read and planned before any backup or write; a policy file
        # without its end-port-group writes none of them (nor license or gv.cfg, planned before them)
        (self.files / "conf/opensm/port_groups_policy_file.conf").write_text("port-group\nname: storage\n")
        self.make_ha_running()
        results, state, _calls, _logs = self.run_login(action="ha_post_config_command")
        self.assertEqual(results["ufm01"].status, "HA_POST_CONFIG_FAILED", results["ufm01"].detail)
        self.assertIn("port_groups_policy_file.conf", results["ufm01"].detail)
        self.assertEqual(self.opensm(), OPENSM_CONF)
        self.assertIsNone(self.opensm("root_guid.conf"))
        self.assertEqual((self.files / "conf/gv.cfg").read_text(), GV_CFG_SHIPPED)
        self.assertFalse(list((self.files / "licenses").iterdir()))
        self.assertNotIn("failovers", state["ha"])

    def test_a_write_failing_midway_lists_what_was_written_and_does_not_fail_over(self):
        # 指导 8.18 第 5 条: a real I/O failure on a later root file lists the partial writes, keeps the backups,
        # stops: no false success, no failover
        conf = OPENSM_CONF.replace("/opt/ufm/files/conf/opensm/root_guid.conf",
                                   "/opt/ufm/files/conf/opensm/missing/root_guid.conf")
        (self.files / "conf/opensm/opensm.conf").write_text(conf)
        self.make_ha_running()
        results, state, _calls, _logs = self.run_login(action="ha_post_config_command")
        detail = results["ufm01"].detail
        self.assertEqual(results["ufm01"].status, "HA_POST_CONFIG_FAILED", detail)
        self.assertIn("已写", detail)
        self.assertIn(PGRP_FILE, detail)
        self.assertIn("gv.cfg", detail)
        self.assertIn("未 failover", detail)
        self.assertEqual(self.opensm("port_groups_policy_file.conf"), ROOT_POLICY)
        self.assertEqual(self.opensm(), conf, "opensm.conf comes after the failed file")
        self.assertNotIn("failovers", state["ha"])

    def test_a_target_outside_opt_ufm_files_or_twice_the_same_file_is_refused(self):
        # 问题文档 18.4 第 3 条: outside /opt/ufm/files, or both keys naming one file: error, nothing written
        for name, conf in (("outside", "pgrp_policy_file /etc/opensm/site.conf\nroot_guid_file (null)\n"),
                           ("dotdot", "pgrp_policy_file /opt/ufm/files/../x.conf\n"),
                           ("same", "pgrp_policy_file /opt/ufm/files/conf/opensm/x.conf\n"
                                    "root_guid_file /opt/ufm/files/conf/opensm/x.conf\n")):
            with self.subTest(name):
                (self.files / "conf/opensm/opensm.conf").write_text(conf)
                self.make_ha_running()
                results, state, _calls, _logs = self.run_login(action="ha_post_config_command")
                self.assertEqual(results["ufm01"].status, "HA_POST_CONFIG_FAILED", results["ufm01"].detail)
                self.assertIn("请人工确认", results["ufm01"].detail)
                self.assertEqual(self.opensm(), conf)
                self.assertEqual((self.files / "conf/gv.cfg").read_text(), GV_CFG_SHIPPED)
                self.assertNotIn("failovers", state["ha"])

    def test_a_stranger_answering_the_vip_is_refused_before_any_change(self):
        self.make_ha_running()
        state = json.loads(self.state_path.read_text())
        state["vip_key_override"] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISTRANGER"
        self.state_path.write_text(json.dumps(state))
        results, state, _calls, _logs = self.run_login(action="ha_post_config_command")
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "HA_POST_CONFIG_FAILED")
            self.assertIn("Host key verification failed", results[name].detail)
        self.assertEqual((self.files / "conf/gv.cfg").read_text(), GV_CFG_SHIPPED)
        self.assertNotIn("failovers", state["ha"])

    def test_ha_post_config_first_checks_the_configuration(self):
        # B2-O8 (问题文档 I-008 期望 5, the default for ha-post-config): the same read-only review after the HA
        # state check and before any change; a node with DNS to change stops it, gv.cfg unchanged, no failover.
        self.state["ufms"]["ufm02"]["files"]["etc/systemd/resolved.conf"] = UBUNTU_RESOLVED
        self.make_ha_running()
        results, state, _calls, _logs = self.run_login(action="ha_post_config_command")
        self.assertEqual(results["ufm02"].status, "HA_NOT_READY", results["ufm02"].detail)
        self.assertIn("dns", results["ufm02"].detail)
        self.assertIn("请先运行 config-upgrade --apply", results["ufm02"].detail)
        self.assertEqual(results["ufm01"].status, "WAITING_PEER", results["ufm01"].detail)
        self.assertEqual((self.files / "conf/gv.cfg").read_text(), GV_CFG_SHIPPED)
        self.assertNotIn("failovers", state["ha"])
        self.assertEqual(state["ha"]["master"], "ufm01")

    def test_no_running_ha_means_no_post_config(self):
        results, _state, _calls, _logs = self.run_login(action="ha_post_config_command")
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "HA_NOT_READY")
            self.assertIn("没有 HA 集群", results[name].detail)
        self.assertEqual((self.files / "conf/gv.cfg").read_text(), GV_CFG_SHIPPED)


class HaPostConfigPureTest(unittest.TestCase):
    def test_only_the_three_server_keys_change(self):
        new, changes = ufm.gv_server_update(GV_CFG_SHIPPED)
        self.assertEqual(changes, ["multi_port_sm: disabled → ha_enabled", "additional_fabric_interfaces: 空 → ib1"])
        self.assertEqual(new.replace("multi_port_sm = ha_enabled", "multi_port_sm = disabled")
                         .replace("additional_fabric_interfaces = ib1", "additional_fabric_interfaces ="), GV_CFG_SHIPPED)
        self.assertEqual(ufm.gv_server_update(new), (new, []))
        added, changes = ufm.gv_server_update("[Server]\nws_port = 8000\n\n[Logging]\nlevel = INFO\n")
        self.assertEqual(added, "[Server]\nws_port = 8000\nfabric_interface = ib0\nmulti_port_sm = ha_enabled\n"
                                "additional_fabric_interfaces = ib1\n\n[Logging]\nlevel = INFO\n")
        self.assertEqual(len(changes), 3)
        with self.assertRaises(ufm.UfmError):
            ufm.gv_server_update("[Logging]\nlevel = INFO\n")

    def test_ibswitches_lines_and_roots(self):
        text = ('src/query_smp.c:199; umad (DR path slid 0; dlid 0; 0,1,75) bad status 110; Connection timed out\n'
                'Switch  : 0x02000000000001a1 ports 149 "MF0;ew-spine010.example.test:Q3400_RA/U2" enhanced port 0 lid 1 lmc 0\n'
                'Switch  : 0x02000000000001a0 ports 149 "MF0;ew-spine010.example.test:Q3400_RA/U1" enhanced port 0 lid 2 lmc 0\n'
                'Switch  : 0x02000000000001b0 ports 149 "MF0;ew-spine002.example.test:Q3400_RA/U1" enhanced port 0 lid 3 lmc 0\n')
        switches = ufm.parse_ibswitches(text)
        self.assertEqual(len(switches), 3)
        # R-031 (问题文档 18.4 第 4 条): ibswitches no longer gives GUIDs to write; it only checks the rule's devices,
        # one switch with several ASICs counted once, a missing root noted
        plan = ufm.root_plan(["ew-spine002", "ew-spine010.example.test", "ew-spine003"])
        self.assertEqual(ufm.root_ibswitches_check(switches, plan),
                         {"readable": True, "devices": 2, "asics": 3, "missing": ["ew-spine003"], "extra": []})

    def test_the_license_row_of_the_master_must_be_valid(self):
        table = ("|----|\n|   Customer ID   |   Type   |   MAC Address   |   Exp. Date   | Status |\n|----|\n"
                 "|1 |Evaluation |NA |2026-11-21 |Valid |\n"
                 "|1 |Subscription |02:00:00:00:01:01 |2027-10-21 |Valid |\n"
                 "|1 |Subscription |02-00-00-00-02-01 |2027-10-21 |Invalid |\n")
        rows = ufm.license_rows(table)
        self.assertTrue(ufm.license_valid_for(rows, "02:00:00:00:01:01"))
        self.assertFalse(ufm.license_valid_for(rows, "02:00:00:00:02:01"))
        self.assertEqual(ufm.evaluation_expiry(rows), "2026-11-21")


class L1PublicJumpCredentialRoutingTest(unittest.TestCase):
    """WP-1/R-012 §8.3: the real switch path, with no actual transport or input."""

    def test_l1_fd_jump_passwords_are_selected_only_for_the_rejected_host(self):
        # Keep these invented markers within the test's memory (and one
        # anonymous descriptor), never in an OS environment, argv or output.
        a = ufm.Transit("oob-a.example.test", "eth_jump", "192.0.2.41")
        b = ufm.Transit("oob-b.example.test", "eth_jump", "192.0.2.42")
        c = ufm.Transit("oob-c.example.test", "eth_jump", "192.0.2.43")
        markers = {a.hostname: "PUBLIC:" + "l1-fd-jump-a",
                   b.hostname: "PUBLIC:" + "l1-fd-jump-b"}
        targets = {f"switch-reader@{switch.login_ip}": (label, switch)
                   for label, switch in (("a", a), ("b", b), ("c", c))}
        remote = ["ip", "-j", "address", "show"]
        payload = json.dumps({"jump_passwords": markers}, ensure_ascii=True).encode("ascii")
        read_fd, write_fd = os.pipe()
        identity = os.fstat(read_fd)
        try:
            with os.fdopen(write_fd, "wb") as writer:
                writer.write(payload)
            values = ufm.credentials_fd.read_credentials(
                read_fd, required=("jump_passwords",), optional=(),
            )
        finally:
            try:
                opened = os.fstat(read_fd)
            except OSError:
                pass
            else:
                if (opened.st_dev, opened.st_ino) == (identity.st_dev, identity.st_ino):
                    os.close(read_fd)
        table = ufm.credentials_fd.host_passwords(values["jump_passwords"], key=ufm.first_label)
        self.assertTrue(len(table) == 2 and len(set(table.values())) == 2)

        def no_secret(text):
            self.assertTrue(type(text) is str and not any(secret in text for secret in markers.values()),
                            "L1 public credential marker entered an output boundary")

        def fail_io(*args, **kwargs):
            self.fail("L1 FD switch path accessed outside I/O")

        class NoAmbientOS:
            def __getattr__(self, name):
                if (name in {"environ", "environb", "getenv", "getenvb", "putenv", "unsetenv",
                             "fork", "forkpty", "popen", "system"}
                        or name.startswith(("exec", "spawn", "posix_spawn"))):
                    fail_io()
                return getattr(os, name)

        class NoTerminalSys:
            def __getattr__(self, name):
                if name in {"stdin", "__stdin__"}:
                    fail_io()
                return getattr(sys, name)

        def exercise(switches, *, key_result, expected, refusals=()):
            attempts = []

            def legacy(*args, **kwargs):
                self.assertTrue(bool(attempts) and attempts[-1][1] == "key",
                                "FD path must try the exact host key before fallback")
                self.fail("FD jump path invoked the legacy password callback after key rejection")

            creds = ufm.Credentials("root", "", "", "switch-reader", eth_password="")
            # Isolate the consumer from the current locked entry hold. A field,
            # not a constructor or API guess, exposes the future typed map to
            # exactly the existing real Session.run_switch/switch_session calls.
            creds.jump_passwords = dict(table)
            roster = {ufm.first_label(peer.hostname): [peer] for peer in (a, b, c)}
            session = ufm.Session(ufm.Plan(Path("unused-l1-public-jump-root"), transits=roster), creds, 1,
                                  Path("unused-l1-public-jump-root"), no_secret, legacy,
                                  spines=[], routes={})

            def save(name, text):
                no_secret(name)
                no_secret(text)

            def reactor(argv, respond, timeout, secrets):
                self.assertTrue(type(argv) is list and len(argv) > 3 and argv[0] == "ssh"
                                and argv[-2] in targets, "unexpected synthetic SSH endpoint")
                self.assertTrue("-tt" not in argv and "ip -j address show" in argv[-1],
                                "only the read-only non-TTY probe is modeled")
                self.assertIsInstance(respond, ufm.Responder)
                for item in argv:
                    no_secret(item)
                label, switch = targets[argv[-2]]
                if "BatchMode=yes" in argv:
                    self.assertTrue("NumberOfPasswordPrompts=1" not in argv and not respond.outer_password,
                                    "key leg cannot carry a password responder")
                    attempts.append((label, "key"))
                    if key_result == "success":
                        return ufm.SessionResult("public-read-ok\n", 0)
                    if key_result == "network":
                        return ufm.SessionResult("No route to host\n", 255)
                    return ufm.SessionResult("Permission denied (publickey)\n", 255)

                wanted = markers.get(switch.hostname)
                self.assertTrue(wanted is not None and "NumberOfPasswordPrompts=1" in argv
                                and attempts and attempts[-1] == (label, "key"),
                                "unbound password retry or no key-first attempt")
                # Exercise the actual responder, not just its assembly. Do not
                # hand its answer or any expected marker to unittest diagnostics.
                answer = respond(f"{argv[-2]}'s password:")
                self.assertTrue(answer == wanted and wanted in secrets,
                                "retry sent the wrong host role or omitted its redaction")
                attempts.append((label, "fd"))
                return ufm.SessionResult("public-read-ok\n", 0)

            # Module-local facades prevent an accidental new process, actual
            # environment lookup, terminal prompt, or stale production log.
            with mock.patch.object(ufm, "os", NoAmbientOS()), \
                    mock.patch.object(ufm, "sys", NoTerminalSys()), \
                    mock.patch.object(ufm, "subprocess", mock.Mock(
                        Popen=mock.Mock(side_effect=fail_io), run=mock.Mock(side_effect=fail_io),
                        check_call=mock.Mock(side_effect=fail_io), check_output=mock.Mock(side_effect=fail_io))), \
                    mock.patch.object(ufm, "read_secret", side_effect=fail_io), \
                    mock.patch.object(ufm, "interactive_run", side_effect=reactor), \
                    mock.patch.object(session, "save", side_effect=save):
                for switch in switches:
                    if switch in refusals:
                        with self.assertRaises(ufm.UfmError) as caught:
                            session.run_switch(switch, remote)
                        no_secret(str(caught.exception))
                    else:
                        result = session.run_switch(switch, remote)
                        no_secret(result)
                        self.assertEqual("public-read-ok\n", result)
            self.assertEqual(expected, attempts)
            self.assertFalse(creds.eth_password, "no run-wide password cache in FD mode")

        with self.subTest(case="distinct-rejections-and-unlisted-after-both"):
            exercise((a, b, c), key_result="auth",
                     expected=[("a", "key"), ("a", "fd"), ("b", "key"), ("b", "fd"), ("c", "key")],
                     refusals=(c,))
        with self.subTest(case="unlisted-independent"):
            exercise((c,), key_result="auth", expected=[("c", "key")], refusals=(c,))
        with self.subTest(case="configured-key-success"):
            exercise((a, b), key_result="success", expected=[("a", "key"), ("b", "key")])
        with self.subTest(case="non-auth-network-failure-no-fallback"):
            exercise((a,), key_result="network", expected=[("a", "key")], refusals=(a,))

    def test_l1_fd_switch_retry_requires_the_exact_authoritative_transit(self):
        from dataclasses import replace
        from types import MappingProxyType

        # R-012 / v3.1.10 WP-1: key-first still applies, but a short label
        # and effective address alone do not authorize a mapped FD role.
        # The real responder is reached only through the fake local transport.
        ip, alternate_ip = "192.0.2.41", "192.0.2.42"
        declared = ufm.Transit(
            "edge-a.example.test", "eth_jump", ip,
            (ufm.login_rules.JumpCandidate(ip, "JUMP_ETH0"),
             ufm.login_rules.JumpCandidate(alternate_ip, "JUMP_VLAN41")),
            "02:00:00:00:00:41",
        )
        key = ufm.first_label(declared.hostname)
        marker = "-".join(("public", "l1", "mapped-switch-role"))
        fixture = Path("unused-l1-exact-transit")
        probe = ["ip", "-j", "address", "show"]
        cached_candidate = replace(declared, login_ip=alternate_ip)
        cases = (
            ("declared", declared, None, True),
            ("declared-alternate-address", cached_candidate, None, True),
            ("other-fqdn", replace(declared, hostname="edge-a.other.test"), None, False),
            ("other-type", replace(declared, dev_type="ib_jump"), None, False),
            ("other-mac", replace(declared, eth0_mac="02:00:00:00:00:42"), None, False),
            ("other-candidates", replace(declared, candidates=declared.candidates[:1]), None, False),
            ("cached-declared-alternate", declared, cached_candidate, True),
            ("cached-same-fqdn-other-mac", replace(declared, eth0_mac="02:00:00:00:00:42"),
             cached_candidate, False),
        )

        def forbidden(*_args, **_kwargs):
            self.fail("synthetic L1 case reached a process, terminal, or device-write boundary")

        class NoAccess:
            def __getattr__(self, _name):
                forbidden()

        def no_marker(text):
            self.assertTrue(type(text) is str and marker not in text,
                            "synthetic mapped role reached a public output")

        for case, requested, cached, authorized in cases:
            with self.subTest(case=case):
                self.assertEqual(key, ufm.first_label(requested.hostname))
                if not authorized:
                    self.assertEqual(requested.login_ip, declared.login_ip)
                    self.assertNotEqual(requested, declared)
                plan = ufm.Plan(fixture, transits={key: [declared]})
                creds = ufm.Credentials("ufm-fixture", "", "", "switch-reader", eth_password="",
                                        jump_passwords=MappingProxyType({key: marker}))
                session = ufm.Session(plan, creds, 1, fixture, no_marker, forbidden, spines=[], routes={})
                if cached is not None:
                    # Model the already-selected effective address, without
                    # claiming a live snapshot or resetting Plan authority.
                    self.assertEqual(requested.hostname, cached.hostname)
                    self.assertNotEqual(requested.login_ip, cached.login_ip)
                    session.jump_switches[cached.hostname] = cached
                    self.assertIs(session.jump_at(requested), cached)
                peer = f"switch-reader@{(cached if cached is not None else requested).login_ip}"
                phases = []

                def reactor(argv, respond, timeout, secrets):
                    self.assertTrue(argv[0] == "ssh" and argv[-2] == peer and "-tt" not in argv)
                    self.assertIn("ip -j address show", argv[-1])
                    self.assertIsInstance(respond, ufm.Responder)
                    for argument in argv:
                        no_marker(argument)
                    if "BatchMode=yes" in argv:
                        self.assertEqual(phases, [])
                        self.assertTrue(not respond.outer_password and marker not in secrets)
                        phases.append("key-rejected")
                        return ufm.SessionResult(f"{peer}: Permission denied (publickey).\n", 255)
                    self.assertEqual(phases, ["key-rejected"])
                    self.assertTrue(authorized, "unmatched authoritative transit reached the password retry")
                    self.assertTrue("NumberOfPasswordPrompts=1" in argv and marker in secrets,
                                    "the authorized retry must retain redaction")
                    answer = respond(f"{peer}'s password:")
                    self.assertTrue(answer == marker, "authorized retry did not bind the exact peer")
                    phases.append("fd")
                    return ufm.SessionResult("public-read-ok\n", 0)

                def save(name, text):
                    no_marker(name)
                    no_marker(text)

                with mock.patch.object(ufm, "interactive_run", new=reactor), \
                        mock.patch.object(ufm, "read_secret", new=forbidden), \
                        mock.patch.object(ufm, "subprocess", NoAccess()), \
                        mock.patch.object(ufm, "pty", NoAccess()), \
                        mock.patch.object(session, "save", new=save), \
                        mock.patch.object(session, "authorize", new=forbidden):
                    if authorized:
                        self.assertEqual(session.run_switch(requested, probe), "public-read-ok\n")
                    else:
                        with self.assertRaises(ufm.UfmError) as denied:
                            session.run_switch(requested, probe)
                        no_marker(str(denied.exception))
                self.assertEqual(phases, ["key-rejected", "fd"] if authorized else ["key-rejected"])
                self.assertFalse(creds.eth_password, "a port-bound role must not enter the legacy cache")
                self.assertFalse(session.fd_authenticated_jumps,
                                 "one direct read does not publish the nested snapshot authority")

    def test_l1_fd_jump_admission_requires_answered_fallback_and_current_identity(self):
        from dataclasses import replace
        from types import MappingProxyType

        # R-012 §8.3/WP-1 and existing I-037 identity checks. Keep the real
        # snapshot, switch routing, responder and nested binding; only model
        # responses at the transport boundary, with synthetic roles/addresses.
        ip, other_ip = "192.0.2.41", "192.0.2.42"
        mac, wrong_mac = "02:00:00:00:00:41", "02:00:00:00:00:42"
        peer = f"switch-reader@{ip}"
        marker = "-".join(("public", "l1", "owned-route"))
        switch = ufm.Transit("EDGE-A.example.test", "eth_jump", ip,
                             (ufm.login_rules.JumpCandidate(ip, "JUMP_ETH0"),), mac)
        nested = {"path": "OOB-IPv6", "jump": switch}
        alternate = {"path": "OOB-IPv6", "jump": ufm.Transit(switch.hostname, switch.dev_type, other_ip)}
        probe = ["ip", "-j", "address", "show"]
        fixture = Path("unused-l1-public-route-lifecycle")
        readonly_commands = {"ip -j address show", "nv show interface", "ip -d link show",
                             "bridge fdb show", "bridge vlan show", "ifquery eth0"}

        def forbidden(*_args, **_kwargs):
            self.fail("synthetic route test reached a real process, prompt, persistence or device write")

        class NoProcess:
            def __getattr__(self, _name):
                forbidden()

        def no_marker(text):
            self.assertTrue(marker not in text, "synthetic jump role entered an observable output")

        def save(name, text):
            no_marker(name)
            no_marker(text)

        for case in ("answered", "unanswered-rc-zero", "wrong-mac", "stale-key-success",
                     "stale-network-error", "stale-ifquery-miss"):
            with self.subTest(case=case):
                creds = ufm.Credentials("ufm-fixture", "", "", "switch-reader", eth_password="",
                                        jump_passwords=MappingProxyType({"edge-a": marker}))
                plan = ufm.Plan(fixture, transits={"edge-a": [switch]})
                session = ufm.Session(plan, creds, 1, fixture, no_marker, forbidden, spines=[], routes={})
                stale = case.startswith("stale-")
                mode = "answered" if stale else case
                phases = []
                early_bindings = []

                def reactor(argv, respond, timeout, secrets):
                    self.assertEqual(argv[-2], peer)
                    for item in argv:
                        no_marker(item)
                    commands = [command for command in readonly_commands if command in argv[-1]]
                    self.assertEqual(len(commands), 1, "unexpected synthetic read-only command")
                    command = commands[0]
                    is_key = "BatchMode=yes" in argv
                    if is_key:
                        self.assertFalse(respond.outer_password)
                        phases.append((command, "key"))
                        if mode == "network":
                            return ufm.SessionResult("No route to host\n", 255)
                        if mode == "ifquery-miss":
                            return ufm.SessionResult("", 1)
                        if mode in {"answered", "unanswered-rc-zero", "wrong-mac"}:
                            return ufm.SessionResult(f"{peer}: Permission denied (publickey).\n", 255)
                    else:
                        self.assertEqual(phases[-1], (command, "key"))
                        self.assertTrue(marker in secrets, "redaction is missing the selected jump role")
                        phases.append((command, "fd"))
                        if mode != "unanswered-rc-zero":
                            answer = respond(f"{peer}'s password:")
                            self.assertTrue(answer == marker, "actual responder did not answer the exact peer")
                        if command == "ip -j address show":
                            early_bindings.append(bool(session._selected_outer_binding(nested)[0]))
                    if command == "ip -j address show":
                        rows = address_rows(("eth0", f"{ip}/24", "", "UP"))
                        rows[0]["address"] = wrong_mac if mode == "wrong-mac" else mac
                        return ufm.SessionResult(json.dumps(rows), 0)
                    return ufm.SessionResult("", 0)

                with mock.patch.object(ufm, "interactive_run", side_effect=reactor), \
                        mock.patch.object(ufm, "read_secret", side_effect=forbidden), \
                        mock.patch.object(ufm, "subprocess", NoProcess()), \
                        mock.patch.object(ufm, "pty", NoProcess()), \
                        mock.patch.object(session, "authorize", side_effect=forbidden), \
                        mock.patch.object(session, "save", side_effect=save):
                    if case == "wrong-mac":
                        with self.assertRaisesRegex(ufm.UfmError, "eth0 MAC"):
                            session.snapshot(switch)
                    else:
                        self.assertEqual(session.snapshot(switch)["login"], (ip, "JUMP_ETH0"))
                    if stale:
                        # The same real snapshot admission must be acquired
                        # before testing revocation; no tuple is preseeded.
                        self.assertEqual(early_bindings, [False])
                        self.assertTrue(session._selected_outer_binding(nested)[0] == marker,
                                        "real initial snapshot must establish admission")
                        phases.clear()
                        mode = {"stale-key-success": "key-only", "stale-network-error": "network",
                                "stale-ifquery-miss": "ifquery-miss"}[case]
                        if mode == "network":
                            with self.assertRaises(ufm.SwitchUnreachable):
                                session.run_switch(switch, probe)
                        elif mode == "ifquery-miss":
                            self.assertEqual(session.run_switch(switch, ["ifquery", "eth0"]), "")
                        else:
                            session.run_switch(switch, probe)

                    outer_password, destination = session._selected_outer_binding(nested)
                    if case == "answered":
                        self.assertTrue(outer_password == marker, "answered fallback was not admitted after identity")
                        self.assertEqual(destination, peer)
                        # Use the actual witnessed route above, not a seeded set.
                        # Every change preserves the short-name/password selector
                        # and login IP while changing the declared selected hop.
                        for identity, other in (
                            ("fqdn", replace(switch, hostname="EDGE-A.other.test")),
                            ("role", replace(switch, dev_type="ib_jump")),
                            ("mac", replace(switch, eth0_mac=wrong_mac)),
                            ("candidates", replace(switch, candidates=(*switch.candidates,
                                ufm.login_rules.JumpCandidate(other_ip, "JUMP_VLAN41")))),
                        ):
                            with self.subTest(identity=identity):
                                value, _ = session._selected_outer_binding({**nested, "jump": other})
                                self.assertTrue(not value, "changed declared jump identity consumed admission")
                    else:
                        self.assertFalse(outer_password, "unanswered, mismatched, failed or superseded route retained admission")
                    self.assertFalse(session._selected_outer_binding(alternate)[0], "admission crossed the effective IP")
                self.assertEqual(phases[0], ("ifquery eth0" if case == "stale-ifquery-miss"
                                             else "ip -j address show", "key"))
                if not stale:
                    self.assertEqual(phases[1], ("ip -j address show", "fd"))
                    self.assertEqual(early_bindings, [False], "password admitted before real identity check")


class AddressOccupancyCase(ConfiguredPairCase):
    """Switch fixtures of the address and cabling probes. It has no test methods, so the two test classes
    below share it without running each other's cases a second time (G1 single collection)."""
    BMC = {"ufm01": "02:00:00:00:b0:01", "ufm02": "02:00:00:00:b0:02"}

    def switches(self):
        leaf117 = switch_state("oob-leaf117", LEAF_INTERFACES, LEAF_LINKS, LEAF_FDB, LEAF_NEIGH,
                               address_rows(("eth0", "203.0.112.119/23", None, "UP"),
                                            ("vlan1000", "198.51.101.250/23", LEAF_LL, "UP")),
                               reach=[UFM01_LL, UFM02_LL])
        bmc_fdb = (f"{self.BMC['ufm01']} dev swp17 vlan 1000 master br_default\n"
                   f"{self.BMC['ufm02']} dev swp18 vlan 1000 master br_default\n")
        leaf115 = switch_state("oob-leaf115", LEAF_INTERFACES, LEAF_LINKS, bmc_fdb, "",
                               address_rows(("eth0", "203.0.112.117/23", None, "UP")), reach=[])
        return {"203.0.112.119": leaf117, "203.0.112.117": leaf115}

    def answering(self, mapping):
        self.state["switches"]["203.0.112.119"]["arp"] = mapping

    def verdicts(self, result):
        return {item["kind"]: item["outcome"] for item in result.facts["address_check"]}


class AddressOccupancyTest(AddressOccupancyCase):
    """Owner 2026-10-20: input addresses must not be in use by other devices; probed from the OOB
    Leaf/Spine that owns the subnet (here oob-leaf117 vlan1000), BMC ownership from oob-leaf115's FDB."""

    def test_own_devices_answering_are_not_conflicts(self):
        self.answering({"198.51.101.130": "02:00:00:00:01:01", "198.51.101.132": "02:00:00:00:02:01",
                        "198.51.101.129": self.BMC["ufm01"], "198.51.101.131": self.BMC["ufm02"]})
        results, state, _calls, _logs = self.run_login(action="check", apply=False)
        self.assertEqual(self.verdicts(results["ufm01"]), {"eth0": "SELF", "ipmi": "SELF", "vip": "FREE"})
        self.assertEqual(self.verdicts(results["ufm02"]), {"eth0": "SELF", "ipmi": "SELF"})
        self.assertNotEqual(results["ufm01"].status, "ADDRESS_CONFLICT")
        self.assertEqual(sorted(state["switches"]["203.0.112.119"]["probes"]),
                         sorted(["198.51.101.130", "198.51.101.129", "198.51.101.132", "198.51.101.131",
                                 "198.51.101.133"]), "every input address is probed once, from the Leaf")

    def test_switches_use_the_deployment_key_and_never_ask_when_it_works(self):
        # Owner 2026-10-21: OOB Leaf/Spine by the deployment server's key first; a password only if it fails.
        asked = []
        results, state, _calls, logs = self.run_login(action="check", apply=False, eth_password="",
                                                      ask_eth=lambda: asked.append(1) or self.LEAF)
        self.assertEqual(asked, [])
        self.assertIn("198.51.101.130", state["switches"]["203.0.112.119"]["probes"])
        self.assertEqual(self.verdicts(results["ufm01"])["eth0"], "FREE")

    def test_a_rejected_key_asks_for_the_switch_password_once(self):
        self.state["leaf_keys"] = False
        asked = []
        results, state, _calls, logs = self.run_login(action="check", apply=False, eth_password="",
                                                      ask_eth=lambda: asked.append(1) or self.LEAF)
        self.assertEqual(len(asked), 1, "asked once for the whole run")
        self.assertIn("公钥登录被拒，改用密码", logs)
        self.assertEqual(sorted(state["switches"]["203.0.112.119"]["probes"]),
                         sorted(["198.51.101.130", "198.51.101.129", "198.51.101.132", "198.51.101.131",
                                 "198.51.101.133"]))
        self.assertEqual(results["ufm01"].facts["cabling"]["outcome"], "MATCH")

    def test_no_switch_password_leaves_the_switch_checks_unchecked(self):
        self.state["leaf_keys"] = False
        asked = []
        results, _state, _calls, _logs = self.run_login(action="check", apply=False, eth_password="",
                                                        ask_eth=lambda: asked.append(1) or "")
        self.assertEqual(len(asked), 1, "an empty answer is not asked again")
        self.assertEqual(set(self.verdicts(results["ufm01"]).values()), {"UNCHECKED"})
        self.assertEqual(results["ufm01"].facts["cabling"]["outcome"], "UNCHECKED")

    def test_neighbour_states_are_read_wherever_they_appear(self):
        # oob-leaf117 on 2026-10-21: the BMC's entry was "lladdr ... extern_learn NOARP proto zebra" (EVPN);
        # taking the word right after the MAC as the state turned it into FREE.
        mac, owner = "02:00:00:00:b0:01", ufm.address_owner
        self.assertEqual(owner({"ping": "no", "neigh": f"198.51.101.129 lladdr {mac} extern_learn NOARP proto zebra"}),
                         mac)
        self.assertEqual(owner({"ping": "no", "neigh": f"198.51.101.129 lladdr {mac} REACHABLE"}), mac)
        self.assertEqual(owner({"ping": "no", "neigh": f"198.51.101.129 lladdr {mac} STALE"}), "")
        self.assertEqual(owner({"ping": "yes", "neigh": f"198.51.101.129 lladdr {mac} STALE"}), mac)
        self.assertEqual(owner({"ping": "no", "neigh": "198.51.101.129 FAILED"}), "")

    def test_a_bmc_known_only_through_evpn_is_its_own(self):
        self.state["switches"]["203.0.112.119"]["evpn"] = {"198.51.101.129": self.BMC["ufm01"],
                                                          "198.51.101.131": self.BMC["ufm02"]}
        results, _state, _calls, _logs = self.run_login(action="check", apply=False)
        self.assertEqual(self.verdicts(results["ufm01"])["ipmi"], "SELF")
        self.assertEqual(self.verdicts(results["ufm02"])["ipmi"], "SELF")

    def test_the_ipmi_address_is_probed_from_the_bmc_leaf_first(self):
        # With an EVPN anycast gateway a reply goes to the host's own Leaf, so ping from where the BMC is cabled.
        leaf115 = self.state["switches"]["203.0.112.117"]
        leaf115["addresses"] = address_rows(("eth0", "203.0.112.117/23", None, "UP"),
                                            ("vlan1000", "198.51.101.250/23", LEAF_LL, "UP"))
        leaf115["arp"] = {"198.51.101.129": self.BMC["ufm01"], "198.51.101.131": self.BMC["ufm02"]}
        results, state, _calls, _logs = self.run_login(action="check", apply=False)
        self.assertEqual(sorted(state["switches"]["203.0.112.117"]["probes"]), ["198.51.101.129", "198.51.101.131"])
        self.assertNotIn("198.51.101.129", state["switches"]["203.0.112.119"]["probes"])
        self.assertIn("198.51.101.130", state["switches"]["203.0.112.119"]["probes"], "eth0 from its own Leaf")
        self.assertEqual(self.verdicts(results["ufm01"])["ipmi"], "SELF")

    def test_the_probe_reads_the_neighbour_again_when_evpn_has_not_caught_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "ip"
            fake.write_text('#!/bin/sh\n'
                            'case "$*" in *"vrf exec"*) exit 1;; esac\n'
                            f'if [ -e {tmp}/seen ]; then echo "198.51.101.129 lladdr 02:00:00:00:b0:01 extern_learn '
                            'NOARP proto zebra"; else touch ' + tmp + '/seen; fi\n')
            fake.chmod(0o755)
            script = ufm.address_probe_command("oob", "vlan1000", "198.51.101.129")[2]
            out = subprocess.run(["sh", "-c", script], env=dict(os.environ, PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}"),
                                 capture_output=True, text=True, timeout=30).stdout
        facts = dict(line.split("=", 1) for line in out.splitlines())
        self.assertEqual(facts["ping"], "no")
        self.assertEqual(ufm.address_owner(facts), "02:00:00:00:b0:01")

    def test_an_address_taken_by_another_device_stops_check_and_config_upgrade(self):
        self.answering({"198.51.101.133": "02:aa:bb:cc:dd:ee", "198.51.101.131": "02:aa:bb:cc:dd:ef"})
        results, _state, _calls, _logs = self.run_login(action="check", apply=False)
        self.assertEqual((results["ufm01"].status, results["ufm02"].status), ("ADDRESS_CONFLICT", "ADDRESS_CONFLICT"))
        self.assertIn("vip 198.51.101.133: CONFLICT 已被其他设备 02:aa:bb:cc:dd:ee 占用", results["ufm01"].detail)
        self.assertIn("ipmi 198.51.101.131: CONFLICT", results["ufm02"].detail, "a MAC not on the BMC port")
        applied, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        self.assertEqual({item.status for item in applied.values()}, {"ADDRESS_CONFLICT"})
        for name in ("ufm01", "ufm02"):
            self.assertNotIn("os_upgrade_runs", state["ufms"][name])
            self.assertNotIn("applied", state["ufms"][name])

    def test_a_conflict_on_one_node_leaves_the_other_untouched(self):
        self.answering({"198.51.101.132": "02:aa:bb:cc:dd:ee"})
        applied, state, _calls, _logs = self.run_login(action="config_upgrade_all")
        self.assertEqual((applied["ufm01"].status, applied["ufm02"].status), ("NOT_ATTEMPTED", "ADDRESS_CONFLICT"))
        self.assertNotIn("os_upgrade_runs", state["ufms"]["ufm01"])

    def test_without_an_svi_on_the_subnet_the_address_is_reported_unchecked(self):
        self.state["switches"]["203.0.112.119"]["addresses"] = LEAF_ADDRESSES_V4
        results, _state, _calls, _logs = self.run_login(action="check", apply=False)
        self.assertEqual(self.verdicts(results["ufm01"]), {"eth0": "UNCHECKED", "ipmi": "UNCHECKED", "vip": "UNCHECKED"})
        self.assertNotEqual(results["ufm01"].status, "ADDRESS_CONFLICT")


class CablingCheckTest(AddressOccupancyCase):
    """ib-initial-setup v15 rule: the MAC learned on the P2P OOB Leaf port of eth0 must be the CSV eth0_mac.
    v3.1.6 B0-O3 (a) (问题文档 :1587 第 2、4 条, :1627-1640; I-037 设计 :14, :16, :96, :99-106): no question any more;
    a failure is CABLE_CHECK_FAILED with the expected and the actual place, and --ignore-cable-check goes on."""
    SWAPPED = ("02:00:00:00:02:01 dev swp17 vlan 1000 master br_default\n"
               "02:00:00:00:01:01 dev swp18 vlan 1000 master br_default\n")

    def leaf(self):
        return self.state["switches"]["203.0.112.119"]

    def logged_in(self, calls, name):
        # v3.1.6 B0 (核对 A, A-M7): a password login over the jump is a nested ssh to the UFM's link-local
        address = {"ufm01": "198.51.101.130", "ufm02": "198.51.101.132"}[name]
        link_local = {"ufm01": UFM01_LL, "ufm02": UFM02_LL}[name]
        return [call for call in calls if address in str(call.get("target", ""))
                or (f"root@{link_local}" in call["remote"] and "ssh -6" in call["remote"])]

    def test_learned_macs_matching_the_csv_need_no_question(self):
        results, _state, _calls, logs = self.run_login(action="check", apply=False)
        self.assertNotIn("[y/N]", logs, "no question is asked (B0-O3 (a))")
        for name, mac, port in (("ufm01", "02:00:00:00:01:01", "swp17"), ("ufm02", "02:00:00:00:02:01", "swp18")):
            self.assertEqual(results[name].facts["cabling"]["outcome"], "MATCH")
            self.assertIn(f"eth0 MATCH: oob-leaf117 {port} 学到 {mac}", logs)
            self.assertEqual(results[name].status, "NEEDS_CONFIGURATION", results[name].detail)

    def test_swapped_cabling_is_explained_and_by_default_nothing_is_done(self):
        self.leaf()["fdb"] = self.SWAPPED
        results, state, calls, logs = self.run_login(action="config_upgrade_all")
        self.assertEqual([results[name].status for name in ("ufm01", "ufm02")], ["CABLE_CHECK_FAILED"] * 2)
        self.assertNotIn("[y/N]", logs)
        for text in ("预期 oob-leaf117 swp17", "CSV MAC 02:00:00:00:01:01 出现在 oob-leaf117 swp18",
                     "预期 oob-leaf117 swp18", "CSV MAC 02:00:00:00:02:01 出现在 oob-leaf117 swp17"):
            self.assertIn(text, logs)
        for name, actual in (("ufm01", ["oob-leaf117 swp18"]), ("ufm02", ["oob-leaf117 swp17"])):
            self.assertEqual(self.logged_in(calls, name), [], "no login to a UFM whose cabling does not match")
            self.assertNotIn("os_upgrade_runs", state["ufms"][name])
            cabling = results[name].facts["cabling"]
            self.assertEqual(cabling["outcome"], "ELSEWHERE")
            self.assertEqual(cabling["observed"], ["02:00:00:00:02:01"] if name == "ufm01" else ["02:00:00:00:01:01"])
            self.assertEqual(cabling["actual_ports"], actual)

    def test_continuing_after_the_details_checks_the_node(self):
        self.leaf()["fdb"] = self.SWAPPED
        results, _state, calls, logs = self.run_login(action="check", apply=False, ignore_cable_check=True)
        for name in ("ufm01", "ufm02"):
            self.assertEqual(results[name].status, "NEEDS_CONFIGURATION", results[name].detail)
            self.assertIs(results[name].facts["cabling"]["ignored"], True)
            self.assertNotIn("continued", results[name].facts["cabling"])
            self.assertTrue(self.logged_in(calls, name))
        self.assertIn("按 --ignore-cable-check 继续", logs)
        printed = []
        with tempfile.TemporaryDirectory() as tmp:
            ufm.summarize(ufm.parse_args(["check"]), list(results.values()), Path(tmp), printed.append)
        self.assertIn("线路核对 ELSEWHERE，按 --ignore-cable-check 继续", "\n".join(printed))
        self.assertIn("oob-leaf117 swp18", "\n".join(printed), "the actual place is in the summary")

    def test_a_port_that_is_down_or_learned_nothing_is_asked_about_too(self):
        self.leaf()["interfaces"] = nv_interface_table([("swp17", "down", "", ""), ("swp18", "up", "", "")])
        self.leaf()["fdb"] = "02:00:00:00:a1:17 dev swp18 vlan 1000 master br_default permanent\n"
        results, state, calls, logs = self.run_login(action="check", apply=False)
        self.assertEqual((results["ufm01"].status, results["ufm02"].status), ("CABLE_CHECK_FAILED", "CABLE_CHECK_FAILED"))
        self.assertNotIn("[y/N]", logs)
        self.assertIn("oob-leaf117 swp17 Oper Status=down", logs)
        for name in ("ufm01", "ufm02"):
            self.assertIn("ping 后仍没学到", results[name].detail)
            self.assertIs(results[name].facts["cabling"]["after_ping"], True)
        self.assertEqual(sorted(state["switches"]["203.0.112.119"]["pings"]),
                         [f"{UFM01_LL}%vlan1000", f"{UFM02_LL}%vlan1000"], "one ping from the expected Leaf each")
        # I-037 rule 5 replaces the FDB-learned derivation: the ping goes to the CSV MAC's link-local, but nothing
        # logs into a UFM whose cabling check failed.
        self.assertFalse([call for call in calls if "ssh -6" in call["remote"]], "no link-local login attempt")

    def test_the_csv_mac_learned_on_another_port_of_that_leaf_is_named(self):
        self.leaf()["fdb"] = ("02:00:00:00:02:01 dev swp18 vlan 1000 master br_default\n"
                              "02:00:00:00:01:01 dev swp20 vlan 1000 master br_default\n")
        results, _state, _calls, logs = self.run_login(action="check", apply=False)
        self.assertEqual(results["ufm01"].status, "CABLE_CHECK_FAILED")
        self.assertIn("CSV MAC 02:00:00:00:01:01 出现在 oob-leaf117 swp20", results["ufm01"].facts["cabling"]["detail"])
        self.assertNotIn("[y/N]", logs)


class HaProblemsTest(unittest.TestCase):
    # appliance: owner 11-03 (需求文档 :737; R-012 设计 :621), both UFMs at the target version of global
    READY = {"ufm_enterprise": "inactive", "mgmt_peer": "yes", "ha_peer": "yes", "vip_local": "",
             "vip_ping": "no", "vip_neigh": "", "ib_linkup": "2", "appliance": "2.6.1-8"}

    def problems(self, **changes):
        return ufm.ha_problems(dict(self.READY, **changes), "ufm02", "198.51.101.133", "2.6.1-8")

    def test_each_owner_condition_is_checked(self):
        self.assertEqual(self.problems(), [])
        for changes, needle in ((dict(ufm_enterprise="active"), "ufm-enterprise"),
                                (dict(ufm_enterprise="activating"), "ufm-enterprise"),
                                (dict(mgmt_peer="no"), "管理口 eth0"),
                                (dict(ha_peer="no"), "HA 直连 eth1"),
                                (dict(vip_ping="yes"), "ping 有应答"),
                                (dict(vip_neigh="lladdr aa:bb:cc:dd:ee:ff"), "lladdr aa:bb:cc:dd:ee:ff"),
                                (dict(vip_arp="used"), "ARP 重复地址检测"),
                                (dict(vip_arp="free", vip_ping="yes"), "ping 有应答"),
                                (dict(vip_local="eno8303"), "已配置在本机 eno8303"),
                                (dict(ib_linkup="0"), "LinkUp"),
                                (dict(ib_linkup="missing"), "没有 ibstat"),
                                (dict(ib_linkup=""), "LinkUp"),
                                # an older version and one that cannot be read both fail (R-012 设计 :621)
                                (dict(appliance="2.3.1-8"), "UFM_APPLIANCE"),
                                (dict(appliance=""), "UFM_APPLIANCE")):
            found = self.problems(**changes)
            self.assertEqual(len(found), 1, (changes, found))
            self.assertIn(needle, found[0], changes)
        self.assertEqual(self.problems(ufm_enterprise="failed"), [], "only a running service blocks HA")
        self.assertEqual(self.problems(vip_arp="free", vip_neigh="lladdr aa:bb:cc:dd:ee:ff"), [],
                         "with arping, a cached neighbour entry is not evidence")

    def test_script_runs_read_only_commands_on_the_named_interfaces(self):
        script = ufm.ha_check_script("eno8303", "198.51.101.132", "eno8403", "192.0.2.2", "198.51.101.133")
        self.assertIn("ping -c 3 -W 2 -I eno8303 198.51.101.132", script)
        self.assertIn("ping -c 3 -W 2 -I eno8403 192.0.2.2", script)
        self.assertIn("ip neigh show 198.51.101.133 dev eno8303", script)
        self.assertIn("Physical state: LinkUp", script)
        self.assertIn("/etc/ufm-release", script, "the version precondition (需求文档 :737)")
        self.assertIn("UFM_APPLIANCE", script)
        for verb in ("systemctl stop", "systemctl start", "systemctl restart", "ip addr add", "> /etc"):
            self.assertNotIn(verb, script)
        self.assertEqual(subprocess.run(["bash", "-n"], input=script, text=True).returncode, 0)
        with self.assertRaises(ufm.UfmError):
            ufm.ha_check_script("eno8303;reboot", "198.51.101.132", "eno8403", "192.0.2.2", "198.51.101.133")
        with self.assertRaises(ValueError):
            ufm.ha_check_script("eno8303", "198.51.101.132", "eno8403", "192.0.2.2", "1.2.3.4; reboot")


# `ufm_ha_cluster status` as ufm-manual.log records it (owner 2026-10-22), documentation VIP.
HA_STATUS_STARTED = """Reading configuration from /var/lib/ufm_ha/ha_state
Loading enabled add-ons from registry
Cluster name: ufmcluster
Cluster Summary:
  * Stack: corosync (Pacemaker is running)
  * Current DC: ufm01 (version 2.1.6-6fdc9deea29) - partition with quorum
  * Last updated: Thu Oct 22 05:34:09 2026 on ufm01
  * Last change:  Thu Oct 22 05:30:59 2026 by root via cibadmin on ufm01
  * 2 nodes configured
  * 7 resource instances configured

Node List:
  * Online: [ ufm01 ufm02 ]

Full List of Resources:
  * Clone Set: ha_data_drbd-clone [ha_data_drbd] (promotable):
    * Promoted: [ ufm01 ]
    * Unpromoted: [ ufm02 ]
  * Resource Group: ufmcluster-grp:
    * ha_data_file_system       (ocf:heartbeat:Filesystem):      Started ufm01
    * cluster_virtual_ip_0      (ocf:heartbeat:IPaddr2):         Started ufm01
    * ufm-ha-watcher    (systemd:ufm-ha-watcher):        Started ufm01
    * ufm-enterprise    (systemd:ufm-enterprise):        Started ufm01
  * ha-monitor  (systemd:ha-monitor):    Started ufm01

Daemon Status:
  corosync: active/enabled
  pacemaker: active/enabled
  pcsd: active/enabled

DRBD Status:
  DRBD_RESOURCE:              [ha_data]
  DRBD_CONNECTIVITY:          [Connected]
  DISK_STATE:                 [UpToDate]
  DRBD_ROLE:                  [Primary]
  PEER_DISK_STATE:            [UpToDate]
  PEER_DRBD_ROLE:             [Secondary]
VIRTUAL_IP:                   [198.51.101.133]"""
# After `ufm_ha_cluster failover` (ufm-manual.log): ufm02 promoted, plus a WARNINGS block about the move.
HA_STATUS_AFTER_FAILOVER = (HA_STATUS_STARTED
                            .replace("Cluster name: ufmcluster\n", "Cluster name: ufmcluster\n\nWARNINGS:\n"
                                     "Following resources have been moved and their move constraints are still in "
                                     "place: 'ufmcluster-grp'\nRun 'pcs constraint location' or 'pcs resource clear "
                                     "<resource id>' to view or remove the constraints, respectively\n\n")
                            .replace("Promoted: [ ufm01 ]", "Promoted: [ ufm02 ]")
                            .replace("Unpromoted: [ ufm02 ]", "Unpromoted: [ ufm01 ]")
                            .replace("Started ufm01", "Started ufm02"))
# Inferred, not observed: configured by `ufm_ha_cluster config` but not started yet.
HA_STATUS_NOT_STARTED = (HA_STATUS_STARTED
                         .replace("    * Promoted: [ ufm01 ]\n    * Unpromoted: [ ufm02 ]",
                                  "    * Stopped (disabled): [ ufm01 ufm02 ]")
                         .replace("Started ufm01", "Stopped (disabled)"))
# Inferred, not observed: a node without a cluster.
HA_STATUS_NONE = "Error: error running crm_mon, is pacemaker running?"
# I-009 (问题文档 :648-655): pacemaker's own single-node default cluster on a freshly upgraded UFM, host name
# replaced by this fixture's. An excerpt: the full output and the exit code were not recorded (inferred: the
# excerpt leaves out a Daemon Status block; the judgement does not read the daemons).
HA_STATUS_DEFAULT_CLUSTER = """Error: HA is not configured or is configured with old settings, please configure / reconfigure it before running HA cluster commands.
Cluster name: debian
  * 1 node configured
  * 0 resource instances configured
Node List:
  * Online: [ ufm01.site01.example.test ]
Full List of Resources:
  * No resources"""
# I-009 (问题文档 :668): the whole output after `pcs cluster stop --force`.
HA_STATUS_STOPPED = "Error: HA Cluster is not configured!"
# The older layout from the owner's 2026-10-21 example (Pacemaker 1).
HA_STATUS_PACEMAKER_1 = """Cluster name: ufmcluster
Stack: corosync
Current DC: ufm02 (version 1.1.18-2b07d5c5a9) - partition with quorum

2 nodes configured
6 resources configured

Online: [ ufm01 ufm02 ]

Full list of resources:

 Master/Slave Set: ha_data_drbd_master [ha_data_drbd]
     Masters: [ ufm01 ]
     Slaves: [ ufm02 ]
 Resource Group: ufmcluster-grp
     ha_data_file_system        (ocf::heartbeat:Filesystem):    Started ufm01
     cluster_virtual_ip (ocf::heartbeat:IPaddr2):       Started ufm01
     ufm-ha-watcher     (systemd:ufm-ha-watcher):       Started ufm01
     ufm-enterprise     (systemd:ufm-enterprise):       Started ufm01

Daemon Status:
  corosync: active/enabled
  pacemaker: active/enabled
  pcsd: active/enabled
DRBD_RESOURCE:     ha_data
DRBD_CONNECTIVITY: Connected
DISK_STATE:        UpToDate
DRBD_ROLE:         Primary
PEER_DISK_STATE:   UpToDate
PEER_DRBD_ROLE:    Secondary
VIRTUAL_IP:        198.51.101.133"""
# `drbdadm status` on the master: synced as the owner saw it; while syncing (DRBD 9 layout, inferred);
# right after `ufm_ha_cluster config` (verbose layout from the config output).
DRBD_SYNCED = ("ha_data role:Primary\n  disk:UpToDate\n  peer role:Secondary\n"
               "    replication:Established peer-disk:UpToDate\n")
DRBD_SYNCING = ("ha_data role:Primary\n  disk:UpToDate\n  peer role:Secondary\n"
                "    replication:SyncSource peer-disk:Inconsistent done:42.17\n")
DRBD_CONNECTING = ("ha_data role:Primary suspended:no\n    write-ordering:drain\n  volume:0 minor:0 disk:UpToDate\n"
                   "      size:157147424 read:2112 written:0 al-writes:8 bm-writes:0 upper-pending:0\n"
                   "  peer connection:Connecting role:Unknown congested:no\n"
                   "    volume:0 replication:Off peer-disk:DUnknown resync-suspended:no\n")


class HaStatusTest(unittest.TestCase):
    """Owner 2026-10-22: `ufm_ha_cluster status` is the only basis for judging HA."""
    U1, U2 = PhasesCase.U1, PhasesCase.U2
    VIP = "198.51.101.133"

    def setUp(self):
        self.master = ufm.UfmNode(self.U1, 1, "198.51.101.130", "198.51.101.130/23", "198.51.101.254",
                                  "02:00:00:00:01:01")
        self.standby = ufm.UfmNode(self.U2, 2, "198.51.101.132", "198.51.101.132/23", "198.51.101.254",
                                   "02:00:00:00:02:01")
        self.nodes = [self.master, self.standby]

    def judge(self, text, master=None):
        return ufm.ha_status_problems(ufm.parse_ha_status(text), self.nodes, self.VIP, master)

    def test_the_status_after_start_from_ufm01_is_read_in_full_and_healthy(self):
        status = ufm.parse_ha_status(HA_STATUS_STARTED)
        self.assertEqual((status["online"], status["masters"], status["slaves"], status["nodes"], status["quorum"]),
                         (["ufm01", "ufm02"], ["ufm01"], ["ufm02"], 2, True))
        self.assertEqual(status["drbd"]["VIRTUAL_IP"], self.VIP)
        self.assertEqual(len(status["resources"]), 5)
        self.assertEqual(ufm.ha_cluster_kind(status, self.nodes, self.VIP), ("ours", ""))
        self.assertEqual(self.judge(HA_STATUS_STARTED, self.master), [], "pacemaker names the FQDN hosts by label")
        self.assertEqual(self.judge(HA_STATUS_PACEMAKER_1, self.master), [])

    def test_after_a_failover_either_node_may_be_promoted_unless_the_master_is_required(self):
        self.assertEqual(self.judge(HA_STATUS_AFTER_FAILOVER), [], "the WARNINGS block is not a resource")
        self.assertEqual(self.judge(HA_STATUS_AFTER_FAILOVER, self.master),
                         [f"Promoted 为 {self.U2}，应为 {self.U1}"])
        half = HA_STATUS_AFTER_FAILOVER.replace("ufm-enterprise    (systemd:ufm-enterprise):        Started ufm02",
                                                "ufm-enterprise    (systemd:ufm-enterprise):        Started ufm01")
        self.assertEqual(self.judge(half), [f"ufm-enterprise 运行在 ufm01，不在 {self.U2}"])

    def test_a_field_that_cannot_be_read_is_a_problem_not_a_default(self):
        bare = HA_STATUS_STARTED.split("Daemon Status:")[0]
        problems = self.judge(bare, self.master)
        for needle in ("corosync 未读到", "pcsd 未读到", "DRBD_CONNECTIVITY 未读到", "PEER_DISK_STATE 未读到",
                       "VIRTUAL_IP 未读到"):
            self.assertTrue(any(needle in item for item in problems), (needle, problems))
        broken = HA_STATUS_STARTED.replace("[Connected]", "[StandAlone]").replace(
            "PEER_DISK_STATE:            [UpToDate]", "PEER_DISK_STATE:            [Outdated]")
        self.assertEqual(self.judge(broken, self.master),
                         ["DRBD_CONNECTIVITY StandAlone（应为 Connected）", "PEER_DISK_STATE Outdated（应为 UpToDate）"])
        offline = HA_STATUS_STARTED.replace("Online: [ ufm01 ufm02 ]", "Online: [ ufm01 ]\n  * OFFLINE: [ ufm02 ]")
        self.assertIn(f"不在线: {self.U2}", self.judge(offline, self.master))

    def test_absent_ours_and_foreign_clusters(self):
        def kind(text):
            return ufm.ha_cluster_kind(ufm.parse_ha_status(text), self.nodes, self.VIP)
        self.assertEqual(kind(HA_STATUS_NONE), ("absent", ""))
        self.assertEqual(kind(""), ("absent", ""))
        self.assertEqual(kind(HA_STATUS_NOT_STARTED)[0], "ours")
        other_vip = kind(HA_STATUS_STARTED.replace(self.VIP, "198.51.101.140"))
        self.assertEqual(other_vip[0], "foreign")
        self.assertIn("198.51.101.140", other_vip[1])
        stranger = kind(HA_STATUS_STARTED.replace("Online: [ ufm01 ufm02 ]", "Online: [ ufm01 ufm09 ]"))
        self.assertEqual(stranger[0], "foreign")
        self.assertIn("ufm09", stranger[1])
        self.assertIn(self.U2, stranger[1])

    def test_a_default_single_node_cluster_is_not_an_existing_ha(self):
        # I-009 expectation 1 (问题文档 :671-675): HA not configured, only this node, 0 resources, no DRBD/VIP.
        status = ufm.parse_ha_status(HA_STATUS_DEFAULT_CLUSTER)
        self.assertTrue(ufm.ha_default_cluster(status, self.master))
        self.assertFalse(ufm.ha_default_cluster(status, self.standby), "read on the peer it is not that node")

    def test_a_resource_another_node_or_a_vip_makes_it_an_existing_ha(self):
        # I-009 expectation 1 last sentence (问题文档 :677) and acceptance :683: any one missing → existing HA.
        changed = {
            "resource": HA_STATUS_DEFAULT_CLUSTER.replace(
                "  * No resources", f"  * ufm-enterprise    (systemd:ufm-enterprise):        Started {self.U1}"),
            "node": HA_STATUS_DEFAULT_CLUSTER.replace(f"Online: [ {self.U1} ]", f"Online: [ {self.U1} {self.U2} ]"),
            "vip": HA_STATUS_DEFAULT_CLUSTER + f"\nVIRTUAL_IP:                   [{self.VIP}]",
            # the other two of the four conditions (问题文档 :672, :674): HA reported as configured, a resource count
            "configured": HA_STATUS_DEFAULT_CLUSTER.split("\n", 1)[1],
            "resource-count": HA_STATUS_DEFAULT_CLUSTER.replace("0 resource instances", "1 resource instances")}
        for label, text in changed.items():
            with self.subTest(label):
                self.assertNotEqual(text, HA_STATUS_DEFAULT_CLUSTER)
                status = ufm.parse_ha_status(text)
                self.assertFalse(ufm.ha_default_cluster(status, self.master))
                self.assertNotEqual(ufm.ha_cluster_kind(status, self.nodes, self.VIP)[0], "absent")
        for text in (HA_STATUS_STARTED, HA_STATUS_NOT_STARTED, HA_STATUS_PACEMAKER_1, HA_STATUS_NONE,
                     HA_STATUS_STOPPED):
            self.assertFalse(ufm.ha_default_cluster(ufm.parse_ha_status(text), self.master), text[:40])

    def test_the_status_after_pcs_cluster_stop_is_no_cluster(self):
        # I-009 acceptance (问题文档 :684)
        self.assertEqual(ufm.ha_cluster_kind(ufm.parse_ha_status(HA_STATUS_STOPPED), self.nodes, self.VIP),
                         ("absent", ""))

    def test_a_configured_but_not_started_cluster_is_an_existing_configuration(self):
        # Owner 2026-10-22: any HA configuration counts, whatever its state.
        status = ufm.parse_ha_status(HA_STATUS_NOT_STARTED)
        self.assertEqual(ufm.ha_cluster_kind(status, self.nodes, self.VIP), ("ours", ""))
        summary = ufm.ha_summary(status, self.nodes, self.VIP)
        self.assertTrue(summary.startswith("节点 ufm01 ufm02，VIRTUAL_IP 198.51.101.133，status 不正常: "), summary)
        self.assertIn("ha_data_file_system Stopped (disabled)", summary)
        self.assertTrue(summary.endswith("…"), "at most four problems, the rest elided")
        self.assertEqual(ufm.ha_summary(ufm.parse_ha_status(HA_STATUS_STARTED), self.nodes, self.VIP),
                         "节点 ufm01 ufm02，VIRTUAL_IP 198.51.101.133，status 正常")

    def test_drbd_sync_is_done_only_when_both_disks_are_up_to_date_and_replicating(self):
        self.assertTrue(ufm.drbd_sync_state(DRBD_SYNCED)["synced"])
        syncing = ufm.drbd_sync_state(DRBD_SYNCING)
        self.assertEqual((syncing["synced"], syncing["replication"], syncing["peer_disk"], syncing["done"]),
                         (False, "SyncSource", "Inconsistent", "42.17"))
        connecting = ufm.drbd_sync_state(DRBD_CONNECTING)
        self.assertEqual((connecting["synced"], connecting["disk"], connecting["connection"], connecting["peer_disk"]),
                         (False, "UpToDate", "Connecting", "DUnknown"))
        self.assertFalse(ufm.drbd_sync_state(DRBD_SYNCED.replace("  disk:UpToDate", "  disk:Inconsistent"))["synced"],
                         "the local disk is read separately from peer-disk")
        self.assertFalse(ufm.drbd_sync_state("")["synced"])

    def test_the_scripts_are_read_only_or_log_everything_on_the_ufm(self):
        for script in (ufm.ha_status_script(), ufm.DRBD_STATUS_SCRIPT, ufm.HA_SANITY_SCRIPT):
            self.assertEqual(subprocess.run(["bash", "-n"], input=script, text=True).returncode, 0)
            for verb in ("config", "start", "failover", "systemctl"):
                self.assertNotIn(f"ufm_ha_cluster {verb}", script)
        argv = ufm.ha_config_argv("master", "192.0.2.1", "192.0.2.2", "198.51.101.130", "198.51.101.132", self.VIP)
        script = ufm.ha_logged_script(argv, "/root/.setup/run-1/ha-config-master.log", "config",
                                      ufm.HA_CONFIG_DONE)
        self.assertEqual(subprocess.run(["bash", "-n"], input=script, text=True).returncode, 0)
        self.assertIn('nohup ufm_ha_cluster config -r master --local-primary-ip 192.0.2.1 --peer-primary-ip 192.0.2.2 '
                      '--local-secondary-ip 198.51.101.130 --peer-secondary-ip 198.51.101.132 '
                      '--virtual-ip 198.51.101.133 </dev/null >"$log" 2>&1', script)
        self.assertIn("grep -viF password", script, "the tail never carries the hacluster password prompts")
        with self.assertRaises(ufm.UfmError):
            ufm.ha_config_argv("standby", "192.0.2.2", "192.0.2.1", "198.51.101.132", "198.51.101.130", self.VIP)
        with self.assertRaises(ufm.UfmError):
            ufm.ha_config_argv("master", "192.0.2.1", "192.0.2.2", "198.51.101.130", "198.51.101.132")
        with self.assertRaises(ValueError):
            ufm.ha_config_argv("standby", "192.0.2.2; reboot", "192.0.2.1", "198.51.101.132", "198.51.101.130")
        with self.assertRaises(ufm.UfmError):
            ufm.ha_logged_script(argv, "/tmp/x.log", "config")


class L1FactoryPromptDeadlineTest(unittest.TestCase):
    """WP-1 L1-O4: only the explicitly requested first-login prompt waits for input."""

    def exercise(self, mode):
        import os
        import pty
        import termios
        master, slave = pty.openpty()
        target, explicit = ("public-" + kind + "-test" for kind in ("target", "alternate"))
        notices, echo, read_calls, deadlines = [], [], [], []
        enter = mode in ("enter", "typed")
        select_real = ufm.select.select

        def watch(reads, writes, errors, timeout):
            deadlines.append(timeout)
            if mode=="typed":
                # A partially typed line must count as input before Return.
                ready=select_real(reads,writes,errors,0.5)
                if ready[0]:os.write(master,(explicit[1:]+"\n").encode("ascii"))
                return ready
            return select_real(reads,writes,errors,timeout)

        class Notice(io.StringIO):
            def write(out, text):
                if "出厂" in text:
                    notices.append(text)
                    echo.append(termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ECHONL))
                    if enter:
                        os.write(master,explicit[:1].encode("ascii") if mode=="typed" else b"\n")
                return super().write(text)

        def ordinary(prompt):
            read_calls.append("new" if "新密码" in prompt else "factory")
            # The legacy unbounded getpass is never allowed to touch an actual terminal.
            return target if read_calls[-1]=="new" else explicit if mode=="typed" else ""

        try:
            before=termios.tcgetattr(slave)
            with os.fdopen(os.dup(slave), "r", encoding="utf-8") as tty_input, \
                    mock.patch.object(ufm.sys, "stdin", tty_input), \
                    mock.patch.object(ufm, "read_secret", side_effect=ordinary), \
                    mock.patch.object(ufm.select,"select",side_effect=watch), \
                    redirect_stderr(Notice()) as notice:
                began=time.monotonic()
                try:
                    c=ufm.prompt_ufm_credentials("public-user","public-jump",
                            first_login=mode!="later", ask_factory=mode!="default")
                except ufm.UfmError:
                    c=None
                elapsed=time.monotonic()-began
            if mode == "idle" and sys.platform == "darwin":
                # Darwin marks PENDIN on return to ICANON. Observing the empty
                # input queue clears this kernel state without reading or flushing.
                self.assertEqual(select_real([slave], [], [], 0)[0], [])
            self.assertEqual(termios.tcgetattr(slave),before)
            self.assertNotIn(explicit,notice.getvalue())
            self.assertNotIn(target,notice.getvalue())
            self.assertIsNotNone(c, "interactive factory branch must produce credentials")
            self.assertTrue(c.new_password==target)
            want=explicit if mode=="typed" else "" if mode=="later" else ufm.DEFAULT_FACTORY_PASSWORD
            self.assertTrue(c.factory_password==want, "wrong factory choice")
            self.assertEqual(read_calls, ["new"])
            if mode in ("default","later"):
                self.assertEqual(notices,[])
                self.assertEqual(deadlines,[])
            else:
                self.assertEqual(echo,[0])
                self.assertEqual(deadlines,[5])
                self.assertIn("5",notices[0]);self.assertIn("回车",notices[0])
            if mode=="idle":
                self.assertGreaterEqual(elapsed,4.5)
        finally:
            os.close(master);os.close(slave)

    def test_return_at_explicit_factory_question_selects_default(self):
        self.exercise("enter")

    def test_five_seconds_without_input_selects_factory_default(self):
        self.exercise("idle")

    def test_explicit_hidden_answer_is_kept_and_tty_is_restored(self):
        self.exercise("typed")

    def test_unrequested_and_later_logins_do_not_start_factory_prompt(self):
        for mode in ("default","later"):
            with self.subTest(mode=mode): self.exercise(mode)

    def test_noninteractive_without_descriptor_still_refuses_before_prompt(self):
        with mock.patch.object(ufm.sys,"stdin",io.StringIO("")), \
                mock.patch.object(ufm,"read_secret",side_effect=AssertionError("unexpected prompt")):
            with self.assertRaisesRegex(ufm.UfmError,"交互终端"):
                ufm.prompt_ufm_credentials("public-user","public-jump",first_login=True,ask_factory=True)


class CommandLineTest(unittest.TestCase):
    def test_ufm_fd_jump_table_is_sealed_normalized_and_refuses_ambiguous_aliases(self):
        from collections.abc import Mapping
        import errno

        # R-012 §8.3: one anonymous read/close, keys comparison-bound to the
        # same UFM short-name authority, and no useful input in diagnostics.
        # This tests ingestion only, not dispatch, sessions, or CLI recovery.
        role_root, role_a, role_b = ("-".join(("public", "map", role)) for role in ("root", "a", "b"))

        def read_once(table=None):
            document = dict(ufm_root_password=role_root)
            if table is not None:
                document["jump_passwords"] = table
            read_fd, write_fd = os.pipe()
            held = os.fstat(read_fd)
            supplied, diagnostic = None, ""
            try:
                with os.fdopen(write_fd, "w", encoding="utf-8") as stream:
                    json.dump(document, stream)
                try:
                    supplied = ufm.read_ufm_credentials_fd(read_fd, "ufm-fixture", "jump-fixture", first_login=False)
                except ufm.credentials_fd.CredentialsError as error:
                    diagnostic = str(error)
                with self.assertRaises(OSError) as closed:
                    os.fstat(read_fd)
                self.assertEqual(closed.exception.errno, errno.EBADF)
                self.assertTrue(all(role not in diagnostic for role in (role_root, role_a, role_b)),
                                "diagnostic must not expose a synthetic credential value")
                return supplied, diagnostic
            finally:
                try:
                    current = os.fstat(read_fd)
                except OSError as error:
                    if error.errno != errno.EBADF:
                        raise
                else:
                    if (current.st_dev, current.st_ino) == (held.st_dev, held.st_ino):
                        os.close(read_fd)

        for case, table, expected in (
            ("omitted", None, {}),
            ("two distinct hosts", {"EDGE-A.lab.example.test": role_a, "edge-b": role_b},
             {"edge-a": role_a, "edge-b": role_b}),
        ):
            with self.subTest(case=case):
                credentials, diagnostic = read_once(table)
                self.assertTrue(credentials is not None and not diagnostic, "valid synthetic FD payload was refused")
                self.assertTrue(credentials.new_password == role_root, "existing root-role value must survive")
                index = getattr(credentials, "jump_passwords", None)
                self.assertTrue(isinstance(index, Mapping), "FD mode must expose a sealed map, including when omitted")
                self.assertTrue(dict(index) == expected, "normalized per-host roles must be exact")
                with self.assertRaises(TypeError):
                    index["unapproved-host"] = role_root

        with self.subTest(case="duplicate short alias"):
            credentials, diagnostic = read_once({"edge-a.lab.example.test": role_a, "EDGE-A": role_b})
            self.assertTrue(credentials is None, "an ambiguous hostname table must not be accepted")
            self.assertTrue("names one host twice" in diagnostic,
                            "refusal must recognize duplicate normalized hosts, not reject all maps")

    def test_ufm_live_entry_refuses_supplied_jump_table_before_sessions(self):
        from contextlib import redirect_stdout
        import errno

        from test_cases.native_cpld_physical_io import owned_test_root

        root = owned_test_root()
        marker = "-".join(("public", "jump", "value"))
        blocked = AssertionError("unadmitted jump table reached a session or run directory")
        for table, refused in (({"edge-a.example.test": []}, "jump_passwords"),
                               ({"edge-a.example.test": marker, "EDGE-A": marker}, "names one host twice")):
            with self.subTest(reason=refused), tempfile.TemporaryDirectory(dir=root) as tmp:
                fixture = Path(tmp)
                self.assertEqual(fixture.resolve(strict=True).parent, root)
                inputs = make_inputs(fixture)
                fd, writer = os.pipe()
                identity = os.fstat(fd)
                try:
                    with os.fdopen(writer, "w", encoding="utf-8") as stream:
                        json.dump({"ufm_root_password": marker, "jump_passwords": table}, stream)
                    error = io.StringIO()
                    with redirect_stdout(io.StringIO()), redirect_stderr(error), mock.patch.multiple(
                        ufm, **{name: mock.Mock(side_effect=blocked)
                                for name in ("prepare_run_dir", "Session", "read_secret", "interactive_run")}
                    ), mock.patch.object(ufm.subprocess, "Popen", side_effect=blocked):
                        rc = ufm.main(["--input-dir", str(inputs), "check", "--credentials-fd", str(fd)])
                    self.assertEqual(rc, 2)
                    self.assertIn(refused, error.getvalue())
                    self.assertFalse(marker in error.getvalue(), "a diagnostic may not contain the synthetic input")
                    with self.assertRaises(OSError) as closed:
                        os.fstat(fd)
                    self.assertEqual(closed.exception.errno, errno.EBADF)
                finally:
                    try:
                        current = os.fstat(fd)
                    except OSError as error:
                        if error.errno != errno.EBADF:
                            raise
                    else:
                        if (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino):
                            os.close(fd)

    def test_live_fd_credentials_reach_only_the_selected_jump_after_key_refusal(self):
        import errno
        from contextlib import redirect_stdout
        from test_cases.native_cpld_physical_io import owned_test_root

        marker = "-".join(("public", "fixture", "root"))
        a, b = (marker + suffix for suffix in ("-a", "-b"))
        names = ("oob-leaf115", "oob-leaf117")
        for case, extra, mapped in (
            ("mapped", {"jump_passwords": {"OOB-LEAF115.lab.example.test": a, names[1]: b}}, (a, b)),
            ("one host", {"jump_passwords": {names[0]: a}}, (a, None)),
            ("empty", {"jump_passwords": {}}, (None, None)),
            ("omitted", {}, (None, None)),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory(dir=owned_test_root()) as tmp:
                inputs = make_inputs(Path(tmp))
                observed = []
                def check(session, nodes):
                    self.assertTrue(session.creds.jump_passwords is not None, "FD mode fell back to interactive")
                    for name, expected in zip(names, mapped):
                        switch, = session.plan.transits[name]
                        peer = f"{session.creds.eth_user}@{switch.login_ip}"
                        def transport(argv, respond, timeout, secrets):
                            self.assertEqual(argv[-2], peer)
                            self.assertFalse(any(x in arg for x in (marker, a, b) for arg in argv))
                            if "BatchMode=yes" in argv:
                                self.assertIn("PreferredAuthentications=publickey", argv)
                                observed.append((name, "key"))
                                return ufm.SessionResult(f"{peer}: Permission denied (publickey).", 255)
                            self.assertTrue(expected is not None and observed[-1:] == [(name, "key")])
                            self.assertTrue(respond(f"{peer}'s password:") == expected and expected in secrets,
                                            "retry used a different host role or omitted redaction")
                            observed.append((name, "fd"))
                            return ufm.SessionResult("public-ok", 0)
                        with mock.patch.object(ufm, "interactive_run", side_effect=transport):
                            if expected is None:
                                with self.assertRaises(ufm.UfmError):
                                    session.run_switch(switch, ["ip", "-j", "address", "show"])
                            else:
                                self.assertEqual(session.run_switch(switch, ["ip", "-j", "address", "show"]), "public-ok")
                    return []

                fd, writer = os.pipe()
                identity = os.fstat(fd)
                try:
                    with os.fdopen(writer, "w", encoding="utf-8") as stream:
                        json.dump({"ufm_root_password": marker, **extra}, stream)
                    output = io.StringIO()
                    blocked = AssertionError("unexpected process or terminal")
                    with redirect_stdout(output), redirect_stderr(output), mock.patch.object(
                        ufm, "read_secret", side_effect=blocked
                    ), mock.patch.object(ufm.subprocess, "Popen", side_effect=blocked), mock.patch.object(
                        ufm.Session, "check", new=check
                    ), mock.patch.object(ufm, "write_result", return_value=0) as result:
                        rc = ufm.main(["--input-dir", str(inputs), "check", "--credentials-fd", str(fd)])
                    self.assertEqual(rc, 0, "valid descriptor must reach the normal workflow")
                    result.assert_called_once()
                    self.assertEqual(observed, [(name, mode) for name, role in zip(names, mapped)
                                                for mode in (("key", "fd") if role else ("key",))])
                    self.assertFalse(marker in output.getvalue())
                    with self.assertRaises(OSError) as closed:
                        os.fstat(fd)
                    self.assertEqual(closed.exception.errno, errno.EBADF)
                finally:
                    try:
                        current = os.fstat(fd)
                    except OSError as error:
                        if error.errno != errno.EBADF:
                            raise
                    else:
                        if os.path.samestat(identity, current):
                            os.close(fd)

    def parse_fails(self, argv):
        with self.assertRaises(SystemExit, msg=argv) as caught, open(os.devnull, "w") as null:
            stderr, sys.stderr = sys.stderr, null
            try:
                ufm.parse_args(argv)
            finally:
                sys.stderr = stderr
        self.assertEqual(caught.exception.code, 2, argv)

    def test_three_commands_and_defaults(self):
        # Owner 2026-10-20: check (default, includes login) / config-upgrade / ha-setup.
        for argv in ([], ["--input-dir", str(ufm.TOOL_DIR)]):
            args = ufm.parse_args(argv)
            self.assertEqual((args.command, args.node, args.apply, args.inputs_only), ("check", None, False, False))
            self.assertEqual(args.input_dir, ufm.TOOL_DIR)
        # Owner 2026-10-22: HA is split into ha-setup and ha-post-config.
        self.assertEqual(set(ufm.DONE_STATUSES), {"ha-upgrade", "check", "config-upgrade", "ha-setup", "ha-post-config"})
        self.assertEqual(ufm.FIRST_LOGIN_COMMANDS, {"check", "config-upgrade"})
        self.assertEqual(ufm.PAIR_COMMANDS, {"ha-upgrade", "ha-setup", "ha-post-config"})
        self.assertEqual(ufm.DONE_STATUSES["ha-post-config"], {"HA_POST_CONFIGURED", "HA_POST_UP_TO_DATE"})
        args = ufm.parse_args(["config-upgrade", "--apply", "--node", "ufm01"])
        self.assertEqual((args.node, args.wait_initial, args.wait_interval, args.wait_max), ("ufm01", 600, 30, 2400))
        self.assertEqual(ufm.DONE_STATUSES["config-upgrade"], {"UPGRADED", "UP_TO_DATE", "CONFIGURED"})
        # Owner 2026-10-22: ha-setup configures and starts HA; an existing configuration (HA_EXISTS) and
        # HA_READY (preconditions only) are not done.
        # Owner 11-03 (需求文档 :753, :757; R-012 设计 :253): no target version means no HA, which is not a failure.
        self.assertEqual(ufm.DONE_STATUSES["ha-setup"], {"HA_CONFIGURED", "HA_SKIPPED_NO_VERSION"})
        self.assertIsNone(ufm.parse_args(["ha-setup", "--apply"]).node)
        for removed in ("login", "access", "base", "base-config", "trust", "upgrade", "ha-check"):
            self.parse_fails([removed])
        for bad in (["config-upgrade"], ["ha-setup"], ["ha-post-config"], ["config-upgrade", "--yes"],
                    ["config-upgrade", "--apply", "--wait-initial", "3000"],
                    ["config-upgrade", "--apply", "--wait-interval", "0"],
                    ["config-upgrade", "--apply", "--wait-max", "10"], ["check", "--apply"],
                    ["check", "--yes"], ["ha-setup", "--apply", "--inputs-only"]):
            self.parse_fails(bad)

    def test_credentials_fd_is_typed_without_changing_existing_command_modes(self):
        # v3.1.10 WP-1/L1: accept the FD selector without doing credential
        # I/O at parse time. Writer authority remains --apply/--yes.
        commands = ("check", "config-upgrade", "ha-setup", "ha-post-config")
        for command in commands:
            writes = command != "check"
            mode = ["--apply", "--yes"] if writes else []
            with self.subTest(command=command), redirect_stderr(io.StringIO()):
                try:
                    parsed = ufm.parse_args([command, *mode, "--credentials-fd", "17"])
                except SystemExit as exc:
                    self.fail(f"{command} must parse the explicit FD selector; got exit {exc.code}")
                self.assertIs(type(parsed.credentials_fd), int)
                self.assertEqual(parsed.credentials_fd, 17)
                self.assertEqual((parsed.command, parsed.apply, parsed.yes), (command, writes, writes))

        bare = ufm.parse_args([])
        self.assertEqual((bare.command, bare.apply, bare.yes), ("check", False, False))
        self.assertIsNone(getattr(bare, "credentials_fd", None))
        self.parse_fails(["config-upgrade", "--credentials-fd", "17"])

    def test_credentials_fd_conflicts_with_factory_prompt_before_inputs_or_transport(self):
        # The old unknown-option error could also exit 2. Require the final
        # diagnostic itself (not usage text) to name the two opposing flags.
        for argv in (["check"], ["config-upgrade", "--apply"]):
            never = AssertionError("conflicting CLI options reached input, prompt or session work")
            output = io.StringIO()
            with self.subTest(command=argv[0]), redirect_stderr(output), \
                    mock.patch.multiple(ufm, **{
                        name: mock.Mock(side_effect=never) for name in
                        ("check_inventory", "cmd_inputs", "cmd_nodes", "read_secret", "Session")
                    }):
                with self.assertRaises(SystemExit) as caught:
                    ufm.main([*argv, "--ask-factory-password", "--credentials-fd", "17"])
                self.assertEqual(caught.exception.code, 2)
                diagnostics = output.getvalue().strip().splitlines()
                self.assertTrue(diagnostics, "must report the conflicting options")
                self.assertIn("--credentials-fd", diagnostics[-1])
                self.assertIn("--ask-factory-password", diagnostics[-1])

    def test_credentials_fd_missing_root_refuses_after_locks_without_prompt_or_launch(self):
        from contextlib import redirect_stdout
        import errno
        import stat
        import weakref

        from test_cases.native_cpld_physical_io import owned_test_root
        from tools import credentials_fd

        root = owned_test_root()
        stderr = io.StringIO()
        milestones, lock_refs = [], []
        never = AssertionError("missing FD field reached a prompt, command, session or run-directory boundary")
        actual_lock = ufm.lock_ufms
        actual_reader = credentials_fd.read_credentials

        with tempfile.TemporaryDirectory(prefix="ufm-l1-fd-", dir=root) as directory:
            fixture = Path(directory)
            self.assertEqual(fixture.parent, root)
            self.assertEqual(fixture.resolve(strict=True), fixture)
            fixture_info = fixture.lstat()
            self.assertTrue(stat.S_ISDIR(fixture_info.st_mode))
            self.assertEqual((fixture_info.st_uid, stat.S_IMODE(fixture_info.st_mode)), (os.geteuid(), 0o700))
            inputs = make_inputs(fixture)

            def observe_lock(input_dir, hostnames, command):
                self.assertEqual((input_dir, command), (inputs, "check"))
                self.assertTrue(hostnames)
                held = actual_lock(input_dir, hostnames, command)
                self.assertEqual(len(held), len(set(hostnames)))
                self.assertTrue(all(not handle.closed for handle in held))
                lock_refs.extend(weakref.ref(handle) for handle in held)
                milestones.append("device-locks-held")
                return held

            read_fd, write_fd = os.pipe()
            read_info = os.fstat(read_fd)

            def observe_reader(fd, *, required, optional):
                self.assertEqual(fd, read_fd)
                self.assertEqual(milestones, ["device-locks-held"])
                self.assertTrue(lock_refs and all(ref() is not None and not ref().closed for ref in lock_refs))
                milestones.append("shared-fd-reader")
                return actual_reader(fd, required=required, optional=optional)

            try:
                with os.fdopen(write_fd, "wb") as stream:
                    stream.write(b"{}")
                with redirect_stderr(stderr), redirect_stdout(io.StringIO()), \
                        mock.patch.object(credentials_fd, "read_credentials", side_effect=observe_reader), \
                        mock.patch.object(ufm, "lock_ufms", side_effect=observe_lock), \
                        mock.patch.multiple(ufm, **{
                            name: mock.Mock(side_effect=never) for name in
                            ("read_secret", "Session", "prepare_run_dir", "interactive_run")
                        }), mock.patch("builtins.input", side_effect=never), \
                        mock.patch.object(ufm.subprocess, "Popen", side_effect=never):
                    try:
                        result = ufm.main(["--input-dir", str(inputs), "check", "--credentials-fd", str(read_fd)])
                    except SystemExit as error:
                        result = error.code
                self.assertEqual(result, 2)
                self.assertEqual(milestones, ["device-locks-held", "shared-fd-reader"],
                                 "CLI refusal must come from exactly one shared FD read after the device locks")
                with self.assertRaises(OSError) as closed:
                    os.fstat(read_fd)
                self.assertEqual(closed.exception.errno, errno.EBADF)
                diagnostic = stderr.getvalue()
                self.assertIn("ufm_root_password", diagnostic)
                self.assertNotIn("{}", diagnostic)
            finally:
                try:
                    current = os.fstat(read_fd)
                except OSError as error:
                    if error.errno != errno.EBADF:
                        raise
                else:
                    if (current.st_dev, current.st_ino) == (read_info.st_dev, read_info.st_ino):
                        os.close(read_fd)

    def test_check_inputs_only_never_prompts(self):
        with tempfile.TemporaryDirectory() as tmp:
            inputs = make_inputs(Path(tmp))
            with mock.patch.object(ufm, "read_secret", side_effect=AssertionError("prompted")), \
                    mock.patch("builtins.print"):
                self.assertEqual(ufm.main(["--input-dir", str(inputs), "check", "--inputs-only"]), 0)

    def test_credentials_fd_supplies_owned_session_without_retyping_or_waiving_apply_confirmation(self):
        from contextlib import redirect_stdout
        import errno
        import stat
        import weakref

        from test_cases.native_cpld_physical_io import owned_test_root
        from tools import credentials_fd

        root = owned_test_root()
        milestones, lock_refs = [], []
        stdout, stderr = io.StringIO(), io.StringIO()
        never = AssertionError("FD path attempted a credential prompt, process, or transport")
        actual_lock, actual_reader = ufm.lock_ufms, credentials_fd.read_credentials
        with tempfile.TemporaryDirectory(prefix="ufm-l1-fd-positive-", dir=root) as directory:
            fixture = Path(directory)
            self.assertEqual(fixture.parent, root)
            self.assertEqual(fixture.resolve(strict=True), fixture)
            info = fixture.lstat()
            self.assertTrue(stat.S_ISDIR(info.st_mode))
            self.assertEqual((info.st_uid, stat.S_IMODE(info.st_mode)), (os.geteuid(), 0o700))
            inputs = make_inputs(fixture)
            suffix = f"{info.st_ino % 1000000:06d}"
            root_value, factory_value = "demo-A-" + suffix, "demo-B-" + suffix
            read_fd, write_fd = os.pipe()
            pipe_info = os.fstat(read_fd)
            result_scope = fixture / "never-written-result"

            def observe_lock(input_dir, hostnames, command):
                self.assertEqual(milestones, [])
                self.assertEqual((input_dir, command), (inputs, "config-upgrade"))
                self.assertTrue(hostnames)
                held = actual_lock(input_dir, hostnames, command)
                self.assertEqual(len(held), len(set(hostnames)))
                lock_refs.extend(weakref.ref(handle) for handle in held)
                milestones.append("device-locks-held")
                return held

            def observe_reader(fd, *, required, optional):
                self.assertEqual(fd, read_fd)
                self.assertEqual(milestones, ["device-locks-held"])
                self.assertTrue(lock_refs and all(ref() is not None and not ref().closed for ref in lock_refs))
                milestones.append("shared-fd-reader")
                return actual_reader(fd, required=required, optional=optional)

            def check_public(text):
                self.assertTrue(root_value not in text and factory_value not in text,
                                "synthetic credential markers must not reach output")

            def result_dir(input_dir, command):
                self.assertEqual((input_dir, command), (inputs, "config-upgrade"))
                self.assertEqual(milestones, ["device-locks-held", "shared-fd-reader"])
                milestones.append("fenced-result-scope")
                return result_scope

            case = self

            class FencedReporter:
                def __init__(self, path):
                    case.assertEqual(path, result_scope / "report.log")

                __call__ = note = staticmethod(check_public)

                def close(self):
                    pass

            def deny_mutation(_text):
                self.assertEqual(milestones[-1], "fenced-session")
                milestones.append("mutation-confirmation-denied")
                return "n"

            class FencedSession:
                def __init__(self, _plan, supplied, *args, apply, confirm, confirm_new_password, **kwargs):
                    case.assertEqual(milestones[-1], "fenced-result-scope")
                    case.assertTrue(supplied.new_password == root_value, "the synthetic root marker was not forwarded")
                    case.assertTrue(supplied.factory_password == factory_value,
                                    "the synthetic factory marker was not forwarded")
                    case.assertTrue(confirm_new_password is None, "FD use must not retype the credential")
                    case.assertTrue(apply and callable(confirm), "FD use must not authorize the first device write")
                    milestones.append("fenced-session")
                    case.assertFalse(confirm("ufm-fixture.example.test", "public synthetic write candidate"))

                def config_upgrade_all(self, nodes):
                    return [ufm.NodeResult(node.hostname, "primary", status="NOT_AUTHORIZED") for node in nodes]

            def observe_result(args, _plan, _routes, results, run_dir, _say):
                self.assertEqual(milestones[-1], "mutation-confirmation-denied")
                self.assertEqual((args.command, run_dir), ("config-upgrade", result_scope))
                self.assertTrue(results and all(row.status == "NOT_AUTHORIZED" for row in results))
                milestones.append("result-only")
                return 41  # Distinct test-only handoff, not an upgrade result.

            try:
                with os.fdopen(write_fd, "w", encoding="utf-8") as stream:
                    json.dump(dict(ufm_root_password=root_value, ufm_factory_password=factory_value), stream)
                with redirect_stdout(stdout), redirect_stderr(stderr), \
                        mock.patch.object(credentials_fd, "read_credentials", new=observe_reader), \
                        mock.patch.multiple(ufm, lock_ufms=observe_lock, prepare_run_dir=result_dir,
                                            Session=FencedSession, Reporter=FencedReporter, write_result=observe_result,
                                            read_secret=mock.Mock(side_effect=never),
                                            interactive_run=mock.Mock(side_effect=never)), \
                        mock.patch.object(ufm.sys, "stdin", new=mock.Mock(isatty=lambda: True)), \
                        mock.patch("builtins.input", new=deny_mutation), \
                        mock.patch.object(ufm.subprocess, "Popen", side_effect=never):
                    try:
                        result = ufm.main(["--input-dir", str(inputs), "config-upgrade", "--apply",
                                           "--credentials-fd", str(read_fd)])
                    except SystemExit as error:
                        result = error.code
                self.assertEqual(milestones, ["device-locks-held", "shared-fd-reader", "fenced-result-scope",
                                              "fenced-session", "mutation-confirmation-denied", "result-only"])
                self.assertEqual(result, 41)
                self.assertFalse(result_scope.exists())
                with self.assertRaises(OSError) as closed:
                    os.fstat(read_fd)
                self.assertEqual(closed.exception.errno, errno.EBADF)
                check_public(stdout.getvalue())
                check_public(stderr.getvalue())
            finally:
                try:
                    current = os.fstat(read_fd)
                except OSError as error:
                    if error.errno != errno.EBADF:
                        raise
                else:
                    if (current.st_dev, current.st_ino) == (pipe_info.st_dev, pipe_info.st_ino):
                        os.close(read_fd)

    def run_main(self, argv, typed="New-Pw-2026!", *, factory_reply=None):
        """cmd_nodes up to the Session: which prompts appear, in which order, and what the Session receives."""
        prompts, captured = [], {}

        class FakeSession:
            def __init__(self, plan, creds, *args, **kwargs):
                captured.update(creds=creds, apply=kwargs["apply"], confirm=kwargs["confirm"], ask_eth=args[3],
                                confirm_new_password=kwargs["confirm_new_password"])
                self.stopped = ""

            def stop(self, result, status, detail):
                result.status, result.detail = status, detail
                return result

            def config_upgrade(self, node, _allow=False):
                captured.setdefault("visited", []).append(node.hostname)
                return ufm.NodeResult(node.hostname, "primary", status="UPGRADED")

            def check(self, nodes):
                captured["visited"] = [node.hostname for node in nodes]
                return [ufm.NodeResult(node.hostname, "primary", status="COMPLIANT") for node in nodes]

            def ha_setup(self, nodes):
                return [ufm.NodeResult(node.hostname, "primary", status="HA_CONFIGURED") for node in nodes]

            def ha_post_config_command(self, nodes):
                captured["visited"] = [node.hostname for node in nodes]
                return [ufm.NodeResult(node.hostname, "primary", status="HA_POST_UP_TO_DATE") for node in nodes]

            def config_upgrade_all(self, nodes):
                return [self.config_upgrade(node) for node in nodes]

        class Terminal:
            @staticmethod
            def isatty():
                return True
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            inputs = make_inputs(Path(tmp))
            tty = Terminal()
            def capture_prompt(*parts, **kwargs):
                if factory_reply is not None and kwargs.get("file") is sys.stderr and kwargs.get("end") == "":
                    text = " ".join(map(str, parts))
                    self.assertIn("出厂密码", text)
                    prompts.append(text)
                    os.write(master, (factory_reply + "\n").encode("ascii"))
            if factory_reply is not None:
                self.assertIn("--ask-factory-password", argv)
                master, slave = pty.openpty()
                stack.callback(os.close, master)
                tty = stack.enter_context(os.fdopen(slave, "r", encoding="utf-8"))
            with mock.patch.object(ufm, "read_secret", side_effect=lambda text: prompts.append(text) or typed), \
                    mock.patch.object(ufm, "Session", FakeSession), mock.patch.object(sys, "stdin", tty), \
                    mock.patch("builtins.print", side_effect=capture_prompt):
                code = ufm.main(["--input-dir", str(inputs)] + argv)
        return code, prompts, captured

    def _run_public_ufm_key_routes(self, outcomes, *, terminal=True, command="check", argv=None, observed=None):
        # L1 plan §2.1 / WP-1: two real entry dispatches and B0 key decisions;
        # no SSH, real password, or device. The fallback transport is a leaf.
        from test_cases.native_cpld_physical_io import owned_test_root
        from contextlib import redirect_stdout
        events = []
        outer = self
        expected = ("ufm01.site01.example.test", "ufm02.site01.example.test")
        public_answer = "fixture-" + "root-answer"
        class Probe(ufm.Session):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                if observed is not None:
                    observed.update(creds=self.creds, apply=self.apply, ask_eth=self.ask_eth_password)

            def key_access(self, node, result, step):
                index = expected.index(node.hostname)
                events.append(("key", index))
                if outcomes[index] == "rejected":
                    raise ufm.KeyLoginRejected("public fixture: key rejected")
                if outcomes[index] == "wrong-peer":
                    raise ufm.IdentityMismatch("public fixture: wrong peer")
            def login_paths(self, node, result, allow_change):
                index = expected.index(node.hostname)
                outer.assertEqual(public_answer, self.creds.new_password)
                events.append(("password-route", index))
                result.status = "VERIFIED"
                return result
            def check(self, nodes):
                outer.assertEqual(expected, tuple(node.hostname for node in nodes))
                if observed is not None:
                    observed["visited"] = [node.hostname for node in nodes]
                results = []
                for node in nodes:
                    result = self.open_node(node, False)
                    if result.status == "VERIFIED":
                        result.status = "COMPLIANT"
                    results.append(result)
                return results
            def ha_setup(self, nodes):
                results = []
                for node in nodes:
                    result = ufm.NodeResult(node.hostname, self.plan.role_of(node))
                    self.connect(node, result)
                    result.status = "HA_CONFIGURED"
                    results.append(result)
                return results
        def reply(label):
            events.append(("prompt", None))
            if observed is not None:
                observed["prompts"].append(label)
            return public_answer
        with tempfile.TemporaryDirectory(dir=owned_test_root()) as tmp:
            inputs = make_inputs(Path(tmp))
            if argv is None:
                argv = [command, "--apply", "--yes"] if command == "ha-setup" else [command]
            args = ["--input-dir", str(inputs), *argv]
            with mock.patch.object(ufm, "Session", Probe), \
                    mock.patch.object(ufm.sys, "stdin", mock.Mock(isatty=lambda: terminal)), \
                    mock.patch.object(ufm, "read_secret", side_effect=reply), \
                    mock.patch.object(ufm, "local_interfaces", return_value=()), \
                    mock.patch.object(ufm, "interactive_run", side_effect=AssertionError("live transport")), \
                    mock.patch.object(ufm.subprocess, "Popen", side_effect=AssertionError("live subprocess")), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = ufm.main(args)
        return rc, events

    def _run_rejected_ufm_login(self, argv):
        # Exercise the original CLI spelling and real UFM authentication decision.
        # Only the transport leaves are synthetic. ETH/OOB is a separate callback.
        observed = {"prompts": []}
        rc, events = self._run_public_ufm_key_routes(("accepted", "rejected"), argv=argv, observed=observed)
        self.assertEqual([("key", 0), ("key", 1), ("prompt", None), ("password-route", 1)], events)
        return rc, observed["prompts"], observed

    def test_l1_session_stub_without_a_login_request_never_needs_a_login_password(self):
        for argv in ([], ["ha-setup", "--apply"], ["check"]):
            with self.subTest(argv=argv):
                code, prompts, _ = self.run_main(argv)
                self.assertEqual((0, []), (code, prompts))

    def test_l1_otherwise_passwordless_check_and_ha_do_not_ask_on_two_verified_keys(self):
        for command in ("check", "ha-setup"):
            with self.subTest(command=command):
                self.assertEqual((0, [("key", 0), ("key", 1)]),
                                 self._run_public_ufm_key_routes(("accepted", "accepted"), command=command))

    def test_l1_login_password_first_needed_then_shared_without_another_key_probe(self):
        for command in ("check", "ha-setup"):
            with self.subTest(command=command):
                self.assertEqual((0, [("key", 0), ("key", 1), ("prompt", None), ("password-route", 1)]),
                                 self._run_public_ufm_key_routes(("accepted", "rejected"), command=command))
                self.assertEqual((0, [("key", 0), ("prompt", None), ("password-route", 0),
                                      ("key", 1), ("password-route", 1)]),
                                 self._run_public_ufm_key_routes(("rejected", "rejected"), command=command))

    def test_l1_nonterminal_without_fd_stops_before_key_or_credential_actions(self):
        self.assertEqual((1, []), self._run_public_ufm_key_routes(("accepted", "accepted"), terminal=False))

    def test_l1_readonly_ipmi_password_check_does_not_send_empty_credential(self):
        plan = mock.Mock()
        plan.role_of.return_value = "primary"
        plan.addresses = {"primary": {"ipmi": "192.0.2.21/24"}}
        session = object.__new__(ufm.Session)
        session.plan, session.apply = plan, False
        session.creds = ufm.Credentials("root", "", "", "jump-user")
        session.ask_ufm_password = mock.Mock(return_value="public-bmc-check")
        session.ipmi_user, session.ipmi_channel = "admin", 1
        session.run_script = mock.Mock(return_value="Chassis Power is on")
        result = ufm.NodeResult("ufm01.site01.example.test", "primary")
        node = mock.Mock()
        session.step_ipmi_power(node, result)
        extra = session.run_script.call_args.kwargs["extra"]
        self.assertEqual("public-bmc-check", extra[0][2])
        session.ask_ufm_password.assert_called_once_with()

    def test_l1_wrong_key_peer_never_opens_password_route(self):
        rc, events = self._run_public_ufm_key_routes(("wrong-peer", "accepted"))
        self.assertNotEqual(0, rc)
        self.assertEqual([("key", 0), ("key", 1)], events)

    def test_new_password_is_asked_first_and_reused_for_the_ipmi_user(self):
        # Owner 2026-10-21: the operator types one password per run.
        code, prompts, captured = self.run_main(["config-upgrade", "--apply", "--yes"])
        self.assertEqual((code, len(prompts)), (0, 1), prompts)
        self.assertEqual(captured["creds"].eth_password, "", "OOB Leaf/Spine: deployment keys, no prompt")
        creds = captured["creds"]
        self.assertEqual((creds.new_password, creds.ipmi_password, creds.factory_password),
                         ("New-Pw-2026!", "New-Pw-2026!", ufm.DEFAULT_FACTORY_PASSWORD))
        self.assertIs(captured["confirm"], None)
        self.assertEqual(ufm.DEFAULT_FACTORY_PASSWORD, "UFMappliance")
        code, prompts, captured = self._run_rejected_ufm_login([])
        self.assertEqual((code, len(prompts), captured["apply"]), (0, 1, False), "bare invocation runs check")
        self.assertEqual(captured["creds"].factory_password, ufm.DEFAULT_FACTORY_PASSWORD)
        self.assertEqual(len(captured["visited"]), 2, "every server_ufm by default")
        code, prompts, captured = self._run_rejected_ufm_login(["ha-setup", "--apply"])
        self.assertEqual((code, len(prompts), captured["creds"].factory_password), (0, 1, ""),
                         "only the first login uses the factory default")
        target, factory = ("public-" + k for k in ("target", "factory"))
        code, prompts, captured = self.run_main(["config-upgrade", "--apply", "--ask-factory-password"],
                                                 typed=target, factory_reply=factory)
        self.assertEqual((code, len(prompts)), (0, 2))
        self.assertIn("新密码", prompts[0]); self.assertIn("出厂密码", prompts[1])
        self.assertTrue(captured["creds"].new_password == target and captured["creds"].factory_password == factory)
        code, prompts, captured = self.run_main(["config-upgrade", "--apply", "--yes"], typed="A-Very-Long-Pw-17")
        self.assertEqual((code, captured), (1, {}), "a password ipmitool cannot take stops before any login")
        code, _prompts, captured = self.run_main(["check", "--node", "ufm01"])
        self.assertEqual((code, captured["visited"]), (0, ["ufm01.site01.example.test"]))
        code, _prompts, captured = self.run_main(["ha-setup", "--apply", "--node", "ufm01"])
        self.assertEqual((code, captured), (1, {}), "ha-setup always works on both nodes")
        code, _prompts, captured = self.run_main(["ha-post-config", "--apply"])
        self.assertEqual((code, len(captured["visited"])), (0, 2), "ha-post-config works on both nodes too")
        code, _prompts, captured = self.run_main(["ha-post-config", "--apply", "--node", "ufm02"])
        self.assertEqual((code, captured), (1, {}))

    def test_the_switch_password_is_asked_only_when_the_key_is_rejected(self):
        code, prompts, captured = self._run_rejected_ufm_login(["check"])
        self.assertEqual((code, len(prompts), captured["creds"].eth_password), (0, 1, ""))
        with mock.patch.object(ufm, "read_secret", return_value="Leaf-Pw-9") as typed:
            self.assertEqual(captured["ask_eth"](), "Leaf-Pw-9")
        self.assertIn("OOB Leaf/Spine", typed.call_args[0][0])
        with self.assertRaises(SystemExit):
            ufm.parse_args(["check", "--ask-eth-password"])

    def test_a_forced_password_change_is_confirmed_by_typing_it_again(self):
        _code, _prompts, captured = self.run_main(["config-upgrade", "--apply", "--yes"])
        with mock.patch.object(ufm, "read_secret", return_value="New-Pw-2026!") as typed:
            self.assertEqual(captured["confirm_new_password"](), "New-Pw-2026!")
        self.assertIn("再次输入", typed.call_args[0][0])

    def test_mode_lines(self):
        self.assertIn("只读", ufm.mode_line(ufm.parse_args([])))
        self.assertIn("/root/.setup", ufm.mode_line(ufm.parse_args([])), "check keeps the scripts it ran")
        self.assertNotIn("不留文件", ufm.mode_line(ufm.parse_args([])))
        for command in ("config-upgrade", "ha-setup", "ha-post-config"):
            self.assertIn("APPLY", ufm.mode_line(ufm.parse_args([command, "--apply"])))
            self.assertIn("--yes", ufm.mode_line(ufm.parse_args([command, "--apply", "--yes"])))

    def test_exit_code_separates_pending_changes_from_failures(self):
        def code(command, statuses):
            args = ufm.parse_args([command] + (["--apply"] if command != "check" else []))
            results = [ufm.NodeResult(f"ufm0{index}", "primary", status=status)
                       for index, status in enumerate(statuses, 1)]
            with tempfile.TemporaryDirectory() as tmp:
                return ufm.summarize(args, results, Path(tmp), lambda _text: None)
        self.assertEqual(ufm.EXIT_PENDING, 3, "2 is argparse's usage error or an inventory mismatch (需求文档 :975)")
        self.assertEqual(code("check", ["COMPLIANT", "COMPLIANT"]), 0)
        self.assertEqual(code("check", ["COMPLIANT", "NEEDS_CONFIGURATION"]), 3)
        self.assertEqual(code("check", ["NEW_DEVICE", "COMPLIANT"]), 3)
        self.assertEqual(code("check", ["NEW_DEVICE", "AUTH_REJECTED"]), 1)
        self.assertEqual(code("config-upgrade", ["UPGRADED", "UP_TO_DATE"]), 0)
        self.assertEqual(code("config-upgrade", ["NOT_AUTHORIZED", "NOT_ATTEMPTED"]), 1)
        self.assertEqual(code("config-upgrade", ["NEEDS_CONFIGURATION"]), 1, "--apply never leaves work pending")
        self.assertEqual(code("ha-setup", ["HA_CONFIGURED", "HA_NOT_READY"]), 1)
        self.assertEqual(code("ha-setup", ["HA_CONFIGURED", "HA_CONFIGURED"]), 0)
        self.assertEqual(code("ha-setup", ["HA_EXISTS", "HA_EXISTS"]), 1, "an existing HA must be cleared first")
        self.assertEqual(code("ha-post-config", ["HA_POST_UP_TO_DATE", "HA_POST_CONFIGURED"]), 0)
        self.assertEqual(code("ha-post-config", ["HA_POST_CONFIG_FAILED", "HA_POST_CONFIG_FAILED"]), 1)
        self.assertEqual(code("ha-setup", ["HA_READY", "HA_READY"]), 1, "preconditions alone are not HA")
        self.assertEqual(code("ha-setup", ["HA_SKIPPED_NO_VERSION"] * 2), 0, "R-012 设计 :253: not needed")

    def test_notes_come_last_and_change_no_exit_code(self):
        # Owner 2026-10-22: a failed ufm_enterprise_sanity.sh is only pointed out at the end.
        args = ufm.parse_args(["ha-setup", "--apply"])
        results = [ufm.NodeResult("ufm01", "primary", status="HA_CONFIGURED",
                                  facts={"notes": ["ufm_enterprise_sanity.sh 未通过（不影响 HA 判定）: Failed"]}),
                   ufm.NodeResult("ufm02", "secondary", status="HA_CONFIGURED")]
        lines = []
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(ufm.summarize(args, results, Path(tmp), lines.append), 0)
        self.assertTrue(lines[-2].startswith("结果: 2/2"), lines)
        self.assertEqual(lines[-1], "提示: ufm01: ufm_enterprise_sanity.sh 未通过（不影响 HA 判定）: Failed")


class ScriptLoaderTest(unittest.TestCase):
    """Owner 2026-10-20: only scripts that really ran stay on the UFM, under /root/.setup/<run>/, numbered by
    the UFM in execution order. The loader itself, run by a POSIX sh (Ubuntu's is dash)."""

    def test_l1_fd_nested_login_and_script_use_only_exact_prevalidated_jump_peer(self):
        from types import MappingProxyType

        from test_cases.native_cpld_physical_io import owned_test_root

        # R-012 §8.3: shared hop credentials are scoped to the selected
        # hostname AND its effective address. The companion switch tests
        # prove first trying the key and committing actual fallback outcome.
        # Here explicit fixture evidence models only a successful prior leg.
        root = owned_test_root()
        fixture = root / "l1-nested-route-never-created"
        self.assertFalse(os.path.lexists(fixture))
        marker_a, marker_b, unrelated = ("-".join(("demo", "route", part)) for part in ("a", "b", "ambient"))
        credentials = ufm.Credentials("ufm-fixture", "", "", "jump-fixture")
        credentials.jump_passwords = MappingProxyType({"jump-a": marker_a, "jump-b": marker_b})
        credentials.eth_password = unrelated  # An obsolete shared value is a synthetic negative control.

        def no_io(*_args, **_kwargs):
            self.fail("nested route proof attempted process, persistence, environment or terminal I/O")

        def no_marker(text):
            self.assertTrue(all(value not in text for value in (marker_a, marker_b, unrelated)),
                            "a synthetic credential marker reached argv or output")

        class NoAmbientOS:
            def __getattr__(self, name):
                if (name in {"environ", "environb", "getenv", "getenvb", "putenv", "unsetenv", "isatty",
                             "system", "popen", "fork", "forkpty", "openpty"}
                        or name.startswith(("exec", "spawn", "posix_spawn"))):
                    no_io()
                return getattr(os, name)

        class NoTerminalSys:
            def __getattr__(self, name):
                if name in {"stdin", "__stdin__"}:
                    no_io()
                return getattr(sys, name)

        class NoProcessModule:
            def __getattr__(self, _name):
                no_io()

        session = ufm.Session(ufm.Plan(fixture, mgmt_device="eth0"), credentials, 1, fixture,
                              no_marker, no_io, spines=[], routes={})
        session.fd_authenticated_jumps = frozenset({("jump-a", "192.0.2.41"), ("jump-b", "192.0.2.42")})
        node = ufm.UfmNode("ufm.lab.example.test", 2, "198.51.100.8", "eth0", "", "02:00:00:00:00:08")
        neighbor = ufm.Neighbor("fe80::8", "vlan41", "default", "synthetic-route")

        def nested(name, address):
            selected = ufm.Transit(name, "eth_jump", address, candidates=("192.0.2.250", address))
            return {"path": "OOB-IPv6", "jump": selected, "neighbor": neighbor}

        cases = (
            ("selected-a", nested("Jump-A.lab.example.test", "192.0.2.41"), "jump-fixture@192.0.2.41", marker_a),
            ("direct", {"path": "IPv4"}, "ufm-fixture@198.51.100.8", ""),
            ("selected-b", nested("jump-b.lab.example.test", "192.0.2.42"), "jump-fixture@192.0.2.42", marker_b),
            ("changed-selected-address", nested("jump-b.lab.example.test", "192.0.2.43"), "jump-fixture@192.0.2.43", ""),
            ("no-table-entry", nested("jump-c.lab.example.test", "192.0.2.44"), "jump-fixture@192.0.2.44", ""),
            ("local-link", {"path": "LINK-LOCAL", "address": "fe80::8%eth0"}, "ufm-fixture@fe80::8%eth0", ""),
            ("key-only", {"path": "IPv4-KEY"}, "ufm-fixture@198.51.100.8", ""),
            ("VIP", {"path": "VIP-KEY", "address": "198.51.100.9", "known_hosts": fixture / "never-read"},
             "ufm-fixture@198.51.100.9", ""),
        )
        # This transport-only fixture models only the two verified transits,
        # not approval of the altered-address negative case or every alias.
        session._fd_verified_jump_routes = {
            (ufm.first_label(access["jump"].hostname), access["jump"].login_ip): access["jump"]
            for label, access, _endpoint, _expected in cases if label in {"selected-a", "selected-b"}
        }

        class AtTransport(Exception):
            pass

        for label, access, endpoint, expected_outer in cases:
            is_nested = access["path"] == "OOB-IPv6"
            operations = ("script",) if label in {"key-only", "VIP"} else ("login", "script")
            for operation in operations:
                with self.subTest(route=label, operation=operation):
                    seen = []

                    def inspect_transport(argv, responder, _timeout, redactions):
                        seen.append(True)
                        self.assertTrue(type(argv) is list and argv[0] == "ssh" and argv[-2] == endpoint,
                                        "argv must target the exact already selected endpoint")
                        for argument in argv:
                            no_marker(argument)
                        self.assertTrue(responder.outer_password == expected_outer,
                                        "outer reply must not reuse ambient or other-host credential state")
                        if expected_outer:
                            self.assertTrue(getattr(responder, "fd_outer_destination", None) == endpoint,
                                            "FD outer prompt must bind to the selected effective endpoint")
                            self.assertTrue(expected_outer in redactions, "selected value must be redacted")
                        else:
                            self.assertTrue(not getattr(responder, "fd_outer_destination", None),
                                            "no unqualified or direct route may carry an FD outer prompt")
                        if is_nested:
                            self.assertEqual("BatchMode=yes" in argv, not bool(expected_outer),
                                             "a map entry alone must not authorize a password-capable hop")
                        raise AtTransport

                    def syntax(text):
                        self.assertTrue(text == ":\n", "only inert synthetic script text is permitted")
                        return ""

                    result = ufm.NodeResult(node.hostname, "primary")
                    with mock.patch.multiple(ufm, os=NoAmbientOS(), sys=NoTerminalSys(),
                                             subprocess=NoProcessModule(), pty=NoProcessModule(),
                                             read_secret=no_io, interactive_run=inspect_transport,
                                             bash_syntax_problem=syntax), \
                            mock.patch.multiple(session, save=no_io, save_script=no_io), \
                            mock.patch("builtins.input", new=no_io), self.assertRaises(AtTransport):
                        if operation == "login":
                            session.login_path(node, result, access, allow_change=False)
                        else:
                            session.run_script(node, result, "public-fixture", ":", access=access)
                    self.assertEqual(len(seen), 1, "one fenced transport boundary must be reached")
        self.assertFalse(os.path.lexists(fixture))

    def loaders(self, run_name, steps):
        captured = []

        class Sent(Exception):
            pass

        def send(argv, *_args, **_kwargs):
            captured.append(argv[-1])
            raise Sent()

        session = ufm.Session.__new__(ufm.Session)
        session.access = {"h": {"path": "IPv4"}}
        session.run_dir = Path("/unused") / run_name
        session.creds = ufm.Credentials("root", "n", "f", "cumulus")
        session.timeout, session.sequence = 5, iter(range(1, 99))
        session.save, session.secrets = (lambda *_args: None), (lambda: [])
        session.ufm_destination = lambda *_args: "root@h"
        session.ufm_argv = lambda _node, _access, remote, _marker: remote
        node = mock.Mock(hostname="h", address="198.51.100.1")
        with mock.patch.object(ufm, "interactive_run", send):
            for step, body in steps:
                with self.assertRaises(Sent):
                    session.run_script(node, ufm.NodeResult("h", "primary"), step, body)
        return captured

    def test_a_script_that_bash_cannot_parse_is_never_sent(self):
        # Owner 2026-10-22 (10-12 merged requirement, item 3): `bash -n` locally before anything is sent.
        sent, saved = [], {}
        session = ufm.Session.__new__(ufm.Session)
        session.access = {"h": {"path": "IPv4"}}
        session.run_dir = Path("/unused/20261022-170000-check")
        session.creds = ufm.Credentials("root", "n", "f", "cumulus")
        session.timeout, session.sequence = 5, iter(range(1, 99))
        session.save, session.secrets = (lambda name, text: saved.__setitem__(name, text)), (lambda: [])
        session.ufm_destination = lambda *_args: "root@h"
        session.ufm_argv = lambda _node, _access, remote, _marker: remote
        node = mock.Mock(hostname="h", address="198.51.100.1")
        with mock.patch.object(ufm, "interactive_run", lambda *args, **_kwargs: sent.append(args)):
            with self.assertRaises(ufm.UfmError) as caught:
                session.run_script(node, ufm.NodeResult("h", "primary"), "broken", "if true; then\necho x\n")
        self.assertEqual(sent, [], "nothing reaches the UFM")
        self.assertIn("bash -n", str(caught.exception))
        [(name, text)] = [(name, text) for name, text in saved.items() if name.endswith(".out.txt")]
        self.assertRegex(name, r"^\d+-h-broken-not-run\.out\.txt$")
        self.assertIn("bash -n", text)

    def test_scripts_are_numbered_on_landing_and_a_failed_transfer_leaves_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second, corrupt, again = self.loaders("20261020-170000-check", (
                ("first", "echo one"), ("second", "echo two"), ("bad", "echo three"), ("first", "echo one")))
            corrupt = re.sub(r"\b[0-9a-f]{64}\b", "0" * 64, corrupt, count=1)
            shim = Path(tmp) / "bin"
            shim.mkdir()
            gnu = shutil.which("sha256sum") and "GNU" in subprocess.run(
                ["sha256sum", "--version"], capture_output=True, text=True).stdout
            if not gnu:   # macOS ships a BSD sha256sum that cannot read the check list from stdin
                (shim / "sha256sum").write_text('#!/bin/sh\nexec shasum -a 256 "$@"\n')
                (shim / "sha256sum").chmod(0o755)
            env = dict(os.environ, PATH=f"{shim}{os.pathsep}{os.environ['PATH']}")
            folder = Path(tmp) / "root/.setup/20261020-170000-check"

            def run(loader):
                return subprocess.run(["sh", "-c", loader.replace("/root/.setup", f"{tmp}/root/.setup")],
                                      env=env, capture_output=True, text=True, timeout=30)
            outputs = [run(loader) for loader in (first, second)]
            self.assertEqual([item.stdout for item in outputs],
                             [f"{ufm.SCRIPT_TAG}001-first.sh\none\n", f"{ufm.SCRIPT_TAG}002-second.sh\ntwo\n"])
            failed = run(corrupt)
            self.assertEqual((failed.returncode, failed.stdout), (1, ""), "a script that fails sha256 never runs")
            self.assertEqual(sorted(os.listdir(folder)), ["001-first.sh", "002-second.sh"], "and leaves no file")
            (folder / "001-first.sh").unlink()   # someone tidied up by hand: numbers still only go up
            self.assertEqual(run(again).stdout, f"{ufm.SCRIPT_TAG}003-first.sh\none\n")
            self.assertEqual(oct(folder.stat().st_mode & 0o777), "0o700")


# v3.1.6 B7 / R-031 (指导 8.18; 问题文档 18.2-18.6): smdb in the two-section layout the owner read on site B
# (问题文档 18.2) and the START_<NAME>/END_<NAME> format of tools/ib-tool-Jie/ib_tool_box/lib/parsers/smdb.py
SMDB_SITE_B = """0x0200000000000a01, VALID    , MAIN     ,    0, "smi0:1"
START_NODES
SystemImageGUID, NodeGUID, NodeType, ExtNodeType, NumPorts, VendorID, DeviceID, NodeDesc
0x0200000000000a00, 0x0200000000000a00, 1, 0, 2, 713, 4131, "gpu-node01 mlx5_0"
0x0200000000001000, 0x0200000000001000, 2, 0, 149, 713, 54004, "MF0;sp1-1.site.example.test:Q3400_RA/U1"
0x0200000000001000, 0x0200000000001001, 2, 0, 149, 713, 54004, "MF0;sp1-1.site.example.test:Q3400_RA/U2"
0x0200000000002000, 0x0200000000002000, 2, 0, 149, 713, 54004, "MF0;lf1-1.site.example.test:Q3400_RA/U1"
END_NODES
START_SWITCHES
NodeGUID, NumPorts, Status, Rank, Coordinate, ISSU, SharpMLIDStart, SharpMLIDEnd
0x0200000000001000, 149, 0, 0, 0xffffffff, 0, 0, 0
0x0200000000001001, 149, 0, 0, 0xffffffff, 0, 0, 0
0x0200000000002000, 149, 0, 1, 0xffffffff, 0, 0, 0
END_SWITCHES
"""
SITE_B_RULE = r"^(sp[0-9]+-[0-9]+)(\..*)?$"


class UfmRootRoleTest(unittest.TestCase):
    """R-031 pure rules: shape groups and roles, the rule, the A=R and ibswitches checks, the three files, the smdb
    ranks and Q-085's grading. Expectations from 问题文档 18.4 and 指导 8.18, not from the implementation."""

    def test_shapes_and_roles_by_whole_words(self):
        # 问题文档 18.4 第 1 条: first label, digit runs as a placeholder, words split at - _ . and at the placeholder
        self.assertEqual(ufm.name_shape("site-spine001.dc1.example.test"), "site-spine{n}")
        self.assertEqual(ufm.name_shape("sp12-3"), "sp{n}-{n}")
        self.assertEqual(ufm.name_shape("xx-sp013-r2"), "xx-sp{n}-r{n}")
        self.assertEqual(ufm.name_shape("Site-Spine01"), "Site-Spine{n}", "case as in ib.csv")
        roles = {"site-spine{n}": "spine", "sp{n}-{n}": "spine", "xx-sp{n}-r{n}": "spine", "ibsp{n}": "spine",
                 "XX-EDIBS{n}": "spine", "Site-SPINE{n}": "spine", "ew-core{n}": "core", "site-leaf{n}": "leaf",
                 "lf{n}-{n}": "leaf", "XX-EDIBLE{n}": "leaf", "wasp{n}": "", "ew-node{n}": "", "spinex{n}": "",
                 "ew-spine-leaf{n}": "conflict", "sp{n}-lf{n}": "conflict"}
        for shape, role in roles.items():
            with self.subTest(shape):
                self.assertEqual(ufm.shape_role(shape), role)
        # a domain is never part of the shape: "sp" in the domain does not make a spine
        self.assertEqual(ufm.shape_role(ufm.name_shape("node01.sp.example.test")), "")

    def test_root_groups_core_first_several_shapes_and_none(self):
        names = ["a-spine01.x.test", "a-spine02.x.test", "b-spine1.y.test", "a-leaf01.x.test", "a-misc01"]
        plan = ufm.root_plan(names)
        self.assertEqual(plan.kind, "spine")
        self.assertEqual(plan.roots, ["a-spine01.x.test", "a-spine02.x.test", "b-spine1.y.test"])
        self.assertEqual(plan.rule, r"^(a-spine[0-9]+|b-spine[0-9]+)(\..*)?$")
        self.assertEqual(plan.unknown, ["a-misc{n}"])
        self.assertEqual(plan.conflicts, [])
        core = ufm.root_plan(names + ["a-core01.x.test"])
        self.assertEqual((core.kind, core.roots, core.rule), ("core", ["a-core01.x.test"], r"^(a-core[0-9]+)(\..*)?$"))
        none = ufm.root_plan(["a-leaf01", "a-misc01"])
        self.assertEqual((none.kind, none.roots, none.rule), ("", [], ""))
        self.assertEqual(sorted(none.groups), ["a-leaf{n}", "a-misc{n}"])
        clash = ufm.root_plan(["a-spine01", "a-spine-leaf01"])
        self.assertEqual(clash.conflicts, ["a-spine-leaf{n}"])

    def test_the_rule_escapes_only_metacharacters_and_matches_short_or_long_names(self):
        # 问题文档 18.4 第 2 条: [0-9]+ for the placeholder, metacharacters escaped, "-" not, ^(...)(\..*)?$
        self.assertEqual(ufm.shape_regex("a+b(c)[d]{n}-x|y^$*?.\\"), r"a\+b\(c\)\[d\][0-9]+-x\|y\^\$\*\?\.\\")
        rule = ufm.root_plan(["site-spine01"]).rule
        self.assertEqual(rule, r"^(site-spine[0-9]+)(\..*)?$")
        for name, matched in (("site-spine01", True), ("site-spine36.dc1.example.test", True),
                              ("site-spine-test", False), ("site-spineX01", False), ("SITE-SPINE01", False),
                              ("xsite-spine01", False), ("site-spine01x", False)):
            with self.subTest(name):
                self.assertEqual(bool(re.search(rule, name)), matched)

    def test_a_rule_that_does_not_select_exactly_the_roots_is_an_error(self):
        # 问题文档 18.4 第 4 条: A (ib.csv filtered by the rule) must equal R, otherwise no root write
        from dataclasses import replace
        names = ["ew-spine01.x.test", "ew-leaf01.x.test"]
        plan = ufm.root_plan(names)
        self.assertEqual(ufm.root_rule_problem(names, plan), "")
        wrong = ufm.root_rule_problem(names, replace(plan, rule=r"^(ew-[a-z]+[0-9]+)(\..*)?$"))
        self.assertIn("ew-leaf01.x.test", wrong)

    def test_ibswitches_against_the_rule(self):
        # 问题文档 18.4 第 4 条: devices by short name (four ASICs are one switch), missing and extra only noted
        switches = [("0x0200000000001000", "MF0;sp1-1.site.example.test:Q3400_RA/U1", "sp1-1.site.example.test"),
                    ("0x0200000000001001", "MF0;sp1-1.site.example.test:Q3400_RA/U2", "sp1-1.site.example.test"),
                    ("0x0200000000001100", "MF0;sp1-9.site.example.test:Q3400_RA/U1", "sp1-9.site.example.test"),
                    ("0x0200000000002000", "MF0;lf1-1.site.example.test:Q3400_RA/U1", "lf1-1.site.example.test")]
        plan = ufm.root_plan(["sp1-1.site.example.test", "sp1-2.site.example.test", "lf1-1.site.example.test"])
        self.assertEqual(ufm.root_ibswitches_check(switches, plan),
                         {"readable": True, "devices": 2, "asics": 3, "missing": ["sp1-2"], "extra": ["sp1-9"]})
        self.assertEqual(ufm.root_ibswitches_check([], plan)["readable"], False)

    def test_opensm_conf_keys(self):
        # 问题文档 18.4 第 3 条 and :1302-1308
        std_pgrp, std_root = "/opt/ufm/files/conf/opensm/port_groups_policy_file.conf", ufm.ROOT_GUID_FILE
        text, pgrp, root, changes = ufm.opensm_conf_update(OPENSM_CONF)
        self.assertEqual((text, pgrp, root), (OPENSM_CONF_DONE, std_pgrp, std_root))
        self.assertEqual(len(changes), 1)
        self.assertEqual(ufm.opensm_conf_update(OPENSM_CONF_DONE)[0], OPENSM_CONF_DONE, "standard: unchanged")
        for value in ("pgrp_policy_file\t\t(null)\n", "pgrp_policy_file\n", "  pgrp_policy_file   \n"):
            with self.subTest(value):
                text, pgrp, _root, _changes = ufm.opensm_conf_update(value + f"root_guid_file {std_root}\n")
                self.assertEqual(text, "#" + value + f"pgrp_policy_file {std_pgrp}\nroot_guid_file {std_root}\n")
        custom = "pgrp_policy_file  /opt/ufm/files/site/pg.conf\nroot_guid_file\t/opt/ufm/files/site/roots.conf\n"
        self.assertEqual(ufm.opensm_conf_update(custom), (custom, "/opt/ufm/files/site/pg.conf",
                                                          "/opt/ufm/files/site/roots.conf", []))
        # several active lines: the last one counts, the others become comments and are listed
        several = "pgrp_policy_file /opt/ufm/files/a.conf\n# note\npgrp_policy_file (null)\n"
        text, pgrp, root, changes = ufm.opensm_conf_update(several)
        self.assertEqual(text, "#pgrp_policy_file /opt/ufm/files/a.conf\n# note\n#pgrp_policy_file (null)\n"
                               f"pgrp_policy_file {std_pgrp}\nroot_guid_file {std_root}\n")
        self.assertTrue(any("/opt/ufm/files/a.conf" in change for change in changes), changes)
        # no key at all: the standard line at the end
        self.assertEqual(ufm.opensm_conf_update("sm_db_dump TRUE")[0],
                         f"sm_db_dump TRUE\npgrp_policy_file {std_pgrp}\nroot_guid_file {std_root}\n")
        self.assertEqual(ufm.opensm_conf_update(f"pgrp_policy_file {std_pgrp}\nroot_guid_file (null)\n")[0],
                         f"pgrp_policy_file {std_pgrp}\n#root_guid_file (null)\nroot_guid_file {std_root}\n")
        for bad in ("pgrp_policy_file /etc/opensm/pg.conf\n", "root_guid_file /opt/ufm/files/../etc/x\n",
                    "pgrp_policy_file /opt/ufm/files/x.conf\nroot_guid_file /opt/ufm/files/x.conf\n",
                    "pgrp_policy_file /opt/ufm/files/a b.conf\n"):
            with self.subTest(bad):
                with self.assertRaises(ufm.UfmError) as caught:
                    ufm.opensm_conf_update(bad)
                self.assertIn("请人工确认", str(caught.exception))

    def test_policy_file_blocks(self):
        # 问题文档 18.4 第 3 条: only the root_switches block is added or replaced; others and comments stay
        rule = r"^(ew-spine[0-9]+)(\..*)?$"
        block = f"port-group\nname: root_switches\nport-regexp: {rule}\nend-port-group\n"
        self.assertEqual(ufm.policy_file_update(None, rule)[0], block)
        self.assertEqual(ufm.policy_file_update("", rule)[0], block)
        other = "# groups\n\n  port-group\n  name: storage\n  port-guid: 0x0200000000000005\n  end-port-group  \n"
        self.assertEqual(ufm.policy_file_update(other, rule)[0], other + block)
        old = other + "port-group\nname: root_switches\nport-regexp: x-spine.*\nend-port-group\n# tail\n"
        self.assertEqual(ufm.policy_file_update(old, rule)[0], other + block + "# tail\n")
        same = other + "port-group\n  name: root_switches\n\n  port-regexp: " + rule + "\nend-port-group\n"
        self.assertEqual(ufm.policy_file_update(same, rule), (same, []), "the same block: unchanged")
        for bad in ("port-group\nname: a\n", "end-port-group\n", "port-group\nport-group\nend-port-group\n",
                    "stray line\n", block + block):
            with self.subTest(bad):
                with self.assertRaises(ufm.UfmError):
                    ufm.policy_file_update(bad, rule)

    def test_root_guid_file(self):
        # 问题文档 18.4 第 3 条
        self.assertEqual(ufm.root_guid_update(None)[0], "root_switches\n")
        for text in ("", "\n\n", "# roots\n"):
            with self.subTest(text):
                self.assertEqual(ufm.root_guid_update(text)[0], "root_switches\n")
        self.assertEqual(ufm.root_guid_update("0x02000000000001a0\n0x02000000000001A1\n")[0], "root_switches\n")
        self.assertEqual(ufm.root_guid_update("# x\nroot_switches\n"), ("# x\nroot_switches\n", []))
        text, changes = ufm.root_guid_update("other_group")
        self.assertEqual(text, "other_group\nroot_switches\n")
        self.assertTrue(changes and "other_group" in changes[0], changes)

    def test_smdb_ranks_by_node_guid(self):
        # 问题文档 18.2 site B: NodeGUID joins NodeDesc (NodeType 2) to each ASIC's Rank; a host CA is ignored
        switches = ufm.smdb_switches(SMDB_SITE_B)
        self.assertEqual(switches, [("0x0200000000001000", "sp1-1.site.example.test", 0),
                                    ("0x0200000000001001", "sp1-1.site.example.test", 0),
                                    ("0x0200000000002000", "lf1-1.site.example.test", 1)])
        self.assertIsNone(ufm.smdb_switches('0x0200000000000a01, VALID , MAIN , 0, "smi0:1"\n'), "no sections")
        self.assertIsNone(ufm.smdb_switches(SMDB_SITE_B.replace("Rank", "Rang")), "no Rank column")
        check = ufm.root_rank_check(switches, ["sp1-1.site.example.test", "sp1-2.site.example.test"], SITE_B_RULE)
        self.assertEqual(check, {"online": ["sp1-1"], "missing": ["sp1-2"], "bad": [], "false_roots": [],
                                 "unknown": [], "extra": [], "asics": 2})

    def test_q085_grading(self):
        # Q-085: confirmed (hard) and unready (pending) are kept apart; a CSV-outside match is only a hint
        roots = ["sp1-1.site.example.test"]
        def check(rows):
            return ufm.root_rank_check(rows, roots, SITE_B_RULE)
        good = [("0x0200000000001000", "sp1-1.site.example.test", 0), ("0x0200000000002000", "lf1-1.site.example.test", 1)]
        self.assertEqual(ufm.root_grade(check(good), fresh=True, load_seen=True, after_failover=True), ([], [], []))
        cases = [
            ([("0x0200000000001000", "sp1-1.site.example.test", 1)], True, True, "在线 root 有 ASIC 不是 rank 0", 0),
            (good + [("0x0200000000002001", "lf1-2.site.example.test", 0)], True, True, "非 root 交换机是 rank 0", 0),
            (good, False, True, "smdb 早于本次 failover", 0),
            (good, True, False, "未看到 OpenSM 读入 root_switches 组", 0),
            ([("0x0200000000002000", "lf1-1.site.example.test", 1)], True, True, "这些 root 未上线", 1),
            ([("0x0200000000002000", "lf1-1.site.example.test", 0)], True, True, "没有在线的 root", 1),
            (good + [("0x0200000000003000", "", 1)], True, True, "主机名未生效", 1),
            (None, True, True, "未能核对", 1),
            (good, True, None, "opensm.log", 1),
            (good + [("0x0200000000001900", "sp1-9.site.example.test", 0)], True, True, "sp1-9", 2),
        ]
        for rows, fresh, seen, reason, kind in cases:
            with self.subTest(reason):
                graded = ufm.root_grade(None if rows is None else check(rows), fresh=fresh, load_seen=seen,
                                        after_failover=True)
                self.assertTrue(any(reason in item for item in graded[kind]), graded)
                for other in {0, 1, 2} - {kind}:
                    self.assertFalse(any(reason in item for item in graded[other]), graded)
        # without this run's failover (a read-only check) a missing load line is not a confirmed failure
        graded = ufm.root_grade(check(good), fresh=None, load_seen=False, after_failover=False)
        self.assertEqual(graded[0], [])
        self.assertTrue(graded[1])


FAKE_HA_CLUSTER = r'''#!{python}
"""ufm_ha_cluster for the generated root script (v3.1.6 B7): status as ufm01 printed it on 2026-10-22, reduced
to the DRBD lines (问题文档 20.4); failover swaps the roles; every call is recorded."""
import json, os, sys
path = os.environ["FAKE_HA_STATE"]
state = json.load(open(path))
state.setdefault("calls", []).append(sys.argv[1:])
def save():
    json.dump(state, open(path, "w"))
if sys.argv[1:] == ["status"]:
    if state.get("unsettled", 0) > 0 and state.get("failovers"):
        state["unsettled"] -= 1
        save()
        print("Error: error running crm_mon, is pacemaker running?")
        sys.exit(1)
    save()
    connected = "Connected" if not state.get("never_settles") or not state.get("failovers") else "Connecting"
    print(f"DRBD Status:\n  DRBD_RESOURCE:              [ha_data]\n  DRBD_CONNECTIVITY:          [{connected}]\n"
          f"  DISK_STATE:                 [UpToDate]\n  DRBD_ROLE:                  [{state['role']}]\n"
          f"  PEER_DISK_STATE:            [UpToDate]\n  PEER_DRBD_ROLE:             [{state['peer']}]\n"
          f"VIRTUAL_IP:                   [198.51.101.133]")
    sys.exit(0)
if sys.argv[1:] == ["failover"]:
    if state.get("failover_fails"):
        save()
        print("Error: failover failed (fake)")
        sys.exit(1)
    state["role"], state["peer"] = state["peer"], state["role"]
    state["failovers"] = state.get("failovers", 0) + 1
    save()
    print("Cleaned up all resources on all nodes")
    sys.exit(0)
save()
sys.exit(2)
'''
FAKE_REMOTE = r'''#!/bin/sh
# v3.1.6 B7 (Q-081): the generated script never makes a remote call, trust or key; any such call is recorded
echo "$0 $*" >> "$FAKE_REMOTE_LOG"
exit 99
'''


class UfmRootScriptRunTest(unittest.TestCase):
    """指导 8.18 第 9-11 条 (R-031 生成脚本, Q-081): the real generator writes the script, which really runs here on
    PUBLIC files under a temporary /opt/ufm/files with a fake ufm_ha_cluster. Exit codes as 指导 8.18 第 11 条:
    --help 0, argument error 2, VERIFIED 0, ATTENTION/NOT_VERIFIED 3, confirmed failure or I/O error 1."""
    CSV_NAMES = ["sp1-1.site.example.test", "sp1-2.site.example.test", "lf1-1.site.example.test"]

    def setUp(self):
        self.prepare()

    def prepare(self):
        """A fresh temporary UFM; subtests call it again."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.files = self.base / "opt/ufm/files"
        for sub in ("conf/opensm", "log"):
            (self.files / sub).mkdir(parents=True)
        self.root = str(self.files)
        self.conf = OPENSM_CONF.replace("/opt/ufm/files", self.root)
        self.write("conf/opensm/opensm.conf", self.conf)
        # sp1-1 (two ASICs) and sp1-2 online at rank 0, the leaf at 1
        self.write("log/opensm-smdb.dump", SMDB_SITE_B.replace(
            "END_NODES", '0x0200000000001100, 0x0200000000001100, 2, 0, 149, 713, 54004, '
                         '"MF0;sp1-2.site.example.test:Q3400_RA/U1"\nEND_NODES').replace(
            "END_SWITCHES", "0x0200000000001100, 149, 0, 0, 0xffffffff, 0, 0, 0\nEND_SWITCHES"))
        self.write("log/opensm.log", "Nov 17 10:00:02 000002 [0001] 0x02 -> osm_create_port_grp: "
                                     "New Port Group Added: root_switches,  1 rules in group\n")
        self.bin = self.base / "bin"
        self.bin.mkdir()
        fake = self.bin / "ufm_ha_cluster"
        fake.write_text(FAKE_HA_CLUSTER.replace("{python}", sys.executable), encoding="utf-8")
        fake.chmod(0o755)
        for name in ("ssh", "scp", "ssh-keygen", "ssh-copy-id"):
            (self.bin / name).write_text(FAKE_REMOTE, encoding="utf-8")
            (self.bin / name).chmod(0o755)
        self.remote_log = self.base / "remote.log"
        self.ha_state = self.base / "ha.json"
        self.set_ha(role="Primary", peer="Secondary")
        self.plan = ufm.root_plan(self.CSV_NAMES)
        self.csv_sha = "0" * 63 + "1"
        self.script = self.base / "post-ha" / "ufm-root-switches.py"
        self.script.parent.mkdir()
        self.generate()

    def write(self, relative, text):
        path = self.files / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def read(self, relative):
        path = self.files / relative
        return path.read_text(encoding="utf-8") if path.exists() else None

    def set_ha(self, **values):
        self.ha_state.write_text(json.dumps(values), encoding="utf-8")

    def ha(self):
        return json.loads(self.ha_state.read_text(encoding="utf-8"))

    def generate(self, **timing):
        text = ufm.root_script_text(self.plan, csv_sha256=self.csv_sha, run_name="20261126-120000-ha-post-config",
                                    generated="2026-11-26 12:00:00", files_root=self.root,
                                    **dict({"settle": 0, "interval": 0, "limit": 2}, **timing))
        self.script.write_text(text, encoding="utf-8")
        self.script.chmod(0o700)
        return text

    def done(self):
        """The three files as R-031 wants them."""
        rule = self.plan.rule
        self.write("conf/opensm/opensm.conf", self.conf.replace(
            "pgrp_policy_file (null)\n", f"#pgrp_policy_file (null)\npgrp_policy_file {self.root}/conf/opensm/"
                                         "port_groups_policy_file.conf\n"))
        self.write("conf/opensm/port_groups_policy_file.conf",
                   f"port-group\nname: root_switches\nport-regexp: {rule}\nend-port-group\n")
        self.write("conf/opensm/root_guid.conf", "root_switches\n")

    def snapshot(self):
        return {str(path.relative_to(self.base)): (path.read_bytes(), path.stat().st_mtime_ns)
                for path in sorted(self.files.rglob("*")) if path.is_file()}

    def run_script(self, *args):
        env = {"PATH": f"{self.bin}{os.pathsep}/usr/bin:/bin", "FAKE_HA_STATE": str(self.ha_state),
               "FAKE_REMOTE_LOG": str(self.remote_log), "HOME": str(self.base), "LANG": "en_US.UTF-8"}
        # -I: no repository module or site directory is reachable; cwd is not the repository either
        return subprocess.run([sys.executable, "-I", str(self.script), *args], cwd=str(self.base), env=env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)

    def assert_no_remote(self):
        self.assertFalse(self.remote_log.exists(), "no ssh, scp or key tool (Q-081)")

    def test_header_records_rule_roots_paths_source_and_rerun_hint(self):
        text = ufm.root_script_text(self.plan, csv_sha256=self.csv_sha, run_name="20261126-120000-ha-post-config",
                                    generated="2026-11-26 12:00:00")
        header = text.split('"""', 1)[0]
        for needle in ("ib.csv sha256: " + self.csv_sha, "rule: " + SITE_B_RULE, "roots (2): sp1-1.site.example.test, "
                       "sp1-2.site.example.test", "/opt/ufm/files/conf/opensm/opensm.conf",
                       "/opt/ufm/files/conf/opensm/port_groups_policy_file.conf", ufm.ROOT_GUID_FILE,
                       "20261126-120000-ha-post-config", "2026-11-26 12:00:00", "ha-post-config"):
            with self.subTest(needle):
                self.assertIn(needle, header)
        self.assertIn("ib.csv 改了要重跑 ha-post-config", header)
        self.assertRegex(text, r"(?m)^SETTLE, INTERVAL, LIMIT = 60, 15, 900$", "Q-084 60 s, the ha_wait defaults")
        self.assertTrue(text.startswith("#!/usr/bin/env python3\n"))
        self.assertNotRegex(text, r"(?m)^\s*(import|from)\s+(ubuntu24_host|tools)\b", "self-contained")

    def test_help_first_and_argument_errors(self):
        before = self.snapshot()
        result = self.run_script("--help")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("--apply", result.stdout)
        self.assertNotIn("VERIFIED", result.stdout, "help is not a check")
        self.assertEqual(self.ha().get("calls"), None, "--help runs nothing")
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.run_script("--bogus").returncode, 2)
        self.assertEqual(self.ha().get("calls"), None)
        self.assert_no_remote()

    def test_read_only_verified_only_with_conforming_files_and_complete_evidence(self):
        self.done()
        before = self.snapshot()
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("VERIFIED", result.stdout)
        self.assertIn("2 台 / 3 个 ASIC", result.stdout)
        self.assertEqual(self.snapshot(), before, "the default mode writes nothing")
        self.assertEqual(self.ha()["calls"], [["status"]])
        self.assert_no_remote()

    def test_read_only_attention_cases_write_nothing(self):
        cases = {
            "not conforming": lambda: None,
            "not primary": lambda: (self.done(), self.set_ha(role="Secondary", peer="Primary")),
            "no smdb": lambda: (self.done(), (self.files / "log/opensm-smdb.dump").unlink()),
            "no load line": lambda: (self.done(), self.write("log/opensm.log", "Nov 17 opensm started\n")),
            "a root offline": lambda: (self.done(), self.write("log/opensm-smdb.dump", SMDB_SITE_B)),
        }
        for name, arrange in cases.items():
            with self.subTest(name):
                self.prepare()
                arrange()
                before = self.snapshot()
                result = self.run_script()
                self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
                self.assertIn("NOT_VERIFIED", result.stdout)
                self.assertEqual(self.snapshot(), before)
                self.assertNotIn(["failover"], self.ha()["calls"])
                self.assert_no_remote()

    def test_read_only_confirmed_rank_problem_is_1_even_with_an_unready_root(self):
        self.done()
        self.write("log/opensm-smdb.dump", SMDB_SITE_B.replace("0x0200000000001001, 149, 0, 0,",
                                                               "0x0200000000001001, 149, 0, 2,"))
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("在线 root 有 ASIC 不是 rank 0", result.stdout)
        self.assertIn("这些 root 未上线", result.stdout, "sp1-2 is offline and still reported")

    def test_apply_writes_backs_up_fails_over_once_and_hands_over_to_a_person(self):
        result = self.run_script("--apply")
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertEqual(self.ha()["failovers"], 1)
        self.assertEqual(self.ha()["calls"].count(["failover"]), 1)
        self.assertEqual(self.read("conf/opensm/root_guid.conf"), "root_switches\n")
        self.assertEqual(self.read("conf/opensm/port_groups_policy_file.conf"),
                         f"port-group\nname: root_switches\nport-regexp: {SITE_B_RULE}\nend-port-group\n")
        self.assertIn(f"#pgrp_policy_file (null)\npgrp_policy_file {self.root}/conf/opensm/port_groups_policy_file.conf\n",
                      self.read("conf/opensm/opensm.conf"))
        backups = [path for path in self.script.parent.iterdir() if path.is_dir()]
        self.assertEqual(len(backups), 1)
        self.assertIn(self.conf, [path.read_text() for path in backups[0].iterdir()])
        # Q-081: the old primary never reports the effect; ATTENTION, check on the new primary by hand
        self.assertIn("ATTENTION", result.stdout)
        self.assertIn("NOT_VERIFIED", result.stdout)
        self.assertNotIn("RESULT: VERIFIED", result.stdout)
        self.assertIn("新主机", result.stdout)
        self.assert_no_remote()

    def test_apply_with_nothing_to_change_does_not_fail_over_or_claim_a_check(self):
        self.done()
        before = self.snapshot()
        result = self.run_script("--apply")
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertIn("NOT_VERIFIED", result.stdout)
        self.assertEqual(self.snapshot(), before)
        self.assertNotIn(["failover"], self.ha()["calls"])

    def test_apply_on_a_standby_writes_nothing(self):
        self.set_ha(role="Secondary", peer="Primary")
        before = self.snapshot()
        result = self.run_script("--apply")
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.ha()["calls"], [["status"]])

    def test_apply_errors_are_1(self):
        cases = {
            "bad block": (lambda: self.write("conf/opensm/port_groups_policy_file.conf", "port-group\n"), True),
            "failover fails": (lambda: self.set_ha(role="Primary", peer="Secondary", failover_fails=True), False),
            "ha never settles": (lambda: self.set_ha(role="Primary", peer="Secondary", never_settles=True), False),
        }
        for name, (arrange, untouched) in cases.items():
            with self.subTest(name):
                self.prepare()
                arrange()
                before = self.snapshot()
                result = self.run_script("--apply")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("FAILED", result.stdout)
                if untouched:
                    self.assertEqual(self.snapshot(), before, "planned before any write")
                    self.assertNotIn(["failover"], self.ha()["calls"])
                self.assertLessEqual(self.ha()["calls"].count(["failover"]), 1)

    def test_q084_one_settle_after_the_scripts_own_failover(self):
        # the script itself, loaded in this process: a fake clock shows one 60 s wait after its failover, then
        # the HA check at the original 15 s interval (Q-084)
        self.generate(settle=60, interval=15, limit=900)
        self.set_ha(role="Primary", peer="Secondary", unsettled=2)
        script = load_script("ufm_root_switches_under_test", self.script)
        now, sleeps = [1000.0], []

        def sleep(seconds):
            if seconds >= 1:   # subprocess.Popen.wait polls through time.sleep in steps of a few ms
                sleeps.append(seconds)
            now[0] += seconds

        env = dict(os.environ, PATH=f"{self.bin}{os.pathsep}/usr/bin:/bin", FAKE_HA_STATE=str(self.ha_state),
                   FAKE_REMOTE_LOG=str(self.remote_log))
        import contextlib
        import io
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(script.time, "sleep", sleep), \
                mock.patch.object(script.time, "monotonic", lambda: now[0]), contextlib.redirect_stdout(io.StringIO()):
            code = script.main(["--apply"])
        self.assertEqual(code, 3)
        self.assertEqual(sleeps, [60, 15, 15])
        self.assertEqual(self.ha()["failovers"], 1)


class UpgradeScriptTest(unittest.TestCase):
    def test_status_lines_before_this_run_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "status.log"
            # every block of a real status log starts with this run's STARTED line (ufm-manual.log :662)
            log.write_text("20250101-00_00_00: APPLIANCE-UPGRADE   [FAILED    ]\n"
                           "20261019-12_55_39: UFM_OS_UPGRADE      [STARTED   ]\n"
                           "20261019-13_06_46: UFM-OS-UPGRADE      [PASSED    ]\n"
                           "20261019-13_18_58: UFM-OS-FIRSTBOOT    [PASSED    ]\n")
            script = ufm.upgrade_status_script("20261019-12_55_39").replace(
                "/var/log/ufm_os_upgrade_*_status.log", str(log)).replace("/etc/ufm-release", str(log))
            out = subprocess.run(["bash", "-c", script], text=True, capture_output=True).stdout
        facts = dict(line.split("=", 1) for line in out.splitlines())
        self.assertEqual((facts["firstboot"], facts["failed"]), ("PASSED", ""))
        with self.assertRaises(ufm.UfmError):
            ufm.upgrade_status_script("2026-10-19; reboot")

    def test_start_script_matches_the_manual_and_refuses_bad_input(self):
        script = ufm.upgrade_start_script("2.6.1-5", "http://198.51.103.200:8088/image/"
                                          "ufm-appliance-2.6.1-5-omu.x86_64.tar")
        order = ["wget", "tar -C /root/ -xf", "systemctl stop ufm-enterprise", "systemctl is-active ufm-enterprise",
                 "systemd-run", "ufm-os-upgrade.sh --appliance-sw-upgrade -r -y"]
        positions = [script.index(item) for item in order]
        self.assertEqual(positions, sorted(positions))
        self.assertLess(script.index("sha256sum"),script.index("tar -C /root/ -xf"))
        self.assertEqual(subprocess.run(["bash", "-n"], input=script, text=True).returncode, 0)
        with self.assertRaises(ufm.UfmError):
            ufm.upgrade_start_script("2.6.1-5", "http://evil/$(reboot)")
        with self.assertRaises(ufm.UfmError):
            ufm.image_name("2.6.1-5; reboot")

    # ---- v3.1.6 B2 (问题文档 I-008): the status log block of this run, needrestart, in-progress detection

    LINE = "{}: {:<36}[{:<10}]\n"
    IMAGE = "http://198.51.103.200:8088/image/ufm-appliance-2.6.1-8-omu.x86_64.tar"

    def on_device(self, script, status_log=None, version="2.6.1-8", active_units=()):
        """Run a generated read-only script locally: the status log, /etc/ufm-release and the boot id live in
        a temporary directory; `systemctl` answers for the given active upgrade units, `wget` always fails
        and records its calls. Returns the k=v facts and the wget calls."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "var/log").mkdir(parents=True)
            if status_log is not None:
                (root / "var/log/ufm_os_upgrade_26.07.24-9_status.log").write_text(status_log)
            (root / "ufm-release").write_text(f"UFM_OS=26.07.24-9\nUFM_APPLIANCE={version}\n")
            (root / "boot_id").write_text("b2-test-boot-id-before-the-upgrade\n")
            shim = root / "bin"
            shim.mkdir()
            (shim / "systemctl").write_text(
                "#!/bin/sh\nactive='" + " ".join(active_units) + "'\n"
                'case "$1" in\n'
                '  is-active) for u in $active; do [ "$u" = "$2" ] && { echo active; exit 0; }; done; '
                "echo inactive; exit 3;;\n"
                '  list-units) for u in $active; do echo "$u.service loaded active running x"; done; exit 0;;\n'
                "  *) exit 1;;\nesac\n")
            (shim / "wget").write_text(f"#!/bin/sh\necho \"$*\" >> {root}/wget.calls\nexit 4\n")
            for tool in ("systemctl", "wget"):
                (shim / tool).chmod(0o755)
            text = (script.replace("/var/log/ufm_os_upgrade_*_status.log",
                                   f"{root}/var/log/ufm_os_upgrade_*_status.log")
                    .replace("/etc/ufm-release", f"{root}/ufm-release")
                    .replace("/proc/sys/kernel/random/boot_id", f"{root}/boot_id")
                    .replace("/root/", f"{root}/"))
            env = dict(os.environ, PATH=f"{shim}{os.pathsep}{os.environ['PATH']}")
            out = subprocess.run(["bash", "-c", text], text=True, capture_output=True, env=env, timeout=60).stdout
            calls = (root / "wget.calls").read_text().splitlines() if (root / "wget.calls").exists() else []
        return dict(line.split("=", 1) for line in out.splitlines() if "=" in line), calls

    def test_the_upgrade_unit_runs_with_needrestart_suspended(self):
        # 问题文档 I-008 期望 1 and 验收: systemd-run --setenv=NEEDRESTART_SUSPEND=1, as one argument
        script = ufm.upgrade_start_script("2.6.1-8", self.IMAGE)
        start = script.index("systemd-run")
        self.assertLess(start, script.index("--setenv=NEEDRESTART_SUSPEND=1"))
        self.assertLess(script.index("--setenv=NEEDRESTART_SUSPEND=1"), script.index("/bin/bash -c"))
        self.assertEqual(subprocess.run(["bash", "-n"], input=script, text=True).returncode, 0)
        self.assertLess(script.index("sha256sum"),script.index("tar -C /root/ -xf"))

    def test_this_runs_block_counts_even_after_the_clock_went_back(self):
        # 问题文档 I-008 期望 3 and 验收: the block starts at this run's STARTED line; a FIRSTBOOT stamped before
        # started_at (NTP set the clock back during the reboot) still completes it.
        log = (self.LINE.format("20261101-12_27_00", "UFM_OS_UPGRADE", "STARTED")
               + self.LINE.format("20261101-12_29_00", "APPLIANCE-UPGRADE", "PASSED")
               + self.LINE.format("20261101-13_12_42", "UFM-OS-UPGRADE", "PASSED")
               + self.LINE.format("20261101-10_25_10", "UFMCLI-UPGRADE", "PASSED")
               + self.LINE.format("20261101-10_25_10", "UFM-OS-FIRSTBOOT", "PASSED"))
        facts, _calls = self.on_device(ufm.upgrade_status_script("20261101-12_26_58"), log)
        self.assertEqual((facts.get("firstboot"), facts.get("failed")), ("PASSED", ""))

    def test_a_previous_runs_lines_never_decide(self):
        # 问题文档 I-008 验收: a PASSED or FAILED of an earlier run, before this run's STARTED, does not count,
        # even when its timestamps are later (that run had a clock running ahead).
        log = (self.LINE.format("20261102-09_00_00", "UFM_OS_UPGRADE", "STARTED")
               + self.LINE.format("20261102-09_01_00", "APPLIANCE-UPGRADE", "FAILED")
               + self.LINE.format("20261102-10_00_00", "UFM_OS_UPGRADE", "STARTED")
               + self.LINE.format("20261102-10_20_00", "UFM-OS-UPGRADE", "PASSED")
               + self.LINE.format("20261102-10_32_00", "UFM-OS-FIRSTBOOT", "PASSED")
               + self.LINE.format("20261101-07_00_01", "UFM_OS_UPGRADE", "STARTED"))
        facts, _calls = self.on_device(ufm.upgrade_status_script("20261101-07_00_00"), log)
        self.assertEqual((facts.get("firstboot"), facts.get("failed")), ("", ""))

    def test_the_probe_reports_an_incomplete_block(self):
        # 问题文档 I-008 期望 2: check reads the last block of the newest status log (no `since`)
        complete = (self.LINE.format("20261019-12_55_39", "UFM_OS_UPGRADE", "STARTED")
                    + self.LINE.format("20261019-12_57_59", "APPLIANCE-UPGRADE", "PASSED")
                    + self.LINE.format("20261019-13_06_46", "UFM-OS-UPGRADE", "PASSED")
                    + self.LINE.format("20261019-13_18_58", "UFM-OS-FIRSTBOOT", "PASSED"))
        partial = "".join(complete.splitlines(True)[:2])
        probe = ufm.upgrade_probe_script(self.IMAGE)
        facts, _calls = self.on_device(probe, partial)
        self.assertEqual((facts.get("block"), facts.get("last_step"), facts.get("started")),
                         ("incomplete", "APPLIANCE-UPGRADE", "20261019-12_55_39"))
        facts, _calls = self.on_device(probe, complete)
        self.assertEqual((facts.get("block"), facts.get("firstboot"), facts.get("os_upgrade")),
                         ("complete", "PASSED", "PASSED"))
        facts, _calls = self.on_device(probe, None)
        self.assertEqual((facts.get("block"), facts.get("status_log")), ("none", ""))
        facts, _calls = self.on_device(probe, complete, active_units=("ufm-os-upgrade-1761900000",))
        self.assertEqual(facts.get("units"), "ufm-os-upgrade-1761900000.service")

    def test_the_status_script_reports_step_unit_and_boot_id(self):
        # 问题文档 I-008 期望 4: the last step and its device time, the unit started by this run, the boot id
        log = (self.LINE.format("20261101-09_04_10", "UFM_OS_UPGRADE", "STARTED")
               + self.LINE.format("20261101-09_06_30", "APPLIANCE-UPGRADE", "PASSED")
               + self.LINE.format("20261101-09_29_51", "TELEMETRY-REQUIREMENTS-UPGRADE", "PASSED"))
        script = ufm.upgrade_status_script("20261101-09_04_09", "ufm-os-upgrade-1761987849")
        facts, _calls = self.on_device(script, log, active_units=("ufm-os-upgrade-1761987849",))
        self.assertEqual((facts.get("last_step"), facts.get("last_stamp")),
                         ("TELEMETRY-REQUIREMENTS-UPGRADE", "20261101-09_29_51"))
        self.assertEqual(facts.get("unit_state"), "active")
        self.assertEqual(facts.get("boot_id"), "b2-test-boot-id-before-the-upgrade")
        self.assertEqual(facts.get("firstboot"), "")
        with self.assertRaises(ufm.UfmError):
            ufm.upgrade_status_script("20261101-09_04_09", "ufm-os-upgrade-1; reboot")
        self.assertEqual(subprocess.run(["bash", "-n"], input=script, text=True).returncode, 0)
        for write in (r"\brm\b", r"\bmv\b", r"\bcp\b", r"\btee\b", r"\btouch\b", r"\bkill\b",
                      r"systemctl (stop|start|restart|kill)", r"(?<![0-9&])>>?\s*/(?!dev/null)"):
            self.assertNotRegex(script, write, "the status script stays read-only")

    def test_the_start_script_does_not_start_while_an_upgrade_is_under_way(self):
        # 问题文档 I-008 期望 2 and R-012 设计 :594 (启动升级前检测在途升级): an active upgrade unit, or the target
        # version with an incomplete block, ends the start script before any download
        script = ufm.upgrade_start_script("2.6.1-8", self.IMAGE)
        started = self.LINE.format("20261101-09_04_10", "UFM_OS_UPGRADE", "STARTED")
        facts, calls = self.on_device(script, started, version="2.3.1-8",
                                      active_units=("ufm-os-upgrade-1761987849",))
        self.assertEqual((facts.get("result"), calls), ("in_progress", []))
        facts, calls = self.on_device(script, started + self.LINE.format("20261101-09_06_30", "APPLIANCE-UPGRADE",
                                                                         "PASSED"))
        self.assertEqual((facts.get("result"), calls), ("in_progress", []))

    # ---- owner 2026-11-26 04 Q-111 (a), narrowed by 04 Q-114 (a'): UFM-OS-UPGRADE and UFM-OS-FIRSTBOOT both
    # PASSED complete the block; a FAILED of UFMCLI-PREPERATION, UFMCLI-UPGRADE or CYBERAI-UPGRADE (the steps
    # ufm-os-upgrade.sh goes on after) is an attention item; any other FAILED (a fatal step, which exits at once
    # without UFM-OS-UPGRADE FAILED, or UFM-OS-FIRSTBOOT) fails it. Lines as echo_status of ufm-os-upgrade.sh
    # 2.6.1-5 (ufm_os_version 26.07.24-9) writes them: awk printf strftime("%Y%m%d-%H_%M_%S:") " %-35s [%-10s]".

    @staticmethod
    def vendor(stamp, step, result):
        return f"{stamp}: {step:<35} [{result:<10}]\n"

    def vendor_block(self, *rows):
        return (self.vendor("20261126-08_00_00", "UFM_OS_UPGRADE", "STARTED")
                + self.vendor("20261126-08_02_00", "APPLIANCE-UPGRADE", "PASSED")
                + "".join(self.vendor(f"20261126-08_{10 + k:02d}_00", step, result)
                          for k, (step, result) in enumerate(rows)))

    def block(self, log):
        facts, _calls = self.on_device(ufm.upgrade_status_script("20261126-07_59_58"), log)
        return facts

    def test_a_failed_ufmcli_preparation_is_attention_not_failure(self):
        log = self.vendor_block(("UFMCLI-PREPERATION", "FAILED"), ("UFM-OS-BIOS-UPGRADE", "PASSED"),
                                ("UFM-OS-UPGRADE", "PASSED"), ("UFMCLI-UPGRADE", "PASSED"),
                                ("UFM-OS-FIRSTBOOT", "PASSED"))
        facts = self.block(log)
        self.assertEqual((facts.get("block"), facts.get("failed")), ("complete", ""))
        self.assertIn("UFMCLI-PREPERATION FAILED", facts.get("attention", ""))
        probe, _calls = self.on_device(ufm.upgrade_probe_script(self.IMAGE), log)
        self.assertEqual((probe.get("block"), probe.get("failed")), ("complete", ""))
        self.assertIn("UFMCLI-PREPERATION FAILED", probe.get("attention", ""))
        start, calls = self.on_device(ufm.upgrade_start_script("2.6.1-8", self.IMAGE), log)
        self.assertEqual((start.get("result"), calls), ("already", []))
        self.assertIn("UFMCLI-PREPERATION FAILED", start.get("attention", ""))

    def test_a_failed_ufmcli_upgrade_at_first_boot_still_completes(self):
        facts = self.block(self.vendor_block(("UFM-OS-UPGRADE", "PASSED"), ("CYBERAI-UPGRADE", "FAILED"),
                                             ("UFMCLI-UPGRADE", "FAILED"), ("UFM-OS-FIRSTBOOT", "PASSED")))
        self.assertEqual((facts.get("block"), facts.get("failed")), ("complete", ""))
        self.assertEqual(facts.get("attention"), "CYBERAI-UPGRADE FAILED; UFMCLI-UPGRADE FAILED")

    def test_a_failed_os_upgrade_line_fails_the_block(self):
        facts = self.block(self.vendor_block(("UFMCLI-PREPERATION", "FAILED"), ("UFM-OS-UPGRADE", "FAILED")))
        self.assertEqual(facts.get("block"), "failed")
        self.assertRegex(facts.get("failed", ""), r"UFM-OS-UPGRADE \[FAILED")
        self.assertEqual(facts.get("attention"), "UFMCLI-PREPERATION FAILED")

    def test_a_failed_firstboot_line_fails_the_block(self):
        facts = self.block(self.vendor_block(("UFM-OS-UPGRADE", "PASSED"), ("UFMCLI-UPGRADE", "PASSED"),
                                             ("UFM-OS-FIRSTBOOT", "FAILED")))
        self.assertEqual(facts.get("block"), "failed")
        self.assertRegex(facts.get("failed", ""), r"UFM-OS-FIRSTBOOT \[FAILED")
        self.assertEqual(facts.get("attention"), "")

    def test_a_fatal_step_failed_without_a_later_line_fails_the_block(self):
        # 04 Q-114 (a'): the vendor script exits right after a fatal step's FAILED, never UFM-OS-UPGRADE FAILED
        facts = self.block(self.vendor_block(("CERTIFICATE-VALIDATION", "PASSED"),
                                             ("APPLIANCE-UPGRADE", "FAILED")))
        self.assertEqual(facts.get("block"), "failed")
        self.assertRegex(facts.get("failed", ""), r"APPLIANCE-UPGRADE \[FAILED")
        self.assertEqual(facts.get("attention"), "")

    def test_a_failed_bios_upgrade_fails_the_block(self):
        facts = self.block(self.vendor_block(("UFMCLI-PREPERATION", "FAILED"), ("UFM-OS-BIOS-UPGRADE", "FAILED")))
        self.assertEqual(facts.get("block"), "failed")
        self.assertRegex(facts.get("failed", ""), r"UFM-OS-BIOS-UPGRADE \[FAILED")
        self.assertEqual(facts.get("attention"), "UFMCLI-PREPERATION FAILED")

    def test_a_cyberai_failed_before_the_os_upgrade_passed_is_attention(self):
        # 04 Q-114: the CyberAI branch writes CYBERAI-UPGRADE FAILED even when the install succeeded
        facts = self.block(self.vendor_block(("CYBERAI-UPGRADE", "FAILED"), ("UFM-OS-UPGRADE", "PASSED"),
                                             ("UFMCLI-UPGRADE", "PASSED"), ("UFM-OS-FIRSTBOOT", "PASSED")))
        self.assertEqual((facts.get("block"), facts.get("failed")), ("complete", ""))
        self.assertEqual(facts.get("attention"), "CYBERAI-UPGRADE FAILED")

    def test_a_block_with_only_started_is_incomplete(self):
        facts = self.block(self.vendor("20261126-08_00_00", "UFM_OS_UPGRADE", "STARTED"))
        self.assertEqual((facts.get("block"), facts.get("failed"), facts.get("attention")), ("incomplete", "", ""))
        self.assertEqual((facts.get("started"), facts.get("last_step")), ("20261126-08_00_00", "UFM_OS_UPGRADE"))


# v3.1.9 B4 (问题文档 I-011): the device tools of the DNS/NTP diagnosis. dig answers, answers that the name does
# not exist, or times out (2 s on the injected clock, nothing really waits) per server; date reads that clock.
# timeout runs its command with its limit in FAKE_TIMEOUT; a hanging dig or timesync-status takes 15 s of the
# clock, or only the limit, and then ends as coreutils timeout does (exit 124).
DIAG_TOOL = r'''#!{python}
import json, os, sys
STATE = os.environ["FAKE_DIAG_STATE"]
state = json.load(open(STATE))
tool, args = os.path.basename(sys.argv[0]), sys.argv[1:]
if tool == "timeout":
    os.environ["FAKE_TIMEOUT"] = args[0]
    os.execvp(args[1], args[1:])


def hang():
    limit = int(os.environ.get("FAKE_TIMEOUT", "0")) or 15
    state["clock"] += min(limit, 15)
    return 124 if limit < 15 else 9


code = 1
if tool == "date" and args == ["+%s"]:
    print(state["clock"])
    code = 0
elif tool == "dig":
    state["calls"].append(args)
    server = next(value[1:] for value in args if value.startswith("@"))
    mode = state["dig"].get(server, "answer")
    if mode == "answer":
        print("203.0.113.123" if "+short" in args else
              ";; ->>HEADER<<- opcode: QUERY, status: NOERROR\n;; ANSWER SECTION:\nx. 60 IN A 203.0.113.123")
        code = 0
    elif mode == "nxdomain":
        print("" if "+short" in args else ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN")
        code = 0
    elif mode == "timeout":
        state["clock"] += 2
        print(";; connection timed out; no servers could be reached")
        code = 9
    elif mode == "hang":   # a dig that does not keep to +time
        code = hang()
    else:   # a broken dig: odd output that looks like the facts of the check it rides on
        print("synced=yes\nwould_timezone=yes")
        code = 10
elif tool == "timedatectl":
    if args == ["show", "-p", "Timezone", "--value"]:
        print("Etc/UTC")
        code = 0
    elif args == ["show", "-p", "NTPSynchronized", "--value"]:
        print(state["synced"])
        code = 0
    elif args == ["timesync-status"] and state["timesync"] == "HANG":
        code = hang()
    elif args == ["timesync-status"] and state["timesync"] is not None:
        print(state["timesync"], end="")
        code = 0
json.dump(state, open(STATE, "w"))
sys.exit(code)
'''
# `timedatectl timesync-status` while nothing answers (systemd 255 layout, inferred) and once synchronised
TIMESYNC_SILENT = "       Server: (null) (ntp.example.test)\nPoll interval: 0 (min: 32s; max 34min 8s)\n Packet count: 0\n"
TIMESYNC_SYNCED = ("       Server: 203.0.113.123 (ntp.example.test)\nPoll interval: 34min 8s (min: 32s; max 34min 8s)\n"
                   "         Leap: normal\n      Stratum: 2\n Packet count: 5\n")


class DnsNtpDiagnosisTest(unittest.TestCase):
    """v3.1.9 B4 (指导 WP-7; 问题文档 I-011, I-042): step_timezone's existing remote check also asks every DNS server
    of global with dig and, while NTP is not synchronised, reads timedatectl timesync-status; step_dns without a
    global DNS notes that a static address loses the DNS of DHCP. Only attention items: no step outcome changes.
    The check script really runs in bash with fake device tools (dig, date as the injected clock, timedatectl)."""

    DNS = ["192.0.2.53", "198.51.100.53"]
    NTP_NAME = "ntp.example.test"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        (base / "inputs").mkdir()
        self.plan = ufm.build_plan(make_inputs(base / "inputs"))
        self.plan.dns, self.plan.ntp, self.plan.timezone = list(self.DNS), ["203.0.113.1", self.NTP_NAME], ""
        (base / "run").mkdir()
        self.lines = []
        self.session = ufm.Session(self.plan, ufm.Credentials("root", "New-Pw-2026!", "", "cumulus"), 5, base / "run",
                                   self.lines.append, lambda: "", spines=[], routes={})
        self.session.run_script = self.remote
        self.node = self.plan.nodes[0]
        self.shim = base / "shim"
        self.shim.mkdir()
        tool = self.shim / "_diag_tool.py"
        tool.write_text(DIAG_TOOL.replace("{python}", sys.executable), encoding="utf-8")
        tool.chmod(0o755)
        for name in ("date", "dig", "timedatectl", "timeout"):
            (self.shim / name).symlink_to("_diag_tool.py")
        for name in ("sed", "head", "tr", "cat", "grep", "cut", "awk"):
            for directory in ("/usr/bin", "/bin"):
                if os.path.exists(f"{directory}/{name}"):
                    (self.shim / name).symlink_to(f"{directory}/{name}")
                    break
        self.state_path = base / "diag.json"
        self.set_state()
        self.scripts = []

    def tearDown(self):
        self.tmp.cleanup()

    def set_state(self, dig=None, synced="yes", timesync=TIMESYNC_SYNCED):
        self.state_path.write_text(json.dumps({"clock": 1000, "calls": [], "dig": dig or {}, "synced": synced,
                                               "timesync": timesync}), encoding="utf-8")

    def state(self):
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def remote(self, node, result, step, script, **_kwargs):
        """Session.run_script on the device: the generated script runs in bash with only the shim on PATH."""
        self.scripts.append((step, script))
        path = Path(self.tmp.name) / f"{len(self.scripts):03d}-{step}.sh"
        path.write_text(script if script.endswith("\n") else script + "\n", encoding="utf-8")
        done = subprocess.run(["/bin/bash", str(path)], env={"PATH": str(self.shim), "HOME": self.tmp.name,
                                                            "FAKE_DIAG_STATE": str(self.state_path)},
                              cwd=self.tmp.name, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=60, check=False)
        if done.returncode != 0:   # as run_script: a script that fails fails the step
            raise ufm.UfmError(f"{step}: 远端脚本退出码 {done.returncode}: {done.stdout.decode()}")
        return done.stdout.decode()

    def timezone(self, apply=False):
        result = ufm.NodeResult(self.node.hostname, "primary")
        self.session.apply = apply
        outcome = self.session.step_timezone(self.node, result)
        return outcome, result

    def test_i011_every_dns_server_is_asked_and_a_reply_or_no_such_name_is_quiet(self):
        # I-011 期望 1: dig @<服务器> <名字> +time=2 +tries=1 for every DNS server of global, the name is the NTP
        # domain name of global; 「名字不存在」也算有应答. 验收: DNS and NTP fine -> no extra output at all.
        self.set_state(dig={self.DNS[0]: "answer", self.DNS[1]: "nxdomain"})
        outcome, result = self.timezone()
        self.assertEqual([call[:4] for call in self.state()["calls"]],
                         [[f"@{server}", self.NTP_NAME, "+time=2", "+tries=1"] for server in self.DNS])
        self.assertEqual(outcome, "SKIPPED")
        self.assertEqual(result.facts.get("attention", []), [])
        self.assertEqual(self.lines, [], "DNS 和 NTP 都正常时，没有任何额外输出")
        self.assertEqual([step for step, _script in self.scripts], ["timezone-check"],
                         "在已有的远端会话里顺带执行，不额外登录")

    def test_i011_a_silent_server_is_named_and_all_silent_is_dns_unavailable(self):
        # I-011 期望 1: 没有应答的服务器逐台点名提示；全部没有应答时，提示 DNS 不可用. Only attention (期望 3).
        self.set_state(dig={self.DNS[1]: "timeout"})
        outcome, result = self.timezone()
        attention = result.facts.get("attention", [])
        self.assertEqual(outcome, "SKIPPED")
        self.assertEqual(len([item for item in attention if self.DNS[1] in item]), 1, attention)
        self.assertFalse([item for item in attention if self.DNS[0] in item], attention)
        self.assertFalse([item for item in attention if "DNS 不可用" in item], attention)
        self.assertTrue([line for line in self.lines if "注意" in line and self.DNS[1] in line], self.lines)

        self.set_state(dig={server: "timeout" for server in self.DNS})
        outcome, result = self.timezone()
        attention = result.facts.get("attention", [])
        self.assertEqual(outcome, "SKIPPED")
        unavailable = [item for item in attention if "DNS 不可用" in item]
        self.assertEqual(len(unavailable), 1, attention)
        for server in self.DNS:
            self.assertIn(server, unavailable[0])

    def test_i011_without_dig_the_dns_check_is_skipped_and_noted(self):
        # I-011 期望 3: 设备上没有 dig ... 跳过排查并注明，不报错
        (self.shim / "dig").unlink()
        outcome, result = self.timezone()
        self.assertEqual(outcome, "SKIPPED")
        self.assertTrue([item for item in result.facts.get("attention", []) if "dig" in item and "跳过" in item],
                        result.facts)

    def test_i011_one_node_stops_at_its_10_second_limit_and_says_so(self):
        # I-011 期望 3 / D9-7 (10 s): 每次查询超时 2 秒、只试一次；每台设备的排查总时长有上限，超过就停止排查，并注明
        # 「排查超时」. The clock is injected: each silent server takes 2 s of it.
        self.plan.dns = [f"192.0.2.{51 + index}" for index in range(7)]
        self.set_state(dig={server: "timeout" for server in self.plan.dns})
        outcome, result = self.timezone()
        state = self.state()
        self.assertEqual(outcome, "SKIPPED")
        self.assertLessEqual(state["clock"] - 1000, 10, "D9-7: at most 10 s per device")
        self.assertGreater(len(state["calls"]), 0)
        self.assertLess(len(state["calls"]), len(self.plan.dns), "the diagnosis stops at the limit")
        self.assertTrue([item for item in result.facts.get("attention", []) if "排查超时" in item], result.facts)

    def test_i011_ntp_not_synchronised_names_the_server_its_reply_and_the_name_resolution(self):
        # I-011 期望 2: NTPSynchronized 不是 yes 时，提示里附上 timesync-status 里当前在连哪台服务器、有没有收到应答；
        # NTP 域名的解析结果. The existing notice stays as it was.
        self.set_state(dig={self.DNS[0]: "answer", self.DNS[1]: "timeout"}, synced="no", timesync=TIMESYNC_SILENT)
        _outcome, result = self.timezone()
        ntp = [item for item in result.facts.get("attention", []) if "NTP 尚未同步" in item]
        self.assertEqual(len(ntp), 1, result.facts)
        self.assertIn("NTP 尚未同步（timedatectl NTPSynchronized≠yes），请检查 NTP 服务器可达性", ntp[0])
        self.assertIn("(null) (ntp.example.test)", ntp[0], "the server timesync-status names")
        self.assertIn("未收到应答", ntp[0], "Packet count 0")
        self.assertIn(self.NTP_NAME, ntp[0])
        self.assertIn("203.0.113.123", ntp[0], "the NTP name as the DNS of global resolves it")

        self.set_state(dig={server: "timeout" for server in self.DNS}, synced="no", timesync=TIMESYNC_SILENT)
        _outcome, result = self.timezone()
        ntp = [item for item in result.facts.get("attention", []) if "NTP 尚未同步" in item]
        self.assertEqual(len(ntp), 1, result.facts)
        self.assertIn(self.NTP_NAME, ntp[0])
        self.assertNotIn("203.0.113.123", ntp[0])
        self.assertIn("没有应答", ntp[0], "no DNS of global answered for the NTP name")

        self.set_state(synced="yes", timesync=TIMESYNC_SYNCED)
        _outcome, result = self.timezone()
        self.assertEqual(result.facts.get("attention", []), [], "synchronised: no NTP item")

    def test_i011_a_dig_or_timesync_status_past_its_time_is_cut_at_the_10_second_limit(self):
        # I-011 期望 3 / D9-7 (review S1): 每台设备的排查总时长有上限，超过就停止排查，并注明「排查超时」. A dig that
        # does not keep to +time=2 and a timesync-status that hangs are both cut, so the limit really holds.
        self.plan.dns = [self.DNS[0]]
        self.set_state(dig={self.DNS[0]: "hang"}, synced="no", timesync="HANG")
        outcome, result = self.timezone()
        state = self.state()
        self.assertEqual(outcome, "SKIPPED")
        self.assertEqual(len(state["calls"]), 1)
        self.assertLessEqual(state["clock"] - 1000, 10, "D9-7: at most 10 s per device, dig and NTP together")
        self.assertTrue([item for item in result.facts.get("attention", []) if "排查超时" in item], result.facts)
        self.assertEqual(result.facts["ntp_synchronized"], "no")
        # v3.1.9 B5 交界补做 (319-B4 增量审 I-S3): a dig the limit cut (exit 124) is 排查超时, never 查询出错
        self.assertFalse([item for item in result.facts.get("attention", []) if "查询出错" in item], result.facts)

    def test_i011_a_cut_dig_leaves_timesync_its_second_and_claims_no_silent_dns(self):
        # v3.1.9 B5 交界补做 (319-B4 增量审 I-S2, I-S5). I-011 期望 2: the NTP notice names the server timesync-status
        # is on -- a dig that does not keep to +time is cut with 1 s of the limit left, so timesync-status is still
        # read; 期望 3「排查超时」: a cut dig did not show that the DNS of global is silent (no 「没有应答」 for it).
        self.plan.dns = [self.DNS[0]]
        self.set_state(dig={self.DNS[0]: "hang"}, synced="no", timesync=TIMESYNC_SILENT)
        _outcome, result = self.timezone()
        self.assertLessEqual(self.state()["clock"] - 1000, 10, "D9-7: at most 10 s per device")
        ntp = [item for item in result.facts.get("attention", []) if "NTP 尚未同步" in item]
        self.assertEqual(len(ntp), 1, result.facts)
        self.assertIn("当前服务器 (null) (ntp.example.test)", ntp[0], "timesync-status read after the cut dig")
        self.assertIn(f"{self.NTP_NAME} 未解析（排查超时）", ntp[0])
        self.assertNotIn("global 的 DNS 没有应答", ntp[0])

    def test_i011_a_timesync_status_without_its_packet_count_is_not_read_as_no_reply(self):
        # I-011 期望 3 (review S3): timedatectl 的输出格式认不出来时，跳过排查并注明 -- a Server: line without the
        # Packet count: line is not a recognised layout, so it does not claim 未收到应答
        self.set_state(synced="no", timesync="       Server: 203.0.113.123 (ntp.example.test)\n"
                                             "Poll interval: 34min 8s (min: 32s; max 34min 8s)\n")
        _outcome, result = self.timezone()
        ntp = [item for item in result.facts.get("attention", []) if "NTP 尚未同步" in item]
        self.assertEqual(len(ntp), 1, result.facts)
        self.assertNotIn("未收到应答", ntp[0])
        self.assertIn("跳过", ntp[0])

    def test_i011_an_unreadable_timesync_status_is_skipped_and_noted(self):
        # I-011 期望 3: timedatectl 的输出格式认不出来时，跳过排查并注明，不报错 (NTP 无数据)
        self.set_state(synced="no", timesync=None)
        outcome, result = self.timezone()
        ntp = [item for item in result.facts.get("attention", []) if "NTP 尚未同步" in item]
        self.assertEqual(outcome, "SKIPPED")
        self.assertEqual(len(ntp), 1, result.facts)
        self.assertIn("timesync-status", ntp[0])
        self.assertIn("跳过", ntp[0])

    def test_i011_a_failing_diagnosis_changes_no_fact_and_no_outcome(self):
        # I-011 期望 3: 只读，只输出「注意」：不改变任何步骤的结果. A broken dig and a missing clock tool leave the
        # timezone facts and the outcome of check and apply as they are; dig output never reads as a fact.
        self.plan.timezone = "Etc/UTC"
        self.set_state(dig={server: "broken" for server in self.DNS}, synced="no", timesync=TIMESYNC_SILENT)
        outcome, result = self.timezone()
        self.assertEqual((outcome, result.facts["ntp_synchronized"]), ("UNCHANGED", "no"))
        (self.shim / "date").unlink()
        self.set_state(synced="no", timesync=TIMESYNC_SILENT)
        outcome, result = self.timezone(apply=True)
        self.assertEqual((outcome, result.facts["ntp_synchronized"]), ("UNCHANGED", "no"))
        self.assertTrue([item for item in result.facts.get("attention", []) if "NTP 尚未同步" in item], result.facts)

    def test_i042_without_dns_in_global_a_static_address_loses_the_dns_of_dhcp(self):
        # I-042 (owner 2026-11-05「按照默认处理」): global 没配 DNS 时，检查输出里给一条「注意」，写明改成静态地址后
        # DHCP 给的 DNS 会失效；不改别的. Both cases of the issue's direct test.
        self.plan.dns = []
        result = ufm.NodeResult(self.node.hostname, "primary")
        self.assertEqual(self.session.step_dns(self.node, result), "SKIPPED")
        notes = [item for item in result.facts.get("attention", []) if "改成静态地址后 DHCP 给的 DNS 会失效" in item]
        self.assertEqual(len(notes), 1, result.facts)
        self.assertTrue([line for line in self.lines if "注意" in line and "DHCP 给的 DNS 会失效" in line], self.lines)
        _outcome, timed = self.timezone()
        self.assertEqual(self.state()["calls"], [], "no DNS of global, nothing to ask")
        self.assertEqual(timed.facts.get("attention", []), [])

        self.plan.dns = list(self.DNS)
        self.lines.clear()
        result = ufm.NodeResult(self.node.hostname, "primary")
        with mock.patch.object(self.session, "config_line", return_value="UNCHANGED") as config_line:
            self.assertEqual(self.session.step_dns(self.node, result), "UNCHANGED")
        self.assertEqual(config_line.call_count, 1)
        self.assertEqual(result.facts.get("attention", []), [])
        self.assertEqual(self.lines, [])


class ResultPhaseFieldsTest(unittest.TestCase):
    """v3.1.9 B5 (指导 WP-8 :335-336; 计划 §1 B5 R-012; R-012 设计 §6.3 第 1 条「按结果里的阶段分别改「配置」「升级」」):
    result.json gives each UFM a configuration phase and an upgrade phase (status and reason) next to the fields it
    had; a phase that did not run is never filled in as done. The real Session runs config_upgrade with its step
    actions replaced, the real write_result writes result.json."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        (base / "inputs").mkdir()
        self.inputs = make_inputs(base / "inputs")
        self.plan = ufm.build_plan(self.inputs)
        self.run_dir = base / "run"
        self.run_dir.mkdir()
        self.lines = []
        self.session = ufm.Session(self.plan, ufm.Credentials("root", "New-Pw-2026!", "", "cumulus"), 5, self.run_dir,
                                   self.lines.append, lambda: "", spines=[], routes={}, apply=True)
        self.node = self.plan.nodes[0]
        self.session.open_node = lambda node, allow_change: ufm.NodeResult(node.hostname, "primary", status="VERIFIED")
        self.session.run_script = lambda *_args, **_kwargs: f"before={self.plan.version}\n"
        self.outcomes = {name: "UNCHANGED" for name, _action in self.session.config_steps()}

    def tearDown(self):
        self.tmp.cleanup()

    def config_upgrade(self, upgrade):
        """config_upgrade on one node with install(upgrade)."""
        self.install(upgrade)
        return self.session.config_upgrade(self.node)

    def install(self, upgrade):
        """Each configuration step gives self.outcomes[step] (an exception is raised), the upgrade step gives or
        raises `upgrade`."""
        def action(name):
            def run(_node, _result):
                value = self.outcomes[name]
                if isinstance(value, Exception):
                    raise value
                return value
            return run
        for name in self.outcomes:
            setattr(self.session, f"step_{name}", action(name))
        self.session.step_upgrade = lambda _node, _result: self.give(upgrade)

    @staticmethod
    def give(value):
        if isinstance(value, Exception):
            raise value
        return value

    def written(self, results, command="config-upgrade"):
        args = argparse.Namespace(command=command, apply=True, yes=True, input_dir=self.inputs)
        with mock.patch("builtins.print"):
            ufm.write_result(args, self.plan, ufm.route_table(self.plan, frozenset()), results, self.run_dir,
                             self.lines.append)
        return {item["hostname"]: item for item in json.loads((self.run_dir / "result.json").read_text())["nodes"]}

    def phases(self, node):
        self.assertIn("phases", node, "指导 WP-8 :335: 结果 JSON 加配置阶段、升级阶段两段")
        self.assertEqual(sorted(node["phases"]), ["config", "upgrade"])
        for phase in node["phases"].values():
            self.assertEqual(sorted(phase), ["reason", "status"], "两段（状态/原因）")
        return node["phases"]["config"], node["phases"]["upgrade"]

    def test_a_failed_configuration_step_fails_the_configuration_phase_and_the_upgrade_did_not_run(self):
        # 指导 WP-8 :336 配置失败的路径; :335 未执行阶段不填成功; STEP_FAILED_NETPLAN 状态名只读不改
        self.outcomes["netplan"] = ufm.UfmError("netplan 被拒")
        result = self.config_upgrade("UPGRADED")
        self.assertEqual(result.status, "STEP_FAILED_NETPLAN")
        node = self.written([result])[self.node.hostname]
        self.assertEqual(node["status"], "STEP_FAILED_NETPLAN", "原字段保留")
        self.assertIn({"step": "netplan", "outcome": "FAILED", "detail": "netplan 被拒"}, node["steps"])
        config, upgrade = self.phases(node)
        self.assertEqual(config["status"], "FAILED")
        self.assertIn("netplan 被拒", config["reason"])
        self.assertEqual(upgrade["status"], "NOT_RUN")
        self.assertIn("STEP_FAILED_NETPLAN", upgrade["reason"])

    def test_an_upgrade_in_progress_is_its_own_upgrade_phase_after_a_done_configuration(self):
        # 指导 WP-8 :336 升级在途的路径; 计划 §2.8 提示: 在途、超时是 UPGRADE_IN_PROGRESS（可重试）
        self.outcomes["dns"] = "CHANGED"
        result = self.config_upgrade(ufm.UpgradeInProgress("升级单元 ufm-os-upgrade 正在运行"))
        self.assertEqual(result.status, "UPGRADE_IN_PROGRESS")
        config, upgrade = self.phases(self.written([result])[self.node.hostname])
        self.assertEqual(config["status"], "DONE")
        self.assertEqual(upgrade["status"], "IN_PROGRESS")
        self.assertIn("UPGRADE_IN_PROGRESS", upgrade["reason"])
        self.assertIn("升级单元 ufm-os-upgrade 正在运行", upgrade["reason"])

    def test_everything_done_gives_two_done_phases_and_a_failed_upgrade_is_not_done(self):
        # 指导 WP-8 :336 全部成功的路径; STEP_FAILED_UPGRADE（需人工）的升级阶段不是成功
        self.outcomes["netplan"] = "CHANGED"
        result = self.config_upgrade("UPGRADED")
        self.assertEqual(result.status, "UPGRADED", self.lines)
        config, upgrade = self.phases(self.written([result])[self.node.hostname])
        self.assertEqual((config["status"], upgrade["status"]), ("DONE", "DONE"))

        self.outcomes["netplan"] = "UNCHANGED"
        result = self.config_upgrade(ufm.UfmError("升级状态日志出现 FAILED: UFM-OS-UPGRADE"))
        self.assertEqual(result.status, "STEP_FAILED_UPGRADE")
        config, upgrade = self.phases(self.written([result])[self.node.hostname])
        self.assertEqual((config["status"], upgrade["status"]), ("DONE", "FAILED"))
        self.assertIn("UFM-OS-UPGRADE", upgrade["reason"])

    def test_after_an_upgrade_its_own_checks_decide(self):
        # Session.after_upgrade (owner 2026-10-20): after the reboot the version is confirmed and the configuration
        # checked again; 指导 WP-8 :335 未执行阶段不填成功 -- an unconfirmed version is no done upgrade, and a failed
        # configuration step of that check is a failed configuration phase while the upgrade itself is done
        self.session.run_script = lambda *_args, **_kwargs: "before=2.3.1-8\n"
        result = self.config_upgrade("UPGRADED")
        self.assertEqual(result.status, "STEP_FAILED_UPGRADE")
        config, upgrade = self.phases(self.written([result])[self.node.hostname])
        self.assertEqual((config["status"], upgrade["status"]), ("DONE", "FAILED"))
        self.assertIn("2.3.1-8", upgrade["reason"])

        self.session.run_script = lambda *_args, **_kwargs: f"before={self.plan.version}\n"
        calls = []

        def netplan(_node, _result):
            calls.append(1)
            if len(calls) > 1:
                raise ufm.UfmError("升级后 netplan 被拒")
            return "UNCHANGED"
        self.install("UPGRADED")
        self.session.step_netplan = netplan
        result = self.session.config_upgrade(self.node)
        self.assertEqual(result.status, "POST_UPGRADE_STEP_FAILED_NETPLAN")
        config, upgrade = self.phases(self.written([result])[self.node.hostname])
        self.assertEqual((config["status"], upgrade["status"]), ("FAILED", "DONE"))
        self.assertIn("升级后 netplan 被拒", config["reason"])

    def test_a_configuration_stopped_halfway_or_only_checked_is_not_done(self):
        # 指导 WP-8 :335 未执行阶段不填成功 (独审 319-B5 M1): stopped at a step by NotAuthorized (no step record)
        # -> INCOMPLETE and the upgrade did not run; check with a WOULD_* step -> WOULD_CHANGE; no target version
        # -> NOT_NEEDED
        self.outcomes["hostname"] = ufm.NotAuthorized("操作员未授权设备改动")
        result = self.config_upgrade("UPGRADED")
        self.assertEqual(result.status, "NOT_AUTHORIZED")
        config, upgrade = self.phases(self.written([result])[self.node.hostname])
        self.assertEqual((config["status"], upgrade["status"]), ("INCOMPLETE", "NOT_RUN"))
        self.assertIn("NOT_AUTHORIZED", config["reason"])

        self.outcomes["hostname"], self.outcomes["netplan"] = "UNCHANGED", "WOULD_CHANGE"
        self.install("SKIPPED")
        self.session.apply = False
        result = self.session.check_node(self.node)
        self.assertEqual(result.status, "NEEDS_CONFIGURATION")
        config, upgrade = self.phases(self.written([result], "check")[self.node.hostname])
        self.assertEqual((config["status"], upgrade["status"]), ("WOULD_CHANGE", "NOT_NEEDED"))
        self.assertIn("netplan", config["reason"])

    def test_a_node_stopped_by_an_address_check_or_without_a_check_after_the_upgrade_says_so(self):
        # 独审 319-B5 S2: ADDRESS_CONFLICT / NOT_ATTEMPTED after a clean read-only pass is named in both reasons
        # (R-012 §7.2 逐台结果优先); S3: no login after the upgrade means no check after it, named in the
        # configuration reason (Session.after_upgrade)
        for status in ("ADDRESS_CONFLICT", "NOT_ATTEMPTED"):
            with self.subTest(status=status):
                result = self.config_upgrade("UNCHANGED")
                self.session.stop(result, status, "地址被占用")
                config, upgrade = self.phases(self.written([result])[self.node.hostname])
                self.assertIn(status, config["reason"])
                self.assertIn(status, upgrade["reason"])
        logins = []

        def open_node(node, allow_change):
            logins.append(allow_change)
            return ufm.NodeResult(node.hostname, "primary", status="VERIFIED" if len(logins) == 1 else "UNREACHABLE",
                                  detail="" if len(logins) == 1 else "升级后连不上")
        self.session.open_node = open_node
        result = self.config_upgrade("UPGRADED")
        self.assertEqual(result.status, "POST_UPGRADE_ACCESS_FAILED")
        config, upgrade = self.phases(self.written([result])[self.node.hostname])
        self.assertEqual(upgrade["status"], "FAILED")
        self.assertIn("升级后未复查", config["reason"])

    def test_the_configuration_steps_are_the_sessions(self):
        # 独审 319-B5 S6: the configuration phase counts exactly the steps Session.config_steps runs
        self.assertEqual(ufm.CONFIG_STEP_NAMES, tuple(name for name, _action in self.session.config_steps()))

    def test_a_node_that_never_ran_has_no_done_phase(self):
        # 指导 WP-8 :335 未执行阶段不填成功: INPUT_INCOMPLETE (nothing touched) and the HA commands
        incomplete = ufm.NodeResult(self.node.hostname, "primary", status="INPUT_INCOMPLETE", detail="输入不齐")
        config, upgrade = self.phases(self.written([incomplete])[self.node.hostname])
        self.assertEqual((config["status"], upgrade["status"]), ("NOT_RUN", "NOT_RUN"))
        ha = ufm.NodeResult(self.node.hostname, "primary", status="HA_CONFIGURED")
        config, upgrade = self.phases(self.written([ha], "ha-setup")[self.node.hostname])
        self.assertEqual((config["status"], upgrade["status"]), ("NOT_RUN", "NOT_RUN"))

    def test_the_b7_root_facts_stay_as_they_are(self):
        # 计划 §2.8 提示: 只承接 .6 B7 已实现 root 规划/写入/核验/转人工 ATTENTION 阶段事实; 指导 WP-8 :336
        master, other = self.plan.nodes
        results = {node.hostname: ufm.NodeResult(node.hostname, self.plan.role_of(node), status="HA_POST_CONFIGURED")
                   for node in self.plan.nodes}
        mine = results[master.hostname]
        self.session.ha_step(results, master, "post_ha_root", "CHANGED", "2 台 spine，规则 root")
        self.session.ha_step(results, master, "post_ha_failover", "DONE", f"{master.hostname} → {other.hostname}")
        check = {"online": [], "asics": 0}
        self.session.root_verified(results, other, mine, ([], ["spine02 不在 smdb 里"], ["root 提示"], check))
        self.session.ha_step(results, other, "post_ha_root_script", "WRITTEN", "ufm-root-switches.py")
        before = {name: (json.loads(json.dumps(item.steps)), list(item.facts.get("notes", [])))
                  for name, item in results.items()}
        nodes = self.written(list(results.values()), "ha-post-config")
        for name, (steps, notes) in before.items():
            self.assertEqual(nodes[name]["steps"], steps)
            self.assertEqual(nodes[name]["facts"].get("notes", []), notes)
        self.assertIn("root 未核对生效（ATTENTION/NOT_VERIFIED）：spine02 不在 smdb 里", nodes[master.hostname]["facts"]["notes"])
        self.assertIn({"step": "post_ha_root_verify", "outcome": "NOT_VERIFIED", "detail": "spine02 不在 smdb 里"},
                      nodes[other.hostname]["steps"])
        for node in nodes.values():
            config, upgrade = self.phases(node)
            self.assertEqual((config["status"], upgrade["status"]), ("NOT_RUN", "NOT_RUN"), "ha-post-config 不执行配置和升级")


# v3.1.9 B5: one process that holds (or tries) a UFM's lock file the way another run would, by flock, until its
# stdin closes; "held" or "busy" on its first line. A real process, fcntl is not mocked (指导 2.2, WP-8 :334).
LOCK_HOLDER = r'''
import fcntl, os, sys
path = sys.argv[1]
os.makedirs(os.path.dirname(path), exist_ok=True)
handle = open(path, "a")
try:
    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print("busy", flush=True)
    sys.exit(0)
print("held", flush=True)
sys.stdin.read()
'''


class UfmDeviceLockTest(unittest.TestCase):
    """v3.1.9 B5 (指导 WP-8 :335-336, D9-8 (a) :171; R-012 设计 :478 第 3 条「BU0 加按 UFM 设备的锁（N20）；ha-setup、
    ha-post-config 按主机名排序拿两台的锁，拿不到整体返回 75」): a run that talks to UFMs holds one lock per UFM at
    <ufm-setup-upgrade-logs>/.locks/<主机名>.lock, the two of HA in host-name order; one it cannot take ends the run
    with 75 before any password, run directory or login, and nothing it took stays taken. main() runs up to the
    Session, as test_ufm_node_selection does; the other run is a real process."""

    U1, U2 = "ufm01.site01.example.test", "ufm02.site01.example.test"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.inputs = make_inputs(Path(self.tmp.name))
        self.holders = []

    def tearDown(self):
        for process in self.holders:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=30)
            for stream in (process.stdin, process.stdout):
                if stream:
                    stream.close()
        self.tmp.cleanup()

    def lock_path(self, hostname):
        return self.inputs / ufm.LOGS_NAME / ".locks" / f"{hostname}.lock"   # D9-8 (a)

    def hold(self, hostname):
        process = subprocess.Popen([sys.executable, "-I", "-c", LOCK_HOLDER, str(self.lock_path(hostname))],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.holders.append(process)
        self.assertEqual(process.stdout.readline().strip(), "held")
        return process

    def probe(self, hostname):
        """'busy' while some process holds the UFM's lock, else 'held' (taken and given back at once)."""
        return subprocess.run([sys.executable, "-I", "-c", LOCK_HOLDER, str(self.lock_path(hostname))],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60).stdout.strip()

    def run_main(self, argv, during=None, on_error=None):
        """(exit code, prompts, visited host names or None, printed lines, run directories). on_error(test) runs
        when an ERROR line is printed, still inside main()."""
        prompts, captured, printed = [], {}, []
        test = self

        def show(*args, **_kwargs):
            printed.append(" ".join(map(str, args)))
            if on_error and printed[-1].startswith("ERROR: "):
                on_error(test)

        class RecordingSession:
            def __init__(self, *_args, **_kwargs):
                captured["session"] = True

            def visit(self, nodes, status):
                captured["visited"] = [node.hostname for node in nodes]
                if during:
                    during(test)
                return [ufm.NodeResult(node.hostname, "primary", status=status) for node in nodes]

            def check(self, nodes):
                return self.visit(nodes, "COMPLIANT")

            def config_upgrade_all(self, nodes):
                return self.visit(nodes, "UPGRADED")

            def ha_setup(self, nodes):
                return self.visit(nodes, "HA_CONFIGURED")

            def ha_post_config_command(self, nodes):
                return self.visit(nodes, "HA_POST_UP_TO_DATE")

        class Terminal:
            @staticmethod
            def isatty():
                return True
        with mock.patch.object(ufm, "read_secret", side_effect=lambda text: prompts.append(text) or "New-Pw-2026!"), \
                mock.patch.object(ufm, "Session", RecordingSession), mock.patch.object(sys, "stdin", Terminal()), \
                mock.patch("builtins.print", side_effect=show):
            code = ufm.main(["--input-dir", str(self.inputs)] + argv)
        logs = self.inputs / ufm.LOGS_NAME
        runs = sorted(path.name for path in logs.iterdir() if path.name != ".locks") if logs.is_dir() else []
        return code, prompts, captured.get("visited"), printed, runs

    def test_a_ufm_another_run_holds_ends_the_run_with_75_and_nothing_written(self):
        # R-012 设计 :478 第 3 条; 指导 WP-8 :336 先红预测: 两进程同时写同一 UFM. check talks to the UFM as well.
        holder = self.hold(self.U1)
        for argv in (["config-upgrade", "--apply", "--yes", "--node", "ufm01"], ["check", "--node", "ufm01"], ["check"]):
            with self.subTest(argv=argv):
                code, prompts, visited, printed, runs = self.run_main(argv)
                self.assertEqual(code, 75, printed)
                self.assertEqual((prompts, visited, runs), ([], None, []), "no password, no session, no run directory")
                errors = [line for line in printed if line.startswith("ERROR: ")]
                self.assertEqual(len(errors), 1, printed)
                self.assertIn(self.U1, errors[0])
        holder.stdin.close()
        holder.wait(timeout=30)
        code, _prompts, visited, printed, runs = self.run_main(["config-upgrade", "--apply", "--yes", "--node", "ufm01"])
        self.assertEqual((code, visited, len(runs)), (0, [self.U1], 1), printed)

    def test_runs_on_two_different_ufms_go_on_together_and_each_holds_its_own(self):
        # 指导 WP-8 :336 单台/两台不同设备并发; 退出释放
        self.hold(self.U2)
        seen = {}

        def during(test):
            seen.update({name: test.probe(name) for name in (test.U1, test.U2)})
        code, prompts, visited, printed, runs = self.run_main(["config-upgrade", "--apply", "--yes", "--node", "ufm01"],
                                                              during)
        self.assertEqual((code, visited, len(prompts), len(runs)), (0, [self.U1], 1, 1), printed)
        self.assertEqual(seen, {self.U1: "busy", self.U2: "busy"}, "ufm01 held by this run, ufm02 by the other")
        self.assertEqual(self.probe(self.U1), "held", "given back when the run ends")

    def test_ha_takes_both_in_host_name_order_and_a_busy_one_leaves_the_other_free(self):
        # R-012 设计 :478 第 3 条; 指导 WP-8 :335 HA 两台按主机名排序拿锁，第二把失败释放第一把、零写; :336 HA 逆序请求
        holder = self.hold(self.U1)
        code, prompts, visited, printed, runs = self.run_main(["ha-post-config", "--apply", "--yes",
                                                               "--node", "ufm02,ufm01"])
        self.assertEqual((code, prompts, visited, runs), (75, [], None, []), printed)
        self.assertFalse(self.lock_path(self.U2).exists(), "ufm01 comes first: ufm02 was not tried")
        holder.stdin.close()
        holder.wait(timeout=30)

        self.hold(self.U2)
        for argv in (["ha-setup", "--apply", "--yes"], ["ha-post-config", "--apply", "--yes", "--node", "ufm02,ufm01"]):
            with self.subTest(argv=argv):
                seen = []
                code, prompts, visited, printed, runs = self.run_main(argv, on_error=lambda test: seen.append(
                    test.probe(test.U1)))
                self.assertEqual((code, prompts, visited, runs), (75, [], None, []), printed)
                self.assertIn(self.U2, " ".join(line for line in printed if line.startswith("ERROR: ")))
                self.assertEqual(seen, ["held"], "the first lock is given back before the run reports the busy one")
                self.assertEqual(self.probe(self.U1), "held")
                # 独审 319-B5 S1, 指导 :335 零写: the holder line is written only once every lock is taken
                first = self.lock_path(self.U1)
                self.assertNotIn(f"pid {os.getpid()} ", first.read_text() if first.exists() else "")

    def test_a_lock_goes_with_its_process(self):
        # 指导 WP-8 :336 退出释放: a run that ended (even killed) holds nothing; --inputs-only talks to no UFM
        holder = self.hold(self.U1)
        code, _prompts, _visited, printed, _runs = self.run_main(["check", "--inputs-only"])
        self.assertEqual(code, 0, printed)
        holder.kill()
        holder.wait(timeout=30)
        for _ in range(2):
            code, _prompts, visited, printed, _runs = self.run_main(["ha-setup", "--apply", "--yes"])
            self.assertEqual((code, visited), (0, [self.U1, self.U2]), printed)
        self.assertEqual((self.probe(self.U1), self.probe(self.U2)), ("held", "held"))


class SharedFixtureCacheCleanupTest(unittest.TestCase):
    def test_shared_fixture_cache_reuses_single_holder_and_cleans_up_on_teardown(self):
        tools_a = SimulatedLoginTest._ensure_shared_tools()
        tools_b = SpineJumpLoginTest._ensure_shared_tools()
        self.assertEqual(tools_a, tools_b)
        self.assertTrue(tools_a.is_dir())
        self.assertEqual(_SHARED_UFM_FIXTURE_CACHE["tools_dir"], tools_a)
        self.assertNotIn("_shared_tools_tmp", SimulatedLoginTest.__dict__)
        self.assertNotIn("_shared_tools_tmp", SpineJumpLoginTest.__dict__)

        inputs_default_a = SimulatedLoginTest._ensure_template_inputs()
        inputs_default_b = PhasesCase._ensure_template_inputs()
        inputs_spine = SpineJumpLoginTest._ensure_template_inputs()
        self.assertEqual(inputs_default_a, inputs_default_b)
        self.assertNotEqual(inputs_default_a, inputs_spine)
        cached_roots = [
            tools_a,
            *[Path(tmp.name) for tmp, _ in _SHARED_UFM_FIXTURE_CACHE["inputs"].values()],
        ]
        self.assertGreaterEqual(len(cached_roots), 3)
        self.assertTrue(all(root.is_dir() for root in cached_roots))

        _cleanup_shared_ufm_fixtures()
        self.assertTrue(all(not root.exists() for root in cached_roots))
        self.assertIsNone(_SHARED_UFM_FIXTURE_CACHE["tools_tmp"])
        self.assertIsNone(_SHARED_UFM_FIXTURE_CACHE["tools_dir"])
        self.assertEqual(_SHARED_UFM_FIXTURE_CACHE["inputs"], {})


atexit.register(_cleanup_shared_ufm_fixtures)


if __name__ == "__main__":
    unittest.main()
