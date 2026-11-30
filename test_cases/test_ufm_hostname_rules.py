"""UFM setup tool host-name rules (v3.1.7 H10 WP-3, 问题文档 I-007).

P2P and ib.csv names meet by their short names (rule 4, 6); two UFMs with one short name are an input error
(rule 5); the P2P name is no longer matched after dropping "-" and "_" (rule 7, WP-1 census: the UFM class
is 0); the B7 root choice looks at short names only (rule 8). The UFM script is loaded like
test_ufm_setup_upgrade loads it; the inputs are this module's own, with documentation addresses only.
"""
from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

from test_cases.module_loader import load_script

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py"
ufm = load_script("ufm_setup_upgrade_hostname_rules", SCRIPT)
device_identity = ufm.device_identity

HEADER = ("hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,"
          "lo_ip,vlan_id,svi_ip,netmask,vlan_ports,vlan_id,svi_ip,netmask,vlan_ports,bgp_asn,bgp_ports,"
          "bond_ports,bond_type,bond_mac,peerlink_ports,vrl,evpn_vrf,evpn_l3vni,evpn_l3vlan,dhcp_relay,"
          "evpn_l2vni,evpn_l2vlan,svi_ip,netmask,vlan_ports")
WIDTH = HEADER.count(",") + 1
DOMAIN = "site07.example.test"


def row(*cells):
    return ",".join(list(cells) + [""] * (WIDTH - len(cells)))


def ufm_row(name, address, mac):
    return ",".join([name, "server_ufm", "NA", address, "24", "198.51.100.254", mac])


JUMPS = [
    row("oob-leaf115", "eth_jump", "NA", "192.0.2.115", "24", "192.0.2.254", "02:00:00:00:a1:15"),
    row("oob-leaf117", "eth_jump", "NA", "192.0.2.117", "24", "192.0.2.254", "02:00:00:00:a1:17"),
    row(f"ib-spine01.{DOMAIN}", "ib", "NA", "203.0.113.11", "24", "203.0.113.254"),
]
GLOBAL = """\
schema_version: 2
common:
  switch:
    system:
      dns:
        server:
        - 192.0.2.53
        - 198.51.100.53
      ntp:
        server:
        - 192.0.2.123
      date-time:
        timezone: Etc/UTC
  mgmt:
    http:
      status: enabled
      port: 8088
      address: 192.0.2.10
switches:
  - eth:
      system: {}
servers:
  - ufm:
      version: "2.6.1-8"
      vip: "198.51.100.33"
      interfaces:
        alias:
          eth0: eno8303
        primary:
          ipmi:
            address: "198.51.100.29/24"
          eno8403: "192.0.2.1/30"
          ib0: "203.0.113.129/26"
        secondary:
          ipmi:
            address: "198.51.100.31/24"
          eno8403: "192.0.2.2/30"
          ib0: "203.0.113.130/26"
"""
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTKEYhostnamerules mgmt-server\n"


def p2p(first, second):
    """The P2P rows of two UFMs written `first` and `second`: management, HA direct link and BMC."""
    return [["Name", "Port", "Name", "Port"],
            [first, "8303", "oob-leaf117", "17"],
            [second, "8303", "oob-leaf117", "18"],
            [first, "8403", second, "8403"],
            [first, "BMC", "oob-leaf115", "17"],
            [second, "BMC", "oob-leaf115", "18"]]


def write_xlsx(path, rows):
    main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    body = "".join(
        f'<row r="{r}">' + "".join(
            f'<c r="{chr(65 + c)}{r}" t="inlineStr"><is><t>{escape(v)}</t></is></c>' for c, v in enumerate(cells))
        + "</row>" for r, cells in enumerate(rows, 1))
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("xl/workbook.xml", (
            f'<workbook xmlns="{main}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="P2P" sheetId="1" r:id="rId1"/></sheets></workbook>'))
        archive.writestr("xl/_rels/workbook.xml.rels", (
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="worksheet" Target="worksheets/sheet1.xml"/></Relationships>'))
        archive.writestr("xl/worksheets/sheet1.xml", f'<worksheet xmlns="{main}"><sheetData>{body}</sheetData></worksheet>')


class UfmHostnameRulesTests(unittest.TestCase):
    def plan(self, ufm_rows, p2p_rows):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            text = HEADER + "\n" + "\n".join(JUMPS + ufm_rows) + "\n"
            (directory / "ib.csv").write_text(text, encoding="utf-8")
            (directory / "02-devices_config.csv").write_text(text, encoding="utf-8")
            (directory / "01-global.yaml").write_text(GLOBAL, encoding="utf-8")
            write_xlsx(directory / "p2p.xlsx", p2p_rows)
            (directory / "publickey").mkdir()
            (directory / "publickey/mgmt-server.pub").write_text(KEY, encoding="utf-8")
            return ufm.build_plan(directory)

    def test_csv_full_name_and_p2p_short_name_bind_every_link(self):
        # 问题文档 :425「是不是同一台设备」, :513「每个改动点至少一条用例，覆盖四种组合」; 规则 3 :423
        # 「用 CSV 的主机名查 p2p 时」: the management port, the HA direct link and the BMC are all bound.
        combinations = (
            ("CSV full, P2P short", f"ufm01.{DOMAIN}", f"ufm02.{DOMAIN}", "ufm01", "ufm02"),
            ("CSV short, P2P full", "ufm01", "ufm02", f"ufm01.{DOMAIN}", f"ufm02.{DOMAIN}"),
            ("both full, case differs", f"ufm01.{DOMAIN}", f"ufm02.{DOMAIN}", f"UFM01.{DOMAIN.upper()}",
             f"UFM02.{DOMAIN.upper()}"),
            ("both short", "ufm01", "ufm02", "ufm01", "ufm02"),
        )
        for label, csv1, csv2, p2p1, p2p2 in combinations:
            with self.subTest(label):
                plan = self.plan([ufm_row(csv1, "198.51.100.30", "02:00:00:00:01:01"),
                                  ufm_row(csv2, "198.51.100.32", "02:00:00:00:02:01")], p2p(p2p1, p2p2))
                self.assertEqual(plan.errors, [])
                self.assertEqual([node.hostname for node in plan.nodes], [csv1, csv2])
                self.assertEqual({host: (item.leaf.hostname, item.port) for host, item in plan.attachments.items()},
                                 {csv1: ("oob-leaf117", "swp17"), csv2: ("oob-leaf117", "swp18")})
                self.assertEqual({host: link[0] for host, link in plan.ha_links.items()}, {csv1: csv2, csv2: csv1})
                self.assertEqual({host: (item.leaf.hostname, item.port)
                                  for host, item in plan.bmc_attachments.items()},
                                 {csv1: ("oob-leaf115", "swp17"), csv2: ("oob-leaf115", "swp18")})

    def test_two_ufms_with_one_short_name_are_an_input_error(self):
        # 问题文档 :428「短名必须唯一」, :481「重复检查只比全名」, :514「全名在不同域、短名相同的两行，load」.
        # plan.errors are the problems of the run as a whole: the tool stops before any login.
        plan = self.plan([ufm_row("ufm01.site07.example.test", "198.51.100.30", "02:00:00:00:01:01"),
                          ufm_row("ufm01.site08.example.test", "198.51.100.32", "02:00:00:00:02:01")],
                         p2p("ufm01", "ufm02"))
        self.assertTrue([error for error in plan.errors if "短名重复" in error], plan.errors)

    def test_domain_words_do_not_change_root_switch_choice(self):
        # 问题文档 :433「按名字推断角色时只看短名」, :465「正则锚定在整个名字末尾，或在全名上找」: B7's root plan
        # (shape groups, the narrow ibsp alias, conflicts) and its ibswitches check (missing / extra) are the
        # same for full names whose domain says core, spine or sp1 as for the short names alone.
        full = ["ib-ibsp01.core.example.test", "ib-ibsp02.core.example.test",
                "ib-leaf01.spine.sp1.example.test", "ib-leaf02.spine.sp1.example.test",
                "ib-node01.core.spine.example.test", "ib-spleaf01.sp1.example.test"]
        short = [name.split(".", 1)[0] for name in full]
        by_full, by_short = ufm.root_plan(full), ufm.root_plan(short)
        self.assertEqual(by_short.kind, "spine")
        self.assertEqual((by_full.kind, by_full.rule, sorted(by_full.groups), by_full.unknown, by_full.conflicts),
                         (by_short.kind, by_short.rule, sorted(by_short.groups), by_short.unknown, by_short.conflicts))
        self.assertEqual([name.split(".", 1)[0] for name in by_full.roots], by_short.roots)
        self.assertEqual(ufm.root_rule_problem(full, by_full), "")
        switches = [("0x1", "", "ib-ibsp01.core.example.test"), ("0x2", "", "ib-ibsp03.core.example.test"),
                    ("0x3", "", "ib-leaf01.spine.sp1.example.test")]
        self.assertEqual(ufm.root_ibswitches_check(switches, by_full),
                         ufm.root_ibswitches_check([(g, d, h.split(".", 1)[0]) for g, d, h in switches], by_short))
        self.assertEqual(ufm.root_ibswitches_check(switches, by_full)["missing"], ["ib-ibsp02"])
        self.assertEqual(ufm.root_ibswitches_check(switches, by_full)["extra"], ["ib-ibsp03"])

    def test_first_label_is_the_shared_short_key(self):
        # 问题文档 :429「统一的取短名方法」; P3b :15, :22. OD-A2 (a): B7's own short_name stays in the generated
        # root script (standard library only) and must give what M4's short_name gives.
        names = ["ufm01", "UFM01", f"ufm01.{DOMAIN}", f"Ufm01.{DOMAIN}.", "ufm01.", " ufm01 ", f"\tUFM-01.{DOMAIN}\n",
                 "ufm_01.example", "ib-ibsp01.core.example.test", ".", ""]
        for name in names:
            with self.subTest(name=name):
                self.assertEqual(ufm.first_label(name), device_identity.short_key(name))
                self.assertEqual(ufm.short_name(name), device_identity.short_name(name))

    def test_dashed_p2p_name_no_longer_matches(self):
        # 问题文档 :431「要去掉的写法」, :503-506「某项目的 P2P 里，同一台 UFM」; WP-1 census: the UFM class is 0.
        plan = self.plan([ufm_row(f"ufm01.{DOMAIN}", "198.51.100.30", "02:00:00:00:01:01"),
                          ufm_row(f"ufm02.{DOMAIN}", "198.51.100.32", "02:00:00:00:02:01")], p2p("ufm-01", "ufm-02"))
        self.assertEqual(plan.errors, [])
        self.assertEqual((plan.attachments, plan.ha_links, plan.bmc_attachments), ({}, {}, {}))
        for host in (f"ufm01.{DOMAIN}", f"ufm02.{DOMAIN}"):
            self.assertTrue([warning for warning in plan.warnings if warning.startswith(host) and "P2P 中没有" in warning],
                            plan.warnings)


MISSING_NOTE = "ibswitches 里缺这些 root（未上线，或主机名还没生效）："
RANGE_LINE = r"^[^\[\],]*\[[0-9A-Za-z]+-[0-9A-Za-z]+\][^\[\],]*$"   # R-002's example: <prefix>[start-end]<suffix>


class UfmRootListRangesTests(unittest.TestCase):
    """v3.1.7 H10 WP-12 (R-002; 指导 :1679 第 1 条): Session.post_root names the roots missing from ibswitches as
    hostname_ranges.compress lines joined by ", "; root_grade (copied into the generated root script, standard
    library only) keeps its plain list."""

    plan = UfmHostnameRulesTests.plan

    def post_root_notes(self, online):
        csv = [f"ew-leaf{index:03d}.{DOMAIN}" for index in range(1, 5)] + [f"EW-Spine{index:03d}.{DOMAIN}"
                                                                         for index in range(1, 13)]
        roots = ufm.root_plan(csv)
        self.assertEqual(roots.kind, "spine")
        ibswitches = "".join(f'Switch  : 0x0200000000000{index:03x} ports 149 "MF0;EW-Spine{index:03d}.{DOMAIN}:'
                             f'Q3400_RA/U1" enhanced port 0 lid {index} lmc 0\n' for index in online)
        with tempfile.TemporaryDirectory() as tmp:
            plan = self.plan([ufm_row("ufm01", "198.51.100.30", "02:00:00:00:01:01"),
                              ufm_row("ufm02", "198.51.100.32", "02:00:00:00:02:01")], p2p("ufm01", "ufm02"))
            lines = []
            session = ufm.Session(plan, ufm.Credentials("root", "", "", "cumulus"), 5, Path(tmp), lines.append,
                                  lambda: "", spines=[], routes={})
            node = plan.nodes[0]
            mine = ufm.NodeResult(node.hostname, "primary")
            self.assertEqual(session.post_root(node, mine, {}, node, {node.hostname: mine}, {"ibswitches": ibswitches},
                                               roots, [], "", []), [])
        return roots, [note for note in mine.facts["notes"] if note.startswith(MISSING_NOTE)]

    def test_missing_root_list_is_compressed(self):
        # 需求文档 R-002 规则 1、3、6、9 与原例; P3b :84-96; 指导 :1685「合并后的行与 R-002 原例的形状一致」,
        # 指导 :1678「compress 输出保留原写法」: ib.csv writes the roots EW-Spine…; the note lists their short
        # names (root_ibswitches_check, unchanged) as written
        # 「把输出当 --devices 交给 select，选中的集合等于原名单」
        roots, notes = self.post_root_notes([1, 2, 6])
        self.assertEqual(notes, [MISSING_NOTE + "EW-Spine[003-005], EW-Spine[007-012]"])
        items = notes[0][len(MISSING_NOTE):].split(", ")
        for item in items:
            self.assertRegex(item, RANGE_LINE)
        missing = [name for name in roots.roots if name.split(".", 1)[0] not in ("EW-Spine001", "EW-Spine002",
                                                                                 "EW-Spine006")]
        selector = ufm.hostname_ranges.parse_selector(", ".join(items))
        self.assertEqual(ufm.hostname_ranges.select(selector, roots.roots), missing)

    def test_one_missing_root_is_its_plain_name_and_none_missing_has_no_note(self):
        # P3b :90「一段只有 1 台时输出原主机名」; R-002 规则 3（缺号另起一段）
        self.assertEqual(self.post_root_notes([1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12])[1], [MISSING_NOTE + "EW-Spine006"])
        self.assertEqual(self.post_root_notes([1, 3, 4, 5, 6, 7, 8, 9, 10, 11])[1],
                         [MISSING_NOTE + "EW-Spine002, EW-Spine012"])
        self.assertEqual(self.post_root_notes(range(1, 13))[1], [])

    def test_root_grade_in_the_generated_script_keeps_its_plain_list(self):
        # 指导 :1679 第 1 条「root_grade 那一处……接不了 compress……本包不改」
        check = {"bad": [], "false_roots": [], "online": ["ew-spine001"], "unknown": [], "extra": [],
                 "missing": ["ew-spine003", "ew-spine004", "ew-spine005"]}
        _hard, pending, _hints = ufm.root_grade(check, fresh=True, load_seen=True, after_failover=True)
        self.assertIn("这些 root 未上线，无法核对: ew-spine003, ew-spine004, ew-spine005", pending)


if __name__ == "__main__":
    unittest.main()
