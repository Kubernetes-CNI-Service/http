"""Monitor page and switch-status host-name rules (v3.1.7 H10 WP-5, 问题文档 I-007).

Collected and inventory names meet by short name first (rule 4); several inventory rows with one short name are
never guessed and leave a warning (rule 5); the rack-prefix suffix stays only as the fallback (WP-1 census:
the monitor class is not 0); AIR rows pair with Production by the setup rule (WP-1 census: the AIR class is 0);
roles, NVLink groups and the sheet's Fabric look at the short name only (rule 8). The page and switch-status
are loaded from the repository like the existing monitor and switch-status tests load them.
"""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from datetime import timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "monitor/generate-monitor-html.py"
SWITCH_STATUS = ROOT / "monitor/issue-tracker/switch-status.py"
DOMAIN = "site07.example.test"


def load(name, path):
    """Load a script as its own module; its directory is importable while it loads (the page imports neighbours)."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path.parent))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(path.parent))
    return module


class MonitorHostnameRulesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.page = load("monitor_hostname_rules_page", PAGE)

    def setUp(self):
        self.logged = []
        patcher = mock.patch.object(self.page, "log", self.logged.append)   # the page's own log file stays untouched
        patcher.start()
        self.addCleanup(patcher.stop)

    def temps(self, *hosts):
        module = self.page.transceiver_module_for_interface("swp1s0")
        return {host: {module: (41.0 + index, 70.0)} for index, host in enumerate(hosts)}

    def test_temperature_found_for_full_csv_name_and_short_collected_name(self):
        # 问题文档 :473「光模块温度列为空」, :513「每个改动点至少一条用例，覆盖四种组合」
        for label, device, collected in (("CSV full, collected short", f"sw01.{DOMAIN}", "sw01"),
                                         ("CSV short, collected full", "sw01", f"sw01.{DOMAIN}"),
                                         ("case differs", "SW01", "sw01")):
            with self.subTest(label):
                self.assertEqual(self.page.transceiver_reading_for_interface(device, "swp1s0", self.temps(collected)),
                                 (41.0, 70.0))

    def test_inventory_metadata_found_by_short_name(self):
        # 问题文档 :425「是不是同一台设备」
        row = {"hostname": f"sw01.{DOMAIN}", "type": "eth", "template": "tan-leaf"}
        self.assertEqual(self.page.match_inventory_metadata("sw01", {f"sw01.{DOMAIN}": row}), row)
        self.assertEqual(self.page.match_inventory_metadata(f"SW01.{DOMAIN}", {"sw01": row}), row)
        self.assertTrue(self.page.host_matched(f"sw01.{DOMAIN}", {"sw01"}), "CSV full name, collected short name")
        self.assertTrue(self.page.host_matched("sw01", {f"sw01.{DOMAIN}"}), "CSV short name, collected full name")
        self.assertFalse(self.page.host_matched(f"sw01.{DOMAIN}", {"sw02"}))

    def test_two_rows_with_one_short_name_are_not_guessed(self):
        # 问题文档 :428「短名必须唯一」: several hosts with the short name are "not found", with one warning naming it
        inventory = {f"sw01.{DOMAIN}": {"template": "tan-leaf"}, "sw01.site08.example.test": {"template": "oob-leaf"}}
        self.assertEqual(self.page.match_inventory_metadata("sw01", inventory), {})
        self.assertEqual(len([line for line in self.logged if "sw01" in line and "2" in line]), 1, self.logged)
        self.logged.clear()
        self.assertIsNone(self.page.transceiver_reading_for_interface(
            "sw01", "swp1s0", self.temps(f"sw01.{DOMAIN}", "sw01.site08.example.test")))
        self.assertEqual(len([line for line in self.logged if "sw01" in line and "2" in line]), 1, self.logged)
        # guide WP-5 step 1 (:1056): host_matched too counts several short-name hits as "not found", with one warning
        self.logged.clear()
        self.assertFalse(self.page.host_matched("sw01", {f"sw01.{DOMAIN}", "sw01.site08.example.test"}))
        self.assertEqual(len([line for line in self.logged if "sw01" in line and "2" in line]), 1, self.logged)

    def test_one_name_warning_per_device_not_per_interface(self):
        # guide WP-5 step 1 (:1056)「记一行警告」: the temperature column asks once per interface; an ambiguous
        # device still leaves one warning line, not one per interface (independent review S5)
        temps = self.temps(f"sw05.{DOMAIN}", "sw05.site08.example.test")
        for port in ("swp1s0", "swp2s0", "swp3s0"):
            self.assertIsNone(self.page.transceiver_reading_for_interface("sw05", port, temps))
        self.assertEqual(len([line for line in self.logged if "sw05" in line]), 1, self.logged)

    def test_rack_prefix_suffix_fallback_is_kept(self):
        # owner 04 Q-133「同意」(WP-1 census: the monitor class is not 0, so the fuzzy part stays as the fallback);
        # guide WP-5 step 1 (:1056): no short-name match, then the rack-prefixed "-<name>" suffix still matches
        row = {"hostname": "sw04", "type": "eth", "template": "tan-leaf"}
        self.assertEqual(self.page.match_inventory_metadata("r01-sw04", {"sw04": row}), row)
        self.assertEqual(self.page.transceiver_reading_for_interface("sw04", "swp1s0", self.temps("r01-sw04")),
                         (41.0, 70.0))
        self.assertEqual(self.logged, [])

    def test_air_name_needs_a_dash_boundary(self):
        # 问题文档 :476「用没有边界的」; setup's rule DAY0-Prepare/01-a-setup.py::_is_matching_production_air_pair
        # (air- prefix; equal to the Production name first, else the longest "-<name>" ending). WP-1: AIR class 0.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "02-devices_config.csv"
            path.write_text("hostname,type,template,eth0_ip,eth0_mac\n"
                            "leaf1,eth,tan-leaf,192.0.2.1,\n"
                            "ew-leaf1,eth,oobofoob-leaf,192.0.2.2,\n"
                            "air-xleaf1,air,,192.0.2.1,\n"
                            "air-ew-leaf1,air,,192.0.2.2,\n"
                            "air-site-leaf1,air,,192.0.2.1,\n"
                            "lab-ew-leaf1,air,,192.0.2.2,\n", encoding="utf-8")
            inventory = self.page.load_ztp_inventory(path)
        self.assertEqual({name: inventory[name]["template"] for name in
                          ("air-xleaf1", "air-ew-leaf1", "air-site-leaf1", "lab-ew-leaf1")},
                         {"air-xleaf1": "", "air-ew-leaf1": "oobofoob-leaf", "air-site-leaf1": "tan-leaf",
                          "lab-ew-leaf1": ""})

    def test_domain_words_do_not_change_roles(self):
        # 问题文档 :433「按名字推断角色时只看短名」
        page = self.page
        names = [f"ib-lf01.spine.{DOMAIN}", f"ib-sp01.leaf.{DOMAIN}", f"eth-sw01.core.{DOMAIN}",
                 f"eth-sw01.border.fw1.{DOMAIN}", f"eth-sw01.oob.{DOMAIN}", f"eth-sw01.tan.{DOMAIN}",
                 f"eth-sw01.cl.oobofoob.{DOMAIN}", f"eth-tor01.edibs1.{DOMAIN}", f"pod1-nvsw01.{DOMAIN}"]
        for name in names:
            short = name.split(".", 1)[0]
            with self.subTest(name=name):
                self.assertEqual(page.infer_device_role(name), page.infer_device_role(short))
                self.assertEqual(page.switch_role_group(name), page.switch_role_group(short))
                device = {"hostname": name, "template": "", "type": "eth"}
                self.assertEqual(page.ztp_device_group(device), page.ztp_device_group(dict(device, hostname=short)))
                self.assertEqual(page.extract_nvlink_group(name), page.extract_nvlink_group(short))
        self.assertEqual(page.infer_device_role(f"ib-lf01.spine.{DOMAIN}"), "Leaf")
        self.assertEqual(page.switch_role_group(f"eth-sw01.core.{DOMAIN}"), "Other")
        self.assertEqual(page.ztp_device_group({"hostname": f"eth-sw01.oob.{DOMAIN}", "type": "eth"}), "other")
        group = ("nv-group-pod1", "pod1")
        self.assertEqual(page.extract_nvlink_group(f"pod1-nvsw01.{DOMAIN}"), group)
        devices = [{"hostname": f"pod1-nvsw01.{DOMAIN}", "sw_type": "NVL"}, {"hostname": "pod1-nvsw02", "sw_type": "NVL"}]
        self.assertEqual(page.switch_status_categories("nvl", devices), [group])
        self.assertEqual([page.switch_status_subclass(device, "nvl") for device in devices], [group, group])
        # switch-status: the sheet's Fabric of an uncollected row comes from the template and the short name
        status = load("switch_status_hostname_rules", SWITCH_STATUS)
        # The CLI keeps monitor/ on its process path; do not give it to the next test.
        with mock.patch.object(sys, "path", sys.path[:]):
            parser = status.monitor_parser()
        inventory = [{"hostname": f"eth-sw01.oob.{DOMAIN}", "type": "eth", "template": "misc", "eth0_ip": "192.0.2.11"},
                     {"hostname": f"oob-sw02.{DOMAIN}", "type": "eth", "template": "misc", "eth0_ip": "192.0.2.12"}]
        document = status.build(parser, "eth", inventory=inventory, planned=None, archive=None, zone=timezone.utc)
        self.assertEqual({row["Host Name"]: row["Fabric"] for row in document["rows"]},
                         {f"eth-sw01.oob.{DOMAIN}": "", f"oob-sw02.{DOMAIN}": "OOB"})


if __name__ == "__main__":
    unittest.main()
