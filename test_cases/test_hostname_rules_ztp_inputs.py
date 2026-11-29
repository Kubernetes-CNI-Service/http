"""Host-name rules of the ZTP inputs N6 added to I-007 (v3.1.7 H10 WP-6).

topology_rules' device-type globs and the AIR firewall template look at the short name only (rule 8);
collect-ztp-diagnostics --host selects by short name and refuses none or several (rules 4, 5); the hand-written
short names of environment_probe and p2p-to-validation are M4's short_key (rule 6). The scripts are the
repository's own, loaded or run as they are; one case runs the real P2P converter in a copied tree so the
converter -> topology_rules -> tools/device_identity.py path is exercised.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_cases.module_loader import load_script
from test_cases import test_ib_cvt_project_output as cvt_fixture

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import tools.device_identity as device_identity  # noqa: E402

CONVERTER = ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py"
DOMAIN = "site07.example.test"
NAMES = ["leaf01", "LEAF01", f"leaf01.{DOMAIN}", f"Leaf01.{DOMAIN}.", "leaf01.", " leaf01 ", f"\tLEAF-01.{DOMAIN}\n",
         "leaf_01.example", ".", ""]


class HostnameRulesZtpInputsTests(unittest.TestCase):
    def test_device_type_glob_sees_only_the_short_name(self):
        # 问题文档 :433「按名字推断角色时只看短名」; 待确认问题 :253「在完整名字上做 glob」
        rules = load_script("topology_rules_hostname_rules", ROOT / "ztp/config/topology_rules.py")
        sections = (rules.InventorySection("ufm", ("*ufm*",)), rules.InventorySection("IB-SW", ("ib-leaf??",)))
        for name in (f"ib-leaf01.ufm-pod.{DOMAIN}", "ib-leaf01", f"IB-LEAF01.{DOMAIN}", " IB-LEAF01. ", "ib-leaf01."):
            with self.subTest(name=name):
                self.assertEqual(rules.resolve_inventory_device_type(name, sections), "IB-SW")
        self.assertEqual(rules.resolve_inventory_device_type(f"ufm01.{DOMAIN}", sections), "ufm")
        self.assertEqual(rules.resolve_inventory_device_type(f"gpu01.{DOMAIN}", sections), "unknown")

    def test_firewall_word_in_the_domain_is_not_a_firewall(self):
        # 问题文档 :433「按名字推断角色时只看短名」; 待确认问题 :253「在完整名字上做 glob」
        air = load_script("dynamic_air_inventory_hostname_rules", ROOT / "ztp/dynamic_air_inventory.py")
        for name, template in ((f"air-leaf01.fw.{DOMAIN}", ""), (f"air-leaf01.lab-fw2.{DOMAIN}", ""),
                               (f"air-site-fw01.{DOMAIN}", "fw"), ("air-site-fw", "fw"), ("air-leaf01", "")):
            with self.subTest(name=name):
                self.assertEqual(air.air_device_template(name), template)

    def test_host_option_selects_by_short_name_and_refuses_two(self):
        # 问题文档 :425「是不是同一台设备」, :428「短名必须唯一」; 待确认问题 :253
        diagnostics = load_script("collect_ztp_diagnostics_hostname_rules", ROOT / "tools/collect-ztp-diagnostics.py")
        devices = [{"hostname": f"leaf01.{DOMAIN}", "type": "eth", "environment": "production"},
                   {"hostname": f"leaf03.{DOMAIN}", "type": "eth", "environment": "production"},
                   {"hostname": "leaf03.site08.example.test", "type": "eth", "environment": "production"},
                   {"hostname": f"air-leaf01.{DOMAIN}", "type": "air", "environment": "air"}]
        report = {"devices": devices}
        for selector in ("leaf01", f"LEAF01.{DOMAIN.upper()}", f"leaf01.{DOMAIN}"):
            with self.subTest(selector=selector):
                try:
                    selected = diagnostics.select_devices(report, [selector], "prod")
                except diagnostics.DiagnosticError as error:
                    self.fail(f"--host {selector} did not select {devices[0]['hostname']}: {error}")
                self.assertEqual(selected, [devices[0]])
        for selector, count in (("leaf03", 2), ("leaf09", 0)):
            with self.subTest(selector=selector):
                with self.assertRaisesRegex(diagnostics.DiagnosticError,
                                            rf"not unique in current prod report.*\b{count} device"):
                    diagnostics.select_devices(report, [selector], "prod")

    def test_hand_written_short_names_match_device_identity(self):
        # 问题文档 :429「统一的取短名方法」
        probe = load_script("environment_probe_hostname_rules", ROOT / "ztp/environment_probe.py")
        converter = load_script("p2p_to_validation_hostname_rules", CONVERTER)
        for name in NAMES:
            with self.subTest(name=name):
                self.assertEqual(probe._norm_hostname(name), device_identity.short_key(name))
                self.assertEqual(converter.device_name_key(name), device_identity.short_key(name))

    def test_real_converter_types_a_full_name_by_its_short_name(self):
        # 问题文档 :433「按名字推断角色时只看短名」: the real converter, its topology_rules and M4 in one tree.
        # The leaf's domain holds "ufm", which the first section's glob matches on the full name.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            config = root / "ztp/config"
            p2p_dir = config / "nvos/template/P2P"
            p2p_dir.mkdir(parents=True)
            shutil.copy2(CONVERTER, p2p_dir / "p2p-to-validation.py")
            for name in ("topology_rules.py", "ib_topology_provenance.py"):
                shutil.copy2(ROOT / "ztp/config" / name, config / name)
            (root / "tools").mkdir()
            shutil.copy2(ROOT / "tools/device_identity.py", root / "tools/device_identity.py")
            leaf, spine = f"ew-leaf001.ufm-pod.{DOMAIN}", f"ew-spine001.{DOMAIN}"
            cvt_fixture.write_endpoint_sheets(p2p_dir / "fabric.xlsx", [],
                                              [("IBSW-Leaf01", leaf, "37/1", "IBSW-Spine01", spine, "1/1")])
            (p2p_dir / "p2p.xlsx").symlink_to("fabric.xlsx")
            (p2p_dir / "output-p2p").mkdir()
            (p2p_dir / "02-devices_config.csv").write_text(
                f"hostname,type,eth0_ip\n{leaf},ib,192.0.2.11\n{spine},ib,192.0.2.12\n", encoding="utf-8")
            for name, text in (("01-inventory.log", "[ufm]\n*ufm*\n\n[IB-SW]\new-leaf*\new-spine*\n"),
                               ("02-port-mapping.log", cvt_fixture.PORT_RULES), ("03-splitter.log", "")):
                (p2p_dir / name).write_text(text, encoding="utf-8")
            completed = subprocess.run([sys.executable, "-B", str(p2p_dir / "p2p-to-validation.py")], cwd=p2p_dir,
                                       text=True, capture_output=True, timeout=120, check=False,
                                       stdin=subprocess.DEVNULL, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
            self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
            import openpyxl
            book = openpyxl.load_workbook(p2p_dir / "output-p2p/fabric-cvt.xlsx", read_only=True, data_only=True)
            header, *rows = list(book["Nodes"].iter_rows(values_only=True))
            book.close()
        name, kind = header.index("NodeName"), header.index("NodeType")
        types = {row[name]: row[kind] for row in rows if row and row[name]}
        self.assertEqual(types[leaf], types[spine], types)


if __name__ == "__main__":
    unittest.main()
