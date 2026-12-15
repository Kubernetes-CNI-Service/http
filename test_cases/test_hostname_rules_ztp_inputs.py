"""Host-name rules of the ZTP inputs N6 added to I-007 (v3.1.7 H10 WP-6).

topology_rules' device-type globs and the AIR firewall template look at the short name only (rule 8);
collect-ztp-diagnostics --host selects by short name and refuses none or several (rules 4, 5); the hand-written
short names of environment_probe and p2p-to-validation are M4's short_key (rule 6). The scripts are the
repository's own, loaded or run as they are; one case runs the real P2P converter in a copied tree so the
converter -> topology_rules -> tools/device_identity.py path is exercised.
"""
from __future__ import annotations

from contextlib import redirect_stdout
import io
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
        rules = load_script("topology_rules_hostname_rules", ROOT / "ztp/tools/topology_rules.py")
        sections = (rules.InventorySection("ufm", ("*ufm*",)), rules.InventorySection("IB-SW", ("ib-leaf??",)))
        for name in (f"ib-leaf01.ufm-pod.{DOMAIN}", "ib-leaf01", f"IB-LEAF01.{DOMAIN}", " IB-LEAF01. ", "ib-leaf01."):
            with self.subTest(name=name):
                self.assertEqual(rules.resolve_inventory_device_type(name, sections), "IB-SW")
        self.assertEqual(rules.resolve_inventory_device_type(f"ufm01.{DOMAIN}", sections), "ufm")
        self.assertEqual(rules.resolve_inventory_device_type(f"gpu01.{DOMAIN}", sections), "unknown")

    def test_firewall_word_in_the_domain_is_not_a_firewall(self):
        # 问题文档 :433「按名字推断角色时只看短名」; 待确认问题 :253「在完整名字上做 glob」
        air = load_script("dynamic_air_inventory_hostname_rules", ROOT / "ztp/tools/dynamic_air_inventory.py")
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
        probe = load_script("environment_probe_hostname_rules", ROOT / "ztp/tools/environment_probe.py")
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
            (root / "ztp/tools").mkdir(parents=True, exist_ok=True)   # R-039: the converter's shared modules
            for name in ("topology_rules.py", "ib_topology_provenance.py"):
                shutil.copy2(ROOT / "ztp/tools" / name, root / "ztp/tools" / name)
            (root / "tools").mkdir()
            for name in ("device_identity.py", "hostname_ranges.py"):   # M4 by package name (guide 2.2 #10)
                shutil.copy2(ROOT / "tools" / name, root / "tools" / name)
            leaf, spine = f"ew-leaf001.ufm-pod.{DOMAIN}", f"ew-spine001.{DOMAIN}"
            cvt_fixture.write_one_port_cvt_template(p2p_dir)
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


RANGE_LINE = r"^[^\[\],]*\[[0-9A-Za-z]+-[0-9A-Za-z]+\][^\[\],]*$"   # R-002's example: <prefix>[start-end]<suffix>


def selected(text, hostnames):
    """The devices a printed name list selects when it is given back as --devices (R-003 Q6 A)."""
    import tools.hostname_ranges as hostname_ranges
    return hostname_ranges.select(hostname_ranges.parse_selector(text), hostnames)


SPINE = f"ew-spine001.{DOMAIN}"


class ConverterNameListRangesTests(unittest.TestCase):
    """v3.1.7 H10 WP-12 (R-002; 指导 :1682 第 4 条): the converter's link-count names and the P2P switch/UFM
    names missing from 02-devices_config.csv print hostname_ranges.compress lines joined by ", "; nothing is
    cut off after 16."""

    def test_link_count_names_are_compressed(self):
        # 需求文档 R-002 规则 1、3、5、9; P3b :84-96; 指导 :1682「去掉截断」, :1685 形状与集合
        converter = load_script("p2p_to_validation_name_ranges", CONVERTER)
        # R-002 rule 6: the P2P spelling is kept
        leaves = [f"EW-Leaf{index:03d}" for index in range(1, 19) if index != 7] + ["EW-Leaf020"]
        ends = [(leaf, "1/1") for leaf in leaves] + [("EW-Leaf020", "2/1")]   # EW-Leaf020 has two links
        links = [converter.ExtractedLink("IB CL-CS", row, leaf, port, "", "", "", "ew-spine001", f"{row}/1", "", "", "")
                 for row, (leaf, port) in enumerate(ends, 2)]
        output = io.StringIO()
        with redirect_stdout(output):
            converter.validate_links(links)
        printed = [line for line in output.getvalue().splitlines() if line.startswith("    ")]
        self.assertEqual(printed, ["    1 links: EW-Leaf[001-006], EW-Leaf[008-018]", "    2 links: EW-Leaf020"])
        listed = printed[0].split(": ", 1)[1]
        for item in listed.split(", "):
            self.assertRegex(item, RANGE_LINE)
        self.assertEqual(selected(listed, leaves), leaves[:-1])

    def run_converter(self, devices, in_csv):
        """The real converter in a copied tree: every device links to one spine; the spine and `in_csv` are in
        02-devices_config.csv. Returns the finished process."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            config = root / "ztp/config"
            p2p_dir = config / "nvos/template/P2P"
            p2p_dir.mkdir(parents=True)
            shutil.copy2(CONVERTER, p2p_dir / "p2p-to-validation.py")
            (root / "ztp/tools").mkdir(parents=True, exist_ok=True)   # R-039: the converter's shared modules
            for name in ("topology_rules.py", "ib_topology_provenance.py"):
                shutil.copy2(ROOT / "ztp/tools" / name, root / "ztp/tools" / name)
            (root / "tools").mkdir()
            for name in ("device_identity.py", "hostname_ranges.py"):
                shutil.copy2(ROOT / "tools" / name, root / "tools" / name)
            spine = SPINE
            cvt_fixture.write_one_port_cvt_template(p2p_dir)
            cvt_fixture.write_endpoint_sheets(p2p_dir / "fabric.xlsx", [],
                                              [(f"IBSW-{number}", device, "37/1", "IBSW-Spine01", spine, f"{number}/1")
                                               for number, device in enumerate(devices, 1)])
            (p2p_dir / "p2p.xlsx").symlink_to("fabric.xlsx")
            (p2p_dir / "output-p2p").mkdir()
            rows = "".join(f"{name},ib,192.0.2.{20 + number}\n" for number, name in enumerate(in_csv))
            (p2p_dir / "02-devices_config.csv").write_text(f"hostname,type,eth0_ip\n{SPINE},ib,192.0.2.12\n{rows}",
                                                            encoding="utf-8")
            for name, text in (("01-inventory.log", "[IB-SW]\new-leaf*\new-spine*\new-core*\n"),
                               ("02-port-mapping.log", cvt_fixture.PORT_RULES), ("03-splitter.log", "")):
                (p2p_dir / name).write_text(text, encoding="utf-8")
            completed = subprocess.run([sys.executable, "-B", str(p2p_dir / "p2p-to-validation.py")], cwd=p2p_dir,
                                       text=True, capture_output=True, timeout=120, check=False,
                                       stdin=subprocess.DEVNULL, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        return completed

    def test_names_missing_from_devices_config_are_compressed(self):
        # 需求文档 R-002 规则 1、3、4、5、6、9; P3b :84-96; 指导 :1682「去掉截断」, :1685 形状与集合;
        # 指导 :1678「名字用 CSV 原值」: P2P names stay as written (capitals, a full name with its domain)
        absent = [f"EW-Core001.{DOMAIN}"] + [f"EW-Leaf{index:03d}" for index in range(1, 21) if index != 7]
        spine = SPINE
        completed = self.run_converter(absent, [])
        warnings = [line for line in completed.stderr.splitlines() if "are not in 02-devices_config.csv" in line]
        prefix = "WARNING: 20 switch/UFM name(s) in the P2P are not in 02-devices_config.csv: "
        self.assertEqual(warnings, [prefix + f"EW-Core001.{DOMAIN}, EW-Leaf[001-006], EW-Leaf[008-020]"],
                         completed.stderr)
        listed = warnings[0][len(prefix):]
        for item in listed.split(", ")[1:]:
            self.assertRegex(item, RANGE_LINE)
        self.assertEqual(selected(listed, absent + [spine]), absent)

    def test_no_warning_when_every_switch_is_in_devices_config(self):
        # 原有行为（convert 只在名单非空时打印，本包不变）: zero names, no warning line
        devices = [f"EW-Leaf{index:03d}" for index in range(1, 4)]
        completed = self.run_converter(devices, devices)
        self.assertNotIn("are not in 02-devices_config.csv", completed.stderr)


if __name__ == "__main__":
    unittest.main()
