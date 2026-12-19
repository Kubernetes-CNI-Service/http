#!/usr/bin/env python3
"""v3.1.16 WT-2C (.15 CFG/HYG + .16 K1-6 Risk E + BUG-07 + WP-5 FORMAT) tests.

Covers:
1. F18 (be5429f): 90-c2 & d-hostname2mac bounded progress and default summary
   vs --verbose per-device detail, with immediate per-device [ERROR]/[WARN].
2. C208 (31df1d5): _inject_generated_vrr_global_state auto-injects
   router.vrr.state: enabled for active generated SVIs while preserving explicit
   enabled/disabled global state and skipping imported source_yaml_b64 receipts.
3. C209 (4448645): ztp-bootstrap.sh install_time_sync_helper list_routes()
   includes default VRF right after direct and deduplicates default when
   ip vrf show also lists it, keeping WT-1E MSN*/MQM*/MNV* routing intact.
4. C205 (61fbd46): docker/rsyslog-dhcp.conf escapes trailing $ as \\$ in
   all 7 ISC DHCP banner regexes without widening message filtering.
5. C225 (b310d93) + K1-6 Risk E: --require-descriptions on 90-c2 and
   d-hostname2mac, fail-closed exit 1 on missing/symlink/corrupt _with_desc
   with zero silent fallback to base, C225 stderr CLI formatting, and atomic
   sibling-directory staging + os.replace in 90-c2.
6. BUG-07: Cumulus < (5, 17) retains system.docker.state while >= (5, 17)
   (including 5.17.x, 5.18.x, 5.19.0+) removes system.docker.state.
7. WP-5 FORMAT (ND-016-006): tools.hostname_ranges.compress in 90-c2 and
   d-hostname2mac human-readable missing/skipped lists without machine-field
   compression or non-existent member invention.
8. HYG Python 3.9 floor & f90fb25 deferred-generator detector gate.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

from test_cases import test_test_case_repository as TREPO
from test_cases import test_terminal_l2_stp_generation as STP_FIXTURE
from test_cases.module_loader import load_script


ROOT = Path(__file__).resolve().parents[1]
C2_PATH = ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py"
D_PATH = ROOT / "ztp/config/cumulus/d-hostname2mac.py"
BOOTSTRAP_PATH = ROOT / "ztp/templates/ztp-bootstrap.sh"
RSYSLOG_DHCP_PATH = ROOT / "docker/rsyslog-dhcp.conf"

C2 = load_script("v3116_wt2c_90_c2", C2_PATH)
PUBLISHER = load_script("v3116_wt2c_d_publisher", D_PATH)


def _border_devices(count: int) -> dict[str, dict[str, object]]:
    devices: dict[str, dict[str, object]] = {}
    for index in range(count):
        dev = STP_FIXTURE.border_device()
        dev["hostname"] = f"EXAMPLE-BORDER{index + 1:03d}"
        devices[dev["hostname"]] = dev
    return devices


def _nvos_devices(count: int, dev_type: str = "ib") -> list[dict[str, object]]:
    return [
        {
            "hostname": f"EXAMPLE-{dev_type.upper()}{index + 1:03d}",
            "type": dev_type,
            "config_method": "ztp",
            "eth0_ip": f"192.0.2.{index + 10}",
            "eth0_pfx": "24",
            "eth0_gw": "192.0.2.1",
            "eth0_mac": f"02:00:00:01:00:{index + 1:02x}",
            "has_eth1": False,
            "eth1_ip": "",
            "eth1_pfx": "",
            "eth1_gw": "",
            "eth1_mac": "",
        }
        for index in range(count)
    ]


def _active_vrr_doc(selector: str = "vlan100") -> list[dict[str, object]]:
    return [{
        "set": {
            "interface": {
                selector: {
                    "type": "svi",
                    "ipv4": {
                        "vrr": {
                            "state": "enabled",
                            "address": {"203.0.113.254/24": {}},
                            "mac-address": "02:00:00:00:01:64",
                        },
                    },
                },
            },
            "router": {
                "bgp": {"asn": 65101},
                "evpn": {"state": "enabled"},
            },
        },
    }]


class Wt2cF18BoundedOutputTests(unittest.TestCase):
    """F18: default bounded summary vs --verbose per-device output; errors named."""

    def test_c2_eth_default_summary_vs_verbose_and_error_naming(self) -> None:
        devices = _border_devices(24)
        with tempfile.TemporaryDirectory(prefix="wt2c-f18-eth-") as tmp:
            out_dir = Path(tmp) / "generated"
            buf = io.StringIO()
            with mock.patch.object(
                C2, "load_devices",
                return_value=(STP_FIXTURE.border_globals(), devices),
            ), mock.patch.object(
                C2, "OUTPUT_DIR", str(out_dir),
            ), contextlib.redirect_stdout(buf):
                C2.generate_all()
            self.assertEqual(24, len(list(out_dir.glob("*.yaml"))))

            text = buf.getvalue()
            lines = text.splitlines()
            progress = [ln for ln in lines if ln.startswith("[PROGRESS] ETH")]
            checked = [int(ln.split("已检查 ", 1)[1].split("/", 1)[0]) for ln in progress]
            self.assertGreater(len(checked), 0)
            self.assertLessEqual(len(checked), 10)
            self.assertEqual(sorted(set(checked)), checked)
            self.assertIn("[SUMMARY] 已校验配置动作：", text)
            self.assertIn("[STP] 24 台", text)
            self.assertIn("[DOCKER] 24 台", text)
            self.assertFalse(any(
                host in ln for host in devices
                for ln in lines if "[STP]" in ln or "[DOCKER]" in ln
            ))
            self.assertIn("完成：生成 24 台", text)

            # --verbose restores per-device lines
            two_devices = _border_devices(2)
            verbose_buf = io.StringIO()
            with mock.patch.object(
                C2, "load_devices",
                return_value=(STP_FIXTURE.border_globals(), two_devices),
            ), mock.patch.object(
                C2, "OUTPUT_DIR", str(Path(tmp) / "generated_verbose"),
            ), contextlib.redirect_stdout(verbose_buf):
                C2.generate_all(verbose=True)
            verbose_text = verbose_buf.getvalue()
            for host in two_devices:
                self.assertIn(f"[STP] {host}:", verbose_text)
                self.assertIn(f"[DOCKER] {host}:", verbose_text)

            # Render failure names exact device in default mode and aborts cleanly
            failed_host = next(reversed(two_devices))
            real_render = C2.render

            def fail_one(env, global_vars, name, device_vars):
                if name == failed_host:
                    raise ValueError("synthetic render error")
                return real_render(env, global_vars, name, device_vars)

            err_out = Path(tmp) / "generated_failed"
            err_buf = io.StringIO()
            with mock.patch.object(
                C2, "load_devices",
                return_value=(STP_FIXTURE.border_globals(), two_devices),
            ), mock.patch.object(
                C2, "OUTPUT_DIR", str(err_out),
            ), mock.patch.object(
                C2, "render", side_effect=fail_one,
            ), contextlib.redirect_stdout(err_buf):
                with self.assertRaises(SystemExit) as raised:
                    C2.generate_all()
            self.assertEqual(1, raised.exception.code)
            self.assertFalse(err_out.exists())
            err_text = err_buf.getvalue()
            self.assertIn(f"[ERROR] {failed_host}: synthetic render error", err_text)
            self.assertIn("[ABORT]", err_text)
            self.assertNotIn("完成：", err_text)

    def test_c2_nvos_default_summary_vs_verbose_and_failure_naming(self) -> None:
        devices = _nvos_devices(12, "ib") + _nvos_devices(12, "nvl")
        with tempfile.TemporaryDirectory(prefix="wt2c-f18-nvos-") as tmp:
            ib_dir = Path(tmp) / "ib/20261217_120000-ib"
            nvl_dir = Path(tmp) / "nvl/20261217_120000-nvl"
            buf = io.StringIO()
            with mock.patch.object(
                C2, "_load_csv_ib", return_value=(devices, []),
            ), mock.patch.object(
                C2, "load_global", return_value={"system": {}},
            ), mock.patch.object(
                C2, "OUTPUT_IB_DIR", str(ib_dir),
            ), mock.patch.object(
                C2, "OUTPUT_NVL_DIR", str(nvl_dir),
            ), contextlib.redirect_stdout(buf):
                self.assertEqual(24, C2._generate_all_ib())
            lines = buf.getvalue().splitlines()
            progress = [ln for ln in lines if ln.startswith("[PROGRESS] NVOS")]
            self.assertGreater(len(progress), 0)
            self.assertLessEqual(len(progress), 10)
            self.assertFalse(any(ln.startswith("[OK]") for ln in lines))
            self.assertIn("完成：共生成 24 台", buf.getvalue())

            verbose_buf = io.StringIO()
            with mock.patch.object(
                C2, "_load_csv_ib", return_value=(devices[:1] + devices[12:13], []),
            ), mock.patch.object(
                C2, "load_global", return_value={"system": {}},
            ), mock.patch.object(
                C2, "OUTPUT_IB_DIR", str(ib_dir),
            ), mock.patch.object(
                C2, "OUTPUT_NVL_DIR", str(nvl_dir),
            ), contextlib.redirect_stdout(verbose_buf):
                self.assertEqual(2, C2._generate_all_ib(verbose=True))
            self.assertIn("[OK] EXAMPLE-IB001.yaml", verbose_buf.getvalue())
            self.assertIn("[OK] EXAMPLE-NVL001.yaml", verbose_buf.getvalue())

    def test_publisher_default_aggregation_spx_counters_and_verbose(self) -> None:
        doc = [{"set": {"interface": {"eth0": {"ipv4": {
            "address": {"192.0.2.70/24": {}},
            "gateway": {"192.0.2.1": {}},
        }}}}}]
        with tempfile.TemporaryDirectory(prefix="wt2c-f18-pub-") as tmp:
            root = Path(tmp)
            devices = {}
            for idx, dev_type in enumerate(("eth_spx", "eth"), start=1):
                host = f"ExampleLeaf{idx:02d}"
                mac = f"02:00:00:00:10:{idx:02x}"
                (root / f"{host}.yaml").write_text(
                    yaml.safe_dump(doc), encoding="utf-8",
                )
                devices[host.casefold()] = {
                    "hostname": host,
                    "dev_type": dev_type,
                    "eth0_mac": mac,
                    "eth1_mac": "",
                    "eth0_ip_cidr": "192.0.2.70/24",
                    "eth0_gw": "192.0.2.1",
                }
            # Pre-plant stale .spx marker on non-SPX device #2 to verify spx_removed
            (root / "020000001002.spx").write_text("spx stale\n", encoding="utf-8")

            first = io.StringIO()
            with mock.patch.object(PUBLISHER, "_VERBOSE", False, create=True), \
                    contextlib.redirect_stdout(first):
                ok, counters, _ = PUBLISHER._process_yaml_files(
                    str(root), devices, {"eth", "eth_spx"},
                )
                PUBLISHER._print_process_summary(counters)
            self.assertTrue(ok)
            self.assertEqual(2, counters["linked"])
            self.assertEqual(1, counters["spx_written"])
            self.assertEqual(1, counters["spx_removed"])
            first_out = first.getvalue()
            self.assertNotIn("[LINK]", first_out)
            self.assertNotIn("[SPX]", first_out)
            self.assertNotIn("[CLEAN]", first_out)
            self.assertIn("候选链接检查：创建 2 个链接", first_out)
            self.assertIn("SPX 标记创建/更新 1 个", first_out)
            self.assertIn("过期标记清理 1 个", first_out)

            # Wrong symlink target warning is STILL printed immediately in default mode
            bad_link = root / "020000001001.yaml"
            bad_link.unlink()
            bad_link.symlink_to("wrong-target.yaml")
            warn_buf = io.StringIO()
            with mock.patch.object(PUBLISHER, "_VERBOSE", False, create=True), \
                    contextlib.redirect_stdout(warn_buf):
                ok2, counters2, _ = PUBLISHER._process_yaml_files(
                    str(root), devices, {"eth", "eth_spx"},
                )
            self.assertFalse(ok2)
            self.assertEqual(1, counters2["warned"])
            self.assertIn("[WARN] 020000001001.yaml", warn_buf.getvalue())

            # Clean re-run creates symlink and .spx marker without per-device stdout noise;
            # retired -v / --verbose flags fail closed with exit code 2.
            bad_link.unlink()
            (root / "020000001001.spx").unlink()
            clean_buf = io.StringIO()
            with contextlib.redirect_stdout(clean_buf):
                ok3, counters3, _ = PUBLISHER._process_yaml_files(
                    str(root), devices, {"eth", "eth_spx"},
                )
            self.assertTrue(ok3)
            self.assertEqual(1, counters3["linked"])
            self.assertEqual(1, counters3["spx_written"])
            self.assertEqual("ExampleLeaf01.yaml", os.readlink(root / "020000001001.yaml"))
            self.assertEqual(
                "eth_spx ExampleLeaf01\n",
                (root / "020000001001.spx").read_text(encoding="utf-8"),
            )
            self.assertEqual("", clean_buf.getvalue())
            for retired_flag in ("-v", "--verbose"):
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf), self.assertRaises(SystemExit) as ret_exc:
                    PUBLISHER.main([retired_flag])
                self.assertEqual(2, ret_exc.exception.code)
                self.assertIn("已退役", err_buf.getvalue())


class Wt2cC208GeneratedVrrGlobalStateTests(unittest.TestCase):
    """C208: active generated SVI VRR injects router.vrr.state: enabled safely."""

    def test_active_svi_injects_global_vrr_state_and_preserves_explicit_or_disabled(self) -> None:
        for selector in ("vlan100", "vlan100-102", "vlan100,102", "customer-svi"):
            with self.subTest(selector=selector):
                doc = _active_vrr_doc(selector)
                expected = copy.deepcopy(doc)
                expected[0]["set"]["router"]["vrr"] = {"state": "enabled"}
                self.assertTrue(C2._inject_generated_vrr_global_state(doc))
                self.assertEqual(expected, doc)
                self.assertFalse(C2._inject_generated_vrr_global_state(doc))

        # vlan selector without explicit type: svi
        implicit_svi = _active_vrr_doc("vlan100-102")[0]
        del implicit_svi["set"]["interface"]["vlan100-102"]["type"]
        self.assertTrue(C2._inject_generated_vrr_global_state(implicit_svi))
        self.assertEqual({"state": "enabled"}, implicit_svi["set"]["router"]["vrr"])

        # Explicit user router.vrr.state ("disabled" or "enabled") is NEVER overridden
        for explicit_state in ("disabled", "enabled"):
            doc = _active_vrr_doc()
            doc[0]["set"]["router"]["vrr"] = {"state": explicit_state}
            before = copy.deepcopy(doc)
            self.assertFalse(C2._inject_generated_vrr_global_state(doc))
            self.assertEqual(before, doc)

        # Disabled or empty interface VRR or non-SVI does not inject
        for iface_vrr in (None, {}, {"state": "disabled"}):
            doc = _active_vrr_doc()
            doc[0]["set"]["interface"]["vlan100"]["ipv4"]["vrr"] = iface_vrr
            before = copy.deepcopy(doc)
            self.assertFalse(C2._inject_generated_vrr_global_state(doc))
            self.assertEqual(before, doc)

        # Multi-set without declared router.vrr.state fails closed without mutation
        multi = _active_vrr_doc() + [{"set": {"system": {"hostname": "Multi01"}}}]
        multi_before = copy.deepcopy(multi)
        with self.assertRaisesRegex(ValueError, "VRR.*set"):
            C2._inject_generated_vrr_global_state(multi)
        self.assertEqual(multi_before, multi)

    def test_generate_all_reserializes_vrr_and_skips_imported_source_yaml_receipt(self) -> None:
        doc = _active_vrr_doc()
        raw_yaml = yaml.safe_dump(doc, sort_keys=False)
        gen_dev = {
            "template": "oobofoob-leaf",
            "hostname": "VRR-GEN01",
            "_project_schema_version": 1,
        }
        with tempfile.TemporaryDirectory(prefix="wt2c-c208-") as tmp:
            out_gen = Path(tmp) / "gen_out"
            buf = io.StringIO()
            with mock.patch.object(
                C2, "load_devices",
                return_value=({"version": "5.16.4"}, {"VRR-GEN01": gen_dev}),
            ), mock.patch.object(
                C2, "render", return_value=raw_yaml,
            ), mock.patch.object(
                C2, "OUTPUT_DIR", str(out_gen),
            ), contextlib.redirect_stdout(buf):
                C2.generate_all()
            saved = yaml.safe_load((out_gen / "VRR-GEN01.yaml").read_bytes())
            self.assertEqual("enabled", saved[0]["set"]["router"]["vrr"]["state"])
            self.assertIn("[VRR] 1 台", buf.getvalue())

            # Imported source_yaml_b64 receipt must NOT be mutated
            imported_doc = _active_vrr_doc() + [{"set": {"system": {"hostname": "IMP-VRR01"}}}]
            imported_bytes = yaml.safe_dump(imported_doc, sort_keys=False).encode("utf-8")
            imp_dev = {
                "template": "source-receipt",
                "hostname": "IMP-VRR01",
                "_project_schema_version": 2,
                "source_yaml_b64": base64.b64encode(imported_bytes).decode("ascii"),
                "source_yaml_sha256": hashlib.sha256(imported_bytes).hexdigest(),
            }
            out_imp = Path(tmp) / "imp_out"
            with mock.patch.object(
                C2, "load_devices",
                return_value=({}, {"IMP-VRR01": imp_dev}),
            ), mock.patch.object(
                C2, "OUTPUT_DIR", str(out_imp),
            ), contextlib.redirect_stdout(io.StringIO()):
                C2.generate_all()
            self.assertEqual(imported_bytes, (out_imp / "IMP-VRR01.yaml").read_bytes())


class Wt2cC209AndC205ShellRsyslogTests(unittest.TestCase):
    """C209 ztp-bootstrap.sh list_routes() default VRF dedup & C205 rsyslog \\$."""

    def test_c209_bootstrap_time_helper_includes_default_vrf_once_and_preserves_wt1e(self) -> None:
        text = BOOTSTRAP_PATH.read_text(encoding="utf-8")
        # WT-1E MSN*/MQM*/MNV* model prefixes must remain intact
        self.assertIn("MSN*", text)
        self.assertIn("MQM*", text)
        self.assertIn("MNV*", text)

        match = re.search(
            r"list_routes\(\)\s*\{\n(.*?)\n\}",
            text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match, "list_routes() not found in ztp-bootstrap.sh")
        # Render heredoc-escaped \$ back to runtime shell script just as cat <<EOF does
        rendered_fn = "list_routes() {\n" + match.group(1).replace("\\$", "$") + "\n}\n"

        with tempfile.TemporaryDirectory(prefix="wt2c-c209-") as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            fake_ip = bin_dir / "ip"

            # Case A: standard Linux `ip vrf show` omits `default`, lists `mgmt`
            fake_ip.write_text(
                "#!/bin/sh\n"
                "printf 'Name              Table\\n-----------------------\\nmgmt              1001\\n'\n",
                encoding="utf-8",
            )
            fake_ip.chmod(0o755)
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
            res_a = subprocess.run(
                ["/bin/sh", "-c", rendered_fn + "list_routes\n"],
                env=env, capture_output=True, text=True, check=True, timeout=10,
            )
            self.assertEqual(["direct", "default", "mgmt"], res_a.stdout.splitlines())

            # Case B: `ip vrf show` explicitly outputs `default` as well -> deduplicated!
            fake_ip.write_text(
                "#!/bin/sh\n"
                "printf 'Name              Table\\n-----------------------\\ndefault           254\\nmgmt              1001\\noob               1002\\n'\n",
                encoding="utf-8",
            )
            res_b = subprocess.run(
                ["/bin/sh", "-c", rendered_fn + "list_routes\n"],
                env=env, capture_output=True, text=True, check=True, timeout=10,
            )
            self.assertEqual(["direct", "default", "mgmt", "oob"], res_b.stdout.splitlines())
            self.assertEqual(1, res_b.stdout.splitlines().count("default"))

    def test_c205_rsyslog_dhcp_conf_escapes_trailing_dollar_without_widening_filter(self) -> None:
        content = RSYSLOG_DHCP_PATH.read_text(encoding="utf-8")
        raw_literals = re.findall(r're_match\(\$msg,\s*"([^"]+)"\)', content)
        self.assertEqual(7, len(raw_literals))
        for raw in raw_literals:
            self.assertTrue(
                raw.endswith(r"\$"),
                f"RainerScript regex anchor must escape trailing $ as \\$: {raw!r}",
            )
            self.assertFalse(raw.endswith(r"\\$"))

        # Unescape RainerScript string literal (\\ -> \, \$ -> $) into POSIX ERE
        compiled = [
            re.compile(raw.replace(r"\$", "$").replace(r"\\", "\\"))
            for raw in raw_literals
        ]
        matching_banners = (
            " Internet Systems Consortium DHCP Server 4.4.3-P1",
            " Copyright 2004-2022 Internet Systems Consortium.",
            " All rights reserved.",
            " For info, please visit https://www.isc.org/software/dhcp/",
            " Config file: /etc/dhcp/dhcpd.conf",
            " Database file: /var/lib/dhcp/dhcpd.leases",
            " PID file: /var/run/dhcpd.pid",
        )
        for banner in matching_banners:
            self.assertTrue(
                any(rx.search(banner) for rx in compiled),
                f"Expected DHCP startup banner to match: {banner!r}",
            )
        non_banners = (
            " DHCPDISCOVER from 02:00:00:00:00:10 via eth0",
            " DHCPACK on 192.0.2.10 to 02:00:00:00:00:10 via eth0",
            " Config file: /etc/dhcp/dhcpd.conf extra-unexpected-tail",
            " All rights reserved. trailing",
        )
        for operational in non_banners:
            self.assertFalse(
                any(rx.search(operational) for rx in compiled),
                f"Operational/non-banner message must NOT be filtered: {operational!r}",
            )


class Wt2cC225AndRiskEFailClosedWorkflowTests(unittest.TestCase):
    """C225 + K1-6 Risk E: fail-closed _with_desc, --require-descriptions, atomic os.replace."""

    @staticmethod
    def _build_cumulus_tree(root: Path) -> dict[str, Path]:
        service = root / "ztp/config/cumulus"
        template = service / "template"
        p2p_in = template / "P2P"
        p2p_out = p2p_in / "output-p2p"
        out_root = template / "99-output"
        p2p_out.mkdir(parents=True)
        out_root.mkdir(parents=True)

        # Symlink tools/, ztp/tools/, and 03-templates-j2 for real CLI runs
        (root / "tools").symlink_to(ROOT / "tools", target_is_directory=True)
        (root / "ztp/tools").symlink_to(ROOT / "ztp/tools", target_is_directory=True)
        (template / "03-templates-j2").symlink_to(
            ROOT / "ztp/config/cumulus/template/03-templates-j2",
            target_is_directory=True,
        )
        for def_path in (ROOT / "ztp/config/cumulus").glob("default*.yaml"):
            shutil.copy2(def_path, service / def_path.name)
        global_file = template / "01-global.yaml"
        global_file.write_text(
            "schema_version: 1\n"
            "common:\n"
            "  switch:\n"
            "    system:\n"
            "      dns:\n"
            "        server:\n"
            "        - 192.0.2.53\n"
            "      ntp:\n"
            "        server:\n"
            "        - 192.0.2.123\n"
            "      date-time:\n"
            "        timezone: Etc/UTC\n"
            "switches:\n"
            "- eth:\n"
            "    version: 5.18.1\n",
            encoding="utf-8",
        )
        csv_file = template / "02-devices_config.csv"
        header = (
            "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
            "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
            "vrf_default", "vlan_id", "svi_ip", "netmask", "vrr_ip", "vrr_mac",
            "vlan_ports",
            "bgp_asn", "bgp_ports", "bond_ports", "bond_type", "bond_mac",
            "peerlink_ports", "vrl",
            "evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay",
            "evpn_l2vni", "evpn_l2vlan", "svi_ip", "netmask", "vrr_ip",
            "vrr_mac", "vlan_ports",
        )
        rows = [
            (
                host, "eth", "oobofoob-leaf", f"192.0.2.{index}", "24",
                "192.0.2.1", f"02:00:00:00:70:{index:02x}", "NA", "NA", "NA", "NA",
                f"198.51.100.{index}", "default", "100", f"203.0.113.{index}",
                "24", "203.0.113.254", "02:00:00:00:71:64", "swp1",
                "NA", "NA", "NA", "NA", "NA", "NA", "false",
                "NA", "NA", "NA", "NA", "NA", "NA", "NA", "NA", "NA", "NA", "NA",
            )
            for host, index in (("Leaf01", 10), ("Leaf02", 11))
        ]
        with csv_file.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(header)
            writer.writerows(rows)

        old_rel = out_root / "accepted-old"
        old_rel.mkdir()
        (old_rel / "sentinel.yaml").write_bytes(b"accepted old release\n")
        (out_root / "latest").symlink_to("accepted-old")
        (service / "latest_yaml").symlink_to("template/99-output/latest")

        return {
            "service": service,
            "template": template,
            "p2p_in": p2p_in,
            "p2p_out": p2p_out,
            "out_root": out_root,
            "global_file": global_file,
            "csv_file": csv_file,
            "old_rel": old_rel,
        }

    def test_c2_require_descriptions_fails_closed_without_dot_while_default_stays_compatible(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2c-riske-c2-") as tmp:
            paths = self._build_cumulus_tree(Path(tmp))
            # Copy 90-c2 into isolated cumulus/template/ so SCRIPT_DIR resolves locally
            local_c2 = paths["template"] / "90-c2-generate_configs.py"
            shutil.copy2(C2_PATH, local_c2)
            shutil.copy2(D_PATH, paths["service"] / "d-hostname2mac.py")

            # 1) --require-descriptions with NO *-lldpq.dot MUST exit 1 (fail-closed)
            fail_res = subprocess.run(
                [
                    sys.executable, "-B", str(local_c2),
                    "--branch", "eth", "-y", "--deployment-scope", "prod",
                    "--require-descriptions",
                ],
                cwd=paths["template"],
                capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(1, fail_res.returncode, fail_res.stdout + fail_res.stderr)
            combined_fail = fail_res.stdout + fail_res.stderr
            self.assertRegex(combined_fail, r"\[(?:ERROR|ABORT)\]")
            self.assertNotIn("后续操作步骤", combined_fail)
            self.assertEqual([], list(paths["out_root"].glob("*_with_desc")))

            # Clean any base timestamp dir produced before description step
            for item in paths["out_root"].glob("20*"):
                if item.is_dir() and not item.is_symlink():
                    shutil.rmtree(item)

            # 2) Without --require-descriptions, missing DOT stays compatible (exit 0)
            compat_res = subprocess.run(
                [
                    sys.executable, "-B", str(local_c2),
                    "--branch", "eth", "-y", "--deployment-scope", "prod",
                ],
                cwd=paths["template"],
                capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(0, compat_res.returncode, compat_res.stdout + compat_res.stderr)

    def test_d_hostname2mac_c225_and_risk_e_refuse_missing_or_symlink_with_desc_without_base_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2c-riske-d-") as tmp:
            paths = self._build_cumulus_tree(Path(tmp))
            local_c2 = paths["template"] / "90-c2-generate_configs.py"
            local_d = paths["service"] / "d-hostname2mac.py"
            shutil.copy2(C2_PATH, local_c2)
            shutil.copy2(D_PATH, local_d)

            # Run real 90-c2 with --skip-descriptions to get a valid unpatched base dir
            gen_res = subprocess.run(
                [
                    sys.executable, "-B", str(local_c2),
                    "--branch", "eth", "-y", "--deployment-scope", "prod",
                    "--skip-descriptions",
                ],
                cwd=paths["template"],
                capture_output=True, text=True, check=True, timeout=30,
            )
            base_dirs = [
                p for p in paths["out_root"].glob("20*")
                if p.is_dir() and not p.name.endswith(("_with_desc", "_air", "_combine"))
            ]
            self.assertEqual(1, len(base_dirs), gen_res.stdout)
            base_dir = base_dirs[0]
            patched_dir = paths["out_root"] / f"{base_dir.name}_with_desc"
            self.assertFalse(patched_dir.exists())

            # Subcase A: --require-descriptions with base_dir when _with_desc is missing -> exit 1 on stderr, NO base fallback!
            res_req = subprocess.run(
                [
                    sys.executable, "-B", str(local_d),
                    "-y", "--deployment-scope", "prod", "--switch", "eth",
                    "--require-descriptions", str(base_dir),
                ],
                cwd=paths["service"],
                capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(1, res_req.returncode, res_req.stdout + res_req.stderr)
            self.assertIn("[ERROR] Cumulus 发布输入无法安全选择：", res_req.stderr)
            self.assertNotIn("Traceback", res_req.stdout + res_req.stderr)
            self.assertEqual("accepted-old", os.readlink(paths["out_root"] / "latest"))
            self.assertFalse((paths["out_root"] / f"{base_dir.name}_combine").exists())

            # Subcase B: explicit <ts>_with_desc CLI argument when _with_desc is missing -> exit 1 on stderr, NO base fallback!
            res_explicit = subprocess.run(
                [
                    sys.executable, "-B", str(local_d),
                    "-y", "--deployment-scope", "prod", "--switch", "eth",
                    str(patched_dir),
                ],
                cwd=paths["service"],
                capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(1, res_explicit.returncode, res_explicit.stdout + res_explicit.stderr)
            self.assertIn("[ERROR] Cumulus 发布输入无法安全选择：", res_explicit.stderr)
            self.assertNotIn("Traceback", res_explicit.stdout + res_explicit.stderr)
            self.assertEqual("accepted-old", os.readlink(paths["out_root"] / "latest"))

            # Subcase C: _with_desc is a symlink to a real directory -> MUST reject even without --require-descriptions!
            decoy = Path(tmp) / "outside-decoy"
            shutil.copytree(base_dir, decoy)
            patched_dir.symlink_to(decoy, target_is_directory=True)
            res_symlink = subprocess.run(
                [
                    sys.executable, "-B", str(local_d),
                    "-y", "--deployment-scope", "prod", "--switch", "eth",
                    str(base_dir),
                ],
                cwd=paths["service"],
                capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(1, res_symlink.returncode, res_symlink.stdout + res_symlink.stderr)
            self.assertIn("[ERROR] Cumulus 发布输入无法安全选择：", res_symlink.stderr)
            self.assertEqual("accepted-old", os.readlink(paths["out_root"] / "latest"))
            patched_dir.unlink()

            # Subcase D: unexpected RuntimeError is NOT disguised as _CumulusSelectionError
            with mock.patch.object(
                PUBLISHER, "_preferred_cumulus_contexts",
                side_effect=RuntimeError("unexpected internal defect"),
            ), mock.patch.object(
                PUBLISHER.sys, "argv",
                [str(local_d), "-y", "--csv", str(paths["csv_file"]), str(base_dir)],
            ), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(RuntimeError):
                    PUBLISHER.main()

            # Subcase E: real DOT -> 90-c2 --require-descriptions -> d-hostname2mac --require-descriptions succeeds end-to-end (including C208 VRR state)!
            shutil.rmtree(base_dir)
            dot_file = paths["p2p_out"] / "topo-lldpq.dot"
            dot_file.write_text(
                'graph "topo" {\n"Leaf01":"swp1" -- "Peer01":"swp1"\n}\n',
                encoding="utf-8",
            )
            ok_c2 = subprocess.run(
                [
                    sys.executable, "-B", str(local_c2),
                    "--branch", "eth", "-y", "--deployment-scope", "prod",
                    "--require-descriptions",
                ],
                cwd=paths["template"],
                capture_output=True, text=True, check=True, timeout=30,
            )
            new_patched = list(paths["out_root"].glob("*_with_desc"))
            self.assertEqual(1, len(new_patched), ok_c2.stdout)
            new_base = paths["out_root"] / new_patched[0].name[:-len("_with_desc")]

            ok_d = subprocess.run(
                [
                    sys.executable, "-B", str(local_d),
                    "-y", "--deployment-scope", "prod", "--switch", "eth",
                    "--require-descriptions", str(new_base),
                ],
                cwd=paths["service"],
                capture_output=True, text=True, check=True, timeout=30,
            )
            published = (paths["service"] / "latest_yaml").resolve(strict=True)
            self.assertEqual(f"{new_base.name}_combine", published.name, ok_d.stdout)
            leaf_doc = yaml.safe_load((published / "Leaf01.yaml").read_text(encoding="utf-8"))
            self.assertEqual(
                "To:----Peer01-----swp1",
                leaf_doc[0]["set"]["interface"]["swp1"]["description"],
            )
            # C208 end-to-end check on oobofoob-leaf: router.vrr.state auto-injected and bound in release-manifest.json
            self.assertEqual("enabled", leaf_doc[0]["set"]["router"]["vrr"]["state"])
            rel_manifest = json.loads((published / "release-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(
                hashlib.sha256((published / "Leaf01.yaml").read_bytes()).hexdigest(),
                rel_manifest["devices"][0]["config_sha256"],
            )

    def test_c2_generate_all_and_prompt_air_configs_publish_atomically_via_os_replace(self) -> None:
        devices = _border_devices(1)
        with tempfile.TemporaryDirectory(prefix="wt2c-atomic-") as tmp:
            root = Path(tmp)
            out_dir = root / "20261217_150000"
            out_dir.mkdir()
            old_sentinel = out_dir / "prior-accepted.yaml"
            old_sentinel.write_bytes(b"prior accepted bytes\n")
            prior_ino = old_sentinel.stat().st_ino

            real_replace = os.replace
            failed = {"triggered": False}

            def fail_dest_replace(src, dst):
                if os.fspath(dst) == os.fspath(out_dir) and not failed["triggered"]:
                    failed["triggered"] = True
                    raise OSError("simulated final os.replace failure")
                return real_replace(src, dst)

            with mock.patch.object(
                C2, "load_devices",
                return_value=(STP_FIXTURE.border_globals(), devices),
            ), mock.patch.object(
                C2, "OUTPUT_DIR", str(out_dir),
            ), mock.patch.object(
                C2.os, "replace", side_effect=fail_dest_replace,
            ), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(OSError):
                    C2.generate_all()

            # Prior directory and inode must be restored intact on replace failure!
            self.assertTrue(failed["triggered"])
            self.assertTrue(old_sentinel.is_file())
            self.assertEqual(b"prior accepted bytes\n", old_sentinel.read_bytes())
            self.assertEqual(prior_ino, old_sentinel.stat().st_ino)

            # prompt_air_configs also replaces _air atomically and preserves prior _air on failure
            p2p_out = root / "P2P/output-p2p"
            p2p_out.mkdir(parents=True)
            air_dot = p2p_out / "topo-air.dot"
            air_dot.write_text(
                'graph "air" {\n'
                '  "AIR-Leaf01" [mgmt_ip="192.0.2.201"]\n'
                '  "AIR-Leaf01":"swp1" -- "AIR-Spine01":"swp1"\n'
                '}\n',
                encoding="utf-8",
            )
            air_src = root / "20261217_150001"
            air_src.mkdir()
            (air_src / "Leaf01.yaml").write_text(
                "- set:\n"
                "    interface:\n"
                "      eth0:\n"
                "        ipv4:\n"
                "          address:\n"
                "            192.0.2.10/24: {}\n"
                "          gateway:\n"
                "            192.0.2.1: {}\n"
                "        type: eth\n"
                "      swp1:\n"
                "        type: swp\n"
                "    system:\n"
                "      hostname: Leaf01\n",
                encoding="utf-8",
            )

            air_dir = Path(f"{air_src}_air")
            air_dir.mkdir()
            air_sentinel = air_dir / "prior-air.yaml"
            air_sentinel.write_bytes(b"prior air bytes\n")
            air_prior_ino = air_sentinel.stat().st_ino

            air_failed = {"triggered": False}

            def fail_air_replace(src, dst):
                if os.fspath(dst) == os.fspath(air_dir) and not air_failed["triggered"]:
                    air_failed["triggered"] = True
                    raise OSError("simulated air os.replace failure")
                return real_replace(src, dst)

            with mock.patch.multiple(
                C2,
                _AUTO_YES=True,
                P2P_INPUT_DIR=str(root / "P2P"),
                P2P_OUTPUT_DIR=str(p2p_out),
            ), mock.patch.object(
                C2.os, "replace", side_effect=fail_air_replace,
            ), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(OSError):
                    C2.prompt_air_configs(str(air_src))

            self.assertTrue(air_failed["triggered"])
            self.assertTrue(air_sentinel.is_file())
            self.assertEqual(b"prior air bytes\n", air_sentinel.read_bytes())
            self.assertEqual(air_prior_ino, air_sentinel.stat().st_ino)


class Wt2cBug07FormatAndHygTests(unittest.TestCase):
    """BUG-07 Cumulus < (5, 17), WP-5 FORMAT compress(), and HYG f90fb25."""

    def test_bug07_cumulus_docker_state_threshold_at_5_17(self) -> None:
        for kept_version in ("5.15.0", "5.16.4", "", None):
            doc = [{"set": {"system": {"docker": {"state": "enabled", "vrf": "mgmt"}}}}]
            self.assertFalse(
                C2._normalize_management_docker_config(doc, cumulus_version=kept_version),
                kept_version,
            )
            self.assertEqual(
                {"state": "enabled", "vrf": "mgmt"},
                doc[0]["set"]["system"]["docker"],
            )

        for stripped_version in ("5.17.0", "5.17.3", "5.18.0", "5.18.1", "5.19.0", "5.20.1", "6.0.0"):
            doc = [{"set": {"system": {"docker": {"state": "enabled", "vrf": "mgmt"}}}}]
            self.assertTrue(
                C2._normalize_management_docker_config(doc, cumulus_version=stripped_version),
                stripped_version,
            )
            self.assertEqual({"vrf": "mgmt"}, doc[0]["set"]["system"]["docker"])

    def test_wp5_format_compress_in_c2_and_d_preserves_gaps_and_machine_fields(self) -> None:
        # 1) d-hostname2mac::missing_expected_hosts_text default (limit=None) compresses >10 hosts without truncation
        missing_15 = [
            *(f"EXAMPLE-Leaf{idx:03d}" for idx in range(1, 13)),
            "EXAMPLE-Leaf014",
            "EXAMPLE-Leaf10",
            "EXAMPLE-Spine01",
        ]
        rendered = PUBLISHER.missing_expected_hosts_text(missing_15)
        self.assertIn("以下 15 台", rendered)
        self.assertIn("  EXAMPLE-Leaf[001-012].yaml", rendered)
        self.assertIn("  EXAMPLE-Leaf014.yaml", rendered)
        self.assertIn("  EXAMPLE-Leaf10.yaml", rendered)
        self.assertIn("  EXAMPLE-Spine01.yaml", rendered)
        self.assertNotIn("013", rendered)
        self.assertNotIn("more)", rendered)

        # Explicit limit=10 stays backward-compatible for callers requesting numeric cap
        capped = PUBLISHER.missing_expected_hosts_text(
            [f"EXAMPLE-Leaf{idx:04d}" for idx in range(15)], limit=10,
        )
        self.assertIn("(+5 more)", capped)

        # 2) 90-c2::select_cumulus_generation_devices compresses missing AIR sources
        with self.assertRaises(ValueError) as air_err:
            C2.select_cumulus_generation_devices(
                {},
                deployment_scope="air",
                air_source_hostnames=["leaf001", "leaf002", "leaf003", "leaf005", "leaf010"],
            )
        msg = str(air_err.exception)
        self.assertIn("leaf[001-003]", msg)
        self.assertIn("leaf005", msg)
        self.assertIn("leaf010", msg)
        self.assertNotIn("leaf004", msg)

        # 3) 90-c2::_build_patch_descriptions compresses >2 absent hosts & no_desc_skipped 1G hosts
        with tempfile.TemporaryDirectory(prefix="wt2c-format-") as tmp:
            root = Path(tmp)
            p2p_in = root / "P2P"
            p2p_out = p2p_in / "output-p2p"
            p2p_out.mkdir(parents=True)
            csv_file = root / "02-devices_config.csv"
            hosts = ["tor01", "tor02", "tor03", "tor05"]
            csv_file.write_text(
                "hostname,type\n" + "".join(f"{h},eth\n" for h in hosts),
                encoding="utf-8",
            )
            src_dir = root / "src"
            src_dir.mkdir()
            for h in hosts:
                (src_dir / f"{h}.yaml").write_text(
                    f"- set:\n    interface:\n      swp1:\n        type: swp\n      swp49:\n        type: swp\n    system:\n      hostname: {h}\n",
                    encoding="utf-8",
                )
            dot_file = p2p_out / "topo-lldpq.dot"
            # Give tor01..tor03,tor05 swp49 links so they are in DOT, leaving swp1 (1G access) in no_desc_skipped;
            # also add absent001, absent002, absent003, absent005 in CSV to test >2 absent compression!
            with csv_file.open("a", encoding="utf-8") as stream:
                for ah in ("absent001", "absent002", "absent003", "absent005"):
                    stream.write(f"{ah},eth\n")
            dot_file.write_text(
                'graph "t" {\n'
                + "".join(f'"{h}":"swp49" -- "spine01":"swp{i}"\n' for i, h in enumerate(hosts, 1))
                + "}\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with mock.patch.multiple(
                C2,
                _CSV_FILE=str(csv_file),
                P2P_INPUT_DIR=str(p2p_in),
                P2P_OUTPUT_DIR=str(p2p_out),
            ), contextlib.redirect_stdout(buf):
                C2._run_patch_descriptions(str(dot_file), str(src_dir))
            report = buf.getvalue()
            self.assertIn("  absent[001-003]\n", report)
            self.assertIn("  absent005\n", report)
            self.assertNotIn("absent004", report)
            self.assertIn("  tor[01-03]\n", report)
            self.assertIn("  tor05\n", report)

            # 4) 90-c2::prompt_air_configs compresses not_in_dot
            air_dot = p2p_out / "topo-air.dot"
            air_dot.write_text(
                'graph "air" {\n  "AIR-tor05" [mgmt_ip="192.0.2.205"]\n  "AIR-tor05":"swp49" -- "AIR-spine01":"swp4"\n}\n',
                encoding="utf-8",
            )
            air_buf = io.StringIO()
            with mock.patch.multiple(
                C2,
                _AUTO_YES=True,
                P2P_INPUT_DIR=str(p2p_in),
                P2P_OUTPUT_DIR=str(p2p_out),
            ), contextlib.redirect_stdout(air_buf):
                C2.prompt_air_configs(str(src_dir))
            self.assertIn("  tor[01-03]\n", air_buf.getvalue())

            # 5) 90-c2::generate_air_hostname_configs compresses missing_inventory
            air_csv = root / "air-missing.csv"
            air_csv.write_text(
                "hostname,type,template\n"
                "AIR-Leaf01,air,leaf\n"
                "AIR-Leaf02,air,leaf\n"
                "AIR-Leaf03,air,leaf\n"
                "AIR-Leaf05,air,leaf\n",
                encoding="utf-8",
            )
            (p2p_out / "p2p-air.json").write_text(
                json.dumps({"content": {"nodes": {}, "links": []}}),
                encoding="utf-8",
            )
            with mock.patch.multiple(
                C2,
                _CSV_FILE=str(air_csv),
                P2P_INPUT_DIR=str(p2p_in),
                P2P_OUTPUT_DIR=str(p2p_out),
            ):
                with self.assertRaises(ValueError) as inv_err:
                    C2.generate_air_hostname_configs(str(src_dir), str(root / "air_out"))
            self.assertIn("AIR-Leaf[01-03], AIR-Leaf05", str(inv_err.exception))

    def test_hyg_f90fb25_deferred_generator_and_39_api_floor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2c-hyg-") as tmp:
            sample = Path(tmp) / "deferred_gen_sample.py"
            sample.write_text(
                "import ast, unittest\n"
                "NEWER = 'match x:\\n    case 1:\\n        pass\\n'\n"
                "class C(unittest.TestCase):\n"
                "    def test_gen(self):\n"
                "        with self.assertRaises(SyntaxError):\n"
                "            g = (ast.parse(NEWER) for _ in range(1))\n"
                "        list(g)\n"
                "    def test_listcomp(self):\n"
                "        with self.assertRaises(SyntaxError):\n"
                "            [ast.parse(NEWER) for _ in range(1)]\n",
                encoding="utf-8",
            )
            self.assertEqual(
                ["deferred_gen_sample.py:6"],
                TREPO.ungated_literal_sources_beyond_formal_grammar([sample]),
            )
            api_sample = Path(tmp) / "newer_api_sample.py"
            api_sample.write_text(
                "class C:\n    def f(self):\n        self.enterContext(None)\n",
                encoding="utf-8",
            )
            self.assertEqual(
                ["newer_api_sample.py:3:enterContext"],
                TREPO.newer_unittest_api_uses([api_sample]),
            )

    def test_mutation_flip_catches_bug07_and_risk_e_regressions(self) -> None:
        # 1) Mutate BUG-07 back to old `not in {(5, 17), (5, 18)}` -> must fail on 5.19.0
        c2_src = C2_PATH.read_text(encoding="utf-8")
        self.assertIn("< (5, 17):", c2_src)
        mutated_c2 = c2_src.replace("< (5, 17):", "not in {(5, 17), (5, 18)}:", 1)
        self.assertNotEqual(c2_src, mutated_c2)
        with tempfile.TemporaryDirectory(prefix="wt2c-mut-") as tmp:
            root = Path(tmp)
            (root / "tools").symlink_to(ROOT / "tools", target_is_directory=True)
            (root / "ztp/tools").parent.mkdir(parents=True)
            (root / "ztp/tools").symlink_to(ROOT / "ztp/tools", target_is_directory=True)
            mut_c2_path = root / "ztp/config/cumulus/template/90-c2-generate_configs.py"
            mut_c2_path.parent.mkdir(parents=True)
            mut_c2_path.write_text(mutated_c2, encoding="utf-8")
            mut_mod = load_script("v3116_wt2c_mut_c2", mut_c2_path)
            doc_519 = [{"set": {"system": {"docker": {"state": "enabled", "vrf": "mgmt"}}}}]
            self.assertFalse(
                mut_mod._normalize_management_docker_config(doc_519, cumulus_version="5.19.0"),
            )
            # Whereas real C2 flips to True and removes docker.state!
            real_doc_519 = [{"set": {"system": {"docker": {"state": "enabled", "vrf": "mgmt"}}}}]
            self.assertTrue(
                C2._normalize_management_docker_config(real_doc_519, cumulus_version="5.19.0"),
            )

        # 2) Mutate Risk E in d-hostname2mac back to `os.path.isdir(patched_path) else base_path` -> silently returns base_path
        with tempfile.TemporaryDirectory(prefix="wt2c-mut-d-") as tmp:
            out_root = Path(tmp) / "99-output"
            base = out_root / "20261217_160000"
            base.mkdir(parents=True)
            ctx = PUBLISHER._cumulus_dir_context(str(base))
            with self.assertRaisesRegex(ValueError, "描述补丁"):
                PUBLISHER._preferred_cumulus_contexts([ctx], require_descriptions=True)


class Wt2cFb2SplitterDotOwnershipAndDupHostnameTests(unittest.TestCase):
    """FB2-02 (codex-feedback2 N2) 1-to-1 splitter/DOT ownership & [t196u] global duplicate hostname."""

    @staticmethod
    def _setup_n2_case(
        root: Path,
        csv_hosts: list[str],
        source_device: str,
        *,
        alias_rows: list[tuple[str, str]] | None = None,
        include_dot_link: bool = True,
        include_empty_intent: bool = True,
    ) -> dict[str, Path]:
        p2p_in = root / "P2P"
        p2p_out = p2p_in / "output-p2p"
        p2p_out.mkdir(parents=True)

        csv_file = root / "02-devices_config.csv"
        csv_file.write_text(
            "hostname,type\n" + "".join(f"{host},eth\n" for host in csv_hosts),
            encoding="utf-8",
        )
        if alias_rows is not None:
            alias_file = root / "04-device-aliases.csv"
            with alias_file.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow(("P2P Device Name", "Alias"))
                writer.writerows(alias_rows)

        src_dir = root / "20261217_170000"
        src_dir.mkdir()
        for host in csv_hosts:
            (src_dir / f"{host}.yaml").write_text(
                "- set:\n"
                "    interface:\n"
                "      swp1:\n"
                "        type: swp\n"
                "      swp2:\n"
                "        type: swp\n"
                "    system:\n"
                f"      hostname: {host}\n",
                encoding="utf-8",
            )

        workbook = p2p_in / "topo.xlsx"
        workbook.write_bytes(b"synthetic-n2-workbook")
        (p2p_in / "p2p.xlsx").symlink_to("topo.xlsx")
        inv_log = p2p_in / "01-inventory.log"
        map_log = p2p_in / "02-port-mapping.log"
        inv_log.write_bytes(b"inventory-bytes\n")
        map_log.write_bytes(b"port-mapping-bytes\n")

        dot_file = p2p_out / "topo-lldpq.dot"
        dot_body = 'graph "topo" {\n'
        if include_dot_link:
            dot_body += f'"{source_device}":"swp1" -- "spine01":"swp3"\n'
        dot_body += "}\n"
        dot_bytes = dot_body.encode("utf-8")
        dot_file.write_bytes(dot_bytes)

        if include_empty_intent:
            intent_file = p2p_out / "topo-description-intent.json"
            intent_file.write_text(
                json.dumps({
                    "schema_version": 1,
                    "source_workbook": "topo.xlsx",
                    "lldpq_sha256": hashlib.sha256(dot_bytes).hexdigest(),
                    "empty_endpoints": [{
                        "device": source_device,
                        "port": "swp2",
                        "source_port": "2/1",
                        "sheet": "Links",
                        "row": 3,
                    }],
                }),
                encoding="utf-8",
            )

        sidecar = p2p_out / "topo-splitter-profiles.json"
        sidecar.write_text(
            json.dumps({
                "schema_version": 1,
                "source_workbook": "topo.xlsx",
                "workbook_sha256": hashlib.sha256(workbook.read_bytes()).hexdigest(),
                "inventory_sha256": hashlib.sha256(inv_log.read_bytes()).hexdigest(),
                "port_mapping_sha256": hashlib.sha256(map_log.read_bytes()).hexdigest(),
                "lldpq_sha256": hashlib.sha256(dot_bytes).hexdigest(),
                "profiles": [{
                    "device": source_device,
                    "parent": "swp9",
                    "profile": "1to8",
                }],
            }),
            encoding="utf-8",
        )
        return {
            "csv_file": csv_file,
            "p2p_in": p2p_in,
            "p2p_out": p2p_out,
            "src_dir": src_dir,
            "dot_file": dot_file,
        }

    def test_fb2_02_n2_five_row_matrix_across_patch_descriptions_and_splitter_profiles(self) -> None:
        # Rows 1, 2, 3, and 5 resolve cleanly with at most ONE owner switch
        deterministic_rows = (
            ("row1_non_hyphen_xleaf01_unmatched", ["leaf01"], "xleaf01", None, None),
            ("row2_single_leaf01_unambiguous_suffix", ["leaf01"], "site-leaf01", None, "leaf01"),
            (
                "row3_case_a_exact_site_leaf01_preempts_leaf01_suffix",
                ["leaf01", "site-leaf01"],
                "site-leaf01",
                None,
                "site-leaf01",
            ),
            (
                "row5_explicit_alias_xyz_to_leaf01",
                ["leaf01"],
                "xyz",
                [("xyz", "leaf01")],
                "leaf01",
            ),
        )
        for label, csv_hosts, source_dev, aliases, expected_winner in deterministic_rows:
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix="wt2c-n2-") as tmp:
                paths = self._setup_n2_case(
                    Path(tmp), csv_hosts, source_dev, alias_rows=aliases,
                )
                models = {host: {"bgp_neighbors": ["swp9s0"]} for host in csv_hosts}
                with mock.patch.multiple(
                    C2,
                    _CSV_FILE=str(paths["csv_file"]),
                    P2P_INPUT_DIR=str(paths["p2p_in"]),
                    P2P_OUTPUT_DIR=str(paths["p2p_out"]),
                ), contextlib.redirect_stdout(io.StringIO()):
                    C2._run_patch_descriptions(str(paths["dot_file"]), str(paths["src_dir"]))
                    C2._attach_splitter_profiles(models)

                patched_dir = Path(f"{paths['src_dir']}_with_desc")
                for host in csv_hosts:
                    doc = yaml.safe_load((patched_dir / f"{host}.yaml").read_text(encoding="utf-8"))
                    ifaces = doc[0]["set"]["interface"]
                    if host == expected_winner:
                        self.assertEqual("To:----spine01-----swp3", ifaces["swp1"].get("description"))
                        self.assertEqual("P2P:----UNUSED-----NO-PEER", ifaces["swp2"].get("description"))
                        self.assertEqual({"swp9": "1to8"}, models[host]["splitter_profiles"])
                    else:
                        self.assertNotIn("description", ifaces["swp1"])
                        self.assertNotIn("description", ifaces["swp2"])
                        self.assertEqual({}, models[host]["splitter_profiles"])

        # Row 3 single-target guard: even if _attach_splitter_profiles receives ONLY {"leaf01": ...},
        # CSV device `site-leaf01` still preempts `site-leaf01` and blocks `leaf01` from claiming it!
        with self.subTest(case="row3_single_target_csv_preemption"), \
                tempfile.TemporaryDirectory(prefix="wt2c-n2-single-") as tmp:
            paths = self._setup_n2_case(Path(tmp), ["leaf01", "site-leaf01"], "site-leaf01")
            only_leaf01 = {"leaf01": {"bgp_neighbors": ["swp9s0"]}}
            with mock.patch.multiple(
                C2,
                _CSV_FILE=str(paths["csv_file"]),
                P2P_INPUT_DIR=str(paths["p2p_in"]),
                P2P_OUTPUT_DIR=str(paths["p2p_out"]),
            ):
                C2._attach_splitter_profiles(only_leaf01)
            self.assertEqual({}, only_leaf01["leaf01"]["splitter_profiles"])

        # Row 4 (Case B): CSV has {leaf01, site-leaf01} and source is `dc-site-leaf01` ->
        # MUST raise ValueError in BOTH _attach_splitter_profiles AND _run_patch_descriptions!
        with self.subTest(case="row4_case_b_ambiguous_dc_site_leaf01_dot_and_splitter"), \
                tempfile.TemporaryDirectory(prefix="wt2c-n2-row4-dot-") as tmp:
            paths = self._setup_n2_case(
                Path(tmp), ["leaf01", "site-leaf01"], "dc-site-leaf01",
                include_dot_link=True, include_empty_intent=False,
            )
            models = {
                "leaf01": {"bgp_neighbors": ["swp9s0"]},
                "site-leaf01": {"bgp_neighbors": ["swp9s0"]},
            }
            with mock.patch.multiple(
                C2,
                _CSV_FILE=str(paths["csv_file"]),
                P2P_INPUT_DIR=str(paths["p2p_in"]),
                P2P_OUTPUT_DIR=str(paths["p2p_out"]),
            ), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "dc-site-leaf01"):
                    C2._attach_splitter_profiles(models)
                with self.assertRaisesRegex(ValueError, "dc-site-leaf01"):
                    C2._run_patch_descriptions(str(paths["dot_file"]), str(paths["src_dir"]))
            self.assertFalse(Path(f"{paths['src_dir']}_with_desc").exists())

        # Row 4 empty-intent variant: ambiguous `dc-site-leaf01` in *-description-intent.json also raises ValueError
        with self.subTest(case="row4_case_b_ambiguous_dc_site_leaf01_empty_intent"), \
                tempfile.TemporaryDirectory(prefix="wt2c-n2-row4-intent-") as tmp:
            paths = self._setup_n2_case(
                Path(tmp), ["leaf01", "site-leaf01"], "dc-site-leaf01",
                include_dot_link=False, include_empty_intent=True,
            )
            with mock.patch.multiple(
                C2,
                _CSV_FILE=str(paths["csv_file"]),
                P2P_INPUT_DIR=str(paths["p2p_in"]),
                P2P_OUTPUT_DIR=str(paths["p2p_out"]),
            ), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "dc-site-leaf01"):
                    C2._run_patch_descriptions(str(paths["dot_file"]), str(paths["src_dir"]))
            self.assertFalse(Path(f"{paths['src_dir']}_with_desc").exists())

    def test_fb2_02_explicit_alias_preempts_other_switch_suffix_and_preserves_air_1a(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2c-n2-alias-preempt-") as tmp:
            paths = self._setup_n2_case(
                Path(tmp),
                ["leaf01", "other01"],
                "site-leaf01",
                alias_rows=[("site-leaf01", "other01")],
            )
            models = {
                "leaf01": {"bgp_neighbors": ["swp9s0"]},
                "other01": {"bgp_neighbors": ["swp9s0"]},
            }
            with mock.patch.multiple(
                C2,
                _CSV_FILE=str(paths["csv_file"]),
                P2P_INPUT_DIR=str(paths["p2p_in"]),
                P2P_OUTPUT_DIR=str(paths["p2p_out"]),
            ), contextlib.redirect_stdout(io.StringIO()):
                C2._run_patch_descriptions(str(paths["dot_file"]), str(paths["src_dir"]))
                C2._attach_splitter_profiles(models)

            patched_dir = Path(f"{paths['src_dir']}_with_desc")
            other_doc = yaml.safe_load((patched_dir / "other01.yaml").read_text(encoding="utf-8"))
            leaf_doc = yaml.safe_load((patched_dir / "leaf01.yaml").read_text(encoding="utf-8"))
            self.assertEqual(
                "To:----spine01-----swp3",
                other_doc[0]["set"]["interface"]["swp1"].get("description"),
            )
            self.assertNotIn("description", leaf_doc[0]["set"]["interface"]["swp1"])
            self.assertEqual({"swp9": "1to8"}, models["other01"]["splitter_profiles"])
            self.assertEqual({}, models["leaf01"]["splitter_profiles"])

        # AIR-* nodes in _lookup_air_device preserve 1A longest `-`-suffix matching untouched
        air_info = {"air-dc-site-leaf01": {"hostname": "AIR-dc-site-leaf01"}}
        prod_hosts = ["leaf01", "site-leaf01"]
        self.assertEqual(
            {"hostname": "AIR-dc-site-leaf01"},
            C2._lookup_air_device(air_info, "site-leaf01", production_hostnames=prod_hosts),
        )
        self.assertIsNone(
            C2._lookup_air_device(air_info, "leaf01", production_hostnames=prod_hosts),
        )

    def test_t196u_d_hostname2mac_load_csv_rejects_global_duplicate_hostname_across_types(self) -> None:
        header = (
            "hostname", "type", "template", "eth0_ip", "netmask",
            "eth0_gw", "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac",
        )
        duplicate_vectors = (
            (
                "eth_and_ib_same_sw01",
                [
                    ("sw01", "eth", "leaf", "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11", "NA", "NA", "NA", "NA"),
                    ("sw01", "ib", "NA", "198.51.100.11", "24", "198.51.100.1", "02:00:00:00:01:11", "NA", "NA", "NA", "NA"),
                ],
            ),
            (
                "casefolded_and_padded_eth_and_nvl",
                [
                    ("SW01", "eth", "leaf", "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11", "NA", "NA", "NA", "NA"),
                    (" sw01 ", "nvl", "NA", "203.0.113.11", "24", "203.0.113.1", "02:00:00:00:02:11", "NA", "NA", "NA", "NA"),
                ],
            ),
            (
                "ib_and_nvl_same_fqdn",
                [
                    ("sw01.fabric.example", "ib", "NA", "198.51.100.11", "24", "198.51.100.1", "02:00:00:00:01:11", "NA", "NA", "NA", "NA"),
                    ("SW01.FABRIC.EXAMPLE", "nvl", "NA", "203.0.113.11", "24", "203.0.113.1", "02:00:00:00:02:11", "NA", "NA", "NA", "NA"),
                ],
            ),
        )
        for label, rows in duplicate_vectors:
            with self.subTest(vector=label), tempfile.TemporaryDirectory(prefix="wt2c-t196u-dup-") as tmp:
                csv_path = Path(tmp) / "02-devices_config.csv"
                with csv_path.open("w", newline="", encoding="utf-8") as stream:
                    writer = csv.writer(stream)
                    writer.writerow(header)
                    writer.writerows(rows)
                for scope in ("all", "eth", "ib", "nvl"):
                    with self.assertRaisesRegex(ValueError, "hostname 重复"):
                        PUBLISHER.load_csv(str(csv_path), switch_scope=scope)

        # Distinct FQDNs across networks remain valid
        with tempfile.TemporaryDirectory(prefix="wt2c-t196u-fqdn-") as tmp:
            fqdn_csv = Path(tmp) / "02-devices_config.csv"
            with fqdn_csv.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow(header)
                writer.writerows([
                    ("sw01.eth.example", "eth", "leaf", "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11", "NA", "NA", "NA", "NA"),
                    ("sw01.ib.example", "ib", "NA", "198.51.100.11", "24", "198.51.100.1", "02:00:00:00:01:11", "NA", "NA", "NA", "NA"),
                    ("sw01.nvl.example", "nvl", "NA", "203.0.113.11", "24", "203.0.113.1", "02:00:00:00:02:11", "NA", "NA", "NA", "NA"),
                ])
            loaded_all = PUBLISHER.load_csv(str(fqdn_csv))
            self.assertEqual(
                {"sw01.eth.example", "sw01.ib.example", "sw01.nvl.example"},
                set(loaded_all),
            )
            self.assertEqual(
                ["sw01.eth.example"],
                [d["hostname"] for d in PUBLISHER.load_csv(str(fqdn_csv), switch_scope="eth").values()],
            )
            self.assertEqual(
                ["sw01.ib.example"],
                [d["hostname"] for d in PUBLISHER.load_csv(str(fqdn_csv), switch_scope="ib").values()],
            )


if __name__ == "__main__":
    unittest.main()
