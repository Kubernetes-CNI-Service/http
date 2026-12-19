#!/usr/bin/env python3
"""WT-1C regressions: WP-3 scoped short_key/ranges, WP-4 M4 vs runtime DHCP MAC, WP-5 compress, BUG-08 (#1/#2/#5), and .15 F17/F19."""

from __future__ import annotations

import argparse
import ast
import contextlib
import csv
import datetime as dt
import hashlib
import io
import json
import locale
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
for _import_root in (ROOT, ROOT / "tools"):
    if str(_import_root) not in sys.path:
        sys.path.insert(0, str(_import_root))

from test_cases.module_loader import load_script  # noqa: E402
from tools.project_contract import pointer_link_target  # noqa: E402


MONITOR = load_script(
    "wt1c_ztp_monitor_under_test",
    ROOT / "DAY0-Prepare/12-ztp-monitor.py",
)
MANUAL = load_script(
    "wt1c_manual_ztp_under_test",
    ROOT / "ztp/manual-ztp.py",
)
DHCP_RUNTIME = load_script(
    "wt1c_dhcp_runtime_inventory_under_test",
    ROOT / "ztp/tools/dhcp_runtime_inventory.py",
)
HELPER_PY = ROOT / "tools/helper-info-collect.py"
HELPER_SH = ROOT / "tools/helper-info-collect.sh"
MAC_FIXTURE = ROOT / "test_cases/fixtures/mac_spellings.tsv"


def _write_csv(path: Path, header: list[str], rows: list[list[str]]) -> Path:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)
    return path


class MonitorTimestampBug08Tests(unittest.TestCase):
    """BUG-08 #1: microsecond + timezone/Z preservation in 12-ztp-monitor."""

    def test_parse_time_handles_microseconds_offsets_z_space_and_invalid(self):
        self.assertEqual(
            "2026-12-16T10:20:30+08:00",
            MONITOR.parse_time("2026-12-16T10:20:30.123456+08:00"),
        )
        self.assertEqual(
            "2026-12-16T10:20:30+00:00",
            MONITOR.parse_time("2026-12-16T10:20:30.123456Z"),
        )
        self.assertEqual(
            "2026-12-16T10:20:30+08:00",
            MONITOR.parse_time("2026-12-16 10:20:30.654321+08:00"),
        )
        self.assertEqual(
            "2026-12-16T10:20:30+08:00",
            MONITOR.parse_time("2026-12-16T10:20:30.123456789+0800"),
        )
        naive_rendered = MONITOR.parse_time("2026-12-16 10:20:30")
        parsed_naive = dt.datetime.fromisoformat(naive_rendered)
        self.assertIsNotNone(parsed_naive.tzinfo)
        self.assertEqual("not-a-timestamp", MONITOR.parse_time("not-a-timestamp"))

    def test_parse_dhcp_and_ztp_logs_keep_fractional_timezone_offsets(self):
        dhcp_text = "\n".join([
            (
                "2026-12-16T10:20:30.123456+08:00 mgmt dhcpd[100]: "
                "DHCPACK on 192.0.2.10 to 02:00:00:00:00:01 via eth0"
            ),
            (
                "2026-12-16T02:25:00.987654Z mgmt dhcpd[100]: "
                "ZTP_DHCP_EVENT_V1 event=commit mac=2:0:0:0:a:f ip=192.0.2.11 lease_state=active"
            ),
        ])
        events = MONITOR.parse_dhcp(dhcp_text)
        self.assertEqual(2, len(events))
        self.assertEqual("DHCPACK", events[0]["kind"])
        self.assertEqual("2026-12-16T10:20:30+08:00", events[0]["timestamp"])
        self.assertEqual("020000000001", events[0]["mac_plain"])
        self.assertEqual("LEASE_COMMIT", events[1]["kind"])
        self.assertEqual("2026-12-16T02:25:00+00:00", events[1]["timestamp"])
        self.assertEqual("020000000a0f", events[1]["mac_plain"])

        ztp_log = (
            "[2026-12-16T10:20:30.123456+08:00] [ZTP] ZTP START\n"
            "[2026-12-16T10:21:45.654321Z] [ZTP] Cumulus provision complete\n"
            "[2026-12-16T10:21:46.000001+08:00] [ZTP] ZTP FINISH\n"
        )
        digest, complete = MONITOR.ztp_log_evidence(ztp_log)
        self.assertTrue(complete)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(
            "2026-12-16T10:21:45+00:00",
            MONITOR.ztp_completion_timestamp(ztp_log, dt.timezone.utc),
        )


class DhcpRuntimeInventoryBug08Tests(unittest.TestCase):
    """BUG-08 #2 & R-039: locale-independent syslog months, Feb 29 leap safety, journalctl timeout."""

    def test_syslog_months_and_leap_day_do_not_use_locale_strptime(self):
        utc = dt.timezone.utc
        source = (ROOT / "ztp/tools/dhcp_runtime_inventory.py").read_text(encoding="utf-8")
        fn_nodes = [
            node for node in ast.parse(source).body
            if isinstance(node, ast.FunctionDef) and node.name == "_parse_timestamp"
        ]
        self.assertEqual(1, len(fn_nodes))
        self.assertFalse(
            any(
                isinstance(child, ast.Attribute) and child.attr == "strptime"
                for child in ast.walk(fn_nodes[0])
            ),
            "_parse_timestamp must not use locale-dependent strptime",
        )
        saved_locale = locale.setlocale(locale.LC_TIME)
        try:
            for candidate in ("zh_CN.UTF-8", "fr_FR.UTF-8", "de_DE.UTF-8", "ja_JP.UTF-8"):
                try:
                    locale.setlocale(locale.LC_TIME, candidate)
                    break
                except locale.Error:
                    continue
            # 1) Non-leap year (2025) observing Feb 29 log -> resolves to 2024-02-29 without ValueError.
            feb29_from_2025 = DHCP_RUNTIME._parse_timestamp(
                "Feb 29 08:15:30 host dhcpd[1]:",
                now=dt.datetime(2025, 3, 1, 0, 0, 0, tzinfo=utc),
            )
            self.assertEqual(
                dt.datetime(2024, 2, 29, 8, 15, 30, tzinfo=utc),
                feb29_from_2025,
            )
            # 2) Early in leap year 2024 observing prior leap-year Feb 29 (>2d ahead) -> rolls back 4y to 2020-02-29.
            feb29_rollback = DHCP_RUNTIME._parse_timestamp(
                "Feb 29 08:15:30 host dhcpd[1]:",
                now=dt.datetime(2024, 1, 5, 0, 0, 0, tzinfo=utc),
            )
            self.assertEqual(
                dt.datetime(2020, 2, 29, 8, 15, 30, tzinfo=utc),
                feb29_rollback,
            )
            # 3) Same leap day 2024-02-29 -> stays 2024-02-29.
            feb29_same_day = DHCP_RUNTIME._parse_timestamp(
                "Feb 29 08:15:30 host dhcpd[1]:",
                now=dt.datetime(2024, 2, 29, 12, 0, 0, tzinfo=utc),
            )
            self.assertEqual(
                dt.datetime(2024, 2, 29, 8, 15, 30, tzinfo=utc),
                feb29_same_day,
            )
            # 4) Dec 31 parsed on Jan 1 -> rolls back 1 year.
            dec31 = DHCP_RUNTIME._parse_timestamp(
                "Dec 31 23:55:00 host dhcpd[1]:",
                now=dt.datetime(2026, 1, 1, 0, 10, 0, tzinfo=utc),
            )
            self.assertEqual(
                dt.datetime(2025, 12, 31, 23, 55, 0, tzinfo=utc),
                dec31,
            )
            # 5) Impossible calendar day -> None.
            self.assertIsNone(
                DHCP_RUNTIME._parse_timestamp(
                    "Feb 30 08:15:30 host dhcpd[1]:",
                    now=dt.datetime(2024, 3, 1, 0, 0, 0, tzinfo=utc),
                )
            )
        finally:
            locale.setlocale(locale.LC_TIME, saved_locale)

    def test_journal_text_enforces_30s_timeout_and_handles_oserror(self):
        stderr = io.StringIO()
        with mock.patch.object(
            DHCP_RUNTIME.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd=["journalctl"], timeout=30),
        ) as mocked_run, mock.patch.object(DHCP_RUNTIME.sys, "stderr", stderr):
            output = DHCP_RUNTIME._journal_text("-1 hour")
        self.assertEqual("", output)
        self.assertEqual(30, mocked_run.call_args.kwargs.get("timeout"))
        self.assertIn("[WARN]", stderr.getvalue())

        stderr_os = io.StringIO()
        with mock.patch.object(
            DHCP_RUNTIME.subprocess,
            "run",
            side_effect=FileNotFoundError("journalctl not installed"),
        ), mock.patch.object(DHCP_RUNTIME.sys, "stderr", stderr_os):
            self.assertEqual("", DHCP_RUNTIME._journal_text("-1 hour"))
        self.assertIn("[WARN]", stderr_os.getvalue())

    def test_r039_import_boundary_has_no_monitor_imports(self):
        source = (ROOT / "ztp/tools/dhcp_runtime_inventory.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertIn("tools.device_identity", imported)
        self.assertFalse(
            any(name == "monitor" or name.startswith("monitor.") for name in imported),
            imported,
        )


class HelperInfoCollectBug08Tests(unittest.TestCase):
    """BUG-08 #5: #@pick multi-word values ('Not OK', 'Not Specified') without column bleed."""

    def test_five_pick_directives_capture_full_multi_word_values(self):
        namespace = runpy.run_path(str(HELPER_PY), run_name="_wt1c_hic_loader")
        _groups, items = namespace["load_items"](HELPER_SH)
        pick_value = namespace["pick_value"]
        by_key = {f"{item['group']}.{item['item']}": item for item in items}

        cases = (
            (
                "version.os",
                "product-release  25.02.8008\n  image           Not Specified\n",
                "Not Specified",
            ),
            (
                "version.firmware",
                (
                    "Name            Actual FW          Part Number        FW Source\n"
                    "--------------  -----------------  -----------------  ---------\n"
                    "BIOS            Not Specified      N/A                N/A\n"
                ),
                "Not Specified",
            ),
            (
                "version.ssd",
                (
                    "Name            Actual FW          Part Number        FW Source\n"
                    "--------------  -----------------  -----------------  ---------\n"
                    "SSD             Not Specified      M2-EXAMPLE         default\n"
                ),
                "Not Specified",
            ),
            (
                "version.bios",
                (
                    "Name            Actual FW          Part Number        FW Source\n"
                    "--------------  -----------------  -----------------  ---------\n"
                    "BIOS            Not Specified      N/A                default\n"
                ),
                "Not Specified",
            ),
            (
                "health.system",
                (
                    "operational        applied\n"
                    "-----------        -------\n"
                    "status             Not OK             Not OK\n"
                    "status-led         amber              amber\n"
                ),
                "Not OK",
            ),
            (
                "health.system",
                "status          Not OK\nstatus-led      amber\n",
                "Not OK",
            ),
            (
                "health.system",
                "status          OK\n",
                "OK",
            ),
            (
                "version.ssd",
                "SSD             X\n",
                "X",
            ),
        )
        for key, sample_output, expected in cases:
            with self.subTest(key=key, sample=sample_output.splitlines()[0]):
                self.assertEqual(expected, pick_value(by_key[key], sample_output))


class ScopedIdentitySelectorAndMacTests(unittest.TestCase):
    """WP-3 scoped short_key + range selection, WP-4 M4 vs runtime MAC, WP-5 compress."""

    HEADER = [
        "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
        "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "config_method",
    ]

    def test_cross_network_same_short_key_coexists_while_same_network_clashes_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leases = root / "dhcpd.leases"
            leases.write_text("", encoding="utf-8")
            cross_csv = _write_csv(
                root / "02-devices_config.csv",
                self.HEADER,
                [
                    ["sw01.eth.example", "eth", "leaf", "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11", "", "", "", "", "ztp"],
                    ["sw01.ib.example", "ib", "NA", "198.51.100.11", "24", "198.51.100.1", "02:00:00:00:01:11", "", "", "", "", "initial-setup"],
                    ["sw01.nvl.example", "nvl", "NA", "203.0.113.11", "24", "203.0.113.1", "02:00:00:00:02:11", "", "", "", "", "ztp"],
                ],
            )
            mon_devices = MONITOR.read_devices(cross_csv, "prod", dhcp_leases=leases)
            self.assertEqual(
                [
                    ("sw01.eth.example", "eth", "ztp"),
                    ("sw01.ib.example", "ib", "initial-setup"),
                    ("sw01.nvl.example", "nvl", "ztp"),
                ],
                [(d["hostname"], d["type"], d["config_method"]) for d in mon_devices],
            )
            man_devices = MANUAL.read_devices(cross_csv, dhcp_leases=leases)
            self.assertEqual(
                ["sw01.eth.example", "sw01.ib.example", "sw01.nvl.example"],
                [d["hostname"] for d in man_devices],
            )
            # Scoped short_key selection within requested type domain:
            self.assertEqual(
                ["sw01.ib.example"],
                [d["hostname"] for d in MANUAL.select_devices(man_devices, ["sw01"], "ib")],
            )
            self.assertEqual(
                ["sw01.eth.example"],
                [d["hostname"] for d in MONITOR.read_devices(
                    cross_csv, "prod", dhcp_leases=leases, devices_selector="sw01.eth.example",
                )],
            )

            # Same-network short_key collision (eth + eth_spx) must be rejected by both readers!
            clash_csv = _write_csv(
                root / "clash.csv",
                self.HEADER,
                [
                    ["leaf01", "eth", "leaf", "192.0.2.21", "24", "192.0.2.1", "02:00:00:00:00:21", "", "", "", "", "ztp"],
                    ["leaf01.corp.example", "eth_spx", "leaf", "192.0.2.22", "24", "192.0.2.1", "02:00:00:00:00:22", "", "", "", "", "ztp"],
                ],
            )
            with self.assertRaisesRegex(ValueError, "短名冲突"):
                MONITOR.read_devices(clash_csv, "prod", dhcp_leases=leases)
            with self.assertRaisesRegex(MANUAL.ManualZtpError, "重复"):
                MANUAL.read_devices(clash_csv, dhcp_leases=leases)

    def test_manual_and_monitor_range_selection_compress_and_strict_ssh_verify(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leases = root / "dhcpd.leases"
            leases.write_text("", encoding="utf-8")
            inventory = _write_csv(
                root / "02-devices_config.csv",
                self.HEADER[:11],
                [
                    [f"leaf{idx:02d}.corp.example", "eth", "leaf", f"192.0.2.{20 + idx}", "24", "192.0.2.1", f"02:00:00:00:00:{20 + idx:02x}", "", "", "", ""]
                    for idx in range(1, 5)
                ],
            )
            man_devices = MANUAL.read_devices(inventory, dhcp_leases=leases)
            selected = MANUAL.select_devices(man_devices, ["leaf[01-03]"], "ethernet")
            self.assertEqual(
                ["leaf01.corp.example", "leaf02.corp.example", "leaf03.corp.example"],
                [d["hostname"] for d in selected],
            )
            with self.assertRaises(MANUAL.ManualZtpError) as refused:
                MANUAL.choose_one_device(selected, non_interactive=True)
            self.assertIn("leaf[01-03].corp.example", str(refused.exception))

            mon_selected = MONITOR.read_devices(
                inventory, "prod", dhcp_leases=leases, devices_selector="leaf[02-04]",
            )
            self.assertEqual(
                ["leaf02.corp.example", "leaf03.corp.example", "leaf04.corp.example"],
                [d["hostname"] for d in mon_selected],
            )

            # Live SSH verification remains 100% strict on full CSV hostname & MAC:
            target = selected[0]
            fake_client = SimpleNamespace(
                args=SimpleNamespace(
                    connect_timeout=5,
                    host_key_refresh_authorized=False,
                    ssh_password=False,
                ),
                run=lambda _dev, _host, _cmd, timeout: SimpleNamespace(
                    returncode=0,
                    stdout="leaf01\n02:00:00:00:00:21\n",
                    stderr="",
                ),
            )
            with self.assertRaisesRegex(MANUAL.ManualZtpError, "身份校验失败"):
                MANUAL.connect_and_verify(fake_client, target)

            live_text = "- set:\n    system:\n      hostname: leaf01.corp.example\n"
            live_sha = hashlib.sha256(live_text.encode("utf-8")).hexdigest()
            rejected = MONITOR.bind_monitor_live_observation(
                mon_selected[0],
                {
                    "kind": "ok",
                    "returncode": 0,
                    "batch_mode_verified": True,
                    "identity_frame_valid": True,
                    "connected_ip": "192.0.2.22",
                    "remote_hostname": "leaf02",  # short name instead of FQDN must fail strict live proof
                    "remote_eth0_mac": "02:00:00:00:00:22",
                    "live_config_observation": {"kind": "ok", "text": live_text, "sha256": live_sha},
                },
            )
            self.assertFalse(rejected["batch_identity_verified"])
            self.assertEqual("inventory-identity-not-matched", rejected["reason"])

    def test_csv_m4_validation_vs_runtime_dhcpd_single_nibble_mac(self):
        lines = MAC_FIXTURE.read_text(encoding="utf-8").splitlines()[1:]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leases = root / "dhcpd.leases"
            leases.write_text("", encoding="utf-8")
            for index, raw_line in enumerate(lines):
                value, expected = raw_line.split("\t")
                csv_path = _write_csv(
                    root / f"case-{index}.csv",
                    self.HEADER[:11],
                    [["leaf01", "eth", "leaf", "192.0.2.10", "24", "192.0.2.1", value, "", "", "", ""]],
                )
                if expected == "INVALID":
                    with self.assertRaises(ValueError, msg=value):
                        MONITOR.read_devices(csv_path, "prod", dhcp_leases=leases)
                    with self.assertRaises(MANUAL.ManualZtpError, msg=value):
                        MANUAL.read_devices(csv_path, dhcp_leases=leases)
                elif expected == "MISSING":
                    mon_row = MONITOR.read_devices(csv_path, "prod", dhcp_leases=leases)[0]
                    man_row = MANUAL.read_devices(csv_path, dhcp_leases=leases)[0]
                    self.assertEqual("", mon_row["mac_plain"])
                    self.assertEqual("", man_row["mac_plain"])
                else:
                    plain = expected.replace(":", "")
                    mon_row = MONITOR.read_devices(csv_path, "prod", dhcp_leases=leases)[0]
                    man_row = MANUAL.read_devices(csv_path, dhcp_leases=leases)[0]
                    self.assertEqual(plain, mon_row["mac_plain"])
                    self.assertEqual(expected, mon_row["mac"])
                    self.assertEqual(plain, man_row["mac_plain"])

        # Runtime ISC dhcpd single-nibble MAC zero-padding stays strictly in runtime helpers:
        self.assertEqual("020000000a0f", MONITOR.normalize_runtime_dhcp_mac("2:0:0:0:a:f"))
        self.assertEqual("02:00:00:00:0a:0f", DHCP_RUNTIME.normalize_mac("2:0:0:0:a:f"))
        # CSV/general normalize_mac rejects single-nibble and space-separated strings:
        self.assertEqual("", MONITOR.normalize_mac("2:0:0:0:a:f"))
        self.assertEqual("", MONITOR.normalize_mac("02 00 00 00 0a 0f"))
        self.assertEqual("", MANUAL.normalize_mac("2:0:0:0:a:f"))
        self.assertEqual("", MANUAL.normalize_mac("02 00 00 00 0a 0f"))


class F17AndF19CompletionTests(unittest.TestCase):
    """v3.1.15 §2.2 F17 (fixed I-031 AIR link digest + mid-read swap) & F19 (probe cap + drift summary)."""

    def test_f17_active_air_json_digest_requires_fixed_i031_target_and_detects_mid_read_swap(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            day0 = base / "DAY0-Prepare"
            project = day0 / "site-a"
            (project / "99-output-p2p").mkdir(parents=True)
            (project / "99-output-ztp").mkdir(parents=True)
            (day0 / "activate-project").symlink_to("site-a")

            air_file = project / "99-output-p2p/p2p-air.json"
            initial_bytes = b'{"content":{"nodes":{}}}\n'
            air_file.write_bytes(initial_bytes)

            runtime_air = base / "ztp/config/isc-dhcp-server/p2p-air.json"
            runtime_air.parent.mkdir(parents=True)
            runtime_air.symlink_to(
                pointer_link_target(
                    "ztp/config/isc-dhcp-server/p2p-air.json",
                    "99-output-p2p/p2p-air.json",
                )
            )
            inventory = _write_csv(
                project / "02-devices_config.csv",
                ["hostname", "type", "template", "eth0_ip", "netmask", "eth0_mac"],
                [["leaf01", "eth", "leaf", "192.0.2.10", "24", "02:00:00:00:00:10"]],
            )

            with mock.patch.multiple(
                MONITOR,
                HERE=day0,
                ACTIVE_AIR_JSON=runtime_air,
            ):
                self.assertEqual(
                    hashlib.sha256(initial_bytes).hexdigest(),
                    MONITOR._active_air_json_digest(project),
                )

                # Detour link to legacy {stem}-air.json must be rejected (I-031):
                legacy_air = project / "99-output-p2p/custom-air.json"
                legacy_air.write_bytes(initial_bytes)
                runtime_air.unlink()
                runtime_air.symlink_to(os.path.relpath(legacy_air, runtime_air.parent))
                with self.assertRaisesRegex(ValueError, "活动 AIR 发布链接无效"):
                    MONITOR._active_air_json_digest(project)

                # Restore canonical link and simulate mid-read swap during monitor_once:
                runtime_air.unlink()
                runtime_air.symlink_to(
                    pointer_link_target(
                        "ztp/config/isc-dhcp-server/p2p-air.json",
                        "99-output-p2p/p2p-air.json",
                    )
                )
                real_read_devices = MONITOR.read_devices

                def swap_during_read(*r_args, **r_kwargs):
                    rows = real_read_devices(*r_args, **r_kwargs)
                    replacement = air_file.with_name(".p2p-air.json.swap")
                    replacement.write_bytes(
                        b'{"content":{"nodes":{"AIR-SW01":{"os":"cumulus-vx"}}}}\n'
                    )
                    os.replace(replacement, air_file)
                    return rows

                args = argparse.Namespace(
                    scope="prod",
                    output_dir=base / "reports",
                    offline=False,
                    apache_log=base / "apache.log",
                    dhcp_log=base / "dhcp.log",
                    dhcp_leases=base / "dhcpd.leases",
                    air_json=None,
                    no_ssh=True,
                    since=60,
                    stall_warning_minutes=60,
                )
                args.apache_log.write_text("", encoding="utf-8")
                args.dhcp_log.write_text("", encoding="utf-8")
                args.dhcp_leases.write_text("", encoding="utf-8")
                with mock.patch.multiple(
                    MONITOR,
                    service_runtime_backend=mock.Mock(return_value=SimpleNamespace(name="systemd")),
                    load_release_identity=mock.Mock(return_value={
                        "release_id": "a" * 20,
                        "generated_at": "2026-12-16T10:00:00+08:00",
                        "dhcp_status": "disabled",
                    }),
                    read_devices=mock.Mock(side_effect=swap_during_read),
                ):
                    with self.assertRaisesRegex(
                        ValueError, "活动 AIR JSON 在本轮设备读取期间发生变化"
                    ):
                        MONITOR.monitor_once(args, project)
            self.assertTrue(inventory.is_file())

    def test_4e1748a_empty_current_release_parent_is_rejected_without_csv_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve() / "site-empty-release"
            status = project / "99-output-ztp"
            status.mkdir(parents=True)
            derived = project / ".load-inventory-mini"
            derived.mkdir(mode=0o700)
            inventory = _write_csv(
                project / "02-devices_config.csv",
                ["hostname", "type", "template", "eth0_ip", "netmask", "eth0_mac"],
                [["leaf01", "eth", "leaf", "192.0.2.10", "24", "02:00:00:00:00:10"]],
            )
            (project / "01-global.yaml").write_text("common: {}\n", encoding="utf-8")
            (status / "current-release.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaisesRegex(
                ValueError,
                r"^release inventory authority unavailable: unsupported parent release schema$",
            ):
                MONITOR.read_devices(inventory, "all", air_json=None, dhcp_leases=None)
            with self.assertRaisesRegex(ValueError, "current release schema 无效"):
                MONITOR.load_release_identity(project)

    def test_f19_cross_scope_probe_cap_and_deferred_binding_retention(self):
        self.assertEqual(32, MONITOR.MAX_CROSS_SCOPE_ATTRIBUTION_PROBES)
        air_rows = []
        prod_rows = []
        prior_records = []
        for idx in range(40):
            primary_ip = f"198.51.100.{idx + 1}"
            shared_svi = f"203.0.113.{idx + 1}"
            air_mac = f"0200000001{idx:02x}"
            prod_mac = f"0200000002{idx:02x}"
            air_dev = {
                "hostname": f"AIR-leaf{idx:02d}",
                "type": "air",
                "ip": primary_ip,
                "ssh_ips": [primary_ip, shared_svi],
                "ssh_user": "cumulus",
                "mac_plain": air_mac,
                "identity_macs": {"eth0": air_mac},
                "candidate_identity": {
                    primary_ip: ("eth0", air_mac),
                    shared_svi: ("eth0", air_mac),
                },
            }
            prod_dev = {
                "hostname": f"prod-leaf{idx:02d}",
                "type": "eth",
                "ip": f"192.0.2.{idx + 1}",
                "ssh_ips": [f"192.0.2.{idx + 1}", shared_svi],
                "ssh_user": "cumulus",
                "mac_plain": prod_mac,
                "identity_macs": {"eth0": prod_mac},
                "candidate_identity": {
                    f"192.0.2.{idx + 1}": ("eth0", prod_mac),
                    shared_svi: ("eth0", prod_mac),
                },
            }
            air_rows.append(air_dev)
            prod_rows.append(prod_dev)
            prior_records.append({
                "schema_version": 1,
                "address": shared_svi,
                "source": "ssh-posthoc",
                "source_kind": "device_reported",
                "provisioning_relationship": "local",
                "observed_identity": {
                    "hostname": air_dev["hostname"],
                    "interface_macs": {"eth0": air_mac},
                },
                "input_row_identity": MONITOR.collection_row_identity(air_dev),
                "observation_time": "2026-12-16T09:00:00+08:00",
            })

        identity_devices = [*air_rows, *prod_rows]
        active_owners = {row["ip"]: row for row in air_rows}
        selected = MONITOR.devices_for_switch_collection(
            air_rows,
            active_owners,
            identity_devices=identity_devices,
            attribution_records=[],
        )
        probed_addresses = []

        def fake_probe(address, _candidates):
            probed_addresses.append(address)
            return {"status": "probe_failed", "source": "ssh-posthoc"}

        _selected, new_records, attempts = MONITOR.resolve_shared_address_attributions(
            air_rows,
            selected,
            fake_probe,
            identity_devices=identity_devices,
        )
        self.assertEqual(32, len(probed_addresses))
        deferred = [
            addr for addr, meta in attempts.items()
            if meta.get("status") == "probe_budget_deferred"
        ]
        self.assertEqual(8, len(deferred))
        retained = MONITOR.current_collection_attributions(
            air_rows, prior_records, new_records, attempts,
        )
        self.assertEqual(set(deferred), {rec["address"] for rec in retained})

    def test_f19_manual_runtime_drift_summary_is_bounded_and_redacts_secrets(self):
        base_yaml = (
            "- set:\n"
            "    acl:\n"
            "      policy_a:\n"
            "        type: ipv4\n"
            "    system:\n"
            "      hostname: leaf01\n"
            "      aaa:\n"
            "        user:\n"
            "          cumulus:\n"
            "            role: system-admin\n"
            "    interface:\n"
            "      swp1:\n"
            "        link:\n"
            "          state:\n"
            "            up: {}\n"
        )
        drifted_lines = [
            "- set:",
            "    acl:",
            "      policy_a:",
            "        type: ipv6",
            "    system:",
            "      hostname: drifted-secret-host",
            "      aaa:",
            "        user:",
            "          cumulus:",
            "            role: system-admin",
            "    interface:",
        ]
        for port in range(1, 125):
            drifted_lines.append(f"      swp{port}:")
            drifted_lines.append("        description: internal-only-value")
        drifted_yaml = "\n".join(drifted_lines) + "\n"
        applied = {
            "trusted": True,
            "reason": "",
            "raw_yaml": base_yaml,
            "receipt": {"apply_mode": "replace"},
            "fingerprint": "b" * 64,
        }
        verdict = MANUAL.evaluate_replace_config_guard(
            drifted_yaml, applied, base_yaml,
        )
        self.assertFalse(verdict["allowed"])
        self.assertEqual("runtime-drift", verdict["reason_code"])
        summary = verdict["runtime_drift_summary"]
        self.assertEqual(100, summary["difference_count"])
        self.assertTrue(summary["capped"])
        self.assertEqual({"acl": 1, "interface": 99}, summary["categories"])
        self.assertEqual(100, sum(summary["categories"].values()))
        serialized = json.dumps(verdict, ensure_ascii=False)
        self.assertNotIn("drifted-secret-host", serialized)
        self.assertNotIn("internal-only-value", serialized)

    def test_fb3_04_monitor_devices_mode_rejects_empty_watch0_html_and_live_output_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            project = root / "demo"
            project.mkdir()
            (project / "02-devices_config.csv").write_text("hostname,type,eth0_ip,eth0_mac\nleaf01,eth,192.0.2.10,02:00:00:00:00:01\n", encoding="utf-8")
            isolated_out = root / "diag-out"

            with mock.patch.object(MONITOR, "require_active_project", return_value=project):
                for cli_bad_argv in (
                    [str(project), "--devices", ""],
                    [str(project), "--devices", "   "],
                    [str(project), "--devices", "leaf01", "--watch", "0", "--output-dir", str(isolated_out)],
                    [str(project), "--ssh-timeout", "5", "--devices", "leaf01", "--output-dir", str(isolated_out)],
                ):
                    with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(
                        SystemExit, msg=f"expected CLI rejection for {cli_bad_argv}",
                    ) as cli_exc:
                        MONITOR.parser().parse_args(cli_bad_argv)
                    self.assertEqual(2, cli_exc.exception.code)

                for bad_argv in (
                    [str(project), "--devices", "leaf[03-01]"],
                    [str(project), "--devices", "leaf01", "--watch", "5", "--output-dir", str(isolated_out)],
                    [str(project), "--devices", "leaf01", "--generate-html", "--output-dir", str(isolated_out)],
                    [str(project), "--devices", "leaf01"],
                    [str(project), "--devices", "leaf01", "--output-dir", str(project / "99-output-ztp")],
                    [str(project), "--devices", "leaf01", "--output-dir", str(project / "99-output-ztp/sub")],
                ):
                    parsed = MONITOR.parser().parse_args(bad_argv)
                    with self.assertRaises(ValueError, msg=f"expected rejection for {bad_argv}"):
                        MONITOR.validate_monitor_mode(parsed, project)

                good_parsed = MONITOR.parser().parse_args(
                    [str(project), "--scope", "prod", "--devices", "leaf01", "--output-dir", str(isolated_out)],
                )
                MONITOR.validate_monitor_mode(good_parsed, project)
                self.assertEqual(isolated_out, good_parsed.output_dir)
                self.assertEqual("prod", good_parsed.scope)

                for empty_expr in ("", "   "):
                    blank_ns = MONITOR.parser().parse_args(
                        [str(project), "--devices", "leaf01", "--output-dir", str(isolated_out)],
                    )
                    blank_ns.devices = empty_expr
                    with self.assertRaises(ValueError):
                        MONITOR.validate_monitor_mode(blank_ns, project)


if __name__ == "__main__":
    unittest.main()
