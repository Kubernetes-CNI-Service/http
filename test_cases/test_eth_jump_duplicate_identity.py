"""Duplicate management identities must fail in both Day-0 CSV gates.

v3.1.9 H15 (I-041, load part): load's device CSV input check prints one hint line per device whose
eth0_mac and eth1_mac are both given and eth1_mac is not eth0_mac + 1 (device name, both MACs,
"请核对 eth1_mac"); it never fails and never changes what load admits or what the generators publish.
Expectations come from I-041 (owner 2026-11-05: "目前我们对csv里面eth1的mac信息检查很宽松，不影响任何的
操作，只提示即可"), P3b 2.2 and plan v3.1.9 2.9; the jump-row exception is Q-026 (a).
"""

from __future__ import annotations

from contextlib import redirect_stdout
import csv
import inspect
import io
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from test_cases.module_loader import load_script


ROOT = Path(__file__).resolve().parents[1]
SETUP = load_script("jump_identity_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
LOAD = load_script("jump_identity_load", ROOT / "DAY0-Prepare/11-load.py")
DHCP = load_script("eth1_hint_dhcp", ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py")
PUBLISHER = load_script("eth1_hint_publisher", ROOT / "ztp/config/cumulus/d-hostname2mac.py")

HEADER = (
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
    "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
    "vrf_default", "vlan_id", "svi_ip", "netmask", "vrr_ip", "vrr_mac",
    "vlan_ports", "bgp_asn", "bgp_ports", "bond_ports", "bond_type",
    "bond_mac", "peerlink_ports", "vrl", "evpn_vrf", "evpn_l3vni",
    "evpn_l3vlan", "dhcp_relay", "evpn_l2vni", "evpn_l2vlan", "svi_ip",
    "netmask", "vrr_ip", "vrr_mac", "vlan_ports",
)


def row(hostname: str, kind: str, address: str, mac: str = "NA") -> list[str]:
    values = ["NA"] * len(HEADER)
    values[:7] = [
        hostname, kind, "NA", address, "24", "192.0.2.1", mac,
    ]
    return values


class EthJumpDuplicateIdentityTests(unittest.TestCase):
    _MAC_EMIT_TEXT = 'e(row_n, hn, f"eth0_mac 重复（首次行{seen_eth0_mac[key]}）")'
    # server_ufm (owner 2026-10-19) requires a MAC that no other row uses: a fifth emitter, between
    # the jump and server branches.
    _MAC_REPORT_SITES = (
        "jump_mac_report", "ufm_mac_report", "server_mac_report",
        "air_mac_report", "common_mac_report",
    )
    _SETUP_SITES = {
        "census": "previous = seen_eth0_addr.setdefault(eth0_addr, [])",
        "guard_a": "and not is_jump",
        "guard_b": 'and previous[0][2] != "eth_jump"',
        "duplicate_report": 'f"eth0_ip 重复（{eth0_addr}，首次行{previous[0][0]}）",',
        "jump_branch": "if is_jump:",
    }

    def _trace_setup_sites(self, rows: list[list[str]]):
        """Identify executed guards by source text and the active function frame.

        This deliberately resolves lines anew instead of pinning stale numbers.
        A bypassed census and a suppressed duplicate report must fail at
        different named sites, even when both lose the same error message.
        """
        source, first_line = inspect.getsourcelines(SETUP._validate_eth_csv)
        site_lines = {}
        for name, text in self._SETUP_SITES.items():
            matches = [
                first_line + offset for offset, line in enumerate(source)
                if line.strip() == text
            ]
            self.assertEqual(
                1, len(matches),
                f"_validate_eth_csv::{name} source site {text!r}",
            )
            site_lines[matches[0]] = name
        mac_lines = [
            first_line + offset for offset, line in enumerate(source)
            if line.strip() == self._MAC_EMIT_TEXT
        ]
        self.assertEqual(
            5, len(mac_lines),
            f"_validate_eth_csv MAC emit sites {self._MAC_EMIT_TEXT!r}",
        )
        for name, line in zip(self._MAC_REPORT_SITES, mac_lines):
            site_lines[line] = name
        # Five emitters have identical text and one deepest function frame;
        # their enclosing branch anchors distinguish the actual emit site.
        def unique_line(text):
            matches = [
                first_line + offset for offset, line in enumerate(source)
                if line.strip() == text
            ]
            self.assertEqual(1, len(matches), text)
            return matches[0]

        self.assertLess(
            unique_line("if is_jump:"), mac_lines[0],
        )
        self.assertLess(mac_lines[0], unique_line("if is_ufm:"))
        self.assertLess(unique_line("if is_ufm:"), mac_lines[1])
        self.assertLess(mac_lines[1], unique_line("if is_server:"))
        self.assertLess(unique_line("if is_server:"), mac_lines[2])
        self.assertLess(mac_lines[2], unique_line("if is_air:"))
        self.assertLess(unique_line("if is_air:"), mac_lines[3])
        self.assertLess(mac_lines[3], unique_line("# eth0_mac（共有）"))
        self.assertLess(unique_line("# eth0_mac（共有）"), mac_lines[4])
        self.assertLess(
            next(line for line, name in site_lines.items() if name == "census"),
            next(line for line, name in site_lines.items() if name == "jump_branch"),
            "_validate_eth_csv::census must precede the jump branch",
        )

        events = {name: [] for name in (*self._SETUP_SITES,
                                       *self._MAC_REPORT_SITES)}
        code = SETUP._validate_eth_csv.__code__

        def trace(frame, event, _arg):
            if event == "line" and frame.f_code is code:
                name = site_lines.get(frame.f_lineno)
                if name is not None:
                    # At a line event, frame is the deepest executing frame.
                    events[name].append((frame.f_code.co_name,
                                         frame.f_locals.get("row_n"),
                                         frame.f_locals.get("row_type")))
            return trace

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "02-devices_config.csv"
            with path.open("w", newline="", encoding="utf-8") as stream:
                csv.writer(stream).writerows((HEADER, *rows))
            previous_trace = sys.gettrace()
            try:
                sys.settrace(trace)
                errors, _warnings = SETUP._validate_eth_csv(str(path))
            finally:
                sys.settrace(previous_trace)
        return errors, events

    def _check(self, rows: list[list[str]], duplicate: str | None) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "02-devices_config.csv"
            with path.open("w", newline="", encoding="utf-8") as stream:
                csv.writer(stream).writerows((HEADER, *rows))
            errors, warnings = SETUP._validate_eth_csv(str(path))
            if duplicate is None:
                self.assertEqual([], errors)
                self.assertEqual([], warnings)
                self.assertEqual(
                    {item[1] for item in rows},
                    set(LOAD.load_device_types(path)),
                )
            else:
                with self.subTest(gate="setup"):
                    self.assertTrue(
                        any(duplicate in error for error in errors), errors,
                    )
                with self.subTest(gate="load"):
                    with self.assertRaisesRegex(LOAD.LoadError, duplicate):
                        LOAD.load_device_types(path)

    def test_distinct_jump_and_server_identities_are_admitted(self):
        self._check([
            row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10",
                "02:00:00:00:00:10"),
            row("EXAMPLE-SERVER01", "server", "198.51.100.20/24",
                "02:00:00:00:00:20"),
        ], None)

    def test_matching_production_and_air_may_share_ip_in_both_gates(self):
        production = row("EXAMPLE-SW01", "eth", "192.0.2.10",
                         "02:00:00:00:00:11")
        production[2] = "oob-leaf"  # Production config intent is explicit.
        air = row("AIR-EXAMPLE-SW01", "air", "192.0.2.10",
                  "02:00:00:00:00:22")
        for rows in ([production, air], [air, production]):
            with self.subTest(first=rows[0][1]):
                with mock.patch.object(
                    SETUP, "_is_matching_production_air_pair",
                    wraps=SETUP._is_matching_production_air_pair,
                ) as pair_probe:
                    self._check(rows, None)
                self.assertEqual(1, pair_probe.call_count)

    def test_two_jump_rows_cannot_share_management_ip(self):
        self._check([
            row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10"),
            row("EXAMPLE-JUMP02", "eth_jump", "192.0.2.10"),
        ], "eth0_ip 重复")

    def test_jump_and_server_cannot_share_normalized_ip_in_either_order(self):
        jump = row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10")
        server = row("EXAMPLE-SERVER01", "server", "192.0.2.10/24")
        for rows in ([jump, server], [server, jump]):
            with self.subTest(first=rows[0][1]):
                self._check(rows, "eth0_ip 重复")

    def test_air_matching_name_exception_never_admits_jump(self):
        jump = row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10")
        air = row("AIR-EXAMPLE-JUMP01", "air", "192.0.2.10",
                  "02:00:00:00:00:20")
        for rows in ([jump, air], [air, jump]):
            with self.subTest(first=rows[0][1]):
                self._check(rows, "eth0_ip 重复")
                # Simulate a future widened production-type whitelist.  The
                # two in-census guards must still reject both row orders.
                with mock.patch.object(
                    SETUP, "_is_matching_production_air_pair", return_value=True,
                ) as pair_probe:
                    self._check(rows, "eth0_ip 重复")
                self.assertEqual(
                    0, pair_probe.call_count,
                    "jump exclusion must short-circuit before pair matching",
                )

    def test_census_and_report_sites_distinguish_bypass_from_suppression(self):
        jump = row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10")
        server = row("EXAMPLE-SERVER01", "server", "192.0.2.10/24")
        for rows in ([jump, server], [server, jump]):
            with self.subTest(first=rows[0][1]):
                errors, events = self._trace_setup_sites(rows)
                expected_census = [
                    ("_validate_eth_csv", row_number, item[1])
                    for row_number, item in enumerate(rows, start=2)
                ]
                self.assertEqual(
                    expected_census, events["census"],
                    "_validate_eth_csv::census was bypassed (M3)",
                )
                self.assertEqual(
                    [("_validate_eth_csv", 3, rows[1][1])],
                    events["duplicate_report"],
                    "_validate_eth_csv::duplicate_report was suppressed (M4)",
                )
                self.assertTrue(
                    any("eth0_ip 重复" in error for error in errors), errors,
                )

    def test_supplied_jump_mac_cannot_duplicate_other_row(self):
        jump = row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10",
                   "02:00:00:00:00:AA")
        server = row("EXAMPLE-SERVER01", "server", "192.0.2.20",
                     "02-00-00-00-00-aa")
        air = row("AIR-EXAMPLE-JUMP01", "air", "192.0.2.30",
                  "02-00-00-00-00-aa")
        production = row("EXAMPLE-SW01", "eth", "192.0.2.40",
                         "02-00-00-00-00-aa")
        production[2] = "oob-leaf"
        ufm = ["NA"] * len(HEADER)
        ufm[:7] = ["ufm01.example.test", "server_ufm", "", "192.0.2.50", "24", "192.0.2.1",
                   "02-00-00-00-00-aa"]
        cases = (
            ([jump, ufm], "ufm_mac_report"),
            ([jump, server], "server_mac_report"),
            ([server, jump], "jump_mac_report"),
            ([jump, air], "air_mac_report"),
            ([jump, production], "common_mac_report"),
        )
        for rows, expected_site in cases:
            with self.subTest(first=rows[0][1], second=rows[1][1]):
                self._check(rows, "eth0_mac 重复")
                _errors, events = self._trace_setup_sites(rows)
                for site in self._MAC_REPORT_SITES:
                    expected = (
                        [("_validate_eth_csv", 3, rows[1][1])]
                        if site == expected_site else []
                    )
                    self.assertEqual(
                        expected, events[site],
                        f"_validate_eth_csv::{site} emit-site mismatch",
                    )


def mac_row(hostname: str, kind: str, address: str, eth0_mac: str, eth1_mac: str) -> list[str]:
    """One schema-1 device row with both MAC columns and an eth1 address (I-041 fixture)."""
    values = ["NA"] * len(HEADER)
    template = "oob-leaf" if kind in {"eth", "eth_spx", "spx"} else "NA"
    values[:11] = [
        hostname, kind, template, address, "24", "192.0.2.1", eth0_mac,
        "198.51.100." + address.rsplit(".", 1)[1], "24", "198.51.100.1", eth1_mac,
    ]
    return values


def write_rows(path: Path, rows: list[list[str]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as stream:
        csv.writer(stream).writerows((HEADER, *rows))


def input_check(path: Path, *, switch_scope: str = "all"):
    """load's input-check call (validate_inputs passes methods_out); returns types, methods, stdout lines."""
    methods: dict[str, str] = {}
    out = io.StringIO()
    with redirect_stdout(out):
        types = LOAD.load_device_types(path, switch_scope=switch_scope, methods_out=methods)
    return types, methods, [line for line in out.getvalue().splitlines() if line.strip()]


class Eth1MacHintDirectTests(unittest.TestCase):
    """I-041 / P3b 2.2: a hint only when both MACs are given and eth1_mac is not eth0_mac + 1."""

    # Each pair is eth0_mac + 1 as a 48-bit number (P3b 2.2, carries included), written in the
    # spellings P3b 2.1 accepts (any case; ":", "-", "." or no separator, mixed).
    ADJACENT = (
        ("02:00:00:00:00:10", "02:00:00:00:00:11"),
        ("02:00:00:AB:00:10", "02:00:00:ab:00:11"),
        ("02-00-00-00-00-1A", "0200.0000.001b"),
        ("020000000020", "02:00:00:00:00:21"),
        ("02:00:00:00:00:ff", "02:00:00:00:01:00"),
        ("02:00:00:00:ff:ff", "02-00-00-01-00-00"),
    )
    # Both given and recognisable, but eth1_mac is not eth0_mac + 1.
    NOT_ADJACENT = (
        ("02:00:00:00:00:10", "02:00:00:00:00:13"),
        ("02-00-00-AB-00-10", "02-00-00-AB-00-20"),
        ("0200.0000.0030", "0200.0000.0032"),
        ("02:00:00:00:00:ff", "02:00:00:00:00:00"),
        ("02:00:00:00:00:41", "02:00:00:00:00:40"),
        ("02:00:00:00:00:50", "02:00:00:00:00:50"),
    )

    def _rows(self, kind: str, eth0_mac: str, eth1_mac: str) -> list[list[str]]:
        return [mac_row("EXAMPLE-SW01", kind, "192.0.2.11", eth0_mac, eth1_mac)]

    def test_adjacent_macs_print_no_hint(self):
        for kind in ("eth", "ib"):
            for eth0_mac, eth1_mac in self.ADJACENT:
                with self.subTest(kind=kind, eth0_mac=eth0_mac, eth1_mac=eth1_mac), \
                        tempfile.TemporaryDirectory() as name:
                    path = Path(name) / "02-devices_config.csv"
                    write_rows(path, self._rows(kind, eth0_mac, eth1_mac))
                    types, _methods, lines = input_check(path)
                    self.assertEqual(frozenset({kind}), types)
                    self.assertEqual([], lines)

    def test_not_adjacent_prints_one_hint_naming_the_device_and_both_macs(self):
        for kind in ("eth", "ib"):
            for eth0_mac, eth1_mac in self.NOT_ADJACENT:
                with self.subTest(kind=kind, eth0_mac=eth0_mac, eth1_mac=eth1_mac), \
                        tempfile.TemporaryDirectory() as name:
                    path = Path(name) / "02-devices_config.csv"
                    write_rows(path, self._rows(kind, eth0_mac, eth1_mac))
                    types, _methods, lines = input_check(path)
                    self.assertEqual(frozenset({kind}), types)
                    # I-041: one line with the device name, the two MACs and "请核对 eth1_mac".
                    self.assertEqual(1, len(lines), lines)
                    for token in ("EXAMPLE-SW01", eth0_mac, eth1_mac, "请核对 eth1_mac"):
                        self.assertIn(token, lines[0])
                    # P6: the hint is load's existing warning line, not an unlabelled print.
                    self.assertTrue(lines[0].startswith("[WARN] "), lines[0])

    def test_hint_never_changes_admission_methods_or_the_csv(self):
        # I-041 "不报错、不影响生成": the same rows with eth1 = eth0 + 1 and with a wrong eth1 give the
        # same device types and config methods, and the CSV file is not rewritten.
        with tempfile.TemporaryDirectory() as name:
            adjacent = Path(name) / "adjacent.csv"
            wrong = Path(name) / "wrong.csv"
            write_rows(adjacent, [
                mac_row("EXAMPLE-SW01", "eth", "192.0.2.11", "02:00:00:00:00:10", "02:00:00:00:00:11"),
                mac_row("EXAMPLE-IB01", "ib", "192.0.2.12", "02:00:00:00:00:20", "02:00:00:00:00:21"),
            ])
            write_rows(wrong, [
                mac_row("EXAMPLE-SW01", "eth", "192.0.2.11", "02:00:00:00:00:10", "02:00:00:00:00:19"),
                mac_row("EXAMPLE-IB01", "ib", "192.0.2.12", "02:00:00:00:00:20", "02:00:00:00:00:29"),
            ])
            before = wrong.read_bytes()
            expected_types, expected_methods, adjacent_lines = input_check(adjacent)
            types, methods, lines = input_check(wrong)
            self.assertEqual(expected_types, types)
            self.assertEqual(expected_methods, methods)
            self.assertEqual(before, wrong.read_bytes())
            self.assertEqual([], adjacent_lines)
            # One line per device, in CSV order.
            self.assertEqual(2, len(lines), lines)
            self.assertIn("EXAMPLE-SW01", lines[0])
            self.assertIn("EXAMPLE-IB01", lines[1])

    def test_missing_or_unrecognised_value_prints_no_hint_and_keeps_the_result(self):
        # P3b 2.2: one value missing (NA words) -> no judgement, no hint; a value that is not a MAC is
        # left to the existing diagnostics (I-041 load part adds no new error).
        missing = ("", "NA", "n/a", "None", "-", "null")
        unrecognised = ("02:00:00:00:00:1g", "unknown", "2:0:0:0:0:11", "02 00 00 00 00 11")
        cases = (
            [("02:00:00:00:00:10", value) for value in missing + unrecognised]
            + [(value, "02:00:00:00:00:11") for value in missing + unrecognised]
        )
        for eth0_mac, eth1_mac in cases:
            with self.subTest(eth0_mac=eth0_mac, eth1_mac=eth1_mac), \
                    tempfile.TemporaryDirectory() as name:
                path = Path(name) / "02-devices_config.csv"
                write_rows(path, self._rows("eth", eth0_mac, eth1_mac))
                types, methods, lines = input_check(path)
                self.assertEqual(frozenset({"eth"}), types)
                self.assertEqual({"example-sw01"}, set(methods))
                self.assertEqual([], lines)

    def test_jump_and_server_rows_keep_their_behaviour(self):
        # Q-026 (v3.1.16 WP-4): jump-row MACs follow M4 (colon, dash, dot or bare 12-hex), and neither
        # jump nor server rows reach DHCP or the MAC links (the reason I-041 gives for the load hint):
        # no hint for them.
        rows = (
            mac_row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.21", "02:00:00:00:00:10", "02:00:00:00:00:13"),
            mac_row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.21", "020000000010", "0200.0000.0011"),
            mac_row("EXAMPLE-SERVER01", "server_mgmt", "192.0.2.22", "02:00:00:00:00:20", "02:00:00:00:00:29"),
        )
        for item in rows:
            with self.subTest(kind=item[1], eth0_mac=item[6]), tempfile.TemporaryDirectory() as name:
                path = Path(name) / "02-devices_config.csv"
                write_rows(path, [item])
                types, _methods, lines = input_check(path)
                self.assertEqual(frozenset({item[1]}), types)
                self.assertEqual([], lines)
        refused = (
            ("2:0:0:0:0:10", "02:00:00:00:00:11", "eth0_mac="),
            ("02:00:00:00:00:10", "02 00 00 00 00 11", "eth1_mac="),
        )
        for eth0_mac, eth1_mac, field in refused:
            with self.subTest(jump_refused=field), tempfile.TemporaryDirectory() as name:
                path = Path(name) / "02-devices_config.csv"
                write_rows(path, [mac_row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.21", eth0_mac, eth1_mac)])
                with self.assertRaisesRegex(LOAD.LoadError, field):
                    input_check(path)

    def test_v1_short_switch_row_keeps_the_v1_tolerance(self):
        # Schema 1 lets a row omit its trailing empty cells (project_contract.require_device_csv_row_width:
        # "V1 keeps its historical tolerance for omitted trailing empty cells").  A row that stops before
        # eth1_mac has no eth1_mac: a missing value, so no hint, and the input check admits it as before
        # (guide :347 "缺值/无效走原诊断 … 退出码不变").
        full = mac_row("EXAMPLE-IB01", "ib", "192.0.2.12", "02:00:00:00:00:20", "02:00:00:00:00:29")
        for width in (7, 10):
            with self.subTest(columns=width), tempfile.TemporaryDirectory() as name:
                path = Path(name) / "02-devices_config.csv"
                write_rows(path, [full[:width]])
                types, methods, lines = input_check(path)
                self.assertEqual(frozenset({"ib"}), types)
                self.assertEqual({"example-ib01"}, set(methods))
                self.assertEqual([], lines)
        # A short row that still reaches eth1_mac is judged like any other row.
        with self.subTest(columns=11), tempfile.TemporaryDirectory() as name:
            path = Path(name) / "02-devices_config.csv"
            write_rows(path, [full[:11]])
            _types, _methods, lines = input_check(path)
            self.assertEqual(1, len(lines), lines)
            self.assertIn("EXAMPLE-IB01", lines[0])

    def test_only_devices_of_the_selected_switch_scope_are_hinted(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "02-devices_config.csv"
            write_rows(path, [
                mac_row("EXAMPLE-SW01", "eth", "192.0.2.11", "02:00:00:00:00:10", "02:00:00:00:00:19"),
                mac_row("EXAMPLE-IB01", "ib", "192.0.2.12", "02:00:00:00:00:20", "02:00:00:00:00:29"),
            ])
            types, _methods, lines = input_check(path, switch_scope="ib")
            self.assertEqual(frozenset({"ib"}), types)
            self.assertEqual(1, len(lines), lines)
            self.assertIn("EXAMPLE-IB01", lines[0])


class Eth1MacHintWorkflowTests(unittest.TestCase):
    """I-041 across load's input check and the real DHCP (c1) and MAC-link (d-hostname2mac) readers."""

    WRONG_ETH1 = {"EXAMPLE-SW02": ("02:00:00:00:01:21", "02:00:00:00:01:99"),
                  "EXAMPLE-IB02": ("02:00:00:00:02:21", "02:00:00:00:02:7f")}

    def _inventory(self, path: Path, *, wrong: bool) -> None:
        def eth1(hostname, adjacent):
            return self.WRONG_ETH1[hostname][1] if wrong else adjacent
        write_rows(path, [
            mac_row("EXAMPLE-SW01", "eth", "192.0.2.11", "02:00:00:00:01:10", "02:00:00:00:01:11"),
            mac_row("EXAMPLE-SW02", "eth", "192.0.2.12", "02:00:00:00:01:20",
                    eth1("EXAMPLE-SW02", "02:00:00:00:01:21")),
            mac_row("EXAMPLE-IB01", "ib", "192.0.2.13", "02:00:00:00:02:10", "02:00:00:00:02:11"),
            mac_row("EXAMPLE-IB02", "ib", "192.0.2.14", "02:00:00:00:02:20",
                    eth1("EXAMPLE-IB02", "02:00:00:00:02:21")),
        ])

    @staticmethod
    def _products(path: Path, hosts: Path):
        """What load publishes from the CSV: the DHCP host file (c1) and the MAC-link inventory (d)."""
        records, errors = DHCP.validate(DHCP.load_csv(str(path)))
        if errors:
            raise AssertionError(errors)
        with redirect_stdout(io.StringIO()):
            DHCP.write_hosts(str(hosts), records)
        # The first line is the generation time stamp.
        text = hosts.read_text(encoding="utf-8").split("\n", 1)[1]
        devices = PUBLISHER.load_csv(str(path))
        links = sorted(
            (PUBLISHER._mac_filename(device[field]), device["hostname"], field)
            for device in devices.values() for field in ("eth0_mac", "eth1_mac") if device[field]
        )
        return text, devices, links

    def test_input_check_hints_and_the_published_products_are_otherwise_unchanged(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            adjacent, wrong = root / "adjacent.csv", root / "wrong.csv"
            self._inventory(adjacent, wrong=False)
            self._inventory(wrong, wrong=True)
            expected_types, expected_methods, adjacent_lines = input_check(adjacent)
            types, methods, lines = input_check(wrong)
            self.assertEqual((expected_types, expected_methods), (types, methods))
            self.assertEqual([], adjacent_lines)
            # One hint per device with a wrong eth1_mac, in CSV order (I-041).
            self.assertEqual(2, len(lines), lines)
            for line, (hostname, (_adjacent, written)) in zip(lines, self.WRONG_ETH1.items()):
                for token in (hostname, written, "请核对 eth1_mac"):
                    self.assertIn(token, line)
            # I-041 "不影响任何的操作": eth1_mac still feeds DHCP and the MAC links exactly as written.
            # The products for the wrong CSV are the adjacent products with only that value replaced.
            text, devices, links = self._products(adjacent, root / "adjacent.hosts")
            for adjacent_mac, written in self.WRONG_ETH1.values():
                text = text.replace(adjacent_mac, written)
                for device in devices.values():
                    if device["eth1_mac"] == adjacent_mac:
                        device["eth1_mac"] = written
                links = sorted(
                    (PUBLISHER._mac_filename(written) if link == PUBLISHER._mac_filename(adjacent_mac)
                     else link, host, field) for link, host, field in links
                )
            self.assertEqual((text, devices, links), self._products(wrong, root / "wrong.hosts"))

    def test_one_load_prints_each_hint_once(self):
        # validate_inputs is load's input check; the post-DHCP re-read of the generated CSV must not
        # repeat the hint (I-041: one line per device).
        class Boundary(Exception):
            pass

        with tempfile.TemporaryDirectory() as name:
            project = Path(name) / "project"
            project.mkdir()
            self._inventory(project / "02-devices_config.csv", wrong=True)
            settings = SimpleNamespace(
                schema_version=LOAD.GLOBAL_SCHEMA_VERSION, http_enabled=False, versions={},
            )
            args = SimpleNamespace(switch_scope="all", deployment_scope="all", dry_run=True, p2p_file=None)
            out = io.StringIO()
            with mock.patch.object(LOAD, "_load_global_document", return_value={}), \
                    mock.patch.object(LOAD, "load_global", return_value=settings), \
                    mock.patch.object(LOAD, "find_placeholder_password_sections", return_value=()), \
                    mock.patch.object(LOAD, "apply_subnet_service_ips", side_effect=lambda s, _p: s), \
                    mock.patch.object(LOAD, "_subnet_source_token", return_value=("subnet",)), \
                    mock.patch.object(LOAD, "validate_subnet_file", return_value=None), \
                    mock.patch.object(LOAD, "select_p2p", side_effect=Boundary), \
                    redirect_stdout(out), self.assertRaises(Boundary):
                LOAD.validate_inputs(
                    project, args, allow_management_key_generation=False, host_role="workstation",
                )
            lines = [line for line in out.getvalue().splitlines() if line.strip()]
            self.assertEqual(2, len(lines), lines)
            for line, hostname in zip(lines, self.WRONG_ETH1):
                self.assertIn(hostname, line)

            ztp = Path(name) / "ztp"
            generated = ztp / "config/isc-dhcp-server/02-devices_config.csv"
            generated.parent.mkdir(parents=True)
            self._inventory(generated, wrong=True)
            out = io.StringIO()
            with mock.patch.object(LOAD, "ZTP_DIR", ztp), redirect_stdout(out):
                types = LOAD._device_types_after_dhcp(frozenset({"eth", "ib"}), dry_run=False)
            self.assertEqual(frozenset({"eth", "ib"}), types)
            self.assertEqual("", out.getvalue())


if __name__ == "__main__":
    unittest.main()
