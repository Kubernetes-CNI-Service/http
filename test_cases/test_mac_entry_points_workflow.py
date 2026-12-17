"""I-018 point 3 (v3.1.7 H10 WP-7): every script that reads a MAC from the device CSV follows one spelling rule.

Expectations come from the shared fixture test_cases/fixtures/mac_spellings.tsv (owner 2026-11-07, P3b points
5-7): each line's second column is the lowercase colon form, MISSING or INVALID.  The tests read that column
directly and never call the shared MAC function to compute an expectation.

Sources:
- 问题文档 I-018 期望 3 (:1106「普查所有读 eth0_mac」): the entry points accept colon, dash, dot or no separator in
  any case, and write one spelling (lowercase colon; links are the 12 lowercase digits);
- P3b :53 (one normalized spelling), :67 (c1 no longer accepts blank-separated groups), :163 (dhcp runtime inventory
  only changes its CSV side);
- 04 Q-026 (owner 2026-11-10, H10b-O9 (a)): eth_jump rows keep the colon-or-dash rule shared with 11-load until K2;
- v3.1.7 guide WP-7 (:1242-1250): a missing value keeps each script's own "missing" handling, an unreadable one
  each script's own invalid handling, and the setup message stays ``eth0_mac 无效：'<原值>'``.
"""
from __future__ import annotations

import contextlib
import csv
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from test_cases.module_loader import load_script


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "test_cases/fixtures/mac_spellings.tsv"
SETUP = load_script("mac_entry_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
LOAD = load_script("mac_entry_load", ROOT / "DAY0-Prepare/11-load.py")
GENERATOR = load_script(
    "mac_entry_generator", ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py",
)
DHCP = load_script("mac_entry_dhcp", ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py")
PUBLISHER = load_script("mac_entry_publisher", ROOT / "ztp/config/cumulus/d-hostname2mac.py")
PROBE = load_script("mac_entry_probe", ROOT / "ztp/tools/environment_probe.py")
DYNAMIC = load_script("mac_entry_dynamic", ROOT / "ztp/tools/dynamic_air_inventory.py")
RUNTIME = load_script("mac_entry_runtime", ROOT / "ztp/tools/dhcp_runtime_inventory.py")
HTML = load_script("mac_entry_html", ROOT / "monitor/generate-monitor-html.py")

# Schema v1 layout used by the setup gate tests (same columns as DAY0-Prepare/template/02-devices_config.csv v1).
V1_HEADER = (
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
    "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
    "vrf_default", "vlan_id", "svi_ip", "netmask", "vrr_ip", "vrr_mac",
    "vlan_ports", "bgp_asn", "bgp_ports", "bond_ports", "bond_type",
    "bond_mac", "peerlink_ports", "vrl", "evpn_vrf", "evpn_l3vni",
    "evpn_l3vlan", "dhcp_relay", "evpn_l2vni", "evpn_l2vlan", "svi_ip",
    "netmask", "vrr_ip", "vrr_mac", "vlan_ports",
)
# Schema v2 layout read by the generators: base(12) + 2 VLAN groups + fixed(7) + 4 EVPN groups.
V2_HEADER = (
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw", "eth0_mac",
    "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
) + ("vlan_id", "svi_ip", "netmask", "vlan_ports") * 2 + (
    "bgp_asn", "bgp_ports", "bond_ports", "bond_type", "bond_mac",
    "peerlink_ports", "vrl",
) + (
    "evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay", "evpn_l2vni",
    "evpn_l2vlan", "svi_ip", "netmask", "vlan_ports",
) * 4
RUNTIME_HEADER = (
    "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac"
)
# The MAC a MISSING or INVALID cell would have meant; the runtime side reports it in the colon form.
OTHER_MAC = "02:00:00:00:00:05"


def fixture_rows() -> list[tuple[str, str]]:
    lines = FIXTURE.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "input\texpected", lines[0]
    rows = [tuple(line.split("\t")) for line in lines[1:]]
    assert all(len(row) == 2 for row in rows), rows
    return rows


def valid_rows() -> list[tuple[str, str]]:
    return [row for row in fixture_rows() if row[1] not in {"MISSING", "INVALID"}]


def write_rows(path: Path, header, rows) -> Path:
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(header)
        writer.writerows(rows)
    return path


def v1_row(hostname: str, kind: str, address: str, eth0_mac: str = "NA", eth1_mac: str = "NA") -> list[str]:
    values = ["NA"] * len(V1_HEADER)
    values[:7] = [hostname, kind, "oob-leaf" if kind == "eth" else "NA", address, "24", "192.0.2.1", eth0_mac]
    values[10] = eth1_mac
    return values


def ufm_row(eth0_mac: str) -> list[str]:
    values = ["NA"] * len(V1_HEADER)
    values[:7] = ["ufm01.example.test", "server_ufm", "", "192.0.2.50", "24", "192.0.2.1", eth0_mac]
    return values


def v2_row(hostname: str, kind: str, address: str, eth0_mac: str) -> list[str]:
    values = ["NA"] * len(V2_HEADER)
    values[:7] = [hostname, kind, "leaf" if kind == "eth" else "NA", address, "24", address.rsplit(".", 1)[0] + ".1",
                  eth0_mac]
    return values


def setup_errors(directory: Path, rows) -> list[str]:
    path = write_rows(directory / "02-devices_config.csv", V1_HEADER, rows)
    with contextlib.redirect_stdout(io.StringIO()):
        errors, _warnings = SETUP._validate_eth_csv(str(path))
    return errors


def load_ib(directory: Path, rows):
    inventory = write_rows(directory / "02-devices_config.csv", V2_HEADER, rows)
    with mock.patch.multiple(
        GENERATOR, _CSV_FILE=str(inventory), _load_global_document=mock.DEFAULT,
    ) as patched, contextlib.redirect_stdout(io.StringIO()):
        patched["_load_global_document"].return_value = ({}, 2)
        return GENERATOR._load_csv_ib()


def ib_row(hostname: str, address: str, eth0_mac: str) -> list[str]:
    values = ["NA"] * len(V2_HEADER)
    values[:7] = [hostname, "ib", "NA", address, "24", "203.0.113.1", eth0_mac]
    return values


def eth_interface_row(hostname: str, address: str, eth0_mac: str, eth1_mac: str = "NA") -> list[str]:
    return [hostname, "eth", "leaf", address, "24", "192.0.2.1", eth0_mac, "NA", "NA", "NA", eth1_mac, "NA"]


class MacEntryPointsWorkflowTests(unittest.TestCase):
    def test_setup_accepts_every_valid_spelling_and_names_the_invalid_ones(self):
        # 问题文档 :1106; P3b :48-65; guide WP-7 第 1 条: every non-jump branch (server_ufm, server, air, the
        # Ethernet/NVOS common eth0 check and eth1) follows the fixture; the message text is unchanged.
        cases = (
            ("eth", "eth0_mac", lambda mac: v1_row("EXAMPLE-SW01", "eth", "192.0.2.10", mac),
             None, "eth0_mac 无效：'{}'"),
            ("eth", "eth1_mac", lambda mac: v1_row("EXAMPLE-SW01", "eth", "192.0.2.10", eth1_mac=mac),
             None, "eth1_mac 无效：'{}'"),
            ("server", "eth0_mac", lambda mac: v1_row("EXAMPLE-SERVER01", "server", "198.51.100.20/24", mac),
             None, "eth0_mac 无效：'{}'"),
            ("air", "eth0_mac", lambda mac: v1_row("AIR-EXAMPLE-SW01", "air", "192.0.2.30", mac),
             "eth0_mac 为空（AIR 设备必填）", "eth0_mac 无效：'{}'"),
            ("server_ufm", "eth0_mac", ufm_row,
             "eth0_mac 无效（server_ufm 必填）：'{}'", "eth0_mac 无效（server_ufm 必填）：'{}'"),
        )
        for kind, field, make_row, missing_message, invalid_message in cases:
            for value, expected in fixture_rows():
                with self.subTest(type=kind, field=field, value=value, expected=expected), \
                        tempfile.TemporaryDirectory() as directory:
                    errors = [
                        error for error in setup_errors(Path(directory), [make_row(value)])
                        if field in error
                    ]
                    if expected == "INVALID":
                        self.assertTrue(
                            any(invalid_message.format(value.strip()) in error for error in errors), errors,
                        )
                    elif expected == "MISSING" and missing_message is not None:
                        self.assertTrue(
                            any(missing_message.format(value.strip()) in error for error in errors), errors,
                        )
                    else:
                        self.assertEqual([], errors)

    def test_jump_rows_keep_the_load_spelling(self):
        # v3.1.16 WP-4 Q-026: eth_jump rows now follow the unified M4 spelling contract in both
        # 01-a-setup.py (_validate_eth_csv, _eth_jump_inventory_errors) and 11-load.py
        # (load_device_types, _eth_jump_inventory_errors), pinned against mac_spellings.tsv.
        for field in ("eth0_mac", "eth1_mac"):
            for value, expected in fixture_rows():
                with self.subTest(field=field, value=value, expected=expected), \
                        tempfile.TemporaryDirectory() as directory:
                    row = (v1_row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10", eth0_mac=value)
                           if field == "eth0_mac" else
                           v1_row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10", eth1_mac=value))
                    errors = [error for error in setup_errors(Path(directory), [row]) if field in error]
                    path = Path(directory) / "02-devices_config.csv"
                    if expected == "INVALID":
                        if field == "eth0_mac":
                            self.assertTrue(
                                any(f"eth0_mac 无效：'{value.strip()}'" in error for error in errors), errors,
                            )
                            with self.assertRaisesRegex(LOAD.LoadError, "eth_jump eth0_mac="):
                                LOAD.load_device_types(path)
                        else:
                            self.assertTrue(any("无效" in error for error in errors), errors)
                            with self.assertRaisesRegex(LOAD.LoadError, "type=eth_jump .*eth1_mac="):
                                LOAD.load_device_types(path)
                    else:
                        self.assertEqual([], errors)
                        self.assertEqual({"eth_jump"}, set(LOAD.load_device_types(path)))

    def test_generated_artifacts_use_one_spelling(self):
        # 问题文档 :1106; 开发计划 §3 H10「MAC（6 套口径收成一套）」; P3b :53: c1, d-hostname2mac and the 90-c2 IB
        # path write the same MAC whatever the CSV spelling: DHCP "hardware ethernet" in lowercase colon form,
        # latest_yaml links named <12 lowercase digits>.yaml, the YAML MAC scalar quoted identically.
        for value, expected in fixture_rows():
            with self.subTest(value=value, expected=expected), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                inventory = write_rows(
                    root / "02-devices_config.csv", V2_HEADER,
                    [v2_row("EXAMPLE-LEAF01", "eth", "192.0.2.11", value)],
                )
                with self.subTest(script="c1-generate_dhcp"):
                    records = DHCP.load_csv(str(inventory), schema_version=2)
                    valid, errors = DHCP.validate(records)
                    if expected == "INVALID":
                        self.assertTrue(any("MAC 格式无效" in error for error in errors), errors)
                    elif expected == "MISSING":
                        self.assertEqual([], errors)
                        self.assertTrue(valid[0]["identity_pending"])
                    else:
                        self.assertEqual([], errors)
                        hosts = root / "dhcpd_eth.hosts"
                        with contextlib.redirect_stdout(io.StringIO()):
                            DHCP.write_hosts(str(hosts), valid)
                        self.assertIn(f"hardware ethernet {expected};", hosts.read_text(encoding="utf-8"))

                with self.subTest(script="d-hostname2mac"), contextlib.redirect_stdout(io.StringIO()):
                    if expected == "INVALID":
                        with self.assertRaisesRegex(ValueError, "第 2 行"):
                            PUBLISHER.load_csv(str(inventory))
                    elif expected == "MISSING":
                        self.assertTrue(PUBLISHER.load_csv(str(inventory))["example-leaf01"]["identity_pending"])
                    else:
                        device = PUBLISHER.load_csv(str(inventory))["example-leaf01"]
                        latest = root / "latest_yaml"
                        latest.mkdir()
                        PUBLISHER._make_symlink(
                            str(latest), device["eth0_mac"], "EXAMPLE-LEAF01", "eth0", device["eth0_ip_cidr"],
                        )
                        self.assertEqual(
                            [expected.replace(":", "") + ".yaml"], sorted(path.name for path in latest.iterdir()),
                        )

                with self.subTest(script="90-c2 IB"):
                    devices, load_errors = load_ib(root, [ib_row("ib01.example.test", "203.0.113.11", value)])
                    field_errors = GENERATOR._validate_fields_ib(devices)
                    self.assertEqual([], load_errors)
                    if expected == "INVALID":
                        self.assertTrue(any("eth0_mac=" in error for error in field_errors), field_errors)
                    elif expected == "MISSING":
                        self.assertEqual([], field_errors)
                        self.assertEqual("", devices[0]["eth0_mac"])
                    else:
                        self.assertEqual([], field_errors)
                        self.assertEqual(
                            json.dumps(expected), GENERATOR._yaml_scalar_finalize(devices[0]["eth0_mac"]),
                        )

    def test_duplicate_mac_is_found_across_spellings(self):
        # 00 原则 :15 (normalize, then check strictly); P3b :53; guide WP-7 第 1、2 条 (duplicate keys use the
        # normalized value): one MAC written as colon on one row and dot or no separator on another is a duplicate.
        spellings = [value for value, expected in valid_rows() if expected == "02:00:00:00:00:01"]
        self.assertGreaterEqual(len(spellings), 4, spellings)
        first = spellings[0]
        for other in spellings[1:]:
            with self.subTest(gate="setup", first=first, other=other), \
                    tempfile.TemporaryDirectory() as directory:
                errors = setup_errors(Path(directory), [
                    v1_row("EXAMPLE-SW01", "eth", "192.0.2.10", first),
                    v1_row("EXAMPLE-SERVER01", "server", "198.51.100.20/24", other),
                ])
                self.assertTrue(any("eth0_mac 重复" in error for error in errors), errors)
                self.assertFalse(any("eth0_mac 无效" in error for error in errors), errors)
            with self.subTest(gate="90-c2 Ethernet", first=first, other=other):
                mac_map: dict[str, list[str]] = {}
                GENERATOR._populate_device_csv_interfaces(
                    eth_interface_row("EXAMPLE-LEAF01", "192.0.2.11", first), "EXAMPLE-LEAF01", {}, mac_map,
                )
                GENERATOR._populate_device_csv_interfaces(
                    eth_interface_row("EXAMPLE-LEAF02", "192.0.2.12", "NA", other), "EXAMPLE-LEAF02", {}, mac_map,
                )
                duplicate_errors = GENERATOR._collect_duplicate_value_errors({}, mac_map, ["earlier error"])
                self.assertTrue(any("重复 eth0_mac=" in error for error in duplicate_errors), duplicate_errors)
            with self.subTest(gate="90-c2 Ethernet eth0 key", first=first, other=other):
                # guide WP-7 第 2 条: both duplicate keys (eth0 and eth1) use the normalized value; here the other
                # spelling sits on eth0 so the eth0 key is checked on its own.
                mac_map = {}
                GENERATOR._populate_device_csv_interfaces(
                    eth_interface_row("EXAMPLE-LEAF01", "192.0.2.11", first), "EXAMPLE-LEAF01", {}, mac_map,
                )
                GENERATOR._populate_device_csv_interfaces(
                    eth_interface_row("EXAMPLE-LEAF02", "192.0.2.12", other), "EXAMPLE-LEAF02", {}, mac_map,
                )
                duplicate_errors = GENERATOR._collect_duplicate_value_errors({}, mac_map, ["earlier error"])
                self.assertTrue(any("重复 eth0_mac=" in error for error in duplicate_errors), duplicate_errors)
            with self.subTest(gate="90-c2 IB", first=first, other=other), \
                    tempfile.TemporaryDirectory() as directory:
                devices, load_errors = load_ib(Path(directory), [
                    ib_row("ib01.example.test", "203.0.113.11", first),
                    ib_row("ib02.example.test", "203.0.113.12", other),
                ])
                self.assertEqual([], load_errors)
                self.assertTrue(
                    any("重复 eth0_mac=" in error for error in GENERATOR._check_duplicates_ib(devices)),
                    GENERATOR._check_duplicates_ib(devices),
                )

    def test_runtime_readers_follow_the_csv_rule(self):
        # 问题文档 :1106; P3b :163; guide WP-7 第 5～8 条: the environment probe, the CSV side of the dynamic AIR and
        # DHCP runtime inventories and the monitor page inventory read every valid spelling as one MAC that matches
        # the colon form reported at run time (AIR JSON, lease, device, ZTP report); MISSING and INVALID are each
        # reader's "missing" (dynamic_air_inventory.py::static_air_lease_fallbacks and
        # generate-monitor-html.py::load_ztp_status look the CSV MAC up by its 12 digits).
        for value, expected in fixture_rows():
            runtime_mac = OTHER_MAC if expected in {"MISSING", "INVALID"} else expected
            with self.subTest(value=value, expected=expected), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                missing = expected in {"MISSING", "INVALID"}
                with self.subTest(reader="environment_probe"):
                    probe_header = ("hostname", "type", "eth0_ip", "netmask", "eth0_mac")
                    prod_csv = write_rows(
                        root / "prod.csv", probe_header, [("EXAMPLE-LEAF01", "eth", "192.0.2.11", "24", value)],
                    )
                    air_csv = write_rows(
                        root / "air.csv", probe_header,
                        [("AIR-EXAMPLE-LEAF01", "air", "192.0.2.11", "24", "02:00:00:00:0f:01")],
                    )
                    prod = PROBE.load_inventory(str(prod_csv), "prod")[0]
                    air = PROBE.load_inventory(str(air_csv), "air")[0]
                    if missing:
                        with self.assertRaisesRegex(RuntimeError, "unknown eth0 MAC"):
                            PROBE.classify_identity("", runtime_mac, prod, air)
                    else:
                        self.assertEqual("prod", PROBE.classify_identity("", runtime_mac, prod, air))

                if not missing:
                    with self.subTest(reader="environment_probe device side"):
                        # guide WP-7 第 5 条「设备一侧读到的 MAC 也过它」: the device may report any valid spelling of the
                        # MAC the colon inventory row holds.
                        colon_csv = write_rows(
                            root / "prod-colon.csv", probe_header,
                            [("EXAMPLE-LEAF01", "eth", "192.0.2.11", "24", expected)],
                        )
                        colon_prod = PROBE.load_inventory(str(colon_csv), "prod")[0]
                        self.assertEqual("prod", PROBE.classify_identity("", value, colon_prod, air))

                with self.subTest(reader="dynamic_air_inventory"):
                    inventory = write_rows(root / "02-devices_config.csv", RUNTIME_HEADER.split(","), [[
                        "AIR-EXAMPLE-BORDER01", "air", "border", "192.0.2.30", "24", "192.0.2.1", value,
                        "", "", "", "",
                    ]])
                    air_json = root / "p2p-air.json"
                    air_json.write_text(json.dumps({"content": {"nodes": {
                        "AIR-EXAMPLE-OLD-FW01": {
                            "os": "cumulus-vx-5.16.4",
                            "management_interfaces": {"eth0": {"mac_address": runtime_mac}},
                        },
                    }}}), encoding="utf-8")
                    leases = root / "dhcpd.leases"
                    leases.write_text(
                        "lease 192.0.2.21 {\n  binding state active;\n"
                        f"  hardware ethernet {runtime_mac};\n  }}\n",
                        encoding="utf-8",
                    )
                    transitions = DYNAMIC.static_air_lease_fallbacks(inventory, air_json=air_json, leases=leases)
                    self.assertEqual(
                        [] if missing else [("AIR-EXAMPLE-BORDER01", expected.replace(":", ""), "192.0.2.21")],
                        [(item["hostname"], item["mac_plain"], item["ip"]) for item in transitions],
                    )

                eth_inventory = write_rows(root / "eth.csv", RUNTIME_HEADER.split(","), [[
                    "EXAMPLE-LEAF01", "eth", "leaf", "192.0.2.11", "24", "192.0.2.1", value, "", "", "", "",
                ]])
                with self.subTest(reader="dhcp_runtime_inventory"):
                    known = RUNTIME.inventory_macs(eth_inventory)
                    self.assertEqual(set() if missing else {expected}, known)

                with self.subTest(reader="generate-monitor-html"):
                    report_dir = root / "ztp-status" / "20260830_170000"
                    report_dir.mkdir(parents=True)
                    discovered = "DISCOVERED-CUMULUS-" + runtime_mac.replace(":", "")
                    (report_dir / "report.json").write_text(json.dumps({
                        "project": "mac-spelling", "generated_at": "2026-08-30T17:00:00+08:00",
                        "devices": [{
                            "hostname": discovered, "type": "eth", "ip": "192.0.2.21",
                            "mac": runtime_mac, "unbound_identity": True, "stages": {}, "overall": "pending",
                        }],
                    }), encoding="utf-8")
                    with contextlib.redirect_stdout(io.StringIO()):
                        status = HTML.load_ztp_status(report_dir.parent, eth_inventory)
                    self.assertEqual(
                        [discovered] if missing else ["EXAMPLE-LEAF01"],
                        [device["hostname"] for device in status.get("devices", [])],
                    )


if __name__ == "__main__":
    unittest.main()
