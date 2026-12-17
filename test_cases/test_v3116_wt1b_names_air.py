#!/usr/bin/env python3
"""v3.1.16 WT-1B (WP-3 NAMES + 1A/2A AIR pairing + DHCP host-label collision) tests.

Covers:
1. 1A & 2A AIR -> Production pairing equivalence across c1-generate_dhcp.py,
   90-c2-generate_configs.py, and d-hostname2mac.py.
2. Same-network short_key deduplication vs cross-network coexistence, preserving
   d-hostname2mac.py::_validate_publish_names flat-directory YAML filename checks.
3. ISC DHCP write_hosts cross-family global `host <label>` collision disambiguation
   while keeping `option host-name "<raw CSV hostname>";` and single-family labels.
4. Elimination of bare boundary-less `endswith` in 90-c2 DOT description patching,
   plus ETH short_key and explicit 04-device-aliases.csv resolution.
5. 90-c2 CLI target short-name / exact-FQDN matching and M4 vrr_mac / bond_mac.
6. Q-164 NVOS DNS VRF 4-case invariance and Q-177 / P-082 minimal NTP invariance.
"""

from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

import yaml

from test_cases.module_loader import load_script


ROOT = Path(__file__).resolve().parents[1]
DHCP = load_script(
    "v3116_wt1b_c1_dhcp",
    ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
)
C2 = load_script(
    "v3116_wt1b_90_c2",
    ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py",
)
PUBLISHER = load_script(
    "v3116_wt1b_d_publisher",
    ROOT / "ztp/config/cumulus/d-hostname2mac.py",
)


def _write_prod_csv(path: Path, prod_rows: list[tuple[str, str]]) -> Path:
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow((
            "hostname", "type", "template", "eth0_ip", "netmask",
            "eth0_gw", "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac",
        ))
        for idx, (hostname, dev_type) in enumerate(prod_rows, start=1):
            writer.writerow((
                hostname, dev_type, "leaf", f"192.0.2.{10 + idx}", "24",
                "192.0.2.1", f"02:00:00:00:10:{idx:02x}", "NA", "NA", "NA", "NA",
            ))
    return path


def _publisher_devices(prod_rows: list[tuple[str, str]]) -> dict[str, dict[str, object]]:
    devices: dict[str, dict[str, object]] = {}
    for idx, (hostname, dev_type) in enumerate(prod_rows, start=1):
        key = hostname.casefold()
        if key in devices:
            key = f"{idx}:{key}"
        devices[key] = {
            "hostname": hostname,
            "dev_type": dev_type,
            "template": "leaf",
            "eth0_ip_cidr": f"192.0.2.{10 + idx}/24",
            "eth0_gw": "192.0.2.1",
            "eth0_mac": f"02:00:00:00:10:{idx:02x}",
            "has_eth1": False,
            "eth1_ip_cidr": "",
            "eth1_gw": "",
            "eth1_mac": "",
            "identity_pending": False,
        }
    return devices


class Wt1bNamesAndAirContractTests(unittest.TestCase):
    def test_1a_and_2a_air_production_pairing_equivalence_across_three_generators(self) -> None:
        positive_vectors = (
            (
                "exact_short_key_priority_over_suffix",
                "AIR-SITE01-leaf01",
                [("SITE01-leaf01", "eth_spx"), ("leaf01", "eth")],
                "SITE01-leaf01",
                "eth_spx",
            ),
            (
                "fqdn_production_row_site_prefixed_air",
                "AIR-SITE01-leaf01",
                [("leaf01.corp.example", "spx")],
                "leaf01.corp.example",
                "spx",
            ),
            (
                "longest_hyphen_bounded_suffix_wins",
                "AIR-SITE01-oobofoob-pod3-leaf03",
                [("pod3-leaf03", "eth"), ("oobofoob-pod3-leaf03.corp.example", "eth_spx")],
                "oobofoob-pod3-leaf03.corp.example",
                "eth_spx",
            ),
        )
        for label, air_host, prod_rows, expected_prod, expected_type in positive_vectors:
            with self.subTest(vector=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                csv_path = _write_prod_csv(root / "02-devices_config.csv", prod_rows)

                # 1) c1-generate_dhcp.py
                resolved = DHCP.inherit_air_records_from_production(
                    str(csv_path),
                    [{
                        "src": f"p2p-air.json:content.nodes.{air_host}",
                        "hostname": air_host,
                        "ip": "",
                        "mac": "02:00:00:00:20:01",
                        "type": "eth",
                        "iface": "eth0",
                        "netmask": "24",
                    }],
                )
                self.assertEqual(expected_prod, resolved[0]["production_hostname"])
                winner_idx = [h for h, _ in prod_rows].index(expected_prod) + 1
                prod_rec = {
                    "hostname": expected_prod,
                    "type": expected_type,
                    "ip": f"192.0.2.{10 + winner_idx}",
                }
                air_rec_no_cache = {"hostname": air_host, "type": "air"}
                self.assertTrue(DHCP._production_air_pair(air_rec_no_cache, prod_rec))
                for other_host, other_type in prod_rows:
                    if other_host != expected_prod:
                        other_rec = {"hostname": other_host, "type": other_type}
                        all_prod_recs = [
                            {"hostname": h, "type": t} for h, t in prod_rows
                        ]
                        self.assertFalse(
                            DHCP._production_air_pair(
                                air_rec_no_cache,
                                other_rec,
                                production_records=all_prod_recs,
                            )
                        )

                # 2) d-hostname2mac.py (2A)
                pub_devices = _publisher_devices(prod_rows)
                matched_pub = PUBLISHER._match_air_production_device(air_host, pub_devices)
                self.assertEqual(expected_prod, matched_pub["hostname"])
                self.assertEqual(
                    expected_prod,
                    PUBLISHER._production_for_air_device(
                        {"hostname": air_host, "dev_type": "air"}, pub_devices,
                    )["hostname"],
                )
                self.assertEqual(
                    expected_type,
                    PUBLISHER._effective_cumulus_type(
                        {"hostname": air_host, "dev_type": "air"}, pub_devices,
                    ),
                )

                # 3) 90-c2-generate_configs.py (_lookup_air_device + generate_air_hostname_configs)
                air_info = {air_host.casefold(): {"hostname": air_host}}
                prod_names = [h for h, _ in prod_rows]
                matched_c2 = [
                    h for h in prod_names
                    if C2._lookup_air_device(
                        air_info, h, production_hostnames=prod_names,
                    ) is not None
                ]
                self.assertEqual([expected_prod], matched_c2)

                # Full generate_air_hostname_configs round-trip on identical vector
                service = root / "cumulus"
                template = service / "template"
                p2p_out = template / "P2P/output-p2p"
                p2p_out.mkdir(parents=True)
                (service / "default.yaml").write_text(
                    "- set:\n    system:\n      date-time:\n        timezone: Etc/UTC\n",
                    encoding="utf-8",
                )
                global_file = template / "01-global.yaml"
                global_file.write_text(
                    "schema_version: 1\ncommon: {}\nswitches:\n"
                    "- eth:\n    version: 5.18.1\n    system:\n"
                    "      date-time:\n        timezone: Etc/UTC\n",
                    encoding="utf-8",
                )
                empty_csv = template / "02-devices_config.csv"
                empty_csv.write_text("hostname,type,template\n", encoding="utf-8")
                (p2p_out / "p2p-air.json").write_text(
                    json.dumps({
                        "content": {
                            "nodes": {
                                air_host: {
                                    "os": "cumulus-vx-5.18.1",
                                    "management_interfaces": {
                                        "eth0": {"mac_address": "02:00:00:00:20:01"},
                                    },
                                },
                            },
                            "links": [],
                        },
                    }),
                    encoding="utf-8",
                )
                prod_dir = root / "prod_yaml"
                prod_dir.mkdir()
                for idx, (host, _) in enumerate(prod_rows, start=1):
                    (prod_dir / f"{host}.yaml").write_text(
                        "- set:\n"
                        "    interface:\n"
                        f"      swp{idx}:\n"
                        "        type: swp\n"
                        "    system:\n"
                        f"      hostname: {host}\n",
                        encoding="utf-8",
                    )
                air_dir = root / "air_yaml"
                with mock.patch.multiple(
                    C2,
                    SCRIPT_DIR=str(template),
                    _GLOBAL_FILE=str(global_file),
                    _CSV_FILE=str(empty_csv),
                    P2P_INPUT_DIR=str(template / "P2P"),
                    P2P_OUTPUT_DIR=str(p2p_out),
                ), contextlib.redirect_stdout(io.StringIO()):
                    C2.generate_air_hostname_configs(str(prod_dir), str(air_dir))
                manifest = json.loads((air_dir / "air-config-manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(1, len(manifest["devices"]))
                self.assertEqual("full", manifest["devices"][0]["profile"])
                self.assertEqual(expected_prod, manifest["devices"][0]["source_hostname"])

        rejected_vectors = (
            ("no_hyphen_boundary_xleaf01", "AIR-SITE01-xleaf01", [("leaf01", "spx")]),
            ("underscore_boundary_rejected", "AIR-SITE01_leaf01", [("leaf01", "spx")]),
            ("missing_air_prefix_rejected", "SITE01-leaf01", [("leaf01", "spx"), ("SITE01-leaf01", "spx")]),
            ("air_host_placeholder_rejected", "AIR-host", [("host", "spx")]),
        )
        for label, air_host, prod_rows in rejected_vectors:
            with self.subTest(rejected=label), tempfile.TemporaryDirectory() as tmp:
                csv_path = _write_prod_csv(Path(tmp) / "02-devices_config.csv", prod_rows)
                with self.assertRaises(ValueError):
                    DHCP.inherit_air_records_from_production(
                        str(csv_path),
                        [{"hostname": air_host, "mac": "02:00:00:00:20:09"}],
                    )
                pub_devices = _publisher_devices(prod_rows)
                with self.assertRaises(ValueError):
                    PUBLISHER._match_air_production_device(air_host, pub_devices)
                with self.assertRaises(ValueError):
                    PUBLISHER._production_for_air_device(
                        {"hostname": air_host, "dev_type": "air"}, pub_devices,
                    )
                self.assertEqual(
                    "air",
                    PUBLISHER._effective_cumulus_type(
                        {"hostname": air_host, "dev_type": "air"}, pub_devices,
                    ),
                )
                air_info = {air_host.casefold(): {"hostname": air_host}}
                prod_names = [h for h, _ in prod_rows]
                for prod_host in prod_names:
                    self.assertIsNone(
                        C2._lookup_air_device(
                            air_info, prod_host, production_hostnames=prod_names,
                        )
                    )

        # Equal-length tie REJECTED across all 3 generators
        tie_prod_rows = [("leaf01", "eth_spx"), ("LEAF01.corp.example", "spx")]
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = _write_prod_csv(Path(tmp) / "02-devices_config.csv", tie_prod_rows)
            with self.assertRaises(ValueError):
                DHCP.inherit_air_records_from_production(
                    str(csv_path),
                    [{"hostname": "AIR-SITE01-leaf01", "mac": "02:00:00:00:20:10"}],
                )
            pub_devices = _publisher_devices(tie_prod_rows)
            with self.assertRaises(ValueError):
                PUBLISHER._match_air_production_device("AIR-SITE01-leaf01", pub_devices)
            with self.assertRaises(ValueError):
                PUBLISHER._production_for_air_device(
                    {"hostname": "AIR-SITE01-leaf01", "dev_type": "air"}, pub_devices,
                )
            with self.assertRaises(ValueError):
                PUBLISHER._effective_cumulus_type(
                    {"hostname": "AIR-SITE01-leaf01", "dev_type": "air"}, pub_devices,
                )
            air_info = {"air-site01-leaf01": {"hostname": "AIR-SITE01-leaf01"}}
            tie_names = [h for h, _ in tie_prod_rows]
            with self.assertRaises(ValueError):
                C2._lookup_air_device(air_info, "leaf01", production_hostnames=tie_names)

    def test_same_network_short_key_collision_rejected_while_cross_network_passes(self) -> None:
        # 1) Same-network leaf01 + leaf01.corp.example REJECTED in c1, 90-c2 (eth & ib), and d-hostname2mac
        same_net_records = [
            {
                "src": "02-devices_config.csv:2", "hostname": "leaf01",
                "ip": "192.0.2.11", "mac": "02:00:00:00:30:01",
                "type": "eth", "iface": "eth0", "netmask": "24",
            },
            {
                "src": "02-devices_config.csv:3", "hostname": "leaf01.corp.example",
                "ip": "192.0.2.12", "mac": "02:00:00:00:30:02",
                "type": "eth_spx", "iface": "eth0", "netmask": "24",
            },
        ]
        _valid, c1_errors = DHCP.validate(same_net_records)
        self.assertTrue(any("重复" in err for err in c1_errors), c1_errors)

        owners: dict[str, str] = {}
        triage_errors: list[str] = []
        skipped: dict[str, int] = {}
        first = C2._triage_device_csv_row(
            ["leaf01", "eth", "leaf", "192.0.2.11", "24", "192.0.2.1",
             "02:00:00:00:30:01", "NA", "NA", "NA", "NA"],
            2, 11, 1, 1, triage_errors, skipped, owners,
        )
        second = C2._triage_device_csv_row(
            ["leaf01.corp.example", "eth", "leaf", "192.0.2.12", "24", "192.0.2.1",
             "02:00:00:00:30:02", "NA", "NA", "NA", "NA"],
            3, 11, 1, 1, triage_errors, skipped, owners,
        )
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        self.assertTrue(any("重复 hostname" in err for err in triage_errors), triage_errors)

        ib_dup_errors = C2._check_duplicates_ib([
            {
                "hostname": "sw01", "eth0_ip": "192.0.2.21",
                "eth0_mac": "02:00:00:00:30:11", "eth1_ip": "", "eth1_mac": "",
            },
            {
                "hostname": "sw01.ib.example", "eth0_ip": "192.0.2.22",
                "eth0_mac": "02:00:00:00:30:12", "eth1_ip": "", "eth1_mac": "",
            },
        ])
        self.assertTrue(any("重复 hostname" in err for err in ib_dup_errors), ib_dup_errors)

        with tempfile.TemporaryDirectory() as tmp:
            dup_csv = _write_prod_csv(
                Path(tmp) / "02-devices_config.csv",
                [("leaf01", "eth"), ("leaf01.corp.example", "eth")],
            )
            with self.assertRaisesRegex(ValueError, "hostname 重复"):
                PUBLISHER.load_csv(str(dup_csv))

        # 2) [t196u] Cross-network identical full hostname REJECTED fail-closed in c1 & d-hostname2mac
        cross_dup_rows = [("sw01", "eth"), ("sw01", "ib"), ("sw01", "nvl")]
        with tempfile.TemporaryDirectory() as tmp:
            cross_csv = _write_prod_csv(Path(tmp) / "02-devices_config.csv", cross_dup_rows)
            c1_recs = DHCP.load_csv(str(cross_csv))
            valid_cross, cross_errs = DHCP.validate(c1_recs)
            self.assertEqual(1, len(valid_cross))
            self.assertEqual(2, len(cross_errs), cross_errs)
            self.assertTrue(all("hostname 重复" in err for err in cross_errs), cross_errs)

            with self.assertRaisesRegex(ValueError, "hostname 重复"):
                PUBLISHER.load_csv(str(cross_csv))

            # Defense-in-depth flat-directory combine collision check on in-memory device dicts
            synthetic_same_file = _publisher_devices([("sw01", "ib"), ("sw01", "nvl")])
            name_collisions = PUBLISHER._validate_publish_names(synthetic_same_file)
            self.assertTrue(
                any("sw01.yaml" in err for err in name_collisions),
                name_collisions,
            )

            # Distinct FQDNs sw01.eth.example + sw01.ib.example + sw01.nvl.example share short_key cleanly
            fqdn_cross_csv = _write_prod_csv(
                Path(tmp) / "fqdn-cross.csv",
                [("sw01.eth.example", "eth"), ("sw01.ib.example", "ib"), ("sw01.nvl.example", "nvl")],
            )
            fqdn_c1_valid, fqdn_c1_errs = DHCP.validate(DHCP.load_csv(str(fqdn_cross_csv)))
            self.assertEqual([], fqdn_c1_errs)
            self.assertEqual(3, len(fqdn_c1_valid))

            fqdn_pub = PUBLISHER.load_csv(str(fqdn_cross_csv))
            self.assertEqual(3, len(fqdn_pub))
            self.assertEqual(
                {"eth", "ib", "nvl"},
                {item["dev_type"] for item in fqdn_pub.values()},
            )
            self.assertEqual([], PUBLISHER._validate_publish_names(fqdn_pub))

    def test_c1_write_hosts_disambiguates_colliding_cross_family_labels_preserving_hostname_option(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dhcp_dir = root / "dhcp"
            dhcp_dir.mkdir()
            global_file = dhcp_dir / "01-global.yaml"
            global_file.write_text(
                "schema_version: 1\n"
                "common:\n"
                "  mgmt:\n"
                "    http:\n"
                "      status: enabled\n"
                "      address: 192.0.2.2\n"
                "    ztp:\n"
                "      status: enabled\n"
                "      ztp_url_prefix: /ztp\n",
                encoding="utf-8",
            )
            subnet_file = dhcp_dir / "02-subnet_config.csv"
            subnet_file.write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n"
                "mgmt,192.0.2.0,255.255.255.0,192.0.2.150,192.0.2.200,"
                "192.0.2.1,192.0.2.2,oob,yes\n",
                encoding="utf-8",
            )
            devices_file = dhcp_dir / "02-devices_config.csv"

            @contextlib.contextmanager
            def noop_lock(_http_root):
                yield

            # [t196u] Identical cross-network full hostnames in CSV MUST abort DHCP.main() fail-closed
            with devices_file.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow((
                    "hostname", "type", "template", "eth0_ip", "netmask",
                    "eth0_gw", "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac",
                ))
                writer.writerows([
                    ("sw01", "eth", "leaf", "192.0.2.11", "24", "192.0.2.1",
                     "02:00:00:00:40:01", "NA", "NA", "NA", "NA"),
                    ("sw01", "ib", "NA", "192.0.2.21", "24", "192.0.2.1",
                     "02:00:00:00:40:11", "NA", "NA", "NA", "NA"),
                ])
            with mock.patch.multiple(
                DHCP,
                HTTP_ROOT=str(root),
                SCRIPT_DIR=str(dhcp_dir),
                OUTPUT_ETH=str(dhcp_dir / "dhcpd_eth.hosts"),
                OUTPUT_IB=str(dhcp_dir / "dhcpd_ib.hosts"),
                OUTPUT_NVL=str(dhcp_dir / "dhcpd_nvl.hosts"),
                OUTPUT_CONF=str(dhcp_dir / "dhcpd.conf"),
                OUTPUT_MANIFEST=str(dhcp_dir / "dhcp-release-manifest.json"),
                SUBNET_CSV=str(subnet_file),
                GLOBAL_YAML=str(global_file),
                P2P_AIR_JSON=str(dhcp_dir / "absent-p2p-air.json"),
                DEVICES_CSV=str(devices_file),
                _AUTO_YES=False,
                deployment_lock=noop_lock,
                stop_native_ztp_monitors=lambda _root: (),
            ), mock.patch.object(sys, "argv", ["c1-generate_dhcp.py", "-y"]), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as dup_exit:
                    DHCP.main()
            self.assertNotEqual(0, dup_exit.exception.code)

            # Valid [t196u] CSV with distinct full hostnames where eth `sw01-eth0` and ib `sw01` (eth0)
            # collide on default ISC DHCP label `sw01-eth0`, plus distinct cross-network FQDNs:
            with devices_file.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow((
                    "hostname", "type", "template", "eth0_ip", "netmask",
                    "eth0_gw", "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac",
                ))
                writer.writerows([
                    ("sw01-eth0", "eth", "leaf", "192.0.2.11", "24", "192.0.2.1",
                     "02:00:00:00:40:01", "NA", "NA", "NA", "NA"),
                    ("leaf-plain01", "eth", "leaf", "192.0.2.12", "24", "192.0.2.1",
                     "02:00:00:00:40:02", "NA", "NA", "NA", "NA"),
                    ("sw01", "ib", "NA", "192.0.2.21", "24", "192.0.2.1",
                     "02:00:00:00:40:11", "NA", "NA", "NA", "NA"),
                    ("ib-only01", "ib", "NA", "192.0.2.22", "24", "192.0.2.1",
                     "02:00:00:00:40:12", "NA", "NA", "NA", "NA"),
                    ("sw01.nvl.example", "nvl", "NA", "192.0.2.31", "24", "192.0.2.1",
                     "02:00:00:00:40:21", "NA", "NA", "NA", "NA"),
                ])

            with mock.patch.multiple(
                DHCP,
                HTTP_ROOT=str(root),
                SCRIPT_DIR=str(dhcp_dir),
                OUTPUT_ETH=str(dhcp_dir / "dhcpd_eth.hosts"),
                OUTPUT_IB=str(dhcp_dir / "dhcpd_ib.hosts"),
                OUTPUT_NVL=str(dhcp_dir / "dhcpd_nvl.hosts"),
                OUTPUT_CONF=str(dhcp_dir / "dhcpd.conf"),
                OUTPUT_MANIFEST=str(dhcp_dir / "dhcp-release-manifest.json"),
                SUBNET_CSV=str(subnet_file),
                GLOBAL_YAML=str(global_file),
                P2P_AIR_JSON=str(dhcp_dir / "absent-p2p-air.json"),
                DEVICES_CSV=str(devices_file),
                _AUTO_YES=False,
                deployment_lock=noop_lock,
                stop_native_ztp_monitors=lambda _root: (),
            ), mock.patch.object(sys, "argv", ["c1-generate_dhcp.py", "-y"]), \
                    contextlib.redirect_stdout(io.StringIO()):
                DHCP.main()

            eth_text = (dhcp_dir / "dhcpd_eth.hosts").read_text(encoding="utf-8")
            ib_text = (dhcp_dir / "dhcpd_ib.hosts").read_text(encoding="utf-8")
            nvl_text = (dhcp_dir / "dhcpd_nvl.hosts").read_text(encoding="utf-8")

            # Non-colliding labels stay 100% backward compatible
            self.assertIn("host leaf-plain01 {", eth_text)
            self.assertIn("host ib-only01-eth0 {", ib_text)
            self.assertIn("host sw01.nvl.example-eth0 {", nvl_text)

            # Colliding cross-family `sw01-eth0` labels disambiguate cleanly
            self.assertIn("host sw01-eth0-eth0 {", eth_text)
            self.assertIn("host ib-sw01-eth0 {", ib_text)
            self.assertNotIn("host sw01-eth0 {", eth_text)
            self.assertNotIn("host sw01-eth0 {", ib_text)

            # Raw CSV `option host-name` is preserved verbatim in all 3 files!
            self.assertIn('option host-name "sw01-eth0";', eth_text)
            self.assertIn('option host-name "sw01";', ib_text)
            self.assertIn('option host-name "sw01.nvl.example";', nvl_text)

            # Global ISC DHCP host-label namespace has ZERO duplicates across all 3 files
            all_labels = re.findall(
                r"(?m)^\s*host\s+([A-Za-z0-9._-]+)\s*\{",
                eth_text + "\n" + ib_text + "\n" + nvl_text,
            )
            self.assertEqual(len(all_labels), len({lbl.casefold() for lbl in all_labels}), all_labels)

            # Unit-level _assign_dhcp_host_labels + write_hosts cross-family IB/NVL label collision check
            assigned = DHCP._assign_dhcp_host_labels(
                {
                    "eth": [{
                        "hostname": "sw01", "type": "eth", "iface": "eth0",
                        "mac_norm": "02:00:00:00:41:01", "ip": "192.0.2.61", "dhcp_assignment": "fixed",
                    }],
                    "ib": [{
                        "hostname": "sw01", "type": "ib", "iface": "eth0",
                        "mac_norm": "02:00:00:00:41:11", "ip": "192.0.2.62", "dhcp_assignment": "fixed",
                    }],
                    "nvl": [{
                        "hostname": "sw01", "type": "nvl", "iface": "eth0",
                        "mac_norm": "02:00:00:00:41:21", "ip": "192.0.2.63", "dhcp_assignment": "fixed",
                    }],
                },
                owned_families={"eth", "ib", "nvl"},
            )
            for fam in ("eth", "ib", "nvl"):
                with contextlib.redirect_stdout(io.StringIO()):
                    DHCP.write_hosts(str(dhcp_dir / f"unit_{fam}.hosts"), assigned[fam])
            self.assertIn("host sw01 {", (dhcp_dir / "unit_eth.hosts").read_text(encoding="utf-8"))
            self.assertIn("host ib-sw01-eth0 {", (dhcp_dir / "unit_ib.hosts").read_text(encoding="utf-8"))
            self.assertIn("host nvl-sw01-eth0 {", (dhcp_dir / "unit_nvl.hosts").read_text(encoding="utf-8"))

        # merge_air_records deduplicates by (network_domain, short_key, iface)
        merged, skipped = DHCP.merge_air_records(
            [{
                "hostname": "AIR-leaf01.corp.example",
                "iface": "eth0",
                "type": "air",
                "ip": "192.0.2.50",
                "mac": "02:00:00:00:40:50",
            }],
            [{
                "hostname": "air-leaf01",
                "iface": "ETH0",
                "type": "air",
                "ip": "192.0.2.50",
                "mac": "0200.0000.4050",
            }],
        )
        self.assertEqual(1, len(merged))
        self.assertEqual(1, len(skipped))

    def test_c2_dot_descriptions_eliminate_bare_endswith_and_support_short_key_and_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p2p_in = root / "p2p"
            p2p_out = p2p_in / "output-p2p"
            p2p_out.mkdir(parents=True)

            csv_file = root / "02-devices_config.csv"
            csv_file.write_text(
                "hostname,type\n"
                "leaf01,eth\n"
                "leaf02,eth\n"
                "leaf03.corp.example,eth\n"
                "csv-border01.corp.example,eth\n",
                encoding="utf-8",
            )
            aliases_file = root / "04-device-aliases.csv"
            aliases_file.write_text(
                "P2P Device Name,Alias\n"
                "p2p-border-a,csv-border01\n",
                encoding="utf-8",
            )

            output_dir = root / "20261217_120000"
            output_dir.mkdir()
            for host in ("leaf01", "leaf02", "leaf03.corp.example", "csv-border01.corp.example"):
                ports = "      swp1:\n        type: swp\n"
                if host.startswith("csv-border01"):
                    ports += "      swp2:\n        type: swp\n"
                (output_dir / f"{host}.yaml").write_text(
                    "- set:\n"
                    "    interface:\n"
                    + ports
                    + "    system:\n"
                    f"      hostname: {host}\n",
                    encoding="utf-8",
                )

            dot_file = p2p_out / "topo-lldpq.dot"
            dot_bytes = (
                'graph "topo" {\n'
                '"xleaf01":"swp1" -- "spine01":"swp1"\n'
                '"site_leaf02":"swp1" -- "spine01":"swp2"\n'
                '"leaf03":"swp1" -- "spine01":"swp3"\n'
                '"p2p-border-a":"swp1" -- "spine01":"swp4"\n'
                '}\n'
            ).encode("utf-8")
            dot_file.write_bytes(dot_bytes)
            intent_file = p2p_out / "topo-description-intent.json"
            intent_file.write_text(
                json.dumps({
                    "schema_version": 1,
                    "source_workbook": "p2p.xlsx",
                    "lldpq_sha256": hashlib.sha256(dot_bytes).hexdigest(),
                    "empty_endpoints": [{
                        "device": "p2p-border-a",
                        "port": "swp2",
                        "source_port": "2/1",
                        "sheet": "Links",
                        "row": 5,
                    }],
                }),
                encoding="utf-8",
            )

            stdout = io.StringIO()
            with mock.patch.multiple(
                C2,
                _CSV_FILE=str(csv_file),
                P2P_INPUT_DIR=str(p2p_in),
                P2P_OUTPUT_DIR=str(p2p_out),
            ), contextlib.redirect_stdout(stdout):
                C2._run_patch_descriptions(str(dot_file), str(output_dir))

            report = stdout.getvalue()
            # Bare endswith (`xleaf01` -> `leaf01`, `site_leaf02` -> `leaf02`) MUST NOT match!
            self.assertIn("以下 2 台设备在 CSV 中有配置，但在 dot 文件中无任何连接记录", report)
            self.assertIn("  leaf01\n", report)
            self.assertIn("  leaf02\n", report)
            self.assertIn("  leaf01: （设备在 dot 文件中无任何连接记录）", report)
            self.assertIn("  leaf02: （设备在 dot 文件中无任何连接记录）", report)

            patched_dir = Path(str(output_dir) + "_with_desc")
            for untouched in ("leaf01", "leaf02"):
                doc = yaml.safe_load((patched_dir / f"{untouched}.yaml").read_text(encoding="utf-8"))
                self.assertNotIn("description", doc[0]["set"]["interface"]["swp1"])

            # FQDN leaf03.corp.example matches DOT short_key `leaf03`
            leaf03_doc = yaml.safe_load(
                (patched_dir / "leaf03.corp.example.yaml").read_text(encoding="utf-8")
            )
            self.assertEqual(
                "To:----spine01-----swp3",
                leaf03_doc[0]["set"]["interface"]["swp1"]["description"],
            )

            # 04-device-aliases.csv maps `p2p-border-a` <-> `csv-border01.corp.example`
            border_doc = yaml.safe_load(
                (patched_dir / "csv-border01.corp.example.yaml").read_text(encoding="utf-8")
            )
            self.assertEqual(
                "To:----spine01-----swp4",
                border_doc[0]["set"]["interface"]["swp1"]["description"],
            )
            self.assertEqual(
                "P2P:----UNUSED-----NO-PEER",
                border_doc[0]["set"]["interface"]["swp2"]["description"],
            )

            # Also verify _attach_splitter_profiles supports ETH short_key + 04-device-aliases.csv
            workbook = p2p_in / "topo.xlsx"
            workbook.write_bytes(b"synthetic workbook bytes")
            (p2p_in / "p2p.xlsx").symlink_to("topo.xlsx")
            inv_log = p2p_in / "01-inventory.log"
            map_log = p2p_in / "02-port-mapping.log"
            inv_log.write_bytes(b"inventory\n")
            map_log.write_bytes(b"mapping\n")
            sidecar = p2p_out / "topo-splitter-profiles.json"
            sidecar.write_text(
                json.dumps({
                    "schema_version": 1,
                    "source_workbook": "topo.xlsx",
                    "workbook_sha256": hashlib.sha256(workbook.read_bytes()).hexdigest(),
                    "inventory_sha256": hashlib.sha256(inv_log.read_bytes()).hexdigest(),
                    "port_mapping_sha256": hashlib.sha256(map_log.read_bytes()).hexdigest(),
                    "lldpq_sha256": hashlib.sha256(dot_bytes).hexdigest(),
                    "profiles": [
                        {"device": "p2p-border-a", "parent": "swp9", "profile": "1to8"},
                    ],
                }),
                encoding="utf-8",
            )
            dev_model = {"bgp_neighbors": ["swp9s0"]}
            with mock.patch.multiple(
                C2,
                _CSV_FILE=str(csv_file),
                P2P_INPUT_DIR=str(p2p_in),
                P2P_OUTPUT_DIR=str(p2p_out),
            ):
                C2._attach_splitter_profiles({"csv-border01.corp.example": dev_model})
            self.assertEqual({"swp9": "1to8"}, dev_model["splitter_profiles"])

    def test_c2_cli_target_short_and_fqdn_matching_and_m4_redundancy_mac(self) -> None:
        # Short target (no '.') matches FQDN via same_device; dotted target requires exact FQDN
        self.assertTrue(C2._matches_cli_target("leaf01.corp.example", "leaf01"))
        self.assertTrue(C2._matches_cli_target("leaf01.corp.example", "LEAF01"))
        self.assertFalse(C2._matches_cli_target("xleaf01.corp.example", "leaf01"))
        self.assertTrue(C2._matches_cli_target("leaf01.corp.example", "leaf01.corp.example"))
        self.assertFalse(C2._matches_cli_target("leaf01.other.example", "leaf01.corp.example"))
        self.assertFalse(C2._matches_cli_target("leaf01", "leaf01.corp.example"))

        # M4 spellings for bond_mac & vrr_mac normalize to lowercase colon while keeping non-zero unicast
        for spelling in ("02-00-00-00-01-00", "0200.0000.0100", "020000000100", "02:00:00:00:01:00"):
            groups = C2._csv_parse_bond_groups(
                "swp1", "mlag", spelling, "leaf01.bond_ports", [], schema_version=2,
            )
            self.assertEqual("02:00:00:00:01:00", groups[0]["mac-address"])

        for bad_mac in ("00:00:00:00:00:00", "0000.0000.0000", "01:00:00:00:01:00", "0100.0000.0100"):
            with self.assertRaisesRegex(ValueError, "非零 unicast"):
                C2._csv_parse_bond_groups(
                    "swp1", "mlag", bad_mac, "leaf01.bond_ports", [], schema_version=2,
                )

        evpn = C2._csv_parse_evpn_group([
            "BLUE", "4001", "401", "false", "10100", "100",
            "192.0.2.253", "24", "192.0.2.254", "0200.5e00.0164", "swp1",
        ], schema_version=1)
        self.assertEqual("02:00:5e:00:01:64", evpn["vrr_mac"])

    def test_q164_nvos_dns_vrf_and_q177_p082_ntp_invariance(self) -> None:
        base = {
            "dns": {"server": {"192.0.2.53": {"vrf": "oob"}}},
            "ntp": {"server": {"192.0.2.123": {"iburst": "enabled", "state": "enabled"}}},
        }
        for family in ("ib", "nvl"):
            # Case 1: Global omits vrf -> inherited server vrf preserved, no mgmt injected for new list
            s_no_vrf = PUBLISHER._normalize_default_system(
                {}, {"dns": {"server": ["198.51.100.53"]}}, section=family,
            )
            self.assertEqual({"198.51.100.53": {}}, s_no_vrf["dns"]["server"])
            s_inherited = PUBLISHER._normalize_default_system(base, {}, section=family)
            self.assertEqual({"192.0.2.53": {"vrf": "oob"}}, s_inherited["dns"]["server"])

            # Case 2: Explicit named vrf -> preserved on server, no top-level dns.vrf
            s_named = PUBLISHER._normalize_default_system(
                base, {"dns": {"server": ["198.51.100.53"], "vrf": "mgmt-custom"}}, section=family,
            )
            self.assertNotIn("vrf", s_named["dns"])
            self.assertEqual({"198.51.100.53": {"vrf": "mgmt-custom"}}, s_named["dns"]["server"])

            # Case 3: Explicit empty vrf -> clears vrf, no top-level dns.vrf, no mgmt fallback
            s_empty = PUBLISHER._normalize_default_system(
                base, {"dns": {"server": ["198.51.100.53"], "vrf": ""}}, section=family,
            )
            self.assertNotIn("vrf", s_empty["dns"])
            self.assertEqual({"198.51.100.53": {}}, s_empty["dns"]["server"])

            # Q-177 & .10 P-082: minimal dual-param NTP + IPv6 `::` host narrow exception
            s_ntp = PUBLISHER._normalize_default_system(
                {},
                {"ntp": {"server": ["198.51.100.123", "2001:db8::123"]}},
                section=family,
            )
            self.assertEqual(
                {
                    "198.51.100.123": {"iburst": "enabled", "state": "enabled"},
                    "2001:db8::123": {"iburst": "enabled", "state": "enabled"},
                },
                s_ntp["ntp"]["server"],
            )
            self.assertNotIn("vrf", s_ntp["ntp"])

        # Case 4: ETH section defaults DNS and NTP VRF to mgmt when omitted/empty
        s_eth = PUBLISHER._normalize_default_system(
            {},
            {
                "dns": {"server": ["198.51.100.53"], "vrf": ""},
                "ntp": {"server": ["2001:db8::123"]},
            },
            section="eth",
        )
        self.assertEqual({"198.51.100.53": {"vrf": "mgmt"}}, s_eth["dns"]["server"])
        self.assertEqual("mgmt", s_eth["ntp"]["vrf"])

    def test_scoped_dhcp_generation_and_eth_hyphen_eth0_label_collision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dhcp_dir = root / "dhcp"
            dhcp_dir.mkdir()
            global_file = dhcp_dir / "01-global.yaml"
            global_file.write_text(
                "schema_version: 1\n"
                "common:\n"
                "  mgmt:\n"
                "    http:\n"
                "      status: enabled\n"
                "      address: 192.0.2.2\n"
                "    ztp:\n"
                "      status: enabled\n"
                "      ztp_url_prefix: /ztp\n",
                encoding="utf-8",
            )
            subnet_file = dhcp_dir / "02-subnet_config.csv"
            subnet_file.write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n"
                "mgmt,192.0.2.0,255.255.255.0,192.0.2.150,192.0.2.200,"
                "192.0.2.1,192.0.2.2,oob,yes\n",
                encoding="utf-8",
            )
            devices_file = dhcp_dir / "02-devices_config.csv"
            with devices_file.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow((
                    "hostname", "type", "template", "eth0_ip", "netmask",
                    "eth0_gw", "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac",
                ))
                writer.writerows([
                    ("sw01", "ib", "NA", "192.0.2.21", "24", "192.0.2.1",
                     "02:00:00:00:50:11", "NA", "NA", "NA", "NA"),
                ])
            # Seed preserved eth and nvl host files where nvl already owns `host sw01-eth0`
            (dhcp_dir / "dhcpd_eth.hosts").write_text(
                "##### Prior eth\n\nhost eth-keep01 {\n"
                "        hardware ethernet 02:00:00:00:50:01;\n"
                "        option host-name \"eth-keep01\";\n}\n",
                encoding="utf-8",
            )
            (dhcp_dir / "dhcpd_nvl.hosts").write_text(
                "##### Prior nvl\n\nhost sw01-eth0 {\n"
                "        hardware ethernet 02:00:00:00:50:21;\n"
                "        option host-name \"sw01\";\n}\n",
                encoding="utf-8",
            )

            @contextlib.contextmanager
            def noop_lock(_http_root):
                yield

            with mock.patch.multiple(
                DHCP,
                HTTP_ROOT=str(root),
                SCRIPT_DIR=str(dhcp_dir),
                OUTPUT_ETH=str(dhcp_dir / "dhcpd_eth.hosts"),
                OUTPUT_IB=str(dhcp_dir / "dhcpd_ib.hosts"),
                OUTPUT_NVL=str(dhcp_dir / "dhcpd_nvl.hosts"),
                OUTPUT_CONF=str(dhcp_dir / "dhcpd.conf"),
                OUTPUT_MANIFEST=str(dhcp_dir / "dhcp-release-manifest.json"),
                SUBNET_CSV=str(subnet_file),
                GLOBAL_YAML=str(global_file),
                P2P_AIR_JSON=str(dhcp_dir / "absent-p2p-air.json"),
                DEVICES_CSV=str(devices_file),
                _AUTO_YES=False,
                deployment_lock=noop_lock,
                stop_native_ztp_monitors=lambda _root: (),
            ), mock.patch.object(
                sys, "argv", ["c1-generate_dhcp.py", "-y", "--switch", "ib"],
            ), contextlib.redirect_stdout(io.StringIO()):
                DHCP.main()

            ib_text = (dhcp_dir / "dhcpd_ib.hosts").read_text(encoding="utf-8")
            self.assertIn("host ib-sw01-eth0 {", ib_text)
            self.assertIn('option host-name "sw01";', ib_text)

            # Direct write_hosts check when an ETH host named `sw01-eth0` collides with IB `sw01`
            mixed_path = dhcp_dir / "mixed.hosts"
            with contextlib.redirect_stdout(io.StringIO()):
                DHCP.write_hosts(
                    str(mixed_path),
                    [
                        {
                            "hostname": "sw01-eth0",
                            "type": "eth",
                            "iface": "eth0",
                            "mac_norm": "02:00:00:00:50:31",
                            "ip": "192.0.2.41",
                            "dhcp_assignment": "fixed",
                        },
                        {
                            "hostname": "sw01",
                            "type": "ib",
                            "iface": "eth0",
                            "mac_norm": "02:00:00:00:50:32",
                            "ip": "192.0.2.42",
                            "dhcp_assignment": "fixed",
                        },
                    ],
                )
            mixed_text = mixed_path.read_text(encoding="utf-8")
            mixed_labels = re.findall(r"(?m)^\s*host\s+([A-Za-z0-9._-]+)\s*\{", mixed_text)
            self.assertEqual(2, len({lbl.casefold() for lbl in mixed_labels}), mixed_labels)
            self.assertIn('option host-name "sw01-eth0";', mixed_text)
            self.assertIn('option host-name "sw01";', mixed_text)

    def test_end_to_end_fqdn_cumulus_air_combined_publish(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service = root / "ztp/config/cumulus"
            template = service / "template"
            p2p_out = template / "P2P/output-p2p"
            out_root = template / "99-output"
            p2p_out.mkdir(parents=True)
            out_root.mkdir(parents=True)

            (service / "default_5.18.1.yaml").write_text(
                "- set:\n    system:\n      date-time:\n        timezone: Etc/UTC\n",
                encoding="utf-8",
            )
            global_file = template / "01-global.yaml"
            global_file.write_text(
                "schema_version: 1\ncommon: {}\nswitches:\n"
                "- eth:\n    version: 5.18.1\n    system:\n"
                "      date-time:\n        timezone: Etc/UTC\n",
                encoding="utf-8",
            )
            devices_csv = template / "02-devices_config.csv"
            with devices_csv.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow((
                    "hostname", "type", "template", "eth0_ip", "netmask",
                    "eth0_gw", "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac",
                ))
                writer.writerows([
                    ("Staging-Border01.corp.example", "eth_spx", "border", "192.0.2.10", "24",
                     "192.0.2.1", "02:00:00:00:60:01", "NA", "NA", "NA", "NA"),
                    ("AIR-SITE01-Staging-Border01", "air", "border", "192.0.2.10", "24",
                     "192.0.2.1", "02:00:00:00:60:02", "NA", "NA", "NA", "NA"),
                ])

            (p2p_out / "p2p-air.json").write_text(
                json.dumps({
                    "content": {
                        "nodes": {
                            "AIR-SITE01-Staging-Border01": {
                                "os": "cumulus-vx-5.18.1",
                                "management_interfaces": {
                                    "eth0": {"mac_address": "02:00:00:00:60:02"},
                                },
                            },
                        },
                        "links": [],
                    },
                }),
                encoding="utf-8",
            )
            ts = "20261217_130000"
            prod_dir = out_root / ts
            air_dir = out_root / f"{ts}_air"
            prod_dir.mkdir()
            (prod_dir / "Staging-Border01.corp.example.yaml").write_text(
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
                "      hostname: Staging-Border01.corp.example\n",
                encoding="utf-8",
            )
            with mock.patch.multiple(
                C2,
                SCRIPT_DIR=str(template),
                _GLOBAL_FILE=str(global_file),
                _CSV_FILE=str(devices_csv),
                P2P_INPUT_DIR=str(template / "P2P"),
                P2P_OUTPUT_DIR=str(p2p_out),
            ), contextlib.redirect_stdout(io.StringIO()):
                C2.generate_air_hostname_configs(str(prod_dir), str(air_dir))

            loaded_devices = PUBLISHER.load_csv(str(devices_csv))
            contexts = [
                PUBLISHER._cumulus_dir_context(str(prod_dir)),
                PUBLISHER._cumulus_dir_context(str(air_dir)),
            ]
            with mock.patch.object(PUBLISHER, "_AUTO_YES", True), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(PUBLISHER._publish_combined_cumulus(contexts, loaded_devices))

            published = (service / "latest_yaml").resolve(strict=True)
            self.assertTrue((published / "Staging-Border01.corp.example.yaml").is_file())
            self.assertTrue((published / "AIR-SITE01-Staging-Border01.yaml").is_file())
            # Both production and AIR inherit eth_spx `.spx` markers under 2A!
            self.assertEqual(
                "eth_spx Staging-Border01.corp.example\n",
                (published / "020000006001.spx").read_text(encoding="utf-8"),
            )
            self.assertEqual(
                "eth_spx AIR-SITE01-Staging-Border01\n",
                (published / "020000006002.spx").read_text(encoding="utf-8"),
            )


if __name__ == "__main__":
    unittest.main()
