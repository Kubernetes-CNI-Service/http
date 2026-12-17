"""Direct and workflow tests for WT-1A2 (DAY0 setup/load/project_contract identity & Q-026 M4 MACs).

Covers:
- v3.1.16 §4.1 WP-4 Q-026: all 4 `eth_jump` MAC validation sites (`01-a-setup.py::_eth_jump_inventory_errors`,
  `01-a-setup.py::_validate_eth_csv`, `11-load.py::_eth_jump_inventory_errors` + `_device_csv_na`, and
  `11-load.py::load_device_types`) plus `11-load.py::_normalized_mac` against `mac_spellings.tsv`, and
  cross-spelling duplicate `eth0_mac` detection (`0200.0000.0010` vs `02:00:00:00:00:10`);
- v3.1.11 §6 P1-1 KEY & v3.1.16 §3.2 WP-3: network-scoped `(network, short_key)` deduplication in
  `01-a-setup.py` and `11-load.py` (same-network short+FQDN+trailing-dot rejection; cross-network `eth` +
  `ib` + `nvl` identical short-name coexistence; raw FQDN preservation through `_release_inventory` and
  `validate_and_publish_release`; `preflight_import_configs` missing-host range compression);
- v3.1.16 §3.2 item 1: `01-a-setup.py::_validate_xlsx` P2P <-> CSV cross-check with network-scoped
  `short_key` + `04-device-aliases.csv`;
- `tools/project_contract.py`: `normalize_redundancy_mac` M4 + non-zero unicast enforcement, and
  `open_release_inventory` AIR `short_key` indexing and domain uniqueness validation.
"""
from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

from openpyxl import Workbook

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from test_cases.module_loader import load_script  # noqa: E402
from tools import project_contract as CONTRACT  # noqa: E402

SETUP = load_script("wt1a2_day0_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
LOAD = load_script("wt1a2_day0_load", ROOT / "DAY0-Prepare/11-load.py")
MAC_FIXTURE = ROOT / "test_cases/fixtures/mac_spellings.tsv"

V1_HEADER = (
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
    "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
    "vrf_default", "vlan_id", "svi_ip", "netmask", "vrr_ip", "vrr_mac",
    "vlan_ports", "bgp_asn", "bgp_ports", "bond_ports", "bond_type",
    "bond_mac", "peerlink_ports", "vrl", "evpn_vrf", "evpn_l3vni",
    "evpn_l3vlan", "dhcp_relay", "evpn_l2vni", "evpn_l2vlan", "svi_ip",
    "netmask", "vrr_ip", "vrr_mac", "vlan_ports",
)


def _mac_spellings() -> list[tuple[str, str]]:
    lines = MAC_FIXTURE.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "input\texpected", lines[0]
    return [tuple(line.split("\t")) for line in lines[1:]]  # type: ignore[misc]


def _make_v1_row(
    hostname: str,
    kind: str,
    eth0_ip: str,
    *,
    template: str | None = None,
    eth0_mac: str = "NA",
    eth1_mac: str = "NA",
    vrr_mac: str = "NA",
) -> list[str]:
    tmpl = template if template is not None else ("oob-leaf" if kind in {"eth", "eth_spx", "spx"} else "NA")
    row = ["NA"] * len(V1_HEADER)
    row[:7] = [hostname, kind, tmpl, eth0_ip, "24", eth0_ip.rsplit(".", 1)[0] + ".1", eth0_mac]
    row[10] = eth1_mac
    row[17] = vrr_mac
    return row


def _write_csv(path: Path, rows: list[list[str]], header: tuple[str, ...] = V1_HEADER) -> Path:
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(header)
        writer.writerows(rows)
    return path


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class EthJumpM4FourSitesTests(unittest.TestCase):
    """Q-026 / ND-016-005: all 4 eth_jump MAC sites + _normalized_mac follow M4."""

    def test_all_four_eth_jump_mac_sites_match_mac_spellings_fixture(self) -> None:
        fields = [name.casefold() for name in V1_HEADER]
        for raw_value, expected in _mac_spellings():
            with self.subTest(raw_value=raw_value, expected=expected):
                # Site #1 & Site #3 direct: _eth_jump_inventory_errors on eth0_mac and eth1_mac.
                for col_idx, col_name in ((6, "eth0_mac"), (10, "eth1_mac")):
                    row = _make_v1_row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10")
                    row[col_idx] = raw_value
                    setup_inv_errs = SETUP._eth_jump_inventory_errors(
                        fields, row, SETUP._vna, schema_version=1,
                    )
                    load_inv_errs = LOAD._eth_jump_inventory_errors(
                        fields, row, LOAD._device_csv_na, schema_version=1,
                    )
                    if expected == "INVALID":
                        expected_token = f"{col_name}={raw_value.strip()!r} 无效"
                        self.assertIn(expected_token, setup_inv_errs)
                        self.assertIn(expected_token, load_inv_errs)
                    else:
                        self.assertEqual((), setup_inv_errs)
                        self.assertEqual((), load_inv_errs)

                # Site #2 & Site #4 via CSV entrypoints (_validate_eth_csv & load_device_types).
                with tempfile.TemporaryDirectory() as tmp:
                    csv_path = _write_csv(
                        Path(tmp) / "02-devices_config.csv",
                        [_make_v1_row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10", eth0_mac=raw_value)],
                    )
                    with contextlib.redirect_stdout(io.StringIO()):
                        setup_errs, _warns = SETUP._validate_eth_csv(str(csv_path))
                    if expected == "INVALID":
                        self.assertTrue(
                            any(f"eth0_mac 无效：'{raw_value.strip()}'" in err for err in setup_errs),
                            setup_errs,
                        )
                        with self.assertRaisesRegex(
                            LOAD.LoadError,
                            r"devices_config\.csv 第 2 行 eth_jump eth0_mac=.* 无效",
                        ):
                            LOAD.load_device_types(csv_path)
                    else:
                        self.assertEqual([], setup_errs)
                        self.assertEqual(frozenset({"eth_jump"}), LOAD.load_device_types(csv_path))

    def test_vrr_mac_on_jump_row_preserves_colon_dash_contract(self) -> None:
        fields = [name.casefold() for name in V1_HEADER]
        ok_row = _make_v1_row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10", vrr_mac="02:00:00:00:00:55")
        bad_row = _make_v1_row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10", vrr_mac="0200.0000.0055")
        self.assertEqual((), SETUP._eth_jump_inventory_errors(fields, ok_row, SETUP._vna, schema_version=1))
        self.assertEqual((), LOAD._eth_jump_inventory_errors(fields, ok_row, LOAD._device_csv_na, schema_version=1))
        self.assertTrue(any("vrr_mac" in e for e in SETUP._eth_jump_inventory_errors(fields, bad_row, SETUP._vna, schema_version=1)))
        self.assertTrue(any("vrr_mac" in e for e in LOAD._eth_jump_inventory_errors(fields, bad_row, LOAD._device_csv_na, schema_version=1)))

    def test_load_normalized_mac_aligns_strictly_with_m4(self) -> None:
        for raw_value, expected in _mac_spellings():
            with self.subTest(raw_value=raw_value):
                actual = LOAD._normalized_mac(raw_value)
                if expected in {"MISSING", "INVALID"}:
                    self.assertEqual("", actual)
                else:
                    self.assertEqual(expected, actual)

    def test_cross_spelling_eth0_mac_duplicates_rejected_in_setup_and_load(self) -> None:
        pairs = (
            (
                _make_v1_row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10", eth0_mac="0200.0000.0010"),
                _make_v1_row("EXAMPLE-LEAF01", "eth", "192.0.2.11", eth0_mac="02:00:00:00:00:10"),
            ),
            (
                _make_v1_row("EXAMPLE-LEAF01", "eth", "192.0.2.11", eth0_mac="020000000010"),
                _make_v1_row("EXAMPLE-JUMP01", "eth_jump", "192.0.2.10", eth0_mac="02-00-00-00-00-10"),
            ),
        )
        for first, second in pairs:
            with self.subTest(first=first[1], second=second[1]), tempfile.TemporaryDirectory() as tmp:
                csv_path = _write_csv(Path(tmp) / "02-devices_config.csv", [first, second])
                with contextlib.redirect_stdout(io.StringIO()):
                    setup_errs, _warns = SETUP._validate_eth_csv(str(csv_path))
                self.assertTrue(any("eth0_mac 重复" in err for err in setup_errs), setup_errs)
                with self.assertRaisesRegex(LOAD.LoadError, "eth0_mac 重复"):
                    LOAD.load_device_types(csv_path)


class ScopedShortKeyDay0Tests(unittest.TestCase):
    """v3.1.11 §6 P1-1 KEY & v3.1.16 §3.2: network-scoped short_key deduplication & inventory."""

    def test_same_network_fqdn_and_short_name_collide_in_setup_and_load(self) -> None:
        collision_cases = (
            (
                "eth",
                _make_v1_row("leaf01", "eth", "192.0.2.11", eth0_mac="02:00:00:00:00:11"),
                _make_v1_row("LEAF01.oob.example.", "eth", "192.0.2.12", eth0_mac="02:00:00:00:00:12"),
            ),
            (
                "eth",
                _make_v1_row("leaf01.site.example", "eth_spx", "192.0.2.11", eth0_mac="02:00:00:00:00:11"),
                _make_v1_row("leaf01", "eth", "192.0.2.12", eth0_mac="02:00:00:00:00:12"),
            ),
            (
                "ib",
                _make_v1_row("ib-sw01", "ib", "198.51.100.11", eth0_mac="02:00:00:00:00:21"),
                _make_v1_row("ib-sw01.ib.example", "ib", "198.51.100.12", eth0_mac="02:00:00:00:00:22"),
            ),
            (
                "nvl",
                _make_v1_row("nvl-sw01.nvl.example.", "nvl", "203.0.113.11", eth0_mac="02:00:00:00:00:31"),
                _make_v1_row("NVL-SW01", "nvl", "203.0.113.12", eth0_mac="02:00:00:00:00:32"),
            ),
            (
                "server",
                _make_v1_row("srv01", "server", "192.0.2.51", eth0_mac="02:00:00:00:00:51"),
                _make_v1_row("srv01.mgmt.example", "server_mgmt", "192.0.2.52", eth0_mac="02:00:00:00:00:52"),
            ),
        )
        for net, row_a, row_b in collision_cases:
            with self.subTest(net=net, a=row_a[0], b=row_b[0]), tempfile.TemporaryDirectory() as tmp:
                csv_path = _write_csv(Path(tmp) / "02-devices_config.csv", [row_a, row_b])
                with contextlib.redirect_stdout(io.StringIO()):
                    setup_errs, _warns = SETUP._validate_eth_csv(str(csv_path))
                self.assertTrue(
                    any(f"同网络({net})主机短名重复" in err for err in setup_errs),
                    setup_errs,
                )
                with self.assertRaisesRegex(LOAD.LoadError, "hostname 重复"):
                    LOAD.load_device_types(csv_path)
                if net != "server":
                    with self.assertRaisesRegex(LOAD.LoadError, "hostname 为空或重复"):
                        LOAD._release_inventory(csv_path)

    def test_cross_network_identical_short_names_coexist_and_preserve_raw_hostnames(self) -> None:
        header = V1_HEADER + ("config_method",)
        rows = [
            _make_v1_row("sw01.eth.example.", "eth", "192.0.2.11", eth0_mac="02:00:00:00:00:11") + ["ztp"],
            _make_v1_row("sw01.ib.example", "ib", "198.51.100.11", eth0_mac="02:00:00:00:00:21") + ["initial-setup"],
            _make_v1_row("sw01.nvl.example", "nvl", "203.0.113.11", eth0_mac="02:00:00:00:00:31") + ["ztp"],
            _make_v1_row("sw01.mgmt.example", "server_mgmt", "192.0.2.51", eth0_mac="02:00:00:00:00:51") + ["deploy_infra"],
        ]
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = _write_csv(Path(tmp) / "02-devices_config.csv", rows, header=header)
            with contextlib.redirect_stdout(io.StringIO()):
                setup_errs, setup_warns = SETUP._validate_eth_csv(str(csv_path))
            self.assertEqual([], setup_errs)
            self.assertEqual([], setup_warns)

            methods: dict[object, str] = {}
            types = LOAD.load_device_types(csv_path, schema_version=1, methods_out=methods)  # type: ignore[arg-type]
            self.assertEqual(frozenset({"eth", "ib", "nvl", "server_mgmt"}), types)
            self.assertEqual("ztp", methods["sw01.eth.example."])
            self.assertEqual("initial-setup", methods["sw01.ib.example"])
            self.assertEqual("ztp", methods["sw01.nvl.example"])
            self.assertEqual("deploy_infra", methods["sw01.mgmt.example"])

            release_records = LOAD._release_inventory(csv_path)
            self.assertEqual(
                [
                    ("sw01.eth.example.", "sw01.eth.example.", ("eth", "sw01"), "eth"),
                    ("sw01.ib.example", "sw01.ib.example", ("ib", "sw01"), "ib"),
                    ("sw01.nvl.example", "sw01.nvl.example", ("nvl", "sw01"), "nvl"),
                ],
                [(r["hostname"], r["hostname_key"], r["scoped_key"], r["type"]) for r in release_records],
            )

    def test_cross_network_identical_full_hostname_rejected_in_setup_and_load(self) -> None:
        """Owner Rule [t196u]: identical full hostname across networks must fail closed."""
        duplicate_cases = (
            (
                "eth_and_ib_short",
                _make_v1_row("sw01", "eth", "192.0.2.11", eth0_mac="02:00:00:00:00:11"),
                _make_v1_row("sw01", "ib", "198.51.100.11", eth0_mac="02:00:00:00:00:21"),
            ),
            (
                "ib_and_nvl_casefolded_fqdn",
                _make_v1_row("SW01.fabric.example", "ib", "198.51.100.11", eth0_mac="02:00:00:00:00:21"),
                _make_v1_row("sw01.fabric.example", "nvl", "203.0.113.11", eth0_mac="02:00:00:00:00:31"),
            ),
            (
                "eth_and_server_mgmt",
                _make_v1_row("sw01", "eth", "192.0.2.11", eth0_mac="02:00:00:00:00:11"),
                _make_v1_row("SW01", "server_mgmt", "192.0.2.51", eth0_mac="02:00:00:00:00:51"),
            ),
        )
        for label, row_a, row_b in duplicate_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                csv_path = _write_csv(Path(tmp) / "02-devices_config.csv", [row_a, row_b])
                with contextlib.redirect_stdout(io.StringIO()):
                    setup_errs, _warns = SETUP._validate_eth_csv(str(csv_path))
                self.assertTrue(
                    any("hostname 重复" in err for err in setup_errs),
                    setup_errs,
                )
                with self.assertRaisesRegex(LOAD.LoadError, "hostname 重复"):
                    LOAD.load_device_types(csv_path)
                with self.assertRaisesRegex(LOAD.LoadError, "hostname 为空或重复"):
                    LOAD._release_inventory(csv_path)

    def test_cross_network_same_hostname_end_to_end_validate_and_publish_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            project = root / "DAY0-Prepare" / "site"
            ztp = root / "ztp"
            dhcp_dir = ztp / "config/isc-dhcp-server"
            cumulus_release = project / "99-output-eth/20261217_120000_combine"
            nvos_release = project / "99-output-ib_nvl/20261217_120000-combine"
            for directory in (dhcp_dir, cumulus_release, nvos_release, ztp / "config/cumulus", ztp / "config/nvos"):
                directory.mkdir(parents=True, exist_ok=True)
            (ztp / "config/cumulus/latest_yaml").symlink_to(cumulus_release)
            (ztp / "config/nvos/latest_yaml").symlink_to(nvos_release)

            global_file = project / "01-global.yaml"
            global_file.write_text("schema_version: 2\ncommon: {}\n", encoding="utf-8")
            subnet_file = project / "02-dhcp-subnet_config.csv"
            subnet_file.write_text("shared_network,subnet\noob,192.0.2.0\n", encoding="utf-8")
            p2p_source = project / "site-p2p.xlsx"
            wb = Workbook()
            wb.save(p2p_source)
            wb.close()
            (project / "p2p.xlsx").symlink_to(p2p_source.name)

            devices_file = _write_csv(
                project / "02-devices_config.csv",
                [
                    _make_v1_row("sw01.oob.example", "eth", "192.0.2.11", eth0_mac="02:00:00:00:00:11"),
                    _make_v1_row("sw01.ib.example", "ib", "198.51.100.11", eth0_mac="02:00:00:00:00:21"),
                    _make_v1_row("sw01.nvl.example", "nvl", "203.0.113.11", eth0_mac="02:00:00:00:00:31"),
                ],
            )

            outputs = {}
            host_payloads = {
                "dhcpd.conf": "ddns-update-style none;\n",
                "dhcpd_eth.hosts": "host sw01.oob.example {\n  hardware ethernet 02:00:00:00:00:11;\n}\n",
                "dhcpd_ib.hosts": "host sw01.ib.example-eth0 {\n  hardware ethernet 02:00:00:00:00:21;\n}\n",
                "dhcpd_nvl.hosts": "host sw01.nvl.example-eth0 {\n  hardware ethernet 02:00:00:00:00:31;\n}\n",
            }
            for fname, content in host_payloads.items():
                fpath = dhcp_dir / fname
                fpath.write_text(content, encoding="utf-8")
                outputs[fname] = {"sha256": _sha256_file(fpath)}

            (dhcp_dir / "dhcp-release-manifest.json").write_text(
                json.dumps({
                    "schema_version": 1,
                    "release_id": "dhcp-cross-net",
                    "deployment_scope": "all",
                    "switch_scope": "all",
                    "counts": {"host_declarations_by_family": {"eth": 1, "ib": 1, "nvl": 1}},
                    "outputs": outputs,
                    "devices": [
                        {
                            "hostname": "sw01.oob.example", "type": "eth", "interface": "eth0",
                            "mac": "02:00:00:00:00:11", "identity_state": "identified",
                        },
                        {
                            "hostname": "sw01.ib.example", "type": "ib", "interface": "eth0",
                            "mac": "02:00:00:00:00:21", "identity_state": "identified",
                        },
                        {
                            "hostname": "sw01.nvl.example", "type": "nvl", "interface": "eth0",
                            "mac": "02:00:00:00:00:31", "identity_state": "identified",
                        },
                    ],
                }),
                encoding="utf-8",
            )

            # Cumulus release (Cumulus manifest devices omit "type", matching real d-hostname2mac.py)
            (cumulus_release / "sw01.oob.example.yaml").write_text("- set: {}\n", encoding="utf-8")
            (cumulus_release / "020000000011.yaml").symlink_to("sw01.oob.example.yaml")
            (cumulus_release / "default.yaml").write_text("- set: {}\n", encoding="utf-8")
            (cumulus_release / ".published-complete").write_text("ok\n", encoding="utf-8")
            (cumulus_release / "release-manifest.json").write_text(
                json.dumps({
                    "schema_version": 1,
                    "release_id": "cumulus-cross-net",
                    "deployment_scope": "all",
                    "switch_scope": "all",
                    "effective_default": "default.yaml",
                    "effective_default_sha256": _sha256_file(cumulus_release / "default.yaml"),
                    "devices": [{
                        "hostname": "sw01.oob.example",
                        "environment": "production",
                        "macs": ["02:00:00:00:00:11"],
                        "identity_state": "managed",
                        "config": "sw01.oob.example.yaml",
                        "config_sha256": _sha256_file(cumulus_release / "sw01.oob.example.yaml"),
                    }],
                }),
                encoding="utf-8",
            )

            for def_name in ("default_ib.yaml", "default_nvl.yaml"):
                def_path = nvos_release / def_name
                def_path.write_text("- set:\n    system:\n      timezone: UTC\n", encoding="utf-8")
                def_path.chmod(0o644)
            (nvos_release / "sw01.ib.example.yaml").write_text("- header: {}\n", encoding="utf-8")
            (nvos_release / "sw01.nvl.example.yaml").write_text("- header: {}\n", encoding="utf-8")
            (nvos_release / "020000000021.yaml").symlink_to("sw01.ib.example.yaml")
            (nvos_release / "020000000031.yaml").symlink_to("sw01.nvl.example.yaml")
            (nvos_release / ".published-complete").write_text("ok\n", encoding="utf-8")
            (nvos_release / "release-manifest.json").write_text(
                json.dumps({
                    "schema_version": 1,
                    "release_id": "nvos-cross-net",
                    "deployment_scope": "all",
                    "switch_scope": "all",
                    "effective_defaults": {
                        "ib": {
                            "name": "default_ib.yaml",
                            "sha256": _sha256_file(nvos_release / "default_ib.yaml"),
                            "size": (nvos_release / "default_ib.yaml").stat().st_size,
                        },
                        "nvl": {
                            "name": "default_nvl.yaml",
                            "sha256": _sha256_file(nvos_release / "default_nvl.yaml"),
                            "size": (nvos_release / "default_nvl.yaml").stat().st_size,
                        },
                    },
                    "devices": [
                        {
                            "hostname": "sw01.ib.example",
                            "type": "ib",
                            "macs": ["02:00:00:00:00:21"],
                            "identity_state": "managed",
                            "config": "sw01.ib.example.yaml",
                            "config_sha256": _sha256_file(nvos_release / "sw01.ib.example.yaml"),
                        },
                        {
                            "hostname": "sw01.nvl.example",
                            "type": "nvl",
                            "macs": ["02:00:00:00:00:31"],
                            "identity_state": "managed",
                            "config": "sw01.nvl.example.yaml",
                            "config_sha256": _sha256_file(nvos_release / "sw01.nvl.example.yaml"),
                        },
                    ],
                }),
                encoding="utf-8",
            )

            settings = LOAD.GlobalSettings(
                dhcp_enabled=True, dhcp_package="isc-dhcp-server",
                http_enabled=True, http_package="apache2", http_root=root,
                http_address="192.0.2.2",
                ztp_enabled=True, ztp_prefix="/ztp", ztp_ips={}, versions={},
            )
            inputs = LOAD.ProjectInputs(
                global_file=global_file, devices_file=devices_file,
                subnet_file=subnet_file, p2p_file=project / "p2p.xlsx",
                device_types=frozenset({"eth", "ib", "nvl"}), pubkeys=(), settings=settings,
            )
            old_ztp = LOAD.ZTP_DIR
            LOAD.ZTP_DIR = ztp
            try:
                parent = LOAD.validate_and_publish_release(project, inputs, publish=False)
            finally:
                LOAD.ZTP_DIR = old_ztp

            self.assertEqual(
                ["sw01.oob.example", "sw01.ib.example", "sw01.nvl.example"],
                [item["hostname"] for item in parent["inventory"]],
            )

    def test_setup_production_air_pair_matches_fqdn_by_short_key(self) -> None:
        prod = _make_v1_row("Staging-Border01.corp.example.", "eth", "192.0.2.10", eth0_mac="02:00:00:00:00:11")
        air = _make_v1_row("AIR-SITE01-Staging-Border01", "air", "192.0.2.10", eth0_mac="02:00:00:00:00:21")
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = _write_csv(Path(tmp) / "02-devices_config.csv", [prod, air])
            with contextlib.redirect_stdout(io.StringIO()):
                errs, _warns = SETUP._validate_eth_csv(str(csv_path))
            self.assertEqual([], errs)
        self.assertFalse(
            SETUP._is_matching_production_air_pair("host", "eth", "AIR-host", "air", ["host"])
        )

    def test_preflight_import_configs_compresses_missing_cumulus_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            import_root = root / "imports"
            chosen = import_root / "20261217_120000"
            chosen.mkdir(parents=True)
            # 13 Cumulus hosts in CSV, only leaf01.yaml provided -> leaf[02-13] compressed (not truncated at 10).
            rows = []
            for idx in range(1, 14):
                r = _make_v1_row(
                    f"EXAMPLE-LEAF{idx:02d}", "eth", f"192.0.2.{10 + idx}",
                    eth0_mac=f"02:00:00:00:00:{10 + idx:02x}",
                )
                r[5] = "NA"
                rows.append(r)
            csv_path = _write_csv(root / "02-devices_config.csv", rows)
            yaml_payload = (
                "- set:\n"
                "    interface:\n"
                "      eth0:\n"
                "        ipv4:\n"
                "          address:\n"
                "            192.0.2.11/24: {}\n"
            )
            member = chosen / "EXAMPLE-LEAF01.yaml"
            member.write_text(yaml_payload, encoding="utf-8")
            member.chmod(0o600)

            root_st = import_root.lstat()
            dir_st = chosen.lstat()
            root_fd = os.open(import_root, os.O_RDONLY | os.O_DIRECTORY)
            dir_fd = os.open(chosen, os.O_RDONLY | os.O_DIRECTORY)
            selection = LOAD.ImportConfigSelection(
                name="20261217_120000",
                root_fd=root_fd,
                directory_fd=dir_fd,
                root_path=import_root,
                root_alias_identity=(root_st.st_dev, root_st.st_ino, None),
                root_identity=(root_st.st_dev, root_st.st_ino),
                directory_identity=(dir_st.st_dev, dir_st.st_ino),
                eligible_names=("20261217_120000",),
                automatic=True,
            )
            try:
                with self.assertRaisesRegex(
                    LOAD.LoadError,
                    r"import-configs is missing Cumulus hosts: EXAMPLE-LEAF\[02-13\]",
                ):
                    LOAD.preflight_import_configs(selection, csv_path)
            finally:
                selection.close()


class SetupP2PCsvCrossCheckTests(unittest.TestCase):
    """v3.1.16 §3.2 item 1: _validate_xlsx cross-checks P2P <-> CSV with scoped short_key + aliases."""

    @staticmethod
    def _write_oob_p2p(path: Path, links: list[tuple[str, str, str, str]], sheet_title: str = "OOB LF-SP") -> Path:
        wb = Workbook()
        ws = wb.active
        ws.title = sheet_title
        ws.cell(1, 5, "Source")
        ws.cell(1, 11, "Dest")
        for col, label in ((7, "name"), (8, "port"), (13, "name"), (14, "port")):
            ws.cell(2, col, label)
        for row_idx, (s_dev, s_port, d_dev, d_port) in enumerate(links, start=3):
            ws.cell(row_idx, 7, s_dev)
            ws.cell(row_idx, 8, s_port)
            ws.cell(row_idx, 13, d_dev)
            ws.cell(row_idx, 14, d_port)
        wb.save(path)
        wb.close()
        return path

    def test_fqdn_csv_and_explicit_alias_produce_zero_false_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            _write_csv(
                proj / "02-devices_config.csv",
                [
                    _make_v1_row("EXAMPLE-OOB-Leaf01.oob.example.", "eth", "192.0.2.11", eth0_mac="02:00:00:00:00:11"),
                    _make_v1_row("EXAMPLE-OOB-Spine01.oob.example", "eth", "192.0.2.12", eth0_mac="02:00:00:00:00:12"),
                ],
            )
            p2p = self._write_oob_p2p(
                proj / "site-p2p.xlsx",
                [
                    ("EXAMPLE-x86-01", "eno1", "EXAMPLE-OOB-Leaf01", "swp1"),
                    ("EXAMPLE-OOB-Leaf01", "swp49", "P2P-LEGACY-SPINE01", "swp1"),
                ],
            )
            # Without 04-device-aliases.csv, P2P-LEGACY-SPINE01 (unclassified) leaves CSV Spine01 unmatched.
            errs_no_alias, warns_no_alias = SETUP._validate_xlsx(str(p2p), proj_dir=str(proj))
            self.assertEqual([], errs_no_alias)
            self.assertTrue(
                any("EXAMPLE-OOB-Spine01.oob.example" in w for w in warns_no_alias),
                warns_no_alias,
            )

            # With explicit 04-device-aliases.csv, both FQDN short_key and alias align with zero warnings.
            (proj / "04-device-aliases.csv").write_text(
                "P2P Device Name,Alias\n"
                "P2P-LEGACY-SPINE01,EXAMPLE-OOB-Spine01\n",
                encoding="utf-8",
            )
            errs, warns = SETUP._validate_xlsx(str(p2p), proj_dir=str(proj))
            self.assertEqual([], errs)
            self.assertEqual([], warns)

    def test_cross_network_csv_row_does_not_mask_missing_eth_switch_in_p2p(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            # CSV only registers EXAMPLE-OOB-Leaf02 under IB by mistake, not ETH!
            _write_csv(
                proj / "02-devices_config.csv",
                [
                    _make_v1_row("EXAMPLE-OOB-Leaf01.oob.example", "eth", "192.0.2.11", eth0_mac="02:00:00:00:00:11"),
                    _make_v1_row("EXAMPLE-OOB-Leaf02", "ib", "198.51.100.12", eth0_mac="02:00:00:00:00:22"),
                ],
            )
            p2p = self._write_oob_p2p(
                proj / "site-p2p.xlsx",
                [("EXAMPLE-OOB-Leaf01", "swp49", "EXAMPLE-OOB-Leaf02", "swp49")],
            )
            errs, warns = SETUP._validate_xlsx(str(p2p), proj_dir=str(proj))
            self.assertEqual([], errs)
            self.assertTrue(
                any("P2P 拓扑(eth)" in w and "EXAMPLE-OOB-Leaf02" in w for w in warns),
                warns,
            )


class ProjectContractIdentityAndRedundancyMacTests(unittest.TestCase):
    """tools/project_contract.py: normalize_redundancy_mac & open_release_inventory."""

    def test_normalize_redundancy_mac_accepts_m4_and_enforces_nonzero_unicast(self) -> None:
        valid_cases = (
            ("02:00:00:00:00:01", "02:00:00:00:00:01"),
            ("02-00-00-00-00-01", "02:00:00:00:00:01"),
            ("0200.0000.0001", "02:00:00:00:00:01"),
            ("020000000001", "02:00:00:00:00:01"),
            (" 02:AB-CD.EF00:02 ", "02:ab:cd:ef:00:02"),
        )
        for raw, expected in valid_cases:
            with self.subTest(raw=raw):
                self.assertEqual(expected, CONTRACT.normalize_redundancy_mac(raw, label="vrr_mac"))

        # All-zero and multicast MACs (even in dot/bare M4 form) must be rejected as non-unicast/zero.
        for non_unicast in ("00:00:00:00:00:00", "0000.0000.0000", "0100.5e00.0001", "030000000001"):
            with self.subTest(non_unicast=non_unicast):
                with self.assertRaisesRegex(ValueError, "vrr_mac 必须是非零 unicast MAC"):
                    CONTRACT.normalize_redundancy_mac(non_unicast, label="vrr_mac")

        # Missing/NA and non-M4 strings must be rejected as invalid 48-bit MACs.
        for bad in ("", "NA", "TBD", "2:0:0:0:0:1", "02 00 00 00 00 01", "02_00_00_00_00_01"):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "bond_mac 必须是合法 48-bit MAC"):
                    CONTRACT.normalize_redundancy_mac(bad, label="bond_mac")

    @staticmethod
    def _write_release_authority_project(project: Path, inventory_rows: list[dict[str, object]]) -> None:
        output = project / "99-output-ztp"
        output.mkdir(parents=True, exist_ok=True)
        source = project / "02-devices_config.csv"
        source.write_bytes(b"hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n")
        global_path = project / "01-global.yaml"
        global_path.write_bytes(b"common:\n  mgmt:\n    dhcp-server:\n      status: disabled\n  timezone: UTC\n")
        subnet_path = project / "02-dhcp-subnet_config.csv"
        subnet_path.write_bytes(b"shared_network,subnet\noob,192.0.2.0\n")
        workbook = project / "site-p2p.xlsx"
        with zipfile.ZipFile(workbook, "w") as archive:
            archive.writestr("xl/workbook.xml", "<workbook/>")
        if not (project / "p2p.xlsx").is_symlink():
            (project / "p2p.xlsx").symlink_to(workbook.name)

        parent: dict[str, object] = {
            "schema_version": 2,
            "validation": "passed",
            "project": project.name,
            "deployment_scope": "all",
            "switch_scope": "all",
            "dhcp_status": "disabled",
            "generated_at": "2026-12-17T00:00:00+00:00",
            "inputs": {
                "devices": _sha256_file(source),
                "global": _sha256_file(global_path),
                "subnet": _sha256_file(subnet_path),
                "p2p": _sha256_file(workbook),
            },
            "input_paths": {
                "devices": source.name,
                "global": global_path.name,
                "subnet": subnet_path.name,
                "p2p": workbook.name,
            },
            "input_sources": {},
            "components": {},
            "inventory": inventory_rows,
        }
        keys = (
            "project", "deployment_scope", "switch_scope", "dhcp_status",
            "inputs", "input_sources", "components", "inventory",
        )
        parent["release_id"] = hashlib.sha256(
            json.dumps({k: parent[k] for k in keys}, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()[:20]
        (output / "current-release.json").write_text(json.dumps(parent) + "\n", encoding="utf-8")

    def test_open_release_inventory_indexes_air_by_short_key_and_enforces_domain_uniqueness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp).resolve() / "site"
            self._write_release_authority_project(
                project,
                [
                    {"hostname": "AIR-Leaf01.oob.example.", "type": "air", "eth0_mac": "02:00:00:00:00:21"},
                    {"hostname": "sw01.eth.example", "type": "eth", "eth0_mac": "02:00:00:00:00:11"},
                    {"hostname": "sw01.ib.example", "type": "ib", "eth0_mac": "02:00:00:00:00:31"},
                ],
            )
            selected = CONTRACT.open_release_inventory(project)
            self.assertEqual({"air-leaf01"}, set(selected.air_targets))
            self.assertEqual("AIR-Leaf01.oob.example.", selected.air_targets["air-leaf01"]["hostname"])

            # Multi-NIC per-interface entries for the same (hostname, type) with distinct interface succeed.
            self._write_release_authority_project(
                project,
                [
                    {"hostname": "sw01.ib.example", "type": "ib", "interface": "eth0", "mac": "02:00:00:00:00:31"},
                    {"hostname": "sw01.ib.example", "type": "ib", "interface": "eth1", "mac": "02:00:00:00:00:32"},
                ],
            )
            CONTRACT.open_release_inventory(project)

            # Duplicate (hostname.casefold(), interface) must be rejected.
            self._write_release_authority_project(
                project,
                [
                    {"hostname": "sw01.ib.example", "type": "ib", "interface": "eth0", "mac": "02:00:00:00:00:31"},
                    {"hostname": "SW01.IB.EXAMPLE", "type": "ib", "interface": "ETH0", "mac": "02:00:00:00:00:32"},
                ],
            )
            with self.assertRaisesRegex(ValueError, "duplicate"):
                CONTRACT.open_release_inventory(project)

            # [t196u] Cross-network identical full hostname (even with distinct interface) must be rejected.
            for iface_a, iface_b in ((None, None), ("eth0", "eth1")):
                row_eth: dict[str, object] = {"hostname": "sw01", "type": "eth", "eth0_mac": "02:00:00:00:00:11"}
                row_ib: dict[str, object] = {"hostname": "SW01", "type": "ib", "eth0_mac": "02:00:00:00:00:31"}
                if iface_a is not None:
                    row_eth["interface"] = iface_a
                if iface_b is not None:
                    row_ib["interface"] = iface_b
                self._write_release_authority_project(project, [row_eth, row_ib])
                with self.assertRaisesRegex(ValueError, "duplicate"):
                    CONTRACT.open_release_inventory(project)

            # Duplicate AIR short_key (short + FQDN) must be rejected.
            self._write_release_authority_project(
                project,
                [
                    {"hostname": "AIR-Leaf01", "type": "air", "eth0_mac": "02:00:00:00:00:21"},
                    {"hostname": "air-leaf01.oob.example", "type": "air", "eth0_mac": "02:00:00:00:00:22"},
                ],
            )
            with self.assertRaisesRegex(ValueError, "duplicate AIR target names"):
                CONTRACT.open_release_inventory(project)

            # Duplicate non-AIR short_key within the same network domain must also be rejected.
            self._write_release_authority_project(
                project,
                [
                    {"hostname": "ib-sw01", "type": "ib", "eth0_mac": "02:00:00:00:00:31"},
                    {"hostname": "IB-SW01.ib.example", "type": "ib", "eth0_mac": "02:00:00:00:00:32"},
                ],
            )
            with self.assertRaisesRegex(ValueError, "duplicate ib target names"):
                CONTRACT.open_release_inventory(project)


if __name__ == "__main__":
    unittest.main()
