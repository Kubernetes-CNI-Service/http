#!/usr/bin/env python3
"""v3.1.16 WT-FB2 tests: [t196u] global duplicate hostname rejection, FB2-04 O(N) alias conflict diagnostics, and FB2-05 db_csv inode/ctime cache key."""

from __future__ import annotations

import ast
import contextlib
import csv
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
for _import_root in (ROOT, ROOT / "tools"):
    if str(_import_root) not in sys.path:
        sys.path.insert(0, str(_import_root))

from test_cases.module_loader import load_script  # noqa: E402
from test_cases.test_ib_analysis_domain import IBDIAGNET_ROOT, isolated_tool_imports  # noqa: E402
from tools import device_identity as DI  # noqa: E402


MONITOR = load_script(
    "fb2_ztp_monitor_under_test",
    ROOT / "DAY0-Prepare/12-ztp-monitor.py",
)
MANUAL = load_script(
    "fb2_manual_ztp_under_test",
    ROOT / "ztp/manual-ztp.py",
)
DHCP = load_script(
    "fb2_c1_dhcp_under_test",
    ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
)

DEVICE_HEADER = [
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
    "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "config_method",
]


def _write_csv(path: Path, rows: list[list[str]], header: list[str] | None = None) -> Path:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header or DEVICE_HEADER)
        writer.writerows(rows)
    return path


class GlobalDuplicateHostnameCsvTests(unittest.TestCase):
    """Owner Rule [t196u]: duplicate full hostname.casefold() in CSV must fail closed even across networks."""

    def test_cross_network_same_full_hostname_rejected_across_monitor_manual_and_dhcp(self) -> None:
        duplicate_vectors = (
            (
                "exact_eth_and_ib",
                [
                    ["sw01", "eth", "leaf", "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11", "NA", "NA", "NA", "NA", "ztp"],
                    ["sw01", "ib", "NA", "198.51.100.11", "24", "198.51.100.1", "02:00:00:00:01:11", "NA", "NA", "NA", "NA", "initial-setup"],
                ],
            ),
            (
                "casefolded_eth_and_nvl",
                [
                    ["SW01", "eth", "leaf", "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11", "NA", "NA", "NA", "NA", "ztp"],
                    [" sw01 ", "nvl", "NA", "203.0.113.11", "24", "203.0.113.1", "02:00:00:00:02:11", "NA", "NA", "NA", "NA", "ztp"],
                ],
            ),
            (
                "ib_and_nvl_same_fqdn",
                [
                    ["sw01.fabric.example", "ib", "NA", "198.51.100.11", "24", "198.51.100.1", "02:00:00:00:01:11", "NA", "NA", "NA", "NA", "ztp"],
                    ["SW01.FABRIC.EXAMPLE", "nvl", "NA", "203.0.113.11", "24", "203.0.113.1", "02:00:00:00:02:11", "NA", "NA", "NA", "NA", "ztp"],
                ],
            ),
        )
        for label, rows in duplicate_vectors:
            with self.subTest(vector=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                leases = root / "dhcpd.leases"
                leases.write_text("", encoding="utf-8")
                csv_path = _write_csv(root / "02-devices_config.csv", rows)

                with self.assertRaisesRegex(ValueError, "重复"):
                    MONITOR.read_devices(csv_path, "prod", dhcp_leases=leases)
                # Scope filter must not mask CSV duplicate-hostname admission errors:
                with self.assertRaisesRegex(ValueError, "重复"):
                    MONITOR.read_devices(csv_path, "air", dhcp_leases=leases)

                with self.assertRaisesRegex(MANUAL.ManualZtpError, "重复"):
                    MANUAL.read_devices(csv_path, dhcp_leases=leases)

                c1_records = DHCP.load_csv(str(csv_path))
                valid, errors = DHCP.validate(c1_records)
                self.assertTrue(any("重复" in err for err in errors), errors)
                self.assertEqual(1, len(valid))

        # Cross-type duplicate hostname with differing iface or second duplicate multi-NIC row must also be rejected:
        cross_iface_records = [
            {
                "src": "02-devices_config.csv:2",
                "hostname": "sw01",
                "ip": "192.0.2.11",
                "mac": "02:00:00:00:00:11",
                "type": "eth",
                "iface": "eth0",
                "netmask": "24",
            },
            {
                "src": "02-devices_config.csv:3",
                "hostname": "SW01",
                "ip": "198.51.100.12",
                "mac": "02:00:00:00:01:12",
                "type": "ib",
                "iface": "eth1",
                "netmask": "24",
            },
        ]
        valid_ci, errors_ci = DHCP.validate(cross_iface_records)
        self.assertTrue(any("重复" in err for err in errors_ci), errors_ci)
        self.assertEqual(1, len(valid_ci))

        with tempfile.TemporaryDirectory() as tmp:
            dup_multinic_csv = _write_csv(
                Path(tmp) / "02-devices_config.csv",
                [
                    ["ib-sw01", "ib", "NA", "198.51.100.11", "24", "198.51.100.1", "02:00:00:00:01:11", "NA", "NA", "NA", "NA", "ztp"],
                    ["ib-sw01", "ib", "NA", "198.51.100.21", "24", "198.51.100.1", "02:00:00:00:01:21", "198.51.100.22", "24", "198.51.100.1", "02:00:00:00:01:22", "ztp"],
                ],
            )
            valid_mn, errors_mn = DHCP.validate(DHCP.load_csv(str(dup_multinic_csv)))
            self.assertEqual(2, len(errors_mn), errors_mn)
            self.assertEqual([("ib-sw01", "eth0")], [(r["hostname"], r["iface"]) for r in valid_mn])

    def test_cross_network_distinct_fqdn_same_short_key_and_multi_nic_and_air_succeed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leases = root / "dhcpd.leases"
            leases.write_text("", encoding="utf-8")
            csv_path = _write_csv(
                root / "02-devices_config.csv",
                [
                    [
                        "sw01.eth.example", "eth", "leaf",
                        "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11",
                        "NA", "NA", "NA", "NA", "ztp",
                    ],
                    [
                        "sw01.ib.example", "ib", "NA",
                        "198.51.100.11", "24", "198.51.100.1", "02:00:00:00:01:11",
                        "198.51.100.12", "24", "198.51.100.1", "02:00:00:00:01:12", "initial-setup",
                    ],
                    [
                        "sw01.nvl.example", "nvl", "NA",
                        "203.0.113.11", "24", "203.0.113.1", "02:00:00:00:02:11",
                        "NA", "NA", "NA", "NA", "ztp",
                    ],
                ],
            )

            mon_devices = MONITOR.read_devices(csv_path, "prod", dhcp_leases=leases)
            self.assertEqual(
                ["sw01.eth.example", "sw01.ib.example", "sw01.nvl.example"],
                [d["hostname"] for d in mon_devices],
            )

            man_devices = MANUAL.read_devices(csv_path, dhcp_leases=leases)
            self.assertEqual(
                ["sw01.eth.example", "sw01.ib.example", "sw01.nvl.example"],
                [d["hostname"] for d in man_devices],
            )

            c1_records = DHCP.load_csv(str(csv_path))
            valid, errors = DHCP.validate(c1_records)
            self.assertEqual([], errors)
            self.assertEqual(
                [
                    ("sw01.eth.example", "eth0"),
                    ("sw01.ib.example", "eth0"),
                    ("sw01.ib.example", "eth1"),
                    ("sw01.nvl.example", "eth0"),
                ],
                [(r["hostname"], r["iface"]) for r in valid],
            )

            # Legitimate AIR-* pairing + merge_air_records deduplication continues to pass cleanly:
            air_resolved = DHCP.inherit_air_records_from_production(
                str(csv_path),
                [{
                    "src": "p2p-air.json:content.nodes.AIR-sw01",
                    "hostname": "AIR-sw01",
                    "ip": "",
                    "mac": "02:00:00:00:90:11",
                    "type": "eth",
                    "iface": "eth0",
                    "netmask": "24",
                }],
            )
            merged, skipped = DHCP.merge_air_records(c1_records, air_resolved)
            self.assertEqual([], skipped)
            merged_again, skipped_again = DHCP.merge_air_records(merged, air_resolved)
            self.assertEqual(1, len(skipped_again))
            valid_air, errors_air = DHCP.validate(merged_again)
            self.assertEqual([], errors_air)
            self.assertEqual(5, len(valid_air))

    def test_manual_ztp_preview_computes_effective_operation_per_device_directly(self) -> None:
        source = (ROOT / "ztp/manual-ztp.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        assigned_names = {
            target.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Assign)
            for target in node.targets
            if isinstance(target, ast.Name)
        }
        self.assertNotIn(
            "effective_by_name",
            assigned_names,
            "manual-ztp preview loop must compute effective operation per device instead of effective_by_name dict",
        )

        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp).resolve()
            leases = project / "dhcpd.leases"
            leases.write_text("", encoding="utf-8")
            _write_csv(
                project / "02-devices_config.csv",
                [
                    [
                        "sw01.eth.example", "eth", "leaf",
                        "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11",
                        "NA", "NA", "NA", "NA", "ztp",
                    ],
                    [
                        "sw01.ib.example", "ib", "NA",
                        "198.51.100.11", "24", "198.51.100.1", "02:00:00:00:01:11",
                        "NA", "NA", "NA", "NA", "initial-setup",
                    ],
                ],
            )
            (project / "01-global.yaml").write_text(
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
            (project / "02-dhcp-subnet_config.csv").write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n"
                "mgmt,192.0.2.0,255.255.255.0,192.0.2.150,192.0.2.200,"
                "192.0.2.1,192.0.2.2,oob,yes\n",
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with mock.patch.multiple(
                MANUAL,
                resolve_project=mock.Mock(return_value=project),
                dedicated_yaml_ready=mock.Mock(return_value=(True, "")),
            ), contextlib.redirect_stdout(stdout):
                rc = MANUAL.main([
                    "--dry-run",
                    "--dhcp-leases", str(leases),
                    "--type", "all",
                    "sw01",
                ])
            self.assertEqual(0, rc)
            rendered = stdout.getvalue()
            self.assertIn("匹配设备：2 台", rendered)
            self.assertIn("sw01.eth.example  type=eth", rendered)
            self.assertIn("sw01.ib.example  type=ib", rendered)


class BoundedAliasConflictDiagnosticsTests(unittest.TestCase):
    """FB2-04 (N4): O(N) bounded owner summary for conflicting aliases in parse_device_aliases_bytes."""

    @staticmethod
    def _diag_utf8_bytes(snap: DI.DeviceAliasSnapshot) -> int:
        return sum(
            len(f"{d.lineno}:{d.reason}:{','.join(d.raw_row)}:{d.message}".encode("utf-8"))
            for d in snap.diagnostics
        )

    def test_800_manual_conflicting_rows_bounded_and_preserves_valid_aliases(self) -> None:
        lines = [
            "P2P Device Name,Alias",
            "valid-manual-sw,valid-manual-alias",
        ]
        for idx in range(800):
            lines.append(f"sw-{idx:04d},shared")
        lines.extend([
            "# --- AUTO-GENERATED-ALIASES ---",
            "P2P Device Name,Alias",
            "valid-auto-sw,valid-auto-alias",
        ])
        payload = ("\n".join(lines) + "\n").encode("utf-8")

        snap = DI.parse_device_aliases_bytes(payload)
        self.assertEqual("loaded", snap.state)
        self.assertNotIn("shared", snap.alias_to_canonical)
        self.assertEqual(
            {
                "valid-manual-alias": "valid-manual-sw",
                "valid-auto-alias": "valid-auto-sw",
            },
            dict(snap.alias_to_canonical),
        )
        self.assertEqual(800, len(snap.diagnostics))
        self.assertTrue(all(d.reason == "alias_conflicts_owner" for d in snap.diagnostics))

        sample_msg = snap.diagnostics[0].message
        self.assertIn("800", sample_msg)
        for first_five in ("'sw-0000'", "'sw-0001'", "'sw-0002'", "'sw-0003'", "'sw-0004'"):
            self.assertIn(first_five, sample_msg)
        self.assertIn("+795 more", sample_msg)
        self.assertNotIn("sw-0005", sample_msg)
        self.assertNotIn("sw-0799", sample_msg)
        self.assertEqual(sample_msg, snap.diagnostics[-1].message)

        total_bytes = self._diag_utf8_bytes(snap)
        self.assertLess(total_bytes, 160_000)

    def test_800_auto_conflicting_rows_bounded_and_preserves_valid_aliases(self) -> None:
        lines = [
            "P2P Device Name,Alias",
            "valid-manual-sw,valid-manual-alias",
            "# --- AUTO-GENERATED-ALIASES ---",
            "P2P Device Name,Alias",
            "valid-auto-sw,valid-auto-alias",
        ]
        for idx in range(800):
            lines.append(f"auto-sw-{idx:04d},shared")
        payload = ("\n".join(lines) + "\n").encode("utf-8")

        snap = DI.parse_device_aliases_bytes(payload)
        self.assertEqual("loaded", snap.state)
        self.assertNotIn("shared", snap.alias_to_canonical)
        self.assertEqual(
            {
                "valid-manual-alias": "valid-manual-sw",
                "valid-auto-alias": "valid-auto-sw",
            },
            dict(snap.alias_to_canonical),
        )
        self.assertEqual(800, len(snap.diagnostics))
        self.assertTrue(all(d.reason == "alias_conflicts_owner" for d in snap.diagnostics))

        sample_msg = snap.diagnostics[0].message
        self.assertIn("800", sample_msg)
        for first_five in (
            "'auto-sw-0000'", "'auto-sw-0001'", "'auto-sw-0002'",
            "'auto-sw-0003'", "'auto-sw-0004'",
        ):
            self.assertIn(first_five, sample_msg)
        self.assertIn("+795 more", sample_msg)
        self.assertNotIn("auto-sw-0005", sample_msg)
        self.assertNotIn("auto-sw-0799", sample_msg)
        self.assertEqual(sample_msg, snap.diagnostics[-1].message)

        total_bytes = self._diag_utf8_bytes(snap)
        self.assertLess(total_bytes, 160_000)

    def test_combined_manual_and_auto_800_rows_sharing_aliases_bounded(self) -> None:
        lines = [
            "P2P Device Name,Alias",
            "keep-m,alias-keep-m",
        ]
        for idx in range(400):
            lines.append(f"m-sw-{idx:04d},shared")
        lines.extend([
            "# --- AUTO-GENERATED-ALIASES ---",
            "P2P Device Name,Alias",
            "keep-a,alias-keep-a",
        ])
        for idx in range(400):
            lines.append(f"a-sw-{idx:04d},shared-auto")
        payload = ("\n".join(lines) + "\n").encode("utf-8")

        snap = DI.parse_device_aliases_bytes(payload)
        self.assertNotIn("shared", snap.alias_to_canonical)
        self.assertNotIn("shared-auto", snap.alias_to_canonical)
        self.assertEqual(
            {"alias-keep-m": "keep-m", "alias-keep-a": "keep-a"},
            dict(snap.alias_to_canonical),
        )
        self.assertEqual(800, len(snap.diagnostics))
        self.assertLess(self._diag_utf8_bytes(snap), 160_000)


class DbCsvInodeCtimeCacheTests(unittest.TestCase):
    """FB2-05 (N5): db_csv in-process cache key includes (st_dev, st_ino, st_ctime_ns) so atomic os.replace invalidates."""

    def test_atomic_os_replace_with_equal_size_and_preserved_mtime_ns_returns_new_data(self) -> None:
        with tempfile.TemporaryDirectory() as folder, isolated_tool_imports(IBDIAGNET_ROOT) as load:
            db_csv = load("lib.parsers.db_csv")
            db_csv._read_db_csv.cache_clear()

            path = Path(folder) / "ibdiagnet2.db_csv"
            alpha_text = "START_NODES\nNodeGUID,NodeDesc\n0x0200000000000001,alpha\nEND_NODES\n"
            bravo_text = "START_NODES\nNodeGUID,NodeDesc\n0x0200000000000001,bravo\nEND_NODES\n"
            self.assertEqual(len(alpha_text.encode("utf-8")), len(bravo_text.encode("utf-8")))

            path.write_text(alpha_text, encoding="utf-8")
            first = db_csv.extract_section("NODES", path)
            self.assertEqual(["alpha"], first["NodeDesc"].tolist())

            # Unchanged file still hits cache cleanly:
            again = db_csv.extract_section("NODES", path)
            self.assertEqual(["alpha"], again["NodeDesc"].tolist())
            self.assertGreaterEqual(db_csv._read_db_csv.cache_info().hits, 1)

            st_orig = path.stat()
            staged = Path(folder) / ".ibdiagnet2.db_csv.tmp"
            staged.write_text(bravo_text, encoding="utf-8")
            os.utime(staged, ns=(st_orig.st_atime_ns, st_orig.st_mtime_ns))
            os.replace(staged, path)

            st_after = path.stat()
            self.assertEqual(st_orig.st_size, st_after.st_size)
            self.assertEqual(st_orig.st_mtime_ns, st_after.st_mtime_ns)
            self.assertNotEqual(st_orig.st_ino, st_after.st_ino)

            # Without manual cache_clear(), extract_section MUST immediately observe 'bravo'!
            replaced = db_csv.extract_section("NODES", path)
            self.assertEqual(["bravo"], replaced["NodeDesc"].tolist())


if __name__ == "__main__":
    unittest.main()
