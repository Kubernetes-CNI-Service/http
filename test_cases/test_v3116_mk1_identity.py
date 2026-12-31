"""Direct and contract tests for MK-1 (`tools/device_identity.py`: v3.1.11 §3 ALIASES + §6 P1-1 KEY).

Covers:
- 100% backward compatibility with existing M4 symbols and all 34 rows of `mac_spellings.tsv`;
- Network-scoped short-key identity (`VALID_NETWORKS`, `DEVICE_TYPE_TO_NETWORK`, `ScopedDeviceKey`,
  `device_network_from_type`, `scoped_short_key`, `full_device_key`, `duplicate_scoped_short_names`,
  `resolve_scoped`);
- Canonical `04-device-aliases.csv` reader (`normalize_alias_token`, `parse_device_aliases_bytes`,
  `read_device_aliases`, `resolve_with_aliases`, `AliasDiagnostic`, `DeviceAliasSnapshot`), including
  UTF-8 BOM, invalid UTF-8 rejection, physical 1-based line numbers across comments/blanks/multiline
  quotes, manual-over-auto priority, same-tier mutual conflict exclusion, canonical-hijack protection,
  single-hop setup symlink handling, dangling symlink `allow_missing`, and `max_bytes` bounds.
"""
from __future__ import annotations

from dataclasses import FrozenInstanceError
import hashlib
import os
from pathlib import Path
import sys
import tempfile
from typing import get_type_hints
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import device_identity as DI  # noqa: E402

MAC_FIXTURE = ROOT / "test_cases/fixtures/mac_spellings.tsv"


class LegacyCompatibilityTests(unittest.TestCase):
    def test_existing_public_symbols_and_mac_fixture_unchanged(self) -> None:
        lines = MAC_FIXTURE.read_text(encoding="utf-8").splitlines()
        self.assertEqual("input\texpected", lines[0])
        self.assertEqual(34, len(lines))
        rows = [tuple(line.split("\t")) for line in lines[1:]]
        self.assertEqual(33, len(rows))
        for raw_val, expected in rows:
            with self.subTest(raw_val=raw_val):
                if expected == "INVALID":
                    with self.assertRaises(ValueError):
                        DI.normalize_mac(raw_val)
                elif expected == "MISSING":
                    self.assertEqual("", DI.normalize_mac(raw_val))
                else:
                    self.assertEqual(expected, DI.normalize_mac(raw_val))

        # Quotes must NOT be stripped inside normalize_mac (preserved for WT-1F boundary).
        with self.assertRaises(ValueError):
            DI.normalize_mac('"02:00:00:00:00:01"')

        self.assertEqual("EW-Leaf01", DI.short_name(" EW-Leaf01.oob.example. "))
        self.assertEqual("ew-leaf01", DI.short_key(" EW-Leaf01.oob.example. "))
        self.assertTrue(DI.same_device("leaf01.oob.example", "LEAF01"))
        self.assertEqual(
            {"leaf01": ["leaf01", "LEAF01.oob.example"]},
            DI.duplicate_short_names(["leaf01", "leaf02", "LEAF01.oob.example"]),
        )
        self.assertEqual("leaf02.oob.example", DI.resolve("LEAF02", ["leaf01", "leaf02.oob.example"]))
        self.assertIs(True, DI.eth1_follows_eth0("02:00:00:00:00:01", "02:00:00:00:00:02"))

    def test_python39_runtime_type_hints_evaluate_cleanly(self) -> None:
        for obj in (
            DI.ScopedDeviceKey,
            DI.AliasDiagnostic,
            DI.DeviceAliasSnapshot,
            DI.device_network_from_type,
            DI.scoped_short_key,
            DI.full_device_key,
            DI.duplicate_scoped_short_names,
            DI.resolve_scoped,
            DI.normalize_alias_token,
            DI.parse_device_aliases_bytes,
            DI.read_device_aliases,
            DI.resolve_with_aliases,
        ):
            with self.subTest(symbol=getattr(obj, "__name__", repr(obj))):
                hints = get_type_hints(obj)
                self.assertTrue(hints)


class ScopedIdentityTests(unittest.TestCase):
    def test_network_constants_and_type_mapping(self) -> None:
        self.assertEqual(frozenset({"eth", "ib", "nvl", "server"}), DI.VALID_NETWORKS)
        expected_map = {
            "eth": "eth",
            "eth_spx": "eth",
            "spx": "eth",
            "spx_leaf": "eth",
            "spx_spine": "eth",
            "server_bcm": "eth",
            "server_minerva": "eth",
            "air": "eth",
            "eth_jump": "eth",
            "ib": "ib",
            "server_ufm": "ib",
            "nvl": "nvl",
            "server": "server",
            "server_mgmt": "server",
        }
        self.assertEqual(expected_map, dict(DI.DEVICE_TYPE_TO_NETWORK))
        # The Cumulus identity namespace is distinct from the monitoring domain.
        for role in ("spx", "spx_leaf", "spx_spine", "server_minerva"):
            self.assertEqual("spx", DI.monitoring_network(role))
        for role in ("eth", "eth_spx", "server_bcm"):
            self.assertEqual("eth", DI.monitoring_network(role))
        with self.assertRaises(TypeError):
            DI.DEVICE_TYPE_TO_NETWORK["custom"] = "eth"  # type: ignore[index]

        self.assertEqual("eth", DI.device_network_from_type(""))
        self.assertEqual("eth", DI.device_network_from_type("   "))
        for raw_type, net in (
            ("ETH", "eth"),
            (" eth_jump ", "eth"),
            ("eth_spx", "eth"),
            ("SPX", "eth"),
            ("Air", "eth"),
            ("IB", "ib"),
            (" Server_UFM ", "ib"),
            ("NVL", "nvl"),
            ("SERVER", "server"),
            ("server_mgmt", "server"),
        ):
            with self.subTest(raw_type=raw_type):
                self.assertEqual(net, DI.device_network_from_type(raw_type))

        for bad_type in ("na", "n/a", "oob", "wan", "switch", "ufm"):
            with self.subTest(bad_type=bad_type):
                with self.assertRaises(ValueError):
                    DI.device_network_from_type(bad_type)

    def test_scoped_device_key_and_key_builders(self) -> None:
        key_obj = DI.ScopedDeviceKey(network="eth", short_key="leaf01")
        self.assertEqual("eth", key_obj.network)
        self.assertEqual("leaf01", key_obj.short_key)
        with self.assertRaises(FrozenInstanceError):
            key_obj.network = "ib"  # type: ignore[misc]

        self.assertEqual(("eth", "leaf-01_a"), DI.scoped_short_key(" ETH ", " Leaf-01_A.oob.example. "))
        self.assertEqual(("ib", "ib-sw01"), DI.scoped_short_key("ib", "IB-SW01"))
        self.assertEqual(("nvl", "nvl-sw01"), DI.scoped_short_key("NVL", "nvl-sw01.site.example"))
        self.assertEqual(("server", "gpu-node01"), DI.scoped_short_key("server", "GPU-Node01.mgmt.example"))

        for bad_net, bad_host in (
            ("", "leaf01"),
            ("wan", "leaf01"),
            ("eth_jump", "leaf01"),
            ("eth", ""),
            ("eth", "   "),
            ("eth", "..."),
            ("eth", ".oob.example"),
        ):
            with self.subTest(net=bad_net, host=bad_host):
                with self.assertRaises(ValueError):
                    DI.scoped_short_key(bad_net, bad_host)

        self.assertEqual(
            ("Proj-Alpha", "prod", "eth", "leaf01"),
            DI.full_device_key(" Proj-Alpha ", " PROD ", "ETH", "Leaf01.oob.example."),
        )
        for proj, env, net, host in (
            ("", "prod", "eth", "leaf01"),
            ("   ", "prod", "eth", "leaf01"),
            ("proj", "", "eth", "leaf01"),
            ("proj", "   ", "eth", "leaf01"),
            ("proj", "prod", "invalid", "leaf01"),
            ("proj", "prod", "eth", ""),
        ):
            with self.subTest(proj=proj, env=env, net=net, host=host):
                with self.assertRaises(ValueError):
                    DI.full_device_key(proj, env, net, host)

    def test_duplicate_scoped_short_names_cross_vs_same_network(self) -> None:
        # ND-011-003: identical short_key across eth/ib/nvl/server is valid and NOT a duplicate.
        cross_net = [
            ("eth", "leaf01"),
            ("ib", "leaf01.ib.example"),
            ("nvl", "LEAF01.nvl.example."),
            ("server", "leaf01"),
        ]
        self.assertEqual({}, DI.duplicate_scoped_short_names(cross_net))

        # Same-network collisions (including FQDN with trailing dot vs short name) are reported.
        mixed = [
            ("eth", "leaf01"),
            ("ib", "leaf01"),
            ("nvl", "leaf01"),
            ("ETH", "LEAF01.oob.example."),
            ("ib", "spine01.ib.example"),
            ("ib", "spine01.other.example"),
        ]
        self.assertEqual(
            {
                ("eth", "leaf01"): ["leaf01", "LEAF01.oob.example."],
                ("ib", "spine01"): ["spine01.ib.example", "spine01.other.example"],
            },
            DI.duplicate_scoped_short_names(mixed),
        )

    def test_resolve_scoped_strict_network_and_ambiguity(self) -> None:
        candidates = [
            ("eth", "leaf01.oob.example"),
            ("ib", "leaf01.ib.example"),
            ("nvl", "leaf01.nvl.example"),
            ("ib", "ufm01.ib.example"),
        ]
        self.assertEqual(
            ("eth", "leaf01.oob.example"),
            DI.resolve_scoped("LEAF01", (item for item in candidates), network="ETH"),
        )
        self.assertEqual(
            ("ib", "leaf01.ib.example"),
            DI.resolve_scoped("leaf01.any.example.", candidates, network="ib"),
        )
        self.assertEqual(
            ("nvl", "leaf01.nvl.example"),
            DI.resolve_scoped("leaf01", candidates, network="nvl"),
        )
        self.assertIsNone(DI.resolve_scoped("leaf01", candidates, network="server"))
        self.assertIsNone(DI.resolve_scoped("", candidates, network="eth"))
        self.assertIsNone(DI.resolve_scoped("...", candidates, network="eth"))

        # Unscoped unique short name resolves; unscoped multi-network short name raises AmbiguousNameError.
        self.assertEqual(("ib", "ufm01.ib.example"), DI.resolve_scoped("UFM01", candidates))
        with self.assertRaises(DI.AmbiguousNameError) as ctx_cross:
            DI.resolve_scoped("leaf01", candidates)
        self.assertIn("eth:leaf01.oob.example", str(ctx_cross.exception))
        self.assertIn("ib:leaf01.ib.example", str(ctx_cross.exception))

        # Same-network collision raises AmbiguousNameError even if queried by exact FQDN.
        same_net_clash = [("eth", "leaf01"), ("eth", "leaf01.oob.example.")]
        with self.assertRaises(DI.AmbiguousNameError):
            DI.resolve_scoped("leaf01.oob.example.", same_net_clash, network="eth")

        with self.assertRaises(ValueError):
            DI.resolve_scoped("leaf01", candidates, network="unknown_net")


class DeviceAliasesReaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_constants_and_normalize_alias_token(self) -> None:
        self.assertEqual("04-device-aliases.csv", DI.DEVICE_ALIASES_FILENAME)
        self.assertEqual(("p2p device name", "alias"), DI.MANUAL_ALIAS_HEADERS)
        self.assertEqual("# --- AUTO-GENERATED-ALIASES ---", DI.AUTO_ALIAS_SECTION_MARKER)

        self.assertEqual("sw-leaf_01.rack2", DI.normalize_alias_token("  SW-Leaf_01.Rack2...  "))
        self.assertEqual("ufm-02", DI.normalize_alias_token("UFM-02."))
        self.assertEqual("", DI.normalize_alias_token("   "))
        self.assertEqual("", DI.normalize_alias_token("..."))

    def test_empty_and_header_only_states_and_immutability(self) -> None:
        for payload in (
            b"",
            b"\xef\xbb\xbf",
            b"   \n# comment only\n\n# --- AUTO-GENERATED-ALIASES ---\n",
        ):
            with self.subTest(payload=payload):
                snap = DI.parse_device_aliases_bytes(payload)
                self.assertEqual("empty", snap.state)
                self.assertEqual(hashlib.sha256(payload).hexdigest(), snap.sha256)
                self.assertIsNotNone(snap.manual_sha256)
                self.assertEqual({}, dict(snap.canonical_to_aliases))
                self.assertEqual({}, dict(snap.alias_to_canonical))
                self.assertEqual((), snap.diagnostics)

        for header_payload in (
            b"P2P Device Name,Alias\n",
            b"\xef\xbb\xbf  p2p device name , ALIAS \r\n# trailing comment\r\n",
            b"P2P Device Name,Alias\n# --- AUTO-GENERATED-ALIASES ---\nP2P Device Name,Alias\n",
        ):
            with self.subTest(header_payload=header_payload):
                snap = DI.parse_device_aliases_bytes(header_payload)
                self.assertEqual("header_only", snap.state)
                self.assertEqual((), snap.diagnostics)

        loaded = DI.parse_device_aliases_bytes(b"P2P Device Name,Alias\nSW-01,leaf-01\n")
        self.assertEqual("loaded", loaded.state)
        for mapping in (
            loaded.canonical_to_aliases,
            loaded.alias_to_canonical,
            loaded.display_canonical,
            loaded.display_aliases,
            loaded.auto_entries,
        ):
            with self.assertRaises(TypeError):
                mapping["mutate"] = "bad"  # type: ignore[index]
        with self.assertRaises(FrozenInstanceError):
            loaded.state = "empty"  # type: ignore[misc]

    def test_invalid_utf8_raises_value_error(self) -> None:
        for bad_bytes in (
            b"\xff\xfeP2P Device Name,Alias\n",
            b"P2P Device Name,Alias\nsw01,\x80\x81\n",
        ):
            with self.subTest(bad_bytes=bad_bytes):
                with self.assertRaises(ValueError):
                    DI.parse_device_aliases_bytes(bad_bytes)

    def test_bom_diagnostics_lineno_comments_and_multiline_quotes(self) -> None:
        # ND-011-002 + multiline CSV quote physical line tracking:
        # Line 1: BOM + comment
        # Line 2: blank
        # Line 3: valid header
        # Line 4-5: multiline quoted valid row ("  P2P-SW01\n  ", "Alias-One")
        # Line 6: # comment with "# ---" that is NOT the auto marker
        # Line 7: self-alias (ignored cleanly)
        # Line 8: exact duplicate of line 4 (ignored cleanly)
        # Line 9: empty field -> diagnostic at lineno 9
        # Line 10-11: multiline 3-column bad row -> diagnostic at lineno 10
        # Line 12: second valid alias for P2P-SW01 -> loaded at lineno 12
        # Line 13: single-column bad row -> diagnostic at lineno 13
        csv_text = (
            "\ufeff# Managed alias table\r\n"
            "\r\n"
            "P2P Device Name,Alias\r\n"
            "\"  P2P-SW01\n  \",Alias-One\r\n"
            "# normal comment\r\n"
            "P2P-SW01,p2p-sw01.\r\n"
            "p2p-sw01,ALIAS-ONE.\r\n"
            "P2P-SW02,   \r\n"
            "\"bad-col1\nline2\",col2,col3\r\n"
            "p2p-sw01,Alias-Two\r\n"
            "only_one_column\r\n"
        )
        snap = DI.parse_device_aliases_bytes(csv_text.encode("utf-8"))
        self.assertEqual("loaded", snap.state)
        self.assertEqual({"p2p-sw01": frozenset({"alias-one", "alias-two"})}, dict(snap.canonical_to_aliases))
        self.assertEqual(
            {"alias-one": "p2p-sw01", "alias-two": "p2p-sw01"},
            dict(snap.alias_to_canonical),
        )
        self.assertEqual({"p2p-sw01": "P2P-SW01"}, dict(snap.display_canonical))
        self.assertEqual({"p2p-sw01": ("Alias-One", "Alias-Two")}, dict(snap.display_aliases))
        self.assertEqual({}, dict(snap.auto_entries))
        self.assertEqual(
            [(9, "empty_field"), (10, "wrong_column_count"), (13, "wrong_column_count")],
            [(d.lineno, d.reason) for d in snap.diagnostics],
        )

    def test_invalid_or_missing_header_rejected_deterministically(self) -> None:
        headerless = b"# comment\nsw01,alias01\nsw02,alias02\n"
        snap = DI.parse_device_aliases_bytes(headerless)
        self.assertEqual({}, dict(snap.alias_to_canonical))
        self.assertEqual([(2, "invalid_header")], [(d.lineno, d.reason) for d in snap.diagnostics])

        three_col_header = b"P2P Device Name,Alias,Network\nsw01,alias01,eth\n"
        snap3 = DI.parse_device_aliases_bytes(three_col_header)
        self.assertEqual({}, dict(snap3.alias_to_canonical))
        self.assertEqual([(1, "invalid_header")], [(d.lineno, d.reason) for d in snap3.diagnostics])

    def test_manual_priority_same_tier_mutual_exclusion_and_manual_sha256(self) -> None:
        manual_prefix = (
            "P2P Device Name,Alias\n"
            "SW-Manual-Keep,shared-vs-auto\n"
            "SW-Clash-A,manual-clash\n"
            "SW-Clash-B,manual-clash\n"
        ).encode("utf-8")
        auto_suffix_1 = (
            "# --- AUTO-GENERATED-ALIASES ---\n"
            "P2P Device Name,Alias\n"
            "SW-Auto-Lose,shared-vs-auto\n"
            "SW-Clash-A,manual-clash\n"
            "SW-Auto-Good,auto-only-alias\n"
            "SW-Auto-C1,auto-clash\n"
            "SW-Auto-C2,auto-clash\n"
        ).encode("utf-8")
        auto_suffix_2 = (
            "# --- AUTO-GENERATED-ALIASES ---\n"
            "SW-Auto-Good,auto-only-alias\n"
            "SW-Auto-Good,auto-second-alias\n"
        ).encode("utf-8")

        snap1 = DI.parse_device_aliases_bytes(manual_prefix + auto_suffix_1)
        snap2 = DI.parse_device_aliases_bytes(manual_prefix + auto_suffix_2)

        expected_manual_sha = hashlib.sha256(manual_prefix).hexdigest()
        self.assertEqual(expected_manual_sha, snap1.manual_sha256)
        self.assertEqual(expected_manual_sha, snap2.manual_sha256)
        self.assertNotEqual(snap1.sha256, snap2.sha256)

        # Manual wins over auto (`shared-vs-auto` -> `sw-manual-keep`);
        # Manual-vs-manual (`manual-clash`) removes BOTH and auto cannot resurrect it;
        # Auto-vs-auto (`auto-clash`) removes BOTH;
        # Non-conflicting auto (`auto-only-alias`) stays active in `auto_entries`.
        self.assertEqual(
            {
                "shared-vs-auto": "sw-manual-keep",
                "auto-only-alias": "sw-auto-good",
            },
            dict(snap1.alias_to_canonical),
        )
        self.assertEqual(
            {"sw-auto-good": frozenset({"auto-only-alias"})},
            dict(snap1.auto_entries),
        )
        self.assertEqual(
            [
                (3, "alias_conflicts_owner"),
                (4, "alias_conflicts_owner"),
                (7, "alias_conflicts_owner"),
                (8, "alias_conflicts_owner"),
                (10, "alias_conflicts_owner"),
                (11, "alias_conflicts_owner"),
            ],
            [(d.lineno, d.reason) for d in snap1.diagnostics],
        )

    def test_canonical_collision_rejected_against_file_and_known_canonicals(self) -> None:
        payload = (
            "P2P Device Name,Alias\n"
            "SW-A,SW-B\n"
            "SW-B,valid-b-alias\n"
            "SW-C,inventory-canon.\n"
            "SW-Self,sw-self\n"
            "SW-D,SW-Self\n"
            "# --- AUTO-GENERATED-ALIASES ---\n"
            "SW-E,SW-A\n"
            "SW-E,valid-e-alias\n"
        ).encode("utf-8")
        snap = DI.parse_device_aliases_bytes(payload, known_canonicals=["Inventory-Canon"])
        self.assertEqual(
            {
                "valid-b-alias": "sw-b",
                "valid-e-alias": "sw-e",
            },
            dict(snap.alias_to_canonical),
        )
        self.assertEqual(
            [
                (2, "alias_collides_canonical"),
                (4, "alias_collides_canonical"),
                (6, "alias_collides_canonical"),
                (8, "alias_collides_canonical"),
            ],
            [(d.lineno, d.reason) for d in snap.diagnostics],
        )

    def test_read_device_aliases_missing_symlinks_regular_and_max_bytes(self) -> None:
        # None path
        snap_none = DI.read_device_aliases(None, allow_missing=True)
        self.assertEqual("missing", snap_none.state)
        self.assertIsNone(snap_none.path)
        self.assertIsNone(snap_none.sha256)
        self.assertIsNone(snap_none.manual_sha256)
        with self.assertRaises(FileNotFoundError):
            DI.read_device_aliases(None, allow_missing=False)

        # Missing direct path
        missing_path = self.root / "missing-04-device-aliases.csv"
        snap_missing = DI.read_device_aliases(missing_path, allow_missing=True)
        self.assertEqual("missing", snap_missing.state)
        self.assertEqual(missing_path, snap_missing.path)
        self.assertIsNone(snap_missing.sha256)
        with self.assertRaises(FileNotFoundError):
            DI.read_device_aliases(missing_path, allow_missing=False)

        # Realistic setup layout: ethernet/monitor/04-device-aliases.csv -> ../../DAY0-Prepare/activate-project/04-device-aliases.csv
        proj = self.root / "DAY0-Prepare/proj-demo"
        proj.mkdir(parents=True)
        (self.root / "DAY0-Prepare/activate-project").symlink_to("proj-demo")
        mon_dir = self.root / "ethernet/monitor"
        mon_dir.mkdir(parents=True)
        setup_link = mon_dir / "04-device-aliases.csv"
        setup_link.symlink_to("../../DAY0-Prepare/activate-project/04-device-aliases.csv")

        # Dangling optional setup link (project has no 04-device-aliases.csv yet)
        dangling_snap = DI.read_device_aliases(setup_link, allow_missing=True)
        self.assertEqual("missing", dangling_snap.state)
        self.assertIsNone(dangling_snap.sha256)
        with self.assertRaises(FileNotFoundError):
            DI.read_device_aliases(setup_link, allow_missing=False)

        # Create regular project 04-device-aliases.csv -> single-hop setup link succeeds!
        proj_csv = proj / "04-device-aliases.csv"
        raw_content = b"P2P Device Name,Alias\nufm-02,ufm02\n"
        proj_csv.write_bytes(raw_content)
        loaded_snap = DI.read_device_aliases(setup_link)
        self.assertEqual("loaded", loaded_snap.state)
        self.assertEqual(setup_link, loaded_snap.path)
        self.assertEqual(hashlib.sha256(raw_content).hexdigest(), loaded_snap.sha256)
        self.assertEqual({"ufm02": "ufm-02"}, dict(loaded_snap.alias_to_canonical))

        # max_bytes exact boundary vs +1 byte oversize rejection
        exact_snap = DI.read_device_aliases(proj_csv, max_bytes=len(raw_content))
        self.assertEqual("loaded", exact_snap.state)
        with self.assertRaises(ValueError):
            DI.read_device_aliases(proj_csv, max_bytes=len(raw_content) - 1)

        # 2-hop leaf symlink chain (setup_link -> proj_csv -> another.csv) must fail closed with ValueError!
        proj_csv.unlink()
        other_csv = proj / "other.csv"
        other_csv.write_bytes(raw_content)
        proj_csv.symlink_to("other.csv")
        with self.assertRaises(ValueError):
            DI.read_device_aliases(setup_link)

        # Directory path must fail closed with ValueError!
        with self.assertRaises(ValueError):
            DI.read_device_aliases(proj)

    def test_resolve_with_aliases_equivalence_scope_and_ambiguity(self) -> None:
        aliases = DI.parse_device_aliases_bytes(
            (
                "P2P Device Name,Alias\n"
                "ufm-02,ufm02\n"
                "p2p-leaf01,lldp-leaf01\n"
                "p2p-leaf01,csv-leaf01\n"
                "ambig-p2p,ambig-a\n"
                "ambig-p2p,ambig-b\n"
            ).encode("utf-8")
        )
        candidates = [
            ("ib", "ufm02.ib.example"),
            ("eth", "ufm02.oob.example"),
            ("eth", "csv-leaf01.oob.example"),
            ("eth", "ambig-a.oob.example"),
            ("eth", "ambig-b.oob.example"),
        ]

        # 1) Direct short_key match succeeds even without aliases
        self.assertEqual(
            ("ib", "ufm02.ib.example"),
            DI.resolve_with_aliases("UFM02", candidates, None, network="ib"),
        )

        # 2) Canonical name resolves to alias candidate within network scope (generator input tested)
        self.assertEqual(
            ("ib", "ufm02.ib.example"),
            DI.resolve_with_aliases("ufm-02.ib.example.", (c for c in candidates), aliases, network="ib"),
        )
        self.assertEqual(
            ("eth", "ufm02.oob.example"),
            DI.resolve_with_aliases("ufm-02", candidates, aliases, network="eth"),
        )

        # 3) Cross-network ambiguity when network=None
        with self.assertRaises(DI.AmbiguousNameError):
            DI.resolve_with_aliases("ufm-02", candidates, aliases, network=None)

        # 4) Sibling alias (`lldp-leaf01`) resolves to sibling candidate (`csv-leaf01.oob.example`) via canonical group
        self.assertEqual(
            ("eth", "csv-leaf01.oob.example"),
            DI.resolve_with_aliases("lldp-leaf01", candidates, aliases, network="eth"),
        )
        self.assertEqual(
            ("eth", "csv-leaf01.oob.example"),
            DI.resolve_with_aliases("lldp-leaf01", candidates, aliases, network=None),
        )

        # 5) Multiple distinct candidates in the same scope matching one alias group raise AmbiguousNameError
        with self.assertRaises(DI.AmbiguousNameError):
            DI.resolve_with_aliases("ambig-p2p", candidates, aliases, network="eth")

        # 6) Unmatched returns None
        self.assertIsNone(DI.resolve_with_aliases("nonexistent-sw99", candidates, aliases, network="eth"))


if __name__ == "__main__":
    unittest.main()
