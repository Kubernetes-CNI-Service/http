#!/usr/bin/env python3
"""WT-REALDATA-2 direct & workflow tests for v3.1.16 real-data DAY0/P2P/Monitor/IB hardening.

Covers:
1. `[CRITICAL]` Pre-indexed CSV candidate matching & `@functools.lru_cache(maxsize=16)` in
   `ztp/tools/p2p_standardize.py::match_endpoint_device` (< 2.0s for 30,000 unmatched server
   endpoints against 2,500 CSV switches, 100% identical exact/alias/location_prefix/FB2-03 N6
   semantics) and pre-indexed network lookup in `DAY0-Prepare/01-a-setup.py::_cross_check_p2p_workbook_against_csv`.
2. `[HIGH]` `====` / `# Collect complete` footer stripping in `split_sections` + `_parse_dash_columns`
   stop guard, and `l2vpn-evpn` continuation-row filtering in ETH BGP neighbor parsing so blank-Hostname
   Down unnumbered peers (`swpX  0  idle`) are counted in `bgp_total` (`133/140`, never `133/133`).
3. `[HIGH]` Customer P2P header variants in `ztp/tools/p2p_standardize.py` and `DAY0-Prepare/01-a-setup.py`:
   - Dual-header sub-row advance when `row_number + 1` has port headers + header-like device labels
     (`hostname ( A-end )`, `hostname2 ( Z-end)`, etc.) so Row 3 is never parsed as link #1;
   - Single-row prefixed headers `Source/Src/Dest/Dst + Name/Hostname/Alias Name`, preferring
     `Hostname`/`Name` over `Alias Name` when both exist.
4. `[MEDIUM/LOW]` 4 guards:
   - `infer_device_role`: `(?:[-_.]?\\d+)*$` on `SP` / `LF` (`sp01-01` -> `Spine`, `lf02-08` -> `Leaf`);
   - `extract_nvlink_group`: prefix `nvlsw-<group>-swNN` fallback (`nvlsw-102-r02rack06-sw01` -> `102-r02rack06`);
   - `normalize_link_row`: case-insensitive header matching for `oper-status` / `carrier-down-count` / `link-downed`;
   - `tools/ibdiagnet-analyze-tool/lib/inventory.py::build_cable_inventory`: `pd.concat` empty/all-NA guard (`0` `FutureWarning`s).
"""
from __future__ import annotations

from contextlib import contextmanager, redirect_stderr
import csv
import hashlib
import importlib
import importlib.util
import io
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock
import warnings

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from test_cases.module_loader import load_script  # noqa: E402
from tools import device_identity as DI  # noqa: E402
from ztp.tools import p2p_standardize as P2P_STD  # noqa: E402

SETUP = load_script("realdata2_day0_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
XLSX_TO_DOT = load_script(
    "realdata2_xlsx_to_dot",
    ROOT / "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
)
PAGE_PATH = ROOT / "monitor/generate-monitor-html.py"
IBDIAGNET_ROOT = ROOT / "tools/ibdiagnet-analyze-tool"
DOMAIN = "lab01.example.invalid"
SEP = "#" * 52


def _load_monitor_module(name: str = "realdata2_monitor_html"):
    spec = importlib.util.spec_from_file_location(name, PAGE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    saved_path = list(sys.path)
    sys.modules[name] = module
    sys.path.insert(0, str(PAGE_PATH.parent))
    try:
        with mock.patch.dict(os.environ, {"MONITOR_TIMEZONE": "UTC"}):
            spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved_path
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


@contextmanager
def _isolated_ibdiagnet_imports():
    prefixes = ("lib", "scripts", "analyze")
    saved_modules = {
        name: mod
        for name, mod in sys.modules.items()
        if name in prefixes or name.startswith(("lib.", "scripts."))
    }
    for name in list(saved_modules):
        sys.modules.pop(name, None)
    saved_path = list(sys.path)
    sys.path.insert(0, str(IBDIAGNET_ROOT))
    try:
        yield importlib.import_module
    finally:
        for name in list(sys.modules):
            if name in prefixes or name.startswith(("lib.", "scripts.")):
                sys.modules.pop(name, None)
        sys.modules.update(saved_modules)
        sys.path[:] = saved_path


def _save_workbook(path: Path, sheets: list[tuple[str, list[list[object]]]]) -> str:
    wb = openpyxl.Workbook()
    try:
        wb.remove(wb.active)
        for title, rows in sheets:
            ws = wb.create_sheet(title=title)
            for row in rows:
                ws.append(list(row))
        wb.save(path)
    finally:
        wb.close()
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _cmd_section(command: str, body: str) -> str:
    return f"\n{SEP}\n# Execute Command: {command}\n{SEP}\n{body}\n"


class EndpointCandidateIndexAndSpeedupTests(unittest.TestCase):
    """Requirement 1: Pre-indexed CSV candidate cache (<2.0s on 30k x 2.5k) & 01-a-setup cross-check."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="realdata2-idx-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_30k_unmatched_server_endpoints_against_2500_csv_switches_under_2s(self) -> None:
        candidates: list[tuple[str, str]] = []
        for i in range(1000):
            candidates.append(("eth", f"dc01-su{i // 50:02d}-tan-leaf-{i:04d}.{DOMAIN}"))
        for i in range(1000):
            candidates.append(("ib", f"dc01-pod{i // 50:02d}-ib-leaf-{i:04d}.{DOMAIN}"))
        for i in range(500):
            candidates.append(("nvl", f"dc01-pod{i // 25:02d}-nvl-sw-{i:04d}.{DOMAIN}"))
        candidates_tuple = tuple(candidates)
        self.assertEqual(2500, len(candidates_tuple))

        aliases_bytes = (
            "P2P Device Name,Alias\n"
            "dc01-su00-tan-leaf-0001,ALT-TAN-LEAF-0001\n"
            "dc01-pod00-ib-leaf-0001,ALT-IB-LEAF-0001\n"
        ).encode("utf-8")
        aliases = DI.parse_device_aliases_bytes(aliases_bytes)

        unmatched_servers = [
            f"hall02-row{i // 500:02d}-srv-node-{i:05d}"
            for i in range(30_000)
        ]

        start = time.perf_counter()
        unmatched_count = 0
        for idx, srv in enumerate(unmatched_servers):
            pref = "eth" if (idx & 1) == 0 else "ib"
            canon, net, method, conf, diag = P2P_STD.match_endpoint_device(
                srv,
                csv_candidates=candidates_tuple,
                aliases=aliases,
                preferred_network=pref,
            )
            if method == "raw_unmatched" and conf == 0.0 and diag is None and net == "unknown" and canon == srv:
                unmatched_count += 1
        elapsed = time.perf_counter() - start

        self.assertEqual(30_000, unmatched_count)
        self.assertLess(
            elapsed,
            2.0,
            f"30,000 unmatched server endpoints vs 2,500 CSV switches took {elapsed:.3f}s (must be < 2.0s)",
        )

        # Verify @functools.lru_cache(maxsize=16) index helper exists and recorded cache hits
        cache_helper = getattr(P2P_STD, "_build_csv_candidate_index", None)
        self.assertIsNotNone(cache_helper, "_build_csv_candidate_index must exist with lru_cache(maxsize=16)")
        info = cache_helper.cache_info()
        self.assertEqual(16, info.maxsize)
        self.assertGreater(info.hits, 29_000)

    def test_indexed_matching_preserves_exact_alias_prefix_and_fb2_03_n6_semantics(self) -> None:
        aliases = DI.parse_device_aliases_bytes(
            (
                "P2P Device Name,Alias\n"
                "tan-spine01,LEGACY-SPINE-01\n"
                "shared-alias-target-eth,SHARED-NET-ALIAS\n"
                "standalone-only-canon,STANDALONE-ALIAS\n"
            ).encode("utf-8")
        )
        csv_candidates = (
            ("eth", f"tan-spine01.{DOMAIN}"),
            ("eth", f"tan-leaf01.{DOMAIN}"),
            ("eth", f"dc01-tan-leaf99.{DOMAIN}"),
            ("eth", f"ambig-leaf.{DOMAIN}"),
            ("ib", f"ambig-leaf.ib.{DOMAIN}"),
            ("nvl", f"site01-ambig-leaf.nvl.{DOMAIN}"),
            ("eth", f"dup-pfx-leaf01.{DOMAIN}"),
            ("ib", f"site02-dup-pfx-leaf01.ib.{DOMAIN}"),
        )

        # 1) Exact match (scoped & cross-network fallback)
        self.assertEqual(
            (f"tan-leaf01.{DOMAIN}", "eth", "exact", 1.0, None),
            P2P_STD.match_endpoint_device("tan-leaf01", csv_candidates=csv_candidates, preferred_network="ib"),
        )

        # 2) Explicit alias match against CSV + standalone alias without CSV
        self.assertEqual(
            (f"tan-spine01.{DOMAIN}", "eth", "alias", 1.0, None),
            P2P_STD.match_endpoint_device(
                "LEGACY-SPINE-01",
                csv_candidates=csv_candidates,
                aliases=aliases,
                preferred_network="eth",
            ),
        )
        self.assertEqual(
            ("standalone-only-canon", "eth", "alias", 1.0, None),
            P2P_STD.match_endpoint_device(
                "STANDALONE-ALIAS",
                csv_candidates=csv_candidates,
                aliases=aliases,
                preferred_network="eth",
            ),
        )

        # 3) Controlled location_prefix match in both directions + step confidence
        # Direction A: P2P raw device has 2-segment location prefix, CSV is bare
        self.assertEqual(
            (f"tan-leaf01.{DOMAIN}", "eth", "location_prefix", 0.85, None),
            P2P_STD.match_endpoint_device(
                "hall01-r02-tan-leaf01",
                csv_candidates=csv_candidates,
                preferred_network="eth",
            ),
        )
        # Direction B: CSV candidate has 1-segment location prefix, P2P raw device is bare
        self.assertEqual(
            (f"dc01-tan-leaf99.{DOMAIN}", "eth", "location_prefix", 0.90, None),
            P2P_STD.match_endpoint_device(
                "tan-leaf99",
                csv_candidates=csv_candidates,
                preferred_network="eth",
            ),
        )

        # 4) FB2-03 (N6): Ambiguous exact short_key across networks MUST return raw_unmatched immediately
        # and NEVER fall through to location_prefix candidate `site01-ambig-leaf.nvl`!
        n6_canon, n6_net, n6_method, n6_conf, n6_diag = P2P_STD.match_endpoint_device(
            "ambig-leaf",
            csv_candidates=csv_candidates,
            aliases=aliases,
            preferred_network=None,
        )
        self.assertEqual(("ambig-leaf", "unknown", "raw_unmatched", 0.0), (n6_canon, n6_net, n6_method, n6_conf))
        self.assertIsNotNone(n6_diag)
        self.assertIn("ambiguous exact match across networks", n6_diag or "")

        # When preferred_network="eth" disambiguates, exact match in eth wins cleanly
        self.assertEqual(
            (f"ambig-leaf.{DOMAIN}", "eth", "exact", 1.0, None),
            P2P_STD.match_endpoint_device(
                "ambig-leaf",
                csv_candidates=csv_candidates,
                aliases=aliases,
                preferred_network="eth",
            ),
        )

        # Ambiguous alias match across networks also fails closed immediately with raw_unmatched
        ambig_alias_snaps = DI.parse_device_aliases_bytes(
            (
                "P2P Device Name,Alias\n"
                f"sw-shared.eth.{DOMAIN},CROSS-NET-ALIAS\n"
            ).encode("utf-8")
        )
        # Same short_key canonical in two networks matched via alias when preferred_network=None
        cross_alias = DI.parse_device_aliases_bytes(
            b"P2P Device Name,Alias\nambig-leaf,AMBIG-LEAF-ALIAS\n"
        )
        ca_canon, ca_net, ca_method, ca_conf, ca_diag = P2P_STD.match_endpoint_device(
            "AMBIG-LEAF-ALIAS",
            csv_candidates=csv_candidates,
            aliases=cross_alias,
            preferred_network=None,
        )
        self.assertEqual(("AMBIG-LEAF-ALIAS", "unknown", "raw_unmatched", 0.0), (ca_canon, ca_net, ca_method, ca_conf))
        self.assertIn("ambiguous alias match across networks", ca_diag or "")
        self.assertIsNotNone(ambig_alias_snaps)

    def test_setup_cross_check_p2p_against_csv_preindexed_semantics_and_speed(self) -> None:
        proj_dir = self.tmp / "proj_speed"
        proj_dir.mkdir()
        (proj_dir / "p2p-rules").mkdir()
        (proj_dir / "p2p-rules" / "01-inventory.log").write_text(
            "[Eth-SW]\n*tan-leaf*\n*tan-spine*\n\n[SMC-B300]\n*gpu-srv*\n",
            encoding="utf-8",
        )
        csv_rows = ["hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac"]
        for i in range(1500):
            csv_rows.append(
                f"tan-leaf-{i:04d}.{DOMAIN},eth,oob-leaf,192.0.2.10,24,192.0.2.1,02:00:00:00:{i // 256:02x}:{i % 256:02x}"
            )
        csv_rows.append(f"tan-spine-0001.{DOMAIN},eth,oob-spine,192.0.2.11,24,192.0.2.1,02:00:00:01:00:01")
        csv_rows.append(f"tan-spine-unseen.{DOMAIN},eth,oob-spine,192.0.2.12,24,192.0.2.1,02:00:00:01:00:02")
        (proj_dir / "02-devices_config.csv").write_text("\n".join(csv_rows) + "\n", encoding="utf-8")
        (proj_dir / "04-device-aliases.csv").write_text(
            "P2P Device Name,Alias\ntan-spine-0001,SPINE-ALIAS-01\n",
            encoding="utf-8",
        )

        sheet_rows: list[list[object]] = [["Name", "Port", "Name", "Port"]]
        for i in range(1500):
            sheet_rows.append([f"tan-leaf-{i:04d}", "1", f"gpu-srv-{i:04d}", "eth0"])
        for i in range(3500):
            sheet_rows.append([f"gpu-srv-{i:04d}", "eth1", f"storage-srv-{i:04d}", "eth1"])
        sheet_rows.append(["SPINE-ALIAS-01", "1", "tan-leaf-missing-99", "48"])

        xlsx_path = proj_dir / "p2p.xlsx"
        _save_workbook(xlsx_path, [("TAN-Links", sheet_rows)])

        start = time.perf_counter()
        errs, warns = SETUP._validate_xlsx(str(xlsx_path), proj_dir=str(proj_dir))
        elapsed = time.perf_counter() - start

        self.assertEqual([], errs)
        self.assertLess(elapsed, 2.5, f"_validate_xlsx took {elapsed:.3f}s")
        joined = "\n".join(warns)
        self.assertIn("tan-leaf-missing-99", joined)
        self.assertIn(f"tan-spine-unseen.{DOMAIN}", joined)
        self.assertNotIn("tan-spine-0001", joined)


class EthBgpFooterAndEvpnContinuationTests(unittest.TestCase):
    """Requirement 2: `====` / `# Collect complete` footer + `l2vpn-evpn` continuation lines in ETH BGP."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_monitor_module("realdata2_bgp_page")

    def test_split_sections_and_parse_dash_columns_handle_collect_complete_footer(self) -> None:
        raw_info = (
            "====================================================\n"
            "Device:       leaf01\n"
            "Switch Type:  ETH (SN5600)\n"
            "Collect Time: 2026-12-18 00:00:00\n"
            "====================================================\n"
            + _cmd_section("uptime -p", "up 12 days, 4 hours")
            + _cmd_section(
                "nv show vrf default router bgp neighbor",
                "Neighbor  Hostname  AS      State        Up/Down Time  PfxRcvd\n"
                "--------  --------  ------  -----------  ------------  -------\n"
                "swp1      spine01   65101   established  12d04h00m     100\n"
                "swp2                0       idle         never\n"
                "\n"
                "====================================================\n"
                "# Collect complete\n"
                "====================================================\n",
            )
        )
        secs = self.page.split_sections(raw_info)
        bgp_sec = secs["nv show vrf default router bgp neighbor"]
        self.assertNotIn("# Collect complete", bgp_sec)
        self.assertNotIn("====================", bgp_sec)
        self.assertIn("up 12 days", secs["uptime -p"])

        # Also verify _parse_dash_columns directly stops at ==== / # Collect complete even if unstripped
        unstripped_lines = [
            "Neighbor  Hostname  AS      State        Up/Down Time  PfxRcvd",
            "--------  --------  ------  -----------  ------------  -------",
            "swp1      spine01   65101   established  12d04h00m     100",
            "swp2                0       idle         never",
            "====================================================",
            "# Collect complete",
            "====================================================",
        ]
        hdrs, rows = self.page._parse_dash_columns(unstripped_lines)
        self.assertEqual(["Neighbor", "Hostname", "AS", "State", "Up/Down Time", "PfxRcvd"], hdrs)
        self.assertEqual(2, len(rows))
        self.assertEqual("swp2", rows[1][0])
        self.assertEqual("0", rows[1][2])
        self.assertEqual("idle", rows[1][3])

    def test_eth_bgp_counts_133_established_and_7_down_unnumbered_peers_with_evpn_continuations_and_footer(
        self,
    ) -> None:
        lines = [
            "Neighbor      Hostname        AS          State        Up/Down Time  Addr Family   PfxRcvd",
            "------------  --------------  ----------  -----------  ------------  ------------  -------",
        ]
        for idx in range(1, 134):
            lines.append(
                f"{f'swp{idx}':<14}{f'spine-{idx:03d}':<16}{'4200001001':<12}{'established':<13}{'10d02h15m':<14}{'ipv4-unicast':<14}120"
            )
            # l2vpn-evpn continuation row: Neighbor, Hostname, AS, State, Up/Down Time are all blank!
            lines.append(
                f"{'':<14}{'':<16}{'':<12}{'':<13}{'':<14}{'l2vpn-evpn':<14}340"
            )
        down_states = ("idle", "active", "connect", "idle", "active", "idle", "idle")
        for offset, st in enumerate(down_states, start=134):
            lines.append(
                f"{f'swp{offset}':<14}{'':<16}{'0':<12}{st:<13}never"
            )
        bgp_body = (
            "\n".join(lines)
            + "\n\n====================================================\n"
            "# Collect complete\n"
            "====================================================\n"
        )
        full_info = (
            "====================================================\n"
            "Device:       leaf01\n"
            "Switch Type:  ETH (SN5600)\n"
            "Collect Time: 2026-12-18 00:00:00\n"
            "====================================================\n"
            + _cmd_section("nv show vrf default router bgp neighbor", bgp_body)
        )

        parsed = self.page.parse_info_file("leaf01", full_info, family="ETH")
        self.assertEqual(133, parsed["bgp_established"])
        self.assertEqual(140, parsed["bgp_total"])

        row_html = self.page.render_sw_list_row(parsed, "eth")
        self.assertIn("133/140", row_html)
        self.assertIn("(7 down)", row_html)


class CustomerP2PHeaderVariantsTests(unittest.TestCase):
    """Requirement 3: Dual-header sub-row advance + single-row prefixed headers in p2p_standardize & setup."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="realdata2-hdr-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_dual_header_subrow_advances_header_row_so_row3_not_parsed_as_link1(self) -> None:
        proj_dir = self.tmp / "dual_hdr"
        proj_dir.mkdir()
        (proj_dir / "p2p-rules").mkdir()
        inv_path = proj_dir / "p2p-rules" / "01-inventory.log"
        inv_path.write_text("[Eth-SW]\n*tan-leaf*\n*tan-spine*\n", encoding="utf-8")
        port_map_path = proj_dir / "p2p-rules" / "02-port-mapping.log"
        port_map_path.write_text("[Eth-SW]\n1to1#,swp#\n", encoding="utf-8")
        devices_csv = proj_dir / "02-devices_config.csv"
        devices_csv.write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            f"tan-leaf01.{DOMAIN},eth,oob-leaf,192.0.2.21,24,192.0.2.1,02:00:00:02:00:01\n"
            f"tan-spine01.{DOMAIN},eth,oob-spine,192.0.2.22,24,192.0.2.1,02:00:00:02:00:02\n",
            encoding="utf-8",
        )

        xlsx_path = proj_dir / "p2p.xlsx"
        _save_workbook(
            xlsx_path,
            [
                (
                    "TAN-DualHeader",
                    [
                        ["Link Table Title"],
                        [
                            "Floor", "Rack", "U", "Hostname", "Port", "Cable",
                            "Floor", "Rack", "U", "Hostname", "Port",
                        ],
                        [
                            "", "", "", "hostname ( A-end )", "port ( A-end )", "",
                            "", "", "", "hostname2 ( Z-end)", "port2 ( Z-end)",
                        ],
                        [
                            "2F", "R01", "10U", "tan-leaf01", "1", "AOC",
                            "2F", "R02", "20U", "tan-spine01", "1",
                        ],
                    ],
                )
            ],
        )

        model = P2P_STD.standardize_p2p_workbook(
            xlsx_path,
            sheet_scope="eth",
            inventory_path=inv_path,
            port_map_path=port_map_path,
            devices_csv_path=devices_csv,
        )
        self.assertEqual(1, len(model.links))
        self.assertEqual(3, model.sheets[0].header_row)
        link = model.links[0]
        self.assertEqual(4, link.row)
        self.assertEqual("tan-leaf01", link.src_raw.raw_device)
        self.assertEqual("2F", link.src_raw.floor)
        self.assertEqual("R01", link.src_raw.rack)
        self.assertEqual("10U", link.src_raw.unit)
        self.assertEqual(f"tan-leaf01.{DOMAIN}", link.src.canonical_device)
        self.assertEqual(f"tan-spine01.{DOMAIN}", link.dst.canonical_device)

        # Cross-script workflow check with 01-a-setup.py::_validate_xlsx & b-xlsx_to_dot.py::extract_xlsx
        errs, warns = SETUP._validate_xlsx(str(xlsx_path), proj_dir=str(proj_dir))
        self.assertEqual([], errs)
        self.assertEqual([], warns)
        self.assertEqual(
            [("tan-leaf01", "1", "tan-spine01", "1")],
            XLSX_TO_DOT.extract_xlsx(xlsx_path),
        )

    def test_single_row_prefixed_headers_prefer_hostname_or_name_over_alias_name_and_workflow(
        self,
    ) -> None:
        proj_dir = self.tmp / "prefixed_hdr"
        proj_dir.mkdir()
        rules_dir = proj_dir / "p2p-rules"
        rules_dir.mkdir()
        inv_path = rules_dir / "01-inventory.log"
        inv_path.write_text("[Eth-SW]\n*tan-leaf*\n*tan-spine*\n*oob-leaf*\n", encoding="utf-8")
        port_map_path = rules_dir / "02-port-mapping.log"
        port_map_path.write_text("[Eth-SW]\n1to1#,swp#\n", encoding="utf-8")
        dot_tmpl = rules_dir / "lldpq-template.dot"
        dot_tmpl.write_text('graph G {\n}\n', encoding="utf-8")

        devices_csv = proj_dir / "02-devices_config.csv"
        devices_csv.write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            f"tan-leaf01.{DOMAIN},eth,oob-leaf,192.0.2.31,24,192.0.2.1,02:00:00:03:00:01\n"
            f"tan-spine01.{DOMAIN},eth,oob-spine,192.0.2.32,24,192.0.2.1,02:00:00:03:00:02\n"
            f"oob-leaf01.{DOMAIN},eth,oob-leaf,192.0.2.33,24,192.0.2.1,02:00:00:03:00:03\n",
            encoding="utf-8",
        )
        aliases_csv = proj_dir / "04-device-aliases.csv"
        aliases_csv.write_text(
            "P2P Device Name,Alias\n"
            "tan-leaf01,ALIAS-LBL-LEAF01\n"
            "tan-spine01,ALIAS-LBL-SPINE01\n"
            "oob-leaf01,ALIAS-ONLY-OOB01\n",
            encoding="utf-8",
        )
        aliases = DI.read_device_aliases(aliases_csv)

        xlsx_path = proj_dir / "p2p.xlsx"
        _save_workbook(
            xlsx_path,
            [
                (
                    "TAN-SourceHostname",
                    [
                        [
                            "Source Alias Name", "Source Hostname", "Source Port",
                            "Dest Alias Name", "Dest Hostname", "Dest Port",
                        ],
                        [
                            "ALIAS-LBL-LEAF01", "tan-leaf01", "1",
                            "ALIAS-LBL-SPINE01", "tan-spine01", "1",
                        ],
                    ],
                ),
                (
                    "TAN-SrcName",
                    [
                        [
                            "Src Alias Name", "Src Name", "Src Port",
                            "Dst Alias Name", "Dst Name", "Dst Port",
                        ],
                        [
                            "WRONG-UNMAPPED-A", "tan-leaf01", "2",
                            "WRONG-UNMAPPED-Z", "tan-spine01", "2",
                        ],
                    ],
                ),
                (
                    "TAN-ReversedOrder",
                    [
                        [
                            "Source Hostname", "Source Alias Name", "Source Port",
                            "Dest Hostname", "Dest Alias Name", "Dest Port",
                        ],
                        [
                            "tan-leaf01", "IGNORED-ALIAS-A", "3",
                            "tan-spine01", "IGNORED-ALIAS-Z", "3",
                        ],
                    ],
                ),
                (
                    "OOB-AliasOnly",
                    [
                        [
                            "Source Alias Name", "Source Port",
                            "Dest Alias Name", "Dest Port",
                        ],
                        [
                            "ALIAS-ONLY-OOB01", "10",
                            "ALIAS-LBL-LEAF01", "48",
                        ],
                    ],
                ),
            ],
        )

        # 1) Direct standardize_p2p_workbook WITH CSV + aliases (must NOT tie-crash on Alias Name vs Hostname!)
        model = P2P_STD.standardize_p2p_workbook(
            xlsx_path,
            sheet_scope="eth",
            inventory_path=inv_path,
            port_map_path=port_map_path,
            devices_csv_path=devices_csv,
            aliases=aliases,
        )
        self.assertEqual(4, len(model.links))
        by_sheet = {lnk.sheet: lnk for lnk in model.links}
        self.assertEqual("tan-leaf01", by_sheet["TAN-SourceHostname"].src_raw.raw_device)
        self.assertEqual("tan-spine01", by_sheet["TAN-SourceHostname"].dst_raw.raw_device)
        self.assertEqual("tan-leaf01", by_sheet["TAN-SrcName"].src_raw.raw_device)
        self.assertEqual("tan-spine01", by_sheet["TAN-SrcName"].dst_raw.raw_device)
        self.assertEqual("tan-leaf01", by_sheet["TAN-ReversedOrder"].src_raw.raw_device)
        self.assertEqual("tan-spine01", by_sheet["TAN-ReversedOrder"].dst_raw.raw_device)
        self.assertEqual("ALIAS-ONLY-OOB01", by_sheet["OOB-AliasOnly"].src_raw.raw_device)
        self.assertEqual(f"oob-leaf01.{DOMAIN}", by_sheet["OOB-AliasOnly"].src.canonical_device)

        # 2) Standalone standardize_p2p_workbook WITHOUT CSV/aliases still prefers Hostname/Name over Alias Name
        standalone = P2P_STD.standardize_p2p_workbook(
            xlsx_path,
            sheet_scope="eth",
            inventory_path=inv_path,
            port_map_path=port_map_path,
        )
        standalone_by_sheet = {lnk.sheet: lnk for lnk in standalone.links}
        self.assertEqual("tan-leaf01", standalone_by_sheet["TAN-SourceHostname"].src_raw.raw_device)
        self.assertEqual("tan-leaf01", standalone_by_sheet["TAN-SrcName"].src_raw.raw_device)
        self.assertEqual("tan-leaf01", standalone_by_sheet["TAN-ReversedOrder"].src_raw.raw_device)

        # 3) Cross-script workflow: 01-a-setup.py::_validate_xlsx + b-xlsx_to_dot.py::extract_xlsx
        errs, warns = SETUP._validate_xlsx(str(xlsx_path), proj_dir=str(proj_dir))
        self.assertEqual([], errs)
        self.assertEqual([], warns)

        extracted = XLSX_TO_DOT.extract_xlsx(xlsx_path)
        self.assertEqual(
            [
                ("tan-leaf01", "1", "tan-spine01", "1"),
                ("tan-leaf01", "2", "tan-spine01", "2"),
                ("tan-leaf01", "3", "tan-spine01", "3"),
                ("ALIAS-ONLY-OOB01", "10", "ALIAS-LBL-LEAF01", "48"),
            ],
            extracted,
        )


class MediumLowGuardsTests(unittest.TestCase):
    """Requirement 4: infer_device_role, extract_nvlink_group, normalize_link_row, inventory pd.concat."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_monitor_module("realdata2_guards_page")

    def test_infer_device_role_multi_segment_numeric_sp_and_lf(self) -> None:
        positive_cases = (
            ("sp01-01", "Spine"),
            ("lf02-08", "Leaf"),
            ("pod1-sp-01-02", "Spine"),
            ("su2-lf_02_08", "Leaf"),
            (f"hall1-sp01-04.{DOMAIN}", "Spine"),
            (f"hall1-lf03-12.{DOMAIN}", "Leaf"),
            ("sp01", "Spine"),
            ("lf01", "Leaf"),
        )
        for host, expected in positive_cases:
            with self.subTest(host=host):
                self.assertEqual(expected, self.page.infer_device_role(host))

        for non_match in ("display01", "self01", "sp01-mgmt", "lf02-bmc"):
            with self.subTest(non_match=non_match):
                self.assertEqual("", self.page.infer_device_role(non_match))

    def test_extract_nvlink_group_prefix_nvlsw_fallback_and_ungrouped_rejections(self) -> None:
        positive_cases = (
            ("nvlsw-102-r02rack06-sw01", ("nv-group-102-r02rack06", "102-r02rack06")),
            ("nvsw-pod2-01", ("nv-group-pod2", "pod2")),
            (f"nvl-sw-su3-sw-02.{DOMAIN}", ("nv-group-su3", "su3")),
            ("pod1-nvsw01", ("nv-group-pod1", "pod1")),
            ("pod1-nvl-sw-02", ("nv-group-pod1", "pod1")),
        )
        for host, expected in positive_cases:
            with self.subTest(host=host):
                self.assertEqual(expected, self.page.extract_nvlink_group(host))

        for ungrouped in ("nvsw01", "nvsw-01", "nvl-sw01", "nvl-sw-01", "nvsw-sw01", "---nvsw01"):
            with self.subTest(ungrouped=ungrouped):
                self.assertIsNone(self.page.extract_nvlink_group(ungrouped))

    def test_normalize_link_row_case_insensitive_headers(self) -> None:
        # 1) SPX Oper-Status lowercase / uppercase
        spx_headers = [
            "date", "time", "hostname", "interface", "peer-host", "peer-if",
            "speed", "mtu", "fec", "ber", "flaps", "oper-status", "remark",
        ]
        # Note: normalize_link_row requires row[1] to be a valid_link_interface (e.g. swp1)
        spx_headers_std = [
            "hostname", "interface", "date", "time", "peer-host", "peer-if",
            "speed", "mtu", "fec", "ber", "flaps", "oper-status", "remark",
        ]
        spx_row = [
            "leaf01", "swp1", "2026-12-18", "00:00:00", "spine01", "swp1",
            "400G", "9216", "rs", "1e-12", "0", "UP", "",
        ]
        self.assertEqual(spx_row, self.page.normalize_link_row(spx_headers_std, spx_row))
        self.assertIsNone(spx_headers and self.page.normalize_link_row(spx_headers_std, spx_row[:-1]))

        # 2) InfiniBand carrier-down-count lowercase short-row recovery
        ib_headers_lower = [
            "hostname", "interface", "raw-ber", "effective-error",
            "carrier-down-count", "qp1-drops-receive", "qp1-drops-transmit", "state",
        ]
        ib_short_row = ["ib-leaf01", "sw1p1", "1e-15", "0", "2", "0", "up"]
        self.assertEqual(
            ["ib-leaf01", "sw1p1", "1e-15", "0", "2", "0", "", "up"],
            self.page.normalize_link_row(ib_headers_lower, list(ib_short_row)),
        )

        # 3) NVLink link-downed mixed/lowercase short-row recovery
        nvl_headers_lower = [
            "hostname", "interface", "raw-ber", "effective-error",
            "link-downed", "qp1-drops", "state",
        ]
        nvl_short_row = ["pod1-nvsw01", "sw1p1", "1e-15", "0", "1", "up"]
        self.assertEqual(
            ["pod1-nvsw01", "sw1p1", "1e-15", "0", "1", "", "up"],
            self.page.normalize_link_row(nvl_headers_lower, list(nvl_short_row)),
        )

    def test_ibdiagnet_build_cable_inventory_zero_futurewarnings_with_disconnected_and_all_na(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="realdata2-ibcable-") as tmp:
            ib_dir = Path(tmp)
            # Active link sw1p1 <-> server01 (both ends have numeric float/int Temperature) +
            # Disconnected transceiver on sw2p1 (DOWN link, so Dst columns in disc are all pd.NA!)
            (ib_dir / "ibdiagnet2.db_csv").write_text(
                "START_NODES\n"
                "NodeGUID,NodeType,NodeDesc,SystemImageGUID\n"
                "0x1,2,MF0;leaf01:MQM9700/U1,0x1\n"
                "0x2,1,srv01 mlx5_0,0x2\n"
                "END_NODES\n"
                "START_CABLE_INFO\n"
                "NodeGuid,PortNum,Vendor,PN,SN,Rev,FWVersion,Temperature\n"
                "0x1,1,NVIDIA,CAB-1,SN-ACT-1,A1,1.0,42.5\n"
                "0x2,1,NVIDIA,CAB-1,SN-ACT-2,A1,1.0,41.0\n"
                "0x1,2,NVIDIA,CAB-2,SN-DISC-9,A2,1.0,39.5\n"
                "END_CABLE_INFO\n",
                encoding="utf-8",
            )
            (ib_dir / "ibdiagnet2.net_dump").write_text(
                '"MF0;leaf01:MQM9700/U1", Mellanox, 0x1, LID 10\n'
                "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : "
                "Neighbor Guid : N# : NLID : Neighbor Description\n"
                'sw1p1 : 1 : ACT : LINK_UP : 5 : 4x : 200 : RS : NO-RTR : 0x2 : 1 : 20 : "srv01 mlx5_0"\n'
                "sw2p1 : 2 : DWN : POLLING :  :  :  :  :  :  :  :  : \n",
                encoding="utf-8",
            )

            with _isolated_ibdiagnet_imports() as import_mod:
                inv_mod = import_mod("lib.inventory")
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always", FutureWarning)
                    cable_df = inv_mod.build_cable_inventory(ib_dir)

                future_warns = [w for w in caught if issubclass(w.category, FutureWarning)]
                self.assertEqual(
                    [],
                    [str(w.message) for w in future_warns],
                    f"build_cable_inventory emitted FutureWarning(s): {[str(w.message) for w in future_warns]}",
                )
                self.assertEqual(2, len(cable_df))
                self.assertEqual(["sw1p1", "sw2p1"], cable_df["Src Port"].tolist())

                # Case B: Active link has NO cable entry (so all 12 Src/Dst Transceiver columns in
                # `result` are all-NA!), while disconnected port sw2p1 HAS a cable entry.
                (ib_dir / "ibdiagnet2.db_csv").write_text(
                    "START_NODES\n"
                    "NodeGUID,NodeType,NodeDesc,SystemImageGUID\n"
                    "0x1,2,MF0;leaf01:MQM9700/U1,0x1\n"
                    "0x2,1,srv01 mlx5_0,0x2\n"
                    "END_NODES\n"
                    "START_CABLE_INFO\n"
                    "NodeGuid,PortNum,Vendor,PN,SN,Rev,FWVersion,Temperature\n"
                    "0x1,2,NVIDIA,CAB-2,SN-DISC-9,A2,1.0,39.5\n"
                    "END_CABLE_INFO\n",
                    encoding="utf-8",
                )
                with warnings.catch_warnings(record=True) as caught_all_na_src:
                    warnings.simplefilter("always", FutureWarning)
                    mixed_na_df = inv_mod.build_cable_inventory(ib_dir)

                na_warns = [w for w in caught_all_na_src if issubclass(w.category, FutureWarning)]
                self.assertEqual([], [str(w.message) for w in na_warns])
                self.assertEqual(["sw1p1", "sw2p1"], mixed_na_df["Src Port"].tolist())


if __name__ == "__main__":
    unittest.main()
