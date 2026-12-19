"""Unit and multi-script workflow tests for v3.1.22 WT-22-1C (`P11` `Intra-Rack` & `REQ23` CLI).

Covers:
1. `P11` `p2p.xlsx` optional `Intra-Rack` worksheet in `ztp/tools/p2p_standardize.py`:
   - Wildcard rack/location-fragment capture & substitution across multiple racks and pods
     (`nvlsw-*-r*rack*-sw01` <-> `eth-*-r*rack*-tor01`, positional `*`, `{pod}`/`{rack}`,
     bidirectional `ToR <-> NVSW` row orientation, FQDN + alias + port-mapping resolution,
     and single-tier NVSW Rack relay grouping `rack_id` / `relay_group`);
   - Explicit non-wildcard rows for fixed-name ToR switches overriding wildcard templates,
     plus `Y22-3` unconfirmed-rack exclusion (`relay_group=None`, never `@unknown`);
   - Fail-closed `ConversionError` on duplicate/overlapping wildcard templates, ToR port
     copy-paste collisions, asymmetric/malformed wildcards, internal multi-split ambiguity,
     partial/formula/error rows, conflicting explicit rows, and duplicate `Intra-Rack` tabs;
   - Missing `Intra-Rack` sheet (`missing_sheet`) vs unmatched device (`unmatched_device`)
     per-device `direct_fallback` vs resolved concrete OOB binding (`matched`, `fallback_direct=False`)
     preserving exact OOB switch+port even when OOB ToR is absent from `02-devices_config.csv`.
2. Multi-script workflow across `p2p_standardize.py`, `b-xlsx_to_dot.py`, and `p2p-to-validation.py`
   (including stdlib XML fallback): ordinary ETH/IB/UFM readers cleanly skip `Intra-Rack` by name.
3. `REQ23` CLI updates on `ztp/config/nvos/template/P2P/p2p-to-validation.py`:
   `--devices-file`, `--inventory-rules`, `-o/--output`, `-p/--project`, `allow_abbrev=False`,
   and retirement of `--xlsx-output` and `-v/--verbose` (exit code 2).
"""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import FrozenInstanceError
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import get_type_hints
import unittest
from unittest import mock

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import device_identity as DI  # noqa: E402
from ztp.tools import p2p_standardize as P2P_STD  # noqa: E402

ETH_CONVERTER = ROOT / "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py"
IB_CONVERTER = ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py"
DOMAIN = "dc01.example.invalid"


def _load_ib_converter_module(name: str = "wt22_1c_p2p_to_validation"):
    spec = importlib.util.spec_from_file_location(name, IB_CONVERTER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(name, None)
    return module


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


def _write_cvt_template(path: Path) -> None:
    _save_workbook(
        path,
        [
            (
                "Nodes",
                [[
                    "FabricId", "Rack", "Unit", "TrayIndex", "NodeName", "NodeType",
                    "NodeOs", "NodeModel", "ServerProfile", "Managed", "CredentialProfile", "IP",
                ]],
            ),
            ("DC Floor Layout", [["FabricId", "DataHall", "ScalableUnit", "Rack", "RackType", "RackGroup"]]),
            (
                "Links",
                [[
                    "Protocol", "A-Node", "A-Port", "A-Module-PN", "A-Connector",
                    "A-MPO-Connector", "Z-Node", "Z-Port", "Z-MPO-Connector", "Source-Ref",
                ]],
            ),
            (
                "Server Profile",
                [
                    ["ServerProfile", "PhysicalPort", "RDMAName", "CustomNICName", "NICOSName", "PCIAddress"],
                    ["SMC_B300_CX8", "1", "mlx5_0", "net0", "ibp0", "0000:01:00.0"],
                ],
            ),
        ],
    )


class IntraRackWildcardCaptureAndSubstitutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1c-wildcard-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_public_dataclasses_and_python39_type_hints(self) -> None:
        for symbol in (
            P2P_STD.IntraRackRule,
            P2P_STD.IntraRackSheetModel,
            P2P_STD.ResolvedOobBinding,
            P2P_STD.is_intra_rack_sheet_name,
            P2P_STD.extract_intra_rack_sheet,
            P2P_STD.resolve_oob_bindings,
            P2P_STD.resolve_device_oob_binding,
        ):
            with self.subTest(symbol=getattr(symbol, "__name__", repr(symbol))):
                self.assertTrue(get_type_hints(symbol))

        sample = P2P_STD.resolve_device_oob_binding
        self.assertTrue(callable(sample))

    def test_wildcard_rack_and_pod_capture_substitution_fqdn_ports_and_relay_groups(self) -> None:
        inv_path = self.tmp / "01-inventory.log"
        inv_path.write_text(
            "[Eth-SW]\n*eth-*\n*oob-*\n\n[NVL-SW]\n*nvlsw-*\n",
            encoding="utf-8",
        )
        port_map_path = self.tmp / "02-port-mapping.log"
        port_map_path.write_text(
            "[Eth-SW]\n1to1#,swp#\n1to2#/1,swp#s0\n1to2#/2,swp#s1\n\n[NVL-SW]\nmgmt,eth0\n",
            encoding="utf-8",
        )
        devices_csv = self.tmp / "02-devices_config.csv"
        devices_csv.write_text(
            "hostname,type,eth0_ip\n"
            f"nvlsw-pod01-r01-sw01.{DOMAIN},nvl,10.0.1.11\n"
            f"nvlsw-pod01-r01-sw02.{DOMAIN},nvl,10.0.1.12\n"
            f"nvlsw-pod01-r02-sw01.{DOMAIN},nvl,10.0.1.21\n"
            f"nvlsw-pod02-r01-sw01.{DOMAIN},nvl,10.0.2.11\n"
            f"eth-pod01-r01-tor01.{DOMAIN},eth,10.0.0.101\n"
            f"eth-pod01-r02-tor01.{DOMAIN},eth,10.0.0.102\n"
            f"eth-pod02-r01-tor01.{DOMAIN},eth,10.0.0.201\n",
            encoding="utf-8",
        )
        p2p_xlsx = self.tmp / "p2p.xlsx"
        sha = _save_workbook(
            p2p_xlsx,
            [
                (
                    "Intra-Rack",
                    [
                        ["Source", "", "Dest", ""],
                        ["Hostname", "Port", "Hostname", "Port"],
                        # Standard A->Z orientation: NVSW mgmt -> rack ToR port 1
                        ["nvlsw-*-r*rack*-sw01", "mgmt", "eth-*-r*rack*-tor01", "1"],
                        # Reversed Z->A orientation: rack ToR breakout 10/1 -> NVSW eth0
                        ["eth-*-r*rack*-tor01", "10/1", "nvlsw-*-r*rack*-sw02", "eth0"],
                        ["eth-*-r*rack*-tor01", "10/2", "nvlsw-*-r*rack*-sw03", "eth0"],
                    ],
                ),
            ],
        )

        sheet_model = P2P_STD.extract_intra_rack_sheet(p2p_xlsx, expected_sha256=sha)
        self.assertEqual("loaded", sheet_model.status)
        self.assertEqual("Intra-Rack", sheet_model.sheet_name)
        self.assertEqual(0, len(sheet_model.explicit_rules))
        self.assertEqual(3, len(sheet_model.wildcard_rules))

        queried = [
            f"nvlsw-pod01-r01-sw01.{DOMAIN}",
            f"nvlsw-pod01-r01-sw02.{DOMAIN}",
            f"nvlsw-pod01-r02-sw01.{DOMAIN}",
            f"nvlsw-pod02-r01-sw01.{DOMAIN}",
        ]
        resolved = P2P_STD.resolve_oob_bindings(
            p2p_xlsx,
            queried,
            expected_sha256=sha,
            devices_csv_path=devices_csv,
            inventory_path=inv_path,
            port_map_path=port_map_path,
        )

        b_p1_r1_s1 = resolved[f"nvlsw-pod01-r01-sw01.{DOMAIN}"]
        b_p1_r1_s2 = resolved[f"nvlsw-pod01-r01-sw02.{DOMAIN}"]
        b_p1_r2_s1 = resolved[f"nvlsw-pod01-r02-sw01.{DOMAIN}"]
        b_p2_r1_s1 = resolved[f"nvlsw-pod02-r01-sw01.{DOMAIN}"]

        for item in (b_p1_r1_s1, b_p1_r1_s2, b_p1_r2_s1, b_p2_r1_s1):
            self.assertEqual("matched", item.resolution_status)
            self.assertEqual("oob_bound", item.connection_mode)
            self.assertFalse(item.fallback_direct)
            self.assertEqual("intra_rack_wildcard", item.binding_source)

        self.assertEqual("eth-pod01-r01-tor01", b_p1_r1_s1.oob_device)
        self.assertEqual(f"eth-pod01-r01-tor01.{DOMAIN}", b_p1_r1_s1.canonical_oob_device)
        self.assertEqual("swp1", b_p1_r1_s1.resolved_oob_port)
        self.assertEqual("eth0", b_p1_r1_s1.resolved_device_port)
        self.assertEqual("01", b_p1_r1_s1.captured_tokens["rack"])

        # Reversed row orientation + inferred 1to2 breakout port resolution
        self.assertEqual(f"eth-pod01-r01-tor01.{DOMAIN}", b_p1_r1_s2.canonical_oob_device)
        self.assertEqual("swp10s0", b_p1_r1_s2.resolved_oob_port)

        # Same-rack sw01 & sw02 share identical rack_id and single-tier relay_group;
        # different rack (r02) and different pod (pod02-r01) stay strictly isolated!
        self.assertEqual("pod01-r01", b_p1_r1_s1.rack_id)
        self.assertEqual("pod01-r01", b_p1_r1_s2.rack_id)
        self.assertEqual("pod01-r01@eth-pod01-r01-tor01", b_p1_r1_s1.relay_group)
        self.assertEqual(b_p1_r1_s1.relay_group, b_p1_r1_s2.relay_group)

        self.assertEqual("pod01-r02", b_p1_r2_s1.rack_id)
        self.assertEqual("pod01-r02@eth-pod01-r02-tor01", b_p1_r2_s1.relay_group)
        self.assertEqual("pod02-r01", b_p2_r1_s1.rack_id)
        self.assertEqual("pod02-r01@eth-pod02-r01-tor01", b_p2_r1_s1.relay_group)
        self.assertNotEqual(b_p1_r1_s1.relay_group, b_p2_r1_s1.relay_group)

        with self.assertRaises(FrozenInstanceError):
            b_p1_r1_s1.oob_port = "swp99"  # type: ignore[misc]

    def test_positional_and_brace_wildcard_variants_with_row_prefix_disambiguation(self) -> None:
        p2p_xlsx = self.tmp / "variants.xlsx"
        _save_workbook(
            p2p_xlsx,
            [
                (
                    " intra_rack ",
                    [
                        ["Name", "Port", "Name", "Port"],
                        # Multi-segment prefix containing `-row2-` before `-r01-`
                        ["nvlsw-*-r*rack*-sw01", "eth0", "eth-*-r*rack*-tor01", "swp1"],
                        # Brace named tokens {pod} and {rack}
                        ["ibsw-{pod}-{rack}-sw01", "eth0", "oob-{pod}-{rack}-tor01", "swp2"],
                        # Single positional *
                        ["leaf-*-sw01", "eth0", "tor-*-01", "3"],
                    ],
                ),
            ],
        )
        res = P2P_STD.resolve_oob_bindings(
            p2p_xlsx,
            [
                "nvlsw-dh1-pod01-row2-r01-sw01",
                "ibsw-p03-r08-sw01",
                "leaf-r04-sw01",
            ],
        )
        self.assertEqual(
            "eth-dh1-pod01-row2-r01-tor01",
            res["nvlsw-dh1-pod01-row2-r01-sw01"].oob_device,
        )
        self.assertEqual("01", res["nvlsw-dh1-pod01-row2-r01-sw01"].captured_tokens["rack"])
        self.assertEqual("oob-p03-r08-tor01", res["ibsw-p03-r08-sw01"].oob_device)
        self.assertEqual("tor-r04-01", res["leaf-r04-sw01"].oob_device)
        self.assertEqual("swp3", res["leaf-r04-sw01"].resolved_oob_port)


class IntraRackExplicitOverrideAndFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1c-override-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_explicit_fixed_name_tor_overrides_wildcard_and_locationless_excludes_relay(self) -> None:
        aliases_csv = self.tmp / "04-device-aliases.csv"
        aliases_csv.write_text(
            "P2P Device Name,Alias\n"
            "nvlsw-pod01-r99-sw02,LEGACY-NVL-R99-2\n"
            "oob-fixed-core-tor01,FIXED-TOR-ALIAS\n",
            encoding="utf-8",
        )
        aliases = DI.read_device_aliases(aliases_csv)
        p2p_xlsx = self.tmp / "override.xlsx"
        _save_workbook(
            p2p_xlsx,
            [
                (
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-*-r*rack*-sw01", "eth0", "eth-*-r*rack*-tor01", "swp1"],
                        ["nvlsw-*-r*rack*-sw02", "eth0", "eth-*-r*rack*-tor01", "swp2"],
                        # Explicit fixed-name ToR rows override the wildcard templates for r99!
                        ["nvlsw-pod01-r99-sw01", "eth0", "oob-fixed-core-tor01", "swp41"],
                        ["LEGACY-NVL-R99-2", "eth0", "FIXED-TOR-ALIAS", "swp42"],
                        # Locationless device + fixed-name ToR -> matched OOB, but relay_group is None (no @unknown)
                        ["nvlsw-lab-bench-alpha", "eth0", "oob-fixed-core-tor01", "swp48"],
                    ],
                ),
            ],
        )

        res = P2P_STD.resolve_oob_bindings(
            p2p_xlsx,
            [
                "nvlsw-pod01-r01-sw01",
                "nvlsw-pod01-r99-sw01",
                "nvlsw-pod01-r99-sw02",
                "nvlsw-lab-bench-alpha",
            ],
            aliases=aliases,
        )

        # Standard rack r01 still uses wildcard
        self.assertEqual("intra_rack_wildcard", res["nvlsw-pod01-r01-sw01"].binding_source)
        self.assertEqual("eth-pod01-r01-tor01", res["nvlsw-pod01-r01-sw01"].oob_device)

        # Fixed-name ToR rack r99 uses explicit concrete override (both direct and via alias)
        r99_1 = res["nvlsw-pod01-r99-sw01"]
        r99_2 = res["nvlsw-pod01-r99-sw02"]
        self.assertEqual("intra_rack_explicit", r99_1.binding_source)
        self.assertEqual("oob-fixed-core-tor01", r99_1.canonical_oob_device)
        self.assertEqual("swp41", r99_1.resolved_oob_port)
        self.assertEqual("pod01-r99@oob-fixed-core-tor01", r99_1.relay_group)

        self.assertEqual("intra_rack_explicit", r99_2.binding_source)
        self.assertEqual("oob-fixed-core-tor01", r99_2.canonical_oob_device)
        self.assertEqual("swp42", r99_2.resolved_oob_port)
        self.assertEqual(r99_1.relay_group, r99_2.relay_group)

        # Unconfirmed rack device has exact OOB binding but relay_group=None (never @unknown!)
        bench = res["nvlsw-lab-bench-alpha"]
        self.assertEqual("matched", bench.resolution_status)
        self.assertFalse(bench.fallback_direct)
        self.assertEqual("", bench.rack_id)
        self.assertIsNone(bench.relay_group)

    def test_conflicting_duplicate_and_ambiguous_intra_rack_rules_fail_closed(self) -> None:
        cases: list[tuple[str, list[tuple[str, list[list[object]]]], list[str]]] = [
            (
                "overlapping_wildcard_templates",
                [(
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-*-sw01", "eth0", "eth-*-tor01", "swp1"],
                        ["nvlsw-pod01-*-sw01", "eth0", "eth-pod01-*-tor02", "swp9"],
                    ],
                )],
                ["nvlsw-pod01-r01-sw01"],
            ),
            (
                "duplicate_wildcard_template_same_device_slot",
                [(
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-*-r*rack*-sw01", "eth0", "eth-*-r*rack*-tor01", "swp1"],
                        ["nvlsw-*-r*rack*-sw01", "mgmt", "eth-*-r*rack*-tor01", "swp2"],
                    ],
                )],
                ["nvlsw-pod01-r01-sw01"],
            ),
            (
                "wildcard_tor_port_copy_paste_collision",
                [(
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-*-r*rack*-sw01", "eth0", "eth-*-r*rack*-tor01", "swp1"],
                        ["nvlsw-*-r*rack*-sw02", "eth0", "eth-*-r*rack*-tor01", "swp1"],
                    ],
                )],
                ["nvlsw-pod01-r01-sw01", "nvlsw-pod01-r01-sw02"],
            ),
            (
                "conflicting_explicit_rows_same_device",
                [(
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-r01-sw01", "eth0", "oob-tor01", "swp1"],
                        ["nvlsw-r01-sw01", "eth0", "oob-tor02", "swp2"],
                    ],
                )],
                ["nvlsw-r01-sw01"],
            ),
            (
                "explicit_tor_port_collision",
                [(
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-r01-sw01", "eth0", "oob-tor01", "swp1"],
                        ["nvlsw-r01-sw02", "eth0", "oob-tor01", "swp1"],
                    ],
                )],
                ["nvlsw-r01-sw01", "nvlsw-r01-sw02"],
            ),
            (
                "asymmetric_wildcard_to_fixed_tor",
                [(
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-*-sw01", "eth0", "oob-fixed-tor01", "swp1"],
                    ],
                )],
                ["nvlsw-r01-sw01"],
            ),
            (
                "mismatched_wildcard_counts",
                [(
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-*-*-sw01", "eth0", "eth-*-tor01", "swp1"],
                    ],
                )],
                ["nvlsw-pod01-r01-sw01"],
            ),
            (
                "adjacent_double_star_wildcard",
                [(
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-**-sw01", "eth0", "eth-**-tor01", "swp1"],
                    ],
                )],
                ["nvlsw-r01-sw01"],
            ),
            (
                "internal_multi_split_ambiguity",
                [(
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-*-*", "eth0", "eth-*-tor-*", "swp1"],
                    ],
                )],
                ["nvlsw-pod01-r01-sw01"],
            ),
            (
                "partial_endpoint_in_intra_rack",
                [(
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-r01-sw01", "eth0", "oob-tor01", ""],
                    ],
                )],
                ["nvlsw-r01-sw01"],
            ),
            (
                "multiple_intra_rack_sheets",
                [
                    ("Intra-Rack", [["Name", "Port", "Name", "Port"]]),
                    ("intra_rack", [["Name", "Port", "Name", "Port"]]),
                ],
                ["nvlsw-r01-sw01"],
            ),
            (
                "headerless_nonempty_intra_rack_sheet",
                [("Intra-Rack", [["Random Notes Without Link Headers", "Col2"]])],
                ["nvlsw-r01-sw01"],
            ),
            (
                "formula_cell_in_intra_rack_sheet",
                [(
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["=A1", "eth0", "oob-tor01", "swp1"],
                    ],
                )],
                ["nvlsw-r01-sw01"],
            ),
            (
                "explicit_row_steals_wildcard_tor_port_for_sibling_device",
                [(
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-*-r*rack*-sw02", "eth0", "eth-*-r*rack*-tor01", "swp2"],
                        ["nvlsw-pod01-r99-sw01", "eth0", "eth-pod01-r99-tor01", "swp2"],
                    ],
                )],
                ["nvlsw-pod01-r99-sw02"],
            ),
        ]

        for label, sheets, devices in cases:
            with self.subTest(case=label):
                wb_path = self.tmp / f"{label}.xlsx"
                _save_workbook(wb_path, sheets)
                with self.assertRaises(P2P_STD.ConversionError):
                    if len(devices) == 1:
                        P2P_STD.resolve_device_oob_binding(wb_path, devices[0])
                    else:
                        P2P_STD.resolve_oob_bindings(wb_path, devices)


class IntraRackFallbackAndConcreteOobPreservationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1c-fallback-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_missing_sheet_vs_unmatched_device_vs_matched_binding_preservation(self) -> None:
        devices_csv = self.tmp / "02-devices_config.csv"
        devices_csv.write_text(
            "hostname,type,eth0_ip\n"
            "ib-spine01,ib,10.0.1.10\n"
            "nvlsw-pod01-r01-sw01,nvl,10.0.1.11\n"
            "nvlsw-pod09-r09-sw01,nvl,10.0.9.11\n"
            "nvlsw-standalone-99,nvl,10.0.9.99\n"
            "oob-core-tor01,eth,10.0.0.10\n"
            "eth-pod01-r01-tor01,eth,10.0.0.11\n",
            # Note: eth-pod09-r09-tor01 is intentionally omitted from CSV!
            encoding="utf-8",
        )

        # Case A: Workbook WITHOUT Intra-Rack sheet
        no_ir_xlsx = self.tmp / "no_intra_rack.xlsx"
        _save_workbook(
            no_ir_xlsx,
            [
                (
                    "OOB-Links",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["ib-spine01", "eth0", "oob-core-tor01", "swp10"],
                    ],
                ),
                (
                    "CL-Links",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-pod01-r01-sw01", "1/1", "gpu-01", "1"],
                    ],
                ),
            ],
        )
        missing_model = P2P_STD.extract_intra_rack_sheet(no_ir_xlsx)
        self.assertEqual("missing_sheet", missing_model.status)
        self.assertIsNone(missing_model.sheet_name)

        res_no_ir = P2P_STD.resolve_oob_bindings(
            no_ir_xlsx,
            ["ib-spine01", "nvlsw-pod01-r01-sw01"],
            devices_csv_path=devices_csv,
        )
        # Concrete P2P OOB link is preserved even when Intra-Rack sheet is absent!
        self.assertEqual("matched", res_no_ir["ib-spine01"].resolution_status)
        self.assertEqual("p2p_concrete", res_no_ir["ib-spine01"].binding_source)
        self.assertFalse(res_no_ir["ib-spine01"].fallback_direct)
        self.assertEqual("oob-core-tor01", res_no_ir["ib-spine01"].canonical_oob_device)
        self.assertEqual("swp10", res_no_ir["ib-spine01"].resolved_oob_port)

        # Unmatched device in workbook without Intra-Rack -> missing_sheet direct fallback
        self.assertEqual("missing_sheet", res_no_ir["nvlsw-pod01-r01-sw01"].resolution_status)
        self.assertEqual("direct_fallback", res_no_ir["nvlsw-pod01-r01-sw01"].connection_mode)
        self.assertTrue(res_no_ir["nvlsw-pod01-r01-sw01"].fallback_direct)
        self.assertIsNone(res_no_ir["nvlsw-pod01-r01-sw01"].binding_source)

        # Case B: Workbook WITH Intra-Rack sheet
        with_ir_xlsx = self.tmp / "with_intra_rack.xlsx"
        _save_workbook(
            with_ir_xlsx,
            [
                (
                    "OOB-Links",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["ib-spine01", "eth0", "oob-core-tor01", "swp10"],
                    ],
                ),
                (
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-*-r*rack*-sw01", "eth0", "eth-*-r*rack*-tor01", "swp1"],
                    ],
                ),
            ],
        )
        res_with_ir = P2P_STD.resolve_oob_bindings(
            with_ir_xlsx,
            ["ib-spine01", "nvlsw-pod01-r01-sw01", "nvlsw-pod09-r09-sw01", "nvlsw-standalone-99"],
            devices_csv_path=devices_csv,
        )

        # Unmatched device ONLY signals unmatched_device -> direct_fallback
        standalone = res_with_ir["nvlsw-standalone-99"]
        self.assertEqual("unmatched_device", standalone.resolution_status)
        self.assertEqual("direct_fallback", standalone.connection_mode)
        self.assertTrue(standalone.fallback_direct)
        self.assertEqual("", standalone.oob_device)

        # Resolved OOB link whose ToR (`eth-pod09-r09-tor01`) is missing from CSV MUST preserve
        # its exact OOB switch+port binding and NEVER downgrade to fallback_direct!
        r09 = res_with_ir["nvlsw-pod09-r09-sw01"]
        self.assertEqual("matched", r09.resolution_status)
        self.assertEqual("oob_bound", r09.connection_mode)
        self.assertFalse(r09.fallback_direct)
        self.assertEqual("eth-pod09-r09-tor01", r09.oob_device)
        self.assertEqual("eth-pod09-r09-tor01", r09.canonical_oob_device)
        self.assertEqual("swp1", r09.resolved_oob_port)

        # Case C: Conflict between OOB-Links concrete row and Intra-Rack explicit row fails closed
        conflict_xlsx = self.tmp / "p2p_vs_ir_conflict.xlsx"
        _save_workbook(
            conflict_xlsx,
            [
                ("OOB-Links", [["Name", "Port", "Name", "Port"], ["ib-spine01", "eth0", "oob-core-tor01", "swp10"]]),
                ("Intra-Rack", [["Name", "Port", "Name", "Port"], ["ib-spine01", "eth0", "oob-core-tor02", "swp99"]]),
            ],
        )
        with self.assertRaises(P2P_STD.ConversionError):
            P2P_STD.resolve_oob_bindings(conflict_xlsx, ["ib-spine01"])


class OrdinaryP2PReadersSkipIntraRackWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1c-workflow-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()

    def test_eth_ib_and_all_readers_plus_stdlib_cvt_skip_reserved_intra_rack_cleanly(self) -> None:
        root = self.tmp / "repo"
        eth_dir = root / "ztp/config/cumulus/template/P2P"
        ib_dir = root / "ztp/config/nvos/template/P2P"
        eth_dir.mkdir(parents=True)
        ib_dir.mkdir(parents=True)
        shutil.copy2(ETH_CONVERTER, eth_dir / "b-xlsx_to_dot.py")
        shutil.copy2(IB_CONVERTER, ib_dir / "p2p-to-validation.py")

        (root / "ztp/tools").mkdir(parents=True, exist_ok=True)
        for name in ("p2p_standardize.py", "topology_rules.py", "ib_topology_provenance.py"):
            shutil.copy2(ROOT / "ztp/tools" / name, root / "ztp/tools" / name)
        (root / "tools").mkdir(exist_ok=True)
        for name in ("device_identity.py", "hostname_ranges.py", "p2p_project_rules.py", "cli_args.py"):
            shutil.copy2(ROOT / "tools" / name, root / "tools" / name)

        project = root / "DAY0-Prepare/site-nvl"
        out_dir = project / "99-output-p2p"
        rules_dir = project / "p2p-rules"
        out_dir.mkdir(parents=True)
        rules_dir.mkdir(parents=True)

        p2p_book = project / "site-nvl.xlsx"
        _save_workbook(
            p2p_book,
            [
                ("BasicData", [["Name", "SU/POD"], ["tan-leaf01", "SU1"], ["ib-leaf01", "SU1"]]),
                (
                    "TAN-Links",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["tan-leaf01", "1", "tan-spine01", "1"],
                    ],
                ),
                (
                    "CL-IB-Links",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["ib-leaf01", "1/1", "hgx-srv01", "1"],
                    ],
                ),
                (
                    "Intra-Rack",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["nvlsw-*-r*rack*-sw01", "eth0", "eth-*-r*rack*-tor01", "swp1"],
                        ["nvlsw-fixed-sw01", "eth0", "oob-fixed-tor01", "swp48"],
                    ],
                ),
            ],
        )
        (project / "p2p.xlsx").symlink_to("site-nvl.xlsx")
        (project / "02-devices_config.csv").write_text(
            "hostname,type,eth0_ip\n"
            "tan-leaf01,eth,192.0.2.11\n"
            "tan-spine01,eth,192.0.2.12\n"
            "ib-leaf01,ib,192.0.2.21\n"
            "nvlsw-pod01-r01-sw01,nvl,192.0.2.31\n",
            encoding="utf-8",
        )
        (rules_dir / "01-inventory.log").write_text(
            "[Eth-SW]\n*tan-*\n\n[IB-SW]\n*ib-*\n\n[SMC-B300]\n*hgx-*\n",
            encoding="utf-8",
        )
        (rules_dir / "02-port-mapping.log").write_text(
            "[Eth-SW]\n1to1#,swp#\n\n[IB-SW]\n1to1#/1,sw#p1\n",
            encoding="utf-8",
        )
        (rules_dir / "03-splitter.log").write_text("", encoding="utf-8")
        (rules_dir / "lldpq-template.dot").write_text("/* intra-rack workflow */\n", encoding="utf-8")
        _write_cvt_template(rules_dir / "cvt-template.xlsx")
        shutil.copy2(
            ROOT / "DAY0-Prepare/template/p2p-rules/air-template-no-oob.json",
            rules_dir / "air-template-no-oob.json",
        )
        (project / "01-global.yaml").write_text(
            "common:\n  mgmt:\n    http:\n      ztp_url_prefix: /ztp\nswitches: []\n",
            encoding="utf-8",
        )

        (root / "DAY0-Prepare/activate-project").symlink_to("site-nvl")
        for work_dir in (eth_dir, ib_dir):
            (work_dir / "p2p.xlsx").symlink_to("../../../../../DAY0-Prepare/activate-project/p2p.xlsx")
            (work_dir / "output-p2p").symlink_to("../../../../../DAY0-Prepare/activate-project/99-output-p2p")
            (work_dir / "02-devices_config.csv").symlink_to(
                "../../../../../DAY0-Prepare/activate-project/02-devices_config.csv"
            )
            for leaf in ("01-inventory.log", "02-port-mapping.log", "03-splitter.log", "cvt-template.xlsx"):
                if leaf in {"03-splitter.log", "cvt-template.xlsx"} and work_dir == eth_dir:
                    continue
                (work_dir / leaf).symlink_to(
                    f"../../../../../DAY0-Prepare/activate-project/p2p-rules/{leaf}"
                )
        (eth_dir.parent / "02-devices_config.csv").symlink_to(project / "02-devices_config.csv")

        # 1) Direct standardize_p2p_workbook(sheet_scope="all") skips Intra-Rack cleanly
        stderr_all = io.StringIO()
        with redirect_stderr(stderr_all):
            all_model = P2P_STD.standardize_p2p_workbook(
                p2p_book,
                sheet_scope="all",
                inventory_path=rules_dir / "01-inventory.log",
                port_map_path=rules_dir / "02-port-mapping.log",
                splitter_path=rules_dir / "03-splitter.log",
                cvt_template_path=rules_dir / "cvt-template.xlsx",
                devices_csv_path=project / "02-devices_config.csv",
            )
        self.assertEqual("", stderr_all.getvalue())
        by_sheet = {s.sheet: s for s in all_model.sheets}
        self.assertEqual("skipped_unmatched", by_sheet["Intra-Rack"].status)
        self.assertIn("Intra-Rack", by_sheet["Intra-Rack"].reason)
        self.assertEqual({"TAN-Links", "CL-IB-Links"}, {lnk.sheet for lnk in all_model.links})
        self.assertEqual(frozenset(), all_model.unknown_devices)
        self.assertEqual(0, all_model.unchecked_link_count)

        # 2) Real ETH converter (`b-xlsx_to_dot.py`)
        from contextlib import nullcontext

        eth_spec = importlib.util.spec_from_file_location("wt22_1c_eth_dot", ETH_CONVERTER)
        assert eth_spec is not None and eth_spec.loader is not None
        eth_mod = importlib.util.module_from_spec(eth_spec)
        sys.modules["wt22_1c_eth_dot"] = eth_mod
        try:
            eth_spec.loader.exec_module(eth_mod)
            with mock.patch.multiple(
                eth_mod,
                SCRIPT_DIR=str(eth_dir),
                DEFAULT_INV=str(rules_dir / "01-inventory.log"),
                DEFAULT_PORT_MAP=str(rules_dir / "02-port-mapping.log"),
                DEVICES_CONFIG=str(project / "02-devices_config.csv"),
                AIR_JSON_TEMPLATE=str(rules_dir / "air-template-no-oob.json"),
                HTTP_ROOT=root,
                deployment_lock=lambda _r: nullcontext(),
                stop_native_ztp_monitors=mock.Mock(),
            ), mock.patch.object(
                sys, "argv", ["b-xlsx_to_dot.py", "-y", "--project", str(project), "--os-version", "5.18.1"]
            ), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                eth_mod.main()
        finally:
            sys.modules.pop("wt22_1c_eth_dot", None)

        dot_text = (out_dir / "site-nvl-lldpq.dot").read_text(encoding="utf-8")
        self.assertIn("tan-leaf01", dot_text)
        self.assertNotIn("nvlsw-", dot_text)
        self.assertNotIn("oob-fixed-tor01", dot_text)

        # 3) Real IB CVT converter subprocess (`p2p-to-validation.py`)
        ib_res = subprocess.run(
            [sys.executable, "-B", str(ib_dir / "p2p-to-validation.py")],
            cwd=ib_dir,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(0, ib_res.returncode, ib_res.stdout + ib_res.stderr)
        cvt_file = out_dir / "site-nvl-cvt.xlsx"
        self.assertTrue(cvt_file.is_file())
        cvt_wb = openpyxl.load_workbook(cvt_file, read_only=True, data_only=True)
        try:
            link_rows = list(cvt_wb["Links"].iter_rows(min_row=2, values_only=True))
        finally:
            cvt_wb.close()
        self.assertEqual(1, len(link_rows))
        self.assertEqual(("ib-leaf01", "hgx-srv01"), (link_rows[0][1], link_rows[0][6]))

        # 4) Stdlib XML fallback in p2p-to-validation.py ALSO skips Intra-Rack cleanly
        # even if a sheet were named `Intra-Rack` alongside CL/CS sheets
        ib_mod = _load_ib_converter_module()
        with mock.patch.object(ib_mod, "_get_p2p_standardize", return_value=None), redirect_stdout(io.StringIO()):
            stdlib_links, malformed, matched_sheets, _lbl = ib_mod._extract_ib_links(
                p2p_book, project / "02-devices_config.csv", {"ib-leaf01"}
            )
        self.assertEqual(0, malformed)
        self.assertEqual([("CL-IB-Links", 1)], matched_sheets)
        self.assertEqual(1, len(stdlib_links))


class P2PToValidationCliContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1c-cli-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_new_req23_flags_work_and_retired_or_abbreviated_flags_exit_2(self) -> None:
        work = self.tmp / "standalone"
        work.mkdir()
        _save_workbook(
            work / "p2p.xlsx",
            [("CL-Links", [["Name", "Hostname", "Port", "Name", "Hostname", "Port"], ["L1", "ib-leaf01", "1", "S1", "hgx-01", "1"]])],
        )
        (work / "custom-devices.csv").write_text("hostname,type\nib-leaf01,ib\n", encoding="utf-8")
        (work / "custom-inventory.log").write_text("[IB-SW]\n*ib-leaf*\n\n[SMC-B300]\n*hgx-*\n", encoding="utf-8")
        (work / "02-port-mapping.log").write_text("[IB-SW]\n1to1#,sw#p1\n", encoding="utf-8")
        (work / "03-splitter.log").write_text("", encoding="utf-8")
        _write_cvt_template(work / "cvt-template.xlsx")
        out_cvt = self.tmp / "out/result-cvt.xlsx"

        run_ok = subprocess.run(
            [
                sys.executable,
                "-B",
                str(IB_CONVERTER),
                "-o",
                str(out_cvt),
                "--devices-file",
                str(work / "custom-devices.csv"),
                "--inventory-rules",
                str(work / "custom-inventory.log"),
                "--port-map",
                str(work / "02-port-mapping.log"),
                "--splitter",
                str(work / "03-splitter.log"),
            ],
            cwd=work,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "XLSX_TO_CSV_BASE_DIR": str(work)},
        )
        self.assertEqual(0, run_ok.returncode, run_ok.stdout + run_ok.stderr)
        self.assertTrue(out_cvt.is_file())
        self.assertIn("1 name(s) found in custom-devices.csv", run_ok.stdout)

        # Retired --xlsx-output, -v, --verbose, and prefix abbreviation --fabric must exit 2
        for bad_args, expected_token in (
            (["--xlsx-output", str(out_cvt)], "--output"),
            (["-v"], "verbose"),
            (["--verbose"], "verbose"),
            (["--fabric", "FAB1"], "unrecognized"),
            (
                ["--devices-file", str(work / "a.csv"), "--devices", str(work / "b.csv")],
                "--devices-file",
            ),
            (
                ["--inventory-rules", str(work / "a.log"), "--inventory", str(work / "b.log")],
                "--inventory-rules",
            ),
        ):
            with self.subTest(bad_args=bad_args):
                bad_run = subprocess.run(
                    [sys.executable, "-B", str(IB_CONVERTER), *bad_args],
                    cwd=work,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                    env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                )
                self.assertEqual(2, bad_run.returncode, bad_run.stdout + bad_run.stderr)
                self.assertIn(expected_token.casefold(), bad_run.stderr.casefold())

        # Isolated partial-copy sandbox without tools/cli_args.py still works and enforces exit 2
        iso_root = self.tmp / "isolated"
        iso_p2p_dir = iso_root / "ztp/config/nvos/template/P2P"
        iso_p2p_dir.mkdir(parents=True)
        shutil.copy2(IB_CONVERTER, iso_p2p_dir / "p2p-to-validation.py")
        (iso_root / "ztp/tools").mkdir(parents=True, exist_ok=True)
        for name in ("topology_rules.py", "ib_topology_provenance.py"):
            shutil.copy2(ROOT / "ztp/tools" / name, iso_root / "ztp/tools" / name)
        (iso_root / "tools").mkdir(exist_ok=True)
        for name in ("device_identity.py", "hostname_ranges.py"):
            shutil.copy2(ROOT / "tools" / name, iso_root / "tools" / name)

        iso_help = subprocess.run(
            [sys.executable, "-B", str(iso_p2p_dir / "p2p-to-validation.py"), "--help"],
            cwd=iso_p2p_dir,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(0, iso_help.returncode, iso_help.stderr)
        self.assertIn("--devices-file", iso_help.stdout)
        self.assertIn("--inventory-rules", iso_help.stdout)
        self.assertNotIn("--xlsx-output", iso_help.stdout)

        iso_retired = subprocess.run(
            [sys.executable, "-B", str(iso_p2p_dir / "p2p-to-validation.py"), "--xlsx-output", "out.xlsx"],
            cwd=iso_p2p_dir,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(2, iso_retired.returncode)
        self.assertIn("--output", iso_retired.stderr)


if __name__ == "__main__":
    unittest.main()
