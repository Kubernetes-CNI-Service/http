#!/usr/bin/env python3
"""v3.1.24 (`WT-24-2B`) direct & workflow tests for IB topology validation:
- Rule 3: `Server Profile` observed `NICOSName` / `CustomNICName` -> `RDMAName` normalization
- Rule 4: Unprovisioned live-image hostnames (`scout`, `localhost`, `localhost.localdomain`)
  + dual-port ConnectX-8 `NodeGUID + 0x30` cross-wire detection + `ib-cvt.json` `CvtReportAdapter`
- IB Report Column Cleanup: delete `"Operator action"`, move `"Source-Ref"` to last column,
  prepend persistent `"ID"` (`200001+` / `NV30xxx (200001)`), and 5-group header row colors.
"""

from __future__ import annotations

import io
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest

import openpyxl
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from monitor.tools.link_id_ledger import write_fault_id_map  # noqa: E402
from test_cases.test_ib_analysis_domain import IBDIAGNET_ROOT, isolated_tool_imports  # noqa: E402
from ztp.tools.ib_topology_provenance import (  # noqa: E402
    ProvenanceError,
    _check_report_sheets,
    write_cvt_provenance,
)

ANALYZER_PY = ROOT / "tools" / "ibdiagnet-analyze-tool" / "analyze.py"
VALIDATOR_PY = ROOT / "tools" / "ibdiagnet-analyze-tool" / "scripts" / "validate_ib_topology.py"
LOCKED_RUNNER = ROOT / "monitor" / "issue-tracker" / "cabletracker" / "cabletracker_runner.py"
LOCKED_MAPPING = ROOT / "monitor" / "issue-tracker" / "cabletracker" / "mapping_v4.json"


def _owned_tmp_base() -> Path | None:
    raw = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR")
    if raw:
        cand = Path(raw)
        if cand.is_dir():
            return cand
    return None


def _load_locked_runner():
    for pkg in ("openai", "httpx"):
        try:
            __import__(pkg)
        except ImportError:
            stub = types.ModuleType(pkg)
            stub.OpenAI = stub.Client = object
            sys.modules[pkg] = stub
    mod_name = "v3124_wt2b_locked_runner"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, LOCKED_RUNNER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


def _write_xlsx_workbook(path: Path, sheets: list[tuple[str, list[tuple | list]]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.Workbook()
    try:
        wb.remove(wb.active)
        for name, rows in sheets:
            ws = wb.create_sheet(name)
            for row in rows:
                ws.append(list(row))
        wb.save(path)
    finally:
        wb.close()
    return path


def _write_tar_gz(path: Path, members: dict[str, bytes], *, mtime: int = 1797984000) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tar:
        for name, body in sorted(members.items()):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            info.mtime = mtime
            tar.addfile(info, io.BytesIO(body))
    return path


def _write_cvt_sidecar(cvt_path: Path, work_root: Path, *, inventory_text: str) -> None:
    roles_dir = work_root / f".prov-{cvt_path.stem}"
    roles_dir.mkdir(parents=True, exist_ok=True)
    p2p_file = roles_dir / "p2p.xlsx"
    p2p_file.write_bytes(b"v3124-p2p-seed")
    inv_file = roles_dir / "01-inventory.log"
    inv_file.write_text(inventory_text, encoding="utf-8")
    pm_file = roles_dir / "02-port-mapping.log"
    pm_file.write_text("# port map\n", encoding="utf-8")
    sp_file = roles_dir / "03-splitter.log"
    sp_file.write_text("# splitter\n", encoding="utf-8")
    tpl_file = roles_dir / "cvt-template.xlsx"
    tpl_file.write_bytes(b"v3124-cvt-template-seed")
    write_cvt_provenance(
        cvt_path,
        {
            "p2p": p2p_file,
            "inventory": inv_file,
            "port_map": pm_file,
            "splitter": sp_file,
            "converter": ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py",
            "topology_rules": ROOT / "ztp/tools/topology_rules.py",
            "cvt_template": tpl_file,
        },
    )


def _cell_fill_hex(ws, row_1based: int, col_1based: int) -> str:
    cell = ws.cell(row=row_1based, column=col_1based)
    rgb = str(getattr(cell.fill.fgColor, "rgb", "") or getattr(cell.fill.start_color, "rgb", "") or "")
    return "#" + rgb[-6:].upper() if len(rgb) >= 6 else ""


class V3124IbNicosAndScoutDirectTests(unittest.TestCase):
    """Direct unit tests for Rule 3 (`NICOSName`/`CustomNICName` -> `RDMAName`) & Rule 4 (`scout` + `+0x30`)."""

    def test_rule3_gb300_nicosname_and_per_host_custom_profile_normalization(self) -> None:
        with isolated_tool_imports(IBDIAGNET_ROOT) as load:
            topology = load("lib.topology")

            # 1) Standard GB300 CX8 fallback without cvt_data (case-insensitive)
            planned = pd.DataFrame([
                {
                    "SrcDevice": "ew-leaf001", "SrcPort_Alias": "sw10p1", "SrcPort": "sw10p1",
                    "DstDevice": "su01-019", "DstPort_Alias": "G1", "DstPort": "mlx5_0",
                    "SrcType": "switch", "DstType": "host", "Source-Ref": "EW!1",
                },
                {
                    "SrcDevice": "ew-leaf005", "SrcPort_Alias": "sw10p1", "SrcPort": "sw10p1",
                    "DstDevice": "su01-019", "DstPort_Alias": "G2", "DstPort": "mlx5_1",
                    "SrcType": "switch", "DstType": "host", "Source-Ref": "EW!2",
                },
                {
                    "SrcDevice": "ew-leaf009", "SrcPort_Alias": "sw10p1", "SrcPort": "sw10p1",
                    "DstDevice": "su01-019", "DstPort_Alias": "G3", "DstPort": "mlx5_2",
                    "SrcType": "switch", "DstType": "host", "Source-Ref": "EW!3",
                },
                {
                    "SrcDevice": "ew-leaf013", "SrcPort_Alias": "sw10p1", "SrcPort": "sw10p1",
                    "DstDevice": "su01-019", "DstPort_Alias": "G4", "DstPort": "mlx5_3",
                    "SrcType": "switch", "DstType": "host", "Source-Ref": "EW!4",
                },
            ])
            actual = pd.DataFrame([
                {"SrcDevice": "ew-leaf001", "SrcPort": "sw10p1", "DstDevice": "su01-019", "DstPort": "ibp3s0", "_dst_is_sw": False},
                {"SrcDevice": "ew-leaf005", "SrcPort": "sw10p1", "DstDevice": "su01-019", "DstPort": "ibP2p3s0", "_dst_is_sw": False},
                {"SrcDevice": "ew-leaf009", "SrcPort": "sw10p1", "DstDevice": "su01-019", "DstPort": "ibP16p3s0", "_dst_is_sw": False},
                {"SrcDevice": "ew-leaf013", "SrcPort": "sw10p1", "DstDevice": "su01-019", "DstPort": "IBP18P3S0", "_dst_is_sw": False},
            ])
            compared = topology.compare_links(actual, planned)
            self.assertEqual(4, len(compared.matching))
            self.assertTrue(compared.miswired.empty)
            self.assertTrue(compared.missing.empty)
            self.assertTrue(compared.undefined.empty)

            # 2) Per-host Server Profile disambiguation when two profiles share NICOSName -> different RDMAName
            sheets = {
                "Nodes": pd.DataFrame([
                    {"NodeName": "ib-leaf01", "NodeType": "switch", "ServerProfile": ""},
                    {"NodeName": "srv-prof-a", "NodeType": "host", "ServerProfile": "PROF_A"},
                    {"NodeName": "srv-prof-b", "NodeType": "host", "ServerProfile": "PROF_B"},
                ]),
                "Links": pd.DataFrame([
                    {"Protocol": "ib", "A-Node": "ib-leaf01", "A-Port": "sw1p1", "Z-Node": "srv-prof-a", "Z-Port": "P1", "Source-Ref": "L!2"},
                    {"Protocol": "ib", "A-Node": "ib-leaf01", "A-Port": "sw1p2", "Z-Node": "srv-prof-b", "Z-Port": "P1", "Source-Ref": "L!3"},
                    {"Protocol": "ib", "A-Node": "ib-leaf01", "A-Port": "sw1p3", "Z-Node": "srv-prof-a", "Z-Port": "P2", "Source-Ref": "L!4"},
                ]),
                "Server Profile": pd.DataFrame([
                    {"ServerProfile": "PROF_A", "PhysicalPort": "P1", "RDMAName": "mlx5_0", "CustomNICName": "cust_nic_a0", "NICOSName": "ibp99s0", "PCIAddress": "0000:01:00.0"},
                    {"ServerProfile": "PROF_A", "PhysicalPort": "P2", "RDMAName": "mlx5_4", "CustomNICName": "cust_nic_a4", "NICOSName": "ibp100s0", "PCIAddress": "0000:02:00.0"},
                    {"ServerProfile": "PROF_B", "PhysicalPort": "P1", "RDMAName": "mlx5_2", "CustomNICName": "cust_nic_b2", "NICOSName": "ibp99s0", "PCIAddress": "0000:03:00.0"},
                ]),
            }
            plan_cvt = topology.parse_cvt_plan(sheets, [])
            act_cvt = pd.DataFrame([
                {"SrcDevice": "ib-leaf01", "SrcPort": "sw1p1", "DstDevice": "srv-prof-a", "DstPort": "ibp99s0", "_dst_is_sw": False},
                {"SrcDevice": "ib-leaf01", "SrcPort": "sw1p2", "DstDevice": "srv-prof-b", "DstPort": "ibp99s0", "_dst_is_sw": False},
                {"SrcDevice": "ib-leaf01", "SrcPort": "sw1p3", "DstDevice": "srv-prof-a", "DstPort": "cust_nic_a4", "_dst_is_sw": False},
            ])
            cmp_cvt = topology.compare_links(act_cvt, plan_cvt.links)
            self.assertEqual(3, len(cmp_cvt.matching))
            self.assertTrue(cmp_cvt.miswired.empty)

            # Verify links.attrs wraps cvt_data via O(1) non-deepcopy ref so 4K-GPU DataFrames never blow up pandas __finalize__!
            import copy as _copy
            import time as _time
            attrs_copy = _copy.deepcopy(plan_cvt.links.attrs)
            self.assertIs(attrs_copy.get("cvt_data"), plan_cvt.links.attrs.get("cvt_data"))
            big_planned = pd.concat([plan_cvt.links] * 1500, ignore_index=True)
            big_planned["SrcPort"] = [f"sw{i}p1" for i in range(len(big_planned))]
            big_planned.attrs["cvt_data"] = plan_cvt.links.attrs["cvt_data"]
            big_actual = pd.DataFrame([
                {"SrcDevice": r["SrcDevice"], "SrcPort": r["SrcPort"], "DstDevice": r["DstDevice"], "DstPort": "ibp99s0", "_dst_is_sw": False}
                for r in big_planned.to_dict("records")[:1500]
            ])
            t_start = _time.monotonic()
            big_cmp = topology.compare_links(big_actual, big_planned)
            self.assertLess(_time.monotonic() - t_start, 4.0)
            self.assertGreater(len(big_cmp.matching), 0)

            # 3) Provisioned host reporting wrong rail port (expected mlx5_0, saw ibP2p3s0 -> mlx5_1) -> Miswired, NO "Operator action"!
            wrong_rail = actual.iloc[:1].copy()
            wrong_rail.loc[0, "DstPort"] = "ibP2p3s0"
            cmp_wrong = topology.compare_links(wrong_rail, planned.iloc[:1])
            self.assertEqual(1, len(cmp_wrong.miswired))
            self.assertNotIn("Operator action", cmp_wrong.miswired.columns)

    def test_rule4_scout_healthy_vs_wrong_rail_vs_cx8_guid_crosswire_and_single_port_control(self) -> None:
        with isolated_tool_imports(IBDIAGNET_ROOT) as load:
            topology = load("lib.topology")

            # Build planned links for:
            # - su01-019: healthy scout (+0x30 on both (mlx5_0,mlx5_1) and (mlx5_2,mlx5_3))
            # - su01-020: localhost.localdomain wrong rail port (sw10p2 expected mlx5_0, saw ibP2p3s0 = mlx5_1)
            # - su01-265 & su01-266: scout swapped on (mlx5_0, mlx5_1) (+0x30 cross-wire!), healthy on (mlx5_2, mlx5_3)
            # - single-01: localhost non-+0x30 GUIDs WITHOUT sibling on any other host -> healthy Undefined (NOT cross-wire!)
            planned_rows = [
                # su01-019 (healthy scout)
                ("ew-leaf001", "sw10p1", "su01-019", "G1", "mlx5_0", "CL!1"),
                ("ew-leaf005", "sw10p1", "su01-019", "G2", "mlx5_1", "CL!2"),
                ("ew-leaf009", "sw10p1", "su01-019", "G3", "mlx5_2", "CL!3"),
                ("ew-leaf013", "sw10p1", "su01-019", "G4", "mlx5_3", "CL!4"),
                # su01-020 (wrong rail on localhost.localdomain)
                ("ew-leaf001", "sw10p2", "su01-020", "G1", "mlx5_0", "CL!5"),
                # su01-265 (cross-wired with su01-266 on mlx5_0/1; healthy on mlx5_2/3)
                ("ew-leaf004", "sw25p1", "su01-265", "G1", "mlx5_0", "CL!6"),
                ("ew-leaf008", "sw25p1", "su01-265", "G2", "mlx5_1", "CL!7"),
                ("ew-leaf012", "sw25p1", "su01-265", "G3", "mlx5_2", "CL!8"),
                ("ew-leaf016", "sw25p1", "su01-265", "G4", "mlx5_3", "CL!9"),
                # su01-266 (cross-wired with su01-265 on mlx5_0/1; healthy on mlx5_2/3)
                ("ew-leaf004", "sw25p2", "su01-266", "G1", "mlx5_0", "CL!10"),
                ("ew-leaf008", "sw25p2", "su01-266", "G2", "mlx5_1", "CL!11"),
                ("ew-leaf012", "sw25p2", "su01-266", "G3", "mlx5_2", "CL!12"),
                ("ew-leaf016", "sw25p2", "su01-266", "G4", "mlx5_3", "CL!13"),
                # single-01 (non-CX8 single-port cards: diff != 0x30, no sibling on any other host)
                ("ew-leaf002", "sw1p1", "single-01", "IB1", "mlx5_0", "CL!14"),
                ("ew-leaf006", "sw1p1", "single-01", "IB2", "mlx5_1", "CL!15"),
            ]
            planned = pd.DataFrame([
                {
                    "SrcDevice": sw, "SrcPort_Alias": sp, "SrcPort": sp,
                    "DstDevice": host, "DstPort_Alias": pa, "DstPort": rp,
                    "SrcType": "switch", "DstType": "host", "Source-Ref": ref,
                }
                for sw, sp, host, pa, rp, ref in planned_rows
            ])

            actual_rows = [
                # su01-019: exact +0x30 on both pairs
                ("ew-leaf001", "sw10p1", "scout", "ibp3s0", "0x4813890300b3b42c"),
                ("ew-leaf005", "sw10p1", "scout", "ibP2p3s0", "0x4813890300b3b45c"),
                ("ew-leaf009", "sw10p1", "scout", "ibP16p3s0", "0x4813890300bea06e"),
                ("ew-leaf013", "sw10p1", "scout", "ibP18p3s0", "0x4813890300bea09e"),
                # su01-020: wrong rail ibP2p3s0 (mlx5_1) on mlx5_0 switch port
                ("ew-leaf001", "sw10p2", "localhost.localdomain", "ibP2p3s0", "0x4813890300990000"),
                # su01-265 & su01-266: real SharonAI cross-wired GUIDs on (mlx5_0, mlx5_1), healthy +0x30 on (mlx5_2, mlx5_3)
                ("ew-leaf004", "sw25p1", "scout", "ibp3s0", "0x4813890300322a54"),
                ("ew-leaf008", "sw25p1", "scout", "ibP2p3s0", "0x48138903003ffcac"),
                ("ew-leaf012", "sw25p1", "scout", "ibP16p3s0", "0x4813890300335c7e"),
                ("ew-leaf016", "sw25p1", "scout", "ibP18p3s0", "0x4813890300335cae"),
                ("ew-leaf004", "sw25p2", "scout", "ibp3s0", "0x48138903003ffc7c"),
                ("ew-leaf008", "sw25p2", "scout", "ibP2p3s0", "0x4813890300322a84"),
                ("ew-leaf012", "sw25p2", "scout", "ibP16p3s0", "0x48138903003ffcbc"),
                ("ew-leaf016", "sw25p2", "scout", "ibP18p3s0", "0x48138903003ffcec"),
                # single-01: localhost, diff = 0x5000 != 0x30, neither +0x30 nor -0x30 exists elsewhere
                ("ew-leaf002", "sw1p1", "localhost", "mlx5_0", "0x5000000000010000"),
                ("ew-leaf006", "sw1p1", "localhost", "mlx5_1", "0x5000000000015000"),
            ]
            actual = pd.DataFrame([
                {
                    "SrcDevice": sw, "SrcPort": sp, "DstDevice": hd, "DstPort": hp,
                    "_dst_is_sw": False, "_dst_guid": guid,
                }
                for sw, sp, hd, hp, guid in actual_rows
            ])

            compared = topology.compare_links(actual, planned)
            self.assertEqual(0, len(compared.matching))
            self.assertEqual(0, len(compared.missing))

            # Unconfirmed must receive: 4 (su01-019) + 4 (su01-265/266 mlx5_2/3) + 2 (single-01) = 10 PENDING_HOST_OS links!
            self.assertEqual(10, len(compared.unconfirmed))
            self.assertTrue((compared.unconfirmed["Status"] == "PENDING_HOST_OS").all())
            undef_srcs = set(zip(compared.unconfirmed["SrcDevice"], compared.unconfirmed["SrcPort"]))
            self.assertIn(("ew-leaf001", "sw10p1"), undef_srcs)
            self.assertIn(("ew-leaf012", "sw25p1"), undef_srcs)
            self.assertIn(("ew-leaf016", "sw25p2"), undef_srcs)
            self.assertIn(("ew-leaf002", "sw1p1"), undef_srcs)
            row_019 = compared.unconfirmed[
                (compared.unconfirmed["SrcDevice"] == "ew-leaf001")
                & (compared.unconfirmed["SrcPort"] == "sw10p1")
            ].iloc[0]
            self.assertEqual("scout", row_019["Actual_DstDevice"])
            self.assertEqual("su01-019", row_019["Expected_DstDevice"])
            self.assertTrue(compared.undefined.empty)

            # Miswired must retain: wrong-rail su01-020 + cross-wired (su01-265, su01-266) on (mlx5_0, mlx5_1)!
            mis_pairs = set(zip(compared.miswired["SrcDevice"], compared.miswired["SrcPort"]))
            self.assertIn(("ew-leaf001", "sw10p2"), mis_pairs)
            self.assertTrue(
                {("ew-leaf008", "sw25p1"), ("ew-leaf008", "sw25p2")}.issubset(mis_pairs)
                or {("ew-leaf004", "sw25p1"), ("ew-leaf004", "sw25p2")}.issubset(mis_pairs)
            )
            self.assertNotIn("Operator action", compared.miswired.columns)

            attr = topology.attribute_ib_compare_result(compared, planned=planned)
            _, mis_sa, _ = attr["miswired_cols"]
            joined_sa = "\n".join(mis_sa)
            self.assertIn("0x30", joined_sa)
            self.assertIn("su01-266", joined_sa)
            self.assertIn("su01-265", joined_sa)

            # P0-1 & P1-6 Generality guards:
            # 1) 8-HCA single-port B300 host (mlx5_0..mlx5_7) MUST skip +0x30 dual-port CX8 check even if
            #    another host happens to carry guid + 0x30!
            b300_plan = pd.DataFrame([
                {
                    "SrcDevice": f"ib-leaf{i + 1:02d}", "SrcPort_Alias": "sw1p1", "SrcPort": "sw1p1",
                    "DstDevice": host, "DstPort_Alias": f"P{i + 1}", "DstPort": f"mlx5_{i}",
                    "SrcType": "switch", "DstType": "host", "Source-Ref": f"B300!{h_i * 8 + i + 1}",
                }
                for h_i, host in enumerate(("b300-01", "b300-02"))
                for i in range(8)
            ])
            b300_act = pd.DataFrame([
                # b300-01 mlx5_0 (0x1000) & mlx5_1 (0x2000), while b300-02 mlx5_1 happens to have 0x1030 (+0x30)!
                {"SrcDevice": "ib-leaf01", "SrcPort": "sw1p1", "DstDevice": "scout", "DstPort": "mlx5_0", "_dst_is_sw": False, "_dst_guid": "0x0200000000001000"},
                {"SrcDevice": "ib-leaf02", "SrcPort": "sw1p1", "DstDevice": "scout", "DstPort": "mlx5_1", "_dst_is_sw": False, "_dst_guid": "0x0200000000002000"},
                {"SrcDevice": "ib-leaf01", "SrcPort": "sw2p1", "DstDevice": "scout", "DstPort": "mlx5_0", "_dst_is_sw": False, "_dst_guid": "0x0200000000003000"},
                {"SrcDevice": "ib-leaf02", "SrcPort": "sw2p1", "DstDevice": "scout", "DstPort": "mlx5_1", "_dst_is_sw": False, "_dst_guid": "0x0200000000001030"},
            ])
            b300_plan.loc[b300_plan["DstDevice"] == "b300-02", "SrcPort"] = "sw2p1"
            b300_plan.loc[b300_plan["DstDevice"] == "b300-02", "SrcPort_Alias"] = "sw2p1"
            cmp_b300 = topology.compare_links(b300_act, b300_plan)
            self.assertTrue(cmp_b300.miswired.empty, "8-HCA single-port B300 host must NOT trigger CX8 +0x30 cross-wire!")
            self.assertEqual(4, len(cmp_b300.unconfirmed))

            # 2) Provisioned peer (not scout/localhost) or wrong rail (mlx5_2 instead of sibling mlx5_1) must NOT trigger +0x30!
            guard_plan = pd.DataFrame([
                {"SrcDevice": "ew-leaf01", "SrcPort_Alias": "sw1p1", "SrcPort": "sw1p1", "DstDevice": "gb-01", "DstPort_Alias": "G1", "DstPort": "mlx5_0", "SrcType": "switch", "DstType": "host", "Source-Ref": "G!1"},
                {"SrcDevice": "ew-leaf02", "SrcPort_Alias": "sw1p1", "SrcPort": "sw1p1", "DstDevice": "gb-01", "DstPort_Alias": "G2", "DstPort": "mlx5_1", "SrcType": "switch", "DstType": "host", "Source-Ref": "G!2"},
                {"SrcDevice": "ew-leaf03", "SrcPort_Alias": "sw2p1", "SrcPort": "sw2p1", "DstDevice": "gb-02", "DstPort_Alias": "G3", "DstPort": "mlx5_2", "SrcType": "switch", "DstType": "host", "Source-Ref": "G!3"},
            ])
            guard_act = pd.DataFrame([
                {"SrcDevice": "ew-leaf01", "SrcPort": "sw1p1", "DstDevice": "scout", "DstPort": "mlx5_0", "_dst_is_sw": False, "_dst_guid": "0x0200000000005000"},
                {"SrcDevice": "ew-leaf02", "SrcPort": "sw1p1", "DstDevice": "scout", "DstPort": "mlx5_1", "_dst_is_sw": False, "_dst_guid": "0x0200000000006000"},
                {"SrcDevice": "ew-leaf03", "SrcPort": "sw2p1", "DstDevice": "scout", "DstPort": "mlx5_2", "_dst_is_sw": False, "_dst_guid": "0x0200000000005030"},
            ])
            cmp_guard = topology.compare_links(guard_act, guard_plan)
            self.assertTrue(cmp_guard.miswired.empty)

            # 3) P1-6: Non-GB300 ServerProfile in CVT must NOT inherit _DEFAULT_GB300_CX8_PORT_ALIASES!
            non_gb_sheets = {
                "Nodes": pd.DataFrame([
                    {"NodeName": "ib-leaf01", "NodeType": "switch", "ServerProfile": ""},
                    {"NodeName": "x86-srv01", "NodeType": "host", "ServerProfile": "DGX_H100_CUSTOM"},
                ]),
                "Links": pd.DataFrame([
                    {"Protocol": "ib", "A-Node": "ib-leaf01", "A-Port": "sw1p1", "Z-Node": "x86-srv01", "Z-Port": "P1", "Source-Ref": "N!1"},
                ]),
                "Server Profile": pd.DataFrame([
                    {"ServerProfile": "DGX_H100_CUSTOM", "PhysicalPort": "P1", "RDMAName": "mlx5_0", "CustomNICName": "", "NICOSName": "ibp99s0", "PCIAddress": "0000:10:00.0"},
                ]),
            }
            non_gb_plan = topology.parse_cvt_plan(non_gb_sheets, [])
            norm_fn = topology.build_hca_port_normalizer(cvt_data=non_gb_plan.links.attrs["cvt_data"])
            self.assertEqual("ibp3s0", norm_fn("ibp3s0", actual_host="x86-srv01", planned_host="x86-srv01"))


class V3124IbWorkflowHeadersIdsAndCvtJsonTests(unittest.TestCase):
    """End-to-end CLI workflow: `analyze.py` -> `.xlsx` headers/colors/`ID`/`Source-Ref` + `ib-cvt.json` `CvtReportAdapter`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_tmp_base(), prefix="v3124-wt2b-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()
        self.project = self.workdir / "DAY0-Prepare" / "site-gb300"
        self.out_p2p = self.project / "99-output-p2p"
        self.out_mon = self.project / "99-output-monitor"
        self.out_p2p.mkdir(parents=True)
        self.out_mon.mkdir(parents=True)
        (self.project / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        (self.project / "02-devices_config.csv").write_text("hostname,type\new-leaf001,ib\n", encoding="utf-8")

    def _build_cvt(self) -> Path:
        cvt_path = self.out_p2p / "gb300-cvt.xlsx"
        _write_xlsx_workbook(
            cvt_path,
            [
                (
                    "Nodes",
                    [
                        ("FabricId", "Rack", "Unit", "NodeName", "NodeType", "NodeModel", "ServerProfile", "Managed"),
                        ("fab1", "R01", 40, "ew-leaf001", "switch", "Q3400_RA", "", "yes"),
                        ("fab1", "R01", 41, "ew-leaf005", "switch", "Q3400_RA", "", "yes"),
                        ("fab1", "R02", 10, "su01-010", "host", "GB300", "GB300_CX8", "no"),
                        ("fab1", "R02", 11, "su01-019", "host", "GB300", "GB300_CX8", "no"),
                        ("fab1", "R02", 12, "su01-265", "host", "GB300", "GB300_CX8", "no"),
                        ("fab1", "R02", 13, "su01-266", "host", "GB300", "GB300_CX8", "no"),
                        ("fab1", "R02", 14, "su01-999", "host", "GB300", "GB300_CX8", "no"),
                    ],
                ),
                (
                    "DC Floor Layout",
                    [
                        ("DataHall", "ScalableUnit", "Rack"),
                        ("DH1", "SU1", "R01"),
                        ("DH1", "SU1", "R02"),
                    ],
                ),
                (
                    "Links",
                    [
                        ("Protocol", "A-Node", "A-Port", "Z-Node", "Z-Port", "Source-Ref"),
                        # 1) Provisioned GB300 host reporting NICOSName ibp3s0 -> Matching (Pass)
                        ("ib", "ew-leaf001", "sw1p1", "su01-010", "G1", "CL!2"),
                        # 2) Provisioned host same-server wrong HCA port (expected G2=mlx5_1, saw ibP18p3s0=mlx5_3) -> Miswired (Fail), NO "Operator action"
                        ("ib", "ew-leaf005", "sw1p1", "su01-010", "G2", "CL!3"),
                        # 3) Healthy scout host (+0x30 on G1/G2) -> Unconfirmed_Links (PENDING_HOST_OS) in Round 1, Matching in Round 2!
                        ("ib", "ew-leaf001", "sw10p1", "su01-019", "G1", "CL!4"),
                        ("ib", "ew-leaf005", "sw10p1", "su01-019", "G2", "CL!5"),
                        # 4) Swapped scout hosts (+0x30 cross-wire between su01-265 & su01-266) -> Miswired (Fail)
                        ("ib", "ew-leaf001", "sw25p1", "su01-265", "G1", "CL!6"),
                        ("ib", "ew-leaf005", "sw25p1", "su01-265", "G2", "CL!7"),
                        ("ib", "ew-leaf001", "sw25p2", "su01-266", "G1", "CL!8"),
                        ("ib", "ew-leaf005", "sw25p2", "su01-266", "G2", "CL!9"),
                        # 5) Down link (DOWN) -> Down_Links (Fail)
                        ("ib", "ew-leaf001", "sw30p1", "su01-999", "G1", "CL!10"),
                    ],
                ),
                (
                    "Server Profile",
                    [
                        ("ServerProfile", "PhysicalPort", "RDMAName", "CustomNICName", "NICOSName", "PCIAddress"),
                        ("GB300_CX8", "G1", "mlx5_0", "", "ibp3s0", "0000:03:00.0"),
                        ("GB300_CX8", "G2", "mlx5_1", "", "ibP2p3s0", "0002:03:00.0"),
                        ("GB300_CX8", "G3", "mlx5_2", "", "ibP16p3s0", "0010:03:00.0"),
                        ("GB300_CX8", "G4", "mlx5_3", "", "ibP18p3s0", "0012:03:00.0"),
                    ],
                ),
            ],
        )
        _write_cvt_sidecar(
            cvt_path,
            self.workdir,
            inventory_text="[IB-SW]\new-leaf*\n[GB300]\nsu01-*\n",
        )
        return cvt_path

    def _build_snapshot(self, path: Path, *, su01_019_booted: bool = False) -> Path:
        ts = "# Running timestamp : 2026-12-22 09:26:00 +0000"
        host_019 = "su01-019" if su01_019_booted else "scout"
        g_sw1 = "0x0200000000001001"
        g_sw5 = "0x0200000000001005"

        nodes_csv = [
            "START_NODES",
            "NodeGUID,NodeType,NodeDesc,SystemImageGUID",
            f"{g_sw1},2,MF0;ew-leaf001:Q3400_RA/U1,{g_sw1}",
            f"{g_sw5},2,MF0;ew-leaf005:Q3400_RA/U1,{g_sw5}",
            "0x4813890300110000,1,su01-010 ibp3s0,0x4813890300110000",
            "0x4813890300110090,1,su01-010 ibP18p3s0,0x4813890300110090",
            f"0x4813890300b3b42c,1,{host_019} ibp3s0,0x4813890300b3b42c",
            f"0x4813890300b3b45c,1,{host_019} ibP2p3s0,0x4813890300b3b45c",
            "0x4813890300322a54,1,scout ibp3s0,0x4813890300322a54",
            "0x48138903003ffcac,1,scout ibP2p3s0,0x48138903003ffcac",
            "0x48138903003ffc7c,1,scout ibp3s0,0x48138903003ffc7c",
            "0x4813890300322a84,1,scout ibP2p3s0,0x4813890300322a84",
            "0x4813890300eeee00,1,spare-host mlx5_0,0x4813890300eeee00",
            "END_NODES",
        ]
        net_dump = [
            ts,
            f'"MF0;ew-leaf001:Q3400_RA/U1", Mellanox, {g_sw1}, LID 11',
            "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description",
            'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300110000 : 1 : 101 : "su01-010 ibp3s0"',
            f'sw10p1 : 2 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300b3b42c : 1 : 102 : "{host_019} ibp3s0"',
            'sw25p1 : 3 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300322a54 : 1 : 103 : "scout ibp3s0"',
            'sw25p2 : 4 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x48138903003ffc7c : 1 : 104 : "scout ibp3s0"',
            'sw30p1 : 5 : DOWN : POLLING : 5 : 4x : 200 : RS : NO-RTR : : : 0 : ""',
            'sw60p1 : 6 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300eeee00 : 1 : 199 : "spare-host mlx5_0"',
            f'"MF0;ew-leaf005:Q3400_RA/U1", Mellanox, {g_sw5}, LID 15',
            "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description",
            'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300110090 : 1 : 201 : "su01-010 ibP18p3s0"',
            f'sw10p1 : 2 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300b3b45c : 1 : 202 : "{host_019} ibP2p3s0"',
            'sw25p1 : 3 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x48138903003ffcac : 1 : 203 : "scout ibP2p3s0"',
            'sw25p2 : 4 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300322a84 : 1 : 204 : "scout ibP2p3s0"',
        ]
        ext = [
            ts,
            "Ty : # : #IB : GUID : LID : Sta : PhysSta : LWA : LSA : Conn LID (#) : "
            "FEC mode : RTR : Raw BER : Effective BER : Symbol BER : Symbol Err : Effective Err : Node Desc",
            f'SW : sw1p1 : 1 : {g_sw1} : 11 : ACT : LINK UP : 4x : 200 : 101 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ew-leaf001:Q3400_RA/U1"',
            f'SW : sw10p1 : 2 : {g_sw1} : 11 : ACT : LINK UP : 4x : 200 : 102 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ew-leaf001:Q3400_RA/U1"',
            f'SW : sw25p1 : 3 : {g_sw1} : 11 : ACT : LINK UP : 4x : 200 : 103 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ew-leaf001:Q3400_RA/U1"',
            f'SW : sw25p2 : 4 : {g_sw1} : 11 : ACT : LINK UP : 4x : 200 : 104 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ew-leaf001:Q3400_RA/U1"',
            f'SW : sw30p1 : 5 : {g_sw1} : 11 : DOWN : POLLING : 4x : 200 : 0 : RS : NO-RTR : NA : NA : NA : 0 : 0 : "MF0;ew-leaf001:Q3400_RA/U1"',
            f'SW : sw1p1 : 1 : {g_sw5} : 15 : ACT : LINK UP : 4x : 200 : 201 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ew-leaf005:Q3400_RA/U1"',
            f'SW : sw10p1 : 2 : {g_sw5} : 15 : ACT : LINK UP : 4x : 200 : 202 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ew-leaf005:Q3400_RA/U1"',
            f'SW : sw25p1 : 3 : {g_sw5} : 15 : ACT : LINK UP : 4x : 200 : 203 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ew-leaf005:Q3400_RA/U1"',
            f'SW : sw25p2 : 4 : {g_sw5} : 15 : ACT : LINK UP : 4x : 200 : 204 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ew-leaf005:Q3400_RA/U1"',
        ]
        return _write_tar_gz(
            path,
            {
                "ibdiagnet2/ibdiagnet2.aports": b"APort=1 Host=ew-leaf001 Label=sw1p1\n",
                "ibdiagnet2/ibdiagnet2.db_csv": ("\n".join(nodes_csv) + "\n").encode("utf-8"),
                "ibdiagnet2/ibdiagnet2.net_dump": ("\n".join(net_dump) + "\n").encode("utf-8"),
                "ibdiagnet2/ibdiagnet2.net_dump_ext": ("\n".join(ext) + "\n").encode("utf-8"),
            },
        )

    def test_end_to_end_xlsx_columns_colors_ids_fault_map_and_cvt_json_adapter(self) -> None:
        runner = _load_locked_runner()
        mapping_cfg = json.loads(LOCKED_MAPPING.read_text(encoding="utf-8"))
        cvt = self._build_cvt()

        # Seed active online Fault IDs (`NV30008` on Missing sw30p1, `NV30012` on Miswired ew-leaf005:sw1p1)
        write_fault_id_map(
            self.out_mon,
            "ib",
            [
                {
                    "fault_id": "NV30008",
                    "status": "New",
                    "local_device": "ew-leaf001",
                    "local_port": "sw30p1",
                    "z_node": "su01-999",
                    "z_port": "G1",
                },
                {
                    "fault_id": "NV30012",
                    "status": "WIP",
                    "local_device": "ew-leaf005",
                    "local_port": "sw1p1",
                    "z_node": "su01-010",
                    "z_port": "G2",
                },
            ],
        )

        # --- Round 1: su01-019 is in `scout` (`Unconfirmed_Links` `PENDING_HOST_OS`) ---
        tgz_r1 = self._build_snapshot(self.workdir / "round1_ibdiagnet2.tgz", su01_019_booted=False)
        xlsx_r1 = self.out_p2p / "round1-ibdiagnet-topology-validation.xlsx"
        json_r1 = self.workdir / "round1-ib-cvt.json"
        p1 = subprocess.run(
            [
                sys.executable, "-B", str(ANALYZER_PY),
                "--ibdiagnet", str(tgz_r1),
                "--p2p", str(cvt),
                "--output", str(xlsx_r1),
                "--payload-json", str(json_r1),
                "--collected-epoch", "1797984000.0",
            ],
            cwd=self.workdir, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, p1.returncode, p1.stdout + p1.stderr)
        self.assertTrue((self.out_mon / "link-id-ledger.json").is_file())

        wb1 = openpyxl.load_workbook(xlsx_r1, data_only=True)
        try:
            self.assertNotIn("Missing_Links", wb1.sheetnames)
            ws_match = wb1["Matching_Links"]
            ws_loose = wb1["Loose_Matching_Links"]
            ws_miss = wb1["Down_Links"]
            ws_undef = wb1["Undefined_Links"]
            ws_misw = wb1["Miswired_Links"]

            match_rows = [list(r) for r in ws_match.iter_rows(values_only=True)]
            loose_rows = [list(r) for r in ws_loose.iter_rows(values_only=True)]
            miss_rows = [list(r) for r in ws_miss.iter_rows(values_only=True)]
            undef_rows = [list(r) for r in ws_undef.iter_rows(values_only=True)]
            misw_rows = [list(r) for r in ws_misw.iter_rows(values_only=True)]

            # 1) Exact column schemas & NO "Operator action" & "Source-Ref" at last column!
            self.assertNotIn("Operator action", misw_rows[0])
            self.assertEqual(
                [
                    "ID", "SU/POD", "SrcDevice", "SrcPort_Alias", "SrcPort",
                    "DstDevice", "DstDevice_Alias", "DstPort_Alias", "DstPort", "Source-Ref",
                ],
                match_rows[0],
            )
            # Loose_Matching_Links retains full header row even when 0 rows!
            self.assertEqual(1, len(loose_rows))
            self.assertEqual(
                [
                    "ID", "SU/POD", "SrcDevice", "SrcPort_Alias", "SrcPort",
                    "Expected_DstDevice", "Expected_DstDevice_Alias", "Expected_DstPort_Alias", "Expected_DstPort",
                    "Actual_DstDevice", "Actual_DstPort", "Actual_DstGUID", "Reason", "Source-Ref",
                ],
                loose_rows[0],
            )
            self.assertEqual(
                [
                    "ID", "SU/POD", "SrcDevice", "SrcPort_Alias", "SrcPort",
                    "Expected_DstDevice", "Expected_DstDevice_Alias", "Expected_DstPort_Alias", "Expected_DstPort",
                    "Fix_Group", "Suggested_Action", "Source-Ref",
                ],
                miss_rows[0],
            )
            self.assertEqual(
                [
                    "ID", "SU/POD", "SrcDevice", "SrcPort_Alias", "SrcPort",
                    "Expected_DstDevice", "Expected_DstDevice_Alias", "Expected_DstPort_Alias", "Expected_DstPort",
                    "Actual_DstDevice", "Actual_DstPort",
                    "Fix_Group", "Suggested_Action", "Source-Ref",
                ],
                misw_rows[0],
            )
            self.assertEqual(
                [
                    "ID", "SU/POD", "SrcDevice", "SrcPort",
                    "DstDevice", "DstPort", "Status", "Reason", "Source-Ref",
                ],
                undef_rows[0],
            )

            # 2) Verify 5-group header row colors across all 5 comparison sheets
            self.assertEqual(
                ["#1E3A5F", "#1E3A5F", "#2B547E", "#2B547E", "#2B547E", "#2E6B3E", "#2E6B3E", "#2E6B3E", "#2E6B3E", "#4A3B6B"],
                [_cell_fill_hex(ws_match, 1, c) for c in range(1, len(match_rows[0]) + 1)],
            )
            self.assertEqual(
                [
                    "#1E3A5F", "#1E3A5F", "#2B547E", "#2B547E", "#2B547E",
                    "#2E6B3E", "#2E6B3E", "#2E6B3E", "#2E6B3E",
                    "#7A4B1E", "#7A4B1E", "#7A4B1E",
                    "#4A3B6B", "#4A3B6B",
                ],
                [_cell_fill_hex(ws_loose, 1, c) for c in range(1, len(loose_rows[0]) + 1)],
            )
            self.assertEqual(
                ["#1E3A5F", "#1E3A5F", "#2B547E", "#2B547E", "#2B547E", "#2E6B3E", "#2E6B3E", "#2E6B3E", "#2E6B3E", "#4A3B6B", "#4A3B6B", "#4A3B6B"],
                [_cell_fill_hex(ws_miss, 1, c) for c in range(1, len(miss_rows[0]) + 1)],
            )
            self.assertEqual(
                [
                    "#1E3A5F", "#1E3A5F", "#2B547E", "#2B547E", "#2B547E",
                    "#2E6B3E", "#2E6B3E", "#2E6B3E", "#2E6B3E",
                    "#7A4B1E", "#7A4B1E",
                    "#4A3B6B", "#4A3B6B", "#4A3B6B",
                ],
                [_cell_fill_hex(ws_misw, 1, c) for c in range(1, len(misw_rows[0]) + 1)],
            )
            self.assertEqual(
                ["#1E3A5F", "#1E3A5F", "#2B547E", "#2B547E", "#7A4B1E", "#7A4B1E", "#4A3B6B", "#4A3B6B", "#4A3B6B"],
                [_cell_fill_hex(ws_undef, 1, c) for c in range(1, len(undef_rows[0]) + 1)],
            )

            # 3) Verify ID 200001+ and NV30xxx (200xxx) display formatting
            self.assertEqual(2, len(match_rows))  # header + su01-010 G1
            self.assertRegex(str(match_rows[1][0]), r"^200\d{3}$")
            self.assertEqual("CL!2", match_rows[1][-1])

            self.assertEqual(2, len(miss_rows))   # header + su01-999 G1
            self.assertRegex(str(miss_rows[1][0]), r"^NV30008 \(200\d{3}\)$")
            self.assertEqual("CL!10", miss_rows[1][-1])

            misw_by_ref = {r[-1]: r for r in misw_rows[1:]}
            self.assertIn("CL!3", misw_by_ref)
            self.assertRegex(str(misw_by_ref["CL!3"][0]), r"^NV30012 \(200\d{3}\)$")
            # Same-host wrong HCA port puts local host check guidance in Suggested_Action (-2)
            self.assertIn("check local host", str(misw_by_ref["CL!3"][-2]).casefold())

            # Only the actual spare-host observation is Undefined.
            self.assertEqual(2, len(undef_rows))
            self.assertEqual("spare-host", undef_rows[1][4])
            pending = list(wb1["Unconfirmed_Links"].values)
            self.assertEqual(3, len(pending))
            self.assertEqual(loose_rows[0][:-2] + ["Status", "Reason", "Source-Ref"], list(pending[0]))
            pending_by_src = {(r[2], r[4]): dict(zip(pending[0], r)) for r in pending[1:]}
            first = pending_by_src[("ew-leaf001", "sw10p1")]
            r1_019_id_g1 = str(first["ID"])
            r1_019_id_g2 = str(pending_by_src[("ew-leaf005", "sw10p1")]["ID"])
            self.assertRegex(r1_019_id_g1, r"^200\d{3}$")
            self.assertRegex(r1_019_id_g2, r"^200\d{3}$")
            self.assertEqual("PENDING_HOST_OS", first["Status"])
            self.assertEqual("CL!4", first["Source-Ref"])
            self.assertEqual("su01-019", first["Expected_DstDevice"])
            self.assertEqual("scout", first["Actual_DstDevice"])
            self.assertRegex(p1.stdout, r"Unconfirmed +: +2\b")
            self.assertRegex(p1.stdout, r"Undefined +: +1\b")
            counts = {r[0]: r[1] for r in wb1["Summary"].values}
            self.assertEqual(10, counts["Classified Rows"])
            self.assertEqual(2, counts["Unconfirmed"])
            self.assertEqual(1, counts["Undefined"])

            # Ensure IBDGNT_Link_Table has zero leaked _* internal columns
            ibdgnt_hdrs = [c for c in next(wb1["IBDGNT_Link_Table"].iter_rows(values_only=True))]
            self.assertTrue(all(not str(h).startswith("_") for h in ibdgnt_hdrs), ibdgnt_hdrs)
        finally:
            wb1.close()

        # 4) Verify ib-cvt.json passes CvtReportAdapter + mapped_json_values + upsert_remediation_values with ZERO false scout tickets!
        raw_json = json_r1.read_text(encoding="utf-8")
        self.assertNotIn("SU/POD", raw_json)
        self.assertNotIn("Expected_DstDevice_Alias", raw_json)
        circuits = json.loads(raw_json)
        self.assertEqual(9, len(circuits))
        by_ref = {c["shuffle_cable_id"]: c for c in circuits}

        # Provisioned su01-010 ibp3s0 -> Pass!
        self.assertEqual("Pass", by_ref["CL!2"]["status"])
        self.assertEqual("Ok", by_ref["CL!2"]["a_endpoint"]["report"])

        # Healthy scout su01-019 -> status=None ("No Report"), NOT Fail!
        self.assertIsNone(by_ref["CL!4"]["status"])
        self.assertIsNone(by_ref["CL!5"]["status"])
        self.assertIsNone(by_ref["CL!4"]["a_endpoint"]["report"])

        # Cross-wired scout su01-265/266 -> Fail!
        self.assertEqual("Fail", by_ref["CL!6"]["status"])
        self.assertEqual("Fail", by_ref["CL!7"]["status"])

        adapted_all = runner.CvtReportAdapter().normalize(circuits, include_healthy=True)
        self.assertEqual(9, len(adapted_all))
        adapted_fails = runner.CvtReportAdapter().normalize(circuits, include_healthy=False)
        fail_cids = {obs.circuit_id for obs in adapted_fails}
        self.assertNotIn(by_ref["CL!4"]["circuit_id"], fail_cids)
        self.assertNotIn(by_ref["CL!5"]["circuit_id"], fail_cids)
        self.assertIn(by_ref["CL!6"]["circuit_id"], fail_cids)

        mapped = runner.mapped_json_values(circuits, mapping_cfg["cvt_import"], None)
        self.assertEqual(10, len(mapped))
        cabling = runner.upsert_remediation_values(
            runner.cable_report_values(circuits, include_healthy=True),
            [runner.REMEDIATION_HEADERS.copy()],
        )
        cabling_hosts = {row[runner.REMEDIATION_INDEX["Z Node"]] for row in cabling[1:]}
        self.assertNotIn("su01-019", cabling_hosts, "Healthy scout host must NOT open Fail tickets!")
        self.assertIn("su01-265", cabling_hosts)
        self.assertIn("su01-266", cabling_hosts)

        # --- Round 2: su01-019 boots production OS -> moves Unconfirmed_Links -> Matching_Links keeping EXACT SAME ID! ---
        tgz_r2 = self._build_snapshot(self.workdir / "round2_ibdiagnet2.tgz", su01_019_booted=True)
        xlsx_r2 = self.out_p2p / "round2-ibdiagnet-topology-validation.xlsx"
        p2 = subprocess.run(
            [
                sys.executable, "-B", str(VALIDATOR_PY),
                "--ibdiagnet", str(tgz_r2),
                "--p2p", str(cvt),
                "--output", str(xlsx_r2),
            ],
            cwd=self.workdir, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, p2.returncode, p2.stdout + p2.stderr)
        wb2 = openpyxl.load_workbook(xlsx_r2, read_only=True, data_only=True)
        try:
            m2 = [list(r) for r in wb2["Matching_Links"].iter_rows(values_only=True)]
            m2_by_ref = {r[-1]: str(r[0]) for r in m2[1:]}
            self.assertEqual(r1_019_id_g1, m2_by_ref["CL!4"])
            self.assertEqual(r1_019_id_g2, m2_by_ref["CL!5"])
        finally:
            wb2.close()

        # --- Legacy Missing_Links compatibility read check (ib_topology_provenance + issue-tracker-sync) ---
        legacy_xlsx = self.workdir / "legacy-missing-links-report.xlsx"
        _write_xlsx_workbook(
            legacy_xlsx,
            [
                ("Summary", [("Metric", "Value"), ("Missing", 1)]),
                ("Matching_Links", [match_rows[0], *match_rows[1:]]),
                ("Missing_Links", [miss_rows[0], *miss_rows[1:]]),
                ("Miswired_Links", [misw_rows[0], *misw_rows[1:]]),
            ],
        )
        _check_report_sheets(legacy_xlsx)
        _check_report_sheets(xlsx_r1)

        conflict_xlsx = self.workdir / "conflict-both-sheets-report.xlsx"
        _write_xlsx_workbook(
            conflict_xlsx,
            [
                ("Summary", [("Metric", "Value")]),
                ("Down_Links", [miss_rows[0], *miss_rows[1:]]),
                ("Missing_Links", [miss_rows[0]]),
                ("Miswired_Links", [misw_rows[0]]),
            ],
        )
        with self.assertRaises(ProvenanceError):
            _check_report_sheets(conflict_xlsx)

        neither_xlsx = self.workdir / "neither-down-nor-missing.xlsx"
        _write_xlsx_workbook(
            neither_xlsx,
            [
                ("Summary", [("Metric", "Value")]),
                ("Miswired_Links", [misw_rows[0]]),
            ],
        )
        with self.assertRaises(ProvenanceError):
            _check_report_sheets(neither_xlsx)

        sync_spec = importlib.util.spec_from_file_location(
            "v3124_issue_tracker_sync",
            ROOT / "monitor" / "issue-tracker" / "issue-tracker-sync.py",
        )
        assert sync_spec is not None and sync_spec.loader is not None
        sync_mod = importlib.util.module_from_spec(sync_spec)
        sys.modules[sync_spec.name] = sync_mod
        sync_spec.loader.exec_module(sync_mod)
        parsed_new = sync_mod.read_validation_workbook_links(xlsx_r1, domain="ib")
        parsed_legacy = sync_mod.read_validation_workbook_links(legacy_xlsx, domain="ib")
        self.assertEqual("Down_Links", parsed_new["down_sheet_name"])
        self.assertEqual("Missing_Links", parsed_legacy["down_sheet_name"])
        self.assertEqual(parsed_new["down_links"], parsed_legacy["down_links"])


if __name__ == "__main__":
    unittest.main()
