"""v3.1.16 DAG-Batch 3 :: WT-3B independent test suite.

Covers:
- BUG-02 (`lib/topology.py`: `_LOCATION_PREFIX_RE` supporting `SITE01-`, `DC002A-`, etc.)
- `.11 §2 ANALYZER`: managed `infiniband/monitor/analyze-tool` vs standalone `analyze.py` no-arg refusal,
  and `Q-171` `[CVT-REMEDY]` guidance when a pre-template 6-role CVT sidecar lacks `cvt_template`
- `.11 §4 PEER` & `§5 LOCATION`: `SU/POD` prepended on `Matching_Links`, `Miswired_Links`,
  `Missing_Links`, `Undefined_Links`; `Expected_DstDevice_Alias` inserted immediately after
  expected destination device on `Matching_Links`, `Miswired_Links`, `Missing_Links` (absent on
  `Undefined_Links` and strictly excluded from wire `ib-cvt.json`)
- `.12 §2 COMPARE` (`ND-012-001` + `Q-IB-COMPARE`): per-circuit diff ledger (`duplicate_circuit_id`,
  `direction_swapped`, `old_only`, `new_only`, `status_or_report_diff`, `telemetry_field_diff`) and
  side-by-side parity against locked `cabletracker/ibdiagnet/generate_report.py` on XDR & NDR fixtures
- `.12 §3 PAYLOAD` (`ND-012-002`, `ND-012-003`, `ND-012-004`, `ND-012-007`): dual XLSX + `ib-cvt.json`
  output, BER/plane gating, `0.0` module temperature preservation, `iblinkinfo`-only degraded mode
  never emitting `"Pass"`, atomic staging rollback, and 9 unchecked links never marked `"Pass"`
- `.12 §4 SWITCH` & `.11 §10, §12` (`ND-012-005`, `ND-012-006`, `Q-TRACKER`): `issue-tracker-sync.py`
  consuming Completion Point B `ib-status/latest-b.json` & `eth-status/latest-b.json` with zero calls
  to `generate_report.py`, deduplication tuple & new-round timestamp refresh, `all_verified` / SHA /
  provenance fail-closed gates even under `--force`, and `No Report` / missing-row non-closure safety
  in locked `cabletracker_runner.py`.
"""

from __future__ import annotations

from contextlib import redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest import mock

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from test_cases.test_ib_analysis_domain import IBDIAGNET_ROOT, isolated_tool_imports  # noqa: E402
from tools.project_contract import collection_cycle_project_key  # noqa: E402
from ztp.tools.ib_topology_provenance import (  # noqa: E402
    read_cvt_provenance,
    read_report_provenance,
    sidecar_path,
    write_cvt_provenance,
)
from ztp.tools.p2p_standardize import write_location_json  # noqa: E402


ANALYZER_PY = ROOT / "tools/ibdiagnet-analyze-tool/analyze.py"
MANAGED_ANALYZE_TOOL = ROOT / "infiniband/monitor/analyze-tool"
VALIDATOR_PY = ROOT / "tools/ibdiagnet-analyze-tool/scripts/validate_ib_topology.py"
SYNC_PY = ROOT / "monitor/issue-tracker/issue-tracker-sync.py"
LOCKED_GEN_REPORT = ROOT / "monitor/issue-tracker/cabletracker/ibdiagnet/generate_report.py"
LOCKED_RUNNER = ROOT / "monitor/issue-tracker/cabletracker/cabletracker_runner.py"
LOCKED_MAPPING = ROOT / "monitor/issue-tracker/cabletracker/mapping_v4.json"
ENGINE_LOCK = ROOT / "monitor/issue-tracker/engine.lock.json"

SPREADSHEET_ID = "1" + "C" * 43
LOCKED_GEN_REPORT_SHA256 = "58abe6c983d3372d26f79c3f75a04930bdb596cd0dd0f98c4aaa0df8c5978e5d"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def expected_circuit_id(protocol: str, a_node: str, a_port: str, z_node: str, z_port: str) -> str:
    material = "|".join(v.strip().casefold() for v in (protocol, a_node, a_port, z_node, z_port))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def load_sync_module(mod_name: str = "wt3b_issue_tracker_sync"):
    spec = importlib.util.spec_from_file_location(mod_name, SYNC_PY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


def load_locked_runner():
    for pkg in ("openai", "httpx"):
        try:
            __import__(pkg)
        except ImportError:
            stub = types.ModuleType(pkg)
            stub.OpenAI = stub.Client = object
            sys.modules[pkg] = stub
    mod_name = "wt3b_locked_cabletracker_runner"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, LOCKED_RUNNER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


def write_xlsx_workbook(path: Path, sheets: list[tuple[str, list[tuple | list]]]) -> Path:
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


def write_tar_gz(path: Path, members: dict[str, bytes], *, mtime: int = 1797465600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tar:
        for name, body in sorted(members.items()):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            info.mtime = mtime
            tar.addfile(info, io.BytesIO(body))
    return path


def write_seven_role_provenance(cvt_path: Path, work_root: Path, *, p2p_bytes: bytes = b"raw-p2p-v1",
                                inventory_text: str = "[IB-SW]\n*leaf*\n*spine*\n[SMC-B300]\n*gpu*\n*amber*\n*birch*\n") -> dict:
    roles_dir = work_root / f".prov-{cvt_path.stem}"
    roles_dir.mkdir(parents=True, exist_ok=True)
    p2p_file = roles_dir / "p2p.xlsx"
    p2p_file.write_bytes(p2p_bytes)
    inv_file = roles_dir / "01-inventory.log"
    inv_file.write_text(inventory_text, encoding="utf-8")
    pm_file = roles_dir / "02-port-mapping.log"
    pm_file.write_text("# port map\n", encoding="utf-8")
    sp_file = roles_dir / "03-splitter.log"
    sp_file.write_text("# splitter\n", encoding="utf-8")
    tpl_file = roles_dir / "cvt-template.xlsx"
    tpl_file.write_bytes(b"cvt-template-seed")
    sources = {
        "p2p": p2p_file,
        "inventory": inv_file,
        "port_map": pm_file,
        "splitter": sp_file,
        "converter": ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py",
        "topology_rules": ROOT / "ztp/tools/topology_rules.py",
        "cvt_template": tpl_file,
    }
    return write_cvt_provenance(cvt_path, sources)


def build_standard_4sheet_cvt(cvt_path: Path, *, prefix: str = "") -> Path:
    """4-sheet CVT workbook compatible with both generate_report.py and validate_ib_topology.py."""
    sw1 = f"{prefix}ib-leaf01"
    sw2 = f"{prefix}ib-spine01"
    return write_xlsx_workbook(
        cvt_path,
        [
            (
                "Nodes",
                [
                    ("FabricId", "Rack", "Unit", "TrayIndex", "NodeName", "NodeType",
                     "NodeOs", "NodeModel", "ServerProfile", "Managed", "CredentialProfile", "IP"),
                    ("fab1", "DH1-R01", 40, "", sw1, "switch", "nvos", "MQM9700", "", "yes", "default", ""),
                    ("fab1", "DH1-R02", 41, "", sw2, "switch", "nvos", "MQM9700", "", "yes", "default", ""),
                    ("fab1", "DH1-R03", 10, "", "gpu-node01", "host", "linux", "B300", "SMC_B300_CX8", "no", "compute", ""),
                    ("fab1", "DH1-R03", 14, "", "gpu-node02", "host", "linux", "B300", "SMC_B300_CX8", "no", "compute", ""),
                ],
            ),
            (
                "DC Floor Layout",
                [
                    ("FabricId", "DataHall", "ScalableUnit", "Rack", "RackType", "RackGroup"),
                    ("fab1", "DH1", "SU-A", "DH1-R01", "NetworkRack", ""),
                    ("fab1", "DH1", "SU-B", "DH1-R02", "NetworkRack", ""),
                    ("fab1", "DH1", "SU-A", "DH1-R03", "GPURack", ""),
                ],
            ),
            (
                "Links",
                [
                    ("Protocol", "A-Node", "A-Port", "A-Module-PN", "A-Connector",
                     "A-MPO-Connector", "Z-Node", "Z-Port", "Z-MPO-Connector", "Source-Ref"),
                    # Link 1 (row 2): healthy 4-plane SW-HCA with 0.0C temp -> Pass
                    ("ib", sw1, "sw1p1", "MMA4Z00-NS", "OSFP", "MPO-A1", "gpu-node01", "IB1", "MPO-Z1", "CL!2"),
                    # Link 2 (row 3): high BER SW-HCA -> Fail (Anomalous-port)
                    ("ib", sw1, "sw1p2", "MMA4Z00-NS", "OSFP", "", "gpu-node01", "IB2", "", "CL!3"),
                    # Link 3 (row 4): missing BER (NA) SW-HCA -> status=None, report=None (No Report)
                    ("ib", sw1, "sw2p1", "", "", "", "gpu-node02", "IB1", "", "CL!4"),
                    # Link 4 (row 5): partial plane down (1 of 4 planes DOWN) -> Fail (Media Unplugged)
                    ("ib", sw1, "sw2p2", "", "", "", "gpu-node02", "IB2", "", "CL!5"),
                    # Link 5 (row 6): wrong port on SW-SW -> Fail (Wrong-port)
                    ("ib", sw1, "sw3p1", "", "", "", sw2, "sw1p1", "", "CS!6"),
                ],
            ),
            (
                "Server Profile",
                [
                    ("ServerProfile", "PhysicalPort", "RDMAName", "CustomNICName", "NICOSName", "PCIAddress"),
                    ("SMC_B300_CX8", "IB1", "mlx5_0", "nic_ib0", "ibp0", "0000:19:00.0"),
                    ("SMC_B300_CX8", "IB2", "mlx5_1", "nic_ib1", "ibp1", "0000:2a:00.0"),
                ],
            ),
        ],
    )


def build_synthetic_ibdiagnet_members(*, planes: int = 4, sw1: str = "ib-leaf01", sw2: str = "ib-spine01") -> dict[str, bytes]:
    """Build deterministic XDR (planes=4) or NDR (planes=1) ibdiagnet2 archive members."""
    ts_header = "# Running timestamp : 2026-12-16 12:00:00 +0000\n"
    iblink_lines = [ts_header]
    net_dump_lines = [ts_header]
    ext_lines = [
        ts_header,
        "Ty : # : #IB : GUID : LID : Sta : PhysSta : LWA : LSA : Conn LID (#) : "
        "FEC mode : RTR : Raw BER : Effective BER : Symbol BER : Symbol Err : Effective Err : Node Desc",
    ]
    nodes_csv = ["START_NODES", "NodeGUID,NodeType,NodeDesc,SystemImageGUID"]

    for p in range(1, planes + 1):
        g_sw1 = f"0x020000000000010{p}"
        g_sw2 = f"0x020000000000020{p}"
        lid_sw1 = 10 + p
        lid_sw2 = 20 + p
        nodes_csv.append(f"{g_sw1},2,MF0;{sw1}:MQM9700/U{p},0x0200000000000100")
        nodes_csv.append(f"{g_sw2},2,MF0;{sw2}:MQM9700/U{p},0x0200000000000200")

        # iblinkinfo block for sw1
        iblink_lines.append(f"Switch: {g_sw1} MF0;{sw1}:MQM9700/U{p}:")
        iblink_lines.append(
            f'  {lid_sw1}   sw1p1[  ] ==( 4X 200 Gbps Active/  LinkUp)==>  101   1[  ] "gpu-node01 mlx5_0" ( )'
        )
        iblink_lines.append(
            f'  {lid_sw1}   sw1p2[  ] ==( 4X 200 Gbps Active/  LinkUp)==>  102   1[  ] "gpu-node01 mlx5_1" ( )'
        )
        iblink_lines.append(
            f'  {lid_sw1}   sw2p1[  ] ==( 4X 200 Gbps Active/  LinkUp)==>  103   1[  ] "gpu-node02 mlx5_0" ( )'
        )
        if planes > 1 and p == planes:
            # Plane 4 DOWN on sw2p2
            iblink_lines.append(
                f'  {lid_sw1}   sw2p2[  ] ==( Down/ Polling)==>     [  ] "" ( )'
            )
        elif planes == 1:
            iblink_lines.append(
                f'  {lid_sw1}   sw2p2[  ] ==( Down/ Polling)==>     [  ] "" ( )'
            )
        else:
            iblink_lines.append(
                f'  {lid_sw1}   sw2p2[  ] ==( 4X 200 Gbps Active/  LinkUp)==>  104   1[  ] "gpu-node02 mlx5_1" ( )'
            )
        # Wrong-port on sw3p1 -> connected to sw2 sw1p2 instead of sw1p1
        iblink_lines.append(
            f'  {lid_sw1}   sw3p1[  ] ==( 4X 200 Gbps Active/  LinkUp)==>  {lid_sw2}   sw1p2[  ] "MF0;{sw2}:MQM9700/U{p}" ( )'
        )

        # iblinkinfo block for sw2
        iblink_lines.append(f"Switch: {g_sw2} MF0;{sw2}:MQM9700/U{p}:")
        iblink_lines.append(
            f'  {lid_sw2}   sw1p1[  ] ==( Down/ Polling)==>     [  ] "" ( )'
        )
        iblink_lines.append(
            f'  {lid_sw2}   sw1p2[  ] ==( 4X 200 Gbps Active/  LinkUp)==>  {lid_sw1}   sw3p1[  ] "MF0;{sw1}:MQM9700/U{p}" ( )'
        )

        # net_dump block for sw1 & sw2
        net_dump_lines.append(f'"MF0;{sw1}:MQM9700/U{p}", Mellanox, {g_sw1}, LID {lid_sw1}')
        net_dump_lines.append(
            "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description"
        )
        net_dump_lines.append(
            f'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x020000000000030{p} : 1 : 101 : "gpu-node01 mlx5_0"'
        )
        net_dump_lines.append(
            f'sw1p2 : 2 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x020000000000031{p} : 1 : 102 : "gpu-node01 mlx5_1"'
        )
        net_dump_lines.append(
            f'sw2p1 : 3 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x020000000000040{p} : 1 : 103 : "gpu-node02 mlx5_0"'
        )
        if (planes > 1 and p == planes) or planes == 1:
            net_dump_lines.append(
                "sw2p2 : 4 : DOWN : POLLING : 5 : 4x : 200 : RS : NO-RTR : : : 0 : \"\""
            )
        else:
            net_dump_lines.append(
                f'sw2p2 : 4 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x020000000000041{p} : 1 : 104 : "gpu-node02 mlx5_1"'
            )
        net_dump_lines.append(
            f'sw3p1 : 5 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : {g_sw2} : sw1p2 : {lid_sw2} : "MF0;{sw2}:MQM9700/U{p}"'
        )

        net_dump_lines.append(f'"MF0;{sw2}:MQM9700/U{p}", Mellanox, {g_sw2}, LID {lid_sw2}')
        net_dump_lines.append(
            "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description"
        )
        net_dump_lines.append(
            "sw1p1 : 1 : DOWN : POLLING : 5 : 4x : 200 : RS : NO-RTR : : : 0 : \"\""
        )
        net_dump_lines.append(
            f'sw1p2 : 2 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : {g_sw1} : sw3p1 : {lid_sw1} : "MF0;{sw1}:MQM9700/U{p}"'
        )

        # net_dump_ext rows
        # sw1p1 <-> gpu-node01 mlx5_0: Good BER
        ext_lines.append(
            f'SW : sw1p1 : 1 : {g_sw1} : {lid_sw1} : ACT : LINK UP : 4x : 200 : 101 : RS : NO-RTR : '
            f'1.5e-10 : 2.5e-17 : 3.5e-18 : 0 : 0 : "MF0;{sw1}:MQM9700/U{p}"'
        )
        ext_lines.append(
            f'CA : 1 : {p} : 0x020000000000030{p} : 101 : ACT : LINK UP : 4x : 200 : {lid_sw1} : RS : NO-RTR : '
            f'1.2e-10 : 1.0e-17 : 2.0e-18 : 0 : 0 : "gpu-node01 mlx5_0"'
        )
        # sw1p2 <-> gpu-node01 mlx5_1: High effective BER (5e-12 > 1e-15) -> Bad
        ext_lines.append(
            f'SW : sw1p2 : 2 : {g_sw1} : {lid_sw1} : ACT : LINK UP : 4x : 200 : 102 : RS : NO-RTR : '
            f'1.0e-9 : 5.0e-12 : 1.0e-17 : 10 : 10 : "MF0;{sw1}:MQM9700/U{p}"'
        )
        ext_lines.append(
            f'CA : 1 : {p} : 0x020000000000031{p} : 102 : ACT : LINK UP : 4x : 200 : {lid_sw1} : RS : NO-RTR : '
            f'1.0e-10 : 1.0e-17 : 1.0e-18 : 0 : 0 : "gpu-node01 mlx5_1"'
        )
        # sw2p1 <-> gpu-node02 mlx5_0: Missing BER (NA) -> ber_status=None, report=None
        ext_lines.append(
            f'SW : sw2p1 : 3 : {g_sw1} : {lid_sw1} : ACT : LINK UP : 4x : 200 : 103 : RS : NO-RTR : '
            f'NA : NA : NA : 0 : 0 : "MF0;{sw1}:MQM9700/U{p}"'
        )
        ext_lines.append(
            f'CA : 1 : {p} : 0x020000000000040{p} : 103 : ACT : LINK UP : 4x : 200 : {lid_sw1} : RS : NO-RTR : '
            f'NA : NA : NA : 0 : 0 : "gpu-node02 mlx5_0"'
        )
        # sw2p2 <-> gpu-node02 mlx5_1: DOWN on last plane
        if (planes > 1 and p == planes) or planes == 1:
            ext_lines.append(
                f'SW : sw2p2 : 4 : {g_sw1} : {lid_sw1} : DOWN : POLLING : 4x : 200 : 0 : RS : NO-RTR : '
                f'NA : NA : NA : 0 : 0 : "MF0;{sw1}:MQM9700/U{p}"'
            )
        else:
            ext_lines.append(
                f'SW : sw2p2 : 4 : {g_sw1} : {lid_sw1} : ACT : LINK UP : 4x : 200 : 104 : RS : NO-RTR : '
                f'1.0e-10 : 1.0e-17 : 1.0e-18 : 0 : 0 : "MF0;{sw1}:MQM9700/U{p}"'
            )
        # sw3p1 <-> sw2: Good BER on sw1:sw3p1, DOWN on sw2:sw1p1
        ext_lines.append(
            f'SW : sw3p1 : 5 : {g_sw1} : {lid_sw1} : ACT : LINK UP : 4x : 200 : {lid_sw2} : RS : NO-RTR : '
            f'1.0e-10 : 1.0e-17 : 1.0e-18 : 0 : 0 : "MF0;{sw1}:MQM9700/U{p}"'
        )
        ext_lines.append(
            f'SW : sw1p1 : 1 : {g_sw2} : {lid_sw2} : DOWN : POLLING : 4x : 200 : 0 : RS : NO-RTR : '
            f'NA : NA : NA : 0 : 0 : "MF0;{sw2}:MQM9700/U{p}"'
        )

    for h_idx, h_name in ((30, "gpu-node01 mlx5_0"), (31, "gpu-node01 mlx5_1"),
                          (40, "gpu-node02 mlx5_0"), (41, "gpu-node02 mlx5_1")):
        for p in range(1, planes + 1):
            nodes_csv.append(f"0x0200000000000{h_idx}{p},1,{h_name},0x0200000000000{h_idx}0")
    nodes_csv.append("END_NODES")

    # Cables telemetry: test 0.0C temperature preservation + optical power lanes + thresholds
    cables_text = (
        f"{ts_header}"
        f"Port=1 Lid=0xb Port Name={sw1}/U1/sw1p1\n"
        "PN: MMA4Z00-NS\n"
        "SN: MT2601X00001\n"
        "FW Version: 1.2.3\n"
        "Temperature: 0.0C\n"
        "AlarmTemperatureHighThresh: 75C\n"
        "AlarmTemperatureLowThresh: -5C\n"
        "RXPowerHighThresh: 3.1623\n"
        "RXPowerLowThresh: 0.1\n"
        "TXPowerHighThresh: 3.1623\n"
        "TXPowerLowThresh: 0.1\n"
        "RX0 Power: 1.00 mW, 0.25 dBm\n"
        "RX1 Power: 1.00 mW, 0.15 dBm\n"
        "TX0 Power: 1.20 mW, 0.79 dBm\n"
        "TX1 Power: 1.15 mW, 0.61 dBm\n"
        f"Port=2 Lid=0xb Port Name={sw1}/U1/sw1p2\n"
        "PN: MMA4Z00-NS\n"
        "SN: MT2601X00002\n"
        "Temperature: 52.5C\n"
    )

    pm_agg_text = (
        f"{ts_header}"
        f"APort=1 Host={sw1} Label=sw1p1 Lid=0xb\n"
        "link_downed_counter_extended0=0\n"
        "port_rcv_data_extended0=100\n"
        "port_xmit_data_extended0=200\n"
        "port_rcv_errors_extended0=0\n"
        "port_xmit_discards_extended0=0\n"
        "port_xmit_wait_extended0=3\n"
        f"APort=2 Host={sw1} Label=sw1p2 Lid=0xb\n"
        "link_downed_counter_extended0=4\n"
    )

    members = {
        "ibdiagnet2/ibdiagnet2.iblinkinfo": ("\n".join(iblink_lines) + "\n").encode("utf-8"),
        "ibdiagnet2/ibdiagnet2.net_dump": ("\n".join(net_dump_lines) + "\n").encode("utf-8"),
        "ibdiagnet2/ibdiagnet2.net_dump_ext": ("\n".join(ext_lines) + "\n").encode("utf-8"),
        "ibdiagnet2/ibdiagnet2.db_csv": ("\n".join(nodes_csv) + "\n").encode("utf-8"),
        "ibdiagnet2/ibdiagnet2.cables": cables_text.encode("utf-8"),
        "ibdiagnet2/ibdiagnet2.pm_agg": pm_agg_text.encode("utf-8"),
    }
    if planes > 1:
        members["ibdiagnet2/ibdiagnet2.aports"] = b"APort=1\n"
    return members


class Bug02AndColumnsTests(unittest.TestCase):
    """BUG-02 (`SITE01-` prefix), `.11 §4 PEER` (`Expected_DstDevice_Alias`), `.11 §5 LOCATION` (`SU/POD`), and `Q-171`."""

    def test_bug02_site_prefix_regex_and_device_aliases_resolve_cleanly(self):
        with tempfile.TemporaryDirectory() as folder, isolated_tool_imports(IBDIAGNET_ROOT) as load:
            root = Path(folder)
            topology = load("lib.topology")
            self.assertEqual("ib-leaf01", topology._device_suffix_key("SITE01-ib-leaf01"))
            self.assertEqual("ib-leaf02", topology._device_suffix_key("DC002A-ib-leaf02"))
            self.assertEqual("ib-leaf03", topology._device_suffix_key("PG21-ib-leaf03"))
            self.assertEqual("ew-leaf001", topology._device_suffix_key("ew-leaf001"))
            self.assertEqual("site01-", topology._device_suffix_key("SITE01-"))

            planned = topology.pd.DataFrame([
                {
                    "SrcDevice": "SITE01-ib-leaf01", "SrcPort_Alias": "sw1p1", "SrcPort": "sw1p1",
                    "DstDevice": "SITE01-gpu01", "DstPort_Alias": "IB1", "DstPort": "mlx5_0",
                    "SrcType": "switch", "DstType": "host", "Source-Ref": "CL!2",
                },
                {
                    "SrcDevice": "ib-leaf02", "SrcPort_Alias": "sw1p1", "SrcPort": "sw1p1",
                    "DstDevice": "gpu-canonical-02", "DstPort_Alias": "IB1", "DstPort": "mlx5_0",
                    "SrcType": "switch", "DstType": "host", "Source-Ref": "CL!3",
                },
            ])
            actual = topology.pd.DataFrame([
                {
                    "SrcDevice": "ib-leaf01", "SrcPort": "sw1p1",
                    "DstDevice": "gpu01", "DstPort": "mlx5_0", "_dst_is_sw": False,
                },
                {
                    "SrcDevice": "ib-leaf02", "SrcPort": "sw1p1",
                    "DstDevice": "gpu-live-alias-02", "DstPort": "mlx5_0", "_dst_is_sw": False,
                },
            ])
            alias_csv = root / "04-device-aliases.csv"
            alias_csv.write_text(
                "P2P Device Name,Alias\ngpu-canonical-02,gpu-live-alias-02\n",
                encoding="utf-8",
            )
            from tools.device_identity import read_device_aliases
            aliases = read_device_aliases(alias_csv, allow_missing=False)
            compared = topology.compare_links(actual, planned, aliases=aliases)
            self.assertEqual(2, len(compared.matching))
            self.assertTrue(compared.miswired.empty)
            self.assertTrue(compared.missing.empty)
            self.assertTrue(compared.undefined.empty)

    def test_xlsx_su_pod_and_expected_dst_alias_columns_without_polluting_wire_json(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            cvt = build_standard_4sheet_cvt(root / "site-cvt.xlsx", prefix="SITE01-")
            cvt_record = write_seven_role_provenance(cvt, root)
            p2p_sha = cvt_record["sources"]["p2p"]["sha256"]

            loc_json = root / "site-location.json"
            write_location_json(
                loc_json,
                {
                    "schema": "p2p-device-locations-v1",
                    "schema_version": 1,
                    "source_p2p": {"path": cvt_record["sources"]["p2p"]["resolved_path"], "sha256": p2p_sha},
                    "sheet_name": "BasicData",
                    "status": "ok",
                    "locations": {"site01-ib-leaf01": "SU2", "site01-ib-spine01": "Core"},
                    "scoped_locations": {"ib:site01-ib-leaf01": "SU2", "ib:site01-ib-spine01": "Core"},
                    "diagnostics": [],
                },
            )
            alias_csv = root / "04-device-aliases.csv"
            alias_csv.write_text(
                "P2P Device Name,Alias\n"
                "gpu-node01,GPU01-BMC-ALIAS\n"
                "gpu-node01,GPU01-OS-ALIAS\n"
                "SITE01-ib-spine01,SPINE01-ALIAS\n",
                encoding="utf-8",
            )
            # Live snapshot reports bare `ib-leaf01` and `ib-spine01` (exercises BUG-02 SITE01- resolution too!)
            tgz = write_tar_gz(root / "ibdiagnet2.tgz", build_synthetic_ibdiagnet_members(planes=4))
            report = root / "report.xlsx"
            payload = root / "ib-cvt.json"

            proc = subprocess.run(
                [
                    sys.executable, "-B", str(ANALYZER_PY),
                    "--ibdiagnet", str(tgz),
                    "--p2p", str(cvt),
                    "--output", str(report),
                    "--payload-json", str(payload),
                    "--collected-epoch", "1797465600.0",
                    "--device-aliases", str(alias_csv),
                    "--location-json", str(loc_json),
                ],
                cwd=root, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
            self.assertTrue(report.is_file())
            self.assertTrue(payload.is_file())
            self.assertEqual(cvt_record["cvt_sha256"], read_report_provenance(report)["expected_topology_sha256"])

            wb = openpyxl.load_workbook(report, read_only=True, data_only=True)
            try:
                match_rows = list(wb["Matching_Links"].values)
                miswire_rows = list(wb["Miswired_Links"].values)
                missing_rows = list(wb["Missing_Links"].values)
                undef_rows = list(wb["Undefined_Links"].values)

                # Matching_Links: ID at col 0, SU/POD at col 1, DstDevice_Alias right after DstDevice
                self.assertEqual("ID", match_rows[0][0])
                self.assertEqual("SU/POD", match_rows[0][1])
                dst_idx = match_rows[0].index("DstDevice")
                self.assertEqual("DstDevice_Alias", match_rows[0][dst_idx + 1])
                by_port = {r[match_rows[0].index("SrcPort")]: r for r in match_rows[1:]}
                self.assertEqual("SU2", by_port["sw1p1"][1])
                self.assertEqual("GPU01-BMC-ALIAS, GPU01-OS-ALIAS", by_port["sw1p1"][dst_idx + 1])
                self.assertEqual("", by_port["sw2p1"][dst_idx + 1] or "")

                # Miswired_Links: ID at col 0, SU/POD at col 1, Expected_DstDevice_Alias right after Expected_DstDevice
                self.assertEqual("ID", miswire_rows[0][0])
                self.assertEqual("SU/POD", miswire_rows[0][1])
                exp_idx = miswire_rows[0].index("Expected_DstDevice")
                self.assertEqual("Expected_DstDevice_Alias", miswire_rows[0][exp_idx + 1])
                self.assertEqual("SU2", miswire_rows[1][1])
                self.assertEqual("SPINE01-ALIAS", miswire_rows[1][exp_idx + 1])

                # Missing_Links: ID at col 0, SU/POD at col 1, Expected_DstDevice_Alias right after Expected_DstDevice
                self.assertEqual("ID", missing_rows[0][0])
                self.assertEqual("SU/POD", missing_rows[0][1])
                miss_exp_idx = missing_rows[0].index("Expected_DstDevice")
                self.assertEqual("Expected_DstDevice_Alias", missing_rows[0][miss_exp_idx + 1])
                self.assertEqual("SU2", missing_rows[1][1])

                # Undefined_Links: ID at col 0, SU/POD at col 1, NO Expected_DstDevice_Alias
                self.assertEqual("ID", undef_rows[0][0])
                self.assertEqual("SU/POD", undef_rows[0][1])
                self.assertNotIn("Expected_DstDevice_Alias", undef_rows[0])
            finally:
                wb.close()

            # Wire JSON must NEVER contain SU/POD or Expected_DstDevice_Alias, and keeps DC Floor Layout su_number
            raw_json = payload.read_text(encoding="utf-8")
            self.assertNotIn("SU/POD", raw_json)
            self.assertNotIn("Expected_DstDevice_Alias", raw_json)
            circuits = json.loads(raw_json)
            self.assertEqual(5, len(circuits))
            self.assertEqual("SU-A", circuits[0]["a_endpoint"]["su_number"])

            # Stale location.json (wrong source_p2p.sha256) must fail closed
            stale_loc = root / "stale-location.json"
            write_location_json(
                stale_loc,
                {
                    "schema": "p2p-device-locations-v1",
                    "schema_version": 1,
                    "source_p2p": {"path": "/stale/p2p.xlsx", "sha256": "0" * 64},
                    "sheet_name": "BasicData",
                    "status": "ok",
                    "locations": {},
                    "scoped_locations": {},
                    "diagnostics": [],
                },
            )
            bad_proc = subprocess.run(
                [
                    sys.executable, "-B", str(ANALYZER_PY),
                    "--ibdiagnet", str(tgz), "--p2p", str(cvt),
                    "--output", str(root / "bad-report.xlsx"),
                    "--location-json", str(stale_loc),
                ],
                cwd=root, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertNotEqual(0, bad_proc.returncode)
            self.assertFalse((root / "bad-report.xlsx").exists())

    def test_q171_pre_template_cvt_sidecar_emits_explicit_remedy_and_direct_no_args_refuses(self):
        # 1) Direct analyze.py without arguments refuses to usurp active project (exits 2)
        direct = subprocess.run(
            [sys.executable, "-B", str(ANALYZER_PY)],
            cwd=ROOT, capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(2, direct.returncode)
        self.assertIn("usage", (direct.stdout + direct.stderr).casefold())

        # 2) Q-171: 6-role pre-template CVT sidecar emits exact [CVT-REMEDY] line to stderr and preserves bytes
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            cvt = build_standard_4sheet_cvt(root / "legacy-cvt.xlsx")
            write_seven_role_provenance(cvt, root)
            sc = sidecar_path(cvt)
            rec = json.loads(sc.read_text(encoding="utf-8"))
            del rec["sources"]["cvt_template"]
            sc_bytes = (json.dumps(rec, sort_keys=True) + "\n").encode("utf-8")
            sc.write_bytes(sc_bytes)
            cvt_bytes = cvt.read_bytes()

            iblink = root / "iblinkinfo.log"
            iblink.write_text(
                'Switch: 0x1 MF0;ib-leaf01:MQM9700/U1:\n'
                ' 10 1[  ] ==( 4X 200 Gbps Active / LinkUp )==> 20 1[  ] "gpu-node01 mlx5_0"\n',
                encoding="utf-8",
            )
            out_report = root / "refused-report.xlsx"
            out_json = root / "refused-ib-cvt.json"
            proc = subprocess.run(
                [
                    sys.executable, "-B", str(VALIDATOR_PY),
                    "--iblinkinfo", str(iblink),
                    "--p2p", str(cvt),
                    "--output", str(out_report),
                    "--payload-json", str(out_json),
                ],
                cwd=root, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertNotEqual(0, proc.returncode)
            self.assertIn("[CVT-REMEDY]", proc.stderr)
            self.assertIn("cvt_template", proc.stderr)
            self.assertIn("DAY0-Prepare/11-load.py", proc.stderr)
            self.assertFalse(out_report.exists())
            self.assertFalse(out_json.exists())
            self.assertEqual(cvt_bytes, cvt.read_bytes())
            self.assertEqual(sc_bytes, sc.read_bytes())

    def test_managed_analyze_tool_no_args_selects_newest_qualified_ufm_snapshot_and_stays_idempotent(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            http_root = root / "http"
            project = http_root / "DAY0-Prepare/site-a"
            p2p_out = project / "99-output-p2p"
            ufm_dir = project / "99-output-monitor/infiniband/ufm-ibdiagnet"
            p2p_out.mkdir(parents=True)
            ufm_dir.mkdir(parents=True)
            (http_root / "DAY0-Prepare/activate-project").symlink_to("site-a")

            # Stage managed monitor/analyze-tool symlink and analyzer tree inside isolated http_root
            mon_dir = http_root / "infiniband/monitor"
            mon_dir.mkdir(parents=True)
            (mon_dir / "99-output-p2p").symlink_to("../../DAY0-Prepare/activate-project/99-output-p2p")
            tool_dir = http_root / "tools/ibdiagnet-analyze-tool"
            tool_dir.parent.mkdir(parents=True)
            tool_dir.symlink_to(ROOT / "tools/ibdiagnet-analyze-tool", target_is_directory=True)
            (http_root / "tools/project_contract.py").symlink_to(ROOT / "tools/project_contract.py")
            (http_root / "tools/device_identity.py").symlink_to(ROOT / "tools/device_identity.py")
            (http_root / "ztp/tools").mkdir(parents=True)
            for shared in ("ib_topology_provenance.py", "p2p_standardize.py", "topology_rules.py"):
                (http_root / "ztp/tools" / shared).symlink_to(ROOT / "ztp/tools" / shared)
            (http_root / "tools/p2p_project_rules.py").symlink_to(ROOT / "tools/p2p_project_rules.py")
            managed_link = mon_dir / "analyze-tool"
            managed_link.symlink_to("../../tools/ibdiagnet-analyze-tool/analyze.py")

            cvt = build_standard_4sheet_cvt(p2p_out / "site-cvt.xlsx")
            cvt_rec = write_seven_role_provenance(cvt, root)
            (project / "p2p.xlsx").symlink_to(cvt_rec["sources"]["p2p"]["resolved_path"])
            (project / "04-device-aliases.csv").write_text(
                "P2P Device Name,Alias\ngpu-node01,GPU01-MANAGED-ALIAS\n",
                encoding="utf-8",
            )
            write_location_json(
                p2p_out / "p2p-location.json",
                {
                    "schema": "p2p-device-locations-v1",
                    "schema_version": 1,
                    "source_p2p": {
                        "path": cvt_rec["sources"]["p2p"]["resolved_path"],
                        "sha256": cvt_rec["sources"]["p2p"]["sha256"],
                    },
                    "sheet_name": "BasicData",
                    "status": "ok",
                    "locations": {"ib-leaf01": "SU9"},
                    "scoped_locations": {"ib:ib-leaf01": "SU9"},
                    "diagnostics": [],
                },
            )

            # Qualified older snapshot
            good_run = "20261216-1100-prod-1111111111111111"
            good_tgz = write_tar_gz(ufm_dir / f"{good_run}_ufm_01_ibdiagnet2.tgz", build_synthetic_ibdiagnet_members(planes=4))
            (ufm_dir / f"{good_run}_ufm_01_ibdiagnet2.done").write_text(
                f"result=ok\nrun_id={good_run}\nhostname=ufm_01.site.example\nsha256={sha256_file(good_tgz)}\n",
                encoding="utf-8",
            )
            # Newer disqualified snapshots: failed .done, wrong sha256, .part, daily archive
            bad_fail = "20261216-1130-prod-2222222222222222"
            write_tar_gz(ufm_dir / f"{bad_fail}_ufm_01_ibdiagnet2.tgz", build_synthetic_ibdiagnet_members(planes=4))
            (ufm_dir / f"{bad_fail}_ufm_01_ibdiagnet2.done").write_text(f"result=failed\nrun_id={bad_fail}\n", encoding="utf-8")

            bad_sha = "20261216-1145-prod-3333333333333333"
            write_tar_gz(ufm_dir / f"{bad_sha}_ufm_01_ibdiagnet2.tgz", build_synthetic_ibdiagnet_members(planes=4))
            (ufm_dir / f"{bad_sha}_ufm_01_ibdiagnet2.done").write_text(
                f"result=ok\nrun_id={bad_sha}\nsha256={'0' * 64}\n", encoding="utf-8"
            )
            (ufm_dir / "20261216-1155-prod-4444444444444444_ufm_01_ibdiagnet2.tgz.part").write_bytes(b"part")
            (ufm_dir / "20261216-daily.tar.gz").write_bytes(b"daily")

            # Run managed analyze-tool with NO arguments from inside infiniband/monitor (`./analyze-tool`)
            run1 = subprocess.run(
                [sys.executable, "-B", "./analyze-tool"],
                cwd=mon_dir, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, run1.returncode, run1.stdout + run1.stderr)
            expected_report = p2p_out / f"{good_run}_ufm_01-ibdiagnet-topology-validation.xlsx"
            self.assertTrue(expected_report.is_file(), run1.stdout + run1.stderr)
            self.assertFalse((p2p_out / f"{bad_fail}_ufm_01-ibdiagnet-topology-validation.xlsx").exists())
            self.assertFalse((p2p_out / f"{bad_sha}_ufm_01-ibdiagnet-topology-validation.xlsx").exists())

            first_bytes = expected_report.read_bytes()
            wb = openpyxl.load_workbook(expected_report, read_only=True, data_only=True)
            try:
                m_rows = list(wb["Matching_Links"].values)
                self.assertEqual("ID", m_rows[0][0])
                self.assertEqual("SU9", m_rows[1][1])
                self.assertEqual("GPU01-MANAGED-ALIAS", m_rows[1][m_rows[0].index("DstDevice") + 1])
            finally:
                wb.close()

            # Second no-arg invocation skips cleanly with zero byte modification!
            run2 = subprocess.run(
                [sys.executable, "-B", "./analyze-tool"],
                cwd=mon_dir, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, run2.returncode, run2.stdout + run2.stderr)
            self.assertIn("[SKIPPED]", run2.stdout)
            self.assertEqual(first_bytes, expected_report.read_bytes())


class QIbCompareAndPayloadTests(unittest.TestCase):
    """`ND-012-001`, `ND-012-002`, `ND-012-003`, `ND-012-004`, `ND-012-007`, and `Q-IB-COMPARE` parity."""

    def test_nd_012_001_compare_cvt_payloads_detects_field_diff_swapped_az_and_duplicate_id(self):
        with isolated_tool_imports(IBDIAGNET_ROOT) as load:
            topology = load("lib.topology")
            cid1 = expected_circuit_id("ib", "sw-a", "sw1p1", "host-1", "IB1")
            cid2_fwd = expected_circuit_id("ib", "sw-a", "sw1p2", "sw-b", "sw1p2")
            cid2_rev = expected_circuit_id("ib", "sw-b", "sw1p2", "sw-a", "sw1p2")
            cid_dup = expected_circuit_id("ib", "sw-a", "sw1p3", "host-2", "IB1")

            def make_rec(cid, a_n, a_p, z_n, z_p, status="Pass", report="Ok", temp=40.0):
                return {
                    "circuit_id": cid,
                    "status": status,
                    "healthy": True if status == "Pass" else False if status == "Fail" else None,
                    "protocol": "ib",
                    "a_endpoint": {
                        "node": a_n, "port": a_p, "display_port": a_p,
                        "report": report, "remediation_action": "", "port_status": "up",
                        "actual_node": a_n, "actual_port": a_p,
                        "advanced_stats": {"temp_stats": {"module_temperature": temp}, "ber_stats": {"ber_status": "Good"}},
                    },
                    "z_endpoint": {
                        "node": z_n, "port": z_p, "display_port": z_p,
                        "report": None, "remediation_action": "", "port_status": "up",
                        "actual_node": z_n, "actual_port": z_p,
                        "advanced_stats": {"temp_stats": {"module_temperature": None}, "ber_stats": {"ber_status": "Good"}},
                    },
                }

            old_list = [
                make_rec(cid1, "sw-a", "sw1p1", "host-1", "IB1", status="Pass", report="Ok", temp=40.0),
                make_rec(cid2_fwd, "sw-a", "sw1p2", "sw-b", "sw1p2"),
                make_rec(cid_dup, "sw-a", "sw1p3", "host-2", "IB1"),
            ]
            new_list = [
                # Same circuit_id, status/report and telemetry differ
                make_rec(cid1, "sw-a", "sw1p1", "host-1", "IB1", status="Fail", report="Media Unplugged", temp=55.0),
                # Swapped A/Z endpoints -> different circuit_id on same physical pair
                make_rec(cid2_rev, "sw-b", "sw1p2", "sw-a", "sw1p2"),
                # Duplicate circuit_id in new_list (must NOT be silently overwritten by dict!)
                make_rec(cid_dup, "sw-a", "sw1p3", "host-2", "IB1", status="Pass"),
                make_rec(cid_dup, "sw-a", "sw1p3", "host-2", "IB1", status="Fail", report="Wrong-port"),
            ]

            diff = topology.compare_cvt_payloads(old_list, new_list)
            self.assertEqual(1, len(diff["duplicate_circuit_id"]))
            self.assertEqual(cid_dup, diff["duplicate_circuit_id"][0]["circuit_id"])
            self.assertEqual(1, len(diff["direction_swapped"]))
            self.assertEqual(cid2_fwd, diff["direction_swapped"][0]["old_circuit_id"])
            self.assertEqual(cid2_rev, diff["direction_swapped"][0]["new_circuit_id"])
            self.assertTrue(any(d["circuit_id"] == cid1 for d in diff["status_or_report_diff"]))
            self.assertTrue(any(d["circuit_id"] == cid1 for d in diff["telemetry_field_diff"]))
            self.assertGreaterEqual(len(diff["unexplained_diffs"]), 3)

            # iblinkinfo-only degraded mode is explicitly classified out of dual-side parity denominator
            deg = topology.compare_cvt_payloads([], new_list[:1], degraded_iblinkinfo=True)
            self.assertEqual("iblinkinfo_only_not_applicable", deg["mode"])

    def test_q_ib_compare_real_xdr_and_ndr_parity_plus_nd_012_002_wire_contracts(self):
        # Verify locked generate_report.py has not been altered by half a byte
        self.assertEqual(LOCKED_GEN_REPORT_SHA256, sha256_file(LOCKED_GEN_REPORT))
        runner = load_locked_runner()
        mapping_cfg = json.loads(LOCKED_MAPPING.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as folder, isolated_tool_imports(IBDIAGNET_ROOT) as load:
            root = Path(folder).resolve()
            topology = load("lib.topology")
            cvt = build_standard_4sheet_cvt(root / "parity-cvt.xlsx")

            # --- 1) XDR (4-plane) side-by-side parity against locked generate_report.py ---
            xdr_tgz = write_tar_gz(root / "xdr_ibdiagnet2.tgz", build_synthetic_ibdiagnet_members(planes=4))
            old_xdr_json = root / "old-xdr.json"
            new_xdr_json = root / "new-xdr.json"
            new_xdr_xlsx = root / "new-xdr.xlsx"

            old_proc = subprocess.run(
                [
                    sys.executable, "-B", str(LOCKED_GEN_REPORT),
                    "--p2p", str(cvt), "--ibdiagnet-tar", str(xdr_tgz),
                    "--output", str(old_xdr_json), "--force",
                ],
                cwd=root, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, old_proc.returncode, old_proc.stderr)

            new_proc = subprocess.run(
                [
                    sys.executable, "-B", str(ANALYZER_PY),
                    "--ibdiagnet", str(xdr_tgz), "--p2p", str(cvt),
                    "--output", str(new_xdr_xlsx), "--payload-json", str(new_xdr_json),
                ],
                cwd=root, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, new_proc.returncode, new_proc.stdout + new_proc.stderr)

            old_xdr = json.loads(old_xdr_json.read_text(encoding="utf-8"))
            new_xdr = json.loads(new_xdr_json.read_text(encoding="utf-8"))
            parity_xdr = topology.compare_cvt_payloads(old_xdr, new_xdr)
            self.assertEqual([], parity_xdr["unexplained_diffs"], json.dumps(parity_xdr, indent=2))
            self.assertEqual([], parity_xdr["duplicate_circuit_id"])
            self.assertEqual([], parity_xdr["direction_swapped"])
            self.assertEqual([], parity_xdr["old_only"])
            self.assertEqual([], parity_xdr["new_only"])
            self.assertEqual([], parity_xdr["status_or_report_diff"])

            # ND-012-002 independent expectations on the 5 XDR circuits
            by_cid = {c["circuit_id"]: c for c in new_xdr}
            cid_ok = expected_circuit_id("ib", "ib-leaf01", "sw1p1", "gpu-node01", "IB1")
            cid_ber = expected_circuit_id("ib", "ib-leaf01", "sw1p2", "gpu-node01", "IB2")
            cid_no_ber = expected_circuit_id("ib", "ib-leaf01", "sw2p1", "gpu-node02", "IB1")
            cid_plane_down = expected_circuit_id("ib", "ib-leaf01", "sw2p2", "gpu-node02", "IB2")
            cid_wrong_port = expected_circuit_id("ib", "ib-leaf01", "sw3p1", "ib-spine01", "sw1p1")

            # (a) 4 planes UP + Good BER + 0.0C module temp
            c1 = by_cid[cid_ok]
            self.assertEqual(("Pass", True, "Ok", ""), (
                c1["status"], c1["healthy"], c1["a_endpoint"]["report"], c1["a_endpoint"]["remediation_action"]
            ))
            self.assertEqual(0.0, c1["a_endpoint"]["advanced_stats"]["temp_stats"]["module_temperature"])
            self.assertIsNotNone(c1["a_endpoint"]["advanced_stats"]["temp_stats"]["module_temperature"])
            self.assertEqual("Good", c1["a_endpoint"]["advanced_stats"]["ber_stats"]["ber_status"])
            self.assertEqual("nic_ib0", c1["z_endpoint"]["custom_nic_name"])
            self.assertEqual("mlx5_0", c1["z_endpoint"]["rdma_name"])
            self.assertEqual("0", c1["a_endpoint"]["advanced_stats"]["linkdown_counter"])
            self.assertEqual([0.25, 0.15], c1["a_endpoint"]["advanced_stats"]["power_stats"]["rx_power_lane"])

            # (b) High BER -> Fail + Anomalous-port
            c2 = by_cid[cid_ber]
            self.assertEqual(("Fail", False, "Anomalous-port (Signal, Temperature)", "Bad"), (
                c2["status"], c2["healthy"], c2["a_endpoint"]["report"],
                c2["a_endpoint"]["advanced_stats"]["ber_stats"]["ber_status"],
            ))

            # (c) Missing BER (NA) -> status=None, report=None, ber_status=None, BER values=None (never "0"!)
            c3 = by_cid[cid_no_ber]
            self.assertEqual((None, None, None, "No Report"), (
                c3["status"], c3["healthy"], c3["a_endpoint"]["report"], c3["a_endpoint"]["report_status"]
            ))
            self.assertEqual(
                (None, None, None, None),
                (
                    c3["a_endpoint"]["advanced_stats"]["ber_stats"]["raw_ber"],
                    c3["a_endpoint"]["advanced_stats"]["ber_stats"]["effective_ber"],
                    c3["a_endpoint"]["advanced_stats"]["ber_stats"]["symbol_ber"],
                    c3["a_endpoint"]["advanced_stats"]["ber_stats"]["ber_status"],
                ),
            )
            self.assertIsNone(c3["a_endpoint"]["advanced_stats"]["power_stats"]["rx_power_lane"])

            # (d) 1 of 4 XDR planes DOWN -> Media Unplugged, Fail
            c4 = by_cid[cid_plane_down]
            self.assertEqual(("Fail", False, "Media Unplugged", "down"), (
                c4["status"], c4["healthy"], c4["a_endpoint"]["report"], c4["a_endpoint"]["port_status"]
            ))

            # (e) Wrong port -> Wrong-port, Fail
            c5 = by_cid[cid_wrong_port]
            self.assertEqual(("Fail", False, "Wrong-port"), (
                c5["status"], c5["healthy"], c5["a_endpoint"]["report"]
            ))

            # Verify locked engine dual read paths (CvtReportAdapter + mapped_json_values)
            adapted_all = runner.CvtReportAdapter().normalize(new_xdr, include_healthy=True)
            self.assertEqual(5, len(adapted_all))
            mapped_table = runner.mapped_json_values(new_xdr, mapping_cfg["cvt_import"], None)
            self.assertEqual(6, len(mapped_table))  # header + 5 rows

            # --- 2) NDR (1-plane) adaptive expected_planes=1 parity ---
            ndr_tgz = write_tar_gz(root / "ndr_ibdiagnet2.tgz", build_synthetic_ibdiagnet_members(planes=1))
            old_ndr_1p_json = root / "old-ndr-1p.json"
            old_ndr_4p_json = root / "old-ndr-4p.json"
            new_ndr_json = root / "new-ndr.json"
            new_ndr_xlsx = root / "new-ndr.xlsx"

            subprocess.run(
                [sys.executable, "-B", str(LOCKED_GEN_REPORT), "--p2p", str(cvt),
                 "--ibdiagnet-tar", str(ndr_tgz), "--expected-planes", "1",
                 "--output", str(old_ndr_1p_json), "--force"],
                cwd=root, capture_output=True, text=True, timeout=60, check=True,
            )
            subprocess.run(
                [sys.executable, "-B", str(LOCKED_GEN_REPORT), "--p2p", str(cvt),
                 "--ibdiagnet-tar", str(ndr_tgz),
                 "--output", str(old_ndr_4p_json), "--force"],
                cwd=root, capture_output=True, text=True, timeout=60, check=True,
            )
            ndr_proc = subprocess.run(
                [sys.executable, "-B", str(ANALYZER_PY), "--ibdiagnet", str(ndr_tgz),
                 "--p2p", str(cvt), "--output", str(new_ndr_xlsx), "--payload-json", str(new_ndr_json)],
                cwd=root, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, ndr_proc.returncode, ndr_proc.stdout + ndr_proc.stderr)

            new_ndr = json.loads(new_ndr_json.read_text(encoding="utf-8"))
            # Against 1-plane reference: 0 diffs at all
            parity_ndr_exact = topology.compare_cvt_payloads(
                json.loads(old_ndr_1p_json.read_text(encoding="utf-8")), new_ndr
            )
            self.assertEqual([], parity_ndr_exact["unexplained_diffs"])
            # Against hardcoded 4-plane old default: diffs are 100% attributed to adaptive expected_planes, 0 unexplained
            parity_ndr_attr = topology.compare_cvt_payloads(
                json.loads(old_ndr_4p_json.read_text(encoding="utf-8")), new_ndr,
                expected_planes_override=True,
            )
            self.assertEqual([], parity_ndr_attr["unexplained_diffs"])
            self.assertGreater(len(parity_ndr_attr["attributed_improvements"]), 0)

    def test_nd_012_003_iblinkinfo_only_preserves_connectivity_without_false_pass(self):
        runner = load_locked_runner()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            cvt = write_xlsx_workbook(
                root / "iblink-cvt.xlsx",
                [
                    ("Nodes", [
                        ("FabricId", "Rack", "Unit", "NodeName", "NodeType", "NodeModel", "ServerProfile", "Managed"),
                        ("f1", "R01", 40, "ib-leaf01", "switch", "MQM9700", "", "yes"),
                        ("f1", "R02", 10, "gpu-node01", "host", "B300", "SMC_B300_CX8", "no"),
                        ("f1", "R02", 12, "gpu-node02", "host", "B300", "SMC_B300_CX8", "no"),
                    ]),
                    ("DC Floor Layout", [
                        ("DataHall", "ScalableUnit", "Rack"),
                        ("DH1", "SU1", "R01"),
                        ("DH1", "SU1", "R02"),
                    ]),
                    ("Links", [
                        ("Protocol", "A-Node", "A-Port", "Z-Node", "Z-Port", "Source-Ref"),
                        ("ib", "ib-leaf01", "sw1p1", "gpu-node01", "IB1", "CL!2"),  # physically UP & matched
                        ("ib", "ib-leaf01", "sw1p2", "gpu-node01", "IB2", "CL!3"),  # physically DOWN
                        ("ib", "ib-leaf01", "sw2p1", "gpu-node02", "IB1", "CL!4"),  # miswired neighbor
                    ]),
                    ("Server Profile", [
                        ("ServerProfile", "PhysicalPort", "RDMAName", "CustomNICName", "NICOSName", "PCIAddress"),
                        ("SMC_B300_CX8", "IB1", "mlx5_0", "nic0", "ibp0", "0000:19:00.0"),
                        ("SMC_B300_CX8", "IB2", "mlx5_1", "nic1", "ibp1", "0000:2a:00.0"),
                    ]),
                ],
            )
            iblink = root / "20261216-1200-prod-0123456789abcdef_ufm01_iblinkinfo.log"
            iblink.write_text(
                "Switch: 0x0200000000000101 MF0;ib-leaf01:MQM9700/U1:\n"
                ' 10 1[  ] ==( 4X 200 Gbps Active / LinkUp )==> 101 1[  ] "gpu-node01 mlx5_0"\n'
                ' 10 2[  ] ==( Down / Polling )==> [  ] ""\n'
                ' 10 3[  ] ==( 4X 200 Gbps Active / LinkUp )==> 199 1[  ] "wrong-host mlx5_9"\n',
                encoding="utf-8",
            )
            out_xlsx = root / "iblink-report.xlsx"
            out_json = root / "iblink-cvt.json"
            proc = subprocess.run(
                [
                    sys.executable, "-B", str(ANALYZER_PY),
                    "--iblinkinfo", str(iblink), "--p2p", str(cvt),
                    "--output", str(out_xlsx), "--payload-json", str(out_json),
                    "--collected-epoch", "1797465600.0",
                ],
                cwd=root, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
            circuits = json.loads(out_json.read_text(encoding="utf-8"))
            by_port = {c["a_endpoint"]["port"]: c for c in circuits}

            # Physically UP link in iblinkinfo-only: actual endpoints & port_status="up" preserved, NEVER "Pass"!
            up_c = by_port["sw1p1"]
            self.assertIsNone(up_c["status"])
            self.assertIsNone(up_c["healthy"])
            self.assertEqual("up", up_c["a_endpoint"]["port_status"])
            self.assertEqual("ib-leaf01", up_c["a_endpoint"]["actual_node"])
            self.assertEqual("sw1p1", up_c["a_endpoint"]["actual_port"])
            self.assertEqual("gpu-node01", up_c["z_endpoint"]["actual_node"])
            self.assertEqual("mlx5_0", up_c["z_endpoint"]["actual_port"])
            self.assertIsNone(up_c["a_endpoint"]["report"])
            self.assertEqual("No Report", up_c["a_endpoint"]["report_status"])
            self.assertEqual(1797465600.0, up_c["a_endpoint"]["last_update"])
            for field in ("raw_ber", "effective_ber", "symbol_ber", "ber_status"):
                self.assertIsNone(up_c["a_endpoint"]["advanced_stats"]["ber_stats"][field])
            self.assertIsNone(up_c["a_endpoint"]["advanced_stats"]["cable_sn"])
            self.assertIsNone(up_c["a_endpoint"]["advanced_stats"]["power_stats"]["rx_power_lane"])

            # Physically DOWN and Wrong-neighbor still emit Fail!
            self.assertEqual(("Fail", "Media Unplugged"), (by_port["sw1p2"]["status"], by_port["sw1p2"]["a_endpoint"]["report"]))
            self.assertEqual(("Fail", "Wrong-neighbor"), (by_port["sw2p1"]["status"], by_port["sw2p1"]["a_endpoint"]["report"]))

            # Adapter accepts the degraded output cleanly
            adapted = runner.CvtReportAdapter().normalize(circuits, include_healthy=True)
            self.assertEqual(3, len(adapted))

    def test_nd_012_004_payload_publish_failure_leaves_no_half_finished_outputs_and_preserves_old_b_group(self):
        with tempfile.TemporaryDirectory() as folder, isolated_tool_imports(IBDIAGNET_ROOT) as load:
            root = Path(folder).resolve()
            validator = load("scripts.validate_ib_topology")
            cvt = build_standard_4sheet_cvt(root / "cvt.xlsx")
            write_seven_role_provenance(cvt, root)
            tgz = write_tar_gz(root / "ibdiagnet2.tgz", build_synthetic_ibdiagnet_members(planes=4))

            old_b_dir = root / "ib-status"
            old_b_dir.mkdir(mode=0o750)
            old_b_path = old_b_dir / "latest-b.json"
            old_b_bytes = b'{"schema":"ib-post-collect-b-v1","run_id":"old-valid-run"}\n'
            old_b_path.write_bytes(old_b_bytes)

            new_xlsx = root / "staged/report.xlsx"
            new_json = root / "staged/ib-cvt.json"
            real_replace = validator.os.replace

            def fail_json_replace(src, dst, *args, **kwargs):
                if str(dst).endswith("ib-cvt.json"):
                    raise OSError("injected payload os.replace failure")
                return real_replace(src, dst, *args, **kwargs)

            with mock.patch.object(validator.os, "replace", side_effect=fail_json_replace):
                with self.assertRaises(SystemExit) as ctx:
                    validator.main([
                        "--ibdiagnet", str(tgz),
                        "--p2p", str(cvt),
                        "--output", str(new_xlsx),
                        "--payload-json", str(new_json),
                    ])
                self.assertNotEqual(0, ctx.exception.code)

            self.assertFalse(new_json.exists())
            self.assertFalse(new_xlsx.exists())
            self.assertFalse(sidecar_path(new_xlsx).exists())
            self.assertEqual([], list((root / "staged").glob(".*tmp*")))
            self.assertEqual(old_b_bytes, old_b_path.read_bytes())

    def test_nd_012_007_nine_unchecked_links_counted_once_each_and_never_pass_in_json(self):
        # 1 server (`amber`) missing all 8 RDMA mappings + 1 server (`birch`) missing 1 RDMA mapping
        # (`IB2`), plus recurring host endpoints; live snapshot even reports active links to `amber` & `birch`.
        links = [
            (f"ib-leaf0{i}", "sw1p1", "amber", f"IB{i}", f"CL!{i + 1}")
            for i in range(1, 9)
        ] + [
            ("ib-leaf09", "sw1p1", "birch", "IB2", "CL!10"),
            # 1 mapped control link on `birch` IB1 -> should be checked and Pass!
            ("ib-leaf09", "sw1p2", "birch", "IB1", "CL!11"),
        ]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            cvt = write_xlsx_workbook(
                root / "unchecked9-cvt.xlsx",
                [
                    ("Nodes", [
                        ("FabricId", "Rack", "Unit", "NodeName", "NodeType", "NodeModel", "ServerProfile", "Managed"),
                        *[("f1", "R01", 40, f"ib-leaf0{i}", "switch", "MQM9700", "", "yes") for i in range(1, 10)],
                        ("f1", "R02", 10, "amber", "host", "B300", "UNMAPPED_8P", "no"),
                        ("f1", "R02", 14, "birch", "host", "B300", "PARTIAL_1P", "no"),
                    ]),
                    ("DC Floor Layout", [("DataHall", "ScalableUnit", "Rack"), ("DH1", "SU1", "R01"), ("DH1", "SU1", "R02")]),
                    ("Links", [
                        ("Protocol", "A-Node", "A-Port", "Z-Node", "Z-Port", "Source-Ref"),
                        *[("ib", sw, sp, h, hp, ref) for sw, sp, h, hp, ref in links],
                    ]),
                    ("Server Profile", [
                        ("ServerProfile", "PhysicalPort", "RDMAName", "CustomNICName", "NICOSName", "PCIAddress"),
                        # UNMAPPED_8P has empty RDMAName on all 8 ports; PARTIAL_1P maps only IB1, lacks IB2
                        *[("UNMAPPED_8P", f"IB{i}", "", f"nic{i}", f"ibp{i}", f"0000:{i:02x}:00.0") for i in range(1, 9)],
                        ("PARTIAL_1P", "IB1", "mlx5_0", "nic0", "ibp0", "0000:19:00.0"),
                        ("PARTIAL_1P", "IB2", "", "nic1", "ibp1", "0000:2a:00.0"),
                    ]),
                ],
            )
            write_seven_role_provenance(cvt, root)

            # Build 1-plane NDR snapshot where every switch port is physically UP & good BER!
            net_dump = ["# Running timestamp : 2026-12-16 12:00:00 +0000"]
            ext = [
                "# Running timestamp : 2026-12-16 12:00:00 +0000",
                "Ty : # : #IB : GUID : LID : Sta : PhysSta : LWA : LSA : Conn LID (#) : "
                "FEC mode : RTR : Raw BER : Effective BER : Symbol BER : Symbol Err : Effective Err : Node Desc",
            ]
            nodes_db = ["START_NODES", "NodeGUID,NodeType,NodeDesc,SystemImageGUID"]
            for i in range(1, 9):
                g = f"0x020000000000090{i}"
                nodes_db.append(f"{g},2,MF0;ib-leaf0{i}:MQM9700/U1,{g}")
                nodes_db.append(f"0x020000000000080{i},1,amber mlx5_{i - 1},0x020000000000080{i}")
                net_dump.append(f'"MF0;ib-leaf0{i}:MQM9700/U1", Mellanox, {g}, LID {10 + i}')
                net_dump.append("# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description")
                net_dump.append(f'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x020000000000080{i} : 1 : {50 + i} : "amber mlx5_{i - 1}"')
                ext.append(f'SW : sw1p1 : 1 : {g} : {10 + i} : ACT : LINK UP : 4x : 200 : {50 + i} : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ib-leaf0{i}:MQM9700/U1"')
            # ib-leaf09 has sw1p1 -> birch mlx5_1 (unmapped IB2) and sw1p2 -> birch mlx5_0 (mapped IB1)
            g9 = "0x0200000000000909"
            nodes_db.extend([
                f"{g9},2,MF0;ib-leaf09:MQM9700/U1,{g9}",
                "0x0200000000000891,1,birch mlx5_1,0x0200000000000891",
                "0x0200000000000890,1,birch mlx5_0,0x0200000000000890",
                "END_NODES",
            ])
            net_dump.extend([
                f'"MF0;ib-leaf09:MQM9700/U1", Mellanox, {g9}, LID 19',
                "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description",
                'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x0200000000000891 : 1 : 91 : "birch mlx5_1"',
                'sw1p2 : 2 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x0200000000000890 : 1 : 90 : "birch mlx5_0"',
            ])
            ext.extend([
                f'SW : sw1p1 : 1 : {g9} : 19 : ACT : LINK UP : 4x : 200 : 91 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ib-leaf09:MQM9700/U1"',
                f'SW : sw1p2 : 2 : {g9} : 19 : ACT : LINK UP : 4x : 200 : 90 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ib-leaf09:MQM9700/U1"',
                'CA : 1 : 1 : 0x0200000000000890 : 90 : ACT : LINK UP : 4x : 200 : 19 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "birch mlx5_0"',
            ])
            tgz = write_tar_gz(root / "ibdiagnet2.tgz", {
                "ibdiagnet2/ibdiagnet2.net_dump": ("\n".join(net_dump) + "\n").encode("utf-8"),
                "ibdiagnet2/ibdiagnet2.net_dump_ext": ("\n".join(ext) + "\n").encode("utf-8"),
                "ibdiagnet2/ibdiagnet2.db_csv": ("\n".join(nodes_db) + "\n").encode("utf-8"),
            })
            out_xlsx = root / "unchecked9-report.xlsx"
            out_json = root / "unchecked9-ib-cvt.json"
            proc = subprocess.run(
                [sys.executable, "-B", str(ANALYZER_PY), "--ibdiagnet", str(tgz),
                 "--p2p", str(cvt), "--output", str(out_xlsx), "--payload-json", str(out_json)],
                cwd=root, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)

            wb = openpyxl.load_workbook(out_xlsx, read_only=True, data_only=True)
            try:
                summary = {row[0]: row[1] for row in wb["Summary"].values if len(row) >= 2}
                self.assertEqual(9, summary["Unchecked Links"])
                self.assertEqual(1, summary["Matching"])
                unchecked_rows = list(wb["Unchecked_Links"].values)[1:]
                self.assertEqual(9, len(unchecked_rows))
            finally:
                wb.close()

            circuits = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(10, len(circuits))
            by_ref = {c["shuffle_cable_id"]: c for c in circuits}
            self.assertEqual("Pass", by_ref["CL!11"]["status"])
            for idx in range(2, 11):
                ref = f"CL!{idx}"
                self.assertNotEqual("Pass", by_ref[ref]["status"], ref)
                self.assertNotEqual("Ok", by_ref[ref]["a_endpoint"]["report"], ref)


class IssueTrackerSyncCutoverTests(unittest.TestCase):
    """`ND-012-005`, `ND-012-006`, `.11 §10` ETH B-group, and `Q-TRACKER` non-closure safety."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wt3b-sync-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.project = self.base / "DAY0-Prepare/site-prod"
        (self.project / "99-output-p2p").mkdir(parents=True)
        (self.project / "p2p-rules").mkdir(parents=True)
        (self.project / "p2p-rules/01-inventory.log").write_text("[Eth-SW]\nleaf-*\n[IB-SW]\nib-*\n", encoding="utf-8")
        (self.project / "01-global.yaml").write_text(
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            "    issue-tracker:\n"
            "      status: enabled\n"
            f"      spreadsheet_id: {SPREADSHEET_ID}\n",
            encoding="utf-8",
        )
        cre = self.project / "cre.json"
        cre.write_text(
            json.dumps({
                "type": "service_account",
                "client_email": "sync@example.test",
                "private_key": "test-key-material",
                "token_uri": "https://oauth2.example.test/token",
            }),
            encoding="utf-8",
        )
        cre.chmod(0o600)

        self.sync = load_sync_module()
        self.engine_calls = self.base / "engine-calls.jsonl"
        fake_runner = self.base / "fake_runner.py"
        fake_runner.write_text(
            "import json, sys\n"
            "from pathlib import Path\n"
            "argv = sys.argv[1:]\n"
            "src = Path(argv[argv.index('--source-file') + 1])\n"
            "stype = argv[argv.index('--source-type') + 1]\n"
            "doc = json.loads(src.read_text(encoding='utf-8'))\n"
            f"with Path({str(self.engine_calls)!r}).open('a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps({'source_type': stype, 'source_file': str(src), 'doc': doc}) + '\\n')\n",
            encoding="utf-8",
        )
        fake_gate = self.base / "fake_precheck.py"
        fake_gate.write_text(
            "import json, sys\n"
            "from pathlib import Path\n"
            "argv = sys.argv\n"
            "if '--snapshot' in argv:\n"
            "    Path(argv[argv.index('--snapshot') + 1]).write_text('snap', encoding='utf-8')\n"
            "print(json.dumps({'ok': True}))\n",
            encoding="utf-8",
        )
        p_runner = mock.patch.object(self.sync, "RUNNER", fake_runner)
        p_gate = mock.patch.object(self.sync, "FORMAT_PRECHECK", fake_gate)
        p_runner.start()
        p_gate.start()
        self.addCleanup(p_runner.stop)
        self.addCleanup(p_gate.stop)

    def _prepare_ib_b_group(self, *, run_id: str = "20261216-1200-prod-0123456789abcdef",
                            node: str = "ufm_node_01", collected_epoch: float = 1797465600.0,
                            rc: str = "0", reason: str = "", alias_text: str | None = "P2P Device Name,Alias\ngpu-node01,gpu01-alias\n",
                            all_verified: bool = True) -> dict:
        p2p_dir = self.project / "99-output-p2p"
        cvt = build_standard_4sheet_cvt(p2p_dir / "site-cvt.xlsx")
        write_seven_role_provenance(cvt, self.base)

        alias_path = self.project / "04-device-aliases.csv"
        if alias_text is not None:
            alias_path.write_text(alias_text, encoding="utf-8")
            alias_sha = sha256_file(alias_path)
            alias_resolved = str(alias_path.resolve())
        else:
            alias_path.unlink(missing_ok=True)
            alias_sha = ""
            alias_resolved = None

        ufm_dir = self.project / "99-output-monitor/infiniband/ufm-ibdiagnet"
        stem = f"{run_id}_{node}"
        tgz = write_tar_gz(ufm_dir / f"{stem}_ibdiagnet2.tgz", build_synthetic_ibdiagnet_members(planes=4))
        done = ufm_dir / f"{stem}_ibdiagnet2.done"
        done.write_text(
            f"result=ok\nkind=ibdiagnet\nrun_id={run_id}\nsha256={sha256_file(tgz)}\n"
            f"rc={rc}\nhostname={node}.example.invalid\nreason={reason}\n",
            encoding="utf-8",
        )

        ib_status = self.project / "99-output-monitor/infiniband/ib-status"
        ib_status.mkdir(mode=0o750, parents=True, exist_ok=True)
        report = p2p_dir / f"{stem}-ibdiagnet-topology-validation.xlsx"
        payload = ib_status / f"{stem}-ib-cvt.json"

        cmd = [
            sys.executable, "-B", str(MANAGED_ANALYZE_TOOL),
            "--ibdiagnet", str(tgz),
            "--p2p", str(cvt),
            "--output", str(report),
            "--payload-json", str(payload),
            "--collected-epoch", str(collected_epoch),
        ]
        if alias_text is not None:
            cmd.extend(["--device-aliases", str(alias_path)])
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)

        cvt_sc = sidecar_path(cvt)
        rep_sc = sidecar_path(report)
        b_receipt = {
            "schema": "ib-post-collect-b-v1",
            "project_key": collection_cycle_project_key(str(self.project.resolve())),
            "environment": "prod",
            "run_id": run_id,
            "node": node,
            "kind": "ibdiagnet",
            "degraded": False,
            "collected_epoch": collected_epoch,
            "collector": {"rc": rc, "reason": reason, "hostname": f"{node}.example.invalid"},
            "done": {"name": done.name, "sha256": sha256_file(done)},
            "input": {"path": str(tgz.resolve()), "name": tgz.name, "sha256": sha256_file(tgz)},
            "cvt": {
                "path": str(cvt.resolve()), "name": cvt.name,
                "sha256": sha256_file(cvt), "provenance_sha256": sha256_file(cvt_sc),
            },
            "aliases": {"path": alias_resolved, "sha256": alias_sha, "all_verified": all_verified},
            "report": {
                "path": str(report.resolve()), "name": report.name,
                "sha256": sha256_file(report), "provenance_sha256": sha256_file(rep_sc),
            },
            "payload": {"path": str(payload.resolve()), "name": payload.name, "sha256": sha256_file(payload)},
            "published_at": "2026-12-16T12:00:05Z",
        }
        latest_b = ib_status / "latest-b.json"
        latest_b.write_text(json.dumps(b_receipt, indent=2) + "\n", encoding="utf-8")
        return {
            "cvt": cvt, "cvt_sidecar": cvt_sc, "tgz": tgz, "done": done,
            "report": report, "payload": payload, "latest_b": latest_b, "receipt": b_receipt,
        }

    def _run_sync(self, *extra: str) -> tuple[int, str]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = self.sync.main(["--project-dir", str(self.project), "--engine-python", sys.executable, *extra])
        return rc, buf.getvalue()

    def _read_calls(self) -> list[dict]:
        if not self.engine_calls.exists():
            return []
        return [json.loads(line) for line in self.engine_calls.read_text(encoding="utf-8").splitlines()]

    def test_nd_012_005_b_group_sync_zero_generate_report_calls_dedup_and_new_round_refresh(self):
        # Source-code guard: production issue-tracker-sync.py never references generate_report.py path
        sync_src = SYNC_PY.read_text(encoding="utf-8")
        self.assertNotIn('ENGINE_DIR / "ibdiagnet/generate_report.py"', sync_src)

        real_subproc_run = subprocess.run
        gen_report_invocations: list[list[str]] = []

        def guard_subprocess(cmd, *args, **kwargs):
            if any("generate_report.py" in str(part) for part in cmd):
                gen_report_invocations.append([str(x) for x in cmd])
                raise AssertionError(f"Forbidden call to generate_report.py: {cmd}")
            return real_subproc_run(cmd, *args, **kwargs)

        # Prepare IB B-group with I-065 partial notice (rc=124) AND ETH B-group (`eth-post-collect-b-v1`)
        partial_reason = "ibdiagnet timed out after 900s; partial output"
        ib_ctx = self._prepare_ib_b_group(rc="124", reason=partial_reason)

        # Prepare ETH B-group (`eth-post-collect-b-v1`)
        dot = self.project / "99-output-p2p/site-lldpq.dot"
        dot.write_bytes(b'"leaf-a":"swp1" -- "leaf-z":"swp2"\n')
        eth_archive = write_tar_gz(
            self.project / "99-output-monitor/ethernet/eth-info/20261216-1200-prod.tar.gz",
            {"leaf-a.info": b"fixture\n"},
        )
        eth_status = self.project / "99-output-monitor/ethernet/eth-status"
        eth_status.mkdir(mode=0o750, parents=True, exist_ok=True)
        eth_payload = eth_status / "20261216-1200-prod-eth-lldpq.json"
        eth_payload.write_text(
            json.dumps({
                "schema_version": 1,
                "domain": "lldp_results",
                "collection_status": "complete",
                "generated_at": 1797465600.0,
                "row_count": 1,
                "rows": [{
                    "status": "SUCCESS",
                    "local_device": "leaf-a",
                    "local_port": "swp1",
                    "expected_device": "leaf-z",
                    "expected_port": "swp2",
                    "actual_device": "leaf-z",
                    "actual_port": "swp2",
                    "port_status": "up",
                    "connection_health": "",
                    "lldp_status": "CONFIRMED_BOTH_SIDE",
                }],
            }, indent=2) + "\n",
            encoding="utf-8",
        )
        alias_path = self.project / "04-device-aliases.csv"
        eth_b = {
            "schema": "eth-post-collect-b-v1",
            "project_key": collection_cycle_project_key(str(self.project.resolve())),
            "environment": "prod",
            "collected_epoch": 1797465600.0,
            "verified_state": "verified",
            "topology_verified": True,
            "full_network_complete": True,
            "subset": False,
            "partial": False,
            "failed_count": 0,
            "planned_count": 1,
            "planned_devices": ["leaf-a"],
            "devices": ["leaf-a"],
            "device_count": 1,
            "input": {"path": str(eth_archive.resolve()), "name": eth_archive.name, "sha256": sha256_file(eth_archive)},
            "dot": {"path": str(dot.resolve()), "name": dot.name, "sha256": sha256_file(dot)},
            "aliases": {"path": str(alias_path.resolve()), "sha256": sha256_file(alias_path), "all_verified": True},
            "payload": {"path": str(eth_payload.resolve()), "name": eth_payload.name, "sha256": sha256_file(eth_payload)},
        }
        (eth_status / "latest-b.json").write_text(json.dumps(eth_b, indent=2) + "\n", encoding="utf-8")

        with mock.patch.object(self.sync.subprocess, "run", side_effect=guard_subprocess):
            # 1) First sync: both IB and ETH sync via B-group with 0 analyzer/converter subprocesses
            rc1, out1 = self._run_sync()
            self.assertEqual(0, rc1, out1)
            self.assertEqual([], gen_report_invocations)
            self.assertIn(f"[IB] {partial_reason} (run-id {ib_ctx['receipt']['run_id']})", out1)
            calls = self._read_calls()
            self.assertEqual(["cvt", "lldpq"], [c["source_type"] for c in calls])
            self.assertEqual(1797465600.0, calls[0]["doc"][0]["a_endpoint"]["last_update"])

            # Verify state.json records exact 5-tuple deduplication key on both IB and ETH
            ib_state = json.loads((self.project / "99-output-monitor/infiniband/issue-tracker/state.json").read_text())
            eth_state = json.loads((self.project / "99-output-monitor/ethernet/issue-tracker/state.json").read_text())
            self.assertEqual(
                [
                    ib_ctx["receipt"]["input"]["sha256"],
                    ib_ctx["receipt"]["cvt"]["sha256"],
                    ib_ctx["receipt"]["aliases"]["sha256"],
                    "prod",
                    "verified",
                ],
                ib_state["ib"]["inputs"]["dedup_tuple"],
            )
            self.assertEqual(
                [
                    eth_b["input"]["sha256"],
                    eth_b["dot"]["sha256"],
                    eth_b["aliases"]["sha256"],
                    "prod",
                    "verified",
                ],
                eth_state["eth"]["inputs"]["dedup_tuple"],
            )

            # Verify projected ib-cvt.json & eth-lldpq.json pass REAL format_precheck + locked cabletracker_runner shadow run!
            from test_cases.issue_tracker_template import TEMPLATE
            from test_cases.test_issue_tracker_sync import SHADOW_CHILD
            cfg = self.sync.default_config(SPREADSHEET_ID)
            for dom_name, src_file in (
                ("ib", self.project / "99-output-monitor/infiniband/issue-tracker/ib-cvt.json"),
                ("eth", self.project / "99-output-monitor/ethernet/issue-tracker/eth-lldpq.json"),
            ):
                eng_cmd = self.sync.engine_command(
                    sys.executable, cfg, cfg.domains[dom_name], src_file, Path("@KEY@")
                )
                scen = self.base / f"shadow-{dom_name}.json"
                scen.write_text(
                    json.dumps({"work": str(self.base), "command": eng_cmd[2:], "document": copy.deepcopy(TEMPLATE)}),
                    encoding="utf-8",
                )
                shadow_proc = real_subproc_run(
                    [sys.executable, "-B", "-c", SHADOW_CHILD, str(ROOT), str(scen)],
                    capture_output=True, text=True, timeout=180, check=False,
                )
                self.assertEqual(0, shadow_proc.returncode, shadow_proc.stderr[-2000:])
                shadow_rep = json.loads(shadow_proc.stdout.strip().splitlines()[-1])
                self.assertTrue(shadow_rep["ok"], shadow_rep)
                self.assertEqual("preparation leaves the format unchanged", shadow_rep.get("verdict"))

            # 2) Repeat same round: skipped as unchanged, I-065 notice still logged!
            rc2, out2 = self._run_sync()
            self.assertEqual(0, rc2, out2)
            self.assertIn("already synced", out2)
            self.assertIn(f"[IB] {partial_reason} (run-id {ib_ctx['receipt']['run_id']})", out2)
            self.assertEqual(2, len(self._read_calls()))

            # 3) New collection round (new run_id & collected_epoch, identical link states):
            # MUST NOT skip — pushes updated Last Update (UTC) online!
            self._prepare_ib_b_group(
                run_id="20261216-1215-prod-fedcba9876543210",
                node="ufm_node_01",
                collected_epoch=1797466500.0,
            )
            rc3, out3 = self._run_sync("--only", "ib")
            self.assertEqual(0, rc3, out3)
            calls_after = self._read_calls()
            self.assertEqual(3, len(calls_after))
            self.assertEqual(1797466500.0, calls_after[2]["doc"][0]["a_endpoint"]["last_update"])
            self.assertEqual([], gen_report_invocations)

    def test_nd_012_006_invalid_b_groups_and_missing_b_group_fail_closed_even_with_force(self):
        # Subcase A: raw .tgz present in ufm-ibdiagnet, NO ib-status/latest-b.json -> refused (exit 2), even with --resync
        ib_ctx = self._prepare_ib_b_group()
        ib_ctx["latest_b"].unlink()
        for flags in (("--only", "ib"), ("--only", "ib", "--resync")):
            rc, out = self._run_sync(*flags)
            self.assertEqual(2, rc, out)
            self.assertIn("ib-status", out)
            self.assertEqual([], self._read_calls())

        # Subcase B: aliases all_verified=False -> refused even with --resync
        ib_ctx = self._prepare_ib_b_group(all_verified=False)
        for flags in (("--only", "ib"), ("--only", "ib", "--resync")):
            rc, out = self._run_sync(*flags)
            self.assertEqual(2, rc, out)
            self.assertIn("all_verified", out)
            self.assertEqual([], self._read_calls())

        # Subcase C: CVT SHA drift after B-group publication -> refused even with --resync
        ib_ctx = self._prepare_ib_b_group()
        ib_ctx["cvt"].write_bytes(ib_ctx["cvt"].read_bytes() + b"tampered")
        rc, out = self._run_sync("--only", "ib", "--resync")
        self.assertEqual(2, rc, out)
        self.assertEqual([], self._read_calls())

        # Subcase D: Payload SHA drift -> refused even with --resync
        ib_ctx = self._prepare_ib_b_group()
        ib_ctx["payload"].write_text("[]\n", encoding="utf-8")
        rc, out = self._run_sync("--only", "ib", "--resync")
        self.assertIn(rc, (1, 2), out)
        self.assertEqual([], self._read_calls())

        # Subcase E: Q-171 pre-template 6-role CVT sidecar in B-group -> refused even with --resync
        ib_ctx = self._prepare_ib_b_group()
        sc_obj = json.loads(ib_ctx["cvt_sidecar"].read_text(encoding="utf-8"))
        del sc_obj["sources"]["cvt_template"]
        ib_ctx["cvt_sidecar"].write_text(json.dumps(sc_obj) + "\n", encoding="utf-8")
        rec = ib_ctx["receipt"]
        rec["cvt"]["provenance_sha256"] = sha256_file(ib_ctx["cvt_sidecar"])
        ib_ctx["latest_b"].write_text(json.dumps(rec) + "\n", encoding="utf-8")
        rc, out = self._run_sync("--only", "ib", "--resync")
        self.assertEqual(2, rc, out)
        self.assertIn("重新 load", out)
        self.assertEqual([], self._read_calls())

        # Subcase F: ETH B-group unverified / missing latest-b.json / forbidden display column -> refused even with --resync
        eth_status = self.project / "99-output-monitor/ethernet/eth-status"
        eth_status.mkdir(mode=0o750, parents=True, exist_ok=True)
        write_tar_gz(self.project / "99-output-monitor/ethernet/eth-info/20261216-1200-prod.tar.gz", {"leaf-a.info": b"x\n"})
        dot = self.project / "99-output-p2p/site-lldpq.dot"
        dot.write_bytes(b'"leaf-a":"swp1" -- "leaf-z":"swp2"\n')
        # Missing latest-b.json when eth-status/ exists -> refused (exit 2)
        rc, out = self._run_sync("--only", "eth", "--resync")
        self.assertEqual(2, rc, out)
        self.assertIn("eth-status", out)
        # Unverified ETH B-group -> refused (exit 2)
        unverified_eth_b = {
            "schema": "eth-post-collect-b-v1",
            "project_key": collection_cycle_project_key(str(self.project.resolve())),
            "environment": "prod",
            "collected_epoch": 1797465600.0,
            "verified_state": "unverified",
            "topology_verified": False,
            "unverified_reason": "missing_expected_dot",
            "full_network_complete": True,
            "subset": False,
            "partial": False,
            "failed_count": 0,
            "planned_count": 1,
            "planned_devices": ["leaf-a"],
            "input": {
                "path": str((self.project / "99-output-monitor/ethernet/eth-info/20261216-1200-prod.tar.gz").resolve()),
                "name": "20261216-1200-prod.tar.gz",
                "sha256": sha256_file(self.project / "99-output-monitor/ethernet/eth-info/20261216-1200-prod.tar.gz"),
            },
            "dot": None,
            "aliases": {"path": None, "sha256": "", "all_verified": True},
            "payload": None,
        }
        (eth_status / "latest-b.json").write_text(json.dumps(unverified_eth_b) + "\n", encoding="utf-8")
        rc, out = self._run_sync("--only", "eth", "--resync")
        self.assertEqual(2, rc, out)
        self.assertIn("unverified", out)
        self.assertEqual([], self._read_calls())

    def test_q_tracker_no_report_and_missing_row_never_close_existing_open_tickets(self):
        runner = load_locked_runner()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            cvt = build_standard_4sheet_cvt(root / "qtracker-cvt.xlsx")
            xdr_tgz = write_tar_gz(root / "xdr.tgz", build_synthetic_ibdiagnet_members(planes=4))
            xdr_json = root / "xdr-ib-cvt.json"
            subprocess.run(
                [sys.executable, "-B", str(ANALYZER_PY), "--ibdiagnet", str(xdr_tgz),
                 "--p2p", str(cvt), "--output", str(root / "r.xlsx"), "--payload-json", str(xdr_json)],
                cwd=root, capture_output=True, text=True, timeout=60, check=True,
            )
            circuits = json.loads(xdr_json.read_text(encoding="utf-8"))
            by_port = {c["a_endpoint"]["port"]: c for c in circuits}

            # Round 1: sw1p2 fails (High BER -> status="Fail"), opening a "New" ticket in IB Cabling
            round1_values = runner.cable_report_values([by_port["sw1p2"]], include_healthy=True)
            cabling_r1 = runner.upsert_remediation_values(round1_values, [runner.REMEDIATION_HEADERS.copy()])
            self.assertEqual(2, len(cabling_r1))  # header + 1 active case
            idx_status = runner.REMEDIATION_INDEX["Status"]
            idx_closed = runner.REMEDIATION_INDEX["Date Closed"]
            self.assertEqual("New", cabling_r1[1][idx_status])
            self.assertEqual("", cabling_r1[1][idx_closed])

            # Round 2A: sw1p2 now has status=None, report=None ("No Report", e.g. iblinkinfo-only / missing BER)
            no_report_circuit = copy.deepcopy(by_port["sw1p2"])
            no_report_circuit["status"] = None
            no_report_circuit["healthy"] = None
            no_report_circuit["a_endpoint"]["report"] = None
            no_report_circuit["a_endpoint"]["report_status"] = "No Report"
            no_report_circuit["a_endpoint"]["remediation_action"] = ""
            round2a_values = runner.cable_report_values([no_report_circuit], include_healthy=True)
            cabling_r2a = runner.upsert_remediation_values(round2a_values, copy.deepcopy(cabling_r1))
            self.assertEqual("New", cabling_r2a[1][idx_status], "No Report must NEVER close an open New ticket")
            self.assertEqual("", cabling_r2a[1][idx_closed])

            # Round 2B: sw1p2 row is completely absent from the payload (e.g. unchecked / filtered)
            round2b_values = runner.cable_report_values([by_port["sw1p1"]], include_healthy=True)
            cabling_r2b = runner.upsert_remediation_values(round2b_values, copy.deepcopy(cabling_r1))
            self.assertEqual("New", cabling_r2b[1][idx_status], "Missing row must NEVER close an open New ticket")
            self.assertEqual("", cabling_r2b[1][idx_closed])

            # Round 3 (positive control): sw1p2 genuinely recovers (4 planes UP + Good BER -> status="Pass")
            pass_circuit = copy.deepcopy(by_port["sw1p2"])
            pass_circuit["status"] = "Pass"
            pass_circuit["healthy"] = True
            pass_circuit["a_endpoint"]["report"] = "Ok"
            pass_circuit["a_endpoint"]["remediation_action"] = ""
            round3_values = runner.cable_report_values([pass_circuit], include_healthy=True)
            cabling_r3 = runner.upsert_remediation_values(round3_values, copy.deepcopy(cabling_r1))
            self.assertEqual("Closed", cabling_r3[1][idx_status])
            self.assertTrue(bool(cabling_r3[1][idx_closed]))


if __name__ == "__main__":
    unittest.main()
