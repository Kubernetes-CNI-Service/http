#!/usr/bin/env python3
"""Compare an ibdiagnet2 snapshot with a legacy P2P or CVT workbook and optionally emit wire `ib-cvt.json`."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from functools import lru_cache
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import secrets
import sys
from typing import Mapping

import pandas as pd
import xlsxwriter

_TOOL_ROOT = Path(__file__).resolve().parent.parent
_REPO_ROOT = _TOOL_ROOT.parents[1]
if str(_TOOL_ROOT) not in sys.path:
    sys.path.insert(0, str(_TOOL_ROOT))
if str(_REPO_ROOT / "ztp/tools") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "ztp/tools"))
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ib_topology_provenance import (  # noqa: E402
    ProvenanceError,
    _check_report_sheets,
    capture_report_inputs,
    devices_changed_since_cvt,
    read_cvt_provenance,
    recorded_name_column,
    resolve_project_host_interfaces_path,
    sidecar_path,
    write_report_provenance,
)

from lib.excel import _col_width, write_dataframe  # noqa: E402
from lib.reporting import (  # noqa: E402
    count_line,
    decorate_comparison_sheet,
    section,
    write_sheets,
)
from lib.snapshot import (  # noqa: E402
    DataIncompleteError,
    default_report_path,
    open_snapshot,
    verify_xdr_aports_integrity,
)
from lib.topology import (  # noqa: E402
    ActualResult,
    CompareResult,
    PlanResult,
    UNCONFIRMED_COLUMNS,
    attribute_ib_compare_result,
    build_actual_links,
    build_actual_links_from_iblinkinfo,
    build_cvt_payload_from_ibdiagnet,
    build_cvt_payload_from_iblinkinfo,
    clean_text,
    compare_links,
    device_key,
    enrich_cvt_circuits_with_attribution,
    is_host_type,
    is_switch_type,
    parse_plan,
    port_key,
)
try:
    from monitor.tools.link_id_ledger import (  # noqa: E402
        assign_link_ids,
        canonical_link_key,
        format_display_id,
        load_fault_id_map,
        lookup_fault_id,
        resolve_project_monitor_dir,
    )
except ImportError:
    # Standalone shipping fallback when monitor.tools is absent outside the full HTTP repo
    def resolve_project_monitor_dir(_path: object) -> None:  # type: ignore[misc]
        return None

    def load_fault_id_map(_monitor_dir: object, _domain: str) -> dict[str, str]:  # type: ignore[misc]
        return {}

    def lookup_fault_id(*_args: object, **_kwargs: object) -> str:  # type: ignore[misc]
        return ""

    def format_display_id(numeric_id: str, fault_id: str = "") -> str:  # type: ignore[misc]
        return f"{fault_id} ({numeric_id})" if fault_id and numeric_id else (fault_id or numeric_id)

    def canonical_link_key(  # type: ignore[misc]
        domain: str, a_node: object, a_port: object, z_node: object, z_port: object,
        *, kind: str = "planned", alias_map: object = None,
    ) -> str:
        def _ep(n: object, p: object) -> tuple[str, str]:
            return str(n or "").strip().rstrip(".").casefold(), str(p or "").strip().casefold()
        lo, hi = sorted((_ep(a_node, a_port), _ep(z_node, z_port)))
        kt = "undef" if str(kind).startswith("undef") else "plan"
        return f"{domain}|{kt}|{lo[0]}:{lo[1]}<->{hi[0]}:{hi[1]}"

    def assign_link_ids(  # type: ignore[misc]
        domain: str, keys: list[str], *, monitor_dir: object = None, persist: bool = False,
    ) -> dict[str, str]:
        seq = 200001 if domain == "ib" else 100001
        out: dict[str, str] = {}
        for k in sorted(set(keys)):
            if k:
                out[k] = str(seq)
                seq += 1
        return out


DEFAULT_PROFILE_CATALOG = _TOOL_ROOT / "config" / "port_profiles.csv"
DEVICES_CHANGED_NOTE = (
    "[CVT-DEVICES-CHANGED] 设备清单 02-devices_config.csv 自生成 CVT 后已变；CVT 未重生成，"
    "名称列沿用生成时的选择：{column}；若清单改了名称，可能需重跑 p2p-to-validation.py"
)
PRE_TEMPLATE_CVT_MSG = "旧 CVT 未记录所选项目的模板来源，使用前请重新 load"


def devices_changed_note(cvt_record: dict) -> str | None:
    if not devices_changed_since_cvt(cvt_record):
        return None
    column = recorded_name_column(cvt_record)
    shown = "旧 CVT 未记录" if column is None else f"「{column}」" if column else "紧挨端口的那一列"
    return DEVICES_CHANGED_NOTE.format(column=shown)


CVT_SOURCE_CHANGED_RE = re.compile(
    r"(?P<role>p2p|inventory|port_map|splitter|converter|topology_rules|cvt_template|CVT) source bytes changed\Z"
)


def cvt_remedy_line(exc: ProvenanceError) -> str | None:
    if str(exc) == PRE_TEMPLATE_CVT_MSG:
        return (
            "[CVT-REMEDY] 旧 CVT 未记录所选项目的模板来源（cvt_template）："
            "请重新运行 DAY0-Prepare/11-load.py 重新生成 CVT"
        )
    matched = CVT_SOURCE_CHANGED_RE.fullmatch(str(exc))
    if matched is None:
        return None
    role = matched.group("role")
    if role == "p2p":
        return (
            "[CVT-REMEDY] P2P 自生成 CVT 后已变：请重新 load（DAY0-Prepare/11-load.py，按现场常规方式），"
            "由 load 校验新的 P2P 并重生成 CVT"
        )
    what = "CVT 文件本身" if role == "CVT" else f"CVT 的来源 {role}"
    return (
        f"[CVT-REMEDY] {what}自生成 CVT 后已变：请在 ztp/config/nvos/template/P2P 下重跑 "
        "python3 p2p-to-validation.py 重生成 CVT（或重新 load）"
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare IB fabric links with a legacy P2P or CVT workbook",
        allow_abbrev=False,
    )
    eff_argv = sys.argv[1:] if argv is None else list(argv)
    if "-h" not in eff_argv and "--help" not in eff_argv:
        for tok in eff_argv:
            if tok == "--":
                break
            if tok in {"-v", "--verbose"}:
                parser.exit(2, f"{parser.prog}: error: -v/--verbose 已在 v3.1.22 统一移除（收到 {tok}）\n")
    actual_group = parser.add_mutually_exclusive_group(required=True)
    actual_group.add_argument(
        "-i", "--ibdiagnet", metavar="PATH",
        help="ibdiagnet directory or .tgz/.tar.gz/.tar/.zip archive",
    )
    actual_group.add_argument(
        "--iblinkinfo", metavar="LOG",
        help="text output captured from the iblinkinfo command",
    )
    parser.add_argument(
        "-p", "--p2p", required=True, metavar="FILE",
        help="planned P2P workbook to compare with actual links",
    )
    parser.add_argument(
        "-o", "--output", metavar="FILE",
        help="output workbook (default: the CVT project or tools/project-files/99-output-p2p)",
    )
    parser.add_argument(
        "--port-profiles", metavar="CSV", default=str(DEFAULT_PROFILE_CATALOG),
        help="fallback CVT LinkPort-to-physical-port catalog",
    )
    parser.add_argument(
        "--payload-json", metavar="FILE", default=None,
        help="optional output path for wire-format CVT sync JSON (ib-cvt.json)",
    )
    parser.add_argument(
        "--collected-epoch", type=float, metavar="FLOAT_UTC_EPOCH", default=None,
        help="authoritative UTC epoch timestamp of snapshot collection",
    )
    parser.add_argument(
        "--device-aliases", metavar="CSV", default=None,
        help="optional 04-device-aliases.csv for device resolution and Expected_DstDevice_Alias",
    )
    parser.add_argument(
        "--location-json", metavar="JSON", default=None,
        help="optional BasicData location.json for SU/POD column",
    )
    parser.add_argument(
        "--host-interfaces", metavar="CSV", default=None,
        help="optional project 04-host-interfaces.csv for HCA PortGUID loose matching",
    )
    parser.add_argument(
        "--allow-sim-sources", dest="allow_sim_sources", action="store_true", default=False,
        help=(
            "允许启用 04-host-interfaces.csv 中的 oem_lom_sim / *_sim 仿真来源行。"
            "取值格式：布尔开关。默认关闭（生产严格忽略仿真来源）；亦可通过 HTTP_ALLOW_SIM_SOURCES=1 显式启用。"
        ),
    )
    args = parser.parse_args(argv)
    if args.collected_epoch is not None and not math.isfinite(args.collected_epoch):
        parser.error("--collected-epoch must be a finite number")
    return args


def _strip_internal(df: pd.DataFrame) -> pd.DataFrame:
    drop_cols = [
        col for col in df.columns
        if str(col).startswith("_") or col in {"SrcType", "DstType"}
    ]
    return df.drop(columns=drop_cols, errors="ignore")


_COMPARISON_GROUP_COLORS: dict[int, str] = {
    1: "#1E3A5F",
    2: "#2B547E",
    3: "#2E6B3E",
    4: "#7A4B1E",
    5: "#4A3B6B",
}
_GROUP5_HEADER_COLS: frozenset[str] = frozenset({
    "Reason",
    "Status",
    "Fix_Group",
    "Suggested_Action",
    "Source-Ref",
})


def _comparison_header_bg_color(sheet_name: str, col_name: str) -> str:
    if col_name in {"ID", "SU/POD"}:
        return _COMPARISON_GROUP_COLORS[1]
    if col_name.startswith("Src"):
        return _COMPARISON_GROUP_COLORS[2]
    if col_name.startswith("Expected") or (
        sheet_name == "Matching_Links" and col_name.startswith("Dst")
    ):
        return _COMPARISON_GROUP_COLORS[3]
    if col_name.startswith("Actual") or (
        sheet_name == "Undefined_Links" and col_name.startswith("Dst")
    ):
        return _COMPARISON_GROUP_COLORS[4]
    if col_name in _GROUP5_HEADER_COLS:
        return _COMPARISON_GROUP_COLORS[5]
    return _COMPARISON_GROUP_COLORS[5]


def _write_comparison_sheet(
    workbook: xlsxwriter.Workbook,
    sheet_name: str,
    df: pd.DataFrame,
) -> None:
    ws = workbook.add_worksheet(sheet_name[:31])
    fmt_cache: dict[str, object] = {}
    cell_format = workbook.add_format({"border": 1})

    for col_idx, col_name in enumerate(df.columns):
        col_str = str(col_name)
        bg = _comparison_header_bg_color(sheet_name, col_str)
        hdr_fmt = fmt_cache.get(bg)
        if hdr_fmt is None:
            hdr_fmt = workbook.add_format({
                "bold": True,
                "bg_color": bg,
                "font_color": "#FFFFFF",
                "border": 1,
            })
            fmt_cache[bg] = hdr_fmt
        ws.write(0, col_idx, col_name, hdr_fmt)
        max_w = 80 if col_str in {"Suggested_Action", "Reason"} else 50
        ws.set_column(col_idx, col_idx, _col_width(df[col_name], col_str, max_width=max_w))

    for row_idx, row in enumerate(df.itertuples(index=False), start=1):
        for col_idx, val in enumerate(row):
            ws.write(row_idx, col_idx, val if pd.notna(val) else "", cell_format)

    ws.freeze_panes(1, 0)


def _logical_actual_counts(actual: ActualResult) -> tuple[int, int, int]:
    links = actual.links
    if links.empty:
        return 0, 0, 0
    sw_hca = int((~links["_dst_is_sw"]).sum())
    sw_sw = int(links["_dst_is_sw"].sum()) // 2
    return sw_hca + sw_sw, sw_hca, sw_sw


def _unique_physical_count(df: pd.DataFrame) -> int:
    if df.empty:
        return 0
    keys = set()
    for _, row in df.iterrows():
        a = (device_key(row.get("SrcDevice")), port_key(row.get("SrcPort")))
        z = (device_key(row.get("DstDevice")), port_key(row.get("DstPort")))
        keys.add(tuple(sorted((a, z))))
    return len(keys)


def _plan_counts(plan: PlanResult) -> tuple[int, int, int]:
    links = plan.links
    if links.empty:
        return 0, 0, 0
    sw_hca = int(sum(
        is_switch_type(src) and is_host_type(dst)
        for src, dst in zip(links["SrcType"], links["DstType"])
    ))
    sw_sw = int(sum(
        is_switch_type(src) and is_switch_type(dst)
        for src, dst in zip(links["SrcType"], links["DstType"])
    ))
    return len(links), sw_hca, sw_sw


def _summary_frame(
    actual_input: Path, actual_format: str, p2p_path: Path, output: Path,
    plan: PlanResult, actual: ActualResult, compared: CompareResult,
    expected_topology_sha256: str | None = None,
) -> pd.DataFrame:
    actual_total, actual_sw_hca, actual_sw_sw = _logical_actual_counts(actual)
    plan_total, plan_sw_hca, plan_sw_sw = _plan_counts(plan)
    classified = (len(compared.matching) + len(compared.loose_matching) + len(compared.miswired)
                  + len(compared.missing) + len(compared.unconfirmed) + len(compared.undefined))
    if classified != plan_total + len(compared.undefined):
        raise ValueError("IB validation categories do not account for each planned link exactly once")
    rows = [
        ("Generated UTC", datetime.now(timezone.utc).isoformat(timespec="seconds"), ""),
        ("Actual Format", actual_format, "auto-detected by analyze.py"),
        ("P2P Format", plan.format_name, "auto-detected"),
        ("P2P Input", str(p2p_path.resolve()), ""),
        ("Expected Topology SHA256", expected_topology_sha256 or "UNVERIFIED", "CVT input bytes"),
        ("Actual Input", str(actual_input.resolve()), ""),
        ("Raw Archive SHA256", actual.raw_archive_sha256 or "N/A", "bound input .tgz sha256"),
        ("Counter Source", actual.counter_source, "pm_agg | db_csv_pm_info_fallback | unavailable"),
        ("Output", str(output.resolve()), ""),
        ("Actual Logical Links", actual_total, "SW-HCA + unique SW-SW"),
        ("Actual SW-HCA", actual_sw_hca, ""),
        ("Actual SW-SW", actual_sw_sw, "unique physical links"),
        ("Actual Plane Faulty", _unique_physical_count(actual.plane_faulty), "unique physical links"),
        ("Actual Unresolved", len(actual.unresolved), "not silently discarded"),
        ("P2P Raw Links", plan.raw_count, "before validation"),
        ("P2P Valid Links", plan_total, "used for comparison"),
        ("P2P SW-HCA", plan_sw_hca, ""),
        ("P2P SW-SW", plan_sw_sw, ""),
        ("P2P Incomplete", len(plan.incomplete), ""),
        ("P2P Duplicates", len(plan.duplicates), "undirected duplicate rows"),
        ("P2P Mapping Failed", len(plan.mapping_failed), ""),
        ("P2P Endpoint Conflicts", len(plan.endpoint_conflicts), "excluded"),
        ("Actual Endpoint Conflicts", len(compared.actual_conflicts), "excluded"),
        ("Matching", len(compared.matching), ""),
        ("Loose Matching", len(compared.loose_matching), "matched via registered HCA PortGUID in 04-host-interfaces.csv"),
        ("Miswired", len(compared.miswired), "wrong destination"),
        ("Down", len(compared.missing), "in P2P, not in actual topology"),
        ("Unconfirmed", len(compared.unconfirmed), "planned host waiting for OS identification"),
        ("Undefined", len(compared.undefined), "unplanned observations, counted by direction"),
        ("Classified Rows", classified, "planned links plus unplanned observations"),
    ]
    if plan.format_name == "cvt":
        rows.append(("Unchecked Links", len(plan.unclassified) + len(plan.mapping_failed),
                     f"未归类 {len(plan.unclassified)} 条，未检查；口映射失败 {len(plan.mapping_failed)} 条"))
    return pd.DataFrame(rows, columns=["Metric", "Value", "Notes"])


def write_report(
    output: Path, actual_input: Path, actual_format: str, p2p_path: Path,
    plan: PlanResult, actual: ActualResult, compared: CompareResult,
    actual_details: pd.DataFrame | None = None,
    expected_topology_sha256: str | None = None,
    *,
    location_payload: Mapping[str, object] | None = None,
    aliases: object = None,
    display_output: Path | None = None,
) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    workbook = xlsxwriter.Workbook(str(output))
    summary = _summary_frame(
        actual_input, actual_format, p2p_path, display_output or output,
        plan, actual, compared, expected_topology_sha256,
    )
    write_dataframe(workbook, "Summary", summary)
    summary_sheet = workbook.get_worksheet_by_name("Summary")
    summary_sheet.set_column(0, 0, 28)
    summary_sheet.set_column(1, 1, 150)
    summary_sheet.set_column(2, 2, 32)

    attribution = attribute_ib_compare_result(compared, planned=plan.links, aliases=aliases)
    miss_fg, miss_sa, _ = attribution["missing_cols"]
    mis_fg, mis_sa, _ = attribution["miswired_cols"]

    matching_df = decorate_comparison_sheet(
        _strip_internal(compared.matching),
        peer_col="DstDevice",
        default_columns=["SrcDevice", "SrcPort_Alias", "SrcPort", "DstDevice", "DstPort_Alias", "DstPort", "Source-Ref"],
        location_payload=location_payload,
        aliases=aliases,
    ).rename(columns={"Expected_DstDevice_Alias": "DstDevice_Alias"}).copy()
    matching_order = [
        "SU/POD", "SrcDevice", "SrcPort_Alias", "SrcPort",
        "DstDevice", "DstDevice_Alias", "DstPort_Alias", "DstPort", "Source-Ref",
    ]
    matching_df = matching_df[
        [c for c in matching_order if c in matching_df.columns]
        + [c for c in matching_df.columns if c not in matching_order]
    ].copy()

    loose_matching_df = decorate_comparison_sheet(
        _strip_internal(compared.loose_matching),
        peer_col="Expected_DstDevice",
        default_columns=[
            "SrcDevice", "SrcPort_Alias", "SrcPort",
            "Expected_DstDevice", "Expected_DstPort_Alias", "Expected_DstPort",
            "Actual_DstDevice", "Actual_DstPort", "Actual_DstGUID",
            "Reason", "Source-Ref",
        ],
        location_payload=location_payload,
        aliases=aliases,
    ).copy()
    loose_order = [
        "SU/POD", "SrcDevice", "SrcPort_Alias", "SrcPort",
        "Expected_DstDevice", "Expected_DstDevice_Alias", "Expected_DstPort_Alias", "Expected_DstPort",
        "Actual_DstDevice", "Actual_DstPort", "Actual_DstGUID",
        "Reason", "Source-Ref",
    ]
    loose_matching_df = loose_matching_df[
        [c for c in loose_order if c in loose_matching_df.columns]
        + [c for c in loose_matching_df.columns if c not in loose_order]
    ].copy()

    down_df = decorate_comparison_sheet(
        _strip_internal(compared.missing),
        peer_col="Expected_DstDevice",
        default_columns=["SrcDevice", "SrcPort_Alias", "SrcPort", "Expected_DstDevice", "Expected_DstPort_Alias", "Expected_DstPort", "Source-Ref"],
        location_payload=location_payload,
        aliases=aliases,
    ).copy()
    down_df["Fix_Group"] = miss_fg if len(down_df) == len(miss_fg) else pd.Series(dtype="object")
    down_df["Suggested_Action"] = miss_sa if len(down_df) == len(miss_sa) else pd.Series(dtype="object")
    down_order = [
        "SU/POD", "SrcDevice", "SrcPort_Alias", "SrcPort",
        "Expected_DstDevice", "Expected_DstDevice_Alias", "Expected_DstPort_Alias", "Expected_DstPort",
        "Fix_Group", "Suggested_Action", "Source-Ref",
    ]
    down_df = down_df[
        [c for c in down_order if c in down_df.columns]
        + [c for c in down_df.columns if c not in down_order]
    ].copy()

    unconfirmed_df = decorate_comparison_sheet(
        compared.unconfirmed, peer_col="Expected_DstDevice", default_columns=UNCONFIRMED_COLUMNS,
        location_payload=location_payload, aliases=aliases,
    )
    undefined_df = decorate_comparison_sheet(
        _strip_internal(compared.undefined),
        peer_col=None,
        default_columns=["SrcDevice", "SrcPort", "DstDevice", "DstPort", "Status", "Reason", "Source-Ref"],
        location_payload=location_payload,
        aliases=aliases,
    ).copy()
    # Both directions share the observation ID and the same spare-shift explanation.
    notes = attribution["undefined_notes"]
    if notes:
        def wire_key(idx):
            row = undefined_df.iloc[idx]
            return tuple(sorted(((row["SrcDevice"], row["SrcPort"]), (row["DstDevice"], row["DstPort"]))))
        by_wire = {wire_key(idx): note for idx, note in notes.items()}
        undefined_df["Reason"] = [by_wire.get(wire_key(idx), "") for idx in range(len(undefined_df))]
    undef_order = ["SU/POD", "SrcDevice", "SrcPort", "DstDevice", "DstPort"]
    for opt_col in ("Status", "Reason"):
        if opt_col in undefined_df.columns:
            undef_order.append(opt_col)
    for extra_col in undefined_df.columns:
        if extra_col not in undef_order and extra_col != "Source-Ref":
            undef_order.append(extra_col)
    if "Source-Ref" in undefined_df.columns:
        undef_order.append("Source-Ref")
    undefined_df = undefined_df[[c for c in undef_order if c in undefined_df.columns]].copy()

    miswired_clean = _strip_internal(compared.miswired).drop(columns=["Operator action"], errors="ignore")
    miswired_df = decorate_comparison_sheet(
        miswired_clean,
        peer_col="Expected_DstDevice",
        default_columns=[
            "SrcDevice", "SrcPort_Alias", "SrcPort",
            "Expected_DstDevice", "Expected_DstPort_Alias", "Expected_DstPort",
            "Actual_DstDevice", "Actual_DstPort", "Source-Ref",
        ],
        location_payload=location_payload,
        aliases=aliases,
    ).copy()
    miswired_df["Fix_Group"] = mis_fg if len(miswired_df) == len(mis_fg) else pd.Series(dtype="object")
    miswired_df["Suggested_Action"] = mis_sa if len(miswired_df) == len(mis_sa) else pd.Series(dtype="object")
    miswired_order = [
        "SU/POD", "SrcDevice", "SrcPort_Alias", "SrcPort",
        "Expected_DstDevice", "Expected_DstDevice_Alias", "Expected_DstPort_Alias", "Expected_DstPort",
        "Actual_DstDevice", "Actual_DstPort",
    ]
    if "Reason" in miswired_df.columns:
        miswired_order.append("Reason")
    for extra_col in miswired_df.columns:
        if extra_col not in miswired_order and extra_col not in {"Fix_Group", "Suggested_Action", "Source-Ref"}:
            miswired_order.append(extra_col)
    miswired_order.extend(["Fix_Group", "Suggested_Action", "Source-Ref"])
    miswired_df = miswired_df[[c for c in miswired_order if c in miswired_df.columns]].copy()

    # Prepend persistent numeric `ID` (`200001+` or `NV30xxx (200001)`) at col 0 across all comparison sheets
    monitor_dir = resolve_project_monitor_dir(display_output or output)
    ledger_aliases = getattr(aliases, "alias_to_canonical", None) if aliases is not None else None
    fault_map = load_fault_id_map(monitor_dir, "ib")

    def _sheet_row_specs(
        frame: pd.DataFrame,
        *,
        z_dev_col: str,
        z_port_col: str,
        src_alias_col: str = "",
        z_alias_col: str = "",
        default_kind: str = "planned",
    ) -> list[tuple[str, str, str, str, str, str, str]]:
        specs: list[tuple[str, str, str, str, str, str, str]] = []
        if frame.empty:
            return specs
        for f_row in frame.to_dict("records"):
            a_n = clean_text(f_row.get("SrcDevice"))
            a_p = clean_text(f_row.get("SrcPort"))
            z_n = clean_text(f_row.get(z_dev_col))
            z_p = clean_text(f_row.get(z_port_col))
            a_pa = clean_text(f_row.get(src_alias_col)) if src_alias_col else ""
            z_pa = clean_text(f_row.get(z_alias_col)) if z_alias_col else ""
            lkey = canonical_link_key(
                "ib", a_n, a_p, z_n, z_p, kind=default_kind, alias_map=ledger_aliases
            )
            specs.append((lkey, a_n, a_p, z_n, z_p, a_pa, z_pa))
        return specs

    match_specs = _sheet_row_specs(
        matching_df, z_dev_col="DstDevice", z_port_col="DstPort",
        src_alias_col="SrcPort_Alias", z_alias_col="DstPort_Alias",
    )
    loose_specs = _sheet_row_specs(
        loose_matching_df, z_dev_col="Expected_DstDevice", z_port_col="Expected_DstPort",
        src_alias_col="SrcPort_Alias", z_alias_col="Expected_DstPort_Alias",
    )
    down_specs = _sheet_row_specs(
        down_df, z_dev_col="Expected_DstDevice", z_port_col="Expected_DstPort",
        src_alias_col="SrcPort_Alias", z_alias_col="Expected_DstPort_Alias",
    )
    unconfirmed_specs = _sheet_row_specs(
        unconfirmed_df, z_dev_col="Expected_DstDevice", z_port_col="Expected_DstPort",
        src_alias_col="SrcPort_Alias", z_alias_col="Expected_DstPort_Alias",
    )
    undef_specs = _sheet_row_specs(
        undefined_df, z_dev_col="DstDevice", z_port_col="DstPort",
        default_kind="undefined",
    )
    misw_specs = _sheet_row_specs(
        miswired_df, z_dev_col="Expected_DstDevice", z_port_col="Expected_DstPort",
        src_alias_col="SrcPort_Alias", z_alias_col="Expected_DstPort_Alias",
    )

    all_link_keys = [
        spec[0]
        for group_specs in (match_specs, loose_specs, down_specs, unconfirmed_specs, undef_specs, misw_specs)
        for spec in group_specs
        if spec[0]
    ]
    id_map = assign_link_ids(
        "ib", all_link_keys, monitor_dir=monitor_dir, persist=(monitor_dir is not None)
    )

    for target_df, target_specs in (
        (matching_df, match_specs),
        (loose_matching_df, loose_specs),
        (down_df, down_specs),
        (unconfirmed_df, unconfirmed_specs),
        (undefined_df, undef_specs),
        (miswired_df, misw_specs),
    ):
        id_col_vals: list[str] = []
        for lkey, a_n, a_p, z_n, z_p, a_pa, z_pa in target_specs:
            lid = id_map.get(lkey, "")
            fid = lookup_fault_id(fault_map, a_n, a_p, z_n, z_p, alias_map=ledger_aliases)
            if not fid and (a_pa or z_pa):
                fid = lookup_fault_id(
                    fault_map, a_n, a_pa or a_p, z_n, z_pa or z_p, alias_map=ledger_aliases
                )
            id_col_vals.append(format_display_id(lid, fid))
        target_df.insert(0, "ID", pd.Series(id_col_vals, dtype="object"))

    pre_sheets = [
        ("IBDGNT_Link_Table", _strip_internal(actual.links), True),
        ("IBDGNT_Unresolved", _strip_internal(actual.unresolved), True),
        ("Plane_Faulty_Links", _strip_internal(actual.plane_faulty), True),
    ]
    if actual_details is not None:
        pre_sheets.append(("IBLinkInfo_Ports", actual_details, True))
    pre_sheets.extend([
        ("P2P_Link_Table", _strip_internal(plan.links), True),
        ("P2P_Incomplete", _strip_internal(plan.incomplete), True),
        ("P2P_Duplicates", _strip_internal(plan.duplicates), True),
        ("P2P_Mapping_Failed", _strip_internal(plan.mapping_failed), True),
        ("P2P_Endpoint_Conflicts", _strip_internal(plan.endpoint_conflicts), True),
        ("Actual_Endpoint_Conflicts", _strip_internal(compared.actual_conflicts), True),
    ])
    write_sheets(workbook, pre_sheets)
    for cmp_name, cmp_df in (
        ("Matching_Links", matching_df),
        ("Loose_Matching_Links", loose_matching_df),
        ("Miswired_Links", miswired_df),
        ("Down_Links", down_df),
        ("Unconfirmed_Links", unconfirmed_df),
        ("Undefined_Links", undefined_df),
    ):
        _write_comparison_sheet(workbook, cmp_name, cmp_df)
    if plan.format_name == "cvt":
        write_sheets(workbook, [("Unchecked_Links", _strip_internal(plan.unchecked_links()), True)])
    workbook.close()


def _requires_cvt_provenance(p2p_path: Path) -> bool:
    if os.path.lexists(sidecar_path(p2p_path)):
        return True
    try:
        resolved = p2p_path.resolve()
    except OSError:
        resolved = p2p_path
    for candidate in (p2p_path, resolved):
        if candidate.parent.name.casefold() in {"99-output-p2p", "output-p2p"}:
            return True
        if "DAY0-Prepare" in candidate.parts:
            return True
    return False


_XDR_MULTIPLANE_HINT_RE = re.compile(
    r"(?i)(?:\bQM?34\d{2}(?:[A-Z0-9_-]*)|\bXDR\b|:[^,\s\"]*/U[2-4]\b|(?:^|,)\s*Plane\s*(?:,|$)|START_APORTS)"
)


def _warn_if_unpacked_xdr_missing_aports(actual_input: Path, ibdir: Path, plan: PlanResult) -> None:
    if not actual_input.is_dir():
        return
    db_csv = ibdir / "ibdiagnet2.db_csv"
    if not db_csv.is_file() or (ibdir / "ibdiagnet2.aports").exists():
        return
    looks_multiplane = False
    if plan.cvt_data is not None:
        for node in plan.cvt_data.nodes.values():
            if _XDR_MULTIPLANE_HINT_RE.search(f"{node.model} {node.node_type} {node.server_profile}"):
                looks_multiplane = True
                break
        if not looks_multiplane:
            for lk in plan.cvt_data.links:
                if _XDR_MULTIPLANE_HINT_RE.search(lk.protocol):
                    looks_multiplane = True
                    break
    if not looks_multiplane:
        for cand_name in ("ibdiagnet2.db_csv", "ibdiagnet2.net_dump", "ibdiagnet2.net_dump_ext"):
            cand_p = ibdir / cand_name
            if not cand_p.is_file():
                continue
            try:
                with cand_p.open("r", encoding="utf-8", errors="replace") as fh:
                    chunk = fh.read(2 * 1024 * 1024)
                if _XDR_MULTIPLANE_HINT_RE.search(chunk):
                    looks_multiplane = True
                    break
            except OSError:
                continue
    if looks_multiplane:
        print(
            "[WARN] unpacked ibdiagnet directory lacks ibdiagnet2.aports; "
            "XDR multi-plane aggregation requires the original .tgz archive or ibdiagnet2.aports",
            file=sys.stderr,
            flush=True,
        )


def default_validation_directory(workbook: Path) -> Path:
    """Keep an explicitly project-bound CVT with its own sidecars, even for offline validation."""
    from tools.project_pointer import p2p_input_project, tools_output_directory
    try:
        return tools_output_directory(_REPO_ROOT, "99-output-p2p", project=p2p_input_project(workbook))
    except (ValueError, OSError) as exc:
        raise SystemExit(f"ERROR: {exc}; specify --output for standalone analysis") from None


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    eff_allow_sim = bool(
        getattr(args, "allow_sim_sources", False)
        or os.environ.get("HTTP_ALLOW_SIM_SOURCES") == "1"
    )
    actual_input = Path(args.iblinkinfo or args.ibdiagnet).expanduser().resolve()
    actual_format = "iblinkinfo" if args.iblinkinfo else "ibdiagnet"
    p2p_path = Path(args.p2p)
    output = (Path(args.output).expanduser().resolve() if args.output else
              default_validation_directory(p2p_path) / default_report_path(actual_input).name)
    payload_output = Path(args.payload_json).expanduser().resolve() if args.payload_json else None
    profile_catalog = Path(args.port_profiles) if args.port_profiles else None
    if not p2p_path.is_file():
        sys.exit(f"ERROR: P2P file not found: {p2p_path}")
    if profile_catalog is not None and not profile_catalog.is_file():
        sys.exit(f"ERROR: port profile catalog not found: {profile_catalog}")

    report_tmp: Path | None = None
    payload_tmp: Path | None = None
    try:
        cvt_record: dict | None = None
        expected_digest: str | None = None
        expected_inputs: dict | None = None
        device_type_for = None

        explicit_hi = Path(args.host_interfaces).expanduser() if args.host_interfaces else None
        host_interfaces_path: Path | None = None
        if _requires_cvt_provenance(p2p_path):
            try:
                cvt_record = read_cvt_provenance(p2p_path)
            except ProvenanceError as exc:
                remedy = cvt_remedy_line(exc)
                if remedy:
                    print(remedy, file=sys.stderr, flush=True)
                raise
            note = devices_changed_note(cvt_record)
            if note:
                print(note, flush=True)
            cvt_bytes = p2p_path.read_bytes()
            expected_digest = cvt_record["cvt_sha256"]
            if hashlib.sha256(cvt_bytes).hexdigest() != expected_digest:
                raise ProvenanceError("CVT bytes changed before parsing")
            host_interfaces_path = resolve_project_host_interfaces_path(
                p2p_path, explicit=explicit_hi, cvt_record=cvt_record
            )
            expected_inputs = capture_report_inputs(
                actual_input,
                profile_catalog,
                cvt=p2p_path,
                host_interfaces=host_interfaces_path,
                allow_sim_sources=eff_allow_sim,
            )
            from topology_rules import load_inventory_sections, resolve_inventory_device_type
            sections = load_inventory_sections(Path(cvt_record["sources"]["inventory"]["resolved_path"]))

            @lru_cache(maxsize=None)
            def _device_type_for(name: str) -> str:
                return resolve_inventory_device_type(name, sections)

            device_type_for = _device_type_for
        else:
            cvt_bytes = p2p_path.read_bytes()
            host_interfaces_path = resolve_project_host_interfaces_path(p2p_path, explicit=explicit_hi)
            if host_interfaces_path is None and output.parent.name.casefold() in {"99-output-p2p", "output-p2p"}:
                cand_hi = output.parent.parent / "04-host-interfaces.csv"
                if cand_hi.is_file():
                    host_interfaces_path = cand_hi

        aliases = None
        if args.device_aliases:
            from tools.device_identity import read_device_aliases
            alias_path = Path(args.device_aliases).expanduser()
            aliases = read_device_aliases(alias_path, allow_missing=False)

        location_payload: Mapping[str, object] | None = None
        if args.location_json:
            from ztp.tools.p2p_standardize import read_location_json
            expected_p2p_sha = (
                cvt_record["sources"]["p2p"]["sha256"]
                if cvt_record is not None and "p2p" in cvt_record.get("sources", {})
                else None
            )
            location_payload = read_location_json(
                Path(args.location_json).expanduser(),
                expected_p2p_sha256=expected_p2p_sha,
                allow_missing=False,
            )

        print(f"Loading P2P/CVT: {p2p_path} ...")
        plan = parse_plan(io.BytesIO(cvt_bytes), profile_catalog, device_type_for=device_type_for)
        planned_sw_models = (
            [n.model for n in plan.cvt_data.nodes.values() if is_switch_type(n.node_type) and n.model]
            if plan.cvt_data is not None
            else []
        )

        actual_details = None
        payload_records: list[dict] | None = None
        eff_hi_for_match = (
            host_interfaces_path
            if (host_interfaces_path is not None and host_interfaces_path.is_file())
            else None
        )
        if args.iblinkinfo:
            print(f"Loading iblinkinfo input: {actual_input} ...")
            actual, actual_details = build_actual_links_from_iblinkinfo(actual_input)
            if payload_output is not None:
                payload_records = build_cvt_payload_from_iblinkinfo(
                    plan,
                    actual_input,
                    collected_epoch=args.collected_epoch,
                    aliases=aliases,
                    host_interfaces=eff_hi_for_match,
                    allow_sim_sources=eff_allow_sim,
                )
        else:
            print(f"Loading ibdiagnet input: {actual_input} ...")
            with open_snapshot(actual_input) as ibdir:
                print(f"Using ibdiagnet snapshot: {ibdir}")
                verify_xdr_aports_integrity(ibdir, switch_models=planned_sw_models)
                _warn_if_unpacked_xdr_missing_aports(actual_input, ibdir, plan)
                actual = build_actual_links(ibdir)
                if payload_output is not None:
                    payload_records = build_cvt_payload_from_ibdiagnet(
                        plan,
                        ibdir,
                        actual_input=actual_input,
                        collected_epoch=args.collected_epoch,
                        aliases=aliases,
                        host_interfaces=eff_hi_for_match,
                        allow_sim_sources=eff_allow_sim,
                    )

        compared = compare_links(
            actual.links,
            plan.links,
            mapping_failed=plan.mapping_failed if plan.format_name == "cvt" else None,
            aliases=aliases,
            cvt_data=plan.cvt_data,
            host_interfaces=eff_hi_for_match,
            switch_guids=actual.switch_guids,
            allow_sim_sources=eff_allow_sim,
        )
        if payload_records is not None:
            enrich_cvt_circuits_with_attribution(payload_records, plan, compared, aliases=aliases)

        # Stage XLSX report and optional wire JSON to hidden sibling .tmp files first
        output.parent.mkdir(parents=True, exist_ok=True)
        report_tmp = output.parent / f".{output.name}.{secrets.token_hex(8)}.tmp"
        write_report(
            report_tmp,
            actual_input,
            actual_format,
            p2p_path,
            plan,
            actual,
            compared,
            actual_details,
            expected_digest,
            location_payload=location_payload,
            aliases=aliases,
            display_output=output,
        )
        _check_report_sheets(report_tmp)

        if payload_output is not None:
            assert payload_records is not None
            seen_ids: set[str] = set()
            for rec in payload_records:
                cid = str(rec.get("circuit_id") or "")
                if not cid or cid in seen_ids:
                    raise ValueError(f"invalid or duplicate circuit_id in payload: {cid!r}")
                seen_ids.add(cid)
            serialized = (json.dumps(payload_records, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
            payload_output.parent.mkdir(parents=True, exist_ok=True)
            payload_tmp = payload_output.parent / f".{payload_output.name}.{secrets.token_hex(8)}.tmp"
            p_fd = os.open(
                payload_tmp,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            with os.fdopen(p_fd, "wb") as p_stream:
                p_stream.write(serialized)
                p_stream.flush()
                os.fchmod(p_stream.fileno(), 0o644)
                os.fsync(p_stream.fileno())

        output_existed = output.exists()
        os.replace(report_tmp, output)
        report_tmp = None
        try:
            if payload_output is not None and payload_tmp is not None:
                os.replace(payload_tmp, payload_output)
                payload_tmp = None
            if cvt_record is not None:
                write_report_provenance(
                    output,
                    p2p_path,
                    actual_input,
                    profile_catalog,
                    expected_inputs=expected_inputs,
                    host_interfaces=host_interfaces_path,
                    allow_sim_sources=eff_allow_sim,
                )
        except BaseException:
            if not output_existed:
                try:
                    output.unlink()
                except FileNotFoundError:
                    pass
            raise
    except (OSError, ValueError, KeyError, ProvenanceError) as exc:
        sys.exit(f"ERROR: {exc}")
    finally:
        for tmp_file in (report_tmp, payload_tmp):
            if tmp_file is not None:
                try:
                    tmp_file.unlink()
                except FileNotFoundError:
                    pass

    actual_total, actual_sw_hca, actual_sw_sw = _logical_actual_counts(actual)
    section(f"Actual Links ({actual_format})")
    count_line("Total", actual_total)
    count_line("SW-HCA", actual_sw_hca)
    count_line("SW-SW", actual_sw_sw)
    count_line("Plane Faulty physical links", _unique_physical_count(actual.plane_faulty))
    count_line("Unresolved endpoints", len(actual.unresolved))

    plan_total, plan_sw_hca, plan_sw_sw = _plan_counts(plan)
    section(f"P2P Defined Links ({plan.format_name})")
    count_line("Raw", plan.raw_count)
    count_line("Valid", plan_total)
    count_line("SW-HCA", plan_sw_hca)
    count_line("SW-SW", plan_sw_sw)
    count_line("Incomplete", len(plan.incomplete))
    count_line("Duplicates removed", len(plan.duplicates))
    count_line("Port mapping failed", len(plan.mapping_failed))
    count_line("Endpoint conflicts", len(plan.endpoint_conflicts))

    section("Validation Results")
    count_line("Matching", len(compared.matching))
    count_line("Loose Matching", len(compared.loose_matching))
    count_line("Miswired", len(compared.miswired))
    count_line("Down", len(compared.missing))
    count_line("Unconfirmed", len(compared.unconfirmed))
    count_line("Undefined", len(compared.undefined))
    count_line("Classified Rows", plan_total + len(compared.undefined))
    count_line("Actual endpoint conflicts", len(compared.actual_conflicts))

    print(f"\nExcel report written: {output}")
    if payload_output is not None:
        if payload_output.name.startswith(".") and payload_output.name.endswith(".tmp"):
            print(f"CVT payload JSON staged: {payload_output}")
        else:
            print(f"CVT payload JSON written: {payload_output}")


if __name__ == "__main__":
    main()
