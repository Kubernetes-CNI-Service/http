#!/usr/bin/env python3
"""Compare an ibdiagnet2 snapshot with a legacy P2P or CVT workbook."""

from __future__ import annotations

import argparse
import hashlib
import io
import re
import sys
from functools import lru_cache
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import xlsxwriter

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "ztp/tools"))

from ib_topology_provenance import (
    ProvenanceError,
    capture_report_inputs,
    devices_changed_since_cvt,
    read_cvt_provenance,
    recorded_name_column,
    write_report_provenance,
)

from lib.excel import write_dataframe
from lib.reporting import count_line, section, write_sheets
from lib.topology import (
    ActualResult,
    CompareResult,
    PlanResult,
    build_actual_links,
    build_actual_links_from_iblinkinfo,
    compare_links,
    device_key,
    is_host_type,
    is_switch_type,
    parse_plan,
    port_key,
)
from lib.snapshot import default_report_path, open_snapshot


DEFAULT_PROFILE_CATALOG = (
    Path(__file__).resolve().parent.parent / "config" / "port_profiles.csv"
)
# Owner 2026-11-27 (04 Q-115 (c)) and http dev 2026-11-27 (Codex LC316-066): a CVT records the device list
# it was generated with (advisory fields; a legacy source role before v3.1.6) but is never bound to it. When
# the list has changed since, the analysis goes on with the CVT as it is and says so in one line, naming the
# name column chosen at generation; the column is not chosen again here.
DEVICES_CHANGED_NOTE = (
    "[CVT-DEVICES-CHANGED] 设备清单 02-devices_config.csv 自生成 CVT 后已变；CVT 未重生成，"
    "名称列沿用生成时的选择：{column}；若清单改了名称，可能需重跑 p2p-to-validation.py"
)


def devices_changed_note(cvt_record: dict) -> str | None:
    if not devices_changed_since_cvt(cvt_record):
        return None
    column = recorded_name_column(cvt_record)
    shown = "旧 CVT 未记录" if column is None else f"「{column}」" if column else "紧挨端口的那一列"
    return DEVICES_CHANGED_NOTE.format(column=shown)


# v3.1.6 DEVHASH (coordinator add-on A3, 2026-11-27): a refused CVT gets one remedy line; the refusal itself
# and the exit code are unchanged. A new P2P goes through load (it validates the P2P and regenerates the
# CVT); any other recorded source (or the CVT itself) only needs the converter run again.
CVT_SOURCE_CHANGED_RE = re.compile(
    r"(?P<role>p2p|inventory|port_map|splitter|converter|topology_rules|cvt_template|CVT) source bytes changed\Z")


def cvt_remedy_line(exc: ProvenanceError) -> str | None:
    matched = CVT_SOURCE_CHANGED_RE.fullmatch(str(exc))
    if matched is None:
        return None
    role = matched.group("role")
    if role == "p2p":
        return ("[CVT-REMEDY] P2P 自生成 CVT 后已变：请重新 load（DAY0-Prepare/11-load.py，按现场常规方式），"
                "由 load 校验新的 P2P 并重生成 CVT")
    what = "CVT 文件本身" if role == "CVT" else f"CVT 的来源 {role}"
    return (f"[CVT-REMEDY] {what}自生成 CVT 后已变：请在 ztp/config/nvos/template/P2P 下重跑 "
            "python3 p2p-to-validation.py 重生成 CVT（或重新 load）")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare IB fabric links with a legacy P2P or CVT workbook"
    )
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
        help="output workbook; archive input defaults beside the archive",
    )
    parser.add_argument(
        "--port-profiles", metavar="CSV", default=str(DEFAULT_PROFILE_CATALOG),
        help="fallback CVT LinkPort-to-physical-port catalog",
    )
    return parser.parse_args(argv)


def _strip_internal(df: pd.DataFrame) -> pd.DataFrame:
    return df.drop(
        columns=["_dst_is_sw", "SrcType", "DstType"], errors="ignore"
    )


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
    rows = [
        ("Generated UTC", datetime.now(timezone.utc).isoformat(timespec="seconds"), ""),
        ("Actual Format", actual_format, "auto-detected by analyze.py"),
        ("P2P Format", plan.format_name, "auto-detected"),
        ("P2P Input", str(p2p_path.resolve()), ""),
        ("Expected Topology SHA256", expected_topology_sha256 or "UNVERIFIED", "CVT input bytes"),
        ("Actual Input", str(actual_input.resolve()), ""),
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
        ("Missing", len(compared.missing), "in P2P, not in actual topology"),
        ("Undefined", len(compared.undefined), "in actual topology, not in P2P"),
        ("Miswired", len(compared.miswired), "wrong destination"),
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
) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    workbook = xlsxwriter.Workbook(str(output))
    summary = _summary_frame(
        actual_input, actual_format, p2p_path, output, plan, actual, compared,
        expected_topology_sha256,
    )
    write_dataframe(workbook, "Summary", summary)
    summary_sheet = workbook.get_worksheet_by_name("Summary")
    summary_sheet.set_column(0, 0, 28)
    summary_sheet.set_column(1, 1, 150)
    summary_sheet.set_column(2, 2, 32)
    sheets = [
        ("IBDGNT_Link_Table", _strip_internal(actual.links), True),
        ("IBDGNT_Unresolved", _strip_internal(actual.unresolved), True),
        ("Plane_Faulty_Links", _strip_internal(actual.plane_faulty), True),
    ]
    if actual_details is not None:
        sheets.append(("IBLinkInfo_Ports", actual_details, True))
    sheets.extend([
        ("P2P_Link_Table", _strip_internal(plan.links), True),
        ("P2P_Incomplete", _strip_internal(plan.incomplete), True),
        ("P2P_Duplicates", _strip_internal(plan.duplicates), True),
        ("P2P_Mapping_Failed", _strip_internal(plan.mapping_failed), True),
        ("P2P_Endpoint_Conflicts", _strip_internal(plan.endpoint_conflicts), True),
        ("Actual_Endpoint_Conflicts", _strip_internal(compared.actual_conflicts), True),
        ("Matching_Links", _strip_internal(compared.matching), True),
        ("Missing_Links", _strip_internal(compared.missing), True),
        ("Undefined_Links", compared.undefined, True),
        ("Miswired_Links", _strip_internal(compared.miswired), True),
    ])
    if plan.format_name == "cvt":
        sheets.append(("Unchecked_Links", _strip_internal(plan.unchecked_links()), True))
    write_sheets(workbook, sheets)
    workbook.close()


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    actual_input = Path(args.iblinkinfo or args.ibdiagnet).expanduser().resolve()
    actual_format = "iblinkinfo" if args.iblinkinfo else "ibdiagnet"
    p2p_path = Path(args.p2p)
    output = Path(args.output).expanduser().resolve() if args.output else default_report_path(actual_input)
    profile_catalog = Path(args.port_profiles) if args.port_profiles else None
    if not p2p_path.is_file():
        sys.exit(f"ERROR: P2P file not found: {p2p_path}")
    if profile_catalog is not None and not profile_catalog.is_file():
        sys.exit(f"ERROR: port profile catalog not found: {profile_catalog}")

    try:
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
        expected_inputs = capture_report_inputs(actual_input, profile_catalog)
        actual_details = None
        if args.iblinkinfo:
            print(f"Loading iblinkinfo input: {actual_input} ...")
            actual, actual_details = build_actual_links_from_iblinkinfo(actual_input)
        else:
            print(f"Loading ibdiagnet input: {actual_input} ...")
            with open_snapshot(actual_input) as ibdir:
                print(f"Using ibdiagnet snapshot: {ibdir}")
                actual = build_actual_links(ibdir)
        print(f"Loading P2P/CVT: {p2p_path} ...")
        from topology_rules import load_inventory_sections, resolve_inventory_device_type
        sections = load_inventory_sections(Path(cvt_record["sources"]["inventory"]["resolved_path"]))

        @lru_cache(maxsize=None)
        def device_type_for(name):
            return resolve_inventory_device_type(name, sections)

        plan = parse_plan(io.BytesIO(cvt_bytes), profile_catalog, device_type_for=device_type_for)
        compared = compare_links(
            actual.links, plan.links,
            mapping_failed=plan.mapping_failed if plan.format_name == "cvt" else None,
        )
        write_report(
            output, actual_input, actual_format, p2p_path, plan, actual,
            compared, actual_details, expected_digest,
        )
        write_report_provenance(
            output, p2p_path, actual_input, profile_catalog,
            expected_inputs=expected_inputs,
        )
    except (OSError, ValueError, KeyError, ProvenanceError) as exc:
        sys.exit(f"ERROR: {exc}")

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
    count_line("Missing", len(compared.missing))
    count_line("Undefined", len(compared.undefined))
    count_line("Miswired", len(compared.miswired))
    count_line("Actual endpoint conflicts", len(compared.actual_conflicts))

    print(f"\nExcel report written: {output}")


if __name__ == "__main__":
    main()
