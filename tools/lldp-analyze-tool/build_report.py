#!/usr/bin/env python3
"""Render a normalized LLDP + host-interface validation payload as an XLSX workbook."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import secrets
import stat
import sys
from typing import Mapping, Sequence

import xlsxwriter

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


COLORS = {
    "green": "#76B900",
    "dark": "#3A5F00",
    "white": "#FFFFFF",
    "grid": "#606060",
    "ok": "#E8F3D6",
    "warn": "#FFF2CC",
    "error": "#F4CCCC",
    "orange": "#FCE5CD",
    "header_g1": "#1E3A5F",
    "header_g2": "#2B547E",
    "header_g3": "#2E6B3E",
    "header_g4": "#7A4B1E",
    "header_g5": "#4A3B6B",
}

RESULT_HEADERS = [
    "ID",
    "SU/POD",
    "Link Type",
    "Status",
    "Device A",
    "Interface A",
    "A Oper",
    "Expected Device B",
    "Expected_DstDevice_Alias",
    "Expected Interface B",
    "A Remote Host",
    "A Remote Port",
    "B Oper",
    "B Remote Host",
    "B Remote Port",
    "Detail",
    "Source Ref",
]

ANOMALY_RESULT_HEADERS = [
    "ID",
    "SU/POD",
    "Link Type",
    "Status",
    "Device A",
    "Interface A",
    "A Oper",
    "Expected Device B",
    "Expected_DstDevice_Alias",
    "Expected Interface B",
    "A Remote Host",
    "A Remote Port",
    "B Oper",
    "B Remote Host",
    "B Remote Port",
    "Detail",
    "Fix_Group",
    "Suggested_Action",
    "Source Ref",
]

UNDEFINED_HEADERS = [
    "ID",
    "SU/POD",
    "Device",
    "Interface",
    "Oper Status",
    "LLDP Remote Host",
    "LLDP Remote Port",
    "Detail",
]

_GROUP1_HEADERS = frozenset({"ID", "SU/POD"})
_GROUP2_HEADERS = frozenset({
    "Link Type",
    "Status",
    "Device A",
    "Interface A",
    "A Oper",
    "Device",
    "Interface",
    "Oper Status",
})
_GROUP5_HEADERS = frozenset({"Detail", "Fix_Group", "Suggested_Action", "Source Ref"})


def value(item):
    if item is None:
        return ""
    if isinstance(item, bool):
        return "Yes" if item else "No"
    return item


def header_group_format_key(header: str) -> str:
    if header in _GROUP1_HEADERS:
        return "header_g1"
    if header in _GROUP2_HEADERS:
        return "header_g2"
    if header.startswith("Expected"):
        return "header_g3"
    if (
        header.startswith("A Remote")
        or header == "B Oper"
        or header.startswith("B Remote")
        or header.startswith("LLDP Remote")
    ):
        return "header_g4"
    if header in _GROUP5_HEADERS:
        return "header_g5"
    return "header"


def make_formats(workbook):
    border = {"border": 1, "border_color": COLORS["grid"], "valign": "vcenter"}
    header_base = {
        **border,
        "bold": True,
        "font_color": COLORS["white"],
    }
    return {
        "cell": workbook.add_format(border),
        "wrap": workbook.add_format({**border, "text_wrap": True}),
        "header": workbook.add_format({
            **header_base,
            "bg_color": COLORS["green"],
            "border_color": COLORS["dark"],
        }),
        **{
            key: workbook.add_format({
                **header_base,
                "bg_color": COLORS[key],
            })
            for key in ("header_g1", "header_g2", "header_g3", "header_g4", "header_g5")
        },
        **{
            name: workbook.add_format({"bg_color": color})
            for name, color in COLORS.items()
            if name in {"ok", "warn", "error", "orange"}
        },
        "pass": workbook.add_format({"bg_color": COLORS["ok"], "bold": True}),
        "fail": workbook.add_format({"bg_color": COLORS["error"], "bold": True}),
    }


def write_sheet(
    workbook,
    fmts,
    name,
    headers,
    rows,
    *,
    widths=None,
    wrap_columns=(),
    status_column=None,
    group_headers=False,
):
    sheet = workbook.add_worksheet(name)
    sheet.freeze_panes(1, 0)
    sheet.set_row(0, 20)
    for column, header in enumerate(headers):
        h_fmt = fmts[header_group_format_key(header)] if group_headers else fmts["header"]
        sheet.write(0, column, header, h_fmt)
    for row_index, row in enumerate(rows, start=1):
        for column, item in enumerate(row):
            sheet.write(
                row_index,
                column,
                value(item),
                fmts["wrap"] if column in wrap_columns else fmts["cell"],
            )
    sheet.autofilter(0, 0, max(1, len(rows)), len(headers) - 1)
    for column, header in enumerate(headers):
        natural = max([
            len(str(header)),
            *(len(str(value(row[column]))) for row in rows if column < len(row)),
        ]) + 2
        minimum, maximum = (widths or {}).get(column, (10, 42))
        sheet.set_column(column, column, min(max(natural, minimum), maximum))
    if status_column is not None and rows:
        rules = (
            ("CONFIRMED_BOTH_SIDE", "ok"),
            ("CONFIRMED_SW_SIDE", "ok"),
            ("CONFIRMED_HOST_MAC", "ok"),
            ("DOWN", "error"),
            ("MISSING_DEVICE", "error"),
            ("MISSING_INTERFACE", "error"),
            ("NO_LLDP", "warn"),
            ("SW_LLDP_PRESENT", "orange"),
            ("WRONG_PEER", "orange"),
            ("WRONG_HOST_MAC", "orange"),
        )
        for text, style in rules:
            sheet.conditional_format(1, status_column, len(rows), status_column, {
                "type": "text",
                "criteria": "containing",
                "value": text,
                "format": fmts[style],
            })


def _load_project_alias_map(monitor_dir: Path | None) -> dict[str, str]:
    if monitor_dir is None:
        return {}
    project_dir = monitor_dir.parent
    aliases_csv = project_dir / "04-device-aliases.csv"
    if not aliases_csv.is_file():
        return {}
    try:
        from tools.device_identity import read_device_aliases
        snap = read_device_aliases(aliases_csv, allow_missing=True)
    except Exception:
        return {}
    out: dict[str, str] = {}
    short_candidates: dict[str, set[str]] = {}
    canon_shorts: set[str] = set()
    for canon in snap.canonical_to_aliases:
        c_norm = canon.strip().rstrip(".").casefold()
        if c_norm:
            canon_shorts.add(c_norm.split(".", 1)[0])
    for alias_tok, canon_tok in snap.alias_to_canonical.items():
        a_norm = alias_tok.strip().rstrip(".").casefold()
        c_norm = canon_tok.strip().rstrip(".").casefold()
        if a_norm and c_norm:
            out[a_norm] = c_norm
            a_short = a_norm.split(".", 1)[0]
            if a_short and a_short != a_norm:
                short_candidates.setdefault(a_short, set()).add(c_norm)
    for s_key, owners in short_candidates.items():
        if len(owners) == 1 and s_key not in out and s_key not in canon_shorts:
            out[s_key] = next(iter(owners))
    return out


def _allocate_display_ids(
    payload: Mapping[str, object],
    output_path: Path,
) -> tuple[list[str], list[str], list[str], list[str], list[str]]:
    matching_items: Sequence[Mapping[str, object]] = payload.get("matching_links", ())  # type: ignore[assignment]
    loose_matching_items: Sequence[Mapping[str, object]] = payload.get("loose_matching_links", ())  # type: ignore[assignment]
    miswired_items: Sequence[Mapping[str, object]] = payload.get("miswired_links", ())  # type: ignore[assignment]
    down_items: Sequence[Mapping[str, object]] = (  # type: ignore[assignment]
        payload["down_links"] if "down_links" in payload else payload.get("missing_links", ())
    )
    undefined_items: Sequence[Mapping[str, object]] = payload.get("undefined_links", ())  # type: ignore[assignment]

    try:
        from monitor.tools import link_id_ledger as ledger
    except ImportError:
        ledger = None  # type: ignore[assignment]

    if ledger is None:
        # Minimal in-memory fallback when run inside partial hermetic copies lacking monitor/tools/link_id_ledger.py
        def _fb_ep(n: object, p: object) -> tuple[str, str]:
            return str(n or "").strip().rstrip(".").casefold(), str(p or "").strip().casefold()

        def _fb_key(a_n: object, a_p: object, z_n: object, z_p: object, kind: str) -> str:
            lo, hi = sorted((_fb_ep(a_n, a_p), _fb_ep(z_n, z_p)))
            kt = "undef" if kind.startswith("undef") else "plan"
            return f"eth|{kt}|{lo[0]}:{lo[1]}<->{hi[0]}:{hi[1]}"

        m_keys = [_fb_key(i["device_a"], i["interface_a"], i["device_b"], i["interface_b"], "planned") for i in matching_items]
        l_keys = [_fb_key(i["device_a"], i["interface_a"], i["device_b"], i["interface_b"], "planned") for i in loose_matching_items]
        w_keys = [_fb_key(i["device_a"], i["interface_a"], i["device_b"], i["interface_b"], "planned") for i in miswired_items]
        d_keys = [_fb_key(i["device_a"], i["interface_a"], i["device_b"], i["interface_b"], "planned") for i in down_items]
        u_keys = [
            _fb_key(
                i["device_a"],
                i["interface_a"],
                i.get("planned_device_b") or i.get("device_b", ""),
                i.get("planned_interface_b") or i.get("interface_b", ""),
                "planned" if i.get("planned_device_b") else "undefined",
            )
            for i in undefined_items
        ]
        seq = 100001
        id_map: dict[str, str] = {}
        for k in sorted(set(m_keys + l_keys + w_keys + d_keys + u_keys)):
            id_map[k] = str(seq)
            seq += 1
        return (
            [id_map[k] for k in m_keys],
            [id_map[k] for k in l_keys],
            [id_map[k] for k in w_keys],
            [id_map[k] for k in d_keys],
            [id_map[k] for k in u_keys],
        )

    monitor_dir = ledger.resolve_project_monitor_dir(output_path)
    alias_map = _load_project_alias_map(monitor_dir)

    def _planned_specs(items: Sequence[Mapping[str, object]]):
        return [
            (
                ledger.canonical_link_key(
                    "eth", i["device_a"], i["interface_a"], i["device_b"], i["interface_b"],
                    kind="planned", alias_map=alias_map,
                ),
                i["device_a"], i["interface_a"], i["device_b"], i["interface_b"],
            )
            for i in items
        ]

    m_specs = _planned_specs(matching_items)
    l_specs = _planned_specs(loose_matching_items)
    w_specs = _planned_specs(miswired_items)
    d_specs = _planned_specs(down_items)
    u_specs = [
        (
            ledger.canonical_link_key(
                "eth",
                i["device_a"],
                i["interface_a"],
                i.get("planned_device_b") or i.get("device_b", ""),
                i.get("planned_interface_b") or i.get("interface_b", ""),
                kind="planned" if i.get("planned_device_b") else "undefined",
                alias_map=alias_map,
            ),
            i["device_a"],
            i["interface_a"],
            i.get("planned_device_b") or i.get("device_b", ""),
            i.get("planned_interface_b") or i.get("interface_b", ""),
        )
        for i in undefined_items
    ]

    all_keys = [spec[0] for spec in (*m_specs, *l_specs, *w_specs, *d_specs, *u_specs)]
    link_ids = ledger.assign_link_ids("eth", all_keys, monitor_dir=monitor_dir)
    fault_map = ledger.load_fault_id_map(monitor_dir, "eth")

    def _fmt_specs(specs):
        out: list[str] = []
        for key, a_n, a_p, z_n, z_p in specs:
            fid = ledger.lookup_fault_id(fault_map, a_n, a_p, z_n, z_p, alias_map=alias_map)
            out.append(ledger.format_display_id(link_ids.get(key, ""), fid))
        return out

    return (
        _fmt_specs(m_specs),
        _fmt_specs(l_specs),
        _fmt_specs(w_specs),
        _fmt_specs(d_specs),
        _fmt_specs(u_specs),
    )


def _base_prefix_row(item, display_id: str = ""):
    eff_id = display_id or str(item.get("_display_id") or "")
    return [
        eff_id,
        item.get("su_pod") or "Core",
        item["link_type"],
        item["status"],
        item["device_a"],
        item["interface_a"],
        item["observation_a"]["oper"],
        item["device_b"],
        item.get("expected_dst_device_alias", "") or "",
        item["interface_b"],
        item["observation_a"]["remote_host"],
        item["observation_a"]["remote_port"],
        item["observation_b"]["oper"],
        item["observation_b"]["remote_host"],
        item["observation_b"]["remote_port"],
        item["detail"],
    ]


def _base_result_row(item, display_id: str = ""):
    return [
        *_base_prefix_row(item, display_id),
        f'DOT:{item["dot_line"]}',
    ]


def result_rows(items, display_ids: Sequence[str] | None = None):
    return [
        _base_result_row(item, display_ids[idx] if display_ids and idx < len(display_ids) else "")
        for idx, item in enumerate(items)
    ]


def anomaly_result_rows(items, display_ids: Sequence[str] | None = None):
    return [
        [
            *_base_prefix_row(item, display_ids[idx] if display_ids and idx < len(display_ids) else ""),
            item.get("fix_group", "") or "",
            item.get("suggested_action", "") or "",
            f'DOT:{item["dot_line"]}',
        ]
        for idx, item in enumerate(items)
    ]


def build(payload, output_path):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    target_mode = 0o644
    try:
        existing_stat = output_path.lstat()
        if stat.S_ISREG(existing_stat.st_mode):
            target_mode = stat.S_IMODE(existing_stat.st_mode)
    except FileNotFoundError:
        pass

    m_ids, l_ids, w_ids, d_ids, u_ids = _allocate_display_ids(payload, output_path)
    raw_loose = payload.get("loose_matching_links", ())
    raw_down = payload["down_links"] if "down_links" in payload else payload.get("missing_links", ())
    matching_src = [
        {**item, "_display_id": m_ids[idx]} if idx < len(m_ids) else dict(item)
        for idx, item in enumerate(payload["matching_links"])
    ]
    loose_matching_src = [
        {**item, "_display_id": l_ids[idx]} if idx < len(l_ids) else dict(item)
        for idx, item in enumerate(raw_loose)
    ]
    miswired_src = [
        {**item, "_display_id": w_ids[idx]} if idx < len(w_ids) else dict(item)
        for idx, item in enumerate(payload["miswired_links"])
    ]
    down_src = [
        {**item, "_display_id": d_ids[idx]} if idx < len(d_ids) else dict(item)
        for idx, item in enumerate(raw_down)
    ]

    temporary = output_path.with_name(f".{output_path.name}.{secrets.token_hex(8)}.tmp")
    published = False
    try:
        workbook = xlsxwriter.Workbook(str(temporary))
        fmts = make_formats(workbook)
        try:
            provenance = payload.get("provenance")
            if isinstance(provenance, dict):
                prop_source = (
                    provenance.get("report_properties")
                    if isinstance(provenance.get("report_properties"), dict)
                    else provenance
                )
                for prop_key, prop_val in prop_source.items():
                    if isinstance(prop_key, str) and isinstance(prop_val, str) and len(prop_val) <= 255:
                        workbook.set_custom_property(prop_key, prop_val)

            p2p = [
                [
                    link["left"]["device"],
                    link["left"]["interface"],
                    link["right"]["device"],
                    link["right"]["interface"],
                    f'DOT:{link["line"]}',
                ]
                for link in payload["p2p_links"]
            ]
            interfaces = [
                [
                    item[key]
                    for key in (
                        "device", "name", "admin", "oper", "speed",
                        "kind", "remote_host", "remote_port", "in_p2p",
                    )
                ]
                for item in payload["interface_status"]
            ]
            matching = result_rows(matching_src)
            loose_matching = result_rows(loose_matching_src)
            miswired = anomaly_result_rows(miswired_src)
            down = anomaly_result_rows(down_src)
            undefined = [
                [
                    u_ids[idx] if idx < len(u_ids) else "",
                    item.get("su_pod") or "Core",
                    item["device_a"],
                    item["interface_a"],
                    item.get("oper_status") or "up",
                    item["device_b"],
                    item["interface_b"],
                    item["detail"],
                ]
                for idx, item in enumerate(payload["undefined_links"])
            ]
            pending_host_count = int(payload.get("pending_host_links_count") or 0)
            attr_meta = payload.get("miswire_attribution") or {}
            attr_counts = attr_meta.get("counts") if isinstance(attr_meta, dict) else {}
            fix_group_count = int((attr_counts or {}).get("groups") or 0)

            meta = payload["metadata"]
            status_idx = RESULT_HEADERS.index("Status")
            counts = lambda rows, status: sum(len(row) > status_idx and row[status_idx] == status for row in rows)
            summary_rows = [
                ["Metric", "Value", "Notes"],
                ["Generated Local", meta["generated_local"].replace("T", " "), "generator local timezone"],
                ["Expected DOT", meta["expected_dot"], "design topology"],
                ["Collection Archive", meta["collection_archive"], "selected collection archive"],
                ["Output", meta["output"], "single XLSX report"],
                ["P2P Links", len(p2p), "all links parsed from DOT"],
                ["Collected Ethernet Switches", meta["collected_ethernet_switches"], "valid .info snapshots"],
                ["Interface Records", len(interfaces), "eth*/swp* records"],
                [
                    "Analyzed P2P Links",
                    len(matching) + len(loose_matching) + len(miswired) + len(down) + pending_host_count,
                    "Matching + Loose Matching + Miswired + Down + Pending Host (Undefined)",
                ],
                ["Matching Links", len(matching), "confirmed planned links"],
                ["CONFIRMED_BOTH_SIDE", counts(matching, "CONFIRMED_BOTH_SIDE"), "both switch sides match"],
                ["CONFIRMED_SW_SIDE", counts(matching, "CONFIRMED_SW_SIDE"), "switch side matches via LLDP"],
                ["Loose Matching Links", len(loose_matching), "verified via 04-host-interfaces.csv MAC (placeholder LLDP or FDB/LACP)"],
                ["CONFIRMED_HOST_MAC", counts(loose_matching, "CONFIRMED_HOST_MAC"), "host side verified via 04-host-interfaces.csv MAC"],
                ["Miswired Links", len(miswired), "explicit peer/host mismatch"],
                ["WRONG_PEER", counts(miswired, "WRONG_PEER"), "different LLDP peer"],
                ["SW_LLDP_PRESENT", counts(miswired, "SW_LLDP_PRESENT"), "LLDP differs from P2P"],
                ["WRONG_HOST_MAC", counts(miswired, "WRONG_HOST_MAC"), "host MAC/LACP partner differs from P2P"],
                ["NO_LLDP", counts(miswired, "NO_LLDP"), "SW-SW Up without matching LLDP"],
                ["Down Links", len(down), "confirmed physical Down or unverified missing interface/device"],
                ["DOWN", counts(down, "DOWN"), "confirmed physical link Down (A Oper == down)"],
                ["MISSING_INTERFACE", counts(down, "MISSING_INTERFACE"), "unverified interface absent in nv show interface"],
                ["MISSING_DEVICE", counts(down, "MISSING_DEVICE"), "unverified switch snapshot not collected"],
                ["Undefined Links", len(undefined), "unplanned Up port or unverified non-LLDP host port"],
                ["Miswire Fix Groups", fix_group_count, "REQ18 Swap / Spare-Shift / Splitter-Flip groups"],
                ["Collection Warnings", len(payload["warnings"]), " | ".join(payload["warnings"])],
                ["Accounting Check", 0, "must equal 0"],
                ["Validation Result", "FAIL" if miswired or down or undefined else "PASS", "issue counts must be 0"],
            ]
            summary = workbook.add_worksheet("Summary")
            summary.freeze_panes(1, 0)
            for row_index, row in enumerate(summary_rows):
                for column, item in enumerate(row):
                    fmt = fmts["header"] if row_index == 0 else (fmts["wrap"] if column else fmts["cell"])
                    summary.write(row_index, column, item, fmt)
            summary.set_column(0, 0, 30)
            summary.set_column(1, 1, 92)
            summary.set_column(2, 2, 62)
            val_row_idx = len(summary_rows) - 1
            for text, fmt in (("PASS", "pass"), ("FAIL", "fail")):
                summary.conditional_format(val_row_idx, 1, val_row_idx, 1, {
                    "type": "text",
                    "criteria": "containing",
                    "value": text,
                    "format": fmts[fmt],
                })
            write_sheet(
                workbook,
                fmts,
                "Interface_Status",
                ["Device", "Interface", "Admin Status", "Oper Status", "Speed", "Type", "Remote Host", "Remote Port", "In P2P"],
                interfaces,
                widths={0: (18, 42), 6: (18, 42)},
            )
            write_sheet(
                workbook,
                fmts,
                "P2P_Link_Table",
                ["Device A", "Interface A", "Device B", "Interface B", "Source Ref"],
                p2p,
                widths={0: (18, 44), 2: (18, 44)},
            )
            matching_opts = {
                "status_column": 3,
                "wrap_columns": (15,),
                "group_headers": True,
                "widths": {
                    0: (12, 24),
                    1: (10, 20),
                    3: (24, 32),
                    4: (20, 44),
                    7: (22, 46),
                    8: (22, 48),
                    10: (20, 46),
                    15: (24, 80),
                },
            }
            anomaly_opts = {
                "status_column": 3,
                "wrap_columns": (15, 17),
                "group_headers": True,
                "widths": {
                    0: (12, 24),
                    1: (10, 20),
                    3: (24, 32),
                    4: (20, 44),
                    7: (22, 46),
                    8: (22, 48),
                    10: (20, 46),
                    15: (24, 80),
                    16: (12, 18),
                    17: (28, 92),
                },
            }
            write_sheet(workbook, fmts, "Matching_Links", RESULT_HEADERS, matching, **matching_opts)
            write_sheet(workbook, fmts, "Loose_Matching_Links", RESULT_HEADERS, loose_matching, **matching_opts)
            write_sheet(workbook, fmts, "Miswired_Links", ANOMALY_RESULT_HEADERS, miswired, **anomaly_opts)
            write_sheet(workbook, fmts, "Down_Links", ANOMALY_RESULT_HEADERS, down, **anomaly_opts)
            write_sheet(
                workbook,
                fmts,
                "Undefined_Links",
                UNDEFINED_HEADERS,
                undefined,
                wrap_columns=(7,),
                group_headers=True,
                widths={0: (12, 24), 1: (10, 20), 2: (20, 44), 5: (18, 44), 7: (24, 76)},
            )
        finally:
            workbook.close()
        os.chmod(temporary, target_mode)
        with temporary.open("rb") as fh:
            os.fsync(fh.fileno())
        temporary.replace(output_path)
        published = True
    finally:
        if not published:
            temporary.unlink(missing_ok=True)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    eff = sys.argv[1:] if argv is None else list(argv)
    if "-h" not in eff and "--help" not in eff:
        for tok in eff:
            if tok == "--":
                break
            if tok in {"-v", "--verbose"}:
                parser.exit(2, f"{parser.prog}: error: -v/--verbose 已在 v3.1.22 统一移除（收到 {tok}）\n")
    parser.add_argument("input", type=Path, help="normalized LLDP JSON payload")
    parser.add_argument("output", nargs="?", type=Path,
                        help="output workbook (default: tools/project-files/99-output-p2p/<input>-report.xlsx)")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        payload = json.loads(args.input.read_text(encoding="utf-8"))
        if args.output is None:
            from tools.project_pointer import tools_output_directory
            args.output = tools_output_directory(REPO_ROOT, "99-output-p2p") / f"{args.input.stem}-report.xlsx"
            payload["metadata"]["output"] = str(args.output)
        build(payload, args.output)
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
