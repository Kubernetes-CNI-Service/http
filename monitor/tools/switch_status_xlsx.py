"""Pure-stdlib Switch Status XLSX exporter with 100% text cells and formula neutralization.

Implements `.17 E2 XLSX` (`R-009` / `#21`):
- Exports Switch Status devices using the shared 5-state model (`Category` + 21 columns = 22 columns).
- Every cell (header and data) is written strictly as `inlineStr` with built-in text number format
  `@` (`numFmtId="49"`), preventing Excel scientific-notation mangling (`15E-255`), version number
  coercion (`25.03.1014`), and leading-zero stripping (`000123`).
- Values whose leading non-whitespace character is `=`, `+`, `-`, or `@` (or tab/CR/LF) remain
  literal text (`inlineStr`, zero `<f>` formula nodes) and additionally carry `quotePrefix="1"` in
  `xl/styles.xml` so spreadsheet applications never evaluate them as formulas.
- Freezes row 1 (`topLeftCell="A2"`) and enables `autoFilter` across all columns.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
import io
from pathlib import Path
import re
from typing import Optional
import zipfile

SHEET_NAME = "Switch Status"

SWITCH_STATUS_21_COLUMNS: tuple[str, ...] = (
    "Hostname",
    "SN",
    "Model",
    "SW Version",
    "BIOS Version",
    "SSD Version",
    "ASIC Version",
    "ASIC Temp",
    "PSU Temp",
    "PSU",
    "FAN",
    "CPU Use",
    "Disk Use",
    "Mem Use",
    "NTP Sync",
    "Interfaces",
    "BGP",
    "HA",
    "Health",
    "Uptime",
    "Collection",
)

DEFAULT_XLSX_HEADERS: tuple[str, ...] = ("Category", *SWITCH_STATUS_21_COLUMNS)

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_ILLEGAL_XML_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)


def _nat_parts(text: str) -> list:
    return [int(c) if c.isdigit() else c.lower() for c in re.split(r"(\d+)", text)]


def col_index_to_letters(col_idx: int) -> str:
    """Convert 0-based column index to Excel column letters (0 -> 'A', 21 -> 'V')."""
    if col_idx < 0:
        raise ValueError(f"column index must be >= 0, got {col_idx}")
    letters = ""
    n = col_idx + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        letters = chr(65 + rem) + letters
    return letters


def sanitize_xlsx_text(value: object) -> str:
    """Convert arbitrary display value to XML-1.0-safe text without stripping content."""
    if value is None:
        return ""
    return _ILLEGAL_XML_CHARS_RE.sub("", str(value))


def requires_quote_prefix(text: str) -> bool:
    """Return True if *text* begins with a spreadsheet formula-trigger character."""
    if not text:
        return False
    if text[0] in _FORMULA_PREFIXES:
        return True
    stripped = text.lstrip(" ")
    return bool(stripped and stripped[0] in _FORMULA_PREFIXES)


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def build_switch_xlsx_filename(scope: str, gen_time_slug: str) -> str:
    """Return canonical filename `switch-status-<prod|air|all>-YYYYMMDD-HHMM.xlsx`."""
    normalized_scope = scope if scope in {"prod", "air", "all"} else "all"
    clean_slug = re.sub(r"[^0-9-]", "", str(gen_time_slug or "")).strip("-") or "00000000-0000"
    return f"switch-status-{normalized_scope}-{clean_slug}.xlsx"


def _plain_temperature_text(details: list[dict], values: list[float]) -> str:
    sensors = details or [{"current": v} for v in values]
    return "/".join(f"{float(s['current']):.0f}C" for s in sensors) if sensors else "-"


def _plain_component_summary(sw: dict, comp_type: str) -> str:
    ok_cnt = int(sw.get(f"{comp_type}_ok", 0) or 0)
    fail_cnt = int(sw.get(f"{comp_type}_fail", 0) or 0)
    total = ok_cnt + fail_cnt
    if not total:
        return "-"
    text = f"{ok_cnt}/{total}"
    if fail_cnt:
        text += f" ({fail_cnt} down)"
        failed_names = [
            f"{comp.get('name')} ({str(comp.get('state')).casefold()})"
            for comp in (sw.get("inventory_components") or [])
            if isinstance(comp, dict)
            and str(comp.get("type") or "").casefold() == comp_type
            and str(comp.get("state") or "").casefold() not in {"", "ok"}
            and comp.get("name")
        ]
        if failed_names:
            text += " " + " / ".join(failed_names)
    return text


def _plain_disk_text(disk_use: object) -> str:
    if not isinstance(disk_use, dict) or not disk_use:
        return "-"
    paths = sorted(disk_use, key=lambda p: (p != "/", p.count("/"), _nat_parts(p)))
    return "  ".join(f"{{ {p}: {float(disk_use[p]):.0f}% }}" for p in paths)


def _plain_bgp_text(sw: dict) -> str:
    if sw.get("sw_type") != "ETH":
        return "N/A"
    total = int(sw.get("bgp_total") or 0)
    if not total:
        return "-"
    est = int(sw.get("bgp_established") or 0)
    down = max(0, total - est)
    return f"{est}/{total} ({down} down)" if down else f"{est}/{total}"


def _normalize_ufm_ha_text(raw: object) -> str:
    txt = str(raw or "").strip()
    if not txt or txt in {"未就绪", "Not Ready", "-"}:
        return "Not Ready"
    for zh, en in (("不在集群", "Not in Cluster"), ("离线", "Offline"), ("主", "Primary"), ("备", "Standby"), ("在线", "Online")):
        txt = txt.replace(zh, en)
    return txt.replace(" · ", " | ").replace("—", "-")


def is_sn2201_m_model(sw: object) -> bool:
    """Return True when switch model/system_type matches DC-busbar `SN2201_M` (`#10`)."""
    if isinstance(sw, dict):
        raw = str(sw.get("model") or sw.get("system_type") or "")
    else:
        raw = str(sw or "")
    return "SN2201_M" in raw.strip().upper()


def _is_psu_only_health_reason(sw: dict) -> bool:
    reason = str(sw.get("system_health_reason") or "").strip()
    if not reason or reason.casefold() == "no data":
        return False
    parts = [p.strip() for p in reason.split(";") if p.strip()]
    return bool(parts) and all(re.match(r"^psu\d*(?:[-_/:\s]|$)", p, re.IGNORECASE) for p in parts)


def _resolve_nvl_ha_text(sw: dict) -> str:
    """Resolve NVLink `HA` text (`nmx-c/nmx-t`, `nmx-c`, `nmx-t`, or `-`) (`#20`)."""
    c_flag, t_flag = sw.get("nmx_c"), sw.get("nmx_t")
    if isinstance(c_flag, bool) or isinstance(t_flag, bool):
        c_on, t_on = bool(c_flag), bool(t_flag)
        return "nmx-c/nmx-t" if (c_on and t_on) else ("nmx-c" if c_on else ("nmx-t" if t_on else "-"))
    nmx_ha = str(sw.get("nmx_ha") or "").strip()
    if nmx_ha in {"nmx-c/nmx-t", "nmx-c", "nmx-t", "-"}:
        return nmx_ha
    raw_st = str(sw.get("nmx_status") or "-").replace("—", "-").strip()
    if raw_st in {"nmx-c/nmx-t", "nmx-c", "nmx-t"}:
        return raw_st
    if raw_st == "No":
        return "-"
    detail = str(sw.get("nmx_detail") or "")
    c_on = bool(
        re.search(r"\bnmx[-_](?:controller|c)=(?:ok|running|active)\b", detail, re.IGNORECASE)
        and "control_plane_state_unconfigured" not in detail.casefold()
    )
    t_on = bool(re.search(r"\bnmx[-_](?:telemetry|t)=(?:ok|running|active)\b", detail, re.IGNORECASE))
    if c_on or t_on:
        return "nmx-c/nmx-t" if (c_on and t_on) else ("nmx-c" if c_on else "nmx-t")
    return "nmx-c/nmx-t" if raw_st == "Yes" else "-"


def _plain_bond_text(sw: dict) -> str:
    if sw.get("device_kind") == "ufm":
        return _normalize_ufm_ha_text(sw.get("ha_summary"))
    if sw.get("sw_type") == "NVL":
        return _resolve_nvl_ha_text(sw)
    if sw.get("sw_type") != "ETH":
        return "N/A"
    parts = [
        f"{label} {int(sw.get(f'{prefix}_bond_up') or 0)}/{int(sw.get(f'{prefix}_bond_total') or 0)}"
        for prefix, label in (("evpn", "EVPN"), ("mlag", "MLAG"))
        if int(sw.get(f"{prefix}_bond_total") or 0)
    ]
    return " / ".join(parts) if parts else "-"


_BUILTIN_REASON_MAP = {
    "本批次未返回采集文件": "No snapshot returned in current batch",
    "本批次未返回 UFM 采集文件": "No UFM snapshot returned in current batch",
    "本轮未返回采集数据": "No snapshot returned in current round",
    "本轮未选中采集且记录期内尚无成功采集": "Not selected in current round; no prior successful snapshot",
    "本轮未选中采集；保留上次离线记录": "Not selected in current round; keeping last offline state",
}


def _norm_reason(raw: object, default: str) -> str:
    txt = str(raw or "").strip() or default
    return _BUILTIN_REASON_MAP.get(txt, txt).replace("—", "-").replace("；", "; ").replace("：", ": ")


def format_switch_xlsx_row(
    sw: dict,
    *,
    category_label: str,
    family: str,
    plans: Optional[dict] = None,
    planned_ports_fn: Optional[Callable[[dict, str, Optional[dict]], tuple[Optional[int], str]]] = None,
) -> list[str]:
    """Format one Switch Status 5-state device dict into its 22 plain-text XLSX cells."""
    avail = str(
        sw.get("availability_state")
        or ("MISSING" if str(sw.get("health") or "").casefold() == "missing" else "Online")
    )
    h = str(sw.get("health") or "").lower()
    is_missing = h == "missing" and avail != "Offline"
    hostname = str(sw.get("hostname") or "-").replace("—", "-")
    serial = str(sw.get("serial") or "-").replace("—", "-")
    uptime = str(sw.get("uptime") or "-").replace("—", "-")
    c_time = str(sw.get("collect_time") or sw.get("collection_attempt_time") or "-").replace("—", "-")

    sn2201_m = sw.get("sw_type") != "UFM" and is_sn2201_m_model(sw)
    eff_h = (
        "ok"
        if (sn2201_m and h == "not ok" and int(sw.get("fan_fail") or 0) == 0 and _is_psu_only_health_reason(sw))
        else h
    )
    if avail == "Offline":
        health_text = "Offline"
        last_disp = str(sw.get("last_success_display") or sw.get("collect_time") or "-").replace("—", "-")
        elapsed_raw = str(sw.get("offline_elapsed_text") or "").strip()
        elapsed_part = f" ({elapsed_raw} ago)" if elapsed_raw else ""
        reason_disp = _norm_reason(sw.get("collection_error"), "No snapshot returned in current round")
        collect_text = f"Offline | Last OK {last_disp}{elapsed_part} (Cached; missed: {reason_disp})"
    elif is_missing:
        health_text = "MISSING" if sw.get("sw_type") == "UFM" else "NOT OK"
        attempted = bool(sw.get("collection_attempted", True))
        reason_disp = _norm_reason(sw.get("collection_error"), "No snapshot returned in current batch")
        collect_text = f"{'Failed' if attempted else 'Not Started'} | {c_time} (MISSING: {reason_disp})"
    else:
        health_text = (
            (eff_h.upper() if eff_h else "N/A") if sw.get("sw_type") == "UFM"
            else ("OK" if eff_h == "ok" else "NOT OK")
        )
        collect_text = f"OK | {c_time}"

    if is_missing:
        return [
            category_label, hostname, serial,
            *(["-"] * 16),
            health_text, uptime, collect_text,
        ]

    if sw.get("interfaces_total"):
        up = int(sw.get("interfaces_up") or 0)
        total = int(sw.get("interfaces_total") or 0)
        downs = list(sw.get("interfaces_down_all") or sw.get("interfaces_down") or [])
        raw_down_cnt = int(sw.get("interfaces_down_count", len(downs)) or 0)
        planned = planned_ports_fn(sw, family, plans)[0] if planned_ports_fn is not None else None
        skey = str(sw.get("hostname") or "").strip().rstrip(".").split(".", 1)[0].casefold()
        plan_ports_map = ((plans or {}).get(family) or {}).get("ports") if isinstance(plans, dict) and family in {"eth", "ib"} else None
        raw_dev_plan = plan_ports_map.get(skey) if isinstance(plan_ports_map, dict) else None
        dev_plan_set = set(raw_dev_plan) if raw_dev_plan else None
        if dev_plan_set and planned is not None and len(downs) == raw_down_cnt:
            down_count = sum(1 for p in downs if str(p).split()[0].strip().casefold() in dev_plan_set)
        elif dev_plan_set and planned is not None:
            down_count = max(
                sum(1 for p in downs if str(p).split()[0].strip().casefold() in dev_plan_set),
                max(0, int(planned) - up),
            )
        else:
            down_count = raw_down_cnt
        if_text = f"{up}/{'-' if planned is None else planned}/{total}"
        if down_count:
            if_text += f" ({down_count} down)"
    else:
        if_text = "-"

    cpu_val = sw.get("cpu_use")
    mem_val = sw.get("mem_use")
    ntp_val = sw.get("ntp_sync")
    return [
        category_label,
        hostname,
        serial,
        str(sw.get("model") or sw.get("system_type") or "-").replace("—", "-"),
        str(sw.get("version") or "-").replace("—", "-"),
        str(sw.get("bios_version") or "-").replace("—", "-"),
        str(sw.get("ssd_version") or "-").replace("—", "-").replace("×", "x"),
        str(sw.get("asic_version") or "-").replace("—", "-").replace("×", "x"),
        _plain_temperature_text(sw.get("asic_temperature_details", []), sw.get("asic_temperatures", [])),
        "-" if sn2201_m else _plain_temperature_text(sw.get("psu_temperature_details", []), sw.get("psu_temperatures", [])),
        "-" if sn2201_m else _plain_component_summary(sw, "psu"),
        _plain_component_summary(sw, "fan"),
        f"{float(cpu_val):.0f}%" if cpu_val is not None else "-",
        _plain_disk_text(sw.get("disk_use", {})),
        f"{float(mem_val):.0f}%" if mem_val is not None else "-",
        "Yes" if ntp_val is True else ("No" if ntp_val is False else "-"),
        if_text,
        _plain_bgp_text(sw),
        _plain_bond_text(sw),
        health_text,
        uptime,
        collect_text,
    ]


def _styles_xml() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
        '  <fonts count="2">\n'
        '    <font><sz val="11"/><name val="Calibri"/></font>\n'
        '    <font><b/><sz val="11"/><name val="Calibri"/></font>\n'
        "  </fonts>\n"
        '  <fills count="2">\n'
        '    <fill><patternFill patternType="none"/></fill>\n'
        '    <fill><patternFill patternType="gray125"/></fill>\n'
        "  </fills>\n"
        '  <borders count="1">\n'
        '    <border><left/><right/><top/><bottom/><diagonal/></border>\n'
        "  </borders>\n"
        '  <cellStyleXfs count="1">\n'
        '    <xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>\n'
        "  </cellStyleXfs>\n"
        '  <cellXfs count="3">\n'
        '    <xf numFmtId="49" fontId="1" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1"/>\n'
        '    <xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>\n'
        '    <xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" quotePrefix="1"/>\n'
        "  </cellXfs>\n"
        '  <cellStyles count="1">\n'
        '    <cellStyle name="Normal" xfId="0" builtinId="0"/>\n'
        "  </cellStyles>\n"
        "</styleSheet>\n"
    )


def build_switch_xlsx_bytes(
    rows: Iterable[Sequence[object]],
    *,
    headers: Sequence[str] = DEFAULT_XLSX_HEADERS,
    sheet_name: str = SHEET_NAME,
) -> bytes:
    """Serialize Switch Status rows into an in-memory `.xlsx` archive with 100% text cells."""
    hdr_list = [sanitize_xlsx_text(h) for h in headers]
    if not hdr_list:
        raise ValueError("headers must not be empty")
    col_count = len(hdr_list)

    normalized_rows: list[list[str]] = []
    for raw_row in rows:
        cells = [sanitize_xlsx_text(val) for val in raw_row]
        if len(cells) < col_count:
            cells.extend(["-"] * (col_count - len(cells)))
        elif len(cells) > col_count:
            cells = cells[:col_count]
        normalized_rows.append(cells)

    all_rows = [hdr_list, *normalized_rows]
    total_rows = len(all_rows)
    last_col = col_index_to_letters(col_count - 1)
    dimension_ref = f"A1:{last_col}{total_rows}"

    sheet_rows_xml: list[str] = []
    for row_num, row_values in enumerate(all_rows, start=1):
        is_header = row_num == 1
        cell_xml_parts: list[str] = []
        for col_idx, raw_val in enumerate(row_values):
            text_val = raw_val if raw_val != "" else ("-" if not is_header else "")
            if is_header:
                style_idx = 0
            elif requires_quote_prefix(text_val):
                style_idx = 2
            else:
                style_idx = 1
            ref = f"{col_index_to_letters(col_idx)}{row_num}"
            cell_xml_parts.append(
                f'<c r="{ref}" s="{style_idx}" t="inlineStr">'
                f'<is><t xml:space="preserve">{_xml_escape(text_val)}</t></is></c>'
            )
        sheet_rows_xml.append(f'    <row r="{row_num}">{"".join(cell_xml_parts)}</row>')

    worksheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
        f'  <dimension ref="{dimension_ref}"/>\n'
        "  <sheetViews>\n"
        '    <sheetView workbookViewId="0">\n'
        '      <pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>\n'
        '      <selection pane="bottomLeft" activeCell="A2" sqref="A2"/>\n'
        "    </sheetView>\n"
        "  </sheetViews>\n"
        "  <sheetData>\n"
        + "\n".join(sheet_rows_xml)
        + "\n  </sheetData>\n"
        f'  <autoFilter ref="{dimension_ref}"/>\n'
        "</worksheet>\n"
    )

    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">\n'
        '  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>\n'
        '  <Default Extension="xml" ContentType="application/xml"/>\n'
        '  <Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>\n'
        '  <Override PartName="/xl/styles.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>\n'
        '  <Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>\n'
        "</Types>\n"
    )

    root_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        '  <Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>\n'
        "</Relationships>\n"
    )

    safe_sheet_name = _xml_escape(sanitize_xlsx_text(sheet_name)[:31] or SHEET_NAME)
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">\n'
        "  <sheets>\n"
        f'    <sheet name="{safe_sheet_name}" sheetId="1" r:id="rId1"/>\n'
        "  </sheets>\n"
        "</workbook>\n"
    )

    workbook_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        '  <Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>\n'
        '  <Relationship Id="rId2" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>\n'
        "</Relationships>\n"
    )

    buffer = io.BytesIO()
    members = (
        ("[Content_Types].xml", content_types_xml),
        ("_rels/.rels", root_rels_xml),
        ("xl/workbook.xml", workbook_xml),
        ("xl/_rels/workbook.xml.rels", workbook_rels_xml),
        ("xl/styles.xml", _styles_xml()),
        ("xl/worksheets/sheet1.xml", worksheet_xml),
    )
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, xml_text in members:
            zinfo = zipfile.ZipInfo(filename=arcname, date_time=_FIXED_ZIP_DT)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = 0o644 << 16
            zf.writestr(zinfo, xml_text.encode("utf-8"))
    return buffer.getvalue()


def write_switch_xlsx(
    path: str | Path,
    rows: Iterable[Sequence[object]],
    *,
    headers: Sequence[str] = DEFAULT_XLSX_HEADERS,
    sheet_name: str = SHEET_NAME,
) -> Path:
    """Write Switch Status `.xlsx` file to *path* and return `Path(path)`."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(
        build_switch_xlsx_bytes(rows, headers=headers, sheet_name=sheet_name)
    )
    return destination
