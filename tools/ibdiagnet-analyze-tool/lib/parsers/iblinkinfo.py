"""Parser for the human-readable output produced by ``iblinkinfo`` (`BUG-14` cage-aware)."""

from __future__ import annotations

import re
from pathlib import Path

import pandas as pd

from lib.inventory import SHARP_AN, _parse_switch_name_asic, split_hca_desc


PORT_COLUMNS = [
    "SrcGUID", "SrcDescription", "SrcDevice", "SrcLID", "SrcIBPort", "SrcPort",
    "Width", "Speed", "LogicalState", "PhysicalState", "DstLID", "DstIBPort",
    "DstDescription", "DstDevice", "DstPort", "DstType", "InternalLink",
    "AggregationNode", "LineNumber",
]

_SWITCH_HEADER_RE = re.compile(
    r"^Switch:\s+(?P<guid>0x[0-9a-fA-F]+)\s+(?P<description>.+):\s*$"
)
_PORT_RE = re.compile(
    r'^\s*(?P<src_lid>\d+)\s+(?P<src_port>[^\s\[]+)\[(?P<src_ext>[^\]]*)\]\s*'
    r'==\(\s*(?P<link>.*?)\s*\)==>\s*'
    r'(?:(?P<dst_lid>\d+)\s+(?P<dst_port>[^\s\[]*))?\[(?P<dst_ext>[^\]]*)\]\s*'
    r'"(?P<description>[^"]*)"'
)
_LINK_STATE_RE = re.compile(
    r"^(?:(?P<width>\d+X)\s+)?"
    r"(?:(?P<speed>[\d.]+\s+Gbps)\s+)?"
    r"(?P<logical>Active|Armed|Initialize|Down)\s*/\s*(?P<physical>\S+)$",
    re.IGNORECASE,
)

_SINGLE_PORT_SWITCH_MODEL_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:M?QM87\d*|M?SB78\d*|M?SX60\d*|M?IS50\d*|CS[78]5\d*|1X[-_]?CAGE|SINGLE[-_]?CAGE)(?:[^A-Za-z0-9]|$)",
    re.IGNORECASE,
)
_QUAD_PORT_SWITCH_MODEL_RE = re.compile(
    r"(?:4X[-_]?SPLIT|SPLIT[-_]?4|QUAD[-_]?CAGE|1TO4)",
    re.IGNORECASE,
)
_SW_STRUCTURED_RE = re.compile(r"^sw([A-Za-z]?\d+)p(\d+)(?:pl\d+)?$", re.IGNORECASE)
_FNM_EXTERNAL_RE = re.compile(r"^fnm1?(?:pl\d+)?$", re.IGNORECASE)
_Q2_SPLIT4_RE = re.compile(r"^(\d+)/(\d+)/(\d+)/(\d+)$")
_Q2_NOSPLIT3_RE = re.compile(r"^(\d+)/(\d+)/(\d+)$")
_Q1_SPLIT2_RE = re.compile(r"^(\d+)\s*/\s*(\d+)$")


def infer_switch_ports_per_cage(switch_description: str = "") -> int:
    """Infer switch ports-per-cage from model/description without hardcoding dual-port everywhere."""
    desc = str(switch_description or "").strip()
    if not desc:
        return 2
    if _QUAD_PORT_SWITCH_MODEL_RE.search(desc):
        return 4
    if _SINGLE_PORT_SWITCH_MODEL_RE.search(desc):
        return 1
    return 2


def _normalize_structured_switch_token(token: str) -> str:
    cleaned = str(token or "").strip()
    if not cleaned:
        return ""
    if cleaned.upper().startswith("FNMA"):
        return cleaned.upper()
    if _FNM_EXTERNAL_RE.fullmatch(cleaned):
        return "FNM1"
    m_sw = _SW_STRUCTURED_RE.fullmatch(cleaned)
    if m_sw:
        cage_raw = m_sw.group(1)
        cage_norm = (
            f"{cage_raw[0].upper()}{int(cage_raw[1:])}"
            if cage_raw[0].isalpha()
            else str(int(cage_raw))
        )
        return f"sw{cage_norm}p{int(m_sw.group(2))}"
    m_q2_split = _Q2_SPLIT4_RE.fullmatch(cleaned)
    if m_q2_split:
        cage = int(m_q2_split.group(2))
        port = int(m_q2_split.group(3))
        split = int(m_q2_split.group(4))
        lane = (port - 1) * 2 + split if split > 1 else port
        return f"sw{cage}p{lane}"
    m_q2 = _Q2_NOSPLIT3_RE.fullmatch(cleaned)
    if m_q2:
        return f"sw{int(m_q2.group(2))}p{int(m_q2.group(3))}"
    m_q1 = _Q1_SPLIT2_RE.fullmatch(cleaned)
    if m_q1:
        return f"sw{int(m_q1.group(1))}p{int(m_q1.group(2))}"
    return ""


def ib_port_to_switch_port(
    value: int | str,
    *,
    ports_per_cage: int | None = None,
    switch_description: str = "",
    bracket_hint: str = "",
) -> str:
    """Translate an iblinkinfo switch port token or 1-based IB port into NVOS ``swNpM``."""
    hint_structured = _normalize_structured_switch_token(bracket_hint)
    if hint_structured:
        return hint_structured

    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return ""
        structured = _normalize_structured_switch_token(stripped)
        if structured:
            return structured
        if not stripped.lstrip("+-").isdigit():
            return stripped

    try:
        port = int(value)
    except (TypeError, ValueError):
        return ""
    if port <= 0:
        return ""

    if ports_per_cage is not None:
        if isinstance(ports_per_cage, bool) or ports_per_cage < 1:
            raise ValueError(f"ports_per_cage must be >= 1 (got {ports_per_cage!r})")
        eff_k = ports_per_cage
    else:
        eff_k = infer_switch_ports_per_cage(switch_description)

    cage = (port - 1) // eff_k + 1
    lane = (port - 1) % eff_k + 1
    return f"sw{cage}p{lane}"


def _parse_link_state(value: str) -> tuple[str, str, str, str]:
    normalized = " ".join(value.split())
    match = _LINK_STATE_RE.fullmatch(normalized)
    if not match:
        return "", "", normalized, ""
    return (
        (match.group("width") or "").upper(),
        match.group("speed") or "",
        (match.group("logical") or "").title(),
        match.group("physical") or "",
    )


def parse_iblinkinfo(path: Path, *, ports_per_cage: int | None = None) -> pd.DataFrame:
    """Return one row for every switch-port record in an iblinkinfo log."""
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    lines = text.splitlines()

    switch_lids: set[int] = set()
    lid_to_switch_desc: dict[int, str] = {}
    in_switch_block = False
    current_hdr_desc = ""
    for line in lines:
        hdr_m = _SWITCH_HEADER_RE.match(line)
        if hdr_m:
            in_switch_block = True
            current_hdr_desc = hdr_m.group("description").strip()
            continue
        if line.startswith(("CA:", "Router:")):
            in_switch_block = False
            current_hdr_desc = ""
            continue
        if in_switch_block:
            port_match = _PORT_RE.match(line)
            if port_match:
                src_lid_val = int(port_match.group("src_lid"))
                if src_lid_val > 0:
                    switch_lids.add(src_lid_val)
                    if current_hdr_desc and src_lid_val not in lid_to_switch_desc:
                        lid_to_switch_desc[src_lid_val] = current_hdr_desc

    rows: list[dict[str, object]] = []
    source_guid = source_description = source_device = ""

    for line_number, line in enumerate(lines, 1):
        header = _SWITCH_HEADER_RE.match(line)
        if header:
            source_guid = header.group("guid").casefold()
            source_description = header.group("description").strip()
            source_device = _parse_switch_name_asic(source_description)[0]
            continue
        if line.startswith(("CA:", "Router:")):
            source_guid = source_description = source_device = ""
            continue
        if not source_device:
            continue
        match = _PORT_RE.match(line)
        if not match:
            continue

        src_port_token = (match.group("src_port") or "").strip()
        src_ext = (match.group("src_ext") or "").strip()
        src_ib_port = int(src_port_token) if src_port_token.isdigit() else 0
        src_phys_port = ib_port_to_switch_port(
            src_port_token,
            ports_per_cage=ports_per_cage,
            switch_description=source_description,
            bracket_hint=src_ext,
        )

        dst_lid = int(match.group("dst_lid")) if match.group("dst_lid") else 0
        dst_port_token = (match.group("dst_port") or "").strip()
        dst_ext = (match.group("dst_ext") or "").strip()
        dst_ib_port = int(dst_port_token) if dst_port_token.isdigit() else 0

        destination_description = match.group("description").strip()
        destination_is_switch = destination_description.upper().startswith("MF0;") or (
            dst_lid > 0 and dst_lid in switch_lids
        )
        if destination_is_switch:
            destination_device = _parse_switch_name_asic(destination_description)[0]
            dst_sw_desc = (
                destination_description
                if (":" in destination_description or destination_description.upper().startswith("MF0;"))
                else lid_to_switch_desc.get(dst_lid, destination_description)
            )
            destination_port = (
                ib_port_to_switch_port(
                    dst_port_token,
                    ports_per_cage=ports_per_cage,
                    switch_description=dst_sw_desc,
                    bracket_hint=dst_ext,
                )
                if (dst_port_token or dst_ext)
                else ""
            )
            destination_type = "switch"
        else:
            destination_device, hca_port = split_hca_desc(destination_description)
            destination_port = hca_port or ""
            destination_type = "host" if destination_device else ""

        width, speed, logical_state, physical_state = _parse_link_state(
            match.group("link")
        )
        aggregation = SHARP_AN in destination_description
        internal = bool(
            src_phys_port.upper().startswith("FNMA")
            or (
                destination_is_switch
                and destination_device.casefold() == source_device.casefold()
            )
        )
        rows.append({
            "SrcGUID": source_guid,
            "SrcDescription": source_description,
            "SrcDevice": source_device,
            "SrcLID": int(match.group("src_lid")),
            "SrcIBPort": src_ib_port,
            "SrcPort": src_phys_port,
            "Width": width,
            "Speed": speed,
            "LogicalState": logical_state,
            "PhysicalState": physical_state,
            "DstLID": dst_lid,
            "DstIBPort": dst_ib_port,
            "DstDescription": destination_description,
            "DstDevice": destination_device,
            "DstPort": destination_port,
            "DstType": destination_type,
            "InternalLink": internal,
            "AggregationNode": aggregation,
            "LineNumber": line_number,
        })

    if not rows:
        raise ValueError(f"no iblinkinfo switch-port records found in: {path}")
    return pd.DataFrame(rows, columns=PORT_COLUMNS)
