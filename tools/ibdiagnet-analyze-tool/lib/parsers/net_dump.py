"""
Parsers for ibdiagnet2.net_dump — unified for NDR and XDR.

Format
------
Switch block header (no guaranteed blank line between blocks):
    "<SW_NAME>", <VENDOR>, 0x<GUID>, LID <N>
Column header (one per block, skip):
    #  : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description
Port rows (13 colon-separated fields):
    sw1p1 : 1 : ACT : LINK UP : 5 : 1x : 200 : MLNX_RS_544_514_PLR : NO-RTR : 0x... : ... : 2566 : "pg21a-1-1-hpc mlx5_0"

XDR: 4 ASIC blocks per physical switch (U1–U4), each with its own GUID.
Plane is extracted from /U<N> suffix in block header name.
NDR: single block per switch (/U1 only); plane returned as 0.
"""

from __future__ import annotations

import re
from pathlib import Path

import pandas as pd


# Block header: "<full_name>", <vendor>, 0x<GUID>, LID <N>
_HEADER_RE = re.compile(
    r'^"(.+)",\s*\w+,\s*(0x[0-9a-fA-F]+),\s*LID\s+(\d+)'
)

# Plane from /U<N> at end of switch name
_PLANE_RE = re.compile(r"/U(\d+)$")


def _parse_header(line: str):
    """Parse block header → (full_name, guid, lid) or None."""
    m = _HEADER_RE.match(line)
    if not m:
        return None
    return m.group(1), m.group(2).lower(), int(m.group(3))


def _extract_hostname(full_name: str) -> str:
    """Strip 'MF0;' prefix and ':<model>/U<N>' suffix → display hostname.

    'MF0;PG21A-R10-IB:Q3400_RA/U2' → 'PG21A-R10-IB'
    'MF0;ib-410-g01u19-p1-slg1-lf-08:MQM9700/U1' → 'ib-410-g01u19-p1-slg1-lf-08'
    """
    name = full_name
    if name.startswith("MF0;"):
        name = name[4:]
    colon_idx = name.rfind(":")
    if colon_idx > 0:
        name = name[:colon_idx]
    return name


def _extract_plane(full_name: str) -> int:
    """Extract plane number from /U<N> suffix. Returns 0 if not found."""
    m = _PLANE_RE.search(full_name)
    return int(m.group(1)) if m else 0


_REQUIRED_COLS = frozenset({
    "#",
    "ib#",
    "sta",
    "physsta",
    "mtu",
    "lwa",
    "lsa",
    "fec mode",
    "retran",
    "neighbor guid",
    "n#",
    "nlid",
    "neighbor description",
})


def _is_col_header(fields: list[str]) -> bool:
    """Detect column header row — first field is '#' after strip."""
    return len(fields) >= 2 and fields[0] == "#"


def _parse_col_header(fields: list[str]) -> dict[str, int]:
    """Map normalized lowercase column names to 0-based indices and validate required columns."""
    col_map: dict[str, int] = {}
    for idx, raw in enumerate(fields):
        key = " ".join(raw.lower().split())
        if key and key not in col_map:
            col_map[key] = idx
    missing = sorted(_REQUIRED_COLS - set(col_map))
    if missing:
        raise ValueError(
            f"missing required net_dump column(s): {', '.join(missing)}"
        )
    return col_map


def _clean_desc(desc: str) -> str:
    """Strip surrounding quotes from neighbor description."""
    d = desc.strip()
    if d.startswith('"') and d.endswith('"'):
        d = d[1:-1]
    return d.strip()


def parse_links(net_dump_path: Path) -> pd.DataFrame:
    """Parse ibdiagnet2.net_dump into a link DataFrame (NDR and XDR).

    Returns one row per port per ASIC block. For XDR this means 4 rows
    per logical port (one per plane).

    Columns: sw_guid, sw_name, hostname, sw_lid, plane, phys_port, ib_port,
             sta, phys_sta, mtu, lwa, lsa, fec_mode, retran,
             neighbor_guid, neighbor_phys_port, neighbor_lid, neighbor_desc
    """
    text = Path(net_dump_path).read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    rows: list[dict] = []
    sw_guid = sw_name = hostname = ""
    sw_lid = 0
    plane = 0
    expect_col_header = False
    col_map: dict[str, int] | None = None
    min_fields = 0

    for line in lines:
        # Try block header
        hdr = _parse_header(line)
        if hdr is not None:
            sw_name, sw_guid, sw_lid = hdr
            hostname = _extract_hostname(sw_name)
            plane = _extract_plane(sw_name)
            expect_col_header = True
            col_map = None
            min_fields = 0
            continue

        stripped = line.strip()
        if not stripped:
            continue

        fields = [f.strip() for f in line.split(":")]
        if expect_col_header or _is_col_header(fields):
            col_map = _parse_col_header(fields)
            min_fields = max(col_map[c] for c in _REQUIRED_COLS) + 1
            expect_col_header = False
            continue

        if col_map is None or len(fields) < min_fields:
            continue

        # Parse neighbor_lid safely (may be empty for DOWN ports)
        nlid_str = fields[col_map["nlid"]]
        try:
            nlid = int(nlid_str) if nlid_str else 0
        except ValueError:
            nlid = 0

        # Rejoin trailing fields from Neighbor Description to preserve ':' inside descriptions
        desc_idx = col_map["neighbor description"]
        raw_desc = ":".join(fields[desc_idx:]).strip() if len(fields) > desc_idx else ""
        ib_port_str = fields[col_map["ib#"]]
        nguid_str = fields[col_map["neighbor guid"]]

        rows.append({
            "sw_guid": sw_guid,
            "sw_name": sw_name,
            "hostname": hostname,
            "sw_lid": sw_lid,
            "plane": plane,
            "phys_port": fields[col_map["#"]],
            "ib_port": int(ib_port_str) if ib_port_str.isdigit() else 0,
            "sta": fields[col_map["sta"]],
            "phys_sta": fields[col_map["physsta"]],
            "mtu": fields[col_map["mtu"]],
            "lwa": fields[col_map["lwa"]],
            "lsa": fields[col_map["lsa"]],
            "fec_mode": fields[col_map["fec mode"]],
            "retran": fields[col_map["retran"]],
            "neighbor_guid": nguid_str.lower() if nguid_str else "",
            "neighbor_phys_port": fields[col_map["n#"]],
            "neighbor_lid": nlid,
            "neighbor_desc": _clean_desc(raw_desc),
        })

    if not rows:
        return pd.DataFrame()

    return pd.DataFrame(rows)


def parse_guid_lid_map(net_dump_path: Path) -> dict[str, int]:
    """Build {guid_hex_lowercase: lid} from net_dump.

    Includes both switch GUIDs (from block headers) and neighbor GUIDs
    (from port rows — covers HCAs and remote switches).
    """
    df = parse_links(net_dump_path)
    result: dict[str, int] = {}
    # Switch GUIDs from block headers
    for _, row in df.drop_duplicates("sw_guid").iterrows():
        result[row["sw_guid"]] = row["sw_lid"]
    # Neighbor GUIDs from port rows (covers HCAs)
    nbr = df[df["neighbor_guid"].ne("") & (df["neighbor_lid"] > 0)]
    for _, row in nbr.drop_duplicates("neighbor_guid").iterrows():
        result[row["neighbor_guid"]] = row["neighbor_lid"]
    return result
