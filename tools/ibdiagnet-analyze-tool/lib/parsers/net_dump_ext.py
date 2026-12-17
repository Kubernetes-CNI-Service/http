"""
Parser for ibdiagnet2.net_dump_ext — unified for NDR and XDR.

Format
------
Single flat CSV table with ':' separator. Comment lines start with '#'.
Header row: Ty : # : #IB : GUID : LID : Sta : PhysSta : LWA : LSA :
            Conn LID (#) : FEC mode : RTR : Raw BER : Effective BER :
            Symbol BER : Symbol Err : Effective Err : Node Desc

Note: Node Desc may contain ':' (e.g. "MF0;PG21A-R10-IB:Q3400_RA/U1"),
so fields[17:] must be joined back together.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd


def _parse_ber(val: str) -> float:
    """Parse BER value to float. N/A → NaN."""
    v = val.strip()
    if not v or v.upper() in ("N/A", "NA", "-"):
        return float("nan")
    try:
        return float(v)
    except ValueError:
        return float("nan")


def _parse_lid(val: str) -> int:
    """Extract decimal LID from 'N (0xHEX)' format."""
    v = val.strip()
    if not v:
        return 0
    # Take everything before the first space or '('
    parts = v.split()
    try:
        return int(parts[0])
    except (ValueError, IndexError):
        return 0


def _clean_desc(desc: str) -> str:
    """Strip surrounding quotes from node description."""
    d = desc.strip()
    if d.startswith('"') and d.endswith('"'):
        d = d[1:-1]
    return d.strip()


_REQUIRED_EXT_COLS = frozenset({
    "ty",
    "#",
    "#ib",
    "guid",
    "lid",
    "sta",
    "physsta",
    "lwa",
    "lsa",
    "fec mode",
    "rtr",
    "raw ber",
    "effective ber",
    "symbol ber",
    "symbol err",
    "effective err",
    "node desc",
})
_CONN_LID_ALIASES = ("conn lid (#)", "conn lid")


def _parse_ext_header(fields: list[str]) -> tuple[dict[str, int], str]:
    """Map normalized lowercase column names to indices and validate required columns."""
    col_map: dict[str, int] = {}
    for idx, raw in enumerate(fields):
        key = " ".join(raw.lower().split())
        if key and key not in col_map:
            col_map[key] = idx
    missing = sorted(_REQUIRED_EXT_COLS - set(col_map))
    conn_lid_col = next((alias for alias in _CONN_LID_ALIASES if alias in col_map), None)
    if conn_lid_col is None:
        missing.append("conn lid (#)")
        missing.sort()
    if missing:
        raise ValueError(
            f"missing required net_dump_ext column(s): {', '.join(missing)}"
        )
    assert conn_lid_col is not None
    return col_map, conn_lid_col


def parse_links_ext(net_dump_ext_path: Path) -> pd.DataFrame:
    """Parse ibdiagnet2.net_dump_ext into a BER/FEC DataFrame (NDR and XDR).

    Returns one row per port entry. For XDR this means one row per
    (ASIC, port) — 4 rows per logical switch port across U1–U4 blocks.

    Columns: ty, phys_port, ib_port, guid, lid, sta, phys_sta,
             lwa, lsa, conn_lid, fec_mode, rtr,
             raw_ber, eff_ber, sym_ber, sym_err, eff_err, node_desc
    """
    text = Path(net_dump_ext_path).read_text(encoding="utf-8", errors="replace")

    rows: list[dict] = []
    col_map: dict[str, int] | None = None
    conn_lid_col = ""
    min_fields = 0

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        fields = [f.strip() for f in line.split(":")]

        # Skip comment lines, except a malformed header line whose first column is '#'
        if stripped.startswith("#") and not (
            col_map is None and len(fields) >= 3 and fields[0] == "#"
        ):
            continue

        if col_map is None:
            if len(fields) < 2:
                continue
            col_map, conn_lid_col = _parse_ext_header(fields)
            min_fields = max(
                *(col_map[c] for c in _REQUIRED_EXT_COLS),
                col_map[conn_lid_col],
            ) + 1
            continue

        if len(fields) < min_fields:
            continue

        # Node Desc may contain ':' — rejoin trailing fields from node_desc_idx
        node_desc_idx = col_map["node desc"]
        node_desc = _clean_desc(":".join(fields[node_desc_idx:]).strip())
        ib_port_str = fields[col_map["#ib"]]
        guid_str = fields[col_map["guid"]]

        rows.append({
            "ty": fields[col_map["ty"]],
            "phys_port": fields[col_map["#"]],
            "ib_port": int(ib_port_str) if ib_port_str.isdigit() else 0,
            "guid": guid_str.lower() if guid_str else "",
            "lid": _parse_lid(fields[col_map["lid"]]),
            "sta": fields[col_map["sta"]],
            "phys_sta": fields[col_map["physsta"]],
            "lwa": fields[col_map["lwa"]],
            "lsa": fields[col_map["lsa"]],
            "conn_lid": _parse_lid(fields[col_map[conn_lid_col]]),
            "fec_mode": fields[col_map["fec mode"]],
            "rtr": fields[col_map["rtr"]],
            "raw_ber": _parse_ber(fields[col_map["raw ber"]]),
            "eff_ber": _parse_ber(fields[col_map["effective ber"]]),
            "sym_ber": _parse_ber(fields[col_map["symbol ber"]]),
            "sym_err": _parse_ber(fields[col_map["symbol err"]]),
            "eff_err": _parse_ber(fields[col_map["effective err"]]),
            "node_desc": node_desc,
        })

    if not rows:
        return pd.DataFrame()

    return pd.DataFrame(rows)
