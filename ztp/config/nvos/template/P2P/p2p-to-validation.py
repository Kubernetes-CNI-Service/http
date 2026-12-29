#!/usr/bin/env python3
"""Convert CL/CS link sheets in an XLSX workbook to a CVT workbook.

The implementation uses only the Python standard library.  It reads XLSX
files as ZIP/XML and therefore does not require openpyxl on the deployment
server.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
import zipfile
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path, PurePosixPath
from typing import Any, Optional
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

CONFIG_ROOT = Path(__file__).resolve().parents[3]
ZTP_TOOLS_DIR = CONFIG_ROOT.parent / "tools"
if str(ZTP_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(ZTP_TOOLS_DIR))
REPOSITORY_ROOT = Path(__file__).resolve().parents[5]   # M4 by package name (v3.1.7 H10a-O9 (a))
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from tools.device_identity import (  # noqa: E402
    DeviceAliasSnapshot,
    normalize_alias_token,
    read_device_aliases,
    short_key,
)
from tools.hostname_ranges import compress  # noqa: E402

from topology_rules import (  # noqa: E402
    load_inventory_sections,
    resolve_inventory_device_type,
)
from ib_topology_provenance import (  # noqa: E402
    ProvenanceError,
    capture_sources,
    devices_advisory,
    record_unknown_inventory,
    set_publication_owner,
    write_cvt_provenance,
)


CSV_HEADER = [
    "Protocol", "A-Node", "A-Port", "A-Module-PN", "A-Connector",
    "A-MPO-Connector", "Z-Node", "Z-Port", "Z-MPO-Connector", "Source-Ref",
]
NODES_HEADER = [
    "FabricId", "Rack", "Unit", "TrayIndex", "NodeName", "NodeType",
    "NodeOs", "NodeModel", "ServerProfile", "Managed", "CredentialProfile", "IP",
]
DC_LAYOUT_HEADER = [
    "FabricId", "DataHall", "ScalableUnit", "Rack", "RackType", "RackGroup",
]
SERVER_PROFILE_HEADER = [
    "ServerProfile", "PhysicalPort", "RDMAName", "CustomNICName", "NICOSName", "PCIAddress",
]
SERVER_PROFILE_BY_DEVICE_TYPE = {
    "smc-b300": "SMC_B300_CX8",
    "gigabyte-b300": "GIGABYTE_B300_CX8",
    "gb300-gpu": "GB300_CX8",
}

MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
OFFICE_REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PACKAGE_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
NS = {"m": MAIN_NS, "r": OFFICE_REL_NS, "pr": PACKAGE_REL_NS}
CL_CS_RE = re.compile(r"CL|CS", re.IGNORECASE)
HEADER_PORT_RE = re.compile(r"(?:^|[/ _-])port(?:$|[/ _-])", re.IGNORECASE)
BAD_QUOTES = str.maketrans("", "", "‘’“”")
MAX_XLSX_ENTRIES = 20_000
MAX_XLSX_UNCOMPRESSED_BYTES = 512 * 1024 * 1024
MAX_XLSX_XML_BYTES = 128 * 1024 * 1024


def runtime_dir() -> Path:
    """Return the directory used for default inputs and outputs."""
    override = os.environ.get("XLSX_TO_CSV_BASE_DIR")
    return Path(override).expanduser().resolve() if override else Path(__file__).resolve().parent


class ConversionError(ValueError, RuntimeError):
    """Raised for an invalid workbook or an unusable input layout."""


@dataclass(frozen=True)
class ExtractedLink:
    sheet: str
    row: int
    source_device: str
    source_port: str
    source_floor: str
    source_rack: str
    source_unit: str
    destination_device: str
    destination_port: str
    destination_floor: str
    destination_rack: str
    destination_unit: str


def clean(value: object) -> str:
    return str(value or "").translate(BAD_QUOTES).strip()


def normalize_header(value: object) -> str:
    return re.sub(r"\s+", " ", clean(value)).casefold()


def location_columns(
    header: dict[int, str], name_column: int
) -> tuple[Optional[int], Optional[int], Optional[int]]:
    """Find the floor/rack/unit columns immediately before an endpoint name column."""
    floor_column = name_column - 3
    rack_column = name_column - 2
    unit_column = name_column - 1
    floor_header = normalize_header(header.get(floor_column, ""))
    rack_header = normalize_header(header.get(rack_column, ""))
    unit_header = normalize_header(header.get(unit_column, ""))
    if floor_header != "floor":
        floor_column = None
    if rack_header != "rack":
        rack_column = None
    if unit_header not in ("u", "unit"):
        unit_column = None
    return floor_column, rack_column, unit_column


def natural_key(value: str) -> list[tuple[int, object]]:
    return [
        (0, int(part)) if part.isdigit() else (1, part.casefold())
        for part in re.split(r"(\d+)", value)
    ]


def first_unit(value: str) -> str:
    match = re.match(r"\s*(\d+)", clean(value))
    return match.group(1) if match else clean(value)


def location_label(value: str) -> str:
    """Excel may store an integral location as 102.0. Keep text labels such as 05."""
    return re.sub(r"^(\d+)\.0+$", r"\1", clean(value))


def data_hall(value: str) -> str:
    floor = location_label(value)
    if not floor:
        return ""
    return floor if floor.casefold().endswith("f") else f"{floor}F"


def column_index(cell_ref: str) -> int:
    match = re.match(r"[A-Z]+", cell_ref.upper())
    if not match:
        raise ConversionError(f"invalid XLSX cell reference: {cell_ref!r}")
    result = 0
    for char in match.group():
        result = result * 26 + ord(char) - ord("A") + 1
    return result - 1


def validate_xlsx_archive(archive: zipfile.ZipFile) -> None:
    """Bound ZIP/XML resource use before parsing a user-supplied workbook."""
    members = archive.infolist()
    if len(members) > MAX_XLSX_ENTRIES:
        raise ConversionError(f"XLSX contains too many ZIP entries (>{MAX_XLSX_ENTRIES})")
    if sum(member.file_size for member in members) > MAX_XLSX_UNCOMPRESSED_BYTES:
        raise ConversionError(
            "XLSX uncompressed content exceeds "
            f"{MAX_XLSX_UNCOMPRESSED_BYTES} bytes"
        )
    names = [member.filename for member in members]
    if len(names) != len(set(names)):
        raise ConversionError("XLSX contains duplicate ZIP member names")
    for member in members:
        if member.filename.casefold().endswith(".xml") and member.file_size > MAX_XLSX_XML_BYTES:
            raise ConversionError(
                f"XLSX XML part is too large: {member.filename!r}"
            )


def load_shared_strings(archive: zipfile.ZipFile) -> list[str]:
    if "xl/sharedStrings.xml" not in archive.namelist():
        return []
    root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
    return [
        "".join(node.text or "" for node in item.iterfind(".//m:t", NS))
        for item in root.findall("m:si", NS)
    ]


def workbook_sheets(archive: zipfile.ZipFile) -> list[tuple[str, str]]:
    rel_root = ET.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
    relationships = {
        item.attrib["Id"]: item.attrib["Target"]
        for item in rel_root.findall("pr:Relationship", NS)
    }
    workbook = ET.fromstring(archive.read("xl/workbook.xml"))
    sheets: list[tuple[str, str]] = []
    for item in workbook.findall("m:sheets/m:sheet", NS):
        name = item.attrib["name"]
        rel_id = item.attrib[f"{{{OFFICE_REL_NS}}}id"]
        target = relationships[rel_id]
        if target.startswith("/"):
            part = target.lstrip("/")
        else:
            target_path = PurePosixPath(target)
            if "\\" in target or ".." in target_path.parts:
                raise ConversionError(f"unsafe XLSX worksheet relationship: {target!r}")
            part = str(PurePosixPath("xl") / target_path)
        part_path = PurePosixPath(part)
        if ("\\" in part or ".." in part_path.parts
                or not part.startswith("xl/") or part not in archive.namelist()):
            raise ConversionError(f"invalid XLSX worksheet part: {part!r}")
        sheets.append((name, part))
    return sheets


def cell_value(cell: ET.Element, shared_strings: list[str]) -> str:
    cell_type = cell.attrib.get("t", "")
    if cell_type == "inlineStr":
        inline = cell.find("m:is", NS)
        if inline is None:
            return ""
        return "".join(node.text or "" for node in inline.iterfind(".//m:t", NS))

    value = cell.find("m:v", NS)
    if value is None or value.text is None:
        return ""
    if cell_type == "s":
        try:
            return shared_strings[int(value.text)]
        except (IndexError, ValueError) as exc:
            raise ConversionError("invalid shared-string index in XLSX") from exc
    if cell_type == "b":
        return "TRUE" if value.text == "1" else "FALSE"
    return value.text


def read_sheet_rows(
    archive: zipfile.ZipFile, part: str, shared_strings: list[str], *, template: bool = False
) -> list[tuple[int, dict[int, str]]]:
    root = ET.fromstring(archive.read(part))
    rows: list[tuple[int, dict[int, str]]] = []
    pci_column = None
    for row in root.findall(".//m:sheetData/m:row", NS):
        row_number = int(row.attrib.get("r", len(rows) + 1))
        values: dict[int, str] = {}
        for cell in row.findall("m:c", NS):
            value = cell_value(cell, shared_strings)
            if template and cell.find("m:f", NS) is not None:
                raise ConversionError("CVT template cells must be literal values, not cached formulas")
            if not template:
                value = clean(value)
            if value:
                col = column_index(cell.attrib.get("r", "A1"))
                if template and col in values:
                    raise ConversionError("duplicate CVT template cell")
                if template and col == pci_column and cell.get("t") not in {"s", "inlineStr", "str"}:
                    raise ConversionError("CVT template PCIAddress must be text")
                values[col] = value
        if template and not rows:
            pci_column = next((col for col, field in values.items() if field == "PCIAddress"), None)
        rows.append((row_number, values))
    return rows


def _get_p2p_standardize():
    try:
        from ztp.tools import p2p_standardize
        return p2p_standardize
    except ImportError:
        try:
            import p2p_standardize  # type: ignore[no-redef]
            return p2p_standardize
        except ImportError:
            return None


NAME_HEADER_KEYS = frozenset({"name", "hostname"})


def name_header_key(value: object) -> str:
    return re.sub(r"[\s_-]+", "", clean(value)).casefold()


def is_port_header(value: object) -> bool:
    header = normalize_header(value)
    return bool(header) and ("port" in header or bool(HEADER_PORT_RE.search(header)))


def device_name_key(value: object) -> str:
    """Names compare by their first DNS label, case-insensitively."""
    return short_key(clean(value))   # I-007 rule 6: M4's short name


def _alias_equiv_group(aliases: Optional[DeviceAliasSnapshot], raw_name: str) -> set[str]:
    if aliases is None:
        return set()
    norm_tok = normalize_alias_token(clean(raw_name))
    skey_tok = short_key(clean(raw_name))
    matched_canonicals: set[str] = set()
    for tok in (norm_tok, skey_tok):
        if not tok:
            continue
        owner = aliases.alias_to_canonical.get(tok)
        if owner is not None:
            matched_canonicals.add(owner)
        if tok in aliases.canonical_to_aliases:
            matched_canonicals.add(tok)
    if not matched_canonicals and skey_tok:
        for canon, al_set in aliases.canonical_to_aliases.items():
            if short_key(canon) == skey_tok or any(short_key(al) == skey_tok for al in al_set):
                matched_canonicals.add(canon)
    equiv: set[str] = set()
    for canon in matched_canonicals:
        equiv.add(canon)
        equiv.update(aliases.canonical_to_aliases.get(canon, ()))
    return equiv


def load_device_names(path: Path, aliases: Optional[DeviceAliasSnapshot] = None) -> set[str]:
    """The hostname keys of 02-devices_config.csv (comment rows skipped), expanded with 04-device-aliases.csv."""
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or "hostname" not in [name.strip().casefold() for name in reader.fieldnames]:
            raise ConversionError(f"{path} has no hostname column")
        column = next(name for name in reader.fieldnames if name.strip().casefold() == "hostname")
        raw_hosts = [
            clean(row[column])
            for row in reader
            if clean(row.get(column)) and not clean(row.get(column)).startswith("#")
        ]
    keys = {device_name_key(host) for host in raw_hosts}
    if aliases is not None:
        for host in raw_hosts:
            for eq_tok in _alias_equiv_group(aliases, host):
                skey = device_name_key(eq_tok)
                if skey:
                    keys.add(skey)
    return keys


def _sheet_header_display_pair(archive: zipfile.ZipFile, part_by_sheet: dict[str, str],
                               shared_strings: list[str], sheet_name: str,
                               header_row_1based: Optional[int], label: str) -> tuple[str, str]:
    part = part_by_sheet.get(sheet_name)
    if part is None or header_row_1based is None:
        return label, label
    rows = read_sheet_rows(archive, part, shared_strings)
    header_vals = next((vals for rno, vals in rows if rno == header_row_1based), {})
    matched = [val for _col, val in sorted(header_vals.items()) if name_header_key(val) == label]
    if len(matched) >= 2:
        return matched[0], matched[1]
    if len(matched) == 1:
        return matched[0], matched[0]
    return label, label


def is_intra_rack_sheet_name(sheet_name: object) -> bool:
    return re.sub(r"[\s_-]+", "-", clean(sheet_name)).strip("-").casefold() == "intra-rack"


def _extract_ib_links_stdlib(
    input_path: Path,
    devices_path: Path,
    device_names: Optional[set[str]],
    primary_device_names: Optional[set[str]] = None,
) -> tuple[list[ExtractedLink], int, list[tuple[str, int]], str]:
    """Stdlib XML fallback used only when openpyxl / p2p_standardize is unavailable."""
    sheets: list[tuple[str, list[tuple[int, dict[int, str]]], int, tuple[tuple[tuple[int, ...], int], tuple[tuple[int, ...], int]]]] = []
    try:
        with zipfile.ZipFile(input_path) as archive:
            validate_xlsx_archive(archive)
            shared_strings = load_shared_strings(archive)
            for sheet_name, part in workbook_sheets(archive):
                if is_intra_rack_sheet_name(sheet_name):
                    continue
                if not CL_CS_RE.search(sheet_name):
                    continue
                rows = read_sheet_rows(archive, part, shared_strings)
                found = None
                for row_index, (_num, vals) in enumerate(rows):
                    sides: list[tuple[tuple[int, ...], int]] = []
                    for col in sorted(vals):
                        if not is_port_header(vals[col]):
                            continue
                        names: list[int] = []
                        cand = col - 1
                        while name_header_key(vals.get(cand, "")) in NAME_HEADER_KEYS:
                            names.insert(0, cand)
                            cand -= 1
                        if names:
                            sides.append((tuple(names), col))
                    if len(sides) >= 2:
                        found = (row_index, (sides[0], sides[1]))
                        break
                if found is None:
                    print(f"WARNING: sheet {sheet_name!r} skipped: could not find two name/port column pairs",
                          file=sys.stderr)
                    continue
                sheets.append((sheet_name, rows, found[0], found[1]))
    except (KeyError, ET.ParseError, zipfile.BadZipFile) as exc:
        raise ConversionError(f"invalid or unsupported XLSX structure: {exc}") from exc

    if not sheets:
        raise ConversionError("no CL/CS sheet with two name/port header pairs was found")

    label, matches = "", 0
    if device_names:
        prim_set = primary_device_names if primary_device_names is not None else device_names
        prim_scores: Counter[str] = Counter()
        all_scores: Counter[str] = Counter()
        for _sheet, rows, h_idx, sides in sheets:
            hdr = rows[h_idx][1]
            for s_names, _port in sides:
                for col in s_names:
                    key = name_header_key(hdr.get(col, ""))
                    prim_scores[key] += sum(device_name_key(v.get(col, "")) in prim_set
                                            for _n, v in rows[h_idx + 1:])
                    all_scores[key] += sum(device_name_key(v.get(col, "")) in device_names
                                           for _n, v in rows[h_idx + 1:])
        scores = prim_scores if (prim_scores and max(prim_scores.values()) > 0) else all_scores
        if scores and max(scores.values()) > 0:
            best = max(scores.values())
            winners = sorted(k for k, sc in scores.items() if sc == best)
            if len(winners) > 1:
                raise ConversionError(f"02-devices_config.csv names match several P2P columns equally: {winners}")
            label, matches = winners[0], best

    if device_names is None:
        print(f"Device-name column: next to the port ({devices_path.name} not found)")
    elif not label:
        print(f"Device-name column: next to the port (no P2P name is in {devices_path.name})")

    extracted_links: list[ExtractedLink] = []
    malformed = 0
    matched_sheets: list[tuple[str, int]] = []
    for sheet_name, rows, h_idx, sides in sheets:
        hdr = rows[h_idx][1]
        cols: list[int] = []
        for s_names, s_port in sides:
            chosen = next((c for c in s_names if label and name_header_key(hdr.get(c, "")) == label), s_names[-1])
            cols.extend((chosen, s_port))
        if label:
            print(f"Device-name column: {hdr[cols[0]]!r} / {hdr[cols[2]]!r} in "
                  f"{sheet_name!r} ({matches} name(s) found in {devices_path.name})")
        sf, sr, su = location_columns(hdr, sides[0][0][0])
        df, dr, du = location_columns(hdr, sides[1][0][0])
        sheet_count = 0
        for row_number, vals in rows[h_idx + 1:]:
            ep = [clean(vals.get(c, "")) for c in cols]
            if not any(ep):
                continue
            if not all(ep):
                malformed += 1
                continue
            extracted_links.append(ExtractedLink(
                sheet=sheet_name, row=row_number,
                source_device=ep[0], source_port=ep[1],
                source_floor=clean(vals.get(sf, "")) if sf is not None else "",
                source_rack=clean(vals.get(sr, "")) if sr is not None else "",
                source_unit=clean(vals.get(su, "")) if su is not None else "",
                destination_device=ep[2], destination_port=ep[3],
                destination_floor=clean(vals.get(df, "")) if df is not None else "",
                destination_rack=clean(vals.get(dr, "")) if dr is not None else "",
                destination_unit=clean(vals.get(du, "")) if du is not None else "",
            ))
            sheet_count += 1
        matched_sheets.append((sheet_name, sheet_count))
    return extracted_links, malformed, matched_sheets, label


def _extract_ib_links(
    input_path: Path,
    devices_path: Path,
    device_names: Optional[set[str]],
    aliases: Optional[DeviceAliasSnapshot] = None,
) -> tuple[list[ExtractedLink], int, list[tuple[str, int]], str]:
    p2p_std = _get_p2p_standardize()
    if p2p_std is None:
        prim_names = load_device_names(devices_path, aliases=None) if (device_names is not None and devices_path.is_file()) else None
        return _extract_ib_links_stdlib(input_path, devices_path, device_names, primary_device_names=prim_names)

    try:
        model = p2p_std.standardize_p2p_workbook(
            input_path,
            sheet_scope="ib",
            devices_csv_path=devices_path if device_names is not None else None,
            aliases=aliases,
        )
    except p2p_std.ConversionError as exc:
        raise ConversionError(str(exc)) from exc

    parsed_summaries = [s for s in model.sheets if s.status == "parsed"]
    if not parsed_summaries:
        raise ConversionError("no CL/CS sheet with two name/port header pairs was found")

    matches = (
        sum(
            device_name_key(raw_dev) in device_names
            for link in model.links
            for raw_dev in (link.src_raw.raw_device, link.dst_raw.raw_device)
            if raw_dev
        )
        if device_names
        else 0
    )
    label = parsed_summaries[0].selected_name_label if (device_names and matches > 0) else ""

    if device_names is None:
        print(f"Device-name column: next to the port ({devices_path.name} not found)")
    elif not label:
        print(f"Device-name column: next to the port (no P2P name is in {devices_path.name})")
    else:
        with zipfile.ZipFile(input_path) as archive:
            part_by_sheet = dict(workbook_sheets(archive))
            shared_strings = load_shared_strings(archive)
            for summary in parsed_summaries:
                h_src, h_dst = _sheet_header_display_pair(
                    archive, part_by_sheet, shared_strings,
                    summary.sheet, summary.header_row, label,
                )
                print(
                    f"Device-name column: {h_src!r} / {h_dst!r} in "
                    f"{summary.sheet!r} ({matches} name(s) found in {devices_path.name})"
                )

    links_by_sheet: dict[str, list[ExtractedLink]] = defaultdict(list)
    extracted_links: list[ExtractedLink] = []
    malformed = 0
    for link in model.links:
        if link.is_two_sided_physical:
            item = ExtractedLink(
                sheet=link.sheet,
                row=link.row,
                source_device=link.src_raw.raw_device,
                source_port=link.src_raw.raw_port,
                source_floor=link.src_raw.floor,
                source_rack=link.src_raw.rack,
                source_unit=link.src_raw.unit,
                destination_device=link.dst_raw.raw_device,
                destination_port=link.dst_raw.raw_port,
                destination_floor=link.dst_raw.floor,
                destination_rack=link.dst_raw.rack,
                destination_unit=link.dst_raw.unit,
            )
            extracted_links.append(item)
            links_by_sheet[link.sheet].append(item)
        elif link.src_raw.state == "blank_or_na_error" or link.dst_raw.state == "blank_or_na_error":
            malformed += 1

    parsed_sheet_names = {s.sheet for s in parsed_summaries}
    for diag in model.diagnostics:
        sheet_prefix = diag.split("!", 1)[0] if "!" in diag else ""
        if sheet_prefix in parsed_sheet_names and (
            "partial endpoint" in diag or "blank_or_na_error endpoint" in diag
        ) and "source:" not in diag and "destination:" not in diag:
            malformed += 1

    matched_sheets = [(s.sheet, len(links_by_sheet[s.sheet])) for s in parsed_summaries]
    return extracted_links, malformed, matched_sheets, label


def parse_inventory(path: Path) -> tuple[list[str], list[tuple[str, str]]]:
    sections = load_inventory_sections(path)
    return (
        [section.name for section in sections],
        [
            (section.name, pattern.casefold())
            for section in sections for pattern in section.patterns
        ],
    )


def parse_port_map(path: Path) -> tuple[dict[tuple[str, str], str], OrderedDict[tuple[str, str], str]]:
    direct: dict[tuple[str, str], str] = {}
    switch: OrderedDict[tuple[str, str], str] = OrderedDict()
    section = ""
    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if re.fullmatch(r"\[.*\]", line):
            section = line[1:-1]
            continue
        if not section or "," not in raw_line:
            continue
        pattern, output = (part.strip() for part in raw_line.split(",", 1))
        key = (section.casefold(), pattern.casefold())
        if "#" in pattern:
            switch[key] = output
        else:
            direct[key] = output
    return direct, switch


def parse_splitters(path: Path) -> tuple[dict[tuple[str, str], str], dict[str, str]]:
    exact: dict[tuple[str, str], str] = {}
    defaults: dict[str, str] = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for raw_line in stream:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = next(csv.reader([raw_line]))
            if len(parts) < 3:
                continue
            device, port, splitter = (part.strip() for part in parts[:3])
            if not device:
                continue
            if port == "*":
                defaults[device.casefold()] = splitter
            else:
                exact[(device.casefold(), port.casefold())] = splitter
    return exact, defaults


class RuleSet:
    def __init__(
        self,
        inventory: Path,
        port_map: Path,
        splitter: Path,
        devices_csv: Optional[Path] = None,
        aliases: Optional[DeviceAliasSnapshot] = None,
    ) -> None:
        self.inventory_sections = load_inventory_sections(inventory)
        self.type_order = [section.name for section in self.inventory_sections]
        self.inventory_patterns = [
            (section.name, pattern.casefold())
            for section in self.inventory_sections for pattern in section.patterns
        ]
        self.port_direct, self.port_switch = parse_port_map(port_map)
        self.splitter_exact, self.splitter_default = parse_splitters(splitter)
        self.csv_protocols = self._load_csv_protocols(devices_csv) if devices_csv and devices_csv.is_file() else {}
        self.aliases = aliases

    @staticmethod
    def _load_csv_protocols(path: Path) -> dict[str, str]:
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames:
                return {}
            fields = {name.strip().casefold(): name for name in reader.fieldnames if name}
            host_col, type_col = fields.get("hostname"), fields.get("type")
            if not host_col or not type_col:
                return {}
            exact_protos: dict[str, set[str]] = defaultdict(set)
            short_protos: dict[str, set[str]] = defaultdict(set)
            for row in reader:
                raw_host = clean(row.get(host_col))
                if not raw_host or raw_host.startswith("#"):
                    continue
                raw_type = clean(row.get(type_col)).casefold()
                skey = device_name_key(raw_host)
                if raw_type in ("ib", "nvl"):
                    exact_protos[raw_host.casefold()].add(raw_type)
                    if skey:
                        short_protos[skey].add(raw_type)
                elif raw_type and skey:
                    short_protos[skey].add(f"other:{raw_type}")
        resolved: dict[str, str] = {}
        for key, protos in short_protos.items():
            if len(protos) == 1:
                only = next(iter(protos))
                if only in ("ib", "nvl"):
                    resolved[key] = only
        for key, protos in exact_protos.items():
            if len(protos) == 1:
                resolved[key] = next(iter(protos))
        return resolved

    def csv_protocol(self, device: str) -> str:
        exact = clean(device).casefold()
        if exact in self.csv_protocols:
            return self.csv_protocols[exact]
        skey = device_name_key(device)
        if skey in self.csv_protocols:
            return self.csv_protocols[skey]
        if self.aliases is not None:
            hits = {
                self.csv_protocols[cand]
                for eq in _alias_equiv_group(self.aliases, device)
                for cand in (eq, device_name_key(eq))
                if cand in self.csv_protocols
            }
            if len(hits) == 1:
                return next(iter(hits))
        return "unknown"

    def device_type(self, device: str) -> str:
        role = resolve_inventory_device_type(device, self.inventory_sections)
        if role != "unknown" or self.aliases is None:
            return role
        for eq in _alias_equiv_group(self.aliases, device):
            cand_role = resolve_inventory_device_type(eq, self.inventory_sections)
            if cand_role != "unknown":
                return cand_role
        return "unknown"

    @staticmethod
    def protocol(device_type: str) -> str:
        value = device_type.casefold()
        if "nvl" in value:
            return "nvl"
        if "ib" in value:
            return "ib"
        if "eth" in value or "spx" in value:
            return "eth"
        return "unknown"

    def resolve_port(self, device: str, port: str) -> str:
        device_type = self.device_type(device)
        direct_key = (device_type.casefold(), port.casefold())
        if direct_key in self.port_direct:
            return self.port_direct[direct_key]

        base_port, separator, suffix = port.partition("/")
        splitter = self.splitter_exact.get(
            (device.casefold(), base_port.casefold()),
            self.splitter_default.get(device.casefold(), "1to1"),
        )
        pattern = f"{splitter}#/{suffix}" if separator else f"{splitter}#"
        switch_key = (device_type.casefold(), pattern.casefold())
        if switch_key in self.port_switch:
            return self.port_switch[switch_key].replace("#", base_port)

        wanted_suffix = f"/{suffix}".casefold() if separator else ""
        for (rule_type, rule_pattern), output in reversed(self.port_switch.items()):
            if rule_type != device_type.casefold():
                continue
            rule_suffix = rule_pattern.split("#", 1)[1] if "#" in rule_pattern else ""
            if rule_suffix == wanted_suffix:
                return output.replace("#", base_port)
        return port


def device_name_type(device: str) -> str:
    """Group numbered peer devices by their hostname stem.

    Examples: HGX001 -> HGX, UFM02 -> UFM, leaf-01 -> leaf.
    Embedded digits remain part of the type; only the final numeric instance
    suffix (and its immediately preceding separator) is removed.
    """
    stem = re.sub(r"[-_ ]?\d+$", "", clean(device))
    return stem or clean(device)


def validate_links(links: list[ExtractedLink]) -> None:
    """Print link-count summaries and reject repeated device/port endpoints."""
    endpoint_uses: dict[tuple[str, str], list[tuple[str, int, str, str, str, str]]] = defaultdict(list)
    device_names: dict[str, str] = {}
    device_counts: Counter[str] = Counter()

    for link in links:
        endpoints = (
            (link.source_device, link.source_port,
             link.destination_device, link.destination_port),
            (link.destination_device, link.destination_port,
             link.source_device, link.source_port),
        )
        for device, port, peer_device, peer_port in endpoints:
            device_key = device.casefold()
            device_names.setdefault(device_key, device)
            device_counts[device_key] += 1
            endpoint_uses[(device_key, port.casefold())].append(
                (link.sheet, link.row, device, port, peer_device, peer_port)
            )

    devices_by_type: dict[str, list[tuple[str, int]]] = defaultdict(list)
    type_names: dict[str, str] = {}
    for device_key, count in device_counts.items():
        device = device_names[device_key]
        name_type = device_name_type(device)
        type_key = name_type.casefold()
        type_names.setdefault(type_key, name_type)
        devices_by_type[type_key].append((device, count))

    print("Link-count summary by device-name type:")
    for type_key in sorted(devices_by_type):
        device_type = type_names[type_key]
        devices = sorted(devices_by_type[type_key], key=lambda item: item[0].casefold())
        distribution = Counter(count for _device, count in devices)
        if len(distribution) == 1:
            link_count = next(iter(distribution))
            print(f"  [OK] {device_type}: {len(devices)} device(s), {link_count} link(s) per device")
            continue

        distribution_text = ", ".join(
            f"{count} links × {device_total} device(s)"
            for count, device_total in sorted(distribution.items())
        )
        print(f"  [WARNING] {device_type}: inconsistent link counts ({distribution_text})")
        for count in sorted(distribution):
            names = [device for device, value in devices if value == count]
            print(f"    {count} links: {', '.join(compress(names))}")   # R-002 ranges (v3.1.7 H10 WP-12)

    duplicates = [uses for uses in endpoint_uses.values() if len(uses) > 1]
    if not duplicates:
        print("Device/port uniqueness check: OK")
        return

    print(
        f"ERROR: {len(duplicates)} device/port endpoint(s) occur more than once:",
        file=sys.stderr,
    )
    for uses in sorted(duplicates, key=lambda items: (items[0][2].casefold(), items[0][3].casefold())):
        _sheet, _row, device, port, _peer_device, _peer_port = uses[0]
        print(f"  {device} / {port}: {len(uses)} occurrences", file=sys.stderr)
        for sheet, row, _device, _port, peer_device, peer_port in uses:
            print(
                f"    sheet={sheet!r}, row={row}, peer={peer_device} / {peer_port}",
                file=sys.stderr,
            )
    raise ConversionError("duplicate device/port validation failed; output files were not generated")


def is_switch_type(device_type: str) -> bool:
    value = device_type.casefold()
    return "-sw" in value or value in ("switch", "fw", "firewall")


def server_profile(device_type: str) -> str:
    return SERVER_PROFILE_BY_DEVICE_TYPE.get(device_type.casefold(), "")


def read_profile_template(path: Path, identity: dict[str, str]) -> list[list[str]]:
    """Read the exact source bytes to be signed. Ignore example topology, never profile rows."""
    fd = os.open(identity["resolved_path"], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        held = os.fstat(fd)
        if not stat.S_ISREG(held.st_mode) or held.st_nlink != 1 or not os.path.samestat(held, path.stat()):
            raise ConversionError(f"not a bound single-link CVT template: {path}")
        if held.st_size > MAX_XLSX_UNCOMPRESSED_BYTES:
            raise ConversionError("CVT template is too large")
        payload = stream.read(held.st_size + 1)
    if len(payload) != held.st_size or hashlib.sha256(payload).hexdigest() != identity["sha256"]:
        raise ConversionError(f"CVT template source changed: {path}")
    columns = {"Nodes": NODES_HEADER, "DC Floor Layout": DC_LAYOUT_HEADER,
               "Links": CSV_HEADER, "Server Profile": SERVER_PROFILE_HEADER}
    try:
        with zipfile.ZipFile(BytesIO(payload)) as archive:
            validate_xlsx_archive(archive)
            sheets = workbook_sheets(archive)
            if len(sheets) != len(columns) or {name for name, _ in sheets} != set(columns):
                raise ConversionError("CVT template requires Nodes, DC Floor Layout, Links and Server Profile")
            strings = load_shared_strings(archive)
            profiles = []
            for name, part in sheets:
                rows = read_sheet_rows(archive, part, strings, template=name == "Server Profile")
                header = rows[0][1] if rows else {}
                if len(header) != len(columns[name]) or set(header.values()) != set(columns[name]):
                    raise ConversionError(f"invalid CVT template header: {name}")
                if name == "Server Profile":
                    order = {value: col for col, value in header.items()}
                    for _, row in rows[1:]:
                        if row:
                            if row.keys() - header.keys():
                                raise ConversionError("unlabelled CVT Server Profile column")
                            profiles.append([row.get(order[field], "") for field in SERVER_PROFILE_HEADER])
    except (KeyError, IndexError, ValueError, ET.ParseError, zipfile.BadZipFile) as exc:
        raise ConversionError(f"invalid CVT template structure: {exc}") from exc
    if not profiles:
        raise ConversionError("missing Server Profile rows in CVT template")
    return profiles


def link_protocol(link: ExtractedLink, rules: RuleSet) -> str:
    protocol = rules.protocol(rules.device_type(link.source_device))
    if protocol == "unknown":
        protocol = rules.protocol(rules.device_type(link.destination_device))
    if protocol == "unknown" and hasattr(rules, "csv_protocol"):
        protocol = rules.csv_protocol(link.source_device)
    if protocol == "unknown" and hasattr(rules, "csv_protocol"):
        protocol = rules.csv_protocol(link.destination_device)
    return protocol


def server_ib_ports(links: list[ExtractedLink], rules: RuleSet,
                    rows: list[list[str]]) -> dict[tuple[str, str], str]:
    """Resolve each host independently. Output the logical CVT port, not its OS port."""
    profiles = defaultdict(dict)
    aliases = defaultdict(dict)
    spelling = {}
    for profile, physical, rdma, custom, nic, pci in rows:
        if not all((profile, physical, rdma, nic, pci)) or not re.fullmatch(
                r"(?:[0-9a-fA-F]{4,8}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]", pci):
            raise ConversionError("incomplete Server Profile row or invalid PCIAddress")
        if spelling.setdefault(profile.casefold(), profile) != profile:
            raise ConversionError(f"ambiguous Server Profile name: {profile}")
        mapping = profiles[profile]
        if physical.casefold() in mapping:
            raise ConversionError(f"duplicate physical port in profile {profile}: {physical}")
        mapping[physical.casefold()] = (physical, rdma)
        for alias in (physical, rdma, custom, nic):
            if alias and aliases[profile].setdefault(alias.casefold(), physical) != physical:
                raise ConversionError(f"ambiguous port alias in profile {profile}: {alias}")

    hosts = defaultdict(set)
    for link in links:
        is_ib = link_protocol(link, rules) == "ib"
        for device, port in ((link.source_device, link.source_port), (link.destination_device, link.destination_port)):
            profile = server_profile(rules.device_type(device))
            if profile and profile not in profiles:
                raise ConversionError(f"missing server profile {profile} for {device}")
            if profile and is_ib:  # Other ports still use 02, including BF-P1/BF-P2.
                hosts[device.casefold(), profile].add(port)

    resolved = {}
    for (host, profile), ports in hosts.items():
        expected = profiles[profile]
        if len(ports) != len(expected):
            raise ConversionError(f"port count mismatch for {host}/{profile}: {len(ports)} vs {len(expected)}")
        # Preserve exact direct matches, even when only part of a host needs fallback.
        logical_ports = {pair[0] for pair in expected.values()}
        matched = ports & logical_ports
        for port in matched:
            resolved[host, port] = port
        pending = sorted(ports - matched, key=natural_key)
        targets = sorted(logical_ports - matched, key=natural_key)
        if any(natural_key(a) == natural_key(b)
               for group in (pending, targets) for a, b in zip(group, group[1:])):
            raise ConversionError(f"ambiguous natural port order in {host}/{profile}")
        for port, logical in zip(pending, targets):
            resolved[host, port] = logical
            print(f"{host}: {port} -> {logical} ({expected[logical.casefold()][1]})")
    return resolved


_BD_SU_EXPLICIT_RE = re.compile(r"^(su|pod)\s*[-_ ]?\s*0*([0-9]+)$", re.IGNORECASE)
_BD_PHASE_RE = re.compile(r"^phase\s*[-_ ]?\s*0*([0-9]+)$", re.IGNORECASE)
_BD_COMPOUND_SU_RE = re.compile(
    r"^([A-Za-z0-9]+(?:-[A-Za-z0-9]+)*)[\s_-]+(su|pod|phase)[\s_-]*0*([0-9]+)$",
    re.IGNORECASE,
)
_BD_DIGITS_RE = re.compile(r"^[0-9]+$")


def _extract_strikethrough_style_ids(archive: zipfile.ZipFile) -> set[int]:
    if "xl/styles.xml" not in archive.namelist():
        return set()
    try:
        styles_root = ET.fromstring(archive.read("xl/styles.xml"))
    except ET.ParseError:
        return set()
    strike_fonts: set[int] = set()
    for font_idx, font_el in enumerate(styles_root.findall("m:fonts/m:font", NS)):
        strike_el = font_el.find("m:strike", NS)
        if strike_el is not None:
            raw_v = strike_el.attrib.get("val")
            if raw_v is None or raw_v.strip().casefold() not in {"0", "false", "off"}:
                strike_fonts.add(font_idx)
    if not strike_fonts:
        return set()
    strike_styles: set[int] = set()
    for xf_idx, xf_el in enumerate(styles_root.findall("m:cellXfs/m:xf", NS)):
        apply_font = xf_el.attrib.get("applyFont")
        if apply_font is not None and apply_font.strip().casefold() in {"0", "false", "off"}:
            continue
        fid = xf_el.attrib.get("fontId", "")
        if fid.isdigit() and int(fid) in strike_fonts:
            strike_styles.add(xf_idx)
    return strike_styles


def _normalize_bd_su_pod(raw_val: str, loc_hdr: str) -> str:
    text = clean(raw_val)
    if not text or text.startswith("="):
        return ""
    low = text.casefold()
    if low in {"true", "false", "#n/a", "#ref!", "#value!", "#name?", "#num!", "#div/0!", "#null!"}:
        return ""
    if low == "core":
        return "Core"
    m = _BD_SU_EXPLICIT_RE.fullmatch(text)
    if m:
        return f"{m.group(1).upper()}{int(m.group(2))}"
    mp = _BD_PHASE_RE.fullmatch(text)
    if mp:
        return f"Phase{int(mp.group(1))}"
    mc = _BD_COMPOUND_SU_RE.fullmatch(text)
    if mc:
        prefix = re.sub(r"[\s_]+", "-", mc.group(1).strip("-_ ")).upper()
        kind = "Phase" if mc.group(2).casefold() == "phase" else mc.group(2).upper()
        return f"{prefix}-{kind}{int(mc.group(3))}"
    if _BD_DIGITS_RE.fullmatch(text):
        prefix = "POD" if loc_hdr in {"pod", "pod/su"} else "SU"
        return f"{prefix}{int(text)}"
    return ""


def _extract_basicdata_device_metadata(
    input_path: Path,
    *,
    location_json_path: Optional[Path] = None,
    expected_p2p_sha256: Optional[str] = None,
    aliases: Optional[DeviceAliasSnapshot] = None,
) -> dict[str, dict[str, str]]:
    """Extract per-device `{rack, ru, floor, row, su_pod}` from `BasicData` and/or `<stem>-location.json`."""
    raw_su_obs: dict[str, list[str]] = defaultdict(list)
    meta_by_key: dict[str, dict[str, str]] = {}

    def _ensure(k: str) -> dict[str, str]:
        return meta_by_key.setdefault(k, {"rack": "", "ru": "", "floor": "", "row": "", "su_pod": ""})

    def _keys_for_device(raw_dev: str) -> list[str]:
        out: list[str] = []
        for cand in (clean(raw_dev).casefold(), device_name_key(raw_dev)):
            if cand and cand not in out:
                out.append(cand)
        for eq in _alias_equiv_group(aliases, raw_dev):
            for cand in (eq.casefold(), device_name_key(eq)):
                if cand and cand not in out:
                    out.append(cand)
        return out

    try:
        with zipfile.ZipFile(input_path) as archive:
            validate_xlsx_archive(archive)
            bd_sheets = [
                (name, part)
                for name, part in workbook_sheets(archive)
                if name.strip().casefold() == "basicdata"
            ]
            if len(bd_sheets) == 1:
                shared = load_shared_strings(archive)
                strike_style_ids = _extract_strikethrough_style_ids(archive)
                root = ET.fromstring(archive.read(bd_sheets[0][1]))
                active_name_cols: list[int] = []
                active_loc_col: Optional[int] = None
                active_loc_hdr = "su"
                active_rack_col: Optional[int] = None
                active_ru_col: Optional[int] = None
                active_floor_col: Optional[int] = None
                active_row_col: Optional[int] = None

                for row_el in root.findall(".//m:sheetData/m:row", NS):
                    vals: dict[int, str] = {}
                    formulas: set[int] = set()
                    struck_cols: set[int] = set()
                    row_s = row_el.attrib.get("s")
                    row_cfmt = row_el.attrib.get("customFormat", "0").strip().casefold() not in {"0", "false", ""}
                    for cell in row_el.findall("m:c", NS):
                        col = column_index(cell.attrib.get("r", "A1"))
                        if cell.find("m:f", NS) is not None:
                            formulas.add(col)
                        cell_s = cell.attrib.get("s")
                        if cell_s is None and row_cfmt:
                            cell_s = row_s
                        if strike_style_ids and cell_s is not None and cell_s.isdigit() and int(cell_s) in strike_style_ids:
                            struck_cols.add(col)
                        v = clean(cell_value(cell, shared))
                        if v:
                            vals[col] = v
                    if not vals:
                        continue

                    dev_cols: list[int] = []
                    loc_cols: list[tuple[int, str]] = []
                    rack_col: Optional[int] = None
                    ru_col: Optional[int] = None
                    floor_col: Optional[int] = None
                    row_col: Optional[int] = None
                    for c_idx, c_val in sorted(vals.items()):
                        if c_idx in formulas or c_val.startswith("="):
                            continue
                        norm_slash = re.sub(r"\s*/\s*", "/", normalize_header(c_val))
                        norm_words = re.sub(r"[\s_-]+", " ", clean(c_val)).strip().casefold()
                        compact = norm_words.replace(" ", "")
                        if norm_slash in {"su", "pod", "su/pod", "pod/su"}:
                            loc_cols.append((c_idx, norm_slash))
                        elif norm_words in {"rack", "rack name", "cabinet"} and rack_col is None:
                            rack_col = c_idx
                        elif norm_words in {"u", "ru", "unit", "rack unit"} and ru_col is None:
                            ru_col = c_idx
                        elif norm_words in {"row", "rack row"} and row_col is None:
                            row_col = c_idx
                        elif norm_words in {"floor", "hall", "room", "datahall", "data hall"} and floor_col is None:
                            floor_col = c_idx
                        elif norm_words not in {"port name", "cable name", "model name", "rack name", "floor name"} and (
                            "name" in norm_words or compact in {"device", "devices", "switch", "switches", "host", "node"}
                        ):
                            dev_cols.append(c_idx)

                    if dev_cols and (loc_cols or rack_col is not None or ru_col is not None or floor_col is not None or row_col is not None):
                        active_name_cols = dev_cols
                        if loc_cols:
                            active_loc_col, active_loc_hdr = loc_cols[0]
                        else:
                            active_loc_col, active_loc_hdr = None, "su"
                        active_rack_col = rack_col
                        active_ru_col = ru_col
                        active_floor_col = floor_col
                        active_row_col = row_col
                        continue

                    if not active_name_cols:
                        continue

                    su_val = ""
                    loc_struck = active_loc_col is not None and active_loc_col in struck_cols and bool(vals.get(active_loc_col, ""))
                    if active_loc_col is not None and active_loc_col not in formulas and not loc_struck:
                        su_val = _normalize_bd_su_pod(vals.get(active_loc_col, ""), active_loc_hdr)
                    r_val = vals.get(active_rack_col, "") if (active_rack_col is not None and active_rack_col not in formulas) else ""
                    u_val = first_unit(vals.get(active_ru_col, "")) if (active_ru_col is not None and active_ru_col not in formulas) else ""
                    f_val = vals.get(active_floor_col, "") if (active_floor_col is not None and active_floor_col not in formulas) else ""

                    row_val = ""
                    if active_row_col is not None and active_row_col not in formulas and active_row_col not in struck_cols:
                        row_val = vals.get(active_row_col, "")
                    for nc in active_name_cols:
                        if nc in formulas or nc in struck_cols or loc_struck:
                            continue
                        dev_raw = vals.get(nc, "")
                        if not dev_raw or dev_raw.startswith("=") or dev_raw.casefold() in {"na", "n/a", "tbd", "-"}:
                            continue
                        for dk in _keys_for_device(dev_raw):
                            entry = _ensure(dk)
                            if r_val and not entry["rack"]:
                                entry["rack"] = r_val
                            if u_val and not entry["ru"]:
                                entry["ru"] = u_val
                            if row_val and not entry["row"]:
                                entry["row"] = row_val
                            if f_val and not entry["floor"]:
                                entry["floor"] = f_val
                            if su_val:
                                raw_su_obs[dk].append(su_val)
    except Exception:
        pass

    for dk, obs in raw_su_obs.items():
        non_core = sorted({x for x in obs if x != "Core"}, key=natural_key)
        if len(non_core) == 1:
            _ensure(dk)["su_pod"] = non_core[0]
        elif len(non_core) > 1:
            _ensure(dk)["su_pod"] = "Core"
        elif obs:
            _ensure(dk)["su_pod"] = "Core"

    loc_doc: dict[str, Any] | None = None
    if location_json_path is not None and location_json_path.is_file() and not location_json_path.is_symlink():
        try:
            cand_doc = json.loads(location_json_path.read_text(encoding="utf-8"))
            src_p2p = cand_doc.get("source_p2p") if isinstance(cand_doc, dict) else None
            sha_ok = (
                not expected_p2p_sha256
                or not isinstance(src_p2p, dict)
                or not src_p2p.get("sha256")
                or str(src_p2p.get("sha256")) == expected_p2p_sha256
            )
            if isinstance(cand_doc, dict) and sha_ok:
                loc_doc = cand_doc
        except Exception:
            loc_doc = None

    if loc_doc is None:
        p2p_std = _get_p2p_standardize()
        if p2p_std is not None:
            try:
                cand_doc = p2p_std.extract_basicdata_locations(
                    xlsx_path,
                    expected_sha256=expected_p2p_sha256,
                )
                if isinstance(cand_doc, dict) and cand_doc.get("status") == "loaded":
                    loc_doc = cand_doc
            except Exception:
                loc_doc = None

    if isinstance(loc_doc, dict):
        try:
            locs = loc_doc.get("locations")
            if isinstance(locs, dict):
                for k, v in locs.items():
                    if isinstance(v, str) and v.strip():
                        for dk in _keys_for_device(str(k)):
                            _ensure(dk)["su_pod"] = v.strip()
            scoped = loc_doc.get("scoped_locations")
            if isinstance(scoped, dict):
                for sk, v in scoped.items():
                    if isinstance(sk, str) and ":" in sk and isinstance(v, str) and v.strip():
                        net_prefix, dev_k = sk.split(":", 1)
                        if net_prefix in {"ib", "nvl"}:
                            for dk in _keys_for_device(dev_k):
                                _ensure(dk)["su_pod"] = v.strip()
            for extra_key in ("devices", "device_metadata"):
                extra_map = loc_doc.get(extra_key)
                if isinstance(extra_map, dict):
                    for dev_k, info_obj in extra_map.items():
                        if not isinstance(info_obj, dict):
                            continue
                        for dk in _keys_for_device(str(dev_k)):
                            ent = _ensure(dk)
                            for field in ("floor", "row", "rack"):
                                if info_obj.get(field) and not ent[field]:
                                    ent[field] = clean(info_obj[field])
                            if (info_obj.get("ru") or info_obj.get("unit")) and not ent["ru"]:
                                ent["ru"] = first_unit(str(info_obj.get("ru") or info_obj.get("unit")))
                            if (info_obj.get("su_pod") or info_obj.get("su")) and not ent["su_pod"]:
                                ent["su_pod"] = clean(info_obj.get("su_pod") or info_obj.get("su"))
        except Exception:
            pass

    return meta_by_key


def build_nodes_and_layout(
    links: list[ExtractedLink],
    rules: RuleSet,
    fabric_id: str,
    device_metadata: Optional[dict[str, dict[str, str]]] = None,
) -> tuple[list[list[str]], list[list[str]]]:
    """Build the CVT Nodes and DC Floor Layout rows from link endpoints."""
    devices: dict[str, dict[str, str]] = {}
    meta_map = device_metadata or {}

    def _lookup_meta(dev_name: str) -> dict[str, str]:
        for cand in (dev_name.casefold(), device_name_key(dev_name)):
            if cand and cand in meta_map:
                return meta_map[cand]
        for eq in _alias_equiv_group(rules.aliases, dev_name):
            for cand in (eq.casefold(), device_name_key(eq)):
                if cand and cand in meta_map:
                    return meta_map[cand]
        return {}

    for link in links:
        endpoints = (
            (link.source_device, link.source_port,
             link.source_floor, link.source_rack, link.source_unit),
            (link.destination_device, link.destination_port,
             link.destination_floor, link.destination_rack, link.destination_unit),
        )
        for device, port, floor, rack, unit in endpoints:
            key = device.casefold()
            info = devices.setdefault(key, {
                "name": device,
                "floor": floor,
                "rack": rack,
                "unit": first_unit(unit),
                "su_pod": "",
            })
            if not info["rack"] and rack:
                info["rack"] = rack
            if not info["floor"] and floor:
                info["floor"] = floor
            if not info["unit"] and unit:
                info["unit"] = first_unit(unit)

    halls_by_rack: dict[str, set[str]] = defaultdict(set)
    for info in devices.values():
        bd = _lookup_meta(info["name"])
        if bd:
            if not info["rack"] and bd.get("rack"):
                info["rack"] = bd["rack"]
            if not info["unit"] and bd.get("ru"):
                info["unit"] = first_unit(bd["ru"])
            if not info["floor"] and bd.get("floor"):
                info["floor"] = bd["floor"]
            if not info["su_pod"] and bd.get("su_pod"):
                info["su_pod"] = bd["su_pod"]

        info["row"] = location_label(bd.get("row", ""))
        info["floor"] = data_hall(info["floor"])
        info["rack"] = location_label(info["rack"])
        if info["rack"]:
            halls_by_rack[info["rack"].casefold()].add(info["floor"].casefold())

    node_rows: list[list[str]] = []
    racks: dict[str, dict[str, object]] = {}
    ordered_devices = sorted(
        devices.values(),
        key=lambda info: (
            0 if is_switch_type(rules.device_type(info["name"])) else 1,
            natural_key(info["name"]),
        ),
    )
    for info in ordered_devices:
        device = info["name"]
        device_type = rules.device_type(device)
        switch = is_switch_type(device_type)
        profile = server_profile(device_type)
        rack = info["rack"]
        if rack:
            # The CVT reader joins Nodes and DC Floor Layout by Rack alone.
            # Keep the visible rack number last, and retain legacy unscoped names.
            if info["row"] or len(halls_by_rack[rack.casefold()]) > 1:
                rack = "-".join(part for part in (info["floor"], info["row"], rack) if part)
            rack_key = rack.casefold()
            rack_info = racks.setdefault(rack_key, {
                "name": rack,
                "floor": info["floor"],
                "type": "GPURack",
                "su_set": set(),
                "has_unassigned": False,
            })
            if not rack_info["floor"] and info["floor"]:
                rack_info["floor"] = info["floor"]
            if switch:
                rack_info["type"] = "NetworkRack"
            if info.get("su_pod"):
                rack_info["su_set"].add(info["su_pod"])  # type: ignore[union-attr]
            else:
                rack_info["has_unassigned"] = True
        node_rows.append([
            fabric_id,
            rack,
            info["unit"],
            "",
            device,
            "switch" if switch else "host",
            "nvos" if switch else "linux",
            "",
            profile,
            "yes" if switch else "no",
            "default" if switch else "compute",
            "",
        ])

    def _resolve_rack_su(su_values: set[str], has_unassigned: bool = False) -> str:
        if has_unassigned:
            return ""
        distinct_all = sorted(
            {"Core" if s.strip().casefold() == "core" else s.strip() for s in su_values if s and s.strip()},
            key=natural_key,
        )
        if len(distinct_all) == 1:
            return distinct_all[0]
        return ""

    layout_rows = [
        [
            fabric_id,
            str(racks[key]["floor"]),
            _resolve_rack_su(racks[key]["su_set"], bool(racks[key].get("has_unassigned"))),  # type: ignore[arg-type]
            str(racks[key]["name"]),
            str(racks[key]["type"]),
            "",
        ]
        for key in sorted(racks, key=lambda item: natural_key(str(racks[item]["name"])))
    ]
    return node_rows, layout_rows


def excel_column(index: int) -> str:
    result = ""
    value = index + 1
    while value:
        value, remainder = divmod(value - 1, 26)
        result = chr(ord("A") + remainder) + result
    return result


def inline_cell(reference: str, value: str, style: int, force: bool = False, *, verbatim: bool = False) -> str:
    text = value if verbatim else clean(value)
    if not text:
        return f'<c r={quoteattr(reference)} s="{style}"/>' if force else ""
    space = ' xml:space="preserve"' if text != text.strip() else ""
    return (
        f'<c r={quoteattr(reference)} s="{style}" t="inlineStr">'
        f'<is><t{space}>{escape(text)}</t></is></c>'
    )


def worksheet_xml(
    rows: list[list[str]], widths: list[float], yellow_cells: set[tuple[int, int]], *, verbatim: bool = False
) -> str:
    column_count = len(rows[0])
    row_count = len(rows)
    last_cell = f"{excel_column(column_count - 1)}{row_count}"
    columns = "".join(
        f'<col min="{index + 1}" max="{index + 1}" width="{width}" customWidth="1"/>'
        for index, width in enumerate(widths)
    )
    xml_rows = []
    for row_number, row in enumerate(rows, 1):
        cells = "".join(
            inline_cell(
                f"{excel_column(column)}{row_number}",
                value,
                1 if row_number == 1 else 3 if (row_number, column) in yellow_cells else 2,
                force=(row_number, column) in yellow_cells,
                verbatim=verbatim,
            )
            for column, value in enumerate(row)
        )
        xml_rows.append(f'<row r="{row_number}">{cells}</row>')
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<worksheet xmlns="{MAIN_NS}">'
        f'<dimension ref="A1:{last_cell}"/>'
        '<sheetViews><sheetView workbookViewId="0">'
        '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
        '<selection pane="bottomLeft" activeCell="A2" sqref="A2"/>'
        '</sheetView></sheetViews>'
        '<sheetFormatPr defaultRowHeight="15"/>'
        f'<cols>{columns}</cols>'
        f'<sheetData>{"".join(xml_rows)}</sheetData>'
        f'<autoFilter ref="A1:{last_cell}"/>'
        '<pageMargins left="0.7" right="0.7" top="0.75" bottom="0.75" header="0.3" footer="0.3"/>'
        '</worksheet>'
    )


def write_cvt_workbook(
    path: Path,
    node_rows: list[list[str]],
    layout_rows: list[list[str]],
    link_rows: list[list[str]],
    profile_rows: list[list[str]],
) -> None:
    """Write a compact dependency-free CVT workbook with the reference sheet structure."""
    sheets = [
        ("Nodes", [NODES_HEADER] + node_rows,
         [18, 10, 10, 12, 32, 14, 14, 18, 20, 12, 20, 18]),
        ("DC Floor Layout", [DC_LAYOUT_HEADER] + layout_rows,
         [18, 16, 18, 12, 18, 18]),
        ("Links", [CSV_HEADER] + link_rows,
         [14, 34, 16, 18, 18, 22, 34, 16, 22, 18]),
        ("Server Profile", [SERVER_PROFILE_HEADER] + profile_rows,
         [18, 16, 16, 18, 18, 18]),
    ]
    yellow_by_sheet: dict[str, set[tuple[int, int]]] = defaultdict(set)

    for row_number, row in enumerate(node_rows, 2):
        for column in (0, 1, 2, 7):  # FabricId, Rack, Unit, NodeModel
            if not row[column]:
                yellow_by_sheet["Nodes"].add((row_number, column))
        if row[5] == "host" and not row[8]:
            yellow_by_sheet["Nodes"].add((row_number, 8))
        if row[5] == "switch" and not row[11]:
            yellow_by_sheet["Nodes"].add((row_number, 11))

    for row_number, row in enumerate(layout_rows, 2):
        for column in (0, 1, 2, 3, 4):
            if not row[column]:
                yellow_by_sheet["DC Floor Layout"].add((row_number, column))

    for row_number, row in enumerate(profile_rows, 2):
        for column in (2, 4, 5):  # RDMAName, NICOSName, PCIAddress
            if not row[column]:
                yellow_by_sheet["Server Profile"].add((row_number, column))
    sheet_overrides = "".join(
        f'<Override PartName="/xl/worksheets/sheet{index}.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        for index in range(1, len(sheets) + 1)
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        f'{sheet_overrides}</Types>'
    )
    workbook_sheets_xml = "".join(
        f'<sheet name={quoteattr(name)} sheetId="{index}" r:id="rId{index}"/>'
        for index, (name, _rows, _widths) in enumerate(sheets, 1)
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<workbook xmlns="{MAIN_NS}" xmlns:r="{OFFICE_REL_NS}">'
        f'<sheets>{workbook_sheets_xml}</sheets>'
        '<calcPr calcMode="auto"/></workbook>'
    )
    workbook_relationships = "".join(
        f'<Relationship Id="rId{index}" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        f'Target="worksheets/sheet{index}.xml"/>'
        for index in range(1, len(sheets) + 1)
    ) + (
        f'<Relationship Id="rId{len(sheets) + 1}" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>'
    )
    workbook_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{PACKAGE_REL_NS}">{workbook_relationships}</Relationships>'
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{PACKAGE_REL_NS}">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/></Relationships>'
    )
    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<styleSheet xmlns="{MAIN_NS}">'
        '<fonts count="2">'
        '<font><sz val="11"/><name val="Arial"/><family val="2"/></font>'
        '<font><b/><color rgb="FFFFFFFF"/><sz val="11"/><name val="Arial"/><family val="2"/></font>'
        '</fonts>'
        '<fills count="4">'
        '<fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FF1F4E78"/><bgColor indexed="64"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFFFF2CC"/><bgColor indexed="64"/></patternFill></fill>'
        '</fills>'
        '<borders count="2">'
        '<border><left/><right/><top/><bottom/><diagonal/></border>'
        '<border><left style="thin"><color rgb="FFD9E2F3"/></left>'
        '<right style="thin"><color rgb="FFD9E2F3"/></right>'
        '<top style="thin"><color rgb="FFD9E2F3"/></top>'
        '<bottom style="thin"><color rgb="FFD9E2F3"/></bottom><diagonal/></border>'
        '</borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="4">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyAlignment="1">'
        '<alignment horizontal="center" vertical="center"/></xf>'
        '<xf numFmtId="49" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyAlignment="1">'
        '<alignment vertical="center"/></xf>'
        '<xf numFmtId="49" fontId="0" fillId="3" borderId="1" xfId="0" applyNumberFormat="1" applyAlignment="1">'
        '<alignment vertical="center"/></xf>'
        '</cellXfs>'
        '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
        '</styleSheet>'
    )

    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", root_rels)
        archive.writestr("xl/workbook.xml", workbook_xml)
        archive.writestr("xl/_rels/workbook.xml.rels", workbook_rels_xml)
        archive.writestr("xl/styles.xml", styles_xml)
        for index, (name, rows, widths) in enumerate(sheets, 1):
            archive.writestr(
                f"xl/worksheets/sheet{index}.xml",
                worksheet_xml(rows, widths, yellow_by_sheet[name], verbatim=name == "Server Profile"),
            )


def _project_p2p_cvt(relative: Path) -> bool:
    """``<project>/99-output-p2p/<name>-cvt.xlsx``: the one DAY0 place a CVT belongs.

    Owner 2026-10-21: the CVT lives in the project's 99-output-p2p, beside Ethernet's
    ``<p2p>-lldpq.dot``, as in the projects from before this guard (2026-08 staging).
    """
    return (len(relative.parts) == 3 and relative.parts[1] == "99-output-p2p"
            and relative.name.casefold().endswith("-cvt.xlsx"))


def _reject_governed_cvt_output(path: Path) -> None:
    """A CVT cannot replace a DAY0 project input or any other project output."""
    repository = CONFIG_ROOT.resolve(strict=False).parents[1]
    day0 = repository / "DAY0-Prepare"
    destination = path.expanduser().resolve(strict=False)
    try:
        relative = destination.relative_to(day0)
    except ValueError:
        pass
    else:
        if len(relative.parts) >= 2 and not _project_p2p_cvt(relative):
            raise ConversionError(
                f"CVT output cannot enter a DAY0 project authority: {path}"
            )
    # A project child may itself link out of DAY0; retain and check its
    # lexical location so the resolved-path check cannot hide that origin.
    lexical = Path(os.path.abspath(os.fspath(path.expanduser())))
    lexical_day0 = Path(os.path.abspath(os.fspath(CONFIG_ROOT))).parents[1] / "DAY0-Prepare"
    for ancestor in lexical.parents:
        if ancestor.name != "DAY0-Prepare":
            continue
        inside = lexical.relative_to(ancestor)
        if len(inside.parts) < 2 or _project_p2p_cvt(inside):
            continue
        if ancestor == lexical_day0 or ancestor.resolve(strict=False) == day0:
            raise ConversionError(
                f"CVT output cannot enter a DAY0 project authority: {path}"
            )


def publish_cvt_workbook(
    path: Path,
    node_rows: list[list[str]],
    layout_rows: list[list[str]],
    link_rows: list[list[str]],
    profile_rows: list[list[str]],
    *,
    guard=None, fresh=False, commit_provenance=None, publication_owner=None,
) -> Optional[Path]:
    """Replace visible names atomically; a failed publication restores the previous set."""
    path = Path(path)
    _reject_governed_cvt_output(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    backup = path.name + ".bak"
    sidecar = path.name + ".provenance.json"
    temporaries, saved, installed = {}, {}, {}
    keep_for_recovery = False

    def stat_name(name):
        try:
            return os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None

    def check_binding():
        if not os.path.samestat(os.fstat(parent_fd), os.stat(path.parent, follow_symlinks=False)):
            raise ConversionError("CVT output directory changed during publication")
        if guard is not None:
            guard()

    def stage(source, name, kind, owner=None, *, page=False):
        temp = f".{name}.{secrets.token_hex(12)}.{kind}.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent_fd)
        with os.fdopen(fd, "wb") as stream:
            opened = os.fstat(fd)
            temporaries[temp] = opened
            shutil.copyfileobj(source, stream)
            stream.flush()
            if owner is not None:
                if page or (opened.st_uid, opened.st_gid) != owner[:2]:
                    set_publication_owner(fd, owner)
                else:
                    os.fchmod(fd, owner[2])
            os.fsync(fd)
        return temp

    def copy_existing(name, info, kind, owner):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent_fd)
        with os.fdopen(fd, "rb") as source:
            if not os.path.samestat(info, os.fstat(fd)):
                raise ConversionError(f"CVT publication input changed: {name}")
            return stage(source, name, kind, owner, page=publication_owner is not None)

    def install(temp, name):
        identity = temporaries[temp]
        named = stat_name(temp)
        if named is None or not os.path.samestat(identity, named):
            raise ConversionError(f"CVT publication temporary changed: {name}")
        os.replace(temp, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        installed[name] = identity

    try:
        check_binding()
        names = [path.name, backup]
        if commit_provenance is not None:
            names.append(sidecar)
        previous = {name: stat_name(name) for name in names}
        for name, info in previous.items():
            if info is not None and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
                raise ConversionError(f"unsafe CVT output or backup: {name}")
        if fresh and any(info is not None for info in previous.values()):
            raise ConversionError("page generation requires an absent CVT, provenance and backup")
        owners = ({name: publication_owner(path.parent / name, path.parent) for name in names}
                  if publication_owner is not None else {})
        with tempfile.TemporaryDirectory(prefix="cvt-workbook-") as workspace:
            rendered = Path(workspace) / "candidate.xlsx"
            write_cvt_workbook(rendered, node_rows, layout_rows, link_rows, profile_rows)
            with rendered.open("rb") as source:
                candidate = stage(source, path.name, "new", owners.get(path.name),
                                  page=publication_owner is not None)

        old_cvt = previous[path.name]
        for name, info in previous.items():
            if info is not None and (name != backup or old_cvt is not None):
                saved[name] = copy_existing(name, info, "keep", (info.st_uid, info.st_gid,
                                                                   stat.S_IMODE(info.st_mode)))
        if old_cvt is not None:
            print(f"WARNING: Output file already exists: {path}", file=sys.stderr)
            print(f"WARNING: Backing up existing file to: {path.parent / backup}", file=sys.stderr)
            backup_copy = copy_existing(path.name, old_cvt, "backup",
                                        owners.get(backup, (old_cvt.st_uid, old_cvt.st_gid,
                                                            stat.S_IMODE(old_cvt.st_mode))))

        check_binding()
        for name, info in previous.items():
            now = stat_name(name)
            if ((info is None) != (now is None) or
                    (info is not None and not os.path.samestat(info, now))):
                raise ConversionError(f"CVT publication target changed: {name}")
        if old_cvt is not None:
            install(backup_copy, backup)
        install(candidate, path.name)
        os.fsync(parent_fd)
        check_binding()
        if commit_provenance is not None:
            commit_provenance(owners.get(sidecar), lambda info: installed.update({sidecar: info}))
        check_binding()
        return path.parent / backup if old_cvt is not None else None
    except BaseException as original:
        recovery_errors = []
        for name, identity in reversed(list(installed.items())):
            try:
                now = stat_name(name)
                if now is None and name not in saved:
                    continue  # A failed fresh sidecar publish already removed its own inode.
                if now is None or not os.path.samestat(identity, now):
                    raise OSError(f"published entry changed: {name}")
                if name in saved:
                    os.replace(saved[name], name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                    del saved[name]
                else:
                    os.unlink(name, dir_fd=parent_fd)
            except OSError as error:
                recovery_errors.append(f"{name}: {error}")
        if installed:
            try:
                os.fsync(parent_fd)
            except OSError as error:
                recovery_errors.append(str(error))
        if recovery_errors:
            keep_for_recovery = True
            raise ConversionError(
                f"发布失败且复原未完成：{original}；{'; '.join(recovery_errors)}；"
                f"旧件保留 {saved}，请重新 load"
            ) from original
        raise
    finally:
        try:
            if not keep_for_recovery:
                for temp, identity in temporaries.items():
                    now = stat_name(temp)
                    if now is not None and os.path.samestat(identity, now):
                        os.unlink(temp, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)


def choose_input(script_dir: Path) -> Path:
    """Return the setup-managed canonical P2P input."""
    path = (script_dir / "p2p.xlsx").absolute()
    if not path.is_file():
        raise ConversionError(f"input XLSX not found: {path}")
    if path.suffix.casefold() != ".xlsx":
        raise ConversionError(f"input must be an .xlsx file: {path}")
    return path


def source_workbook_stem(path: Path) -> str:
    """Return the final source filename stem for a setup-managed XLSX link."""
    try:
        source = path.resolve(strict=True)
    except OSError as exc:
        raise ConversionError(f"cannot resolve input XLSX source: {path}: {exc}") from exc
    return source.stem


@dataclass
class CvtBuild:
    path: Path
    sheets: tuple
    sources: dict
    expected: dict
    advisory: Optional[dict]
    summary: tuple


def build_cvt(args: argparse.Namespace) -> CvtBuild:
    script_dir = runtime_dir()
    project_arg = getattr(args, "project", None)
    project = None
    rules_dir = script_dir
    if project_arg is not None:
        from tools.project_pointer import (
            ACTIVE_PROJECT_EXCLUDED_NAMES, assert_project_workbook_bound, bound_project_workbook,
            require_project_eligible,
        )
        day0 = REPOSITORY_ROOT / "DAY0-Prepare"
        project = Path(project_arg)
        if not project.is_absolute():
            project = day0 / project
        if (project.parent != day0 or project.name.startswith(".")
                or project.name in ACTIVE_PROJECT_EXCLUDED_NAMES
                or project.resolve(strict=True) != project or not project.is_dir()):
            raise ConversionError(f"not a selected project directory: {project}")
        try:
            require_project_eligible(project)
        except ValueError as exc:
            raise ConversionError(str(exc)) from exc
        rules_dir = project / "p2p-rules"
        if not stat.S_ISDIR(rules_dir.lstat().st_mode):
            raise ConversionError(f"not a project rules directory: {rules_dir}")
        try:
            workbook_binding = bound_project_workbook(project)
        except ValueError as exc:
            raise ConversionError(str(exc)) from exc
    input_path = choose_input(project if project is not None else script_dir)
    expected_p2p = getattr(args, "expect_p2p_sha256", None)
    if expected_p2p is not None:
        # load binds this run to the P2P bytes it validated (owner 2026-10-21, as b-xlsx_to_dot.py
        # is run for Ethernet); a different workbook behind p2p.xlsx publishes nothing.
        actual_p2p = hashlib.sha256(input_path.read_bytes()).hexdigest()
        if actual_p2p != expected_p2p:
            raise ConversionError(
                f"P2P input {input_path} is not the workbook this load validated "
                f"(sha256 {actual_p2p}, expected {expected_p2p})"
            )
    # setup links output-p2p to the project's 99-output-p2p; the default target is published into
    # that real directory, because the held-directory publish refuses a symlinked parent.
    workbook_path = (
        Path(args.output).expanduser().absolute()
        if args.output
        else (project / "99-output-p2p" if project is not None
              else (script_dir / "output-p2p").resolve(strict=False))
        / f"{source_workbook_stem(input_path)}-cvt.xlsx"
    )
    if project is not None and args.output:
        # A user-specified export outside DAY0 keeps its existing semantics.
        # Inside DAY0, an explicit B conversion cannot publish into A's output.
        for target in (Path(os.path.abspath(workbook_path)), workbook_path.resolve(strict=False)):
            if target.is_relative_to(project.parent) and target.parent != project / "99-output-p2p":
                raise ConversionError(f"CVT output is outside the selected project: {workbook_path}")
    source_paths = {
        "p2p": input_path,
        "converter": Path(__file__),
        "topology_rules": ZTP_TOOLS_DIR / "topology_rules.py",
    }
    for role, leaf in (("inventory", "01-inventory.log"), ("port_map", "02-port-mapping.log"),
                       ("splitter", "03-splitter.log"), ("cvt_template", "cvt-template.xlsx")):
        if role == "inventory":
            given = getattr(args, "inventory_rules", None) or getattr(args, "inventory", None)
        else:
            given = getattr(args, role, None)
        member = Path(given) if given else rules_dir / leaf
        if project is not None:
            if member != rules_dir / leaf:
                raise ConversionError(f"{leaf} must come from the selected project")
            st = member.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ConversionError(f"not a single-link project rule file: {member}")
        source_paths[role] = member
    # Owner 2026-10-22: 02-devices_config.csv (a setup link beside the converter) tells which P2P column
    # holds the device names. Without it the column next to the port is used, as before.
    # Owner 2026-11-27 (04 Q-115 (c)): the list is not a verified source role of the CVT provenance; editing
    # it (ib.csv is the same file) leaves the CVT valid, and the CVT keeps the name column chosen here. Its
    # sha256 and that column are kept as advisory fields (never verified) so the IB closed loop can say the
    # list changed and which column the CVT uses (http dev 2026-11-27, Codex LC316-066).
    requested = getattr(args, "devices_file", None) or getattr(args, "devices", None)
    devices_path = Path(requested) if requested else (project or script_dir) / "02-devices_config.csv"
    # R-014: bind the selected project's *entry*. Its operator-owned CSV link
    # may legitimately resolve to a regular input outside the project.
    if project is not None and devices_path != project / "02-devices_config.csv":
        raise ConversionError(f"device inventory must be the selected project's entry: {devices_path}")
    alias_path: Optional[Path] = None
    if project is not None:
        alias_path = project / "04-device-aliases.csv"
    elif (script_dir / "04-device-aliases.csv").is_file():
        alias_path = script_dir / "04-device-aliases.csv"
    elif devices_path.is_file() and (devices_path.resolve().parent / "04-device-aliases.csv").is_file():
        alias_path = devices_path.resolve().parent / "04-device-aliases.csv"
    elif (
        script_dir == Path(__file__).resolve().parent
        and (REPOSITORY_ROOT / "DAY0-Prepare/activate-project/04-device-aliases.csv").is_file()
    ):
        alias_path = REPOSITORY_ROOT / "DAY0-Prepare/activate-project/04-device-aliases.csv"
    aliases: Optional[DeviceAliasSnapshot] = None
    if alias_path is not None:
        try:
            aliases = read_device_aliases(alias_path, allow_missing=True)
        except (OSError, ValueError):
            aliases = None
    device_names: Optional[set[str]] = None
    advisory: Optional[dict] = None
    if devices_path.is_file():
        advisory = devices_advisory(devices_path, "")
        device_names = load_device_names(devices_path, aliases=aliases)
    elif requested:
        raise ConversionError(f"devices inventory not found: {devices_path}")
    expected_sources = capture_sources(source_paths)
    inventory_guard = getattr(args, "expect_inventory_sha256", None)
    if inventory_guard is not None and inventory_guard != expected_sources["inventory"]["sha256"]:
        raise ConversionError("inventory differs from the ETH conversion in this load")
    profile_rows = read_profile_template(source_paths["cvt_template"], expected_sources["cvt_template"])
    rules = RuleSet(
        source_paths["inventory"],
        source_paths["port_map"],
        source_paths["splitter"],
        devices_path if devices_path.is_file() else None,
        aliases=aliases,
    )

    extracted_links, malformed, matched_sheets, label = _extract_ib_links(
        input_path, devices_path, device_names, aliases=aliases
    )

    # An empty expected topology would make every live link "Undefined" and still look like a result.
    if not extracted_links:
        raise ConversionError("0 link records were extracted from the CL/CS sheets; no CVT is published")
    if device_names:
        # switches and UFMs are expected in 02-devices_config.csv (GPU servers are not)
        absent = sorted({device for link in extracted_links
                         for device in (link.source_device, link.destination_device)
                         if device_name_key(device) not in device_names
                         and (is_switch_type(rules.device_type(device))
                              or rules.device_type(device).casefold() == "ufm")}, key=natural_key)
        if absent:   # R-002 ranges, nothing cut off (v3.1.7 H10 WP-12)
            shown = ", ".join(compress(absent))
            print(f"WARNING: {len(absent)} switch/UFM name(s) in the P2P are not in {devices_path.name}: {shown}",
                  file=sys.stderr)

    validate_links(extracted_links)

    port_map = server_ib_ports(extracted_links, rules, profile_rows)

    unknown_devices = {name for link in extracted_links
                       for name in (link.source_device, link.destination_device)
                       if rules.device_type(name) == "unknown"}
    if unknown_devices:
        unchecked = sum(link.source_device in unknown_devices or link.destination_device in unknown_devices
                        for link in extracted_links)
        print(f"WARNING: 未归类 {unchecked} 条，未检查")
        inv = source_paths["inventory"]
        hint_project = project
        # No --project: edit only through setup's exact managed bridge, never
        # a stand-alone --inventory / --inventory-rules, working copy, or arbitrary symlink.
        if (hint_project is None and not getattr(args, "inventory", None)
                and not getattr(args, "inventory_rules", None)
                and script_dir == Path(__file__).resolve().parent and inv.is_symlink()
                and os.readlink(inv) == "../../../../../DAY0-Prepare/activate-project/p2p-rules/01-inventory.log"):
            from tools.project_pointer import active_project_dir
            try:
                hint_project = active_project_dir(REPOSITORY_ROOT)
            except ValueError as exc:
                raise ConversionError(str(exc)) from exc
            if hint_project is None:
                raise ConversionError("no active project for inventory suggestions")
        current = expected_sources["inventory"]
        if hint_project is not None and Path(current["resolved_path"]) != hint_project / "p2p-rules/01-inventory.log":
            raise ConversionError("selected inventory changed before adding suggestions")
        suggestion_csv = hint_project / "02-devices_config.csv" if hint_project is not None else devices_path
        # Q116 compares a temporary CVT, not project inputs. Keep the exact B
        # routing/checks above; only withhold the destination for comment writes.
        hint_destination = None if getattr(args, "report_only_inventory_hints", False) else hint_project
        digest = record_unknown_inventory(unknown_devices, suggestion_csv, hint_destination, inv, current["sha256"])
        expected_sources = dict(expected_sources, inventory=dict(current, sha256=digest))
        refreshed = RuleSet(
            inv,
            source_paths["port_map"],
            source_paths["splitter"],
            suggestion_csv if suggestion_csv.is_file() else None,
            aliases=aliases,
        )
        if (refreshed.inventory_sections != rules.inventory_sections
                or capture_sources(source_paths) != expected_sources):
            raise ConversionError("CVT sources or active rules changed during inventory suggestions")
        rules = refreshed

    def output_port(protocol: str, device: str, port: str) -> str:
        if protocol == "ib" and (device.casefold(), port) in port_map:
            return port_map[device.casefold(), port]
        return rules.resolve_port(device, port)

    output_rows: list[list[str]] = []
    for link in extracted_links:
        protocol = link_protocol(link, rules)
        output_rows.append([
            protocol,
            link.source_device,
            output_port(protocol, link.source_device, link.source_port),
            "", "", "",
            link.destination_device,
            output_port(protocol, link.destination_device, link.destination_port),
            "", f"{link.sheet}!{link.row}",
        ])

    unknown = sum(row[0] == "unknown" for row in output_rows)
    loc_json_candidate = workbook_path.parent / f"{source_workbook_stem(input_path)}-location.json"
    device_metadata = _extract_basicdata_device_metadata(
        input_path,
        location_json_path=loc_json_candidate,
        expected_p2p_sha256=expected_sources["p2p"]["sha256"],
        aliases=aliases,
    )
    node_rows, layout_rows = build_nodes_and_layout(
        extracted_links, rules, args.fabric_id, device_metadata=device_metadata
    )
    if project is not None:
        try:
            assert_project_workbook_bound(project, workbook_binding)
        except ValueError as exc:
            raise ConversionError(str(exc)) from exc
    if capture_sources(source_paths) != expected_sources:
        raise ConversionError("CVT sources changed during conversion; existing output is untouched")
    if advisory is not None:
        advisory["name_column"] = label   # "" = the column next to the port
    return CvtBuild(workbook_path, (node_rows, layout_rows, output_rows, profile_rows),
                    source_paths, expected_sources, advisory, (unknown, malformed, matched_sheets))


def publish_cvt_build(build: CvtBuild, *, missing_pair_guard=None, page_guard=None,
                      publication_owner=None) -> Optional[Path]:
    def provenance(owner, on_published):
        write_cvt_provenance(build.path, build.sources, expected_sources=build.expected,
                             advisory=build.advisory, fresh=missing_pair_guard is not None,
                             owner=owner, on_published=on_published)

    return publish_cvt_workbook(build.path, *build.sheets, guard=missing_pair_guard or page_guard,
                                fresh=missing_pair_guard is not None, commit_provenance=provenance,
                                publication_owner=publication_owner)


def convert(args: argparse.Namespace) -> tuple[Path, int, int, list[tuple[str, int]]]:
    build = build_cvt(args)
    backup_path = publish_cvt_build(build)
    if backup_path is not None:
        print(f"Backup created: {backup_path}")
    return (build.path, *build.summary)


def _get_cli_args():
    try:
        from tools import cli_args
        return cli_args
    except ImportError:
        return None


def _non_empty_cli_value(flag: str):
    def _validator(raw: str) -> str:
        text = str(raw or "").strip()
        if not text:
            raise argparse.ArgumentTypeError(f"{flag} 不能为空字符串")
        return text
    return _validator


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    cli_mod = _get_cli_args()
    desc = "Convert XLSX sheets whose names contain CL or CS to one CVT workbook."
    effective_argv = sys.argv[1:] if argv is None else list(argv)

    if cli_mod is not None:
        parser = cli_mod.create_parser(description=desc)
        cli_mod.reject_retired_flag(parser, "--xlsx-output", "-o / --output")
    else:
        parser = argparse.ArgumentParser(description=desc, allow_abbrev=False)
        head: list[str] = []
        for tok in effective_argv:
            if tok == "--":
                break
            head.append(tok)
        if "-h" not in head and "--help" not in head:
            retired_fallback = {
                "-v": "冗余详细日志开关 -v/--verbose 已在 v3.1.22 统一移除；默认输出标准清晰日志（收到 -v）",
                "--verbose": "冗余详细日志开关 -v/--verbose 已在 v3.1.22 统一移除；默认输出标准清晰日志（收到 --verbose）",
                "--xlsx-output": "重复输出参数 --xlsx-output 已统一为 -o / --output（收到 --xlsx-output）；请改用 -o / --output",
            }
            for tok in head:
                opt = tok.split("=", 1)[0] if tok.startswith("--") and "=" in tok else tok
                if opt in retired_fallback:
                    parser.exit(2, f"{parser.prog}: error: {retired_fallback[opt]}\n")

    parser.add_argument(
        "-o", "--output",
        dest="output",
        type=_non_empty_cli_value("--output"),
        metavar="FILE",
        help="指定生成的单个 CVT 工作簿输出路径。取值格式：.xlsx 文件路径 FILE。默认行为：output-p2p/<source-workbook>-cvt.xlsx。约束：DAY0-Prepare 内仅允许发布至所选项目的 99-output-p2p/<stem>-cvt.xlsx。",
    )
    parser.add_argument(
        "--fabric-id",
        default="",
        help="写入 CVT Nodes 与 DC Floor Layout 表的 FabricId 标识。取值格式：字符串。默认行为：留空字符串。约束：仅填充输出单元格，不改变拓扑链路匹配。",
    )
    parser.add_argument(
        "-p", "--project",
        dest="project",
        type=_non_empty_cli_value("--project"),
        metavar="PROJECT",
        help="指定本次操作的 DAY0 项目名称（位于 DAY0-Prepare/<project>）或项目目录绝对路径。取值格式：非空项目名或目录路径。默认行为：未传时读取脚本所在目录受管软链输入。约束：传 --project 时规则文件须来自该项目 p2p-rules/。",
    )
    parser.add_argument(
        "--inventory-rules",
        dest="inventory_rules",
        default=None,
        type=_non_empty_cli_value("--inventory-rules"),
        metavar="PATH",
        help="指定拓扑设备角色分类规则文件（01-inventory.log）路径。取值格式：可读规则文件路径 PATH。默认行为：未传时读取项目 p2p-rules/01-inventory.log 或同目录 01-inventory.log。约束：不可与兼容别名 --inventory 传入不同路径。",
    )
    parser.add_argument(
        "--inventory",
        dest="inventory",
        default=None,
        metavar="PATH",
        help="设备清单规则文件（01-inventory.log）路径（兼容旧参数；新脚本请优先使用 --inventory-rules）。取值格式：可读规则文件路径 PATH。默认行为：读取同目录或项目 01-inventory.log。约束：不可与 --inventory-rules 传冲突值。",
    )
    parser.add_argument(
        "--report-only-inventory-hints",
        action="store_true",
        help="仅报告未归类端点而不向项目 01-inventory.log 追加建议注释（供临时 CVT 对照使用）。取值格式：布尔开关。默认行为：关闭。约束：不修改项目规则文件字节。",
    )
    parser.add_argument(
        "--expect-inventory-sha256",
        metavar="SHA256",
        help="校验 01-inventory.log 必须与本次 11-load 前序转换读取的字节摘要完全一致。取值格式：64 位小写十六进制 SHA-256。默认行为：不额外比对前序摘要。约束：不一致时立即阻断转换。",
    )
    parser.add_argument(
        "--port-map",
        metavar="PATH",
        help="指定端口名称映射规则日志（02-port-mapping.log）路径。取值格式：可读规则文件路径 PATH。默认行为：读取项目 p2p-rules/02-port-mapping.log 或同目录文件。约束：传 --project 时须来自所选项目。",
    )
    parser.add_argument(
        "--splitter",
        metavar="PATH",
        help="指定分线器配置规则日志（03-splitter.log）路径。取值格式：可读规则文件路径 PATH。默认行为：读取项目 p2p-rules/03-splitter.log 或同目录文件。约束：传 --project 时须来自所选项目。",
    )
    parser.add_argument(
        "--devices-file",
        dest="devices_file",
        default=None,
        type=_non_empty_cli_value("--devices-file"),
        metavar="PATH",
        help="显式指定设备清单 CSV 文件路径（如 02-devices_config.csv），用于判定 P2P 设备名列。取值格式：可读 CSV 文件路径 PATH。默认行为：读取项目或脚本同目录 02-devices_config.csv（若存在）。约束：仅写入 advisory，不纳入 CVT 强制 provenance 角色。",
    )
    parser.add_argument(
        "--devices",
        default=None,
        metavar="PATH",
        help="02-devices_config.csv used to find the P2P device-name column (deprecated alias of --devices-file; not recorded in verified CVT provenance); default: 02-devices_config.csv beside this script when present",
    )
    parser.add_argument(
        "--expect-p2p-sha256",
        type=lambda value: value if re.fullmatch(r"[0-9a-f]{64}", value)
        else parser.error("--expect-p2p-sha256 needs 64 lowercase hex digits"),
        help="要求输入 p2p.xlsx 的 SHA-256 必须严格匹配指定摘要（由 11-load.py 传入已验真工作簿摘要）。取值格式：64 位小写十六进制字符串。默认行为：不校验外部指定摘要。约束：格式非法以 2 退出，摘要不符拒绝发布 CVT。",
    )
    ns = parser.parse_args(effective_argv)
    if ns.devices_file and ns.devices and Path(ns.devices_file) != Path(ns.devices):
        parser.error("--devices-file 与兼容别名 --devices 不能同时指定不同路径；请统一使用 --devices-file")
    if ns.inventory_rules and ns.inventory and Path(ns.inventory_rules) != Path(ns.inventory):
        parser.error("--inventory-rules 与兼容别名 --inventory 不能同时指定不同路径；请统一使用 --inventory-rules")
    if ns.devices_file and not ns.devices:
        ns.devices = ns.devices_file
    if ns.inventory_rules and not ns.inventory:
        ns.inventory = ns.inventory_rules
    return ns


def main() -> int:
    try:
        parsed_ns = parse_args()
        try:
            from tools import exec_trace as _exec_trace
            _exec_trace.activate_for_script_cli(
                __file__,
                sys.argv[1:],
                project_hint=parsed_ns.project,
                http_root=REPOSITORY_ROOT,
            )
        except Exception:
            pass
        workbook, unknown, malformed, sheets = convert(parsed_ns)
    except (ConversionError, ProvenanceError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print("Matched sheets:")
    for name, records in sheets:
        print(f"  {name}: {records} record(s)")
    total = sum(records for _name, records in sheets)
    print(f"Generated CVT XLSX: {workbook} ({total} link records)")
    if unknown:
        print(f"WARNING: {unknown} record(s) have Protocol=unknown; check inventory rules.", file=sys.stderr)
    if malformed:
        print(f"WARNING: {malformed} partial endpoint row(s) were skipped.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
