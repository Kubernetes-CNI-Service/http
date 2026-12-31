"""Unified P2P workbook parser, endpoint standardizer, and BasicData location extractor (MK-2).

Architecture & boundary notes:
- Pure shared library module under `ztp/tools/` (R-039 unidirectional boundary: may import `tools.*`
  and `ztp.tools.*`, NEVER `monitor.*`; no CLI parser or standalone execution guard).
- Single workbook parsing kernel for both Ethernet DOT/AIR (`b-xlsx_to_dot.py`) and InfiniBand/NVLink
  CVT (`p2p-to-validation.py`) renderers (v3.1.11 §5.1 / §7 PARSER, Owner Y1 direct cutover without
  per-project shadow hash state machines).
- `.13 F01` auxiliary sheet rule: header detection ALWAYS runs first on every candidate worksheet;
  ONLY when header detection fails AND `sheet.strip().casefold() in AUXILIARY_SHEET_NAMES`
  (`{"tan fabric", "oob fabric", "oob plan"}`), the sheet is recorded as `status="skipped_auxiliary"`
  with an informational stderr notice. Auxiliary-named sheets WITH valid link headers are parsed normally.
- Disambiguation note (`p2p.xlsx::BasicData` vs `Tracker_template_v3.xlsx::BasicData`):
  Offline project `p2p.xlsx` optional `BasicData` worksheet maps switch/device `Device -> SU/POD`
  locations (`R-021`, extracted here into `<p2p_stem>-location.json`); online Issue Tracker template
  `Tracker_template_v3.xlsx` contains a distinct `BasicData` sheet holding ticket dropdown enumerations
  (`Cable - NV Status`, `Category`, `Fabric`, `Instance`). The two belong to separate workbooks and
  never read or write each other.
- `write_all_links_report_csv` emits a human-readable `<p2p_stem>-all-links.csv` inspection report ONLY;
  ZERO production scripts may read or depend on that CSV.
"""
from __future__ import annotations

from collections import Counter, OrderedDict, defaultdict
import csv
from dataclasses import dataclass
import errno
import fcntl
import hashlib
from io import BytesIO, StringIO
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import sys
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Optional, Sequence, Union
from xml.etree import ElementTree as ET
import zipfile

import openpyxl

_REPOSITORY_ROOT = str(Path(__file__).resolve().parents[2])
if _REPOSITORY_ROOT not in sys.path:
    sys.path.insert(0, _REPOSITORY_ROOT)

from tools import device_identity  # noqa: E402
from tools.device_identity import AmbiguousNameError, DeviceAliasSnapshot  # noqa: E402
from tools import p2p_project_rules  # noqa: E402
from ztp.tools import topology_rules  # noqa: E402


# ── Archive & payload safety bounds ──────────────────────────────────────────

MAX_XLSX_ENTRIES: int = 20_000
MAX_XLSX_UNCOMPRESSED_BYTES: int = 512 * 1024 * 1024
MAX_XLSX_XML_BYTES: int = 128 * 1024 * 1024
MAX_LOCATION_JSON_BYTES: int = 16 * 1024 * 1024

LOCATION_JSON_SCHEMA: str = "p2p-device-locations-v1"
LOCATION_JSON_SCHEMA_VERSION: int = 1

INTRA_RACK_SHEET_NAME: str = "Intra-Rack"
INTRA_RACK_SCHEMA: str = "p2p-intra-rack-v1"
INTRA_RACK_SCHEMA_VERSION: int = 1

DEFAULT_OOB_MANAGEMENT_PORTS: frozenset[str] = frozenset({
    "eth0",
    "mgmt",
    "mgmt0",
    "management",
    "oob",
    "oob0",
    "bmc",
    "ipmi",
    "idrac",
    "ilo",
    "imm",
    "rf0",
})

NAMED_LOCATION_WILDCARD_TOKENS: frozenset[str] = frozenset({
    "rack",
    "pod",
    "su",
    "row",
    "hall",
    "dh",
    "floor",
    "room",
    "site",
    "loc",
    "zone",
    "cluster",
    "unit",
})

_SINGLE_SEGMENT_WILDCARD_TOKENS: frozenset[str] = frozenset({
    "rack",
    "pod",
    "su",
    "row",
    "hall",
    "dh",
    "floor",
    "room",
    "unit",
})

# ── Frozen `.11 §5.1` constants ──────────────────────────────────────────────

AUXILIARY_SHEET_NAMES: frozenset[str] = frozenset({"tan fabric", "oob fabric", "oob plan"})
INTENTIONAL_EMPTY_TOKENS: frozenset[str] = frozenset({"-", "na", "n/a", "none", "null", "empty"})
BLANK_OR_ERROR_TOKENS: frozenset[str] = frozenset({"", "#n/a"})

EXCEL_ERROR_TOKENS: frozenset[str] = frozenset({
    "#n/a",
    "#ref!",
    "#value!",
    "#name?",
    "#div/0!",
    "#num!",
    "#null!",
    "#error!",
    "#getting_data",
})

METADATA_SHEET_NAMES: frozenset[str] = frozenset({
    "basicdata",
    "intra-rack",
    "wildcard_rack_template",
    "wildcard_rack_instances",
    "oem_rules",
    "rack_templates",
    "rack_instances",
    "summary_and_anomalies",
    "dc floor layout",
    "nodes",
    "server profile",
    "summary",
    "readme",
    "cover",
})

ALL_LINKS_CSV_HEADERS: tuple[str, ...] = (
    "sheet",
    "row",
    "protocol",
    "is_two_sided_physical",
    "src_raw_device",
    "src_raw_port",
    "src_state",
    "src_canonical_device",
    "src_network",
    "src_short_key",
    "src_device_type",
    "src_resolved_port",
    "src_match_method",
    "src_confidence",
    "dst_raw_device",
    "dst_raw_port",
    "dst_state",
    "dst_canonical_device",
    "dst_network",
    "dst_short_key",
    "dst_device_type",
    "dst_resolved_port",
    "dst_match_method",
    "dst_confidence",
    "diagnostics",
)

_ETH_SHEET_PREFIXES = ("TAN", "OOB", "SPX")
_CL_CS_RE = re.compile(r"CL|CS", re.IGNORECASE)
_HEADER_PORT_RE = re.compile(r"(?:^|[/ _-])port(?:$|[/ _-])", re.IGNORECASE)
_BAD_QUOTES = str.maketrans("", "", "‘’“”")
_FALLBACK_COLS = (6, 7, 12, 13)
_SECTION_SRC_KEYWORDS = ("source", "src")
_SECTION_DST_KEYWORDS = ("dest", "dst")
_NAME_HEADER_KEYS = frozenset({"name", "hostname"})
_PRIMARY_NAME_HEADER_KEYS = frozenset({"name", "hostname", "devicename", "switchname"})
_ALIAS_NAME_HEADER_KEYS = frozenset({"aliasname"})
_EXTENDED_NAME_HEADER_KEYS = _PRIMARY_NAME_HEADER_KEYS | _ALIAS_NAME_HEADER_KEYS
_HEADER_PARENS_RE = re.compile(r"\([^)]*\)|\[[^\]]*\]")
_HEADER_SIDE_PREFIX_RE = re.compile(
    r"^(?:source|src|destination|dest|dst)(?=(?:name|hostname|aliasname|devicename|switchname)$)"
)
_SUBROW_END_DEVICE_RE = re.compile(
    r"^(?:device|switch|host|node|peer)[12]?\s*\(\s*[az](?:[\s_-]*end)?\s*\)$",
    re.IGNORECASE,
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SU_POD_EXPLICIT_RE = re.compile(r"^(su|pod)[\s_-]*([0-9]+)$", re.IGNORECASE)
_PHASE_EXPLICIT_RE = re.compile(r"^phase[\s_-]*([0-9]+)$", re.IGNORECASE)
_COMPOUND_SU_POD_RE = re.compile(
    r"^([A-Za-z0-9]+(?:-[A-Za-z0-9]+)*)[\s_-]+(su|pod|phase)[\s_-]*([0-9]+)$",
    re.IGNORECASE,
)
_DIGITS_ONLY_RE = re.compile(r"^[0-9]+$")
_PCI_ADDR_RE = re.compile(r"^(?:[0-9a-fA-F]{4,8}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$")
_PACKAGE_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"

_SERVER_PROFILE_BY_DEVICE_TYPE: Mapping[str, str] = MappingProxyType({
    "smc-b300": "SMC_B300_CX8",
    "gigabyte-b300": "GIGABYTE_B300_CX8",
    "gb300-gpu": "GB300_CX8",
})
_CVT_REQUIRED_COLUMNS: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "Nodes": (
        "FabricId", "Rack", "Unit", "TrayIndex", "NodeName", "NodeType",
        "NodeOs", "NodeModel", "ServerProfile", "Managed", "CredentialProfile", "IP",
    ),
    "DC Floor Layout": (
        "FabricId", "DataHall", "ScalableUnit", "Rack", "RackType", "RackGroup",
    ),
    "Links": (
        "Protocol", "A-Node", "A-Port", "A-Module-PN", "A-Connector",
        "A-MPO-Connector", "Z-Node", "Z-Port", "Z-MPO-Connector", "Source-Ref",
    ),
    "Server Profile": (
        "ServerProfile", "PhysicalPort", "RDMAName", "CustomNICName", "NICOSName", "PCIAddress",
    ),
})
_GENERIC_BARE_ROLES = frozenset({
    "sw", "switch", "leaf", "spine", "core", "border", "fw", "firewall",
    "tor", "oob", "tan", "ib", "nvl", "node", "host", "srv", "server", "gpu", "ufm",
})


class ConversionError(ValueError, RuntimeError):
    """Raised when an XLSX archive, worksheet header, or location binding fails validation."""


# ── Frozen `.11 §5.1` dataclasses ────────────────────────────────────────────


@dataclass(frozen=True)
class RawEndpoint:
    raw_device: str
    raw_port: str
    state: str                    # "real" | "intentional_empty" | "blank_or_na_error"
    floor: str = ""
    rack: str = ""
    unit: str = ""


@dataclass(frozen=True)
class StandardizedEndpoint:
    raw_device: str
    raw_port: str
    canonical_device: str         # matched CSV/alias/prefix target, or raw_device when standalone/unmatched
    network: str                  # "eth" | "ib" | "nvl" | "unknown"
    short_key: str
    device_type: str              # resolved via ztp.tools.topology_rules.resolve_inventory_device_type
    resolved_port: str            # OS/logical port via 02-port-mapping.log / splitter / Server Profile
    match_method: str             # "exact" | "alias" | "location_prefix" | "raw_unmatched" | "empty"
    confidence: float             # 1.0 exact/alias, <1.0 prefix, 0.0 unmatched


@dataclass(frozen=True)
class StandardizedLinkRow:
    sheet: str
    row: int
    protocol: str                 # "eth" | "ib" | "nvl" | "unknown"
    src_raw: RawEndpoint
    dst_raw: RawEndpoint
    src: StandardizedEndpoint
    dst: StandardizedEndpoint
    is_two_sided_physical: bool
    diagnostics: tuple[str, ...] = ()


@dataclass(frozen=True)
class SheetParseSummary:
    sheet: str
    status: str                   # "parsed" | "skipped_auxiliary" | "skipped_unmatched" | "low_confidence"
    header_row: Optional[int]
    selected_name_label: str
    row_count: int
    confidence: float
    reason: str = ""


@dataclass(frozen=True)
class LocationRecord:
    device_key: str               # normalized short_key
    network: str                  # "eth" | "ib" | "nvl" | "any"
    location: str                 # "SU<N>" | "POD<N>" | "Core"
    raw_values: tuple[str, ...]
    conflict: bool = False


@dataclass(frozen=True)
class P2PStandardizedModel:
    workbook_path: Path
    workbook_sha256: str
    sheets: tuple[SheetParseSummary, ...]
    links: tuple[StandardizedLinkRow, ...]
    splitter_profiles: Mapping[tuple[str, str], str]
    splitter_warnings: tuple[str, ...]
    unknown_devices: frozenset[str]
    unchecked_link_count: int     # deduplicated raw physical wire count where either end is unknown/unmapped
    locations: Mapping[str, LocationRecord]
    location_payload: Mapping[str, object]
    diagnostics: tuple[str, ...]


# Compatibility type aliases for downstream callers
DeviceLocationEntry = LocationRecord
LocationMap = Mapping[str, LocationRecord]
StandardizedWorkbook = P2PStandardizedModel


@dataclass(frozen=True)
class IntraRackRule:
    sheet: str
    row: int
    is_wildcard: bool
    src_pattern: str
    src_port: str
    dst_pattern: str
    dst_port: str
    src_rack: str = ""
    dst_rack: str = ""
    wildcard_tokens: tuple[str, ...] = ()


@dataclass(frozen=True)
class IntraRackSheetModel:
    workbook_path: Path
    workbook_sha256: str
    sheet_name: Optional[str]
    status: str                   # "loaded" | "missing_sheet" | "empty_sheet"
    explicit_rules: tuple[IntraRackRule, ...]
    wildcard_rules: tuple[IntraRackRule, ...]
    diagnostics: tuple[str, ...] = ()


@dataclass(frozen=True)
class ResolvedOobBinding:
    device: str
    device_short_key: str
    resolution_status: str                # "matched" | "missing_sheet" | "unmatched_device"
    connection_mode: str                  # "oob_bound" | "direct_fallback"
    fallback_direct: bool                 # True ONLY for missing_sheet/unmatched_device; False when matched
    binding_source: Optional[str] = None  # "intra_rack_explicit" | "intra_rack_wildcard" | "p2p_concrete" | None
    device_port: str = ""
    resolved_device_port: str = ""
    oob_device: str = ""
    canonical_oob_device: str = ""
    oob_short_key: str = ""
    oob_port: str = ""
    resolved_oob_port: str = ""
    rack_id: str = ""
    captured_tokens: Mapping[str, str] = MappingProxyType({})
    relay_group: Optional[str] = None
    sheet: Optional[str] = None
    row: Optional[int] = None


@dataclass(frozen=True)
class _EndpointSide:
    names: tuple[int, ...]
    port: int


@dataclass(frozen=True)
class _DetectedSheetLayout:
    header_row_1based: int
    header_values: Mapping[int, str]
    src_side: _EndpointSide
    dst_side: _EndpointSide
    detected_columns: bool


# ── Safe ZIP/XLSX archive pre-validation ─────────────────────────────────────


def _validate_zip_member_path(filename: str) -> None:
    if (
        not filename
        or "\x00" in filename
        or "\\" in filename
        or filename.startswith("/")
        or any(ord(ch) < 32 for ch in filename)
    ):
        raise ConversionError(f"unsafe XLSX archive member path: {filename!r}")
    parts = PurePosixPath(filename).parts
    if not parts or ".." in parts or "." in parts or any(":" in part for part in parts):
        raise ConversionError(f"unsafe XLSX archive member path: {filename!r}")


def _validate_zip_handle(archive: zipfile.ZipFile) -> None:
    members = archive.infolist()
    if len(members) > MAX_XLSX_ENTRIES:
        raise ConversionError(f"XLSX contains too many ZIP entries (>{MAX_XLSX_ENTRIES})")

    names = [member.filename for member in members]
    if len(names) != len(set(names)):
        raise ConversionError("XLSX contains duplicate ZIP member names")

    declared_total = 0
    for member in members:
        _validate_zip_member_path(member.filename)
        unix_filetype = (member.external_attr >> 16) & 0o170000
        if unix_filetype == stat.S_IFLNK:
            raise ConversionError(f"unsafe symlink entry in XLSX archive: {member.filename!r}")
        if member.file_size < 0:
            raise ConversionError(f"invalid negative ZIP entry size in XLSX: {member.filename!r}")
        declared_total += member.file_size
        if declared_total > MAX_XLSX_UNCOMPRESSED_BYTES:
            raise ConversionError(
                f"XLSX uncompressed content exceeds {MAX_XLSX_UNCOMPRESSED_BYTES} bytes"
            )
        if member.filename.casefold().endswith((".xml", ".rels")) and member.file_size > MAX_XLSX_XML_BYTES:
            raise ConversionError(f"XLSX XML part is too large: {member.filename!r}")

    name_set = set(names)
    if "[Content_Types].xml" not in name_set or "xl/workbook.xml" not in name_set:
        raise ConversionError("invalid XLSX archive: missing [Content_Types].xml or xl/workbook.xml")

    actual_total = 0
    workbook_rels_bytes: Optional[bytes] = None
    for member in members:
        is_xml = member.filename.casefold().endswith((".xml", ".rels"))
        member_bytes = 0
        xml_chunks: list[bytes] = [] if is_xml else []
        try:
            with archive.open(member, "r") as entry_stream:
                while True:
                    chunk = entry_stream.read(65536)
                    if not chunk:
                        break
                    chunk_len = len(chunk)
                    member_bytes += chunk_len
                    actual_total += chunk_len
                    if actual_total > MAX_XLSX_UNCOMPRESSED_BYTES:
                        raise ConversionError(
                            f"XLSX uncompressed content exceeds {MAX_XLSX_UNCOMPRESSED_BYTES} bytes"
                        )
                    if is_xml:
                        if member_bytes > MAX_XLSX_XML_BYTES:
                            raise ConversionError(f"XLSX XML part is too large: {member.filename!r}")
                        xml_chunks.append(chunk)
        except ConversionError:
            raise
        except (OSError, RuntimeError, zipfile.BadZipFile, zipfile.LargeZipFile, EOFError) as exc:
            raise ConversionError(f"corrupt XLSX ZIP stream in {member.filename!r}: {exc}") from exc

        if is_xml:
            xml_data = b"".join(xml_chunks)
            lowered_head = xml_data[:65536].lower()
            if b"<!doctype" in lowered_head or b"<!entity" in lowered_head:
                raise ConversionError(
                    f"unsafe XML DOCTYPE/ENTITY declaration in XLSX part: {member.filename!r}"
                )
            if member.filename == "xl/_rels/workbook.xml.rels":
                workbook_rels_bytes = xml_data

    if workbook_rels_bytes is not None:
        try:
            rel_root = ET.fromstring(workbook_rels_bytes)
        except ET.ParseError as exc:
            raise ConversionError(f"invalid workbook relationships XML: {exc}") from exc
        for item in rel_root.findall(f"{{{_PACKAGE_REL_NS}}}Relationship"):
            rel_type = item.attrib.get("Type", "")
            if not rel_type.endswith("/worksheet"):
                continue
            target = item.attrib.get("Target", "")
            if not target or "\\" in target:
                raise ConversionError(f"unsafe XLSX worksheet relationship: {target!r}")
            if target.startswith("/"):
                part = target.lstrip("/")
            else:
                target_path = PurePosixPath(target)
                if ".." in target_path.parts:
                    raise ConversionError(f"unsafe XLSX worksheet relationship: {target!r}")
                part = str(PurePosixPath("xl") / target_path)
            part_path = PurePosixPath(part)
            if ".." in part_path.parts or not part.startswith("xl/") or part not in name_set:
                raise ConversionError(f"invalid XLSX worksheet part: {part!r}")


def validate_xlsx_archive(archive: Union[zipfile.ZipFile, Path, str, bytes]) -> None:
    """Bound ZIP/XML resource use and verify member path safety before parsing an XLSX workbook."""
    if isinstance(archive, zipfile.ZipFile):
        _validate_zip_handle(archive)
        return
    try:
        if isinstance(archive, (bytes, bytearray, memoryview)):
            with zipfile.ZipFile(BytesIO(bytes(archive)), "r") as zf:
                _validate_zip_handle(zf)
        else:
            path = Path(archive)
            if not path.is_file():
                raise ConversionError(f"XLSX file not found: {path}")
            if path.stat().st_size > MAX_XLSX_UNCOMPRESSED_BYTES:
                raise ConversionError(f"XLSX archive exceeds size bound: {path}")
            with zipfile.ZipFile(path, "r") as zf:
                _validate_zip_handle(zf)
    except ConversionError:
        raise
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, ValueError) as exc:
        raise ConversionError(f"invalid or corrupt XLSX archive: {exc}") from exc


def _read_verified_xlsx_bytes(
    workbook_path: Path,
    *,
    expected_sha256: Optional[str] = None,
) -> tuple[Path, bytes, str]:
    path = Path(workbook_path)
    try:
        if not path.is_file():
            raise ConversionError(f"input XLSX not found: {path}")
        size = path.stat().st_size
        if size > MAX_XLSX_UNCOMPRESSED_BYTES:
            raise ConversionError(f"input XLSX exceeds size bound: {path}")
        raw_bytes = path.read_bytes()
    except ConversionError:
        raise
    except OSError as exc:
        raise ConversionError(f"cannot read input XLSX {path}: {exc}") from exc

    digest = hashlib.sha256(raw_bytes).hexdigest()
    if expected_sha256 is not None:
        norm_expected = expected_sha256.strip().casefold()
        if not _SHA256_RE.fullmatch(norm_expected):
            raise ConversionError(f"invalid expected_sha256 digest: {expected_sha256!r}")
        if digest != norm_expected:
            raise ConversionError(
                f"P2P input {path} sha256 mismatch (actual {digest}, expected {norm_expected})"
            )
    validate_xlsx_archive(raw_bytes)
    return path, raw_bytes, digest


def _xml_local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _col_ref_to_0based(cell_ref: str) -> Optional[int]:
    letters: list[str] = []
    for ch in cell_ref:
        if "A" <= ch <= "Z" or "a" <= ch <= "z":
            letters.append(ch.upper())
        else:
            break
    if not letters:
        return None
    col_1based = 0
    for ch in letters:
        col_1based = col_1based * 26 + (ord(ch) - ord("A") + 1)
    return col_1based - 1


def _extract_strikethrough_cells(raw_bytes: bytes) -> dict[str, frozenset[tuple[int, int]]]:
    """Identify `(row_1based, col_0based)` cells carrying OOXML `<strike/>` font styles per sheet."""
    result: dict[str, frozenset[tuple[int, int]]] = {}
    with zipfile.ZipFile(BytesIO(raw_bytes), "r") as zf:
        name_set = set(zf.namelist())
        if "xl/styles.xml" not in name_set or "xl/workbook.xml" not in name_set:
            return result
        try:
            styles_root = ET.fromstring(zf.read("xl/styles.xml"))
        except ET.ParseError:
            return result

        strike_font_ids: set[int] = set()
        for child in styles_root:
            if _xml_local_name(child.tag) == "fonts":
                font_idx = 0
                for font_el in child:
                    if _xml_local_name(font_el.tag) != "font":
                        continue
                    is_strike = False
                    for sub in font_el:
                        if _xml_local_name(sub.tag) == "strike":
                            raw_val = sub.attrib.get("val")
                            is_strike = raw_val is None or raw_val.strip().casefold() not in {
                                "0", "false", "off",
                            }
                    if is_strike:
                        strike_font_ids.add(font_idx)
                    font_idx += 1
                break

        if not strike_font_ids:
            return result

        strike_style_ids: set[int] = set()
        for child in styles_root:
            if _xml_local_name(child.tag) == "cellXfs":
                style_idx = 0
                for xf_el in child:
                    if _xml_local_name(xf_el.tag) != "xf":
                        continue
                    apply_font = xf_el.attrib.get("applyFont")
                    if apply_font is not None and apply_font.strip().casefold() in {"0", "false", "off"}:
                        style_idx += 1
                        continue
                    fid_raw = xf_el.attrib.get("fontId", "")
                    if fid_raw.isdigit() and int(fid_raw) in strike_font_ids:
                        strike_style_ids.add(style_idx)
                    style_idx += 1
                break

        if not strike_style_ids:
            return result

        rid_to_part: dict[str, str] = {}
        if "xl/_rels/workbook.xml.rels" in name_set:
            try:
                rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
                for rel_el in rels_root:
                    if _xml_local_name(rel_el.tag) != "Relationship":
                        continue
                    rid = rel_el.attrib.get("Id", "")
                    target = rel_el.attrib.get("Target", "")
                    if not rid or not target:
                        continue
                    clean_target = target.lstrip("/")
                    part = clean_target if clean_target in name_set else str(PurePosixPath("xl") / PurePosixPath(clean_target))
                    rid_to_part[rid] = part
            except ET.ParseError:
                return result

        try:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
        except ET.ParseError:
            return result

        sheet_parts: list[tuple[str, str]] = []
        for child in wb_root:
            if _xml_local_name(child.tag) == "sheets":
                for sh_el in child:
                    if _xml_local_name(sh_el.tag) != "sheet":
                        continue
                    sh_name = sh_el.attrib.get("name", "")
                    rid = ""
                    for attr_k, attr_v in sh_el.attrib.items():
                        if attr_k.endswith("}id") or attr_k == "r:id":
                            rid = attr_v
                            break
                    part = rid_to_part.get(rid, "")
                    if sh_name and part in name_set:
                        sheet_parts.append((sh_name, part))
                break

        for sh_name, part in sheet_parts:
            try:
                sh_root = ET.fromstring(zf.read(part))
            except ET.ParseError:
                continue
            hits: set[tuple[int, int]] = set()
            for child in sh_root:
                if _xml_local_name(child.tag) != "sheetData":
                    continue
                row_cursor = 0
                for row_el in child:
                    if _xml_local_name(row_el.tag) != "row":
                        continue
                    r_attr = row_el.attrib.get("r", "")
                    row_num = int(r_attr) if r_attr.isdigit() else (row_cursor + 1)
                    row_cursor = row_num
                    row_s = row_el.attrib.get("s")
                    row_custom_fmt = row_el.attrib.get("customFormat", "0").strip().casefold() not in {
                        "0", "false", "",
                    }
                    col_cursor = -1
                    for c_el in row_el:
                        if _xml_local_name(c_el.tag) != "c":
                            continue
                        c_ref = c_el.attrib.get("r", "")
                        parsed_col = _col_ref_to_0based(c_ref) if c_ref else None
                        col_idx = parsed_col if parsed_col is not None else (col_cursor + 1)
                        col_cursor = col_idx
                        cell_s = c_el.attrib.get("s")
                        if cell_s is None and row_custom_fmt:
                            cell_s = row_s
                        if cell_s is not None and cell_s.isdigit() and int(cell_s) in strike_style_ids:
                            hits.add((row_num, col_idx))
                break
            if hits:
                result[sh_name] = frozenset(hits)
    return result


# ── Cell & text helpers ──────────────────────────────────────────────────────


def _clean_cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return ""
        if value.is_integer():
            return str(int(value))
        return str(value)
    return str(value).translate(_BAD_QUOTES).strip()


def _normalize_header(value: object) -> str:
    return re.sub(r"\s+", " ", _clean_cell(value)).casefold()


def _name_header_key(value: object) -> str:
    return re.sub(r"[\s_-]+", "", _clean_cell(value)).casefold()


def _is_port_header(value: object) -> bool:
    header = _normalize_header(value)
    return bool(header) and ("port" in header or bool(_HEADER_PORT_RE.search(header)))


def _natural_sort_parts(value: str) -> list[tuple[int, object]]:
    return [
        (0, int(part)) if part.isdigit() else (1, part.casefold())
        for part in re.split(r"(\d+)", value)
    ]


def classify_cell_token(value: object) -> str:
    """Classify a single cell into `'real' | 'intentional_empty' | 'blank_or_na_error'`."""
    cleaned = _clean_cell(value)
    norm = cleaned.casefold()
    if norm in INTENTIONAL_EMPTY_TOKENS:
        return "intentional_empty"
    if norm in BLANK_OR_ERROR_TOKENS or norm in EXCEL_ERROR_TOKENS:
        return "blank_or_na_error"
    return "real"


def classify_raw_endpoint(
    raw_device: object,
    raw_port: object,
    *,
    floor: object = "",
    rack: object = "",
    unit: object = "",
) -> tuple[RawEndpoint, Optional[str]]:
    """Classify one `(device, port)` endpoint and report partial-endpoint errors if any."""
    dev_str = _clean_cell(raw_device)
    port_str = _clean_cell(raw_port)
    floor_str = _clean_cell(floor)
    rack_str = _clean_cell(rack)
    unit_str = _clean_cell(unit)

    dev_kind = classify_cell_token(dev_str)
    port_kind = classify_cell_token(port_str)

    if dev_kind == "real" and port_kind == "real":
        return RawEndpoint(dev_str, port_str, "real", floor_str, rack_str, unit_str), None

    if dev_kind != "real" and port_kind != "real":
        has_error_token = (
            dev_str.casefold() in EXCEL_ERROR_TOKENS
            or port_str.casefold() in EXCEL_ERROR_TOKENS
        )
        if not has_error_token and (dev_kind == "intentional_empty" or port_kind == "intentional_empty"):
            return (
                RawEndpoint(dev_str, port_str, "intentional_empty", floor_str, rack_str, unit_str),
                None,
            )
        reason = None
        if dev_str or port_str:
            reason = f"blank_or_na_error endpoint (device={dev_str!r}, port={port_str!r})"
        return (
            RawEndpoint(dev_str, port_str, "blank_or_na_error", floor_str, rack_str, unit_str),
            reason,
        )

    partial_msg = f"端点只填写了一部分 (partial endpoint): device={dev_str!r}, port={port_str!r}"
    return (
        RawEndpoint(dev_str, port_str, "blank_or_na_error", floor_str, rack_str, unit_str),
        partial_msg,
    )


# ── `R-021 LOCATION`: BasicData `SU/POD` normalization, extraction & JSON I/O ─


def _header_default_prefix(header_label: str) -> str:
    norm = re.sub(r"\s*/\s*", "/", re.sub(r"\s+", " ", str(header_label or "").strip())).casefold()
    if norm in {"pod", "pod/su"}:
        return "POD"
    return "SU"


def normalize_su_pod(raw_value: object, header_label: str) -> tuple[str, Optional[str]]:
    """Normalize integer/SU/POD token stripping leading zeros ('SU02'->'SU2', '010' under SU->'SU10', '02' under POD->'POD2').
    Reject booleans, fractional floats, formulas, blanks -> return ('Core', reason).
    """
    if raw_value is None:
        return ("Core", "blank")
    if isinstance(raw_value, bool):
        return ("Core", "boolean")

    prefix_default = _header_default_prefix(header_label)
    if isinstance(raw_value, int):
        if raw_value < 0:
            return ("Core", f"negative_integer:{raw_value}")
        return (f"{prefix_default}{raw_value}", None)

    if isinstance(raw_value, float):
        if not math.isfinite(raw_value):
            return ("Core", "non_finite_float")
        if not raw_value.is_integer():
            return ("Core", f"fractional_float:{raw_value}")
        int_val = int(raw_value)
        if int_val < 0:
            return ("Core", f"negative_integer:{int_val}")
        return (f"{prefix_default}{int_val}", None)

    if not isinstance(raw_value, str):
        return ("Core", f"unsupported_type:{type(raw_value).__name__}")

    text = raw_value.translate(_BAD_QUOTES).strip()
    if not text:
        return ("Core", "blank")
    if text.startswith("="):
        return ("Core", f"formula:{text!r}")
    lowered = text.casefold()
    if lowered in {"true", "false"}:
        return ("Core", f"boolean:{text!r}")
    if lowered in EXCEL_ERROR_TOKENS:
        return ("Core", f"excel_error:{text!r}")
    if lowered == "core":
        return ("Core", None)

    explicit = _SU_POD_EXPLICIT_RE.fullmatch(text)
    if explicit:
        kind = explicit.group(1).upper()
        number = int(explicit.group(2))
        return (f"{kind}{number}", None)

    phase_m = _PHASE_EXPLICIT_RE.fullmatch(text)
    if phase_m:
        return (f"Phase{int(phase_m.group(1))}", None)

    compound_m = _COMPOUND_SU_POD_RE.fullmatch(text)
    if compound_m:
        prefix = re.sub(r"[\s_]+", "-", compound_m.group(1).strip("-_ ")).upper()
        raw_kind = compound_m.group(2)
        kind = "Phase" if raw_kind.casefold() == "phase" else raw_kind.upper()
        number = int(compound_m.group(3))
        return (f"{prefix}-{kind}{number}", None)

    if _DIGITS_ONLY_RE.fullmatch(text):
        number = int(text)
        return (f"{prefix_default}{number}", None)

    return ("Core", f"unrecognized_location:{text!r}")


def natural_location_sort_key(location: str, *, is_air: bool = False) -> tuple[int, int, int, str]:
    """Sort order: AIR partition -> SU numeric -> POD numeric -> Compound/Phase -> Core -> lexical tie."""
    air_rank = 0 if is_air else 1
    cleaned = str(location or "").strip()
    match = _SU_POD_EXPLICIT_RE.fullmatch(cleaned)
    if match:
        prefix = match.group(1).upper()
        num = int(match.group(2))
        if prefix == "SU":
            return (air_rank, 0, num, f"su{num}")
        return (air_rank, 1, num, f"pod{num}")
    if not cleaned or cleaned.casefold() == "core":
        return (air_rank, 3, 0, "core")
    if _PHASE_EXPLICIT_RE.fullmatch(cleaned) or _COMPOUND_SU_POD_RE.fullmatch(cleaned):
        padded = re.sub(r"\d+", lambda m: f"{int(m.group(0)):010d}", cleaned.casefold())
        return (air_rank, 2, 0, padded)
    return (air_rank, 4, 0, cleaned.casefold())


def _is_basicdata_location_header(raw_cell: object) -> Optional[str]:
    if not isinstance(raw_cell, str):
        return None
    text = raw_cell.translate(_BAD_QUOTES).strip()
    if not text or text.startswith("="):
        return None
    norm = re.sub(r"\s*/\s*", "/", re.sub(r"\s+", " ", text)).casefold()
    if norm in {"su", "pod", "su/pod", "pod/su"}:
        return norm
    return None


def _is_basicdata_device_header(raw_cell: object) -> bool:
    if not isinstance(raw_cell, str):
        return False
    text = raw_cell.translate(_BAD_QUOTES).strip()
    if not text or text.startswith("="):
        return False
    norm_words = re.sub(r"[\s_-]+", " ", text).strip().casefold()
    if norm_words in {"port name", "cable name", "model name", "rack name", "floor name"}:
        return False
    if "name" in norm_words:
        return True
    compact = norm_words.replace(" ", "")
    return compact in {"device", "devices", "switch", "switches", "host", "node"}


def _load_csv_device_candidates(devices_csv_path: Optional[Path]) -> list[tuple[str, str]]:
    if devices_csv_path is None:
        return []
    path = Path(devices_csv_path)
    if not path.is_file():
        return []
    candidates: list[tuple[str, str]] = []
    try:
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames:
                return []
            field_map = {name.strip().casefold(): name for name in reader.fieldnames if name}
            host_col = field_map.get("hostname")
            type_col = field_map.get("type")
            if host_col is None:
                raise ConversionError(f"{path} has no hostname column")
            for row in reader:
                raw_host = _clean_cell(row.get(host_col, ""))
                if not raw_host or raw_host.startswith("#"):
                    continue
                raw_type = _clean_cell(row.get(type_col, "")) if type_col is not None else ""
                try:
                    net = device_identity.device_network_from_type(raw_type)
                except ValueError:
                    continue
                if device_identity.short_key(raw_host):
                    candidates.append((net, raw_host))
    except ConversionError:
        raise
    except (OSError, csv.Error, UnicodeDecodeError) as exc:
        raise ConversionError(f"invalid devices CSV {path}: {exc}") from exc
    return candidates


def _resolve_basicdata_identity(
    raw_device: str,
    csv_candidates: Sequence[tuple[str, str]],
    aliases: Optional[DeviceAliasSnapshot],
) -> tuple[str, str, Optional[str]]:
    """Return `(network_or_any, canonical_short_key, diagnostic)` for a BasicData device cell."""
    raw_skey = device_identity.short_key(raw_device)
    if not raw_skey:
        return ("any", "", None)

    if csv_candidates:
        per_net_matches: list[tuple[str, str]] = []
        for net in ("eth", "ib", "nvl", "server"):
            try:
                matched = device_identity.resolve_with_aliases(
                    raw_device, csv_candidates, aliases, network=net
                )
            except AmbiguousNameError as exc:
                raise ConversionError(
                    f"BasicData device {raw_device!r} is ambiguous within network {net}: {exc}"
                ) from exc
            if matched is not None:
                per_net_matches.append(matched)

        if len(per_net_matches) == 1:
            matched_net, matched_host = per_net_matches[0]
            out_net = matched_net if matched_net in {"eth", "ib", "nvl"} else "any"
            return (out_net, device_identity.short_key(matched_host), None)

        if len(per_net_matches) > 1:
            exact_nets = [
                (m_net, m_host)
                for m_net, m_host in per_net_matches
                if device_identity.short_key(m_host) == raw_skey
            ]
            if len(exact_nets) > 1:
                return ("any", raw_skey, None)
            formatted = ", ".join(f"{n}:{h}" for n, h in per_net_matches)
            raise ConversionError(
                f"BasicData alias {raw_device!r} is ambiguous across networks: {formatted}"
            )

    if aliases is not None:
        for tok in (device_identity.normalize_alias_token(raw_device), raw_skey):
            if tok and tok in aliases.alias_to_canonical:
                canon_norm = aliases.alias_to_canonical[tok]
                canon_display = aliases.display_canonical.get(canon_norm, canon_norm)
                return ("any", device_identity.short_key(canon_display), None)

    return ("any", raw_skey, None)


def _extract_basicdata_from_bytes(
    workbook_path: Path,
    raw_bytes: bytes,
    workbook_sha256: str,
    *,
    csv_candidates: Sequence[tuple[str, str]],
    aliases: Optional[DeviceAliasSnapshot],
) -> tuple[dict[str, object], Mapping[str, LocationRecord]]:
    """Internal BasicData extractor operating on pre-validated workbook bytes.

    Offline `p2p.xlsx::BasicData` maps `Device -> SU/POD` (R-021), distinct from
    online `Tracker_template_v3.xlsx::BasicData` ticket dropdown enumerations.
    """
    source_meta = {
        "path": os.fspath(workbook_path),
        "name": workbook_path.name,
        "sha256": workbook_sha256,
    }
    diagnostics: list[str] = []

    try:
        wb = openpyxl.load_workbook(BytesIO(raw_bytes), read_only=True, data_only=False)
    except Exception as exc:
        raise ConversionError(f"failed to open workbook {workbook_path} for BasicData: {exc}") from exc

    try:
        matched_sheets = [
            name for name in wb.sheetnames if name.strip().casefold() == "basicdata"
        ]
        if not matched_sheets:
            payload: dict[str, object] = {
                "schema": LOCATION_JSON_SCHEMA,
                "schema_version": LOCATION_JSON_SCHEMA_VERSION,
                "source_p2p": source_meta,
                "sheet_name": None,
                "status": "missing_sheet",
                "locations": {},
                "scoped_locations": {},
                "diagnostics": ["BasicData worksheet not found in workbook; defaulting to Core"],
            }
            return payload, MappingProxyType({})

        if len(matched_sheets) > 1:
            raise ConversionError(
                f"multiple BasicData worksheets in {workbook_path}: {matched_sheets!r}"
            )

        sheet_name = matched_sheets[0]
        ws = wb[sheet_name]
        bd_strike_cells = _extract_strikethrough_cells(raw_bytes).get(sheet_name, frozenset())

        active_loc_col: Optional[int] = None
        active_loc_header: str = ""
        active_name_cols: tuple[int, ...] = ()
        subtable_count = 0

        # key -> list of (normalized_loc, raw_loc_str, reason, row_number, net)
        observations: dict[str, list[tuple[str, str, Optional[str], int, str]]] = defaultdict(list)
        scoped_observations: dict[tuple[str, str], list[tuple[str, str, Optional[str], int]]] = defaultdict(list)

        for row_number, row_vals in enumerate(ws.iter_rows(values_only=True), start=1):
            if not row_vals or all(v is None or str(v).strip() == "" for v in row_vals):
                continue

            loc_headers: list[tuple[int, str]] = []
            dev_cols: list[int] = []
            for col_idx, cell_val in enumerate(row_vals):
                loc_hdr = _is_basicdata_location_header(cell_val)
                if loc_hdr is not None:
                    loc_headers.append((col_idx, loc_hdr))
                if _is_basicdata_device_header(cell_val):
                    dev_cols.append(col_idx)

            if loc_headers:
                chosen_loc_col, chosen_loc_hdr = loc_headers[0]
                chosen_dev_cols = tuple(c for c in dev_cols if c != chosen_loc_col)
                if chosen_dev_cols:
                    active_loc_col = chosen_loc_col
                    active_loc_header = chosen_loc_hdr
                    active_name_cols = chosen_dev_cols
                    subtable_count += 1
                    continue

            if active_loc_col is None:
                continue

            raw_loc_val = row_vals[active_loc_col] if active_loc_col < len(row_vals) else None
            raw_loc_repr = "" if raw_loc_val is None else str(raw_loc_val).strip()
            loc_cell_struck = (
                bool(bd_strike_cells)
                and active_loc_col is not None
                and (row_number, active_loc_col) in bd_strike_cells
                and bool(raw_loc_repr)
            )

            for name_col in active_name_cols:
                if name_col >= len(row_vals):
                    continue
                if loc_cell_struck or (bd_strike_cells and (row_number, name_col) in bd_strike_cells):
                    continue
                raw_dev_cell = row_vals[name_col]
                if raw_dev_cell is None:
                    continue
                if isinstance(raw_dev_cell, str) and raw_dev_cell.strip().startswith("="):
                    diagnostics.append(
                        f"BasicData row {row_number} col {name_col + 1}: formula in device column ignored"
                    )
                    continue
                dev_text = _clean_cell(raw_dev_cell)
                if classify_cell_token(dev_text) != "real":
                    continue

                norm_loc, loc_reason = normalize_su_pod(raw_loc_val, active_loc_header)
                net, skey, id_diag = _resolve_basicdata_identity(dev_text, csv_candidates, aliases)
                if id_diag:
                    diagnostics.append(id_diag)
                if not skey:
                    continue

                observations[skey].append((norm_loc, raw_loc_repr, loc_reason, row_number, net))
                if net in {"eth", "ib", "nvl"}:
                    scoped_observations[(net, skey)].append((norm_loc, raw_loc_repr, loc_reason, row_number))
    finally:
        wb.close()

    if subtable_count == 0:
        diagnostics.append(
            f"BasicData sheet {sheet_name!r} contains no valid SU/POD + Name/Hostname header row"
        )
        payload = {
            "schema": LOCATION_JSON_SCHEMA,
            "schema_version": LOCATION_JSON_SCHEMA_VERSION,
            "source_p2p": source_meta,
            "sheet_name": sheet_name,
            "status": "no_location_table",
            "locations": {},
            "scoped_locations": {},
            "diagnostics": diagnostics,
        }
        return payload, MappingProxyType({})

    locations_dict: dict[str, str] = {}
    records_dict: dict[str, LocationRecord] = {}

    for skey in sorted(observations):
        obs_list = observations[skey]
        valid_set = {item[0] for item in obs_list if item[0] != "Core"}
        valid_sorted = sorted(valid_set, key=lambda loc: natural_location_sort_key(loc))
        raw_vals = tuple(item[1] for item in obs_list if item[1])
        nets = {item[4] for item in obs_list if item[4] != "any"}
        rec_net = next(iter(nets)) if len(nets) == 1 else "any"

        for norm_loc, raw_str, reason, rno, _net in obs_list:
            if reason is not None and reason != "blank":
                diagnostics.append(
                    f"BasicData row {rno}: device {skey!r} invalid location {raw_str!r} ({reason}) -> Core"
                )

        if len(valid_sorted) == 1:
            final_loc = valid_sorted[0]
            conflict = False
        elif len(valid_sorted) > 1:
            final_loc = "Core"
            conflict = True
            diagnostics.append(
                f"BasicData location conflict for device {skey!r}: {', '.join(valid_sorted)} -> Core"
            )
        else:
            final_loc = "Core"
            conflict = False

        locations_dict[skey] = final_loc
        records_dict[skey] = LocationRecord(
            device_key=skey,
            network=rec_net,
            location=final_loc,
            raw_values=raw_vals,
            conflict=conflict,
        )

    scoped_dict: dict[str, str] = {}
    for (net, skey) in sorted(scoped_observations):
        sobs = scoped_observations[(net, skey)]
        svalid = sorted(
            {item[0] for item in sobs if item[0] != "Core"},
            key=lambda loc: natural_location_sort_key(loc),
        )
        if len(svalid) == 1:
            scoped_dict[f"{net}:{skey}"] = svalid[0]
        elif len(svalid) > 1:
            scoped_dict[f"{net}:{skey}"] = "Core"
            if not records_dict[skey].conflict:
                diagnostics.append(
                    f"BasicData scoped location conflict for {net}:{skey}: {', '.join(svalid)} -> Core"
                )
        else:
            scoped_dict[f"{net}:{skey}"] = "Core"

    payload = {
        "schema": LOCATION_JSON_SCHEMA,
        "schema_version": LOCATION_JSON_SCHEMA_VERSION,
        "source_p2p": source_meta,
        "sheet_name": sheet_name,
        "status": "loaded",
        "locations": locations_dict,
        "scoped_locations": scoped_dict,
        "diagnostics": diagnostics,
    }
    return payload, MappingProxyType(records_dict)


def extract_basicdata_locations(
    workbook_path: Path,
    *,
    expected_sha256: Optional[str] = None,
    devices_csv_path: Optional[Path] = None,
    aliases: Optional[DeviceAliasSnapshot] = None,
) -> dict[str, object]:
    """Select unique stripped/casefolded `BasicData` sheet (0 -> status='missing_sheet', >1 -> ConversionError).
    Re-detect header row (`SU/POD`/`SU`/`POD`/`POD/SU` + `Name`/`Hostname`) for EVERY stacked sub-table; never carry column indices across sub-tables!
    Conflicting valid locations for the same device resolve to 'Core' with diagnostic entry.
    Returns JSON-serializable dict (`schema_version=1`, `source_p2p={'path', 'sha256'}`, `sheet_name`, `status`, `locations`, `scoped_locations`, `diagnostics`).
    """
    path, raw_bytes, digest = _read_verified_xlsx_bytes(
        workbook_path, expected_sha256=expected_sha256
    )
    csv_candidates = _load_csv_device_candidates(devices_csv_path)
    payload, _records = _extract_basicdata_from_bytes(
        path,
        raw_bytes,
        digest,
        csv_candidates=csv_candidates,
        aliases=aliases,
    )
    return payload


def _atomic_write_regular_bytes(output_path: Path, data: bytes, *, mode: int = 0o644) -> None:
    target = Path(output_path)
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        existing = target.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None and (stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode)):
        raise ConversionError(f"refusing to overwrite non-regular path: {target}")

    tmp_name = f".{target.name}.{secrets.token_hex(12)}.tmp"
    tmp_path = parent / tmp_name
    open_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(tmp_path, open_flags, 0o600)
    replaced = False
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(tmp_path, target)
        replaced = True
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            dir_fd = os.open(parent, dir_flags)
        except OSError:
            dir_fd = None
        if dir_fd is not None:
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    finally:
        if not replaced:
            try:
                tmp_path.unlink()
            except FileNotFoundError:
                pass


def write_location_json(output_path: Path, payload: Mapping[str, object]) -> None:
    """Atomically write `<p2p_stem>-location.json` (0644 before fsync + os.replace)."""
    doc = dict(payload)
    doc.setdefault("schema", LOCATION_JSON_SCHEMA)
    doc.setdefault("schema_version", LOCATION_JSON_SCHEMA_VERSION)
    serialized = (
        json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n"
    ).encode("utf-8")
    _atomic_write_regular_bytes(Path(output_path), serialized, mode=0o644)


def _reject_duplicate_json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, val in pairs:
        if key in result:
            raise ConversionError(f"duplicate JSON key in location file: {key!r}")
        result[key] = val
    return result


def _reject_json_nan_constant(token: str) -> object:
    raise ConversionError(f"non-standard JSON numeric token rejected: {token!r}")


def _is_valid_normalized_location(value: object) -> bool:
    if not isinstance(value, str):
        return False
    if value == "Core":
        return True
    m = re.fullmatch(r"(?:[A-Z0-9]+(?:-[A-Z0-9]+)*-)?(SU|POD|Phase)([0-9]+)", value)
    if not m:
        return False
    digits = m.group(2)
    return digits == str(int(digits))


def read_location_json(
    input_path: Path,
    *,
    expected_p2p_sha256: Optional[str] = None,
    allow_missing: bool = False,
) -> dict[str, object]:
    """Safely load and validate `<p2p_stem>-location.json`, enforcing `expected_p2p_sha256` when given."""
    path = Path(input_path)
    try:
        outer = path.lstat()
    except FileNotFoundError as exc:
        if allow_missing:
            return {
                "schema": LOCATION_JSON_SCHEMA,
                "schema_version": LOCATION_JSON_SCHEMA_VERSION,
                "source_p2p": None,
                "sheet_name": None,
                "status": "missing_file",
                "locations": {},
                "scoped_locations": {},
                "diagnostics": ["location JSON not found; defaulting to Core"],
            }
        raise ConversionError(f"location JSON not found: {path}") from exc

    if stat.S_ISLNK(outer.st_mode) or not stat.S_ISREG(outer.st_mode):
        raise ConversionError(f"location JSON must be a regular non-symlink file: {path}")
    if outer.st_size > MAX_LOCATION_JSON_BYTES:
        raise ConversionError(f"location JSON exceeds size limit: {path}")

    open_flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ConversionError(f"location JSON symlink rejected: {path}") from exc
        raise ConversionError(f"cannot open location JSON {path}: {exc}") from exc

    try:
        held = os.fstat(fd)
        if not stat.S_ISREG(held.st_mode) or held.st_size > MAX_LOCATION_JSON_BYTES:
            raise ConversionError(f"unsafe location JSON descriptor: {path}")
        raw = os.read(fd, MAX_LOCATION_JSON_BYTES + 1)
        if len(raw) > MAX_LOCATION_JSON_BYTES:
            raise ConversionError(f"location JSON exceeds size limit: {path}")
    finally:
        os.close(fd)

    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_pairs,
            parse_constant=_reject_json_nan_constant,
        )
    except ConversionError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ConversionError(f"invalid location JSON {path}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ConversionError(f"location JSON root must be an object: {path}")
    schema = parsed.get("schema")
    schema_version = parsed.get("schema_version")
    if schema is not None and schema != LOCATION_JSON_SCHEMA:
        raise ConversionError(f"unsupported location JSON schema {schema!r} in {path}")
    if schema_version != LOCATION_JSON_SCHEMA_VERSION:
        raise ConversionError(f"unsupported location JSON schema_version {schema_version!r} in {path}")

    source_p2p = parsed.get("source_p2p")
    if not isinstance(source_p2p, dict):
        raise ConversionError(f"location JSON missing source_p2p object: {path}")
    actual_sha = source_p2p.get("sha256")
    if not isinstance(actual_sha, str) or not _SHA256_RE.fullmatch(actual_sha):
        raise ConversionError(f"location JSON has invalid source_p2p.sha256: {path}")
    if expected_p2p_sha256 is not None:
        norm_expected = expected_p2p_sha256.strip().casefold()
        if not _SHA256_RE.fullmatch(norm_expected) or actual_sha != norm_expected:
            raise ConversionError(
                f"stale or mismatched location JSON {path}: source_p2p.sha256={actual_sha} != expected {norm_expected}"
            )

    for map_key in ("locations", "scoped_locations"):
        mapping = parsed.get(map_key)
        if not isinstance(mapping, dict):
            raise ConversionError(f"location JSON {map_key} must be an object: {path}")
        for dev_k, loc_v in mapping.items():
            if not isinstance(dev_k, str) or not _is_valid_normalized_location(loc_v):
                raise ConversionError(
                    f"invalid entry in location JSON {map_key}: {dev_k!r} -> {loc_v!r}"
                )

    diagnostics = parsed.get("diagnostics", [])
    if not isinstance(diagnostics, list) or not all(isinstance(d, str) for d in diagnostics):
        raise ConversionError(f"location JSON diagnostics must be list[str]: {path}")

    parsed.setdefault("schema", LOCATION_JSON_SCHEMA)
    return parsed


def lookup_device_location(
    location_payload: Mapping[str, object],
    device_name: str,
    *,
    network: Optional[str] = None,
    aliases: Optional[DeviceAliasSnapshot] = None,
) -> str:
    """Resolve `device_name` to `'SU<N>' | 'POD<N>' | 'Core'` from a loaded location payload."""
    skey = device_identity.short_key(device_name or "")
    if not skey:
        return "Core"
    scoped = location_payload.get("scoped_locations")
    locations = location_payload.get("locations")
    scoped_map = scoped if isinstance(scoped, Mapping) else {}
    loc_map = locations if isinstance(locations, Mapping) else {}

    candidate_keys = [skey]
    if aliases is not None:
        for tok in (device_identity.normalize_alias_token(device_name), skey):
            owner = aliases.alias_to_canonical.get(tok)
            if owner:
                owner_skey = device_identity.short_key(owner)
                if owner_skey and owner_skey not in candidate_keys:
                    candidate_keys.append(owner_skey)

    if network is not None:
        net = network.strip().casefold()
        for ck in candidate_keys:
            val = scoped_map.get(f"{net}:{ck}")
            if isinstance(val, str) and val:
                return val

    for ck in candidate_keys:
        val = loc_map.get(ck)
        if isinstance(val, str) and val:
            return val
    return "Core"


# ── Endpoint device matching (`exact` -> `alias` -> `location_prefix` -> `raw_unmatched`) ─


def _is_meaningful_device_stem(stem: str) -> bool:
    if len(stem) < 4:
        return False
    if not any(ch.isalpha() for ch in stem):
        return False
    if stem in _GENERIC_BARE_ROLES:
        return False
    has_digit = any(ch.isdigit() for ch in stem)
    if has_digit:
        return True
    parts = [p for p in stem.split("-") if p]
    return len(parts) >= 2 and any(p not in _GENERIC_BARE_ROLES for p in parts)


def strip_location_prefixes(
    hostname: str,
    *,
    max_segments: int = 3,
) -> tuple[tuple[int, str], ...]:
    """Return `(segments_stripped, remainder_short_key)` for 1..max_segments leading `-` segments.

    Enforces anti-false-match guardrails: remainder must retain >=4 chars, alphabetic role text,
    and an instance/device qualifier (never bare digits or a generic single role word).
    """
    skey = device_identity.short_key(hostname or "")
    if not skey or "-" not in skey:
        return ()
    parts = skey.split("-")
    results: list[tuple[int, str]] = []
    limit = min(max_segments, len(parts) - 1)
    for count in range(1, limit + 1):
        prefix_parts = parts[:count]
        if any(not p for p in prefix_parts):
            continue
        remainder = "-".join(parts[count:])
        if _is_meaningful_device_stem(remainder):
            results.append((count, remainder))
    return tuple(results)


from functools import lru_cache as _lru_cache


@dataclass(frozen=True)
class _CsvCandidateIndex:
    by_skey: Mapping[str, tuple[tuple[str, str], ...]]
    by_net_skey: Mapping[tuple[str, str], tuple[tuple[str, str], ...]]
    by_stem: Mapping[str, tuple[tuple[str, str, int], ...]]
    by_net_stem: Mapping[tuple[str, str], tuple[tuple[str, str, int], ...]]
    by_alias_tok: Mapping[str, tuple[tuple[int, str, str], ...]]
    by_net_alias_tok: Mapping[tuple[str, str], tuple[tuple[int, str, str], ...]]


@_lru_cache(maxsize=16)
def _build_csv_candidate_index(
    candidates_key: tuple[tuple[str, str], ...],
) -> _CsvCandidateIndex:
    by_skey_mut: dict[str, list[tuple[str, str]]] = defaultdict(list)
    by_net_skey_mut: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    by_stem_best: dict[str, dict[tuple[str, str], int]] = defaultdict(dict)
    by_net_stem_best: dict[tuple[str, str], dict[tuple[str, str], int]] = defaultdict(dict)
    by_alias_mut: dict[str, list[tuple[int, str, str]]] = defaultdict(list)
    by_net_alias_mut: dict[tuple[str, str], list[tuple[int, str, str]]] = defaultdict(list)

    for idx, (cand_net_raw, cand_host) in enumerate(candidates_key):
        cand_net, cand_skey = device_identity.scoped_short_key(cand_net_raw, cand_host)
        pair = (cand_net, cand_host)
        by_skey_mut[cand_skey].append(pair)
        by_net_skey_mut[(cand_net, cand_skey)].append(pair)

        cand_norm = device_identity.normalize_alias_token(cand_host)
        indexed_row = (idx, cand_net, cand_host)
        by_alias_mut[cand_skey].append(indexed_row)
        by_net_alias_mut[(cand_net, cand_skey)].append(indexed_row)
        if cand_norm and cand_norm != cand_skey:
            by_alias_mut[cand_norm].append(indexed_row)
            by_net_alias_mut[(cand_net, cand_norm)].append(indexed_row)

        for cand_steps, cand_stem in strip_location_prefixes(cand_host):
            stem_bucket = by_stem_best[cand_stem]
            stem_bucket[pair] = min(stem_bucket.get(pair, 99), cand_steps)
            net_stem_bucket = by_net_stem_best[(cand_net, cand_stem)]
            net_stem_bucket[pair] = min(net_stem_bucket.get(pair, 99), cand_steps)

    return _CsvCandidateIndex(
        by_skey={k: tuple(v) for k, v in by_skey_mut.items()},
        by_net_skey={k: tuple(v) for k, v in by_net_skey_mut.items()},
        by_stem={
            stem: tuple((n, h, s) for (n, h), s in bucket.items())
            for stem, bucket in by_stem_best.items()
        },
        by_net_stem={
            key: tuple((n, h, s) for (n, h), s in bucket.items())
            for key, bucket in by_net_stem_best.items()
        },
        by_alias_tok={k: tuple(v) for k, v in by_alias_mut.items()},
        by_net_alias_tok={k: tuple(v) for k, v in by_net_alias_mut.items()},
    )


def match_endpoint_device(
    raw_device: str,
    *,
    csv_candidates: Sequence[tuple[str, str]] = (),
    aliases: Optional[DeviceAliasSnapshot] = None,
    preferred_network: Optional[str] = None,
) -> tuple[str, str, str, float, Optional[str]]:
    """Match `raw_device` via `exact -> alias -> location_prefix -> raw_unmatched`.

    Returns `(canonical_device, matched_network_or_unknown, match_method, confidence, diagnostic)`.
    """
    cleaned = _clean_cell(raw_device)
    skey = device_identity.short_key(cleaned)
    if not skey:
        return (cleaned, "unknown", "raw_unmatched", 0.0, None)

    pref_net = (
        preferred_network.strip().casefold()
        if preferred_network and preferred_network.strip().casefold() in {"eth", "ib", "nvl", "server"}
        else None
    )
    candidates_tuple = (
        csv_candidates
        if isinstance(csv_candidates, tuple)
        else tuple(csv_candidates)
    )
    cand_index = _build_csv_candidate_index(candidates_tuple) if candidates_tuple else None
    scopes: tuple[Optional[str], ...] = (pref_net, None) if pref_net is not None else (None,)

    # 1) Exact match against 02-devices_config.csv
    if cand_index is not None:
        for scope_net in scopes:
            exact_hits = (
                cand_index.by_net_skey.get((scope_net, skey), ())
                if scope_net is not None
                else cand_index.by_skey.get(skey, ())
            )
            if len(exact_hits) > 1:
                where = f"in network {scope_net}" if scope_net is not None else "across networks"
                formatted = ", ".join(f"{n}:{h}" for n, h in exact_hits)
                exc_msg = f"{cleaned!r} matches {len(exact_hits)} candidates: {formatted}"
                return (
                    cleaned,
                    "unknown",
                    "raw_unmatched",
                    0.0,
                    f"ambiguous exact match {where} for {cleaned!r}: {exc_msg}",
                )
            if len(exact_hits) == 1:
                hit_net, hit_host = exact_hits[0]
                out_net = hit_net if hit_net in {"eth", "ib", "nvl"} else "unknown"
                return (hit_host, out_net, "exact", 1.0, None)

    # 2) Explicit alias match via 04-device-aliases.csv
    if aliases is not None:
        norm_tok = device_identity.normalize_alias_token(cleaned)
        if cand_index is not None:
            matched_canonicals: set[str] = set()
            for tok in (norm_tok, skey):
                if not tok:
                    continue
                owner = aliases.alias_to_canonical.get(tok)
                if owner is not None:
                    matched_canonicals.add(owner)
                if tok in aliases.canonical_to_aliases:
                    matched_canonicals.add(tok)
            if matched_canonicals:
                equiv_group: set[str] = set()
                for canon in matched_canonicals:
                    equiv_group.add(canon)
                    equiv_group.update(aliases.canonical_to_aliases.get(canon, ()))
                for scope_net in scopes:
                    hits_by_idx: dict[int, tuple[str, str]] = {}
                    for eq_tok in equiv_group:
                        rows_hit = (
                            cand_index.by_net_alias_tok.get((scope_net, eq_tok), ())
                            if scope_net is not None
                            else cand_index.by_alias_tok.get(eq_tok, ())
                        )
                        for r_idx, c_net, c_host in rows_hit:
                            hits_by_idx[r_idx] = (c_net, c_host)
                    if len(hits_by_idx) > 1:
                        alias_matches = [hits_by_idx[i] for i in sorted(hits_by_idx)]
                        where = f"in network {scope_net}" if scope_net is not None else "across networks"
                        formatted = ", ".join(f"{n}:{h}" for n, h in alias_matches)
                        exc_msg = f"{cleaned!r} matches {len(alias_matches)} candidates via aliases: {formatted}"
                        return (
                            cleaned,
                            "unknown",
                            "raw_unmatched",
                            0.0,
                            f"ambiguous alias match {where} for {cleaned!r}: {exc_msg}",
                        )
                    if len(hits_by_idx) == 1:
                        hit_net, hit_host = next(iter(hits_by_idx.values()))
                        out_net = hit_net if hit_net in {"eth", "ib", "nvl"} else "unknown"
                        return (hit_host, out_net, "alias", 1.0, None)

        for tok in (norm_tok, skey):
            if tok and tok in aliases.alias_to_canonical:
                canon_norm = aliases.alias_to_canonical[tok]
                canon_disp = aliases.display_canonical.get(canon_norm, canon_norm)
                return (canon_disp, pref_net or "unknown", "alias", 1.0, None)
            if tok and tok in aliases.display_canonical:
                return (aliases.display_canonical[tok], pref_net or "unknown", "exact", 1.0, None)

    # 3) Controlled 1..3-segment location_prefix match (strictly unambiguous only)
    if cand_index is not None:
        raw_stems: dict[str, int] = {}
        for stripped_count, stem in strip_location_prefixes(cleaned):
            raw_stems.setdefault(stem, stripped_count)

        def _prefix_matches_for_scope(scope_net: Optional[str]) -> list[tuple[str, str, int]]:
            hits: dict[tuple[str, str], int] = {}
            for stem, steps in raw_stems.items():
                stem_cands = (
                    cand_index.by_net_skey.get((scope_net, stem), ())
                    if scope_net is not None
                    else cand_index.by_skey.get(stem, ())
                )
                for cand_pair in stem_cands:
                    hits[cand_pair] = min(hits.get(cand_pair, 99), steps)
            cand_stem_hits = (
                cand_index.by_net_stem.get((scope_net, skey), ())
                if scope_net is not None
                else cand_index.by_stem.get(skey, ())
            )
            for c_net, c_host, c_steps in cand_stem_hits:
                cand_pair = (c_net, c_host)
                hits[cand_pair] = min(hits.get(cand_pair, 99), c_steps)
            return [(n, h, s) for (n, h), s in hits.items()]

        prefix_hits = _prefix_matches_for_scope(pref_net)
        if not prefix_hits and pref_net is not None:
            prefix_hits = _prefix_matches_for_scope(None)

        if len(prefix_hits) == 1:
            hit_net, hit_host, steps = prefix_hits[0]
            out_net = hit_net if hit_net in {"eth", "ib", "nvl"} else "unknown"
            confidence = round(max(0.55, 0.90 - 0.05 * (steps - 1)), 2)
            return (hit_host, out_net, "location_prefix", confidence, None)
        if len(prefix_hits) > 1:
            formatted = ", ".join(f"{n}:{h}" for n, h, _ in sorted(prefix_hits))
            return (
                cleaned,
                "unknown",
                "raw_unmatched",
                0.0,
                f"ambiguous location_prefix match for {cleaned!r}: {formatted}",
            )

    return (cleaned, "unknown", "raw_unmatched", 0.0, None)


# ── Worksheet header & column detection ──────────────────────────────────────


def _canonical_name_header_key(value: object) -> str:
    cleaned = _clean_cell(value)
    if not cleaned or _is_port_header(cleaned):
        return ""
    no_parens = _HEADER_PARENS_RE.sub(" ", cleaned)
    compact = re.sub(r"[\s_-]+", "", no_parens).casefold()
    compact = re.sub(r"(name)[12]$", r"\1", compact)
    compact = _HEADER_SIDE_PREFIX_RE.sub("", compact)
    return compact if compact in _EXTENDED_NAME_HEADER_KEYS else ""


def _select_preferred_side_names(
    cols: Sequence[int],
    row_vals: Mapping[int, str],
) -> tuple[int, ...]:
    primary = [
        col
        for col in cols
        if _canonical_name_header_key(row_vals.get(col, "")) in _PRIMARY_NAME_HEADER_KEYS
    ]
    return tuple(primary if primary else cols)


def _canonicalize_side_header_values(
    values: Mapping[int, str],
    src_side: _EndpointSide,
    dst_side: _EndpointSide,
) -> dict[int, str]:
    normalized = dict(values)
    for col in (*src_side.names, *dst_side.names):
        canon = _canonical_name_header_key(values.get(col, ""))
        if canon and _name_header_key(values.get(col, "")) != canon:
            normalized[col] = canon
    return normalized


def _is_subrow_device_header(value: object) -> bool:
    cleaned = _clean_cell(value)
    if not cleaned or _is_port_header(cleaned):
        return False
    return bool(_canonical_name_header_key(cleaned) or _SUBROW_END_DEVICE_RE.fullmatch(cleaned))


def _advance_dual_header_subrow(
    rows: Sequence[tuple[int, Mapping[int, str]]],
    layout: _DetectedSheetLayout,
) -> _DetectedSheetLayout:
    next_row_num = layout.header_row_1based + 1
    next_vals = next((vals for rno, vals in rows[:26] if rno == next_row_num), None)
    if next_vals is None:
        return layout
    if not (
        _is_port_header(next_vals.get(layout.src_side.port, ""))
        and _is_port_header(next_vals.get(layout.dst_side.port, ""))
    ):
        return layout
    for side in (layout.src_side, layout.dst_side):
        non_empty = [next_vals.get(col, "") for col in side.names if _clean_cell(next_vals.get(col, ""))]
        if not non_empty or not all(_is_subrow_device_header(cell) for cell in non_empty):
            return layout
    merged_headers = dict(next_vals)
    merged_headers.update(layout.header_values)
    return _DetectedSheetLayout(
        header_row_1based=next_row_num,
        header_values=merged_headers,
        src_side=layout.src_side,
        dst_side=layout.dst_side,
        detected_columns=layout.detected_columns,
    )


def _location_columns(
    header: Mapping[int, str],
    first_name_col: int,
) -> tuple[Optional[int], Optional[int], Optional[int]]:
    anchor = first_name_col
    while _canonical_name_header_key(header.get(anchor - 1, "")) in _ALIAS_NAME_HEADER_KEYS:
        anchor -= 1
    floor_col = anchor - 3
    rack_col = anchor - 2
    unit_col = anchor - 1
    if _normalize_header(header.get(floor_col, "")) != "floor":
        floor_col = None
    if _normalize_header(header.get(rack_col, "")) != "rack":
        rack_col = None
    if _normalize_header(header.get(unit_col, "")) not in {"u", "unit"}:
        unit_col = None
    return floor_col, rack_col, unit_col


def _detect_adjacent_sides(
    rows: Sequence[tuple[int, Mapping[int, str]]],
) -> Optional[_DetectedSheetLayout]:
    for row_number, values in rows[:25]:
        sides: list[_EndpointSide] = []
        for column in sorted(values):
            if not _is_port_header(values[column]):
                continue
            names: list[int] = []
            candidate = column - 1
            while _canonical_name_header_key(values.get(candidate, "")):
                names.insert(0, candidate)
                candidate -= 1
            if names:
                preferred = _select_preferred_side_names(names, values)
                sides.append(_EndpointSide(preferred, column))
        if len(sides) >= 2:
            src_side, dst_side = sides[0], sides[1]
            return _DetectedSheetLayout(
                header_row_1based=row_number,
                header_values=_canonicalize_side_header_values(values, src_side, dst_side),
                src_side=src_side,
                dst_side=dst_side,
                detected_columns=True,
            )
    return None


def _detect_section_two_row_sides(
    rows: Sequence[tuple[int, Mapping[int, str]]],
) -> Optional[_DetectedSheetLayout]:
    limit = min(len(rows) - 1, 20)
    for idx in range(max(0, limit)):
        _r1_num, r1_vals = rows[idx]
        r2_num, r2_vals = rows[idx + 1]
        if r2_num != _r1_num + 1:
            continue
        max_col = max([*r1_vals.keys(), *r2_vals.keys(), -1]) + 1
        if max_col <= 0:
            continue

        src_start = next(
            (
                col
                for col in sorted(r1_vals)
                if any(k in _normalize_header(r1_vals[col]) for k in _SECTION_SRC_KEYWORDS)
            ),
            None,
        )
        dst_start = next(
            (
                col
                for col in sorted(r1_vals)
                if any(k in _normalize_header(r1_vals[col]) for k in _SECTION_DST_KEYWORDS)
            ),
            None,
        )
        if src_start is None or dst_start is None or src_start >= dst_start:
            continue

        def _side_in_span(lo: int, hi: int) -> Optional[_EndpointSide]:
            name_cols = [
                col
                for col in range(lo, hi)
                if (
                    bool(_canonical_name_header_key(r2_vals.get(col, "")))
                    or "name" in _normalize_header(r2_vals.get(col, ""))
                )
                and not _is_port_header(r2_vals.get(col, ""))
            ]
            port_cols = [
                col
                for col in range(lo, hi)
                if _is_port_header(r2_vals.get(col, ""))
                and _normalize_header(r2_vals.get(col, "")) not in {"port speed", "port type"}
            ]
            if not port_cols:
                port_cols = [col for col in range(lo, hi) if _is_port_header(r2_vals.get(col, ""))]
            if not name_cols or not port_cols:
                return None
            return _EndpointSide(_select_preferred_side_names(name_cols, r2_vals), port_cols[0])

        src_side = _side_in_span(src_start, dst_start)
        dst_side = _side_in_span(dst_start, max_col)
        if src_side is not None and dst_side is not None:
            return _DetectedSheetLayout(
                header_row_1based=r2_num,
                header_values=_canonicalize_side_header_values(r2_vals, src_side, dst_side),
                src_side=src_side,
                dst_side=dst_side,
                detected_columns=True,
            )
    return None


def _detect_sheet_layout(
    rows: Sequence[tuple[int, Mapping[int, str]]],
) -> Optional[_DetectedSheetLayout]:
    adjacent = _detect_adjacent_sides(rows)
    if adjacent is not None:
        return _advance_dual_header_subrow(rows, adjacent)
    section_layout = _detect_section_two_row_sides(rows)
    if section_layout is not None:
        return _advance_dual_header_subrow(rows, section_layout)
    return None


def _choose_multi_name_label(
    parsed_sheets: Sequence[tuple[str, Sequence[tuple[int, Mapping[int, str]]], _DetectedSheetLayout]],
    known_short_keys: set[str],
    primary_short_keys: Optional[set[str]] = None,
    strike_cells_by_sheet: Optional[Mapping[str, frozenset[tuple[int, int]]]] = None,
) -> dict[str, str]:
    """Select the device-name column key for sheets with multiple candidate name columns per side.

    Scores primary canonical `02-devices_config.csv` hostnames first per sheet so a physical
    rack-label column mapped in `04-device-aliases.csv` never ties or overrides the canonical
    hostname column, while still falling back to alias matches when a sheet uses only aliases.
    """
    multi_sheets = [
        (sheet_name, rows, layout)
        for sheet_name, rows, layout in parsed_sheets
        if len(layout.src_side.names) > 1 or len(layout.dst_side.names) > 1
    ]
    chosen_by_sheet: dict[str, str] = {}
    if not multi_sheets or not known_short_keys:
        for sheet_name, _rows, layout in parsed_sheets:
            if layout.detected_columns:
                default_col = layout.src_side.names[-1]
                chosen_by_sheet[sheet_name] = _name_header_key(layout.header_values.get(default_col, ""))
            else:
                chosen_by_sheet[sheet_name] = "legacy_fixed"
        return chosen_by_sheet

    prim_keys = primary_short_keys if primary_short_keys is not None else known_short_keys
    global_prim: Counter[str] = Counter()
    global_all: Counter[str] = Counter()
    per_sheet_prim: dict[str, Counter[str]] = {}
    per_sheet_all: dict[str, Counter[str]] = {}
    for sheet_name, rows, layout in multi_sheets:
        s_prim: Counter[str] = Counter()
        s_all: Counter[str] = Counter()
        sh_strikes = (strike_cells_by_sheet or {}).get(sheet_name, frozenset())
        for side in (layout.src_side, layout.dst_side):
            if len(side.names) <= 1:
                continue
            for col in side.names:
                key = _name_header_key(layout.header_values.get(col, ""))
                if not key:
                    continue
                p_matches = sum(
                    device_identity.short_key(vals.get(col, "")) in prim_keys
                    for rno, vals in rows
                    if rno > layout.header_row_1based
                    and (rno, col) not in sh_strikes
                    and (rno, side.port) not in sh_strikes
                )
                a_matches = sum(
                    device_identity.short_key(vals.get(col, "")) in known_short_keys
                    for rno, vals in rows
                    if rno > layout.header_row_1based
                    and (rno, col) not in sh_strikes
                    and (rno, side.port) not in sh_strikes
                )
                s_prim[key] += p_matches
                s_all[key] += a_matches
                global_prim[key] += p_matches
                global_all[key] += a_matches
        per_sheet_prim[sheet_name] = s_prim
        per_sheet_all[sheet_name] = s_all

    eff_global = global_prim if (global_prim and max(global_prim.values()) > 0) else global_all
    global_winners: list[str] = []
    if eff_global and max(eff_global.values()) > 0:
        best_global = max(eff_global.values())
        global_winners = sorted(k for k, v in eff_global.items() if v == best_global)

    for sheet_name, _rows, layout in parsed_sheets:
        if not layout.detected_columns:
            chosen_by_sheet[sheet_name] = "legacy_fixed"
            continue
        if len(layout.src_side.names) <= 1 and len(layout.dst_side.names) <= 1:
            chosen_by_sheet[sheet_name] = _name_header_key(
                layout.header_values.get(layout.src_side.names[-1], "")
            )
            continue
        sp = per_sheet_prim.get(sheet_name, Counter())
        sa = per_sheet_all.get(sheet_name, Counter())
        s_scores = sp if (sp and max(sp.values()) > 0) else sa
        if s_scores and max(s_scores.values()) > 0:
            best = max(s_scores.values())
            winners = sorted(k for k, v in s_scores.items() if v == best)
            if len(winners) > 1:
                raise ConversionError(
                    f"02-devices_config.csv names match several P2P columns equally in {sheet_name!r}: {winners}"
                )
            chosen_by_sheet[sheet_name] = winners[0]
        elif global_winners:
            if len(global_winners) > 1:
                raise ConversionError(
                    f"02-devices_config.csv names match several P2P columns equally: {global_winners}"
                )
            chosen_by_sheet[sheet_name] = global_winners[0]
        else:
            chosen_by_sheet[sheet_name] = _name_header_key(
                layout.header_values.get(layout.src_side.names[-1], "")
            )
    return chosen_by_sheet


def _side_name_column(side: _EndpointSide, header: Mapping[int, str], label: str) -> int:
    if label:
        for col in side.names:
            if _name_header_key(header.get(col, "")) == label:
                return col
    return side.names[-1]


# ── Port mapping, splitter inference, and CVT Server Profile helpers ─────────


def _parse_port_map_text(text: str) -> tuple[dict[tuple[str, str], str], OrderedDict[tuple[str, str], str]]:
    direct: dict[tuple[str, str], str] = {}
    switch: OrderedDict[tuple[str, str], str] = OrderedDict()
    section = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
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


def _load_port_map(
    port_map_bytes: Optional[bytes],
    port_map_path: Optional[Path],
) -> tuple[dict[tuple[str, str], str], OrderedDict[tuple[str, str], str]]:
    raw: Optional[bytes] = None
    if port_map_bytes is not None:
        raw = bytes(port_map_bytes)
        if port_map_path is not None and Path(port_map_path).is_file():
            disk_bytes = Path(port_map_path).read_bytes()
            if hashlib.sha256(raw).hexdigest() != hashlib.sha256(disk_bytes).hexdigest():
                raise ConversionError("port_map_bytes differs from port_map_path on disk")
    elif port_map_path is not None and Path(port_map_path).is_file():
        raw = Path(port_map_path).read_bytes()

    if raw is None:
        return {}, OrderedDict()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ConversionError(f"port mapping is not valid UTF-8: {exc}") from exc
    return _parse_port_map_text(text)


def _load_explicit_splitters(
    splitter_path: Optional[Path],
) -> tuple[dict[tuple[str, str], str], dict[str, str]]:
    exact: dict[tuple[str, str], str] = {}
    defaults: dict[str, str] = {}
    if splitter_path is None or not Path(splitter_path).is_file():
        return exact, defaults
    with Path(splitter_path).open(encoding="utf-8-sig", newline="") as stream:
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
            for dev_k in {device.casefold(), device_identity.short_key(device)}:
                if not dev_k:
                    continue
                if port == "*":
                    defaults[dev_k] = splitter
                else:
                    exact[(dev_k, port.casefold())] = splitter
    return exact, defaults


def _infer_splitter_profiles(
    endpoints: Iterable[tuple[str, str, str]],
    port_direct: Mapping[tuple[str, str], str],
    port_switch: Mapping[tuple[str, str], str],
    explicit_exact: Mapping[tuple[str, str], str],
    explicit_default: Mapping[str, str],
) -> tuple[dict[tuple[str, str], str], tuple[str, ...]]:
    """Infer breakout profiles (`1to2` / `1to4` / `1to8`) globally across switch ports."""
    grouped: dict[tuple[str, str], set[tuple[str, ...]]] = {}
    unsplit: set[tuple[str, str]] = set()
    display_names: dict[tuple[str, str], str] = {}
    dev_types: dict[tuple[str, str], str] = {}
    warnings: list[str] = []
    switch_types = {sec for sec, _pat in port_switch}

    for dev_name, raw_port, dev_type in endpoints:
        dtype_cf = dev_type.casefold()
        if dtype_cf not in switch_types or (dtype_cf, raw_port.casefold()) in port_direct:
            continue
        dev_cf = dev_name.casefold()
        skey = device_identity.short_key(dev_name)
        parts = [p.strip() for p in raw_port.split("/")]
        base = parts[0]
        if (
            (dev_cf, base.casefold()) in explicit_exact
            or (skey, base.casefold()) in explicit_exact
            or dev_cf in explicit_default
            or skey in explicit_default
        ):
            continue
        key = (dev_cf, base)
        display_names.setdefault(key, dev_name)
        dev_types[key] = dtype_cf
        if len(parts) == 1:
            unsplit.add(key)
        else:
            grouped.setdefault(key, set()).add(tuple(parts[1:]))

    profiles: dict[tuple[str, str], str] = {}
    for key, suffixes in sorted(
        grouped.items(),
        key=lambda item: (_natural_sort_parts(item[0][0]), _natural_sort_parts(item[0][1])),
    ):
        dev_disp, base = display_names[key], key[1]
        dtype_cf = dev_types[key]
        if key in unsplit:
            warnings.append(f"{dev_disp}:{base} 同时出现未拆分端口和拆分支路；保留原始端口名")
            continue
        depths = {len(sfx) for sfx in suffixes}
        if len(depths) != 1 or next(iter(depths)) not in {1, 2}:
            pretty = ", ".join("/".join(v) for v in sorted(suffixes))
            warnings.append(f"{dev_disp}:{base} 拆分编号层级冲突或不受支持：{pretty}；保留原始端口名")
            continue
        depth = next(iter(depths))
        try:
            numeric = [tuple(int(part) for part in sfx) for sfx in suffixes]
        except ValueError:
            pretty = ", ".join("/".join(v) for v in sorted(suffixes))
            warnings.append(f"{dev_disp}:{base} 包含非数字拆分编号：{pretty}；保留原始端口名")
            continue

        if depth == 1:
            splitter_type = "1to2"
            valid = all(1 <= v[0] <= 2 for v in numeric)
        else:
            valid = all(1 <= v[0] <= 2 and 1 <= v[1] <= 4 for v in numeric)
            splitter_type = "1to8" if any(v[1] > 2 for v in numeric) else "1to4"

        if not valid:
            pretty = ", ".join("/".join(v) for v in sorted(suffixes))
            warnings.append(f"{dev_disp}:{base} 拆分编号超出支持范围：{pretty}；保留原始端口名")
            continue

        profiles[key] = splitter_type
        unsupported = [
            f"{base}/{'/'.join(sfx)}"
            for sfx in sorted(suffixes)
            if (dtype_cf, f"{splitter_type}#/{'/'.join(sfx)}".casefold()) not in port_switch
        ]
        if unsupported:
            warnings.append(
                f"{dev_disp}:{base} 的 {splitter_type} 缺少端口映射：" + ", ".join(unsupported)
            )
    return profiles, tuple(warnings)


def _read_cvt_server_profiles(cvt_template_path: Optional[Path]) -> list[list[str]]:
    if cvt_template_path is None:
        return []
    _path, raw_bytes, _sha = _read_verified_xlsx_bytes(cvt_template_path)
    wb = openpyxl.load_workbook(BytesIO(raw_bytes), read_only=True, data_only=False)
    try:
        if set(wb.sheetnames) != set(_CVT_REQUIRED_COLUMNS):
            raise ConversionError(
                "CVT template requires Nodes, DC Floor Layout, Links and Server Profile"
            )
        ws = wb["Server Profile"]
        rows = list(ws.iter_rows(values_only=True))
        if not rows:
            raise ConversionError("missing Server Profile header in CVT template")
        header_map = {
            _clean_cell(val): idx
            for idx, val in enumerate(rows[0])
            if _clean_cell(val)
        }
        expected_fields = _CVT_REQUIRED_COLUMNS["Server Profile"]
        if len(header_map) != len(expected_fields) or set(header_map) != set(expected_fields):
            raise ConversionError("invalid CVT template header: Server Profile")
        profiles: list[list[str]] = []
        for r_vals in rows[1:]:
            if not r_vals or all(_clean_cell(v) == "" for v in r_vals):
                continue
            if any(isinstance(v, str) and v.strip().startswith("=") for v in r_vals if v is not None):
                raise ConversionError("CVT template cells must be literal values, not formulas")
            profiles.append([
                _clean_cell(r_vals[header_map[field]]) if header_map[field] < len(r_vals) else ""
                for field in expected_fields
            ])
    finally:
        wb.close()
    if not profiles:
        raise ConversionError("missing Server Profile rows in CVT template")
    return profiles


def _resolve_cvt_server_ib_ports(
    ib_host_ports: Mapping[tuple[str, str], set[str]],
    profile_rows: Sequence[Sequence[str]],
    *,
    strict: bool,
) -> tuple[dict[tuple[str, str], str], list[str]]:
    if not profile_rows or not ib_host_ports:
        return {}, []
    profiles: dict[str, dict[str, tuple[str, str]]] = defaultdict(dict)
    aliases_map: dict[str, dict[str, str]] = defaultdict(dict)
    spelling: dict[str, str] = {}
    diagnostics: list[str] = []

    for profile, physical, rdma, custom, nic, pci in profile_rows:
        if not all((profile, physical, rdma, nic, pci)) or not _PCI_ADDR_RE.fullmatch(pci):
            raise ConversionError("incomplete Server Profile row or invalid PCIAddress")
        if spelling.setdefault(profile.casefold(), profile) != profile:
            raise ConversionError(f"ambiguous Server Profile name: {profile}")
        mapping = profiles[profile]
        if physical.casefold() in mapping:
            raise ConversionError(f"duplicate physical port in profile {profile}: {physical}")
        mapping[physical.casefold()] = (physical, rdma)
        for alias in (physical, rdma, custom, nic):
            if alias and aliases_map[profile].setdefault(alias.casefold(), physical) != physical:
                raise ConversionError(f"ambiguous port alias in profile {profile}: {alias}")

    resolved: dict[tuple[str, str], str] = {}
    for (host_cf, profile), ports in sorted(ib_host_ports.items()):
        if profile not in profiles:
            if strict:
                raise ConversionError(f"missing server profile {profile} for {host_cf}")
            diagnostics.append(f"missing server profile {profile} for {host_cf}")
            continue
        expected = profiles[profile]
        alias_lookup = aliases_map[profile]

        if len(ports) != len(expected):
            msg = f"port count mismatch for {host_cf}/{profile}: {len(ports)} vs {len(expected)}"
            if strict:
                raise ConversionError(msg)
            diagnostics.append(msg)
            for port in ports:
                hit = alias_lookup.get(port.casefold())
                if hit is not None:
                    resolved[(host_cf, port)] = hit
            continue

        logical_ports = {pair[0] for pair in expected.values()}
        matched = {p for p in ports if p in logical_ports}
        for port in matched:
            resolved[(host_cf, port)] = port

        remaining_ports = set(ports - matched)
        remaining_targets = set(logical_ports - matched)
        alias_matched: set[str] = set()
        for port in sorted(remaining_ports, key=_natural_sort_parts):
            target = alias_lookup.get(port.casefold())
            if target is not None and target in remaining_targets:
                resolved[(host_cf, port)] = target
                alias_matched.add(port)
                remaining_targets.remove(target)
        remaining_ports -= alias_matched

        pending = sorted(remaining_ports, key=_natural_sort_parts)
        targets = sorted(remaining_targets, key=_natural_sort_parts)
        if any(
            _natural_sort_parts(a) == _natural_sort_parts(b)
            for group in (pending, targets)
            for a, b in zip(group, group[1:])
        ):
            raise ConversionError(f"ambiguous natural port order in {host_cf}/{profile}")
        for port, logical in zip(pending, targets):
            resolved[(host_cf, port)] = logical

    return resolved, diagnostics


def _protocol_from_device_type(device_type: str) -> str:
    val = device_type.casefold()
    if "nvl" in val:
        return "nvl"
    if "ib" in val:
        return "ib"
    if "eth" in val or "spx" in val or val in {"fw", "firewall"}:
        return "eth"
    return "unknown"


def _sheet_network_hint(sheet_name: str) -> Optional[str]:
    upper = sheet_name.strip().upper()
    if upper.startswith(_ETH_SHEET_PREFIXES):
        return "eth"
    if "NVL" in upper:
        return "nvl"
    if _CL_CS_RE.search(sheet_name):
        return "ib"
    return None


def _resolve_endpoint_port(
    *,
    raw_device: str,
    canonical_device: str,
    raw_port: str,
    device_type: str,
    protocol: str,
    port_direct: Mapping[tuple[str, str], str],
    port_switch: OrderedDict[tuple[str, str], str],
    explicit_exact: Mapping[tuple[str, str], str],
    explicit_default: Mapping[str, str],
    inferred_splitters: Mapping[tuple[str, str], str],
    server_ib_resolved: Mapping[tuple[str, str], str],
    has_explicit_splitter_file: bool,
) -> str:
    if protocol == "ib":
        for dev_k in (canonical_device.casefold(), raw_device.casefold()):
            if (dev_k, raw_port) in server_ib_resolved:
                return server_ib_resolved[(dev_k, raw_port)]

    dtype_cf = device_type.casefold()
    direct_key = (dtype_cf, raw_port.casefold())
    if direct_key in port_direct:
        return port_direct[direct_key]

    base_port, sep, suffix = raw_port.partition("/")
    base_cf = base_port.casefold()
    dev_keys = (
        canonical_device.casefold(),
        raw_device.casefold(),
        device_identity.short_key(canonical_device),
        device_identity.short_key(raw_device),
    )

    splitter: Optional[str] = None
    for dk in dev_keys:
        if dk and (dk, base_cf) in explicit_exact:
            splitter = explicit_exact[(dk, base_cf)]
            break
    if splitter is None:
        for dk in dev_keys:
            if dk and dk in explicit_default:
                splitter = explicit_default[dk]
                break
    if splitter is None:
        for dk in (canonical_device.casefold(), raw_device.casefold()):
            if (dk, base_port) in inferred_splitters:
                splitter = inferred_splitters[(dk, base_port)]
                break

    if splitter is None:
        if sep and not has_explicit_splitter_file:
            return raw_port
        splitter = "1to1"

    pattern = f"{splitter}#/{suffix}" if sep else f"{splitter}#"
    switch_key = (dtype_cf, pattern.casefold())
    if switch_key in port_switch:
        return port_switch[switch_key].replace("#", base_port)

    if has_explicit_splitter_file and protocol in {"ib", "nvl"}:
        wanted_suffix = f"/{suffix}".casefold() if sep else ""
        for (rule_type, rule_pattern), output in reversed(port_switch.items()):
            if rule_type != dtype_cf:
                continue
            rule_suffix = rule_pattern.split("#", 1)[1] if "#" in rule_pattern else ""
            if rule_suffix == wanted_suffix:
                return output.replace("#", base_port)

    return raw_port


# ── Unified workbook parser (`standardize_p2p_workbook` & CSV report writer) ─


def standardize_p2p_workbook(
    workbook_path: Path,
    *,
    sheet_scope: str = "all",     # "all" | "eth" (TAN/OOB) | "ib" (CL/CS)
    inventory_path: Optional[Path] = None,
    port_map_bytes: Optional[bytes] = None,
    port_map_path: Optional[Path] = None,
    splitter_path: Optional[Path] = None,
    cvt_template_path: Optional[Path] = None,
    devices_csv_path: Optional[Path] = None,
    aliases: Optional[DeviceAliasSnapshot] = None,
    legacy_columns: bool = False,
    expected_sha256: Optional[str] = None,
) -> P2PStandardizedModel:
    """Single workbook parser for both ETH DOT/AIR and IB CVT renderers.
    - F01 rule: ALWAYS run header detection first on every candidate sheet; ONLY when header detection fails and `sheet.strip().casefold() in AUXILIARY_SHEET_NAMES`, record `status='skipped_auxiliary'` and emit `INFO: 跳过辅助工作表 <sheet>（无 Source/Dest 链路表头）` to stderr. A `tan fabric` sheet WITH valid Source/Dest headers MUST be parsed!
    - Separate intentional empty tokens (`EMPTY`/`NA`/`N/A`/`-`) from blank/`#N/A` diagnostics; partial one-sided endpoints fail closed on ETH (`_classify_p2p_endpoint`) and count/warn per CVT contract.
    """
    scope = str(sheet_scope or "").strip().casefold()
    if scope not in {"all", "eth", "ib"}:
        raise ConversionError(f"unsupported sheet_scope: {sheet_scope!r}")

    path, raw_bytes, workbook_sha256 = _read_verified_xlsx_bytes(
        workbook_path, expected_sha256=expected_sha256
    )

    csv_candidates = _load_csv_device_candidates(devices_csv_path)
    known_short_keys: set[str] = {device_identity.short_key(h) for _n, h in csv_candidates}
    if aliases is not None:
        for canon in aliases.canonical_to_aliases:
            skey = device_identity.short_key(canon)
            if skey:
                known_short_keys.add(skey)
        for alias_tok in aliases.alias_to_canonical:
            skey = device_identity.short_key(alias_tok)
            if skey:
                known_short_keys.add(skey)

    location_payload, location_records = _extract_basicdata_from_bytes(
        path,
        raw_bytes,
        workbook_sha256,
        csv_candidates=csv_candidates,
        aliases=aliases,
    )

    inventory_sections: tuple[topology_rules.InventorySection, ...] = (
        topology_rules.load_inventory_sections(inventory_path)
        if inventory_path is not None and Path(inventory_path).is_file()
        else ()
    )
    port_direct, port_switch = _load_port_map(port_map_bytes, port_map_path)
    explicit_exact, explicit_default = _load_explicit_splitters(splitter_path)
    has_explicit_splitter_file = splitter_path is not None and Path(splitter_path).is_file()
    cvt_profiles = _read_cvt_server_profiles(cvt_template_path)

    diagnostics: list[str] = list(location_payload.get("diagnostics", []))  # type: ignore[arg-type]
    sheet_summaries_by_index: dict[int, SheetParseSummary] = {}
    parsed_sheet_entries: list[tuple[int, str, list[tuple[int, dict[int, str]]], _DetectedSheetLayout]] = []

    wb = openpyxl.load_workbook(BytesIO(raw_bytes), read_only=True, data_only=True)
    try:
        if scope == "eth" and not any(
            s.strip().upper().startswith(_ETH_SHEET_PREFIXES)
            and s.strip().casefold() not in METADATA_SHEET_NAMES
            and not is_intra_rack_sheet_name(s)
            for s in wb.sheetnames
        ):
            print("WARNING: no TAN/OOB sheets found in xlsx", file=sys.stderr)

        for idx, sheet_name in enumerate(wb.sheetnames):
            stripped_cf = sheet_name.strip().casefold()
            if is_intra_rack_sheet_name(sheet_name):
                sheet_summaries_by_index[idx] = SheetParseSummary(
                    sheet=sheet_name,
                    status="skipped_unmatched",
                    header_row=None,
                    selected_name_label="",
                    row_count=0,
                    confidence=0.0,
                    reason="reserved Intra-Rack worksheet",
                )
                continue
            if stripped_cf in METADATA_SHEET_NAMES:
                sheet_summaries_by_index[idx] = SheetParseSummary(
                    sheet=sheet_name,
                    status="skipped_unmatched",
                    header_row=None,
                    selected_name_label="",
                    row_count=0,
                    confidence=0.0,
                    reason="non-link metadata worksheet",
                )
                continue

            if scope == "eth" and not sheet_name.strip().upper().startswith(_ETH_SHEET_PREFIXES):
                sheet_summaries_by_index[idx] = SheetParseSummary(
                    sheet=sheet_name,
                    status="skipped_unmatched",
                    header_row=None,
                    selected_name_label="",
                    row_count=0,
                    confidence=0.0,
                    reason="sheet outside eth (TAN/OOB/SPX) scope",
                )
                continue

            if scope == "ib" and (sheet_name.strip().upper().startswith("SPX") or not _CL_CS_RE.search(sheet_name)):
                sheet_summaries_by_index[idx] = SheetParseSummary(
                    sheet=sheet_name,
                    status="skipped_unmatched",
                    header_row=None,
                    selected_name_label="",
                    row_count=0,
                    confidence=0.0,
                    reason="sheet outside ib (CL/CS) scope",
                )
                continue

            ws = wb[sheet_name]
            sheet_rows: list[tuple[int, dict[int, str]]] = []
            for row_number, raw_row in enumerate(ws.iter_rows(values_only=True), start=1):
                if not raw_row:
                    continue
                vals: dict[int, str] = {}
                for col_idx, cell_val in enumerate(raw_row):
                    cleaned = _clean_cell(cell_val)
                    if cleaned:
                        vals[col_idx] = cleaned
                if vals:
                    sheet_rows.append((row_number, vals))

            layout = _detect_sheet_layout(sheet_rows)
            if layout is None:
                if stripped_cf in AUXILIARY_SHEET_NAMES:
                    print(
                        f"INFO: 跳过辅助工作表 {sheet_name}（无 Source/Dest 链路表头）",
                        file=sys.stderr,
                    )
                    sheet_summaries_by_index[idx] = SheetParseSummary(
                        sheet=sheet_name,
                        status="skipped_auxiliary",
                        header_row=None,
                        selected_name_label="",
                        row_count=0,
                        confidence=0.0,
                        reason="auxiliary worksheet without Source/Dest link headers",
                    )
                    continue

                if legacy_columns and sheet_name.strip().upper().startswith(_ETH_SHEET_PREFIXES):
                    print(
                        f"  WARNING: --legacy-columns 使用固定列 {list(_FALLBACK_COLS)}（sheet: {sheet_name}）",
                        file=sys.stderr,
                    )
                    fallback_layout = _DetectedSheetLayout(
                        header_row_1based=2,
                        header_values={},
                        src_side=_EndpointSide((_FALLBACK_COLS[0],), _FALLBACK_COLS[1]),
                        dst_side=_EndpointSide((_FALLBACK_COLS[2],), _FALLBACK_COLS[3]),
                        detected_columns=False,
                    )
                    parsed_sheet_entries.append((idx, sheet_name, sheet_rows, fallback_layout))
                    continue

                if scope == "eth":
                    raise ConversionError(
                        f"sheet {sheet_name}: 表头自动检测失败；仅兼容旧工作簿时显式使用 --legacy-columns"
                    )

                reason = "could not find two name/port column pairs"
                print(f"WARNING: sheet {sheet_name!r} skipped: {reason}", file=sys.stderr)
                diagnostics.append(f"sheet {sheet_name!r} skipped ({reason})")
                sheet_summaries_by_index[idx] = SheetParseSummary(
                    sheet=sheet_name,
                    status="low_confidence",
                    header_row=None,
                    selected_name_label="",
                    row_count=0,
                    confidence=0.0,
                    reason=reason,
                )
                continue

            parsed_sheet_entries.append((idx, sheet_name, sheet_rows, layout))
    finally:
        wb.close()

    if scope == "ib" and not parsed_sheet_entries:
        raise ConversionError("no CL/CS sheet with two name/port header pairs was found")

    strike_cells_by_sheet = _extract_strikethrough_cells(raw_bytes)
    chosen_labels = _choose_multi_name_label(
        [(s_name, s_rows, s_layout) for _i, s_name, s_rows, s_layout in parsed_sheet_entries],
        known_short_keys,
        primary_short_keys={device_identity.short_key(h) for _n, h in csv_candidates},
        strike_cells_by_sheet=strike_cells_by_sheet,
    )

    # First pass over extracted rows: classify raw endpoints & match devices
    staged_rows: list[tuple[str, int, RawEndpoint, RawEndpoint, tuple[str, str, str, float], tuple[str, str, str, float], str, str, list[str]]] = []
    splitter_input_endpoints: list[tuple[str, str, str]] = []
    ib_host_ports: dict[tuple[str, str], set[str]] = defaultdict(set)

    for sheet_idx, sheet_name, sheet_rows, layout in parsed_sheet_entries:
        label = chosen_labels.get(sheet_name, "")
        if layout.detected_columns:
            src_name_col = _side_name_column(layout.src_side, layout.header_values, label)
            dst_name_col = _side_name_column(layout.dst_side, layout.header_values, label)
            src_floor_col, src_rack_col, src_unit_col = _location_columns(
                layout.header_values, layout.src_side.names[0]
            )
            dst_floor_col, dst_rack_col, dst_unit_col = _location_columns(
                layout.header_values, layout.dst_side.names[0]
            )
        else:
            src_name_col, dst_name_col = _FALLBACK_COLS[0], _FALLBACK_COLS[2]
            src_floor_col = src_rack_col = src_unit_col = None
            dst_floor_col = dst_rack_col = dst_unit_col = None

        src_port_col = layout.src_side.port
        dst_port_col = layout.dst_side.port
        net_hint = _sheet_network_hint(sheet_name)
        sheet_strike_cells = strike_cells_by_sheet.get(sheet_name, frozenset())

        sheet_row_count = 0
        skipped_strike_rows = 0
        sheet_conf_accum: list[float] = []

        for row_number, vals in sheet_rows:
            if row_number <= layout.header_row_1based:
                continue

            eff_src_name_col = src_name_col
            eff_dst_name_col = dst_name_col
            raw_s_dev = vals.get(src_name_col, "")
            raw_s_port = vals.get(src_port_col, "")
            raw_d_dev = vals.get(dst_name_col, "")
            raw_d_port = vals.get(dst_port_col, "")

            if layout.detected_columns:
                if classify_cell_token(raw_s_dev) != "real" and len(layout.src_side.names) > 1:
                    for alt_col in layout.src_side.names:
                        alt_val = vals.get(alt_col, "")
                        if classify_cell_token(alt_val) == "real":
                            raw_s_dev = alt_val
                            eff_src_name_col = alt_col
                            break
                if classify_cell_token(raw_d_dev) != "real" and len(layout.dst_side.names) > 1:
                    for alt_col in layout.dst_side.names:
                        alt_val = vals.get(alt_col, "")
                        if classify_cell_token(alt_val) == "real":
                            raw_d_dev = alt_val
                            eff_dst_name_col = alt_col
                            break

            if not any((raw_s_dev, raw_s_port, raw_d_dev, raw_d_port)):
                continue

            if sheet_strike_cells and any(
                (row_number, col_i) in sheet_strike_cells and bool(vals.get(col_i, ""))
                for col_i in (eff_src_name_col, src_port_col, eff_dst_name_col, dst_port_col)
            ):
                skipped_strike_rows += 1
                continue

            if not layout.detected_columns and not all((raw_s_dev, raw_s_port, raw_d_dev, raw_d_port)):
                continue

            if vals.get(1, "").casefold() == "#n/a" and not any(
                classify_cell_token(x) == "real" for x in (raw_s_dev, raw_s_port, raw_d_dev, raw_d_port)
            ):
                diagnostics.append(f"{sheet_name}!{row_number}: skipped #N/A formula row")
                continue

            src_raw, src_err = classify_raw_endpoint(
                raw_s_dev,
                raw_s_port,
                floor=vals.get(src_floor_col, "") if src_floor_col is not None else "",
                rack=vals.get(src_rack_col, "") if src_rack_col is not None else "",
                unit=vals.get(src_unit_col, "") if src_unit_col is not None else "",
            )
            dst_raw, dst_err = classify_raw_endpoint(
                raw_d_dev,
                raw_d_port,
                floor=vals.get(dst_floor_col, "") if dst_floor_col is not None else "",
                rack=vals.get(dst_rack_col, "") if dst_rack_col is not None else "",
                unit=vals.get(dst_unit_col, "") if dst_unit_col is not None else "",
            )

            if scope == "eth":
                row_text_cf = " ".join((raw_s_dev, raw_s_port, raw_d_dev, raw_d_port)).casefold()
                is_border_uplink_row = any(
                    kw in row_text_cf
                    for kw in ("border", "uplink", "wan", "isp", "customer", "external")
                )
                for side_label, ep_err, d_val, p_val in (
                    ("source", src_err, raw_s_dev, raw_s_port),
                    ("destination", dst_err, raw_d_dev, raw_d_port),
                ):
                    if ep_err and "partial endpoint" in ep_err:
                        if not is_border_uplink_row:
                            raise ConversionError(
                                f"{sheet_name} 第 {row_number} 行 {side_label} 端点只填写了一部分: "
                                f"device={d_val!r}, port={p_val!r}"
                            )
                if is_border_uplink_row:
                    if src_err and "partial endpoint" in src_err and dst_raw.state == "real":
                        diagnostics.append(f"{sheet_name}!{row_number} source: {src_err}")
                        src_raw = RawEndpoint("", "", "intentional_empty", src_raw.floor, src_raw.rack, src_raw.unit)
                        src_err = None
                    if dst_err and "partial endpoint" in dst_err and src_raw.state == "real":
                        diagnostics.append(f"{sheet_name}!{row_number} destination: {dst_err}")
                        dst_raw = RawEndpoint("", "", "intentional_empty", dst_raw.floor, dst_raw.rack, dst_raw.unit)
                        dst_err = None

            if src_raw.state != "real" and dst_raw.state != "real":
                for ep_err in (src_err, dst_err):
                    if ep_err:
                        diagnostics.append(f"{sheet_name}!{row_number}: {ep_err}")
                continue

            row_diags: list[str] = []
            if src_err:
                msg = f"{sheet_name}!{row_number} source: {src_err}"
                row_diags.append(msg)
                diagnostics.append(msg)
            if dst_err:
                msg = f"{sheet_name}!{row_number} destination: {dst_err}"
                row_diags.append(msg)
                diagnostics.append(msg)

            if src_raw.state == "real":
                s_canon, s_net, s_method, s_conf, s_diag = match_endpoint_device(
                    src_raw.raw_device,
                    csv_candidates=csv_candidates,
                    aliases=aliases,
                    preferred_network=net_hint,
                )
                if s_diag:
                    row_diags.append(f"{sheet_name}!{row_number} source: {s_diag}")
                    diagnostics.append(f"{sheet_name}!{row_number} source: {s_diag}")
                s_dtype = (
                    topology_rules.resolve_inventory_device_type(s_canon, inventory_sections)
                    if inventory_sections
                    else "unknown"
                )
                if s_dtype == "unknown" and inventory_sections and s_canon != src_raw.raw_device:
                    s_dtype = topology_rules.resolve_inventory_device_type(
                        src_raw.raw_device, inventory_sections
                    )
                splitter_input_endpoints.append((s_canon, src_raw.raw_port, s_dtype))
                if s_canon != src_raw.raw_device:
                    splitter_input_endpoints.append((src_raw.raw_device, src_raw.raw_port, s_dtype))
                sheet_conf_accum.append(s_conf if csv_candidates or aliases else 1.0)
            else:
                s_canon, s_net, s_method, s_conf = (
                    "",
                    "unknown",
                    "empty",
                    1.0 if src_raw.state == "intentional_empty" else 0.0,
                )
                s_dtype = "unknown"

            if dst_raw.state == "real":
                d_canon, d_net, d_method, d_conf, d_diag = match_endpoint_device(
                    dst_raw.raw_device,
                    csv_candidates=csv_candidates,
                    aliases=aliases,
                    preferred_network=net_hint,
                )
                if d_diag:
                    row_diags.append(f"{sheet_name}!{row_number} destination: {d_diag}")
                    diagnostics.append(f"{sheet_name}!{row_number} destination: {d_diag}")
                d_dtype = (
                    topology_rules.resolve_inventory_device_type(d_canon, inventory_sections)
                    if inventory_sections
                    else "unknown"
                )
                if d_dtype == "unknown" and inventory_sections and d_canon != dst_raw.raw_device:
                    d_dtype = topology_rules.resolve_inventory_device_type(
                        dst_raw.raw_device, inventory_sections
                    )
                splitter_input_endpoints.append((d_canon, dst_raw.raw_port, d_dtype))
                if d_canon != dst_raw.raw_device:
                    splitter_input_endpoints.append((dst_raw.raw_device, dst_raw.raw_port, d_dtype))
                sheet_conf_accum.append(d_conf if csv_candidates or aliases else 1.0)
            else:
                d_canon, d_net, d_method, d_conf = (
                    "",
                    "unknown",
                    "empty",
                    1.0 if dst_raw.state == "intentional_empty" else 0.0,
                )
                d_dtype = "unknown"

            # Determine row protocol for Server Profile registration
            proto = _protocol_from_device_type(s_dtype)
            if proto == "unknown":
                proto = _protocol_from_device_type(d_dtype)
            if proto == "unknown" and not inventory_sections:
                if s_net in {"eth", "ib", "nvl"}:
                    proto = s_net
                elif d_net in {"eth", "ib", "nvl"}:
                    proto = d_net
                elif net_hint in {"eth", "ib", "nvl"}:
                    proto = net_hint
            elif (
                proto == "unknown"
                and net_hint == "eth"
                and (s_dtype != "unknown" or src_raw.state != "real")
                and (d_dtype != "unknown" or dst_raw.state != "real")
            ):
                proto = "eth"

            if proto == "ib" and src_raw.state == "real" and dst_raw.state == "real":
                for canon_dev, raw_ep, dtype in (
                    (s_canon, src_raw, s_dtype),
                    (d_canon, dst_raw, d_dtype),
                ):
                    prof = _SERVER_PROFILE_BY_DEVICE_TYPE.get(dtype.casefold(), "")
                    if prof:
                        ib_host_ports[(canon_dev.casefold(), prof)].add(raw_ep.raw_port)

            staged_rows.append((
                sheet_name,
                row_number,
                src_raw,
                dst_raw,
                (s_canon, s_net, s_method, s_conf),
                (d_canon, d_net, d_method, d_conf),
                s_dtype,
                d_dtype,
                row_diags,
            ))
            sheet_row_count += 1

        if skipped_strike_rows > 0:
            strike_msg = (
                f"[P2P-STRIKE] Skipped {skipped_strike_rows} strikethrough decommissioned row(s) "
                f"in '{sheet_name}'"
            )
            diagnostics.append(strike_msg)
            print(strike_msg, file=sys.stderr)

        if not layout.detected_columns:
            sheet_conf = 0.5
        elif sheet_conf_accum:
            sheet_conf = round(sum(sheet_conf_accum) / len(sheet_conf_accum), 4)
        else:
            sheet_conf = 1.0

        sheet_summaries_by_index[sheet_idx] = SheetParseSummary(
            sheet=sheet_name,
            status="parsed",
            header_row=layout.header_row_1based,
            selected_name_label=label,
            row_count=sheet_row_count,
            confidence=sheet_conf,
            reason="" if layout.detected_columns else "parsed via --legacy-columns fixed indices",
        )

    inferred_splitters, splitter_warnings = _infer_splitter_profiles(
        splitter_input_endpoints,
        port_direct,
        port_switch,
        explicit_exact,
        explicit_default,
    )
    server_ib_resolved, cvt_diags = _resolve_cvt_server_ib_ports(
        ib_host_ports, cvt_profiles, strict=(scope == "ib")
    )
    diagnostics.extend(cvt_diags)

    links: list[StandardizedLinkRow] = []
    unknown_devs_mut: set[str] = set()
    unchecked_wires: set[frozenset[tuple[str, str]]] = set()

    for (
        sheet_name,
        row_number,
        src_raw,
        dst_raw,
        (s_canon, s_net, s_method, s_conf),
        (d_canon, d_net, d_method, d_conf),
        s_dtype,
        d_dtype,
        row_diags,
    ) in staged_rows:
        net_hint = _sheet_network_hint(sheet_name)
        proto = _protocol_from_device_type(s_dtype)
        if proto == "unknown":
            proto = _protocol_from_device_type(d_dtype)
        if proto == "unknown" and not inventory_sections:
            if s_net in {"eth", "ib", "nvl"}:
                proto = s_net
            elif d_net in {"eth", "ib", "nvl"}:
                proto = d_net
            elif net_hint in {"eth", "ib", "nvl"}:
                proto = net_hint
        elif (
            proto == "unknown"
            and net_hint == "eth"
            and (s_dtype != "unknown" or src_raw.state != "real")
            and (d_dtype != "unknown" or dst_raw.state != "real")
        ):
            proto = "eth"

        def _endpoint_net(ep_state: str, matched_net: str, dtype: str) -> str:
            if ep_state != "real":
                return "unknown"
            if matched_net in {"eth", "ib", "nvl"}:
                return matched_net
            from_dtype = _protocol_from_device_type(dtype)
            if from_dtype in {"eth", "ib", "nvl"}:
                return from_dtype
            if proto in {"eth", "ib", "nvl"} and dtype != "unknown":
                return proto
            return "unknown"

        src_final_net = _endpoint_net(src_raw.state, s_net, s_dtype)
        dst_final_net = _endpoint_net(dst_raw.state, d_net, d_dtype)

        if src_raw.state == "real":
            src_resolved_port = _resolve_endpoint_port(
                raw_device=src_raw.raw_device,
                canonical_device=s_canon,
                raw_port=src_raw.raw_port,
                device_type=s_dtype,
                protocol=proto,
                port_direct=port_direct,
                port_switch=port_switch,
                explicit_exact=explicit_exact,
                explicit_default=explicit_default,
                inferred_splitters=inferred_splitters,
                server_ib_resolved=server_ib_resolved,
                has_explicit_splitter_file=has_explicit_splitter_file,
            )
            src_ep = StandardizedEndpoint(
                raw_device=src_raw.raw_device,
                raw_port=src_raw.raw_port,
                canonical_device=s_canon,
                network=src_final_net,
                short_key=device_identity.short_key(s_canon),
                device_type=s_dtype,
                resolved_port=src_resolved_port,
                match_method=s_method,
                confidence=s_conf,
            )
        else:
            src_ep = StandardizedEndpoint(
                raw_device=src_raw.raw_device,
                raw_port=src_raw.raw_port,
                canonical_device="",
                network="unknown",
                short_key="",
                device_type="unknown",
                resolved_port="",
                match_method="empty",
                confidence=s_conf,
            )

        if dst_raw.state == "real":
            dst_resolved_port = _resolve_endpoint_port(
                raw_device=dst_raw.raw_device,
                canonical_device=d_canon,
                raw_port=dst_raw.raw_port,
                device_type=d_dtype,
                protocol=proto,
                port_direct=port_direct,
                port_switch=port_switch,
                explicit_exact=explicit_exact,
                explicit_default=explicit_default,
                inferred_splitters=inferred_splitters,
                server_ib_resolved=server_ib_resolved,
                has_explicit_splitter_file=has_explicit_splitter_file,
            )
            dst_ep = StandardizedEndpoint(
                raw_device=dst_raw.raw_device,
                raw_port=dst_raw.raw_port,
                canonical_device=d_canon,
                network=dst_final_net,
                short_key=device_identity.short_key(d_canon),
                device_type=d_dtype,
                resolved_port=dst_resolved_port,
                match_method=d_method,
                confidence=d_conf,
            )
        else:
            dst_ep = StandardizedEndpoint(
                raw_device=dst_raw.raw_device,
                raw_port=dst_raw.raw_port,
                canonical_device="",
                network="unknown",
                short_key="",
                device_type="unknown",
                resolved_port="",
                match_method="empty",
                confidence=d_conf,
            )

        is_two_sided = src_raw.state == "real" and dst_raw.state == "real"

        if inventory_sections:
            if src_raw.state == "real" and src_ep.device_type == "unknown":
                unknown_devs_mut.add(src_raw.raw_device)
            if dst_raw.state == "real" and dst_ep.device_type == "unknown":
                unknown_devs_mut.add(dst_raw.raw_device)
            if is_two_sided and (src_ep.device_type == "unknown" or dst_ep.device_type == "unknown"):
                wire_key = frozenset({
                    (src_ep.short_key or src_raw.raw_device.casefold(), src_raw.raw_port.casefold()),
                    (dst_ep.short_key or dst_raw.raw_device.casefold(), dst_raw.raw_port.casefold()),
                })
                unchecked_wires.add(wire_key)

        links.append(
            StandardizedLinkRow(
                sheet=sheet_name,
                row=row_number,
                protocol=proto,
                src_raw=src_raw,
                dst_raw=dst_raw,
                src=src_ep,
                dst=dst_ep,
                is_two_sided_physical=is_two_sided,
                diagnostics=tuple(row_diags),
            )
        )

    ordered_summaries = tuple(
        sheet_summaries_by_index[i] for i in sorted(sheet_summaries_by_index)
    )

    return P2PStandardizedModel(
        workbook_path=path,
        workbook_sha256=workbook_sha256,
        sheets=ordered_summaries,
        links=tuple(links),
        splitter_profiles=MappingProxyType(dict(inferred_splitters)),
        splitter_warnings=splitter_warnings,
        unknown_devices=frozenset(unknown_devs_mut),
        unchecked_link_count=len(unchecked_wires),
        locations=location_records,
        location_payload=MappingProxyType(dict(location_payload)),
        diagnostics=tuple(diagnostics),
    )


def write_all_links_report_csv(model: P2PStandardizedModel, output_path: Path) -> None:
    """Write human-readable `<p2p_stem>-all-links.csv` only; ZERO production scripts may read this file!"""
    import io as _io

    buf = _io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(ALL_LINKS_CSV_HEADERS)
    for row in model.links:
        writer.writerow([
            row.sheet,
            row.row,
            row.protocol,
            "true" if row.is_two_sided_physical else "false",
            row.src_raw.raw_device,
            row.src_raw.raw_port,
            row.src_raw.state,
            row.src.canonical_device,
            row.src.network,
            row.src.short_key,
            row.src.device_type,
            row.src.resolved_port,
            row.src.match_method,
            f"{row.src.confidence:.2f}",
            row.dst_raw.raw_device,
            row.dst_raw.raw_port,
            row.dst_raw.state,
            row.dst.canonical_device,
            row.dst.network,
            row.dst.short_key,
            row.dst.device_type,
            row.dst.resolved_port,
            row.dst.match_method,
            f"{row.dst.confidence:.2f}",
            "; ".join(row.diagnostics),
        ])
    _atomic_write_regular_bytes(Path(output_path), buf.getvalue().encode("utf-8"), mode=0o644)


# ── `P11 Intra-Rack`: wildcard capture/substitution, explicit override & OOB resolver ─


_VALID_TEMPLATE_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_STAR_NAMED_TOKEN_RE = re.compile(r"^\*([A-Za-z][A-Za-z0-9_]*)\*")
_EXPLICIT_RACK_SEG_RE = re.compile(r"^r(?:ack)?[0-9]+[a-z]?$", re.IGNORECASE)
_LOCATION_HIERARCHY_SEG_RE = re.compile(r"^(?:dh|hall|pod|su|row)[0-9]+[a-z]?$", re.IGNORECASE)


def is_intra_rack_sheet_name(sheet_name: object) -> bool:
    """Return True when `sheet_name` designates the reserved `Intra-Rack` worksheet."""
    normalized = re.sub(r"[\s_-]+", "-", _clean_cell(sheet_name)).strip("-").casefold()
    return normalized == "intra-rack"


@dataclass(frozen=True)
class _ParsedIntraRackTemplate:
    raw: str
    tokens: tuple[tuple[str, str], ...]
    is_wildcard: bool
    pos_count: int
    named_tokens: tuple[str, ...]
    named_set: frozenset[str]
    canonical_signature: str
    has_dot_in_literals: bool


def _parse_intra_rack_template(raw_pattern: str, *, context: str) -> _ParsedIntraRackTemplate:
    pattern = _clean_cell(raw_pattern)
    if not pattern or classify_cell_token(pattern) != "real":
        raise ConversionError(f"{context}: empty or placeholder Intra-Rack endpoint {raw_pattern!r}")
    if any(ch.isspace() for ch in pattern):
        raise ConversionError(f"{context}: whitespace is not allowed in Intra-Rack endpoint {pattern!r}")

    tokens: list[tuple[str, str]] = []
    pos_count = 0
    named_list: list[str] = []
    idx = 0
    length = len(pattern)

    while idx < length:
        ch = pattern[idx]
        if ch == "{":
            close = pattern.find("}", idx + 1)
            if close < 0:
                raise ConversionError(f"{context}: unbalanced '{{' in Intra-Rack template {pattern!r}")
            ident = pattern[idx + 1 : close]
            if not _VALID_TEMPLATE_IDENT_RE.fullmatch(ident):
                raise ConversionError(
                    f"{context}: invalid named wildcard {{{ident}}} in Intra-Rack template {pattern!r}"
                )
            norm_ident = ident.casefold()
            tokens.append(("named", norm_ident))
            if norm_ident not in named_list:
                named_list.append(norm_ident)
            idx = close + 1
        elif ch == "}":
            raise ConversionError(f"{context}: unbalanced '}}' in Intra-Rack template {pattern!r}")
        elif ch == "*":
            if idx + 1 < length and pattern[idx + 1] == "*":
                raise ConversionError(
                    f"{context}: adjacent '**' wildcards are ambiguous in Intra-Rack template {pattern!r}"
                )
            star_match = _STAR_NAMED_TOKEN_RE.match(pattern[idx:])
            if star_match is not None and star_match.group(1).casefold() in NAMED_LOCATION_WILDCARD_TOKENS:
                end_idx = idx + star_match.end()
                if end_idx < length and pattern[end_idx] == "*":
                    raise ConversionError(
                        f"{context}: adjacent '**' wildcards are ambiguous in Intra-Rack template {pattern!r}"
                    )
                norm_ident = star_match.group(1).casefold()
                tokens.append(("named", norm_ident))
                if norm_ident not in named_list:
                    named_list.append(norm_ident)
                idx = end_idx
            else:
                tokens.append(("pos", str(pos_count)))
                pos_count += 1
                idx += 1
        else:
            start = idx
            while idx < length and pattern[idx] not in "*{}":
                idx += 1
            tokens.append(("lit", pattern[start:idx]))

    for left_tok, right_tok in zip(tokens, tokens[1:]):
        if left_tok[0] != "lit" and right_tok[0] != "lit":
            raise ConversionError(
                f"{context}: adjacent wildcards without literal delimiter in Intra-Rack template {pattern!r}"
            )

    is_wildcard = any(kind != "lit" for kind, _val in tokens)
    if is_wildcard and not any(
        ch.isalnum() for kind, val in tokens if kind == "lit" for ch in val
    ):
        raise ConversionError(
            f"{context}: Intra-Rack wildcard template {pattern!r} lacks a fixed device-role anchor"
        )

    sig_parts: list[str] = []
    has_dot = False
    for kind, val in tokens:
        if kind == "lit":
            sig_parts.append(val.casefold())
            if "." in val:
                has_dot = True
        elif kind == "pos":
            sig_parts.append("*")
        else:
            sig_parts.append(f"{{{val}}}")

    return _ParsedIntraRackTemplate(
        raw=pattern,
        tokens=tuple(tokens),
        is_wildcard=is_wildcard,
        pos_count=pos_count,
        named_tokens=tuple(named_list),
        named_set=frozenset(named_list),
        canonical_signature="".join(sig_parts),
        has_dot_in_literals=has_dot,
    )


def _render_intra_rack_template(
    tpl: _ParsedIntraRackTemplate,
    pos_caps: Mapping[int, str],
    named_caps: Mapping[str, str],
) -> str:
    parts: list[str] = []
    for kind, val in tpl.tokens:
        if kind == "lit":
            parts.append(val)
        elif kind == "pos":
            parts.append(pos_caps[int(val)])
        else:
            parts.append(named_caps[val])
    return "".join(parts)


def _valid_wildcard_fragment(
    fragment: str,
    *,
    kind: str,
    token_name: str,
    at_start: bool,
    at_end: bool,
    prev_ends_hyphen: bool,
    next_starts_hyphen: bool,
    allow_dots: bool,
) -> bool:
    if not fragment or "--" in fragment:
        return False
    if not any(ch.isalnum() for ch in fragment):
        return False
    for ch in fragment:
        if ch.isalnum() or ch in "_-":
            continue
        if allow_dots and ch == ".":
            continue
        return False
    if (at_start or prev_ends_hyphen) and fragment.startswith("-"):
        return False
    if (at_end or next_starts_hyphen) and fragment.endswith("-"):
        return False
    if kind == "named" and token_name in _SINGLE_SEGMENT_WILDCARD_TOKENS:
        if "-" in fragment or "." in fragment:
            return False
    return True


def _derive_template_rack_id(
    target_label: str,
    spans: Sequence[tuple[int, int, str, str]],
    row_rack: str,
) -> str:
    if row_rack:
        return row_rack.strip().casefold()
    base_label = target_label.split(".", 1)[0]
    seg_bounds: list[tuple[int, int, str]] = []
    cursor = 0
    for seg in base_label.split("-"):
        end = cursor + len(seg)
        if seg:
            seg_bounds.append((cursor, end, seg.casefold()))
        cursor = end + 1

    if not seg_bounds:
        return ""

    touched_indices: list[int] = []
    for seg_idx, (s_lo, s_hi, _seg_cf) in enumerate(seg_bounds):
        for w_lo, w_hi, _kind, _val in spans:
            ov_lo = max(s_lo, w_lo)
            ov_hi = min(s_hi, w_hi)
            if ov_lo < ov_hi and any(ch.isalnum() for ch in base_label[ov_lo:ov_hi]):
                touched_indices.append(seg_idx)
                break

    if not touched_indices:
        return ""

    first_touched = touched_indices[0]
    prefix_locs = [
        seg_bounds[idx][2]
        for idx in range(first_touched)
        if _LOCATION_HIERARCHY_SEG_RE.fullmatch(seg_bounds[idx][2])
    ]
    touched_segs = [seg_bounds[idx][2] for idx in touched_indices]
    return "-".join([*prefix_locs, *touched_segs])


def _derive_explicit_rack_id(device_name: str, row_rack: str) -> str:
    if row_rack:
        return row_rack.strip().casefold()
    skey = device_identity.short_key(device_name)
    if not skey:
        return ""
    segs = [seg for seg in skey.split("-") if seg]
    rack_positions = [idx for idx, seg in enumerate(segs) if _EXPLICIT_RACK_SEG_RE.fullmatch(seg)]
    if len(rack_positions) != 1:
        return ""
    r_idx = rack_positions[0]
    loc_parts = [seg for seg in segs[:r_idx] if _LOCATION_HIERARCHY_SEG_RE.fullmatch(seg)]
    loc_parts.append(segs[r_idx])
    return "-".join(loc_parts)


def _enumerate_template_matches(
    tpl: _ParsedIntraRackTemplate,
    candidate_name: str,
) -> tuple[str, list[tuple[dict[int, str], dict[str, str], tuple[tuple[int, int, str, str], ...]]]]:
    cleaned = _clean_cell(candidate_name).rstrip(".")
    if not cleaned:
        return "", []
    target = cleaned if tpl.has_dot_in_literals else cleaned.split(".", 1)[0]
    target_cf = target.casefold()
    n_tokens = len(tpl.tokens)
    t_len = len(target)
    matches: list[tuple[dict[int, str], dict[str, str], tuple[tuple[int, int, str, str], ...]]] = []

    def _search(
        tok_idx: int,
        pos_in_str: int,
        pos_caps: dict[int, str],
        named_caps: dict[str, str],
        spans: list[tuple[int, int, str, str]],
    ) -> None:
        if len(matches) > 4:
            return
        if tok_idx == n_tokens:
            if pos_in_str == t_len:
                matches.append((dict(pos_caps), dict(named_caps), tuple(spans)))
            return

        kind, val = tpl.tokens[tok_idx]
        if kind == "lit":
            if target_cf.startswith(val.casefold(), pos_in_str):
                _search(tok_idx + 1, pos_in_str + len(val), pos_caps, named_caps, spans)
            return

        prev_ends_hyphen = (
            tok_idx > 0
            and tpl.tokens[tok_idx - 1][0] == "lit"
            and tpl.tokens[tok_idx - 1][1].endswith("-")
        )
        next_starts_hyphen = (
            tok_idx + 1 < n_tokens
            and tpl.tokens[tok_idx + 1][0] == "lit"
            and tpl.tokens[tok_idx + 1][1].startswith("-")
        )

        if kind == "named" and val in named_caps:
            prev_val = named_caps[val]
            if target_cf.startswith(prev_val.casefold(), pos_in_str):
                end_pos = pos_in_str + len(prev_val)
                _search(
                    tok_idx + 1,
                    end_pos,
                    pos_caps,
                    named_caps,
                    [*spans, (pos_in_str, end_pos, kind, val)],
                )
            return

        candidate_ends: list[int] = []
        if tok_idx == n_tokens - 1:
            if pos_in_str < t_len:
                candidate_ends.append(t_len)
        else:
            next_lit_cf = tpl.tokens[tok_idx + 1][1].casefold()
            search_from = pos_in_str + 1
            while search_from <= t_len - len(next_lit_cf):
                found = target_cf.find(next_lit_cf, search_from)
                if found < 0:
                    break
                candidate_ends.append(found)
                search_from = found + 1

        for end_pos in candidate_ends:
            frag = target[pos_in_str:end_pos]
            if not _valid_wildcard_fragment(
                frag,
                kind=kind,
                token_name=val,
                at_start=(pos_in_str == 0),
                at_end=(end_pos == t_len),
                prev_ends_hyphen=prev_ends_hyphen,
                next_starts_hyphen=next_starts_hyphen,
                allow_dots=tpl.has_dot_in_literals,
            ):
                continue
            next_pos = dict(pos_caps)
            next_named = dict(named_caps)
            if kind == "pos":
                next_pos[int(val)] = frag
            else:
                next_named[val] = frag
            _search(
                tok_idx + 1,
                end_pos,
                next_pos,
                next_named,
                [*spans, (pos_in_str, end_pos, kind, val)],
            )

    _search(0, 0, {}, {}, [])
    return target, matches


def _match_and_substitute_intra_rack_pair(
    src_tpl: _ParsedIntraRackTemplate,
    dst_tpl: _ParsedIntraRackTemplate,
    candidate_name: str,
    *,
    row_rack: str = "",
    context: str = "",
) -> Optional[tuple[str, str, dict[str, str]]]:
    target, matches = _enumerate_template_matches(src_tpl, candidate_name)
    if not matches:
        return None

    outcomes: dict[tuple[str, str], tuple[str, str, dict[str, str]]] = {}
    for pos_caps, named_caps, spans in matches:
        rendered_peer = _render_intra_rack_template(dst_tpl, pos_caps, named_caps)
        rack_id = _derive_template_rack_id(target, spans, row_rack)
        cap_map: dict[str, str] = {f"*{idx}": frag for idx, frag in sorted(pos_caps.items())}
        for k, frag in sorted(named_caps.items()):
            cap_map[k] = frag
        outcomes[(rendered_peer.casefold(), rack_id)] = (rendered_peer, rack_id, cap_map)

    if len(outcomes) > 1:
        raise ConversionError(
            f"{context or 'Intra-Rack'}: ambiguous wildcard capture for device {candidate_name!r} "
            f"against {src_tpl.raw!r} <-> {dst_tpl.raw!r}"
        )
    return next(iter(outcomes.values()))


def _instantiate_template_probes(tpl: _ParsedIntraRackTemplate) -> tuple[str, ...]:
    variants = (
        ("pod01", "01"),
        ("pod01-r01", "01"),
        ("r01", "r01"),
        ("dh1-pod01-r01", "01"),
    )
    probes: list[str] = []
    for pos_sample, rack_sample in variants:
        parts: list[str] = []
        for idx, (kind, val) in enumerate(tpl.tokens):
            if kind == "lit":
                parts.append(val)
            elif kind == "pos":
                prev_lit = tpl.tokens[idx - 1][1].casefold() if idx > 0 and tpl.tokens[idx - 1][0] == "lit" else ""
                if prev_lit.endswith("-r") or prev_lit == "r":
                    parts.append("01")
                else:
                    parts.append(pos_sample if idx <= 1 else f"seg{idx}")
            else:
                if val == "rack":
                    prev_lit = tpl.tokens[idx - 1][1].casefold() if idx > 0 and tpl.tokens[idx - 1][0] == "lit" else ""
                    parts.append("01" if prev_lit.endswith("r") else rack_sample)
                elif val in {"pod", "su"}:
                    parts.append("pod01")
                elif val == "row":
                    parts.append("row01")
                else:
                    parts.append(f"{val}01")
        probe = "".join(parts)
        if probe not in probes:
            probes.append(probe)
    return tuple(probes)


def _templates_can_overlap(
    tpl_a: _ParsedIntraRackTemplate,
    tpl_b: _ParsedIntraRackTemplate,
) -> bool:
    if tpl_a.canonical_signature == tpl_b.canonical_signature:
        return True
    probes: list[str] = [
        *_instantiate_template_probes(tpl_a),
        *_instantiate_template_probes(tpl_b),
    ]
    lead_a = tpl_a.tokens[0][1] if tpl_a.tokens and tpl_a.tokens[0][0] == "lit" else ""
    lead_b = tpl_b.tokens[0][1] if tpl_b.tokens and tpl_b.tokens[0][0] == "lit" else ""
    tail_a = tpl_a.tokens[-1][1] if tpl_a.tokens and tpl_a.tokens[-1][0] == "lit" else ""
    tail_b = tpl_b.tokens[-1][1] if tpl_b.tokens and tpl_b.tokens[-1][0] == "lit" else ""
    longer_lead = lead_a if len(lead_a) >= len(lead_b) else lead_b
    longer_tail = tail_a if len(tail_a) >= len(tail_b) else tail_b
    for mid in ("pod01-r01", "r01", "01"):
        cand = f"{longer_lead}{mid}{longer_tail}".replace("--", "-")
        if cand and cand not in probes:
            probes.append(cand)

    for probe in probes:
        _, hits_a = _enumerate_template_matches(tpl_a, probe)
        if not hits_a:
            continue
        _, hits_b = _enumerate_template_matches(tpl_b, probe)
        if hits_b:
            return True
    return False


def _default_tor_port_key(raw_port: str) -> str:
    cleaned = _clean_cell(raw_port)
    return f"swp{cleaned}" if cleaned.isdigit() else cleaned.casefold()


def _normalize_management_port_set(
    management_ports: Optional[Iterable[str]],
) -> Optional[frozenset[str]]:
    if management_ports is None:
        return None
    normalized = frozenset(_clean_cell(p).casefold() for p in management_ports if _clean_cell(p))
    return normalized


@dataclass(frozen=True)
class _CompiledIntraRackRule:
    public: IntraRackRule
    src_tpl: _ParsedIntraRackTemplate
    dst_tpl: _ParsedIntraRackTemplate


def _choose_intra_rack_name_label(
    sheet_name: str,
    sheet_rows: Sequence[tuple[int, Mapping[int, str]]],
    layout: _DetectedSheetLayout,
    known_short_keys: set[str],
) -> str:
    if len(layout.src_side.names) <= 1 and len(layout.dst_side.names) <= 1:
        return _name_header_key(layout.header_values.get(layout.src_side.names[-1], ""))
    if not known_short_keys:
        return _name_header_key(layout.header_values.get(layout.src_side.names[-1], ""))

    scores: Counter[str] = Counter()
    for side in (layout.src_side, layout.dst_side):
        if len(side.names) <= 1:
            continue
        for col in side.names:
            key = _name_header_key(layout.header_values.get(col, ""))
            if not key:
                continue
            col_hits = 0
            for rno, vals in sheet_rows:
                if rno <= layout.header_row_1based:
                    continue
                cell_text = vals.get(col, "")
                if classify_cell_token(cell_text) != "real":
                    continue
                if any(ch in cell_text for ch in "*{}"):
                    try:
                        tpl = _parse_intra_rack_template(cell_text, context=f"{sheet_name}!{rno}")
                    except ConversionError:
                        continue
                    if any(_enumerate_template_matches(tpl, sk)[1] for sk in known_short_keys):
                        col_hits += 1
                elif device_identity.short_key(cell_text) in known_short_keys:
                    col_hits += 1
            scores[key] += col_hits

    if scores and max(scores.values()) > 0:
        best = max(scores.values())
        winners = sorted(k for k, v in scores.items() if v == best)
        if len(winners) > 1:
            raise ConversionError(
                f"02-devices_config.csv names match several Intra-Rack columns equally in {sheet_name!r}: {winners}"
            )
        return winners[0]
    return _name_header_key(layout.header_values.get(layout.src_side.names[-1], ""))


def _resolve_explicit_intra_rack_name(
    raw_name: str,
    *,
    csv_candidates: Sequence[tuple[str, str]],
    aliases: Optional[DeviceAliasSnapshot],
    preferred_network: Optional[str],
    context: str,
) -> tuple[str, str]:
    canon, _net, _method, _conf, diag = match_endpoint_device(
        raw_name,
        csv_candidates=csv_candidates,
        aliases=aliases,
        preferred_network=preferred_network,
    )
    if diag and "ambiguous" in diag.casefold():
        raise ConversionError(f"{context}: {diag}")
    eff = canon or _clean_cell(raw_name)
    skey = device_identity.short_key(eff)
    if not skey:
        raise ConversionError(f"{context}: invalid device name {raw_name!r}")
    return eff, skey


def _extract_intra_rack_compiled_from_bytes(
    workbook_path: Path,
    raw_bytes: bytes,
    workbook_sha256: str,
    *,
    csv_candidates: Sequence[tuple[str, str]],
    aliases: Optional[DeviceAliasSnapshot],
    mgmt_ports: Optional[frozenset[str]],
) -> tuple[IntraRackSheetModel, tuple[_CompiledIntraRackRule, ...], tuple[_CompiledIntraRackRule, ...]]:
    try:
        wb_raw = openpyxl.load_workbook(BytesIO(raw_bytes), read_only=True, data_only=False)
    except Exception as exc:
        raise ConversionError(f"failed to open workbook {workbook_path} for Intra-Rack: {exc}") from exc

    formula_coords: list[tuple[int, int, str]] = []
    try:
        matched_sheets = [name for name in wb_raw.sheetnames if is_intra_rack_sheet_name(name)]
        if not matched_sheets:
            empty_model = IntraRackSheetModel(
                workbook_path=workbook_path,
                workbook_sha256=workbook_sha256,
                sheet_name=None,
                status="missing_sheet",
                explicit_rules=(),
                wildcard_rules=(),
                diagnostics=("Intra-Rack worksheet not found in workbook",),
            )
            return empty_model, (), ()
        if len(matched_sheets) > 1:
            raise ConversionError(
                f"multiple Intra-Rack worksheets in {workbook_path}: {matched_sheets!r}"
            )
        sheet_name = matched_sheets[0]
        ws_raw = wb_raw[sheet_name]
        for rno, row_vals in enumerate(ws_raw.iter_rows(values_only=True), start=1):
            if not row_vals:
                continue
            for c_idx, val in enumerate(row_vals):
                if isinstance(val, str) and val.strip().startswith("="):
                    formula_coords.append((rno, c_idx + 1, val.strip()))
    finally:
        wb_raw.close()

    if formula_coords:
        rno, col1, expr = formula_coords[0]
        raise ConversionError(
            f"Intra-Rack sheet {sheet_name!r} row {rno} col {col1}: formulas are not allowed ({expr!r})"
        )

    wb = openpyxl.load_workbook(BytesIO(raw_bytes), read_only=True, data_only=True)
    try:
        ws = wb[sheet_name]
        sheet_rows: list[tuple[int, dict[int, str]]] = []
        for row_number, raw_row in enumerate(ws.iter_rows(values_only=True), start=1):
            if not raw_row:
                continue
            vals: dict[int, str] = {}
            for col_idx, cell_val in enumerate(raw_row):
                cleaned = _clean_cell(cell_val)
                if cleaned:
                    vals[col_idx] = cleaned
            if vals:
                sheet_rows.append((row_number, vals))
    finally:
        wb.close()

    if not sheet_rows:
        empty_sheet_model = IntraRackSheetModel(
            workbook_path=workbook_path,
            workbook_sha256=workbook_sha256,
            sheet_name=sheet_name,
            status="empty_sheet",
            explicit_rules=(),
            wildcard_rules=(),
            diagnostics=(f"Intra-Rack worksheet {sheet_name!r} is empty",),
        )
        return empty_sheet_model, (), ()

    layout = _detect_sheet_layout(sheet_rows)
    if layout is None:
        raise ConversionError(
            f"Intra-Rack worksheet {sheet_name!r} has no valid Source/Destination Name+Port header row"
        )

    known_short_keys: set[str] = {device_identity.short_key(h) for _n, h in csv_candidates}
    if aliases is not None:
        for canon in aliases.canonical_to_aliases:
            sk = device_identity.short_key(canon)
            if sk:
                known_short_keys.add(sk)
        for al_tok in aliases.alias_to_canonical:
            sk = device_identity.short_key(al_tok)
            if sk:
                known_short_keys.add(sk)

    label = _choose_intra_rack_name_label(sheet_name, sheet_rows, layout, known_short_keys)
    src_name_col = _side_name_column(layout.src_side, layout.header_values, label)
    dst_name_col = _side_name_column(layout.dst_side, layout.header_values, label)
    src_port_col = layout.src_side.port
    dst_port_col = layout.dst_side.port
    _sf, src_rack_col, _su = _location_columns(layout.header_values, layout.src_side.names[0])
    _df, dst_rack_col, _du = _location_columns(layout.header_values, layout.dst_side.names[0])

    explicit_compiled: list[_CompiledIntraRackRule] = []
    wildcard_compiled: list[_CompiledIntraRackRule] = []
    diagnostics: list[str] = []

    for row_number, vals in sheet_rows:
        if row_number <= layout.header_row_1based:
            continue
        raw_s_dev = vals.get(src_name_col, "")
        raw_s_port = vals.get(src_port_col, "")
        raw_d_dev = vals.get(dst_name_col, "")
        raw_d_port = vals.get(dst_port_col, "")

        if not any((raw_s_dev, raw_s_port, raw_d_dev, raw_d_port)):
            continue

        if classify_cell_token(raw_s_dev) != "real" and len(layout.src_side.names) > 1:
            for alt_col in layout.src_side.names:
                alt_val = vals.get(alt_col, "")
                if classify_cell_token(alt_val) == "real":
                    raw_s_dev = alt_val
                    break
        if classify_cell_token(raw_d_dev) != "real" and len(layout.dst_side.names) > 1:
            for alt_col in layout.dst_side.names:
                alt_val = vals.get(alt_col, "")
                if classify_cell_token(alt_val) == "real":
                    raw_d_dev = alt_val
                    break

        ctx = f"{sheet_name}!{row_number}"
        src_ep, src_err = classify_raw_endpoint(
            raw_s_dev,
            raw_s_port,
            rack=vals.get(src_rack_col, "") if src_rack_col is not None else "",
        )
        dst_ep, dst_err = classify_raw_endpoint(
            raw_d_dev,
            raw_d_port,
            rack=vals.get(dst_rack_col, "") if dst_rack_col is not None else "",
        )
        if src_ep.state != "real" or dst_ep.state != "real":
            detail = src_err or dst_err or f"incomplete endpoint ({raw_s_dev!r}:{raw_s_port!r} <-> {raw_d_dev!r}:{raw_d_port!r})"
            raise ConversionError(f"Intra-Rack {ctx}: {detail}")

        for p_label, p_val in (("source port", src_ep.raw_port), ("destination port", dst_ep.raw_port)):
            if any(ch in p_val for ch in "*{}") or any(ch.isspace() for ch in p_val):
                raise ConversionError(
                    f"Intra-Rack {ctx}: wildcards or spaces are not allowed in {p_label} {p_val!r}"
                )

        src_tpl = _parse_intra_rack_template(src_ep.raw_device, context=f"Intra-Rack {ctx} source")
        dst_tpl = _parse_intra_rack_template(dst_ep.raw_device, context=f"Intra-Rack {ctx} destination")

        if src_tpl.is_wildcard != dst_tpl.is_wildcard:
            raise ConversionError(
                f"Intra-Rack {ctx}: asymmetric wildcard row ({src_tpl.raw!r} <-> {dst_tpl.raw!r}); "
                "both endpoints must carry matching location wildcards or both must be concrete hostnames"
            )

        if src_tpl.is_wildcard:
            if src_tpl.pos_count != dst_tpl.pos_count or src_tpl.named_set != dst_tpl.named_set:
                raise ConversionError(
                    f"Intra-Rack {ctx}: mismatched wildcard tokens between {src_tpl.raw!r} and {dst_tpl.raw!r}"
                )
            if src_tpl.canonical_signature == dst_tpl.canonical_signature:
                raise ConversionError(
                    f"Intra-Rack {ctx}: wildcard template connects identical pattern {src_tpl.raw!r} to itself"
                )
            tok_names = tuple(
                [*(f"*{i}" for i in range(src_tpl.pos_count)), *src_tpl.named_tokens]
            )
            rule = IntraRackRule(
                sheet=sheet_name,
                row=row_number,
                is_wildcard=True,
                src_pattern=src_ep.raw_device,
                src_port=src_ep.raw_port,
                dst_pattern=dst_ep.raw_device,
                dst_port=dst_ep.raw_port,
                src_rack=src_ep.rack,
                dst_rack=dst_ep.rack,
                wildcard_tokens=tok_names,
            )
            wildcard_compiled.append(_CompiledIntraRackRule(rule, src_tpl, dst_tpl))
        else:
            if device_identity.short_key(src_ep.raw_device) == device_identity.short_key(dst_ep.raw_device):
                raise ConversionError(
                    f"Intra-Rack {ctx}: explicit row connects device {src_ep.raw_device!r} to itself"
                )
            rule = IntraRackRule(
                sheet=sheet_name,
                row=row_number,
                is_wildcard=False,
                src_pattern=src_ep.raw_device,
                src_port=src_ep.raw_port,
                dst_pattern=dst_ep.raw_device,
                dst_port=dst_ep.raw_port,
                src_rack=src_ep.rack,
                dst_rack=dst_ep.rack,
                wildcard_tokens=(),
            )
            explicit_compiled.append(_CompiledIntraRackRule(rule, src_tpl, dst_tpl))

    # Validate explicit rules: no duplicate/conflicting target device management links or ToR port collisions
    seen_explicit_dev: dict[str, tuple[int, str, str]] = {}
    seen_explicit_tor_port: dict[tuple[str, str], tuple[int, str]] = {}
    seen_explicit_pairs: dict[frozenset[tuple[str, str]], int] = {}

    for comp in explicit_compiled:
        r = comp.public
        ctx = f"{r.sheet}!{r.row}"
        s_canon, s_skey = _resolve_explicit_intra_rack_name(
            r.src_pattern,
            csv_candidates=csv_candidates,
            aliases=aliases,
            preferred_network=None,
            context=ctx,
        )
        d_canon, d_skey = _resolve_explicit_intra_rack_name(
            r.dst_pattern,
            csv_candidates=csv_candidates,
            aliases=aliases,
            preferred_network=None,
            context=ctx,
        )
        if s_skey == d_skey:
            raise ConversionError(
                f"Intra-Rack {ctx}: explicit row resolves both sides to the same device {s_canon!r}"
            )
        wire_pair = frozenset({
            (s_skey, _default_tor_port_key(r.src_port)),
            (d_skey, _default_tor_port_key(r.dst_port)),
        })
        if wire_pair in seen_explicit_pairs:
            raise ConversionError(
                f"Intra-Rack {ctx}: duplicate explicit row (first seen at row {seen_explicit_pairs[wire_pair]})"
            )
        seen_explicit_pairs[wire_pair] = r.row

        orientations = (
            (s_skey, r.src_port, d_skey, r.dst_port),
            (d_skey, r.dst_port, s_skey, r.src_port),
        )
        for dev_skey, dev_port, tor_skey, tor_port in orientations:
            if mgmt_ports is not None and dev_port.casefold() not in mgmt_ports:
                continue
            prev_dev = seen_explicit_dev.get(dev_skey)
            if prev_dev is not None:
                prev_row, prev_tor, prev_tport = prev_dev
                raise ConversionError(
                    f"Intra-Rack {ctx}: conflicting explicit OOB bindings for {dev_skey!r} "
                    f"(row {prev_row} -> {prev_tor}:{prev_tport} vs row {r.row} -> {tor_skey}:{tor_port})"
                )
            seen_explicit_dev[dev_skey] = (r.row, tor_skey, tor_port)

            tor_key = (tor_skey, _default_tor_port_key(tor_port))
            prev_tor_use = seen_explicit_tor_port.get(tor_key)
            if prev_tor_use is not None and prev_tor_use[1] != dev_skey:
                raise ConversionError(
                    f"Intra-Rack {ctx}: explicit OOB ToR port collision on {tor_skey}:{tor_port} "
                    f"(used by both {prev_tor_use[1]!r} at row {prev_tor_use[0]} and {dev_skey!r} at row {r.row})"
                )
            seen_explicit_tor_port[tor_key] = (r.row, dev_skey)

    # Validate wildcard rules: no duplicate/overlapping device templates and no colliding ToR port bindings
    mgmt_wildcard_sides: list[tuple[int, _ParsedIntraRackTemplate, str, _ParsedIntraRackTemplate, str]] = []
    for comp in wildcard_compiled:
        r = comp.public
        orientations_w = (
            (comp.src_tpl, r.src_port, comp.dst_tpl, r.dst_port),
            (comp.dst_tpl, r.dst_port, comp.src_tpl, r.src_port),
        )
        matched_any_mgmt = False
        for dev_tpl, dev_port, peer_tpl, peer_port in orientations_w:
            if mgmt_ports is not None and dev_port.casefold() not in mgmt_ports:
                continue
            matched_any_mgmt = True
            mgmt_wildcard_sides.append((r.row, dev_tpl, dev_port, peer_tpl, peer_port))
        if not matched_any_mgmt and mgmt_ports is not None:
            diagnostics.append(
                f"Intra-Rack {r.sheet}!{r.row}: neither port ({r.src_port!r}, {r.dst_port!r}) is in management_ports"
            )

    for idx_a in range(len(mgmt_wildcard_sides)):
        row_a, dev_a, _dport_a, peer_a, pport_a = mgmt_wildcard_sides[idx_a]
        for idx_b in range(idx_a + 1, len(mgmt_wildcard_sides)):
            row_b, dev_b, _dport_b, peer_b, pport_b = mgmt_wildcard_sides[idx_b]
            if row_a == row_b:
                continue
            if _templates_can_overlap(dev_a, dev_b):
                raise ConversionError(
                    f"Intra-Rack {sheet_name}: conflicting/overlapping wildcard templates at rows "
                    f"{row_a} ({dev_a.raw!r}) and {row_b} ({dev_b.raw!r})"
                )
            if (
                peer_a.canonical_signature == peer_b.canonical_signature
                and _default_tor_port_key(pport_a) == _default_tor_port_key(pport_b)
            ):
                raise ConversionError(
                    f"Intra-Rack {sheet_name}: wildcard ToR port collision on {peer_a.raw!r}:{pport_a} "
                    f"between rows {row_a} ({dev_a.raw!r}) and {row_b} ({dev_b.raw!r})"
                )

    if csv_candidates:
        for _net, cand_host in csv_candidates:
            hit_rows = [
                row_w
                for row_w, dev_w, _dp_w, _peer_w, _pp_w in mgmt_wildcard_sides
                if _enumerate_template_matches(dev_w, cand_host)[1]
            ]
            if len(hit_rows) > 1:
                raise ConversionError(
                    f"Intra-Rack {sheet_name}: device {cand_host!r} matches multiple wildcard rows {hit_rows}"
                )

    status = "loaded" if (explicit_compiled or wildcard_compiled) else "empty_sheet"
    model = IntraRackSheetModel(
        workbook_path=workbook_path,
        workbook_sha256=workbook_sha256,
        sheet_name=sheet_name,
        status=status,
        explicit_rules=tuple(c.public for c in explicit_compiled),
        wildcard_rules=tuple(c.public for c in wildcard_compiled),
        diagnostics=tuple(diagnostics),
    )
    return model, tuple(explicit_compiled), tuple(wildcard_compiled)


def extract_intra_rack_sheet(
    workbook_path: Path,
    *,
    expected_sha256: Optional[str] = None,
    devices_csv_path: Optional[Path] = None,
    aliases: Optional[DeviceAliasSnapshot] = None,
    management_ports: Optional[Iterable[str]] = DEFAULT_OOB_MANAGEMENT_PORTS,
) -> IntraRackSheetModel:
    """Parse and validate the optional `Intra-Rack` worksheet in `p2p.xlsx` (`P11`).

    - Missing sheet returns `IntraRackSheetModel(..., status='missing_sheet')`.
    - Duplicate `Intra-Rack` tabs, missing headers on non-empty sheets, asymmetric/malformed
      wildcards, overlapping wildcard templates, and ToR port collisions raise `ConversionError`.
    """
    path, raw_bytes, digest = _read_verified_xlsx_bytes(
        workbook_path, expected_sha256=expected_sha256
    )
    csv_candidates = _load_csv_device_candidates(devices_csv_path)
    mgmt_ports = _normalize_management_port_set(management_ports)
    model, _exp, _wild = _extract_intra_rack_compiled_from_bytes(
        path,
        raw_bytes,
        digest,
        csv_candidates=csv_candidates,
        aliases=aliases,
        mgmt_ports=mgmt_ports,
    )
    return model


def _extract_concrete_p2p_oob_rows_from_bytes(
    raw_bytes: bytes,
    *,
    csv_candidates: Sequence[tuple[str, str]],
    aliases: Optional[DeviceAliasSnapshot],
    mgmt_ports: frozenset[str],
) -> list[tuple[str, int, str, str, str, str, str, str]]:
    """Extract `(sheet, row, dev_skey, dev_port, oob_raw, oob_port, dev_rack, oob_rack)` from ordinary P2P sheets."""
    known_short_keys: set[str] = {device_identity.short_key(h) for _n, h in csv_candidates}
    if aliases is not None:
        for canon in aliases.canonical_to_aliases:
            sk = device_identity.short_key(canon)
            if sk:
                known_short_keys.add(sk)
        for al_tok in aliases.alias_to_canonical:
            sk = device_identity.short_key(al_tok)
            if sk:
                known_short_keys.add(sk)

    parsed_sheets: list[tuple[str, list[tuple[int, dict[int, str]]], _DetectedSheetLayout]] = []
    wb = openpyxl.load_workbook(BytesIO(raw_bytes), read_only=True, data_only=True)
    try:
        for sheet_name in wb.sheetnames:
            stripped_cf = sheet_name.strip().casefold()
            if is_intra_rack_sheet_name(sheet_name) or stripped_cf in METADATA_SHEET_NAMES:
                continue
            ws = wb[sheet_name]
            sheet_rows: list[tuple[int, dict[int, str]]] = []
            for row_number, raw_row in enumerate(ws.iter_rows(values_only=True), start=1):
                if not raw_row:
                    continue
                vals: dict[int, str] = {}
                for col_idx, cell_val in enumerate(raw_row):
                    cleaned = _clean_cell(cell_val)
                    if cleaned:
                        vals[col_idx] = cleaned
                if vals:
                    sheet_rows.append((row_number, vals))
            layout = _detect_sheet_layout(sheet_rows)
            if layout is not None:
                parsed_sheets.append((sheet_name, sheet_rows, layout))
    finally:
        wb.close()

    if not parsed_sheets:
        return []

    chosen_labels = _choose_multi_name_label(
        parsed_sheets,
        known_short_keys,
        primary_short_keys={device_identity.short_key(h) for _n, h in csv_candidates},
    )
    results: list[tuple[str, int, str, str, str, str, str, str]] = []

    for sheet_name, sheet_rows, layout in parsed_sheets:
        label = chosen_labels.get(sheet_name, "")
        src_name_col = _side_name_column(layout.src_side, layout.header_values, label)
        dst_name_col = _side_name_column(layout.dst_side, layout.header_values, label)
        src_port_col = layout.src_side.port
        dst_port_col = layout.dst_side.port
        _sf, src_rack_col, _su = _location_columns(layout.header_values, layout.src_side.names[0])
        _df, dst_rack_col, _du = _location_columns(layout.header_values, layout.dst_side.names[0])

        for row_number, vals in sheet_rows:
            if row_number <= layout.header_row_1based:
                continue
            raw_s_dev = vals.get(src_name_col, "")
            raw_s_port = vals.get(src_port_col, "")
            raw_d_dev = vals.get(dst_name_col, "")
            raw_d_port = vals.get(dst_port_col, "")
            if not any((raw_s_dev, raw_s_port, raw_d_dev, raw_d_port)):
                continue
            if classify_cell_token(raw_s_dev) != "real" and len(layout.src_side.names) > 1:
                for alt_col in layout.src_side.names:
                    alt_val = vals.get(alt_col, "")
                    if classify_cell_token(alt_val) == "real":
                        raw_s_dev = alt_val
                        break
            if classify_cell_token(raw_d_dev) != "real" and len(layout.dst_side.names) > 1:
                for alt_col in layout.dst_side.names:
                    alt_val = vals.get(alt_col, "")
                    if classify_cell_token(alt_val) == "real":
                        raw_d_dev = alt_val
                        break

            src_ep, _ = classify_raw_endpoint(
                raw_s_dev,
                raw_s_port,
                rack=vals.get(src_rack_col, "") if src_rack_col is not None else "",
            )
            dst_ep, _ = classify_raw_endpoint(
                raw_d_dev,
                raw_d_port,
                rack=vals.get(dst_rack_col, "") if dst_rack_col is not None else "",
            )
            if src_ep.state != "real" or dst_ep.state != "real":
                continue

            s_is_mgmt = src_ep.raw_port.casefold() in mgmt_ports
            d_is_mgmt = dst_ep.raw_port.casefold() in mgmt_ports
            if not s_is_mgmt and not d_is_mgmt:
                continue

            s_canon, _sn, _sm, _sc, s_diag = match_endpoint_device(
                src_ep.raw_device, csv_candidates=csv_candidates, aliases=aliases
            )
            d_canon, _dn, _dm, _dc, d_diag = match_endpoint_device(
                dst_ep.raw_device, csv_candidates=csv_candidates, aliases=aliases
            )
            if (s_diag and "ambiguous" in s_diag.casefold()) or (d_diag and "ambiguous" in d_diag.casefold()):
                raise ConversionError(f"{sheet_name}!{row_number}: {s_diag or d_diag}")

            s_skey = device_identity.short_key(s_canon or src_ep.raw_device)
            d_skey = device_identity.short_key(d_canon or dst_ep.raw_device)
            if s_is_mgmt:
                results.append((
                    sheet_name, row_number, s_skey, src_ep.raw_port,
                    dst_ep.raw_device, dst_ep.raw_port, src_ep.rack, dst_ep.rack,
                ))
            if d_is_mgmt:
                results.append((
                    sheet_name, row_number, d_skey, dst_ep.raw_port,
                    src_ep.raw_device, src_ep.raw_port, dst_ep.rack, src_ep.rack,
                ))
    return results


def resolve_oob_bindings(
    workbook_path: Path,
    devices: Iterable[str],
    *,
    expected_sha256: Optional[str] = None,
    devices_csv_path: Optional[Path] = None,
    aliases: Optional[DeviceAliasSnapshot] = None,
    inventory_path: Optional[Path] = None,
    port_map_bytes: Optional[bytes] = None,
    port_map_path: Optional[Path] = None,
    splitter_path: Optional[Path] = None,
    include_p2p_oob: bool = True,
    management_ports: Optional[Iterable[str]] = DEFAULT_OOB_MANAGEMENT_PORTS,
) -> dict[str, ResolvedOobBinding]:
    """Resolve per-device OOB ToR switch+port bindings from `p2p.xlsx` (`Intra-Rack` + concrete P2P).

    Precedence & fail-closed contract (`P11` §4.2):
    1. Concrete OOB rows (`Intra-Rack` explicit non-wildcard rows and optional concrete P2P OOB rows;
       conflicts between concrete sources raise `ConversionError`).
    2. `Intra-Rack` location-fragment wildcard templates (`nvlsw-*-r*rack*-sw01` <-> `eth-*-r*rack*-tor01`;
       duplicate/overlapping wildcard hits or multi-split ambiguity raise `ConversionError`).
    3. Missing `Intra-Rack` sheet (`resolution_status='missing_sheet'`) or unmatched device
       (`resolution_status='unmatched_device'`) sets `fallback_direct=True` ONLY for that device.
       Any resolved OOB binding keeps `fallback_direct=False` and preserves its exact OOB switch+port
       even if the OOB switch is absent from `02-devices_config.csv`.
    """
    path, raw_bytes, digest = _read_verified_xlsx_bytes(
        workbook_path, expected_sha256=expected_sha256
    )
    requested_devices = list(devices)
    csv_candidates = _load_csv_device_candidates(devices_csv_path)
    mgmt_ports = _normalize_management_port_set(management_ports)

    intra_model, explicit_compiled, wildcard_compiled = _extract_intra_rack_compiled_from_bytes(
        path,
        raw_bytes,
        digest,
        csv_candidates=csv_candidates,
        aliases=aliases,
        mgmt_ports=mgmt_ports,
    )

    inventory_sections: tuple[topology_rules.InventorySection, ...] = (
        topology_rules.load_inventory_sections(inventory_path)
        if inventory_path is not None and Path(inventory_path).is_file()
        else ()
    )
    port_direct, port_switch = _load_port_map(port_map_bytes, port_map_path)
    explicit_exact, explicit_default = _load_explicit_splitters(splitter_path)
    has_explicit_splitter_file = splitter_path is not None and Path(splitter_path).is_file()

    # Index concrete P2P OOB links when enabled
    p2p_concrete_by_skey: dict[str, tuple[str, int, str, str, str, str]] = {}
    if include_p2p_oob:
        eff_p2p_mgmt = mgmt_ports if mgmt_ports is not None else DEFAULT_OOB_MANAGEMENT_PORTS
        for (
            p_sheet, p_row, p_dev_skey, p_dev_port, p_oob_raw, p_oob_port, p_dev_rack, _p_oob_rack
        ) in _extract_concrete_p2p_oob_rows_from_bytes(
            raw_bytes,
            csv_candidates=csv_candidates,
            aliases=aliases,
            mgmt_ports=eff_p2p_mgmt,
        ):
            prev_p2p = p2p_concrete_by_skey.get(p_dev_skey)
            p_oob_canon, p_oob_skey = _resolve_explicit_intra_rack_name(
                p_oob_raw,
                csv_candidates=csv_candidates,
                aliases=aliases,
                preferred_network="eth",
                context=f"{p_sheet}!{p_row}",
            )
            if prev_p2p is not None:
                prev_sh, prev_rn, _pdp, prev_oob_raw, prev_oob_port, _prk = prev_p2p
                _, prev_oob_skey = _resolve_explicit_intra_rack_name(
                    prev_oob_raw,
                    csv_candidates=csv_candidates,
                    aliases=aliases,
                    preferred_network="eth",
                    context=f"{prev_sh}!{prev_rn}",
                )
                if (prev_oob_skey, _default_tor_port_key(prev_oob_port)) != (
                    p_oob_skey,
                    _default_tor_port_key(p_oob_port),
                ):
                    raise ConversionError(
                        f"conflicting concrete P2P OOB bindings for {p_dev_skey!r}: "
                        f"{prev_sh}!{prev_rn} ({prev_oob_raw}:{prev_oob_port}) vs "
                        f"{p_sheet}!{p_row} ({p_oob_canon}:{p_oob_port})"
                    )
            else:
                p2p_concrete_by_skey[p_dev_skey] = (
                    p_sheet, p_row, p_dev_port, p_oob_raw, p_oob_port, p_dev_rack
                )

    # Index Intra-Rack explicit rules by canonical device short_key
    explicit_by_skey: dict[str, tuple[str, int, str, str, str, str]] = {}
    for comp in explicit_compiled:
        r = comp.public
        ctx = f"{r.sheet}!{r.row}"
        s_canon, s_skey = _resolve_explicit_intra_rack_name(
            r.src_pattern, csv_candidates=csv_candidates, aliases=aliases, preferred_network=None, context=ctx
        )
        d_canon, d_skey = _resolve_explicit_intra_rack_name(
            r.dst_pattern, csv_candidates=csv_candidates, aliases=aliases, preferred_network=None, context=ctx
        )
        for dev_skey, dev_port, peer_raw, peer_port, dev_rack in (
            (s_skey, r.src_port, r.dst_pattern, r.dst_port, r.src_rack),
            (d_skey, r.dst_port, r.src_pattern, r.src_port, r.dst_rack),
        ):
            if mgmt_ports is not None and dev_port.casefold() not in mgmt_ports:
                continue
            explicit_by_skey[dev_skey] = (r.sheet, r.row, dev_port, peer_raw, peer_port, dev_rack)

    # Collect splitter inference inputs across Intra-Rack rules & concrete OOB rows
    splitter_endpoints: list[tuple[str, str, str]] = []
    if inventory_sections and port_switch:
        for comp in (*explicit_compiled, *wildcard_compiled):
            r = comp.public
            for pat_str, port_str in ((r.src_pattern, r.src_port), (r.dst_pattern, r.dst_port)):
                probe_name = (
                    _instantiate_template_probes(
                        _parse_intra_rack_template(pat_str, context=f"{r.sheet}!{r.row}")
                    )[0]
                    if any(ch in pat_str for ch in "*{}")
                    else pat_str
                )
                dtype = topology_rules.resolve_inventory_device_type(probe_name, inventory_sections)
                if dtype != "unknown":
                    splitter_endpoints.append((pat_str, port_str, dtype))
        for _sh, _rn, _dp, oob_raw, oob_port, _rk in p2p_concrete_by_skey.values():
            dtype = topology_rules.resolve_inventory_device_type(oob_raw, inventory_sections)
            if dtype != "unknown":
                splitter_endpoints.append((oob_raw, oob_port, dtype))

    inferred_splitters, _sp_warns = _infer_splitter_profiles(
        splitter_endpoints,
        port_direct,
        port_switch,
        explicit_exact,
        explicit_default,
    )

    def _resolve_oob_switch_and_ports(
        *,
        dev_display: str,
        raw_dev_port: str,
        raw_oob_dev: str,
        raw_oob_port: str,
        oob_template_raw: str,
        context: str,
    ) -> tuple[str, str, str, str, str]:
        oob_canon, _onet, _omethod, _oconf, oob_diag = match_endpoint_device(
            raw_oob_dev,
            csv_candidates=csv_candidates,
            aliases=aliases,
            preferred_network="eth",
        )
        if oob_diag and "ambiguous" in oob_diag.casefold():
            raise ConversionError(f"{context}: {oob_diag}")
        final_oob_canon = oob_canon or raw_oob_dev
        oob_skey = device_identity.short_key(final_oob_canon)

        dev_dtype = (
            topology_rules.resolve_inventory_device_type(dev_display, inventory_sections)
            if inventory_sections
            else "unknown"
        )
        oob_dtype = (
            topology_rules.resolve_inventory_device_type(final_oob_canon, inventory_sections)
            if inventory_sections
            else "unknown"
        )
        if oob_dtype == "unknown" and inventory_sections and final_oob_canon != raw_oob_dev:
            oob_dtype = topology_rules.resolve_inventory_device_type(raw_oob_dev, inventory_sections)

        local_inferred = dict(inferred_splitters)
        if oob_template_raw:
            base_p = raw_oob_port.partition("/")[0]
            tpl_split = inferred_splitters.get((oob_template_raw.casefold(), base_p))
            if tpl_split is not None:
                local_inferred[(final_oob_canon.casefold(), base_p)] = tpl_split
                local_inferred[(raw_oob_dev.casefold(), base_p)] = tpl_split

        resolved_dev_port = _resolve_endpoint_port(
            raw_device=dev_display,
            canonical_device=dev_display,
            raw_port=raw_dev_port,
            device_type=dev_dtype,
            protocol=_protocol_from_device_type(dev_dtype),
            port_direct=port_direct,
            port_switch=port_switch,
            explicit_exact=explicit_exact,
            explicit_default=explicit_default,
            inferred_splitters=local_inferred,
            server_ib_resolved={},
            has_explicit_splitter_file=has_explicit_splitter_file,
        )
        if resolved_dev_port == raw_dev_port and raw_dev_port.casefold() in {"mgmt", "management"}:
            resolved_dev_port = "eth0"

        resolved_tor_port = _resolve_endpoint_port(
            raw_device=raw_oob_dev,
            canonical_device=final_oob_canon,
            raw_port=raw_oob_port,
            device_type=oob_dtype,
            protocol="eth",
            port_direct=port_direct,
            port_switch=port_switch,
            explicit_exact=explicit_exact,
            explicit_default=explicit_default,
            inferred_splitters=local_inferred,
            server_ib_resolved={},
            has_explicit_splitter_file=has_explicit_splitter_file,
        )
        if resolved_tor_port == raw_oob_port and raw_oob_port.isdigit():
            resolved_tor_port = f"swp{raw_oob_port}"

        return final_oob_canon, oob_skey, resolved_dev_port, resolved_tor_port

    bindings: dict[str, ResolvedOobBinding] = {}
    used_tor_ports: dict[tuple[str, str], tuple[str, str]] = {}

    # Pre-seed concrete ToR port claims so even single-device wildcard queries fail closed
    # if a concrete explicit/P2P row already claimed the same OOB ToR port for another device.
    for c_dev_skey, (c_sh, c_rn, c_dp, c_oob_raw, c_oob_port, _crk) in (
        *p2p_concrete_by_skey.items(),
        *explicit_by_skey.items(),
    ):
        _c_oob_canon, c_oob_skey, _c_res_dp, c_res_tp = _resolve_oob_switch_and_ports(
            dev_display=c_dev_skey,
            raw_dev_port=c_dp,
            raw_oob_dev=c_oob_raw,
            raw_oob_port=c_oob_port,
            oob_template_raw="",
            context=f"{c_sh}!{c_rn}",
        )
        c_tor_key = (c_oob_skey, c_res_tp.casefold())
        prev_concrete = used_tor_ports.get(c_tor_key)
        if prev_concrete is not None and prev_concrete[0] != c_dev_skey:
            raise ConversionError(
                f"OOB ToR port collision on {_c_oob_canon}:{c_res_tp}: "
                f"bound to both {prev_concrete[1]!r} and {c_dev_skey!r}"
            )
        used_tor_ports[c_tor_key] = (c_dev_skey, c_dev_skey)

    for raw_query in requested_devices:
        cleaned_query = _clean_cell(raw_query)
        dev_canon, _dnet, _dmethod, _dconf, dev_diag = match_endpoint_device(
            cleaned_query,
            csv_candidates=csv_candidates,
            aliases=aliases,
        )
        if dev_diag and "ambiguous" in dev_diag.casefold():
            raise ConversionError(f"ambiguous target device {raw_query!r}: {dev_diag}")
        eff_dev = dev_canon or cleaned_query
        dev_skey = device_identity.short_key(eff_dev)
        if not dev_skey:
            raise ConversionError(f"invalid target device name: {raw_query!r}")

        exp_hit = explicit_by_skey.get(dev_skey)
        p2p_hit = p2p_concrete_by_skey.get(dev_skey)

        if exp_hit is not None and p2p_hit is not None:
            e_sh, e_rn, _edp, e_oob_raw, e_oob_port, _erk = exp_hit
            p_sh, p_rn, _pdp, p_oob_raw, p_oob_port, _prk = p2p_hit
            _, e_oob_sk = _resolve_explicit_intra_rack_name(
                e_oob_raw, csv_candidates=csv_candidates, aliases=aliases, preferred_network="eth", context=f"{e_sh}!{e_rn}"
            )
            _, p_oob_sk = _resolve_explicit_intra_rack_name(
                p_oob_raw, csv_candidates=csv_candidates, aliases=aliases, preferred_network="eth", context=f"{p_sh}!{p_rn}"
            )
            if (e_oob_sk, _default_tor_port_key(e_oob_port)) != (p_oob_sk, _default_tor_port_key(p_oob_port)):
                raise ConversionError(
                    f"conflicting concrete OOB bindings for {eff_dev!r}: "
                    f"{p_sh}!{p_rn} ({p_oob_raw}:{p_oob_port}) vs {e_sh}!{e_rn} ({e_oob_raw}:{e_oob_port})"
                )

        if exp_hit is not None or p2p_hit is not None:
            chosen = exp_hit if exp_hit is not None else p2p_hit
            assert chosen is not None
            c_sheet, c_row, c_dev_port, c_oob_raw, c_oob_port, c_dev_rack = chosen
            source_kind = "intra_rack_explicit" if exp_hit is not None else "p2p_concrete"
            oob_canon, oob_skey, res_dev_port, res_oob_port = _resolve_oob_switch_and_ports(
                dev_display=eff_dev,
                raw_dev_port=c_dev_port,
                raw_oob_dev=c_oob_raw,
                raw_oob_port=c_oob_port,
                oob_template_raw="",
                context=f"{c_sheet}!{c_row}",
            )
            rack_id = _derive_explicit_rack_id(eff_dev, c_dev_rack)
            relay_grp = f"{rack_id}@{oob_skey}" if (rack_id and oob_skey) else None
            tor_key = (oob_skey, res_oob_port.casefold())
            prev_use = used_tor_ports.get(tor_key)
            if prev_use is not None and prev_use[0] != dev_skey:
                raise ConversionError(
                    f"OOB ToR port collision on {oob_canon}:{res_oob_port}: "
                    f"bound to both {prev_use[1]!r} and {eff_dev!r}"
                )
            used_tor_ports[tor_key] = (dev_skey, eff_dev)
            bindings[raw_query] = ResolvedOobBinding(
                device=eff_dev,
                device_short_key=dev_skey,
                resolution_status="matched",
                connection_mode="oob_bound",
                fallback_direct=False,
                binding_source=source_kind,
                device_port=c_dev_port,
                resolved_device_port=res_dev_port,
                oob_device=c_oob_raw,
                canonical_oob_device=oob_canon,
                oob_short_key=oob_skey,
                oob_port=c_oob_port,
                resolved_oob_port=res_oob_port,
                rack_id=rack_id,
                captured_tokens=MappingProxyType({}),
                relay_group=relay_grp,
                sheet=c_sheet,
                row=c_row,
            )
            continue

        # Try Intra-Rack wildcard templates
        wildcard_matches: list[tuple[IntraRackRule, str, str, str, str, dict[str, str], str]] = []
        for comp in wildcard_compiled:
            r = comp.public
            ctx = f"{r.sheet}!{r.row}"
            for dev_tpl, dev_port, peer_tpl, peer_port, dev_rack in (
                (comp.src_tpl, r.src_port, comp.dst_tpl, r.dst_port, r.src_rack),
                (comp.dst_tpl, r.dst_port, comp.src_tpl, r.src_port, r.dst_rack),
            ):
                if mgmt_ports is not None and dev_port.casefold() not in mgmt_ports:
                    continue
                matched_pair = _match_and_substitute_intra_rack_pair(
                    dev_tpl,
                    peer_tpl,
                    eff_dev,
                    row_rack=dev_rack,
                    context=ctx,
                )
                if matched_pair is not None:
                    rendered_peer, rack_id, cap_dict = matched_pair
                    wildcard_matches.append((
                        r, dev_port, rendered_peer, peer_port, rack_id, cap_dict, peer_tpl.raw
                    ))

        if len(wildcard_matches) > 1:
            rows_hit = [item[0].row for item in wildcard_matches]
            raise ConversionError(
                f"ambiguous Intra-Rack wildcard match for {eff_dev!r}: matched rows {rows_hit}"
            )

        if len(wildcard_matches) == 1:
            w_rule, w_dev_port, w_oob_raw, w_oob_port, w_rack_id, w_caps, w_peer_tpl_raw = wildcard_matches[0]
            oob_canon, oob_skey, res_dev_port, res_oob_port = _resolve_oob_switch_and_ports(
                dev_display=eff_dev,
                raw_dev_port=w_dev_port,
                raw_oob_dev=w_oob_raw,
                raw_oob_port=w_oob_port,
                oob_template_raw=w_peer_tpl_raw,
                context=f"{w_rule.sheet}!{w_rule.row}",
            )
            relay_grp = f"{w_rack_id}@{oob_skey}" if (w_rack_id and oob_skey) else None
            tor_key = (oob_skey, res_oob_port.casefold())
            prev_use = used_tor_ports.get(tor_key)
            if prev_use is not None and prev_use[0] != dev_skey:
                raise ConversionError(
                    f"OOB ToR port collision on {oob_canon}:{res_oob_port}: "
                    f"bound to both {prev_use[1]!r} and {eff_dev!r}"
                )
            used_tor_ports[tor_key] = (dev_skey, eff_dev)
            bindings[raw_query] = ResolvedOobBinding(
                device=eff_dev,
                device_short_key=dev_skey,
                resolution_status="matched",
                connection_mode="oob_bound",
                fallback_direct=False,
                binding_source="intra_rack_wildcard",
                device_port=w_dev_port,
                resolved_device_port=res_dev_port,
                oob_device=w_oob_raw,
                canonical_oob_device=oob_canon,
                oob_short_key=oob_skey,
                oob_port=w_oob_port,
                resolved_oob_port=res_oob_port,
                rack_id=w_rack_id,
                captured_tokens=MappingProxyType(dict(w_caps)),
                relay_group=relay_grp,
                sheet=w_rule.sheet,
                row=w_rule.row,
            )
            continue

        fallback_status = (
            "missing_sheet" if intra_model.status == "missing_sheet" else "unmatched_device"
        )
        bindings[raw_query] = ResolvedOobBinding(
            device=eff_dev,
            device_short_key=dev_skey,
            resolution_status=fallback_status,
            connection_mode="direct_fallback",
            fallback_direct=True,
            binding_source=None,
            sheet=intra_model.sheet_name,
            row=None,
        )

    return bindings


def resolve_device_oob_binding(
    workbook_path: Path,
    device_name: str,
    *,
    expected_sha256: Optional[str] = None,
    devices_csv_path: Optional[Path] = None,
    aliases: Optional[DeviceAliasSnapshot] = None,
    inventory_path: Optional[Path] = None,
    port_map_bytes: Optional[bytes] = None,
    port_map_path: Optional[Path] = None,
    splitter_path: Optional[Path] = None,
    include_p2p_oob: bool = True,
    management_ports: Optional[Iterable[str]] = DEFAULT_OOB_MANAGEMENT_PORTS,
) -> ResolvedOobBinding:
    """Single-device convenience wrapper around `resolve_oob_bindings`."""
    return resolve_oob_bindings(
        workbook_path,
        (device_name,),
        expected_sha256=expected_sha256,
        devices_csv_path=devices_csv_path,
        aliases=aliases,
        inventory_path=inventory_path,
        port_map_bytes=port_map_bytes,
        port_map_path=port_map_path,
        splitter_path=splitter_path,
        include_p2p_oob=include_p2p_oob,
        management_ports=management_ports,
    )[device_name]


# ── Load-free `*intra-rack*.xlsx` latest-version auto-discovery & wildcard expansion ─

_INTRA_RACK_WB_STEM_RE = re.compile(r"intra[-_ ]?rack", re.IGNORECASE)
_INTRA_RACK_VER_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])v(\d+(?:\.\d+)*)|(?<![A-Za-z0-9.])(\d+(?:\.\d+)+)",
    re.IGNORECASE,
)
_BRACKET_RANGE_RE = re.compile(r"\[(\d+)\s*-\s*(\d+)\]")
_TEMPLATE_VAR_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")


def _extract_intra_rack_version_tuple(stem: str) -> tuple[int, ...]:
    matches = list(_INTRA_RACK_VER_TOKEN_RE.finditer(stem))
    if not matches:
        return ()
    v_explicit = [m.group(1) for m in matches if m.group(1)]
    raw_ver = v_explicit[-1] if v_explicit else (matches[-1].group(2) or "")
    if not raw_ver:
        return ()
    return tuple(int(part) for part in raw_ver.split("."))


def discover_latest_intra_rack_workbook(project_dir: Path) -> Optional[Path]:
    """Scan `<project>/` and `<project>/p2p/` for `*intra-rack*.xlsx` and return the highest version.

    - Excludes temporary files (`~$*`, `._*`) and empty/non-regular files.
    - Follows a valid in-project `<project>/intra-rack.xlsx` symlink when no higher-version sibling exists;
      prefers any higher-version `*intra-rack*.xlsx` (`v1.2 > v1.1 > v1.0 > unversioned`).
    """
    proj = Path(project_dir).resolve()
    if not proj.is_dir():
        return None

    scan_dirs: list[Path] = [proj]
    nested_p2p = proj / "p2p"
    if nested_p2p.is_dir():
        scan_dirs.append(nested_p2p)

    candidates: list[tuple[tuple[int, ...], list[tuple[int, object]], int, Path]] = []
    seen_real: set[Path] = set()

    for directory in scan_dirs:
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name.casefold())
        except OSError:
            continue
        for entry in entries:
            if entry.name.startswith(("~$", "._")) or entry.suffix.casefold() != ".xlsx":
                continue
            if not _INTRA_RACK_WB_STEM_RE.search(entry.stem):
                continue
            try:
                lst = entry.lstat()
            except OSError:
                continue
            if stat.S_ISREG(lst.st_mode) and lst.st_size > 0:
                real_p = entry.resolve()
                seen_real.add(real_p)
                ver = _extract_intra_rack_version_tuple(entry.stem)
                candidates.append((
                    ver,
                    _natural_sort_parts(entry.name),
                    1 if directory == proj else 0,
                    real_p,
                ))
            elif directory == proj and stat.S_ISLNK(lst.st_mode):
                try:
                    resolved = entry.resolve(strict=True)
                    rst = resolved.lstat()
                except OSError:
                    continue
                if not stat.S_ISREG(rst.st_mode) or rst.st_size <= 0 or resolved.suffix.casefold() != ".xlsx":
                    continue
                if not (resolved.is_relative_to(proj) or (nested_p2p.is_dir() and resolved.parent == nested_p2p.resolve())):
                    continue
                ver = max(
                    _extract_intra_rack_version_tuple(entry.stem),
                    _extract_intra_rack_version_tuple(resolved.stem),
                )
                candidates.append((
                    ver,
                    _natural_sort_parts(resolved.name),
                    2,
                    resolved,
                ))

    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    return candidates[-1][3]


def _expand_bracket_or_csv_pattern(raw_text: str) -> list[str]:
    text = _clean_cell(raw_text)
    if not text or classify_cell_token(text) != "real":
        return []
    expanded: list[str] = []
    for chunk in text.split(","):
        part = chunk.strip()
        if not part or classify_cell_token(part) != "real":
            continue
        m = _BRACKET_RANGE_RE.search(part)
        if m is None:
            expanded.append(part)
            continue
        start_s, end_s = m.group(1), m.group(2)
        start_i, end_i = int(start_s), int(end_s)
        width = len(start_s) if (len(start_s) > 1 and (start_s.startswith("0") or len(start_s) == len(end_s))) else 0
        prefix_lit = part[: m.start()]
        suffix_lit = part[m.end() :]
        step = 1 if start_i <= end_i else -1
        for num in range(start_i, end_i + step, step):
            num_str = f"{num:0{width}d}" if width > 0 else str(num)
            expanded.append(f"{prefix_lit}{num_str}{suffix_lit}")
    return expanded


def _substitute_rack_vars(template_str: str, vars_cf: Mapping[str, str]) -> Optional[str]:
    cleaned = _clean_cell(template_str)
    if not cleaned or classify_cell_token(cleaned) != "real":
        return None
    if "{" not in cleaned:
        direct = vars_cf.get(cleaned.casefold())
        return direct if direct is not None else cleaned
    missing = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal missing
        val = vars_cf.get(match.group(1).casefold(), "")
        if not val or classify_cell_token(val) != "real":
            missing = True
            return ""
        return val

    rendered = _TEMPLATE_VAR_RE.sub(_repl, cleaned)
    if missing or "{" in rendered or "}" in rendered or not rendered:
        return None
    return rendered


def _extract_psu_slot_index(psu_hn: str) -> Optional[int]:
    sk = psu_hn.strip().split(".")[0]
    m_ab = re.search(r"-psu0*([1-9])([a-d])$", sk, re.I)
    if m_ab:
        return (int(m_ab.group(1)) - 1) * 4 + (ord(m_ab.group(2).lower()) - ord("a") + 1)
    m_num = re.search(r"-psu0*([1-9]\d*)$", sk, re.I)
    if m_num:
        return int(m_num.group(1))
    return None


def _auto_bind_intra_rack_from_project(
    project_dir: Optional[Path],
    oem_rules: list[dict[str, str]],
    templates_by_name: dict[str, list[tuple[str, str, str, str]]],
) -> dict[str, Any]:
    """Tier 2 (BasicData) & Tier 3 (Hostname rack-token) slot-preserving auto-binding when `Rack_Instances` is empty."""
    empty_res: dict[str, Any] = {"mode": "auto_oem_rules", "links": [], "racks": {}, "diagnostics": []}
    if project_dir is None or not project_dir.is_dir() or not oem_rules:
        return empty_res
    active_rules = [
        r for r in oem_rules
        if str(r.get("default_active", "yes")).strip().casefold() in {"yes", "true", "1", ""}
    ]
    if not active_rules:
        return empty_res

    oob_canon_by_sk: dict[str, str] = {}
    nvl_by_rack: dict[str, list[tuple[Optional[int], str]]] = {}
    seen_nvl_csv: set[str] = set()
    all_csv_hosts: list[tuple[str, str]] = []
    dev_csv = project_dir / "02-devices_config.csv"
    if dev_csv.is_file():
        try:
            with dev_csv.open(encoding="utf-8-sig", newline="") as handle:
                for row in csv.DictReader(line for line in handle if line.strip() and not line.lstrip().startswith("#")):
                    hn = str(row.get("hostname") or "").strip()
                    tp = str(row.get("type") or "").strip().casefold()
                    if not hn or hn.startswith("#"):
                        continue
                    sk = hn.split(".")[0].casefold()
                    all_csv_hosts.append((hn, tp))
                    if tp in {"eth", "eth_spx", "spx"}:
                        oob_canon_by_sk[sk] = hn
                    elif tp == "nvl" and sk not in seen_nvl_csv:
                        m_nv = re.match(r"^nvlsw-(.+)-sw0*(\d+)$", sk)
                        if m_nv:
                            seen_nvl_csv.add(sk)
                            nvl_by_rack.setdefault(m_nv.group(1).casefold(), []).append((int(m_nv.group(2)), hn))
        except OSError:
            pass

    psu_by_rack: dict[str, list[tuple[Optional[int], str]]] = {}
    host_csv = project_dir / "04-host-interfaces.csv"
    if host_csv.is_file():
        try:
            seen_psu: set[str] = set()
            with host_csv.open(encoding="utf-8-sig", newline="") as handle:
                for row in csv.DictReader(line for line in handle if line.strip() and not line.lstrip().startswith("#")):
                    hn = str(row.get("hostname") or "").strip()
                    if not hn:
                        continue
                    sk = hn.split(".")[0].casefold()
                    m_nv = re.match(r"^nvlsw-(.+)-sw0*(\d+)$", sk)
                    if m_nv and sk not in seen_nvl_csv:
                        seen_nvl_csv.add(sk)
                        nvl_by_rack.setdefault(m_nv.group(1).casefold(), []).append((int(m_nv.group(2)), hn))
                        continue
                    m_psu = re.match(r"^psu-(.+)-(psu[0-9a-z]+)$", sk, re.I)
                    if m_psu and sk not in seen_psu:
                        seen_psu.add(sk)
                        psu_by_rack.setdefault(m_psu.group(1).casefold(), []).append((_extract_psu_slot_index(hn), hn))
        except OSError:
            pass

    def _norm_rack_tag(hall: str, row_s: str, rack_s: str) -> str:
        r_num = re.sub(r"\D+", "", rack_s)
        w_num = re.sub(r"\D+", "", row_s)
        h_clean = hall.strip().casefold()
        if h_clean and w_num and r_num:
            return f"{h_clean}-r{int(w_num):02d}rack{int(r_num):02d}"
        if w_num and r_num:
            return f"r{int(w_num):02d}rack{int(r_num):02d}"
        return (rack_s or "").strip().casefold()

    main_p2p: Optional[Path] = None
    p_link = project_dir / "p2p.xlsx"
    if p_link.is_file() and not re.search(r"intra[-_ ]?rack", p_link.resolve().stem, re.I):
        main_p2p = p_link.resolve()
    else:
        for cand_dir in (project_dir, project_dir / "p2p"):
            if cand_dir.is_dir():
                cands = [
                    p for p in sorted(cand_dir.glob("*.xlsx"))
                    if p.is_file() and not p.name.startswith("~$")
                    and "cvt-template" not in p.name.casefold()
                    and not re.search(r"intra[-_ ]?rack", p.stem, re.I)
                ]
                if cands:
                    main_p2p = cands[-1]
                    break

    # Each entry in tors/trays/nvl: `(name_v, hn_v, u_num, seq_num, has_seq, dev_name)`
    rack_groups: dict[str, dict[str, list[Any]]] = {}
    found_basicdata = False
    external_psu_names: set[str] = set()
    occupied_main_ports: set[tuple[str, str]] = set()
    if main_p2p is not None and main_p2p.is_file():
        try:
            _p, p2p_raw_bytes, _sha = _read_verified_xlsx_bytes(main_p2p)
            p2p_strike_map = _extract_strikethrough_cells(p2p_raw_bytes)
            wb_p2p = openpyxl.load_workbook(BytesIO(p2p_raw_bytes), read_only=True, data_only=True)
            try:
                for sh_n in wb_p2p.sheetnames:
                    if sh_n.strip().upper().startswith("OOB") and sh_n.strip().casefold() not in AUXILIARY_SHEET_NAMES:
                        oob_strike = p2p_strike_map.get(sh_n, frozenset())
                        oob_sheet_rows: list[tuple[int, dict[int, str]]] = []
                        for r_idx, r_vals in enumerate(wb_p2p[sh_n].iter_rows(values_only=True), start=1):
                            if not r_vals:
                                continue
                            row_map: dict[int, str] = {}
                            for c_idx, cv in enumerate(r_vals):
                                if oob_strike and (r_idx, c_idx) in oob_strike:
                                    continue
                                ct = _clean_cell(cv)
                                if ct:
                                    row_map[c_idx] = ct
                                    if "psu" in ct.casefold() or "powershelf" in ct.casefold():
                                        external_psu_names.add(ct.casefold())
                                        external_psu_names.add(ct.split(".")[0].casefold())
                            if row_map:
                                oob_sheet_rows.append((r_idx, row_map))
                        oob_layout = _detect_sheet_layout(oob_sheet_rows)
                        if oob_layout is not None:
                            s_nc = oob_layout.src_side.names[-1]
                            d_nc = oob_layout.dst_side.names[-1]
                            s_pc = oob_layout.src_side.port
                            d_pc = oob_layout.dst_side.port
                            for r_idx, row_map in oob_sheet_rows:
                                if r_idx <= oob_layout.header_row_1based:
                                    continue
                                for dev_c, prt_c in ((s_nc, s_pc), (d_nc, d_pc)):
                                    d_tok = row_map.get(dev_c, "").strip()
                                    p_tok = row_map.get(prt_c, "").strip()
                                    if classify_cell_token(d_tok) == "real" and classify_cell_token(p_tok) == "real":
                                        d_sk = d_tok.split(".")[0].casefold()
                                        p_cf = p_tok.casefold()
                                        occupied_main_ports.add((d_sk, p_cf))
                                        if p_cf.isdigit():
                                            occupied_main_ports.add((d_sk, f"swp{int(p_cf)}"))

                bd_sheet = next((s for s in wb_p2p.sheetnames if s.strip().casefold() == "basicdata"), None)
                if bd_sheet is not None:
                    found_basicdata = True
                    bd_strike = p2p_strike_map.get(bd_sheet, frozenset())
                    ws_bd = wb_p2p[bd_sheet]
                    bd_hdr: dict[str, int] = {}
                    for r_no, r_vals in enumerate(ws_bd.iter_rows(values_only=True), start=1):
                        if not r_vals or all(_clean_cell(v) == "" for v in r_vals):
                            continue
                        low_cells = [re.sub(r"\s+", " ", _clean_cell(v)).strip().casefold() for v in r_vals]
                        if ("rack" in low_cells or "rack name" in low_cells) and (
                            "hostname" in low_cells or "name" in low_cells or "device" in low_cells
                        ):
                            bd_hdr = {k: ci for ci, k in enumerate(low_cells) if k}
                            continue
                        if not bd_hdr:
                            continue
                        hn_col = bd_hdr.get("hostname", bd_hdr.get("device", bd_hdr.get("name", 0)))
                        nm_col = bd_hdr.get("name", hn_col)
                        if bd_strike and ((r_no, hn_col) in bd_strike or (r_no, nm_col) in bd_strike):
                            continue
                        name_v = _clean_cell(r_vals[nm_col]) if nm_col < len(r_vals) else ""
                        hn_v = _clean_cell(r_vals[hn_col]) if hn_col < len(r_vals) else ""
                        fp_col = bd_hdr.get("fixed parameters", bd_hdr.get("fabric", -1))
                        fp_v = _clean_cell(r_vals[fp_col]).casefold() if 0 <= fp_col < len(r_vals) else ""
                        rl_col = bd_hdr.get("role", -1)
                        rl_v = _clean_cell(r_vals[rl_col]).casefold() if 0 <= rl_col < len(r_vals) else ""
                        hall_col = bd_hdr.get("data hall", bd_hdr.get("datahall", bd_hdr.get("floor", -1)))
                        hall_v = _clean_cell(r_vals[hall_col]) if 0 <= hall_col < len(r_vals) else ""
                        row_v = _clean_cell(r_vals[bd_hdr["row"]]) if "row" in bd_hdr and bd_hdr["row"] < len(r_vals) else ""
                        rk_col = bd_hdr.get("rack", bd_hdr.get("rack name", -1))
                        rack_v = _clean_cell(r_vals[rk_col]) if 0 <= rk_col < len(r_vals) else ""
                        u_col = bd_hdr.get("u", bd_hdr.get("ru", bd_hdr.get("unit", -1)))
                        u_raw = _clean_cell(r_vals[u_col]) if 0 <= u_col < len(r_vals) else ""
                        seq_raw = _clean_cell(r_vals[bd_hdr["seq"]]) if "seq" in bd_hdr and bd_hdr["seq"] < len(r_vals) else ""
                        m_u = re.search(r"\d+", u_raw)
                        m_sq = re.search(r"\d+", seq_raw)
                        u_num = int(m_u.group(0)) if m_u else 0
                        has_seq = m_sq is not None
                        seq_num = int(m_sq.group(0)) if m_sq else 0
                        dev_name = hn_v or name_v
                        if not dev_name or not rack_v:
                            continue
                        rtag = _norm_rack_tag(hall_v, row_v, rack_v)
                        grp = rack_groups.setdefault(rtag, {"tors": [], "trays": [], "nvl": [], "tags": []})
                        if fp_v:
                            grp["tags"].append(fp_v)
                        low_combo = f"{name_v} {hn_v} {fp_v}".casefold()
                        if rl_v == "oob" or "oob" in f"{name_v} {hn_v}".casefold() or (
                            hn_v.split(".")[0].casefold() in oob_canon_by_sk and "oob" in hn_v.casefold()
                        ):
                            canon_sw = oob_canon_by_sk.get(hn_v.split(".")[0].casefold(), dev_name)
                            grp["tors"].append((name_v, hn_v, u_num, seq_num, has_seq, canon_sw))
                        elif "nvlsw" in low_combo or "-nvl-" in low_combo or rl_v == "nvl":
                            grp["nvl"].append((name_v, hn_v, u_num, seq_num, has_seq, dev_name))
                        elif rl_v not in {"lf", "sp", "leaf", "spine"} and not dev_name.casefold().startswith(
                            ("ew-", "ns-", "ibsw-", "eth-", "psu-")
                        ) and (
                            "-ct-" in low_combo or "gb300" in low_combo or "gb200" in low_combo
                            or "b300" in low_combo or "b200" in low_combo or "hgx" in low_combo or "-ctr-" in low_combo
                        ):
                            grp["trays"].append((name_v, hn_v, u_num, seq_num, has_seq, dev_name))
            finally:
                wb_p2p.close()
        except Exception:
            pass

    diagnostics: list[str] = []
    if not found_basicdata and not rack_groups:
        rack_tok_re = re.compile(r"((?:\d+[-_])?r\d+rack\d+|\b\d+r\d+\b)", re.I)
        for hn, tp in all_csv_hosts:
            m_rt = rack_tok_re.search(hn)
            if not m_rt:
                continue
            rtag = m_rt.group(1).casefold()
            grp = rack_groups.setdefault(rtag, {"tors": [], "trays": [], "nvl": [], "tags": []})
            m_tail = re.search(r"(\d+)(?:\D*)$", hn.split(".")[0])
            idx_n = int(m_tail.group(1)) if m_tail else 0
            if tp in {"eth", "eth_spx", "spx"} and ("oob" in hn.casefold() or "tor" in hn.casefold()):
                grp["tors"].append(("", hn, 0, idx_n, idx_n > 0, hn))
            elif tp == "nvl":
                grp["nvl"].append(("", hn, 0, idx_n, idx_n > 0, hn))
        if rack_groups:
            diagnostics.append("BasicData absent; compute tray slots cannot be inferred from switch CSVs alone")

    def _tor_slot_for(item: tuple[str, str, int, int, bool, str], n_tors: int) -> Optional[int]:
        nm, hn, _u, sq, has_sq, _dev = item
        for tok in (nm, hn):
            sk = tok.split(".")[0]
            m_t = re.search(r"-(?:oob|tor)-?0*([1-9]\d*)$", sk, re.I)
            if m_t and 1 <= int(m_t.group(1)) <= max(n_tors, 1):
                return int(m_t.group(1))
        if has_sq and 1 <= sq <= max(n_tors, 1):
            return sq
        return None

    def _nvl_slot_for(item: tuple[str, str, int, int, bool, str], n_nvls: int) -> Optional[int]:
        nm, hn, _u, sq, has_sq, _dev = item
        for tok in (hn, nm):
            sk = tok.split(".")[0]
            m_n = re.search(r"-(?:sw|nvl|nvsw)-?0*([1-9]\d*)$", sk, re.I)
            if m_n:
                return int(m_n.group(1))
        if has_sq and 1 <= sq <= max(n_nvls, 1):
            return sq
        return None

    def _tray_slot_for(item: tuple[str, str, int, int, bool, str], n_trays: int) -> Optional[int]:
        nm, hn, _u, sq, has_sq, _dev = item
        for tok in (nm, hn):
            sk = tok.split(".")[0]
            m_c = re.search(r"-(?:ct|ctr|tray)-?0*([1-9]\d*)$", sk, re.I)
            if m_c and 1 <= int(m_c.group(1)) <= max(n_trays, 1):
                return int(m_c.group(1))
        if has_sq and 1 <= sq <= max(n_trays, 1):
            return sq
        return None

    out_links: list[tuple[str, str, str, str]] = []
    racks_report: dict[str, dict[str, Any]] = {}

    for rtag in sorted(rack_groups, key=_natural_sort_parts):
        grp = rack_groups[rtag]
        sample_names = [it[5] for it in grp["trays"][:1]] + [it[5] for it in grp["nvl"][:1]] + [
            h for _, h in nvl_by_rack.get(rtag, [])[:1]
        ]
        tag_text = (" ".join(grp["tags"]) + " " + " ".join(sample_names)).strip()

        candidate_rules: list[dict[str, str]] = []
        for rule in active_rules:
            tpl_name = rule["template_name"]
            if not templates_by_name.get(tpl_name.casefold()):
                continue
            kw = rule.get("keyword", "").casefold()
            n_trays = int(rule.get("trays", "18") or "0")
            n_tors = int(rule.get("tors", "2") or "0")
            if kw:
                if not re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", tag_text.casefold()):
                    continue
                if n_trays > 0 and not grp["trays"]:
                    continue
                if n_tors > 0 and not grp["tors"]:
                    continue
            else:
                if len(grp["tors"]) != n_tors or len(grp["trays"]) != n_trays:
                    continue
            candidate_rules.append(rule)

        if not candidate_rules:
            continue
        if len(candidate_rules) > 1:
            names_s = ", ".join(r["template_name"] for r in candidate_rules)
            diagnostics.append(f"rack {rtag}: ambiguous matching active OEM_Rules ({names_s}); skipped")
            racks_report[rtag] = {
                "template_name": "",
                "complete": False,
                "status": "ambiguous_template",
                "bound_slots": {},
                "missing_slots": [],
                "duplicate_slots": [],
                "occupied_ports_skipped": [],
                "emitted_link_count": 0,
            }
            continue

        rule = candidate_rules[0]
        tpl_name = rule["template_name"]
        n_trays = int(rule.get("trays", "18") or "0")
        n_tors = int(rule.get("tors", "2") or "0")
        n_nvls = int(rule.get("nvswitches", "0") or "0")
        psu_mode = rule.get("psu_mode", "auto").casefold()
        tpl_rows = templates_by_name.get(tpl_name.casefold(), [])

        duplicate_slots: list[str] = []

        def _bind_category(
            pairs: list[tuple[Optional[int], str]],
            prefix: str,
            max_slot: int,
        ) -> dict[int, str]:
            by_slot: dict[int, dict[str, str]] = {}
            for slot_idx, dev_hn in pairs:
                if slot_idx is None or slot_idx < 1 or (max_slot > 0 and slot_idx > max_slot):
                    diagnostics.append(f"rack {rtag}: {dev_hn} has invalid/unrecognized {prefix} slot {slot_idx!r}")
                    continue
                sk = dev_hn.split(".")[0].casefold()
                slot_bucket = by_slot.setdefault(slot_idx, {})
                # Prefer fuller FQDN/canonical spelling for the SAME short hostname
                if sk not in slot_bucket or len(dev_hn) > len(slot_bucket[sk]):
                    slot_bucket[sk] = dev_hn
            resolved: dict[int, str] = {}
            for s_idx in sorted(by_slot):
                bucket = by_slot[s_idx]
                if len(bucket) > 1:
                    dup_lbl = "TOR_A" if (prefix == "TOR" and s_idx == 1) else (
                        "TOR_B" if (prefix == "TOR" and s_idx == 2) else f"{prefix}_{s_idx:02d}"
                    )
                    duplicate_slots.append(dup_lbl)
                    diagnostics.append(
                        f"rack {rtag}: duplicate slot {dup_lbl} claimed by {sorted(bucket.values())}"
                    )
                else:
                    resolved[s_idx] = next(iter(bucket.values()))
            return resolved

        # 1) ToRs
        raw_tor_slots = [(_tor_slot_for(it, n_tors), it[5]) for it in grp["tors"]]
        if raw_tor_slots and all(s is None for s, _ in raw_tor_slots):
            dedup_tors: list[str] = []
            seen_t_sk: set[str] = set()
            for _, _, u_v, sq_v, _, d_v in sorted(grp["tors"], key=lambda x: (x[2], x[3], _natural_sort_parts(x[5]))):
                tsk = d_v.split(".")[0].casefold()
                if tsk not in seen_t_sk:
                    seen_t_sk.add(tsk)
                    dedup_tors.append(d_v)
            if len(dedup_tors) == n_tors:
                raw_tor_slots = [(i, h) for i, h in enumerate(dedup_tors, start=1)]
        tor_map = _bind_category(raw_tor_slots, "TOR", n_tors)

        # 2) Compute Trays
        raw_tray_slots = [(_tray_slot_for(it, n_trays), it[5]) for it in grp["trays"]]
        if raw_tray_slots and all(s is None for s, _ in raw_tray_slots):
            # Fallback when no `-ct-XX` or `Seq`: check per-rack trailing numbers 1..n_trays, else exact count == n_trays
            tail_nums: list[tuple[Optional[int], str]] = []
            for it in grp["trays"]:
                m_tn = re.search(r"-(?:gpu-[a-z0-9]+|node|srv)-0*([1-9]\d*)$", it[5].split(".")[0], re.I)
                tail_nums.append((int(m_tn.group(1)) if m_tn else None, it[5]))
            if all(s is not None and 1 <= s <= n_trays for s, _ in tail_nums):
                raw_tray_slots = tail_nums
            else:
                dedup_trays: list[str] = []
                seen_tr_sk: set[str] = set()
                for _, _, u_v, sq_v, _, d_v in sorted(grp["trays"], key=lambda x: (x[2], x[3], _natural_sort_parts(x[5]))):
                    trsk = d_v.split(".")[0].casefold()
                    if trsk not in seen_tr_sk:
                        seen_tr_sk.add(trsk)
                        dedup_trays.append(d_v)
                if len(dedup_trays) == n_trays:
                    raw_tray_slots = [(i, h) for i, h in enumerate(dedup_trays, start=1)]
        tray_map = _bind_category(raw_tray_slots, "TRAY", n_trays)

        # 3) NVSwitches: combine CSV `nvl_by_rack` + `BasicData` `grp["nvl"]` preserving actual slot numbers!
        raw_nvl_slots: list[tuple[Optional[int], str]] = list(nvl_by_rack.get(rtag, []))
        for it in grp["nvl"]:
            raw_nvl_slots.append((_nvl_slot_for(it, n_nvls), it[5]))
        nvl_map = _bind_category(raw_nvl_slots, "NVSW", n_nvls)

        # 4) PowerShelves: extract actual slot BEFORE filtering external PSUs!
        psu_map: dict[int, str] = {}
        if psu_mode not in {"none", "no"}:
            raw_psu_slots: list[tuple[Optional[int], str]] = []
            for p_slot, p_hn in psu_by_rack.get(rtag, []):
                p_cf = p_hn.casefold()
                p_sk = p_hn.split(".")[0].casefold()
                if psu_mode == "auto" and (p_cf in external_psu_names or p_sk in external_psu_names):
                    continue
                raw_psu_slots.append((p_slot, p_hn))
            psu_map = _bind_category(raw_psu_slots, "PSU", 0)

        missing_slots: list[str] = []
        for idx_t in range(1, n_tors + 1):
            if idx_t not in tor_map:
                missing_slots.append("TOR_A" if idx_t == 1 else ("TOR_B" if idx_t == 2 else f"TOR_{idx_t:02d}"))
        for idx_tr in range(1, n_trays + 1):
            if idx_tr not in tray_map:
                missing_slots.append(f"TRAY_{idx_tr:02d}")
        for idx_nv in range(1, n_nvls + 1):
            if idx_nv not in nvl_map:
                missing_slots.append(f"NVSW_{idx_nv:02d}")

        if duplicate_slots:
            racks_report[rtag] = {
                "template_name": tpl_name,
                "complete": False,
                "status": "conflict",
                "bound_slots": {},
                "missing_slots": missing_slots,
                "duplicate_slots": sorted(set(duplicate_slots), key=_natural_sort_parts),
                "occupied_ports_skipped": [],
                "emitted_link_count": 0,
            }
            continue

        if missing_slots:
            diagnostics.append(f"rack {rtag}: incomplete intra-rack slots (missing {', '.join(missing_slots)})")

        vars_cf: dict[str, str] = {}
        bound_slots_display: dict[str, str] = {}
        for idx_t, t_hn in sorted(tor_map.items()):
            if idx_t == 1:
                vars_cf["tor_a"] = t_hn
                bound_slots_display["TOR_A"] = t_hn
            elif idx_t == 2:
                vars_cf["tor_b"] = t_hn
                bound_slots_display["TOR_B"] = t_hn
            vars_cf[f"tor_{idx_t:02d}"] = t_hn
            vars_cf[f"tor_{idx_t}"] = t_hn
        for idx_tr, tr_hn in sorted(tray_map.items()):
            vars_cf[f"tray_{idx_tr:02d}"] = tr_hn
            vars_cf[f"tray_{idx_tr}"] = tr_hn
            bound_slots_display[f"TRAY_{idx_tr:02d}"] = tr_hn
        for idx_nv, nv_hn in sorted(nvl_map.items()):
            vars_cf[f"nvsw_{idx_nv:02d}"] = nv_hn
            vars_cf[f"nvsw_{idx_nv}"] = nv_hn
            bound_slots_display[f"NVSW_{idx_nv:02d}"] = nv_hn
        for idx_p, p_hn in sorted(psu_map.items()):
            vars_cf[f"psu_{idx_p:02d}"] = p_hn
            vars_cf[f"psu_{idx_p}"] = p_hn
            bound_slots_display[f"PSU_{idx_p:02d}"] = p_hn

        rack_emitted = 0
        occupied_skipped: list[tuple[str, str]] = []
        for raw_sw, raw_sp, raw_pd, raw_pp in tpl_rows:
            sw = _substitute_rack_vars(raw_sw, vars_cf)
            sp = _substitute_rack_vars(raw_sp, vars_cf)
            pd_dev = _substitute_rack_vars(raw_pd, vars_cf)
            pp = _substitute_rack_vars(raw_pp, vars_cf)
            if sw and sp and pd_dev and pp:
                if (sw.split(".")[0].casefold(), sp.casefold()) in occupied_main_ports:
                    occupied_skipped.append((sw, sp))
                    continue
                out_links.append((sw, sp, pd_dev, pp))
                rack_emitted += 1

        is_complete = (len(missing_slots) == 0 and len(duplicate_slots) == 0)
        racks_report[rtag] = {
            "template_name": tpl_name,
            "complete": is_complete,
            "status": "complete" if is_complete else "partial",
            "bound_slots": bound_slots_display,
            "missing_slots": missing_slots,
            "duplicate_slots": [],
            "occupied_ports_skipped": occupied_skipped,
            "emitted_link_count": rack_emitted,
        }

    return {
        "mode": "auto_oem_rules",
        "links": out_links,
        "racks": racks_report,
        "diagnostics": diagnostics,
    }


def inspect_intra_rack_binding(
    workbook_path: Path,
    *,
    project_dir: Optional[Path] = None,
    allow_plain_link_sheets: bool = True,
) -> dict[str, Any]:
    """Inspect and expand `Rack_Templates` + `Rack_Instances` / `OEM_Rules` with per-rack slot completeness."""
    path, raw_bytes, _digest = _read_verified_xlsx_bytes(workbook_path)
    eff_proj = project_dir
    if eff_proj is None:
        if (path.parent / "02-devices_config.csv").is_file():
            eff_proj = path.parent
        elif path.parent.name.casefold() == "p2p" and (path.parent.parent / "02-devices_config.csv").is_file():
            eff_proj = path.parent.parent
    strike_by_sheet = _extract_strikethrough_cells(raw_bytes)
    wb = openpyxl.load_workbook(BytesIO(raw_bytes), read_only=True, data_only=True)
    try:
        norm_sheet_map = {
            re.sub(r"[\s-]+", "_", name.strip()).casefold(): name
            for name in wb.sheetnames
        }
        tpl_sheet_key = next((k for k in ("rack_templates", "wildcard_rack_template") if k in norm_sheet_map), None)
        inst_sheet_key = next((k for k in ("rack_instances", "wildcard_rack_instances") if k in norm_sheet_map), None)
        if tpl_sheet_key is not None:
            templates_by_name: dict[str, list[tuple[str, str, str, str]]] = {}
            default_tpl_key = ""

            def _parse_tpl_ws(ws_obj, s_name: str, forced_tpl_name: str = "") -> None:
                nonlocal default_tpl_key
                t_strike = strike_by_sheet.get(s_name, frozenset())
                t_hdr: dict[str, int] = {}
                for r_no, r_vals in enumerate(ws_obj.iter_rows(values_only=True), start=1):
                    if not r_vals or all(_clean_cell(v) == "" for v in r_vals):
                        continue
                    first_tok = _clean_cell(r_vals[0])
                    if first_tok.startswith("#"):
                        continue
                    if not t_hdr:
                        for c_i, v in enumerate(r_vals):
                            hk = re.sub(r"[\s-]+", "_", _clean_cell(v)).casefold()
                            if hk:
                                t_hdr[hk] = c_i
                        continue
                    tn_col = t_hdr.get("template_name")
                    tname = forced_tpl_name or (_clean_cell(r_vals[tn_col]) if tn_col is not None and tn_col < len(r_vals) else "default")
                    if not tname:
                        tname = "default"
                    sw_col = t_hdr.get("switch_role", t_hdr.get("switch", 1 if tn_col is not None else 0))
                    sp_col = t_hdr.get("switch_port", 2 if tn_col is not None else 1)
                    ps_col = t_hdr.get("peer_slot", t_hdr.get("peer_device", t_hdr.get("peer", 4 if tn_col is not None else 3)))
                    pp_col = t_hdr.get("peer_port", 5 if tn_col is not None else 4)
                    key_cols = (sw_col, sp_col, ps_col, pp_col)
                    if t_strike and any((r_no, ci) in t_strike and ci < len(r_vals) and _clean_cell(r_vals[ci]) for ci in key_cols):
                        continue
                    vals_4 = tuple(_clean_cell(r_vals[ci]) if ci < len(r_vals) else "" for ci in key_cols)
                    if all(classify_cell_token(x) == "real" for x in vals_4):
                        tk = tname.casefold()
                        if not default_tpl_key:
                            default_tpl_key = tk
                        templates_by_name.setdefault(tk, []).append(vals_4)  # type: ignore[arg-type]

            _parse_tpl_ws(wb[norm_sheet_map[tpl_sheet_key]], norm_sheet_map[tpl_sheet_key])
            for raw_sn in wb.sheetnames:
                if raw_sn.strip().casefold().startswith("template_"):
                    _parse_tpl_ws(wb[raw_sn], raw_sn, forced_tpl_name=raw_sn.strip()[9:])

            oem_rules: list[dict[str, str]] = []
            if "oem_rules" in norm_sheet_map:
                ws_r = wb[norm_sheet_map["oem_rules"]]
                r_hdr: dict[str, int] = {}
                for r_vals in ws_r.iter_rows(values_only=True):
                    if not r_vals or all(_clean_cell(v) == "" for v in r_vals):
                        continue
                    if _clean_cell(r_vals[0]).startswith("#"):
                        continue
                    if not r_hdr:
                        for c_i, v in enumerate(r_vals):
                            hk = re.sub(r"[\s-]+", "_", _clean_cell(v)).casefold()
                            if hk:
                                r_hdr[hk] = c_i
                        continue
                    tn = _clean_cell(r_vals[r_hdr["template_name"]]) if "template_name" in r_hdr and r_hdr["template_name"] < len(r_vals) else ""
                    if tn:
                        oem_rules.append({
                            "template_name": tn,
                            "keyword": _clean_cell(r_vals[r_hdr["device_type_keyword"]]) if "device_type_keyword" in r_hdr and r_hdr["device_type_keyword"] < len(r_vals) else "",
                            "trays": _clean_cell(r_vals[r_hdr["trays_per_rack"]]) if "trays_per_rack" in r_hdr and r_hdr["trays_per_rack"] < len(r_vals) else "18",
                            "tors": _clean_cell(r_vals[r_hdr["tors_per_rack"]]) if "tors_per_rack" in r_hdr and r_hdr["tors_per_rack"] < len(r_vals) else "2",
                            "nvswitches": _clean_cell(r_vals[r_hdr["nvswitches_per_rack"]]) if "nvswitches_per_rack" in r_hdr and r_hdr["nvswitches_per_rack"] < len(r_vals) else "0",
                            "psu_mode": _clean_cell(r_vals[r_hdr["powershelves_mode"]]) if "powershelves_mode" in r_hdr and r_hdr["powershelves_mode"] < len(r_vals) else "auto",
                            "default_active": _clean_cell(r_vals[r_hdr["default_active"]]) if "default_active" in r_hdr and r_hdr["default_active"] < len(r_vals) else "yes",
                        })

            out_links: list[tuple[str, str, str, str]] = []
            active_instance_count = 0
            if inst_sheet_key is not None:
                inst_name = norm_sheet_map[inst_sheet_key]
                inst_strike = strike_by_sheet.get(inst_name, frozenset())
                ws_inst = wb[inst_name]
                inst_hdr: list[tuple[int, str]] = []
                for r_no, r_vals in enumerate(ws_inst.iter_rows(values_only=True), start=1):
                    if not r_vals or all(_clean_cell(v) == "" for v in r_vals):
                        continue
                    first_cell = _clean_cell(r_vals[0])
                    if first_cell.startswith("#"):
                        continue
                    if not inst_hdr:
                        for c_i, v in enumerate(r_vals):
                            hk = re.sub(r"[\s-]+", "_", _clean_cell(v)).strip("_")
                            if hk:
                                inst_hdr.append((c_i, hk))
                        continue
                    if inst_strike and any(
                        (r_no, c_i) in inst_strike and c_i < len(r_vals) and _clean_cell(r_vals[c_i])
                        for c_i, _ in inst_hdr
                    ):
                        continue
                    vars_cf: dict[str, str] = {}
                    chosen_tpl = default_tpl_key
                    for c_i, col_name in inst_hdr:
                        cell_txt = _clean_cell(r_vals[c_i]) if c_i < len(r_vals) else ""
                        if not cell_txt or classify_cell_token(cell_txt) != "real":
                            continue
                        col_cf = col_name.casefold()
                        if col_cf == "template_name":
                            chosen_tpl = cell_txt.casefold()
                        elif col_cf.endswith("_pattern") or col_cf.endswith("_list"):
                            prefix = col_cf.rsplit("_", 1)[0]
                            items = _expand_bracket_or_csv_pattern(cell_txt)
                            for idx_1, item_val in enumerate(items, start=1):
                                vars_cf[f"{prefix}_{idx_1:02d}"] = item_val
                                vars_cf[f"{prefix}_{idx_1}"] = item_val
                                if len(items) >= 100:
                                    vars_cf[f"{prefix}_{idx_1:03d}"] = item_val
                        else:
                            vars_cf[col_cf] = cell_txt
                    if not vars_cf:
                        continue
                    active_instance_count += 1
                    for raw_sw, raw_sp, raw_pd, raw_pp in templates_by_name.get(chosen_tpl, ()):
                        sw = _substitute_rack_vars(raw_sw, vars_cf)
                        sp = _substitute_rack_vars(raw_sp, vars_cf)
                        pd_dev = _substitute_rack_vars(raw_pd, vars_cf)
                        pp = _substitute_rack_vars(raw_pp, vars_cf)
                        if sw and sp and pd_dev and pp:
                            out_links.append((sw, sp, pd_dev, pp))

            if active_instance_count == 0 and oem_rules:
                return _auto_bind_intra_rack_from_project(eff_proj, oem_rules, templates_by_name)
            return {"mode": "instances", "links": out_links, "racks": {}, "diagnostics": []}

        if not allow_plain_link_sheets:
            return {"mode": "empty", "links": [], "racks": {}, "diagnostics": []}

        plain_links: list[tuple[str, str, str, str]] = []
        skip_exact = {"basicdata", "dc floor layout", "nodes", "server profile", "readme", "cover", "oem_rules"}
        for sheet_name in wb.sheetnames:
            scf = sheet_name.strip().casefold()
            if scf in skip_exact or scf.startswith("summary"):
                continue
            ws = wb[sheet_name]
            sheet_rows: list[tuple[int, dict[int, str]]] = []
            for row_number, raw_row in enumerate(ws.iter_rows(values_only=True), start=1):
                if not raw_row:
                    continue
                vals = {ci: _clean_cell(cv) for ci, cv in enumerate(raw_row) if _clean_cell(cv)}
                if vals:
                    sheet_rows.append((row_number, vals))
            layout = _detect_sheet_layout(sheet_rows)
            if layout is None:
                continue
            src_name_col = layout.src_side.names[-1]
            dst_name_col = layout.dst_side.names[-1]
            src_port_col = layout.src_side.port
            dst_port_col = layout.dst_side.port
            sh_strike = strike_by_sheet.get(sheet_name, frozenset())
            for row_number, vals in sheet_rows:
                if row_number <= layout.header_row_1based:
                    continue
                cols_4 = (src_name_col, src_port_col, dst_name_col, dst_port_col)
                if sh_strike and any((row_number, ci) in sh_strike and bool(vals.get(ci, "")) for ci in cols_4):
                    continue
                s_dev, s_port, d_dev, d_port = (vals.get(ci, "") for ci in cols_4)
                if all(classify_cell_token(x) == "real" for x in (s_dev, s_port, d_dev, d_port)):
                    plain_links.append((s_dev, s_port, d_dev, d_port))
        return {"mode": "plain_sheets", "links": plain_links, "racks": {}, "diagnostics": []}
    finally:
        wb.close()


def load_intra_rack_links(
    workbook_path: Path,
    *,
    project_dir: Optional[Path] = None,
    allow_plain_link_sheets: bool = True,
) -> list[tuple[str, str, str, str]]:
    """Expand multi-OEM `Rack_Templates` + `Rack_Instances` / `OEM_Rules` (or legacy/plain sheets) into `(sw, sw_port, peer, peer_port)`."""
    return list(
        inspect_intra_rack_binding(
            workbook_path,
            project_dir=project_dir,
            allow_plain_link_sheets=allow_plain_link_sheets,
        )["links"]
    )


def _resolve_single_hop_alias_file(aliases_path: Path) -> tuple[Optional[Path], int]:
    """Resolve optional single-hop symlink for `04-device-aliases.csv`; return `(None, 0o644)` when missing."""
    file_path = Path(aliases_path)
    try:
        outer_stat = file_path.lstat()
    except FileNotFoundError:
        return None, 0o644

    if stat.S_ISLNK(outer_stat.st_mode):
        link_target = os.readlink(file_path)
        open_target = Path(link_target) if os.path.isabs(link_target) else (file_path.parent / link_target)
        try:
            target_stat = open_target.lstat()
        except FileNotFoundError:
            return None, 0o644
        if stat.S_ISLNK(target_stat.st_mode):
            raise ConversionError(f"{file_path}: multi-hop leaf symlink chain is not allowed")
        if not stat.S_ISREG(target_stat.st_mode):
            raise ConversionError(f"{file_path}: symlink target is not a regular file")
        return open_target, (stat.S_IMODE(target_stat.st_mode) or 0o644)

    if stat.S_ISREG(outer_stat.st_mode):
        return file_path, (stat.S_IMODE(outer_stat.st_mode) or 0o644)

    raise ConversionError(f"{file_path}: not a regular file")


def _p2p_alias_lock_path(target_path: Path) -> Path:
    monitor_out = target_path.parent / "99-output-monitor"
    if monitor_out.is_dir() and not monitor_out.is_symlink():
        return monitor_out / ".alias-extractor.lock"
    digest = hashlib.sha256(str(target_path).encode("utf-8")).hexdigest()[:24]
    tmp_root = Path(os.environ.get("TMPDIR", "/tmp"))
    return tmp_root / f".http-alias-extractor-{os.geteuid()}-{digest}.lock"


def _format_p2p_source_csv_row(
    raw_p2p: str,
    raw_alias: str,
    *,
    raw_generator: str = "",
    header_columns: int = 3,
    newline: str = "\n",
) -> bytes:
    buf = StringIO()
    writer = csv.writer(buf, lineterminator=newline)
    if header_columns >= 4:
        writer.writerow(["p2p", raw_p2p, raw_alias, raw_generator])
    else:
        writer.writerow(["p2p", raw_p2p, raw_alias])
    return buf.getvalue().encode("utf-8")


def sync_p2p_source_aliases(
    aliases_path: Path,
    p2p_pairs: Sequence[tuple[str, str]],
) -> bool:
    """Idempotently replace `source == 'p2p'` rows in-place when `04-device-aliases.csv` has `has_source_column=True`.

    - Retires stale P2P rack aliases automatically while preserving `bcm`, `vast`, `manual*`, `auto*`,
      comments, and blank lines 100% intact.
    - Performs zero disk writes (`return False`) when target is missing, uses legacy no-source header,
      or has no effective change.
    """
    desired_by_norm_p2p: dict[str, tuple[str, str, str]] = {}
    for raw_p2p, raw_alias in p2p_pairs:
        p_str = str(raw_p2p or "").strip()
        a_str = str(raw_alias or "").strip()
        if not p_str or not a_str:
            continue
        norm_p = device_identity.normalize_alias_token(p_str)
        norm_a = device_identity.normalize_alias_token(a_str)
        if not norm_p or not norm_a or norm_p == norm_a:
            continue
        prev = desired_by_norm_p2p.get(norm_p)
        if prev is not None:
            if prev[2] != norm_a:
                raise ConversionError(
                    f"conflicting source=p2p aliases for device {p_str!r}: {prev[1]!r} vs {a_str!r}"
                )
            continue
        desired_by_norm_p2p[norm_p] = (p_str, a_str, norm_a)

    open_target, existing_mode = _resolve_single_hop_alias_file(Path(aliases_path))
    if open_target is None:
        return False

    lock_file = _p2p_alias_lock_path(open_target)
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(lock_file, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        open_target, existing_mode = _resolve_single_hop_alias_file(Path(aliases_path))
        if open_target is None:
            return False

        raw_existing = open_target.read_bytes()
        existing_snap = device_identity.parse_device_aliases_bytes(
            raw_existing, source_path=open_target
        )
        if not existing_snap.has_source_column or existing_snap.state == "invalid_header":
            return False

        raw_byte_lines = device_identity._PHYSICAL_LINE_RE.findall(raw_existing)
        newline = "\r\n" if b"\r\n" in raw_existing else "\n"
        text_lines = [
            (
                raw_line[len(device_identity._UTF8_BOM):].decode("utf-8")
                if idx == 0 and raw_line.startswith(device_identity._UTF8_BOM)
                else raw_line.decode("utf-8")
            )
            for idx, raw_line in enumerate(raw_byte_lines)
        ]

        kept_segments: list[bytes] = []
        first_p2p_slot: Optional[int] = None
        first_auto_slot: Optional[int] = None
        raw_p2p_record_count = 0
        existing_p2p_gen_by_canon: dict[str, str] = {}
        existing_p2p_raw_pairs: list[tuple[str, str]] = []

        saw_header = False
        in_legacy_auto = False
        legacy_auto_first_row = False
        legacy_auto_has_source = True

        idx = 0
        total = len(text_lines)
        while idx < total:
            stripped = text_lines[idx].strip()
            if not stripped:
                kept_segments.append(raw_byte_lines[idx])
                idx += 1
                continue
            if stripped == device_identity.AUTO_ALIAS_SECTION_MARKER:
                if first_auto_slot is None:
                    first_auto_slot = len(kept_segments)
                if not in_legacy_auto:
                    in_legacy_auto = True
                    legacy_auto_first_row = True
                kept_segments.append(raw_byte_lines[idx])
                idx += 1
                continue
            if stripped.startswith("#"):
                kept_segments.append(raw_byte_lines[idx])
                idx += 1
                continue

            row, consumed = device_identity._read_single_csv_record(text_lines, idx)
            rec_bytes = b"".join(raw_byte_lines[idx:idx + consumed])
            idx += consumed

            if not saw_header:
                saw_header = True
                kept_segments.append(rec_bytes)
                continue

            if in_legacy_auto and legacy_auto_first_row:
                legacy_auto_first_row = False
                folded = tuple(c.strip().casefold() for c in row)
                if folded in device_identity.SUPPORTED_ALIAS_HEADERS:
                    legacy_auto_has_source = bool(folded and folded[0] == "source")
                    kept_segments.append(rec_bytes)
                    continue

            if in_legacy_auto and not legacy_auto_has_source:
                norm_src = "auto"
            else:
                norm_src = row[0].strip().casefold() if row else ""

            if norm_src == "p2p":
                raw_p2p_record_count += 1
                if first_p2p_slot is None:
                    first_p2p_slot = len(kept_segments)
                ep = row[1].strip() if len(row) > 1 else ""
                ea = row[2].strip() if len(row) > 2 else ""
                eg = row[3].strip() if len(row) > 3 else ""
                enp = device_identity.normalize_alias_token(ep) if ep else ""
                if enp and eg:
                    existing_p2p_gen_by_canon.setdefault(enp, eg)
                existing_p2p_raw_pairs.append((ep, ea))
                continue

            if device_identity.is_auto_alias_source(norm_src) and first_auto_slot is None:
                first_auto_slot = len(kept_segments)
            kept_segments.append(rec_bytes)

        non_p2p_bytes = b"".join(kept_segments)
        non_p2p_snap = device_identity.parse_device_aliases_bytes(
            non_p2p_bytes, source_path=open_target
        )
        p2p_had_diags = len(existing_snap.diagnostics) > len(non_p2p_snap.diagnostics)

        existing_active_p2p = {
            (
                device_identity.normalize_alias_token(rp),
                device_identity.normalize_alias_token(ra),
            )
            for rp, ra, _rg in existing_snap.by_source.get("p2p", ())
            if device_identity.normalize_alias_token(rp) and device_identity.normalize_alias_token(ra)
        }
        desired_active_p2p = {(np, val[2]) for np, val in desired_by_norm_p2p.items()}
        desired_raw_set = {(val[0], val[1]) for val in desired_by_norm_p2p.values()}

        if (
            not p2p_had_diags
            and raw_p2p_record_count == len(desired_active_p2p)
            and existing_active_p2p == desired_active_p2p
            and set(existing_p2p_raw_pairs) == desired_raw_set
        ):
            return False

        ordered_desired = [
            (np, desired_by_norm_p2p[np][0], desired_by_norm_p2p[np][1])
            for np in sorted(desired_by_norm_p2p, key=lambda k: (k, desired_by_norm_p2p[k][2]))
        ]
        p2p_chunks = [
            _format_p2p_source_csv_row(
                raw_p,
                raw_a,
                raw_generator=existing_p2p_gen_by_canon.get(np, ""),
                header_columns=existing_snap.header_columns,
                newline=newline,
            )
            for np, raw_p, raw_a in ordered_desired
        ]

        insert_at = (
            first_p2p_slot
            if first_p2p_slot is not None
            else (first_auto_slot if first_auto_slot is not None else len(kept_segments))
        )
        before_chunks = list(kept_segments[:insert_at])
        after_chunks = list(kept_segments[insert_at:])
        if p2p_chunks and before_chunks and not before_chunks[-1].endswith((b"\n", b"\r")):
            before_chunks.append(newline.encode("utf-8"))
        candidate_bytes = b"".join([*before_chunks, *p2p_chunks, *after_chunks])
        if candidate_bytes == raw_existing:
            return False

        verified_snap = device_identity.parse_device_aliases_bytes(
            candidate_bytes, source_path=open_target
        )
        base_fatals = sum(
            1 for d in non_p2p_snap.diagnostics if d.reason in device_identity.FATAL_ALIAS_DIAGNOSTIC_CODES
        )
        new_fatals = [
            d for d in verified_snap.diagnostics if d.reason in device_identity.FATAL_ALIAS_DIAGNOSTIC_CODES
        ]
        if len(new_fatals) > base_fatals:
            raise ConversionError(
                f"refusing to write source=p2p aliases that introduce fatal diagnostics: {new_fatals!r}"
            )

        _atomic_write_regular_bytes(open_target, candidate_bytes, mode=existing_mode)
        return True
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


__all__ = [
    "ALL_LINKS_CSV_HEADERS",
    "AUXILIARY_SHEET_NAMES",
    "BLANK_OR_ERROR_TOKENS",
    "ConversionError",
    "DEFAULT_OOB_MANAGEMENT_PORTS",
    "DeviceLocationEntry",
    "EXCEL_ERROR_TOKENS",
    "INTENTIONAL_EMPTY_TOKENS",
    "INTRA_RACK_SCHEMA",
    "INTRA_RACK_SCHEMA_VERSION",
    "INTRA_RACK_SHEET_NAME",
    "IntraRackRule",
    "IntraRackSheetModel",
    "LOCATION_JSON_SCHEMA",
    "LOCATION_JSON_SCHEMA_VERSION",
    "LocationMap",
    "LocationRecord",
    "MAX_LOCATION_JSON_BYTES",
    "MAX_XLSX_ENTRIES",
    "MAX_XLSX_UNCOMPRESSED_BYTES",
    "MAX_XLSX_XML_BYTES",
    "METADATA_SHEET_NAMES",
    "NAMED_LOCATION_WILDCARD_TOKENS",
    "P2PStandardizedModel",
    "RawEndpoint",
    "ResolvedOobBinding",
    "SheetParseSummary",
    "StandardizedEndpoint",
    "StandardizedLinkRow",
    "StandardizedWorkbook",
    "classify_cell_token",
    "classify_raw_endpoint",
    "discover_latest_intra_rack_workbook",
    "extract_basicdata_locations",
    "extract_intra_rack_sheet",
    "inspect_intra_rack_binding",
    "is_intra_rack_sheet_name",
    "load_intra_rack_links",
    "lookup_device_location",
    "match_endpoint_device",
    "natural_location_sort_key",
    "normalize_su_pod",
    "read_location_json",
    "resolve_device_oob_binding",
    "resolve_oob_bindings",
    "standardize_p2p_workbook",
    "strip_location_prefixes",
    "sync_p2p_source_aliases",
    "validate_xlsx_archive",
    "write_all_links_report_csv",
    "write_location_json",
]
