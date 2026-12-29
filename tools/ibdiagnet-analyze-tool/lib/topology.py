"""Topology-plan parsing, normalization, comparison, and CVT wire-payload helpers.

The public API separates four concerns:

* :func:`build_actual_links` parses an ibdiagnet2 snapshot.
* :func:`parse_plan` accepts either the legacy P2P workbook schema or CVT.
* :func:`compare_links` compares normalized endpoint keys while preserving
  original display values for the report.
* :func:`build_cvt_payload_from_ibdiagnet` / :func:`build_cvt_payload_from_iblinkinfo`
  and :func:`compare_cvt_payloads` produce and audit deterministic wire-format
  ``ib-cvt.json`` records without invoking ``generate_report.py`` or re-reading XLSX.
"""

from __future__ import annotations

from collections import Counter, defaultdict
import csv
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
import hashlib
import io
import math
import os
import posixpath
import re
import tarfile
from typing import Any, Callable, Iterable, Mapping, Sequence
import unicodedata
import zipfile

import pandas as pd

from lib.connection import inspect_pm_counter_source
from lib.inventory import (
    NODE_TYPE_SWITCH,
    SHARP_AN,
    _normalize_guid,
    _parse_switch_name_asic,
    build_node_type_map,
    split_hca_desc,
)
from lib.parsers.db_csv import extract_section, is_xdr
from lib.parsers.iblinkinfo import ib_port_to_switch_port, parse_iblinkinfo
from lib.parsers.net_dump import parse_links
from lib.parsers.net_dump_ext import parse_links_ext
from lib.snapshot import (
    DataIncompleteError,
    snapshot_raw_archive_sha256,
    verify_xdr_aports_integrity,
)


PLAN_COLUMNS = [
    "SrcDevice", "SrcPort_Alias", "SrcPort",
    "DstDevice", "DstPort_Alias", "DstPort",
    "SrcType", "DstType", "Source-Ref",
]
LINK_COLUMNS = ["SrcDevice", "SrcPort", "DstDevice", "DstPort"]
UNRESOLVED_COLUMNS = LINK_COLUMNS + [
    "NeighborGUID", "NeighborDescription", "Reason",
]
LOOSE_MATCHING_COLUMNS = [
    "SrcDevice", "SrcPort_Alias", "SrcPort",
    "Expected_DstDevice", "Expected_DstPort_Alias", "Expected_DstPort",
    "Actual_DstDevice", "Actual_DstPort", "Actual_DstGUID",
    "Reason", "Source-Ref",
]

MEDIA_UNPLUGGED_REMEDIATION = "Insert, Reseat or Replace Cable/Transceiver"
MISWIRING_REMEDIATION = "Fix miswiring"
BER_REMEDIATION = "Pre-staging: Link Bit Error Rate is high. Reseat the connector."
_LOCAL_HCA_MISMATCH_GUIDANCE = (
    "Observed HCA differs from batch expectation; check local host configuration "
    "and do NOT modify the shared Server Profile."
)

_UNPROVISIONED_IMAGE_HOSTS: frozenset[str] = frozenset({
    "scout",
    "local",
    "scott",
    "ubuntu",
    "localhost",
    "localhost.localdomain",
})
_UNINIT_FACTORY_HCA_RE = re.compile(
    r"(?:^mt\d{4}\b|\bconnectx[-_\s]?\d*\b|\bmellanox\s+technologies\b)",
    re.IGNORECASE,
)
_REAL_HCA_PORT_TOKEN_RE = re.compile(
    r"^(?:mlx5_\d+|hca-\d+|ib[a-z0-9_]+|p\d+|port\d+)$",
    re.IGNORECASE,
)
_HCA_PORT_GUID_HEX_RE = re.compile(r"^(?:0[xX]([0-9a-fA-F]{1,16})|([0-9a-fA-F]{16}))$")
_HCA_PORT_GUID_COLON_RE = re.compile(
    r"^(?:[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){7}|[0-9a-fA-F]{4}(?::[0-9a-fA-F]{4}){3})$"
)
_DEFAULT_GB300_CX8_PORT_ALIASES: dict[str, str] = {
    "ibp3s0": "mlx5_0",
    "ibp2p3s0": "mlx5_1",
    "ibp16p3s0": "mlx5_2",
    "ibp18p3s0": "mlx5_3",
}
_CX8_DUAL_PORT_PAIRS: tuple[tuple[str, str], ...] = (
    ("mlx5_0", "mlx5_1"),
    ("mlx5_2", "mlx5_3"),
)
_CX8_SIBLING_GUID_STEP = 0x30

_RUN_TIMESTAMP_RE = re.compile(
    r"Running timestamp\s*:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}).*?([+-]\d{4})\s*$"
)
_IBLINK_SWITCH_HDR_RE = re.compile(
    r"^Switch:\s+\S+\s+MF0;([^:]+):.*?/U(\d+):\s*$", re.IGNORECASE
)
_IBLINK_SWITCH_PLAIN_HDR_RE = re.compile(
    r"^Switch:\s+\S+\s+(.+?):\s*$", re.IGNORECASE
)
_IBLINK_LINE_RE = re.compile(
    r"^\s*\d+\s+(\S+)\[([^\]]*)\]\s*==\(\s*(.*?)\s*\)==>", re.IGNORECASE
)
_IBLINK_REMOTE_PORT_RE = re.compile(r"\)==>\s*(?:\d+\s+)?([^\s\[]*)\s*\[([^\]]*)\]")
_QUOTED_RE = re.compile(r'"([^"]*)"')
_CABLE_HEADER_RE = re.compile(r"^Port=\d+\s+.*?Port Name=(.+?)\s*$", re.IGNORECASE)
_PM_HEADER_RE = re.compile(
    r"^APort=\d+\s+Host=(.*?)\s+Label=(\S+)\s+Lid=", re.IGNORECASE
)


@dataclass
class CvtNodeInfo:
    fabric_id: str
    rack: str
    unit: Any
    name: str
    node_type: str
    model: str
    server_profile: str
    managed: bool


@dataclass
class CvtRackInfo:
    data_hall: str
    scalable_unit: str


@dataclass
class CvtProfilePort:
    physical_port: str
    rdma_name: str
    custom_nic_name: str
    nic_os_name: str
    pci_address: str

    def aliases(self) -> list[str]:
        return [
            self.physical_port,
            self.rdma_name,
            self.custom_nic_name,
            self.nic_os_name,
        ]


@dataclass
class CvtPlannedLink:
    protocol: str
    a_node: str
    a_port: str
    a_module_pn: str
    a_connector: str
    a_mpo_connector: str
    z_node: str
    z_port: str
    z_mpo_connector: str
    source_ref: str
    source_line_number: int
    is_unchecked: bool = False
    is_conflict: bool = False


@dataclass
class CvtPlanMetadata:
    nodes: dict[str, CvtNodeInfo] = field(default_factory=dict)
    racks: dict[str, CvtRackInfo] = field(default_factory=dict)
    profiles: dict[str, list[CvtProfilePort]] = field(default_factory=dict)
    links: list[CvtPlannedLink] = field(default_factory=list)
    catalog: list[dict[str, str]] = field(default_factory=list)


@dataclass
class PlanResult:
    format_name: str
    links: pd.DataFrame = field(default_factory=lambda: pd.DataFrame(columns=PLAN_COLUMNS))
    incomplete: pd.DataFrame = field(default_factory=pd.DataFrame)
    duplicates: pd.DataFrame = field(default_factory=pd.DataFrame)
    mapping_failed: pd.DataFrame = field(default_factory=pd.DataFrame)
    endpoint_conflicts: pd.DataFrame = field(default_factory=pd.DataFrame)
    raw_count: int = 0
    unclassified: pd.DataFrame = field(default_factory=pd.DataFrame)
    cvt_data: CvtPlanMetadata | None = None

    def unchecked_links(self) -> pd.DataFrame:
        # Unclassified rows are removed before translation. A row with two
        # unknown ends, or two bad RDMA names, is still one physical wire.
        return pd.concat([self.unclassified, self.mapping_failed], ignore_index=True)


@dataclass
class ActualResult:
    links: pd.DataFrame = field(default_factory=lambda: pd.DataFrame(columns=LINK_COLUMNS))
    plane_faulty: pd.DataFrame = field(default_factory=lambda: pd.DataFrame(columns=LINK_COLUMNS))
    unresolved: pd.DataFrame = field(
        default_factory=lambda: pd.DataFrame(columns=UNRESOLVED_COLUMNS)
    )
    raw_archive_sha256: str | None = None
    counter_source: str = "unavailable"
    switch_guids: frozenset[str] = field(default_factory=frozenset)


@dataclass
class CompareResult:
    matching: pd.DataFrame
    missing: pd.DataFrame
    undefined: pd.DataFrame
    miswired: pd.DataFrame
    actual_conflicts: pd.DataFrame
    loose_matching: pd.DataFrame = field(
        default_factory=lambda: pd.DataFrame(columns=LOOSE_MATCHING_COLUMNS)
    )

    @property
    def down(self) -> pd.DataFrame:
        return self.missing


@dataclass
class _WireObservation:
    plane: int
    active: bool
    remote_node: str
    remote_port: str
    remote_guid: str = ""


@dataclass
class _WirePortRuntime:
    plane: int
    active: bool
    speed_gbps: float | None
    raw_ber: float | None
    effective_ber: float | None
    symbol_ber: float | None


@dataclass
class _WireCableInfo:
    cable_pn: str | None = None
    cable_sn: str | None = None
    module_fw_version: str | None = None
    module_temperature: float | None = None
    temperature_low_th: float | None = None
    temperature_high_th: float | None = None
    rx_power_lane: list[float] = field(default_factory=list)
    tx_power_lane: list[float] = field(default_factory=list)
    rx_power_low_th: float | None = None
    rx_power_high_th: float | None = None
    tx_power_low_th: float | None = None
    tx_power_high_th: float | None = None
    member_name: str | None = None
    member_timestamp: float | None = None

    def score(self) -> int:
        values = (
            self.cable_pn,
            self.cable_sn,
            self.module_fw_version,
            self.module_temperature,
            self.rx_power_lane,
            self.tx_power_lane,
        )
        return sum(value not in (None, [], "") for value in values)


@dataclass
class _WireThresholds:
    raw_ber: float = 1e-6
    effective_ber: float = 1e-15
    symbol_ber: float = 1e-15


def clean_text(value: object) -> str:
    """Return a whitespace-normalized string without pandas NA markers."""
    if value is None:
        return ""
    if not isinstance(value, (str, bytes)) and pd.isna(value):
        return ""
    return " ".join(unicodedata.normalize("NFKC", str(value)).replace("\u00a0", " ").strip().split())


def device_key(value: object) -> str:
    return clean_text(value).casefold()


# BUG-02 fix (v3.1.11 §2.4 / v3.1.12 §3.1): support 2..6 alpha + 1..3 digits + optional alpha site prefixes (e.g. SITE01-, DC002A-, PG21-).
_LOCATION_PREFIX_RE = re.compile(r"^[a-z]{2,6}\d{1,3}[a-z]?-(?=.)", re.IGNORECASE)


def _device_suffix_key(value: object) -> str:
    """Return a comparison-only key without an optional site/rack prefix.

    CVT names commonly include a prefix such as ``SITE01-`` while switch/HCA
    NodeDesc values may contain only the configured hostname.  The prefix is
    removed only for resolving an otherwise-unmatched live name, and only when
    it identifies exactly one planned device.
    """
    return _LOCATION_PREFIX_RE.sub("", device_key(value), count=1)


def _device_label_key(value: object) -> str:
    """The first DNS label: `ew-leaf001.site.example` and `ew-leaf001` name one device (owner 2026-10-22:
    the P2P writes short names, switches report their FQDN). Comparison only, unique matches only."""
    return device_key(value).split(".", 1)[0]


def _alias_token(value: object) -> str:
    return clean_text(value).rstrip(".").casefold()


def _build_device_key_resolver_from_names(
    planned_names: Iterable[object],
    aliases: Any = None,
) -> Callable[[object], str]:
    planned_keys: set[str] = set()
    suffix_candidates: dict[str, set[str]] = {}
    label_candidates: dict[str, set[str]] = {}
    alias_candidates: dict[str, set[str]] = {}

    alias_to_canonical = getattr(aliases, "alias_to_canonical", None) or {}
    canonical_to_aliases = getattr(aliases, "canonical_to_aliases", None) or {}

    for value in planned_names:
        key = device_key(value)
        if not key:
            continue
        planned_keys.add(key)
        suffix = _device_suffix_key(key)
        suffix_candidates.setdefault(suffix, set()).add(key)
        label = _device_label_key(key)
        label_candidates.setdefault(label, set()).add(key)
        label_suffix = _device_suffix_key(label)
        suffix_candidates.setdefault(label_suffix, set()).add(key)

        if aliases is not None:
            for probe in {_alias_token(value), label, suffix, label_suffix}:
                if not probe:
                    continue
                canon = alias_to_canonical.get(probe, probe)
                equiv = {canon, *canonical_to_aliases.get(canon, ())}
                if probe in canonical_to_aliases or probe in alias_to_canonical:
                    for member in equiv:
                        alias_candidates.setdefault(member, set()).add(key)
                        alias_candidates.setdefault(member.split(".", 1)[0], set()).add(key)

    unique_suffixes = {
        suffix: next(iter(keys))
        for suffix, keys in suffix_candidates.items()
        if len(keys) == 1
    }
    unique_labels = {
        label: next(iter(keys))
        for label, keys in label_candidates.items()
        if len(keys) == 1
    }
    unique_aliases = {
        tok: next(iter(keys))
        for tok, keys in alias_candidates.items()
        if len(keys) == 1
    }

    def resolve(value: object) -> str:
        key = device_key(value)
        if not key or key in planned_keys:
            return key
        if key.rstrip(".") in _UNPROVISIONED_IMAGE_HOSTS or _UNINIT_FACTORY_HCA_RE.search(key):
            return key
        if aliases is not None:
            for tok in (_alias_token(value), _device_label_key(key), _device_suffix_key(key)):
                matched = unique_aliases.get(tok)
                if matched is not None:
                    return matched
                canon = alias_to_canonical.get(tok)
                if canon:
                    if canon in planned_keys:
                        return canon
                    by_suf = unique_suffixes.get(_device_suffix_key(canon))
                    if by_suf is not None:
                        return by_suf
                    by_lbl = unique_labels.get(_device_label_key(canon))
                    if by_lbl is not None:
                        return by_lbl
        suffix = unique_suffixes.get(_device_suffix_key(key))
        if suffix is not None:
            return suffix
        lbl = _device_label_key(key)
        by_lbl = unique_labels.get(lbl)
        if by_lbl is not None:
            return by_lbl
        lbl_suf = unique_suffixes.get(_device_suffix_key(lbl))
        if lbl_suf is not None:
            return lbl_suf
        return key

    return resolve


def _actual_device_key_resolver(planned: pd.DataFrame, aliases: Any = None):
    names: list[object] = []
    for column in ("SrcDevice", "DstDevice"):
        if column in planned.columns:
            names.extend(planned[column].tolist())
    return _build_device_key_resolver_from_names(names, aliases=aliases)


def port_alias(value: object) -> str:
    """Normalize Excel text-prefixes and straight/curly quote accidents."""
    text = clean_text(value)
    while text and text[0] in "'\"‘’“”`":
        text = text[1:].lstrip()
    return text


def port_key(value: object) -> str:
    return port_alias(value).casefold()


def normalize_switch_port(value: object) -> str:
    """Translate common switch aliases to NVOS physical port names."""
    value = port_alias(value)
    lower = value.casefold()
    if lower in {"fnm", "fnm1"} or re.fullmatch(r"fnm1pl\d+", lower):
        return "FNM1"
    match = re.fullmatch(r"(\d+)\s*/\s*(\d+)", value)
    if match:
        return f"sw{int(match.group(1))}p{int(match.group(2))}"
    match_q2 = re.fullmatch(r"(\d+)\s*/\s*(\d+)\s*/\s*(\d+)", value)
    if match_q2:
        return f"sw{int(match_q2.group(2))}p{int(match_q2.group(3))}"
    match_q2s = re.fullmatch(r"(\d+)\s*/\s*(\d+)\s*/\s*(\d+)\s*/\s*(\d+)", value)
    if match_q2s:
        cage, p_num, sp = int(match_q2s.group(2)), int(match_q2s.group(3)), int(match_q2s.group(4))
        return f"sw{cage}p{(p_num - 1) * 2 + sp if sp > 1 else p_num}"
    match = re.fullmatch(r"sw([a-z]?\d+)p(\d+)(?:pl\d+)?", lower)
    if match:
        cage_raw = match.group(1)
        cage_norm = f"{cage_raw[0].upper()}{int(cage_raw[1:])}" if cage_raw[0].isalpha() else str(int(cage_raw))
        return f"sw{cage_norm}p{int(match.group(2))}"
    return value


def is_switch_type(value: object) -> bool:
    value = clean_text(value).casefold()
    return value == "switch" or value.endswith("-sw") or value in {"fw", "firewall"}


def is_host_type(value: object) -> bool:
    return clean_text(value).casefold() in {"host", "hca", "server"}


def _is_unprovisioned_image_host(hostname: object) -> bool:
    return clean_text(hostname).rstrip(".").casefold() in _UNPROVISIONED_IMAGE_HOSTS


def _is_uninitialized_hca_name(hostname: object) -> bool:
    text = clean_text(hostname)
    if not text or SHARP_AN in text:
        return False
    if text.rstrip(".").casefold() in _UNPROVISIONED_IMAGE_HOSTS:
        return True
    return _UNINIT_FACTORY_HCA_RE.search(text) is not None


def _split_topology_hca_desc(desc: str) -> tuple[str, str]:
    """Split HCA NodeDesc while keeping factory `MT4129 ConnectX-*` descriptors intact when unpersonalised."""
    cleaned = clean_text(desc)
    if not cleaned:
        return "", ""
    if SHARP_AN in cleaned:
        return cleaned, ""
    if "Mellanox Technologies" in cleaned:
        return cleaned, ""
    if _UNINIT_FACTORY_HCA_RE.search(cleaned):
        parts = cleaned.rsplit(" ", 1)
        if len(parts) == 2 and _REAL_HCA_PORT_TOKEN_RE.fullmatch(parts[1]):
            return parts[0], parts[1]
        return cleaned, ""
    host_name, port_val = split_hca_desc(cleaned)
    return clean_text(host_name), clean_text(port_val)


def normalize_hca_port_guid(
    raw_guid: object,
    *,
    switch_guids: Iterable[str] = (),
) -> str | None:
    """Normalize a non-zero 16-hex HCA `PortGUID` (`0x[0-9a-f]{16}`); reject zero/malformed/switch GUIDs."""
    text = clean_text(raw_guid)
    if not text or text.casefold() in {"na", "n/a", "none", "null", "-"}:
        return None
    if _HCA_PORT_GUID_COLON_RE.fullmatch(text):
        hex_part = text.replace(":", "").lower()
    else:
        m = _HCA_PORT_GUID_HEX_RE.fullmatch(text)
        if m is None:
            return None
        hex_part = (m.group(1) or m.group(2) or "").lower().zfill(16)
    if int(hex_part, 16) == 0:
        return None
    normalized = f"0x{hex_part}"
    sw_set = {_normalize_guid(g) for g in switch_guids if clean_text(g)}
    if normalized in sw_set:
        return None
    return normalized


@dataclass(frozen=True)
class HostGuidRegistry:
    """Validated `04-host-interfaces.csv` HCA `PortGUID` ownership index (`R25-35`)."""

    guid_to_owner: Mapping[str, tuple[str, str, str, str]]
    endpoint_to_guid: Mapping[tuple[str, str], str]
    hosts_with_guid: frozenset[str]
    conflicted_guids: frozenset[str]
    rejected_guids: frozenset[str]
    diagnostics: tuple[str, ...]
    has_guid_column: bool = False


_EMPTY_HOST_GUID_REGISTRY = HostGuidRegistry(
    guid_to_owner={},
    endpoint_to_guid={},
    hosts_with_guid=frozenset(),
    conflicted_guids=frozenset(),
    rejected_guids=frozenset(),
    diagnostics=(),
    has_guid_column=False,
)


HOST_INTERFACES_TRUSTED_SOURCES = frozenset({"bcm", "manual", "oem", "redfish", "ufm"})
HOST_INTERFACES_SIM_SOURCES = frozenset({"oem_lom_sim"})
_SIM_HOST_SOURCE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*_sim$")


def _effective_allow_sim_sources(allow_sim_sources: bool | None = None) -> bool:
    if allow_sim_sources is not None:
        return bool(allow_sim_sources)
    return os.environ.get("HTTP_ALLOW_SIM_SOURCES") == "1"


def _is_sim_host_source(src: str) -> bool:
    s = str(src or "").strip().casefold()
    return bool(s and (s in HOST_INTERFACES_SIM_SOURCES or s.endswith("_sim")))


def _is_valid_sim_host_source(src: str) -> bool:
    s = str(src or "").strip().casefold()
    return bool(s in HOST_INTERFACES_SIM_SOURCES or _SIM_HOST_SOURCE_RE.fullmatch(s))


def load_host_interface_guids(
    source: Any,
    *,
    planned: pd.DataFrame | None = None,
    cvt_data: CvtPlanMetadata | None = None,
    aliases: Any = None,
    resolve_dev: Callable[[object], str] | None = None,
    normalize_hca_port: Callable[..., str] | None = None,
    switch_guids: Iterable[str] = (),
    allow_sim_sources: bool = False,
) -> HostGuidRegistry:
    """Load and validate optional `guid` column from `04-host-interfaces.csv` (`R25-35`)."""
    if source is None:
        return _EMPTY_HOST_GUID_REGISTRY
    if isinstance(source, HostGuidRegistry):
        return source

    eff_cvt = cvt_data.value if isinstance(cvt_data, _CvtDataRef) else cvt_data
    if eff_cvt is None and planned is not None and hasattr(planned, "attrs"):
        cand_cvt = planned.attrs.get("cvt_data")
        if isinstance(cand_cvt, _CvtDataRef):
            eff_cvt = cand_cvt.value
        elif isinstance(cand_cvt, CvtPlanMetadata):
            eff_cvt = cand_cvt

    if resolve_dev is None:
        names: list[object] = []
        if planned is not None:
            for col in ("SrcDevice", "DstDevice"):
                if col in planned.columns:
                    names.extend(planned[col].tolist())
        if eff_cvt is not None:
            names.extend(n.name for n in eff_cvt.nodes.values())
        resolve_dev = _build_device_key_resolver_from_names(names, aliases=aliases)

    if normalize_hca_port is None:
        normalize_hca_port = build_hca_port_normalizer(
            planned, cvt_data=eff_cvt, aliases=aliases, resolve_dev=resolve_dev
        )

    planned_sw_keys: set[str] = set()
    planned_port_alias_map: dict[tuple[str, str], str] = {}
    if planned is not None and not planned.empty:
        for p_row in planned.to_dict("records"):
            if is_switch_type(p_row.get("SrcType", "switch")):
                planned_sw_keys.add(device_key(p_row.get("SrcDevice")))
            if is_switch_type(p_row.get("DstType", "")):
                planned_sw_keys.add(device_key(p_row.get("DstDevice")))
            else:
                hk = resolve_dev(p_row.get("DstDevice"))
                p_phys = port_key(p_row.get("DstPort"))
                p_al = port_key(p_row.get("DstPort_Alias"))
                if hk and p_phys and p_al:
                    planned_port_alias_map[(hk, p_al)] = p_phys
    if eff_cvt is not None:
        for nkey, ninfo in eff_cvt.nodes.items():
            if is_switch_type(ninfo.node_type):
                planned_sw_keys.add(nkey)
                planned_sw_keys.add(resolve_dev(ninfo.name))
            else:
                hk = resolve_dev(ninfo.name)
                for p_port in eff_cvt.profiles.get(ninfo.server_profile.casefold(), []):
                    rdma_k = port_key(p_port.rdma_name)
                    if rdma_k:
                        for al in p_port.aliases():
                            ak = port_key(al)
                            if ak:
                                planned_port_alias_map[(hk, ak)] = rdma_k

    sw_guid_set = {_normalize_guid(g) for g in switch_guids if clean_text(g)}

    raw_rows: list[tuple[int, str, str, str, str, bool]] = []
    has_guid_col = False
    from pathlib import Path as _Path

    if isinstance(source, (str, _Path)):
        p = _Path(source)
        if not p.is_file() or p.is_symlink():
            return _EMPTY_HOST_GUID_REGISTRY
        text = p.read_text(encoding="utf-8-sig", errors="replace")
        active_lines = [
            (lineno, ln)
            for lineno, ln in enumerate(text.splitlines(), start=1)
            if ln.strip() and not ln.lstrip().startswith("#")
        ]
        if not active_lines:
            return _EMPTY_HOST_GUID_REGISTRY
        hdr_lineno, hdr_line = active_lines[0]
        _ = hdr_lineno
        hdr_cells = [c.strip().casefold() for c in next(csv.reader([hdr_line]), [])]
        if "guid" not in hdr_cells or "hostname" not in hdr_cells or "interface" not in hdr_cells:
            return _EMPTY_HOST_GUID_REGISTRY
        has_guid_col = True
        s_idx = hdr_cells.index("source") if "source" in hdr_cells else -1
        h_idx = hdr_cells.index("hostname")
        i_idx = hdr_cells.index("interface")
        g_idx = hdr_cells.index("guid")
        for lineno, ln in active_lines[1:]:
            cells = next(csv.reader([ln]), [])
            s_raw = cells[s_idx].strip() if (s_idx >= 0 and s_idx < len(cells)) else ""
            h_raw = cells[h_idx].strip() if h_idx < len(cells) else ""
            i_raw = cells[i_idx].strip() if i_idx < len(cells) else ""
            g_raw = cells[g_idx].strip() if g_idx < len(cells) else ""
            raw_rows.append((lineno, s_raw, h_raw, i_raw, g_raw, s_idx >= 0))
    elif isinstance(source, pd.DataFrame):
        cols_cf = {str(c).strip().casefold(): c for c in source.columns}
        if {"hostname", "interface", "guid"}.issubset(cols_cf):
            has_guid_col = True
            has_src = "source" in cols_cf
            for idx, r in enumerate(source.to_dict("records"), start=2):
                raw_rows.append((
                    idx,
                    clean_text(r.get(cols_cf["source"])) if has_src else "",
                    clean_text(r.get(cols_cf["hostname"])),
                    clean_text(r.get(cols_cf["interface"])),
                    clean_text(r.get(cols_cf["guid"])),
                    has_src,
                ))
    elif isinstance(source, Sequence):
        has_guid_col = True
        for idx, r in enumerate(source, start=2):
            if isinstance(r, Mapping):
                cols_cf = {str(k).strip().casefold(): k for k in r.keys()}
                has_src = "source" in cols_cf
                raw_rows.append((
                    idx,
                    clean_text(r.get(cols_cf["source"])) if has_src else "",
                    clean_text(r.get(cols_cf.get("hostname", "hostname"))),
                    clean_text(r.get(cols_cf.get("interface", "interface"))),
                    clean_text(r.get(cols_cf.get("guid", "guid"))),
                    has_src,
                ))

    if not has_guid_col:
        return _EMPTY_HOST_GUID_REGISTRY

    diagnostics: list[str] = []
    rejected_guids: set[str] = set()
    claims_by_guid: dict[str, dict[tuple[str, str], tuple[str, str]]] = defaultdict(dict)
    claims_by_ep: dict[tuple[str, str], set[str]] = defaultdict(set)

    for lineno, s_raw, h_raw, i_raw, g_raw, has_src_col in raw_rows:
        if has_src_col:
            s_cf = s_raw.casefold()
            if _is_sim_host_source(s_cf):
                if not allow_sim_sources:
                    diagnostics.append(f"L{lineno}: [sim_source_ignored] skipped simulation source {s_raw!r}")
                    continue
                if not _is_valid_sim_host_source(s_cf):
                    diagnostics.append(f"L{lineno}: invalid source {s_raw!r}")
                    continue
            elif s_cf not in HOST_INTERFACES_TRUSTED_SOURCES:
                diagnostics.append(f"L{lineno}: invalid source {s_raw!r}")
                continue
        if not g_raw or g_raw.casefold() in {"na", "n/a", "none", "null", "-"}:
            continue
        if not h_raw or not i_raw:
            diagnostics.append(f"L{lineno}: guid {g_raw!r} missing hostname/interface")
            continue
        hk = resolve_dev(h_raw)
        if hk in planned_sw_keys or device_key(h_raw) in planned_sw_keys:
            norm_try = normalize_hca_port_guid(g_raw)
            if norm_try:
                rejected_guids.add(norm_try)
            diagnostics.append(f"L{lineno}: rejecting switch hostname {h_raw!r} in host guid registry")
            continue
        norm_g = normalize_hca_port_guid(g_raw)
        if norm_g is None:
            diagnostics.append(f"L{lineno}: invalid or zero HCA PortGUID {g_raw!r}")
            continue
        if norm_g in sw_guid_set:
            rejected_guids.add(norm_g)
            diagnostics.append(f"L{lineno}: rejecting switch GUID {norm_g} claimed by {h_raw}:{i_raw}")
            continue

        norm_iface = port_key(normalize_hca_port(i_raw, actual_host=h_raw, planned_host=h_raw))
        mapped_iface = planned_port_alias_map.get((hk, norm_iface), norm_iface)
        if not mapped_iface:
            diagnostics.append(f"L{lineno}: empty normalized interface for {h_raw}:{i_raw}")
            continue
        ep_key = (hk, mapped_iface)
        claims_by_guid[norm_g][ep_key] = (h_raw, i_raw)
        claims_by_ep[ep_key].add(norm_g)

    conflicted_guids: set[str] = set()
    for g_val, owners in claims_by_guid.items():
        if len(owners) > 1:
            conflicted_guids.add(g_val)
            owner_str = ", ".join(f"{rh}:{ri}" for rh, ri in owners.values())
            diagnostics.append(f"duplicate PortGUID {g_val} claimed by multiple endpoints ({owner_str})")
    for ep_key, g_set in claims_by_ep.items():
        if len(g_set) > 1:
            conflicted_guids.update(g_set)
            diagnostics.append(f"endpoint {ep_key[0]}:{ep_key[1]} claims multiple conflicting PortGUIDs {sorted(g_set)}")

    valid_guid_to_owner: dict[str, tuple[str, str, str, str]] = {}
    valid_ep_to_guid: dict[tuple[str, str], str] = {}
    hosts_with_guid: set[str] = set()
    for g_val, owners in claims_by_guid.items():
        if g_val in conflicted_guids or g_val in rejected_guids:
            continue
        ep_key, (rh, ri) = next(iter(owners.items()))
        if ep_key in claims_by_ep and len(claims_by_ep[ep_key]) > 1:
            continue
        valid_guid_to_owner[g_val] = (ep_key[0], ep_key[1], rh, ri)
        valid_ep_to_guid[ep_key] = g_val
        hosts_with_guid.add(ep_key[0])

    return HostGuidRegistry(
        guid_to_owner=valid_guid_to_owner,
        endpoint_to_guid=valid_ep_to_guid,
        hosts_with_guid=frozenset(hosts_with_guid),
        conflicted_guids=frozenset(conflicted_guids),
        rejected_guids=frozenset(rejected_guids),
        diagnostics=tuple(diagnostics),
        has_guid_column=True,
    )


def _parse_guid_int(value: object) -> int | None:
    text = clean_text(value).lower()
    if not text:
        return None
    try:
        parsed = int(text, 16)
    except ValueError:
        return None
    return parsed if parsed > 0 else None


class _CvtDataRef:
    """Zero-deepcopy holder for `CvtPlanMetadata` inside `DataFrame.attrs` (prevents O(N^2) pandas `__finalize__`)."""
    __slots__ = ("value",)

    def __init__(self, value: CvtPlanMetadata) -> None:
        self.value = value

    def __copy__(self) -> "_CvtDataRef":
        return self

    def __deepcopy__(self, _memo: Any) -> "_CvtDataRef":
        return self


def build_hca_port_normalizer(
    planned: pd.DataFrame | None = None,
    *,
    cvt_data: CvtPlanMetadata | None = None,
    aliases: Any = None,
    resolve_dev: Callable[[object], str] | None = None,
) -> Callable[..., str]:
    """Build a host-port alias normalizer (`NICOSName` / `CustomNICName` -> `RDMAName`)."""
    eff_cvt = cvt_data.value if isinstance(cvt_data, _CvtDataRef) else cvt_data
    if eff_cvt is None and planned is not None and hasattr(planned, "attrs"):
        cand = planned.attrs.get("cvt_data")
        if isinstance(cand, _CvtDataRef):
            eff_cvt = cand.value
        elif isinstance(cand, CvtPlanMetadata):
            eff_cvt = cand

    if resolve_dev is None:
        names: list[object] = []
        if planned is not None:
            for col in ("SrcDevice", "DstDevice"):
                if col in planned.columns:
                    names.extend(planned[col].tolist())
        if eff_cvt is not None:
            names.extend(n.name for n in eff_cvt.nodes.values())
        resolve_dev = _build_device_key_resolver_from_names(names, aliases=aliases)

    per_host_map: dict[str, dict[str, str]] = {}
    host_profile_by_key: dict[str, str] = {}
    global_candidates: dict[str, set[str]] = defaultdict(set)

    if eff_cvt is not None:
        for prof_ports in eff_cvt.profiles.values():
            for p_port in prof_ports:
                rdma = clean_text(p_port.rdma_name)
                if not rdma:
                    continue
                for raw_alias in (p_port.nic_os_name, p_port.custom_nic_name):
                    ak = port_key(raw_alias)
                    if ak and not ak.isdigit():
                        global_candidates[ak].add(rdma)

        for nkey, ninfo in eff_cvt.nodes.items():
            if is_switch_type(ninfo.node_type):
                continue
            prof_cf = clean_text(ninfo.server_profile).casefold()
            host_profile_by_key[nkey] = prof_cf
            resolved_nk = resolve_dev(ninfo.name)
            if resolved_nk:
                host_profile_by_key[resolved_nk] = prof_cf
            h_map: dict[str, str] = {}
            cat_entries = _catalog_port_map(
                eff_cvt.catalog, ninfo.name, ninfo.node_type, ninfo.server_profile
            )
            for ak, rdma in cat_entries.items():
                if ak and not ak.isdigit() and rdma:
                    h_map[ak] = rdma
            for p_port in eff_cvt.profiles.get(prof_cf, []):
                rdma = clean_text(p_port.rdma_name)
                if not rdma:
                    continue
                for raw_alias in (p_port.nic_os_name, p_port.custom_nic_name):
                    ak = port_key(raw_alias)
                    if ak and not ak.isdigit():
                        h_map[ak] = rdma
            if h_map:
                per_host_map[nkey] = h_map
                if resolved_nk:
                    per_host_map[resolved_nk] = h_map

        cat_candidates: dict[str, set[str]] = defaultdict(set)
        for row in eff_cvt.catalog:
            if clean_text(row.get("NodeType")).casefold() not in {"", "host", "hca", "server"}:
                continue
            ak = port_key(row.get("LinkPort"))
            rdma = clean_text(row.get("PhysicalPort"))
            if ak and not ak.isdigit() and rdma and not re.fullmatch(r"ib\d+", ak):
                cat_candidates[ak].add(rdma)
        for ak, rdmas in cat_candidates.items():
            if ak not in global_candidates:
                global_candidates[ak].update(rdmas)

    global_map: dict[str, str] = {}
    ambiguous_keys: set[str] = set()
    for ak, rdmas in global_candidates.items():
        by_cf = {r.casefold(): r for r in rdmas}
        if len(by_cf) == 1:
            global_map[ak] = next(iter(by_cf.values()))
        elif len(by_cf) > 1:
            ambiguous_keys.add(ak)

    def _host_allows_default_gb300_aliases(actual_host: object, planned_host: object) -> bool:
        if eff_cvt is None:
            return True
        for raw_h in (actual_host, planned_host):
            htxt = clean_text(raw_h)
            if not htxt or _is_unprovisioned_image_host(htxt):
                continue
            rk = resolve_dev(htxt)
            dk = device_key(htxt)
            if rk in host_profile_by_key:
                prof = host_profile_by_key[rk]
                return prof == "" or prof.startswith("gb300")
            if dk in host_profile_by_key:
                prof = host_profile_by_key[dk]
                return prof == "" or prof.startswith("gb300")
        return True

    def normalize(
        raw_port: object,
        *,
        actual_host: object = "",
        planned_host: object = "",
    ) -> str:
        text = port_alias(raw_port)
        pk = port_key(text)
        if not pk or re.fullmatch(r"mlx5_\d+|hca-\d+", pk, re.IGNORECASE):
            return text
        if clean_text(actual_host) and not _is_unprovisioned_image_host(actual_host):
            ah_key = resolve_dev(actual_host)
            h_map = per_host_map.get(ah_key) or per_host_map.get(device_key(actual_host))
            if h_map and pk in h_map:
                return h_map[pk]
        if clean_text(planned_host):
            ph_key = resolve_dev(planned_host)
            h_map = per_host_map.get(ph_key) or per_host_map.get(device_key(planned_host))
            if h_map and pk in h_map:
                return h_map[pk]
        if pk in global_map:
            return global_map[pk]
        if (
            pk in _DEFAULT_GB300_CX8_PORT_ALIASES
            and pk not in ambiguous_keys
            and _host_allows_default_gb300_aliases(actual_host, planned_host)
        ):
            return _DEFAULT_GB300_CX8_PORT_ALIASES[pk]
        return text

    return normalize


def _normalize_frame(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    out.columns = [clean_text(c) for c in out.columns]
    for col in out.columns:
        out[col] = out[col].map(clean_text)
    return out


def _canonical_link_key(row: pd.Series, columns: tuple[str, str, str, str]) -> tuple:
    a_dev, a_port, z_dev, z_port = columns
    a = (device_key(row[a_dev]), port_key(row[a_port]))
    z = (device_key(row[z_dev]), port_key(row[z_port]))
    return tuple(sorted((a, z)))


def _separate_duplicates(
    df: pd.DataFrame, columns: tuple[str, str, str, str]
) -> tuple[pd.DataFrame, pd.DataFrame]:
    if df.empty:
        return df.copy(), df.copy()
    keys = df.apply(lambda row: _canonical_link_key(row, columns), axis=1)
    duplicate_mask = keys.duplicated(keep="first")
    return df.loc[~duplicate_mask].copy(), df.loc[duplicate_mask].copy()


def _find_endpoint_conflicts(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Remove source endpoints mapped to multiple distinct destinations."""
    if df.empty:
        return df.copy(), pd.DataFrame(columns=list(df.columns) + ["ConflictReason"])
    work = df.copy()
    work["_src_key"] = [
        (device_key(d), port_key(p)) for d, p in zip(work["SrcDevice"], work["SrcPort"])
    ]
    work["_dst_key"] = [
        (device_key(d), port_key(p)) for d, p in zip(work["DstDevice"], work["DstPort"])
    ]
    counts = work.groupby("_src_key")["_dst_key"].nunique()
    bad_keys = set(counts[counts > 1].index)
    bad_mask = work["_src_key"].isin(bad_keys)
    conflicts = work.loc[bad_mask].drop(columns=["_src_key", "_dst_key"])
    if not conflicts.empty:
        conflicts = conflicts.copy()
        conflicts["ConflictReason"] = "same source endpoint has multiple destinations"
    valid = work.loc[~bad_mask].drop(columns=["_src_key", "_dst_key"])
    return valid.reset_index(drop=True), conflicts.reset_index(drop=True)


def load_profile_catalog(path: Any) -> list[dict[str, str]]:
    if path is None:
        return []
    from pathlib import Path as _Path
    p = _Path(path)
    if not p.is_file():
        return []
    with p.open(newline="", encoding="utf-8-sig") as handle:
        return [
            {clean_text(k): clean_text(v) for k, v in row.items()}
            for row in csv.DictReader(handle)
        ]


def detect_plan_format(sheets: dict[str, pd.DataFrame]) -> str:
    names = {clean_text(name).casefold() for name in sheets}
    if {"nodes", "links"}.issubset(names):
        return "cvt"
    if {"legend", "port_mapping"}.issubset(names):
        return "legacy"
    raise ValueError(
        "unsupported P2P workbook: expected Nodes+Links (CVT) or "
        "Legend+Port_Mapping (legacy)"
    )


def _extract_links_physical_line_numbers(raw_bytes: bytes | None) -> list[int] | None:
    if not raw_bytes:
        return None
    try:
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
    except Exception:
        return None
    try:
        target = next((name for name in wb.sheetnames if clean_text(name).casefold() == "links"), None)
        if target is None:
            return None
        ws = wb[target]
        line_numbers: list[int] = []
        header_seen = False
        headers: list[str] = []
        for row_num, values in enumerate(ws.iter_rows(values_only=True), start=1):
            cleaned = [clean_text(v) for v in (values or ())]
            if not header_seen:
                headers = cleaned
                header_seen = True
                continue
            # Match pandas read_excel row retention (rows up to len(headers) or non-empty)
            line_numbers.append(row_num)
        return line_numbers
    finally:
        wb.close()


def parse_plan(path: Any, profile_catalog: Any = None, *,
               device_type_for: Callable[[str], str] | None = None) -> PlanResult:
    raw_bytes: bytes | None = None
    if hasattr(path, "read"):
        pos = path.tell() if hasattr(path, "tell") else None
        data = path.read()
        if isinstance(data, bytes):
            raw_bytes = data
        if pos is not None and hasattr(path, "seek"):
            path.seek(pos)
        excel_input: Any = io.BytesIO(raw_bytes) if raw_bytes is not None else path
    else:
        from pathlib import Path as _Path
        p = _Path(path)
        raw_bytes = p.read_bytes()
        excel_input = io.BytesIO(raw_bytes)

    sheets = pd.read_excel(excel_input, sheet_name=None, engine="openpyxl", dtype=str)
    format_name = detect_plan_format(sheets)
    if format_name == "cvt":
        return parse_cvt_plan(
            sheets,
            load_profile_catalog(profile_catalog),
            device_type_for=device_type_for,
            raw_bytes=raw_bytes,
        )
    return parse_legacy_plan(sheets)


def parse_legacy_plan(sheets: dict[str, pd.DataFrame]) -> PlanResult:
    legend = _normalize_frame(sheets["Legend"])
    mapping = _normalize_frame(sheets["Port_Mapping"])
    alias_column = "Alias" if "Alias" in mapping.columns else "Aias"
    if alias_column not in mapping.columns:
        raise ValueError("Port_Mapping requires an Alias or legacy Aias column")

    port_map: dict[tuple[str, str], str] = {}
    for row in mapping.to_dict("records"):
        model = clean_text(row.get("Model"))
        alias = port_key(row.get(alias_column))
        physical = normalize_switch_port(row.get("Port"))
        if model and alias and physical:
            port_map[(model.casefold(), alias)] = physical

    rules: list[tuple[re.Pattern, str, str]] = []
    for index, row in enumerate(legend.to_dict("records"), start=2):
        pattern = clean_text(row.get("Name"))
        model = clean_text(row.get("Model"))
        node_type = clean_text(row.get("Type")).casefold()
        if not pattern or not model:
            continue
        try:
            rules.append((re.compile(pattern, re.IGNORECASE), model, node_type))
        except re.error as exc:
            raise ValueError(f"Legend row {index} has invalid regex {pattern!r}: {exc}") from exc

    required = ["SrcDevice", "SrcPort", "DstDevice", "DstPort"]
    frames = []
    for name, raw in sheets.items():
        if name in {"Legend", "Port_Mapping"}:
            continue
        df = _normalize_frame(raw)
        if set(required).issubset(df.columns):
            df = df[required].copy()
            df["Source-Ref"] = name
            frames.append(df)
    if not frames:
        raise ValueError("legacy P2P workbook has no link sheets with required columns")

    raw = pd.concat(frames, ignore_index=True)
    raw = raw[raw[required].apply(lambda row: any(clean_text(v) for v in row), axis=1)].copy()
    raw_count = len(raw)
    incomplete_mask = raw[required].apply(lambda row: any(not clean_text(v) for v in row), axis=1)
    incomplete = raw.loc[incomplete_mask].copy()
    complete = raw.loc[~incomplete_mask].copy()
    complete, duplicates = _separate_duplicates(
        complete, ("SrcDevice", "SrcPort", "DstDevice", "DstPort")
    )

    def classify(name: str) -> tuple[str, str]:
        for pattern, model, node_type in rules:
            if pattern.search(name):
                return model, node_type
        return "", ""

    output = []
    failures = []
    for _, row in complete.iterrows():
        src_device, dst_device = row["SrcDevice"], row["DstDevice"]
        src_alias, dst_alias = port_alias(row["SrcPort"]), port_alias(row["DstPort"])
        src_model, src_type = classify(src_device)
        dst_model, dst_type = classify(dst_device)
        if not is_switch_type(src_type) and is_switch_type(dst_type):
            src_device, dst_device = dst_device, src_device
            src_alias, dst_alias = dst_alias, src_alias
            src_model, dst_model = dst_model, src_model
            src_type, dst_type = dst_type, src_type

        src_phys = port_map.get((src_model.casefold(), port_key(src_alias)), "")
        dst_phys = port_map.get((dst_model.casefold(), port_key(dst_alias)), "")
        reason = []
        if not src_model:
            reason.append(f"unclassified source device {src_device}")
        elif not src_phys:
            reason.append(f"unmapped source port {src_model}/{src_alias}")
        if not dst_model:
            reason.append(f"unclassified destination device {dst_device}")
        elif not dst_phys:
            reason.append(f"unmapped destination port {dst_model}/{dst_alias}")
        record = {
            "SrcDevice": src_device, "SrcPort_Alias": src_alias, "SrcPort": src_phys,
            "DstDevice": dst_device, "DstPort_Alias": dst_alias, "DstPort": dst_phys,
            "SrcType": src_type, "DstType": dst_type, "Source-Ref": row["Source-Ref"],
        }
        if reason:
            record["Reason"] = "; ".join(reason)
            failures.append(record)
        else:
            output.append(record)

    links, conflicts = _find_endpoint_conflicts(pd.DataFrame(output, columns=PLAN_COLUMNS))
    return PlanResult(
        format_name="legacy", links=links, incomplete=incomplete,
        duplicates=duplicates,
        mapping_failed=pd.DataFrame(failures, columns=PLAN_COLUMNS + ["Reason"]),
        endpoint_conflicts=conflicts, raw_count=raw_count,
    )


def _catalog_port_map(
    catalog: list[dict[str, str]], node: str, node_type: str, profile: str
) -> dict[str, str]:
    result: dict[str, str] = {}
    for row in catalog:
        row_profile = clean_text(row.get("Profile"))
        row_type = clean_text(row.get("NodeType")).casefold()
        regex = clean_text(row.get("NodeRegex"))
        if row_profile and row_profile.casefold() != profile.casefold():
            continue
        if row_type and row_type != node_type.casefold():
            continue
        if regex and not re.search(regex, node, re.IGNORECASE):
            continue
        alias = clean_text(row.get("LinkPort"))
        physical = clean_text(row.get("PhysicalPort"))
        if alias and physical:
            result[port_key(alias)] = physical
    return result


def _parse_optional_unit(value: object) -> Any:
    text = clean_text(value)
    if not text:
        return None
    try:
        return int(text, 10)
    except ValueError:
        try:
            num = float(text)
        except ValueError:
            return text
        return int(num) if math.isfinite(num) and num.is_integer() else text


def parse_cvt_plan(
    sheets: dict[str, pd.DataFrame], catalog: list[dict[str, str]], *,
    device_type_for: Callable[[str], str] | None = None,
    raw_bytes: bytes | None = None,
) -> PlanResult:
    sheet_by_cf = {clean_text(k).casefold(): v for k, v in sheets.items()}
    nodes = _normalize_frame(sheet_by_cf["nodes"])
    links_sheet = _normalize_frame(sheet_by_cf["links"])
    profiles = _normalize_frame(sheet_by_cf.get("server profile", pd.DataFrame()))
    floor_layout = _normalize_frame(sheet_by_cf.get("dc floor layout", pd.DataFrame()))
    required_nodes = {"NodeName", "NodeType"}
    required_links = {"A-Node", "A-Port", "Z-Node", "Z-Port"}
    if not required_nodes.issubset(nodes.columns):
        raise ValueError(f"CVT Nodes missing columns: {sorted(required_nodes - set(nodes.columns))}")
    if not required_links.issubset(links_sheet.columns):
        raise ValueError(f"CVT Links missing columns: {sorted(required_links - set(links_sheet.columns))}")

    phys_lines = _extract_links_physical_line_numbers(raw_bytes)
    if phys_lines is not None and len(phys_lines) == len(links_sheet):
        row_numbers = phys_lines
    else:
        row_numbers = list(range(2, len(links_sheet) + 2))
    links_sheet = links_sheet.copy()
    links_sheet["__line_no__"] = row_numbers

    # Preserve original Source-Ref (both raw for wire JSON and fallback Links!<row> for XLSX).
    raw_refs = (
        [clean_text(v) for v in links_sheet["Source-Ref"].tolist()]
        if "Source-Ref" in links_sheet.columns
        else [""] * len(links_sheet)
    )
    links_sheet["_raw_source_ref"] = raw_refs
    links_sheet["Source-Ref"] = [
        ref or f"Links!{line_no}" for line_no, ref in zip(row_numbers, raw_refs)
    ]

    # Build CVT metadata structures (`Nodes`, `DC Floor Layout`, `Server Profile`)
    has_managed_col = "Managed" in nodes.columns
    cvt_nodes: dict[str, CvtNodeInfo] = {}
    node_info: dict[str, dict[str, str]] = {}
    for row in nodes.to_dict("records"):
        name = clean_text(row.get("NodeName"))
        if not name:
            continue
        ntype_raw = clean_text(row.get("NodeType"))
        ntype_cf = ntype_raw.casefold()
        managed_flag = (
            clean_text(row.get("Managed")).casefold() in {"yes", "true", "1", "managed"}
            if has_managed_col
            else is_switch_type(ntype_cf)
        )
        nkey = device_key(name)
        node_info[nkey] = {
            "name": name,
            "type": ntype_cf,
            "model": clean_text(row.get("NodeModel")),
            "profile": clean_text(row.get("ServerProfile")),
        }
        cvt_nodes[nkey] = CvtNodeInfo(
            fabric_id=clean_text(row.get("FabricId")),
            rack=clean_text(row.get("Rack")),
            unit=_parse_optional_unit(row.get("Unit")),
            name=name,
            node_type=ntype_raw,
            model=clean_text(row.get("NodeModel")),
            server_profile=clean_text(row.get("ServerProfile")),
            managed=managed_flag,
        )

    cvt_racks: dict[str, CvtRackInfo] = {}
    if not floor_layout.empty and "Rack" in floor_layout.columns:
        for row in floor_layout.to_dict("records"):
            rack = clean_text(row.get("Rack"))
            if rack:
                cvt_racks[rack.casefold()] = CvtRackInfo(
                    data_hall=clean_text(row.get("DataHall")),
                    scalable_unit=clean_text(row.get("ScalableUnit")),
                )

    cvt_profiles: dict[str, list[CvtProfilePort]] = defaultdict(list)
    workbook_profiles: dict[str, dict[str, str]] = {}
    if not profiles.empty and "ServerProfile" in profiles.columns:
        for row in profiles.to_dict("records"):
            profile = clean_text(row.get("ServerProfile"))
            if not profile:
                continue
            p_port = CvtProfilePort(
                physical_port=clean_text(row.get("PhysicalPort")),
                rdma_name=clean_text(row.get("RDMAName")),
                custom_nic_name=clean_text(row.get("CustomNICName")),
                nic_os_name=clean_text(row.get("NICOSName")),
                pci_address=clean_text(row.get("PCIAddress")),
            )
            cvt_profiles[profile.casefold()].append(p_port)
            rdma = p_port.rdma_name
            if not rdma:
                continue
            for alias in p_port.aliases():
                if alias:
                    workbook_profiles.setdefault(profile.casefold(), {})[port_key(alias)] = rdma

    all_links_before_filter = links_sheet.copy()
    unclassified = []
    unclassified_line_nos: set[int] = set()
    if device_type_for is not None:
        keep = []
        for row in links_sheet.to_dict("records"):
            ends = (row["A-Node"], row["Z-Node"])
            missing = [n for n in dict.fromkeys(ends) if n and device_type_for(n) == "unknown"]
            keep.append(not missing)
            if missing:
                unclassified_line_nos.add(int(row["__line_no__"]))
                unclassified.append({
                    "SrcDevice": ends[0], "SrcPort_Alias": row["A-Port"],
                    "DstDevice": ends[1], "DstPort_Alias": row["Z-Port"],
                    "Source-Ref": row["Source-Ref"], "Reason": "Unclassified: " + ", ".join(missing),
                })
        links_sheet = links_sheet.loc[keep].copy()

    if "Protocol" in links_sheet.columns:
        links_sheet = links_sheet[links_sheet["Protocol"].str.casefold() == "ib"].copy()

    required = ["A-Node", "A-Port", "Z-Node", "Z-Port"]
    raw_count = len(links_sheet) + len(unclassified)
    incomplete_mask = links_sheet[required].apply(
        lambda row: any(not clean_text(value) for value in row), axis=1
    )
    drop_aux = ["__line_no__", "_raw_source_ref"]
    incomplete = links_sheet.loc[incomplete_mask].drop(columns=drop_aux, errors="ignore").copy()
    complete = links_sheet.loc[~incomplete_mask].copy()
    complete_dedup, duplicates_raw = _separate_duplicates(
        complete, ("A-Node", "A-Port", "Z-Node", "Z-Port")
    )
    duplicate_line_nos = set(int(v) for v in duplicates_raw["__line_no__"].tolist()) if not duplicates_raw.empty else set()
    duplicates = duplicates_raw.drop(columns=drop_aux, errors="ignore").copy()

    def translate(node: str, raw_port: str) -> tuple[str, str, str]:
        info = node_info.get(device_key(node))
        if info is None:
            return "", "", f"node {node} is absent from Nodes"
        node_type, profile = info["type"], info["profile"]
        if is_switch_type(node_type):
            physical = normalize_switch_port(raw_port)
            return physical, node_type, "" if physical else f"empty switch port for {node}"
        key = port_key(raw_port)
        if re.fullmatch(r"mlx5_\d+|hca-\d+", key, re.IGNORECASE):
            return port_alias(raw_port), node_type, ""
        mapping = dict(workbook_profiles.get(profile.casefold(), {}))
        mapping.update(_catalog_port_map(catalog, node, node_type, profile))
        physical = mapping.get(key, "")
        if physical:
            return physical, node_type, ""
        profile_label = profile or "<none>"
        return "", node_type, f"no RDMA mapping for {node}/{raw_port} (profile={profile_label})"

    output = []
    failures = []
    mapping_failed_line_nos: set[int] = set()
    line_to_output_idx: dict[int, int] = {}
    for _, row in complete_dedup.iterrows():
        line_no = int(row["__line_no__"])
        a_node, z_node = row["A-Node"], row["Z-Node"]
        a_alias, z_alias = port_alias(row["A-Port"]), port_alias(row["Z-Port"])
        a_port, a_type, a_error = translate(a_node, a_alias)
        z_port, z_type, z_error = translate(z_node, z_alias)
        if not is_switch_type(a_type) and is_switch_type(z_type):
            a_node, z_node = z_node, a_node
            a_alias, z_alias = z_alias, a_alias
            a_port, z_port = z_port, a_port
            a_type, z_type = z_type, a_type
            a_error, z_error = z_error, a_error
        source_ref = row["Source-Ref"]
        record = {
            "SrcDevice": a_node, "SrcPort_Alias": a_alias, "SrcPort": a_port,
            "DstDevice": z_node, "DstPort_Alias": z_alias, "DstPort": z_port,
            "SrcType": a_type, "DstType": z_type, "Source-Ref": source_ref,
            "_line_no": line_no,
        }
        errors = [message for message in (a_error, z_error) if message]
        if errors:
            mapping_failed_line_nos.add(line_no)
            fail_rec = {k: v for k, v in record.items() if k != "_line_no"}
            fail_rec["Reason"] = "; ".join(errors)
            failures.append(fail_rec)
        else:
            line_to_output_idx[line_no] = len(output)
            output.append(record)

    output_df = pd.DataFrame(output, columns=PLAN_COLUMNS + ["_line_no"]) if output else pd.DataFrame(columns=PLAN_COLUMNS + ["_line_no"])
    links_with_line, conflicts_with_line = _find_endpoint_conflicts(output_df)
    conflict_line_nos = (
        set(int(v) for v in conflicts_with_line["_line_no"].tolist())
        if not conflicts_with_line.empty and "_line_no" in conflicts_with_line.columns
        else set()
    )
    links = links_with_line.drop(columns=["_line_no"], errors="ignore")
    conflicts = conflicts_with_line.drop(columns=["_line_no"], errors="ignore")

    # Assemble original-direction CvtPlannedLink records for wire `ib-cvt.json`
    planned_wire_links: list[CvtPlannedLink] = []
    seen_circuit_ids: set[str] = set()
    has_protocol_col = "Protocol" in all_links_before_filter.columns
    for row in all_links_before_filter.to_dict("records"):
        line_no = int(row["__line_no__"])
        if line_no in duplicate_line_nos:
            continue
        proto_raw = clean_text(row.get("Protocol")) if has_protocol_col else "ib"
        proto_cf = proto_raw.casefold()
        if has_protocol_col and proto_cf not in {"ib", "unknown", ""}:
            continue
        a_n = clean_text(row.get("A-Node"))
        a_p = clean_text(row.get("A-Port"))
        z_n = clean_text(row.get("Z-Node"))
        z_p = clean_text(row.get("Z-Port"))
        if not all((a_n, a_p, z_n, z_p)):
            continue
        wire_proto = proto_raw if proto_cf == "ib" else "ib"
        cid = circuit_identifier_values(wire_proto, a_n, a_p, z_n, z_p)
        if cid in seen_circuit_ids:
            continue
        seen_circuit_ids.add(cid)
        raw_ref = clean_text(row.get("_raw_source_ref"))
        is_unchk = (line_no in unclassified_line_nos) or (line_no in mapping_failed_line_nos)
        is_conf = line_no in conflict_line_nos
        planned_wire_links.append(
            CvtPlannedLink(
                protocol=wire_proto,
                a_node=a_n,
                a_port=a_p,
                a_module_pn=clean_text(row.get("A-Module-PN")),
                a_connector=clean_text(row.get("A-Connector")),
                a_mpo_connector=clean_text(row.get("A-MPO-Connector")),
                z_node=z_n,
                z_port=z_p,
                z_mpo_connector=clean_text(row.get("Z-MPO-Connector")),
                source_ref=raw_ref,
                source_line_number=line_no,
                is_unchecked=is_unchk,
                is_conflict=is_conf,
            )
        )

    cvt_meta = CvtPlanMetadata(
        nodes=cvt_nodes,
        racks=cvt_racks,
        profiles=dict(cvt_profiles),
        links=planned_wire_links,
        catalog=list(catalog),
    )
    links.attrs["cvt_data"] = _CvtDataRef(cvt_meta)

    return PlanResult(
        format_name="cvt",
        links=links,
        incomplete=incomplete,
        duplicates=duplicates,
        mapping_failed=pd.DataFrame(failures, columns=PLAN_COLUMNS + ["Reason"]),
        endpoint_conflicts=conflicts,
        raw_count=raw_count,
        unclassified=pd.DataFrame(unclassified, columns=PLAN_COLUMNS + ["Reason"]),
        cvt_data=cvt_meta,
    )


def _collapse_xdr_groups(df: pd.DataFrame) -> pd.DataFrame:
    """Coalesce neighbor fields across planes, then select the best row."""
    if df.empty:
        return df.copy()
    order = {"ACT": 0, "ARM": 1, "INI": 2, "DOWN": 3}
    keys = ["hostname", "phys_port"]
    ordered = df.copy()
    ordered["_sta_ord"] = ordered["sta"].map(lambda value: order.get(value, 99))
    ordered.sort_values(keys + ["_sta_ord", "plane"], inplace=True)
    best = ordered.drop_duplicates(keys, keep="first").set_index(keys)
    for column in ["neighbor_guid", "neighbor_phys_port", "neighbor_desc"]:
        nonempty = ordered[column].map(clean_text).ne("")
        first_value = (
            ordered.loc[nonempty, keys + [column]]
            .drop_duplicates(keys, keep="first")
            .set_index(keys)[column]
        )
        best[column] = first_value.reindex(best.index).combine_first(best[column])
    return best.drop(columns=["_sta_ord"]).reset_index()


def _neighbor_port_number(value: object) -> str:
    """XDR net_dump N# may name an HCA subport. PORTS.PortNum refers to pN, not sN."""
    text = clean_text(value)
    match = re.fullmatch(r"ibB\d+D\d+F\d+HCA\d+p(\d+)(?:s\d+)?", text, re.IGNORECASE)
    return match[1] if match else text


def build_actual_links(ibdiagnet_dir: Any) -> ActualResult:
    from pathlib import Path as _Path
    ibdiagnet_dir = _Path(ibdiagnet_dir)
    verify_xdr_aports_integrity(ibdiagnet_dir)
    raw_sha = snapshot_raw_archive_sha256(ibdiagnet_dir)
    pm_check = inspect_pm_counter_source(ibdiagnet_dir)
    counter_source = str(pm_check["counter_source"])
    raw = parse_links(ibdiagnet_dir / "ibdiagnet2.net_dump")
    if raw.empty:
        iblink_fallback = ibdiagnet_dir / "ibdiagnet2.iblinkinfo"
        if iblink_fallback.is_file():
            try:
                res, _ = build_actual_links_from_iblinkinfo(iblink_fallback)
                res.raw_archive_sha256 = raw_sha
                res.counter_source = counter_source
                return res
            except ValueError:
                return ActualResult(raw_archive_sha256=raw_sha, counter_source=counter_source)
        return ActualResult(raw_archive_sha256=raw_sha, counter_source=counter_source)
    ntmap = build_node_type_map(ibdiagnet_dir)
    sw_guid_set: set[str] = {
        g for g, nt in ntmap.items() if nt == NODE_TYPE_SWITCH and clean_text(g)
    }
    for sw_g in raw["sw_guid"].tolist():
        ng = _normalize_guid(clean_text(sw_g))
        if ng:
            sw_guid_set.add(ng)

    port_guid_map: dict[tuple[str, str], str] = {}
    db_csv_path = ibdiagnet_dir / "ibdiagnet2.db_csv"
    if db_csv_path.is_file():
        ports_sec = extract_section("PORTS", db_csv_path)
        if not ports_sec.empty:
            for _, pr in ports_sec.iterrows():
                ng = _normalize_guid(clean_text(pr.get("NodeGUID") or pr.get("NodeGuid")))
                pnum = clean_text(pr.get("PortNum") or pr.get("PortNumber"))
                pg = _normalize_guid(clean_text(pr.get("PortGUID") or pr.get("PortGuid")))
                if ng and pnum and pg and pg != "0x0000000000000000":
                    port_guid_map[(ng, pnum)] = pg

    raw = raw[~raw["phys_port"].str.upper().str.startswith("FNMA")].copy()
    raw = raw[~raw["neighbor_desc"].str.contains(SHARP_AN, na=False, regex=False)].copy()
    xdr = is_xdr(ibdiagnet_dir)

    faulty_raw = pd.DataFrame(columns=raw.columns)
    if xdr:
        all_down = raw.groupby(["hostname", "phys_port"])["sta"].transform(
            lambda states: (states == "DOWN").all()
        )
        raw = raw.loc[~all_down].copy()
        any_down = raw.groupby(["hostname", "phys_port"])["sta"].transform(
            lambda states: (states == "DOWN").any()
        )
        faulty_raw = _collapse_xdr_groups(raw.loc[any_down])
        valid_raw = _collapse_xdr_groups(raw.loc[~any_down])
    else:
        valid_raw = raw.loc[raw["sta"] != "DOWN"].copy()

    def build(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
        rows, unresolved = [], []
        for _, row in df.iterrows():
            neighbor_guid = _normalize_guid(row.get("neighbor_guid", ""))
            neighbor_is_switch = (
                ntmap.get(neighbor_guid, "") == NODE_TYPE_SWITCH
                or neighbor_guid in sw_guid_set
            )
            desc = clean_text(row.get("neighbor_desc"))
            rem_phys_port = clean_text(row.get("neighbor_phys_port"))
            port_guid = port_guid_map.get((neighbor_guid, _neighbor_port_number(rem_phys_port)), "")
            if neighbor_is_switch:
                dst_device = _parse_switch_name_asic(desc)[0]
                dst_port = normalize_switch_port(rem_phys_port)
            else:
                dst_device, dst_port = _split_topology_hca_desc(desc)
            has_port_identity = not neighbor_is_switch and bool(
                normalize_hca_port_guid(port_guid) or normalize_hca_port_guid(dst_port)
            )
            record = {
                "SrcDevice": clean_text(row.get("hostname")),
                "SrcPort": normalize_switch_port(row.get("phys_port")),
                "DstDevice": dst_device,
                "DstPort": dst_port,
                "_dst_is_sw": neighbor_is_switch,
                "_dst_guid": neighbor_guid,
                "_dst_port_guid": port_guid,
            }
            if (not record["DstDevice"] or not record["DstPort"]) and not has_port_identity:
                unresolved.append({
                    "SrcDevice": record["SrcDevice"],
                    "SrcPort": record["SrcPort"],
                    "DstDevice": record["DstDevice"],
                    "DstPort": record["DstPort"],
                    "NeighborGUID": neighbor_guid,
                    "NeighborDescription": desc,
                    "Reason": "neighbor hostname or physical port is unavailable",
                })
            else:
                rows.append(record)
        return (
            pd.DataFrame(rows),
            pd.DataFrame(unresolved, columns=UNRESOLVED_COLUMNS),
        )

    valid, unresolved = build(valid_raw)
    faulty, faulty_unresolved = build(faulty_raw)
    if not faulty_unresolved.empty:
        unresolved = pd.concat([unresolved, faulty_unresolved], ignore_index=True)
    if not valid.empty:
        valid.sort_values(["SrcDevice", "SrcPort"], inplace=True, ignore_index=True)
        valid.attrs["switch_guids"] = frozenset(sw_guid_set)
    return ActualResult(
        links=valid,
        plane_faulty=faulty,
        unresolved=unresolved,
        raw_archive_sha256=raw_sha,
        counter_source=counter_source,
        switch_guids=frozenset(sw_guid_set),
    )


def build_actual_links_from_iblinkinfo(path: Any) -> tuple[ActualResult, pd.DataFrame]:
    """Build the normalized actual topology from an ``iblinkinfo`` text log."""
    ports = parse_iblinkinfo(path)
    external = ports[~ports["InternalLink"] & ~ports["AggregationNode"]].copy()
    external["_active"] = (
        external["LogicalState"].str.casefold().eq("active")
        & external["PhysicalState"].str.casefold().eq("linkup")
    )

    valid_records: list[dict[str, object]] = []
    faulty_records: list[dict[str, object]] = []
    for (_device, _port), group in external.groupby(
        ["SrcDevice", "SrcPort"], sort=False
    ):
        active = group[group["_active"]]
        if active.empty:
            continue
        best = active.iloc[0].to_dict()
        if group["_active"].all():
            valid_records.append(best)
        else:
            best["FaultyPlanes"] = int((~group["_active"]).sum())
            faulty_records.append(best)

    def build(records: list[dict[str, object]]) -> tuple[pd.DataFrame, pd.DataFrame]:
        rows: list[dict[str, object]] = []
        unresolved: list[dict[str, object]] = []
        for record in records:
            link = {
                "SrcDevice": clean_text(record["SrcDevice"]),
                "SrcPort": normalize_switch_port(record["SrcPort"]),
                "DstDevice": clean_text(record["DstDevice"]),
                "DstPort": clean_text(record["DstPort"]),
                "_dst_is_sw": record["DstType"] == "switch",
                "_dst_guid": _normalize_guid(clean_text(record.get("DstGUID", ""))),
            }
            if not link["DstDevice"] or not link["DstPort"]:
                unresolved.append({
                    "SrcDevice": link["SrcDevice"],
                    "SrcPort": link["SrcPort"],
                    "DstDevice": link["DstDevice"],
                    "DstPort": link["DstPort"],
                    "NeighborGUID": "",
                    "NeighborDescription": clean_text(record["DstDescription"]),
                    "Reason": (
                        "destination hostname or port is unavailable "
                        f"(line {record['LineNumber']})"
                    ),
                })
            else:
                rows.append(link)
        return (
            pd.DataFrame(rows),
            pd.DataFrame(unresolved, columns=UNRESOLVED_COLUMNS),
        )

    links, unresolved = build(valid_records)
    faulty, faulty_unresolved = build(faulty_records)
    if not faulty_unresolved.empty:
        unresolved = pd.concat([unresolved, faulty_unresolved], ignore_index=True)
    for frame in (links, faulty):
        if not frame.empty:
            frame.sort_values(["SrcDevice", "SrcPort"], inplace=True, ignore_index=True)
    return (
        ActualResult(
            links=links,
            plane_faulty=faulty,
            unresolved=unresolved,
        ),
        ports.drop(columns=["_active"], errors="ignore"),
    )


def compare_links(actual: pd.DataFrame, planned: pd.DataFrame, *,
                  mapping_failed: pd.DataFrame | None = None,
                  aliases: Any = None,
                  cvt_data: CvtPlanMetadata | None = None,
                  host_interfaces: Any = None,
                  switch_guids: Iterable[str] = (),
                  allow_sim_sources: bool = False) -> CompareResult:
    result = _compare_mapped_links(
        actual,
        planned,
        aliases=aliases,
        cvt_data=cvt_data,
        host_interfaces=host_interfaces,
        switch_guids=switch_guids,
        allow_sim_sources=allow_sim_sources,
    )
    if mapping_failed is None or mapping_failed.empty or result.undefined.empty:
        return result

    # CVT rows with a known switch port and host but no RDMA mapping
    # already count as unchecked. They can never establish a match.
    peers: dict[tuple[str, str], list[str]] = {}
    for row in mapping_failed.itertuples():
        if (is_switch_type(row.SrcType) and row.SrcPort
                and is_host_type(row.DstType) and not row.DstPort):
            key = (device_key(row.SrcDevice), port_key(row.SrcPort))
            peers.setdefault(key, []).append(device_key(row.DstDevice))
    if not peers:
        return result

    resolve = _actual_device_key_resolver(
        pd.concat([planned, mapping_failed], ignore_index=True),
        aliases=aliases,
    )
    keep = []
    for row in result.undefined.itertuples():
        if getattr(row, "Status", "") == "PENDING_HOST_OS":
            keep.append(True)
            continue
        source = (resolve(row.SrcDevice), port_key(row.SrcPort))
        keep.append(peers.get(source) != [resolve(row.DstDevice)])
    result.undefined = result.undefined.loc[keep].reset_index(drop=True)
    return result


def _compare_mapped_links(actual: pd.DataFrame, planned: pd.DataFrame, *,
                          aliases: Any = None,
                          cvt_data: CvtPlanMetadata | None = None,
                          host_interfaces: Any = None,
                          switch_guids: Iterable[str] = (),
                          allow_sim_sources: bool = False) -> CompareResult:
    sw_guid_set: set[str] = {_normalize_guid(g) for g in switch_guids if clean_text(g)}
    if hasattr(actual, "attrs") and isinstance(actual.attrs.get("switch_guids"), (set, frozenset)):
        sw_guid_set.update(_normalize_guid(g) for g in actual.attrs["switch_guids"] if clean_text(g))
    if not actual.empty and "_dst_is_sw" in actual.columns:
        for g_col in ("_dst_guid", "_dst_port_guid", "DstGUID", "NeighborGUID"):
            if g_col in actual.columns:
                for is_sw_v, g_val in zip(actual["_dst_is_sw"].tolist(), actual[g_col].tolist()):
                    if bool(is_sw_v) and clean_text(g_val):
                        sw_guid_set.add(_normalize_guid(clean_text(g_val)))

    actual_valid, actual_conflicts = _find_endpoint_conflicts(actual)
    actual_conflicts = actual_conflicts.drop(
        columns=["_dst_is_sw", "_dst_guid", "_dst_port_guid"], errors="ignore"
    )
    if planned.empty or actual_valid.empty:
        missing_empty = planned.copy()
        if not missing_empty.empty or set(PLAN_COLUMNS).issubset(missing_empty.columns):
            missing_empty = missing_empty.rename(columns={
                "DstDevice": "Expected_DstDevice",
                "DstPort_Alias": "Expected_DstPort_Alias",
                "DstPort": "Expected_DstPort",
            })
        return CompareResult(
            matching=pd.DataFrame(columns=PLAN_COLUMNS),
            missing=missing_empty,
            undefined=actual_valid.drop(
                columns=["_dst_is_sw", "_dst_guid", "_dst_port_guid"], errors="ignore"
            ).copy(),
            miswired=pd.DataFrame(columns=[
                "SrcDevice", "SrcPort_Alias", "SrcPort",
                "Expected_DstDevice", "Expected_DstPort_Alias", "Expected_DstPort",
                "SrcType", "DstType", "Source-Ref", "Actual_DstDevice", "Actual_DstPort",
            ]),
            actual_conflicts=actual_conflicts,
            loose_matching=pd.DataFrame(columns=LOOSE_MATCHING_COLUMNS),
        )

    eff_cvt = cvt_data
    if eff_cvt is None and hasattr(planned, "attrs"):
        cand_cvt = planned.attrs.get("cvt_data")
        if isinstance(cand_cvt, _CvtDataRef):
            eff_cvt = cand_cvt.value
        elif isinstance(cand_cvt, CvtPlanMetadata):
            eff_cvt = cand_cvt

    left = planned.copy()
    left.attrs = {}
    resolve_actual_device = _actual_device_key_resolver(left, aliases=aliases)
    normalize_hca_port = build_hca_port_normalizer(
        left, cvt_data=eff_cvt, aliases=aliases, resolve_dev=resolve_actual_device
    )

    guid_col_vals = [""] * len(actual_valid)
    for g_cand in ("_dst_guid", "DstGUID", "NeighborGUID"):
        if g_cand in actual_valid.columns:
            guid_col_vals = [
                _normalize_guid(clean_text(v)) for v in actual_valid[g_cand].tolist()
            ]
            break

    # A NodeGUID identifies an adapter, never a substitute for the port GUID.
    port_guid_vals = [""] * len(actual_valid)
    for pg_cand in ("_dst_port_guid", "PortGUID"):
        if pg_cand in actual_valid.columns:
            port_guid_vals = [_normalize_guid(clean_text(v)) for v in actual_valid[pg_cand].tolist()]
            break

    has_dst_is_sw = "_dst_is_sw" in actual_valid.columns
    dst_is_sw_flags = (
        [bool(v) for v in actual_valid["_dst_is_sw"].tolist()]
        if has_dst_is_sw
        else [False] * len(actual_valid)
    )

    host_guid_registry = load_host_interface_guids(
        host_interfaces,
        planned=left,
        cvt_data=eff_cvt,
        aliases=aliases,
        resolve_dev=resolve_actual_device,
        normalize_hca_port=normalize_hca_port,
        switch_guids=sw_guid_set,
        allow_sim_sources=allow_sim_sources,
    )

    planned_sw_keys: set[str] = set()
    planned_hca_peer_by_src: dict[tuple[str, str], str] = {}
    has_src_type = "SrcType" in left.columns
    has_dst_type = "DstType" in left.columns
    for p_row in left.to_dict("records"):
        sk = device_key(p_row.get("SrcDevice"))
        spk = port_key(p_row.get("SrcPort"))
        dk = device_key(p_row.get("DstDevice"))
        st = p_row.get("SrcType", "") if has_src_type else "switch"
        dt = p_row.get("DstType", "") if has_dst_type else ""
        if is_switch_type(st):
            planned_sw_keys.add(sk)
        if is_switch_type(dt):
            planned_sw_keys.add(dk)
        elif is_host_type(dt) or not dt:
            planned_hca_peer_by_src[(sk, spk)] = clean_text(p_row.get("DstDevice"))

    any_host_src = bool(has_src_type and left["SrcType"].map(is_host_type).any())

    right = actual_valid.drop(
        columns=["_dst_is_sw", "_dst_guid", "_dst_port_guid", "PortGUID", "DstGUID", "NeighborGUID"],
        errors="ignore",
    ).copy()
    right.attrs = {}
    norm_src_ports: list[str] = []
    norm_dst_ports: list[str] = []
    eff_dst_is_sw: list[bool] = []
    for idx_pos, r_row in enumerate(right.to_dict("records")):
        raw_sd = clean_text(r_row.get("SrcDevice"))
        raw_sp = clean_text(r_row.get("SrcPort"))
        raw_dd = clean_text(r_row.get("DstDevice"))
        raw_dp = clean_text(r_row.get("DstPort"))
        res_sd = resolve_actual_device(raw_sd)
        res_dd = resolve_actual_device(raw_dd)

        if any_host_src and res_sd and res_sd not in planned_sw_keys:
            norm_sp = normalize_hca_port(raw_sp, actual_host=raw_sd)
        else:
            norm_sp = raw_sp

        is_sw_dst = dst_is_sw_flags[idx_pos] if has_dst_is_sw else (res_dd in planned_sw_keys)
        eff_dst_is_sw.append(bool(is_sw_dst))
        if not is_sw_dst:
            planned_peer = planned_hca_peer_by_src.get((res_sd, port_key(norm_sp)), "")
            norm_dp = normalize_hca_port(
                raw_dp, actual_host=raw_dd, planned_host=planned_peer
            )
        else:
            norm_dp = raw_dp

        norm_src_ports.append(norm_sp)
        norm_dst_ports.append(norm_dp)

    right["SrcPort"] = norm_src_ports
    right["DstPort"] = norm_dst_ports
    right["_ActualDstGUID"] = guid_col_vals
    right["_ActualDstPortGUID"] = port_guid_vals
    right["_ActualDstIsSw"] = eff_dst_is_sw

    left["_SrcDeviceKey"] = left["SrcDevice"].map(device_key)
    left["_SrcPortKey"] = left["SrcPort"].map(port_key)
    left["_DstDeviceKey"] = left["DstDevice"].map(device_key)
    planned_device_keys = set(left["_SrcDeviceKey"]) | set(left["_DstDeviceKey"])
    known_hosts = planned_device_keys | set(host_guid_registry.hosts_with_guid)
    known_hosts.update(getattr(aliases, "alias_to_canonical", {}) or {})
    left["_DstPortKey"] = left["DstPort"].map(port_key)
    right["_SrcDeviceKey"] = right["SrcDevice"].map(resolve_actual_device)
    right["_SrcPortKey"] = right["SrcPort"].map(port_key)
    right["_DstDeviceKey"] = right["DstDevice"].map(resolve_actual_device)
    right["_DstPortKey"] = right["DstPort"].map(port_key)
    right.rename(columns={
        "SrcDevice": "Actual_SrcDevice", "SrcPort": "Actual_SrcPort",
        "DstDevice": "Actual_DstDevice", "DstPort": "Actual_DstPort",
        "_DstDeviceKey": "_ActualDstDeviceKey", "_DstPortKey": "_ActualDstPortKey",
    }, inplace=True)

    merged = left.merge(
        right, on=["_SrcDeviceKey", "_SrcPortKey"], how="outer", indicator=True
    )
    match_mask = (
        (merged["_merge"] == "both")
        & (merged["_DstDeviceKey"] == merged["_ActualDstDeviceKey"])
        & (merged["_DstPortKey"] == merged["_ActualDstPortKey"])
    )
    matching = merged.loc[match_mask].copy()
    miswired = merged.loc[(merged["_merge"] == "both") & ~match_mask].copy()

    # Record same-server HCA port mismatch via internal flag (do NOT emit "Operator action" column).
    if not miswired.empty and "DstType" in miswired:
        hca = r"(?:mlx5_\d+|hca-\d+)"
        local_hca = (
            miswired["DstType"].map(is_host_type)
            & miswired["_DstDeviceKey"].eq(miswired["_ActualDstDeviceKey"])
            & miswired["_DstPortKey"].str.fullmatch(hca, na=False)
            & miswired["_ActualDstPortKey"].str.fullmatch(hca, na=False)
        )
        miswired["_local_hca_mismatch"] = local_hca

    # Rule 4: Unprovisioned live-image hostnames (`scout`, `localhost`, `localhost.localdomain`)
    # + ConnectX-8 dual-port `NodeGUID + 0x30` cross-wire detection (scoped strictly to <= 4-rail CX8 dual-port hosts).
    allowed_cx8_rails = {"mlx5_0", "mlx5_1", "mlx5_2", "mlx5_3"}
    cvt_meta_for_cx8: CvtPlanMetadata | None = None
    if isinstance(getattr(planned, "attrs", None), dict):
        cand_meta = planned.attrs.get("cvt_data")
        if isinstance(cand_meta, _CvtDataRef):
            cvt_meta_for_cx8 = cand_meta.value
        elif isinstance(cand_meta, CvtPlanMetadata):
            cvt_meta_for_cx8 = cand_meta

    planned_host_rails: dict[str, set[str]] = defaultdict(set)
    for p_row in merged.loc[merged["_merge"].isin(["both", "left_only"])].to_dict("records"):
        if is_switch_type(p_row.get("SrcType", "switch")) and is_host_type(p_row.get("DstType", "")):
            hk_p = clean_text(p_row.get("_DstDeviceKey"))
            rk_p = clean_text(p_row.get("_DstPortKey"))
            if hk_p and rk_p:
                planned_host_rails[hk_p].add(rk_p)

    def _is_cx8_dual_port_host(hk_cand: str) -> bool:
        rails = planned_host_rails.get(hk_cand, set())
        if not rails or len(rails) > 4 or not (rails <= allowed_cx8_rails):
            return False
        if cvt_meta_for_cx8 is not None:
            ninfo = cvt_meta_for_cx8.nodes.get(hk_cand)
            if ninfo is not None and ninfo.server_profile:
                prof_ports = cvt_meta_for_cx8.profiles.get(ninfo.server_profile.casefold(), [])
                if len(prof_ports) > 4:
                    return False
                prof_rdmas = {port_key(p.rdma_name) for p in prof_ports if clean_text(p.rdma_name)}
                if prof_rdmas and not (prof_rdmas <= allowed_cx8_rails):
                    return False
        return True

    paired_actual = merged.loc[merged["_merge"] == "both"]
    guid_to_obs: dict[int, list[dict[str, Any]]] = defaultdict(list)
    host_rail_obs: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for m_idx, m_row in zip(paired_actual.index, paired_actual.to_dict("records")):
        if not (is_switch_type(m_row.get("SrcType", "switch")) and is_host_type(m_row.get("DstType", ""))):
            continue
        g_hex = clean_text(m_row.get("_ActualDstGUID"))
        g_int = _parse_guid_int(g_hex)
        if g_int is None:
            continue
        obs_entry = {
            "idx": m_idx,
            "exp_host_key": clean_text(m_row.get("_DstDeviceKey")),
            "exp_host": clean_text(m_row.get("DstDevice")),
            "exp_port_key": clean_text(m_row.get("_DstPortKey")),
            "exp_port": clean_text(m_row.get("DstPort")),
            "act_dev": clean_text(m_row.get("Actual_DstDevice")),
            "act_port_key": clean_text(m_row.get("_ActualDstPortKey")),
            "src_dev": clean_text(m_row.get("SrcDevice")),
            "src_port": clean_text(m_row.get("SrcPort")),
            "guid_int": g_int,
            "guid_hex": g_hex,
        }
        guid_to_obs[g_int].append(obs_entry)
        if obs_entry["act_port_key"] == obs_entry["exp_port_key"]:
            host_rail_obs[obs_entry["exp_host_key"]][obs_entry["exp_port_key"]] = obs_entry

    crosswire_by_idx: dict[Any, tuple[str, str]] = {}
    for exp_h_key, rails_map in host_rail_obs.items():
        if not _is_cx8_dual_port_host(exp_h_key):
            continue
        for r_even, r_odd in _CX8_DUAL_PORT_PAIRS:
            if r_even not in rails_map or r_odd not in rails_map:
                continue
            ev = rails_map[r_even]
            od = rails_map[r_odd]
            if not (_is_unprovisioned_image_host(ev["act_dev"]) and _is_unprovisioned_image_host(od["act_dev"])):
                continue
            if od["guid_int"] - ev["guid_int"] == _CX8_SIBLING_GUID_STEP:
                continue
            plus_peers = [
                o for o in guid_to_obs.get(ev["guid_int"] + _CX8_SIBLING_GUID_STEP, [])
                if o["exp_host_key"] != exp_h_key
                and _is_unprovisioned_image_host(o["act_dev"])
                and o["exp_port_key"] == r_odd
                and o["act_port_key"] == r_odd
                and _is_cx8_dual_port_host(o["exp_host_key"])
            ]
            minus_peers = [
                o for o in guid_to_obs.get(od["guid_int"] - _CX8_SIBLING_GUID_STEP, [])
                if o["exp_host_key"] != exp_h_key
                and _is_unprovisioned_image_host(o["act_dev"])
                and o["exp_port_key"] == r_even
                and o["act_port_key"] == r_even
                and _is_cx8_dual_port_host(o["exp_host_key"])
            ]
            if not plus_peers and not minus_peers:
                continue
            ref_peer = plus_peers[0] if plus_peers else minus_peers[0]
            grp_hosts = "|".join(sorted([exp_h_key, ref_peer["exp_host_key"]]))
            grp_key = f"{grp_hosts}|{r_even}:{r_odd}"
            for side_item, side_peers, delta_lbl, sib_val in (
                (ev, plus_peers, "+0x30", ev["guid_int"] + _CX8_SIBLING_GUID_STEP),
                (od, minus_peers, "-0x30", od["guid_int"] - _CX8_SIBLING_GUID_STEP),
            ):
                p_hit = side_peers[0] if side_peers else ref_peer
                sib_hex = f"0x{sib_val:016x}"
                msg = (
                    f"[CX8-GUID-Cross] Dual-port CX8 NodeGUID + 0x30 cross-wire on {ev['exp_host']} "
                    f"({r_even}={ev['guid_hex']}, {r_odd}={od['guid_hex']}, diff != +0x30): "
                    f"sibling GUID {sib_hex} ({delta_lbl}) observed at {p_hit['src_dev']}:{p_hit['src_port']} "
                    f"(expected {p_hit['exp_host']}:{p_hit['exp_port']}) - "
                    f"verify host cable labels and swap cross-wired rail between {ev['exp_host']} and {p_hit['exp_host']}"
                )
                crosswire_by_idx[side_item["idx"]] = (grp_key, msg)

    loose_matching_rows: list[dict[str, object]] = []
    pending_undefined_rows: list[dict[str, object]] = []
    if not miswired.empty:
        keep_miswired_mask: list[bool] = []
        cw_groups: list[str] = []
        cw_actions: list[str] = []
        for m_idx, m_row in zip(miswired.index, miswired.to_dict("records")):
            # Iron Law: SW-SW links strictly match hostname & port and NEVER enter Loose_Matching_Links!
            is_sw_hca = (
                is_switch_type(m_row.get("SrcType", "switch"))
                and is_host_type(m_row.get("DstType", ""))
                and not bool(m_row.get("_ActualDstIsSw", False))
            )
            act_dev = clean_text(m_row.get("Actual_DstDevice"))
            actual_key = clean_text(m_row.get("_ActualDstDeviceKey"))
            exp_dev = clean_text(m_row.get("DstDevice"))
            exp_port = clean_text(m_row.get("DstPort"))
            exp_host_k = resolve_actual_device(exp_dev) or clean_text(m_row.get("_DstDeviceKey"))
            exp_port_k = clean_text(m_row.get("_DstPortKey"))
            act_port_k = clean_text(m_row.get("_ActualDstPortKey"))
            port_as_guid = normalize_hca_port_guid(act_port_k)
            missing_label = act_port_k.casefold() in {"", "-", "n/a", "unknown"} or bool(port_as_guid)
            # Configured test hosts follow strict name+port matching only, even when
            # a GUID happens to be registered against the planned GPU.
            strict_only = any(re.fullmatch(r"test(?:-.*|\d{3})", n.split(".", 1)[0], re.I)
                              for n in (act_dev, actual_key, exp_dev))
            same_host = actual_key == exp_host_k
            unconfigured = not act_dev or _is_uninitialized_hca_name(act_dev) or actual_key not in known_hosts
            if is_sw_hca and not strict_only and (missing_label if same_host else unconfigured):
                observed = m_row.get("_ActualDstPortGUID") or port_as_guid
                obs_guid = normalize_hca_port_guid(observed, switch_guids=sw_guid_set)
                guid_owner = host_guid_registry.guid_to_owner.get(obs_guid) if obs_guid else None
                expected_reg_guid = host_guid_registry.endpoint_to_guid.get((exp_host_k, exp_port_k))

                if guid_owner is not None:
                    owner_hk, owner_pk, owner_raw_h, owner_raw_p = guid_owner
                    if (owner_hk, owner_pk) == (exp_host_k, exp_port_k) and (
                        (missing_label or act_port_k == exp_port_k) and (not port_as_guid or port_as_guid == obs_guid)
                    ):
                        keep_miswired_mask.append(False)
                        loose_matching_rows.append({
                            "SrcDevice": clean_text(m_row.get("SrcDevice")) or clean_text(m_row.get("Actual_SrcDevice")),
                            "SrcPort_Alias": clean_text(m_row.get("SrcPort_Alias")),
                            "SrcPort": clean_text(m_row.get("SrcPort")) or clean_text(m_row.get("Actual_SrcPort")),
                            "Expected_DstDevice": exp_dev,
                            "Expected_DstPort_Alias": clean_text(m_row.get("DstPort_Alias")),
                            "Expected_DstPort": exp_port,
                            "Actual_DstDevice": act_dev,
                            "Actual_DstPort": clean_text(m_row.get("Actual_DstPort")),
                            "Actual_DstGUID": obs_guid,
                            "Reason": (
                                f"Matched registered HCA PortGUID {obs_guid} for {exp_dev}:{exp_port} "
                                f"with incomplete or unconfigured peer {act_dev or '-'}"
                            ),
                            "Source-Ref": clean_text(m_row.get("Source-Ref")),
                        })
                    else:
                        keep_miswired_mask.append(True)
                        cw_groups.append("")
                        if (owner_hk, owner_pk) == (exp_host_k, exp_port_k):
                            cw_actions.append(
                                f"[GUID-Miswire] PortGUID {obs_guid} belongs to {exp_dev}:{exp_port}, "
                                f"but {act_dev} reports {act_port_k or 'no port'}. Verify the HCA port name."
                            )
                        else:
                            cw_actions.append(
                                f"[GUID-Miswire] Observed HCA PortGUID {obs_guid} ({act_dev}) is registered to "
                                f"{owner_raw_h}:{owner_raw_p}, expected {exp_dev}:{exp_port}"
                            )
                elif obs_guid and (
                    obs_guid in host_guid_registry.conflicted_guids
                    or obs_guid in host_guid_registry.rejected_guids
                ):
                    keep_miswired_mask.append(True)
                    cw_groups.append("")
                    cw_actions.append(
                        f"[GUID-Conflict] Observed PortGUID {obs_guid} has conflicting or invalid ownership in 04-host-interfaces.csv"
                    )
                elif expected_reg_guid is not None:
                    keep_miswired_mask.append(True)
                    cw_groups.append("")
                    cw_actions.append(
                        f"[GUID-Mismatch] Expected PortGUID {expected_reg_guid} for {exp_dev}:{exp_port}, "
                        f"but observed {obs_guid or 'unreadable GUID'} ({act_dev})"
                    )
                elif not _is_uninitialized_hca_name(act_dev) or (not missing_label and act_port_k != exp_port_k):
                    keep_miswired_mask.append(True)
                    cw_groups.append("")
                    cw_actions.append("")
                elif m_idx in crosswire_by_idx:
                    grp_k, act_msg = crosswire_by_idx[m_idx]
                    keep_miswired_mask.append(True)
                    cw_groups.append(grp_k)
                    cw_actions.append(act_msg)
                else:
                    keep_miswired_mask.append(False)
                    pending_undefined_rows.append({
                        "SrcDevice": clean_text(m_row.get("SrcDevice")) or clean_text(m_row.get("Actual_SrcDevice")),
                        "SrcPort": clean_text(m_row.get("SrcPort")) or clean_text(m_row.get("Actual_SrcPort")),
                        "DstDevice": f"{act_dev} (expected {exp_dev})",
                        "DstPort": clean_text(m_row.get("Actual_DstPort")),
                        "Status": "PENDING_HOST_OS",
                        "Reason": f"Host booted in provisioning image ({act_dev}); rail port matches Server Profile",
                        "Source-Ref": clean_text(m_row.get("Source-Ref")),
                        "_planned_dst_device": exp_dev,
                        "_planned_dst_port": exp_port,
                        "_planned_src_port_alias": clean_text(m_row.get("SrcPort_Alias")),
                        "_planned_dst_port_alias": clean_text(m_row.get("DstPort_Alias")),
                    })
            else:
                keep_miswired_mask.append(True)
                cw_groups.append("")
                cw_actions.append(
                    f"Expected {exp_dev}:{exp_port}, observed {act_dev}:{act_port_k or '-'}. Verify the HCA name and port."
                    if is_sw_hca and strict_only else ""
                )
        miswired = miswired.loc[keep_miswired_mask].copy()
        miswired["_cross_wire_group"] = cw_groups
        miswired["_cross_wire_action"] = cw_actions

    missing = merged.loc[merged["_merge"] == "left_only"].copy()
    undefined = merged.loc[merged["_merge"] == "right_only"].copy()

    # The live SW-SW table is bidirectional while a plan contains one physical
    # link row. Remove the reverse live row for both Matching and Miswired
    # source endpoints; otherwise every miswire is also counted as Undefined.
    reverse_keys = set(
        zip(
            paired_actual["_ActualDstDeviceKey"],
            paired_actual["_ActualDstPortKey"],
            paired_actual["_SrcDeviceKey"],
            paired_actual["_SrcPortKey"],
        )
    )
    if not undefined.empty:
        undef_keys = list(
            zip(
                undefined["_SrcDeviceKey"],
                undefined["_SrcPortKey"],
                undefined["_ActualDstDeviceKey"],
                undefined["_ActualDstPortKey"],
            )
        )
        reverse_mask = [uk in reverse_keys for uk in undef_keys]
        undefined = undefined.loc[[not m for m in reverse_mask]].copy()

    internal = [
        "_SrcDeviceKey", "_SrcPortKey", "_DstDeviceKey", "_DstPortKey",
        "_ActualDstDeviceKey", "_ActualDstPortKey", "_ActualDstGUID",
        "_ActualDstPortGUID", "_ActualDstIsSw", "_merge",
    ]
    actual_display = [
        "Actual_SrcDevice", "Actual_SrcPort", "Actual_DstDevice", "Actual_DstPort",
    ]
    matching.drop(columns=internal + actual_display, errors="ignore", inplace=True)
    missing.drop(columns=internal + actual_display, errors="ignore", inplace=True)
    missing.rename(columns={
        "DstDevice": "Expected_DstDevice", "DstPort_Alias": "Expected_DstPort_Alias",
        "DstPort": "Expected_DstPort",
    }, inplace=True)
    miswired.drop(columns=internal + ["Actual_SrcDevice", "Actual_SrcPort"], errors="ignore", inplace=True)
    miswired.rename(columns={
        "DstDevice": "Expected_DstDevice", "DstPort_Alias": "Expected_DstPort_Alias",
        "DstPort": "Expected_DstPort",
    }, inplace=True)
    undefined = undefined[["Actual_SrcDevice", "Actual_SrcPort", "Actual_DstDevice", "Actual_DstPort"]].rename(
        columns={
            "Actual_SrcDevice": "SrcDevice", "Actual_SrcPort": "SrcPort",
            "Actual_DstDevice": "DstDevice", "Actual_DstPort": "DstPort",
        }
    )
    if pending_undefined_rows:
        if not undefined.empty:
            undefined = undefined.copy()
            undefined["Status"] = ""
            undefined["Reason"] = ""
            undefined["Source-Ref"] = ""
            undefined["_planned_dst_device"] = ""
            undefined["_planned_dst_port"] = ""
            undefined["_planned_src_port_alias"] = ""
            undefined["_planned_dst_port_alias"] = ""
            undefined = pd.concat(
                [undefined, pd.DataFrame(pending_undefined_rows)], ignore_index=True
            )
        else:
            undefined = pd.DataFrame(pending_undefined_rows)
    loose_matching_df = (
        pd.DataFrame(loose_matching_rows, columns=LOOSE_MATCHING_COLUMNS)
        if loose_matching_rows
        else pd.DataFrame(columns=LOOSE_MATCHING_COLUMNS)
    )
    return CompareResult(
        matching=matching.reset_index(drop=True), missing=missing.reset_index(drop=True),
        undefined=undefined.reset_index(drop=True), miswired=miswired.reset_index(drop=True),
        actual_conflicts=actual_conflicts.reset_index(drop=True),
        loose_matching=loose_matching_df.reset_index(drop=True),
    )


# ─── Wire-Format `ib-cvt.json` Payload Builder & Q-IB-COMPARE Audit ─────────


def _json_text(value: Any) -> str | None:
    text = clean_text(value)
    return text if text else None


def _output_node_name(value: Any) -> str | None:
    text = clean_text(value)
    return text.lower() if text else None


def _output_port_name(value: Any) -> str | None:
    text = clean_text(value)
    return text if text else None


def _rack_display_name(value: Any) -> str | None:
    rack = clean_text(value)
    if not rack:
        return None
    if "-" in rack:
        suffix = rack.rsplit("-", 1)[1]
        return suffix or rack
    return rack


def _parse_finite_float(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        fval = float(value)
        return fval if math.isfinite(fval) else None
    text = clean_text(value)
    if not text or text.upper() in {"NA", "N/A", "NONE", "NULL", "NAN", "-"}:
        return None
    try:
        fval = float(text)
    except ValueError:
        return None
    return fval if math.isfinite(fval) else None


def _parse_counter_int(value: Any) -> int | None:
    text = clean_text(value)
    if not text or text.upper() in {"NA", "N/A", "NONE", "NULL", "NAN", "-"}:
        return None
    try:
        return int(text, 0)
    except ValueError:
        try:
            fval = float(text)
        except ValueError:
            return None
        return int(fval) if math.isfinite(fval) else None


def _threshold_to_dbm(value: Any) -> float | None:
    numeric = _parse_finite_float(value)
    if numeric is None or numeric <= 0:
        return None
    return round(10.0 * math.log10(numeric / 1000.0), 2)


def _scientific_ber_string(value: float | None) -> str | None:
    if value is None or not math.isfinite(value):
        return None
    return format(Decimal(str(value)).normalize(), "E")


def _speed_name(records: Sequence[_WirePortRuntime]) -> str | None:
    values = sorted({r.speed_gbps for r in records if r.speed_gbps is not None and math.isfinite(r.speed_gbps)})
    if not values:
        return None
    if len(values) != 1:
        return "/".join("%gG" % v for v in values)
    known = {
        200.0: "XDR",
        100.0: "NDR",
        50.0: "HDR",
        25.0: "EDR",
        14.0: "FDR",
        10.0: "QDR",
        5.0: "DDR",
        2.5: "SDR",
    }
    return known.get(values[0], "%gG" % values[0])


def circuit_identifier_values(protocol: str, a_node: str, a_port: str, z_node: str, z_port: str) -> str:
    material = "|".join(
        clean_text(v).casefold() for v in (protocol, a_node, a_port, z_node, z_port)
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def circuit_identifier(link: CvtPlannedLink) -> str:
    return circuit_identifier_values(link.protocol, link.a_node, link.a_port, link.z_node, link.z_port)


def _extract_run_timestamp_from_lines(lines: Iterable[str]) -> float | None:
    for line in lines:
        match = _RUN_TIMESTAMP_RE.search(line)
        if not match:
            continue
        try:
            parsed = datetime.strptime(f"{match.group(1)} {match.group(2)}", "%Y-%m-%d %H:%M:%S %z")
        except ValueError:
            continue
        return parsed.timestamp()
    return None


def _archive_cables_member_info(actual_input: Any) -> tuple[str | None, float | None]:
    from pathlib import Path as _Path
    if actual_input is None:
        return None, None
    p = _Path(actual_input)
    if not p.is_file():
        return None, None
    try:
        if tarfile.is_tarfile(p):
            with tarfile.open(p, mode="r:*") as archive:
                for member in archive:
                    if member.isfile() and posixpath.basename(member.name) == "ibdiagnet2.cables":
                        return member.name, float(member.mtime)
        elif zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as archive:
                for info in archive.infolist():
                    if not info.is_dir() and posixpath.basename(info.filename) == "ibdiagnet2.cables":
                        dt = datetime(*info.date_time)
                        return info.filename, float(dt.timestamp())
    except Exception:
        return None, None
    return None, None


def _endpoint_key(node: Any, port: Any) -> str:
    return f"{device_key(node)}|{port_key(port)}"


def _port_lookup_keys(resolve_dev: Callable[[object], str], node: str, port: str,
                      ib_to_phys: Mapping[tuple[str, str], str] | None = None,
                      switch_description: str = "") -> list[str]:
    resolved_node = resolve_dev(node)
    raw_node = device_key(node)
    candidates: list[str] = []
    p_raw = port_key(port)
    p_norm = port_key(normalize_switch_port(port))
    port_variants = [p_raw]
    if p_norm and p_norm not in port_variants:
        port_variants.append(p_norm)
    if ib_to_phys is not None:
        for nk in (resolved_node, raw_node):
            mapped_phys = ib_to_phys.get((nk, p_raw))
            if mapped_phys and port_key(mapped_phys) not in port_variants:
                port_variants.append(port_key(mapped_phys))
    if p_raw.isdigit():
        sw_port = port_key(ib_port_to_switch_port(p_raw, switch_description=switch_description))
        if sw_port and sw_port not in port_variants:
            port_variants.append(sw_port)

    for nk in (resolved_node, raw_node):
        if not nk:
            continue
        for pv in port_variants:
            if not pv:
                continue
            ek = f"{nk}|{pv}"
            if ek not in candidates:
                candidates.append(ek)
    return candidates


def _lookup_first(mapping: Mapping[str, Any], keys: Sequence[str], default: Any = None) -> Any:
    for k in keys:
        if k in mapping:
            return mapping[k]
    return default


def _parse_iblinkinfo_observations(
    lines: Iterable[str],
    resolve_dev: Callable[[object], str],
) -> tuple[dict[str, list[_WireObservation]], set[int], float | None]:
    topology: dict[str, list[_WireObservation]] = defaultdict(list)
    planes_seen: set[int] = set()
    run_ts: float | None = None
    current_node = ""
    current_sw_desc = ""
    current_plane = 1

    for line in lines:
        if run_ts is None:
            m_ts = _RUN_TIMESTAMP_RE.search(line)
            if m_ts:
                try:
                    run_ts = datetime.strptime(f"{m_ts.group(1)} {m_ts.group(2)}", "%Y-%m-%d %H:%M:%S %z").timestamp()
                except ValueError:
                    pass
        stripped_nl = line.rstrip("\r\n")
        hdr = _IBLINK_SWITCH_HDR_RE.match(stripped_nl)
        if hdr:
            current_node = clean_text(hdr.group(1))
            current_sw_desc = stripped_nl
            current_plane = int(hdr.group(2))
            planes_seen.add(current_plane)
            continue
        plain_hdr = _IBLINK_SWITCH_PLAIN_HDR_RE.match(stripped_nl)
        if plain_hdr:
            sw_desc = clean_text(plain_hdr.group(1))
            sw_name, asic = _parse_switch_name_asic(sw_desc)
            current_node = clean_text(sw_name)
            current_sw_desc = sw_desc
            current_plane = int(asic[1:]) if asic.upper().startswith("U") and asic[1:].isdigit() else 1
            planes_seen.add(current_plane)
            continue
        if line.startswith(("CA:", "Router:")):
            current_node = ""
            current_sw_desc = ""
            continue
        if not current_node:
            continue
        local = _IBLINK_LINE_RE.match(line)
        if not local:
            continue
        local_port_token = clean_text(local.group(1))
        local_ext_hint = clean_text(local.group(2))
        state = clean_text(local.group(3))
        rem_port_m = _IBLINK_REMOTE_PORT_RE.search(line)
        desc_m = _QUOTED_RE.search(line)
        desc = clean_text(desc_m.group(1)) if desc_m else ""
        if SHARP_AN in desc:
            continue
        raw_rem_port = clean_text(rem_port_m.group(1)) if rem_port_m else ""
        rem_ext_hint = clean_text(rem_port_m.group(2)) if rem_port_m else ""
        if desc:
            sw_m = re.match(r"^MF0;([^:]+):", desc, re.IGNORECASE)
            if sw_m:
                remote_node = clean_text(sw_m.group(1))
                if rem_ext_hint:
                    remote_port = ib_port_to_switch_port(raw_rem_port, switch_description=desc, bracket_hint=rem_ext_hint)
                elif raw_rem_port.isdigit():
                    remote_port = ib_port_to_switch_port(raw_rem_port, switch_description=desc)
                else:
                    remote_port = raw_rem_port
            else:
                h_node, h_port = split_hca_desc(desc)
                remote_node = clean_text(h_node)
                remote_port = clean_text(h_port) if h_port else raw_rem_port
        else:
            remote_node, remote_port = "", ""

        # Skip internal ASIC-to-ASIC switch links
        if remote_node and resolve_dev(remote_node) == resolve_dev(current_node) and desc.upper().startswith("MF0;"):
            continue
        if local_port_token.upper().startswith("FNMA"):
            continue

        obs = _WireObservation(
            plane=current_plane,
            active=("active" in state.casefold() and "linkup" in state.replace(" ", "").casefold()),
            remote_node=remote_node,
            remote_port=remote_port,
        )
        rnode = resolve_dev(current_node)
        keys_to_store = {_endpoint_key(rnode, local_port_token), _endpoint_key(current_node, local_port_token)}
        if local_port_token.isdigit() or local_ext_hint:
            swp = ib_port_to_switch_port(
                local_port_token,
                switch_description=current_sw_desc,
                bracket_hint=local_ext_hint,
            )
            if swp:
                keys_to_store.add(_endpoint_key(rnode, swp))
                keys_to_store.add(_endpoint_key(current_node, swp))
        if not local_port_token.isdigit():
            norm_lp = normalize_switch_port(local_port_token)
            keys_to_store.add(_endpoint_key(rnode, norm_lp))
            keys_to_store.add(_endpoint_key(current_node, norm_lp))
        for k in keys_to_store:
            topology[k].append(obs)

    return topology, planes_seen, run_ts


def _parse_cables_file(
    cables_path: Any,
    resolve_dev: Callable[[object], str],
    member_name: str | None,
    member_timestamp: float | None,
) -> tuple[dict[str, _WireCableInfo], float | None]:
    from pathlib import Path as _Path
    p = _Path(cables_path)
    if not p.is_file():
        return {}, None
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    run_ts = _extract_run_timestamp_from_lines(lines)
    eff_member_name = member_name if member_name is not None else p.name
    cables: dict[str, _WireCableInfo] = {}
    current_name = ""
    current = _WireCableInfo(member_name=eff_member_name, member_timestamp=member_timestamp)

    def save_current() -> None:
        if not current_name:
            return
        sw_m = re.match(r"^(.+?)/U\d+/(.+)$", clean_text(current_name), re.IGNORECASE)
        if sw_m:
            node, port = clean_text(sw_m.group(1)), clean_text(sw_m.group(2))
        else:
            parts = clean_text(current_name).split("/")
            if len(parts) >= 2:
                node, port = parts[0], parts[1]
            else:
                return
        if not node or not port:
            return
        current.rx_power_lane = current.rx_power_lane[:4]
        current.tx_power_lane = current.tx_power_lane[:4]
        for nk in {resolve_dev(node), device_key(node)}:
            if not nk:
                continue
            for pk in {port_key(port), port_key(normalize_switch_port(port))}:
                if not pk:
                    continue
                ek = f"{nk}|{pk}"
                existing = cables.get(ek)
                if existing is None or current.score() > existing.score():
                    cables[ek] = current

    for line in lines:
        hdr = _CABLE_HEADER_RE.match(line.rstrip("\r\n"))
        if hdr:
            save_current()
            current_name = clean_text(hdr.group(1))
            current = _WireCableInfo(member_name=eff_member_name, member_timestamp=member_timestamp)
            continue
        if not current_name:
            continue
        stripped = line.strip()
        if stripped.startswith("PN:"):
            current.cable_pn = _json_text(stripped.split(":", 1)[1])
        elif stripped.startswith("SN:"):
            current.cable_sn = _json_text(stripped.split(":", 1)[1])
        elif stripped.startswith("FW Version:"):
            current.module_fw_version = _json_text(stripped.split(":", 1)[1])
        elif stripped.startswith("Temperature:"):
            current.module_temperature = _parse_finite_float(stripped.split(":", 1)[1].rstrip("C"))
        elif stripped.startswith("AlarmTemperatureHighThresh:"):
            current.temperature_high_th = _parse_finite_float(stripped.split(":", 1)[1].rstrip("C"))
        elif stripped.startswith("AlarmTemperatureLowThresh:"):
            current.temperature_low_th = _parse_finite_float(stripped.split(":", 1)[1].rstrip("C"))
        elif stripped.startswith("RXPowerHighThresh:"):
            current.rx_power_high_th = _threshold_to_dbm(stripped.split(":", 1)[1])
        elif stripped.startswith("RXPowerLowThresh:"):
            current.rx_power_low_th = _threshold_to_dbm(stripped.split(":", 1)[1])
        elif stripped.startswith("TXPowerHighThresh:"):
            current.tx_power_high_th = _threshold_to_dbm(stripped.split(":", 1)[1])
        elif stripped.startswith("TXPowerLowThresh:"):
            current.tx_power_low_th = _threshold_to_dbm(stripped.split(":", 1)[1])
        else:
            rx_m = re.match(r"RX(\d+)\s+Power:\s*[-+0-9.eE]+\s+mW,\s*([-+0-9.eE]+)\s+dBm", stripped)
            tx_m = re.match(r"TX(\d+)\s+Power:\s*[-+0-9.eE]+\s+mW,\s*([-+0-9.eE]+)\s+dBm", stripped)
            if rx_m:
                val = _parse_finite_float(rx_m.group(2))
                if val is not None:
                    current.rx_power_lane.append(val)
            elif tx_m:
                val = _parse_finite_float(tx_m.group(2))
                if val is not None:
                    current.tx_power_lane.append(val)
    save_current()
    return cables, run_ts


def _parse_pm_agg_file(pm_path: Any, resolve_dev: Callable[[object], str]) -> tuple[dict[str, dict[str, int]], float | None]:
    from pathlib import Path as _Path
    p = _Path(pm_path)
    if not p.is_file():
        return {}, None
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    run_ts = _extract_run_timestamp_from_lines(lines)
    counters: dict[str, dict[str, int]] = {}
    current_keys: list[str] = []
    current: dict[str, int] = {}

    def save_current() -> None:
        for k in current_keys:
            counters[k] = dict(current)

    for line in lines:
        hdr = _PM_HEADER_RE.match(line.rstrip("\r\n"))
        if hdr:
            save_current()
            host, label = clean_text(hdr.group(1)), clean_text(hdr.group(2))
            current_keys = []
            for nk in {resolve_dev(host), device_key(host)}:
                if not nk:
                    continue
                for pk in {port_key(label), port_key(normalize_switch_port(label))}:
                    if pk:
                        ek = f"{nk}|{pk}"
                        if ek not in current_keys:
                            current_keys.append(ek)
            current = {}
            continue
        if not current_keys or "=" not in line or line.lstrip().startswith("#"):
            continue
        name, raw_val = line.strip().split("=", 1)
        parsed_val = _parse_counter_int(raw_val)
        if parsed_val is not None:
            current[name.strip()] = parsed_val
    save_current()
    return counters, run_ts


def _series_sum(counters: Mapping[str, int], prefix: str) -> int | None:
    values = [v for name, v in counters.items() if re.fullmatch(re.escape(prefix) + r"\d+", name)]
    return sum(values) if values else None


def _counter_stats(counters: Mapping[str, int]) -> dict[str, Any]:
    linkdown = _series_sum(counters, "link_downed_counter_extended")
    if linkdown is None:
        linkdown = _series_sum(counters, "link_down_counter")
    if linkdown is None and "LinkDownedCounterExt" in counters:
        linkdown = counters["LinkDownedCounterExt"]
    in_data = _series_sum(counters, "port_rcv_data_extended")
    out_data = _series_sum(counters, "port_xmit_data_extended")
    in_err = _series_sum(counters, "port_rcv_errors_extended")
    if in_err is None and "PortRcvErrorsExt" in counters:
        in_err = counters["PortRcvErrorsExt"]
    out_drops = _series_sum(counters, "port_xmit_discards_extended")
    if out_drops is None and "PortXmitDiscardsExt" in counters:
        out_drops = counters["PortXmitDiscardsExt"]
    out_wait = _series_sum(counters, "port_xmit_wait_extended")
    if out_wait is None and "PortXmitWaitExt" in counters:
        out_wait = counters["PortXmitWaitExt"]
    return {
        "linkdown_counter": str(linkdown) if linkdown is not None else None,
        "traffic_stats": {
            "in_bytes": in_data * 4 if in_data is not None else None,
            "in_drops": None,
            "in_errors": in_err,
            "out_bytes": out_data * 4 if out_data is not None else None,
            "out_drops": out_drops,
            "out_errors": None,
            "out_wait": out_wait,
        },
    }


def _resolve_cvt_profile_port(
    cvt_meta: CvtPlanMetadata, node_name: str, planned_port: str
) -> tuple[CvtProfilePort | None, str]:
    node = cvt_meta.nodes.get(device_key(node_name))
    if node is None:
        return None, clean_text(planned_port)
    if is_switch_type(node.node_type):
        return None, clean_text(planned_port)
    candidates = cvt_meta.profiles.get(node.server_profile.casefold(), [])
    planned_key = port_key(planned_port)
    for candidate in candidates:
        if planned_key in {port_key(alias) for alias in candidate.aliases() if clean_text(alias)}:
            return candidate, candidate.rdma_name or clean_text(planned_port)
    # Fallback catalog check
    cat_map = _catalog_port_map(cvt_meta.catalog, node_name, node.node_type, node.server_profile)
    if planned_key in cat_map:
        return None, cat_map[planned_key]
    return None, clean_text(planned_port)


def _unique_by_plane(records: Iterable[Any]) -> dict[int, Any]:
    return {int(r.plane): r for r in records}


def _records_are_up(records: Sequence[_WirePortRuntime], expected_planes: int) -> bool:
    by_plane = _unique_by_plane(records)
    return len(by_plane) == expected_planes and all(r.active for r in by_plane.values())


def _topology_is_up(records: Sequence[_WireObservation], expected_planes: int) -> bool:
    by_plane = _unique_by_plane(records)
    return len(by_plane) == expected_planes and all(r.active for r in by_plane.values())


def _ber_good(
    records: Sequence[_WirePortRuntime], expected_planes: int, thresholds: _WireThresholds
) -> bool | None:
    by_plane = _unique_by_plane(records)
    if len(by_plane) != expected_planes:
        return None
    has_sample = False
    for r in by_plane.values():
        vals = (r.raw_ber, r.effective_ber, r.symbol_ber)
        if any(v is not None for v in vals):
            has_sample = True
        if r.raw_ber is not None and r.raw_ber > thresholds.raw_ber:
            return False
        if r.effective_ber is not None and r.effective_ber > thresholds.effective_ber:
            return False
        if r.symbol_ber is not None and r.symbol_ber > thresholds.symbol_ber:
            return False
    return True if has_sample else None


def _max_ber_metric(records: Sequence[_WirePortRuntime], attr: str) -> float | None:
    vals = [getattr(r, attr) for r in records]
    avail = [v for v in vals if v is not None and math.isfinite(v)]
    return max(avail) if avail else None


def _ports_match_equivalent(
    observed_port: str,
    expected_port: str,
    *,
    peer_is_switch: bool,
    peer_model: str = "",
    normalize_hca_port: Callable[..., str] | None = None,
    actual_host: str = "",
    planned_host: str = "",
) -> bool:
    obs_k = port_key(observed_port)
    exp_k = port_key(expected_port)
    if not obs_k or not exp_k:
        return False
    if obs_k == exp_k:
        return True
    if peer_is_switch:
        obs_norm = port_key(normalize_switch_port(observed_port))
        exp_norm = port_key(normalize_switch_port(expected_port))
        if obs_norm == exp_norm:
            return True
        if obs_k.isdigit() and port_key(ib_port_to_switch_port(obs_k, switch_description=peer_model)) == exp_norm:
            return True
        if exp_k.isdigit() and obs_norm == port_key(ib_port_to_switch_port(exp_k, switch_description=peer_model)):
            return True
    elif normalize_hca_port is not None:
        obs_hca = port_key(
            normalize_hca_port(observed_port, actual_host=actual_host, planned_host=planned_host)
        )
        exp_hca = port_key(
            normalize_hca_port(expected_port, actual_host=planned_host, planned_host=planned_host)
        )
        if obs_hca and obs_hca == exp_hca:
            return True
    return False


def _topology_matches(
    observations: Sequence[_WireObservation],
    remote_node: str,
    remote_port: str,
    expected_planes: int,
    resolve_dev: Callable[[object], str],
    *,
    peer_is_switch: bool,
    peer_model: str = "",
    normalize_hca_port: Callable[..., str] | None = None,
) -> tuple[bool, bool]:
    by_plane = _unique_by_plane(observations)
    if len(by_plane) != expected_planes:
        return False, False
    exp_node_k = resolve_dev(remote_node)
    node_match = all(
        obs.active and resolve_dev(obs.remote_node) == exp_node_k
        for obs in by_plane.values()
    )
    port_match = all(
        obs.active and _ports_match_equivalent(
            obs.remote_port,
            remote_port,
            peer_is_switch=peer_is_switch,
            peer_model=peer_model,
            normalize_hca_port=normalize_hca_port,
            actual_host=obs.remote_node,
            planned_host=remote_node,
        )
        for obs in by_plane.values()
    )
    return node_match, port_match


def _endpoint_report(
    node: CvtNodeInfo | None,
    observations: Sequence[_WireObservation],
    runtime_records: Sequence[_WirePortRuntime],
    node_match: bool,
    port_match: bool,
    port_up: bool,
    ber_result: bool | None,
    expected_planes: int,
    *,
    suppress_ok_or_port_fault: bool = False,
    pending_host_os: bool = False,
) -> tuple[str | None, str]:
    if node is None or not node.managed:
        return None, ""
    topology_available = bool(observations)
    runtime_available = bool(runtime_records)
    if not topology_available and not runtime_available:
        return None, ""

    if (topology_available and not _topology_is_up(observations, expected_planes)) or (
        runtime_available and not port_up
    ):
        return "Media Unplugged", MEDIA_UNPLUGGED_REMEDIATION

    if suppress_ok_or_port_fault:
        # Unchecked / conflicted planned link: may still flag Wrong-neighbor if connected to a
        # completely different classified device, or stay No Report; NEVER emit "Ok" / "Pass"!
        if topology_available and not node_match:
            return None, ""
        return None, ""

    if pending_host_os:
        if ber_result is False:
            return "Anomalous-port (Signal, Temperature)", BER_REMEDIATION
        return None, ""

    if topology_available and not node_match:
        return "Wrong-neighbor", MISWIRING_REMEDIATION
    if topology_available and not port_match:
        return "Wrong-port", MISWIRING_REMEDIATION

    if ber_result is False:
        return "Anomalous-port (Signal, Temperature)", BER_REMEDIATION
    if topology_available and port_up and ber_result is True:
        return "Ok", ""
    return None, ""


def _circuit_status_from_reports(a_report: str | None, z_report: str | None) -> tuple[str | None, bool | None]:
    available = [r for r in (a_report, z_report) if clean_text(r)]
    if not available:
        return None, None
    if all(r == "Ok" for r in available):
        return "Pass", True
    return "Fail", False


def _resolve_link_a_su(a_su: str, z_su: str) -> str:
    """Resolve `A-SU` via `prefer_a_fallback_z_su` (`#26` + Owner `q3`)."""
    a_val = clean_text(a_su)
    z_val = clean_text(z_su)
    if a_val and a_val.casefold() != "core":
        return a_val
    if z_val and z_val.casefold() != "core":
        return z_val
    if a_val or z_val:
        return "Core"
    return ""


def _auto_discover_location_payload() -> Mapping[str, object] | None:
    import sys as _sys
    from pathlib import Path as _Path

    argv = _sys.argv[1:]
    loc_arg: str | None = None
    for idx, tok in enumerate(argv):
        if tok == "--location-json" and idx + 1 < len(argv):
            loc_arg = argv[idx + 1]
            break
        if tok.startswith("--location-json="):
            loc_arg = tok.split("=", 1)[1]
            break
    if not loc_arg:
        return None
    try:
        try:
            from p2p_standardize import read_location_json
        except ImportError:
            from ztp.tools.p2p_standardize import read_location_json  # type: ignore[no-redef]
        loaded = read_location_json(_Path(loc_arg).expanduser(), allow_missing=True)
        return loaded if isinstance(loaded, Mapping) else None
    except Exception:
        return None


def _lookup_ib_node_su_from_location(
    device_name: object,
    location_payload: Mapping[str, object] | None,
    aliases: Any = None,
    *,
    explicit_only: bool = False,
) -> str:
    if not location_payload:
        return ""
    raw = clean_text(device_name)
    if not raw:
        return ""
    locs = location_payload.get("locations")
    scoped = location_payload.get("scoped_locations")
    if not isinstance(locs, Mapping) and not isinstance(scoped, Mapping):
        for cand_k in (raw, raw.casefold(), device_key(raw)):
            direct_ent = location_payload.get(cand_k)
            if isinstance(direct_ent, Mapping):
                su_v = clean_text(direct_ent.get("su") or direct_ent.get("su_pod") or direct_ent.get("location"))
                if su_v:
                    return su_v
            elif isinstance(direct_ent, str) and clean_text(direct_ent):
                return clean_text(direct_ent)
        return ""
    status = str(location_payload.get("status") or "").strip().casefold()
    has_entries = (isinstance(locs, Mapping) and bool(locs)) or (isinstance(scoped, Mapping) and bool(scoped))
    if status and status != "loaded" and not has_entries:
        return ""
    if not status and not has_entries:
        return ""
    try:
        try:
            from p2p_standardize import lookup_device_location
        except ImportError:
            from ztp.tools.p2p_standardize import lookup_device_location  # type: ignore[no-redef]
        if explicit_only:
            scoped_map = scoped if isinstance(scoped, Mapping) else {}
            loc_map = locs if isinstance(locs, Mapping) else {}
            cand_keys: list[str] = []
            for base_tok in (raw, _device_suffix_key(raw)):
                sk = base_tok.strip().rstrip(".").split(".", 1)[0].casefold()
                if sk and sk not in cand_keys:
                    cand_keys.append(sk)
                if aliases is not None and hasattr(aliases, "alias_to_canonical"):
                    for al_k in (base_tok.strip().rstrip(".").casefold(), sk):
                        owner = aliases.alias_to_canonical.get(al_k)
                        if owner:
                            osk = str(owner).strip().rstrip(".").split(".", 1)[0].casefold()
                            if osk and osk not in cand_keys:
                                cand_keys.append(osk)
            for ck in cand_keys:
                s_val = scoped_map.get(f"ib:{ck}")
                if isinstance(s_val, str) and s_val.strip():
                    return s_val.strip()
            for ck in cand_keys:
                l_val = loc_map.get(ck)
                if isinstance(l_val, str) and l_val.strip():
                    return l_val.strip()
            return ""
        loc = lookup_device_location(location_payload, raw, network="ib", aliases=aliases)
        if loc != "Core":
            return loc
        stripped = _device_suffix_key(raw)
        if stripped and stripped != device_key(raw):
            loc = lookup_device_location(location_payload, stripped, network="ib", aliases=aliases)
        return loc
    except Exception:
        return ""


def _evaluate_cvt_circuits(
    cvt_meta: CvtPlanMetadata,
    *,
    topology_obs: Mapping[str, list[_WireObservation]],
    runtime_map: Mapping[str, list[_WirePortRuntime]],
    cables_map: Mapping[str, _WireCableInfo],
    counters_map: Mapping[str, dict[str, int]],
    ib_to_phys: Mapping[tuple[str, str], str],
    resolve_dev: Callable[[object], str],
    expected_planes: int,
    run_timestamp: float | None,
    degraded_iblinkinfo: bool = False,
    aliases: Any = None,
    location_payload: Mapping[str, object] | None = None,
    host_interfaces: Any = None,
    switch_guids: Iterable[str] = (),
    counter_source: str = "unavailable",
    raw_archive_sha256: str | None = None,
    allow_sim_sources: bool = False,
) -> list[dict[str, Any]]:
    thresholds = _WireThresholds()
    circuits: list[dict[str, Any]] = []
    normalize_hca_port = build_hca_port_normalizer(
        cvt_data=cvt_meta, aliases=aliases, resolve_dev=resolve_dev
    )
    sw_guid_set = {_normalize_guid(g) for g in switch_guids if clean_text(g)}
    host_guid_registry = load_host_interface_guids(
        host_interfaces,
        cvt_data=cvt_meta,
        aliases=aliases,
        resolve_dev=resolve_dev,
        normalize_hca_port=normalize_hca_port,
        switch_guids=sw_guid_set,
        allow_sim_sources=allow_sim_sources,
    )

    # Pre-scan planned SW-HCA circuits for ConnectX-8 dual-port `NodeGUID + 0x30` cross-wires
    allowed_cx8_rails = {"mlx5_0", "mlx5_1", "mlx5_2", "mlx5_3"}
    wire_planned_rails: dict[str, set[str]] = defaultdict(set)
    for pre_link in cvt_meta.links:
        if pre_link.is_unchecked or pre_link.is_conflict:
            continue
        pa_info = cvt_meta.nodes.get(device_key(pre_link.a_node))
        pz_info = cvt_meta.nodes.get(device_key(pre_link.z_node))
        pa_sw = bool(pa_info and is_switch_type(pa_info.node_type))
        pz_sw = bool(pz_info and is_switch_type(pz_info.node_type))
        if pa_sw == pz_sw:
            continue
        h_node, h_port = (pre_link.z_node, pre_link.z_port) if pa_sw else (pre_link.a_node, pre_link.a_port)
        _, h_rt_port = _resolve_cvt_profile_port(cvt_meta, h_node, h_port)
        hk_pre = resolve_dev(h_node)
        rk_pre = port_key(h_rt_port)
        if hk_pre and rk_pre:
            wire_planned_rails[hk_pre].add(rk_pre)

    def _wire_is_cx8_dual_port_host(hk_cand: str) -> bool:
        rails = wire_planned_rails.get(hk_cand, set())
        if not rails or len(rails) > 4 or not (rails <= allowed_cx8_rails):
            return False
        ninfo = cvt_meta.nodes.get(hk_cand)
        if ninfo is not None and ninfo.server_profile:
            prof_ports = cvt_meta.profiles.get(ninfo.server_profile.casefold(), [])
            if len(prof_ports) > 4:
                return False
            prof_rdmas = {port_key(p.rdma_name) for p in prof_ports if clean_text(p.rdma_name)}
            if prof_rdmas and not (prof_rdmas <= allowed_cx8_rails):
                return False
        return True

    wire_guid_to_obs: dict[int, set[tuple[str, str]]] = defaultdict(set)
    wire_host_rails: dict[str, dict[str, tuple[int, str]]] = defaultdict(dict)
    for pre_link in cvt_meta.links:
        if pre_link.is_unchecked or pre_link.is_conflict:
            continue
        pa_info = cvt_meta.nodes.get(device_key(pre_link.a_node))
        pz_info = cvt_meta.nodes.get(device_key(pre_link.z_node))
        pa_sw = bool(pa_info and is_switch_type(pa_info.node_type))
        pz_sw = bool(pz_info and is_switch_type(pz_info.node_type))
        if pa_sw == pz_sw:
            continue
        if pa_sw:
            sw_node, sw_port, sw_model = pre_link.a_node, pre_link.a_port, (pa_info.model if pa_info else "")
            h_node, h_port = pre_link.z_node, pre_link.z_port
        else:
            sw_node, sw_port, sw_model = pre_link.z_node, pre_link.z_port, (pz_info.model if pz_info else "")
            h_node, h_port = pre_link.a_node, pre_link.a_port
        _, sw_rt_port = _resolve_cvt_profile_port(cvt_meta, sw_node, sw_port)
        _, h_rt_port = _resolve_cvt_profile_port(cvt_meta, h_node, h_port)
        sw_keys = _port_lookup_keys(resolve_dev, sw_node, sw_rt_port, ib_to_phys, switch_description=sw_model)
        sw_obs = _lookup_first(topology_obs, sw_keys, [])
        if not _topology_is_up(sw_obs, expected_planes):
            continue
        active_obs = [o for o in sw_obs if o.active]
        if not active_obs or not all(_is_unprovisioned_image_host(o.remote_node) for o in active_obs if clean_text(o.remote_node)):
            continue
        _, p_ok = _topology_matches(
            sw_obs, h_node, h_rt_port, expected_planes, resolve_dev,
            peer_is_switch=False, normalize_hca_port=normalize_hca_port,
        )
        g_ints = [
            g for g in (_parse_guid_int(o.remote_guid) for o in active_obs)
            if g is not None
        ]
        if not g_ints or not p_ok:
            continue
        g_val = g_ints[0]
        hk = resolve_dev(h_node)
        rk = port_key(h_rt_port)
        wire_guid_to_obs[g_val].add((hk, rk))
        wire_host_rails[hk][rk] = (g_val, circuit_identifier(pre_link))

    crosswired_cids: set[str] = set()
    for hk, rmap in wire_host_rails.items():
        if not _wire_is_cx8_dual_port_host(hk):
            continue
        for r_even, r_odd in _CX8_DUAL_PORT_PAIRS:
            if r_even not in rmap or r_odd not in rmap:
                continue
            g0, cid0 = rmap[r_even]
            g1, cid1 = rmap[r_odd]
            if g1 - g0 == _CX8_SIBLING_GUID_STEP:
                continue
            other_plus = {
                peer_hk for peer_hk, peer_rk in wire_guid_to_obs.get(g0 + _CX8_SIBLING_GUID_STEP, set())
                if peer_hk != hk and peer_rk == r_odd and _wire_is_cx8_dual_port_host(peer_hk)
            }
            other_minus = {
                peer_hk for peer_hk, peer_rk in wire_guid_to_obs.get(g1 - _CX8_SIBLING_GUID_STEP, set())
                if peer_hk != hk and peer_rk == r_even and _wire_is_cx8_dual_port_host(peer_hk)
            }
            if other_plus or other_minus:
                crosswired_cids.add(cid0)
                crosswired_cids.add(cid1)

    rack_loc_sus: dict[str, set[str]] = defaultdict(set)
    if location_payload:
        for n_info in cvt_meta.nodes.values():
            if not n_info.rack:
                continue
            loc_su = _json_text(
                _lookup_ib_node_su_from_location(
                    n_info.name, location_payload, aliases=aliases, explicit_only=True
                )
            )
            if loc_su:
                norm_su = "Core" if loc_su.strip().casefold() == "core" else loc_su.strip()
                rack_loc_sus[n_info.rack.casefold()].add(norm_su)
    multi_su_racks = {rk for rk, sus in rack_loc_sus.items() if len(sus) > 1}

    for link in cvt_meta.links:
        cid = circuit_identifier(link)
        a_node_info = cvt_meta.nodes.get(device_key(link.a_node))
        z_node_info = cvt_meta.nodes.get(device_key(link.z_node))
        a_rack = cvt_meta.racks.get(a_node_info.rack.casefold()) if a_node_info and a_node_info.rack else None
        z_rack = cvt_meta.racks.get(z_node_info.rack.casefold()) if z_node_info and z_node_info.rack else None
        a_prof_port, a_runtime_port = _resolve_cvt_profile_port(cvt_meta, link.a_node, link.a_port)
        z_prof_port, z_runtime_port = _resolve_cvt_profile_port(cvt_meta, link.z_node, link.z_port)

        a_model = a_node_info.model if a_node_info else ""
        z_model = z_node_info.model if z_node_info else ""
        a_keys = _port_lookup_keys(resolve_dev, link.a_node, a_runtime_port, ib_to_phys, switch_description=a_model)
        z_keys = _port_lookup_keys(resolve_dev, link.z_node, z_runtime_port, ib_to_phys, switch_description=z_model)

        a_observations = _lookup_first(topology_obs, a_keys, [])
        z_observations = _lookup_first(topology_obs, z_keys, [])

        remote_nodes = sorted(
            {clean_text(o.remote_node) for o in a_observations if clean_text(o.remote_node)},
            key=str.casefold,
        )
        remote_ports = sorted(
            {clean_text(o.remote_port) for o in a_observations if clean_text(o.remote_port)},
            key=str.casefold,
        )
        actual_z_node = ", ".join(remote_nodes) if remote_nodes else None
        actual_z_port = ", ".join(remote_ports) if remote_ports else None
        actual_a_node = link.a_node if a_observations else None
        actual_a_port = link.a_port if a_observations else None

        z_is_sw = bool(z_node_info and is_switch_type(z_node_info.node_type))
        a_is_sw = bool(a_node_info and is_switch_type(a_node_info.node_type))

        node_match, port_match = _topology_matches(
            a_observations, link.z_node, z_runtime_port, expected_planes, resolve_dev,
            peer_is_switch=z_is_sw, peer_model=z_model, normalize_hca_port=normalize_hca_port,
        )
        z_node_match, z_port_match = _topology_matches(
            z_observations, link.a_node, a_runtime_port, expected_planes, resolve_dev,
            peer_is_switch=a_is_sw, peer_model=a_model, normalize_hca_port=normalize_hca_port,
        )
        forward_up = _topology_is_up(a_observations, expected_planes)
        reverse_up = _topology_is_up(z_observations, expected_planes)

        suppress = link.is_unchecked or link.is_conflict
        a_loose_guid_matched = False
        z_loose_guid_matched = False

        if not suppress and a_is_sw and not z_is_sw and forward_up and a_observations:
            active_a = [o for o in a_observations if o.active]
            if active_a and all(_is_uninitialized_hca_name(o.remote_node) for o in active_a if clean_text(o.remote_node)):
                obs_guids = {
                    ng for ng in (
                        normalize_hca_port_guid(o.remote_guid, switch_guids=sw_guid_set)
                        for o in active_a
                    )
                    if ng
                }
                exp_hk = resolve_dev(link.z_node)
                exp_pk = port_key(z_runtime_port)
                exp_reg_g = host_guid_registry.endpoint_to_guid.get((exp_hk, exp_pk))
                if len(obs_guids) == 1:
                    only_g = next(iter(obs_guids))
                    g_owner = host_guid_registry.guid_to_owner.get(only_g)
                    if g_owner is not None:
                        ohk, opk, _orh, _orp = g_owner
                        if (ohk, opk) == (exp_hk, exp_pk) and (port_match or not actual_z_port):
                            node_match, port_match = True, True
                            a_loose_guid_matched = True
                        elif ohk != exp_hk:
                            node_match, port_match = False, False
                        else:
                            node_match, port_match = True, False
                    elif only_g in host_guid_registry.conflicted_guids or only_g in host_guid_registry.rejected_guids:
                        node_match, port_match = False, False
                    elif exp_reg_g is not None:
                        node_match, port_match = False, False
                elif exp_reg_g is not None:
                    node_match, port_match = False, False

        if not suppress and z_is_sw and not a_is_sw and reverse_up and z_observations:
            active_z = [o for o in z_observations if o.active]
            if active_z and all(_is_uninitialized_hca_name(o.remote_node) for o in active_z if clean_text(o.remote_node)):
                obs_guids_z = {
                    ng for ng in (
                        normalize_hca_port_guid(o.remote_guid, switch_guids=sw_guid_set)
                        for o in active_z
                    )
                    if ng
                }
                exp_hk_a = resolve_dev(link.a_node)
                exp_pk_a = port_key(a_runtime_port)
                exp_reg_ga = host_guid_registry.endpoint_to_guid.get((exp_hk_a, exp_pk_a))
                if len(obs_guids_z) == 1:
                    only_gz = next(iter(obs_guids_z))
                    gz_owner = host_guid_registry.guid_to_owner.get(only_gz)
                    if gz_owner is not None:
                        ohk, opk, _orh, _orp = gz_owner
                        if (ohk, opk) == (exp_hk_a, exp_pk_a):
                            z_node_match, z_port_match = True, True
                            z_loose_guid_matched = True
                        elif ohk != exp_hk_a:
                            z_node_match, z_port_match = False, False
                        else:
                            z_node_match, z_port_match = True, False
                    elif only_gz in host_guid_registry.conflicted_guids or only_gz in host_guid_registry.rejected_guids:
                        z_node_match, z_port_match = False, False
                    elif exp_reg_ga is not None:
                        z_node_match, z_port_match = False, False
                elif exp_reg_ga is not None:
                    z_node_match, z_port_match = False, False

        a_pending_host_os = bool(
            not suppress
            and not a_loose_guid_matched
            and a_is_sw
            and not z_is_sw
            and forward_up
            and (port_match or not actual_z_port)
            and cid not in crosswired_cids
            and a_observations
            and all(_is_uninitialized_hca_name(o.remote_node) for o in a_observations if o.active)
            and (resolve_dev(link.z_node), port_key(z_runtime_port)) not in host_guid_registry.endpoint_to_guid
            and not any(
                (
                    (ng := normalize_hca_port_guid(o.remote_guid, switch_guids=sw_guid_set)) is not None
                    and (
                        ng in host_guid_registry.guid_to_owner
                        or ng in host_guid_registry.conflicted_guids
                        or ng in host_guid_registry.rejected_guids
                    )
                )
                for o in a_observations if o.active
            )
        )
        z_pending_host_os = bool(
            not suppress
            and not z_loose_guid_matched
            and z_is_sw
            and not a_is_sw
            and reverse_up
            and z_port_match
            and cid not in crosswired_cids
            and z_observations
            and all(_is_uninitialized_hca_name(o.remote_node) for o in z_observations if o.active)
            and (resolve_dev(link.a_node), port_key(a_runtime_port)) not in host_guid_registry.endpoint_to_guid
            and not any(
                (
                    (ng := normalize_hca_port_guid(o.remote_guid, switch_guids=sw_guid_set)) is not None
                    and (
                        ng in host_guid_registry.guid_to_owner
                        or ng in host_guid_registry.conflicted_guids
                        or ng in host_guid_registry.rejected_guids
                    )
                )
                for o in z_observations if o.active
            )
        )

        def build_side(
            expected_node: str,
            planned_port: str,
            node_obj: CvtNodeInfo | None,
            rack_obj: CvtRackInfo | None,
            prof_port: CvtProfilePort | None,
            lookup_keys: list[str],
            actual_n: str | None,
            actual_p: str | None,
            module_pn: str,
            connector: str,
            mpo_connector: str,
            obs_list: list[_WireObservation],
            n_match: bool,
            p_match: bool,
            peer_forward_up: bool,
            side_pending_os: bool = False,
        ) -> dict[str, Any]:
            rt_records: list[_WirePortRuntime] = _lookup_first(runtime_map, lookup_keys, [])
            if rt_records:
                p_up = _records_are_up(rt_records, expected_planes)
            elif degraded_iblinkinfo:
                if obs_list:
                    p_up = _topology_is_up(obs_list, expected_planes)
                else:
                    p_up = bool(peer_forward_up and node_match and port_match)
            else:
                p_up = False

            ber_res = None if degraded_iblinkinfo else _ber_good(rt_records, expected_planes, thresholds)
            cable: _WireCableInfo | None = None if degraded_iblinkinfo else _lookup_first(cables_map, lookup_keys, None)
            cnt_raw: dict[str, int] = {} if degraded_iblinkinfo else _lookup_first(counters_map, lookup_keys, {})
            cnt_vals = _counter_stats(cnt_raw)
            powers_avail = bool(cable and (cable.rx_power_lane or cable.tx_power_lane))

            advanced_stats = {
                "custom_amber_fields": {"Advanced_Status_Opcode": None},
                "metadata": {
                    "read_time": run_timestamp,
                    "file_name": cable.member_name if cable else None,
                    "file_timestamp": cable.member_timestamp if cable else None,
                },
                "time_stamp": run_timestamp,
                "time_since_last_clear": None,
                "module_fw_version": cable.module_fw_version if cable else None,
                "cable_sn": cable.cable_sn if cable else None,
                "cable_pn": cable.cable_pn if cable else None,
                "protocol": "InfiniBand",
                "link_speed_active": _speed_name(rt_records),
                "transceiver_swap": None,
                "module_oper_status": (
                    "plugged_enable" if cable and p_up else "plugged_disable" if cable else None
                ),
                "phy_manager_state": "Active" if p_up else "Down" if rt_records else None,
                "transceiver_reinsert_cnt": None,
                "transceiver_swap_cnt": None,
                "last_valid_sn": cable.cable_sn if cable else None,
                "power_stats": {
                    "rx_power_lane": cable.rx_power_lane if cable and cable.rx_power_lane else None,
                    "rx_power_high_th": cable.rx_power_high_th if cable else None,
                    "rx_power_low_th": cable.rx_power_low_th if cable else None,
                    "tx_power_lane": cable.tx_power_lane if cable and cable.tx_power_lane else None,
                    "tx_power_high_th": cable.tx_power_high_th if cable else None,
                    "tx_power_low_th": cable.tx_power_low_th if cable else None,
                    "power_data_stale": False if powers_avail else None,
                },
                "temp_stats": {
                    "module_temperature": cable.module_temperature if cable is not None else None,
                    "temperature_low_th": cable.temperature_low_th if cable is not None else None,
                    "temperature_high_th": cable.temperature_high_th if cable is not None else None,
                },
                "ber_stats": {
                    "effective_ber": _scientific_ber_string(_max_ber_metric(rt_records, "effective_ber")),
                    "raw_ber": _scientific_ber_string(_max_ber_metric(rt_records, "raw_ber")),
                    "symbol_ber": _scientific_ber_string(_max_ber_metric(rt_records, "symbol_ber")),
                    "e2ber": None,
                    "ber_status": "Good" if ber_res is True else "Bad" if ber_res is False else None,
                    "ber_performance": None,
                },
                "linkdown_counter": cnt_vals["linkdown_counter"],
                "counter_source": "unavailable" if degraded_iblinkinfo else counter_source,
                "raw_archive_sha256": raw_archive_sha256,
                "traffic_stats": cnt_vals["traffic_stats"],
            }

            rep, rem_action = _endpoint_report(
                node_obj,
                obs_list,
                rt_records,
                n_match,
                p_match,
                p_up,
                ber_res,
                expected_planes,
                suppress_ok_or_port_fault=suppress,
                pending_host_os=side_pending_os,
            )
            explicit_loc_su = _json_text(
                _lookup_ib_node_su_from_location(
                    expected_node, location_payload, aliases=aliases, explicit_only=True
                )
            )
            rack_su = _json_text(rack_obj.scalable_unit) if rack_obj else None
            if explicit_loc_su and explicit_loc_su.strip().casefold() == "core":
                resolved_side_su: str | None = "Core"
            elif (
                rack_su
                and rack_su.strip().casefold() != "core"
                and (not node_obj or not node_obj.rack or node_obj.rack.casefold() not in multi_su_racks)
            ):
                resolved_side_su = rack_su
            elif explicit_loc_su:
                resolved_side_su = explicit_loc_su
            elif rack_su:
                resolved_side_su = rack_su
            else:
                resolved_side_su = _json_text(
                    _lookup_ib_node_su_from_location(expected_node, location_payload, aliases=aliases)
                )

            return {
                "node": _output_node_name(expected_node),
                "node_type": clean_text(node_obj.node_type).title() if node_obj and clean_text(node_obj.node_type) else None,
                "port": _json_text(planned_port),
                "display_port": _json_text(planned_port),
                "custom_nic_name": _json_text(prof_port.custom_nic_name) if prof_port else None,
                "nic_os_name": _json_text(prof_port.nic_os_name) if prof_port else None,
                "rdma_name": _json_text(prof_port.rdma_name) if prof_port else None,
                "physical_port": _json_text(prof_port.physical_port) if prof_port else None,
                "pci_address": _json_text(prof_port.pci_address) if prof_port else None,
                "shuffle_cable_connector": _json_text(connector),
                "shuffle_cable_mpo_connector": _json_text(mpo_connector),
                "module_pn": _json_text(module_pn),
                "is_internal": False,
                "rack": _rack_display_name(node_obj.rack) if node_obj else None,
                "unit": node_obj.unit if node_obj else None,
                "su_number": resolved_side_su,
                "data_hall": (
                    _json_text(rack_obj.data_hall)
                    if rack_obj and _json_text(rack_obj.data_hall)
                    else _json_text(node_obj.fabric_id) if node_obj else None
                ),
                "is_managed": bool(node_obj.managed) if node_obj else False,
                "actual_node": _output_node_name(actual_n),
                "actual_port": _output_port_name(actual_p),
                "display_actual_port": _output_port_name(actual_p),
                "port_status": "up" if p_up else "down",
                "plugged": bool(cable and (cable.cable_sn or cable.cable_pn)),
                "advanced_stats": advanced_stats,
                "remediation_action": rem_action,
                "report": rep,
                "last_update": run_timestamp,
                "simulated": False,
                "report_status": "Latest Report" if rep is not None else "No Report",
            }

        a_ep = build_side(
            link.a_node, link.a_port, a_node_info, a_rack, a_prof_port, a_keys,
            actual_a_node, actual_a_port, link.a_module_pn, link.a_connector, link.a_mpo_connector,
            a_observations, node_match, port_match, forward_up,
            side_pending_os=a_pending_host_os,
        )
        z_ep = build_side(
            link.z_node, link.z_port, z_node_info, z_rack, z_prof_port, z_keys,
            actual_z_node, actual_z_port, "", "", link.z_mpo_connector,
            z_observations, z_node_match, z_port_match, forward_up,
            side_pending_os=z_pending_host_os,
        )
        resolved_a_su = _resolve_link_a_su(
            str(a_ep.get("su_number") or ""),
            str(z_ep.get("su_number") or ""),
        )
        if resolved_a_su:
            a_ep["su_number"] = resolved_a_su

        status, healthy = _circuit_status_from_reports(a_ep["report"], z_ep["report"])
        if suppress and status == "Pass":
            status, healthy = None, None
        circuits.append({
            "circuit_id": cid,
            "a_endpoint": a_ep,
            "z_endpoint": z_ep,
            "healthy": healthy,
            "status": status,
            "protocol": clean_text(link.protocol).casefold() or "ib",
            "shuffle_cable_id": _json_text(link.source_ref),
            "source_line_number": link.source_line_number,
        })

    return circuits


def build_cvt_payload_from_ibdiagnet(
    plan: PlanResult,
    ibdiagnet_dir: Any,
    *,
    actual_input: Any = None,
    collected_epoch: float | None = None,
    aliases: Any = None,
    location_payload: Mapping[str, object] | None = None,
    host_interfaces: Any = None,
    allow_sim_sources: bool = False,
) -> list[dict[str, Any]]:
    from pathlib import Path as _Path
    if plan.format_name != "cvt" or plan.cvt_data is None:
        raise ValueError("--payload-json requires a CVT workbook (Nodes + Links)")
    ibdir = _Path(ibdiagnet_dir)
    raw_sha = snapshot_raw_archive_sha256(actual_input if actual_input is not None else ibdir) or snapshot_raw_archive_sha256(ibdir)
    verify_xdr_aports_integrity(ibdir, raw_archive_sha256=raw_sha)
    cvt_meta = plan.cvt_data
    resolve_dev = _build_device_key_resolver_from_names(
        [n.name for n in cvt_meta.nodes.values()], aliases=aliases
    )
    normalize_hca_port = build_hca_port_normalizer(
        cvt_data=cvt_meta, aliases=aliases, resolve_dev=resolve_dev
    )

    ntmap = build_node_type_map(ibdir) if (ibdir / "ibdiagnet2.db_csv").is_file() else {}
    sw_guid_set: set[str] = {
        g for g, nt in ntmap.items() if nt == NODE_TYPE_SWITCH and clean_text(g)
    }
    port_guid_map: dict[tuple[str, str], str] = {}
    if (ibdir / "ibdiagnet2.db_csv").is_file():
        ports_sec = extract_section("PORTS", ibdir / "ibdiagnet2.db_csv")
        if not ports_sec.empty:
            for _, pr in ports_sec.iterrows():
                ng_p = _normalize_guid(clean_text(pr.get("NodeGUID") or pr.get("NodeGuid")))
                pnum_p = clean_text(pr.get("PortNum") or pr.get("PortNumber"))
                pg_p = _normalize_guid(clean_text(pr.get("PortGUID") or pr.get("PortGuid")))
                if ng_p and pnum_p and pg_p and pg_p != "0x0000000000000000":
                    port_guid_map[(ng_p, pnum_p)] = pg_p
    ib_to_phys: dict[tuple[str, str], str] = {}
    guid_port_to_node_phys: dict[tuple[str, str], tuple[str, str]] = {}
    sw_port_plane_guid: dict[tuple[str, str, int], str] = {}
    planes_seen: set[int] = set()
    run_timestamps: list[float] = []

    # 1) Topology observations (prefer ibdiagnet2.iblinkinfo when present for exact port parity, augmented by net_dump)
    topology_obs: dict[str, list[_WireObservation]] = defaultdict(list)
    net_dump_path = ibdir / "ibdiagnet2.net_dump"
    if net_dump_path.is_file():
        nd_lines = net_dump_path.read_text(encoding="utf-8", errors="replace").splitlines()
        nd_ts = _extract_run_timestamp_from_lines(nd_lines)
        if nd_ts is not None:
            run_timestamps.append(nd_ts)
        nd_df = parse_links(net_dump_path)
        if not nd_df.empty:
            for _, r in nd_df.iterrows():
                phys_p = clean_text(r.get("phys_port"))
                if phys_p.upper().startswith("FNMA"):
                    continue
                desc = clean_text(r.get("neighbor_desc"))
                if SHARP_AN in desc:
                    continue
                host = clean_text(r.get("hostname"))
                rhost = resolve_dev(host)
                plane_num = int(r.get("plane") or 0) or 1
                planes_seen.add(plane_num)
                ib_p = str(int(r.get("ib_port") or 0))
                sw_g = _normalize_guid(clean_text(r.get("sw_guid")))
                if sw_g:
                    sw_guid_set.add(sw_g)
                nguid_raw = _normalize_guid(clean_text(r.get("neighbor_guid")))
                rem_p_num = _neighbor_port_number(r.get("neighbor_phys_port"))
                nguid_pre = port_guid_map.get((nguid_raw, rem_p_num), nguid_raw)
                if nguid_pre and phys_p:
                    for nk_pre in {rhost, device_key(host)}:
                        if not nk_pre:
                            continue
                        for pk_pre in {port_key(phys_p), port_key(normalize_switch_port(phys_p))}:
                            if pk_pre:
                                sw_port_plane_guid[(nk_pre, pk_pre, plane_num)] = nguid_pre
                if ib_p != "0" and phys_p:
                    ib_to_phys[(rhost, ib_p)] = phys_p
                    ib_to_phys[(device_key(host), ib_p)] = phys_p
                    if sw_g:
                        guid_port_to_node_phys[(sw_g, ib_p)] = (rhost, phys_p)

    iblink_path = ibdir / "ibdiagnet2.iblinkinfo"
    if iblink_path.is_file():
        ibl_lines = iblink_path.read_text(encoding="utf-8", errors="replace").splitlines()
        ibl_obs, ibl_planes, ibl_ts = _parse_iblinkinfo_observations(ibl_lines, resolve_dev)
        for ek, obs_items in ibl_obs.items():
            if "|" in ek:
                nk_part, pk_part = ek.split("|", 1)
                for obs_item in obs_items:
                    if not obs_item.remote_guid:
                        obs_item.remote_guid = sw_port_plane_guid.get(
                            (nk_part, pk_part, int(obs_item.plane)), ""
                        )
        topology_obs.update(ibl_obs)
        planes_seen.update(ibl_planes)
        if ibl_ts is not None:
            run_timestamps.append(ibl_ts)

    if not topology_obs and net_dump_path.is_file():
        nd_df = parse_links(net_dump_path)
        if not nd_df.empty:
            for _, r in nd_df.iterrows():
                phys_p = clean_text(r.get("phys_port"))
                if phys_p.upper().startswith("FNMA"):
                    continue
                desc = clean_text(r.get("neighbor_desc"))
                if SHARP_AN in desc:
                    continue
                host = clean_text(r.get("hostname"))
                plane_num = int(r.get("plane") or 0) or 1
                sta = clean_text(r.get("sta")).upper()
                psta = clean_text(r.get("phys_sta")).replace("_", "").replace(" ", "").upper()
                active = (sta == "ACT") and (psta == "LINKUP")
                nguid_raw = _normalize_guid(clean_text(r.get("neighbor_guid")))
                rem_p_num = _neighbor_port_number(r.get("neighbor_phys_port"))
                nguid = port_guid_map.get((nguid_raw, rem_p_num), nguid_raw)
                nbr_is_sw = (
                    ntmap.get(nguid_raw, "") == NODE_TYPE_SWITCH
                    or nguid_raw in sw_guid_set
                    or desc.upper().startswith("MF0;")
                )
                if desc:
                    if nbr_is_sw:
                        rem_node = _parse_switch_name_asic(desc)[0]
                        rem_port = rem_p_num
                    else:
                        rem_node, rem_port = _split_topology_hca_desc(desc)
                else:
                    rem_node, rem_port = "", ""
                obs = _WireObservation(
                    plane=plane_num,
                    active=active,
                    remote_node=rem_node,
                    remote_port=rem_port,
                    remote_guid=nguid,
                )
                rhost = resolve_dev(host)
                for nk in {rhost, device_key(host)}:
                    if not nk:
                        continue
                    for pk in {port_key(phys_p), port_key(normalize_switch_port(phys_p))}:
                        if pk:
                            topology_obs[f"{nk}|{pk}"].append(obs)

    # 2) Runtime / BER from net_dump_ext
    runtime_map: dict[str, list[_WirePortRuntime]] = defaultdict(list)
    ext_path = ibdir / "ibdiagnet2.net_dump_ext"
    if ext_path.is_file():
        ext_lines = ext_path.read_text(encoding="utf-8", errors="replace").splitlines()
        ext_ts = _extract_run_timestamp_from_lines(ext_lines)
        if ext_ts is not None:
            run_timestamps.append(ext_ts)
        ext_df = parse_links_ext(ext_path)
        if not ext_df.empty:
            for _, r in ext_df.iterrows():
                ty = clean_text(r.get("ty")).upper()
                if ty not in {"SW", "CA"}:
                    continue
                sta = clean_text(r.get("sta")).casefold()
                psta = clean_text(r.get("phys_sta")).replace("_", "").replace(" ", "").casefold()
                active = (sta == "act") and (psta == "linkup")
                ndesc = clean_text(r.get("node_desc"))
                if ty == "SW":
                    sw_m = re.match(r"^MF0;([^:]+):.*?/U(\d+)$", ndesc, re.IGNORECASE)
                    if sw_m:
                        node = clean_text(sw_m.group(1))
                        plane_val: int | None = int(sw_m.group(2))
                    else:
                        node, asic = _parse_switch_name_asic(ndesc)
                        plane_val = int(asic[1:]) if asic.upper().startswith("U") and asic[1:].isdigit() else 1
                    port = clean_text(r.get("phys_port"))
                else:
                    h_node, h_port = split_hca_desc(ndesc)
                    node = clean_text(h_node)
                    port = clean_text(h_port)
                    ib_num = int(r.get("ib_port") or 0)
                    plane_val = ib_num if ib_num > 0 else None
                if not node or not port or plane_val is None:
                    continue
                planes_seen.add(plane_val)
                rt = _WirePortRuntime(
                    plane=plane_val,
                    active=active,
                    speed_gbps=_parse_finite_float(r.get("lsa")),
                    raw_ber=_parse_finite_float(r.get("raw_ber")),
                    effective_ber=_parse_finite_float(r.get("eff_ber")),
                    symbol_ber=_parse_finite_float(r.get("sym_ber")),
                )
                rnode = resolve_dev(node)
                for nk in {rnode, device_key(node)}:
                    if not nk:
                        continue
                    p_candidates = {port_key(port)}
                    if ty == "SW":
                        p_candidates.add(port_key(normalize_switch_port(port)))
                    else:
                        p_candidates.add(port_key(normalize_hca_port(port, actual_host=node)))
                    for pk in p_candidates:
                        if pk:
                            runtime_map[f"{nk}|{pk}"].append(rt)

    # 3) Cables from ibdiagnet2.cables (fallback to db_csv CABLE_INFO when .cables is absent)
    member_name, member_mtime = _archive_cables_member_info(actual_input)
    cables_map, cab_ts = _parse_cables_file(
        ibdir / "ibdiagnet2.cables", resolve_dev, member_name, member_mtime
    )
    if cab_ts is not None:
        run_timestamps.append(cab_ts)
    if not cables_map and (ibdir / "ibdiagnet2.db_csv").is_file():
        cab_df = extract_section("CABLE_INFO", ibdir / "ibdiagnet2.db_csv")
        if not cab_df.empty:
            for _, r in cab_df.iterrows():
                ng = _normalize_guid(clean_text(r.get("NodeGuid") or r.get("NodeGUID")))
                pn_num = clean_text(r.get("PortNum"))
                loc = guid_port_to_node_phys.get((ng, pn_num))
                if not loc:
                    continue
                rhost, phys_p = loc
                c_info = _WireCableInfo(
                    cable_pn=_json_text(r.get("PN")) if clean_text(r.get("PN")).upper() not in {"NA", "N/A"} else None,
                    cable_sn=_json_text(r.get("SN")) if clean_text(r.get("SN")).upper() not in {"NA", "N/A"} else None,
                    module_fw_version=_json_text(r.get("FWVersion")) if clean_text(r.get("FWVersion")).upper() not in {"NA", "N/A"} else None,
                    module_temperature=_parse_finite_float(clean_text(r.get("Temperature")).rstrip("C")),
                )
                ek = f"{rhost}|{port_key(phys_p)}"
                if ek not in cables_map or c_info.score() > cables_map[ek].score():
                    cables_map[ek] = c_info

    # 4) Counters from ibdiagnet2.pm_agg (fallback to db_csv PM_INFO when .pm_agg is absent)
    counters_map, pm_ts = _parse_pm_agg_file(ibdir / "ibdiagnet2.pm_agg", resolve_dev)
    if pm_ts is not None:
        run_timestamps.append(pm_ts)
    if counters_map:
        counter_source = "pm_agg"
    else:
        counter_source = "unavailable"
        if (ibdir / "ibdiagnet2.db_csv").is_file():
            pm_df = extract_section("PM_INFO", ibdir / "ibdiagnet2.db_csv")
            if not pm_df.empty:
                valid_pm_rows = 0
                for _, r in pm_df.iterrows():
                    ng = _normalize_guid(clean_text(r.get("NodeGUID") or r.get("NodeGuid")))
                    pnum = clean_text(r.get("PortNumber") or r.get("PortNum"))
                    row_cnt: dict[str, int] = {}
                    for k_col in ("LinkDownedCounterExt", "PortRcvErrorsExt", "PortXmitDiscardsExt", "PortXmitWaitExt"):
                        val = _parse_counter_int(r.get(k_col))
                        if val is not None:
                            row_cnt[k_col] = val
                    if ng and pnum and row_cnt:
                        valid_pm_rows += 1
                        loc = guid_port_to_node_phys.get((ng, pnum))
                        if loc:
                            rhost, phys_p = loc
                            counters_map.setdefault(f"{rhost}|{port_key(phys_p)}", row_cnt)
                if valid_pm_rows > 0:
                    counter_source = "db_csv_pm_info_fallback"

    # Adaptive expected_planes: 4 when multi-plane ASICs (/U2..U4) exist in the snapshot; 1 for single-plane snapshots
    has_multiplane_nodes = False
    if (ibdir / "ibdiagnet2.db_csv").is_file():
        nodes_sec = extract_section("NODES", ibdir / "ibdiagnet2.db_csv")
        if not nodes_sec.empty and "NodeDesc" in nodes_sec.columns:
            has_multiplane_nodes = any(
                re.search(r"/U([2-9]|\d{2,})\b", str(nd), re.IGNORECASE)
                for nd in nodes_sec["NodeDesc"].tolist()
            )
    expected_planes = 4 if (any(p >= 2 for p in planes_seen) or has_multiplane_nodes) else 1
    eff_timestamp = (
        float(collected_epoch)
        if collected_epoch is not None
        else (run_timestamps[0] if run_timestamps else None)
    )

    eff_loc = location_payload if location_payload is not None else _auto_discover_location_payload()
    return _evaluate_cvt_circuits(
        cvt_meta,
        topology_obs=topology_obs,
        runtime_map=runtime_map,
        cables_map=cables_map,
        counters_map=counters_map,
        ib_to_phys=ib_to_phys,
        resolve_dev=resolve_dev,
        expected_planes=expected_planes,
        run_timestamp=eff_timestamp,
        degraded_iblinkinfo=False,
        aliases=aliases,
        location_payload=eff_loc,
        host_interfaces=host_interfaces,
        switch_guids=sw_guid_set,
        counter_source=counter_source,
        raw_archive_sha256=raw_sha,
        allow_sim_sources=allow_sim_sources,
    )


def build_cvt_payload_from_iblinkinfo(
    plan: PlanResult,
    iblinkinfo_path: Any,
    *,
    collected_epoch: float | None = None,
    aliases: Any = None,
    location_payload: Mapping[str, object] | None = None,
    host_interfaces: Any = None,
    allow_sim_sources: bool = False,
) -> list[dict[str, Any]]:
    from pathlib import Path as _Path
    if plan.format_name != "cvt" or plan.cvt_data is None:
        raise ValueError("--payload-json requires a CVT workbook (Nodes + Links)")
    cvt_meta = plan.cvt_data
    resolve_dev = _build_device_key_resolver_from_names(
        [n.name for n in cvt_meta.nodes.values()], aliases=aliases
    )
    lines = _Path(iblinkinfo_path).read_text(encoding="utf-8-sig", errors="replace").splitlines()
    topology_obs, planes_seen, ibl_ts = _parse_iblinkinfo_observations(lines, resolve_dev)
    expected_planes = 4 if any(p >= 2 for p in planes_seen) else 1
    eff_timestamp = float(collected_epoch) if collected_epoch is not None else ibl_ts
    eff_loc = location_payload if location_payload is not None else _auto_discover_location_payload()

    return _evaluate_cvt_circuits(
        cvt_meta,
        topology_obs=topology_obs,
        runtime_map={},
        cables_map={},
        counters_map={},
        ib_to_phys={},
        resolve_dev=resolve_dev,
        expected_planes=expected_planes,
        run_timestamp=eff_timestamp,
        degraded_iblinkinfo=True,
        aliases=aliases,
        location_payload=eff_loc,
        host_interfaces=host_interfaces,
        counter_source="unavailable",
        allow_sim_sources=allow_sim_sources,
    )


def summarize_cvt_payload(circuits: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    counts = Counter(c.get("status") for c in circuits)
    return {
        "records": len(circuits),
        "pass": counts.get("Pass", 0),
        "fail": counts.get("Fail", 0),
        "no_report": counts.get(None, 0),
    }


def _nested_get(obj: Any, dotted: str) -> Any:
    cur = obj
    for part in dotted.split("."):
        if not isinstance(cur, Mapping):
            return None
        cur = cur.get(part)
    return cur


_STATUS_FIELDS = (
    "status",
    "healthy",
    "a_endpoint.report",
    "z_endpoint.report",
    "a_endpoint.remediation_action",
    "z_endpoint.remediation_action",
    "a_endpoint.port_status",
    "z_endpoint.port_status",
    "a_endpoint.actual_node",
    "a_endpoint.actual_port",
    "z_endpoint.actual_node",
    "z_endpoint.actual_port",
)

_TELEMETRY_FIELDS = (
    "shuffle_cable_id",
    "source_line_number",
    "a_endpoint.su_number",
    "a_endpoint.rack",
    "a_endpoint.unit",
    "a_endpoint.node_type",
    "a_endpoint.custom_nic_name",
    "a_endpoint.rdma_name",
    "a_endpoint.last_update",
    "a_endpoint.advanced_stats.linkdown_counter",
    "a_endpoint.advanced_stats.cable_sn",
    "a_endpoint.advanced_stats.cable_pn",
    "a_endpoint.advanced_stats.temp_stats.module_temperature",
    "a_endpoint.advanced_stats.ber_stats.raw_ber",
    "a_endpoint.advanced_stats.ber_stats.effective_ber",
    "a_endpoint.advanced_stats.ber_stats.symbol_ber",
    "a_endpoint.advanced_stats.ber_stats.ber_status",
    "a_endpoint.advanced_stats.power_stats.rx_power_lane",
    "a_endpoint.advanced_stats.power_stats.tx_power_lane",
    "a_endpoint.advanced_stats.power_stats.rx_power_low_th",
    "a_endpoint.advanced_stats.power_stats.rx_power_high_th",
    "a_endpoint.advanced_stats.power_stats.tx_power_low_th",
    "a_endpoint.advanced_stats.power_stats.tx_power_high_th",
    "a_endpoint.advanced_stats.power_stats.power_data_stale",
    "z_endpoint.su_number",
    "z_endpoint.rack",
    "z_endpoint.unit",
    "z_endpoint.node_type",
    "z_endpoint.custom_nic_name",
    "z_endpoint.rdma_name",
    "z_endpoint.last_update",
    "z_endpoint.advanced_stats.linkdown_counter",
    "z_endpoint.advanced_stats.cable_sn",
    "z_endpoint.advanced_stats.cable_pn",
    "z_endpoint.advanced_stats.temp_stats.module_temperature",
    "z_endpoint.advanced_stats.ber_stats.raw_ber",
    "z_endpoint.advanced_stats.ber_stats.effective_ber",
    "z_endpoint.advanced_stats.ber_stats.symbol_ber",
    "z_endpoint.advanced_stats.ber_stats.ber_status",
    "z_endpoint.advanced_stats.power_stats.rx_power_lane",
    "z_endpoint.advanced_stats.power_stats.tx_power_lane",
    "z_endpoint.advanced_stats.power_stats.rx_power_low_th",
    "z_endpoint.advanced_stats.power_stats.rx_power_high_th",
    "z_endpoint.advanced_stats.power_stats.tx_power_low_th",
    "z_endpoint.advanced_stats.power_stats.tx_power_high_th",
    "z_endpoint.advanced_stats.power_stats.power_data_stale",
)


def compare_cvt_payloads(
    old_records: Sequence[Mapping[str, Any]],
    new_records: Sequence[Mapping[str, Any]],
    *,
    degraded_iblinkinfo: bool = False,
    expected_planes_override: bool = False,
    collected_epoch_override: bool = False,
) -> dict[str, Any]:
    """Audit per-circuit parity between locked ``generate_report.py`` and ``analyze.py --payload-json`` (`Q-IB-COMPARE`)."""
    if degraded_iblinkinfo:
        return {
            "mode": "iblinkinfo_only_not_applicable",
            "new_count": len(new_records),
            "duplicate_circuit_id": [],
            "direction_swapped": [],
            "old_only": [],
            "new_only": [],
            "status_or_report_diff": [],
            "telemetry_field_diff": [],
            "attributed_improvements": ["iblinkinfo_only_degraded_mode"],
            "unexplained_diffs": [],
        }

    duplicate_circuit_id: list[dict[str, Any]] = []
    direction_swapped: list[dict[str, Any]] = []
    old_only: list[str] = []
    new_only: list[str] = []
    status_or_report_diff: list[dict[str, Any]] = []
    telemetry_field_diff: list[dict[str, Any]] = []
    attributed_improvements: list[dict[str, Any]] = []
    unexplained_diffs: list[dict[str, Any]] = []

    def index_records(records: Sequence[Mapping[str, Any]], side: str) -> dict[str, Mapping[str, Any]]:
        grouped: dict[str, list[tuple[int, Mapping[str, Any]]]] = defaultdict(list)
        for idx, rec in enumerate(records):
            cid = str(rec.get("circuit_id") or "")
            grouped[cid].append((idx, rec))
        first_map: dict[str, Mapping[str, Any]] = {}
        for cid, items in grouped.items():
            first_map[cid] = items[0][1]
            if len(items) > 1:
                entry = {
                    "side": side,
                    "circuit_id": cid,
                    "count": len(items),
                    "indices": [i for i, _ in items],
                }
                duplicate_circuit_id.append(entry)
                unexplained_diffs.append({"category": "duplicate_circuit_id", **entry})
        return first_map

    old_by_id = index_records(old_records, "old")
    new_by_id = index_records(new_records, "new")

    unmatched_old = [cid for cid in old_by_id if cid not in new_by_id]
    unmatched_new = [cid for cid in new_by_id if cid not in old_by_id]

    def ep_pair(rec: Mapping[str, Any]) -> tuple[tuple[str, str], tuple[str, str]]:
        a = (
            clean_text(_nested_get(rec, "a_endpoint.node")).casefold(),
            clean_text(_nested_get(rec, "a_endpoint.port")).casefold(),
        )
        z = (
            clean_text(_nested_get(rec, "z_endpoint.node")).casefold(),
            clean_text(_nested_get(rec, "z_endpoint.port")).casefold(),
        )
        return a, z

    swapped_old: set[str] = set()
    swapped_new: set[str] = set()
    for ocid in unmatched_old:
        oa, oz = ep_pair(old_by_id[ocid])
        for ncid in unmatched_new:
            if ncid in swapped_new:
                continue
            na, nz = ep_pair(new_by_id[ncid])
            if oa == nz and oz == na:
                swap_entry = {
                    "old_circuit_id": ocid,
                    "new_circuit_id": ncid,
                    "old_endpoints": [oa, oz],
                    "new_endpoints": [na, nz],
                }
                direction_swapped.append(swap_entry)
                unexplained_diffs.append({"category": "direction_swapped", **swap_entry})
                swapped_old.add(ocid)
                swapped_new.add(ncid)
                break

    for ocid in unmatched_old:
        if ocid not in swapped_old:
            old_only.append(ocid)
            unexplained_diffs.append({"category": "old_only", "circuit_id": ocid})
    for ncid in unmatched_new:
        if ncid not in swapped_new:
            new_only.append(ncid)
            unexplained_diffs.append({"category": "new_only", "circuit_id": ncid})

    for cid in sorted(set(old_by_id) & set(new_by_id)):
        orec = old_by_id[cid]
        nrec = new_by_id[cid]

        s_diffs = {}
        for f in _STATUS_FIELDS:
            ov, nv = _nested_get(orec, f), _nested_get(nrec, f)
            if ov != nv:
                s_diffs[f] = {"old": ov, "new": nv}
        if s_diffs:
            item = {"circuit_id": cid, "fields": s_diffs}
            status_or_report_diff.append(item)
            if expected_planes_override and _nested_get(orec, "a_endpoint.report") == "Media Unplugged":
                attributed_improvements.append({"reason": "adaptive_expected_planes", **item})
            else:
                unexplained_diffs.append({"category": "status_or_report_diff", **item})

        t_diffs = {}
        for f in _TELEMETRY_FIELDS:
            ov, nv = _nested_get(orec, f), _nested_get(nrec, f)
            if ov != nv:
                t_diffs[f] = {"old": ov, "new": nv}
        if t_diffs:
            item = {"circuit_id": cid, "fields": t_diffs}
            telemetry_field_diff.append(item)
            only_ts_or_ber = set(t_diffs).issubset({
                "a_endpoint.last_update", "z_endpoint.last_update",
                "a_endpoint.advanced_stats.ber_stats.ber_status",
                "z_endpoint.advanced_stats.ber_stats.ber_status",
            })
            if (collected_epoch_override or expected_planes_override) and only_ts_or_ber:
                attributed_improvements.append({"reason": "collected_epoch_or_planes", **item})
            else:
                unexplained_diffs.append({"category": "telemetry_field_diff", **item})

    return {
        "mode": "dual_side_circuit_audit",
        "old_count": len(old_records),
        "new_count": len(new_records),
        "duplicate_circuit_id": duplicate_circuit_id,
        "direction_swapped": direction_swapped,
        "old_only": old_only,
        "new_only": new_only,
        "status_or_report_diff": status_or_report_diff,
        "telemetry_field_diff": telemetry_field_diff,
        "attributed_improvements": attributed_improvements,
        "unexplained_diffs": unexplained_diffs,
    }


def _load_attribution_module() -> Any:
    """Load `tools/topology_miswire_attribution.py` even under isolated `sys.path`, with safe fallback."""
    try:
        from tools import topology_miswire_attribution as mod
        return mod
    except ImportError:
        pass
    import importlib.util
    from pathlib import Path as _Path
    import sys as _sys

    candidate = _Path(__file__).resolve().parents[2] / "topology_miswire_attribution.py"
    if candidate.is_file():
        mod_name = "_shared_topology_miswire_attribution"
        existing = _sys.modules.get(mod_name)
        if existing is not None:
            return existing
        spec = importlib.util.spec_from_file_location(mod_name, candidate)
        if spec is not None and spec.loader is not None:
            loaded = importlib.util.module_from_spec(spec)
            _sys.modules[mod_name] = loaded
            spec.loader.exec_module(loaded)
            return loaded
    return None


def attribute_ib_compare_result(
    compared: CompareResult,
    *,
    planned: pd.DataFrame | None = None,
    aliases: Any = None,
) -> dict[str, Any]:
    """Run `REQ18` miswire attribution over IB `CompareResult` (`Miswired`, `Missing`, `Undefined`)."""
    mod = _load_attribution_module()
    n_mis = len(compared.miswired) if compared.miswired is not None else 0
    n_miss = len(compared.missing) if compared.missing is not None else 0
    if mod is None or (n_mis == 0 and n_miss == 0):
        return {
            "miswired_cols": ([""] * n_mis, [""] * n_mis, [""] * n_mis),
            "missing_cols": ([""] * n_miss, [""] * n_miss, [""] * n_miss),
            "by_src_endpoint": {},
            "metadata": {"schema": "topology-miswire-attribution-v1", "counts": {}, "groups": []},
        }

    names: list[object] = []
    if planned is not None:
        for col in ("SrcDevice", "DstDevice"):
            if col in planned.columns:
                names.extend(planned[col].tolist())
    for frame, cols in (
        (compared.matching, ("SrcDevice", "DstDevice")),
        (compared.miswired, ("SrcDevice", "Expected_DstDevice")),
        (compared.missing, ("SrcDevice", "Expected_DstDevice")),
    ):
        if frame is not None and not frame.empty:
            for col in cols:
                if col in frame.columns:
                    names.extend(frame[col].tolist())
    resolve_dev = _build_device_key_resolver_from_names(names, aliases=aliases)
    normalize_hca_port = build_hca_port_normalizer(
        planned, aliases=aliases, resolve_dev=resolve_dev
    )

    miswired_inputs = []
    miswired_rows_list: list[dict[str, Any]] = []
    if compared.miswired is not None and not compared.miswired.empty:
        for idx, row in enumerate(compared.miswired.to_dict("records")):
            miswired_rows_list.append(row)
            src_d = clean_text(row.get("SrcDevice"))
            src_p = clean_text(row.get("SrcPort"))
            exp_d = clean_text(row.get("Expected_DstDevice"))
            exp_p = clean_text(row.get("Expected_DstPort"))
            act_d = clean_text(row.get("Actual_DstDevice"))
            act_p = clean_text(row.get("Actual_DstPort"))
            src_sw = is_switch_type(row.get("SrcType")) or not row.get("SrcType")
            dst_sw = is_switch_type(row.get("DstType"))
            act_p_norm = (
                normalize_switch_port(act_p)
                if dst_sw
                else normalize_hca_port(act_p, actual_host=act_d, planned_host=exp_d)
            )
            miswired_inputs.append(
                mod.MiswiredEdgeInput(
                    index=idx,
                    src_device=src_d,
                    src_port=src_p,
                    src_key_device=resolve_dev(src_d),
                    src_key_port=port_key(normalize_switch_port(src_p) if src_sw else src_p),
                    exp_dst_device=exp_d,
                    exp_dst_port=exp_p,
                    exp_dst_key_device=resolve_dev(exp_d),
                    exp_dst_key_port=port_key(normalize_switch_port(exp_p) if dst_sw else exp_p),
                    act_dst_device=act_d,
                    act_dst_port=act_p,
                    act_dst_key_device=resolve_dev(act_d),
                    act_dst_key_port=port_key(act_p_norm),
                    is_sw_sw=bool(src_sw and dst_sw),
                    b_collected=True,
                    evidence_confidence="per_port",
                )
            )

    missing_inputs = []
    if compared.missing is not None and not compared.missing.empty:
        for idx, row in enumerate(compared.missing.to_dict("records")):
            src_d = clean_text(row.get("SrcDevice"))
            src_p = clean_text(row.get("SrcPort"))
            exp_d = clean_text(row.get("Expected_DstDevice"))
            exp_p = clean_text(row.get("Expected_DstPort"))
            src_sw = is_switch_type(row.get("SrcType")) or not row.get("SrcType")
            dst_sw = is_switch_type(row.get("DstType"))
            missing_inputs.append(
                mod.MissingEdgeInput(
                    index=idx,
                    src_device=src_d,
                    src_port=src_p,
                    src_key_device=resolve_dev(src_d),
                    src_key_port=port_key(normalize_switch_port(src_p) if src_sw else src_p),
                    exp_dst_device=exp_d,
                    exp_dst_port=exp_p,
                    exp_dst_key_device=resolve_dev(exp_d),
                    exp_dst_key_port=port_key(normalize_switch_port(exp_p) if dst_sw else exp_p),
                    is_sw_sw=bool(src_sw and dst_sw),
                    can_pair_spare=True,
                )
            )

    undefined_inputs = []
    if compared.undefined is not None and not compared.undefined.empty:
        for idx, row in enumerate(compared.undefined.to_dict("records")):
            if clean_text(row.get("Status")) == "PENDING_HOST_OS":
                continue
            src_d = clean_text(row.get("SrcDevice"))
            src_p = clean_text(row.get("SrcPort"))
            act_d = clean_text(row.get("DstDevice"))
            act_p = clean_text(row.get("DstPort"))
            act_p_norm = normalize_hca_port(act_p, actual_host=act_d)
            undefined_inputs.append(
                mod.UndefinedEdgeInput(
                    index=idx,
                    src_device=src_d,
                    src_port=src_p,
                    src_key_device=resolve_dev(src_d),
                    src_key_port=port_key(normalize_switch_port(src_p)),
                    act_dst_device=act_d,
                    act_dst_port=act_p,
                    act_dst_key_device=resolve_dev(act_d),
                    act_dst_key_port=port_key(normalize_switch_port(act_p_norm)),
                )
            )

    summary = mod.attribute_topology_anomalies(
        miswired=miswired_inputs,
        missing=missing_inputs,
        undefined=undefined_inputs,
    )

    next_fix_num = int(summary.counts.get("groups", 0)) + 1
    cw_group_ids: dict[str, str] = {}
    by_src_ep: dict[tuple[str, str], tuple[str, str, str]] = {}
    mis_groups, mis_actions, mis_patterns = [], [], []
    for item in miswired_inputs:
        attr = summary.miswired.get(item.index, mod.RowAttribution())
        raw_row = miswired_rows_list[item.index] if item.index < len(miswired_rows_list) else None
        fg = attr.fix_group
        sa = attr.suggested_action
        pat = attr.pattern
        if not sa and raw_row is not None:
            cw_act = clean_text(raw_row.get("_cross_wire_action"))
            cw_grp = clean_text(raw_row.get("_cross_wire_group"))
            if cw_act:
                if cw_grp:
                    if cw_grp not in cw_group_ids:
                        cw_group_ids[cw_grp] = f"FIX-{next_fix_num:02d}"
                        next_fix_num += 1
                    fg = cw_group_ids[cw_grp]
                sa = cw_act
                pat = "cx8_guid_crosswire"
            elif bool(raw_row.get("_local_hca_mismatch")):
                sa = _LOCAL_HCA_MISMATCH_GUIDANCE
        mis_groups.append(fg)
        mis_actions.append(sa)
        mis_patterns.append(pat)
        if pat:
            by_src_ep[(item.src_key_device, item.src_key_port)] = (
                fg, sa, pat,
            )

    miss_groups, miss_actions, miss_patterns = [], [], []
    for item in missing_inputs:
        attr = summary.missing.get(item.index, mod.RowAttribution())
        miss_groups.append(attr.fix_group)
        miss_actions.append(attr.suggested_action)
        miss_patterns.append(attr.pattern)
        if attr.pattern:
            by_src_ep[(item.src_key_device, item.src_key_port)] = (
                attr.fix_group, attr.suggested_action, attr.pattern,
            )

    return {
        "miswired_cols": (mis_groups, mis_actions, mis_patterns),
        "missing_cols": (miss_groups, miss_actions, miss_patterns),
        "by_src_endpoint": by_src_ep,
        "metadata": summary.to_metadata_dict(),
    }


def enrich_cvt_circuits_with_attribution(
    circuits: list[dict[str, Any]],
    plan: PlanResult,
    compared: CompareResult,
    *,
    aliases: Any = None,
) -> None:
    """Attach optional `fix_group`, `suggested_action`, and `miswire_pattern` onto IB CVT circuits."""
    if not circuits or plan.cvt_data is None:
        return
    attr_info = attribute_ib_compare_result(compared, planned=plan.links, aliases=aliases)
    by_ep = attr_info["by_src_endpoint"]
    if not by_ep:
        return
    resolve_dev = _build_device_key_resolver_from_names(
        [n.name for n in plan.cvt_data.nodes.values()], aliases=aliases,
    )
    for circuit in circuits:
        for ep_key in ("a_endpoint", "z_endpoint"):
            ep = circuit.get(ep_key) or {}
            node_name = clean_text(ep.get("node"))
            port_name = clean_text(ep.get("rdma_name") or ep.get("port"))
            if not node_name or not port_name:
                continue
            lookup = (resolve_dev(node_name), port_key(normalize_switch_port(port_name)))
            hit = by_ep.get(lookup)
            if hit is not None:
                fg, sa, pat = hit
                if fg:
                    circuit["fix_group"] = fg
                if sa:
                    circuit["suggested_action"] = sa
                if pat:
                    circuit["miswire_pattern"] = pat
                break
