#!/usr/bin/env python3
"""Compare expected LLDPq DOT links with the latest Ethernet collection archive."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import csv
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import importlib.util
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Sequence
from xml.etree import ElementTree as ET
import zipfile


TOOL_DIR = Path(__file__).resolve().parent
WORKSPACE = TOOL_DIR.parent.parent
MANAGED_ENTRYPOINT = WORKSPACE / "ethernet" / "monitor" / "analyze-tool"
CUMULUS_P2P_DIR = WORKSPACE / "ztp" / "config" / "cumulus" / "template" / "P2P"
ZTP_TOOLS_DIR = WORKSPACE / "ztp" / "tools"
for _sys_dir in (WORKSPACE, ZTP_TOOLS_DIR):
    if str(_sys_dir) not in sys.path:
        sys.path.insert(0, str(_sys_dir))

from tools.device_identity import (  # noqa: E402
    DeviceAliasSnapshot,
    MAC_NA_WORDS,
    alias_source_tier,
    duplicate_host_mac_warnings,
    is_mac_shaped_sn,
    normalize_alias_token,
    normalize_mac,
    parse_device_aliases_bytes,
    read_device_aliases,
)
from topology_rules import (  # noqa: E402
    load_inventory as _shared_load_inventory,
    resolve_inventory_device_type,
)


DOT_EDGE_RE = re.compile(
    r'^\s*"([^"]+)"\s*:\s*"([^"]+)"\s*--\s*'
    r'"([^"]+)"\s*:\s*"([^"]+)"'
)
COMMAND_RE = re.compile(r"^# Execute Command:\s*(.*?)\s*$", re.MULTILINE)
STRICT_SUCCESS_STATUSES = {"CONFIRMED_BOTH_SIDE", "CONFIRMED_SW_SIDE"}
LOOSE_SUCCESS_STATUSES = {"CONFIRMED_HOST_MAC"}
SUCCESS_STATUSES = STRICT_SUCCESS_STATUSES | LOOSE_SUCCESS_STATUSES
PLACEHOLDER_LLDP_HOSTNAMES = frozenset({
    "scout",
    "local",
    "scott",
    "localhost",
    "localhost.localdomain",
    "ubuntu",
})
ARCHIVE_TIMESTAMP_RE = re.compile(
    r"^(?P<timestamp>\d{8}[-_]\d{4})(?:[^/]*)\.(?:tar\.gz|tgz)$",
    re.IGNORECASE,
)
DAILY_ROLLUP_ARCHIVE_RE = re.compile(r"^\d{8}\.(?:tar\.gz|tgz)$", re.IGNORECASE)
ARCHIVE_MINUTE_PREFIX_RE = re.compile(r"^(\d{8})[-_](\d{4})")
_SU_POD_SORT_RE = re.compile(r"^(su|pod)([0-9]+)$", re.IGNORECASE)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_MAC_TOKEN_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_BF_FIRMWARE_NODE_RE = re.compile(
    r"^node-([0-9a-f]{2}(?:-[0-9a-f]{2}){5})-device-([0-9a-f]{2}(?:-[0-9a-f]{2}){5})$",
    re.IGNORECASE,
)

LLDPQ_WIRE_STATUS = {
    "CONFIRMED_BOTH_SIDE": ("SUCCESS", ""),
    "CONFIRMED_SW_SIDE": ("SUCCESS", ""),
    "CONFIRMED_HOST_MAC": ("SUCCESS", ""),
    "DOWN": ("FAILED", "Link Down"),
    "MISSING_INTERFACE": ("FAILED", "Interface missing"),
    "SW_LLDP_PRESENT": ("WARNING", "LLDP neighbor not confirmed"),
    "NO_LLDP": ("WARNING", "No LLDP neighbor"),
    "MISSING_DEVICE": ("NO INFO", "Switch not collected"),
}
WRONG_PEER_SEGMENT_RE = re.compile(
    r"(?P<local>\S+) sees (?P<host>[^:\s]*):(?P<port>\S*)(?:\s+\([^)]*\))?, expected (?P<device>[^:\s]+):(?P<interface>\S+)"
)
FORBIDDEN_WIRE_KEYS = frozenset({
    "ID",
    "SU/POD",
    "su_pod",
    "Expected_DstDevice_Alias",
    "expected_dst_device_alias",
})

REPORT_PROVENANCE_SCHEMA = "eth-validation-provenance-v2"
HOST_INTERFACES_FILENAME = "04-host-interfaces.csv"
HOST_INTERFACES_HEADERS = (
    "source", "hostname", "sn", "interface", "mac", "ip", "bond_master", "timestamp",
)
HOST_INTERFACES_HEADERS_9 = (*HOST_INTERFACES_HEADERS, "guid")
HOST_INTERFACES_SIM_SOURCES = frozenset({"oem_lom_sim"})
_SIM_HOST_SOURCE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*_sim$")


def _is_sim_host_source(src: str) -> bool:
    s = str(src or "").strip().casefold()
    return bool(s and (s in HOST_INTERFACES_SIM_SOURCES or s.endswith("_sim")))


def _is_valid_sim_host_source(src: str) -> bool:
    s = str(src or "").strip().casefold()
    return bool(s in HOST_INTERFACES_SIM_SOURCES or _SIM_HOST_SOURCE_RE.fullmatch(s))
_EMPTY_GUID_WORDS = frozenset({"", "na", "n/a", "none", "null", "-"})
_HEX16_RE = re.compile(r"^[0-9a-fA-F]{16}$")
_COLON_GUID_RE = re.compile(r"^[0-9a-fA-F]{4}(?::[0-9a-fA-F]{4}){3}$")
_ZERO_GUID = "0x0000000000000000"
_NON_DYNAMIC_FDB_TYPES = frozenset({
    "permanent", "static", "self", "local", "evpn", "remote", "extern_learn", "extern-learn", "router",
})
DEFAULT_HOST_PORT_MAP = {"bmc": "rf0", "ipmi": "rf0", "mgmt": "eth0"}
REQUIRED_REPORT_SHEETS = frozenset({
    "Summary",
    "Interface_Status",
    "P2P_Link_Table",
    "Matching_Links",
    "Loose_Matching_Links",
    "Miswired_Links",
    "Down_Links",
    "Unconfirmed_Links",
    "Undefined_Links",
})
LEGACY_REQUIRED_REPORT_SHEETS = frozenset({
    "Summary",
    "Interface_Status",
    "P2P_Link_Table",
    "Matching_Links",
    "Miswired_Links",
    "Missing_Links",
    "Undefined_Links",
})
_WORKBOOK_NS = {"x": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
_CUSTOM_PROPS_NS = {
    "cp": "http://schemas.openxmlformats.org/officeDocument/2006/custom-properties",
}
_ARCHIVE_L2_CACHE: dict[tuple[str, int, int], dict[str, "SwitchL2State"]] = {}


class _ExplicitTrackAction(argparse.Action):
    """Record explicitly supplied CLI options while keeping standard defaults."""

    def __call__(self, parser, namespace, values, option_string=None):
        explicit = getattr(namespace, "_explicit_options", None)
        if explicit is None:
            explicit = set()
            setattr(namespace, "_explicit_options", explicit)
        explicit.add(self.dest)
        setattr(namespace, self.dest, values)


@dataclass(frozen=True)
class Endpoint:
    device: str
    interface: str


@dataclass(frozen=True)
class ExpectedLink:
    left: Endpoint
    right: Endpoint
    line: int


@dataclass(frozen=True)
class InterfaceState:
    name: str
    admin: str
    oper: str
    speed: str
    kind: str
    remote_host: str
    remote_port: str


@dataclass
class LinkResult:
    link_type: str
    status: str
    device_a: str
    interface_a: str
    device_b: str
    interface_b: str
    detail: str
    dot_line: int
    actual_peer_host: str = ""
    actual_peer_port: str = ""
    evidence_confidence: str = "per_port"
    host_conflict: bool = False

    @property
    def category(self) -> str:
        if self.status in STRICT_SUCCESS_STATUSES:
            return "matching_links"
        if self.status in LOOSE_SUCCESS_STATUSES:
            return "loose_matching_links"
        if self.status in {"DOWN", "MISSING_DEVICE", "MISSING_INTERFACE"}:
            return "down_links"
        if self.status in {"SW_LLDP_PRESENT", "NO_LLDP"}:
            if self.link_type == "SW-OTHER" and not self.host_conflict:
                return "unconfirmed_links"
            return "miswired_links"
        if self.status in {"WRONG_PEER", "WRONG_HOST_MAC"}:
            return "miswired_links"
        raise ValueError(f"unknown LLDP link status {self.status!r}")


@dataclass(frozen=True)
class UnexpectedLink:
    device_a: str
    interface_a: str
    device_b: str
    interface_b: str
    detail: str


@dataclass(frozen=True)
class FdbRecord:
    mac: str
    ifname: str
    vlan: str = ""
    master: str = ""
    extern_learn: bool = False


@dataclass
class BondSlaveDetail:
    name: str
    mii_status: str = ""
    aggregator_id: str = ""
    partner_mac: str = ""


@dataclass
class BondProcInfo:
    name: str
    mode_raw: str = ""
    is_lacp: bool = False
    active_aggregator_id: str = ""
    active_partner_mac: str = ""
    slaves: dict[str, BondSlaveDetail] = field(default_factory=dict)


@dataclass
class SwitchL2State:
    port_to_bond: dict[str, str] = field(default_factory=dict)
    bond_to_slaves: dict[str, list[str]] = field(default_factory=dict)
    bond_modes: dict[str, str] = field(default_factory=dict)
    bond_display: dict[str, str] = field(default_factory=dict)
    bonding_proc: dict[str, BondProcInfo] = field(default_factory=dict)
    fdb_by_ifname: dict[str, list[FdbRecord]] = field(default_factory=dict)
    arp_ip_to_macs: dict[str, set[str]] = field(default_factory=dict)
    arp_vrf_ip_to_macs: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    lldp_port_macs: dict[str, set[str]] = field(default_factory=dict)
    lldp_neighbor_counts: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class HostInterfaceEntry:
    source: str
    hostname: str
    sn: str
    interface: str
    norm_interface: str
    mac: str
    ip: str
    bond_master: str
    timestamp: str
    guid: str = ""


@dataclass
class HostInterfacesIndex:
    entries: list[HostInterfaceEntry] = field(default_factory=list)
    by_host: dict[str, list[HostInterfaceEntry]] = field(default_factory=dict)
    by_short_host: dict[str, list[HostInterfaceEntry]] = field(default_factory=dict)
    by_mac: dict[str, list[HostInterfaceEntry]] = field(default_factory=dict)
    by_ip: dict[str, list[HostInterfaceEntry]] = field(default_factory=dict)
    present: bool = False
    sha256: str = "missing"
    excluded_macs: set[str] = field(default_factory=set)
    excluded_interfaces: dict[tuple[str, str], str] = field(default_factory=dict)


def is_managed_entrypoint(invoked_path: str | Path | None = None) -> bool:
    """Return True iff invoked via the canonical `ethernet/monitor/analyze-tool` symlink."""
    raw = sys.argv[0] if invoked_path is None else os.fspath(invoked_path)
    if not raw:
        return False
    candidate = Path(os.path.abspath(os.path.expanduser(raw)))
    if candidate.name != "analyze-tool":
        return False
    try:
        if not candidate.is_symlink():
            return False
        expected_parent = (WORKSPACE / "ethernet" / "monitor").resolve(strict=True)
        if candidate.parent.resolve(strict=True) != expected_parent:
            return False
        return candidate.resolve(strict=True) == Path(__file__).resolve(strict=True)
    except OSError:
        return False


def normalize_device(value: str) -> str:
    return normalize_lldp_identity(value)


def normalize_lldp_identity(value: str) -> str:
    """Normalize one complete LLDP identity without discarding its domain."""
    return value.strip().rstrip(".").casefold()


def project_aliases(aliases, planned):
    """Include the entire plan when deciding whether a short LLDP name is unique."""
    result = dict(aliases)
    explicit = _get_alias_index(aliases)
    for device in planned:
        name = normalize_lldp_identity(device)
        if not name or name in explicit.owner_by_name:
            continue
        owner = explicit.actual_owner(name) if "." not in name else None
        if owner:
            result[owner] = result[owner] | {name}
        else:
            result.setdefault(name, frozenset())
    return result


class _AliasLookupIndex:
    """O(1) exact and short-name alias owner index for one `aliases` mapping."""

    __slots__ = ("owner_by_name", "short_owner_by_name", "ambiguous")

    def __init__(self, aliases: Mapping[str, frozenset[str]] | None) -> None:
        owner_by_name: dict[str, str] = {}
        short_owner_by_name: dict[str, str] = {}
        self.ambiguous: set[str] = set()
        if aliases:
            canon_short_owners: dict[str, set[str]] = {}
            alt_short_owners: dict[str, set[str]] = {}
            for canonical, alternate_names in aliases.items():
                owner_by_name.setdefault(canonical, canonical)
                norm_canon = normalize_lldp_identity(canonical)
                if norm_canon:
                    owner_by_name.setdefault(norm_canon, canonical)
                    c_short = norm_canon.split(".", 1)[0]
                    if c_short:
                        canon_short_owners.setdefault(c_short, set()).add(canonical)
                if "." not in canonical:
                    short_owner_by_name.setdefault(canonical, canonical)
                    if norm_canon and "." not in norm_canon:
                        short_owner_by_name.setdefault(norm_canon, canonical)
                for alt in alternate_names:
                    owner_by_name.setdefault(alt, canonical)
                    norm_alt = normalize_lldp_identity(alt)
                    if norm_alt:
                        owner_by_name.setdefault(norm_alt, canonical)
                        alt_short = norm_alt.split(".", 1)[0]
                        if alt_short:
                            alt_short_owners.setdefault(alt_short, set()).add(canonical)
                    if "." not in alt:
                        short_owner_by_name.setdefault(alt, canonical)
                        if norm_alt and "." not in norm_alt:
                            short_owner_by_name.setdefault(norm_alt, canonical)
            for short in canon_short_owners.keys() | alt_short_owners.keys():
                owners = canon_short_owners.get(short, set()) | alt_short_owners.get(short, set())
                if len(owners) == 1:
                    short_owner_by_name[short] = next(iter(owners))
                else:
                    self.ambiguous.add(short)
                    short_owner_by_name.pop(short, None)
        self.owner_by_name = owner_by_name
        self.short_owner_by_name = short_owner_by_name

    def actual_owner(self, norm_actual: str) -> str | None:
        owner = self.owner_by_name.get(norm_actual)
        if owner is None:
            short = norm_actual.split(".", 1)[0]
            if "." not in norm_actual or short in self.owner_by_name:
                owner = self.short_owner_by_name.get(short)
        return owner


_EMPTY_ALIAS_INDEX = _AliasLookupIndex(None)
_ALIAS_INDEX_CACHE: list[tuple[object, int, _AliasLookupIndex]] = []


def _get_alias_index(aliases: Mapping[str, frozenset[str]] | None) -> _AliasLookupIndex:
    if not aliases:
        return _EMPTY_ALIAS_INDEX
    size = len(aliases)
    for cached_obj, cached_len, cached_idx in _ALIAS_INDEX_CACHE:
        if cached_obj is aliases and cached_len == size:
            return cached_idx
    built = _AliasLookupIndex(aliases)
    _ALIAS_INDEX_CACHE.insert(0, (aliases, size, built))
    if len(_ALIAS_INDEX_CACHE) > 16:
        _ALIAS_INDEX_CACHE.pop()
    return built


class _SnapshotLookupIndex:
    """O(1) snapshot key resolver preserving exact `device_names_match` & ambiguity rules."""

    __slots__ = ("alias_idx", "by_exact", "by_fqdn_short", "by_owner")

    def __init__(self, snapshots: Mapping[str, object], alias_idx: _AliasLookupIndex) -> None:
        self.alias_idx = alias_idx
        by_exact: dict[str, list[str]] = {}
        by_fqdn_short: dict[str, list[str]] = {}
        by_owner: dict[str, list[str]] = {}
        for actual in snapshots:
            norm_actual = normalize_lldp_identity(actual)
            if not norm_actual:
                continue
            by_exact.setdefault(norm_actual, []).append(actual)
            if "." in norm_actual:
                by_fqdn_short.setdefault(norm_actual.split(".", 1)[0], []).append(actual)
            owner = alias_idx.actual_owner(norm_actual)
            if owner:
                by_owner.setdefault(owner, []).append(actual)
        self.by_exact = by_exact
        self.by_fqdn_short = by_fqdn_short
        self.by_owner = by_owner

    def resolve(self, expected: str) -> str | None:
        expected_name = normalize_lldp_identity(expected)
        if not expected_name:
            return None
        candidates: list[str] = []
        seen: set[str] = set()
        for hit in self.by_exact.get(expected_name, ()):
            if hit not in seen:
                seen.add(hit)
                candidates.append(hit)
        if "." not in expected_name and expected_name not in self.alias_idx.ambiguous:
            for hit in self.by_fqdn_short.get(expected_name, ()):
                if hit not in seen:
                    seen.add(hit)
                    candidates.append(hit)
        eo = self.alias_idx.owner_by_name.get(expected_name)
        if eo:
            for hit in self.by_owner.get(eo, ()):
                if hit not in seen:
                    seen.add(hit)
                    candidates.append(hit)
        if len(candidates) > 1:
            raise ValueError(
                f"multiple collected device identities match expected {expected!r}: "
                + ", ".join(sorted(candidates))
            )
        return candidates[0] if candidates else None


_SNAPSHOT_INDEX_CACHE: list[tuple[object, int, _AliasLookupIndex, _SnapshotLookupIndex]] = []


class _SwitchSetIndex:
    """O(1) equivalent of `any(device_names_match(actual, target, aliases) for actual in names)`."""

    __slots__ = ("alias_idx", "exact_names", "fqdn_short_names", "alias_owners")

    def __init__(self, names: Iterable[str], alias_idx: _AliasLookupIndex) -> None:
        self.alias_idx = alias_idx
        exact_names: set[str] = set()
        fqdn_short_names: set[str] = set()
        alias_owners: set[str] = set()
        for raw in names:
            norm = normalize_lldp_identity(raw)
            if not norm:
                continue
            exact_names.add(norm)
            if "." in norm:
                fqdn_short_names.add(norm.split(".", 1)[0])
            ao = alias_idx.actual_owner(norm)
            if ao:
                alias_owners.add(ao)
        self.exact_names = exact_names
        self.fqdn_short_names = fqdn_short_names
        self.alias_owners = alias_owners

    def contains(self, expected: str) -> bool:
        expected_name = normalize_lldp_identity(expected)
        if not expected_name:
            return False
        if expected_name in self.exact_names:
            return True
        if expected_name in self.fqdn_short_names and expected_name not in self.alias_idx.ambiguous:
            return True
        if self.alias_owners:
            eo = self.alias_idx.owner_by_name.get(expected_name)
            if eo and eo in self.alias_owners:
                return True
        return False


_SWITCH_INDEX_CACHE: list[tuple[object, int, _AliasLookupIndex, _SwitchSetIndex]] = []


def _get_switch_set_index(
    names: set[str] | Mapping[str, object],
    aliases: Mapping[str, frozenset[str]] | None,
) -> _SwitchSetIndex:
    alias_idx = _get_alias_index(aliases)
    size = len(names)
    for cached_obj, cached_len, cached_alias_idx, cached_sw in _SWITCH_INDEX_CACHE:
        if cached_obj is names and cached_len == size and cached_alias_idx is alias_idx:
            return cached_sw
    built = _SwitchSetIndex(names, alias_idx)
    _SWITCH_INDEX_CACHE.insert(0, (names, size, alias_idx, built))
    if len(_SWITCH_INDEX_CACHE) > 16:
        _SWITCH_INDEX_CACHE.pop()
    return built


class _ExpectedEndpointsIndex:
    """O(1) equivalent of `any(norm_if == exp_if and device_names_match(dev, exp_dev, aliases) ...)`."""

    __slots__ = ("alias_idx", "devices_by_if", "ifs_by_owner")

    def __init__(
        self,
        expected_endpoints: Iterable[tuple[str, str]],
        aliases: Mapping[str, frozenset[str]] | None,
    ) -> None:
        alias_idx = _get_alias_index(aliases)
        self.alias_idx = alias_idx
        devices_by_if: dict[str, set[str]] = {}
        ifs_by_owner: dict[str, set[str]] = {}
        for exp_dev, exp_if in expected_endpoints:
            norm_dev = normalize_lldp_identity(exp_dev)
            norm_if = normalize_interface(exp_if)
            if not norm_dev or not norm_if:
                continue
            devices_by_if.setdefault(norm_if, set()).add(norm_dev)
            eo = alias_idx.owner_by_name.get(norm_dev)
            if eo:
                ifs_by_owner.setdefault(eo, set()).add(norm_if)
        self.devices_by_if = devices_by_if
        self.ifs_by_owner = ifs_by_owner

    def is_expected(self, actual_device: str, actual_interface: str) -> bool:
        norm_if = normalize_interface(actual_interface)
        devs_on_if = self.devices_by_if.get(norm_if)
        if not devs_on_if:
            return False
        actual_name = normalize_lldp_identity(actual_device)
        if not actual_name:
            return False
        if actual_name in devs_on_if:
            return True
        if ("." in actual_name and actual_name.split(".", 1)[0] in devs_on_if
                and actual_name.split(".", 1)[0] not in self.alias_idx.ambiguous):
            return True
        ao = self.alias_idx.actual_owner(actual_name)
        if ao and norm_if in self.ifs_by_owner.get(ao, ()):
            return True
        return False


def matching_snapshot_key(
    snapshots: dict[str, dict[str, InterfaceState]],
    expected: str,
    aliases: Mapping[str, frozenset[str]] | None = None,
) -> str | None:
    """Resolve collected actual identity to one planned expected identity."""
    if not snapshots:
        return None
    alias_idx = _get_alias_index(aliases)
    size = len(snapshots)
    for cached_obj, cached_len, cached_alias_idx, cached_snap in _SNAPSHOT_INDEX_CACHE:
        if cached_obj is snapshots and cached_len == size and cached_alias_idx is alias_idx:
            return cached_snap.resolve(expected)
    built = _SnapshotLookupIndex(snapshots, alias_idx)
    _SNAPSHOT_INDEX_CACHE.insert(0, (snapshots, size, alias_idx, built))
    if len(_SNAPSHOT_INDEX_CACHE) > 16:
        _SNAPSHOT_INDEX_CACHE.pop()
    return built.resolve(expected)


def normalize_interface(value: str) -> str:
    return value.strip().casefold()


def _alias_owner(name: str, aliases: Mapping[str, frozenset[str]]) -> str | None:
    return _get_alias_index(aliases).owner_by_name.get(name)


def _short_alias_owner_for_fqdn_actual(
    actual_short: str,
    aliases: Mapping[str, frozenset[str]],
) -> str | None:
    return _get_alias_index(aliases).short_owner_by_name.get(actual_short)


def device_names_match(
    actual: str,
    expected: str,
    aliases: Mapping[str, frozenset[str]] | None = None,
) -> bool:
    """Apply exact LLDP identity rules plus explicit alias equivalence."""
    actual_name = normalize_lldp_identity(actual)
    expected_name = normalize_lldp_identity(expected)
    if not actual_name or not expected_name:
        return False
    if actual_name == expected_name:
        return True
    idx = _get_alias_index(aliases)
    if ("." in actual_name and "." in expected_name
            and actual_name.split(".", 1)[0] == expected_name.split(".", 1)[0]):
        # A shared first label alone cannot equate distinct DNS names.
        actual_owner = idx.owner_by_name.get(actual_name)
        return actual_owner is not None and actual_owner == idx.owner_by_name.get(expected_name)
    if "." in actual_name and actual_name.split(".", 1)[0] == expected_name:
        if expected_name not in idx.ambiguous:
            return True
    actual_owner = idx.actual_owner(actual_name)
    return actual_owner is not None and actual_owner == idx.actual_owner(expected_name)


def natural_key(value: str) -> tuple[tuple[int, object], ...]:
    """Case-insensitive natural key: swp2 sorts before swp10."""
    return tuple(
        (1, int(part)) if part.isdigit() else (0, part.casefold())
        for part in re.split(r"(\d+)", value)
        if part
    )


def _natural_location_sort_key(location: str, *, is_air: bool = False) -> tuple[int, int, int, str]:
    """Sort order: AIR partition -> SU numeric -> POD numeric -> Compound/Phase -> Core -> lexical."""
    air_rank = 0 if is_air else 1
    cleaned = str(location or "").strip()
    match = _SU_POD_SORT_RE.fullmatch(cleaned)
    if match:
        prefix = match.group(1).upper()
        num = int(match.group(2))
        if prefix == "SU":
            return (air_rank, 0, num, f"su{num}")
        return (air_rank, 1, num, f"pod{num}")
    if not cleaned or cleaned.casefold() == "core":
        return (air_rank, 3, 0, "core")
    if re.fullmatch(r"(?:[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*-)?(?:su|pod|phase)[0-9]+", cleaned, re.IGNORECASE):
        padded = re.sub(r"\d+", lambda m: f"{int(m.group(0)):010d}", cleaned.casefold())
        return (air_rank, 2, 0, padded)
    return (air_rank, 4, 0, cleaned.casefold())


def endpoint_key(endpoint: Endpoint) -> tuple[str, str]:
    return normalize_device(endpoint.device), normalize_interface(endpoint.interface)


def canonical_link(a: Endpoint, b: Endpoint) -> tuple[tuple[str, str], tuple[str, str]]:
    return tuple(sorted((endpoint_key(a), endpoint_key(b))))  # type: ignore[return-value]


def parse_dot(path: Path) -> list[ExpectedLink]:
    links: list[ExpectedLink] = []
    seen: dict[tuple[tuple[str, str], tuple[str, str]], int] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = DOT_EDGE_RE.match(raw)
        if not match:
            continue
        link = ExpectedLink(
            Endpoint(match.group(1).strip(), match.group(2).strip()),
            Endpoint(match.group(3).strip(), match.group(4).strip()),
            lineno,
        )
        key = canonical_link(link.left, link.right)
        if key in seen:
            raise ValueError(
                f"duplicate DOT link at lines {seen[key]} and {lineno}: "
                f"{link.left.device}:{link.left.interface} -- "
                f"{link.right.device}:{link.right.interface}"
            )
        seen[key] = lineno
        links.append(link)
    if not links:
        raise ValueError(f"no LLDPq edges found in {path}")
    return links


def _switch_membership(switch_networks, aliases):
    index = _SnapshotLookupIndex(switch_networks, _get_alias_index(aliases))

    def resolve(device):
        name = normalize_device(device)
        exact = index.resolve(name)
        if exact is None and "." in name:
            short = name.split(".", 1)[0]
            if short in switch_networks and device_names_match(name, short, aliases):
                exact = short
        return switch_networks.get(exact)

    return resolve


def network_planned_links(links, network, switch_networks, aliases=None):
    """Assign a physical wire once, using its planned switches before looking at LLDP."""
    if network not in {"eth", "spx"}:
        raise ValueError(f"unsupported LLDP network {network}")
    if "spx" not in switch_networks.values():
        return list(links) if network == "eth" else []
    from ztp.tools.p2p_standardize import DEFAULT_OOB_MANAGEMENT_PORTS
    membership = _switch_membership(switch_networks, aliases)
    selected = []
    for link in links:
        endpoints = (link.left, link.right)
        owners = {membership(ep.device) for ep in endpoints} - {None}
        if not owners:
            raise ValueError(f"unknown switch ownership DOT:{link.line}: {link.left} -- {link.right}")
        if len(owners) == 2:
            if not any(membership(ep.device) == "spx" and normalize_interface(ep.interface)
                       in DEFAULT_OOB_MANAGEMENT_PORTS for ep in endpoints):
                raise ValueError(f"ambiguous cross-network plan DOT:{link.line}: {link.left} -- {link.right}")
            owner = "eth"
        else:
            owner = next(iter(owners))
        if owner == network:
            selected.append(link)
    return selected


def network_plan_ports(project_dir: Path, dot: Path, network: str) -> dict[str, set[str]]:
    """Return local planned ports, including host ports, for the selected validation network."""
    from tools.project_contract import validation_switch_networks
    switches = validation_switch_networks(project_dir)
    links = parse_dot(dot)
    names = {ep.device for link in links for ep in (link.left, link.right)}
    snapshot = load_alias_snapshot(project_dir / "04-device-aliases.csv", allow_missing_csv=True,
                                   known_canonicals=names)
    aliases = project_aliases(snapshot.canonical_to_aliases, names)
    membership = _switch_membership(switches, aliases)
    ports: dict[str, set[str]] = {}
    for link in network_planned_links(links, network, switches, aliases):
        for ep in (link.left, link.right):
            if membership(ep.device) in {network, None}:
                name = normalize_device(ep.device)
                ports.setdefault(name, set()).add(normalize_interface(ep.interface))
    return ports


def load_inventory(path: Path) -> tuple[dict[str, list[str]], list[str]]:
    return _shared_load_inventory(path)


def device_type(name: str, patterns: dict[str, list[str]], order: list[str]) -> str:
    return resolve_inventory_device_type(name, patterns, order)


def _reject_duplicate_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_json_constant(value: str):
    raise ValueError(f"non-standard JSON constant: {value}")


def _read_alias_authority(path: Path, *, allow_empty: bool = False) -> bytes:
    """Freeze one bounded, single-link regular alias authority."""
    try:
        named = path.lstat()
    except OSError as exc:
        raise ValueError(f"LLDP alias authority cannot be inspected: {exc}") from exc
    if not stat.S_ISREG(named.st_mode) or named.st_nlink != 1:
        raise ValueError("LLDP alias authority must be one single-link regular file")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"LLDP alias authority cannot be opened safely: {exc}") from exc
    try:
        before = os.fstat(descriptor)
        min_ok = before.st_size >= 0 if allow_empty else before.st_size > 0
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or (named.st_dev, named.st_ino) != (before.st_dev, before.st_ino)
            or not min_ok
            or before.st_size > 4 * 1024 * 1024
        ):
            raise ValueError("LLDP alias authority must be one bounded regular file")
        remaining = before.st_size
        chunks = []
        while remaining:
            chunk = os.read(descriptor, min(remaining, 65536))
            if not chunk:
                raise ValueError("LLDP alias authority changed while reading")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise ValueError("LLDP alias authority grew while reading")
        after = os.fstat(descriptor)
        if (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
        ) != (
            before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns
        ):
            raise ValueError("LLDP alias authority changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _empty_alias_snapshot(source_path: Path | None = None) -> DeviceAliasSnapshot:
    return DeviceAliasSnapshot(
        path=source_path,
        state="missing",
        sha256=None,
        manual_sha256=None,
        canonical_to_aliases=MappingProxyType({}),
        alias_to_canonical=MappingProxyType({}),
        display_canonical=MappingProxyType({}),
        display_aliases=MappingProxyType({}),
        auto_entries=MappingProxyType({}),
        diagnostics=(),
    )


def _parse_legacy_json_alias_bytes(raw_bytes: bytes, *, source_path: Path) -> DeviceAliasSnapshot:
    try:
        text = raw_bytes.decode("utf-8")
        payload = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"invalid LLDP alias authority: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("invalid LLDP alias authority: top level must be an object")
    if set(payload) != {"schema_version", "canonical_to_aliases"}:
        raise ValueError("invalid LLDP alias authority: unexpected or missing top-level keys")
    version = payload["schema_version"]
    if isinstance(version, bool) or version != 1:
        raise ValueError("invalid LLDP alias authority: schema_version must be integer 1")
    raw_mapping = payload["canonical_to_aliases"]
    if not isinstance(raw_mapping, dict):
        raise ValueError("invalid LLDP alias authority: canonical_to_aliases must be an object")

    owners: dict[str, str] = {}
    canon_to_aliases: dict[str, frozenset[str]] = {}
    alias_to_canon: dict[str, str] = {}
    display_canon: dict[str, str] = {}
    display_aliases: dict[str, tuple[str, ...]] = {}
    for raw_canonical, raw_aliases in raw_mapping.items():
        if not isinstance(raw_canonical, str):
            raise ValueError("invalid LLDP alias authority: canonical name must be a string")
        canonical = normalize_lldp_identity(raw_canonical)
        if not canonical:
            raise ValueError("invalid LLDP alias authority: canonical name must not be empty")
        if not isinstance(raw_aliases, list) or not raw_aliases:
            raise ValueError("invalid LLDP alias authority: aliases must be a non-empty list")
        normalized_aliases: list[str] = []
        raw_alias_list: list[str] = []
        for raw_alias in raw_aliases:
            if not isinstance(raw_alias, str):
                raise ValueError("invalid LLDP alias authority: alias must be a string")
            alias = normalize_lldp_identity(raw_alias)
            if not alias:
                raise ValueError("invalid LLDP alias authority: alias must not be empty")
            normalized_aliases.append(alias)
            raw_alias_list.append(raw_alias.strip())
        for identity in (canonical, *normalized_aliases):
            if identity in owners:
                raise ValueError(
                    "invalid LLDP alias authority: normalized identity collision "
                    f"for {identity!r}"
                )
            owners[identity] = canonical
        canon_to_aliases[canonical] = frozenset(normalized_aliases)
        for norm_a in normalized_aliases:
            alias_to_canon[norm_a] = canonical
        display_canon[canonical] = raw_canonical.strip()
        display_aliases[canonical] = tuple(raw_alias_list)

    digest = hashlib.sha256(raw_bytes).hexdigest()
    return DeviceAliasSnapshot(
        path=source_path,
        state="loaded" if canon_to_aliases else "empty",
        sha256=digest,
        manual_sha256=digest,
        canonical_to_aliases=MappingProxyType(canon_to_aliases),
        alias_to_canonical=MappingProxyType(alias_to_canon),
        display_canonical=MappingProxyType(display_canon),
        display_aliases=MappingProxyType(display_aliases),
        auto_entries=MappingProxyType({}),
        diagnostics=(),
    )


def load_alias_snapshot(
    path: Path,
    *,
    allow_missing_csv: bool = True,
    known_canonicals: Iterable[str] | None = None,
    from_worker_context: bool = False,
) -> DeviceAliasSnapshot:
    """Load unified `04-device-aliases.csv` or legacy `.json` alias file into `DeviceAliasSnapshot`."""
    file_path = Path(path)
    suffix = file_path.suffix.casefold()
    if suffix == ".csv":
        try:
            return read_device_aliases(
                file_path,
                allow_missing=allow_missing_csv,
                known_canonicals=known_canonicals,
            )
        except (OSError, ValueError) as exc:
            raise ValueError(f"invalid LLDP alias authority: {exc}") from exc

    if from_worker_context and suffix == ".json":
        raw = _read_alias_authority(file_path, allow_empty=True)
        stripped = raw.lstrip(b"\xef\xbb\xbf").lstrip()
        if not stripped or stripped.startswith(b"#") or stripped[:20].lower().startswith(b"p2p device name"):
            try:
                return parse_device_aliases_bytes(
                    raw,
                    source_path=file_path,
                    known_canonicals=known_canonicals,
                )
            except ValueError as exc:
                raise ValueError(f"invalid LLDP alias authority: {exc}") from exc
        return _parse_legacy_json_alias_bytes(raw, source_path=file_path)

    if suffix == ".json":
        raw = _read_alias_authority(file_path, allow_empty=False)
        return _parse_legacy_json_alias_bytes(raw, source_path=file_path)

    raise ValueError(
        f"invalid LLDP alias authority: unsupported extension for {file_path} (expected .csv or .json)"
    )


def load_device_aliases(path: Path) -> dict[str, frozenset[str]]:
    """Load canonical-to-alias mappings from `04-device-aliases.csv` or schema-1 `.json`."""
    snapshot = load_alias_snapshot(Path(path), allow_missing_csv=True)
    return dict(snapshot.canonical_to_aliases)


def _extract_active_p2p_alias_norms(
    links: Sequence[ExpectedLink],
    alias_snapshot: DeviceAliasSnapshot | None,
    project_dir: Path | None = None,
) -> frozenset[str]:
    """Collect normalized alias tokens actually referenced in current DOT/intra-rack links or `p2p.xlsx`."""
    if alias_snapshot is None or not alias_snapshot.alias_to_canonical:
        return frozenset()
    known_aliases = set(alias_snapshot.alias_to_canonical.keys())
    found: set[str] = set()
    for lk in links:
        for ep in (lk.left, lk.right):
            tok = normalize_alias_token(ep.device)
            if tok in known_aliases:
                found.add(tok)
    if project_dir is not None:
        p2p_file = project_dir / "p2p.xlsx"
        if p2p_file.is_file():
            try:
                with zipfile.ZipFile(p2p_file, "r") as zf:
                    if "xl/sharedStrings.xml" in zf.namelist():
                        info = zf.getinfo("xl/sharedStrings.xml")
                        if info.file_size <= 32 * 1024 * 1024:
                            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                            for el in ss_root.iter("{http://schemas.openxmlformats.org/spreadsheetml/2006/main}t"):
                                if el.text:
                                    tok = normalize_alias_token(el.text)
                                    if tok in known_aliases:
                                        found.add(tok)
            except Exception:
                pass
    return frozenset(found)


def _resolve_canon_key_for_display_aliases(
    peer_device: str,
    alias_snapshot: DeviceAliasSnapshot,
) -> str:
    norm_peer = normalize_alias_token(peer_device)
    if not norm_peer:
        return ""
    if norm_peer in alias_snapshot.display_aliases:
        return norm_peer
    if norm_peer in alias_snapshot.alias_to_canonical:
        return alias_snapshot.alias_to_canonical[norm_peer]
    short_peer = norm_peer.split(".", 1)[0]
    if "." in norm_peer:
        if short_peer in alias_snapshot.display_aliases:
            return short_peer
        if short_peer in alias_snapshot.alias_to_canonical:
            return alias_snapshot.alias_to_canonical[short_peer]
    else:
        short_hits = [k for k in alias_snapshot.display_aliases if k.split(".", 1)[0] == short_peer]
        if len(short_hits) == 1:
            return short_hits[0]
    return norm_peer


def format_expected_peer_aliases(
    peer_device: str,
    alias_snapshot: DeviceAliasSnapshot | None,
    *,
    active_p2p_names: Iterable[str] | None = None,
) -> str:
    """Return comma-joined raw `Alias` spellings for `Expected Device B` (`manual* > p2p/active > other > auto*`)."""
    if alias_snapshot is None:
        return ""
    norm_peer = normalize_alias_token(peer_device)
    if not norm_peer:
        return ""
    canon_key = _resolve_canon_key_for_display_aliases(peer_device, alias_snapshot)
    raw_aliases = list(alias_snapshot.display_aliases.get(canon_key, ()))
    if not raw_aliases:
        return ""

    active_norms: set[str] = set()
    if norm_peer != canon_key:
        active_norms.add(norm_peer)
    if active_p2p_names is not None:
        for item in active_p2p_names:
            tok = normalize_alias_token(str(item or ""))
            if tok and tok != canon_key:
                active_norms.add(tok)

    if alias_snapshot.has_source_column:
        src_by_norm_alias: dict[str, str] = {}
        for src_name, entries in alias_snapshot.by_source.items():
            for raw_p2p, raw_alias, _raw_gen in entries:
                if normalize_alias_token(raw_p2p) == canon_key:
                    na = normalize_alias_token(raw_alias)
                    if na:
                        src_by_norm_alias.setdefault(na, src_name)
        ordered = sorted(
            raw_aliases,
            key=lambda ra: (
                alias_source_tier(src_by_norm_alias.get(normalize_alias_token(ra), "")),
                0 if normalize_alias_token(ra) in active_norms else 1,
                0 if src_by_norm_alias.get(normalize_alias_token(ra), "") == "p2p" else 1,
                src_by_norm_alias.get(normalize_alias_token(ra), ""),
                normalize_alias_token(ra),
            ),
        )
        return ", ".join(ordered)

    if not active_norms:
        return ", ".join(raw_aliases)

    auto_set = alias_snapshot.auto_entries.get(canon_key, frozenset())
    indexed = sorted(
        enumerate(raw_aliases),
        key=lambda pair: (
            3 if normalize_alias_token(pair[1]) in auto_set else 1,
            0 if normalize_alias_token(pair[1]) in active_norms else 1,
            pair[0],
        ),
    )
    return ", ".join(ra for _, ra in indexed)


def _load_location_payload(
    location_path: Path,
    *,
    expected_p2p_sha256: str | None = None,
) -> dict[str, object]:
    """Validate and load `<p2p_stem>-location.json` via `ztp.tools.p2p_standardize` (with stdlib JSON fallback)."""
    try:
        from ztp.tools.p2p_standardize import read_location_json
    except ImportError:
        try:
            doc = json.loads(location_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(f"invalid location JSON {location_path}: {exc}") from exc
        if not isinstance(doc, dict) or doc.get("schema") != "p2p-device-locations-v1":
            raise ValueError(f"unsupported location JSON schema in {location_path}")
        src_p2p = doc.get("source_p2p")
        if expected_p2p_sha256 and isinstance(src_p2p, dict) and src_p2p.get("sha256") != expected_p2p_sha256:
            raise ValueError("location JSON source_p2p sha256 mismatch")
        return doc
    return read_location_json(
        location_path,
        expected_p2p_sha256=expected_p2p_sha256,
        allow_missing=False,
    )


def resolve_eth_device_location(
    location_payload: Mapping[str, object] | None,
    device_name: str,
    alias_snapshot: DeviceAliasSnapshot | None = None,
) -> str:
    """Resolve Ethernet source device `SU/POD` location, defaulting to `'Core'`."""
    if location_payload is None:
        return "Core"
    try:
        from ztp.tools.p2p_standardize import lookup_device_location
    except ImportError:
        scoped = location_payload.get("scoped_locations")
        locs = location_payload.get("locations")
        raw = str(device_name or "").strip()
        for cand in (raw.casefold(), raw.split(".", 1)[0].casefold()):
            if not cand:
                continue
            if isinstance(scoped, Mapping) and f"eth:{cand}" in scoped and scoped[f"eth:{cand}"]:
                return str(scoped[f"eth:{cand}"])
            if isinstance(locs, Mapping) and cand in locs and locs[cand]:
                return str(locs[cand])
        return "Core"

    return lookup_device_location(
        location_payload,
        device_name,
        network="eth",
        aliases=alias_snapshot,
    )


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def command_sections(text: str) -> list[tuple[str, str]]:
    matches = list(COMMAND_RE.finditer(text))
    sections: list[tuple[str, str]] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        sections.append((match.group(1).strip(), text[match.end():end]))
    return sections


def command_output(text: str, command: str) -> str:
    for cmd_name, body in command_sections(text):
        if cmd_name == command:
            return body
    raise ValueError(f"command section not found: {command}")


def _normalize_col_header(raw: str) -> str:
    norm = " ".join(raw.strip().casefold().replace("_", " ").replace("-", " ").split())
    if norm == "lldp remote host":
        return "remote host"
    if norm == "lldp remote port":
        return "remote port"
    return norm


def parse_interface_table(text: str) -> dict[str, InterfaceState]:
    section = command_output(text, "nv show interface")
    lines = section.splitlines()
    header_index = next(
        (
            i for i, line in enumerate(lines)
            if "interface" in line.casefold()
            and "admin" in line.casefold()
            and "oper" in line.casefold()
            and i + 1 < len(lines)
            and re.search(r"-{3,}", lines[i + 1])
        ),
        None,
    )
    if header_index is None or header_index + 1 >= len(lines):
        raise ValueError("nv show interface table header not found")
    header_line = lines[header_index]
    separator = lines[header_index + 1]
    spans = list(re.finditer(r"-+", separator))
    if len(spans) < 5:
        raise ValueError("nv show interface table has an unsupported column layout")
    starts = [span.start() for span in spans]

    def column(line: str, index: int | None) -> str:
        if index is None:
            return ""
        end = starts[index + 1] if index + 1 < len(starts) else len(line)
        return line[starts[index]:end].strip() if starts[index] < len(line) else ""

    col_map: dict[str, int] = {}
    for idx in range(len(starts)):
        col_name = _normalize_col_header(column(header_line, idx))
        if col_name and col_name not in col_map:
            col_map[col_name] = idx

    required_cols = ("interface", "admin status", "oper status", "remote host", "remote port")
    missing_cols = [c for c in required_cols if c not in col_map]
    if missing_cols:
        raise ValueError(
            "nv show interface table missing required column(s): " + ", ".join(missing_cols)
        )

    idx_iface = col_map["interface"]
    idx_admin = col_map["admin status"]
    idx_oper = col_map["oper status"]
    idx_speed = col_map.get("speed")
    idx_type = col_map.get("type")
    idx_rhost = col_map["remote host"]
    idx_rport = col_map["remote port"]

    states: dict[str, InterfaceState] = {}
    for line in lines[header_index + 2:]:
        if line.startswith("#"):
            break
        name = column(line, idx_iface)
        if not name:
            continue
        # Link validation intentionally covers only physical Ethernet-facing
        # interfaces.  Ignore bonds, VLANs, VRFs, bridges, loopbacks and mgmt.
        if not normalize_interface(name).startswith(("eth", "swp")):
            continue
        state = InterfaceState(
            name=name,
            admin=column(line, idx_admin),
            oper=column(line, idx_oper),
            speed=column(line, idx_speed),
            kind=column(line, idx_type),
            remote_host=column(line, idx_rhost),
            remote_port=column(line, idx_rport),
        )
        states[normalize_interface(name)] = state
    if not states:
        raise ValueError("nv show interface table contains no interface rows")
    return states


def _valid_unicast_mac(raw: object) -> str:
    text = str(raw or "").strip()
    if not text or text.casefold() in MAC_NA_WORDS:
        return ""
    try:
        norm = normalize_mac(text)
    except ValueError:
        return ""
    if not norm or norm in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
        return ""
    first_octet = int(norm[:2], 16)
    if first_octet & 1:
        return ""
    return norm


def _mac_to_int(mac: str) -> int:
    return int(mac.replace(":", ""), 16)


def _is_ignored_fdb_ifname(ifname: str) -> bool:
    cf = str(ifname or "").strip().casefold()
    if not cf:
        return True
    if cf in {"lo", "eth0", "eth1", "mgmt", "br_default"}:
        return True
    return cf.startswith(("vxlan", "peerlink", "br", "vlan", "eth", "lo", "dummy", "docker"))


def _ip_link_blocks(link_table: str) -> dict[str, list[str]]:
    """Split `ip -d link show` output into blocks keyed by interface name (shared with `initial-setup.py`)."""
    blocks: dict[str, list[str]] = {}
    current: str | None = None
    header = re.compile(r"^\s*\d+:\s+([^:@\s]+)(?:@[^:\s]+)?:\s+(.*)$")
    for raw_line in link_table.splitlines():
        match = header.match(raw_line)
        if match:
            current = match.group(1).strip()
            blocks.setdefault(current, []).append(raw_line)
        elif current is not None:
            blocks[current].append(raw_line)
    return blocks


def _parse_ip_link_text_into_l2(body: str, l2: SwitchL2State) -> None:
    blocks = _ip_link_blocks(body)
    bond_masters: dict[str, str] = {}
    for if_name, blk in blocks.items():
        details = "\n".join(blk)
        m_bond = re.search(r"(?m)^\s*bond\s+mode\s+(\S+)", details)
        if m_bond:
            b_norm = normalize_interface(if_name)
            bond_masters[b_norm] = m_bond.group(1).strip().casefold()
            l2.bond_modes[b_norm] = bond_masters[b_norm]
            l2.bond_display.setdefault(b_norm, if_name)

    for if_name, blk in blocks.items():
        if not blk:
            continue
        p_norm = normalize_interface(if_name)
        if not p_norm.startswith("swp"):
            continue
        m_master = re.search(r"(?:^|\s)master\s+(\S+)", blk[0])
        if not m_master:
            continue
        master_raw = m_master.group(1).split("@", 1)[0].strip()
        master_norm = normalize_interface(master_raw)
        if master_norm in bond_masters:
            l2.port_to_bond[p_norm] = master_norm
            l2.bond_display.setdefault(master_norm, master_raw)
            slaves = l2.bond_to_slaves.setdefault(master_norm, [])
            if p_norm not in slaves:
                slaves.append(p_norm)


def _strip_info_section_framing(body: str) -> str:
    """Strip `sw-info.sh` `#####...` banners and trailing `# Collect complete` markers around command output."""
    lines = body.splitlines()
    while lines and (not lines[0].strip() or re.fullmatch(r"#{3,}|={3,}", lines[0].strip())):
        lines.pop(0)
    while lines and (
        not lines[-1].strip()
        or re.fullmatch(r"#{3,}|={3,}", lines[-1].strip())
        or lines[-1].strip().startswith("# Collect complete")
    ):
        lines.pop()
    return "\n".join(lines).strip()


def _parse_ip_link_json_into_l2(body: str, l2: SwitchL2State) -> None:
    cleaned = _strip_info_section_framing(body)
    if not cleaned:
        return
    try:
        items = json.loads(cleaned)
    except json.JSONDecodeError:
        return
    if not isinstance(items, list):
        return
    bond_masters: set[str] = set()
    for obj in items:
        if not isinstance(obj, dict):
            continue
        ifname = str(obj.get("ifname") or "").strip()
        if not ifname:
            continue
        linkinfo = obj.get("linkinfo")
        if isinstance(linkinfo, dict) and str(linkinfo.get("info_kind") or "").casefold() == "bond":
            b_norm = normalize_interface(ifname)
            bond_masters.add(b_norm)
            info_data = linkinfo.get("info_data")
            mode = str(info_data.get("mode") or "") if isinstance(info_data, dict) else ""
            if mode:
                l2.bond_modes[b_norm] = mode.strip().casefold()
            l2.bond_display.setdefault(b_norm, ifname)

    for obj in items:
        if not isinstance(obj, dict):
            continue
        ifname = str(obj.get("ifname") or "").strip()
        p_norm = normalize_interface(ifname)
        if not p_norm.startswith("swp"):
            continue
        master_raw = str(obj.get("master") or "").split("@", 1)[0].strip()
        master_norm = normalize_interface(master_raw)
        if master_norm and (master_norm in bond_masters or master_norm in l2.bond_modes or master_norm.startswith("bond")):
            l2.port_to_bond[p_norm] = master_norm
            l2.bond_display.setdefault(master_norm, master_raw)
            slaves = l2.bond_to_slaves.setdefault(master_norm, [])
            if p_norm not in slaves:
                slaves.append(p_norm)


def _parse_single_bonding_doc(bond_name: str, text: str, l2: SwitchL2State) -> None:
    b_norm = normalize_interface(bond_name)
    if not b_norm:
        return
    l2.bond_display.setdefault(b_norm, bond_name.strip())
    info = l2.bonding_proc.setdefault(b_norm, BondProcInfo(name=bond_name.strip()))
    cur_slave: BondSlaveDetail | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.casefold()
        if low.startswith("slave interface:"):
            s_name = line.split(":", 1)[1].strip()
            s_norm = normalize_interface(s_name)
            cur_slave = info.slaves.setdefault(s_norm, BondSlaveDetail(name=s_name))
            l2.port_to_bond.setdefault(s_norm, b_norm)
            slaves = l2.bond_to_slaves.setdefault(b_norm, [])
            if s_norm not in slaves:
                slaves.append(s_norm)
            continue

        if cur_slave is None:
            if low.startswith("bonding mode:"):
                mode_val = line.split(":", 1)[1].strip()
                info.mode_raw = mode_val
                if "802.3ad" in mode_val.casefold() or "dynamic link aggregation" in mode_val.casefold():
                    info.is_lacp = True
                    l2.bond_modes.setdefault(b_norm, "802.3ad")
                else:
                    l2.bond_modes.setdefault(b_norm, mode_val.casefold())
            elif low.startswith("aggregator id:"):
                info.active_aggregator_id = line.split(":", 1)[1].strip()
            elif low.startswith(("partner mac address:", "system mac address:")):
                mac_val = _valid_unicast_mac(line.split(":", 1)[1])
                if mac_val:
                    info.active_partner_mac = mac_val
        else:
            if low.startswith("mii status:"):
                cur_slave.mii_status = line.split(":", 1)[1].strip().casefold()
            elif low.startswith("aggregator id:"):
                cur_slave.aggregator_id = line.split(":", 1)[1].strip()
            elif low.startswith(("partner mac address:", "system mac address:")):
                mac_val = _valid_unicast_mac(line.split(":", 1)[1])
                if mac_val:
                    cur_slave.partner_mac = mac_val


def _parse_bonding_proc_section(cmd_name: str, body: str, l2: SwitchL2State) -> None:
    banner_re = re.compile(
        r"^(?:==>\s*|---\s*|#\s*File:\s*)(?:/proc/net/bonding/)?([A-Za-z0-9_.-]+?)(?:\s*<==|\s*---)?\s*$",
        re.MULTILINE,
    )
    matches = list(banner_re.finditer(body))
    if matches:
        for idx, m in enumerate(matches):
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
            _parse_single_bonding_doc(m.group(1), body[m.end():end], l2)
        return
    m_cmd = re.search(r"/proc/net/bonding/([A-Za-z0-9_.-]+)", cmd_name)
    if m_cmd and "*" not in m_cmd.group(1):
        _parse_single_bonding_doc(m_cmd.group(1), body, l2)


def _add_fdb_record(l2: SwitchL2State, rec: FdbRecord) -> None:
    if _is_ignored_fdb_ifname(rec.ifname) or not rec.mac:
        return
    bucket = l2.fdb_by_ifname.setdefault(normalize_interface(rec.ifname), [])
    if any(existing.mac == rec.mac and existing.extern_learn == rec.extern_learn for existing in bucket):
        return
    bucket.append(rec)


def _parse_fdb_into_l2(body: str, l2: SwitchL2State) -> None:
    stripped = _strip_info_section_framing(body)
    if not stripped:
        return
    if stripped.startswith("["):
        try:
            entries = json.loads(stripped)
        except json.JSONDecodeError:
            entries = None
        if isinstance(entries, list):
            for obj in entries:
                if not isinstance(obj, dict):
                    continue
                if any(obj.get(rk) for rk in ("dst", "vni", "nhid", "remote_vtep", "remote-vtep")):
                    continue
                state = str(obj.get("state") or "").strip().casefold()
                flags_raw = obj.get("flags")
                flags = {str(f).strip().casefold() for f in flags_raw} if isinstance(flags_raw, list) else set()
                if state in {"permanent", "static", "local"}:
                    continue
                if flags & {"permanent", "static", "self", "local"}:
                    continue
                if obj.get("self") or obj.get("local") or obj.get("permanent"):
                    continue
                mac = _valid_unicast_mac(obj.get("mac"))
                ifname = str(obj.get("ifname") or obj.get("dev") or "").strip()
                if not mac or not ifname:
                    continue
                vlan_val = str(obj.get("vlan") or "").strip()
                master_val = str(obj.get("master") or "").strip()
                _add_fdb_record(
                    l2,
                    FdbRecord(
                        mac=mac,
                        ifname=ifname,
                        vlan=vlan_val,
                        master=master_val,
                        extern_learn=("extern_learn" in flags or bool(obj.get("extern_learn"))),
                    ),
                )
            return

    for line in stripped.splitlines():
        fields = line.split()
        if len(fields) < 3 or "dev" not in fields:
            continue
        flags_cf = {tok.casefold() for tok in fields}
        if flags_cf & {"permanent", "static", "self", "local", "dst", "vni"}:
            continue
        try:
            dev_idx = fields.index("dev")
            ifname = fields[dev_idx + 1]
        except IndexError:
            continue
        mac_match = _MAC_TOKEN_RE.search(line)
        mac = _valid_unicast_mac(mac_match.group(0) if mac_match else fields[0])
        if not mac:
            continue
        vlan_val = ""
        if "vlan" in fields:
            try:
                vlan_val = fields[fields.index("vlan") + 1]
            except IndexError:
                vlan_val = ""
        master_val = ""
        if "master" in fields:
            try:
                master_val = fields[fields.index("master") + 1]
            except IndexError:
                master_val = ""
        _add_fdb_record(
            l2,
            FdbRecord(
                mac=mac,
                ifname=ifname,
                vlan=vlan_val,
                master=master_val,
                extern_learn=("extern_learn" in flags_cf),
            ),
        )


def _parse_nvue_mac_table_into_l2(body: str, l2: SwitchL2State) -> None:
    """Parse `nv show bridge domain <dom> mac-table -o json...` local dynamic `swp*` MACs into `l2`."""
    cleaned = _strip_info_section_framing(body)
    if not cleaned or cleaned[0] not in "{[":
        return
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        return

    def _inspect_entry(raw_mac: Any, entry: Mapping[str, Any], inherited_vlan: Any = None) -> None:
        if any(
            entry.get(rk)
            for rk in (
                "dst", "vni", "nhid", "remote-vtep", "remote_vtep",
                "vtep", "remote-ip", "remote_ip", "extern-learn", "extern_learn",
            )
        ):
            return
        etype = str(entry.get("entry-type") or entry.get("type") or entry.get("state") or "").strip().casefold()
        if etype in _NON_DYNAMIC_FDB_TYPES:
            return
        rf = entry.get("flags")
        if isinstance(rf, Mapping) and ({str(k).casefold() for k, fv in rf.items() if fv is not False} & _NON_DYNAMIC_FDB_TYPES):
            return
        if isinstance(rf, list) and ({str(x).strip().casefold() for x in rf} & _NON_DYNAMIC_FDB_TYPES):
            return
        if entry.get("self") or entry.get("local") or entry.get("permanent") or entry.get("static"):
            return

        if_field = entry.get("interface")
        if isinstance(if_field, Mapping):
            if len(if_field) != 1:
                return
            raw_port = next(iter(if_field.keys()))
        else:
            raw_port = if_field or entry.get("port") or entry.get("ifname") or entry.get("dev")
        port_str = str(raw_port or "").strip()
        if not port_str:
            return
        p_norm = normalize_interface(port_str)
        if p_norm.startswith("bond"):
            slaves = l2.bond_to_slaves.get(p_norm, [])
            if len(slaves) == 1 and slaves[0].startswith("swp"):
                port_str = slaves[0]
                p_norm = slaves[0]
        if not p_norm.startswith("swp") and not p_norm.startswith("bond"):
            return

        vlan_field = entry.get("vlan")
        if isinstance(vlan_field, Mapping) and len(vlan_field) == 1:
            vlan_val = str(next(iter(vlan_field.keys())))
        else:
            vlan_val = str(vlan_field if vlan_field is not None else (inherited_vlan or "")).strip()

        mac = _valid_unicast_mac(raw_mac)
        if not mac:
            return
        _add_fdb_record(
            l2,
            FdbRecord(
                mac=mac,
                ifname=port_str,
                vlan=vlan_val,
                master="br_default",
                extern_learn=False,
            ),
        )

    def _walk(node: Any, inherited_vlan: Any = None) -> None:
        if isinstance(node, list):
            for item in node:
                if isinstance(item, Mapping):
                    _inspect_entry(item.get("mac") or item.get("address"), item, inherited_vlan)
        elif isinstance(node, Mapping):
            for key, val in node.items():
                mac_key = _valid_unicast_mac(key)
                if mac_key and isinstance(val, Mapping):
                    _inspect_entry(mac_key, val, inherited_vlan)
                elif str(key) in {"mac-table", "mac", "entries", "vlan", "domain", "br_default"} and isinstance(val, (Mapping, list)):
                    _walk(val, inherited_vlan)
                elif re.fullmatch(r"\d+", str(key)) and isinstance(val, (Mapping, list)):
                    _walk(val, str(key))
                elif isinstance(val, Mapping) and ("mac-table" in val or "mac" in val or "entries" in val):
                    _walk(val, inherited_vlan)

    _walk(parsed)


def _parse_lldp_json_into_l2(body: str, l2: SwitchL2State) -> None:
    """Best-effort parse of `lldpcli -f json` / `nv show lldp -o json`, tolerating permission denied or empty output."""
    cleaned = _strip_info_section_framing(body)
    if not cleaned or not cleaned.startswith("{"):
        return
    try:
        doc = json.loads(cleaned)
    except json.JSONDecodeError:
        return
    if not isinstance(doc, Mapping):
        return
    root = doc.get("lldp") if isinstance(doc.get("lldp"), Mapping) else doc
    ifaces = root.get("interface") if isinstance(root, Mapping) and "interface" in root else root
    pairs: list[tuple[str, Any]] = []
    if isinstance(ifaces, list):
        for elem in ifaces:
            if isinstance(elem, Mapping):
                pairs.extend((str(k), v) for k, v in elem.items())
    elif isinstance(ifaces, Mapping):
        pairs.extend((str(k), v) for k, v in ifaces.items())

    for raw_if, raw_val in pairs:
        p_norm = normalize_interface(raw_if)
        if not p_norm.startswith(("swp", "eth")):
            continue
        neighbors: list[Mapping[str, Any]] = []
        if isinstance(raw_val, list):
            neighbors.extend(x for x in raw_val if isinstance(x, Mapping))
        elif isinstance(raw_val, Mapping):
            nm = raw_val.get("neighbor") or raw_val.get("neighbors")
            if isinstance(nm, Mapping):
                neighbors.extend(v for v in nm.values() if isinstance(v, Mapping))
            elif isinstance(nm, list):
                neighbors.extend(v for v in nm if isinstance(v, Mapping))
            else:
                neighbors.append(raw_val)
        if neighbors:
            l2.lldp_neighbor_counts[p_norm] = max(l2.lldp_neighbor_counts.get(p_norm, 0), len(neighbors))
        for nb in neighbors:
            pb = nb.get("port")
            if isinstance(pb, Mapping):
                pid = pb.get("id")
                pid_val = pid.get("value") if isinstance(pid, Mapping) else pid
                if m := _valid_unicast_mac(pid_val):
                    l2.lldp_port_macs.setdefault(p_norm, set()).add(m)
            for alt_k in ("remote_port_id", "remote-port-id", "remote_port", "remote-port"):
                if m := _valid_unicast_mac(nb.get(alt_k)):
                    l2.lldp_port_macs.setdefault(p_norm, set()).add(m)


def _parse_neigh_into_l2(body: str, l2: SwitchL2State) -> None:
    stripped = _strip_info_section_framing(body)
    if not stripped:
        return
    bad_states = {"failed", "incomplete", "none", "noarp"}
    if stripped.startswith("["):
        try:
            items = json.loads(stripped)
        except json.JSONDecodeError:
            items = None
        if isinstance(items, list):
            for obj in items:
                if not isinstance(obj, dict):
                    continue
                st_raw = obj.get("state")
                states = (
                    {str(x).casefold() for x in st_raw}
                    if isinstance(st_raw, list)
                    else {str(st_raw or "").casefold()}
                )
                if states & bad_states:
                    continue
                dst = str(obj.get("dst") or "").strip()
                mac = _valid_unicast_mac(obj.get("lladdr"))
                if not dst or not mac:
                    continue
                try:
                    norm_ip = str(ipaddress.ip_address(dst))
                except ValueError:
                    continue
                vrf = str(obj.get("vrf") or obj.get("master") or obj.get("dev") or "default").strip().casefold()
                l2.arp_ip_to_macs.setdefault(norm_ip, set()).add(mac)
                l2.arp_vrf_ip_to_macs.setdefault((vrf, norm_ip), set()).add(mac)
            return

    for line in stripped.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        if fields[-1].casefold() in bad_states:
            continue
        if "lladdr" not in fields:
            continue
        try:
            norm_ip = str(ipaddress.ip_address(fields[0]))
            mac = _valid_unicast_mac(fields[fields.index("lladdr") + 1])
        except (ValueError, IndexError):
            continue
        if not mac:
            continue
        vrf = "default"
        for marker in ("vrf", "master", "dev"):
            if marker in fields:
                try:
                    vrf = fields[fields.index(marker) + 1].casefold()
                    break
                except IndexError:
                    pass
        l2.arp_ip_to_macs.setdefault(norm_ip, set()).add(mac)
        l2.arp_vrf_ip_to_macs.setdefault((vrf, norm_ip), set()).add(mac)


def parse_switch_l2_state(text: str) -> SwitchL2State:
    l2 = SwitchL2State()
    nvue_mac_sections: list[str] = []
    for cmd_name, body in command_sections(text):
        cf = cmd_name.casefold()
        if "ip" in cf and "link" in cf and "eth0" not in cf:
            if "-j" in cf:
                _parse_ip_link_json_into_l2(body, l2)
            else:
                _parse_ip_link_text_into_l2(body, l2)
        elif "/proc/net/bonding" in cf or "Bonding Mode:" in body:
            _parse_bonding_proc_section(cmd_name, body, l2)
        elif "bridge" in cf and "fdb" in cf:
            _parse_fdb_into_l2(body, l2)
        elif "bridge" in cf and "domain" in cf and "mac-table" in cf:
            nvue_mac_sections.append(body)
        elif ("lldpcli" in cf and "json" in cf) or ("nv show" in cf and "lldp" in cf and "json" in cf):
            _parse_lldp_json_into_l2(body, l2)
        elif ("ip" in cf and "neigh" in cf) or cf.startswith("arp"):
            _parse_neigh_into_l2(body, l2)
    for mac_body in nvue_mac_sections:
        _parse_nvue_mac_table_into_l2(mac_body, l2)
    return l2


def _parse_done_sidecar(archive_path: Path) -> dict[str, str] | None:
    stem = re.sub(r"\.(?:tar\.gz|tgz)$", "", archive_path.name, flags=re.IGNORECASE)
    for candidate in (
        archive_path.with_name(f"{stem}.done"),
        archive_path.with_name(f"{archive_path.name}.done"),
    ):
        try:
            st = candidate.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1024 * 1024:
            return {"_invalid_done": f"unsafe .done sidecar: {candidate}"}
        text = candidate.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            return {"_invalid_done": f"empty .done sidecar: {candidate}"}
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                return {"_invalid_done": f"malformed JSON in {candidate}: {exc}"}
            if not isinstance(parsed, dict):
                return {"_invalid_done": f"non-object JSON in {candidate}"}
            return {str(k): str(v) for k, v in parsed.items() if v is not None}
        fields: dict[str, str] = {}
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if "=" not in stripped:
                return {"_invalid_done": f"malformed line in {candidate}: {stripped!r}"}
            k, v = stripped.split("=", 1)
            fields[k.strip()] = v.strip()
        return fields
    return None


def inspect_archive_qualification(
    path: Path,
    *,
    expected_environment: str | None = None,
    project_dir: Path | None = None,
    require_collection_json: bool = False,
) -> tuple[bool, str, dict[str, object] | None]:
    """Verify `.done` sidecar, archive integrity, and internal `collection.json` attribution."""
    if not path.is_file() or path.is_symlink():
        return (False, "not a regular file", None)
    if path.name.startswith((".", "._")) or path.name.casefold().endswith(".part"):
        return (False, "hidden or incomplete .part file", None)
    if DAILY_ROLLUP_ARCHIVE_RE.match(path.name):
        return (False, "daily rollup archive without collection minute", None)

    expected_proj_resolved = str(project_dir.resolve()) if project_dir is not None else None
    expected_proj_name = project_dir.name if project_dir is not None else None
    expected_proj_key = (
        hashlib.sha256(expected_proj_resolved.encode("utf-8")).hexdigest()
        if expected_proj_resolved is not None
        else None
    )

    done_fields = _parse_done_sidecar(path)
    if done_fields is not None:
        if "_invalid_done" in done_fields:
            return (False, done_fields["_invalid_done"], None)
        done_result = (
            done_fields.get("result")
            or done_fields.get("state")
            or done_fields.get("status")
        )
        if done_result is not None and done_result.strip().casefold() != "ok":
            return (False, f".done status is {done_result!r}", None)
        done_sha = done_fields.get("sha256")
        if done_sha is not None:
            norm_sha = done_sha.strip().casefold()
            if not _SHA256_HEX_RE.fullmatch(norm_sha) or norm_sha != _file_sha256(path):
                return (False, ".done sha256 mismatch", None)
        if expected_proj_key is not None and "project_key" in done_fields:
            if done_fields["project_key"].strip().casefold() != expected_proj_key:
                return (False, ".done project_key mismatch", None)
        if expected_proj_name is not None and "project" in done_fields:
            if done_fields["project"].strip() != expected_proj_name:
                return (False, ".done project mismatch", None)

    try:
        with tarfile.open(path, "r:gz") as archive:
            members = archive.getmembers()
            info_members = [
                m for m in members
                if m.isfile() and m.name.casefold().endswith(".info")
            ]
            if not info_members:
                return (False, "archive contains no .info files", None)

            coll_members = [
                m for m in members
                if m.isfile() and Path(m.name).name == "collection.json"
            ]
            if len(coll_members) > 1:
                return (False, "multiple collection.json members in archive", None)

            if not coll_members:
                if require_collection_json:
                    return (False, "missing collection.json inside archive", None)
                return (True, "ok_legacy", None)

            stream = archive.extractfile(coll_members[0])
            if stream is None:
                return (False, "unreadable collection.json inside archive", None)
            raw_meta = stream.read()
    except (OSError, tarfile.TarError, EOFError) as exc:
        return (False, f"unreadable tar.gz archive: {exc}", None)

    try:
        meta = json.loads(
            raw_meta.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return (False, f"invalid collection.json: {exc}", None)

    if not isinstance(meta, dict):
        return (False, "collection.json root must be an object", None)
    schema_ver = meta.get("schema_version")
    if schema_ver is not None and (isinstance(schema_ver, bool) or schema_ver != 1):
        return (False, f"unsupported collection.json schema_version={schema_ver!r}", None)

    meta_state = meta.get("result") or meta.get("status") or meta.get("state")
    if isinstance(meta_state, str) and meta_state.strip().casefold() in {"failed", "skipped", "error"}:
        return (False, f"collection.json reports {meta_state!r}", None)

    meta_env_raw = meta.get("environment")
    if meta_env_raw is not None:
        if not isinstance(meta_env_raw, str) or meta_env_raw.strip().casefold() not in {"prod", "air"}:
            return (False, f"invalid collection.json environment={meta_env_raw!r}", None)
        meta_env = meta_env_raw.strip().casefold()
        if expected_environment is not None and meta_env != expected_environment.casefold():
            return (
                False,
                f"collection.json environment={meta_env!r} disagrees with expected {expected_environment!r}",
                None,
            )
    elif expected_environment is not None and require_collection_json:
        return (False, "collection.json missing environment", None)

    if expected_proj_key is not None and "project_key" in meta:
        if str(meta["project_key"]).strip().casefold() != expected_proj_key:
            return (False, "collection.json project_key belongs to another project", None)
    if expected_proj_name is not None and "project" in meta:
        if str(meta["project"]).strip() != expected_proj_name:
            return (False, "collection.json project belongs to another project", None)
    if expected_proj_resolved is not None and "project_dir" in meta:
        if str(meta["project_dir"]).strip() != expected_proj_resolved:
            return (False, "collection.json project_dir belongs to another project", None)

    dev_count = meta.get("device_count")
    if dev_count is not None:
        if isinstance(dev_count, bool) or not isinstance(dev_count, int) or dev_count != len(info_members):
            return (
                False,
                f"collection.json device_count={dev_count!r} != {len(info_members)} .info files",
                None,
            )

    return (True, "ok", meta)


def _archive_cache_key(path: Path) -> tuple[str, int, int]:
    st = path.stat()
    return (str(path.resolve()), st.st_mtime_ns, st.st_size)


def archive_snapshots(
    path: Path,
) -> tuple[dict[str, dict[str, InterfaceState]], dict[str, str], list[str]]:
    snapshots: dict[str, dict[str, InterfaceState]] = {}
    display_names: dict[str, str] = {}
    l2_states: dict[str, SwitchL2State] = {}
    warnings: list[str] = []
    with tarfile.open(path, "r:gz") as archive:
        members = sorted(
            (
                member for member in archive.getmembers()
                if member.isfile() and member.name.casefold().endswith(".info")
            ),
            key=lambda member: member.name.casefold(),
        )
        if not members:
            raise ValueError(f"no .info files found in {path}")
        for member in members:
            display_name = Path(member.name).stem
            key = normalize_device(display_name)
            if key in snapshots:
                raise ValueError(f"duplicate switch info for {display_name}")
            stream = archive.extractfile(member)
            if stream is None:
                warnings.append(f"cannot read {member.name}")
                continue
            text = stream.read().decode("utf-8", errors="replace")
            try:
                snapshots[key] = parse_interface_table(text)
                display_names[key] = display_name
                l2_states[key] = parse_switch_l2_state(text)
            except ValueError as exc:
                warnings.append(f"{Path(member.name).name}: {exc}")
    try:
        _ARCHIVE_L2_CACHE[_archive_cache_key(path)] = l2_states
    except OSError:
        pass
    return snapshots, display_names, warnings


def _get_cached_l2_states(path: Path) -> dict[str, SwitchL2State]:
    try:
        return _ARCHIVE_L2_CACHE.get(_archive_cache_key(path), {})
    except OSError:
        return {}


def freeze_evidence_input(source: Path, directory: Path) -> tuple[Path, str]:
    """Copy one held regular input for opt-in evidence-mode analysis.

    The parser subsequently consumes the private copy, not the mutable public
    pathname; the returned hash is calculated while writing that exact copy.
    """
    named = source.lstat()
    if not stat.S_ISREG(named.st_mode) or named.st_nlink != 1:
        raise ValueError(f"evidence input is not one regular file: {source}")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(source, flags)
    try:
        before = os.fstat(descriptor)
        if (named.st_dev, named.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError(f"evidence input identity changed: {source}")
        if before.st_size < 0 or before.st_size > 4 * 1024 * 1024 * 1024:
            raise ValueError(f"evidence input exceeds bounded snapshot: {source}")
        destination = directory / source.name
        digest = hashlib.sha256()
        copied = 0
        with destination.open("xb") as output:
            while True:
                part = os.read(descriptor, 1024 * 1024)
                if not part:
                    break
                output.write(part)
                digest.update(part)
                copied += len(part)
        after = os.fstat(descriptor)
        named_after = source.lstat()
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns,
            item.st_ctime_ns,
        )
        if (
            copied != before.st_size
            or identity(before) != identity(after)
            or identity(after) != identity(named_after)
        ):
            raise ValueError(f"evidence input changed during snapshot: {source}")
        return destination, digest.hexdigest()
    finally:
        os.close(descriptor)


def _archive_timestamp_sort_token(path: Path, meta: Mapping[str, object] | None) -> tuple[int, str]:
    match = ARCHIVE_TIMESTAMP_RE.match(path.name)
    if match is not None:
        return (1, match.group("timestamp").replace("_", "-"))
    if meta is not None and isinstance(meta.get("collected_at"), str):
        try:
            dt = datetime.fromisoformat(str(meta["collected_at"]))
            return (1, dt.astimezone(timezone.utc).strftime("%Y%m%d-%H%M"))
        except ValueError:
            pass
    return (0, "")


def discover_latest_archive(
    directory: Path,
    *,
    environment: str | None = None,
    project_dir: Path | None = None,
    require_collection_json: bool = False,
) -> Path:
    raw_candidates = sorted(
        {
            path
            for pattern in ("*.tar.gz", "*.tgz")
            for path in directory.glob(pattern)
            if path.is_file()
            and not path.is_symlink()
            and not path.name.startswith((".", "._"))
            and not path.name.casefold().endswith(".part")
        },
        key=lambda item: item.name,
    )
    if not raw_candidates:
        raise ValueError(
            f"no tar.gz/tgz archive found in {directory}. Collect Ethernet "
            f"switch data first with `bash {WORKSPACE / 'ethernet' / 'monitor' / 'cron.sh'} "
            "--type eth`, then rerun this command; or specify an existing archive "
            "with --archive"
        )

    qualified_attested: list[tuple[tuple[int, str, int, str], Path]] = []
    qualified_legacy: list[tuple[tuple[int, str, int, str], Path]] = []
    saw_any_collection_json = False
    rejections: list[str] = []

    for candidate in raw_candidates:
        if DAILY_ROLLUP_ARCHIVE_RE.match(candidate.name):
            rejections.append(f"{candidate.name}: daily rollup archive without collection minute")
            continue
        ok, reason, meta = inspect_archive_qualification(
            candidate,
            expected_environment=environment,
            project_dir=project_dir,
            require_collection_json=require_collection_json,
        )
        if meta is not None or "collection.json" in reason:
            saw_any_collection_json = True
        if not ok:
            rejections.append(f"{candidate.name}: {reason}")
            continue
        ts_flag, ts_val = _archive_timestamp_sort_token(candidate, meta)
        sort_key = (ts_flag, ts_val, candidate.stat().st_mtime_ns, candidate.name)
        if meta is not None:
            qualified_attested.append((sort_key, candidate))
        else:
            qualified_legacy.append((sort_key, candidate))

    pool = qualified_attested if (qualified_attested or saw_any_collection_json or require_collection_json) else qualified_legacy
    if not pool:
        detail = "; ".join(rejections[:5]) if rejections else "none qualified"
        raise ValueError(
            f"no qualified Ethernet archive found in {directory} ({detail})"
        )
    return max(pool, key=lambda item: item[0])[1]


def link_archive_input(source: Path, output_dir: Path) -> Path:
    """Create or reuse a relative output-p2p link to an Ethernet archive."""
    source = source.resolve(strict=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    output_dir = output_dir.resolve()
    destination = output_dir / source.name
    relative_target = Path(os.path.relpath(source, start=output_dir))

    if destination.is_symlink():
        try:
            current = destination.resolve(strict=True)
        except OSError as exc:
            raise ValueError(f"broken eth-info link in output directory: {destination}") from exc
        if current != source:
            raise ValueError(
                f"eth-info link points to a different file: {destination} -> {current}; "
                f"expected {source}"
            )
        if destination.readlink().is_absolute():
            temporary = destination.with_name(f".{destination.name}.relative-link.tmp")
            if temporary.exists() or temporary.is_symlink():
                raise ValueError(f"temporary link path already exists: {temporary}")
            temporary.symlink_to(relative_target)
            os.replace(temporary, destination)
            print(f"[RELINKED] {destination} -> {relative_target}")
        return destination

    if destination.exists():
        if destination.resolve() == source:
            return destination
        raise ValueError(
            f"cannot create eth-info link because path already exists: {destination}"
        )

    destination.symlink_to(relative_target)
    print(f"[LINKED] {destination} -> {relative_target}")
    return destination


def discover_dot(directory: Path, *, environment: str | None = None) -> Path:
    suffix = "-air.dot" if environment == "air" else "-lldpq.dot"
    candidates = [path for path in directory.glob(f"*{suffix}") if path.is_file()]
    if not candidates:
        raise ValueError(f"no *{suffix} found in {directory}")
    for input_file in (directory.parent / "p2p.xlsx", CUMULUS_P2P_DIR / "p2p.xlsx"):
        if input_file.is_file():
            expected = directory / f"{input_file.resolve().stem}{suffix}"
            if expected.is_file():
                return expected
    if len(candidates) > 1:
        names = ", ".join(sorted(path.name for path in candidates))
        raise ValueError(f"multiple *{suffix} files found; use --dot: {names}")
    return candidates[0]


def load_port_mapping_rules(path: Path | None) -> dict[str, dict[str, str]]:
    """Parse `02-port-mapping.log` into `{role_casefold: {src_casefold: dst}}`."""
    if path is None or not path.is_file():
        return {}
    sections: dict[str, dict[str, str]] = {}
    current_role: str | None = None
    for raw_line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current_role = stripped[1:-1].strip().casefold()
            sections.setdefault(current_role, {})
            continue
        if current_role is None or "," not in stripped:
            continue
        src, dst = stripped.split(",", 1)
        src_clean, dst_clean = src.strip(), dst.strip()
        if src_clean and dst_clean:
            sections[current_role][src_clean.casefold()] = dst_clean
    return sections


def normalize_host_port(
    port_label: str,
    *,
    role: str = "",
    port_mapping_rules: Mapping[str, Mapping[str, str]] | None = None,
) -> str:
    """Normalize P2P or CSV host port name using role rules + REQ26 defaults (`BMC->rf0`, `ipmi->rf0`, `mgmt->eth0`)."""
    cleaned = str(port_label or "").strip()
    if not cleaned:
        return ""
    folded = cleaned.casefold()
    role_map = (port_mapping_rules or {}).get(str(role or "").strip().casefold(), {})
    if folded in role_map:
        return role_map[folded]
    for pattern_src, pattern_dst in role_map.items():
        if "#" in pattern_src and "#" in pattern_dst:
            prefix, suffix = pattern_src.split("#", 1)
            if folded.startswith(prefix) and folded.endswith(suffix):
                mid_end = len(cleaned) - len(suffix) if suffix else len(cleaned)
                mid = cleaned[len(prefix):mid_end]
                if mid.isdigit():
                    return pattern_dst.replace("#", mid, 1)
    try:
        from tools.project_contract import normalize_host_port_label
        return normalize_host_port_label(cleaned, role_map)
    except ImportError:
        return DEFAULT_HOST_PORT_MAP.get(folded, cleaned)


def _normalize_optional_guid(raw: object) -> tuple[str, bool]:
    """Return `(normalized_guid, is_valid)`; empty/NA returns `('', True)`."""
    text = str(raw or "").strip()
    if text.casefold() in _EMPTY_GUID_WORDS:
        return ("", True)
    if text.casefold().startswith("0x"):
        hex_body = text[2:]
    elif _COLON_GUID_RE.fullmatch(text):
        hex_body = text.replace(":", "")
    else:
        hex_body = text
    if not _HEX16_RE.fullmatch(hex_body):
        return ("", False)
    norm = f"0x{hex_body.lower()}"
    if norm == _ZERO_GUID:
        return ("", False)
    return (norm, True)


def load_host_interfaces_index(
    path: Path | None,
    *,
    inventory_patterns: Mapping[str, list[str]] | None = None,
    inventory_order: Sequence[str] | None = None,
    port_mapping_rules: Mapping[str, Mapping[str, str]] | None = None,
    aliases: Mapping[str, frozenset[str]] | None = None,
    allow_sim_sources: bool = False,
) -> tuple[HostInterfacesIndex, list[str]]:
    """Read optional `04-host-interfaces.csv` (8-col or 9-col with `guid`) tolerating omitted trailing commas and missing file."""
    idx = HostInterfacesIndex()
    warnings: list[str] = []
    if path is None or not os.path.lexists(path):
        return idx, warnings
    if path.is_symlink():
        try:
            resolved = path.resolve(strict=True)
        except OSError:
            return idx, warnings
    else:
        resolved = path
    if not resolved.is_file():
        return idx, warnings

    raw_bytes = resolved.read_bytes()
    idx.present = True
    idx.sha256 = hashlib.sha256(raw_bytes).hexdigest()
    text = raw_bytes.decode("utf-8", errors="replace").lstrip("\ufeff")
    if not text.strip():
        return idx, warnings

    non_comment: list[tuple[int, str]] = [
        (lineno, ln)
        for lineno, ln in enumerate(text.splitlines(), start=1)
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not non_comment:
        return idx, warnings

    hdr_lineno, hdr_raw = non_comment[0]
    hdr_cells = tuple(c.strip().casefold() for c in next(csv.reader([hdr_raw])))
    if hdr_cells == HOST_INTERFACES_HEADERS:
        max_cols = len(HOST_INTERFACES_HEADERS)
        has_guid_col = False
    elif hdr_cells == HOST_INTERFACES_HEADERS_9:
        max_cols = len(HOST_INTERFACES_HEADERS_9)
        has_guid_col = True
    else:
        raise ValueError(
            f"invalid {path.name}:{hdr_lineno} header {list(hdr_cells)!r}; "
            f"expected {list(HOST_INTERFACES_HEADERS)!r} or {list(HOST_INTERFACES_HEADERS_9)!r}"
        )

    pats = dict(inventory_patterns or {})
    ord_list = list(inventory_order or [])

    candidates: list[tuple[int, HostInterfaceEntry]] = []
    for lineno, raw_line in non_comment[1:]:
        cells = [c.strip() for c in next(csv.reader([raw_line]))]
        if not any(cells):
            continue
        if len(cells) > max_cols:
            warnings.append(f"{path.name}:{lineno} [too_many_columns] expected <= {max_cols} columns")
            continue
        padded = cells + [""] * (max_cols - len(cells))
        src = padded[0].casefold()
        host = padded[1]
        sn = padded[2]
        iface = padded[3]
        mac = _valid_unicast_mac(padded[4])
        ip_raw = padded[5]
        bond_master = padded[6]
        ts = padded[7]
        guid_raw = padded[8] if has_guid_col else ""

        if _is_sim_host_source(src):
            if not allow_sim_sources:
                warnings.append(
                    f"{path.name}:{lineno} [sim_source_ignored] skipped simulation source {src!r} "
                    f"(pass --allow-sim-sources or HTTP_ALLOW_SIM_SOURCES=1 to enable)"
                )
                continue
            if not _is_valid_sim_host_source(src) or not host or not iface:
                warnings.append(f"{path.name}:{lineno} [invalid_row] skipped malformed host row")
                continue
        elif not src or not host or not iface:
            warnings.append(f"{path.name}:{lineno} [invalid_row] skipped malformed host row")
            continue

        guid_norm, guid_ok = _normalize_optional_guid(guid_raw)
        if not guid_ok:
            warnings.append(f"{path.name}:{lineno} [invalid_guid] {guid_raw!r}")
            continue

        ip_norm = ""
        if ip_raw and ip_raw.casefold() not in {"0.0.0.0", "::", "::0", "na", "n/a", "none", "-"}:
            try:
                addr = ipaddress.ip_address(ip_raw.split("/", 1)[0].strip())
                if not addr.is_unspecified:
                    ip_norm = str(addr)
            except ValueError:
                warnings.append(f"{path.name}:{lineno} [invalid_ip] {ip_raw!r}")
                continue

        # Safely ignore GUID-only IB HCA rows (e.g. `mlx5_0`) on ETH side without `invalid_row` warning.
        if not mac and not ip_norm:
            continue
        if not mac and not iface.casefold().startswith("bond"):
            continue

        role = resolve_inventory_device_type(host, pats, ord_list) if ord_list else ""
        if ord_list and role in {"", "unknown"} and aliases:
            canon_owner = _get_alias_index(aliases).actual_owner(normalize_lldp_identity(host))
            if canon_owner:
                role = resolve_inventory_device_type(canon_owner, pats, ord_list)
        norm_iface = normalize_interface(
            normalize_host_port(iface, role=role, port_mapping_rules=port_mapping_rules)
        )
        entry = HostInterfaceEntry(
            source=src,
            hostname=host,
            sn=sn,
            interface=iface,
            norm_interface=norm_iface,
            mac=mac,
            ip=ip_norm,
            bond_master=bond_master,
            timestamp=ts,
            guid=guid_norm,
        )
        candidates.append((lineno, entry))

    # Exclude every copy, including the first, from all evidence paths (also IP/ARP).
    conflicts = duplicate_host_mac_warnings(
        (e.source, e.mac, e.hostname, e.interface, line) for line, e in candidates
    )
    warnings.extend(f"{path.name} {msg}" for msg in conflicts.values())
    for _, entry in candidates:
        host, mac, ip_norm = entry.hostname, entry.mac, entry.ip
        norm_h = normalize_lldp_identity(host)
        if (entry.source, mac) in conflicts:
            idx.excluded_interfaces[norm_h, entry.norm_interface] = mac
            idx.excluded_macs.add(mac)
            continue
        idx.entries.append(entry)
        idx.by_host.setdefault(norm_h, []).append(entry)
        idx.by_short_host.setdefault(norm_h.split(".", 1)[0], []).append(entry)
        if mac:
            idx.by_mac.setdefault(mac, []).append(entry)
        if ip_norm:
            idx.by_ip.setdefault(ip_norm, []).append(entry)

    # A unique observation from another source remains usable regardless of row order.
    idx.excluded_macs.difference_update(idx.by_mac)
    if conflicts:
        for entry in idx.entries:
            idx.excluded_interfaces.pop((normalize_lldp_identity(entry.hostname), entry.norm_interface), None)
    return idx, warnings


def _excluded_interface_mac(
    peer: Endpoint, port: str, idx: HostInterfacesIndex | None,
    aliases: Mapping[str, frozenset[str]] | None,
) -> str:
    if idx:
        for (host, iface), mac in idx.excluded_interfaces.items():
            if port == iface and device_names_match(host, peer.device, aliases):
                return mac
    return ""


def _configured_test_host(name: str) -> bool:
    return bool(re.fullmatch(r"test-?\d{3}", normalize_lldp_identity(name).split(".", 1)[0]))


def _is_placeholder_lldp_hostname(remote_host: str) -> bool:
    """True when LLDP `remote_host` is an uninitialized OS/firmware/MAC placeholder."""
    cleaned = str(remote_host or "").strip()
    if not cleaned:
        return False
    folded = cleaned.rstrip(".").casefold()
    if folded in PLACEHOLDER_LLDP_HOSTNAMES:
        return True
    if _BF_FIRMWARE_NODE_RE.fullmatch(cleaned) is not None:
        return True
    if is_mac_shaped_sn(cleaned):
        return True
    return False


def _build_fabric_arp_mac_to_entries(
    host_index: HostInterfacesIndex,
    switch_l2_states: Mapping[str, SwitchL2State],
) -> dict[str, list[HostInterfaceEntry]]:
    """Build unambiguous `mac -> [HostInterfaceEntry]` learned via 2-hop `CSV ip <-> switch ARP`."""
    arp_ip_to_macs: dict[str, set[str]] = {}
    for l2 in switch_l2_states.values():
        for ip_val, macs in l2.arp_ip_to_macs.items():
            arp_ip_to_macs.setdefault(ip_val, set()).update(macs)

    mac_to_entries: dict[str, list[HostInterfaceEntry]] = {}
    for ip_val, entries in host_index.by_ip.items():
        distinct_hosts = {normalize_lldp_identity(e.hostname) for e in entries}
        if len(distinct_hosts) != 1:
            # Ambiguous duplicate IP across multiple hosts (e.g. overlapping VRFs): refuse global guess.
            continue
        learned_macs = arp_ip_to_macs.get(ip_val, set())
        for mac in learned_macs:
            if mac in host_index.excluded_macs:
                continue
            bucket = mac_to_entries.setdefault(mac, [])
            for e in entries:
                if e not in bucket:
                    bucket.append(e)
    return mac_to_entries


def _augment_aliases_with_in_pass_host_bindings(
    links: Sequence[ExpectedLink],
    snapshots: Mapping[str, Mapping[str, InterfaceState]],
    eth_names: set[str],
    base_aliases: Mapping[str, frozenset[str]],
    host_index: HostInterfacesIndex,
    inventory_patterns: Mapping[str, list[str]],
    inventory_order: Sequence[str],
    port_mapping_rules: Mapping[str, Mapping[str, str]],
) -> dict[str, frozenset[str]]:
    """Share host alias across `rf0` BMC / non-LLDP ports once any LLDP port uniquely binds the host."""
    merged: dict[str, set[str]] = {k: set(v) for k, v in base_aliases.items()}
    if not host_index.entries:
        return {k: frozenset(v) for k, v in merged.items()}

    sw_idx = _get_switch_set_index(eth_names, base_aliases)
    host_idx = _get_switch_set_index(host_index.by_host, base_aliases)

    def is_switch(ep: Endpoint) -> bool:
        return sw_idx.contains(ep.device)

    known_p2p_names = {normalize_lldp_identity(ep.device) for lk in links for ep in (lk.left, lk.right)}
    proposed_p2p_to_actual: dict[str, set[str]] = {}
    proposed_actual_to_p2p: dict[str, set[str]] = {}

    for lk in links:
        l_sw, r_sw = is_switch(lk.left), is_switch(lk.right)
        if l_sw == r_sw:
            continue
        sw_ep, host_ep = (lk.left, lk.right) if l_sw else (lk.right, lk.left)
        if host_idx.contains(host_ep.device):
            continue
        snap_key = matching_snapshot_key(snapshots, sw_ep.device, base_aliases)
        if snap_key is None:
            continue
        st = snapshots[snap_key].get(normalize_interface(sw_ep.interface))
        if st is None or st.oper.casefold() != "up" or not st.remote_host or not st.remote_port:
            continue
        if _is_placeholder_lldp_hostname(st.remote_host) or _configured_test_host(st.remote_host):
            continue
        act_host_norm = normalize_lldp_identity(st.remote_host)
        act_short = act_host_norm.split(".", 1)[0]
        matched_csv_host = next(
            (hk for hk in host_index.by_host if hk == act_host_norm or hk == act_short),
            None,
        )
        if matched_csv_host is None or matched_csv_host in known_p2p_names:
            continue
        role = resolve_inventory_device_type(host_ep.device, dict(inventory_patterns), list(inventory_order))
        exp_p = normalize_interface(normalize_host_port(host_ep.interface, role=role, port_mapping_rules=port_mapping_rules))
        act_p = normalize_interface(normalize_host_port(st.remote_port, role=role, port_mapping_rules=port_mapping_rules))
        if exp_p == act_p:
            p2p_norm = normalize_lldp_identity(host_ep.device)
            proposed_p2p_to_actual.setdefault(p2p_norm, set()).add(matched_csv_host)
            proposed_actual_to_p2p.setdefault(matched_csv_host, set()).add(p2p_norm)

    for p2p_norm, actuals in proposed_p2p_to_actual.items():
        if len(actuals) == 1:
            act_h = next(iter(actuals))
            if len(proposed_actual_to_p2p.get(act_h, set())) == 1:
                merged.setdefault(p2p_norm, set()).add(act_h)

    return {k: frozenset(v) for k, v in merged.items()}


def _resolve_mac_owners(
    mac: str,
    host_index: HostInterfacesIndex,
    arp_mac_map: Mapping[str, list[HostInterfaceEntry]],
) -> list[HostInterfaceEntry]:
    direct = list(host_index.by_mac.get(mac, ()))
    via_arp = list(arp_mac_map.get(mac, ()))
    out = list(direct)
    for item in via_arp:
        if item not in out:
            out.append(item)
    return out


def _entries_match_expected_host_port(
    entries: Sequence[HostInterfaceEntry],
    expected_peer: Endpoint,
    expected_norm_port: str,
    aliases: Mapping[str, frozenset[str]] | None,
    host_index: HostInterfacesIndex,
) -> tuple[bool, bool, HostInterfaceEntry | None]:
    """Return `(matched_expected, matched_wrong, representative_entry)`."""
    if not entries:
        return (False, False, None)

    distinct_hosts = {normalize_lldp_identity(e.hostname) for e in entries}
    if len(distinct_hosts) > 1:
        # Ambiguous MAC shared across distinct hosts -> neither confirm nor falsify
        return (False, False, None)

    sample = entries[0]
    if not device_names_match(sample.hostname, expected_peer.device, aliases):
        return (False, True, sample)

    # Host matches! Check if interface or bond group matches expected_norm_port.
    host_entries = host_index.by_host.get(normalize_lldp_identity(sample.hostname), [])
    allow_bdf = _host_has_at_most_two_non_bmc_nics(sample.hostname, host_index, aliases)
    expected_bonds: set[str] = set()
    if expected_norm_port.startswith("bond"):
        expected_bonds.add(expected_norm_port)
    for he in host_entries:
        if he.norm_interface == expected_norm_port and he.bond_master:
            expected_bonds.add(normalize_interface(he.bond_master))

    for e in entries:
        if e.norm_interface == expected_norm_port:
            return (True, False, e)
        if _single_dpu_pcie_ports_match(e.norm_interface, expected_norm_port, allow_bdf=allow_bdf):
            return (True, False, e)
        if expected_bonds and (
            e.norm_interface in expected_bonds
            or normalize_interface(e.bond_master) in expected_bonds
        ):
            return (True, False, e)
        # If CSV only registered bond0 (with IP) and no individual slave NIC rows, bond0 matches host data port
        if e.norm_interface.startswith("bond") and expected_norm_port not in (_OOB_HOST_IFACES | {"eth0"}):
            has_explicit_port = any(he.norm_interface == expected_norm_port for he in host_entries)
            if not has_explicit_port:
                return (True, False, e)

    return (False, True, sample)


_BF3_P1_EQUIV = frozenset({"p1", "bf-p1", "enp22s22f0np0"})
_BF3_P2_EQUIV = frozenset({"p2", "bf-p2", "enp22s22f1np1"})
_BF3_OOB_EQUIV = frozenset({"bf3-bmc", "bf3-oob", "oob_net0", "bmc-bf3"})
_OOB_HOST_IFACES = frozenset({
    "bmc", "rf0", "bf3-bmc", "bf3-oob", "oob_net0", "bmc-bf3", "lom",
})
_PCIE_F0_RE = re.compile(r"en[a-z0-9]*f0(?:np0)?", re.IGNORECASE)
_PCIE_F1_RE = re.compile(r"en[a-z0-9]*f1(?:np1)?", re.IGNORECASE)
_HIGH_SPEED_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([gmk])\s*(?:bps)?\s*$", re.IGNORECASE)


def _is_high_speed_switch_port(sw_name: str, state: InterfaceState) -> bool:
    spd = (state.speed or "").strip()
    if spd:
        m = _HIGH_SPEED_RE.match(spd)
        if m:
            val = float(m.group(1))
            unit = m.group(2).casefold()
            if unit == "g":
                return val >= 10.0
            return False
    return not normalize_device(sw_name).startswith("oob")


def _single_dpu_pcie_ports_match(left_norm: str, right_norm: str, *, allow_bdf: bool) -> bool:
    if not left_norm or not right_norm:
        return False
    if left_norm in _BF3_OOB_EQUIV and right_norm in _BF3_OOB_EQUIV:
        return True
    if left_norm in _BF3_P1_EQUIV and right_norm in _BF3_P1_EQUIV:
        return True
    if left_norm in _BF3_P2_EQUIV and right_norm in _BF3_P2_EQUIV:
        return True
    if allow_bdf:
        l_p1 = left_norm in _BF3_P1_EQUIV or bool(_PCIE_F0_RE.fullmatch(left_norm))
        r_p1 = right_norm in _BF3_P1_EQUIV or bool(_PCIE_F0_RE.fullmatch(right_norm))
        if l_p1 and r_p1:
            return True
        l_p2 = left_norm in _BF3_P2_EQUIV or bool(_PCIE_F1_RE.fullmatch(left_norm))
        r_p2 = right_norm in _BF3_P2_EQUIV or bool(_PCIE_F1_RE.fullmatch(right_norm))
        if l_p2 and r_p2:
            return True
    return False


def _host_has_at_most_two_non_bmc_nics(
    host_name: str,
    host_index: HostInterfacesIndex | None,
    aliases: Mapping[str, frozenset[str]] | None = None,
) -> bool:
    if host_index is None or not host_index.present:
        return True
    entries = _host_entries_for_device(host_name, host_index, aliases)
    non_bmc_nics = {
        e.norm_interface
        for e in entries
        if e.norm_interface
        and not _is_bmc_entry(e)
        and e.norm_interface not in _OOB_HOST_IFACES
        and not e.norm_interface.startswith("bond")
    }
    return len(non_bmc_nics) <= 2


def _is_bmc_entry(entry: HostInterfaceEntry) -> bool:
    return entry.interface.strip().casefold() == "rf0" or entry.norm_interface == "rf0"


def _host_entries_for_device(
    device_name: str,
    host_index: HostInterfacesIndex,
    aliases: Mapping[str, frozenset[str]] | None = None,
    *,
    extra_name: str = "",
) -> list[HostInterfaceEntry]:
    cand_norms: set[str] = set()
    for raw_name in (device_name, extra_name):
        norm = normalize_lldp_identity(raw_name)
        if norm:
            cand_norms.add(norm)
    if aliases and cand_norms:
        alias_idx = _get_alias_index(aliases)
        owners: set[str] = set()
        for nm in list(cand_norms):
            own = alias_idx.owner_by_name.get(nm) or alias_idx.actual_owner(nm)
            if own:
                owners.add(own)
        for own in owners:
            cand_norms.add(own)
            cand_norms.update(aliases.get(own, ()))

    short_norms = {nm.split(".", 1)[0] for nm in cand_norms if nm}
    found: list[HostInterfaceEntry] = []
    seen_ids: set[int] = set()

    def _collect(seq: Sequence[HostInterfaceEntry]) -> None:
        for item in seq:
            ident = id(item)
            if ident not in seen_ids:
                seen_ids.add(ident)
                found.append(item)

    for nm in cand_norms | short_norms:
        _collect(host_index.by_host.get(nm, ()))
    if host_index.by_short_host:
        for sn in short_norms:
            _collect(host_index.by_short_host.get(sn, ()))
    else:
        for hk, seq in host_index.by_host.items():
            if hk.split(".", 1)[0] in short_norms:
                _collect(seq)
    return found


def _peer_has_non_bmc_mac_entries(
    peer_device: str,
    host_index: HostInterfacesIndex,
    aliases: Mapping[str, frozenset[str]] | None = None,
    *,
    extra_name: str = "",
    exp_target_port: str = "",
) -> bool:
    entries = _host_entries_for_device(peer_device, host_index, aliases, extra_name=extra_name)
    if any(bool(e.mac) and not _is_bmc_entry(e) for e in entries):
        return True
    if exp_target_port == "rf0" and any(bool(e.mac) and _is_bmc_entry(e) for e in entries):
        return True
    return False


def _bf3_ports_match(
    resolved_iface: str,
    exp_target_port: str,
    peer_role: str = "",
    port_mapping_rules: Mapping[str, Mapping[str, str]] | None = None,
    *,
    allow_bdf: bool = True,
) -> bool:
    raw_norm = normalize_interface(resolved_iface)
    if raw_norm and raw_norm == exp_target_port:
        return True
    mapped_norm = normalize_interface(
        normalize_host_port(resolved_iface, role=peer_role, port_mapping_rules=port_mapping_rules)
    )
    if mapped_norm and mapped_norm == exp_target_port:
        return True
    if _single_dpu_pcie_ports_match(raw_norm, exp_target_port, allow_bdf=allow_bdf):
        return True
    if mapped_norm and _single_dpu_pcie_ports_match(mapped_norm, exp_target_port, allow_bdf=allow_bdf):
        return True
    return False


def _lookup_host_planned_data_port_count(
    host_name: str,
    peer_name: str,
    planned_data_ports_by_host: Mapping[str, set[str]] | None,
    aliases: Mapping[str, frozenset[str]] | None,
) -> int:
    if not planned_data_ports_by_host:
        return 0
    cand_keys: set[str] = set()
    for nm in (host_name, peer_name):
        norm = normalize_lldp_identity(nm)
        if norm:
            cand_keys.add(norm)
            cand_keys.add(norm.split(".", 1)[0])
    if aliases and cand_keys:
        alias_idx = _get_alias_index(aliases)
        for nm in list(cand_keys):
            own = alias_idx.owner_by_name.get(nm) or alias_idx.actual_owner(nm)
            if own:
                cand_keys.add(own)
                cand_keys.add(own.split(".", 1)[0])
                for alt in aliases.get(own, ()):
                    cand_keys.add(alt)
                    cand_keys.add(alt.split(".", 1)[0])
    ports: set[str] = set()
    for k in cand_keys:
        if k in planned_data_ports_by_host:
            ports.update(planned_data_ports_by_host[k])
    return len(ports)


def _evaluate_bf3_firmware_lldp(
    local_label: str,
    state: InterfaceState,
    peer: Endpoint,
    *,
    bf_match: re.Match[str],
    mac_port: str,
    exp_target_port: str,
    peer_role: str,
    port_mapping_rules: Mapping[str, Mapping[str, str]] | None,
    aliases: Mapping[str, frozenset[str]] | None,
    host_index: HostInterfacesIndex,
    owners: Sequence[HostInterfaceEntry],
    planned_data_ports_by_host: Mapping[str, set[str]] | None = None,
    bmc_hs_dev_macs: Mapping[str, set[str]] | None = None,
) -> tuple[str, str, str, str]:
    """Evaluate `node-<bmc_mac>-device-<dev_mac>` firmware LLDP against `04-host-interfaces.csv`."""
    bmc_mac = _valid_unicast_mac(bf_match.group(1).replace("-", ":"))
    dev_mac = _valid_unicast_mac(bf_match.group(2).replace("-", ":"))
    bmc_entries = host_index.by_mac.get(bmc_mac, []) if bmc_mac else []
    bmc_hosts = {normalize_lldp_identity(e.hostname) for e in bmc_entries}

    if bmc_mac in host_index.excluded_macs:
        # A duplicated rf0 cannot identify the host. The PF's own registered MAC
        # (or its existing firmware +16 mapping) is independent evidence.
        if not owners and mac_port not in host_index.excluded_macs and _mac_to_int(mac_port) >= 16:
            pf_mac = (_mac_to_int(mac_port) - 16).to_bytes(6, "big").hex(":")
            owners = [r for r in host_index.by_mac.get(pf_mac, ()) if not _is_bmc_entry(r)]
        if not owners:
            return (
                "SW_LLDP_PRESENT",
                f"{local_label} ambiguous BMC MAC across multiple hosts: {bmc_mac}, no independent port match",
                "", "",
            )
    if len(bmc_hosts) > 1:
        return (
            "SW_LLDP_PRESENT",
            f"{local_label} is up and reports firmware LLDP "
            f"{state.remote_host}:{state.remote_port} "
            f"(ambiguous BMC MAC across multiple hosts: {', '.join(sorted(bmc_hosts))})",
            "",
            "",
        )

    if owners:
        owner_hosts = {normalize_lldp_identity(e.hostname) for e in owners}
        if not bmc_hosts or (bmc_hosts & owner_hosts):
            ok, wrong, rep = _entries_match_expected_host_port(
                owners, peer, exp_target_port, aliases, host_index,
            )
            if ok:
                chosen = rep or owners[0]
                return (
                    "CONFIRMED_HOST_MAC",
                    f"{local_label} is up and reports firmware LLDP "
                    f"{state.remote_host}:{state.remote_port}; "
                    f"Loose match verified via 04-host-interfaces MAC -> {chosen.hostname}:{chosen.interface}",
                    chosen.hostname,
                    chosen.interface,
                )
            if wrong and rep is not None:
                return (
                    "WRONG_HOST_MAC",
                    f"{local_label} sees "
                    f"{state.remote_host}:{state.remote_port} "
                    f"(BCM MAC -> {rep.hostname}:{rep.interface}), "
                    f"expected {peer.device}:{peer.interface}",
                    rep.hostname,
                    rep.interface,
                )
        return ("", "", "", "")

    if len(bmc_hosts) == 1:
        resolved_host = bmc_entries[0].hostname
        host_entries = _host_entries_for_device(resolved_host, host_index, aliases)
        non_bmc_mac_entries = [e for e in host_entries if e.mac and not _is_bmc_entry(e)]
        allow_bdf = _host_has_at_most_two_non_bmc_nics(resolved_host, host_index, aliases)
        resolved_iface = ""
        port_mac_int = _mac_to_int(mac_port)

        for entry in non_bmc_mac_entries:
            if port_mac_int - _mac_to_int(entry.mac) == 16:
                resolved_iface = entry.interface
                break

        if (
            not resolved_iface
            and dev_mac
            and (_mac_to_int(dev_mac) - port_mac_int == 1)
            and exp_target_port in _BF3_OOB_EQUIV
        ):
            resolved_iface = "BF3-BMC"

        if not resolved_iface and not non_bmc_mac_entries and dev_mac:
            planned_cnt = _lookup_host_planned_data_port_count(
                resolved_host,
                peer.device if device_names_match(resolved_host, peer.device, aliases) else "",
                planned_data_ports_by_host,
                aliases,
            )
            hs_devs = (bmc_hs_dev_macs or {}).get(bmc_mac, set())
            if planned_cnt <= 2 and len(hs_devs) <= 1:
                delta = _mac_to_int(dev_mac) - port_mac_int
                if delta == 21:
                    resolved_iface = "P1"
                elif delta == 20:
                    resolved_iface = "P2"

        if not device_names_match(resolved_host, peer.device, aliases):
            act_port = resolved_iface or mac_port
            return (
                "WRONG_HOST_MAC",
                f"{local_label} sees {resolved_host}:{act_port} "
                f"(BCM MAC -> {resolved_host}:{act_port} via {state.remote_host}:{state.remote_port}), "
                f"expected {peer.device}:{peer.interface}",
                resolved_host,
                act_port,
            )

        if resolved_iface:
            if _bf3_ports_match(
                resolved_iface, exp_target_port, peer_role, port_mapping_rules, allow_bdf=allow_bdf
            ):
                return (
                    "CONFIRMED_HOST_MAC",
                    f"{local_label} is up and reports firmware LLDP "
                    f"{state.remote_host}:{state.remote_port}; "
                    f"Loose match verified via 04-host-interfaces MAC -> {resolved_host}:{resolved_iface}",
                    resolved_host,
                    resolved_iface,
                )
            return (
                "WRONG_HOST_MAC",
                f"{local_label} sees {resolved_host}:{resolved_iface} "
                f"(BCM MAC -> {resolved_host}:{resolved_iface} via {state.remote_host}:{state.remote_port}), "
                f"expected {peer.device}:{peer.interface}",
                resolved_host,
                resolved_iface,
            )

        return (
            "SW_LLDP_PRESENT",
            f"{local_label} is up and reports firmware LLDP "
            f"{state.remote_host}:{state.remote_port} "
            f"(host confirmed via BMC MAC, port unverified; host={resolved_host})",
            resolved_host,
            "",
        )

    return ("", "", "", "")


def _evaluate_placeholder_lldp_port(
    local_label: str,
    local_port: str,
    state: InterfaceState,
    peer: Endpoint,
    *,
    exp_p: str,
    exp_target_port: str,
    peer_role: str,
    port_mapping_rules: Mapping[str, Mapping[str, str]] | None,
    aliases: Mapping[str, frozenset[str]] | None,
    host_index: HostInterfacesIndex | None,
    l2_sw: SwitchL2State | None = None,
) -> tuple[str, str, str, str]:
    """Check a non-firmware LLDP Port ID against the registered host interface."""
    eff_mac = _valid_unicast_mac(state.remote_port)
    if not eff_mac:
        obs_p_norm = normalize_interface(state.remote_port)
        obs_mapped_norm = normalize_interface(
            normalize_host_port(state.remote_port, role=peer_role, port_mapping_rules=port_mapping_rules)
        )
        allow_bdf_peer = _host_has_at_most_two_non_bmc_nics(peer.device, host_index, aliases)
        port_label_ok = (
            obs_p_norm == exp_p
            or (bool(obs_mapped_norm) and obs_mapped_norm == exp_target_port)
            or _single_dpu_pcie_ports_match(obs_mapped_norm or obs_p_norm, exp_target_port, allow_bdf=allow_bdf_peer)
        )
        if port_label_ok or not state.remote_port:
            eff_mac = _valid_unicast_mac(state.remote_host)
            if not eff_mac and l2_sw is not None:
                cand_macs = l2_sw.lldp_port_macs.get(normalize_interface(local_port), set())
                if len(cand_macs) == 1:
                    eff_mac = next(iter(cand_macs))

    if not eff_mac or host_index is None or not host_index.present:
        return (
            "SW_LLDP_PRESENT",
            f"{local_label} is up and reports {state.remote_host}:{state.remote_port} "
            f"(LLDP without registered 04-host-interfaces.csv MAC, expected {peer.device}:{peer.interface})",
            "",
            "",
        )

    direct_owners = list(host_index.by_mac.get(eff_mac, ()))
    if not direct_owners:
        return (
            "SW_LLDP_PRESENT",
            f"{local_label} is up and reports {state.remote_host}:{state.remote_port} "
            f"(MAC {eff_mac} not found in 04-host-interfaces.csv, expected {peer.device}:{peer.interface})",
            "",
            "",
        )

    distinct_hosts = {normalize_lldp_identity(e.hostname) for e in direct_owners}
    if len(distinct_hosts) > 1:
        return (
            "SW_LLDP_PRESENT",
            f"{local_label} is up and reports {state.remote_host}:{state.remote_port} "
            f"(ambiguous MAC {eff_mac} across multiple hosts: {', '.join(sorted(distinct_hosts))})",
            "",
            "",
        )

    sample = direct_owners[0]
    if not device_names_match(sample.hostname, peer.device, aliases):
        return (
            "WRONG_HOST_MAC",
            f"{local_label} sees {state.remote_host}:{state.remote_port} "
            f"(BCM MAC -> {sample.hostname}:{sample.interface}), "
            f"expected {peer.device}:{peer.interface}",
            sample.hostname,
            sample.interface,
        )

    allow_bdf = _host_has_at_most_two_non_bmc_nics(sample.hostname, host_index, aliases)
    matching_entries = [
        e for e in direct_owners
        if e.norm_interface == exp_target_port
        or _single_dpu_pcie_ports_match(e.norm_interface, exp_target_port, allow_bdf=allow_bdf)
    ]
    conflicting_entries = [e for e in direct_owners if e not in matching_entries]
    if matching_entries and not conflicting_entries:
        chosen = matching_entries[0]
        return (
            "CONFIRMED_HOST_MAC",
            f"{local_label} is up and reports {state.remote_host}:{state.remote_port}; "
            f"Loose match verified via 04-host-interfaces MAC -> {chosen.hostname}:{chosen.interface}",
            chosen.hostname,
            chosen.interface,
        )

    wrong_rep = conflicting_entries[0] if conflicting_entries else sample
    return (
        "WRONG_HOST_MAC",
        f"{local_label} sees {state.remote_host}:{state.remote_port} "
        f"(BCM MAC -> {wrong_rep.hostname}:{wrong_rep.interface}), "
        f"expected {peer.device}:{peer.interface}",
        wrong_rep.hostname,
        wrong_rep.interface,
    )


def expected_peer_matches(
    state: InterfaceState,
    peer: Endpoint,
    aliases: Mapping[str, frozenset[str]] | None = None,
    *,
    peer_role: str = "",
    port_mapping_rules: Mapping[str, Mapping[str, str]] | None = None,
    host_index: HostInterfacesIndex | None = None,
    planned_data_ports_by_host: Mapping[str, set[str]] | None = None,
    bmc_hs_dev_macs: Mapping[str, set[str]] | None = None,
) -> bool:
    if not state.remote_host:
        return False
    obs_p = normalize_interface(state.remote_port)
    exp_p = normalize_interface(peer.interface)
    obs_mapped = normalize_interface(
        normalize_host_port(state.remote_port, role=peer_role, port_mapping_rules=port_mapping_rules)
    )
    exp_mapped = normalize_interface(
        normalize_host_port(peer.interface, role=peer_role, port_mapping_rules=port_mapping_rules)
    )
    exp_target_port = exp_mapped or exp_p
    mac_port = _valid_unicast_mac(state.remote_port)
    if mac_port and host_index is not None and host_index.present:
        bf_match = _BF_FIRMWARE_NODE_RE.fullmatch(state.remote_host.strip())
        if bf_match is not None:
            bf_status, _, _, _ = _evaluate_bf3_firmware_lldp(
                state.name,
                state,
                peer,
                bf_match=bf_match,
                mac_port=mac_port,
                exp_target_port=exp_target_port,
                peer_role=peer_role,
                port_mapping_rules=port_mapping_rules,
                aliases=aliases,
                host_index=host_index,
                owners=host_index.by_mac.get(mac_port, []),
                planned_data_ports_by_host=planned_data_ports_by_host,
                bmc_hs_dev_macs=bmc_hs_dev_macs,
            )
            return bf_status == "CONFIRMED_HOST_MAC"
    if mac_port or not state.remote_port or not device_names_match(state.remote_host, peer.device, aliases):
        return False
    if obs_p == exp_p:
        return True
    if obs_mapped and obs_mapped == exp_mapped:
        return True
    allow_bdf = _host_has_at_most_two_non_bmc_nics(peer.device, host_index, aliases)
    if _single_dpu_pcie_ports_match(obs_mapped or obs_p, exp_target_port, allow_bdf=allow_bdf):
        return True
    # A MAC Port ID provides evidence for Loose Matching only.
    return False


def _nvl_eth0_evidence(
    local: Endpoint, peer: Endpoint, state: InterfaceState,
    l2: SwitchL2State | None, index: HostInterfacesIndex | None,
    aliases: Mapping[str, frozenset[str]] | None,
) -> str:
    """The temporary LLDP address, local ARP, local FDB and registered eth0 must agree."""
    if l2 is None or not index or not index.present or normalize_interface(state.remote_port) != "eth0":
        return ""
    name = normalize_lldp_identity(state.remote_host)
    match = re.fullmatch(r"([0-9]{1,3}(?:-[0-9]{1,3}){3})\.s[0-9]+-nico-site-[0-9]+\.local", name)
    if not match or (aliases and _get_alias_index(aliases).actual_owner(name)):
        return ""
    try:
        ip = str(ipaddress.IPv4Address(match[1].replace("-", ".")))
    except ipaddress.AddressValueError:
        return ""
    port = normalize_interface(local.interface)
    bond = l2.port_to_bond.get(port)
    if not bond or set(l2.bond_to_slaves.get(bond, ())) != {port}:
        return ""
    learned = {
        rec.mac for dev in (port, bond) for rec in l2.fdb_by_ifname.get(dev, ()) if not rec.extern_learn
    }
    if len(learned) != 1 or l2.arp_ip_to_macs.get(ip) != learned:
        return ""
    mac = next(iter(learned))
    owners = index.by_mac.get(mac, ())
    if len(owners) != 1 or mac in index.excluded_macs:
        return ""
    entry = owners[0]
    if entry.norm_interface != "eth0" or not device_names_match(entry.hostname, peer.device, aliases):
        return ""
    return (
        f"Temporary LLDP {state.remote_host}:eth0, local ARP {ip} and FDB on "
        f"{local.device}:{local.interface}/{bond} agree on {mac} registered to {entry.hostname}:eth0"
    )


def _bf3_bmc_pf_pair(
    peer: Endpoint, mac: str, index: HostInterfacesIndex,
    aliases: Mapping[str, frozenset[str]] | None,
) -> tuple[HostInterfaceEntry, HostInterfaceEntry] | None:
    """Check both BCM PFs for this GB300 host without adding a derived MAC to the index."""
    if mac in index.excluded_macs or not _valid_unicast_mac(mac):
        return None
    entries = _host_entries_for_device(peer.device, index, aliases)
    if any(e.norm_interface in _BF3_OOB_EQUIV and e.mac for e in entries):
        return None
    pair = []
    for iface, offset in (("enp22s22f0np0", 0x25), ("enp22s22f1np1", 0x24)):
        candidates = [e for e in entries if e.norm_interface == iface and e.mac]
        if len(candidates) != 1:
            return None
        pf = candidates[0]
        if (pf.source != "bcm" or pf.mac in index.excluded_macs or len(index.by_mac.get(pf.mac, ())) != 1
                or not device_names_match(pf.hostname, peer.device, aliases)
                or _mac_to_int(pf.mac) + offset != _mac_to_int(mac)):
            return None
        pair.append(pf)
    return pair[0], pair[1]


def _evaluate_sw_other_without_lldp(
    local: Endpoint,
    peer: Endpoint,
    *,
    snapshot_key: str,
    allow_extra_unknown: bool = False,
    aliases: Mapping[str, frozenset[str]] | None,
    peer_role: str,
    port_mapping_rules: Mapping[str, Mapping[str, str]] | None,
    host_index: HostInterfacesIndex | None,
    switch_l2_states: Mapping[str, SwitchL2State] | None,
    arp_mac_map: Mapping[str, list[HostInterfaceEntry]] | None,
    bond_expected_peers: Mapping[tuple[str, str], list[Endpoint]] | None = None,
) -> tuple[str, str, str, str, str]:
    """Return `(status, detail, actual_host, actual_port, evidence_confidence)` for a non-LLDP `SW-OTHER` port."""
    exp_norm_port = normalize_interface(
        normalize_host_port(peer.interface, role=peer_role, port_mapping_rules=port_mapping_rules)
    )
    l2 = (switch_l2_states or {}).get(snapshot_key)
    p_norm = normalize_interface(local.interface)
    arp_map = arp_mac_map or {}

    if host_index is None or not host_index.present or l2 is None:
        return (
            "NO_LLDP",
            f"Host port pending verification (expected {peer.device}:{peer.interface}): "
            f"{local.device}:{local.interface} is up but has no LLDP neighbor and no 04-host-interfaces.csv/FDB evidence",
            "",
            "",
            "per_port",
        )

    excluded = _excluded_interface_mac(peer, exp_norm_port, host_index, aliases)
    if excluded:
        return (
            "NO_LLDP",
            f"{local.device}:{local.interface} pending verification: {peer.device}:{peer.interface} "
            f"has duplicate MAC {excluded}, excluded from Loose Matching",
            "", "", "per_port",
        )

    def inspect_macs(
        macs: Iterable[str],
    ) -> tuple[list[HostInterfaceEntry], list[HostInterfaceEntry], bool, bool]:
        matched_good: list[HostInterfaceEntry] = []
        matched_bad: list[HostInterfaceEntry] = []
        has_ambiguous = False
        has_unmatched = False
        for mac in dict.fromkeys(macs):
            owners = _resolve_mac_owners(mac, host_index, arp_map)
            if not owners:
                has_unmatched = True
                continue
            distinct_hosts = {normalize_lldp_identity(e.hostname) for e in owners}
            if len(distinct_hosts) > 1:
                has_ambiguous = True
                continue
            ok, wrong, rep = _entries_match_expected_host_port(
                owners, peer, exp_norm_port, aliases, host_index,
            )
            if ok and rep is not None:
                matched_good.append(rep)
            elif wrong and rep is not None:
                matched_bad.append(rep)
            else:
                has_unmatched = True
        return matched_good, matched_bad, has_ambiguous, has_unmatched

    # The caller has already checked link state. A Partner MAC identifies a
    # LACP system, not a learned host MAC. Static, LACP and bypass use the same FDB.
    def learned_on(ifname: str) -> list[str]:
        return [r.mac for r in l2.fdb_by_ifname.get(ifname, ()) if not r.extern_learn]

    bond = l2.port_to_bond.get(p_norm)
    bond_name = l2.bond_display.get(bond, bond) if bond else ""
    members = l2.bond_to_slaves.get(bond, ()) if bond else ()
    macs = learned_on(p_norm)
    source = local.interface
    confidence = "per_port"
    # A member-specific observation takes precedence over a shared group table.
    # For a single member both tables refer to the same wire.
    if bond and (not macs or len(members) == 1):
        bond_macs = learned_on(bond)
        if bond_macs:
            source = f"{local.interface}/{bond_name}" if macs else bond_name
            macs.extend(bond_macs)
            if len(members) != 1:
                confidence = "group_only"

    good, bad, ambiguous, unknown = inspect_macs(macs)
    if confidence == "group_only":
        # Other planned members legitimately share the same learning domain.
        peers = (bond_expected_peers or {}).get((snapshot_key, bond), [peer])
        bad = [
            entry for entry in bad
            if not any(device_names_match(entry.hostname, ep.device, aliases) for ep in peers)
        ]
    if bad:
        wrong = bad[0]
        return (
            "WRONG_HOST_MAC",
            f"{local.device}:{local.interface} (local FDB on {source}) sees "
            f"{wrong.hostname}:{wrong.interface}, expected {peer.device}:{peer.interface}; "
            f"FDB={','.join(sorted(set(macs)))}",
            wrong.hostname,
            wrong.interface,
            confidence,
        )
    matches = good
    if confidence == "group_only":
        # The bond can confirm an exact registered NIC, not its siblings on the
        # same host bond. Keep the group provenance for downstream attribution.
        matches = [
            entry for entry in good
            if entry.norm_interface == exp_norm_port and entry.mac in macs
            and len(host_index.by_mac.get(entry.mac, ())) == 1
        ]
        source = f"{bond_name}, group only"
    extra = ""
    if (allow_extra_unknown and unknown and not ambiguous and confidence == "per_port"
            and (not bond or len(members) == 1) and len(matches) == 1):
        hit = matches[0]
        if (hit.norm_interface == exp_norm_port and hit.mac in macs
                and len(host_index.by_mac.get(hit.mac, ())) == 1
                and not host_index.excluded_macs.intersection(macs)):
            extra = f" FDB={','.join(sorted(set(macs)))} matched={hit.mac};"
    if matches and not ambiguous and (not unknown or extra):
        matched = matches[0]
        return (
            "CONFIRMED_HOST_MAC",
            f"{local.device}:{local.interface} has no LLDP neighbor (local FDB on {source});{extra} "
            f"Loose match verified via 04-host-interfaces MAC -> {matched.hostname}:{matched.interface}",
            matched.hostname,
            matched.interface,
            confidence,
        )
    if (peer_role.casefold() == "gb300-gpu" and exp_norm_port == "bf3-bmc"
            and confidence == "per_port" and len(set(macs)) == 1
            and not _resolve_mac_owners(macs[0], host_index, arp_map)):
        pair = _bf3_bmc_pf_pair(peer, macs[0], host_index, aliases)
        if pair:
            pf0, pf1 = pair
            return (
                "CONFIRMED_HOST_MAC",
                f"{local.device}:{local.interface} local FDB on {source}: {macs[0]} matches "
                f"derived BF3-BMC for {pf0.hostname} (PF0 {pf0.mac} + 0x25, PF1 {pf1.mac} + 0x24)",
                pf0.hostname, "BF3-BMC", confidence,
            )
    if good and not matches:
        detail = f"{bond_name} learned a host MAC but lacks the expected interface MAC for {peer.interface}"
    elif ambiguous or (good and unknown):
        detail = f"{local.device}:{local.interface} learned multiple/ambiguous FDB MACs without unique host evidence"
    else:
        detail = f"{local.device}:{local.interface} has no LLDP neighbor and has not learned any registered host MAC"
    return (
        "NO_LLDP",
        f"Host port pending verification (expected {peer.device}:{peer.interface}): {detail}",
        "",
        "",
        confidence,
    )


def analyze_link(
    link: ExpectedLink,
    snapshots: dict[str, dict[str, InterfaceState]],
    eth_names: set[str],
    aliases: Mapping[str, frozenset[str]] | None = None,
    *,
    inventory_patterns: Mapping[str, list[str]] | None = None,
    inventory_order: Sequence[str] | None = None,
    port_mapping_rules: Mapping[str, Mapping[str, str]] | None = None,
    host_index: HostInterfacesIndex | None = None,
    switch_l2_states: Mapping[str, SwitchL2State] | None = None,
    arp_mac_map: Mapping[str, list[HostInterfaceEntry]] | None = None,
    bond_expected_peers: Mapping[tuple[str, str], list[Endpoint]] | None = None,
    planned_data_ports_by_host: Mapping[str, set[str]] | None = None,
    bmc_hs_dev_macs: Mapping[str, set[str]] | None = None,
    planned_names: set[str] | None = None,
) -> LinkResult | None:
    sw_idx = _get_switch_set_index(eth_names, aliases)

    def is_switch(endpoint: Endpoint) -> bool:
        return sw_idx.contains(endpoint.device)

    left_is_switch = is_switch(link.left)
    right_is_switch = is_switch(link.right)
    if not left_is_switch and not right_is_switch:
        return None
    link_type = "SW-SW" if left_is_switch and right_is_switch else "SW-OTHER"
    checks: list[tuple[Endpoint, Endpoint, InterfaceState, str]] = []
    problems: list[tuple[str, str]] = []
    actual_peer_host = ""
    actual_peer_port = ""
    evidence_confidence = "per_port"
    host_conflict = False

    for local, peer in ((link.left, link.right), (link.right, link.left)):
        if not is_switch(local):
            continue
        snapshot_key = matching_snapshot_key(snapshots, local.device, aliases)
        if snapshot_key is None:
            problems.append(("MISSING_DEVICE", f"no collected .info for {local.device}"))
            continue
        state = snapshots[snapshot_key].get(normalize_interface(local.interface))
        if state is None:
            problems.append((
                "MISSING_INTERFACE",
                f"{local.device} has no interface {local.interface} in nv show interface",
            ))
            continue
        checks.append((local, peer, state, snapshot_key))
        if state.oper.casefold() != "up":
            problems.append((
                "DOWN",
                f"{local.device}:{local.interface} oper={state.oper or 'unknown'} "
                f"admin={state.admin or 'unknown'}",
            ))
        elif link_type == "SW-SW" and (not state.remote_host or not state.remote_port):
            problems.append((
                "NO_LLDP",
                f"{local.device}:{local.interface} is up but has no complete LLDP Remote Host/Port",
            ))
        elif link_type == "SW-SW" and not expected_peer_matches(state, peer, aliases):
            actual = f"{state.remote_host}:{state.remote_port or '?'}"
            expected = f"{peer.device}:{peer.interface}"
            problems.append((
                "WRONG_PEER",
                f"{local.device}:{local.interface} sees {actual}, expected {expected}",
            ))

    priority = [
        "WRONG_PEER", "WRONG_HOST_MAC", "DOWN", "NO_LLDP", "MISSING_INTERFACE", "MISSING_DEVICE",
    ]
    if problems:
        status = next(name for name in priority if any(p[0] == name for p in problems))
        detail = "; ".join(message for _, message in problems)
    elif link_type == "SW-SW":
        status = "CONFIRMED_BOTH_SIDE"
        detail = "; ".join(
            f"{local.device}:{local.interface} sees "
            f"{state.remote_host}:{state.remote_port}"
            for local, _peer, state, _sk in checks
        )
    else:
        local, peer, state, _sk = checks[0]
        peer_role = (
            resolve_inventory_device_type(
                peer.device, dict(inventory_patterns or {}), list(inventory_order or []),
            )
            if inventory_order
            else ""
        )
        exp_p = normalize_interface(peer.interface)
        exp_mapped = normalize_interface(
            normalize_host_port(peer.interface, role=peer_role, port_mapping_rules=port_mapping_rules)
        )
        exp_target_port = exp_mapped or exp_p
        mac_port = _valid_unicast_mac(state.remote_port)
        bf_match = _BF_FIRMWARE_NODE_RE.fullmatch(state.remote_host.strip())
        status = ""
        detail = ""

        l2_sw = (switch_l2_states or {}).get(_sk)
        port = normalize_interface(local.interface)
        name = normalize_lldp_identity(state.remote_host)
        short = name.split(".", 1)[0]
        same_name = device_names_match(name, peer.device, aliases)
        reported_port = state.remote_port.strip()
        unnamed_port = reported_port.casefold() in {"", "-", "n/a", "unknown", "none"} or bool(mac_port)
        label = f"{local.device}:{local.interface}"
        observation = f"{label} reports {state.remote_host or '?'}:{reported_port or '?'}, expected {peer.device}:{peer.interface}"
        # A different planned name, known alias, inventory name or configured test host
        # cannot be rescued by a MAC learned on this port.
        known_other = bool(name and not same_name and (
            short in (planned_names or ()) or sw_idx.contains(name)
            or _get_alias_index(aliases).actual_owner(name)
            or (host_index and (name in host_index.by_host or short in host_index.by_host))
            or (inventory_order and resolve_inventory_device_type(
                name, dict(inventory_patterns or {}), list(inventory_order)) != "unknown")
        ))
        strict_only = _configured_test_host(name) or _configured_test_host(peer.device)
        status, detail = "SW_LLDP_PRESENT", observation
        if l2_sw is not None and l2_sw.lldp_neighbor_counts.get(port, 0) > 1:
            detail = f"{label} reports multiple LLDP neighbors; refusing match (expected {peer.device}:{peer.interface})"
        elif same_name and not unnamed_port:
            if expected_peer_matches(state, peer, aliases, peer_role=peer_role,
                                     port_mapping_rules=port_mapping_rules, host_index=host_index):
                status = "CONFIRMED_SW_SIDE"
                detail = f"{label} is up and reports {state.remote_host}:{state.remote_port}"
            else:
                host_conflict = True
        elif (strict_only or known_other or (
            not unnamed_port and normalize_interface(reported_port) != exp_p
            and normalize_interface(normalize_host_port(
                reported_port, role=peer_role, port_mapping_rules=port_mapping_rules,
            )) != exp_target_port
            and not _single_dpu_pcie_ports_match(
                normalize_interface(reported_port), exp_target_port,
                allow_bdf=_host_has_at_most_two_non_bmc_nics(peer.device, host_index, aliases),
            )
        )):
            host_conflict = True
            detail = f"{observation}; configured device and interface must both match"
        elif (peer_role.casefold() == "nvl-sw" and exp_target_port == "eth0"
              and re.fullmatch(r"[0-9-]+\.s[0-9]+-nico-site-[0-9]+\.local", name)
              and not unnamed_port):
            proof = _nvl_eth0_evidence(local, peer, state, l2_sw, host_index, aliases)
            if proof:
                status, detail = "CONFIRMED_HOST_MAC", proof
        else:
            excluded = _excluded_interface_mac(peer, exp_target_port, host_index, aliases)
            if excluded:
                status = "NO_LLDP"
                detail = f"{peer.device}:{peer.interface} has duplicate MAC {excluded}, excluded from Loose Matching"
            elif bf_match is not None and mac_port:
                status = ""
                if host_index is not None and host_index.present:
                    owners = _resolve_mac_owners(mac_port, host_index, arp_mac_map or {})
                    bf_status, bf_detail, bf_host, bf_port = _evaluate_bf3_firmware_lldp(
                        f"{local.device}:{local.interface}",
                        state,
                        peer,
                        bf_match=bf_match,
                        mac_port=mac_port,
                        exp_target_port=exp_target_port,
                        peer_role=peer_role,
                        port_mapping_rules=port_mapping_rules,
                        aliases=aliases,
                        host_index=host_index,
                        owners=owners,
                        planned_data_ports_by_host=planned_data_ports_by_host,
                        bmc_hs_dev_macs=bmc_hs_dev_macs,
                    )
                    if not bf_status and owners:
                        bmc_mac = _valid_unicast_mac(bf_match.group(1).replace("-", ":"))
                        bmc_hosts = {r.hostname for r in host_index.by_mac.get(bmc_mac, ())}
                        if len(bmc_hosts) == 1 and not any(
                            device_names_match(r.hostname, next(iter(bmc_hosts)), aliases) for r in owners
                        ):
                            host_conflict = True
                            status = "SW_LLDP_PRESENT"
                            detail = f"{observation}; BMC MAC {bmc_mac} belongs to {next(iter(bmc_hosts))}, inconsistent with port MAC"
                    if bf_status:
                        status = bf_status
                        detail = bf_detail
                        actual_peer_host = bf_host
                        actual_peer_port = bf_port
                if not status:
                    status = "SW_LLDP_PRESENT"
                    detail = "; ".join(
                        f"{local.device}:{local.interface} is up and reports "
                        f"{state.remote_host}:{state.remote_port}"
                        for local, _peer, state, _sk2 in checks
                    )
            else:
                # Check a learned LLDP Port ID against the registered host AND interface.
                # When that evidence is absent use local FDB records, never the name alone.
                status, detail, actual_peer_host, actual_peer_port = _evaluate_placeholder_lldp_port(
                    label, local.interface, state, peer, exp_p=exp_p,
                    exp_target_port=exp_target_port, peer_role=peer_role,
                    port_mapping_rules=port_mapping_rules, aliases=aliases,
                    host_index=host_index, l2_sw=l2_sw,
                )
                if status == "SW_LLDP_PRESENT" or (same_name and unnamed_port and status == "CONFIRMED_HOST_MAC"):
                    fb_status, fb_detail, fb_host, fb_port, evidence_confidence = _evaluate_sw_other_without_lldp(
                        local, peer, snapshot_key=_sk, aliases=aliases, peer_role=peer_role,
                        allow_extra_unknown=same_name and unnamed_port,
                        port_mapping_rules=port_mapping_rules, host_index=host_index,
                        switch_l2_states=switch_l2_states, arp_mac_map=arp_mac_map,
                        bond_expected_peers=bond_expected_peers,
                    )
                    if fb_status in {"WRONG_HOST_MAC", "CONFIRMED_HOST_MAC"} or (status == "SW_LLDP_PRESENT" and (
                        fb_status != "NO_LLDP" or not name or not reported_port or
                        (same_name and (not host_index or not _peer_has_non_bmc_mac_entries(
                            peer.device, host_index, aliases, extra_name=name, exp_target_port=exp_target_port)))
                    )):
                        status, detail = fb_status, fb_detail
                        actual_peer_host, actual_peer_port = fb_host, fb_port
                        if name:
                            detail = observation + "; " + detail.replace("has no LLDP neighbor", "lacks a verified LLDP interface")
    return LinkResult(
        link_type, status, link.left.device, link.left.interface,
        link.right.device, link.right.interface, detail, link.line,
        actual_peer_host=actual_peer_host,
        actual_peer_port=actual_peer_port,
        evidence_confidence=evidence_confidence,
        host_conflict=host_conflict,
    )


def unexpected_lldp(
    snapshots: dict[str, dict[str, InterfaceState]],
    expected: set[tuple[tuple[str, str], tuple[str, str]]],
    display_names: dict[str, str] | None = None,
    aliases: Mapping[str, frozenset[str]] | None = None,
    *,
    host_index: HostInterfacesIndex | None = None,
    switch_l2_states: Mapping[str, SwitchL2State] | None = None,
    arp_mac_map: Mapping[str, list[HostInterfaceEntry]] | None = None,
) -> list[UnexpectedLink]:
    expected_local_endpoints = {
        endpoint for link in expected for endpoint in link
    }
    expected_idx = _ExpectedEndpointsIndex(expected_local_endpoints, aliases)
    unexpected: dict[tuple[str, str], UnexpectedLink] = {}
    for device, interfaces in snapshots.items():
        l2 = (switch_l2_states or {}).get(device)
        for state in interfaces.values():
            local = Endpoint(device, state.name)
            if state.oper.casefold() != "up":
                continue
            planned = expected_idx.is_expected(device, local.interface)
            if not planned:
                display_device = (display_names or {}).get(device, device)
                rem_host = state.remote_host
                rem_port = state.remote_port
                detail = "local interface is Up but absent from the expected DOT"
                if (not rem_host or not rem_port) and host_index is not None and host_index.present and l2 is not None:
                    p_norm = normalize_interface(state.name)
                    if p_norm not in l2.port_to_bond:
                        macs = [r.mac for r in l2.fdb_by_ifname.get(p_norm, ()) if not r.extern_learn]
                        owners: list[HostInterfaceEntry] = []
                        for m in macs:
                            for o in _resolve_mac_owners(m, host_index, arp_mac_map or {}):
                                if o not in owners:
                                    owners.append(o)
                        if len({normalize_lldp_identity(o.hostname) for o in owners}) == 1 and owners:
                            rem_host = owners[0].hostname
                            rem_port = owners[0].interface
                            detail = f"local interface is Up (absent from DOT; FDB matches {rem_host}:{rem_port})"
                key = endpoint_key(local)
                unexpected[key] = UnexpectedLink(
                    display_device,
                    state.name,
                    rem_host,
                    rem_port,
                    detail,
                )
    return sorted(
        unexpected.values(),
        key=lambda item: (
            natural_key(item.device_a), natural_key(item.interface_a),
            natural_key(item.device_b), natural_key(item.interface_b),
        ),
    )


def _wire_text(value: object) -> str | None:
    if value is None:
        return None
    cleaned = str(value).strip()
    return cleaned or None


def _miswire_kind(
    detail: str,
    aliases: Mapping[str, frozenset[str]] | None = None,
) -> str:
    """Classify `WRONG_PEER` using alias-aware peer identity equivalence."""
    for segment in WRONG_PEER_SEGMENT_RE.finditer(detail or ""):
        if not device_names_match(segment.group("host"), segment.group("device"), aliases):
            return "wrong device"
    return "port mismatch" if WRONG_PEER_SEGMENT_RE.search(detail or "") else "wrong device"


def _lldpq_wire_row(
    record: Mapping[str, object],
    aliases: Mapping[str, frozenset[str]] | None = None,
) -> dict[str, object]:
    status = str(record.get("status") or "")
    detail = str(record.get("detail") or "").strip()
    if status in {"WRONG_PEER", "WRONG_HOST_MAC"}:
        lldpq_status = "FAILED"
        health = f"{_miswire_kind(detail, aliases)}: {detail}"
    elif status in LLDPQ_WIRE_STATUS:
        lldpq_status, label = LLDPQ_WIRE_STATUS[status]
        health = "" if status in SUCCESS_STATUSES else f"{label}: {detail}"
    else:
        raise ValueError(f"unknown LLDP link status {status!r}")
    observed = record.get("observation_a")
    obs_map = observed if isinstance(observed, Mapping) else {}
    for key in ("device_a", "interface_a", "device_b", "interface_b"):
        if not _wire_text(record.get(key)):
            raise ValueError(f"LLDP link result without {key}")
    actual_dev = _wire_text(obs_map.get("remote_host")) or _wire_text(record.get("actual_peer_host"))
    actual_prt = _wire_text(obs_map.get("remote_port")) or _wire_text(record.get("actual_peer_port"))
    row_out: dict[str, object] = {
        "status": lldpq_status,
        "local_device": _wire_text(record["device_a"]),
        "local_port": _wire_text(record["interface_a"]),
        "expected_device": _wire_text(record["device_b"]),
        "expected_port": _wire_text(record["interface_b"]),
        "actual_device": actual_dev,
        "actual_port": actual_prt,
        "port_status": _wire_text(obs_map.get("oper")),
        "connection_health": health,
        "lldp_status": status,
    }
    fg = _wire_text(record.get("fix_group"))
    sa = _wire_text(record.get("suggested_action"))
    if fg:
        row_out["fix_group"] = fg
        if sa:
            row_out["remediation_action"] = f"[{fg}] {sa}"
    elif sa:
        row_out["remediation_action"] = sa
    return row_out


def resolve_collection_epoch(
    archive: Path,
    *,
    explicit_epoch: float | None = None,
    collection_meta: Mapping[str, object] | None = None,
) -> float:
    """Resolve deterministic UTC collection epoch for `eth-lldpq.json` wire output."""
    if explicit_epoch is not None:
        if isinstance(explicit_epoch, bool) or not math.isfinite(float(explicit_epoch)):
            raise ValueError(f"invalid --collected-epoch: {explicit_epoch!r}")
        return float(explicit_epoch)
    minute = ARCHIVE_MINUTE_PREFIX_RE.match(archive.name)
    if minute is not None:
        return datetime.strptime(
            f"{minute.group(1)}-{minute.group(2)}", "%Y%m%d-%H%M"
        ).replace(tzinfo=timezone.utc).timestamp()
    if collection_meta is not None and isinstance(collection_meta.get("collected_at"), str):
        try:
            return datetime.fromisoformat(str(collection_meta["collected_at"])).timestamp()
        except ValueError:
            pass
    return float(archive.stat().st_mtime)


EXPECTED_PROVENANCE_KEYS = frozenset({
    "lldp_prov_schema",
    "lldp_prov_archive_sha256",
    "lldp_prov_dot_sha256",
    "lldp_prov_p2p_sha256",
    "lldp_prov_inventory_sha256",
    "lldp_prov_port_mapping_sha256",
    "lldp_prov_splitter_sha256",
    "lldp_prov_rules_sha256",
    "lldp_prov_aliases_sha256",
    "lldp_prov_host_interfaces_sha256",
    "lldp_prov_location_sha256",
    "lldp_prov_digest",
})


OPTIONAL_XLSX_PROVENANCE_KEYS = frozenset({
    "lldp_prov_network",
    "lldp_prov_fault_map_sha256",
    "lldp_prov_intra_rack_sha256",
    "lldp_prov_allow_sim_sources",
})


def _decorate_eth_provenance_with_sim_mode(
    base_bundle: Mapping[str, object],
    *,
    allow_sim_sources: bool = False,
) -> dict[str, object]:
    sim_flag = bool(allow_sim_sources)
    base_digest = str(base_bundle["provenance_sha256"])
    eff_digest = (
        hashlib.sha256(f"{base_digest}:allow_sim_sources=true".encode("ascii")).hexdigest()
        if sim_flag
        else base_digest
    )
    raw_props = dict(base_bundle["report_properties"])  # type: ignore[arg-type]
    raw_props["lldp_prov_digest"] = eff_digest
    raw_props["lldp_prov_allow_sim_sources"] = "true" if sim_flag else "false"
    raw_inputs = dict(base_bundle["inputs"])  # type: ignore[arg-type]
    return {
        "schema": base_bundle["schema"],
        "inputs": raw_inputs,
        "allow_sim_sources": sim_flag,
        "report_properties": raw_props,
        "provenance_sha256": eff_digest,
    }


def _compute_eth_provenance_bundle(
    *,
    network: str = "eth",
    switch_networks: Mapping[str, str] | None = None,
    archive: Path | None = None,
    archive_sha256: str | None = None,
    dot: Path | None = None,
    dot_sha256: str | None = None,
    project_dir: Path | None = None,
    inventory_rule: Path | None = None,
    inventory_sha256: str | None = None,
    port_mapping_rule: Path | None = None,
    splitter_rule: Path | None = None,
    aliases_sha256: str | None = None,
    host_interfaces: Path | None = None,
    host_interfaces_sha256: str | None = None,
    location_sha256: str | None = None,
    allow_sim_sources: bool = False,
) -> dict[str, object]:
    """Compute shared 5-input `eth-validation-provenance-v2` digest (`REQ26`)."""
    try:
        from tools.project_contract import compute_eth_validation_provenance
        base = compute_eth_validation_provenance(
            network=network,
            switch_networks=switch_networks,
            archive=archive,
            archive_sha256=archive_sha256,
            dot=dot,
            dot_sha256=dot_sha256,
            project_dir=project_dir,
            inventory_rule=inventory_rule,
            inventory_sha256=inventory_sha256,
            port_mapping_rule=port_mapping_rule,
            splitter_rule=splitter_rule,
            aliases_sha256=aliases_sha256,
            host_interfaces=host_interfaces,
            host_interfaces_sha256=host_interfaces_sha256,
            location_sha256=location_sha256,
        )
        return _decorate_eth_provenance_with_sim_mode(base, allow_sim_sources=allow_sim_sources)
    except ImportError:
        pass

    def _opt_state_sha(p: Path | None, exp_sha: str | None) -> tuple[str, str]:
        if exp_sha is not None:
            norm = str(exp_sha).strip().lower()
            return ("missing", "missing") if norm in {"", "missing"} else ("present", norm)
        if p is None or not p.is_file():
            return ("missing", "missing")
        return ("present", _file_sha256(p))

    rules_dir = (project_dir / "p2p-rules") if project_dir is not None else None
    eff_p2p = (project_dir / "p2p.xlsx") if project_dir is not None else None
    eff_inv = inventory_rule or ((rules_dir / "01-inventory.log") if rules_dir is not None else None)
    eff_pm = port_mapping_rule or ((rules_dir / "02-port-mapping.log") if rules_dir is not None else None)
    eff_sp = splitter_rule or ((rules_dir / "03-splitter.log") if rules_dir is not None else None)
    eff_hi = host_interfaces or ((project_dir / HOST_INTERFACES_FILENAME) if project_dir is not None else None)

    arch_st, arch_sha = _opt_state_sha(archive, archive_sha256)
    dot_st, dot_sha = _opt_state_sha(dot, dot_sha256)
    p2p_st, p2p_sha = _opt_state_sha(eff_p2p, None)
    inv_st, inv_sha = _opt_state_sha(eff_inv, inventory_sha256)
    pm_st, pm_sha = _opt_state_sha(eff_pm, None)
    sp_st, sp_sha = _opt_state_sha(eff_sp, None)
    al_st, al_sha = _opt_state_sha(None, aliases_sha256 or "missing")
    hi_st, hi_sha = _opt_state_sha(eff_hi, host_interfaces_sha256)
    loc_st, loc_sha = _opt_state_sha(None, location_sha256 or "missing")

    rules_payload = {
        "network": network,
        "switch_networks": dict(sorted((switch_networks or {}).items())),
        "validation_rules_version": "v3.1.28-six-categories",
        "inventory": {"state": inv_st, "sha256": inv_sha},
        "port_mapping": {"state": pm_st, "sha256": pm_sha},
        "splitter": {"state": sp_st, "sha256": sp_sha},
    }
    canon = lambda obj: json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    rules_sha = hashlib.sha256(canon(rules_payload)).hexdigest()
    inputs_obj = {
        "archive": {"state": arch_st, "sha256": arch_sha},
        "topology": {"dot": {"state": dot_st, "sha256": dot_sha}, "p2p": {"state": p2p_st, "sha256": p2p_sha}},
        "p2p_rules": {**rules_payload, "combined_sha256": rules_sha},
        "device_aliases": {"state": al_st, "sha256": al_sha},
        "host_interfaces": {"state": hi_st, "sha256": hi_sha},
        "location": {"state": loc_st, "sha256": loc_sha},
    }
    digest = hashlib.sha256(canon({"schema": REPORT_PROVENANCE_SCHEMA, "inputs": inputs_obj})).hexdigest()
    props = {
        "lldp_prov_network": network,
        "lldp_prov_schema": REPORT_PROVENANCE_SCHEMA,
        "lldp_prov_archive_sha256": arch_sha,
        "lldp_prov_dot_sha256": dot_sha,
        "lldp_prov_p2p_sha256": p2p_sha,
        "lldp_prov_inventory_sha256": inv_sha,
        "lldp_prov_port_mapping_sha256": pm_sha,
        "lldp_prov_splitter_sha256": sp_sha,
        "lldp_prov_rules_sha256": rules_sha,
        "lldp_prov_aliases_sha256": al_sha,
        "lldp_prov_host_interfaces_sha256": hi_sha,
        "lldp_prov_location_sha256": loc_sha,
        "lldp_prov_digest": digest,
    }
    base_fallback = {"schema": REPORT_PROVENANCE_SCHEMA, "inputs": inputs_obj, "report_properties": props, "provenance_sha256": digest}
    return _decorate_eth_provenance_with_sim_mode(base_fallback, allow_sim_sources=allow_sim_sources)


def read_eth_report_provenance(
    report_path: Path,
    *,
    allow_legacy_sheets: bool = False,
) -> dict[str, str] | None:
    """Read custom-property provenance from an existing XLSX report without mutating it."""
    try:
        st = report_path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
            return None
        with zipfile.ZipFile(report_path, "r") as archive:
            wb_root = ET.fromstring(archive.read("xl/workbook.xml"))
            sheets = {
                el.attrib.get("name", "")
                for el in wb_root.findall("x:sheets/x:sheet", _WORKBOOK_NS)
            }
            sheets_ok = REQUIRED_REPORT_SHEETS.issubset(sheets) or (
                allow_legacy_sheets and (
                    LEGACY_REQUIRED_REPORT_SHEETS.issubset(sheets)
                    or (REQUIRED_REPORT_SHEETS - {"Unconfirmed_Links"}).issubset(sheets)
                )
            )
            if not sheets_ok:
                return None
            if "docProps/custom.xml" not in archive.namelist():
                return None
            custom_root = ET.fromstring(archive.read("docProps/custom.xml"))
            props: dict[str, str] = {}
            for prop in custom_root.findall("cp:property", _CUSTOM_PROPS_NS):
                name = prop.attrib.get("name")
                if not name or len(prop) == 0:
                    continue
                props[name] = prop[0].text or ""
    except (OSError, zipfile.BadZipFile, ET.ParseError, KeyError):
        return None

    if not EXPECTED_PROVENANCE_KEYS.issubset(props):
        return None
    if props["lldp_prov_schema"] != REPORT_PROVENANCE_SCHEMA:
        return None
    out = {k: props[k] for k in EXPECTED_PROVENANCE_KEYS}
    for opt_k in OPTIONAL_XLSX_PROVENANCE_KEYS:
        if opt_k in props:
            out[opt_k] = props[opt_k]
    return out


def _assert_no_display_columns_in_wire(obj: object) -> None:
    if isinstance(obj, dict):
        illegal = set(obj.keys()) & FORBIDDEN_WIRE_KEYS
        if illegal:
            raise ValueError(f"display-only column leaked into wire JSON: {sorted(illegal)}")
        for val in obj.values():
            _assert_no_display_columns_in_wire(val)
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_display_columns_in_wire(item)


def _load_attribution_module() -> Any:
    try:
        from tools import topology_miswire_attribution as mod
        return mod
    except ImportError:
        pass
    candidate = WORKSPACE / "tools" / "topology_miswire_attribution.py"
    if candidate.is_file():
        mod_name = "_lldp_shared_miswire_attribution"
        existing = sys.modules.get(mod_name)
        if existing is not None:
            return existing
        spec = importlib.util.spec_from_file_location(mod_name, candidate)
        if spec is not None and spec.loader is not None:
            loaded = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = loaded
            spec.loader.exec_module(loaded)
            return loaded
    return None


class _KnownDeviceKeyIndex:
    """O(1) exact first-match index for `_canonical_dev_key`."""

    __slots__ = (
        "alias_idx",
        "by_actual_owner_of_cand",
        "by_exact",
        "by_expected_owner_of_cand",
        "by_fqdn_cand_short",
        "by_short_cand",
    )

    def __init__(self, known_devices: Iterable[str], alias_idx: _AliasLookupIndex) -> None:
        self.alias_idx = alias_idx
        by_exact: dict[str, tuple[int, str]] = {}
        by_short_cand: dict[str, tuple[int, str]] = {}
        by_fqdn_cand_short: dict[str, tuple[int, str]] = {}
        by_expected_owner_of_cand: dict[str, tuple[int, str]] = {}
        by_actual_owner_of_cand: dict[str, tuple[int, str]] = {}
        for idx, cand in enumerate(known_devices):
            nc = normalize_lldp_identity(cand)
            if not nc:
                continue
            item = (idx, nc)
            by_exact.setdefault(nc, item)
            if "." not in nc:
                by_short_cand.setdefault(nc, item)
            else:
                by_fqdn_cand_short.setdefault(nc.split(".", 1)[0], item)
            eo = alias_idx.owner_by_name.get(nc)
            if eo:
                by_expected_owner_of_cand.setdefault(eo, item)
            ao = alias_idx.actual_owner(nc)
            if ao:
                by_actual_owner_of_cand.setdefault(ao, item)
        self.by_exact = by_exact
        self.by_short_cand = by_short_cand
        self.by_fqdn_cand_short = by_fqdn_cand_short
        self.by_expected_owner_of_cand = by_expected_owner_of_cand
        self.by_actual_owner_of_cand = by_actual_owner_of_cand

    def resolve(self, name: str) -> str:
        norm = normalize_lldp_identity(name)
        if not norm:
            return ""
        hits: list[tuple[int, str]] = []
        if (h := self.by_exact.get(norm)) is not None:
            hits.append(h)
        if "." in norm:
            if (h := self.by_short_cand.get(norm.split(".", 1)[0])) is not None:
                hits.append(h)
        else:
            if (h := self.by_fqdn_cand_short.get(norm)) is not None:
                hits.append(h)
        ao = self.alias_idx.actual_owner(norm)
        if ao and (h := self.by_expected_owner_of_cand.get(ao)) is not None:
            hits.append(h)
        eo = self.alias_idx.owner_by_name.get(norm)
        if eo and (h := self.by_actual_owner_of_cand.get(eo)) is not None:
            hits.append(h)
        if hits:
            return min(hits, key=lambda pair: pair[0])[1]
        return norm.split(".", 1)[0] if "." in norm else norm


_KNOWN_DEV_INDEX_CACHE: list[tuple[object, int, _AliasLookupIndex, _KnownDeviceKeyIndex]] = []


def _canonical_dev_key(
    name: str,
    known_devices: Iterable[str],
    aliases: Mapping[str, frozenset[str]] | None,
) -> str:
    norm = normalize_lldp_identity(name)
    if not norm:
        return ""
    if isinstance(known_devices, (list, tuple, set, frozenset, dict)):
        alias_idx = _get_alias_index(aliases)
        size = len(known_devices)
        for c_obj, c_len, c_alias, c_idx in _KNOWN_DEV_INDEX_CACHE:
            if c_obj is known_devices and c_len == size and c_alias is alias_idx:
                return c_idx.resolve(name)
        built = _KnownDeviceKeyIndex(known_devices, alias_idx)
        _KNOWN_DEV_INDEX_CACHE.insert(0, (known_devices, size, alias_idx, built))
        if len(_KNOWN_DEV_INDEX_CACHE) > 16:
            _KNOWN_DEV_INDEX_CACHE.pop()
        return built.resolve(name)
    for cand in known_devices:
        if device_names_match(name, cand, aliases) or device_names_match(cand, name, aliases):
            return normalize_lldp_identity(cand)
    return norm.split(".", 1)[0] if "." in norm else norm


def _apply_eth_miswire_attribution(
    miswired_items: list[dict[str, object]],
    missing_items: list[dict[str, object]],
    undefined_items: list[dict[str, object]],
    *,
    known_devices: Sequence[str],
    aliases: Mapping[str, frozenset[str]] | None,
    inventory_patterns: Mapping[str, list[str]] | None,
    inventory_order: Sequence[str] | None,
    port_mapping_rules: Mapping[str, Mapping[str, str]] | None,
) -> tuple[dict[str, object], dict[int, tuple[str, str, str]]]:
    """Run `REQ18` attribution and annotate `miswired_items`, `missing_items`, and `undefined_items`."""
    mod = _load_attribution_module()
    default_meta: dict[str, object] = {
        "schema": "topology-miswire-attribution-v1",
        "counts": {"swap": 0, "spare_shift": 0, "splitter_flip": 0, "cautious_hints": 0, "groups": 0},
        "groups": [],
    }
    if mod is None or (not miswired_items and not missing_items):
        for item in (*miswired_items, *missing_items):
            item.setdefault("fix_group", "")
            item.setdefault("suggested_action", "")
        return default_meta, {}

    def norm_port_for(dev_name: str, port_name: str, is_sw: bool) -> str:
        if is_sw or not inventory_order:
            return normalize_interface(port_name)
        pats = dict(inventory_patterns or {})
        ord_list = list(inventory_order)
        role = resolve_inventory_device_type(dev_name, pats, ord_list)
        if role == "unknown":
            canon = _canonical_dev_key(dev_name, known_devices, aliases)
            if canon:
                role = resolve_inventory_device_type(canon, pats, ord_list)
        return normalize_interface(normalize_host_port(port_name, role=role, port_mapping_rules=port_mapping_rules))

    mis_inputs = []
    for idx, item in enumerate(miswired_items):
        is_sw_sw = str(item.get("link_type") or "") == "SW-SW"
        dev_a = str(item.get("device_a") or "")
        if_a = str(item.get("interface_a") or "")
        dev_b = str(item.get("device_b") or "")
        if_b = str(item.get("interface_b") or "")
        obs_a = item.get("observation_a") if isinstance(item.get("observation_a"), Mapping) else {}
        obs_b = item.get("observation_b") if isinstance(item.get("observation_b"), Mapping) else {}
        if str(item.get("status") or "") == "WRONG_HOST_MAC" and item.get("actual_peer_host") and item.get("actual_peer_port"):
            act_d = str(item.get("actual_peer_host") or "")
            act_p = str(item.get("actual_peer_port") or "")
        else:
            act_d = str(obs_a.get("remote_host") or item.get("actual_peer_host") or "")
            act_p = str(obs_a.get("remote_port") or item.get("actual_peer_port") or "")
        act_b_d = str(obs_b.get("remote_host") or "")
        act_b_p = str(obs_b.get("remote_port") or "")
        b_collected = True
        if is_sw_sw and not obs_b.get("oper"):
            b_collected = False
        mis_inputs.append(
            mod.MiswiredEdgeInput(
                index=idx,
                src_device=dev_a,
                src_port=if_a,
                src_key_device=_canonical_dev_key(dev_a, known_devices, aliases),
                src_key_port=normalize_interface(if_a),
                exp_dst_device=dev_b,
                exp_dst_port=if_b,
                exp_dst_key_device=_canonical_dev_key(dev_b, known_devices, aliases),
                exp_dst_key_port=norm_port_for(dev_b, if_b, is_sw_sw),
                act_dst_device=act_d,
                act_dst_port=act_p,
                act_dst_key_device=_canonical_dev_key(act_d, known_devices, aliases),
                act_dst_key_port=norm_port_for(act_d, act_p, is_sw_sw),
                act_src_from_b_device=act_b_d,
                act_src_from_b_port=act_b_p,
                act_src_from_b_key_device=_canonical_dev_key(act_b_d, known_devices, aliases),
                act_src_from_b_key_port=normalize_interface(act_b_p),
                is_sw_sw=is_sw_sw,
                b_collected=b_collected,
                evidence_confidence=str(item.get("evidence_confidence") or "per_port"),
            )
        )

    miss_inputs = []
    for idx, item in enumerate(missing_items):
        is_sw_sw = str(item.get("link_type") or "") == "SW-SW"
        dev_a = str(item.get("device_a") or "")
        if_a = str(item.get("interface_a") or "")
        dev_b = str(item.get("device_b") or "")
        if_b = str(item.get("interface_b") or "")
        st = str(item.get("status") or "")
        miss_inputs.append(
            mod.MissingEdgeInput(
                index=idx,
                src_device=dev_a,
                src_port=if_a,
                src_key_device=_canonical_dev_key(dev_a, known_devices, aliases),
                src_key_port=normalize_interface(if_a),
                exp_dst_device=dev_b,
                exp_dst_port=if_b,
                exp_dst_key_device=_canonical_dev_key(dev_b, known_devices, aliases),
                exp_dst_key_port=norm_port_for(dev_b, if_b, is_sw_sw),
                is_sw_sw=is_sw_sw,
                can_pair_spare=(st == "DOWN"),
            )
        )

    undef_inputs = []
    for idx, item in enumerate(undefined_items):
        dev_a = str(item.get("device_a") or "")
        if_a = str(item.get("interface_a") or "")
        dev_b = str(item.get("device_b") or "")
        if_b = str(item.get("interface_b") or "")
        undef_inputs.append(
            mod.UndefinedEdgeInput(
                index=idx,
                src_device=dev_a,
                src_port=if_a,
                src_key_device=_canonical_dev_key(dev_a, known_devices, aliases),
                src_key_port=normalize_interface(if_a),
                act_dst_device=dev_b,
                act_dst_port=if_b,
                act_dst_key_device=_canonical_dev_key(dev_b, known_devices, aliases),
                act_dst_key_port=norm_port_for(dev_b, if_b, False),
            )
        )

    summary = mod.attribute_topology_anomalies(
        miswired=mis_inputs,
        down=miss_inputs,
        undefined=undef_inputs,
    )

    by_dot_line: dict[int, tuple[str, str, str]] = {}
    for idx, item in enumerate(miswired_items):
        attr = summary.miswired.get(idx, mod.RowAttribution())
        item["fix_group"] = attr.fix_group
        item["suggested_action"] = attr.suggested_action
        if attr.pattern and "dot_line" in item:
            by_dot_line[int(item["dot_line"])] = (attr.fix_group, attr.suggested_action, attr.pattern)

    for idx, item in enumerate(missing_items):
        attr = summary.missing.get(idx, mod.RowAttribution())
        item["fix_group"] = attr.fix_group
        item["suggested_action"] = attr.suggested_action
        if attr.pattern and "dot_line" in item:
            by_dot_line[int(item["dot_line"])] = (attr.fix_group, attr.suggested_action, attr.pattern)

    for u_idx, note in summary.undefined_notes.items():
        if 0 <= u_idx < len(undefined_items):
            prev = str(undefined_items[u_idx].get("detail") or "")
            undefined_items[u_idx]["detail"] = f"{prev}; {note}" if prev else note

    return summary.to_metadata_dict(), by_dot_line


def write_report(
    output_dir: Path,
    archive: Path,
    dot: Path,
    results: list[LinkResult],
    unexpected: list[UnexpectedLink],
    warnings: list[str],
    links: list[ExpectedLink],
    snapshots: dict[str, dict[str, InterfaceState]],
    display_names: dict[str, str],
    eth_names: set[str],
    aliases: Mapping[str, frozenset[str]] | None = None,
    *,
    alias_snapshot: DeviceAliasSnapshot | None = None,
    location_payload: Mapping[str, object] | None = None,
    report_provenance: dict[str, str] | None = None,
    full_provenance: dict[str, object] | None = None,
    inventory_patterns: Mapping[str, list[str]] | None = None,
    inventory_order: Sequence[str] | None = None,
    port_mapping_rules: Mapping[str, Mapping[str, str]] | None = None,
    collected_at: float | None = None,
    display_archive: Path | None = None,
    display_dot: Path | None = None,
    activity_evidence_output: Path | None = None,
    activity_sources: dict[str, Path] | None = None,
    activity_source_sha256: dict[str, str] | None = None,
    activity_cycle_binding: dict | None = None,
    payload_output: Path | None = None,
    intra_rack_sha256: str | None = None,
    intra_rack_binding: dict[str, object] | None = None,
    project_dir: Path | None = None,
    allow_sim_sources: bool = False,
    network: str = "eth",
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    archive_base = re.sub(r"\.tar\.gz$|\.tgz$", "", archive.name, flags=re.I)
    prefix = "spx" if network == "spx" else "ethernet"
    output_path = output_dir / f"{archive_base}-{prefix}-topology-validation.xlsx"
    expected_endpoints = {
        endpoint_key(endpoint)
        for link in links for endpoint in (link.left, link.right)
    }
    expected_ep_idx = _ExpectedEndpointsIndex(expected_endpoints, aliases)

    def endpoint_is_expected(actual_device: str, actual_interface: str) -> bool:
        return expected_ep_idx.is_expected(actual_device, actual_interface)

    interface_status = []
    for device in sorted(snapshots, key=lambda item: natural_key(display_names.get(item, item))):
        for interface in sorted(snapshots[device], key=natural_key):
            state = snapshots[device][interface]
            interface_status.append({
                "device": display_names.get(device, device),
                **asdict(state),
                "in_p2p": endpoint_is_expected(device, state.name),
            })

    def endpoint_sort_key(endpoint: Endpoint) -> tuple[object, ...]:
        return natural_key(endpoint.device), natural_key(endpoint.interface)

    def ordered_pair(left: Endpoint, right: Endpoint) -> tuple[Endpoint, Endpoint]:
        if endpoint_sort_key(right) < endpoint_sort_key(left):
            return right, left
        return left, right

    sw_idx = _get_switch_set_index(eth_names, aliases)

    def is_known_eth_switch(device_name: str) -> bool:
        return sw_idx.contains(device_name)

    def state_fields(endpoint: Endpoint, *, fallback_host: str = "", fallback_port: str = "") -> dict[str, str]:
        snapshot_key = matching_snapshot_key(snapshots, endpoint.device, aliases)
        state = (
            snapshots.get(snapshot_key, {}).get(normalize_interface(endpoint.interface))
            if snapshot_key is not None else None
        )
        r_host = (state.remote_host if state else "") or fallback_host
        r_port = (state.remote_port if state else "") or fallback_port
        return {
            "admin": state.admin if state else "",
            "oper": state.oper if state else "",
            "remote_host": r_host,
            "remote_port": r_port,
        }

    p2p_links = []
    for link in links:
        left, right = ordered_pair(link.left, link.right)
        p2p_links.append({"left": asdict(left), "right": asdict(right), "line": link.line})
    p2p_links.sort(key=lambda item: (
        natural_key(item["left"]["device"]), natural_key(item["left"]["interface"]),
        natural_key(item["right"]["device"]), natural_key(item["right"]["interface"]),
    ))

    active_p2p_aliases = _extract_active_p2p_alias_norms(links, alias_snapshot, project_dir)
    wire_records: list[dict[str, object]] = []
    xlsx_records: list[dict[str, object]] = []
    for result in results:
        left = Endpoint(result.device_a, result.interface_a)
        right = Endpoint(result.device_b, result.interface_b)
        if result.link_type == "SW-OTHER":
            if not is_known_eth_switch(left.device) and is_known_eth_switch(right.device):
                left, right = right, left
        else:
            left, right = ordered_pair(left, right)
        # Never forge A Remote Host / A Remote Port on Loose_Matching_Links: keep raw observed values (e.g. `scout` or `""`).
        use_peer_fallback = (
            result.link_type == "SW-OTHER"
            and result.status not in LOOSE_SUCCESS_STATUSES
        )
        obs_a = state_fields(
            left,
            fallback_host=result.actual_peer_host if use_peer_fallback else "",
            fallback_port=result.actual_peer_port if use_peer_fallback else "",
        )
        base_record = {
            **asdict(result),
            "device_a": left.device,
            "interface_a": left.interface,
            "device_b": right.device,
            "interface_b": right.interface,
            "observation_a": obs_a,
            "observation_b": state_fields(right),
        }
        base_record.pop("host_conflict")
        base_record["category"] = result.category
        wire_records.append(base_record)
        xlsx_records.append({
            **base_record,
            "su_pod": resolve_eth_device_location(location_payload, left.device, alias_snapshot),
            "expected_dst_device_alias": format_expected_peer_aliases(
                right.device,
                alias_snapshot,
                active_p2p_names=active_p2p_aliases,
            ),
        })

    wire_records.sort(key=lambda item: (
        natural_key(str(item["device_a"])), natural_key(str(item["interface_a"])),
        natural_key(str(item["device_b"])), natural_key(str(item["device_b"]) and str(item["interface_b"])),
    ))
    xlsx_records.sort(key=lambda item: (
        _natural_location_sort_key(
            str(item["su_pod"]),
            is_air=str(item["device_a"]).upper().startswith("AIR-"),
        ),
        natural_key(str(item["device_a"])), natural_key(str(item["interface_a"])),
        natural_key(str(item["device_b"])), natural_key(str(item["interface_b"])),
    ))

    def partition(records):
        groups = {key: [] for key in (
            "matching_links", "loose_matching_links", "miswired_links", "down_links", "unconfirmed_links",
        )}
        for record in records:
            groups[record.pop("category")].append(record)
        return groups

    xlsx_groups = partition(xlsx_records)
    wire_groups = partition(wire_records)
    xlsx_undefined = [
        {
            **asdict(item),
            "oper_status": "up",
            "su_pod": resolve_eth_device_location(location_payload, item.device_a, alias_snapshot),
        }
        for item in unexpected
    ]
    xlsx_undefined.sort(key=lambda item: (
        _natural_location_sort_key(
            str(item["su_pod"]),
            is_air=str(item["device_a"]).upper().startswith("AIR-"),
        ),
        natural_key(str(item["device_a"])), natural_key(str(item["interface_a"])),
        natural_key(str(item["device_b"])), natural_key(str(item["interface_b"])),
    ))

    known_devs = list({
        *(ep.device for lk in links for ep in (lk.left, lk.right)),
        *display_names.values(),
    })
    attribution_meta, attr_by_dot_line = _apply_eth_miswire_attribution(
        xlsx_groups["miswired_links"],
        xlsx_groups["down_links"],
        xlsx_undefined,
        known_devices=known_devs,
        aliases=aliases,
        inventory_patterns=inventory_patterns,
        inventory_order=inventory_order,
        port_mapping_rules=port_mapping_rules,
    )
    for w_rec in wire_records:
        dl = w_rec.get("dot_line")
        if isinstance(dl, int) and dl in attr_by_dot_line:
            fg, sa, pat = attr_by_dot_line[dl]
            w_rec["fix_group"] = fg
            w_rec["suggested_action"] = sa
            w_rec["miswire_pattern"] = pat

    metadata: dict[str, object] = {
        "generated_local": datetime.now().astimezone().isoformat(timespec="seconds"),
        "network": network,
        "expected_dot": str(display_dot or dot),
        "collection_archive": str(display_archive or archive),
        "output": str(output_path),
        "collected_ethernet_switches": len(snapshots),
        "allow_sim_sources": bool(allow_sim_sources),
    }
    if intra_rack_binding is not None:
        metadata["intra_rack_binding"] = intra_rack_binding

    xlsx_report_provenance = report_provenance
    if xlsx_report_provenance is not None:
        if intra_rack_sha256:
            xlsx_report_provenance = {
                **xlsx_report_provenance,
                "lldp_prov_intra_rack_sha256": intra_rack_sha256,
            }
        try:
            from monitor.tools import link_id_ledger
            mon_dir = link_id_ledger.resolve_project_monitor_dir(output_path)
            if mon_dir is not None:
                fmap_file = link_id_ledger.fault_map_path(mon_dir, network)
                if fmap_file.is_file() and not fmap_file.is_symlink():
                    xlsx_report_provenance = {
                        **xlsx_report_provenance,
                        "lldp_prov_fault_map_sha256": _file_sha256(fmap_file),
                    }
        except ImportError:
            pass

    reuse_existing_report = (
        xlsx_report_provenance is not None
        and output_path.is_file()
        and read_eth_report_provenance(output_path) == xlsx_report_provenance
    )

    if reuse_existing_report:
        print(f"[SKIPPED] Result byte provenance is current: {output_path}")
    else:
        xlsx_payload: dict[str, object] = {
            "metadata": metadata,
            "p2p_links": p2p_links,
            "interface_status": interface_status,
            **xlsx_groups,
            "analyzed_links_count": len(results),
            "undefined_links": xlsx_undefined,
            "miswire_attribution": attribution_meta,
            "warnings": warnings,
        }
        if xlsx_report_provenance is not None:
            xlsx_payload["provenance"] = xlsx_report_provenance

        builder = TOOL_DIR / "build_report.py"
        if not builder.is_file():
            raise ValueError(f"XLSX report builder not found: {builder}")
        temp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", suffix=".json", delete=False
            ) as stream:
                json.dump(xlsx_payload, stream, ensure_ascii=False, allow_nan=False)
                temp_path = Path(stream.name)
            completed = subprocess.run(
                [sys.executable, str(builder), str(temp_path), str(output_path)],
                text=True,
                capture_output=True,
                check=False,
            )
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip()
            raise ValueError(f"XLSX generation failed: {detail}")
        if not output_path.is_file():
            raise ValueError(f"XLSX builder did not create: {output_path}")

    if payload_output is not None:
        epoch = (
            collected_at
            if collected_at is not None
            else resolve_collection_epoch(display_archive or archive)
        )
        lldpq_rows = sorted(
            (_lldpq_wire_row(record, aliases) for record in wire_records),
            key=lambda row: (
                str(row["local_device"]).casefold(),
                str(row["local_port"]),
                str(row["expected_device"]).casefold(),
                str(row["expected_port"]),
            ),
        )
        seen_identities = [
            (
                str(row["local_device"]).casefold(),
                str(row["local_port"]),
                str(row["expected_device"]).casefold(),
                str(row["expected_port"]),
            )
            for row in lldpq_rows
        ]
        if len(set(seen_identities)) != len(seen_identities):
            raise ValueError("LLDP analysis result repeats a planned link")

        wire_payload: dict[str, object] = {
            "schema_version": 1,
            "domain": "lldp_results",
            "collection_status": "complete",
            "generated_at": epoch,
            "row_count": len(lldpq_rows),
            "rows": lldpq_rows,
            "metadata": metadata,
            "p2p_links": p2p_links,
            "interface_status": interface_status,
            **wire_groups,
            "missing_links": wire_groups["down_links"],
            "undefined_links": [asdict(item) for item in unexpected],
            "miswire_attribution": attribution_meta,
            "warnings": warnings,
        }
        if full_provenance is not None:
            wire_payload["provenance"] = full_provenance
        _assert_no_display_columns_in_wire(wire_payload)
        write_payload_json(wire_payload, payload_output)

    if activity_evidence_output is not None:
        if activity_sources is None or activity_source_sha256 is None:
            raise ValueError("activity evidence source snapshots are missing")
        if str(WORKSPACE) not in sys.path:
            sys.path.insert(0, str(WORKSPACE))
        from monitor.tools.issue_tracker_activity_source import (  # noqa: E402
            write_eth_activity_evidence,
        )
        compat_records = []
        for rec in wire_records:
            st = str(rec.get("status") or "")
            mapped_st = (
                "CONFIRMED_SW_SIDE"
                if st == "CONFIRMED_HOST_MAC"
                else "WRONG_PEER"
                if st == "WRONG_HOST_MAC"
                else st
            )
            compat_records.append({**rec, "status": mapped_st})
        write_eth_activity_evidence(
            activity_evidence_output,
            sources=activity_sources,
            source_sha256=activity_source_sha256,
            report_path=output_path,
            result_records=compat_records,
            cycle_binding=activity_cycle_binding,
        )
    return output_path


def write_payload_json(payload: dict, destination: Path) -> None:
    _assert_no_display_columns_in_wire(payload)
    destination = destination.expanduser().absolute()
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=".payload.", suffix=".json", dir=destination.parent,
    )
    try:
        os.fchmod(descriptor, 0o644)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=1, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def default_output_directory(project: Path | None = None) -> Path:
    """Select the explicit project first; a managed link must agree with tools/project-files."""
    from tools.project_pointer import tools_output_directory
    return tools_output_directory(WORKSPACE, "99-output-p2p", project=project)


def associated_archive_directory(output_directory: Path) -> Path:
    """Find the Ethernet collection directory belonging to an output tree."""
    output_directory = output_directory.expanduser().resolve()
    project_archive = output_directory.parent / "99-output-monitor" / "ethernet" / "eth-info"
    if output_directory.name == "99-output-p2p" and output_directory.parent.parent.name == "DAY0-Prepare":
        return project_archive
    candidates = (
        project_archive,
        WORKSPACE / "ethernet" / "monitor" / "eth-info",
        TOOL_DIR / "99-output-monitor" / "ethernet" / "eth-info",
        CUMULUS_P2P_DIR / "eth-info",
        TOOL_DIR / "eth-info",
    )
    return next((candidate for candidate in candidates if candidate.is_dir()), candidates[0])


def _default_alias_path() -> Path:
    legacy_json = TOOL_DIR / "04-lldp-device-aliases.json"
    if legacy_json.exists():
        return legacy_json
    return WORKSPACE / "ethernet" / "monitor" / "04-device-aliases.csv"


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Compare an expected *-lldpq.dot with nv show interface and host interface data. "
                    "Run directly from tools/ to use the active project-files.",
        allow_abbrev=False,
    )
    parser.add_argument("--network", choices=("eth", "spx"), default="eth",
                        help="核线网络，取值 eth 或 spx，默认 eth。SPX 需要项目交换机总表。")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        type=Path,
        default=None,
        action=_ExplicitTrackAction,
        help="explicit DAY0 project directory for p2p-rules/*, 04-device-aliases.csv, and 04-host-interfaces.csv",
    )
    parser.add_argument(
        "--dot",
        type=Path,
        action=_ExplicitTrackAction,
        help="expected LLDPq DOT (default: unique 99-output-p2p/*-lldpq.dot)",
    )
    parser.add_argument(
        "--archive",
        type=Path,
        action=_ExplicitTrackAction,
        help="collection tar.gz (default: latest qualified archive in eth-info)",
    )
    parser.add_argument(
        "--archive-dir",
        dest="archive_dir",
        type=Path,
        default=None,
        action=_ExplicitTrackAction,
        help=(
            "directory containing Ethernet tar.gz snapshots "
            "(default: current project's setup-managed eth-info)"
        ),
    )
    parser.add_argument(
        "--eth-info",
        dest="archive_dir",
        type=Path,
        default=None,
        action=_ExplicitTrackAction,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--environment",
        choices=("air", "prod"),
        default=None,
        action=_ExplicitTrackAction,
        help="collection environment filter/check (prod or air)",
    )
    parser.add_argument(
        "--inventory-rules",
        "--inventory",
        dest="inventory",
        type=Path,
        default=CUMULUS_P2P_DIR / "01-inventory.log",
        action=_ExplicitTrackAction,
        help="inventory rules (01-inventory.log) used to classify Eth-SW and host roles",
    )
    parser.add_argument(
        "--port-mapping-rules",
        dest="port_mapping_rules",
        type=Path,
        default=None,
        action=_ExplicitTrackAction,
        help="optional 02-port-mapping.log rules normalizing P2P and host OS port labels",
    )
    parser.add_argument(
        "--host-interfaces",
        dest="host_interfaces",
        type=Path,
        default=None,
        action=_ExplicitTrackAction,
        help="optional project 04-host-interfaces.csv for non-LLDP host FDB/ARP/Bond verification",
    )
    parser.add_argument(
        "--device-aliases",
        type=Path,
        default=_default_alias_path(),
        action=_ExplicitTrackAction,
        help="project 04-device-aliases.csv (or legacy schema-1 .json alias file)",
    )
    parser.add_argument(
        "--location-json",
        type=Path,
        default=None,
        action=_ExplicitTrackAction,
        help="BasicData <p2p_stem>-location.json mapping devices to SU/POD/Core",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        action=_ExplicitTrackAction,
        help="report directory (default: selected project or tools/project-files/99-output-p2p)",
    )
    parser.add_argument(
        "--activity-evidence-output",
        type=Path,
        action=_ExplicitTrackAction,
        help=(
            "write a local four-input Ethernet observation sidecar; "
            "not a qualified collection cycle"
        ),
    )
    parser.add_argument(
        "--worker-context-fd",
        type=int,
        action=_ExplicitTrackAction,
        help="inherited worker context FD for an ETH cycle-bound observation",
    )
    parser.add_argument(
        "--payload-json",
        type=Path,
        action=_ExplicitTrackAction,
        help=(
            "write atomic wire-format LLDPQ sync JSON (eth-lldpq.json) from the "
            "same single analysis pass"
        ),
    )
    parser.add_argument(
        "--collected-epoch",
        type=float,
        default=None,
        action=_ExplicitTrackAction,
        help="explicit UTC collection timestamp (seconds) for --payload-json",
    )
    parser.add_argument(
        "--allow-sim-sources",
        dest="allow_sim_sources",
        action="store_true",
        default=False,
        help=(
            "允许启用 04-host-interfaces.csv 中的 oem_lom_sim / *_sim 仿真来源行。"
            "取值格式：布尔开关。默认关闭（生产严格跳过仿真行并记录 [sim_source_ignored] 告警）；"
            "亦可通过环境变量 HTTP_ALLOW_SIM_SOURCES=1 显式启用。"
        ),
    )
    return parser


def _reject_retired_lldp_flags(parser: argparse.ArgumentParser, argv: Sequence[str]) -> None:
    if "-h" in argv or "--help" in argv:
        return
    for tok in argv:
        if tok == "--":
            break
        opt = tok.split("=", 1)[0] if tok.startswith("--") and "=" in tok else tok
        if opt in {"-v", "--verbose"}:
            parser.exit(2, f"{parser.prog}: error: -v/--verbose 已在 v3.1.22 统一移除（收到 {opt}）\n")
        if opt == "--strict-lldp":
            parser.exit(2, f"{parser.prog}: error: 无作用历史开关 --strict-lldp 已在 v3.1.22 退役（收到 {opt}）\n")


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = _build_arg_parser()
    eff = sys.argv[1:] if argv is None else list(argv)
    _reject_retired_lldp_flags(parser, eff)
    ns = parser.parse_args(eff)
    if not hasattr(ns, "_explicit_options"):
        ns._explicit_options = set()
    return ns


def _discover_project_location_json(
    output_dir: Path,
    dot: Path,
    project_dir: Path | None,
) -> tuple[Path | None, str | None]:
    expected_p2p_sha: str | None = None
    p2p_stem: str | None = None
    if project_dir is not None and (project_dir / "p2p.xlsx").is_file():
        real_p2p = (project_dir / "p2p.xlsx").resolve(strict=True)
        p2p_stem = real_p2p.stem
        expected_p2p_sha = _file_sha256(real_p2p)
    elif dot.name.casefold().endswith("-lldpq.dot"):
        p2p_stem = dot.name[:-len("-lldpq.dot")]
    elif dot.name.casefold().endswith("-air.dot"):
        p2p_stem = dot.name[:-len("-air.dot")]

    if not p2p_stem:
        return (None, None)
    candidate = output_dir / f"{p2p_stem}-location.json"
    if os.path.lexists(candidate):
        return (candidate, expected_p2p_sha)
    return (None, None)


def main(argv: Iterable[str] | None = None) -> int:
    parser = _build_arg_parser()
    eff_argv = sys.argv[1:] if argv is None else list(argv)
    _reject_retired_lldp_flags(parser, eff_argv)
    args = parser.parse_args(eff_argv)
    explicit: set[str] = getattr(args, "_explicit_options", set())
    managed = is_managed_entrypoint()

    direct_tools = (
        Path.cwd() == WORKSPACE / "tools"
        and Path(os.path.abspath(sys.argv[0])) == Path(__file__).resolve()
        and (WORKSPACE / "tools/project-files").is_symlink()
    )
    if (
        not managed and not direct_tools
        and args.worker_context_fd is None
        and not (explicit & {"dot", "archive", "archive_dir", "output_dir", "project_dir"})
    ):
        print(parser.format_usage().strip(), file=sys.stderr)
        print(
            "ERROR: refusing to assume active project authority when invoked directly "
            f"via {Path(__file__).name}; run `{WORKSPACE / 'ethernet/monitor/analyze-tool'}` "
            "for the active setup project, or supply explicit --dot/--archive/--output-dir.",
            file=sys.stderr,
        )
        return 2

    try:
        cycle_binding = None
        activity_context = None
        if args.network == "spx" and (args.worker_context_fd is not None or args.activity_evidence_output):
            raise ValueError("Ethernet issue tracker activity cannot use SPX snapshots")
        if args.worker_context_fd is not None:
            if args.activity_evidence_output is not None or args.archive is None:
                raise ValueError("worker activity requires exact archive and FD-owned output")
            if str(WORKSPACE) not in sys.path:
                sys.path.insert(0, str(WORKSPACE))
            from monitor.tools.issue_tracker_activity_source import (  # noqa: E402
                read_worker_eth_activity_context_fd,
            )
            activity_context, cycle_binding = read_worker_eth_activity_context_fd(
                args.worker_context_fd,
            )
            args.activity_evidence_output = Path(
                activity_context["activity"]["sidecar_path"]
            )

        if activity_context is not None:
            alias_authority: Path | None = Path(
                activity_context["activity"]["sources"]["device_aliases"]["path"]
            )
        elif "device_aliases" in explicit:
            alias_authority = args.device_aliases.expanduser().absolute()
        else:
            alias_authority = None

        # Pre-validate explicit alias authority early (before resolving default outputs or reading inputs).
        if alias_authority is not None and args.activity_evidence_output is None:
            if alias_authority.suffix.casefold() != ".csv" and not alias_authority.is_file():
                raise ValueError(f"LLDP alias authority file not found: {alias_authority}")
            load_alias_snapshot(
                alias_authority,
                allow_missing_csv=True,
                from_worker_context=(activity_context is not None),
            )

        explicit_project_dir: Path | None = None
        if "project_dir" in explicit and args.project_dir is not None:
            explicit_project_dir = args.project_dir.expanduser().resolve()
            if not explicit_project_dir.is_dir():
                raise ValueError(f"project directory not found: {explicit_project_dir}")

        if "output_dir" in explicit:
            output_dir = args.output_dir.expanduser().resolve()
        elif explicit_project_dir is not None:
            output_dir = default_output_directory(project=explicit_project_dir)
        elif managed:
            managed_out = WORKSPACE / "ethernet" / "monitor" / "99-output-p2p"
            if not managed_out.is_dir():
                raise ValueError(
                    f"setup-managed 99-output-p2p directory is missing: {managed_out}; "
                    "rerun DAY0-Prepare/01-a-setup.py"
                )
            output_dir = managed_out.resolve(strict=True)
            if os.path.lexists(WORKSPACE / "tools/project-files") and output_dir != default_output_directory():
                raise ValueError("Ethernet monitor output differs from tools/project-files/99-output-p2p")
        else:
            from tools.project_pointer import p2p_input_project
            output_dir = default_output_directory(project=p2p_input_project(args.dot) if args.dot else None)

        project_dir = explicit_project_dir or (
            output_dir.parent
            if output_dir.name == "99-output-p2p" and (output_dir.parent / "p2p-rules").is_dir()
            else None
        )

        dot = (
            Path(activity_context["activity"]["sources"]["dot"]["path"])
            if activity_context is not None
            else args.dot.expanduser().resolve()
            if ("dot" in explicit and args.dot is not None)
            else discover_dot(output_dir, environment=args.environment).resolve()
        )
        if not dot.is_file():
            raise ValueError(f"DOT file not found: {dot}")

        target_env = (
            args.environment
            if args.environment is not None
            else "air"
            if dot.name.casefold().endswith("-air.dot")
            else "prod"
            if dot.name.casefold().endswith("-lldpq.dot")
            else None
        )

        dot_project_dir = (
            dot.parent.parent
            if dot.parent.name == "99-output-p2p" and (dot.parent.parent / "p2p-rules").is_dir()
            else None
        )
        effective_project_dir = project_dir or dot_project_dir

        if alias_authority is None:
            if managed:
                alias_authority = WORKSPACE / "ethernet" / "monitor" / "04-device-aliases.csv"
            elif effective_project_dir is not None and os.path.lexists(effective_project_dir / "04-device-aliases.csv"):
                alias_authority = effective_project_dir / "04-device-aliases.csv"
            elif (TOOL_DIR / "04-lldp-device-aliases.json").is_file():
                alias_authority = (TOOL_DIR / "04-lldp-device-aliases.json").resolve()

        if activity_context is not None:
            inventory = Path(activity_context["activity"]["sources"]["inventory"]["path"])
        elif "inventory" in explicit:
            inventory = args.inventory.expanduser().resolve()
        elif effective_project_dir is not None and (effective_project_dir / "p2p-rules" / "01-inventory.log").is_file():
            inventory = (effective_project_dir / "p2p-rules" / "01-inventory.log").resolve()
        else:
            inventory = args.inventory.expanduser().resolve()
        if not inventory.is_file():
            raise ValueError(f"inventory file not found: {inventory}")

        if effective_project_dir is None:
            if inventory.parent.name == "p2p-rules" and inventory.parent.parent.is_dir():
                effective_project_dir = inventory.parent.parent.resolve()
            elif alias_authority is not None and alias_authority.name == "04-device-aliases.csv":
                alias_parent = alias_authority.resolve(strict=False).parent
                if alias_parent.is_dir() and any(
                    (alias_parent / m).exists() for m in ("p2p-rules", "01-global.yaml", "02-devices_config.csv", "99-output-p2p")
                ):
                    effective_project_dir = alias_parent

        if "port_mapping_rules" in explicit and args.port_mapping_rules is not None:
            port_map_path: Path | None = args.port_mapping_rules.expanduser().resolve()
            if not port_map_path.is_file():
                raise ValueError(f"port-mapping rules file not found: {port_map_path}")
        elif effective_project_dir is not None and (effective_project_dir / "p2p-rules" / "02-port-mapping.log").is_file():
            port_map_path = (effective_project_dir / "p2p-rules" / "02-port-mapping.log").resolve()
        else:
            port_map_path = None

        splitter_rule_path = (
            (effective_project_dir / "p2p-rules" / "03-splitter.log").resolve()
            if effective_project_dir is not None and (effective_project_dir / "p2p-rules" / "03-splitter.log").is_file()
            else None
        )

        if "host_interfaces" in explicit and args.host_interfaces is not None:
            host_ifaces_path: Path | None = args.host_interfaces.expanduser().resolve()
            if not host_ifaces_path.is_file():
                raise ValueError(f"host interfaces CSV not found: {host_ifaces_path}")
        elif effective_project_dir is not None:
            host_ifaces_path = effective_project_dir / HOST_INTERFACES_FILENAME
        else:
            host_ifaces_path = None

        collection_meta: dict[str, object] | None = None
        if "archive" in explicit and args.archive is not None:
            archive = args.archive.expanduser().resolve()
            if not archive.is_file():
                raise ValueError(f"archive file not found: {archive}")
            if args.environment is not None or _parse_done_sidecar(archive) is not None:
                ok, reason, collection_meta = inspect_archive_qualification(
                    archive,
                    expected_environment=target_env if args.environment is not None else None,
                    project_dir=project_dir if managed else None,
                    require_collection_json=(args.environment is not None),
                )
                if not ok:
                    raise ValueError(f"unqualified Ethernet archive {archive}: {reason}")
        else:
            if "archive_dir" in explicit and args.archive_dir is not None:
                archive_dir = args.archive_dir.expanduser().resolve()
            elif args.network == "spx" and effective_project_dir is not None:
                archive_dir = effective_project_dir / "99-output-monitor/spectrumX/spx-info"
            elif managed and (WORKSPACE / "ethernet" / "monitor" / "eth-info").is_dir():
                archive_dir = (WORKSPACE / "ethernet" / "monitor" / "eth-info").resolve()
            else:
                archive_dir = associated_archive_directory(output_dir)
            archive = discover_latest_archive(
                archive_dir,
                environment=target_env,
                project_dir=project_dir,
                require_collection_json=(args.environment is not None),
            )
            _ok, _reason, collection_meta = inspect_archive_qualification(
                archive,
                expected_environment=target_env,
                project_dir=project_dir,
                require_collection_json=False,
            )

        expected_p2p_sha: str | None = None
        if "location_json" in explicit and args.location_json is not None:
            location_path: Path | None = args.location_json.expanduser().absolute()
        elif activity_context is None:
            location_path, expected_p2p_sha = _discover_project_location_json(
                output_dir, dot, effective_project_dir,
            )
        else:
            location_path = None

        location_payload: dict[str, object] | None = None
        location_sha256 = "missing"
        if location_path is not None:
            location_payload = _load_location_payload(
                location_path, expected_p2p_sha256=expected_p2p_sha,
            )
            location_sha256 = _file_sha256(location_path)

        if args.activity_evidence_output is not None:
            if alias_authority is None or not alias_authority.is_file():
                raise ValueError(f"LLDP alias authority file not found: {alias_authority}")

        if "archive" not in explicit or args.archive is None:
            # Linking is an output write; missing inputs above must leave zero artifacts.
            archive = link_archive_input(archive, output_dir)

        with ExitStack() as stack:
            source_paths: dict[str, Path] | None = None
            source_sha256: dict[str, str] | None = None
            consumed_dot = dot
            consumed_archive = archive
            consumed_inventory = inventory
            consumed_aliases = alias_authority

            if args.activity_evidence_output is not None:
                assert alias_authority is not None
                source_paths = {
                    "dot": dot,
                    "archive": archive,
                    "inventory": inventory,
                    "device_aliases": alias_authority,
                }
                directory = Path(stack.enter_context(
                    tempfile.TemporaryDirectory(prefix="lldp-evidence-inputs-"),
                ))
                source_sha256 = {}
                consumed_map: dict[str, Path] = {}
                for role, source in source_paths.items():
                    private_role = directory / role
                    private_role.mkdir(mode=0o700)
                    consumed_map[role], source_sha256[role] = freeze_evidence_input(
                        source, private_role,
                    )
                consumed_dot = consumed_map["dot"]
                consumed_archive = consumed_map["archive"]
                consumed_inventory = consumed_map["inventory"]
                consumed_aliases = consumed_map["device_aliases"]

            initial_alias_snapshot = (
                load_alias_snapshot(
                    consumed_aliases,
                    allow_missing_csv=True,
                    from_worker_context=(activity_context is not None),
                )
                if consumed_aliases is not None
                else _empty_alias_snapshot()
            )

            links = parse_dot(consumed_dot)
            intra_rack_sha256: str | None = None
            intra_rack_binding: dict[str, object] | None = None
            if effective_project_dir is not None and target_env != "air":
                try:
                    from ztp.tools import p2p_standardize as _p2p_std
                except ImportError:
                    _p2p_std = None  # type: ignore[assignment]
                if _p2p_std is not None:
                    raw_ir_links: list[tuple[str, str, str, str]] = []
                    ir_report: dict[str, object] | None = None
                    ir_wb = _p2p_std.discover_latest_intra_rack_workbook(effective_project_dir)
                    if ir_wb is not None:
                        intra_rack_sha256 = _file_sha256(ir_wb)
                        if hasattr(_p2p_std, "inspect_intra_rack_binding"):
                            ir_report = _p2p_std.inspect_intra_rack_binding(
                                ir_wb,
                                project_dir=effective_project_dir,
                                allow_plain_link_sheets=True,
                            )
                            raw_ir_links = list(ir_report.get("links") or ())  # type: ignore[arg-type]
                        else:
                            raw_ir_links = _p2p_std.load_intra_rack_links(
                                ir_wb,
                                project_dir=effective_project_dir,
                                allow_plain_link_sheets=True,
                            )
                    elif (effective_project_dir / "p2p.xlsx").is_file():
                        try:
                            main_p2p = (effective_project_dir / "p2p.xlsx").resolve(strict=True)
                            if hasattr(_p2p_std, "inspect_intra_rack_binding"):
                                ir_report = _p2p_std.inspect_intra_rack_binding(
                                    main_p2p,
                                    project_dir=effective_project_dir,
                                    allow_plain_link_sheets=False,
                                )
                                raw_ir_links = list(ir_report.get("links") or ())  # type: ignore[arg-type]
                            else:
                                raw_ir_links = _p2p_std.load_intra_rack_links(
                                    main_p2p,
                                    project_dir=effective_project_dir,
                                    allow_plain_link_sheets=False,
                                )
                            if raw_ir_links:
                                intra_rack_sha256 = _file_sha256(main_p2p)
                        except Exception:
                            raw_ir_links = []
                            ir_report = None
                    if ir_report is not None:
                        racks_map = ir_report.get("racks") if isinstance(ir_report.get("racks"), Mapping) else {}
                        diags_list = [str(d) for d in (ir_report.get("diagnostics") or ()) if str(d).strip()]  # type: ignore[union-attr]
                        if racks_map or diags_list:
                            total_racks = len(racks_map)
                            complete_racks = sum(
                                1 for r_info in racks_map.values()
                                if isinstance(r_info, Mapping) and r_info.get("complete") is True
                            )
                            incomplete_racks = total_racks - complete_racks
                            unbound_slots = sum(
                                len(r_info.get("missing_slots") or ())
                                for r_info in racks_map.values()
                                if isinstance(r_info, Mapping)
                            )
                            print(
                                f"[INTRA-RACK] racks={total_racks} complete={complete_racks} "
                                f"incomplete={incomplete_racks} links={len(raw_ir_links)}"
                            )
                            for diag_msg in diags_list:
                                print(f"[INTRA-RACK] WARN: {diag_msg}")
                            intra_rack_binding = {
                                "total_racks": total_racks,
                                "complete_racks": complete_racks,
                                "incomplete_racks": incomplete_racks,
                                "unbound_slots": unbound_slots,
                                "diagnostics": diags_list,
                            }
                    if raw_ir_links:
                        seen_exact_eps = {
                            endpoint_key(ep) for lk in links for ep in (lk.left, lk.right)
                        }
                        seen_short_eps = {
                            (normalize_device(ep.device).split(".", 1)[0], normalize_interface(ep.interface))
                            for lk in links for ep in (lk.left, lk.right)
                        }
                        next_line = max((lk.line for lk in links), default=0) + 1
                        for tor_sw, sw_port, peer_dev, peer_port in raw_ir_links:
                            left_ep = Endpoint(tor_sw, sw_port)
                            right_ep = Endpoint(peer_dev, peer_port)
                            lk_exact = endpoint_key(left_ep)
                            lk_short = (normalize_device(tor_sw).split(".", 1)[0], normalize_interface(sw_port))
                            if lk_exact in seen_exact_eps or lk_short in seen_short_eps:
                                continue
                            seen_exact_eps.add(lk_exact)
                            seen_short_eps.add(lk_short)
                            links.append(ExpectedLink(left_ep, right_ep, next_line))
                            next_line += 1

            dot_canonicals = {
                ep.device for link in links for ep in (link.left, link.right)
            }
            if (
                consumed_aliases is not None
                and consumed_aliases.suffix.casefold() == ".csv"
                and initial_alias_snapshot.state == "loaded"
            ):
                alias_snapshot = load_alias_snapshot(
                    consumed_aliases,
                    allow_missing_csv=True,
                    known_canonicals=dot_canonicals,
                )
            else:
                alias_snapshot = initial_alias_snapshot

            base_aliases = project_aliases(alias_snapshot.canonical_to_aliases, dot_canonicals)
            try:
                from tools.project_contract import validation_switch_networks
            except ImportError:
                switch_networks = {}
            else:
                switch_networks = validation_switch_networks(effective_project_dir)
            all_links = links
            split = "spx" in switch_networks.values() or args.network == "spx"
            if split:
                links = network_planned_links(all_links, args.network, switch_networks, base_aliases)
                if not links:
                    raise ValueError(f"no {args.network.upper()} planned links in {dot}")
            snapshots, display_names, warnings = archive_snapshots(consumed_archive)
            switch_l2_states = _get_cached_l2_states(consumed_archive)
            if split:
                membership = _switch_membership(switch_networks, base_aliases)
                snapshots = {key: rows for key, rows in snapshots.items() if membership(key) == args.network}
                if not snapshots:
                    raise ValueError(f"no {args.network.upper()} switch snapshots in {archive}")
                display_names = {key: name for key, name in display_names.items() if key in snapshots}
                switch_l2_states = {key: rows for key, rows in switch_l2_states.items() if key in snapshots}
            for diag in alias_snapshot.diagnostics:
                alias_label = consumed_aliases.name if consumed_aliases is not None else "04-device-aliases.csv"
                warnings.append(f"{alias_label}:{diag.lineno} [{diag.reason}] {diag.message}")

            eff_allow_sim_sources = bool(
                getattr(args, "allow_sim_sources", False)
                or os.environ.get("HTTP_ALLOW_SIM_SOURCES") == "1"
            )
            patterns, order = load_inventory(consumed_inventory)
            port_map_rules = load_port_mapping_rules(port_map_path)
            host_index, hi_warnings = load_host_interfaces_index(
                host_ifaces_path,
                inventory_patterns=patterns,
                inventory_order=order,
                port_mapping_rules=port_map_rules,
                aliases=base_aliases,
                allow_sim_sources=eff_allow_sim_sources,
            )
            warnings.extend(hi_warnings)
            for warning in hi_warnings:
                if "[duplicate_host_mac]" in warning:
                    print(f"[WARN] {warning}", file=sys.stderr)
            arp_mac_map = _build_fabric_arp_mac_to_entries(host_index, switch_l2_states)

            eth_names = {
                normalize_device(endpoint.device)
                for link in links for endpoint in (link.left, link.right)
                if device_type(endpoint.device, patterns, order).casefold() == "eth-sw"
            }
            # A collected .info file is authoritative evidence that the endpoint is
            # an Ethernet switch, even when its name does not match inventory globs.
            if split:
                eth_names = {name for name, net in switch_networks.items() if net == args.network}
                eth_names.update(ep.device for link in links for ep in (link.left, link.right)
                                 if membership(ep.device) == args.network)
            eth_names.update(snapshots)

            aliases = _augment_aliases_with_in_pass_host_bindings(
                links,
                snapshots,
                eth_names,
                base_aliases,
                host_index,
                patterns,
                order,
                port_map_rules,
            )

            # Group planned peers per `(switch_snapshot_key, bond_norm)` for multi-member bond checks,
            # and precompute per-host planned data ports + high-speed `<dev_mac>` counts (`P0-2`).
            sw_idx = _get_switch_set_index(eth_names, aliases)
            bond_expected_peers: dict[tuple[str, str], list[Endpoint]] = {}
            planned_names = {
                normalize_lldp_identity(ep.device).split(".", 1)[0]
                for lk in all_links for ep in (lk.left, lk.right)
            }
            planned_data_ports_by_host: dict[str, set[str]] = {}
            for lk in links:
                for loc_ep, pr_ep in ((lk.left, lk.right), (lk.right, lk.left)):
                    if not sw_idx.contains(pr_ep.device):
                        p_if = normalize_interface(pr_ep.interface)
                        if p_if and p_if not in _OOB_HOST_IFACES:
                            h_norm = normalize_lldp_identity(pr_ep.device)
                            if h_norm:
                                planned_data_ports_by_host.setdefault(h_norm, set()).add(p_if)
                                planned_data_ports_by_host.setdefault(h_norm.split(".", 1)[0], set()).add(p_if)
                    sk = matching_snapshot_key(snapshots, loc_ep.device, aliases)
                    if sk is None or sw_idx.contains(pr_ep.device):
                        continue
                    l2_sw = switch_l2_states.get(sk)
                    if l2_sw is None:
                        continue
                    b_norm = l2_sw.port_to_bond.get(normalize_interface(loc_ep.interface))
                    if b_norm:
                        bond_expected_peers.setdefault((sk, b_norm), []).append(pr_ep)

            bmc_hs_dev_macs: dict[str, set[str]] = {}
            for sw_name, sw_ifaces in snapshots.items():
                for if_st in sw_ifaces.values():
                    if if_st.oper.casefold() != "up" or not if_st.remote_host or not _is_high_speed_switch_port(sw_name, if_st):
                        continue
                    bf_m = _BF_FIRMWARE_NODE_RE.fullmatch(if_st.remote_host.strip())
                    if bf_m is None:
                        continue
                    b_mac = _valid_unicast_mac(bf_m.group(1).replace("-", ":"))
                    d_mac = _valid_unicast_mac(bf_m.group(2).replace("-", ":"))
                    if b_mac and d_mac:
                        bmc_hs_dev_macs.setdefault(b_mac, set()).add(d_mac)

            results = [
                result for link in links
                if (
                    result := analyze_link(
                        link,
                        snapshots,
                        eth_names,
                        aliases,
                        planned_names=planned_names,
                        inventory_patterns=patterns,
                        inventory_order=order,
                        port_mapping_rules=port_map_rules,
                        host_index=host_index,
                        switch_l2_states=switch_l2_states,
                        arp_mac_map=arp_mac_map,
                        bond_expected_peers=bond_expected_peers,
                        planned_data_ports_by_host=planned_data_ports_by_host,
                        bmc_hs_dev_macs=bmc_hs_dev_macs,
                    )
                ) is not None
            ]
            # A remote management endpoint assigned to ETH is not an extra SPX observation.
            expected = {canonical_link(link.left, link.right) for link in all_links}
            unexpected = unexpected_lldp(
                snapshots,
                expected,
                display_names,
                aliases,
                host_index=host_index,
                switch_l2_states=switch_l2_states,
                arp_mac_map=arp_mac_map,
            )

            provenance_bundle = _compute_eth_provenance_bundle(
                network=args.network,
                switch_networks=switch_networks,
                archive=consumed_archive,
                archive_sha256=(
                    source_sha256["archive"]
                    if source_sha256 is not None
                    else _file_sha256(consumed_archive)
                ),
                dot=consumed_dot,
                dot_sha256=(
                    source_sha256["dot"]
                    if source_sha256 is not None
                    else _file_sha256(consumed_dot)
                ),
                project_dir=effective_project_dir,
                inventory_rule=consumed_inventory,
                inventory_sha256=(
                    source_sha256["inventory"]
                    if source_sha256 is not None
                    else _file_sha256(consumed_inventory)
                ),
                port_mapping_rule=port_map_path,
                splitter_rule=splitter_rule_path,
                aliases_sha256=alias_snapshot.sha256 or "missing",
                host_interfaces=host_ifaces_path,
                host_interfaces_sha256=host_index.sha256 if host_index.present else "missing",
                location_sha256=location_sha256,
                allow_sim_sources=eff_allow_sim_sources,
            )
            report_provenance = dict(provenance_bundle["report_properties"])  # type: ignore[arg-type]

            collected_epoch = resolve_collection_epoch(
                archive,
                explicit_epoch=args.collected_epoch,
                collection_meta=collection_meta,
            )
            report_path = write_report(
                output_dir,
                consumed_archive,
                consumed_dot,
                results,
                unexpected,
                warnings,
                links,
                snapshots,
                display_names,
                eth_names,
                aliases,
                network=args.network,
                alias_snapshot=alias_snapshot,
                location_payload=location_payload,
                report_provenance=report_provenance,
                full_provenance=provenance_bundle,
                inventory_patterns=patterns,
                inventory_order=order,
                port_mapping_rules=port_map_rules,
                collected_at=collected_epoch,
                display_archive=archive,
                display_dot=dot,
                activity_evidence_output=args.activity_evidence_output,
                activity_sources=source_paths if source_sha256 is not None else None,
                activity_source_sha256=source_sha256,
                activity_cycle_binding=cycle_binding,
                payload_output=args.payload_json,
                intra_rack_sha256=intra_rack_sha256,
                intra_rack_binding=intra_rack_binding,
                project_dir=effective_project_dir,
                allow_sim_sources=eff_allow_sim_sources,
            )
    except (OSError, ValueError, tarfile.TarError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    counts: dict[str, int] = {}
    for result in results:
        counts[result.status] = counts.get(result.status, 0) + 1
    sw_other_count = sum(1 for r in results if r.link_type == "SW-OTHER")
    sw_sw_count = sum(1 for r in results if r.link_type == "SW-SW")
    category_counts: dict[str, int] = {"undefined_links": len(unexpected)}
    for result in results:
        category_counts[result.category] = category_counts.get(result.category, 0) + 1

    line_w = 60
    sep = "─" * line_w
    cnt_w = 7

    def _section(title: str) -> None:
        print(f"\n{sep}")
        print(f"  {title}")
        print(sep)

    def _count_line(label: str, count: int, *, indent: int = 4) -> None:
        right = f": {count:>{cnt_w}}"
        left = f"{' ' * indent}{label}"
        pad = " " * max(1, line_w - len(left) - len(right))
        print(f"{left}{pad}{right}")

    print(f"Expected DOT: {dot}")
    print(f"Latest archive: {archive}")
    print(f"Collected switches: {len(snapshots)}; analyzed links: {len(results)}")
    print("Status: " + "  ".join(f"{key}={counts[key]}" for key in sorted(counts)))
    print(f"Unexpected LLDP links: {len(unexpected)}; collection warnings: {len(warnings)}")

    _section("Actual Links (lldp)")
    _count_line("Collected switches", len(snapshots))
    _count_line("Total analyzed", len(results))
    _count_line("SW-Host (SW-OTHER)", sw_other_count)
    _count_line("SW-SW", sw_sw_count)
    _count_line("Collection warnings", len(warnings))

    _section("P2P Defined Links (dot)")
    _count_line("Valid", len(links))
    _count_line("SW-Host (SW-OTHER)", sw_other_count)
    _count_line("SW-SW", sw_sw_count)

    _section("Validation Results")
    for label in ("Matching", "Loose Matching", "Miswired", "Down", "Unconfirmed", "Undefined"):
        key = label.lower().replace(" ", "_") + "_links"
        _count_line(label, category_counts.get(key, 0))
    _count_line("Classified Rows", len(results) + len(unexpected))
    for key in sorted(counts):
        _count_line(key, counts[key], indent=8)

    print(f"Generated: {report_path}")
    failed = any(result.status not in SUCCESS_STATUSES for result in results) or bool(unexpected)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
