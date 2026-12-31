"""Device identity shared by every script: short host names, network-scoped keys, aliases, and MAC addresses.

Host names and network-scoped keys (I-007, R-033 P1-1):
- `short_name` is the display short name and keeps the case as written (the --devices letter ranges
  and the R-004 /etc/hosts entries need it); `short_key` is the same name casefolded, for comparing.
  Both follow rule 6: trim surrounding blanks, drop trailing ".", take the part before the first ".";
  never split on "-" or "_".
- Two names in the same scope are the same device when their short keys are equal (rule 4).  Short keys
  must be unique within their network scope (rule 5): `duplicate_short_names` and
  `duplicate_scoped_short_names` list every clash, while `resolve` and `resolve_scoped` refuse to guess
  between multiple matches.  There is no fuzzy matching (rule 7): no endswith, no dropping "-" or "_";
  an alias needs an explicit alias file (`04-device-aliases.csv`).

Project device aliases (`04-device-aliases.csv`; G14-1 §3 ALIASES, §12 AUTOALIAS):
- `parse_device_aliases_bytes`, `read_device_aliases`, and `resolve_with_aliases` provide the single
  canonical reader for `P2P Device Name,Alias` tables (manual prefix plus optional
  `# --- AUTO-GENERATED-ALIASES ---` section), enforcing manual-over-auto priority, mutual exclusion on
  same-tier conflicts, and canonical-identity collision rejection with 1-based physical line numbers.

MAC addresses (I-018; P3b points 5-7, owner 2026-11-07):
- `normalize_mac` accepts ":", "-", "." or no separator, in any mix and case, and returns the lowercase
  colon form.  A missing value (blank or one of the NA words) gives "".  Anything else that does not
  leave exactly 12 hexadecimal digits once ".:-" are removed (one digit per group, blank-separated
  groups, other characters) raises ValueError naming the value.
- `eth1_follows_eth0` answers the I-041 hint: is eth1_mac eth0_mac + 1 as a 48-bit number.

Library module: no command line; callers own printing and exit codes.  The MAC rule is pinned by the
shared fixture test_cases/fixtures/mac_spellings.tsv.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass
import errno
import hashlib
import os
from pathlib import Path
import re
import stat
from types import MappingProxyType
from typing import Iterable, Mapping, Optional

# P3b point 5: the union of setup `_vna`, load `_device_csv_na` and initial-setup/UFM `NA_VALUES`.
MAC_NA_WORDS: frozenset[str] = frozenset({"", "na", "n/a", "none", "null", "tbd", "-"})
_MAC_SEPARATORS = re.compile(r"[.:-]")
_MAC_DIGITS = re.compile(r"[0-9A-Fa-f]{12}")

# v3.1.11 §6 P1-1 KEY: authoritative network domains and CSV `type` mapping.
VALID_NETWORKS: frozenset[str] = frozenset({"eth", "ib", "nvl", "server"})
DEVICE_TYPE_TO_NETWORK: Mapping[str, str] = MappingProxyType({
    "eth": "eth",
    "eth_spx": "eth",
    "spx": "eth",
    "spx_leaf": "eth",
    "spx_spine": "eth",
    "server_bcm": "eth",
    "server_minerva": "eth",
    "air": "eth",
    "eth_jump": "eth",
    "ib": "ib",
    "server_ufm": "ib",
    "nvl": "nvl",
    "server": "server",
    "server_mgmt": "server",
})

# v3.1.11 §3 ALIASES / §12 AUTOALIAS / v3.1.22 P1 3-col / v3.1.25 R25-34 multi-Source `04-device-aliases.csv`.
DEVICE_ALIASES_FILENAME = "04-device-aliases.csv"
MANUAL_ALIAS_HEADERS = ("p2p device name", "alias")
EXTENDED_ALIAS_HEADERS = ("p2p device name", "alias", "generator name")
SOURCE_ALIAS_HEADERS = ("source", "p2p device name", "alias")
SOURCE_EXTENDED_ALIAS_HEADERS = ("source", "p2p device name", "alias", "generator name")
SUPPORTED_ALIAS_HEADERS = (
    MANUAL_ALIAS_HEADERS,
    EXTENDED_ALIAS_HEADERS,
    SOURCE_ALIAS_HEADERS,
    SOURCE_EXTENDED_ALIAS_HEADERS,
)
AUTO_ALIAS_SECTION_MARKER = "# --- AUTO-GENERATED-ALIASES ---"
SOURCE_VALID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
FATAL_ALIAS_DIAGNOSTIC_CODES: frozenset[str] = frozenset({
    "invalid_header",
    "duplicate_source_device",
    "alias_claimed_by_multiple_devices",
})

# v3.1.22 REQ24: hardware serial number (SN) normalization & anti-placeholder rules.
SN_EMPTY_WORDS: frozenset[str] = frozenset({"", "na", "n/a", "-"})
SN_PLACEHOLDER_WORDS: frozenset[str] = frozenset({
    "NA", "N/A", "NONE", "NULL", "TBD", "UNKNOWN", "DEFAULT",
    "UNSPECIFIED", "PLACEHOLDER", "-", "TODO", "DUMMY", "EXAMPLE", "TEST",
})
_SN_VALID_RE = re.compile(r"^[A-Z0-9_-]{4,32}$")
_SN_MAC_PAIR_RE = re.compile(r"^[0-9A-Fa-f]{2}(?:[:._-][0-9A-Fa-f]{2}){5}$")
_SN_MAC_QUAD_RE = re.compile(r"^[0-9A-Fa-f]{4}(?:[:._-][0-9A-Fa-f]{4}){2}$")
_SN_MAC_HEX12_RE = re.compile(r"^(?:0[xX])?[0-9A-Fa-f]{12}$")

_PHYSICAL_LINE_RE = re.compile(rb"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+")
_UTF8_BOM = b"\xef\xbb\xbf"
_EMPTY_FROZENSET_MAP: Mapping[str, frozenset[str]] = MappingProxyType({})
_EMPTY_STR_MAP: Mapping[str, str] = MappingProxyType({})
_EMPTY_TUPLE_MAP: Mapping[str, tuple[str, ...]] = MappingProxyType({})


class AmbiguousNameError(ValueError):
    """More than one host has the short name asked for (I-007 rule 5)."""


@dataclass(frozen=True)
class ScopedDeviceKey:
    """Authoritative device key within a bound project and environment."""

    network: str
    short_key: str


@dataclass(frozen=True)
class AliasDiagnostic:
    """Line-numbered validation diagnostic emitted while parsing `04-device-aliases.csv`."""

    lineno: int
    raw_row: tuple[str, ...]
    reason: str
    message: str


@dataclass(frozen=True)
class DeviceAliasSnapshot:
    """Immutable parsed snapshot of a project's `04-device-aliases.csv`."""

    path: Optional[Path]
    state: str
    sha256: Optional[str]
    manual_sha256: Optional[str]
    canonical_to_aliases: Mapping[str, frozenset[str]]
    alias_to_canonical: Mapping[str, str]
    display_canonical: Mapping[str, str]
    display_aliases: Mapping[str, tuple[str, ...]]
    auto_entries: Mapping[str, frozenset[str]]
    diagnostics: tuple[AliasDiagnostic, ...]
    header_columns: int = 2
    generator_to_canonical: Mapping[str, str] = _EMPTY_STR_MAP
    canonical_to_generator: Mapping[str, str] = _EMPTY_STR_MAP
    generator_to_alias: Mapping[str, str] = _EMPTY_STR_MAP
    display_generators: Mapping[str, str] = _EMPTY_STR_MAP
    has_source_column: bool = False
    entries_by_source: Mapping[str, tuple[tuple[str, str, str], ...]] = _EMPTY_TUPLE_MAP  # type: ignore[assignment]

    @property
    def by_source(self) -> Mapping[str, tuple[tuple[str, str, str], ...]]:
        """Alias of `entries_by_source` (`R25-34` per-source `(raw_p2p, raw_alias, raw_generator)` tuples)."""
        return self.entries_by_source


@dataclass(frozen=True)
class _ParsedAliasRow:
    lineno: int
    raw_row: tuple[str, ...]
    raw_p2p: str
    raw_alias: str
    norm_p2p: str
    norm_alias: str
    raw_generator: str = ""
    norm_generator: str = ""
    raw_source: str = ""
    norm_source: str = ""


def short_name(hostname: str) -> str:
    """The display short name: blanks and trailing dots removed, the part before the first ".", case kept."""
    return hostname.strip().rstrip(".").split(".", 1)[0]


def short_key(hostname: str) -> str:
    """The short name for comparisons (casefolded)."""
    return short_name(hostname).casefold()


def same_device(a: str, b: str) -> bool:
    return short_key(a) == short_key(b)


def duplicate_short_names(hostnames: Iterable[str]) -> dict[str, list[str]]:
    """Short keys used by more than one host, each with its hosts in input order."""
    groups: dict[str, list[str]] = {}
    for hostname in hostnames:
        groups.setdefault(short_key(hostname), []).append(hostname)
    return {key: names for key, names in groups.items() if len(names) > 1}


def resolve(name: str, hostnames: Iterable[str]) -> Optional[str]:
    """The one host whose short name is the short name of `name`; None when there is none.

    Raises AmbiguousNameError when several hosts share that short name.
    """
    key = short_key(name)
    matches = [hostname for hostname in hostnames if short_key(hostname) == key]
    if len(matches) > 1:
        raise AmbiguousNameError(f"{name!r} matches {len(matches)} hosts: {', '.join(matches)}")
    return matches[0] if matches else None


def normalize_mac(value: str) -> str:
    """The lowercase colon form of a MAC cell, "" when it is missing; ValueError when it is not a MAC."""
    text = value.strip()
    if text.casefold() in MAC_NA_WORDS:
        return ""
    digits = _MAC_SEPARATORS.sub("", text)
    if not _MAC_DIGITS.fullmatch(digits):
        raise ValueError(f"invalid MAC address: {value!r}")
    digits = digits.lower()
    return ":".join(digits[index:index + 2] for index in range(0, 12, 2))


def duplicate_host_mac_warnings(
    rows: Iterable[tuple[str, str, str, str, int]],
) -> dict[tuple[str, str], str]:
    """Group validated host MAC observations by source. Never elect a first owner."""
    locations: dict[tuple[str, str], list[str]] = {}
    for source, mac, host, interface, line in rows:
        normalized = normalize_mac(mac)
        if normalized:
            key = (source.strip().casefold(), normalized)
            locations.setdefault(key, []).append(f"{host}:{interface} (line {line})")
    return {
        (source, mac): (
            f"[duplicate_host_mac] source={source} MAC={mac} excluded from Loose Matching: "
            + ", ".join(owners)
        )
        for (source, mac), owners in locations.items() if len(owners) > 1
    }


def eth1_follows_eth0(eth0: str, eth1: str) -> Optional[bool]:
    """True when eth1 is eth0 + 1 (carries included), False when it is not, None when either is missing."""
    first, second = normalize_mac(eth0), normalize_mac(eth1)
    if not first or not second:
        return None
    return int(second.replace(":", ""), 16) == int(first.replace(":", ""), 16) + 1


def is_mac_shaped_sn(value: str) -> bool:
    """True when `value` looks like a 48-bit MAC address (e.g. AIR fake serial or pasted MAC)."""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped:
        return False
    return bool(
        _SN_MAC_PAIR_RE.fullmatch(stripped)
        or _SN_MAC_QUAD_RE.fullmatch(stripped)
        or _SN_MAC_HEX12_RE.fullmatch(stripped)
    )


def validate_serial_number(value: str) -> str:
    """Validate a non-empty hardware serial number (`[A-Z0-9_-]{4,32}`) and return uppercase SN."""
    if not isinstance(value, str):
        raise ValueError(f"invalid serial number: {value!r}")
    raw = value.strip()
    if not raw:
        raise ValueError("serial number cannot be empty")
    if is_mac_shaped_sn(raw):
        raise ValueError(f"invalid serial number (MAC-shaped string rejected): {value!r}")
    upper = raw.upper()
    if upper in SN_PLACEHOLDER_WORDS:
        raise ValueError(f"invalid serial number (placeholder rejected): {value!r}")
    if not _SN_VALID_RE.fullmatch(upper):
        raise ValueError(
            f"invalid serial number {value!r}: expected [A-Z0-9_-]{{4,32}}"
        )
    alnum_only = upper.replace("-", "").replace("_", "")
    if not alnum_only or set(alnum_only) <= {"0"}:
        raise ValueError(f"invalid serial number (degenerate filler rejected): {value!r}")
    return upper


def normalize_sn(value: str, *, allow_empty: bool = True) -> str:
    """Normalize a CSV/runtime serial number (`SN.strip().upper()`); `""`/`NA` -> `""` when `allow_empty=True`."""
    if not isinstance(value, str):
        raise ValueError(f"invalid serial number: {value!r}")
    stripped = value.strip()
    if stripped.casefold() in SN_EMPTY_WORDS:
        if allow_empty:
            return ""
        raise ValueError(f"invalid serial number (empty/NA placeholder): {value!r}")
    return validate_serial_number(stripped)


def duplicate_serial_numbers(items: Iterable[tuple[str, str]]) -> dict[str, list[str]]:
    """Return `{sn_upper: [host1, host2, ...]}` for any SN claimed by >= 2 rows globally."""
    groups: dict[str, list[str]] = {}
    for hostname, raw_sn in items:
        sn = normalize_sn(raw_sn, allow_empty=True)
        if sn:
            groups.setdefault(sn, []).append(hostname)
    return {sn: hosts for sn, hosts in groups.items() if len(hosts) > 1}


def _normalize_network(network: str) -> str:
    if not isinstance(network, str):
        raise ValueError(f"invalid network: {network!r}")
    net = network.strip().casefold()
    if net not in VALID_NETWORKS:
        raise ValueError(f"invalid network: {network!r}")
    return net


SPX_TYPES = frozenset({"spx", "spx_leaf", "spx_spine"})
MONITOR_SERVER_TYPES = frozenset({"server_bcm", "server_minerva"})


def monitoring_network(device_type: str) -> str:
    """Collector domain. Preserve the existing Cumulus identity namespace."""
    if device_type.strip().casefold() in SPX_TYPES | {"server_minerva"}:
        return "spx"
    return device_network_from_type(device_type)


def device_network_from_type(device_type: str) -> str:
    """Map CSV `type` cell (empty -> 'eth') to authoritative network; raise ValueError on unknown type."""
    if not isinstance(device_type, str):
        raise ValueError(f"unknown device type: {device_type!r}")
    cleaned = device_type.strip().casefold()
    if not cleaned:
        return "eth"
    network = DEVICE_TYPE_TO_NETWORK.get(cleaned)
    if network is None:
        raise ValueError(f"unknown device type: {device_type!r}")
    return network


def scoped_short_key(network: str, hostname: str) -> tuple[str, str]:
    """Validate `network` in VALID_NETWORKS and return `(network.casefold(), short_key(hostname))`."""
    net = _normalize_network(network)
    if not isinstance(hostname, str):
        raise ValueError(f"invalid hostname: {hostname!r}")
    skey = short_key(hostname)
    if not skey:
        raise ValueError(f"empty short_key for hostname: {hostname!r}")
    return (net, skey)


def full_device_key(project: str, env: str, network: str, hostname: str) -> tuple[str, str, str, str]:
    """Return `(project.strip(), env.strip().casefold(), *scoped_short_key(network, hostname))`."""
    if not isinstance(project, str) or not project.strip():
        raise ValueError(f"empty project in full_device_key: {project!r}")
    if not isinstance(env, str) or not env.strip():
        raise ValueError(f"empty env in full_device_key: {env!r}")
    net, skey = scoped_short_key(network, hostname)
    return (project.strip(), env.strip().casefold(), net, skey)


def duplicate_scoped_short_names(
    items: Iterable[tuple[str, str]],
) -> dict[tuple[str, str], list[str]]:
    """Input: `(network, raw_hostname)` pairs.

    Return `{(network, skey): [raw_host1, raw_host2, ...]}` ONLY where `len >= 2` within the SAME network.
    Identical `short_key` across different networks (e.g. ('eth','sw01'), ('ib','sw01'), ('nvl','sw01')) is valid.
    """
    groups: dict[tuple[str, str], list[str]] = {}
    for network, raw_hostname in items:
        key = scoped_short_key(network, raw_hostname)
        groups.setdefault(key, []).append(raw_hostname)
    return {key: names for key, names in groups.items() if len(names) > 1}


def resolve_scoped(
    name: str,
    candidates: Iterable[tuple[str, str]],
    *,
    network: Optional[str] = None,
) -> Optional[tuple[str, str]]:
    """Resolve `name` against `(candidate_network, candidate_hostname)` pairs.

    - If `network` is given: filter strictly to `candidate_network == network`, match `short_key`;
    - If `network is None`: match across all candidates by `short_key`;
    - >1 match raises `AmbiguousNameError` (never picks first item!). Returns `(matched_network, matched_hostname)` or `None`.
    """
    target_net = _normalize_network(network) if network is not None else None
    normalized_candidates = [
        (scoped_short_key(cand_net, cand_host), cand_host)
        for cand_net, cand_host in candidates
    ]
    key = short_key(name) if isinstance(name, str) else ""
    if not key:
        return None
    matches = [
        (cand_net, cand_host)
        for (cand_net, cand_skey), cand_host in normalized_candidates
        if (target_net is None or cand_net == target_net) and cand_skey == key
    ]
    if len(matches) > 1:
        formatted = ", ".join(f"{net}:{host}" for net, host in matches)
        raise AmbiguousNameError(f"{name!r} matches {len(matches)} candidates: {formatted}")
    return matches[0] if matches else None


def normalize_alias_token(value: str) -> str:
    """Strip surrounding whitespace and trailing '.', casefold (preserve internal '-'/'_'/'.')."""
    if not isinstance(value, str):
        raise ValueError(f"invalid alias token: {value!r}")
    return value.strip().rstrip(".").casefold()


def is_auto_alias_source(norm_source: str) -> bool:
    """True when normalized `Source` belongs to the Tier-3 auto-extracted tier (`auto`, `auto_*`, `auto-*`)."""
    return norm_source == "auto" or norm_source.startswith(("auto_", "auto-"))


def is_manual_alias_source(norm_source: str) -> bool:
    """True when normalized `Source` belongs to the Tier-1 manual highest-priority tier (`manual`, `manual_*`, `manual-*`)."""
    return norm_source == "manual" or norm_source.startswith(("manual_", "manual-"))


def alias_source_tier(norm_source: str) -> int:
    """Return tier rank: 1 (`manual*`), 2 (`p2p` and custom authoritative sources), or 3 (`auto*`)."""
    if is_manual_alias_source(norm_source):
        return 1
    if is_auto_alias_source(norm_source):
        return 3
    return 2


def _source_priority_key(norm_source: str) -> tuple[int, int, str]:
    return (alias_source_tier(norm_source), 0 if norm_source == "p2p" else 1, norm_source)


def _parse_alias_header(row: list[str]) -> Optional[tuple[int, bool]]:
    folded = tuple(cell.strip().casefold() for cell in row)
    if folded == MANUAL_ALIAS_HEADERS:
        return (2, False)
    if folded == EXTENDED_ALIAS_HEADERS:
        return (3, False)
    if folded == SOURCE_ALIAS_HEADERS:
        return (3, True)
    if folded == SOURCE_EXTENDED_ALIAS_HEADERS:
        return (4, True)
    return None


def _alias_header_columns(row: list[str]) -> Optional[int]:
    parsed = _parse_alias_header(row)
    return parsed[0] if parsed is not None else None


def _is_valid_alias_header(row: list[str]) -> bool:
    return _parse_alias_header(row) is not None


def _missing_alias_snapshot(source_path: Optional[Path]) -> DeviceAliasSnapshot:
    return DeviceAliasSnapshot(
        path=source_path,
        state="missing",
        sha256=None,
        manual_sha256=None,
        canonical_to_aliases=_EMPTY_FROZENSET_MAP,
        alias_to_canonical=_EMPTY_STR_MAP,
        display_canonical=_EMPTY_STR_MAP,
        display_aliases=_EMPTY_TUPLE_MAP,
        auto_entries=_EMPTY_FROZENSET_MAP,
        diagnostics=(),
    )


def _read_single_csv_record(lines: list[str], start_idx: int) -> tuple[list[str], int]:
    consumed = 0

    def _line_iter():
        nonlocal consumed
        for idx in range(start_idx, len(lines)):
            consumed += 1
            yield lines[idx]

    start_lineno = start_idx + 1
    try:
        record = next(csv.reader(_line_iter()))
    except csv.Error as exc:
        raise ValueError(f"invalid CSV syntax in {DEVICE_ALIASES_FILENAME} at line {start_lineno}: {exc}") from exc
    return record, max(consumed, 1)


_MAX_CONFLICT_OWNER_EXAMPLES = 5


def _bounded_conflict_owners_summary(
    group: list[_ParsedAliasRow],
    *,
    tier_label: str,
    limit: int = _MAX_CONFLICT_OWNER_EXAMPLES,
) -> Optional[str]:
    owners_by_norm: dict[str, str] = {}
    for item in group:
        owners_by_norm.setdefault(item.norm_p2p, item.raw_p2p)
    if len(owners_by_norm) <= 1:
        return None
    ordered = [owners_by_norm[norm] for norm in sorted(owners_by_norm)]
    total = len(ordered)
    shown = ", ".join(repr(name) for name in ordered[:limit])
    remaining = total - len(ordered[:limit])
    if remaining > 0:
        return f"claimed by {total} {tier_label} devices: {shown}, ... (+{remaining} more)"
    return f"claimed by {total} {tier_label} devices: {shown}"


def parse_device_aliases_bytes(
    data: bytes,
    *,
    source_path: Optional[Path] = None,
    known_canonicals: Optional[Iterable[str]] = None,
    strict_header: bool = False,
) -> DeviceAliasSnapshot:
    """Parse `04-device-aliases.csv` raw bytes (2-col or 3-col) with UTF-8 and conflict diagnostics."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    raw_bytes = bytes(data)
    resolved_source = Path(source_path) if source_path is not None else None
    full_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    if b"\x00" in raw_bytes:
        raise ValueError(f"{DEVICE_ALIASES_FILENAME} contains NUL byte")
    try:
        raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{DEVICE_ALIASES_FILENAME} is not valid UTF-8: {exc}") from exc

    raw_byte_lines = _PHYSICAL_LINE_RE.findall(raw_bytes)
    text_lines: list[str] = []
    line_byte_offsets: list[int] = []
    offset = 0
    for idx, raw_line in enumerate(raw_byte_lines):
        line_byte_offsets.append(offset)
        offset += len(raw_line)
        if idx == 0 and raw_line.startswith(_UTF8_BOM):
            text_lines.append(raw_line[len(_UTF8_BOM):].decode("utf-8"))
        else:
            text_lines.append(raw_line.decode("utf-8"))

    marker_byte_offset: Optional[int] = None
    in_auto = False
    manual_header_state = "unseen"  # "unseen" | "valid" | "invalid"
    manual_header_cols = 2
    manual_has_source = False
    auto_first_row = False
    auto_header_valid = False
    auto_header_cols = 2
    auto_has_source = False

    saw_any_row = False
    saw_non_header_row = False

    diagnostics: list[tuple[int, int, AliasDiagnostic]] = []
    diag_seq = 0

    def _add_diag(lineno: int, raw_row: tuple[str, ...], reason: str, message: str) -> None:
        nonlocal diag_seq
        diagnostics.append((lineno, diag_seq, AliasDiagnostic(lineno, raw_row, reason, message)))
        diag_seq += 1

    manual_rows: list[_ParsedAliasRow] = []
    auto_rows: list[_ParsedAliasRow] = []
    generator_rows: list[_ParsedAliasRow] = []
    manual_self_canonicals: set[str] = set()
    auto_self_canonicals: set[str] = set()

    source_valid_rows: list[_ParsedAliasRow] = []
    auto_line_indices: set[int] = set()

    idx = 0
    total_lines = len(text_lines)
    while idx < total_lines:
        stripped = text_lines[idx].strip()
        if not stripped:
            idx += 1
            continue
        if stripped == AUTO_ALIAS_SECTION_MARKER:
            if not in_auto:
                marker_byte_offset = 0 if idx == 0 else line_byte_offsets[idx]
                in_auto = True
                auto_first_row = True
                auto_header_valid = manual_header_state == "valid"
                auto_header_cols = manual_header_cols
                auto_has_source = manual_has_source
            idx += 1
            continue
        if stripped.startswith("#"):
            idx += 1
            continue

        row_start_idx = idx
        lineno = idx + 1
        row, consumed = _read_single_csv_record(text_lines, idx)
        idx += consumed
        raw_tuple = tuple(row)
        saw_any_row = True

        if not in_auto:
            if manual_header_state == "unseen":
                hdr = _parse_alias_header(row)
                if hdr is not None:
                    manual_header_state = "valid"
                    manual_header_cols, manual_has_source = hdr
                else:
                    saw_non_header_row = True
                    manual_header_state = "invalid"
                    _add_diag(
                        lineno,
                        raw_tuple,
                        "invalid_header",
                        "expected header '[Source,]P2P Device Name,Alias[,Generator Name]' before manual alias rows",
                    )
                continue
            if manual_header_state == "invalid":
                saw_non_header_row = True
                continue
        else:
            if auto_first_row:
                auto_first_row = False
                hdr = _parse_alias_header(row)
                if hdr is not None:
                    auto_header_valid = True
                    auto_header_cols, auto_has_source = hdr
                    continue
                if not auto_header_valid:
                    saw_non_header_row = True
                    _add_diag(
                        lineno,
                        raw_tuple,
                        "invalid_header",
                        "expected header '[Source,]P2P Device Name,Alias[,Generator Name]' before auto alias rows",
                    )
                    continue
            elif not auto_header_valid:
                saw_non_header_row = True
                continue

        saw_non_header_row = True
        row_has_source = auto_has_source if in_auto else manual_has_source
        expected_cols = auto_header_cols if in_auto else manual_header_cols

        if row_has_source:
            if expected_cols == 3:
                if len(row) != 3:
                    _add_diag(
                        lineno,
                        raw_tuple,
                        "wrong_column_count",
                        f"expected 3 columns ('Source,P2P Device Name,Alias'), got {len(row)}",
                    )
                    continue
                raw_gen = ""
            else:
                if len(row) not in {3, 4}:
                    _add_diag(
                        lineno,
                        raw_tuple,
                        "wrong_column_count",
                        f"expected 3 or 4 columns ('Source,P2P Device Name,Alias[,Generator Name]'), got {len(row)}",
                    )
                    continue
                raw_gen = row[3].strip() if len(row) == 4 else ""

            raw_source = row[0]
            norm_source = raw_source.strip().casefold()
            if not norm_source or not SOURCE_VALID_RE.fullmatch(norm_source):
                _add_diag(
                    lineno,
                    raw_tuple,
                    "invalid_source",
                    f"invalid alias source {raw_source!r}: expected ^[a-z0-9][a-z0-9._-]{{0,31}}$",
                )
                continue

            if is_auto_alias_source(norm_source):
                auto_line_indices.update(range(row_start_idx, row_start_idx + consumed))

            norm_gen = (
                ""
                if not raw_gen or raw_gen.casefold() in SN_EMPTY_WORDS
                else normalize_alias_token(raw_gen)
            )
            raw_p2p = row[1].strip()
            raw_alias = row[2].strip()
            norm_p2p = normalize_alias_token(raw_p2p)
            norm_alias = normalize_alias_token(raw_alias)

            if not raw_p2p or not norm_p2p or ((not raw_alias or not norm_alias) and not norm_gen):
                _add_diag(
                    lineno,
                    raw_tuple,
                    "empty_field",
                    "both 'P2P Device Name' and 'Alias' must be non-empty",
                )
                continue

            source_valid_rows.append(
                _ParsedAliasRow(
                    lineno=lineno,
                    raw_row=raw_tuple,
                    raw_p2p=raw_p2p,
                    raw_alias=raw_alias,
                    norm_p2p=norm_p2p,
                    norm_alias=norm_alias,
                    raw_generator=raw_gen,
                    norm_generator=norm_gen,
                    raw_source=raw_source.strip(),
                    norm_source=norm_source,
                )
            )
            continue

        if expected_cols == 2:
            if len(row) != 2:
                _add_diag(
                    lineno,
                    raw_tuple,
                    "wrong_column_count",
                    f"expected 2 columns ('P2P Device Name,Alias'), got {len(row)}",
                )
                continue
            raw_gen = ""
        else:
            if len(row) not in {2, 3}:
                _add_diag(
                    lineno,
                    raw_tuple,
                    "wrong_column_count",
                    f"expected 2 or 3 columns ('P2P Device Name,Alias[,Generator Name]'), got {len(row)}",
                )
                continue
            raw_gen = row[2].strip() if len(row) == 3 else ""

        norm_gen = (
            ""
            if not raw_gen or raw_gen.casefold() in SN_EMPTY_WORDS
            else normalize_alias_token(raw_gen)
        )
        raw_p2p = row[0].strip()
        raw_alias = row[1].strip()
        norm_p2p = normalize_alias_token(raw_p2p)
        norm_alias = normalize_alias_token(raw_alias)

        if not raw_p2p or not norm_p2p or ((not raw_alias or not norm_alias) and not norm_gen):
            _add_diag(
                lineno,
                raw_tuple,
                "empty_field",
                "both 'P2P Device Name' and 'Alias' must be non-empty",
            )
            continue

        if manual_has_source and in_auto:
            auto_line_indices.update(range(row_start_idx, row_start_idx + consumed))
            source_valid_rows.append(
                _ParsedAliasRow(
                    lineno=lineno,
                    raw_row=raw_tuple,
                    raw_p2p=raw_p2p,
                    raw_alias=raw_alias,
                    norm_p2p=norm_p2p,
                    norm_alias=norm_alias,
                    raw_generator=raw_gen,
                    norm_generator=norm_gen,
                    raw_source="auto",
                    norm_source="auto",
                )
            )
            continue

        if norm_gen and not in_auto:
            generator_rows.append(
                _ParsedAliasRow(
                    lineno=lineno,
                    raw_row=raw_tuple,
                    raw_p2p=raw_p2p,
                    raw_alias=raw_alias or raw_p2p,
                    norm_p2p=norm_p2p,
                    norm_alias=norm_alias or norm_p2p,
                    raw_generator=raw_gen,
                    norm_generator=norm_gen,
                )
            )

        if not raw_alias or not norm_alias or norm_p2p == norm_alias:
            if in_auto:
                auto_self_canonicals.add(norm_p2p)
            else:
                manual_self_canonicals.add(norm_p2p)
            continue

        parsed = _ParsedAliasRow(
            lineno=lineno,
            raw_row=raw_tuple,
            raw_p2p=raw_p2p,
            raw_alias=raw_alias,
            norm_p2p=norm_p2p,
            norm_alias=norm_alias,
            raw_generator=raw_gen,
            norm_generator=norm_gen,
        )
        if in_auto:
            auto_rows.append(parsed)
        else:
            manual_rows.append(parsed)

    has_source_column = (
        manual_has_source
        if manual_header_state == "valid"
        else (auto_has_source if auto_header_valid else False)
    )
    effective_header_cols = (
        manual_header_cols if manual_header_state == "valid" else auto_header_cols
    )

    if marker_byte_offset is not None:
        manual_sha256 = hashlib.sha256(raw_bytes[:marker_byte_offset]).hexdigest()
    elif has_source_column and auto_line_indices:
        non_auto_bytes = b"".join(
            raw_line
            for line_i, raw_line in enumerate(raw_byte_lines)
            if line_i not in auto_line_indices
        )
        manual_sha256 = hashlib.sha256(non_auto_bytes).hexdigest()
    else:
        manual_sha256 = full_sha256

    known_canon_set: set[str] = set()
    if known_canonicals is not None:
        for item in known_canonicals:
            tok = normalize_alias_token(item)
            if tok:
                known_canon_set.add(tok)

    canon_aliases_mut: dict[str, set[str]] = {}
    alias_to_canon_mut: dict[str, str] = {}
    display_canon_mut: dict[str, str] = {}
    display_aliases_mut: dict[str, list[str]] = {}
    auto_entries_mut: dict[str, set[str]] = {}
    gen_to_canon_mut: dict[str, str] = {}
    canon_to_gen_mut: dict[str, str] = {}
    gen_to_alias_mut: dict[str, str] = {}
    display_gen_mut: dict[str, str] = {}
    entries_by_source_mut: dict[str, tuple[tuple[str, str, str], ...]] = {}

    if has_source_column:
        # Gate 1: Same-source single-device uniqueness `(norm_source, norm_p2p)` across all rows.
        by_source_device: dict[tuple[str, str], list[_ParsedAliasRow]] = {}
        file_trusted_canonicals: set[str] = set()
        for r in source_valid_rows:
            by_source_device.setdefault((r.norm_source, r.norm_p2p), []).append(r)
            if not is_auto_alias_source(r.norm_source):
                file_trusted_canonicals.add(r.norm_p2p)

        unique_rows: list[_ParsedAliasRow] = []
        for (_norm_src, _norm_dev), grp in by_source_device.items():
            if len(grp) > 1:
                for item in grp:
                    _add_diag(
                        item.lineno,
                        item.raw_row,
                        "duplicate_source_device",
                        f"source {item.norm_source!r} declares device {item.raw_p2p!r} {len(grp)} times (expected at most once)",
                    )
            else:
                unique_rows.append(grp[0])

        trusted_unique = [r for r in unique_rows if not is_auto_alias_source(r.norm_source)]
        auto_unique = [r for r in unique_rows if is_auto_alias_source(r.norm_source)]
        trusted_canon_set = known_canon_set | file_trusted_canonicals

        # Resolve Generator Name mappings deterministically across non-auto sources.
        gen_groups: dict[str, list[_ParsedAliasRow]] = {}
        for r in trusted_unique:
            if r.norm_generator:
                gen_groups.setdefault(r.norm_generator, []).append(r)

        gen_owners_by_key: dict[str, set[str]] = {
            gk: {item.norm_p2p for item in grp}
            for gk, grp in gen_groups.items()
        }
        conflicted_gen_keys: set[str] = set()
        accepted_gen_choices: list[tuple[str, _ParsedAliasRow]] = []
        for gen_key, group in gen_groups.items():
            summary = _bounded_conflict_owners_summary(group, tier_label="generator")
            if summary is not None:
                conflicted_gen_keys.add(gen_key)
                for item in group:
                    _add_diag(
                        item.lineno,
                        item.raw_row,
                        "generator_conflicts_owner",
                        f"generator name {item.raw_generator!r} is {summary}",
                    )
            else:
                ordered_group = sorted(
                    group,
                    key=lambda item: (*_source_priority_key(item.norm_source), item.norm_p2p, item.norm_generator),
                )
                accepted_gen_choices.append((gen_key, ordered_group[0]))

        accepted_gen_choices.sort(
            key=lambda pair: (*_source_priority_key(pair[1].norm_source), pair[0])
        )
        for gen_key, chosen in accepted_gen_choices:
            gen_to_canon_mut[gen_key] = chosen.norm_p2p
            canon_to_gen_mut.setdefault(chosen.norm_p2p, gen_key)
            gen_to_alias_mut[gen_key] = chosen.norm_alias or chosen.norm_p2p
            display_gen_mut.setdefault(chosen.norm_p2p, chosen.raw_generator)

        # Gate 2: Cross-trusted-source anti-multi-owner & canonical/generator collision (`alias_claimed_by_multiple_devices`).
        trusted_alias_rows: list[_ParsedAliasRow] = []
        accepted_entries_for_source: list[_ParsedAliasRow] = []
        accepted_self_gen_rows: list[_ParsedAliasRow] = []
        for r in trusted_unique:
            if not r.norm_alias or r.norm_alias == r.norm_p2p:
                if r.norm_generator and r.norm_generator not in conflicted_gen_keys:
                    accepted_entries_for_source.append(r)
                    accepted_self_gen_rows.append(r)
                continue
            trusted_alias_rows.append(r)

        trusted_by_alias: dict[str, list[_ParsedAliasRow]] = {}
        for r in trusted_alias_rows:
            trusted_by_alias.setdefault(r.norm_alias, []).append(r)

        trusted_claimants: dict[str, set[str]] = {
            ak: {item.norm_p2p for item in grp}
            for ak, grp in trusted_by_alias.items()
        }

        accepted_trusted_alias_rows: list[_ParsedAliasRow] = []
        trusted_alias_owner: dict[str, str] = {}
        trusted_conflicted_aliases: set[str] = set()
        for r in trusted_alias_rows:
            if r.norm_alias in trusted_canon_set:
                trusted_conflicted_aliases.add(r.norm_alias)
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "alias_claimed_by_multiple_devices",
                    f"alias {r.raw_alias!r} ({r.norm_source}) collides with canonical device name",
                )
            elif r.norm_alias in gen_owners_by_key and (gen_owners_by_key[r.norm_alias] - {r.norm_p2p}):
                trusted_conflicted_aliases.add(r.norm_alias)
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "alias_claimed_by_multiple_devices",
                    f"alias {r.raw_alias!r} ({r.norm_source}) collides with another device's generator name",
                )
            elif len(trusted_claimants[r.norm_alias]) > 1:
                trusted_conflicted_aliases.add(r.norm_alias)
                summary = _bounded_conflict_owners_summary(
                    trusted_by_alias[r.norm_alias], tier_label="trusted"
                )
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "alias_claimed_by_multiple_devices",
                    f"alias {r.raw_alias!r} is {summary}",
                )
            else:
                accepted_trusted_alias_rows.append(r)
                trusted_alias_owner[r.norm_alias] = r.norm_p2p
                accepted_entries_for_source.append(r)

        # Tier 3: `auto*` yields on any collision and emits `auto_alias_suppressed`.
        all_canon_set_src = (
            trusted_canon_set
            | {
                r.norm_p2p
                for r in source_valid_rows
                if is_auto_alias_source(r.norm_source)
                and r.norm_p2p not in trusted_alias_owner
                and r.norm_p2p not in trusted_conflicted_aliases
            }
        )
        auto_candidates: list[_ParsedAliasRow] = []
        for r in auto_unique:
            if r.norm_p2p in trusted_alias_owner or r.norm_p2p in trusted_conflicted_aliases:
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "auto_alias_suppressed",
                    f"auto row ({r.raw_p2p!r}, {r.raw_alias!r}) from {r.norm_source!r} suppressed by trusted alias ownership",
                )
                continue
            if not r.norm_alias or r.norm_alias == r.norm_p2p:
                continue
            if r.norm_alias in all_canon_set_src:
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "auto_alias_suppressed",
                    f"auto alias {r.raw_alias!r} from {r.norm_source!r} suppressed (collides with canonical device name)",
                )
                continue
            if r.norm_alias in gen_owners_by_key and (gen_owners_by_key[r.norm_alias] - {r.norm_p2p}):
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "auto_alias_suppressed",
                    f"auto alias {r.raw_alias!r} from {r.norm_source!r} suppressed (collides with generator name)",
                )
                continue
            if r.norm_alias in trusted_alias_owner:
                owner = trusted_alias_owner[r.norm_alias]
                if owner == r.norm_p2p:
                    # Exact duplicate of active trusted mapping on the same device; trusted retains ownership without error.
                    continue
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "auto_alias_suppressed",
                    f"auto alias {r.raw_alias!r} for {r.raw_p2p!r} ({r.norm_source}) suppressed by trusted owner {owner!r}",
                )
                continue
            if r.norm_alias in trusted_conflicted_aliases:
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "auto_alias_suppressed",
                    f"auto alias {r.raw_alias!r} for {r.raw_p2p!r} ({r.norm_source}) suppressed due to disputed trusted alias",
                )
                continue
            auto_candidates.append(r)

        auto_by_alias_src: dict[str, list[_ParsedAliasRow]] = {}
        for r in auto_candidates:
            auto_by_alias_src.setdefault(r.norm_alias, []).append(r)

        accepted_auto_alias_rows: list[_ParsedAliasRow] = []
        for r in auto_candidates:
            summary = _bounded_conflict_owners_summary(auto_by_alias_src[r.norm_alias], tier_label="auto")
            if summary is not None:
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "auto_alias_suppressed",
                    f"auto alias {r.raw_alias!r} is {summary}",
                )
            else:
                accepted_auto_alias_rows.append(r)
                accepted_entries_for_source.append(r)

        # Row-order-independent deterministic ordering:
        # `(tier_rank, 0 if norm_source == "p2p" else 1, norm_source, norm_alias)`
        all_accepted_alias_rows = sorted(
            accepted_trusted_alias_rows + accepted_auto_alias_rows,
            key=lambda r: (
                r.norm_p2p,
                alias_source_tier(r.norm_source),
                0 if r.norm_source == "p2p" else 1,
                r.norm_source,
                r.norm_alias,
            ),
        )
        for r in all_accepted_alias_rows:
            display_canon_mut.setdefault(r.norm_p2p, r.raw_p2p)
            aset = canon_aliases_mut.setdefault(r.norm_p2p, set())
            if r.norm_alias not in aset:
                aset.add(r.norm_alias)
                alias_to_canon_mut[r.norm_alias] = r.norm_p2p
                display_aliases_mut.setdefault(r.norm_p2p, []).append(r.raw_alias)
                if is_auto_alias_source(r.norm_source):
                    auto_entries_mut.setdefault(r.norm_p2p, set()).add(r.norm_alias)

        for gr in sorted(
            accepted_self_gen_rows,
            key=lambda r: (*_source_priority_key(r.norm_source), r.norm_p2p),
        ):
            display_canon_mut.setdefault(gr.norm_p2p, gr.raw_p2p)

        grouped_entries_by_src: dict[str, list[_ParsedAliasRow]] = {}
        for r in accepted_entries_for_source:
            grouped_entries_by_src.setdefault(r.norm_source, []).append(r)
        for src in sorted(grouped_entries_by_src, key=_source_priority_key):
            ordered_rows = sorted(
                grouped_entries_by_src[src],
                key=lambda r: (r.norm_p2p, r.norm_alias, r.norm_generator),
            )
            entries_by_source_mut[src] = tuple(
                (r.raw_p2p, r.raw_alias, r.raw_generator) for r in ordered_rows
            )
    else:
        # Legacy 2-col / 3-col path (100% preserved behavior and diagnostic codes).
        manual_canon_set = known_canon_set | manual_self_canonicals | {r.norm_p2p for r in manual_rows}
        manual_dedup: list[_ParsedAliasRow] = []
        seen_manual_pairs: set[tuple[str, str]] = set()
        for r in manual_rows:
            if r.norm_alias in manual_canon_set:
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "alias_collides_canonical",
                    f"alias {r.raw_alias!r} collides with canonical device name",
                )
                continue
            pair = (r.norm_p2p, r.norm_alias)
            if pair in seen_manual_pairs:
                continue
            seen_manual_pairs.add(pair)
            manual_dedup.append(r)

        manual_by_alias: dict[str, list[_ParsedAliasRow]] = {}
        for r in manual_dedup:
            manual_by_alias.setdefault(r.norm_alias, []).append(r)

        manual_conflict_summaries: dict[str, str] = {}
        for alias_key, group in manual_by_alias.items():
            summary = _bounded_conflict_owners_summary(group, tier_label="manual")
            if summary is not None:
                manual_conflict_summaries[alias_key] = summary

        accepted_manual: list[_ParsedAliasRow] = []
        manual_alias_owner: dict[str, str] = {}
        manual_conflicted_aliases: set[str] = set(manual_conflict_summaries)
        for r in manual_dedup:
            conflict_summary = manual_conflict_summaries.get(r.norm_alias)
            if conflict_summary is not None:
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "alias_conflicts_owner",
                    f"alias {r.raw_alias!r} is {conflict_summary}",
                )
            else:
                accepted_manual.append(r)
                manual_alias_owner[r.norm_alias] = r.norm_p2p

        # Resolve auto tier: manual takes strict priority; same-tier auto conflicts mutually exclude.
        all_canon_set = (
            manual_canon_set
            | auto_self_canonicals
            | {
                r.norm_p2p
                for r in auto_rows
                if r.norm_p2p not in manual_alias_owner and r.norm_p2p not in manual_conflicted_aliases
            }
        )
        auto_dedup: list[_ParsedAliasRow] = []
        seen_auto_pairs: set[tuple[str, str]] = set()
        for r in auto_rows:
            if r.norm_alias in all_canon_set:
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "alias_collides_canonical",
                    f"alias {r.raw_alias!r} collides with canonical device name",
                )
                continue
            if r.norm_alias in manual_alias_owner:
                owner = manual_alias_owner[r.norm_alias]
                if owner == r.norm_p2p:
                    # Exact duplicate of active manual mapping; manual retains ownership without error.
                    continue
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "alias_conflicts_owner",
                    f"auto alias {r.raw_alias!r} for {r.raw_p2p!r} conflicts with manual owner {owner!r}",
                )
                continue
            if (
                r.norm_alias in manual_conflicted_aliases
                or r.norm_p2p in manual_alias_owner
                or r.norm_p2p in manual_conflicted_aliases
            ):
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "alias_conflicts_owner",
                    f"auto row ({r.raw_p2p!r}, {r.raw_alias!r}) conflicts with manual alias ownership",
                )
                continue
            pair = (r.norm_p2p, r.norm_alias)
            if pair in seen_auto_pairs:
                continue
            seen_auto_pairs.add(pair)
            auto_dedup.append(r)

        auto_by_alias: dict[str, list[_ParsedAliasRow]] = {}
        for r in auto_dedup:
            auto_by_alias.setdefault(r.norm_alias, []).append(r)

        auto_conflict_summaries: dict[str, str] = {}
        for alias_key, group in auto_by_alias.items():
            summary = _bounded_conflict_owners_summary(group, tier_label="auto")
            if summary is not None:
                auto_conflict_summaries[alias_key] = summary

        accepted_auto: list[_ParsedAliasRow] = []
        for r in auto_dedup:
            conflict_summary = auto_conflict_summaries.get(r.norm_alias)
            if conflict_summary is not None:
                _add_diag(
                    r.lineno,
                    r.raw_row,
                    "alias_conflicts_owner",
                    f"alias {r.raw_alias!r} is {conflict_summary}",
                )
            else:
                accepted_auto.append(r)

        for r in accepted_manual:
            canon_aliases_mut.setdefault(r.norm_p2p, set()).add(r.norm_alias)
            alias_to_canon_mut[r.norm_alias] = r.norm_p2p
            display_canon_mut.setdefault(r.norm_p2p, r.raw_p2p)
            display_aliases_mut.setdefault(r.norm_p2p, []).append(r.raw_alias)

        for r in accepted_auto:
            canon_aliases_mut.setdefault(r.norm_p2p, set()).add(r.norm_alias)
            alias_to_canon_mut[r.norm_alias] = r.norm_p2p
            display_canon_mut.setdefault(r.norm_p2p, r.raw_p2p)
            display_aliases_mut.setdefault(r.norm_p2p, []).append(r.raw_alias)
            auto_entries_mut.setdefault(r.norm_p2p, set()).add(r.norm_alias)

        gen_by_key: dict[str, list[_ParsedAliasRow]] = {}
        seen_gen_pairs: set[tuple[str, str]] = set()
        for gr in generator_rows:
            gpair = (gr.norm_p2p, gr.norm_generator)
            if gpair in seen_gen_pairs:
                continue
            seen_gen_pairs.add(gpair)
            gen_by_key.setdefault(gr.norm_generator, []).append(gr)

        for gen_key, group in gen_by_key.items():
            summary = _bounded_conflict_owners_summary(group, tier_label="generator")
            if summary is not None:
                for item in group:
                    _add_diag(
                        item.lineno,
                        item.raw_row,
                        "generator_conflicts_owner",
                        f"generator name {item.raw_generator!r} is {summary}",
                    )
            else:
                chosen = group[0]
                gen_to_canon_mut[gen_key] = chosen.norm_p2p
                canon_to_gen_mut.setdefault(chosen.norm_p2p, gen_key)
                gen_to_alias_mut[gen_key] = chosen.norm_alias
                display_gen_mut.setdefault(chosen.norm_p2p, chosen.raw_generator)

    if manual_header_state == "invalid" or (
        saw_any_row and manual_header_state != "valid" and not auto_header_valid
    ):
        state = "invalid_header"
    elif not saw_any_row:
        state = "empty"
    elif not saw_non_header_row:
        state = "header_only"
    else:
        state = "loaded"

    sorted_diags = tuple(item[2] for item in sorted(diagnostics, key=lambda entry: (entry[0], entry[1])))

    if strict_header:
        header_err = next((d for d in sorted_diags if d.reason == "invalid_header"), None)
        if state == "invalid_header" or header_err is not None:
            loc = f"{resolved_source}:{header_err.lineno}" if (resolved_source and header_err) else (
                str(resolved_source or DEVICE_ALIASES_FILENAME)
            )
            detail = header_err.message if header_err is not None else "invalid or missing header"
            raise ValueError(f"{loc}: invalid {DEVICE_ALIASES_FILENAME} header ({detail})")

    return DeviceAliasSnapshot(
        path=resolved_source,
        state=state,
        sha256=full_sha256,
        manual_sha256=manual_sha256,
        canonical_to_aliases=MappingProxyType(
            {canon: frozenset(aset) for canon, aset in canon_aliases_mut.items()}
        ),
        alias_to_canonical=MappingProxyType(alias_to_canon_mut),
        display_canonical=MappingProxyType(display_canon_mut),
        display_aliases=MappingProxyType(
            {canon: tuple(raw_list) for canon, raw_list in display_aliases_mut.items()}
        ),
        auto_entries=MappingProxyType(
            {canon: frozenset(aset) for canon, aset in auto_entries_mut.items()}
        ),
        diagnostics=sorted_diags,
        header_columns=effective_header_cols,
        generator_to_canonical=MappingProxyType(gen_to_canon_mut),
        canonical_to_generator=MappingProxyType(canon_to_gen_mut),
        generator_to_alias=MappingProxyType(gen_to_alias_mut),
        display_generators=MappingProxyType(display_gen_mut),
        has_source_column=has_source_column,
        entries_by_source=(
            MappingProxyType(entries_by_source_mut)
            if has_source_column
            else _EMPTY_TUPLE_MAP  # type: ignore[arg-type]
        ),
    )


def read_device_aliases(
    path: Optional[Path],
    *,
    allow_missing: bool = True,
    known_canonicals: Optional[Iterable[str]] = None,
    max_bytes: int = 4 * 1024 * 1024,
    strict_header: bool = True,
) -> DeviceAliasSnapshot:
    """Follow project-level setup symlink at most once, verify regular file <= max_bytes, and parse."""
    if max_bytes < 0:
        raise ValueError(f"max_bytes must be >= 0, got {max_bytes}")
    if path is None:
        if allow_missing:
            return _missing_alias_snapshot(None)
        raise FileNotFoundError("device aliases path is None")

    file_path = Path(path)
    try:
        outer_stat = file_path.lstat()
    except FileNotFoundError:
        if allow_missing:
            return _missing_alias_snapshot(file_path)
        raise

    if stat.S_ISLNK(outer_stat.st_mode):
        link_target = os.readlink(file_path)
        open_target = Path(link_target) if os.path.isabs(link_target) else (file_path.parent / link_target)
        try:
            target_stat = open_target.lstat()
        except FileNotFoundError:
            if allow_missing:
                return _missing_alias_snapshot(file_path)
            raise
        if stat.S_ISLNK(target_stat.st_mode):
            raise ValueError(f"{file_path}: multi-hop leaf symlink chain is not allowed")
        if not stat.S_ISREG(target_stat.st_mode):
            raise ValueError(f"{file_path}: symlink target is not a regular file")
    elif stat.S_ISREG(outer_stat.st_mode):
        open_target = file_path
    else:
        raise ValueError(f"{file_path}: not a regular file")

    open_flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(open_target, open_flags)
    except FileNotFoundError:
        if allow_missing:
            return _missing_alias_snapshot(file_path)
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"{file_path}: symlink target rejected by O_NOFOLLOW") from exc
        raise

    try:
        fd_stat = os.fstat(fd)
        if not stat.S_ISREG(fd_stat.st_mode):
            raise ValueError(f"{file_path}: opened descriptor is not a regular file")
        if fd_stat.st_size > max_bytes:
            raise ValueError(f"{file_path}: size {fd_stat.st_size} exceeds max_bytes {max_bytes}")

        chunks: list[bytes] = []
        total = 0
        read_limit = max_bytes + 1
        while total < read_limit:
            chunk = os.read(fd, min(65536, read_limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{file_path}: size exceeds max_bytes {max_bytes}")
        raw_bytes = b"".join(chunks)
    finally:
        os.close(fd)

    return parse_device_aliases_bytes(
        raw_bytes,
        source_path=file_path,
        known_canonicals=known_canonicals,
        strict_header=strict_header,
    )


def resolve_generator_name(
    generator_name: str,
    csv_hostnames: Iterable[str],
    aliases: Optional[DeviceAliasSnapshot] = None,
) -> Optional[str]:
    """Align a Fabric Studio generator hostname to the unique `02-devices_config.csv` hostname.

    Same-name matches resolve directly without needing a row; otherwise the
    optional 3rd column (`Generator Name`) of `04-device-aliases.csv` maps to
    the device's canonical/alias equivalence group.
    """
    host_list = list(csv_hostnames)
    direct = resolve(generator_name, host_list)
    if direct is not None or aliases is None or not isinstance(generator_name, str):
        return direct

    norm_gen = normalize_alias_token(generator_name)
    skey_gen = short_key(generator_name)
    canon = aliases.generator_to_canonical.get(norm_gen) or aliases.generator_to_canonical.get(skey_gen)
    if canon is None:
        return None

    equiv: set[str] = {canon, short_key(canon)}
    mapped_alias = aliases.generator_to_alias.get(norm_gen) or aliases.generator_to_alias.get(skey_gen)
    if mapped_alias:
        equiv.add(mapped_alias)
        equiv.add(short_key(mapped_alias))
    for item in aliases.canonical_to_aliases.get(canon, ()):
        equiv.add(item)
        equiv.add(short_key(item))

    matches = [
        host for host in host_list
        if normalize_alias_token(host) in equiv or short_key(host) in equiv
    ]
    if len(matches) > 1:
        raise AmbiguousNameError(
            f"generator name {generator_name!r} matches {len(matches)} CSV hosts: {', '.join(matches)}"
        )
    return matches[0] if matches else None


def resolve_with_aliases(
    name: str,
    candidates: Iterable[tuple[str, str]],
    aliases: Optional[DeviceAliasSnapshot] = None,
    *,
    network: Optional[str] = None,
) -> Optional[tuple[str, str]]:
    """Resolve `name` by `resolve_scoped` first, falling back to `aliases` equivalence group within scope."""
    candidate_list = list(candidates)
    direct = resolve_scoped(name, candidate_list, network=network)
    if direct is not None or aliases is None or not isinstance(name, str):
        return direct

    norm_name = normalize_alias_token(name)
    skey_name = short_key(name)
    if not norm_name and not skey_name:
        return None

    matched_canonicals: set[str] = set()
    for tok in (norm_name, skey_name):
        if not tok:
            continue
        owner = aliases.alias_to_canonical.get(tok)
        if owner is not None:
            matched_canonicals.add(owner)
        if tok in aliases.canonical_to_aliases:
            matched_canonicals.add(tok)

    if not matched_canonicals:
        return None

    equiv_group: set[str] = set()
    for canon in matched_canonicals:
        equiv_group.add(canon)
        equiv_group.update(aliases.canonical_to_aliases.get(canon, ()))

    target_net = _normalize_network(network) if network is not None else None
    matches: list[tuple[str, str]] = []
    for cand_net_raw, cand_host in candidate_list:
        cand_net, cand_skey = scoped_short_key(cand_net_raw, cand_host)
        if target_net is not None and cand_net != target_net:
            continue
        cand_norm = normalize_alias_token(cand_host)
        if cand_norm in equiv_group or cand_skey in equiv_group:
            matches.append((cand_net, cand_host))

    if len(matches) > 1:
        formatted = ", ".join(f"{net}:{host}" for net, host in matches)
        raise AmbiguousNameError(f"{name!r} matches {len(matches)} candidates via aliases: {formatted}")
    return matches[0] if matches else None
