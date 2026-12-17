#!/usr/bin/env python3
"""Compare expected LLDPq DOT links with the latest Ethernet collection archive."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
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
from typing import Iterable, Mapping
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
    normalize_alias_token,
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
SUCCESS_STATUSES = {"CONFIRMED_BOTH_SIDE", "CONFIRMED_SW_SIDE"}
ARCHIVE_TIMESTAMP_RE = re.compile(
    r"^(?P<timestamp>\d{8}[-_]\d{4})(?:[^/]*)\.(?:tar\.gz|tgz)$",
    re.IGNORECASE,
)
DAILY_ROLLUP_ARCHIVE_RE = re.compile(r"^\d{8}\.(?:tar\.gz|tgz)$", re.IGNORECASE)
ARCHIVE_MINUTE_PREFIX_RE = re.compile(r"^(\d{8})[-_](\d{4})")
_SU_POD_SORT_RE = re.compile(r"^(su|pod)([0-9]+)$", re.IGNORECASE)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

LLDPQ_WIRE_STATUS = {
    "CONFIRMED_BOTH_SIDE": ("SUCCESS", ""),
    "CONFIRMED_SW_SIDE": ("SUCCESS", ""),
    "DOWN": ("FAILED", "Link Down"),
    "MISSING_INTERFACE": ("FAILED", "Interface missing"),
    "SW_LLDP_PRESENT": ("WARNING", "LLDP neighbor not confirmed"),
    "NO_LLDP": ("WARNING", "No LLDP neighbor"),
    "MISSING_DEVICE": ("NO INFO", "Switch not collected"),
}
WRONG_PEER_SEGMENT_RE = re.compile(
    r"(?P<local>\S+) sees (?P<host>[^:\s]*):(?P<port>\S*), expected (?P<device>[^:\s]+):(?P<interface>\S+)"
)
FORBIDDEN_WIRE_KEYS = frozenset({
    "SU/POD",
    "su_pod",
    "Expected_DstDevice_Alias",
    "expected_dst_device_alias",
})

REPORT_PROVENANCE_SCHEMA = "eth-report-provenance-v1"
REQUIRED_REPORT_SHEETS = frozenset({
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


@dataclass(frozen=True)
class UnexpectedLink:
    device_a: str
    interface_a: str
    device_b: str
    interface_b: str
    detail: str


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


def matching_snapshot_key(
    snapshots: dict[str, dict[str, InterfaceState]],
    expected: str,
    aliases: Mapping[str, frozenset[str]] | None = None,
) -> str | None:
    """Resolve collected actual identity to one planned expected identity."""
    candidates = [
        actual for actual in snapshots
        if device_names_match(actual, expected, aliases)
    ]
    if len(candidates) > 1:
        raise ValueError(
            f"multiple collected device identities match expected {expected!r}: "
            + ", ".join(sorted(candidates))
        )
    return candidates[0] if candidates else None


def normalize_interface(value: str) -> str:
    return value.strip().casefold()


def _alias_owner(name: str, aliases: Mapping[str, frozenset[str]]) -> str | None:
    for canonical, alternate_names in aliases.items():
        if name == canonical or name in alternate_names:
            return canonical
    return None


def _short_alias_owner_for_fqdn_actual(
    actual_short: str,
    aliases: Mapping[str, frozenset[str]],
) -> str | None:
    for canonical, alternate_names in aliases.items():
        if "." not in canonical and actual_short == canonical:
            return canonical
        if any("." not in alt and actual_short == alt for alt in alternate_names):
            return canonical
    return None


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
    # LLDP commonly advertises a domain-qualified local hostname while the
    # planning workbook uses that same host's exact short name.  The inverse
    # is deliberately not inferred.
    if "." in actual_name and "." not in expected_name:
        if actual_name.split(".", 1)[0] == expected_name:
            return True
    alias_map = aliases or {}
    actual_owner = _alias_owner(actual_name, alias_map)
    if actual_owner is None and "." in actual_name:
        actual_owner = _short_alias_owner_for_fqdn_actual(
            actual_name.split(".", 1)[0], alias_map,
        )
    expected_owner = _alias_owner(expected_name, alias_map)
    return bool(actual_owner and actual_owner == expected_owner)


def natural_key(value: str) -> tuple[tuple[int, object], ...]:
    """Case-insensitive natural key: swp2 sorts before swp10."""
    return tuple(
        (1, int(part)) if part.isdigit() else (0, part.casefold())
        for part in re.split(r"(\d+)", value)
        if part
    )


def _natural_location_sort_key(location: str, *, is_air: bool = False) -> tuple[int, int, int, str]:
    """Sort order: AIR partition -> SU numeric (SU2 < SU10) -> POD numeric (POD1 < POD10) -> Core -> lexical."""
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
        return (air_rank, 2, 0, "core")
    return (air_rank, 3, 0, cleaned.casefold())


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


def format_expected_peer_aliases(
    peer_device: str,
    alias_snapshot: DeviceAliasSnapshot | None,
) -> str:
    """Return comma-joined raw `Alias` spellings for `Expected Device B` in read order."""
    if alias_snapshot is None:
        return ""
    norm_peer = normalize_alias_token(peer_device)
    if not norm_peer:
        return ""
    raw_aliases = alias_snapshot.display_aliases.get(norm_peer, ())
    return ", ".join(raw_aliases) if raw_aliases else ""


def _load_location_payload(
    location_path: Path,
    *,
    expected_p2p_sha256: str | None = None,
) -> dict[str, object]:
    """Validate and load `<p2p_stem>-location.json` via `ztp.tools.p2p_standardize`."""
    try:
        from ztp.tools.p2p_standardize import read_location_json
    except ImportError as exc:
        raise ValueError(f"location JSON support module unavailable: {exc}") from exc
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
    from ztp.tools.p2p_standardize import lookup_device_location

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


def command_output(text: str, command: str) -> str:
    matches = list(COMMAND_RE.finditer(text))
    for index, match in enumerate(matches):
        if match.group(1).strip() == command:
            end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
            return text[match.end():end]
    raise ValueError(f"command section not found: {command}")


def parse_interface_table(text: str) -> dict[str, InterfaceState]:
    section = command_output(text, "nv show interface")
    lines = section.splitlines()
    header_index = next(
        (
            i for i, line in enumerate(lines)
            if "Interface" in line and "Admin Status" in line and "Oper Status" in line
        ),
        None,
    )
    if header_index is None or header_index + 1 >= len(lines):
        raise ValueError("nv show interface table header not found")
    separator = lines[header_index + 1]
    spans = list(re.finditer(r"-+", separator))
    if len(spans) < 9:
        raise ValueError("nv show interface table has an unsupported column layout")
    starts = [span.start() for span in spans]

    def column(line: str, index: int) -> str:
        end = starts[index + 1] if index + 1 < len(starts) else len(line)
        return line[starts[index]:end].strip() if starts[index] < len(line) else ""

    states: dict[str, InterfaceState] = {}
    for line in lines[header_index + 2:]:
        if line.startswith("#"):
            break
        name = column(line, 0)
        if not name:
            continue
        # Link validation intentionally covers only physical Ethernet-facing
        # interfaces.  Ignore bonds, VLANs, VRFs, bridges, loopbacks and mgmt.
        if not normalize_interface(name).startswith(("eth", "swp")):
            continue
        state = InterfaceState(
            name=name,
            admin=column(line, 1),
            oper=column(line, 2),
            speed=column(line, 3),
            kind=column(line, 5),
            remote_host=column(line, 6),
            remote_port=column(line, 7),
        )
        states[normalize_interface(name)] = state
    if not states:
        raise ValueError("nv show interface table contains no interface rows")
    return states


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


def archive_snapshots(
    path: Path,
) -> tuple[dict[str, dict[str, InterfaceState]], dict[str, str], list[str]]:
    snapshots: dict[str, dict[str, InterfaceState]] = {}
    display_names: dict[str, str] = {}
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
            except ValueError as exc:
                warnings.append(f"{Path(member.name).name}: {exc}")
    return snapshots, display_names, warnings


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


def expected_peer_matches(
    state: InterfaceState,
    peer: Endpoint,
    aliases: Mapping[str, frozenset[str]] | None = None,
) -> bool:
    if not state.remote_host:
        return False
    return (
        device_names_match(state.remote_host, peer.device, aliases)
        and normalize_interface(state.remote_port) == normalize_interface(peer.interface)
    )


def analyze_link(
    link: ExpectedLink,
    snapshots: dict[str, dict[str, InterfaceState]],
    eth_names: set[str],
    aliases: Mapping[str, frozenset[str]] | None = None,
) -> LinkResult | None:
    def is_switch(endpoint: Endpoint) -> bool:
        return any(
            device_names_match(actual, endpoint.device, aliases)
            for actual in eth_names
        )

    left_is_switch = is_switch(link.left)
    right_is_switch = is_switch(link.right)
    if not left_is_switch and not right_is_switch:
        return None
    link_type = "SW-SW" if left_is_switch and right_is_switch else "SW-OTHER"
    checks: list[tuple[Endpoint, Endpoint, InterfaceState]] = []
    problems: list[tuple[str, str]] = []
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
        checks.append((local, peer, state))
        if state.oper.casefold() != "up":
            problems.append((
                "DOWN",
                f"{local.device}:{local.interface} oper={state.oper or 'unknown'} "
                f"admin={state.admin or 'unknown'}",
            ))
        elif not state.remote_host or not state.remote_port:
            problems.append((
                "NO_LLDP",
                f"{local.device}:{local.interface} is up but has no complete "
                "LLDP Remote Host/Port",
            ))
        elif link_type == "SW-SW" and not expected_peer_matches(state, peer, aliases):
            actual = f"{state.remote_host}:{state.remote_port or '?'}"
            expected = f"{peer.device}:{peer.interface}"
            problems.append((
                "WRONG_PEER",
                f"{local.device}:{local.interface} sees {actual}, expected {expected}",
            ))

    priority = [
        "WRONG_PEER", "DOWN", "NO_LLDP", "MISSING_INTERFACE", "MISSING_DEVICE",
    ]
    if problems:
        status = next(name for name in priority if any(p[0] == name for p in problems))
        detail = "; ".join(message for _, message in problems)
    elif link_type == "SW-SW":
        status = "CONFIRMED_BOTH_SIDE"
        detail = "; ".join(
            f"{local.device}:{local.interface} sees "
            f"{state.remote_host}:{state.remote_port}"
            for local, _peer, state in checks
        )
    else:
        local, peer, state = checks[0]
        status = (
            "CONFIRMED_SW_SIDE"
            if expected_peer_matches(state, peer, aliases)
            else "SW_LLDP_PRESENT"
        )
        detail = "; ".join(
            f"{local.device}:{local.interface} is up and reports "
            f"{state.remote_host}:{state.remote_port}"
            for local, _peer, state in checks
        )
    return LinkResult(
        link_type, status, link.left.device, link.left.interface,
        link.right.device, link.right.interface, detail, link.line,
    )


def unexpected_lldp(
    snapshots: dict[str, dict[str, InterfaceState]],
    expected: set[tuple[tuple[str, str], tuple[str, str]]],
    display_names: dict[str, str] | None = None,
    aliases: Mapping[str, frozenset[str]] | None = None,
) -> list[UnexpectedLink]:
    expected_local_endpoints = {
        endpoint for link in expected for endpoint in link
    }
    unexpected: dict[tuple[str, str], UnexpectedLink] = {}
    for device, interfaces in snapshots.items():
        for state in interfaces.values():
            local = Endpoint(device, state.name)
            if state.oper.casefold() != "up":
                continue
            planned = any(
                normalize_interface(local.interface) == expected_interface
                and device_names_match(device, expected_device, aliases)
                for expected_device, expected_interface in expected_local_endpoints
            )
            if not planned:
                display_device = (display_names or {}).get(device, device)
                key = endpoint_key(local)
                unexpected[key] = UnexpectedLink(
                    display_device,
                    state.name,
                    state.remote_host,
                    state.remote_port,
                    "local interface is Up but absent from the expected DOT",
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
    if status == "WRONG_PEER":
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
    return {
        "status": lldpq_status,
        "local_device": _wire_text(record["device_a"]),
        "local_port": _wire_text(record["interface_a"]),
        "expected_device": _wire_text(record["device_b"]),
        "expected_port": _wire_text(record["interface_b"]),
        "actual_device": _wire_text(obs_map.get("remote_host")),
        "actual_port": _wire_text(obs_map.get("remote_port")),
        "port_status": _wire_text(obs_map.get("oper")),
        "connection_health": health,
        "lldp_status": status,
    }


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


def _build_report_provenance(
    *,
    archive_sha256: str,
    dot_sha256: str,
    inventory_sha256: str,
    aliases_sha256: str,
    location_sha256: str,
) -> dict[str, str]:
    return {
        "lldp_prov_schema": REPORT_PROVENANCE_SCHEMA,
        "lldp_prov_archive_sha256": archive_sha256,
        "lldp_prov_dot_sha256": dot_sha256,
        "lldp_prov_inventory_sha256": inventory_sha256,
        "lldp_prov_aliases_sha256": aliases_sha256,
        "lldp_prov_location_sha256": location_sha256,
    }


def read_eth_report_provenance(report_path: Path) -> dict[str, str] | None:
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
            if not REQUIRED_REPORT_SHEETS.issubset(sheets):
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

    expected_keys = {
        "lldp_prov_schema",
        "lldp_prov_archive_sha256",
        "lldp_prov_dot_sha256",
        "lldp_prov_inventory_sha256",
        "lldp_prov_aliases_sha256",
        "lldp_prov_location_sha256",
    }
    if not expected_keys.issubset(props):
        return None
    if props["lldp_prov_schema"] != REPORT_PROVENANCE_SCHEMA:
        return None
    return {k: props[k] for k in expected_keys}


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
    collected_at: float | None = None,
    display_archive: Path | None = None,
    display_dot: Path | None = None,
    activity_evidence_output: Path | None = None,
    activity_sources: dict[str, Path] | None = None,
    activity_source_sha256: dict[str, str] | None = None,
    activity_cycle_binding: dict | None = None,
    payload_output: Path | None = None,
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    archive_base = re.sub(r"\.tar\.gz$|\.tgz$", "", archive.name, flags=re.I)
    output_path = output_dir / f"{archive_base}-ethernet-topology-validation.xlsx"
    expected_endpoints = {
        endpoint_key(endpoint)
        for link in links for endpoint in (link.left, link.right)
    }

    def endpoint_is_expected(actual_device: str, actual_interface: str) -> bool:
        return any(
            normalize_interface(actual_interface) == expected_interface
            and device_names_match(actual_device, expected_device, aliases)
            for expected_device, expected_interface in expected_endpoints
        )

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

    def is_known_eth_switch(device_name: str) -> bool:
        return any(device_names_match(actual, device_name, aliases) for actual in eth_names)

    def state_fields(endpoint: Endpoint) -> dict[str, str]:
        snapshot_key = matching_snapshot_key(snapshots, endpoint.device, aliases)
        state = (
            snapshots.get(snapshot_key, {}).get(normalize_interface(endpoint.interface))
            if snapshot_key is not None else None
        )
        return {
            "admin": state.admin if state else "",
            "oper": state.oper if state else "",
            "remote_host": state.remote_host if state else "",
            "remote_port": state.remote_port if state else "",
        }

    p2p_links = []
    for link in links:
        left, right = ordered_pair(link.left, link.right)
        p2p_links.append({"left": asdict(left), "right": asdict(right), "line": link.line})
    p2p_links.sort(key=lambda item: (
        natural_key(item["left"]["device"]), natural_key(item["left"]["interface"]),
        natural_key(item["right"]["device"]), natural_key(item["right"]["interface"]),
    ))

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
        base_record = {
            **asdict(result),
            "device_a": left.device,
            "interface_a": left.interface,
            "device_b": right.device,
            "interface_b": right.interface,
            "observation_a": state_fields(left),
            "observation_b": state_fields(right),
        }
        wire_records.append(base_record)
        xlsx_records.append({
            **base_record,
            "su_pod": resolve_eth_device_location(location_payload, left.device, alias_snapshot),
            "expected_dst_device_alias": format_expected_peer_aliases(right.device, alias_snapshot),
        })

    wire_records.sort(key=lambda item: (
        natural_key(str(item["device_a"])), natural_key(str(item["interface_a"])),
        natural_key(str(item["device_b"])), natural_key(str(item["interface_b"])),
    ))
    xlsx_records.sort(key=lambda item: (
        _natural_location_sort_key(
            str(item["su_pod"]),
            is_air=str(item["device_a"]).upper().startswith("AIR-"),
        ),
        natural_key(str(item["device_a"])), natural_key(str(item["interface_a"])),
        natural_key(str(item["device_b"])), natural_key(str(item["interface_b"])),
    ))

    wire_undefined = [asdict(item) for item in unexpected]
    xlsx_undefined = [
        {
            **asdict(item),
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

    metadata = {
        "generated_local": datetime.now().astimezone().isoformat(timespec="seconds"),
        "expected_dot": str(display_dot or dot),
        "collection_archive": str(display_archive or archive),
        "output": str(output_path),
        "collected_ethernet_switches": len(snapshots),
    }

    reuse_existing_report = (
        report_provenance is not None
        and output_path.is_file()
        and read_eth_report_provenance(output_path) == report_provenance
    )

    if reuse_existing_report:
        print(f"[SKIPPED] Result byte provenance is current: {output_path}")
    else:
        xlsx_payload: dict[str, object] = {
            "metadata": metadata,
            "p2p_links": p2p_links,
            "interface_status": interface_status,
            "matching_links": [
                item for item in xlsx_records if item["status"] in SUCCESS_STATUSES
            ],
            "miswired_links": [
                item for item in xlsx_records
                if item["status"] in {"WRONG_PEER", "SW_LLDP_PRESENT", "NO_LLDP"}
            ],
            "missing_links": [
                item for item in xlsx_records
                if item["status"] in {"DOWN", "MISSING_DEVICE", "MISSING_INTERFACE"}
            ],
            "undefined_links": xlsx_undefined,
            "warnings": warnings,
        }
        if report_provenance is not None:
            xlsx_payload["provenance"] = report_provenance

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

        wire_payload = {
            "schema_version": 1,
            "domain": "lldp_results",
            "collection_status": "complete",
            "generated_at": epoch,
            "row_count": len(lldpq_rows),
            "rows": lldpq_rows,
            "metadata": metadata,
            "p2p_links": p2p_links,
            "interface_status": interface_status,
            "matching_links": [
                item for item in wire_records if item["status"] in SUCCESS_STATUSES
            ],
            "miswired_links": [
                item for item in wire_records
                if item["status"] in {"WRONG_PEER", "SW_LLDP_PRESENT", "NO_LLDP"}
            ],
            "missing_links": [
                item for item in wire_records
                if item["status"] in {"DOWN", "MISSING_DEVICE", "MISSING_INTERFACE"}
            ],
            "undefined_links": wire_undefined,
            "warnings": warnings,
        }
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
        write_eth_activity_evidence(
            activity_evidence_output,
            sources=activity_sources,
            source_sha256=activity_source_sha256,
            report_path=output_path,
            result_records=wire_records,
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


def default_output_directory() -> Path:
    """Return the setup-managed project output link, with legacy fallback."""
    managed = WORKSPACE / "ethernet" / "monitor" / "99-output-p2p"
    if is_managed_entrypoint() and managed.is_dir():
        return managed
    primary = TOOL_DIR / "99-output-p2p"
    legacy = TOOL_DIR / "output-p2p"
    return primary if primary.is_dir() or not legacy.is_dir() else legacy


def associated_archive_directory(output_directory: Path) -> Path:
    """Find the Ethernet collection directory belonging to an output tree."""
    output_directory = output_directory.expanduser().resolve()
    candidates = (
        output_directory.parent / "99-output-monitor" / "ethernet" / "eth-info",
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
    output_directory = default_output_directory()
    parser = argparse.ArgumentParser(
        description="Compare an expected *-lldpq.dot with nv show interface data.",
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
        "--eth-info",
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
        "--environment",
        choices=("air", "prod"),
        default=None,
        action=_ExplicitTrackAction,
        help="collection environment filter/check (prod or air)",
    )
    parser.add_argument(
        "--inventory",
        type=Path,
        default=CUMULUS_P2P_DIR / "01-inventory.log",
        action=_ExplicitTrackAction,
        help="inventory rules used to identify Eth-SW devices",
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
        default=output_directory,
        action=_ExplicitTrackAction,
        help="report directory",
    )
    parser.add_argument(
        "--strict-lldp",
        action="store_true",
        help=(
            "deprecated compatibility option; SW-SW and SW-Other "
            "validation now always require LLDP"
        ),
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
    return parser


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = _build_arg_parser()
    ns = parser.parse_args(argv)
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
    args = parser.parse_args(argv)
    explicit: set[str] = getattr(args, "_explicit_options", set())
    managed = is_managed_entrypoint()

    if (
        not managed
        and args.worker_context_fd is None
        and not (explicit & {"dot", "archive", "archive_dir", "output_dir"})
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

        if "output_dir" in explicit:
            output_dir = args.output_dir.expanduser().resolve()
        elif managed:
            managed_out = WORKSPACE / "ethernet" / "monitor" / "99-output-p2p"
            if not managed_out.is_dir():
                raise ValueError(
                    f"setup-managed 99-output-p2p directory is missing: {managed_out}; "
                    "rerun DAY0-Prepare/01-a-setup.py"
                )
            output_dir = managed_out.resolve(strict=True)
        else:
            output_dir = args.output_dir.expanduser().resolve()

        project_dir = (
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
        alias_project_dir = project_dir or dot_project_dir

        if activity_context is not None:
            alias_authority: Path | None = Path(
                activity_context["activity"]["sources"]["device_aliases"]["path"]
            )
            alias_explicit = True
        elif "device_aliases" in explicit:
            alias_authority = args.device_aliases.expanduser().absolute()
            alias_explicit = True
        elif managed:
            alias_authority = WORKSPACE / "ethernet" / "monitor" / "04-device-aliases.csv"
            alias_explicit = False
        elif alias_project_dir is not None and os.path.lexists(alias_project_dir / "04-device-aliases.csv"):
            alias_authority = alias_project_dir / "04-device-aliases.csv"
            alias_explicit = False
        elif (TOOL_DIR / "04-lldp-device-aliases.json").is_file():
            alias_authority = (TOOL_DIR / "04-lldp-device-aliases.json").resolve()
            alias_explicit = False
        else:
            alias_authority = None
            alias_explicit = False

        # Pre-validate explicit alias authority early (before archive/dot body reads).
        if alias_explicit and alias_authority is not None and args.activity_evidence_output is None:
            if alias_authority.suffix.casefold() != ".csv" and not alias_authority.is_file():
                raise ValueError(f"LLDP alias authority file not found: {alias_authority}")
            load_alias_snapshot(
                alias_authority,
                allow_missing_csv=True,
                from_worker_context=(activity_context is not None),
            )

        if activity_context is not None:
            inventory = Path(activity_context["activity"]["sources"]["inventory"]["path"])
        elif "inventory" in explicit:
            inventory = args.inventory.expanduser().resolve()
        elif managed and project_dir is not None and (project_dir / "p2p-rules" / "01-inventory.log").is_file():
            inventory = (project_dir / "p2p-rules" / "01-inventory.log").resolve()
        else:
            inventory = args.inventory.expanduser().resolve()
        if not inventory.is_file():
            raise ValueError(f"inventory file not found: {inventory}")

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
                output_dir, dot, project_dir,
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

            aliases = dict(alias_snapshot.canonical_to_aliases)
            snapshots, display_names, warnings = archive_snapshots(consumed_archive)
            for diag in alias_snapshot.diagnostics:
                alias_label = consumed_aliases.name if consumed_aliases is not None else "04-device-aliases.csv"
                warnings.append(f"{alias_label}:{diag.lineno} [{diag.reason}] {diag.message}")

            patterns, order = load_inventory(consumed_inventory)
            eth_names = {
                normalize_device(endpoint.device)
                for link in links for endpoint in (link.left, link.right)
                if device_type(endpoint.device, patterns, order).casefold() == "eth-sw"
            }
            # A collected .info file is authoritative evidence that the endpoint is
            # an Ethernet switch, even when its name does not match inventory globs.
            eth_names.update(snapshots)
            results = [
                result for link in links
                if (result := analyze_link(link, snapshots, eth_names, aliases)) is not None
            ]
            expected = {canonical_link(link.left, link.right) for link in links}
            unexpected = unexpected_lldp(
                snapshots, expected, display_names, aliases,
            )

            report_provenance = _build_report_provenance(
                archive_sha256=(
                    source_sha256["archive"]
                    if source_sha256 is not None
                    else _file_sha256(consumed_archive)
                ),
                dot_sha256=(
                    source_sha256["dot"]
                    if source_sha256 is not None
                    else _file_sha256(consumed_dot)
                ),
                inventory_sha256=(
                    source_sha256["inventory"]
                    if source_sha256 is not None
                    else _file_sha256(consumed_inventory)
                ),
                aliases_sha256=alias_snapshot.sha256 or "missing",
                location_sha256=location_sha256,
            )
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
                alias_snapshot=alias_snapshot,
                location_payload=location_payload,
                report_provenance=report_provenance,
                collected_at=collected_epoch,
                display_archive=archive,
                display_dot=dot,
                activity_evidence_output=args.activity_evidence_output,
                activity_sources=source_paths if source_sha256 is not None else None,
                activity_source_sha256=source_sha256,
                activity_cycle_binding=cycle_binding,
                payload_output=args.payload_json,
            )
    except (OSError, ValueError, tarfile.TarError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    counts: dict[str, int] = {}
    for result in results:
        counts[result.status] = counts.get(result.status, 0) + 1
    print(f"Expected DOT: {dot}")
    print(f"Latest archive: {archive}")
    print(f"Collected switches: {len(snapshots)}; analyzed links: {len(results)}")
    print("Status: " + "  ".join(f"{key}={counts[key]}" for key in sorted(counts)))
    print(f"Unexpected LLDP links: {len(unexpected)}; collection warnings: {len(warnings)}")
    print(f"Generated: {report_path}")
    failed = any(result.status not in SUCCESS_STATUSES for result in results) or bool(unexpected)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
