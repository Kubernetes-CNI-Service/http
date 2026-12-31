"""Deterministic real-collection device alias extractor (v3.1.11 §12 AUTOALIAS, Owner Y2).

Architecture & governance boundaries:
- Pure shared library module under `monitor/tools/` (`R-039` unidirectional boundary: imports only
  Python standard library, `tools.device_identity`, and `ztp.tools.p2p_standardize`; no `argparse`
  or `__main__` entrypoint, and ZERO background subprocess calls to `b-xlsx_to_dot.py` or
  `p2p-to-validation.py`).
- Per Owner `Y2` decision:
  1) Extracts deterministic aliases ONLY from the latest complete (non-partial) real collection
     snapshot (ETH `sw-info` `.tar.gz` or IB `ibdiagnet2.tgz` / `iblinkinfo.log`) using
     `ztp.tools.p2p_standardize.match_endpoint_device` and `tools.device_identity`.
     No uncollected gap-guessing or `candidate -> verified` two-stage state machine is constructed.
  2) Preserves the manual prefix of `04-device-aliases.csv` before `# --- AUTO-GENERATED-ALIASES ---`
     100% byte-for-byte intact (`manual_sha256` unchanged), with strict manual-wins priority.
  3) Performs zero disk writes when the active auto-generated key-value mappings are unchanged.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tarfile
from typing import Iterable, Mapping, Optional, Sequence
import zipfile

import openpyxl

_REPOSITORY_ROOT = str(Path(__file__).resolve().parents[2])
if _REPOSITORY_ROOT not in sys.path:
    sys.path.insert(0, _REPOSITORY_ROOT)

from tools import device_identity  # noqa: E402
from tools.device_identity import (  # noqa: E402
    AUTO_ALIAS_SECTION_MARKER,
    DEVICE_ALIASES_FILENAME,
    DeviceAliasSnapshot,
)
from ztp.tools import p2p_standardize  # noqa: E402


_PHYSICAL_LINE_RE = re.compile(rb"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+")
_UTF8_BOM = b"\xef\xbb\xbf"
_COMMAND_SECTION_RE = re.compile(r"^# Execute Command:\s*(.+?)\s*$", re.MULTILINE)
_DEVICE_HEADER_RE = re.compile(r"^Device:\s*(\S+)\s*$", re.MULTILINE)
_DOT_EDGE_RE = re.compile(r'^\s*"([^"]+)"\s*:\s*"([^"]+)"\s*--\s*"([^"]+)"\s*:\s*"([^"]+)"')
_NET_DUMP_BLOCK_RE = re.compile(r'^"(.+)",\s*\w+,\s*(0x[0-9a-fA-F]+),\s*LID\s+(\d+)')
_IBLINK_SWITCH_RE = re.compile(r"^Switch:\s+(?P<guid>0x[0-9a-fA-F]+)\s+(?P<description>.+):\s*$")
_IBLINK_PORT_RE = re.compile(
    r'^\s*(?P<src_lid>\d+)\s+(?P<src_port>\d+)\[[^\]]*\]\s*'
    r'==\(\s*(?P<link>.*?)\s*\)==>\s*'
    r'(?:(?P<dst_lid>\d+)\s+(?P<dst_port>\d+))?\[[^\]]*\]\s*'
    r'"(?P<description>[^"]*)"'
)
_VALID_HOSTNAME_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_MAC_LIKE_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
_IGNORED_PEER_TOKENS = frozenset({"", "-", "na", "n/a", "none", "null", "unknown"})
_MELLANOX_FACTORY_MARKER = "Mellanox Technologies"
_NET_DUMP_REQUIRED_COLS = frozenset({
    "#", "ib#", "sta", "physsta", "mtu", "lwa", "lsa",
    "fec mode", "retran", "neighbor guid", "n#", "nlid", "neighbor description",
})


@dataclass(frozen=True)
class AliasExtractionResult:
    """Outcome of one deterministic `04-device-aliases.csv` auto-extraction pass."""

    aliases_path: Path
    updated: bool
    skipped_partial: bool
    all_verified: bool
    auto_pairs: tuple[tuple[str, str], ...]
    observed_devices: tuple[str, ...]
    diagnostics: tuple[str, ...]
    snapshot: DeviceAliasSnapshot


def _resolve_single_hop_aliases_target(path: Path) -> Path:
    """Resolve optional setup symlink at most once, keeping target leaf non-symlink."""
    candidate = Path(path)
    try:
        outer = candidate.lstat()
    except FileNotFoundError:
        return candidate.parent.resolve() / candidate.name

    if stat.S_ISLNK(outer.st_mode):
        raw_link = os.readlink(candidate)
        hop = Path(raw_link) if os.path.isabs(raw_link) else (candidate.parent / raw_link)
        resolved_parent = hop.parent.resolve()
        target = resolved_parent / hop.name
        try:
            tstat = target.lstat()
        except FileNotFoundError:
            return target
        if stat.S_ISLNK(tstat.st_mode):
            raise ValueError(f"{candidate}: multi-hop symlink chain is not allowed")
        if not stat.S_ISREG(tstat.st_mode):
            raise ValueError(f"{candidate}: target is not a regular file")
        return target

    if not stat.S_ISREG(outer.st_mode):
        raise ValueError(f"{candidate}: not a regular file")
    return candidate.parent.resolve() / candidate.name


def _read_regular_bytes_optional(path: Path, *, max_bytes: int = 4 * 1024 * 1024) -> Optional[bytes]:
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{path}: expected single-hop regular file")
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        held = os.fstat(fd)
        if not stat.S_ISREG(held.st_mode) or held.st_size > max_bytes:
            raise ValueError(f"{path}: invalid or oversized alias file")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{path}: exceeds max_bytes {max_bytes}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _split_manual_prefix_bytes(raw_bytes: bytes) -> tuple[bytes, Optional[int], str]:
    """Return `(manual_prefix_bytes, marker_byte_offset, newline_style)` matching `device_identity`."""
    raw_lines = _PHYSICAL_LINE_RE.findall(raw_bytes)
    offset = 0
    newline = "\r\n" if b"\r\n" in raw_bytes else "\n"
    for idx, raw_line in enumerate(raw_lines):
        line_start = offset
        offset += len(raw_line)
        decoded = (
            raw_line[len(_UTF8_BOM):].decode("utf-8")
            if idx == 0 and raw_line.startswith(_UTF8_BOM)
            else raw_line.decode("utf-8")
        )
        if decoded.strip() == AUTO_ALIAS_SECTION_MARKER:
            prefix_offset = 0 if idx == 0 else line_start
            return raw_bytes[:prefix_offset], prefix_offset, newline
    return raw_bytes, None, newline


def _parse_eth_interface_remote_hosts(info_text: str) -> tuple[bool, list[str]]:
    """Parse `nv show interface` fixed-width table; return `(valid_table, observed_remote_hosts)`."""
    matches = list(_COMMAND_SECTION_RE.finditer(info_text))
    section = None
    for idx, match in enumerate(matches):
        if match.group(1).strip() == "nv show interface":
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(info_text)
            section = info_text[match.end():end]
            break
    if section is None:
        return False, []

    lines = section.splitlines()
    header_idx = next(
        (
            i for i, line in enumerate(lines)
            if "Interface" in line and "Admin Status" in line and "Oper Status" in line
        ),
        None,
    )
    if header_idx is None or header_idx + 1 >= len(lines):
        return False, []

    header_line = lines[header_idx]
    sep_line = lines[header_idx + 1]
    spans = list(re.finditer(r"-+", sep_line))
    if len(spans) < 7:
        return False, []
    starts = [s.start() for s in spans]

    def col_slice(row_text: str, col_i: int) -> str:
        if col_i >= len(starts) or starts[col_i] >= len(row_text):
            return ""
        end_pos = starts[col_i + 1] if col_i + 1 < len(starts) else len(row_text)
        return row_text[starts[col_i]:end_pos].strip()

    col_names = [col_slice(header_line, i).casefold() for i in range(len(starts))]
    remote_host_col = next(
        (i for i, label in enumerate(col_names) if "remote host" in label),
        6 if len(starts) >= 9 else None,
    )
    if remote_host_col is None:
        return False, []

    hosts: list[str] = []
    saw_row = False
    for line in lines[header_idx + 2:]:
        if line.startswith(("#", "=")):
            break
        iface = col_slice(line, 0)
        if not iface:
            continue
        saw_row = True
        remote = col_slice(line, remote_host_col)
        if _is_valid_observed_hostname(remote):
            hosts.append(remote)
    return saw_row, hosts


def _is_valid_observed_hostname(value: str) -> bool:
    cleaned = str(value or "").strip()
    if not cleaned or cleaned.casefold() in _IGNORED_PEER_TOKENS:
        return False
    if _MAC_LIKE_RE.fullmatch(cleaned):
        return False
    return bool(_VALID_HOSTNAME_TOKEN_RE.fullmatch(cleaned))


def _extract_ib_switch_hostname(full_name: str) -> str:
    text = str(full_name or "").strip()
    if text.startswith("MF0;"):
        text = text[4:]
    colon = text.rfind(":")
    if colon > 0:
        text = text[:colon]
    slash = text.find("/")
    if slash > 0:
        text = text[:slash]
    return text.strip()


def _extract_ib_neighbor_hostname(raw_desc: str, *, force_switch: bool = False) -> Optional[str]:
    desc = str(raw_desc or "").strip()
    if desc.startswith('"') and desc.endswith('"') and len(desc) >= 2:
        desc = desc[1:-1].strip()
    if not desc or _MELLANOX_FACTORY_MARKER in desc:
        return None
    if force_switch or desc.startswith("MF0;"):
        sw_host = _extract_ib_switch_hostname(desc)
        return sw_host if _is_valid_observed_hostname(sw_host) else None
    parts = desc.rsplit(None, 1)
    if len(parts) != 2:
        return None
    host_part, port_part = parts[0].strip(), parts[1].strip()
    if not port_part or not _is_valid_observed_hostname(host_part):
        return None
    return host_part


def _scoped_eth_csv_short_keys(devices_csv_path: Path, environment: str, network: str = "eth") -> set[str]:
    found: set[str] = set()
    if not devices_csv_path.is_file():
        return found
    allowed = {"air"} if environment == "air" else {"eth", "eth_spx"}
    if network == "spx":
        allowed = {"spx", "spx_leaf", "spx_spine"}
    try:
        with devices_csv_path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames:
                return found
            fmap = {k.strip().casefold(): k for k in reader.fieldnames if k}
            hcol = fmap.get("hostname")
            tcol = fmap.get("type")
            if hcol is None or tcol is None:
                return found
            for row in reader:
                host = str(row.get(hcol) or "").strip()
                dtype = str(row.get(tcol) or "").strip().casefold()
                if not host or host.startswith("#") or dtype not in allowed:
                    continue
                skey = device_identity.short_key(host)
                if skey:
                    found.add(skey)
    except (OSError, csv.Error, UnicodeDecodeError):
        return set()
    return found


def is_complete_eth_snapshot(
    snapshot_path: Path,
    *,
    network: str = "eth",
    devices_csv_path: Optional[Path] = None,
    require_plan: bool = False,
) -> tuple[bool, str]:
    """Verify `snapshot_path` is a complete, non-subset, non-partial Ethernet `.tar.gz`."""
    path = Path(snapshot_path)
    if not path.is_file():
        return False, "snapshot_missing"
    try:
        with tarfile.open(path, "r:gz") as tf:
            members = tf.getmembers()
            info_members = [
                m for m in members if m.isfile() and m.name.casefold().endswith(".info")
            ]
            if not info_members:
                return False, "no_info_members"

            coll_member = next(
                (
                    m for m in members
                    if m.isfile() and Path(m.name).name == "collection.json"
                ),
                None,
            )
            meta: Optional[dict] = None
            has_plan_fields = False
            if coll_member is None:
                if require_plan:
                    return False, "missing_collection_plan"
            else:
                stream = tf.extractfile(coll_member)
                if stream is None:
                    return False, "unreadable_collection_json"
                parsed_meta = json.loads(stream.read().decode("utf-8"))
                if not isinstance(parsed_meta, dict):
                    return False, "invalid_collection_json"
                meta = parsed_meta

                if "subset" in meta:
                    if not isinstance(meta["subset"], bool):
                        return False, "invalid_subset_flag"
                    if meta["subset"] is True:
                        return False, "subset_collection"
                if (
                    bool(meta.get("device_selector"))
                    or str(meta.get("scope_mode") or "").strip().casefold() == "subset"
                ):
                    return False, "subset_collection"

                if "partial" in meta:
                    if not isinstance(meta["partial"], bool):
                        return False, "invalid_partial_flag"
                    if meta["partial"] is True:
                        return False, "partial_collection"

                raw_state = str(meta.get("state") or "").strip().casefold()
                if raw_state not in {"", "success", "complete", "ok"}:
                    return False, "partial_collection"

                if "failed_count" in meta:
                    fc = meta["failed_count"]
                    if isinstance(fc, bool) or not isinstance(fc, int) or fc < 0:
                        return False, "inconsistent_collection_counts"
                    if fc > 0:
                        return False, "partial_collection"
                if bool(meta.get("failed_devices")):
                    return False, "partial_collection"

                has_plan_fields = any(
                    k in meta
                    for k in ("planned_devices", "planned_count", "subset", "partial", "plan_schema_version")
                )
                dc = meta.get("device_count")
                if dc is None and not has_plan_fields:
                    return False, "missing_collection_plan"
                if isinstance(dc, bool) or not isinstance(dc, int) or dc <= 0 or dc != len(info_members):
                    return False, "inconsistent_collection_counts"

                if require_plan or has_plan_fields:
                    raw_planned = meta.get("planned_devices")
                    if not isinstance(raw_planned, list) or not raw_planned:
                        return False, "missing_planned_devices"
                    for p_item in raw_planned:
                        if not isinstance(p_item, str) or not p_item.strip():
                            return False, "missing_planned_devices"
                    pc = meta.get("planned_count")
                    if isinstance(pc, bool) or not isinstance(pc, int) or pc <= 0 or pc != len(raw_planned):
                        return False, "inconsistent_collection_counts"
                    fc_val = int(meta.get("failed_count", 0))
                    if pc != len(info_members) or (pc - fc_val) != dc:
                        return False, "inconsistent_collection_counts"

            observed_info_skeys: set[str] = set()
            for member in info_members:
                stream = tf.extractfile(member)
                if stream is None:
                    return False, f"unreadable_member:{member.name}"
                text = stream.read().decode("utf-8", errors="replace")
                valid_table, _ = _parse_eth_interface_remote_hosts(text)
                if not valid_table:
                    return False, f"incomplete_interface_table:{Path(member.name).name}"
                hdr_match = _DEVICE_HEADER_RE.search(text)
                stem_key = device_identity.short_key(Path(member.name).stem)
                if stem_key:
                    observed_info_skeys.add(stem_key)
                if hdr_match:
                    hdr_key = device_identity.short_key(hdr_match.group(1).strip())
                    if hdr_key:
                        observed_info_skeys.add(hdr_key)

            if meta is not None and (require_plan or has_plan_fields):
                planned_skeys = {
                    device_identity.short_key(h.strip())
                    for h in meta["planned_devices"]
                    if device_identity.short_key(h.strip())
                }
                if len(planned_skeys) != len(meta["planned_devices"]) or not planned_skeys.issubset(observed_info_skeys):
                    return False, "inconsistent_collection_counts"

            if devices_csv_path is not None and Path(devices_csv_path).is_file():
                raw_env = str((meta or {}).get("environment") or "").strip().casefold()
                if raw_env not in {"air", "prod"}:
                    raw_env = "air" if re.search(r"[-_]air\.(?:tar\.gz|tgz)$", path.name, re.I) else "prod"
                csv_skeys = _scoped_eth_csv_short_keys(Path(devices_csv_path), raw_env, network)
                if csv_skeys and not csv_skeys.issubset(observed_info_skeys):
                    return False, "subset_collection"
    except (OSError, tarfile.TarError, EOFError, UnicodeDecodeError, ValueError, TypeError) as exc:
        return False, f"corrupt_archive:{exc}"
    return True, "ok"


def _parse_done_file(done_path: Path) -> dict[str, str]:
    text = done_path.read_text(encoding="utf-8", errors="replace")
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip()
    return fields


def _read_net_dump_text(snapshot_path: Path) -> Optional[str]:
    path = Path(snapshot_path)
    if path.is_dir():
        candidate = path / "ibdiagnet2.net_dump"
        if candidate.is_file():
            return candidate.read_text(encoding="utf-8", errors="replace")
        nested = path / "ibdiagnet2/ibdiagnet2.net_dump"
        if nested.is_file():
            return nested.read_text(encoding="utf-8", errors="replace")
        return None
    if not path.is_file():
        return None
    with tarfile.open(path, "r:gz") as tf:
        for member in tf.getmembers():
            if member.isfile() and Path(member.name).name == "ibdiagnet2.net_dump":
                if member.size > 256 * 1024 * 1024:
                    raise ValueError("ibdiagnet2.net_dump exceeds safety bound")
                stream = tf.extractfile(member)
                if stream is not None:
                    return stream.read().decode("utf-8", errors="replace")
    return None


def _parse_net_dump_devices(net_dump_text: str) -> tuple[bool, list[str]]:
    devices: list[str] = []
    col_map: Optional[dict[str, int]] = None
    min_fields = 0
    expect_header = False
    saw_switch = False

    for line in net_dump_text.splitlines():
        hdr = _NET_DUMP_BLOCK_RE.match(line)
        if hdr is not None:
            saw_switch = True
            sw_host = _extract_ib_switch_hostname(hdr.group(1))
            if _is_valid_observed_hostname(sw_host):
                devices.append(sw_host)
            expect_header = True
            col_map = None
            min_fields = 0
            continue

        stripped = line.strip()
        if not stripped:
            continue
        fields = [f.strip() for f in line.split(":")]
        if expect_header or (len(fields) >= 2 and fields[0] == "#"):
            mapped: dict[str, int] = {}
            for idx, raw in enumerate(fields):
                key = " ".join(raw.lower().split())
                if key and key not in mapped:
                    mapped[key] = idx
            if not _NET_DUMP_REQUIRED_COLS.issubset(mapped):
                return False, []
            col_map = mapped
            min_fields = max(mapped[c] for c in _NET_DUMP_REQUIRED_COLS) + 1
            expect_header = False
            continue

        if col_map is None or len(fields) < min_fields:
            continue
        desc_idx = col_map["neighbor description"]
        raw_desc = ":".join(fields[desc_idx:]).strip() if len(fields) > desc_idx else ""
        nbr_host = _extract_ib_neighbor_hostname(raw_desc)
        if nbr_host is not None:
            devices.append(nbr_host)

    return saw_switch, devices


def _parse_iblinkinfo_devices(iblinkinfo_text: str) -> tuple[bool, list[str]]:
    lines = iblinkinfo_text.splitlines()
    switch_lids: set[int] = set()
    in_sw = False
    for line in lines:
        if _IBLINK_SWITCH_RE.match(line):
            in_sw = True
            continue
        if line.startswith(("CA:", "Router:")):
            in_sw = False
            continue
        if in_sw:
            pm = _IBLINK_PORT_RE.match(line)
            if pm and int(pm.group("src_lid")) > 0:
                switch_lids.add(int(pm.group("src_lid")))

    devices: list[str] = []
    saw_port = False
    active_sw = ""
    for line in lines:
        sw_m = _IBLINK_SWITCH_RE.match(line)
        if sw_m:
            active_sw = _extract_ib_switch_hostname(sw_m.group("description"))
            if _is_valid_observed_hostname(active_sw):
                devices.append(active_sw)
            continue
        if line.startswith(("CA:", "Router:")):
            active_sw = ""
            continue
        if not active_sw:
            continue
        pm = _IBLINK_PORT_RE.match(line)
        if not pm:
            continue
        saw_port = True
        dst_lid = int(pm.group("dst_lid")) if pm.group("dst_lid") else 0
        desc = pm.group("description").strip()
        is_sw = desc.startswith("MF0;") or (dst_lid > 0 and dst_lid in switch_lids)
        nbr = _extract_ib_neighbor_hostname(desc, force_switch=is_sw)
        if nbr is not None:
            devices.append(nbr)
    return saw_port, devices


def is_complete_ib_snapshot(
    snapshot_path: Path,
    *,
    done_path: Optional[Path] = None,
) -> tuple[bool, str]:
    """Verify `snapshot_path` is a complete, non-partial IB snapshot (`ibdiagnet` or `iblinkinfo`)."""
    path = Path(snapshot_path)
    if not path.exists():
        return False, "snapshot_missing"

    resolved_done = done_path
    if resolved_done is None and path.is_file() and "." in path.name:
        auto_done = path.with_name(path.name.rsplit(".", 1)[0] + ".done")
        if auto_done.is_file():
            resolved_done = auto_done

    if resolved_done is not None:
        if not Path(resolved_done).is_file():
            return False, "done_missing"
        try:
            fields = _parse_done_file(Path(resolved_done))
        except OSError as exc:
            return False, f"done_unreadable:{exc}"
        if fields.get("result", "ok") != "ok":
            return False, f"collector_result:{fields.get('result')}"
        if fields.get("rc", "0") in {"124", "137"}:
            return False, f"collector_timeout_rc:{fields.get('rc')}"
        if fields.get("reason", "").strip():
            return False, "collector_partial_reason"
        expected_sha = fields.get("sha256", "").strip().casefold()
        if expected_sha and path.is_file():
            actual_sha = hashlib.sha256(path.read_bytes()).hexdigest()
            if actual_sha != expected_sha:
                return False, "done_sha256_mismatch"

    try:
        if path.is_file() and path.name.casefold().endswith((".log", ".txt", ".out")):
            ok, _ = _parse_iblinkinfo_devices(path.read_text(encoding="utf-8-sig", errors="replace"))
            return (True, "ok") if ok else (False, "empty_iblinkinfo")
        net_dump_text = _read_net_dump_text(path)
        if net_dump_text is None:
            return False, "missing_net_dump"
        ok, _ = _parse_net_dump_devices(net_dump_text)
        return (True, "ok") if ok else (False, "empty_net_dump")
    except (OSError, tarfile.TarError, EOFError, ValueError) as exc:
        return False, f"corrupt_ib_snapshot:{exc}"


def extract_observed_eth_devices(snapshot_path: Path) -> tuple[str, ...]:
    """Return deduplicated observed hostnames from a complete Ethernet `.tar.gz` snapshot."""
    seen: dict[str, str] = {}
    with tarfile.open(snapshot_path, "r:gz") as tf:
        info_members = sorted(
            (m for m in tf.getmembers() if m.isfile() and m.name.casefold().endswith(".info")),
            key=lambda m: m.name.casefold(),
        )
        for member in info_members:
            stream = tf.extractfile(member)
            if stream is None:
                continue
            text = stream.read().decode("utf-8", errors="replace")
            hdr_match = _DEVICE_HEADER_RE.search(text)
            local_name = hdr_match.group(1).strip() if hdr_match else Path(member.name).stem
            if _is_valid_observed_hostname(local_name):
                seen.setdefault(device_identity.normalize_alias_token(local_name), local_name)
            _, peers = _parse_eth_interface_remote_hosts(text)
            for peer in peers:
                seen.setdefault(device_identity.normalize_alias_token(peer), peer)
    return tuple(seen.values())


def extract_observed_ib_devices(snapshot_path: Path) -> tuple[str, ...]:
    """Return deduplicated observed hostnames from a complete IB `ibdiagnet` or `iblinkinfo` snapshot."""
    path = Path(snapshot_path)
    if path.is_file() and path.name.casefold().endswith((".log", ".txt", ".out")):
        _, raw_devices = _parse_iblinkinfo_devices(
            path.read_text(encoding="utf-8-sig", errors="replace")
        )
    else:
        net_dump_text = _read_net_dump_text(path) or ""
        _, raw_devices = _parse_net_dump_devices(net_dump_text)
    seen: dict[str, str] = {}
    for dev in raw_devices:
        seen.setdefault(device_identity.normalize_alias_token(dev), dev)
    return tuple(seen.values())


def _planned_devices_from_dot(dot_path: Path) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if not dot_path.is_file():
        return found
    for line in dot_path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = _DOT_EDGE_RE.match(line)
        if m:
            found.append(("eth", m.group(1).strip()))
            found.append(("eth", m.group(3).strip()))
    return found


def _planned_devices_from_cvt(cvt_path: Path) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if not cvt_path.is_file():
        return found
    try:
        p2p_standardize.validate_xlsx_archive(cvt_path)
        wb = openpyxl.load_workbook(cvt_path, read_only=True, data_only=True)
    except Exception:
        return found
    try:
        if "Nodes" in wb.sheetnames:
            ws = wb["Nodes"]
            rows = ws.iter_rows(values_only=True)
            header = next(rows, None)
            if header:
                cols = {str(c or "").strip().casefold(): idx for idx, c in enumerate(header)}
                name_idx = cols.get("nodename")
                if name_idx is not None:
                    for row in rows:
                        if row and name_idx < len(row) and row[name_idx]:
                            val = str(row[name_idx]).strip()
                            if val:
                                found.append(("ib", val))
        if "Links" in wb.sheetnames:
            ws = wb["Links"]
            rows = ws.iter_rows(values_only=True)
            header = next(rows, None)
            if header:
                cols = {str(c or "").strip().casefold(): idx for idx, c in enumerate(header)}
                for col_key in ("a-node", "z-node"):
                    idx = cols.get(col_key)
                    if idx is None:
                        continue
                    for row in ws.iter_rows(min_row=2, values_only=True):
                        if row and idx < len(row) and row[idx]:
                            val = str(row[idx]).strip()
                            if val:
                                found.append(("ib", val))
    finally:
        wb.close()
    return found


def _planned_devices_from_csv(devices_csv_path: Path) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if not devices_csv_path.is_file():
        return found
    try:
        with devices_csv_path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames:
                return found
            fmap = {k.strip().casefold(): k for k in reader.fieldnames if k}
            hcol = fmap.get("hostname")
            tcol = fmap.get("type")
            if hcol is None:
                return found
            for row in reader:
                host = str(row.get(hcol) or "").strip()
                if not host or host.startswith("#"):
                    continue
                dtype = str(row.get(tcol) or "").strip() if tcol else ""
                try:
                    net = device_identity.device_network_from_type(dtype)
                except ValueError:
                    continue
                if device_identity.short_key(host):
                    found.append((net, host))
    except (OSError, csv.Error, UnicodeDecodeError):
        return found
    return found


def collect_planned_devices(
    *,
    network: str,
    p2p_path: Optional[Path] = None,
    dot_path: Optional[Path] = None,
    cvt_path: Optional[Path] = None,
    devices_csv_path: Optional[Path] = None,
    manual_aliases: Optional[DeviceAliasSnapshot] = None,
) -> list[tuple[str, str]]:
    """Collect deduplicated `(network, canonical_p2p_device)` pairs via `p2p_standardize`."""
    net = network.strip().casefold()
    raw_items: list[tuple[str, str]] = []

    if p2p_path is not None and Path(p2p_path).is_file():
        try:
            real_p2p = Path(p2p_path).resolve(strict=True)
            model = p2p_standardize.standardize_p2p_workbook(
                real_p2p,
                sheet_scope=net if net in {"eth", "ib"} else "all",
                devices_csv_path=devices_csv_path,
                aliases=manual_aliases,
            )
            for link in model.links:
                link_net = link.protocol if link.protocol in {"eth", "ib", "nvl"} else net
                for ep_raw, ep_std in ((link.src_raw, link.src), (link.dst_raw, link.dst)):
                    if ep_raw.state == "real":
                        chosen = ep_std.canonical_device or ep_raw.raw_device
                        ep_net = ep_std.network if ep_std.network in {"eth", "ib", "nvl"} else link_net
                        raw_items.append((ep_net, chosen))
        except (OSError, ValueError, zipfile.BadZipFile, p2p_standardize.ConversionError):
            pass

    csv_items = _planned_devices_from_csv(Path(devices_csv_path)) if devices_csv_path is not None else []
    allowed_csv_nets = (
        {"ib", "server"} if net == "ib"
        else {"eth", "ib", "nvl", "server"} if net == "eth"
        else {"nvl", "server"} if net == "nvl"
        else {net, "server"}
    )
    csv_canon_by_token: dict[str, str] = {}
    ambig_csv_tokens: set[str] = set()
    for n_kind, h in csv_items:
        if n_kind not in allowed_csv_nets:
            continue
        tok = device_identity.normalize_alias_token(h)
        if not tok:
            continue
        if tok in csv_canon_by_token and csv_canon_by_token[tok].casefold() != h.casefold():
            ambig_csv_tokens.add(tok)
        else:
            csv_canon_by_token[tok] = h
    for bad_t in ambig_csv_tokens:
        csv_canon_by_token.pop(bad_t, None)

    def _resolve_plan_item(item_net: str, host: str) -> tuple[str, str]:
        if manual_aliases is not None and csv_canon_by_token:
            tok = device_identity.normalize_alias_token(host)
            if tok and tok not in csv_canon_by_token and tok not in ambig_csv_tokens:
                mapped_canon = manual_aliases.alias_to_canonical.get(tok)
                if mapped_canon and mapped_canon in csv_canon_by_token:
                    return (item_net, csv_canon_by_token[mapped_canon])
        return (item_net, host)

    if dot_path is not None:
        raw_items.extend(_resolve_plan_item(n, h) for n, h in _planned_devices_from_dot(Path(dot_path)))
    if cvt_path is not None:
        raw_items.extend(_resolve_plan_item(n, h) for n, h in _planned_devices_from_cvt(Path(cvt_path)))
    if csv_items:
        existing_skeys = {
            (n, device_identity.short_key(h))
            for n, h in raw_items
            if device_identity.short_key(h)
        }
        for n, h in csv_items:
            skey = device_identity.short_key(h)
            if skey and (n, skey) not in existing_skeys:
                raw_items.append((n, h))
                existing_skeys.add((n, skey))

    deduped: list[tuple[str, str]] = []
    seen_scoped: set[tuple[str, str]] = set()
    for item_net, host in raw_items:
        skey = device_identity.short_key(host)
        if not skey:
            continue
        norm_net = item_net if item_net in {"eth", "ib", "nvl", "server"} else net
        key = (norm_net, skey)
        if key not in seen_scoped:
            seen_scoped.add(key)
            deduped.append((norm_net, host))
    return deduped


def _format_csv_two_col_row(left: str, right: str, newline: str) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator=newline)
    writer.writerow([left, right])
    return buf.getvalue().encode("utf-8")


def _format_csv_source_auto_row(
    raw_p2p: str,
    raw_alias: str,
    *,
    header_columns: int,
    newline: str,
) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator=newline)
    if header_columns == 4:
        writer.writerow(["auto", raw_p2p, raw_alias, ""])
    else:
        writer.writerow(["auto", raw_p2p, raw_alias])
    return buf.getvalue().encode("utf-8")


def _read_single_csv_record_local(lines: list[str], start_idx: int) -> tuple[list[str], int]:
    consumed = 0

    def _iter_lines():
        nonlocal consumed
        for i in range(start_idx, len(lines)):
            consumed += 1
            yield lines[i]

    rec = next(csv.reader(_iter_lines()))
    return rec, max(consumed, 1)


def _partition_source_mode_bytes(
    raw_bytes: bytes,
) -> tuple[bytes, list[bytes], Optional[int], int, bool, str]:
    """Partition multi-Source `04-device-aliases.csv` bytes for `R25-34` in-place `auto` replacement.

    Returns `(trusted_only_bytes, non_auto_source_segments, first_auto_slot,
    raw_auto_record_count, had_legacy_marker, newline)`.
    """
    raw_byte_lines = _PHYSICAL_LINE_RE.findall(raw_bytes)
    newline = "\r\n" if b"\r\n" in raw_bytes else "\n"
    text_lines = [
        (
            raw_line[len(_UTF8_BOM):].decode("utf-8")
            if idx == 0 and raw_line.startswith(_UTF8_BOM)
            else raw_line.decode("utf-8")
        )
        for idx, raw_line in enumerate(raw_byte_lines)
    ]

    trusted_segments: list[bytes] = []
    non_auto_source_segments: list[bytes] = []
    first_auto_slot: Optional[int] = None
    raw_auto_record_count = 0
    had_legacy_marker = False

    saw_header = False
    in_legacy_auto = False
    legacy_auto_first_row = False
    legacy_auto_has_source = True

    idx = 0
    total = len(text_lines)
    while idx < total:
        stripped = text_lines[idx].strip()
        if not stripped:
            trusted_segments.append(raw_byte_lines[idx])
            non_auto_source_segments.append(raw_byte_lines[idx])
            idx += 1
            continue
        if stripped == AUTO_ALIAS_SECTION_MARKER:
            had_legacy_marker = True
            if not in_legacy_auto:
                in_legacy_auto = True
                legacy_auto_first_row = True
            idx += 1
            continue
        if stripped.startswith("#"):
            trusted_segments.append(raw_byte_lines[idx])
            non_auto_source_segments.append(raw_byte_lines[idx])
            idx += 1
            continue

        row, consumed = _read_single_csv_record_local(text_lines, idx)
        rec_bytes = b"".join(raw_byte_lines[idx:idx + consumed])
        idx += consumed

        if not saw_header:
            saw_header = True
            trusted_segments.append(rec_bytes)
            non_auto_source_segments.append(rec_bytes)
            continue

        if in_legacy_auto and legacy_auto_first_row:
            legacy_auto_first_row = False
            folded = tuple(c.strip().casefold() for c in row)
            if folded in device_identity.SUPPORTED_ALIAS_HEADERS:
                legacy_auto_has_source = bool(folded and folded[0] == "source")
                continue

        if in_legacy_auto and not legacy_auto_has_source:
            norm_source = "auto"
        else:
            norm_source = row[0].strip().casefold() if row else ""

        if norm_source == "auto":
            raw_auto_record_count += 1
            if first_auto_slot is None:
                first_auto_slot = len(non_auto_source_segments)
            continue

        non_auto_source_segments.append(rec_bytes)
        if not device_identity.is_auto_alias_source(norm_source):
            trusted_segments.append(rec_bytes)

    return (
        b"".join(trusted_segments),
        non_auto_source_segments,
        first_auto_slot,
        raw_auto_record_count,
        had_legacy_marker,
        newline,
    )


def _atomic_write_aliases(target_path: Path, payload: bytes) -> None:
    parent = target_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    existing_mode = 0o644
    try:
        st = target_path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing to overwrite non-regular alias target: {target_path}")
        existing_mode = stat.S_IMODE(st.st_mode) or 0o644
    except FileNotFoundError:
        pass

    tmp_path = parent / f".{target_path.name}.{secrets.token_hex(12)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(tmp_path, flags, 0o600)
    replaced = False
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fchmod(handle.fileno(), existing_mode)
            os.fsync(handle.fileno())
        os.replace(tmp_path, target_path)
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


def _alias_lock_path(target_path: Path) -> Path:
    monitor_out = target_path.parent / "99-output-monitor"
    if monitor_out.is_dir() and not monitor_out.is_symlink():
        return monitor_out / ".alias-extractor.lock"
    digest = hashlib.sha256(str(target_path).encode("utf-8")).hexdigest()[:24]
    tmp_root = Path(os.environ.get("TMPDIR", "/tmp"))
    return tmp_root / f".http-alias-extractor-{os.geteuid()}-{digest}.lock"


def extract_auto_aliases(
    *,
    aliases_path: Path,
    snapshot_path: Path,
    network: str,
    done_path: Optional[Path] = None,
    p2p_path: Optional[Path] = None,
    dot_path: Optional[Path] = None,
    cvt_path: Optional[Path] = None,
    devices_csv_path: Optional[Path] = None,
    is_partial: bool = False,
) -> AliasExtractionResult:
    """Extract deterministic live aliases from a complete real snapshot into `04-device-aliases.csv`.

    - Skips partial/incomplete snapshots with `skipped_partial=True` and zero writes.
    - Uses `ztp.tools.p2p_standardize.match_endpoint_device` (`exact -> alias -> location_prefix`).
    - Never guesses missing/uncollected sequence numbers (`Y2`: no `candidate -> verified`).
    - Preserves manual section bytes 100% intact with manual-wins priority.
    - Performs zero disk writes when active `(norm_p2p, norm_alias)` pairs are unchanged.
    """
    net = network.strip().casefold()
    if net not in {"eth", "ib"}:
        raise ValueError(f"unsupported network for alias extraction: {network!r}")

    target_path = _resolve_single_hop_aliases_target(Path(aliases_path))
    current_snap = device_identity.read_device_aliases(target_path, allow_missing=True)

    if is_partial:
        return AliasExtractionResult(
            aliases_path=target_path,
            updated=False,
            skipped_partial=True,
            all_verified=len(current_snap.diagnostics) == 0,
            auto_pairs=(),
            observed_devices=(),
            diagnostics=("caller_marked_partial",),
            snapshot=current_snap,
        )

    complete, reason = (
        is_complete_eth_snapshot(snapshot_path, devices_csv_path=devices_csv_path)
        if net == "eth"
        else is_complete_ib_snapshot(snapshot_path, done_path=done_path)
    )
    if not complete:
        return AliasExtractionResult(
            aliases_path=target_path,
            updated=False,
            skipped_partial=True,
            all_verified=len(current_snap.diagnostics) == 0,
            auto_pairs=(),
            observed_devices=(),
            diagnostics=(reason,),
            snapshot=current_snap,
        )

    observed = (
        extract_observed_eth_devices(snapshot_path)
        if net == "eth"
        else extract_observed_ib_devices(snapshot_path)
    )

    lock_file = _alias_lock_path(target_path)
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(lock_file, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        raw_existing = _read_regular_bytes_optional(target_path)
        source_mode = False
        non_auto_source_segments: list[bytes] = []
        first_auto_slot: Optional[int] = None
        raw_auto_record_count = 0
        had_legacy_marker = False
        trusted_only_bytes = b""

        if raw_existing is not None:
            full_existing_snap = device_identity.parse_device_aliases_bytes(
                raw_existing, source_path=target_path
            )
            source_mode = bool(full_existing_snap.has_source_column)
            if source_mode:
                (
                    trusted_only_bytes,
                    non_auto_source_segments,
                    first_auto_slot,
                    raw_auto_record_count,
                    had_legacy_marker,
                    newline,
                ) = _partition_source_mode_bytes(raw_existing)
                manual_prefix_bytes = trusted_only_bytes
                marker_offset = None
                manual_only_snap = device_identity.parse_device_aliases_bytes(
                    trusted_only_bytes, source_path=target_path
                )
            else:
                manual_prefix_bytes, marker_offset, newline = _split_manual_prefix_bytes(raw_existing)
                manual_only_snap = device_identity.parse_device_aliases_bytes(
                    manual_prefix_bytes, source_path=target_path
                )
        else:
            manual_prefix_bytes = b""
            marker_offset = None
            newline = "\n"
            manual_only_snap = device_identity.read_device_aliases(None, allow_missing=True)
            full_existing_snap = manual_only_snap

        planned_candidates = collect_planned_devices(
            network=net,
            p2p_path=p2p_path,
            dot_path=dot_path,
            cvt_path=cvt_path,
            devices_csv_path=devices_csv_path,
            manual_aliases=manual_only_snap,
        )
        known_canon_tokens = {
            device_identity.normalize_alias_token(host)
            for _n, host in planned_candidates
            if device_identity.normalize_alias_token(host)
        }
        current_net_canon_tokens = {
            device_identity.normalize_alias_token(host)
            for cand_net, host in planned_candidates
            if cand_net == net and device_identity.normalize_alias_token(host)
        }

        if raw_existing is not None and known_canon_tokens:
            manual_only_snap = device_identity.parse_device_aliases_bytes(
                manual_prefix_bytes,
                source_path=target_path,
                known_canonicals=known_canon_tokens,
            )
            full_existing_snap = device_identity.parse_device_aliases_bytes(
                raw_existing,
                source_path=target_path,
                known_canonicals=known_canon_tokens,
            )

        manual_owned_canonicals = set(manual_only_snap.canonical_to_aliases.keys())
        manual_owned_aliases = (
            set(manual_only_snap.alias_to_canonical.keys())
            | set(manual_only_snap.generator_to_canonical.keys())
        )
        for diag in manual_only_snap.diagnostics:
            cells_to_guard = diag.raw_row[1:3] if source_mode else diag.raw_row[:2]
            for cell in cells_to_guard:
                tok = device_identity.normalize_alias_token(cell)
                if tok:
                    manual_owned_canonicals.add(tok)
                    manual_owned_aliases.add(tok)

        diagnostics: list[str] = []
        # Map norm_p2p -> list[(raw_p2p, raw_alias, norm_alias)] observed in this snapshot
        matched_this_net: dict[str, list[tuple[str, str, str]]] = {}

        if planned_candidates:
            for obs_name in observed:
                canon_dev, _matched_net, method, _conf, match_diag = (
                    p2p_standardize.match_endpoint_device(
                        obs_name,
                        csv_candidates=planned_candidates,
                        aliases=manual_only_snap,
                        preferred_network=net,
                    )
                )
                if match_diag:
                    diagnostics.append(match_diag)
                    continue
                if method not in {"location_prefix", "exact"}:
                    continue
                norm_canon = device_identity.normalize_alias_token(canon_dev)
                norm_obs = device_identity.normalize_alias_token(obs_name)
                if not norm_canon or not norm_obs or norm_canon == norm_obs:
                    continue
                # Standard short canonical vs FQDN actual is already natively matched by short_key;
                # only emit explicit alias when short_key differs (e.g. location_prefix) or when
                # canonical itself carries a domain suffix.
                if (
                    method == "exact"
                    and device_identity.short_key(canon_dev) == device_identity.short_key(obs_name)
                    and "." not in norm_canon
                ):
                    continue
                matched_this_net.setdefault(norm_canon, []).append((canon_dev, obs_name, norm_obs))

        # Reject reverse ambiguity (two distinct live observed hostnames claiming one planned device)
        verified_new_by_canon: dict[str, tuple[str, str, str]] = {}
        claimed_by_new_alias: dict[str, list[str]] = {}
        for norm_canon, entries in sorted(matched_this_net.items()):
            distinct_norms = {item[2] for item in entries}
            if len(distinct_norms) > 1:
                names = ", ".join(sorted(item[1] for item in entries))
                diagnostics.append(
                    f"ambiguous live devices matching planned {entries[0][0]!r}: {names}"
                )
                continue
            raw_canon, raw_obs, norm_obs = entries[0]
            if (
                norm_canon in manual_owned_canonicals
                or norm_canon in manual_owned_aliases
                or norm_obs in manual_owned_aliases
                or norm_obs in manual_owned_canonicals
                or norm_obs in known_canon_tokens
            ):
                # Manual strictly wins; do not emit conflicting or duplicate auto row.
                continue
            verified_new_by_canon[norm_canon] = (raw_canon, raw_obs, norm_obs)
            claimed_by_new_alias.setdefault(norm_obs, []).append(norm_canon)

        for norm_obs, owners in claimed_by_new_alias.items():
            if len(owners) > 1:
                diagnostics.append(f"ambiguous live alias {norm_obs!r} claimed by {owners!r}")
                for owner in owners:
                    verified_new_by_canon.pop(owner, None)

        # Preserve active valid auto entries from OTHER networks (and uncontradicted entries)
        merged_auto: dict[tuple[str, str], tuple[str, str]] = {}
        used_auto_aliases: set[str] = {item[2] for item in verified_new_by_canon.values()}

        if source_mode:
            for src_key, src_rows in full_existing_snap.by_source.items():
                if src_key != "auto" and device_identity.is_auto_alias_source(src_key):
                    for _rp, ra, _rg in src_rows:
                        na = device_identity.normalize_alias_token(ra)
                        if na:
                            used_auto_aliases.add(na)
            used_auto_canonicals: set[str] = set(verified_new_by_canon.keys())
            for exist_raw_canon, exist_raw_alias, _exist_gen in full_existing_snap.by_source.get("auto", ()):
                exist_norm_canon = device_identity.normalize_alias_token(exist_raw_canon)
                exist_norm_alias = device_identity.normalize_alias_token(exist_raw_alias)
                if not exist_norm_canon or not exist_norm_alias:
                    continue
                if (
                    exist_norm_canon in manual_owned_canonicals
                    or exist_norm_canon in manual_owned_aliases
                    or exist_norm_canon in used_auto_canonicals
                    or exist_norm_alias in manual_owned_aliases
                    or exist_norm_alias in manual_owned_canonicals
                    or exist_norm_alias in known_canon_tokens
                    or exist_norm_alias in used_auto_aliases
                ):
                    continue
                merged_auto[(exist_norm_canon, exist_norm_alias)] = (exist_raw_canon, exist_raw_alias)
                used_auto_canonicals.add(exist_norm_canon)
                used_auto_aliases.add(exist_norm_alias)
        else:
            for exist_norm_canon, exist_alias_set in full_existing_snap.auto_entries.items():
                if (
                    exist_norm_canon in manual_owned_canonicals
                    or exist_norm_canon in manual_owned_aliases
                ):
                    continue
                if exist_norm_canon in verified_new_by_canon:
                    # Current complete snapshot has a fresh verified observation for this canonical
                    continue
                raw_canon = full_existing_snap.display_canonical.get(exist_norm_canon, exist_norm_canon)
                raw_aliases = full_existing_snap.display_aliases.get(exist_norm_canon, ())
                raw_by_norm = {
                    device_identity.normalize_alias_token(a): a for a in raw_aliases
                }
                for exist_norm_alias in sorted(exist_alias_set):
                    if (
                        exist_norm_alias in manual_owned_aliases
                        or exist_norm_alias in manual_owned_canonicals
                        or exist_norm_alias in known_canon_tokens
                        or exist_norm_alias in used_auto_aliases
                    ):
                        continue
                    if exist_norm_canon in current_net_canon_tokens:
                        # Keep prior verified auto alias on this network if device was simply offline
                        pass
                    merged_auto[(exist_norm_canon, exist_norm_alias)] = (
                        raw_canon,
                        raw_by_norm.get(exist_norm_alias, exist_norm_alias),
                    )
                    used_auto_aliases.add(exist_norm_alias)

        for norm_canon, (raw_canon, raw_obs, norm_obs) in sorted(verified_new_by_canon.items()):
            if source_mode and any( owner_a == norm_obs for (_c, owner_a) in merged_auto ):
                continue
            merged_auto[(norm_canon, norm_obs)] = (raw_canon, raw_obs)

        if source_mode:
            existing_auto_pairs_set = {
                (
                    device_identity.normalize_alias_token(rp),
                    device_identity.normalize_alias_token(ra),
                )
                for rp, ra, _rg in full_existing_snap.by_source.get("auto", ())
            }
            non_auto_snap = device_identity.parse_device_aliases_bytes(
                b"".join(non_auto_source_segments),
                source_path=target_path,
                known_canonicals=known_canon_tokens or None,
            )
            auto_diag_present = (
                len(full_existing_snap.diagnostics) > len(non_auto_snap.diagnostics)
                or raw_auto_record_count != len(existing_auto_pairs_set)
                or had_legacy_marker
            )
        else:
            non_auto_snap = manual_only_snap
            existing_auto_pairs_set = {
                (canon, alias_tok)
                for canon, aset in full_existing_snap.auto_entries.items()
                for alias_tok in aset
            }
            auto_diag_present = len(full_existing_snap.diagnostics) > len(manual_only_snap.diagnostics)

        desired_auto_pairs_set = set(merged_auto.keys())

        sorted_raw_pairs = tuple(
            merged_auto[key] for key in sorted(merged_auto.keys())
        )

        # Zero-write idempotency when key-value pairs are unchanged and no stale auto conflict exists!
        if desired_auto_pairs_set == existing_auto_pairs_set and not auto_diag_present:
            all_ok = len(full_existing_snap.diagnostics) == 0 and len(diagnostics) == 0
            return AliasExtractionResult(
                aliases_path=target_path,
                updated=False,
                skipped_partial=False,
                all_verified=all_ok,
                auto_pairs=sorted_raw_pairs,
                observed_devices=observed,
                diagnostics=tuple(diagnostics),
                snapshot=full_existing_snap,
            )

        if raw_existing is None and not sorted_raw_pairs:
            return AliasExtractionResult(
                aliases_path=target_path,
                updated=False,
                skipped_partial=False,
                all_verified=len(diagnostics) == 0,
                auto_pairs=(),
                observed_devices=observed,
                diagnostics=tuple(diagnostics),
                snapshot=full_existing_snap,
            )

        if source_mode:
            insert_at = first_auto_slot if first_auto_slot is not None else len(non_auto_source_segments)
            before_chunks = list(non_auto_source_segments[:insert_at])
            after_chunks = list(non_auto_source_segments[insert_at:])
            auto_chunks = [
                _format_csv_source_auto_row(
                    raw_p2p,
                    raw_alias,
                    header_columns=full_existing_snap.header_columns,
                    newline=newline,
                )
                for raw_p2p, raw_alias in sorted_raw_pairs
            ]
            if auto_chunks and before_chunks and not before_chunks[-1].endswith((b"\n", b"\r")):
                before_chunks.append(newline.encode("utf-8"))
            candidate_bytes = b"".join([*before_chunks, *auto_chunks, *after_chunks])
            if candidate_bytes == raw_existing:
                all_ok = len(full_existing_snap.diagnostics) == 0 and len(diagnostics) == 0
                return AliasExtractionResult(
                    aliases_path=target_path,
                    updated=False,
                    skipped_partial=False,
                    all_verified=all_ok,
                    auto_pairs=sorted_raw_pairs,
                    observed_devices=observed,
                    diagnostics=tuple(diagnostics),
                    snapshot=full_existing_snap,
                )
            baseline_diag_count = len(non_auto_snap.diagnostics)
        else:
            # Construct updated file bytes preserving `manual_prefix_bytes` 100% byte-for-byte!
            chunks: list[bytes] = []
            if raw_existing is None:
                chunks.append(f"P2P Device Name,Alias{newline}".encode("utf-8"))
            else:
                chunks.append(manual_prefix_bytes)
                if manual_prefix_bytes and not manual_prefix_bytes.endswith((b"\n", b"\r")):
                    chunks.append(newline.encode("utf-8"))

            if sorted_raw_pairs or marker_offset is not None:
                chunks.append(f"{AUTO_ALIAS_SECTION_MARKER}{newline}".encode("utf-8"))
                chunks.append(f"P2P Device Name,Alias{newline}".encode("utf-8"))
                for raw_p2p, raw_alias in sorted_raw_pairs:
                    chunks.append(_format_csv_two_col_row(raw_p2p, raw_alias, newline))

            candidate_bytes = b"".join(chunks)
            baseline_diag_count = len(manual_only_snap.diagnostics)

        verified_snap = device_identity.parse_device_aliases_bytes(
            candidate_bytes,
            source_path=target_path,
            known_canonicals=known_canon_tokens or None,
        )
        if len(verified_snap.diagnostics) > baseline_diag_count:
            raise ValueError(
                f"refusing to write auto aliases that introduce diagnostics: {verified_snap.diagnostics!r}"
            )

        _atomic_write_aliases(target_path, candidate_bytes)
        final_snap = device_identity.read_device_aliases(
            target_path,
            allow_missing=False,
            known_canonicals=known_canon_tokens or None,
        )
        all_ok = len(final_snap.diagnostics) == 0 and len(diagnostics) == 0
        return AliasExtractionResult(
            aliases_path=target_path,
            updated=True,
            skipped_partial=False,
            all_verified=all_ok,
            auto_pairs=sorted_raw_pairs,
            observed_devices=observed,
            diagnostics=tuple(diagnostics),
            snapshot=final_snap,
        )
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)
