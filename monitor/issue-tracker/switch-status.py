#!/usr/bin/env python3
"""Prepare the devices with a problem in one collection as rows of the online Issue Tracker's ETH&IB Switch sheet,
and persist per-physical-device collected facts before issue filtering.

Owner 2026-10-23: CableTracker syncs only the two Cabling sheets today. The production ETH, IB and NVL switches
and the UFM servers (UFM belongs to IB) that have a problem are prepared now, in the ETH&IB Switch sheet's
columns and value lists, so CableTracker can sync them once it supports that sheet. This script never contacts
Google and never writes the sheet.

v3.1.11 §11 (R-022 / Q-089 S8 HISTORY): Before filtering down to issue rows, collected facts for all current
inventory devices of the active scope (including healthy zero-issue devices) are persisted atomically under
<project>/99-output-monitor/<network>/<status_dir>/<type>-device-status.json, preserving first_success_at,
last_success_at, the last valid structured raw snapshot + provenance source, and an independent current_attempt
record. Failed or missing collection attempts never advance last_success_at, strictly distinguishing
`Never collected` from `Offline`, and prior history is inherited only when (project, network, environment) and
authoritative physical identity (Serial Number and/or M4-normalized management MAC) match.

A device has a problem when (parsed by the monitor page's own functions, monitor/generate-monitor-html.py):
  - it was expected but returned no information in this collection (not collected);
  - a PSU or FAN reports a state other than ok;
  - an ASIC or PSU temperature sensor reports a state other than ok/normal, or reads at or above its Crit or Max
    threshold; a sensor without thresholds (a UFM HCA) counts from 85 C, where the page turns it red;
  - the system health is "not ok" (switch); for a UFM, the HA state read on the VIP holder is not ok, or without
    it the ufm-enterprise service is failed / not active (a warning that only repeats a PSU/FAN failure is not a
    second problem).
One row per device; several problems share it and it takes the highest priority:
  Critical  temperature state not ok or at/above Crit
  High      not collected, PSU or FAN not ok, temperature at/above Max (or 85 C without thresholds),
            health not ok, UFM HA error, ufm-enterprise failed
  Medium    UFM HA warning, ufm-enterprise not active
RU and Model are formulas in the sheet (looked up by Host Name); rows never carry them ("formula_columns").

    python3 monitor/issue-tracker/switch-status.py [--project-dir DIR] [--type eth|ib|ufm|nvl ...]
                                                   [--archive TAR | --no-archive] [--planned FILE]
                                                   [--environment prod|air]

Without --archive the newest production archive of each type is read and every device of that type in
02-devices_config.csv is expected; a type without any archive is skipped. cron.sh passes the exact archive of
the run (or --no-archive when the run collected nothing of that type) and --planned, the devices it planned
before any dropped out (one name per line; "name|host..." lines are read up to the first "|"), so a device
that dropped out is reported as not collected. --archive and --no-archive take exactly one --type.

Outputs:
  - <project>/99-output-monitor/<network>/issue-tracker/<type>-switch-status.json (production issue rows)
  - <project>/99-output-monitor/<network>/<status_dir>/<type>-device-status.json (S8 per-device collected facts)
Exit 0: written or nothing to do. Exit 2: usage or input error; nothing is written.
"""

from __future__ import annotations

import argparse
import copy
import csv
import errno
import hashlib
import importlib
import importlib.util
import inspect
import json
import math
import os
import re
import secrets
import stat
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence

BASE = Path(__file__).resolve().parent
HTTP_ROOT = BASE.parent.parent
PARSER = HTTP_ROOT / "monitor/generate-monitor-html.py"
OUTPUT_SUBDIR = "issue-tracker"
SCHEMA = "switch-status-v1"
HISTORY_SCHEMA = "switch-device-history-v1"
SHEET = "ETH&IB Switch"
# The sheet's header row (row 2 of the standard Issue Tracker template), in order.
COLUMNS = (
    "Issue#", "Submit Date", "Submitor", "Rack", "RU", "Host Name", "OOB IP", "SN", "Model", "Fabric",
    "Priority", "Issue Description", "NVEX Case ID", "Status", "Owner", "Action Description", "P-Status",
    "Replacement SN", "Replacement ETH0 MAC", "Remark \n(Partner)", "Remark\n(NV)",
)
SUBMITOR = "CVT"
STATUS = "New"                                       # BasicData "HW - NV Status"
PRIORITY_ORDER = ("Critical", "High", "Medium", "Low")   # the sheet's Priority list
TYPES = {
    # inventory types are the production rows of 02-devices_config.csv (AIR is never reported to Issue Tracker)
    "eth": {
        "network": "ethernet",
        "domain": "eth",
        "family": "ETH",
        "info_dir": "eth-info",
        "status_dir": "eth-status",
        "inventory": {"eth", "eth_spx"},
        "air_inventory": {"air"},
        "ufm": False,
    },
    "spx": {
        "network": "spectrumX", "domain": "spx", "family": "SPX",
        "info_dir": "spx-info", "status_dir": "spx-status",
        "inventory": {"spx", "spx_leaf", "spx_spine"}, "air_inventory": set(), "ufm": False,
    },
    "bcm": {
        "network": "ethernet", "domain": "eth", "family": "BCM",
        "info_dir": "bcm-info", "status_dir": "bcm-status",
        "inventory": {"server_bcm"}, "air_inventory": set(), "ufm": False,
    },
    "minerva": {
        "network": "spectrumX", "domain": "spx", "family": "MINERVA",
        "info_dir": "minerva-info", "status_dir": "minerva-status",
        "inventory": {"server_minerva"}, "air_inventory": set(), "ufm": False,
    },
    "ib": {
        "network": "infiniband",
        "domain": "ib",
        "family": "IB",
        "info_dir": "ib-info",
        "status_dir": "ib-status",
        "inventory": {"ib"},
        "air_inventory": set(),
        "ufm": False,
    },
    "ufm": {
        "network": "infiniband",
        "domain": "ib",
        "family": "UFM",
        "info_dir": "ufm-info",
        "status_dir": "ufm-status",
        "inventory": {"server_ufm"},
        "air_inventory": set(),
        "ufm": True,
    },
    "nvl": {
        "network": "nvlink",
        "domain": "nvl",
        "family": "NVL",
        "info_dir": "nvsw-info",
        "status_dir": "nvsw-status",
        "inventory": {"nvl"},
        "air_inventory": set(),
        "ufm": False,
    },
}
FORMULA_COLUMNS = ("RU", "Model")                     # the sheet looks them up by Host Name
# Compute by type: IB, NVLink, the separate SPX network and the UFMs. eth and eth_spx are inband/OOB switches
# (ethernet/monitor/README.md), named by their Cumulus template families: border*, oob*, oobofoob* -> OOB,
# tan* -> Inband (ztp/config/cumulus/template/03-templates-j2/).
COMPUTE_TYPES = {"ib", "nvl", "spx", "spx_leaf", "spx_spine", "server_ufm", "server_minerva"}
FABRIC_PREFIXES = (("OOB", ("border", "oob")), ("Inband", ("tan",)), ("Storage", ("storage",)))
PAGE_RED_WITHOUT_THRESHOLD_C = 85.0                  # generate-monitor-html.py temperature_status_class
UFM_HA_ROLES = {
    "主": "primary", "备": "standby", "离线": "offline", "在线": "online", "不在集群": "not in cluster",
    "Primary": "primary", "Standby": "standby", "Offline": "offline", "Online": "online", "Not in Cluster": "not in cluster",
}
SERIAL_NA_WORDS = frozenset({
    "", "na", "n/a", "none", "null", "tbd", "-", "unknown",
    "not specified", "unspecified", "to be filled by o.e.m.", "default string",
})
NON_AUTHORITATIVE_MACS = frozenset({"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"})
PLATFORM_MAC_KEYS = ("base-mac", "mgmt-mac", "eth0-mac", "system-mac", "mac")

_TOOL_CACHE: dict[str, object] = {}


class InputError(Exception):
    """A usage or input problem; nothing is written (exit 2)."""


class BundleGenerationMismatchError(InputError):
    """Status history and Issue Tracker documents carry mismatched generation stamps."""


def say(message: str) -> None:
    print(f"[SWITCH-STATUS] {message}", flush=True)


def _load_tool_module(name: str):
    """Load `tools.<name>` cleanly in both repository checkouts and minimal staged test trees."""
    cached = _TOOL_CACHE.get(name)
    if cached is not None:
        return cached
    candidates = [HTTP_ROOT / "tools" / f"{name}.py"]
    try:
        parser_root = PARSER.resolve().parent.parent
        candidates.append(parser_root / "tools" / f"{name}.py")
    except OSError:
        pass
    target = next((path for path in candidates if path.is_file()), None)
    if target is None:
        module = importlib.import_module(f"tools.{name}")
        _TOOL_CACHE[name] = module
        return module
    repo_root = str(target.parent.parent)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    try:
        module = importlib.import_module(f"tools.{name}")
    except ModuleNotFoundError:
        if name == "hostname_ranges":
            _load_tool_module("device_identity")
        spec = importlib.util.spec_from_file_location(f"tools.{name}", target)
        if spec is None or spec.loader is None:
            raise InputError(f"cannot load {target}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[f"tools.{name}"] = module
        spec.loader.exec_module(module)
    _TOOL_CACHE[name] = module
    return module


def _load_monitor_tool_module(name: str):
    """Load `monitor.tools.<name>` cleanly in both repository checkouts and minimal staged test trees."""
    cache_key = f"monitor.tools.{name}"
    cached = _TOOL_CACHE.get(cache_key)
    if cached is not None:
        return cached
    candidates = [HTTP_ROOT / "monitor" / "tools" / f"{name}.py"]
    try:
        parser_root = PARSER.resolve().parent.parent
        candidates.append(parser_root / "monitor" / "tools" / f"{name}.py")
    except OSError:
        pass
    target = next((path for path in candidates if path.is_file()), None)
    if target is None:
        module = importlib.import_module(cache_key)
        _TOOL_CACHE[cache_key] = module
        return module
    repo_root = str(target.parent.parent.parent)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    try:
        module = importlib.import_module(cache_key)
    except ModuleNotFoundError:
        if name == "switch_status_xlsx":
            _load_monitor_tool_module("health_classifier")
        spec = importlib.util.spec_from_file_location(cache_key, target)
        if spec is None or spec.loader is None:
            raise InputError(f"cannot load {target}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[cache_key] = module
        spec.loader.exec_module(module)
    _TOOL_CACHE[cache_key] = module
    return module


def normalize_english_reason(raw: object, default: str = "") -> str:
    """Normalize exported collection/status reason strings into clean English ASCII (`R25-05/11`)."""
    xlsx_mod = _load_monitor_tool_module("switch_status_xlsx")
    return xlsx_mod.normalize_switch_reason_ascii(raw, default)


def format_host_list(hostnames: Iterable[str]) -> str:
    """Format a pure same-status terminal host list via `tools.hostname_ranges.compress` (WP-5)."""
    ranges = _load_tool_module("hostname_ranges")
    return ", ".join(ranges.compress(hostnames))


def monitor_parser():
    """The monitor page's parsing functions, loaded privately; the page's own log stays the page's."""
    neighbours = str(PARSER.resolve().parent)  # run as a script, the generator imports its neighbours
    if neighbours not in sys.path:
        sys.path.insert(0, neighbours)
    spec = importlib.util.spec_from_file_location("switch_status_monitor_parser", PARSER)
    if spec is None or spec.loader is None:
        raise InputError(f"cannot load {PARSER}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.log = lambda message: None
    return module


def project_directory(explicit: Path | None) -> Path:
    if explicit is not None:
        directory = Path(explicit).expanduser().resolve()
    else:
        # REQ19 Tier 2 -> Tier 3: check `monitor/issue-tracker/project-files` symlink first (cross-checked
        # against `DAY0-Prepare/activate-project` when present), then fall back to `activate-project`.
        if str(HTTP_ROOT / "tools") not in sys.path:
            sys.path.insert(0, str(HTTP_ROOT / "tools"))
        from project_contract import active_project_dir
        pf_link = BASE / "project-files"
        directory = None
        if os.path.lexists(pf_link):
            if not pf_link.is_symlink():
                raise InputError(f"refusing non-symlink project-files at {pf_link}")
            try:
                pf_target = pf_link.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise InputError(f"dangling project-files link {pf_link}: {exc}") from None
            if os.path.lexists(HTTP_ROOT / "DAY0-Prepare/activate-project"):
                try:
                    active_dir = active_project_dir(HTTP_ROOT)
                except ValueError as exc:
                    raise InputError(f"{exc}; rerun DAY0-Prepare/01-a-setup.py or pass --project-dir") from None
                if active_dir is None or active_dir.resolve(strict=True) != pf_target:
                    raise InputError(
                        f"cross-project mismatch between {pf_link} and DAY0-Prepare/activate-project; "
                        "rerun DAY0-Prepare/01-a-setup.py"
                    )
            directory = pf_target
        if directory is None:
            try:
                directory = active_project_dir(HTTP_ROOT)
            except ValueError as exc:  # project_contract.ActiveProjectPointerError
                raise InputError(f"{exc}; rerun DAY0-Prepare/01-a-setup.py or pass --project-dir") from None
            if directory is None:
                raise InputError("no active project (DAY0-Prepare/activate-project is missing); "
                                 "run DAY0-Prepare/01-a-setup.py or pass --project-dir")
    if not (directory / "99-output-monitor").is_dir():
        raise InputError(f"{directory / '99-output-monitor'} is missing; rerun DAY0-Prepare/01-a-setup.py")
    return directory


def read_inventory(path: Path) -> list[dict]:
    if not path.is_file():
        raise InputError(f"device list not found: {path}")
    with path.open(newline="", encoding="utf-8-sig", errors="replace") as stream:
        rows = []
        for row in csv.DictReader(stream):
            row = {
                str(key).strip().lower(): str(value or "").strip()
                for key, value in row.items()
                if key is not None
            }
            if row.get("hostname") and not row["hostname"].startswith("#"):
                rows.append(row)
    return rows


def _reject_json_nan(token: str) -> object:
    raise ValueError(f"non-standard JSON numeric token rejected: {token!r}")


def read_planned(path: Path, *, expected_archive_sha256: str | None = None) -> set[str]:
    try:
        st = path.lstat()
    except OSError as exc:
        raise InputError(f"cannot read planned devices {path}: {exc.strerror or exc}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise InputError(f"planned devices must be a regular file: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"cannot read planned devices {path}: {getattr(exc, 'strerror', None) or exc}") from None

    stripped = raw_text.lstrip()
    if path.suffix.casefold() == ".json" or stripped.startswith("{"):
        try:
            payload = json.loads(raw_text, parse_constant=_reject_json_nan)
        except ValueError as exc:
            raise InputError(f"invalid JSON planned devices record {path}: {exc}") from None
        if not isinstance(payload, dict):
            raise InputError(f"planned devices JSON must be an object: {path}")
        raw_list = payload.get("planned_devices")
        if not isinstance(raw_list, list) or not raw_list:
            raise InputError(f"planned devices JSON missing non-empty planned_devices: {path}")
        if "planned_count" in payload:
            pc = payload["planned_count"]
            if isinstance(pc, bool) or not isinstance(pc, int) or pc != len(raw_list):
                raise InputError(f"planned devices JSON planned_count mismatch: {path}")
        if expected_archive_sha256 and payload.get("archive_sha256"):
            if str(payload["archive_sha256"]).strip().casefold() != expected_archive_sha256.strip().casefold():
                raise InputError(f"planned devices JSON archive_sha256 disagrees with archive: {path}")
        names: set[str] = set()
        for entry in raw_list:
            if not isinstance(entry, str) or not entry.strip():
                raise InputError(f"invalid hostname in planned_devices JSON: {path}")
            name = entry.split("|", 1)[0].strip()
            if not name or name.startswith("#"):
                raise InputError(f"invalid hostname in planned_devices JSON: {path}")
            names.add(name.casefold())
        return names

    names = set()
    for line in raw_text.splitlines():
        name = line.split("|", 1)[0].strip()
        if name and not name.startswith("#"):
            names.add(name.casefold())
    return names


def fabric(device_type: str, template: str, hostname: str) -> str:
    """The sheet's Fabric: Compute by type, else OOB / Inband / Storage by the start of a word of the template,
    then of the hostname; empty when nothing says."""
    if device_type.strip().casefold() in COMPUTE_TYPES:
        return "Compute"
    for value in (template, hostname):
        words = [word for word in re.split(r"[^a-z0-9]+", value.casefold()) if word]
        for name, prefixes in FABRIC_PREFIXES:
            if any(word.startswith(prefix) for word in words for prefix in prefixes):
                return name
    return ""


def normalize_serial(value: object) -> str:
    """Normalize a hardware serial number, returning '' when missing or placeholder."""
    text = str(value or "").strip()
    return "" if text.casefold() in SERIAL_NA_WORDS else text


def normalize_mgmt_mac(value: object) -> str:
    """Normalize a management MAC via `tools.device_identity.normalize_mac`; '' when missing/non-authoritative."""
    identity = _load_tool_module("device_identity")
    try:
        normalized = identity.normalize_mac(str(value or ""))
    except ValueError:
        return ""
    return "" if normalized in NON_AUTHORITATIVE_MACS else normalized


def _extract_snapshot_mac_hints(parser, raw_text: str) -> tuple[str, dict[str, str], dict[str, set[str]]]:
    """Extract explicit platform mgmt MAC and ip -br link/addr interface MAC maps from a raw `.info` text."""
    secs = parser.split_sections(raw_text)
    platform_mac = ""
    plat = parser.parse_nv_kv(secs.get("nv show platform", ""))
    # Only explicit management MAC keys qualify; `system-mac` / `base-mac` are ASIC/chassis base MACs.
    for key in ("mgmt-mac", "eth0-mac"):
        candidate = normalize_mgmt_mac(plat.get(key, ""))
        if candidate:
            platform_mac = candidate
            break

    link_macs: dict[str, str] = {}
    for cmd, body in secs.items():
        if cmd == "ip -br link" or cmd.startswith("ip -br link "):
            for line in body.splitlines():
                parts = line.split()
                if len(parts) < 3:
                    continue
                ifname = parts[0].split("@", 1)[0].strip()
                mac = normalize_mgmt_mac(parts[2])
                if ifname and mac:
                    link_macs[ifname] = mac

    iface_ips: dict[str, set[str]] = {}
    for cmd, body in secs.items():
        if cmd == "ip -br addr" or cmd.startswith("ip -br addr "):
            for line in body.splitlines():
                parts = line.split()
                if len(parts) < 3:
                    continue
                ifname = parts[0].split("@", 1)[0].strip()
                for token in parts[2:]:
                    addr = token.split("/", 1)[0].strip()
                    if addr:
                        iface_ips.setdefault(ifname, set()).add(addr)

    return platform_mac, link_macs, iface_ips


def resolve_observed_mgmt_mac(info: dict, oob_ip: str) -> str:
    """Resolve the management MAC observed in a `.info` snapshot, if any."""
    hints = info.get("_mac_hints")
    if not isinstance(hints, tuple) or len(hints) != 3:
        return normalize_mgmt_mac(info.get("eth0_mac") or info.get("mac") or "")
    platform_mac, link_macs, iface_ips = hints
    clean_ip = str(oob_ip or "").strip()
    if clean_ip:
        for ifname, ips in iface_ips.items():
            if clean_ip in ips and ifname in link_macs:
                return link_macs[ifname]
    if "eth0" in link_macs:
        return link_macs["eth0"]
    return platform_mac


_GUID_EMPTY_WORDS = frozenset({
    "", "n/a", "na", "none", "null", "unknown", "-", "0", "0x0",
})
_GUID_COLON8_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){7}[0-9a-fA-F]{2}$")
_GUID_COLON4_RE = re.compile(r"^(?:[0-9a-fA-F]{4}:){3}[0-9a-fA-F]{4}$")
_GUID_SCAN_TOKEN_RE = re.compile(
    r"(?:0[xX][0-9a-fA-F]{1,16}|(?:[0-9a-fA-F]{2}:){7}[0-9a-fA-F]{2}|(?:[0-9a-fA-F]{4}:){3}[0-9a-fA-F]{4}|\b[0-9a-fA-F]{16}\b)"
)
_OBS_PAGINATION_OR_ERROR_KEYS = frozenset({
    "next", "next_page", "next_token", "continuation", "continuation_token",
    "truncated", "has_more", "pagination", "error", "errors",
})
_UFM_UNHEALTHY_VALID_STATUSES = frozenset({
    "complete", "incomplete", "failed", "unavailable", "standby", "not_present",
})


def normalize_ib_guid(value: object, *, strict: bool = False) -> str:
    """Normalize a 64-bit IB GUID (`0x...`, 16-hex, colon-hex, or decimal) to `0x%016x`; '' when empty/0."""
    if value is None or isinstance(value, bool):
        if strict and isinstance(value, bool):
            raise ValueError(f"invalid_guid: {value!r}")
        return ""
    if isinstance(value, int):
        if value < 0 or value > (1 << 64) - 1:
            if strict:
                raise ValueError(f"invalid_guid: {value!r}")
            return ""
        return "" if value == 0 else f"0x{value:016x}"
    if not isinstance(value, str):
        if strict:
            raise ValueError(f"invalid_guid: {value!r}")
        return ""
    text = value.strip()
    if text.casefold() in _GUID_EMPTY_WORDS:
        return ""
    number: int | None = None
    if re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", text):
        number = int(text[2:], 16)
    elif re.fullmatch(r"[0-9a-fA-F]{16}", text):
        number = int(text, 16)
    elif _GUID_COLON8_RE.fullmatch(text) or _GUID_COLON4_RE.fullmatch(text):
        number = int(text.replace(":", ""), 16)
    elif re.fullmatch(r"[0-9]{1,20}", text):
        number = int(text, 10)
    if number is None or number < 0 or number > (1 << 64) - 1:
        if strict:
            raise ValueError(f"invalid_guid: {value!r}")
        return ""
    return "" if number == 0 else f"0x{number:016x}"


def _extract_snapshot_ib_guids(parser, raw_text: str, parsed_info: dict) -> tuple[str, ...]:
    """Extract normalized 64-bit Node/System/ASIC GUIDs from an IB/NVL `.info` snapshot."""
    guids: set[str] = set()
    for dev in parsed_info.get("ib_devices") or []:
        if isinstance(dev, dict):
            g = normalize_ib_guid(dev.get("guid"))
            if g:
                guids.add(g)
    for key in ("guid", "node_guid", "system_guid", "sys_image_guid"):
        g = normalize_ib_guid(parsed_info.get(key))
        if g:
            guids.add(g)
    for item in parsed_info.get("guids") or []:
        g = normalize_ib_guid(item)
        if g:
            guids.add(g)

    secs = parser.split_sections(raw_text)
    ib_dev_sec = secs.get("nv show ib device", "")
    if ib_dev_sec:
        for line in ib_dev_sec.splitlines():
            s = line.strip()
            if not s or re.fullmatch(r"[-\s]+", s) or (re.search(r"\bDevice\b", s) and re.search(r"\bGUID\b", s)):
                continue
            for m in _GUID_SCAN_TOKEN_RE.finditer(s):
                g = normalize_ib_guid(m.group(0))
                if g:
                    guids.add(g)
    ibstat_sec = secs.get("ibstat", "")
    if ibstat_sec:
        for line in ibstat_sec.splitlines():
            if "guid:" in line.casefold():
                _, _, rhs = line.partition(":")
                g = normalize_ib_guid(rhs.strip())
                if g:
                    guids.add(g)
    return tuple(sorted(guids))


def _parse_iso_utc(value: object) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp string (or datetime) into an aware UTC datetime."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    norm = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _format_iso_utc(value: datetime | str | None = None) -> str:
    if value is None:
        return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    parsed = _parse_iso_utc(value)
    if parsed is None:
        raise ValueError(f"invalid ISO-8601 UTC timestamp: {value!r}")
    return parsed.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _replacement_record_scope(rec: object) -> tuple[set[str] | None, str | None]:
    """Return `(allowed_kinds, allowed_environment)` for a replacement entry when typed."""
    if not isinstance(rec, dict):
        return None, None
    raw_dev_type = str(rec.get("device_type") or "").strip().casefold()
    raw_csv_type = str(rec.get("type") or "").strip().casefold()
    raw_net = str(rec.get("network") or "").strip().casefold()
    raw_env = str(rec.get("environment") or "").strip().casefold()
    eff_env = raw_env if raw_env in {"prod", "air"} else None

    if raw_csv_type == "air":
        return {"eth"}, "air"
    if raw_dev_type in TYPES:
        return {raw_dev_type}, (eff_env or ("prod" if raw_csv_type else None))
    for kind in ("spx", "bcm", "minerva"):
        if raw_csv_type in TYPES[kind]["inventory"]:
            return {kind}, (eff_env or "prod")
    if raw_csv_type in {"eth", "eth_spx", "eth_jump"}:
        return {"eth"}, (eff_env or "prod")
    if raw_csv_type == "ib":
        return {"ib"}, (eff_env or "prod")
    if raw_csv_type == "server_ufm":
        return {"ufm"}, (eff_env or "prod")
    if raw_csv_type == "nvl":
        return {"nvl"}, (eff_env or "prod")
    if raw_net in {"eth", "ethernet"}:
        return {"eth", "bcm"}, eff_env
    if raw_net in {"spx", "spectrumx"}:
        return {"spx", "minerva"}, eff_env
    if raw_net in {"nvl", "nvlink"}:
        return {"nvl"}, eff_env
    if raw_net in {"ib", "infiniband"}:
        return {"ib", "ufm"}, eff_env
    return None, eff_env


def _read_device_replacement_records(project_dir: Path | None) -> list[dict[str, object]]:
    """Read structured replacement entries from `device-replacements.json` preserving type/network metadata."""
    if project_dir is None:
        return []
    proj = Path(project_dir)
    candidates = (
        proj / "99-output-ztp/device-replacements.json",
        proj / "99-output-monitor/.device-replacements.json",
    )
    records: list[dict[str, object]] = []
    for cand in candidates:
        try:
            st = cand.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
            continue
        try:
            doc = json.loads(cand.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        if not isinstance(doc, dict):
            continue
        raw_devs = doc.get("devices")
        items: list[tuple[str, object]] = []
        if isinstance(raw_devs, dict):
            items = [(str(k), v) for k, v in raw_devs.items()]
        elif isinstance(raw_devs, list):
            for entry in raw_devs:
                if isinstance(entry, dict) and entry.get("hostname"):
                    items.append((str(entry["hostname"]), entry))
        for host_key, rec in items:
            raw_host = str((rec.get("hostname") if isinstance(rec, dict) else None) or host_key).strip()
            cleaned_host = host_key.strip().casefold()
            if not cleaned_host and not raw_host:
                continue
            ts_raw = (
                (rec.get("replaced_effective_at") or rec.get("effective_at"))
                if isinstance(rec, dict)
                else rec
            )
            dt = _parse_iso_utc(ts_raw)
            if dt is None:
                continue
            allowed_kinds, allowed_env = _replacement_record_scope(rec)
            records.append(
                {
                    "key_folded": (raw_host or cleaned_host).rstrip(".").casefold(),
                    "map_key_folded": cleaned_host.rstrip("."),
                    "raw_host": raw_host or host_key.strip(),
                    "dt": dt,
                    "iso": _format_iso_utc(dt),
                    "allowed_kinds": allowed_kinds,
                    "allowed_env": allowed_env,
                }
            )
    return records


def read_device_replacements(project_dir: Path | None) -> dict[str, str]:
    """Read per-host `replaced_effective_at` cutoffs from `99-output-ztp/device-replacements.json`."""
    merged: dict[str, datetime] = {}
    for rec in _read_device_replacement_records(project_dir):
        cleaned_host = str(rec["map_key_folded"] or rec["key_folded"])
        dt = rec["dt"]
        assert isinstance(dt, datetime)
        prev_dt = merged.get(cleaned_host)
        if prev_dt is None or dt > prev_dt:
            merged[cleaned_host] = dt
    return {k: _format_iso_utc(dt) for k, dt in merged.items()}


def _make_empty_unhealthy_summary(status: str) -> dict[str, object]:
    norm_status = status if status in _UFM_UNHEALTHY_VALID_STATUSES else "incomplete"
    return {
        "status": norm_status,
        "total_records": 0,
        "dedup_unhealthy_ports": 0,
        "resolved_link_ports": 0,
        "self_switch_ports": 0,
        "peer_host_ports": 0,
        "peer_unknown_ports": 0,
        "unknown_or_unresolved_records": 0,
        "green_zero_eligible": norm_status == "complete",
        "records": [],
    }


def _no_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate_json_key: {k}")
        out[k] = v
    return out


def _validate_obs_json_bounds(value: object, *, depth: int = 0, check_envelope_keys: bool = True) -> None:
    if depth > 32:
        raise ValueError("json_depth")
    if isinstance(value, str):
        if len(value.encode("utf-8")) > 16384:
            raise ValueError("string_limit")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if check_envelope_keys and str(k).casefold() in _OBS_PAGINATION_OR_ERROR_KEYS:
                raise ValueError(f"unsupported_envelope: {k}")
            _validate_obs_json_bounds(k, depth=depth + 1, check_envelope_keys=check_envelope_keys)
            _validate_obs_json_bounds(v, depth=depth + 1, check_envelope_keys=check_envelope_keys)
    elif isinstance(value, list):
        if len(value) > 100_000:
            raise ValueError("row_limit")
        for item in value:
            _validate_obs_json_bounds(item, depth=depth + 1, check_envelope_keys=check_envelope_keys)


def _strict_parse_obs_bytes(raw: bytes, *, max_bytes: int = 256 * 1024 * 1024) -> object:
    if not raw or len(raw) > max_bytes:
        raise ValueError("empty_or_oversized_body")
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_no_duplicate_json_keys,
        parse_constant=_reject_json_nan,
    )


def _extract_ufm_obs_from_tar(archive: Path) -> tuple[bytes | None, bytes | None, bool]:
    """Return `(unhealthy_ports_bytes, obs_manifest_bytes, has_any_ufm_obs_member)` from a UFM `.tar.gz`."""
    unhealthy_bytes: bytes | None = None
    manifest_bytes: bytes | None = None
    has_ufm_obs = False
    max_member_bytes = 256 * 1024 * 1024
    with tarfile.open(archive, "r:gz") as bundle:
        for member in bundle.getmembers():
            norm_name = member.name.lstrip("./")
            parts = [p for p in norm_name.split("/") if p]
            if "ufm-obs" in parts:
                has_ufm_obs = True
            if not member.isfile():
                continue
            if len(parts) >= 2 and parts[-2] == "ufm-obs" and parts[-1] == "unhealthy_ports.json":
                if member.size > max_member_bytes:
                    raise ValueError("unhealthy_ports_oversized")
                fh = bundle.extractfile(member)
                if fh is not None:
                    unhealthy_bytes = fh.read(max_member_bytes + 1)
            elif len(parts) >= 2 and parts[-2] == "ufm-obs" and parts[-1] == "obs-manifest.json":
                if member.size <= 4 * 1024 * 1024:
                    fh = bundle.extractfile(member)
                    if fh is not None:
                        manifest_bytes = fh.read(4 * 1024 * 1024 + 1)
    return unhealthy_bytes, manifest_bytes, has_ufm_obs


def _manifest_endpoint_status(manifest_obj: object) -> str | None:
    if not isinstance(manifest_obj, dict):
        return None
    endpoints = manifest_obj.get("endpoints")
    ep_entry = endpoints.get("unhealthy_ports") if isinstance(endpoints, dict) else manifest_obj.get("unhealthy_ports")
    if isinstance(ep_entry, dict):
        st = str(ep_entry.get("status") or "").strip().casefold()
        if st in {"complete", "incomplete", "failed", "unavailable"}:
            return st
        if ep_entry.get("truncated") is True:
            return "incomplete"
        if ep_entry.get("error"):
            return "failed"
    elif isinstance(ep_entry, str) and ep_entry.strip().casefold() in {"complete", "incomplete", "failed", "unavailable"}:
        return ep_entry.strip().casefold()
    top_st = str(manifest_obj.get("status") or "").strip().casefold()
    if top_st in {"incomplete", "failed", "unavailable"}:
        return top_st
    return None


def _normalize_port_int(val: object) -> int | None:
    if val is None:
        return None
    if type(val) is not int or not (0 <= val <= 65535):
        raise ValueError(f"invalid_port_number: {val!r}")
    return val


def _normalize_single_unhealthy_record(raw_rec: object) -> tuple[str, dict[str, object]]:
    """Validate and normalize one UFM `unhealthy_ports` record (raw UFM or normalized envelope)."""
    if not isinstance(raw_rec, dict):
        raise ValueError("invalid_record")

    is_normalized_shape = any(
        k in raw_rec for k in ("unhealthy_guid", "unhealthy_node_type", "identity_status", "local_guid")
    )
    if not is_normalized_shape:
        port_id_fields = {"UnhealthyGUID", "UnhealthyPortNumber", "PeerGUID", "PeerPortNumber"}
        if "State" not in raw_rec or not port_id_fields.intersection(raw_rec):
            raise ValueError("unsupported_port_shape")

    raw_u_guid = raw_rec.get("unhealthy_guid", raw_rec.get("UnhealthyGUID", raw_rec.get("local_guid")))
    raw_p_guid = raw_rec.get("peer_guid", raw_rec.get("PeerGUID"))
    u_guid = normalize_ib_guid(raw_u_guid, strict=not is_normalized_shape)
    p_guid = normalize_ib_guid(raw_p_guid, strict=not is_normalized_shape)

    u_port_num = _normalize_port_int(
        raw_rec.get("unhealthy_port_number", raw_rec.get("UnhealthyPortNumber", raw_rec.get("local_port_number")))
    )
    p_port_num = _normalize_port_int(
        raw_rec.get("peer_port_number", raw_rec.get("PeerPortNumber"))
    )

    def _opt_str(v: object) -> str:
        if v is None:
            return ""
        if not isinstance(v, str):
            if is_normalized_shape and isinstance(v, int) and not isinstance(v, bool):
                return str(v)
            raise ValueError("invalid_string")
        return v.strip()

    u_node = _opt_str(raw_rec.get("unhealthy_node", raw_rec.get("UnhealthyNode", raw_rec.get("local_name"))))
    raw_u_type = _opt_str(raw_rec.get("unhealthy_node_type", raw_rec.get("UnhealthyNodeType")))
    u_type = raw_u_type if raw_u_type else "Unknown"

    p_node = _opt_str(raw_rec.get("peer_node", raw_rec.get("PeerNode", raw_rec.get("peer_name"))))
    raw_p_type = _opt_str(raw_rec.get("peer_node_type", raw_rec.get("PeerNodeType")))
    p_type = raw_p_type if raw_p_type else "Unknown"

    raw_u_port_str = _opt_str(
        raw_rec.get("unhealthy_port", raw_rec.get("UnhealthyPortLabel") or raw_rec.get("UnhealthyPort"))
    )
    if not raw_u_port_str and u_port_num is not None and u_port_num > 0:
        raw_u_port_str = str(u_port_num)

    raw_p_port_str = _opt_str(
        raw_rec.get("peer_port", raw_rec.get("PeerPortLabel") or raw_rec.get("PeerPort"))
    )
    if not raw_p_port_str and p_port_num is not None and p_port_num > 0:
        raw_p_port_str = str(p_port_num)

    raw_conds = raw_rec.get("conditions", raw_rec.get("Condition"))
    if raw_conds is None:
        conditions: list[str] = []
    elif isinstance(raw_conds, list):
        cleaned_conds: list[str] = []
        for c in raw_conds:
            if not isinstance(c, str) or not c.strip():
                raise ValueError("invalid_conditions")
            cleaned_conds.append(c.strip())
        conditions = sorted(set(cleaned_conds))
    else:
        raise ValueError("invalid_conditions")

    raw_state = raw_rec.get("state", raw_rec.get("State", raw_rec.get("reported_state")))
    if not isinstance(raw_state, str) or not raw_state.strip():
        if is_normalized_shape and raw_state in (None, ""):
            state_str = "Unknown"
        else:
            raise ValueError("invalid_state")
    else:
        state_str = raw_state.strip()

    status_time = _opt_str(raw_rec.get("status_time", raw_rec.get("StatusTime", raw_rec.get("source_time_raw"))))

    # Qualification check aligned with `ib_monitor/services/collectors/ufm_rest/adapter.py` + `FB10-D1`:
    if u_port_num is not None:
        u_port_ok = u_port_num > 0
        u_port_id = str(u_port_num)
    else:
        u_port_ok = bool(raw_u_port_str and raw_u_port_str.casefold() not in _GUID_EMPTY_WORDS and u_type.casefold() != "unknown")
        u_port_id = raw_u_port_str

    if p_port_num is not None:
        p_port_ok = p_port_num > 0
        p_port_id = str(p_port_num)
    else:
        p_port_ok = bool(raw_p_port_str and raw_p_port_str.casefold() not in _GUID_EMPTY_WORDS)
        p_port_id = raw_p_port_str

    computed_qualified = bool(u_guid and u_port_ok and p_guid and p_port_ok)
    explicit_id_status = _opt_str(raw_rec.get("identity_status"))
    if explicit_id_status in {"unresolved", "guid_conflict", "ambiguous_hostname"}:
        id_status = explicit_id_status
    elif explicit_id_status == "qualified":
        id_status = "qualified" if (u_guid and p_guid) else "unresolved"
    else:
        id_status = "qualified" if computed_qualified else "unresolved"

    if id_status == "qualified":
        rec_key = json.dumps(_sanitize_strict_json([u_guid, u_port_id, p_guid, p_port_id]), separators=(",", ":"), allow_nan=False)
    else:
        disc = {
            "u_guid": u_guid or str(raw_u_guid or ""),
            "u_node": u_node,
            "u_type": u_type,
            "u_port": raw_u_port_str,
            "u_port_num": u_port_num,
            "p_guid": p_guid or str(raw_p_guid or ""),
            "p_node": p_node,
            "p_type": p_type,
            "p_port": raw_p_port_str,
            "p_port_num": p_port_num,
            "conditions": conditions,
            "state": state_str,
            "status_time": status_time,
        }
        rec_key = "unresolved:" + hashlib.sha256(
            json.dumps(_sanitize_strict_json(disc), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        ).hexdigest()

    normalized: dict[str, object] = {
        "unhealthy_guid": u_guid,
        "unhealthy_node": u_node,
        "unhealthy_node_type": u_type,
        "unhealthy_port": raw_u_port_str,
        "unhealthy_port_number": u_port_num,
        "peer_guid": p_guid,
        "peer_node": p_node,
        "peer_node_type": p_type,
        "peer_port": raw_p_port_str,
        "peer_port_number": p_port_num,
        "conditions": conditions,
        "state": state_str,
        "status_time": status_time,
        "identity_status": id_status,
    }
    return rec_key, normalized


def _dedup_port_key(rec: dict[str, object], idx: int) -> tuple[object, ...]:
    u_guid = str(rec.get("unhealthy_guid") or "")
    u_pnum = rec.get("unhealthy_port_number")
    u_port = str(rec.get("unhealthy_port") or "")
    u_type = str(rec.get("unhealthy_node_type") or "Unknown").casefold()
    id_st = str(rec.get("identity_status") or "")

    if u_guid and ((isinstance(u_pnum, int) and u_pnum > 0) or (u_pnum is None and u_port and u_type != "unknown" and id_st == "qualified")):
        return ("self", u_guid, str(u_pnum) if isinstance(u_pnum, int) and u_pnum > 0 else u_port)

    p_guid = str(rec.get("peer_guid") or "")
    p_pnum = rec.get("peer_port_number")
    p_port = str(rec.get("peer_port") or "")
    if p_guid and ((isinstance(p_pnum, int) and p_pnum > 0) or p_port):
        return ("peer", p_guid, str(p_pnum) if isinstance(p_pnum, int) and p_pnum > 0 else p_port)

    return ("unresolved", idx)


def aggregate_ufm_unhealthy_ports(
    ufm_source: object,
    *,
    obs_manifest: object = None,
    is_standby: bool = False,
) -> dict[str, object]:
    """Aggregate UFM `ufm-obs/unhealthy_ports.json` into the frozen `FB10-D1` 3-metric + bucket summary."""
    if is_standby:
        return _make_empty_unhealthy_summary("standby")
    if ufm_source is None:
        return _make_empty_unhealthy_summary("not_present")

    manifest_obj: object = None
    if isinstance(obs_manifest, dict):
        manifest_obj = obs_manifest
    elif isinstance(obs_manifest, (bytes, bytearray)):
        try:
            manifest_obj = _strict_parse_obs_bytes(bytes(obs_manifest), max_bytes=4 * 1024 * 1024)
        except (UnicodeDecodeError, ValueError):
            return _make_empty_unhealthy_summary("incomplete")
    elif isinstance(obs_manifest, str) and obs_manifest.strip():
        try:
            manifest_obj = _strict_parse_obs_bytes(obs_manifest.encode("utf-8"), max_bytes=4 * 1024 * 1024)
        except (UnicodeDecodeError, ValueError):
            return _make_empty_unhealthy_summary("incomplete")

    raw_payload: object = None
    if isinstance(ufm_source, Path) or (
        isinstance(ufm_source, str)
        and not ufm_source.lstrip().startswith(("[", "{"))
        and ("\n" not in ufm_source)
    ):
        src_path = Path(ufm_source)
        if not src_path.is_file():
            return _make_empty_unhealthy_summary("not_present")
        if src_path.name.endswith((".tar.gz", ".tgz")):
            try:
                up_bytes, mf_bytes, has_obs = _extract_ufm_obs_from_tar(src_path)
            except (OSError, EOFError, tarfile.TarError, ValueError):
                return _make_empty_unhealthy_summary("incomplete")
            if not has_obs and up_bytes is None and mf_bytes is None:
                return _make_empty_unhealthy_summary("not_present")
            if mf_bytes is not None and manifest_obj is None:
                try:
                    manifest_obj = _strict_parse_obs_bytes(mf_bytes, max_bytes=4 * 1024 * 1024)
                except (UnicodeDecodeError, ValueError):
                    return _make_empty_unhealthy_summary("incomplete")
            mf_status = _manifest_endpoint_status(manifest_obj)
            if up_bytes is None:
                return _make_empty_unhealthy_summary(mf_status if mf_status in {"incomplete", "failed", "unavailable"} else "unavailable")
            try:
                raw_payload = _strict_parse_obs_bytes(up_bytes)
            except (UnicodeDecodeError, ValueError):
                return _make_empty_unhealthy_summary("failed" if mf_status == "failed" else "incomplete")
        else:
            try:
                raw_payload = _strict_parse_obs_bytes(src_path.read_bytes())
            except (OSError, UnicodeDecodeError, ValueError):
                return _make_empty_unhealthy_summary("incomplete")
    elif isinstance(ufm_source, (bytes, bytearray)):
        try:
            raw_payload = _strict_parse_obs_bytes(bytes(ufm_source))
        except (UnicodeDecodeError, ValueError):
            return _make_empty_unhealthy_summary("incomplete")
    elif isinstance(ufm_source, str):
        try:
            raw_payload = _strict_parse_obs_bytes(ufm_source.encode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return _make_empty_unhealthy_summary("incomplete")
    elif isinstance(ufm_source, (dict, list, tuple)):
        raw_payload = ufm_source
    else:
        return _make_empty_unhealthy_summary("incomplete")

    mf_status = _manifest_endpoint_status(manifest_obj)
    if mf_status in {"incomplete", "failed", "unavailable"}:
        return _make_empty_unhealthy_summary(mf_status)

    raw_records: list[object]
    if isinstance(raw_payload, dict):
        env_status = str(raw_payload.get("status") or "").strip().casefold()
        if env_status in {"incomplete", "failed", "unavailable", "standby", "not_present"}:
            return _make_empty_unhealthy_summary(env_status)
        if env_status != "complete" or not isinstance(raw_payload.get("records"), list):
            return _make_empty_unhealthy_summary("incomplete")
        try:
            _validate_obs_json_bounds(raw_payload["records"], check_envelope_keys=False)
        except ValueError:
            return _make_empty_unhealthy_summary("incomplete")
        raw_records = list(raw_payload["records"])
    elif isinstance(raw_payload, (list, tuple)):
        raw_list = list(raw_payload)
        try:
            _validate_obs_json_bounds(raw_list, check_envelope_keys=True)
        except ValueError:
            return _make_empty_unhealthy_summary("incomplete")
        raw_records = raw_list
    else:
        return _make_empty_unhealthy_summary("incomplete")

    dedup_rows: dict[str, dict[str, object]] = {}
    try:
        for item in raw_records:
            rkey, norm_rec = _normalize_single_unhealthy_record(item)
            if rkey in dedup_rows:
                if dedup_rows[rkey] != norm_rec:
                    return _make_empty_unhealthy_summary("incomplete")
            else:
                dedup_rows[rkey] = norm_rec
    except ValueError:
        return _make_empty_unhealthy_summary("incomplete")

    records = list(dedup_rows.values())
    total_records = len(records)
    dedup_ports = {_dedup_port_key(r, i) for i, r in enumerate(records)}
    resolved_link_ports = sum(1 for r in records if r.get("identity_status") == "qualified")
    self_switch_ports = sum(
        1
        for r in records
        if r.get("identity_status") == "qualified"
        and str(r.get("unhealthy_node_type") or "").casefold() == "switch"
    )
    peer_host_ports = sum(
        1
        for r in records
        if r.get("identity_status") == "qualified"
        and str(r.get("unhealthy_node_type") or "").casefold() == "host"
    )
    peer_unknown_ports = sum(
        1
        for r in records
        if str(r.get("unhealthy_node_type") or "").casefold() not in {"switch", "host"}
        or r.get("identity_status") != "qualified"
    )
    unknown_or_unresolved_records = total_records - self_switch_ports - peer_host_ports

    return {
        "status": "complete",
        "total_records": total_records,
        "dedup_unhealthy_ports": len(dedup_ports),
        "resolved_link_ports": resolved_link_ports,
        "self_switch_ports": self_switch_ports,
        "peer_host_ports": peer_host_ports,
        "peer_unknown_ports": peer_unknown_ports,
        "unknown_or_unresolved_records": unknown_or_unresolved_records,
        "green_zero_eligible": total_records == 0,
        "records": records,
    }


def summarize_ib_switch_unhealthy_ports(
    ufm_summary: dict[str, object],
    *,
    host: str,
    switch_info: dict | None,
    switch_guids: Iterable[str] = (),
    conflicting_guids: set[str] | frozenset[str] = frozenset(),
    unique_short_key: bool = True,
    parser=None,
) -> dict[str, object]:
    """Project fleet `ufm_summary` onto a single IB switch without marking peer-host/unknown switches NOT OK."""
    status = str(ufm_summary.get("status") or "not_present")
    if status != "complete":
        return _make_empty_unhealthy_summary(status)

    own_guids = {normalize_ib_guid(g) for g in switch_guids if normalize_ib_guid(g)}
    if switch_info is not None:
        for g in switch_info.get("_ib_guid_hints") or ():
            ng = normalize_ib_guid(g)
            if ng:
                own_guids.add(ng)
        for dev in switch_info.get("ib_devices") or ():
            if isinstance(dev, dict):
                ng = normalize_ib_guid(dev.get("guid"))
                if ng:
                    own_guids.add(ng)

    short_fn = parser.short_key if parser is not None else (lambda s: str(s or "").strip().rstrip(".").split(".", 1)[0].casefold())
    host_folded = host.strip().casefold()
    host_skey = short_fn(host) if unique_short_key else ""

    def _name_hits(node_name: object) -> bool:
        raw = str(node_name or "").strip()
        if not raw:
            return False
        if raw.casefold() == host_folded:
            return True
        if host_skey and short_fn(raw) == host_skey:
            return True
        return False

    matched_records: list[dict[str, object]] = []
    self_switch_ports = 0
    peer_host_ports = 0
    peer_unknown_ports = 0
    unknown_or_unresolved = 0
    unattributed_fabric_records = 0

    for raw_rec in (ufm_summary.get("records") or []):  # type: ignore[union-attr]
        if not isinstance(raw_rec, dict):
            continue
        u_guid = str(raw_rec.get("unhealthy_guid") or "")
        p_guid = str(raw_rec.get("peer_guid") or "")
        u_node = str(raw_rec.get("unhealthy_node") or "")
        p_node = str(raw_rec.get("peer_node") or "")
        u_type = str(raw_rec.get("unhealthy_node_type") or "Unknown")
        p_type = str(raw_rec.get("peer_node_type") or "Unknown")
        id_status = str(raw_rec.get("identity_status") or "unresolved")

        has_any_switch_anchor = bool(
            (u_type.casefold() == "switch" and (u_guid or u_node))
            or (p_type.casefold() == "switch" and (p_guid or p_node))
            or u_guid
            or p_guid
        )
        if not has_any_switch_anchor:
            unattributed_fabric_records += 1

        u_guid_conflict = bool(u_guid and u_guid in conflicting_guids)
        p_guid_conflict = bool(p_guid and p_guid in conflicting_guids)
        self_hit = bool((u_guid and u_guid in own_guids) or (u_type.casefold() != "host" and _name_hits(u_node)))
        peer_hit = bool((p_guid and p_guid in own_guids) or (p_type.casefold() != "host" and _name_hits(p_node)))

        if not self_hit and not peer_hit:
            continue

        rec_copy = copy.deepcopy(raw_rec)
        if (self_hit and u_guid_conflict) or (peer_hit and p_guid_conflict):
            rec_copy["identity_status"] = "guid_conflict"
            id_status = "guid_conflict"

        if self_hit and u_type.casefold() == "switch" and id_status == "qualified":
            self_switch_ports += 1
            rec_copy["match_role"] = "self_switch"
        elif peer_hit and u_type.casefold() == "host" and id_status == "qualified":
            peer_host_ports += 1
            rec_copy["match_role"] = "peer_host"
        else:
            unknown_or_unresolved += 1
            if peer_hit and (u_type.casefold() not in {"switch", "host"} or id_status != "qualified"):
                peer_unknown_ports += 1
                rec_copy["match_role"] = "peer_unknown"
            elif peer_hit:
                rec_copy["match_role"] = "peer_switch"
            else:
                rec_copy["match_role"] = "unresolved"
        matched_records.append(rec_copy)

    total_records = len(matched_records)
    dedup_ports = {_dedup_port_key(r, i) for i, r in enumerate(matched_records)}
    resolved_link_ports = sum(1 for r in matched_records if r.get("identity_status") == "qualified")
    green_zero = bool(
        status == "complete"
        and total_records == 0
        and switch_info is not None
        and unattributed_fabric_records == 0
    )
    return {
        "status": "complete",
        "total_records": total_records,
        "dedup_unhealthy_ports": len(dedup_ports),
        "resolved_link_ports": resolved_link_ports,
        "self_switch_ports": self_switch_ports,
        "peer_host_ports": peer_host_ports,
        "peer_unknown_ports": peer_unknown_ports,
        "unknown_or_unresolved_records": unknown_or_unresolved,
        "green_zero_eligible": green_zero,
        "records": matched_records,
    }


def _sanitize_strict_json(obj):
    """Recursively convert non-finite floats (NaN / +Inf / -Inf) to None for strict RFC 8259 JSON."""
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        return {k: _sanitize_strict_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_strict_json(item) for item in obj]
    if isinstance(obj, tuple):
        return [_sanitize_strict_json(item) for item in obj]
    return obj


def _json_safe(value):
    """Ensure parsed snapshot structures round-trip deterministically as pure JSON."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, dict):
        return {
            str(k): _json_safe(v)
            for k, v in value.items()
            if not str(k).startswith("_")
        }
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, set):
        return [_json_safe(item) for item in sorted(value, key=str)]
    return str(value)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _archive_environment(archive: Path | None, explicit_env: str | None) -> str:
    detected: str | None = None
    if archive is not None:
        try:
            with tarfile.open(archive, "r:gz") as bundle:
                member = next(
                    (
                        item for item in bundle.getmembers()
                        if Path(item.name).name == "collection.json" and item.size <= 65536
                    ),
                    None,
                )
                if member is not None:
                    stream = bundle.extractfile(member)
                    if stream is not None:
                        raw_env = str(json.loads(stream.read().decode("utf-8")).get("environment") or "").strip().casefold()
                        if raw_env == "air":
                            detected = "air"
                        elif raw_env in ("prod", "production"):
                            detected = "prod"
        except (OSError, EOFError, tarfile.TarError, UnicodeDecodeError, ValueError):
            detected = None
        if detected is None and re.search(r"[-_]air\.(?:tar\.gz|tgz)$", archive.name, re.IGNORECASE):
            detected = "air"
    if explicit_env in ("prod", "air"):
        if detected is not None and detected != explicit_env:
            raise InputError(
                f"archive {archive.name} belongs to environment '{detected}', not --environment '{explicit_env}'"
            )
        return explicit_env
    return detected or "prod"


def _number(value) -> float | None:
    try:
        return None if value is None else float(value)
    except (TypeError, ValueError):
        return None


def temperature_issue(sensor: dict) -> dict | None:
    name = str(sensor.get("name") or "sensor")
    current = _number(sensor.get("current"))
    maximum, critical = _number(sensor.get("maximum")), _number(sensor.get("critical"))
    state = str(sensor.get("state") or "").strip()
    limits = "".join(f" {label} {value:.1f}C" for label, value in (("Max", maximum), ("Crit", critical))
                      if value is not None)
    reading = f"{current:.1f}C" if current is not None else "no reading"
    evidence = dict(kind="temperature", component=name, state=state, current_c=current,
                    maximum_c=maximum, critical_c=critical)
    if state and state.casefold() not in {"ok", "normal"}:
        return dict(evidence, priority="Critical", text=f"{name}: {reading} state={state}")
    if current is not None and critical is not None and current >= critical:
        return dict(evidence, priority="Critical", text=f"{name}: {reading} >= Crit {critical:.1f}C")
    if current is not None and maximum is not None and current >= maximum:
        return dict(evidence, priority="High", text=f"{name}: {reading} >= Max {maximum:.1f}C ({limits.strip()})")
    if (current is not None and maximum is None and critical is None
            and current >= PAGE_RED_WITHOUT_THRESHOLD_C):
        return dict(evidence, priority="High",
                    text=f"{name}: {reading} >= {PAGE_RED_WITHOUT_THRESHOLD_C:.1f}C (no device threshold)")
    return None


def ufm_health_issue(info: dict, *, hardware: bool) -> dict | None:
    """The HA state read on the VIP holder decides when it was collected (a standby's inactive ufm-enterprise is
    normal); otherwise this UFM's own ufm-enterprise service does. The page turns a PSU/FAN failure into a
    warning; that warning alone is not a second problem."""
    health = str(info.get("health") or "").casefold()
    summary = str(info.get("ha_summary") or "")
    if summary and summary not in {"\u672a\u5c31\u7eea", "Not Ready", "-"}:  # apply_ufm_ha_status ran for this UFM
        if info.get("ha_ok"):
            return None
        state = health if health in ("error", "warning") else "warning"
        norm_summary = normalize_english_reason(summary, "")
        sep = " | " if " | " in norm_summary else " \u00b7 "
        role, _, online = norm_summary.partition(sep)
        role_txt = UFM_HA_ROLES.get(role.strip(), normalize_english_reason(role.strip(), "").lower())
        text = f"UFM HA {state}: {role_txt}"
        if online.strip():
            text += ", " + normalize_english_reason(online.strip(), "").replace("Online", "online")
        return dict(
            kind="ha",
            component="ufm-ha",
            state=state,
            priority="High" if state == "error" else "Medium",
            text=normalize_english_reason(text, f"UFM HA {state}"),
            detail=normalize_english_reason(info.get("ha_detail"), ""),
        )
    if health == "error":
        return dict(kind="health", component="ufm-enterprise", state=health, priority="High",
                    text="UFM service ufm-enterprise: failed")
    if health == "warning" and not hardware:
        return dict(kind="health", component="ufm-enterprise", state=health, priority="Medium",
                    text="UFM service ufm-enterprise: not active")
    return None


def _archive_subset_planned(archive: Path | None) -> set[str] | None:
    """If `archive` carries `collection.json` with `subset: true`, return its planned device names."""
    if archive is None or not archive.is_file():
        return None
    try:
        with tarfile.open(archive, "r:gz") as bundle:
            member = next(
                (
                    item for item in bundle.getmembers()
                    if Path(item.name).name == "collection.json" and item.size <= 262144
                ),
                None,
            )
            if member is None:
                return None
            stream = bundle.extractfile(member)
            if stream is None:
                return None
            meta = json.loads(stream.read().decode("utf-8"), parse_constant=_reject_json_nan)
    except (OSError, EOFError, tarfile.TarError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(meta, dict) or meta.get("subset") is not True:
        return None
    raw_list = meta.get("planned_devices")
    if not isinstance(raw_list, list) or not raw_list:
        return None
    names = {
        entry.split("|", 1)[0].strip().casefold()
        for entry in raw_list
        if isinstance(entry, str) and entry.split("|", 1)[0].strip() and not entry.lstrip().startswith("#")
    }
    return names or None


def is_sn2201_m_model(info: object) -> bool:
    """Return True when switch model/system_type matches DC-busbar `SN2201_M` (`R25-04`)."""
    hc = _load_monitor_tool_module("health_classifier")
    return hc.is_sn2201_m_model(info)


def _is_psu_only_health_reason(info: object) -> bool:
    """Delegate PSU-only reason check to `health_classifier._is_psu_only_reason` (`R25-04`)."""
    hc = _load_monitor_tool_module("health_classifier")
    reason = str(info.get("system_health_reason") or "") if isinstance(info, dict) else str(info or "")
    return hc._is_psu_only_reason(reason)


def _normalize_switch_snapshot_step0(info: dict, *, ufm: bool) -> dict:
    """Step-0 `SN2201_M` DC-busbar `PSU == '-'` normalization aligned with `health_classifier.py`."""
    if ufm or not isinstance(info, dict) or not is_sn2201_m_model(info):
        return info
    hc = _load_monitor_tool_module("health_classifier")
    norm = dict(info)
    norm["psu_ok"] = 0
    norm["psu_fail"] = 0
    norm["psu_temperatures"] = []
    norm["psu_temperature_details"] = []
    norm["inventory_components"] = [
        c for c in (info.get("inventory_components") or [])
        if not (isinstance(c, dict) and str(c.get("type") or "").strip().casefold() == "psu")
    ]
    fan_bad = any(
        isinstance(c, dict)
        and str(c.get("type") or "").strip().casefold() == "fan"
        and str(c.get("state") or "").strip().casefold() not in {"", "ok"}
        for c in norm["inventory_components"]
    ) or int(info.get("fan_fail") or 0) > 0
    temp_bad = any(temperature_issue(s) is not None for s in (info.get("asic_temperature_details") or []))
    eff_health = hc.compute_effective_switch_health(
        info.get("health"),
        model=info,
        psu="-",
        fan="fail" if fan_bad else "ok",
        temp="crit" if temp_bad else "ok",
        leaking=str(info.get("leakage_status") or ""),
        system_health_reason=str(info.get("system_health_reason") or ""),
    )
    if eff_health.sn2201_dc_psu_exempted:
        norm["health"] = "ok"
        norm["sn2201_dc_psu_exempted"] = True
    return norm


def device_issues(info: dict, *, ufm: bool) -> list[dict]:
    hc = _load_monitor_tool_module("health_classifier")
    issues = []
    hardware = False
    is_nvl = str(info.get("sw_type") or "").upper() in {"NVL", "NVLINK"}
    is_sn2201_m = (not ufm) and hc.is_sn2201_m_model(info)
    absent_states = {"n/a", "na", "absent", "not present", "not-present", "none", "-", "removed"}
    for component in info.get("inventory_components") or []:
        kind = component.get("type")
        state = str(component.get("state") or "")
        if kind in ("psu", "fan") and state != "ok":
            if is_sn2201_m and kind == "psu":
                continue
            if is_nvl and state.strip().casefold() in absent_states and int(info.get(f"{kind}_ok") or 0) == 0:
                continue
            hardware = True
            comp_name = normalize_english_reason(component.get("name", kind.upper()), str(kind).upper())
            state_txt = normalize_english_reason(state, state)
            issues.append(dict(kind=kind, component=component.get("name", ""), state=state_txt, priority="High",
                               text=f"{comp_name}: state={state_txt}"))
    temp_sensors = list(info.get("asic_temperature_details") or []) + (
        [] if is_sn2201_m else list(info.get("psu_temperature_details") or [])
    )
    for sensor in temp_sensors:
        issue = temperature_issue(sensor)
        if issue is not None:
            issues.append(issue)
    if str(info.get("leakage_status") or "").casefold() == "leak":
        bad_sensors = [
            f"{s.get('name') or 'sensor'}={s.get('state') or 'leak'}"
            for s in (info.get("leakage_sensors") or [])
            if isinstance(s, dict) and str(s.get("state") or "").strip().casefold() not in {"", "ok"}
        ]
        detail_txt = ", ".join(bad_sensors) if bad_sensors else "non-ok sensor"
        issues.append(
            dict(
                kind="leakage",
                component="leakage",
                state="leak",
                priority="Critical",
                text=f"Leakage sensor alert: {normalize_english_reason(detail_txt, detail_txt)}",
            )
        )
    health = str(info.get("health") or "").casefold()
    if ufm:
        issue = ufm_health_issue(info, hardware=hardware)
        if issue is not None:
            issues.append(issue)
    else:
        eff_health = hc.compute_effective_switch_health(
            info.get("health"),
            model=info,
            psu=(
                "-"
                if is_sn2201_m
                else (
                    "fail"
                    if any(i["kind"] == "psu" for i in issues) or int(info.get("psu_fail") or 0) > 0
                    else ("ok" if int(info.get("psu_ok") or 0) > 0 else "-")
                )
            ),
            fan="fail" if any(i["kind"] == "fan" for i in issues) or int(info.get("fan_fail") or 0) > 0 else "ok",
            temp="crit" if any(i["kind"] == "temperature" for i in issues) else "ok",
            leaking=(
                "leak"
                if any(i["kind"] == "leakage" for i in issues) or str(info.get("leakage_status") or "").casefold() == "leak"
                else ""
            ),
            system_health_reason=str(info.get("system_health_reason") or ""),
        )
        if health and health != "ok" and eff_health.health_observed and not eff_health.effective_health_ok:
            issues.append(dict(kind="health", component="system", state=health, priority="High",
                               text="System health: not ok"))
    return issues


def newest_archive(parser, directory: Path, kind: str, *, environment: str = "prod") -> Path | None:
    if not directory.is_dir():
        return None
    if kind in {"eth", "spx"}:
        key = "air" if environment == "air" else "production"
        return parser.find_latest_eth_tars(directory).get(key)
    return parser.find_latest_tar(directory)


def managed_node_counts(content: str) -> dict | None:
    """Read cmsh fixed-width columns. Empty Category is not an IP or a device class."""
    if "# Command failed:" in content:
        return None
    lines = content.splitlines()
    for index, header in enumerate(lines[:-1]):
        if "Category" not in header or "Status" not in header:
            continue
        columns = {header[m.start():m.end()].strip(): slice(m.start(), m.end())
                   for m in re.finditer(r"-{2,}", lines[index + 1])}
        if {"Category", "Status"} <= columns.keys():
            break
    else:
        return None
    groups = {}
    for line in lines[index + 2:]:
        category = line[columns["Category"]].strip()
        if not category:
            continue
        group = groups.setdefault(category, {"up": 0, "total": 0})
        group["total"] += 1
        if re.match(r"\s*\[\s*UP\s*\]", line[columns["Status"]]):
            group["up"] += 1
    return {"up": sum(g["up"] for g in groups.values()),
            "total": sum(g["total"] for g in groups.values()), "categories": groups}


def bcm_ha_status(content: str) -> tuple[str, bool | None]:
    role = "Unknown"
    match = re.search(r"(?im)^\s*Node Status:\s*running in (active|passive)\b", content)
    if match:
        role = match[1].title()
    if re.search(r"\bFAILED\b", content, re.I):
        return role, False
    directions = {}
    current = None
    for line in content.splitlines():
        hosts = re.match(r"\s*([\w.-]+)\*?\s*->\s*([\w.-]+)\*?", line)
        if hosts:
            current = hosts.groups()
            directions[current] = set()
        check = re.fullmatch(r"\s*(mysql|ping|status)\s+\[\s*OK\s*\]\s*", line)
        if current and check:
            directions[current].add(check[1])
    if (len(directions) == 2 and all(len(checks) == 3 for checks in directions.values())
            and all((b, a) in directions for a, b in directions) and "# Command failed:" not in content):
        return role, True
    return role, None


def parse_server_info(parser, name: str, text: str, when, family: str) -> dict:
    # The common Linux sections follow the UFM format. Discard UFM-only service and HA defaults.
    sections = parser.split_sections(text)
    def value(cmd):
        raw = sections.get(cmd, "").strip()
        return "" if "# Command failed:" in raw else raw

    def field(cmd, pattern):
        match = re.search(pattern, value(cmd), re.M)
        return match[1] if match else ""

    info = parser.parse_ufm_info_file(name, text, when)
    ubuntu = (field("lsb_release -a", r"^Release:\s*([\d.]+)")
              or field("cat /etc/os-release", r"""^VERSION_ID=["']?([\d.]+)"""))
    info.update(device_kind=family.lower(), sw_type=family,
                version=f"Ubuntu: {ubuntu or 'N/A'}", ubuntu_version=ubuntu,
                kernel_version=value("uname -r"), version_source="",
                ha_summary="", ha_ok=None, ha_detail="", ha_role="",
                server_interface_details=info.pop("ufm_interface_details", []))
    info.pop("ufm_release", None)
    for key in ("serial", "model", "system_type", "bios_version", "uptime"):
        if "# Command failed:" in str(info.get(key, "")):
            info[key] = ""
    info["health"] = "warning" if info["psu_fail"] or info["fan_fail"] else "ok"
    if family == "BCM":
        release = field("cat /etc/cm-install-release", r"^release:\s*([\d.]+)")
        nodes = sections.get("cmsh -c 'device;list'", "")
        counts = managed_node_counts(nodes)
        info.update(bcm_version=release, version=f"BCM: {release or 'N/A'}\n{info['version']}",
                    managed_nodes=counts, managed_nodes_error="" if counts is not None else
                    ("cmsh command failed" if "# Command failed:" in nodes else "Missing cmsh Category/Status columns"))
        info["ha_detail"] = sections.get("cmha status", "").strip()
        info["ha_role"], info["ha_ok"] = bcm_ha_status(info["ha_detail"])
    return info


def collected(parser, archive: Path, *, ufm: bool, family: str = "") -> tuple[list[dict], datetime | None]:
    when = parser.parse_archive_time_utc(archive)
    supports_family = (not ufm) and ("family" in inspect.signature(parser.parse_info_file).parameters)
    try:
        texts = parser.extract_info_files(archive)
        devices = []
        for name, text in sorted(texts.items()):
            if family in {"BCM", "MINERVA"}:
                parsed = parse_server_info(parser, name, text, when, family)
            elif ufm:
                parsed = parser.parse_ufm_info_file(name, text, when)
            elif supports_family and family:
                parsed = parser.parse_info_file(name, text, when, family="ETH" if family == "SPX" else family)
                if family == "SPX":
                    parsed["sw_type"] = "SPX"
            else:
                parsed = parser.parse_info_file(name, text, when)
            if not ufm:
                parsed = _normalize_switch_snapshot_step0(parsed, ufm=False)
            parsed["_source_member"] = f"{name}.info"
            parsed["_mac_hints"] = _extract_snapshot_mac_hints(parser, text)
            if not ufm:
                parsed["_ib_guid_hints"] = _extract_snapshot_ib_guids(parser, text, parsed)
            devices.append(parsed)
        if ufm:
            for _reporter, content in sorted(parser.extract_info_files(archive, ".ha").items()):
                parser.apply_ufm_ha_status(devices, content)
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise InputError(f"cannot read {archive}: {exc}") from None
    return devices, when


def _alias_equivalence_tokens(
    identity_mod,
    aliases,
    host: str,
    *,
    allow_short_fallback: bool = True,
) -> tuple[set[str], set[str]]:
    if aliases is None:
        return set(), set()
    norm_host = identity_mod.normalize_alias_token(host)
    skey_host = identity_mod.short_key(host)
    matched_canonicals: set[str] = set()
    if norm_host:
        owner = aliases.alias_to_canonical.get(norm_host)
        if owner is not None:
            matched_canonicals.add(owner)
        if norm_host in aliases.canonical_to_aliases:
            matched_canonicals.add(norm_host)
        gen_owner = getattr(aliases, "generator_to_canonical", {}).get(norm_host)
        if gen_owner is not None:
            matched_canonicals.add(gen_owner)
    if not matched_canonicals and allow_short_fallback and skey_host and "." in norm_host:
        short_cand_canonicals: set[str] = set()
        for canon, al_set in aliases.canonical_to_aliases.items():
            if ("." not in canon and identity_mod.short_key(canon) == skey_host) or any(
                "." not in al and identity_mod.short_key(al) == skey_host for al in al_set
            ):
                short_cand_canonicals.add(canon)
        for gen_tok, gen_canon in getattr(aliases, "generator_to_canonical", {}).items():
            if "." not in gen_tok and identity_mod.short_key(gen_tok) == skey_host:
                short_cand_canonicals.add(gen_canon)
        if len(short_cand_canonicals) == 1:
            matched_canonicals.update(short_cand_canonicals)
    if not matched_canonicals:
        return set(), set()
    equiv_norms: set[str] = set()
    canon_to_gen = getattr(aliases, "canonical_to_generator", {})
    for canon in matched_canonicals:
        equiv_norms.add(canon)
        equiv_norms.update(aliases.canonical_to_aliases.get(canon, ()))
        if canon in canon_to_gen and canon_to_gen[canon]:
            equiv_norms.add(canon_to_gen[canon])
    equiv_skeys = {identity_mod.short_key(item) for item in equiv_norms if identity_mod.short_key(item)}
    return equiv_norms, equiv_skeys


def _match_all_device_snapshots(
    parser,
    hosts: Sequence[str],
    devices: Sequence[dict],
    inventory_names: set[str],
    *,
    aliases=None,
) -> dict[str, tuple[dict | None, str | None]]:
    """Deterministic global two-pass 1-to-1 matching across all hosts in the `(domain, environment)` scope."""
    identity = _load_tool_module("device_identity")
    scope_hosts = sorted(
        {
            identity.normalize_alias_token(h)
            for h in (*inventory_names, *hosts)
            if identity.normalize_alias_token(h)
        }
    )
    direct_skey_counts: dict[str, int] = {}
    for h_norm in scope_hosts:
        sk = parser.short_key(h_norm)
        if sk:
            direct_skey_counts[sk] = direct_skey_counts.get(sk, 0) + 1

    exact_tokens: dict[str, set[str]] = {}
    short_tokens: dict[str, set[str]] = {}
    for h_norm in scope_hosts:
        eq_norms, _eq_skeys = _alias_equivalence_tokens(
            identity,
            aliases,
            h_norm,
            allow_short_fallback=(direct_skey_counts.get(parser.short_key(h_norm), 0) == 1),
        )
        toks = {h_norm, *eq_norms}
        exact_tokens[h_norm] = toks
        short_tokens[h_norm] = {parser.short_key(t) for t in toks if parser.short_key(t)}

    all_known_fqdns: set[str] = {
        t for toks in exact_tokens.values() for t in toks if "." in t
    }
    if aliases is not None:
        for canon, al_set in aliases.canonical_to_aliases.items():
            if "." in canon:
                all_known_fqdns.add(canon)
            for al in al_set:
                if "." in al:
                    all_known_fqdns.add(al)
        for gen_tok in getattr(aliases, "generator_to_canonical", {}):
            if "." in gen_tok:
                all_known_fqdns.add(gen_tok)

    alias_skey_owners: dict[str, set[str]] = {}
    for h_norm, sk_set in short_tokens.items():
        for sk in sk_set:
            alias_skey_owners.setdefault(sk, set()).add(h_norm)

    snap_meta: list[tuple[int, dict, str, str, bool]] = []
    snaps_by_skey: dict[str, list[int]] = {}
    for idx, dev in enumerate(devices):
        raw_sh = str(dev.get("hostname") or "").strip()
        norm_sh = identity.normalize_alias_token(raw_sh)
        skey_sh = parser.short_key(raw_sh)
        has_dot = "." in raw_sh.rstrip(".")
        snap_meta.append((idx, dev, norm_sh, skey_sh, has_dot))
        if skey_sh:
            snaps_by_skey.setdefault(skey_sh, []).append(idx)

    requested_norms = {
        identity.normalize_alias_token(h)
        for h in hosts
        if identity.normalize_alias_token(h)
    }
    outcomes: dict[str, tuple[dict | None, str | None]] = {}
    claimed_snaps: set[int] = set()
    blocked_snaps: set[int] = set()

    # Inventory short-name uniqueness gate (I-007 rule 5)
    for h_norm in scope_hosts:
        skey_h = parser.short_key(h_norm)
        rows = direct_skey_counts.get(skey_h, 0)
        if rows > 1:
            if h_norm in requested_norms:
                say(f"{skey_h}: {rows} inventory rows share this short name; not matched (I-007 rule 5)")
            outcomes[h_norm] = (None, "ambiguous inventory short name (I-007 rule 5)")

    active_hosts = [h_norm for h_norm in scope_hosts if h_norm not in outcomes]

    # Pass 1: Exact normalized full-name / exact alias token 1-to-1 matching
    exact_snaps_by_host: dict[str, list[int]] = {}
    exact_hosts_by_snap: dict[int, list[str]] = {}
    for h_norm in active_hosts:
        hits = [
            idx
            for idx, _dev, norm_sh, _skey_sh, _has_dot in snap_meta
            if norm_sh and norm_sh in exact_tokens[h_norm]
        ]
        exact_snaps_by_host[h_norm] = hits
        for idx in hits:
            exact_hosts_by_snap.setdefault(idx, []).append(h_norm)

    for h_norm in active_hosts:
        hits = exact_snaps_by_host[h_norm]
        if len(hits) > 1:
            if h_norm in requested_norms:
                say(f"{parser.short_key(h_norm)}: {len(hits)} snapshots share this short name; not matched (I-007 rule 5)")
            outcomes[h_norm] = (None, "ambiguous archive snapshot short name (I-007 rule 5)")
            blocked_snaps.update(hits)
        elif len(hits) == 1:
            s_idx = hits[0]
            claimants = exact_hosts_by_snap.get(s_idx, [])
            if len(claimants) != 1:
                outcomes[h_norm] = (None, "ambiguous archive snapshot alias match")
                blocked_snaps.add(s_idx)
                continue
            skey_snap = snap_meta[s_idx][3]
            same_skey_snaps = snaps_by_skey.get(skey_snap, []) if skey_snap else [s_idx]
            has_unowned_sibling = any(
                other_idx != s_idx
                and not (
                    len(exact_hosts_by_snap.get(other_idx, ())) == 1
                    and exact_hosts_by_snap[other_idx][0] != h_norm
                    and len(exact_snaps_by_host.get(exact_hosts_by_snap[other_idx][0], ())) == 1
                )
                for other_idx in same_skey_snaps
            )
            if has_unowned_sibling:
                if h_norm in requested_norms:
                    say(f"{skey_snap}: {len(same_skey_snaps)} snapshots share this short name; not matched (I-007 rule 5)")
                outcomes[h_norm] = (None, "ambiguous archive snapshot short name (I-007 rule 5)")
                blocked_snaps.update(same_skey_snaps)
            else:
                outcomes[h_norm] = (devices[s_idx], None)
                claimed_snaps.add(s_idx)

    # Pass 2: Short-key and rack-prefix fallback ONLY on remaining unmatched hosts & unclaimed snapshots
    unmatched_hosts = [h_norm for h_norm in scope_hosts if h_norm not in outcomes]

    # 2a) Canonical short-key fallback (I-007 rules 4 & 5)
    for h_norm in list(unmatched_hosts):
        skey_h = parser.short_key(h_norm)
        same_unclaimed = [
            idx
            for idx, _dev, norm_sh, skey_sh, has_dot in snap_meta
            if idx not in claimed_snaps
            and idx not in blocked_snaps
            and skey_sh == skey_h
            and not (has_dot and norm_sh in all_known_fqdns and norm_sh not in exact_tokens[h_norm])
        ]
        if not same_unclaimed:
            continue
        if len(alias_skey_owners.get(skey_h, ())) > 1:
            outcomes[h_norm] = (None, "ambiguous archive snapshot alias match")
            blocked_snaps.update(same_unclaimed)
            continue
        if len(same_unclaimed) > 1:
            if h_norm in requested_norms:
                say(f"{skey_h}: {len(same_unclaimed)} snapshots share this short name; not matched (I-007 rule 5)")
            outcomes[h_norm] = (None, "ambiguous archive snapshot short name (I-007 rule 5)")
            blocked_snaps.update(same_unclaimed)
            continue
        chosen = same_unclaimed[0]
        outcomes[h_norm] = (devices[chosen], None)
        claimed_snaps.add(chosen)

    # 2b) Alias short-key fallback (strictly 1-to-1 and never stealing another device's explicit FQDN)
    if aliases is not None:
        still_unmatched = [h_norm for h_norm in scope_hosts if h_norm not in outcomes]
        for h_norm in still_unmatched:
            alias_cands: list[int] = []
            ambiguous_alias = False
            for idx, _dev, norm_sh, skey_sh, has_dot in snap_meta:
                if idx in claimed_snaps or idx in blocked_snaps or not skey_sh:
                    continue
                if norm_sh in inventory_names or direct_skey_counts.get(skey_sh, 0) > 0:
                    continue
                if has_dot and norm_sh in all_known_fqdns and norm_sh not in exact_tokens[h_norm]:
                    continue
                if skey_sh in short_tokens[h_norm]:
                    if len(alias_skey_owners.get(skey_sh, ())) > 1:
                        ambiguous_alias = True
                    else:
                        alias_cands.append(idx)
            if ambiguous_alias or len(alias_cands) > 1:
                outcomes[h_norm] = (None, "ambiguous archive snapshot alias match")
                blocked_snaps.update(alias_cands)
            elif len(alias_cands) == 1:
                chosen = alias_cands[0]
                outcomes[h_norm] = (devices[chosen], None)
                claimed_snaps.add(chosen)

    # 2c) Rack-prefixed snapshot fallback (`r12-leaf-oob-01.info` -> `leaf-oob-01`)
    rem_for_rack = [h_norm for h_norm in scope_hosts if h_norm not in outcomes]
    rack_hits_by_host: dict[str, list[int]] = {}
    rack_hosts_by_snap: dict[int, list[str]] = {}
    for h_norm in rem_for_rack:
        hits = [
            idx
            for idx, dev, norm_sh, _skey_sh, has_dot in snap_meta
            if idx not in claimed_snaps
            and idx not in blocked_snaps
            and norm_sh not in inventory_names
            and not (has_dot and norm_sh in all_known_fqdns)
            and parser.host_matched(h_norm, [dev["hostname"]])
        ]
        rack_hits_by_host[h_norm] = hits
        for idx in hits:
            rack_hosts_by_snap.setdefault(idx, []).append(h_norm)

    for h_norm in rem_for_rack:
        hits = rack_hits_by_host.get(h_norm, [])
        if len(hits) == 1 and len(rack_hosts_by_snap.get(hits[0], [])) == 1:
            chosen = hits[0]
            outcomes[h_norm] = (devices[chosen], None)
            claimed_snaps.add(chosen)
        else:
            outcomes[h_norm] = (None, None)

    for h_norm in scope_hosts:
        outcomes.setdefault(h_norm, (None, None))
    return outcomes


def _match_device_snapshot(
    parser,
    host: str,
    devices: list[dict],
    inventory_names: set[str],
    *,
    aliases=None,
) -> tuple[dict | None, str | None]:
    """Match `host` to its archive snapshot within the same network domain, returning `(info, ambiguity_reason)`."""
    identity = _load_tool_module("device_identity")
    norm_h = identity.normalize_alias_token(host)
    if not norm_h:
        return None, None
    outcomes = _match_all_device_snapshots(parser, [host], devices, inventory_names, aliases=aliases)
    return outcomes.get(norm_h, (None, None))


def find_device(parser, host: str, devices: list[dict], inventory_names: set[str], *, aliases=None) -> dict | None:
    """This host's snapshot: the one with its short name first (I-007 rule 4); several inventory rows or snapshots
    with that short name are never guessed (rule 5); an alias-mapped or rack-prefixed name only when that name is
    not itself a device of the list and exactly one such snapshot exists."""
    matched, _reason = _match_device_snapshot(parser, host, devices, inventory_names, aliases=aliases)
    return matched


def _scoped_inventory_names(inventory: list[dict], *, domain: str, environment: str) -> set[str]:
    """Hostnames belonging to the same `(network_domain, environment)` scope so cross-network short names never collide."""
    identity = _load_tool_module("device_identity")
    names: set[str] = set()
    for row in inventory:
        host = str(row.get("hostname") or "").strip()
        raw_type = str(row.get("type") or "").strip().casefold()
        if not host:
            continue
        if environment == "air":
            if raw_type == "air" and domain == "eth":
                names.add(host.casefold())
            continue
        if raw_type == "air":
            continue
        try:
            row_domain = identity.monitoring_network(raw_type)
        except ValueError:
            continue
        if row_domain == domain:
            names.add(host.casefold())
    return names


def _is_planned(parser, host: str, planned: set[str] | None, *, unique_short_key: bool) -> bool:
    if planned is None:
        return True
    lowered = host.casefold()
    if lowered in planned:
        return True
    if not unique_short_key:
        return False
    skey = parser.short_key(host)
    return any("." not in item and parser.short_key(item) == skey for item in planned)


def previous_reports(path: Path, kind: str) -> list[tuple[dict, dict]]:
    """(row, device) pairs of the last document of this type; nothing when it is absent or unreadable."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(document, dict) or document.get("schema") != SCHEMA or document.get("device_type") != kind:
        return []
    rows, devices = document.get("rows"), document.get("devices")
    if not isinstance(rows, list) or not isinstance(devices, list) or len(rows) != len(devices):
        return []
    archive = (document.get("source") or {}).get("archive")
    pairs = []
    for row, device in zip(rows, devices):
        if isinstance(row, dict) and isinstance(device, dict) and isinstance(row.get("Host Name"), str):
            device = dict(device)
            device.setdefault("carried_from", archive)
            pairs.append((row, device))
    return pairs


def history_relative_path(kind: str, *, environment: str = "prod") -> Path:
    spec = TYPES[kind]
    filename = f"{kind}-device-status.json" if environment == "prod" else f"{kind}-{environment}-device-status.json"
    return Path("99-output-monitor") / spec["network"] / spec["status_dir"] / filename


def read_previous_history(
    path: Path,
    *,
    project_name: str,
    kind: str,
    environment: str,
) -> dict | None:
    """Read the previous S8 device history document only when `(project, network, device_type, environment)` match."""
    spec = TYPES[kind]
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict) or document.get("schema") != HISTORY_SCHEMA:
        return None
    if (
        document.get("project") != project_name
        or document.get("network") != spec["network"]
        or document.get("device_type") != kind
        or document.get("environment") != environment
    ):
        return None
    if not isinstance(document.get("devices"), list):
        return None
    return document


def physical_identity_matches(
    prev_identity: dict,
    *,
    inv_serial: str,
    inv_mac: str,
    obs_serial: str,
    obs_mac: str,
    collected_now: bool,
) -> tuple[bool, str]:
    """Determine whether `prev_identity` belongs to the exact same physical hardware (RMA & unknown-identity safe).

    Returns `(matched, continuity_reason)` where `continuity_reason` is one of:
    `"inherited"`, `"rma_replaced"`, or `"unverified_not_merged"`.
    """
    prev_sn = normalize_serial(prev_identity.get("serial"))
    prev_mac = normalize_mgmt_mac(prev_identity.get("mgmt_mac"))
    prev_inv_mac = normalize_mgmt_mac(prev_identity.get("inventory_mac"))
    if (
        prev_sn
        and obs_serial
        and prev_sn.casefold() == obs_serial.casefold()
        and prev_inv_mac
        and prev_mac
        and prev_mac != prev_inv_mac
        and prev_inv_mac == inv_mac
        and (not obs_mac or obs_mac == inv_mac)
    ):
        prev_mac = prev_inv_mac

    # Unknown prior physical identity is never auto-merged.
    if not prev_sn and not prev_mac:
        return False, "unverified_not_merged"

    # Any authoritative Serial Number or Management MAC disagreement indicates RMA hardware replacement.
    if prev_sn and obs_serial and prev_sn.casefold() != obs_serial.casefold():
        return False, "rma_replaced"
    if prev_sn and inv_serial and prev_sn.casefold() != inv_serial.casefold():
        return False, "rma_replaced"
    if prev_mac and obs_mac and prev_mac != obs_mac:
        return False, "rma_replaced"
    if prev_mac and inv_mac and prev_mac != inv_mac:
        return False, "rma_replaced"
    if collected_now and inv_mac and obs_mac and inv_mac != obs_mac:
        return False, "rma_replaced"

    if collected_now:
        curr_sn = obs_serial or inv_serial
        curr_mac = obs_mac or inv_mac
        if not curr_sn and not curr_mac:
            return False, "unverified_not_merged"
        sn_ok = bool(prev_sn and curr_sn and prev_sn.casefold() == curr_sn.casefold())
        mac_ok = bool(prev_mac and curr_mac and prev_mac == curr_mac)
        if sn_ok or mac_ok:
            return True, "inherited"
        return False, "unverified_not_merged"

    # Unreachable / missing in current attempt: verify against current inventory identity.
    if inv_serial or inv_mac:
        sn_ok = bool(prev_sn and inv_serial and prev_sn.casefold() == inv_serial.casefold())
        mac_ok = bool(prev_mac and inv_mac and prev_mac == inv_mac)
        if sn_ok or mac_ok:
            return True, "inherited"
        return False, "unverified_not_merged"

    # Current CSV has neither serial nor MAC: inherit only if CSV did not previously specify a MAC
    # that has now been wiped, and prior collection already established an authoritative identity.
    if prev_inv_mac:
        return False, "unverified_not_merged"
    return True, "inherited"


def classify_availability_state(*, collected: bool, has_prior_success: bool) -> str:
    """Strictly distinguish `Online`, `Offline`, and `Never collected`."""
    if collected:
        return "Online"
    return "Offline" if has_prior_success else "Never collected"


def classify_five_state_status(
    *,
    selected: bool,
    collected_ok: bool,
    has_prior_history: bool,
    prior_status: str | None = None,
    has_prior_success: bool = False,
) -> str:
    """Shared 5-state device status classifier (`FB4/5-R2` + `.17 E4`, identical to `WT-21-2C`):
    1) Unselected (`not selected`) + has prior history -> preserve prior status (`Online`/`Offline`/`MISSING`).
    2) Unselected (`not selected`) + no history -> `MISSING`.
    3) Selected + collected OK -> `Online`.
    4) Selected + failed + had prior success -> `Offline`.
    5) Selected + failed + never succeeded -> `MISSING`.
    """
    if not selected:
        if has_prior_history:
            norm = str(prior_status or "").strip()
            if norm in ("Online", "Offline"):
                return norm
            if has_prior_success:
                return "Offline"
        return "MISSING"
    if collected_ok:
        return "Online"
    return "Offline" if has_prior_success else "MISSING"


def build_device_history_record(
    parser,
    *,
    project_name: str,
    kind: str,
    environment: str,
    entry: dict,
    info: dict | None,
    issues: list[dict],
    attempt_utc: str,
    archive_name: str | None,
    archive_sha256: str | None,
    collected_utc: str | None,
    failure_reason: str | None,
    prior_record: dict | None,
    planned_now: bool,
    replaced_effective_at: str | None = None,
) -> dict:
    """Build one device's S8 collected-fact history record before issue filtering."""
    spec = TYPES[kind]
    host = entry["hostname"]
    short_n = parser.short_name(host)
    short_k = parser.short_key(host)
    oob_ip = entry.get("eth0_ip", "")
    inv_serial = normalize_serial(entry.get("serial") or entry.get("sn") or "")
    inv_mac = normalize_mgmt_mac(entry.get("eth0_mac") or entry.get("mac") or "")
    obs_serial = normalize_serial((info or {}).get("serial", "")) if info is not None else ""
    obs_mac = resolve_observed_mgmt_mac(info, oob_ip) if info is not None else ""

    cutoff_dt = _parse_iso_utc(replaced_effective_at)
    continuity = "new"
    inherited = False
    if isinstance(prior_record, dict):
        if (
            prior_record.get("project") == project_name
            and prior_record.get("network") == spec["network"]
            and prior_record.get("device_type") == kind
            and prior_record.get("environment") == environment
        ):
            prior_last_dt = _parse_iso_utc(prior_record.get("last_success_at"))
            if cutoff_dt is not None and (prior_last_dt is None or prior_last_dt < cutoff_dt):
                inherited = False
                continuity = "rma_replaced"
            else:
                prior_identity = prior_record.get("physical_identity")
                if isinstance(prior_identity, dict):
                    inherited, continuity = physical_identity_matches(
                        prior_identity,
                        inv_serial=inv_serial,
                        inv_mac=inv_mac,
                        obs_serial=obs_serial,
                        obs_mac=obs_mac,
                        collected_now=(info is not None) if planned_now else False,
                    )
    elif cutoff_dt is not None:
        continuity = "rma_replaced"

    # Partial `--planned` run: carry forward unplanned inventory devices when physical identity still matches.
    if not planned_now:
        prior_attempt_status = str(((prior_record or {}).get("current_attempt") or {}).get("status") or "")
        has_real_prior_history = bool(
            inherited
            and prior_record is not None
            and (
                prior_record.get("last_success_at") is not None
                or prior_record.get("availability_state") in {"Online", "Offline"}
                or prior_attempt_status in {"success", "failed"}
            )
        )
        if has_real_prior_history and prior_record is not None:
            carried_record = copy.deepcopy(prior_record)
            prior_avail = str(carried_record.get("availability_state") or "Never collected")
            five_state = classify_five_state_status(
                selected=False,
                collected_ok=False,
                has_prior_history=True,
                prior_status=("MISSING" if prior_avail == "Never collected" else prior_avail),
                has_prior_success=bool(carried_record.get("last_success_at")),
            )
            carried_record["hostname"] = host
            carried_record["short_name"] = short_n
            carried_record["short_key"] = short_k
            carried_record["csv_type"] = entry.get("type", "")
            carried_record["oob_ip"] = oob_ip
            carried_record["template"] = entry.get("template", "")
            carried_record["fabric"] = fabric(entry.get("type", ""), entry.get("template", ""), short_n)
            carried_record["status"] = five_state
            carried_record["display_status"] = five_state
            carried_record["planned_in_round"] = False
            carried_record["carried"] = True
            carried_record["physical_identity"]["continuity"] = "inherited"
            if inv_mac:
                carried_record["physical_identity"]["inventory_mac"] = inv_mac
            if replaced_effective_at:
                carried_record["replaced_effective_at"] = replaced_effective_at
            return carried_record

        five_state = classify_five_state_status(
            selected=False,
            collected_ok=False,
            has_prior_history=False,
            has_prior_success=False,
        )
        eff_serial = inv_serial
        eff_mac = inv_mac
        unplanned_rec: dict[str, object] = {
            "project": project_name,
            "network": spec["network"],
            "network_domain": spec["domain"],
            "device_type": kind,
            "csv_type": entry.get("type", ""),
            "environment": environment,
            "hostname": host,
            "short_name": short_n,
            "short_key": short_k,
            "oob_ip": oob_ip,
            "template": entry.get("template", ""),
            "fabric": fabric(entry.get("type", ""), entry.get("template", ""), short_n),
            "availability_state": "Never collected",
            "status": five_state,
            "display_status": five_state,
            "planned_in_round": False,
            "collected": False,
            "healthy": False,
            "carried": False,
            "first_success_at": None,
            "last_success_at": None,
            "last_success_source": None,
            "last_known_snapshot": None,
            "current_attempt": {
                "timestamp": None,
                "archive": None,
                "status": "skipped_unplanned",
                "failure_reason": None,
            },
            "physical_identity": {
                "serial": eff_serial,
                "mgmt_mac": eff_mac,
                "inventory_mac": inv_mac,
                "observed_serial": "",
                "observed_mac": "",
                "verified": bool(eff_serial or eff_mac),
                "continuity": continuity,
            },
            "issues": [],
        }
        if replaced_effective_at:
            unplanned_rec["replaced_effective_at"] = replaced_effective_at
        return unplanned_rec

    prior_first = prior_record.get("first_success_at") if (inherited and prior_record) else None
    prior_last = prior_record.get("last_success_at") if (inherited and prior_record) else None
    prior_snapshot = prior_record.get("last_known_snapshot") if (inherited and prior_record) else None
    prior_source = prior_record.get("last_success_source") if (inherited and prior_record) else None
    prior_id = (prior_record.get("physical_identity") or {}) if (inherited and prior_record) else {}

    if info is not None:
        info = _normalize_switch_snapshot_step0(info, ufm=spec["ufm"])
        success_time = collected_utc or attempt_utc
        first_success_at = prior_first or success_time
        last_success_at = success_time
        eff_serial = obs_serial or inv_serial or normalize_serial(prior_id.get("serial"))
        eff_mac = obs_mac or inv_mac or normalize_mgmt_mac(prior_id.get("mgmt_mac"))
        snapshot = _json_safe(info)
        last_success_source = {
            "archive": archive_name,
            "archive_sha256": archive_sha256,
            "member": str(info.get("_source_member") or f"{host}.info"),
            "collected_at_utc": success_time,
        }
        attempt = {
            "timestamp": attempt_utc,
            "archive": archive_name,
            "status": "success",
            "failure_reason": None,
        }
        state = classify_availability_state(collected=True, has_prior_success=bool(prior_last))
        five_state = classify_five_state_status(
            selected=True,
            collected_ok=True,
            has_prior_history=bool(inherited and prior_record is not None),
            has_prior_success=bool(prior_last),
        )
        healthy = len(issues) == 0
    else:
        # Failed or missing collection MUST NEVER advance last_success_at!
        has_prior_success = bool(inherited and prior_last)
        first_success_at = prior_first if has_prior_success else None
        last_success_at = prior_last if has_prior_success else None
        snapshot = copy.deepcopy(prior_snapshot) if has_prior_success else None
        last_success_source = copy.deepcopy(prior_source) if has_prior_success else None
        eff_serial = inv_serial or (normalize_serial(prior_id.get("serial")) if has_prior_success else "")
        eff_mac = inv_mac or (normalize_mgmt_mac(prior_id.get("mgmt_mac")) if has_prior_success else "")
        norm_fail_reason = normalize_english_reason(failure_reason, "no device information was returned")
        attempt = {
            "timestamp": attempt_utc,
            "archive": archive_name,
            "status": "failed",
            "failure_reason": norm_fail_reason,
        }
        state = classify_availability_state(collected=False, has_prior_success=has_prior_success)
        five_state = classify_five_state_status(
            selected=True,
            collected_ok=False,
            has_prior_history=bool(inherited and prior_record is not None),
            has_prior_success=has_prior_success,
        )
        healthy = False

    built_rec: dict[str, object] = {
        "project": project_name,
        "network": spec["network"],
        "network_domain": spec["domain"],
        "device_type": kind,
        "csv_type": entry.get("type", ""),
        "environment": environment,
        "hostname": host,
        "short_name": short_n,
        "short_key": short_k,
        "oob_ip": oob_ip,
        "template": entry.get("template", ""),
        "fabric": fabric(entry.get("type", ""), entry.get("template", ""), short_n),
        "availability_state": state,
        "status": five_state,
        "display_status": five_state,
        "planned_in_round": True,
        "collected": info is not None,
        "healthy": healthy,
        "carried": False,
        "first_success_at": first_success_at,
        "last_success_at": last_success_at,
        "last_success_source": last_success_source,
        "last_known_snapshot": snapshot,
        "current_attempt": attempt,
        "physical_identity": {
            "serial": eff_serial,
            "mgmt_mac": eff_mac,
            "inventory_mac": inv_mac,
            "observed_serial": obs_serial,
            "observed_mac": obs_mac,
            "verified": bool(eff_serial or eff_mac),
            "continuity": continuity,
        },
        "issues": issues,
    }
    if replaced_effective_at:
        built_rec["replaced_effective_at"] = replaced_effective_at
    return built_rec


def _index_prior_history(
    parser,
    previous_history: dict | None,
    of_type: list[dict],
) -> dict[str, dict]:
    """Map current inventory `hostname.casefold()` -> prior device record without guessing ambiguous short keys."""
    if not isinstance(previous_history, dict):
        return {}
    prior_devices = [d for d in (previous_history.get("devices") or []) if isinstance(d, dict)]
    if not prior_devices:
        return {}

    current_short_counts: dict[str, int] = {}
    for row in of_type:
        skey = parser.short_key(row["hostname"])
        current_short_counts[skey] = current_short_counts.get(skey, 0) + 1

    prior_by_exact: dict[str, list[dict]] = {}
    prior_by_short: dict[str, list[dict]] = {}
    for item in prior_devices:
        raw_host = str(item.get("hostname") or "").strip()
        if not raw_host:
            continue
        prior_by_exact.setdefault(raw_host.casefold(), []).append(item)
        skey = str(item.get("short_key") or parser.short_key(raw_host))
        prior_by_short.setdefault(skey, []).append(item)

    mapped: dict[str, dict] = {}
    for row in of_type:
        host = row["hostname"]
        lowered = host.casefold()
        skey = parser.short_key(host)
        if current_short_counts.get(skey, 0) > 1:
            exact_hits = prior_by_exact.get(lowered, [])
            if len(exact_hits) == 1:
                mapped[lowered] = exact_hits[0]
            continue
        short_hits = prior_by_short.get(skey, [])
        if len(short_hits) == 1:
            mapped[lowered] = short_hits[0]
    return mapped


def build_bundle(
    parser,
    kind: str,
    *,
    project_name: str = "project",
    environment: str = "prod",
    inventory: list[dict],
    planned: set[str] | None,
    archive: Path | None,
    zone,
    previous_issues: Iterable[tuple[dict, dict]] = (),
    previous_history: dict | None = None,
    bundle_generation: str | None = None,
    project_dir: Path | None = None,
    device_replacements: dict[str, str] | None = None,
    ufm_archive: Path | None = None,
) -> tuple[dict | None, dict | None]:
    """Build `(issue_document, history_document)` for `kind` in `(project_name, environment)`."""
    spec = TYPES[kind]
    allowed_types = spec["air_inventory"] if environment == "air" else spec["inventory"]
    of_type = [row for row in inventory if row.get("type", "").casefold() in allowed_types]

    scoped_names = _scoped_inventory_names(inventory, domain=spec["domain"], environment=environment)
    short_counts: dict[str, int] = {}
    for name in scoped_names:
        skey = parser.short_key(name)
        short_counts[skey] = short_counts.get(skey, 0) + 1

    expected = [
        row for row in of_type
        if _is_planned(
            parser,
            row["hostname"],
            planned,
            unique_short_key=(short_counts.get(parser.short_key(row["hostname"]), 0) == 1),
        )
    ]
    if not expected:
        return None, None

    devices, when = (
        collected(parser, archive, ufm=spec["ufm"], family=spec["family"])
        if archive is not None
        else ([], None)
    )
    if kind == "bcm":
        failed = any(node["ha_ok"] is False for node in devices)
        for node in devices:
            if len(of_type) != 2:
                node.update(ha_role="", ha_summary="", ha_ok=None, ha_detail="")
                continue
            if failed:
                if node["ha_ok"] is not False:
                    node["ha_detail"] += "\nPeer reported FAILED"
                node["ha_ok"] = False
            health = {True: "OK", False: "FAILED", None: "Unknown"}[node["ha_ok"]]
            node["ha_summary"] = (f"{node['ha_role']} / {health}"
                                  if node["ha_role"] != "Unknown" else health)
    archive_sha256 = _sha256_file(archive) if archive is not None else None
    archive_name = archive.name if archive is not None else None

    now_utc = datetime.now(timezone.utc)
    moment = when or now_utc
    collected_utc = when.strftime("%Y-%m-%dT%H:%M:%SZ") if when is not None else None
    attempt_utc = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    generated_utc = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    submit_date = moment.astimezone(zone).strftime("%Y-%m-%d")
    batch = moment.astimezone(zone).strftime("%Y-%m-%d %H:%M")

    structured_replacements: list[dict[str, object]] = []
    project_aliases = None
    if project_dir is not None:
        structured_replacements.extend(_read_device_replacement_records(project_dir))
        try:
            _id_mod = _load_tool_module("device_identity")
            project_aliases = _id_mod.read_device_aliases(
                project_dir / "04-device-aliases.csv", allow_missing=True
            )
        except Exception:
            project_aliases = None
    if device_replacements:
        for rk, rv in device_replacements.items():
            dt = _parse_iso_utc(rv)
            if dt is not None:
                raw_rk = str(rk).strip()
                fk = raw_rk.rstrip(".").casefold()
                if fk:
                    structured_replacements.append(
                        {
                            "key_folded": fk,
                            "map_key_folded": fk,
                            "raw_host": raw_rk,
                            "dt": dt,
                            "iso": _format_iso_utc(dt),
                            "allowed_kinds": None,
                            "allowed_env": None,
                        }
                    )

    global_short_counts: dict[str, int] = {}
    for inv_row in inventory:
        inv_h = str(inv_row.get("hostname") or "").strip()
        if inv_h:
            isk = parser.short_key(inv_h)
            if isk:
                global_short_counts[isk] = global_short_counts.get(isk, 0) + 1

    ufm_obs_summary: dict[str, object] | None = None
    conflicting_ib_guids: set[str] = set()
    if environment == "prod" and kind in {"ufm", "ib"}:
        if kind == "ufm":
            ufm_obs_summary = aggregate_ufm_unhealthy_ports(archive)
        else:
            eff_ufm_tar = ufm_archive
            if eff_ufm_tar is None and project_dir is not None:
                eff_ufm_tar = newest_archive(
                    parser,
                    project_dir / "99-output-monitor/infiniband/ufm-info",
                    "ufm",
                    environment="prod",
                )
            ufm_obs_summary = aggregate_ufm_unhealthy_ports(eff_ufm_tar)
            guid_owners: dict[str, set[str]] = {}
            for snap in devices:
                shost = parser.short_key(str(snap.get("hostname") or ""))
                for g in snap.get("_ib_guid_hints") or ():
                    ng = normalize_ib_guid(g)
                    if ng and shost:
                        guid_owners.setdefault(ng, set()).add(shost)
            conflicting_ib_guids = {g for g, owners in guid_owners.items() if len(owners) > 1}

    expected_keys = {row["hostname"].casefold() for row in expected}
    prior_by_host = _index_prior_history(parser, previous_history, of_type)

    # Step 1 (S8 HISTORY): Record collected facts for ALL current inventory devices BEFORE issue filtering!
    history_records: list[dict] = []
    reports: list[tuple[dict, dict]] = []
    found = 0

    def _resolve_host_cutoff(host_name: str, prior: dict | None) -> tuple[datetime | None, str | None]:
        candidates: list[datetime] = []
        clean_host = host_name.strip().rstrip(".")
        low = clean_host.casefold()
        host_has_dot = "." in clean_host
        sk = parser.short_key(clean_host)
        for rep_rec in structured_replacements:
            allowed_kinds = rep_rec.get("allowed_kinds")
            allowed_env = rep_rec.get("allowed_env")
            if isinstance(allowed_kinds, set) and kind not in allowed_kinds:
                continue
            if isinstance(allowed_env, str) and allowed_env != environment:
                continue
            rep_dt = rep_rec.get("dt")
            if not isinstance(rep_dt, datetime):
                continue
            rep_clean = str(rep_rec.get("raw_host") or "").strip().rstrip(".")
            rep_low = rep_clean.casefold()
            rep_map_low = str(rep_rec.get("map_key_folded") or "").strip().rstrip(".").casefold()
            if low in {rep_low, rep_map_low}:
                candidates.append(rep_dt)
                continue
            rep_has_dot = "." in rep_clean
            if host_has_dot and rep_has_dot:
                # Two distinct explicit FQDNs (e.g. sw01.eth.test vs sw01.ib.test) never match via short_key!
                continue
            if (
                sk
                and parser.short_key(rep_clean) == sk
                and short_counts.get(sk, 0) == 1
                and (allowed_kinds is not None or global_short_counts.get(sk, 0) <= 1)
            ):
                candidates.append(rep_dt)
        if isinstance(prior, dict) and prior.get("replaced_effective_at"):
            dt = _parse_iso_utc(prior.get("replaced_effective_at"))
            if dt is not None:
                candidates.append(dt)
        if not candidates:
            return None, None
        best = max(candidates)
        return best, _format_iso_utc(best)

    round_matches = _match_all_device_snapshots(
        parser,
        [row["hostname"] for row in of_type],
        devices,
        scoped_names,
        aliases=project_aliases,
    )

    for entry in of_type:
        host = entry["hostname"]
        lowered = host.casefold()
        planned_now = lowered in expected_keys
        prior_rec = prior_by_host.get(lowered)
        cutoff_dt, cutoff_iso = _resolve_host_cutoff(host, prior_rec)

        if not planned_now:
            record = build_device_history_record(
                parser,
                project_name=project_name,
                kind=kind,
                environment=environment,
                entry=entry,
                info=None,
                issues=[],
                attempt_utc=attempt_utc,
                archive_name=archive_name,
                archive_sha256=archive_sha256,
                collected_utc=collected_utc,
                failure_reason=None,
                prior_record=prior_rec,
                planned_now=False,
                replaced_effective_at=cutoff_iso,
            )
            if ufm_obs_summary is not None:
                if kind == "ufm":
                    snap_dict = record.get("last_known_snapshot")
                    is_sb = bool(
                        isinstance(snap_dict, dict)
                        and (
                            str(snap_dict.get("ha_summary") or "").startswith(("Standby", "备"))
                            or str(snap_dict.get("ha_role") or "").casefold() == "standby"
                        )
                    )
                    record["ufm_unhealthy_summary"] = (
                        _make_empty_unhealthy_summary("standby") if is_sb else copy.deepcopy(ufm_obs_summary)
                    )
                elif kind == "ib":
                    snap_dict = record.get("last_known_snapshot") if isinstance(record.get("last_known_snapshot"), dict) else None
                    record["ib_unhealthy_summary"] = summarize_ib_switch_unhealthy_ports(
                        ufm_obs_summary,
                        host=host,
                        switch_info=snap_dict,
                        conflicting_guids=conflicting_ib_guids,
                        unique_short_key=(short_counts.get(parser.short_key(host), 0) == 1),
                        parser=parser,
                    )
            history_records.append(record)
            continue

        # B10 RMA Timestamp Cutoff: reject any archive collected strictly before `replaced_effective_at`!
        if cutoff_dt is not None and when is not None and when < cutoff_dt:
            prior_last_dt = _parse_iso_utc(prior_rec.get("last_success_at")) if isinstance(prior_rec, dict) else None
            if prior_rec is not None and prior_last_dt is not None and prior_last_dt >= cutoff_dt:
                # Newer post-replacement snapshot already exists; never overwrite or downgrade with stale archive.
                record = build_device_history_record(
                    parser,
                    project_name=project_name,
                    kind=kind,
                    environment=environment,
                    entry=entry,
                    info=None,
                    issues=[],
                    attempt_utc=attempt_utc,
                    archive_name=archive_name,
                    archive_sha256=archive_sha256,
                    collected_utc=collected_utc,
                    failure_reason=None,
                    prior_record=prior_rec,
                    planned_now=False,
                    replaced_effective_at=cutoff_iso,
                )
                history_records.append(record)
                continue
            info = None
            ambiguity_reason = f"archive collected before device replacement cutoff ({cutoff_iso})"
        else:
            norm_host_key = host.strip().rstrip(".").casefold()
            info, ambiguity_reason = round_matches.get(norm_host_key, (None, None))

        per_device_ufm_sum: dict[str, object] | None = None
        per_device_ib_sum: dict[str, object] | None = None
        if ufm_obs_summary is not None:
            if kind == "ufm":
                is_sb = bool(
                    info is not None
                    and (
                        str(info.get("ha_summary") or "").startswith(("Standby", "备"))
                        or str(info.get("ha_role") or "").casefold() == "standby"
                    )
                )
                per_device_ufm_sum = (
                    _make_empty_unhealthy_summary("standby") if is_sb else copy.deepcopy(ufm_obs_summary)
                )
                if info is not None:
                    info = dict(info)
                    info["ufm_unhealthy_summary"] = per_device_ufm_sum
            elif kind == "ib":
                per_device_ib_sum = summarize_ib_switch_unhealthy_ports(
                    ufm_obs_summary,
                    host=host,
                    switch_info=info,
                    conflicting_guids=conflicting_ib_guids,
                    unique_short_key=(short_counts.get(parser.short_key(host), 0) == 1),
                    parser=parser,
                )
                if info is not None:
                    info = dict(info)
                    info["ib_unhealthy_summary"] = per_device_ib_sum

        if info is None:
            default_reason = (
                "this collection returned no data for any device of this type"
                if archive is None
                else "no device information was returned"
            )
            failure_reason = normalize_english_reason(ambiguity_reason or default_reason, default_reason)
            issues = [
                dict(
                    kind="not_collected",
                    component="",
                    state="",
                    priority="High",
                    text=f"Not collected: {failure_reason}",
                    collection=batch,
                )
            ]
        else:
            found += 1
            failure_reason = None
            issues = device_issues(info, ufm=spec["ufm"])

        record = build_device_history_record(
            parser,
            project_name=project_name,
            kind=kind,
            environment=environment,
            entry=entry,
            info=info,
            issues=issues,
            attempt_utc=attempt_utc,
            archive_name=archive_name,
            archive_sha256=archive_sha256,
            collected_utc=collected_utc,
            failure_reason=failure_reason,
            prior_record=prior_rec,
            planned_now=True,
            replaced_effective_at=cutoff_iso,
        )
        if per_device_ufm_sum is not None:
            record["ufm_unhealthy_summary"] = per_device_ufm_sum
        if per_device_ib_sum is not None:
            record["ib_unhealthy_summary"] = per_device_ib_sum
        history_records.append(record)

        # Step 2: Filter down to problem rows for the Issue Tracker sheet (production only).
        if not issues:
            continue
        priority = min((issue["priority"] for issue in issues), key=PRIORITY_ORDER.index)
        row = {column: "" for column in COLUMNS if column not in FORMULA_COLUMNS}
        row.update({
            "Submit Date": submit_date,
            "Submitor": SUBMITOR,
            "Host Name": host,
            "OOB IP": entry.get("eth0_ip", ""),
            "SN": (info or {}).get("serial", "") or "",
            "Fabric": fabric(entry.get("type", ""), entry.get("template", ""), parser.short_name(host)),   # I-007 rule 8
            "Priority": priority,
            "Issue Description": "; ".join(
                normalize_english_reason(issue["text"], str(issue["text"])) for issue in issues
            ),
            "Status": STATUS,
        })
        reports.append((
            row,
            dict(
                hostname=host,
                type=entry.get("type", ""),
                collected=info is not None,
                model=(info or {}).get("model", "") or "",
                issues=issues,
            ),
        ))

    history_records.sort(key=lambda item: (item["short_key"], item["hostname"].casefold()))
    never_count = sum(1 for rec in history_records if rec["availability_state"] == "Never collected")
    gen_stamp = bundle_generation or f"{generated_utc}:{secrets.token_hex(8)}"
    history_document = {
        "schema": HISTORY_SCHEMA,
        "bundle_generation": gen_stamp,
        "project": project_name,
        "network": spec["network"],
        "network_domain": spec["domain"],
        "device_type": kind,
        "environment": environment,
        "generated_at": generated_utc,
        "source": {
            "archive": archive_name,
            "archive_sha256": archive_sha256,
            "collected_at_utc": collected_utc,
            "attempt_at_utc": attempt_utc,
            "planned": planned is not None,
        },
        "summary": {
            "inventory_total": len(of_type),
            "expected": len(expected),
            "collected": found,
            "healthy": sum(1 for rec in history_records if rec["healthy"]),
            "with_problems": sum(1 for rec in history_records if rec["issues"]),
            "online": sum(1 for rec in history_records if rec["availability_state"] == "Online"),
            "offline": sum(1 for rec in history_records if rec["availability_state"] == "Offline"),
            "never_collected": never_count,
            "missing": never_count,
            "carried": sum(1 for rec in history_records if rec["carried"]),
        },
        "devices": history_records,
    }

    if environment != "prod":
        return None, history_document

    # a run that planned only part of this type (cron.sh --type eth_spx) keeps the others' last rows
    unplanned = {row["hostname"].casefold() for row in of_type} - expected_keys
    unplanned_short = {
        parser.short_key(name)
        for name in unplanned
        if short_counts.get(parser.short_key(name), 0) == 1
    }
    carried = [
        (row, device)
        for row, device in previous_issues
        if (
            row["Host Name"].casefold() in unplanned
            or (
                short_counts.get(parser.short_key(row["Host Name"]), 0) == 1
                and parser.short_key(row["Host Name"]) in unplanned_short
            )
        )
    ]
    reports = sorted(reports + carried, key=lambda pair: pair[0]["Host Name"].casefold())
    issue_document = {
        "schema": SCHEMA,
        "bundle_generation": gen_stamp,
        "sheet": SHEET,
        "device_type": kind,
        "network": spec["network"],
        "generated_at": generated_utc,
        "source": {
            "archive": archive_name,
            "collected_at_utc": collected_utc,
            "planned": planned is not None,
        },
        "expected": len(expected),
        "collected": found,
        "with_problems": len(reports),
        "carried": len(carried),
        "columns": list(COLUMNS),
        "formula_columns": list(FORMULA_COLUMNS),
        "rows": [row for row, _device in reports],
        "devices": [device for _row, device in reports],
    }
    return issue_document, history_document


def build(
    parser,
    kind: str,
    *,
    inventory: list[dict],
    planned: set[str] | None,
    archive: Path | None,
    zone,
    previous: list[tuple[dict, dict]] = (),
    project_name: str = "project",
    environment: str = "prod",
    previous_history: dict | None = None,
) -> dict | None:
    issue_document, _history_document = build_bundle(
        parser,
        kind,
        project_name=project_name,
        environment=environment,
        inventory=inventory,
        planned=planned,
        archive=archive,
        zone=zone,
        previous_issues=previous,
        previous_history=previous_history,
    )
    return issue_document


def _stage_status_document(document: dict, destination: Path, *, suffix: str = "") -> Path:
    """Write and fsync a staged JSON file in `destination.parent`, ready for atomic `os.replace`."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    mode = 0o644
    try:
        if destination.is_file():
            mode = destination.stat().st_mode & 0o777
    except OSError:
        mode = 0o644
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=suffix,
        dir=destination.parent,
    )
    temp_path = Path(temporary)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(_sanitize_strict_json(document), handle, ensure_ascii=False, indent=1, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_path, mode)
        return temp_path
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def write_status_document(document: dict, destination: Path, *, suffix: str = "") -> None:
    """Replace a status/history JSON file whole (temporary file in the same directory, then os.replace)."""
    temp_path = _stage_status_document(document, destination, suffix=suffix)
    try:
        os.replace(temp_path, destination)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def _stage_raw_bytes(payload: bytes, destination: Path, *, mode: int = 0o644, suffix: str = ".rollback") -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=suffix,
        dir=destination.parent,
    )
    temp_path = Path(temporary)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_path, mode)
        return temp_path
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def verify_bundle_pair_generations(
    hist_doc: dict | None,
    issue_doc: dict | None,
    *,
    kind: str = "eth",
    environment: str = "prod",
) -> str | None:
    """Verify `hist_doc` and `issue_doc` share the exact same `bundle_generation` stamp (`FB4/5-R7`)."""
    if environment != "prod":
        return str((hist_doc or {}).get("bundle_generation")) if isinstance(hist_doc, dict) and hist_doc.get("bundle_generation") else None
    hist_gen = hist_doc.get("bundle_generation") if isinstance(hist_doc, dict) else None
    issue_gen = issue_doc.get("bundle_generation") if isinstance(issue_doc, dict) else None
    if hist_gen is None and issue_gen is None:
        return None
    if hist_doc is None or issue_doc is None or hist_gen != issue_gen:
        raise BundleGenerationMismatchError(
            f"{kind}: status bundle generation mismatch "
            f"(device-status={hist_gen!r}, switch-status={issue_gen!r}); "
            f"deferring consumption -- rerun monitor/issue-tracker/switch-status.py --type {kind} to recompute coherent pair"
        )
    return str(hist_gen)


def read_coherent_bundle(
    project: Path,
    kind: str,
    *,
    environment: str = "prod",
) -> tuple[dict | None, dict | None]:
    """Read `(hist_doc, issue_doc)` for `kind`, refusing torn cross-generation pairs (`FB4/5-R7`)."""
    spec = TYPES[kind]
    hist_path = project / history_relative_path(kind, environment=environment)
    issue_path = project / "99-output-monitor" / spec["network"] / OUTPUT_SUBDIR / f"{kind}-switch-status.json"

    def _read_optional_doc(target: Path, label: str) -> dict | None:
        if not target.exists():
            return None
        try:
            parsed = json.loads(target.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise BundleGenerationMismatchError(
                f"{kind}: unreadable {label} ({target.name}: {exc}); "
                f"deferring consumption -- rerun monitor/issue-tracker/switch-status.py --type {kind} to recompute coherent pair"
            ) from None
        if not isinstance(parsed, dict):
            raise BundleGenerationMismatchError(
                f"{kind}: invalid {label} root in {target.name}; "
                f"deferring consumption -- rerun monitor/issue-tracker/switch-status.py --type {kind} to recompute coherent pair"
            )
        return parsed

    hist_doc = _read_optional_doc(hist_path, "device-status")
    issue_doc = _read_optional_doc(issue_path, "switch-status") if environment == "prod" else None
    verify_bundle_pair_generations(hist_doc, issue_doc, kind=kind, environment=environment)
    return hist_doc, issue_doc


def write_bundle_documents(
    hist_doc: dict,
    hist_dest: Path,
    issue_doc: dict | None,
    issue_dest: Path,
    *,
    bundle_generation: str | None = None,
) -> None:
    """Stage both S8 history and Issue Tracker JSON payloads with shared generation stamp and rollback (`FB4/5-R7`)."""
    hist_payload = dict(hist_doc)
    issue_payload = dict(issue_doc) if issue_doc is not None else None

    if (
        bundle_generation is None
        and issue_payload is not None
        and hist_payload.get("bundle_generation")
        and issue_payload.get("bundle_generation")
        and hist_payload["bundle_generation"] != issue_payload["bundle_generation"]
    ):
        raise ValueError("refusing to write bundle documents with mismatched bundle_generation")

    stamp = (
        bundle_generation
        or hist_payload.get("bundle_generation")
        or (issue_payload.get("bundle_generation") if issue_payload is not None else None)
        or f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}:{secrets.token_hex(8)}"
    )
    hist_payload["bundle_generation"] = stamp
    if issue_payload is not None:
        issue_payload["bundle_generation"] = stamp

    prior_hist_bytes: bytes | None = None
    prior_hist_mode = 0o644
    prior_existed = False
    try:
        hist_stat = hist_dest.lstat()
        prior_existed = True
    except FileNotFoundError:
        hist_stat = None
        prior_existed = False

    if prior_existed:
        assert hist_stat is not None
        if stat.S_ISLNK(hist_stat.st_mode) or not stat.S_ISREG(hist_stat.st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular history destination: {hist_dest}")
        prior_hist_mode = hist_stat.st_mode & 0o777
        prior_hist_bytes = hist_dest.read_bytes()

    staged: list[tuple[Path, Path]] = []
    first_replaced = False
    try:
        staged.append((_stage_status_document(hist_payload, hist_dest, suffix=".part"), hist_dest))
        if issue_payload is not None:
            staged.append((_stage_status_document(issue_payload, issue_dest), issue_dest))
        os.replace(staged[0][0], staged[0][1])
        first_replaced = True
        if len(staged) > 1:
            os.replace(staged[1][0], staged[1][1])
    except BaseException:
        for temp_path, _destination in staged:
            temp_path.unlink(missing_ok=True)
        if first_replaced:
            if not prior_existed:
                try:
                    hist_dest.unlink(missing_ok=True)
                except OSError as rb_exc:
                    sys.stderr.write(
                        f"[SWITCH-STATUS][ROLLBACK-ERROR] generation={stamp} dest={hist_dest}: "
                        f"failed to unlink newly-created history after bundle failure ({rb_exc})\n"
                    )
            else:
                assert prior_hist_bytes is not None
                rollback_temp: Path | None = None
                try:
                    rollback_temp = _stage_raw_bytes(
                        prior_hist_bytes, hist_dest, mode=prior_hist_mode, suffix=".rollback"
                    )
                    os.replace(rollback_temp, hist_dest)
                except OSError as rb_exc:
                    if rollback_temp is not None:
                        try:
                            rollback_temp.unlink(missing_ok=True)
                        except OSError:
                            pass
                    sys.stderr.write(
                        f"[SWITCH-STATUS][ROLLBACK-ERROR] generation={stamp} dest={hist_dest}: "
                        f"failed to restore prior history bytes after 2nd replace failure ({rb_exc})\n"
                    )
        raise


def _emit_terminal_status_lists(kind: str, history_document: dict) -> None:
    """Emit human-readable compressed host lists for pure same-status outcomes in this run (WP-5)."""
    active = [rec for rec in history_document["devices"] if not rec.get("carried")]
    offline_hosts = [rec["hostname"] for rec in active if rec["availability_state"] == "Offline"]
    never_hosts = [rec["hostname"] for rec in active if rec["availability_state"] == "Never collected"]
    rma_hosts = [
        rec["hostname"]
        for rec in active
        if (rec.get("physical_identity") or {}).get("continuity") == "rma_replaced"
    ]
    if offline_hosts:
        say(f"{kind}: offline ({len(offline_hosts)}): {format_host_list(offline_hosts)}")
    if never_hosts:
        say(f"{kind}: never collected ({len(never_hosts)}): {format_host_list(never_hosts)}")
    if rma_hosts:
        say(f"{kind}: physical identity changed, reset history ({len(rma_hosts)}): {format_host_list(rma_hosts)}")


def _normalize_device_type_choices(raw_types: Iterable[str] | None) -> list[str] | None:
    if not raw_types:
        return None
    normalized: list[str] = []
    for item in raw_types:
        mapped = item.removeprefix("server_")
        if mapped not in normalized:
            normalized.append(mapped)
    return normalized


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        cli_args = _load_tool_module("cli_args")
    except (ImportError, InputError):
        cli_args = None

    allowed_device_types = (*TYPES, "server_ufm", "server_bcm", "server_minerva")
    desc = __doc__.split("\n\n", 1)[0]
    if cli_args is not None:
        parser = cli_args.create_parser(description=desc)
        cli_args.add_project_dir_arg(parser)
        dev_help = cli_args.format_param_help(
            cli_args.CLI_PARAMETER_SPECS["device_type"],
            choices=allowed_device_types,
            help_extra="可重复传入多次以指定多个类别（server_ufm 等价于 ufm）；未传时默认处理全部类型。",
        )
        parser.add_argument(
            "--device-type",
            dest="types",
            action="append",
            choices=allowed_device_types,
            help=dev_help,
        )
        cli_args.add_scope_arg(
            parser,
            choices=("prod", "air"),
            default=None,
            dest="environment",
            help_extra="未传时默认 prod（或自动识别 --archive 内 collection.json 声明的环境）。",
        )
    else:
        if "-h" not in effective_argv and "--help" not in effective_argv:
            for retired in ("-v", "--verbose"):
                if retired in effective_argv:
                    sys.stderr.write(f"switch-status.py: error: 参数 {retired} 已退役\n")
                    raise SystemExit(2)
        parser = argparse.ArgumentParser(description=desc, allow_abbrev=False)
        parser.add_argument(
            "--project-dir",
            type=Path,
            help="显式指定读取输入的 DAY0 项目目录路径。取值格式：目录路径。默认读取活动项目。约束：需含 99-output-monitor。",
        )
        parser.add_argument(
            "--device-type",
            dest="types",
            action="append",
            choices=allowed_device_types,
            help="筛选目标设备类别（可选值：eth/ib/ufm/server_ufm/nvl；可重复传入；默认全部）。",
        )
        parser.add_argument(
            "--scope",
            dest="environment",
            choices=("prod", "air"),
            help="指定采集环境范围（可选值：prod/air；默认 prod 或按归档环境自动识别）。",
        )

    # Hidden Batch 2 compatibility aliases for switch-collection-worker.py / post-collect.py until WT-22-3C.
    parser.add_argument(
        "--type",
        dest="types",
        action="append",
        choices=allowed_device_types,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--environment",
        dest="environment",
        choices=("prod", "air"),
        help=argparse.SUPPRESS,
    )

    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--archive",
        type=Path,
        help="指定本轮精确采集归档 .tar.gz 路径。取值格式：可读 .tar.gz 文件路径。默认自动读取各类型最新归档。约束：与 --no-archive 互斥，且仅允许搭配单个 --device-type。",
    )
    source.add_argument(
        "--no-archive",
        action="store_true",
        help="声明本轮该设备类型未采回任何归档文件。取值格式：布尔开关。默认关闭。约束：与 --archive 互斥，仅允许搭配单个 --device-type 且必须同时提供 --planned。",
    )
    parser.add_argument(
        "--planned",
        type=Path,
        help="指定本轮计划采集设备名单文件路径。取值格式：每行一个主机名的普通文件或计划 JSON。默认预期清单内该类型全部设备。约束：拒绝符号链接。",
    )
    parsed = parser.parse_args(effective_argv)
    if parsed.project_dir is not None and not isinstance(parsed.project_dir, Path):
        parsed.project_dir = Path(parsed.project_dir)
    parsed.types = _normalize_device_type_choices(parsed.types)
    return parsed


def _persist_replacement_cutoff_map(
    project: Path,
    entries: dict[str, dict[str, object]],
    *,
    updated_at: str,
) -> Path | None:
    """Atomically merge `replaced_effective_at` records into `99-output-ztp/device-replacements.json`."""
    ztp_dir = project / "99-output-ztp"
    mon_dir = project / "99-output-monitor"
    if ztp_dir.is_dir() and not ztp_dir.is_symlink():
        dest = ztp_dir / "device-replacements.json"
    elif mon_dir.is_dir() and not mon_dir.is_symlink():
        dest = mon_dir / ".device-replacements.json"
    else:
        return None

    existing_devs: dict[str, dict[str, object]] = {}
    if dest.is_file() and not dest.is_symlink():
        try:
            old_doc = json.loads(dest.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if isinstance(old_doc, dict) and isinstance(old_doc.get("devices"), dict):
                for k, v in old_doc["devices"].items():
                    if isinstance(v, dict):
                        existing_devs[str(k)] = dict(v)
        except (OSError, UnicodeDecodeError, ValueError):
            existing_devs = {}

    by_folded = {k.casefold(): k for k in existing_devs}
    for host, meta in entries.items():
        canon_key = by_folded.get(host.casefold(), host)
        merged = dict(existing_devs.get(canon_key, {}))
        merged.update(meta)
        existing_devs[canon_key] = merged
        by_folded[host.casefold()] = canon_key

    doc = {
        "schema_version": 1,
        "project": project.name,
        "updated_at": updated_at,
        "devices": existing_devs,
    }
    write_status_document(doc, dest, suffix=".tmp")
    return dest


def reset_replaced_device_history(
    project_dir: str | os.PathLike[str],
    hostnames: Iterable[str] | str,
    effective_at: str | datetime | None = None,
) -> dict[str, object]:
    """Transition replaced host(s) cached S8 history & issue rows to awaiting-new-hardware collection (`DYN-3` / `B10`)."""
    proj = Path(project_dir).expanduser().resolve()
    identity = _load_tool_module("device_identity")
    eff_iso = _format_iso_utc(effective_at)

    raw_hosts = hostnames.split(",") if isinstance(hostnames, str) else list(hostnames)
    requested_hosts = [str(h).strip() for h in raw_hosts if str(h).strip()]
    if not requested_hosts:
        return {"effective_at": eff_iso, "reset_hosts": [], "updated_bundles": []}

    inv_path = proj / "02-devices_config.csv"
    inventory = read_inventory(inv_path) if inv_path.is_file() else []
    inv_by_folded = {
        str(r.get("hostname") or "").strip().rstrip(".").casefold(): r
        for r in inventory
        if str(r.get("hostname") or "").strip()
    }
    inv_by_skey: dict[str, list[dict]] = {}
    for r in inventory:
        h = str(r.get("hostname") or "").strip()
        if h:
            inv_by_skey.setdefault(identity.short_key(h), []).append(r)

    cutoff_entries: dict[str, dict[str, object]] = {}
    resolved_targets: list[dict[str, object]] = []
    for req in requested_hosts:
        clean_req = req.strip().rstrip(".")
        fl = clean_req.casefold()
        sk = identity.short_key(clean_req)
        req_has_dot = "." in clean_req
        matched_row = inv_by_folded.get(fl)
        if matched_row is None and not req_has_dot and sk and len(inv_by_skey.get(sk, ())) == 1:
            matched_row = inv_by_skey[sk][0]
        canon_host = str(matched_row["hostname"]).strip() if matched_row is not None else req.strip()
        canon_clean = canon_host.rstrip(".")
        allowed_kinds: set[str] | None = None
        allowed_env: str | None = None
        entry_meta: dict[str, object] = {
            "hostname": canon_host,
            "short_key": identity.short_key(canon_host),
            "replaced_effective_at": eff_iso,
            "effective_at": eff_iso,
        }
        if matched_row is not None:
            raw_type = str(matched_row.get("type") or "").strip()
            entry_meta["type"] = raw_type
            allowed_kinds, allowed_env = _replacement_record_scope({"type": raw_type})
            if allowed_kinds and len(allowed_kinds) == 1:
                entry_meta["device_type"] = next(iter(allowed_kinds))
            if allowed_env:
                entry_meta["environment"] = allowed_env
            entry_meta["new_eth0_mac"] = normalize_mgmt_mac(matched_row.get("eth0_mac", ""))
            entry_meta["new_sn"] = normalize_serial(matched_row.get("sn") or matched_row.get("serial") or "")
        cutoff_entries[canon_host] = entry_meta
        resolved_targets.append(
            {
                "req_clean": clean_req,
                "req_folded": fl,
                "canon_clean": canon_clean,
                "canon_folded": canon_clean.casefold(),
                "has_dot": req_has_dot or ("." in canon_clean),
                "skey": identity.short_key(canon_clean),
                "allowed_kinds": allowed_kinds,
                "allowed_env": allowed_env,
                "matched_row": matched_row,
            }
        )

    _persist_replacement_cutoff_map(proj, cutoff_entries, updated_at=eff_iso)

    reset_hosts_seen: set[str] = set()
    updated_bundles: list[str] = []

    for kind, spec in TYPES.items():
        for environment in ("prod", "air"):
            if environment == "air" and not spec["air_inventory"]:
                continue
            scoped_targets = [
                t
                for t in resolved_targets
                if (t["allowed_kinds"] is None or kind in t["allowed_kinds"])
                and (t["allowed_env"] is None or environment == t["allowed_env"])
            ]
            if not scoped_targets:
                continue
            hist_rel = history_relative_path(kind, environment=environment)
            hist_path = proj / hist_rel
            if not hist_path.is_file():
                continue
            hist_doc = read_previous_history(
                hist_path,
                project_name=proj.name,
                kind=kind,
                environment=environment,
            )
            if hist_doc is None:
                continue

            devs = hist_doc.get("devices")
            if not isinstance(devs, list):
                continue

            allowed_inv_types = spec["air_inventory"] if environment == "air" else spec["inventory"]
            scoped_inv_rows = [
                r for r in inventory if str(r.get("type") or "").strip().casefold() in allowed_inv_types
            ]
            scoped_inv_by_folded = {
                str(r.get("hostname") or "").strip().rstrip(".").casefold(): r
                for r in scoped_inv_rows
                if str(r.get("hostname") or "").strip()
            }
            scoped_inv_by_skey: dict[str, list[dict]] = {}
            for r in scoped_inv_rows:
                rh = str(r.get("hostname") or "").strip()
                if rh:
                    scoped_inv_by_skey.setdefault(identity.short_key(rh), []).append(r)

            skey_counts: dict[str, int] = {}
            for d in devs:
                if isinstance(d, dict) and d.get("hostname"):
                    sk = identity.short_key(str(d["hostname"]))
                    skey_counts[sk] = skey_counts.get(sk, 0) + 1

            changed_in_doc = False
            matched_doc_hosts_folded: set[str] = set()
            for idx, rec in enumerate(devs):
                if not isinstance(rec, dict):
                    continue
                rhost = str(rec.get("hostname") or "").strip()
                if not rhost:
                    continue
                rclean = rhost.rstrip(".")
                rfold = rclean.casefold()
                rsk = identity.short_key(rclean)
                r_has_dot = "." in rclean

                matched_target: dict[str, object] | None = None
                for t in scoped_targets:
                    if rfold in {t["req_folded"], t["canon_folded"]}:
                        matched_target = t
                        break
                    if r_has_dot and bool(t["has_dot"]):
                        # Never match two distinct explicit FQDNs via short_key!
                        continue
                    if (
                        rsk
                        and rsk == t["skey"]
                        and skey_counts.get(rsk, 0) == 1
                        and len(scoped_inv_by_skey.get(rsk, ())) <= 1
                        and (t["allowed_kinds"] is not None or len(inv_by_skey.get(rsk, ())) <= 1)
                    ):
                        matched_target = t
                        break
                if matched_target is None:
                    continue

                inv_row = matched_target.get("matched_row")
                if not isinstance(inv_row, dict):
                    inv_row = scoped_inv_by_folded.get(rfold)
                if inv_row is None and not r_has_dot and len(scoped_inv_by_skey.get(rsk, ())) == 1:
                    inv_row = scoped_inv_by_skey[rsk][0]
                inv_sn = normalize_serial((inv_row or {}).get("sn") or (inv_row or {}).get("serial") or "")
                inv_mac = normalize_mgmt_mac((inv_row or {}).get("eth0_mac") or (inv_row or {}).get("mac") or "")
                oob_ip = str((inv_row or {}).get("eth0_ip") or rec.get("oob_ip") or "")
                tmpl = str((inv_row or {}).get("template") or rec.get("template") or "")
                ctype = str((inv_row or {}).get("type") or rec.get("csv_type") or "")

                new_rec = dict(rec)
                new_rec.update(
                    {
                        "csv_type": ctype,
                        "oob_ip": oob_ip,
                        "template": tmpl,
                        "availability_state": "Never collected",
                        "status": "MISSING",
                        "display_status": "MISSING",
                        "collected": False,
                        "healthy": False,
                        "carried": False,
                        "first_success_at": None,
                        "last_success_at": None,
                        "last_success_source": None,
                        "last_known_snapshot": None,
                        "replaced_effective_at": eff_iso,
                        "current_attempt": {
                            "timestamp": eff_iso,
                            "archive": None,
                            "status": "awaiting_replacement_collection",
                            "failure_reason": f"awaiting first collection after hardware replacement at {eff_iso}",
                        },
                        "physical_identity": {
                            "serial": inv_sn,
                            "mgmt_mac": inv_mac,
                            "inventory_mac": inv_mac,
                            "observed_serial": "",
                            "observed_mac": "",
                            "verified": bool(inv_sn or inv_mac),
                            "continuity": "rma_replaced",
                        },
                        "issues": [],
                    }
                )
                if "ufm_unhealthy_summary" in new_rec:
                    new_rec["ufm_unhealthy_summary"] = _make_empty_unhealthy_summary("not_present")
                if "ib_unhealthy_summary" in new_rec:
                    new_rec["ib_unhealthy_summary"] = _make_empty_unhealthy_summary("not_present")
                devs[idx] = new_rec
                changed_in_doc = True
                reset_hosts_seen.add(rhost)
                matched_doc_hosts_folded.add(rfold)

            if not changed_in_doc:
                continue

            never_cnt = sum(1 for r in devs if isinstance(r, dict) and r.get("availability_state") == "Never collected")
            summary = dict(hist_doc.get("summary") or {})
            summary.update(
                {
                    "inventory_total": len(devs),
                    "collected": sum(1 for r in devs if isinstance(r, dict) and r.get("collected")),
                    "healthy": sum(1 for r in devs if isinstance(r, dict) and r.get("healthy")),
                    "with_problems": sum(1 for r in devs if isinstance(r, dict) and r.get("issues")),
                    "online": sum(1 for r in devs if isinstance(r, dict) and r.get("availability_state") == "Online"),
                    "offline": sum(1 for r in devs if isinstance(r, dict) and r.get("availability_state") == "Offline"),
                    "never_collected": never_cnt,
                    "missing": never_cnt,
                    "carried": sum(1 for r in devs if isinstance(r, dict) and r.get("carried")),
                }
            )
            hist_doc["summary"] = summary
            hist_doc["generated_at"] = eff_iso

            issue_rel = Path("99-output-monitor") / spec["network"] / OUTPUT_SUBDIR / f"{kind}-switch-status.json"
            issue_path = proj / issue_rel
            issue_doc: dict | None = None
            if environment == "prod" and issue_path.is_file():
                try:
                    raw_issue = json.loads(issue_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
                    if isinstance(raw_issue, dict) and raw_issue.get("schema") == SCHEMA:
                        old_rows = list(raw_issue.get("rows") or [])
                        old_devs = list(raw_issue.get("devices") or [])
                        kept_pairs = [
                            (r, d)
                            for r, d in zip(old_rows, old_devs)
                            if isinstance(r, dict)
                            and str(r.get("Host Name") or "").strip().casefold() not in matched_doc_hosts_folded
                        ]
                        issue_doc = dict(raw_issue)
                        issue_doc["rows"] = [r for r, _ in kept_pairs]
                        issue_doc["devices"] = [d for _, d in kept_pairs]
                        issue_doc["with_problems"] = len(kept_pairs)
                        issue_doc["generated_at"] = eff_iso
                except (OSError, UnicodeDecodeError, ValueError):
                    issue_doc = None

            new_gen = f"{eff_iso}:{secrets.token_hex(8)}"
            write_bundle_documents(hist_doc, hist_path, issue_doc, issue_path, bundle_generation=new_gen)
            updated_bundles.append(f"{kind}:{environment}")

    return {
        "effective_at": eff_iso,
        "reset_hosts": sorted(reset_hosts_seen or set(cutoff_entries)),
        "updated_bundles": updated_bundles,
    }


def main(argv: Iterable[str] | None = None) -> int:
    effective_raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = parse_args(effective_raw_argv)
    try:
        exec_trace_mod = _load_tool_module("exec_trace")
        exec_trace_mod.install_entrypoint_trace(
            __file__,
            [__file__, *effective_raw_argv],
            project_dir=args.project_dir,
        )
    except Exception:
        pass
    types = args.types or list(TYPES)
    try:
        if (args.archive is not None or args.no_archive) and len(types) != 1:
            raise InputError("--archive and --no-archive belong to exactly one --device-type")
        if args.no_archive and args.planned is None:
            raise InputError("--no-archive needs --planned")
        if args.archive is not None and not args.archive.is_file():
            raise InputError(f"archive not found: {args.archive}")
        project = project_directory(args.project_dir)
        inventory = read_inventory(project / "02-devices_config.csv")
        archive_sha_for_plan = (
            _sha256_file(args.archive)
            if (args.archive is not None and args.archive.is_file())
            else None
        )
        planned = (
            read_planned(args.planned, expected_archive_sha256=archive_sha_for_plan)
            if args.planned is not None
            else None
        )
        parser = monitor_parser()
        zone = parser.load_display_timezone(project / "01-global.yaml")
        bundles = []
        for kind in types:
            spec = TYPES[kind]
            if args.archive is not None:
                archive = args.archive
                environment = _archive_environment(archive, args.environment)
            elif args.no_archive:
                archive = None
                environment = args.environment or "prod"
            else:
                environment = args.environment or "prod"
                archive = newest_archive(
                    parser,
                    project / "99-output-monitor" / spec["network"] / spec["info_dir"],
                    kind,
                    environment=environment,
                )
                if archive is None:
                    say(f"{kind}: no {spec['info_dir']} archive; skipped")
                    continue
            eff_planned = planned if planned is not None else _archive_subset_planned(archive)
            issue_rel = Path("99-output-monitor") / spec["network"] / OUTPUT_SUBDIR / f"{kind}-switch-status.json"
            hist_rel = history_relative_path(kind, environment=environment)
            if eff_planned is not None and environment == "prod":
                read_coherent_bundle(project, kind, environment=environment)
            previous_issues = (
                previous_reports(project / issue_rel, kind)
                if (eff_planned is not None and environment == "prod")
                else []
            )
            previous_history = read_previous_history(
                project / hist_rel,
                project_name=project.name,
                kind=kind,
                environment=environment,
            )
            issue_doc, hist_doc = build_bundle(
                parser,
                kind,
                project_name=project.name,
                environment=environment,
                inventory=inventory,
                planned=eff_planned,
                archive=archive,
                zone=zone,
                previous_issues=previous_issues,
                previous_history=previous_history,
                project_dir=project,
            )
            if hist_doc is None:
                say(f"{kind}: no device expected; nothing written")
                continue
            bundles.append((kind, hist_rel, hist_doc, issue_rel, issue_doc))
        for kind, hist_rel, hist_doc, issue_rel, issue_doc in bundles:
            write_bundle_documents(hist_doc, project / hist_rel, issue_doc, project / issue_rel)
            if issue_doc is not None:
                carried = f" ({issue_doc['carried']} kept from earlier runs)" if issue_doc["carried"] else ""
                say(f"{issue_doc['device_type']}: {issue_doc['expected']} expected, {issue_doc['collected']} collected, "
                    f"{issue_doc['with_problems']} with problems{carried} -> {issue_rel}")
            else:
                summary = hist_doc["summary"]
                say(f"{kind} ({hist_doc['environment']}): {summary['expected']} expected, "
                    f"{summary['collected']} collected, {summary['with_problems']} with problems -> {hist_rel}")
            _emit_terminal_status_lists(kind, hist_doc)
    except InputError as exc:
        say(f"ERROR: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
