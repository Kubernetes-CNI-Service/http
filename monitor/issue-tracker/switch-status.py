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
import os
import re
import secrets
import stat
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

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
        "inventory": {"eth", "eth_spx", "spx"},
        "air_inventory": {"air"},
        "ufm": False,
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
COMPUTE_TYPES = {"ib", "nvl", "spx", "server_ufm"}
FABRIC_PREFIXES = (("OOB", ("border", "oob")), ("Inband", ("tan",)), ("Storage", ("storage",)))
PAGE_RED_WITHOUT_THRESHOLD_C = 85.0                  # generate-monitor-html.py temperature_status_class
UFM_HA_ROLES = {"主": "primary", "备": "standby", "离线": "offline", "在线": "online", "不在集群": "not in cluster"}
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


def _json_safe(value):
    """Ensure parsed snapshot structures round-trip deterministically as pure JSON."""
    if value is None or isinstance(value, (str, int, float, bool)):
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
    if summary and summary != "未就绪":                   # apply_ufm_ha_status ran for this UFM
        if info.get("ha_ok"):
            return None
        state = health if health in ("error", "warning") else "warning"
        role, _, online = summary.partition(" · ")
        text = f"UFM HA {state}: {UFM_HA_ROLES.get(role.strip(), role.strip())}"
        if online.strip():
            text += ", " + online.strip().replace("在线", "online")
        return dict(kind="ha", component="ufm-ha", state=state, priority="High" if state == "error" else "Medium",
                    text=text, detail=str(info.get("ha_detail") or ""))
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


def device_issues(info: dict, *, ufm: bool) -> list[dict]:
    issues = []
    hardware = False
    is_nvl = str(info.get("sw_type") or "").upper() in {"NVL", "NVLINK"}
    absent_states = {"n/a", "na", "absent", "not present", "not-present", "none", "-", "removed"}
    for component in info.get("inventory_components") or []:
        kind = component.get("type")
        state = str(component.get("state") or "")
        if kind in ("psu", "fan") and state != "ok":
            if is_nvl and state.strip().casefold() in absent_states and int(info.get(f"{kind}_ok") or 0) == 0:
                continue
            hardware = True
            issues.append(dict(kind=kind, component=component.get("name", ""), state=state, priority="High",
                               text=f'{component.get("name", kind.upper())}: state={state}'))
    for sensor in list(info.get("asic_temperature_details") or []) + list(info.get("psu_temperature_details") or []):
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
                text=f"Leakage sensor alert: {detail_txt}",
            )
        )
    health = str(info.get("health") or "").casefold()
    if ufm:
        issue = ufm_health_issue(info, hardware=hardware)
        if issue is not None:
            issues.append(issue)
    elif health == "not ok":
        issues.append(dict(kind="health", component="system", state=health, priority="High",
                           text="System health: not ok"))
    return issues


def newest_archive(parser, directory: Path, kind: str, *, environment: str = "prod") -> Path | None:
    if not directory.is_dir():
        return None
    if kind == "eth":
        key = "air" if environment == "air" else "production"
        return parser.find_latest_eth_tars(directory).get(key)
    return parser.find_latest_tar(directory)


def collected(parser, archive: Path, *, ufm: bool, family: str = "") -> tuple[list[dict], datetime | None]:
    when = parser.parse_archive_time_utc(archive)
    supports_family = (not ufm) and ("family" in inspect.signature(parser.parse_info_file).parameters)
    try:
        texts = parser.extract_info_files(archive)
        devices = []
        for name, text in sorted(texts.items()):
            if ufm:
                parsed = parser.parse_ufm_info_file(name, text, when)
            elif supports_family and family:
                parsed = parser.parse_info_file(name, text, when, family=family)
            else:
                parsed = parser.parse_info_file(name, text, when)
            parsed["_source_member"] = f"{name}.info"
            parsed["_mac_hints"] = _extract_snapshot_mac_hints(parser, text)
            devices.append(parsed)
        if ufm:
            for _reporter, content in sorted(parser.extract_info_files(archive, ".ha").items()):
                parser.apply_ufm_ha_status(devices, content)
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise InputError(f"cannot read {archive}: {exc}") from None
    return devices, when


def _match_device_snapshot(
    parser,
    host: str,
    devices: list[dict],
    inventory_names: set[str],
) -> tuple[dict | None, str | None]:
    """Match `host` to its archive snapshot within the same network domain, returning `(info, ambiguity_reason)`."""
    rows = sum(1 for name in inventory_names if parser.same_device(name, host))
    if rows > 1:
        say(f"{parser.short_key(host)}: {rows} inventory rows share this short name; not matched (I-007 rule 5)")
        return None, "ambiguous inventory short name (I-007 rule 5)"
    same = [device for device in devices if parser.same_device(str(device.get("hostname") or ""), host)]
    if len(same) > 1:
        say(f"{parser.short_key(host)}: {len(same)} snapshots share this short name; not matched (I-007 rule 5)")
        return None, "ambiguous archive snapshot short name (I-007 rule 5)"
    if same:
        return same[0], None
    candidates = [device for device in devices
                  if str(device.get("hostname") or "").casefold() not in inventory_names
                  and parser.host_matched(host, [device["hostname"]])]
    return (candidates[0], None) if len(candidates) == 1 else (None, None)


def find_device(parser, host: str, devices: list[dict], inventory_names: set[str]) -> dict | None:
    """This host's snapshot: the one with its short name first (I-007 rule 4); several inventory rows or snapshots
    with that short name are never guessed (rule 5); a rack-prefixed name (host_matched) only when that name is
    not itself a device of the list and exactly one such snapshot exists."""
    matched, _reason = _match_device_snapshot(parser, host, devices, inventory_names)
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
            row_domain = identity.device_network_from_type(raw_type)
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

    continuity = "new"
    inherited = False
    if isinstance(prior_record, dict):
        if (
            prior_record.get("project") == project_name
            and prior_record.get("network") == spec["network"]
            and prior_record.get("device_type") == kind
            and prior_record.get("environment") == environment
        ):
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
            return carried_record

        five_state = classify_five_state_status(
            selected=False,
            collected_ok=False,
            has_prior_history=False,
            has_prior_success=False,
        )
        eff_serial = inv_serial
        eff_mac = inv_mac
        return {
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

    prior_first = prior_record.get("first_success_at") if (inherited and prior_record) else None
    prior_last = prior_record.get("last_success_at") if (inherited and prior_record) else None
    prior_snapshot = prior_record.get("last_known_snapshot") if (inherited and prior_record) else None
    prior_source = prior_record.get("last_success_source") if (inherited and prior_record) else None
    prior_id = (prior_record.get("physical_identity") or {}) if (inherited and prior_record) else {}

    if info is not None:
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
        attempt = {
            "timestamp": attempt_utc,
            "archive": archive_name,
            "status": "failed",
            "failure_reason": failure_reason or "no device information was returned",
        }
        state = classify_availability_state(collected=False, has_prior_success=has_prior_success)
        five_state = classify_five_state_status(
            selected=True,
            collected_ok=False,
            has_prior_history=bool(inherited and prior_record is not None),
            has_prior_success=has_prior_success,
        )
        healthy = False

    return {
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
    archive_sha256 = _sha256_file(archive) if archive is not None else None
    archive_name = archive.name if archive is not None else None

    now_utc = datetime.now(timezone.utc)
    moment = when or now_utc
    collected_utc = when.strftime("%Y-%m-%dT%H:%M:%SZ") if when is not None else None
    attempt_utc = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    generated_utc = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    submit_date = moment.astimezone(zone).strftime("%Y-%m-%d")
    batch = moment.astimezone(zone).strftime("%Y-%m-%d %H:%M")

    expected_keys = {row["hostname"].casefold() for row in expected}
    prior_by_host = _index_prior_history(parser, previous_history, of_type)

    # Step 1 (S8 HISTORY): Record collected facts for ALL current inventory devices BEFORE issue filtering!
    history_records: list[dict] = []
    reports: list[tuple[dict, dict]] = []
    found = 0

    for entry in of_type:
        host = entry["hostname"]
        lowered = host.casefold()
        planned_now = lowered in expected_keys
        prior_rec = prior_by_host.get(lowered)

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
            )
            history_records.append(record)
            continue

        info, ambiguity_reason = _match_device_snapshot(parser, host, devices, scoped_names)
        if info is None:
            default_reason = (
                "this collection returned no data for any device of this type"
                if archive is None
                else "no device information was returned"
            )
            failure_reason = ambiguity_reason or default_reason
            issues = [
                dict(
                    kind="not_collected",
                    component="",
                    state="",
                    priority="High",
                    text=f"Not collected: {default_reason}",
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
        )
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
            "Issue Description": "; ".join(issue["text"] for issue in issues),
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
            json.dump(document, handle, ensure_ascii=False, indent=1)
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
            f"deferring consumption — rerun monitor/issue-tracker/switch-status.py --type {kind} to recompute coherent pair"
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
                f"deferring consumption — rerun monitor/issue-tracker/switch-status.py --type {kind} to recompute coherent pair"
            ) from None
        if not isinstance(parsed, dict):
            raise BundleGenerationMismatchError(
                f"{kind}: invalid {label} root in {target.name}; "
                f"deferring consumption — rerun monitor/issue-tracker/switch-status.py --type {kind} to recompute coherent pair"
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
        mapped = "ufm" if item == "server_ufm" else item
        if mapped not in normalized:
            normalized.append(mapped)
    return normalized


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        cli_args = _load_tool_module("cli_args")
    except (ImportError, InputError):
        cli_args = None

    allowed_device_types = ("eth", "ib", "ufm", "server_ufm", "nvl")
    desc = __doc__.split("\n\n", 1)[0]
    if cli_args is not None:
        parser = cli_args.create_parser(description=desc)
        cli_args.add_project_dir_arg(parser)
        dev_help = cli_args.format_param_help(
            cli_args.CLI_PARAMETER_SPECS["device_type"],
            choices=allowed_device_types,
            help_extra="可重复传入多次以指定多个类别（server_ufm 等价于 ufm）；未传时默认处理全部四类（eth/ib/ufm/nvl）。",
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


def main(argv: Iterable[str] | None = None) -> int:
    args = parse_args(argv)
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
